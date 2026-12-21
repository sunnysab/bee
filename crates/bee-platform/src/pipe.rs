//! Windows 命名管道创建、账户校验和固定名称 slot。
use std::{
    ffi::OsStr,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::{Path, PathBuf},
};
use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer, PipeMode, ServerOptions};
use windows::{
    Win32::{
        Foundation::{ERROR_PIPE_BUSY, HANDLE, HLOCAL, LocalFree},
        Security::{
            Authorization::{
                ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
                SDDL_REVISION_1,
            },
            CheckTokenMembership, CreateWellKnownSid, EqualSid, GetTokenInformation,
            IsWellKnownSid, PSECURITY_DESCRIPTOR, PSID, RevertToSelf, SECURITY_ATTRIBUTES,
            TOKEN_QUERY, TOKEN_USER, TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid,
        },
        Storage::FileSystem::{
            CreateFileW, FILE_FLAG_OVERLAPPED, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
            SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
        },
        System::{
            Pipes::{
                GetNamedPipeInfo, GetNamedPipeServerProcessId, ImpersonateNamedPipeClient,
                NAMED_PIPE_MODE, PIPE_TYPE_MESSAGE,
            },
            Threading::{
                GetCurrentProcess, GetCurrentThread, OpenProcess, OpenProcessToken,
                OpenThreadToken, PROCESS_QUERY_LIMITED_INFORMATION,
            },
        },
    },
    core::{PCWSTR, PWSTR},
};

// 只包含数据读写、读取属性与同步，不包含 FILE_CREATE_PIPE_INSTANCE。
const CLIENT_ACCESS: u32 = 0x0010_0083;

fn system_error(error: windows::core::Error) -> io::Error {
    let code = error.code().0 as u32;
    if code & 0xffff_0000 == 0x8007_0000 {
        io::Error::from_raw_os_error((code & 0xffff) as i32)
    } else {
        io::Error::other(error)
    }
}

struct LocalAllocation(*mut std::ffi::c_void);
impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: 指针由 Windows LocalAlloc 系列接口返回，并由此守卫独占。
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.0)));
        }
    }
}

/// TOKEN_USER 的 SID 指向此缓冲区，读取期间缓冲区始终存活。
struct User(Vec<usize>);
impl User {
    fn from_process(process: HANDLE) -> io::Result<Self> {
        let mut token = HANDLE::default();
        // SAFETY: process 是有效进程句柄，token 指向输出存储。
        unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }.map_err(system_error)?;
        // SAFETY: 成功打开的令牌句柄由 OwnedHandle 接管。
        let token = unsafe { OwnedHandle::from_raw_handle(token.0) };
        Self::from_token(HANDLE(token.as_raw_handle()))
    }

    fn from_token(token: HANDLE) -> io::Result<Self> {
        let mut size = 0;
        // SAFETY: 第一次调用只查询需要的长度。
        let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut size) };
        if size < std::mem::size_of::<TOKEN_USER>() as u32 {
            return Err(io::Error::other("CONTROL_TOKEN_USER"));
        }
        let mut data = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>())];
        // SAFETY: 缓冲区正确对齐且至少有 size 字节。
        unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                Some(data.as_mut_ptr().cast()),
                size,
                &mut size,
            )
        }
        .map_err(system_error)?;
        Ok(Self(data))
    }
    fn current() -> io::Result<Self> {
        // SAFETY: GetCurrentProcess 返回当前进程伪句柄。
        Self::from_process(unsafe { GetCurrentProcess() })
    }
    fn sid(&self) -> PSID {
        // SAFETY: 缓冲区由成功的 TokenUser 查询填充，SID 的存储随缓冲区保留。
        unsafe { (*(self.0.as_ptr().cast::<TOKEN_USER>())).User.Sid }
    }
    fn is_system(&self) -> bool {
        // SAFETY: SID 的存储由 self 的令牌缓冲区持有。
        unsafe { IsWellKnownSid(self.sid(), WinLocalSystemSid).as_bool() }
    }
    fn sid_string(&self) -> io::Result<String> {
        let mut text = PWSTR::null();
        // SAFETY: SID 有效，text 是可写的输出指针。
        unsafe { ConvertSidToStringSidW(self.sid(), &mut text) }.map_err(system_error)?;
        let allocation = LocalAllocation(text.0.cast());
        // SAFETY: 成功转换得到 NUL 结尾的 SID 字符串。
        let result = unsafe { text.to_string() }.map_err(io::Error::other);
        drop(allocation);
        result
    }
}

fn checked_name(path: &Path) -> io::Result<&OsStr> {
    let name = path.as_os_str();
    let text = name
        .to_str()
        .ok_or_else(|| io::Error::other("CONTROL_PIPE_NAME"))?;
    let suffix = text
        .strip_prefix(r"\\.\pipe\")
        .ok_or_else(|| io::Error::other("CONTROL_PIPE_NAME"))?;
    if suffix.is_empty()
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return Err(io::Error::other("CONTROL_PIPE_NAME"));
    }
    Ok(name)
}

fn descriptor(owner: &str, client: &str) -> io::Result<LocalAllocation> {
    // 拒绝额外服务端实例，并通过 OWNER RIGHTS 关闭属主隐式的 WRITE_DAC。
    // NPFS 的客户端打开掩码不作为创建实例的判据；每个名称还独立限制为一个实例。
    let sddl = format!("O:{owner}D:P(D;;0x4;;;WD)(A;;RC;;;OW)(A;;0x{CLIENT_ACCESS:x};;;{client})");
    descriptor_sddl(&sddl)
}

fn service_descriptor(owner: &str, administrators_only: bool) -> io::Result<LocalAllocation> {
    // LocalSystem 服务允许本机登录用户查询状态，但只有管理员得到 member 控制的受信写权限；
    // 管理控制管道只允许 SYSTEM 和管理员连接，管理请求仍要求签名挑战。
    let local_users = if administrators_only {
        String::new()
    } else {
        format!("(A;;0x{CLIENT_ACCESS:x};;;AU)")
    };
    let sddl = format!(
        "O:{owner}D:P(D;;0x4;;;WD)(A;;RC;;;OW)(A;;0x{CLIENT_ACCESS:x};;;SY)(A;;0x{CLIENT_ACCESS:x};;;BA){local_users}"
    );
    descriptor_sddl(&sddl)
}

fn descriptor_sddl(sddl: &str) -> io::Result<LocalAllocation> {
    let wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
    let mut security = PSECURITY_DESCRIPTOR::default();
    // SAFETY: wide 以 NUL 结尾，security 是可写的输出指针。
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(wide.as_ptr()),
            SDDL_REVISION_1,
            &mut security,
            None,
        )
    }
    .map_err(system_error)?;
    Ok(LocalAllocation(security.0))
}

/// 创建管道首实例。调用者持有句柄期间，同名首实例无法再次创建。
fn first_instance(
    path: &Path,
    max_instances: usize,
    user: &User,
    administrators_only: bool,
) -> io::Result<NamedPipeServer> {
    let sid = user.sid_string()?;
    let security = if user.is_system() {
        service_descriptor(&sid, administrators_only)?
    } else {
        descriptor(&sid, &sid)?
    };
    create_instance(path, max_instances, &security)
}

fn create_instance(
    path: &Path,
    max_instances: usize,
    security: &LocalAllocation,
) -> io::Result<NamedPipeServer> {
    let name = checked_name(path)?;
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: security.0,
        bInheritHandle: false.into(),
    };
    // SAFETY: 创建期间 security 与 attributes 均有效，Tokio 在返回前调用 CreateNamedPipeW。
    unsafe {
        ServerOptions::new()
            .pipe_mode(PipeMode::Byte)
            .first_pipe_instance(true)
            .max_instances(max_instances)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(
                name,
                (&mut attributes as *mut SECURITY_ATTRIBUTES).cast(),
            )
    }
}

fn peer_user(pid: u32) -> io::Result<User> {
    // SAFETY: 请求查询指定进程，返回的句柄由 OwnedHandle 接管。
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .map_err(system_error)?;
    let process = unsafe { OwnedHandle::from_raw_handle(process.0) };
    User::from_process(HANDLE(process.as_raw_handle()))
}

fn admin_token(token: HANDLE) -> io::Result<bool> {
    let mut sid = [0u32; 17];
    let mut size = std::mem::size_of_val(&sid) as u32;
    let sid = PSID(sid.as_mut_ptr().cast());
    let mut member = false.into();
    // SAFETY: SID 缓冲区对齐且长度准确，token 是有效令牌句柄。
    unsafe {
        CreateWellKnownSid(WinBuiltinAdministratorsSid, None, Some(sid), &mut size)
            .map_err(system_error)?;
        CheckTokenMembership(Some(token), sid, &mut member).map_err(system_error)?
    };
    Ok(member.as_bool())
}

/// 只在读到客户端数据后查询连接的有效账户。模拟身份不跨越任何 await。
/// 前台成员返回 true；LocalSystem 服务成员只对管理员返回 true。
pub fn check_client(pipe: &NamedPipeServer) -> io::Result<bool> {
    struct Revert;
    impl Drop for Revert {
        fn drop(&mut self) {
            // SAFETY: 仅在当前线程成功进行管道模拟后构造此守卫。
            if unsafe { RevertToSelf() }.is_err() {
                std::process::abort();
            }
        }
    }

    let expected = User::current()?;
    let service = expected.is_system();
    // SAFETY: pipe 持有连接的服务端句柄，调用只改变当前线程的模拟身份。
    unsafe { ImpersonateNamedPipeClient(HANDLE(pipe.as_raw_handle())) }.map_err(system_error)?;
    let impersonation = Revert;
    let mut token = HANDLE::default();
    // SAFETY: 当前线程伪句柄有效，输出指针有效；只查询账户，不使用其他权限。
    unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token) }
        .map_err(system_error)?;
    // SAFETY: 成功取得的令牌句柄由 OwnedHandle 唯一接管。
    let token = unsafe { OwnedHandle::from_raw_handle(token.0) };
    let actual = User::from_token(HANDLE(token.as_raw_handle()))?;
    let trusted = if service {
        admin_token(HANDLE(token.as_raw_handle()))?
    } else {
        check_account(&expected, &actual)?;
        true
    };
    drop(impersonation);
    Ok(trusted)
}

fn check_account(expected: &User, actual: &User) -> io::Result<()> {
    // SAFETY: 两个 SID 都随其令牌信息存储保持有效。
    unsafe { EqualSid(expected.sid(), actual.sid()) }
        .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "UNSAFE_CONTROL_PEER"))
}

/// 以最小数据访问权限打开管道，并核查服务端进程账户与当前用户一致。
fn connect(path: &Path) -> io::Result<NamedPipeClient> {
    let name = checked_name(path)?;
    let wide: Vec<u16> = std::os::windows::ffi::OsStrExt::encode_wide(name)
        .chain(Some(0))
        .collect();
    // SAFETY: wide 以 NUL 结尾，标志要求异步重叠 I/O。
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            CLIENT_ACCESS,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            None,
        )
    }
    .map_err(system_error)?;
    // SAFETY: 新打开的重叠 I/O 句柄所有权转移给 Tokio。
    let pipe = unsafe { NamedPipeClient::from_raw_handle(handle.0) }?;
    let mut mode = NAMED_PIPE_MODE(0);
    let mut maximum = 0;
    // SAFETY: pipe 是有效的客户端句柄；输出缓冲区在调用期间保持有效。
    unsafe {
        GetNamedPipeInfo(
            HANDLE(pipe.as_raw_handle()),
            Some(&mut mode),
            None,
            None,
            Some(&mut maximum),
        )
    }
    .map_err(system_error)?;
    if mode.0 & PIPE_TYPE_MESSAGE.0 != 0 || maximum != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "UNSAFE_CONTROL_PIPE",
        ));
    }
    let mut pid = 0;
    // SAFETY: pipe 是有效的客户端句柄，pid 是可写的输出指针。
    unsafe { GetNamedPipeServerProcessId(HANDLE(pipe.as_raw_handle()), &mut pid) }
        .map_err(system_error)?;
    let expected = User::current()?;
    let actual = peer_user(pid)?;
    // LocalSystem 成员服务由服务账户创建；前台成员仍要求服务端和客户端是同一账户。
    if !actual.is_system() {
        check_account(&expected, &actual)?;
    }
    Ok(pipe)
}

// 两个公开端点各映射到固定名称集合；每个名称只创建一个首实例。
fn slot_path(base: &Path, index: usize) -> io::Result<PathBuf> {
    checked_name(base)?;
    let name = base
        .to_str()
        .ok_or_else(|| io::Error::other("CONTROL_PIPE_NAME"))?;
    Ok(PathBuf::from(format!("{name}.{index}")))
}

pub fn create_slots(path: &Path, count: usize) -> io::Result<Vec<NamedPipeServer>> {
    create_slots_inner(path, count, false)
}

/// 管理管道在 LocalSystem 服务模式下只允许 SYSTEM 和管理员连接。
pub fn create_admin_slots(path: &Path, count: usize) -> io::Result<Vec<NamedPipeServer>> {
    create_slots_inner(path, count, true)
}

fn create_slots_inner(
    path: &Path,
    count: usize,
    administrators_only: bool,
) -> io::Result<Vec<NamedPipeServer>> {
    let user = User::current()?;
    (0..count)
        .map(|index| {
            first_instance(
                &slot_path(path, index)?,
                1,
                &user,
                administrators_only,
            )
        })
        .collect()
}

/// 仅在尚未提交请求且目标实例忙时尝试下一个名称。
pub fn connect_slots(path: &Path, count: usize) -> io::Result<NamedPipeClient> {
    for index in 0..count {
        match connect(&slot_path(path, index)?) {
            Ok(pipe) => return Ok(pipe),
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY.0 as i32) => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::from_raw_os_error(ERROR_PIPE_BUSY.0 as i32))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use windows::Wdk::Storage::FileSystem::{
        FILE_ACCESS_INFORMATION, FileAccessInformation, NtQueryInformationFile,
    };
    use windows::Win32::System::IO::IO_STATUS_BLOCK;

    fn name() -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        PathBuf::from(format!(
            r"\\.\pipe\bee-control-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[tokio::test]
    async fn client_refuses_server_without_single_instance_constraint() {
        let name = name();
        let user = User::current().unwrap();
        let _server = first_instance(&name, 2, &user, false).unwrap();
        assert_eq!(
            connect(&name).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[tokio::test]
    async fn client_data_access_requires_an_allowed_sid() {
        let name = name();
        let owner = User::current().unwrap().sid_string().unwrap();
        // AN 是 Anonymous Logon。此夹具不为运行测试的账户授权数据读写。
        let security = descriptor(&owner, "AN").unwrap();
        let _server = create_instance(&name, 1, &security).unwrap();
        assert_eq!(
            connect(&name).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[tokio::test]
    async fn second_server_instance_is_denied_even_when_capacity_exists() {
        let name = name();
        let user = User::current().unwrap();
        let _server = first_instance(&name, 2, &user, false).unwrap();
        let duplicate = ServerOptions::new()
            .max_instances(2)
            .pipe_mode(PipeMode::Byte)
            .reject_remote_clients(true)
            .create(&name);
        assert_eq!(
            duplicate.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[tokio::test]
    async fn fixed_slots_reconnect_with_data_rights_and_effective_account() {
        let name = name();
        let pipes = create_slots(&name, 2).unwrap();
        assert!(create_slots(&name, 2).is_err());
        let mut clients = Vec::new();
        for server in &pipes {
            let client = connect_slots(&name, 2).unwrap();
            server.connect().await.unwrap();
            let mut info = FILE_ACCESS_INFORMATION::default();
            let mut status = IO_STATUS_BLOCK::default();
            // SAFETY: 客户端句柄有效，状态块和输出缓冲区有效且大小匹配。
            let result = unsafe {
                NtQueryInformationFile(
                    HANDLE(client.as_raw_handle()),
                    &mut status,
                    (&mut info as *mut FILE_ACCESS_INFORMATION).cast(),
                    std::mem::size_of_val(&info) as u32,
                    FileAccessInformation,
                )
            };
            assert!(result.0 >= 0, "FileAccessInformation: {result:?}");
            assert_eq!(info.AccessFlags, CLIENT_ACCESS);
            client.writable().await.unwrap();
            assert_eq!(client.try_write(b"x").unwrap(), 1);
            loop {
                server.readable().await.unwrap();
                match server.try_read(&mut [0; 1]) {
                    Ok(1) => break,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                    result => panic!("unexpected client frame: {result:?}"),
                }
            }
            check_client(server).unwrap();
            clients.push(client);
        }
        assert_eq!(
            connect_slots(&name, 2).unwrap_err().raw_os_error(),
            Some(ERROR_PIPE_BUSY.0 as i32)
        );
        drop(clients.remove(0));
        pipes[0].disconnect().unwrap();
        let (accepted, reconnect) = tokio::join!(
            biased;
            pipes[0].connect(),
            async { connect_slots(&name, 2) },
        );
        let _reconnect = reconnect.unwrap();
        accepted.unwrap();
    }
}
