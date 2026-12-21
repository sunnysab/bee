//! 当前账户、受保护对象的所有者和 DACL。
use std::{
    fs::File,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
};
use windows::{
    Win32::{
        Foundation::{ERROR_NO_TOKEN, HANDLE, HLOCAL, LocalFree},
        Security::{
            ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
            Authorization::{
                ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
                GetSecurityInfo, SE_FILE_OBJECT,
            },
            CheckTokenMembership, CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
            GetAclInformation, GetSecurityDescriptorControl, GetTokenInformation,
            INHERIT_ONLY_ACE, IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
            SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER, TokenUser, WinBuiltinAdministratorsSid,
            WinCreatorOwnerRightsSid, WinLocalSystemSid,
        },
        System::Threading::{
            GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
        },
    },
    core::{PCWSTR, PWSTR},
};

pub(super) fn system_error(error: windows::core::Error) -> io::Error {
    io::Error::other(error)
}

pub(super) struct Descriptor(pub(super) PSECURITY_DESCRIPTOR);
impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: GetSecurityInfo allocates this descriptor with LocalAlloc.
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.0.0)));
        }
    }
}

/// 保留令牌缓冲区，使 TOKEN_USER 中的 SID 指针在检查期间有效。
pub(super) struct User {
    _token: OwnedHandle,
    storage: Vec<usize>,
}
impl User {
    pub(super) fn current() -> io::Result<Self> {
        let mut token = HANDLE::default();
        // 线程模拟身份不是调用方显式配置的可信身份，因此拒绝模拟令牌。
        // SAFETY: 输出指针有效。
        match unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token) } {
            Ok(()) => {
                // SAFETY: 成功打开的令牌由 OwnedHandle 接管并在此关闭。
                drop(unsafe { OwnedHandle::from_raw_handle(token.0) });
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "impersonation token",
                ));
            }
            Err(error) if error.code().0 as u32 == (0x80070000 | ERROR_NO_TOKEN.0) => {}
            Err(error) => return Err(system_error(error)),
        }
        // SAFETY: 伪句柄有效，token 为有效输出指针。
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
            .map_err(system_error)?;
        // SAFETY: 成功打开的令牌句柄由 OwnedHandle 唯一接管。
        let token = unsafe { OwnedHandle::from_raw_handle(token.0) };
        let handle = HANDLE(token.as_raw_handle());
        let mut size = 0;
        // SAFETY: 首次调用只查询所需缓冲区长度。
        let _ = unsafe { GetTokenInformation(handle, TokenUser, None, 0, &mut size) };
        if size < std::mem::size_of::<TOKEN_USER>() as u32 {
            return Err(io::Error::other("invalid token user"));
        }
        let mut storage = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>())];
        // SAFETY: storage 对齐且至少有 size 字节，令牌句柄有效。
        unsafe {
            GetTokenInformation(
                handle,
                TokenUser,
                Some(storage.as_mut_ptr().cast()),
                size,
                &mut size,
            )
        }
        .map_err(system_error)?;
        Ok(Self {
            _token: token,
            storage,
        })
    }
    fn sid(&self) -> PSID {
        // SAFETY: GetTokenInformation 成功写入了 TOKEN_USER，storage 保持存活。
        unsafe { (*(self.storage.as_ptr().cast::<TOKEN_USER>())).User.Sid }
    }
    fn is_system(&self) -> bool {
        // SAFETY: 令牌 SID 由系统提供且存储随 self 存活。
        unsafe { IsWellKnownSid(self.sid(), WinLocalSystemSid).as_bool() }
    }
    fn is_admin_member(&self) -> bool {
        if self.is_system() {
            return true;
        }
        let mut sid = [0u32; 17];
        let mut size = std::mem::size_of_val(&sid) as u32;
        let sid = PSID(sid.as_mut_ptr().cast());
        let mut member = false.into();
        // SAFETY: SID 缓冲区对齐且长度准确；None 查询当前进程的有效令牌。
        unsafe {
            if CreateWellKnownSid(WinBuiltinAdministratorsSid, None, Some(sid), &mut size).is_err()
                || CheckTokenMembership(None, sid, &mut member).is_err()
            {
                return false;
            }
        }
        member.as_bool()
    }
    fn trusted(&self, sid: PSID) -> bool {
        if sid.0.is_null() {
            return false;
        }
        // SAFETY: 调用方确保 sid 是边界内的完整 SID，令牌 SID 由系统提供。
        unsafe {
            EqualSid(self.sid(), sid).is_ok()
                || IsWellKnownSid(sid, WinLocalSystemSid).as_bool()
                || IsWellKnownSid(sid, WinBuiltinAdministratorsSid).as_bool()
        }
    }
    fn trusted_owner(&self, sid: PSID) -> bool {
        // Windows 的卷根可能属于 NT SERVICE\TrustedInstaller。
        // 此权限只用于 owner，不允许该 SID 在 DACL 中作为写主体。
        const TRUSTED_INSTALLER: &str =
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
        self.trusted(sid)
            || (!sid.0.is_null() && sid_string(sid).is_ok_and(|sid| sid == TRUSTED_INSTALLER))
    }
}

/// 把已验证的 SID 转成字符串，用于创建 DACL 和测试诊断。
fn sid_string(value: PSID) -> io::Result<String> {
    struct SidString(PWSTR);
    impl Drop for SidString {
        fn drop(&mut self) {
            // SAFETY: ConvertSidToStringSidW 使用 LocalAlloc 分配结果。
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.0.0.cast())));
            }
        }
    }
    let mut sid = PWSTR::null();
    // SAFETY: 调用者提供已验证的 SID，sid 为有效的输出指针。
    unsafe { ConvertSidToStringSidW(value, &mut sid) }.map_err(system_error)?;
    let sid = SidString(sid);
    // SAFETY: 成功转换的 SID 字符串以 NUL 结尾，SidString 持有其存储。
    unsafe { sid.0.to_string() }.map_err(io::Error::other)
}

/// 从进程身份构造受保护的 DACL，描述符在创建对象期间保持存活。
pub(super) fn creation_descriptor(user: &User) -> io::Result<Descriptor> {
    // 提升后的管理员令牌默认属主是 Administrators；把对象属主和授权都放在
    // SYSTEM/Administrators 上，使同一台机器上的 LocalSystem 服务也能验证并访问
    // 管理员创建的成员材料。普通用户仍使用自己的 SID。
    let sddl = if user.is_system() {
        "O:SYD:P(A;;0x1301ff;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)".to_owned()
    } else if user.is_admin_member() {
        "O:BAD:P(A;;0x1301ff;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)".to_owned()
    } else {
        let sid = sid_string(user.sid())?;
        // OWNER RIGHTS 关闭普通属主隐式的 WRITE_DAC；SYSTEM 和管理员仍是信任主体。
        format!("O:{sid}D:P(A;;0x1301ff;;;OW)(A;;0x1301ff;;;{sid})(A;;FA;;;SY)(A;;FA;;;BA)")
    };
    descriptor_from_sddl(&sddl)
}

/// 公共只读目录/文件：SYSTEM 和管理员可写，普通登录用户只能读取。
pub(super) fn public_creation_descriptor(user: &User) -> io::Result<Descriptor> {
    let owner = if user.is_system() {
        "SY"
    } else if user.is_admin_member() {
        "BA"
    } else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "public registry directory requires an administrator",
        ));
    };
    let sddl = format!(
        "O:{owner}D:P(A;;0x1301ff;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x001200a9;;;AU)"
    );
    descriptor_from_sddl(&sddl)
}

pub(super) fn descriptor_from_sddl(sddl: &str) -> io::Result<Descriptor> {
    let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: wide 以 NUL 结尾，descriptor 为有效输出指针。
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(wide.as_ptr()),
            1,
            &mut descriptor,
            None,
        )
    }
    .map_err(system_error)?;
    Ok(Descriptor(descriptor))
}

/// 验证 ACCESS_ALLOWED_ACE 中的 SID 完整位于 ACE 声明长度内。
fn allowed_ace_sid(ace: &[u8]) -> Option<&[u8]> {
    const SID_OFFSET: usize = 8;
    const SID_HEADER: usize = 8;
    const SID_MAX_SUB_AUTHORITIES: usize = 15;
    let sid = ace.get(SID_OFFSET..)?;
    if sid.len() < SID_HEADER || sid[0] != 1 {
        return None;
    }
    let count = sid[1] as usize;
    if count > SID_MAX_SUB_AUTHORITIES {
        return None;
    }
    let length = SID_HEADER.checked_add(count.checked_mul(4)?)?;
    sid.get(..length)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Scope {
    Ancestor,
    Private,
    PublicRead,
}

fn permits_untrusted(mask: u32, scope: Scope) -> bool {
    // 祖先目录可允许创建无关的子项。保护的是已固定的子项，以及目录自身的类型、
    // 安全描述符和删除权限，而不是禁止其他账户在整卷创建目录。
    const ANCESTOR_RIGHTS: u32 = 0x0012_00af | 0xa000_0000;
    // FILE_GENERIC_READ | FILE_GENERIC_EXECUTE 所需的数据、属性、读取控制和同步位。
    const PUBLIC_READ_RIGHTS: u32 = 0x0012_00a9;
    match scope {
        Scope::Private => mask == 0,
        Scope::Ancestor => mask == 0 || mask & !ANCESTOR_RIGHTS == 0,
        Scope::PublicRead => mask & !PUBLIC_READ_RIGHTS == 0,
    }
}

pub(super) fn safe_acl(
    file: &File,
    user: &User,
    scope: Scope,
    reason: &mut Option<&'static str>,
) -> io::Result<bool> {
    let mut owner = PSID::default();
    let mut acl: *mut ACL = std::ptr::null_mut();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: 句柄和输出指针有效；descriptor 持有 owner 和 acl 的存储。
    let status = unsafe {
        GetSecurityInfo(
            HANDLE(file.as_raw_handle()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            Some(&mut acl),
            None,
            Some(&mut descriptor),
        )
    };
    if status.0 != 0 {
        return Err(io::Error::from_raw_os_error(status.0 as i32));
    }
    let _descriptor = Descriptor(descriptor);
    if !user.trusted_owner(owner) || acl.is_null() {
        *reason = Some("untrusted owner or missing DACL");
        return Ok(false);
    }
    if scope != Scope::Ancestor {
        let mut control = 0;
        let mut revision = 0;
        // SAFETY: 描述符及两个输出指针有效。
        unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) }
            .map_err(system_error)?;
        if control & SE_DACL_PROTECTED.0 == 0 {
            *reason = Some("DACL not protected");
            return Ok(false);
        }
    }
    let mut info = ACL_SIZE_INFORMATION::default();
    // SAFETY: ACL 指针由 GetSecurityInfo 返回，info 的长度正确。
    unsafe {
        GetAclInformation(
            acl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    }
    .map_err(system_error)?;
    let base = acl as usize;
    let Some(limit) = base.checked_add(info.AclBytesInUse as usize) else {
        *reason = Some("ACL size overflow");
        return Ok(false);
    };
    let privileged = user.is_admin_member();
    let mut explicit_owner_rights = false;
    for index in 0..info.AceCount {
        let mut ptr = std::ptr::null_mut();
        // SAFETY: index 小于系统返回的 AceCount，ptr 为有效输出指针。
        unsafe { GetAce(acl, index, &mut ptr) }.map_err(system_error)?;
        let address = ptr as usize;
        if address < base || address.checked_add(4).is_none_or(|end| end > limit) {
            *reason = Some("ACE outside ACL");
            return Ok(false);
        }
        // SAFETY: 头部四字节已验证处于系统返回的 ACL 范围内。
        let header = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), 4) };
        let size = u16::from_le_bytes([header[2], header[3]]) as usize;
        if size < 4 || address.checked_add(size).is_none_or(|end| end > limit) {
            *reason = Some("ACE size invalid");
            return Ok(false);
        }
        // SAFETY: ACE 的完整范围已验证在 ACL 内，描述符在此期间保持存活。
        let ace = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), size) };
        if ace[1] as u32 & INHERIT_ONLY_ACE.0 != 0 {
            continue;
        }
        match ace[0] {
            1 => continue, // ACCESS_DENIED_ACE 不授予权限。
            0 => {}
            _ => {
                *reason = Some("unsupported ACE type");
                return Ok(false);
            }
        }
        let Some(sid) = allowed_ace_sid(ace) else {
            *reason = Some("malformed SID");
            return Ok(false);
        };
        // SID 与 ACE 本身需要满足 Windows 的四字节对齐要求。
        if !(sid.as_ptr() as usize).is_multiple_of(std::mem::align_of::<u32>()) {
            *reason = Some("misaligned SID");
            return Ok(false);
        }
        let sid = PSID(sid.as_ptr().cast_mut().cast());
        let mask = u32::from_le_bytes(ace[4..8].try_into().expect("已检查 ACE 长度"));
        // OWNER RIGHTS 允许发给已验证的属主；专用目录不得为它授予安全属性变更权。
        // SAFETY: sid 来自边界内的完整 SID。
        let owner_rights = unsafe { IsWellKnownSid(sid, WinCreatorOwnerRightsSid).as_bool() };
        if scope != Scope::Ancestor {
            explicit_owner_rights |= owner_rights;
            if scope == Scope::Private && !privileged {
                // 普通运行账户不负责重新授权；管理员、SYSTEM 仍可执行系统管理。
                // SAFETY: 两个 SID 都已验证。
                let is_user = unsafe { EqualSid(user.sid(), sid).is_ok() };
                if (owner_rights || is_user) && mask & 0x500c_0000 != 0 {
                    *reason = Some("owner may change ACL");
                    return Ok(false);
                }
            }
        }
        if !owner_rights && !user.trusted(sid) && !permits_untrusted(mask, scope) {
            *reason = Some("untrusted ACE rights");
            return Ok(false);
        }
    }
    let allowed = scope == Scope::Ancestor || explicit_owner_rights;
    if !allowed {
        *reason = Some("missing OWNER RIGHTS ACE");
    }
    Ok(allowed)
}
