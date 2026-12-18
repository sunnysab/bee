use bee_core::{
    Error, Result, RpcFailure, UncertainOperation,
    membership::{TICKET_LEN, Ticket},
};
#[cfg(target_os = "linux")]
use std::net::SocketAddr;
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
/// 成员配置读取与备份的上限；超过即拒绝，不把整份文件读进内存。
pub const MAX_MEMBER_CONFIG: usize = 64 * 1024;
pub use bee_core::encoding::hex;

pub fn decode<const N: usize>(value: &str) -> Option<[u8; N]> {
    bee_core::encoding::decode(value)
}

pub fn wall() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Rpc(RpcFailure::ProvisionClock))?
        .as_secs())
}

pub fn path_text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}
/// 读取一份写者独占的 TOML 文档：0600、不跟随符号链接、长度有界。
///
/// 网络配置允许 root 或当前 euid 持有，这样管理员可以用 root 安装的数据包，也可以由实际
/// 运行 daemon 的账户自己维护。
pub fn protected(path: &Path, max: usize, failure: RpcFailure) -> Result<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    // SAFETY: geteuid 只读取本进程的有效用户 ID。
    let owner = metadata.uid();
    let allowed = owner == 0 || owner == unsafe { libc::geteuid() };
    if !metadata.is_file()
        || !allowed
        || metadata.permissions().mode() & 0o777 != 0o600
        || metadata.len() > max as u64
    {
        return Err(Error::Rpc(failure));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(Error::Rpc(failure));
    }
    Ok(bytes)
}

/// 票据文件必须恰好是 `TICKET_LEN` 字节的 0600 普通文件，且属于当前 euid。
pub fn ticket_file(path: &Path) -> Result<Ticket> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    // SAFETY: geteuid 只读取本进程的有效用户 ID。
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o777 != 0o600
        || metadata.len() != TICKET_LEN as u64
    {
        return Err(Error::Rpc(RpcFailure::UnsafeTicketFile));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(TICKET_LEN as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() != TICKET_LEN {
        return Err(Error::Rpc(RpcFailure::BadTicketLength));
    }
    Ticket::decode(&bytes)
}
#[cfg(target_os = "linux")]
/// 只接受字面地址：单播、非 unspecified、端口非零。
pub fn unicast(address: SocketAddr, loopback_only: bool) -> std::result::Result<SocketAddr, ()> {
    if !bee_core::transport::is_unicast_target(address)
        || (loopback_only && !address.ip().is_loopback())
    {
        return Err(());
    }
    Ok(address)
}

#[cfg(target_os = "linux")]
#[derive(PartialEq, Eq)]
pub enum BindEntry<'a> {
    Address(SocketAddr),
    Interface(&'a str),
}

#[cfg(target_os = "linux")]
pub fn bind_entry(text: &str, loopback_only: bool) -> std::result::Result<BindEntry<'_>, ()> {
    if let Ok(socket) = text.parse::<SocketAddr>() {
        return unicast(socket, loopback_only).map(BindEntry::Address);
    }
    let (name, port) = text.rsplit_once(':').ok_or(())?;
    if loopback_only
        || !(1..=15).contains(&name.len())
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        || !port.parse::<u16>().is_ok_and(|port| port != 0)
    {
        return Err(());
    }
    Ok(BindEntry::Interface(text))
}

#[cfg(target_os = "linux")]
pub const MAX_BIND: usize = 4;
#[cfg(target_os = "linux")]
pub const MAX_ENDPOINTS: usize = 4;

#[cfg(target_os = "linux")]
pub fn bind_addresses<'a>(
    values: impl ExactSizeIterator<Item = &'a str>,
    loopback_only: bool,
) -> std::result::Result<Vec<String>, usize> {
    if !(1..=MAX_BIND).contains(&values.len()) {
        return Err(0);
    }
    let mut entries = Vec::with_capacity(values.len());
    for (index, text) in values.enumerate() {
        let entry = bind_entry(text, loopback_only).map_err(|()| index)?;
        if entries.contains(&entry) {
            return Err(index);
        }
        entries.push(entry);
    }
    Ok(entries
        .into_iter()
        .map(|entry| match entry {
            BindEntry::Address(address) => address.to_string(),
            BindEntry::Interface(text) => text.to_owned(),
        })
        .collect())
}

/// 检查并规范化调用方给出的目录：必须是当前 euid 所有的 0700 普通目录，不是符号链接。
pub fn checked_directory(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(Error::Rpc(RpcFailure::BadOnboardingPath));
    }
    let metadata =
        fs::symlink_metadata(path).map_err(|_| Error::Rpc(RpcFailure::UnsafeStateDirectory))?;
    // SAFETY: geteuid 只读取本进程的有效用户 ID。
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o777 != 0o700
    {
        return Err(Error::Rpc(RpcFailure::UnsafeStateDirectory));
    }
    fs::canonicalize(path).map_err(|_| Error::Rpc(RpcFailure::UnsafeStateDirectory))
}

/// 校验 `--config-output` 的显式路径：书写即规范的绝对路径，文件名可用，直属目录是当前 euid
/// 所有的真实目录且无组和其他访问。
///
/// 只做检查：不创建父链、不修改目录权限，也不跟随最终目录或文件的符号链接。路径必须已经
/// 是规范写法，因此这里不回退到 `canonicalize`，不把符号链接解析成别的目录。
///
/// 目标已存在时只能是普通文件：后面的新建与改写都用 `O_NOFOLLOW` 打开，这里提前给它一个
/// 确定的错误码，不让符号链接或目录走成一次普通的 IO 失败。
#[cfg(target_os = "linux")]
pub fn checked_config_output(path: &Path) -> Result<()> {
    // 规范写法：`/` 开头、不以分隔符结尾，每段非空且不是 `.` 或 `..`；重复的分隔符同样
    // 留下空段，因此一并拒绝。
    let bytes = path.as_os_str().as_bytes();
    if !bytes.starts_with(b"/") || bytes.ends_with(b"/") {
        return Err(Error::Rpc(RpcFailure::BadConfigOutputPath));
    }
    for segment in bytes.split(|byte| *byte == b'/').skip(1) {
        if segment.is_empty() || segment == b"." || segment == b".." {
            return Err(Error::Rpc(RpcFailure::BadConfigOutputPath));
        }
    }
    // 文件名要能直接建立：`NAME_MAX` 是 255 字节，更长的名字只会得到一次 IO 错误。
    if path.file_name().is_none_or(|name| name.len() > 255) {
        return Err(Error::Rpc(RpcFailure::BadConfigOutputPath));
    }
    let parent = path
        .parent()
        .ok_or(Error::Rpc(RpcFailure::BadConfigOutputPath))?;
    let metadata = fs::symlink_metadata(parent)
        .map_err(|_| Error::Rpc(RpcFailure::UnsafeConfigOutputDirectory))?;
    // SAFETY: geteuid 只读取本进程的有效用户 ID。
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(Error::Rpc(RpcFailure::UnsafeConfigOutputDirectory));
    }
    match fs::symlink_metadata(path) {
        // 目标还不存在：首次创建由 `member join` 用 `O_EXCL` 完成。
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Ok(metadata) if metadata.file_type().is_file() => Ok(()),
        _ => Err(Error::Rpc(RpcFailure::UnsafeConfigOutputFile)),
    }
}

/// 尽力删除本次发布的文件和目录，并同步其父目录以确认清理结果。
pub(crate) fn remove_and_sync(files: &[&Path], dirs: &[&Path]) -> std::io::Result<()> {
    let mut failure = None;
    for path in files {
        if let Err(error) = remove_file_and_sync(path) {
            failure.get_or_insert(error);
        }
    }
    for path in dirs {
        if let Err(error) = remove_dir_and_sync(path) {
            failure.get_or_insert(error);
        }
    }
    failure.map_or(Ok(()), Err)
}

pub(crate) fn publish_cleanup_error(
    path: &Path,
    error: Error,
    cleanup: std::io::Result<()>,
) -> Error {
    match cleanup {
        Ok(()) => error,
        Err(cleanup) => {
            UncertainOperation::ProvisionPublish.caused_by_path_with_cleanup(path, error, cleanup)
        }
    }
}

fn parent_of(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn remove_file_and_sync(path: &Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    File::open(parent_of(path))?.sync_all()
}

fn remove_dir_and_sync(path: &Path) -> std::io::Result<()> {
    match fs::remove_dir_all(path) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    File::open(parent_of(path))?.sync_all()
}

pub(crate) fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or(Error::Rpc(RpcFailure::BadOnboardingPath))?;
    let temporary = parent.join(format!(
        ".bee-join-file-{}",
        hex(&bee_core::random::<16>()?)
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        let from = CString::new(temporary.as_os_str().as_bytes())
            .map_err(|_| Error::Rpc(RpcFailure::BadOnboardingPath))?;
        let to = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| Error::Rpc(RpcFailure::BadOnboardingPath))?;
        bee_platform::fs::rename_noreplace(libc::AT_FDCWD, &from, libc::AT_FDCWD, &to)?;
        if let Err(error) = File::open(parent).and_then(|dir| dir.sync_all()) {
            match remove_and_sync(&[path], &[]) {
                Ok(()) => return Err(error.into()),
                Err(cleanup) => {
                    return Err(UncertainOperation::ProvisionPublish
                        .caused_by_path_with_cleanup(path, error, cleanup));
                }
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}
