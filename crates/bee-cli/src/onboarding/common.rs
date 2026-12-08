use bee_core::{
    Error, Result,
    membership::{TICKET_LEN, Ticket},
};
use std::{
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
#[cfg(target_os = "linux")]
use std::{io::ErrorKind, os::unix::ffi::OsStrExt};
/// 由 `packaging/systemd/bee.service` 的 `RuntimeDirectory=bee/home` 提供的固定路径。
#[cfg(target_os = "linux")]
pub(crate) const CONTROL_SOCKET: &str = "/run/bee/home/member.sock";
/// 成员配置读取与备份的上限；超过即拒绝，不把整份文件读进内存。
pub(crate) const MAX_MEMBER_CONFIG: usize = 64 * 1024;
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn decode(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    let mut bytes = [0; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}

pub(crate) fn wall() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid("CLOCK"))?
        .as_secs())
}

pub(crate) fn path_text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}
/// 读取一份写者独占的 TOML 文档：0600、不跟随符号链接、长度有界。
///
/// 网络配置允许 root 或当前 euid 持有，这样管理员可以用 root 安装的数据包，也可以由实际
/// 运行 daemon 的账户自己维护。
pub(crate) fn protected(path: &Path, max: usize, code: &'static str) -> Result<Vec<u8>> {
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
        return Err(Error::Invalid(code));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(Error::Invalid(code));
    }
    Ok(bytes)
}

/// 票据文件必须恰好是 `TICKET_LEN` 字节的 0600 普通文件，且属于当前 euid。
pub(crate) fn ticket_file(path: &Path) -> Result<Ticket> {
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
        return Err(Error::Invalid("UNSAFE_TICKET_FILE"));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(TICKET_LEN as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() != TICKET_LEN {
        return Err(Error::Invalid("BAD_TICKET_LENGTH"));
    }
    Ticket::decode(&bytes)
}
/// 检查并规范化调用方给出的目录：必须是当前 euid 所有的 0700 普通目录，不是符号链接。
pub(crate) fn checked_directory(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(Error::Invalid("BAD_ONBOARDING_PATH"));
    }
    let metadata =
        fs::symlink_metadata(path).map_err(|_| Error::Invalid("UNSAFE_STATE_DIRECTORY"))?;
    // SAFETY: geteuid 只读取本进程的有效用户 ID。
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o777 != 0o700
    {
        return Err(Error::Invalid("UNSAFE_STATE_DIRECTORY"));
    }
    fs::canonicalize(path).map_err(|_| Error::Invalid("UNSAFE_STATE_DIRECTORY"))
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
pub(crate) fn checked_config_output(path: &Path) -> Result<()> {
    // 规范写法：`/` 开头、不以分隔符结尾，每段非空且不是 `.` 或 `..`；重复的分隔符同样
    // 留下空段，因此一并拒绝。
    let bytes = path.as_os_str().as_bytes();
    if !bytes.starts_with(b"/") || bytes.ends_with(b"/") {
        return Err(Error::Invalid("BAD_CONFIG_OUTPUT_PATH"));
    }
    for segment in bytes.split(|byte| *byte == b'/').skip(1) {
        if segment.is_empty() || segment == b"." || segment == b".." {
            return Err(Error::Invalid("BAD_CONFIG_OUTPUT_PATH"));
        }
    }
    // 文件名要能直接建立：`NAME_MAX` 是 255 字节，更长的名字只会得到一次 IO 错误。
    if path.file_name().is_none_or(|name| name.len() > 255) {
        return Err(Error::Invalid("BAD_CONFIG_OUTPUT_PATH"));
    }
    let parent = path
        .parent()
        .ok_or(Error::Invalid("BAD_CONFIG_OUTPUT_PATH"))?;
    let metadata = fs::symlink_metadata(parent)
        .map_err(|_| Error::Invalid("UNSAFE_CONFIG_OUTPUT_DIRECTORY"))?;
    // SAFETY: geteuid 只读取本进程的有效用户 ID。
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(Error::Invalid("UNSAFE_CONFIG_OUTPUT_DIRECTORY"));
    }
    match fs::symlink_metadata(path) {
        // 目标还不存在：首次创建由 `member join` 用 `O_EXCL` 完成。
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Ok(metadata) if metadata.file_type().is_file() => Ok(()),
        _ => Err(Error::Invalid("UNSAFE_CONFIG_OUTPUT_FILE")),
    }
}
