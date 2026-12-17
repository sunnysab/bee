#[cfg(any(target_os = "linux", target_os = "android"))]
use std::fs::File;
use std::io;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::{
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{ProtectedDir, open_readonly, protected};

/// 受保护文件的读取错误，保留原来的错误码和 I/O 错误。
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{0}")]
    Invalid(&'static str),
    #[error("I/O: {0}")]
    Io(#[from] io::Error),
}

#[cfg(target_os = "linux")]
impl From<ConfigError> for bee_core::Error {
    fn from(error: ConfigError) -> Self {
        match error {
            ConfigError::Invalid(code) => Self::Invalid(code),
            ConfigError::Io(error) => Self::Io(error),
        }
    }
}

/// 读取当前用户所有、组和其他用户无权访问的普通文件，结果不超过 `max` 字节。
#[cfg(target_os = "linux")]
pub fn protected(path: &Path, max: usize) -> Result<Vec<u8>, ConfigError> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let m = f.metadata()?;
    // SAFETY: geteuid 仅返回当前进程的有效 UID。
    if !m.is_file()
        || m.uid() != unsafe { libc::geteuid() }
        || m.permissions().mode() & 0o077 != 0
        || m.len() > max as u64
    {
        return Err(ConfigError::Invalid("UNSAFE_SERVICE_CONFIG_FILE"));
    }
    let mut b = Vec::new();
    Read::by_ref(&mut f)
        .take(max as u64 + 1)
        .read_to_end(&mut b)?;
    if b.len() > max {
        return Err(ConfigError::Invalid("BAD_SERVICE_CONFIG_OR_COMMAND"));
    }
    Ok(b)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
/// 打开非符号链接普通文件，用作只读或不覆盖发布的输入。
pub fn open_readonly(path: &Path) -> Result<(File, u64), ConfigError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(ConfigError::Invalid("UNSAFE_SERVICE_CONFIG_FILE"));
    }
    Ok((file, metadata.uid() as u64))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, symlink},
        path::PathBuf,
    };

    struct TempDir(PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn protected_preserves_mode_size_and_no_follow_checks() {
        let path = std::env::temp_dir().join(format!(
            "bee-protected-{}-{:x}",
            std::process::id(),
            u64::from_be_bytes(bee_core::random().unwrap()),
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let dir = TempDir(path);
        let file = dir.0.join("file");
        fs::write(&file, b"test").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(protected(&file, 4).unwrap(), b"test");
        assert!(matches!(
            protected(&file, 3),
            Err(ConfigError::Invalid("UNSAFE_SERVICE_CONFIG_FILE"))
        ));
        let link = dir.0.join("link");
        symlink(&file, &link).unwrap();
        assert!(matches!(
            protected(&link, 4),
            Err(ConfigError::Io(error)) if error.raw_os_error() == Some(libc::ELOOP)
        ));
        for mode in [0o640, 0o644] {
            fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
            assert!(matches!(
                protected(&file, 4),
                Err(ConfigError::Invalid("UNSAFE_SERVICE_CONFIG_FILE"))
            ));
        }
    }
}
