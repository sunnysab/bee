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
pub(crate) use windows::SharedDir;
#[cfg(windows)]
pub use windows::{ProtectedDir, open_readonly, protected, service_log_dir, valid_private_path};

/// A protected file failed validation, or could not be read.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{0}")]
    Invalid(ConfigIssue),
    #[error("I/O: {0}")]
    Io(#[from] io::Error),
}

/// The path and reason for rejecting a protected configuration file.
#[derive(Debug, thiserror::Error)]
#[error("invalid protected file {path}: {reason}", path = .path.display())]
pub struct ConfigIssue {
    pub path: std::path::PathBuf,
    pub reason: &'static str,
}

impl ConfigError {
    fn invalid(path: &std::path::Path, reason: &'static str) -> Self {
        Self::Invalid(ConfigIssue {
            path: path.to_owned(),
            reason,
        })
    }
}

#[cfg(target_os = "linux")]
impl From<ConfigError> for bee_core::Error {
    fn from(error: ConfigError) -> Self {
        match error {
            ConfigError::Invalid(issue) => bee_core::DecodeError::InvalidValue {
                field: "protected file",
                reason: issue.reason,
            }
            .into(),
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
    if !m.is_file()
        || m.uid() != rustix::process::geteuid().as_raw()
        || m.permissions().mode() & 0o077 != 0
        || m.len() > max as u64
    {
        return Err(ConfigError::invalid(
            path,
            "not a protected regular file or exceeds the size limit",
        ));
    }
    let mut b = Vec::new();
    Read::by_ref(&mut f).take(max as u64 + 1).read_to_end(&mut b)?;
    if b.len() > max {
        return Err(ConfigError::invalid(path, "file exceeds the size limit"));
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
        return Err(ConfigError::invalid(path, "not a regular file"));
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
        let error = protected(&file, 3).unwrap_err();
        assert!(matches!(
            &error,
            ConfigError::Invalid(issue) if issue.path == file
                && issue.reason == "not a protected regular file or exceeds the size limit"
        ));
        let core_error = bee_core::Error::from(error);
        assert!(matches!(
            core_error,
            bee_core::Error::Decode(bee_core::DecodeError::InvalidValue {
                field: "protected file",
                reason: "not a protected regular file or exceeds the size limit",
            })
        ));
        let link = dir.0.join("link");
        symlink(&file, &link).unwrap();
        assert!(matches!(
            protected(&link, 4),
            Err(ConfigError::Io(error)) if error.raw_os_error() == Some(libc::ELOOP)
        ));
        for mode in [0o640, 0o644] {
            fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
            assert!(matches!(protected(&file, 4), Err(ConfigError::Invalid(_))));
        }
    }
}
