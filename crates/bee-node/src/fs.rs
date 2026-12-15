//! Linux filesystem operations shared by the node and CLI.
use std::{ffi::CStr, io};

/// Atomically renames a path without replacing an existing destination.
///
/// Relative paths are resolved against their corresponding directory descriptors; use
/// `libc::AT_FDCWD` to resolve them against the current working directory.
pub fn rename_noreplace(
    olddirfd: libc::c_int,
    oldpath: &CStr,
    newdirfd: libc::c_int,
    newpath: &CStr,
) -> io::Result<()> {
    rename_at(olddirfd, oldpath, newdirfd, newpath, libc::RENAME_NOREPLACE)
}

/// 原子交换两个已存在的目录项，保留两侧内容。
pub fn rename_exchange(
    olddirfd: libc::c_int,
    oldpath: &CStr,
    newdirfd: libc::c_int,
    newpath: &CStr,
) -> io::Result<()> {
    rename_at(olddirfd, oldpath, newdirfd, newpath, libc::RENAME_EXCHANGE)
}

fn rename_at(
    olddirfd: libc::c_int,
    oldpath: &CStr,
    newdirfd: libc::c_int,
    newpath: &CStr,
    flags: libc::c_uint,
) -> io::Result<()> {
    // 部分 libc 没有导出 renameat2，直接调用 Linux 系统调用。
    // SAFETY: 两个路径都以 NUL 结尾，内核只在本次调用期间读取它们。
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2 as libc::c_long,
            olddirfd as libc::c_long,
            oldpath.as_ptr(),
            newdirfd as libc::c_long,
            newpath.as_ptr(),
            flags as libc::c_long,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn slot_checksum(domain: &[u8], prefix: &[u8], bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};

    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(prefix);
    hash.update(bytes);
    hash.finalize().into()
}

#[cfg(target_os = "linux")]
pub(crate) fn read_protected(path: &std::path::Path, max: usize) -> bee_core::Result<Vec<u8>> {
    bee_local_config::protected(path, max).map_err(|error| match error {
        bee_local_config::ConfigError::Invalid(code) => bee_core::Error::Invalid(code),
        bee_local_config::ConfigError::Io(error) => bee_core::Error::Io(error),
    })
}

#[cfg(test)]
mod tests {
    use super::rename_noreplace;
    use std::{
        ffi::CString,
        fs::{self, File},
        os::{fd::AsRawFd, unix::ffi::OsStrExt},
        path::PathBuf,
    };

    struct TempDir(PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn rename_noreplace_publishes_and_preserves_existing_destination() {
        let path = std::env::temp_dir().join(format!(
            "bee-rename-noreplace-{}-{:x}",
            std::process::id(),
            u64::from_be_bytes(bee_core::random().unwrap()),
        ));
        fs::create_dir(&path).unwrap();
        let directory = TempDir(path);
        let dir = File::open(&directory.0).unwrap();

        for dirfd in [libc::AT_FDCWD, dir.as_raw_fd()] {
            let source = directory.0.join("source");
            let destination = directory.0.join("destination");
            let (oldpath, newpath) = if dirfd == libc::AT_FDCWD {
                (
                    CString::new(source.as_os_str().as_bytes()).unwrap(),
                    CString::new(destination.as_os_str().as_bytes()).unwrap(),
                )
            } else {
                (
                    CString::new("source").unwrap(),
                    CString::new("destination").unwrap(),
                )
            };

            fs::write(&source, b"published").unwrap();
            rename_noreplace(dirfd, &oldpath, dirfd, &newpath).unwrap();
            assert!(!source.exists());
            assert_eq!(fs::read(&destination).unwrap(), b"published");

            fs::write(&source, b"replacement").unwrap();
            let error = rename_noreplace(dirfd, &oldpath, dirfd, &newpath).unwrap_err();
            assert_eq!(error.raw_os_error(), Some(libc::EEXIST));
            assert_eq!(fs::read(&source).unwrap(), b"replacement");
            assert_eq!(fs::read(&destination).unwrap(), b"published");
            super::rename_exchange(dirfd, &oldpath, dirfd, &newpath).unwrap();
            assert_eq!(fs::read(&source).unwrap(), b"published");
            assert_eq!(fs::read(&destination).unwrap(), b"replacement");
            fs::remove_file(&destination).unwrap();
        }
    }
}
