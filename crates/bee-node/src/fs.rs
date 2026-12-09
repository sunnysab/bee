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
    // SAFETY: both NUL-terminated paths remain live for the call, which writes no pointers.
    // Calling the syscall directly avoids a dependency on glibc's renameat2 symbol.
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2 as libc::c_long,
            olddirfd as libc::c_long,
            oldpath.as_ptr(),
            newdirfd as libc::c_long,
            newpath.as_ptr(),
            libc::RENAME_NOREPLACE as libc::c_long,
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

/// 读取当前用户所有、组和其他用户无权访问的普通文件，结果不超过 `max` 字节。
#[cfg(target_os = "linux")]
pub(crate) fn protected(path: &std::path::Path, max: usize) -> bee_core::Result<Vec<u8>> {
    use bee_core::Error;
    use std::{
        fs::OpenOptions,
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    };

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
        return Err(Error::Invalid("UNSAFE_SERVICE_CONFIG_FILE"));
    }
    let mut b = Vec::new();
    Read::by_ref(&mut f)
        .take(max as u64 + 1)
        .read_to_end(&mut b)?;
    if b.len() > max {
        return Err(Error::Invalid("BAD_SERVICE_CONFIG_OR_COMMAND"));
    }
    Ok(b)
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
            fs::remove_file(&destination).unwrap();
        }
    }
}
