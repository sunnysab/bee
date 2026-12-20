//! Linux 和 Android 共用的原子文件操作。
use std::{ffi::CStr, io};

/// 原子改名，不覆盖已有目标。相对路径按各自的目录描述符解析。
pub fn rename_noreplace(
    olddirfd: libc::c_int,
    oldpath: &CStr,
    newdirfd: libc::c_int,
    newpath: &CStr,
) -> io::Result<()> {
    rename_at(
        olddirfd,
        oldpath,
        newdirfd,
        newpath,
        rename_flags(libc::RENAME_NOREPLACE),
    )
}

/// 原子交换两个已存在的目录项，保留两侧内容。
pub fn rename_exchange(
    olddirfd: libc::c_int,
    oldpath: &CStr,
    newdirfd: libc::c_int,
    newpath: &CStr,
) -> io::Result<()> {
    rename_at(
        olddirfd,
        oldpath,
        newdirfd,
        newpath,
        rename_flags(libc::RENAME_EXCHANGE),
    )
}

#[cfg(target_os = "android")]
fn rename_flags(flags: i32) -> libc::c_uint {
    flags as libc::c_uint
}

#[cfg(not(target_os = "android"))]
fn rename_flags(flags: libc::c_uint) -> libc::c_uint {
    flags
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
