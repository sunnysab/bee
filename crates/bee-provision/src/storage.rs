//! 离线材料的受保护读取和无覆盖发布。
use bee_core::{Error, Result, UncertainOperation};
use bee_node::management_rpc::hex;
use std::{
    ffi::CString,
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::Path,
};

fn bad() -> Error {
    Error::Invalid("BAD_PROVISION_CONFIG")
}

pub fn read_protected(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    // SAFETY: geteuid 仅读取进程有效用户 ID。
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o777 != 0o600
        || metadata.len() > limit as u64
    {
        return Err(Error::Invalid("UNSAFE_PROVISION_CONFIG_FILE"));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(bad());
    }
    Ok(bytes)
}

/// 在目标目录原子发布新文件，拒绝覆盖并发创建的同名文件。
pub fn publish(path: &Path, bytes: &[u8]) -> Result<()> {
    publish_new(path, bytes, "bee-provision")
}

pub(crate) fn publish_new(path: &Path, bytes: &[u8], prefix: &str) -> Result<()> {
    let leaf = path
        .as_os_str()
        .as_bytes()
        .rsplit(|byte| *byte == b'/')
        .next()
        .filter(|leaf| !leaf.is_empty() && *leaf != b"." && *leaf != b"..")
        .ok_or_else(bad)?;
    let parent = std::fs::canonicalize(path.parent().ok_or_else(bad)?)?;
    let destination = parent.join(std::ffi::OsStr::from_bytes(leaf));
    match std::fs::symlink_metadata(&destination) {
        Ok(_) => {
            return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists).into());
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let temporary = parent.join(format!(
        ".{prefix}-{}-{}",
        std::process::id(),
        hex(&bee_core::random::<16>()?),
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temporary)?;
    let mut published = false;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        let source = CString::new(temporary.as_os_str().as_bytes()).map_err(|_| bad())?;
        let target = CString::new(destination.as_os_str().as_bytes()).map_err(|_| bad())?;
        bee_platform::fs::rename_noreplace(libc::AT_FDCWD, &source, libc::AT_FDCWD, &target)?;
        published = true;
        if let Err(error) = File::open(&parent).and_then(|directory| directory.sync_all()) {
            return Err(UncertainOperation::ProvisionPublish.caused_by_path(&parent, error));
        }
        Ok(())
    })();
    if !published {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}
