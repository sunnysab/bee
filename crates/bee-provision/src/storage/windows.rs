//! Windows 用已核验的私有目录句柄读取和发布离线材料。
use bee_core::encoding::hex;
use bee_core::{Error, Result, RpcFailure};
use bee_local_config::ProtectedDir;
use std::{
    ffi::OsStr,
    io::{Read, Write},
    path::Path,
};

fn bad() -> Error {
    Error::Rpc(RpcFailure::BadProvisionConfig)
}

fn unsafe_file() -> Error {
    Error::Rpc(RpcFailure::UnsafeProvisionConfigFile)
}

fn protected_error(error: std::io::Error) -> Error {
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        unsafe_file()
    } else {
        error.into()
    }
}

pub fn read_protected(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let parent = path.parent().ok_or_else(unsafe_file)?;
    let name = path.file_name().ok_or_else(unsafe_file)?;
    let directory = ProtectedDir::open(parent).map_err(protected_error)?;
    let mut file = directory.open_file(name, false).map_err(protected_error)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > limit as u64 {
        return Err(unsafe_file());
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

pub(crate) fn publish_new(path: &Path, bytes: &[u8], prefix: &str) -> Result<()> {
    let Some(name) = path.file_name() else {
        return Err(bad());
    };
    if name.is_empty() || name == "." || name == ".." {
        return Err(bad());
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let directory = ProtectedDir::open(parent).map_err(protected_error)?;
    match std::fs::symlink_metadata(path) {
        Ok(_) => {
            return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists).into());
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let staging = format!(
        ".{prefix}-{}-{}",
        std::process::id(),
        hex(&bee_core::random::<16>()?)
    );
    let staging_path = parent.join(&staging);
    let mut file = directory
        .create_staging_file(OsStr::new(&staging))
        .map_err(protected_error)?;
    let mut published = false;
    let result: Result<()> = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        directory.publish_file(&file, name)?;
        published = true;
        Ok(())
    })();
    drop(file);
    if !published {
        let _ = std::fs::remove_file(&staging_path);
    }
    result
}
