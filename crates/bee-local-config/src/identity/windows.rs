//! Windows 上的受保护身份文件。
use crate::ProtectedDir;
use bee_core::{Error, Result, StoreError, identity::Identity};
use std::{ffi::OsStr, fs::File, path::Path};

fn directory_and_name(path: &Path) -> Result<(ProtectedDir, &OsStr)> {
    let parent = path
        .parent()
        .ok_or(Error::Rpc(bee_core::RpcFailure::UnsafeIdentityFile))?;
    let name = path
        .file_name()
        .ok_or(Error::Rpc(bee_core::RpcFailure::UnsafeIdentityFile))?;
    Ok((ProtectedDir::open(parent)?, name))
}

fn finish(file: &File, result: Result<Identity>) -> Result<Identity> {
    let unlocked = file.unlock();
    result.and_then(|identity| {
        unlocked?;
        Ok(identity)
    })
}

/// 在受保护目录中新建身份；已有文件保持原样。
pub fn create(path: &Path) -> Result<Identity> {
    let (directory, name) = directory_and_name(path)?;
    let nonce: [u8; 16] = bee_core::random()?;
    let staging = format!("bee-identity-{:032x}.staging", u128::from_be_bytes(nonce));
    let mut file = directory.create_staging_file(OsStr::new(&staging))?;
    let result = (|| {
        let identity = Identity::generate()?;
        identity.write_private(&mut file)?;
        directory.publish_file(&file, name)?;
        Ok(identity)
    })();
    if result.is_err() {
        // 普通失败时清空暂存文件，避免留下可用的私钥。
        file.set_len(0)?;
        file.sync_all()?;
    }
    result
}

/// 打开已有身份；缺失或损坏的文件不会自动替换。
pub fn load(path: &Path) -> Result<Identity> {
    let (directory, name) = directory_and_name(path)?;
    let mut file = directory.open_file(name, false)?;
    file.try_lock()
        .map_err(|_| Error::Store(StoreError::IdentityFileLocked))?;
    let result = (|| {
        if file.metadata()?.len() != 132 {
            return Err(Error::Store(StoreError::BadIdentityLength));
        }
        Identity::read_private(&mut file)
    })();
    finish(&file, result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_is_created_once_and_reopened_from_protected_directory() {
        let nonce = u64::from_be_bytes(bee_core::random().unwrap());
        let path = std::env::current_dir()
            .unwrap()
            .join(format!("bee-identity-test-{nonce:x}"));
        let directory = ProtectedDir::create(&path).unwrap();
        let identity_path = path.join("identity");
        assert!(load(&identity_path).is_err());
        let identity = create(&identity_path).unwrap();
        assert!(create(&identity_path).is_err());
        for entry in std::fs::read_dir(&path).unwrap() {
            let entry = entry.unwrap();
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with("bee-identity-")
            {
                assert_eq!(entry.metadata().unwrap().len(), 0);
            }
        }
        assert_eq!(load(&identity_path).unwrap().id(), identity.id());
        let file = directory.open_file(OsStr::new("identity"), false).unwrap();
        file.try_lock().unwrap();
        assert!(matches!(
            load(&identity_path),
            Err(Error::Store(StoreError::IdentityFileLocked))
        ));
        drop(file);
        assert_eq!(load(&identity_path).unwrap().id(), identity.id());
        drop(directory);
        std::fs::remove_dir_all(path).unwrap();
    }
}
