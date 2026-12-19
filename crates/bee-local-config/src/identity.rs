//! Explicit protected identity files. Loading never silently creates or replaces a key.
use bee_core::{Error, Result, StoreError, UncertainOperation, identity::Identity};
use std::{
    fs::{File, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};
fn check(file: &File) -> Result<()> {
    let metadata = file.metadata()?;
    // SAFETY: geteuid returns this process's uid and has no pointer arguments.
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(Error::Rpc(bee_core::RpcFailure::UnsafeIdentityFile));
    }
    Ok(())
}
fn finish(file: &File, result: Result<Identity>) -> Result<Identity> {
    // Closing the caller's descriptor alone does not release a lock inherited across fork.
    let unlocked = file.unlock();
    result.and_then(|identity| {
        unlocked?;
        Ok(identity)
    })
}
/// Creates exactly one new identity in a caller-owned directory; existing files are never replaced.
pub fn create(path: &Path) -> Result<Identity> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    file.try_lock()
        .map_err(|_| Error::Store(StoreError::IdentityFileLocked))?;
    let result = (|| {
        check(&file)?;
        let identity = Identity::generate()?;
        identity.write_private(&mut file)?;
        file.sync_all()?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        if let Err(error) = File::open(parent).and_then(|directory| directory.sync_all()) {
            return Err(UncertainOperation::ProvisionPublish.caused_by_path(parent, error));
        }
        Ok(identity)
    })();
    finish(&file, result)
}
/// Reads a protected existing identity. No output contains its private material.
pub fn load(path: &Path) -> Result<Identity> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    file.try_lock()
        .map_err(|_| Error::Store(StoreError::IdentityFileLocked))?;
    let result = (|| {
        check(&file)?;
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
    fn a_completed_identity_operation_unlocks_even_with_an_inherited_descriptor() {
        let dir = std::env::temp_dir().join(format!(
            "bee-identity-inherited-{}-{:x}",
            std::process::id(),
            u64::from_be_bytes(bee_core::random().unwrap())
        ));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("identity");
        let identity = create(&path).unwrap();
        for successful in [false, true] {
            let file = File::open(&path).unwrap();
            file.try_lock().unwrap();
            // dup shares the open-file description exactly as a descriptor inherited by fork.
            // Keep it alive after the original descriptor closes; no process or timing race.
            let inherited = file.try_clone().unwrap();
            assert!(matches!(
                load(&path),
                Err(Error::Store(StoreError::IdentityFileLocked))
            ));
            let result = if successful {
                Ok(Identity::generate().unwrap())
            } else {
                Err(Error::Invalid("TEST_OWNED_READ_FAILURE"))
            };
            drop(file);
            assert!(matches!(
                load(&path),
                Err(Error::Store(StoreError::IdentityFileLocked))
            ));
            let completed = finish(&inherited, result);
            assert_eq!(completed.is_ok(), successful);
            assert_eq!(load(&path).unwrap().id(), identity.id());
            drop(inherited);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn creation_is_explicit_and_reopening_keeps_identity_without_unsafe_file_fallbacks() {
        let dir = std::env::temp_dir().join(format!(
            "bee-identity-{}-{:x}",
            std::process::id(),
            u64::from_be_bytes(bee_core::random().unwrap())
        ));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("identity");
        assert!(load(&path).is_err());
        let id = create(&path).unwrap().id();
        assert!(create(&path).is_err());
        assert_eq!(load(&path).unwrap().id(), id);
        let fifo = dir.join("fifo");
        let fifo_name = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: fifo_name is a live NUL-terminated path inside the test-owned directory.
        assert_eq!(unsafe { libc::mkfifo(fifo_name.as_ptr(), 0o600) }, 0);
        std::fs::set_permissions(&fifo, std::fs::Permissions::from_mode(0o600)).unwrap();
        let started = std::time::Instant::now();
        assert!(load(&fifo).is_err());
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        assert_eq!(load(&path).unwrap().id(), id);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 132);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let held = File::open(&path).unwrap();
        held.try_lock().unwrap();
        assert!(load(&path).is_err());
        drop(held);
        let link = dir.join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(load(&link).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load(&path).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[4] ^= 1;
        std::fs::write(&path, &bytes).unwrap();
        bytes.fill(0);
        assert!(load(&path).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
