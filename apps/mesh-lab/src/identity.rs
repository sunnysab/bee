//! Explicit protected identity files. Loading never silently creates or replaces a key.
use mesh_core::{Error, Result, identity::Identity};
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
        return Err(Error::Invalid("UNSAFE_IDENTITY_FILE"));
    }
    Ok(())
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
        .map_err(|_| Error::Invalid("IDENTITY_FILE_LOCKED"))?;
    check(&file)?;
    let identity = Identity::generate()?;
    identity.write_private(&mut file)?;
    file.sync_all()?;
    File::open(
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?
    .sync_all()?;
    Ok(identity)
}
/// Reads a protected existing identity. No output contains its private material.
pub fn load(path: &Path) -> Result<Identity> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    file.try_lock()
        .map_err(|_| Error::Invalid("IDENTITY_FILE_LOCKED"))?;
    check(&file)?;
    if file.metadata()?.len() != 132 {
        return Err(Error::Invalid("BAD_IDENTITY_LENGTH"));
    }
    Identity::read_private(&mut file)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn creation_is_explicit_and_reopening_keeps_identity_without_unsafe_file_fallbacks() {
        let dir = std::env::temp_dir().join(format!(
            "bee-m5-identity-{}-{:x}",
            std::process::id(),
            u64::from_be_bytes(mesh_core::random().unwrap())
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
