//! Fail-closed first initialization of Android's persistent sequence journal.
use crate::journal::Journal;
use bee_core::{Error, NetworkId, NodeId, Result};
use std::{
    fs::{File, OpenOptions},
    io::ErrorKind,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

pub(super) fn open(
    directory: &Path,
    network: NetworkId,
    owner: NodeId,
    initialize: bool,
) -> Result<Journal> {
    let marker = directory.join(".initialized");
    let mut options = OpenOptions::new();
    options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let (file, created) = match options.open(&marker) {
        Ok(file) => (file, true),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => (
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(&marker)?,
            false,
        ),
        Err(error) => return Err(error.into()),
    };
    let metadata = file.metadata()?;
    // SAFETY: geteuid reads only the effective UID of this process.
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(Error::Invalid("UNSAFE_ANDROID_INITIALIZATION_MARKER"));
    }
    if created {
        // Publish the fence before creating or reserving any journal sequence. A crash
        // in between is deliberately fail-closed rather than reopening a replay window.
        file.sync_all()?;
        File::open(directory)?.sync_all()?;
    }
    let journal = directory.join("android.sequence");
    if created && initialize {
        Journal::open(&journal, network, owner)
    } else {
        Journal::open_existing(&journal, network, owner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Temp(std::path::PathBuf);
    impl Temp {
        fn new() -> Self {
            let id = u64::from_be_bytes(bee_core::random().unwrap());
            let path = std::env::temp_dir().join(format!(
                "bee-android-sequence-{}-{id:x}",
                std::process::id()
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn restart_preserves_sequence_and_missing_journal_never_reinitializes() {
        let directory = Temp::new();
        let mut journal = open(&directory.0, [1; 32], [2; 32], true).unwrap();
        assert_eq!(journal.reserve(5).unwrap(), 1..6);
        drop(journal);
        let mut journal = open(&directory.0, [1; 32], [2; 32], true).unwrap();
        assert_eq!(journal.reserve(5).unwrap(), 6..11);
        drop(journal);
        std::fs::remove_file(directory.0.join("android.sequence")).unwrap();
        for _ in 0..2 {
            assert!(matches!(
                open(&directory.0, [1; 32], [2; 32], true),
                Err(Error::Invalid("SEQUENCE_JOURNAL_REQUIRED"))
            ));
            assert!(!directory.0.join("android.sequence").exists());
        }
    }

    #[test]
    fn marker_without_journal_fails_closed_after_interrupted_initialization() {
        let directory = Temp::new();
        assert!(matches!(
            open(&directory.0, [1; 32], [2; 32], false),
            Err(Error::Invalid("SEQUENCE_JOURNAL_REQUIRED"))
        ));
        assert!(matches!(
            open(&directory.0, [1; 32], [2; 32], true),
            Err(Error::Invalid("SEQUENCE_JOURNAL_REQUIRED"))
        ));
    }
}
