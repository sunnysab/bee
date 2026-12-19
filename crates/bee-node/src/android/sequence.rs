//! Fail-closed first initialization of Android's persistent sequence journal.
use bee_core::{Error, NetworkId, NodeId, Result};
use bee_local_config::journal::Journal;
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
        return Err(Error::Store(bee_core::StoreError::UnsafeSequenceJournal));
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
    use crate::test_support::TempDir;

    #[test]
    fn restart_preserves_sequence_and_missing_journal_never_reinitializes() {
        let directory = TempDir::new("bee-android-sequence");
        let mut journal = open(directory.path(), [1; 6], [2; 32], true).unwrap();
        assert_eq!(journal.reserve(5).unwrap(), 1..6);
        drop(journal);
        let mut journal = open(directory.path(), [1; 6], [2; 32], true).unwrap();
        assert_eq!(journal.reserve(5).unwrap(), 6..11);
        drop(journal);
        std::fs::remove_file(directory.path().join("android.sequence")).unwrap();
        for _ in 0..2 {
            assert!(matches!(
                open(directory.path(), [1; 6], [2; 32], true),
                Err(Error::Store(bee_core::StoreError::SequenceJournalRequired))
            ));
            assert!(!directory.path().join("android.sequence").exists());
        }
    }

    #[test]
    fn marker_without_journal_fails_closed_after_interrupted_initialization() {
        let directory = TempDir::new("bee-android-sequence");
        assert!(matches!(
            open(directory.path(), [1; 6], [2; 32], false),
            Err(Error::Store(bee_core::StoreError::SequenceJournalRequired))
        ));
        assert!(matches!(
            open(directory.path(), [1; 6], [2; 32], true),
            Err(Error::Store(bee_core::StoreError::SequenceJournalRequired))
        ));
    }
}
