//! Bounded, locked reservation journal for persistent control/record sequences, never DATA nonces.
use mesh_core::{Error, NetworkId, NodeId, Result};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    ops::Range,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

const PREFIX: usize = 68;
const SLOT: usize = 48;
const LENGTH: usize = PREFIX + 2 * SLOT;
const MAX_RESERVATION: u64 = 65_536;
const DOMAIN: &[u8] = b"mesh-sequence-journal-v1\0";

pub struct Journal {
    file: File,
    prefix: [u8; PREFIX],
    generation: u64,
    next: u64,
    active: usize,
    poisoned: bool,
    created: bool,
}
fn slot(prefix: &[u8; PREFIX], generation: u64, next: u64) -> [u8; SLOT] {
    let mut bytes = [0; SLOT];
    bytes[..8].copy_from_slice(&generation.to_be_bytes());
    bytes[8..16].copy_from_slice(&next.to_be_bytes());
    let mut hash = Sha256::new();
    hash.update(DOMAIN);
    hash.update(prefix);
    hash.update(&bytes[..16]);
    bytes[16..].copy_from_slice(&hash.finalize());
    bytes
}
fn decode(prefix: &[u8; PREFIX], bytes: &[u8]) -> Result<(u64, u64)> {
    let generation = u64::from_be_bytes(bytes[..8].try_into().expect("fixed slot"));
    let next = u64::from_be_bytes(bytes[8..16].try_into().expect("fixed slot"));
    if next == 0 || slot(prefix, generation, next) != bytes {
        return Err(Error::Invalid("SEQUENCE_JOURNAL_CORRUPT"));
    }
    Ok((generation, next))
}
impl Journal {
    /// The caller supplies an owned, trusted directory. No private key is read or stored here.
    pub fn open(path: &Path, network: NetworkId, owner: NodeId) -> Result<Self> {
        Self::open_inner(path, network, owner, true)
    }

    /// Opens an existing journal without initializing a missing store.
    pub(crate) fn open_existing(path: &Path, network: NetworkId, owner: NodeId) -> Result<Self> {
        Self::open_inner(path, network, owner, false)
    }

    fn open_inner(
        path: &Path,
        network: NetworkId,
        owner: NodeId,
        allow_create: bool,
    ) -> Result<Self> {
        if network == [0; 32] || owner == [0; 32] {
            return Err(Error::Invalid("BAD_SEQUENCE_CONTEXT"));
        }
        let options = || {
            let mut o = OpenOptions::new();
            o.read(true)
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
            o
        };
        let (mut file, created) = if allow_create {
            match options().create_new(true).open(path) {
                Ok(file) => (file, true),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    (options().open(path)?, false)
                }
                Err(error) => return Err(error.into()),
            }
        } else {
            match options().open(path) {
                Ok(file) => (file, false),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Err(Error::Invalid("SEQUENCE_JOURNAL_REQUIRED"));
                }
                Err(error) => return Err(error.into()),
            }
        };
        file.try_lock()
            .map_err(|_| Error::Invalid("SEQUENCE_JOURNAL_LOCKED"))?;
        let metadata = file.metadata()?;
        // SAFETY: geteuid has no arguments and only returns the current effective uid.
        let uid = unsafe { libc::geteuid() };
        if !metadata.is_file()
            || metadata.uid() != uid
            || metadata.permissions().mode() & 0o077 != 0
        {
            return Err(Error::Invalid("UNSAFE_SEQUENCE_JOURNAL"));
        }
        let mut prefix = [0; PREFIX];
        prefix[..4].copy_from_slice(b"MSQ1");
        prefix[4..36].copy_from_slice(&network);
        prefix[36..].copy_from_slice(&owner);
        if created {
            file.write_all(&prefix)?;
            file.write_all(&slot(&prefix, 1, 1))?;
            file.write_all(&slot(&prefix, 0, 1))?;
            file.sync_all()?;
            File::open(
                path.parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new(".")),
            )?
            .sync_all()?;
        }
        if file.metadata()?.len() != LENGTH as u64 {
            return Err(Error::Invalid("SEQUENCE_JOURNAL_CORRUPT"));
        }
        let mut bytes = [0; LENGTH];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut bytes)?;
        if bytes[..PREFIX] != prefix {
            return Err(Error::Invalid("SEQUENCE_JOURNAL_CONTEXT"));
        }
        let a = decode(&prefix, &bytes[PREFIX..PREFIX + SLOT])?;
        let b = decode(&prefix, &bytes[PREFIX + SLOT..])?;
        let (active, newer, older) = if a.0 > b.0 { (0, a, b) } else { (1, b, a) };
        if older.0.checked_add(1) != Some(newer.0)
            || newer.1 < older.1
            || (newer.1 == older.1 && (newer, older) != ((1, 1), (0, 1)))
        {
            return Err(Error::Invalid("SEQUENCE_JOURNAL_CORRUPT"));
        }
        Ok(Self {
            file,
            prefix,
            generation: newer.0,
            next: newer.1,
            active,
            poisoned: false,
            created,
        })
    }
    pub(crate) fn was_created(&self) -> bool {
        self.created
    }
    pub(crate) fn is_pristine(&self) -> bool {
        self.generation == 1 && self.next == 1
    }

    /// Persists a new upper bound before releasing the range. Failed/unused leases never rewind.
    pub fn reserve(&mut self, count: u64) -> Result<Range<u64>> {
        if self.poisoned {
            return Err(Error::Invalid("SEQUENCE_JOURNAL_POISONED"));
        }
        if count == 0 || count > MAX_RESERVATION {
            return Err(Error::Invalid("BAD_SEQUENCE_RESERVATION"));
        }
        let end = self
            .next
            .checked_add(count)
            .ok_or(Error::Invalid("SEQUENCE_EXHAUSTED"))?;
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(Error::Invalid("SEQUENCE_EXHAUSTED"))?;
        let inactive = 1 - self.active;
        let bytes = slot(&self.prefix, generation, end);
        self.poisoned = true;
        self.file
            .seek(SeekFrom::Start((PREFIX + inactive * SLOT) as u64))?;
        self.file.write_all(&bytes)?;
        self.file.sync_all()?;
        let range = self.next..end;
        self.generation = generation;
        self.next = end;
        self.active = inactive;
        self.poisoned = false;
        Ok(range)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Temp(std::path::PathBuf);
    impl Temp {
        fn new() -> Self {
            let id = u64::from_be_bytes(mesh_core::random().unwrap());
            let p =
                std::env::temp_dir().join(format!("bee-m5-journal-{}-{id:x}", std::process::id()));
            std::fs::create_dir(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> std::path::PathBuf {
            self.0.join("sequence")
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
    #[test]
    fn open_existing_requires_a_journal_without_creating_it() {
        let t = Temp::new();
        let path = t.path();
        assert!(matches!(
            Journal::open_existing(&path, [1; 32], [2; 32]),
            Err(Error::Invalid("SEQUENCE_JOURNAL_REQUIRED"))
        ));
        assert_eq!(
            std::fs::symlink_metadata(&path).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
    }
    #[test]
    fn open_existing_preserves_a_pristine_journal() {
        let t = Temp::new();
        let path = t.path();
        let journal = Journal::open(&path, [1; 32], [2; 32]).unwrap();
        assert!(journal.was_created());
        assert!(journal.is_pristine());
        drop(journal);
        let original = std::fs::read(&path).unwrap();
        let journal = Journal::open_existing(&path, [1; 32], [2; 32]).unwrap();
        assert!(!journal.was_created());
        assert!(journal.is_pristine());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        drop(journal);
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }
    #[test]
    fn open_existing_burns_previously_reserved_ranges() {
        let t = Temp::new();
        let path = t.path();
        let mut journal = Journal::open(&path, [1; 32], [2; 32]).unwrap();
        assert_eq!(journal.reserve(100).unwrap(), 1..101);
        drop(journal);
        let mut journal = Journal::open_existing(&path, [1; 32], [2; 32]).unwrap();
        assert!(!journal.was_created());
        assert!(!journal.is_pristine());
        assert_eq!(journal.reserve(7).unwrap(), 101..108);
        drop(journal);
        let mut journal = Journal::open_existing(&path, [1; 32], [2; 32]).unwrap();
        assert_eq!(journal.reserve(2).unwrap(), 108..110);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), LENGTH as u64);
    }
    #[test]
    fn open_existing_preserves_lock_context_and_file_safety_errors() {
        let t = Temp::new();
        let path = t.path();
        let journal = Journal::open(&path, [1; 32], [2; 32]).unwrap();
        assert!(matches!(
            Journal::open_existing(&path, [1; 32], [2; 32]),
            Err(Error::Invalid("SEQUENCE_JOURNAL_LOCKED"))
        ));
        drop(journal);
        assert!(matches!(
            Journal::open_existing(&path, [3; 32], [2; 32]),
            Err(Error::Invalid("SEQUENCE_JOURNAL_CONTEXT"))
        ));
        let link = t.0.join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        let original_error = Journal::open(&link, [1; 32], [2; 32]).err().unwrap();
        let existing_error = Journal::open_existing(&link, [1; 32], [2; 32])
            .err()
            .unwrap();
        assert!(!matches!(
            existing_error,
            Error::Invalid("SEQUENCE_JOURNAL_REQUIRED")
        ));
        assert_eq!(existing_error.to_string(), original_error.to_string());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            Journal::open_existing(&path, [1; 32], [2; 32]),
            Err(Error::Invalid("UNSAFE_SEQUENCE_JOURNAL"))
        ));
    }
    #[test]
    fn reopen_burns_reserved_ranges_and_has_a_fixed_size() {
        let t = Temp::new();
        let path = t.path();
        let mut j = Journal::open(&path, [1; 32], [2; 32]).unwrap();
        assert_eq!(j.reserve(100).unwrap(), 1..101);
        assert_eq!(j.reserve(7).unwrap(), 101..108);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), LENGTH as u64);
        drop(j);
        let mut next = Journal::open(&path, [1; 32], [2; 32]).unwrap();
        assert_eq!(next.reserve(2).unwrap(), 108..110);
        assert!(next.reserve(0).is_err());
        assert!(next.reserve(MAX_RESERVATION + 1).is_err());
    }
    #[test]
    fn concurrent_open_and_context_mismatch_fail_closed() {
        let t = Temp::new();
        let path = t.path();
        let held = Journal::open(&path, [1; 32], [2; 32]).unwrap();
        assert!(matches!(
            Journal::open(&path, [1; 32], [2; 32]),
            Err(Error::Invalid("SEQUENCE_JOURNAL_LOCKED"))
        ));
        drop(held);
        assert!(matches!(
            Journal::open(&path, [3; 32], [2; 32]),
            Err(Error::Invalid("SEQUENCE_JOURNAL_CONTEXT"))
        ));
        assert!(Journal::open(&path, [1; 32], [3; 32]).is_err());
    }
    #[test]
    fn any_torn_slot_or_truncation_is_rejected_not_silently_rolled_back() {
        let t = Temp::new();
        let path = t.path();
        let mut j = Journal::open(&path, [1; 32], [2; 32]).unwrap();
        j.reserve(10).unwrap();
        drop(j);
        let original = std::fs::read(&path).unwrap();
        for index in [PREFIX, PREFIX + 16, PREFIX + SLOT + 8, PREFIX + SLOT + 40] {
            let mut bad = original.clone();
            bad[index] ^= 1;
            std::fs::write(&path, bad).unwrap();
            assert!(matches!(
                Journal::open(&path, [1; 32], [2; 32]),
                Err(Error::Invalid("SEQUENCE_JOURNAL_CORRUPT"))
            ));
        }
        std::fs::write(&path, []).unwrap();
        assert!(Journal::open(&path, [1; 32], [2; 32]).is_err());
        std::fs::write(&path, &original[..LENGTH - 1]).unwrap();
        assert!(Journal::open(&path, [1; 32], [2; 32]).is_err());
    }
    #[test]
    fn symlink_and_shared_permissions_are_not_a_sequence_store() {
        let t = Temp::new();
        let path = t.path();
        let held = Journal::open(&path, [1; 32], [2; 32]).unwrap();
        drop(held);
        let link = t.0.join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(Journal::open(&link, [1; 32], [2; 32]).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            Journal::open(&path, [1; 32], [2; 32]),
            Err(Error::Invalid("UNSAFE_SEQUENCE_JOURNAL"))
        ));
    }
}
