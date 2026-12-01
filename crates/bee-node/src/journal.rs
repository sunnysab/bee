//! Bounded, locked reservation journal for persistent control/record sequences, never DATA nonces.
use bee_core::{Error, NetworkId, NodeId, Result};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    ops::Range,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

const MAGIC: &[u8; 4] = b"SEQJ";
const SERVICE_SCHEMA: u16 = 1;
const MEMBER_SCHEMA: u16 = 2;
const PREFIX: usize = 4 + 2 + 32 + 32;
const SLOT: usize = 48;
const LENGTH: usize = PREFIX + 2 * SLOT;
const MEMBER_SLOT: usize = 49;
const MEMBER_LENGTH: usize = PREFIX + 2 * MEMBER_SLOT;
const MAX_RESERVATION: u64 = 65_536;
const DOMAIN: &[u8] = b"mesh-sequence-journal-v1\0";
const MEMBER_DOMAIN: &[u8] = b"mesh-sequence-journal-v2\0";

pub struct Journal {
    file: File,
    prefix: [u8; PREFIX],
    generation: u64,
    next: u64,
    active: usize,
    poisoned: bool,
    created: bool,
    managed: Option<bool>,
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
fn member_slot(
    prefix: &[u8; PREFIX],
    generation: u64,
    next: u64,
    managed: bool,
) -> [u8; MEMBER_SLOT] {
    let mut bytes = [0; MEMBER_SLOT];
    bytes[..8].copy_from_slice(&generation.to_be_bytes());
    bytes[8..16].copy_from_slice(&next.to_be_bytes());
    bytes[16] = u8::from(managed);
    let mut hash = Sha256::new();
    hash.update(MEMBER_DOMAIN);
    hash.update(prefix);
    hash.update(&bytes[..17]);
    bytes[17..].copy_from_slice(&hash.finalize());
    bytes
}
fn decode_member(prefix: &[u8; PREFIX], bytes: &[u8]) -> Result<(u64, u64, bool)> {
    if bytes.len() != MEMBER_SLOT || bytes[16] > 1 {
        return Err(Error::Invalid("SEQUENCE_JOURNAL_CORRUPT"));
    }
    let generation = u64::from_be_bytes(bytes[..8].try_into().expect("fixed slot"));
    let next = u64::from_be_bytes(bytes[8..16].try_into().expect("fixed slot"));
    let managed = bytes[16] == 1;
    if next == 0 || member_slot(prefix, generation, next, managed) != bytes {
        return Err(Error::Invalid("SEQUENCE_JOURNAL_CORRUPT"));
    }
    Ok((generation, next, managed))
}
impl Journal {
    #[cfg(test)]
    pub(crate) fn use_read_only_descriptor_for_test(&mut self, path: &Path) {
        self.file = File::open(path).expect("test-owned journal");
    }

    /// The caller supplies an owned, trusted directory. No private key is read or stored here.
    pub fn open(path: &Path, network: NetworkId, owner: NodeId) -> Result<Self> {
        Self::open_inner(path, network, owner, true, false)
    }

    /// Opens an existing journal without initializing a missing store.
    pub(crate) fn open_existing(path: &Path, network: NetworkId, owner: NodeId) -> Result<Self> {
        Self::open_inner(path, network, owner, false, false)
    }

    /// New member journals retain management history; existing journals are never rewritten.
    pub(crate) fn open_member(
        path: &Path,
        network: NetworkId,
        owner: NodeId,
        allow_create: bool,
    ) -> Result<Self> {
        Self::open_inner(path, network, owner, allow_create, true)
    }

    fn open_inner(
        path: &Path,
        network: NetworkId,
        owner: NodeId,
        allow_create: bool,
        member: bool,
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
        if created {
            prefix[..4].copy_from_slice(MAGIC);
            let schema = if member {
                MEMBER_SCHEMA
            } else {
                SERVICE_SCHEMA
            };
            prefix[4..6].copy_from_slice(&schema.to_be_bytes());
            prefix[6..38].copy_from_slice(&network);
            prefix[38..].copy_from_slice(&owner);
            file.write_all(&prefix)?;
            if member {
                file.write_all(&member_slot(&prefix, 1, 1, false))?;
                file.write_all(&member_slot(&prefix, 0, 1, false))?;
            } else {
                file.write_all(&slot(&prefix, 1, 1))?;
                file.write_all(&slot(&prefix, 0, 1))?;
            }
            file.sync_all()?;
            File::open(
                path.parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new(".")),
            )?
            .sync_all()?;
        }
        let length = file.metadata()?.len();
        if length < PREFIX as u64 {
            return Err(Error::Invalid("SEQUENCE_JOURNAL_CORRUPT"));
        }
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut prefix)?;
        if !prefix.starts_with(MAGIC) {
            return Err(Error::Invalid("SEQUENCE_JOURNAL_FORMAT_INCOMPATIBLE"));
        }
        let (stored_member, expected_length, slot_len) =
            match u16::from_be_bytes([prefix[4], prefix[5]]) {
                SERVICE_SCHEMA => (false, LENGTH, SLOT),
                MEMBER_SCHEMA => (true, MEMBER_LENGTH, MEMBER_SLOT),
                _ => return Err(Error::Invalid("SEQUENCE_JOURNAL_FORMAT_INCOMPATIBLE")),
            };
        if length != expected_length as u64 {
            return Err(Error::Invalid("SEQUENCE_JOURNAL_CORRUPT"));
        }
        if prefix[6..38] != network || prefix[38..] != owner {
            return Err(Error::Invalid("SEQUENCE_JOURNAL_CONTEXT"));
        }
        let mut slots = [0; 2 * MEMBER_SLOT];
        let bytes = &mut slots[..2 * slot_len];
        file.read_exact(bytes)?;
        let read_slot = |bytes: &[u8]| -> Result<(u64, u64, Option<bool>)> {
            if stored_member {
                let (generation, next, managed) = decode_member(&prefix, bytes)?;
                Ok((generation, next, Some(managed)))
            } else {
                let (generation, next) = decode(&prefix, bytes)?;
                Ok((generation, next, None))
            }
        };
        let a = read_slot(&bytes[..slot_len])?;
        let b = read_slot(&bytes[slot_len..])?;
        let (active, newer, older) = if a.0 > b.0 { (0, a, b) } else { (1, b, a) };
        let initial = newer.0 == 1
            && older.0 == 0
            && newer.1 == 1
            && older.1 == 1
            && newer.2 == older.2
            && newer.2 != Some(true);
        let promotion = newer.2 == Some(true) && older.2 == Some(false);
        if older.0.checked_add(1) != Some(newer.0)
            || newer.1 < older.1
            || (older.2 == Some(true) && newer.2 != Some(true))
            || (newer.1 == older.1 && !initial && !promotion)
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
            managed: newer.2,
        })
    }
    pub(crate) fn was_created(&self) -> bool {
        self.created
    }
    pub(crate) fn is_pristine(&self) -> bool {
        self.generation == 1 && self.next == 1
    }

    pub(crate) fn management_mode(&self) -> Option<bool> {
        self.managed
    }

    /// Persist the irreversible member-mode requirement without releasing a sequence range.
    pub(crate) fn require_management(&mut self) -> Result<()> {
        if self.poisoned {
            return Err(Error::Invalid("SEQUENCE_JOURNAL_POISONED"));
        }
        match self.managed {
            None => Err(Error::Invalid("MEMBER_MODE_MIGRATION_REQUIRED")),
            Some(true) => Ok(()),
            Some(false) => self.persist(self.next, Some(true)),
        }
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
        let range = self.next..end;
        self.persist(end, self.managed)?;
        Ok(range)
    }

    /// Reserve one sequence at or beyond an independently verified committed floor.
    pub fn reserve_at_least(&mut self, floor: u64) -> Result<u64> {
        if self.poisoned {
            return Err(Error::Invalid("SEQUENCE_JOURNAL_POISONED"));
        }
        let sequence = self.next.max(floor);
        self.persist(
            sequence
                .checked_add(1)
                .ok_or(Error::Invalid("SEQUENCE_EXHAUSTED"))?,
            self.managed,
        )?;
        Ok(sequence)
    }

    fn persist(&mut self, next: u64, managed: Option<bool>) -> Result<()> {
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(Error::Invalid("SEQUENCE_EXHAUSTED"))?;
        let inactive = 1 - self.active;
        let bytes = if let Some(managed) = managed {
            member_slot(&self.prefix, generation, next, managed).to_vec()
        } else {
            slot(&self.prefix, generation, next).to_vec()
        };
        self.poisoned = true;
        self.file
            .seek(SeekFrom::Start((PREFIX + inactive * bytes.len()) as u64))?;
        self.file.write_all(&bytes)?;
        self.file.sync_all()?;
        self.generation = generation;
        self.next = next;
        self.active = inactive;
        self.managed = managed;
        self.poisoned = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Temp(std::path::PathBuf);
    impl Temp {
        fn new() -> Self {
            let id = u64::from_be_bytes(bee_core::random().unwrap());
            let p = std::env::temp_dir().join(format!("bee-journal-{}-{id:x}", std::process::id()));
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
    fn member_management_history_survives_reservations_and_every_open_entry() {
        let t = Temp::new();
        let path = t.path();
        let mut journal = Journal::open_member(&path, [1; 32], [2; 32], true).unwrap();
        assert!(journal.was_created());
        assert!(journal.is_pristine());
        assert_eq!(journal.management_mode(), Some(false));
        assert_eq!(journal.reserve(100).unwrap(), 1..101);
        journal.require_management().unwrap();
        assert_eq!(journal.management_mode(), Some(true));
        let promoted = std::fs::read(&path).unwrap();
        assert_eq!(&promoted[..6], b"SEQJ\0\x02");
        assert_eq!(promoted.len(), MEMBER_LENGTH);
        journal.require_management().unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), promoted);
        assert_eq!(journal.reserve(7).unwrap(), 101..108);
        drop(journal);
        // Generic callers must preserve an existing format rather than downgrade its history.
        let mut journal = Journal::open(&path, [1; 32], [2; 32]).unwrap();
        assert!(!journal.was_created());
        assert_eq!(journal.management_mode(), Some(true));
        assert_eq!(journal.reserve(2).unwrap(), 108..110);
        drop(journal);
        let mut journal = Journal::open_existing(&path, [1; 32], [2; 32]).unwrap();
        assert_eq!(journal.management_mode(), Some(true));
        assert_eq!(journal.reserve(1).unwrap(), 110..111);
        drop(journal);
        let journal = Journal::open_member(&path, [1; 32], [2; 32], false).unwrap();
        assert_eq!(journal.management_mode(), Some(true));
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            MEMBER_LENGTH as u64
        );
    }

    #[test]
    fn pristine_member_promotion_is_durable_without_spending_a_sequence() {
        let t = Temp::new();
        let path = t.path();
        let mut journal = Journal::open_member(&path, [1; 32], [2; 32], true).unwrap();
        journal.require_management().unwrap();
        drop(journal);
        let mut journal = Journal::open_member(&path, [1; 32], [2; 32], false).unwrap();
        assert_eq!(journal.management_mode(), Some(true));
        assert!(!journal.is_pristine());
        assert_eq!(journal.reserve(1).unwrap(), 1..2);
    }

    #[test]
    fn member_open_keeps_legacy_journals_unchanged_and_cannot_promote_them() {
        let t = Temp::new();
        let path = t.path();
        assert!(matches!(
            Journal::open_member(&path, [1; 32], [2; 32], false),
            Err(Error::Invalid("SEQUENCE_JOURNAL_REQUIRED"))
        ));
        assert!(!path.exists());
        let mut journal = Journal::open(&path, [1; 32], [2; 32]).unwrap();
        assert_eq!(journal.reserve(100).unwrap(), 1..101);
        drop(journal);
        let original = std::fs::read(&path).unwrap();
        let mut journal = Journal::open_member(&path, [1; 32], [2; 32], true).unwrap();
        assert_eq!(journal.management_mode(), None);
        assert!(!journal.was_created());
        assert!(matches!(
            journal.require_management(),
            Err(Error::Invalid("MEMBER_MODE_MIGRATION_REQUIRED"))
        ));
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert_eq!(journal.reserve(7).unwrap(), 101..108);
        drop(journal);
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(&bytes[..6], b"SEQJ\0\x01");
        assert_eq!(bytes.len(), LENGTH);
    }

    #[test]
    fn member_slots_reject_validly_checksummed_mode_and_sequence_regressions() {
        let t = Temp::new();
        let path = t.path();
        drop(Journal::open_member(&path, [1; 32], [2; 32], true).unwrap());
        let original = std::fs::read(&path).unwrap();
        let prefix: [u8; PREFIX] = original[..PREFIX].try_into().unwrap();
        // Tuples are the newer and older slot respectively. Every checksum is valid.
        for (newer, older) in [
            ((3, 12, false), (2, 11, true)),
            ((3, 11, false), (2, 11, false)),
            ((3, 11, true), (2, 11, true)),
            ((3, 10, true), (2, 11, false)),
            ((4, 12, true), (2, 11, false)),
            ((1, 1, true), (0, 1, true)),
        ] {
            let mut bytes = prefix.to_vec();
            bytes.extend(member_slot(&prefix, newer.0, newer.1, newer.2));
            bytes.extend(member_slot(&prefix, older.0, older.1, older.2));
            std::fs::write(&path, bytes).unwrap();
            assert!(matches!(
                Journal::open_member(&path, [1; 32], [2; 32], false),
                Err(Error::Invalid("SEQUENCE_JOURNAL_CORRUPT"))
            ));
        }
        // An unknown flag remains invalid even with a checksum over its exact bytes.
        let mut bytes = original.clone();
        bytes[PREFIX + 16] = 2;
        let mut hash = Sha256::new();
        hash.update(MEMBER_DOMAIN);
        hash.update(prefix);
        hash.update(&bytes[PREFIX..PREFIX + 17]);
        bytes[PREFIX + 17..PREFIX + MEMBER_SLOT].copy_from_slice(&hash.finalize());
        std::fs::write(&path, bytes).unwrap();
        assert!(matches!(
            Journal::open_member(&path, [1; 32], [2; 32], false),
            Err(Error::Invalid("SEQUENCE_JOURNAL_CORRUPT"))
        ));
        // A fresh format can be validly unmanaged; no implicit promotion occurs on open.
        std::fs::write(&path, &original).unwrap();
        let journal = Journal::open_member(&path, [1; 32], [2; 32], false).unwrap();
        assert_eq!(journal.management_mode(), Some(false));
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }

    #[test]
    fn member_slot_damage_and_format_length_mismatch_fail_closed() {
        let t = Temp::new();
        let path = t.path();
        drop(Journal::open_member(&path, [1; 32], [2; 32], true).unwrap());
        let original = std::fs::read(&path).unwrap();
        for index in [PREFIX, PREFIX + 16, PREFIX + 17, PREFIX + MEMBER_SLOT + 8] {
            let mut bytes = original.clone();
            bytes[index] ^= 1;
            std::fs::write(&path, bytes).unwrap();
            assert!(matches!(
                Journal::open_member(&path, [1; 32], [2; 32], false),
                Err(Error::Invalid("SEQUENCE_JOURNAL_CORRUPT"))
            ));
        }
        for length in [0, MEMBER_LENGTH - 1, LENGTH] {
            std::fs::write(&path, &original[..length]).unwrap();
            assert!(matches!(
                Journal::open_member(&path, [1; 32], [2; 32], false),
                Err(Error::Invalid("SEQUENCE_JOURNAL_CORRUPT"))
            ));
        }
        let mut bytes = original;
        bytes[4..6].copy_from_slice(&1u16.to_be_bytes());
        std::fs::write(&path, &bytes).unwrap();
        assert!(matches!(
            Journal::open_member(&path, [1; 32], [2; 32], false),
            Err(Error::Invalid("SEQUENCE_JOURNAL_CORRUPT"))
        ));
        for header in [b"SEQJ\0\x03", b"BAD!\0\x02"] {
            bytes[..6].copy_from_slice(header);
            std::fs::write(&path, &bytes).unwrap();
            assert!(matches!(
                Journal::open_member(&path, [1; 32], [2; 32], false),
                Err(Error::Invalid("SEQUENCE_JOURNAL_FORMAT_INCOMPATIBLE"))
            ));
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
    }

    #[test]
    fn failed_member_promotion_or_reservation_poison_the_live_journal() {
        for reserve in [false, true] {
            let t = Temp::new();
            let path = t.path();
            let mut journal = Journal::open_member(&path, [1; 32], [2; 32], true).unwrap();
            if reserve {
                journal.require_management().unwrap();
            }
            let original = std::fs::read(&path).unwrap();
            // This fixture owns the file. A real read-only descriptor causes write_all to fail,
            // without manipulating another process's FD or synthesizing a syscall result.
            journal.file = File::open(&path).unwrap();
            let result = if reserve {
                journal.reserve(1).map(|_| ())
            } else {
                journal.require_management()
            };
            assert!(matches!(result, Err(Error::Io(_))));
            assert!(matches!(
                journal.reserve(1),
                Err(Error::Invalid("SEQUENCE_JOURNAL_POISONED"))
            ));
            assert!(matches!(
                journal.require_management(),
                Err(Error::Invalid("SEQUENCE_JOURNAL_POISONED"))
            ));
            assert_eq!(std::fs::read(&path).unwrap(), original);
            drop(journal);
            let mut journal = Journal::open_member(&path, [1; 32], [2; 32], false).unwrap();
            assert_eq!(journal.management_mode(), Some(reserve));
            assert_eq!(journal.reserve(1).unwrap(), 1..2);
        }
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
