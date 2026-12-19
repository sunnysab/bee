//! Bounded, locked reservation journal for persistent control/record sequences, never DATA nonces.
#[cfg(any(target_os = "linux", windows))]
use crate::management_store::{Config as ManagementConfig, normalize};
use bee_core::{Error, NetworkId, NodeId, Result, StoreError};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    ops::Range,
    path::Path,
};

#[cfg(windows)]
use crate::ProtectedDir;
#[cfg(unix)]
use std::{
    fs::OpenOptions,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
};

const MAGIC: &[u8; 4] = b"SEQJ";
const SERVICE_SCHEMA: u16 = 1;
#[cfg(any(target_os = "linux", windows))]
const MEMBER_SCHEMA: u16 = 3;
const PREFIX: usize = 4 + 2 + 6 + 32;
const SLOT: usize = 48;
#[cfg(test)]
const LENGTH: usize = PREFIX + 2 * SLOT;
#[cfg(any(target_os = "linux", windows))]
const MAX_STATE_PATH: usize = 4096;
#[cfg(any(target_os = "linux", windows))]
const MEMBER_CONTEXT: usize = 32 + 8 + 16 + 2;
const MAX_RESERVATION: u64 = 65_536;
const DOMAIN: &[u8] = b"mesh-sequence-journal-v1\0";
#[cfg(any(target_os = "linux", windows))]
const MEMBER_DOMAIN: &[u8] = b"mesh-sequence-journal-v3\0";

pub struct Journal {
    file: File,
    #[cfg(windows)]
    _directory: ProtectedDir,
    prefix: Vec<u8>,
    generation: u64,
    next: u64,
    active: usize,
    poisoned: bool,
    /// 创建标记决定成员授权 floor 是否必须新建。
    #[cfg(any(test, target_os = "linux", windows))]
    created: bool,
}
fn slot(prefix: &[u8], generation: u64, next: u64) -> [u8; SLOT] {
    let mut bytes = [0; SLOT];
    bytes[..8].copy_from_slice(&generation.to_be_bytes());
    bytes[8..16].copy_from_slice(&next.to_be_bytes());
    let mut hash = Sha256::new();
    // 成员日志的前缀绑定治理状态文件；Android 只使用服务 schema。
    #[cfg(any(target_os = "linux", windows))]
    let domain = if prefix[4..6] == MEMBER_SCHEMA.to_be_bytes() {
        MEMBER_DOMAIN
    } else {
        DOMAIN
    };
    #[cfg(not(any(target_os = "linux", windows)))]
    let domain = {
        let _ = prefix;
        DOMAIN
    };
    hash.update(domain);
    hash.update(prefix);
    hash.update(&bytes[..16]);
    bytes[16..].copy_from_slice(&hash.finalize());
    bytes
}
fn decode(prefix: &[u8], bytes: &[u8]) -> Result<(u64, u64)> {
    let generation = u64::from_be_bytes(bytes[..8].try_into().expect("fixed slot"));
    let next = u64::from_be_bytes(bytes[8..16].try_into().expect("fixed slot"));
    if next == 0 || slot(prefix, generation, next) != bytes {
        return Err(Error::Store(StoreError::SequenceJournalCorrupt));
    }
    Ok((generation, next))
}
impl Journal {
    /// 唯一用它的用例绑定治理上下文，只在 Linux 上存在。
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn use_read_only_descriptor_for_test(&mut self, path: &Path) {
        self.file = File::open(path).expect("test-owned journal");
    }

    /// The caller supplies an owned, trusted directory. No private key is read or stored here.
    pub fn open(path: &Path, network: NetworkId, owner: NodeId) -> Result<Self> {
        Self::open_inner(path, network, owner, true, None)
    }

    /// Opens an existing journal without initializing a missing store.
    #[cfg(any(test, target_os = "linux", target_os = "android"))]
    pub fn open_existing(path: &Path, network: NetworkId, owner: NodeId) -> Result<Self> {
        Self::open_inner(path, network, owner, false, None)
    }

    /// Member journals bind every sequence reservation to one immutable governance context.
    ///
    /// Android 的成员日志没有可绑定的治理状态。
    #[cfg(any(target_os = "linux", windows))]
    #[cfg_attr(windows, allow(dead_code))]
    pub fn open_member(
        path: &Path,
        network: NetworkId,
        owner: NodeId,
        allow_create: bool,
        management: &ManagementConfig,
    ) -> Result<Self> {
        Self::open_inner(path, network, owner, allow_create, Some(management))
    }

    fn open_inner(
        path: &Path,
        network: NetworkId,
        owner: NodeId,
        allow_create: bool,
        #[cfg(any(target_os = "linux", windows))] management: Option<&ManagementConfig>,
        #[cfg(not(any(target_os = "linux", windows)))] management: Option<
            &std::convert::Infallible,
        >,
    ) -> Result<Self> {
        if network == [0; 6] || owner == [0; 32] {
            return Err(Error::Invalid("BAD_SEQUENCE_CONTEXT"));
        }
        #[cfg(any(target_os = "linux", windows))]
        let member = management.is_some();
        #[cfg(not(any(target_os = "linux", windows)))]
        let member = {
            let _ = management;
            false
        };
        let mut expected = Vec::with_capacity(PREFIX);
        expected.extend_from_slice(MAGIC);
        #[cfg(any(target_os = "linux", windows))]
        let schema = if member {
            MEMBER_SCHEMA
        } else {
            SERVICE_SCHEMA
        };
        #[cfg(not(any(target_os = "linux", windows)))]
        let schema = SERVICE_SCHEMA;
        expected.extend_from_slice(&schema.to_be_bytes());
        expected.extend_from_slice(&network);
        expected.extend_from_slice(&owner);
        #[cfg(any(target_os = "linux", windows))]
        if let Some(config) = management {
            let config = normalize(config)?;
            #[cfg(unix)]
            let path = {
                use std::os::unix::ffi::OsStrExt;
                config.state_file.as_os_str().as_bytes().to_vec()
            };
            #[cfg(windows)]
            let path: Vec<u8> = {
                use std::os::windows::ffi::OsStrExt;
                config
                    .state_file
                    .as_os_str()
                    .encode_wide()
                    .flat_map(u16::to_le_bytes)
                    .collect()
            };
            if path.len() > MAX_STATE_PATH {
                return Err(Error::Store(StoreError::ManagementBindingInvalid));
            }
            expected.reserve(MEMBER_CONTEXT + path.len());
            expected.extend_from_slice(&config.governance_public);
            expected.extend_from_slice(&config.epoch.to_be_bytes());
            expected.extend_from_slice(config.realm.as_bytes());
            expected.extend_from_slice(&(path.len() as u16).to_be_bytes());
            expected.extend_from_slice(&path);
        }
        #[cfg(unix)]
        let options = || {
            let mut o = OpenOptions::new();
            o.read(true)
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
            o
        };
        #[cfg(unix)]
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
                    return Err(Error::Store(StoreError::SequenceJournalRequired));
                }
                Err(error) => return Err(error.into()),
            }
        };
        #[cfg(windows)]
        let (mut file, created, directory) = windows_open(path, allow_create, &expected)?;
        file.try_lock()
            .map_err(|_| Error::Store(StoreError::SequenceJournalLocked))?;
        #[cfg(unix)]
        let metadata = file.metadata()?;
        // SAFETY: geteuid has no arguments and only returns the current effective uid.
        #[cfg(unix)]
        let uid = unsafe { libc::geteuid() };
        #[cfg(unix)]
        if !metadata.is_file()
            || metadata.uid() != uid
            || metadata.permissions().mode() & 0o077 != 0
        {
            return Err(Error::Store(StoreError::UnsafeSequenceJournal));
        }
        #[cfg(unix)]
        if created {
            file.write_all(&expected)?;
            file.write_all(&slot(&expected, 1, 1))?;
            file.write_all(&slot(&expected, 0, 1))?;
            file.sync_all()?;
            File::open(
                path.parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new(".")),
            )?
            .sync_all()?;
        }
        let length = file.metadata()?.len();
        if length < 6 {
            return Err(Error::Store(StoreError::SequenceJournalCorrupt));
        }
        file.seek(SeekFrom::Start(0))?;
        let mut header = [0; 6];
        file.read_exact(&mut header)?;
        if header != expected[..6] {
            return Err(Error::Store(if member {
                StoreError::MemberStateFormatIncompatible
            } else {
                StoreError::SequenceJournalFormatIncompatible
            }));
        }
        if length != (expected.len() + 2 * SLOT) as u64 {
            return Err(Error::Store(StoreError::SequenceJournalCorrupt));
        }
        let mut prefix = vec![0; expected.len()];
        prefix[..6].copy_from_slice(&header);
        file.read_exact(&mut prefix[6..])?;
        if prefix[6..PREFIX] != expected[6..PREFIX] {
            return Err(Error::Store(StoreError::SequenceJournalContext));
        }
        if prefix[PREFIX..] != expected[PREFIX..] {
            return Err(Error::Store(StoreError::ManagementBindingConflict));
        }
        let mut bytes = [0; 2 * SLOT];
        file.read_exact(&mut bytes)?;
        let a = decode(&prefix, &bytes[..SLOT])?;
        let b = decode(&prefix, &bytes[SLOT..])?;
        let (active, newer, older) = if a.0 > b.0 { (0, a, b) } else { (1, b, a) };
        let initial = newer == (1, 1) && older == (0, 1);
        if older.0.checked_add(1) != Some(newer.0)
            || newer.1 < older.1
            || (newer.1 == older.1 && !initial)
        {
            return Err(Error::Store(StoreError::SequenceJournalCorrupt));
        }
        Ok(Self {
            file,
            #[cfg(windows)]
            _directory: directory,
            prefix,
            generation: newer.0,
            next: newer.1,
            active,
            poisoned: false,
            #[cfg(any(test, target_os = "linux", windows))]
            created,
        })
    }
    #[cfg(any(test, target_os = "linux", windows))]
    pub fn was_created(&self) -> bool {
        self.created
    }
    #[cfg(any(test, target_os = "linux", windows))]
    pub fn is_pristine(&self) -> bool {
        self.generation == 1 && self.next == 1
    }

    /// Persists a new upper bound before releasing the range. Failed/unused leases never rewind.
    pub fn reserve(&mut self, count: u64) -> Result<Range<u64>> {
        if self.poisoned {
            return Err(Error::Store(StoreError::SequenceJournalPoisoned));
        }
        if count == 0 || count > MAX_RESERVATION {
            return Err(Error::Invalid("BAD_SEQUENCE_RESERVATION"));
        }
        let end = self
            .next
            .checked_add(count)
            .ok_or(Error::Store(StoreError::SequenceExhausted))?;
        let range = self.next..end;
        self.persist(end)?;
        Ok(range)
    }

    /// Reserve one sequence at or beyond an independently verified committed floor.
    pub fn reserve_at_least(&mut self, floor: u64) -> Result<u64> {
        if self.poisoned {
            return Err(Error::Store(StoreError::SequenceJournalPoisoned));
        }
        let sequence = self.next.max(floor);
        self.persist(
            sequence
                .checked_add(1)
                .ok_or(Error::Store(StoreError::SequenceExhausted))?,
        )?;
        Ok(sequence)
    }

    fn persist(&mut self, next: u64) -> Result<()> {
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(Error::Store(StoreError::SequenceExhausted))?;
        let inactive = 1 - self.active;
        let bytes = slot(&self.prefix, generation, next);
        self.poisoned = true;
        self.file.seek(SeekFrom::Start(
            (self.prefix.len() + inactive * SLOT) as u64,
        ))?;
        self.file.write_all(&bytes)?;
        self.file.sync_all()?;
        self.generation = generation;
        self.next = next;
        self.active = inactive;
        self.poisoned = false;
        Ok(())
    }
}

#[cfg(windows)]
fn windows_open(
    path: &Path,
    allow_create: bool,
    prefix: &[u8],
) -> Result<(File, bool, ProtectedDir)> {
    use std::{ffi::OsStr, io};
    let parent = path
        .parent()
        .ok_or(Error::Store(StoreError::UnsafeSequenceJournal))?;
    let name = path
        .file_name()
        .ok_or(Error::Store(StoreError::UnsafeSequenceJournal))?;
    let directory = ProtectedDir::open(parent)?;
    let existing = || {
        directory.open_file(name, true).map_err(|error| {
            if error.raw_os_error()
                == Some(windows::Win32::Foundation::ERROR_SHARING_VIOLATION.0 as i32)
            {
                Error::Store(StoreError::SequenceJournalLocked)
            } else if error.kind() == io::ErrorKind::NotFound {
                Error::Store(StoreError::SequenceJournalRequired)
            } else {
                error.into()
            }
        })
    };
    match existing() {
        Ok(file) => Ok((file, false, directory)),
        Err(Error::Store(StoreError::SequenceJournalRequired)) if allow_create => {
            let nonce: [u8; 16] = bee_core::random()?;
            let staging = format!("bee-journal-{:032x}.staging", u128::from_be_bytes(nonce));
            let mut file = directory.create_staging_file(OsStr::new(&staging))?;
            file.write_all(prefix)?;
            file.write_all(&slot(prefix, 1, 1))?;
            file.write_all(&slot(prefix, 0, 1))?;
            file.sync_all()?;
            match directory.publish_file(&file, name) {
                Ok(()) => Ok((file, true, directory)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    drop(file);
                    Ok((existing()?, false, directory))
                }
                Err(error) => Err(error.into()),
            }
        }
        Err(error) => Err(error),
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use std::{
        ffi::OsStr,
        fs,
        io::{Seek, SeekFrom, Write},
    };

    #[test]
    fn member_journal_binds_governance_context() {
        let nonce = u64::from_be_bytes(bee_core::random().unwrap());
        let dir = std::env::current_dir()
            .unwrap()
            .join(format!("bee-member-journal-{nonce:x}"));
        let protected = ProtectedDir::create(&dir).unwrap();
        let path = dir.join("sequence");
        let config = crate::management_store::Config {
            state_file: dir.join("management.state"),
            governance_public: [3; 32],
            epoch: 1,
            realm: [4; 16].try_into().unwrap(),
            initialize: false,
        };
        let mut journal = Journal::open_member(&path, [1; 6], [2; 32], true, &config).unwrap();
        assert_eq!(journal.reserve(10).unwrap(), 1..11);
        drop(journal);
        let mut journal = Journal::open_member(&path, [1; 6], [2; 32], false, &config).unwrap();
        assert_eq!(journal.reserve(1).unwrap(), 11..12);
        drop(journal);
        let mut changed = config.clone();
        changed.epoch += 1;
        assert!(matches!(
            Journal::open_member(&path, [1; 6], [2; 32], false, &changed),
            Err(Error::Store(StoreError::ManagementBindingConflict))
        ));
        assert!(matches!(
            Journal::open(&path, [1; 6], [2; 32]),
            Err(Error::Store(StoreError::SequenceJournalFormatIncompatible))
        ));
        drop(protected);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn protected_journal_reopens_and_rejects_torn_state() {
        let nonce = u64::from_be_bytes(bee_core::random().unwrap());
        let dir = std::env::current_dir()
            .unwrap()
            .join(format!("bee-journal-test-{nonce:x}"));
        let protected = ProtectedDir::create(&dir).unwrap();
        let path = dir.join("sequence");
        protected
            .create_file(OsStr::new("bee-journal-orphan.staging"))
            .unwrap()
            .write_all(b"partial")
            .unwrap();
        assert!(matches!(
            Journal::open_existing(&path, [1; 6], [2; 32]),
            Err(Error::Store(StoreError::SequenceJournalRequired))
        ));
        let mut journal = Journal::open(&path, [1; 6], [2; 32]).unwrap();
        assert!(journal.was_created());
        assert!(journal.is_pristine());
        assert_eq!(journal.reserve(10).unwrap(), 1..11);
        assert!(Journal::open(&path, [1; 6], [2; 32]).is_err());
        drop(journal);
        assert!(Journal::open(&path, [3; 6], [2; 32]).is_err());
        let mut journal = Journal::open(&path, [1; 6], [2; 32]).unwrap();
        assert_eq!(journal.reserve(2).unwrap(), 11..13);
        assert_eq!(journal.file.metadata().unwrap().len(), LENGTH as u64);
        drop(journal);
        let mut file = protected.open_file(OsStr::new("sequence"), true).unwrap();
        let mut original = Vec::new();
        file.read_to_end(&mut original).unwrap();
        file.seek(SeekFrom::Start(PREFIX as u64)).unwrap();
        file.write_all(&[0xff]).unwrap();
        file.sync_all().unwrap();
        drop(file);
        assert!(matches!(
            Journal::open(&path, [1; 6], [2; 32]),
            Err(Error::Store(StoreError::SequenceJournalCorrupt))
        ));
        let mut file = protected.open_file(OsStr::new("sequence"), true).unwrap();
        file.set_len((LENGTH - 1) as u64).unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        file.write_all(&original[..LENGTH - 1]).unwrap();
        file.sync_all().unwrap();
        drop(file);
        assert!(matches!(
            Journal::open(&path, [1; 6], [2; 32]),
            Err(Error::Store(StoreError::SequenceJournalCorrupt))
        ));
        drop(protected);
        fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    struct Temp(TempDir);
    impl Temp {
        fn new() -> Self {
            Self(TempDir::new("bee-journal"))
        }
        fn path(&self) -> std::path::PathBuf {
            self.0.path().join("sequence")
        }
    }
    #[test]
    fn open_existing_requires_a_journal_without_creating_it() {
        let t = Temp::new();
        let path = t.path();
        assert!(matches!(
            Journal::open_existing(&path, [1; 6], [2; 32]),
            Err(Error::Store(StoreError::SequenceJournalRequired))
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
        let journal = Journal::open(&path, [1; 6], [2; 32]).unwrap();
        assert!(journal.was_created());
        assert!(journal.is_pristine());
        drop(journal);
        let original = std::fs::read(&path).unwrap();
        let journal = Journal::open_existing(&path, [1; 6], [2; 32]).unwrap();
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
        let mut journal = Journal::open(&path, [1; 6], [2; 32]).unwrap();
        assert_eq!(journal.reserve(100).unwrap(), 1..101);
        drop(journal);
        let mut journal = Journal::open_existing(&path, [1; 6], [2; 32]).unwrap();
        assert!(!journal.was_created());
        assert!(!journal.is_pristine());
        assert_eq!(journal.reserve(7).unwrap(), 101..108);
        drop(journal);
        let mut journal = Journal::open_existing(&path, [1; 6], [2; 32]).unwrap();
        assert_eq!(journal.reserve(2).unwrap(), 108..110);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), LENGTH as u64);
    }
    #[test]
    fn open_existing_preserves_lock_context_and_file_safety_errors() {
        let t = Temp::new();
        let path = t.path();
        let journal = Journal::open(&path, [1; 6], [2; 32]).unwrap();
        assert!(matches!(
            Journal::open_existing(&path, [1; 6], [2; 32]),
            Err(Error::Store(StoreError::SequenceJournalLocked))
        ));
        drop(journal);
        assert!(matches!(
            Journal::open_existing(&path, [3; 6], [2; 32]),
            Err(Error::Store(StoreError::SequenceJournalContext))
        ));
        let link = t.0.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        let original_error = Journal::open(&link, [1; 6], [2; 32]).err().unwrap();
        let existing_error = Journal::open_existing(&link, [1; 6], [2; 32])
            .err()
            .unwrap();
        assert!(!matches!(
            existing_error,
            Error::Store(StoreError::SequenceJournalRequired)
        ));
        assert_eq!(existing_error.to_string(), original_error.to_string());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            Journal::open_existing(&path, [1; 6], [2; 32]),
            Err(Error::Store(StoreError::UnsafeSequenceJournal))
        ));
    }
    #[test]
    fn reopen_burns_reserved_ranges_and_has_a_fixed_size() {
        let t = Temp::new();
        let path = t.path();
        let mut j = Journal::open(&path, [1; 6], [2; 32]).unwrap();
        assert_eq!(j.reserve(100).unwrap(), 1..101);
        assert_eq!(j.reserve(7).unwrap(), 101..108);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), LENGTH as u64);
        drop(j);
        let mut next = Journal::open(&path, [1; 6], [2; 32]).unwrap();
        assert_eq!(next.reserve(2).unwrap(), 108..110);
        assert!(next.reserve(0).is_err());
        assert!(next.reserve(MAX_RESERVATION + 1).is_err());
    }
    #[test]
    fn concurrent_open_and_context_mismatch_fail_closed() {
        let t = Temp::new();
        let path = t.path();
        let held = Journal::open(&path, [1; 6], [2; 32]).unwrap();
        assert!(matches!(
            Journal::open(&path, [1; 6], [2; 32]),
            Err(Error::Store(StoreError::SequenceJournalLocked))
        ));
        drop(held);
        assert!(matches!(
            Journal::open(&path, [3; 6], [2; 32]),
            Err(Error::Store(StoreError::SequenceJournalContext))
        ));
        assert!(Journal::open(&path, [1; 6], [3; 32]).is_err());
    }
    #[test]
    fn any_torn_slot_or_truncation_is_rejected_not_silently_rolled_back() {
        let t = Temp::new();
        let path = t.path();
        let mut j = Journal::open(&path, [1; 6], [2; 32]).unwrap();
        j.reserve(10).unwrap();
        drop(j);
        let original = std::fs::read(&path).unwrap();
        for index in [PREFIX, PREFIX + 16, PREFIX + SLOT + 8, PREFIX + SLOT + 40] {
            let mut bad = original.clone();
            bad[index] ^= 1;
            std::fs::write(&path, bad).unwrap();
            assert!(matches!(
                Journal::open(&path, [1; 6], [2; 32]),
                Err(Error::Store(StoreError::SequenceJournalCorrupt))
            ));
        }
        std::fs::write(&path, []).unwrap();
        assert!(Journal::open(&path, [1; 6], [2; 32]).is_err());
        std::fs::write(&path, &original[..LENGTH - 1]).unwrap();
        assert!(Journal::open(&path, [1; 6], [2; 32]).is_err());
    }

    #[cfg(target_os = "linux")]
    fn management(t: &Temp) -> crate::management_store::Config {
        crate::management_store::Config {
            state_file: t.0.path().join("governance.state"),
            governance_public: [3; 32],
            epoch: 7,
            realm: [4; 16].try_into().unwrap(),
            initialize: true,
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn old_member_schemas_are_rejected_without_rewriting_any_bytes() {
        let t = Temp::new();
        let path = t.path();
        let config = management(&t);
        let mut journal = Journal::open(&path, [1; 6], [2; 32]).unwrap();
        journal.reserve(100).unwrap();
        drop(journal);
        let original = std::fs::read(&path).unwrap();
        for schema in [1u16, 2] {
            let mut bytes = original.clone();
            bytes[4..6].copy_from_slice(&schema.to_be_bytes());
            std::fs::write(&path, &bytes).unwrap();
            assert!(matches!(
                Journal::open_member(&path, [1; 6], [2; 32], true, &config),
                Err(Error::Store(StoreError::MemberStateFormatIncompatible))
            ));
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_context_and_sequence_floors_survive_restart() {
        let t = Temp::new();
        let path = t.path();
        let config = management(&t);
        let mut journal = Journal::open_member(&path, [1; 6], [2; 32], true, &config).unwrap();
        assert_eq!(journal.reserve(100).unwrap(), 1..101);
        drop(journal);
        let original = std::fs::read(&path).unwrap();
        assert_eq!(&original[..6], b"SEQJ\0\x03");
        for field in 0..4 {
            let mut other = config.clone();
            match field {
                0 => other.governance_public = [5; 32],
                1 => other.epoch += 1,
                2 => other.realm = [6; 16].try_into().unwrap(),
                _ => other.state_file = t.0.path().join("differentx.state"),
            }
            assert!(Journal::open_member(&path, [1; 6], [2; 32], false, &other).is_err());
            assert_eq!(std::fs::read(&path).unwrap(), original);
        }
        let mut journal = Journal::open_member(&path, [1; 6], [2; 32], false, &config).unwrap();
        assert_eq!(journal.reserve(7).unwrap(), 101..108);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_slots_fail_closed_on_torn_writes_and_sequence_regression() {
        let t = Temp::new();
        let path = t.path();
        let config = management(&t);
        let mut journal = Journal::open_member(&path, [1; 6], [2; 32], true, &config).unwrap();
        journal.reserve(10).unwrap();
        let prefix = journal.prefix.clone();
        drop(journal);
        let original = std::fs::read(&path).unwrap();
        for index in [prefix.len(), prefix.len() + 16, prefix.len() + SLOT + 8] {
            let mut bytes = original.clone();
            bytes[index] ^= 1;
            std::fs::write(&path, bytes).unwrap();
            assert!(matches!(
                Journal::open_member(&path, [1; 6], [2; 32], false, &config),
                Err(Error::Store(StoreError::SequenceJournalCorrupt))
            ));
        }
        for (newer, older) in [((3, 11), (2, 11)), ((3, 10), (2, 11)), ((4, 12), (2, 11))] {
            let mut bytes = prefix.clone();
            bytes.extend(slot(&prefix, newer.0, newer.1));
            bytes.extend(slot(&prefix, older.0, older.1));
            std::fs::write(&path, bytes).unwrap();
            assert!(matches!(
                Journal::open_member(&path, [1; 6], [2; 32], false, &config),
                Err(Error::Store(StoreError::SequenceJournalCorrupt))
            ));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn failed_member_reservation_poisons_the_live_journal() {
        let t = Temp::new();
        let path = t.path();
        let config = management(&t);
        let mut journal = Journal::open_member(&path, [1; 6], [2; 32], true, &config).unwrap();
        journal.use_read_only_descriptor_for_test(&path);
        assert!(matches!(journal.reserve(1), Err(Error::Io(_))));
        assert!(matches!(
            journal.reserve(1),
            Err(Error::Store(StoreError::SequenceJournalPoisoned))
        ));
    }

    #[test]
    fn symlink_and_shared_permissions_are_not_a_sequence_store() {
        let t = Temp::new();
        let path = t.path();
        let held = Journal::open(&path, [1; 6], [2; 32]).unwrap();
        drop(held);
        let link = t.0.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(Journal::open(&link, [1; 6], [2; 32]).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            Journal::open(&path, [1; 6], [2; 32]),
            Err(Error::Store(StoreError::UnsafeSequenceJournal))
        ));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod epoch_rotation_tests {
    use super::*;

    fn temp() -> std::path::PathBuf {
        let id = u64::from_be_bytes(bee_core::random().unwrap());
        let path =
            std::env::temp_dir().join(format!("bee-journal-rot-{}-{id:x}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn config(dir: &Path, epoch: u64) -> crate::management_store::Config {
        crate::management_store::Config {
            state_file: dir.join("management.state"),
            governance_public: [5; 32],
            epoch,
            realm: [6; 16].try_into().unwrap(),
            initialize: true,
        }
    }

    /// The member journal's prefix carries the governance epoch, so an epoch change alone is
    /// `MANAGEMENT_BINDING_CONFLICT` — not a new epoch's journal. Rotating therefore has to
    /// drop this file; rewriting its prefix would forge a sequence floor.
    #[test]
    fn an_epoch_change_conflicts_with_the_existing_member_journal() {
        let dir = temp();
        let path = dir.join("member.sequence");
        let mut journal =
            Journal::open_member(&path, [1; 6], [2; 32], true, &config(&dir, 1)).unwrap();
        journal.reserve(10).unwrap();
        drop(journal);
        let original = std::fs::read(&path).unwrap();
        assert!(matches!(
            Journal::open_member(&path, [1; 6], [2; 32], false, &config(&dir, 2)),
            Err(Error::Store(StoreError::ManagementBindingConflict))
        ));
        assert_eq!(
            std::fs::read(&path).unwrap(),
            original,
            "a conflict writes nothing"
        );
        // The same epoch but a different state file is the same conflict. The name is the
        // same length so the length check cannot fire first: the binding really is compared.
        let mut other = config(&dir, 1);
        other.state_file = dir.join("governance.statX");
        assert_eq!(
            other.state_file.as_os_str().len(),
            config(&dir, 1).state_file.as_os_str().len()
        );
        assert!(matches!(
            Journal::open_member(&path, [1; 6], [2; 32], false, &other),
            Err(Error::Store(StoreError::ManagementBindingConflict))
        ));
        // Dropping the file is the only way to bind the new context.
        std::fs::remove_file(&path).unwrap();
        let mut fresh =
            Journal::open_member(&path, [1; 6], [2; 32], true, &config(&dir, 2)).unwrap();
        assert!(fresh.was_created());
        assert_eq!(fresh.reserve(1).unwrap(), 1..2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
