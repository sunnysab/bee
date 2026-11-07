//! Durable per-Grant/cap byte reservations; authorization remains the caller's job.
use mesh_core::{Error, Result};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

const PREFIX: usize = 68;
const CAPACITY: usize = 1024;
const ROW: usize = 49;
const SLOT: usize = 10 + CAPACITY * ROW + 32;
const LENGTH: usize = PREFIX + 2 * SLOT;
const CHUNK: u64 = 65_536;
const DOMAIN: &[u8] = b"mesh-guest-budget-v1\0";
type Key = ([u8; 32], u8);

#[derive(Clone, Debug, PartialEq, Eq)]
struct Account {
    limit: u64,
    reserved: u64,
    credit: u64,
}

pub(crate) struct Ledger {
    file: File,
    prefix: [u8; PREFIX],
    generation: u64,
    active: usize,
    accounts: BTreeMap<Key, Account>,
    poisoned: bool,
}

impl Drop for Ledger {
    fn drop(&mut self) {
        // A forked child may retain the file description after the logical owner retires.
        let _ = self.file.unlock();
    }
}

fn checksum(prefix: &[u8; PREFIX], bytes: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(DOMAIN);
    hash.update(prefix);
    hash.update(bytes);
    hash.finalize().into()
}

fn encode(prefix: &[u8; PREFIX], generation: u64, accounts: &BTreeMap<Key, Account>) -> Vec<u8> {
    let mut bytes = vec![0; SLOT];
    bytes[..8].copy_from_slice(&generation.to_be_bytes());
    bytes[8..10].copy_from_slice(&(accounts.len() as u16).to_be_bytes());
    for (i, ((grant, cap), account)) in accounts.iter().enumerate() {
        let start = 10 + i * ROW;
        bytes[start..start + 32].copy_from_slice(grant);
        bytes[start + 32] = *cap;
        bytes[start + 33..start + 41].copy_from_slice(&account.limit.to_be_bytes());
        bytes[start + 41..start + ROW].copy_from_slice(&account.reserved.to_be_bytes());
    }
    let hash = checksum(prefix, &bytes[..SLOT - 32]);
    bytes[SLOT - 32..].copy_from_slice(&hash);
    bytes
}

fn decode(prefix: &[u8; PREFIX], bytes: &[u8]) -> Result<(u64, BTreeMap<Key, Account>)> {
    let corrupt = || Error::Invalid("GUEST_BUDGET_CORRUPT");
    if bytes.len() != SLOT || checksum(prefix, &bytes[..SLOT - 32]) != bytes[SLOT - 32..] {
        return Err(corrupt());
    }
    let generation = u64::from_be_bytes(bytes[..8].try_into().expect("fixed slot"));
    let count = u16::from_be_bytes(bytes[8..10].try_into().expect("fixed slot")) as usize;
    if count > CAPACITY {
        return Err(corrupt());
    }
    let end = 10 + count * ROW;
    if bytes[end..SLOT - 32].iter().any(|byte| *byte != 0) {
        return Err(corrupt());
    }
    let mut accounts = BTreeMap::new();
    let mut previous = None;
    for row in bytes[10..end].as_chunks::<ROW>().0 {
        let grant: [u8; 32] = row[..32].try_into().expect("fixed row");
        let key = (grant, row[32]);
        let limit = u64::from_be_bytes(row[33..41].try_into().expect("fixed row"));
        let reserved = u64::from_be_bytes(row[41..49].try_into().expect("fixed row"));
        if grant == [0; 32]
            || key.1 > 3
            || limit == 0
            || reserved == 0
            || reserved > limit
            || previous.is_some_and(|previous| previous >= key)
        {
            return Err(corrupt());
        }
        previous = Some(key);
        accounts.insert(
            key,
            Account {
                limit,
                reserved,
                credit: 0,
            },
        );
    }
    Ok((generation, accounts))
}

impl Ledger {
    /// The parent directory must already be trusted. Missing ledgers never reset implicitly.
    pub(crate) fn open(
        path: &Path,
        network: [u8; 32],
        owner: [u8; 32],
        initialize: bool,
    ) -> Result<Self> {
        if network == [0; 32] || owner == [0; 32] {
            return Err(Error::Invalid("BAD_GUEST_BUDGET_CONTEXT"));
        }
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let file = match options.create_new(initialize).open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error::Invalid("GUEST_BUDGET_REQUIRED"));
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(Error::Invalid("GUEST_BUDGET_EXISTS"));
            }
            Err(error) => return Err(error.into()),
        };
        let metadata = file.metadata()?;
        // SAFETY: geteuid only returns the current effective uid.
        let uid = unsafe { libc::geteuid() };
        if !metadata.is_file()
            || metadata.uid() != uid
            || metadata.permissions().mode() & 0o7777 != 0o600
        {
            return Err(Error::Invalid("UNSAFE_GUEST_BUDGET"));
        }
        let mut prefix = [0; PREFIX];
        prefix[..4].copy_from_slice(b"M6B1");
        prefix[4..36].copy_from_slice(&network);
        prefix[36..].copy_from_slice(&owner);
        file.try_lock()
            .map_err(|_| Error::Invalid("GUEST_BUDGET_LOCKED"))?;
        let mut ledger = Self {
            file,
            prefix,
            generation: 0,
            active: 0,
            accounts: BTreeMap::new(),
            poisoned: false,
        };
        let file = &mut ledger.file;
        if initialize {
            let empty = encode(&prefix, 0, &BTreeMap::new());
            file.write_all(&prefix)?;
            file.write_all(&empty)?;
            file.write_all(&empty)?;
            file.sync_all()?;
            File::open(
                path.parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                    .unwrap_or(Path::new(".")),
            )?
            .sync_all()?;
        }
        if file.metadata()?.len() != LENGTH as u64 {
            return Err(Error::Invalid("GUEST_BUDGET_CORRUPT"));
        }
        let mut bytes = vec![0; LENGTH];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut bytes)?;
        if bytes[..PREFIX] != prefix {
            return Err(Error::Invalid("GUEST_BUDGET_CONTEXT"));
        }
        let first = decode(&prefix, &bytes[PREFIX..PREFIX + SLOT])?;
        let second = decode(&prefix, &bytes[PREFIX + SLOT..])?;
        let (active, newer, older) = if first.0 > second.0 {
            (0, first, second)
        } else {
            (1, second, first)
        };
        if newer.0 == older.0 {
            if newer != older || newer.0 != 0 || !newer.1.is_empty() {
                return Err(Error::Invalid("GUEST_BUDGET_CORRUPT"));
            }
        } else if older.0.checked_add(1) != Some(newer.0) {
            return Err(Error::Invalid("GUEST_BUDGET_CORRUPT"));
        }
        for (key, old) in &older.1 {
            if !newer
                .1
                .get(key)
                .is_some_and(|new| new.limit == old.limit && new.reserved >= old.reserved)
            {
                return Err(Error::Invalid("GUEST_BUDGET_CORRUPT"));
            }
        }
        ledger.generation = newer.0;
        ledger.active = active;
        ledger.accounts = newer.1;
        Ok(ledger)
    }

    pub(crate) fn healthy(&self) -> bool {
        !self.poisoned
    }

    pub(crate) fn charge(
        &mut self,
        grant: [u8; 32],
        cap_index: u8,
        limit: u64,
        amount: u64,
    ) -> Result<()> {
        if self.poisoned {
            return Err(Error::Invalid("GUEST_BUDGET_POISONED"));
        }
        if grant == [0; 32]
            || cap_index > 3
            || limit == 0
            || amount == 0
            || amount > limit
            || amount > CHUNK
        {
            return Err(Error::Invalid("BAD_GUEST_BUDGET_CHARGE"));
        }
        let key = (grant, cap_index);
        let account = self.accounts.get(&key).cloned().unwrap_or(Account {
            limit,
            reserved: 0,
            credit: 0,
        });
        if account.limit != limit {
            return Err(Error::Invalid("GUEST_BUDGET_LIMIT_MISMATCH"));
        }
        if !self.accounts.contains_key(&key) && self.accounts.len() == CAPACITY {
            return Err(Error::Invalid("GUEST_BUDGET_FULL"));
        }
        let available = (limit - account.reserved)
            .checked_add(account.credit)
            .ok_or(Error::Invalid("GUEST_BUDGET_OVERFLOW"))?;
        if amount > available {
            return Err(Error::Invalid("GUEST_BUDGET_EXHAUSTED"));
        }
        let mut account = account;
        if account.credit < amount {
            let generation = match self.generation.checked_add(1) {
                Some(generation) => generation,
                None => {
                    self.poisoned = true;
                    return Err(Error::Invalid("GUEST_BUDGET_GENERATION_EXHAUSTED"));
                }
            };
            let reserve = CHUNK.min(limit - account.reserved);
            account.reserved = account
                .reserved
                .checked_add(reserve)
                .ok_or(Error::Invalid("GUEST_BUDGET_OVERFLOW"))?;
            account.credit = account
                .credit
                .checked_add(reserve)
                .ok_or(Error::Invalid("GUEST_BUDGET_OVERFLOW"))?;
            let mut next = self.accounts.clone();
            next.insert(key, account.clone());
            let bytes = encode(&self.prefix, generation, &next);
            let inactive = 1 - self.active;
            self.poisoned = true;
            self.file
                .seek(SeekFrom::Start((PREFIX + inactive * SLOT) as u64))?;
            self.file.write_all(&bytes)?;
            self.file.sync_all()?;
            self.accounts = next;
            self.generation = generation;
            self.active = inactive;
            self.poisoned = false;
        }
        account.credit -= amount;
        self.accounts.insert(key, account);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::unix::fs::symlink, path::PathBuf};

    const NET: [u8; 32] = [7; 32];
    const OWNER: [u8; 32] = [3; 32];
    const GRANT: [u8; 32] = [9; 32];

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let id = u64::from_be_bytes(mesh_core::random().unwrap());
            let path = std::env::temp_dir()
                .join(format!("bee-guest-budget-{}-{id:x}", std::process::id()));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn path(&self) -> PathBuf {
            self.0.join("budget")
        }
        fn open(&self, initialize: bool) -> Result<Ledger> {
            Ledger::open(&self.path(), NET, OWNER, initialize)
        }
        fn replace(&self, bytes: &[u8]) {
            std::fs::write(self.path(), bytes).unwrap();
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
    fn reseal(bytes: &mut [u8], slot: usize) {
        let prefix = bytes[..PREFIX].try_into().unwrap();
        let start = PREFIX + slot * SLOT;
        let hash = checksum(&prefix, &bytes[start..start + SLOT - 32]);
        bytes[start + SLOT - 32..start + SLOT].copy_from_slice(&hash);
    }

    #[test]
    fn reservations_credit_and_crash_burn() {
        assert_eq!(LENGTH, 100_504);
        let temp = Temp::new();
        let mut ledger = temp.open(true).unwrap();
        ledger.charge(GRANT, 0, 2 * CHUNK, 1280).unwrap();
        assert_eq!(ledger.accounts[&(GRANT, 0)].reserved, CHUNK);
        assert_eq!(ledger.accounts[&(GRANT, 0)].credit, CHUNK - 1280);
        let generation = ledger.generation;
        ledger.charge(GRANT, 0, 2 * CHUNK, 1280).unwrap();
        assert_eq!(ledger.generation, generation);
        assert_eq!(ledger.accounts[&(GRANT, 0)].credit, CHUNK - 2560);
        drop(ledger);
        let mut ledger = temp.open(false).unwrap();
        assert_eq!(ledger.accounts[&(GRANT, 0)].credit, 0);
        ledger.charge(GRANT, 0, 2 * CHUNK, CHUNK).unwrap();
        assert!(ledger.charge(GRANT, 0, 2 * CHUNK, 1).is_err());
        drop(ledger);
        assert!(
            temp.open(false)
                .unwrap()
                .charge(GRANT, 0, 2 * CHUNK, 1)
                .is_err()
        );
    }

    #[test]
    fn validation_independent_accounts_and_large_charge() {
        let temp = Temp::new();
        let mut ledger = temp.open(true).unwrap();
        for (grant, cap, limit, amount) in [
            ([0; 32], 0, 1, 1),
            (GRANT, 4, 1, 1),
            (GRANT, 0, 0, 1),
            (GRANT, 0, 1, 0),
            (GRANT, 0, 1, 2),
        ] {
            assert!(ledger.charge(grant, cap, limit, amount).is_err());
        }
        assert!(ledger.accounts.is_empty());
        assert!(ledger.charge(GRANT, 0, CHUNK + 17, CHUNK + 17).is_err());
        ledger.charge(GRANT, 0, CHUNK + 17, CHUNK).unwrap();
        ledger.charge(GRANT, 0, CHUNK + 17, 17).unwrap();
        assert_eq!(ledger.generation, 2);
        assert_eq!(ledger.accounts[&(GRANT, 0)].reserved, CHUNK + 17);
        assert!(ledger.charge(GRANT, 0, CHUNK + 18, 1).is_err());
        ledger.charge(GRANT, 1, 1, 1).unwrap();
        ledger.charge([8; 32], 0, u64::MAX, 1).unwrap();
        assert_eq!(ledger.accounts.len(), 3);
        drop(ledger);
        assert_eq!(temp.open(false).unwrap().accounts.len(), 3);
    }

    #[test]
    fn explicit_initialization_context_permissions_and_lock() {
        let temp = Temp::new();
        assert!(temp.open(false).is_err());
        assert!(Ledger::open(&temp.path(), [0; 32], OWNER, true).is_err());
        assert!(Ledger::open(&temp.path(), NET, [0; 32], true).is_err());
        let ledger = temp.open(true).unwrap();
        assert!(temp.open(true).is_err());
        assert!(temp.open(false).is_err());
        drop(ledger);
        assert!(Ledger::open(&temp.path(), [8; 32], OWNER, false).is_err());
        assert!(Ledger::open(&temp.path(), NET, [8; 32], false).is_err());
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(temp.open(false).is_err());
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = temp.0.join("link");
        symlink(temp.path(), &link).unwrap();
        assert!(Ledger::open(&link, NET, OWNER, false).is_err());
        assert!(Ledger::open(&temp.0, NET, OWNER, false).is_err());
    }

    #[test]
    fn failed_commit_never_publishes_and_poisons_even_existing_credit() {
        let temp = Temp::new();
        let mut ledger = temp.open(true).unwrap();
        ledger.charge(GRANT, 0, 2 * CHUNK, 1).unwrap();
        let before = ledger.accounts.clone();
        // Fault injection replaces the locked descriptor rather than retiring the Ledger itself.
        ledger.file.unlock().unwrap();
        ledger.file = File::open(temp.path()).unwrap();
        assert!(ledger.charge([8; 32], 0, CHUNK, 1).is_err());
        assert_eq!(ledger.accounts, before);
        assert!(ledger.poisoned);
        assert!(ledger.charge(GRANT, 0, 2 * CHUNK, 1).is_err());
        drop(ledger);
        let ledger = temp.open(false).unwrap();
        assert_eq!(ledger.accounts.len(), 1);
        assert_eq!(ledger.accounts[&(GRANT, 0)].credit, 0);
    }

    #[test]
    fn both_slots_and_fixed_length_are_required() {
        let temp = Temp::new();
        let mut ledger = temp.open(true).unwrap();
        ledger.charge(GRANT, 0, 2 * CHUNK, 1).unwrap();
        drop(ledger);
        let original = std::fs::read(temp.path()).unwrap();
        for slot in 0..2 {
            let mut bytes = original.clone();
            bytes[PREFIX + slot * SLOT + SLOT - 1] ^= 1;
            temp.replace(&bytes);
            assert!(temp.open(false).is_err());
        }
        temp.replace(&original[..LENGTH - 1]);
        assert!(temp.open(false).is_err());
        let mut oversized = original;
        oversized.push(0);
        temp.replace(&oversized);
        assert!(temp.open(false).is_err());
    }

    #[test]
    fn resealed_malformed_rows_are_rejected() {
        let temp = Temp::new();
        let mut ledger = temp.open(true).unwrap();
        ledger.charge(GRANT, 0, CHUNK, 1).unwrap();
        let active = ledger.active;
        drop(ledger);
        let original = std::fs::read(temp.path()).unwrap();
        let start = PREFIX + active * SLOT;
        for (offset, value) in [(8, 255), (10 + 32, 4), (10 + ROW, 1)] {
            let mut bytes = original.clone();
            bytes[start + offset] = value;
            reseal(&mut bytes, active);
            temp.replace(&bytes);
            assert!(temp.open(false).is_err());
        }
        for range in [10..42, 43..51, 51..59] {
            let mut bytes = original.clone();
            bytes[start + range.start..start + range.end].fill(0);
            reseal(&mut bytes, active);
            temp.replace(&bytes);
            assert!(temp.open(false).is_err());
        }
        let mut bytes = original;
        bytes[start + 51..start + 59].copy_from_slice(&(CHUNK + 1).to_be_bytes());
        reseal(&mut bytes, active);
        temp.replace(&bytes);
        assert!(temp.open(false).is_err());
    }

    #[test]
    fn resealed_rollback_deletion_limit_change_and_generation_are_rejected() {
        let temp = Temp::new();
        let mut ledger = temp.open(true).unwrap();
        ledger.charge(GRANT, 0, 2 * CHUNK, CHUNK).unwrap();
        ledger.charge(GRANT, 0, 2 * CHUNK, 1).unwrap();
        let active = ledger.active;
        drop(ledger);
        let original = std::fs::read(temp.path()).unwrap();
        let start = PREFIX + active * SLOT;
        for (offset, value) in [(43, 3 * CHUNK), (51, CHUNK - 1), (0, 1), (0, 4)] {
            let mut bytes = original.clone();
            bytes[start + offset..start + offset + 8].copy_from_slice(&value.to_be_bytes());
            reseal(&mut bytes, active);
            temp.replace(&bytes);
            assert!(temp.open(false).is_err());
        }
        let mut bytes = original;
        bytes[start + 8..start + SLOT - 32].fill(0);
        reseal(&mut bytes, active);
        temp.replace(&bytes);
        assert!(temp.open(false).is_err());
    }

    #[test]
    fn duplicate_rows_and_unequal_initial_generations_are_rejected() {
        let temp = Temp::new();
        let mut ledger = temp.open(true).unwrap();
        ledger.charge(GRANT, 0, CHUNK, 1).unwrap();
        let active = ledger.active;
        drop(ledger);
        let original = std::fs::read(temp.path()).unwrap();
        let start = PREFIX + active * SLOT;
        let mut bytes = original.clone();
        bytes[start + 8..start + 10].copy_from_slice(&2u16.to_be_bytes());
        let row = bytes[start + 10..start + 10 + ROW].to_vec();
        bytes[start + 10 + ROW..start + 10 + 2 * ROW].copy_from_slice(&row);
        reseal(&mut bytes, active);
        temp.replace(&bytes);
        assert!(temp.open(false).is_err());
        let mut bytes = original;
        bytes[start..start + 8].fill(0);
        reseal(&mut bytes, active);
        temp.replace(&bytes);
        assert!(temp.open(false).is_err());
    }

    #[test]
    fn final_reservation_near_u64_limit_does_not_overflow() {
        let temp = Temp::new();
        let ledger = temp.open(true).unwrap();
        let mut accounts = BTreeMap::new();
        accounts.insert(
            (GRANT, 0),
            Account {
                limit: u64::MAX,
                reserved: u64::MAX - 7,
                credit: 0,
            },
        );
        let mut bytes = ledger.prefix.to_vec();
        bytes.extend(encode(&ledger.prefix, 0, &BTreeMap::new()));
        bytes.extend(encode(&ledger.prefix, 1, &accounts));
        drop(ledger);
        temp.replace(&bytes);
        let mut ledger = temp.open(false).unwrap();
        ledger.charge(GRANT, 0, u64::MAX, 7).unwrap();
        assert_eq!(ledger.accounts[&(GRANT, 0)].reserved, u64::MAX);
        assert!(ledger.charge(GRANT, 0, u64::MAX, 1).is_err());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn parent_drop_releases_a_lock_while_a_forked_child_still_has_the_descriptor() {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        const CHILD_ENV: &str = "BEE_GUEST_LEDGER_FORK_TEST_CHILD";
        if std::env::var_os(CHILD_ENV).is_none() {
            // Keep the deliberate pre-exec pause from inheriting unrelated parallel tests' locks.
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .env(CHILD_ENV, "1")
                .args([
                    "--exact",
                    "service::guest::budget::tests::parent_drop_releases_a_lock_while_a_forked_child_still_has_the_descriptor",
                    "--nocapture",
                ])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        struct Child(libc::pid_t);
        impl Drop for Child {
            fn drop(&mut self) {
                // SAFETY: this unreaped PID is the direct child created below, never a reused PID.
                unsafe {
                    libc::kill(self.0, libc::SIGKILL);
                    let mut status = 0;
                    while libc::waitpid(self.0, &mut status, 0) < 0 {
                        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted
                        {
                            break;
                        }
                    }
                }
            }
        }

        let temp = Temp::new();
        let mut ledger = temp.open(true).unwrap();
        ledger.charge(GRANT, 0, 2 * CHUNK, 1).unwrap();
        assert!(matches!(
            temp.open(false),
            Err(Error::Invalid("GUEST_BUDGET_LOCKED"))
        ));
        let mut pipe = [-1; 2];
        // SAFETY: pipe is writable storage for exactly two descriptors.
        assert_eq!(
            unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        // SAFETY: pipe2 created these descriptors and each is immediately owned exactly once.
        let reader = unsafe { OwnedFd::from_raw_fd(pipe[0]) };
        let writer = unsafe { OwnedFd::from_raw_fd(pipe[1]) };
        // SAFETY: the child calls only async-signal-safe libc operations and never runs Rust drops.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            // SAFETY: the one-byte buffer is live, and the inherited descriptor is open. The child
            // deliberately retains the ledger FD until its direct parent kills and reaps it.
            unsafe {
                let ready = [1u8];
                libc::close(reader.as_raw_fd());
                if libc::write(writer.as_raw_fd(), ready.as_ptr().cast(), 1) != 1 {
                    libc::_exit(123);
                }
                loop {
                    libc::pause();
                }
            }
        }
        let child = Child(pid);
        drop(writer);
        let mut poll = libc::pollfd {
            fd: reader.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll and the byte read below use initialized storage of their stated lengths.
        assert_eq!(unsafe { libc::poll(&mut poll, 1, 1000) }, 1);
        let mut ready = 0u8;
        assert_eq!(
            unsafe { libc::read(reader.as_raw_fd(), (&mut ready as *mut u8).cast(), 1) },
            1
        );
        assert_eq!(ready, 1);
        assert!(matches!(
            temp.open(false),
            Err(Error::Invalid("GUEST_BUDGET_LOCKED"))
        ));
        drop(ledger);
        let reopened = temp
            .open(false)
            .expect("the parent retired the only logical ledger owner");
        assert_eq!(reopened.accounts[&(GRANT, 0)].reserved, CHUNK);
        assert_eq!(reopened.accounts[&(GRANT, 0)].credit, 0);
        assert!(matches!(
            temp.open(false),
            Err(Error::Invalid("GUEST_BUDGET_LOCKED"))
        ));
        drop(reopened);
        drop(child);
    }

    #[test]
    fn full_ledger_retains_accounts_and_generation_overflow_poisons() {
        let temp = Temp::new();
        let mut ledger = temp.open(true).unwrap();
        let mut accounts = BTreeMap::new();
        for index in 1..=CAPACITY {
            let mut grant = [0; 32];
            grant[..8].copy_from_slice(&(index as u64).to_be_bytes());
            accounts.insert(
                (grant, 0),
                Account {
                    limit: 2,
                    reserved: 1,
                    credit: 0,
                },
            );
        }
        let mut bytes = ledger.prefix.to_vec();
        bytes.extend(encode(&ledger.prefix, 0, &BTreeMap::new()));
        bytes.extend(encode(&ledger.prefix, 1, &accounts));
        drop(ledger);
        temp.replace(&bytes);
        ledger = temp.open(false).unwrap();
        assert_eq!(ledger.accounts.len(), CAPACITY);
        assert!(ledger.charge(GRANT, 0, 2, 1).is_err());
        let key = *ledger.accounts.keys().next().unwrap();
        ledger.charge(key.0, key.1, 2, 1).unwrap();
        drop(ledger);
        let mut ledger = temp.open(false).unwrap();
        assert_eq!(ledger.accounts.len(), CAPACITY);
        let key = *ledger.accounts.keys().nth(1).unwrap();
        ledger.generation = u64::MAX;
        assert!(ledger.charge(key.0, key.1, 2, 1).is_err());
        assert!(ledger.poisoned);
    }
}
