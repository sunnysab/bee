//! Durable per-Grant/cap byte reservations; authorization remains the caller's job.
//!
//! The v2 ledger keeps the two-slot reservation transaction and adds a durable tombstone
//! set for GrantIDs the caller has proven irrevocably expired or revoked. Reclamation is
//! explicit, never LRU: an old account is released only after its tombstone is durable.
use crate::fs::slot_checksum as checksum;
use bee_core::RpcFailure;
use bee_core::{Error, Result, StoreError};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

const PREFIX: usize = 4 + 2 + 6 + 32;
const CAPACITY: usize = 1024;
const ROW: usize = 49;
const TOMBSTONES: usize = 4096;
const TOMBSTONE: usize = 32;
const HEADER: usize = 12;
const V1_HEADER: usize = 10;
const HASH: usize = 32;
const ACCOUNTS: usize = HEADER;
const TOMBS: usize = ACCOUNTS + CAPACITY * ROW;
const SLOT: usize = TOMBS + TOMBSTONES * TOMBSTONE + HASH;
const LENGTH: usize = PREFIX + 2 * SLOT;
const CHUNK: u64 = 65_536;
const MAGIC: &[u8; 4] = b"BDGT";
const V1_SCHEMA: u16 = 1;
const SCHEMA: u16 = 2;
const MIGRATION_SUFFIX: &str = ".migration";

const DOMAIN: &[u8] = b"mesh-guest-budget-v2\0";
const V1_DOMAIN: &[u8] = b"mesh-guest-budget-v1\0";
const V1_SLOT: usize = V1_HEADER + CAPACITY * ROW + HASH;
const V1_LENGTH: usize = PREFIX + 2 * V1_SLOT;
type Key = ([u8; 32], u8);
type Slot = (u64, BTreeMap<Key, Account>, BTreeSet<[u8; 32]>);
type SlotDecoder = fn(&[u8; PREFIX], &[u8]) -> Result<Slot>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Health {
    Healthy,
    /// A reservation or reclamation write may have reached the inactive slot. Reads and
    /// writes fail until a locked reopen validates a complete slot pair.
    RecoveryRequired,
    /// No successor slot generation can be represented, so no further durable spend or
    /// tombstone can be recorded by this instance.
    GenerationExhausted,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    Seek,
    WriteBefore,
    WritePartial(usize),
    Sync,
}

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
    retired: BTreeSet<[u8; 32]>,
    health: Health,
    #[cfg(test)]
    fault: Option<Fault>,
}

impl Drop for Ledger {
    fn drop(&mut self) {
        // A forked child may retain the file description after the logical owner retires.
        let _ = self.file.unlock();
    }
}

fn encode_prefix(schema: u16, network: [u8; 6], owner: [u8; 32]) -> [u8; PREFIX] {
    let mut prefix = [0; PREFIX];
    prefix[..4].copy_from_slice(MAGIC);
    prefix[4..6].copy_from_slice(&schema.to_be_bytes());
    prefix[6..12].copy_from_slice(&network);
    prefix[12..].copy_from_slice(&owner);
    prefix
}

fn encode(
    prefix: &[u8; PREFIX],
    generation: u64,
    accounts: &BTreeMap<Key, Account>,
    retired: &BTreeSet<[u8; 32]>,
) -> Vec<u8> {
    debug_assert!(accounts.len() <= CAPACITY);
    debug_assert!(retired.len() <= TOMBSTONES);
    let mut bytes = vec![0; SLOT];
    bytes[..8].copy_from_slice(&generation.to_be_bytes());
    bytes[8..10].copy_from_slice(&(accounts.len() as u16).to_be_bytes());
    bytes[10..12].copy_from_slice(&(retired.len() as u16).to_be_bytes());
    for (i, ((grant, cap), account)) in accounts.iter().enumerate() {
        let start = ACCOUNTS + i * ROW;
        bytes[start..start + 32].copy_from_slice(grant);
        bytes[start + 32] = *cap;
        bytes[start + 33..start + 41].copy_from_slice(&account.limit.to_be_bytes());
        bytes[start + 41..start + ROW].copy_from_slice(&account.reserved.to_be_bytes());
    }
    for (i, grant) in retired.iter().enumerate() {
        let start = TOMBS + i * TOMBSTONE;
        bytes[start..start + TOMBSTONE].copy_from_slice(grant);
    }
    let hash = checksum(DOMAIN, prefix, &bytes[..SLOT - HASH]);
    bytes[SLOT - HASH..].copy_from_slice(&hash);
    bytes
}

fn parse_accounts(bytes: &[u8], start: usize, count: usize) -> Result<BTreeMap<Key, Account>> {
    let corrupt = || Error::Store(StoreError::GuestBudgetCorrupt);
    let mut accounts = BTreeMap::new();
    let mut previous = None;
    for row in bytes[start..start + count * ROW].as_chunks::<ROW>().0 {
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
    Ok(accounts)
}

fn decode(prefix: &[u8; PREFIX], bytes: &[u8]) -> Result<Slot> {
    let corrupt = || Error::Store(StoreError::GuestBudgetCorrupt);
    if bytes.len() != SLOT
        || checksum(DOMAIN, prefix, &bytes[..SLOT - HASH]) != bytes[SLOT - HASH..]
    {
        return Err(corrupt());
    }
    let generation = u64::from_be_bytes(bytes[..8].try_into().expect("fixed slot"));
    let account_count = u16::from_be_bytes(bytes[8..10].try_into().expect("fixed slot")) as usize;
    let tombstone_count =
        u16::from_be_bytes(bytes[10..12].try_into().expect("fixed slot")) as usize;
    if account_count > CAPACITY || tombstone_count > TOMBSTONES {
        return Err(corrupt());
    }
    if bytes[ACCOUNTS + account_count * ROW..TOMBS]
        .iter()
        .any(|byte| *byte != 0)
        || bytes[TOMBS + tombstone_count * TOMBSTONE..SLOT - HASH]
            .iter()
            .any(|byte| *byte != 0)
    {
        return Err(corrupt());
    }
    let accounts = parse_accounts(bytes, ACCOUNTS, account_count)?;
    let mut retired = BTreeSet::new();
    let mut previous = None;
    for row in bytes[TOMBS..TOMBS + tombstone_count * TOMBSTONE]
        .as_chunks::<TOMBSTONE>()
        .0
    {
        let grant = *row;
        if grant == [0; 32] || previous.is_some_and(|previous| previous >= grant) {
            return Err(corrupt());
        }
        previous = Some(grant);
        retired.insert(grant);
    }
    if accounts.keys().any(|(grant, _)| retired.contains(grant)) {
        return Err(corrupt());
    }
    Ok((generation, accounts, retired))
}

/// v1 has no tombstones; it is read only to seed a complete v2 file.
fn decode_v1(prefix: &[u8; PREFIX], bytes: &[u8]) -> Result<Slot> {
    let corrupt = || Error::Store(StoreError::GuestBudgetCorrupt);
    if bytes.len() != V1_SLOT
        || checksum(V1_DOMAIN, prefix, &bytes[..V1_SLOT - HASH]) != bytes[V1_SLOT - HASH..]
    {
        return Err(corrupt());
    }
    let generation = u64::from_be_bytes(bytes[..8].try_into().expect("fixed slot"));
    let count = u16::from_be_bytes(bytes[8..10].try_into().expect("fixed slot")) as usize;
    if count > CAPACITY {
        return Err(corrupt());
    }
    let end = V1_HEADER + count * ROW;
    if bytes[end..V1_SLOT - HASH].iter().any(|byte| *byte != 0) {
        return Err(corrupt());
    }
    Ok((
        generation,
        parse_accounts(bytes, V1_HEADER, count)?,
        BTreeSet::new(),
    ))
}

fn decode_pair(
    bytes: &[u8],
    slot_len: usize,
    prefix: &[u8; PREFIX],
    decode: SlotDecoder,
) -> Result<(Slot, Slot)> {
    let first = decode(prefix, &bytes[..slot_len]);
    let second = decode(prefix, &bytes[slot_len..]);
    match (first, second) {
        (Ok(first), Ok(second)) => Ok((first, second)),
        // A single valid slot may be paired with the torn target of an interrupted
        // reservation or reclamation. Never restore its credit or hide a tombstone.
        (Ok(_), Err(_)) | (Err(_), Ok(_)) => {
            Err(Error::Store(StoreError::GuestBudgetRecoveryRequired))
        }
        (Err(_), Err(_)) => Err(Error::Store(StoreError::GuestBudgetCorrupt)),
    }
}

fn validate_succession(
    older_generation: u64,
    older_accounts: &BTreeMap<Key, Account>,
    older_retired: &BTreeSet<[u8; 32]>,
    newer_generation: u64,
    newer_accounts: &BTreeMap<Key, Account>,
    newer_retired: &BTreeSet<[u8; 32]>,
) -> Result<()> {
    let corrupt = || Error::Store(StoreError::GuestBudgetCorrupt);
    if newer_generation == older_generation {
        if newer_generation != 0
            || older_accounts != newer_accounts
            || !newer_accounts.is_empty()
            || !older_retired.is_empty()
            || !newer_retired.is_empty()
        {
            return Err(corrupt());
        }
        return Ok(());
    }
    if older_generation.checked_add(1) != Some(newer_generation) {
        return Err(corrupt());
    }
    for (key, old) in older_accounts {
        match newer_accounts.get(key) {
            Some(new) if new.limit == old.limit && new.reserved >= old.reserved => {}
            // An account may disappear only when the newer slot durably tombstones its
            // whole GrantID. Dropping it for capacity alone would permit reacceptance.
            _ if newer_retired.contains(&key.0) => {}
            _ => return Err(corrupt()),
        }
    }
    for grant in older_retired {
        if !newer_retired.contains(grant) {
            return Err(corrupt());
        }
    }
    Ok(())
}

impl Ledger {
    fn file_options() -> OpenOptions {
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK);
        options
    }

    fn parent(path: &Path) -> &Path {
        path.parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
    }

    /// The parent directory must already be trusted. Missing ledgers never reset implicitly.
    /// A complete v1 pair upgrades only after both slots validate under the exclusive lock.
    pub(crate) fn open(
        path: &Path,
        network: [u8; 6],
        owner: [u8; 32],
        initialize: bool,
    ) -> Result<Self> {
        if network == [0; 6] || owner == [0; 32] {
            return Err(Error::Invalid("BAD_GUEST_BUDGET_CONTEXT"));
        }
        let file = match Self::file_options().create_new(initialize).open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error::Store(StoreError::GuestBudgetRequired));
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(Error::Store(StoreError::GuestBudgetExists));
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
            return Err(Error::Store(StoreError::UnsafeGuestBudget));
        }
        let prefix = encode_prefix(SCHEMA, network, owner);
        file.try_lock()
            .map_err(|_| Error::Store(StoreError::GuestBudgetLocked))?;
        // Another opener may have held the old inode across the v1 rename. A lock on
        // an unlinked inode must never authorize another migration of stale credit.
        let current = std::fs::symlink_metadata(path)?;
        if current.dev() != metadata.dev() || current.ino() != metadata.ino() {
            return Err(Error::Store(StoreError::GuestBudgetRecoveryRequired));
        }
        let mut ledger = Self {
            file,
            prefix,
            generation: 0,
            active: 0,
            accounts: BTreeMap::new(),
            retired: BTreeSet::new(),
            health: Health::Healthy,
            #[cfg(test)]
            fault: None,
        };
        if initialize {
            let empty = encode(&prefix, 0, &BTreeMap::new(), &BTreeSet::new());
            ledger.file.write_all(&prefix)?;
            ledger.file.write_all(&empty)?;
            ledger.file.write_all(&empty)?;
            ledger.file.sync_all()?;
            File::open(Self::parent(path))?.sync_all()?;
        }
        let length = ledger.file.metadata()?.len();
        if length < PREFIX as u64 {
            return Err(Error::Store(StoreError::GuestBudgetCorrupt));
        }
        let mut stored = [0; PREFIX];
        ledger.file.seek(SeekFrom::Start(0))?;
        ledger.file.read_exact(&mut stored)?;
        if !stored.starts_with(MAGIC) {
            return Err(Error::Store(StoreError::GuestBudgetFormatIncompatible));
        }
        let schema = u16::from_be_bytes([stored[4], stored[5]]);
        let (expected_length, slot_len, decode_slot): (_, _, SlotDecoder) = match schema {
            V1_SCHEMA => (V1_LENGTH, V1_SLOT, decode_v1),
            SCHEMA => (LENGTH, SLOT, decode),
            _ => return Err(Error::Store(StoreError::GuestBudgetFormatIncompatible)),
        };
        if length != expected_length as u64 {
            return Err(Error::Store(StoreError::GuestBudgetCorrupt));
        }
        if stored[6..] != prefix[6..] {
            return Err(Error::Store(StoreError::GuestBudgetContext));
        }
        let mut slots = vec![0; 2 * slot_len];
        ledger.file.read_exact(&mut slots)?;
        let (first, second) = decode_pair(&slots, slot_len, &stored, decode_slot)?;
        let active = usize::from(first.0 <= second.0);
        let (newer, older) = if active == 0 {
            (&first, &second)
        } else {
            (&second, &first)
        };
        validate_succession(older.0, &older.1, &older.2, newer.0, &newer.1, &newer.2)?;
        if schema == V1_SCHEMA {
            ledger.file = Self::rewrite(path, &prefix, &first, &second)?;
        } else {
            ledger
                .file
                .sync_all()
                .map_err(|_| Error::Store(StoreError::GuestBudgetRecoveryRequired))?;
            File::open(Self::parent(path))?.sync_all()?;
        }
        let newer = if active == 0 { first } else { second };
        ledger.generation = newer.0;
        ledger.active = active;
        ledger.accounts = newer.1;
        ledger.retired = newer.2;
        Ok(ledger)
    }

    fn rewrite(path: &Path, prefix: &[u8; PREFIX], first: &Slot, second: &Slot) -> Result<File> {
        let first = encode(prefix, first.0, &first.1, &first.2);
        let second = encode(prefix, second.0, &second.1, &second.2);
        let mut temporary = path.as_os_str().to_os_string();
        temporary.push(MIGRATION_SUFFIX);
        let temporary = PathBuf::from(temporary);
        match std::fs::remove_file(&temporary) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let mut file = Self::file_options().create_new(true).open(&temporary)?;
        let result = (|| -> Result<()> {
            file.write_all(prefix)?;
            file.write_all(&first)?;
            file.write_all(&second)?;
            file.sync_all()?;
            file.try_lock()
                .map_err(|_| Error::Store(StoreError::GuestBudgetLocked))?;
            std::fs::rename(&temporary, path)?;
            File::open(Self::parent(path))?.sync_all()?;
            Ok(())
        })();
        if let Err(error) = result {
            let _ = std::fs::remove_file(&temporary);
            return Err(error);
        }
        Ok(file)
    }

    pub(crate) fn ensure_healthy(&self) -> Result<()> {
        match self.health {
            Health::Healthy => Ok(()),
            Health::RecoveryRequired => Err(Error::Store(StoreError::GuestBudgetRecoveryRequired)),
            Health::GenerationExhausted => {
                Err(Error::Store(StoreError::GuestBudgetGenerationExhausted))
            }
        }
    }

    #[cfg(test)]
    fn healthy(&self) -> bool {
        self.health == Health::Healthy
    }

    /// A seek or first-byte failure changed nothing and stays retryable. A short write or
    /// failed sync is ambiguous, so this instance fails closed until a locked reopen.
    fn persist(&mut self, offset: u64, bytes: &[u8]) -> Result<()> {
        #[cfg(test)]
        if self.fault == Some(Fault::Seek) {
            self.fault = None;
            return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput).into());
        }
        if let Err(error) = self.file.seek(SeekFrom::Start(offset)) {
            return Err(error.into());
        }
        #[cfg(test)]
        if self.fault == Some(Fault::WriteBefore) {
            self.fault = None;
            return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe).into());
        }
        #[cfg(test)]
        let fault = self.fault.take();
        let mut written = 0;
        while written < bytes.len() {
            #[cfg(test)]
            if let Some(Fault::WritePartial(prefix)) = fault {
                let prefix = prefix.min(bytes.len());
                if prefix == 0 {
                    return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe).into());
                }
                let _ = self.file.write_all(&bytes[..prefix]);
                self.health = Health::RecoveryRequired;
                return Err(Error::Store(StoreError::GuestBudgetRecoveryRequired));
            }
            match self.file.write(&bytes[written..]) {
                Ok(0) if written == 0 => {
                    return Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into());
                }
                Ok(0) => {
                    self.health = Health::RecoveryRequired;
                    return Err(Error::Store(StoreError::GuestBudgetRecoveryRequired));
                }
                Ok(count) => written += count,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) if written == 0 => return Err(error.into()),
                Err(_) => {
                    self.health = Health::RecoveryRequired;
                    return Err(Error::Store(StoreError::GuestBudgetRecoveryRequired));
                }
            }
        }
        #[cfg(test)]
        if fault == Some(Fault::Sync) {
            self.health = Health::RecoveryRequired;
            return Err(Error::Store(StoreError::GuestBudgetRecoveryRequired));
        }
        if self.file.sync_all().is_err() {
            self.health = Health::RecoveryRequired;
            return Err(Error::Store(StoreError::GuestBudgetRecoveryRequired));
        }
        Ok(())
    }

    pub(crate) fn charge(
        &mut self,
        grant: [u8; 32],
        cap_index: u8,
        limit: u64,
        amount: u64,
    ) -> Result<()> {
        self.ensure_healthy()?;
        if grant == [0; 32]
            || cap_index > 3
            || limit == 0
            || amount == 0
            || amount > limit
            || amount > CHUNK
        {
            return Err(Error::Invalid("BAD_GUEST_BUDGET_CHARGE"));
        }
        if self.retired.contains(&grant) {
            return Err(Error::Store(StoreError::GuestBudgetRetired));
        }
        let key = (grant, cap_index);
        let account = self.accounts.get(&key).cloned().unwrap_or(Account {
            limit,
            reserved: 0,
            credit: 0,
        });
        if account.limit != limit {
            return Err(Error::Store(StoreError::GuestBudgetLimitMismatch));
        }
        if !self.accounts.contains_key(&key) && self.accounts.len() == CAPACITY {
            return Err(Error::Rpc(RpcFailure::GuestBudgetFull));
        }
        let available = (limit - account.reserved)
            .checked_add(account.credit)
            .ok_or(Error::Store(StoreError::GuestBudgetOverflow))?;
        if amount > available {
            return Err(Error::Rpc(RpcFailure::GuestBudgetExhausted));
        }
        let mut account = account;
        if account.credit < amount {
            let generation = match self.generation.checked_add(1) {
                Some(generation) => generation,
                None => {
                    self.health = Health::GenerationExhausted;
                    return Err(Error::Store(StoreError::GuestBudgetGenerationExhausted));
                }
            };
            let reserve = CHUNK.min(limit - account.reserved);
            account.reserved = account
                .reserved
                .checked_add(reserve)
                .ok_or(Error::Store(StoreError::GuestBudgetOverflow))?;
            account.credit = account
                .credit
                .checked_add(reserve)
                .ok_or(Error::Store(StoreError::GuestBudgetOverflow))?;
            let mut next = self.accounts.clone();
            next.insert(key, account.clone());
            let bytes = encode(&self.prefix, generation, &next, &self.retired);
            let inactive = 1 - self.active;
            self.persist((PREFIX + inactive * SLOT) as u64, &bytes)?;
            self.accounts = next;
            self.generation = generation;
            self.active = inactive;
        }
        account.credit -= amount;
        self.accounts.insert(key, account);
        Ok(())
    }

    /// Preserve bytes reserved by pre-renewal builds that used a signed Grant ID directly.
    /// Transfer only upward and persist both the successor account and migration markers.
    pub(crate) fn bind_lineage(&mut self, lineage: [u8; 32], versions: &[[u8; 32]]) -> Result<()> {
        self.ensure_healthy()?;
        if self.retired.contains(&lineage) {
            return Err(Error::Store(StoreError::GuestBudgetRetired));
        }
        let marker = |old: &[u8; 32]| {
            let mut hash = Sha256::new();
            hash.update(b"mesh-guest-budget-lineage-transfer-v1\0");
            hash.update(lineage);
            hash.update(old);
            let tag: [u8; 32] = hash.finalize().into();
            tag
        };
        let mut transfer = false;
        for old in versions {
            if self.retired.contains(old) && !self.retired.contains(&marker(old)) {
                // An earlier build discarded spend for this signed version. Do not guess
                // that it had no usage or let reissue turn that lost account into credit.
                return Err(Error::Store(StoreError::GuestBudgetRetired));
            }
            transfer |= self.accounts.range((*old, 0)..=(*old, 3)).next().is_some();
        }
        if !transfer {
            return Ok(());
        }
        let mut accounts = self.accounts.clone();
        let mut retired = self.retired.clone();
        for &old in versions {
            let mut moved = false;
            for index in 0..4 {
                let Some(old_account) = accounts.remove(&(old, index)) else {
                    continue;
                };
                let account = accounts.entry((lineage, index)).or_insert(Account {
                    limit: old_account.limit,
                    reserved: 0,
                    credit: 0,
                });
                if account.limit != old_account.limit {
                    return Err(Error::Store(StoreError::GuestBudgetLimitMismatch));
                }
                account.reserved = account
                    .reserved
                    .saturating_add(old_account.reserved)
                    .min(account.limit);
                account.credit = 0;
                moved = true;
            }
            if moved {
                retired.insert(old);
                retired.insert(marker(&old));
            }
        }
        self.replace_accounts(accounts, retired)
    }

    /// The caller supplies retirement facts from its committed service view only.
    /// Persist the tombstones and account removals as a single slot transaction.
    pub(crate) fn reclaim(&mut self, grants: &BTreeSet<[u8; 32]>) -> Result<()> {
        self.ensure_healthy()?;
        let mut accounts = self.accounts.clone();
        let mut retired = self.retired.clone();
        accounts.retain(|(id, _), _| {
            if grants.contains(id) {
                retired.insert(*id);
                false
            } else {
                true
            }
        });
        if retired == self.retired {
            return Ok(());
        }
        self.replace_accounts(accounts, retired)
    }

    fn replace_accounts(
        &mut self,
        accounts: BTreeMap<Key, Account>,
        retired: BTreeSet<[u8; 32]>,
    ) -> Result<()> {
        if retired.len() > TOMBSTONES {
            return Err(Error::Store(StoreError::GuestBudgetTombstonesFull));
        }
        let generation = match self.generation.checked_add(1) {
            Some(generation) => generation,
            None => {
                self.health = Health::GenerationExhausted;
                return Err(Error::Store(StoreError::GuestBudgetGenerationExhausted));
            }
        };
        let bytes = encode(&self.prefix, generation, &accounts, &retired);
        let inactive = 1 - self.active;
        self.persist((PREFIX + inactive * SLOT) as u64, &bytes)?;
        self.accounts = accounts;
        self.retired = retired;
        self.generation = generation;
        self.active = inactive;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;
    use std::{os::unix::fs::symlink, path::PathBuf};

    const NET: [u8; 6] = [7; 6];
    const OWNER: [u8; 32] = [3; 32];
    const GRANT: [u8; 32] = [9; 32];

    struct Temp(TempDir);
    impl Temp {
        fn new() -> Self {
            Self(TempDir::new("bee-guest-budget"))
        }
        fn path(&self) -> PathBuf {
            self.0.path().join("budget")
        }
        fn open(&self, initialize: bool) -> Result<Ledger> {
            Ledger::open(&self.path(), NET, OWNER, initialize)
        }
        fn replace(&self, bytes: &[u8]) {
            let path = self.path();
            std::fs::write(&path, bytes).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    #[test]
    fn guest_renewal_carries_legacy_spend_across_restart() {
        let temp = Temp::new();
        let lineage = [10; 32];
        let successor = [11; 32];
        let limit = CHUNK + 20;
        let mut ledger = temp.open(true).unwrap();
        ledger.charge(GRANT, 0, limit, 500).unwrap();
        ledger.bind_lineage(lineage, &[GRANT, successor]).unwrap();
        drop(ledger);
        let mut ledger = temp.open(false).unwrap();
        ledger.bind_lineage(lineage, &[GRANT, successor]).unwrap();
        assert!(matches!(
            ledger.charge(lineage, 0, limit, 21),
            Err(Error::Rpc(RpcFailure::GuestBudgetExhausted))
        ));
        ledger.charge(lineage, 0, limit, 20).unwrap();
        assert!(matches!(
            ledger.charge(lineage, 0, limit, 1),
            Err(Error::Rpc(RpcFailure::GuestBudgetExhausted))
        ));
    }
    fn reseal(bytes: &mut [u8], slot: usize) {
        let prefix: [u8; PREFIX] = bytes[..PREFIX].try_into().unwrap();
        let start = PREFIX + slot * SLOT;
        let hash = checksum(DOMAIN, &prefix, &bytes[start..start + SLOT - HASH]);
        bytes[start + SLOT - HASH..start + SLOT].copy_from_slice(&hash);
    }

    fn v1_slot(
        prefix: &[u8; PREFIX],
        generation: u64,
        accounts: &BTreeMap<Key, Account>,
    ) -> Vec<u8> {
        let mut bytes = vec![0; V1_SLOT];
        bytes[..8].copy_from_slice(&generation.to_be_bytes());
        bytes[8..10].copy_from_slice(&(accounts.len() as u16).to_be_bytes());
        for (i, ((grant, cap), account)) in accounts.iter().enumerate() {
            let start = V1_HEADER + i * ROW;
            bytes[start..start + 32].copy_from_slice(grant);
            bytes[start + 32] = *cap;
            bytes[start + 33..start + 41].copy_from_slice(&account.limit.to_be_bytes());
            bytes[start + 41..start + ROW].copy_from_slice(&account.reserved.to_be_bytes());
        }
        let hash = checksum(V1_DOMAIN, prefix, &bytes[..V1_SLOT - HASH]);
        bytes[V1_SLOT - HASH..].copy_from_slice(&hash);
        bytes
    }

    fn v1_bytes(
        first_generation: u64,
        first_accounts: &BTreeMap<Key, Account>,
        second_generation: u64,
        second_accounts: &BTreeMap<Key, Account>,
    ) -> Vec<u8> {
        let prefix = encode_prefix(V1_SCHEMA, NET, OWNER);
        let mut bytes = prefix.to_vec();
        bytes.extend(v1_slot(&prefix, first_generation, first_accounts));
        bytes.extend(v1_slot(&prefix, second_generation, second_accounts));
        bytes
    }

    #[test]
    fn reservations_credit_and_crash_burn() {
        assert_eq!(LENGTH, 362_628);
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
        assert!(Ledger::open(&temp.path(), [0; 6], OWNER, true).is_err());
        assert!(Ledger::open(&temp.path(), NET, [0; 32], true).is_err());
        let ledger = temp.open(true).unwrap();
        assert!(temp.open(true).is_err());
        assert!(temp.open(false).is_err());
        drop(ledger);
        assert!(Ledger::open(&temp.path(), [8; 6], OWNER, false).is_err());
        assert!(Ledger::open(&temp.path(), NET, [8; 32], false).is_err());
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(temp.open(false).is_err());
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = temp.0.path().join("link");
        symlink(temp.path(), &link).unwrap();
        assert!(Ledger::open(&link, NET, OWNER, false).is_err());
        assert!(Ledger::open(temp.0.path(), NET, OWNER, false).is_err());
    }

    #[derive(Debug, PartialEq)]
    struct PublishedState {
        active: usize,
        generation: u64,
        accounts: BTreeMap<Key, Account>,
        retired: BTreeSet<[u8; 32]>,
    }

    impl PublishedState {
        fn snapshot(ledger: &Ledger) -> Self {
            Self {
                active: ledger.active,
                generation: ledger.generation,
                accounts: ledger.accounts.clone(),
                retired: ledger.retired.clone(),
            }
        }
    }

    #[test]
    fn first_byte_failures_leave_reservation_retryable_and_unpublished() {
        // None uses a real read-only descriptor instead of an injected persistence fault.
        for (stage, fault) in [
            ("seek", Some(Fault::Seek)),
            ("before write", Some(Fault::WriteBefore)),
            ("zero-byte partial write", Some(Fault::WritePartial(0))),
            ("read-only descriptor", None),
        ] {
            let temp = Temp::new();
            let mut ledger = temp.open(true).unwrap();
            ledger.charge(GRANT, 0, 2 * CHUNK, 1).unwrap();
            let before = PublishedState::snapshot(&ledger);
            ledger.fault = fault;
            if fault.is_none() {
                // The first write fails before any byte reaches the inactive slot.
                ledger.file.unlock().unwrap();
                ledger.file = File::open(temp.path()).unwrap();
            }
            let reserve = |ledger: &mut Ledger| ledger.charge([8; 32], 0, CHUNK, 1);
            let result = reserve(&mut ledger);
            assert!(matches!(result, Err(Error::Io(_))), "{stage}: {result:?}");
            assert!(ledger.healthy(), "{stage}");
            assert_eq!(PublishedState::snapshot(&ledger), before, "{stage}");

            if fault.is_some() {
                // A one-shot failure allows the same reservation on the same ledger.
                reserve(&mut ledger).unwrap_or_else(|error| panic!("{stage} retry: {error}"));
                assert!(ledger.healthy(), "{stage} retry");
            }
            drop(ledger);
            let mut ledger = temp
                .open(false)
                .unwrap_or_else(|error| panic!("{stage} reopen: {error}"));
            if fault.is_some() {
                assert_eq!(ledger.accounts.len(), 2, "{stage} reopen");
                assert_eq!(ledger.accounts[&(GRANT, 0)].credit, 0, "{stage} reopen");
            } else {
                let mut expected = before;
                expected.accounts.get_mut(&(GRANT, 0)).unwrap().credit = 0;
                assert_eq!(
                    PublishedState::snapshot(&ledger),
                    expected,
                    "{stage} reopen"
                );
                reserve(&mut ledger).unwrap_or_else(|error| panic!("{stage} retry: {error}"));
            }
        }
    }

    #[test]
    fn both_slots_are_required_and_one_lost_slot_needs_recovery() {
        let temp = Temp::new();
        let mut ledger = temp.open(true).unwrap();
        ledger.charge(GRANT, 0, 2 * CHUNK, 1).unwrap();
        drop(ledger);
        let original = std::fs::read(temp.path()).unwrap();
        for slot in 0..2 {
            let mut bytes = original.clone();
            bytes[PREFIX + slot * SLOT + SLOT - 1] ^= 1;
            temp.replace(&bytes);
            assert!(matches!(
                temp.open(false),
                Err(Error::Store(StoreError::GuestBudgetRecoveryRequired))
            ));
        }
        let mut both = original.clone();
        both[PREFIX + SLOT - 1] ^= 1;
        both[LENGTH - 1] ^= 1;
        temp.replace(&both);
        assert!(matches!(
            temp.open(false),
            Err(Error::Store(StoreError::GuestBudgetCorrupt))
        ));
        temp.replace(&original[..LENGTH - 1]);
        assert!(matches!(
            temp.open(false),
            Err(Error::Store(StoreError::GuestBudgetCorrupt))
        ));
        let mut oversized = original;
        oversized.push(0);
        temp.replace(&oversized);
        assert!(matches!(
            temp.open(false),
            Err(Error::Store(StoreError::GuestBudgetCorrupt))
        ));
        oversized.truncate(LENGTH);
        for (header, error) in [
            (b"BDGT\0\x01", StoreError::GuestBudgetCorrupt),
            (b"BDGT\0\x03", StoreError::GuestBudgetFormatIncompatible),
            (b"BAD!\0\x02", StoreError::GuestBudgetFormatIncompatible),
        ] {
            oversized[..6].copy_from_slice(header);
            temp.replace(&oversized);
            assert!(matches!(temp.open(false), Err(Error::Store(code)) if code == error));
            assert_eq!(std::fs::read(temp.path()).unwrap(), oversized);
        }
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
        for (offset, value) in [(8, 255), (10, 1), (ACCOUNTS + 32, 4), (ACCOUNTS + ROW, 1)] {
            let mut bytes = original.clone();
            bytes[start + offset] = value;
            reseal(&mut bytes, active);
            temp.replace(&bytes);
            assert!(temp.open(false).is_err());
        }
        for range in [
            ACCOUNTS..ACCOUNTS + 32,
            ACCOUNTS + 33..ACCOUNTS + 41,
            ACCOUNTS + 41..ACCOUNTS + ROW,
        ] {
            let mut bytes = original.clone();
            bytes[start + range.start..start + range.end].fill(0);
            reseal(&mut bytes, active);
            temp.replace(&bytes);
            assert!(temp.open(false).is_err());
        }
        let mut bytes = original;
        bytes[start + ACCOUNTS + 41..start + ACCOUNTS + ROW]
            .copy_from_slice(&(CHUNK + 1).to_be_bytes());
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
        for (offset, value) in [
            (ACCOUNTS + 33, 3 * CHUNK),
            (ACCOUNTS + 41, CHUNK - 1),
            (0, 1),
            (0, 4),
        ] {
            let mut bytes = original.clone();
            bytes[start + offset..start + offset + 8].copy_from_slice(&value.to_be_bytes());
            reseal(&mut bytes, active);
            temp.replace(&bytes);
            assert!(temp.open(false).is_err());
        }
        let mut bytes = original;
        bytes[start + 8..start + SLOT - HASH].fill(0);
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
        let row = bytes[start + ACCOUNTS..start + ACCOUNTS + ROW].to_vec();
        bytes[start + ACCOUNTS + ROW..start + ACCOUNTS + 2 * ROW].copy_from_slice(&row);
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
        bytes.extend(encode(
            &ledger.prefix,
            0,
            &BTreeMap::new(),
            &BTreeSet::new(),
        ));
        bytes.extend(encode(&ledger.prefix, 1, &accounts, &BTreeSet::new()));
        drop(ledger);
        temp.replace(&bytes);
        let mut ledger = temp.open(false).unwrap();
        ledger.charge(GRANT, 0, u64::MAX, 7).unwrap();
        assert_eq!(ledger.accounts[&(GRANT, 0)].reserved, u64::MAX);
        assert!(ledger.charge(GRANT, 0, u64::MAX, 1).is_err());
    }

    #[test]
    fn complete_v1_ledger_migrates_to_v2_and_preserves_reservations() {
        let temp = Temp::new();
        let mut accounts = BTreeMap::new();
        accounts.insert(
            (GRANT, 0),
            Account {
                limit: 2 * CHUNK,
                reserved: CHUNK,
                credit: 0,
            },
        );
        accounts.insert(
            (GRANT, 1),
            Account {
                limit: CHUNK,
                reserved: 1,
                credit: 0,
            },
        );
        temp.replace(&v1_bytes(0, &BTreeMap::new(), 1, &accounts));
        let mut ledger = temp.open(false).unwrap();
        assert_eq!(ledger.generation, 1);
        assert_eq!(ledger.accounts, accounts);
        assert_eq!(ledger.accounts[&(GRANT, 0)].credit, 0);
        assert!(ledger.retired.is_empty());
        assert_eq!(std::fs::metadata(temp.path()).unwrap().len(), LENGTH as u64);
        let migration = temp.0.path().join(format!("budget{MIGRATION_SUFFIX}"));
        assert!(!migration.exists());
        let upgraded = std::fs::read(temp.path()).unwrap();
        assert_eq!(&upgraded[..6], b"BDGT\0\x02");
        ledger.charge(GRANT, 0, 2 * CHUNK, 1).unwrap();
        drop(ledger);
        let ledger = temp.open(false).unwrap();
        assert_eq!(ledger.accounts[&(GRANT, 0)].reserved, 2 * CHUNK);
        assert_eq!(ledger.accounts[&(GRANT, 0)].credit, 0);
    }

    #[test]
    fn reclamation_is_explicit_durable_and_never_evicts_for_capacity() {
        let temp = Temp::new();
        let other = [8; 32];
        let fresh = [7; 32];
        let mut ledger = temp.open(true).unwrap();
        ledger.charge(GRANT, 0, 2 * CHUNK, 1).unwrap();
        ledger.charge(GRANT, 1, CHUNK, 1).unwrap();
        ledger.charge(other, 0, CHUNK, 1).unwrap();
        let before = PublishedState::snapshot(&ledger);
        let generation = before.generation;
        // A non-mutating failure leaves the account, tombstone set and generation retryable.
        ledger.fault = Some(Fault::WriteBefore);
        let result = ledger.reclaim(&BTreeSet::from([GRANT]));
        assert!(
            matches!(result, Err(Error::Io(_))),
            "reclaim before write: {result:?}"
        );
        assert!(ledger.healthy(), "reclaim before write");
        assert!(ledger.retired.is_empty(), "reclaim before write");
        assert!(
            ledger.accounts.contains_key(&(GRANT, 0)),
            "reclaim before write"
        );
        assert_eq!(
            PublishedState::snapshot(&ledger),
            before,
            "reclaim before write"
        );

        ledger.reclaim(&BTreeSet::from([GRANT])).unwrap();
        assert_eq!(ledger.generation, generation + 1);
        assert!(!ledger.accounts.keys().any(|(grant, _)| *grant == GRANT));
        assert!(ledger.retired.contains(&GRANT));
        // Repeating an already durable retirement is a no-op, not another generation burn.
        ledger.reclaim(&BTreeSet::from([GRANT])).unwrap();
        assert_eq!(ledger.generation, generation + 1);
        for cap in [0, 1] {
            assert!(matches!(
                ledger.charge(GRANT, cap, CHUNK, 1),
                Err(Error::Store(StoreError::GuestBudgetRetired))
            ));
        }
        // Capacity released by that explicit retirement can admit a different Grant.
        ledger.charge(fresh, 0, CHUNK, 1).unwrap();
        drop(ledger);
        let mut ledger = temp.open(false).unwrap();
        assert!(ledger.retired.contains(&GRANT));
        assert!(ledger.accounts.contains_key(&(fresh, 0)));
        assert!(ledger.accounts.contains_key(&(other, 0)));
        assert!(matches!(
            ledger.charge(GRANT, 0, CHUNK, 1),
            Err(Error::Store(StoreError::GuestBudgetRetired))
        ));
    }

    #[test]
    fn tombstone_capacity_fails_closed_without_eviction() {
        let temp = Temp::new();
        let ledger = temp.open(true).unwrap();
        let prefix = ledger.prefix;
        let mut retired = BTreeSet::new();
        for index in 0..TOMBSTONES {
            let mut grant = [0; 32];
            grant[..8].copy_from_slice(&((index as u64) + 1).to_be_bytes());
            retired.insert(grant);
        }
        let mut bytes = prefix.to_vec();
        bytes.extend(encode(&prefix, 0, &BTreeMap::new(), &BTreeSet::new()));
        bytes.extend(encode(&prefix, 1, &BTreeMap::new(), &retired));
        drop(ledger);
        temp.replace(&bytes);
        let mut ledger = temp.open(false).unwrap();
        assert_eq!(ledger.retired.len(), TOMBSTONES);
        ledger.charge(GRANT, 0, CHUNK, 1).unwrap();
        assert!(matches!(
            ledger.reclaim(&BTreeSet::from([GRANT])),
            Err(Error::Store(StoreError::GuestBudgetTombstonesFull))
        ));
        assert!(!ledger.retired.contains(&GRANT));
        assert_eq!(ledger.accounts[&(GRANT, 0)].reserved, CHUNK);
        assert_eq!(ledger.generation, 2);
    }

    #[derive(Clone, Copy, Debug)]
    enum Mutation {
        Reserve,
        Reclaim,
    }

    impl Mutation {
        fn apply(self, ledger: &mut Ledger) -> Result<()> {
            match self {
                Self::Reserve => ledger.charge(GRANT, 0, CHUNK, CHUNK),
                Self::Reclaim => ledger.reclaim(&BTreeSet::from([GRANT])),
            }
        }
    }

    #[test]
    fn ambiguous_persistence_fails_closed_until_locked_reopen() {
        for mutation in [Mutation::Reserve, Mutation::Reclaim] {
            for (fault, complete_slot) in [
                (Fault::WritePartial(ACCOUNTS + 8), false),
                (Fault::Sync, true),
            ] {
                let stage = format!("{mutation:?} at {fault:?}");
                let temp = Temp::new();
                let mut ledger = temp.open(true).unwrap();
                if matches!(mutation, Mutation::Reclaim) {
                    ledger.charge(GRANT, 0, CHUNK, 1).unwrap();
                }
                let before = PublishedState::snapshot(&ledger);
                ledger.fault = Some(fault);
                let result = mutation.apply(&mut ledger);
                assert!(
                    matches!(
                        result,
                        Err(Error::Store(StoreError::GuestBudgetRecoveryRequired))
                    ),
                    "{stage}: {result:?}"
                );
                assert!(!ledger.healthy(), "{stage}");
                assert_eq!(PublishedState::snapshot(&ledger), before, "{stage}");
                // Even a charge that could have used the old RAM credit must fail closed.
                for (operation, result) in [
                    ("charge", ledger.charge(GRANT, 0, CHUNK, 1)),
                    ("reclaim", ledger.reclaim(&BTreeSet::from([GRANT]))),
                ] {
                    assert!(
                        matches!(
                            result,
                            Err(Error::Store(StoreError::GuestBudgetRecoveryRequired))
                        ),
                        "{stage} retry {operation}: {result:?}"
                    );
                }
                drop(ledger);
                let reopened = temp.open(false);
                if !complete_slot {
                    match reopened {
                        Err(Error::Store(StoreError::GuestBudgetRecoveryRequired)) => {}
                        Err(error) => panic!("{stage}: torn slot misclassified: {error}"),
                        Ok(_) => panic!("{stage}: torn slot accepted"),
                    }
                    continue;
                }
                // A complete newer slot is unambiguous: recover disk state, never RAM credit.
                let mut ledger = reopened.unwrap_or_else(|error| panic!("{stage} reopen: {error}"));
                assert_eq!(ledger.generation, before.generation + 1, "{stage} reopen");
                let expected: fn(&Error) -> bool = match mutation {
                    Mutation::Reserve => {
                        assert_eq!(ledger.accounts[&(GRANT, 0)].reserved, CHUNK, "{stage}");
                        assert_eq!(ledger.accounts[&(GRANT, 0)].credit, 0, "{stage}");
                        |error| matches!(error, Error::Rpc(RpcFailure::GuestBudgetExhausted))
                    }
                    Mutation::Reclaim => {
                        assert!(ledger.retired.contains(&GRANT), "{stage}");
                        assert!(!ledger.accounts.contains_key(&(GRANT, 0)), "{stage}");
                        |error| matches!(error, Error::Store(StoreError::GuestBudgetRetired))
                    }
                };
                let result = ledger.charge(GRANT, 0, CHUNK, 1);
                assert!(
                    matches!(&result, Err(error) if expected(error)),
                    "{stage} reopened charge: {result:?}"
                );
            }
        }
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
            Err(Error::Store(StoreError::GuestBudgetLocked))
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
            Err(Error::Store(StoreError::GuestBudgetLocked))
        ));
        drop(ledger);
        let reopened = temp
            .open(false)
            .expect("the parent retired the only logical ledger owner");
        assert_eq!(reopened.accounts[&(GRANT, 0)].reserved, CHUNK);
        assert_eq!(reopened.accounts[&(GRANT, 0)].credit, 0);
        assert!(matches!(
            temp.open(false),
            Err(Error::Store(StoreError::GuestBudgetLocked))
        ));
        drop(reopened);
        drop(child);
    }

    #[test]
    fn full_ledger_retains_accounts_and_generation_exhaustion_is_distinct() {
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
        bytes.extend(encode(
            &ledger.prefix,
            0,
            &BTreeMap::new(),
            &BTreeSet::new(),
        ));
        bytes.extend(encode(&ledger.prefix, 1, &accounts, &BTreeSet::new()));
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
        assert!(matches!(
            ledger.charge(key.0, key.1, 2, 1),
            Err(Error::Store(StoreError::GuestBudgetGenerationExhausted))
        ));
        assert!(!ledger.healthy());
        assert!(matches!(
            ledger.charge(key.0, key.1, 2, 1),
            Err(Error::Store(StoreError::GuestBudgetGenerationExhausted))
        ));
    }
}
