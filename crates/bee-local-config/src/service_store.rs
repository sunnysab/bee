//! Bounded durable service fact store (`service.state`); not an authorization verdict.
//!
//! The store persists already accepted public signed objects plus restore hints
//! (observed expiry / historical parent). Typed service handling must still restore members,
//! Policy/Grant/Consent state and verify any current lease before authorizing.
#[cfg(windows)]
use crate::ProtectedDir;
use crate::{journal::Journal, slot_checksum};
use bee_core::RpcFailure;
use bee_core::{
    Error, NetworkId, NodeId, Result, StoreError,
    membership::{TICKET_LEN, Ticket},
    service::{
        Kind, Record,
        policy::{Effect, Event},
    },
};
use bee_wire::control::{SERVICE_OBJECT_MAX, SERVICE_OBJECT_MIN};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};
#[cfg(unix)]
use std::{
    fs::{DirBuilder, OpenOptions},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
};

const PREFIX: usize = 42;
const CAPACITY: usize = 4096;
const RECORD_MAX: usize = SERVICE_OBJECT_MAX;
const ROW: usize = 2 + RECORD_MAX + TICKET_LEN + 1;
const SLOT: usize = 8 + 2 + 1 + CAPACITY * ROW + 32;
const LENGTH: usize = PREFIX + 2 * SLOT;
const MAX_AUTHORITIES: usize = 4;
const MAGIC: [u8; 4] = *b"FACT";
const DOMAIN: &[u8] = b"mesh-service-fact-store-v1\0";

const FLAG_ROW_EXPIRED: u8 = 1;
const FLAG_ROW_HISTORICAL: u8 = 2;
const FLAG_SLOT_UNAVAILABLE: u8 = 1;

pub const SERVICE_SEQUENCE: &str = "service.sequence";
pub const SERVICE_STATE: &str = "service.state";

/// A rejoined identity starts with an empty service history and a fresh sequence space.
pub fn initialize_rejoin(directory: &Path, network: NetworkId, owner: NodeId, authorities: &[[u8; 32]]) -> Result<()> {
    #[cfg(unix)]
    DirBuilder::new().mode(0o700).create(directory)?;
    #[cfg(windows)]
    let _directory = ProtectedDir::create(directory)?;
    let journal = Journal::open(&directory.join(SERVICE_SEQUENCE), network, owner)?;
    if !journal.was_created() {
        return Err(Error::Invalid("SERVICE_STATE_PAIR_MISMATCH"));
    }
    let _store = Store::open(
        &directory.join(SERVICE_STATE),
        network,
        owner,
        authorities.to_vec(),
        true,
    )?;
    #[cfg(unix)]
    File::open(directory)?.sync_all()?;
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub record: Record,
    /// Must be `None` exactly for `GuestConsent`.
    pub ticket: Option<Ticket>,
    pub expired: bool,
    pub historical: bool,
}

pub struct Store {
    file: File,
    #[cfg(windows)]
    _directory: ProtectedDir,
    prefix: [u8; PREFIX],
    network: NetworkId,
    authorities: Vec<[u8; 32]>,
    generation: u64,
    active: usize,
    rows: Vec<Row>,
    unavailable: bool,
    poisoned: bool,
}

fn validate_authorities(authorities: &[[u8; 32]]) -> Result<()> {
    if authorities.is_empty() || authorities.len() > MAX_AUTHORITIES {
        return Err(Error::Invalid("BAD_SERVICE_AUTHORITY_SET"));
    }
    let mut unique = BTreeSet::new();
    for authority in authorities {
        if *authority == [0; 32] || !unique.insert(*authority) {
            return Err(Error::Invalid("BAD_SERVICE_AUTHORITY_SET"));
        }
    }
    Ok(())
}

#[cfg(test)]
std::thread_local! {
    static CHECK_ROW_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Structural, signature, ticket and role checks; returns the ObjectID.
fn check_row(row: &Row, network: NetworkId, authorities: &[[u8; 32]]) -> Result<[u8; 32]> {
    #[cfg(test)]
    CHECK_ROW_CALLS.with(|calls| calls.set(calls.get() + 1));
    row.record.verify_signature(network)?;
    if row.historical && row.record.claims.kind != Kind::Policy {
        return Err(Error::Invalid("SERVICE_STATE_HISTORICAL_KIND"));
    }
    match (row.record.claims.kind == Kind::GuestConsent, &row.ticket) {
        (true, None) => {}
        (true, Some(_)) => return Err(Error::Invalid("SERVICE_STATE_TICKET_UNEXPECTED")),
        (false, None) => return Err(Error::Invalid("SERVICE_STATE_TICKET_REQUIRED")),
        (false, Some(ticket)) => {
            ticket.verify(network, authorities, row.record.claims.issued)?;
            if ticket.claims.subject != row.record.origin {
                return Err(Error::Invalid("SERVICE_STATE_TICKET_SUBJECT"));
            }
            if ticket.claims.revision != row.record.claims.issuer_revision {
                return Err(Error::Invalid("SERVICE_STATE_TICKET_REVISION"));
            }
            if ticket.claims.revoked {
                return Err(Error::Invalid("SERVICE_STATE_TICKET_REVOKED"));
            }
        }
    }
    row.record.id()
}

/// Encodes an already validated row.
fn encode_row(row: &Row) -> Result<[u8; ROW]> {
    let record = row.record.encode()?;
    let length = record.len();
    if !(SERVICE_OBJECT_MIN..=SERVICE_OBJECT_MAX).contains(&length) {
        return Err(Error::Invalid("SERVICE_STATE_RECORD_LENGTH"));
    }
    let mut bytes = [0; ROW];
    bytes[..2].copy_from_slice(&(length as u16).to_be_bytes());
    bytes[2..2 + length].copy_from_slice(&record);
    if let Some(ticket) = &row.ticket {
        bytes[2 + RECORD_MAX..2 + RECORD_MAX + TICKET_LEN].copy_from_slice(&ticket.encode()?);
    }
    bytes[ROW - 1] = u8::from(row.expired) | (u8::from(row.historical) << 1);
    Ok(bytes)
}

fn decode_row(bytes: &[u8], network: NetworkId, authorities: &[[u8; 32]]) -> Result<([u8; 32], Row)> {
    let corrupt = || Error::Store(StoreError::ServiceStateCorrupt);
    if bytes.len() != ROW {
        return Err(corrupt());
    }
    let length = u16::from_be_bytes(bytes[..2].try_into().expect("fixed row")) as usize;
    if !(SERVICE_OBJECT_MIN..=SERVICE_OBJECT_MAX).contains(&length) {
        return Err(corrupt());
    }
    if bytes[2 + length..2 + RECORD_MAX].iter().any(|byte| *byte != 0) {
        return Err(corrupt());
    }
    let flags = bytes[ROW - 1];
    if flags & !(FLAG_ROW_EXPIRED | FLAG_ROW_HISTORICAL) != 0 {
        return Err(corrupt());
    }
    let record = Record::decode(&bytes[2..2 + length]).map_err(|_| corrupt())?;
    let ticket_bytes = &bytes[2 + RECORD_MAX..ROW - 1];
    let ticket = if record.claims.kind == Kind::GuestConsent {
        if ticket_bytes.iter().any(|byte| *byte != 0) {
            return Err(corrupt());
        }
        None
    } else {
        Some(Ticket::decode(ticket_bytes).map_err(|_| corrupt())?)
    };
    let row = Row {
        record,
        ticket,
        expired: flags & FLAG_ROW_EXPIRED != 0,
        historical: flags & FLAG_ROW_HISTORICAL != 0,
    };
    let id = check_row(&row, network, authorities).map_err(|_| corrupt())?;
    Ok((id, row))
}

fn decode_slot(
    prefix: &[u8; PREFIX],
    network: NetworkId,
    authorities: &[[u8; 32]],
    bytes: &[u8],
) -> Result<(u64, bool, Vec<Row>)> {
    let corrupt = || Error::Store(StoreError::ServiceStateCorrupt);
    if bytes.len() != SLOT || slot_checksum(DOMAIN, prefix, &bytes[..SLOT - 32]) != bytes[SLOT - 32..] {
        return Err(corrupt());
    }
    let generation = u64::from_be_bytes(bytes[..8].try_into().expect("fixed slot"));
    let count = u16::from_be_bytes(bytes[8..10].try_into().expect("fixed slot")) as usize;
    let flags = bytes[10];
    if count > CAPACITY || flags & !FLAG_SLOT_UNAVAILABLE != 0 {
        return Err(corrupt());
    }
    let rows_end = 11 + count * ROW;
    if bytes[rows_end..SLOT - 32].iter().any(|byte| *byte != 0) {
        return Err(corrupt());
    }
    let mut rows = Vec::with_capacity(count);
    let mut previous = None;
    for row in bytes[11..rows_end].as_chunks::<ROW>().0 {
        let (id, row) = decode_row(row, network, authorities).map_err(|_| corrupt())?;
        if previous.is_some_and(|previous| previous >= id) {
            return Err(corrupt());
        }
        previous = Some(id);
        rows.push(row);
    }
    Ok((generation, flags & FLAG_SLOT_UNAVAILABLE != 0, rows))
}

fn encode_slot(prefix: &[u8; PREFIX], generation: u64, rows: &[Row], unavailable: bool) -> Result<Vec<u8>> {
    if rows.len() > CAPACITY {
        return Err(Error::Store(StoreError::ServiceStateFull));
    }
    let mut bytes = vec![0; SLOT];
    bytes[..8].copy_from_slice(&generation.to_be_bytes());
    bytes[8..10].copy_from_slice(&(rows.len() as u16).to_be_bytes());
    bytes[10] = u8::from(unavailable);
    for (index, row) in rows.iter().enumerate() {
        let start = 11 + index * ROW;
        bytes[start..start + ROW].copy_from_slice(&encode_row(row)?);
    }
    let hash = slot_checksum(DOMAIN, prefix, &bytes[..SLOT - 32]);
    bytes[SLOT - 32..].copy_from_slice(&hash);
    Ok(bytes)
}

fn write_initial(file: &mut File, prefix: &[u8; PREFIX]) -> Result<()> {
    file.write_all(prefix)?;
    file.write_all(&encode_slot(prefix, 1, &[], false)?)?;
    file.write_all(&encode_slot(prefix, 0, &[], false)?)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(unix)]
fn unix_open(path: &Path, initialize: bool, prefix: &[u8; PREFIX]) -> Result<File> {
    let options = || {
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        options
    };
    let mut file = if initialize {
        match options().create_new(true).open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(Error::Store(StoreError::ServiceStateExists));
            }
            Err(error) => return Err(error.into()),
        }
    } else {
        match options().open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error::Store(StoreError::ServiceStateRequired));
            }
            Err(error) => return Err(error.into()),
        }
    };
    file.try_lock()
        .map_err(|_| Error::Store(StoreError::ServiceStateLocked))?;
    let metadata = file.metadata()?;
    let uid = rustix::process::geteuid().as_raw();
    if !metadata.is_file() || metadata.uid() != uid || metadata.permissions().mode() & 0o077 != 0 {
        return Err(Error::Store(StoreError::UnsafeServiceState));
    }
    if initialize {
        write_initial(&mut file, prefix)?;
        File::open(
            path.parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?
        .sync_all()?;
    }
    Ok(file)
}

#[cfg(windows)]
fn windows_open(path: &Path, initialize: bool, prefix: &[u8; PREFIX]) -> Result<(File, ProtectedDir)> {
    use std::{ffi::OsStr, io};

    let parent = path.parent().ok_or(Error::Store(StoreError::UnsafeServiceState))?;
    let name = path.file_name().ok_or(Error::Store(StoreError::UnsafeServiceState))?;
    let directory = ProtectedDir::open(parent)?;
    if initialize {
        let nonce: [u8; 16] = bee_core::random()?;
        let staging = format!("bee-service-{:032x}.staging", u128::from_be_bytes(nonce));
        let mut file = directory.create_staging_file(OsStr::new(&staging))?;
        let result = (|| {
            file.try_lock()
                .map_err(|_| Error::Store(StoreError::ServiceStateLocked))?;
            write_initial(&mut file, prefix)?;
            directory.publish_file(&file, name).map_err(|error| {
                if error.kind() == io::ErrorKind::AlreadyExists {
                    Error::Store(StoreError::ServiceStateExists)
                } else {
                    error.into()
                }
            })
        })();
        if let Err(error) = result {
            ProtectedDir::discard(&file)?;
            return Err(error);
        }
        Ok((file, directory))
    } else {
        let file = directory.open_file(name, true).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                Error::Store(StoreError::ServiceStateRequired)
            } else if error.raw_os_error() == Some(windows::Win32::Foundation::ERROR_SHARING_VIOLATION.0 as i32) {
                Error::Store(StoreError::ServiceStateLocked)
            } else {
                error.into()
            }
        })?;
        file.try_lock()
            .map_err(|_| Error::Store(StoreError::ServiceStateLocked))?;
        Ok((file, directory))
    }
}

impl Store {
    /// The caller supplies an owned, trusted directory. `initialize` requires a new file;
    /// otherwise a missing file is `SERVICE_STATE_REQUIRED` and an existing one is loaded.
    pub fn open(
        path: &Path,
        network: NetworkId,
        owner: NodeId,
        authorities: Vec<[u8; 32]>,
        initialize: bool,
    ) -> Result<Self> {
        if network == [0; 6] || owner == [0; 32] {
            return Err(Error::Invalid("BAD_SERVICE_STATE_CONTEXT"));
        }
        validate_authorities(&authorities)?;
        let mut prefix = [0; PREFIX];
        prefix[..4].copy_from_slice(&MAGIC);
        prefix[4..10].copy_from_slice(&network);
        prefix[10..].copy_from_slice(&owner);
        #[cfg(unix)]
        let mut file = unix_open(path, initialize, &prefix)?;
        #[cfg(windows)]
        let (mut file, directory) = windows_open(path, initialize, &prefix)?;
        if file.metadata()?.len() != LENGTH as u64 {
            return Err(Error::Store(StoreError::ServiceStateCorrupt));
        }
        let mut bytes = vec![0; LENGTH];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut bytes)?;
        if bytes[..4] != MAGIC {
            return Err(Error::Store(StoreError::ServiceStateFormatIncompatible));
        }
        if bytes[..PREFIX] != prefix {
            return Err(Error::Store(StoreError::ServiceStateContext));
        }
        let first = decode_slot(&prefix, network, &authorities, &bytes[PREFIX..PREFIX + SLOT])?;
        let second = decode_slot(&prefix, network, &authorities, &bytes[PREFIX + SLOT..])?;
        let (active, newer, older) = if first.0 > second.0 {
            (0, first, second)
        } else {
            (1, second, first)
        };
        if older.0.checked_add(1) != Some(newer.0) {
            return Err(Error::Store(StoreError::ServiceStateCorrupt));
        }
        if older.1 && !newer.1 {
            return Err(Error::Store(StoreError::ServiceStateCorrupt));
        }
        Self::check_retention(&older.2, &newer.2).map_err(|_| Error::Store(StoreError::ServiceStateCorrupt))?;
        Ok(Self {
            file,
            #[cfg(windows)]
            _directory: directory,
            prefix,
            network,
            authorities,
            generation: newer.0,
            active,
            rows: newer.2,
            unavailable: newer.1,
            poisoned: false,
        })
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn fail_writes_for_test(&mut self, path: &Path) -> Result<()> {
        self.file = File::open(path)?;
        Ok(())
    }

    pub fn ensure_healthy(&self) -> Result<()> {
        if self.poisoned {
            return Err(Error::Rpc(RpcFailure::ServiceStatePoisoned));
        }
        Ok(())
    }

    pub fn generation(&self) -> Result<u64> {
        self.ensure_healthy()?;
        Ok(self.generation)
    }

    pub fn rows(&self) -> Result<&[Row]> {
        self.ensure_healthy()?;
        Ok(&self.rows)
    }

    pub fn unavailable(&self) -> Result<bool> {
        self.ensure_healthy()?;
        Ok(self.unavailable)
    }

    fn sorted_rows(&self, rows: &[Row]) -> Result<Vec<Row>> {
        if rows.len() > CAPACITY {
            return Err(Error::Store(StoreError::ServiceStateFull));
        }
        let verified: BTreeMap<_, _> = self
            .rows
            .iter()
            .map(|row| Ok((row.record.id()?, row)))
            .collect::<Result<_>>()?;
        let mut keyed = Vec::with_capacity(rows.len());
        for row in rows {
            let id = row.record.id()?;
            if row.historical && row.record.claims.kind != Kind::Policy {
                return Err(Error::Invalid("SERVICE_STATE_HISTORICAL_KIND"));
            }
            // Only immutable facts verified on open or a successful commit are reusable.
            if !verified
                .get(&id)
                .is_some_and(|old| old.record == row.record && old.ticket == row.ticket)
            {
                check_row(row, self.network, &self.authorities)?;
            }
            keyed.push((id, row.clone()));
        }
        keyed.sort_by_key(|entry| entry.0);
        for pair in keyed.windows(2) {
            if pair[0].0 == pair[1].0 {
                return Err(Error::Invalid("SERVICE_STATE_DUPLICATE"));
            }
        }
        Ok(keyed.into_iter().map(|(_, row)| row).collect())
    }

    /// Accepted negative facts never disappear, and observed flags on retained rows are
    /// sticky. Policy saturation may replace a key's Allows with a signed denial in the
    /// same generation; a reopened Policy must not fall back to any of those Allows.
    fn check_retention(previous: &[Row], rows: &[Row]) -> Result<()> {
        let dropped = || Error::Store(StoreError::ServiceStateFactDropped);
        let mut next = BTreeMap::new();
        for row in rows {
            next.insert(row.record.id()?, row);
        }
        let mut suppressed = BTreeSet::new();
        for old in previous {
            match next.get(&old.record.id()?) {
                None => match old.record.claims.kind {
                    Kind::Policy => {
                        let event = Event::decode_body(&old.record.body).map_err(|_| dropped())?;
                        if event.effect != Effect::Allow {
                            return Err(dropped());
                        }
                        suppressed.insert(event.key);
                    }
                    Kind::GuestGrant | Kind::Revocation | Kind::GuestConsent => return Err(dropped()),
                    _ => {}
                },
                Some(new) => {
                    if old.expired && !new.expired {
                        return Err(Error::Store(StoreError::ServiceStateExpiredCleared));
                    }
                    if old.historical && !new.historical {
                        return Err(Error::Store(StoreError::ServiceStateHistoricalCleared));
                    }
                }
            }
        }
        if !suppressed.is_empty() {
            let mut replaced = BTreeSet::new();
            for row in rows.iter().filter(|row| row.record.claims.kind == Kind::Policy) {
                let event = Event::decode_body(&row.record.body).map_err(|_| dropped())?;
                if suppressed.contains(&event.key) {
                    if event.effect == Effect::Allow {
                        return Err(dropped());
                    }
                    replaced.insert(event.key);
                }
            }
            // Every suppressed key still carries a denial; the candidate has already
            // passed record signature and ticket checks.
            if suppressed != replaced {
                return Err(dropped());
            }
        }
        Ok(())
    }

    /// Validates the whole candidate first. Any write/sync failure poisons the store and
    /// never publishes the candidate or falls back to the previously active slot.
    pub fn commit(&mut self, rows: &[Row], unavailable: bool) -> Result<()> {
        self.ensure_healthy()?;
        if self.unavailable && !unavailable {
            return Err(Error::Store(StoreError::ServiceStateUnavailableSticky));
        }
        let next = self.sorted_rows(rows)?;
        Self::check_retention(&self.rows, &next)?;
        if next == self.rows && unavailable == self.unavailable {
            return Ok(());
        }
        let generation = match self.generation.checked_add(1) {
            Some(generation) => generation,
            None => {
                self.poisoned = true;
                return Err(Error::Store(StoreError::ServiceStateGenerationExhausted));
            }
        };
        let bytes = encode_slot(&self.prefix, generation, &next, unavailable)?;
        self.poisoned = true;
        let inactive = 1 - self.active;
        self.file.seek(SeekFrom::Start((PREFIX + inactive * SLOT) as u64))?;
        self.file.write_all(&bytes)?;
        self.file.sync_all()?;
        self.rows = next;
        self.generation = generation;
        self.active = inactive;
        self.unavailable = unavailable;
        self.poisoned = false;
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::test_support::TempDir;
    use bee_core::{identity::Identity, membership::TicketClaims, service::RecordClaims};

    const NET: NetworkId = [7; 6];
    const OWNER: NodeId = [3; 32];
    const WALL: u64 = 1_000;

    struct Temp(TempDir);
    impl Temp {
        fn new() -> Self {
            Self(TempDir::new("bee-state"))
        }
        fn path(&self) -> std::path::PathBuf {
            self.0.path().join("service.state")
        }
    }

    fn open(temp: &Temp, root: &Identity, initialize: bool) -> Result<Store> {
        Store::open(&temp.path(), NET, OWNER, vec![root.public()], initialize)
    }

    fn expires(kind: Kind) -> u64 {
        match kind {
            Kind::Policy => u64::MAX,
            Kind::ServiceInstance => WALL + 30,
            _ => WALL + 3600,
        }
    }

    fn row(root: &Identity, subject: &Identity, kind: Kind) -> Row {
        let record = Record::signed(
            subject,
            RecordClaims {
                kind,
                network: NET,
                issuer_revision: if kind == Kind::GuestConsent { 0 } else { 1 },
                sequence: 1,
                issued: WALL,
                not_before: WALL,
                expires: expires(kind),
            },
            vec![kind as u8],
        )
        .unwrap();
        let ticket = (kind != Kind::GuestConsent).then(|| {
            Ticket::sign(
                TicketClaims {
                    network: NET,
                    subject: subject.public(),
                    revision: 1,
                    not_before: WALL,
                    expires: WALL + 3600,
                    relay: true,
                    data: true,
                    revoked: false,
                },
                root,
            )
            .unwrap()
        });
        Row {
            record,
            ticket,
            expired: false,
            historical: false,
        }
    }

    fn reseal(bytes: &mut [u8], slot: usize) {
        let start = PREFIX + slot * SLOT;
        let mut prefix = [0; PREFIX];
        prefix.copy_from_slice(&bytes[..PREFIX]);
        let hash = slot_checksum(DOMAIN, &prefix, &bytes[start..start + SLOT - 32]);
        bytes[start + SLOT - 32..start + SLOT].copy_from_slice(&hash);
    }

    #[test]
    fn verified_facts_skip_signatures_but_not_flags_or_changed_candidates() {
        let temp = Temp::new();
        let root = Identity::generate().unwrap();
        let subject = Identity::generate().unwrap();
        let mut store = open(&temp, &root, true).unwrap();
        let mut policy = row(&root, &subject, Kind::Policy);
        let mut consent = row(&root, &subject, Kind::GuestConsent);
        store.commit(&[policy.clone(), consent.clone()], false).unwrap();
        CHECK_ROW_CALLS.with(|calls| calls.set(0));
        store.commit(&[policy.clone(), consent.clone()], false).unwrap();
        policy.expired = true;
        policy.historical = true;
        consent.expired = true;
        store.commit(&[policy.clone(), consent.clone()], false).unwrap();
        assert_eq!(CHECK_ROW_CALLS.with(|calls| calls.get()), 0);
        let mut bad = consent.clone();
        bad.historical = true;
        assert!(matches!(
            store.commit(&[policy.clone(), bad], false),
            Err(Error::Invalid("SERVICE_STATE_HISTORICAL_KIND"))
        ));
        assert_eq!(CHECK_ROW_CALLS.with(|calls| calls.get()), 0);
        let extra = row(&root, &Identity::generate().unwrap(), Kind::Policy);
        store
            .commit(&[policy.clone(), consent.clone(), extra.clone()], false)
            .unwrap();
        assert_eq!(CHECK_ROW_CALLS.with(|calls| calls.get()), 1);
        let before = std::fs::read(temp.path()).unwrap();
        let mut changed_record = policy.clone();
        changed_record.record.claims.sequence += 1;
        let mut changed_ticket = policy.clone();
        changed_ticket.ticket.as_mut().unwrap().claims.data = false;
        assert_eq!(changed_ticket.record.id().unwrap(), policy.record.id().unwrap());
        let mut new_invalid = row(&root, &Identity::generate().unwrap(), Kind::Policy);
        new_invalid.ticket.as_mut().unwrap().claims.data = false;
        for bad in [changed_record, changed_ticket, new_invalid] {
            CHECK_ROW_CALLS.with(|calls| calls.set(0));
            assert!(
                store
                    .commit(&[policy.clone(), consent.clone(), extra.clone(), bad], false)
                    .is_err()
            );
            assert_eq!(CHECK_ROW_CALLS.with(|calls| calls.get()), 1);
            assert_eq!(std::fs::read(temp.path()).unwrap(), before);
            assert!(store.ensure_healthy().is_ok());
        }
    }

    #[test]
    fn reopen_checks_signatures_in_both_slots_even_for_identical_facts() {
        let temp = Temp::new();
        let root = Identity::generate().unwrap();
        let mut store = open(&temp, &root, true).unwrap();
        let mut fact = row(&root, &Identity::generate().unwrap(), Kind::Policy);
        store.commit(std::slice::from_ref(&fact), false).unwrap();
        store.commit(std::slice::from_ref(&fact), true).unwrap();
        drop(store);
        CHECK_ROW_CALLS.with(|calls| calls.set(0));
        drop(open(&temp, &root, false).unwrap());
        assert_eq!(CHECK_ROW_CALLS.with(|calls| calls.get()), 2);
        let original = std::fs::read(temp.path()).unwrap();
        fact.ticket.as_mut().unwrap().claims.data = false;
        for slot in 0..2 {
            let mut bad = original.clone();
            let start = PREFIX + slot * SLOT;
            bad[start + 11..start + 11 + ROW].copy_from_slice(&encode_row(&fact).unwrap());
            reseal(&mut bad, slot);
            std::fs::write(temp.path(), bad).unwrap();
            CHECK_ROW_CALLS.with(|calls| calls.set(0));
            assert!(matches!(
                open(&temp, &root, false),
                Err(Error::Store(StoreError::ServiceStateCorrupt))
            ));
            assert_eq!(CHECK_ROW_CALLS.with(|calls| calls.get()), slot + 1);
        }
    }

    #[test]
    fn fresh_state_requires_explicit_initialization_and_binds_context() {
        let temp = Temp::new();
        let root = Identity::generate().unwrap();
        assert!(matches!(
            open(&temp, &root, false),
            Err(Error::Store(StoreError::ServiceStateRequired))
        ));
        let store = open(&temp, &root, true).unwrap();
        assert!(store.rows().unwrap().is_empty());
        assert!(!store.unavailable().unwrap());
        let metadata = std::fs::metadata(temp.path()).unwrap();
        assert_eq!(metadata.len(), LENGTH as u64);
        assert_eq!(metadata.permissions().mode() & 0o077, 0);
        // Initialization never reuses an existing file.
        assert!(matches!(
            open(&temp, &root, true),
            Err(Error::Store(StoreError::ServiceStateExists))
        ));
        assert!(matches!(
            open(&temp, &root, false),
            Err(Error::Store(StoreError::ServiceStateLocked))
        ));
        drop(store);
        let mut store = open(&temp, &root, false).unwrap();
        store.commit(&[], true).unwrap();
        drop(store);
        let store = open(&temp, &root, false).unwrap();
        assert!(store.unavailable().unwrap());
        drop(store);
        assert!(Store::open(&temp.path(), [8; 6], OWNER, vec![root.public()], false).is_err());
        assert!(Store::open(&temp.path(), NET, [8; 32], vec![root.public()], false).is_err());
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            open(&temp, &root, false),
            Err(Error::Store(StoreError::UnsafeServiceState))
        ));
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = temp.0.path().join("link");
        std::os::unix::fs::symlink(temp.path(), &link).unwrap();
        assert!(
            Store::open(&link, NET, OWNER, vec![root.public()], false).is_err(),
            "O_NOFOLLOW must reject a symlinked state file"
        );
    }

    #[test]
    fn an_unrecognized_store_format_is_not_reinitialized() {
        let temp = Temp::new();
        let root = Identity::generate().unwrap();
        drop(open(&temp, &root, true).unwrap());
        let mut bytes = std::fs::read(temp.path()).unwrap();
        assert_eq!(&bytes[..4], b"FACT");
        bytes[..4].copy_from_slice(b"BAD!");
        std::fs::write(temp.path(), &bytes).unwrap();
        assert!(matches!(
            open(&temp, &root, false),
            Err(Error::Store(StoreError::ServiceStateFormatIncompatible))
        ));
        assert_eq!(std::fs::read(temp.path()).unwrap(), bytes);
    }

    #[test]
    fn signed_rows_roundtrip_sorted_with_flags_and_guest_ticket_policy() {
        let temp = Temp::new();
        let root = Identity::generate().unwrap();
        let mut store = open(&temp, &root, true).unwrap();
        let subjects: Vec<Identity> = (0..3).map(|_| Identity::generate().unwrap()).collect();
        let mut policy = row(&root, &subjects[0], Kind::Policy);
        policy.expired = true;
        policy.historical = true;
        let grant = row(&root, &subjects[1], Kind::GuestGrant);
        let mut consent = row(&root, &subjects[2], Kind::GuestConsent);
        consent.expired = true;
        // Caller order is not sorted; commit sorts by ObjectID.
        store
            .commit(&[consent.clone(), policy.clone(), grant.clone()], false)
            .unwrap();
        let rows = store.rows().unwrap();
        let ids: Vec<[u8; 32]> = rows.iter().map(|row| row.record.id().unwrap()).collect();
        assert!(ids.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(rows.contains(&policy));
        assert!(rows.contains(&grant));
        assert!(rows.contains(&consent));
        let guest = rows
            .iter()
            .find(|row| row.record.claims.kind == Kind::GuestConsent)
            .unwrap();
        assert_eq!(guest.ticket, None);
        let expected = rows.to_vec();
        drop(store);
        let store = open(&temp, &root, false).unwrap();
        assert_eq!(store.rows().unwrap(), expected.as_slice());
    }

    #[test]
    fn immutable_facts_and_observed_flags_never_roll_back() {
        for kind in [Kind::Policy, Kind::GuestGrant, Kind::Revocation, Kind::GuestConsent] {
            let temp = Temp::new();
            let root = Identity::generate().unwrap();
            let subject = Identity::generate().unwrap();
            let mut store = open(&temp, &root, true).unwrap();
            let mut fact = row(&root, &subject, kind);
            fact.expired = true;
            store.commit(std::slice::from_ref(&fact), false).unwrap();
            assert!(matches!(
                store.commit(&[], false),
                Err(Error::Store(StoreError::ServiceStateFactDropped))
            ));
            let mut cleared = fact.clone();
            cleared.expired = false;
            assert!(matches!(
                store.commit(&[cleared], false),
                Err(Error::Store(StoreError::ServiceStateExpiredCleared))
            ));
            assert!(store.ensure_healthy().is_ok());
            assert_eq!(store.rows().unwrap(), std::slice::from_ref(&fact));
        }

        let temp = Temp::new();
        let root = Identity::generate().unwrap();
        let subject = Identity::generate().unwrap();
        let mut store = open(&temp, &root, true).unwrap();
        let mut policy = row(&root, &subject, Kind::Policy);
        policy.historical = true;
        store.commit(&[policy.clone()], false).unwrap();
        let mut cleared = policy.clone();
        cleared.historical = false;
        assert!(matches!(
            store.commit(&[cleared], false),
            Err(Error::Store(StoreError::ServiceStateHistoricalCleared))
        ));
        let mut grant = row(&root, &subject, Kind::GuestGrant);
        grant.historical = true;
        assert!(matches!(
            store.commit(&[grant], false),
            Err(Error::Invalid("SERVICE_STATE_HISTORICAL_KIND"))
        ));
        // Unavailable is sticky until a later explicit state transition, never in this layer.
        store.commit(&[policy.clone()], true).unwrap();
        assert!(matches!(
            store.commit(&[policy], false),
            Err(Error::Store(StoreError::ServiceStateUnavailableSticky))
        ));
        assert!(store.ensure_healthy().is_ok());
    }

    #[test]
    fn suppressed_policy_allows_require_a_signed_denial_for_the_exact_key() {
        use bee_core::service::policy::Key;

        let temp = Temp::new();
        let root = Identity::generate().unwrap();
        let subject = Identity::generate().unwrap();
        let mut store = open(&temp, &root, true).unwrap();
        let key = Key {
            resource_kind: 1,
            resource: [1; 16],
            subject_kind: 2,
            subject: [2; 32],
            action: 1,
            direction: 2,
        };
        let fact = |sequence, key, effect| {
            let mut row = row(&root, &subject, Kind::Policy);
            row.record = Record::signed(
                &subject,
                RecordClaims {
                    sequence,
                    ..row.record.claims
                },
                Event {
                    key,
                    effect,
                    parents: vec![],
                }
                .encode_body()
                .unwrap(),
            )
            .unwrap();
            row
        };
        let allow = fact(1, key, Effect::Allow);
        let other_allow = fact(2, key, Effect::Allow);
        let other_key = Key {
            subject: [3; 32],
            ..key
        };
        let already_denied_allow = fact(3, other_key, Effect::Allow);
        let existing_deny = fact(4, other_key, Effect::Deny);
        let revoke = fact(5, key, Effect::Revoke);
        let wrong_key = fact(6, other_key, Effect::Revoke);
        let previous = [allow, other_allow.clone(), already_denied_allow, existing_deny.clone()];
        store.commit(&previous, false).unwrap();
        let generation = store.generation().unwrap();
        for candidate in [
            vec![existing_deny.clone()], // missing denial for one suppressed key
            vec![existing_deny.clone(), wrong_key.clone()],
            vec![existing_deny.clone(), other_allow, revoke.clone()], // only a partial drop
            vec![wrong_key.clone(), revoke.clone()],                  // cannot drop a negative, even with a replacement
            vec![existing_deny.clone(), row(&root, &subject, Kind::Policy)], // malformed body
        ] {
            assert!(matches!(
                store.commit(&candidate, false),
                Err(Error::Store(StoreError::ServiceStateFactDropped))
            ));
            assert_eq!(store.generation().unwrap(), generation);
        }
        let mut bad_signature = revoke.clone();
        bad_signature.record.signature[0] ^= 1;
        assert!(store.commit(&[existing_deny.clone(), bad_signature], false).is_err());
        assert_eq!(store.generation().unwrap(), generation);

        // Durability must enforce the same transition, even with valid slot checksums
        // and valid signatures for every row in the newer slot.
        let original = std::fs::read(temp.path()).unwrap();
        let mut invalid = original.clone();
        let sorted = store.sorted_rows(&[existing_deny.clone(), wrong_key]).unwrap();
        let inactive = PREFIX + (1 - store.active) * SLOT;
        invalid[inactive..inactive + SLOT]
            .copy_from_slice(&encode_slot(&store.prefix, generation + 1, &sorted, false).unwrap());
        drop(store);
        std::fs::write(temp.path(), invalid).unwrap();
        assert!(matches!(
            open(&temp, &root, false),
            Err(Error::Store(StoreError::ServiceStateCorrupt))
        ));
        std::fs::write(temp.path(), original).unwrap();

        let mut store = open(&temp, &root, false).unwrap();
        // One suppressed key carries a new negative, the other keeps a valid existing one.
        let candidate = store.sorted_rows(&[existing_deny, revoke]).unwrap();
        store.commit(&candidate, false).unwrap();
        drop(store);
        let store = open(&temp, &root, false).unwrap();
        assert_eq!(store.generation().unwrap(), generation + 1);
        assert_eq!(store.rows().unwrap(), candidate);
        assert!(!store.unavailable().unwrap());
    }

    #[test]
    fn either_slot_damage_or_selective_truncation_fails_closed() {
        let temp = Temp::new();
        let root = Identity::generate().unwrap();
        let subject = Identity::generate().unwrap();
        let mut store = open(&temp, &root, true).unwrap();
        store.commit(&[row(&root, &subject, Kind::Policy)], false).unwrap();
        drop(store);
        let original = std::fs::read(temp.path()).unwrap();
        // One older-slot checksum byte, one newer-slot checksum byte, one newer row byte.
        for index in [PREFIX + SLOT - 1, LENGTH - 1, PREFIX + SLOT + 11] {
            let mut bad = original.clone();
            bad[index] ^= 1;
            std::fs::write(temp.path(), bad).unwrap();
            assert!(
                open(&temp, &root, false).is_err(),
                "damage at {index} must not fall back"
            );
        }
        let mut short = original.clone();
        short.truncate(LENGTH - 1);
        std::fs::write(temp.path(), short).unwrap();
        assert!(open(&temp, &root, false).is_err());
        let mut trailing = original.clone();
        trailing.push(0);
        std::fs::write(temp.path(), trailing).unwrap();
        assert!(open(&temp, &root, false).is_err());
        std::fs::write(temp.path(), []).unwrap();
        assert!(open(&temp, &root, false).is_err());
    }

    #[test]
    fn resealed_bad_padding_flags_and_unused_rows_are_still_rejected() {
        let temp = Temp::new();
        let root = Identity::generate().unwrap();
        let subject = Identity::generate().unwrap();
        let mut store = open(&temp, &root, true).unwrap();
        store.commit(&[row(&root, &subject, Kind::Policy)], false).unwrap();
        drop(store);
        let original = std::fs::read(temp.path()).unwrap();
        // The single row has a minimum-length record, so its field has padding.
        let row_start = PREFIX + SLOT + 11;
        let length = u16::from_be_bytes(original[row_start..row_start + 2].try_into().unwrap()) as usize;
        assert_eq!(length, SERVICE_OBJECT_MIN);
        let padding = row_start + 2 + length;
        assert_eq!(original[padding], 0);
        for (index, value) in [
            (padding, 1),
            (row_start + ROW - 1, 4),
            (row_start + ROW, 1),
            (PREFIX + SLOT + 10, 2),
        ] {
            let mut bad = original.clone();
            bad[index] = value;
            reseal(&mut bad, 1);
            std::fs::write(temp.path(), bad).unwrap();
            assert!(
                open(&temp, &root, false).is_err(),
                "resealed structural corruption at {index} was accepted"
            );
        }
    }

    #[test]
    fn generation_overflow_poisons_without_publishing() {
        let temp = Temp::new();
        let root = Identity::generate().unwrap();
        let subject = Identity::generate().unwrap();
        let mut store = open(&temp, &root, true).unwrap();
        let fact = row(&root, &subject, Kind::Policy);
        store.commit(std::slice::from_ref(&fact), false).unwrap();
        store.generation = u64::MAX;
        let extra = row(&root, &Identity::generate().unwrap(), Kind::Policy);
        assert!(store.commit(&[fact.clone(), extra], false).is_err());
        assert!(matches!(
            store.rows(),
            Err(Error::Rpc(RpcFailure::ServiceStatePoisoned))
        ));
        assert!(matches!(
            store.unavailable(),
            Err(Error::Rpc(RpcFailure::ServiceStatePoisoned))
        ));
        assert!(matches!(
            store.commit(&[fact], false),
            Err(Error::Rpc(RpcFailure::ServiceStatePoisoned))
        ));
        drop(store);
        let store = open(&temp, &root, false).unwrap();
        assert_eq!(store.rows().unwrap().len(), 1);
    }

    #[test]
    fn write_failure_poisons_and_never_publishes_the_candidate() {
        let temp = Temp::new();
        let root = Identity::generate().unwrap();
        let subject = Identity::generate().unwrap();
        let mut store = open(&temp, &root, true).unwrap();
        let fact = row(&root, &subject, Kind::Policy);
        store.commit(std::slice::from_ref(&fact), false).unwrap();
        // Replace only this owned test descriptor with a read-only one: write_all fails.
        store.file = File::open(temp.path()).unwrap();
        let extra = row(&root, &Identity::generate().unwrap(), Kind::Policy);
        assert!(store.commit(&[fact.clone(), extra], false).is_err());
        assert!(matches!(
            store.rows(),
            Err(Error::Rpc(RpcFailure::ServiceStatePoisoned))
        ));
        assert!(matches!(
            store.commit(&[fact], false),
            Err(Error::Rpc(RpcFailure::ServiceStatePoisoned))
        ));
        drop(store);
        let store = open(&temp, &root, false).unwrap();
        assert_eq!(store.rows().unwrap().len(), 1);
        assert!(!store.unavailable().unwrap());
    }

    #[test]
    fn ticket_and_role_mismatches_are_rejected_before_writing() {
        let temp = Temp::new();
        let root = Identity::generate().unwrap();
        let subject = Identity::generate().unwrap();
        let mut store = open(&temp, &root, true).unwrap();
        let policy = row(&root, &subject, Kind::Policy);
        let mut missing = policy.clone();
        missing.ticket = None;
        assert!(matches!(
            store.commit(&[missing], false),
            Err(Error::Invalid("SERVICE_STATE_TICKET_REQUIRED"))
        ));
        let mut wrong_subject = policy.clone();
        let other = row(&root, &Identity::generate().unwrap(), Kind::Policy);
        wrong_subject.ticket = other.ticket.clone();
        assert!(matches!(
            store.commit(&[wrong_subject], false),
            Err(Error::Invalid("SERVICE_STATE_TICKET_SUBJECT"))
        ));
        let mut consent = row(&root, &subject, Kind::GuestConsent);
        consent.ticket = policy.ticket.clone();
        assert!(matches!(
            store.commit(&[consent], false),
            Err(Error::Invalid("SERVICE_STATE_TICKET_UNEXPECTED"))
        ));
        assert!(store.ensure_healthy().is_ok());
        assert!(store.rows().unwrap().is_empty());
    }
    #[test]
    fn resealed_cross_slot_fact_or_unavailable_rollback_is_rejected() {
        let temp = Temp::new();
        let root = Identity::generate().unwrap();
        let subject = Identity::generate().unwrap();
        let mut s = open(&temp, &root, true).unwrap();
        let fact = row(&root, &subject, Kind::Policy);
        s.commit(std::slice::from_ref(&fact), false).unwrap();
        s.commit(std::slice::from_ref(&fact), true).unwrap();
        drop(s);
        let original = std::fs::read(temp.path()).unwrap();
        let mut bad = original.clone();
        bad[PREFIX + 8..PREFIX + 10].fill(0);
        bad[PREFIX + 11..PREFIX + SLOT - 32].fill(0);
        reseal(&mut bad, 0);
        std::fs::write(temp.path(), bad).unwrap();
        assert!(open(&temp, &root, false).is_err());
        let mut bad = original;
        bad[PREFIX + SLOT + 10] = 1;
        reseal(&mut bad, 1);
        bad[PREFIX + 10] = 0;
        reseal(&mut bad, 0);
        std::fs::write(temp.path(), bad).unwrap();
        assert!(open(&temp, &root, false).is_err());
    }
}
