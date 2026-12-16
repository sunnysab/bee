//! Durable receive-side authorization floors; signatures are verified by the caller.
use bee_core::RpcFailure;
#[cfg(unix)]
use crate::fs::slot_checksum;
use bee_core::{
    Error, NetworkId, NodeId, Result,
    identity::node_id,
    membership::{TICKET_LEN, Ticket},
};
#[cfg(windows)]
use bee_local_config::ProtectedDir;
use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};

#[cfg(unix)]
use std::{
    fs::OpenOptions,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
};

#[cfg(windows)]
fn slot_checksum(domain: &[u8], prefix: &[u8], bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(prefix);
    hash.update(bytes);
    hash.finalize().into()
}

const PREFIX: usize = 42;
const CAPACITY: usize = 512;
const ROW: usize = TICKET_LEN + 1;
const SLOT: usize = 10 + CAPACITY * ROW + 32;
const LENGTH: usize = PREFIX + 2 * SLOT;
const DOMAIN: &[u8] = b"mesh-authorization-store-v1\0";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub ticket: Ticket,
    pub member: bool,
    pub proven: bool,
    pub denied: bool,
    pub cached: bool,
}

pub(crate) struct Store {
    file: File,
    #[cfg(windows)]
    _directory: ProtectedDir,
    prefix: [u8; PREFIX],
    generation: u64,
    active: usize,
    entries: BTreeMap<NodeId, Entry>,
    poisoned: bool,
}

fn encode(
    prefix: &[u8; PREFIX],
    generation: u64,
    entries: &BTreeMap<NodeId, Entry>,
) -> Result<Vec<u8>> {
    if entries.len() > CAPACITY {
        return Err(Error::Rpc(RpcFailure::AuthorizationStoreFull));
    }
    let mut bytes = vec![0; SLOT];
    bytes[..8].copy_from_slice(&generation.to_be_bytes());
    bytes[8..10].copy_from_slice(&(entries.len() as u16).to_be_bytes());
    for (index, entry) in entries.values().enumerate() {
        let start = 10 + index * ROW;
        bytes[start..start + TICKET_LEN].copy_from_slice(&entry.ticket.encode()?);
        bytes[start + TICKET_LEN] = u8::from(entry.member)
            | (u8::from(entry.proven) << 1)
            | (u8::from(entry.denied) << 2)
            | (u8::from(entry.cached) << 3);
    }
    let hash = slot_checksum(DOMAIN, prefix, &bytes[..SLOT - 32]);
    bytes[SLOT - 32..].copy_from_slice(&hash);
    Ok(bytes)
}

fn decode(prefix: &[u8; PREFIX], bytes: &[u8]) -> Result<(u64, BTreeMap<NodeId, Entry>)> {
    let corrupt = || Error::Invalid("AUTHORIZATION_STORE_CORRUPT");
    if bytes.len() != SLOT
        || slot_checksum(DOMAIN, prefix, &bytes[..SLOT - 32]) != bytes[SLOT - 32..]
    {
        return Err(corrupt());
    }
    let generation = u64::from_be_bytes(bytes[..8].try_into().expect("fixed slot"));
    let count = u16::from_be_bytes(bytes[8..10].try_into().expect("fixed slot")) as usize;
    if count > CAPACITY || bytes[10 + count * ROW..SLOT - 32].iter().any(|b| *b != 0) {
        return Err(corrupt());
    }
    let mut entries = BTreeMap::new();
    let mut previous = None;
    for row in bytes[10..10 + count * ROW].as_chunks::<ROW>().0 {
        let ticket = Ticket::decode(&row[..TICKET_LEN]).map_err(|_| corrupt())?;
        let id = node_id(&ticket.claims.subject);
        let flags = row[TICKET_LEN];
        if ticket.claims.network != prefix[4..10]
            || previous.is_some_and(|p| p >= id)
            || flags & !15 != 0
            || (ticket.claims.revoked && flags & 4 == 0)
        {
            return Err(corrupt());
        }
        previous = Some(id);
        entries.insert(
            id,
            Entry {
                ticket,
                member: flags & 1 != 0,
                proven: flags & 2 != 0,
                denied: flags & 4 != 0,
                cached: flags & 8 != 0,
            },
        );
    }
    Ok((generation, entries))
}

impl Store {
    /// The host owns the trusted parent directory and verifies ticket signatures before remember.
    pub(crate) fn open(
        path: &Path,
        network: NetworkId,
        owner: NodeId,
        allow_create: bool,
        require_new: bool,
    ) -> Result<Self> {
        Self::open_bound(path, network, owner, allow_create, require_new, b"AUTH")
    }

    #[cfg(target_os = "linux")]
    /// A separate purpose-bound revision ledger for one locally provisioned signing role.
    pub(crate) fn open_authority(
        path: &Path,
        network: NetworkId,
        signer: NodeId,
        allow_create: bool,
    ) -> Result<Self> {
        Self::open_bound(path, network, signer, allow_create, false, b"ISSR")
    }

    fn open_bound(
        path: &Path,
        network: NetworkId,
        owner: NodeId,
        allow_create: bool,
        require_new: bool,
        magic: &[u8; 4],
    ) -> Result<Self> {
        if network == [0; 6] || owner == [0; 32] {
            return Err(Error::Invalid("BAD_AUTHORIZATION_CONTEXT"));
        }
        let mut prefix = [0; PREFIX];
        prefix[..4].copy_from_slice(magic);
        prefix[4..10].copy_from_slice(&network);
        prefix[10..].copy_from_slice(&owner);
        #[cfg(windows)]
        let (mut file, _directory) = windows_open(path, allow_create, require_new, &prefix)?;
        #[cfg(unix)]
        let mut file = {
            let options = || {
                let mut options = OpenOptions::new();
                options
                    .read(true)
                    .write(true)
                    .mode(0o600)
                    .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
                options
            };
            let (mut file, created) = if allow_create {
                match options().create_new(true).open(path) {
                    Ok(file) => (file, true),
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        if require_new {
                            return Err(Error::Invalid("STATE_PAIR_MISMATCH"));
                        }
                        (options().open(path)?, false)
                    }
                    Err(error) => return Err(error.into()),
                }
            } else {
                match options().open(path) {
                    Ok(_) if require_new => return Err(Error::Invalid("STATE_PAIR_MISMATCH")),
                    Ok(file) => (file, false),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        return Err(Error::Invalid("AUTHORIZATION_STORE_REQUIRED"));
                    }
                    Err(error) => return Err(error.into()),
                }
            };
            file.try_lock()
                .map_err(|_| Error::Invalid("AUTHORIZATION_STORE_LOCKED"))?;
            let metadata = file.metadata()?;
            // SAFETY: geteuid has no arguments and only returns the effective uid.
            let uid = unsafe { libc::geteuid() };
            if !metadata.is_file()
                || metadata.uid() != uid
                || metadata.permissions().mode() & 0o077 != 0
            {
                return Err(Error::Invalid("UNSAFE_AUTHORIZATION_STORE"));
            }
            if created {
                let empty = BTreeMap::new();
                file.write_all(&prefix)?;
                file.write_all(&encode(&prefix, 1, &empty)?)?;
                file.write_all(&encode(&prefix, 0, &empty)?)?;
                file.sync_all()?;
                File::open(
                    path.parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or(Path::new(".")),
                )?
                .sync_all()?;
            }
            file
        };
        if file.metadata()?.len() != LENGTH as u64 {
            return Err(Error::Invalid("AUTHORIZATION_STORE_CORRUPT"));
        }
        let mut bytes = vec![0; LENGTH];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut bytes)?;
        if !bytes.starts_with(magic) {
            return Err(Error::Invalid("AUTHORIZATION_STORE_FORMAT_INCOMPATIBLE"));
        }
        if bytes[..PREFIX] != prefix {
            return Err(Error::Invalid("AUTHORIZATION_STORE_CONTEXT"));
        }
        let a = decode(&prefix, &bytes[PREFIX..PREFIX + SLOT])?;
        let b = decode(&prefix, &bytes[PREFIX + SLOT..])?;
        let (active, newer, older) = if a.0 > b.0 { (0, a, b) } else { (1, b, a) };
        if older.0.checked_add(1) != Some(newer.0) {
            return Err(Error::Invalid("AUTHORIZATION_STORE_CORRUPT"));
        }
        Ok(Self {
            file,
            #[cfg(windows)]
            _directory,
            prefix,
            generation: newer.0,
            active,
            entries: newer.1,
            poisoned: false,
        })
    }

    pub(crate) fn ensure_healthy(&self) -> Result<()> {
        if self.poisoned {
            return Err(Error::Rpc(RpcFailure::AuthorizationStorePoisoned));
        }
        Ok(())
    }

    pub(crate) fn entry(&self, node: &NodeId) -> Result<Option<&Entry>> {
        self.ensure_healthy()?;
        Ok(self.entries.get(node))
    }

    pub(crate) fn entries(&self) -> Result<impl Iterator<Item = &Entry>> {
        self.ensure_healthy()?;
        Ok(self.entries.values())
    }

    /// Only revision/equivocation checks; signature and context validation belong to remember/caller.
    pub(crate) fn check_ticket(&self, ticket: &Ticket) -> Result<()> {
        self.ensure_healthy()?;
        if let Some(entry) = self.entries.get(&node_id(&ticket.claims.subject)) {
            if ticket.claims.revision < entry.ticket.claims.revision {
                return Err(Error::Rpc(RpcFailure::StaleRevision));
            }
            if ticket.claims.revision == entry.ticket.claims.revision && *ticket != entry.ticket {
                return Err(Error::Rpc(RpcFailure::RevisionConflict));
            }
        }
        Ok(())
    }

    pub(crate) fn denied(&self, ticket: &Ticket) -> bool {
        self.poisoned
            || self
                .entries
                .get(&node_id(&ticket.claims.subject))
                .is_some_and(|entry| {
                    entry.ticket.claims.revision == ticket.claims.revision && entry.denied
                })
    }

    pub(crate) fn pending_proof(&self, ticket: &Ticket) -> bool {
        !self.poisoned
            && self
                .entries
                .get(&node_id(&ticket.claims.subject))
                .is_some_and(|entry| {
                    entry.ticket == *ticket
                        && !entry.proven
                        && !entry.denied
                        && !ticket.claims.revoked
                })
    }

    pub(crate) fn resources(&self) -> usize {
        self.entries.len()
    }

    fn persist(&mut self, entries: BTreeMap<NodeId, Entry>) -> Result<()> {
        self.ensure_healthy()?;
        if entries == self.entries {
            return Ok(());
        }
        self.poisoned = true;
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(Error::Invalid("AUTHORIZATION_GENERATION_EXHAUSTED"))?;
        let bytes = encode(&self.prefix, generation, &entries)?;
        let inactive = 1 - self.active;
        self.file
            .seek(SeekFrom::Start((PREFIX + inactive * SLOT) as u64))?;
        self.file.write_all(&bytes)?;
        self.file.sync_all()?;
        self.entries = entries;
        self.generation = generation;
        self.active = inactive;
        self.poisoned = false;
        Ok(())
    }

    pub(crate) fn remember(
        &mut self,
        ticket: Ticket,
        member: bool,
        proven: bool,
        cached: bool,
    ) -> Result<()> {
        self.check_ticket(&ticket)?;
        ticket.encode()?;
        if ticket.claims.network != self.prefix[4..10] {
            return Err(Error::Rpc(RpcFailure::BadTicketNetwork));
        }
        let id = node_id(&ticket.claims.subject);
        let mut next = Entry {
            denied: ticket.claims.revoked,
            ticket,
            member,
            proven,
            cached,
        };
        if let Some(old) = self.entries.get(&id) {
            next.member |= old.member;
            next.cached |= old.cached;
            if next.ticket == old.ticket {
                if old.denied && proven {
                    return Err(Error::Rpc(RpcFailure::LocalMemberRevoked));
                }
                next.proven |= old.proven;
                next.denied |= old.denied;
            }
        } else if self.entries.len() == CAPACITY {
            return Err(Error::Rpc(RpcFailure::AuthorizationStoreFull));
        }
        if self.entries.get(&id) == Some(&next) {
            return Ok(());
        }
        let mut entries = self.entries.clone();
        entries.insert(id, next);
        self.persist(entries)
    }

    pub(crate) fn deny(&mut self, id: NodeId) -> Result<()> {
        self.ensure_healthy()?;
        if self.entries.get(&id).is_none_or(|entry| entry.denied) {
            return Ok(());
        }
        let mut entries = self.entries.clone();
        if let Some(entry) = entries.get_mut(&id) {
            entry.denied = true;
        }
        self.persist(entries)
    }

    pub(crate) fn expire(&mut self, wall: u64) -> Result<()> {
        self.ensure_healthy()?;
        if !self
            .entries
            .values()
            .any(|e| !e.denied && e.ticket.claims.expires <= wall)
        {
            return Ok(());
        }
        let mut entries = self.entries.clone();
        for entry in entries.values_mut() {
            entry.denied |= entry.ticket.claims.expires <= wall;
        }
        self.persist(entries)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::test_support::TempDir;
    use bee_core::membership::TicketClaims;

    struct Temp(TempDir);
    impl Temp {
        fn new() -> Self {
            Self(TempDir::new("bee-authorization"))
        }
        fn path(&self) -> std::path::PathBuf {
            self.0.path().join("authorization")
        }
        fn open(&self) -> Store {
            Store::open(&self.path(), [1; 6], [2; 32], true, false).unwrap()
        }
    }
    // The store deliberately performs structural checks, not signature verification.
    fn ticket(subject: u64, revision: u64) -> Ticket {
        let mut public = [3; 32];
        public[..8].copy_from_slice(&subject.to_be_bytes());
        Ticket {
            claims: TicketClaims {
                network: [1; 6],
                subject: public,
                revision,
                not_before: 10,
                expires: 100,
                relay: true,
                data: true,
                revoked: false,
            },
            issuer: [4; 32],
            signature: [0; 64],
        }
    }

    #[test]
    fn floors_denial_and_proof_survive_reopen() {
        let temp = Temp::new();
        let mut store = temp.open();
        let first = ticket(1, 1);
        store.remember(first.clone(), true, false, false).unwrap();
        assert!(store.pending_proof(&first));
        store.remember(first.clone(), false, true, true).unwrap();
        assert!(!store.pending_proof(&first));
        store.deny(node_id(&first.claims.subject)).unwrap();
        drop(store);
        let mut store = temp.open();
        assert!(store.denied(&first));
        assert!(matches!(
            store.remember(first.clone(), false, true, false),
            Err(Error::Rpc(RpcFailure::LocalMemberRevoked))
        ));
        store.remember(first.clone(), false, false, false).unwrap();
        assert!(store.denied(&first));
        let next = ticket(1, 2);
        store.remember(next.clone(), false, true, false).unwrap();
        assert!(!store.denied(&next));
        let entry = store.entries().unwrap().next().unwrap();
        assert!(entry.member && entry.cached && entry.proven);
        drop(store);
        let mut store = temp.open();
        assert!(store.check_ticket(&first).is_err());
        let mut conflict = next.clone();
        conflict.signature[0] = 1;
        assert!(store.check_ticket(&conflict).is_err());
        store.expire(100).unwrap();
        drop(store);
        let store = temp.open();
        assert!(store.denied(&next));
        assert!(!store.pending_proof(&next));
    }

    #[test]
    fn non_expiring_authorization_survives_reopen_until_explicit_denial() {
        let temp = Temp::new();
        let mut permanent = ticket(1, 1);
        permanent.claims.expires = u64::MAX;
        let mut store = temp.open();
        store
            .remember(permanent.clone(), true, true, false)
            .unwrap();
        store.expire(365 * 24 * 3600).unwrap();
        assert!(!store.denied(&permanent));
        drop(store);

        let mut store = temp.open();
        assert_eq!(store.entries().unwrap().next().unwrap().ticket, permanent);
        assert!(!store.denied(&permanent));
        store.deny(node_id(&permanent.claims.subject)).unwrap();
        drop(store);

        let mut store = temp.open();
        assert!(store.denied(&permanent));
        assert!(matches!(
            store.remember(permanent, false, true, false),
            Err(Error::Rpc(RpcFailure::LocalMemberRevoked))
        ));
    }

    #[test]
    fn either_slot_damage_or_truncation_is_fatal() {
        let temp = Temp::new();
        let mut store = temp.open();
        store.remember(ticket(1, 1), true, false, false).unwrap();
        drop(store);
        let original = std::fs::read(temp.path()).unwrap();
        for index in [PREFIX, PREFIX + 20, PREFIX + SLOT, LENGTH - 1] {
            let mut bad = original.clone();
            bad[index] ^= 1;
            std::fs::write(temp.path(), bad).unwrap();
            assert!(Store::open(&temp.path(), [1; 6], [2; 32], false, false).is_err());
        }
        for length in [0, LENGTH - 1, LENGTH + 1] {
            let mut bad = original.clone();
            bad.resize(length, 0);
            std::fs::write(temp.path(), bad).unwrap();
            assert!(Store::open(&temp.path(), [1; 6], [2; 32], false, false).is_err());
        }
    }

    #[test]
    fn creation_lock_context_permissions_and_symlink_policy() {
        let temp = Temp::new();
        assert!(matches!(
            Store::open(&temp.path(), [1; 6], [2; 32], false, false),
            Err(Error::Invalid("AUTHORIZATION_STORE_REQUIRED"))
        ));
        let store = Store::open(&temp.path(), [1; 6], [2; 32], true, true).unwrap();
        assert!(Store::open(&temp.path(), [1; 6], [2; 32], true, false).is_err());
        assert!(matches!(
            Store::open(&temp.path(), [1; 6], [2; 32], true, true),
            Err(Error::Invalid("STATE_PAIR_MISMATCH"))
        ));
        drop(store);
        assert!(Store::open(&temp.path(), [9; 6], [2; 32], false, false).is_err());
        assert!(Store::open(&temp.path(), [1; 6], [9; 32], false, false).is_err());
        let link = temp.0.path().join("link");
        std::os::unix::fs::symlink(temp.path(), &link).unwrap();
        assert!(Store::open(&link, [1; 6], [2; 32], true, false).is_err());
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            Store::open(&temp.path(), [1; 6], [2; 32], false, false),
            Err(Error::Invalid("UNSAFE_AUTHORIZATION_STORE"))
        ));
    }

    #[test]
    fn capacity_never_evicts_floors_and_unknown_deny_is_noop() {
        let temp = Temp::new();
        let mut store = temp.open();
        store.deny([9; 32]).unwrap();
        assert_eq!(store.resources(), 0);
        // Seed a valid full snapshot in one durable write to keep this test small.
        let entries = (0..CAPACITY as u64)
            .map(|subject| {
                let ticket = ticket(subject, 1);
                (
                    node_id(&ticket.claims.subject),
                    Entry {
                        ticket,
                        member: true,
                        proven: false,
                        denied: false,
                        cached: false,
                    },
                )
            })
            .collect();
        store.persist(entries).unwrap();
        assert_eq!(store.resources(), CAPACITY);
        assert!(matches!(
            store.remember(ticket(999, 1), true, false, false),
            Err(Error::Rpc(RpcFailure::AuthorizationStoreFull))
        ));
        store.expire(100).unwrap();
        drop(store);
        let mut store = temp.open();
        assert_eq!(store.resources(), CAPACITY);
        assert!(store.entries().unwrap().all(|entry| entry.denied));
        assert!(store.remember(ticket(999, 1), true, false, false).is_err());
        store.remember(ticket(0, 2), true, true, false).unwrap();
    }

    #[test]
    fn failed_persistence_poison_does_not_publish() {
        let temp = Temp::new();
        let mut store = temp.open();
        store.generation = u64::MAX;
        assert!(store.remember(ticket(1, 1), true, false, false).is_err());
        assert!(store.entries.is_empty());
        assert!(store.ensure_healthy().is_err());
        assert!(store.entries().is_err());
        assert!(store.check_ticket(&ticket(1, 1)).is_err());
        assert!(store.deny([9; 32]).is_err());
        assert!(store.expire(100).is_err());
        assert!(store.denied(&ticket(1, 1)));
        assert!(!store.pending_proof(&ticket(1, 1)));
    }
    #[test]
    fn runtime_persistence_failure_blocks_next_poll_and_member_send_boundary() {
        let mut lab = crate::autonomy::tests::Lab::new(2);
        let destination = lab.nodes[0].id();
        lab.nodes[1].connect_mesh(destination).unwrap();
        lab.pump(0, 5000);
        let peer = lab.nodes[1].id();
        assert!(lab.nodes[1].session_epoch(destination).is_some());
        assert!(!lab.nodes[1].mesh_paths(destination, 5000).is_empty());
        let path = lab.nodes[1]
            .install(vec![peer, destination], 30, 1005, 5000)
            .unwrap();
        lab.pump(5000, 5000);
        assert!(lab.nodes[1].is_active(path, 5000));
        let first = crate::autonomy::tests::Lab::ipv4(1, 0, b"positive control");
        let second = crate::autonomy::tests::Lab::ipv4(1, 0, b"queued before persistence failure");
        lab.nodes[1]
            .send_packet(path, &first, 8, None, 5000)
            .unwrap();
        lab.nodes[1]
            .send_packet(path, &second, 8, None, 5000)
            .unwrap();
        lab.pump(5000, 5000);
        assert_eq!(lab.nodes[0].resources().inbox, 2);
        let received = lab.nodes[0].receive_ip().unwrap();
        assert_eq!(received.peer, peer);
        assert_eq!(received.packet, first);
        assert_eq!(lab.nodes[0].resources().inbox, 1);
        assert_eq!(lab.nodes[0].inbox.front().unwrap().packet, second);
        let receiver = &mut lab.nodes[0];
        let e = receiver.enrollment.as_mut().unwrap();
        // Replace only this owned test descriptor with a read-only one: write_all must fail.
        e.authorization.file = File::open(lab.dir.join("0.auth")).unwrap();
        assert!(e.authorization.deny(peer).is_err());
        assert!(receiver.receive_ip().is_none());
        assert_eq!(receiver.resources().inbox, 0);
        let resources = receiver.autonomy_resources().unwrap();
        assert!(!resources.authorization_healthy);
        assert!(resources.durable_floors > 0);
        assert!(matches!(
            receiver.check_member_lease(peer, 1000, false),
            Err(Error::Rpc(RpcFailure::AuthorizationStorePoisoned))
        ));
        assert!(matches!(
            receiver.poll(1001, 1000),
            Err(Error::Rpc(RpcFailure::AuthorizationStorePoisoned))
        ));
    }
}

#[cfg(windows)]
fn windows_open(
    path: &Path,
    allow_create: bool,
    require_new: bool,
    prefix: &[u8; PREFIX],
) -> Result<(File, ProtectedDir)> {
    use std::{ffi::OsStr, io};

    let parent = path
        .parent()
        .ok_or(Error::Invalid("UNSAFE_AUTHORIZATION_STORE"))?;
    let name = path
        .file_name()
        .ok_or(Error::Invalid("UNSAFE_AUTHORIZATION_STORE"))?;
    let directory = ProtectedDir::open(parent)?;
    let existing = || {
        directory.open_file(name, true).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                Error::Invalid("AUTHORIZATION_STORE_REQUIRED")
            } else if error.raw_os_error()
                == Some(windows::Win32::Foundation::ERROR_SHARING_VIOLATION.0 as i32)
            {
                Error::Invalid("AUTHORIZATION_STORE_LOCKED")
            } else {
                error.into()
            }
        })
    };
    let file = match existing() {
        Ok(_) if require_new => return Err(Error::Invalid("STATE_PAIR_MISMATCH")),
        Ok(file) => file,
        Err(Error::Invalid("AUTHORIZATION_STORE_REQUIRED")) if allow_create => {
            let nonce: [u8; 16] = bee_core::random()?;
            let staging = format!(
                "bee-authorization-{:032x}.staging",
                u128::from_be_bytes(nonce)
            );
            let mut file = directory.create_staging_file(OsStr::new(&staging))?;
            file.try_lock()
                .map_err(|_| Error::Invalid("AUTHORIZATION_STORE_LOCKED"))?;
            file.write_all(prefix)?;
            file.write_all(&encode(prefix, 1, &BTreeMap::new())?)?;
            file.write_all(&encode(prefix, 0, &BTreeMap::new())?)?;
            file.sync_all()?;
            match directory.publish_file(&file, name) {
                Ok(()) => return Ok((file, directory)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    if require_new {
                        return Err(Error::Invalid("STATE_PAIR_MISMATCH"));
                    }
                    drop(file);
                    existing()?
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err(error) => return Err(error),
    };
    file.try_lock()
        .map_err(|_| Error::Invalid("AUTHORIZATION_STORE_LOCKED"))?;
    Ok((file, directory))
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use bee_core::membership::TicketClaims;

    #[test]
    fn protected_authorization_is_published_once_and_survives_reopen() {
        let nonce = u64::from_be_bytes(bee_core::random().unwrap());
        let path = std::env::current_dir()
            .unwrap()
            .join(format!("bee-authorization-test-{nonce:x}"));
        let directory = ProtectedDir::create(&path).unwrap();
        let file = path.join("authorization");
        assert!(matches!(
            Store::open(&file, [1; 6], [2; 32], false, false),
            Err(Error::Invalid("AUTHORIZATION_STORE_REQUIRED"))
        ));
        let mut store = Store::open(&file, [1; 6], [2; 32], true, true).unwrap();
        let ticket = Ticket {
            claims: TicketClaims {
                network: [1; 6],
                subject: [3; 32],
                revision: 1,
                not_before: 10,
                expires: 100,
                relay: true,
                data: true,
                revoked: false,
            },
            issuer: [4; 32],
            signature: [0; 64],
        };
        store.remember(ticket.clone(), true, true, false).unwrap();
        assert!(Store::open(&file, [1; 6], [2; 32], true, false).is_err());
        drop(store);
        assert!(matches!(
            Store::open(&file, [1; 6], [2; 32], true, true),
            Err(Error::Invalid("STATE_PAIR_MISMATCH"))
        ));
        let store = Store::open(&file, [1; 6], [2; 32], false, false).unwrap();
        assert_eq!(store.entries().unwrap().next().unwrap().ticket, ticket);
        drop(store);
        assert!(Store::open(&file, [9; 6], [2; 32], false, false).is_err());
        drop(directory);
        std::fs::remove_dir_all(path).unwrap();
    }
}
