//! Protected discovery credentials: the 74-byte record and local operator seed tickets.
//!
//! Secret material, derived keys and the seed collection do not implement `Debug`, `Display` or
//! serde. Nothing here logs, counts or exports credentials.
use bee_core::RpcFailure;
use bee_core::random;
use bee_core::{
    Error, NetworkId, NodeId, Result, StoreError,
    identity::node_id,
    membership::{TICKET_LEN, Ticket},
};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Write},
    path::Path,
};
#[cfg(unix)]
use std::{
    fs::OpenOptions,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::PathBuf,
};
use zeroize::Zeroizing;

/// `SECR || raw NetworkId || secret || SHA256(record domain || first 42B)`.
pub const RECORD_BYTES: usize = 74;
/// Longest window in which a rotated-out key may still be published (ADR C4).
pub const DISCOVERY_OVERLAP_MS_MAX: u64 = 600_000;
const MAGIC: [u8; 4] = *b"SECR";
const RECORD_DOMAIN: &[u8] = b"mesh-discovery-secret-v1\0";
const KEY_DOMAIN: &[u8] = b"mesh-mainline-discovery-v1\0";
const KEY_BYTES: usize = 20;

/// Mainline query key. Deliberately not `Debug`, `Display`, serde or `Copy`.
pub struct DiscoveryKey20(Zeroizing<[u8; KEY_BYTES]>);
impl DiscoveryKey20 {
    /// Raw key handed to the discovery transport; never format the result.
    pub fn as_bytes(&self) -> &[u8; KEY_BYTES] {
        &self.0
    }
}

/// One protected record plus the stable lock held for the manager's whole lifetime.
pub struct DiscoverySecret {
    #[cfg(unix)]
    path: PathBuf,
    #[cfg(unix)]
    dir: PathBuf,
    #[cfg(windows)]
    dir: crate::ProtectedDir,
    #[cfg(windows)]
    name: std::ffi::OsString,
    network: NetworkId,
    current: Zeroizing<[u8; 32]>,
    /// Rotated-out key and its absolute deadline in the caller's local monotonic milliseconds.
    /// Memory only: a restart never reloads it.
    previous: Option<(Zeroizing<[u8; 32]>, u64)>,
    /// Set when the disk changed but durability could not be confirmed. The manager then fails
    /// closed rather than announcing the in-memory state as a persisted one.
    poisoned: bool,
    /// Unix 锁定旁文件；Windows 在替换前锁定新文件，发布后才释放旧文件锁。
    _lock: File,
    #[cfg(all(test, unix))]
    fail_dir_sync: bool,
}
impl DiscoverySecret {
    /// Creates exactly one record; an existing record is never replaced.
    #[cfg(unix)]
    pub fn create(path: &Path, network: NetworkId) -> Result<Self> {
        let (dir, lock) = open_lock(path)?;
        let secret = Zeroizing::new(random::<32>()?);
        let mut temp = Temp::create(path)?;
        check_private_file(&temp.file)?;
        write_record(&mut temp.file, network, &secret)?;
        temp.file.sync_all()?;
        std::fs::hard_link(&temp.path, path)?;
        if let Err(error) = sync_dir(&dir) {
            let _ = std::fs::remove_file(path);
            let _ = sync_dir(&dir);
            return Err(error);
        }
        Ok(Self {
            path: path.to_path_buf(),
            dir,
            network,
            current: secret,
            previous: None,
            poisoned: false,
            _lock: lock,
            #[cfg(all(test, unix))]
            fail_dir_sync: false,
        })
    }

    /// Copy this validated secret to a new protected record without replacing an existing file.
    #[cfg(unix)]
    pub fn copy_to(&self, path: &Path) -> Result<()> {
        self.check()?;
        let (dir, _lock) = open_lock(path)?;
        let mut temp = Temp::create(path)?;
        check_private_file(&temp.file)?;
        write_record(&mut temp.file, self.network, &self.current)?;
        temp.file.sync_all()?;
        std::fs::hard_link(&temp.path, path)?;
        if let Err(error) = sync_dir(&dir) {
            let _ = std::fs::remove_file(path);
            let _ = sync_dir(&dir);
            return Err(error);
        }
        Ok(())
    }

    /// Reads an existing record. A missing or corrupt one is an error and is never recreated.
    pub fn load(path: &Path, network: NetworkId) -> Result<Self> {
        #[cfg(unix)]
        let (mut file, lock) = open_record(path)?;
        #[cfg(windows)]
        let (dir, name, mut file) = {
            let invalid = Error::Store(StoreError::UnsafeDiscoverySecretDir);
            let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
                return Err(invalid);
            };
            let dir = crate::ProtectedDir::open(parent)?;
            let file = dir.open_rotatable(name)?;
            lock_record(&file)?;
            dir.verify_file(name, &file)?;
            (dir, name.to_owned(), file)
        };
        let current = read_record(&mut file, network)?;
        #[cfg(windows)]
        let lock = file;
        Ok(Self {
            #[cfg(unix)]
            path: path.to_path_buf(),
            #[cfg(unix)]
            dir: path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."))
                .to_owned(),
            #[cfg(windows)]
            dir,
            #[cfg(windows)]
            name,
            network,
            current,
            previous: None,
            poisoned: false,
            _lock: lock,
            #[cfg(all(test, unix))]
            fail_dir_sync: false,
        })
    }

    /// Publishes a fresh CSPRNG secret; the replaced one stays announceable for at most
    /// `overlap_ms`. An out-of-range window is rejected instead of being clamped.
    pub fn rotate(&mut self, now: u64, overlap_ms: u64) -> Result<()> {
        self.check()?;
        if overlap_ms > DISCOVERY_OVERLAP_MS_MAX {
            return Err(Error::Invalid("DISCOVERY_OVERLAP_MS_INVALID"));
        }
        let secret = Zeroizing::new(random::<32>()?);
        self.persist(&secret)?;
        self.previous = Some((
            std::mem::replace(&mut self.current, secret),
            now.saturating_add(overlap_ms),
        ));
        Ok(())
    }

    /// Current key, used for both lookup and announce.
    pub fn current(&self) -> Result<DiscoveryKey20> {
        self.check()?;
        Ok(derive(&self.current, self.network))
    }

    /// The rotated-out key while its in-process window is still open.
    pub fn previous(&self, now: u64) -> Result<Option<DiscoveryKey20>> {
        self.check()?;
        Ok(self
            .previous
            .as_ref()
            .filter(|(_, expires)| now < *expires)
            .map(|(secret, _)| derive(secret, self.network)))
    }

    fn check(&self) -> Result<()> {
        if self.poisoned {
            return Err(Error::Store(StoreError::DiscoverySecretUnpublished));
        }
        Ok(())
    }

    /// Test-only: model a rename the next directory fsync does not confirm.
    #[cfg(all(test, unix))]
    pub(super) fn fail_next_dir_sync(&mut self) {
        self.fail_dir_sync = true;
    }

    /// Persists `secret` before anything in memory changes.
    #[cfg(unix)]
    fn persist(&mut self, secret: &[u8; 32]) -> Result<()> {
        let mut temp = Temp::create(&self.path)?;
        write_record(&mut temp.file, self.network, secret)?;
        temp.file.sync_all()?;
        std::fs::rename(&temp.path, &self.path)?;
        // The rename is already visible; a failing directory fsync means it may not survive a
        // crash, so the caller must not keep announcing the old in-memory key as a success.
        #[cfg(all(test, unix))]
        if std::mem::take(&mut self.fail_dir_sync) {
            self.poisoned = true;
            return Err(Error::Store(StoreError::DiscoverySecretUnpublished));
        }
        if let Err(error) = sync_dir(&self.dir) {
            self.poisoned = true;
            return Err(error);
        }
        Ok(())
    }
}

/// Operator-selected membership tickets, never endpoint hints. No `Debug` or serialization.
///
/// Loading is synchronous startup IO: call it outside `Node::poll`, before applying to a Node.
/// Structural loading grants no trust; the Node rechecks the full admission rules at application.
pub struct DiscoverySeeds {
    network: NetworkId,
    owner: NodeId,
    tickets: Vec<Ticket>,
    _lock: File,
}

/// `SEED || raw NetworkId || host NodeId || count:u8 || count * TCKT || checksum`.
/// 每份票据恰好占 `TICKET_LEN` 字节。
const SEEDS_PREFIX: usize = 43;
const SEEDS_MAX: usize = 4;
const SEEDS_MAX_BYTES: usize = SEEDS_PREFIX + SEEDS_MAX * TICKET_LEN + 32;
const SEEDS_DOMAIN: &[u8] = b"mesh-discovery-seeds-v1\0";

fn encode_seeds(network: NetworkId, owner: NodeId, tickets: &[Ticket]) -> Result<Vec<u8>> {
    check_seeds(network, owner, tickets)?;
    let mut bytes = Vec::with_capacity(SEEDS_MAX_BYTES);
    bytes.extend_from_slice(b"SEED");
    bytes.extend_from_slice(&network);
    bytes.extend_from_slice(&owner);
    bytes.push(tickets.len() as u8);
    for ticket in tickets {
        bytes.extend_from_slice(&ticket.encode()?);
    }
    let sum = seeds_checksum(&bytes);
    bytes.extend_from_slice(&sum);
    Ok(bytes)
}

#[cfg(windows)]
mod publication {
    use super::*;
    use crate::ProtectedDir;
    use std::ffi::OsStr;

    impl DiscoverySecret {
        pub(super) fn persist(&mut self, secret: &[u8; 32]) -> Result<()> {
            let nonce = u128::from_be_bytes(random()?);
            let staging = format!("bee-discovery-{nonce:032x}.staging");
            let mut next = self.dir.stage_rotatable(OsStr::new(&staging))?;
            let mut publish = || -> Result<()> {
                lock_record(&next)?;
                self.dir.verify_file(OsStr::new(&staging), &next)?;
                write_record(&mut next, self.network, secret)?;
                self.dir.replace_locked(&next, &self.name, &self._lock)?;
                Ok(())
            };
            if let Err(error) = publish() {
                if self.dir.verify_file(&self.name, &self._lock).is_err() {
                    self.poisoned = true;
                }
                return Err(rollback(next, error));
            }
            // 替换已可见，不得再清理新文件；确认失败时禁止继续发布内存中的旧密钥。
            self._lock = next;
            self.poisoned = true;
            self._lock.sync_all()?;
            self.dir.verify_file(&self.name, &self._lock)?;
            self.poisoned = false;
            Ok(())
        }
    }

    fn rollback(file: File, cause: Error) -> Error {
        if ProtectedDir::discard(&file).is_err() {
            // 即使种子清理失败也要清空本次新建的密钥，且不能掩盖前一次残留风险。
            let cleared = file.set_len(0).and_then(|()| file.sync_all());
            if cleared.is_err() || matches!(cause, Error::Store(StoreError::DiscoveryCleanupUnknown)) {
                return Error::Store(StoreError::DiscoveryCleanupUnknown);
            }
            return Error::Store(StoreError::DiscoveryFileRetained);
        }
        cause
    }

    fn publish(dir: &ProtectedDir, name: &str, write: impl FnOnce(&mut File) -> Result<()>) -> Result<File> {
        let nonce = u128::from_be_bytes(random()?);
        let staging = format!("bee-discovery-{nonce:032x}.staging");
        let mut file = dir.create_staging_file(OsStr::new(&staging))?;
        if let Err(error) = write(&mut file).and_then(|()| Ok(dir.publish_file(&file, OsStr::new(name))?)) {
            return Err(rollback(file, error));
        }
        Ok(file)
    }

    /// 将密钥和种子发布到同一私有目录。导入已有目标时只验证，不接管它的清理权。
    pub fn publish_discovery(
        directory: &Path,
        network: NetworkId,
        owner: NodeId,
        tickets: &[Ticket],
        import: Option<&Path>,
    ) -> Result<()> {
        let dir = ProtectedDir::open(directory)?;
        let seeds = encode_seeds(network, owner, tickets)?;
        let source = import.map(|path| DiscoverySecret::load(path, network)).transpose()?;
        let created = if import == Some(directory.join("discovery.secret").as_path()) {
            None
        } else {
            let file = publish(&dir, "discovery.secret", |file| match &source {
                Some(secret) => write_record(file, network, &secret.current),
                None => write_record(file, network, &Zeroizing::new(random()?)),
            })
            .map_err(|error| match error {
                Error::Io(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    Error::Rpc(RpcFailure::DiscoverySecretExists)
                }
                other => other,
            })?;
            Some(file)
        };
        if let Err(error) = publish(&dir, "discovery.seeds", |file| Ok(file.write_all(&seeds)?)) {
            let error = match error {
                Error::Io(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    Error::Rpc(RpcFailure::DiscoverySeedsExists)
                }
                other => other,
            };
            return Err(match created {
                Some(file) => rollback(file, error),
                None => error,
            });
        }
        Ok(())
    }
}

#[cfg(windows)]
pub use publication::publish_discovery;

impl DiscoverySeeds {
    /// Creates a complete protected file without replacing any existing entry. Input tickets are
    /// operator-selected existing grants; signature/lease/local-deny checks happen on the Node.
    #[cfg(unix)]
    pub fn create(path: &Path, network: NetworkId, owner: NodeId, tickets: &[Ticket]) -> Result<Self> {
        let bytes = encode_seeds(network, owner, tickets)?;
        let (dir, lock) = open_lock(path)?;
        let mut temp = Temp::create(path)?;
        check_private_file(&temp.file)?;
        temp.file.write_all(&bytes)?;
        temp.file.sync_all()?;
        // A hard link publishes the complete inode atomically and never replaces an existing path.
        std::fs::hard_link(&temp.path, path)?;
        if let Err(error) = sync_dir(&dir) {
            let _ = std::fs::remove_file(path);
            let _ = sync_dir(&dir);
            return Err(error);
        }
        Ok(Self {
            network,
            owner,
            tickets: tickets.to_vec(),
            _lock: lock,
        })
    }

    /// Loads only an existing protected file for this exact network and host; never repairs it.
    /// Holds the same stable sidecar lock as the secret manager until this collection is dropped.
    pub fn load(path: &Path, network: NetworkId, owner: NodeId) -> Result<Self> {
        let (mut file, lock) = open_record(path)?;
        if file.metadata()?.len() > SEEDS_MAX_BYTES as u64 {
            return Err(Error::Invalid("BAD_DISCOVERY_SEEDS_LENGTH"));
        }
        let mut bytes = Vec::with_capacity(SEEDS_MAX_BYTES + 1);
        Read::by_ref(&mut file)
            .take((SEEDS_MAX_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() < SEEDS_PREFIX + TICKET_LEN + 32 || bytes.len() > SEEDS_MAX_BYTES {
            return Err(Error::Invalid("BAD_DISCOVERY_SEEDS_LENGTH"));
        }
        if !bytes.starts_with(b"SEED") {
            return Err(Error::Invalid("BAD_DISCOVERY_SEEDS_MAGIC"));
        }
        let count = usize::from(bytes[42]);
        if !(1..=SEEDS_MAX).contains(&count) || bytes.len() != SEEDS_PREFIX + count * TICKET_LEN + 32 {
            return Err(Error::Invalid("BAD_DISCOVERY_SEEDS_LENGTH"));
        }
        let end = bytes.len() - 32;
        if seeds_checksum(&bytes[..end])[..] != bytes[end..] {
            return Err(Error::Store(StoreError::CorruptDiscoverySeeds));
        }
        if bytes[4..10] != network || bytes[10..42] != owner {
            return Err(Error::Store(StoreError::DiscoverySeedsContext));
        }
        let tickets = bytes[SEEDS_PREFIX..end]
            .as_chunks::<TICKET_LEN>()
            .0
            .iter()
            .map(|bytes| Ticket::decode(bytes))
            .collect::<Result<Vec<_>>>()?;
        check_seeds(network, owner, &tickets)?;
        Ok(Self {
            network,
            owner,
            tickets,
            _lock: lock,
        })
    }

    pub fn network(&self) -> NetworkId {
        self.network
    }

    pub fn owner(&self) -> NodeId {
        self.owner
    }

    pub fn tickets(&self) -> &[Ticket] {
        &self.tickets
    }

    pub fn select(&mut self, ids: &[NodeId]) -> Result<()> {
        self.tickets
            .retain(|ticket| ids.binary_search(&node_id(&ticket.claims.subject)).is_ok());
        if self.tickets.len() == ids.len() {
            Ok(())
        } else {
            Err(Error::Rpc(RpcFailure::DiscoverySeedNotPinned))
        }
    }
}

fn seeds_checksum(bytes: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(SEEDS_DOMAIN);
    hash.update(bytes);
    hash.finalize().into()
}

fn check_seeds(network: NetworkId, owner: NodeId, tickets: &[Ticket]) -> Result<()> {
    if network == [0; 6] || owner == [0; 32] {
        return Err(Error::Invalid("DISCOVERY_SEEDS_CONTEXT"));
    }
    if !(1..=SEEDS_MAX).contains(&tickets.len()) {
        return Err(Error::Invalid("DISCOVERY_SEED_LIMIT"));
    }
    let mut seen = std::collections::BTreeSet::new();
    for ticket in tickets {
        let id = node_id(&ticket.claims.subject);
        if ticket.claims.network != network {
            return Err(Error::Invalid("DISCOVERY_SEEDS_CONTEXT"));
        }
        if id == owner {
            return Err(Error::Invalid("DISCOVERY_SEED_SELF"));
        }
        if !seen.insert(id) {
            return Err(Error::Invalid("DISCOVERY_SEED_DUPLICATE"));
        }
        if ticket.claims.revoked {
            return Err(Error::Invalid("DISCOVERY_SEED_REVOKED"));
        }
    }
    Ok(())
}

/// Unique temporary record. The guard exists only after `create_new` succeeded, so cleanup can
/// never delete a file this process did not create.
#[cfg(unix)]
struct Temp {
    path: PathBuf,
    file: File,
}
#[cfg(unix)]
impl Temp {
    fn create(base: &Path) -> Result<Self> {
        let mut path = base.as_os_str().to_os_string();
        path.push(format!(".tmp.{:032x}", u128::from_be_bytes(random::<16>()?)));
        let path = PathBuf::from(path);
        let file = private().create_new(true).open(&path)?;
        Ok(Self { path, file })
    }
}
#[cfg(unix)]
impl Drop for Temp {
    fn drop(&mut self) {
        // After a successful rename this path is gone and nothing is removed.
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The one open mode every record, lock and temporary file uses.
#[cfg(unix)]
fn private() -> OpenOptions {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    options
}

#[cfg(unix)]
fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Rejects symlinks, FIFOs, devices, foreign owners and any group/world permission bit.
#[cfg(unix)]
fn check_private_file(file: &File) -> Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != euid() || metadata.permissions().mode() & 0o7777 != 0o600 {
        return Err(Error::Store(StoreError::UnsafeDiscoverySecretFile));
    }
    Ok(())
}

/// Checks the parent directory and takes the lifetime lock. Returns the directory to fsync.
#[cfg(unix)]
fn open_lock(path: &Path) -> Result<(PathBuf, File)> {
    let dir = match path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        Some(dir) => dir.to_path_buf(),
        None => PathBuf::from("."),
    };
    let metadata = std::fs::metadata(&dir)?;
    // A group- or world-writable parent lets another account swap the record under us.
    if !metadata.is_dir() || metadata.uid() != euid() || metadata.permissions().mode() & 0o022 != 0 {
        return Err(Error::Store(StoreError::UnsafeDiscoverySecretDir));
    }
    let mut lock = path.as_os_str().to_os_string();
    lock.push(".lock");
    let file = private().create(true).open(PathBuf::from(lock))?;
    check_private_file(&file)?;
    file.try_lock()
        .map_err(|_| Error::Store(StoreError::DiscoverySecretLocked))?;
    Ok((dir, file))
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)?.sync_all()?;
    Ok(())
}

#[cfg(unix)]
fn open_record(path: &Path) -> Result<(File, File)> {
    let (_, lock) = open_lock(path)?;
    let file = private().open(path)?;
    check_private_file(&file)?;
    Ok((file, lock))
}

#[cfg(windows)]
fn lock_record(file: &File) -> Result<()> {
    file.try_lock()
        .map_err(|_| Error::Store(StoreError::DiscoverySecretLocked))
}

// 种子不轮换，读取期间禁止删除。
#[cfg(windows)]
fn open_record(path: &Path) -> Result<(File, File)> {
    let (file, _) = crate::open_readonly(path).map_err(|error| match error {
        crate::ConfigError::Io(error) => Error::Io(error),
        crate::ConfigError::Invalid(_) => Error::Store(StoreError::UnsafeDiscoverySecretDir),
    })?;
    lock_record(&file)?;
    let lock = file.try_clone()?;
    Ok((file, lock))
}

fn checksum(first: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(RECORD_DOMAIN);
    hash.update(first);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hash.finalize());
    out
}

pub(super) fn write_record(writer: &mut impl Write, network: NetworkId, secret: &[u8; 32]) -> Result<()> {
    let mut bytes = Zeroizing::new([0u8; RECORD_BYTES]);
    bytes[..4].copy_from_slice(&MAGIC);
    bytes[4..10].copy_from_slice(&network);
    bytes[10..42].copy_from_slice(secret);
    let sum = checksum(&bytes[..42]);
    bytes[42..].copy_from_slice(&sum);
    writer.write_all(&bytes[..])?;
    Ok(())
}

pub(super) fn read_record(reader: &mut impl Read, network: NetworkId) -> Result<Zeroizing<[u8; 32]>> {
    let mut bytes = Zeroizing::new([0u8; RECORD_BYTES]);
    reader.read_exact(&mut bytes[..])?;
    let mut extra = [0u8; 1];
    if reader.read(&mut extra)? != 0 {
        return Err(Error::Store(StoreError::BadDiscoverySecretLength));
    }
    if bytes[..4] != MAGIC {
        return Err(Error::Store(StoreError::BadDiscoverySecretMagic));
    }
    if checksum(&bytes[..42])[..] != bytes[42..] {
        return Err(Error::Store(StoreError::CorruptDiscoverySecret));
    }
    if bytes[4..10] != network[..] {
        return Err(Error::Store(StoreError::DiscoverySecretNetwork));
    }
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&bytes[10..42]);
    Ok(secret)
}

/// `HMAC-SHA256(secret, key domain || raw NetworkId)` truncated to 20 bytes. The network is the
/// raw id, never its hex encoding, and the secret is the HMAC key.
pub(super) fn derive(secret: &[u8; 32], network: NetworkId) -> DiscoveryKey20 {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(KEY_DOMAIN);
    mac.update(&network);
    let tag = mac.finalize().into_bytes();
    let mut key = Zeroizing::new([0u8; KEY_BYTES]);
    key.copy_from_slice(&tag[..KEY_BYTES]);
    DiscoveryKey20(key)
}

/// Validates one complete discovery record without returning its secret material.
pub fn decode_record(bytes: &[u8], network: NetworkId) -> Result<()> {
    read_record(&mut &bytes[..], network).map(drop)
}

/// Derives the 20-byte Mainline key from a raw discovery secret.
pub fn derive_key(secret: &[u8; 32], network: NetworkId) -> [u8; 20] {
    *derive(secret, network).as_bytes()
}

#[cfg(all(test, unix))]
#[path = "discovery_tests.rs"]
mod tests;
