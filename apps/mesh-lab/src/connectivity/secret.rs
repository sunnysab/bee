//! Protected discovery secret (ADR C4): one 100-byte record and the 20-byte keys derived from it.
//!
//! Neither the secret nor a derived key implements `Debug`, `Display` or serde; the only value
//! that leaves this module is `DiscoveryKey20::as_bytes`. Nothing here logs, counts or exports.
use hmac::{Hmac, KeyInit, Mac};
use mesh_core::{Error, NetworkId, Result, random};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

/// `MDS1 || raw NetworkId || secret || SHA256(record domain || first 68B)`.
pub const RECORD_BYTES: usize = 100;
/// Longest window in which a rotated-out key may still be published (ADR C4).
pub const DISCOVERY_OVERLAP_MS_MAX: u64 = 600_000;
const MAGIC: [u8; 4] = *b"MDS1";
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
    path: PathBuf,
    dir: PathBuf,
    network: NetworkId,
    current: Zeroizing<[u8; 32]>,
    /// Rotated-out key and its absolute deadline in the caller's local monotonic milliseconds.
    /// Memory only: a restart never reloads it.
    previous: Option<(Zeroizing<[u8; 32]>, u64)>,
    /// Set when the disk changed but durability could not be confirmed. The manager then fails
    /// closed rather than announcing the in-memory state as a persisted one.
    poisoned: bool,
    /// Locked on a stable sidecar: `rotate` replaces the record by rename, so locking the record
    /// inode would let a second manager in afterwards.
    _lock: File,
    #[cfg(test)]
    fail_dir_sync: bool,
}
impl DiscoverySecret {
    /// Creates exactly one record; an existing record is never replaced.
    pub fn create(path: &Path, network: NetworkId) -> Result<Self> {
        let (dir, lock) = open_lock(path)?;
        let secret = Zeroizing::new(random::<32>()?);
        let mut file = private().create_new(true).open(path)?;
        check_private_file(&file)?;
        write_record(&mut file, network, &secret)?;
        file.sync_all()?;
        drop(file);
        sync_dir(&dir)?;
        Ok(Self {
            path: path.to_path_buf(),
            dir,
            network,
            current: secret,
            previous: None,
            poisoned: false,
            _lock: lock,
            #[cfg(test)]
            fail_dir_sync: false,
        })
    }

    /// Reads an existing record. A missing or corrupt one is an error and is never recreated.
    pub fn load(path: &Path, network: NetworkId) -> Result<Self> {
        let (dir, lock) = open_lock(path)?;
        let mut file = private().open(path)?;
        check_private_file(&file)?;
        let current = read_record(&mut file, network)?;
        Ok(Self {
            path: path.to_path_buf(),
            dir,
            network,
            current,
            previous: None,
            poisoned: false,
            _lock: lock,
            #[cfg(test)]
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
            return Err(Error::Invalid("DISCOVERY_SECRET_UNPUBLISHED"));
        }
        Ok(())
    }

    /// Test-only: model a rename the next directory fsync does not confirm.
    #[cfg(test)]
    pub(super) fn fail_next_dir_sync(&mut self) {
        self.fail_dir_sync = true;
    }

    /// Persists `secret` before anything in memory changes.
    fn persist(&mut self, secret: &[u8; 32]) -> Result<()> {
        let mut temp = Temp::create(&self.path)?;
        write_record(&mut temp.file, self.network, secret)?;
        temp.file.sync_all()?;
        std::fs::rename(&temp.path, &self.path)?;
        // The rename is already visible; a failing directory fsync means it may not survive a
        // crash, so the caller must not keep announcing the old in-memory key as a success.
        #[cfg(test)]
        if std::mem::take(&mut self.fail_dir_sync) {
            self.poisoned = true;
            return Err(Error::Invalid("DISCOVERY_SECRET_UNPUBLISHED"));
        }
        if let Err(error) = sync_dir(&self.dir) {
            self.poisoned = true;
            return Err(error);
        }
        Ok(())
    }
}

/// Unique temporary record. The guard exists only after `create_new` succeeded, so cleanup can
/// never delete a file this process did not create.
struct Temp {
    path: PathBuf,
    file: File,
}
impl Temp {
    fn create(base: &Path) -> Result<Self> {
        let mut path = base.as_os_str().to_os_string();
        path.push(format!(
            ".tmp.{:032x}",
            u128::from_be_bytes(random::<16>()?)
        ));
        let path = PathBuf::from(path);
        let file = private().create_new(true).open(&path)?;
        Ok(Self { path, file })
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        // After a successful rename this path is gone and nothing is removed.
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The one open mode every record, lock and temporary file uses.
fn private() -> OpenOptions {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    options
}

fn euid() -> u32 {
    // SAFETY: geteuid takes no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

/// Rejects symlinks, FIFOs, devices, foreign owners and any group/world permission bit.
fn check_private_file(file: &File) -> Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != euid()
        || metadata.permissions().mode() & 0o7777 != 0o600
    {
        return Err(Error::Invalid("UNSAFE_DISCOVERY_SECRET_FILE"));
    }
    Ok(())
}

/// Checks the parent directory and takes the lifetime lock. Returns the directory to fsync.
fn open_lock(path: &Path) -> Result<(PathBuf, File)> {
    let dir = match path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        Some(dir) => dir.to_path_buf(),
        None => PathBuf::from("."),
    };
    let metadata = std::fs::metadata(&dir)?;
    // A group- or world-writable parent lets another account swap the record under us.
    if !metadata.is_dir() || metadata.uid() != euid() || metadata.permissions().mode() & 0o022 != 0
    {
        return Err(Error::Invalid("UNSAFE_DISCOVERY_SECRET_DIR"));
    }
    let mut lock = path.as_os_str().to_os_string();
    lock.push(".lock");
    let file = private().create(true).open(PathBuf::from(lock))?;
    check_private_file(&file)?;
    file.try_lock()
        .map_err(|_| Error::Invalid("DISCOVERY_SECRET_LOCKED"))?;
    Ok((dir, file))
}

fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn checksum(first: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(RECORD_DOMAIN);
    hash.update(first);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hash.finalize());
    out
}

pub(super) fn write_record(
    writer: &mut impl Write,
    network: NetworkId,
    secret: &[u8; 32],
) -> Result<()> {
    let mut bytes = Zeroizing::new([0u8; RECORD_BYTES]);
    bytes[..4].copy_from_slice(&MAGIC);
    bytes[4..36].copy_from_slice(&network);
    bytes[36..68].copy_from_slice(secret);
    let sum = checksum(&bytes[..68]);
    bytes[68..].copy_from_slice(&sum);
    writer.write_all(&bytes[..])?;
    Ok(())
}

pub(super) fn read_record(
    reader: &mut impl Read,
    network: NetworkId,
) -> Result<Zeroizing<[u8; 32]>> {
    let mut bytes = Zeroizing::new([0u8; RECORD_BYTES]);
    reader.read_exact(&mut bytes[..])?;
    let mut extra = [0u8; 1];
    if reader.read(&mut extra)? != 0 {
        return Err(Error::Invalid("BAD_DISCOVERY_SECRET_LENGTH"));
    }
    if bytes[..4] != MAGIC || checksum(&bytes[..68])[..] != bytes[68..] {
        return Err(Error::Invalid("CORRUPT_DISCOVERY_SECRET"));
    }
    if bytes[4..36] != network[..] {
        return Err(Error::Invalid("DISCOVERY_SECRET_NETWORK"));
    }
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&bytes[36..68]);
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
