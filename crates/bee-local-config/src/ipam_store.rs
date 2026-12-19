//! Bounded durable IPAM pool image (`management.ipam`): two fixed 1 MiB slots, one complete
//! `IPAF` image each, committed as an older-slot transaction.
//!
//! This layer only guarantees byte integrity, file context binding and durability. It
//! does not decode IPAM types: the caller decodes both slot images, verifies them against
//! the signed state and must never authorize from an image this store could not return
//! intact. The caller owns a trusted parent directory and runs this file work on a
//! bounded background worker.
use bee_core::{Error, Result, StoreError};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};

#[cfg(windows)]
use crate::ProtectedDir;
#[cfg(unix)]
use std::{
    fs::OpenOptions,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
};

const PREFIX: usize = 98;
/// A slot is `Generation | ImageLen | SHA256 | image | zero padding`.
const HEADER: usize = 44;
const HASH: usize = 32;
/// Fixed slot size; the whole file is `PREFIX + 2 * SLOT`.
const SLOT: usize = 1024 * 1024;
const MAX_IMAGE: usize = SLOT - HEADER;
const LENGTH: usize = PREFIX + 2 * SLOT;
const DOMAIN: &[u8] = b"mesh-ipam-slot-v1\0";

/// Everything the file is bound to; a mismatch on reopen rejects the whole file.
#[derive(Clone, Copy)]
pub struct Context {
    pub network: [u8; 6],
    pub owner: [u8; 32],
    pub root: [u8; 32],
    pub epoch: u64,
    pub realm: bee_core::management::RealmId,
}

pub struct Store {
    file: File,
    #[cfg(windows)]
    _directory: ProtectedDir,
    prefix: [u8; PREFIX],
    /// Newest generation across both slots; published only once its slot is durable.
    generation: u64,
    /// Physical slots with their generation, so the next commit can pick the older one.
    slots: [(u64, Vec<u8>); 2],
    poisoned: bool,
}

fn encode_prefix(context: &Context) -> [u8; PREFIX] {
    let mut prefix = [0; PREFIX];
    prefix[..4].copy_from_slice(b"IPAF");
    prefix[4..10].copy_from_slice(&context.network);
    prefix[10..42].copy_from_slice(&context.owner);
    prefix[42..74].copy_from_slice(&context.root);
    prefix[74..82].copy_from_slice(&context.epoch.to_be_bytes());
    prefix[82..].copy_from_slice(context.realm.as_bytes());
    prefix
}

fn check_image(image: &[u8]) -> Result<()> {
    if image.is_empty() {
        return Err(Error::Invalid("IPAM_IMAGE_EMPTY"));
    }
    if image.len() > MAX_IMAGE {
        return Err(Error::Store(StoreError::IpamImageTooLarge));
    }
    Ok(())
}

/// Binds the context prefix, the slot header and the image body; padding stays outside.
fn checksum(prefix: &[u8; PREFIX], generation: u64, image: &[u8]) -> [u8; HASH] {
    let mut hash = Sha256::new();
    hash.update(DOMAIN);
    hash.update(prefix);
    hash.update(generation.to_be_bytes());
    hash.update((image.len() as u32).to_be_bytes());
    hash.update(image);
    hash.finalize().into()
}

fn encode_slot(prefix: &[u8; PREFIX], generation: u64, image: &[u8]) -> Result<Vec<u8>> {
    check_image(image)?;
    let hash = checksum(prefix, generation, image);
    let mut bytes = vec![0; SLOT];
    bytes[..8].copy_from_slice(&generation.to_be_bytes());
    bytes[8..12].copy_from_slice(&(image.len() as u32).to_be_bytes());
    bytes[12..HEADER].copy_from_slice(&hash);
    bytes[HEADER..HEADER + image.len()].copy_from_slice(image);
    Ok(bytes)
}

/// Structural checks only; any failure is a rejected slot, never an older fallback.
fn decode_slot(prefix: &[u8; PREFIX], bytes: &[u8]) -> Result<(u64, Vec<u8>)> {
    let corrupt = || Error::Store(StoreError::IpamCorrupt);
    if bytes.len() != SLOT {
        return Err(corrupt());
    }
    let generation = u64::from_be_bytes(bytes[..8].try_into().expect("fixed slot"));
    let length = u32::from_be_bytes(bytes[8..12].try_into().expect("fixed slot")) as usize;
    if length == 0 || length > MAX_IMAGE {
        return Err(corrupt());
    }
    let image = &bytes[HEADER..HEADER + length];
    if checksum(prefix, generation, image) != bytes[12..HEADER] {
        return Err(corrupt());
    }
    if bytes[HEADER + length..].iter().any(|b| *b != 0) {
        return Err(corrupt());
    }
    Ok((generation, image.to_vec()))
}

fn read_slot(
    file: &mut File,
    prefix: &[u8; PREFIX],
    index: usize,
    buffer: &mut [u8],
) -> Result<(u64, Vec<u8>)> {
    file.seek(SeekFrom::Start((PREFIX + index * SLOT) as u64))?;
    file.read_exact(buffer)?;
    decode_slot(prefix, buffer)
}

impl Store {
    /// The caller supplies an owned, trusted directory. `initialize` requires a new file
    /// and seeds generation 1 and 2 with the same `initial_image`; otherwise a missing
    /// file is `IPAM_STATE_REQUIRED` and an existing one must verify completely.
    pub fn open(
        path: &Path,
        context: Context,
        initialize: bool,
        initial_image: &[u8],
    ) -> Result<Self> {
        if context.network == [0; 6]
            || context.owner == [0; 32]
            || context.root == [0; 32]
            || context.epoch == 0
        {
            return Err(Error::Invalid("BAD_IPAM_CONTEXT"));
        }
        let prefix = encode_prefix(&context);
        if initialize {
            // Rejecting the seed before the file exists leaves no half-created state file.
            check_image(initial_image)?;
        }
        #[cfg(unix)]
        let options = || {
            let mut options = OpenOptions::new();
            options
                .read(true)
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
            options
        };
        #[cfg(unix)]
        let mut file = if initialize {
            match options().create_new(true).open(path) {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    return Err(Error::Store(StoreError::IpamExists));
                }
                Err(error) => return Err(error.into()),
            }
        } else {
            match options().open(path) {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Err(Error::Store(StoreError::IpamStateRequired));
                }
                Err(error) => return Err(error.into()),
            }
        };
        #[cfg(windows)]
        let (mut file, directory) = windows_open(path, initialize, &prefix, initial_image)?;
        #[cfg(unix)]
        file.try_lock()
            .map_err(|_| Error::Store(StoreError::IpamLocked))?;
        #[cfg(unix)]
        let metadata = file.metadata()?;
        // SAFETY: geteuid has no arguments and only returns the effective uid.
        #[cfg(unix)]
        let uid = unsafe { libc::geteuid() };
        #[cfg(unix)]
        if !metadata.is_file()
            || metadata.uid() != uid
            || metadata.permissions().mode() & 0o077 != 0
        {
            return Err(Error::Store(StoreError::UnsafeIpam));
        }
        #[cfg(unix)]
        if initialize {
            let older = encode_slot(&prefix, 1, initial_image)?;
            let newer = encode_slot(&prefix, 2, initial_image)?;
            file.write_all(&prefix)?;
            file.write_all(&older)?;
            file.write_all(&newer)?;
            file.sync_all()?;
            File::open(
                path.parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                    .unwrap_or(Path::new(".")),
            )?
            .sync_all()?;
        }
        if file.metadata()?.len() != LENGTH as u64 {
            return Err(Error::Store(StoreError::IpamCorrupt));
        }
        if initialize {
            // Both seed images are known and the file contents have been flushed.
            // Windows does not promise directory-entry durability across power loss.
            return Ok(Self {
                file,
                #[cfg(windows)]
                _directory: directory,
                prefix,
                generation: 2,
                slots: [(1, initial_image.to_vec()), (2, initial_image.to_vec())],
                poisoned: false,
            });
        }
        let mut stored = [0; PREFIX];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut stored)?;
        if stored[..4] != prefix[..4] {
            return Err(Error::Store(StoreError::IpamFormatIncompatible));
        }
        if stored != prefix {
            return Err(Error::Store(StoreError::IpamContext));
        }
        let mut buffer = vec![0; SLOT];
        let first = read_slot(&mut file, &prefix, 0, &mut buffer)?;
        let second = read_slot(&mut file, &prefix, 1, &mut buffer)?;
        let (older, newer) = if first.0 > second.0 {
            (&second, &first)
        } else {
            (&first, &second)
        };
        // Both slots stay verified and exactly one generation apart, always.
        if older.0.checked_add(1) != Some(newer.0) {
            return Err(Error::Store(StoreError::IpamCorrupt));
        }
        let generation = newer.0;
        // A failed sync may leave a complete slot visible in the page cache. Make
        // the verified pair durable under the lock before exposing either image.
        file.sync_all()
            .map_err(|_| Error::Store(StoreError::IpamRecoveryRequired))?;
        Ok(Self {
            file,
            #[cfg(windows)]
            _directory: directory,
            prefix,
            generation,
            slots: [first, second],
            poisoned: false,
        })
    }

    /// A poisoned store refuses reads and writes: the last image it published is no
    /// longer known to match the file.
    pub fn ensure_healthy(&self) -> Result<()> {
        if self.poisoned {
            return Err(Error::Store(StoreError::IpamPoisoned));
        }
        Ok(())
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Both slot images in ascending generation order, exactly as they are on disk.
    /// Callers must check [`Store::ensure_healthy`] first, and verify each image.
    pub fn images(&self) -> Vec<(u64, Vec<u8>)> {
        let newest = self.newest();
        vec![self.slots[1 - newest].clone(), self.slots[newest].clone()]
    }

    /// Physical index of the newest slot; the next commit overwrites the other one.
    fn newest(&self) -> usize {
        if self.slots[1].0 > self.slots[0].0 {
            1
        } else {
            0
        }
    }

    /// Only the older-generation slot is rewritten. Generation exhaustion and any
    /// write/sync failure poison the store and never publish the candidate.
    pub fn commit(&mut self, image: &[u8]) -> Result<()> {
        self.ensure_healthy()?;
        let generation = match self.generation.checked_add(1) {
            Some(generation) => generation,
            None => {
                self.poisoned = true;
                return Err(Error::Store(StoreError::IpamGenerationExhausted));
            }
        };
        // Encoding rejects an empty or oversized image before any byte reaches disk.
        let bytes = encode_slot(&self.prefix, generation, image)?;
        self.poisoned = true;
        let slot = 1 - self.newest();
        self.file
            .seek(SeekFrom::Start((PREFIX + slot * SLOT) as u64))?;
        self.file.write_all(&bytes)?;
        self.file.sync_all()?;
        self.slots[slot] = (generation, image.to_vec());
        self.generation = generation;
        self.poisoned = false;
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests;

#[cfg(windows)]
fn windows_open(
    path: &Path,
    initialize: bool,
    prefix: &[u8; PREFIX],
    initial_image: &[u8],
) -> Result<(File, ProtectedDir)> {
    use std::{ffi::OsStr, io};

    let parent = path.parent().ok_or(Error::Store(StoreError::UnsafeIpam))?;
    let name = path
        .file_name()
        .ok_or(Error::Store(StoreError::UnsafeIpam))?;
    let directory = ProtectedDir::open(parent)?;
    if initialize {
        let nonce: [u8; 16] = bee_core::random()?;
        let staging = format!("bee-ipam-{:032x}.staging", u128::from_be_bytes(nonce));
        let mut file = directory.create_staging_file(OsStr::new(&staging))?;
        let result = (|| {
            file.try_lock()
                .map_err(|_| Error::Store(StoreError::IpamLocked))?;
            file.write_all(prefix)?;
            file.write_all(&encode_slot(prefix, 1, initial_image)?)?;
            file.write_all(&encode_slot(prefix, 2, initial_image)?)?;
            file.sync_all()?;
            match directory.publish_file(&file, name) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    Err(Error::Store(StoreError::IpamExists))
                }
                Err(error) => Err(error.into()),
            }
        })();
        if let Err(error) = result {
            discard_staging(&file)?;
            return Err(error);
        }
        Ok((file, directory))
    } else {
        let file = directory.open_file(name, true).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                Error::Store(StoreError::IpamStateRequired)
            } else if error.raw_os_error()
                == Some(windows::Win32::Foundation::ERROR_SHARING_VIOLATION.0 as i32)
            {
                Error::Store(StoreError::IpamLocked)
            } else {
                error.into()
            }
        })?;
        file.try_lock()
            .map_err(|_| Error::Store(StoreError::IpamLocked))?;
        Ok((file, directory))
    }
}

#[cfg(windows)]
pub(super) fn discard_staging(file: &File) -> Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::{
        Foundation::HANDLE,
        Storage::FileSystem::{
            FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
        },
    };
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: file is the still-open staging handle, created with DELETE access.
    unsafe {
        SetFileInformationByHandle(
            HANDLE(file.as_raw_handle()),
            FileDispositionInfo,
            &disposition as *const _ as *const _,
            std::mem::size_of_val(&disposition) as u32,
        )
    }
    .map_err(std::io::Error::other)?;
    Ok(())
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use std::{ffi::OsStr, fs};

    const CONTEXT: Context = Context {
        network: [7; 6],
        owner: [3; 32],
        root: [5; 32],
        epoch: 1,
        realm: bee_core::management::RealmId::new([2; 16]).unwrap(),
    };

    fn test_directory() -> std::path::PathBuf {
        let nonce = u64::from_be_bytes(bee_core::random().unwrap());
        std::env::current_dir()
            .unwrap()
            .join(format!("bee-ipam-test-{nonce:x}"))
    }

    #[test]
    fn concurrent_initialization_publishes_exactly_one_image() {
        let dir = test_directory();
        let protected = ProtectedDir::create(&dir).unwrap();
        let path = dir.join("management.ipam");
        let barrier = std::sync::Barrier::new(2);
        let results = std::thread::scope(|scope| {
            let jobs = [b"first".as_slice(), b"second".as_slice()].map(|image| {
                let path = &path;
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    match Store::open(path, CONTEXT, true, image) {
                        Ok(_) => true,
                        Err(Error::Store(StoreError::IpamExists | StoreError::IpamLocked)) => false,
                        Err(error) => panic!("unexpected initialization error: {error:?}"),
                    }
                })
            });
            jobs.map(|job| job.join().unwrap())
        });
        assert_eq!(results.into_iter().filter(|ok| *ok).count(), 1);
        let store = Store::open(&path, CONTEXT, false, &[]).unwrap();
        let image = &store.images()[1].1;
        assert!(image == b"first" || image == b"second");
        drop(store);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        drop(protected);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn ipam_rejects_junction_and_broad_file_acl() {
        let dir = test_directory();
        let protected = ProtectedDir::create(&dir).unwrap();
        let path = dir.join("management.ipam");
        drop(Store::open(&path, CONTEXT, true, b"initial").unwrap());
        let link = test_directory();
        let status = std::process::Command::new("cmd.exe")
            .args(["/D", "/C", "mklink", "/J"])
            .arg(&link)
            .arg(&dir)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(Store::open(&link.join("management.ipam"), CONTEXT, false, &[]).is_err());
        fs::remove_dir(&link).unwrap();
        let status = std::process::Command::new("icacls.exe")
            .arg(&path)
            .args(["/grant", "*S-1-1-0:F"])
            .status()
            .unwrap();
        assert!(status.success());
        assert!(Store::open(&path, CONTEXT, false, &[]).is_err());
        drop(protected);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn torn_slot_is_not_recovered_from_the_other_slot() {
        let dir = test_directory();
        let protected = ProtectedDir::create(&dir).unwrap();
        let path = dir.join("management.ipam");
        let mut store = Store::open(&path, CONTEXT, true, b"initial").unwrap();
        store.commit(b"next").unwrap();
        drop(store);
        let mut file = protected
            .open_file(OsStr::new("management.ipam"), true)
            .unwrap();
        file.seek(SeekFrom::Start((PREFIX + HEADER) as u64))
            .unwrap();
        file.write_all(b"torn").unwrap();
        file.sync_all().unwrap();
        drop(file);
        assert!(matches!(
            Store::open(&path, CONTEXT, false, &[]),
            Err(Error::Store(StoreError::IpamCorrupt))
        ));
        drop(protected);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn protected_ipam_publishes_reopens_and_rejects_damage() {
        let nonce = u64::from_be_bytes(bee_core::random().unwrap());
        let dir = std::env::current_dir()
            .unwrap()
            .join(format!("bee-ipam-test-{nonce:x}"));
        let protected = ProtectedDir::create(&dir).unwrap();
        let path = dir.join("management.ipam");
        protected
            .create_file(OsStr::new("bee-ipam-orphan.staging"))
            .unwrap()
            .write_all(b"partial")
            .unwrap();
        assert!(matches!(
            Store::open(&path, CONTEXT, false, &[]),
            Err(Error::Store(StoreError::IpamStateRequired))
        ));
        let mut store = Store::open(&path, CONTEXT, true, b"initial").unwrap();
        assert_eq!(store.generation(), 2);
        assert!(Store::open(&path, CONTEXT, true, b"other").is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        assert!(matches!(
            Store::open(&path, CONTEXT, false, &[]),
            Err(Error::Store(StoreError::IpamLocked))
        ));
        store.commit(b"next").unwrap();
        drop(store);
        assert!(matches!(
            Store::open(&path, CONTEXT, true, b"other"),
            Err(Error::Store(StoreError::IpamExists))
        ));
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        let store = Store::open(&path, CONTEXT, false, &[]).unwrap();
        assert_eq!(store.generation(), 3);
        assert_eq!(
            store.images(),
            vec![(2, b"initial".to_vec()), (3, b"next".to_vec())]
        );
        drop(store);
        let file = protected
            .open_file(OsStr::new("management.ipam"), true)
            .unwrap();
        file.set_len((LENGTH - 1) as u64).unwrap();
        drop(file);
        assert!(matches!(
            Store::open(&path, CONTEXT, false, &[]),
            Err(Error::Store(StoreError::IpamCorrupt))
        ));
        drop(protected);
        fs::remove_dir_all(dir).unwrap();
    }
}
