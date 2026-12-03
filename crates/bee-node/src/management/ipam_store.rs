//! Bounded durable IPAM pool image (`management.ipam`): two fixed 1 MiB slots, one complete
//! `IPAF` image each, committed as an older-slot transaction.
//!
//! This layer only guarantees byte integrity, file context binding and durability. It
//! does not decode IPAM types: the caller decodes both slot images, verifies them against
//! the signed state and must never authorize from an image this store could not return
//! intact. The caller owns a trusted parent directory and runs this file work on a
//! bounded background worker.
use bee_core::{Error, Result};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

const PREFIX: usize = 124;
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
pub(crate) struct Context {
    pub(crate) network: [u8; 32],
    pub(crate) owner: [u8; 32],
    pub(crate) root: [u8; 32],
    pub(crate) epoch: u64,
    pub(crate) realm: [u8; 16],
}

pub(crate) struct Store {
    file: File,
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
    prefix[4..36].copy_from_slice(&context.network);
    prefix[36..68].copy_from_slice(&context.owner);
    prefix[68..100].copy_from_slice(&context.root);
    prefix[100..108].copy_from_slice(&context.epoch.to_be_bytes());
    prefix[108..].copy_from_slice(&context.realm);
    prefix
}

fn check_image(image: &[u8]) -> Result<()> {
    if image.is_empty() {
        return Err(Error::Invalid("IPAM_IMAGE_EMPTY"));
    }
    if image.len() > MAX_IMAGE {
        return Err(Error::Invalid("IPAM_IMAGE_TOO_LARGE"));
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
    let corrupt = || Error::Invalid("IPAM_CORRUPT");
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
    pub(crate) fn open(
        path: &Path,
        context: Context,
        initialize: bool,
        initial_image: &[u8],
    ) -> Result<Self> {
        if context.network == [0; 32]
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
                    return Err(Error::Invalid("IPAM_EXISTS"));
                }
                Err(error) => return Err(error.into()),
            }
        } else {
            match options().open(path) {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Err(Error::Invalid("IPAM_STATE_REQUIRED"));
                }
                Err(error) => return Err(error.into()),
            }
        };
        file.try_lock().map_err(|_| Error::Invalid("IPAM_LOCKED"))?;
        let metadata = file.metadata()?;
        // SAFETY: geteuid has no arguments and only returns the effective uid.
        let uid = unsafe { libc::geteuid() };
        if !metadata.is_file()
            || metadata.uid() != uid
            || metadata.permissions().mode() & 0o077 != 0
        {
            return Err(Error::Invalid("UNSAFE_IPAM"));
        }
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
            return Err(Error::Invalid("IPAM_CORRUPT"));
        }
        if initialize {
            // Both seed images are known and their file and parent directory are durable.
            return Ok(Self {
                file,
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
            return Err(Error::Invalid("IPAM_FORMAT_INCOMPATIBLE"));
        }
        if stored != prefix {
            return Err(Error::Invalid("IPAM_CONTEXT"));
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
            return Err(Error::Invalid("IPAM_CORRUPT"));
        }
        let generation = newer.0;
        // A failed sync may leave a complete slot visible in the page cache. Make
        // the verified pair durable under the lock before exposing either image.
        file.sync_all()
            .map_err(|_| Error::Invalid("IPAM_RECOVERY_REQUIRED"))?;
        Ok(Self {
            file,
            prefix,
            generation,
            slots: [first, second],
            poisoned: false,
        })
    }

    /// A poisoned store refuses reads and writes: the last image it published is no
    /// longer known to match the file.
    pub(crate) fn ensure_healthy(&self) -> Result<()> {
        if self.poisoned {
            return Err(Error::Invalid("IPAM_POISONED"));
        }
        Ok(())
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// Both slot images in ascending generation order, exactly as they are on disk.
    /// Callers must check [`Store::ensure_healthy`] first, and verify each image.
    pub(crate) fn images(&self) -> Vec<(u64, Vec<u8>)> {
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
    pub(crate) fn commit(&mut self, image: &[u8]) -> Result<()> {
        self.ensure_healthy()?;
        let generation = match self.generation.checked_add(1) {
            Some(generation) => generation,
            None => {
                self.poisoned = true;
                return Err(Error::Invalid("IPAM_GENERATION_EXHAUSTED"));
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

#[cfg(test)]
mod tests;
