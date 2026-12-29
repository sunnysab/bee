//! Bounded durable governance state (`management.state`): two 8 MiB slots, one complete
//! `GOVL` image each, committed as an inactive-slot transaction.
//!
//! The store never authorizes. It persists a state the core already validated and
//! re-verifies both slots with [`State::decode_store`] on recovery, so a damaged or torn
//! slot can never fall back to an older allow view. A failure before the first slot byte
//! is retryable; a short write or a failed sync leaves the outcome ambiguous and requires
//! a locked reopen. The caller owns a trusted parent directory and runs this file work on
//! a bounded background worker.
#[cfg(windows)]
use crate::ProtectedDir;
use crate::slot_checksum;
use bee_core::{
    Error, NetworkId, NodeId, Result, ipam,
    management::{Apply, Commit, GovernanceError, RealmId, State},
};
use bee_core::{RpcFailure, StoreError};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::{
    fs::OpenOptions,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
};

const PREFIX: usize = 82;
const HEADER: usize = 12;
const HASH: usize = 32;
/// Fixed slot size; the whole file is `PREFIX + 2 * SLOT`.
const SLOT: usize = 8 * 1024 * 1024;
/// A slot is `Generation | ImageLen | image | zero padding | SHA256`.
const MAX_IMAGE: usize = SLOT - HEADER - HASH;
const LENGTH: usize = PREFIX + 2 * SLOT;
const DOMAIN: &[u8] = b"mesh-management-store-v1\0";

#[derive(Clone)]
pub struct Config {
    pub state_file: PathBuf,
    pub governance_public: [u8; 32],
    pub epoch: u64,
    pub realm: RealmId,
    pub initialize: bool,
}

/// Normalize the governance context bound into a member sequence journal.
pub fn normalize(config: &Config) -> Result<Config> {
    if config.governance_public == [0; 32] || config.epoch == 0 {
        return Err(Error::Store(StoreError::ManagementBindingInvalid));
    }
    #[cfg(windows)]
    {
        // 保留已配置的绝对 DOS 路径。存储后端逐级校验祖先和文件，不接受重解析点。
        // canonicalize 会先跟随重解析点，并返回 ProtectedDir 不接受的设备路径。
        if !config.state_file.is_absolute() || config.state_file.file_name().is_none() {
            return Err(Error::Store(StoreError::ManagementBindingInvalid));
        }
        Ok(config.clone())
    }
    #[cfg(unix)]
    {
        let mut normalized = config.clone();
        normalized.state_file = match std::fs::canonicalize(&config.state_file) {
            Ok(path) => path,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let name = config
                    .state_file
                    .file_name()
                    .ok_or(Error::Store(StoreError::ManagementBindingInvalid))?;
                let parent = config
                    .state_file
                    .parent()
                    .filter(|path| !path.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                std::fs::canonicalize(parent)?.join(name)
            }
            Err(error) => return Err(error.into()),
        };
        Ok(normalized)
    }
}

/// Reject a configuration that does not bind to the stored governance context.
pub fn check_config(config: &Config, stored: &Config) -> Result<()> {
    let config = normalize(config)?;
    if config.governance_public != stored.governance_public
        || config.epoch != stored.epoch
        || config.realm != stored.realm
        || config.state_file != stored.state_file
    {
        return Err(Error::Store(StoreError::ManagementBindingConflict));
    }
    Ok(())
}

/// 从已验证快照初始化新成员的治理与 IPAM 持久存储。调用方只能在本函数成功后再发布包含它的目录。
pub fn initialize_from_snapshot(config: &Config, network: NetworkId, owner: NodeId, snapshot: &[u8]) -> Result<()> {
    let mut state = State::new(network, config.governance_public, config.epoch)?;
    state.install_snapshot(snapshot)?;
    initialize_rejoin(config, network, owner, state)
}

/// 将已验证的重新入网快照导入新所有者的未发布目录。
pub fn initialize_rejoin(config: &Config, network: NetworkId, owner: NodeId, state: State) -> Result<()> {
    if !config.initialize
        || state.network() != network
        || state.root() != config.governance_public
        || state.epoch() != config.epoch
        || state.is_unavailable()
    {
        return Err(Error::Rpc(RpcFailure::RejoinContextMismatch));
    }
    let mut store = Store::open(
        &config.state_file,
        network,
        owner,
        config.governance_public,
        config.epoch,
        true,
    )?;
    store.commit(state)?;
    let seed = ipam::State::new(network, owner, config.realm)?;
    let mut path = config.state_file.as_os_str().to_owned();
    path.push(".ipam");
    let addresses = crate::ipam_store::Store::open(
        Path::new(&path),
        crate::ipam_store::Context {
            network,
            owner,
            root: config.governance_public,
            epoch: config.epoch,
            realm: config.realm,
        },
        true,
        &seed.encode_store()?,
    )?;
    addresses.ensure_healthy()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Context {
    pub network: NetworkId,
    pub owner: NodeId,
    pub root: [u8; 32],
    pub epoch: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Health {
    Healthy,
    /// A write may have reached the inactive slot but its outcome is not known. Reads and
    /// writes fail until a locked reopen can validate both slots again.
    RecoveryRequired,
    /// No successor generation can be represented. The last committed state is intact, but
    /// this instance must not continue authorizing changes it cannot persist.
    GenerationExhausted,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    Seek,
    WriteBefore,
    #[cfg(unix)]
    WritePartial(usize),
    Sync,
}

pub struct Store {
    file: File,
    #[cfg(windows)]
    _directory: ProtectedDir,
    prefix: [u8; PREFIX],
    generation: u64,
    active: usize,
    state: State,
    health: Health,
    #[cfg(test)]
    fault: Option<Fault>,
}

fn encode_slot(prefix: &[u8; PREFIX], generation: u64, image: &[u8]) -> Result<Vec<u8>> {
    if image.len() > MAX_IMAGE {
        return Err(Error::Store(StoreError::ManagementImageTooLarge));
    }
    let mut bytes = vec![0; SLOT];
    bytes[..8].copy_from_slice(&generation.to_be_bytes());
    bytes[8..HEADER].copy_from_slice(&(image.len() as u32).to_be_bytes());
    bytes[HEADER..HEADER + image.len()].copy_from_slice(image);
    let hash = slot_checksum(DOMAIN, prefix, &bytes[..SLOT - HASH]);
    bytes[SLOT - HASH..].copy_from_slice(&hash);
    Ok(bytes)
}

/// Structural checks plus a full core restore; any failure is a rejected slot.
fn decode_slot(
    prefix: &[u8; PREFIX],
    network: NetworkId,
    root: [u8; 32],
    epoch: u64,
    bytes: &[u8],
) -> Result<(u64, State)> {
    let corrupt = || Error::Store(StoreError::ManagementCorrupt);
    if bytes.len() != SLOT || slot_checksum(DOMAIN, prefix, &bytes[..SLOT - HASH]) != bytes[SLOT - HASH..] {
        return Err(corrupt());
    }
    let generation = u64::from_be_bytes(bytes[..8].try_into().expect("fixed slot"));
    let length = u32::from_be_bytes(bytes[8..HEADER].try_into().expect("fixed slot")) as usize;
    if length > MAX_IMAGE || bytes[HEADER + length..SLOT - HASH].iter().any(|b| *b != 0) {
        return Err(corrupt());
    }
    let state = State::decode_store(&bytes[HEADER..HEADER + length], network, root, epoch).map_err(|_| corrupt())?;
    Ok((generation, state))
}

/// Reads one slot into the caller's buffer so both decodes never need two 8 MiB copies.
fn read_slot(
    file: &mut File,
    prefix: &[u8; PREFIX],
    network: NetworkId,
    root: [u8; 32],
    epoch: u64,
    index: usize,
    buffer: &mut [u8],
) -> Result<(u64, State)> {
    file.seek(SeekFrom::Start((PREFIX + index * SLOT) as u64))?;
    file.read_exact(buffer)?;
    decode_slot(prefix, network, root, epoch, buffer)
}

/// 离线读取指定序号仍保留的原始签名提交。调用方须信任父目录并停止成员。
pub fn export_commit(path: &Path, seq: u64) -> Result<Vec<u8>> {
    let (store, _) = Store::open_existing(path, Access::Export)?;
    let state = store.state()?;
    if state.is_unavailable() {
        return Err(Error::Governance(GovernanceError::Unavailable));
    }
    state
        .retained_commits()
        .find(|commit| commit.seq == seq)
        .ok_or(Error::Invalid("MANAGEMENT_COMMIT_NOT_RETAINED"))?
        .encode()
}

/// 离线验签并追加一条规范提交，返回已持久化的序号。输入上限为 `bee_core::management::MAX_COMMIT`。
/// 调用方须信任父目录并停止成员；独占锁覆盖双槽恢复、校验与落盘。
pub fn append_commit(path: &Path, bytes: &[u8]) -> Result<u64> {
    let commit = Commit::decode(bytes)?;
    let seq = commit.seq;
    let (mut store, _) = Store::open_existing(path, Access::Append)?;
    let state = store.state()?;
    if state.head().0.checked_add(1) != Some(seq) {
        return Err(Error::Invalid("MANAGEMENT_COMMIT_NOT_NEXT"));
    }
    if state.is_unavailable() {
        return Err(Error::Governance(GovernanceError::Unavailable));
    }
    let mut candidate = state.clone();
    match candidate.accept(commit) {
        Ok(Apply::Inserted) => {}
        Ok(_) => return Err(Error::Governance(GovernanceError::AlreadySubmitted)),
        Err(error) => {
            // 与在线同步一致：拒绝提交仍须保留容量停写或作者隔离，治理头不前进。
            if candidate.is_unavailable() || matches!(error, Error::Governance(GovernanceError::AuthorEquivocation)) {
                store.commit(candidate)?;
            }
            return Err(error);
        }
    }
    store.commit(candidate)?;
    Ok(seq)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    Inspect,
    Export,
    Append,
}

impl Store {
    /// Reads a `management.state` without owning it: read-only, no lock taken, no byte written.
    ///
    /// This is the offline inspection path. The running member holds an exclusive `try_lock`
    /// on its file for its whole life, so opening read-only would not prove the owner is
    /// stopped; the caller must have stopped it. Both slots are still validated exactly as
    /// [`Store::open`] validates them, because a rotor needs the same guarantee that a torn or
    /// cross-context slot can never masquerade as a trustworthy state.
    ///
    /// Returns the newest decoded state and the context read from the file's prefix. The
    /// prefix is returned rather than taken from arguments so a caller can use the file's own
    /// network, root and epoch to open other files bound to the same context.
    pub fn open_read_only(path: &Path) -> Result<(State, Context)> {
        let (store, context) = Self::open_existing(path, Access::Inspect)?;
        Ok((store.state, context))
    }

    fn open_existing(path: &Path, access: Access) -> Result<(Self, Context)> {
        #[cfg(unix)]
        let mut file = OpenOptions::new()
            .read(true)
            .write(access == Access::Append)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(path)
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::NotFound => Error::Store(StoreError::ManagementRequired),
                _ => Error::from(error),
            })?;
        #[cfg(windows)]
        let directory = ProtectedDir::open(path.parent().ok_or(Error::Store(StoreError::UnsafeManagement))?)?;
        #[cfg(windows)]
        let mut file = directory
            .open_file(
                path.file_name().ok_or(Error::Store(StoreError::UnsafeManagement))?,
                access == Access::Append,
            )
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::NotFound {
                    Error::Store(StoreError::ManagementRequired)
                } else if access != Access::Inspect
                    && error.raw_os_error() == Some(windows::Win32::Foundation::ERROR_SHARING_VIOLATION.0 as i32)
                {
                    Error::Store(StoreError::ManagementLocked)
                } else {
                    error.into()
                }
            })?;
        if access != Access::Inspect {
            file.try_lock()
                .map_err(|_| Error::Store(StoreError::ManagementLocked))?;
        }
        let metadata = file.metadata()?;
        #[cfg(unix)]
        let uid = rustix::process::geteuid().as_raw();
        #[cfg(unix)]
        if !metadata.is_file() || metadata.uid() != uid || metadata.permissions().mode() & 0o077 != 0 {
            return Err(Error::Store(StoreError::UnsafeManagement));
        }
        if metadata.len() != LENGTH as u64 {
            return Err(Error::Store(StoreError::ManagementCorrupt));
        }
        let mut prefix = [0; PREFIX];
        file.read_exact(&mut prefix)?;
        if prefix[..4] != *b"GOVS" {
            return Err(Error::Store(StoreError::ManagementFormatIncompatible));
        }
        let context = Context {
            network: prefix[4..10].try_into().expect("fixed prefix"),
            owner: prefix[10..42].try_into().expect("fixed prefix"),
            root: prefix[42..74].try_into().expect("fixed prefix"),
            epoch: u64::from_be_bytes(prefix[74..82].try_into().expect("fixed prefix")),
        };
        if access != Access::Inspect
            && (context.network == [0; 6] || context.owner == [0; 32] || context.root == [0; 32] || context.epoch == 0)
        {
            return Err(Error::Invalid("BAD_MANAGEMENT_STATE_CONTEXT"));
        }
        let mut buffer = vec![0; SLOT];
        let first = read_slot(
            &mut file,
            &prefix,
            context.network,
            context.root,
            context.epoch,
            0,
            &mut buffer,
        );
        let second = read_slot(
            &mut file,
            &prefix,
            context.network,
            context.root,
            context.epoch,
            1,
            &mut buffer,
        );
        // A read-only view cannot recover an ambiguous pair, and an older slot could
        // resurrect a revocation, so only a complete pair is accepted — same rule as `open`.
        let (active, newer, older) = match (first, second) {
            (Ok(first), Ok(second)) => {
                if first.0 > second.0 {
                    (0, first, second)
                } else {
                    (1, second, first)
                }
            }
            (Ok(_), Err(_)) | (Err(_), Ok(_)) => {
                return Err(Error::Store(StoreError::ManagementRecoveryRequired));
            }
            (Err(_), Err(_)) => return Err(Error::Store(StoreError::ManagementCorrupt)),
        };
        if older.0.checked_add(1) != Some(newer.0) {
            return Err(Error::Store(StoreError::ManagementCorrupt));
        }
        newer
            .1
            .ensure_successor(&older.1)
            .map_err(|_| Error::Store(StoreError::ManagementCorrupt))?;
        if access == Access::Append {
            // 与 Store::open 一致：先确认上次可能中断的同步已完成，再允许写入。
            file.sync_all()
                .map_err(|_| Error::Store(StoreError::ManagementRecoveryRequired))?;
        }
        let store = Self {
            file,
            #[cfg(windows)]
            _directory: directory,
            prefix,
            generation: newer.0,
            active,
            state: newer.1,
            health: Health::Healthy,
            #[cfg(test)]
            fault: None,
        };
        Ok((store, context))
    }

    /// The caller supplies an owned, trusted directory. `initialize` requires a new file;
    /// otherwise a missing file is `MANAGEMENT_STATE_REQUIRED` and an existing one is loaded.
    pub fn open(
        path: &Path,
        network: NetworkId,
        owner: NodeId,
        root: [u8; 32],
        epoch: u64,
        initialize: bool,
    ) -> Result<Self> {
        if network == [0; 6] || owner == [0; 32] || root == [0; 32] || epoch == 0 {
            return Err(Error::Invalid("BAD_MANAGEMENT_STATE_CONTEXT"));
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
                    return Err(Error::Store(StoreError::ManagementExists));
                }
                Err(error) => return Err(error.into()),
            }
        } else {
            match options().open(path) {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Err(Error::Store(StoreError::ManagementRequired));
                }
                Err(error) => return Err(error.into()),
            }
        };
        #[cfg(windows)]
        let (mut file, directory) = windows_open(path, network, owner, root, epoch, initialize)?;
        #[cfg(unix)]
        file.try_lock()
            .map_err(|_| Error::Store(StoreError::ManagementLocked))?;
        #[cfg(unix)]
        let metadata = file.metadata()?;
        #[cfg(unix)]
        let uid = rustix::process::geteuid().as_raw();
        #[cfg(unix)]
        if !metadata.is_file() || metadata.uid() != uid || metadata.permissions().mode() & 0o077 != 0 {
            return Err(Error::Store(StoreError::UnsafeManagement));
        }
        let mut prefix = [0; PREFIX];
        prefix[..4].copy_from_slice(b"GOVS");
        prefix[4..10].copy_from_slice(&network);
        prefix[10..42].copy_from_slice(&owner);
        prefix[42..74].copy_from_slice(&root);
        prefix[74..].copy_from_slice(&epoch.to_be_bytes());
        let initial_state = if initialize {
            // Encoding the fresh state rejects a bad context before any byte reaches disk.
            let state = State::new(network, root, epoch)?;
            #[cfg(unix)]
            let empty = state.encode_store()?;
            #[cfg(unix)]
            file.write_all(&prefix)?;
            #[cfg(unix)]
            file.write_all(&encode_slot(&prefix, 1, &empty)?)?;
            #[cfg(unix)]
            file.write_all(&encode_slot(&prefix, 0, &empty)?)?;
            #[cfg(unix)]
            file.sync_all()?;
            #[cfg(unix)]
            File::open(
                path.parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                    .unwrap_or(Path::new(".")),
            )?
            .sync_all()?;
            Some(state)
        } else {
            None
        };
        if file.metadata()?.len() != LENGTH as u64 {
            return Err(Error::Store(StoreError::ManagementCorrupt));
        }
        if let Some(state) = initial_state {
            // The freshly encoded pair is known; publish it only after all syncs succeed.
            file.sync_all()
                .map_err(|_| Error::Store(StoreError::ManagementRecoveryRequired))?;
            return Ok(Self {
                file,
                #[cfg(windows)]
                _directory: directory,
                prefix,
                generation: 1,
                active: 0,
                state,
                health: Health::Healthy,
                #[cfg(test)]
                fault: None,
            });
        }
        let mut stored = [0; PREFIX];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut stored)?;
        if stored[..4] != prefix[..4] {
            return Err(Error::Store(StoreError::ManagementFormatIncompatible));
        }
        if stored != prefix {
            return Err(Error::Store(StoreError::ManagementContext));
        }
        let mut buffer = vec![0; SLOT];
        let first = read_slot(&mut file, &prefix, network, root, epoch, 0, &mut buffer);
        let second = read_slot(&mut file, &prefix, network, root, epoch, 1, &mut buffer);
        let (active, newer, older) = match (first, second) {
            (Ok(first), Ok(second)) => {
                if first.0 > second.0 {
                    (0, first, second)
                } else {
                    (1, second, first)
                }
            }
            // A lost slot may be the torn target of an interrupted commit. Falling back
            // to the surviving slot could resurrect a revocation or an unspent allowance,
            // so only a complete pair is unambiguous.
            (Ok(_), Err(_)) | (Err(_), Ok(_)) => {
                return Err(Error::Store(StoreError::ManagementRecoveryRequired));
            }
            (Err(_), Err(_)) => return Err(Error::Store(StoreError::ManagementCorrupt)),
        };
        if older.0.checked_add(1) != Some(newer.0) {
            return Err(Error::Store(StoreError::ManagementCorrupt));
        }
        newer
            .1
            .ensure_successor(&older.1)
            .map_err(|_| Error::Store(StoreError::ManagementCorrupt))?;
        // A prior failed sync may have left a complete image visible in the page cache.
        // Establish its durability while still holding the exclusive lock before publishing it.
        file.sync_all()
            .map_err(|_| Error::Store(StoreError::ManagementRecoveryRequired))?;
        Ok(Self {
            file,
            #[cfg(windows)]
            _directory: directory,
            prefix,
            generation: newer.0,
            active,
            state: newer.1,
            health: Health::Healthy,
            #[cfg(test)]
            fault: None,
        })
    }

    pub fn ensure_healthy(&self) -> Result<()> {
        match self.health {
            Health::Healthy => Ok(()),
            Health::RecoveryRequired => Err(Error::Store(StoreError::ManagementRecoveryRequired)),
            Health::GenerationExhausted => Err(Error::Store(StoreError::ManagementGenerationExhausted)),
        }
    }

    pub fn is_healthy(&self) -> bool {
        self.health == Health::Healthy
    }

    /// A store that is uncertain about its last write never hands out a possibly stale
    /// state that still looks authorized.
    pub fn state(&self) -> Result<&State> {
        self.ensure_healthy()?;
        Ok(&self.state)
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Writes one complete slot. A seek or first-byte failure changed nothing and stays
    /// retryable. A short write or failed sync leaves the active slot uncertain: this
    /// instance fails closed until a locked reopen can validate a complete pair.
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
            #[cfg(all(test, unix))]
            if let Some(Fault::WritePartial(prefix)) = fault {
                let prefix = prefix.min(bytes.len());
                if prefix == 0 {
                    return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe).into());
                }
                let _ = self.file.write_all(&bytes[..prefix]);
                self.health = Health::RecoveryRequired;
                return Err(Error::Store(StoreError::ManagementRecoveryRequired));
            }
            match self.file.write(&bytes[written..]) {
                Ok(0) if written == 0 => {
                    return Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into());
                }
                Ok(0) => {
                    self.health = Health::RecoveryRequired;
                    return Err(Error::Store(StoreError::ManagementRecoveryRequired));
                }
                Ok(count) => written += count,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) if written == 0 => return Err(error.into()),
                Err(_) => {
                    self.health = Health::RecoveryRequired;
                    return Err(Error::Store(StoreError::ManagementRecoveryRequired));
                }
            }
        }
        #[cfg(test)]
        if fault == Some(Fault::Sync) {
            self.health = Health::RecoveryRequired;
            return Err(Error::Store(StoreError::ManagementRecoveryRequired));
        }
        if self.file.sync_all().is_err() {
            self.health = Health::RecoveryRequired;
            return Err(Error::Store(StoreError::ManagementRecoveryRequired));
        }
        Ok(())
    }

    /// Validates the whole candidate first. Generation exhaustion is a distinct terminal
    /// condition. Only an ambiguous write/sync outcome requires recovery; a pre-write
    /// failure remains retryable and never publishes the candidate.
    pub fn commit(&mut self, candidate: State) -> Result<()> {
        self.ensure_healthy()?;
        candidate.ensure_successor(&self.state)?;
        let generation = match self.generation.checked_add(1) {
            Some(generation) => generation,
            None => {
                self.health = Health::GenerationExhausted;
                return Err(Error::Store(StoreError::ManagementGenerationExhausted));
            }
        };
        let image = candidate.encode_store()?;
        let bytes = encode_slot(&self.prefix, generation, &image)?;
        let inactive = 1 - self.active;
        self.persist((PREFIX + inactive * SLOT) as u64, &bytes)?;
        self.state = candidate;
        self.generation = generation;
        self.active = inactive;
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests;

#[cfg(windows)]
fn windows_open(
    path: &Path,
    network: NetworkId,
    owner: NodeId,
    root: [u8; 32],
    epoch: u64,
    initialize: bool,
) -> Result<(File, ProtectedDir)> {
    use std::{ffi::OsStr, io};

    let parent = path.parent().ok_or(Error::Store(StoreError::UnsafeManagement))?;
    let name = path.file_name().ok_or(Error::Store(StoreError::UnsafeManagement))?;
    let directory = ProtectedDir::open(parent)?;
    if initialize {
        let state = State::new(network, root, epoch)?;
        let image = state.encode_store()?;
        let mut prefix = [0; PREFIX];
        prefix[..4].copy_from_slice(b"GOVS");
        prefix[4..10].copy_from_slice(&network);
        prefix[10..42].copy_from_slice(&owner);
        prefix[42..74].copy_from_slice(&root);
        prefix[74..].copy_from_slice(&epoch.to_be_bytes());
        let nonce: [u8; 16] = bee_core::random()?;
        let staging = format!("bee-governance-{:032x}.staging", u128::from_be_bytes(nonce));
        let mut file = directory.create_staging_file(OsStr::new(&staging))?;
        let result = (|| {
            file.try_lock()
                .map_err(|_| Error::Store(StoreError::ManagementLocked))?;
            file.write_all(&prefix)?;
            file.write_all(&encode_slot(&prefix, 1, &image)?)?;
            file.write_all(&encode_slot(&prefix, 0, &image)?)?;
            file.sync_all()?;
            directory.publish_file(&file, name).map_err(|error| {
                if error.kind() == io::ErrorKind::AlreadyExists {
                    Error::Store(StoreError::ManagementExists)
                } else {
                    error.into()
                }
            })
        })();
        if let Err(error) = result {
            super::ipam_store::discard_staging(&file)?;
            return Err(error);
        }
        Ok((file, directory))
    } else {
        let file = directory.open_file(name, true).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                Error::Store(StoreError::ManagementRequired)
            } else if error.raw_os_error() == Some(windows::Win32::Foundation::ERROR_SHARING_VIOLATION.0 as i32) {
                Error::Store(StoreError::ManagementLocked)
            } else {
                error.into()
            }
        })?;
        file.try_lock()
            .map_err(|_| Error::Store(StoreError::ManagementLocked))?;
        Ok((file, directory))
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use std::fs;

    #[test]
    fn governance_store_publishes_and_reopens() {
        let nonce = u64::from_be_bytes(bee_core::random().unwrap());
        let dir = std::env::current_dir()
            .unwrap()
            .join(format!("bee-governance-test-{nonce:x}"));
        let protected = ProtectedDir::create(&dir).unwrap();
        let path = dir.join("management.state");
        let store = Store::open(&path, [7; 6], [3; 32], [5; 32], 1, true).unwrap();
        assert_eq!(store.generation(), 1);
        assert!(Store::open(&path, [7; 6], [3; 32], [5; 32], 1, false).is_err());
        drop(store);
        let reopened = Store::open(&path, [7; 6], [3; 32], [5; 32], 1, false).unwrap();
        assert_eq!(reopened.generation(), 1);
        drop(reopened);
        let (_, context) = Store::open_read_only(&path).unwrap();
        assert_eq!(context.epoch, 1);
        drop(protected);
        fs::remove_dir_all(dir).unwrap();
    }
}
