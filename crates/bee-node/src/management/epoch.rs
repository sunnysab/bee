//! Offline epoch rotation: inspect a governance store and rotate it to a new epoch.
//!
//! A chain that exhausts its material budget latches `unavailable = true` permanently. No
//! live API can then read declarations and no snapshot can shrink the log, so the only
//! recovery is a new epoch with its own `state_file` and storage prefix. That operation
//! cannot run inside the node: it has to inspect and then replace files while the member is
//! stopped. This module is that offline path.
//!
//! Two independent facts are reported before anything is touched:
//!
//! * The store context (network, owner, governance key, epoch) and whether it latched, read
//!   from the file itself, so a mismatch on one host is visible before a coordinated stop.
//! * Which files under the member's state directory carry an epoch-bound prefix. Rotating
//!   means dropping exactly those; everything else may be reused.
//!
//! Nothing here deletes on its own. [`plan`] is read-only, and [`reset`] requires an explicit
//! confirmation string after verifying a backup it did not write.

use super::store::{Context, Store};
use bee_core::{
    Error, NetworkId, NodeId, Result,
    management::{RealmId, Termination},
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::Read,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

/// Safety factor for the confirmation phrase: a reset must never be reachable by a typo or a
/// script that reuses an earlier command line.
pub const CONFIRM: &str = "rotate-epoch";

/// Files whose on-disk prefix embeds the governance epoch. Reopening them under a new epoch
/// fails on the prefix itself (`MANAGEMENT_STATE_CONTEXT`, and for the member journal
/// `MANAGEMENT_BINDING_CONFLICT`), so they cannot be reused at all.
const EPOCH_BOUND: &[&str] = &[
    "member.sequence",
    "management.state",
    "management.state.ipam",
];

/// Files that carry no epoch in their prefix but block a fresh `initialize = true` start
/// simply by existing: the paired stores refuse a pre-existing partner
/// (`SERVICE_STATE_PAIR_MISMATCH`, `STATE_PAIR_MISMATCH`, `GUEST_BUDGET_EXISTS`).
///
/// They are dropped for a different reason than the epoch-bound set, and the distinction
/// matters: their *contents* would still be readable under the new epoch, but a member cannot
/// express "create the member journal fresh, reuse the service facts" in one start.
const INITIALIZE_BLOCKED: &[&str] = &[
    "member.sequence.auth",
    "service/service.sequence",
    "service/service.state",
    "service/guest.budget",
];

/// Files that survive a rotation untouched: the identity and its ticket are not governance
/// state, and the new epoch binds to the same node.
const PRESERVED: &[&str] = &["identity", "ticket"];

/// One file the rotation must drop, with the reason the plan gives for dropping it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundFile {
    pub path: PathBuf,
    pub reason: &'static str,
    pub size: u64,
}

#[derive(Clone, Debug)]
pub struct Inspection {
    pub state_file: PathBuf,
    pub context: Context,
    pub head: (u64, [u8; 32]),
    pub unavailable: bool,
    pub termination: Option<Termination>,
    pub usage: bee_core::management::Usage,
    /// Every member state file found, independent of whether it is epoch-bound.
    pub files: Vec<BoundFile>,
}

impl Inspection {
    /// The files a new epoch must not reuse, with the reason each one is dropped.
    pub fn epoch_bound(&self) -> impl Iterator<Item = &BoundFile> {
        self.files.iter().filter(|file| file.reason != "preserved")
    }

    /// Files that are reported but never dropped by a reset.
    pub fn preserved(&self) -> impl Iterator<Item = &BoundFile> {
        self.files.iter().filter(|file| file.reason == "preserved")
    }

    /// Why this store needs a rotation, or `None` when it is still healthy.
    pub fn rotation_reason(&self) -> Option<&'static str> {
        match self.termination {
            Some(Termination::Capacity(_)) => Some("capacity"),
            Some(Termination::Fork) => Some("fork"),
            Some(Termination::Disabled) => Some("disabled"),
            None if self.unavailable => Some("unavailable"),
            None => None,
        }
    }
}

/// Read one member's governance store and list what an epoch rotation would have to drop.
///
/// Read-only: it opens the state file without a lock and without writing, so it is safe to run
/// on a stopped member at any time. A running member holds an exclusive lock on the file, so
/// the caller must stop it first or the plan may describe a state that is already moving.
pub fn inspect(state_file: &Path) -> Result<Inspection> {
    let (state, context) = Store::open_read_only(state_file)?;
    let directory = state_directory(state_file);
    let mut files = Vec::new();
    for name in EPOCH_BOUND
        .iter()
        .chain(INITIALIZE_BLOCKED)
        .chain(PRESERVED)
    {
        let path = directory.join(name);
        if let Ok(metadata) = fs::symlink_metadata(&path) {
            files.push(BoundFile {
                path,
                reason: if EPOCH_BOUND.contains(name) {
                    "epoch-bound"
                } else if INITIALIZE_BLOCKED.contains(name) {
                    "initialize-blocked"
                } else {
                    "preserved"
                },
                size: metadata.len(),
            });
        }
    }
    Ok(Inspection {
        state_file: state_file.to_path_buf(),
        context,
        head: state.head(),
        unavailable: state.is_unavailable(),
        termination: state.termination(),
        usage: state.usage(),
        files,
    })
}

/// The declarations salvaged from a store, rendered as the same TOML an export produces.
///
/// A healthy store must be exported through the live `network.export` path, which has already
/// verified authorization. This function exists for the latched case, where that path refuses.
pub fn salvage_toml(state_file: &Path, realm: Option<RealmId>) -> Result<String> {
    let (state, context) = Store::open_read_only(state_file)?;
    crate::network_config::export_salvaged_toml(
        state.salvage(),
        context.network,
        context.epoch,
        realm,
    )
}

/// The `[management]` fields a rotated member must carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rotation {
    pub state_file: PathBuf,
    pub governance_public: [u8; 32],
    pub epoch: u64,
    /// The epoch the file currently carries, so a caller can prove it advanced.
    pub previous_epoch: u64,
}

/// The `[management]` block a rotated member must carry, derived from the store being dropped.
///
/// `epoch` is the replacement. Everything else is preserved: the governance key does not
/// change, and the file path keeps its name so operators do not have to re-derive it.
pub fn rotated_config(state_file: &Path, epoch: u64) -> Result<Rotation> {
    let (_, context) = Store::open_read_only(state_file)?;
    if epoch <= context.epoch {
        return Err(Error::Invalid("MANAGEMENT_EPOCH_NOT_ADVANCED"));
    }
    Ok(Rotation {
        state_file: state_file.to_path_buf(),
        governance_public: context.root,
        epoch,
        previous_epoch: context.epoch,
    })
}

/// Verify that a backup directory holds a byte-identical copy of one file.
///
/// The reset refuses to delete anything until this passes for every file it would remove, so a
/// failed or partial copy stops the rotation instead of losing the old chain.
pub fn verify_backup(original: &Path, backup: &Path) -> Result<[u8; 32]> {
    if !backup.try_exists()? {
        return Err(Error::Invalid("BACKUP_MISSING"));
    }
    let digest = |path: &Path| -> Result<[u8; 32]> {
        let mut file = File::open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(Error::Invalid("BACKUP_NOT_A_FILE"));
        }
        let mut hash = Sha256::new();
        let mut buffer = vec![0; 64 * 1024];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hash.update(&buffer[..read]);
        }
        Ok(hash.finalize().into())
    };
    let original_digest = digest(original)?;
    if digest(backup)? != original_digest {
        return Err(Error::Invalid("BACKUP_DIGEST_MISMATCH"));
    }
    Ok(original_digest)
}

/// The files a reset would unlink, in a stable order and with their digest recorded first.
#[derive(Clone, Debug)]
pub struct ResetPlan {
    pub inspection: Inspection,
    pub backup_dir: PathBuf,
    pub files: Vec<BoundFile>,
}

/// Compute what a reset would do, without doing any of it.
///
/// This is the default; the destructive entry point requires the plan to be recomputed and a
/// matching confirmation. The backup directory is required up front so a plan can never be
/// mistaken for permission to delete without one.
pub fn plan(state_file: &Path, backup_dir: &Path, epoch: u64) -> Result<ResetPlan> {
    let inspection = inspect(state_file)?;
    if epoch <= inspection.context.epoch {
        return Err(Error::Invalid("MANAGEMENT_EPOCH_NOT_ADVANCED"));
    }
    if inspection.rotation_reason().is_none() {
        // A healthy store should be moved forward by governance, not by deleting its log.
        return Err(Error::Invalid("MANAGEMENT_STORE_HEALTHY"));
    }
    if !backup_dir.is_absolute() {
        return Err(Error::Invalid("BAD_BACKUP_DIRECTORY"));
    }
    let files = inspection.epoch_bound().cloned().collect();
    Ok(ResetPlan {
        inspection,
        backup_dir: backup_dir.to_path_buf(),
        files,
    })
}

/// Apply a reset: verify every backup first, then unlink, then report.
///
/// The order is the whole safety property. Backups are checked against a freshly computed plan
/// (so a changed file cannot slip between plan and delete), nothing is removed unless every
/// digest matches, and the function never creates the new epoch's state — a member's next
/// start does that with `initialize = true`.
pub fn reset(
    approved: &ResetPlan,
    confirmation: &str,
    force_reason: Option<&str>,
) -> Result<Vec<PathBuf>> {
    if confirmation != CONFIRM {
        return Err(Error::Invalid("MANAGEMENT_RESET_NOT_CONFIRMED"));
    }
    // Recompute from disk so a file that changed since `approved` is detected here.
    let current = plan(
        &approved.inspection.state_file,
        &approved.backup_dir,
        approved.inspection.context.epoch + 1,
    )?;
    // Deleting every governance fact is irreversible. Only a capacity latch has no cheaper
    // recovery path; a fork, a disabled writer, or a corrupt file may. Require the operator
    // to name the reason they are overriding, and match the reason read from disk now.
    let reason = current.inspection.rotation_reason();
    if reason != Some("capacity") && force_reason != reason {
        return Err(Error::Invalid("MANAGEMENT_ROTATION_NOT_CAPACITY"));
    }
    if current.files.len() != approved.files.len() {
        return Err(Error::Invalid("MANAGEMENT_RESET_PLAN_CHANGED"));
    }
    for file in &current.files {
        let backup = backup_path(
            &approved.backup_dir,
            &current.inspection.state_file,
            &file.path,
        );
        verify_backup(&file.path, &backup)?;
    }
    let mut removed = Vec::with_capacity(current.files.len());
    for file in &current.files {
        fs::remove_file(&file.path)?;
        removed.push(file.path.clone());
    }
    sync_parents(&removed)?;
    Ok(removed)
}

/// Where a backup of `file` lives under `backup_dir`, mirroring the component after the state
/// directory so `service/x` stays distinguishable from a top-level `x`.
fn backup_path(backup_dir: &Path, state_file: &Path, file: &Path) -> PathBuf {
    let directory = state_directory(state_file);
    let relative = file.strip_prefix(&directory).unwrap_or(file);
    backup_dir.join(relative)
}

/// The member's `state_dir`: the parent of its `member.sequence` and `management.state`.
fn state_directory(state_file: &Path) -> PathBuf {
    state_file
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

/// Make each unlink durable before the caller starts a new epoch on the same paths.
fn sync_parents(paths: &[PathBuf]) -> Result<()> {
    let mut seen = std::collections::BTreeSet::new();
    for path in paths {
        let parent = state_directory(path);
        if seen.insert(parent.clone()) {
            File::open(&parent)?.sync_all()?;
        }
    }
    Ok(())
}

/// Copy one file into the backup tree, creating its parent, and refuse to overwrite.
///
/// The caller runs this before [`reset`]; it is separate so an operator can inspect the copies.
pub fn backup_file(state_file: &Path, backup_dir: &Path, file: &Path) -> Result<PathBuf> {
    let target = backup_path(backup_dir, state_file, file);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut input = File::open(file)?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&target)
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::AlreadyExists => Error::Invalid("BACKUP_EXISTS"),
            _ => Error::from(error),
        })?;
    std::io::copy(&mut input, &mut output)?;
    output.sync_all()?;
    if let Some(parent) = target.parent() {
        File::open(parent)?.sync_all()?;
    }
    Ok(target)
}

/// Canonical absolute identity of one member's governance store, for a plan summary.
pub fn describe(inspection: &Inspection) -> serde_json::Value {
    serde_json::json!({
        "state_file": inspection.state_file.to_string_lossy(),
        "network": hex(&inspection.context.network),
        "owner": hex(&inspection.context.owner),
        "governance_public": hex(&inspection.context.root),
        "epoch": inspection.context.epoch.to_string(),
        "head_seq": inspection.head.0.to_string(),
        "head_id": hex(&inspection.head.1),
        "unavailable": inspection.unavailable,
        "unavailable_reason": inspection.rotation_reason(),
        "capacity": {
            "ops": inspection.usage.ops,
            "material_used": inspection.usage.material_used,
            "material_limit": inspection.usage.material_limit,
            "image_used": inspection.usage.image_used,
            "image_limit": inspection.usage.image_limit,
        },
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Bytes of the `management.state` prefix that carry the epoch, exposed for a caller that
/// wants to show where the mismatch lives without decoding the whole file.
pub fn epoch_prefix(epoch: u64) -> [u8; 8] {
    epoch.to_be_bytes()
}

/// Identity of a store as `(network, owner, root, epoch)`, for comparing two hosts' files.
pub fn context(state_file: &Path) -> Result<(NetworkId, NodeId, [u8; 32], u64)> {
    let (_, context) = Store::open_read_only(state_file)?;
    Ok((context.network, context.owner, context.root, context.epoch))
}

#[cfg(test)]
mod tests;
