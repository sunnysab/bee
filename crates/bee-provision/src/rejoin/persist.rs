use super::Session;
use bee_core::RpcFailure;
use bee_core::{Error, NetworkId, NodeId, Result};
use bee_local_config::authorization;
use bee_local_config::journal::Journal;
use bee_local_config::management_store as management;
use std::{
    ffi::CString,
    fs::{DirBuilder, File, OpenOptions},
    io::Write,
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

/// Existing-only startup material. No private identity leaves the completed session.
pub struct Published {
    pub identity_file: PathBuf,
    pub ticket_file: PathBuf,
    pub state_dir: PathBuf,
    pub network: NetworkId,
    pub owner: NodeId,
    pub authorities: Vec<[u8; 32]>,
    pub management: management::Config,
}

struct PendingIdentity(PathBuf);

impl Drop for PendingIdentity {
    fn drop(&mut self) {
        // A failed attempt is never resumed. Its unpublished key must not remain available.
        let _ = std::fs::remove_file(&self.0);
    }
}

fn new_file(path: &Path) -> Result<File> {
    Ok(OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)?)
}

fn publish_noreplace(source: &Path, destination: &Path) -> Result<()> {
    let source = CString::new(source.as_os_str().as_bytes())
        .map_err(|_| Error::Rpc(RpcFailure::RejoinTargetExists))?;
    let destination = CString::new(destination.as_os_str().as_bytes())
        .map_err(|_| Error::Rpc(RpcFailure::RejoinTargetExists))?;
    bee_platform::fs::rename_noreplace(libc::AT_FDCWD, &source, libc::AT_FDCWD, &destination)?;
    Ok(())
}

impl Session {
    /// Imports one verified response into a new directory and publishes the identity last.
    ///
    /// The parent must be trusted and caller owned. An error consumes this attempt; the target
    /// is retained and must never be passed to a later attempt. After an uncertain publication,
    /// only the normal existing-only startup checks may inspect the completed state.
    pub fn complete(self, bundle: &[u8], wall: u64, target: &Path) -> Result<Published> {
        self.complete_with(bundle, wall, target, |_, _| Ok(()))
    }

    pub fn complete_after(
        self,
        bundle: &[u8],
        wall: u64,
        target: &Path,
        (seq, id): (u64, bee_core::management::CommitId),
    ) -> Result<(Published, (u64, bee_core::management::CommitId))> {
        let verified = self.verify(bundle, wall)?;
        let head = verified.state.head();
        if head.0 < seq
            || (head.0 == seq && head.1 != id)
            || verified
                .state
                .commit_id(seq)
                .is_some_and(|known| known != id)
        {
            return Err(Error::Rpc(RpcFailure::StaleVersion));
        }
        Ok((verified.publish(target, |_, _| Ok(()))?, head))
    }

    fn complete_with(
        self,
        bundle: &[u8],
        wall: u64,
        target: &Path,
        mut checkpoint: impl FnMut(&str, &Path) -> Result<()>,
    ) -> Result<Published> {
        self.verify(bundle, wall)?.publish(target, &mut checkpoint)
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn complete_with_checkpoint(
        self,
        bundle: &[u8],
        wall: u64,
        target: &Path,
        checkpoint: impl FnMut(&str, &Path) -> Result<()>,
    ) -> Result<Published> {
        self.complete_with(bundle, wall, target, checkpoint)
    }
}

impl super::Verified {
    fn publish(
        self,
        target: &Path,
        mut checkpoint: impl FnMut(&str, &Path) -> Result<()>,
    ) -> Result<Published> {
        let verified = self;
        let leaf = target
            .as_os_str()
            .as_bytes()
            .rsplit(|byte| *byte == b'/')
            .next()
            .filter(|part| !part.is_empty() && *part != b"." && *part != b"..")
            .ok_or(Error::Rpc(RpcFailure::RejoinTargetExists))?;
        let parent = std::fs::canonicalize(
            target
                .parent()
                .filter(|path| !path.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?;
        let target = parent.join(std::ffi::OsStr::from_bytes(leaf));
        match DirBuilder::new().mode(0o700).create(&target) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(Error::Rpc(RpcFailure::RejoinTargetExists));
            }
            Err(error) => return Err(error.into()),
        }

        let network = verified.context.network;
        let owner = verified.identity.id();
        let mut management = management::Config {
            state_file: target.join("management.state"),
            governance_public: verified.context.governance_public,
            epoch: verified.context.epoch,
            realm: verified.context.realm,
            initialize: true,
        };
        let sequence = target.join("member.sequence");
        // Retain this exclusive journal lock until identity publication has fully finished.
        checkpoint("journal", &target)?;
        let _journal = Journal::open_member(&sequence, network, owner, true, &management)?;
        checkpoint("authorization", &target)?;
        let mut authorization = authorization::Store::open(
            &target.join("member.sequence.auth"),
            network,
            owner,
            true,
            true,
        )?;
        checkpoint("authorization_remember", &target)?;
        authorization.remember(verified.ticket.clone(), true, true, false)?;

        checkpoint("management", &target)?;
        management::initialize_rejoin(&management, network, owner, verified.state.clone())?;
        checkpoint("service", &target)?;
        bee_local_config::service_store::initialize_rejoin(
            &target.join("service"),
            network,
            owner,
            &verified.context.authorities,
        )?;

        checkpoint("ticket", &target)?;
        let ticket_file = target.join("ticket");
        let mut ticket = new_file(&ticket_file)?;
        ticket.write_all(&verified.ticket.encode()?)?;
        ticket.sync_all()?;
        checkpoint("directory_sync", &target)?;
        let directory = File::open(&target)?;
        directory.sync_all()?;
        File::open(&parent)?.sync_all()?;
        verified.check_live()?;

        let pending = PendingIdentity(target.join(".identity.pending"));
        checkpoint("private_write", &target)?;
        let mut key = new_file(&pending.0)?;
        verified.identity.write_private(&mut key)?;
        checkpoint("private_sync", &target)?;
        key.sync_all()?;
        verified.check_live()?;
        let identity_file = target.join("identity");
        checkpoint("publish", &target)?;
        publish_noreplace(&pending.0, &identity_file)?;
        checkpoint("published_sync", &target)
            .and_then(|()| directory.sync_all().map_err(Error::from))
            .map_err(|error| bee_core::UncertainOperation::RejoinPublish.caused_by(error))?;
        management.initialize = false;
        Ok(Published {
            identity_file,
            ticket_file,
            state_dir: target,
            network,
            owner,
            authorities: verified.context.authorities,
            management,
        })
    }
}
