//! Windows 通过受保护的目录句柄发布配置，运行时使用命名管道。
use super::{JoinOptions, Materials, MemberInstallation, VerifiedPackage};
use crate::device::wall;
use bee_core::{Error, Result, RpcFailure, UncertainOperation, encoding::hex, identity::Identity, membership::Ticket};
use bee_local_config::ProtectedDir;
use bee_local_config::authorization;
use bee_local_config::journal::Journal;
use bee_local_config::management_store as management;
use std::{
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
};

pub(super) const TICKET: &str = "state/member.tckt";
pub(super) const INITIALIZE: bool = false;

pub(super) fn listeners(binds: &[&str]) -> Result<Vec<String>> {
    if binds.is_empty() {
        return Ok(vec!["127.0.0.1:0".into()]);
    }
    let mut seen = std::collections::HashSet::with_capacity(binds.len());
    let mut addresses = Vec::with_capacity(binds.len());
    for bind in binds {
        let address = bind
            .parse::<SocketAddr>()
            .map_err(|_| Error::Rpc(RpcFailure::JoinBindAddress))?;
        if !bee_core::transport::is_unicast_target(address) || !seen.insert(address) {
            return Err(Error::Rpc(RpcFailure::JoinBindAddress));
        }
        addresses.push(address.to_string());
    }
    Ok(addresses)
}

pub(super) fn control_socket(
    _options: &JoinOptions<'_>,
    _directory: &Path,
    verified: &VerifiedPackage,
) -> Result<String> {
    Ok(format!(r"\\.\pipe\bee-member-{}", hex(&verified.node_id)))
}

pub(super) fn publish(
    installation: &MemberInstallation,
    directory: &Path,
    device: &Identity,
    materials: Materials,
    bootstraps: &[super::BootstrapTicket],
    config: &[u8],
) -> Result<()> {
    let MemberInstallation {
        ticket_path,
        config_path,
        ..
    } = installation;
    let Materials {
        summary:
            VerifiedPackage {
                network_id: network,
                root,
                epoch,
                realm,
                ..
            },
        snapshot,
        certificate,
    } = materials;
    let config_name = config_path
        .file_name()
        .ok_or(Error::Rpc(RpcFailure::BadOnboardingPath))?;
    let config_dir = ProtectedDir::open(config_path.parent().ok_or(Error::Rpc(RpcFailure::BadOnboardingPath))?)?;
    match config_dir.open_file(config_name, false) {
        Ok(_) => return Err(Error::Rpc(RpcFailure::JoinConfigExists)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let state_path = directory.join("state");
    let ticket = certificate.encode()?;
    let governance = management::Config {
        state_file: state_path.join("management.state"),
        governance_public: root,
        epoch,
        realm,
        initialize: true,
    };
    let state_dir = ProtectedDir::create(&state_path)?;
    let mut staging: Option<PathBuf> = None;
    let result: Result<()> = (|| {
        management::initialize_from_snapshot(&governance, network, device.id(), &snapshot)?;
        for peer in bootstraps {
            let mut file = state_dir.create_file(peer.name.as_ref())?;
            file.write_all(&peer.bytes)?;
            file.sync_all()?;
        }
        let mut file = state_dir.create_file(ticket_path.file_name().expect("fixed filename"))?;
        file.write_all(&ticket)?;
        file.sync_all()?;
        initialize_join(
            &governance,
            &state_path.join("member.sequence"),
            device,
            certificate,
            wall()?,
        )?;
        bee_local_config::service_store::initialize_rejoin(&state_path.join("service"), network, device.id(), &[root])?;
        let temporary = format!("bee-member-{}.staging", hex(&bee_core::random::<16>()?));
        let mut file = config_dir.create_staging_file(temporary.as_ref())?;
        staging = Some(config_path.with_file_name(temporary));
        file.write_all(config)?;
        config_dir.publish_file(&file, config_name)?;
        staging = None;
        Ok(())
    })();
    drop(state_dir);
    if let Err(error) = result {
        let mut cleanup = None;
        if let Some(path) = staging
            && let Err(error) = std::fs::remove_file(path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            cleanup.get_or_insert(error);
        }
        if let Err(error) = std::fs::remove_dir_all(&state_path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            cleanup.get_or_insert(error);
        }
        return Err(match cleanup {
            None => error,
            Some(cleanup) => {
                UncertainOperation::ProvisionPublish.caused_by_path_with_cleanup(&state_path, error, cleanup)
            }
        });
    }
    Ok(())
}

#[cfg(windows)]
fn initialize_join(
    config: &management::Config,
    sequence: &Path,
    identity: &Identity,
    ticket: Ticket,
    wall: u64,
) -> Result<()> {
    let network = ticket.claims.network;
    ticket.verify(network, &[config.governance_public], wall)?;
    if ticket.claims.revoked || ticket.claims.subject != identity.public() {
        return Err(Error::Rpc(RpcFailure::SelfTicketMismatch));
    }
    let owner = identity.id();
    let journal = Journal::open_member(sequence, network, owner, true, config)?;
    if !journal.was_created() {
        return Err(Error::Rpc(RpcFailure::StatePairMismatch));
    }
    let mut authorization_path = sequence.as_os_str().to_owned();
    authorization_path.push(".auth");
    authorization::Store::open(Path::new(&authorization_path), network, owner, true, true)?
        .remember(ticket, true, true, false)
}
