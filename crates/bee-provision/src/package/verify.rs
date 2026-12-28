use crate::device::{checked_directory, decode, protected, ticket_file, wall};
use bee_core::RpcFailure;
use bee_core::membership::Ticket;

use bee_core::{
    Error, NetworkId, NodeId, Result,
    identity::network_id,
    management::{MAX_SNAPSHOT, RealmId, State},
};
use bee_local_config::identity;
use std::{io::ErrorKind, net::IpAddr, path::Path};

/// 验包摘要。治理快照和永久证书只供安装流程使用。
#[derive(Debug, Clone)]
pub struct VerifiedPackage {
    pub network_id: NetworkId,
    pub public: [u8; 32],
    pub node_id: NodeId,
    pub address: Option<IpAddr>,
    pub pool: Option<bee_core::routing::CidrPrefix>,
    pub realm: RealmId,
    pub root: [u8; 32],
    pub epoch: u64,
    pub bootstrap: Option<std::net::SocketAddr>,
}

pub(super) struct Materials {
    pub summary: VerifiedPackage,
    pub snapshot: Vec<u8>,
    pub certificate: Ticket,
}

/// 按设备目录中已有的身份验包，不写入本地状态。
pub fn verify_package(package: &Path, directory: &Path) -> Result<VerifiedPackage> {
    let directory = checked_directory(directory)?;
    let device = load_identity(&directory.join("identity"))?;
    Ok(verify_with_identity(package, &device)?.summary)
}

pub(super) fn load_identity(path: &Path) -> Result<bee_core::identity::Identity> {
    match identity::load(path) {
        Err(Error::Io(error)) if error.kind() == ErrorKind::NotFound => {
            Err(Error::Rpc(RpcFailure::JoinIdentityRequired))
        }
        result => result,
    }
}

pub(super) fn verify_with_identity(package: &Path, device: &bee_core::identity::Identity) -> Result<Materials> {
    if !package.is_absolute() {
        return Err(Error::Rpc(RpcFailure::BadOnboardingPath));
    }
    let bytes = protected(
        &package.join("membership.toml"),
        1024,
        RpcFailure::UnsafeNetworkProfileFile,
    )?;
    let invalid = || Error::Rpc(RpcFailure::JoinConfigInvalid);
    let doc = std::str::from_utf8(&bytes)
        .map_err(|_| invalid())?
        .parse::<toml_edit::DocumentMut>()
        .map_err(|_| invalid())?;
    if doc
        .iter()
        .any(|(key, _)| !matches!(key, "root" | "epoch" | "realm" | "bootstrap"))
    {
        return Err(invalid());
    }
    let field = |name: &str| doc.get(name).and_then(toml_edit::Item::as_str).ok_or_else(invalid);
    let root = decode(field("root")?).ok_or_else(invalid)?;
    let epoch = field("epoch")?.parse().map_err(|_| invalid())?;
    let realm = field("realm")?.parse::<RealmId>().map_err(|_| invalid())?;
    let bootstrap = doc
        .get("bootstrap")
        .map(|_| {
            field("bootstrap")?
                .parse()
                .map_err(|_| Error::Rpc(RpcFailure::JoinBootstrapAddress))
        })
        .transpose()?;
    let invite = ticket_file(&package.join("invite.tckt"))?;
    let network = invite.claims.network;
    if invite.claims.subject != device.public() || invite.claims.revoked {
        return Err(Error::Rpc(RpcFailure::JoinTicketMismatch));
    }
    if network_id(&invite.issuer) != network {
        return Err(Error::Rpc(RpcFailure::UnknownAuthority));
    }
    let now = wall()?;
    invite.verify(network, &[invite.issuer], now)?;
    let cert = match ticket_file(&package.join("member.tckt")) {
        Err(Error::Io(error)) if error.kind() == ErrorKind::NotFound => {
            return Err(Error::Rpc(RpcFailure::JoinCertificateRequired));
        }
        result => result?,
    };
    if cert.claims.subject != device.public()
        || cert.claims.network != network
        || cert.claims.revoked
        || cert.issuer != invite.issuer
        || cert.claims.not_before != invite.claims.not_before
        || cert.claims.expires != u64::MAX
        || invite.claims.revision.checked_add(1) != Some(cert.claims.revision)
        || cert.claims.data != invite.claims.data
        || cert.claims.relay != invite.claims.relay
    {
        return Err(Error::Rpc(RpcFailure::JoinCertificateMismatch));
    }
    cert.verify(network, &[invite.issuer], now)?;
    let snapshot = protected(
        &package.join("governance.snap"),
        MAX_SNAPSHOT,
        RpcFailure::UnsafeGovernanceSnapshot,
    )?;
    if root != invite.issuer {
        return Err(Error::Rpc(RpcFailure::JoinGovernanceRootMismatch));
    }

    let mut state = State::new(network, root, epoch)?;
    state.install_snapshot(&snapshot)?;
    let member = state
        .member(&device.id(), now)
        .ok_or(Error::Rpc(RpcFailure::JoinMemberRequired))?;
    if (cert.claims.data && !member.data) || (cert.claims.relay && !member.relay) {
        return Err(Error::Rpc(RpcFailure::JoinMemberPermission));
    }
    let pools = state.pools();
    if !pools.iter().any(|pool| pool.realm == realm) {
        return Err(Error::Rpc(RpcFailure::JoinRealmMismatch));
    }
    let claim = state
        .claims()
        .into_iter()
        .find(|claim| claim.node == device.id() && claim.realm == realm && claim.kind.is_static());
    let pool = claim
        .as_ref()
        .and_then(|claim| pools.iter().find(|pool| pool.pool == claim.pool && pool.realm == realm));
    Ok(Materials {
        summary: VerifiedPackage {
            network_id: network,
            public: device.public(),
            node_id: device.id(),
            address: claim.map(|claim| claim.address),
            pool: pool
                .map(|pool| bee_core::routing::CidrPrefix::new(pool.address, pool.prefix_len))
                .transpose()?,
            realm,
            root,
            epoch,
            bootstrap,
        },
        snapshot,
        certificate: cert,
    })
}
