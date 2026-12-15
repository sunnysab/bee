use crate::onboarding_common::{checked_directory, decode, protected, ticket_file, wall};
#[cfg(any(target_os = "linux", target_os = "android", windows))]
use bee_core::membership::Ticket;
use bee_core::{
    Error, NetworkId, NodeId, Result,
    identity::network_id,
    management::{ClaimKind, MAX_SNAPSHOT, RealmId, State},
};
use bee_node::{identity, network_config::NetworkConfig};
use std::{io::ErrorKind, net::IpAddr, path::Path};

/// Authenticated information extracted from an offline member package.
/// A static address is optional because Linux also accepts members without one.
pub struct VerifiedPackage {
    pub network: NetworkId,
    pub subject: [u8; 32],
    pub node: NodeId,
    pub address: Option<IpAddr>,
    pub prefix_len: Option<u8>,
    pub pool_address: Option<IpAddr>,
    pub realm: RealmId,
    pub root: [u8; 32],
    pub epoch: u64,
    pub snapshot: Vec<u8>,
    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    pub(crate) certificate: Ticket,
    #[cfg(any(target_os = "linux", windows))]
    pub(crate) template: toml_edit::DocumentMut,
}

/// Verify a package against the identity already present in the destination directory.
/// This function only reads files and does not publish any state.
pub fn verify_package(package: &Path, directory: &Path) -> Result<VerifiedPackage> {
    let directory = checked_directory(directory)?;
    let device = load_identity(&directory.join("identity"))?;
    if !package.is_absolute() {
        return Err(Error::Invalid("BAD_ONBOARDING_PATH"));
    }
    verify_with_identity(package, &device)
}

pub(crate) fn load_identity(path: &Path) -> Result<bee_core::identity::Identity> {
    match identity::load(path) {
        Err(Error::Io(error)) if error.kind() == ErrorKind::NotFound => {
            Err(Error::Invalid("JOIN_IDENTITY_REQUIRED"))
        }
        result => result,
    }
}

pub(crate) fn verify_with_identity(
    package: &Path,
    device: &bee_core::identity::Identity,
) -> Result<VerifiedPackage> {
    let config = NetworkConfig::parse(&protected(
        &package.join("network.toml"),
        2 * 1024 * 1024,
        "UNSAFE_NETWORK_PROFILE_FILE",
    )?)?;
    let invite = ticket_file(&package.join("invite.tckt"))?;
    if invite.claims.subject != device.public()
        || invite.claims.network != config.network
        || invite.claims.revoked
    {
        return Err(Error::Invalid("JOIN_TICKET_MISMATCH"));
    }
    if network_id(&invite.issuer) != config.network {
        return Err(Error::Invalid("UNKNOWN_AUTHORITY"));
    }
    let now = wall()?;
    invite.verify(config.network, &[invite.issuer], now)?;
    let cert = match ticket_file(&package.join("member.tckt")) {
        Err(Error::Io(error)) if error.kind() == ErrorKind::NotFound => {
            return Err(Error::Invalid("JOIN_CERTIFICATE_REQUIRED"));
        }
        result => result?,
    };
    if cert.claims.subject != device.public()
        || cert.claims.network != config.network
        || cert.claims.revoked
        || cert.issuer != invite.issuer
        || cert.claims.not_before != invite.claims.not_before
        || cert.claims.expires != u64::MAX
        || invite.claims.revision.checked_add(1) != Some(cert.claims.revision)
        || cert.claims.data != invite.claims.data
        || cert.claims.relay != invite.claims.relay
    {
        return Err(Error::Invalid("JOIN_CERTIFICATE_MISMATCH"));
    }
    cert.verify(config.network, &[invite.issuer], now)?;
    let snapshot = protected(
        &package.join("governance.snap"),
        MAX_SNAPSHOT,
        "UNSAFE_GOVERNANCE_SNAPSHOT",
    )?;
    let template = protected(
        &package.join("member.toml.template"),
        crate::onboarding_common::MAX_MEMBER_CONFIG,
        "UNSAFE_MEMBER_CONFIG",
    )?;
    let text = std::str::from_utf8(&template).map_err(|_| Error::Invalid("JOIN_CONFIG_INVALID"))?;
    let doc = text
        .parse::<toml_edit::DocumentMut>()
        .map_err(|_| Error::Invalid("JOIN_CONFIG_INVALID"))?;
    let root = doc
        .get("management")
        .and_then(|v| v.get("root"))
        .and_then(toml_edit::Item::as_str)
        .and_then(decode)
        .ok_or(Error::Invalid("JOIN_CONFIG_INVALID"))?;
    if root != invite.issuer {
        return Err(Error::Invalid("JOIN_GOVERNANCE_ROOT_MISMATCH"));
    }
    let realm = config
        .realm
        .ok_or(Error::Invalid("NETWORK_REALM_REQUIRED"))?;
    let mut state = State::new(config.network, root, config.epoch)?;
    state.install_snapshot(&snapshot)?;
    let member = state
        .member(&device.id(), now)
        .ok_or(Error::Invalid("JOIN_MEMBER_REQUIRED"))?;
    if (cert.claims.data && !member.data) || (cert.claims.relay && !member.relay) {
        return Err(Error::Invalid("JOIN_MEMBER_PERMISSION"));
    }
    let pools = state.pools();
    if !pools.iter().any(|pool| pool.realm == realm) {
        return Err(Error::Invalid("JOIN_REALM_MISMATCH"));
    }
    let claim = state.claims().into_iter().find(|claim| {
        claim.node == device.id() && claim.realm == realm && claim.kind == ClaimKind::Static
    });
    let pool = claim.as_ref().and_then(|claim| {
        pools
            .iter()
            .find(|pool| pool.pool == claim.pool && pool.realm == realm)
    });
    Ok(VerifiedPackage {
        network: config.network,
        subject: device.public(),
        node: device.id(),
        address: claim.map(|claim| claim.address),
        prefix_len: pool.map(|pool| pool.prefix_len),
        pool_address: pool.map(|pool| pool.address),
        realm,
        root,
        epoch: config.epoch,
        snapshot,
        #[cfg(any(target_os = "linux", target_os = "android", windows))]
        certificate: cert,
        #[cfg(any(target_os = "linux", windows))]
        template: doc,
    })
}
