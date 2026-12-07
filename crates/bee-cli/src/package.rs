//! Redemption of a self-contained offline member package.
use crate::onboarding_common::{
    CONTROL_SOCKET, checked_config_output, checked_directory, decode, hex, path_text, protected,
    ticket_file, wall,
};
use bee_core::{
    Error, Result,
    identity::network_id,
    management::{MAX_SNAPSHOT, State},
};
use bee_node::{identity, management, network_config::NetworkConfig};
use std::{
    ffi::CString,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{ErrorKind, Write},
    net::IpAddr,
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or(Error::Invalid("BAD_ONBOARDING_PATH"))?;
    let temporary = parent.join(format!(
        ".bee-join-file-{}",
        hex(&bee_core::random::<16>()?)
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        let from = CString::new(temporary.as_os_str().as_bytes())
            .map_err(|_| Error::Invalid("BAD_ONBOARDING_PATH"))?;
        let to = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| Error::Invalid("BAD_ONBOARDING_PATH"))?;
        bee_node::fs::rename_noreplace(libc::AT_FDCWD, &from, libc::AT_FDCWD, &to)?;
        if let Err(error) = File::open(parent).and_then(|dir| dir.sync_all()) {
            let _ = fs::remove_file(path);
            return Err(error.into());
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

/// Information produced when a member package is redeemed.
pub struct JoinedMember {
    pub node_id: [u8; 32],
    pub network_id: [u8; 32],
    pub address: Option<IpAddr>,
    pub config_path: PathBuf,
    pub ticket_path: PathBuf,
}

pub(crate) fn join(
    package: &Path,
    directory: &Path,
    output: Option<&Path>,
) -> Result<JoinedMember> {
    let directory = checked_directory(directory)?;
    let identity_path = directory.join("identity");
    let device = match identity::load(&identity_path) {
        Err(Error::Io(error)) if error.kind() == ErrorKind::NotFound => {
            return Err(Error::Invalid("JOIN_IDENTITY_REQUIRED"));
        }
        result => result?,
    };
    if !package.is_absolute() {
        return Err(Error::Invalid("BAD_ONBOARDING_PATH"));
    }
    let config_path = output
        .map(Path::to_path_buf)
        .unwrap_or_else(|| directory.join("member.toml"));
    if let Some(path) = output {
        checked_config_output(path)?;
    }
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
    let mut doc = text
        .parse::<toml_edit::DocumentMut>()
        .map_err(|_| Error::Invalid("JOIN_CONFIG_INVALID"))?;
    let root = doc
        .get("management")
        .and_then(|v| v.get("root"))
        .and_then(toml_edit::Item::as_str)
        .and_then(decode)
        .ok_or(Error::Invalid("JOIN_CONFIG_INVALID"))?;
    // network create uses one key in both roles; do not accept a substituted root from the template.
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
    if !state.pools().iter().any(|pool| pool.realm == realm) {
        return Err(Error::Invalid("JOIN_REALM_MISMATCH"));
    }
    let address = state
        .claims()
        .into_iter()
        .find(|claim| {
            claim.node == device.id()
                && claim.realm == realm
                && claim.kind == bee_core::management::ClaimKind::Static
        })
        .map(|claim| claim.address);
    let ticket_path = directory.join("member.tckt");
    let state_path = directory.join("state");
    if fs::symlink_metadata(&ticket_path).is_ok()
        || fs::symlink_metadata(&config_path).is_ok()
        || fs::symlink_metadata(&state_path).is_ok()
    {
        return Err(Error::Invalid("JOIN_CONFIG_EXISTS"));
    }
    doc["identity_file"] = toml_edit::value(path_text(&identity_path));
    let mut roots = toml_edit::Array::new();
    roots.push(hex(&invite.issuer));
    doc["roots"] = toml_edit::value(roots);
    doc["ticket_file"] = toml_edit::value(path_text(&ticket_path));
    doc["state_dir"] = toml_edit::value(path_text(&state_path));
    doc["control_socket"] = toml_edit::value(CONTROL_SOCKET);
    doc["management"]["state_file"] =
        toml_edit::value(path_text(&state_path.join("management.state")));
    doc["management"]["root"] = toml_edit::value(hex(&root));
    doc["management"]["epoch"] = toml_edit::value(
        i64::try_from(config.epoch).map_err(|_| Error::Invalid("JOIN_CONFIG_INVALID"))?,
    );
    doc["management"]["realm"] = toml_edit::value(hex(&realm));
    doc["management"]["initialize"] = toml_edit::value(false);
    let stage = directory.join(format!(".bee-join-{}", hex(&bee_core::random::<16>()?)));
    DirBuilder::new().mode(0o700).create(&stage)?;
    let result: Result<()> = (|| {
        let management = management::Config {
            state_file: stage.join("management.state"),
            governance_public: root,
            epoch: config.epoch,
            realm,
            initialize: true,
        };
        management::initialize_from_snapshot(&management, config.network, device.id(), &snapshot)?;
        File::open(&stage)?.sync_all()?;
        let from = CString::new(stage.as_os_str().as_bytes())
            .map_err(|_| Error::Invalid("BAD_ONBOARDING_PATH"))?;
        let to = CString::new(state_path.as_os_str().as_bytes())
            .map_err(|_| Error::Invalid("BAD_ONBOARDING_PATH"))?;
        bee_node::fs::rename_noreplace(libc::AT_FDCWD, &from, libc::AT_FDCWD, &to)?;
        let published = (|| {
            write_new(&ticket_path, &cert.encode()?)?;
            if let Err(error) = write_new(&config_path, doc.to_string().as_bytes()) {
                let _ = fs::remove_file(&ticket_path);
                return Err(error);
            }
            if let Err(error) = File::open(&directory).and_then(|dir| dir.sync_all()) {
                let _ = fs::remove_file(&ticket_path);
                let _ = fs::remove_file(&config_path);
                return Err(error.into());
            }
            Ok(())
        })();
        if published.is_err() {
            let _ = fs::remove_dir_all(&state_path);
        }
        published?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&stage);
    }
    result?;
    Ok(JoinedMember {
        node_id: device.id(),
        network_id: config.network,
        address,
        config_path,
        ticket_path,
    })
}
