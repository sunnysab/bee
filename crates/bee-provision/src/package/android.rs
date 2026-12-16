use super::verify;
use crate::device::{
    checked_directory, hex, path_text, publish_cleanup_error, remove_and_sync, write_new,
};
use bee_core::{Error, NodeId, Result};
use bee_core::network_config::Cidr;
use std::{
    ffi::CString,
    fs::{self, DirBuilder, File},
    net::{IpAddr, SocketAddr},
    os::unix::{ffi::OsStrExt, fs::DirBuilderExt},
    path::{Path, PathBuf},
};

/// A statically configured Android neighbour.
#[derive(Clone, Debug)]
pub struct AndroidBootstrap {
    pub ticket_file: PathBuf,
    pub endpoints: Vec<SocketAddr>,
}

/// A static route through an Android neighbour.
#[derive(Clone, Debug)]
pub struct AndroidRoute {
    pub node: NodeId,
    pub next: NodeId,
}

/// Inputs not contained in a member package.
#[derive(Clone, Debug, Default)]
pub struct AndroidOptions {
    pub bind: Vec<SocketAddr>,
    pub bootstraps: Vec<AndroidBootstrap>,
    pub routes: Vec<AndroidRoute>,
    pub dns: Vec<IpAddr>,
    pub lan: Vec<Cidr>,
}

/// Paths published for an Android member. The Android service reads `node.toml`.
pub struct AndroidJoined {
    pub node_config_path: PathBuf,
    pub tunnel_path: PathBuf,
    pub ticket_path: PathBuf,
    pub snapshot_path: PathBuf,
}

/// Verify and publish an Android node configuration, snapshot and tunnel profile.
/// Existing destination files are never replaced.
pub fn join_android_package(
    package: &Path,
    directory: &Path,
    options: &AndroidOptions,
) -> Result<AndroidJoined> {
    let directory = checked_directory(directory)?;
    let device = verify::load_identity(&directory.join("identity"))?;
    let materials = verify::verify_with_identity(package, &device)?;
    let verified = &materials.summary;
    let address = verified
        .address
        .ok_or(Error::Invalid("JOIN_STATIC_ADDRESS_REQUIRED"))?;
    let cidr = verified
        .pool
        .ok_or(Error::Invalid("JOIN_STATIC_POOL_REQUIRED"))?;
    let prefix = cidr.prefix_len();
    let pool = cidr.addr();
    // Overlay routes must not capture nearly all device traffic. These conservative
    // floors exclude IPv4 prefixes wider than /8 and IPv6 prefixes wider than /16.
    const MIN_V4_PREFIX: u8 = 8;
    const MIN_V6_PREFIX: u8 = 16;
    if prefix
        < match pool {
            IpAddr::V4(_) => MIN_V4_PREFIX,
            IpAddr::V6(_) => MIN_V6_PREFIX,
        }
    {
        return Err(Error::Invalid("ANDROID_POOL_PREFIX_TOO_WIDE"));
    }
    let state_path = directory.join("state");
    let config_path = directory.join("node.toml");
    let tunnel_path = directory.join("tunnel.conf");
    let ticket_path = state_path.join("member.tckt");
    let snapshot_path = state_path.join("governance.snap");
    if [&state_path, &config_path, &tunnel_path]
        .iter()
        .any(|path| fs::symlink_metadata(path).is_ok())
    {
        return Err(Error::Invalid("JOIN_CONFIG_EXISTS"));
    }
    let root = hex(&verified.root);
    let mut config = toml_edit::DocumentMut::new();
    config["identity_file"] = toml_edit::value(path_text(&directory.join("identity")));
    config["ticket_file"] = toml_edit::value(path_text(&ticket_path));
    let mut roots = toml_edit::Array::new();
    roots.push(root.as_str());
    config["roots"] = toml_edit::value(roots);
    config["state_dir"] = toml_edit::value(path_text(&state_path));
    let mut bind = toml_edit::Array::new();
    for address in &options.bind {
        bind.push(address.to_string());
    }
    config["bind"] = toml_edit::value(bind);
    config["initialize"] = toml_edit::value(true);
    if !options.bootstraps.is_empty() {
        let mut bootstraps = toml_edit::ArrayOfTables::new();
        for peer in &options.bootstraps {
            let mut table = toml_edit::Table::new();
            table["ticket_file"] = toml_edit::value(path_text(&peer.ticket_file));
            let mut endpoints = toml_edit::Array::new();
            for endpoint in &peer.endpoints {
                endpoints.push(endpoint.to_string());
            }
            table["endpoints"] = toml_edit::value(endpoints);
            bootstraps.push(table);
        }
        config["bootstraps"] = toml_edit::Item::ArrayOfTables(bootstraps);
    }
    if !options.routes.is_empty() {
        let mut routes = toml_edit::ArrayOfTables::new();
        for route in &options.routes {
            let mut table = toml_edit::Table::new();
            table["node"] = toml_edit::value(hex(&route.node));
            table["next"] = toml_edit::value(hex(&route.next));
            routes.push(table);
        }
        config["routes"] = toml_edit::Item::ArrayOfTables(routes);
    }
    let mut management = toml_edit::Table::new();
    management["snapshot_file"] = toml_edit::value(path_text(&snapshot_path));
    management["root"] = toml_edit::value(root);
    management["epoch"] = toml_edit::value(
        i64::try_from(verified.epoch).map_err(|_| Error::Invalid("JOIN_CONFIG_INVALID"))?,
    );
    management["realm"] = toml_edit::value(verified.realm.to_string());
    config["management"] = toml_edit::Item::Table(management);
    let config = config.to_string();
    bee_node::validate_android_config(config.as_bytes())?;
    let mut tunnel = format!("address={address}/{prefix}\nroute={pool}/{prefix}\n");
    for dns in &options.dns {
        tunnel.push_str(&format!("dns={dns}\n"));
    }
    for lan in &options.lan {
        tunnel.push_str(&format!("lan={lan}\n"));
    }
    let stage = directory.join(format!(".bee-join-{}", hex(&bee_core::random::<16>()?)));
    DirBuilder::new().mode(0o700).create(&stage)?;
    let result = (|| {
        write_new(&stage.join("member.tckt"), &materials.certificate.encode()?)?;
        write_new(&stage.join("governance.snap"), &materials.snapshot)?;
        File::open(&stage)?.sync_all()?;
        let from = CString::new(stage.as_os_str().as_bytes())
            .map_err(|_| Error::Invalid("BAD_ONBOARDING_PATH"))?;
        let to = CString::new(state_path.as_os_str().as_bytes())
            .map_err(|_| Error::Invalid("BAD_ONBOARDING_PATH"))?;
        bee_platform::fs::rename_noreplace(libc::AT_FDCWD, &from, libc::AT_FDCWD, &to)?;
        if let Err(error) = write_new(&config_path, config.as_bytes()) {
            return Err(publish_cleanup_error(
                &directory,
                error,
                remove_and_sync(&[config_path.as_path()], &[state_path.as_path()]),
            ));
        }
        if let Err(error) = write_new(&tunnel_path, tunnel.as_bytes()) {
            return Err(publish_cleanup_error(
                &directory,
                error,
                remove_and_sync(
                    &[config_path.as_path(), tunnel_path.as_path()],
                    &[state_path.as_path()],
                ),
            ));
        }
        if let Err(error) = File::open(&directory).and_then(|dir| dir.sync_all()) {
            return Err(publish_cleanup_error(
                &directory,
                error.into(),
                remove_and_sync(
                    &[config_path.as_path(), tunnel_path.as_path()],
                    &[state_path.as_path()],
                ),
            ));
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&stage);
    }
    result?;
    Ok(AndroidJoined {
        node_config_path: config_path,
        tunnel_path,
        ticket_path,
        snapshot_path,
    })
}
