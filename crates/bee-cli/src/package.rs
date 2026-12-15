//! Redemption of a self-contained offline member package.
#[cfg(any(target_os = "linux", target_os = "android"))]
mod android;
mod verify;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::join;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use android::{
    AndroidBootstrap, AndroidJoined, AndroidOptions, AndroidRoute, join_android_package,
};
pub use verify::{VerifiedPackage, verify_package};

#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::onboarding_common::hex;
#[cfg(target_os = "linux")]
use crate::onboarding_common::{
    CONTROL_SOCKET, MAX_ENDPOINTS, bind_addresses, checked_config_output, checked_directory,
    path_text,
};
#[cfg(any(target_os = "linux", target_os = "android"))]
use bee_core::{Error, Result};
#[cfg(target_os = "linux")]
use bee_node::management;
#[cfg(any(target_os = "linux", windows))]
use std::path::PathBuf;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    path::Path,
};
#[cfg(target_os = "linux")]
use std::{fs::DirBuilder, os::unix::fs::DirBuilderExt};

#[cfg(any(target_os = "linux", target_os = "android"))]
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

#[cfg(any(target_os = "linux", windows))]
/// Information produced when a member package is redeemed.
pub struct JoinedMember {
    pub node_id: [u8; 32],
    pub network_id: bee_core::NetworkId,
    pub address: Option<std::net::IpAddr>,
    pub config_path: PathBuf,
    pub ticket_path: PathBuf,
}

#[cfg(target_os = "linux")]
/// 成员设备上的监听地址、引导对端和控制套接字位置。
#[derive(Default)]
pub struct JoinSettings<'a> {
    /// 按声明顺序配置本地监听。空列表保留包内默认值。
    pub binds: &'a [&'a str],
    /// 同一票据路径的多个候选合并为一个引导节点。
    pub bootstraps: &'a [(&'a Path, std::net::SocketAddr)],
    pub local_socket: bool,
}

#[cfg(target_os = "linux")]
impl JoinSettings<'_> {
    fn apply(&self, doc: &mut toml_edit::DocumentMut, ticket_path: &Path) -> Result<()> {
        let mut binds = Vec::new();
        if !self.binds.is_empty() {
            binds = bind_addresses(self.binds.iter().copied(), false)
                .map_err(|_| Error::Invalid("JOIN_BIND_ADDRESS"))?;
            let mut addresses = toml_edit::Array::new();
            for bind in &binds {
                addresses.push(bind.as_str());
            }
            doc["bind"] = toml_edit::value(addresses);
        }
        if !self.bootstraps.is_empty() {
            // 引导票据可以稍后部署，按路径合并候选，启动时再验证票据身份。
            let mut groups: Vec<(&Path, toml_edit::Array)> = Vec::new();
            let mut seen = std::collections::BTreeSet::new();
            for &(ticket, endpoint) in self.bootstraps {
                if !ticket.is_absolute() || ticket.to_str().is_none() {
                    return Err(Error::Invalid("BAD_ONBOARDING_PATH"));
                }
                if ticket == ticket_path {
                    return Err(Error::Invalid("SELF_BOOTSTRAP_TICKET"));
                }
                if !bee_core::transport::is_unicast_target(endpoint) || !seen.insert(endpoint) {
                    return Err(Error::Invalid("JOIN_BOOTSTRAP_ADDRESS"));
                }
                if binds.contains(&endpoint.to_string()) {
                    return Err(Error::Invalid("SELF_ENDPOINT_HINT"));
                }
                let endpoints = match groups.iter_mut().find(|(path, _)| *path == ticket) {
                    Some((_, endpoints)) => endpoints,
                    None => {
                        if groups.len() == 4 {
                            return Err(Error::Invalid("JOIN_BOOTSTRAP_LIMIT"));
                        }
                        &mut groups.push_mut((ticket, toml_edit::Array::new())).1
                    }
                };
                if endpoints.len() == MAX_ENDPOINTS {
                    return Err(Error::Invalid("JOIN_BOOTSTRAP_LIMIT"));
                }
                endpoints.push(endpoint.to_string());
            }
            let mut peers = toml_edit::Array::new();
            for (ticket, endpoints) in groups {
                let mut peer = toml_edit::InlineTable::new();
                peer.insert("ticket_file", path_text(ticket).into());
                peer.insert("endpoints", endpoints.into());
                peers.push(peer);
            }
            doc["bootstraps"] = toml_edit::value(peers);
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
/// 在发布配置前写入设备本地设置。
pub fn join_package_with_settings(
    package: &Path,
    directory: &Path,
    output: Option<&Path>,
    settings: JoinSettings<'_>,
) -> Result<JoinedMember> {
    let directory = checked_directory(directory)?;
    let identity_path = directory.join("identity");
    let device = verify::load_identity(&identity_path)?;
    if !package.is_absolute() {
        return Err(Error::Invalid("BAD_ONBOARDING_PATH"));
    }
    let config_path = output
        .map(Path::to_path_buf)
        .unwrap_or_else(|| directory.join("member.toml"));
    if let Some(path) = output {
        checked_config_output(path)?;
    }
    let verified = verify::verify_with_identity(package, &device)?;
    let verify::VerifiedPackage {
        network,
        root,
        epoch,
        realm,
        snapshot,
        certificate: cert,
        template: mut doc,
        address,
        ..
    } = verified;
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
    roots.push(hex(&root));
    doc["roots"] = toml_edit::value(roots);
    doc["ticket_file"] = toml_edit::value(path_text(&ticket_path));
    doc["state_dir"] = toml_edit::value(path_text(&state_path));
    let socket = if settings.local_socket {
        let path = directory.join("member.sock");
        if path == config_path || fs::symlink_metadata(&path).is_ok() {
            return Err(Error::Invalid("JOIN_CONTROL_SOCKET"));
        }
        std::os::unix::net::SocketAddr::from_pathname(&path)
            .map_err(|_| Error::Invalid("JOIN_CONTROL_SOCKET"))?;
        path_text(&path)
    } else {
        CONTROL_SOCKET.to_owned()
    };
    doc["control_socket"] = toml_edit::value(socket);
    settings.apply(&mut doc, &ticket_path)?;
    doc["management"]["state_file"] =
        toml_edit::value(path_text(&state_path.join("management.state")));
    doc["management"]["root"] = toml_edit::value(hex(&root));
    doc["management"]["epoch"] =
        toml_edit::value(i64::try_from(epoch).map_err(|_| Error::Invalid("JOIN_CONFIG_INVALID"))?);
    doc["management"]["realm"] = toml_edit::value(hex(&realm));
    doc["management"]["initialize"] = toml_edit::value(false);
    let config = doc.to_string();
    if config.len() > crate::onboarding_common::MAX_MEMBER_CONFIG {
        return Err(Error::Invalid("JOIN_CONFIG_INVALID"));
    }
    let stage = directory.join(format!(".bee-join-{}", hex(&bee_core::random::<16>()?)));
    DirBuilder::new().mode(0o700).create(&stage)?;
    let result: Result<()> = (|| {
        let management = management::Config {
            state_file: stage.join("management.state"),
            governance_public: root,
            epoch,
            realm,
            initialize: true,
        };
        management::initialize_from_snapshot(&management, network, device.id(), &snapshot)?;
        File::open(&stage)?.sync_all()?;
        let from = CString::new(stage.as_os_str().as_bytes())
            .map_err(|_| Error::Invalid("BAD_ONBOARDING_PATH"))?;
        let to = CString::new(state_path.as_os_str().as_bytes())
            .map_err(|_| Error::Invalid("BAD_ONBOARDING_PATH"))?;
        bee_node::fs::rename_noreplace(libc::AT_FDCWD, &from, libc::AT_FDCWD, &to)?;
        let published = (|| {
            write_new(&ticket_path, &cert.encode()?)?;
            if let Err(error) = write_new(&config_path, config.as_bytes()) {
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
        network_id: network,
        address,
        config_path,
        ticket_path,
    })
}
