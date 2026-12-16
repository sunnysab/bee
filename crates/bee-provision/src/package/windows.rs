//! Windows 通过受保护的目录句柄发布配置，运行时使用命名管道。
use super::{JoinOptions, Materials, MemberInstallation, VerifiedPackage};
use crate::device::wall;
use bee_core::{Error, Result, encoding::hex, identity::Identity};
use bee_local_config::ProtectedDir;
use bee_local_config::management_store as management;
use bee_node::enrollment;
use std::{io::Write, net::SocketAddr, path::Path};

pub(super) const TICKET: &str = "state/member.tckt";
pub(super) const INITIALIZE: bool = false;

pub(super) fn listeners(binds: &[&str]) -> Result<Vec<String>> {
    if binds.is_empty() {
        return Ok(vec!["127.0.0.1:0".into()]);
    }
    if binds.len() > 4 {
        return Err(Error::Invalid("JOIN_BIND_ADDRESS"));
    }
    let mut addresses = Vec::new();
    for bind in binds {
        let address = bind
            .parse::<SocketAddr>()
            .map_err(|_| Error::Invalid("JOIN_BIND_ADDRESS"))?;
        if !bee_core::transport::is_unicast_target(address)
            || addresses.contains(&address.to_string())
        {
            return Err(Error::Invalid("JOIN_BIND_ADDRESS"));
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
        .ok_or(Error::Invalid("BAD_ONBOARDING_PATH"))?;
    let config_dir = ProtectedDir::open(
        config_path
            .parent()
            .ok_or(Error::Invalid("BAD_ONBOARDING_PATH"))?,
    )?;
    match config_dir.open_file(config_name, false) {
        Ok(_) => return Err(Error::Invalid("JOIN_CONFIG_EXISTS")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let state_path = directory.join("state");
    let governance = management::Config {
        state_file: state_path.join("management.state"),
        governance_public: root,
        epoch,
        realm,
        initialize: true,
    };
    let state_dir = ProtectedDir::create(&state_path)?;
    let result: Result<()> = (|| {
        management::initialize_from_snapshot(&governance, network, device.id(), &snapshot)?;
        let mut file = state_dir.create_file(ticket_path.file_name().expect("fixed filename"))?;
        file.write_all(&certificate.encode()?)?;
        file.sync_all()?;
        enrollment::initialize_join(
            &governance,
            &state_path.join("member.sequence"),
            device,
            certificate,
            wall()?,
        )?;
        let temporary = format!("bee-member-{}.staging", hex(&bee_core::random::<16>()?));
        let mut file = config_dir.create_staging_file(temporary.as_ref())?;
        let published = file
            .write_all(config)
            .and_then(|()| config_dir.publish_file(&file, config_name));
        if published.is_err() {
            drop(file);
            let _ = std::fs::remove_file(config_path.with_file_name(temporary));
        }
        published?;
        Ok(())
    })();
    drop(state_dir);
    if result.is_err() {
        let _ = std::fs::remove_dir_all(state_path);
    }
    result
}
