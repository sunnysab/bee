//! Linux 使用独占目录准备治理状态，再发布票据和配置。
use super::{JoinOptions, Materials, MemberInstallation, VerifiedPackage, text};
use crate::device::{bind_addresses, checked_config_output, write_new};
use bee_core::{Error, Result, UncertainOperation, encoding::hex, identity::Identity};
use bee_local_config::management_store as management;
use std::{
    ffi::CString,
    fs::{self, DirBuilder, File},
    os::unix::{ffi::OsStrExt, fs::DirBuilderExt},
    path::Path,
};

pub(super) const TICKET: &str = "member.tckt";
pub(super) const INITIALIZE: bool = true;

pub(super) fn listeners(binds: &[&str]) -> Result<Vec<String>> {
    if binds.is_empty() {
        return Ok(Vec::new());
    }
    bind_addresses(binds.iter().copied(), false).map_err(|_| Error::Invalid("JOIN_BIND_ADDRESS"))
}

pub(super) fn control_socket(
    options: &JoinOptions<'_>,
    directory: &Path,
    verified: &VerifiedPackage,
) -> Result<String> {
    if let Some(config_path) = options.config_output {
        checked_config_output(config_path)?;
    }
    use super::ControlLocation;
    use bee_local_config::network_registry::Instance;
    match options.control {
        ControlLocation::Network => {
            return Ok(
                text(&Instance::for_network(verified.network_id).member_socket())?.to_owned(),
            );
        }
        ControlLocation::Instance(instance) => {
            return Ok(text(&instance.member_socket())?.to_owned());
        }
        ControlLocation::Local => {}
    }
    let path = directory.join("member.sock");
    if options.config_output == Some(path.as_path()) || fs::symlink_metadata(&path).is_ok() {
        return Err(Error::Invalid("JOIN_CONTROL_SOCKET"));
    }
    std::os::unix::net::SocketAddr::from_pathname(&path)
        .map_err(|_| Error::Invalid("JOIN_CONTROL_SOCKET"))?;
    Ok(text(&path)?.to_owned())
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
        certificate: cert,
    } = materials;
    let state_path = directory.join("state");
    if fs::symlink_metadata(ticket_path).is_ok()
        || fs::symlink_metadata(config_path).is_ok()
        || fs::symlink_metadata(&state_path).is_ok()
    {
        return Err(Error::Invalid("JOIN_CONFIG_EXISTS"));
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
        bee_platform::fs::rename_noreplace(libc::AT_FDCWD, &from, libc::AT_FDCWD, &to)?;
        let published = (|| {
            write_new(ticket_path, &cert.encode()?)?;
            if let Err(error) = write_new(config_path, config) {
                let _ = fs::remove_file(ticket_path);
                return Err(error);
            }
            if let Err(error) = File::open(directory).and_then(|dir| dir.sync_all()) {
                if let Err(rollback) = fs::remove_file(ticket_path)
                    .and_then(|()| fs::remove_file(config_path))
                {
                    return Err(UncertainOperation::ProvisionPublish
                        .caused_by_path(directory, rollback));
                }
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
    result
}
