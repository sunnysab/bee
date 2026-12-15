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
    CONTROL_SOCKET, checked_config_output, checked_directory, path_text,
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
pub(crate) fn join(
    package: &Path,
    directory: &Path,
    output: Option<&Path>,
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
    doc["control_socket"] = toml_edit::value(CONTROL_SOCKET);
    doc["management"]["state_file"] =
        toml_edit::value(path_text(&state_path.join("management.state")));
    doc["management"]["root"] = toml_edit::value(hex(&root));
    doc["management"]["epoch"] =
        toml_edit::value(i64::try_from(epoch).map_err(|_| Error::Invalid("JOIN_CONFIG_INVALID"))?);
    doc["management"]["realm"] = toml_edit::value(hex(&realm));
    doc["management"]["initialize"] = toml_edit::value(false);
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
        network_id: network,
        address,
        config_path,
        ticket_path,
    })
}
