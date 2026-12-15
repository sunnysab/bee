//! 导入已验证的成员包，先建立受保护状态，最后发布运行配置。
use super::{JoinedMember, verify};
use crate::onboarding_common::{checked_directory, wall};
use bee_core::{Error, Result};
use bee_local_config::ProtectedDir;
use bee_node::{enrollment, management, management_rpc::hex};
use std::{io::Write, path::Path};
use toml_edit::{Array, value};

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
    let verify::VerifiedPackage {
        network,
        root,
        epoch,
        realm,
        snapshot,
        certificate,
        template: mut doc,
        address,
        ..
    } = verify::verify_with_identity(package, &device)?;
    let state_path = directory.join("state");
    let ticket_path = state_path.join("member.tckt");
    let governance = management::Config {
        state_file: state_path.join("management.state"),
        governance_public: root,
        epoch,
        realm,
        initialize: true,
    };
    let mut roots = Array::new();
    roots.push(hex(&root));
    doc["identity_file"] = value(
        identity_path
            .to_str()
            .ok_or(Error::Invalid("BAD_ONBOARDING_PATH"))?,
    );
    doc["ticket_file"] = value(
        ticket_path
            .to_str()
            .ok_or(Error::Invalid("BAD_ONBOARDING_PATH"))?,
    );
    doc["roots"] = value(roots);
    doc["state_dir"] = value(
        state_path
            .to_str()
            .ok_or(Error::Invalid("BAD_ONBOARDING_PATH"))?,
    );
    doc["control_socket"] = value(format!(r"\\.\pipe\bee-member-{}", hex(&device.id())));
    doc["initialize"] = value(false);
    doc["management"]["state_file"] = value(
        governance
            .state_file
            .to_str()
            .ok_or(Error::Invalid("BAD_ONBOARDING_PATH"))?,
    );
    doc["management"]["root"] = value(hex(&root));
    doc["management"]["epoch"] =
        value(i64::try_from(epoch).map_err(|_| Error::Invalid("JOIN_CONFIG_INVALID"))?);
    doc["management"]["realm"] = value(hex(&realm));
    doc["management"]["initialize"] = value(false);
    // 网络签发器给新成员的 Linux 接口占位符不能直接作为 Windows 监听地址。
    if doc["bind"].as_array().is_some_and(|bind| {
        bind.len() == 1 && bind.get(0).and_then(toml_edit::Value::as_str) == Some("eth0:51820")
    }) {
        let mut bind = Array::new();
        bind.push("127.0.0.1:0");
        doc["bind"] = value(bind);
    }
    let state_dir = ProtectedDir::create(&state_path)?;
    let result: Result<()> = (|| {
        management::initialize_from_snapshot(&governance, network, device.id(), &snapshot)?;
        let mut file = state_dir.create_file(ticket_path.file_name().expect("fixed filename"))?;
        file.write_all(&certificate.encode()?)?;
        file.sync_all()?;
        enrollment::initialize_join(
            &governance,
            &state_path.join("member.sequence"),
            &device,
            certificate,
            wall()?,
        )?;
        let temporary = format!("bee-member-{}.staging", hex(&bee_core::random::<16>()?));
        let mut file = config_dir.create_staging_file(temporary.as_ref())?;
        let published = file
            .write_all(doc.to_string().as_bytes())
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
    result?;
    Ok(JoinedMember {
        node_id: device.id(),
        network_id: network,
        address,
        config_path,
        ticket_path,
    })
}
