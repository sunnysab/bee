//! 生成由管理员签发的可信网络配置。
use crate::storage::publish;
use crate::{
    device::{MAX_BIND, MAX_ENDPOINTS, bind_addresses},
    onboarding::{MAX_DHT_BOOTSTRAP, Profile, resolve_bootstrap},
};
use bee_core::encoding::hex;
use bee_core::{Error, Result, RpcFailure, identity::network_id, transport::is_unicast_target};
use serde_json::{Value, json};
use std::{
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};
const DEFAULT_ALIAS: &str = "bee";

fn bad() -> Error {
    Error::Rpc(RpcFailure::BadProvisionConfig)
}

fn absolute(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(bad());
    }
    Ok(())
}

/// 为设备固定可信签发者和引导节点。
/// `bind` 是本机监听地址，`endpoints` 是对端 bootstrap 的地址，两个字段互不推导。
pub struct ProfileSpec {
    pub authority: PathBuf,
    pub bootstrap_public: [u8; 32],
    pub bootstrap_ticket: PathBuf,
    pub binds: Vec<String>,
    pub endpoints: Vec<String>,
    pub dht_bootstrap: Vec<String>,
    pub alias: Option<String>,
    pub output: PathBuf,
}

/// 与读取配置时使用相同的地址与域名校验。
fn usable_endpoint(text: &str) -> bool {
    resolve_bootstrap(text)
        .is_some_and(|addresses| addresses.iter().all(|address| is_unicast_target(*address)))
}

fn network_profile_document(
    network: bee_core::NetworkId,
    authority: [u8; 32],
    request: &ProfileSpec,
) -> Value {
    let mut document = json!({
        "alias": request.alias.as_deref().unwrap_or(DEFAULT_ALIAS),
        "network": hex(&network),
        "authorities": [hex(&authority)],
        "bootstrap": {
            "public": hex(&request.bootstrap_public),
            "ticket_file": request.bootstrap_ticket.to_string_lossy(),
        },
        "bind": request.binds,
        "bootstrap_endpoints": request.endpoints,
    });
    if !request.dht_bootstrap.is_empty() {
        document["dht_bootstrap"] = json!(request.dht_bootstrap);
    }
    document
}

/// 发布前要求父目录归 root 或当前用户所有，组和其他用户不可写。
fn publish_network_profile(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or_else(bad)?;
    let metadata = std::fs::symlink_metadata(parent)
        .map_err(|_| Error::Rpc(RpcFailure::UnsafeProvisionConfigFile))?;
    // SAFETY: geteuid 仅读取当前进程的有效 UID。
    let allowed = metadata.uid() == 0 || metadata.uid() == unsafe { libc::geteuid() };
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || !allowed
        || metadata.permissions().mode() & 0o022 != 0
    {
        return Err(Error::Rpc(RpcFailure::UnsafeProvisionConfigFile));
    }
    publish(path, bytes).map_err(|error| match error {
        Error::Io(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            Error::Rpc(RpcFailure::NetworkProfileExists)
        }
        other => other,
    })
}

#[derive(Debug, thiserror::Error)]
pub enum ProfileError {
    #[error("NETWORK_PROFILE_INVALID")]
    InvalidBind { index: usize },
    #[error(transparent)]
    Provision(#[from] Error),
}

pub struct CreatedProfile {
    pub network_id: bee_core::NetworkId,
    pub authority: [u8; 32],
    pub alias: String,
}

/// 验证监听与引导地址，创建可信配置，不覆盖已有文件。
pub fn create(request: &ProfileSpec) -> std::result::Result<CreatedProfile, ProfileError> {
    let bind = &request.binds;
    let endpoints = &request.endpoints;
    let dht_bootstrap = &request.dht_bootstrap;
    if !(1..=MAX_BIND).contains(&bind.len())
        || !(1..=MAX_ENDPOINTS).contains(&endpoints.len())
        || dht_bootstrap.len() > MAX_DHT_BOOTSTRAP
    {
        return Err(Error::Rpc(RpcFailure::BadProvisionArguments).into());
    }
    bind_addresses(bind.iter().map(String::as_str), false)
        .map_err(|index| ProfileError::InvalidBind { index })?;
    if !endpoints.iter().all(|endpoint| usable_endpoint(endpoint))
        || !dht_bootstrap.iter().all(|dht| {
            dht.parse::<std::net::SocketAddrV4>()
                .is_ok_and(|addr| is_unicast_target(addr.into()))
                || crate::onboarding::valid_dht_name(dht)
        })
    {
        return Err(Error::Rpc(RpcFailure::NetworkProfileInvalid).into());
    }
    absolute(&request.authority)?;
    absolute(&request.output)?;
    // 网络 ID 由签发者公钥派生，避免配置与票据各自指定不同的网络。
    let signer = bee_local_config::identity::load(&request.authority)?;
    let public = signer.public();
    let network = network_id(&public);
    let source = network_profile_document(network, public, request);
    let mut document = toml_edit::ser::to_document(&source).map_err(|_| bad())?;
    let bootstrap = std::mem::take(&mut document["bootstrap"])
        .into_table()
        .map_err(|_| bad())?;
    document["bootstrap"] = toml_edit::Item::Table(bootstrap);
    let first = document
        .iter()
        .find(|(_, item)| item.is_value())
        .map(|(key, _)| key.to_owned())
        .ok_or_else(bad)?;
    for (key, comment) in [
        ("alias", "网络配置别名；写入成员本机配置。"),
        ("network", "Authority 公钥派生的网络标识。"),
        ("authorities", "受信任的 Authority 公钥列表。"),
        ("bind", "本机监听地址或接口与端口列表。"),
        ("bootstrap_endpoints", "钉住的引导节点候选地址。"),
        ("dht_bootstrap", "私有 DHT 受信引导节点地址。"),
    ] {
        if document.contains_key(key) {
            let comment = if key == first {
                format!(
                    "管理员网络配置；请以 0600 权限保护此文件。\n可选 announce = true 开启 DHT 公告；未设置时关闭。\n{comment}"
                )
            } else {
                comment.to_owned()
            };
            bee_local_config::toml_config::comment_field(document.as_table_mut(), key, &comment)
                .map_err(|_| bad())?;
        }
    }
    let bootstrap = document["bootstrap"].as_table_mut().ok_or_else(bad)?;
    bee_local_config::toml_config::comment_section(bootstrap, "固定的引导节点身份和成员票据。");
    bee_local_config::toml_config::comment_field(bootstrap, "public", "引导节点的公钥。")
        .map_err(|_| bad())?;
    bee_local_config::toml_config::comment_field(
        bootstrap,
        "ticket_file",
        "引导节点票据的绝对路径。",
    )
    .map_err(|_| bad())?;
    let bytes = document.to_string().into_bytes();
    // 按设备端规则验证即将发布的完整文档。
    Profile::parse(&bytes).map_err(|_| Error::Rpc(RpcFailure::NetworkProfileInvalid))?;
    publish_network_profile(&request.output, &bytes)?;
    Ok(CreatedProfile {
        network_id: network,
        authority: public,
        alias: request.alias.as_deref().unwrap_or(DEFAULT_ALIAS).to_owned(),
    })
}
