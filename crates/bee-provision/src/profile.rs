//! 生成由管理员签发的可信网络配置。
#[cfg(target_os = "linux")]
use crate::onboarding::resolve_bootstrap;
#[cfg(target_os = "linux")]
use crate::storage::publish;
use crate::{
    device::{MAX_ENDPOINTS, bind_addresses},
    onboarding::{MAX_DHT_BOOTSTRAP, Profile},
};
use bee_core::encoding::hex;
use bee_core::{Error, Result, RpcFailure, identity::network_id, transport::is_unicast_target};
#[cfg(target_os = "linux")]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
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
#[cfg(target_os = "linux")]
fn usable_endpoint(text: &str) -> bool {
    resolve_bootstrap(text).is_some_and(|addresses| addresses.iter().all(|address| is_unicast_target(*address)))
}

#[derive(serde::Serialize)]
struct NetworkProfile<'a> {
    alias: &'a str,
    network: String,
    authorities: [String; 1],
    bind: &'a [String],
    bootstrap_endpoints: &'a [String],
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    dht_bootstrap: &'a [String],
    bootstrap: Bootstrap<'a>,
}

#[derive(serde::Serialize)]
struct Bootstrap<'a> {
    public: String,
    ticket_file: &'a Path,
}

/// 发布前要求父目录归 root 或当前用户所有，组和其他用户不可写。
#[cfg(target_os = "linux")]
fn publish_network_profile(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or_else(bad)?;
    let metadata = std::fs::symlink_metadata(parent).map_err(|_| Error::Rpc(RpcFailure::UnsafeProvisionConfigFile))?;
    let allowed = metadata.uid() == 0 || metadata.uid() == rustix::process::geteuid().as_raw();
    if !metadata.is_dir() || metadata.file_type().is_symlink() || !allowed || metadata.permissions().mode() & 0o022 != 0
    {
        return Err(Error::Rpc(RpcFailure::UnsafeProvisionConfigFile));
    }
    publish(path, bytes).map_err(publication_error)
}

#[cfg(windows)]
fn publish_network_profile(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::{ffi::OsStr, io::Write};
    let unsafe_file = || Error::Rpc(RpcFailure::UnsafeProvisionConfigFile);
    if !bee_local_config::valid_private_path(path) {
        return Err(unsafe_file());
    }
    let dir = bee_local_config::ProtectedDir::open(path.parent().ok_or_else(bad)?).map_err(|_| unsafe_file())?;
    let name = path.file_name().ok_or_else(bad)?;
    // 仅通过已验证目录句柄检查冲突；最终发布仍由内核拒绝并发覆盖。
    match dir.open_file(name, false) {
        Ok(_) => return Err(Error::Rpc(RpcFailure::NetworkProfileExists)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        Err(_) => return Err(unsafe_file()),
    }
    let nonce = u128::from_be_bytes(bee_core::random()?);
    let staging = format!("bee-profile-{nonce:032x}.staging");
    let mut file = dir.create_staging_file(OsStr::new(&staging))?;
    if let Err(error) = file.write_all(bytes).and_then(|()| dir.publish_file(&file, name)) {
        if let Err(cleanup) = bee_local_config::ProtectedDir::discard(&file) {
            file.set_len(0)?;
            file.sync_all()?;
            return Err(cleanup.into());
        }
        return Err(publication_error(error.into()));
    }
    Ok(())
}

fn publication_error(error: Error) -> Error {
    match error {
        Error::Io(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            Error::Rpc(RpcFailure::NetworkProfileExists)
        }
        other => other,
    }
}

#[derive(Debug)]
pub enum ProfileError {
    InvalidBind { index: usize },
    Provision(Error),
}

impl From<Error> for ProfileError {
    fn from(error: Error) -> Self {
        Self::Provision(error)
    }
}

impl std::fmt::Display for ProfileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidBind { .. } => f.write_str("NETWORK_PROFILE_INVALID"),
            Self::Provision(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for ProfileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidBind { .. } => None,
            Self::Provision(error) => error.source(),
        }
    }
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
    if bind.is_empty() || !(1..=MAX_ENDPOINTS).contains(&endpoints.len()) || dht_bootstrap.len() > MAX_DHT_BOOTSTRAP {
        return Err(Error::Rpc(RpcFailure::BadProvisionArguments).into());
    }
    bind_addresses(bind.iter().map(String::as_str), false).map_err(|index| ProfileError::InvalidBind { index })?;
    #[cfg(target_os = "linux")]
    if !endpoints.iter().all(|endpoint| usable_endpoint(endpoint)) {
        return Err(Error::Rpc(RpcFailure::NetworkProfileInvalid).into());
    }
    if !dht_bootstrap.iter().all(|dht| {
        dht.parse::<std::net::SocketAddr>().is_ok_and(is_unicast_target) || crate::onboarding::valid_dht_name(dht)
    }) {
        return Err(Error::Rpc(RpcFailure::NetworkProfileInvalid).into());
    }
    absolute(&request.authority)?;
    absolute(&request.output)?;
    #[cfg(windows)]
    if !bee_local_config::valid_private_path(&request.bootstrap_ticket) {
        return Err(Error::Rpc(RpcFailure::NetworkProfileInvalid).into());
    }
    // 网络 ID 由签发者公钥派生，避免配置与票据各自指定不同的网络。
    let signer = bee_local_config::identity::load(&request.authority)?;
    let public = signer.public();
    let network = network_id(&public);
    let source = NetworkProfile {
        alias: request.alias.as_deref().unwrap_or(DEFAULT_ALIAS),
        network: hex(&network),
        authorities: [hex(&public)],
        bind,
        bootstrap_endpoints: endpoints,
        dht_bootstrap,
        bootstrap: Bootstrap {
            public: hex(&request.bootstrap_public),
            ticket_file: &request.bootstrap_ticket,
        },
    };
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
    let protection = if cfg!(windows) { "私有 DACL" } else { "0600 权限" };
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
                    "管理员网络配置；请以 {protection} 保护此文件。\n可选 announce = true 开启 DHT 公告；未设置时关闭。\n{comment}"
                )
            } else {
                comment.to_owned()
            };
            bee_local_config::toml_config::comment_field(document.as_table_mut(), key, &comment).map_err(|_| bad())?;
        }
    }
    let bootstrap = document["bootstrap"].as_table_mut().ok_or_else(bad)?;
    bee_local_config::toml_config::comment_section(bootstrap, "固定的引导节点身份和成员票据。");
    bee_local_config::toml_config::comment_field(bootstrap, "public", "引导节点的公钥。").map_err(|_| bad())?;
    bee_local_config::toml_config::comment_field(bootstrap, "ticket_file", "引导节点票据的绝对路径。")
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
