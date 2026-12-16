//! 生成由管理员签发的可信网络配置。
pub(crate) use crate::onboarding::wall;
use crate::onboarding::{Profile, bind_addresses, resolve_bootstrap};
use bee_core::{Error, Result, identity::network_id, transport::is_unicast_target};
use bee_node::management_rpc::hex;
pub(crate) use bee_provision::storage::{publish, read_protected};
use serde_json::{Value, json};
use std::{
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};
const DEFAULT_ALIAS: &str = "bee";

fn bad() -> Error {
    Error::Invalid("BAD_PROVISION_CONFIG")
}

pub(crate) fn decode<const N: usize>(value: &str) -> Result<[u8; N]> {
    bee_node::management_rpc::decode(value).map_err(|_| bad())
}

fn absolute(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(bad());
    }
    Ok(())
}

/// One pinned bootstrap and its candidate addresses, plus one profile that pins this Authority.
/// `bind` 是本机监听地址，`endpoints` 是对端 bootstrap 的地址，两个字段互不推导。
pub(crate) struct ProfileSpec {
    pub authority: PathBuf,
    pub bootstrap_public: [u8; 32],
    pub bootstrap_ticket: PathBuf,
    pub binds: Vec<String>,
    pub endpoints: Vec<String>,
    pub dht_bootstrap: Vec<String>,
    pub alias: Option<String>,
    pub output: PathBuf,
}

/// The same rule applied to a `HOST:PORT` that may name a literal address or a domain.
///
/// `onboarding::resolve` already accepts both when it reads a profile back, and the operator
/// documentation calls `--endpoint` a `HOST:PORT`, so `network profile` resolves here too rather
/// than rejecting a name the loader would accept. A name that does not resolve is still an
/// invalid profile: the document has to name a peer this build can dial.
fn usable_endpoint(text: &str) -> bool {
    resolve_bootstrap(text)
        .is_some_and(|addresses| addresses.iter().all(|address| is_unicast_target(*address)))
}

/// The document exactly as `onboarding::Profile` reads it: every field name and shape matches
/// `RawProfile`, and nothing here is spelled another way.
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

/// A generated profile never replaces an existing file, and every parent-directory rule matches
/// the loader: a real directory owned by root or the operator, not writable by group or other.
fn publish_network_profile(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or_else(bad)?;
    let metadata = std::fs::symlink_metadata(parent)
        .map_err(|_| Error::Invalid("UNSAFE_PROVISION_CONFIG_FILE"))?;
    // SAFETY: geteuid reads only this process's effective uid.
    let allowed = metadata.uid() == 0 || metadata.uid() == unsafe { libc::geteuid() };
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || !allowed
        || metadata.permissions().mode() & 0o022 != 0
    {
        return Err(Error::Invalid("UNSAFE_PROVISION_CONFIG_FILE"));
    }
    publish(path, bytes).map_err(|error| match error {
        Error::Io(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            Error::Invalid("NETWORK_PROFILE_EXISTS")
        }
        other => other,
    })
}

/// `network profile --authority FILE --bootstrap-public HEX --bootstrap-ticket FILE`
/// `--bind IP:PORT|IFACE:PORT [--bind IP:PORT|IFACE:PORT]… --endpoint HOST:PORT …`
/// `[--dht-bootstrap IP:PORT]… [--alias NAME] <output>`.
///
/// `--bind` is this device's own listening address, while `--endpoint` is the pinned bootstrap's
/// address: they are different machines, so the two are never derived from one another. The
/// profile always pins a bootstrap, so at least one `--endpoint` is required and its absence is a
/// refused argument shape rather than a profile that points the peer at itself.
pub(crate) fn network_profile(request: ProfileSpec) -> Result<Value> {
    let bind = &request.binds;
    let endpoints = &request.endpoints;
    let dht_bootstrap = &request.dht_bootstrap;
    // Binds describe local listeners, not the bootstrap's remote endpoints. Interface names
    // remain unresolved until the member starts, possibly on a different host.
    bind_addresses(bind.iter().map(String::as_str), false).map_err(|index| {
        eprintln!("invalid --bind entry {}: {:?}", index + 1, bind[index]);
        Error::Invalid("NETWORK_PROFILE_INVALID")
    })?;
    if !endpoints.iter().all(|endpoint| usable_endpoint(endpoint))
        || !dht_bootstrap.iter().all(|dht| {
            dht.parse::<std::net::SocketAddrV4>()
                .is_ok_and(|addr| is_unicast_target(addr.into()))
                || crate::onboarding::valid_dht_name(dht)
        })
    {
        return Err(Error::Invalid("NETWORK_PROFILE_INVALID"));
    }
    absolute(&request.authority)?;
    absolute(&request.output)?;
    // The signing identity is this network's only Authority, so the NetworkID cannot be supplied
    // from outside: it is derived from that public key exactly as `member join` will derive it.
    let signer = bee_node::identity::load(&request.authority)?;
    let public = signer.public();
    let network = network_id(&public);
    let source = network_profile_document(network, public, &request);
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
            bee_node::toml_config::comment_field(document.as_table_mut(), key, &comment)
                .map_err(|_| bad())?;
        }
    }
    let bootstrap = document["bootstrap"].as_table_mut().ok_or_else(bad)?;
    bee_node::toml_config::comment_section(bootstrap, "固定的引导节点身份和成员票据。");
    bee_node::toml_config::comment_field(bootstrap, "public", "引导节点的公钥。")
        .map_err(|_| bad())?;
    bee_node::toml_config::comment_field(bootstrap, "ticket_file", "引导节点票据的绝对路径。")
        .map_err(|_| bad())?;
    let bytes = document.to_string().into_bytes();
    // Review the exact bytes before anything is created: a rejected profile leaves no file behind.
    Profile::parse(&bytes).map_err(|_| Error::Invalid("NETWORK_PROFILE_INVALID"))?;
    publish_network_profile(&request.output, &bytes)?;
    Ok(json!({
        "event": "network_profile_created",
        "network": hex(&network),
        "alias": request.alias.as_deref().unwrap_or(DEFAULT_ALIAS),
        "authorities": [hex(&public)],
        "bootstrap": {
            "public": hex(&request.bootstrap_public),
            "ticket_file": request.bootstrap_ticket.to_string_lossy(),
        },
        "bootstrap_endpoints": request.endpoints,
        "path": request.output.to_string_lossy(),
        "next": "hand this profile and its bootstrap ticket to the device, then run bee member join",
    }))
}
