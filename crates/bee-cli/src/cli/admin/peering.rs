use super::{Args, bad, client::Client};
use crate::cli::error::CliError;
use bee_node::management_rpc::hex;
use serde_json::json;
use std::path::Path;

pub(super) fn install(
    command: &str,
    connection: crate::cli::endpoint::Connection,
    args: &mut Args<'_>,
) -> anyhow::Result<()> {
    let path = Path::new(args.words.first().copied().ok_or_else(bad)?);
    let bytes = super::read_bounded(
        path,
        if command == "install-issuer-delegation" {
            bee_core::peering::authorization::PEERING_ISSUER_DELEGATION_MAX_BYTES
        } else {
            bee_core::peering::authorization::PEERING_ACCESS_CREDENTIAL_MAX_BYTES
        },
    )?;
    let key = args.take("--key");
    args.finish()?;
    let mut client = Client::connect(connection)?;
    let result = match command {
        "install-access-credential" => client.rpc.peering().install_access_credential(&bytes, key)?,
        "install-revocation" => client.rpc.peering().install_revocation(&bytes, key)?,
        "install-issuer-delegation" => client.rpc.peering().install_issuer_delegation(&bytes, key)?,
        _ => return Err(bad().into()),
    };
    client.json = true;
    client.output_mutation(&Client::value(&result)?)
}

pub(super) fn set_bootstrap_endpoint(
    connection: crate::cli::endpoint::Connection,
    args: &mut Args<'_>,
) -> anyhow::Result<()> {
    let relation =
        crate::cli::decode(args.get("--relation")?).map_err(|error| CliError::invalid_input(super::BAD, error))?;
    let socket = super::number::<u64>(args.get("--bind-socket")?)?;
    let endpoint = args.get("--endpoint")?.parse().map_err(|_| bad())?;
    let key = args.take("--key");
    args.finish()?;
    let mut client = Client::connect(connection)?;
    let result = client
        .rpc
        .peering()
        .set_bootstrap_endpoint(relation, socket, endpoint, key)?;
    client.json = true;
    client.output_mutation(&Client::value(&result)?)
}

pub(super) fn remove_bootstrap_endpoint(
    connection: crate::cli::endpoint::Connection,
    args: &mut Args<'_>,
) -> anyhow::Result<()> {
    let relation =
        crate::cli::decode(args.get("--relation")?).map_err(|error| CliError::invalid_input(super::BAD, error))?;
    let socket = super::number::<u64>(args.get("--bind-socket")?)?;
    let endpoint = args.get("--endpoint")?.parse().map_err(|_| bad())?;
    let key = args.take("--key");
    args.finish()?;
    let mut client = Client::connect(connection)?;
    let result = client
        .rpc
        .peering()
        .remove_bootstrap_endpoint(relation, socket, endpoint, key)?;
    client.json = true;
    client.output_mutation(&Client::value(&result)?)
}

pub(super) fn set_dht(connection: crate::cli::endpoint::Connection, args: &mut Args<'_>) -> anyhow::Result<()> {
    let relation =
        crate::cli::decode(args.get("--relation")?).map_err(|error| CliError::invalid_input(super::BAD, error))?;
    let socket = super::number::<u64>(args.get("--bind-socket")?)?;
    let mode = match args.get("--mode")? {
        "off" => bee::DhtMode::Off,
        "lookup" => bee::DhtMode::Lookup,
        "announce" => bee::DhtMode::Announce,
        _ => return Err(bad().into()),
    };
    let key_file = args.take("--key-file").map(Path::new);
    let key_generation = args.take("--key-generation").map(super::number::<u64>).transpose()?;
    if key_generation == Some(0) && mode != bee::DhtMode::Off {
        return Err(bad().into());
    }
    let bootstrap = args.values("--bootstrap");
    if bootstrap.len() > 8 || bootstrap.iter().any(|entry| !dht_bootstrap(entry)) {
        return Err(bad().into());
    }
    let bootstrap: Vec<String> = bootstrap.into_iter().map(str::to_owned).collect();
    let key = args.take("--key");
    args.finish()?;
    let mut client = Client::connect(connection)?;
    let result = client
        .rpc
        .peering()
        .set_dht(relation, socket, mode, key_file, key_generation, &bootstrap, key)?;
    client.json = true;
    client.output_mutation(&Client::value(&result)?)
}

fn dht_bootstrap(entry: &str) -> bool {
    let Some((host, port)) = entry.split_once(':') else {
        return false;
    };
    !host.is_empty()
        && !host.chars().any(|c| c.is_whitespace() || c == ':' || c == '\0')
        && !port.is_empty()
        && !port.contains(':')
        && port.chars().all(|c| c.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|port| port != 0)
}

pub(super) fn set_rendezvous_endpoint(
    connection: crate::cli::endpoint::Connection,
    args: &mut Args<'_>,
) -> anyhow::Result<()> {
    let relation =
        crate::cli::decode(args.get("--relation")?).map_err(|error| CliError::invalid_input(super::BAD, error))?;
    let socket = super::number::<u64>(args.get("--bind-socket")?)?;
    let endpoint = args.get("--endpoint")?.parse().map_err(|_| bad())?;
    let key = super::read_bounded(Path::new(args.get("--key-file")?), 32)?;
    let key: [u8; 32] = key.try_into().map_err(|_| bad())?;
    let idempotency = args.take("--key");
    args.finish()?;
    let mut client = Client::connect(connection)?;
    let result = client
        .rpc
        .peering()
        .set_rendezvous_endpoint(relation, socket, endpoint, key, idempotency)?;
    client.json = true;
    client.output_mutation(&Client::value(&result)?)
}

/// 读取节点状态中的统一跨网事实，按关系过滤并显示缺失原因。
pub(super) fn status(connection: crate::cli::endpoint::Connection, args: &mut Args<'_>) -> anyhow::Result<()> {
    let relation = args
        .take("--relation")
        .map(|value| {
            let bytes: [u8; 32] = crate::cli::decode(value).map_err(|_| bad())?;
            Ok::<_, CliError>(hex(&bytes))
        })
        .transpose()?;
    let target = args
        .take("--target")
        .map(|value| value.parse::<std::net::IpAddr>().map_err(|_| bad()))
        .transpose()?;
    let json = connection.json;
    let client = connection.connect()?;
    args.finish()?;
    let status = client.status_at(target)?;
    let peering = status.peering.as_ref();
    let mut relations = peering
        .map(|value| serde_json::to_value(&value.relations).map_err(|_| CliError::bad_response()))
        .transpose()?
        .and_then(|value| value.as_array().cloned())
        .unwrap_or_default();
    if let Some(relation) = relation {
        relations.retain(|entry| entry.get("relation").and_then(serde_json::Value::as_str) == Some(relation.as_str()));
    }
    let configured = peering.is_some_and(|value| value.configured);
    let value = json!({"configured": configured, "relations": relations});
    if json {
        crate::cli::output::write(&value, true)?;
        return Ok(());
    }
    let mut out = std::io::stdout().lock();
    use std::io::Write;
    if relations.is_empty() {
        writeln!(out, "跨网关系  无")?;
        return Ok(());
    }
    for relation in &relations {
        let get = |key: &str| relation.get(key);
        let text = |key: &str| get(key).and_then(serde_json::Value::as_str).unwrap_or("-");
        let purpose = |key: &str| {
            get(key)
                .and_then(|value| value.get("state"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("-")
        };
        let number = |key: &str| get(key).and_then(serde_json::Value::as_u64).unwrap_or(0);
        let flag = |key: &str| get(key).and_then(serde_json::Value::as_bool).unwrap_or(false);
        writeln!(
            out,
            "跨网关系  {} 活跃={} 已选路径={} 已转发={}帧/{} 目标交付={}",
            text("relation"),
            if flag("active") { "是" } else { "否" },
            if flag("selected_path") { "是" } else { "否" },
            number("forwarded_frames"),
            number("forwarded_bytes"),
            get("target_delivered")
                .and_then(serde_json::Value::as_u64)
                .map_or_else(|| "未知".to_owned(), |value| value.to_string()),
        )?;
        writeln!(
            out,
            "  用途  发现={} 访问={} 中继={} 资源={}",
            purpose("discovery"),
            purpose("access"),
            purpose("relay"),
            purpose("resources"),
        )?;
        writeln!(
            out,
            "  材料  本网成员凭据={} 对端访问凭据={} 目录={} 远端成员={} 候选={}",
            if flag("local_member_credential") { "有" } else { "无" },
            number("peer_access_credentials"),
            if flag("has_directory") { "有" } else { "无" },
            number("remote_members"),
            number("peer_candidates"),
        )?;
        let dht = get("dht");
        let dht_text = |key: &str| {
            dht.and_then(|value| value.get(key))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("-")
        };
        let dht_number = |key: &str| {
            dht.and_then(|value| value.get(key))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0)
        };
        let dht_flag = |key: &str| {
            dht.and_then(|value| value.get(key))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
        };
        writeln!(
            out,
            "  DHT  配置={} 本地={} 生效={} 固定入口={} DHT候选={} 已确认={} 服务候选={} 公告证明={}",
            dht_text("configured_mode"),
            dht_text("local_mode"),
            dht_text("effective_mode"),
            dht_number("fixed_endpoints"),
            dht_number("dht_candidates"),
            dht_number("confirmed_candidates"),
            dht_number("service_candidates"),
            if dht_flag("has_announce_proof") { "有" } else { "无" },
        )?;
        if let Some(reason) = dht
            .and_then(|value| value.get("blocked_reason"))
            .and_then(serde_json::Value::as_str)
        {
            writeln!(out, "    DHT 阻塞  {reason}")?;
        }
        writeln!(
            out,
            "  路径  关系会话={} 隐私会话={} 转发路由={} 就绪路径={} 活跃流={}",
            number("relation_sessions"),
            number("privacy_member_sessions"),
            number("forward_routes"),
            number("ready_paths"),
            number("active_flows"),
        )?;
        let missing = get("missing")
            .and_then(serde_json::Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        if !missing.is_empty() {
            writeln!(out, "  缺失  {missing}")?;
        }
    }
    Ok(())
}
