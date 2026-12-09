//! 成员配置的无写入预检。控制命令继续使用自己的校验入口。
use super::{connectivity, runtime, transport};
use crate::{
    MAX_BIND_ADDRESSES, MAX_NEIGHBOR_ENDPOINTS, bind, enrollment, identity,
    network_config::{self, PacketAclSpec},
};
use bee_core::{
    Error, NetworkId, NodeId, Result,
    identity::{Identity, node_id},
    membership::{TICKET_LEN, Ticket},
    path_policy::{
        CompiledPathPolicy, PathFamily, PathPolicy, PathRule, PolicyAuthority, RoutePolicy,
    },
    policy::{DirectPolicy, TransportPolicy},
};
use bee_path::manager::{AggregateConfig, FlowKey, Manager, ScheduleMode};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};

pub(super) const MAX_CONFIG_BYTES: usize = 64 * 1024;

// 核心错误类型只接受静态错误码；带字段位置的错误沿用 I/O InvalidData。
fn diagnostic(code: &str, location: &str) -> Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{code}: {location}")).into()
}

fn key_path(parent: &str, key: &str) -> String {
    if !key.is_empty()
        && key.len() <= 64
        && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        format!("{parent}.{key}")
    } else {
        // 限制长度并转义控制字符。路径只包含键名，永远不包含字段值。
        let name: String = key
            .chars()
            .take(64)
            .flat_map(char::escape_default)
            .collect();
        format!("{parent}[\"{name}\"]")
    }
}

fn parse_toml(bytes: &[u8]) -> Result<Value> {
    if let Ok(text) = std::str::from_utf8(bytes)
        && let Err(error) = text.parse::<toml_edit::DocumentMut>()
        && error.message().contains("duplicate key")
    {
        // Do not print the parser diagnostic: it can include configuration values. TOML's
        // duplicate error does not expose a structured field path, so report the document root.
        return Err(diagnostic("DUPLICATE_MEMBER_CONFIG_KEY", "$"));
    }
    crate::toml_config::value_tree(bytes).map_err(|_| diagnostic("BAD_MEMBER_CONFIG_TOML", "$"))
}

struct Field<'a> {
    value: &'a Value,
    path: String,
}
impl<'a> Field<'a> {
    fn child(&self, key: &str) -> Self {
        Self {
            value: self.value.get(key).unwrap_or(&Value::Null),
            path: key_path(&self.path, key),
        }
    }
    fn optional(&self, key: &str) -> Option<Self> {
        self.value.get(key).map(|value| Self {
            value,
            path: key_path(&self.path, key),
        })
    }
    fn error(&self, code: &str) -> Error {
        diagnostic(code, &self.path)
    }
    fn invalid(&self) -> Error {
        self.error("BAD_SERVICE_CONFIG_OR_COMMAND")
    }
    fn keys(&self, allowed: &[&str]) -> Result<()> {
        let object = self.value.as_object().ok_or_else(|| self.invalid())?;
        if let Some(key) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
            return Err(diagnostic(
                "UNKNOWN_MEMBER_CONFIG_FIELD",
                &key_path(&self.path, key),
            ));
        }
        Ok(())
    }
    fn array(&self, range: std::ops::RangeInclusive<usize>) -> Result<Vec<Self>> {
        let array = self
            .value
            .as_array()
            .filter(|items| range.contains(&items.len()))
            .ok_or_else(|| self.invalid())?;
        Ok(array
            .iter()
            .enumerate()
            .map(|(i, value)| Self {
                value,
                path: format!("{}[{i}]", self.path),
            })
            .collect())
    }
    fn text(&self) -> Result<&'a str> {
        self.value.as_str().ok_or_else(|| self.invalid())
    }
    fn number(&self) -> Result<u64> {
        self.value.as_u64().ok_or_else(|| self.invalid())
    }
    fn flag(&self) -> Result<bool> {
        self.value.as_bool().ok_or_else(|| self.invalid())
    }
    fn parse<T: std::str::FromStr>(&self) -> Result<T> {
        self.text()?.parse().map_err(|_| self.invalid())
    }
    fn decode<const N: usize>(&self) -> Result<[u8; N]> {
        runtime::decode(self.text()?).map_err(|_| self.invalid())
    }
    fn file_path(&self) -> Result<PathBuf> {
        let path = self.text()?;
        if path.is_empty() || path.as_bytes().contains(&0) {
            return Err(self.invalid());
        }
        Ok(PathBuf::from(path))
    }
    fn absolute_path(&self) -> Result<PathBuf> {
        let path = self.file_path()?;
        if !path.is_absolute() {
            return Err(self.invalid());
        }
        Ok(path)
    }
    fn socket_path(&self, unsafe_path: &'static str) -> Result<PathBuf> {
        let text = self.text()?;
        let path = PathBuf::from(text);
        if !path.is_absolute() || path.file_name().is_none() || text.as_bytes().contains(&0) {
            return Err(Error::Invalid(unsafe_path));
        }
        Ok(path)
    }
    fn ticket(&self) -> Result<Ticket> {
        let bytes = runtime::protected(&self.file_path()?, TICKET_LEN)?;
        Ticket::decode(&bytes)
    }
}

// DHT 相关的两处路径校验共用同一形状：secret 必填，seeds 可选，都必须是绝对路径。
#[cfg(feature = "connectivity-dht")]
fn dht_seeds_path(dht: &Field<'_>) -> Result<()> {
    dht.child("secret_file").absolute_path()?;
    // 可选：声明后 daemon 只用该文件列出的票据作 DHT 种子；未声明时保持旧行为。
    if let Some(seeds_file) = dht.optional("seeds_file") {
        seeds_file.absolute_path()?;
    }
    Ok(())
}

// 传输和连通性各自的解析器仍是唯一的语义检查入口。其通用错误缺少字段，
// 只在拒绝时检查形状以补充诊断，不改变 native 和 feature 拒绝的优先级。
fn tcp_fields(tcp: &Field<'_>) -> Result<()> {
    tcp.keys(&["listen", "dial"])?;
    for item in tcp.child("listen").array(0..=4)? {
        item.parse::<SocketAddr>()?;
    }
    for item in tcp.child("dial").array(0..=4)? {
        item.keys(&["peer", "source", "endpoint", "simultaneous_open_at"])?;
        item.child("peer").decode::<32>()?;
        item.child("source").parse::<SocketAddr>()?;
        item.child("endpoint").parse::<SocketAddr>()?;
        if let Some(at) = item.optional("simultaneous_open_at") {
            at.number()?;
        }
    }
    Ok(())
}

fn connectivity_fields(connectivity: &Field<'_>) -> Result<()> {
    connectivity.keys(&["stun", "mapping", "dht"])?;
    if let Some(stun) = connectivity.optional("stun") {
        for item in stun.array(0..=8)? {
            item.keys(&["socket", "server"])?;
            item.child("socket").number()?;
            item.child("server").parse::<SocketAddr>()?;
        }
    }
    #[cfg(feature = "connectivity-mapping")]
    if let Some(mapping) = connectivity.optional("mapping") {
        if let Some(gateway) = mapping.optional("gateway") {
            mapping.keys(&["gateway", "interface", "source_socket"])?;
            if gateway.text()? != "auto" {
                gateway.parse::<std::net::Ipv4Addr>()?;
            }
            if let Some(interface) = mapping.optional("interface") {
                interface.text()?;
            }
        } else {
            mapping.keys(&["local_addr", "gateway_addr", "interface", "source_socket"])?;
            mapping.child("local_addr").parse::<std::net::Ipv4Addr>()?;
            mapping
                .child("gateway_addr")
                .parse::<std::net::Ipv4Addr>()?;
            mapping.child("interface").text()?;
        }
        if let Some(socket) = mapping.optional("source_socket")
            && socket.number()? >= MAX_BIND_ADDRESSES as u64
        {
            return Err(socket.invalid());
        }
    }
    #[cfg(feature = "connectivity-dht")]
    if let Some(dht) = connectivity.optional("dht") {
        // Keep these keys in sync with service/connectivity.rs: the backend owns their semantics,
        // and rejecting a known field here would hide the actual configuration failure.
        dht.keys(&[
            "mode",
            "secret_file",
            "seeds_file",
            "seed_ids",
            "bootstrap",
            "announce",
            "source_socket",
            "read_only",
            "listen_port",
            "public_ip",
            "public_endpoint",
        ])?;
        dht_seeds_path(&dht)?;
        for item in dht
            .child("bootstrap")
            .array(0..=crate::connectivity::dht::MAX_BOOTSTRAP)?
        {
            item.text()?;
        }
        for key in ["announce", "read_only"] {
            if let Some(flag) = dht.optional(key) {
                flag.flag()?;
            }
        }
        if let Some(port) = dht.optional("listen_port") {
            port.number()?;
        }
        if let Some(endpoint) = dht.optional("public_endpoint") {
            endpoint.parse::<std::net::SocketAddrV4>()?;
        }
        if let Some(ip) = dht.optional("public_ip") {
            ip.parse::<std::net::Ipv4Addr>()?;
        }
        if let Some(socket) = dht.optional("source_socket") {
            socket.number()?;
        }
    }
    Ok(())
}

fn preflight_stun(connectivity: &Field<'_>, binds: &[SocketAddr]) -> Result<()> {
    if let Some(stun) = connectivity.optional("stun") {
        for entry in stun.array(0..=8)? {
            let socket = entry.child("socket");
            let local = usize::try_from(socket.number()?)
                .ok()
                .and_then(|index| binds.get(index))
                .ok_or_else(|| socket.invalid())?;
            let field = entry.child("server");
            let server = field.parse::<SocketAddr>()?;
            if local.is_ipv6() != server.is_ipv6() {
                return Err(field.invalid());
            }
        }
    }
    Ok(())
}

/// The transport ceilings implied by one declared connection bound.
///
/// The declaration tunes one number per bucket; the byte and control rates stay at their local
/// default so a larger connection allowance can never become a larger send rate as well.
fn policy_limits(max_connections: u16) -> bee_core::policy::Limits {
    // Connection bounds are validated by limits_config; the remaining fields keep valid defaults.
    bee_core::policy::Limits {
        max_connections,
        ..bee_core::policy::Limits::default()
    }
}

/// The admission ceilings one `member.toml` may declare, overriding the local defaults.
///
/// Only the fields a deployment actually tunes need to appear; everything else keeps its default,
/// and the declaration is then put through the same validator the runtime uses, so a shorter
/// declaration can never widen a ceiling it omitted.
///
/// `neighbors` and `max_connections` are distinct bounds: the first sizes the neighbor table and
/// the TCP carrier cap, the second is the transport policy's connection ceiling.
const LIMIT_FIELDS: [&str; 12] = [
    "neighbors",
    "handshakes",
    "sessions",
    "pending",
    "responses",
    "inbox",
    "paths",
    "labels",
    "rebind_candidates",
    "ip_entries",
    "prefix_entries",
    "max_connections",
];

pub(super) fn limits_config(value: Option<&Value>, base: &crate::Limits) -> Result<crate::Limits> {
    let Some(value) = value else {
        return Ok(base.clone());
    };
    let field = Field {
        value,
        path: "$.limits".into(),
    };
    field.keys(&LIMIT_FIELDS)?;
    let mut limits = base.clone();
    for key in LIMIT_FIELDS {
        let Some(item) = field.optional(key) else {
            continue;
        };
        let count = usize::try_from(item.number()?).map_err(|_| item.invalid())?;
        match key {
            "neighbors" => limits.neighbors = count,
            "max_connections" => {
                limits.max_connections = count.try_into().map_err(|_| item.invalid())?
            }
            "handshakes" => limits.handshakes = count,
            "sessions" => limits.sessions = count,
            "pending" => limits.pending = count,
            "responses" => limits.responses = count,
            "inbox" => limits.inbox = count,
            "paths" => limits.paths = count,
            "labels" => limits.labels = count,
            "rebind_candidates" => limits.rebind_candidates = count,
            "ip_entries" => limits.ip_entries = count,
            "prefix_entries" => limits.prefix_entries = count,
            _ => return Err(item.invalid()),
        }
    }
    // The same validator the runtime applies decides whether the declaration is admissible.
    limits.validate(0)?;
    Ok(limits)
}

pub(super) fn parse_path_mode(value: Option<&Value>) -> Result<ScheduleMode> {
    match value {
        None => Ok(ScheduleMode::Failover),
        Some(Value::String(mode)) if mode == "failover" => Ok(ScheduleMode::Failover),
        Some(Value::String(mode)) if mode == "flow_balance" => Ok(ScheduleMode::FlowBalance),
        Some(Value::String(mode)) if mode == "aggregate" => Ok(ScheduleMode::Aggregate),
        Some(Value::String(_)) => Err(Error::Invalid("BAD_PATH_MODE")),
        _ => Err(diagnostic("BAD_PATH_MODE", "$.path_mode")),
    }
}

pub(super) fn parse_aggregate(
    value: Option<&Value>,
    mode: ScheduleMode,
) -> Result<Option<AggregateConfig>> {
    let Some(value) = value else {
        return if mode == ScheduleMode::Aggregate {
            Err(Error::Invalid("AGGREGATE_NOT_CONFIGURED"))
        } else {
            Ok(None)
        };
    };
    if mode != ScheduleMode::Aggregate {
        return Err(Error::Invalid("BAD_AGGREGATE_CONFIG"));
    }
    let field = Field {
        value,
        path: "$.aggregate".into(),
    };
    field.keys(&[
        "source",
        "destination",
        "source_port",
        "destination_port",
        "capacity_bps",
        "latency_us",
    ])?;
    let latency = field.child("latency_us").array(2..=2)?;
    let capacity = field.child("capacity_bps").array(2..=2)?;
    let port = |key| -> Result<u16> {
        let field = field.child(key);
        u16::try_from(field.number()?).map_err(|_| field.invalid())
    };
    let micros = |field: &Field<'_>| u32::try_from(field.number()?).map_err(|_| field.invalid());
    let aggregate = AggregateConfig {
        flow: FlowKey {
            source: field.child("source").parse()?,
            destination: field.child("destination").parse()?,
            source_port: port("source_port")?,
            destination_port: port("destination_port")?,
            protocol: 6,
        },
        capacity_bps: [capacity[0].number()?, capacity[1].number()?],
        latency_us: [micros(&latency[0])?, micros(&latency[1])?],
    };
    // The scheduler owns model validation, including the Session replay budget.
    Manager::new([0; 32])?.configure_aggregate(aggregate)?;
    Ok(Some(aggregate))
}

pub(super) fn statistics_config(value: Option<&Value>) -> Result<(&'static str, Option<&str>)> {
    let Some(value) = value else {
        return Ok(("builtin", None));
    };
    let field = Field {
        value,
        path: "$.statistics".into(),
    };
    field.keys(&["mode", "endpoint"])?;
    let mode = field.child("mode");
    match mode.text()? {
        value @ ("off" | "builtin") => {
            if let Some(endpoint) = field.optional("endpoint") {
                return Err(endpoint.invalid());
            }
            Ok((if value == "off" { "off" } else { "builtin" }, None))
        }
        "otel" => {
            #[cfg(not(feature = "otel"))]
            {
                Err(Error::Invalid("OTEL_FEATURE_DISABLED"))
            }
            #[cfg(feature = "otel")]
            {
                let endpoint = field.child("endpoint");
                let value = endpoint.text()?;
                crate::telemetry::otel::endpoint_url(value)
                    .map_err(|_| endpoint.error("OTEL_BAD_ENDPOINT"))?;
                Ok(("otel", Some(value)))
            }
        }
        _ => Err(mode.invalid()),
    }
}

fn management_config(
    value: Option<Field<'_>>,
    initialize: bool,
) -> Result<(crate::management::Config, Option<PathBuf>)> {
    let value = value.ok_or(Error::Invalid("MANAGEMENT_REQUIRED"))?;
    value.keys(&[
        "state_file",
        "root",
        "epoch",
        "realm",
        "signer_file",
        "initialize",
    ])?;
    let config = crate::management::Config {
        state_file: value.child("state_file").absolute_path()?,
        governance_public: value.child("root").decode()?,
        epoch: value.child("epoch").number()?,
        realm: value.child("realm").decode()?,
        initialize: value
            .optional("initialize")
            .map(|field| field.flag())
            .transpose()?
            .unwrap_or(initialize),
    };
    let signer = value
        .optional("signer_file")
        .map(|field| field.absolute_path())
        .transpose()?;
    Ok((config, signer))
}

/// 解析一个 `addr/len` 前缀；`/0` 是唯一的缺省路由声明方式。
fn routing_prefix(field: &Field<'_>) -> Result<bee_core::routing::CidrPrefix> {
    let text = field.text()?;
    let (address, length) = text.rsplit_once('/').ok_or_else(|| field.invalid())?;
    let address: std::net::IpAddr = address.parse().map_err(|_| field.invalid())?;
    let length: u8 = length.parse().map_err(|_| field.invalid())?;
    bee_core::routing::CidrPrefix::new(address, length).map_err(|_| field.invalid())
}

#[allow(dead_code, reason = "实际接线由成员运行时读取")]
pub(super) struct PeeringMapping {
    pub context: bee_core::PeerContextId,
    pub local_gateway: NodeId,
    pub remote: (NetworkId, NodeId),
    pub gateway: Option<crate::peering::GatewayConfig>,
    pub export_prefixes: Vec<bee_core::routing::CidrPrefix>,
    pub import_prefixes: Vec<bee_core::routing::CidrPrefix>,
}

fn peering_config(
    field: Field<'_>,
    local: (NetworkId, NodeId),
    routing: Option<&crate::routing::Config>,
    underlay: impl IntoIterator<Item = std::net::IpAddr>,
    permit: Option<&crate::permit::HostPermit>,
) -> Result<Vec<PeeringMapping>> {
    use bee_core::{PeerContextId, peering::PeeringTrust, routing::CidrPrefix};
    let mut addresses: BTreeSet<_> = underlay.into_iter().map(|ip| ip.to_canonical()).collect();
    let mut endpoints = BTreeSet::new();
    let mut contexts = BTreeSet::new();
    let mut prefixes = BTreeSet::<CidrPrefix>::new();
    let mut mappings = Vec::new();
    for item in field.array(1..=32)? {
        item.keys(&[
            "local_gateway",
            "remote_gateway",
            "remote_network",
            "remote_authority",
            "endpoints",
            "export_prefixes",
            "import_prefixes",
        ])?;
        let local_gateway = item.child("local_gateway").decode()?;
        let remote = (
            item.child("remote_network").decode()?,
            item.child("remote_gateway").decode()?,
        );
        let pair_local = (local.0, local_gateway);
        let context = PeerContextId::derive(pair_local, remote).map_err(|_| item.invalid())?;
        if remote.1 == local.1 || !contexts.insert(context) {
            return Err(item.error("PEERING_CONTEXT_COLLISION"));
        }
        let gateway = if local_gateway == local.1 {
            let pin = item.child("remote_authority");
            let trust =
                PeeringTrust::new(pair_local, remote, pin.decode()?).map_err(|_| pin.invalid())?;
            let endpoints = item
                .child("endpoints")
                .array(1..=crate::MAX_BIND_ADDRESSES)?
                .iter()
                .map(|field| {
                    let address = field.parse::<SocketAddr>()?;
                    if !bee_core::transport::is_unicast_target(address)
                        || address.ip().to_canonical() != address.ip()
                        || !endpoints.insert(address)
                    {
                        return Err(field.invalid());
                    }
                    if let Some(permit) = permit {
                        permit.core().check_peer(
                            bee_core::native::Protocol::Udp,
                            remote.1,
                            address,
                        )?;
                    }
                    addresses.insert(address.ip());
                    Ok(address)
                })
                .collect::<Result<Vec<_>>>()?;
            Some(crate::peering::GatewayConfig { trust, endpoints })
        } else {
            for key in ["remote_authority", "endpoints"] {
                if let Some(forbidden) = item.optional(key) {
                    return Err(forbidden.invalid());
                }
            }
            None
        };
        let mut read_prefixes = |key, import| -> Result<Vec<CidrPrefix>> {
            item.child(key)
                .array(1..=32)?
                .iter()
                .map(|field| {
                    let prefix = routing_prefix(field)?;
                    if prefix.is_default()
                        || !prefix.routable()
                        || prefix.addr().to_canonical() != prefix.addr()
                        || prefix.to_string() != field.text()?
                        || prefixes.iter().any(|other| other.overlaps(&prefix))
                        || routing.is_some_and(|routing| {
                            routing
                                .accept
                                .blocked_prefixes
                                .iter()
                                .any(|p| p.overlaps(&prefix))
                                || routing
                                    .grants
                                    .iter()
                                    .any(|g| !g.prefix.is_default() && g.prefix.overlaps(&prefix))
                                || (import
                                    && routing.publish.iter().any(|p| {
                                        !p.prefix.is_default() && p.prefix.overlaps(&prefix)
                                    }))
                        })
                    {
                        return Err(field.error("PEERING_PREFIX_INVALID_OR_OVERLAPPING"));
                    }
                    prefixes.insert(prefix);
                    Ok(prefix)
                })
                .collect()
        };
        let export_prefixes = read_prefixes("export_prefixes", false)?;
        let import_prefixes = read_prefixes("import_prefixes", true)?;
        for v4 in [true, false] {
            let has_family =
                |prefixes: &[CidrPrefix]| prefixes.iter().any(|p| p.addr().is_ipv4() == v4);
            if has_family(&export_prefixes) != has_family(&import_prefixes) {
                return Err(item.error("PEERING_PREFIX_FAMILY_MISMATCH"));
            }
        }
        mappings.push(PeeringMapping {
            context,
            local_gateway,
            remote,
            gateway,
            export_prefixes,
            import_prefixes,
        });
    }
    if prefixes
        .iter()
        .any(|prefix| addresses.iter().any(|&address| prefix.contains(address)))
    {
        return Err(field.error("PEERING_UNDERLAY_PREFIX_CONFLICT"));
    }
    Ok(mappings)
}

/// 声明本机发布、接收与授权规则。任何未知字段都会在各自层级被拒绝。
fn routing_config(value: Field<'_>) -> Result<crate::routing::Config> {
    value.keys(&[
        "interval_ms",
        "accept_subnets",
        "accepted_groups",
        "blocked_prefixes",
        "exit_node",
        "exit_allow_lan",
        "grants",
        "publish",
    ])?;
    let interval_ms = match value.optional("interval_ms") {
        Some(field) => field.number()?,
        None => 10_000,
    };
    let mut accept = bee_core::routing::AcceptPolicy {
        accept_subnets: value
            .optional("accept_subnets")
            .map(|field| field.flag())
            .transpose()?
            .unwrap_or(false),
        ..bee_core::routing::AcceptPolicy::default()
    };
    if let Some(field) = value.optional("accepted_groups") {
        for item in field.array(1..=64)? {
            accept.accepted_groups.insert(
                bee_core::routing::AdvertiseGroup::new(item.text()?).map_err(|_| item.invalid())?,
            );
        }
    }
    if let Some(field) = value.optional("blocked_prefixes") {
        for item in field.array(0..=64)? {
            accept.blocked_prefixes.push(routing_prefix(&item)?);
        }
    }
    if let Some(field) = value.optional("exit_node") {
        accept.exit_node = Some(field.decode::<32>()?);
        if accept.exit_node == Some([0; 32]) {
            return Err(field.invalid());
        }
    }
    if let Some(field) = value.optional("exit_allow_lan") {
        accept.exit_allow_lan = field.flag()?;
    }
    let grants = value
        .optional("grants")
        .map(|field| {
            field
                .array(0..=256)?
                .iter()
                .map(|item| {
                    item.keys(&["advertiser", "group", "prefix"])?;
                    Ok(crate::routing::PrefixGrant {
                        advertiser: item.child("advertiser").decode::<32>()?,
                        group: bee_core::routing::AdvertiseGroup::new(item.child("group").text()?)
                            .map_err(|_| item.child("group").invalid())?,
                        prefix: routing_prefix(&item.child("prefix"))?,
                    })
                })
                .collect::<Result<Vec<_>>>()
        })
        .transpose()?
        .unwrap_or_default();
    let publish = value
        .optional("publish")
        .map(|field| {
            field
                .array(0..=32)?
                .iter()
                .map(|item| {
                    item.keys(&[
                        "prefix",
                        "group",
                        "mode",
                        "metric",
                        "masquerade",
                        "ttl_secs",
                    ])?;
                    let mode = match item.child("mode").text()? {
                        "failover" => bee_core::routing::AdvertiseMode::Failover,
                        "exclusive" => bee_core::routing::AdvertiseMode::Exclusive,
                        _ => return Err(item.child("mode").invalid()),
                    };
                    Ok(crate::routing::Published {
                        prefix: routing_prefix(&item.child("prefix"))?,
                        group: bee_core::routing::AdvertiseGroup::new(item.child("group").text()?)
                            .map_err(|_| item.child("group").invalid())?,
                        mode,
                        metric: item
                            .optional("metric")
                            .map(|field| {
                                u16::try_from(field.number()?).map_err(|_| field.invalid())
                            })
                            .transpose()?
                            .unwrap_or(0),
                        masquerade: item
                            .optional("masquerade")
                            .map(|field| field.flag())
                            .transpose()?
                            .unwrap_or(false),
                        ttl_secs: item
                            .optional("ttl_secs")
                            .map(|field| field.number())
                            .transpose()?
                            .unwrap_or(120),
                    })
                })
                .collect::<Result<Vec<_>>>()
        })
        .transpose()?
        .unwrap_or_default();
    let config = crate::routing::Config {
        accept,
        grants,
        publish,
        interval_ms,
    };
    config.validate()?;
    Ok(config)
}

fn auto_claim_config(
    value: Option<Field<'_>>,
) -> Result<Option<crate::management::AutoClaimPolicy>> {
    let Some(value) = value else { return Ok(None) };
    value.keys(&["enabled", "prefer_v4", "prefer_v6", "strict_preferred"])?;
    let mut policy = crate::management::AutoClaimPolicy::default();
    if let Some(field) = value.optional("enabled") {
        policy.enabled = field.flag()?;
    }
    if let Some(field) = value.optional("strict_preferred") {
        policy.strict_preferred = field.flag()?;
    }
    if let Some(field) = value.optional("prefer_v4") {
        let address: Ipv4Addr = field.parse()?;
        if address.is_unspecified() {
            return Err(field.invalid());
        }
        policy.prefer_v4 = Some(address);
    }
    if let Some(field) = value.optional("prefer_v6") {
        let address: Ipv6Addr = field.parse()?;
        if address.is_unspecified() {
            return Err(field.invalid());
        }
        policy.prefer_v6 = Some(address);
    }
    Ok(Some(policy))
}

fn alias_config(value: Option<Field<'_>>) -> Result<String> {
    let Some(field) = value else {
        return Ok("bee".to_owned());
    };
    let alias = field.text()?;
    if alias.is_empty()
        || alias.len() > 128
        || !alias
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(field.invalid());
    }
    Ok(alias.to_owned())
}

enum BindDeclaration<'a> {
    Address(SocketAddr),
    Interface(&'a str, u16),
}

fn bind_declaration(text: &str, listen_port: u16) -> Option<BindDeclaration<'_>> {
    if let Ok(address) = text.parse() {
        return Some(BindDeclaration::Address(address));
    }
    if text.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let (name, port) = match text.rsplit_once(':') {
        Some((name, port)) => (name, port.parse::<u16>().ok().filter(|port| *port != 0)?),
        None => (text, listen_port),
    };
    if name.is_empty()
        || name.len() > 15
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return None;
    }
    Some(BindDeclaration::Interface(name, port))
}

fn listen_port(cfg: &Field<'_>) -> Result<u16> {
    cfg.optional("listen_port")
        .map(|field| {
            field
                .value
                .as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .filter(|n| *n != 0)
                .ok_or_else(|| field.error("BAD_LISTEN_PORT"))
        })
        .transpose()
        .map(|port| port.unwrap_or(bind::DEFAULT_LISTEN_PORT))
}

fn family_preference(cfg: &Field<'_>) -> Result<bind::FamilyPreference> {
    cfg.optional("family_preference")
        .map(|field| {
            field
                .value
                .as_str()
                .and_then(bind::FamilyPreference::parse)
                .ok_or_else(|| field.error("BAD_FAMILY_PREFERENCE"))
        })
        .transpose()
        .map(Option::unwrap_or_default)
}

fn interface_policies(
    cfg: &Field<'_>,
    expanded: &[Option<String>],
) -> Result<BTreeMap<String, bind::FamilyPreference>> {
    let Some(field) = cfg.optional("interfaces") else {
        return Ok(BTreeMap::new());
    };
    let values = field
        .value
        .as_object()
        .filter(|values| values.len() <= bind::MAX_BIND_INTERFACES)
        .ok_or_else(|| field.error("BAD_INTERFACE_POLICY"))?;
    values
        .iter()
        .map(|(name, value)| {
            let path = key_path(&field.path, name);
            let preference = value
                .as_str()
                .and_then(bind::FamilyPreference::parse)
                .ok_or_else(|| diagnostic("BAD_INTERFACE_POLICY", &path))?;
            if !expanded
                .iter()
                .any(|interface| interface.as_deref() == Some(name))
            {
                return Err(diagnostic("UNUSED_INTERFACE_POLICY", &path));
            }
            Ok((name.clone(), preference))
        })
        .collect()
}

pub(super) fn path_policy_options(
    value: &Value,
    local: bee_core::NodeId,
) -> Result<(Option<CompiledPathPolicy>, PolicyAuthority)> {
    path_policy_config(
        Field {
            value,
            path: "$".into(),
        }
        .optional("path_policy"),
        local,
    )
}

fn path_policy_config(
    value: Option<Field<'_>>,
    local: bee_core::NodeId,
) -> Result<(Option<CompiledPathPolicy>, PolicyAuthority)> {
    let Some(field) = value else {
        return Ok((None, PolicyAuthority::Advisory));
    };
    field.keys(&["governance", "rules"])?;
    let governance = match field.optional("governance") {
        None => PolicyAuthority::Advisory,
        Some(value) => match value.value.as_str() {
            Some("off") => PolicyAuthority::Off,
            Some("advisory") => PolicyAuthority::Advisory,
            Some("guarded") => PolicyAuthority::Guarded,
            _ => return Err(value.error("BAD_PATH_GOVERNANCE")),
        },
    };
    let mut policy = PathPolicy::default();
    let mut count = 0;
    if let Some(rules) = field.optional("rules") {
        for rule in rules.array(0..=usize::MAX)? {
            rule.keys(&["peers", "route", "family"])?;
            let route = match rule.child("route").value.as_str() {
                Some("prefer_direct") => RoutePolicy::PreferDirect,
                Some("prefer_relay") => RoutePolicy::PreferRelay,
                Some("direct_only") => RoutePolicy::DirectOnly,
                Some("relay_only") => RoutePolicy::RelayOnly,
                _ => return Err(rule.child("route").error("BAD_PATH_ROUTE")),
            };
            let family = match rule.child("family").value.as_str() {
                Some("any") => PathFamily::Any,
                Some("ipv4_only") => PathFamily::Ipv4Only,
                Some("ipv6_only") => PathFamily::Ipv6Only,
                _ => return Err(rule.child("family").error("BAD_PATH_FAMILY")),
            };
            let peers_field = rule.child("peers");
            let values = peers_field
                .array(1..=usize::MAX)
                .map_err(|_| peers_field.error("BAD_PATH_PEERS"))?;
            count += values.len();
            if count > bee_core::path_policy::MAX_PATH_PEERS {
                return Err(peers_field.error("TOO_MANY_PATH_PEERS"));
            }
            let peers = values
                .into_iter()
                .map(|peer| {
                    let id = peer
                        .decode::<32>()
                        .map_err(|_| peer.error("BAD_PATH_PEER"))?;
                    if id == local {
                        return Err(peer.error("SELF_POLICY_PEER"));
                    }
                    Ok(id)
                })
                .collect::<Result<Vec<_>>>()?;
            policy.rules.push(PathRule {
                peers,
                route,
                family,
            });
        }
    }
    let compiled = policy.compile().map_err(|error| match error {
        Error::Invalid(code) => field.error(code),
        other => other,
    })?;
    Ok((Some(compiled), governance))
}

#[derive(Debug)]
struct ExpandedBinds {
    addresses: Vec<SocketAddr>,
    interfaces: Vec<Option<String>>,
    origins: Vec<String>,
    automatic: bool,
}

fn expand_binds(
    cfg: &Field<'_>,
    listen_port: u16,
    mut lookup: impl FnMut() -> Result<bind::Interfaces>,
) -> Result<ExpandedBinds> {
    let mut result = ExpandedBinds {
        addresses: Vec::new(),
        interfaces: Vec::new(),
        origins: Vec::new(),
        automatic: cfg.optional("bind").is_none(),
    };
    let mut push = |address, interface, path: &str| {
        if let Some(index) = result
            .addresses
            .iter()
            .position(|existing| *existing == address)
        {
            if result.interfaces[index].is_none() {
                result.interfaces[index] = interface;
            }
        } else {
            result.addresses.push(address);
            result.interfaces.push(interface);
            result.origins.push(path.to_owned());
        }
    };
    let Some(field) = cfg.optional("bind") else {
        for (name, address) in bind::select(&lookup()?, None, listen_port, None)? {
            push(address, Some(name), "$.bind");
        }
        return Ok(result);
    };
    let fields = field.array(1..=bind::MAX_BIND_INTERFACES)?;
    let mut literals = Vec::new();
    let mut table = None;
    for field in &fields {
        match bind_declaration(field.text()?, listen_port).ok_or_else(|| field.invalid())? {
            BindDeclaration::Address(address) => {
                if literals.contains(&address) {
                    return Err(field.error("BAD_BIND_ADDRESSES"));
                }
                literals.push(address);
                push(address, None, &field.path);
            }
            BindDeclaration::Interface(name, port) => {
                if table.is_none() {
                    table = Some(lookup()?);
                }
                for (name, address) in bind::select(
                    table.as_ref().expect("loaded above"),
                    Some(name),
                    port,
                    None,
                )
                .map_err(|error| match error {
                    Error::Invalid(code) => field.error(code),
                    other => other,
                })? {
                    push(address, Some(name), &field.path);
                }
            }
        }
    }
    if result.addresses.len() > MAX_BIND_ADDRESSES {
        return Err(field.error("TOO_MANY_BIND_ADDRESSES"));
    }
    Ok(result)
}

fn permit_binds(
    expanded: &mut ExpandedBinds,
    mut check: impl FnMut(SocketAddr) -> Result<()>,
) -> Result<()> {
    let mut index = 0;
    while index < expanded.addresses.len() {
        let address = expanded.addresses[index];
        if check(address).is_err() {
            if !expanded.automatic {
                return Err(diagnostic("BIND_NOT_PERMITTED", &expanded.origins[index]));
            }
            eprintln!("BIND_NOT_PERMITTED: automatic bind excluded {address}");
            expanded.addresses.remove(index);
            expanded.interfaces.remove(index);
            expanded.origins.remove(index);
        } else {
            index += 1;
        }
    }
    if expanded.addresses.is_empty() {
        return Err(Error::Invalid("BIND_AUTO_EMPTY"));
    }
    Ok(())
}

/// Same declaration syntax as network packet ACLs, but scoped to this process's config.
pub(super) type LocalPacketAclSpec = PacketAclSpec;

/// The member-only DNS listener inside the owned business namespace.
///
/// Only a member daemon owns a namespace to answer from: the host entry rejects the
/// field before this point, and a one-shot member is refused here. The port must be
/// fixed and the address must be loopback inside that owned namespace.
fn dns_config(value: Option<Field<'_>>, daemon: bool) -> Result<Option<SocketAddr>> {
    let Some(field) = value else {
        return Ok(None);
    };
    field.keys(&["listen"])?;
    if !daemon {
        return Err(Error::Invalid("DNS_REQUIRES_MEMBER_DAEMON"));
    }
    let listen = field.child("listen");
    let address = listen.parse::<SocketAddr>()?;
    if address.port() == 0 || !address.ip().is_loopback() {
        return Err(listen.error("BAD_DNS_LISTEN"));
    }
    Ok(Some(address))
}

fn local_options(
    cfg: &Field<'_>,
    daemon: bool,
) -> Result<(Option<PathBuf>, Vec<LocalPacketAclSpec>)> {
    let admin_socket = cfg
        .optional("admin_socket")
        .map(|field| {
            if !daemon {
                return Err(field.invalid());
            }
            field.socket_path("UNSAFE_ADMIN_SOCKET")
        })
        .transpose()?;
    let mut specs = Vec::new();
    let mut ids = BTreeSet::new();
    if let Some(packet_acl) = cfg.optional("packet_acl") {
        for field in packet_acl.array(0..=bee_core::management::MAX_RULES)? {
            let spec: LocalPacketAclSpec =
                serde_json::from_value(field.value.clone()).map_err(|error| {
                    if network_config::unknown_field(&error.to_string()) {
                        field.error("UNKNOWN_MEMBER_CONFIG_FIELD")
                    } else {
                        field.error("BAD_PACKET_ACL_SPEC")
                    }
                })?;
            if !ids.insert(spec.rule) {
                return Err(field.error("DUPLICATE_MEMBER_PACKET_ACL_RULE"));
            }
            specs.push(spec);
        }
    }
    network_config::sort_packets(&mut specs);
    Ok((admin_socket, specs))
}

pub(super) type Bootstraps = Vec<(Ticket, Vec<SocketAddr>)>;

/// 审计目录位置的形状检查：路径本身就是最终位置，不接受需要再归一化的写法。
///
/// 直属父目录必须预先存在，它是否由服务 UID 拥有且无组/其他权限也由打开审计时的既有
/// 检查判定；这里不解析链接、不创建目录，也不改动任何权限。
fn audit_directory(field: &Field<'_>) -> Result<(PathBuf, OsString)> {
    let path = field.absolute_path()?;
    // `absolute_path` 已拒绝空串和 NUL，并要求以 `/` 开头。首段以外的空组件、`.` 和 `..`
    // 都意味着声明的不是最终目录，根路径也没有可用目录名。
    let text = field.text()?;
    if text
        .split('/')
        .skip(1)
        .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(field.invalid());
    }
    let name = path.file_name().ok_or_else(|| field.invalid())?;
    let parent = path.parent().ok_or_else(|| field.invalid())?;
    Ok((parent.to_path_buf(), name.to_os_string()))
}

pub(super) fn hot_options(
    value: &Value,
    node: &crate::Node,
    wall: u64,
    reload_bootstraps: bool,
) -> Result<(
    Vec<LocalPacketAclSpec>,
    connectivity::Config,
    Option<Bootstraps>,
)> {
    let cfg = Field {
        value,
        path: "$".into(),
    };
    let (_, acl) = local_options(&cfg, true)?;
    let binds = node.addresses()?;
    preflight_stun(&cfg.child("connectivity"), &binds)?;
    let connectivity = connectivity::Config::parse(value.get("connectivity"))?;
    let pins = if reload_bootstraps {
        let enrollment = node
            .enrollment
            .as_ref()
            .ok_or(Error::Invalid("MEMBERSHIP_NOT_ENABLED"))?;
        Some(bootstraps(
            &cfg,
            node.trust.network,
            node.id(),
            &enrollment.roots,
            &binds,
            wall,
        )?)
    } else {
        None
    };
    Ok((acl, connectivity, pins))
}

fn bootstraps(
    cfg: &Field<'_>,
    network: bee_core::NetworkId,
    local: bee_core::NodeId,
    roots: &[[u8; 32]],
    binds: &[SocketAddr],
    wall: u64,
) -> Result<Bootstraps> {
    let mut bootstraps = Vec::new();
    let mut bootstrap_ids = BTreeSet::new();
    let mut lab_endpoints = BTreeSet::new();
    for bootstrap in cfg.child("bootstraps").array(0..=4)? {
        bootstrap.keys(&["ticket_file", "endpoints"])?;
        let ticket_file = bootstrap.child("ticket_file");
        let ticket = ticket_file.ticket()?;
        let mut endpoints = Vec::new();
        for field in bootstrap
            .child("endpoints")
            .array(1..=MAX_NEIGHBOR_ENDPOINTS)?
        {
            let address = field.parse::<SocketAddr>()?;
            if !bee_core::transport::is_unicast_target(address) {
                return Err(field.error("BAD_OR_DUPLICATE_ENDPOINT"));
            }
            if binds.contains(&address) {
                return Err(Error::Invalid("SELF_ENDPOINT_HINT"));
            }
            if !lab_endpoints.insert(address) {
                return Err(field.error("BAD_OR_DUPLICATE_ENDPOINT"));
            }
            endpoints.push(address);
        }
        ticket.verify(network, roots, wall)?;
        let peer = node_id(&ticket.claims.subject);
        if peer == local {
            return Err(ticket_file.error("SELF_BOOTSTRAP_TICKET"));
        }
        if ticket.claims.revoked {
            return Err(ticket_file.error("INVALID_BOOTSTRAP_TICKET"));
        }
        if !bootstrap_ids.insert(peer) {
            return Err(ticket_file.error("BOOTSTRAP_ALREADY_CONFIGURED"));
        }
        bootstraps.push((ticket, endpoints));
    }
    Ok(bootstraps)
}

pub(super) struct Config {
    pub source: (PathBuf, Vec<u8>),
    pub identity: Identity,
    pub enrollment: enrollment::Config,
    pub alias: String,
    pub auto_claim: Option<crate::management::AutoClaimPolicy>,
    pub binds: Vec<SocketAddr>,
    pub family_preference: bind::FamilyPreference,
    pub interfaces: BTreeMap<String, bind::FamilyPreference>,
    /// Device provenance aligned with `binds`; IP literals have no device declaration.
    pub bind_interfaces: Vec<Option<String>>,
    pub path_policy: Option<CompiledPathPolicy>,
    pub governance: PolicyAuthority,
    pub limits: crate::Limits,
    pub access: std::sync::Arc<dyn TransportPolicy>,
    /// Proof that `access` came from this crate's own permit loader, so the member entry may
    /// recover the `HostPermit` it was built from.
    pub adoption: Option<crate::permit::Adoption>,
    pub directory: PathBuf,
    pub initialize: bool,
    pub initial: u64,
    pub duration: Option<Duration>,
    pub control_socket: Option<PathBuf>,
    pub admin_socket: Option<PathBuf>,
    pub admin_access: Option<super::control::AdminAccess>,
    pub authority: Option<(Identity, bool)>,
    /// 本机 keyed 管理写的审计日志开关；启动时读取，不从热重载更新。
    pub admin_audit: bool,
    /// 审计日志总段数（含活动段）；启动时读取，不从热重载更新。
    pub admin_audit_rotate_segments: Option<usize>,
    /// 审计日志目录的直属父目录与目录名；未声明时是 `/var/log/bee/management-audit`。
    /// 启动时读取，不从热重载更新。
    pub admin_audit_dir: Option<(PathBuf, OsString)>,
    pub packet_acl: Vec<LocalPacketAclSpec>,
    pub tcp: Option<transport::Config>,
    pub connectivity: connectivity::Config,
    pub statistics_mode: &'static str,
    pub statistics_endpoint: Option<String>,
    pub path_mode: ScheduleMode,
    pub aggregate: Option<AggregateConfig>,
    pub exposure_enabled: bool,
    pub management: crate::management::Config,
    /// Route advertisement declaration; absent keeps the whole feature off.
    pub routing: Option<crate::routing::Config>,
    #[allow(dead_code, reason = "解析与协议独立；运行时由调用方接入")]
    pub peering: Vec<PeeringMapping>,
    pub signer: Option<Identity>,
    pub bootstraps: Bootstraps,
    pub business: Option<(u32, u64)>,
    /// The guest control-plane listener, when the deployment declares one.
    ///
    /// A permit-less member may only name a loopback tuple: that listener is not authenticated
    /// until `guest_initial` succeeds, so an off-host address can only come from a permit that
    /// declares it (`Host::bind_native`). The runtime re-checks the same rule before binding.
    pub guest_bind: Option<SocketAddr>,
    /// The member-only DNS listener inside the owned business namespace, when declared.
    pub dns: Option<SocketAddr>,
}

impl Config {
    pub(super) fn load(
        path: &Path,
        permit_path: Option<&Path>,
        daemon: bool,
        host: bool,
    ) -> Result<Self> {
        Self::load_with_business(path, permit_path, daemon, host, None)
    }

    pub(super) fn load_with_business(
        path: &Path,
        permit_path: Option<&Path>,
        daemon: bool,
        host: bool,
        business_override: Option<(u32, u64)>,
    ) -> Result<Self> {
        let bytes = runtime::protected(path, MAX_CONFIG_BYTES)?;
        let value = parse_toml(&bytes)?;
        let cfg = Field {
            value: &value,
            path: "$".into(),
        };
        cfg.keys(&[
            "identity_file",
            "ticket_file",
            "roots",
            "state_dir",
            "alias",
            "auto_claim",
            "bind",
            "listen_port",
            "family_preference",
            "interfaces",
            "path_policy",
            "limits",
            "bootstraps",
            "business_pid",
            "business_inode",
            "initialize",
            "duration_seconds",
            "control_socket",
            "admin_socket",
            "admin_public_key",
            "admin_local_operator",
            "admin_authority",
            "admin_audit",
            "admin_audit_rotate_segments",
            "admin_audit_dir",
            "packet_acl",
            "exposure_enabled",
            "guest_bind",
            "dns",
            "tcp",
            "connectivity",
            "path_mode",
            "aggregate",
            "management",
            "statistics",
            "routing",
            "peering",
        ])?;
        if business_override.is_some()
            && (value.get("business_pid").is_some() || value.get("business_inode").is_some())
        {
            return Err(Error::Invalid("SUPERVISE_BUSINESS_FIELDS_FORBIDDEN"));
        }
        if host
            && [
                "business_pid",
                "business_inode",
                "duration_seconds",
                "guest_bind",
                "dns",
            ]
            .iter()
            .any(|field| value.get(field).is_some())
        {
            return Err(Error::Invalid("HOST_MEMBER_CONFIG_FORBIDDEN_FIELD"));
        }
        let native = permit_path.is_some();
        // 保留 TCP 在非原生入口、以及可选后端缺少 feature 时的明确拒绝。
        let tcp =
            transport::Config::parse(value.get("tcp"), native).map_err(|error| match error {
                Error::Invalid(
                    "BAD_SERVICE_CONFIG_OR_COMMAND" | "SERVICE_TCP_CONFIG_OR_CONTEXT",
                ) => {
                    let field = cfg.child("tcp");
                    tcp_fields(&field)
                        .err()
                        .unwrap_or_else(|| field.error("SERVICE_TCP_CONFIG_OR_CONTEXT"))
                }
                _ => error,
            })?;
        let connectivity = connectivity::Config::parse(value.get("connectivity")).map_err(
            |error| match error {
                Error::Invalid("BAD_CONNECTIVITY_CONFIG") => {
                    let field = cfg.child("connectivity");
                    connectivity_fields(&field)
                        .err()
                        .unwrap_or_else(|| field.error("BAD_CONNECTIVITY_CONFIG"))
                }
                _ => error,
            },
        )?;
        let (duration, control_socket) = if daemon {
            if let Some(field) = cfg.optional("duration_seconds") {
                return Err(field.invalid());
            }
            let path = cfg
                .child("control_socket")
                .socket_path("UNSAFE_CONTROL_SOCKET")?;
            (None, Some(path))
        } else {
            if let Some(field) = cfg.optional("control_socket") {
                return Err(field.invalid());
            }
            let field = cfg.child("duration_seconds");
            let seconds = field.number()?;
            if !(1..=900).contains(&seconds) {
                return Err(field.invalid());
            }
            (Some(Duration::from_secs(seconds)), None)
        };
        let (admin_socket, packet_acl) = local_options(&cfg, daemon)?;
        let admin_public = match (admin_socket.as_ref(), cfg.optional("admin_public_key")) {
            (Some(_), Some(field)) => {
                let public = field.decode::<32>()?;
                if public == [0; 32] {
                    return Err(field.invalid());
                }
                Some(public)
            }
            (Some(_), None) => return Err(cfg.child("admin_public_key").invalid()),
            (None, Some(field)) => return Err(field.invalid()),
            (None, None) => None,
        };
        let admin_local_operator = match cfg.optional("admin_local_operator") {
            Some(field) if admin_public.is_some() => field.flag()?,
            Some(field) => return Err(field.invalid()),
            None => false,
        };
        // 静态开关：只在启动时读取，不参与热重载；启用时才要求本地认证管理员。
        let admin_audit = match cfg.optional("admin_audit") {
            None => false,
            Some(field) => {
                let enabled = field.flag()?;
                if enabled && admin_public.is_none() {
                    return Err(Error::Invalid("ADMIN_AUDIT_REQUIRES_ADMIN_KEY"));
                }
                enabled
            }
        };
        // 段数只在启用审计时有效，且把活动段计入总段数；未声明时审计保持单文件。
        let admin_audit_rotate_segments = match cfg.optional("admin_audit_rotate_segments") {
            None => None,
            Some(field) => {
                if !admin_audit {
                    return Err(Error::Invalid("ADMIN_AUDIT_ROTATE_REQUIRES_AUDIT"));
                }
                let segments = usize::try_from(field.number()?).map_err(|_| field.invalid())?;
                if !(2..=super::audit::MAX_SEGMENTS).contains(&segments) {
                    return Err(field.invalid());
                }
                Some(segments)
            }
        };
        // 静态位置同样只在启用审计时可用，也不参与热重载。
        let admin_audit_dir = match cfg.optional("admin_audit_dir") {
            None => None,
            Some(field) => {
                if !admin_audit {
                    return Err(Error::Invalid("ADMIN_AUDIT_DIR_REQUIRES_AUDIT"));
                }
                Some(audit_directory(&field)?)
            }
        };
        // 路由广告只在显式声明后启用；缺省时不创建任何状态文件，也不改变节点行为。
        let routing = value
            .get("routing")
            .map(|_| routing_config(cfg.child("routing")))
            .transpose()?;
        let (statistics_mode, statistics_endpoint) = statistics_config(value.get("statistics"))?;
        let path_mode = parse_path_mode(value.get("path_mode"))?;
        let aggregate = parse_aggregate(value.get("aggregate"), path_mode)?;
        let exposure_enabled = cfg
            .optional("exposure_enabled")
            .map(|field| field.flag())
            .transpose()?
            .unwrap_or(false);
        let identity = identity::load(&cfg.child("identity_file").file_path()?)?;
        let ticket = cfg.child("ticket_file").ticket()?;
        let roots = cfg
            .child("roots")
            .array(1..=4)?
            .into_iter()
            .map(|field| field.decode::<32>())
            .collect::<Result<Vec<_>>>()?;
        let authority = cfg
            .optional("admin_authority")
            .map(|field| {
                field.keys(&["signer_file", "initialize"])?;
                if admin_public.is_none() {
                    return Err(field.invalid());
                }
                let signer = identity::load(&field.child("signer_file").file_path()?)?;
                if !roots.contains(&signer.public()) {
                    return Err(field.error("AUTHORITY_SIGNER_NOT_TRUSTED"));
                }
                let initialize = field
                    .optional("initialize")
                    .map(|value| value.flag())
                    .transpose()?
                    .unwrap_or(false);
                Ok((signer, initialize))
            })
            .transpose()?;
        let listen_port = listen_port(&cfg)?;
        let family_preference = family_preference(&cfg)?;
        let mut expanded = expand_binds(&cfg, listen_port, bind::discover)?;
        let (path_policy, governance) = path_policy_options(&value, identity.id())?;
        let limits = limits_config(value.get("limits"), &crate::Limits::default())?;
        let initialize = cfg.child("initialize").flag()?;
        let directory = cfg.child("state_dir").absolute_path()?;
        let initial = runtime::wall()?;
        let network = ticket.claims.network;
        let admin_access = admin_public.map(|public| super::control::AdminAccess {
            network,
            public,
            local_operator: admin_local_operator,
        });
        let local = identity.id();
        let (management, signer_file) = management_config(cfg.optional("management"), initialize)?;
        let auto_claim = auto_claim_config(cfg.optional("auto_claim"))?;
        let alias = alias_config(cfg.optional("alias"))?;
        let sequence_file = directory.join("member.sequence");
        // 原生授权与本机票据仍优先于创建状态；绑定入口会再次检查这些约束。
        let permit = permit_path
            .map(|path| crate::permit::load(path, network, local))
            .transpose()?;
        if let Some(permit) = &permit {
            permit.check()?;
            if permit.network_id() != network || permit.local_node_id() != local {
                return Err(Error::Invalid("NATIVE_IDENTITY_CONTEXT"));
            }
        }
        if ticket.claims.subject != identity.public() || ticket.claims.revoked {
            return Err(Error::Invalid("SELF_TICKET_MISMATCH"));
        }
        ticket.verify(network, &roots, initial)?;
        if let Some(permit) = &permit {
            permit_binds(&mut expanded, |address| {
                permit
                    .core()
                    .check_bind(bee_core::native::Protocol::Udp, address)
                    .map(|_| ())
            })?;
        } else {
            for (path, address) in expanded.origins.iter().zip(&expanded.addresses) {
                if !bee_core::transport::is_unicast_ip(address.ip()) {
                    return Err(diagnostic("BAD_BIND_ADDRESSES", path));
                }
            }
        }
        let interfaces = interface_policies(&cfg, &expanded.interfaces)?;
        let binds = expanded.addresses;
        let bind_interfaces = expanded.interfaces;
        preflight_stun(&cfg.child("connectivity"), &binds)?;
        // 实际打开 DHT 密钥会创建锁，只能由后端启动负责。这里仅校验路径格式。
        #[cfg(feature = "connectivity-dht")]
        if let Some(dht) = cfg.child("connectivity").optional("dht") {
            dht_seeds_path(&dht)?;
        }
        let signer = signer_file.map(|path| identity::load(&path)).transpose()?;
        let bootstraps = bootstraps(&cfg, network, local, &roots, &binds, initial)?;
        let peering = cfg
            .optional("peering")
            .map(|field| {
                let underlay = binds
                    .iter()
                    .chain(bootstraps.iter().flat_map(|(_, endpoints)| endpoints))
                    .map(SocketAddr::ip)
                    .chain(
                        permit
                            .iter()
                            .flat_map(|permit| permit.core().interfaces())
                            .flat_map(|interface| interface.addresses.iter().copied()),
                    );
                let mappings = peering_config(
                    field,
                    (network, local),
                    routing.as_ref(),
                    underlay,
                    permit.as_ref(),
                )?;
                if mappings.iter().any(|mapping| mapping.gateway.is_some()) && !ticket.claims.data {
                    return Err(Error::Invalid("PEERING_LOCAL_TICKET_DENIED"));
                }
                let mut gateway_count = 0;
                for gateway in mappings
                    .iter()
                    .filter_map(|mapping| mapping.gateway.as_ref())
                {
                    gateway_count += 1;
                    if gateway.endpoints.iter().any(|address| {
                        binds.contains(address)
                            || bootstraps
                                .iter()
                                .any(|(_, endpoints)| endpoints.contains(address))
                    }) {
                        return Err(Error::Invalid("PEERING_ENDPOINT_COLLISION"));
                    }
                }
                if gateway_count > limits.sessions.min(limits.handshakes) {
                    return Err(Error::Invalid("PEERING_HANDSHAKE_RESOURCE_LIMITED"));
                }
                Ok(mappings)
            })
            .transpose()?
            .unwrap_or_default();
        let business = if host {
            None
        } else if let Some((pid, inode)) = business_override {
            if pid == 0 || inode == 0 {
                return Err(Error::Invalid("SUPERVISE_BUSINESS_FACTS_INVALID"));
            }
            Some((pid, inode))
        } else {
            let pid = cfg.child("business_pid");
            let inode = cfg.child("business_inode");
            let process = u32::try_from(pid.number()?)
                .ok()
                .filter(|pid| *pid != 0)
                .ok_or_else(|| pid.invalid())?;
            let namespace = inode.number()?;
            if namespace == 0 {
                return Err(inode.invalid());
            }
            // 实际的 PID、inode 与命名空间所有权仍由 TUN 入口在使用时核对。
            Some((process, namespace))
        };
        let guest_bind = cfg
            .optional("guest_bind")
            .map(|field| {
                let address = field.parse::<SocketAddr>()?;
                if let Some(permit) = &permit {
                    if address.port() == 0 {
                        return Err(Error::Invalid("SERVICE_GUEST_PORT_ZERO"));
                    }
                    permit
                        .core()
                        .check_bind(bee_core::native::Protocol::Tcp, address)?;
                } else if !address.ip().is_loopback() {
                    // Without a permit nothing declares an off-host guest address, so the
                    // unauthenticated control plane stays on loopback.
                    return Err(field.error("BAD_GUEST_BIND"));
                }
                Ok(address)
            })
            .transpose()?;
        // A permit is both the policy and the handle native sockets are opened through; without
        // one the member runs the production direct policy over whatever the host allows.
        let (access, adoption): (std::sync::Arc<dyn TransportPolicy>, _) = match &permit {
            Some(permit) => (
                std::sync::Arc::new(permit.clone()),
                Some(crate::permit::loader_adoption()),
            ),
            None => (
                std::sync::Arc::new(DirectPolicy::new(policy_limits(limits.max_connections))?),
                None,
            ),
        };
        let dns = dns_config(cfg.optional("dns"), daemon)?;
        Ok(Self {
            alias,
            auto_claim,
            identity,
            enrollment: enrollment::Config {
                ticket,
                authorities: roots,
                sequence_file,
                management: management.clone(),
            },
            binds,
            family_preference,
            interfaces,
            bind_interfaces,
            path_policy,
            governance,
            limits,
            access,
            adoption,
            directory,
            initialize,
            initial,
            duration,
            control_socket,
            source: (path.to_path_buf(), bytes),
            admin_socket,
            admin_access,
            authority,
            admin_audit,
            admin_audit_rotate_segments,
            admin_audit_dir,
            packet_acl,
            tcp,
            connectivity,
            statistics_mode,
            statistics_endpoint: statistics_endpoint.map(str::to_owned),
            path_mode,
            aggregate,
            exposure_enabled,
            management,
            routing,
            peering,
            signer,
            bootstraps,
            business,
            guest_bind,
            dns,
        })
    }
}

#[cfg(test)]
mod routing_tests {
    use super::*;

    fn routing(value: serde_json::Value) -> Result<crate::routing::Config> {
        routing_config(Field {
            value: &value,
            path: "$.routing".into(),
        })
    }

    #[test]
    fn peering_prefixes_require_unique_canonical_unicast_and_separate_underlay() {
        let local_gateway = "01".repeat(32);
        let remote_gateway = "02".repeat(32);
        let remote_network = "04".repeat(32);
        let mapping = serde_json::json!([{
            "local_gateway": local_gateway, "remote_gateway": remote_gateway,
            "remote_network": remote_network, "export_prefixes": ["10.1.0.0/24"],
            "import_prefixes": ["10.2.0.0/24"],
        }]);
        let parse = |value: &Value| {
            peering_config(
                Field {
                    value,
                    path: "$.peering".into(),
                },
                ([3; 32], [5; 32]),
                None,
                ["192.0.2.10".parse().unwrap()],
                None,
            )
        };
        let accepted = parse(&mapping).unwrap();
        assert_eq!(accepted[0].local_gateway, [1; 32]);
        assert_eq!(accepted[0].remote, ([4; 32], [2; 32]));
        assert!(accepted[0].gateway.is_none());
        for prefix in [
            "10.2.0.1/24",
            "10.1.0.0/24",
            "192.0.2.0/24",
            "0.0.0.0/0",
            "255.255.255.255/32",
            "2001:db8::/64",
        ] {
            let mut bad = mapping.clone();
            bad[0]["import_prefixes"][0] = serde_json::json!(prefix);
            assert!(parse(&bad).is_err(), "{prefix}");
        }
        let mut bad = mapping;
        bad[0]["endpoints"] = serde_json::json!(["192.0.2.21:51820"]);
        assert!(parse(&bad).is_err());
    }

    #[test]
    fn routing_section_parses_and_stays_strict() {
        let valid = serde_json::json!({
            "interval_ms": 20_000,
            "accept_subnets": true,
            "accepted_groups": ["campus"],
            "blocked_prefixes": ["192.168.0.0/16"],
            "exit_node": "0101010101010101010101010101010101010101010101010101010101010101",
            "exit_allow_lan": true,
            "grants": [{
                "advertiser": "0202020202020202020202020202020202020202020202020202020202020202",
                "group": "campus",
                "prefix": "10.9.0.0/16",
            }],
            "publish": [{
                "prefix": "10.10.0.0/16",
                "group": "campus",
                "mode": "failover",
                "metric": 5,
                "masquerade": false,
                "ttl_secs": 60,
            }],
        });
        let parsed = routing(valid.clone()).unwrap();
        assert_eq!(parsed.interval_ms, 20_000);
        assert!(parsed.accept.accept_subnets);
        assert_eq!(parsed.grants.len(), 1);
        assert_eq!(parsed.publish.len(), 1);
        // 未知字段、非法前缀与矛盾组合都必须被拒。
        let mut unknown = valid.clone();
        unknown["unknown"] = serde_json::json!(1);
        assert!(routing(unknown).is_err());
        let mut bad_prefix = valid.clone();
        bad_prefix["publish"][0]["prefix"] = serde_json::json!("10.10.0.1/16");
        assert!(routing(bad_prefix).is_err());
        let mut duplicate = valid.clone();
        duplicate["publish"] = serde_json::json!([
            {"prefix": "10.10.0.0/16", "group": "campus", "mode": "failover"},
            {"prefix": "10.10.0.0/16", "group": "campus", "mode": "exclusive"},
        ]);
        assert!(routing(duplicate).is_err());
        let mut blocked = valid.clone();
        blocked["publish"][0]["prefix"] = serde_json::json!("192.168.1.0/24");
        assert!(routing(blocked).is_err());
        let mut bad_mode = valid;
        bad_mode["publish"][0]["mode"] = serde_json::json!("balanced");
        assert!(routing(bad_mode).is_err());
    }

    #[test]
    fn a_routing_patch_requires_a_restart_instead_of_being_ignored() {
        // `routing` 是已知字段，但不在热重载白名单里；patch 必须显式要求重启。
        let patch = serde_json::json!({"routing": {"accept_subnets": true}});
        assert!(matches!(
            crate::service::reload::flatten(&patch),
            Err(Error::Invalid("RESTART_REQUIRED"))
        ));
        // 白名单字段仍然可热重载，说明拒绝来自字段表而不是整个 patch 被拒。
        assert!(crate::service::reload::flatten(&serde_json::json!({"packet_acl": []})).is_ok());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supervised_business_facts_refuse_configured_fields() {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};

        let path = std::env::temp_dir().join(format!(
            "bee-supervised-config-{}-{}",
            std::process::id(),
            u64::from_be_bytes(bee_core::random().unwrap())
        ));
        for text in [
            "business_pid = 1\n",
            "business_inode = 1\n",
            "business_pid = 1\nbusiness_inode = 1\n",
        ] {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .unwrap();
            file.write_all(text.as_bytes()).unwrap();
            drop(file);
            let error = Config::load_with_business(&path, None, true, false, Some((1, 1)))
                .err()
                .unwrap();
            assert_eq!(error.to_string(), "SUPERVISE_BUSINESS_FIELDS_FORBIDDEN");
            let original = Config::load(&path, None, true, false).err().unwrap();
            assert_ne!(original.to_string(), "SUPERVISE_BUSINESS_FIELDS_FORBIDDEN");
            std::fs::remove_file(&path).unwrap();
        }
    }

    #[test]
    fn peer_policy_parsing_compiles_exact_constraints() {
        let parse =
            |value: &Value| path_policy_options(&serde_json::json!({"path_policy":value}), [0; 32]);
        assert!(
            path_policy_options(&serde_json::json!({}), [0; 32])
                .unwrap()
                .0
                .is_none()
        );
        for (route, expected) in [
            ("prefer_direct", RoutePolicy::PreferDirect),
            ("prefer_relay", RoutePolicy::PreferRelay),
            ("direct_only", RoutePolicy::DirectOnly),
            ("relay_only", RoutePolicy::RelayOnly),
        ] {
            for (family, constraint) in [
                ("any", PathFamily::Any),
                ("ipv4_only", PathFamily::Ipv4Only),
                ("ipv6_only", PathFamily::Ipv6Only),
            ] {
                let value = serde_json::json!({"rules":[{"peers":["01".repeat(32)],"route":route,"family":family}]});
                let (policy, governance) = parse(&value).unwrap();
                assert_eq!(governance, PolicyAuthority::Advisory);
                let (_, actual_route, actual_family) =
                    policy.as_ref().unwrap().rule_for(&[1; 32]).unwrap();
                assert_eq!((actual_route, actual_family), (expected, constraint));
            }
        }
        for (label, expected) in [
            ("off", PolicyAuthority::Off),
            ("advisory", PolicyAuthority::Advisory),
            ("guarded", PolicyAuthority::Guarded),
        ] {
            assert_eq!(
                parse(&serde_json::json!({"governance":label})).unwrap().1,
                expected
            );
        }
        let rule =
            serde_json::json!({"peers":["01".repeat(32)], "route":"prefer_direct", "family":"any"});
        for (value, code) in [
            (
                serde_json::json!({"governance":"auto"}),
                "BAD_PATH_GOVERNANCE",
            ),
            (
                serde_json::json!({"rules":[rule.clone(),rule.clone()]}),
                "DUPLICATE_POLICY_PEER",
            ),
            (
                serde_json::json!({"unknown":true}),
                "UNKNOWN_MEMBER_CONFIG_FIELD",
            ),
        ] {
            assert!(parse(&value).unwrap_err().to_string().contains(code));
        }
        for (key, bad, code) in [
            ("route", serde_json::json!("auto"), "BAD_PATH_ROUTE"),
            (
                "family",
                serde_json::json!("prefer_ipv4"),
                "BAD_PATH_FAMILY",
            ),
            ("peers", serde_json::json!([]), "BAD_PATH_PEERS"),
            (
                "peers",
                serde_json::json!(["00".repeat(32)]),
                "SELF_POLICY_PEER",
            ),
            ("peers", serde_json::json!(["x"]), "BAD_PATH_PEER"),
        ] {
            let mut invalid = rule.clone();
            invalid[key] = bad;
            assert!(
                parse(&serde_json::json!({"rules":[invalid]}))
                    .unwrap_err()
                    .to_string()
                    .contains(code)
            );
        }
        let peers: Vec<String> = (1u8..=129).map(|n| format!("{n:02x}").repeat(32)).collect();
        let mut oversized = rule;
        oversized["peers"] = serde_json::json!(peers);
        assert!(
            parse(&serde_json::json!({"rules":[oversized]}))
                .unwrap_err()
                .to_string()
                .contains("TOO_MANY_PATH_PEERS")
        );
    }

    fn table() -> bind::Interfaces {
        [
            ("v4", &["10.0.0.2"][..]),
            (
                "dual",
                &["fd20:1::5", "10.0.0.3", "10.0.0.1", "10.0.0.3", "fe80::1"][..],
            ),
            ("empty", &["::1"][..]),
        ]
        .into_iter()
        .map(|(name, ips)| {
            (
                name.to_owned(),
                bind::Interface {
                    flags: libc::IFF_UP as u32,
                    hardware_type: libc::ARPHRD_ETHER,
                    kind: None,
                    addresses: ips
                        .iter()
                        .map(|ip| bind::Address {
                            ip: ip.parse().unwrap(),
                            flags: 0,
                        })
                        .collect(),
                },
            )
        })
        .collect()
    }

    fn expand(value: &Value) -> Result<ExpandedBinds> {
        let cfg = Field {
            value,
            path: "$".into(),
        };
        expand_binds(&cfg, listen_port(&cfg)?, || Ok(table()))
    }

    #[test]
    fn interfaces_expand_stably_and_reject_empty_or_missing() {
        assert_eq!(
            expand(&serde_json::json!({"bind":["v4"]}))
                .unwrap()
                .addresses,
            vec!["10.0.0.2:51830".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            expand(&serde_json::json!({"listen_port":42,"bind":["v4"]}))
                .unwrap()
                .addresses,
            vec!["10.0.0.2:42".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            expand(&serde_json::json!({"bind":["dual:42"]}))
                .unwrap()
                .addresses,
            vec![
                "10.0.0.1:42".parse::<SocketAddr>().unwrap(),
                "10.0.0.3:42".parse().unwrap(),
                "[fd20:1::5]:42".parse().unwrap()
            ]
        );
        for (name, code) in [
            ("empty", "BIND_INTERFACE_EMPTY"),
            ("missing", "BIND_INTERFACE_NOT_FOUND"),
        ] {
            assert!(
                expand(&serde_json::json!({"bind":[name]}))
                    .unwrap_err()
                    .to_string()
                    .contains(code)
            );
        }
        for entries in [
            serde_json::json!(["10.0.0.1:42", "dual:42"]),
            serde_json::json!(["dual:42", "10.0.0.1:42"]),
        ] {
            let expanded = expand(&serde_json::json!({"bind":entries})).unwrap();
            assert_eq!(expanded.addresses.len(), 3);
            assert!(
                expanded
                    .interfaces
                    .iter()
                    .all(|name| name.as_deref() == Some("dual"))
            );
        }
        for entries in [
            serde_json::json!([]),
            serde_json::json!(["v4", "v4", "v4", "v4", "v4"]),
            serde_json::json!(["10.0.0.1:42", "10.0.0.1:42"]),
        ] {
            assert!(expand(&serde_json::json!({"bind":entries})).is_err());
        }
        for invalid in [
            ":42",
            "a:0",
            "a/b:42",
            "abcdefghijklmnop:42",
            "eth0:65536",
            "10.0.0.1",
            "fd00::1",
        ] {
            assert!(
                expand(&serde_json::json!({"bind":[invalid]})).is_err(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn auto_bind_and_permit_filter_keep_device_provenance() {
        let mut expanded = expand(&serde_json::json!({})).unwrap();
        permit_binds(&mut expanded, |address| {
            if address.is_ipv4() {
                Ok(())
            } else {
                Err(Error::Invalid("NATIVE_BIND"))
            }
        })
        .unwrap();
        assert_eq!(
            expanded.addresses,
            vec![
                "10.0.0.1:51830".parse::<SocketAddr>().unwrap(),
                "10.0.0.3:51830".parse().unwrap(),
                "10.0.0.2:51830".parse().unwrap()
            ]
        );
        assert_eq!(
            expanded.interfaces,
            vec![Some("dual".into()), Some("dual".into()), Some("v4".into())]
        );
        assert!(matches!(
            permit_binds(&mut expanded, |_| Err(Error::Invalid("NATIVE_BIND"))),
            Err(Error::Invalid("BIND_AUTO_EMPTY"))
        ));
        let mut explicit = expand(&serde_json::json!({"bind":["v4"]})).unwrap();
        assert!(
            permit_binds(&mut explicit, |_| Err(Error::Invalid("NATIVE_BIND")))
                .unwrap_err()
                .to_string()
                .contains("BIND_NOT_PERMITTED: $.bind[0]")
        );
    }

    #[test]
    fn listening_and_interface_preferences_are_strict() {
        for port in [
            serde_json::json!(0),
            serde_json::json!(65536),
            serde_json::json!(-1),
            serde_json::json!("42"),
            serde_json::json!(1.5),
        ] {
            assert!(
                expand(&serde_json::json!({"listen_port":port}))
                    .unwrap_err()
                    .to_string()
                    .contains("BAD_LISTEN_PORT")
            );
        }
        for (text, expected) in [
            ("auto", bind::FamilyPreference::Auto),
            ("prefer_ipv4", bind::FamilyPreference::PreferIpv4),
            ("prefer_ipv6", bind::FamilyPreference::PreferIpv6),
        ] {
            let value = serde_json::json!({"family_preference":text, "interfaces":{"dual":text}});
            let cfg = Field {
                value: &value,
                path: "$".into(),
            };
            assert_eq!(family_preference(&cfg).unwrap(), expected);
            assert_eq!(
                interface_policies(&cfg, &[Some("dual".into())]).unwrap()["dual"],
                expected
            );
        }
        for bad in [
            serde_json::json!("ipv4"),
            serde_json::json!(42),
            serde_json::json!(null),
        ] {
            let value = serde_json::json!({"family_preference":bad, "interfaces":{"dual":bad}});
            let cfg = Field {
                value: &value,
                path: "$".into(),
            };
            assert!(
                family_preference(&cfg)
                    .unwrap_err()
                    .to_string()
                    .contains("BAD_FAMILY_PREFERENCE")
            );
            assert!(
                interface_policies(&cfg, &[Some("dual".into())])
                    .unwrap_err()
                    .to_string()
                    .contains("BAD_INTERFACE_POLICY")
            );
        }
        for (value, code) in [
            (
                serde_json::json!({"interfaces":{"missing":"auto"}}),
                "UNUSED_INTERFACE_POLICY",
            ),
            (
                serde_json::json!({"interfaces":{"a":"auto","b":"auto","c":"auto","d":"auto","e":"auto"}}),
                "BAD_INTERFACE_POLICY",
            ),
            (serde_json::json!({"interfaces":[]}), "BAD_INTERFACE_POLICY"),
        ] {
            assert!(
                interface_policies(
                    &Field {
                        value: &value,
                        path: "$".into()
                    },
                    &[None]
                )
                .unwrap_err()
                .to_string()
                .contains(code)
            );
        }
    }

    #[test]
    fn auto_claim_is_field_validated() {
        let parse = |value: &Value| {
            auto_claim_config(Some(Field {
                value,
                path: "$.auto_claim".into(),
            }))
        };
        assert_eq!(
            parse(&serde_json::json!({})).unwrap(),
            Some(crate::management::AutoClaimPolicy::default())
        );
        let policy = parse(&serde_json::json!({"enabled":false,"strict_preferred":true,"prefer_v4":"10.20.0.5","prefer_v6":"fd20:1::5"})).unwrap().unwrap();
        assert!(!policy.enabled && policy.strict_preferred);
        assert_eq!(policy.prefer_v4, Some("10.20.0.5".parse().unwrap()));
        assert_eq!(policy.prefer_v6, Some("fd20:1::5".parse().unwrap()));
        for (value, field) in [
            (serde_json::json!({"prefer_v4":"::1"}), "prefer_v4"),
            (serde_json::json!({"prefer_v4":"0.0.0.0"}), "prefer_v4"),
            (serde_json::json!({"prefer_v6":"::"}), "prefer_v6"),
            (serde_json::json!({"prefer_v6":"10.0.0.1"}), "prefer_v6"),
            (serde_json::json!({"unknown":true}), "unknown"),
        ] {
            assert!(
                parse(&value)
                    .unwrap_err()
                    .to_string()
                    .contains(&format!("$.auto_claim.{field}"))
            );
        }
    }

    #[test]
    fn member_alias_has_a_bounded_ascii_name_and_default() {
        assert_eq!(alias_config(None).unwrap(), "bee");
        for name in ["home", "A_1-x.y"] {
            let value = serde_json::json!(name);
            assert_eq!(
                alias_config(Some(Field {
                    value: &value,
                    path: "$.alias".into()
                }))
                .unwrap(),
                name
            );
        }
        for name in [
            "".to_owned(),
            "é".to_owned(),
            "a b".to_owned(),
            "x".repeat(129),
        ] {
            let value = serde_json::json!(name);
            let error = alias_config(Some(Field {
                value: &value,
                path: "$.alias".into(),
            }))
            .unwrap_err();
            assert!(error.to_string().contains("$.alias"));
        }
    }

    #[test]
    fn local_admin_socket_has_the_same_path_constraints_as_control_socket() {
        let options = |value: &Value, daemon| {
            local_options(
                &Field {
                    value,
                    path: "$".into(),
                },
                daemon,
            )
        };
        assert_eq!(
            options(&serde_json::json!({}), true).unwrap(),
            (None, vec![])
        );
        let valid = serde_json::json!({ "admin_socket": "/run/bee/home/admin.sock" });
        assert_eq!(
            options(&valid, true).unwrap().0,
            Some(PathBuf::from("/run/bee/home/admin.sock"))
        );
        assert!(options(&valid, false).is_err());
        for path in ["", "/", "relative.sock", "/admin\0.sock"] {
            let value = serde_json::json!(path);
            let field = Field {
                value: &value,
                path: "$".into(),
            };
            assert!(matches!(
                field.socket_path("UNSAFE_CONTROL_SOCKET"),
                Err(Error::Invalid("UNSAFE_CONTROL_SOCKET"))
            ));
            assert!(matches!(
                options(&serde_json::json!({"admin_socket": path}), true),
                Err(Error::Invalid("UNSAFE_ADMIN_SOCKET"))
            ));
        }
    }

    #[test]
    fn local_packet_acls_are_strict_sorted_and_do_not_need_connectivity_features() {
        let text = |id: u8, priority: u32| {
            format!(
                "[[packet_acl]]\nrule = '{}'\npriority = {priority}\nsrc = 'any'\ndst = '10.0.0.0/8'\nproto = 'udp'\ndst_ports = '8000-8100'\neffect = 'deny'\n",
                format!("{id:02x}").repeat(16),
            )
        };
        let parse = |text: &str| {
            let value = parse_toml(text.as_bytes())?;
            local_options(
                &Field {
                    value: &value,
                    path: "$".into(),
                },
                true,
            )
            .map(|(_, rules)| rules)
        };
        let valid = text(1, 2) + &text(2, 1);
        let specs = parse(&valid).unwrap();
        assert_eq!(specs[0].rule, [2; 16]);
        assert_eq!(specs[0].dst_ports.unwrap().last(), 8100);
        assert_eq!(specs[0].valid_until, bee_core::management::PERMANENT);
        for (invalid, expected) in [
            (
                valid.clone() + "device = '/hidden'\n",
                "UNKNOWN_MEMBER_CONFIG_FIELD: $.packet_acl[1]",
            ),
            (
                valid.clone() + "priority = 3\n",
                "DUPLICATE_MEMBER_CONFIG_KEY",
            ),
            (
                valid.clone() + &text(1, 3),
                "DUPLICATE_MEMBER_PACKET_ACL_RULE",
            ),
            (
                valid.replace("'10.0.0.0/8'", "'10.0.0.1/8'"),
                "BAD_PACKET_ACL_SPEC",
            ),
            (valid.replace("'udp'", "'any'"), "BAD_PACKET_ACL_SPEC"),
            (
                "admin_socket='/a'\nadmin_socket='/b'\n".into(),
                "DUPLICATE_MEMBER_CONFIG_KEY",
            ),
        ] {
            let error = parse(&invalid).unwrap_err().to_string();
            assert!(
                error.contains(expected) && !error.contains("hidden"),
                "{error}"
            );
        }
    }

    #[test]
    fn tcp_diagnostics_accept_the_scheduled_open_key_before_reporting_an_invalid_endpoint() {
        let value = serde_json::json!({
            "listen": [],
            "dial": [{
                "peer": "11".repeat(32),
                "source": "127.0.0.1:1",
                "endpoint": "invalid",
                "simultaneous_open_at": 1234,
            }],
        });
        let error = tcp_fields(&Field {
            value: &value,
            path: "$.tcp".into(),
        })
        .unwrap_err()
        .to_string();
        assert!(error.ends_with("$.tcp.dial[0].endpoint"), "{error}");
        assert!(!error.contains("UNKNOWN_MEMBER_CONFIG_FIELD"), "{error}");
    }

    #[cfg(feature = "connectivity-mapping")]
    #[test]
    fn mapping_gateway_diagnostics_do_not_report_a_known_field_as_unknown() {
        let value = serde_json::json!({"mapping":{"gateway":"auto","interface":7}});
        let field = Field {
            value: &value,
            path: "$.connectivity".into(),
        };
        let error = connectivity_fields(&field).unwrap_err().to_string();
        assert!(
            error.ends_with("$.connectivity.mapping.interface"),
            "{error}"
        );
        assert!(!error.contains("UNKNOWN_MEMBER_CONFIG_FIELD"), "{error}");
    }

    #[test]
    fn toml_rejects_json_duplicate_conflicts_and_nonfinite_values() {
        for (bytes, expected) in [
            (
                &br#"{"state_dir":"/var/lib/bee"}"#[..],
                "BAD_MEMBER_CONFIG_TOML",
            ),
            (
                &b"state_dir = '/var/lib/bee'\nstate_dir = '/var/lib/bee-alt'\n"[..],
                "DUPLICATE_MEMBER_CONFIG_KEY",
            ),
            (
                &b"[connectivity]\na = 1\n[connectivity]\nb = 2\n"[..],
                "DUPLICATE_MEMBER_CONFIG_KEY",
            ),
            (&b"bind = [nan]\n"[..], "BAD_MEMBER_CONFIG_TOML"),
            (&[0xff][..], "BAD_MEMBER_CONFIG_TOML"),
        ] {
            let error = parse_toml(bytes).unwrap_err().to_string();
            assert!(error.contains(expected), "{error}");
        }
        let value = parse_toml(b"[[bootstraps]]\nendpoints = ['127.0.0.1:1']\n").unwrap();
        assert_eq!(value["bootstraps"][0]["endpoints"][0], "127.0.0.1:1");
    }

    #[test]
    fn limit_fields_keep_their_own_meaning_and_bounds() {
        let base = crate::Limits::default();
        // Both spellings are real controls with independent ceilings.
        let declared = limits_config(
            Some(&serde_json::json!({"neighbors": 8, "max_connections": 4096})),
            &base,
        )
        .unwrap();
        assert_eq!(declared.neighbors, 8);
        assert_eq!(declared.max_connections, 4096);
        // The transport policy built for a permit-less member receives that same ceiling.
        assert_eq!(
            policy_limits(declared.max_connections).max_connections,
            4096
        );
        // A declaration that names only the connection bound leaves the neighbor table alone.
        let connections =
            limits_config(Some(&serde_json::json!({"max_connections": 1})), &base).unwrap();
        assert_eq!(connections.neighbors, base.neighbors);
        assert_eq!(connections.max_connections, 1);
        // Each field is refused above its own ceiling, in the one validator that owns both.
        for invalid in [
            serde_json::json!({ "neighbors": 65 }),
            serde_json::json!({ "neighbors": 0 }),
            serde_json::json!({ "max_connections": 4097 }),
            serde_json::json!({ "max_connections": 0 }),
        ] {
            assert!(
                matches!(
                    limits_config(Some(&invalid), &base),
                    Err(Error::Invalid("BAD_RESOURCE_LIMITS"))
                ),
                "{invalid}"
            );
        }
    }

    #[cfg(feature = "connectivity-dht")]
    #[test]
    fn toml_dht_accepts_symmetric_peers_and_strict_read_only_flags() {
        let check = |bootstrap: &str, options: &str| {
            let text = format!(
                "[connectivity.dht]\nsecret_file = '/tmp/discovery'\nbootstrap = {bootstrap}\n{options}"
            );
            let value = parse_toml(text.as_bytes())?;
            let connectivity = Field {
                value: &value["connectivity"],
                path: "$.connectivity".into(),
            };
            connectivity_fields(&connectivity)?;
            connectivity::Config::parse(Some(connectivity.value))?;
            Ok::<(), Error>(())
        };
        check("[]", "").unwrap();
        check(
            "[]",
            "read_only = false\nlisten_port = 6881\npublic_ip = '127.0.0.1'",
        )
        .unwrap();
        check("['127.0.0.1:6881']", "read_only = true").unwrap();
        assert!(check("[]", "read_only = true").is_err());
        for options in ["role = 'client'", "role = 'server'"] {
            let error = check("['127.0.0.1:6881']", options)
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("UNKNOWN_MEMBER_CONFIG_FIELD: $.connectivity.dht.role"),
                "{error}"
            );
        }
        for options in ["read_only = 'true'", "read_only = 1", "read_only = []"] {
            let error = check("['127.0.0.1:6881']", options)
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("BAD_SERVICE_CONFIG_OR_COMMAND: $.connectivity.dht.read_only"),
                "{error}"
            );
        }
        let error = check("[]", "read_only = true\nread_only = false")
            .unwrap_err()
            .to_string();
        assert!(error.contains("DUPLICATE_MEMBER_CONFIG_KEY"), "{error}");
    }

    // 只校验 DHT 路径形状：不建 Node、不联网、不建 TUN，也不读取任何真实文件。
    #[test]
    #[cfg(feature = "connectivity-dht")]
    fn dht_seeds_file_is_optional_and_absolute() {
        let check = |dht: Value| {
            dht_seeds_path(&Field {
                value: &dht,
                path: "$.connectivity.dht".into(),
            })
        };

        // 未声明 seeds_file 时保持旧行为。
        assert!(check(serde_json::json!({"secret_file": "/var/lib/mesh/dht-secret"})).is_ok());
        assert!(
            check(serde_json::json!({
                "secret_file": "/var/lib/mesh/dht-secret",
                "seeds_file": "/var/lib/mesh/dht-seeds",
            }))
            .is_ok()
        );
        assert!(
            check(serde_json::json!({
                "secret_file": "/var/lib/mesh/dht-secret",
                "seeds_file": "dht-seeds",
            }))
            .is_err()
        );
    }
    #[test]
    fn management_restore_is_independent_of_fresh_member_initialization() {
        struct Temp(PathBuf);
        impl Drop for Temp {
            fn drop(&mut self) {
                std::fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let path = std::env::temp_dir().join(format!(
            "bee-managed-config-{}-{}",
            std::process::id(),
            u64::from_be_bytes(bee_core::random().unwrap())
        ));
        crate::service::fixture::create(&path, 2).unwrap();
        let temp = Temp(path);
        let public: Value =
            serde_json::from_slice(&std::fs::read(temp.0.join("public.json")).unwrap()).unwrap();
        let member = &public["members"][0];
        let value = &member["management"];
        let (management, _) = management_config(
            Some(Field {
                value,
                path: "$.management".into(),
            }),
            true,
        )
        .unwrap();
        assert!(!management.initialize);
        let authority = Field {
            value: &public["roots"][0],
            path: "$.roots[0]".into(),
        }
        .decode()
        .unwrap();
        let bind = |management, name: &str| {
            crate::Node::bind_member(
                identity::load(Path::new(member["identity_file"].as_str().unwrap())).unwrap(),
                enrollment::Config {
                    ticket: Ticket::decode(
                        &std::fs::read(member["ticket_file"].as_str().unwrap()).unwrap(),
                    )
                    .unwrap(),
                    authorities: vec![authority],
                    sequence_file: temp.0.join(name),
                    management,
                },
                &["127.0.0.1:0".parse().unwrap()],
                crate::Limits::default(),
                runtime::wall().unwrap(),
                0,
            )
        };
        let node = bind(management.clone(), "fresh.sequence").unwrap();
        assert!(node.management_ready());
        assert_eq!(
            node.management_state().unwrap().root(),
            management.governance_public
        );
        drop(node);
        let missing = crate::management::Config {
            state_file: temp.0.join("missing.state"),
            ..management
        };
        assert!(matches!(
            bind(missing, "other.sequence"),
            Err(Error::Invalid("MANAGEMENT_STATE_REQUIRED"))
        ));
        assert!(matches!(
            management_config(None, true),
            Err(Error::Invalid("MANAGEMENT_REQUIRED"))
        ));
    }
}
