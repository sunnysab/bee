//! 成员配置的无写入预检。控制命令继续使用自己的校验入口。
use super::{connectivity, runtime, transport};
#[cfg(feature = "connectivity-mapping")]
use crate::MAX_BIND_ADDRESSES;
use crate::egress::EgressConfig;
use crate::{MAX_NEIGHBOR_ENDPOINTS, bind, bind_plan, enrollment, fs::read_protected as protected};
use bee_core::RpcFailure;
use bee_core::{
    DecodeError, Error, NetworkId, NodeId, Result,
    identity::{Identity, node_id},
    membership::{TICKET_LEN, Ticket},
    network_config::{PacketAclSpec, sort_packets},
    path_policy::{
        CompiledPathPolicy, PathFamily, PathPolicy, PathRule, PolicyAuthority, RoutePolicy,
    },
    policy::{DirectPolicy, TransportPolicy},
};
use bee_local_config::identity;
use bee_local_config::network_config;
use bee_local_config::toml_config::{ConfigValue, deserialize_value_text};
use bee_path::manager::{AggregateConfig, FlowKey, Manager, ScheduleMode};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
};
use toml_edit::DocumentMut;

pub(super) const MAX_CONFIG_BYTES: usize = 64 * 1024;

// Keep the established display text while retaining the location and reason as structured data.
#[derive(thiserror::Error)]
#[error("{legacy_code}: {path}")]
pub(super) struct MemberDiagnostic {
    pub path: String,
    pub reason: &'static str,
    legacy_code: &'static str,
}

impl std::fmt::Debug for MemberDiagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemberDiagnostic")
            .field("path", &self.path)
            .field("reason", &self.reason)
            .field("legacy_code", &self.legacy_code)
            .finish()
    }
}

fn diagnostic_with_reason(code: &'static str, location: &str, reason: &'static str) -> Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        MemberDiagnostic {
            path: location.to_owned(),
            reason,
            legacy_code: code,
        },
    )
    .into()
}

fn diagnostic(code: &'static str, location: &str) -> Error {
    diagnostic_with_reason(code, location, "configuration validation failed")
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

fn parse_toml(bytes: &[u8]) -> Result<(DocumentMut, ConfigValue)> {
    let bad = || diagnostic_with_reason("BAD_MEMBER_CONFIG_TOML", "$", "invalid TOML document");
    let text = std::str::from_utf8(bytes).map_err(|_| bad())?;
    let document = text.parse::<DocumentMut>().map_err(|error| {
        if error.message().contains("duplicate key") {
            // 只报告文档根路径，避免原始诊断泄露配置值。
            diagnostic_with_reason("DUPLICATE_MEMBER_CONFIG_KEY", "$", "duplicate key")
        } else {
            bad()
        }
    })?;
    let value = ConfigValue::from_document(&document).map_err(|_| bad())?;
    Ok((document, value))
}

pub(super) struct Source {
    pub path: PathBuf,
    pub bytes: Vec<u8>,
    pub document: DocumentMut,
    pub value: ConfigValue,
}

impl Source {
    /// 从受保护的配置文件读取有界输入，再保留原始内容供热重载使用。
    fn load(path: &Path) -> Result<Self> {
        Self::parse(path.to_path_buf(), protected(path, MAX_CONFIG_BYTES)?)
    }

    pub(super) fn parse(path: PathBuf, bytes: Vec<u8>) -> Result<Self> {
        let (document, value) = parse_toml(&bytes)?;
        Ok(Self {
            path,
            bytes,
            document,
            value,
        })
    }
}

struct Field<'a> {
    value: &'a ConfigValue,
    path: String,
}
impl<'a> Field<'a> {
    fn child(&self, key: &str) -> Self {
        Self {
            value: self.value.get(key).unwrap_or(&ConfigValue::Null),
            path: key_path(&self.path, key),
        }
    }
    fn optional(&self, key: &str) -> Option<Self> {
        self.value.get(key).map(|value| Self {
            value,
            path: key_path(&self.path, key),
        })
    }
    fn error(&self, code: &'static str) -> Error {
        diagnostic(code, &self.path)
    }
    fn invalid(&self) -> Error {
        diagnostic_with_reason(
            "BAD_SERVICE_CONFIG_OR_COMMAND",
            &self.path,
            "invalid or missing value",
        )
    }
    fn keys(&self, allowed: &[&str]) -> Result<()> {
        let object = self.value.as_object().ok_or_else(|| self.invalid())?;
        if let Some(key) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
            return Err(diagnostic_with_reason(
                "UNKNOWN_MEMBER_CONFIG_FIELD",
                &key_path(&self.path, key),
                "unknown field",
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
    fn backend(&self) -> Result<crate::dco::Preference> {
        crate::dco::Preference::parse(self.value).ok_or_else(|| self.invalid())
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
        let bytes = protected(&self.file_path()?, TICKET_LEN)?;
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
    parse_stun(connectivity)?;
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

enum StunSource<'a> {
    Automatic,
    Socket(usize, Field<'a>),
    Interface(&'a str, Field<'a>),
}

struct StunEntry<'a> {
    entry: Field<'a>,
    server_field: Field<'a>,
    server: SocketAddr,
    source: StunSource<'a>,
}

fn parse_stun<'a>(connectivity: &Field<'a>) -> Result<Vec<StunEntry<'a>>> {
    let mut entries = Vec::new();
    if let Some(stun) = connectivity.optional("stun") {
        for entry in stun.array(0..=8)? {
            entry.keys(&["socket", "interface", "server"])?;
            let source = match (entry.optional("socket"), entry.optional("interface")) {
                (Some(socket), None) => {
                    let index = usize::try_from(socket.number()?).map_err(|_| socket.invalid())?;
                    StunSource::Socket(index, socket)
                }
                (None, Some(interface)) => StunSource::Interface(interface.text()?, interface),
                (None, None) => StunSource::Automatic,
                _ => return Err(entry.invalid()),
            };
            let server_field = entry.child("server");
            let server = server_field.parse()?;
            entries.push(StunEntry {
                entry,
                server_field,
                server,
                source,
            });
        }
    }
    Ok(entries)
}

pub(super) fn resolve_stun(
    value: Option<&ConfigValue>,
    binds: &[SocketAddr],
    interfaces: &[Option<String>],
) -> Result<Vec<(usize, SocketAddr)>> {
    let empty = ConfigValue::Null;
    preflight_stun(
        &Field {
            value: value.unwrap_or(&empty),
            path: "$.connectivity".into(),
        },
        binds,
        interfaces,
    )
}

fn preflight_stun(
    connectivity: &Field<'_>,
    binds: &[SocketAddr],
    interfaces: &[Option<String>],
) -> Result<Vec<(usize, SocketAddr)>> {
    resolve_stun_entries(parse_stun(connectivity)?, binds, interfaces)
}

fn resolve_stun_entries(
    entries: Vec<StunEntry<'_>>,
    binds: &[SocketAddr],
    interfaces: &[Option<String>],
) -> Result<Vec<(usize, SocketAddr)>> {
    let physical = if entries
        .iter()
        .any(|entry| matches!(entry.source, StunSource::Automatic))
    {
        bind::discover()?
    } else {
        Vec::new()
    };
    resolve_stun_with_interfaces(entries, binds, interfaces, &physical)
}

fn resolve_stun_with_interfaces(
    entries: Vec<StunEntry<'_>>,
    binds: &[SocketAddr],
    interfaces: &[Option<String>],
    physical: &[bee_interface::InterfaceInfo],
) -> Result<Vec<(usize, SocketAddr)>> {
    let mut pairs = Vec::new();
    if interfaces.len() != binds.len() {
        return Err(diagnostic(
            "BAD_SERVICE_CONFIG_OR_COMMAND",
            "$.connectivity",
        ));
    }
    for StunEntry {
        entry,
        server_field: field,
        server,
        source,
    } in entries
    {
        let indices: Vec<usize> = match source {
            StunSource::Automatic => binds
                .iter()
                .zip(interfaces)
                .enumerate()
                .filter(|(_, (local, name))| {
                    if local.is_ipv6() != server.is_ipv6() || local.ip().is_unspecified() {
                        return false;
                    }
                    let mut owners = physical.iter().filter(|interface| {
                        interface
                            .addresses
                            .iter()
                            .any(|address| address.ip == local.ip())
                    });
                    let Some(owner) = owners.next() else {
                        return false;
                    };
                    owners.next().is_none()
                        && name.as_ref().is_none_or(|name| name == &owner.name)
                        && owner.up
                        && matches!(
                            owner.kind,
                            bee_interface::InterfaceKind::Wired
                                | bee_interface::InterfaceKind::Wireless
                        )
                })
                .map(|(index, _)| index)
                .collect(),
            StunSource::Socket(index, socket) => {
                let local = binds.get(index).ok_or_else(|| socket.invalid())?;
                if local.is_ipv6() != server.is_ipv6() {
                    return Err(field.invalid());
                }
                vec![index]
            }
            StunSource::Interface(name, interface) => {
                if !interfaces
                    .iter()
                    .any(|source| source.as_deref() == Some(name))
                {
                    return Err(interface.error("STUN_INTERFACE_NOT_BOUND"));
                }
                let matched: Vec<_> = binds
                    .iter()
                    .zip(interfaces)
                    .enumerate()
                    .filter(|(_, (local, source))| {
                        source.as_deref() == Some(name) && local.is_ipv6() == server.is_ipv6()
                    })
                    .map(|(index, _)| index)
                    .collect();
                if matched.is_empty() {
                    return Err(interface.error("STUN_INTERFACE_NO_FAMILY"));
                }
                matched
            }
        };
        for index in indices {
            let pair = (index, server);
            if pairs.contains(&pair) || pairs.len() == 8 {
                return Err(entry.invalid());
            }
            pairs.push(pair);
        }
    }
    Ok(pairs)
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

pub(super) fn limits_config(
    value: Option<&ConfigValue>,
    base: &crate::Limits,
) -> Result<crate::Limits> {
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

pub(super) fn parse_egress(value: Option<&ConfigValue>) -> Result<Option<EgressConfig>> {
    let Some(value) = value else {
        return Ok(None);
    };
    let field = Field {
        value,
        path: "$.egress".into(),
    };
    field.keys(&["limit_bps", "relay_limit_bps"])?;
    let limit_field = field
        .optional("limit_bps")
        .ok_or_else(|| field.error("BAD_EGRESS_LIMIT"))?;
    let limit = limit_field
        .number()
        .map_err(|_| limit_field.error("BAD_EGRESS_LIMIT"))?;
    if limit == 0 {
        return Err(limit_field.error("BAD_EGRESS_LIMIT"));
    }
    let relay = match field.optional("relay_limit_bps") {
        None => 0,
        Some(relay) => {
            let value = relay
                .number()
                .map_err(|_| relay.error("BAD_EGRESS_RELAY_LIMIT"))?;
            if value > limit {
                return Err(relay.error("BAD_EGRESS_RELAY_LIMIT"));
            }
            value
        }
    };
    EgressConfig::new(limit, relay)
        .map(Some)
        .map_err(|error| match error {
            Error::Transport(bee_core::TransportError::BadEgressLimit) => {
                diagnostic("BAD_EGRESS_LIMIT", "$.egress")
            }
            _ => diagnostic("BAD_EGRESS_RELAY_LIMIT", "$.egress"),
        })
}
pub(super) fn parse_multicast(
    value: Option<&ConfigValue>,
) -> Result<(
    bee_core::multicast::authorization::LocalMulticastSelection,
    Option<crate::node::multicast::Config>,
)> {
    use bee_core::multicast::authorization::{
        LocalMulticastSelection, MAX_LOCAL_GROUPS_PER_ROLE, MulticastRole,
    };
    use bee_core::multicast::membership::is_business_multicast_group;
    let Some(value) = value else {
        return Ok((LocalMulticastSelection::default(), None));
    };
    let field = Field {
        value,
        path: "$.multicast".into(),
    };
    field.keys(&[
        "publish",
        "subscribe",
        "relay",
        "rate_bps",
        "port",
        "queue_ms",
        "broadcast",
    ])?;
    let mut selection = LocalMulticastSelection::default();
    for role in [
        MulticastRole::Publish,
        MulticastRole::Subscribe,
        MulticastRole::Relay,
    ] {
        let Some(list) = field.optional(role.name()) else {
            continue;
        };
        let items = list
            .array(0..=MAX_LOCAL_GROUPS_PER_ROLE)
            .map_err(|_| list.error("BAD_MULTICAST_CONFIG"))?;
        let target = match role {
            MulticastRole::Publish => &mut selection.publish,
            MulticastRole::Subscribe => &mut selection.subscribe,
            MulticastRole::Relay => &mut selection.relay,
        };
        for item in items {
            let group: std::net::IpAddr = item
                .text()
                .map_err(|_| item.error("BAD_MULTICAST_GROUP"))?
                .parse()
                .map_err(|_| item.error("BAD_MULTICAST_GROUP"))?;
            if !is_business_multicast_group(group) {
                return Err(item.error("BAD_MULTICAST_GROUP"));
            }
            if !target.insert(group) {
                return Err(item.error("BAD_MULTICAST_GROUP"));
            }
        }
    }
    let enabled = ["rate_bps", "port", "queue_ms", "broadcast"]
        .iter()
        .any(|key| field.optional(key).is_some());
    if !enabled {
        return Ok((selection, None));
    }
    let rate_field = field
        .optional("rate_bps")
        .ok_or_else(|| field.error("BAD_MULTICAST_RATE"))?;
    let rate_bps = rate_field
        .number()
        .map_err(|_| rate_field.error("BAD_MULTICAST_RATE"))?;
    if rate_bps == 0 {
        return Err(rate_field.error("BAD_MULTICAST_RATE"));
    }
    let port_field = field
        .optional("port")
        .ok_or_else(|| field.error("BAD_MULTICAST_PORT"))?;
    let port = u16::try_from(
        port_field
            .number()
            .map_err(|_| port_field.error("BAD_MULTICAST_PORT"))?,
    )
    .map_err(|_| port_field.error("BAD_MULTICAST_PORT"))?;
    if port == 0 {
        return Err(port_field.error("BAD_MULTICAST_PORT"));
    }
    let queue_ms = field
        .optional("queue_ms")
        .map(|item| item.number().map_err(|_| item.error("BAD_MULTICAST_QUEUE")))
        .transpose()?
        .unwrap_or(0);
    let mut broadcast = std::collections::BTreeSet::new();
    if let Some(list) = field.optional("broadcast") {
        for item in list
            .array(0..=MAX_LOCAL_GROUPS_PER_ROLE)
            .map_err(|_| list.error("BAD_MULTICAST_BROADCAST"))?
        {
            let address = item
                .text()
                .map_err(|_| item.error("BAD_MULTICAST_BROADCAST"))?
                .parse::<std::net::Ipv4Addr>()
                .map_err(|_| item.error("BAD_MULTICAST_BROADCAST"))?;
            if !broadcast.insert(address) {
                return Err(item.error("BAD_MULTICAST_BROADCAST"));
            }
        }
    }
    let config = crate::node::multicast::Config {
        local: selection.clone(),
        rate_bps,
        port,
        queue_ms,
        broadcast,
    };
    Ok((selection, Some(config)))
}

pub(super) fn parse_path_mode(value: Option<&ConfigValue>) -> Result<ScheduleMode> {
    match value {
        None => Ok(ScheduleMode::Failover),
        Some(ConfigValue::String(mode)) if mode == "failover" => Ok(ScheduleMode::Failover),
        Some(ConfigValue::String(mode)) if mode == "flow_balance" => Ok(ScheduleMode::FlowBalance),
        Some(ConfigValue::String(mode)) if mode == "aggregate" => Ok(ScheduleMode::Aggregate),
        _ => Err(DecodeError::InvalidValue {
            field: "$.path_mode",
            reason: "expected failover, flow_balance, or aggregate",
        }
        .into()),
    }
}

pub(super) fn parse_aggregate(
    value: Option<&ConfigValue>,
    mode: ScheduleMode,
) -> Result<Option<AggregateConfig>> {
    let Some(value) = value else {
        return if mode == ScheduleMode::Aggregate {
            Err(DecodeError::InvalidValue {
                field: "$.aggregate",
                reason: "required when path_mode is aggregate",
            }
            .into())
        } else {
            Ok(None)
        };
    };
    if mode != ScheduleMode::Aggregate {
        return Err(DecodeError::InvalidValue {
            field: "$.aggregate",
            reason: "only allowed when path_mode is aggregate",
        }
        .into());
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
    Manager::new([0; 6])?.configure_aggregate(aggregate)?;
    Ok(Some(aggregate))
}

fn management_config(
    value: Option<Field<'_>>,
    initialize: bool,
) -> Result<(bee_local_config::management_store::Config, Option<PathBuf>)> {
    let value = value.ok_or(DecodeError::InvalidValue {
        field: "$.management",
        reason: "required",
    })?;
    value.keys(&[
        "state_file",
        "root",
        "epoch",
        "realm",
        "signer_file",
        "initialize",
    ])?;
    let config = bee_local_config::management_store::Config {
        state_file: value.child("state_file").absolute_path()?,
        governance_public: value.child("root").decode()?,
        epoch: value.child("epoch").number()?,
        realm: value
            .child("realm")
            .text()?
            .parse()
            .map_err(|_| value.child("realm").invalid())?,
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

pub(super) struct PeeringMapping {
    pub context: bee_core::PeerContextId,
    pub local_gateway: NodeId,
    pub remote: (NetworkId, NodeId),
    pub gateway: Option<crate::peering::GatewayConfig>,
    pub dns_endpoint: Option<(String, u16)>,
    pub alternatives: Vec<(NodeId, bee_core::PeerContextId)>,
    pub export_prefixes: Vec<bee_core::routing::CidrPrefix>,
    pub import_prefixes: Vec<bee_core::routing::CidrPrefix>,
}

use crate::management::peering_grants::LocalGrantDelegation;

pub(super) struct PeeringGrantSpec {
    pub signer: Identity,
    pub initialize: bool,
    pub delegations: Vec<LocalGrantDelegation>,
    pub files: Vec<PathBuf>,
}

fn local_grant_delegation(field: &Field<'_>, audience: [u8; 32]) -> Result<LocalGrantDelegation> {
    use bee_core::peering::{EXPORT_DECLARATION_MAX_BYTES, ExportDeclaration};
    let file = field.child("declaration_file").file_path()?;
    Ok(LocalGrantDelegation {
        declaration: ExportDeclaration::decode(&protected(&file, EXPORT_DECLARATION_MAX_BYTES)?)?,
        observations_file: field.child("observations_file").file_path()?,
        audience,
    })
}

fn peering_grant_config(field: Field<'_>) -> Result<PeeringGrantSpec> {
    field.keys(&["signer_file", "initialize", "delegations"])?;
    let mut files = Vec::new();
    let delegations = field
        .child("delegations")
        .array(1..=32)?
        .into_iter()
        .map(|item| {
            item.keys(&["declaration_file", "observations_file", "audience"])?;
            files.push(item.child("declaration_file").file_path()?);
            local_grant_delegation(&item, item.child("audience").decode()?)
        })
        .collect::<Result<_>>()?;
    Ok(PeeringGrantSpec {
        signer: identity::load(&field.child("signer_file").file_path()?)?,
        initialize: field
            .optional("initialize")
            .map(|item| item.flag())
            .transpose()?
            .unwrap_or(false),
        delegations,
        files,
    })
}

/// 成员直连对端网关所需的全部材料；全部来自运维独立取得的文件。
/// 对端网络由 `expectation.publisher` 给出，不另存一份。
pub(super) struct DynamicPeeringSpec {
    pub remote_root: [u8; 32],
    pub declaration: bee_core::peering::ExportDeclaration,
    pub observations: bee_core::management::PeeringObservationStore,
    pub expectation: bee_core::peering::GrantExpectation,
    pub grant: bee_core::peering::MemberGrant,
    pub transit_grants: Vec<bee_core::peering::transit::TransitGrant>,
    pub grant_file: PathBuf,
    pub renewal: Option<(NodeId, LocalGrantDelegation, PathBuf)>,
    pub import_files: (PathBuf, PathBuf, PathBuf),
    /// 已知的对端可达地址。链路角色由凭据方向决定。
    pub endpoints: Vec<SocketAddr>,
    pub dns_endpoint: Option<(String, u16)>,
    pub export_prefixes: Vec<bee_core::routing::CidrPrefix>,
    pub import_prefixes: Vec<bee_core::routing::CidrPrefix>,
}

fn dynamic_peering_links(field: Field<'_>, network: NetworkId) -> Result<Vec<DynamicPeeringSpec>> {
    // 现有部署的单表等价于一项数组；配置加载后统一按链路遍历。
    if field.value.is_object() {
        return Ok(vec![dynamic_peering_config(field, network)?]);
    }
    field
        .array(1..=crate::peering::DYNAMIC_SESSION_LIMIT)?
        .into_iter()
        .map(|item| dynamic_peering_config(item, network))
        .collect()
}

fn dynamic_peering_config(
    field: Field<'_>,
    local_network: NetworkId,
) -> Result<DynamicPeeringSpec> {
    use bee_core::{
        management::{MAX_PEERING_OBSERVATIONS_BYTES, PeeringObservationStore},
        peering::{EXPORT_DECLARATION_MAX_BYTES, ExportDeclaration, GrantExpectation, MemberGrant},
    };

    field.keys(&[
        "remote_network",
        "remote_root",
        "declaration_file",
        "observations_file",
        "expectation_file",
        "grant_file",
        "transit_grants",
        "renewal",
        "endpoints",
        "dns_endpoint",
        "export_prefixes",
        "import_prefixes",
    ])?;
    let remote_network = field.child("remote_network").decode::<6>()?;
    if remote_network == local_network {
        return Err(field.child("remote_network").error("PEERING_SAME_NETWORK"));
    }
    let expectation_field = field.child("expectation_file");
    let expectation_bytes = protected(Path::new(expectation_field.text()?), 1024)?;
    let expectation = GrantExpectation::decode(&expectation_bytes)
        .map_err(|_| expectation_field.error("PEERING_BAD_EXPECTATION"))?;
    if expectation.publisher != remote_network || expectation.recipient != local_network {
        return Err(expectation_field.error("PEERING_EXPECTATION_DIRECTION"));
    }
    let required = |key| {
        field
            .optional(key)
            .ok_or_else(|| field.child(key).error("PEERING_DELEGATION_REQUIRED"))
    };
    let remote_root = required("remote_root")?.decode()?;
    let declaration_file = required("declaration_file")?;
    let declaration = ExportDeclaration::decode(&protected(
        Path::new(declaration_file.text()?),
        EXPORT_DECLARATION_MAX_BYTES,
    )?)?;
    let observations_file = required("observations_file")?;
    let observations = PeeringObservationStore::decode(&protected(
        Path::new(observations_file.text()?),
        MAX_PEERING_OBSERVATIONS_BYTES,
    )?)?;
    let grant_field = field.child("grant_file");
    let grant_file = PathBuf::from(grant_field.text()?);
    let grant_bytes = protected(&grant_file, 1024)?;
    let grant =
        MemberGrant::decode(&grant_bytes).map_err(|_| grant_field.error("PEERING_BAD_GRANT"))?;
    if grant.publisher != local_network || grant.recipient != remote_network {
        return Err(grant_field.error("PEERING_GRANT_DIRECTION"));
    }
    let transit_grants = match field.optional("transit_grants") {
        Some(list) => list
            .array(0..=16)?
            .into_iter()
            .map(|item| {
                let bytes = protected(
                    Path::new(item.text()?),
                    bee_core::peering::transit::TRANSIT_GRANT_BYTES,
                )?;
                bee_core::peering::transit::TransitGrant::decode(&bytes)
                    .map_err(|_| item.error("PEERING_BAD_TRANSIT_GRANT"))
            })
            .collect::<Result<Vec<_>>>()?,
        None => Vec::new(),
    };
    let endpoints = match field.optional("endpoints") {
        Some(list) => list
            .array(0..=crate::MAX_BIND_ADDRESSES)?
            .into_iter()
            .map(|item| {
                let address = item.parse::<SocketAddr>()?;
                if !bee_core::transport::is_unicast_target(address)
                    || address.ip().to_canonical() != address.ip()
                {
                    return Err(item.invalid());
                }
                Ok(address)
            })
            .collect::<Result<Vec<_>>>()?,
        None => Vec::new(),
    };
    if let Some(duplicate) = endpoints
        .iter()
        .enumerate()
        .find(|(index, address)| endpoints[..*index].contains(address))
        .map(|(_, address)| *address)
    {
        return Err(diagnostic(
            "PEERING_ENDPOINT_COLLISION",
            &duplicate.to_string(),
        ));
    }
    let dns_endpoint = match field.optional("dns_endpoint") {
        Some(name) if endpoints.is_empty() => Some(gateway_dns_endpoint(name)?),
        Some(name) => return Err(name.invalid()),
        None => None,
    };
    let read_prefixes = |key| -> Result<Vec<bee_core::routing::CidrPrefix>> {
        field
            .child(key)
            .array(1..=32)?
            .into_iter()
            .map(|item| {
                let prefix = routing_prefix(&item)?;
                if !crate::peering::member_prefix(prefix)
                    || !prefix.routable()
                    || prefix.addr().to_canonical() != prefix.addr()
                    || prefix.to_string() != item.text()?
                {
                    return Err(item.invalid());
                }
                Ok(prefix)
            })
            .collect()
    };
    let export_prefixes = read_prefixes("export_prefixes")?;
    let import_prefixes = read_prefixes("import_prefixes")?;
    // 每个族都要有对侧前缀，否则该族的路由装不上。
    if [4u8, 6].into_iter().any(|family| {
        let has = |list: &[bee_core::routing::CidrPrefix]| {
            list.iter().any(|p| p.addr().is_ipv4() == (family == 4))
        };
        has(&export_prefixes) != has(&import_prefixes)
    }) {
        return Err(field.error("PEERING_PREFIX_FAMILY_MISMATCH"));
    }
    let renewal = field
        .optional("renewal")
        .map(|item| -> Result<_> {
            item.keys(&["authority", "declaration_file", "observations_file"])?;
            Ok((
                item.child("authority").decode()?,
                local_grant_delegation(&item, grant.audience)?,
                item.child("declaration_file").file_path()?,
            ))
        })
        .transpose()?;
    Ok(DynamicPeeringSpec {
        renewal,
        import_files: (
            declaration_file.text()?.into(),
            observations_file.text()?.into(),
            expectation_field.text()?.into(),
        ),
        remote_root,
        declaration,
        observations,
        expectation,
        grant,
        transit_grants,
        grant_file,
        endpoints,
        dns_endpoint,
        export_prefixes,
        import_prefixes,
    })
}

fn gateway_dns_endpoint(field: Field<'_>) -> Result<(String, u16)> {
    let (host, port) = field
        .text()?
        .rsplit_once(':')
        .ok_or_else(|| field.invalid())?;
    let name = host.strip_suffix('.').unwrap_or(host);
    if name.len() > 253
        || !name.contains('.')
        || !name
            .rsplit('.')
            .next()
            .is_some_and(|label| label.bytes().any(|b| b.is_ascii_alphabetic()))
        || name.split('.').any(|label| {
            !(1..=63).contains(&label.len())
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || !port.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(field.invalid());
    }
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|p| *p != 0)
        .ok_or_else(|| field.invalid())?;
    Ok((format!("{name}."), port))
}

fn peering_config(
    field: Field<'_>,
    local: (NetworkId, NodeId),
    routing: Option<&bee_core::routing::Config>,
    binds: &[SocketAddr],
    bootstrap_endpoints: impl IntoIterator<Item = SocketAddr>,
    tcp: Option<&transport::Config>,
    permit: Option<&crate::permit::HostPermit>,
) -> Result<Vec<PeeringMapping>> {
    use bee_core::{PeerContextId, peering::PeeringTrust, routing::CidrPrefix};
    let udp_endpoints: BTreeSet<_> = binds.iter().copied().chain(bootstrap_endpoints).collect();
    let addresses: BTreeSet<_> = tcp
        .into_iter()
        .flat_map(transport::Config::host_endpoints)
        .chain(udp_endpoints.iter().map(SocketAddr::ip))
        .chain(
            permit
                .into_iter()
                .flat_map(|permit| permit.core().interfaces())
                .flat_map(|interface| interface.addresses.iter().copied()),
        )
        .map(|ip| ip.to_canonical())
        .collect();
    let mut endpoints = BTreeMap::<SocketAddr, Field<'_>>::new();
    let mut contexts = BTreeSet::new();
    let mut prefixes = Vec::<(CidrPrefix, Field<'_>, PeerContextId, bool)>::new();
    let mut mappings = Vec::new();
    for item in field.array(1..=32)? {
        item.keys(&[
            "local_gateway",
            "alternatives",
            "remote_gateway",
            "remote_network",
            "remote_authority",
            "dns_endpoint",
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
        let mut alternatives = Vec::new();
        if let Some(options) = item.optional("alternatives") {
            if local_gateway == local.1 {
                return Err(options.invalid());
            }
            let mut local_ids = BTreeSet::from([local.1, local_gateway]);
            let mut remote_ids = BTreeSet::from([local.1, remote.1]);
            for pair in options.array(1..=7)? {
                pair.keys(&["local_gateway", "remote_gateway"])?;
                let near = pair.child("local_gateway").decode()?;
                let far = pair.child("remote_gateway").decode()?;
                let key = PeerContextId::derive((local.0, near), (remote.0, far))
                    .map_err(|_| pair.invalid())?;
                if !local_ids.insert(near) || !remote_ids.insert(far) || !contexts.insert(key) {
                    return Err(pair.error("PEERING_CONTEXT_COLLISION"));
                }
                alternatives.push((near, key));
            }
        }
        let gateway = if local_gateway == local.1 {
            let pin = item.child("remote_authority");
            let trust =
                PeeringTrust::new(pair_local, remote, pin.decode()?).map_err(|_| pin.invalid())?;
            let endpoints = item
                .child("endpoints")
                .array(0..=crate::MAX_BIND_ADDRESSES)?
                .into_iter()
                .map(|field| {
                    let address = field.parse::<SocketAddr>()?;
                    if !bee_core::transport::is_unicast_target(address)
                        || address.ip().to_canonical() != address.ip()
                    {
                        return Err(field.invalid());
                    }
                    if !binds.iter().any(|bind| bind.is_ipv6() == address.is_ipv6()) {
                        return Err(field.error("NO_SOCKET_FAMILY"));
                    }
                    if udp_endpoints.contains(&address) || endpoints.contains_key(&address) {
                        return Err(field.error("PEERING_ENDPOINT_COLLISION"));
                    }
                    if let Some(permit) = permit {
                        permit
                            .core()
                            .check_peer(bee_core::native::Protocol::Udp, remote.1, address)
                            .map_err(|error| match error {
                                Error::Invalid(code) => field.error(code),
                                Error::Rpc(failure) => field.error(failure.reason()),
                                other => other,
                            })?;
                    }
                    endpoints.insert(address, field);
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
        let dns_endpoint = match item.optional("dns_endpoint") {
            Some(field) if gateway.as_ref().is_some_and(|g| g.endpoints.is_empty()) => {
                Some(gateway_dns_endpoint(field)?)
            }
            Some(field) => return Err(field.invalid()),
            None => None,
        };
        let mut read_prefixes = |key, import: bool| -> Result<Vec<CidrPrefix>> {
            item.child(key)
                .array(1..=32)?
                .into_iter()
                .map(|field| {
                    let prefix = routing_prefix(&field)?;
                    if prefix.is_default()
                        || !prefix.routable()
                        || prefix.addr().to_canonical() != prefix.addr()
                        || prefix.to_string() != field.text()?
                        || prefixes.iter().any(|(other, _, owner, other_import)| {
                            other.overlaps(&prefix)
                                && !(other == &prefix
                                    && *owner != context
                                    && !import
                                    && !other_import)
                        })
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
                    prefixes.push((prefix, field, context, import));
                    Ok(prefix)
                })
                .collect()
        };
        let export_prefixes = read_prefixes("export_prefixes", false)?;
        let import_prefixes = read_prefixes("import_prefixes", true)?;
        for (declared, opposite) in [
            (&export_prefixes, &import_prefixes),
            (&import_prefixes, &export_prefixes),
        ] {
            if let Some(prefix) = declared.iter().find(|prefix| {
                !opposite
                    .iter()
                    .any(|other| prefix.addr().is_ipv4() == other.addr().is_ipv4())
            }) {
                let (_, field, _, _) = prefixes
                    .iter()
                    .find(|(p, _, owner, _)| p == prefix && *owner == context)
                    .expect("前缀已记录");
                return Err(field.error("PEERING_PREFIX_FAMILY_MISMATCH"));
            }
        }
        mappings.push(PeeringMapping {
            context,
            local_gateway,
            remote,
            gateway,
            dns_endpoint,
            alternatives,
            export_prefixes,
            import_prefixes,
        });
    }
    for (prefix, field, _, _) in prefixes {
        if addresses.iter().any(|&address| prefix.contains(address)) {
            return Err(field.error("PEERING_UNDERLAY_PREFIX_CONFLICT"));
        }
        if let Some((_, endpoint)) = endpoints
            .iter()
            .find(|(address, _)| prefix.contains(address.ip()))
        {
            return Err(diagnostic(
                "PEERING_UNDERLAY_PREFIX_CONFLICT",
                &format!("{}, {}", field.path, endpoint.path),
            ));
        }
    }
    Ok(mappings)
}

/// 声明本机发布、接收与授权规则。任何未知字段都会在各自层级被拒绝。
fn routing_config(value: Field<'_>) -> Result<bee_core::routing::Config> {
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
                    Ok(bee_core::routing::PrefixGrant {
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
                    Ok(bee_core::routing::Published {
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
    let config = bee_core::routing::Config {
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
    value.keys(&[
        "enabled",
        "prefer_v4",
        "prefer_v6",
        "strict_preferred",
        "auto_pin",
    ])?;
    let mut policy = crate::management::AutoClaimPolicy::default();
    if let Some(field) = value.optional("enabled") {
        policy.enabled = field.flag()?;
    }
    if let Some(field) = value.optional("strict_preferred") {
        policy.strict_preferred = field.flag()?;
    }
    if let Some(field) = value.optional("auto_pin") {
        policy.auto_pin = field.flag()?;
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

fn bind_declaration(text: &str, listen_port: u16) -> Option<bind_plan::BindDeclaration> {
    if let Ok(address) = text.parse() {
        return Some(bind_plan::BindDeclaration::Address(address));
    }
    if text.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let (name, port) = match text.rsplit_once(':') {
        Some((name, port)) => (name, port.parse::<u16>().ok().filter(|port| *port != 0)?),
        None => (text, listen_port),
    };
    if name.is_empty()
        || name.len() > bee_interface::NAME_MAX
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return None;
    }
    Some(bind_plan::BindDeclaration::Interface {
        name: name.to_owned(),
        port,
    })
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
    value: &ConfigValue,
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
        Error::Rpc(failure) => field.error(failure.reason()),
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
    literals: Vec<SocketAddr>,
    candidates: Vec<bind_plan::BindCandidate>,
}

fn parse_bind_plan(
    cfg: &Field<'_>,
    listen_port: u16,
) -> Result<(bind_plan::BindPlan, Vec<String>)> {
    let automatic = cfg
        .optional("bind")
        .is_none_or(|field| field.value.as_array().is_some_and(|items| items.is_empty()));
    if automatic {
        return Ok((
            bind_plan::BindPlan::automatic(true, Vec::new()).with_automatic_port(listen_port),
            vec!["$.bind".into()],
        ));
    }
    let field = cfg.child("bind");
    let fields = field.array(1..=bind::MAX_BIND_INTERFACES)?;
    let mut declarations = Vec::with_capacity(fields.len());
    let mut origins = Vec::with_capacity(fields.len());
    let mut literals = Vec::new();
    for field in &fields {
        match bind_declaration(field.text()?, listen_port).ok_or_else(|| field.invalid())? {
            bind_plan::BindDeclaration::Address(address) => {
                if literals.contains(&address) || !bee_core::transport::is_unicast_ip(address.ip())
                {
                    return Err(field.error("BAD_BIND_ADDRESSES"));
                }
                literals.push(address);
                declarations.push(bind_plan::BindDeclaration::Address(address));
            }
            declaration @ bind_plan::BindDeclaration::Interface { .. } => {
                declarations.push(declaration);
            }
        }
        origins.push(field.path.clone());
    }
    Ok((
        bind_plan::BindPlan::automatic(false, declarations).with_automatic_port(listen_port),
        origins,
    ))
}

fn resolve_binds(
    cfg: &Field<'_>,
    listen_port: u16,
    mut lookup: impl FnMut() -> Result<bind::Interfaces>,
) -> Result<(bind_plan::BindPlan, Vec<String>, bind_plan::ResolvedBinds)> {
    let (plan, origins) = parse_bind_plan(cfg, listen_port)?;
    // Literal addresses also wait for the interface snapshot to report them as present.
    let table = lookup()?;
    let resolved = bind_plan::resolve(&plan, &table).map_err(|error| match error {
        Error::Invalid(code @ ("TOO_MANY_BIND_ADDRESSES" | "TOO_MANY_BIND_INTERFACES"))
            if !plan.automatic =>
        {
            cfg.child("bind").error(code)
        }
        other => other,
    })?;
    Ok((plan, origins, resolved))
}

fn expand_resolved(
    declaration_origins: Vec<String>,
    resolved: bind_plan::ResolvedBinds,
) -> ExpandedBinds {
    let origins = resolved
        .candidates
        .iter()
        .map(|candidate| {
            candidate
                .declaration
                .map(|index| declaration_origins[index].clone())
                .unwrap_or_else(|| "$.bind".into())
        })
        .collect();
    ExpandedBinds {
        addresses: resolved.addresses(),
        interfaces: resolved.interfaces(),
        origins,
        literals: resolved.literals.clone(),
        candidates: resolved.candidates,
        automatic: resolved.automatic,
    }
}

fn strict_waits(waits: &[(Option<usize>, bind_plan::BindWait)], origins: &[String]) -> Result<()> {
    if let Some((declaration, wait)) = waits.first().copied() {
        return match declaration {
            Some(index) => Err(diagnostic(wait.code(), &origins[index])),
            None => Err(Error::Invalid(wait.code())),
        };
    }
    Ok(())
}

#[cfg(test)]
fn expand_binds(
    cfg: &Field<'_>,
    listen_port: u16,
    lookup: impl FnMut() -> Result<bind::Interfaces>,
) -> Result<ExpandedBinds> {
    let (_, declaration_origins, resolved) = resolve_binds(cfg, listen_port, lookup)?;
    strict_waits(&resolved.waits, &declaration_origins)?;
    Ok(expand_resolved(declaration_origins, resolved))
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
            expanded
                .candidates
                .retain(|candidate| candidate.address != address);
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
// DNS 在当前 network namespace 的 loopback 同时监听 TCP 和 UDP。
fn dns_config(value: Option<Field<'_>>) -> Result<Option<SocketAddr>> {
    let Some(field) = value else {
        return Ok(None);
    };
    field.keys(&["listen"])?;
    let listen = field.child("listen");
    let address = listen.parse::<SocketAddr>()?;
    if address.port() == 0 || !address.ip().is_loopback() {
        return Err(listen.error("BAD_DNS_LISTEN"));
    }
    Ok(Some(address))
}

fn local_options(cfg: &Field<'_>) -> Result<(Option<PathBuf>, Vec<LocalPacketAclSpec>)> {
    let admin_socket = cfg
        .optional("admin_socket")
        .map(|field| field.socket_path("UNSAFE_ADMIN_SOCKET"))
        .transpose()?;
    let mut specs = Vec::new();
    let mut ids = BTreeSet::new();
    if let Some(packet_acl) = cfg.optional("packet_acl") {
        for field in packet_acl.array(0..=usize::MAX)? {
            let spec: LocalPacketAclSpec =
                deserialize_value_text(field.value).map_err(|error| {
                    if network_config::unknown_field(&error) {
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
    sort_packets(&mut specs);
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
    value: &ConfigValue,
    node: &crate::Node,
    wall: u64,
    reload_bootstraps: bool,
    bind_interfaces: &[Option<String>],
) -> Result<(
    Vec<LocalPacketAclSpec>,
    connectivity::Config,
    Option<Bootstraps>,
)> {
    let cfg = Field {
        value,
        path: "$".into(),
    };
    let (_, acl) = local_options(&cfg)?;
    let binds = node.addresses()?;
    let stun = resolve_stun(value.get("connectivity"), &binds, bind_interfaces)?;
    let mut connectivity = connectivity::Config::parse_backends(value.get("connectivity"))?;
    connectivity.set_stun(stun);
    let pins = if reload_bootstraps {
        let enrollment = node
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?;
        let pins = bootstraps(
            &cfg,
            node.trust.network,
            node.id(),
            &enrollment.roots,
            &binds,
            wall,
            bootstrap_limits(
                node.dedicated_relay(),
                node.endpoint_configured(),
                node.limits.neighbors,
            ),
        )?;
        if node.endpoint_configured() && !compatible_endpoint_pins(&pins, &binds) {
            return Err(diagnostic("DCO_INCOMPATIBLE_CONFIG", "$.bootstraps"));
        }
        Some(pins)
    } else {
        None
    };
    Ok((acl, connectivity, pins))
}

fn bootstrap_limits(
    relay: bool,
    endpoint: bool,
    neighbors: usize,
) -> Option<(bee_platform::dco::Mode, usize)> {
    if relay {
        Some((bee_platform::dco::Mode::Relay, neighbors))
    } else {
        endpoint.then_some((bee_platform::dco::Mode::Endpoint, neighbors))
    }
}

fn compatible_endpoint_pins(pins: &Bootstraps, binds: &[SocketAddr]) -> bool {
    let [local] = binds else {
        return false;
    };
    let peers = pins.iter().filter(|(ticket, _)| ticket.claims.data).count();
    (1..=crate::Node::MAX_KERNEL_ENDPOINTS).contains(&peers)
        && pins.iter().all(|(ticket, endpoints)| {
            (ticket.claims.data || ticket.claims.relay)
                && bee_platform::dco::compatible_neighbor(*local, endpoints)
        })
}

fn bootstraps(
    cfg: &Field<'_>,
    network: bee_core::NetworkId,
    local: bee_core::NodeId,
    roots: &[[u8; 32]],
    binds: &[SocketAddr],
    wall: u64,
    dco: Option<(bee_platform::dco::Mode, usize)>,
) -> Result<Bootstraps> {
    let mut bootstraps = Vec::new();
    let mut bootstrap_ids = BTreeSet::new();
    let mut lab_endpoints = BTreeSet::new();
    let range = match dco {
        Some((bee_platform::dco::Mode::Relay, limit)) => 2..=limit,
        Some((bee_platform::dco::Mode::Endpoint, limit)) => 1..=limit,
        None => 0..=4,
    };
    for bootstrap in cfg.child("bootstraps").array(range)? {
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
                return Err(Error::Rpc(bee_core::RpcFailure::SelfEndpointHint));
            }
            if !lab_endpoints.insert(address) {
                return Err(field.error("BAD_OR_DUPLICATE_ENDPOINT"));
            }
            endpoints.push(address);
        }
        if matches!(dco, Some((bee_platform::dco::Mode::Relay, _)))
            && !matches!(binds, [local] if bee_platform::dco::compatible_neighbor(*local, &endpoints))
        {
            return Err(bootstrap.error("DCO_INCOMPATIBLE_CONFIG"));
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

/// Dynamic listener lifecycle is enabled only for the ordinary Direct UDP member.
/// Permit, native, TCP, routing, peering and discovery/mapping sources keep their strict
/// startup contract until their source/lease rules are integrated with dynamic slots.
fn dynamic_binds_allowed(cfg: &Field<'_>, permit_path: Option<&Path>) -> bool {
    permit_path.is_none()
        && [
            "tcp",
            "routing",
            "peering",
            "peering_dynamic",
            "peering_grants",
            "connectivity",
            "interfaces",
            "kernel_relay",
            "kernel_endpoint",
        ]
        .iter()
        .all(|field| cfg.optional(field).is_none())
}
pub(super) struct Config {
    pub source: Source,
    pub log_level: u8,
    pub identity: Identity,
    pub enrollment: enrollment::Config,
    pub alias: String,
    pub peers: BTreeMap<NodeId, String>,
    pub auto_claim: Option<crate::management::AutoClaimPolicy>,
    pub binds: Vec<SocketAddr>,
    pub family_preference: bind::FamilyPreference,
    pub interfaces: BTreeMap<String, bind::FamilyPreference>,
    /// Device provenance aligned with `binds`; IP literals have no device declaration.
    pub bind_interfaces: Vec<Option<String>>,
    pub automatic_binds: bool,
    pub literal_binds: Vec<SocketAddr>,
    /// Parsed declarations remain authoritative across interface and address changes.
    pub bind_plan: bind_plan::BindPlan,
    pub initial_candidates: Vec<bind_plan::BindCandidate>,
    pub bind_waits: Vec<(Option<usize>, bind_plan::BindWait)>,
    pub dynamic_binds: bool,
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
    pub control_socket: PathBuf,
    pub host_config: Option<PathBuf>,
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
    pub dataplane: Option<(bee_platform::dco::Mode, crate::dco::Preference)>,
    pub aggregate: Option<AggregateConfig>,
    pub egress: Option<EgressConfig>,
    pub multicast: bee_core::multicast::authorization::LocalMulticastSelection,
    pub multicast_runtime: Option<crate::node::multicast::Config>,
    pub exposure_enabled: bool,
    pub management: bee_local_config::management_store::Config,
    /// Route advertisement declaration; absent keeps the whole feature off.
    pub routing: Option<bee_core::routing::Config>,
    pub peering: Vec<PeeringMapping>,
    /// 成员直连对端网关的独立配置；与静态 `[[peering]]` 互不覆盖。
    pub peering_dynamic: Vec<DynamicPeeringSpec>,
    pub peering_grants: Option<PeeringGrantSpec>,
    pub signer: Option<Identity>,
    pub bootstraps: Bootstraps,
    pub guest_bind: Option<SocketAddr>,
    /// DNS 在当前 namespace 中使用已确认的治理地址视图。
    pub dns: Option<SocketAddr>,
}

impl Config {
    pub(super) fn load(
        path: &Path,
        permit_path: Option<&Path>,
        mode: runtime::Mode,
    ) -> Result<Self> {
        let source = Source::load(path)?;
        let value = &source.value;
        let removed: Vec<_> = ["duration_seconds", "business_pid", "business_inode"]
            .into_iter()
            .filter(|key| value.get(key).is_some())
            .map(|key| key_path("$", key))
            .collect();
        if !removed.is_empty() {
            return Err(diagnostic(
                "REMOVED_MEMBER_CONFIG_FIELDS",
                &removed.join(", "),
            ));
        }
        let cfg = Field {
            value,
            path: "$".into(),
        };
        cfg.keys(&[
            "identity_file",
            "log_level",
            "ticket_file",
            "roots",
            "state_dir",
            "alias",
            "peers",
            "auto_claim",
            "bind",
            "listen_port",
            "family_preference",
            "interfaces",
            "path_policy",
            "limits",
            "bootstraps",
            "initialize",
            "host_config",
            "control_socket",
            "admin_socket",
            "admin_public_key",
            "admin_local_operator",
            "admin_authority",
            "admin_audit",
            "admin_audit_rotate_segments",
            "admin_audit_dir",
            "packet_acl",
            "multicast",
            "exposure_enabled",
            "guest_bind",
            "dns",
            "tcp",
            "connectivity",
            "path_mode",
            "kernel_relay",
            "kernel_endpoint",
            "aggregate",
            "egress",
            "management",
            "statistics",
            "routing",
            "peering",
            "peering_dynamic",
            "peering_grants",
        ])?;
        let log_level = match cfg.optional("log_level") {
            Some(field) => {
                super::output::log_level(field.text()?).ok_or_else(|| field.invalid())?
            }
            None => 1,
        };
        if mode == runtime::Mode::Userspace
            && let Some(field) = cfg.optional("guest_bind")
        {
            return Err(field.error("GUEST_HOST_REQUIRES_HOST_MODE"));
        }
        let host_config = cfg
            .optional("host_config")
            .map(|field| field.absolute_path())
            .transpose()?;
        let dns = dns_config(cfg.optional("dns"))?;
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
        let mut connectivity = connectivity::Config::parse_backends(value.get("connectivity"))
            .map_err(|error| match error {
                Error::Invalid("BAD_CONNECTIVITY_CONFIG") => {
                    let field = cfg.child("connectivity");
                    connectivity_fields(&field)
                        .err()
                        .unwrap_or_else(|| field.error("BAD_CONNECTIVITY_CONFIG"))
                }
                _ => error,
            })?;
        let stun_entries = parse_stun(&cfg.child("connectivity"))?;
        let control_socket = cfg
            .child("control_socket")
            .socket_path("UNSAFE_CONTROL_SOCKET")?;
        let (admin_socket, packet_acl) = local_options(&cfg)?;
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
        let statistics = crate::telemetry::config::parse(value.get("statistics"))?;
        let statistics_mode = statistics.mode();
        let statistics_endpoint = statistics.endpoint().map(str::to_owned);
        let path_mode = parse_path_mode(value.get("path_mode"))?;
        let aggregate = parse_aggregate(value.get("aggregate"), path_mode)?;
        let egress = parse_egress(value.get("egress"))?;
        let (multicast, multicast_runtime) = parse_multicast(value.get("multicast"))?;
        if multicast_runtime.is_some() && (egress.is_none() || mode != runtime::Mode::Host) {
            return Err(diagnostic("MULTICAST_REQUIRES_HOST_EGRESS", "$.multicast"));
        }
        let exposure_enabled = cfg
            .optional("exposure_enabled")
            .map(|field| field.flag())
            .transpose()?
            .unwrap_or(false);
        if mode == runtime::Mode::Userspace {
            if routing
                .as_ref()
                .is_some_and(|routing| routing.publish.iter().any(|route| route.masquerade))
            {
                return Err(cfg
                    .child("routing")
                    .child("publish")
                    .error("GATEWAY_REQUIRES_HOST_MODE"));
            }
            if exposure_enabled {
                return Err(cfg
                    .child("exposure_enabled")
                    .error("EXPOSURE_REQUIRES_HOST_MODE"));
            }
        }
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
        let (bind_plan, bind_origins, resolved) = resolve_binds(&cfg, listen_port, bind::discover)?;
        let dynamic_binds = dynamic_binds_allowed(&cfg, permit_path);
        if !dynamic_binds {
            strict_waits(&resolved.waits, &bind_origins)?;
        }
        let initial_candidates = resolved.candidates.clone();
        let bind_waits = resolved.waits.clone();
        let mut expanded = expand_resolved(bind_origins.clone(), resolved);
        let (path_policy, governance) = path_policy_options(value, identity.id())?;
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
        let peers = match cfg.optional("peers") {
            Some(field) => field
                .value
                .as_object()
                .ok_or_else(|| field.invalid())?
                .iter()
                .map(|(key, value)| {
                    let entry = field.child(key);
                    let id = runtime::decode::<32>(key).map_err(|_| entry.invalid())?;
                    let name = value
                        .as_str()
                        .filter(|name| {
                            !name.is_empty()
                                && name.len() <= 128
                                && !name.chars().any(char::is_control)
                        })
                        .ok_or_else(|| entry.invalid())?;
                    Ok((id, name.to_owned()))
                })
                .collect::<Result<BTreeMap<_, _>>>()?,
            None => BTreeMap::new(),
        };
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
            return Err(Error::Rpc(bee_core::RpcFailure::SelfTicketMismatch));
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
            for (index, declaration) in bind_plan.declarations.iter().enumerate() {
                if let bind_plan::BindDeclaration::Address(address) = declaration
                    && !bee_core::transport::is_unicast_ip(address.ip())
                {
                    return Err(diagnostic("BAD_BIND_ADDRESSES", &bind_origins[index]));
                }
            }
            for (path, address) in expanded.origins.iter().zip(&expanded.addresses) {
                if !bee_core::transport::is_unicast_ip(address.ip()) {
                    return Err(diagnostic("BAD_BIND_ADDRESSES", path));
                }
            }
        }
        let interfaces = interface_policies(&cfg, &expanded.interfaces)?;
        let binds = expanded.addresses;
        let bind_interfaces = expanded.interfaces;
        let stun = resolve_stun_entries(stun_entries, &binds, &bind_interfaces)?;
        connectivity.set_stun(stun);
        // 实际打开 DHT 密钥会创建锁，只能由后端启动负责。这里仅校验路径格式。
        #[cfg(feature = "connectivity-dht")]
        if let Some(dht) = cfg.child("connectivity").optional("dht") {
            dht_seeds_path(&dht)?;
        }
        let signer = signer_file.map(|path| identity::load(&path)).transpose()?;
        let relay_backend = cfg
            .optional("kernel_relay")
            .map(|field| field.backend())
            .transpose()?
            .filter(|backend| {
                *backend != crate::dco::Preference::Userspace
                    || (ticket.claims.relay && !ticket.claims.data)
            });
        let endpoint_backend = cfg
            .optional("kernel_endpoint")
            .map(|field| field.backend())
            .transpose()?
            .filter(|backend| *backend != crate::dco::Preference::Userspace);
        let kernel_endpoint = endpoint_backend.is_some();
        let bootstraps = bootstraps(
            &cfg,
            network,
            local,
            &roots,
            &binds,
            initial,
            bootstrap_limits(relay_backend.is_some(), kernel_endpoint, limits.neighbors),
        )?;
        if (relay_backend.is_some() || kernel_endpoint)
            && (mode != runtime::Mode::Userspace
                || native
                || (relay_backend.is_some() && (!ticket.claims.relay || ticket.claims.data))
                || (kernel_endpoint
                    && (ticket.claims.relay
                        || !ticket.claims.data
                        || !compatible_endpoint_pins(&bootstraps, &binds)
                        || !packet_acl.is_empty()))
                || binds.len() != 1
                || tcp.is_some()
                || routing.is_some()
                || (path_mode != ScheduleMode::Failover
                    && !(kernel_endpoint && path_mode == ScheduleMode::FlowBalance))
                || [
                    "connectivity",
                    "peering",
                    "peering_dynamic",
                    "peering_grants",
                ]
                .iter()
                .any(|field| value.get(field).is_some()))
        {
            let field = if kernel_endpoint {
                "$.kernel_endpoint"
            } else {
                "$.kernel_relay"
            };
            return Err(diagnostic("DCO_INCOMPATIBLE_CONFIG", field));
        }
        let peering = cfg
            .optional("peering")
            .map(|field| {
                let mappings = peering_config(
                    field,
                    (network, local),
                    routing.as_ref(),
                    &binds,
                    bootstraps
                        .iter()
                        .flat_map(|(_, endpoints)| endpoints.iter().copied()),
                    tcp.as_ref(),
                    permit.as_ref(),
                )?;
                let gateways = mappings
                    .iter()
                    .filter(|mapping| mapping.gateway.is_some())
                    .count();
                if gateways != 0 && !ticket.claims.data {
                    return Err(Error::Rpc(RpcFailure::PeeringLocalTicketDenied));
                }
                if gateways > limits.sessions.min(limits.handshakes) {
                    return Err(Error::Rpc(RpcFailure::PeeringHandshakeResourceLimited));
                }
                Ok(mappings)
            })
            .transpose()?
            .unwrap_or_default();
        let peering_grants = cfg
            .optional("peering_grants")
            .map(peering_grant_config)
            .transpose()?;
        let peering_dynamic = cfg
            .optional("peering_dynamic")
            .map(|field| dynamic_peering_links(field, network))
            .transpose()?
            .unwrap_or_default();
        if !peering_dynamic.is_empty() && !peering.is_empty() {
            return Err(diagnostic(
                "PEERING_DYNAMIC_WITH_STATIC",
                "$.peering_dynamic, $.peering",
            ));
        }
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
                    return Err(field.error("BAD_GUEST_BIND"));
                }
                Ok(address)
            })
            .transpose()?;
        if egress.is_some()
            && (tcp.is_some()
                || relay_backend.is_some()
                || endpoint_backend.is_some()
                || !peering.is_empty()
                || !peering_dynamic.is_empty()
                || guest_bind.is_some()
                || exposure_enabled
                || routing.is_some()
                || aggregate.is_some())
        {
            return Err(diagnostic("EGRESS_UNSUPPORTED_BACKEND", "$.egress"));
        }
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
        Ok(Self {
            alias,
            peers,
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
            automatic_binds: expanded.automatic,
            literal_binds: expanded.literals,
            bind_plan,
            initial_candidates,
            bind_waits,
            dynamic_binds,
            path_policy,
            governance,
            limits,
            access,
            adoption,
            directory,
            initialize,
            initial,
            control_socket,
            host_config,
            source,
            log_level,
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
            statistics_endpoint,
            path_mode,
            dataplane: relay_backend
                .map(|backend| (bee_platform::dco::Mode::Relay, backend))
                .or_else(|| {
                    endpoint_backend.map(|backend| (bee_platform::dco::Mode::Endpoint, backend))
                }),
            aggregate,
            egress,
            multicast,
            multicast_runtime,
            exposure_enabled,
            management,
            routing,
            peering,
            peering_dynamic,
            peering_grants,
            signer,
            bootstraps,
            guest_bind,
            dns,
        })
    }
}

#[cfg(test)]
pub(crate) fn fixture_value(value: serde_json::Value) -> ConfigValue {
    match value {
        serde_json::Value::Null => ConfigValue::Null,
        serde_json::Value::Bool(value) => ConfigValue::Bool(value),
        serde_json::Value::Number(value) => {
            if let Some(value) = value.as_i64() {
                ConfigValue::Integer(value)
            } else if let Some(value) = value.as_u64() {
                ConfigValue::Unsigned(value)
            } else {
                ConfigValue::String(value.to_string())
            }
        }
        serde_json::Value::String(value) => ConfigValue::String(value),
        serde_json::Value::Array(values) => {
            ConfigValue::Array(values.into_iter().map(fixture_value).collect())
        }
        serde_json::Value::Object(values) => ConfigValue::Table(
            values
                .into_iter()
                .map(|(key, value)| (key, fixture_value(value)))
                .collect(),
        ),
    }
}

#[cfg(test)]
#[macro_export]
macro_rules! __bee_config_json {
    ($($tokens:tt)*) => {
        $crate::service::member_config::fixture_value(::serde_json::json!($($tokens)*))
    };
}

#[cfg(test)]
mod routing_tests {
    use super::ConfigValue as Value;
    use super::*;
    mod serde_json {
        pub use crate::__bee_config_json as json;
        pub type Value = super::super::ConfigValue;
    }

    fn routing(value: serde_json::Value) -> Result<bee_core::routing::Config> {
        routing_config(Field {
            value: &value,
            path: "$.routing".into(),
        })
    }

    #[test]
    fn peering_prefixes_require_unique_canonical_unicast_and_separate_underlay() {
        let local_gateway = "01".repeat(32);
        let remote_gateway = "02".repeat(32);
        let remote_network = "04".repeat(6);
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
                ([3; 6], [5; 32]),
                None,
                &[],
                ["192.0.2.10:51820".parse().unwrap()],
                None,
                None,
            )
        };
        let accepted = parse(&mapping).unwrap();
        assert_eq!(accepted[0].local_gateway, [1; 32]);
        assert_eq!(accepted[0].remote, ([4; 6], [2; 32]));
        assert!(accepted[0].gateway.is_none());
        let mut paired = mapping.clone();
        paired[0]["alternatives"] = serde_json::json!([{"local_gateway":"06".repeat(32), "remote_gateway":"07".repeat(32)}]);
        assert_eq!(parse(&paired).unwrap()[0].alternatives[0].0, [6; 32]);
        paired[0]["alternatives"][0]["local_gateway"] = serde_json::json!("01".repeat(32));
        assert!(parse(&paired).is_err());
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

    fn gateway_mapping() -> Value {
        let authority = Identity::generate().unwrap();
        serde_json::json!([{
            "local_gateway": "01".repeat(32),
            "remote_gateway": "02".repeat(32),
            "remote_network": "04".repeat(6),
            "remote_authority": runtime::hex(&authority.public()),
            "endpoints": ["192.0.2.21:51820"],
            "export_prefixes": ["10.1.0.0/24"],
            "import_prefixes": ["10.2.0.0/24"],
        }])
    }

    #[test]
    fn peering_endpoint_requires_same_family_bind_and_reports_its_index() {
        let mut value = gateway_mapping();
        let parse = |value: &Value, binds: &[SocketAddr], bootstrap| {
            peering_config(
                Field {
                    value,
                    path: "$.peering".into(),
                },
                ([3; 6], [1; 32]),
                None,
                binds,
                bootstrap,
                None,
                None,
            )
            .map(|_| ())
        };
        let v4 = "192.0.2.10:51820".parse().unwrap();
        let v6 = "[2001:db8::10]:51820".parse().unwrap();
        let bootstrap = "192.0.2.30:51820".parse().unwrap();
        assert!(parse(&value, &[v4], [bootstrap]).is_ok());
        value[0]["endpoints"] = serde_json::json!(["192.0.2.21:51820", "[2001:db8::21]:51820"]);
        assert!(parse(&value, &[v4, v6], [bootstrap]).is_ok());
        assert!(
            parse(&value, &[v4], [bootstrap])
                .unwrap_err()
                .to_string()
                .contains("NO_SOCKET_FAMILY: $.peering[0].endpoints[1]")
        );
        for collision in [v4, bootstrap, "192.0.2.21:51820".parse().unwrap()] {
            value[0]["endpoints"][1] = serde_json::json!(collision.to_string());
            assert!(
                parse(&value, &[v4], [bootstrap])
                    .unwrap_err()
                    .to_string()
                    .contains("PEERING_ENDPOINT_COLLISION: $.peering[0].endpoints[1]")
            );
        }
    }

    #[test]
    fn peering_prefix_reports_tcp_and_peering_underlay_conflicts() {
        let mut value = gateway_mapping();
        let tcp = transport::Config::parse(Some(&serde_json::json!({
            "listen": ["10.9.0.9:1234"],
            "dial": [{"peer": "01".repeat(32), "source": "10.10.0.10:1234", "endpoint": "10.11.0.11:1234"}],
        })), false).unwrap().unwrap();
        let parse = |value: &Value, tcp| {
            peering_config(
                Field {
                    value,
                    path: "$.peering".into(),
                },
                ([3; 6], [1; 32]),
                None,
                &["192.0.2.1:51820".parse().unwrap()],
                [],
                tcp,
                None,
            )
            .map(|_| ())
        };
        for prefix in ["10.9.0.0/24", "10.10.0.0/24", "10.11.0.0/24"] {
            value[0]["import_prefixes"] = serde_json::json!(["10.2.0.0/24", prefix]);
            assert!(parse(&value, None).is_ok());
            assert!(
                parse(&value, Some(&tcp))
                    .unwrap_err()
                    .to_string()
                    .contains("PEERING_UNDERLAY_PREFIX_CONFLICT: $.peering[0].import_prefixes[1]")
            );
        }
        value[0]["import_prefixes"][1] = serde_json::json!("192.0.2.16/28");
        let error = parse(&value, Some(&tcp)).unwrap_err().to_string();
        assert!(error.contains("PEERING_UNDERLAY_PREFIX_CONFLICT: $.peering[0].import_prefixes[1], $.peering[0].endpoints[0]"));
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
        let patch = crate::management_rpc::ConfigPatch::from_value(serde_json::json!({
            "routing": {"accept_subnets": true}
        }))
        .unwrap();
        assert!(matches!(
            crate::service::reload::flatten(&patch),
            Err(Error::Rpc(RpcFailure::RestartRequired))
        ));
        // 白名单字段仍然可热重载，说明拒绝来自字段表而不是整个 patch 被拒。
        let patch =
            crate::management_rpc::ConfigPatch::from_value(serde_json::json!({"packet_acl": []}))
                .unwrap();
        assert!(crate::service::reload::flatten(&patch).is_ok());
    }

    /// 动态 peering 需要独立的根公钥、声明、观察记录、期望值和本机凭据。
    #[test]
    fn peering_dynamic_reads_expectation_and_grant_files() {
        use bee_core::{
            identity::Identity,
            peering::{GrantAddress, GrantExpectation, GrantPurpose, MemberGrant},
        };
        use std::{fs, io::Write, os::unix::fs::OpenOptionsExt};

        let dir = std::env::temp_dir().join(format!(
            "bee-dynamic-peering-{}-{}",
            std::process::id(),
            u64::from_be_bytes(bee_core::random().unwrap())
        ));
        fs::create_dir_all(&dir).unwrap();
        let write = |name: &str, bytes: &[u8]| {
            let path = dir.join(name);
            let mut file = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&path)
                .unwrap();
            file.write_all(bytes).unwrap();
            path
        };
        let issuer = Identity::generate().unwrap();
        let subject = Identity::generate().unwrap();
        let publisher = [0x11u8; 6];
        let recipient = [0x22u8; 6];
        let root = Identity::generate().unwrap();
        let declaration = bee_core::peering::ExportDeclaration {
            publisher,
            publisher_root: [0x11; 32],
            recipient,
            recipient_root: [0x22; 32],
            version: 2,
            issuer: root.public(),
            generation: 1,
            not_before: 1,
            expires: 200,
            gateways: vec![],
            scope: bee_core::peering::AddressScope::default(),
            credential_issuers: vec![issuer.public()],
            direction: GrantPurpose::PublisherToRecipient,
            signature: [0; 64],
        }
        .sign(&root)
        .unwrap();
        let declaration_bytes = declaration.encode().unwrap();
        let declaration_file = write("declaration", &declaration_bytes);
        let observations_file = write(
            "observations",
            &bee_core::management::PeeringObservationStore::new().encode(),
        );
        let expectation = GrantExpectation {
            publisher,
            recipient,
            audience: [0x33; 32],
            declaration: bee_core::management::peering_content_digest(&declaration_bytes),
            subject: subject.public(),
            issuer: issuer.public(),
            generation: 1,
            version: 2,
            purpose: GrantPurpose::PublisherToRecipient,
        };
        let grant = MemberGrant {
            // 本机出示的凭据：发布方是本机网络，接收方是对端网络。
            publisher: recipient,
            recipient: publisher,
            audience: expectation.audience,
            declaration: expectation.declaration,
            subject: subject.public(),
            issuer: issuer.public(),
            generation: 1,
            version: 2,
            ticket_revision: 3,
            sequence: 4,
            not_before: 1,
            expires: 301,
            purpose: GrantPurpose::PublisherToRecipient,
            addresses: vec![GrantAddress {
                address: "10.1.0.1".parse().unwrap(),
                generation: 1,
                expires: 400,
            }],
            signature: [0; 64],
        }
        .sign(&issuer)
        .unwrap();
        let expectation_file = write("expectation", &expectation.encode());
        let grant_file = write("grant", &grant.encode().unwrap());
        let value = serde_json::json!({
            "remote_network": hex(&publisher),
            "remote_root": hex(&root.public()),
            "declaration_file": declaration_file,
            "observations_file": observations_file,
            "expectation_file": expectation_file.to_str().unwrap(),
            "grant_file": grant_file.to_str().unwrap(),
            "export_prefixes": ["10.1.0.1/32"],
            "import_prefixes": ["10.2.0.1/32"],
        });
        let parsed = dynamic_peering_config(
            Field {
                value: &value,
                path: "$.peering_dynamic".into(),
            },
            recipient,
        )
        .unwrap();
        assert_eq!(parsed.remote_root, root.public());
        assert_eq!(parsed.declaration, declaration);
        assert_eq!(parsed.expectation, expectation);
        assert_eq!(parsed.grant, grant);

        for invalid in ["10.1.0.0/24", "fd01::/64"] {
            let mut broad = value.clone();
            broad["export_prefixes"] = serde_json::json!([invalid]);
            assert!(
                dynamic_peering_config(
                    Field {
                        value: &broad,
                        path: "$.peering_dynamic".into()
                    },
                    recipient
                )
                .is_err()
            );
        }
        let mut named = value.clone();
        named["dns_endpoint"] = serde_json::json!("edge.example.test:51820");
        let parse = |value: &serde_json::Value| {
            dynamic_peering_config(
                Field {
                    value,
                    path: "$.peering_dynamic".into(),
                },
                recipient,
            )
        };
        assert_eq!(
            parse(&named).unwrap().dns_endpoint,
            Some(("edge.example.test.".into(), 51820))
        );
        named["endpoints"] = serde_json::json!(["127.0.0.1:47000"]);
        assert!(parse(&named).is_err());
        let mut other = value.clone();
        other["endpoints"] = serde_json::json!(["127.0.0.1:47000"]);
        let links = dynamic_peering_links(
            Field {
                value: &serde_json::json!([value, other]),
                path: "$.peering_dynamic".into(),
            },
            recipient,
        )
        .unwrap();
        assert_eq!(links.len(), 2);
        assert!(links[0].endpoints.is_empty());
        assert_eq!(
            links[1].endpoints,
            ["127.0.0.1:47000".parse::<SocketAddr>().unwrap()]
        );

        for key in ["remote_root", "declaration_file", "observations_file"] {
            let mut incomplete = value.clone();
            incomplete.as_object_mut().unwrap().remove(key);
            let result = dynamic_peering_config(
                Field {
                    value: &incomplete,
                    path: "$.peering_dynamic".into(),
                },
                recipient,
            );
            assert!(
                matches!(result, Err(Error::Io(e)) if e.to_string().contains("PEERING_DELEGATION_REQUIRED"))
            );
        }

        // 方向相反的两份材料不能拼在一起。
        let wrong = serde_json::json!({
            "remote_network": hex(&recipient),
            "expectation_file": expectation_file.to_str().unwrap(),
            "grant_file": grant_file.to_str().unwrap(),
            "export_prefixes": ["10.1.0.1/32"],
            "import_prefixes": ["10.2.0.1/32"],
        });
        assert!(
            dynamic_peering_config(
                Field {
                    value: &wrong,
                    path: "$.peering_dynamic".into(),
                },
                recipient,
            )
            .is_err()
        );

        // 缺文件是配置错误，不是默认值。
        let missing = serde_json::json!({
            "remote_network": hex(&publisher),
            "export_prefixes": ["10.1.0.1/32"],
            "import_prefixes": ["10.2.0.1/32"],
        });
        assert!(
            dynamic_peering_config(
                Field {
                    value: &missing,
                    path: "$.peering_dynamic".into(),
                },
                recipient,
            )
            .is_err()
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    use bee_core::encoding::hex;
}

#[cfg(test)]
mod tests {
    use super::ConfigValue as Value;
    use super::*;
    mod serde_json {
        pub use crate::__bee_config_json as json;
        pub use ::serde_json::from_slice;
    }

    #[test]
    fn retired_member_fields_are_rejected_before_loading_identity() {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};

        let path = std::env::temp_dir().join(format!(
            "bee-retired-config-{}-{}",
            std::process::id(),
            u64::from_be_bytes(bee_core::random().unwrap())
        ));
        for text in [
            "business_pid = 1\n",
            "business_inode = 1\n",
            "duration_seconds = 1\nbusiness_pid = 1\nbusiness_inode = 1\n",
        ] {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .unwrap();
            file.write_all(text.as_bytes()).unwrap();
            drop(file);
            for mode in [runtime::Mode::Host, runtime::Mode::Userspace] {
                let error = Config::load(&path, None, mode).err().unwrap().to_string();
                assert!(error.contains("REMOVED_MEMBER_CONFIG_FIELDS:"), "{error}");
                for line in text.lines() {
                    let (field, _) = line.split_once(" = ").unwrap();
                    assert!(error.contains(&format!("$.{field}")), "{error}");
                }
            }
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
                "duplicate peer",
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
        let peers: Vec<String> = (1u8..=129)
            .map(|n| bee_core::encoding::hex(&[n; 32]))
            .collect();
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
        let mut table: Vec<_> = [
            ("v4", &["10.0.0.2"][..]),
            (
                "dual",
                &["fd20:1::5", "10.0.0.3", "10.0.0.1", "10.0.0.3", "fe80::1"][..],
            ),
            ("empty", &["::1"][..]),
        ]
        .into_iter()
        .enumerate()
        .map(|(index, (name, ips))| bee_interface::InterfaceInfo {
            name: name.to_owned(),
            stable_id: None,
            index: index as u32 + 1,
            mtu: Some(1500),
            kind: bee_interface::InterfaceKind::Wired,
            up: true,
            loopback: false,
            point_to_point: false,
            medium: bee_interface::Medium::Ethernet,
            addresses: ips
                .iter()
                .map(|ip| bee_interface::Address {
                    ip: ip.parse().unwrap(),
                    flags: bee_interface::AddressFlags::default(),
                })
                .collect(),
        })
        .collect();
        // `enumerate` 保证按名字排序，这里的夹具必须同序。
        table.sort_unstable_by(|left, right| left.name.cmp(&right.name));
        table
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
    fn stun_interface_expands_only_matching_bound_sockets() {
        let binds: Vec<SocketAddr> = ["127.0.0.1:1", "127.0.0.2:1", "[::1]:1", "127.0.0.3:1"]
            .into_iter()
            .map(|address| address.parse().unwrap())
            .collect();
        let interfaces = vec![
            Some("tailscale0".into()),
            Some("tailscale0".into()),
            Some("tailscale0".into()),
            Some("other".into()),
        ];
        let resolve = |value: &Value| {
            preflight_stun(
                &Field {
                    value,
                    path: "$.connectivity".into(),
                },
                &binds,
                &interfaces,
            )
        };
        let server: SocketAddr = "127.0.0.1:3478".parse().unwrap();
        assert_eq!(resolve(&serde_json::json!({"stun":[{"interface":"tailscale0","server":server.to_string()}]})).unwrap(), vec![(0, server), (1, server)]);
        assert_eq!(
            resolve(&serde_json::json!({"stun":[{"socket":3,"server":server.to_string()}]}))
                .unwrap(),
            vec![(3, server)]
        );
        for entries in [
            serde_json::json!([{"interface":"missing","server":"127.0.0.1:3478"}]),
            serde_json::json!([{"interface":"other","server":"[::1]:3478"}]),
            serde_json::json!([{"socket":0,"interface":"tailscale0","server":"127.0.0.1:3478"}]),
            serde_json::json!([{"interface":"tailscale0","server":"127.0.0.1:3478"},{"socket":0,"server":"127.0.0.1:3478"}]),
        ] {
            assert!(resolve(&serde_json::json!({"stun":entries})).is_err());
        }
        let many_binds = vec!["127.0.0.1:1".parse().unwrap(); 9];
        let many_interfaces = vec![Some("x".into()); 9];
        let value = serde_json::json!({"stun":[{"interface":"x","server":"127.0.0.1:3478"}]});
        assert!(
            preflight_stun(
                &Field {
                    value: &value,
                    path: "$.connectivity".into()
                },
                &many_binds,
                &many_interfaces
            )
            .is_err()
        );
    }

    #[test]
    fn stun_automatic_selects_bound_physical_addresses() {
        let mut snapshot = table();
        let mut tunnel = snapshot[0].clone();
        tunnel.name = "tailscale0".into();
        tunnel.kind = bee_interface::InterfaceKind::Tunnel;
        tunnel.addresses.truncate(1);
        tunnel.addresses[0].ip = "100.64.0.1".parse().unwrap();
        snapshot.push(tunnel);
        let binds: Vec<SocketAddr> = ["10.0.0.1:1", "10.0.0.3:1", "100.64.0.1:1", "10.0.0.2:1"]
            .into_iter()
            .map(|value| value.parse().unwrap())
            .collect();
        let names = vec![
            Some("dual".into()),
            Some("dual".into()),
            Some("tailscale0".into()),
            None,
        ];
        let value =
            serde_json::json!({"stun":[{"server":"192.0.2.1:3478"}, {"server":"192.0.2.2:3478"}]});
        let field = Field {
            value: &value,
            path: "$.connectivity".into(),
        };
        let pairs =
            resolve_stun_with_interfaces(parse_stun(&field).unwrap(), &binds, &names, &snapshot)
                .unwrap();
        assert_eq!(
            pairs.iter().map(|(index, _)| *index).collect::<Vec<_>>(),
            vec![0, 1, 3, 0, 1, 3]
        );
        let ipv6_binds = ["[fd20:1::5]:1".parse().unwrap(), binds[0]];
        let ipv6_names = [Some("dual".into()), Some("dual".into())];
        let ipv6_value = serde_json::json!({"stun":[{"server":"[2001:db8::1]:3478"}]});
        let ipv6_field = Field {
            value: &ipv6_value,
            path: "$.connectivity".into(),
        };
        assert_eq!(
            resolve_stun_with_interfaces(
                parse_stun(&ipv6_field).unwrap(),
                &ipv6_binds,
                &ipv6_names,
                &snapshot
            )
            .unwrap()[0]
                .0,
            0
        );
        let virtual_value =
            serde_json::json!({"stun":[{"interface":"tailscale0", "server":"192.0.2.1:3478"}]});
        let field = Field {
            value: &virtual_value,
            path: "$.connectivity".into(),
        };
        assert_eq!(
            resolve_stun_with_interfaces(parse_stun(&field).unwrap(), &binds, &names, &snapshot)
                .unwrap()[0]
                .0,
            2
        );
        let many = vec!["10.0.0.1:1".parse().unwrap(); 9];
        let many_names = vec![Some("dual".into()); 9];
        let auto = Field {
            value: &value,
            path: "$.connectivity".into(),
        };
        assert!(
            resolve_stun_with_interfaces(parse_stun(&auto).unwrap(), &many, &many_names, &snapshot)
                .is_err()
        );
    }

    #[test]
    fn auto_bind_and_permit_filter_keep_device_provenance() {
        let empty = expand(&serde_json::json!({"bind":[]})).unwrap();
        let automatic = expand(&serde_json::json!({})).unwrap();
        assert!(empty.automatic);
        assert_eq!(empty.addresses, automatic.addresses);
        assert_eq!(empty.interfaces, automatic.interfaces);
        let mut expanded = empty;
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
        let options = |value: &Value| {
            local_options(&Field {
                value,
                path: "$".into(),
            })
        };
        assert_eq!(options(&serde_json::json!({})).unwrap(), (None, vec![]));
        let valid = serde_json::json!({ "admin_socket": "/run/bee/home/admin.sock" });
        assert_eq!(
            options(&valid).unwrap().0,
            Some(PathBuf::from("/run/bee/home/admin.sock"))
        );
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
                options(&serde_json::json!({"admin_socket": path})),
                Err(Error::Invalid("UNSAFE_ADMIN_SOCKET"))
            ));
        }
    }

    #[test]
    fn local_packet_acls_are_strict_sorted_and_do_not_need_connectivity_features() {
        let text = |id: u8, priority: u32| {
            format!(
                "[[packet_acl]]\nrule = '{}'\npriority = {priority}\nsrc = 'any'\ndst = '10.0.0.0/8'\nproto = 'udp'\ndst_ports = '8000-8100'\neffect = 'deny'\n",
                bee_core::encoding::hex(&[id; 16]),
            )
        };
        let parse = |text: &str| {
            let (_, value) = parse_toml(text.as_bytes())?;
            local_options(&Field {
                value: &value,
                path: "$".into(),
            })
            .map(|(_, rules)| rules)
        };
        let valid = text(1, 2) + &text(2, 1);
        let specs = parse(&valid).unwrap();
        assert_eq!(specs[0].rule.as_bytes(), &[2; 16]);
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
        let bytes = "# 引导节点\n[[bootstraps]]\n# 地址\nendpoints = ['127.0.0.1:1']\n".as_bytes();
        let (document, value) = parse_toml(bytes).unwrap();
        assert_eq!(document.to_string().as_bytes(), bytes);
        assert_eq!(value["bootstraps"][0]["endpoints"][0], "127.0.0.1:1");
    }

    #[test]
    fn duplicate_toml_key_keeps_the_exact_diagnostic() {
        let error = parse_toml(b"state_dir = '/var/lib/bee'\nstate_dir = '/var/lib/bee-alt'\n")
            .unwrap_err();
        assert_eq!(error.to_string(), "I/O: DUPLICATE_MEMBER_CONFIG_KEY: $");
        let Error::Io(source) = error else {
            panic!("expected invalid data")
        };
        let diagnostic = source
            .get_ref()
            .unwrap()
            .downcast_ref::<MemberDiagnostic>()
            .unwrap();
        assert_eq!(diagnostic.path, "$");
        assert_eq!(diagnostic.reason, "duplicate key");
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
            let (_, value) = parse_toml(text.as_bytes())?;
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
        let missing = bee_local_config::management_store::Config {
            state_file: temp.0.join("missing.state"),
            ..management
        };
        assert!(matches!(
            bind(missing, "other.sequence"),
            Err(Error::Store(bee_core::StoreError::ManagementRequired))
        ));
        assert!(matches!(
            management_config(None, true),
            Err(Error::Decode(DecodeError::InvalidValue {
                field: "$.management",
                reason: "required",
            }))
        ));
    }
}
