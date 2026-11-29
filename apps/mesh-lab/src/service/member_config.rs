//! 成员配置的无写入预检。控制命令继续使用自己的校验入口。
use super::{connectivity, runtime, transport};
use crate::{
    MAX_BIND_ADDRESSES, MAX_NEIGHBOR_ENDPOINTS, NetScope, TransportAccess, enrollment, identity,
};
use mesh_core::{
    Error, Result,
    identity::{Identity, node_id},
    membership::{TICKET_LEN, Ticket},
};
use mesh_path::manager::{AggregateConfig, FlowKey, Manager, ScheduleMode};
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::{
    collections::BTreeSet,
    fmt, io,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

const MAX_CONFIG_BYTES: usize = 64 * 1024;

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

struct Json<'a> {
    path: String,
    duplicate: &'a mut Option<String>,
}
impl<'de> DeserializeSeed<'de> for Json<'_> {
    type Value = Value;
    fn deserialize<D: de::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for Json<'_> {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<Value, A::Error> {
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            let path = key_path(&self.path, &key);
            if object.contains_key(&key) {
                *self.duplicate = Some(path);
                return Err(de::Error::custom("duplicate member config key"));
            }
            let value = map.next_value_seed(Json {
                path,
                duplicate: &mut *self.duplicate,
            })?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Value, A::Error> {
        let mut array = Vec::new();
        while let Some(value) = seq.next_element_seed(Json {
            path: format!("{}[{}]", self.path, array.len()),
            duplicate: &mut *self.duplicate,
        })? {
            array.push(value);
        }
        Ok(Value::Array(array))
    }
    fn visit_bool<E: de::Error>(self, value: bool) -> std::result::Result<Value, E> {
        Ok(Value::from(value))
    }
    fn visit_i64<E: de::Error>(self, value: i64) -> std::result::Result<Value, E> {
        Ok(Value::from(value))
    }
    fn visit_u64<E: de::Error>(self, value: u64) -> std::result::Result<Value, E> {
        Ok(Value::from(value))
    }
    fn visit_f64<E: de::Error>(self, value: f64) -> std::result::Result<Value, E> {
        Ok(Value::from(value))
    }
    fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<Value, E> {
        Ok(Value::from(value))
    }
    fn visit_unit<E: de::Error>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }
}

fn parse_json(bytes: &[u8]) -> Result<Value> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let mut duplicate = None;
    let result = Json {
        path: "$".into(),
        duplicate: &mut duplicate,
    }
    .deserialize(&mut deserializer)
    .and_then(|value| {
        deserializer.end()?;
        Ok(value)
    });
    result.map_err(|error| match duplicate {
        Some(path) => diagnostic("DUPLICATE_MEMBER_CONFIG_KEY", &path),
        None => diagnostic(
            "BAD_MEMBER_CONFIG_JSON",
            &format!("line {}, column {}", error.line(), error.column()),
        ),
    })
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
        item.keys(&["peer", "source", "endpoint"])?;
        item.child("peer").decode::<32>()?;
        item.child("source").parse::<SocketAddr>()?;
        item.child("endpoint").parse::<SocketAddr>()?;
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
        mapping.keys(&["local_addr", "gateway_addr", "interface"])?;
        mapping.child("local_addr").parse::<std::net::Ipv4Addr>()?;
        mapping
            .child("gateway_addr")
            .parse::<std::net::Ipv4Addr>()?;
        mapping.child("interface").text()?;
    }
    #[cfg(feature = "connectivity-dht")]
    if let Some(dht) = connectivity.optional("dht") {
        dht.keys(&[
            "secret_file",
            "seeds_file",
            "bootstrap",
            "announce",
            "allow_unverified_announce",
        ])?;
        dht_seeds_path(&dht)?;
        for item in dht.child("bootstrap").array(1..=4)? {
            item.parse::<std::net::SocketAddrV4>()?;
        }
        for key in ["announce", "allow_unverified_announce"] {
            if let Some(flag) = dht.optional(key) {
                flag.flag()?;
            }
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

pub(super) fn entry_scope(native: bool, value: &str) -> Result<Option<NetScope>> {
    match (value, native) {
        ("loopback", false) => Ok(Some(NetScope::LoopbackLab)),
        ("isolated", false) => Ok(Some(NetScope::IsolatedLab)),
        ("native", true) => Ok(None),
        (_, true) => Err(Error::Invalid("SERVICE_NATIVE_SCOPE_REQUIRED")),
        _ => Err(Error::Invalid("SERVICE_REAL_NETWORK_PERMIT_REQUIRED")),
    }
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
    Manager::new([0; 32], NetScope::LoopbackLab)?.configure_aggregate(aggregate)?;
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
) -> Result<(Option<crate::management::Config>, Option<PathBuf>)> {
    let Some(value) = value else {
        return Ok((None, None));
    };
    value.keys(&["state_file", "root", "epoch", "realm", "signer_file"])?;
    let config = crate::management::Config {
        state_file: value.child("state_file").absolute_path()?,
        governance_public: value.child("root").decode()?,
        epoch: value.child("epoch").number()?,
        realm: value.child("realm").decode()?,
        initialize,
    };
    let signer = value
        .optional("signer_file")
        .map(|field| field.absolute_path())
        .transpose()?;
    Ok((Some(config), signer))
}

pub(super) struct Config {
    pub identity: Identity,
    pub enrollment: enrollment::Config,
    pub binds: Vec<SocketAddr>,
    pub access: TransportAccess,
    pub directory: PathBuf,
    pub initialize: bool,
    pub initial: u64,
    pub duration: Option<Duration>,
    pub control_socket: Option<PathBuf>,
    pub tcp: Option<transport::Config>,
    pub connectivity: connectivity::Config,
    pub statistics_mode: &'static str,
    pub statistics_endpoint: Option<String>,
    pub path_mode: ScheduleMode,
    pub aggregate: Option<AggregateConfig>,
    pub exposure_enabled: bool,
    pub management: Option<crate::management::Config>,
    pub signer: Option<Identity>,
    pub bootstraps: Vec<(Ticket, Vec<SocketAddr>)>,
    pub business: Option<(u32, u64)>,
    pub guest_bind: Option<SocketAddr>,
}

impl Config {
    pub(super) fn load(
        path: &Path,
        permit_path: Option<&Path>,
        daemon: bool,
        host: bool,
    ) -> Result<Self> {
        let value = parse_json(&runtime::protected(path, MAX_CONFIG_BYTES)?)?;
        let cfg = Field {
            value: &value,
            path: "$".into(),
        };
        cfg.keys(&[
            "identity_file",
            "ticket_file",
            "roots",
            "state_dir",
            "bind",
            "scope",
            "bootstraps",
            "business_pid",
            "business_inode",
            "initialize",
            "duration_seconds",
            "control_socket",
            "exposure_enabled",
            "guest_bind",
            "tcp",
            "connectivity",
            "path_mode",
            "aggregate",
            "management",
            "legacy_management_mode",
            "statistics",
        ])?;
        if host
            && [
                "business_pid",
                "business_inode",
                "duration_seconds",
                "guest_bind",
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
            let text = cfg.child("control_socket").text()?;
            let path = PathBuf::from(text);
            if !path.is_absolute() || path.file_name().is_none() || text.as_bytes().contains(&0) {
                return Err(Error::Invalid("UNSAFE_CONTROL_SOCKET"));
            }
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
        let bind_fields = cfg.child("bind").array(1..=MAX_BIND_ADDRESSES)?;
        let binds = bind_fields
            .iter()
            .map(Field::parse::<SocketAddr>)
            .collect::<Result<Vec<_>>>()?;
        let scope = entry_scope(native, cfg.child("scope").text()?)?;
        let initialize = cfg.child("initialize").flag()?;
        let directory = cfg.child("state_dir").absolute_path()?;
        let initial = runtime::wall()?;
        let network = ticket.claims.network;
        let local = identity.id();
        let mut legacy_mode = match cfg.optional("legacy_management_mode") {
            None => None,
            Some(field) => match field.text()? {
                "managed" => Some(enrollment::LegacyMemberMode::Managed),
                "unmanaged" => Some(enrollment::LegacyMemberMode::Unmanaged),
                _ => return Err(field.invalid()),
            },
        };
        let (requested, signer_file) = management_config(cfg.optional("management"), initialize)?;
        if requested.is_some() && legacy_mode == Some(enrollment::LegacyMemberMode::Unmanaged) {
            return Err(Error::Invalid("MEMBER_MODE_CONFLICT"));
        }
        let sequence_file = directory.join("member.sequence");
        let stored = crate::management::mode::load(
            &directory.join("member.sequence.m8-mode"),
            network,
            local,
        )?;
        if let Some(requested) = &requested {
            crate::management::mode::check_config(requested, stored.as_ref())?;
            if let Some(stored) = &stored
                && std::fs::canonicalize(&requested.state_file)? != stored.state_file
            {
                return Err(Error::Invalid("MANAGEMENT_BINDING_CONFLICT"));
            }
        }
        // 原生授权与本机票据仍优先于创建状态；绑定入口会再次检查这些约束。
        let permit = permit_path
            .map(|path| crate::permit::load(path, network, local))
            .transpose()?;
        if requested.is_some() && legacy_mode.is_none() {
            match crate::journal::Journal::open_existing(&sequence_file, network, local) {
                Ok(journal) if journal.management_mode().is_none() => {
                    legacy_mode = Some(enrollment::LegacyMemberMode::Managed);
                }
                Ok(_) | Err(Error::Invalid("SEQUENCE_JOURNAL_REQUIRED")) => {}
                Err(error) => return Err(error),
            }
        }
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
        for (field, address) in bind_fields.iter().zip(&binds) {
            if let Some(permit) = &permit {
                permit
                    .core()
                    .check_bind(mesh_core::native::Protocol::Udp, *address)?;
            } else if scope.is_some_and(|scope| !scope.permits_address(address.ip())) {
                return Err(field.error("PUBLIC_TEST_GATE_CLOSED"));
            }
        }
        preflight_stun(&cfg.child("connectivity"), &binds)?;
        // 实际打开 DHT 密钥会创建锁，只能由后端启动负责。这里仅校验路径格式。
        #[cfg(feature = "connectivity-dht")]
        if let Some(dht) = cfg.child("connectivity").optional("dht") {
            dht_seeds_path(&dht)?;
        }
        let signer = signer_file.map(|path| identity::load(&path)).transpose()?;
        let mut bootstraps = Vec::new();
        let mut bootstrap_ids = BTreeSet::new();
        let mut lab_endpoints = BTreeSet::new();
        for bootstrap in cfg.child("bootstraps").array(0..=4)? {
            bootstrap.keys(&["ticket_file", "endpoints"])?;
            let ticket_file = bootstrap.child("ticket_file");
            let ticket = ticket_file.ticket()?;
            let peer = node_id(&ticket.claims.subject);
            let mut endpoints = Vec::new();
            for field in bootstrap
                .child("endpoints")
                .array(1..=MAX_NEIGHBOR_ENDPOINTS)?
            {
                let address = field.parse::<SocketAddr>()?;
                if address.port() != 0 && binds.contains(&address) {
                    return Err(Error::Invalid("SELF_ENDPOINT_HINT"));
                }
                if scope.is_some_and(|scope| {
                    !scope.permits_address(address.ip())
                        || address.port() == 0
                        || address.ip().is_unspecified()
                        || address.ip().is_multicast()
                        || (lab_endpoints.contains(&address) && !bootstrap_ids.contains(&peer))
                }) {
                    return Err(field.error("BAD_OR_DUPLICATE_ENDPOINT"));
                }
                endpoints.push(address);
            }
            ticket.verify(network, &roots, initial)?;
            if peer == local {
                return Err(ticket_file.error("SELF_BOOTSTRAP_TICKET"));
            }
            if !bootstrap_ids.insert(peer) {
                return Err(ticket_file.error("BOOTSTRAP_ALREADY_CONFIGURED"));
            }
            if scope.is_some() {
                lab_endpoints.extend(endpoints.iter().copied());
            }
            bootstraps.push((ticket, endpoints));
        }
        let business = if host {
            None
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
                    if matches!(address.port(), 0 | 47818) {
                        return Err(Error::Invalid("SERVICE_GUEST_RESERVED_PORT"));
                    }
                    permit
                        .core()
                        .check_bind(mesh_core::native::Protocol::Tcp, address)?;
                } else if !address.ip().is_loopback() || address.port() == 47818 {
                    return Err(Error::Invalid("SERVICE_GUEST_LOOPBACK_BIND_REQUIRED"));
                }
                Ok(address)
            })
            .transpose()?;
        let access = match (permit, scope) {
            (Some(permit), _) => TransportAccess::Native(permit),
            (None, Some(scope)) => TransportAccess::Lab(scope),
            (None, None) => return Err(cfg.child("scope").invalid()),
        };
        Ok(Self {
            identity,
            enrollment: enrollment::Config {
                ticket,
                authorities: roots,
                sequence_file,
                legacy_mode,
            },
            binds,
            access,
            directory,
            initialize,
            initial,
            duration,
            control_socket,
            tcp,
            connectivity,
            statistics_mode,
            statistics_endpoint: statistics_endpoint.map(str::to_owned),
            path_mode,
            aggregate,
            exposure_enabled,
            management: requested.or(stored),
            signer,
            bootstraps,
            business,
            guest_bind,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_keys_name_the_member_config_location() {
        for (bytes, path) in [
            (
                &br#"{"scope":"hidden scope","scop\u0065":"another value"}"#[..],
                "$.scope",
            ),
            (
                &br#"{"bootstraps":[{"ticket_file":"hidden file","ticket_file":"another value"}]}"#
                    [..],
                "$.bootstraps[0].ticket_file",
            ),
            (
                &br#"{"unknown":[[{"nested":false,"nested":true}]]}"#[..],
                "$.unknown[0][0].nested",
            ),
        ] {
            let error = parse_json(bytes).unwrap_err().to_string();
            assert!(
                error.ends_with(&format!("DUPLICATE_MEMBER_CONFIG_KEY: {path}")),
                "{error}"
            );
            assert!(!error.contains("hidden") && !error.contains("another value"));
        }
        assert!(parse_json(br#"{"nested":[{"key":true},{"key":false}]}"#).is_ok());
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
}
