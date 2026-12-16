//! `show` 与 `stats` 的只读派生视图。
//!
//! 两者都只通过本地控制入口查询：`status` 是必需的，`statistics` 只用来取计数快照和 daemon
//! 自己的单调时钟。输出只用响应里已有的字段，不建 Path、不探测对端、不为缺失值补零，也不写
//! stderr：失败只返回稳定错误码，由调用方决定退出码和提示。
//!
//! `statistics` 不可得不算整条命令失败：`stats` 仍写出 status 部分的完整文档并返回
//! `STATS_STATISTICS_UNAVAILABLE`，调用方据此以退出码 5 交付。此时 stdout 仍是完整可解析的
//! `bee.stats.v1`，只有 `statistics` 部分不可得并附 `statistics_error`。
mod display;
mod document;

use bee::{
    KernelDataplaneMode, KernelDataplaneStatus, KernelPolicyStatus, KernelPreference,
    PlatformStatus,
};
use bee_core::{Error, Result};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, io::Write, path::Path};

/// 输出格式的固定版本；字段增删必须换版本。
const SCHEMA: &str = "bee.stats.v1";
/// 与 `status.path_metrics_transport_order`、`statistics.transport_order` 一致的顺序。
const TRANSPORTS: [&str; 4] = bee_core::transport::TransportKind::NAMES;

fn invalid(code: &'static str) -> Error {
    Error::Invalid(code)
}

fn object<'a>(value: &'a Value, key: &str, code: &'static str) -> Result<&'a Value> {
    value
        .get(key)
        .filter(|value| value.is_object())
        .ok_or_else(|| invalid(code))
}

fn array<'a>(value: &'a Value, key: &str, code: &'static str) -> Result<&'a [Value]> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| invalid(code))
}

fn number(value: &Value, key: &str, code: &'static str) -> Result<u64> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid(code))
}

fn flag(value: &Value, key: &str, code: &'static str) -> Result<bool> {
    value
        .get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| invalid(code))
}

fn text<'a>(value: &'a Value, key: &str, code: &'static str) -> Result<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid(code))
}

/// 可选的字符串数组：缺失当空列表，不打印占位。
fn strings<'a>(value: &'a Value, key: &str) -> Vec<&'a str> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(|values| values.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

pub(crate) enum Failure {
    Control(Error),
    Rejected(Option<String>),
    Render(Error),
    Incomplete,
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Render(error)
    }
}

impl Failure {
    pub(crate) fn exit_code(&self) -> u8 {
        match self {
            Self::Rejected(_) => 3,
            Self::Control(Error::OutcomeUnknown { .. }) => 4,
            Self::Incomplete => 5,
            _ => 1,
        }
    }

    pub(crate) fn hint_code(&self, command: &str) -> String {
        match self {
            Self::Control(error) | Self::Render(error) => error.code().to_owned(),
            Self::Rejected(_) => format!("{command}_CONTROL_REJECTED"),
            Self::Incomplete => "STATS_STATISTICS_UNAVAILABLE".into(),
        }
    }

    pub(crate) fn message(&self, command: &str) -> String {
        match self {
            Self::Control(error @ Error::OutcomeUnknown { .. }) | Self::Render(error) => {
                error.to_string()
            }
            Self::Control(_) => format!("{command}_CONTROL_FAILED"),
            Self::Rejected(_) => format!("{command}_CONTROL_REJECTED"),
            Self::Incomplete => "STATS_STATISTICS_UNAVAILABLE".into(),
        }
    }

    fn statistics_reason(self) -> String {
        match self {
            Self::Rejected(Some(reason)) => reason,
            _ => self.message("STATS"),
        }
    }
}

fn query(socket: &Path, op: &str) -> std::result::Result<Value, Failure> {
    let command = json!({"op": op}).to_string();
    let value = bee_node::control(socket, &command).map_err(Failure::Control)?;
    if value["event"] == "command_error" {
        return Err(Failure::Rejected(
            value["reason"].as_str().map(str::to_owned),
        ));
    }
    Ok(value)
}

/// 只用来把路径过期时间换算成相对秒；这次附带查询失败只是少了刻度，不影响主结果。
fn statistics_monotonic(socket: &Path) -> Option<u64> {
    let value = query(socket, "statistics").ok()?;
    value.get("snapshot")?.get("monotonic_ms")?.as_u64()
}

/// `scheduler.paths[]` 的一项：已安装路径的 status 视图。
struct InstalledPath<'a> {
    path: &'a str,
    peer: &'a str,
    next_hop: &'a str,
    kind: String,
    local: &'a str,
    dev: Option<&'a str>,
    remote: &'a str,
    expires_at_ms: u64,
}

impl<'a> InstalledPath<'a> {
    fn parse(value: &'a Value, code: &'static str) -> Result<Self> {
        Ok(Self {
            path: text(value, "path", code)?,
            peer: text(value, "peer", code)?,
            next_hop: text(value, "next_hop", code)?,
            // status 用 Debug 名字给出传输种类，输出统一成小写。
            kind: text(value, "kind", code)?.to_ascii_lowercase(),
            local: text(value, "local", code)?,
            dev: value
                .get("dev")
                .and_then(Value::as_str)
                .filter(|dev| !dev.is_empty()),
            remote: text(value, "remote", code)?,
            expires_at_ms: number(value, "expires_at_ms", code)?,
        })
    }

    /// 下一跳就是本对端时才是直连。
    fn direct(&self) -> bool {
        self.next_hop == self.peer
    }
}

/// 一种传输方向上的四个累计值；帧与字节分开，不互相推算。
#[derive(Clone, Copy)]
struct Counters {
    tx_frames: u64,
    tx_bytes: u64,
    rx_frames: u64,
    rx_bytes: u64,
}

impl Counters {
    const ZERO: Self = Self {
        tx_frames: 0,
        tx_bytes: 0,
        rx_frames: 0,
        rx_bytes: 0,
    };

    fn silent(&self) -> bool {
        self.tx_frames == 0 && self.tx_bytes == 0 && self.rx_frames == 0 && self.rx_bytes == 0
    }
}

/// `path_metrics[]` 的一项。`None` 保留真实的未知样本，不写成 0。
struct Metrics {
    probe_sent: u64,
    probe_received: u64,
    rx_frames: u64,
    rx_bytes: u64,
    rtt_us: Option<u64>,
    loss_ppm: Option<u64>,
    via_relay: bool,
    transports: [Counters; 4],
}

/// 没有 metrics 记录的路径按零流量读出：缺记录只说明没观测到，不是补齐。
static NO_METRICS: Metrics = Metrics {
    probe_sent: 0,
    probe_received: 0,
    rx_frames: 0,
    rx_bytes: 0,
    rtt_us: None,
    loss_ppm: None,
    via_relay: false,
    transports: [Counters::ZERO; 4],
};

impl Metrics {
    fn parse(value: &Value, code: &'static str) -> Result<Self> {
        Ok(Self {
            probe_sent: number(value, "probe_sent", code)?,
            probe_received: number(value, "probe_received", code)?,
            // Hop/Label 校验通过的接收帧；不含 TCP framing。
            rx_frames: number(value, "rx_verified_frames", code)?,
            rx_bytes: number(value, "rx_verified_bytes", code)?,
            // null 表示还没有应用探针样本，保持未知。
            rtt_us: value.get("rtt_us").and_then(Value::as_u64),
            loss_ppm: value.get("loss_ppm").and_then(Value::as_u64),
            via_relay: flag(value, "via_relay", code)?,
            transports: transports_of(
                array(value, "transports", code)?,
                "tx_frames",
                "rx_frames",
                code,
            )?,
        })
    }

    /// 任一分方向的帧或字节非零就算有流量；只认已记录的累计值。
    fn silent(&self) -> bool {
        self.transports.iter().all(Counters::silent)
    }

    /// 没有任何流量就不说方向；有流量时才按安装时的证据分直连或中继。
    fn observed(&self) -> &'static str {
        if self.silent() {
            "none"
        } else if self.via_relay {
            "relay"
        } else {
            "direct"
        }
    }
}

/// 控制响应中的数值按位置编码，顺序不一致时不能套用本机标签。
fn check_transport_order(value: &Value, key: &str, code: &'static str) -> Result<()> {
    if !array(value, key, code)?
        .iter()
        .map(Value::as_str)
        .eq(TRANSPORTS.map(Some))
    {
        return Err(invalid(code));
    }
    Ok(())
}

fn transports_of(
    values: &[Value],
    tx_frames: &str,
    rx_frames: &str,
    code: &'static str,
) -> Result<[Counters; 4]> {
    if values.len() != TRANSPORTS.len() {
        return Err(invalid(code));
    }
    let mut counters = [Counters::ZERO; 4];
    for (slot, value) in counters.iter_mut().zip(values) {
        *slot = Counters {
            tx_frames: number(value, tx_frames, code)?,
            tx_bytes: number(value, "tx_bytes", code)?,
            rx_frames: number(value, rx_frames, code)?,
            rx_bytes: number(value, "rx_bytes", code)?,
        };
    }
    Ok(counters)
}

/// `diagnostics.neighbors[]` 的一项：只对真邻居存在。
struct Neighbor<'a> {
    configured: Vec<&'a str>,
    live: Vec<&'a str>,
    hop_epoch: bool,
    validated_tuples: u64,
    probes: &'a [Value],
    pmtu: &'a [Value],
}

/// 一个远端成员。`active_paths` 为 `None` 表示它只出现在 `scheduler.paths` 里，
/// 不是 `diagnostics.reachable` 成员，因此没有成员级计数可写。
struct PeerView<'a> {
    node: &'a str,
    name: Option<&'a str>,
    active_paths: Option<u64>,
}

/// `status` 响应的只读整理结果，`show` 与 `stats` 共用同一份字段解读。
struct StatusView<'a> {
    members: u64,
    platform: PlatformStatus,
    bridge: &'a Value,
    mesh: &'a Value,
    native: bool,
    native_closed: bool,
    /// 只读取节点报告的传输策略，不从原生传输能力推断。
    policy: &'static str,
    mode: Option<&'a str>,
    paths_total: u64,
    flows_total: u64,
    paths: Vec<InstalledPath<'a>>,
    metrics: BTreeMap<&'a str, Metrics>,
    neighbors: BTreeMap<&'a str, Neighbor<'a>>,
    peers: Vec<PeerView<'a>>,
}

impl<'a> StatusView<'a> {
    fn parse(status: &'a Value, code: &'static str) -> Result<Self> {
        let platform = PlatformStatus::deserialize(status).map_err(|_| invalid(code))?;
        // 这两块原样交给 `stats`，只校验它们是对象。
        let bridge = object(status, "bridge", code)?;
        let mesh = object(status, "mesh", code)?;
        let capability = object(status, "capability", code)?;
        let scheduler = object(status, "scheduler", code)?;
        let paths = array(scheduler, "paths", code)?
            .iter()
            .map(|path| InstalledPath::parse(path, code))
            .collect::<Result<Vec<_>>>()?;
        check_transport_order(status, "path_metrics_transport_order", code)?;
        let metrics = array(status, "path_metrics", code)?
            .iter()
            .map(|entry| {
                Ok((
                    text(entry, "path", code)?,
                    Metrics::parse(object(entry, "metrics", code)?, code)?,
                ))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        let diagnostics = object(status, "diagnostics", code)?;
        let neighbors = array(diagnostics, "neighbors", code)?
            .iter()
            .map(|neighbor| {
                Ok((
                    text(neighbor, "peer", code)?,
                    Neighbor {
                        configured: strings(neighbor, "configured"),
                        live: strings(neighbor, "live_endpoints"),
                        hop_epoch: flag(neighbor, "hop_epoch_installed", code)?,
                        validated_tuples: number(neighbor, "live_validated_tuples", code)?,
                        probes: neighbor
                            .get("probes")
                            .and_then(Value::as_array)
                            .map(Vec::as_slice)
                            .unwrap_or_default(),
                        pmtu: neighbor
                            .get("pmtu")
                            .and_then(Value::as_array)
                            .map(Vec::as_slice)
                            .unwrap_or_default(),
                    },
                ))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        let mut names = BTreeMap::new();
        if let Some(entries) = status.get("peers").and_then(Value::as_array) {
            for entry in entries {
                if let Some(node) = entry["node"].as_str() {
                    names.entry(node).or_insert_with(|| entry["name"].as_str());
                }
            }
        }
        let mut peers = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        // 先保留可达成员的报告顺序，再补上只出现在路径明细中的对端。
        for reachable in array(diagnostics, "reachable", code)? {
            let node = text(reachable, "peer", code)?;
            seen.insert(node);
            peers.push(PeerView {
                node,
                name: names.get(node).copied().flatten(),
                active_paths: Some(number(reachable, "active_paths", code)?),
            });
        }
        for path in &paths {
            if seen.insert(path.peer) {
                peers.push(PeerView {
                    node: path.peer,
                    name: names.get(path.peer).copied().flatten(),
                    active_paths: None,
                });
            }
        }
        Ok(Self {
            members: number(status, "members", code)?,
            platform,
            bridge,
            mesh,
            native: flag(capability, "native", code)?,
            native_closed: flag(capability, "closed", code)?,
            // 缺字段的旧 daemon 只报告它确实提供了什么：没有 `policy` 就说 `unknown`，
            // 不从 `native` 推断。
            policy: match status.get("policy").and_then(Value::as_str) {
                Some("direct") => "direct",
                Some("file") => "file",
                _ => "unknown",
            },
            // 没有控制器配置时 status 给 null，这里只说没有模式，不猜一个默认值。
            mode: scheduler.get("mode").and_then(Value::as_str),
            paths_total: number(scheduler, "paths_total", code)?,
            flows_total: number(scheduler, "flows_total", code)?,
            paths,
            metrics,
            neighbors,
            peers,
        })
    }

    fn metrics_of(&self, path: &str) -> &Metrics {
        self.metrics.get(path).unwrap_or(&NO_METRICS)
    }

    fn direct_paths(&self) -> usize {
        self.paths.iter().filter(|path| path.direct()).count()
    }

    /// bee.stats.v1 的 route 仅描述首条已报告路径，不代表调度结果。
    fn route(&self, peer: &str) -> &'static str {
        match self.paths.iter().find(|path| path.peer == peer) {
            None => "none",
            Some(path) if path.direct() => "direct",
            Some(_) => "relay",
        }
    }

    /// 对端级别的流量方向：任一条有流量的路径经过中继就报告 relay。
    fn observed(&self, peer: &str) -> &'static str {
        let mut observed = "none";
        for path in self.paths.iter().filter(|path| path.peer == peer) {
            if let Some(metrics) = self.metrics.get(path.path)
                && !metrics.silent()
            {
                match metrics.observed() {
                    "relay" => return "relay",
                    "direct" => observed = "direct",
                    _ => {}
                }
            }
        }
        observed
    }
}

/// `statistics` 响应里 `bee.stats.v1` 需要的部分。
struct StatisticsView {
    event_time: u64,
    monotonic_ms: u64,
    counters: Vec<(String, u64)>,
    gauges: Vec<(String, u64)>,
    drops: Vec<(String, u64)>,
    transports: [Counters; 4],
}

impl StatisticsView {
    fn parse(statistics: &Value, code: &'static str) -> Result<Self> {
        let snapshot = object(statistics, "snapshot", code)?;
        check_transport_order(statistics, "transport_order", "STATS_SCHEMA_MISMATCH")?;
        Ok(Self {
            event_time: number(snapshot, "event_time", code)?,
            monotonic_ms: number(snapshot, "monotonic_ms", code)?,
            counters: paired(
                array(snapshot, "counters", code)?,
                array(statistics, "counter_names", code)?,
            )?,
            gauges: paired(
                array(snapshot, "gauges", code)?,
                array(statistics, "gauge_names", code)?,
            )?,
            drops: paired(
                array(snapshot, "drops", code)?,
                array(statistics, "drop_reasons", code)?,
            )?,
            transports: transports_of(
                array(snapshot, "transports", code)?,
                "tx_packets",
                "rx_packets",
                code,
            )?,
        })
    }
}

/// 名称与数值一一对应；长度不相等是协议不一致，不截断也不补零。
fn paired(values: &[Value], names: &[Value]) -> Result<Vec<(String, u64)>> {
    if values.len() != names.len() {
        return Err(invalid("STATS_SCHEMA_MISMATCH"));
    }
    values
        .iter()
        .zip(names)
        .map(|(value, name)| {
            let name = name
                .as_str()
                .ok_or_else(|| invalid("STATS_SCHEMA_MISMATCH"))?;
            let value = value
                .as_u64()
                .ok_or_else(|| invalid("STATS_SCHEMA_MISMATCH"))?;
            // 名称按给定拼写转小写，值按同下标取，不重排。
            Ok((name.to_ascii_lowercase(), value))
        })
        .collect()
}

/// 计数快照的可得性；不可得时 status 部分照常输出，原因跟着一起交付。
enum Snapshot<'a> {
    Ready(&'a StatisticsView),
    Unavailable(String),
}

impl Snapshot<'_> {
    fn statistics(&self) -> Option<&StatisticsView> {
        match self {
            Self::Ready(statistics) => Some(*statistics),
            Self::Unavailable(_) => None,
        }
    }
}

pub(crate) enum Backend<'a> {
    Userspace,
    Fallback(&'a str),
    Pending,
    Unavailable(&'a str),
    Endpoint(u64),
    Relay,
}

pub(crate) struct Dataplane<'a> {
    pub role: &'static str,
    pub requested: Option<&'a str>,
    pub backend: Backend<'a>,
}

// enabled 只表示选择结果。确认内核转发还要核对节点授权与同次查询的模块状态。
pub(crate) fn dataplane(platform: &PlatformStatus) -> Option<Dataplane<'_>> {
    let endpoint = platform.kernel_endpoint.as_ref()?;
    let relay = platform.kernel_relay.as_ref()?;
    let selected = |policy: &KernelPolicyStatus| {
        policy.enabled || policy.requested.is_some() || policy.fallback_reason.is_some()
    };
    let (role, policy) = match (selected(endpoint), selected(relay)) {
        (true, true) => return None,
        (true, false) => ("endpoint", endpoint),
        (false, true) => ("relay", relay),
        (false, false) => ("member", endpoint),
    };
    let kernel = platform.kernel_dataplane.as_ref();
    let backend = if !policy.enabled {
        match policy.fallback_reason.as_deref() {
            Some(code) => Backend::Fallback(code),
            None if policy.requested.is_none()
                || policy.requested == Some(KernelPreference::Userspace) =>
            {
                Backend::Userspace
            }
            None => return None,
        }
    } else if let Some(error) = kernel.and_then(|status| match status {
        KernelDataplaneStatus::Available { .. } => None,
        KernelDataplaneStatus::Unavailable { error } => Some(error.as_str()),
    }) {
        Backend::Unavailable(error)
    } else {
        let (active, mode, endpoints) = match kernel {
            Some(KernelDataplaneStatus::Available {
                mode,
                active,
                active_endpoints,
                ..
            }) => (*active, Some(*mode), Some(*active_endpoints)),
            _ => (false, None, None),
        };
        let expected = match role {
            "endpoint" => Some(KernelDataplaneMode::Endpoint),
            "relay" => Some(KernelDataplaneMode::Relay),
            _ => None,
        };
        if !policy.active || expected.is_none() || mode != expected || !active {
            Backend::Pending
        } else if role == "relay" {
            Backend::Relay
        } else {
            match endpoints {
                Some(n) if n > 0 => Backend::Endpoint(n),
                _ => Backend::Pending,
            }
        }
    };
    Some(Dataplane {
        role,
        requested: policy.requested.map(KernelPreference::as_str),
        backend,
    })
}

/// JSON 交付本地 status 响应。相对时间只供文本展示，不额外写入机器输出。
pub(crate) fn show(
    socket: &Path,
    json: bool,
    out: &mut impl Write,
) -> std::result::Result<(), Failure> {
    let status = query(socket, "status")?;
    let view = StatusView::parse(&status, "SHOW_BAD_STATUS")?;
    if json {
        writeln!(out, "{status}").map_err(Error::from)?;
    } else {
        // 相对过期时间只能用 daemon 自己的单调时钟；有路径时才多查一次。
        let monotonic = if view.paths.is_empty() {
            None
        } else {
            statistics_monotonic(socket)
        };
        display::show(socket, monotonic, &status, &view, out)?;
    }
    Ok(())
}

/// 稳定的纯 JSON（`json` 为真时一行）或同风格文本；两种形态的字段来源完全相同。
pub(crate) fn stats(
    socket: &Path,
    json: bool,
    out: &mut impl Write,
) -> std::result::Result<(), Failure> {
    const BAD: &str = "STATS_BAD_STATUS";
    let status = query(socket, "status")?;
    let view = StatusView::parse(&status, BAD)?;
    match query(socket, "statistics") {
        Ok(statistics) => {
            let statistics = StatisticsView::parse(&statistics, BAD)?;
            emit(&view, socket, &Snapshot::Ready(&statistics), json, out, BAD)?;
            Ok(())
        }
        Err(failure) => {
            // 快照缺失时仍然交付 status 部分；原因写进 JSON，返回码交给调用方决定。
            let snapshot = Snapshot::Unavailable(failure.statistics_reason());
            emit(&view, socket, &snapshot, json, out, BAD)?;
            Err(Failure::Incomplete)
        }
    }
}

fn emit(
    view: &StatusView,
    socket: &Path,
    snapshot: &Snapshot<'_>,
    json: bool,
    out: &mut impl Write,
    code: &'static str,
) -> Result<()> {
    if json {
        // 一行纯 JSON；固定字段顺序由 `Document` 的声明给出。
        let line = document::encode(view, snapshot).map_err(|_| invalid(code))?;
        writeln!(out, "{line}")?;
        return Ok(());
    }
    display::stats(view, socket, snapshot, out)
}
