//! `show` 与 `stats` 的只读派生视图。
//!
//! 两者都只通过本地控制入口查询：`status` 是必需的，`statistics` 只用来取计数快照和 daemon
//! 自己的单调时钟。输出只用响应里已有的字段，不建 Path、不探测对端、不为缺失值补零，也不写
//! stderr：失败只返回稳定错误码，由调用方决定退出码和提示。
//!
//! `statistics` 不可得不算整条命令失败：`stats` 仍写出 status 部分的完整文档并返回
//! `STATS_STATISTICS_UNAVAILABLE`，调用方据此以退出码 5 交付。此时 stdout 仍是完整可解析的
//! `bee.stats.v1`，只有 `statistics` 部分不可得并附 `statistics_error`。
use bee_core::{Error, Result};
use serde_json::{Value, json};
use std::{collections::BTreeMap, io::Write, path::Path};

/// 输出格式的固定版本；字段增删必须换版本。
const SCHEMA: &str = "bee.stats.v1";
/// 与 `status.path_metrics_transport_order`、`statistics.transport_order` 一致的顺序。
const TRANSPORTS: [&str; 4] = ["udp4", "udp6", "tcp4", "tcp6"];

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

/// 可选的计数：字段缺失就是 0，不从别处推算。
fn count(value: &Value, key: &str) -> u64 {
    value.get(key).and_then(Value::as_u64).unwrap_or(0)
}

/// 可选的字符串数组：缺失当空列表，不打印占位。
fn strings(value: &Value, key: &str) -> Vec<String> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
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
struct InstalledPath {
    path: String,
    peer: String,
    next_hop: String,
    kind: String,
    local: String,
    dev: Option<String>,
    remote: String,
    expires_at_ms: u64,
}

impl InstalledPath {
    fn parse(value: &Value, code: &'static str) -> Result<Self> {
        Ok(Self {
            path: text(value, "path", code)?.to_string(),
            peer: text(value, "peer", code)?.to_string(),
            next_hop: text(value, "next_hop", code)?.to_string(),
            // status 用 Debug 名字给出传输种类，输出统一成小写。
            kind: text(value, "kind", code)?.to_ascii_lowercase(),
            local: text(value, "local", code)?.to_string(),
            dev: value
                .get("dev")
                .and_then(Value::as_str)
                .filter(|dev| !dev.is_empty())
                .map(str::to_owned),
            remote: text(value, "remote", code)?.to_string(),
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
            transports: transports_of(array(value, "transports", code)?, "frames", code)?,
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

/// 四个传输槽依次对应 udp4/udp6/tcp4/tcp6；`frames` 是帧字段名的前缀，
/// 路径指标叫 `tx_frames`，telemetry 叫 `tx_packets`。
fn transports_of(values: &[Value], frames: &str, code: &'static str) -> Result<[Counters; 4]> {
    if values.len() != TRANSPORTS.len() {
        return Err(invalid(code));
    }
    let (tx_frames, rx_frames) = (format!("tx_{frames}"), format!("rx_{frames}"));
    let mut counters = [Counters::ZERO; 4];
    for (slot, value) in counters.iter_mut().zip(values) {
        *slot = Counters {
            tx_frames: number(value, &tx_frames, code)?,
            tx_bytes: number(value, "tx_bytes", code)?,
            rx_frames: number(value, &rx_frames, code)?,
            rx_bytes: number(value, "rx_bytes", code)?,
        };
    }
    Ok(counters)
}

/// `diagnostics.neighbors[]` 的一项：只对真邻居存在。
struct Neighbor {
    configured: Vec<String>,
    live: Vec<String>,
    hop_epoch: bool,
    validated_tuples: u64,
    probes: Vec<Value>,
    pmtu: Vec<Value>,
}

/// 一个远端成员。`active_paths` 为 `None` 表示它只出现在 `scheduler.paths` 里，
/// 不是 `diagnostics.reachable` 成员，因此没有成员级计数可写。
struct PeerView {
    node: String,
    name: Option<String>,
    active_paths: Option<u64>,
}

/// `status` 响应的只读整理结果，`show` 与 `stats` 共用同一份字段解读。
struct StatusView {
    members: u64,
    bridge: Value,
    mesh: Value,
    native: bool,
    native_closed: bool,
    /// Which transport policy the daemon runs: `"file"` for a verified host policy document,
    /// `"direct"` for the production policy that carries no allowlist.
    policy: &'static str,
    mode: Option<String>,
    paths_total: u64,
    flows_total: u64,
    paths: Vec<InstalledPath>,
    metrics: BTreeMap<String, Metrics>,
    neighbors: BTreeMap<String, Neighbor>,
    peers: Vec<PeerView>,
}

impl StatusView {
    fn parse(status: &Value, code: &'static str) -> Result<Self> {
        // 这两块原样交给 `stats`，只校验它们是对象。
        let bridge = object(status, "bridge", code)?.clone();
        let mesh = object(status, "mesh", code)?.clone();
        let capability = object(status, "capability", code)?;
        let scheduler = object(status, "scheduler", code)?;
        let paths = array(scheduler, "paths", code)?
            .iter()
            .map(|path| InstalledPath::parse(path, code))
            .collect::<Result<Vec<_>>>()?;
        let metrics = array(status, "path_metrics", code)?
            .iter()
            .map(|entry| {
                Ok((
                    text(entry, "path", code)?.to_string(),
                    Metrics::parse(object(entry, "metrics", code)?, code)?,
                ))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        let diagnostics = object(status, "diagnostics", code)?;
        let neighbors = array(diagnostics, "neighbors", code)?
            .iter()
            .map(|neighbor| {
                Ok((
                    text(neighbor, "peer", code)?.to_string(),
                    Neighbor {
                        configured: strings(neighbor, "configured"),
                        live: strings(neighbor, "live_endpoints"),
                        hop_epoch: flag(neighbor, "hop_epoch_installed", code)?,
                        validated_tuples: number(neighbor, "live_validated_tuples", code)?,
                        probes: neighbor
                            .get("probes")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default(),
                        pmtu: neighbor
                            .get("pmtu")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default(),
                    },
                ))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        let mut peers = array(diagnostics, "reachable", code)?
            .iter()
            .map(|reachable| {
                Ok(PeerView {
                    node: text(reachable, "peer", code)?.to_string(),
                    name: None,
                    active_paths: Some(number(reachable, "active_paths", code)?),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        // paths 里出现、却不在 reachable 的对端仍要列出，中继下一跳不会从 show 里消失。
        for path in &paths {
            if !peers.iter().any(|peer| peer.node == path.peer) {
                peers.push(PeerView {
                    node: path.peer.clone(),
                    name: None,
                    active_paths: None,
                });
            }
        }
        if let Some(names) = status.get("peers").and_then(Value::as_array) {
            for peer in &mut peers {
                peer.name = names
                    .iter()
                    .find(|entry| entry.get("node").and_then(Value::as_str) == Some(&peer.node))
                    .and_then(|entry| entry.get("name"))
                    .and_then(Value::as_str)
                    .map(str::to_owned);
            }
        }
        Ok(Self {
            members: number(status, "members", code)?,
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
            mode: scheduler
                .get("mode")
                .and_then(Value::as_str)
                .map(str::to_string),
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
            if let Some(metrics) = self.metrics.get(&path.path)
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

    fn capability(&self) -> &'static str {
        match (self.native, self.native_closed) {
            (false, _) => "absent",
            (true, true) => "closed",
            (true, false) => "open",
        }
    }

    /// 文本视图里的一行：策略名与它所隐含的 allowlist 事实分开写。
    fn policy_line(&self) -> &'static str {
        match self.policy {
            "direct" => "direct (no host allowlist; unicast targets only)",
            "file" => "file (declared host/endpoint allowlist)",
            _ => "unknown",
        }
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
            transports: transports_of(array(snapshot, "transports", code)?, "packets", code)?,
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

/// 没有样本时写 unknown；不拿 0 冒充 RTT 或丢包率。
fn sample(value: Option<u64>) -> String {
    value.map_or_else(|| "unknown".to_string(), |value| value.to_string())
}

fn write_mtu_probe(out: &mut impl Write, mtu: &Value) -> Result<()> {
    writeln!(
        out,
        " confirmed={} cap={} probe={} failures={} valid_for_ms={} event={}",
        sample(mtu["confirmed_frame_bytes"].as_u64()),
        sample(mtu["observed_cap_bytes"].as_u64()),
        sample(mtu["probe_size_bytes"].as_u64()),
        sample(mtu["probe_count"].as_u64()),
        sample(mtu["valid_for_ms"].as_u64()),
        mtu["last_event"].as_str().unwrap_or("unknown"),
    )?;
    Ok(())
}

fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

/// 过期时间：有 daemon 的单调毫秒就写相对秒，否则照实写绝对刻度。
fn expiry(expires_at_ms: u64, monotonic: Option<u64>) -> String {
    let Some(now) = monotonic else {
        return format!("expires at {expires_at_ms}ms");
    };
    let remaining = i128::from(expires_at_ms) - i128::from(now);
    let seconds = remaining / 1000;
    if remaining >= 0 {
        format!("expires in {seconds}s")
    } else {
        format!("expired {}s ago", -seconds)
    }
}

/// 剩余租期；两个刻度都来自 daemon 的单调时钟，负值照实保留。
fn expires_in(expires_at_ms: u64, monotonic_ms: u64) -> i64 {
    let remaining = i128::from(expires_at_ms) - i128::from(monotonic_ms);
    remaining.clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

/// 一种传输的四个累计值。字段顺序固定，帧数与字节数不互相推算。
#[derive(serde::Serialize)]
struct TransportCounters {
    tx_frames: u64,
    tx_bytes: u64,
    rx_frames: u64,
    rx_bytes: u64,
}

/// 四个传输槽按 udp4/udp6/tcp4/tcp6 声明，输出顺序因此与 `TRANSPORTS` 一致，
/// 不依赖 map 的键排序。
#[derive(serde::Serialize)]
struct Transports {
    udp4: TransportCounters,
    udp6: TransportCounters,
    tcp4: TransportCounters,
    tcp6: TransportCounters,
}

fn transports_json(counters: &[Counters; 4]) -> Transports {
    let slot = |index: usize| TransportCounters {
        tx_frames: counters[index].tx_frames,
        tx_bytes: counters[index].tx_bytes,
        rx_frames: counters[index].rx_frames,
        rx_bytes: counters[index].rx_bytes,
    };
    Transports {
        udp4: slot(0),
        udp6: slot(1),
        tcp4: slot(2),
        tcp6: slot(3),
    }
}

/// 一个带名字的累计值；名称表与数值表同下标配对，不重排。
#[derive(serde::Serialize)]
struct Named<'a> {
    name: &'a str,
    value: u64,
}

fn named(values: &[(String, u64)]) -> Vec<Named<'_>> {
    values
        .iter()
        .map(|(name, value)| Named {
            name: name.as_str(),
            value: *value,
        })
        .collect()
}

/// 固定声明字段：单位不是本地化文本，也不随查询变化。
#[derive(serde::Serialize)]
struct Units {
    bytes: &'static str,
    frames: &'static str,
    rtt_us: &'static str,
    loss_ppm: &'static str,
    /// `paths[].expires_in_ms` 的单位：相对同一响应里 `monotonic_ms` 的毫秒数。
    expires_in_ms: &'static str,
}

const UNITS: Units = Units {
    bytes: "bytes",
    frames: "frames",
    rtt_us: "microseconds",
    loss_ppm: "parts_per_million",
    expires_in_ms: "milliseconds_relative_to_monotonic_ms",
};

#[derive(serde::Serialize)]
struct Native {
    present: bool,
    closed: bool,
    /// 策略名来自 daemon 自己的报告，不从 `present` 推断。
    policy: &'static str,
}

#[derive(serde::Serialize)]
struct SchedulerStats<'a> {
    mode: &'a str,
    paths_total: u64,
    flows_total: u64,
    direct_paths: u64,
    relay_paths: u64,
}

#[derive(serde::Serialize)]
struct PathStats<'a> {
    path: &'a str,
    peer: &'a str,
    next_hop: &'a str,
    direct: bool,
    kind: &'a str,
    /// 相对 daemon 单调时钟的剩余租期；没有快照时可算不出来。
    expires_in_ms: Option<i64>,
    /// 没有应用探针样本时是 null，不是 0。
    rtt_us: Option<u64>,
    loss_ppm: Option<u64>,
    probe_sent: u64,
    probe_received: u64,
    transports: Transports,
    observed: &'static str,
}

#[derive(serde::Serialize)]
struct MemberStats<'a> {
    node: &'a str,
    active_paths: u64,
    /// 不是本端邻居时字段整体省略：未知不等于没有 hop epoch。
    #[serde(skip_serializing_if = "Option::is_none")]
    hop_epoch_installed: Option<bool>,
    /// 同上：没有邻居事实时不写 0。
    #[serde(skip_serializing_if = "Option::is_none")]
    validated_tuples: Option<u64>,
    /// 每项是邻居端点的探测统计，不代表端到端路径质量。
    #[serde(skip_serializing_if = "Option::is_none")]
    neighbor_probes: Option<&'a [Value]>,
    route: &'static str,
    observed: &'static str,
}

/// 快照不可得的原因。所有权在最外层，避免文档的生命周期跟着临时字符串走。
#[derive(serde::Serialize)]
struct StatisticsError {
    reason: String,
}

/// `bee.stats.v1` 的全部字段。声明顺序就是输出顺序，与 `SCHEMA` 一起构成跨版本契约；
/// 追加不适用时才有的片段用 `skip_serializing_if`，不写空数组或占位值。
///
/// `event_time`、`monotonic_ms` 来自 `statistics`，`paths[].expires_in_ms` 却由它和 `status`
/// 里各路径的 `expires_at_ms` 相减得到。两个时间戳来自两次独立查询，中间隔一次控制往返，因此
/// 剩余租期只在同一响应内可精确比较，跨查询相减有最多一个往返的偏差。
#[derive(serde::Serialize)]
struct Document<'a> {
    schema: &'static str,
    /// 只来自 daemon 的快照，不用本地当前时间冒充。
    event_time: Option<u64>,
    monotonic_ms: Option<u64>,
    /// 计数从进程启动累计，只在进程重启后归零；一次查询不清零。
    scope: &'static str,
    reset_on: &'static str,
    units: Units,
    members: u64,
    native: Native,
    bridge: &'a Value,
    mesh: &'a Value,
    scheduler: SchedulerStats<'a>,
    paths: Vec<PathStats<'a>>,
    members_detail: Vec<MemberStats<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    counters: Option<Vec<Named<'a>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gauges: Option<Vec<Named<'a>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    drops: Option<Vec<Named<'a>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    transports: Option<Transports>,
    #[serde(skip_serializing_if = "Option::is_none")]
    statistics_error: Option<StatisticsError>,
}

fn path_stats<'a>(
    view: &'a StatusView,
    path: &'a InstalledPath,
    monotonic: Option<u64>,
) -> PathStats<'a> {
    let metrics = view.metrics_of(&path.path);
    PathStats {
        path: &path.path,
        peer: &path.peer,
        next_hop: &path.next_hop,
        direct: path.direct(),
        kind: &path.kind,
        expires_in_ms: monotonic.map(|now| expires_in(path.expires_at_ms, now)),
        rtt_us: metrics.rtt_us,
        loss_ppm: metrics.loss_ppm,
        probe_sent: metrics.probe_sent,
        probe_received: metrics.probe_received,
        transports: transports_json(&metrics.transports),
        observed: metrics.observed(),
    }
}

/// 一个 reachable 成员的详情；只出现在 paths 里的对端没有成员计数，不在这里编造。
fn member_stats<'a>(view: &'a StatusView, peer: &'a PeerView) -> Option<MemberStats<'a>> {
    let active_paths = peer.active_paths?;
    let neighbor = view.neighbors.get(&peer.node);
    Some(MemberStats {
        node: &peer.node,
        active_paths,
        hop_epoch_installed: neighbor.map(|neighbor| neighbor.hop_epoch),
        validated_tuples: neighbor.map(|neighbor| neighbor.validated_tuples),
        neighbor_probes: neighbor.map(|neighbor| neighbor.probes.as_slice()),
        route: view.route(&peer.node),
        observed: view.observed(&peer.node),
    })
}

/// 一份 `bee.stats.v1` 文档；`statistics` 不可得时保留 status 部分并附上原因。
fn document<'a>(view: &'a StatusView, snapshot: &'a Snapshot<'_>) -> Document<'a> {
    let statistics = snapshot.statistics();
    let monotonic = statistics.map(|statistics| statistics.monotonic_ms);
    let direct = view.direct_paths();
    Document {
        schema: SCHEMA,
        event_time: statistics.map(|statistics| statistics.event_time),
        monotonic_ms: monotonic,
        scope: "process_lifetime",
        reset_on: "process_restart",
        units: UNITS,
        members: view.members,
        native: Native {
            present: view.native,
            closed: view.native_closed,
            policy: view.policy,
        },
        bridge: &view.bridge,
        mesh: &view.mesh,
        scheduler: SchedulerStats {
            mode: view.mode.as_deref().unwrap_or("none"),
            paths_total: view.paths_total,
            flows_total: view.flows_total,
            direct_paths: direct as u64,
            relay_paths: (view.paths.len() - direct) as u64,
        },
        paths: view
            .paths
            .iter()
            .map(|path| path_stats(view, path, monotonic))
            .collect(),
        members_detail: view
            .peers
            .iter()
            .filter_map(|peer| member_stats(view, peer))
            .collect(),
        counters: statistics.map(|statistics| named(&statistics.counters)),
        gauges: statistics.map(|statistics| named(&statistics.gauges)),
        drops: statistics.map(|statistics| named(&statistics.drops)),
        transports: statistics.map(|statistics| transports_json(&statistics.transports)),
        // 原因来自 owner 的拒绝回执；调用方据返回的错误码决定退出码。
        statistics_error: match snapshot {
            Snapshot::Ready(_) => None,
            Snapshot::Unavailable(reason) => Some(StatisticsError {
                reason: reason.to_string(),
            }),
        },
    }
}

fn show_connectivity(status: &Value, out: &mut impl Write) -> Result<()> {
    let Some(connectivity) = status.get("connectivity").filter(|v| v.is_object()) else {
        return Ok(());
    };
    writeln!(out, "  connectivity:")?;
    let dht = &connectivity["dht"];
    if let Some(enabled) = dht["enabled"].as_bool() {
        let state = if dht["feature_available"].as_bool() == Some(false) {
            "unavailable"
        } else if enabled {
            "enabled"
        } else {
            "disabled"
        };
        write!(out, "    dht: {state}")?;
        if enabled {
            if let Some(hints) = dht["hints_count"].as_u64() {
                write!(out, " hints={hints}")?;
            }
            if let Some(error) = dht["last_error"].as_str() {
                write!(out, " lookup_error={error}")?;
            }
            if dht["announce_enabled"].as_bool() == Some(true) {
                write!(out, " announce=enabled")?;
            }
            if let Some(error) = dht["last_announce_error"].as_str() {
                write!(out, " announce_error={error}")?;
            }
        }
        writeln!(out)?;
    }
    if let Some(mapping) = connectivity.get("mapping") {
        match (mapping["local"].as_str(), mapping["external"].as_str()) {
            (Some(local), Some(external)) => {
                writeln!(out, "    mapping: {local} -> {external} (gateway reported)")?;
            }
            _ => writeln!(out, "    mapping: no active observation")?,
        }
    }
    if let Some(stun) = connectivity["stun"].as_array() {
        let mut endpoints = std::collections::BTreeSet::new();
        for entry in stun {
            if let (Some(socket), Some(external)) =
                (entry["socket"].as_u64(), entry["external"].as_str())
            {
                endpoints.insert((socket, external));
            }
        }
        if endpoints.is_empty() {
            writeln!(out, "    stun: no active observations")?;
        } else {
            for (socket, endpoint) in endpoints {
                writeln!(out, "    stun: socket={socket} external={endpoint}")?;
            }
        }
    }
    if let Some(punch) = connectivity["punch"].as_array() {
        let proved = punch
            .iter()
            .filter(|round| {
                round["candidates"].as_array().is_some_and(|candidates| {
                    candidates
                        .iter()
                        .any(|candidate| candidate["proved"].as_bool() == Some(true))
                })
            })
            .count();
        writeln!(
            out,
            "    punch: rounds={} with_proved_tuple={proved}",
            punch.len()
        )?;
    }
    Ok(())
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
pub(crate) fn dataplane(status: &Value) -> Option<Dataplane<'_>> {
    let endpoint = &status["kernel_endpoint"];
    let relay = &status["kernel_relay"];
    let selected = |policy: &Value| {
        Some(
            policy["enabled"].as_bool()?
                || !policy["requested"].is_null()
                || !policy["fallback_reason"].is_null(),
        )
    };
    let (role, policy) = match (selected(endpoint)?, selected(relay)?) {
        (true, true) => return None,
        (true, false) => ("endpoint", endpoint),
        (false, true) => ("relay", relay),
        (false, false) => ("member", endpoint),
    };
    let kernel = &status["kernel_dataplane"];
    let backend = if policy["enabled"] == false {
        match policy["fallback_reason"].as_str() {
            Some(code) => Backend::Fallback(code),
            None if policy["requested"].is_null() || policy["requested"] == "userspace" => {
                Backend::Userspace
            }
            None => return None,
        }
    } else if let Some(error) = kernel["error"].as_str() {
        Backend::Unavailable(error)
    } else if policy["active"] != true || kernel["mode"] != role || kernel["active"] != true {
        Backend::Pending
    } else if role == "relay" {
        Backend::Relay
    } else {
        match kernel["active_endpoints"].as_u64() {
            Some(n) if n > 0 => Backend::Endpoint(n),
            _ => Backend::Pending,
        }
    };
    Some(Dataplane {
        role,
        requested: policy["requested"].as_str(),
        backend,
    })
}

fn show_dataplane(status: &Value, out: &mut impl Write) -> Result<()> {
    let Some(view) = dataplane(status) else {
        if status.get("kernel_endpoint").is_some() || status.get("kernel_relay").is_some() {
            writeln!(out, "  dataplane: unknown")?;
        }
        return Ok(());
    };
    write!(out, "  dataplane: role={}", view.role)?;
    if let Some(requested) = view.requested {
        write!(out, " requested={requested}")?;
    }
    match view.backend {
        Backend::Userspace => writeln!(out, " backend=userspace")?,
        Backend::Fallback(code) => writeln!(out, " backend=userspace fallback={code}")?,
        Backend::Pending => writeln!(out, " backend=kernel binding=unconfirmed")?,
        Backend::Unavailable(error) => {
            writeln!(out, " backend=kernel binding=unknown error={error}")?
        }
        Backend::Endpoint(n) => {
            writeln!(out, " backend=kernel binding=active active_endpoints={n}")?
        }
        Backend::Relay => writeln!(out, " backend=kernel binding=active")?,
    }
    Ok(())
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
        show_text(socket, &status, &view, out)?;
    }
    Ok(())
}

fn show_text(socket: &Path, status: &Value, view: &StatusView, out: &mut impl Write) -> Result<()> {
    const BAD: &str = "SHOW_BAD_STATUS";
    // 相对过期时间只能用 daemon 自己的单调时钟；有路径时才多查一次。
    let monotonic = if view.paths.is_empty() {
        None
    } else {
        statistics_monotonic(socket)
    };
    let direct = view.direct_paths();
    writeln!(out, "interface: bee")?;
    writeln!(out, "  control socket: {}", socket.display())?;
    writeln!(out, "  members: {}", view.members)?;
    show_dataplane(status, out)?;
    writeln!(
        out,
        "  routes: {} (direct {direct}, relay {})",
        view.paths.len(),
        view.paths.len() - direct,
    )?;
    // status 最多报告 64 条路径；被截断时明说，免得读成只有这些。
    if view.paths_total > view.paths.len() as u64 {
        writeln!(
            out,
            "  paths reported: {} of {}",
            view.paths.len(),
            view.paths_total
        )?;
    }
    writeln!(
        out,
        "  bridge: reads={} writes={} dropped={} sent={} queued={}",
        count(&view.bridge, "reads"),
        count(&view.bridge, "writes"),
        count(&view.bridge, "dropped"),
        count(&view.bridge, "sent"),
        count(&view.bridge, "queued_packets"),
    )?;
    writeln!(
        out,
        "  mesh: sent_data={} delivered={} dropped={}",
        count(&view.mesh, "sent_data"),
        count(&view.mesh, "delivered"),
        count(&view.mesh, "dropped"),
    )?;
    if view.mesh.get("reassembly_expired").is_some() {
        writeln!(
            out,
            "  reassembly: expired={} evicted={}",
            number(&view.mesh, "reassembly_expired", BAD)?,
            number(&view.mesh, "reassembly_evicted", BAD)?,
        )?;
    }
    for name in ["path_wait", "aggregate_queue"] {
        let Some(queue) = view.bridge.get(name) else {
            continue;
        };
        let sent = number(queue, "sent", BAD)?;
        let total = number(queue, "total_wait_ms", BAD)?;
        write!(
            out,
            "  {name}: pending={} sent={sent} avg_ms={} max_ms={} full={} invalidated={} send_failed={}",
            number(queue, "pending", BAD)?,
            sample(total.checked_div(sent)),
            number(queue, "max_wait_ms", BAD)?,
            number(queue, "full", BAD)?,
            number(queue, "invalidated", BAD)?,
            number(queue, "send_failed", BAD)?,
        )?;
        if name == "path_wait" {
            write!(
                out,
                " expired={}",
                number(&view.bridge, "path_wait_expired", BAD)?
            )?;
        }
        writeln!(out)?;
    }
    let frames_too_small = count(&view.mesh["drop_reasons"], "MTU_TOO_SMALL");
    if frames_too_small > 0 {
        writeln!(out, "  mtu: frames_too_small={frames_too_small}")?;
    }
    writeln!(out, "  native capability: {}", view.capability())?;
    writeln!(out, "  transport policy: {}", view.policy_line())?;
    show_connectivity(status, out)?;
    if let Some(mappings) = status["peering"]["mappings"].as_array() {
        for mapping in mappings {
            let context = text(mapping, "context", BAD)?;
            let gateway = text(mapping, "local_gateway", BAD)?;
            let role = text(mapping, "role", BAD)?;
            let handshake = text(mapping, "handshake", BAD)?;
            writeln!(
                out,
                "  peering: {context} role={role} gateway={gateway} handshake={handshake}"
            )?;
            if let Some(keepalive) = mapping.get("keepalive") {
                writeln!(
                    out,
                    "    peering keepalive: interval_ms={} pending={} deprioritized={} local_mtu_blocked={} remote_mtu_blocked={}",
                    number(keepalive, "interval_ms", BAD)?,
                    number(keepalive, "pending", BAD)?,
                    yes_no(flag(keepalive, "deprioritized", BAD)?),
                    yes_no(flag(keepalive, "local_mtu_blocked", BAD)?),
                    yes_no(flag(keepalive, "remote_mtu_blocked", BAD)?)
                )?;
            }
            if let Some(dns) = mapping.get("dns") {
                let state = text(dns, "state", BAD)?;
                write!(out, "    peering dns: state={state}")?;
                if state == "ready" {
                    write!(out, " candidates={}", number(dns, "candidates", BAD)?)?;
                }
                writeln!(out)?;
            }
            if let Some(declaration) = mapping.get("declaration") {
                let auto = flag(declaration, "auto_renew", BAD)?;
                write!(
                    out,
                    "    peering declaration: phase={} auto_renew={} local_expires={} remote_expires={}",
                    text(declaration, "phase", BAD)?,
                    yes_no(auto),
                    number(declaration, "local_expires", BAD)?,
                    number(declaration, "remote_expires", BAD)?,
                )?;
                if auto {
                    write!(
                        out,
                        " local_declaration_expires={}",
                        number(declaration, "local_declaration_expires", BAD)?
                    )?;
                }
                writeln!(out)?;
            }
            if let Some(transit) = mapping.get("transit") {
                writeln!(
                    out,
                    "    peering transit: configured={} earliest_expires={} expired={} withdrawn={} root_revoked={} pending_ack={}",
                    number(transit, "configured", BAD)?,
                    number(transit, "earliest_expires", BAD)?,
                    number(transit, "expired", BAD)?,
                    number(transit, "withdrawn", BAD)?,
                    number(transit, "root_revoked", BAD)?,
                    number(transit, "pending_ack", BAD)?,
                )?;
            }
            if let Some(control) = mapping.get("control") {
                writeln!(
                    out,
                    "    peering control: sessions_established={} continuous_rekeys={} keepalive_sent={} keepalive_acked={}",
                    number(control, "sessions_established", BAD)?,
                    number(control, "continuous_rekeys", BAD)?,
                    number(control, "keepalive_sent", BAD)?,
                    number(control, "keepalive_acked", BAD)?,
                )?;
            }
            if let Some(traffic) = mapping.get("traffic").filter(|value| !value.is_null()) {
                writeln!(
                    out,
                    "    peering DATA: tx_frames={} tx_bytes={} rx_frames={} rx_bytes={}",
                    number(traffic, "tx_frames", BAD)?,
                    number(traffic, "tx_bytes", BAD)?,
                    number(traffic, "rx_frames", BAD)?,
                    number(traffic, "rx_bytes", BAD)?,
                )?;
                if traffic.get("tx_packets").is_some() {
                    writeln!(
                        out,
                        "    peering IP: tx_packets={} tx_fragmented_packets={} rx_packets={} rx_reassembled_packets={}",
                        number(traffic, "tx_packets", BAD)?,
                        number(traffic, "tx_fragmented_packets", BAD)?,
                        number(traffic, "rx_packets", BAD)?,
                        number(traffic, "rx_reassembled_packets", BAD)?,
                    )?;
                }
            }
            if let Some(mtu) = mapping.get("pmtu").filter(|value| value.is_object()) {
                write!(
                    out,
                    "    peering pmtu: {} socket={} state={} budget={} local_max={} peer_max={}",
                    text(mtu, "family", BAD)?,
                    sample(mtu["socket"].as_u64()),
                    text(mtu, "state", BAD)?,
                    mtu["frame_budget"]
                        .as_u64()
                        .map_or_else(|| "unusable".into(), |n| n.to_string()),
                    number(mtu, "local_max_bytes", BAD)?,
                    number(mtu, "peer_max_bytes", BAD)?,
                )?;
                write_mtu_probe(out, mtu)?;
            }
            if let Some(reason) = mapping["last_rejection"].as_str() {
                writeln!(out, "    last rejection: {reason}")?;
            }
        }
    }
    for peer in &view.peers {
        writeln!(out)?;
        let node = &peer.node;
        let short = |len| {
            node.get(..len)
                .filter(|prefix| prefix.is_ascii())
                .map(|prefix| format!("{prefix}…"))
                .unwrap_or_else(|| node.clone())
        };
        if let Some(name) = &peer.name {
            writeln!(out, "peer: {} ({})", name, short(8))?;
        } else {
            writeln!(out, "peer: {}", short(16))?;
        }
        // 邻居事实只对真邻居存在；不是邻居就不写这些行，免得被读成"没有 hop epoch"。
        if let Some(neighbor) = view.neighbors.get(&peer.node) {
            if !neighbor.configured.is_empty() {
                writeln!(out, "  configured: {}", neighbor.configured.join(", "))?;
            }
            if !neighbor.live.is_empty() {
                writeln!(out, "  live endpoints: {}", neighbor.live.join(", "))?;
            }
            writeln!(out, "  hop epoch: {}", yes_no(neighbor.hop_epoch))?;
            writeln!(out, "  validated tuples: {}", neighbor.validated_tuples)?;
            for pmtu in &neighbor.pmtu {
                write!(
                    out,
                    "  pmtu: {} {} socket={} state={}",
                    pmtu["family"].as_str().unwrap_or("?"),
                    pmtu["address"].as_str().unwrap_or("?"),
                    sample(pmtu["socket"].as_u64()),
                    pmtu["state"].as_str().unwrap_or("unknown"),
                )?;
                write_mtu_probe(out, pmtu)?;
            }
            for probe in &neighbor.probes {
                let metrics = &probe["metrics"];
                writeln!(
                    out,
                    "  neighbor probe: {} {} socket={} rtt_us={} loss_ppm={} probe={}/{}",
                    probe["transport"].as_str().unwrap_or("?"),
                    probe["address"].as_str().unwrap_or("?"),
                    sample(probe["socket"].as_u64()),
                    sample(metrics["rtt_us"].as_u64()),
                    sample(metrics["loss_ppm"].as_u64()),
                    sample(metrics["probe_sent"].as_u64()),
                    sample(metrics["probe_received"].as_u64())
                )?;
            }
        }
        if let Some(active) = peer.active_paths {
            writeln!(out, "  active paths: {active}")?;
        }
        let mut paths = view
            .paths
            .iter()
            .filter(|path| path.peer == peer.node)
            .peekable();
        if paths.peek().is_none() {
            if peer.active_paths.is_some_and(|n| n > 0) {
                writeln!(out, "  route: not reported")?;
            } else {
                writeln!(out, "  route: none")?;
            }
        }
        for path in paths {
            if path.direct() {
                writeln!(out, "  route: direct")?;
            } else {
                writeln!(out, "  route: relay via {}", path.next_hop)?;
            }
            write!(
                out,
                "  path: {} kind={} local={}",
                path.path, path.kind, path.local,
            )?;
            if let Some(dev) = &path.dev {
                write!(out, " dev={dev}")?;
            }
            writeln!(
                out,
                " remote={} {}",
                path.remote,
                expiry(path.expires_at_ms, monotonic),
            )?;
            let Some(metrics) = view.metrics.get(&path.path) else {
                continue;
            };
            let tx_frames: u64 = metrics
                .transports
                .iter()
                .map(|counter| counter.tx_frames)
                .sum();
            let tx_bytes: u64 = metrics
                .transports
                .iter()
                .map(|counter| counter.tx_bytes)
                .sum();
            writeln!(
                out,
                "  member DATA (this path): tx_frames={} tx_bytes={} rx_frames={} rx_bytes={}",
                tx_frames, tx_bytes, metrics.rx_frames, metrics.rx_bytes,
            )?;
            writeln!(
                out,
                "  application probe: rtt_us={} loss_ppm={}",
                sample(metrics.rtt_us),
                sample(metrics.loss_ppm),
            )?;
            if !metrics.silent() {
                writeln!(out, "  observed: {}", metrics.observed())?;
            }
        }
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
        let line = serde_json::to_string(&document(view, snapshot)).map_err(|_| invalid(code))?;
        writeln!(out, "{line}")?;
        return Ok(());
    }
    write_text(view, socket, snapshot, out)
}

fn write_text(
    view: &StatusView,
    socket: &Path,
    snapshot: &Snapshot<'_>,
    out: &mut impl Write,
) -> Result<()> {
    let direct = view.direct_paths();
    writeln!(out, "interface: bee")?;
    writeln!(out, "  control socket: {}", socket.display())?;
    writeln!(out, "  schema: {SCHEMA}")?;
    writeln!(out, "  scope: process_lifetime (reset on process_restart)")?;
    match snapshot {
        Snapshot::Ready(statistics) => {
            writeln!(out, "  event_time: {}", statistics.event_time)?;
            writeln!(out, "  monotonic_ms: {}", statistics.monotonic_ms)?;
        }
        Snapshot::Unavailable(reason) => {
            writeln!(out, "  statistics: unavailable ({reason})")?;
        }
    }
    writeln!(out, "  members: {}", view.members)?;
    writeln!(
        out,
        "  routes: {} (direct {direct}, relay {})",
        view.paths.len(),
        view.paths.len() - direct,
    )?;
    writeln!(out, "  native capability: {}", view.capability())?;
    writeln!(out, "  transport policy: {}", view.policy_line())?;
    if let Some(sockets) = view.mesh.get("udp_sockets") {
        const BAD: &str = "STATS_BAD_STATUS";
        for socket in sockets.as_array().ok_or_else(|| invalid(BAD))? {
            write!(
                out,
                "  udp socket={} local={} cookie={} scope=socket_lifetime",
                number(socket, "socket", BAD)?,
                socket["local"].as_str().unwrap_or("unknown"),
                socket["cookie"].as_str().unwrap_or("unknown")
            )?;
            let receive = &socket["receive"];
            if receive.is_null() {
                writeln!(out, " receive=unavailable")?;
            } else {
                writeln!(
                    out,
                    " memory_bytes={} buffer_bytes={} socket_drops={}",
                    number(receive, "memory_bytes", BAD)?,
                    number(receive, "buffer_bytes", BAD)?,
                    number(receive, "drops", BAD)?
                )?;
            }
        }
    }
    let Some(statistics) = snapshot.statistics() else {
        return Ok(());
    };
    for (title, values) in [
        ("counters", &statistics.counters),
        ("gauges", &statistics.gauges),
        ("drops", &statistics.drops),
    ] {
        if values.is_empty() {
            continue;
        }
        writeln!(out, "  {title}:")?;
        for (name, value) in values {
            writeln!(out, "    {name}: {value}")?;
        }
    }
    writeln!(out, "  transports:")?;
    for (name, counters) in TRANSPORTS.iter().zip(&statistics.transports) {
        writeln!(
            out,
            "    {name} tx_frames={} tx_bytes={} rx_frames={} rx_bytes={}",
            counters.tx_frames, counters.tx_bytes, counters.rx_frames, counters.rx_bytes,
        )?;
    }
    Ok(())
}
