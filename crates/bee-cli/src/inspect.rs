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

use crate::cli::diagnostic::Exit;
use bee::member_status::{
    BridgeStatus, GovernanceDnsStatus, MemberStatistics, MemberStatus, MeshStatus, MulticastStatus, NeighborPmtuStatus,
    NeighborProbeStatus,
};
use bee::{Client, ClientError};
use bee::{ConnectivitySummary, PeeringStatus, PlatformStatus};
use bee_core::{Error, Result};
use bee_node::metrics::PathMetrics;
use serde::Serialize;
use std::{collections::BTreeMap, io::Write, path::Path};

pub(crate) fn show_relation_dht(
    dht: &bee::PeeringDhtStatus,
    indent: &str,
    out: &mut impl Write,
) -> std::io::Result<()> {
    let flag = |value| if value { "是" } else { "否" };
    let number = |value: Option<u64>| value.map_or_else(|| "-".to_owned(), |n| n.to_string());
    writeln!(
        out,
        "{indent}DHT  配置={} 本地={} 生效={} 固定入口={} DHT候选={} 已确认={} 服务候选={} 部分可用={}",
        dht.configured_mode,
        dht.local_mode,
        dht.effective_mode,
        dht.fixed_endpoints,
        dht.dht_candidates,
        dht.confirmed_candidates,
        dht.service_candidates,
        flag(dht.partial)
    )?;
    if let Some(reason) = &dht.blocked_reason {
        writeln!(out, "{indent}  DHT 阻塞  {reason}")?;
    }
    for (name, family) in [("IPv4", &dht.ipv4), ("IPv6", &dht.ipv6)] {
        writeln!(
            out,
            "{indent}  {name}  状态={} 生效={} 绑定={} 来源={} 监听={} 公告证明={} 阻塞={}",
            family.state,
            family.effective_mode,
            number(family.socket),
            family.source.as_deref().unwrap_or("-"),
            family.local.as_deref().unwrap_or("-"),
            flag(family.has_announce_proof),
            family.blocked_reason.as_deref().unwrap_or("-")
        )?;
        if family.socket.is_some() {
            writeln!(
                out,
                "{indent}    引导就绪={} 重试(ms)={} 查询错误={} 查询距今(ms)={} 结果={} 公告错误={} 公告距今(ms)={} 公告地址={} 续期={}",
                flag(family.bootstrap_ready),
                number(family.retry_in_ms),
                family.last_lookup_error.as_deref().unwrap_or("-"),
                number(family.last_lookup_age_ms),
                family.lookup_results,
                family.last_announce_error.as_deref().unwrap_or("-"),
                number(family.last_announce_age_ms),
                family.announced_external.as_deref().unwrap_or("-"),
                family.announce_renewals
            )?;
        }
    }
    Ok(())
}

/// 输出格式的固定版本；字段增删必须换版本。
const SCHEMA: &str = "bee.stats.v1";
/// 与 `status.path_metrics_transport_order`、`statistics.transport_order` 一致的顺序。
const TRANSPORTS: [&str; 4] = bee_core::transport::TransportKind::NAMES;

fn invalid(code: &'static str) -> Error {
    Error::Invalid(code)
}

fn hex_bytes(bytes: &[u8]) -> String {
    bee_core::encoding::hex(bytes)
}

pub(crate) enum Failure {
    Control(ClientError),
    Rejected(Option<String>),
    Render(Error),
    Incomplete,
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Render(error)
    }
}

impl From<ClientError> for Failure {
    fn from(error: ClientError) -> Self {
        match error {
            ClientError::Rejected { reason, .. } => Self::Rejected(Some(reason)),
            other => Self::Control(other),
        }
    }
}

fn client_hint(error: &ClientError) -> Option<&'static str> {
    match error {
        ClientError::Transport(source) => crate::cli::diagnostic::hint_key(source),
        ClientError::Unknown {
            source: Some(source), ..
        } => crate::cli::diagnostic::hint_key(source),
        ClientError::WriteUnknown { source, .. } => client_hint(source),
        _ => None,
    }
}

fn uncertain(error: &ClientError) -> bool {
    matches!(
        error,
        ClientError::Transport(Error::OutcomeUnknown { .. })
            | ClientError::Unknown { .. }
            | ClientError::WriteUnknown { .. }
    )
}

impl Failure {
    pub(crate) fn exit(&self) -> Exit {
        match self {
            Self::Rejected(_) => Exit::Rejected,
            Self::Control(error) if uncertain(error) => Exit::Unknown,
            Self::Incomplete => Exit::Incomplete,
            _ => Exit::Failure,
        }
    }

    pub(crate) fn hint_code(&self, command: &str) -> String {
        match self {
            Self::Control(error) => client_hint(error)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("{command}_CONTROL_FAILED")),
            Self::Render(error) => crate::cli::diagnostic::hint_key(error)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("{command}_CONTROL_FAILED")),
            Self::Rejected(_) => format!("{command}_CONTROL_REJECTED"),
            Self::Incomplete => "STATS_STATISTICS_UNAVAILABLE".into(),
        }
    }

    pub(crate) fn message(&self, command: &str) -> String {
        match self {
            Self::Control(error) if uncertain(error) => error.to_string(),
            Self::Render(error) => error.to_string(),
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

fn status(socket: &Path) -> std::result::Result<MemberStatus, Failure> {
    Client::new(socket).local_control().status().map_err(Failure::from)
}

fn statistics(socket: &Path) -> std::result::Result<MemberStatistics, Failure> {
    Client::new(socket).local_control().statistics().map_err(Failure::from)
}

/// 只用来把路径过期时间换算成相对秒；这次附带查询失败只是少了刻度，不影响主结果。
fn statistics_monotonic(socket: &Path) -> Option<u64> {
    Some(statistics(socket).ok()?.snapshot.monotonic_ms)
}

/// `scheduler.paths[]` 的一项：已安装路径的 status 视图。
struct InstalledPath {
    path: String,
    peer: String,
    next_hop: String,
    kind: String,
    socket: Option<u64>,
    local: String,
    dev: Option<String>,
    remote: String,
    expires_at_ms: u64,
}

impl InstalledPath {
    fn parse(value: &bee::member_status::SchedulerPathStatus, _code: &'static str) -> Result<Self> {
        Ok(Self {
            path: hex_bytes(&value.path),
            peer: hex_bytes(&value.peer),
            next_hop: hex_bytes(&value.next_hop),
            kind: value.kind.to_ascii_lowercase(),
            socket: Some(value.socket as u64),
            local: value.local.to_string(),
            dev: value.dev.clone().filter(|dev| !dev.is_empty()),
            remote: value.remote.to_string(),
            expires_at_ms: value.expires_at_ms,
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
    fn parse(value: &PathMetrics) -> Self {
        Self {
            probe_sent: value.probe_sent,
            probe_received: value.probe_received,
            rx_frames: value.rx_verified_frames,
            rx_bytes: value.rx_verified_bytes,
            rtt_us: value.rtt_us.map(u64::from),
            loss_ppm: value.loss_ppm.map(u64::from),
            via_relay: value.via_relay,
            transports: std::array::from_fn(|index| {
                let transport = &value.transports[index];
                Counters {
                    tx_frames: transport.tx_frames,
                    tx_bytes: transport.tx_bytes,
                    rx_frames: transport.rx_frames,
                    rx_bytes: transport.rx_bytes,
                }
            }),
        }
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
fn check_transport_order<'a>(values: impl IntoIterator<Item = &'a str>, code: &'static str) -> Result<()> {
    if !values.into_iter().eq(TRANSPORTS) {
        return Err(invalid(code));
    }
    Ok(())
}

/// 一个远端成员。`active_paths` 为 `None` 表示它只出现在 `scheduler.paths` 里，
/// 不是 `diagnostics.reachable` 成员，因此没有成员级计数可写。
struct PeerView {
    node: String,
    name: Option<String>,
    active_paths: Option<u64>,
}

struct Neighbor<'a> {
    configured: Vec<String>,
    live: Vec<String>,
    hop_epoch: bool,
    validated_tuples: u64,
    probes: &'a [NeighborProbeStatus],
    pmtu: &'a [NeighborPmtuStatus],
}

/// `status` 响应的只读整理结果，`show` 与 `stats` 共用同一份字段解读。
struct StatusView<'a> {
    members: u64,
    platform: PlatformStatus,
    bridge: BridgeStatus,
    mesh: &'a MeshStatus,
    multicast: Option<&'a MulticastStatus>,
    native: bool,
    native_closed: bool,
    /// 只读取节点报告的传输策略，不从原生传输能力推断。
    policy: &'static str,
    mode: Option<&'a str>,
    paths_total: u64,
    flows_total: u64,
    paths: Vec<InstalledPath>,
    metrics: BTreeMap<String, Metrics>,
    neighbors: BTreeMap<String, Neighbor<'a>>,
    blocked_peers: std::collections::BTreeSet<String>,
    names: BTreeMap<String, Option<String>>,
    governance_dns: Option<&'a GovernanceDnsStatus>,
    governance_names: BTreeMap<String, String>,
    peers: Vec<PeerView>,
    connectivity: Option<&'a ConnectivitySummary>,
    peering: Option<&'a PeeringStatus>,
}

impl<'a> StatusView<'a> {
    fn parse(status: &'a MemberStatus, code: &'static str, include_unreachable: bool) -> Result<Self> {
        let platform = PlatformStatus {
            kernel_endpoint: status.kernel_endpoint.clone(),
            kernel_relay: status.kernel_relay.clone(),
            kernel_dataplane: status.kernel_dataplane.clone(),
            kernel_route_version: None,
            business_materialized: None,
        };
        check_transport_order(status.path_metrics_transport_order.iter().map(String::as_str), code)?;
        let paths = status
            .scheduler
            .paths
            .iter()
            .map(|path| InstalledPath::parse(path, code))
            .collect::<Result<Vec<_>>>()?;
        let metrics = status
            .path_metrics
            .iter()
            .map(|record| (hex_bytes(&record.path), Metrics::parse(&record.metrics)))
            .collect::<BTreeMap<_, _>>();
        let neighbors = status
            .diagnostics
            .neighbors
            .iter()
            .map(|neighbor| {
                (
                    hex_bytes(&neighbor.peer),
                    Neighbor {
                        configured: neighbor.configured.iter().map(ToString::to_string).collect(),
                        live: neighbor.live_endpoints.iter().map(ToString::to_string).collect(),
                        hop_epoch: neighbor.hop_epoch_installed,
                        validated_tuples: neighbor.live_validated_tuples as u64,
                        probes: &neighbor.probes,
                        pmtu: &neighbor.pmtu,
                    },
                )
            })
            .collect::<BTreeMap<_, _>>();
        let mut names = BTreeMap::new();
        for peer in &status.peers {
            names.entry(hex_bytes(&peer.node)).or_insert_with(|| peer.name.clone());
        }
        let governance_dns = status.governance_dns.as_ref();
        let governance_names = governance_dns
            .into_iter()
            .flat_map(|dns| &dns.members)
            .filter(|member| !member.name.is_empty())
            .map(|member| (hex_bytes(&member.node), member.name.clone()))
            .collect();
        let mut peers = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        // 先保留可达成员的报告顺序，再补上只出现在路径明细中的对端。
        for reachable in &status.diagnostics.reachable {
            let node = hex_bytes(&reachable.peer);
            seen.insert(node.clone());
            peers.push(PeerView {
                name: names.get(&node).cloned().flatten(),
                node,
                active_paths: Some(reachable.active_paths as u64),
            });
        }
        for path in &paths {
            if seen.insert(path.peer.clone()) {
                peers.push(PeerView {
                    node: path.peer.clone(),
                    name: names.get(&path.peer).cloned().flatten(),
                    active_paths: None,
                });
            }
        }
        // 未建路径的成员仍可能有配置、邻居或打洞诊断。
        let extra = status
            .peers
            .iter()
            .map(|peer| &peer.node)
            .chain(status.diagnostics.neighbors.iter().map(|neighbor| &neighbor.peer))
            .chain(
                governance_dns
                    .into_iter()
                    .flat_map(|dns| dns.members.iter().map(|member| &member.node)),
            )
            .chain(
                status
                    .connectivity
                    .iter()
                    .flat_map(|connectivity| connectivity.punch.iter().map(|round| &round.peer)),
            )
            .chain(status.connectivity.iter().flat_map(|connectivity| {
                connectivity
                    .punch_announcement_rejections
                    .iter()
                    .map(|event| &event.peer)
            }))
            .chain(
                status
                    .connectivity
                    .iter()
                    .flat_map(|connectivity| connectivity.direct_probe_events.iter().map(|event| &event.peer)),
            );
        for id in extra.filter(|_| include_unreachable) {
            let node = hex_bytes(id);
            if seen.insert(node.clone()) {
                peers.push(PeerView {
                    name: names.get(&node).cloned().flatten(),
                    node,
                    active_paths: None,
                });
            }
        }
        let policy = match status.policy.as_str() {
            "direct" => "direct",
            "file" => "file",
            _ => "unknown",
        };
        Ok(Self {
            members: status.members as u64,
            platform,
            bridge: status.bridge.clone().unwrap_or_default(),
            mesh: &status.mesh,
            multicast: status.multicast.as_ref(),
            native: status.capability.native,
            native_closed: status.capability.closed,
            policy,
            mode: status.scheduler.mode.as_deref(),
            paths_total: status.scheduler.paths_total as u64,
            flows_total: status.scheduler.flows_total as u64,
            paths,
            metrics,
            neighbors,
            blocked_peers: status
                .scheduler
                .blocked_peers
                .iter()
                .map(|peer| hex_bytes(&peer.0))
                .collect(),
            names,
            governance_dns,
            governance_names,
            peers,
            connectivity: status.connectivity.as_ref(),
            peering: status.peering.as_ref(),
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
    fn parse(statistics: &MemberStatistics, _code: &'static str) -> Result<Self> {
        check_transport_order(
            statistics.transport_order.iter().map(String::as_str),
            "STATS_SCHEMA_MISMATCH",
        )?;
        let snapshot = &statistics.snapshot;
        Ok(Self {
            event_time: snapshot.event_time,
            monotonic_ms: snapshot.monotonic_ms,
            counters: paired(&snapshot.counters, &statistics.counter_names)?,
            gauges: paired(&snapshot.gauges, &statistics.gauge_names)?,
            drops: paired(&snapshot.drops, &statistics.drop_reasons)?,
            transports: std::array::from_fn(|index| {
                let transport = &snapshot.transports[index];
                Counters {
                    tx_frames: transport.tx_packets,
                    tx_bytes: transport.tx_bytes,
                    rx_frames: transport.rx_packets,
                    rx_bytes: transport.rx_bytes,
                }
            }),
        })
    }
}

/// 名称与数值一一对应；长度不相等是协议不一致，不截断也不补零。
fn paired(values: &[u64], names: &[String]) -> Result<Vec<(String, u64)>> {
    if values.len() != names.len() {
        return Err(invalid("STATS_SCHEMA_MISMATCH"));
    }
    Ok(values
        .iter()
        .zip(names)
        .map(|(value, name)| (name.to_ascii_lowercase(), *value))
        .collect())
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

#[derive(Serialize)]
struct StatusDocument<'a> {
    event: &'static str,
    #[serde(flatten)]
    status: &'a MemberStatus,
}

pub(crate) fn member_diagnostic(peer: &bee::member_status::ReachablePeerStatus) -> String {
    let helper = peer
        .helper
        .as_ref()
        .map(|id| hex_bytes(&id.0))
        .unwrap_or_else(|| "无记录".into());
    let hops = if peer.business_next_hops.is_empty() {
        "未见就绪流绑定".into()
    } else {
        peer.business_next_hops
            .iter()
            .map(|id| hex_bytes(&id.0))
            .collect::<Vec<_>>()
            .join(",")
    };
    format!(
        "协助者={helper} 探测阶段={} 探测原因={} 邻居认证={} 业务下一跳={hops} 路径原因={}",
        peer.punch_stage.escape_debug(),
        peer.punch_reason.escape_debug(),
        peer.authentication.escape_debug(),
        peer.path_reason.escape_debug()
    )
}

/// JSON 交付本地 status 响应。相对时间只供文本展示，不额外写入机器输出。
pub(crate) fn show(
    socket: &Path,
    member: Option<&str>,
    json: bool,
    out: &mut impl Write,
) -> std::result::Result<(), Failure> {
    let status = status(socket)?;
    let view = StatusView::parse(&status, "SHOW_BAD_STATUS", member.is_some())?;
    if let Some(member) = member {
        let mut matches = view.peers.iter().filter(|peer| {
            peer.node.eq_ignore_ascii_case(member)
                || peer.name.as_deref() == Some(member)
                || view.governance_names.get(&peer.node).is_some_and(|name| name == member)
        });
        let peer = matches
            .next()
            .ok_or_else(|| Failure::from(invalid("SHOW_MEMBER_NOT_FOUND")))?;
        if matches.next().is_some() {
            return Err(Failure::from(invalid("SHOW_MEMBER_AMBIGUOUS")));
        }
        if json {
            let id = &peer.node;
            let connectivity = status.connectivity.as_ref();
            let value = serde_json::json!({
                "event": "member",
                "node": id,
                "name": peer.name,
                "governance_name": view.governance_names.get(id),
                "reachable": status.diagnostics.reachable.iter().find(|item| hex_bytes(&item.peer) == *id),
                "neighbor": status.diagnostics.neighbors.iter().find(|item| hex_bytes(&item.peer) == *id),
                "paths": status.scheduler.paths.iter().filter(|item| hex_bytes(&item.peer) == *id).collect::<Vec<_>>(),
                "scheduler_paths_total": status.scheduler.paths_total,
                "scheduler_path_report_limit": status.scheduler.path_report_limit,
                "blocked": status.scheduler.blocked_peers.iter().any(|item| hex_bytes(&item.0) == *id),
                "path_metrics": status.path_metrics.iter().filter(|item| status.scheduler.paths.iter().any(|path| hex_bytes(&path.peer) == *id && path.path == item.path)).collect::<Vec<_>>(),
                "global_path_metrics_total": status.path_metrics_total,
                "global_path_metrics_report_limit": status.path_metrics_report_limit,
                "punch": connectivity.map(|c| c.punch.iter().filter(|item| hex_bytes(&item.peer) == *id).collect::<Vec<_>>()),
                "punch_announcement_rejections": connectivity.map(|c| c.punch_announcement_rejections.iter().filter(|item| hex_bytes(&item.peer) == *id).collect::<Vec<_>>()),
                "direct_probe_events": connectivity.map(|c| c.direct_probe_events.iter().filter(|item| hex_bytes(&item.peer) == *id).collect::<Vec<_>>()),
            });
            writeln!(out, "{value}").map_err(Error::from)?;
        } else {
            let monotonic = if view.paths.iter().any(|path| path.peer == peer.node) {
                statistics_monotonic(socket)
            } else {
                None
            };
            let diagnostic = status
                .diagnostics
                .reachable
                .iter()
                .find(|item| hex_bytes(&item.peer) == peer.node);
            display::show_selected(peer, &view, diagnostic, monotonic, out)?;
        }
        return Ok(());
    }
    if json {
        let line = serde_json::to_string(&StatusDocument {
            event: "status",
            status: &status,
        })
        .map_err(|_| Failure::from(invalid("SHOW_BAD_STATUS")))?;
        writeln!(out, "{line}").map_err(Error::from)?;
    } else {
        // 相对过期时间只能用 daemon 自己的单调时钟；有路径时才多查一次。
        let monotonic = if view.paths.is_empty() {
            None
        } else {
            statistics_monotonic(socket)
        };
        display::show(socket, monotonic, &view, out)?;
    }
    Ok(())
}

/// 稳定的纯 JSON（`json` 为真时一行）或同风格文本；两种形态的字段来源完全相同。
pub(crate) fn stats(socket: &Path, json: bool, out: &mut impl Write) -> std::result::Result<(), Failure> {
    const BAD: &str = "STATS_BAD_STATUS";
    let status = status(socket)?;
    let view = StatusView::parse(&status, BAD, false)?;
    match statistics(socket) {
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
