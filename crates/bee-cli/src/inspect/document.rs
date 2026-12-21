//! bee.stats.v1 的机器输出。字段顺序和枚举值独立于终端语言。
use super::{Counters, InstalledPath, PeerView, SCHEMA, Snapshot, StatusView};
use bee::member_status::{BridgeStatus, MeshStatus, MulticastStatus, NeighborProbeStatus};

pub(super) fn encode(view: &StatusView, snapshot: &Snapshot<'_>) -> serde_json::Result<String> {
    serde_json::to_string(&document(view, snapshot))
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
    neighbor_probes: Option<&'a [NeighborProbeStatus]>,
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
    bridge: &'a BridgeStatus,
    mesh: &'a MeshStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    multicast: Option<&'a MulticastStatus>,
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
        node: peer.node.as_str(),
        active_paths,
        hop_epoch_installed: neighbor.map(|neighbor| neighbor.hop_epoch),
        validated_tuples: neighbor.map(|neighbor| neighbor.validated_tuples),
        neighbor_probes: neighbor.map(|neighbor| neighbor.probes),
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
        mesh: view.mesh,
        multicast: view.multicast,
        scheduler: SchedulerStats {
            mode: view.mode.unwrap_or("none"),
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
