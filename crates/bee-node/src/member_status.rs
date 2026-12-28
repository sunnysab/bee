//! 成员本地控制的状态与统计记录。
//!
//! 这些类型是 Linux 和 Windows 本地控制共用的状态视图，直接由节点和运行时状态构造。
use crate::Node;
use crate::egress::EgressStats;
use crate::management_rpc::{HeadRef, Hex, RoutingObservation};
use crate::metrics::{PathMetrics, ProbeMetrics};
use crate::status::{
    ConnectivitySummary, KernelDataplaneStatus, KernelPolicyStatus, ManagementStatus, MtuStatus, PeerStatus,
    PeeringStatus, ResourceUsage, TransportStatusResponse, WindowsTunStatus,
};
use crate::telemetry::{
    BOUNDS_US, CLAIM_STATES, Counter, DropReason, Gauge, HistogramKind, LookupSize, MappingFailure, Snapshot,
};
use bee_core::{EpochId, NodeId, PathId, Result, transport::TransportKind};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

mod id_vec {
    use super::*;

    #[allow(clippy::ptr_arg)]
    pub fn serialize<S: serde::Serializer>(
        values: &Vec<NodeId>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        values
            .iter()
            .copied()
            .map(Hex)
            .collect::<Vec<_>>()
            .serialize(serializer)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Vec<NodeId>, D::Error> {
        Vec::<Hex<32>>::deserialize(deserializer).map(|values| values.into_iter().map(|id| id.0).collect())
    }
}

mod id {
    use super::*;

    pub fn serialize<const N: usize, S: serde::Serializer>(
        bytes: &[u8; N],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        Hex(*bytes).serialize(serializer)
    }

    pub fn deserialize<'de, const N: usize, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<[u8; N], D::Error> {
        Ok(Hex::deserialize(deserializer)?.0)
    }
}

pub fn transport_order() -> Vec<String> {
    TransportKind::NAMES.into_iter().map(str::to_owned).collect()
}

/// 受治理视图确认的 DNS 域和成员名。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceDnsStatus {
    pub domain: Option<String>,
    pub members: Vec<GovernanceDnsMember>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceDnsMember {
    #[serde(with = "id")]
    pub node: NodeId,
    pub name: String,
}

/// 原生传输能力是否提供以及入口是否已关闭。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityStatus {
    pub native: bool,
    pub closed: bool,
}

/// 组网转发计数和分片重组统计。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshStatus {
    pub sent_data: u64,
    pub delivered: u64,
    pub wire_sent_data: u64,
    pub dropped: u64,
    pub drop_reasons: BTreeMap<String, u64>,
    pub reassembly_expired: u64,
    pub reassembly_evicted: u64,
    pub udp_sent_frames: u64,
    pub tcp_sent_frames: u64,
    pub tcp_sent_frames_semantics: String,
    pub tcp_received_frames: u64,
    pub control_errors: u64,
    pub stun_requests: u64,
    pub stun_replies: u64,
    pub stun_rejected: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub udp_sockets: Vec<UdpSocketStatus>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpSocketStatus {
    pub socket: usize,
    pub local: Option<SocketAddr>,
    pub cookie: Option<String>,
    pub receive: Option<UdpReceiveStatus>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpReceiveStatus {
    pub memory_bytes: u32,
    pub buffer_bytes: u32,
    pub drops: u32,
}

/// 一条已认证路径的指标记录。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathMetricsRecord {
    #[serde(with = "id")]
    pub path: PathId,
    pub metrics: PathMetrics,
}

/// 节点诊断视图：邻居、可达成员、监听和服务端资源。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsStatus {
    pub bind: Vec<SocketAddr>,
    pub bootstrap_observations: Vec<BootstrapObservationStatus>,
    pub tcp_carriers: usize,
    pub reachable: Vec<ReachablePeerStatus>,
    pub neighbors: Vec<NeighborStatus>,
    pub resources: ResourceUsage,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapObservationStatus {
    #[serde(with = "id")]
    pub bootstrap: NodeId,
    pub socket: usize,
    pub local: SocketAddr,
    pub server: SocketAddr,
    pub external: SocketAddr,
    pub observed_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReachablePeerStatus {
    #[serde(with = "id")]
    pub peer: NodeId,
    pub active_paths: usize,
    pub helper: Option<Hex<32>>,
    pub punch_stage: String,
    pub punch_reason: String,
    pub authentication: String,
    pub path_reason: String,
    pub business_next_hops: Vec<Hex<32>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeighborStatus {
    #[serde(with = "id")]
    pub peer: NodeId,
    pub configured: Vec<SocketAddr>,
    pub live_endpoints: Vec<SocketAddr>,
    pub probes: Vec<NeighborProbeStatus>,
    pub pmtu: Vec<NeighborPmtuStatus>,
    pub hop_epoch_installed: bool,
    pub live_validated_tuples: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeighborProbeStatus {
    pub address: SocketAddr,
    pub socket: usize,
    pub transport: String,
    pub metrics: ProbeMetrics,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeighborPmtuStatus {
    #[serde(flatten)]
    pub base: MtuStatus,
    pub address: SocketAddr,
}

/// 本地调度器视图。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchedulerStatus {
    pub mode: Option<String>,
    pub policy_generation: u64,
    pub policy_state: String,
    pub blocked_peers: Vec<Hex<32>>,
    pub fallback_count: u64,
    pub bind_stale: bool,
    pub aggregate: Option<AggregateStatus>,
    pub aggregate_queue: Vec<AggregateQueueStatus>,
    pub paths_total: usize,
    pub path_report_limit: usize,
    pub flows_total: usize,
    pub flow_report_limit: usize,
    pub paths: Vec<SchedulerPathStatus>,
    pub flows: Vec<SchedulerFlowStatus>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregateStatus {
    pub flow: AggregateFlowStatus,
    pub capacity_bps: [u64; 2],
    pub latency_us: [u32; 2],
    pub latency_source: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregateFlowStatus {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub source_port: u16,
    pub destination_port: u16,
    pub protocol: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregateQueueStatus {
    pub path: Hex<16>,
    pub estimated_wait_us: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchedulerPathStatus {
    #[serde(with = "id")]
    pub path: PathId,
    #[serde(with = "id")]
    pub peer: NodeId,
    #[serde(with = "id")]
    pub epoch: EpochId,
    #[serde(with = "id")]
    pub next_hop: NodeId,
    pub kind: String,
    pub label: u16,
    pub generation: u32,
    pub socket: usize,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub expires_at_ms: u64,
    pub dev: Option<String>,
    pub rule_origin: Option<String>,
    pub route_constraint: Option<String>,
    pub family_constraint: String,
    pub outer_family: String,
    pub fallback_reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchedulerFlowStatus {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub source_port: u16,
    pub destination_port: u16,
    pub protocol: u8,
    #[serde(with = "id")]
    pub path: PathId,
}

/// 网桥统计，字段与 `service::bridge::Stats` 对应。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeStatus {
    pub reads: u64,
    pub writes: u64,
    pub no_tun: u64,
    pub dropped: u64,
    pub membership_controls: u64,
    pub membership_accepted: u64,
    pub membership_rejected: u64,
    pub membership_transitions: u64,
    pub membership_authorized: u64,
    pub membership_denied: u64,
    pub membership_last_rejection: Option<String>,
    pub membership_last_denial: Option<String>,
    pub sent: u64,
    pub queued: u64,
    pub queued_packets: usize,
    pub queued_retained_bytes: usize,
    pub queue_peak_bytes: usize,
    pub paced: u64,
    pub path_wait: QueueStatus,
    pub path_wait_expired: u64,
    pub aggregate_queue: QueueStatus,
    pub discovery_queue: QueueStatus,
    pub relation_queue: QueueStatus,
    pub discovery_queue_expired: u64,
    pub relation_queue_expired: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueStatus {
    pub pending: usize,
    pub sent: u64,
    pub total_wait_ms: u64,
    pub max_wait_ms: u64,
    pub full: u64,
    pub invalidated: u64,
    pub send_failed: u64,
}

impl From<&crate::service::first_packet::QueueStats> for QueueStatus {
    fn from(value: &crate::service::first_packet::QueueStats) -> Self {
        Self {
            pending: value.pending,
            sent: value.sent,
            total_wait_ms: value.total_wait_ms,
            max_wait_ms: value.max_wait_ms,
            full: value.full,
            invalidated: value.invalidated,
            send_failed: value.send_failed,
        }
    }
}

impl From<&crate::service::first_packet::Stats> for BridgeStatus {
    fn from(value: &crate::service::first_packet::Stats) -> Self {
        Self {
            reads: value.reads,
            writes: value.writes,
            no_tun: value.no_tun,
            dropped: value.dropped,
            membership_controls: value.membership_controls,
            membership_accepted: value.membership_accepted,
            membership_rejected: value.membership_rejected,
            membership_transitions: value.membership_transitions,
            membership_authorized: value.membership_authorized,
            membership_denied: value.membership_denied,
            membership_last_rejection: value.membership_last_rejection.map(str::to_owned),
            membership_last_denial: value.membership_last_denial.map(str::to_owned),
            sent: value.sent,
            queued: value.queued,
            queued_packets: value.queued_packets,
            queued_retained_bytes: value.queued_retained_bytes,
            queue_peak_bytes: value.queue_peak_bytes,
            paced: value.paced,
            path_wait: QueueStatus::from(&value.path_wait),
            path_wait_expired: value.path_wait_expired,
            aggregate_queue: QueueStatus::from(&value.aggregate_queue),
            discovery_queue: QueueStatus::from(&value.discovery_queue),
            relation_queue: QueueStatus::from(&value.relation_queue),
            discovery_queue_expired: value.discovery_queue_expired,
            relation_queue_expired: value.relation_queue_expired,
        }
    }
}

/// 出口预算统计。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressStatus {
    pub enabled: bool,
    pub configured_limit_bps: u64,
    pub relay_limit_bps: u64,
    pub safe_rate_bps: u64,
    pub available_for_new_plan_bps: u64,
    pub local_rate_bps: u64,
    pub relay_rate_bps: u64,
    pub queued_frames: usize,
    pub queued_bytes: usize,
    pub queue_peak_bytes: usize,
    pub queue_full: u64,
    pub queue_expired: u64,
    pub queue_invalidated: u64,
    pub would_block: u64,
    pub queued: u64,
    pub sent_frames: u64,
    pub sent_bytes: u64,
    pub sent_control_frames: u64,
    pub sent_local_frames: u64,
    pub sent_relay_frames: u64,
    pub dropped: u64,
}

impl From<EgressStats> for EgressStatus {
    fn from(value: EgressStats) -> Self {
        Self {
            enabled: value.enabled,
            configured_limit_bps: value.configured_limit_bps,
            relay_limit_bps: value.relay_limit_bps,
            safe_rate_bps: value.safe_rate_bps,
            available_for_new_plan_bps: value.available_for_new_plan_bps,
            local_rate_bps: value.local_rate_bps,
            relay_rate_bps: value.relay_rate_bps,
            queued_frames: value.queued_frames,
            queued_bytes: value.queued_bytes,
            queue_peak_bytes: value.queue_peak_bytes,
            queue_full: value.queue_full,
            queue_expired: value.queue_expired,
            queue_invalidated: value.queue_invalidated,
            would_block: value.would_block,
            queued: value.queued,
            sent_frames: value.sent_frames,
            sent_bytes: value.sent_bytes,
            sent_control_frames: value.sent_control_frames,
            sent_local_frames: value.sent_local_frames,
            sent_relay_frames: value.sent_relay_frames,
            dropped: value.dropped,
        }
    }
}

/// 组播状态；只在 Linux host 模式启用时出现。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MulticastStatus {
    pub enabled: bool,
    pub peers: Vec<MulticastPeerStatus>,
    pub sources: Vec<MulticastSourceStatus>,
    pub plans: Vec<MulticastParticipantStatus>,
    pub reserved_bps: u64,
    pub reserved_relay_bps: u64,
    pub published_bytes: u64,
    pub received: u64,
    pub forwarded: u64,
    pub delivered: u64,
    pub wire_bytes: u64,
    pub retired: u64,
    pub oversize: u64,
    pub denied: u64,
    pub control_failures: u64,
    pub sequence_gaps: u64,
    pub queue_drops: u64,
    pub rate_drops: u64,
    pub send_failed: u64,
    pub last_error: Option<String>,
    pub egress: EgressStatus,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MulticastPeerStatus {
    #[serde(with = "id")]
    pub peer: NodeId,
    pub ready: bool,
    pub e2e: bool,
    pub wire_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MulticastSourceStatus {
    pub source: IpAddr,
    pub group: IpAddr,
    pub subscriptions: usize,
    pub capacity_reports: usize,
    pub mutual_links: usize,
    pub relays: usize,
    pub active: Option<u64>,
    pub pending: Option<u64>,
    pub receivers: usize,
    pub trees: Vec<MulticastSourceTreeStatus>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MulticastSourceTreeStatus {
    pub tree: usize,
    pub safe_bps: u64,
    #[serde(with = "id_vec")]
    pub children: Vec<NodeId>,
    pub budget: u16,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MulticastParticipantStatus {
    #[serde(with = "id")]
    pub publisher: NodeId,
    pub source: IpAddr,
    pub group: IpAddr,
    pub subscribed: bool,
    pub active: Option<u64>,
    pub pending: Option<u64>,
    pub lease_ms: Option<u64>,
    pub trees: Vec<MulticastParticipantTreeStatus>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MulticastParticipantTreeStatus {
    pub tree: u8,
    #[serde(with = "id")]
    pub parent: NodeId,
    #[serde(with = "id_vec")]
    pub children: Vec<NodeId>,
    pub frame_budget: u16,
    pub local_delivery: bool,
}

/// 自治/拓扑观察；未启用拓扑时为 `{"enabled":false}`。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum TopologyStatus {
    Disabled { enabled: bool },
    Enabled(Box<EnabledTopologyStatus>),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnabledTopologyStatus {
    pub autonomy: Option<AutonomyResourcesStatus>,
    pub recent_node_gossip: Vec<NodeGossipEventStatus>,
    pub local_node_gossip: LocalNodeGossipStatus,
    pub nodes: Vec<TopologyNodeStatus>,
    pub links: Vec<TopologyLinkStatus>,
    pub routes: Vec<TopologyRouteStatus>,
    pub routing: Option<RoutingObservation>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutonomyResourcesStatus {
    pub dials: u64,
    pub hints: usize,
    pub candidate_peers: usize,
    pub node_slots: usize,
    pub link_slots: usize,
    pub bootstrap_seeds: usize,
    pub accepted: u64,
    pub sent: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeGossipEventStatus {
    pub message_id: Option<Hex<16>>,
    #[serde(with = "id")]
    pub origin: NodeId,
    #[serde(with = "id")]
    pub neighbor: NodeId,
    pub sequence: u64,
    pub at_ms: u64,
    pub stage: String,
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalNodeGossipStatus {
    pub sequence: Option<u64>,
    pub pending: Vec<Hex<32>>,
    pub peers: Vec<NodeGossipEventStatus>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyNodeStatus {
    #[serde(with = "id")]
    pub node: NodeId,
    pub relay: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyLinkStatus {
    #[serde(with = "id")]
    pub a: NodeId,
    #[serde(with = "id")]
    pub b: NodeId,
    pub transport: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyRouteStatus {
    #[serde(with = "id")]
    pub peer: NodeId,
    #[serde(with = "id")]
    pub next: NodeId,
}

/// 成员本地状态。Linux 提供完整调度、路径、组播与拓扑字段；Windows 额外带上
/// 节点身份、TUN、管理面与连接摘要字段。平台缺失的可选字段在 JSON 中省略。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MemberStatus {
    #[serde(default)]
    pub governance_dns: Option<GovernanceDnsStatus>,
    pub alias: String,
    pub policy: String,
    #[serde(default)]
    pub transport: Option<TransportStatusResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_relay: Option<KernelPolicyStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_endpoint: Option<KernelPolicyStatus>,
    #[serde(default)]
    pub kernel_dataplane: Option<KernelDataplaneStatus>,
    pub members: usize,
    pub peers: Vec<PeerStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge: Option<BridgeStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress: Option<EgressStatus>,
    #[serde(default)]
    pub multicast: Option<MulticastStatus>,
    pub mesh: MeshStatus,
    pub capability: CapabilityStatus,
    pub scheduler: SchedulerStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peering: Option<PeeringStatus>,
    pub path_metrics: Vec<PathMetricsRecord>,
    pub path_metrics_total: usize,
    pub path_metrics_report_limit: usize,
    pub path_metrics_transport_order: Vec<String>,
    pub path_quality_source: String,
    pub diagnostics: DiagnosticsStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connectivity: Option<ConnectivitySummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology: Option<TopologyStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<Hex<32>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_id: Option<Hex<6>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub management_ready: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_forwarding_ready: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "node_ipv4")]
    pub ipv4: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "node_ipv6")]
    pub ipv6: Option<Ipv6Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<ResourceUsage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tun: Option<WindowsTunStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<Vec<SocketAddr>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub management: Option<ManagementStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connectivity_summary: Option<ConnectivitySummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<HeadRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neighbors: Option<usize>,
}

impl MemberStatus {
    /// 读取节点通用状态；平台运行时的预算、连接、拓扑和平台扩展由调用方填充。
    pub(crate) fn capture(
        node: &Node,
        wall: u64,
        now: u64,
        paths: &[crate::ReadyTransport],
        view: crate::status::NodeStatusResponse,
    ) -> Result<Self> {
        let peers = view.peers.unwrap_or_default();
        let governance_dns = crate::status::governance_dns(node, &peers, wall, now);
        let diagnostics = crate::status::diagnostics(node, wall, now, paths)?;
        Ok(Self {
            governance_dns,
            alias: node.alias.clone(),
            policy: node.policy_name().to_owned(),
            transport: node.transport_status.clone(),
            kernel_relay: view.platform.kernel_relay,
            kernel_endpoint: view.platform.kernel_endpoint,
            kernel_dataplane: view.platform.kernel_dataplane,
            members: node.trust.members.len(),
            peers,
            bridge: None,
            egress: None,
            multicast: None,
            mesh: crate::status::mesh_status(node),
            capability: crate::status::capability_status(node),
            scheduler: crate::status::scheduler_status(node, now, paths),
            peering: view.peering,
            path_metrics: crate::status::path_metrics(node),
            path_metrics_total: node.resources().path_metrics,
            path_metrics_report_limit: 64,
            path_metrics_transport_order: transport_order(),
            path_quality_source: "host_confirmed_application_probe".to_owned(),
            diagnostics,
            connectivity: view.connectivity_summary.clone(),
            topology: None,
            node_id: Some(Hex(view.node.node_id)),
            network_id: Some(Hex(view.node.network_id)),
            ready: view.ready,
            management_ready: Some(view.node.management_ready),
            address_forwarding_ready: Some(view.node.address_forwarding_ready),
            ipv4: view.node.ipv4,
            ipv6: view.node.ipv6,
            resources: Some(view.node.resources),
            mode: view.mode,
            tun: view.tun,
            bind: view.bind,
            management: view.management,
            connectivity_summary: view.connectivity_summary,
            head: view.head.flatten(),
            neighbors: view.neighbors,
        })
    }
}

/// 一条本地统计响应；不同平台只决定是否附带中继打洞事件。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberStatistics {
    pub mode: String,
    pub snapshot: Snapshot,
    pub counter_names: Vec<String>,
    pub gauge_names: Vec<String>,
    pub drop_reasons: Vec<String>,
    pub mapping_failure_reasons: Vec<String>,
    pub lookup_size_buckets: Vec<String>,
    pub claim_states: Vec<String>,
    pub histogram_names: Vec<String>,
    pub histogram_bounds_us: Vec<u64>,
    pub transport_order: Vec<String>,
    pub relay_punch_events: Vec<RelayPunchEventStatus>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPunchEventStatus {
    #[serde(with = "id")]
    pub message_id: [u8; 16],
    pub at_ms: u64,
    pub outcome: String,
}

impl MemberStatistics {
    pub(crate) fn capture(node: &mut Node, wall: u64, now: u64, mode: &'static str) -> Self {
        let snapshot = node.statistics_snapshot(wall, now);
        let relay_punch_events = node
            .relay_punch_events()
            .map(|event| RelayPunchEventStatus {
                message_id: event.message_id,
                at_ms: event.at_ms,
                outcome: event.outcome.clone(),
            })
            .collect();
        Self {
            mode: mode.to_owned(),
            snapshot,
            counter_names: Counter::ALL.iter().map(|counter| counter.name().to_owned()).collect(),
            gauge_names: Gauge::ALL.iter().map(|gauge| gauge.name().to_owned()).collect(),
            drop_reasons: DropReason::ALL.iter().map(|reason| reason.name().to_owned()).collect(),
            mapping_failure_reasons: MappingFailure::ALL
                .iter()
                .map(|reason| reason.name().to_owned())
                .collect(),
            lookup_size_buckets: LookupSize::ALL.iter().map(|bucket| bucket.name().to_owned()).collect(),
            claim_states: CLAIM_STATES.iter().map(|state| (*state).to_owned()).collect(),
            histogram_names: HistogramKind::ALL.iter().map(|kind| kind.name().to_owned()).collect(),
            histogram_bounds_us: BOUNDS_US.to_vec(),
            transport_order: transport_order(),
            relay_punch_events,
        }
    }
}
