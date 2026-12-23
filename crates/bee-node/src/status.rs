//! Linux 和 Windows 的成员状态。只公开资源计数，不暴露缓存的报文。
use crate::{
    Node, ReadyTransport, Resources,
    autonomy::PunchStatus,
    management_rpc::Hex,
    member_status::{
        AggregateFlowStatus, AggregateQueueStatus, AggregateStatus, BootstrapObservationStatus, CapabilityStatus,
        DiagnosticsStatus, GovernanceDnsMember, GovernanceDnsStatus, MeshStatus, NeighborPmtuStatus,
        NeighborProbeStatus, NeighborStatus, PathMetricsRecord, ReachablePeerStatus, SchedulerFlowStatus,
        SchedulerPathStatus, SchedulerStatus, UdpReceiveStatus, UdpSocketStatus,
    },
};
use bee_core::{NetworkId, NodeId};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4},
};

mod id {
    use super::*;

    pub fn serialize<const N: usize, S: serde::Serializer>(bytes: &[u8; N], serializer: S) -> Result<S::Ok, S::Error> {
        Hex(*bytes).serialize(serializer)
    }

    pub fn deserialize<'de, const N: usize, D: serde::Deserializer<'de>>(deserializer: D) -> Result<[u8; N], D::Error> {
        Ok(Hex::deserialize(deserializer)?.0)
    }
}

pub use crate::management_rpc::HeadRef;

mod nested_id {
    use super::*;

    pub fn serialize<S: serde::Serializer>(value: &Option<Option<[u8; 32]>>, serializer: S) -> Result<S::Ok, S::Error> {
        match value {
            Some(Some(id)) => Hex(*id).serialize(serializer),
            _ => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Option<[u8; 32]>>, D::Error> {
        Ok(Some(Option::<Hex<32>>::deserialize(deserializer)?.map(|id| id.0)))
    }
}

mod nested_head {
    use super::*;

    pub fn serialize<S: serde::Serializer>(value: &Option<Option<HeadRef>>, serializer: S) -> Result<S::Ok, S::Error> {
        match value {
            Some(Some(head)) => head.serialize(serializer),
            _ => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<Option<HeadRef>>, D::Error> {
        Ok(Some(Option::<HeadRef>::deserialize(deserializer)?))
    }
}

/// A peer configured in the local member table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerStatus {
    #[serde(with = "id")]
    pub node: NodeId,
    pub name: Option<String>,
}

/// Stable classification of the local management plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagementCondition {
    Ok,
    Busy,
    Capacity,
    Fork,
    Corrupt,
    Disabled,
}

/// Fine-grained cause when the management plane latched on capacity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagementExhaustion {
    Material,
    Image,
    Table,
}

/// Bounded management material and image usage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementCapacity {
    pub ops: usize,
    pub material_used: usize,
    pub material_limit: usize,
    pub image_used: usize,
    pub image_limit: usize,
    pub exhausted: Option<ManagementExhaustion>,
    pub table: Option<String>,
}

/// Shared management status used by RPC, diagnostics and library callers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementStatus {
    pub enabled: bool,
    pub ready: bool,
    #[serde(rename = "unavailable_reason")]
    pub condition: ManagementCondition,
    pub capacity: Option<ManagementCapacity>,
}

/// Complete `node.status` payload. Linux supplies every field; the Windows local
/// status endpoint supplies the common node fields and leaves administration-only
/// fields absent.
/// Current physical UDP listener state. `offline` means no active UDP listener, not a claim
/// about internet reachability or peer paths.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportStatusResponse {
    pub state: String,
    pub waiting: Vec<TransportWaitResponse>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportWaitResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declaration: Option<usize>,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeStatusResponse {
    #[serde(flatten)]
    pub node: NodeStatus,
    #[serde(flatten)]
    pub platform: PlatformStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peers: Option<Vec<PeerStatus>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub management: Option<ManagementStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peering: Option<PeeringStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nested_head")]
    pub head: Option<Option<HeadRef>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<Vec<SocketAddr>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<TransportStatusResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connectivity_summary: Option<ConnectivitySummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tun: Option<WindowsTunStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub members: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neighbors: Option<usize>,
}

/// Windows-only TUN projection included by the local control status endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsTunStatus {
    pub name: String,
    pub index: u32,
    pub mtu: usize,
    pub ring_full_drops: u64,
    pub waiting_packets: usize,
    pub waiting_bytes: usize,
    pub applied: Option<WindowsTunApplied>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsTunApplied {
    pub version: u64,
    pub generation: u64,
}

/// Typed cross-network status container.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeeringStatus {
    pub configured: bool,
    pub mappings: Vec<PeeringMapping>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relations: Vec<PeeringRelationStatus>,
    #[serde(default, skip_serializing_if = "PeeringRelayStatus::is_empty")]
    pub relay: PeeringRelayStatus,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeeringPurposeStatus {
    pub approved: bool,
    pub state: String,
    pub reason: Option<String>,
    pub version: u64,
    pub expires: u64,
    pub rules: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeeringRelationStatus {
    pub relation: String,
    pub remote_network: String,
    pub remote_root: String,
    pub generation: u64,
    pub active: bool,
    pub expires: u64,
    pub discovery: PeeringPurposeStatus,
    pub access: PeeringPurposeStatus,
    pub relay: PeeringPurposeStatus,
    pub resources: PeeringPurposeStatus,
    pub member_sessions: u64,
    pub gateway_sessions: u64,
    pub relation_sessions: u64,
    pub privacy_member_sessions: u64,
    pub forward_routes: u64,
    pub ready_paths: u64,
    pub active_flows: u64,
    pub remote_members: u64,
    pub peer_candidates: u64,
    pub has_directory: bool,
    pub local_member_credential: bool,
    pub peer_access_credentials: u64,
    pub selected_path: bool,
    pub forwarded_frames: u64,
    pub forwarded_bytes: u64,
    /// 最终目标端确认的交付计数；没有远端回执时保持未知。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_delivered: Option<u64>,
    pub missing: Vec<String>,
}

/// 跨网中继的本地授权与流量投影；不暴露密文或密钥。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeeringRelayStatus {
    pub configured: usize,
    pub active: usize,
    pub forwarded_frames: u64,
    pub forwarded_bytes: u64,
    pub rejected_frames: u64,
    pub peers: Vec<PeeringRelayPeerStatus>,
}

impl PeeringRelayStatus {
    pub fn is_empty(&self) -> bool {
        self.configured == 0
            && self.active == 0
            && self.forwarded_frames == 0
            && self.forwarded_bytes == 0
            && self.rejected_frames == 0
            && self.peers.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeeringRelayPeerStatus {
    #[serde(with = "id")]
    pub peer: NodeId,
    #[serde(with = "id")]
    pub relay: NodeId,
    #[serde(with = "id")]
    pub remote_network: NetworkId,
    pub synthetic: SocketAddr,
    pub valid_until: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeeringRole {
    Member,
    Gateway,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeeringHandshakeState {
    Waiting,
    Handshaking,
    Established,
    NotApplicable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeeringTargetRoute {
    InvalidHost,
    Pending,
    Preferred,
    Alternate,
}

/// Gateway DNS lookup state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum GatewayDnsStatus {
    Pending,
    Unavailable,
    Filtered,
    Ready { candidates: usize },
}

/// Cross-network traffic counters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeeringTrafficStatus {
    pub tx_frames: u64,
    pub tx_bytes: u64,
    pub rx_frames: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub tx_fragmented_packets: u64,
    pub rx_packets: u64,
    pub rx_reassembled_packets: u64,
    #[serde(default)]
    pub relay_tx_frames: u64,
    #[serde(default)]
    pub relay_tx_bytes: u64,
    #[serde(default)]
    pub relay_rx_frames: u64,
    #[serde(default)]
    pub relay_rx_bytes: u64,
}

/// Static gateway control-session counters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeeringControlStatus {
    pub sessions_established: u64,
    pub continuous_rekeys: u64,
    pub keepalive_sent: u64,
    pub keepalive_acked: u64,
}

/// One gateway candidate in a recovered peering group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerGatewayCandidate {
    #[serde(with = "id")]
    pub gateway: NodeId,
    #[serde(with = "id")]
    pub context: [u8; 32],
    pub advertised: bool,
    pub path_ready: bool,
}

/// One active peering route projection.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeeringMapping {
    #[serde(with = "id")]
    pub context: [u8; 32],
    #[serde(with = "id")]
    pub local_gateway: NodeId,
    pub role: PeeringRole,
    pub handshake: PeeringHandshakeState,
    pub last_rejection: Option<String>,
    pub traffic: Option<PeeringTrafficStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_route: Option<PeeringTargetRoute>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<GatewayDnsStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control: Option<PeeringControlStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pmtu: Option<PeeringPmtuStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nested_id")]
    pub selected_gateway: Option<Option<NodeId>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nested_id")]
    pub selected_context: Option<Option<[u8; 32]>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "nested_id")]
    pub recovering_gateway: Option<Option<NodeId>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_candidates: Option<Vec<PeerGatewayCandidate>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declaration: Option<PeeringDeclarationStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive: Option<PeeringKeepaliveStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transit: Option<PeeringTransitStatus>,
}

impl PeeringMapping {
    pub(crate) fn member(route: &crate::peering::PeeringRoute) -> Self {
        Self {
            context: route.context.bytes(),
            local_gateway: route.local_gateway,
            role: PeeringRole::Member,
            handshake: PeeringHandshakeState::NotApplicable,
            last_rejection: None,
            traffic: None,
            target_route: None,
            dns: None,
            control: None,
            pmtu: None,
            selected_gateway: None,
            selected_context: None,
            recovering_gateway: None,
            gateway_candidates: None,
            declaration: None,
            keepalive: None,
            transit: None,
        }
    }
}

/// Dynamic peering declaration state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeeringDeclarationStatus {
    pub phase: String,
    pub previous_until: Option<u64>,
    pub remote_version: u64,
    pub remote_expires: u64,
    pub auto_renew: bool,
    pub local_version: u64,
    pub local_declaration_expires: Option<u64>,
    pub local_sequence: u64,
    pub local_expires: u64,
    pub session_local_version: Option<u64>,
    pub session_remote_version: Option<u64>,
}

/// Dynamic peering keepalive state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeeringKeepaliveStatus {
    pub interval_ms: u64,
    pub pending: usize,
    pub local_mtu_blocked: bool,
    pub remote_mtu_blocked: bool,
    pub deprioritized: bool,
}

/// Dynamic peering transit grant status.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeeringTransitStatus {
    pub configured: usize,
    pub earliest_expires: u64,
    pub expired: usize,
    pub withdrawn: usize,
    pub root_revoked: usize,
    pub pending_ack: usize,
}

/// Shared UDP path MTU projection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtuStatus {
    pub direction: String,
    pub family: String,
    pub socket: usize,
    pub state: String,
    pub confirmed_frame_bytes: Option<u16>,
    pub observed_cap_bytes: Option<usize>,
    pub probe_size_bytes: Option<u16>,
    pub probe_count: u8,
    pub last_event: String,
    pub valid_for_ms: Option<u64>,
}

/// Peering MTU status with gateway-specific bounds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeeringPmtuStatus {
    #[serde(flatten)]
    pub base: MtuStatus,
    pub peer_max_bytes: u16,
    pub local_max_bytes: usize,
    pub frame_budget: Option<usize>,
}

/// Connectivity summary returned by `node.status`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConnectivitySummary {
    pub dht: DhtStatus,
    pub mapping: Option<MappingObservationStatus>,
    pub mapping_samples: Vec<MappingSummaryStatus>,
    pub punch: Vec<PunchStatus>,
    pub punch_announcement_rejections: Vec<PunchAnnouncementRejectionStatus>,
    pub direct_probe_events: Vec<DirectProbeEventStatus>,
    pub stun: Vec<StunObservationStatus>,
}

/// DHT visibility state. Unsupported explicitly identifies a build without the DHT feature.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DhtStatus {
    Unsupported(DhtUnsupported),
    Available(DhtAvailable),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DhtUnsupported {
    pub enabled: bool,
    pub feature_available: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DhtAvailable {
    pub enabled: bool,
    pub read_only: Option<bool>,
    pub cleanup_pending: bool,
    pub local: Option<SocketAddrV4>,
    pub announce_enabled: bool,
    pub sequence: Option<u64>,
    pub generation: Option<u64>,
    pub hints_count: Option<usize>,
    pub last_error: Option<String>,
    pub last_announce_error: Option<String>,
}

/// Latest successful port-mapping observation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MappingObservationStatus {
    pub socket: usize,
    pub local: SocketAddrV4,
    pub external: SocketAddrV4,
    pub generation: u64,
    pub observed_at: u64,
    pub expires_at: u64,
    pub public_reachability_proven: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MappingSummaryStatus {
    pub socket: usize,
    pub generation: u64,
    pub local: SocketAddr,
    pub state: String,
    pub distinct_target_ips: usize,
    pub distinct_target_endpoints: usize,
    pub samples: Vec<MappingSampleStatus>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MappingSampleStatus {
    pub source: String,
    pub observer: Option<NodeId>,
    pub target: SocketAddr,
    pub external: SocketAddr,
    pub observed_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StunObservationStatus {
    pub socket: u32,
    pub generation: u64,
    pub local: SocketAddr,
    pub server: SocketAddr,
    pub external: SocketAddr,
    pub observed_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PunchAnnouncementRejectionStatus {
    pub at_ms: u64,
    pub peer: NodeId,
    pub ingress: NodeId,
    pub source: SocketAddr,
    pub message_id: [u8; 16],
    pub phase: u8,
    pub referenced_sequence: u64,
    pub directory_sequence: Option<u64>,
    pub directory_candidates: Option<usize>,
    pub node_sequence: Option<u64>,
    pub node_udp_candidates: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectProbeEventStatus {
    pub peer: NodeId,
    pub message_id: [u8; 16],
    pub phase: u8,
    pub socket: usize,
    pub at_ms: u64,
    pub stage: String,
    pub verified: bool,
    pub error: Option<String>,
}

/// 节点身份和当前已确认的本机地址。转发就绪不保证到任一对端的业务可达。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeStatus {
    #[serde(with = "id")]
    pub node_id: NodeId,
    #[serde(with = "id")]
    pub network_id: NetworkId,
    pub management_ready: bool,
    pub address_forwarding_ready: bool,
    #[serde(rename = "node_ipv4")]
    pub ipv4: Option<Ipv4Addr>,
    #[serde(rename = "node_ipv6")]
    pub ipv6: Option<Ipv6Addr>,
    pub resources: ResourceUsage,
}

/// 查询时的资源用量，不包括已经释放的资源。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceUsage {
    pub handshakes: usize,
    pub sessions: usize,
    pub hop_epochs: usize,
    pub paths: usize,
    pub labels: usize,
    pub pending: usize,
    pub reassembly_groups: usize,
    pub reassembly_reserved_bytes: usize,
    pub retained_packet_bytes: usize,
    pub path_metrics: usize,
}

/// 内核数据面角色的配置偏好。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KernelPreference {
    Userspace,
    Kernel,
    Auto,
}

impl KernelPreference {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Userspace => "userspace",
            Self::Kernel => "kernel",
            Self::Auto => "auto",
        }
    }
}

/// 内核数据面报告的模式。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KernelDataplaneMode {
    Unbound,
    Relay,
    Endpoint,
}

/// 内核端点或中继策略的选择与生效状态。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelPolicyStatus {
    pub enabled: bool,
    pub active: bool,
    pub requested: Option<KernelPreference>,
    pub fallback_reason: Option<String>,
    pub active_paths: Option<u64>,
}

/// 内核数据面状态查询结果。查询失败时只携带错误码。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum KernelDataplaneStatus {
    Available {
        mode: KernelDataplaneMode,
        active: bool,
        active_endpoints: u64,
        #[serde(default)]
        counters: BTreeMap<String, u64>,
    },
    Unavailable {
        error: String,
    },
}

#[cfg(target_os = "linux")]
impl From<bee_platform::dco::DataplaneStatistics> for KernelDataplaneStatus {
    fn from(value: bee_platform::dco::DataplaneStatistics) -> Self {
        let mode = match value.mode {
            bee_platform::dco::DataplaneMode::Unbound => KernelDataplaneMode::Unbound,
            bee_platform::dco::DataplaneMode::Relay => KernelDataplaneMode::Relay,
            bee_platform::dco::DataplaneMode::Endpoint => KernelDataplaneMode::Endpoint,
        };
        Self::Available {
            mode,
            active: value.active,
            active_endpoints: value.active_endpoints,
            counters: value.counters,
        }
    }
}

/// `node.status` 响应中的平台数据面扩展视图。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformStatus {
    pub kernel_endpoint: Option<KernelPolicyStatus>,
    pub kernel_relay: Option<KernelPolicyStatus>,
    pub kernel_dataplane: Option<KernelDataplaneStatus>,
    pub kernel_route_version: Option<u64>,
    /// `null` 表示节点未报告，`false` 表示未物化，`true` 表示已物化。
    pub business_materialized: Option<bool>,
}

impl Resources {
    pub(crate) fn status(&self) -> ResourceUsage {
        ResourceUsage {
            handshakes: self.handshakes,
            sessions: self.sessions,
            hop_epochs: self.hop_epochs,
            paths: self.paths,
            labels: self.labels,
            pending: self.pending,
            reassembly_groups: self.reassembly_groups,
            reassembly_reserved_bytes: self.reassembly_reserved_bytes,
            retained_packet_bytes: self.retained_packet_bytes,
            path_metrics: self.path_metrics,
        }
    }
}

impl Node {
    /// 直接读取已发布视图，治理暂停时仍可查询节点状态。
    pub fn status(&self, wall: u64) -> NodeStatus {
        let node_id = self.id();
        NodeStatus {
            node_id,
            network_id: self.trust.network,
            management_ready: self.management_ready(),
            address_forwarding_ready: self.managed_business_ready(),
            ipv4: match self.business_ip(node_id, false, wall) {
                Some(IpAddr::V4(ip)) => Some(ip),
                _ => None,
            },
            ipv6: match self.business_ip(node_id, true, wall) {
                Some(IpAddr::V6(ip)) => Some(ip),
                _ => None,
            },
            resources: self.resources().status(),
        }
    }

    /// 平台数据面扩展视图，供管理 RPC 与诊断共用同一份字段定义。
    #[cfg(target_os = "linux")]
    pub fn platform_status(&self, now: u64) -> PlatformStatus {
        let route_version = self.kernel_route_version();
        PlatformStatus {
            kernel_endpoint: Some(self.kernel_status(bee_platform::dco::Mode::Endpoint, now)),
            kernel_relay: Some(self.kernel_status(bee_platform::dco::Mode::Relay, now)),
            kernel_dataplane: self.kernel_statistics(),
            kernel_route_version: route_version,
            business_materialized: Some(route_version.is_some()),
        }
    }
}

/// Governance capacity and the reason a plane is not ready, without touching an
/// authorization gate. The codes are fixed strings so a client can branch on them:
///
/// - `ok` — configured and ready.
/// - `busy` — not ready for a transient local reason: a durable write in flight, a pending
///   member claim, or route advertisements not yet confirmed.
/// - `capacity` — a valid sealed record no longer fits the encoded budgets or a table.
///   Permanently latched; only a new epoch recovers.
/// - `fork` — a root-signed record or checkpoint contradicted the committed history.
/// - `corrupt` — the state file could not be opened or decoded at all.
/// - `disabled` — no governance plane was configured, or the host withdrew the writer.
pub(crate) fn management_status(node: &Node) -> ManagementStatus {
    let usage = node.management_usage();
    let termination = node.management_termination();
    let condition = if !node.management_configured() {
        ManagementCondition::Disabled
    } else if node.management_store_failed() {
        ManagementCondition::Corrupt
    } else if let Some(termination) = termination {
        match termination {
            bee_core::management::Termination::Fork => ManagementCondition::Fork,
            bee_core::management::Termination::Capacity(_) => ManagementCondition::Capacity,
            bee_core::management::Termination::Disabled => ManagementCondition::Disabled,
        }
    } else if node.management_writer_lost() || node.management_materialization_failed() {
        // A withheld writer or a refused address projection is a local stop, not a bad
        // record. It never clears by itself in this process, but a restart may recover it.
        ManagementCondition::Disabled
    } else if !node.management_ready() {
        // Remaining not-ready causes are all transient: a durable write in flight, a pending
        // member claim, or route advertisements not yet confirmed.
        ManagementCondition::Busy
    } else {
        ManagementCondition::Ok
    };
    // A restored image carries only the short diagnostic, so the finer cause degrades to
    // `null` rather than guessing a budget or table.
    let (exhausted, table) = match termination {
        Some(bee_core::management::Termination::Capacity(bee_core::management::CapacityKind::Material)) => {
            (Some(ManagementExhaustion::Material), None)
        }
        Some(bee_core::management::Termination::Capacity(bee_core::management::CapacityKind::Image)) => {
            (Some(ManagementExhaustion::Image), None)
        }
        Some(bee_core::management::Termination::Capacity(bee_core::management::CapacityKind::Table(table))) => {
            (Some(ManagementExhaustion::Table), Some(table.name().to_owned()))
        }
        _ => (None, None),
    };
    let capacity = usage.map(|usage| ManagementCapacity {
        ops: usage.ops,
        material_used: usage.material_used,
        material_limit: usage.material_limit,
        image_used: usage.image_used,
        image_limit: usage.image_limit,
        exhausted,
        table,
    });
    ManagementStatus {
        enabled: node.management_configured(),
        ready: node.management_ready(),
        condition,
        capacity,
    }
}

pub(crate) fn connectivity_summary(
    node: &mut Node,
    now: u64,
    dht: DhtStatus,
    mapping: Option<MappingObservationStatus>,
) -> ConnectivitySummary {
    ConnectivitySummary {
        dht,
        mapping,
        mapping_samples: node
            .mapping_summaries(now)
            .into_iter()
            .map(|summary| MappingSummaryStatus {
                socket: summary.socket,
                generation: summary.generation,
                local: summary.local,
                state: summary.state.to_owned(),
                distinct_target_ips: summary.distinct_target_ips,
                distinct_target_endpoints: summary.distinct_target_endpoints,
                samples: summary
                    .samples
                    .into_iter()
                    .map(|sample| MappingSampleStatus {
                        source: sample.source.to_owned(),
                        observer: sample.observer,
                        target: sample.target,
                        external: sample.external,
                        observed_at: sample.observed_at,
                        expires_at: sample.expires_at,
                    })
                    .collect(),
            })
            .collect(),
        punch: node.punch_status(now),
        punch_announcement_rejections: node
            .punch_announcement_rejections()
            .into_iter()
            .map(|event| PunchAnnouncementRejectionStatus {
                at_ms: event.at_ms,
                peer: event.peer,
                ingress: event.ingress,
                source: event.source,
                message_id: event.message_id,
                phase: event.phase,
                referenced_sequence: event.referenced_sequence,
                directory_sequence: event.directory_sequence,
                directory_candidates: event.directory_candidates,
                node_sequence: event.node_sequence,
                node_udp_candidates: event.node_udp_candidates,
            })
            .collect(),
        direct_probe_events: node
            .direct_probe_events()
            .map(|event| DirectProbeEventStatus {
                peer: event.peer,
                message_id: event.message_id,
                phase: event.phase,
                socket: event.socket,
                at_ms: event.at_ms,
                stage: event.stage.to_owned(),
                verified: event.verified,
                error: event.error.clone(),
            })
            .collect(),
        stun: node
            .stun_observations(now)
            .into_iter()
            .map(|fact| StunObservationStatus {
                socket: fact.socket,
                generation: fact.generation,
                local: fact.local_addr,
                server: fact.server,
                external: fact.external_addr,
                observed_at: fact.observed_at,
                expires_at: fact.expires_at,
            })
            .collect(),
    }
}

/// 仅公开受信成员在当前已授权治理视图中的名称，不回退到旧视图。
pub(crate) fn governance_dns(node: &Node, peers: &[PeerStatus], wall: u64, now: u64) -> Option<GovernanceDnsStatus> {
    let state = node.authorized_config().ok()?;
    let view = node.access_gate.management_view.as_ref()?;
    let wall = wall.max(view.wall_at(Some(now)));
    state.member(&node.id(), wall)?;
    let members = peers
        .iter()
        .filter(|peer| state.member(&peer.node, wall).is_some())
        .filter_map(|peer| {
            state.node_names().get(&peer.node).map(|name| GovernanceDnsMember {
                node: peer.node,
                name: name.to_string(),
            })
        })
        .collect::<Vec<_>>();
    Some(GovernanceDnsStatus {
        domain: state.dns_domain().map(str::to_owned),
        members,
    })
}

pub(crate) fn peer_status(node: &Node) -> Vec<PeerStatus> {
    let own = node.id();
    node.trust
        .members
        .keys()
        .filter(|peer| **peer != own)
        .map(|peer| PeerStatus {
            node: *peer,
            name: node.peer_names.get(peer).cloned(),
        })
        .collect()
}

pub(crate) fn capability_status(node: &Node) -> CapabilityStatus {
    let native = node.native_io.native.is_some();
    #[cfg(any(target_os = "linux", windows))]
    let closed = node
        .native_io
        .native
        .as_ref()
        .is_some_and(|permit| permit.check().is_err());
    #[cfg(not(any(target_os = "linux", windows)))]
    let closed = false;
    CapabilityStatus { native, closed }
}

pub(crate) fn mesh_status(node: &Node) -> MeshStatus {
    let udp_sockets = {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsFd;
            node.transports
                .sockets
                .iter()
                .enumerate()
                .map(|(index, socket)| UdpSocketStatus {
                    socket: index,
                    local: socket.local_addr().ok(),
                    cookie: bee_platform::udp::socket_cookie(socket.as_fd())
                        .ok()
                        .map(|id| id.to_string()),
                    receive: bee_platform::udp::udp_receive(socket).map(|receive| UdpReceiveStatus {
                        memory_bytes: receive.memory_bytes,
                        buffer_bytes: receive.buffer_bytes,
                        drops: receive.drops,
                    }),
                })
                .collect()
        }
        #[cfg(not(target_os = "linux"))]
        {
            Vec::new()
        }
    };
    MeshStatus {
        sent_data: node.stats.sent_data,
        delivered: node.stats.delivered,
        wire_sent_data: node.stats.wire_sent_data,
        dropped: node.stats.dropped,
        drop_reasons: node
            .stats
            .drop_reasons
            .iter()
            .map(|(reason, count)| (reason.name().to_owned(), *count))
            .collect(),
        reassembly_expired: node.reassembler.expired_groups(),
        reassembly_evicted: node.reassembler.evicted_groups(),
        udp_sent_frames: node.stats.udp_sent_frames,
        tcp_sent_frames: node.stats.tcp_sent_frames,
        tcp_sent_frames_semantics: "legacy_enqueued_frames".to_owned(),
        tcp_received_frames: node.stats.tcp_received_frames,
        control_errors: node.stats.control_errors,
        stun_requests: node.stats.stun_requests,
        stun_replies: node.stats.stun_replies,
        stun_rejected: node.stats.stun_rejected,
        udp_sockets,
    }
}

pub(crate) fn path_metrics(node: &Node) -> Vec<PathMetricsRecord> {
    node.path_metrics()
        .into_iter()
        .take(64)
        .map(|(path, metrics)| PathMetricsRecord { path, metrics })
        .collect()
}

pub(crate) fn diagnostics(node: &Node, now: u64, paths: &[ReadyTransport]) -> bee_core::Result<DiagnosticsStatus> {
    let neighbors = node
        .transports
        .neighbors
        .iter()
        .map(|(peer, neighbor)| {
            let configured = neighbor.configured.iter().copied().collect::<Vec<_>>();
            let probes = neighbor
                .probes
                .iter()
                .map(|(endpoint, metrics)| NeighborProbeStatus {
                    address: endpoint.address,
                    socket: endpoint.socket,
                    transport: if endpoint.tcp { "tcp" } else { "udp" }.to_owned(),
                    metrics: metrics.clone(),
                })
                .collect::<Vec<_>>();
            let pmtu = {
                #[cfg(target_os = "linux")]
                {
                    neighbor
                        .validated
                        .iter()
                        .filter_map(|(&(socket, address), &until)| {
                            if until <= now {
                                return None;
                            }
                            let endpoint = crate::Endpoint {
                                socket,
                                address,
                                tcp: false,
                            };
                            let key = node.udp_pmtu_key(*peer, endpoint, now)?;
                            let state = node
                                .transports
                                .pmtud
                                .get(&(*peer, endpoint))
                                .filter(|state| state.key == key);
                            Some(NeighborPmtuStatus {
                                base: node.udp_mtu_status(
                                    endpoint,
                                    node.pmtu_capability(key).is_some(),
                                    state,
                                    node.observed_udp_limit(*peer, endpoint, now),
                                    now,
                                ),
                                address,
                            })
                        })
                        .collect::<Vec<_>>()
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = peer;
                    Vec::<NeighborPmtuStatus>::new()
                }
            };
            NeighborStatus {
                peer: *peer,
                configured,
                live_endpoints: neighbor.live_endpoints(now).into_iter().collect(),
                probes,
                pmtu,
                hop_epoch_installed: node.neighbor_epoch(*peer).is_some(),
                live_validated_tuples: neighbor.validated.values().filter(|until| **until > now).count(),
            }
        })
        .collect::<Vec<_>>();
    let mut counts = BTreeMap::new();
    for path in paths {
        *counts.entry(path.peer).or_insert(0usize) += 1;
    }
    let reachable = node
        .trust
        .members
        .keys()
        .filter(|peer| **peer != node.id())
        .map(|peer| ReachablePeerStatus {
            peer: *peer,
            active_paths: counts.get(peer).copied().unwrap_or_default(),
        })
        .collect::<Vec<_>>();
    Ok(DiagnosticsStatus {
        bind: node.addresses()?,
        bootstrap_observations: node
            .bootstrap_observations(now)
            .into_iter()
            .map(|fact| BootstrapObservationStatus {
                bootstrap: fact.bootstrap,
                socket: fact.socket,
                local: fact.local_addr,
                server: fact.server,
                external: fact.external_addr,
                observed_at: fact.observed_at,
                expires_at: fact.expires_at,
            })
            .collect(),
        tcp_carriers: node.transports.tcp.len(),
        reachable,
        neighbors,
        resources: node.resources().status(),
    })
}

pub(crate) fn bound_device(
    socket: Option<&std::net::UdpSocket>,
    kind: bee_core::transport::TransportKind,
    local: SocketAddr,
) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        if local.ip().is_unspecified()
            || !matches!(
                kind,
                bee_core::transport::TransportKind::Udp4 | bee_core::transport::TransportKind::Udp6
            )
        {
            return None;
        }
        bee_platform::udp::bound_udp_device(socket?)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, kind, local);
        None
    }
}

pub(crate) fn scheduler_status(node: &Node, now: u64, paths: &[ReadyTransport]) -> SchedulerStatus {
    let flows = node.mesh_flow_bindings();
    let (generation, state, blocked, fallback_count, bind_stale) = node.policy_status();
    SchedulerStatus {
        mode: node.path_mode().map(|mode| mode.as_str().to_owned()),
        policy_generation: generation,
        policy_state: state.to_owned(),
        blocked_peers: blocked.iter().map(|peer| Hex(*peer)).collect(),
        fallback_count,
        bind_stale,
        aggregate: node.aggregate_config().map(|config| AggregateStatus {
            flow: AggregateFlowStatus {
                source: config.flow.source,
                destination: config.flow.destination,
                source_port: config.flow.source_port,
                destination_port: config.flow.destination_port,
                protocol: config.flow.protocol,
            },
            capacity_bps: config.capacity_bps,
            latency_us: config.latency_us,
            latency_source: "application_probe_half_rtt_or_configured_one_way_model".to_owned(),
        }),
        aggregate_queue: node
            .aggregate_queue(now)
            .into_iter()
            .map(|(path, wait)| AggregateQueueStatus {
                path: Hex(path),
                estimated_wait_us: wait,
            })
            .collect(),
        paths_total: paths.len(),
        path_report_limit: 64,
        flows_total: flows.len(),
        flow_report_limit: 128,
        paths: paths
            .iter()
            .take(64)
            .map(|view| {
                let (origin, route, family, fallback) = node.path_policy_status(view, now);
                SchedulerPathStatus {
                    path: view.path,
                    peer: view.peer,
                    epoch: view.epoch,
                    next_hop: view.next_hop,
                    kind: format!("{:?}", view.kind),
                    label: view.label,
                    generation: view.generation,
                    socket: view.socket,
                    local: view.local_addr,
                    remote: view.remote_addr,
                    expires_at_ms: view.expires_at,
                    dev: bound_device(
                        node.transports.sockets.get(view.socket).map(|socket| &**socket),
                        view.kind,
                        view.local_addr,
                    ),
                    rule_origin: origin.map(str::to_owned),
                    route_constraint: route.map(str::to_owned),
                    family_constraint: family.to_owned(),
                    outer_family: if view.remote_addr.is_ipv6() { "ipv6" } else { "ipv4" }.to_owned(),
                    fallback_reason: fallback.map(str::to_owned),
                }
            })
            .collect(),
        flows: flows
            .iter()
            .take(128)
            .map(|(flow, path)| SchedulerFlowStatus {
                source: flow.source,
                destination: flow.destination,
                source_port: flow.source_port,
                destination_port: flow.destination_port,
                protocol: flow.protocol,
                path: *path,
            })
            .collect(),
    }
}
