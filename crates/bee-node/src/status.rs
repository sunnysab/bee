//! Linux 和 Windows 的成员状态。只公开资源计数，不暴露缓存的报文。
use crate::{
    Node, Resources,
    autonomy::PunchStatus,
    management_rpc::Hex,
};
use bee_core::{NetworkId, NodeId, management::CommitId};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4},
};

mod id {
    use super::*;

    pub fn serialize<const N: usize, S: serde::Serializer>(
        bytes: &[u8; N],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        Hex(*bytes).serialize(serializer)
    }

    pub fn deserialize<'de, const N: usize, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<[u8; N], D::Error> {
        Ok(Hex::deserialize(deserializer)?.0)
    }
}

mod decimal_text {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        value: &u64,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_str(value)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<u64, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

mod commit_id {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        value: &CommitId,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_str(value)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<CommitId, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

mod nested_id {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        value: &Option<Option<[u8; 32]>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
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

    pub fn serialize<S: serde::Serializer>(
        value: &Option<Option<HeadRef>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(Some(head)) => head.serialize(serializer),
            _ => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Option<HeadRef>>, D::Error> {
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

/// Committed governance head reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadRef {
    #[serde(with = "decimal_text")]
    pub seq: u64,
    #[serde(with = "commit_id")]
    pub commit_id: CommitId,
}

/// Complete `node.status` payload. Linux supplies every field; the Windows local
/// status endpoint supplies the common node fields and leaves administration-only
/// fields absent.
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
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "nested_head"
    )]
    pub head: Option<Option<HeadRef>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<Vec<SocketAddr>>,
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
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "nested_id"
    )]
    pub selected_gateway: Option<Option<NodeId>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "nested_id"
    )]
    pub selected_context: Option<Option<[u8; 32]>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "nested_id"
    )]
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
            kernel_endpoint: Some(self.kernel_status(crate::dco::Mode::Endpoint, now)),
            kernel_relay: Some(self.kernel_status(crate::dco::Mode::Relay, now)),
            kernel_dataplane: self.kernel_statistics(),
            kernel_route_version: route_version,
            business_materialized: Some(route_version.is_some()),
        }
    }
}
