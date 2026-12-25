//! 领域层构造的类型化节点事件；JSON 字段只在输出边界编码。

use crate::egress::EgressStats;
use crate::member_status::{MeshStatus, MulticastStatus, PathMetricsRecord, SchedulerStatus};
use crate::status::WindowsTunStatus;
use serde::Serialize;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};

/// 停机统计快照；装箱以避免放大 [`NodeEvent`] 的每个值。
#[derive(Clone, Debug, Serialize)]
pub struct StoppedDetails {
    pub scheduler: SchedulerStatus,
    pub path_metrics_total: usize,
    pub path_metrics_report_limit: usize,
    pub path_metrics: Vec<PathMetricsRecord>,
    #[cfg(target_os = "linux")]
    pub bridge: crate::service::bridge::Stats,
    pub egress: EgressStats,
    pub multicast: Option<MulticastStatus>,
    pub mesh: MeshStatus,
}

#[derive(Clone, Debug, Serialize)]
pub struct GuestCapStatus {
    pub index: usize,
    pub grant: String,
    pub ready: bool,
    pub direction: u8,
    pub port: u16,
    pub guest4: std::net::Ipv4Addr,
    pub member4: std::net::Ipv4Addr,
    pub guest6: std::net::Ipv6Addr,
    pub member6: std::net::Ipv6Addr,
    pub proxies: usize,
    pub healthy_backends: usize,
    pub backpressure_drops: u64,
    pub consent: Option<String>,
}

pub enum NodeEvent {
    Ready {
        node: String,
        public: String,
        network: String,
        bind: Vec<SocketAddr>,
        node_ipv4: Option<IpAddr>,
        node_ipv6: Option<IpAddr>,
        mode: &'static str,
        tun: Option<String>,
        path_mode: String,
        policy: &'static str,
    },
    Started {
        node: String,
        public: String,
        network: String,
        bind: Vec<SocketAddr>,
        node_ipv4: Option<IpAddr>,
        node_ipv6: Option<IpAddr>,
        mode: &'static str,
        tun: Option<String>,
        path_mode: String,
        policy: &'static str,
    },
    WindowsReady {
        node: String,
        public: String,
        network: String,
        bind: Vec<SocketAddr>,
        mode: &'static str,
        tun: Option<WindowsTunStatus>,
    },
    Stopped,
    StoppedDetailed(Box<StoppedDetails>),
    MemberStartup {
        stage: &'static str,
        unix_us: u128,
    },
    HandshakeExpired,
    GuestReady {
        guest: String,
        public: String,
        network: String,
        tun: String,
        ordinary_member_node_created: bool,
        business_pid: u32,
        business_inode: u64,
        caps: usize,
        pending_credentials: usize,
    },
    GuestStopped {
        ordinary_member_node_created: bool,
    },
    GuestStatus {
        pending_credentials: Vec<u8>,
        caps: Vec<GuestCapStatus>,
    },
    GuestResolved {
        name: String,
        available: bool,
        target: Option<String>,
        public: Option<String>,
        address: Option<String>,
        candidate: Option<String>,
        expires: Option<u64>,
    },
    GuestCapStopped {
        index: usize,
    },
    Stopping,
    GuestCapError {
        reason: String,
    },
    GuestCapClosed {
        index: usize,
        reason: String,
    },
    GuestCredentialRejected {
        index: usize,
        reason: String,
    },
    GuestPacketRejected {
        index: usize,
        reason: String,
    },
    GuestCleanupFailed {
        reason: String,
    },
    GuestHostDisabled {
        reason: String,
    },
    CommandError {
        reason: String,
    },
    TcpListening {
        local: SocketAddr,
    },
    TcpAttached {
        peer: String,
        local: SocketAddr,
        remote: SocketAddr,
        udp_slot: usize,
        logical: SocketAddr,
    },
    TcpAttachFailed {
        peer: String,
        reason: String,
    },
    UdpProbe {
        peer: String,
        result: String,
    },
    MappingRebindCancelled {
        error: String,
    },
    MappingRebindFailed {
        error: String,
        retry: bool,
    },
    DiscoveryRecoveryDial {
        source: &'static str,
        result: String,
        peer: String,
        remote: SocketAddrV4,
        elapsed_ms: u64,
    },
    DiscoveryNeighborRecovered {
        peer: String,
        remote: SocketAddr,
        elapsed_ms: u64,
    },
    DiscoveryNeighborLost {
        peer: String,
        previous_udp: Option<SocketAddrV4>,
    },
    DnsZoneRejected {
        reason: String,
    },
    RouteWatchUnavailable {
        error: String,
    },
    PathEstablished {
        peer: String,
        path_id: String,
        kind: Option<&'static str>,
        local: Option<String>,
        remote: Option<String>,
    },
    PathLost {
        peer: String,
        path_id: String,
        reason: &'static str,
    },
    SessionReady {
        peer: String,
    },
    SessionDropped {
        peer: String,
        reason: &'static str,
    },
    PeeringHandshakeStarted {
        context: String,
        remote_network: String,
        remote_gateway: String,
        endpoint: String,
    },
    PeeringHandshakeEstablished {
        context: String,
        remote_gateway: String,
        role: &'static str,
    },
    PeeringHandshakeFailed {
        context: String,
        reason: String,
    },
    PeeringKeepaliveMissed {
        context: String,
        missed_count: usize,
    },
    PeeringSessionRevoked {
        context: String,
        reason: &'static str,
        idle_secs: Option<u64>,
    },
    PolicyUpdated {
        peer: String,
        dht_allow: &'static str,
        mapping_allow: bool,
        outcome: &'static str,
        reason: Option<&'static str>,
    },
    FirewallRuleChanged {
        context: String,
        rule_id: String,
        effect: &'static str,
        outcome: &'static str,
        reason: Option<&'static str>,
    },
    TicketRejected {
        peer: String,
        reason: &'static str,
    },
    TicketAdmitted {
        peer: String,
        revision: u64,
    },
    MemberExpired {
        peer: String,
    },
    ConfigRejected {
        field: String,
        reason: String,
    },
    ConfigReloaded {
        changed_fields: Vec<String>,
    },
    TargetRegistered {
        peer: String,
    },
    TargetError {
        peer: String,
        detail: String,
    },
    ControllerError {
        detail: String,
    },
    ServiceStarting {
        instance: String,
        service: String,
    },
    ServiceError {
        instance: String,
        error: String,
    },
    ServiceStopped {
        instance: String,
    },
}
