//! Bee 应用接口。离线入网只安装本机材料，运行成员和连接本地管理入口是独立操作。
//!
//! 本地管理客户端是同步接口；创建客户端和校验请求键不会连接节点。
//! 写入结果未知时，应保留原幂等键并查询结果，不要盲目换键重试。
//!
//! ```
//! # #[cfg(any(target_os = "linux", windows))]
//! # {
//! use bee::Client;
//!
//! let client = Client::new("/path/to/member.sock");
//! let key = Client::request_key("example-request-key").unwrap();
//! assert_eq!(key, "example-request-key");
//! assert!(client.admin_public_key().is_none());
//! # }
//! ```
pub use bee_core::firewall::{Direction, FirewallRule};
pub use bee_core::identity::Identity;
pub use bee_core::management::{
    Action, AddMember, AddressClaimId, AddressClaimKind, CapacityKind, CapacityTable, Commit,
    CommitId, DhtMode, Effect, GovernanceError, GrantCapability, Op, OpId, OperationClaims,
    PERMANENT, PacketAddrMatch, PacketFilterRule, PacketProto, PeeringApproval, PeeringRelay,
    PoolId, PoolKind, PrincipalId, PutAclRule, PutFirewallRule, PutPathPolicy, RealmId,
    ReleaseAddress, RemoveAclRule, RemoveFirewallRule, RemoveMember, RemovePacketAclRule,
    RemovePathPolicy, ReserveAddress, ResourceId, RevokeCapability, RuleId, Scope,
    SetConnectivityPolicy, SetGuestPolicy, SetIpPool,
};
pub use bee_core::membership::{Ticket, TicketClaims};
pub use bee_core::path_policy::{Enforcement, PathFamily, RoutePolicy};
pub use bee_core::routing::CidrPrefix;
pub use bee_core::transport::TransportKind;
pub use bee_core::{CapacityError, Error, NetworkId, NodeId, UncertainOperation};

#[cfg(any(target_os = "linux", windows))]
mod client;
#[cfg(any(target_os = "linux", windows))]
pub use bee_node::autonomy::{PunchCandidateStatus, PunchStatus};
#[cfg(any(target_os = "linux", windows))]
pub use bee_node::management_rpc::{
    AUDIT_WINDOW_LIMIT, AclEvaluation, AclRuleRecord, AclVerdict, AddressClaimRecord, AddressPhase,
    AddressRecord, AuditMethod, AuditOutcome, AuditReason, AuditRecord, AuditWindow,
    CapabilityGrant, CapabilityRecord, Collection, CommitRecord, ConfigChange,
    ConfigChangeClassification, ConfigEffective, ConfigEffectiveState, ConfigPatch,
    ConfigReloadState, ConfigReloadStatus, ConfigSnapshot, ConfigSourceFormat, ConfigValidation,
    ConnectivityPolicyRecord, ExposureStateChange, ExposureStatus, FirewallRuleRecord,
    GovernanceHead, GovernanceView, GuestAddressPreparation, GuestBindingStatus, GuestGrantDto,
    GuestGrantStatusRecord, GuestResourceStatus, GuestRevocationKind, GuestRevocationTarget,
    GuestStatus, ManagementSelf, MemberDetail, MemberRecord, Method, NetworkExportChunk,
    NodeAclRuleRecord, NodeDisconnectResponse, NodeDisconnectState, NodeStopState, NodeStopped,
    ObjectCommit, OperationCommit, OperationState, OperationStatus, PacketAclRuleRecord,
    PoolRecord, PreparationState, PreparedOperation, ProxyBackendStatus, ProxyStateChange,
    ProxyStatus, QueuedSubmission, SecretRotation, ServiceCandidateRecord, ServiceDefinitionRecord,
    ServiceDefinitionTemplate, ServiceDelegateRecord, ServiceLifecycle, ServicePolicyDto,
    StunStartState, StunStarted, Submission, TicketAdmission, TicketAdmissionState,
    TicketInspection, TicketIssuance, TicketIssueState,
};
#[cfg(any(target_os = "linux", windows))]
pub use bee_node::management_rpc::{
    BenchMeasurement, BenchMeasurementStatus, BenchReceive, BenchReply, BenchRoute, BenchRtt,
    BenchRunState, BenchSent, BenchStartState, BenchStarted, BenchStatus, GuestBundle,
    GuestBundleAddresses, GuestBundlePolicy, GuestBundleResult, ObservabilityNeighborRecord,
    ObservabilityNodeRecord, ObservabilityNodeSource, ObservabilityPathRecord,
    ObservabilityRoutingRecord, ObservabilityStatistics, ObservabilityTopologyRecord, OuterFamily,
    PathKind, PathPolicyFamily, PathPolicyOrigin, PathPolicyRoute, RejoinImported,
    RejoinInputFormat, RejoinPrepareState, RejoinPrepared, RejoinPublishState, RejoinRequirements,
    RequestError, RequestResult, RoutingAdvertiseMode, RoutingAdvertisementRecord,
    RoutingConflictRecord, RoutingExpiryRecord, RoutingObservation, RoutingRefused,
    RoutingRouteRecord, RoutingRouteStatus, StatisticsMode, TransitGrantIssued,
};

#[cfg(any(target_os = "linux", windows))]
pub mod member_status {
    pub use bee_node::member_status::*;
}
#[cfg(any(target_os = "linux", windows))]
pub use bee_node::member_control::{
    BenchStartParams, BenchStatusParams, LocalBenchStarted, LocalBenchStatus, LocalStopped,
};
#[cfg(any(target_os = "linux", windows))]
pub use bee_node::status::{
    ConnectivitySummary, DhtAvailable, DhtStatus, DhtUnsupported, DirectProbeEventStatus,
    GatewayDnsStatus, HeadRef, KernelDataplaneMode, KernelDataplaneStatus, KernelPolicyStatus,
    KernelPreference, ManagementCapacity, ManagementCondition, ManagementExhaustion,
    ManagementStatus, MappingObservationStatus, MappingSampleStatus, MappingSummaryStatus,
    MtuStatus, NodeStatus, NodeStatusResponse, PeerGatewayCandidate, PeerStatus,
    PeeringControlStatus, PeeringDeclarationStatus, PeeringHandshakeState, PeeringKeepaliveStatus,
    PeeringMapping, PeeringPmtuStatus, PeeringRelayPeerStatus, PeeringRelayStatus, PeeringRole,
    PeeringStatus, PeeringTargetRoute, PeeringTrafficStatus, PeeringTransitStatus, PlatformStatus,
    PunchAnnouncementRejectionStatus, ResourceUsage, StunObservationStatus,
    TransportStatusResponse, TransportWaitResponse, WindowsTunApplied, WindowsTunStatus,
};
#[cfg(any(target_os = "linux", windows))]
pub use client::{
    Acl, Audit, Bench, BenchTarget, Client, ClientError, Config, Connectivity, Exposure, Firewall,
    Governance, Guest, Ipam, Listing, LocalControl, MappingConfig, Members, Network, NetworkExport,
    NodeControl, Observability, Page, Peering, PolicyScope, Proxy, Rejoin, Requests, Services,
    Tickets, TransitIssueRequest,
};

#[cfg(any(target_os = "linux", windows))]
pub mod member;
#[cfg(any(target_os = "linux", windows))]
pub use bee_provision::identity;

#[cfg(any(target_os = "linux", windows))]
pub use bee_local_config::network_registry;
pub use bee_local_config::toml_config::{ConfigValue, InvalidConfig};
#[cfg(target_os = "linux")]
pub use bee_provision::hostconfig;
#[cfg(any(target_os = "linux", windows))]
pub use bee_provision::ticket;

/// Linux 离线建网和成员包签发。
#[cfg(target_os = "linux")]
pub mod network {
    pub use bee_provision::profile;
    pub use bee_provision::{
        CommittedMember, CreateError, MemberAdd, MemberPackage, NetworkCreated, add_member,
        create_network as create, issue_committed_member, refresh_member,
    };
}
