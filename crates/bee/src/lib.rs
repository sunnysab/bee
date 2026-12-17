//! Bee 应用接口。离线入网只安装本机材料，运行成员和连接本地管理入口是独立操作。
pub use bee_core::firewall::{Direction, FirewallRule};
pub use bee_core::identity::Identity;
pub use bee_core::management::{
    Action, AddMember, AddressClaimId, AddressClaimKind, CapacityKind, CapacityTable, Commit,
    CommitId, DhtMode, Effect, GrantCapability, GovernanceError, Op, OpId, OperationClaims,
    PacketAddrMatch, PacketFilterRule, PacketProto, PeeringApproval, PoolId, PoolKind, PrincipalId,
    PutAclRule, PutFirewallRule, PutPathPolicy, RealmId, ReleaseAddress, RemoveAclRule,
    RemoveFirewallRule, RemoveMember, RemovePacketAclRule, RemovePathPolicy, ReserveAddress,
    ResourceId, RevokeCapability, RuleId, Scope, SetConnectivityPolicy, SetGuestPolicy, SetIpPool,
    PERMANENT,
};
pub use bee_core::path_policy::{Enforcement, PathFamily, RoutePolicy};
pub use bee_core::membership::{Ticket, TicketClaims};
pub use bee_core::routing::CidrPrefix;
pub use bee_core::{CapacityError, Error, NetworkId, NodeId, UncertainOperation};

#[cfg(any(target_os = "linux", windows))]
mod client;
#[cfg(any(target_os = "linux", windows))]
pub use bee_node::management_rpc::{
    AclEvaluation, AclRuleRecord, AclVerdict, AddressClaimRecord, AddressPhase, AddressRecord,
    AuditMethod, AuditOutcome, AuditReason, AuditRecord, AuditWindow, AUDIT_WINDOW_LIMIT,
    CapabilityGrant, CapabilityRecord, Collection, CommitRecord, ConfigChange,
    ConfigChangeClassification, ConfigEffective, ConfigEffectiveState, ConfigReloadState,
    ConfigReloadStatus, ConfigSnapshot, ConfigSourceFormat, ConfigValidation,
    ConnectivityPolicyRecord, ExposureStateChange, ExposureStatus, FirewallRuleRecord,
    GovernanceHead, GovernanceView, GuestAddressPreparation, GuestBindingStatus,
    GuestGrantStatusRecord, GuestResourceStatus, GuestRevocationTarget, GuestStatus,
    ManagementSelf, MemberDetail, MemberRecord, Method, NetworkExportChunk, NodeAclRuleRecord,
    NodeDisconnectResponse, NodeDisconnectState, NodeStopState, NodeStopped, ObjectCommit,
    OperationCommit, OperationState, OperationStatus, PacketAclRuleRecord, PoolRecord,
    PreparationState, PreparedOperation, ProxyBackendStatus, ProxyStateChange, ProxyStatus,
    QueuedSubmission, SecretRotation, ServiceCandidateRecord,
    ServiceDefinitionRecord, ServiceDefinitionTemplate, ServiceDelegateRecord, ServiceLifecycle,
    StunStartState, StunStarted, Submission, TicketAdmission, TicketAdmissionState,
    TicketInspection, TicketIssueState, TicketIssuance,
};
#[cfg(any(target_os = "linux", windows))]
pub use bee_node::status::{
    ConnectivitySummary, DirectProbeEventStatus, DhtAvailable, DhtStatus, DhtUnsupported,
    GatewayDnsStatus, HeadRef, KernelDataplaneMode, KernelDataplaneStatus, KernelPolicyStatus,
    KernelPreference, ManagementCapacity, ManagementCondition, ManagementExhaustion,
    ManagementStatus, MappingObservationStatus, MappingSampleStatus, MappingSummaryStatus,
    MtuStatus, NodeStatus, NodeStatusResponse, PeerGatewayCandidate, PeerStatus,
    PeeringControlStatus, PeeringDeclarationStatus, PeeringHandshakeState, PeeringKeepaliveStatus,
    PeeringMapping, PeeringPmtuStatus, PeeringRole, PeeringStatus, PeeringTargetRoute,
    PeeringTrafficStatus, PeeringTransitStatus, PlatformStatus, PunchAnnouncementRejectionStatus,
    ResourceUsage, StunObservationStatus, WindowsTunApplied, WindowsTunStatus,
};
#[cfg(any(target_os = "linux", windows))]
pub use bee_node::autonomy::{PunchCandidateStatus, PunchStatus};
#[cfg(any(target_os = "linux", windows))]
pub use client::{
    Acl, Audit, Client, ClientError, Config, Connectivity, Exposure, Firewall, Governance, Guest,
    Ipam, Listing, MappingConfig, Members, Network, NetworkExport, NodeControl, Proxy, Services,
    Tickets,
};

#[cfg(any(target_os = "linux", windows))]
pub mod member;
#[cfg(any(target_os = "linux", windows))]
pub use bee_provision::identity;

#[cfg(target_os = "linux")]
pub use bee_local_config::network_registry;
#[cfg(target_os = "linux")]
pub use bee_provision::hostconfig;
#[cfg(target_os = "linux")]
pub use bee_provision::ticket;

/// Linux 离线建网和成员包签发。
#[cfg(target_os = "linux")]
pub mod network {
    pub use bee_provision::profile;
    pub use bee_provision::{
        CreateError, MemberAccess, MemberAdd, MemberPackage, NetworkCreated, add_member,
        create_network as create, refresh_member,
    };
}
