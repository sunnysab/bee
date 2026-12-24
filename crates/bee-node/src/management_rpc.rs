//! 签名对象的结构化 JSON 适配；wire 编解码仍以 Core 为准。
use bee_core::RpcFailure;
use bee_core::{
    Error, NetworkId, NodeId, Result,
    firewall::{Direction, FirewallRule},
    management::*,
    network_config::{NetworkConfig, PacketProtocol, PacketSelector, serialize_selector},
    path_policy::{Enforcement, PathFamily, RoutePolicy},
    routing::CidrPrefix,
    service::{
        exposure::{Lease, Source},
        grant::{Capability, Grant, Revocation},
        policy,
        policy::Effect as PolicyEffect,
        registry,
    },
};
use serde::{Deserialize, Serialize, de};
use std::net::{IpAddr, SocketAddr};

mod records;
pub use records::HeadRef;
pub use records::{
    AUDIT_WINDOW_LIMIT, AclEvaluation, AclRuleRecord, AclVerdict, AddressClaimRecord, AddressPhase, AddressRecord,
    AuditMethod, AuditOutcome, AuditReason, AuditRecord, AuditWindow, CapabilityGrant, CapabilityRecord, CommitRecord,
    ConfigChange, ConfigChangeClassification, ConfigEffective, ConfigEffectiveState, ConfigPatch, ConfigReloadState,
    ConfigReloadStatus, ConfigSnapshot, ConfigSourceFormat, ConfigValidation, ConnectivityPolicyRecord,
    ExposureStateChange, ExposureStatus, FirewallRuleRecord, GovernanceHead, GovernanceView, GuestAddressPreparation,
    GuestAddressStatusRecord, GuestBindingStatus, GuestGrantStatusRecord, GuestResourceStatus, GuestRevocationTarget,
    GuestStatus, ManagementSelf, MemberDetail, MemberRecord, NetworkExportChunk, NodeAclRuleRecord,
    NodeDisconnectResponse, NodeDisconnectState, NodeStopState, NodeStopped, ObjectCommit, OperationCommit,
    OperationState, OperationStatus, PacketAclRuleRecord, PoolRecord, PreparationState, PreparedOperation,
    ProxyBackendStatus, ProxyStateChange, ProxyStatus, QueuedSubmission, SecretRotation, ServiceCandidateRecord,
    ServiceDefinitionRecord, ServiceDefinitionTemplate, ServiceDelegateRecord, ServiceLifecycle, StunStartState,
    StunStarted, Submission, TicketAdmission, TicketAdmissionState, TicketInspection, TicketIssuance, TicketIssueState,
};
pub use records::{
    BenchMeasurement, BenchMeasurementStatus, BenchReceive, BenchReply, BenchRoute, BenchRtt, BenchRunState, BenchSent,
    BenchStartState, BenchStarted, BenchStatus, GuestBundle, GuestBundleAddresses, GuestBundlePolicy,
    GuestBundleResult,
};
pub use records::{
    ObservabilityNeighborRecord, ObservabilityNodeRecord, ObservabilityNodeSource, ObservabilityPathRecord,
    ObservabilityRoutingRecord, ObservabilityStatistics, ObservabilityTopologyRecord, OuterFamily, PathKind,
    PathPolicyFamily, PathPolicyOrigin, PathPolicyRoute,
};
pub use records::{
    RejoinImported, RejoinInputFormat, RejoinPrepareState, RejoinPrepared, RejoinPublishState, RejoinRequirements,
    RoutingAdvertiseMode, RoutingAdvertisementRecord, RoutingConflictRecord, RoutingExpiryRecord, RoutingObservation,
    RoutingRefused, RoutingRouteRecord, RoutingRouteStatus, StatisticsMode,
};

/// 本机跨网材料安装结果；撤销安装时报告水位是否推进。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeeringMaterialAccepted {
    pub accepted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
}

const BAD: Error = Error::Rpc(RpcFailure::InvalidArgument);

/// 本机统计快照的共享管理响应，Linux 与 Windows 控制入口共用同一结构。
pub(crate) fn observability_statistics(
    mode: &str,
    snapshot: crate::telemetry::Snapshot,
) -> Result<ObservabilityStatistics> {
    Ok(ObservabilityStatistics {
        mode: StatisticsMode::parse(mode).ok_or(Error::Rpc(RpcFailure::Internal))?,
        snapshot,
        counter_names: crate::telemetry::Counter::ALL
            .iter()
            .map(|counter| counter.name().to_owned())
            .collect(),
        gauge_names: crate::telemetry::Gauge::ALL
            .iter()
            .map(|gauge| gauge.name().to_owned())
            .collect(),
        histogram_bounds_us: crate::telemetry::BOUNDS_US.to_vec(),
        transport_order: bee_core::transport::TransportKind::NAMES
            .iter()
            .filter_map(|name| bee_core::transport::TransportKind::from_name(name))
            .collect(),
    })
}

macro_rules! define_methods {
    ($($variant:ident => $name:literal),+ $(,)?) => {
        /// 管理 RPC 的固定方法名；wire 文本保持现状，内部只按枚举分派和授权。
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum Method {
            $($variant,)+
        }

        impl Method {
            /// 协议方法名到固定枚举的映射；未知方法一律拒绝。
            pub fn parse(name: &str) -> Option<Self> {
                match name {
                    $($name => Some(Self::$variant),)+
                    _ => None,
                }
            }

            /// 稳定协议方法名；日志、幂等键和分页令牌都绑定这段文本。
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)+
                }
            }
        }
    };
}

impl Method {
    /// 由协议生成的操作枚举分支取得领域方法；未知分支拒绝。
    pub fn from_operation(operation: &bee_control_protocol::proto::request::Operation) -> Option<Self> {
        use bee_control_protocol::proto::request::Operation;
        match operation {
            Operation::NodeStatus(_) => Some(Self::NodeStatus),
            Operation::NodeStop(_) => Some(Self::NodeStop),
            Operation::NodeDisconnect(_) => Some(Self::NodeDisconnect),
            Operation::NodeBenchStart(_) => Some(Self::NodeBenchStart),
            Operation::NodeBenchStatus(_) => Some(Self::NodeBenchStatus),
            Operation::ConnectivityStatus(_) => Some(Self::ConnectivityStatus),
            Operation::ConnectivityStun(_) => Some(Self::ConnectivityStun),
            Operation::ConnectivityDhtSecretRotate(_) => Some(Self::ConnectivityDhtSecretRotate),
            Operation::ConnectivityMappingSet(_) => Some(Self::ConnectivityMappingSet),
            Operation::ConnectivityDhtSet(_) => Some(Self::ConnectivityDhtSet),
            Operation::ConnectivitySeedsReplace(_) => Some(Self::ConnectivitySeedsReplace),
            Operation::ConfigGet(_) => Some(Self::ConfigGet),
            Operation::ConfigValidate(_) => Some(Self::ConfigValidate),
            Operation::ConfigReload(_) => Some(Self::ConfigReload),
            Operation::ConfigReloadStatus(_) => Some(Self::ConfigReloadStatus),
            Operation::ManagementHead(_) => Some(Self::ManagementHead),
            Operation::ManagementSelf(_) => Some(Self::ManagementSelf),
            Operation::ManagementOpStatus(_) => Some(Self::ManagementOpStatus),
            Operation::ManagementPrepareOp(_) => Some(Self::ManagementPrepareOp),
            Operation::ManagementSubmitOp(_) => Some(Self::ManagementSubmitOp),
            Operation::ManagementWaitCommit(_) => Some(Self::ManagementWaitCommit),
            Operation::ManagementCommits(_) => Some(Self::ManagementCommits),
            Operation::ManagementFirewallRules(_) => Some(Self::ManagementFirewallRules),
            Operation::ManagementCapabilities(_) => Some(Self::ManagementCapabilities),
            Operation::ManagementConnectivityPolicies(_) => Some(Self::ManagementConnectivityPolicies),
            Operation::ManagementDns(_) => Some(Self::ManagementDns),
            Operation::MembersGet(_) => Some(Self::MembersGet),
            Operation::MembersList(_) => Some(Self::MembersList),
            Operation::MembersAdd(_) => Some(Self::MembersAdd),
            Operation::MembersRemove(_) => Some(Self::MembersRemove),
            Operation::AclEvaluate(_) => Some(Self::AclEvaluate),
            Operation::AclRules(_) => Some(Self::AclRules),
            Operation::IpamPools(_) => Some(Self::IpamPools),
            Operation::IpamClaims(_) => Some(Self::IpamClaims),
            Operation::IpamAddresses(_) => Some(Self::IpamAddresses),
            Operation::ObservabilityPaths(_) => Some(Self::ObservabilityPaths),
            Operation::ObservabilityNeighbors(_) => Some(Self::ObservabilityNeighbors),
            Operation::ObservabilityTopology(_) => Some(Self::ObservabilityTopology),
            Operation::ObservabilityRouting(_) => Some(Self::ObservabilityRouting),
            Operation::ObservabilityStatistics(_) => Some(Self::ObservabilityStatistics),
            Operation::ObservabilityNodes(_) => Some(Self::ObservabilityNodes),
            Operation::RequestsGet(_) => Some(Self::RequestsGet),
            Operation::NetworkExport(_) => Some(Self::NetworkExport),
            Operation::ServicesDefinitionTemplate(_) => Some(Self::ServicesDefinitionTemplate),
            Operation::ServicesDefinitionPut(_) => Some(Self::ServicesDefinitionPut),
            Operation::ServicesInstancePut(_) => Some(Self::ServicesInstancePut),
            Operation::ServicesPolicyPut(_) => Some(Self::ServicesPolicyPut),
            Operation::ServicesWithdraw(_) => Some(Self::ServicesWithdraw),
            Operation::ServicesList(_) => Some(Self::ServicesList),
            Operation::ServicesCandidates(_) => Some(Self::ServicesCandidates),
            Operation::AuditList(_) => Some(Self::AuditList),
            Operation::EventsSubscribe(_) => Some(Self::EventsSubscribe),
            Operation::GuestGrantStatus(_) => Some(Self::GuestGrantStatus),
            Operation::GuestGrant(_) => Some(Self::GuestGrant),
            Operation::GuestRevoke(_) => Some(Self::GuestRevoke),
            Operation::GuestStatus(_) => Some(Self::GuestStatus),
            Operation::GuestResource(_) => Some(Self::GuestResource),
            Operation::GuestBundle(_) => Some(Self::GuestBundle),
            Operation::GuestPrepareAddresses(_) => Some(Self::GuestPrepareAddresses),
            Operation::GuestAddressStatus(_) => Some(Self::GuestAddressStatus),
            Operation::GuestAllocateAddress(_) => Some(Self::GuestAllocateAddress),
            Operation::ProxyStatus(_) => Some(Self::ProxyStatus),
            Operation::ProxyStart(_) => Some(Self::ProxyStart),
            Operation::ProxyStop(_) => Some(Self::ProxyStop),
            Operation::ExposureStatus(_) => Some(Self::ExposureStatus),
            Operation::ExposureStart(_) => Some(Self::ExposureStart),
            Operation::ExposureStop(_) => Some(Self::ExposureStop),
            Operation::ExposureLease(_) => Some(Self::ExposureLease),
            Operation::PeeringInstallAccessCredential(_) => Some(Self::PeeringInstallAccessCredential),
            Operation::PeeringInstallRevocation(_) => Some(Self::PeeringInstallRevocation),
            Operation::PeeringInstallIssuerDelegation(_) => Some(Self::PeeringInstallIssuerDelegation),
            Operation::PeeringSetBootstrapEndpoint(_) => Some(Self::PeeringSetBootstrapEndpoint),
            Operation::PeeringSetRendezvousEndpoint(_) => Some(Self::PeeringSetRendezvousEndpoint),
            Operation::PeeringRemoveBootstrapEndpoint(_) => Some(Self::PeeringRemoveBootstrapEndpoint),
            Operation::PeeringSetDht(_) => Some(Self::PeeringSetDht),
            Operation::TicketsInspect(_) => Some(Self::TicketsInspect),
            Operation::TicketsAdmit(_) => Some(Self::TicketsAdmit),
            Operation::TicketsIssue(_) => Some(Self::TicketsIssue),
            Operation::TicketsRevoke(_) => Some(Self::TicketsRevoke),
            Operation::RejoinPrepare(_) => Some(Self::RejoinPrepare),
            Operation::RejoinImport(_) => Some(Self::RejoinImport),
            Operation::LocalStatus(_)
            | Operation::LocalStatistics(_)
            | Operation::LocalStop(_)
            | Operation::LocalBenchStart(_)
            | Operation::LocalBenchStatus(_)
            | Operation::LocalConfigSubmit(_)
            | Operation::LocalConfigStatus(_)
            | Operation::LocalStun(_)
            | Operation::LocalStunStatus(_)
            | Operation::LocalDhtSeedsRefresh(_)
            | Operation::LocalDhtSecretRotate(_)
            | Operation::LocalDisconnect(_)
            | Operation::LocalDefinition(_)
            | Operation::LocalInstance(_)
            | Operation::LocalPolicy(_)
            | Operation::LocalCandidates(_)
            | Operation::LocalProxy(_)
            | Operation::LocalStopProxy(_)
            | Operation::LocalProxyStatus(_)
            | Operation::LocalGuestResource(_)
            | Operation::LocalGuestGrant(_)
            | Operation::LocalGuestBundle(_)
            | Operation::LocalGuestStatus(_)
            | Operation::LocalExposureLease(_)
            | Operation::LocalExpose(_)
            | Operation::LocalStopExposure(_)
            | Operation::LocalExposureStatus(_)
            | Operation::LocalWithdraw(_)
            | Operation::LocalRevoke(_) => None,
        }
    }
}

define_methods! {
    NodeStatus => "node.status",
    NodeStop => "node.stop",
    NodeDisconnect => "node.disconnect",
    NodeBenchStart => "node.bench_start",
    NodeBenchStatus => "node.bench_status",
    ConnectivityStatus => "connectivity.status",
    ConnectivityStun => "connectivity.stun",
    ConnectivityDhtSecretRotate => "connectivity.dht_secret_rotate",
    ConnectivityMappingSet => "connectivity.mapping_set",
    ConnectivityDhtSet => "connectivity.dht_set",
    ConnectivitySeedsReplace => "connectivity.seeds_replace",
    ConfigGet => "config.get",
    ConfigValidate => "config.validate",
    ConfigReload => "config.reload",
    ConfigReloadStatus => "config.reload_status",
    ManagementHead => "management.head",
    ManagementSelf => "management.self",
    ManagementOpStatus => "management.op_status",
    ManagementPrepareOp => "management.prepare_op",
    ManagementSubmitOp => "management.submit_op",
    ManagementWaitCommit => "management.wait_commit",
    ManagementCommits => "management.commits",
    ManagementFirewallRules => "management.firewall_rules",
    ManagementCapabilities => "management.capabilities",
    ManagementConnectivityPolicies => "management.connectivity_policies",
    ManagementDns => "management.dns",
    MembersGet => "members.get",
    MembersList => "members.list",
    MembersAdd => "members.add",
    MembersRemove => "members.remove",
    AclEvaluate => "acl.evaluate",
    AclRules => "acl.rules",
    IpamPools => "ipam.pools",
    IpamClaims => "ipam.claims",
    IpamAddresses => "ipam.addresses",
    ObservabilityPaths => "observability.paths",
    ObservabilityNeighbors => "observability.neighbors",
    ObservabilityTopology => "observability.topology",
    ObservabilityRouting => "observability.routing",
    ObservabilityStatistics => "observability.statistics",
    ObservabilityNodes => "observability.nodes",
    RequestsGet => "requests.get",
    NetworkExport => "network.export",
    ServicesDefinitionTemplate => "services.definition_template",
    ServicesDefinitionPut => "services.definition_put",
    ServicesInstancePut => "services.instance_put",
    ServicesPolicyPut => "services.policy_put",
    ServicesWithdraw => "services.withdraw",
    ServicesList => "services.list",
    ServicesCandidates => "services.candidates",
    AuditList => "audit.list",
    EventsSubscribe => "events.subscribe",
    GuestGrantStatus => "guest.grant_status",
    GuestGrant => "guest.grant",
    GuestRevoke => "guest.revoke",
    GuestStatus => "guest.status",
    GuestResource => "guest.resource",
    GuestBundle => "guest.bundle",
    GuestPrepareAddresses => "guest.prepare_addresses",
    GuestAddressStatus => "guest.address_status",
    GuestAllocateAddress => "guest.allocate_address",
    ProxyStatus => "proxy.status",
    ProxyStart => "proxy.start",
    ProxyStop => "proxy.stop",
    ExposureStatus => "exposure.status",
    ExposureStart => "exposure.start",
    ExposureStop => "exposure.stop",
    ExposureLease => "exposure.lease",
    PeeringInstallAccessCredential => "peering.install_access_credential",
    PeeringInstallRevocation => "peering.install_revocation",
    PeeringInstallIssuerDelegation => "peering.install_issuer_delegation",
    PeeringSetBootstrapEndpoint => "peering.set_bootstrap_endpoint",
    PeeringSetRendezvousEndpoint => "peering.set_rendezvous_endpoint",
    PeeringRemoveBootstrapEndpoint => "peering.remove_bootstrap_endpoint",
    PeeringSetDht => "peering.set_dht",
    TicketsInspect => "tickets.inspect",
    TicketsAdmit => "tickets.admit",
    TicketsIssue => "tickets.issue",
    TicketsRevoke => "tickets.revoke",
    RejoinPrepare => "rejoin.prepare",
    RejoinImport => "rejoin.import",
}

impl Method {
    /// 无管理员身份即可查询的只读方法。
    pub fn is_public_read(self) -> bool {
        matches!(
            self,
            Self::NodeStatus
                | Self::ConnectivityStatus
                | Self::ManagementHead
                | Self::ManagementOpStatus
                | Self::MembersGet
                | Self::AclEvaluate
        )
    }

    /// 通过治理提交或成员签名的治理写方法。
    pub fn is_proposal(self) -> bool {
        matches!(self, Self::ManagementSubmitOp | Self::MembersAdd | Self::MembersRemove)
    }

    /// 共用持久 intent、序号预留和存储确认路径的对象写方法。
    pub fn is_object_write(self) -> bool {
        matches!(
            self,
            Self::ServicesDefinitionPut
                | Self::ServicesInstancePut
                | Self::ServicesWithdraw
                | Self::ServicesPolicyPut
                | Self::GuestGrant
                | Self::GuestRevoke
                | Self::ExposureLease
        )
    }

    /// 走配置重载快捷路径的连通性方法。
    pub fn is_connectivity_reload(self) -> bool {
        matches!(
            self,
            Self::ConnectivityMappingSet | Self::ConnectivityDhtSet | Self::ConnectivitySeedsReplace
        )
    }

    /// 经配置重载路径落盘的方法。
    pub fn is_reload(self) -> bool {
        self == Self::ConfigReload || self.is_connectivity_reload()
    }

    /// 受 Exposure 本机开关约束的写方法。
    pub fn is_exposure_write(self) -> bool {
        matches!(self, Self::ExposureLease | Self::ExposureStart)
    }

    /// 只读本机运行状态的 observability 方法。
    pub fn is_observability(self) -> bool {
        matches!(
            self,
            Self::ObservabilityPaths
                | Self::ObservabilityNeighbors
                | Self::ObservabilityTopology
                | Self::ObservabilityRouting
                | Self::ObservabilityStatistics
                | Self::ObservabilityNodes
        )
    }

    /// 由治理声明分页器编码的整表方法。
    pub fn is_declaration_page(self) -> bool {
        matches!(
            self,
            Self::ManagementCommits
                | Self::ManagementDns
                | Self::MembersList
                | Self::AclRules
                | Self::IpamPools
                | Self::IpamClaims
                | Self::ManagementConnectivityPolicies
                | Self::ManagementFirewallRules
                | Self::NetworkExport
        )
    }

    /// 由统一分页路径处理的整表方法。
    pub fn is_list(self) -> bool {
        self.is_observability()
            || self.is_declaration_page()
            || matches!(self, Self::IpamAddresses | Self::ManagementCapabilities)
    }
}

/// 分页响应可能因字节预算提前截断，客户端以实际返回的行数继续读取。
pub const PAGE_LIMIT: usize = 100;
pub(crate) const EXPORT_CHUNK_BYTES: usize = 16 * 1024;

/// 不需要筛选参数的整表查询。写入方法不能通过分页接口调用。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Collection {
    Commits,
    Members,
    AclRules,
    Pools,
    Claims,
    Addresses,
    Capabilities,
    ConnectivityPolicies,
    FirewallRules,
    NetworkExport,
    Paths,
    Neighbors,
}

impl Collection {
    pub fn method(self) -> Method {
        match self {
            Self::Commits => Method::ManagementCommits,
            Self::Members => Method::MembersList,
            Self::AclRules => Method::AclRules,
            Self::Pools => Method::IpamPools,
            Self::Claims => Method::IpamClaims,
            Self::Addresses => Method::IpamAddresses,
            Self::Capabilities => Method::ManagementCapabilities,
            Self::ConnectivityPolicies => Method::ManagementConnectivityPolicies,
            Self::FirewallRules => Method::ManagementFirewallRules,
            Self::NetworkExport => Method::NetworkExport,
            Self::Paths => Method::ObservabilityPaths,
            Self::Neighbors => Method::ObservabilityNeighbors,
        }
    }

    /// 治理表每一行至少对应一次提交。运行时表和导出分块采用各自来源的上界。
    pub fn max_items(self) -> usize {
        match self {
            Self::Paths => bee_path::MAX_PATHS,
            Self::Neighbors => crate::admission::MAX_TRUST_MEMBERS,
            Self::Members => MAX_MEMBERS,
            Self::Addresses => bee_core::ipam::MAX_STATIC_RESERVATIONS_PER_REALM,
            // UTF-8 边界最多让每个非末尾分块少三个字节。
            Self::NetworkExport => NetworkConfig::MAX_BYTES.div_ceil(EXPORT_CHUNK_BYTES - 3),
            Self::Commits
            | Self::AclRules
            | Self::Pools
            | Self::Claims
            | Self::Capabilities
            | Self::ConnectivityPolicies
            | Self::FirewallRules => MAX_COMMITS,
        }
    }
}

pub use bee_core::encoding::hex;

/// 判断幂等请求键是否由 16 至 128 个可打印 ASCII 字节组成。
pub fn valid_request_key(key: &str) -> bool {
    (16..=128).contains(&key.len()) && key.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

pub fn decode<const N: usize>(value: &str) -> Result<[u8; N]> {
    bee_core::encoding::decode(value).ok_or(BAD)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Hex<const N: usize>(pub [u8; N]);

impl<const N: usize> From<[u8; N]> for Hex<N> {
    fn from(value: [u8; N]) -> Self {
        Self(value)
    }
}
impl<const N: usize> From<Hex<N>> for [u8; N] {
    fn from(value: Hex<N>) -> Self {
        value.0
    }
}
impl<const N: usize> Serialize for Hex<N> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex(&self.0))
    }
}
impl<'de, const N: usize> Deserialize<'de> for Hex<N> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        decode(&String::deserialize(deserializer)?)
            .map(Self)
            .map_err(de::Error::custom)
    }
}
pub use bee_core::management::Identifier;

/// 固定宽度的十六进制列表；顺序与 Core 对象一致，不排序或去重。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HexList<const N: usize>(pub Vec<Hex<N>>);
impl<const N: usize> From<Vec<[u8; N]>> for HexList<N> {
    fn from(value: Vec<[u8; N]>) -> Self {
        Self(value.into_iter().map(Hex).collect())
    }
}
impl<const N: usize> From<HexList<N>> for Vec<[u8; N]> {
    fn from(value: HexList<N>) -> Self {
        value.0.into_iter().map(|Hex(bytes)| bytes).collect()
    }
}
impl<const N: usize> Serialize for HexList<N> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}
impl<'de, const N: usize> Deserialize<'de> for HexList<N> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        Vec::<Hex<N>>::deserialize(deserializer).map(Self)
    }
}

impl From<PrincipalId> for Hex<32> {
    fn from(value: PrincipalId) -> Self {
        Self(value.0)
    }
}
impl From<Hex<32>> for PrincipalId {
    fn from(value: Hex<32>) -> Self {
        Self(value.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Decimal(pub u64);
impl From<u64> for Decimal {
    fn from(value: u64) -> Self {
        Self(value)
    }
}
impl From<Decimal> for u64 {
    fn from(value: Decimal) -> Self {
        value.0
    }
}
impl Serialize for Decimal {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}
impl<'de> Deserialize<'de> for Decimal {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse::<u64>()
            .ok()
            .filter(|value| value.to_string() == text)
            .map(Self)
            .ok_or_else(|| de::Error::custom("invalid decimal"))
    }
}

macro_rules! names {
    ($dto:ident, $core:ident { $($name:ident),+ }) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize, Serialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $dto { $($name),+ }
        impl From<$core> for $dto {
            fn from(value: $core) -> Self { match value { $($core::$name => Self::$name),+ } }
        }
        impl From<$dto> for $core {
            fn from(value: $dto) -> Self { match value { $($dto::$name => Self::$name),+ } }
        }
    };
}
names!(EffectName, Effect { Allow, Deny });
names!(
    DiscoveryVisibilityName,
    DiscoveryVisibility {
        OnDemand,
        ListAllowed,
        SharedDirectory
    }
);
names!(
    AccessDirectionName,
    AccessDirection {
        LocalToRemote,
        RemoteToLocal
    }
);
names!(RelayPolicyRoleName, RelayPolicyRole { Borrow, Provide });

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelationIdDto(pub PeeringRelationId);
impl Serialize for RelationIdDto {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        Hex(self.0.bytes()).serialize(serializer)
    }
}
impl<'de> Deserialize<'de> for RelationIdDto {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        PeeringRelationId::from_bytes(Hex::<32>::deserialize(deserializer)?.0)
            .map(Self)
            .map_err(de::Error::custom)
    }
}
impl From<PeeringRelationId> for RelationIdDto {
    fn from(value: PeeringRelationId) -> Self {
        Self(value)
    }
}
impl From<RelationIdDto> for PeeringRelationId {
    fn from(value: RelationIdDto) -> Self {
        value.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PeeringMemberSelectorDto {
    Fixed { node: Hex<32> },
    Dynamic { group: Option<u32>, include_future: bool },
    Guest { guest: Hex<32> },
    GuestAny,
}
impl From<PeeringMemberSelector> for PeeringMemberSelectorDto {
    fn from(value: PeeringMemberSelector) -> Self {
        match value {
            PeeringMemberSelector::Fixed(node) => Self::Fixed { node: node.into() },
            PeeringMemberSelector::Dynamic { group, include_future } => Self::Dynamic { group, include_future },
            PeeringMemberSelector::Guest(guest) => Self::Guest { guest: guest.into() },
            PeeringMemberSelector::GuestAny => Self::GuestAny,
        }
    }
}
impl From<PeeringMemberSelectorDto> for PeeringMemberSelector {
    fn from(value: PeeringMemberSelectorDto) -> Self {
        match value {
            PeeringMemberSelectorDto::Fixed { node } => Self::Fixed(node.into()),
            PeeringMemberSelectorDto::Dynamic { group, include_future } => Self::Dynamic { group, include_future },
            PeeringMemberSelectorDto::Guest { guest } => Self::Guest(guest.into()),
            PeeringMemberSelectorDto::GuestAny => Self::GuestAny,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortRangeDto {
    pub start: u16,
    pub end: u16,
}
impl From<PortRange> for PortRangeDto {
    fn from(value: PortRange) -> Self {
        Self {
            start: value.start,
            end: value.end,
        }
    }
}
impl From<PortRangeDto> for PortRange {
    fn from(value: PortRangeDto) -> Self {
        Self {
            start: value.start,
            end: value.end,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OptionalPrefix(pub Option<PrefixName>);
impl From<Option<CidrPrefix>> for OptionalPrefix {
    fn from(value: Option<CidrPrefix>) -> Self {
        Self(value.map(Into::into))
    }
}
impl From<OptionalPrefix> for Option<CidrPrefix> {
    fn from(value: OptionalPrefix) -> Self {
        value.0.map(Into::into)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OptionalAddress(pub Option<IpAddr>);
impl From<Option<IpAddr>> for OptionalAddress {
    fn from(value: Option<IpAddr>) -> Self {
        Self(value)
    }
}
impl From<OptionalAddress> for Option<IpAddr> {
    fn from(value: OptionalAddress) -> Self {
        value.0
    }
}
names!(
    DirectionName,
    Direction {
        LocalToRemote,
        RemoteToLocal
    }
);

/// A canonical prefix carried as its `address/length` text form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct PrefixName(#[serde(serialize_with = "serialize_prefix")] CidrPrefix);
impl From<CidrPrefix> for PrefixName {
    fn from(value: CidrPrefix) -> Self {
        Self(value)
    }
}
impl From<PrefixName> for CidrPrefix {
    fn from(value: PrefixName) -> Self {
        value.0
    }
}
fn serialize_prefix<S: serde::Serializer>(prefix: &CidrPrefix, s: S) -> std::result::Result<S::Ok, S::Error> {
    s.collect_str(prefix)
}
impl<'de> Deserialize<'de> for PrefixName {
    fn deserialize<D: de::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        let (address, len) = text
            .split_once('/')
            .ok_or_else(|| de::Error::custom("invalid prefix"))?;
        let address: IpAddr = address.parse().map_err(|_| de::Error::custom("invalid prefix"))?;
        let len: u8 = len.parse().map_err(|_| de::Error::custom("invalid prefix"))?;
        CidrPrefix::new(address, len).map(Self).map_err(de::Error::custom)
    }
}

/// One scoped flow rule as the management API renders it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallRuleDto {
    pub context: Hex<32>,
    pub rule: Identifier<RuleId>,
    pub priority: u16,
    pub init_direction: DirectionName,
    pub src: PrefixName,
    pub dst: PrefixName,
    pub protocol: u8,
    pub src_port_start: u16,
    pub src_port_end: u16,
    pub dst_port_start: u16,
    pub dst_port_end: u16,
    pub icmp_type: u8,
    pub icmp_code: u8,
    pub effect: EffectName,
    pub valid_until: Decimal,
}
impl From<FirewallRule> for FirewallRuleDto {
    fn from(rule: FirewallRule) -> Self {
        Self {
            context: Hex(rule.context),
            rule: Identifier(rule.rule),
            priority: rule.priority,
            init_direction: rule.init_direction.into(),
            src: rule.src.into(),
            dst: rule.dst.into(),
            protocol: rule.protocol,
            src_port_start: rule.src_ports.0,
            src_port_end: rule.src_ports.1,
            dst_port_start: rule.dst_ports.0,
            dst_port_end: rule.dst_ports.1,
            icmp_type: rule.icmp_type,
            icmp_code: rule.icmp_code,
            effect: rule.effect.into(),
            valid_until: Decimal(rule.valid_until),
        }
    }
}
impl From<FirewallRuleDto> for FirewallRule {
    fn from(rule: FirewallRuleDto) -> Self {
        Self {
            context: rule.context.0,
            rule: rule.rule.0,
            priority: rule.priority,
            init_direction: rule.init_direction.into(),
            src: rule.src.into(),
            dst: rule.dst.into(),
            protocol: rule.protocol,
            src_ports: (rule.src_port_start, rule.src_port_end),
            dst_ports: (rule.dst_port_start, rule.dst_port_end),
            icmp_type: rule.icmp_type,
            icmp_code: rule.icmp_code,
            effect: rule.effect.into(),
            valid_until: rule.valid_until.0,
        }
    }
}
names!(PolicyEffectName, PolicyEffect { Allow, Deny, Revoke });
names!(PoolKindName, PoolKind { Member, Guest });
names!(
    AddressClaimKindName,
    AddressClaimKind {
        Static,
        Dynamic,
        Guest,
        Vip,
        Pinned
    }
);
names!(DhtModeName, DhtMode { Off, Lookup, Announce });
names!(EnforcementName, Enforcement { Advisory, Guarded });
names!(
    RoutePolicyName,
    RoutePolicy {
        PreferDirect,
        PreferRelay,
        DirectOnly,
        RelayOnly
    }
);
names!(
    PathFamilyName,
    PathFamily {
        Any,
        Ipv4Only,
        Ipv6Only
    }
);

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ScopeDto {
    Network,
    Resource { resource_id: Identifier<ResourceId> },
}
impl From<Scope> for ScopeDto {
    fn from(value: Scope) -> Self {
        match value {
            Scope::Network => Self::Network,
            Scope::Resource(id) => Self::Resource {
                resource_id: Identifier(id),
            },
        }
    }
}
impl From<ScopeDto> for Scope {
    fn from(value: ScopeDto) -> Self {
        match value {
            ScopeDto::Network => Self::Network,
            ScopeDto::Resource {
                resource_id: Identifier(id),
            } => Self::Resource(id),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(transparent)]
pub struct Selector(#[serde(serialize_with = "serialize_selector")] PacketSelector);
impl From<PacketAddrMatch> for Selector {
    fn from(value: PacketAddrMatch) -> Self {
        Self(value.into())
    }
}
impl From<Selector> for PacketAddrMatch {
    fn from(value: Selector) -> Self {
        value.0.into()
    }
}

fn required_optional_name<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error> {
    Option::<String>::deserialize(deserializer)
}

macro_rules! actions {
    ($($kind:ident => $core:ident { $($field:ident: $ty:ty),+ $(,)? }),+ $(,)?) => {
        #[derive(Clone, Serialize, Deserialize)]
        #[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
        pub enum ActionDto {
            SetNodeDefault { effect: EffectName },
            SetDnsDomain { domain: String },
            SetNodeName { node: Hex<32>, #[serde(deserialize_with = "required_optional_name")] name: Option<String> },
            SetServiceName { service: Hex<16>, #[serde(deserialize_with = "required_optional_name")] name: Option<String> },
            SetDnsAlias { name: String, #[serde(deserialize_with = "required_optional_name")] target: Option<String> },
            $($kind { $($field: $ty),+ }),+
        }
        #[allow(clippy::useless_conversion)] // Primitive fields and adapter fields share the same mapping.
        impl From<Action> for ActionDto {
            fn from(value: Action) -> Self {
                match value {
                    Action::SetNodeDefault(effect) => Self::SetNodeDefault { effect: effect.into() },
                    Action::SetDnsDomain(domain) => Self::SetDnsDomain { domain },
                    Action::SetNodeName { node, name } => Self::SetNodeName { node: node.into(), name },
                    Action::SetServiceName { service, name } => Self::SetServiceName { service: service.into(), name },
                    Action::SetDnsAlias { name, target } => Self::SetDnsAlias { name, target },
                    $(Action::$kind($core { $($field),+ }) => Self::$kind { $($field: $field.into()),+ }),+
                }
            }
        }
        #[allow(clippy::useless_conversion)]
        impl From<ActionDto> for Action {
            fn from(value: ActionDto) -> Self {
                match value {
                    ActionDto::SetNodeDefault { effect } => Self::SetNodeDefault(effect.into()),
                    ActionDto::SetDnsDomain { domain } => Self::SetDnsDomain(domain),
                    ActionDto::SetNodeName { node, name } => Self::SetNodeName { node: node.into(), name },
                    ActionDto::SetServiceName { service, name } => Self::SetServiceName { service: service.into(), name },
                    ActionDto::SetDnsAlias { name, target } => Self::SetDnsAlias { name, target },
                    $(ActionDto::$kind { $($field),+ } => Self::$kind($core { $($field: $field.into()),+ })),+
                }
            }
        }
    };
}

actions! {
    GrantCapability => GrantCapability { subject: Hex<32>, mask: u16, scope: ScopeDto, not_before: Decimal, expires: Decimal },
    RevokeCapability => RevokeCapability { grant: Identifier<OpId> },
    AddMember => AddMember { group: Option<std::num::NonZeroU32>, node: Hex<32>, expires: Decimal, relay: bool, data: bool },
    RemoveMember => RemoveMember { node: Hex<32> },
    PutAclRule => PutAclRule { rule: Identifier<RuleId>, subject: Hex<32>, resource: Identifier<ResourceId>, effect: EffectName, valid_until: Decimal },
    RemoveAclRule => RemoveAclRule { rule: Identifier<RuleId>, expected: Identifier<OpId> },
    SetIpPool => SetIpPool { pool: Identifier<PoolId>, realm: Identifier<RealmId>, address: IpAddr, prefix_len: u8, kind: PoolKindName, lease_secs: u32 },
    ReserveAddress => ReserveAddress { claim: Identifier<AddressClaimId>, realm: Identifier<RealmId>, pool: Identifier<PoolId>, node: Hex<32>, address: IpAddr, kind: AddressClaimKindName, generation: Decimal, valid_until: Decimal },
    ReleaseAddress => ReleaseAddress { claim: Identifier<AddressClaimId> },
    SetGuestPolicy => SetGuestPolicy { resource: Identifier<ResourceId>, enabled: bool, max_lease_secs: u32 },
    SetGuestAddress => SetGuestAddress { claim: Identifier<AddressClaimId>, realm: Identifier<RealmId>, pool: Identifier<PoolId>, guest_public: Hex<32>, guest_address: OptionalAddress, generation: Decimal, valid_until: Decimal },
    SetConnectivityPolicy => SetConnectivityPolicy { node: Hex<32>, mapping_allow: bool, dht_allow: DhtModeName },
    PutPacketAclRule => PacketFilterRule { rule: Identifier<RuleId>, priority: u16, src: Selector, dst: Selector, proto: PacketProtocol,
        src_port_start: u16, src_port_end: u16, dst_port_start: u16, dst_port_end: u16, effect: EffectName, valid_until: Decimal },
    RemovePacketAclRule => RemovePacketAclRule { rule: Identifier<RuleId>, expected: Identifier<OpId> },
    PutPathPolicy => PutPathPolicy { node: Hex<32>, peer: Hex<32>, expected_op: Identifier<OpId>, enforcement: EnforcementName, route: RoutePolicyName, family: PathFamilyName },
    RemovePathPolicy => RemovePathPolicy { node: Hex<32>, peer: Hex<32>, expected_op: Identifier<OpId> },
    PutFirewallRule => PutFirewallRule { rule: FirewallRuleDto, expected_op: Identifier<OpId> },
    RemoveFirewallRule => RemoveFirewallRule { context: Hex<32>, rule: Identifier<RuleId>, expected_op: Identifier<OpId> },
    PutPeeringRelation => PeeringRelation { remote_network: Hex<6>, remote_root: Hex<32>, generation: Decimal, not_before: Decimal, expires: Decimal, expected_op: Identifier<OpId>, enabled: bool },
    PutPeeringDiscovery => PeeringDiscoveryPolicy { relation: RelationIdDto, version: Decimal, visibility: DiscoveryVisibilityName, audience: PeeringMemberSelectorDto, targets: PeeringMemberSelectorDto, fields: u8, valid_until: Decimal, expected_op: Identifier<OpId>, enabled: bool, dht: DhtModeName },
    PutPeeringAccessRule => PeeringAccessRule { rule: Identifier<RuleId>, relation: RelationIdDto, direction: AccessDirectionName, effect: EffectName, subject: PeeringMemberSelectorDto, target: PeeringMemberSelectorDto, source: OptionalPrefix, destination: OptionalPrefix, protocol: u8, source_ports: PortRangeDto, destination_ports: PortRangeDto, version: Decimal, valid_until: Decimal, expected_op: Identifier<OpId> },
    RemovePeeringAccessRule => RemovePeeringAccessRule { relation: RelationIdDto, rule: Identifier<RuleId>, expected_op: Identifier<OpId> },
    PutPeeringRelayPolicy => PeeringRelayPolicy { relation: RelationIdDto, role: RelayPolicyRoleName, version: Decimal, members: PeeringMemberSelectorDto, providers: PeeringMemberSelectorDto, max_circuits: u16, max_pending: u16, max_queued_bytes: u32, max_bytes_per_sec: u32, valid_until: Decimal, expected_op: Identifier<OpId>, enabled: bool },
    PutPeeringResources => PeeringResourcesPolicy { relation: RelationIdDto, version: Decimal, access_forward: bool, relay_forward: bool, max_sessions: u16, max_circuits: u16, max_pending: u16, max_queued_bytes: u32, max_bytes_per_sec: u32, valid_until: Decimal, expected_op: Identifier<OpId>, enabled: bool },
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationClaimsDto {
    pub network: Hex<6>,
    pub epoch: Decimal,
    pub author_seq: Decimal,
    pub issued: Decimal,
    pub expires: Decimal,
    pub capability_proof: Identifier<OpId>,
    pub parents: Vec<Identifier<OpId>>,
}
impl From<OperationClaims> for OperationClaimsDto {
    fn from(claims: OperationClaims) -> Self {
        Self {
            network: Hex(claims.network),
            epoch: Decimal(claims.epoch),
            author_seq: Decimal(claims.author_seq),
            issued: Decimal(claims.issued),
            expires: Decimal(claims.expires),
            capability_proof: Identifier(claims.capability_proof),
            parents: claims.parents.into_iter().map(Identifier).collect(),
        }
    }
}
impl From<OperationClaimsDto> for OperationClaims {
    fn from(claims: OperationClaimsDto) -> Self {
        Self {
            network: claims.network.0,
            epoch: claims.epoch.0,
            author_seq: claims.author_seq.0,
            issued: claims.issued.0,
            expires: claims.expires.0,
            capability_proof: claims.capability_proof.0,
            parents: claims.parents.into_iter().map(|id| id.0).collect(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrepareOp {
    pub claims: OperationClaimsDto,
    pub author_public: Hex<32>,
    pub action: ActionDto,
}
impl PrepareOp {
    pub fn into_unsigned(self) -> Op {
        Op {
            claims: self.claims.into(),
            author_public: self.author_public.0,
            action: self.action.into(),
            signature: [0; 64],
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpDto {
    pub claims: OperationClaimsDto,
    pub author_public: Hex<32>,
    pub action: ActionDto,
    pub signature: Hex<64>,
}
macro_rules! convert_fields {
    ($dto:ty, $core:ty, $($field:ident),+ $(,)?) => {
        impl From<$core> for $dto {
            fn from(value: $core) -> Self {
                Self { $($field: value.$field.into()),+ }
            }
        }
        impl From<$dto> for $core {
            fn from(value: $dto) -> Self {
                Self { $($field: value.$field.into()),+ }
            }
        }
    };
}
convert_fields!(OpDto, Op, claims, author_public, action, signature);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitDto {
    pub op: OpDto,
    pub seq: Decimal,
    pub previous: Identifier<CommitId>,
    pub committed_at: Decimal,
    pub signature: Hex<64>,
    pub commit_id: Identifier<CommitId>,
}
impl TryFrom<Commit> for CommitDto {
    type Error = Error;
    fn try_from(commit: Commit) -> Result<Self> {
        Ok(Self {
            commit_id: Identifier(commit.id()?),
            op: commit.op.into(),
            seq: Decimal(commit.seq),
            previous: Identifier(commit.previous),
            committed_at: Decimal(commit.committed_at),
            signature: Hex(commit.signature),
        })
    }
}
impl TryFrom<CommitDto> for Commit {
    type Error = Error;
    fn try_from(dto: CommitDto) -> Result<Self> {
        let commit = Self {
            op: dto.op.into(),
            seq: dto.seq.0,
            previous: dto.previous.0,
            committed_at: dto.committed_at.0,
            signature: dto.signature.0,
        };
        if commit.id()? != dto.commit_id.0 {
            return Err(BAD);
        }
        Ok(commit)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServicePolicyDto {
    pub resource_kind: u8,
    pub resource_id: Hex<16>,
    pub subject_kind: u8,
    pub subject_id: Hex<32>,
    pub action: u8,
    pub direction: u8,
    pub effect: PolicyEffectName,
    pub parents: Vec<Hex<32>>,
    pub expires: Decimal,
}
impl ServicePolicyDto {
    pub fn into_parts(self) -> (policy::Event, u64) {
        (
            policy::Event {
                key: policy::Key {
                    resource_kind: self.resource_kind,
                    resource: self.resource_id.0,
                    subject_kind: self.subject_kind,
                    subject: self.subject_id.0,
                    action: self.action,
                    direction: self.direction,
                },
                effect: self.effect.into(),
                parents: self.parents.into_iter().map(|id| id.0).collect(),
            },
            self.expires.0,
        )
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServicePolicyPut {
    pub policy: ServicePolicyDto,
}

/// Explicit Guest policy selectors; the ordinary `policy` variant remains Service-only.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PolicyPut {
    #[serde(rename = "policy")]
    Service(ServicePolicyDto),
    #[serde(rename = "guest_epoch")]
    GuestEpoch(ServicePolicyDto),
    #[serde(rename = "guest_local_service")]
    GuestLocalService(ServicePolicyDto),
}

impl PolicyPut {
    /// 作用域拆分只在 Linux 管理 API 的写路径上使用。
    #[cfg(target_os = "linux")]
    pub(crate) fn into_scoped_parts(self) -> Result<(policy::Event, u64, Scope)> {
        let (expected, dto) = match self {
            Self::Service(dto) => (1, dto),
            Self::GuestEpoch(dto) => (4, dto),
            Self::GuestLocalService(dto) => (2, dto),
        };
        let (event, expires) = dto.into_parts();
        event.encode_body().map_err(|_| BAD)?;
        if event.key.resource_kind != expected {
            return Err(BAD);
        }
        let scope = if expected == 4 {
            Scope::Network
        } else {
            Scope::Resource(event.key.resource.try_into()?)
        };
        Ok((event, expires, scope))
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceDelegateDto {
    pub node: Hex<32>,
    pub port: u16,
}
convert_fields!(ServiceDelegateDto, registry::Delegate, node, port);

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceDefinitionDto {
    pub service: Option<Hex<16>>,
    pub namespace: Hex<16>,
    pub virtual_port: u16,
    pub delegates: Vec<ServiceDelegateDto>,
    pub expires: Decimal,
}
impl ServiceDefinitionDto {
    pub fn into_parts(self, service: [u8; 16]) -> (registry::Definition, u64) {
        (
            registry::Definition {
                service,
                namespace: self.namespace.0,
                virtual_port: self.virtual_port,
                delegates: self.delegates.into_iter().map(Into::into).collect(),
            },
            self.expires.0,
        )
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceDefinitionPut {
    pub definition: ServiceDefinitionDto,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceInstanceDto {
    pub service: Hex<16>,
    pub id: Hex<16>,
    pub definition: Hex<32>,
    pub target: Hex<32>,
    pub target_port: u16,
    pub weight: u16,
}
convert_fields!(
    ServiceInstanceDto,
    registry::Instance,
    service,
    id,
    definition,
    target,
    target_port,
    weight,
);

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceInstancePut {
    pub instance: ServiceInstanceDto,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceWithdrawKind {
    Definition,
    Instance,
}
impl<'de> Deserialize<'de> for ServiceWithdrawKind {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        match value.as_str() {
            "definition" => Ok(Self::Definition),
            "instance" => Ok(Self::Instance),
            _ => Err(de::Error::unknown_variant(&value, &["definition", "instance"])),
        }
    }
}
impl From<ServiceWithdrawKind> for u8 {
    fn from(value: ServiceWithdrawKind) -> Self {
        match value {
            ServiceWithdrawKind::Definition => 6,
            ServiceWithdrawKind::Instance => 5,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceWithdraw {
    pub kind: ServiceWithdrawKind,
    pub target: Hex<32>,
}
impl From<ServiceWithdraw> for Revocation {
    fn from(value: ServiceWithdraw) -> Self {
        Self {
            target_kind: value.kind.into(),
            target: value.target.0,
        }
    }
}

/// 访客授权声明中的一个能力项，字段与 Core 的 85 字节布局一一对应。
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestCapabilityDto {
    pub resource_kind: u8,
    pub resource_id: Hex<16>,
    pub member_id: Hex<32>,
    pub target_port: u16,
    pub action: u8,
    pub direction: u8,
    pub policy_head: Hex<32>,
}
impl From<GuestCapabilityDto> for Capability {
    fn from(value: GuestCapabilityDto) -> Self {
        Self {
            resource_kind: value.resource_kind,
            resource: value.resource_id.0,
            member: value.member_id.0,
            port: value.target_port,
            action: value.action,
            direction: value.direction,
            policy_head: value.policy_head.0,
        }
    }
}

/// `guest.grant` 的声明体；GuestID、能力数量与顺序由 Core 编码时重新校验。
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestGrantDto {
    pub guest_public: Hex<32>,
    pub guest_id: Hex<32>,
    pub nonce: Hex<16>,
    pub guest_epoch: Hex<32>,
    pub connection_limit: u16,
    pub rate_bytes_per_second: u32,
    pub byte_budget: Decimal,
    pub flags: u8,
    pub capabilities: Vec<GuestCapabilityDto>,
    pub expires: Decimal,
}
impl GuestGrantDto {
    /// 组装 Core 的 Grant 与记录期限。v1 没有 flags 位定义，只接受 0。
    pub fn into_parts(self) -> Result<(Grant, u64)> {
        if self.flags != 0 {
            return Err(BAD);
        }
        Ok((
            Grant {
                guest_public: self.guest_public.0,
                guest_id: self.guest_id.0,
                nonce: self.nonce.0,
                guest_epoch: self.guest_epoch.0,
                connection_limit: self.connection_limit,
                rate: self.rate_bytes_per_second,
                byte_budget: self.byte_budget.0,
                capabilities: self.capabilities.into_iter().map(Into::into).collect(),
            },
            self.expires.0,
        ))
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestGrantPut {
    pub grant: GuestGrantDto,
}

/// `guest.revoke` 的撤销目标类别：只表达 GrantID 与 GuestID。
/// ExposureID 和服务对象由各自已有的撤销入口处理，这里不提供对应枚举值。
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestRevocationKind {
    Grant,
    Guest,
}
impl From<GuestRevocationKind> for u8 {
    fn from(value: GuestRevocationKind) -> Self {
        match value {
            GuestRevocationKind::Grant => 1,
            GuestRevocationKind::Guest => 2,
        }
    }
}

/// `guest.revoke` 的声明体；kind 与 target 的合法性仍由 Core 的 33 字节 Revocation 编码校验。
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestRevoke {
    pub kind: GuestRevocationKind,
    pub target: Hex<32>,
}
impl From<GuestRevoke> for Revocation {
    fn from(value: GuestRevoke) -> Self {
        Self {
            target_kind: value.kind.into(),
            target: value.target.0,
        }
    }
}

/// `exposure.lease` 的声明体。字段与 Core 的 91..=163 字节 body 一一对应，结构、严格 CIDR、
/// 前缀范围、顺序、重复和预算仍由 `Lease::encode_body` 校验。
///
/// `sources` 是 `addr/prefix` 文本，按声明顺序解析：这里不排序、不归一 host bits，也不放行
/// Core 会拒绝的形状。`public_bind` 是 JSON bool，对应 body 的 flags 位；它只是元数据，不构成
/// 本机绑定许可，也不表示本进程会打开监听。
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExposureLeaseDto {
    pub exposure_id: Hex<16>,
    pub service_id: Hex<16>,
    pub listen: SocketAddr,
    pub sources: Vec<String>,
    pub connection_limit: u16,
    pub rate_bytes_per_second: u32,
    pub policy_head: Hex<32>,
    pub public_bind: bool,
    pub expires: Decimal,
}
impl ExposureLeaseDto {
    /// 组装 Core 的 `Lease` 与记录期限；CIDR 文本只在无法解析时拒绝。
    pub fn into_parts(self) -> Result<(Lease, u64)> {
        let mut sources = Vec::with_capacity(self.sources.len());
        for text in self.sources {
            sources.push(source(&text)?);
        }
        Ok((
            Lease {
                id: self.exposure_id.0,
                service: self.service_id.0,
                listen: self.listen,
                sources,
                connection_limit: self.connection_limit,
                rate: self.rate_bytes_per_second,
                policy_head: self.policy_head.0,
                public_bind: self.public_bind,
            },
            self.expires.0,
        ))
    }
}

/// `addr/prefix` 文本。前缀不做数值预检，越界前缀由 Core 的 CIDR 校验拒绝。
fn source(text: &str) -> Result<Source> {
    let (address, prefix) = text.rsplit_once('/').ok_or(BAD)?;
    Ok(Source {
        ip: address.parse().map_err(|_| BAD)?,
        prefix: prefix.parse().map_err(|_| BAD)?,
    })
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExposureLeasePut {
    pub lease: ExposureLeaseDto,
}

/// RFC 4648 standard alphabet and padding for the signing input.
pub fn signing_input_base64(bytes: &[u8]) -> String {
    use base64::{Engine, engine::general_purpose::STANDARD};
    STANDARD.encode(bytes)
}

/// Bounded RFC 4648 standard decoding with canonical padding and tail bits.
///
/// 仅用于验证调试接口输出的票据与重新入网包。
#[cfg(test)]
pub(crate) fn decode_base64(text: &str, max: usize) -> Result<Vec<u8>> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    if text.len() > max.div_ceil(3) * 4 || !text.len().is_multiple_of(4) {
        return Err(BAD);
    }
    let output = STANDARD.decode(text).map_err(|_| BAD)?;
    if output.len() > max {
        return Err(BAD);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn peering_relation_actions_round_trip_json_and_control() {
        use crate::control_types::wire;
        use bee_control_protocol::proto::{self, request::Operation};

        let relation = PeeringRelationId::from_bytes([1; 32]).unwrap();
        let rule = RuleId::new([2; 16]).unwrap();
        let expected = OpId::from_bytes([3; 32]);
        let fixed = PeeringMemberSelector::Fixed([4; 32]);
        let dynamic = PeeringMemberSelector::Dynamic {
            group: Some(7),
            include_future: true,
        };
        let actions = vec![
            Action::PutPeeringRelation(PeeringRelation {
                remote_network: [1; 6],
                remote_root: [2; 32],
                generation: 1,
                not_before: 5,
                expires: 600,
                expected_op: expected,
                enabled: true,
            }),
            Action::PutPeeringDiscovery(PeeringDiscoveryPolicy {
                relation,
                version: 2,
                visibility: DiscoveryVisibility::SharedDirectory,
                audience: dynamic,
                targets: fixed,
                fields: 15,
                valid_until: 600,
                expected_op: expected,
                enabled: true,
                dht: DhtMode::Announce,
            }),
            Action::PutPeeringAccessRule(PeeringAccessRule {
                rule,
                relation,
                direction: AccessDirection::RemoteToLocal,
                effect: Effect::Deny,
                subject: fixed,
                target: dynamic,
                source: Some(CidrPrefix::new("10.1.0.0".parse().unwrap(), 16).unwrap()),
                destination: None,
                protocol: 6,
                source_ports: PortRange { start: 1, end: 200 },
                destination_ports: PortRange::ANY,
                version: 2,
                valid_until: 600,
                expected_op: expected,
            }),
            Action::RemovePeeringAccessRule(RemovePeeringAccessRule {
                relation,
                rule,
                expected_op: expected,
            }),
            Action::PutPeeringRelayPolicy(PeeringRelayPolicy {
                relation,
                role: RelayPolicyRole::Provide,
                version: 2,
                members: dynamic,
                providers: fixed,
                max_circuits: 10,
                max_pending: 11,
                max_queued_bytes: 1000,
                max_bytes_per_sec: 2000,
                valid_until: 600,
                expected_op: expected,
                enabled: false,
            }),
            Action::PutPeeringResources(PeeringResourcesPolicy {
                relation,
                version: 2,
                access_forward: true,
                relay_forward: false,
                max_sessions: 9,
                max_circuits: 10,
                max_pending: 11,
                max_queued_bytes: 1000,
                max_bytes_per_sec: 2000,
                valid_until: 600,
                expected_op: expected,
                enabled: true,
            }),
        ];
        for action in actions {
            let value = serde_json::to_value(ActionDto::from(action.clone())).unwrap();
            let dto: ActionDto = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(Action::from(dto.clone()), action);
            let proto: proto::Action = wire(dto).unwrap();
            assert_eq!(Action::from(wire::<ActionDto>(proto.clone()).unwrap()), action);
            let params = json!({ "claims": {"network": "010101010101", "epoch": "1", "author_seq": "1", "issued": "1", "expires": "600", "capability_proof": "00".repeat(32), "parents": []}, "author_public": "04".repeat(32), "action": value });
            let request = bee_control_json::request_from_json("test", "management.prepare_op", &params, None).unwrap();
            let Some(Operation::ManagementPrepareOp(request)) = request.operation else {
                panic!("wrong request")
            };
            assert_eq!(request.action.unwrap(), proto);
        }
        let zero_id = json!({"type":"remove_peering_access_rule", "relation":"00".repeat(32), "rule":"02".repeat(16), "expected_op":"03".repeat(32)});
        assert!(serde_json::from_value::<ActionDto>(zero_id).is_err());
        assert!(
            serde_json::from_value::<PeeringMemberSelectorDto>(
                json!({"kind":"fixed", "node":"04".repeat(32), "extra":true})
            )
            .is_err()
        );
    }

    #[test]
    fn base64_preserves_canonical_forms_and_bounds() {
        for (text, bytes) in [
            ("", &b""[..]),
            ("Zg==", &b"f"[..]),
            ("Zm8=", &b"fo"[..]),
            ("+/8=", &[251, 255][..]),
        ] {
            assert_eq!(signing_input_base64(bytes), text);
            assert_eq!(decode_base64(text, bytes.len()).unwrap(), bytes);
            if !bytes.is_empty() {
                assert!(decode_base64(text, bytes.len() - 1).is_err());
            }
        }
        for text in ["Zg", "Zg=", "Zg===", "Zh==", "Zm9=", "Zg==\n", "-_8=", "=AAA"] {
            assert!(decode_base64(text, 100).is_err(), "{text:?}");
        }
    }

    #[test]
    fn prepare_op_rejects_unknown_firewall_rule_fields() {
        let mut params = json!({
            "claims": {
                "network": "01".repeat(6), "epoch": "1", "author_seq": "1", "issued": "100",
                "expires": "1000", "capability_proof": "00".repeat(32), "parents": [],
            },
            "author_public": "02".repeat(32),
            "action": {
                "type": "put_firewall_rule", "expected_op": "00".repeat(32),
                "rule": {
                    "context": "03".repeat(32), "rule": "04".repeat(16), "priority": 10,
                    "init_direction": "local_to_remote", "src": "10.1.0.0/24", "dst": "10.2.0.0/24",
                    "protocol": 6, "src_port_start": 0, "src_port_end": 0, "dst_port_start": 443,
                    "dst_port_end": 443, "icmp_type": 0, "icmp_code": 0, "effect": "allow",
                    "valid_until": "200",
                },
            },
        });
        assert!(serde_json::from_value::<PrepareOp>(params.clone()).is_ok());
        params["action"]["rule"]["unexpected"] = json!(true);
        let Err(error) = serde_json::from_value::<PrepareOp>(params) else {
            panic!("防火墙规则接受了未知字段");
        };
        assert!(error.to_string().contains("unknown field `unexpected`"));
    }
}
