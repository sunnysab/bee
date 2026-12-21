//! 每次请求只提交一次。连接断开或结果未知时，由调用方决定如何查询结果。
use bee_core::{
    Error, NodeId, UncertainOperation,
    identity::Identity,
    management::{CommitId, DhtMode, Op, OpId, ResourceId},
    membership::TicketClaims,
    network_config::NetworkConfig,
    routing::CidrPrefix,
    transport::TransportKind,
};
use bee_node::management_rpc::{
    AUDIT_WINDOW_LIMIT, AclEvaluation, AclRuleRecord, AddressClaimRecord, AddressRecord,
    AuditRecord, AuditWindow, BenchStarted, BenchStatus, CapabilityRecord, Collection,
    CommitRecord, ConfigPatch, ConfigReloadStatus, ConfigSnapshot, ConfigValidation,
    ConnectivityPolicyRecord, DhtModeName, ExposureStateChange, ExposureStatus, FirewallRuleRecord,
    GovernanceHead, GovernanceView, GuestAddressPreparation, GuestBundle, GuestBundleResult,
    GuestGrantDto, GuestGrantStatusRecord, GuestResourceStatus, GuestRevocationKind, GuestStatus,
    ManagementSelf, MemberDetail, MemberRecord, Method, NetworkExportChunk, NodeDisconnectResponse,
    NodeStopped, ObjectCommit, ObservabilityNeighborRecord, ObservabilityNodeRecord,
    ObservabilityPathRecord, ObservabilityRoutingRecord, ObservabilityStatistics,
    ObservabilityTopologyRecord, OpDto, OperationState, OperationStatus, PAGE_LIMIT, PoolRecord,
    PrepareOp, PreparedOperation, ProxyStateChange, ProxyStatus, RejoinImported, RejoinPrepared,
    RequestResult, RoutingObservation, SecretRotation, ServiceCandidateRecord,
    ServiceDefinitionRecord, ServiceDefinitionTemplate, ServicePolicyDto, StunStarted, Submission,
    TicketAdmission, TicketInspection, TicketIssuance, TransitGrantIssued, hex,
};
use bee_node::status::{ConnectivitySummary, NodeStatusResponse};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::{
    net::IpAddr,
    path::{Path, PathBuf},
};

mod acl;
mod audit;
mod bench;
mod config;
mod connectivity;
mod exposure;
mod firewall;
mod governance;
mod guest;
mod ipam;
mod local;
mod members;
mod network;
mod node;
mod observability;
mod pagination;
mod peering;
mod proxy;
mod rejoin;
mod requests;
mod services;
mod tickets;
mod transport;

pub use acl::Acl;
pub use audit::Audit;
pub use bench::{Bench, BenchTarget};
pub use config::Config;
pub use connectivity::{Connectivity, MappingConfig};
pub use exposure::Exposure;
pub use firewall::Firewall;
pub use governance::Governance;
pub use guest::{Guest, PolicyScope};
pub use ipam::Ipam;
pub use local::LocalControl;
pub use members::Members;
pub use network::{Network, NetworkExport};
pub use node::NodeControl;
pub use observability::Observability;
pub use pagination::{Listing, Page};
pub use peering::{Peering, TransitIssueRequest};
pub use proxy::Proxy;
pub use rejoin::Rejoin;
pub use requests::Requests;
pub use services::Services;
pub use tickets::Tickets;
pub use transport::ClientError;

/// 本地同步管理客户端。使用成员 socket 或管理 socket，Windows 使用命名管道。
pub struct Client {
    socket: PathBuf,
    admin: Option<Identity>,
}

impl Client {
    /// 指定本地控制入口；构造客户端不会建立连接。
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            admin: None,
        }
    }

    /// 从身份文件加载管理认证身份。失败时不会发起请求。
    pub fn with_admin(mut self, file: &Path) -> Result<Self, ClientError> {
        self.admin = Some(bee_local_config::identity::load(file).map_err(ClientError::Transport)?);
        Ok(self)
    }

    /// 返回已加载的管理身份公钥；未指定身份时返回 `None`。
    pub fn admin_public_key(&self) -> Option<[u8; 32]> {
        self.admin.as_ref().map(Identity::public)
    }
}
