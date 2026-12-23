//! 每次请求只提交一次。连接断开或结果未知时，由调用方决定如何查询结果。
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use bee_control_protocol::proto as p;
use bee_core::{
    Error, NodeId, UncertainOperation,
    identity::Identity,
    management::{CommitId, DhtMode, Op, OpId, ResourceId},
    membership::TicketClaims,
    network_config::NetworkConfig,
    routing::CidrPrefix,
    transport::TransportKind,
};
use bee_node::control_types::wire;
use bee_node::management_rpc::{
    AUDIT_WINDOW_LIMIT, AclEvaluation, AclRuleRecord, AddressClaimRecord, AddressRecord, AuditRecord, AuditWindow,
    BenchStarted, BenchStatus, CapabilityRecord, Collection, CommitRecord, ConfigPatch, ConfigReloadStatus,
    ConfigSnapshot, ConfigValidation, ConnectivityPolicyRecord, DhtModeName, ExposureStateChange, ExposureStatus,
    FirewallRuleRecord, GovernanceHead, GovernanceView, GuestAddressPreparation, GuestBundle, GuestBundleResult,
    GuestGrantDto, GuestGrantStatusRecord, GuestResourceStatus, GuestRevocationKind, GuestStatus, ManagementSelf,
    MemberDetail, MemberRecord, NetworkExportChunk, NodeDisconnectResponse, NodeStopped, ObjectCommit,
    ObservabilityNeighborRecord, ObservabilityNodeRecord, ObservabilityPathRecord, ObservabilityRoutingRecord,
    ObservabilityStatistics, ObservabilityTopologyRecord, OpDto, OperationState, OperationStatus, PAGE_LIMIT,
    PeeringMaterialAccepted, PoolRecord, PrepareOp, PreparedOperation, ProxyStateChange, ProxyStatus, RejoinImported,
    RejoinPrepared, RoutingObservation, SecretRotation, ServiceCandidateRecord, ServiceDefinitionRecord,
    ServiceDefinitionTemplate, ServicePolicyDto, StunStarted, Submission, TicketAdmission, TicketInspection,
    TicketIssuance, TransitGrantIssued, hex,
};
use bee_node::status::{ConnectivitySummary, NodeStatusResponse};
use p::{request::Operation, response::Outcome};
use std::{
    net::IpAddr,
    path::{Path, PathBuf},
};

macro_rules! decode_page {
    ($outcome:expr, $variant:ident, required) => {{
        let Outcome::$variant(page) = $outcome else {
            return Err(ClientError::InvalidResponse);
        };
        Ok(Page {
            items: wire(page.items).map_err(|_| ClientError::InvalidResponse)?,
            view: wire(page.view.ok_or(ClientError::InvalidResponse)?).map_err(|_| ClientError::InvalidResponse)?,
            next_cursor: page.next_cursor,
        })
    }};
    ($outcome:expr, $variant:ident, optional) => {{
        let Outcome::$variant(page) = $outcome else {
            return Err(ClientError::InvalidResponse);
        };
        Ok(Page {
            items: wire(page.items).map_err(|_| ClientError::InvalidResponse)?,
            view: wire(page.view).map_err(|_| ClientError::InvalidResponse)?,
            next_cursor: page.next_cursor,
        })
    }};
}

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
    network: Option<[u8; 6]>,
}

impl Client {
    /// 指定本地控制入口；构造客户端不会建立连接。
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            admin: None,
            network: None,
        }
    }

    /// 指定预期网络；管理认证时核对服务端挑战的网络标识。
    pub fn with_network(mut self, network: [u8; 6]) -> Self {
        self.network = Some(network);
        self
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
