//! Mesh protocol core: bounded transport, path and control state shared by every Bee role.
//!
//! The core owns declarations and local accounting only. It never opens a socket, attests an
//! OS fact or decides membership: [`policy::TransportPolicy`] answers whether one transport
//! operation is admissible, and the caller that already holds the descriptor performs it.
mod access_error;
pub mod conntrack;
pub mod control;
mod control_state_error;
pub mod cookie;
mod dht_error;
pub mod discovery;
mod discovery_error;
mod domain_error;
pub mod encoding;
pub mod firewall;
pub mod fragment;
mod guest_error;
mod hint_error;
pub mod hop;
mod host_error;
pub mod identity;
pub mod ipam;
mod ipam_error;
pub mod label;
mod label_error;
pub mod management;
mod management_state_error;
pub mod membership;
mod membership_error;
pub mod native;
pub mod network_config;
pub mod packet;
pub mod packetizer;
mod path_error;
pub mod path_policy;
pub mod peering;
pub mod policy;
mod port_mapping_error;
pub mod prefix;
mod punch_error;
mod replay;
pub mod routing;
mod rpc_failure;
pub mod sequence_error;
pub mod service;
mod service_error;
mod service_runtime_error;
pub mod session;
mod session_error;
mod store_error;
pub mod topology;
mod topology_error;
pub mod transport;
mod transport_error;
pub type NodeId = [u8; 32];
pub type NetworkId = [u8; 6];
pub type PathId = [u8; 16];
pub type EpochId = [u8; 16];
pub use access_error::AccessError;
pub use control_state_error::ControlStateError;
pub use dht_error::DhtError;
pub use discovery_error::DiscoveryError;
pub use guest_error::GuestError;
pub use hint_error::HintError;
pub use host_error::HostError;
pub use ipam_error::IpamError;
pub use label_error::LabelError;
pub use management_state_error::ManagementStateError;
pub use membership_error::MembershipError;
pub use path_error::PathError;
pub use peering::{PeerContextId, SessionScope};
pub use port_mapping_error::PortMappingError;
pub use punch_error::PunchError;
pub use rebind_error::RebindError;
pub use rpc_failure::RpcFailure;
pub use sequence_error::SequenceError;
pub use service_error::ServiceError;
pub use service_runtime_error::ServiceRuntimeError;
pub use session_error::SessionError;
pub use store_error::StoreError;
pub use topology_error::TopologyError;
pub use transport_error::TransportError;
pub type Result<T> = std::result::Result<T, Error>;

fn sync_directory(path: &std::path::Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Windows 的目录句柄需要备份语义和写权限才能调用 FlushFileBuffers。
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?
            .sync_all()
    }
    #[cfg(not(windows))]
    {
        std::fs::File::open(path)?.sync_all()
    }
}

/// 结果无法确认的操作。调用方应先查询已有状态，不能当作明确拒绝重放。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UncertainOperation {
    Control,
    Management,
    RejoinPublish,
    ProvisionPublish,
    PeeringGrantPublish,
}

impl UncertainOperation {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Control => "CONTROL_RESULT_UNKNOWN",
            Self::Management => "RESULT_UNKNOWN",
            Self::RejoinPublish => "REJOIN_PUBLISH_UNCERTAIN",
            Self::ProvisionPublish => "PROVISION_PUBLISH_UNCERTAIN",
            Self::PeeringGrantPublish => "PEERING_GRANT_SYNC_FAILED",
        }
    }

    pub fn caused_by(self, source: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Error {
        Error::OutcomeUnknown {
            operation: self,
            source: source.into(),
        }
    }

    /// 结果未知时保留目标路径和底层错误，外层只显示稳定错误码。
    pub fn caused_by_path(
        self,
        path: &std::path::Path,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Error {
        Error::OutcomeUnknown {
            operation: self,
            source: Box::new(PathContextError {
                path: path.to_path_buf(),
                source: Box::new(source),
            }),
        }
    }

    /// 发布后的清理失败同时保留原始失败原因和清理失败原因。
    pub fn caused_by_path_with_cleanup(
        self,
        path: &std::path::Path,
        source: impl std::error::Error + Send + Sync + 'static,
        cleanup: impl std::error::Error + Send + Sync + 'static,
    ) -> Error {
        Error::OutcomeUnknown {
            operation: self,
            source: Box::new(PathContextWithCleanupError {
                path: path.to_path_buf(),
                source: Box::new(source),
                cleanup: Box::new(cleanup),
            }),
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{}: {}", path.display(), source)]
struct PathContextError {
    path: std::path::PathBuf,
    #[source]
    source: Box<dyn std::error::Error + Send + Sync>,
}

#[derive(Debug, thiserror::Error)]
#[error("{}: {} (cleanup: {})", path.display(), source, cleanup)]
struct PathContextWithCleanupError {
    path: std::path::PathBuf,
    #[source]
    source: Box<dyn std::error::Error + Send + Sync>,
    cleanup: Box<dyn std::error::Error + Send + Sync>,
}

/// 不同来源的容量拒绝需要不同的处理方式。仅治理写入耗尽会触发治理停写。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{}", self.code())]
pub enum CapacityError {
    Governance(management::CapacityKind),
    AddressState,
    AddressStore,
    AddressOwners,
    GuestLeases,
    NetworkConfig,
}

impl CapacityError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Governance(_) | Self::AddressState => "MANAGEMENT_CAPACITY",
            Self::AddressStore => "MANAGEMENT_STORE_CAPACITY",
            Self::AddressOwners => "MANAGEMENT_ACTIVE_CAPACITY",
            Self::GuestLeases => "MANAGEMENT_GUEST_CAPACITY",
            Self::NetworkConfig => "NETWORK_CONFIG_CAPACITY",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Governance(#[from] management::GovernanceError),
    #[error(transparent)]
    ManagementState(#[from] ManagementStateError),
    #[error(transparent)]
    Membership(#[from] MembershipError),
    #[error(transparent)]
    Label(#[from] LabelError),
    #[error(transparent)]
    Ipam(#[from] IpamError),
    #[error(transparent)]
    Sequence(#[from] SequenceError),
    #[error(transparent)]
    Topology(#[from] TopologyError),
    #[error(transparent)]
    Hint(#[from] HintError),
    #[error(transparent)]
    Rebind(#[from] RebindError),
    #[error(transparent)]
    ControlState(#[from] ControlStateError),
    #[error(transparent)]
    Session(#[from] SessionError),
    #[error(transparent)]
    Host(#[from] HostError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Capacity(#[from] CapacityError),
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error(transparent)]
    Access(#[from] AccessError),
    #[error(transparent)]
    Dht(#[from] DhtError),
    #[error(transparent)]
    Discovery(#[from] DiscoveryError),
    #[error(transparent)]
    PortMapping(#[from] PortMappingError),
    #[error(transparent)]
    Punch(#[from] PunchError),
    #[error(transparent)]
    Guest(#[from] GuestError),
    #[error(transparent)]
    Service(#[from] ServiceError),
    #[error(transparent)]
    ServiceRuntime(#[from] ServiceRuntimeError),
    #[error(transparent)]
    Path(#[from] PathError),
    /// 对外仅显示稳定错误码。底层原因可能含有路径或响应字段。
    #[error("{}", operation.code())]
    OutcomeUnknown {
        operation: UncertainOperation,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error(transparent)]
    Identifier(#[from] management::IdentifierError),
    #[error("{}", .0.reason())]
    Rpc(#[from] RpcFailure),
    #[error("{0}")]
    Invalid(&'static str),
    #[error("wire: {0:?}")]
    Wire(bee_wire::WireError),
    #[error("control: {0}")]
    Control(#[from] bee_wire::control::ControlError),
    #[error("Noise: {0}")]
    Noise(#[from] snow::Error),
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
}
impl Error {
    /// 用于日志、统计和控制响应的固定标识，不包含底层错误或用户输入。
    pub fn code(&self) -> &'static str {
        match self {
            Self::Governance(reason) => reason.code(),
            Self::ManagementState(reason) => reason.code(),
            Self::Membership(reason) => reason.code(),
            Self::Label(reason) => reason.code(),
            Self::Ipam(reason) => reason.code(),
            Self::Sequence(reason) => reason.code(),
            Self::Topology(reason) => reason.code(),
            Self::Hint(reason) => reason.code(),
            Self::Rebind(reason) => reason.code(),
            Self::ControlState(reason) => reason.code(),
            Self::Session(reason) => reason.code(),
            Self::Host(reason) => reason.code(),
            Self::Store(reason) => reason.code(),
            Self::Capacity(reason) => reason.code(),
            Self::Transport(reason) => reason.code(),
            Self::Access(reason) => reason.code(),
            Self::Dht(reason) => reason.code(),
            Self::Discovery(reason) => reason.code(),
            Self::PortMapping(reason) => reason.code(),
            Self::Punch(reason) => reason.code(),
            Self::Guest(reason) => reason.code(),
            Self::Service(reason) => reason.code(),
            Self::ServiceRuntime(reason) => reason.code(),
            Self::Path(reason) => reason.code(),
            Self::Identifier(reason) => reason.code(),
            Self::Rpc(reason) => reason.reason(),
            Self::OutcomeUnknown { operation, .. } => operation.code(),
            Self::Invalid(code) => code,
            Self::Wire(_) => "BAD_DATA",
            Self::Control(_) => "BAD_CONTROL_PAYLOAD",
            Self::Noise(_) => "NOISE_INVALID",
            Self::Io(_) => "IO_ERROR",
        }
    }
}

impl From<bee_wire::WireError> for Error {
    fn from(e: bee_wire::WireError) -> Self {
        Self::Wire(e)
    }
}

pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::Invalid("OS_RANDOM_FAILED"))?;
    Ok(bytes)
}

pub mod rebind;
mod rebind_error;
