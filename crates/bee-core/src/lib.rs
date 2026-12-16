//! Mesh protocol core: bounded transport, path and control state shared by every Bee role.
//!
//! The core owns declarations and local accounting only. It never opens a socket, attests an
//! OS fact or decides membership: [`policy::TransportPolicy`] answers whether one transport
//! operation is admissible, and the caller that already holds the descriptor performs it.
pub mod conntrack;
pub mod control;
pub mod cookie;
pub mod discovery;
pub mod firewall;
pub mod fragment;
pub mod hop;
pub mod identity;
pub mod ipam;
pub mod label;
pub mod management;
pub mod membership;
pub mod native;
pub mod packet;
pub mod packetizer;
pub mod path_policy;
pub mod peering;
pub mod policy;
pub mod prefix;
mod replay;
pub mod routing;
pub mod service;
pub mod session;
pub mod topology;
pub mod transport;
pub type NodeId = [u8; 32];
pub type NetworkId = [u8; 6];
pub type PathId = [u8; 16];
pub type EpochId = [u8; 16];
pub use peering::{PeerContextId, SessionScope};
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
}

impl UncertainOperation {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Control => "CONTROL_RESULT_UNKNOWN",
            Self::Management => "RESULT_UNKNOWN",
            Self::RejoinPublish => "REJOIN_PUBLISH_UNCERTAIN",
        }
    }

    pub fn caused_by(self, source: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Error {
        Error::OutcomeUnknown {
            operation: self,
            source: source.into(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// 对外仅显示稳定错误码。底层原因可能含有路径或响应字段。
    #[error("{}", operation.code())]
    OutcomeUnknown {
        operation: UncertainOperation,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error(transparent)]
    Identifier(#[from] management::IdentifierError),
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
