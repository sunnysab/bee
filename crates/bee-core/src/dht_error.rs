//! 主线路 DHT 后端与查询的运行时失败；引导列表和地址格式校验仍保留在通用 Invalid。
#[derive(Debug, thiserror::Error)]
pub enum DhtError {
    #[error("DHT_BUILD_FAILED")]
    BuildFailed {
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error("DHT_ANNOUNCE_GUARD_REQUIRED")]
    AnnounceGuardRequired,
    #[error("DHT_ANNOUNCE_NOT_PERMITTED")]
    AnnounceNotPermitted,
    #[error("DHT_BOOTSTRAP_UNRESOLVED")]
    BootstrapUnresolved,
    #[error("DHT_BUSY")]
    Busy,
    #[error("DHT_CANCELLED")]
    Cancelled,
    #[error("DHT_CLOSED")]
    Closed,
    #[error("DHT_CLOSE_TIMEOUT")]
    CloseTimeout,
    #[error("DHT_LOCAL_ADDRESS_NOT_PERMITTED")]
    LocalAddressNotPermitted,
    #[error("DHT_MESH_ADDRESS_NOT_PERMITTED")]
    MeshAddressNotPermitted,
    #[error("DHT_MESH_PORT_REFUSED")]
    MeshPortRefused,
    #[error("DHT_NATIVE_IO_FAILED")]
    NativeIoFailed,
    #[error("DHT_NATIVE_IO_RETRY")]
    NativeIoRetry,
    #[error("DHT_PUT_BUSY")]
    PutBusy,
    #[error("DHT_PUT_CANCELLED")]
    PutCancelled,
    #[error("DHT_PUT_CONCURRENCY")]
    PutConcurrency,
    #[error("DHT_PUT_ERROR_RESPONSE")]
    PutErrorResponse,
    #[error("DHT_PUT_NO_CLOSEST")]
    PutNoClosest,
    #[error("DHT_PUT_TIMEOUT")]
    PutTimeout,
    #[error("DHT_WAN_MISMATCH")]
    WanMismatch,
    #[error("DHT_WAN_UNKNOWN")]
    WanUnknown,
}
impl DhtError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::BuildFailed { .. } => "DHT_BUILD_FAILED",
            Self::AnnounceGuardRequired => "DHT_ANNOUNCE_GUARD_REQUIRED",
            Self::AnnounceNotPermitted => "DHT_ANNOUNCE_NOT_PERMITTED",
            Self::BootstrapUnresolved => "DHT_BOOTSTRAP_UNRESOLVED",
            Self::Busy => "DHT_BUSY",
            Self::Cancelled => "DHT_CANCELLED",
            Self::Closed => "DHT_CLOSED",
            Self::CloseTimeout => "DHT_CLOSE_TIMEOUT",
            Self::LocalAddressNotPermitted => "DHT_LOCAL_ADDRESS_NOT_PERMITTED",
            Self::MeshAddressNotPermitted => "DHT_MESH_ADDRESS_NOT_PERMITTED",
            Self::MeshPortRefused => "DHT_MESH_PORT_REFUSED",
            Self::NativeIoFailed => "DHT_NATIVE_IO_FAILED",
            Self::NativeIoRetry => "DHT_NATIVE_IO_RETRY",
            Self::PutBusy => "DHT_PUT_BUSY",
            Self::PutCancelled => "DHT_PUT_CANCELLED",
            Self::PutConcurrency => "DHT_PUT_CONCURRENCY",
            Self::PutErrorResponse => "DHT_PUT_ERROR_RESPONSE",
            Self::PutNoClosest => "DHT_PUT_NO_CLOSEST",
            Self::PutTimeout => "DHT_PUT_TIMEOUT",
            Self::WanMismatch => "DHT_WAN_MISMATCH",
            Self::WanUnknown => "DHT_WAN_UNKNOWN",
        }
    }
}
