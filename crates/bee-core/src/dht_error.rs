//! 主线路 DHT 后端与查询的运行时失败；引导列表和地址格式校验仍保留在通用 Invalid。
#[derive(Debug, thiserror::Error)]
pub enum DhtError {
    #[error("failed to build DHT: {source}")]
    BuildFailed {
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error("DHT announcement requires a guard")]
    AnnounceGuardRequired,
    #[error("DHT announcement is not permitted")]
    AnnounceNotPermitted,
    #[error("DHT bootstrap address could not be resolved")]
    BootstrapUnresolved,
    #[error("DHT is busy")]
    Busy,
    #[error("DHT operation was cancelled")]
    Cancelled,
    #[error("DHT is closed")]
    Closed,
    #[error("timed out closing DHT")]
    CloseTimeout,
    #[error("local address is not permitted in DHT")]
    LocalAddressNotPermitted,
    #[error("mesh address is not permitted in DHT")]
    MeshAddressNotPermitted,
    #[error("DHT refused the mesh port")]
    MeshPortRefused,
    #[error("DHT native I/O failed")]
    NativeIoFailed,
    #[error("DHT native I/O must be retried")]
    NativeIoRetry,
    #[error("DHT put is busy")]
    PutBusy,
    #[error("DHT put was cancelled")]
    PutCancelled,
    #[error("DHT put concurrency limit reached")]
    PutConcurrency,
    #[error("DHT put received an error response")]
    PutErrorResponse,
    #[error("DHT put found no closest nodes")]
    PutNoClosest,
    #[error("DHT put timed out")]
    PutTimeout,
    #[error("DHT WAN address mismatch")]
    WanMismatch,
    #[error("DHT WAN address is unknown")]
    WanUnknown,
}
