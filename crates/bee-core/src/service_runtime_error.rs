//! 节点服务运行时、事件交付和提交工作线程的失败；协议校验仍保留在通用 Invalid。
#[derive(Debug, thiserror::Error)]
pub enum ServiceRuntimeError {
    #[error("SERVICE_COMMIT_WORKER_PANIC")]
    CommitWorkerPanic {
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error("CONNECTIVITY_STARTUP_TIMEOUT")]
    StartupTimeout,
    #[error("CONTROL_LISTENER_STOPPED")]
    ListenerStopped,
    #[error("MEMBER_RESTORE_REQUIRED")]
    MemberRestoreRequired,
    #[error("NATIVE_CAPABILITY_CLOSED")]
    NativeCapabilityClosed,
    #[error("OUTPUT_BACKPRESSURE")]
    OutputBackpressure,
    #[error("OUTPUT_CLOSED")]
    OutputClosed,
    #[error("OUTPUT_FLUSH_TIMEOUT")]
    OutputFlushTimeout,
    #[error("PROXY_CLEANUP_FAILED")]
    ProxyCleanupFailed,
    #[error("PROXY_REQUIRES_HOST_MODE")]
    ProxyRequiresHostMode,
}
impl ServiceRuntimeError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::CommitWorkerPanic { .. } => "SERVICE_COMMIT_WORKER_PANIC",
            Self::StartupTimeout => "CONNECTIVITY_STARTUP_TIMEOUT",
            Self::ListenerStopped => "CONTROL_LISTENER_STOPPED",
            Self::MemberRestoreRequired => "MEMBER_RESTORE_REQUIRED",
            Self::NativeCapabilityClosed => "NATIVE_CAPABILITY_CLOSED",
            Self::OutputBackpressure => "OUTPUT_BACKPRESSURE",
            Self::OutputClosed => "OUTPUT_CLOSED",
            Self::OutputFlushTimeout => "OUTPUT_FLUSH_TIMEOUT",
            Self::ProxyCleanupFailed => "PROXY_CLEANUP_FAILED",
            Self::ProxyRequiresHostMode => "PROXY_REQUIRES_HOST_MODE",
        }
    }
}
