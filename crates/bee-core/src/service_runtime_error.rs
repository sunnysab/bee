//! 节点服务运行时、事件交付和提交工作线程的失败；协议校验仍保留在通用 Invalid。
#[derive(Debug, thiserror::Error)]
pub enum ServiceRuntimeError {
    #[error("service commit worker panicked")]
    CommitWorkerPanic {
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error("connectivity startup timed out")]
    StartupTimeout,
    #[error("control listener stopped")]
    ListenerStopped,
    #[error("member restore is required")]
    MemberRestoreRequired,
    #[error("native capability is closed")]
    NativeCapabilityClosed,
    #[error("output is under backpressure")]
    OutputBackpressure,
    #[error("output is closed")]
    OutputClosed,
    #[error("output flush timed out")]
    OutputFlushTimeout,
    #[error("proxy cleanup failed")]
    ProxyCleanupFailed,
    #[error("proxy requires host mode")]
    ProxyRequiresHostMode,
}
