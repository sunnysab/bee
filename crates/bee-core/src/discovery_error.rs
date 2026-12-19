//! 发现候选校验与发现工作线程的运行时失败；地址和身份语法校验仍保留在通用 Invalid。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DiscoveryError {
    #[error("discovered neighbor is already active")]
    AlreadyActive,
    #[error("discovered neighbor belongs to another peer")]
    CrossPeer,
    #[error("discovered neighbor is unsupported")]
    NeighborUnsupported,
    #[error("discovery cleanup is pending")]
    CleanupPending,
    #[error("failed to close discovery")]
    CloseFailed,
    #[error("timed out closing discovery")]
    CloseTimeout,
    #[error("discovery is disabled")]
    Disabled,
    #[error("discovery queue is full")]
    QueueFull,
    #[error("discovery test cycle is pending")]
    TestCyclePending,
    #[error("discovery test IDs are exhausted")]
    TestIdExhausted,
    #[error("discovery is unsupported")]
    Unsupported,
    #[error("cannot wait for discovery without a timer")]
    WaitNoTimer,
    #[error("discovery worker is gone")]
    WorkerGone,
    #[error("failed to join discovery worker")]
    WorkerJoinFailed,
}
