//! 发现候选校验与发现工作线程的运行时失败；地址和身份语法校验仍保留在通用 Invalid。
crate::domain_error::domain_errors! {
    DiscoveryError,
    AlreadyActive => "DISCOVERED_NEIGHBOR_ALREADY_ACTIVE",
    CrossPeer => "DISCOVERED_NEIGHBOR_CROSS_PEER",
    NeighborUnsupported => "DISCOVERED_NEIGHBOR_UNSUPPORTED",
    CleanupPending => "DISCOVERY_CLEANUP_PENDING",
    CloseFailed => "DISCOVERY_CLOSE_FAILED",
    CloseTimeout => "DISCOVERY_CLOSE_TIMEOUT",
    Disabled => "DISCOVERY_DISABLED",
    QueueFull => "DISCOVERY_QUEUE_FULL",
    TestCyclePending => "DISCOVERY_TEST_CYCLE_PENDING",
    TestIdExhausted => "DISCOVERY_TEST_ID_EXHAUSTED",
    Unsupported => "DISCOVERY_UNSUPPORTED",
    WaitNoTimer => "DISCOVERY_WAIT_NO_TIMER",
    WorkerGone => "DISCOVERY_WORKER_GONE",
    WorkerJoinFailed => "DISCOVERY_WORKER_JOIN_FAILED",
}
