//! 控制帧状态、TTL、消息标识和大小限制的运行时失败；控制帧字段编码校验仍保留在通用 Invalid。
crate::domain_error::domain_errors! {
    ControlStateError,
    Ttl => "CONTROL_TTL",
    ExpiredOrBadSequence => "EXPIRED_OR_BAD_SEQUENCE",
    MessageIdCollision => "MESSAGE_ID_COLLISION",
    TooLarge => "CONTROL_TOO_LARGE",
    BenchReadyMismatch => "BENCH_READY_MISMATCH",
}
