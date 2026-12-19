//! 控制帧状态、TTL、消息标识和大小限制的运行时失败；控制帧字段编码校验仍保留在通用 Invalid。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ControlStateError {
    #[error("invalid control frame TTL")]
    Ttl,
    #[error("control frame expired or has an invalid sequence")]
    ExpiredOrBadSequence,
    #[error("control message ID collision")]
    MessageIdCollision,
    #[error("control message is too large")]
    TooLarge,
    #[error("benchmark readiness mismatch")]
    BenchReadyMismatch,
}
