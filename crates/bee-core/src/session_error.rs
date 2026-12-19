//! 会话能力、重密钥、分片协商与重放窗口的运行时失败；握手消息结构校验仍保留在通用 Invalid。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SessionError {
    #[error("session capability is immutable")]
    ImmutableCapability,
    #[error("session rekey is required")]
    RekeyRequired,
    #[error("fragmentation was not negotiated")]
    FragmentationNotNegotiated,
    #[error("benchmarking was not negotiated")]
    BenchNotNegotiated,
    #[error("packet is a replay or too old")]
    ReplayOrTooOld,
}
