//! 会话能力、重密钥、分片协商与重放窗口的运行时失败；握手消息结构校验仍保留在通用 Invalid。
crate::domain_error::domain_errors! {
    SessionError,
    ImmutableCapability => "IMMUTABLE_SESSION_CAPABILITY",
    RekeyRequired => "REKEY_REQUIRED",
    FragmentationNotNegotiated => "FRAGMENTATION_NOT_NEGOTIATED",
    BenchNotNegotiated => "BENCH_NOT_NEGOTIATED",
    ReplayOrTooOld => "REPLAY_OR_TOO_OLD",
}
