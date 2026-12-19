//! 发现 hint 的期限、数量和目录约束；hint 编解码和字段校验仍保留在通用 Invalid。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HintError {
    #[error("hint has expired")]
    Expired,
    #[error("hint TTL is too long")]
    TtlTooLong,
    #[error("too many hints")]
    TooMany,
    #[error("hint directory is full")]
    DirectoryFull,
    #[error("native network mismatch")]
    NetworkMismatch,
}
