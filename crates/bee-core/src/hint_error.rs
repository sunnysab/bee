//! 发现 hint 的期限、数量和目录约束；hint 编解码和字段校验仍保留在通用 Invalid。
crate::domain_error::domain_errors! {
    HintError,
    Expired => "HINT_EXPIRED",
    TtlTooLong => "HINT_TTL_TOO_LONG",
    TooMany => "TOO_MANY_HINTS",
    DirectoryFull => "DIRECTORY_FULL",
    NetworkMismatch => "NATIVE_NETWORK_MISMATCH",
}
