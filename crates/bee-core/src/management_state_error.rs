//! 治理状态查询、记录窗口与排序的运行时失败；字段和记录格式校验仍保留在通用 Invalid。
crate::domain_error::domain_errors! {
    ManagementStateError,
    AuthorSequenceExhausted => "MANAGEMENT_AUTHOR_SEQUENCE_EXHAUSTED",
    HistoryOrder => "MANAGEMENT_BAD_HISTORY_ORDER",
    NotRootWriter => "MANAGEMENT_BAD_ROOT",
    UnknownCapability => "MANAGEMENT_UNKNOWN_CAPABILITY",
    TimeRegression => "MANAGEMENT_TIME_REGRESSION",
    UnknownPool => "MANAGEMENT_UNKNOWN_POOL",
    RealmMismatch => "MANAGEMENT_REALM_MISMATCH",
    NotAMember => "MANAGEMENT_NOT_A_MEMBER",
    UnknownClaim => "MANAGEMENT_UNKNOWN_CLAIM",
    NetworkMismatch => "MANAGEMENT_BAD_NETWORK",
    EpochMismatch => "MANAGEMENT_BAD_EPOCH",
    IssuedInFuture => "MANAGEMENT_ISSUED_IN_FUTURE",
    Expired => "MANAGEMENT_EXPIRED",
}
