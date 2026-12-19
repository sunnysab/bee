//! 治理状态查询、记录窗口与排序的运行时失败；字段和记录格式校验仍保留在通用 Invalid。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ManagementStateError {
    #[error("author sequence is exhausted")]
    AuthorSequenceExhausted,
    #[error("management history is out of order")]
    HistoryOrder,
    #[error("writer is not the root")]
    NotRootWriter,
    #[error("unknown capability")]
    UnknownCapability,
    #[error("management time regressed")]
    TimeRegression,
    #[error("unknown address pool")]
    UnknownPool,
    #[error("management realm mismatch")]
    RealmMismatch,
    #[error("identity is not a member")]
    NotAMember,
    #[error("unknown address claim")]
    UnknownClaim,
    #[error("management network mismatch")]
    NetworkMismatch,
    #[error("management epoch mismatch")]
    EpochMismatch,
    #[error("management record was issued in the future")]
    IssuedInFuture,
    #[error("management record has expired")]
    Expired,
}
