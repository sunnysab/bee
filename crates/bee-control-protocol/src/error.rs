//! 控制协议的错误码、可重试判定与统一错误体。
//!
//! 调用方按 `code` 而不是消息文本判断结果；未知码保留原文，便于诊断与向前兼容。

use std::fmt;

macro_rules! codes {
    ($($variant:ident = $wire:literal, $retryable:literal;)+) => {
        /// 线上错误码。
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        pub enum ErrorCode {
            $($variant,)+
            /// 未识别的码：保留原文；本地构造错误时默认不可重试。
            Unknown(String),
        }

        impl ErrorCode {
            /// 已知码及其默认 `retryable` 值，顺序与本枚举一致。
            pub const KNOWN: &'static [(&'static str, bool)] = &[$(($wire, $retryable)),+];

            /// 把线上字符串转成错误码；未识别时保留原文。
            pub fn from_wire(text: &str) -> Self {
                match text {
                    $($wire => Self::$variant,)+
                    _ => Self::Unknown(text.to_owned()),
                }
            }

            /// 线上原文，可直接写进响应帧。
            pub fn as_str(&self) -> &str {
                match self {
                    $(Self::$variant => $wire,)+
                    Self::Unknown(text) => text,
                }
            }

            /// 本地构造错误时的默认重试值；收到响应时使用响应自身的 `retryable`。
            pub fn is_retryable(&self) -> bool {
                match self {
                    $(Self::$variant => $retryable,)+
                    Self::Unknown(_) => false,
                }
            }

            /// 已知码的默认 `retryable` 值；未识别的码返回 `None`。
            pub fn known_retryable(&self) -> Option<bool> {
                self.is_known().then(|| self.is_retryable())
            }

            /// 是否是已知码。
            pub fn is_known(&self) -> bool {
                !matches!(self, Self::Unknown(_))
            }
        }
    };
}

codes! {
    InvalidArgument = "INVALID_ARGUMENT", false;
    IdempotencyConflict = "IDEMPOTENCY_CONFLICT", false;
    StaleVersion = "STALE_VERSION", true;
    WaitTimeout = "WAIT_TIMEOUT", true;
    CursorExpired = "CURSOR_EXPIRED", true;
    ResourceExhausted = "RESOURCE_EXHAUSTED", true;
    RestartRequired = "RESTART_REQUIRED", false;
    NotFound = "NOT_FOUND", false;
    NoUpstream = "NO_UPSTREAM", false;
    Conflict = "CONFLICT", false;
    ManagementUnavailable = "MANAGEMENT_UNAVAILABLE", true;
    Unsupported = "UNSUPPORTED", false;
    PermissionDenied = "PERMISSION_DENIED", false;
    SignerUnavailable = "SIGNER_UNAVAILABLE", false;
    Internal = "INTERNAL", false;
    RequestTooLarge = "REQUEST_TOO_LARGE", false;
    ResultUnknown = "RESULT_UNKNOWN", false;
    RejoinPublishUncertain = "REJOIN_PUBLISH_UNCERTAIN", false;
    RateLimited = "RATE_LIMITED", true;
    MissingDependency = "MISSING_DEPENDENCY", true;
    Unauthenticated = "UNAUTHENTICATED", false;
    UpstreamProtocolMismatch = "UPSTREAM_PROTOCOL_MISMATCH", false;
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// 协议编解码或拒绝错误。
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// 请求或帧被拒绝：按 `code` 回帧，消息只供人读。
    #[error("{code}: {message}")]
    Rejected {
        /// 线上错误码。
        code: ErrorCode,
        /// 面向人的说明，不含参数与凭证。
        message: String,
    },
    /// 内部编解码失败。
    #[error("codec: {0}")]
    Codec(String),
}

impl Error {
    /// 构造一个可按 `code` 回帧的拒绝。
    pub fn rejected(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::Rejected {
            code,
            message: message.into(),
        }
    }

    /// 参数或帧不合法。
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::rejected(ErrorCode::InvalidArgument, message)
    }

    /// 该错误应回给调用方的码。
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Rejected { code, .. } => code.clone(),
            Self::Codec(_) => ErrorCode::Internal,
        }
    }

    /// 面向人的消息。
    pub fn message(&self) -> &str {
        match self {
            Self::Rejected { message, .. } => message,
            Self::Codec(message) => message,
        }
    }
}

/// 协议错误体：`code`、`reason`、`message`、`retryable` 与可选的结构化详情。
#[derive(Clone, Debug, PartialEq)]
pub struct ErrorBody {
    /// 线上错误码。
    pub code: ErrorCode,
    /// 具体业务原因或短码。
    pub reason: String,
    /// 面向人的说明。
    pub message: String,
    retryable: bool,
    /// 具体错误附带的结构化信息，例如 `WAIT_TIMEOUT` 的操作状态或显式 `null`。
    pub details: Option<crate::proto::RpcErrorDetails>,
}

impl ErrorBody {
    /// 用码表默认构造错误体。
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        let reason = code.as_str().to_owned();
        Self::with_reason(code, reason, message)
    }

    /// 指定 reason 构造错误体。
    pub fn with_reason(code: ErrorCode, reason: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            retryable: code.is_retryable(),
            reason: reason.into(),
            code,
            message: message.into(),
            details: None,
        }
    }

    /// 从线上字段构造，保留服务端给出的 `retryable`。
    pub fn from_fields(
        code: ErrorCode,
        reason: String,
        message: String,
        retryable: bool,
        details: Option<crate::proto::RpcErrorDetails>,
    ) -> Self {
        Self {
            code,
            reason,
            message,
            retryable,
            details,
        }
    }

    /// 具体业务原因或短码。
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// 是否可按原参数重试。
    pub fn is_retryable(&self) -> bool {
        self.retryable
    }
}
