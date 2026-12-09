//! 管理 API 的线上错误码、`retryable` 判定与统一的错误类型。
//!
//! 调用方按 `code` 而不是消息文本判断结果；消息只供人读。未识别的码不猜测语义，
//! 归为 [`ErrorCode::Unknown`] 并保留服务端原文，便于诊断与向前兼容。

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

macro_rules! codes {
    ($($variant:ident = $wire:literal, $retryable:literal;)+) => {
        /// 线上错误码。
        ///
        /// 覆盖 `crates/bee-node/src/service/mgmt_api.rs` 的 `failure` 归一化表
        /// （194–322 行）产出的 19 个值，加上 `control.rs:510` 在 admin 挑战失败时
        /// 直接发出的 `UNAUTHENTICATED`；`runtime.rs` 只复用 `RESULT_UNKNOWN`。
        ///
        /// `UPSTREAM_PROTOCOL_MISMATCH` 不来自 bee：它是桥自己的判定，表示上游应答帧
        /// 不是本版本的 JSON-RPC v1 管理协议（例如上游是只认 `{"op":...}` 的旧构建）。
        /// 客户端从 [`ErrorCode::KNOWN`] 取完整表，不要复制字符串字面量。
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

impl Serialize for ErrorCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ErrorCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Ok(Self::from_wire(&text))
    }
}

/// 编解码错误。
///
/// 拒绝类错误携带线上错误码，可以直接变成错误回帧；序列化失败只可能是本进程的 bug。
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
    /// JSON 编解码失败。
    #[error("JSON: {0}")]
    Json(#[from] serde_json::Error),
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
            Self::Json(_) => ErrorCode::Internal,
        }
    }

    /// 面向人的消息。序列化失败不含调用方可读的细节，统一给固定说明。
    pub fn message(&self) -> &str {
        match self {
            Self::Rejected { message, .. } => message,
            Self::Json(_) => "Request could not be encoded",
        }
    }
}
