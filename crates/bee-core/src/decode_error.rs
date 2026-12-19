//! 二进制记录和报文的通用结构校验失败。
//!
//! 这里的错误只描述字节结构和固定不变量，不做签名、授权或新鲜度判断。同一类失败用
//! 结构化字段表达差异，而不是为每个字段或长度各立一个变体：错误类型表达语义，字段
//! 表达差异。需要独立业务语义的失败（撤销、过期、容量）仍由所属模块的枚举表达。
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    #[error("invalid {field} length: expected {expected}, got {actual}")]
    InvalidLength {
        field: &'static str,
        expected: usize,
        actual: usize,
    },
    #[error("invalid {field}: {reason}")]
    InvalidValue {
        field: &'static str,
        reason: &'static str,
    },
    #[error("{field} must not be zero")]
    ZeroField { field: &'static str },
    #[error("{field} is out of range: {actual}")]
    OutOfRange { field: &'static str, actual: u64 },
    #[error("invalid magic in {field}")]
    InvalidMagic { field: &'static str },
    #[error("unsupported version {0}")]
    UnsupportedVersion(u8),
    #[error("unexpected end of input: need {needed} more bytes")]
    UnexpectedEof { needed: usize },
    #[error("unexpected trailing bytes: {0}")]
    TrailingBytes(usize),
    #[error("{field} carries unknown bits")]
    UnknownBits { field: &'static str },
    #[error("{field} is not in canonical order")]
    Unordered { field: &'static str },
}

impl DecodeError {
    /// 长度不等于预期值时的简写。
    pub fn length(field: &'static str, expected: usize, actual: usize) -> Self {
        Self::InvalidLength {
            field,
            expected,
            actual,
        }
    }
}
