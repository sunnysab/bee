//! 版本化 JSON RPC 信封、尺寸与期限、幂等键、分页响应与标识符编码。
//!
//! 这一层只做字节与类型的互转：不打开 socket，也不按方法分派。所有上限都在这里
//! 强制，超限时给出结构化错误而不是截断的 JSON。

use crate::error::{Error, ErrorCode};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser::SerializeStruct};
use serde_json::Value;
use std::{fmt, future::Future, time::Duration};
use tokio::time::timeout;

/// 信封版本。
pub const VERSION: u8 = 1;
/// 请求原文（不含行尾 LF）的字节上限。
pub const MAX_INPUT: usize = 64 * 1024;
/// 响应原文（不含行尾 LF）的字节上限。
pub const MAX_OUTPUT: usize = 256 * 1024;
/// `id` 的 UTF-8 字节长度上限。
pub const MAX_ID_BYTES: usize = 128;
/// `method` 的字节长度上限。
pub const MAX_METHOD_BYTES: usize = 64;
/// 幂等键的最短字节数。
pub const MIN_IDEMPOTENCY_KEY_BYTES: usize = 16;
/// 幂等键的最长字节数。
pub const MAX_IDEMPOTENCY_KEY_BYTES: usize = 128;
/// 普通请求的期限。
pub const DEADLINE: Duration = Duration::from_secs(5);
/// 等待提交的期限。
pub const WAIT_DEADLINE: Duration = Duration::from_secs(35);
/// 需要更长期限的方法。
pub const WAIT_METHOD: &str = "management.wait_commit";

/// 一个方法对应的整体期限。
pub fn deadline(method: &str) -> Duration {
    if method == WAIT_METHOD {
        WAIT_DEADLINE
    } else {
        DEADLINE
    }
}

/// 期限耗尽时的错误：等待提交是明确超时，其余请求结果未知。
///
/// 调用方在自行实现定时器时用它保持与 [`within_deadline`] 一致的码。
pub fn expired(method: &str) -> Error {
    if method == WAIT_METHOD {
        Error::rejected(
            ErrorCode::WaitTimeout,
            "Commit not observed before the deadline",
        )
    } else {
        Error::rejected(ErrorCode::ResultUnknown, "The request deadline passed")
    }
}

/// 在明确的 `limit` 内等待 `future`；到期返回 `RESULT_UNKNOWN`。
pub async fn with_timeout<T>(limit: Duration, future: impl Future<Output = T>) -> Result<T, Error> {
    timeout(limit, future).await.map_err(|_| expired(""))
}

/// 按 `method` 的期限等待 `future`；`management.wait_commit` 用 35 秒，其余 5 秒。
pub async fn within_deadline<T>(method: &str, future: impl Future<Output = T>) -> Result<T, Error> {
    timeout(deadline(method), future)
        .await
        .map_err(|_| expired(method))
}

/// 请求 `id`：1–128 个 UTF-8 字节。
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Id(String);

impl Id {
    /// 校验并构造；长度按 UTF-8 字节计。
    pub fn new(value: impl Into<String>) -> Result<Self, Error> {
        let value = value.into();
        if (1..=MAX_ID_BYTES).contains(&value.len()) {
            Ok(Self(value))
        } else {
            Err(Error::invalid("Request id must be 1-128 UTF-8 bytes"))
        }
    }
}

macro_rules! rpc_string {
    ($ty:ident) => {
        impl $ty {
            /// 原始字符串。
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $ty {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(self.as_str())
            }
        }

        impl Serialize for $ty {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = String::deserialize(deserializer)?;
                Self::new(text).map_err(de::Error::custom)
            }
        }
    };
}

rpc_string!(Id);

/// 方法名：最多 64 个字节，不允许为空。
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Method(String);

impl Method {
    /// 校验并构造。
    pub fn new(value: impl Into<String>) -> Result<Self, Error> {
        let value = value.into();
        if (1..=MAX_METHOD_BYTES).contains(&value.len()) {
            Ok(Self(value))
        } else {
            Err(Error::invalid("Method must be 1-64 bytes"))
        }
    }
}

rpc_string!(Method);

/// 幂等键：16–128 个可打印 ASCII 字节（0x20..=0x7e）。
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdempotencyKey(String);

impl IdempotencyKey {
    /// 校验并构造。
    pub fn new(value: impl Into<String>) -> Result<Self, Error> {
        let value = value.into();
        if (MIN_IDEMPOTENCY_KEY_BYTES..=MAX_IDEMPOTENCY_KEY_BYTES).contains(&value.len())
            && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
        {
            Ok(Self(value))
        } else {
            Err(Error::invalid(
                "Idempotency key must be 16-128 printable ASCII bytes",
            ))
        }
    }
}

rpc_string!(IdempotencyKey);

/// 定长小写十六进制标识符。
///
/// 序列化为恰好 `2 * N` 个小写十六进制字符；反序列化同样只接受小写，
/// 避免同一标识符出现两种线上写法。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Hex<const N: usize>([u8; N]);

impl<const N: usize> Hex<N> {
    /// 十六进制字符串的固定长度。
    pub const LEN: usize = N * 2;

    /// 从定长字节构造。
    pub fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    /// 严格解析小写十六进制；长度或字符不符时返回 `None`。
    pub fn from_hex(text: &str) -> Option<Self> {
        if text.len() != Self::LEN {
            return None;
        }
        let mut bytes = [0u8; N];
        base16ct::lower::decode(text, &mut bytes).ok()?;
        Some(Self(bytes))
    }

    /// 原始字节。
    pub fn bytes(&self) -> &[u8; N] {
        &self.0
    }

    /// 小写十六进制文本。
    pub fn to_hex(&self) -> String {
        base16ct::lower::encode_string(&self.0)
    }
}

impl<const N: usize> From<[u8; N]> for Hex<N> {
    fn from(bytes: [u8; N]) -> Self {
        Self(bytes)
    }
}

impl<const N: usize> fmt::Display for Hex<N> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut encoded = [0; 128];
        for chunk in self.0.chunks(64) {
            formatter.write_str(
                base16ct::lower::encode_str(chunk, &mut encoded).expect("sufficient output buffer"),
            )?;
        }
        Ok(())
    }
}

impl<const N: usize> Serialize for Hex<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de, const N: usize> Deserialize<'de> for Hex<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::from_hex(&text)
            .ok_or_else(|| de::Error::custom("Expected lowercase hexadecimal of the fixed length"))
    }
}

/// 规范十进制字符串：无前导零，零写作 `"0"`。
///
/// 秒与较大的序号用它序列化，避免把 `u64` 写成 JSON number 而丢精度或改变形状。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Decimal(u64);

impl Decimal {
    /// 从数值构造。
    pub fn new(value: u64) -> Self {
        Self(value)
    }

    /// 数值。
    pub fn get(self) -> u64 {
        self.0
    }

    /// 严格解析；前导零、空串、符号与空白都拒绝。
    pub fn parse(text: &str) -> Option<Self> {
        let value = text.parse::<u64>().ok()?;
        (value.to_string() == text).then_some(Self(value))
    }
}

impl From<u64> for Decimal {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<Decimal> for u64 {
    fn from(value: Decimal) -> Self {
        value.0
    }
}

impl fmt::Display for Decimal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

impl Serialize for Decimal {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Decimal {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).ok_or_else(|| de::Error::custom("Expected canonical decimal string"))
    }
}

/// 递归拒绝重复键的 JSON 值。
///
/// 服务端在分派前拒绝重复键；这里先拒绝，避免同一参数在两端被解释成不同形状。
struct Unique(Value);

impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = Unique;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("unambiguous JSON")
            }

            fn visit_unit<E: de::Error>(self) -> Result<Unique, E> {
                Ok(Unique(Value::Null))
            }

            fn visit_none<E: de::Error>(self) -> Result<Unique, E> {
                Ok(Unique(Value::Null))
            }

            fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Unique, D::Error> {
                Unique::deserialize(deserializer)
            }

            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Unique, E> {
                Ok(Unique(Value::Bool(value)))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Unique, E> {
                Ok(Unique(Value::from(value)))
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Unique, E> {
                Ok(Unique(Value::from(value)))
            }

            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Unique, E> {
                serde_json::Number::from_f64(value).map_or_else(
                    || Err(E::custom("JSON numbers must be finite")),
                    |number| Ok(Unique(Value::Number(number))),
                )
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Unique, E> {
                Ok(Unique(Value::String(value.to_owned())))
            }

            fn visit_string<E: de::Error>(self, value: String) -> Result<Unique, E> {
                Ok(Unique(Value::String(value)))
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Unique, A::Error> {
                let mut items = Vec::new();
                while let Some(Unique(value)) = seq.next_element()? {
                    items.push(value);
                }
                Ok(Unique(Value::Array(items)))
            }

            fn visit_map<A: de::MapAccess<'de>>(self, mut entries: A) -> Result<Unique, A::Error> {
                let mut object = serde_json::Map::new();
                while let Some((key, Unique(value))) = entries.next_entry()? {
                    if object.insert(key, value).is_some() {
                        return Err(de::Error::custom("duplicate key"));
                    }
                }
                Ok(Unique(Value::Object(object)))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

/// 请求信封。
#[derive(Clone, Debug, PartialEq)]
pub struct Request {
    id: Id,
    method: Method,
    params: Value,
    idempotency_key: Option<IdempotencyKey>,
}

impl Request {
    /// 构造一个版本 1 请求；`params` 必须是 JSON 对象。
    pub fn new(id: Id, method: Method, params: Value) -> Result<Self, Error> {
        if !params.is_object() {
            return Err(Error::invalid("Params must be a JSON object"));
        }
        Ok(Self {
            id,
            method,
            params,
            idempotency_key: None,
        })
    }

    /// 附带幂等键。
    pub fn with_idempotency_key(mut self, key: IdempotencyKey) -> Self {
        self.idempotency_key = Some(key);
        self
    }

    /// 请求 `id`。
    pub fn id(&self) -> &Id {
        &self.id
    }

    /// 方法名。
    pub fn method(&self) -> &str {
        self.method.as_str()
    }

    /// 参数对象。
    pub fn params(&self) -> &Value {
        &self.params
    }

    /// 幂等键。
    pub fn idempotency_key(&self) -> Option<&IdempotencyKey> {
        self.idempotency_key.as_ref()
    }

    /// 本请求的整体期限。
    pub fn deadline(&self) -> Duration {
        deadline(self.method())
    }

    /// 序列化为请求原文（不含 LF）；超过输入上限时报 `REQUEST_TOO_LARGE`。
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let bytes = serde_json::to_vec(self)?;
        if bytes.len() > MAX_INPUT {
            return Err(Error::rejected(
                ErrorCode::RequestTooLarge,
                "The request exceeds the input limit",
            ));
        }
        Ok(bytes)
    }
}

impl Serialize for Request {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("Request", 5)?;
        state.serialize_field("v", &VERSION)?;
        state.serialize_field("id", &self.id)?;
        state.serialize_field("method", &self.method)?;
        state.serialize_field("params", &self.params)?;
        if let Some(key) = &self.idempotency_key {
            state.serialize_field("idempotency_key", key)?;
        }
        state.end()
    }
}

impl<'de> Deserialize<'de> for Request {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            v: u8,
            id: Id,
            method: Method,
            params: Unique,
            #[serde(default)]
            idempotency_key: Option<IdempotencyKey>,
        }

        let raw = Raw::deserialize(deserializer)?;
        if raw.v != VERSION {
            return Err(de::Error::custom("Unsupported request version"));
        }
        if !raw.params.0.is_object() {
            return Err(de::Error::custom("Params must be a JSON object"));
        }
        Ok(Self {
            id: raw.id,
            method: raw.method,
            params: raw.params.0,
            idempotency_key: raw.idempotency_key,
        })
    }
}

/// 被拒绝的请求：错误回帧应使用的 `id`（超长或不可读时为 `null`）与原因。
#[derive(Debug, thiserror::Error)]
#[error("{error}")]
pub struct RequestError {
    reply_id: Option<Id>,
    #[source]
    error: Error,
}

impl RequestError {
    fn new(reply_id: Option<Id>, error: Error) -> Self {
        Self { reply_id, error }
    }

    /// 错误回帧应使用的 id；`None` 表示写 `null`。
    pub fn reply_id(&self) -> Option<&Id> {
        self.reply_id.as_ref()
    }

    /// 拒绝原因。
    pub fn error(&self) -> &Error {
        &self.error
    }

    /// 线上错误码。
    pub fn code(&self) -> ErrorCode {
        self.error.code()
    }
}

impl From<RequestError> for Response {
    fn from(rejected: RequestError) -> Self {
        Self::error(
            rejected.reply_id,
            rejected.error.code(),
            rejected.error.message().to_owned(),
        )
    }
}

/// 严格解码请求原文。
///
/// 未知字段、重复字段、错误版本、非对象参数、超限的 `id`/`method`/幂等键都会被拒绝。
/// 只有在 `id` 本身合法时错误回帧才回显它；超长时回帧 id 为 `null`。
pub fn decode_request(bytes: &[u8]) -> Result<Request, RequestError> {
    if bytes.len() > MAX_INPUT {
        return Err(RequestError::new(
            None,
            Error::rejected(
                ErrorCode::RequestTooLarge,
                "The request exceeds the input limit",
            ),
        ));
    }
    match serde_json::from_slice(bytes) {
        Ok(request) => Ok(request),
        Err(_) => {
            // 宽松取一次 id，供错误回帧使用；非法或超长的 id 一律回 null。
            let reply_id = serde_json::from_slice::<Value>(bytes)
                .ok()
                .and_then(|value| value.get("id").and_then(Value::as_str).map(str::to_owned))
                .and_then(|id| Id::new(id).ok());
            Err(RequestError::new(
                reply_id,
                Error::invalid("Invalid request"),
            ))
        }
    }
}

/// 响应体的两种形态。
#[derive(Clone, Debug, PartialEq)]
pub enum ResponseBody {
    /// 成功结果。
    Result(Value),
    /// 结构化错误。
    Error(ErrorBody),
}

/// 错误体：`{code, reason, message, retryable, details?}`。
///
/// `code` 表示失败类别，`reason` 是具体业务原因或短码；`retryable` 保留服务端
/// 对此次请求的判定。旧响应缺少 `reason` 时沿用 `code`，编码时始终写出。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ErrorBody {
    /// 线上错误码。
    pub code: ErrorCode,
    /// 具体业务原因或短码。
    pub reason: String,
    /// 面向人的说明。
    pub message: String,
    retryable: bool,
    /// 具体错误附带的结构化信息，例如 `WAIT_TIMEOUT` 的操作状态。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

impl<'de> Deserialize<'de> for ErrorBody {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            code: ErrorCode,
            #[serde(default)]
            reason: Option<String>,
            message: String,
            retryable: bool,
            #[serde(default, deserialize_with = "error_details")]
            details: Option<Value>,
        }

        let raw = Raw::deserialize(deserializer)?;
        let reason = raw.reason.unwrap_or_else(|| raw.code.as_str().to_owned());
        Ok(Self {
            code: raw.code,
            reason,
            message: raw.message,
            retryable: raw.retryable,
            details: raw.details,
        })
    }
}

/// 保留对端显式发送的 `null`，与没有发送 `details` 区分。
fn error_details<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

impl ErrorBody {
    /// 用码表中的默认重试值和默认 reason 构造本地错误体。
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        let reason = code.as_str().to_owned();
        Self::with_reason(code, reason, message)
    }

    /// 指定具体 reason 构造错误体。
    pub fn with_reason(
        code: ErrorCode,
        reason: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            retryable: code.is_retryable(),
            reason: reason.into(),
            code,
            message: message.into(),
            details: None,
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

/// 响应信封：`{v,id,result}` 或 `{v,id,error}`。
#[derive(Clone, Debug, PartialEq)]
pub struct Response {
    id: Option<Id>,
    body: ResponseBody,
}

impl Response {
    /// 成功响应；成功帧必须带 id。
    pub fn result(id: Id, result: Value) -> Self {
        Self {
            id: Some(id),
            body: ResponseBody::Result(result),
        }
    }

    /// 不带请求 id 的结果体，仅供服务端持久化已执行写请求的结果快照。
    ///
    /// 线上成功响应必须回显请求 id，不能直接发送此帧。
    pub fn unaddressed_result(result: Value) -> Self {
        Self {
            id: None,
            body: ResponseBody::Result(result),
        }
    }

    /// 错误响应；无法确定合法 id 时传 `None`，线上写 `null`。
    pub fn error(id: Option<Id>, code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            id,
            body: ResponseBody::Error(ErrorBody::new(code, message)),
        }
    }

    /// 错误响应，同时携带具体业务原因。
    pub fn error_with_reason(
        id: Option<Id>,
        code: ErrorCode,
        reason: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            id,
            body: ResponseBody::Error(ErrorBody::with_reason(code, reason, message)),
        }
    }

    /// 关联调用方的请求 id，保留原响应体。
    pub fn with_id(mut self, id: Id) -> Self {
        self.id = Some(id);
        self
    }

    /// 回帧 id。
    pub fn id(&self) -> Option<&Id> {
        self.id.as_ref()
    }

    /// 响应体。
    pub fn body(&self) -> &ResponseBody {
        &self.body
    }

    /// 成功结果。
    pub fn result_value(&self) -> Option<&Value> {
        match &self.body {
            ResponseBody::Result(value) => Some(value),
            ResponseBody::Error(_) => None,
        }
    }

    /// 错误体。
    pub fn error_body(&self) -> Option<&ErrorBody> {
        match &self.body {
            ResponseBody::Result(_) => None,
            ResponseBody::Error(error) => Some(error),
        }
    }

    /// 序列化为响应原文（不含 LF）；超过输出上限时报 `RESOURCE_EXHAUSTED`，绝不截断。
    ///
    /// 需要总能交付一帧时用 [`Response::encode_bounded`]。
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let bytes = serde_json::to_vec(self)?;
        if bytes.len() > MAX_OUTPUT {
            return Err(Error::rejected(
                ErrorCode::ResourceExhausted,
                "The response exceeds the output limit",
            ));
        }
        Ok(bytes)
    }

    /// 编码响应；结果超过输出上限时改发同 id 的结构化错误帧，绝不截断结果。
    ///
    /// 兜底帧本身远小于上限，因此总能编码成功。
    pub fn encode_bounded(&self) -> Vec<u8> {
        self.encode().unwrap_or_else(|_rejected| {
            let fallback = Self::error(
                self.id.clone(),
                ErrorCode::ResourceExhausted,
                "The response exceeds the output limit",
            );
            serde_json::to_vec(&fallback).unwrap_or_else(|_| {
                // 兜底帧的字段都是固定短串，只有内存耗尽才会失败；此时交付空帧不如交付
                // 最小错误帧，仍然不截断任何结果。
                br#"{"v":1,"id":null,"error":{"code":"RESOURCE_EXHAUSTED","message":"The response exceeds the output limit","retryable":true}}"#.to_vec()
            })
        })
    }

    /// 严格解码响应原文；超过输出上限、未知字段、同时带 `result` 与 `error` 都会失败。
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_OUTPUT {
            return Err(Error::rejected(
                ErrorCode::ResourceExhausted,
                "The response exceeds the output limit",
            ));
        }
        serde_json::from_slice(bytes).map_err(|_| Error::invalid("Invalid response frame"))
    }
}

impl Serialize for Response {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("Response", 3)?;
        state.serialize_field("v", &VERSION)?;
        state.serialize_field("id", &self.id)?;
        match &self.body {
            ResponseBody::Result(result) => state.serialize_field("result", result)?,
            ResponseBody::Error(error) => state.serialize_field("error", error)?,
        }
        state.end()
    }
}

/// 区分“字段缺席”与“字段存在但为 null”的包装，用于严格解码响应体。
#[derive(Clone, Debug)]
struct Present<T>(Option<T>);

impl<T> Default for Present<T> {
    fn default() -> Self {
        Self(None)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Present<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        T::deserialize(deserializer).map(|value| Self(Some(value)))
    }
}

impl<'de> Deserialize<'de> for Response {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            v: u8,
            #[serde(default)]
            id: Present<Option<Id>>,
            #[serde(default)]
            result: Present<Value>,
            #[serde(default)]
            error: Present<ErrorBody>,
        }

        let raw = Raw::deserialize(deserializer)?;
        if raw.v != VERSION {
            return Err(de::Error::custom("Unsupported response version"));
        }
        let Some(id) = raw.id.0 else {
            return Err(de::Error::missing_field("id"));
        };
        match (raw.result.0, raw.error.0) {
            (Some(result), None) if id.is_some() => Ok(Self {
                id,
                body: ResponseBody::Result(result),
            }),
            (Some(_), None) => Err(de::Error::custom("Result response requires an id")),
            (None, Some(error)) => Ok(Self {
                id,
                body: ResponseBody::Error(error),
            }),
            _ => Err(de::Error::custom(
                "Response must carry exactly one of result or error",
            )),
        }
    }
}

/// 分页响应 `{items,next_cursor,view}`。
///
/// `next_cursor` 是服务端发给客户端继续查询的不透明字符串：客户端不得解析、
/// 拼接或跨视图复用，只能原样回传。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page<T> {
    /// 当前页条目。
    pub items: Vec<T>,
    /// 下一页游标；`null` 表示没有更多。
    pub next_cursor: Option<String>,
    /// 服务端观测视图，具体形状由方法定义。
    pub view: Value,
}
