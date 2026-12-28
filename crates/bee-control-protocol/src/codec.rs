//! 协议层编解码入口：严格解码请求、定位方法、构造请求与响应、转换订阅事件。

use crate::{
    Error, ErrorBody, ErrorCode,
    auth::Challenge,
    frame, proto,
    schema::{MethodMeta, ParsedValue, method_for_request_field, method_for_result_field, parse_wire_message, schema},
};
use prost::Message as _;

/// 校验后的请求 ID。
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Id(String);

impl Id {
    /// 校验 1–128 个 UTF-8 字节。
    pub fn new(value: impl Into<String>) -> Result<Self, Error> {
        let value = value.into();
        if valid_id(&value) {
            Ok(Self(value))
        } else {
            Err(Error::invalid("Request id must be 1-128 UTF-8 bytes"))
        }
    }

    /// 原始文本。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Id {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// 校验后的幂等键。
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdempotencyKey(String);

impl IdempotencyKey {
    /// 校验 16–128 个可打印 ASCII 字节。
    pub fn new(value: impl Into<String>) -> Result<Self, Error> {
        let value = value.into();
        if valid_idempotency_key(&value) {
            Ok(Self(value))
        } else {
            Err(Error::invalid("Idempotency key must be 16-128 printable ASCII bytes"))
        }
    }

    /// 原始文本。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for IdempotencyKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// 单条请求正文上限。
pub const MAX_REQUEST: usize = crate::frame::MAX_REQUEST;
/// 单条响应正文上限。
pub const MAX_RESPONSE: usize = crate::frame::MAX_RESPONSE;
/// 普通请求期限。
pub const DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

/// Windows 本地停止应答需等到 Wintun 退出接口表；不延长连接或读取请求的期限。
#[cfg(windows)]
pub fn local_response_deadline(method: &str) -> std::time::Duration {
    if method == "local.stop" {
        std::time::Duration::from_secs(40)
    } else {
        DEADLINE
    }
}
/// 等待提交期限。
pub const WAIT_DEADLINE: std::time::Duration = std::time::Duration::from_secs(35);
/// 需要更长期限的方法。
pub const WAIT_METHOD: &str = "management.wait_commit";

/// 一个方法对应的整体期限。
pub fn deadline(method: &str) -> std::time::Duration {
    if method == WAIT_METHOD { WAIT_DEADLINE } else { DEADLINE }
}

/// 期限耗尽时的错误：等待提交是明确超时，其余请求结果未知。
pub fn expired(method: &str) -> Error {
    if method == WAIT_METHOD {
        Error::rejected(ErrorCode::WaitTimeout, "Commit not observed before the deadline")
    } else {
        Error::rejected(ErrorCode::ResultUnknown, "The request deadline passed")
    }
}

/// 严格解码后的请求。
#[derive(Clone, Debug)]
pub struct DecodedRequest {
    /// 校验后的请求 id。
    pub id: String,
    /// 校验后的幂等键。
    pub idempotency_key: Option<String>,
    /// 稳定方法元数据。
    pub method: &'static MethodMeta,
    /// 已校验的 protobuf 操作。
    pub operation: proto::request::Operation,
}

impl DecodedRequest {
    /// 已校验的请求操作分支；节点按生成枚举穷举分派，不从方法名重新选择处理器。
    pub fn operation(&self) -> Option<&proto::request::Operation> {
        Some(&self.operation)
    }
}

/// 被拒绝的请求：可关联的请求 id 与原因。
#[derive(Debug, thiserror::Error)]
#[error("{error}")]
pub struct RequestError {
    reply_id: Option<String>,
    #[source]
    error: Error,
}

impl RequestError {
    fn new(reply_id: Option<String>, error: Error) -> Self {
        Self { reply_id, error }
    }

    /// 错误回帧应使用的 id；`None` 表示省略响应 id。
    pub fn reply_id(&self) -> Option<&str> {
        self.reply_id.as_deref()
    }

    /// 拒绝原因。
    pub fn error(&self) -> &Error {
        &self.error
    }

    /// 线上错误码。
    pub fn code(&self) -> ErrorCode {
        self.error.code()
    }

    /// 面向人的消息。
    pub fn message(&self) -> &str {
        self.error.message()
    }
}

/// 解码后的响应结果。
#[derive(Clone, Debug)]
pub enum DecodedOutcome {
    /// 方法结果。
    Result(Box<proto::response::Outcome>),
    /// 结构化错误。
    Error(Box<ErrorBody>),
}

/// 严格解码后的响应。
#[derive(Clone, Debug)]
pub struct DecodedResponse {
    /// 响应关联的请求 id；仅无法关联请求的错误可以缺失。
    pub id: Option<String>,
    /// 成功结果或错误。
    pub outcome: DecodedOutcome,
}

/// 校验请求 id：1–128 个 UTF-8 字节。
pub fn valid_id(value: &str) -> bool {
    (1..=128).contains(&value.len())
}

/// 校验幂等键：16–128 个可打印 ASCII 字节。
pub fn valid_idempotency_key(value: &str) -> bool {
    (16..=128).contains(&value.len()) && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

fn read_varint(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0u64;
    for (index, byte) in bytes.iter().enumerate().take(10) {
        if index == 9 && (byte & 0x7e) != 0 {
            return None;
        }
        value |= u64::from(byte & 0x7f) << (index * 7);
        if byte & 0x80 == 0 {
            return Some((value, index + 1));
        }
    }
    None
}

/// 仅在完整字段结构可解析、且字段 1 恰好出现一次并合法时提取请求 ID。
///
/// 重复 ID、截断、未知 wire 类型或把 ID 改成其他 wire 类型时都拒绝回显，由调用方关闭连接。
pub fn extract_reply_id(bytes: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    let mut id: Option<String> = None;
    while pos < bytes.len() {
        let (tag, used) = read_varint(&bytes[pos..])?;
        pos += used;
        let number = tag >> 3;
        let wire_type = tag & 7;
        if number == 0 || number > 536_870_911 || (number == 1 && wire_type != 2) {
            return None;
        }
        match wire_type {
            0 => {
                let (_, used) = read_varint(&bytes[pos..])?;
                pos += used;
            }
            1 => pos = pos.checked_add(8).filter(|end| *end <= bytes.len())?,
            5 => pos = pos.checked_add(4).filter(|end| *end <= bytes.len())?,
            2 => {
                let (len, used) = read_varint(&bytes[pos..])?;
                pos += used;
                let len = usize::try_from(len).ok()?;
                let end = pos.checked_add(len).filter(|end| *end <= bytes.len())?;
                if number == 1 {
                    if id.is_some() {
                        return None;
                    }
                    let text = std::str::from_utf8(&bytes[pos..end]).ok()?;
                    if !valid_id(text) {
                        return None;
                    }
                    id = Some(text.to_owned());
                }
                pos = end;
            }
            _ => return None,
        }
    }
    if pos == bytes.len() { id } else { None }
}

/// 严格解码请求正文。未知字段、重复字段、冲突 oneof、非法长度与未知操作都会被拒绝。
pub fn decode_request(bytes: &[u8]) -> Result<DecodedRequest, RequestError> {
    if bytes.len() > MAX_REQUEST {
        return Err(RequestError::new(
            None,
            Error::rejected(ErrorCode::RequestTooLarge, "The request exceeds the input limit"),
        ));
    }
    let schema = schema();
    let parsed = parse_wire_message(schema, "bee.control.Request", bytes).map_err(|error| {
        let code = error.code();
        RequestError::new(
            extract_reply_id(bytes),
            if code == ErrorCode::RequestTooLarge {
                error
            } else {
                Error::invalid("Invalid request")
            },
        )
    })?;
    let request = proto::Request::decode(bytes)
        .map_err(|_| RequestError::new(extract_reply_id(bytes), Error::invalid("Invalid request")))?;
    let id = request.id;
    if !valid_id(&id) {
        return Err(RequestError::new(None, Error::invalid("Invalid request id")));
    }
    let idempotency_key = request.idempotency_key;
    if idempotency_key
        .as_deref()
        .is_some_and(|key| !valid_idempotency_key(key))
    {
        return Err(RequestError::new(Some(id), Error::invalid("Invalid idempotency key")));
    }
    let operation_field = parsed
        .fields
        .keys()
        .copied()
        .find(|number| *number != 1 && *number != 2)
        .ok_or_else(|| RequestError::new(Some(id.clone()), Error::invalid("Missing operation")))?;
    let method = method_for_request_field(operation_field as u32)
        .ok_or_else(|| RequestError::new(Some(id.clone()), Error::invalid("Unknown operation")))?;
    let operation = request
        .operation
        .ok_or_else(|| RequestError::new(Some(id.clone()), Error::invalid("Missing operation")))?;
    Ok(DecodedRequest {
        id,
        idempotency_key,
        method,
        operation,
    })
}

// 仅有持久化回执的操作可以回查。分支本身标识原方法，无需另传方法名。
macro_rules! journal_operations {
    ($($name:ident => $method:literal),+ $(,)?) => {
        impl From<proto::requests_get_request::Original> for proto::request::Operation {
            fn from(original: proto::requests_get_request::Original) -> Self {
                use proto::requests_get_request::Original;
                match original { $(Original::$name(value) => Self::$name(value),)+ }
            }
        }
        impl TryFrom<proto::request::Operation> for proto::requests_get_request::Original {
            type Error = Error;
            fn try_from(operation: proto::request::Operation) -> Result<Self, Error> {
                use proto::request::Operation;
                match operation { $(Operation::$name(value) => Ok(Self::$name(value)),)+ _ => Err(Error::invalid("Not a journaled operation")) }
            }
        }
        pub fn original_method(original:&proto::requests_get_request::Original) -> &'static str {
            use proto::requests_get_request::Original;
            match original { $(Original::$name(_) => $method,)+ }
        }
    };
}
journal_operations! {
    NodeDisconnect => "node.disconnect",
    NodeStop => "node.stop",
    ConnectivityStun => "connectivity.stun",
    ConnectivityDhtSecretRotate => "connectivity.dht_secret_rotate",
    ConnectivityMappingSet => "connectivity.mapping_set",
    ConnectivityDhtSet => "connectivity.dht_set",
    ConnectivitySeedsReplace => "connectivity.seeds_replace",
    NodeBenchStart => "node.bench_start",
    TicketsAdmit => "tickets.admit",
    PeeringInstallAccessCredential => "peering.install_access_credential",
    PeeringInstallRevocation => "peering.install_revocation",
    PeeringInstallIssuerDelegation => "peering.install_issuer_delegation",
    PeeringSetBootstrapEndpoint => "peering.set_bootstrap_endpoint",
    PeeringSetRendezvousEndpoint => "peering.set_rendezvous_endpoint",
    PeeringRemoveBootstrapEndpoint => "peering.remove_bootstrap_endpoint",
    PeeringSetDht => "peering.set_dht",
    TicketsIssue => "tickets.issue",
    TicketsRevoke => "tickets.revoke",
    RejoinPrepare => "rejoin.prepare",
    RejoinImport => "rejoin.import",
    ManagementSubmitOp => "management.submit_op",
    MembersAdd => "members.add",
    MembersRemove => "members.remove",
    ConfigReload => "config.reload",
    ServicesDefinitionPut => "services.definition_put",
    ServicesInstancePut => "services.instance_put",
    ServicesPolicyPut => "services.policy_put",
    ServicesWithdraw => "services.withdraw",
    ExposureStart => "exposure.start",
    ExposureStop => "exposure.stop",
    ExposureLease => "exposure.lease",
    ProxyStart => "proxy.start",
    ProxyStop => "proxy.stop",
}

/// 编码请求正文（不含帧头）。
pub fn encode_request(request: &proto::Request) -> Result<Vec<u8>, Error> {
    let bytes = request.encode_to_vec();
    if bytes.len() > MAX_REQUEST {
        return Err(Error::rejected(
            ErrorCode::RequestTooLarge,
            "The request exceeds the input limit",
        ));
    }
    Ok(bytes)
}

/// 编码响应正文（不含帧头）。
pub fn encode_response(response: &proto::Response) -> Vec<u8> {
    response.encode_to_vec()
}

/// 编码响应；超过上限时改为同 id 的结构化错误，绝不截断。
pub fn encode_response_bounded(response: &proto::Response) -> Vec<u8> {
    let bytes = encode_response(response);
    if bytes.len() <= MAX_RESPONSE {
        return bytes;
    }
    error_response(
        response.id.as_deref().filter(|id| valid_id(id)),
        ErrorCode::ResourceExhausted,
        "RESOURCE_EXHAUSTED",
        "The response exceeds the output limit",
    )
    .encode_to_vec()
}

/// 严格解码响应正文，并校验成功分支与期望方法匹配。
pub fn decode_response(bytes: &[u8], expected: Option<&'static MethodMeta>) -> Result<DecodedResponse, Error> {
    if bytes.len() > MAX_RESPONSE {
        return Err(Error::rejected(
            ErrorCode::ResourceExhausted,
            "The response exceeds the output limit",
        ));
    }
    let schema = schema();
    let parsed = parse_wire_message(schema, "bee.control.Response", bytes)?;
    let response = proto::Response::decode(bytes).map_err(|_| Error::invalid("Invalid response frame"))?;
    if response.outcome.is_none() {
        return Err(Error::invalid("Response lacks outcome"));
    }
    let id = match parsed.fields.get(&1).and_then(|values| values.first()) {
        None => None,
        Some(crate::schema::ParsedValue::Bytes(bytes)) => {
            let text = std::str::from_utf8(bytes).map_err(|_| Error::invalid("Invalid response id"))?;
            if !valid_id(text) {
                return Err(Error::invalid("Invalid response id"));
            }
            Some(text.to_owned())
        }
        Some(_) => return Err(Error::invalid("Invalid response id")),
    };
    let outcome_field = parsed
        .fields
        .keys()
        .copied()
        .find(|number| *number != 1)
        .ok_or_else(|| Error::invalid("Missing response outcome"))?;
    if outcome_field == 2 {
        let proto::response::Outcome::Error(body) =
            response.outcome.ok_or_else(|| Error::invalid("Invalid error body"))?
        else {
            return Err(Error::invalid("Invalid error body"));
        };
        let code_text = body.code.ok_or_else(|| Error::invalid("Invalid error code"))?;
        let code = ErrorCode::from_wire(&code_text);
        let reason = body.reason.unwrap_or(code_text);
        let message = body.message.ok_or_else(|| Error::invalid("Invalid error message"))?;
        let retryable = body
            .retryable
            .ok_or_else(|| Error::invalid("Invalid error retryable"))?;
        let details = body.details;
        return Ok(DecodedResponse {
            id,
            outcome: DecodedOutcome::Error(Box::new(ErrorBody::from_fields(
                code, reason, message, retryable, details,
            ))),
        });
    }
    let method = method_for_result_field(outcome_field as u32)
        .ok_or_else(|| Error::invalid("Unknown response result branch"))?;
    if let Some(expected) = expected
        && expected.result_field != method.result_field
    {
        return Err(Error::invalid("Response result does not match request method"));
    }
    if id.is_none() {
        return Err(Error::invalid("Success response requires id"));
    }
    let outcome = response
        .outcome
        .ok_or_else(|| Error::invalid("Invalid response result"))?;
    Ok(DecodedResponse {
        id,
        outcome: DecodedOutcome::Result(Box::new(outcome)),
    })
}

/// 构造挑战正文。
pub fn encode_challenge(challenge: &Challenge) -> Result<Vec<u8>, Error> {
    crate::auth::validate_challenge(challenge)?;
    let value = proto::Challenge {
        network: Some(challenge.network.to_vec()),
        nonce: Some(challenge.nonce.to_vec()),
    };
    let bytes = value.encode_to_vec();
    if bytes.len() > crate::frame::MAX_CHALLENGE {
        return Err(Error::rejected(
            ErrorCode::ResourceExhausted,
            "The challenge exceeds the output limit",
        ));
    }
    Ok(bytes)
}

/// 严格解码挑战正文。
pub fn decode_challenge(bytes: &[u8]) -> Result<Challenge, Error> {
    let parsed = parse_wire_message(schema(), "bee.control.Challenge", bytes)?;
    let network = parsed
        .fields
        .get(&1)
        .and_then(|values| values.first())
        .ok_or_else(|| Error::invalid("Challenge missing network"))?;
    let nonce = parsed
        .fields
        .get(&2)
        .and_then(|values| values.first())
        .ok_or_else(|| Error::invalid("Challenge missing nonce"))?;
    let ParsedValue::Bytes(network) = network else {
        return Err(Error::invalid("Challenge network type"));
    };
    let ParsedValue::Bytes(nonce) = nonce else {
        return Err(Error::invalid("Challenge nonce type"));
    };
    if network.len() != 6 || nonce.len() != 32 {
        return Err(Error::invalid("Challenge length"));
    }
    let _ = proto::Challenge::decode(bytes).map_err(|_| Error::invalid("Invalid challenge"))?;
    let challenge = Challenge {
        network: network[..].try_into().expect("6 bytes"),
        nonce: nonce[..].try_into().expect("32 bytes"),
    };
    crate::auth::validate_challenge(&challenge)?;
    Ok(challenge)
}

/// 订阅事件的已解码内容。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitPersistedEvent {
    /// 关联的订阅请求 id。
    pub id: Option<String>,
    /// 网络标识。
    pub network: [u8; 6],
    /// 治理 epoch。
    pub epoch: u64,
    /// 提交序号。
    pub seq: u64,
    /// 提交 ID。
    pub commit_id: [u8; 32],
}

/// 编码类型化订阅事件。
pub fn encode_event(event: &CommitPersistedEvent) -> Result<Vec<u8>, Error> {
    if event.id.as_deref().is_some_and(|id| !valid_id(id)) {
        return Err(Error::invalid("Invalid event id"));
    }
    let event = proto::Event {
        id: event.id.clone(),
        event: Some(proto::event::Event::CommitPersisted(proto::CommitPersistedEvent {
            network: Some(event.network.to_vec()),
            epoch: Some(event.epoch),
            seq: Some(event.seq),
            commit_id: Some(event.commit_id.to_vec()),
        })),
    };
    let bytes = event.encode_to_vec();
    if bytes.len() > MAX_RESPONSE {
        return Err(Error::rejected(
            ErrorCode::ResourceExhausted,
            "The event exceeds the output limit",
        ));
    }
    Ok(bytes)
}

/// 严格解码订阅事件正文。
pub fn decode_event(bytes: &[u8]) -> Result<CommitPersistedEvent, Error> {
    if bytes.len() > MAX_RESPONSE {
        return Err(Error::rejected(
            ErrorCode::ResourceExhausted,
            "The event exceeds the output limit",
        ));
    }
    let parsed = parse_wire_message(schema(), "bee.control.Event", bytes)?;
    let id = match parsed.fields.get(&1).and_then(|values| values.first()) {
        None => None,
        Some(crate::schema::ParsedValue::Bytes(bytes)) => {
            let text = std::str::from_utf8(bytes).map_err(|_| Error::invalid("Event id"))?;
            if !valid_id(text) {
                return Err(Error::invalid("Event id"));
            }
            Some(text.to_owned())
        }
        Some(_) => return Err(Error::invalid("Event id")),
    };
    let ParsedValue::Message(event) = parsed
        .fields
        .get(&2)
        .and_then(|values| values.first())
        .ok_or_else(|| Error::invalid("Event missing payload"))?
    else {
        return Err(Error::invalid("Event payload type"));
    };
    let field_bytes = |number: i32| -> Result<&Vec<u8>, Error> {
        match event.fields.get(&number).and_then(|values| values.first()) {
            Some(ParsedValue::Bytes(bytes)) => Ok(bytes),
            _ => Err(Error::invalid("Event field type")),
        }
    };
    let network: [u8; 6] = field_bytes(1)?
        .as_slice()
        .try_into()
        .map_err(|_| Error::invalid("Event network"))?;
    let epoch = match event.fields.get(&2).and_then(|values| values.first()) {
        Some(crate::schema::ParsedValue::U64(value)) => *value,
        _ => return Err(Error::invalid("Event epoch")),
    };
    let seq = match event.fields.get(&3).and_then(|values| values.first()) {
        Some(crate::schema::ParsedValue::U64(value)) => *value,
        _ => return Err(Error::invalid("Event seq")),
    };
    let commit_id: [u8; 32] = field_bytes(4)?
        .as_slice()
        .try_into()
        .map_err(|_| Error::invalid("Event commit id"))?;
    let _ = proto::Event::decode(bytes).map_err(|_| Error::invalid("Invalid event"))?;
    Ok(CommitPersistedEvent {
        id,
        network,
        epoch,
        seq,
        commit_id,
    })
}

/// 编码一帧请求（普通或签名）的辅助：返回带帧头的字节。
pub fn encode_request_frame(request: &proto::Request, signature: Option<&[u8; 64]>) -> Result<Vec<u8>, Error> {
    let payload = encode_request(request)?;
    match signature {
        Some(signature) => {
            let signed = crate::auth::signed_payload(signature, &payload);
            frame::encode(frame::KIND_SIGNED_REQUEST, &signed)
        }
        None => frame::encode(frame::KIND_REQUEST, &payload),
    }
}

/// 编码响应帧。
pub fn encode_response_frame(response: &proto::Response) -> Result<Vec<u8>, Error> {
    let payload = encode_response_bounded(response);
    frame::encode(frame::KIND_RESPONSE, &payload)
}

/// 构造错误响应。
pub fn error_response(
    id: Option<&str>,
    code: ErrorCode,
    reason: impl Into<String>,
    message: impl Into<String>,
) -> proto::Response {
    let body = ErrorBody::with_reason(code, reason, message);
    let error = proto::RpcError {
        code: Some(body.code.as_str().to_owned()),
        reason: Some(body.reason.clone()),
        message: Some(body.message.clone()),
        retryable: Some(body.is_retryable()),
        details: None,
    };
    proto::Response {
        id: id.map(str::to_owned),
        outcome: Some(proto::response::Outcome::Error(error)),
    }
}
