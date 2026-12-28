//! Bee 本地控制协议：Protobuf 消息、v2 有界帧、严格解码、认证输入与类型化结果。
//!
//! 协议只做字节与类型的互转，不打开 socket，也不按方法执行业务。生成的 Rust 类型不
//! 直接作为稳定 SDK 或前端模型；`bee` 客户端与 Apiary 在各自边界转换。

/// 普通请求、提交等待和事件订阅分别计费，客户端与服务端使用相同的管道编号范围。
pub const ORDINARY_CONNECTIONS: usize = 8;
pub const COMMIT_WAITERS: usize = 32;
pub const EVENT_STREAMS: usize = 2;
pub const ADMIN_PIPE_SLOTS: usize = ORDINARY_CONNECTIONS + COMMIT_WAITERS + EVENT_STREAMS;

pub mod auth;
pub mod codec;
pub mod error;
pub mod frame;
pub mod proto;
pub mod schema;

pub use codec::{
    CommitPersistedEvent, DEADLINE, DecodedOutcome, DecodedRequest, DecodedResponse, Id, IdempotencyKey, RequestError,
    WAIT_DEADLINE, WAIT_METHOD, deadline, decode_challenge, decode_event, decode_request, decode_response,
    encode_challenge, encode_event, encode_request, encode_request_frame, encode_response, encode_response_bounded,
    encode_response_frame, error_response, expired, extract_reply_id, valid_id, valid_idempotency_key,
};
pub use error::{Error, ErrorBody, ErrorCode};
pub use prost::Message;
pub use schema::{MethodMeta, method_meta};
