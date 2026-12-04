//! 管理 API 的协议层：信封、认证帧与错误码。
//!
//! 这里只做字节与类型的互转，不打开 socket、不持有状态，也不按方法分派业务逻辑。
//! 服务端连接层与 CLI 共用同一份编解码规则，避免两端对上限、字段或错误码的理解漂移。
//!
//! - [`rpc`]：请求/响应信封、尺寸与期限、幂等键、分页与定长标识符编码。
//! - [`auth`]：admin socket 的挑战与签名帧。
//! - [`error`]：线上错误码、`retryable` 判定与统一错误类型。

pub mod auth;
pub mod error;
pub mod rpc;

pub use error::{Error, ErrorCode};
