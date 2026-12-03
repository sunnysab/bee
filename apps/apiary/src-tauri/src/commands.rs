//! `window.__apiary` 对应的 Tauri 命令层。
//!
//! 前端只认识两个命令：`apiary_rpc` 与 `apiary_info`。真实的管理 RPC 由
//! [`NodeLink`] 的实现负责；本轮只有 [`UnlinkedNode`]，它在没有节点时回
//! `MANAGEMENT_UNAVAILABLE`，不返回任何占位数据。
//!
//! `bee-node` 的嵌入入口（`serve_embedded`）合并后，新增一个实现
//! [`NodeLink`] 的类型，并在 `main.rs` 的 [`AppState`] 构造处替换
//! [`AppState::unlinked`] 即可；命令签名与线上错误码都不变。

use std::sync::Arc;

use async_trait::async_trait;
use bee_apiary_core::error::ErrorCode;
use serde::Serialize;
use serde_json::Value;
use tauri::State;

/// 管理 API 的失败回帧。
///
/// 字段与 `bee-apiary-core` 的线上约定一致：调用方按 `code` 判断结果，
/// `retryable` 由 [`ErrorCode::is_retryable`] 决定，不在前端另建一份表。
#[derive(Debug, Clone, Serialize)]
pub struct ApiaryError {
    /// 线上错误码，序列化成 `MANAGEMENT_UNAVAILABLE` 这样的字符串。
    pub code: ErrorCode,
    /// 面向人的说明，不含参数与凭证。
    pub message: String,
    /// 同一请求在原条件下是否可能成功。
    pub retryable: bool,
}

impl ApiaryError {
    /// 按错误码的权威 `retryable` 判定构造错误。
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        let retryable = code.is_retryable();
        Self {
            code,
            message: message.into(),
            retryable,
        }
    }

    /// 本机还没有可用的节点链路。
    pub fn management_unavailable(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ManagementUnavailable, message)
    }
}

impl std::fmt::Display for ApiaryError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ApiaryError {}

/// 桥自报的身份，对应前端的 `BridgeInfo`。
///
/// `socket` 是实际连上的控制 socket；上游列表由后续实现按需补上，前端在没有
/// `upstreams` 时按「本机」处理。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Info {
    /// 管理端的版本号。
    pub version: String,
    /// 实际连上的控制 socket。
    pub socket: String,
}

/// 管理 RPC 的真实执行入口。
///
/// 命令层只依赖这个 trait，所以换成嵌入式 `bee-node` 时不需要改前端或命令签名。
#[async_trait]
pub trait NodeLink: Send + Sync + 'static {
    /// 桥的身份与上游列表。
    async fn info(&self) -> Result<Info, ApiaryError>;

    /// 执行一次管理 RPC，返回未经包装的 `result`。
    async fn call(&self, method: &str, params: Value) -> Result<Value, ApiaryError>;
}

/// 没有接入节点时的实现：任何调用都是 `MANAGEMENT_UNAVAILABLE`。
#[derive(Debug, Default, Clone, Copy)]
pub struct UnlinkedNode;

#[async_trait]
impl NodeLink for UnlinkedNode {
    async fn info(&self) -> Result<Info, ApiaryError> {
        Err(ApiaryError::management_unavailable("节点尚未接入"))
    }

    async fn call(&self, _method: &str, _params: Value) -> Result<Value, ApiaryError> {
        Err(ApiaryError::management_unavailable("节点尚未接入"))
    }
}

/// 命令层共享状态：当前唯一的节点链路。
pub struct AppState {
    link: Arc<dyn NodeLink>,
}

impl AppState {
    /// 用给定的链路构造状态，供未来的嵌入式实现接入。
    pub fn new(link: Arc<dyn NodeLink>) -> Self {
        Self { link }
    }

    /// 本轮唯一可用的构造：没有任何节点链路。
    pub fn unlinked() -> Self {
        Self::new(Arc::new(UnlinkedNode))
    }
}

/// 转发一次管理 RPC。
#[tauri::command]
pub async fn apiary_rpc(
    state: State<'_, AppState>,
    method: String,
    params: Value,
) -> Result<Value, ApiaryError> {
    state.link.call(&method, params).await
}

/// 读取桥的身份与上游列表。
#[tauri::command]
pub async fn apiary_info(state: State<'_, AppState>) -> Result<Info, ApiaryError> {
    state.link.info().await
}
