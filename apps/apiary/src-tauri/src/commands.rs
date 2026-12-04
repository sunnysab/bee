//! `window.__apiary` 对应的 Tauri 命令层。
//!
//! 前端只认识两个命令：`apiary_rpc` 与 `apiary_info`。真实的管理 RPC 由
//! [`NodeLink`] 的实现负责：桌面走 [`crate::link::BridgeLink`]（特权桥），
//! 桥不可达时降级为 [`UnlinkedNode`]，它回 `MANAGEMENT_UNAVAILABLE` 且不返回
//! 任何占位数据。
//!
//! 桌面进程不嵌入 bee 成员：完整成员需要 TUN 与特权，而 `bee.service` 由
//! systemd 以 `bee` 用户托管，GUI 只当客户端。

use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use bee_apiary_core::{error::ErrorCode, rpc::IdempotencyKey};
use serde::Serialize;
use serde_json::Value;
use tauri::State;

use crate::link::{BRIDGE_SOCKET, BridgeLink};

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

    /// 按桥回的线上错误体构造。`retryable` 沿用 `ErrorBody` 的判定（已知码以
    /// 权威表为准），不再采信对端布尔值。
    pub fn from_error_body(body: &bee_apiary_core::rpc::ErrorBody) -> Self {
        Self {
            code: body.code.clone(),
            message: body.message.clone(),
            retryable: body.is_retryable(),
        }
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
    ///
    /// `key` 是可选幂等键；服务端对治理写方法（`management.submit_op`、`members.add`、
    /// `members.remove`）强制要求它。
    async fn call(
        &self,
        method: &str,
        params: Value,
        key: Option<IdempotencyKey>,
    ) -> Result<Value, ApiaryError>;
}

/// 没有接入节点时的实现：任何调用都是 `MANAGEMENT_UNAVAILABLE`。
///
/// `reason` 来自启动探测，让界面能显示「socket 不存在」「权限不足」这样的可读原因，
/// 而不是笼统的一句「未连接」。它只描述本进程的观测，不携带参数或凭证。
#[derive(Debug, Clone)]
pub struct UnlinkedNode {
    reason: String,
}

impl Default for UnlinkedNode {
    fn default() -> Self {
        Self {
            reason: "节点尚未接入".to_owned(),
        }
    }
}

impl UnlinkedNode {
    /// 用一条可读原因构造；空原因按默认文案处理。
    pub fn new(reason: impl Into<String>) -> Self {
        let reason = reason.into();
        if reason.is_empty() {
            Self::default()
        } else {
            Self { reason }
        }
    }
}

#[async_trait]
impl NodeLink for UnlinkedNode {
    async fn info(&self) -> Result<Info, ApiaryError> {
        Err(ApiaryError::management_unavailable(self.reason.clone()))
    }

    async fn call(
        &self,
        _method: &str,
        _params: Value,
        _key: Option<IdempotencyKey>,
    ) -> Result<Value, ApiaryError> {
        Err(ApiaryError::management_unavailable(self.reason.clone()))
    }
}

/// 命令层共享状态：当前节点链路与可重连的桥候选。
///
/// 启动探测是异步的，探测失败后链路是 [`UnlinkedNode`]。桥是按需拉起的，用户可能
/// 先看到「未连接节点」，启动 `bee-apiary.socket` 之后再点「重新检测」——所以
/// [`apiary_info`] 在链路不可用时用一次短期限探测尝试接上，成功就换链路，
/// 失败则把新的可读原因留在降级实现里。其它命令不会触发探测。
pub struct AppState {
    link: RwLock<Arc<dyn NodeLink>>,
    bridge: BridgeLink,
}

impl AppState {
    /// 用给定的桥构造状态；起始链路为未连接，等启动探测接上。
    pub fn new(bridge: BridgeLink) -> Self {
        Self {
            link: RwLock::new(Arc::new(UnlinkedNode::default())),
            bridge,
        }
    }

    /// 默认路径：指向 systemd 控制 socket 的桥。
    pub fn default_bridge() -> Self {
        Self::new(BridgeLink::new(BRIDGE_SOCKET))
    }

    /// 降级为未连接，并带上可读原因。
    pub fn set_unlinked(&self, reason: impl Into<String>) {
        self.set_link(Arc::new(UnlinkedNode::new(reason)));
    }

    /// 换成另一条链路；探测成功后调用。
    pub fn set_link(&self, link: Arc<dyn NodeLink>) {
        *self
            .link
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = link;
    }

    /// 当前的链路快照。锁只在克隆期间持有，不会跨 `await`。
    fn link(&self) -> Arc<dyn NodeLink> {
        Arc::clone(
            &self
                .link
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// 探测并接上桥；失败时保留降级链路与原因。
    pub async fn reconnect(&self) -> Result<Info, ApiaryError> {
        match self.bridge.probe().await {
            Ok(info) => {
                self.set_link(Arc::new(self.bridge.clone()));
                Ok(info)
            }
            Err(error) => {
                self.set_unlinked(error.message.clone());
                Err(error)
            }
        }
    }
}

/// 转发一次管理 RPC。
#[tauri::command]
pub async fn apiary_rpc(
    state: State<'_, AppState>,
    method: String,
    params: Value,
    idempotency_key: Option<String>,
) -> Result<Value, ApiaryError> {
    // 与 bee 的 `valid_request_key` 同一规则：16–128 个可打印 ASCII 字节。本地拒绝，
    // 不把必然失败的请求转发给桥。
    let key = idempotency_key
        .map(|key| {
            IdempotencyKey::new(key)
                .map_err(|error| ApiaryError::new(error.code(), error.message().to_owned()))
        })
        .transpose()?;
    state.link().call(&method, params, key).await
}

/// 读取桥的身份；链路不可用时先尝试重连一次。
///
/// 前端用这个命令做探测与手动「重新检测」：桥启动后不必重启应用，下一次探测
/// 就会接上。探测失败时错误体里的 message 就是界面要展示的可读原因。
#[tauri::command]
pub async fn apiary_info(state: State<'_, AppState>) -> Result<Info, ApiaryError> {
    match state.link().info().await {
        Ok(info) => Ok(info),
        Err(error) if error.code == ErrorCode::ManagementUnavailable => state.reconnect().await,
        Err(error) => Err(error),
    }
}
