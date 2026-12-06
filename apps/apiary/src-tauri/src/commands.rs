//! `window.__apiary` 对应的 Tauri 命令层。
//!
//! 前端使用四个命令：`apiary_rpc` / `apiary_info` 转发管理 RPC，`apiary_join_group`
//! 与 `apiary_session_user` 处理「登录用户不在 apiary 组」这一本机权限问题。
//! 真实的管理 RPC 由 [`NodeLink`] 的实现负责：桌面走 [`crate::link::BridgeLink`]
//! （特权桥），桥不可达时降级为 [`UnlinkedNode`]，它回 `MANAGEMENT_UNAVAILABLE`
//! 且不返回任何占位数据。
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

    /// 桥没有运行（socket 不存在或不在监听）。
    ///
    /// 与 `MANAGEMENT_UNAVAILABLE` 相同的可重试判定，但码不同：界面要能区分「启动桥」
    /// 与「加入 apiary 组」这两种处置。码只在本机使用，不进 `bee-apiary-core` 的线上表。
    pub fn bridge_down(message: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::from_wire("BRIDGE_DOWN"),
            message: message.into(),
            retryable: true,
        }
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

/// 把登录用户加入 `apiary` 组的助手；由打包侧作为 root 程序安装。
const JOIN_GROUP_BIN: &str = "/usr/lib/bee-apiary/join-group";

/// `pkexec` 等待授权与执行的上限。管理员可能离开座位一段时间，但界面不能无限挂起。
const JOIN_GROUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// 成功加入组的两种结果，对应助手输出的 `joined:<user>` 与 `already`。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum JoinOutcomeKind {
    /// 本次把登录用户加入了组。
    Joined,
    /// 登录用户本来就在组里。
    Already,
}

/// 加入组的结果；`user` 是助手报告的用户名，读不到时为空串。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JoinOutcome {
    /// 助手报告的结果种类。
    pub outcome: JoinOutcomeKind,
    /// 被加入组的登录用户。
    pub user: String,
}

/// 加入组是本机的一次性动作，不是管理 RPC。这里的码只用于前端选择降级路径，
/// 因此直接写成 `ErrorCode::Unknown` 的原文，不往 `bee-apiary-core` 的线上表里加。
fn join_group_code(wire: &str) -> ErrorCode {
    ErrorCode::from_wire(wire)
}

/// 助手输出的一行 `joined:<user>` / `already` 解析成结果。
fn parse_join_stdout(stdout: &str, session_user: Option<&str>) -> Option<JoinOutcome> {
    let line = stdout.trim();
    if line == "already" {
        return Some(JoinOutcome {
            outcome: JoinOutcomeKind::Already,
            user: session_user.unwrap_or_default().to_owned(),
        });
    }
    let user = line.strip_prefix("joined:")?.trim();
    if user.is_empty() {
        return None;
    }
    Some(JoinOutcome {
        outcome: JoinOutcomeKind::Joined,
        user: user.to_owned(),
    })
}

/// stderr 只取第一行、限长，避免把助手的整段日志塞进界面。
fn join_detail(stderr: &str) -> String {
    let line = stderr
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");
    line.chars().take(300).collect()
}

/// 执行 `pkexec /usr/lib/bee-apiary/join-group`。
///
/// 不接受任何参数：助手路径与用户名都由本进程与 polkit 决定，避免把这个命令
/// 变成任意命令执行器。stdout/stderr 在子进程运行期间就由独立线程抽干，既不会
/// 因为管道写满而死锁，也能在超时后安全地杀掉子进程。
fn run_join_group() -> Result<JoinOutcome, ApiaryError> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::Instant;

    if !std::path::Path::new(JOIN_GROUP_BIN).is_file() {
        return Err(ApiaryError::new(
            join_group_code("MISSING_DEPENDENCY"),
            format!(
                "本机没有安装 {JOIN_GROUP_BIN}（由 bee-apiary 软件包提供）；\
                 请先安装或修复软件包，或按下面的命令手动加入 apiary 组"
            ),
        ));
    }

    let mut child = match Command::new("pkexec")
        .arg(JOIN_GROUP_BIN)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(ApiaryError::new(
                join_group_code("PKEXEC_UNAVAILABLE"),
                "本机没有 pkexec，无法弹出管理员授权窗口；请按下面的命令手动加入 apiary 组",
            ));
        }
        Err(error) => {
            return Err(ApiaryError::new(
                join_group_code("JOIN_GROUP_FAILED"),
                format!("无法执行 pkexec：{error}"),
            ));
        }
    };

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let stdout_reader = std::thread::spawn(move || {
        let mut text = String::new();
        if let Some(mut pipe) = stdout {
            let _ = pipe.read_to_string(&mut text);
        }
        text
    });
    let stderr_reader = std::thread::spawn(move || {
        let mut text = String::new();
        if let Some(mut pipe) = stderr {
            let _ = pipe.read_to_string(&mut text);
        }
        text
    });

    let deadline = Instant::now() + JOIN_GROUP_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(ApiaryError::new(
                    join_group_code("JOIN_GROUP_TIMEOUT"),
                    format!(
                        "等待管理员授权超过 {} 秒，已取消；请重试或按下面的命令手动加入 apiary 组",
                        JOIN_GROUP_TIMEOUT.as_secs()
                    ),
                ));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(ApiaryError::new(
                    join_group_code("JOIN_GROUP_FAILED"),
                    format!("等待加入组助手退出时失败：{error}"),
                ));
            }
        }
    };

    let stdout = stdout_reader.join().unwrap_or_default();
    let stderr = stderr_reader.join().unwrap_or_default();
    let detail = join_detail(&stderr);

    match status.code() {
        Some(0) => parse_join_stdout(&stdout, session_user().as_deref()).ok_or_else(|| {
            ApiaryError::new(
                join_group_code("JOIN_GROUP_FAILED"),
                format!("加入组助手回了无法识别的结果：{}", stdout.trim()),
            )
        }),
        Some(126 | 127) => Err(ApiaryError::new(
            join_group_code("JOIN_GROUP_CANCELLED"),
            if detail.is_empty() {
                "管理员授权已取消或未获授权，当前用户没有加入 apiary 组；可以重试或按下面的命令手动加入"
                    .to_owned()
            } else {
                format!("管理员授权已取消或未获授权：{detail}")
            },
        )),
        Some(code) => Err(ApiaryError::new(
            join_group_code("JOIN_GROUP_FAILED"),
            if detail.is_empty() {
                format!("加入 apiary 组失败（助手退出码 {code}）")
            } else {
                format!("加入 apiary 组失败：{detail}")
            },
        )),
        None => Err(ApiaryError::new(
            join_group_code("JOIN_GROUP_FAILED"),
            "加入组助手被信号终止",
        )),
    }
}

/// 当前登录用户；读不到时前端显示 `<你的用户名>` 占位。
///
/// 走 `getuid` + `getpwuid_r`，不读 `$USER`：后者可由环境伪造，复制出来的命令
/// 会指向错误的账户。
#[tauri::command]
pub fn apiary_session_user() -> Option<String> {
    session_user()
}

/// 退出应用。门禁页在加入组之后没有可用的重启用例（补充组要重新登录才更新），
/// 所以只提供「退出」，由用户自己重新启动。
#[tauri::command]
pub fn apiary_exit(app: tauri::AppHandle) {
    app.exit(0);
}

/// 以 `getpwuid_r` 查询当前 UID 的用户名。
fn session_user() -> Option<String> {
    use std::ffi::CStr;

    let uid = unsafe { libc::getuid() };
    for size in [16 * 1024usize, 64 * 1024] {
        let mut record = unsafe { std::mem::zeroed::<libc::passwd>() };
        let mut buffer = vec![0u8; size];
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let status = unsafe {
            libc::getpwuid_r(
                uid,
                &mut record,
                buffer.as_mut_ptr().cast::<libc::c_char>(),
                buffer.len(),
                &mut result,
            )
        };
        if status == libc::ERANGE {
            continue;
        }
        if status != 0 || result.is_null() || record.pw_name.is_null() {
            return None;
        }
        let name = unsafe { CStr::from_ptr(record.pw_name) };
        return name.to_str().ok().map(str::to_owned);
    }
    None
}

/// 把当前登录用户加入 `apiary` 组。
///
/// 只运行打包侧安装的固定助手，调用方无法传路径、参数或用户名。授权由 polkit
/// 的 `io.github.sunnysab.apiary.join-group`（`auth_admin`）弹出；用户取消授权
/// 与程序失败分开上报，前端据此决定是重试还是降级到「复制命令」。
#[tauri::command]
pub async fn apiary_join_group() -> Result<JoinOutcome, ApiaryError> {
    tauri::async_runtime::spawn_blocking(run_join_group)
        .await
        .unwrap_or_else(|error| {
            Err(ApiaryError::new(
                ErrorCode::Internal,
                format!("加入组任务异常终止：{error}"),
            ))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_joined_and_already() {
        assert_eq!(
            parse_join_stdout("joined:alice\n", Some("bob")),
            Some(JoinOutcome {
                outcome: JoinOutcomeKind::Joined,
                user: "alice".to_owned(),
            })
        );
        assert_eq!(
            parse_join_stdout("already\n", Some("bob")),
            Some(JoinOutcome {
                outcome: JoinOutcomeKind::Already,
                user: "bob".to_owned(),
            })
        );
    }

    #[test]
    fn rejects_unrecognised_helper_output() {
        assert_eq!(parse_join_stdout("", Some("bob")), None);
        assert_eq!(parse_join_stdout("joined:\n", Some("bob")), None);
        assert_eq!(parse_join_stdout("ok\n", Some("bob")), None);
    }

    #[test]
    fn keeps_only_the_first_error_line() {
        assert_eq!(join_detail("\n  用户不存在  \nmore"), "用户不存在");
        assert_eq!(join_detail(""), "");
    }
}
