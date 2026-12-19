//! 桌面端的节点链路：连接按需拉起的特权桥。
//!
//! 桌面 Tauri 进程以登录用户身份运行，连不上 bee 自己的 `/run/bee/*.sock`（服务端
//! 比对同 UID，而 `bee.service` 以 `bee` 用户运行）。所有管理调用因此走
//! [`BRIDGE_SOCKET`] 上的 `bee-apiary-bridge`：逐行 JSON-RPC v1，方法名与 bee 一致。
//! 这里只做客户端，不嵌入 bee 成员——桌面节点由 systemd 管理，嵌入会把 TUN 与特权
//! 需求带进 GUI 进程。
//!
//! 连接策略是**每次调用新建一条连接**：桥由 systemd socket activation 按需拉起单个
//! 实例，同一实例并发服务所有连接并在最后一个连接结束后退出；每个连接 30 秒无请求
//! 也会关闭。复用长连接必然跨过连接/进程的退出边界，还要额外维护重连状态机。一条
//! 连接一次往返也让期限与错误归属明确。请求与响应的编解码、期限与错误码全部复用
//! [`bee_apiary_core::rpc`]，不在这里另立一套。

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use bee_apiary_core::{
    Error as CoreError, ErrorCode,
    rpc::{self, Id, IdempotencyKey, MAX_OUTPUT, Method, Request, Response},
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    time::timeout,
};

use crate::commands::{ApiaryError, Info, NodeLink};

/// 桥的控制 socket；由 `packaging/systemd/bee-apiary.socket` 创建。
pub const BRIDGE_SOCKET: &str = "/run/apiary/apiary.sock";

/// 桥的网络枚举及桥身份。
const UPSTREAMS_METHOD: &str = "apiary.upstreams";

/// 留出时间给成员探测，仍早于普通 RPC 的五秒期限。
pub const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4);

/// 请求 id 的进程内递增序列。桥按连接逐帧处理，id 只用于把响应配回请求，
/// 进程重启后从 1 重新开始没有影响。
static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn next_id() -> Id {
    let serial = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    Id::new(serial.to_string()).expect("十进制序列总是合法的请求 id")
}

/// 通过 `/run/apiary/apiary.sock` 的管理链路。
#[derive(Debug, Clone)]
pub struct BridgeLink {
    socket: PathBuf,
}

impl BridgeLink {
    /// 指向指定控制 socket；测试与非常规安装使用。
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    /// 实际使用的控制 socket。
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// 有界探测：读取网络枚举并确认桥可达且协议正确。
    pub async fn probe(&self) -> Result<Info, ApiaryError> {
        match timeout(PROBE_TIMEOUT, self.info()).await {
            Ok(result) => result,
            Err(_) => Err(ApiaryError::management_unavailable(format!(
                "探测控制 socket {} 超时（{} 毫秒）",
                self.socket.display(),
                PROBE_TIMEOUT.as_millis()
            ))),
        }
    }

    /// 发一次请求并取回 `result`；错误码按桥回的线上值透传。
    async fn exchange(&self, method: &str, params: Value) -> Result<Value, ApiaryError> {
        self.exchange_keyed(method, params, None, None).await
    }

    /// 带可选幂等键的往返。
    ///
    /// 键由 `bee-apiary-core` 的 [`IdempotencyKey`] 校验（16–128 个可打印 ASCII 字节，
    /// 与 bee 的 `valid_request_key` 同一规则），因此本地拒绝的请求不会被转发。
    /// 键只在服务端对 `audit::Method` 里的写方法强制要求；读方法带上它也没有副作用。
    async fn exchange_keyed(
        &self,
        method: &str,
        params: Value,
        key: Option<IdempotencyKey>,
        upstream_id: Option<&str>,
    ) -> Result<Value, ApiaryError> {
        let id = next_id();
        let method = Method::new(method).map_err(core_error)?;
        let mut request = Request::new(id.clone(), method, params).map_err(core_error)?;
        if let Some(key) = key {
            request = request.with_idempotency_key(key);
        }
        let mut encoded = request.encode().map_err(core_error)?;
        if let Some(upstream_id) = upstream_id {
            encoded.pop(); // Request::encode always returns a JSON object.
            encoded.extend_from_slice(b",\"upstreamId\":");
            encoded.extend_from_slice(
                &serde_json::to_vec(upstream_id)
                    .map_err(CoreError::from)
                    .map_err(core_error)?,
            );
            encoded.push(b'}');
            if encoded.len() > rpc::MAX_INPUT {
                return Err(ApiaryError::new(
                    ErrorCode::RequestTooLarge,
                    "The request exceeds the input limit",
                ));
            }
        }
        let reply = rpc::within_deadline(request.method(), self.round_trip(&encoded))
            .await
            .map_err(core_error)??;
        let response = Response::decode(&reply)
            .map_err(|_| ApiaryError::new(ErrorCode::ResultUnknown, "桥回了无法解析的响应帧"))?;
        if response.id() != Some(&id) {
            return Err(ApiaryError::new(
                ErrorCode::ResultUnknown,
                "桥回的响应 id 与请求不匹配",
            ));
        }
        match response.error_body() {
            Some(body) => Err(ApiaryError::from_error_body(body)),
            None => response
                .result_value()
                .cloned()
                .ok_or_else(|| ApiaryError::new(ErrorCode::ResultUnknown, "桥的响应没有结果")),
        }
    }

    /// 一条连接上的请求-应答：写一行，读一行，随后断开。
    async fn round_trip(&self, request: &[u8]) -> Result<Vec<u8>, ApiaryError> {
        let mut stream = UnixStream::connect(&self.socket)
            .await
            .map_err(|error| self.connect_error(&error))?;
        stream
            .write_all(request)
            .await
            .map_err(|error| self.transport_error("写入", &error))?;
        stream
            .write_all(b"\n")
            .await
            .map_err(|error| self.transport_error("写入", &error))?;
        stream
            .flush()
            .await
            .map_err(|error| self.transport_error("写入", &error))?;
        let line = self.read_line(&mut stream).await?;
        Ok(line)
    }

    /// 读一整行响应并去掉末尾 LF；超过输出上限按协议错误处理，绝不截断。
    async fn read_line(&self, stream: &mut UnixStream) -> Result<Vec<u8>, ApiaryError> {
        let mut line = Vec::new();
        let mut reader = BufReader::new(stream.take(MAX_OUTPUT as u64));
        reader
            .read_until(b'\n', &mut line)
            .await
            .map_err(|error| self.transport_error("读取", &error))?;
        if line.last() == Some(&b'\n') {
            return Ok(line);
        }
        if line.len() >= MAX_OUTPUT {
            return Err(self.oversized());
        }
        Err(self.closed_early())
    }

    /// 连接失败的可读原因：缺 socket、缺权限与未监听是最常见的三种环境问题。
    ///
    /// 桥未运行（socket 不存在或不在监听）单独成码：界面据此把「启动桥」与「加入组」
    /// 两种完全不同的处置分开，而不是笼统地说「未连接」。
    fn connect_error(&self, error: &std::io::Error) -> ApiaryError {
        let socket = self.socket.display();
        match error.kind() {
            std::io::ErrorKind::NotFound => ApiaryError::bridge_down(format!(
                "控制 socket {socket} 不存在，桥未运行；请执行 \
                 systemctl start bee-apiary.socket"
            )),
            std::io::ErrorKind::PermissionDenied => ApiaryError::new(
                ErrorCode::PermissionDenied,
                format!(
                    "当前用户不在 apiary 组，无法连接控制 socket {socket}；\
                     请把登录用户加入 apiary 组后重新登录"
                ),
            ),
            std::io::ErrorKind::ConnectionRefused => ApiaryError::bridge_down(format!(
                "控制 socket {socket} 未在监听，桥未运行；请执行 \
                 systemctl start bee-apiary.socket"
            )),
            kind => ApiaryError::management_unavailable(format!(
                "无法连接控制 socket {socket}：{kind:?}"
            )),
        }
    }

    /// 传输中断：连接已建立但读写失败，说明桥中途退出或帧不完整。
    fn transport_error(&self, action: &str, error: &std::io::Error) -> ApiaryError {
        ApiaryError::management_unavailable(format!(
            "与桥通信失败（{action} {}）：{:?}",
            self.socket.display(),
            error.kind()
        ))
    }

    /// 对端在完整帧到达前关闭连接。
    fn closed_early(&self) -> ApiaryError {
        ApiaryError::management_unavailable(format!(
            "桥在应答前关闭了连接：{}",
            self.socket.display()
        ))
    }

    /// 响应超过输出上限；帧不完整，结果未知。
    fn oversized(&self) -> ApiaryError {
        ApiaryError::new(
            ErrorCode::ResourceExhausted,
            format!("桥的响应超过 {} 字节上限", MAX_OUTPUT),
        )
    }
}

#[async_trait]
impl NodeLink for BridgeLink {
    async fn info(&self) -> Result<Info, ApiaryError> {
        let mut listing = self.exchange(UPSTREAMS_METHOD, json!({})).await?;
        let bridge = listing.get("bridge").ok_or_else(|| {
            ApiaryError::new(
                ErrorCode::ResultUnknown,
                "apiary.upstreams 的响应缺少 bridge 字段",
            )
        })?;
        let version = bridge
            .get("version")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ApiaryError::new(
                    ErrorCode::ResultUnknown,
                    "apiary.upstreams 的响应缺少 bridge.version",
                )
            })?
            .to_owned();
        let socket = bridge
            .get("socket")
            .and_then(Value::as_str)
            .map_or_else(|| self.socket().display().to_string(), str::to_owned);
        let errors = listing
            .get_mut("errors")
            .and_then(Value::as_array_mut)
            .map(std::mem::take)
            .ok_or_else(|| {
                ApiaryError::new(
                    ErrorCode::ResultUnknown,
                    "apiary.upstreams 的响应缺少 errors 列表",
                )
            })?;
        let upstreams = listing
            .get_mut("upstreams")
            .and_then(Value::as_array_mut)
            .map(std::mem::take)
            .ok_or_else(|| {
                ApiaryError::new(
                    ErrorCode::ResultUnknown,
                    "apiary.upstreams 的响应缺少 upstreams 列表",
                )
            })?;
        Ok(Info {
            version,
            socket,
            upstreams,
            errors,
        })
    }

    async fn call(
        &self,
        method: &str,
        params: Value,
        key: Option<IdempotencyKey>,
        upstream_id: Option<&str>,
    ) -> Result<Value, ApiaryError> {
        self.exchange_keyed(method, params, key, upstream_id).await
    }
}

/// 编解码错误按它自己的线上码与消息上报。
fn core_error(error: CoreError) -> ApiaryError {
    ApiaryError::new(error.code(), error.message().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::net::UnixListener;
    use tokio::runtime::{Builder, Runtime};

    #[test]
    fn response_line_counts_lf_and_classifies_eof() {
        runtime().block_on(async {
            for (length, newline, expected) in [
                (MAX_OUTPUT - 1, true, None),
                (MAX_OUTPUT, true, Some(ErrorCode::ResourceExhausted)),
                (
                    MAX_OUTPUT - 1,
                    false,
                    Some(ErrorCode::ManagementUnavailable),
                ),
                (MAX_OUTPUT, false, Some(ErrorCode::ResourceExhausted)),
            ] {
                let (mut reader, mut writer) = UnixStream::pair().unwrap();
                let send = tokio::spawn(async move {
                    let mut bytes = vec![b'a'; length];
                    if newline {
                        bytes.push(b'\n');
                    }
                    let _ = writer.write_all(&bytes).await;
                });
                let result = BridgeLink::new("test.sock").read_line(&mut reader).await;
                match expected {
                    None => assert_eq!(result.unwrap().len(), MAX_OUTPUT),
                    Some(code) => assert_eq!(result.unwrap_err().code, code),
                }
                drop(reader);
                send.await.unwrap();
            }
        });
    }

    /// 测试 socket 的进程内序列，避免同一测试进程内的临时文件重名。
    static TEST_SOCKETS: AtomicU64 = AtomicU64::new(0);

    fn socket_path() -> PathBuf {
        let serial = TEST_SOCKETS.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("apiary-link-{}-{serial}.sock", std::process::id()))
    }

    /// 单线程运行时：假桥的 accept 循环与客户端在同一线程上交替推进。
    fn runtime() -> Runtime {
        Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("测试运行时必须能创建")
    }

    /// 固定应答的假桥：每条连接读一行请求、回一行响应。
    async fn fake_bridge<F>(reply: F) -> PathBuf
    where
        F: Fn(&Value) -> Value + Send + 'static,
    {
        let path = socket_path();
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("假桥必须能绑定临时 socket");
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (read, mut write) = stream.into_split();
                let mut reader = BufReader::new(read);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    continue;
                }
                let request: Value =
                    serde_json::from_str(line.trim_end()).expect("请求必须是 JSON");
                let mut response = serde_json::to_vec(&reply(&request)).expect("响应必须可序列化");
                response.push(b'\n');
                write.write_all(&response).await.expect("响应必须能写出");
            }
        });
        path
    }

    /// 成功回帧，id 原样回显。
    fn ok(request: &Value, result: Value) -> Value {
        json!({ "v": 1, "id": request["id"], "result": result })
    }

    #[test]
    fn call_round_trips_method_and_params() {
        runtime().block_on(async {
            let path = fake_bridge(|request| {
                json!({
                    "v": 1,
                    "id": request["id"],
                    "result": {
                        "version": request["v"],
                        "method": request["method"],
                        "params": request["params"],
                    },
                })
            })
            .await;
            let result = BridgeLink::new(&path)
                .call("node.status", json!({ "detail": true }), None, None)
                .await
                .expect("桥应答正常时调用必须成功");
            assert_eq!(result["version"], json!(1), "信封版本必须是 1");
            assert_eq!(result["method"], json!("node.status"));
            assert_eq!(result["params"], json!({ "detail": true }));
            let _ = std::fs::remove_file(&path);
        });
    }

    /// 假桥把收到的原始请求帧原样回传，供测试用 `decode_request` 检查线上形状。
    async fn echo_request() -> PathBuf {
        let path = socket_path();
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("假桥必须能绑定临时 socket");
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (read, mut write) = stream.into_split();
                let mut reader = BufReader::new(read);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    continue;
                }
                let request: Value =
                    serde_json::from_str(line.trim_end()).expect("请求必须是 JSON");
                let mut response =
                    serde_json::to_vec(&json!({"v": 1, "id": request["id"], "result": request}))
                        .expect("响应必须可序列化");
                response.push(b'\n');
                write.write_all(&response).await.expect("响应必须能写出");
            }
        });
        path
    }

    #[test]
    fn keyed_calls_carry_the_idempotency_key_on_the_wire() {
        runtime().block_on(async {
            let path = echo_request().await;
            let key = IdempotencyKey::new("apiary-test-key-0001").expect("合法键");
            let echoed = BridgeLink::new(&path)
                .call("management.submit_op", json!({ "op": {} }), Some(key), None)
                .await
                .expect("假桥必须应答");
            let wire = echoed.to_string();
            let decoded =
                rpc::decode_request(wire.as_bytes()).expect("回显的请求必须能被 bee 侧解出");
            assert_eq!(
                decoded
                    .idempotency_key()
                    .map(ToString::to_string)
                    .as_deref(),
                Some("apiary-test-key-0001"),
                "带键的请求必须在线上携带该键"
            );
            assert_eq!(decoded.method(), "management.submit_op");

            let plain = BridgeLink::new(&path)
                .call("node.status", json!({}), None, None)
                .await
                .expect("假桥必须应答");
            let decoded =
                rpc::decode_request(plain.to_string().as_bytes()).expect("回显的请求必须能被解出");
            assert!(
                decoded.idempotency_key().is_none(),
                "不带键的请求不得凭空出现键"
            );
            let _ = std::fs::remove_file(&path);
        });
    }

    #[test]
    fn upstream_selector_is_only_present_when_requested() {
        runtime().block_on(async {
            let path = echo_request().await;
            let link = BridgeLink::new(&path);
            let key = IdempotencyKey::new("apiary-test-key-0001").expect("合法键");
            let selected = link
                .call(
                    "management.submit_op",
                    json!({"op": {}}),
                    Some(key),
                    Some("home"),
                )
                .await
                .expect("假桥必须应答");
            assert_eq!(selected["upstreamId"], "home");
            assert_eq!(selected["v"], 1);
            assert!(selected["id"].is_string());
            assert_eq!(selected["idempotency_key"], "apiary-test-key-0001");
            let plain = link
                .call("node.status", json!({}), None, None)
                .await
                .expect("假桥必须应答");
            assert!(plain.get("upstreamId").is_none());
            let _ = std::fs::remove_file(&path);
        });
    }

    /// 非法键在本地被拒绝：桥与 bee 都不会看到这个请求。
    #[test]
    fn invalid_idempotency_keys_are_rejected_before_any_round_trip() {
        // 太短、以非可打印字节（换行 / 制表）出现、以及 129 字节。
        for bad in ["", "short", "newline\nis-not-allowed", &"x".repeat(129)] {
            let error = IdempotencyKey::new(bad)
                .map(|_| ())
                .expect_err("非法键必须在本地被拒绝");
            assert_eq!(error.code(), ErrorCode::InvalidArgument);
        }
        // 边界是闭区间：16 与 128 个可打印字节都合法，空格（0x20）也算可打印。
        for good in [
            "a".repeat(16),
            "b".repeat(128),
            "has space please".to_owned(),
        ] {
            IdempotencyKey::new(good).expect("边界与可打印空格都必须合法");
        }
    }

    #[test]
    fn error_bodies_keep_the_bee_code() {
        runtime().block_on(async {
            let path = fake_bridge(|request| {
                json!({
                    "v": 1,
                    "id": request["id"],
                    "error": {
                        "code": "PERMISSION_DENIED",
                        "message": "admin key is not readable",
                        "retryable": false,
                    },
                })
            })
            .await;
            let error = BridgeLink::new(&path)
                .call("config.get", json!({}), None, None)
                .await
                .expect_err("错误回帧必须变成调用错误");
            assert_eq!(error.code, ErrorCode::PermissionDenied);
            assert_eq!(error.message, "admin key is not readable");
            assert!(!error.retryable);
            let _ = std::fs::remove_file(&path);
        });
    }

    #[test]
    fn known_codes_keep_the_upstream_retryable_flag() {
        runtime().block_on(async {
            let path = fake_bridge(|request| {
                json!({
                    "v": 1,
                    "id": request["id"],
                    "error": {
                        "code": "MANAGEMENT_UNAVAILABLE",
                        "message": "bee is not running",
                        "retryable": false,
                    },
                })
            })
            .await;
            let error = BridgeLink::new(&path)
                .call("node.status", json!({}), None, None)
                .await
                .expect_err("错误回帧必须变成调用错误");
            assert_eq!(error.code, ErrorCode::ManagementUnavailable);
            assert!(!error.retryable);
            let _ = std::fs::remove_file(&path);
        });
    }

    #[test]
    fn wait_timeout_keeps_error_details() {
        runtime().block_on(async {
            let path = fake_bridge(|request| {
                json!({
                    "v": 1,
                    "id": request["id"],
                    "error": {
                        "code": "WAIT_TIMEOUT",
                        "message": "Commit not observed before the deadline",
                        "retryable": true,
                        "details": {"state": "queued"},
                    },
                })
            })
            .await;
            let error = BridgeLink::new(&path)
                .call(
                    "management.wait_commit",
                    json!({"op_id": "ab".repeat(32), "timeout_ms": 0}),
                    None,
                    None,
                )
                .await
                .expect_err("错误回帧必须变成调用错误");
            let frame = serde_json::to_value(error).unwrap();
            assert_eq!(frame["code"], "WAIT_TIMEOUT");
            assert_eq!(frame["retryable"], true);
            assert_eq!(frame["details"], json!({"state": "queued"}));
            let _ = std::fs::remove_file(&path);
        });
    }

    #[test]
    fn missing_socket_is_management_unavailable_with_the_socket_path() {
        runtime().block_on(async {
            let path = socket_path();
            let link = BridgeLink::new(&path);
            let error = link
                .call("node.status", json!({}), None, None)
                .await
                .expect_err("没有 socket 时调用必须失败");
            assert_eq!(error.code, ErrorCode::from_wire("BRIDGE_DOWN"));
            assert!(error.retryable);
            assert!(
                error.message.contains(&path.display().to_string()),
                "错误原因必须指出具体 socket：{}",
                error.message
            );

            let probe_error = link.info().await.expect_err("没有 socket 时 info 必须失败");
            assert_eq!(probe_error.code, ErrorCode::from_wire("BRIDGE_DOWN"));
        });
    }

    #[test]
    fn invalid_params_are_rejected_without_touching_the_socket() {
        runtime().block_on(async {
            // 路径不存在：如果本地没有先拒绝，错误会是连接失败而不是参数错误。
            let link = BridgeLink::new(socket_path());
            let error = link
                .call("node.status", json!([1, 2, 3]), None, None)
                .await
                .expect_err("参数不是对象时必须失败");
            assert_eq!(error.code, ErrorCode::InvalidArgument);
        });
    }

    #[test]
    fn info_returns_the_bridge_upstream_list_without_changing_entries() {
        runtime().block_on(async {
            let expected = json!([
                {"id":"home", "networkId":"a", "enabled":true, "status":{"member":"reachable"}},
                {"id":"work", "networkId":"b", "enabled":false, "status":{"member":"unreachable"}}
            ]);
            let supplied = expected.clone();
            let path = fake_bridge(move |request| {
                assert_eq!(request["method"], "apiary.upstreams");
                ok(request, json!({"bridge":{"version":"0.1.0","socket":"/run/apiary/apiary.sock"}, "upstreams":supplied, "errors":[]}))
            }).await;
            let info = BridgeLink::new(&path).info().await.expect("upstream enumeration must be readable");
            assert_eq!(info.version, "0.1.0");
            assert_eq!(info.socket, "/run/apiary/apiary.sock");
            assert_eq!(serde_json::to_value(&info).unwrap()["upstreams"], expected);
            let _ = std::fs::remove_file(&path);
        });
    }

    #[test]
    fn info_preserves_valid_upstreams_and_registry_errors() {
        runtime().block_on(async {
            let path = fake_bridge(|request| {
                ok(
                    request,
                    json!({
                        "bridge":{"version":"0.1.0"},
                        "upstreams":[{"id":"home", "enabled":true}],
                        "errors":[{"instance":"bad","message":"invalid registry TOML"}]
                    }),
                )
            })
            .await;
            let info = BridgeLink::new(&path).info().await.unwrap();
            assert_eq!(info.upstreams, vec![json!({"id":"home", "enabled":true})]);
            assert_eq!(
                info.errors,
                vec![json!({"instance":"bad", "message":"invalid registry TOML"})]
            );
            let _ = std::fs::remove_file(&path);
        });
    }

    #[test]
    fn probe_returns_empty_upstreams_when_the_bridge_has_no_networks() {
        runtime().block_on(async {
            let path = fake_bridge(|request| {
                ok(
                    request,
                    json!({ "bridge": { "version": "0.1.0", "socket": "x" }, "upstreams": [], "errors": [] }),
                )
            })
            .await;
            let link = BridgeLink::new(&path);
            let info = link.probe().await.expect("桥应答网络枚举时探测必须成功");
            assert_eq!(info.version, "0.1.0");
            assert_eq!(info.socket, "x");
            assert!(info.upstreams.is_empty());
            assert_eq!(link.socket(), path);
            let _ = std::fs::remove_file(&path);
        });
    }

    #[test]
    fn probe_gives_up_quickly_when_the_bridge_never_replies() {
        runtime().block_on(async {
            let path = socket_path();
            let _ = std::fs::remove_file(&path);
            let listener = UnixListener::bind(&path).expect("必须能绑定临时 socket");
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    // 收下连接但永不响应：探测必须在有限期限内放弃。
                    tokio::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                        drop(stream);
                    });
                }
            });
            let started = std::time::Instant::now();
            let error = BridgeLink::new(&path)
                .probe()
                .await
                .expect_err("无应答时探测必须失败");
            assert_eq!(error.code, ErrorCode::ManagementUnavailable);
            assert!(error.message.contains("超时"), "{}", error.message);
            assert!(
                started.elapsed() < PROBE_TIMEOUT + std::time::Duration::from_secs(1),
                "探测必须在短期限内结束，实际 {:?}",
                started.elapsed()
            );
            let _ = std::fs::remove_file(&path);
        });
    }
}
