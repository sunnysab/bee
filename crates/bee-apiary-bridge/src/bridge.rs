//! 连接循环、空闲退出与请求分派。
//!
//! 协议与 bee 一致：逐行 JSON-RPC v1，方法名原样沿用。桥只做三件事：分级、本地方法、
//! 转发。转发出去的请求仍是客户端那一帧的规范化编码，因此 bee 端的错误码可以原样
//! 传回；响应帧的 `id` 一定回到客户端自己的 `id`，包括 bee 在认证失败时回的 `null`。
//!
//! 客户端断开或连续 30 秒没有新请求，桥就正常退出：systemd 的 socket 单元会为下一次
//! 连接拉起新实例。

use crate::{
    bee::{Bee, MemberCache, ProbeState, SocketBee},
    envelope,
    key::{self, KeyState},
    policy::{self, Route},
};
use bee_apiary_core::{
    Error, ErrorCode,
    rpc::{self, Hex, Id, MAX_INPUT, Request, Response},
};
use bee_core::management::Op;
use bee_local_config::network_registry::{self, Network, Registry};
use futures_util::{StreamExt, stream::FuturesUnordered};
use serde_json::json;
use std::{io, path::PathBuf, time::Duration};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};

// Each uncached member verification holds two connections; keep two of its eight slots free
// even when several registrations point at the same member socket within this enumeration.
const UPSTREAM_CONCURRENCY: usize = 3;
const UPSTREAM_DEADLINE: Duration = Duration::from_secs(3);

/// 诊断上游协议不匹配时回显的应答前缀字节数。
///
/// 足以覆盖 `{"v":1,...}` 与旧构建的 `{"event":"command_error",...}` 两种开头，
/// 又不会把一条长响应整段塞进错误消息。
const FRAME_PREFIX: usize = 24;

/// 桥的运行时配置。
pub struct BridgeConfig {
    /// 桥自己的监听路径；只用于健康报告，socket 由 systemd 单元创建并传递。
    pub socket: PathBuf,
    /// 无请求多久后退出。
    pub idle: Duration,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            socket: PathBuf::from("/run/apiary/apiary.sock"),
            idle: Duration::from_secs(30),
        }
    }
}

/// 一个已接受连接的桥，所有上游均来自注册表。
pub struct Bridge {
    config: BridgeConfig,
    registry: PathBuf,
    member_cache: MemberCache,
}

impl Bridge {
    /// 创建使用指定注册表目录的桥。
    pub fn new(config: BridgeConfig, registry: PathBuf) -> Self {
        Self {
            config,
            registry,
            member_cache: MemberCache::default(),
        }
    }

    /// 服务一个已接受的连接，直到客户端断开或空闲超时。
    pub async fn serve<S>(&self, stream: S) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let (read, mut write) = tokio::io::split(stream);
        let mut reader = BufReader::new(read);
        loop {
            let incoming =
                match tokio::time::timeout(self.config.idle, read_frame(&mut reader, MAX_INPUT))
                    .await
                {
                    Ok(result) => result?,
                    // 空闲超时：正常退出，让 systemd 回收本实例。
                    Err(_) => return Ok(()),
                };
            let (response, close) = match incoming {
                Incoming::Closed => return Ok(()),
                Incoming::TooLarge => (
                    Response::error(
                        None,
                        ErrorCode::RequestTooLarge,
                        "The request exceeds the input limit",
                    ),
                    true,
                ),
                Incoming::Frame(body) => (self.handle(&body).await, false),
            };
            write.write_all(&response.encode_bounded()).await?;
            write.write_all(b"\n").await?;
            write.flush().await?;
            if close {
                return Ok(());
            }
        }
    }

    /// 用 admin 私钥签治理 op 的签名输入。
    ///
    /// `management.prepare_op` 产出 `OP_SIGN_DOMAIN ‖ Op::body()`。桥校验签名域、
    /// 规范编码及提案所属网络和作者，然后用选定网络的 admin 私钥落签。
    fn sign_op(params: &serde_json::Value, network: &Network) -> Result<serde_json::Value, Error> {
        let field = params
            .get("signing_input_base64")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| Error::invalid("`signing_input_base64` is required"))?;
        let input = base64_decode(field)
            .ok_or_else(|| Error::invalid("`signing_input_base64` is not valid base64"))?;
        let op = Op::decode_signing_input(&input).map_err(|_| {
            Error::invalid("`signing_input_base64` is not a governance op signing input")
        })?;
        if Hex::new(op.claims.network).to_hex() != network.network {
            return Err(Error::invalid(
                "The governance op belongs to a different network",
            ));
        }
        let signer = network_signer(network);
        let key = signer.require()?;
        let public = key.public();
        if op.author_public != public {
            return Err(Error::invalid(
                "The governance op author does not match the admin signing key",
            ));
        }
        let signature = key.sign_bytes(&input);
        Ok(json!({
            "signature": Hex::<64>::new(signature).to_hex(),
            "public": Hex::<32>::new(public).to_hex(),
        }))
    }

    /// 处理一帧请求原文（不含 LF），返回响应。
    pub async fn handle(&self, body: &[u8]) -> Response {
        let (upstream, request) = match envelope::decode(body) {
            Ok(request) => request,
            Err(response) => return response,
        };
        let id = request.id().clone();
        let registry = match network_registry::load(&self.registry) {
            Ok(registry) => registry,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Registry::default(),
            Err(error) => {
                return Response::error(
                    Some(id),
                    ErrorCode::ManagementUnavailable,
                    format!("Cannot read network registry: {error}"),
                );
            }
        };
        if request.method() == policy::UPSTREAMS {
            return Response::result(id, self.upstreams(&registry).await);
        }
        let selected = match select_network(&registry, upstream.as_deref()) {
            Ok(selected) => selected,
            Err((code, message)) => return Response::error(Some(id), code, message),
        };
        let bee = network_bee(selected, &self.member_cache);
        match policy::route(request.method()) {
            Route::Member => forward_member_to(&bee, &request).await,
            Route::AdminRead | Route::AdminWrite => {
                let signer = network_signer(selected);
                forward_admin_to(&bee, &signer, &selected.network, &request).await
            }
            Route::Local => match request.method() {
                policy::HEALTH => {
                    let signer = network_signer(selected);
                    let reachable = bee.reachable().await;
                    Response::result(
                        id,
                        json!({
                            "bridge": self.bridge_info(),
                            "upstreamId": selected.instance,
                            "networkId": selected.network,
                            "bee": {"member_socket": selected.member_socket, "member_reachable": reachable.member == ProbeState::Reachable, "member_error": reachable.member_error, "admin_socket": selected.admin_socket, "admin_reachable": reachable.admin == ProbeState::Reachable},
                            "signer_ready": signer.ready(), "signer_state": signer.state(),
                            "signer_path": selected.signer_file,
                        }),
                    )
                }
                policy::SIGN_OP => match Self::sign_op(request.params(), selected) {
                    Ok(value) => Response::result(id, value),
                    Err(error) => failure(id, &error),
                },
                _ => Response::error(
                    Some(id),
                    ErrorCode::Unsupported,
                    "Systemd lifecycle is not available for registered networks",
                ),
            },
            Route::Unsupported => Response::error(
                Some(id),
                ErrorCode::Unsupported,
                "The apiary bridge does not expose this method",
            ),
        }
    }

    fn bridge_info(&self) -> serde_json::Value {
        json!({"version": env!("CARGO_PKG_VERSION"), "pid": std::process::id(), "socket": self.config.socket, "idle_seconds": self.config.idle.as_secs()})
    }

    async fn upstreams(&self, registry: &Registry) -> serde_json::Value {
        let mut completed: Vec<Option<serde_json::Value>> = std::iter::repeat_with(|| None)
            .take(registry.networks.len())
            .collect();
        let mut pending = registry.networks.iter().enumerate();
        let mut probes = FuturesUnordered::new();
        for (index, network) in pending.by_ref().take(UPSTREAM_CONCURRENCY) {
            probes.push(probe_upstream(index, network, &self.member_cache));
        }
        let _ = tokio::time::timeout(UPSTREAM_DEADLINE, async {
            while let Some((index, result)) = probes.next().await {
                completed[index] = Some(result);
                if let Some((next, network)) = pending.next() {
                    probes.push(probe_upstream(next, network, &self.member_cache));
                }
            }
        })
        .await;
        let upstreams: Vec<_> = registry.networks.iter().zip(completed).map(|(network, result)| {
            result.unwrap_or_else(|| json!({
                "id": network.instance, "label": network.name, "networkId": network.network,
                "enabled": network.enabled,
                "status": {"member": "unknown", "admin": "unknown", "signer": "unknown", "unit": "unknown"},
                "memberError": "Upstream enumeration deadline exceeded", "signerError": null,
            }))
        }).collect();
        let errors: Vec<_> = registry
            .errors
            .iter()
            .map(|error| json!({"instance": if error.path.parent() == Some(self.registry.as_path()) { error.path.file_stem().and_then(|name| name.to_str()) } else { None }, "path": error.path, "message": error.message}))
            .collect();
        json!({"bridge": self.bridge_info(), "upstreams": upstreams, "errors": errors})
    }
}

fn select_network<'a>(
    registry: &'a Registry,
    id: Option<&str>,
) -> Result<&'a Network, (ErrorCode, &'static str)> {
    if let Some(id) = id {
        return match registry
            .networks
            .iter()
            .find(|network| network.instance == id)
        {
            Some(network) if network.enabled => Ok(network),
            Some(_) => Err((
                ErrorCode::PermissionDenied,
                "The requested upstream is disabled",
            )),
            None => Err((
                ErrorCode::NotFound,
                "The requested upstream is not registered",
            )),
        };
    }
    if !registry.networks.iter().any(|network| network.enabled) {
        return Err((ErrorCode::NoUpstream, "No enabled upstream is registered"));
    }
    let mut enabled = registry.networks.iter().filter(|network| network.enabled);
    let network = enabled.next().expect("enabled network checked above");
    if enabled.next().is_some() {
        return Err((
            ErrorCode::InvalidArgument,
            "Specify upstreamId when multiple upstreams are enabled",
        ));
    }
    Ok(network)
}

fn network_bee<'a>(network: &'a Network, cache: &'a MemberCache) -> SocketBee<'a> {
    SocketBee::new(
        &network.member_socket,
        network.admin_socket.as_deref(),
        &network.network,
        cache,
    )
}

async fn probe_upstream(
    index: usize,
    network: &Network,
    cache: &MemberCache,
) -> (usize, serde_json::Value) {
    let reachable = network_bee(network, cache).reachable().await;
    let signer = network_signer(network);
    (
        index,
        json!({
            "id": network.instance, "label": network.name, "networkId": network.network,
            "enabled": network.enabled,
            "status": {
                "member": reachable.member.as_str(),
                "admin": reachable.admin.as_str(),
                "signer": if signer.ready() { "ready" } else { "unavailable" },
                "unit": "unknown"
            },
            "memberError": reachable.member_error,
            "signerError": if signer.ready() { None } else { Some(signer.state()) },
        }),
    )
}

fn network_signer(network: &Network) -> KeyState {
    let Some(path) = network.signer_file.as_deref() else {
        return KeyState::Missing;
    };
    let state = key::load(path);
    if matches!(&state, KeyState::Ready(key) if Some(key.public()) != network.admin_public_key) {
        KeyState::Invalid("Signing key does not match the member configuration's admin_public_key")
    } else {
        state
    }
}

async fn forward_member_to<B: Bee>(bee: &B, request: &Request) -> Response {
    let id = request.id().clone();
    if let Some(message) = policy::member_param_error(request.method(), request.params()) {
        return Response::error(Some(id), ErrorCode::InvalidArgument, message);
    }
    let encoded = match request.encode() {
        Ok(bytes) => bytes,
        Err(error) => return failure(id, &error),
    };
    let outcome = rpc::within_deadline(request.method(), bee.member(&encoded)).await;
    relay(outcome, id)
}

struct NetworkSigner<'a> {
    key: &'a dyn key::Signer,
    network: &'a str,
}

impl key::Signer for NetworkSigner<'_> {
    fn sign(
        &self,
        challenge: &bee_apiary_core::auth::Challenge,
        request: &[u8],
    ) -> Result<Vec<u8>, Error> {
        if challenge.network.to_hex() != self.network {
            return Err(Error::rejected(
                ErrorCode::Unauthenticated,
                "Admin socket belongs to a different network",
            ));
        }
        self.key.sign(challenge, request)
    }
}

async fn forward_admin_to<B: Bee>(
    bee: &B,
    key: &KeyState,
    network: &str,
    request: &Request,
) -> Response {
    let id = request.id().clone();
    let key = match key.require() {
        Ok(key) => key,
        Err(error) => return failure(id, &error),
    };
    let encoded = match request.encode() {
        Ok(bytes) => bytes,
        Err(error) => return failure(id, &error),
    };
    let signer = NetworkSigner { key, network };
    let outcome = rpc::within_deadline(request.method(), bee.admin(&encoded, &signer)).await;
    relay(outcome, id)
}

/// 一次读取的结果。
enum Incoming {
    /// 完整一行请求原文（已去掉 LF）。
    Frame(Vec<u8>),
    /// 一行超过输入上限。
    TooLarge,
    /// 客户端在行结束前断开。
    Closed,
}

/// 读取一行请求；`limit` 是不含 LF 的字节上限。
async fn read_frame<R: AsyncBufRead + Unpin>(reader: &mut R, limit: usize) -> io::Result<Incoming> {
    let mut line = Vec::new();
    let read = (&mut *reader)
        .take((limit + 1) as u64)
        .read_until(b'\n', &mut line)
        .await?;
    if read == 0 {
        return Ok(Incoming::Closed);
    }
    if line.last() != Some(&b'\n') {
        // 没有换行:要么客户端没写完就断开,要么这一行超过上限。
        return Ok(if line.len() > limit {
            Incoming::TooLarge
        } else {
            Incoming::Closed
        });
    }
    line.pop();
    Ok(if line.len() > limit {
        Incoming::TooLarge
    } else {
        Incoming::Frame(line)
    })
}

/// 把转发结果变成响应。
fn relay(outcome: Result<Result<Vec<u8>, Error>, Error>, id: Id) -> Response {
    match outcome {
        Ok(Ok(reply)) => match Response::decode(&reply) {
            Ok(response) if response.id() == Some(&id) => response,
            // bee 认证失败时回 `id: null`；保留完整错误体，关联客户端自己的 id。
            Ok(response) if response.error_body().is_some() => response.with_id(id),
            Ok(_) => Response::error(
                Some(id),
                ErrorCode::Internal,
                "bee replied with a different request id",
            ),
            // 解码失败只说明一件事：这一行不是本版本的管理协议帧。桥不猜原因——`ResultUnknown`
            // 会让界面把「版本不匹配」读成「结果未知」，于是用户重试而不是去看二进制版本。
            Err(_) => Response::error(
                Some(id),
                ErrorCode::UpstreamProtocolMismatch,
                format!(
                    "bee replied with a frame that is not management RPC v1: {} bytes, prefix {}",
                    reply.len(),
                    frame_prefix(&reply)
                ),
            ),
        },
        Ok(Err(error)) | Err(error) => failure(id, &error),
    }
}

/// 应答帧前 [`FRAME_PREFIX`] 字节的十六进制，供运维对照上游实际发出的内容。
///
/// 只取前缀：应答可能很大，而首字节已经足够区分 `{"event":"command_error"...}`
/// 与合法响应；不在这里做任何解码或转义，避免对不可信字节做额外处理。
fn frame_prefix(reply: &[u8]) -> String {
    let take = reply.len().min(FRAME_PREFIX);
    let mut text = String::with_capacity(take * 2 + 3);
    for byte in &reply[..take] {
        text.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        text.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
    }
    if reply.len() > take {
        text.push_str("...");
    }
    text
}

/// 把内部失败变成错误响应。
fn failure(id: Id, error: &Error) -> Response {
    Response::error(Some(id), error.code(), error.message().to_owned())
}

/// 标准 alphabet 的 base64 解码，含 `=` 填充。
///
/// 桥只需要解 `management.prepare_op` 产出的标准 base64；这里手写实现是为了不引入
/// 新依赖，也不接受 URL-safe alphabet 或缺失填充的变体——只接受一种写法，与
/// `management_rpc::signing_input_base64` 的输出一一对应。
fn base64_decode(text: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(4) || bytes.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (index, group) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let last = index == bytes.len() / 4 - 1;
        let mut values = [0u8; 4];
        let mut padding = 0usize;
        for (slot, byte) in values.iter_mut().zip(group) {
            match byte {
                b'=' if padding == 0 || padding == 1 => {
                    // `=` 只允许出现在最后一组的末尾，且最多两个。
                    if !last {
                        return None;
                    }
                    padding += 1;
                    *slot = 0;
                }
                b'=' => return None,
                byte if padding > 0 => {
                    let _ = byte;
                    // 填充之后不能再有数据字符。
                    return None;
                }
                byte => {
                    *slot = ALPHABET.iter().position(|candidate| candidate == byte)? as u8;
                }
            }
        }
        let triple = (u32::from(values[0]) << 18)
            | (u32::from(values[1]) << 12)
            | (u32::from(values[2]) << 6)
            | u32::from(values[3]);
        out.push((triple >> 16) as u8);
        if padding < 2 {
            out.push((triple >> 8) as u8);
        }
        if padding < 1 {
            out.push(triple as u8);
        }
        // 填充后的低位必须为零，拒绝非规范编码。
        if padding == 2 && triple & 0xffff != 0 {
            return None;
        }
        if padding == 1 && triple & 0xff != 0 {
            return None;
        }
    }
    Some(out)
}

#[cfg(test)]
mod registry_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TestBee {
        calls: AtomicUsize,
        reply: Vec<u8>,
    }

    impl Bee for TestBee {
        async fn member(&self, _: &[u8]) -> Result<Vec<u8>, Error> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(self.reply.clone())
        }

        async fn admin(&self, _: &[u8], _: &dyn key::Signer) -> Result<Vec<u8>, Error> {
            Err(Error::invalid("unexpected admin call"))
        }

        async fn reachable(&self) -> crate::bee::Reachability {
            crate::bee::Reachability::default()
        }
    }

    #[tokio::test]
    async fn member_forwarding_refuses_invalid_params_and_malformed_responses() {
        let bee = TestBee {
            calls: AtomicUsize::new(0),
            reply: b"not an RPC frame".to_vec(),
        };
        let invalid = Request::new(
            Id::new("x").unwrap(),
            rpc::Method::new("management.head").unwrap(),
            json!({"author_public":"abc"}),
        )
        .unwrap();
        assert_eq!(
            forward_member_to(&bee, &invalid)
                .await
                .error_body()
                .unwrap()
                .code,
            ErrorCode::InvalidArgument
        );
        assert_eq!(bee.calls.load(Ordering::Relaxed), 0);
        let valid = Request::new(
            Id::new("x").unwrap(),
            rpc::Method::new("node.status").unwrap(),
            json!({}),
        )
        .unwrap();
        assert_eq!(
            forward_member_to(&bee, &valid)
                .await
                .error_body()
                .unwrap()
                .code,
            ErrorCode::UpstreamProtocolMismatch
        );
        assert_eq!(bee.calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn relay_preserves_wait_timeout_and_operation_status() {
        let frame = json!({
            "v": 1,
            "id": "wait",
            "error": {
                "code": "WAIT_TIMEOUT",
                "message": "Commit not observed before the deadline",
                "retryable": true,
                "details": {
                    "op_id": "ab".repeat(32), "state": "unknown", "committed": false,
                    "commit": null, "materialized": false, "business_materialized": false,
                    "head": {"ready": true}
                }
            }
        });
        let response = relay(
            Ok(Ok(serde_json::to_vec(&frame).unwrap())),
            Id::new("wait").unwrap(),
        );
        assert_eq!(response.error_body().unwrap().code, ErrorCode::WaitTimeout);
        assert_eq!(serde_json::to_value(response).unwrap(), frame);
    }

    #[test]
    fn relay_preserves_terminal_resource_exhaustion() {
        for reply_id in [json!("write"), json!(null)] {
            let mut frame = json!({
                "v": 1,
                "id": reply_id,
                "error": {
                    "code": "RESOURCE_EXHAUSTED", "message": "Request rejected", "retryable": false
                }
            });
            let response = relay(
                Ok(Ok(serde_json::to_vec(&frame).unwrap())),
                Id::new("write").unwrap(),
            );
            frame["id"] = json!("write");
            assert_eq!(serde_json::to_value(response).unwrap(), frame);
        }
    }

    fn network(instance: &str) -> Network {
        Network {
            instance: instance.into(),
            name: instance.into(),
            network: "01".repeat(32),
            member_config: "/tmp/member.toml".into(),
            enabled: true,
            signer_file: None,
            member_socket: "/tmp/member.sock".into(),
            admin_socket: Some("/tmp/admin.sock".into()),
            admin_public_key: None,
        }
    }

    #[tokio::test]
    async fn all_disabled_registrations_remain_visible() {
        let mut item = network("home");
        item.enabled = false;
        item.member_socket = "/dev/null/member.sock".into();
        item.admin_socket = None;
        let registry = Registry {
            networks: vec![item],
            errors: vec![],
        };
        let bridge = Bridge::new(BridgeConfig::default(), "/registry".into());
        let result = bridge.upstreams(&registry).await;
        assert_eq!(result["upstreams"][0]["id"], "home");
        assert_eq!(result["upstreams"][0]["enabled"], false);
        assert_eq!(result["errors"], json!([]));
    }

    #[tokio::test]
    async fn valid_registration_and_registry_errors_are_both_reported() {
        let mut item = network("home");
        item.member_socket = "/dev/null/member.sock".into();
        item.admin_socket = None;
        let registry = Registry {
            networks: vec![item],
            errors: vec![network_registry::EntryError {
                path: "/registry/bad.toml".into(),
                message: "invalid registry TOML".into(),
            }],
        };
        let bridge = Bridge::new(BridgeConfig::default(), "/registry".into());
        let result = bridge.upstreams(&registry).await;
        assert_eq!(result["upstreams"][0]["id"], "home");
        assert_eq!(result["errors"][0]["instance"], "bad");
        assert_eq!(result["errors"][0]["message"], "invalid registry TOML");
    }

    /// The registry loader requires root-owned entries; run this in a user namespace.
    #[tokio::test]
    #[ignore = "requires root or unshare --user --map-root-user"]
    async fn invalid_registration_does_not_block_valid_member() {
        use bee_core::{
            identity::Identity,
            membership::{Ticket, TicketClaims},
        };
        use tokio::{
            io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
            net::UnixListener,
        };

        let root =
            std::env::temp_dir().join(format!("bee-bridge-isolation-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let registry = root.join("registry");
        std::fs::create_dir(&registry).unwrap();
        std::fs::set_permissions(&registry, std::fs::Permissions::from_mode(0o755)).unwrap();
        let ticket_path = root.join("ticket");
        let member_path = root.join("member.toml");
        let socket_path = root.join("member.sock");
        let issuer = Identity::generate().unwrap();
        let ticket = Ticket::sign(
            TicketClaims {
                network: [1; 32],
                subject: issuer.public(),
                revision: 1,
                not_before: 1,
                expires: u64::MAX,
                relay: false,
                data: true,
                revoked: false,
            },
            &issuer,
        )
        .unwrap();
        std::fs::write(&ticket_path, ticket.encode().unwrap()).unwrap();
        std::fs::set_permissions(&ticket_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(
            &member_path,
            format!(
                "ticket_file = '{}'\ncontrol_socket = '{}'\n",
                ticket_path.display(),
                socket_path.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&member_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let valid = registry.join("home.toml");
        std::fs::write(
            &valid,
            format!(
                "instance = 'home'\nname = 'Home'\nnetwork = '{}'\nmember_config = '{}'\n",
                "01".repeat(32),
                member_path.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&valid, std::fs::Permissions::from_mode(0o644)).unwrap();
        let bad = registry.join("bad.toml");
        std::fs::write(&bad, "invalid = [").unwrap();
        std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o644)).unwrap();

        let listener = UnixListener::bind(&socket_path).unwrap();
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (read, mut write) = stream.into_split();
                    let mut line = String::new();
                    if BufReader::new(read).read_line(&mut line).await.unwrap() == 0 {
                        return;
                    }
                    let request: serde_json::Value = serde_json::from_str(&line).unwrap();
                    let response = json!({"v": 1, "id": request["id"], "result": {"network_id": "01".repeat(32), "marker": "home"}});
                    write
                        .write_all(format!("{response}\n").as_bytes())
                        .await
                        .unwrap();
                });
            }
        });
        let bridge = Bridge::new(BridgeConfig::default(), registry);
        let list = bridge
            .handle(br#"{"v":1,"id":"list","method":"apiary.upstreams","params":{}}"#)
            .await;
        let list = list.result_value().unwrap();
        assert_eq!(list["upstreams"].as_array().unwrap().len(), 1);
        assert_eq!(list["upstreams"][0]["id"], "home");
        assert_eq!(list["errors"].as_array().unwrap().len(), 1);
        assert_eq!(list["errors"][0]["instance"], "bad");
        let status = bridge
            .handle(
                br#"{"v":1,"id":"status","method":"node.status","params":{},"upstreamId":"home"}"#,
            )
            .await;
        assert_eq!(status.result_value().unwrap()["marker"], "home");
        let implicit = bridge
            .handle(br#"{"v":1,"id":"implicit","method":"node.status","params":{}}"#)
            .await;
        assert_eq!(implicit.result_value().unwrap()["marker"], "home");
        let missing = bridge.handle(br#"{"v":1,"id":"missing","method":"node.status","params":{},"upstreamId":"missing"}"#).await;
        assert_eq!(missing.error_body().unwrap().code, ErrorCode::NotFound);
        server.abort();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn partial_deadline_keeps_unfinished_upstreams_unknown() {
        let path = std::env::temp_dir().join(format!(
            "bee-stall-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let registry = Registry {
            networks: (0..64)
                .map(|index| {
                    let mut item = network(&format!("net-{index}"));
                    item.member_socket = if index == 0 {
                        "/dev/null/member.sock".into()
                    } else {
                        path.clone()
                    };
                    item.admin_socket = None;
                    item
                })
                .collect(),
            errors: vec![],
        };
        let bridge = Bridge::new(BridgeConfig::default(), "/registry".into());
        let started = tokio::time::Instant::now();
        let result = bridge.upstreams(&registry).await;
        let elapsed = started.elapsed();
        let entries = result["upstreams"].as_array().unwrap();
        assert_eq!(entries.len(), 64);
        assert!(elapsed <= UPSTREAM_DEADLINE);
        assert_eq!(entries[0]["status"]["member"], "unreachable");
        assert!(
            entries
                .iter()
                .skip(1)
                .all(|entry| entry["status"]["member"] == "unknown")
        );
        let attempted = entries
            .iter()
            .filter(|entry| entry["memberError"] == "Member network verification timed out")
            .count();
        let unfinished = entries
            .iter()
            .filter(|entry| entry["memberError"] == "Upstream enumeration deadline exceeded")
            .count();
        assert!(
            attempted >= UPSTREAM_CONCURRENCY,
            "concurrent probes must make progress: {attempted}"
        );
        assert!(unfinished > 0, "deadline must preserve unfinished entries");
        println!(
            "PARTIAL_TIMEOUT completed=unreachable attempted={attempted} unfinished={unfinished} elapsed={elapsed:?}"
        );
        drop(listener);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn implicit_selection_requires_exactly_one_enabled_network() {
        let mut registry = Registry::default();
        registry.networks.push(network("home"));
        assert_eq!(select_network(&registry, None).unwrap().instance, "home");
        registry.networks.push(network("work"));
        assert_eq!(
            select_network(&registry, None).unwrap_err().0,
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            select_network(&registry, Some("missing")).unwrap_err().0,
            ErrorCode::NotFound
        );
        registry.networks[1].enabled = false;
        assert_eq!(select_network(&registry, None).unwrap().instance, "home");
        assert_eq!(
            select_network(&registry, Some("work")).unwrap_err().0,
            ErrorCode::PermissionDenied
        );
        registry.networks[0].enabled = false;
        assert_eq!(
            select_network(&registry, None).unwrap_err().0,
            ErrorCode::NoUpstream
        );
        assert_eq!(
            select_network(&registry, Some("home")).unwrap_err().0,
            ErrorCode::PermissionDenied
        );
        assert_eq!(
            select_network(&registry, Some("missing")).unwrap_err().0,
            ErrorCode::NotFound
        );
    }

    #[test]
    fn each_signer_must_match_its_network_public_key() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        use bee_core::management::{Action, Claims, MAX_OP, PERMANENT, RemoveMember};

        let directory =
            std::env::temp_dir().join(format!("bee-bridge-signers-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let a = directory.join("a");
        let b = directory.join("b");
        std::fs::write(&a, [1u8; 32]).unwrap();
        std::fs::write(&b, [2u8; 32]).unwrap();
        std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&b, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut item = network("home");
        item.admin_public_key = Some(key::load(&a).require().unwrap().public());
        item.signer_file = Some(a.clone());
        let state = network_signer(&item);
        assert!(state.ready());
        let mut op = Op {
            claims: Claims {
                network: [1; 32],
                epoch: 1,
                author_seq: 1,
                issued: 1,
                expires: PERMANENT,
                capability_proof: [0; 32],
                parents: vec![],
            },
            author_public: item.admin_public_key.unwrap(),
            action: Action::RemoveMember(RemoveMember { node: [3; 32] }),
            signature: [0; 64],
        };
        let input = op.signing_input().unwrap();
        let params = |bytes: &[u8]| json!({"signing_input_base64": STANDARD.encode(bytes)});
        let valid = params(&input);
        let signed = Bridge::sign_op(&valid, &item).unwrap();
        assert_eq!(signed["public"], Hex::new(op.author_public).to_hex());
        op.signature = *Hex::<64>::from_hex(signed["signature"].as_str().unwrap())
            .unwrap()
            .bytes();
        assert!(op.verify([1; 32], 1, 1).is_ok());
        let mismatched = NetworkSigner {
            key: state.require().unwrap(),
            network: &item.network,
        };
        assert!(
            key::Signer::sign(
                &mismatched,
                &bee_apiary_core::auth::Challenge::new([2; 32], [0; 32]),
                b"{}"
            )
            .is_err()
        );
        let domain = b"mesh-config-op-v1\0";
        let naked_body = input.strip_prefix(domain).unwrap();
        let mut wrong_domain = input.clone();
        wrong_domain[0] ^= 1;
        let mut oversized = input.clone();
        oversized.resize(domain.len() + MAX_OP + 1, 0);
        let mut trailing = input.clone();
        trailing.push(0);
        let mut wrong_author = op;
        wrong_author.author_public = key::load(&b).require().unwrap().public();
        for (case, body) in [
            ("missing", json!({})),
            (
                "invalid base64",
                json!({"signing_input_base64": "not base64!"}),
            ),
            ("empty", params(b"")),
            ("plain text", params(b"example")),
            ("no domain", params(naked_body)),
            ("wrong domain", params(&wrong_domain)),
            ("oversized body", params(&oversized)),
            ("domain only", params(domain)),
            ("truncated body", params(&input[..input.len() - 1])),
            ("trailing byte", params(&trailing)),
            (
                "wrong author",
                params(&wrong_author.signing_input().unwrap()),
            ),
        ] {
            assert_eq!(
                Bridge::sign_op(&body, &item).unwrap_err().code(),
                ErrorCode::InvalidArgument,
                "{case}"
            );
        }
        let registry = Registry {
            networks: vec![
                item.clone(),
                Network {
                    instance: "work".into(),
                    network: "02".repeat(32),
                    ..item.clone()
                },
            ],
            errors: vec![],
        };
        let selected = select_network(&registry, Some("work")).unwrap();
        assert!(network_signer(selected).ready());
        assert_eq!(
            Bridge::sign_op(&valid, selected).unwrap_err().code(),
            ErrorCode::InvalidArgument
        );

        item.signer_file = Some(b);
        assert!(network_signer(&item).state().contains("does not match"));
        assert_eq!(
            Bridge::sign_op(&valid, &item).unwrap_err().code(),
            ErrorCode::SignerUnavailable
        );
        item.signer_file = None;
        assert!(!network_signer(&item).ready());
        assert_eq!(
            Bridge::sign_op(&valid, &item).unwrap_err().code(),
            ErrorCode::SignerUnavailable
        );
        std::fs::remove_dir_all(directory).unwrap();
    }
}
