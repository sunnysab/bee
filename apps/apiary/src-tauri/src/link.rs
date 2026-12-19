//! 桌面端的节点链路：直接读取本机网络注册表并连接 bee socket。
//!
//! Apiary 以登录用户身份运行。网络注册表 `/etc/bee/networks.d` 是 root 所有的公开
//! 元数据；成员与 admin socket 允许本机用户连接，admin 请求仍需用 apiary 组可读的
//! 私钥完成挑战签名，私钥必须与网络注册项及成员配置的 `admin_public_key` 一致。
//!
//! 每次调用按需新建一条到成员或 admin socket 的连接，一条请求一次往返；请求与响应
//! 的编解码、期限与错误码复用 [`bee_apiary_core::rpc`]。

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use bee_apiary_core::{
    Error as CoreError, ErrorCode,
    auth::Challenge,
    rpc::{self, Hex, Id, IdempotencyKey, Method, Request, Response},
};
use bee_core::management::Op;
use bee_local_config::network_registry::{self, EntryError, PublicNetwork, Registry};
use futures_util::{StreamExt, stream::FuturesUnordered};
use serde_json::{Value, json};
use tokio::time::timeout;

use crate::commands::{ApiaryError, Info, NodeLink};

mod key;
mod policy;
mod socket;

use key::KeyState;
use policy::Route;
use socket::{Bee, MemberCache, ProbeState, SocketBee};

/// 本机公开网络注册表目录。
pub const REGISTRY_DIRECTORY: &str = network_registry::DIRECTORY;

/// 留出时间给成员探测，仍早于普通 RPC 的五秒期限。
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(4);

/// 每个网络探测最多占用的并发连接数。
const UPSTREAM_CONCURRENCY: usize = 3;
/// 整个网络枚举的探测期限。
const UPSTREAM_DEADLINE: Duration = Duration::from_secs(3);
/// 诊断上游协议不匹配时回显的应答前缀字节数。
const FRAME_PREFIX: usize = 24;

/// 请求 id 的进程内递增序列；每次调用只用于把响应配回请求。
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn next_id() -> Id {
    let serial = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    Id::new(serial.to_string()).expect("十进制序列总是合法的请求 id")
}

/// 直接访问本机 bee socket 的管理链路。
#[derive(Debug, Clone)]
pub struct DirectLink {
    registry: PathBuf,
    member_cache: Arc<MemberCache>,
}

impl DirectLink {
    /// 指向指定注册表目录；测试与非常规安装使用。
    pub fn new(registry: impl Into<PathBuf>) -> Self {
        Self {
            registry: registry.into(),
            member_cache: Arc::new(MemberCache::default()),
        }
    }

    /// 实际使用的网络注册表目录。
    pub fn registry(&self) -> &Path {
        &self.registry
    }

    /// 有界探测：读取注册表并枚举网络。
    pub async fn probe(&self) -> Result<Info, ApiaryError> {
        match timeout(PROBE_TIMEOUT, self.info()).await {
            Ok(result) => result,
            Err(_) => Err(ApiaryError::management_unavailable(format!(
                "探测网络注册表 {} 超时（{} 毫秒）",
                self.registry.display(),
                PROBE_TIMEOUT.as_millis()
            ))),
        }
    }

    /// 读取公开注册表；目录不存在按空注册表处理。
    async fn load_registry(&self) -> Result<Registry<PublicNetwork>, ApiaryError> {
        match network_registry::load_public(&self.registry) {
            Ok(registry) => Ok(registry),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Registry::default()),
            Err(error) => Err(ApiaryError::management_unavailable(format!(
                "无法读取网络注册表 {}：{error}",
                self.registry.display()
            ))),
        }
    }

    /// 注册项加载错误转成前端结构；路径仍可指向目录外的成员配置。
    fn registry_errors(&self, errors: &[EntryError]) -> Vec<Value> {
        errors
            .iter()
            .map(|error| {
                json!({
                    "instance": if error.path.parent() == Some(self.registry.as_path()) {
                        error.path.file_stem().and_then(|name| name.to_str())
                    } else {
                        None
                    },
                    "path": error.path,
                    "message": error.message,
                })
            })
            .collect()
    }

    async fn info_inner(&self) -> Result<Info, ApiaryError> {
        let registry = self.load_registry().await?;
        let upstreams = self.upstreams(&registry).await;
        let errors = self.registry_errors(&registry.errors);
        Ok(Info {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            registry: self.registry.display().to_string(),
            upstreams,
            errors,
        })
    }

    async fn upstreams(&self, registry: &Registry<PublicNetwork>) -> Vec<Value> {
        let mut completed: Vec<Option<Value>> = std::iter::repeat_with(|| None)
            .take(registry.networks.len())
            .collect();
        let mut pending = registry.networks.iter().enumerate();
        let mut probes = FuturesUnordered::new();
        for (index, network) in pending.by_ref().take(UPSTREAM_CONCURRENCY) {
            probes.push(probe_upstream(index, network, &self.member_cache));
        }
        let _ = timeout(UPSTREAM_DEADLINE, async {
            while let Some((index, result)) = probes.next().await {
                completed[index] = Some(result);
                if let Some((next, network)) = pending.next() {
                    probes.push(probe_upstream(next, network, &self.member_cache));
                }
            }
        })
        .await;
        registry
            .networks
            .iter()
            .zip(completed)
            .map(|(network, result)| {
                result.unwrap_or_else(|| {
                    json!({
                        "id": network.instance,
                        "label": network.name,
                        "networkId": network.network,
                        "enabled": network.enabled,
                        "status": {
                            "member": "unknown",
                            "admin": "unknown",
                            "signer": "unknown",
                            "unit": "unknown"
                        },
                        "memberError": "Upstream enumeration deadline exceeded",
                        "signerError": null,
                    })
                })
            })
            .collect()
    }

    async fn health(
        &self,
        network: &PublicNetwork,
        bee: &SocketBee<'_>,
    ) -> Result<Value, ApiaryError> {
        let signer = network_signer(network);
        let reachable = bee.reachable().await;
        Ok(json!({
            "version": env!("CARGO_PKG_VERSION"),
            "registry": self.registry,
            "upstreamId": network.instance,
            "networkId": network.network,
            "bee": {
                "member_socket": network.member_socket,
                "member_reachable": reachable.member == ProbeState::Reachable,
                "member_error": reachable.member_error,
                "admin_socket": network.admin_socket,
                "admin_reachable": reachable.admin == ProbeState::Reachable,
            },
            "signer_ready": signer.ready(),
            "signer_state": signer.state(),
            "signer_path": network.signer_file,
        }))
    }

    /// 用 admin 私钥签治理 op 的签名输入。
    ///
    /// `management.prepare_op` 产出 `OP_SIGN_DOMAIN ‖ Op::body()`。这里校验签名域、
    /// 规范编码及提案所属网络和作者，然后用选定网络的 admin 私钥落签。
    fn sign_op(params: &Value, network: &PublicNetwork) -> Result<Value, ApiaryError> {
        let field = params
            .get("signing_input_base64")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ApiaryError::new(
                    ErrorCode::InvalidArgument,
                    "`signing_input_base64` is required",
                )
            })?;
        let input = base64_decode(field).ok_or_else(|| {
            ApiaryError::new(
                ErrorCode::InvalidArgument,
                "`signing_input_base64` is not valid base64",
            )
        })?;
        let op = Op::decode_signing_input(&input).map_err(|_| {
            ApiaryError::new(
                ErrorCode::InvalidArgument,
                "`signing_input_base64` is not a governance op signing input",
            )
        })?;
        if Hex::new(op.claims.network).to_hex() != network.network {
            return Err(ApiaryError::new(
                ErrorCode::InvalidArgument,
                "The governance op belongs to a different network",
            ));
        }
        let signer = network_signer(network);
        let key = signer.require().map_err(core_error)?;
        let public = key.public();
        if op.author_public != public {
            return Err(ApiaryError::new(
                ErrorCode::InvalidArgument,
                "The governance op author does not match the admin signing key",
            ));
        }
        let signature = key.sign_bytes(&input);
        Ok(json!({
            "signature": Hex::<64>::new(signature).to_hex(),
            "public": Hex::<32>::new(public).to_hex(),
        }))
    }

    async fn exchange_keyed(
        &self,
        method: &str,
        params: Value,
        key: Option<IdempotencyKey>,
        upstream_id: Option<&str>,
    ) -> Result<Value, ApiaryError> {
        let id = next_id();
        let method = Method::new(method).map_err(core_error)?;
        let mut request = Request::new(id, method, params).map_err(core_error)?;
        if let Some(key) = key {
            request = request.with_idempotency_key(key);
        }
        let registry = self.load_registry().await?;
        if request.method() == policy::UPSTREAMS {
            let upstreams = self.upstreams(&registry).await;
            let errors = self.registry_errors(&registry.errors);
            return Ok(json!({"upstreams": upstreams, "errors": errors}));
        }
        let selected = select_network(&registry, upstream_id)
            .map_err(|(code, message)| ApiaryError::new(code, message))?;
        let bee = network_bee(selected, &self.member_cache);
        match policy::route(request.method()) {
            Route::Member => forward_member_to(&bee, &request).await,
            Route::AdminRead | Route::AdminWrite => {
                let signer = network_signer(selected);
                forward_admin_to(&bee, &signer, &selected.network, &request).await
            }
            Route::Local => match request.method() {
                policy::HEALTH => self.health(selected, &bee).await,
                policy::SIGN_OP => Self::sign_op(request.params(), selected),
                _ => Err(ApiaryError::new(
                    ErrorCode::Unsupported,
                    "This local Apiary method is not supported",
                )),
            },
            Route::Unsupported => Err(ApiaryError::new(
                ErrorCode::Unsupported,
                "Apiary does not expose this method",
            )),
        }
    }
}

#[async_trait]
impl NodeLink for DirectLink {
    async fn info(&self) -> Result<Info, ApiaryError> {
        self.info_inner().await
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

fn select_network<'a>(
    registry: &'a Registry<PublicNetwork>,
    id: Option<&str>,
) -> Result<&'a PublicNetwork, (ErrorCode, &'static str)> {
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

fn network_bee<'a>(network: &'a PublicNetwork, cache: &'a MemberCache) -> SocketBee<'a> {
    SocketBee::new(
        network.member_socket.as_deref(),
        network.admin_socket.as_deref(),
        &network.network,
        cache,
    )
}

async fn probe_upstream(
    index: usize,
    network: &PublicNetwork,
    cache: &MemberCache,
) -> (usize, Value) {
    let reachable = network_bee(network, cache).reachable().await;
    let signer = network_signer(network);
    (
        index,
        json!({
            "id": network.instance,
            "label": network.name,
            "networkId": network.network,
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

fn network_signer(network: &PublicNetwork) -> KeyState {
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

struct NetworkSigner<'a> {
    key: &'a dyn key::Signer,
    network: &'a str,
}

impl key::Signer for NetworkSigner<'_> {
    fn sign(&self, challenge: &Challenge, request: &[u8]) -> Result<Vec<u8>, CoreError> {
        if challenge.network.to_hex() != self.network {
            return Err(CoreError::rejected(
                ErrorCode::Unauthenticated,
                "Admin socket belongs to a different network",
            ));
        }
        self.key.sign(challenge, request)
    }
}

async fn forward_member_to<B: Bee>(bee: &B, request: &Request) -> Result<Value, ApiaryError> {
    let id = request.id().clone();
    if let Some(message) = policy::member_param_error(request.method(), request.params()) {
        return Err(ApiaryError::new(ErrorCode::InvalidArgument, message));
    }
    let encoded = request.encode().map_err(core_error)?;
    let outcome = rpc::within_deadline(request.method(), bee.member(&encoded)).await;
    relay(outcome, id)
}

async fn forward_admin_to<B: Bee>(
    bee: &B,
    key: &KeyState,
    network: &str,
    request: &Request,
) -> Result<Value, ApiaryError> {
    let id = request.id().clone();
    let key = key.require().map_err(core_error)?;
    let encoded = request.encode().map_err(core_error)?;
    let signer = NetworkSigner { key, network };
    let outcome = rpc::within_deadline(request.method(), bee.admin(&encoded, &signer)).await;
    relay(outcome, id)
}

fn relay(
    outcome: Result<Result<Vec<u8>, CoreError>, CoreError>,
    id: Id,
) -> Result<Value, ApiaryError> {
    match outcome {
        Ok(Ok(reply)) => match Response::decode(&reply) {
            Ok(response) if response.id() == Some(&id) => response_value(response),
            // bee 认证失败时回 `id: null`；保留完整错误体并关联本次请求 id。
            Ok(response) if response.error_body().is_some() => {
                response_value(response.with_id(id))
            }
            Ok(_) => Err(ApiaryError::new(
                ErrorCode::Internal,
                "bee replied with a different request id",
            )),
            Err(_) => Err(ApiaryError::new(
                ErrorCode::UpstreamProtocolMismatch,
                format!(
                    "bee replied with a frame that is not management RPC v1: {} bytes, prefix {}",
                    reply.len(),
                    frame_prefix(&reply)
                ),
            )),
        },
        Ok(Err(error)) | Err(error) => Err(core_error(error)),
    }
}

fn response_value(response: Response) -> Result<Value, ApiaryError> {
    match response.error_body() {
        Some(body) => Err(ApiaryError::from_error_body(body)),
        None => response
            .result_value()
            .cloned()
            .ok_or_else(|| ApiaryError::new(ErrorCode::ResultUnknown, "响应没有结果")),
    }
}

/// 编解码错误按它自己的线上码与消息上报。
fn core_error(error: CoreError) -> ApiaryError {
    ApiaryError::new(error.code(), error.message().to_owned())
}

/// 应答帧前 [`FRAME_PREFIX`] 字节的十六进制，供运维对照上游实际发出的内容。
fn frame_prefix(reply: &[u8]) -> String {
    let take = reply.len().min(FRAME_PREFIX);
    let mut text = String::with_capacity(take * 2);
    for byte in &reply[..take] {
        text.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        text.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
    }
    if reply.len() > take {
        text.push_str("...");
    }
    text
}

/// 只接受非空的标准 alphabet 和规范填充。
fn base64_decode(text: &str) -> Option<Vec<u8>> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    if text.is_empty() {
        return None;
    }
    STANDARD.decode(text).ok()
}
