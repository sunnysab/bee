//! 桌面端的节点链路：直接读取本机网络注册表并连接 bee socket。
//!
//! Apiary 以登录用户身份运行。网络注册表 `/etc/bee/networks.d` 是 root 所有的公开
//! 元数据；成员与 admin socket 允许本机用户连接，admin 请求仍需用 apiary 组可读的
//! 私钥完成挑战签名，私钥必须与网络注册项及成员配置的 `admin_public_key` 一致。
//!
//! 每次调用按需新建一条到成员或 admin socket 的连接，一条请求一次往返；请求与响应的
//! 编解码、期限与错误码复用 `bee-control-protocol` 与 `bee-control-client`。

use std::{path::PathBuf, sync::Arc, time::Duration};

use async_trait::async_trait;
use bee_control_client::AdminSigner;
use bee_control_protocol::{
    Error as CoreError, ErrorCode,
    auth::Challenge,
    codec::{DecodedOutcome, decode_request, decode_response},
    deadline, expired, proto,
};
use bee_core::management::Op;
use bee_local_config::network_registry::{self, EntryError, PublicNetwork, Registry};
use futures_util::{StreamExt, stream::FuturesUnordered};
use tokio::time::{Instant, timeout};

use crate::commands::{ApiaryError, NodeLink};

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

async fn within_deadline<F>(method: &str, future: F) -> Result<F::Output, CoreError>
where
    F: Future,
{
    timeout(deadline(method), future)
        .await
        .map_err(|_| expired(method))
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

    /// 有界探测：读取注册表并枚举网络。
    pub async fn probe(&self) -> Result<proto::DesktopInfo, ApiaryError> {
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

    fn registry_errors(&self, errors: &[EntryError]) -> Vec<proto::DesktopRegistryError> {
        errors
            .iter()
            .map(|error| proto::DesktopRegistryError {
                instance: if error.path.parent() == Some(self.registry.as_path()) {
                    error
                        .path
                        .file_stem()
                        .and_then(|name| name.to_str())
                        .map(str::to_owned)
                } else {
                    None
                },
                path: Some(error.path.display().to_string()),
                message: Some(error.message.clone()),
            })
            .collect()
    }

    async fn info_inner(&self) -> Result<proto::DesktopInfo, ApiaryError> {
        let registry = self.load_registry().await?;
        Ok(proto::DesktopInfo {
            version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            registry: Some(self.registry.display().to_string()),
            upstreams: self.upstreams(&registry).await,
            errors: self.registry_errors(&registry.errors),
        })
    }

    async fn upstreams(&self, registry: &Registry<PublicNetwork>) -> Vec<proto::DesktopNetwork> {
        let mut completed: Vec<Option<proto::DesktopNetwork>> = std::iter::repeat_with(|| None)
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
                    desktop_network(
                        network,
                        "unknown",
                        "unknown",
                        "unknown",
                        Some("Upstream enumeration deadline exceeded".to_owned()),
                        None,
                    )
                })
            })
            .collect()
    }

    async fn health(&self, network: &PublicNetwork, bee: &SocketBee<'_>) -> proto::DesktopHealth {
        let signer = network_signer(network);
        let reachable = bee.reachable().await;
        proto::DesktopHealth {
            version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            registry: Some(self.registry.display().to_string()),
            upstream_id: Some(network.instance.clone()),
            network_id: Some(network.network.clone()),
            bee: Some(proto::DesktopSockets {
                member_socket: network
                    .member_socket
                    .as_ref()
                    .map(|p| p.display().to_string()),
                member_reachable: Some(reachable.member == ProbeState::Reachable),
                member_error: reachable.member_error,
                admin_socket: network
                    .admin_socket
                    .as_ref()
                    .map(|p| p.display().to_string()),
                admin_reachable: Some(reachable.admin == ProbeState::Reachable),
            }),
            signer_ready: Some(signer.ready()),
            signer_state: Some(signer.state().to_owned()),
            signer_path: network
                .signer_file
                .as_ref()
                .map(|p| p.display().to_string()),
        }
    }

    fn sign_op(
        input: &[u8],
        network: &PublicNetwork,
    ) -> Result<proto::DesktopSignature, ApiaryError> {
        let op = Op::decode_signing_input(input).map_err(|_| {
            ApiaryError::new(
                ErrorCode::InvalidArgument,
                "Input is not a governance op signing input",
            )
        })?;
        if bee_core::encoding::hex(&op.claims.network) != network.network {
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
        Ok(proto::DesktopSignature {
            signature: Some(key.sign_bytes(input).to_vec()),
            public: Some(public.to_vec()),
        })
    }
}

#[async_trait]
impl NodeLink for DirectLink {
    async fn info(&self) -> Result<proto::DesktopInfo, ApiaryError> {
        self.info_inner().await
    }

    async fn call(
        &self,
        request: proto::DesktopRequest,
    ) -> Result<proto::desktop_response::Result, ApiaryError> {
        use proto::{desktop_request::Call, desktop_response::Result as ResultBranch};
        let call = request.call.ok_or_else(|| {
            ApiaryError::new(ErrorCode::InvalidArgument, "Desktop request has no call")
        })?;
        if matches!(call, Call::Upstreams(_)) {
            return self.info_inner().await.map(ResultBranch::Upstreams);
        }
        // 读取选定网络或打开套接字前，先校验请求及转发权限。
        let decoded = match &call {
            Call::Request(bytes) => Some(
                decode_request(bytes)
                    .map_err(|error| ApiaryError::new(error.code(), error.message()))?,
            ),
            _ => None,
        };
        if let Some(decoded) = &decoded {
            if !matches!(
                policy::route(decoded.method.name),
                Route::Member | Route::AdminRead | Route::AdminWrite
            ) {
                return Err(ApiaryError::new(
                    ErrorCode::Unsupported,
                    "Apiary does not expose this method",
                ));
            }
            if let Some(message) = policy::member_param_error(&decoded.operation) {
                return Err(ApiaryError::new(ErrorCode::InvalidArgument, message));
            }
        }
        let registry = self.load_registry().await?;
        let selected = select_network(&registry, request.upstream_id.as_deref())
            .map_err(|(code, message)| ApiaryError::new(code, message))?;
        let bee = network_bee(selected, &self.member_cache);
        match call {
            Call::Health(_) => Ok(ResultBranch::Health(self.health(selected, &bee).await)),
            Call::SignOp(input) => Self::sign_op(&input, selected).map(ResultBranch::Signature),
            Call::Request(bytes) => {
                let decoded = decoded.expect("request decoded above");
                let method = decoded.method.name;
                let at = Instant::now() + deadline(method);
                let outcome = match policy::route(method) {
                    Route::Member => within_deadline(method, bee.member(&bytes, at)).await,
                    Route::AdminRead | Route::AdminWrite => {
                        let key = network_signer(selected);
                        let key = key.require().map_err(core_error)?;
                        let signer = NetworkSigner {
                            key,
                            network: &selected.network,
                        };
                        within_deadline(method, bee.admin(&bytes, &signer, at)).await
                    }
                    _ => unreachable!(),
                };
                relay(outcome, &decoded.id, decoded.method).map(ResultBranch::Response)
            }
            Call::Upstreams(_) => unreachable!(),
        }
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

fn desktop_network(
    network: &PublicNetwork,
    member: &str,
    admin: &str,
    signer: &str,
    member_error: Option<String>,
    signer_error: Option<String>,
) -> proto::DesktopNetwork {
    proto::DesktopNetwork {
        id: Some(network.instance.clone()),
        label: Some(network.name.clone()),
        network_id: Some(network.network.clone()),
        enabled: Some(network.enabled),
        status: Some(proto::DesktopStatus {
            member: Some(member.to_owned()),
            admin: Some(admin.to_owned()),
            signer: Some(signer.to_owned()),
            unit: Some("unknown".to_owned()),
        }),
        member_error,
        signer_error,
    }
}

async fn probe_upstream(
    index: usize,
    network: &PublicNetwork,
    cache: &MemberCache,
) -> (usize, proto::DesktopNetwork) {
    let reachable = network_bee(network, cache).reachable().await;
    let signer = network_signer(network);
    (
        index,
        desktop_network(
            network,
            reachable.member.as_str(),
            reachable.admin.as_str(),
            if signer.ready() {
                "ready"
            } else {
                "unavailable"
            },
            reachable.member_error,
            if signer.ready() {
                None
            } else {
                Some(signer.state().to_owned())
            },
        ),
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

impl AdminSigner for NetworkSigner<'_> {
    fn sign_request(&self, challenge: &Challenge, request: &[u8]) -> Result<[u8; 64], CoreError> {
        let Some(expected) = bee_core::encoding::decode::<6>(self.network) else {
            return Err(CoreError::rejected(
                ErrorCode::Unauthenticated,
                "Admin socket belongs to a different network",
            ));
        };
        if challenge.network != expected {
            return Err(CoreError::rejected(
                ErrorCode::Unauthenticated,
                "Admin socket belongs to a different network",
            ));
        }
        self.key.sign_request(challenge, request)
    }
}

fn relay(
    outcome: Result<Result<Vec<u8>, CoreError>, CoreError>,
    id: &str,
    meta: &'static bee_control_protocol::schema::MethodMeta,
) -> Result<Vec<u8>, ApiaryError> {
    let reply = match outcome {
        Ok(Ok(reply)) => reply,
        Ok(Err(error)) | Err(error) => return Err(core_error(error)),
    };
    let response = decode_response(&reply, Some(meta)).map_err(|_| {
        ApiaryError::new(
            ErrorCode::UpstreamProtocolMismatch,
            format!(
                "bee replied with a frame that is not management RPC v2: {} bytes, prefix {}",
                reply.len(),
                frame_prefix(&reply)
            ),
        )
    })?;
    if response.id.as_deref() != Some(id)
        && !(response.id.is_none()
            && matches!(response.outcome, DecodedOutcome::Error(body) if body.code==ErrorCode::Unauthenticated))
    {
        return Err(ApiaryError::new(
            ErrorCode::Internal,
            "bee replied with a different request id",
        ));
    }
    Ok(reply)
}

/// 编解码错误按它自己的线上码与消息上报。
fn core_error(error: CoreError) -> ApiaryError {
    ApiaryError::new(error.code(), error.message().to_owned())
}

/// 应答帧前 [`FRAME_PREFIX`] 字节的十六进制，供运维对照上游实际发出的内容。
fn frame_prefix(reply: &[u8]) -> String {
    let take = reply.len().min(FRAME_PREFIX);
    let mut text = bee_core::encoding::hex(&reply[..take]);
    if reply.len() > take {
        text.push_str("...");
    }
    text
}
