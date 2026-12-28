//! 本地管理 RPC 的逐操作授权与请求分派。
mod declarations;
mod handlers;
mod pages;
use handlers::*;
mod errors;

use crate::control_types::wire;
use bee_control_protocol::{
    CommitPersistedEvent,
    proto::{self, Response, request::Operation, response::Outcome as Reply},
};
use errors::failure;

use super::runtime;
#[cfg(target_os = "linux")]
use super::{
    admin_artifacts::{self, Authority, Rejoin},
    reload::{self, Reload},
};
use super::{
    audit,
    request_journal::{self, Journal},
};
use super::{
    connectivity,
    control::{AdminAccess, MAX_WAITERS},
};
#[cfg(test)]
pub(super) use crate::status::management_status;
use crate::{Node, management_rpc::*, status::HeadRef};
use bee_control_protocol::codec::DecodedRequest;
#[cfg(target_os = "linux")]
use bee_control_protocol::schema::{FieldKind, MessageStyle, OneofStyle, Schema, schema};
use bee_core::{Error, NodeId, Result, RpcFailure, management::*};
#[cfg(target_os = "linux")]
use bee_core::{
    membership::Ticket,
    service::{exposure::Lease, policy, registry},
};
#[cfg(target_os = "linux")]
use bee_local_config::toml_config::ConfigValue;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, de};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use tokio::sync::oneshot::Sender;
use tokio::task::JoinHandle;

type HmacSha256 = Hmac<Sha256>;
pub(super) const BAD: Error = Error::Rpc(RpcFailure::InvalidArgument);
const INTERNAL: Error = Error::Rpc(RpcFailure::Internal);
pub(super) const UNAVAILABLE: Error = Error::Governance(GovernanceError::Unavailable);
pub(super) const DENIED: Error = Error::Rpc(RpcFailure::PermissionDenied);
const TOKEN_MS: u64 = 60_000;
const PAGE_BYTES: usize = 224 * 1024;
/// 订阅整体期限与连接层一致；到期清理等待中的 oneshot。
const STREAM_MS: u64 = 60_000;
/// 落后超过这个 seq 数就无法连续发放，订阅方从新 head 重连。
const STREAM_LAG: u64 = 8;
/// owner 同时只保留这么多等待下一条提交的 oneshot，与连接配额一致。
use super::control::MAX_STREAMS;

pub(super) struct Request {
    id: String,
    method: Method,
    params: Operation,
    idempotency_key: Option<String>,
}

/// Reject ambiguous nested parameters before hashing or decoding any DTO.
pub(super) struct Unique(pub(super) Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = Unique;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("unambiguous JSON")
            }
            fn visit_unit<E: de::Error>(self) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_bool<E: de::Error>(self, value: bool) -> std::result::Result<Unique, E> {
                Ok(Unique(json!(value)))
            }
            fn visit_i64<E: de::Error>(self, value: i64) -> std::result::Result<Unique, E> {
                Ok(Unique(json!(value)))
            }
            fn visit_u64<E: de::Error>(self, value: u64) -> std::result::Result<Unique, E> {
                Ok(Unique(json!(value)))
            }
            fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<Unique, E> {
                Ok(Unique(json!(value)))
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Unique, A::Error> {
                let mut items = Vec::new();
                while let Some(Unique(value)) = seq.next_element()? {
                    items.push(value);
                }
                Ok(Unique(Value::Array(items)))
            }
            fn visit_map<A: de::MapAccess<'de>>(self, mut entries: A) -> std::result::Result<Unique, A::Error> {
                let mut object = serde_json::Map::new();
                while let Some((key, Unique(value))) = entries.next_entry()? {
                    if object.insert(key, value).is_some() {
                        return Err(de::Error::custom("duplicate key"));
                    }
                }
                Ok(Unique(Value::Object(object)))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

pub(super) fn parse_decoded(decoded: &DecodedRequest, admin: bool) -> Option<std::result::Result<Request, Response>> {
    let Some(method) = Method::from_operation(&decoded.operation) else {
        // 本地方法由 local_protocol 按同一生成枚举分支处理。
        return None;
    };
    let id = decoded.id.clone();
    if !admin && !method.is_public_read() {
        return Some(Err(error(id, "UNSUPPORTED", "Method or feature unavailable")));
    }
    Some(Ok(Request {
        id,
        method,
        params: decoded.operation.clone(),
        idempotency_key: decoded.idempotency_key.clone(),
    }))
}

pub(super) use super::control::{error, error_with_reason, result};

pub(super) struct Context<'a> {
    pub node: &'a mut Node,
    #[cfg(target_os = "linux")]
    pub connectivity: &'a mut connectivity::Config,
    pub wall: u64,
    pub now: u64,
    /// 当前 owner 运行表与本地入口事实：状态查询只读实际在跑的项，代理与 Exposure 启停从同一
    /// 处借出运行表、退役队列和业务命名空间身份；不建立连接，也不新建通道。
    #[cfg(target_os = "linux")]
    pub running: runtime::Running<'a>,
    #[cfg(target_os = "linux")]
    pub bridge: &'a super::bridge::Bridge,
    #[cfg(windows)]
    pub view: super::local_protocol::Context<'a>,
}

type Outcome = Result<Reply>;

/// 一次 keyed 写的审计关联：attempt 与 journal intent 同批持久化，终态与 journal 结果
/// 在同一个阻塞 worker 中落盘。审计未启用时全部为空操作。
pub(super) struct Trail {
    audit: Option<audit::Audit>,
    attempt: Option<u64>,
    principal: [u8; 32],
    method: Method,
}

impl Trail {
    /// 持久一条成功终态；审计已启用但 attempt 未持久化时返回错误，调用方不得报成功。
    pub(super) fn succeeded(&mut self, wall: u64) -> Result<()> {
        match self.attempt {
            Some(attempt) => self.append(wall, audit::Terminal::Succeeded { attempt }),
            None => self.missing(),
        }
    }

    fn failed(&mut self, wall: u64, reason: audit::Reason) -> Result<()> {
        match self.attempt {
            Some(attempt) => self.append(wall, audit::Terminal::Failed { attempt, reason }),
            None => self.missing(),
        }
    }

    pub(super) fn unknown(&mut self, wall: u64) -> Result<()> {
        match self.attempt {
            Some(attempt) => self.append(
                wall,
                audit::Terminal::Unknown {
                    attempt,
                    reason: audit::Reason::ResultUnknown,
                },
            ),
            None => self.missing(),
        }
    }

    fn cancelled(&mut self, wall: u64) -> Result<()> {
        match self.attempt {
            Some(attempt) => self.append(
                wall,
                audit::Terminal::Cancelled {
                    attempt,
                    reason: audit::Reason::Cancelled,
                },
            ),
            None => self.missing(),
        }
    }

    pub(super) fn enabled(&self) -> bool {
        self.audit.is_some()
    }

    fn append(&mut self, wall: u64, terminal: audit::Terminal) -> Result<()> {
        let method = audit::Method::from_rpc(self.method).expect("keyed method is in the fixed audit set");
        let Some(audit) = self.audit.as_mut() else {
            return Ok(());
        };
        audit
            .append(audit::Event {
                principal: self.principal,
                method,
                wall,
                terminal: Some(terminal),
            })
            .map(|_| ())
    }

    fn missing(&self) -> Result<()> {
        if self.audit.is_some() {
            Err(Error::Invalid("MANAGEMENT_AUDIT_UNAVAILABLE"))
        } else {
            Ok(())
        }
    }
}

/// 终态原因码只用管理 API 已稳定的错误码。
fn audit_reason(code: &str) -> audit::Reason {
    use audit::Reason;
    match code {
        "INVALID_ARGUMENT" => Reason::InvalidArgument,
        "PERMISSION_DENIED" => Reason::PermissionDenied,
        "NOT_FOUND" => Reason::NotFound,
        "CONFLICT" => Reason::Conflict,
        "IDEMPOTENCY_CONFLICT" => Reason::IdempotencyConflict,
        "RATE_LIMITED" => Reason::RateLimited,
        "REQUEST_TOO_LARGE" => Reason::RequestTooLarge,
        "RESOURCE_EXHAUSTED" => Reason::ResourceExhausted,
        "RESTART_REQUIRED" => Reason::RestartRequired,
        "SIGNER_UNAVAILABLE" => Reason::SignerUnavailable,
        "MANAGEMENT_UNAVAILABLE" => Reason::ManagementUnavailable,
        "MISSING_DEPENDENCY" => Reason::MissingDependency,
        "STALE_VERSION" => Reason::StaleVersion,
        "RESULT_UNKNOWN" | "REJOIN_PUBLISH_UNCERTAIN" => Reason::ResultUnknown,
        "UNSUPPORTED" => Reason::Unsupported,
        _ => Reason::Internal,
    }
}

/// intent 持久化失败时关闭已经落盘的 attempt：请求确定没有交付 owner，属于可证未执行。
fn close_attempt(
    log: &mut Option<audit::Audit>,
    principal: [u8; 32],
    method: audit::Method,
    wall: u64,
    attempt: Option<u64>,
    error: &Error,
) {
    let (Some(log), Some(attempt)) = (log.as_mut(), attempt) else {
        return;
    };
    let reason = if matches!(error, Error::Rpc(RpcFailure::ResourceExhausted)) {
        audit::Reason::ResourceExhausted
    } else {
        audit::Reason::Internal
    };
    if log
        .append(audit::Event {
            principal,
            method,
            wall,
            terminal: Some(audit::Terminal::Cancelled { attempt, reason }),
        })
        .is_err()
    {
        eprintln!("MANAGEMENT_AUDIT_TERMINAL_UNCONFIRMED");
    }
}

/// 关停专用固定告警：只在停机收尾使用，不输出请求参数。
#[cfg(target_os = "linux")]
pub(super) fn warn_observation(observed: Result<bool>) {
    match observed {
        Ok(true) => eprintln!("MANAGEMENT_RESULT_UNKNOWN"),
        Err(_) => eprintln!("MANAGEMENT_AUDIT_TERMINAL_UNCONFIRMED"),
        Ok(false) => {}
    }
}

use super::control::Subscription;

/// 一条订阅：只有位置、至多一个等待下一条提交的 oneshot，以及连接生命周期守卫。
/// `alive` 是 owner 侧的发送端，连接持有对应的接收端到结束；连接离开即 `is_closed`，
/// 两侧都不发送消息。没有缓冲、队列或快照。
struct Stream {
    number: u64,
    admin: AdminAccess,
    id: String,
    subscribed: bool,
    epoch: u64,
    seq: u64,
    deadline: u64,
    alive: tokio::sync::oneshot::Sender<()>,
    reply: Option<Sender<Response>>,
    event: Option<Sender<CommitPersistedEvent>>,
}

impl Stream {
    /// 连接已离开时接收端被丢弃；owner 侧的发送端 `is_closed` 即为真。
    fn alive(&self) -> bool {
        !self.alive.is_closed()
    }
}

/// 一次帧发放的前置条件结果。
enum Emit {
    /// 首帧：`epoch`、`seq` 与随帧返回的是同一个授权视图。
    Subscribed {
        epoch: u64,
        seq: u64,
        value: Box<Response>,
    },
    Frame {
        next: u64,
        value: CommitPersistedEvent,
    },
    Wait,
    Close(Error),
}

/// 首帧与后续帧都先在这条路径上对当前全网 `DELEGATE_ADMIN` 重新鉴权。
///
/// “提交进行中暂不发”只适用于已经登记过的后续帧：首帧的初始授权不可用立即失败。
fn stream_authorize(stream: &Stream, node: &Node, wall: u64) -> std::result::Result<(), Emit> {
    if let Err(err) = authorize(
        Method::EventsSubscribe,
        (&subscribe_value(), &mut Authorized::default()),
        Some(stream.admin),
        node,
        wall,
        false,
        #[cfg(target_os = "linux")]
        None,
    ) {
        let pause = stream.subscribed && node.management_pending();
        return Err(match (pause, err) {
            (
                true,
                Error::Governance(
                    GovernanceError::Unavailable | GovernanceError::ViewUnavailable | GovernanceError::NotEnabled,
                )
                | Error::Rpc(RpcFailure::PolicyUnavailable),
            ) => Emit::Wait,
            (_, err) => Emit::Close(err),
        });
    }
    Ok(())
}

fn subscribed(stream: &Stream, state: &State) -> Emit {
    let (seq, head) = state.head();
    Emit::Subscribed {
        epoch: state.epoch(),
        seq,
        value: Box::new(result(
            stream.id.clone(),
            Reply::EventsSubscribe(proto::EventsSubscribeResult {
                event: Some(proto::SubscriptionEvent::Subscribed as i32),
                network: Some(state.network().to_vec()),
                epoch: Some(state.epoch()),
                head_seq: Some(seq),
                head_id: Some(head.as_bytes().to_vec()),
            }),
        )),
    }
}

/// 每次帧发放前重新鉴权，并按 `seq` 取真实持久记录。
///
/// `Wait` 只在没有下一条提交，或治理写 worker 在途、当前视图暂不能授权时返回；
/// 撤权、`epoch` 不同、缺记录或落后超过 `STREAM_LAG` 都以现有 `CURSOR_EXPIRED` 终止。
fn stream_emit(stream: &Stream, node: &Node, wall: u64) -> Emit {
    if let Err(emit) = stream_authorize(stream, node, wall) {
        return emit;
    }
    let state = match authorized(node) {
        Ok(state) => state,
        Err(err) => return Emit::Close(err),
    };
    if !stream.subscribed {
        return subscribed(stream, state);
    }
    if state.epoch() != stream.epoch {
        return Emit::Close(Error::Rpc(RpcFailure::CursorExpired));
    }
    let next = stream.seq.saturating_add(1);
    let (head, _) = state.head();
    if next > head {
        return Emit::Wait;
    }
    if head.saturating_sub(stream.seq) > STREAM_LAG {
        return Emit::Close(Error::Rpc(RpcFailure::CursorExpired));
    }
    // 只取 `State::commits_from` 与 `State::commit_id` 里已经发布的记录，不把当前
    // digest 或物化状态冒充历史条目。
    let commit = state
        .commits_from(next, 1)
        .into_iter()
        .next()
        .filter(|commit| commit.seq == next);
    let Some(commit) = commit else {
        return Emit::Close(Error::Rpc(RpcFailure::CursorExpired));
    };
    let commit_id = match (state.commit_id(next), commit.id()) {
        (Some(persisted), Ok(computed)) if persisted == computed => persisted,
        _ => return Emit::Close(Error::Rpc(RpcFailure::CursorExpired)),
    };
    let value = CommitPersistedEvent {
        id: Some(stream.id.clone()),
        network: state.network(),
        epoch: state.epoch(),
        seq: next,
        commit_id: *commit_id.as_bytes(),
    };
    Emit::Frame { next, value }
}

/// `events.subscribe` 的唯一可接受参数；逐帧重鉴权也用同一形状。
fn subscribe_value() -> Operation {
    Operation::EventsSubscribe(proto::EventsSubscribeRequest {
        event: Some(proto::SubscribeEvent::CommitPersisted as i32),
    })
}
struct Waiter {
    params: Wait,
    deadline: u64,
    id: String,
    reply: Sender<Response>,
    admin: AdminAccess,
}

pub(super) struct Dispatcher {
    secret: [u8; 32],
    journal: Option<Journal>,
    audit: Option<audit::Audit>,
    /// 审计曾启用；worker 丢失后仍能识别停止的安全回退。
    audit_enabled: bool,
    records: Option<Arc<BTreeMap<String, request_journal::Record>>>,
    pending: Option<Pending>,
    waiters: Vec<Waiter>,
    streams: Vec<Stream>,
    #[cfg(target_os = "linux")]
    reload: Option<Reload>,
    #[cfg(target_os = "linux")]
    rejoin: Rejoin,
    #[cfg(target_os = "linux")]
    authority: Option<Authority>,
    /// 本机静态 `exposure_enabled`：启动时读取，不是热更新项。
    #[cfg(target_os = "linux")]
    exposure_enabled: bool,
    /// 启动配置的统计模式（`off`、`builtin` 或 `otel`）：legacy `statistics` 与本机只读统计
    /// 视图报告同一个值，不由此处启停采集或 exporter。
    statistics_mode: &'static str,
}

// A request keeps its authorization target across the durable-intent boundary.
// Other parameters remain untouched until the existing execution checks.
#[derive(Default)]
enum Authorized {
    #[default]
    Unparsed,
    Peer([u8; 32]),
    Resource([u8; 16]),
    AuthorPublic([u8; 32]),
}

impl Authorized {
    fn peer(&mut self, params: &Operation) -> Result<[u8; 32]> {
        if matches!(self, Self::Unparsed) {
            *self = Self::Peer(match params {
                Operation::NodeDisconnect(p) => wire(p.peer.clone().ok_or(BAD)?)?,
                _ => return Err(BAD),
            });
        }
        match self {
            Self::Peer(peer) => Ok(*peer),
            _ => unreachable!("authorization target does not match method"),
        }
    }

    fn resource(&mut self, params: &Operation, _field: &str) -> Result<[u8; 16]> {
        if matches!(self, Self::Unparsed) {
            *self = Self::Resource(
                match params {
                    Operation::AclEvaluate(p) => p.resource.as_deref(),
                    Operation::ProxyStart(p) => p.service.as_deref(),
                    Operation::ProxyStop(p) => p.service.as_deref(),
                    Operation::ProxyStatus(p) => p.service.as_deref(),
                    Operation::ExposureStart(p) | Operation::ExposureStop(p) | Operation::ExposureStatus(p) => {
                        p.exposure.as_deref()
                    }
                    _ => None,
                }
                .ok_or(BAD)?
                .try_into()
                .map_err(|_| BAD)?,
            );
        }
        match self {
            Self::Resource(resource) => Ok(*resource),
            _ => unreachable!("authorization target does not match method"),
        }
    }

    fn author_public(&mut self, params: &Operation) -> Result<[u8; 32]> {
        if matches!(self, Self::Unparsed) {
            *self = Self::AuthorPublic(match params {
                Operation::ManagementHead(p) => wire(p.author_public.clone().ok_or(BAD)?)?,
                _ => return Err(BAD),
            });
        }
        match self {
            Self::AuthorPublic(public) => Ok(*public),
            _ => unreachable!("authorization target does not match method"),
        }
    }
}

struct PendingRequest {
    method: Method,
    params: Operation,
    authorized: Authorized,
    id: String,
    reply: Sender<Response>,
    admin: Option<AdminAccess>,
    key: String,
}

enum Pending {
    Intent {
        worker: JoinHandle<(Journal, Option<audit::Audit>, Result<Option<u64>>)>,
        request: Box<PendingRequest>,
    },
    #[cfg(target_os = "linux")]
    Reload {
        worker: JoinHandle<Result<bool>>,
        prepared: Box<reload::PreparedReload>,
        reply: Sender<Response>,
        id: String,
        key: String,
        principal: [u8; 32],
        attempt: Option<u64>,
    },
    #[cfg(target_os = "linux")]
    Service {
        object_id: [u8; 32],
        method: Method,
        principal: [u8; 32],
        attempt: Option<u64>,
        reply: Sender<Response>,
        id: String,
        key: String,
    },
    #[cfg(target_os = "linux")]
    Artifact {
        worker: JoinHandle<(Option<Authority>, Outcome)>,
        method: Method,
        principal: [u8; 32],
        attempt: Option<u64>,
        reply: Sender<Response>,
        id: String,
        key: String,
    },
    Outcome {
        worker: JoinHandle<(Journal, Trail, Result<()>)>,
        reply: Sender<Response>,
        id: String,
        response: Box<Response>,
    },
}

#[cfg(target_os = "linux")]
type Stop = (Sender<Response>, String, Option<(Journal, Trail)>, String);
#[cfg(windows)]
type Stop = std::convert::Infallible;
struct Wait {
    op_id: OpId,
    timeout_ms: u32,
    require_materialized: bool,
}
impl TryFrom<Operation> for Wait {
    type Error = Error;
    fn try_from(params: Operation) -> Result<Self> {
        let Operation::ManagementWaitCommit(p) = params else {
            return Err(BAD);
        };
        Ok(Self {
            op_id: wire(p.op_id.ok_or(BAD)?)?,
            timeout_ms: p.timeout_ms.ok_or(BAD)?,
            require_materialized: p.require_materialized.unwrap_or(false),
        })
    }
}

#[cfg(target_os = "linux")]
fn reload_reply(method: Method, status: ConfigReloadStatus) -> Outcome {
    let status = wire(status)?;
    Ok(match method {
        Method::ConfigReload => Reply::ConfigReload(status),
        Method::ConnectivityMappingSet => Reply::ConnectivityMappingSet(status),
        Method::ConnectivityDhtSet => Reply::ConnectivityDhtSet(status),
        Method::ConnectivitySeedsReplace => Reply::ConnectivitySeedsReplace(status),
        _ => return Err(INTERNAL),
    })
}
#[cfg(target_os = "linux")]
fn object_reply(method: Method, object_id: [u8; 32]) -> Outcome {
    let value = wire(ObjectCommit {
        object_id,
        state: OperationState::Committed,
    })?;
    Ok(match method {
        Method::ServicesDefinitionPut => Reply::ServicesDefinitionPut(value),
        Method::ServicesInstancePut => Reply::ServicesInstancePut(value),
        Method::ServicesPolicyPut => Reply::ServicesPolicyPut(value),
        Method::ServicesWithdraw => Reply::ServicesWithdraw(value),
        Method::ExposureLease => Reply::ExposureLease(value),
        _ => return Err(INTERNAL),
    })
}

impl Dispatcher {
    pub fn new(
        #[cfg(target_os = "linux")] reload: Option<Reload>,
        #[cfg(target_os = "linux")] exposure_enabled: bool,
        statistics_mode: &'static str,
        #[cfg(target_os = "linux")] directory: std::path::PathBuf,
    ) -> Result<Self> {
        Ok(Self {
            secret: bee_core::random()?,
            journal: None,
            audit: None,
            audit_enabled: false,
            records: None,
            pending: None,
            waiters: Vec::new(),
            streams: Vec::new(),
            #[cfg(target_os = "linux")]
            reload,
            #[cfg(target_os = "linux")]
            rejoin: Rejoin::new(directory),
            #[cfg(target_os = "linux")]
            authority: None,
            #[cfg(target_os = "linux")]
            exposure_enabled,
            statistics_mode,
        })
    }

    #[cfg(target_os = "linux")]
    pub fn install_authority(&mut self, authority: Authority) {
        self.authority = Some(authority);
    }

    /// 启动时的功能限制同样适用于历史结果回读，在授权和写 intent 之前拒绝不可用方法。
    fn method_available(&self, method: Method) -> Result<()> {
        // Windows 只接受具有完整执行和回执路径的写操作，查询历史结果也受此限制。
        #[cfg(windows)]
        if AuditMethod::from_rpc(method).is_some()
            && !matches!(
                method,
                Method::ManagementSubmitOp
                    | Method::MembersAdd
                    | Method::MembersRemove
                    | Method::NodeDisconnect
                    | Method::NodeBenchStart
                    | Method::ConnectivityStun
                    | Method::PeeringInstallAccessCredential
                    | Method::PeeringInstallIssuerDelegation
                    | Method::PeeringInstallRevocation
                    | Method::PeeringSetBootstrapEndpoint
                    | Method::PeeringRemoveBootstrapEndpoint
                    | Method::PeeringSetRendezvousEndpoint
            )
        {
            return Err(Error::Rpc(RpcFailure::Unsupported));
        }
        #[cfg(target_os = "linux")]
        if method.is_exposure_write() && !self.exposure_enabled {
            return Err(Error::Rpc(RpcFailure::Unsupported));
        }
        Ok(())
    }

    pub fn install_journal(&mut self, journal: Journal) {
        self.records = Some(journal.view());
        self.journal = Some(journal);
    }

    pub fn install_audit(&mut self, audit: audit::Audit) {
        self.audit = Some(audit);
        self.audit_enabled = true;
    }

    fn trail(&mut self, method: Method, principal: [u8; 32], attempt: Option<u64>) -> Trail {
        Trail {
            audit: self.audit.take(),
            attempt,
            principal,
            method,
        }
    }

    /// 写一条观察终态：`Ok(false)` 表示审计未启用，`Ok(true)` 表示已持久。
    async fn observe(&mut self, mut trail: Trail, cancelled: bool) -> Result<bool> {
        if !trail.enabled() {
            return Ok(false);
        }
        let wall = runtime::wall().unwrap_or(0);
        let worker = tokio::task::spawn_blocking(move || {
            let result = if cancelled {
                trail.cancelled(wall)
            } else {
                trail.unknown(wall)
            };
            (trail, result)
        });
        match worker.await {
            Ok((mut trail, result)) => {
                self.audit = trail.audit.take();
                result.map(|()| true)
            }
            Err(_) => {
                // 审计句柄随 worker 丢失；journal 句柄一并丢弃，后续不再无审计写。
                self.journal = None;
                Err(Error::Invalid("MANAGEMENT_AUDIT_UNAVAILABLE"))
            }
        }
    }

    /// 在既有 Outcome 任务中只追加 Unknown 观察终态，不改动 journal intent。
    #[cfg(target_os = "linux")]
    fn observe_unknown(
        &mut self,
        journal: Option<Journal>,
        trail: Trail,
        reply: Sender<Response>,
        id: String,
        message: &'static str,
    ) {
        let Some(journal) = journal else {
            self.audit = trail.audit;
            let _ = reply.send(error(id, "RESULT_UNKNOWN", message));
            return;
        };
        let wall = runtime::wall().unwrap_or(0);
        let response = error(id.clone(), "RESULT_UNKNOWN", message);
        self.persist_unknown(journal, trail, reply, id, response, wall);
    }

    fn persist_unknown(
        &mut self,
        journal: Journal,
        mut trail: Trail,
        reply: Sender<Response>,
        id: String,
        response: Response,
        wall: u64,
    ) {
        self.pending = Some(Pending::Outcome {
            worker: tokio::task::spawn_blocking(move || {
                // 未知由审计的 durable unknown 与 RPC 的 RESULT_UNKNOWN 表达，不写日志；
                // 写失败时 attempt 保持未终结，journal 仍原样归还。
                let result = trail.unknown(wall);
                (journal, trail, result)
            }),
            reply,
            id,
            response: Box::new(response),
        });
    }

    fn recorded(&self, key: &str, wall: u64) -> Option<&request_journal::Record> {
        match self.journal.as_ref() {
            Some(journal) => journal.get(key, wall),
            None => self
                .records
                .as_deref()
                .and_then(|records| Journal::get_view(records, key, wall)),
        }
    }

    /// 停止请求的 intent 随日志一起交给 runtime，清理完成后持久化结果。
    /// `subscription` 只由订阅连接给出，是进程内关联该连接的内部动作，不写入响应。
    pub fn handle(
        &mut self,
        request: Request,
        reply: Sender<Response>,
        admin: Option<AdminAccess>,
        subscription: Option<Subscription>,
        context: &mut Context<'_>,
    ) -> Option<Stop> {
        if reply.is_closed() {
            return None;
        }
        let Request {
            method,
            id,
            params,
            idempotency_key,
            ..
        } = request;

        // 禁用发生在检查历史结果之前：已落盘的终态也不能越过本机开关。
        if let Err(err) = self.method_available(method) {
            let _ = reply.send(failure(id, err));
            return None;
        }
        let journal_wall = context.wall;
        if admin.is_some() {
            context.wall = management_wall(context.node, context.wall, context.now);
        }
        let identity = idempotency_key.as_ref().and_then(|key| {
            admin.map(|admin| request_journal::identity(&admin.network, &admin.public, method.as_str(), key))
        });
        let mut params = params;
        let digest = identity.as_ref().map(|_| operation_digest(&mut params));
        let matches = identity.as_ref().zip(digest).and_then(|(key, digest)| {
            self.recorded(key, journal_wall)
                .map(|record| recorded_matches(record, method, &params, digest))
        });
        let recorded = (method.is_proposal() || method.is_object_write()) && matches == Some(true);
        let mut target = Authorized::default();
        if let Err(err) = authorize(
            method,
            (&params, &mut target),
            admin,
            context.node,
            context.wall,
            recorded,
            #[cfg(target_os = "linux")]
            Some(&context.running),
        ) {
            let _ = reply.send(failure(id, err));
            return None;
        }
        let keyed = AuditMethod::from_rpc(method).is_some();
        if keyed != idempotency_key.is_some() {
            let _ = reply.send(error(
                id,
                "INVALID_ARGUMENT",
                if keyed {
                    "Idempotency key required"
                } else {
                    "Unexpected idempotency key"
                },
            ));
            return None;
        }
        if method == Method::ManagementWaitCommit {
            self.wait(params, id, reply, admin.expect("授权后等待必须有管理员身份"), context);
            return None;
        }
        if method == Method::EventsSubscribe {
            let Some(subscription) = subscription else {
                let _ = reply.send(failure(id, Error::Rpc(RpcFailure::InvalidArgument)));
                return None;
            };
            self.subscribe(
                params,
                id,
                reply,
                admin.expect("订阅需要管理员身份"),
                context,
                subscription,
            );
            return None;
        }
        {
            let recorded_entry = identity.as_ref().and_then(|key| self.recorded(key, journal_wall));
            if let Some(cached) = recorded_entry {
                let response = if matches != Some(true) {
                    failure(id, Error::Rpc(RpcFailure::IdempotencyConflict))
                } else if let Some(stored) = &cached.outcome {
                    match stored.reply(method) {
                        Err(err) => failure(id, err),
                        #[cfg(windows)]
                        Ok(outcome) => result(id, outcome),
                        #[cfg(target_os = "linux")]
                        Ok(mut outcome) => {
                            match &mut outcome {
                                Reply::RejoinPrepare(value) => {
                                    if let Some(admin) = admin
                                        && let Some(rejoin_id) =
                                            value.rejoin_id.as_deref().and_then(|bytes| bytes.try_into().ok())
                                    {
                                        value.request = self.rejoin.request(rejoin_id, principal_id(&admin.public).0);
                                    }
                                }
                                Reply::TicketsIssue(value) | Reply::TicketsRevoke(value) => {
                                    if let Some(authority) = &self.authority
                                        && let Some(digest) = value.ticket_sha256.as_deref()
                                        && let Ok((reference, claims)) = admin_artifacts::issuance(
                                            params,
                                            method == Method::TicketsRevoke,
                                            context.node.trust.network,
                                        )
                                    {
                                        value.ticket = authority.recover(reference, &claims, digest, context.wall);
                                    }
                                }
                                _ => {}
                            }
                            result(id, outcome)
                        }
                    }
                } else {
                    error(id, "RESULT_UNKNOWN", "The previous request outcome is unknown")
                };
                let _ = reply.send(response);
                return None;
            }
            if let Some((key, digest)) = identity.zip(digest) {
                if self.pending.is_some() {
                    let _ = reply.send(failure(id, Error::Rpc(RpcFailure::ResourceExhausted)));
                    return None;
                }
                let Some(mut journal) = self.journal.take() else {
                    #[cfg(target_os = "linux")]
                    if self.audit_enabled && method == Method::NodeStop {
                        if let Err(err) = authorize(
                            method,
                            (&params, &mut target),
                            admin,
                            context.node,
                            context.wall,
                            false,
                            Some(&context.running),
                        ) {
                            let _ = reply.send(failure(id, err));
                            return None;
                        }
                        return Some((reply, id, None, key));
                    }
                    let _ = reply.send(error(id, "INTERNAL", "Request was not sent to the owner"));
                    return None;
                };
                let worker_key = key.clone();
                let principal = principal_id(&admin.expect("keyed write requires an admin").public).0;
                let audit_method = audit::Method::from_rpc(method).expect("keyed method is in the fixed audit set");
                let mut audit = self.audit.take();
                let stopping = method == Method::NodeStop;
                let worker = tokio::task::spawn_blocking(move || {
                    // attempt 必须先于 journal intent 和副作用持久化。
                    let attempt = match audit.as_mut() {
                        Some(audit) => audit
                            .append(audit::Event {
                                principal,
                                method: audit_method,
                                wall: journal_wall,
                                terminal: None,
                            })
                            .map(Some),
                        None => Ok(None),
                    };
                    // 紧急安全停止不因审计不可用而无法执行；这次停止不以成功终结。
                    let attempt = match (attempt, stopping) {
                        (Ok(attempt), _) => Ok(attempt),
                        (Err(_), true) => Ok(None),
                        (Err(error), false) => Err(error),
                    };
                    let result = match attempt {
                        Ok(attempt) => {
                            match journal.run_write(|journal| journal.begin(worker_key, digest, journal_wall)) {
                                Ok(()) => Ok(attempt),
                                Err(error) => {
                                    close_attempt(&mut audit, principal, audit_method, journal_wall, attempt, &error);
                                    Err(error)
                                }
                            }
                        }
                        Err(error) => Err(error),
                    };
                    (journal, audit, result)
                });
                self.pending = Some(Pending::Intent {
                    worker,
                    request: Box::new(PendingRequest {
                        method,
                        params,
                        authorized: target,
                        id,
                        reply,
                        admin,
                        key,
                    }),
                });
                return None;
            }
        }
        let executed = if method == Method::RequestsGet {
            self.request_status(params, admin.expect("lookup requires admin"), journal_wall, context)
        } else {
            self.execute(method, params, &mut target, admin, context)
        };
        let response = match executed {
            Ok(value) => result(id.clone(), value),
            Err(err) => failure(id, err),
        };
        let _ = reply.send(response);
        None
    }

    fn request_status(
        &self,
        params: Operation,
        admin: AdminAccess,
        journal_wall: u64,
        context: &Context<'_>,
    ) -> Outcome {
        let Operation::RequestsGet(lookup) = params else {
            return Err(BAD);
        };
        let mut operation: Operation = lookup.original.ok_or(BAD)?.into();
        let method = Method::from_operation(&operation).ok_or(BAD)?;
        let idempotency_key = lookup.idempotency_key.ok_or(BAD)?;
        if !valid_request_key(&idempotency_key) {
            return Err(BAD);
        }
        self.method_available(method)?;
        let key = request_journal::identity(&admin.network, &admin.public, method.as_str(), &idempotency_key);
        let entry = self.recorded(&key, journal_wall);
        let matches = entry.is_some_and(|entry| {
            let digest = operation_digest(&mut operation);
            recorded_matches(entry, method, &operation, digest)
        });
        authorize(
            method,
            (&operation, &mut Authorized::default()),
            Some(admin),
            context.node,
            context.wall,
            matches,
            #[cfg(target_os = "linux")]
            Some(&context.running),
        )?;
        let Some(entry) = entry else {
            // A lost view cannot disprove persistence, nor can a snapshot preceding this intent.
            let readable = self.journal.as_ref().is_some_and(Journal::healthy)
                || (self.records.is_some()
                    && (matches!(&self.pending, Some(Pending::Intent { request, .. }) if request.key != key)
                        || matches!(&self.pending, Some(Pending::Outcome { .. }))));
            return Err(if readable {
                Error::Rpc(RpcFailure::NotFound)
            } else {
                UNAVAILABLE
            });
        };
        if !matches {
            return Err(Error::Rpc(RpcFailure::IdempotencyConflict));
        }
        lookup_result(
            entry
                .outcome
                .as_ref()
                .map(|outcome| outcome.reply(method))
                .transpose()?,
        )
    }

    fn finish_intent(
        &mut self,
        request: PendingRequest,
        attempt: Option<u64>,
        context: &mut Context<'_>,
    ) -> Option<Stop> {
        let PendingRequest {
            method,
            params,
            authorized: mut target,
            id,
            reply,
            admin,
            key,
        } = request;
        let principal = principal_id(&admin.expect("keyed write requires an admin").public).0;
        context.wall = management_wall(context.node, context.wall, context.now);
        let authorization = authorize(
            method,
            (&params, &mut target),
            admin,
            context.node,
            context.wall,
            false,
            #[cfg(target_os = "linux")]
            Some(&context.running),
        )
        .and_then(|()| self.method_available(method));
        #[cfg(target_os = "linux")]
        if authorization.is_ok() && method == Method::NodeStop {
            let trail = self.trail(method, principal, attempt);
            return Some((
                reply,
                id,
                Some((self.journal.take().expect("已持久化停止 intent"), trail)),
                key,
            ));
        }
        #[cfg(target_os = "linux")]
        if method.is_object_write() {
            if let Err(err) = authorization {
                let trail = self.trail(method, principal, attempt);
                self.finish_execution(trail, Err(err), reply, id, key, context.wall);
                return None;
            }
            // 此处尚未签发服务对象；预留只由既有 worker 处理。
            match context.node.reserve_service_sequence_if_needed() {
                Ok(false) => {}
                Ok(true) => {
                    let trail = self.trail(method, principal, attempt);
                    self.finish_execution(
                        trail,
                        Err(Error::Rpc(RpcFailure::ServiceCommitBusy)),
                        reply,
                        id,
                        key,
                        context.wall,
                    );
                    return None;
                }
                Err(err) => {
                    let trail = self.trail(method, principal, attempt);
                    self.finish_execution(trail, Err(err), reply, id, key, context.wall);
                    return None;
                }
            }
            let submitted = submit_object(method, params, context);
            match submitted {
                Ok(object_id) => {
                    self.pending = Some(Pending::Service {
                        object_id,
                        method,
                        principal,
                        attempt,
                        reply,
                        id,
                        key,
                    });
                }
                Err(err) if !context.node.service_pending() => {
                    let trail = self.trail(method, principal, attempt);
                    self.finish_execution(trail, Err(err), reply, id, key, context.wall);
                }
                Err(_) if self.audit_enabled && self.audit.is_some() => {
                    let trail = self.trail(method, principal, attempt);
                    let journal = self.journal.take();
                    self.observe_unknown(journal, trail, reply, id, "The request outcome is unknown");
                }
                Err(_) => {
                    let _ = reply.send(error(id, "RESULT_UNKNOWN", "The request outcome is unknown"));
                }
            }
            return None;
        }
        #[cfg(target_os = "linux")]
        if authorization.is_ok()
            && matches!(
                method,
                Method::TicketsIssue | Method::TicketsRevoke | Method::RejoinImport
            )
        {
            let wall = context.wall;
            let worker = if method == Method::RejoinImport {
                authorized(context.node)
                    .and_then(|state| self.rejoin.import(params, state, principal, wall))
                    .map(|publish| tokio::task::spawn_blocking(move || (None, publish())))
            } else {
                let network = context.node.trust.network;
                admin_artifacts::issuance(params, method == Method::TicketsRevoke, network).and_then(
                    |(reference, claims)| {
                        let mut authority = self.authority.take().ok_or(Error::Rpc(RpcFailure::SignerUnavailable))?;
                        Ok(tokio::task::spawn_blocking(move || {
                            let result =
                                authority
                                    .sign(reference, claims, wall)
                                    .map(if method == Method::TicketsRevoke {
                                        Reply::TicketsRevoke
                                    } else {
                                        Reply::TicketsIssue
                                    });
                            (Some(authority), result)
                        }))
                    },
                )
            };
            match worker {
                Ok(worker) => {
                    self.pending = Some(Pending::Artifact {
                        worker,
                        method,
                        principal,
                        attempt,
                        reply,
                        id,
                        key,
                    })
                }
                Err(error) => {
                    let trail = self.trail(method, principal, attempt);
                    self.finish_execution(trail, Err(error), reply, id, key, wall);
                }
            }
            return None;
        }
        #[cfg(target_os = "linux")]
        let executed = authorization.and_then(|()| {
            if method == Method::ConfigReload {
                let Operation::ConfigReload(request) = params else {
                    return Err(BAD);
                };
                let applied = self.reload.as_mut().ok_or(INTERNAL)?.apply(
                    request.base_generation.ok_or(BAD)?,
                    &wire(request.patch.ok_or(BAD)?)?,
                    request.durable.ok_or(BAD)?,
                    context,
                )?;
                Ok(applied)
            } else if method.is_connectivity_reload() {
                let reload = self.reload.as_mut().ok_or(INTERNAL)?;
                let (generation, patch) = connectivity_patch(method, params, reload)?;
                reload.apply(generation, &patch, false, context)
            } else {
                self.execute(method, params, &mut target, admin, context)
                    .map(|value| reload::Apply::Other(Box::new(value)))
            }
        });
        #[cfg(target_os = "linux")]
        let executed = match executed {
            Ok(reload::Apply::Write { worker, prepared }) => {
                self.pending = Some(Pending::Reload {
                    worker,
                    prepared,
                    reply,
                    id,
                    key,
                    principal,
                    attempt,
                });
                return None;
            }
            Ok(reload::Apply::Complete(status)) => reload_reply(method, status),
            Ok(reload::Apply::Other(value)) => Ok(*value),
            Err(err) => Err(err),
        };
        #[cfg(windows)]
        let executed = authorization.and_then(|()| self.execute(method, params, &mut target, admin, context));
        let trail = self.trail(method, principal, attempt);
        self.finish_execution(trail, executed, reply, id, key, context.wall);
        None
    }

    fn finish_execution(
        &mut self,
        mut trail: Trail,
        executed: Outcome,
        reply: Sender<Response>,
        id: String,
        key: String,
        wall: u64,
    ) {
        if let Err(error @ Error::OutcomeUnknown { .. }) = executed {
            let response = failure(id.clone(), error);
            let journal = self.journal.take().expect("keyed request has journal");
            self.persist_unknown(journal, trail, reply, id, response, wall);
            return;
        }
        let (response, retryable) = match executed {
            Ok(value) => (result(id.clone(), value), false),
            Err(err) => {
                // 服务与访客对象共用一个存储 worker；忙碌是可重试的暂时状态。
                let retryable = matches!(
                    (trail.method, &err),
                    (Method::ConnectivityStun, Error::Rpc(RpcFailure::StunRateLimited))
                        | (Method::RejoinPrepare, Error::Rpc(RpcFailure::RejoinBusy))
                ) || (trail.method.is_reload() && matches!(&err, Error::Rpc(RpcFailure::ReloadBusy)))
                    || (trail.method.is_proposal()
                        && matches!(&err, Error::Rpc(RpcFailure::ManagementProposalQueueFull)))
                    || (trail.method.is_object_write() && matches!(&err, Error::Rpc(RpcFailure::ServiceCommitBusy)));
                #[cfg(target_os = "linux")]
                let err = if trail.method == Method::ProxyStart {
                    proxy_failure(err)
                } else {
                    err
                };
                let mut response = failure(id.clone(), err);
                if !retryable && let Some(Reply::Error(error)) = &mut response.outcome {
                    error.retryable = Some(false);
                }
                (response, retryable)
            }
        };
        let reason = match &response.outcome {
            Some(Reply::Error(error)) => error.code.as_deref().map(audit_reason),
            _ => None,
        };
        let mut journal = self.journal.take().expect("写请求需要日志");
        let saved = request_journal::Stored::from_response(&response);
        let worker = tokio::task::spawn_blocking(move || {
            // 先持久审计终态；失败则不碰 journal intent，回读保持未知且 key 不被释放。
            // 未知与写失败只由 durable 记录、未终结 attempt 和 RPC 结果表达，不写日志。
            let audited = match reason {
                Some(reason) => trail.failed(wall, reason),
                None => trail.succeeded(wall),
            };
            let result = match audited {
                Ok(()) => journal.run_write(|journal| {
                    if retryable {
                        journal.forget(&key)
                    } else {
                        journal.complete(&key, saved)
                    }
                }),
                Err(error) => Err(error),
            };
            (journal, trail, result)
        });
        self.pending = Some(Pending::Outcome {
            worker,
            reply,
            id,
            response: Box::new(response),
        });
    }

    pub async fn poll_journal(&mut self, context: &mut Context<'_>) -> Option<Stop> {
        let finished = match self.pending.as_ref() {
            #[cfg(windows)]
            Some(Pending::Intent { worker, .. }) => worker.is_finished(),
            #[cfg(target_os = "linux")]
            Some(Pending::Intent { worker, .. }) => worker.is_finished() && !context.node.service_pending(),
            #[cfg(target_os = "linux")]
            Some(Pending::Reload { worker, .. }) => worker.is_finished(),
            #[cfg(target_os = "linux")]
            Some(Pending::Artifact { worker, .. }) => worker.is_finished(),
            #[cfg(target_os = "linux")]
            Some(Pending::Service { .. }) => !context.node.service_pending(),
            Some(Pending::Outcome { worker, .. }) => worker.is_finished(),
            None => false,
        };
        if !finished {
            return None;
        }
        match self.pending.take().expect("已检查任务") {
            Pending::Intent { worker, request } => match worker.await {
                Ok((journal, audit, result)) => {
                    self.records = Some(journal.view());
                    self.journal = Some(journal);
                    self.audit = audit;
                    match result {
                        Ok(attempt) => self.finish_intent(*request, attempt, context),
                        Err(err) => {
                            self.records = self.journal.as_ref().map(Journal::view);
                            let response = if matches!(err, Error::Rpc(RpcFailure::ResourceExhausted)) {
                                failure(request.id, err)
                            } else {
                                error(request.id, "INTERNAL", "Request was not sent to the owner")
                            };
                            let _ = request.reply.send(response);
                            None
                        }
                    }
                }
                Err(_) => {
                    let _ = request
                        .reply
                        .send(error(request.id, "INTERNAL", "Request was not sent to the owner"));
                    None
                }
            },
            #[cfg(target_os = "linux")]
            Pending::Reload {
                worker,
                prepared,
                reply,
                id,
                key,
                principal,
                attempt,
            } => {
                match worker.await {
                    Ok(written) => {
                        context.wall = management_wall(context.node, context.wall, context.now);
                        let executed = self
                            .reload
                            .as_mut()
                            .expect("重载状态存在")
                            .finish_write(*prepared, written, context)
                            .and_then(|status| reload_reply(Method::ConfigReload, status));
                        let trail = self.trail(Method::ConfigReload, principal, attempt);
                        self.finish_execution(trail, executed, reply, id, key, context.wall);
                    }
                    Err(_) => {
                        self.reload.as_mut().expect("重载状态存在").unknown_write();
                        if self.audit_enabled && self.audit.is_some() {
                            let trail = self.trail(Method::ConfigReload, principal, attempt);
                            let journal = self.journal.take();
                            self.observe_unknown(journal, trail, reply, id, "The request outcome is unknown");
                        } else {
                            let _ = reply.send(error(id, "RESULT_UNKNOWN", "The request outcome is unknown"));
                        }
                    }
                }
                None
            }
            #[cfg(target_os = "linux")]
            Pending::Artifact {
                worker,
                method,
                principal,
                attempt,
                reply,
                id,
                key,
            } => {
                let executed = match worker.await {
                    Ok((authority, result)) => {
                        if let Some(authority) = authority {
                            self.authority = Some(authority);
                        }
                        result.and_then(|value| {
                            if method == Method::TicketsRevoke {
                                let Reply::TicketsRevoke(ticket) = &value else {
                                    return Err(INTERNAL);
                                };
                                let ticket = Ticket::decode(ticket.ticket.as_deref().ok_or(INTERNAL)?)?;
                                context.wall = management_wall(context.node, context.wall, context.now);
                                context.node.publish_member_ticket(ticket, context.wall, context.now)?;
                            }
                            Ok(value)
                        })
                    }
                    Err(error) => Err(bee_core::UncertainOperation::Management.caused_by(error)),
                };
                let trail = self.trail(method, principal, attempt);
                self.finish_execution(trail, executed, reply, id, key, context.wall);
                None
            }
            #[cfg(target_os = "linux")]
            Pending::Service {
                object_id,
                method,
                principal,
                attempt,
                reply,
                id,
                key,
            } => {
                match context.node.service_store_contains(object_id) {
                    Ok(true) => {
                        let trail = self.trail(method, principal, attempt);
                        self.finish_execution(trail, object_reply(method, object_id), reply, id, key, context.wall);
                    }
                    _ => {
                        if self.audit_enabled && self.audit.is_some() {
                            let trail = self.trail(method, principal, attempt);
                            let journal = self.journal.take();
                            self.observe_unknown(
                                journal,
                                trail,
                                reply,
                                id,
                                "The service commit could not be confirmed",
                            );
                        } else {
                            let _ =
                                reply.send(error(id, "RESULT_UNKNOWN", "The service commit could not be confirmed"));
                        }
                    }
                }
                None
            }
            Pending::Outcome {
                worker,
                reply,
                id,
                response,
            } => {
                let persisted = match worker.await {
                    Ok((journal, mut trail, persisted)) => {
                        self.records = Some(journal.view());
                        self.journal = Some(journal);
                        self.audit = trail.audit.take();
                        persisted.is_ok()
                    }
                    Err(_) => false,
                };
                let response = if persisted {
                    *response
                } else {
                    error(id, "RESULT_UNKNOWN", "The request outcome could not be persisted")
                };
                let _ = reply.send(response);
                None
            }
        }
    }

    pub async fn shutdown_journal(&mut self) {
        match self.pending.take() {
            Some(Pending::Intent { worker, request }) => {
                let response = match worker.await {
                    Ok((journal, audit, result)) => {
                        self.records = Some(journal.view());
                        self.journal = Some(journal);
                        self.audit = audit;
                        match result {
                            Ok(attempt) => {
                                let principal =
                                    principal_id(&request.admin.expect("keyed write requires an admin").public).0;
                                let trail = self.trail(request.method, principal, attempt);
                                if self.observe(trail, true).await.is_err() {
                                    eprintln!("MANAGEMENT_AUDIT_TERMINAL_UNCONFIRMED");
                                }
                                error(request.id, "RESULT_UNKNOWN", "Daemon is stopping")
                            }
                            Err(err @ Error::Rpc(RpcFailure::ResourceExhausted)) => failure(request.id, err),
                            Err(_) => error(request.id, "INTERNAL", "Request was not sent to the owner"),
                        }
                    }
                    Err(_) => error(request.id, "INTERNAL", "Request was not sent to the owner"),
                };
                let _ = request.reply.send(response);
            }
            #[cfg(target_os = "linux")]
            Some(Pending::Reload {
                worker,
                reply,
                id,
                principal,
                attempt,
                ..
            }) => {
                let _ = worker.await;
                self.reload.as_mut().expect("重载状态存在").unknown_write();
                let trail = self.trail(Method::ConfigReload, principal, attempt);
                warn_observation(self.observe(trail, false).await);
                let _ = reply.send(error(id, "RESULT_UNKNOWN", "Daemon is stopping"));
            }
            #[cfg(target_os = "linux")]
            Some(Pending::Artifact {
                worker,
                method,
                principal,
                attempt,
                reply,
                id,
                ..
            }) => {
                let _ = worker.await;
                let trail = self.trail(method, principal, attempt);
                warn_observation(self.observe(trail, false).await);
                let _ = reply.send(error(id, "RESULT_UNKNOWN", "Daemon is stopping"));
            }
            #[cfg(target_os = "linux")]
            Some(Pending::Service {
                method,
                principal,
                attempt,
                reply,
                id,
                ..
            }) => {
                let trail = self.trail(method, principal, attempt);
                warn_observation(self.observe(trail, false).await);
                let _ = reply.send(error(id, "RESULT_UNKNOWN", "Daemon is stopping"));
            }
            Some(Pending::Outcome {
                worker,
                reply,
                id,
                response,
            }) => {
                let persisted = match worker.await {
                    Ok((journal, mut trail, result)) => {
                        self.records = Some(journal.view());
                        self.journal = Some(journal);
                        self.audit = trail.audit.take();
                        result.is_ok()
                    }
                    Err(_) => false,
                };
                let _ = reply.send(if persisted {
                    *response
                } else {
                    if self.audit_enabled {
                        eprintln!("MANAGEMENT_RESULT_UNKNOWN");
                    }
                    error(id, "RESULT_UNKNOWN", "The request outcome could not be persisted")
                });
            }
            None => {}
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn update_bind_interfaces(&mut self, names: &[Option<String>]) {
        if let Some(reload) = &mut self.reload {
            reload.update_bind_interfaces(names);
        }
    }

    #[cfg(target_os = "linux")]
    pub async fn shutdown_reload(&mut self) -> Result<()> {
        match &mut self.reload {
            Some(reload) => reload.shutdown().await,
            None => Ok(()),
        }
    }

    fn wait(
        &mut self,
        params: Operation,
        id: String,
        reply: Sender<Response>,
        admin: AdminAccess,
        context: &Context<'_>,
    ) {
        let (node, now) = (&*context.node, context.now);
        let params = match Wait::try_from(params) {
            Ok(params) if params.timeout_ms <= 30_000 => params,
            _ => {
                let _ = reply.send(failure(id, BAD));
                return;
            }
        };
        let deadline = now.saturating_add(u64::from(params.timeout_ms));
        let waiter = Waiter {
            params,
            deadline,
            id,
            reply,
            admin,
        };
        if let Some(response) = wait_result(&waiter, node, now, context.route_version()) {
            let _ = waiter.reply.send(response);
        } else {
            self.waiters.retain(|waiter| !waiter.reply.is_closed());
            if self.waiters.len() >= MAX_WAITERS
                || self
                    .waiters
                    .iter()
                    .filter(|waiter| waiter.admin.public == admin.public && waiter.admin.network == admin.network)
                    .count()
                    >= 4
            {
                let _ = waiter
                    .reply
                    .send(failure(waiter.id, Error::Rpc(RpcFailure::ResourceExhausted)));
            } else {
                self.waiters.push(waiter);
            }
        }
    }

    /// 登记一条订阅位置并用本次授权视图发首帧。首帧与后续帧走同一个 `deliver`，在同一
    /// 授权视图上鉴权并发帧。未知事件、未知字段和额外幂等 key 已在授权前被拒；这里不发
    /// 新持久化，也不改治理。
    ///
    /// 首帧不适用“提交进行中暂不发”的规则：初始授权不可用立即失败。
    fn subscribe(
        &mut self,
        params: Operation,
        id: String,
        reply: Sender<Response>,
        admin: AdminAccess,
        context: &mut Context<'_>,
        subscription: Subscription,
    ) {
        if params != subscribe_value() {
            let _ = reply.send(failure(id, BAD));
            return;
        };
        let Subscription::Open { number, alive } = subscription else {
            let _ = reply.send(failure(id, BAD));
            return;
        };
        let now = context.now;
        // 已离开、已完成或已到期的位置先清理，释放它们持有的 oneshot。
        self.streams.retain(|stream| {
            stream.alive() && now < stream.deadline && !stream.reply.as_ref().is_some_and(Sender::is_closed)
        });
        if self.streams.len() >= MAX_STREAMS {
            let _ = reply.send(failure(id, Error::Rpc(RpcFailure::ResourceExhausted)));
            return;
        }
        let index = self.streams.len();
        self.streams.push(Stream {
            number,
            admin,
            id,
            subscribed: false,
            epoch: 0,
            seq: 0,
            deadline: now.saturating_add(STREAM_MS),
            alive,
            reply: Some(reply),
            event: None,
        });
        let wall = management_wall(context.node, context.wall, now);
        let _ = self.deliver(index, context.node, wall);
    }

    /// 处理连接层构造的后续拉取。外部 JSON 无法选到它。owner 不在这里等待客户端：
    /// 没有下一条提交时只保留这条 oneshot，由 `tick` 在同一轮重新鉴权后交付。
    pub fn subscription(
        &mut self,
        number: u64,
        subscription: Subscription,
        reply: Sender<Response>,
        context: &mut Context<'_>,
    ) {
        let Some(index) = self.streams.iter().position(|stream| stream.number == number) else {
            // 位置已清理（到期、停机或已终止）：让连接自行结束，不留等待。
            return;
        };
        if context.now >= self.streams[index].deadline {
            self.streams.swap_remove(index);
            return;
        }
        let Subscription::Next {
            epoch,
            seq,
            reply: event,
            ..
        } = subscription
        else {
            return;
        };
        // 位置与连接发来的上一次响应必须一致。
        let matches = self.streams[index].epoch == epoch && self.streams[index].seq == seq;
        let waiting = self.streams[index].reply.is_some();
        if !matches {
            let stream = self.streams.swap_remove(index);
            let _ = reply.send(error(
                stream.id,
                "CURSOR_EXPIRED",
                "List changed or cursor expired; start again",
            ));
            return;
        }
        if waiting {
            return;
        }
        self.streams[index].reply = Some(reply);
        self.streams[index].event = Some(event);
        let wall = management_wall(context.node, context.wall, context.now);
        let _ = self.deliver(index, context.node, wall);
    }

    /// 对一条等待位置重新鉴权并交付首帧或下一帧，或者结束、保持等待。
    /// 返回 `true` 表示该位置已被移除。
    fn deliver(&mut self, index: usize, node: &Node, wall: u64) -> bool {
        // 连接已离开：丢弃位置和它可能持有的 oneshot，不走到写侧。
        if !self.streams[index].alive() {
            drop(self.streams.swap_remove(index));
            return true;
        }
        match stream_emit(&self.streams[index], node, wall) {
            Emit::Wait => false,
            Emit::Subscribed { epoch, seq, value } => {
                let stream = &mut self.streams[index];
                stream.subscribed = true;
                stream.epoch = epoch;
                stream.seq = seq;
                if let Some(reply) = stream.reply.take() {
                    let _ = reply.send(*value);
                }
                false
            }
            Emit::Frame { next, value } => {
                let stream = &mut self.streams[index];
                stream.seq = next;
                if let Some(reply) = stream.event.take() {
                    let _ = reply.send(value);
                }
                stream.reply.take();
                false
            }
            Emit::Close(err) => {
                let stream = self.streams.swap_remove(index);
                if let Some(reply) = stream.reply {
                    let _ = reply.send(failure(stream.id, err));
                }
                true
            }
        }
    }

    pub fn cancel_waiters(&mut self) {
        // 停机时一并释放订阅位置：等待中的 oneshot 被丢弃，连接不会挂着。
        self.streams.clear();
        for waiter in self.waiters.drain(..) {
            let _ = waiter
                .reply
                .send(error(waiter.id, "RESULT_UNKNOWN", "Daemon is stopping"));
        }
    }

    pub async fn tick(&mut self, node: &mut Node, wall: u64, now: u64, #[cfg(windows)] route_version: Option<u64>) {
        #[cfg(target_os = "linux")]
        self.rejoin.expire();
        #[cfg(target_os = "linux")]
        if let Some(reload) = &mut self.reload {
            reload.tick(node, now).await;
        }
        let wall = management_wall(node, wall, now);
        let mut index = 0;
        #[cfg(target_os = "linux")]
        let route_version = node.kernel_route_version();
        while index < self.waiters.len() {
            let waiter = &self.waiters[index];
            if waiter.reply.is_closed() {
                self.waiters.swap_remove(index);
            } else if let Err(err) = authorize(
                Method::ManagementWaitCommit,
                (
                    &Operation::ManagementWaitCommit(proto::ManagementWaitCommitRequest {
                        op_id: Some(waiter.params.op_id.as_bytes().to_vec()),
                        timeout_ms: Some(waiter.params.timeout_ms),
                        require_materialized: Some(waiter.params.require_materialized),
                    }),
                    &mut Authorized::default(),
                ),
                Some(waiter.admin),
                node,
                wall,
                false,
                #[cfg(target_os = "linux")]
                None,
            ) {
                let waiter = self.waiters.swap_remove(index);
                let _ = waiter.reply.send(failure(waiter.id, err));
            } else if let Some(response) = wait_result(waiter, node, now, route_version) {
                let _ = self.waiters.swap_remove(index).reply.send(response);
            } else {
                index += 1;
            }
        }
        // 同一轮对每条等待位置重新鉴权：撤权拒绝，有下一条持久记录则发放，到期则清理。
        // 首帧未发出的位置也在这里首次发帧，因此首帧与后续帧走同一条鉴权路径。
        let mut index = 0;
        while index < self.streams.len() {
            let expired = {
                let stream = &self.streams[index];
                !stream.alive() || now >= stream.deadline || stream.reply.as_ref().is_some_and(Sender::is_closed)
            };
            if expired {
                self.streams.swap_remove(index);
                continue;
            }
            if self.streams[index].reply.is_none() {
                index += 1;
                continue;
            }
            if !self.deliver(index, node, wall) {
                index += 1;
            }
        }
    }

    fn mac(&self, purpose: &[u8], context: &[u8], body: &[u8]) -> HmacSha256 {
        let mut mac = HmacSha256::new_from_slice(&self.secret).expect("fixed key");
        for value in [purpose, context, body] {
            mac.update(&(value.len() as u64).to_be_bytes());
            mac.update(value);
        }
        mac
    }
    fn token(&self, purpose: &[u8], context: &[u8], body: &[u8; 12]) -> String {
        let mut bytes = Vec::with_capacity(44);
        bytes.extend_from_slice(body);
        bytes.extend_from_slice(&self.mac(purpose, context, body).finalize().into_bytes());
        hex(&bytes)
    }
    fn token_body(&self, purpose: &[u8], context: &[u8], token: &str, now: u64) -> Option<u32> {
        let bytes = decode::<44>(token).ok()?;
        let body = &bytes[..12];
        self.mac(purpose, context, body).verify_slice(&bytes[12..]).ok()?;
        let deadline = u64::from_be_bytes(body[..8].try_into().ok()?);
        (now < deadline).then(|| u32::from_be_bytes(body[8..].try_into().expect("four bytes")))
    }
    fn new_token(&self, purpose: &[u8], context: &[u8], now: u64, offset: u32) -> String {
        let mut body = [0; 12];
        body[..8].copy_from_slice(&now.saturating_add(TOKEN_MS).to_be_bytes());
        body[8..].copy_from_slice(&offset.to_be_bytes());
        self.token(purpose, context, &body)
    }
}

fn lookup_result(reply: Option<Reply>) -> Outcome {
    use proto::{operation_result::Kind, request_result::State};
    let state = match reply {
        None => State::Unknown(proto::Empty {}),
        Some(Reply::Error(error)) => State::Failed(proto::RequestFailed { error: Some(error) }),
        Some(reply) => {
            let kind = match reply {
                Reply::NodeDisconnect(value) => Kind::NodeDisconnect(value),
                Reply::NodeStop(value) => Kind::NodeStopped(value),
                Reply::ConnectivityStun(value) => Kind::StunStarted(value),
                Reply::ConnectivityDhtSecretRotate(value) => Kind::SecretRotation(value),
                Reply::ConnectivityMappingSet(value)
                | Reply::ConnectivityDhtSet(value)
                | Reply::ConnectivitySeedsReplace(value)
                | Reply::ConfigReload(value) => Kind::ConfigReload(value),
                Reply::NodeBenchStart(value) => Kind::BenchStarted(value),
                Reply::TicketsAdmit(value) => Kind::TicketAdmission(value),
                Reply::PeeringInstallAccessCredential(value)
                | Reply::PeeringInstallRevocation(value)
                | Reply::PeeringInstallIssuerDelegation(value)
                | Reply::PeeringSetBootstrapEndpoint(value)
                | Reply::PeeringSetRendezvousEndpoint(value)
                | Reply::PeeringRemoveBootstrapEndpoint(value)
                | Reply::PeeringSetDht(value) => Kind::PeeringMaterialAccepted(value),
                Reply::TicketsIssue(value) | Reply::TicketsRevoke(value) => Kind::TicketIssuance(value),
                Reply::RejoinPrepare(value) => Kind::RejoinPrepared(value),
                Reply::RejoinImport(value) => Kind::RejoinImported(value),
                Reply::ManagementSubmitOp(value) | Reply::MembersAdd(value) | Reply::MembersRemove(value) => {
                    match value.kind.ok_or(INTERNAL)? {
                        proto::submission::Kind::Status(status) => Kind::Status(status),
                        proto::submission::Kind::Queued(queued) => Kind::QueuedSubmission(queued),
                    }
                }
                Reply::ServicesDefinitionPut(value)
                | Reply::ServicesInstancePut(value)
                | Reply::ServicesPolicyPut(value)
                | Reply::ServicesWithdraw(value)
                | Reply::ExposureLease(value) => Kind::ObjectCommit(value),
                Reply::ExposureStart(value) | Reply::ExposureStop(value) => Kind::ExposureStateChange(value),
                Reply::ProxyStart(value) | Reply::ProxyStop(value) => Kind::ProxyStateChange(value),
                _ => return Err(INTERNAL),
            };
            let op_id = match &kind {
                Kind::Status(status) => status.op_id.clone(),
                Kind::QueuedSubmission(queued) => queued.op_id.clone(),
                _ => None,
            };
            State::Succeeded(proto::RequestSucceeded {
                result: Some(proto::OperationResult { kind: Some(kind) }),
                op_id,
            })
        }
    };
    Ok(Reply::RequestsGet(proto::RequestResult { state: Some(state) }))
}

// 表键顺序不影响幂等性，数组顺序必须保留。
fn operation_digest(operation: &mut Operation) -> [u8; 32] {
    fn normalize(value: &mut proto::ConfigValue) {
        use proto::config_value::Value;
        match &mut value.value {
            Some(Value::TableValue(table)) => normalize_table(&mut table.entries),
            Some(Value::ArrayValue(list)) => list.items.iter_mut().for_each(normalize),
            _ => {}
        }
    }
    fn normalize_table(entries: &mut [proto::ConfigEntry]) {
        entries.sort_unstable_by(|a, b| a.key.cmp(&b.key));
        for entry in entries {
            if let Some(value) = &mut entry.value {
                normalize(value)
            }
        }
    }
    if let Operation::ConfigReload(request) = operation
        && let Some(patch) = &mut request.patch
    {
        normalize_table(&mut patch.entries);
    }
    let mut bytes = Vec::with_capacity(operation.encoded_len());
    operation.encode(&mut bytes);
    Sha256::digest(bytes).into()
}
fn recorded_matches(record: &request_journal::Record, method: Method, operation: &Operation, digest: [u8; 32]) -> bool {
    if record.protobuf {
        record.digest == digest
    } else {
        #[cfg(windows)]
        {
            let _ = (method, operation);
            false
        }
        #[cfg(target_os = "linux")]
        digest_matches(&record.digest, method, &bee_control_json::params_json(operation))
    }
}

/// 旧版本客户端对省略字段和显式 `null` 使用了不同的摘要输入形状，而 v2 的
/// Protobuf 存在性表示无法区分二者。幂等查找与 `requests.get` 比较时，把可选字段的
/// 缺失/null 变体作为等价旧输入处理；新写入直接对规范化的操作消息计算摘要。
#[cfg(target_os = "linux")]
fn digest_matches(recorded: &[u8; 32], method: Method, params: &Value) -> bool {
    if digest(params) == *recorded {
        return true;
    }
    let Some(meta) = bee_control_protocol::method_meta(method.as_str()) else {
        return false;
    };
    let schema = schema();
    legacy_param_variants(schema, meta.request_message, params)
        .iter()
        .any(|variant| digest(variant) == *recorded)
}

#[cfg(target_os = "linux")]
const MAX_LEGACY_DIGEST_VARIANTS: usize = 1024;

#[cfg(target_os = "linux")]
fn legacy_param_variants(schema: &Schema, message_name: &str, value: &Value) -> Vec<Value> {
    let Value::Object(object) = value else {
        return Vec::new();
    };
    expand_legacy_map(schema, message_name, object.clone())
        .into_iter()
        .map(Value::Object)
        .collect()
}

#[cfg(target_os = "linux")]
fn skip_legacy_expansion(message_name: &str) -> bool {
    matches!(
        message_name,
        "bee.control.ConfigValue"
            | "bee.control.ConfigPatch"
            | "bee.control.PacketProtocol"
            | "bee.control.RpcErrorDetails"
    )
}

#[cfg(target_os = "linux")]
fn expand_legacy_map(
    schema: &Schema,
    message_name: &str,
    object: serde_json::Map<String, Value>,
) -> Vec<serde_json::Map<String, Value>> {
    if skip_legacy_expansion(message_name) {
        return vec![object];
    }
    let Some(message) = schema.messages.get(message_name) else {
        return vec![object];
    };
    if message.style == MessageStyle::TransparentMap {
        return vec![object];
    }
    let mut variants = vec![object];
    for field in &message.fields {
        if field.repeated || field.oneof.is_some() {
            continue;
        }
        let mut next = Vec::new();
        for mut item in variants {
            let present = item.get(&field.name).cloned();
            match present {
                Some(Value::Null) if field.meta.optional => {
                    next.push(item.clone());
                    item.remove(&field.name);
                    next.push(item);
                }
                None if field.meta.optional => {
                    next.push(item.clone());
                    item.insert(field.name.clone(), Value::Null);
                    next.push(item);
                }
                Some(value) => {
                    if let FieldKind::Message(nested) = &field.kind
                        && !skip_legacy_expansion(nested)
                        && let Some(nested_object) = value.as_object()
                    {
                        for expanded in expand_legacy_map(schema, nested, nested_object.clone()) {
                            let mut candidate = item.clone();
                            candidate.insert(field.name.clone(), Value::Object(expanded));
                            next.push(candidate);
                        }
                    } else {
                        next.push(item);
                    }
                }
                None => next.push(item),
            }
            if next.len() >= MAX_LEGACY_DIGEST_VARIANTS {
                next.truncate(MAX_LEGACY_DIGEST_VARIANTS);
                break;
            }
        }
        variants = next;
    }
    for oneof in &message.oneofs {
        match oneof.style {
            OneofStyle::Tagged(tag) => {
                let mut next = Vec::new();
                for item in variants {
                    let selected = item.get(tag).and_then(Value::as_str).and_then(|variant| {
                        oneof
                            .fields
                            .iter()
                            .map(|&index| &message.fields[index])
                            .find(|field| field.name == variant)
                    });
                    if let Some(field) = selected
                        && let FieldKind::Message(nested) = &field.kind
                        && !skip_legacy_expansion(nested)
                    {
                        next.extend(expand_legacy_map(schema, nested, item));
                    } else {
                        next.push(item);
                    }
                    if next.len() >= MAX_LEGACY_DIGEST_VARIANTS {
                        next.truncate(MAX_LEGACY_DIGEST_VARIANTS);
                        break;
                    }
                }
                variants = next;
            }
            OneofStyle::Keyed => {
                let mut next = Vec::new();
                for item in variants {
                    let mut expanded = false;
                    for &index in &oneof.fields {
                        let field = &message.fields[index];
                        let Some(value) = item.get(&field.name).cloned() else {
                            continue;
                        };
                        let FieldKind::Message(nested) = &field.kind else {
                            continue;
                        };
                        if skip_legacy_expansion(nested) {
                            continue;
                        }
                        let Some(nested_object) = value.as_object() else {
                            continue;
                        };
                        for variant in expand_legacy_map(schema, nested, nested_object.clone()) {
                            let mut candidate = item.clone();
                            candidate.insert(field.name.clone(), Value::Object(variant));
                            next.push(candidate);
                            if next.len() >= MAX_LEGACY_DIGEST_VARIANTS {
                                break;
                            }
                        }
                        expanded = true;
                        break;
                    }
                    if !expanded {
                        next.push(item);
                    }
                    if next.len() >= MAX_LEGACY_DIGEST_VARIANTS {
                        next.truncate(MAX_LEGACY_DIGEST_VARIANTS);
                        break;
                    }
                }
                variants = next;
            }
            OneofStyle::Untagged | OneofStyle::Special => {}
        }
    }
    variants.truncate(MAX_LEGACY_DIGEST_VARIANTS);
    variants
}

#[cfg(target_os = "linux")]
fn digest(value: &Value) -> [u8; 32] {
    // Sort object keys regardless of feature unification in serde_json.
    fn canonical(value: &Value, hash: &mut Sha256) {
        match value {
            Value::Object(map) => {
                hash.update(b"{");
                for (key, value) in map.iter().collect::<BTreeMap<_, _>>() {
                    hash.update(serde_json::to_string(key).expect("string"));
                    hash.update(b":");
                    canonical(value, hash);
                    hash.update(b",");
                }
                hash.update(b"}");
            }
            Value::Array(items) => {
                hash.update(b"[");
                for item in items {
                    canonical(item, hash);
                    hash.update(b",");
                }
                hash.update(b"]");
            }
            _ => hash.update(value.to_string()),
        }
    }
    let mut hash = Sha256::new();
    canonical(value, &mut hash);
    hash.finalize().into()
}

fn management_wall(node: &Node, wall: u64, now: u64) -> u64 {
    node.access_gate
        .management_view
        .as_ref()
        .map_or(wall, |view| wall.max(view.wall_at(Some(now))))
}

fn authorized(node: &Node) -> Result<&State> {
    node.authorized_config().map_err(|_| UNAVAILABLE)
}
fn committed(node: &Node) -> Result<&State> {
    node.management_state()
        .filter(|state| !state.is_unavailable())
        .ok_or(UNAVAILABLE)
}
fn head_ref(state: &State) -> HeadRef {
    let (seq, id) = state.head();
    HeadRef { seq, commit_id: id }
}
fn head(node: &Node, state: &State) -> Result<GovernanceHead> {
    let head = head_ref(state);
    Ok(GovernanceHead {
        seq: head.seq,
        commit_id: head.commit_id,
        network: state.network(),
        epoch: state.epoch(),
        governance_public: state.root(),
        realm: node.config_realm(),
        digest: state.digest()?,
        ready: node.management_ready(),
        local_root: node.config_root_local(),
        node_default: state.node_default().map(Into::into),
        next_author_seq: None,
    })
}
impl Context<'_> {
    fn route_version(&self) -> Option<u64> {
        #[cfg(target_os = "linux")]
        {
            self.node.kernel_route_version()
        }
        #[cfg(windows)]
        {
            self.view.route_version(self.node)
        }
    }
}

fn op_status(node: &Node, id: &OpId, route_version: Option<u64>) -> Result<proto::OperationStatus> {
    let state = committed(node)?;
    let seq = state.op_sequence(id);
    let commit = seq.and_then(|seq| state.commit_id(seq).map(|commit_id| OperationCommit { seq, commit_id }));
    let state_name = if seq.is_some() {
        OperationState::Committed
    } else if node.config_proposal_queued(id) {
        OperationState::Queued
    } else {
        OperationState::Unknown
    };
    wire(OperationStatus {
        op_id: *id,
        state: state_name,
        committed: seq.is_some(),
        commit,
        materialized: seq.is_some() && node.management_ready(),
        business_materialized: seq.is_some() && route_version.is_some(),
        head: head(node, state)?,
    })
}
fn wait_result(waiter: &Waiter, node: &Node, now: u64, route_version: Option<u64>) -> Option<Response> {
    let id = &waiter.params.op_id;
    let state = match committed(node) {
        Ok(state) => state,
        Err(err) => return Some(failure(waiter.id.clone(), err)),
    };
    // 待提交的操作可能撤销调用者权限，超时也不能从旧视图返回详情。
    let pending = node.management_pending() && !node.management_ready();
    if !pending && state.op_sequence(id).is_some() && (!waiter.params.require_materialized || node.management_ready()) {
        return Some(match op_status(node, id, route_version) {
            Ok(value) => result(waiter.id.clone(), Reply::ManagementWaitCommit(value)),
            Err(err) => failure(waiter.id.clone(), err),
        });
    }
    if now < waiter.deadline {
        return None;
    }
    let mut response = failure(waiter.id.clone(), Error::Rpc(RpcFailure::WaitTimeout));
    if let Some(Reply::Error(error)) = &mut response.outcome {
        use proto::rpc_error_details::Detail;
        let detail = if pending {
            None
        } else {
            op_status(node, id, route_version).ok().map(Detail::OperationStatus)
        };
        error.details = Some(proto::RpcErrorDetails {
            detail: Some(detail.unwrap_or(Detail::NullValue(proto::Empty {}))),
        });
    }
    Some(response)
}

#[cfg(test)]
mod error_mapping_tests {
    use super::*;
    fn failure(id: Value, err: Error) -> Value {
        bee_control_json::response_json(&super::failure(id.as_str().unwrap().to_owned(), err))
    }

    #[test]
    fn authorization_target_is_reused_for_execution() {
        let mut target = Authorized::default();
        let params = Operation::ProxyStart(proto::ProxyStartRequest {
            service: Some(vec![1; 16]),
            ipv6: Some(false),
        });
        assert_eq!(target.resource(&params, "service").unwrap(), [1; 16]);
        let params = Operation::ProxyStart(proto::ProxyStartRequest {
            service: Some(vec![2; 16]),
            ipv6: Some(false),
        });
        assert_eq!(target.resource(&params, "service").unwrap(), [1; 16]);
    }

    #[test]
    fn empty_method_is_rejected_in_the_envelope() {
        assert!(bee_control_json::request_from_json("x", "", &json!({}), None).is_err());
    }

    #[test]
    fn invalid_parameters_do_not_echo_input() {
        for (params, path) in [
            (json!({}), "ServicesCandidatesRequest.service"),
            (
                json!({"service":hex(&[1;16]),"limit":"secret-value"}),
                "ServicesCandidatesRequest.limit",
            ),
            (
                json!({"service":hex(&[1;16]),"secret-value":true}),
                "Unknown field in bee.control.ServicesCandidatesRequest",
            ),
        ] {
            let err = bee_control_json::request_from_json("x", Method::ServicesCandidates.as_str(), &params, None)
                .unwrap_err();
            assert_eq!(err.code(), bee_control_protocol::ErrorCode::InvalidArgument);
            assert!(err.message().contains(path), "{err}");
            assert!(!err.to_string().contains("secret-value"));
        }
    }

    /// `failure()` 的顶层码映射。治理写入的这些短码此前全部落进 `INVALID_ARGUMENT`
    /// 兜底，界面因此分不清「额度满」「版本过期」与「参数写错」。
    #[test]
    fn governance_refusals_keep_their_meaning_in_the_top_level_code() {
        // 容量：界面唯一能区分「额度满」与「参数错」的信号。
        let exhausted = failure(
            json!("t"),
            Error::Capacity(bee_core::CapacityError::Governance(
                bee_core::management::CapacityKind::Material,
            )),
        );
        assert_eq!(exhausted["error"]["code"], json!("RESOURCE_EXHAUSTED"));
        assert_eq!(exhausted["error"]["retryable"], json!(true), "容量可重试");
        // 版本/祖先冲突。
        for short in [
            GovernanceError::StaleRule,
            GovernanceError::MissingRuleParent,
            GovernanceError::NotAncestor,
            GovernanceError::AuthorEquivocation,
            GovernanceError::AlreadyRevoked,
        ] {
            let body = failure(json!("t"), Error::Governance(short));
            assert_eq!(body["error"]["code"], json!("CONFLICT"), "{short}");
        }
        // 越权。
        for short in [
            GovernanceError::ScopeEscalation,
            GovernanceError::MaskEscalation,
            GovernanceError::TermEscalation,
            GovernanceError::ProofSubjectMismatch,
            GovernanceError::ProofDepthExceeded,
        ] {
            let body = failure(json!("t"), Error::Governance(short));
            assert_eq!(body["error"]["code"], json!("PERMISSION_DENIED"), "{short}");
        }
        // 成员不存在。
        assert_eq!(
            failure(json!("t"), Error::Governance(GovernanceError::UnknownMember))["error"]["code"],
            json!("NOT_FOUND")
        );
        assert_eq!(
            failure(json!("t"), Error::Governance(GovernanceError::MemberRemoved))["error"]["code"],
            json!("CONFLICT")
        );
        // 其它语法类短码仍按参数错处理。
        for short in [
            "MANAGEMENT_POOL_OVERLAP",
            "MANAGEMENT_VIP_OVERLAP",
            "MANAGEMENT_BAD_PREFIX",
        ] {
            let body = failure(json!("t"), Error::Invalid(short));
            assert_eq!(body["error"]["code"], json!("INVALID_ARGUMENT"), "{short}");
        }
    }
}
