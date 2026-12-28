//! 管理连接的提交等待与事件订阅。
use super::{
    AdminAccess, DEADLINE, Request, Result, Stream, WAIT_DEADLINE, framing::hangup, result_timeout, submit,
    write_protocol_frame, write_response_value,
};
use bee_control_protocol::{
    CommitPersistedEvent, ErrorCode,
    codec::DecodedRequest,
    frame,
    proto::{self, request::Operation as Op, response::Outcome as Reply},
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{Semaphore, mpsc, oneshot},
    time::{Instant, sleep_until, timeout_at},
};

/// 订阅整体上限。等待下一条提交没有单独的阻塞上限，只有这个总期限。
const SUBSCRIPTION: Duration = Duration::from_secs(60);
pub(crate) const MAX_WAITERS: usize = bee_control_protocol::COMMIT_WAITERS;
/// 已认证流式订阅的连接配额，与 owner 保留的等待 oneshot 数一致；不占普通 8 槽。
pub(crate) const MAX_STREAMS: usize = bee_control_protocol::EVENT_STREAMS;

/// 非服务 UID 可读取成员状态和统计；版本化请求继续交给管理 API 的公开读取授权。
fn member_read_allowed(decoded: &DecodedRequest) -> bool {
    match decoded.operation() {
        Some(
            Op::LocalStatus(_)
            | Op::LocalStatistics(_)
            | Op::NodeStatus(_)
            | Op::ConnectivityStatus(_)
            | Op::ManagementOpStatus(_)
            | Op::MembersGet(_)
            | Op::AclEvaluate(_),
        ) => true,
        Some(Op::ManagementHead(request)) => request.author_public.is_none() && request.capability_proof.is_none(),
        _ => false,
    }
}

/// 订阅连接的内部编号来源。与配额一样只在进程内使用，不写入任何响应。
static STREAM_SLOT: AtomicU64 = AtomicU64::new(1);

/// 两类准入配额：普通连接（含借用等待提交额度）与已认证流式订阅各一份。
#[derive(Clone)]
pub(super) struct Limits {
    pub(super) waits: Arc<Semaphore>,
    pub(super) streams: Arc<Semaphore>,
}

/// 一条已认证流式订阅的连接事实：配额、对端、首帧请求、管理员身份与内部编号。
/// 只由本进程构造，不从任何外部请求选择。
struct Subscribed<S> {
    stream: S,
    slot: tokio::sync::OwnedSemaphorePermit,
    request: DecodedRequest,
    admin: AdminAccess,
    number: u64,
}

/// 订阅连接的内部动作。`number` 是连接层分配的进程内编号，只用来关联同一条连接的
/// 首帧与逐帧拉取；它不写入任何响应，所以不是公开的续订 ID。
pub enum Subscription {
    /// 登记位置并立即发首帧。`alive` 是连接生命周期守卫的发送端：连接从任一出口离开时
    /// 接收端随之丢弃，owner 据此清理这条位置和它可能持有的 oneshot。
    Open {
        number: u64,
        alive: tokio::sync::oneshot::Sender<()>,
    },
    /// 上一帧已写完，等下一帧。`epoch`、`seq` 只取自该连接已收到的 owner 响应。
    Next {
        number: u64,
        epoch: u64,
        seq: u64,
        reply: oneshot::Sender<CommitPersistedEvent>,
    },
}

#[cfg(unix)]
pub(super) async fn serve_connection(
    stream: &impl Stream,
    sender: mpsc::Sender<Option<Request>>,
    admin: Option<AdminAccess>,
    slot: tokio::sync::OwnedSemaphorePermit,
    limits: Limits,
    deadline: Instant,
    trusted: bool,
) -> Result<()> {
    let decoded = super::read_request(stream, admin, deadline).await?;
    dispatch(stream, sender, admin, slot, limits, deadline, trusted, decoded).await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn dispatch(
    stream: &impl Stream,
    sender: mpsc::Sender<Option<Request>>,
    admin: Option<AdminAccess>,
    slot: tokio::sync::OwnedSemaphorePermit,
    limits: Limits,
    deadline: Instant,
    trusted: bool,
    decoded: DecodedRequest,
) -> Result<()> {
    if admin.is_none() && !trusted && !member_read_allowed(&decoded) {
        let response = bee_control_protocol::error_response(
            Some(&decoded.id),
            ErrorCode::Unsupported,
            "UNSUPPORTED",
            "Method or feature unavailable",
        );
        let payload = bee_control_protocol::encode_response_bounded(&response);
        timeout_at(deadline, write_protocol_frame(stream, frame::KIND_RESPONSE, &payload))
            .await
            .map_err(result_timeout)??;
        return Ok(());
    }
    // 订阅是已认证的流式连接：它换用独立的 2 个配额，不占普通 8 槽。
    if let Some(admin) = admin.filter(|_| matches!(decoded.operation(), Some(Op::EventsSubscribe(_)))) {
        let Ok(stream_slot) = limits.streams.try_acquire_owned() else {
            let response = bee_control_protocol::error_response(
                Some(&decoded.id),
                ErrorCode::ResourceExhausted,
                "RESOURCE_EXHAUSTED",
                "Too many event subscribers",
            );
            let payload = bee_control_protocol::encode_response_bounded(&response);
            return timeout_at(deadline, write_protocol_frame(stream, frame::KIND_RESPONSE, &payload))
                .await
                .map_err(result_timeout)?;
        };
        drop(slot);
        // 每次订阅分配一个新的内部编号：客户端自选的请求 `id` 可能重复，不能当作位置。
        let number = STREAM_SLOT.fetch_add(1, Ordering::Relaxed);
        return serve_subscription(
            Subscribed {
                stream,
                slot: stream_slot,
                request: decoded,
                admin,
                number,
            },
            &sender,
        )
        .await;
    }
    let wait = admin.is_some() && matches!(decoded.operation(), Some(Op::ManagementWaitCommit(_)));
    let _slot = if wait {
        match limits.waits.try_acquire_owned() {
            Ok(wait_slot) => {
                drop(slot);
                wait_slot
            }
            Err(_) => {
                let response = bee_control_protocol::error_response(
                    Some(&decoded.id),
                    ErrorCode::ResourceExhausted,
                    "RESOURCE_EXHAUSTED",
                    "Too many commit waiters",
                );
                let payload = bee_control_protocol::encode_response_bounded(&response);
                return timeout_at(deadline, write_protocol_frame(stream, frame::KIND_RESPONSE, &payload))
                    .await
                    .map_err(result_timeout)?;
            }
        }
    } else {
        slot
    };
    let deadline = if wait { Instant::now() + WAIT_DEADLINE } else { deadline };
    let request = submit(stream, sender, admin, decoded, deadline, trusted);
    if !wait {
        return request.await;
    }
    // 仅取消只读等待，不能根据断连推断写请求是否已经执行。
    tokio::select! {
        biased;
        _ = wait_disconnect(stream) => Ok(()),
        result = request => result,
    }
}

async fn wait_disconnect(stream: &impl Stream) {
    hangup(stream).await;
    // Unix 客户端可在完整请求后关闭写侧，EOF 不代表无法接收响应。
    // 此后可读事件会一直就绪，只在等待期限内低频检查完整挂断。
    #[cfg(unix)]
    while !stream.reply_closed() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// 一帧最多等五秒的写窗口；订阅总期限在此同时生效。
async fn write_frame_value(stream: &impl Stream, response: &proto::Response, deadline: Instant) -> Result<()> {
    let at = (Instant::now() + DEADLINE).min(deadline);
    timeout_at(at, write_response_value(stream, response))
        .await
        .map_err(result_timeout)?
}

async fn write_event_value(stream: &impl Stream, event: &CommitPersistedEvent, deadline: Instant) -> Result<()> {
    let at = (Instant::now() + DEADLINE).min(deadline);
    let payload =
        bee_control_protocol::encode_event(event).map_err(|_| crate::Error::Invalid("CONTROL_EVENT_ENCODE"))?;
    timeout_at(at, write_protocol_frame(stream, frame::KIND_EVENT, &payload))
        .await
        .map_err(result_timeout)?
}

/// 提交一条内部订阅动作并等 owner 回复。
///
/// 只等这一项：连接关闭与总期限由订阅驱动外层的 select 覆盖，这里不重复监听。
async fn exchange(
    sender: &mpsc::Sender<Option<Request>>,
    admin: AdminAccess,
    subscription: Subscription,
    decoded: Option<DecodedRequest>,
) -> Option<proto::Response> {
    let (reply, response) = oneshot::channel();
    sender
        .send(Some(Request {
            decoded,
            reply,
            admin: Some(admin),
            trusted: false,
            subscription: Some(subscription),
        }))
        .await
        .ok()?;
    response.await.ok()
}

/// 订阅连接：首帧之后每写完一帧才提交一次内部拉取。上一次 seq 和 epoch 只取自同一连接
/// 收到的已验 owner 响应，没有 token，也没有公开续订 ID。
///
/// 连接约定：客户端在首帧之后不再发送数据，并保持连接双向打开。读到 EOF 或额外
/// 输入即终止并关闭连接。普通 RPC 不受该限制。
async fn serve_subscription(subscribed: Subscribed<impl Stream>, sender: &mpsc::Sender<Option<Request>>) -> Result<()> {
    let Subscribed {
        stream,
        slot,
        request,
        admin,
        number,
    } = subscribed;
    let _slot = slot;
    let deadline = Instant::now() + SUBSCRIPTION;
    // 生命周期守卫：owner 持有发送端，本连接持有接收端到结束。连接从任一出口离开时
    // 接收端随作用域丢弃，owner 的 `Sender::is_closed()` 变为真后清理这条位置。
    let (alive, _guard) = oneshot::channel::<()>();
    let driver = async {
        let Some(first) = exchange(sender, admin, Subscription::Open { number, alive }, Some(request)).await else {
            return Ok(());
        };
        let Some((epoch, seq)) = frame_envelope(&first) else {
            // 首帧被拒（未知事件、撤权、治理视图不可用）：写回并关闭连接。
            return write_frame_value(&stream, &first, deadline).await;
        };
        write_frame_value(&stream, &first, deadline).await?;
        frames(
            &stream,
            sender,
            admin,
            StreamCursor {
                stream_id: number,
                epoch,
                seq,
            },
            deadline,
        )
        .await
    };
    tokio::select! {
        biased;
        _ = hangup(&stream) => Ok(()),
        _ = sleep_until(deadline) => Ok(()),
        result = driver => result,
    }
}

struct StreamCursor {
    stream_id: u64,
    epoch: u64,
    seq: u64,
}

/// 逐帧推进：每写完一帧才提交下一次拉取。
async fn frames(
    stream: &impl Stream,
    sender: &mpsc::Sender<Option<Request>>,
    admin: AdminAccess,
    StreamCursor {
        stream_id,
        epoch,
        mut seq,
    }: StreamCursor,
    deadline: Instant,
) -> Result<()> {
    while Instant::now() < deadline {
        let (event_reply, mut event) = oneshot::channel();
        let (reply, mut response) = oneshot::channel();
        if sender
            .send(Some(Request {
                decoded: None,
                reply,
                admin: Some(admin),
                trusted: false,
                subscription: Some(Subscription::Next {
                    number: stream_id,
                    epoch,
                    seq,
                    reply: event_reply,
                }),
            }))
            .await
            .is_err()
        {
            return Ok(());
        }
        // Either channel may close first as the owner drops the unused sender.
        let frame = tokio::select! {
            value = &mut event => match value {
                Ok(event) => Some(Ok(event)),
                Err(_) => response.await.ok().map(Err),
            },
            value = &mut response => match value {
                Ok(response) => Some(Err(response)),
                Err(_) => event.await.ok().map(Ok),
            },
        };
        let event = match frame {
            Some(Ok(event)) => event,
            Some(Err(response)) => return write_frame_value(stream, &response, deadline).await,
            None => return Ok(()),
        };
        if Some(event.seq) != seq.checked_add(1) {
            return Ok(());
        }
        seq = event.seq;
        write_event_value(stream, &event, deadline).await?;
    }
    Ok(())
}

fn frame_envelope(response: &proto::Response) -> Option<(u64, u64)> {
    let Some(Reply::EventsSubscribe(result)) = response.outcome.as_ref() else {
        return None;
    };
    if result.event != Some(1) || result.network.as_ref()?.len() != 6 || result.head_id.as_ref()?.len() != 32 {
        return None;
    }
    Some((result.epoch?, result.head_seq?))
}
