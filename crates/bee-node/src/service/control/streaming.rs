//! Linux 管理连接的提交等待与事件订阅，独立于普通请求的并发配额。
use super::{
    AdminAccess, DEADLINE, Request, Result, Stream, WAIT_DEADLINE, error, framing::hangup, is_wait,
    management_rpc, read_request, result_timeout, submit, write_response,
};
use serde_json::Value;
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
pub(crate) const MAX_WAITERS: usize = 32;
/// 已认证流式订阅的连接配额，与 owner 保留的等待 oneshot 数一致；不占普通 8 槽。
pub(crate) const MAX_STREAMS: usize = 2;

fn is_subscribe(value: &Value) -> bool {
    value.get("v").and_then(Value::as_u64) == Some(1)
        && value.get("method").and_then(Value::as_str) == Some("events.subscribe")
}

/// 非服务 UID 可读取成员状态和统计；版本化请求继续交给管理 API 的公开读取授权。
fn member_read_allowed(bytes: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        return false;
    };
    if value.get("v").and_then(Value::as_u64) == Some(1) && value.get("method").is_some() {
        return true;
    }
    matches!(
        value.get("op").and_then(Value::as_str),
        Some("status" | "statistics")
    )
}

/// 订阅连接的内部编号来源。与配额一样只在进程内使用，不写入任何响应。
static STREAM_SLOT: AtomicU64 = AtomicU64::new(1);

/// 两类准入配额：普通连接（含借用等待提交额度）与已认证流式订阅各一份。
#[derive(Clone)]
pub(super) struct Limits {
    pub(super) waits: Arc<Semaphore>,
    pub(super) streams: Arc<Semaphore>,
}

/// 一条已认证流式订阅的连接事实：配额、对端、首帧字节、管理员身份与内部编号。
/// 只由本进程构造，不从任何请求反序列化。
struct Subscribed<S> {
    stream: S,
    slot: tokio::sync::OwnedSemaphorePermit,
    bytes: Vec<u8>,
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
    Next { number: u64, epoch: u64, seq: u64 },
}

pub(super) async fn serve_connection(
    stream: &impl Stream,
    sender: mpsc::Sender<Option<Request>>,
    admin: Option<AdminAccess>,
    slot: tokio::sync::OwnedSemaphorePermit,
    limits: Limits,
    deadline: Instant,
    trusted: bool,
) -> Result<()> {
    let bytes = read_request(stream, admin, deadline).await?;
    if admin.is_none() && !trusted && !member_read_allowed(&bytes) {
        let reply = serde_json::json!({
            "event": "command_error",
            "reason": "CONTROL_PERMISSION_DENIED"
        });
        return timeout_at(deadline, write_response(stream, reply))
            .await
            .map_err(result_timeout)?;
    }
    let envelope = serde_json::from_slice::<Value>(&bytes).ok();
    // 订阅是已认证的流式连接：它换用独立的 2 个配额，不占普通 8 槽。
    if let Some(admin) = admin.filter(|_| envelope.as_ref().is_some_and(is_subscribe)) {
        let id = envelope
            .as_ref()
            .and_then(|value| value.get("id").cloned())
            .unwrap_or(Value::Null);
        let Ok(stream_slot) = limits.streams.try_acquire_owned() else {
            return timeout_at(
                deadline,
                write_response(
                    &stream,
                    error(id, "RESOURCE_EXHAUSTED", "Too many event subscribers"),
                ),
            )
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
                bytes,
                admin,
                number,
            },
            &sender,
        )
        .await;
    }
    let wait = admin.is_some() && envelope.as_ref().is_some_and(is_wait);
    let _slot = if wait {
        match limits.waits.try_acquire_owned() {
            Ok(wait_slot) => {
                drop(slot);
                wait_slot
            }
            Err(_) => {
                let id = envelope
                    .and_then(|value| value.get("id").cloned())
                    .unwrap_or(Value::Null);
                return timeout_at(
                    deadline,
                    write_response(
                        &stream,
                        error(id, "RESOURCE_EXHAUSTED", "Too many commit waiters"),
                    ),
                )
                .await
                .map_err(result_timeout)?;
            }
        }
    } else {
        slot
    };
    let deadline = if wait {
        Instant::now() + WAIT_DEADLINE
    } else {
        deadline
    };
    submit(stream, sender, admin, bytes, deadline, trusted).await
}

/// 一帧最多等五秒的写窗口；订阅总期限在此同时生效。
async fn write_frame(stream: &impl Stream, value: &Value, deadline: Instant) -> Result<()> {
    let at = (Instant::now() + DEADLINE).min(deadline);
    timeout_at(at, write_response(stream, value.clone()))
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
    bytes: Vec<u8>,
) -> Option<Value> {
    let (reply, response) = oneshot::channel();
    sender
        .send(Some(Request {
            bytes,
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
/// 连接约定：客户端在鉴权 JSON 行之后不再发送数据，并保持连接双向打开。读到 EOF 或额外
/// 输入即终止并关闭连接。普通 RPC 不受该限制。
///
/// 关闭检测与总期限包住整个驱动：首帧请求、等 owner、每次 socket 写入和错误终态都在
/// 同一个 select 内，收到关闭或额外输入即停止，不必等下一次交互。这里只说明已观察到
/// 关闭；此前已经写进内核的字节不被撤回。守卫与专用配额在 select 返回后自然释放。
async fn serve_subscription(
    subscribed: Subscribed<impl Stream>,
    sender: &mpsc::Sender<Option<Request>>,
) -> Result<()> {
    let Subscribed {
        stream,
        slot,
        bytes,
        admin,
        number,
    } = subscribed;
    let _slot = slot;
    let deadline = Instant::now() + SUBSCRIPTION;
    // 生命周期守卫：owner 持有发送端，本连接持有接收端到结束。连接从任一出口离开时
    // 接收端随作用域丢弃，owner 的 `Sender::is_closed()` 变为真后清理这条位置。
    // 两侧都不发送任何消息。
    let (alive, _guard) = oneshot::channel::<()>();
    let driver = async {
        let Some(first) =
            exchange(sender, admin, Subscription::Open { number, alive }, bytes).await
        else {
            return Ok(());
        };
        let Some((epoch, seq)) = frame_envelope(&first) else {
            // 首帧被拒（未知事件、撤权、治理视图不可用）：写回并关闭连接。
            return write_frame(&stream, &first, deadline).await;
        };
        write_frame(&stream, &first, deadline).await?;
        frames(&stream, sender, admin, number, epoch, seq, deadline).await
    };
    tokio::select! {
        biased;
        _ = hangup(&stream) => Ok(()),
        _ = sleep_until(deadline) => Ok(()),
        result = driver => result,
    }
}

/// 逐帧推进：每写完一帧才提交下一次拉取。
async fn frames(
    stream: &impl Stream,
    sender: &mpsc::Sender<Option<Request>>,
    admin: AdminAccess,
    stream_id: u64,
    epoch: u64,
    mut seq: u64,
    deadline: Instant,
) -> Result<()> {
    while Instant::now() < deadline {
        // 等待下一条提交没有单独的空闲上限，只受订阅总期限约束。
        let Some(frame) = exchange(
            sender,
            admin,
            Subscription::Next {
                number: stream_id,
                epoch,
                seq,
            },
            Vec::new(),
        )
        .await
        else {
            return Ok(());
        };
        // owner 是唯一权威：错误 envelope 直接写回后终止连接。
        if frame.get("error").is_some() {
            return write_frame(stream, &frame, deadline).await;
        }
        // 后续帧是顶层 event/seq，不包在 result 里；其他形状都不再往后推序号。
        let next = frame
            .get("event")
            .filter(|event| event.as_str() == Some("commit_persisted"))
            .and(frame.get("seq"))
            .and_then(Value::as_str)
            .and_then(|next| next.parse::<u64>().ok())
            .filter(|next| Some(*next) == seq.checked_add(1));
        let Some(next) = next else {
            return Ok(());
        };
        seq = next;
        write_frame(stream, &frame, deadline).await?;
    }
    Ok(())
}

fn frame_envelope(value: &Value) -> Option<(u64, u64)> {
    let result = value.get("result")?;
    if result.get("event").and_then(Value::as_str) != Some("subscribed") {
        return None;
    }
    management_rpc::decode::<6>(result.get("network")?.as_str()?).ok()?;
    management_rpc::decode::<32>(result.get("head_id")?.as_str()?).ok()?;
    let epoch = result.get("epoch")?.as_str()?.parse().ok()?;
    let head = result.get("head_seq")?.as_str()?.parse().ok()?;
    Some((epoch, head))
}
