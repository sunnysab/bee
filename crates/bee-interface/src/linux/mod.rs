//! Linux 后端：`rtnetlink` 的 dump 跑在一个常驻线程自己的 current_thread 运行时里。
//!
//! 调用方是同步函数，而且可能正处在 `tokio` 的 `block_on` 内部，所以这里既不能用
//! `Handle::block_on`（async 上下文里会 panic），也不能用 `block_in_place`
//! （current_thread 运行时会 panic）。线程形状固定为：
//!
//! - 连接在 netlink 线程自己的运行时里创建并 spawn，`Handle` 不跨线程。
//! - 请求通道用 `tokio::sync::mpsc`：换成 std 通道会在 async 块里阻塞运行时线程，
//!   把同一个运行时上的 `Connection` future 饿死成死锁。
//! - 回复通道用 `std::sync::mpsc`：接收方是普通同步函数，走 mutex 加 condvar，
//!   完全不碰 tokio 的 API。
mod enumerate;

use crate::{AddressInfo, InterfaceSource, info::LinkFacts};
use std::{
    future::Future,
    io,
    sync::{OnceLock, mpsc},
    time::{Duration, Instant},
};
use tokio::sync::mpsc as requests;

/// 整轮 dump 的上限，与原来阻塞 socket 的 `SO_RCVTIMEO` 一致。
const TIMEOUT: Duration = Duration::from_secs(2);
/// 积压请求的上限。进程内真正并发调用 `enumerate` 的只有启动与每秒刷新两处。
const BACKLOG: usize = 4;

/// 线程从调用方继承 namespace；每次新建 socket，避免复用其他 namespace 的连接。
pub(crate) fn addresses(deadline: Instant) -> io::Result<Vec<AddressInfo>> {
    request_in_namespace(deadline, |handle| async move {
        enumerate::addresses(&handle).await
    })
}

pub(crate) fn routes(
    family: crate::AddressFamily,
    deadline: Instant,
) -> io::Result<Vec<crate::RouteInfo>> {
    request_in_namespace(deadline, move |handle| async move {
        enumerate::routes(&handle, family).await
    })
}

fn request_in_namespace<T, F, Fut>(deadline: Instant, operation: F) -> io::Result<T>
where
    T: Send + 'static,
    F: FnOnce(rtnetlink::Handle) -> Fut + Send + 'static,
    Fut: Future<Output = io::Result<T>>,
{
    deadline
        .checked_duration_since(Instant::now())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "netlink dump deadline expired"))?;
    let (reply, answer) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("bee-netlink".to_owned())
        .spawn(move || {
            let result = (|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                runtime.block_on(async {
                    let remaining =
                        deadline
                            .checked_duration_since(Instant::now())
                            .ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    "netlink dump deadline expired",
                                )
                            })?;
                    tokio::time::timeout(remaining, async {
                        let (connection, handle, _) = rtnetlink::new_connection()?;
                        tokio::spawn(connection);
                        operation(handle).await
                    })
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "netlink dump timed out")
                    })?
                })
            })();
            let _ = reply.send(result);
        })?;
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "netlink dump deadline expired"))?;
    let result = answer
        .recv_timeout(remaining)
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "netlink dump timed out"))?;
    if Instant::now() >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "netlink dump timed out",
        ));
    }
    result
}

/// 本平台的取数入口。
pub(crate) struct Platform;

impl InterfaceSource for Platform {
    fn links(&self) -> io::Result<Vec<LinkFacts>> {
        request()
    }
}

struct Request {
    reply: mpsc::SyncSender<io::Result<Vec<LinkFacts>>>,
}

/// 一次取数：投递请求，然后在当前线程上同步等回复。超时返回错误，不 panic。
fn request() -> io::Result<Vec<LinkFacts>> {
    let (reply, answer) = mpsc::sync_channel(1);
    channel()?
        .try_send(Request { reply })
        .map_err(|_| io::Error::other("the interface thread is busy"))?;
    answer
        .recv_timeout(TIMEOUT)
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "interface dump timed out"))?
}

/// 进程内唯一的请求通道，线程按需启动一次。
fn channel() -> io::Result<&'static requests::Sender<Request>> {
    static CHANNEL: OnceLock<Result<requests::Sender<Request>, String>> = OnceLock::new();
    CHANNEL
        .get_or_init(start)
        .as_ref()
        .map_err(|message| io::Error::other(message.clone()))
}

fn start() -> Result<requests::Sender<Request>, String> {
    let (sender, mut queue) = requests::channel::<Request>(BACKLOG);
    let (ready, ready_ack) = mpsc::sync_channel::<Result<(), String>>(1);
    std::thread::Builder::new()
        .name("bee-interface".to_owned())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = ready.send(Err(format!("tokio runtime: {error}")));
                    return;
                }
            };
            runtime.block_on(async move {
                let (connection, handle, _) = match rtnetlink::new_connection() {
                    Ok(parts) => parts,
                    Err(error) => {
                        let _ = ready.send(Err(format!("netlink connection: {error}")));
                        return;
                    }
                };
                tokio::spawn(connection);
                if ready.send(Ok(())).is_err() {
                    return;
                }
                while let Some(request) = queue.recv().await {
                    // 回复走 std 通道：调用方是阻塞线程，这里用 tokio 的发送方式
                    // 要么阻塞这个运行时，要么在接收方已超时后出错。
                    let _ = request.reply.try_send(enumerate::links(&handle).await);
                }
            });
        })
        .map_err(|error| format!("interface thread: {error}"))?;
    match ready_ack.recv() {
        Ok(Ok(())) => Ok(sender),
        Ok(Err(message)) => Err(message),
        Err(error) => Err(format!("interface thread: {error}")),
    }
}
