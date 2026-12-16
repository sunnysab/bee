//! Linux 后端：每次 `rtnetlink` 查询都在继承调用线程 network namespace 的独立线程里运行。
//!
//! 调用方是同步函数，而且可能正处在 `tokio` 的 `block_on` 内部，所以这里既不能用
//! `Handle::block_on`（async 上下文里会 panic），也不能用 `block_in_place`
//! （current_thread 运行时会 panic）。线程形状固定为：
//!
//! - 连接在本次查询线程自己的运行时里创建并 spawn，`Handle` 不跨线程。
//! - 请求通道用 `tokio::sync::mpsc`：换成 std 通道会在 async 块里阻塞运行时线程，
//!   把同一个运行时上的 `Connection` future 饿死成死锁。
//! - 回复通道用 `std::sync::mpsc`：接收方是普通同步函数，走 mutex 加 condvar，
//!   完全不碰 tokio 的 API。
mod enumerate;

use crate::{AddressInfo, InterfaceSource, info::LinkFacts};
use std::{
    future::Future,
    io,
    sync::mpsc,
    time::{Duration, Instant},
};

/// 整轮 dump 的上限，与原来阻塞 socket 的 `SO_RCVTIMEO` 一致。
const TIMEOUT: Duration = Duration::from_secs(2);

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
        request_in_namespace(Instant::now() + TIMEOUT, |handle| async move {
            enumerate::links(&handle).await
        })
    }
}
