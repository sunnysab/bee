//! Linux 出口变化只使已配置的发现工作提前，不提供新的地址或授权。
use crate::runtime::Io;
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use std::{
    io,
    task::{Context, Poll},
};
use tokio::io::Interest;

#[derive(Default)]
pub(super) struct Changes {
    routes: Option<Io<Socket>>,
    next_event: u64,
    clock_offset: Option<u64>,
    refresh_after: u64,
    pending: bool,
}

impl Changes {
    pub(super) fn listen() -> Self {
        let routes = subscribe().map_err(watch_error).ok();
        Self {
            routes,
            ..Self::default()
        }
    }

    // 合并突发通知。运行时每轮最多休眠 20 ms，限频期间仍有定时维护。
    pub(super) fn notified(&mut self, cx: &mut Context<'_>, now: u64) -> bool {
        if now < self.next_event {
            return false;
        }
        let Some(socket) = &mut self.routes else {
            return false;
        };
        let result = match socket.poll_read_ready(cx) {
            Poll::Pending => return false,
            Poll::Ready(Err(error)) => Err(error),
            Poll::Ready(Ok(_)) => read_changes(socket, &mut self.pending),
        };
        if let Err(error) = result {
            watch_error(error);
            self.routes = None;
            self.pending = true;
        }
        self.next_event = now.saturating_add(50);
        true
    }

    pub(super) fn poll(&mut self, links_changed: bool, wall: u64, now: u64) -> bool {
        // Linux 的单调时钟不计休眠。墙钟前跳也只会触发重新确认，不参与授权计时。
        let offset = wall.saturating_sub(now / 1000);
        let previous = self.clock_offset.replace(offset);
        let resumed = previous.is_some_and(|last| offset > last.saturating_add(1));
        self.pending |= (links_changed && previous.is_some()) || resumed;
        if !self.pending || now < self.refresh_after {
            return false;
        }
        self.pending = false;
        self.refresh_after = now.saturating_add(5000);
        true
    }
}

fn watch_error(error: io::Error) {
    crate::service::output::emit_level(
        "warn",
        || serde_json::json!({"event": "route_watch_unavailable", "error": error.to_string()}),
    );
}

fn subscribe() -> io::Result<Io<Socket>> {
    let mut socket = Socket::new(NETLINK_ROUTE)?;
    socket.set_non_blocking(true)?;
    let groups = libc::RTMGRP_IPV4_ROUTE
        | libc::RTMGRP_IPV6_ROUTE
        | libc::RTMGRP_LINK
        | libc::RTMGRP_IPV4_IFADDR
        | libc::RTMGRP_IPV6_IFADDR;
    socket.bind(&SocketAddr::new(0, groups as u32))?;
    Ok(Io::new(socket))
}

fn read_changes(socket: &Io<Socket>, pending: &mut bool) -> io::Result<()> {
    let mut buf = [0; 4096];
    // 限制每次维护消耗的工作量；队列溢出时保守地重新确认一次。
    for _ in 0..64 {
        let (len, sender) = match socket.try_io(Interest::READABLE, |s| {
            s.recv_from(&mut buf.as_mut_slice(), 0)
        }) {
            Ok(value) => value,
            Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => {
                *pending = true;
                continue;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) => return Err(error),
        };
        if sender.port_number() != 0 {
            continue;
        }
        let Some(mut messages) = buf.get(..len) else {
            *pending = true;
            return Ok(());
        };
        while messages.len() >= 16 {
            let size = u32::from_ne_bytes(messages[..4].try_into().unwrap()) as usize;
            let kind = u16::from_ne_bytes([messages[4], messages[5]]);
            if size < 16 || size > messages.len() {
                *pending = true;
                return Ok(());
            }
            // nlmsghdr 后是 rtmsg，目的前缀长度为零的单播路由才是默认路由。
            if matches!(kind, libc::RTM_NEWROUTE | libc::RTM_DELROUTE)
                && size >= 28
                && messages[17] == 0
                && messages[23] == libc::RTN_UNICAST
            {
                *pending = true;
            }
            messages = messages.get(size.next_multiple_of(4)..).unwrap_or_default();
        }
    }
    Ok(())
}
