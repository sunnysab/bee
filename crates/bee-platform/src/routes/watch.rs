//! Linux rtnetlink route/address/link watcher for the owning service loop.
use crate::socket::Io;
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use std::{
    collections::BTreeSet,
    io,
    net::IpAddr,
    task::{Context, Poll},
};
use tokio::io::Interest;

/// One poll batch of kernel network changes.
#[derive(Debug, Default)]
pub struct RouteEvents {
    pub refresh: bool,
    pub pending: bool,
    pub reachable: BTreeSet<(u32, IpAddr)>,
}

/// Owns the rtnetlink subscription used to react to Linux route, link and address changes.
pub struct RouteWatch {
    socket: Option<Io<Socket>>,
}

impl RouteWatch {
    pub fn listen() -> io::Result<Self> {
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        socket.set_non_blocking(true)?;
        let groups = libc::RTMGRP_IPV4_ROUTE
            | libc::RTMGRP_IPV6_ROUTE
            | libc::RTMGRP_NEIGH
            | libc::RTMGRP_LINK
            | libc::RTMGRP_IPV4_IFADDR
            | libc::RTMGRP_IPV6_IFADDR;
        socket.bind(&SocketAddr::new(0, groups as u32))?;
        Ok(Self {
            socket: Some(Io::new(socket)),
        })
    }

    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<RouteEvents>> {
        let Some(socket) = &mut self.socket else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "route watch is closed",
            )));
        };
        match socket.poll_read_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        let mut events = RouteEvents::default();
        Poll::Ready(read_changes(socket, &mut events).map(|refresh| {
            events.refresh = refresh;
            events
        }))
    }

    pub fn close(&mut self) {
        self.socket = None;
    }
}

// ndmsg 后跟四字节对齐的 rtattr。忽略非 IP 邻居和缺少目标地址的通知。
fn reachable_neighbor(body: &[u8]) -> Option<(u32, IpAddr)> {
    let (header, mut attrs) = body.split_at_checked(12)?;
    let index = u32::from_ne_bytes(header[4..8].try_into().ok()?);
    if index == 0 || u16::from_ne_bytes([header[8], header[9]]) != libc::NUD_REACHABLE {
        return None;
    }
    while attrs.len() >= 4 {
        let len = u16::from_ne_bytes([attrs[0], attrs[1]]) as usize;
        let data = attrs.get(4..len)?;
        if u16::from_ne_bytes([attrs[2], attrs[3]]) == libc::NDA_DST {
            let ip = match i32::from(header[0]) {
                libc::AF_INET => IpAddr::from(<[u8; 4]>::try_from(data).ok()?),
                libc::AF_INET6 => IpAddr::from(<[u8; 16]>::try_from(data).ok()?),
                _ => return None,
            };
            return Some((index, ip));
        }
        attrs = attrs.get(len.next_multiple_of(4)..)?;
    }
    None
}

fn read_changes(socket: &Io<Socket>, events: &mut RouteEvents) -> io::Result<bool> {
    let mut refresh = false;
    let mut buf = [0; 4096];
    // 限制每次维护消耗的工作量；队列溢出时保守地重新确认一次。
    for _ in 0..64 {
        let (len, sender) = match socket.try_io(Interest::READABLE, |s| {
            s.recv_from(&mut buf.as_mut_slice(), 0)
        }) {
            Ok(value) => value,
            Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => {
                events.pending = true;
                refresh = true;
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
            events.pending = true;
            return Ok(true);
        };
        while messages.len() >= 16 {
            let size = u32::from_ne_bytes(messages[..4].try_into().unwrap()) as usize;
            let kind = u16::from_ne_bytes([messages[4], messages[5]]);
            if size < 16 || size > messages.len() {
                events.pending = true;
                return Ok(true);
            }
            if kind == libc::RTM_NEWNEIGH {
                if events.reachable.len() < 64
                    && let Some(peer) = reachable_neighbor(&messages[16..size])
                {
                    events.reachable.insert(peer);
                }
            } else if matches!(
                kind,
                libc::RTM_NEWADDR | libc::RTM_DELADDR | libc::RTM_NEWLINK | libc::RTM_DELLINK
            ) {
                refresh = true;
            }
            // nlmsghdr 后是 rtmsg，目的前缀长度为零的单播路由才是默认路由。
            if matches!(kind, libc::RTM_NEWROUTE | libc::RTM_DELROUTE)
                && size >= 28
                && messages[17] == 0
                && messages[23] == libc::RTN_UNICAST
            {
                events.pending = true;
                refresh = true;
            }
            messages = messages.get(size.next_multiple_of(4)..).unwrap_or_default();
        }
    }
    Ok(refresh)
}
