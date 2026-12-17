//! Fixed local TCP mapping in an already verified owned business namespace.
use super::super::tcp;
use bee_core::Result;
use bee_platform::tun;
use std::{
    net::{SocketAddr, TcpListener},
    time::{Duration, Instant},
};
pub(super) fn proxy(
    pid: u32,
    inode: u64,
    listen: SocketAddr,
    backend: SocketAddr,
    connections: u16,
    rate: u32,
) -> Result<tcp::Proxy> {
    let limits = tcp::Limits {
        max_connections: usize::from(connections),
        bytes_per_second: u64::from(rate),
        ..Default::default()
    };
    let proxy = tun::in_owned_namespace(pid, inode, move || {
        Ok(tcp::Proxy::start_owned(
            TcpListener::bind(listen)?,
            limits,
            pid,
            inode,
        )?)
    })?;
    proxy.authorize(vec![backend], Instant::now() + Duration::from_millis(500))?;
    Ok(proxy)
}
pub(super) fn proxy_current(
    listen: SocketAddr,
    backend: SocketAddr,
    connections: u16,
    rate: u32,
) -> Result<tcp::Proxy> {
    let limits = tcp::Limits {
        max_connections: usize::from(connections),
        bytes_per_second: u64::from(rate),
        ..Default::default()
    };
    let proxy = tcp::Proxy::start(TcpListener::bind(listen)?, limits)?;
    proxy.authorize(vec![backend], Instant::now() + Duration::from_millis(500))?;
    Ok(proxy)
}

pub(super) fn renew(proxy: &tcp::Proxy, backend: SocketAddr) -> Result<()> {
    let until = Instant::now() + Duration::from_millis(500);
    proxy
        .renew(until)
        .or_else(|_| proxy.authorize(vec![backend], until))?;
    Ok(())
}
