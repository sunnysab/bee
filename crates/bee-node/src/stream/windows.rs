//! Windows TCP 连接绑定到同一进程令牌、传输策略和网卡身份。
use super::{Framed, StreamIo};
use crate::{
    permit::{
        HostPermit,
        interface::{Interface, SnapshotLease},
    },
    runtime::Io,
};
use bee_core::{NodeId, native::Protocol};
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::Weak,
    task::{Context, Poll},
    time::Duration,
};

#[derive(Debug)]
struct InterfaceUnavailable;
impl std::fmt::Display for InterfaceUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WINDOWS_INTERFACE_QUERY")
    }
}
impl std::error::Error for InterfaceUnavailable {}

pub(crate) fn is_interface_unavailable(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::WouldBlock
        && error
            .get_ref()
            .is_some_and(|inner| inner.is::<InterfaceUnavailable>())
}

fn denied(error: bee_core::Error) -> io::Error {
    if crate::permit::interface::is_snapshot_unavailable(&error) {
        io::Error::new(io::ErrorKind::WouldBlock, InterfaceUnavailable)
    } else {
        io::Error::new(io::ErrorKind::PermissionDenied, error.to_string())
    }
}

fn poll_verification(
    cx: &mut Context<'_>,
    check: impl FnOnce() -> io::Result<()>,
    wait: impl FnOnce(&mut Context<'_>) -> Poll<io::Result<()>>,
) -> Poll<io::Result<()>> {
    match check() {
        Err(error) if is_interface_unavailable(&error) => wait(cx),
        result => Poll::Ready(result),
    }
}

/// 将 socket 和创建它的权限一起持有，帧边界和每次读写均重新校验。
pub struct NativeTcpIo {
    socket: Option<Io<TcpStream>>,
    permit: HostPermit,
    interface: Interface,
    udp_lifetime: Weak<()>,
    udp_socket: Weak<UdpSocket>,
    udp_generation: u64,
    local: SocketAddr,
    remote: SocketAddr,
    peer: Option<NodeId>,
}
fn check_udp_lifetime(lifetime: &Weak<()>) -> io::Result<()> {
    if lifetime.upgrade().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "TCP_UDP_SOCKET_RETIRED",
        ));
    }
    Ok(())
}

impl NativeTcpIo {
    fn check_snapshot(&mut self) -> io::Result<SnapshotLease> {
        check_udp_lifetime(&self.udp_lifetime)?;
        let Some(socket) = self.socket.as_ref() else {
            return Err(io::ErrorKind::NotConnected.into());
        };
        let lease = self
            .permit
            .tcp_check(&**socket, self.local, &self.interface, self.peer.is_some())
            .map_err(denied)?;
        if socket.local_addr()? != self.local || socket.peer_addr()? != self.remote {
            self.permit.close();
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TCP_SOCKET_TUPLE_CHANGED",
            ));
        }
        let policy = self.permit.policy();
        match self.peer {
            Some(peer) => policy.check_peer(Protocol::Tcp, peer, self.remote),
            None => self
                .permit
                .tcp_check_accept(self.local, self.remote, &self.interface),
        }
        .map_err(denied)?;
        let udp = self
            .udp_socket
            .upgrade()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "TCP_UDP_SOCKET_RETIRED"))?;
        self.permit
            .tcp_check_udp_alias(&udp, self.udp_generation, &self.interface, &lease)
            .map_err(denied)?;
        check_udp_lifetime(&self.udp_lifetime)?;
        lease.ensure_fresh().map_err(denied)?;
        Ok(lease)
    }
    fn check(&mut self) -> io::Result<()> {
        self.check_snapshot().map(|_| ())
    }
    fn finish_io(&mut self, lease: &SnapshotLease, result: io::Result<usize>) -> io::Result<usize> {
        match result {
            Ok(n) if n > 0 && lease.ensure_fresh().is_err() => {
                self.socket.take();
                Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "TCP_IO_OUTCOME_UNCERTAIN_SNAPSHOT_EXPIRED",
                ))
            }
            other => other,
        }
    }
}
impl StreamIo for NativeTcpIo {
    fn check(&mut self) -> io::Result<()> {
        NativeTcpIo::check(self)
    }
    fn close(&mut self) {
        self.socket.take();
    }
}
impl Read for NativeTcpIo {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let lease = self.check_snapshot()?;
        check_udp_lifetime(&self.udp_lifetime)?;
        lease.ensure_fresh().map_err(denied)?;
        let result = self.socket.as_mut().expect("checked socket").read(bytes);
        let n = self.finish_io(&lease, result)?;
        self.permit.policy().charge_bytes(n).map_err(denied)?;
        Ok(n)
    }
}
impl Write for NativeTcpIo {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let lease = self.check_snapshot()?;
        let policy = self.permit.policy();
        let udp_lifetime = &self.udp_lifetime;
        let socket = self.socket.as_mut().expect("checked socket");
        let result = policy
            .with_write_budget(bytes.len(), &mut || {
                check_udp_lifetime(udp_lifetime)?;
                lease.ensure_fresh().map_err(denied)?;
                socket.write(bytes)
            })
            .map_err(denied)?;
        self.finish_io(&lease, result)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.check()?;
        self.socket.as_mut().expect("checked socket").flush()
    }
}

pub type NativeTcpFrames = Framed<NativeTcpIo>;
impl NativeTcpFrames {
    pub(crate) fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let checked = poll_verification(
            cx,
            || self.io.check(),
            crate::permit::interface::wait_snapshot_update,
        );
        match checked {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        if self.buffered() {
            return Poll::Ready(Ok(()));
        }
        let socket = self.io.socket.as_mut().expect("checked socket");
        let mut ready = crate::runtime::Readiness::default();
        ready.add(socket.poll_read_ready(cx));
        if !self.output.is_empty() {
            ready.add(socket.poll_write_ready(cx));
        }
        ready.finish()
    }
    pub fn permit(&self) -> &HostPermit {
        &self.io.permit
    }
    pub(crate) fn check_live(&mut self) -> io::Result<()> {
        self.io.check()
    }
    pub(crate) fn expected_peer(&self) -> Option<NodeId> {
        self.io.peer
    }
    pub(crate) fn check_udp(&mut self, udp: &Io<UdpSocket>) -> bee_core::Result<()> {
        let lease = self.io.check_snapshot()?;
        self.io
            .permit
            .tcp_matches_udp(udp, &self.io.interface, &lease)
    }
    pub fn local_addr(&mut self) -> io::Result<SocketAddr> {
        self.io.check()?;
        Ok(self.io.local)
    }
    pub fn peer_addr(&mut self) -> io::Result<SocketAddr> {
        self.io.check()?;
        Ok(self.io.remote)
    }
}

/// 连接之前绑定 Windows 网卡出口；Peer 身份仍须由 Mesh 协议验证。
pub(crate) async fn native_client(
    permit: &HostPermit,
    udp: &Io<UdpSocket>,
    local: SocketAddr,
    peer: NodeId,
    remote: SocketAddr,
    now: u64,
) -> io::Result<NativeTcpFrames> {
    if !bee_core::transport::is_unicast_ip(local.ip())
        || !bee_core::transport::is_unicast_target(remote)
        || local.is_ipv6() != remote.is_ipv6()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SERVICE_TCP_BAD_ENDPOINT",
        ));
    }
    permit.check().map_err(denied)?;
    let policy = permit.policy();
    policy.check_identity(peer).map_err(denied)?;
    policy
        .check_peer(Protocol::Tcp, peer, remote)
        .map_err(denied)?;
    let socket = if local.is_ipv6() {
        tokio::net::TcpSocket::new_v6()?
    } else {
        tokio::net::TcpSocket::new_v4()?
    };
    socket.bind(local)?;
    let local = socket.local_addr()?;
    let interface = permit.tcp_bind(&socket, local, true).map_err(denied)?;
    let lease = permit
        .tcp_check(&socket, local, &interface, true)
        .map_err(denied)?;
    permit
        .tcp_matches_udp(udp, &interface, &lease)
        .map_err(denied)?;
    lease.ensure_fresh().map_err(denied)?;
    let socket = tokio::time::timeout(Duration::from_secs(5), socket.connect(remote))
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
    if lease.ensure_fresh().is_err() {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "TCP_INTERFACE_SNAPSHOT_EXPIRED",
        ));
    }
    socket.set_nodelay(true)?;
    let mut io = NativeTcpIo {
        socket: Some(socket.into_std()?.into()),
        permit: permit.clone(),
        interface,
        udp_lifetime: udp.lifetime(),
        udp_socket: udp.weak_socket(),
        udp_generation: udp.generation(),
        local,
        remote,
        peer: Some(peer),
    };
    io.check().map_err(|error| {
        if is_interface_unavailable(&error) {
            io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "TCP_CONNECT_OUTCOME_UNCERTAIN_SNAPSHOT_EXPIRED",
            )
        } else {
            error
        }
    })?;
    Ok(Framed::new(io, now))
}

/// 受同一进程令牌和网卡约束的 TCP 监听器。
pub struct NativeTcpListener {
    socket: Io<TcpListener>,
    permit: HostPermit,
    interface: Interface,
    udp_lifetime: Weak<()>,
    udp_socket: Weak<UdpSocket>,
    udp_generation: u64,
    local: SocketAddr,
}
pub(crate) fn native_listener(
    permit: &HostPermit,
    udp: &Io<UdpSocket>,
    local: SocketAddr,
) -> io::Result<NativeTcpListener> {
    if !bee_core::transport::is_unicast_ip(local.ip()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SERVICE_TCP_BAD_ENDPOINT",
        ));
    }
    permit.check().map_err(denied)?;
    let socket = if local.is_ipv6() {
        tokio::net::TcpSocket::new_v6()?
    } else {
        tokio::net::TcpSocket::new_v4()?
    };
    socket.bind(local)?;
    let local = socket.local_addr()?;
    let interface = permit.tcp_bind(&socket, local, false).map_err(denied)?;
    let lease = permit
        .tcp_check(&socket, local, &interface, false)
        .map_err(denied)?;
    permit
        .tcp_matches_udp(udp, &interface, &lease)
        .map_err(denied)?;
    lease.ensure_fresh().map_err(denied)?;
    let socket = socket.listen(64)?.into_std()?;
    lease.ensure_fresh().map_err(denied)?;
    permit
        .tcp_check(&socket, local, &interface, false)
        .map_err(denied)?;
    Ok(NativeTcpListener {
        socket: socket.into(),
        permit: permit.clone(),
        interface,
        udp_lifetime: udp.lifetime(),
        udp_socket: udp.weak_socket(),
        udp_generation: udp.generation(),
        local,
    })
}
impl NativeTcpListener {
    fn check_snapshot(&self) -> io::Result<SnapshotLease> {
        check_udp_lifetime(&self.udp_lifetime)?;
        let lease = self
            .permit
            .tcp_check(&*self.socket, self.local, &self.interface, false)
            .map_err(denied)?;
        if self.socket.local_addr()? != self.local {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TCP_SOCKET_TUPLE_CHANGED",
            ));
        }
        let udp = self
            .udp_socket
            .upgrade()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "TCP_UDP_SOCKET_RETIRED"))?;
        self.permit
            .tcp_check_udp_alias(&udp, self.udp_generation, &self.interface, &lease)
            .map_err(denied)?;
        check_udp_lifetime(&self.udp_lifetime)?;
        lease.ensure_fresh().map_err(denied)?;
        Ok(lease)
    }
    fn check(&self) -> io::Result<()> {
        self.check_snapshot().map(|_| ())
    }
    pub(crate) fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let checked = poll_verification(
            cx,
            || self.check(),
            crate::permit::interface::wait_snapshot_update,
        );
        match checked {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => self.socket.poll_read_ready(cx),
        }
    }
    pub fn permit(&self) -> &HostPermit {
        &self.permit
    }
    pub fn local_addr(&mut self) -> io::Result<SocketAddr> {
        self.check()?;
        Ok(self.local)
    }
    pub fn accept(&mut self, now: u64) -> io::Result<NativeTcpFrames> {
        let lease = self.check_snapshot()?;
        check_udp_lifetime(&self.udp_lifetime)?;
        lease.ensure_fresh().map_err(denied)?;
        let (socket, remote) = self
            .socket
            .try_io(tokio::io::Interest::READABLE, TcpListener::accept)?;
        if lease.ensure_fresh().is_err() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "TCP_INTERFACE_SNAPSHOT_EXPIRED",
            ));
        }
        let result = (|| {
            self.permit
                .tcp_check_accept(self.local, remote, &self.interface)
                .map_err(denied)?;
            socket.set_nonblocking(true)?;
            socket.set_nodelay(true)?;
            let local = socket.local_addr()?;
            if local != self.local {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "TCP_SOCKET_TUPLE_CHANGED",
                ));
            }
            let interface = self
                .permit
                .tcp_bind(&socket, local, false)
                .map_err(denied)?;
            if interface != self.interface {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "WINDOWS_INTERFACE_CHANGED",
                ));
            }
            lease.ensure_fresh().map_err(denied)?;
            let mut io = NativeTcpIo {
                socket: Some(socket.into()),
                permit: self.permit.clone(),
                interface,
                udp_lifetime: self.udp_lifetime.clone(),
                udp_socket: self.udp_socket.clone(),
                udp_generation: self.udp_generation,
                local,
                remote,
                peer: None,
            };
            io.check()?;
            Ok(io)
        })();
        let io = result.map_err(|error: io::Error| {
            if is_interface_unavailable(&error) {
                io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "TCP_ACCEPT_OUTCOME_UNCERTAIN_SNAPSHOT_EXPIRED",
                )
            } else {
                error
            }
        })?;
        Ok(Framed::new(io, now))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::poll_fn, sync::Arc, time::Duration};

    #[test]
    fn only_marked_snapshot_failure_is_temporary() {
        let unavailable = io::Error::new(io::ErrorKind::WouldBlock, InterfaceUnavailable);
        assert!(is_interface_unavailable(&unavailable));
        assert!(!is_interface_unavailable(&io::ErrorKind::WouldBlock.into()));
        assert!(!is_interface_unavailable(&denied(
            bee_core::Error::Invalid("WINDOWS_INTERFACE_DENIED")
        )));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn unavailable_snapshot_wakes_on_publication_and_recovers() {
        use std::future::Future;
        use std::pin::Pin;
        let (send, mut receive) = tokio::sync::oneshot::channel::<()>();
        let mut attempts = 0;
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            send.send(()).unwrap();
        });
        tokio::time::timeout(
            Duration::from_secs(1),
            poll_fn(|cx| {
                poll_verification(
                    cx,
                    || {
                        attempts += 1;
                        if attempts == 1 {
                            Err(io::Error::new(
                                io::ErrorKind::WouldBlock,
                                InterfaceUnavailable,
                            ))
                        } else {
                            Ok(())
                        }
                    },
                    |cx| {
                        Pin::new(&mut receive)
                            .poll(cx)
                            .map(|result| result.map_err(io::Error::other))
                    },
                )
            }),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(attempts, 2);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let denied = poll_verification(
            &mut cx,
            || Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied")),
            |_| panic!("永久错误不可等待"),
        );
        assert!(
            matches!(denied, Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::PermissionDenied)
        );
        let other_block = poll_verification(
            &mut cx,
            || Err(io::ErrorKind::WouldBlock.into()),
            |_| panic!("其他 WouldBlock 不可视为快照错误"),
        );
        assert!(
            matches!(other_block, Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::WouldBlock && !is_interface_unavailable(&error))
        );
    }

    async fn loopback() -> (
        HostPermit,
        Io<UdpSocket>,
        NativeTcpListener,
        NativeTcpFrames,
        NativeTcpFrames,
    ) {
        let permit = HostPermit::new(Arc::new(crate::DirectPolicy::default())).unwrap();
        let (udp, interface) = permit.bind_udp("127.0.0.1:0".parse().unwrap()).unwrap();
        udp.set_nonblocking(true).unwrap();
        let udp: Io<UdpSocket> = udp.into();
        let permit = permit.with_interfaces(vec![(interface, udp.generation())]);
        let mut listener = native_listener(&permit, &udp, "127.0.0.1:0".parse().unwrap()).unwrap();
        let address = listener.local_addr().unwrap();
        assert!(
            native_client(
                &permit,
                &udp,
                "127.0.0.1:0".parse().unwrap(),
                [7; 32],
                "255.255.255.255:1".parse().unwrap(),
                0
            )
            .await
            .is_err()
        );
        let client = native_client(
            &permit,
            &udp,
            "127.0.0.1:0".parse().unwrap(),
            [7; 32],
            address,
            0,
        )
        .await
        .unwrap();
        tokio::time::timeout(
            Duration::from_secs(2),
            poll_fn(|cx| listener.poll_ready(cx)),
        )
        .await
        .unwrap()
        .unwrap();
        let accepted = listener.accept(0).unwrap();
        (permit, udp, listener, client, accepted)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn udp_retirement_and_rebind_reject_tcp_io() {
        let (_permit, udp, mut listener, mut client, mut accepted) = loopback().await;
        let udp_address = udp.local_addr().unwrap();
        let old_generation = udp.generation();
        assert_eq!(client.io.write(b"bee").unwrap(), 3);
        tokio::time::timeout(
            Duration::from_secs(2),
            poll_fn(|cx| accepted.io.socket.as_mut().unwrap().poll_read_ready(cx)),
        )
        .await
        .unwrap()
        .unwrap();
        let mut bytes = [0; 3];
        assert_eq!(accepted.io.read(&mut bytes).unwrap(), 3);
        assert_eq!(&bytes, b"bee");
        drop(udp);
        let new_udp = UdpSocket::bind(udp_address).unwrap();
        new_udp.set_nonblocking(true).unwrap();
        let new_udp: Io<UdpSocket> = new_udp.into();
        assert_ne!(new_udp.generation(), old_generation);
        assert!(client.check_udp(&new_udp).is_err());
        assert_eq!(
            client.io.write(b"x").unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert_eq!(
            accepted.io.read(&mut bytes).unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert_eq!(
            listener.accept(0).err().unwrap().kind(),
            io::ErrorKind::NotConnected
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn expired_snapshot_after_partial_io_closes_carrier() {
        let (_permit, _udp, _listener, mut client, mut accepted) = loopback().await;
        let lease = client.io.check_snapshot().unwrap().expired_for_test();
        let committed = client.io.socket.as_mut().unwrap().write(b"bee").unwrap();
        assert_eq!(committed, 3);
        let error = client.io.finish_io(&lease, Ok(committed)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert!(error.to_string().contains("OUTCOME_UNCERTAIN"));
        assert!(client.io.socket.is_none());
        tokio::time::timeout(
            Duration::from_secs(2),
            poll_fn(|cx| accepted.io.socket.as_mut().unwrap().poll_read_ready(cx)),
        )
        .await
        .unwrap()
        .unwrap();
        let mut bytes = [0; 3];
        assert_eq!(accepted.io.read(&mut bytes).unwrap(), 3);
        assert_eq!(&bytes, b"bee");

        let (_permit, _udp, _listener, mut client, mut accepted) = loopback().await;
        client.io.write_all(b"abc").unwrap();
        tokio::time::timeout(
            Duration::from_secs(2),
            poll_fn(|cx| accepted.io.socket.as_mut().unwrap().poll_read_ready(cx)),
        )
        .await
        .unwrap()
        .unwrap();
        let lease = accepted.io.check_snapshot().unwrap().expired_for_test();
        let mut input = [0; 3];
        let consumed = accepted
            .io
            .socket
            .as_mut()
            .unwrap()
            .read(&mut input)
            .unwrap();
        assert_eq!(consumed, 3);
        let error = accepted.io.finish_io(&lease, Ok(consumed)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert!(accepted.io.socket.is_none());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn revoked_permit_rejects_tcp_io() {
        let (permit, _udp, mut listener, mut client, mut accepted) = loopback().await;
        permit.close();
        assert!(client.io.write(b"x").is_err());
        assert!(accepted.io.read(&mut [0; 1]).is_err());
        assert!(listener.accept(0).is_err());
    }
}
