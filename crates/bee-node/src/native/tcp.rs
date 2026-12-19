//! Linux TCP ownership boundary. No raw descriptor or unguarded stream escapes this module.
use super::{Address, check_device, device_name, require, set_device};
use crate::permit::HostPermit;
use crate::runtime::Io;
use bee_core::NodeId;
use bee_core::native::{ConnectionLease, Interface, Protocol};
use std::io::{self, Read, Write};
use std::mem::size_of;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::Interest;

fn denied(error: bee_core::Error) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, error.to_string())
}
// Only this exact policy rejection belongs to the accepted connection, not the listener.
fn accept_error(error: bee_core::Error) -> io::Error {
    if matches!(
        error,
        bee_core::Error::Transport(bee_core::TransportError::PolicyDatagramDenied)
    ) {
        io::Error::new(io::ErrorKind::ConnectionAborted, error.to_string())
    } else {
        denied(error)
    }
}
fn interface(permit: &HostPermit, local: SocketAddr, outbound: bool) -> io::Result<&Interface> {
    let index = if outbound {
        permit.core().check_outbound_source(Protocol::Tcp, local)
    } else {
        permit.core().check_bind(Protocol::Tcp, local)
    }
    .map_err(denied)?;
    permit
        .core()
        .interfaces()
        .iter()
        .find(|interface| interface.index == index && interface.addresses.contains(&local.ip()))
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "NATIVE_INTERFACE_DENIED"))
}
fn tcp_fd(ipv6: bool) -> io::Result<OwnedFd> {
    // SAFETY: socket has no pointer arguments; the fresh descriptor is adopted once.
    let fd = unsafe {
        libc::socket(
            if ipv6 { libc::AF_INET6 } else { libc::AF_INET },
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a fresh, uniquely owned socket descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let reuse: libc::c_int = 1;
    // SAFETY: reuse is readable for its exact size; no SO_REUSEPORT sharing is enabled.
    if unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            std::ptr::from_ref(&reuse).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    if ipv6 {
        let only: libc::c_int = 1;
        // SAFETY: only is readable and the supplied length is its exact size.
        if unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_V6ONLY,
                std::ptr::from_ref(&only).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(fd)
}
fn option(fd: RawFd, level: libc::c_int, name: libc::c_int) -> io::Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut length = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: value and length are writable, correctly sized output objects.
    if unsafe {
        libc::getsockopt(
            fd,
            level,
            name,
            std::ptr::from_mut(&mut value).cast(),
            &mut length,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    require(
        length as usize == size_of::<libc::c_int>(),
        "NATIVE_SOCKET_OPTION",
    )
    .map_err(denied)?;
    Ok(value)
}
fn check_bound(
    permit: &HostPermit,
    fd: RawFd,
    actual: SocketAddr,
    local: SocketAddr,
    outbound: bool,
) -> io::Result<()> {
    permit.check().map_err(denied)?;
    require(actual == local, "NATIVE_SOCKET_LOCAL").map_err(denied)?;
    let interface = interface(permit, local, outbound)?;
    check_device(
        fd,
        &device_name(&interface.name).map_err(denied)?,
        interface.index,
    )
    .map_err(denied)?;
    // SAFETY: these fcntl queries take no third argument and do not mutate fd.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    // SAFETY: F_GETFD takes no third argument and fd remains owned by the caller.
    let descriptor_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 || descriptor_flags < 0 {
        return Err(io::Error::last_os_error());
    }
    require(
        flags & libc::O_NONBLOCK != 0 && descriptor_flags & libc::FD_CLOEXEC != 0,
        "NATIVE_SOCKET_FLAGS",
    )
    .map_err(denied)?;
    if local.is_ipv6() {
        require(
            option(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY)? == 1,
            "NATIVE_SOCKET_V6ONLY",
        )
        .map_err(denied)?;
    }
    Ok(())
}
fn bind(permit: &HostPermit, local: SocketAddr, outbound: bool) -> io::Result<OwnedFd> {
    permit.check().map_err(denied)?;
    let interface = interface(permit, local, outbound)?;
    let fd = tcp_fd(local.is_ipv6())?;
    set_device(
        fd.as_raw_fd(),
        &device_name(&interface.name).map_err(denied)?,
        interface.index,
    )
    .map_err(denied)?;
    let address = Address::new(local);
    let (pointer, length) = address.parts();
    // SAFETY: pointer refers to the live, correctly sized sockaddr of this socket's family.
    if unsafe { libc::bind(fd.as_raw_fd(), pointer, length) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}
fn connect_wait(deadline: Instant, now: Instant) -> io::Result<libc::c_int> {
    let left = deadline
        .checked_duration_since(now)
        .filter(|left| !left.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "NATIVE_CONNECT_DEADLINE"))?;
    Ok(left.min(Duration::from_millis(25)).as_millis() as libc::c_int)
}

/// Why a guarded stream failed. Carrier errors end only this connection, regardless of
/// their I/O error kind; guard, device or tuple failures revoke the shared capability.
enum Failure {
    Carrier(io::Error),
    Revoked(io::Error),
}
fn connect_status(error: libc::c_int) -> Result<(), Failure> {
    if error == 0 {
        Ok(())
    } else {
        Err(Failure::Carrier(io::Error::from_raw_os_error(error)))
    }
}
/// A reset can surface as ENOTCONN from peer_addr while the local endpoint, device and permit
/// stay valid, so only that errno is carrier-local here; a changed peer still revokes.
fn peer_boundary(socket: &TcpStream, remote: SocketAddr) -> Result<(), Failure> {
    match socket.peer_addr() {
        Ok(actual) if actual == remote => Ok(()),
        Ok(_) => Err(Failure::Revoked(denied(bee_core::Error::Invalid(
            "NATIVE_SOCKET_REMOTE",
        )))),
        // shortcut: only the kernel's ENOTCONN peer loss is carrier-local, widen if it changes
        Err(error) if error.raw_os_error() == Some(libc::ENOTCONN) => Err(Failure::Carrier(error)),
        Err(error) => Err(Failure::Revoked(error)),
    }
}
/// Applies a revalidation failure: only a revoked guard closes the shared capability, so an
/// ordinary reset ends this carrier alone and leaves other holders working.
fn settle(permit: &HostPermit, failure: Failure) -> io::Error {
    match failure {
        Failure::Carrier(error) => error,
        Failure::Revoked(error) => {
            permit.close();
            error
        }
    }
}

pub(crate) struct GuardedTcp {
    socket: Option<Io<TcpStream>>,
    lease: Option<ConnectionLease>,
    permit: HostPermit,
    local: SocketAddr,
    remote: SocketAddr,
    peer: Option<NodeId>,
}
impl GuardedTcp {
    pub(crate) fn connect(
        permit: HostPermit,
        local: SocketAddr,
        peer: NodeId,
        remote: SocketAddr,
        cancelled: impl Fn() -> bool,
    ) -> io::Result<Self> {
        let deadline = Instant::now() + Duration::from_secs(3);
        let check_cancel = || {
            if cancelled() {
                Err(Failure::Carrier(io::ErrorKind::Interrupted.into()))
            } else {
                Ok(())
            }
        };
        check_cancel().map_err(|failure| settle(&permit, failure))?;
        permit.check().map_err(denied)?;
        permit
            .core()
            .check_peer(Protocol::Tcp, peer, remote)
            .map_err(denied)?;
        let lease = permit.core().acquire_connection().map_err(denied)?;
        let socket = Io::from(TcpStream::from(bind(&permit, local, true)?));
        let check_local = || {
            check_bound(
                &permit,
                socket.as_raw_fd(),
                socket.local_addr().map_err(Failure::Revoked)?,
                local,
                true,
            )
            .map_err(Failure::Revoked)
        };
        (|| {
            check_local()?;
            check_cancel()?;
            connect_wait(deadline, Instant::now()).map_err(Failure::Carrier)?;
            let address = Address::new(remote);
            let (pointer, length) = address.parts();
            // SAFETY: pointer refers to a live sockaddr; the socket is owned and nonblocking.
            if unsafe { libc::connect(socket.as_raw_fd(), pointer, length) } < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::EINPROGRESS) {
                    return Err(Failure::Carrier(error));
                }
                loop {
                    check_local()?;
                    check_cancel()?;
                    permit
                        .core()
                        .check_peer(Protocol::Tcp, peer, remote)
                        .map_err(|error| Failure::Revoked(denied(error)))?;
                    let timeout =
                        connect_wait(deadline, Instant::now()).map_err(Failure::Carrier)?;
                    let mut poll = libc::pollfd {
                        fd: socket.as_raw_fd(),
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    // SAFETY: poll points to one live pollfd and the wait is bounded.
                    let ready = unsafe { libc::poll(&mut poll, 1, timeout) };
                    if ready < 0 {
                        let error = io::Error::last_os_error();
                        if error.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(Failure::Carrier(error));
                    }
                    connect_wait(deadline, Instant::now()).map_err(Failure::Carrier)?;
                    if ready == 0 {
                        continue;
                    }
                    connect_status(
                        option(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ERROR)
                            .map_err(Failure::Carrier)?,
                    )?;
                    break;
                }
            }
            connect_wait(deadline, Instant::now()).map_err(Failure::Carrier)?;
            // Cancellation after readiness still drops only this connection and its lease.
            check_cancel()?;
            connect_status(
                option(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ERROR)
                    .map_err(Failure::Carrier)?,
            )
        })()
        .map_err(|failure| settle(&permit, failure))?;
        let mut stream = Self {
            socket: Some(socket),
            lease: Some(lease),
            permit,
            local,
            remote,
            peer: Some(peer),
        };
        stream.check()?;
        Ok(stream)
    }
    pub(crate) fn close(&mut self) {
        self.socket.take();
        self.lease.take();
    }
    pub(crate) fn check(&mut self) -> io::Result<()> {
        if self.socket.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "NATIVE_SOCKET_CLOSED",
            ));
        }
        let result = (|| {
            self.permit
                .check()
                .map_err(|error| Failure::Revoked(denied(error)))?;
            let socket = self.socket.as_ref().ok_or_else(|| {
                Failure::Carrier(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "NATIVE_SOCKET_CLOSED",
                ))
            })?;
            check_bound(
                &self.permit,
                socket.as_raw_fd(),
                socket.local_addr().map_err(Failure::Revoked)?,
                self.local,
                self.peer.is_some(),
            )
            .map_err(Failure::Revoked)?;
            peer_boundary(socket, self.remote)?;
            match self.peer {
                Some(peer) => self
                    .permit
                    .core()
                    .check_peer(Protocol::Tcp, peer, self.remote),
                None => self
                    .permit
                    .core()
                    .check_accept(Protocol::Tcp, self.local, self.remote)
                    .map(|_| ()),
            }
            .map_err(|error| Failure::Revoked(denied(error)))
        })();
        match result {
            Ok(()) => Ok(()),
            Err(failure) => {
                let error = settle(&self.permit, failure);
                self.close();
                Err(error)
            }
        }
    }
    pub(crate) fn local_addr(&mut self) -> io::Result<SocketAddr> {
        self.check()?;
        Ok(self.local)
    }
    /// Waits for the shared socket to become readable. The guard is revalidated first, so a
    /// revoked capability reports its error instead of looking ready forever.
    pub(crate) fn poll_read_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.readiness(false, cx)
    }
    pub(crate) fn poll_write_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.readiness(true, cx)
    }
    fn readiness(&mut self, write: bool, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Err(error) = self.check() {
            return Poll::Ready(Err(error));
        }
        let socket = self.socket.as_mut().expect("checked socket");
        if write {
            socket.poll_write_ready(cx)
        } else {
            socket.poll_read_ready(cx)
        }
    }
    pub(crate) fn expected_peer(&self) -> Option<NodeId> {
        self.peer
    }
    pub(crate) fn peer_addr(&mut self) -> io::Result<SocketAddr> {
        self.check()?;
        Ok(self.remote)
    }
    /// Half-closes only the write side after rechecking the shared permit and socket
    /// facts, so an ordinary FIN keeps the reverse direction and the capability.
    pub(crate) fn shutdown_write(&mut self) -> io::Result<()> {
        self.check()?;
        self.socket
            .as_ref()
            .expect("checked socket")
            .shutdown(Shutdown::Write)
    }
    fn finish<T>(&mut self, result: io::Result<T>) -> io::Result<T> {
        if result.as_ref().is_err_and(|error| {
            !matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            )
        }) {
            self.close();
        }
        result
    }
    fn read_inner(&mut self, bytes: &mut [u8], close_on_eof: bool) -> io::Result<usize> {
        self.check()?;
        let result = self.socket.as_mut().expect("checked socket").read(bytes);
        let result = match result {
            Ok(n) => self
                .permit
                .core()
                .charge_bytes(n)
                .map_err(denied)
                .map(|()| n),
            Err(error) => Err(error),
        };
        if close_on_eof && matches!(result, Ok(0)) && !bytes.is_empty() {
            self.close();
        }
        self.finish(result)
    }
    /// Like [`Read::read`], except a peer FIN keeps this shared socket and lease alive so the
    /// reverse direction can still answer a half-closed flow.
    pub(crate) fn read_half_closed(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.read_inner(bytes, false)
    }
}
impl Read for GuardedTcp {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.read_inner(bytes, true)
    }
}
impl Write for GuardedTcp {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.check()?;
        // Reserve the full attempt under the shared lock, then refund only what the single
        // nonblocking syscall proves it left unsent; repeated WouldBlock costs no budget.
        let (permit, socket) = (&self.permit, self.socket.as_mut().expect("checked socket"));
        let result = match permit
            .core()
            .with_write_budget(bytes.len(), || socket.write(bytes))
        {
            Ok(result) => result,
            Err(error) => Err(denied(error)),
        };
        self.finish(result)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.check()?;
        let result = self.socket.as_mut().expect("checked socket").flush();
        self.finish(result)
    }
}

fn inbound_lease(permit: &HostPermit) -> io::Result<ConnectionLease> {
    match permit.core().acquire_connection() {
        Ok(lease) => Ok(lease),
        Err(bee_core::Error::Transport(bee_core::TransportError::NativeConnectionLimited)) => {
            Err(io::ErrorKind::WouldBlock.into())
        }
        Err(error) => Err(denied(error)),
    }
}

pub(crate) struct GuardedListener {
    socket: Option<Io<TcpListener>>,
    permit: HostPermit,
    local: SocketAddr,
}
impl GuardedListener {
    pub(crate) fn bind(permit: HostPermit, local: SocketAddr) -> io::Result<Self> {
        let fd = bind(&permit, local, false)?;
        // SAFETY: fd is an owned, bound TCP socket; backlog is bounded by the shared lease limit.
        if unsafe { libc::listen(fd.as_raw_fd(), 64) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut listener = Self {
            socket: Some(Io::from(TcpListener::from(fd))),
            permit,
            local,
        };
        listener.check()?;
        Ok(listener)
    }
    fn check(&mut self) -> io::Result<()> {
        if self.socket.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "NATIVE_LISTENER_CLOSED",
            ));
        }
        let result = (|| {
            self.permit.check().map_err(denied)?;
            let socket = self.socket.as_ref().ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotConnected, "NATIVE_LISTENER_CLOSED")
            })?;
            check_bound(
                &self.permit,
                socket.as_raw_fd(),
                socket.local_addr()?,
                self.local,
                false,
            )
        })();
        if result.is_err() {
            self.permit.close();
            self.socket.take();
        }
        result
    }
    /// Accepts one guarded connection. The real syscall runs inside `try_io`, so a
    /// `WouldBlock` clears the recorded readiness instead of leaving this listener
    /// permanently "ready".
    pub(crate) fn accept(&mut self) -> io::Result<GuardedTcp> {
        self.check()?;
        let lease = inbound_lease(&self.permit)?;
        let descriptor = self.socket.as_ref().expect("checked listener").try_io(
            Interest::READABLE,
            |listener| {
                // SAFETY: null address outputs are allowed; accept4 atomically installs both
                // descriptor flags on the fresh socket.
                let fd = unsafe {
                    libc::accept4(
                        listener.as_raw_fd(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    )
                };
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: accept4 returned a fresh, uniquely owned descriptor.
                Ok(unsafe { OwnedFd::from_raw_fd(fd) })
            },
        )?;
        let socket = TcpStream::from(descriptor);
        let remote = socket
            .peer_addr()
            .map_err(|error| io::Error::new(io::ErrorKind::ConnectionAborted, error))?;
        // Check the real kernel source, not the destination allowlist or a caller-supplied peer.
        self.permit
            .core()
            .check_accept(Protocol::Tcp, self.local, remote)
            .map_err(accept_error)?;
        let mut stream = GuardedTcp {
            socket: Some(Io::from(socket)),
            lease: Some(lease),
            permit: self.permit.clone(),
            local: self.local,
            remote,
            peer: None,
        };
        stream.check()?;
        Ok(stream)
    }
    pub(crate) fn local_addr(&mut self) -> io::Result<SocketAddr> {
        self.check()?;
        Ok(self.local)
    }
    /// Waits for an incoming connection after revalidating the guard.
    pub(crate) fn poll_read_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Err(error) = self.check() {
            return Poll::Ready(Err(error));
        }
        self.socket
            .as_mut()
            .expect("checked listener")
            .poll_read_ready(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Returns a loopback stream whose peer closed with SO_LINGER=0, so the kernel has already
    /// reported the reset. Metadata only: no native permit, device or namespace is involved.
    fn reset_peer() -> io::Result<(TcpStream, SocketAddr)> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let mut client = TcpStream::connect_timeout(&address, Duration::from_secs(2))?;
        client.set_read_timeout(Some(Duration::from_secs(5)))?;
        let (server, _) = listener.accept()?;
        drop(listener);
        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        // SAFETY: linger is readable for its exact size and fd is live until the drop below.
        assert_eq!(
            unsafe {
                libc::setsockopt(
                    server.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_LINGER,
                    std::ptr::from_ref(&linger).cast(),
                    size_of::<libc::linger>() as libc::socklen_t,
                )
            },
            0
        );
        drop(server);
        // Drain until the reset surfaces, so peer_addr reports the loss when classified.
        let mut byte = [0u8; 1];
        loop {
            match client.read(&mut byte) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        Ok((client, address))
    }
    #[test]
    fn unsent_native_write_refunds_the_shared_budget() {
        let mut nodes = crate::experiment::setup_hop(1, &[], false).unwrap();
        // Synthetic authorization only; an unconnected descriptor fails its write without I/O.
        crate::permit::tests::with_synthetic_native(&mut nodes[0], &[], |node| {
            let permit = node.native_io.native.as_ref().unwrap().clone();
            let mut socket = TcpStream::from(tcp_fd(false).unwrap());
            let core = permit.core();
            let result = core
                .with_write_budget(1024, || socket.write(&[0; 1024]))
                .unwrap();
            assert!(result.is_err(), "an unconnected socket cannot send");
            // Nothing was sent, so the whole reservation came back (1024 bytes/second here).
            core.charge_bytes(1024).unwrap();
        });
    }
    #[test]
    fn peer_stage_compares_the_live_tuple_exactly() {
        // Metadata only: a fresh loopback pair, no native permit, device or namespace.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let client = TcpStream::connect_timeout(&address, Duration::from_secs(2)).unwrap();
        let (_server, _) = listener.accept().unwrap();
        assert!(peer_boundary(&client, address).is_ok());
        // A different peer address is a guard failure, never an ordinary carrier end.
        let other: SocketAddr = "127.0.0.1:1".parse().unwrap();
        assert!(matches!(
            peer_boundary(&client, other),
            Err(Failure::Revoked(_))
        ));
    }
    #[test]
    fn loopback_reset_only_ends_its_own_carrier() {
        // Real loopback RST metadata only: no native permit, device or namespace is used here.
        let (client, remote) = reset_peer().unwrap();
        let failure = match peer_boundary(&client, remote) {
            Err(Failure::Carrier(error)) => error,
            Err(Failure::Revoked(error)) => panic!("a reset peer must not revoke: {error}"),
            Ok(()) => panic!("a reset peer must not still compare equal"),
        };
        let mut nodes = crate::experiment::setup_hop(1, &[], false).unwrap();
        // Synthetic authorization only; the metadata stages above and below do all the work.
        crate::permit::tests::with_synthetic_native(&mut nodes[0], &[], |node| {
            let permit = node.native_io.native.as_ref().unwrap().clone();
            let slot = permit.core().acquire_connection().unwrap();
            let error = settle(&permit, Failure::Carrier(failure));
            assert_eq!(error.raw_os_error(), Some(libc::ENOTCONN));
            // The old code closed the permit here, so other holders kept no capacity at all.
            assert!(permit.check().is_ok());
            let _other = permit.core().acquire_connection().unwrap();
            drop(slot);
            // A changed peer still revokes every holder, not just this carrier.
            let holder = permit.clone();
            settle(
                &permit,
                Failure::Revoked(denied(bee_core::Error::Invalid("NATIVE_SOCKET_REMOTE"))),
            );
            assert!(holder.check().is_err());
        });
    }

    #[test]
    fn unbound_tcp_flags_v6only_and_missing_device_fail_closed() {
        for ipv6 in [false, true] {
            let fd = tcp_fd(ipv6).unwrap();
            assert_eq!(
                option(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR).unwrap(),
                1
            );
            // SAFETY: both queries have no pointer or third argument and fd is live.
            assert_ne!(
                unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) } & libc::O_NONBLOCK,
                0
            );
            // SAFETY: F_GETFD has no third argument and does not mutate fd.
            assert_ne!(
                unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
                0
            );
            if ipv6 {
                assert_eq!(
                    option(fd.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_V6ONLY).unwrap(),
                    1
                );
            }
            assert!(check_device(fd.as_raw_fd(), &device_name("lo").unwrap(), 1).is_err());
        }
    }
    #[test]
    fn owned_stream_drop_and_close_release_the_shared_connection_slot() {
        let mut nodes = crate::experiment::setup_hop(1, &[], false).unwrap();
        // Synthetic host facts only; the TCP descriptor stays unbound and never performs I/O.
        crate::permit::tests::with_synthetic_native(&mut nodes[0], &[], |node| {
            let permit = node.native_io.native.as_ref().unwrap().clone();
            let mut stream = GuardedTcp {
                socket: Some(Io::from(TcpStream::from(tcp_fd(false).unwrap()))),
                lease: Some(permit.core().acquire_connection().unwrap()),
                permit: permit.clone(),
                local: "192.0.2.1:49001".parse().unwrap(),
                remote: "192.0.2.2:49000".parse().unwrap(),
                peer: None,
            };
            let other = permit.core().acquire_connection().unwrap();
            assert!(permit.core().acquire_connection().is_err());
            stream.close();
            assert!(stream.socket.is_none() && stream.lease.is_none());
            stream.lease = Some(permit.core().acquire_connection().unwrap());
            assert!(permit.core().acquire_connection().is_err());
            drop(stream);
            let _released = permit.core().acquire_connection().unwrap();
            drop(other);
        });
    }
    #[test]
    fn every_raw_operation_closes_owned_socket_and_lease_on_revocation() {
        for operation in 0..3 {
            let mut nodes = crate::experiment::setup_hop(1, &[], false).unwrap();
            // Synthetic authorization only; a closed permit must reject before any socket I/O.
            crate::permit::tests::with_synthetic_native(&mut nodes[0], &[], |node| {
                let permit = node.native_io.native.as_ref().unwrap().clone();
                let mut stream = GuardedTcp {
                    socket: Some(Io::from(TcpStream::from(tcp_fd(false).unwrap()))),
                    lease: Some(permit.core().acquire_connection().unwrap()),
                    permit: permit.clone(),
                    local: "192.0.2.1:49001".parse().unwrap(),
                    remote: "192.0.2.2:49000".parse().unwrap(),
                    peer: None,
                };
                permit.close();
                let result = match operation {
                    0 => stream.read(&mut [0; 1]).map(|_| ()),
                    1 => stream.write(&[0]).map(|_| ()),
                    _ => stream.flush(),
                };
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
                assert!(stream.socket.is_none() && stream.lease.is_none());
            });
        }
    }
    #[test]
    fn ordinary_stream_close_does_not_revoke_other_permit_users() {
        let mut nodes = crate::experiment::setup_hop(1, &[], false).unwrap();
        // Synthetic authorization only; closing an unbound owned FD performs no packet I/O.
        crate::permit::tests::with_synthetic_native(&mut nodes[0], &[], |node| {
            let permit = node.native_io.native.as_ref().unwrap().clone();
            let mut stream = GuardedTcp {
                socket: Some(Io::from(TcpStream::from(tcp_fd(false).unwrap()))),
                lease: Some(permit.core().acquire_connection().unwrap()),
                permit: permit.clone(),
                local: "192.0.2.1:49001".parse().unwrap(),
                remote: "192.0.2.2:49000".parse().unwrap(),
                peer: None,
            };
            stream.close();
            assert_eq!(
                stream.read(&mut [0; 1]).unwrap_err().kind(),
                io::ErrorKind::NotConnected
            );
            assert!(permit.check().is_ok());
            let _new_user = permit.core().acquire_connection().unwrap();
        });
    }
    #[test]
    fn shared_guard_close_is_visible_through_every_clone() {
        let mut nodes = crate::experiment::setup_hop(1, &[], false).unwrap();
        // Synthetic authorization only; closing an unbound FD releases the same lease.
        crate::permit::tests::with_synthetic_native(&mut nodes[0], &[], |node| {
            let permit = node.native_io.native.as_ref().unwrap().clone();
            let stream = GuardedTcp {
                socket: Some(Io::from(TcpStream::from(tcp_fd(false).unwrap()))),
                lease: Some(permit.core().acquire_connection().unwrap()),
                permit: permit.clone(),
                local: "192.0.2.1:49001".parse().unwrap(),
                remote: "192.0.2.2:49000".parse().unwrap(),
                peer: None,
            };
            let shared = std::sync::Arc::new(std::sync::Mutex::new(stream));
            let other = shared.clone();
            // The synthetic permit allows two connections; this test exhausts the second slot.
            let extra = permit.core().acquire_connection().unwrap();
            assert!(permit.core().acquire_connection().is_err());
            shared.lock().unwrap().close();
            // The second handle sees the closed socket and the released slot at once.
            let mut other = other.lock().unwrap();
            assert_eq!(
                other.read(&mut [0; 1]).unwrap_err().kind(),
                io::ErrorKind::NotConnected
            );
            assert!(other.socket.is_none() && other.lease.is_none());
            let _released = permit.core().acquire_connection().unwrap();
            assert!(permit.check().is_ok());
            drop(extra);
        });
    }
    #[test]
    fn half_close_rejects_revocation_and_invalid_socket_metadata() {
        for revoked in [false, true] {
            let mut nodes = crate::experiment::setup_hop(1, &[], false).unwrap();
            // Synthetic permit does not make an unbound real FD a valid native socket.
            crate::permit::tests::with_synthetic_native(&mut nodes[0], &[], |node| {
                let permit = node.native_io.native.as_ref().unwrap().clone();
                let mut stream = GuardedTcp {
                    socket: Some(Io::from(TcpStream::from(tcp_fd(false).unwrap()))),
                    lease: Some(permit.core().acquire_connection().unwrap()),
                    permit: permit.clone(),
                    local: "192.0.2.1:49001".parse().unwrap(),
                    remote: "192.0.2.2:49000".parse().unwrap(),
                    peer: None,
                };
                if revoked {
                    permit.close();
                }
                assert_eq!(
                    stream.shutdown_write().unwrap_err().kind(),
                    io::ErrorKind::PermissionDenied
                );
                assert!(stream.socket.is_none() && stream.lease.is_none());
                assert!(permit.check().is_err());
            });
        }
    }
    #[test]
    fn fixed_listener_address_can_rebind_after_active_close() -> io::Result<()> {
        let fd = tcp_fd(false)?;
        let address = Address::new("127.0.0.1:0".parse().unwrap());
        let (pointer, length) = address.parts();
        // SAFETY: test-only loopback sockaddr is live; this does not use a native permit.
        if unsafe { libc::bind(fd.as_raw_fd(), pointer, length) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd is an owned bound TCP socket and backlog is a small test constant.
        if unsafe { libc::listen(fd.as_raw_fd(), 1) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let listener = TcpListener::from(fd);
        let address = listener.local_addr()?;
        let mut client = TcpStream::connect_timeout(&address, Duration::from_secs(1))?;
        let (mut server, _) = listener.accept()?;
        client.set_read_timeout(Some(Duration::from_secs(1)))?;
        server.set_nonblocking(false)?;
        server.set_read_timeout(Some(Duration::from_secs(1)))?;
        drop(listener);
        server.shutdown(std::net::Shutdown::Write)?;
        client.read_to_end(&mut Vec::new())?;
        client.shutdown(std::net::Shutdown::Write)?;
        server.read_to_end(&mut Vec::new())?;
        drop(server);
        drop(client);
        let fd = tcp_fd(false)?;
        let address = Address::new(address);
        let (pointer, length) = address.parts();
        // SAFETY: rebinding only the exact loopback address owned by this test.
        if unsafe { libc::bind(fd.as_raw_fd(), pointer, length) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[test]
    fn full_inbound_capacity_pauses_accept_without_revoking_existing_users() {
        let mut nodes = crate::experiment::setup_hop(1, &[], false).unwrap();
        // Synthetic metadata only; no listener or packet I/O is needed to exhaust shared slots.
        crate::permit::tests::with_synthetic_native(&mut nodes[0], &[], |node| {
            let permit = node.native_io.native.as_ref().unwrap().clone();
            let first = inbound_lease(&permit).unwrap();
            let second = inbound_lease(&permit).unwrap();
            assert_eq!(
                inbound_lease(&permit).err().unwrap().kind(),
                io::ErrorKind::WouldBlock
            );
            assert!(permit.check().is_ok());
            drop(first);
            let _available = inbound_lease(&permit).unwrap();
            drop(second);
        });
    }
    #[test]
    fn rejected_source_is_connection_local_but_revocation_is_not() {
        let mut nodes = crate::experiment::setup_hop(1, &[], false).unwrap();
        // Synthetic policy only; no physical listener, network or device admission is exercised.
        crate::permit::tests::with_synthetic_native(&mut nodes[0], &[], |node| {
            let permit = node.native_io.native.as_ref().unwrap().clone();
            let existing = inbound_lease(&permit).unwrap();
            let local = "192.0.2.1:49001".parse().unwrap();
            let denied_source = "198.51.100.1:50001".parse().unwrap();
            let error = permit
                .core()
                .check_accept(Protocol::Tcp, local, denied_source)
                .unwrap_err();
            assert!(matches!(
                error,
                bee_core::Error::Transport(bee_core::TransportError::PolicyDatagramDenied)
            ));
            assert_eq!(accept_error(error).kind(), io::ErrorKind::ConnectionAborted);
            assert!(permit.check().is_ok());
            let _next = inbound_lease(&permit).unwrap();
            permit.close();
            assert_eq!(
                accept_error(
                    permit
                        .core()
                        .check_accept(Protocol::Tcp, local, denied_source)
                        .unwrap_err()
                )
                .kind(),
                io::ErrorKind::PermissionDenied
            );
            drop(existing);
        });
    }
    #[test]
    fn connect_permission_denied_only_revokes_for_guard_failure() {
        let mut nodes = crate::experiment::setup_hop(1, &[], false).unwrap();
        crate::permit::tests::with_synthetic_native(&mut nodes[0], &[], |node| {
            let permit = node.native_io.native.as_ref().unwrap();
            let other = permit.clone();
            // Inject the kernel's SO_ERROR directly; no socket or device privileges are needed.
            let error = connect_status(libc::EACCES)
                .map_err(|failure| settle(permit, failure))
                .unwrap_err();
            assert_eq!(error.raw_os_error(), Some(libc::EACCES));
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert!(other.check().is_ok());
            let _lease = other.core().acquire_connection().unwrap();

            let error = settle(
                permit,
                Failure::Revoked(denied(bee_core::Error::Invalid("NATIVE_SOCKET_LOCAL"))),
            );
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert!(other.check().is_err());
        });
    }
    #[test]
    fn absolute_connect_deadline_never_renews_on_retry() {
        let start = Instant::now();
        let deadline = start + Duration::from_secs(3);
        assert_eq!(connect_wait(deadline, start).unwrap(), 25);
        assert_eq!(
            connect_wait(deadline, deadline - Duration::from_millis(7)).unwrap(),
            7
        );
        assert_eq!(
            connect_wait(deadline, deadline).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(connect_wait(deadline, deadline + Duration::from_secs(1)).is_err());
    }
}
