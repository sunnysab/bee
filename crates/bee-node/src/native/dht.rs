//! Permit-backed, uniquely owned DHT UDP transport.
use crate::permit::HostPermit;
use bee_core::native::{ConnectionLease, Protocol};
use bee_core::{Error, Result};
use std::fmt;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

#[derive(Default)]
pub(crate) struct IoStatus {
    fatal: AtomicBool,
    failures: AtomicU64,
}
impl IoStatus {
    pub(crate) fn fatal(&self) -> bool {
        self.fatal.load(Ordering::Acquire) || self.failures.load(Ordering::Acquire) == u64::MAX
    }
    fn retry(&self) {
        let _ = self.failures.try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
            Some(value.saturating_add(1))
        });
    }
    pub(crate) fn sample(&self) -> Result<u64> {
        if self.fatal() {
            return Err(Error::Dht(bee_core::DhtError::NativeIoFailed));
        }
        let epoch = self.failures.load(Ordering::Acquire);
        if epoch == u64::MAX {
            return Err(Error::Dht(bee_core::DhtError::NativeIoFailed));
        }
        Ok(epoch)
    }
    #[cfg(test)]
    pub(crate) fn test_mark_fatal(&self) {
        self.fatal.store(true, Ordering::Release);
    }
    pub(crate) fn finish(&self, start: u64) -> Result<()> {
        let end = self.sample()?;
        if start != end {
            return Err(Error::Dht(bee_core::DhtError::NativeIoRetry));
        }
        Ok(())
    }
}

pub(crate) struct NativeDhtIo {
    socket: UdpSocket,
    permit: HostPermit,
    local: SocketAddr,
    _lease: ConnectionLease,
    status: Arc<IoStatus>,
}

impl fmt::Debug for NativeDhtIo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeDhtIo")
    }
}

#[derive(Debug, PartialEq, Eq)]
enum FailureKind {
    Target,
    Retry,
    Fatal,
}

fn classify_core(error: &Error) -> FailureKind {
    match error {
        Error::Rpc(bee_core::RpcFailure::PermissionDenied)
        | Error::Transport(bee_core::TransportError::PolicyDatagramDenied) => FailureKind::Target,
        Error::Transport(bee_core::TransportError::NativeRateLimited) => FailureKind::Retry,
        _ => FailureKind::Fatal,
    }
}

fn recoverable_os(error: &io::Error) -> bool {
    matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted)
        || error.raw_os_error() == Some(libc::ENOBUFS)
}

fn denied(_: Error) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "NATIVE_DHT_DENIED")
}

fn datagram_address(
    address: &libc::sockaddr_storage,
    length: libc::socklen_t,
    received: usize,
    capacity: usize,
) -> io::Result<SocketAddr> {
    if received > capacity {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "NATIVE_DHT_DATAGRAM"));
    }
    match address.ss_family as i32 {
        libc::AF_INET if length as usize == std::mem::size_of::<libc::sockaddr_in>() => {
            // SAFETY: sockaddr_storage has sufficient size and alignment for sockaddr_in.
            let v4 = unsafe { &*(address as *const _ as *const libc::sockaddr_in) };
            Ok(SocketAddrV4::new(
                Ipv4Addr::from(v4.sin_addr.s_addr.to_ne_bytes()),
                u16::from_be(v4.sin_port),
            )
            .into())
        }
        libc::AF_INET6 if length as usize == std::mem::size_of::<libc::sockaddr_in6>() => {
            // SAFETY: sockaddr_storage has sufficient size and alignment for sockaddr_in6.
            let v6 = unsafe { &*(address as *const _ as *const libc::sockaddr_in6) };
            Ok(SocketAddrV6::new(
                Ipv6Addr::from(v6.sin6_addr.s6_addr),
                u16::from_be(v6.sin6_port),
                u32::from_be(v6.sin6_flowinfo),
                v6.sin6_scope_id,
            )
            .into())
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidData, "NATIVE_DHT_DATAGRAM")),
    }
}

impl NativeDhtIo {
    pub(crate) fn new(permit: HostPermit, local: SocketAddr, status: Arc<IoStatus>) -> Result<Self> {
        permit.check()?;
        if !(permit.core().public_dht() || permit.core().isolated_dht_role())
            || local.port() == 0
            || local.ip().is_unspecified()
        {
            return Err(Error::Invalid("NATIVE_DHT_SOURCE_DENIED"));
        }
        permit.core().check_outbound_source(Protocol::Udp, local)?;
        permit.core().check_bind(Protocol::Udp, local)?;
        let lease = permit.core().acquire_connection()?;
        let socket = super::bind_udp(&permit, local)?;
        Ok(Self {
            socket,
            permit,
            local,
            _lease: lease,
            status,
        })
    }

    fn fatal(&self, error: Error) -> io::Error {
        self.status.fatal.store(true, Ordering::Release);
        self.permit.close();
        denied(error)
    }

    fn charge_failure(&self, error: Error) -> io::Error {
        if classify_core(&error) == FailureKind::Retry {
            self.status.retry();
            denied(error)
        } else {
            self.fatal(error)
        }
    }

    fn os_failure(&self, error: &io::Error) {
        if recoverable_os(error) {
            self.status.retry();
        } else {
            self.status.fatal.store(true, Ordering::Release);
            self.permit.close();
        }
    }

    fn check_local(&self) -> io::Result<SocketAddr> {
        if self.status.sample().is_err() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "NATIVE_DHT_FAILED"));
        }
        let actual = super::check_udp_socket(&self.permit, &self.socket).map_err(|e| self.fatal(e))?;
        if actual != self.local {
            self.permit.close();
            self.status.fatal.store(true, Ordering::Release);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "NATIVE_DHT_LOCAL_CHANGED",
            ));
        }
        self.permit
            .core()
            .check_outbound_source(Protocol::Udp, actual)
            .map_err(|e| self.fatal(e))?;
        Ok(actual)
    }
}

impl mainline::DatagramIo for NativeDhtIo {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.check_local()
    }

    fn check_target(&self, target: SocketAddr) -> io::Result<()> {
        self.check_local()?;
        if target.is_ipv4() != self.local.is_ipv4() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "NATIVE_DHT_FAMILY"));
        }
        self.permit.core().check_dht_endpoint(target).map_err(|e| {
            if classify_core(&e) == FailureKind::Target {
                denied(e)
            } else {
                self.fatal(e)
            }
        })
    }

    fn send_to(&mut self, bytes: &[u8], target: SocketAddr) -> io::Result<usize> {
        self.check_target(target)?;
        // Failed sends still spend attempt budget; this is not a physical-byte metric.
        self.permit
            .core()
            .charge_datagram(bytes.len())
            .map_err(|e| self.charge_failure(e))?;
        let sent = self.socket.send_to(bytes, target).inspect_err(|error| {
            self.os_failure(error);
        })?;
        if sent != bytes.len() {
            self.status.retry();
            return Err(io::Error::new(io::ErrorKind::WriteZero, "NATIVE_DHT_PARTIAL_SEND"));
        }
        Ok(sent)
    }

    fn recv_from(&mut self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let local = self.check_local()?;
        // SAFETY: zero is a valid initial sockaddr_storage; recvfrom fills the advertised bytes.
        let mut address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut length = std::mem::size_of_val(&address) as libc::socklen_t;
        // SAFETY: the socket is live and nonblocking, and buffer, address and length are writable
        // for the lengths supplied; recvfrom does not retain their pointers.
        let received = unsafe {
            libc::recvfrom(
                self.socket.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                libc::MSG_TRUNC,
                (&mut address as *mut libc::sockaddr_storage).cast(),
                &mut length,
            )
        };
        if received < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::WouldBlock {
                self.os_failure(&error);
            }
            return Err(error);
        }
        let received = received as usize;
        self.permit
            .core()
            .charge_bytes(received)
            .map_err(|e| self.charge_failure(e))?;
        self.permit
            .core()
            .charge_control(1)
            .map_err(|e| self.charge_failure(e))?;
        let remote = datagram_address(&address, length, received, buffer.len())?;
        if remote.is_ipv4() != local.is_ipv4() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "NATIVE_DHT_FAMILY"));
        }
        self.permit
            .core()
            .check_accept(Protocol::Udp, local, remote)
            .map_err(|e| {
                if classify_core(&e) == FailureKind::Target {
                    denied(e)
                } else {
                    self.fatal(e)
                }
            })?;
        self.permit.core().check_dht_endpoint(remote).map_err(|e| {
            if classify_core(&e) == FailureKind::Target {
                denied(e)
            } else {
                self.fatal(e)
            }
        })?;
        Ok((received, remote))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_epoch_recovers_and_fatal_or_overflow_never_report_success() {
        let status = IoStatus::default();
        let initial = status.sample().unwrap();
        status.retry();
        assert!(matches!(
            status.finish(initial),
            Err(Error::Dht(bee_core::DhtError::NativeIoRetry))
        ));
        let recovered = status.sample().unwrap();
        assert!(status.finish(recovered).is_ok());
        assert!(!status.fatal());
        status.failures.store(u64::MAX - 1, Ordering::Release);
        status.retry();
        assert!(status.fatal());
        assert!(matches!(
            status.sample(),
            Err(Error::Dht(bee_core::DhtError::NativeIoFailed))
        ));
        status.retry();
        assert!(status.fatal());
        let status = IoStatus::default();
        let start = status.sample().unwrap();
        status.fatal.store(true, Ordering::Release);
        assert!(matches!(
            status.finish(start),
            Err(Error::Dht(bee_core::DhtError::NativeIoFailed))
        ));
    }

    #[test]
    fn target_refusals_and_backpressure_do_not_become_fatal() {
        for error in [
            Error::Rpc(bee_core::RpcFailure::PermissionDenied),
            Error::Transport(bee_core::TransportError::PolicyDatagramDenied),
        ] {
            assert_eq!(classify_core(&error), FailureKind::Target);
        }
        assert_eq!(
            classify_core(&Error::Transport(bee_core::TransportError::NativeRateLimited)),
            FailureKind::Retry
        );
        assert_eq!(
            classify_core(&Error::Transport(bee_core::TransportError::PolicyClosed)),
            FailureKind::Fatal
        );
        for error in [
            io::Error::from(io::ErrorKind::WouldBlock),
            io::Error::from(io::ErrorKind::Interrupted),
            io::Error::from_raw_os_error(libc::ENOBUFS),
        ] {
            assert!(recoverable_os(&error));
        }
        assert!(!recoverable_os(&io::Error::from_raw_os_error(libc::EBADF)));
    }

    #[test]
    fn received_address_requires_full_length_and_no_truncation() {
        let mut address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let v4 = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 6881u16.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes([11, 0, 0, 1]),
            },
            sin_zero: [0; 8],
        };
        // SAFETY: storage is sufficiently large and aligned.
        unsafe {
            std::ptr::write(
                (&mut address as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>(),
                v4,
            )
        };
        let len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        assert_eq!(
            datagram_address(&address, len, 8, 8).unwrap(),
            "11.0.0.1:6881".parse().unwrap()
        );
        assert!(datagram_address(&address, len, 9, 8).is_err());
        assert!(datagram_address(&address, len - 1, 8, 8).is_err());
        let mut wrong = address;
        wrong.ss_family = libc::AF_INET6 as libc::sa_family_t;
        assert!(datagram_address(&wrong, len, 8, 8).is_err());
        let v6 = libc::sockaddr_in6 {
            sin6_family: libc::AF_INET6 as libc::sa_family_t,
            sin6_port: 6882u16.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: libc::in6_addr {
                s6_addr: Ipv6Addr::LOCALHOST.octets(),
            },
            sin6_scope_id: 0,
        };
        // SAFETY: storage is sufficiently large and aligned.
        unsafe {
            std::ptr::write(
                (&mut address as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>(),
                v6,
            )
        };
        let len6 = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        assert_eq!(
            datagram_address(&address, len6, 8, 8).unwrap(),
            "[::1]:6882".parse().unwrap()
        );
        assert!(datagram_address(&address, len6 - 1, 8, 8).is_err());
        assert!(datagram_address(&address, len6, 9, 8).is_err());
    }
}
