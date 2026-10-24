//! Crate-private, permit-checked UDP I/O; endpoint policy never grants Mesh identity.
use crate::permit::HostPermit;
use mesh_core::native::{Interface, Protocol};
use mesh_core::{Error, NodeId, Result};
use mesh_wire::{FrameKind, classify};
use std::ffi::CString;
use std::io;
use std::mem::size_of;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

fn require(ok: bool, code: &'static str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Error::Invalid(code))
    }
}

// Keeping each concrete sockaddr avoids alignment-dependent storage casts.
enum Address {
    V4(libc::sockaddr_in),
    V6(libc::sockaddr_in6),
}
impl Address {
    fn new(address: SocketAddr) -> Self {
        match address {
            SocketAddr::V4(address) => Self::V4(libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: address.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(address.ip().octets()),
                },
                sin_zero: [0; 8],
            }),
            SocketAddr::V6(address) => Self::V6(libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: address.port().to_be(),
                sin6_flowinfo: address.flowinfo().to_be(),
                sin6_addr: libc::in6_addr {
                    s6_addr: address.ip().octets(),
                },
                sin6_scope_id: address.scope_id(),
            }),
        }
    }
    fn parts(&self) -> (*const libc::sockaddr, libc::socklen_t) {
        match self {
            Self::V4(address) => (
                std::ptr::from_ref(address).cast(),
                size_of::<libc::sockaddr_in>() as libc::socklen_t,
            ),
            Self::V6(address) => (
                std::ptr::from_ref(address).cast(),
                size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            ),
        }
    }
}

fn udp_fd(ipv6: bool) -> io::Result<OwnedFd> {
    let domain = if ipv6 { libc::AF_INET6 } else { libc::AF_INET };
    // SAFETY: socket has no pointer arguments; successful ownership is transferred once.
    let fd = unsafe {
        libc::socket(
            domain,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a newly created, uniquely owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn interface(permit: &HostPermit, local: SocketAddr) -> Result<&Interface> {
    let index = permit.core().check_bind(Protocol::Udp, local)?;
    let mut matches = permit
        .core()
        .interfaces()
        .iter()
        .filter(|interface| interface.addresses.contains(&local.ip()));
    let interface = matches
        .next()
        .ok_or(Error::Invalid("NATIVE_INTERFACE_DENIED"))?;
    require(
        matches.next().is_none() && interface.index == index,
        "NATIVE_INTERFACE_DENIED",
    )?;
    Ok(interface)
}

fn device_name(name: &str) -> Result<CString> {
    require(
        !name.is_empty() && name.len() < libc::IFNAMSIZ,
        "NATIVE_SOCKET_DEVICE_NAME",
    )?;
    CString::new(name).map_err(|_| Error::Invalid("NATIVE_SOCKET_DEVICE_NAME"))
}

fn check_device(fd: RawFd, name: &CString, expected_index: u32) -> Result<()> {
    let mut actual = [0u8; libc::IFNAMSIZ];
    let mut length = actual.len() as libc::socklen_t;
    // SAFETY: actual and length are writable and describe the entire output buffer.
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            actual.as_mut_ptr().cast(),
            &mut length,
        )
    } < 0
    {
        return Err(io::Error::last_os_error().into());
    }
    require(
        length as usize == name.as_bytes_with_nul().len()
            && actual.get(..length as usize) == Some(name.as_bytes_with_nul()),
        "NATIVE_SOCKET_DEVICE",
    )?;
    // SAFETY: name is NUL-terminated and remains live throughout the call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(io::Error::last_os_error().into());
    }
    require(index == expected_index, "NATIVE_SOCKET_DEVICE_INDEX")
}

fn set_device(fd: RawFd, name: &CString, index: u32) -> Result<()> {
    // SAFETY: name is readable for the supplied length, including its trailing NUL.
    if unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr().cast(),
            name.as_bytes_with_nul().len() as libc::socklen_t,
        )
    } < 0
    {
        return Err(io::Error::last_os_error().into());
    }
    check_device(fd, name, index)
}

pub(crate) fn bind_udp(permit: &HostPermit, local: SocketAddr) -> Result<UdpSocket> {
    permit.check()?;
    let interface = interface(permit, local)?;
    let name = device_name(&interface.name)?;
    let fd = udp_fd(local.is_ipv6())?;
    set_device(fd.as_raw_fd(), &name, interface.index)?;
    if local.is_ipv6() {
        let only: libc::c_int = 1;
        // SAFETY: only is a live c_int with the exact option length.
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
            return Err(io::Error::last_os_error().into());
        }
    }
    let address = Address::new(local);
    let (pointer, length) = address.parts();
    // SAFETY: pointer refers to the live, correctly sized sockaddr of the socket family.
    if unsafe { libc::bind(fd.as_raw_fd(), pointer, length) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let socket = UdpSocket::from(fd);
    check_udp_socket(permit, &socket)?;
    Ok(socket)
}

/// Rechecks the lease, OS interface, exact registered listener and bound device.
pub(crate) fn check_udp_socket(permit: &HostPermit, socket: &UdpSocket) -> Result<SocketAddr> {
    let result = (|| {
        permit.check()?;
        let local = socket.local_addr()?;
        let interface = interface(permit, local)?;
        check_device(
            socket.as_raw_fd(),
            &device_name(&interface.name)?,
            interface.index,
        )?;
        // SAFETY: F_GETFL takes no third argument and does not mutate the descriptor.
        let flags = unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error().into());
        }
        require(flags & libc::O_NONBLOCK != 0, "NATIVE_SOCKET_BLOCKING")?;
        Ok(local)
    })();
    if result.is_err() {
        permit.close();
    }
    result
}

fn charge_control(permit: &HostPermit, bytes: &[u8]) -> Result<()> {
    if classify(bytes) != FrameKind::Data {
        permit.core().charge_control(1)?;
    }
    Ok(())
}

pub(crate) fn send_udp(
    permit: &HostPermit,
    socket: &UdpSocket,
    peer: Option<NodeId>,
    remote: SocketAddr,
    bytes: &[u8],
) -> Result<usize> {
    check_udp_socket(permit, socket)?;
    match peer {
        Some(peer) => permit.core().check_peer(Protocol::Udp, peer, remote)?,
        None => permit.core().check_endpoint(Protocol::Udp, remote)?,
    }
    permit.core().charge_bytes(bytes.len())?;
    charge_control(permit, bytes)?;
    Ok(socket.send_to(bytes, remote)?)
}

pub(crate) fn recv_udp(
    permit: &HostPermit,
    socket: &UdpSocket,
    buffer: &mut [u8],
) -> Result<(usize, SocketAddr)> {
    let local = check_udp_socket(permit, socket)?;
    let (n, remote) = socket.recv_from(buffer)?;
    permit.core().charge_bytes(n)?;
    permit.core().check_accept(Protocol::Udp, local, remote)?;
    permit.core().check_endpoint(Protocol::Udp, remote)?;
    charge_control(permit, &buffer[..n])?;
    Ok((n, remote))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv6Addr, SocketAddrV6};

    #[test]
    fn sockaddr_preserves_family_network_order_and_scope() {
        let Address::V4(v4) = Address::new("192.0.2.9:49001".parse().unwrap()) else {
            panic!()
        };
        assert_eq!(v4.sin_family as i32, libc::AF_INET);
        assert_eq!(v4.sin_port.to_ne_bytes(), 49001u16.to_be_bytes());
        assert_eq!(v4.sin_addr.s_addr.to_ne_bytes(), [192, 0, 2, 9]);
        let ip: Ipv6Addr = "2001:db8::9".parse().unwrap();
        let address = SocketAddr::V6(SocketAddrV6::new(ip, 49002, 0x12345, 7));
        let raw = Address::new(address);
        let (_, length) = raw.parts();
        assert_eq!(length as usize, size_of::<libc::sockaddr_in6>());
        let Address::V6(v6) = raw else { panic!() };
        assert_eq!(v6.sin6_family as i32, libc::AF_INET6);
        assert_eq!(v6.sin6_port.to_ne_bytes(), 49002u16.to_be_bytes());
        assert_eq!(v6.sin6_addr.s6_addr, ip.octets());
        assert_eq!(v6.sin6_flowinfo, 0x12345u32.to_be());
        assert_eq!(v6.sin6_scope_id, 7);
    }

    #[test]
    fn device_names_and_bad_descriptors_fail_closed() {
        for name in ["", "a\0b", "0123456789abcdef"] {
            assert!(device_name(name).is_err());
        }
        let name = device_name("lo").unwrap();
        let error = check_device(-1, &name, 1).unwrap_err();
        assert!(matches!(error, Error::Io(ref error) if error.raw_os_error() == Some(libc::EBADF)));
        let error = set_device(-1, &name, 1).unwrap_err();
        assert!(matches!(error, Error::Io(ref error) if error.raw_os_error() == Some(libc::EBADF)));
    }

    #[test]
    fn unbound_socket_is_owned_nonblocking_and_cloexec() {
        let fd = udp_fd(false).unwrap();
        // SAFETY: both fcntl queries take no third argument and fd is live.
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        // SAFETY: F_GETFD takes no third argument and fd is live.
        let descriptor_flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
        assert_ne!(flags & libc::O_NONBLOCK, 0);
        assert_ne!(descriptor_flags & libc::FD_CLOEXEC, 0);
        let socket = UdpSocket::from(fd);
        assert_eq!(socket.local_addr().unwrap(), "0.0.0.0:0".parse().unwrap());
        // No bind or packet I/O: an unbound socket must not pass device readback.
        assert!(check_device(socket.as_raw_fd(), &device_name("lo").unwrap(), 1).is_err());
    }
}
