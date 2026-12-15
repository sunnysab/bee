//! Crate-private, permit-checked native I/O; endpoint policy never grants Mesh identity.
#[cfg(feature = "connectivity-dht")]
pub(crate) mod dht;
#[cfg(feature = "connectivity-mapping")]
pub(crate) mod mapping;
#[cfg(any(feature = "connectivity-dht", feature = "connectivity-mapping"))]
pub(crate) mod member;
#[cfg(target_os = "linux")]
pub(crate) mod tcp;
use crate::native_io::UdpPayload;
use crate::permit::HostPermit;
use bee_core::native::{Interface, Protocol};
use bee_core::transport::TransportKind;
use bee_core::{Error, NodeId, Result};
use bee_wire::{FrameKind, classify};
use std::ffi::CString;
use std::io;
use std::mem::size_of;
use std::net::{SocketAddr, UdpSocket};
#[cfg(any(feature = "connectivity-mapping", test))]
use std::os::fd::AsFd;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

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

/// Kernel network-namespace cookie of one live socket.
///
/// This observes an FD fact and authorizes nothing. The value is only ever compared with another
/// cookie from the same kernel option; it is not a namespace inode and must not be used as one.
#[cfg(any(feature = "connectivity-mapping", test))]
fn namespace_cookie(fd: BorrowedFd<'_>) -> Result<u64> {
    let mut value = 0u64;
    let mut length = size_of::<u64>() as libc::socklen_t;
    // SAFETY: fd is borrowed for the call; value and length are writable and advertise their
    // sizes, and getsockopt retains neither pointer.
    if unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NETNS_COOKIE,
            std::ptr::from_mut(&mut value).cast(),
            &mut length,
        )
    } < 0
    {
        return Err(io::Error::last_os_error().into());
    }
    require(
        length as usize == size_of::<u64>() && value != 0,
        "NATIVE_SOCKET_NAMESPACE",
    )?;
    Ok(value)
}

/// Linux 的 SO_MEMINFO 按 sk_meminfo 枚举顺序返回 u32，接收内存包含内核开销。
#[derive(serde::Serialize)]
pub(crate) struct UdpReceive {
    pub(crate) memory_bytes: u32,
    pub(crate) buffer_bytes: u32,
    pub(crate) drops: u32,
}

pub(crate) fn udp_receive(socket: &UdpSocket) -> Option<UdpReceive> {
    const SK_MEMINFO_RMEM_ALLOC: usize = 0;
    const SK_MEMINFO_RCVBUF: usize = 1;
    const SK_MEMINFO_DROPS: usize = 8;
    let mut fields = [0u32; SK_MEMINFO_DROPS + 1];
    let mut len = size_of_val(&fields) as libc::socklen_t;
    // SAFETY: 套接字在调用期间有效，内核最多写入 len 字节，不保留指针。
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MEMINFO,
            fields.as_mut_ptr().cast(),
            &mut len,
        )
    };
    (rc == 0 && len as usize == size_of_val(&fields)).then_some(UdpReceive {
        memory_bytes: fields[SK_MEMINFO_RMEM_ALLOC],
        buffer_bytes: fields[SK_MEMINFO_RCVBUF],
        drops: fields[SK_MEMINFO_DROPS],
    })
}

/// Kernel identity cookie of one live socket.
///
/// This observes an FD fact and authorizes nothing. It names the socket that answered, so it is
/// only ever compared with another `SO_COOKIE` value: it is neither a namespace inode nor the
/// `SO_NETNS_COOKIE` that two different sockets in one namespace share.
pub(crate) fn socket_cookie(fd: BorrowedFd<'_>) -> Result<u64> {
    let mut value = 0u64;
    let mut length = size_of::<u64>() as libc::socklen_t;
    // SAFETY: fd is borrowed for the call; value and length are writable and advertise their
    // sizes, and getsockopt retains neither pointer.
    if unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_COOKIE,
            std::ptr::from_mut(&mut value).cast(),
            &mut length,
        )
    } < 0
    {
        return Err(io::Error::last_os_error().into());
    }
    require(
        length as usize == size_of::<u64>() && value != 0,
        "NATIVE_SOCKET_COOKIE",
    )?;
    Ok(value)
}

#[cfg(any(feature = "connectivity-mapping", test))]
fn same_namespace(actual: u64, proven: u64, anchor: u64) -> Result<()> {
    require(
        actual != 0 && actual == proven && actual == anchor,
        "NATIVE_SOCKET_NAMESPACE",
    )
}

/// Verifies that one actual socket lives in the observer's network namespace.
///
/// `observer` must be the socket the mesh observation just verified through
/// `HostPermit::check_socket_namespace`. Both values are kernel cookies, and a freshly created
/// socket anchors the comparison to the namespace this call runs in, so an unobservable or
/// foreign descriptor cannot pass on a same-thread assumption.
#[cfg(any(feature = "connectivity-mapping", test))]
pub(crate) fn check_socket_namespace_fd(
    observer: &UdpSocket,
    socket: BorrowedFd<'_>,
) -> Result<()> {
    let actual = namespace_cookie(socket)?;
    let proven = namespace_cookie(observer.as_fd())?;
    let anchor = namespace_cookie(udp_fd(false)?.as_fd())?;
    same_namespace(actual, proven, anchor)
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
    let (actual, length, index) = observe_device(fd, name)?;
    require(
        actual.get(..length) == Some(name.as_bytes_with_nul()),
        "NATIVE_SOCKET_DEVICE",
    )?;
    require(index == expected_index, "NATIVE_SOCKET_DEVICE_INDEX")
}

fn observe_device(fd: RawFd, name: &CString) -> Result<([u8; libc::IFNAMSIZ], usize, u32)> {
    #[cfg(test)]
    if let Some((name, index)) = socket_test::device(fd) {
        let mut actual = [0; libc::IFNAMSIZ];
        actual[..name.len()].copy_from_slice(&name);
        return Ok((actual, name.len(), index));
    }
    let (actual, length) = socket_device(fd)?;
    require(
        length == name.as_bytes_with_nul().len()
            && actual.get(..length) == Some(name.as_bytes_with_nul()),
        "NATIVE_SOCKET_DEVICE",
    )?;
    // SAFETY: name is NUL-terminated and remains live throughout the call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok((actual, length, index))
}

fn socket_device(fd: RawFd) -> io::Result<([u8; libc::IFNAMSIZ], usize)> {
    let mut actual = [0u8; libc::IFNAMSIZ];
    let mut length = actual.len() as libc::socklen_t;
    // SAFETY: actual 和 length 是有效的输出缓冲区。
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
        return Err(io::Error::last_os_error());
    }
    if length as usize > actual.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SO_BINDTODEVICE",
        ));
    }
    Ok((actual, length as usize))
}

/// 只报告内核当前记录的 UDP 设备名称，读取失败或未绑定时不作推断。
pub(crate) fn bound_udp_device(socket: &UdpSocket) -> Option<String> {
    let (actual, length) = socket_device(socket.as_raw_fd()).ok()?;
    let bytes = actual.get(..length)?.strip_suffix(&[0])?;
    let name = std::str::from_utf8(bytes).ok()?;
    if name.is_empty()
        || name == "."
        || name == ".."
        || name
            .bytes()
            .any(|b| b == b'/' || b == b':' || b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    Some(name.to_owned())
}

fn bind_device(fd: RawFd, name: &CString) -> io::Result<()> {
    #[cfg(test)]
    if socket_test::bind_failure(fd) {
        return Err(io::Error::from_raw_os_error(libc::EPERM));
    }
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
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) fn bind_mesh_device(socket: &UdpSocket, name: &str, index: u32) -> Result<()> {
    set_device(socket.as_raw_fd(), &device_name(name)?, index)
}

fn set_device(fd: RawFd, name: &CString, index: u32) -> Result<()> {
    bind_device(fd, name)?;
    check_device(fd, name, index)
}

/// 返回内核记录的 socket 绑定设备索引；未绑定或不可读取时不推断设备。
pub(crate) fn bound_udp_interface(socket: &UdpSocket) -> Option<u32> {
    let mut index: libc::c_int = 0;
    let mut length = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: index and length are writable buffers of the required size.
    if unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTOIFINDEX,
            std::ptr::from_mut(&mut index).cast(),
            &mut length,
        )
    } < 0
        || length as usize != size_of::<libc::c_int>()
    {
        return None;
    }
    u32::try_from(index).ok().filter(|index| *index != 0)
}

fn direct_interface_index(
    local: std::net::IpAddr,
    addresses: &[bee_interface::AddressInfo],
) -> Option<u32> {
    if local.is_unspecified() {
        return None;
    }
    let mut indices = addresses
        .iter()
        .filter(|address| address.ip.to_canonical() == local.to_canonical())
        .map(|address| address.index);
    let index = indices.next().filter(|index| *index != 0)?;
    indices.all(|other| other == index).then_some(index)
}

pub(crate) fn bind_direct_pmtu_device(socket: &UdpSocket) -> bool {
    let Ok(local) = socket.local_addr() else {
        return false;
    };
    let local = local.ip().to_canonical();
    if local.is_unspecified() {
        return false;
    }
    let Ok(addresses) =
        bee_interface::addresses(std::time::Instant::now() + std::time::Duration::from_secs(2))
    else {
        return false;
    };
    bind_direct_pmtu_device_for_addresses(socket, local, &addresses)
}

fn bind_direct_pmtu_device_for_addresses(
    socket: &UdpSocket,
    local: std::net::IpAddr,
    addresses: &[bee_interface::AddressInfo],
) -> bool {
    let Some(index) = direct_interface_index(local, addresses) else {
        return false;
    };
    let mut name = [0 as libc::c_char; libc::IFNAMSIZ];
    // SAFETY: name is writable for IFNAMSIZ bytes, as required by if_indextoname.
    if unsafe { libc::if_indextoname(index, name.as_mut_ptr()) }.is_null() {
        return false;
    }
    // SAFETY: successful if_indextoname writes a NUL-terminated name into the buffer.
    let name = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }.to_owned();
    bind_device(socket.as_raw_fd(), &name).is_ok()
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

/// Reads the socket's bound tuple without checking its permit or device.
pub(crate) fn udp_local_addr(socket: &UdpSocket) -> Result<SocketAddr> {
    let local = socket.local_addr()?;
    #[cfg(test)]
    let local = socket_test::local(socket).unwrap_or(local);
    Ok(local)
}

/// Rechecks the lease, OS interface, exact registered listener and bound device.
pub(crate) fn check_udp_socket(permit: &HostPermit, socket: &UdpSocket) -> Result<SocketAddr> {
    let result = (|| {
        if permit.core().public_dht() || permit.core().discovery_peers() {
            permit.check_socket_namespace(socket)?;
        } else {
            permit.check()?;
        }
        let local = udp_local_addr(socket)?;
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

pub(crate) fn discovery_udp4(
    role: bool,
    local: SocketAddr,
    remote: SocketAddr,
    transport: Option<TransportKind>,
) -> bool {
    role && local.is_ipv4() && remote.is_ipv4() && transport == Some(TransportKind::Udp4)
}

pub(crate) fn send_udp(
    permit: &HostPermit,
    socket: &UdpSocket,
    peer: Option<NodeId>,
    remote: SocketAddr,
    payload: UdpPayload<'_>,
) -> Result<usize> {
    let bytes = payload.bytes();
    let local = check_udp_socket(permit, socket)?;
    let dynamic = discovery_udp4(
        permit.core().discovery_peers(),
        local,
        remote,
        Some(TransportKind::Udp4),
    );
    match peer {
        Some(peer) if dynamic => permit
            .core()
            .check_discovery_peer(Protocol::Udp, peer, remote)?,
        Some(peer) => permit.core().check_peer(Protocol::Udp, peer, remote)?,
        None if classify(bytes) == FrameKind::Data => {
            return Err(Error::Invalid("NATIVE_PEER_REQUIRED"));
        }
        None if dynamic => {
            permit
                .core()
                .check_discovery_endpoint(Protocol::Udp, remote)?;
        }
        None => permit.core().check_endpoint(Protocol::Udp, remote)?,
    }
    payload.charge(permit)?;
    #[cfg(test)]
    if let Some(result) = socket_test::send(socket, bytes) {
        return result;
    }
    Ok(socket.send_to(bytes, remote)?)
}

pub(crate) fn recv_udp(
    permit: &HostPermit,
    socket: &UdpSocket,
    buffer: &mut [u8],
) -> Result<(usize, SocketAddr)> {
    let local = check_udp_socket(permit, socket)?;
    #[cfg(test)]
    let received = socket_test::recv(socket, buffer);
    #[cfg(not(test))]
    let received: Option<Result<(usize, SocketAddr)>> = None;
    let (n, remote) = match received {
        Some(result) => result?,
        None => socket.recv_from(buffer)?,
    };
    let accepted = permit
        .core()
        .check_accept(Protocol::Udp, local, remote)
        .and_then(|_| {
            if discovery_udp4(
                permit.core().discovery_peers(),
                local,
                remote,
                Some(TransportKind::Udp4),
            ) {
                permit
                    .core()
                    .check_discovery_endpoint(Protocol::Udp, remote)
            } else {
                permit.core().check_endpoint(Protocol::Udp, remote)
            }
        });
    if let Err(error) = accepted {
        // 被许可策略直接拒绝的来源不会进入协议分流，仍在此处扣费。
        permit.core().charge_bytes(n)?;
        return Err(error);
    }
    Ok((n, remote))
}

fn udp_address(name: &libc::sockaddr_storage, len: libc::socklen_t) -> Option<SocketAddr> {
    Some(match (i32::from(name.ss_family), len as usize) {
        (libc::AF_INET, size) if size == size_of::<libc::sockaddr_in>() => {
            // SAFETY: recvmsg returned an AF_INET address of exactly sockaddr_in size.
            let addr = unsafe { std::ptr::from_ref(name).cast::<libc::sockaddr_in>().read() };
            SocketAddr::new(
                std::net::Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes()).into(),
                u16::from_be(addr.sin_port),
            )
        }
        (libc::AF_INET6, size) if size == size_of::<libc::sockaddr_in6>() => {
            // SAFETY: recvmsg returned an AF_INET6 address of exactly sockaddr_in6 size.
            let addr = unsafe { std::ptr::from_ref(name).cast::<libc::sockaddr_in6>().read() };
            std::net::SocketAddrV6::new(
                addr.sin6_addr.s6_addr.into(),
                u16::from_be(addr.sin6_port),
                0,
                addr.sin6_scope_id,
            )
            .into()
        }
        _ => return None,
    })
}

pub(crate) const UDP_BATCH: usize = 32;

/// Direct 使用独立的完整数据报缓冲，避免把被截断的报文当作有效帧。
pub(crate) fn recv_batch(
    socket: &UdpSocket,
    buffers: &mut [[u8; 65536]],
    received: &mut [(usize, SocketAddr)],
) -> io::Result<usize> {
    let count = buffers.len().min(UDP_BATCH).min(received.len());
    // SAFETY: 全零是有效的 C 结构初值；只访问内核实际返回的前 n 项。
    let (mut names, mut vectors, mut messages): (
        [libc::sockaddr_storage; UDP_BATCH],
        [libc::iovec; UDP_BATCH],
        [libc::mmsghdr; UDP_BATCH],
    ) = unsafe { std::mem::zeroed() };
    for (i, buffer) in buffers.iter_mut().take(count).enumerate() {
        vectors[i].iov_base = buffer.as_mut_ptr().cast();
        vectors[i].iov_len = buffer.len();
        let header = &mut messages[i].msg_hdr;
        header.msg_name = std::ptr::from_mut(&mut names[i]).cast();
        header.msg_namelen = size_of::<libc::sockaddr_storage>() as _;
        header.msg_iov = &mut vectors[i];
        header.msg_iovlen = 1;
    }
    // SAFETY: 各个报文及其地址的可写区不重叠，所有指针仅在本次同步调用中使用。
    let n = unsafe {
        libc::recvmmsg(
            socket.as_raw_fd(),
            messages.as_mut_ptr(),
            count as _,
            libc::MSG_DONTWAIT as _,
            std::ptr::null_mut(),
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    for i in 0..n as usize {
        let msg = &messages[i];
        let remote = udp_address(&names[i], msg.msg_hdr.msg_namelen)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
        received[i] = (msg.msg_len as usize, remote);
    }
    Ok(n as usize)
}

/// 多队列网卡的 XPS 可按当前 CPU 选发送队列。跨批迁移时，新队列会越过旧队列里的 DATA。
/// 只在同步提交 TUN 批次时固定当前线程；其他任务和计算线程保留各自的调度范围。
#[derive(Default)]
pub(crate) struct SendCpu(Option<usize>);

impl SendCpu {
    pub(crate) fn submit<T>(&mut self, send: impl FnOnce() -> T) -> T {
        let _affinity = self.bind();
        send()
    }

    fn bind(&mut self) -> Option<PreviousAffinity> {
        let size = size_of::<libc::cpu_set_t>();
        // SAFETY: 空掩码的位全为零；pid 0 指调用线程，内核写入的长度限于本地掩码。
        let mut allowed: libc::cpu_set_t = unsafe { std::mem::zeroed() };
        if unsafe { libc::sched_getaffinity(0, size, &mut allowed) } != 0 {
            return None;
        }
        // 外部 cpuset 可以随时收窄，只从当前允许的 CPU 中选择。系统拒绝时沿用原调度。
        // SAFETY: 保存的编号在写入前已按 CPU_SETSIZE 检查，掩码在本次调用中有效。
        let cpu = match self.0 {
            Some(cpu) if unsafe { libc::CPU_ISSET(cpu, &allowed) } => cpu,
            _ => {
                // SAFETY: sched_getcpu 仅查询调用线程正在运行的 CPU。
                let cpu = usize::try_from(unsafe { libc::sched_getcpu() }).ok()?;
                if cpu >= libc::CPU_SETSIZE as usize {
                    return None;
                }
                self.0 = Some(cpu);
                cpu
            }
        };
        // SAFETY: cpu 在掩码范围内，内核同步读取本地掩码，只有本线程的调度范围发生变化。
        unsafe {
            let mut single: libc::cpu_set_t = std::mem::zeroed();
            libc::CPU_SET(cpu, &mut single);
            (libc::sched_setaffinity(0, size, &single) == 0).then(|| PreviousAffinity(allowed))
        }
    }
}

struct PreviousAffinity(libc::cpu_set_t);

impl Drop for PreviousAffinity {
    fn drop(&mut self) {
        // SAFETY: submit 在同一线程同步返回，掩码来自该线程进入批次前的 sched_getaffinity。
        unsafe { libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &self.0) };
    }
}

/// 只提交同一地址的完整 DATA 帧，返回内核实际接受的前缀长度。
pub(crate) fn send_batch(
    socket: &UdpSocket,
    remote: SocketAddr,
    frames: &[&[u8]],
) -> io::Result<usize> {
    let address = Address::new(remote);
    let (name, len) = address.parts();
    let count = frames.len().min(UDP_BATCH);
    // SAFETY: 空 iovec 和 mmsghdr 的全零初值有效，实际使用的前 count 项在下面填充。
    let (mut vectors, mut messages): ([libc::iovec; UDP_BATCH], [libc::mmsghdr; UDP_BATCH]) =
        unsafe { std::mem::zeroed() };
    for (i, frame) in frames.iter().take(count).enumerate() {
        vectors[i].iov_base = frame.as_ptr().cast_mut().cast();
        vectors[i].iov_len = frame.len();
        let msg = &mut messages[i].msg_hdr;
        msg.msg_name = name.cast_mut().cast();
        msg.msg_namelen = len;
        msg.msg_iov = &mut vectors[i];
        msg.msg_iovlen = 1;
    }
    // UDP_SEGMENT 让内核只查一次路由。分段尺寸仅对这次发送生效，每段仍是一帧完整的 DATA。
    if count > 1
        && (1..=bee_wire::DATA_FRAME_MAX).contains(&frames[0].len())
        && frames[..count].iter().all(|f| f.len() == frames[0].len())
    {
        let size = frames[0].len() as u16;
        let mut msg = messages[0].msg_hdr;
        msg.msg_iov = vectors.as_mut_ptr();
        msg.msg_iovlen = count as _;
        // SAFETY: usize 数组为一个 cmsghdr 和一个本机字节序 u16 提供对齐和尾部填充。
        const SPACE: usize = unsafe { libc::CMSG_SPACE(size_of::<u16>() as u32) as usize };
        let mut control = [0usize; SPACE.div_ceil(size_of::<usize>())];
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = SPACE as _;
        // SAFETY: 控制区按 CMSG_SPACE 分配，地址、向量和帧均在同步 sendmsg 返回前保持有效。
        let sent = unsafe {
            let header = libc::CMSG_FIRSTHDR(&msg);
            (*header).cmsg_level = libc::IPPROTO_UDP;
            (*header).cmsg_type = libc::UDP_SEGMENT;
            (*header).cmsg_len = libc::CMSG_LEN(size_of::<u16>() as u32) as _;
            libc::CMSG_DATA(header).cast::<u16>().write_unaligned(size);
            libc::sendmsg(socket.as_raw_fd(), &msg, libc::MSG_DONTWAIT)
        };
        if sent >= 0 {
            return Ok(if sent as usize == count * usize::from(size) {
                count
            } else {
                0
            });
        }
        let error = io::Error::last_os_error();
        // 只有内核或出口不支持分段且整批未发出时才走逐报文提交。PMTU 和队列错误交还节点。
        if !matches!(
            error.raw_os_error(),
            Some(libc::EINVAL | libc::EIO | libc::EOPNOTSUPP | libc::ENOPROTOOPT)
        ) {
            return Err(error);
        }
    }
    // SAFETY: sendmmsg 只读取地址和载荷；消息头与长度字段可写，缓冲区覆盖整个同步调用。
    let n = unsafe {
        libc::sendmmsg(
            socket.as_raw_fd(),
            messages.as_mut_ptr(),
            count as _,
            libc::MSG_DONTWAIT as _,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n as usize)
}

/// Enable error attribution on the actual unconnected Mesh socket. PROBE keeps DF set but
/// leaves acceptance of ICMP PMTU changes to Mesh instead of the kernel route cache.
pub(crate) fn configure_mesh_pmtu(socket: &UdpSocket) -> io::Result<()> {
    let ipv6 = socket.local_addr()?.is_ipv6();
    // IPv6 sockets can also use the kernel's IPv4 route for IPv4-mapped peers.
    let mut options = [(libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, libc::IP_RECVERR)]
        .into_iter()
        .chain(ipv6.then_some((
            libc::IPPROTO_IPV6,
            libc::IPV6_MTU_DISCOVER,
            libc::IPV6_RECVERR,
        )))
        .flat_map(|(level, discover, errors)| {
            [
                (level, discover, libc::IP_PMTUDISC_PROBE),
                (level, errors, 1),
            ]
        });
    options.try_for_each(|(level, option, value)| set_udp_option(socket, level, option, value))
}

// Linux 将请求值加倍计入内核开销，并按系统上限截断。调优失败时沿用系统默认值。
pub(crate) fn configure_mesh_buffers(socket: &UdpSocket) {
    for option in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
        let _ = set_udp_option(socket, libc::SOL_SOCKET, option, 2 * 1024 * 1024);
    }
}

pub(crate) fn configure_gateway_receive_buffer(socket: &UdpSocket) {
    // 网关在同一 socket 接收成员流量和跨网分片。只提高接收上限，不改变宿主 sysctl。
    let _ = set_udp_option(socket, libc::SOL_SOCKET, libc::SO_RCVBUF, 16 * 1024 * 1024);
}

fn set_udp_option(
    socket: &UdpSocket,
    level: libc::c_int,
    option: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    // SAFETY: the owned descriptor is live and value is one c_int of the exact option size.
    if unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            option,
            std::ptr::from_ref(&value).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    } < 0
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

// The cleartext DATA header is not proof: require another 128 bits from the AEAD ciphertext/tag.
pub(crate) const PMTU_QUOTE_LEN: usize = bee_wire::HEADER_LEN + 16;

pub(crate) enum MeshUdpError {
    LocalMtu {
        remote: SocketAddr,
        mtu: usize,
    },
    PacketTooBig {
        remote: SocketAddr,
        mtu: usize,
        quote: [u8; PMTU_QUOTE_LEN],
    },
    Other,
}

/// Dequeue one kernel error. ICMP quotations that do not extend past the public header cannot
/// affect Mesh; the Node checks the remaining quotation against its recent authenticated sends.
#[allow(clippy::unnecessary_cast)] // libc uses different length types on glibc and musl.
pub(crate) fn mesh_udp_error(socket: &UdpSocket) -> io::Result<Option<MeshUdpError>> {
    let mut quote = [0u8; PMTU_QUOTE_LEN];
    let mut iov = libc::iovec {
        iov_base: quote.as_mut_ptr().cast(),
        iov_len: quote.len(),
    };
    // SAFETY: zero initializes all fields of these C records, including unused padding.
    let mut name: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    // The size_t array provides cmsghdr alignment and room for sock_extended_err + offender.
    let mut control = [0usize; 96 / size_of::<usize>()];
    msg.msg_name = std::ptr::from_mut(&mut name).cast();
    msg.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    // The fixed 96-byte control buffer fits in socklen_t on both libc implementations.
    msg.msg_controllen = size_of_val(&control) as _;
    // SAFETY: every buffer in msg is live, writable and sized for its input length.
    let len = unsafe {
        libc::recvmsg(
            socket.as_raw_fd(),
            &mut msg,
            libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT,
        )
    };
    if len < 0 {
        let error = io::Error::last_os_error();
        return if error.kind() == io::ErrorKind::WouldBlock {
            Ok(None)
        } else {
            Err(error)
        };
    }
    if msg.msg_flags & libc::MSG_CTRUNC != 0 {
        return Ok(Some(MeshUdpError::Other));
    }
    let Some(remote) = udp_address(&name, msg.msg_namelen) else {
        return Ok(Some(MeshUdpError::Other));
    };
    let wire_is_ipv4 = remote.ip().to_canonical().is_ipv4();
    // SAFETY: msg describes the aligned control buffer populated by recvmsg. The loop checks each
    // cmsg's reported length and the end of the buffer before accessing the extended error.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&msg);
        while let Some(cmsg) = header.as_ref() {
            let ipv4 = (cmsg.cmsg_level, cmsg.cmsg_type) == (libc::IPPROTO_IP, libc::IP_RECVERR);
            let ipv6 =
                (cmsg.cmsg_level, cmsg.cmsg_type) == (libc::IPPROTO_IPV6, libc::IPV6_RECVERR);
            let needed = libc::CMSG_LEN(size_of::<libc::sock_extended_err>() as u32) as usize;
            let remaining = control.as_ptr().addr() + msg.msg_controllen as usize - header.addr();
            let cmsg_len = cmsg.cmsg_len as usize;
            if cmsg_len > remaining || cmsg_len < size_of::<libc::cmsghdr>() {
                break;
            }
            if (ipv4 || ipv6) && cmsg_len >= needed {
                let error = libc::CMSG_DATA(header)
                    .cast::<libc::sock_extended_err>()
                    .read_unaligned();
                if error.ee_errno == libc::EMSGSIZE as u32 {
                    let mtu = error.ee_info as usize;
                    if error.ee_origin == libc::SO_EE_ORIGIN_LOCAL && len == 0 {
                        return Ok(Some(MeshUdpError::LocalMtu { remote, mtu }));
                    }
                    let ptb = (wire_is_ipv4
                        && (error.ee_origin, error.ee_type, error.ee_code)
                            == (libc::SO_EE_ORIGIN_ICMP, 3, 4))
                        || (ipv6
                            && !wire_is_ipv4
                            && (error.ee_origin, error.ee_type, error.ee_code)
                                == (libc::SO_EE_ORIGIN_ICMP6, 2, 0));
                    if ptb && mtu != 0 && len as usize == quote.len() {
                        return Ok(Some(MeshUdpError::PacketTooBig { remote, mtu, quote }));
                    }
                }
            }
            header = libc::CMSG_NXTHDR(&msg, header);
        }
    }
    Ok(Some(MeshUdpError::Other))
}

#[cfg(test)]
pub(crate) mod socket_test {
    use super::*;
    use std::{cell::RefCell, collections::VecDeque, rc::Rc};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Fault {
        Name,
        Index,
        EmptyReadback,
        BindDevice,
    }
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(crate) struct Io {
        pub(crate) sendto: usize,
        pub(crate) recvfrom: usize,
    }
    struct Entry {
        identity: (u64, u64),
        local: SocketAddr,
    }
    pub(crate) struct State {
        entries: Vec<Entry>,
        pub(crate) fault: Option<Fault>,
        pub(crate) consumed: usize,
        pub(crate) injection_attempts: usize,
        pub(crate) observations: usize,
        pub(crate) io: Io,
        pub(crate) queue: VecDeque<(Vec<u8>, SocketAddr)>,
    }
    thread_local! {
        static ACTIVE: RefCell<Option<Rc<RefCell<State>>>> = const { RefCell::new(None) };
    }
    pub(crate) fn identity(fd: RawFd) -> (u64, u64) {
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: stat points to writable storage and fstat does not retain it.
        assert_eq!(unsafe { libc::fstat(fd, stat.as_mut_ptr()) }, 0);
        // SAFETY: successful fstat initialized the entire structure.
        let stat = unsafe { stat.assume_init() };
        (stat.st_dev, stat.st_ino)
    }
    fn matches(state: &State, fd: RawFd) -> bool {
        let identity = identity(fd);
        state.entries.iter().any(|entry| entry.identity == identity)
    }
    pub(crate) fn with<T>(
        identities: Vec<(u64, u64)>,
        local: SocketAddr,
        operation: impl FnOnce(Rc<RefCell<State>>) -> T,
    ) -> T {
        with_entries(
            identities.into_iter().map(|identity| (identity, local)),
            operation,
        )
    }

    pub(crate) fn with_entries<T>(
        entries: impl IntoIterator<Item = ((u64, u64), SocketAddr)>,
        operation: impl FnOnce(Rc<RefCell<State>>) -> T,
    ) -> T {
        let state = Rc::new(RefCell::new(State {
            entries: entries
                .into_iter()
                .map(|(identity, local)| Entry { identity, local })
                .collect(),
            fault: None,
            consumed: 0,
            injection_attempts: 0,
            observations: 0,
            io: Io::default(),
            queue: VecDeque::new(),
        }));
        ACTIVE.with(|active| assert!(active.borrow_mut().replace(state.clone()).is_none()));
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                ACTIVE.with(|active| {
                    active.borrow_mut().take();
                });
            }
        }
        let _reset = Reset;
        operation(state)
    }
    impl State {
        pub(crate) fn inject(&mut self, fault: Fault) {
            self.injection_attempts += 1;
            if let Some(current) = self.fault {
                assert_eq!(
                    current, fault,
                    "repeated injection must preserve the original fault"
                );
                return;
            }
            self.fault = Some(fault);
            self.io = Io::default();
        }
    }
    #[test]
    fn udp_control_rejected_before_send_keeps_the_byte_credit() {
        use std::os::fd::AsRawFd;

        let mut lab = crate::autonomy::tests::Lab::new(2);
        let public = lab.nodes[1].identity.public();
        let peer = lab.nodes[1].id();
        crate::permit::tests::with_synthetic_native(&mut lab.nodes[0], &[public], |node| {
            let socket = &node.transports.sockets[0];
            let permit = node.native_io.native.as_ref().unwrap();
            let local = "192.0.2.1:49001".parse().unwrap();
            let remote = "192.0.2.3:49000".parse().unwrap();
            socket_test::with(
                vec![socket_test::identity(socket.as_raw_fd())],
                local,
                |spy| {
                    permit.core().charge_control(2).unwrap();
                    assert!(matches!(
                        send_udp(
                            permit,
                            socket,
                            Some(peer),
                            remote,
                            UdpPayload::Metered(&[0; 512])
                        ),
                        Err(Error::Invalid("NATIVE_RATE_LIMIT"))
                    ));
                    assert_eq!(spy.borrow().io.sendto, 0);
                    permit
                        .core()
                        .charge_bytes(1024)
                        .expect("a rejected control frame spends no bytes");
                },
            );
        });
    }

    #[test]
    fn repeated_injection_preserves_fault_phase_io_and_consumption() {
        with(Vec::new(), "192.0.2.1:49001".parse().unwrap(), |state| {
            let mut state = state.borrow_mut();
            state.inject(Fault::Index);
            state.io = Io {
                sendto: 1,
                recvfrom: 2,
            };
            state.consumed = 3;
            state.inject(Fault::Index);
            assert_eq!(
                state.io,
                Io {
                    sendto: 1,
                    recvfrom: 2
                }
            );
            assert_eq!(state.consumed, 3);
            assert_eq!(state.injection_attempts, 2);
        });
    }
    pub(super) fn local(socket: &UdpSocket) -> Option<SocketAddr> {
        ACTIVE.with(|active| {
            let active = active.borrow();
            let state = active.as_ref()?.borrow();
            let identity = identity(socket.as_raw_fd());
            state
                .entries
                .iter()
                .find(|entry| entry.identity == identity)
                .map(|entry| entry.local)
        })
    }
    pub(super) fn bind_failure(fd: RawFd) -> bool {
        ACTIVE.with(|active| {
            let active = active.borrow();
            let Some(state) = active.as_ref() else {
                return false;
            };
            let mut state = state.borrow_mut();
            if (state.entries.is_empty() || matches(&state, fd))
                && state.fault == Some(Fault::BindDevice)
            {
                state.consumed += 1;
                return true;
            }
            false
        })
    }

    pub(super) fn device(fd: RawFd) -> Option<(Vec<u8>, u32)> {
        ACTIVE.with(|active| {
            let active = active.borrow();
            let mut state = active.as_ref()?.borrow_mut();
            if !matches(&state, fd) {
                return None;
            }
            state.observations += 1;
            let mut name = b"unit-native\0".to_vec();
            let mut index = 2;
            if let Some(fault) = state.fault {
                state.consumed += 1;
                match fault {
                    Fault::Name => name = b"other-device\0".to_vec(),
                    Fault::Index => index += 1,
                    Fault::EmptyReadback => name.clear(),
                    Fault::BindDevice => {}
                }
            }
            Some((name, index))
        })
    }
    pub(super) fn send(socket: &UdpSocket, bytes: &[u8]) -> Option<Result<usize>> {
        ACTIVE.with(|active| {
            let active = active.borrow();
            let mut state = active.as_ref()?.borrow_mut();
            if !matches(&state, socket.as_raw_fd()) {
                return None;
            }
            state.io.sendto += 1;
            Some(Ok(bytes.len()))
        })
    }
    pub(super) fn recv(
        socket: &UdpSocket,
        buffer: &mut [u8],
    ) -> Option<Result<(usize, SocketAddr)>> {
        ACTIVE.with(|active| {
            let active = active.borrow();
            let mut state = active.as_ref()?.borrow_mut();
            if !matches(&state, socket.as_raw_fd()) {
                return None;
            }
            state.io.recvfrom += 1;
            Some(match state.queue.pop_front() {
                Some((bytes, remote)) => {
                    assert!(bytes.len() <= buffer.len());
                    buffer[..bytes.len()].copy_from_slice(&bytes);
                    Ok((bytes.len(), remote))
                }
                None => Err(io::Error::from(io::ErrorKind::WouldBlock).into()),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv6Addr, SocketAddrV6};

    #[test]
    fn udp_batch_reports_the_sent_prefix_and_preserves_source_and_order() {
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let tx = UdpSocket::bind(bind).unwrap();
            let rx = UdpSocket::bind(bind).unwrap();
            let target = rx.local_addr().unwrap();
            let source = tx.local_addr().unwrap();
            // 第二项超出 UDP 长度限制。首项已经投送，调用者只能从未发送的位置继续。
            let oversized = vec![0; 65536];
            assert_eq!(
                send_batch(&tx, target, &[b"a", &oversized, b"c"]).unwrap(),
                1
            );
            assert_eq!(send_batch(&tx, target, &[b"b", b"c"]).unwrap(), 2);
            let mut buffers = vec![[0; 65536]; 4];
            let mut received = [(0, target); 4];
            assert_eq!(recv_batch(&rx, &mut buffers, &mut received).unwrap(), 3);
            for (i, expected) in b"abc".iter().enumerate() {
                assert_eq!(received[i], (1, source));
                assert_eq!(buffers[i][0], *expected);
            }
            assert_eq!(
                recv_batch(&rx, &mut buffers, &mut received)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::WouldBlock
            );
        }
    }

    #[test]
    fn direct_pmtu_device_requires_one_interface_per_address() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        let local = socket.local_addr().unwrap().ip();
        let address = |index| bee_interface::AddressInfo {
            index,
            ip: local,
            prefix_len: 8,
            flags: Default::default(),
        };
        assert!(direct_interface_index(local, &[address(1), address(1)]).is_some());
        let mapped = std::net::IpAddr::V6("::ffff:127.0.0.1".parse().unwrap());
        assert_eq!(direct_interface_index(mapped, &[address(1)]), Some(1));
        assert!(direct_interface_index(local, &[address(1), address(2)]).is_none());
        assert!(!bind_direct_pmtu_device_for_addresses(
            &socket,
            local,
            &[address(1), address(2)]
        ));
        assert!(!bind_direct_pmtu_device_for_addresses(&socket, local, &[]));
        socket
            .send_to(b"data", receiver.local_addr().unwrap())
            .unwrap();
        let mut bytes = [0; 8];
        assert_eq!(receiver.recv_from(&mut bytes).unwrap().0, 4);
        assert_eq!(&bytes[..4], b"data");
    }

    #[test]
    fn direct_pmtu_binds_the_concrete_socket_to_its_interface() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(bind_direct_pmtu_device(&socket));
        let name = device_name("lo").unwrap();
        // SAFETY: name is a valid NUL-terminated interface name.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        assert_ne!(index, 0);
        check_device(socket.as_raw_fd(), &name, index).unwrap();
    }

    #[test]
    fn direct_pmtu_device_set_failure_preserves_udp_data() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        socket_test::with(
            vec![socket_test::identity(socket.as_raw_fd())],
            socket.local_addr().unwrap(),
            |state| {
                state.borrow_mut().inject(socket_test::Fault::BindDevice);
                assert!(!bind_direct_pmtu_device(&socket));
                assert_eq!(state.borrow().consumed, 1);
            },
        );
        socket
            .send_to(b"data", receiver.local_addr().unwrap())
            .unwrap();
        let mut bytes = [0; 8];
        assert_eq!(receiver.recv_from(&mut bytes).unwrap().0, 4);
        assert_eq!(&bytes[..4], b"data");
    }

    #[test]
    fn direct_pmtu_device_does_not_depend_on_device_readback() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket_test::with(
            vec![socket_test::identity(socket.as_raw_fd())],
            socket.local_addr().unwrap(),
            |state| {
                state.borrow_mut().inject(socket_test::Fault::EmptyReadback);
                assert!(bind_direct_pmtu_device(&socket));
                assert_eq!(state.borrow().observations, 0);
                let name = device_name("lo").unwrap();
                assert!(check_device(socket.as_raw_fd(), &name, 1).is_err());
                assert_eq!(state.borrow().consumed, 1);
            },
        );
    }

    #[test]
    fn direct_pmtu_wildcard_keeps_udp_data_available() {
        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        assert!(!bind_direct_pmtu_device(&socket));
        socket
            .send_to(b"data", receiver.local_addr().unwrap())
            .unwrap();
        let mut bytes = [0; 8];
        assert_eq!(receiver.recv_from(&mut bytes).unwrap().0, 4);
        assert_eq!(&bytes[..4], b"data");
    }

    #[test]
    fn namespace_cookies_compare_the_actual_descriptor_with_the_observer() {
        // Owned loopback kernel metadata only: no HostPermit or Native authorization is used.
        let observer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        check_socket_namespace_fd(&observer, client.as_fd()).unwrap();
        let (server, _) = listener.accept().unwrap();
        check_socket_namespace_fd(&observer, server.as_fd()).unwrap();
        // The comparison is cookie equality against both the proven observer and the anchor.
        let value = namespace_cookie(observer.as_fd()).unwrap();
        assert!(same_namespace(value, value, value).is_ok());
        assert!(same_namespace(value, value ^ 1, value).is_err());
        assert!(same_namespace(value, value, value ^ 1).is_err());
        assert!(same_namespace(0, 0, 0).is_err());
        // A non-socket descriptor cannot be observed, so it can never be accepted.
        let file = std::fs::File::open("/proc/thread-self/status").unwrap();
        assert!(namespace_cookie(file.as_fd()).is_err());
    }

    #[test]
    fn socket_cookies_identify_one_socket_not_one_namespace() {
        // Owned loopback kernel metadata only: no HostPermit or Native authorization is used.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let server = listener.local_addr().unwrap();
        let first = std::net::TcpStream::connect(server).unwrap();
        let second = std::net::TcpStream::connect(server).unwrap();
        let duplicate = first.try_clone().unwrap();
        // One socket answers one cookie; a duplicate shares it and another connection does not.
        let cookie = socket_cookie(first.as_fd()).unwrap();
        assert_eq!(socket_cookie(duplicate.as_fd()).unwrap(), cookie);
        assert_ne!(socket_cookie(second.as_fd()).unwrap(), cookie);
        assert_ne!(cookie, 0);
        // Both connections live in this one namespace, so the namespace cookie cannot tell them
        // apart and must never stand in for the socket cookie.
        let observer = UdpSocket::bind("127.0.0.1:0").unwrap();
        set_udp_option(&observer, libc::SOL_SOCKET, libc::SO_RCVBUF, 4096).unwrap();
        let empty = udp_receive(&observer).unwrap();
        assert_eq!(empty.memory_bytes, 0);
        assert!(empty.buffer_bytes > 0);
        observer
            .send_to(b"data", observer.local_addr().unwrap())
            .unwrap();
        let queued = udp_receive(&observer).unwrap();
        assert!(queued.memory_bytes >= 4);
        assert_eq!(queued.drops, 0);
        assert_eq!(queued.buffer_bytes, empty.buffer_bytes);
        // 只填满本测试自己的回环套接字，核对计数来自内核且读取不会清零。
        let addr = observer.local_addr().unwrap();
        for _ in 0..32 {
            observer.send_to(&[0; 1024], addr).unwrap();
        }
        let drops = udp_receive(&observer).unwrap().drops;
        assert!(drops > 0);
        assert_eq!(udp_receive(&observer).unwrap().drops, drops);
        check_socket_namespace_fd(&observer, second.as_fd()).unwrap();
        check_socket_namespace_fd(&observer, first.as_fd()).unwrap();
        // A descriptor that is not a socket is never accepted.
        let file = std::fs::File::open("/proc/thread-self/status").unwrap();
        assert!(socket_cookie(file.as_fd()).is_err());
    }

    #[test]
    #[ignore = "requires an owned user namespace with a single UID mapping and CAP_SYS_ADMIN"]
    fn descriptor_from_another_network_namespace_is_rejected() {
        let observer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let local = udp_fd(false).unwrap();
        check_socket_namespace_fd(&observer, local.as_fd()).unwrap();
        std::thread::spawn(move || {
            // SAFETY: unshare takes only flags; this dedicated thread exits without restoring ns.
            assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
            let foreign = udp_fd(false).unwrap();
            assert!(matches!(
                check_socket_namespace_fd(&observer, foreign.as_fd()),
                Err(Error::Invalid("NATIVE_SOCKET_NAMESPACE"))
            ));
            // The fresh anchor is the running namespace, so even the observer fails there.
            assert!(check_socket_namespace_fd(&observer, observer.as_fd()).is_err());
        })
        .join()
        .unwrap();
    }

    #[test]
    fn dynamic_selection_requires_role_and_physical_udp4() {
        let v4 = "8.8.4.4:9000".parse().unwrap();
        let v6 = "[2001:4860:4860::8888]:9000".parse().unwrap();
        assert!(discovery_udp4(true, v4, v4, Some(TransportKind::Udp4)));
        assert!(!discovery_udp4(false, v4, v4, Some(TransportKind::Udp4)));
        assert!(!discovery_udp4(true, v4, v4, Some(TransportKind::Tcp4)));
        assert!(!discovery_udp4(true, v4, v4, None));
        assert!(!discovery_udp4(true, v6, v6, Some(TransportKind::Udp6)));
        assert!(!discovery_udp4(true, v6, v4, Some(TransportKind::Udp4)));
    }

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
