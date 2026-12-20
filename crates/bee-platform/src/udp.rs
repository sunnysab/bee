//! Linux UDP 套接字选项。缓冲区大小和路径 MTU 变化的采信策略由调用方决定。
use bee_core::Result;
use std::{
    io,
    mem::size_of,
    net::UdpSocket,
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd},
};

/// Linux SO_MEMINFO 读取的接收缓冲占用与丢弃计数。
#[derive(serde::Serialize)]
pub struct UdpReceive {
    pub memory_bytes: u32,
    pub buffer_bytes: u32,
    pub drops: u32,
}

pub fn udp_receive(socket: &UdpSocket) -> Option<UdpReceive> {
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

fn require(ok: bool, code: &'static str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(bee_core::Error::Invalid(code))
    }
}

pub fn udp_fd(ipv6: bool) -> io::Result<OwnedFd> {
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socket_with};
    socket_with(
        if ipv6 {
            AddressFamily::INET6
        } else {
            AddressFamily::INET
        },
        SocketType::DGRAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )
    .map_err(Into::into)
}

pub fn namespace_cookie(fd: BorrowedFd<'_>) -> Result<u64> {
    read_cookie(fd, libc::SO_NETNS_COOKIE, "NATIVE_SOCKET_NAMESPACE")
}

pub fn socket_cookie(fd: BorrowedFd<'_>) -> Result<u64> {
    read_cookie(fd, libc::SO_COOKIE, "NATIVE_SOCKET_COOKIE")
}

fn read_cookie(fd: BorrowedFd<'_>, option: libc::c_int, code: &'static str) -> Result<u64> {
    let mut value = 0u64;
    let mut length = size_of::<u64>() as libc::socklen_t;
    // SAFETY: 内核写入借用期内的 u64 与长度；两种 cookie 均要求完整的非零值。
    if unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            std::ptr::from_mut(&mut value).cast(),
            &mut length,
        )
    } < 0
    {
        return Err(io::Error::last_os_error().into());
    }
    validate_cookie(value, length, code)
}

fn validate_cookie(value: u64, length: libc::socklen_t, code: &'static str) -> Result<u64> {
    require(length as usize == size_of::<u64>() && value != 0, code)?;
    Ok(value)
}

pub fn same_namespace(actual: u64, proven: u64, anchor: u64) -> Result<()> {
    require(
        actual != 0 && actual == proven && actual == anchor,
        "NATIVE_SOCKET_NAMESPACE",
    )
}

/// 对比套接字和调用线程的网络命名空间，不借用可能已过时的接口缓存。
pub fn check_socket_namespace(socket: &UdpSocket) -> Result<()> {
    let code = "NATIVE_SOCKET_NAMESPACE";
    let reference = udp_fd(false).map_err(|_| bee_core::Error::Invalid(code))?;
    let actual = namespace_cookie(socket.as_fd()).map_err(|_| bee_core::Error::Invalid(code))?;
    let expected =
        namespace_cookie(reference.as_fd()).map_err(|_| bee_core::Error::Invalid(code))?;
    require(actual == expected, code)
}

pub fn check_socket_namespace_fd(observer: &UdpSocket, socket: BorrowedFd<'_>) -> Result<()> {
    let actual = namespace_cookie(socket)?;
    let proven = namespace_cookie(observer.as_fd())?;
    let anchor = namespace_cookie(udp_fd(false)?.as_fd())?;
    same_namespace(actual, proven, anchor)
}

pub fn socket_device(fd: RawFd) -> io::Result<([u8; libc::IFNAMSIZ], usize)> {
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

pub fn bound_udp_device(socket: &UdpSocket) -> Option<String> {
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

/// 返回内核记录的 socket 绑定设备索引；未绑定或不可读取时不推断设备。
pub fn bound_interface(socket: &UdpSocket) -> Option<u32> {
    let mut index: libc::c_int = 0;
    let mut length = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: index 和 length 在调用期间可写，缓冲区大小符合选项类型。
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

/// 设置 DF 和扩展错误队列，由节点校验 ICMP 引用的报文并决定是否调整路径 MTU。
pub fn configure_pmtu(socket: &UdpSocket) -> io::Result<()> {
    let ipv6 = socket.local_addr()?.is_ipv6();
    // IPv6 套接字也可能通过 IPv4 路由发送给映射地址。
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

/// 请求内核分配接收缓冲区。实际大小仍受系统上限约束。
pub fn set_receive_buffer(socket: &UdpSocket, bytes: i32) -> io::Result<()> {
    set_udp_option(socket, libc::SOL_SOCKET, libc::SO_RCVBUF, bytes)
}

/// 请求内核分配发送缓冲区。实际大小仍受系统上限约束。
pub fn set_send_buffer(socket: &UdpSocket, bytes: i32) -> io::Result<()> {
    set_udp_option(socket, libc::SOL_SOCKET, libc::SO_SNDBUF, bytes)
}

fn set_udp_option(
    socket: &UdpSocket,
    level: libc::c_int,
    option: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    // SAFETY: 套接字在调用期间存活，选项值及长度均按 c_int 传递。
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

#[cfg(test)]
#[test]
fn current_namespace_socket_and_cookie_validation() {
    let socket = UdpSocket::from(udp_fd(false).unwrap());
    check_socket_namespace(&socket).unwrap();
    assert!(socket.local_addr().is_ok());
    let value = namespace_cookie(socket.as_fd()).unwrap();
    assert!(same_namespace(value, value, value).is_ok());
    assert!(same_namespace(value, value ^ 1, value).is_err());
    assert!(same_namespace(0, value, value).is_err());
    let len = size_of::<u64>() as libc::socklen_t;
    let code = "NATIVE_SOCKET_NAMESPACE";
    assert!(validate_cookie(value, 0, code).is_err());
    assert!(validate_cookie(value, len + 1, code).is_err());
    assert!(validate_cookie(0, len, code).is_err());
}
