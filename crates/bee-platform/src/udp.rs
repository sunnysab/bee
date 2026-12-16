//! Linux UDP 套接字选项。缓冲区大小和路径 MTU 变化的采信策略由调用方决定。
use std::{io, mem::size_of, net::UdpSocket, os::fd::AsRawFd};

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
