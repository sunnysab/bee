//! Windows UDP 数据报接收及实际入接口校验。
use bee_core::{DecodeError, Error, Result, RpcFailure};
use std::{
    io,
    mem::{size_of, size_of_val},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket},
    os::windows::io::AsRawSocket,
};
use windows::{
    Win32::Networking::WinSock::{
        AF_INET, AF_INET6, CMSGHDR, IN_PKTINFO, IN6_PKTINFO, IP_PKTINFO, IPPROTO_IP, IPPROTO_IPV6,
        IPV6_PKTINFO, LPFN_WSARECVMSG, MSG_CTRUNC, MSG_TRUNC, SIO_GET_EXTENSION_FUNCTION_POINTER,
        SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_STORAGE, SOCKET, WSABUF, WSAGetLastError,
        WSAID_WSARECVMSG, WSAIoctl, WSAMSG, setsockopt,
    },
    core::PSTR,
};

pub(super) fn enable(socket: &UdpSocket, ipv4: bool) -> Result<()> {
    let (level, name) = if ipv4 {
        (IPPROTO_IP.0, IP_PKTINFO)
    } else {
        (IPPROTO_IPV6.0, IPV6_PKTINFO)
    };
    let enabled = 1u32.to_ne_bytes();
    // SAFETY: socket 有效，选项缓冲区是长度为四字节的整数。
    if unsafe {
        setsockopt(
            SOCKET(socket.as_raw_socket() as usize),
            level,
            name,
            Some(&enabled),
        )
    } != 0
    {
        return Err(Error::Rpc(RpcFailure::WindowsPktinfoEnable));
    }
    Ok(())
}

fn receive_fn(socket: SOCKET) -> Result<LPFN_WSARECVMSG> {
    let guid = WSAID_WSARECVMSG;
    let mut function: LPFN_WSARECVMSG = None;
    let mut returned = 0;
    // SAFETY: GUID、函数指针及字节计数的缓冲区都在调用期间有效。
    let status = unsafe {
        WSAIoctl(
            socket,
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            Some(std::ptr::from_ref(&guid).cast()),
            size_of_val(&guid) as u32,
            Some(std::ptr::from_mut(&mut function).cast()),
            size_of_val(&function) as u32,
            &mut returned,
            None,
            None,
        )
    };
    if status != 0 || returned as usize != size_of_val(&function) || function.is_none() {
        return Err(Error::Rpc(RpcFailure::WindowsRecvmsgUnavailable));
    }
    Ok(function)
}

fn align(value: usize) -> Option<usize> {
    let alignment = size_of::<usize>();
    value
        .checked_add(alignment - 1)
        .map(|n| n & !(alignment - 1))
}

fn packet_interface(control: &[u8], ipv4: bool) -> Result<u32> {
    let mut offset = 0usize;
    let mut index = None;
    let header_size =
        align(size_of::<CMSGHDR>()).ok_or(Error::Decode(DecodeError::InvalidValue {
            field: "Windows packet information",
            reason: "malformed, truncated, or duplicate control data",
        }))?;
    while control.len().saturating_sub(offset) >= size_of::<CMSGHDR>() {
        // SAFETY: 长度已检查；read_unaligned 不依赖输入缓冲区的对齐。
        let header =
            unsafe { std::ptr::read_unaligned(control.as_ptr().add(offset).cast::<CMSGHDR>()) };
        if header.cmsg_len < header_size || header.cmsg_len > control.len() - offset {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "Windows packet information",
                reason: "malformed, truncated, or duplicate control data",
            }));
        }
        let payload = &control[offset + header_size..offset + header.cmsg_len];
        let current = if ipv4 && header.cmsg_level == IPPROTO_IP.0 && header.cmsg_type == IP_PKTINFO
        {
            if payload.len() < size_of::<IN_PKTINFO>() {
                return Err(Error::Decode(DecodeError::InvalidValue {
                    field: "Windows packet information",
                    reason: "malformed, truncated, or duplicate control data",
                }));
            }
            // SAFETY: payload 长度已检查，使用非对齐读取。
            Some(
                unsafe { std::ptr::read_unaligned(payload.as_ptr().cast::<IN_PKTINFO>()) }
                    .ipi_ifindex,
            )
        } else if !ipv4 && header.cmsg_level == IPPROTO_IPV6.0 && header.cmsg_type == IPV6_PKTINFO {
            if payload.len() < size_of::<IN6_PKTINFO>() {
                return Err(Error::Decode(DecodeError::InvalidValue {
                    field: "Windows packet information",
                    reason: "malformed, truncated, or duplicate control data",
                }));
            }
            // SAFETY: payload 长度已检查，使用非对齐读取。
            Some(
                unsafe { std::ptr::read_unaligned(payload.as_ptr().cast::<IN6_PKTINFO>()) }
                    .ipi6_ifindex,
            )
        } else {
            None
        };
        if let Some(current) = current
            && (current == 0 || index.replace(current).is_some())
        {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "Windows packet information",
                reason: "malformed, truncated, or duplicate control data",
            }));
        }
        let step = align(header.cmsg_len).ok_or(Error::Decode(DecodeError::InvalidValue {
            field: "Windows packet information",
            reason: "malformed, truncated, or duplicate control data",
        }))?;
        offset = offset
            .checked_add(step)
            .ok_or(Error::Decode(DecodeError::InvalidValue {
                field: "Windows packet information",
                reason: "malformed, truncated, or duplicate control data",
            }))?;
        if offset > control.len() {
            break;
        }
    }
    index.ok_or(Error::Decode(DecodeError::InvalidValue {
        field: "Windows packet information",
        reason: "interface index is missing",
    }))
}

fn sender(storage: &SOCKADDR_STORAGE, len: i32) -> Result<SocketAddr> {
    let len = usize::try_from(len).map_err(|_| {
        Error::Decode(DecodeError::InvalidValue {
            field: "Windows receive address",
            reason: "invalid length or address family",
        })
    })?;
    match storage.ss_family {
        AF_INET if len >= size_of::<SOCKADDR_IN>() => {
            // SAFETY: storage 包含完整且对齐的 SOCKADDR_IN。
            let addr = unsafe { &*std::ptr::from_ref(storage).cast::<SOCKADDR_IN>() };
            let ip = unsafe { Ipv4Addr::from(addr.sin_addr.S_un.S_addr.to_ne_bytes()) };
            Ok(SocketAddr::V4(SocketAddrV4::new(
                ip,
                u16::from_be(addr.sin_port),
            )))
        }
        AF_INET6 if len >= size_of::<SOCKADDR_IN6>() => {
            // SAFETY: storage 包含完整且对齐的 SOCKADDR_IN6，联合体按地址族读取。
            let addr = unsafe { &*std::ptr::from_ref(storage).cast::<SOCKADDR_IN6>() };
            let ip = unsafe { Ipv6Addr::from(addr.sin6_addr.u.Byte) };
            let scope = unsafe { addr.Anonymous.sin6_scope_id };
            Ok(SocketAddr::V6(SocketAddrV6::new(
                ip,
                u16::from_be(addr.sin6_port),
                addr.sin6_flowinfo,
                scope,
            )))
        }
        _ => Err(Error::Decode(DecodeError::InvalidValue {
            field: "Windows receive address",
            reason: "invalid length or address family",
        })),
    }
}

pub fn recv(
    socket: &UdpSocket,
    buffer: &mut [u8],
    local: SocketAddr,
    expected_index: u32,
) -> Result<(usize, SocketAddr)> {
    let raw = SOCKET(socket.as_raw_socket() as usize);
    let receive = receive_fn(raw)?.ok_or(Error::Rpc(RpcFailure::WindowsRecvmsgUnavailable))?;
    let mut peer = SOCKADDR_STORAGE::default();
    let mut data = WSABUF {
        len: u32::try_from(buffer.len()).map_err(|_| {
            Error::Decode(DecodeError::InvalidValue {
                field: "Windows receive buffer",
                reason: "length exceeds Winsock limit",
            })
        })?,
        buf: PSTR(buffer.as_mut_ptr()),
    };
    let mut control = [0usize; 16];
    let mut message = WSAMSG {
        name: std::ptr::from_mut(&mut peer).cast::<SOCKADDR>(),
        namelen: size_of::<SOCKADDR_STORAGE>() as i32,
        lpBuffers: &mut data,
        dwBufferCount: 1,
        Control: WSABUF {
            len: size_of_val(&control) as u32,
            buf: PSTR(control.as_mut_ptr().cast()),
        },
        dwFlags: 0,
    };
    let mut received = 0u32;
    // SAFETY: message 中所有缓冲区在同步调用完成前保持有效；不使用 OVERLAPPED。
    let status = unsafe { receive(raw, &mut message, &mut received, std::ptr::null_mut(), None) };
    if status != 0 {
        // SAFETY: 读取当前线程的 Winsock 错误。
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }.0).into());
    }
    if message.dwFlags & (MSG_CTRUNC | MSG_TRUNC) != 0
        || message.Control.len as usize > size_of_val(&control)
        || received as usize > buffer.len()
    {
        return Err(Error::Decode(DecodeError::InvalidValue {
            field: "Windows packet information",
            reason: "malformed, truncated, or duplicate control data",
        }));
    }
    // SAFETY: message.Control.len 已限制在控制缓冲区实际长度内。
    let bytes = unsafe {
        std::slice::from_raw_parts(control.as_ptr().cast::<u8>(), message.Control.len as usize)
    };
    if packet_interface(bytes, local.is_ipv4())? != expected_index {
        return Err(Error::Transport(
            bee_core::TransportError::PolicyDatagramDenied,
        ));
    }
    let remote = sender(&peer, message.namelen)?;
    if remote.is_ipv4() != local.is_ipv4() {
        return Err(Error::Decode(DecodeError::InvalidValue {
            field: "Windows receive address",
            reason: "invalid length or address family",
        }));
    }
    Ok((received as usize, remote))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn packet_info_extracts_interface_index() {
        let mut control = [0usize; 8];
        let offset = align(size_of::<CMSGHDR>()).unwrap();
        let header = CMSGHDR {
            cmsg_len: offset + size_of::<IN_PKTINFO>(),
            cmsg_level: IPPROTO_IP.0,
            cmsg_type: IP_PKTINFO,
        };
        let info = IN_PKTINFO {
            ipi_ifindex: 7,
            ..Default::default()
        };
        // SAFETY: control 有足够空间，使用非对齐写入初始化测试消息。
        unsafe {
            std::ptr::write_unaligned(control.as_mut_ptr().cast::<CMSGHDR>(), header);
            std::ptr::write_unaligned(
                control
                    .as_mut_ptr()
                    .cast::<u8>()
                    .add(offset)
                    .cast::<IN_PKTINFO>(),
                info,
            );
        }
        // SAFETY: 控制缓冲区全量初始化且长度为实际分配大小。
        let bytes =
            unsafe { std::slice::from_raw_parts(control.as_ptr().cast::<u8>(), header.cmsg_len) };
        assert_eq!(packet_interface(bytes, true).unwrap(), 7);
        assert!(packet_interface(bytes, false).is_err());
    }

    #[test]
    fn missing_truncated_and_unknown_control_are_rejected() {
        assert!(packet_interface(&[], true).is_err());
        let header = CMSGHDR {
            cmsg_len: size_of::<CMSGHDR>() - 1,
            cmsg_level: IPPROTO_IP.0,
            cmsg_type: IP_PKTINFO,
        };
        // SAFETY: header 存活期间只读取其实际字节。
        let bytes = unsafe {
            std::slice::from_raw_parts(
                std::ptr::from_ref(&header).cast::<u8>(),
                size_of_val(&header),
            )
        };
        assert!(packet_interface(bytes, true).is_err());
    }
}
