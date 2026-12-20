//! 节点授权检查与通用套接字就绪通知之间的错误转换。
#[cfg(windows)]
pub mod win_net;

use std::{io, net::UdpSocket};

/// 只有实际 I/O 返回 WouldBlock 才清除就绪状态，保留策略与授权错误。
pub fn try_udp<R>(
    socket: &bee_io::Io<UdpSocket>,
    interest: tokio::io::Interest,
    operation: impl FnOnce(&UdpSocket) -> bee_core::Result<R>,
) -> bee_core::Result<R> {
    socket.try_io(interest, |inner| match operation(inner) {
        Err(bee_core::Error::Io(error)) if error.kind() == io::ErrorKind::WouldBlock => Err(error),
        result => Ok(result),
    })?
}
