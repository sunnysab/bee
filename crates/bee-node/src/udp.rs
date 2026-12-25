//! L3 与 Guest 运行时共用的跨平台 UDP socket 边界。
//!
//! 发送、接收、已接受来源回包窗口和授权拒绝语义只在 `PermitUdp` 中实现一次；Linux 与
//! Windows 只提供各自的 permit 检查、绑定和计费差异。未支持平台不编译本模块，也不伪造
//! 任何 permit 类型。

#[cfg(any(target_os = "linux", windows))]
mod platform {
    pub(super) type Permit = crate::permit::HostPermit;

    use bee_core::{NodeId, Result};
    use std::net::{SocketAddr, UdpSocket};

    #[cfg(target_os = "linux")]
    mod imp {
        use super::*;
        use bee_core::native::Protocol;

        pub(in crate::udp) fn check_socket(permit: &Permit, socket: &UdpSocket) -> Result<()> {
            crate::native::check_udp_socket(permit, socket).map(|_| ())
        }

        pub(in crate::udp) fn bind(permit: &Permit, local: SocketAddr) -> Result<UdpSocket> {
            crate::native::bind_udp(permit, local)
        }

        pub(in crate::udp) fn check_remote(permit: &Permit, remote: SocketAddr) -> Result<()> {
            permit.core().check_endpoint(Protocol::Udp, remote)
        }

        pub(in crate::udp) fn allowed(permit: &Permit, peer: Option<NodeId>, remote: SocketAddr) -> bool {
            match peer {
                Some(peer) => permit.core().check_peer(Protocol::Udp, peer, remote).is_ok(),
                None => permit.core().check_endpoint(Protocol::Udp, remote).is_ok(),
            }
        }

        pub(in crate::udp) fn check_accept(permit: &Permit, local: SocketAddr, remote: SocketAddr) -> Result<()> {
            permit.core().check_accept(Protocol::Udp, local, remote).map(|_| ())
        }

        pub(in crate::udp) fn charge_datagram(permit: &Permit, amount: usize) -> Result<()> {
            permit.core().charge_datagram(amount)
        }

        pub(in crate::udp) fn charge_bytes(permit: &Permit, amount: usize) -> Result<()> {
            permit.core().charge_bytes(amount)
        }
    }

    #[cfg(windows)]
    mod imp {
        use super::*;
        use bee_core::native::Protocol;

        pub(in crate::udp) fn check_socket(permit: &Permit, _socket: &UdpSocket) -> Result<()> {
            permit.check()
        }

        pub(in crate::udp) fn bind(permit: &Permit, local: SocketAddr) -> Result<UdpSocket> {
            permit.bind_udp(local).map(|(socket, _)| socket)
        }

        pub(in crate::udp) fn check_remote(permit: &Permit, remote: SocketAddr) -> Result<()> {
            permit.policy().check_endpoint(Protocol::Udp, remote)
        }

        pub(in crate::udp) fn allowed(permit: &Permit, peer: Option<NodeId>, remote: SocketAddr) -> bool {
            let policy = permit.policy();
            match peer {
                Some(peer) => policy.check_peer(Protocol::Udp, peer, remote).is_ok(),
                None => policy.check_endpoint(Protocol::Udp, remote).is_ok(),
            }
        }

        pub(in crate::udp) fn check_accept(permit: &Permit, local: SocketAddr, remote: SocketAddr) -> Result<()> {
            let policy = permit.policy();
            policy
                .check_accept(Protocol::Udp, local, remote)
                .and_then(|_| policy.check_endpoint(Protocol::Udp, remote))
        }

        pub(in crate::udp) fn charge_datagram(permit: &Permit, amount: usize) -> Result<()> {
            permit.policy().charge_datagram(amount)
        }

        pub(in crate::udp) fn charge_bytes(permit: &Permit, amount: usize) -> Result<()> {
            permit.policy().charge_bytes(amount)
        }
    }

    pub(in crate::udp) use imp::*;
}

#[cfg(any(target_os = "linux", windows))]
pub(crate) use socket::{PermitUdp, PermitUdpSender};

#[cfg(any(target_os = "linux", windows))]
mod socket {
    use super::platform::{self, Permit};
    use bee_core::{Error, NodeId, Result, RpcFailure};
    use std::{
        collections::BTreeMap,
        net::{SocketAddr, UdpSocket},
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    const MAX_ACCEPTED_REMOTES: usize = 256;
    const ACCEPTED_REPLY_TTL: Duration = Duration::from_secs(30);

    struct PermitUdpInner {
        permit: Option<Permit>,
        socket: UdpSocket,
        local: SocketAddr,
        /// 已接受来源及其回包窗口；只允许对刚收到报文的来源回包。
        accepted: Mutex<BTreeMap<SocketAddr, Instant>>,
    }

    /// 共享同一授权 UDP socket 的可克隆发送端，不拥有接收循环。
    #[derive(Clone)]
    pub(crate) struct PermitUdpSender {
        inner: Arc<PermitUdpInner>,
    }

    /// 拥有唯一接收循环的授权 UDP tuple。
    pub(crate) struct PermitUdp {
        inner: Arc<PermitUdpInner>,
    }

    impl PermitUdpInner {
        fn check(&self) -> Result<()> {
            if let Some(permit) = &self.permit {
                platform::check_socket(permit, &self.socket)?;
            }
            Ok(())
        }
    }

    impl PermitUdpSender {
        pub(crate) fn local_addr(&self) -> SocketAddr {
            self.inner.local
        }

        /// 校验候选对端地址后再将其安装为会话对端。
        pub(crate) fn check_remote(&self, remote: SocketAddr) -> Result<()> {
            let Some(permit) = &self.inner.permit else {
                return Ok(());
            };
            self.inner.check()?;
            platform::check_remote(permit, remote).map_err(|_| Error::Rpc(RpcFailure::PermissionDenied))
        }

        pub(crate) fn send_to(&self, peer: Option<NodeId>, remote: SocketAddr, bytes: &[u8]) -> Result<usize> {
            if let Some(permit) = &self.inner.permit {
                self.inner.check()?;
                let allowed = platform::allowed(permit, peer, remote);
                let accepted = peer.is_none()
                    && self
                        .inner
                        .accepted
                        .lock()
                        .map_err(|_| Error::Invalid("NATIVE_ACCEPTED_POISONED"))?
                        .get(&remote)
                        .is_some_and(|deadline| *deadline > Instant::now());
                if !allowed && !accepted {
                    return Err(Error::Rpc(RpcFailure::PermissionDenied));
                }
                platform::charge_datagram(permit, bytes.len())?;
            }
            Ok(self.inner.socket.send_to(bytes, remote)?)
        }
    }

    impl PermitUdp {
        pub(crate) fn from_socket(socket: UdpSocket, permit: Option<Permit>) -> Result<Self> {
            socket.set_nonblocking(true)?;
            if let Some(permit) = &permit {
                platform::check_socket(permit, &socket)?;
            }
            let local = socket.local_addr()?;
            Ok(Self {
                inner: Arc::new(PermitUdpInner {
                    permit,
                    socket,
                    local,
                    accepted: Mutex::new(BTreeMap::new()),
                }),
            })
        }

        /// 精确绑定一个 UDP tuple；有 permit 时只能绑定已声明的 listener。
        pub(crate) fn bind(permit: Option<Permit>, local: SocketAddr) -> Result<Self> {
            let socket = match &permit {
                Some(permit) => {
                    if local.port() == 0 {
                        return Err(Error::Invalid("NATIVE_UDP_PORT_ZERO"));
                    }
                    permit.check()?;
                    let socket = platform::bind(permit, local)?;
                    socket.set_nonblocking(true)?;
                    socket
                }
                None => {
                    let socket = UdpSocket::bind(local)?;
                    socket.set_nonblocking(true)?;
                    socket
                }
            };
            let local = socket.local_addr()?;
            Ok(Self {
                inner: Arc::new(PermitUdpInner {
                    permit,
                    socket,
                    local,
                    accepted: Mutex::new(BTreeMap::new()),
                }),
            })
        }

        pub(crate) fn sender(&self) -> PermitUdpSender {
            PermitUdpSender {
                inner: Arc::clone(&self.inner),
            }
        }

        pub(crate) fn local_addr(&self) -> SocketAddr {
            self.inner.local
        }

        pub(crate) fn send_to(&self, peer: Option<NodeId>, remote: SocketAddr, bytes: &[u8]) -> Result<usize> {
            self.sender().send_to(peer, remote, bytes)
        }

        /// 接收一报前重新校验 permit、本机 listener 与来源；被拒绝的来源不会返回给调用方。
        pub(crate) fn recv_from(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr)> {
            self.inner.check()?;
            let (length, remote) = self.inner.socket.recv_from(buffer)?;
            if let Some(permit) = &self.inner.permit {
                if let Err(error) = platform::check_accept(permit, self.inner.local, remote) {
                    let _ = platform::charge_bytes(permit, length);
                    return Err(error);
                }
                let mut accepted = self
                    .inner
                    .accepted
                    .lock()
                    .map_err(|_| Error::Invalid("NATIVE_ACCEPTED_POISONED"))?;
                let now = Instant::now();
                accepted.retain(|_, deadline| *deadline > now);
                if accepted.contains_key(&remote) || accepted.len() < MAX_ACCEPTED_REMOTES {
                    accepted.insert(remote, now + ACCEPTED_REPLY_TTL);
                }
            }
            Ok((length, remote))
        }
    }
}
