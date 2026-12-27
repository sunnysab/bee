//! 数据包授权与 Guest 运行时共用的跨平台 UDP socket 边界。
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
pub(crate) use socket::{PermitUdpSender, UdpSocketHandle};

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

    /// 反射 Member 实际监听 socket 的发送端；接收仍由 Node 的唯一读取循环负责。
    #[cfg(target_os = "linux")]
    struct SharedUdpInner {
        local: SocketAddr,
        /// 复制自实际 Member 描述符；仅用于发送，不参与接收竞争。
        socket: Mutex<Option<UdpSocket>>,
        /// 原 `runtime::Io` 的生命周期围栏；Member socket 被替换或回收后拒绝继续发送。
        lifetime: std::sync::Weak<()>,
        authority: SharedAuthority,
        accepted: Mutex<BTreeMap<SocketAddr, Instant>>,
    }

    #[cfg(target_os = "linux")]
    enum SharedAuthority {
        Permit(Permit),
        Policy(Arc<dyn bee_core::policy::TransportPolicy>),
    }

    #[derive(Clone)]
    enum SenderInner {
        Owned(Arc<PermitUdpInner>),
        #[cfg(target_os = "linux")]
        Shared(Arc<SharedUdpInner>),
    }

    /// 共享同一授权 UDP socket 的可克隆发送端，不拥有接收循环。
    #[derive(Clone)]
    pub(crate) struct PermitUdpSender {
        inner: SenderInner,
    }

    /// 拥有唯一接收循环的授权 UDP tuple。
    pub(crate) struct PermitUdp {
        inner: Arc<PermitUdpInner>,
    }

    /// 同一物理端口在 Member/Guest 运行时中的统一句柄：拥有者负责唯一接收循环，
    /// 共享者只取得发件端；认证后的会话分发由上层 socket owner 完成。
    pub(crate) enum UdpSocketHandle {
        Owned(PermitUdp),
        Shared(PermitUdpSender),
    }

    impl UdpSocketHandle {
        pub(crate) fn bind(permit: Option<Permit>, local: SocketAddr) -> Result<Self> {
            Ok(Self::Owned(PermitUdp::bind(permit, local)?))
        }

        #[cfg(target_os = "linux")]
        pub(crate) fn bind_device(name: &str, local: SocketAddr) -> Result<Self> {
            use socket2::{Domain, Protocol, Socket, Type};

            let socket = Socket::new(Domain::for_address(local), Type::DGRAM, Some(Protocol::UDP))?;
            if local.is_ipv6() {
                socket.set_only_v6(true)?;
            }
            // 先限制设备再监听；地址由内核随网卡变化选择，不能回退到其他网卡。
            socket.bind_device(Some(name.as_bytes()))?;
            socket.bind(&local.into())?;
            Ok(Self::Owned(PermitUdp::from_socket(None, socket.into())?))
        }

        pub(crate) fn shared(sender: PermitUdpSender) -> Self {
            Self::Shared(sender)
        }

        pub(crate) fn local_addr(&self) -> SocketAddr {
            match self {
                Self::Owned(socket) => socket.local_addr(),
                Self::Shared(sender) => sender.local_addr(),
            }
        }

        pub(crate) fn sender(&self) -> PermitUdpSender {
            match self {
                Self::Owned(socket) => socket.sender(),
                Self::Shared(sender) => sender.clone(),
            }
        }

        pub(crate) fn send_to(&self, peer: Option<NodeId>, remote: SocketAddr, bytes: &[u8]) -> Result<usize> {
            match self {
                Self::Owned(socket) => socket.send_to(peer, remote, bytes),
                Self::Shared(sender) => sender.send_to(peer, remote, bytes),
            }
        }

        pub(crate) fn recv_from(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr)> {
            match self {
                Self::Owned(socket) => socket.recv_from(buffer),
                Self::Shared(_) => Err(Error::Invalid("UDP_SOCKET_SHARED")),
            }
        }

        pub(crate) fn is_shared(&self) -> bool {
            matches!(self, Self::Shared(_))
        }

        pub(crate) fn record_accepted(&self, remote: SocketAddr) {
            match self {
                Self::Owned(socket) => socket.sender().record_accepted(remote),
                Self::Shared(sender) => sender.record_accepted(remote),
            }
        }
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
        #[cfg(target_os = "linux")]
        pub(crate) fn shared(
            socket: &crate::runtime::Io<UdpSocket>,
            permit: Option<Permit>,
            policy: Arc<dyn bee_core::policy::TransportPolicy>,
            local: SocketAddr,
        ) -> Result<Self> {
            let cloned = socket.try_clone()?;
            cloned.set_nonblocking(true)?;
            if cloned.local_addr()? != local {
                return Err(Error::Invalid("NATIVE_SOCKET_TUPLE"));
            }
            let authority = match permit {
                Some(permit) => {
                    platform::check_socket(&permit, &cloned)?;
                    SharedAuthority::Permit(permit)
                }
                None => {
                    policy.check_alive()?;
                    policy.check_bind(bee_core::native::Protocol::Udp, local)?;
                    SharedAuthority::Policy(policy)
                }
            };
            Ok(Self {
                inner: SenderInner::Shared(Arc::new(SharedUdpInner {
                    local,
                    socket: Mutex::new(Some(cloned)),
                    lifetime: socket.lifetime(),
                    authority,
                    accepted: Mutex::new(BTreeMap::new()),
                })),
            })
        }

        pub(crate) fn local_addr(&self) -> SocketAddr {
            match &self.inner {
                SenderInner::Owned(inner) => inner.local,
                #[cfg(target_os = "linux")]
                SenderInner::Shared(inner) => inner.local,
            }
        }

        /// 校验候选对端地址后再将其安装为会话对端。
        pub(crate) fn check_remote(&self, remote: SocketAddr) -> Result<()> {
            match &self.inner {
                SenderInner::Owned(inner) => {
                    let Some(permit) = &inner.permit else {
                        return Ok(());
                    };
                    inner.check()?;
                    platform::check_remote(permit, remote).map_err(|_| Error::Rpc(RpcFailure::PermissionDenied))
                }
                #[cfg(target_os = "linux")]
                SenderInner::Shared(inner) => match &inner.authority {
                    SharedAuthority::Permit(permit) => {
                        let guard = inner
                            .socket
                            .lock()
                            .map_err(|_| Error::Invalid("NATIVE_SOCKET_POISONED"))?;
                        if inner.lifetime.upgrade().is_none() {
                            return Err(Error::Invalid("NO_SOCKET"));
                        }
                        let socket = guard.as_ref().ok_or(Error::Invalid("NO_SOCKET"))?;
                        platform::check_socket(permit, socket)?;
                        platform::check_remote(permit, remote).map_err(|_| Error::Rpc(RpcFailure::PermissionDenied))
                    }
                    SharedAuthority::Policy(_) => Ok(()),
                },
            }
        }

        pub(crate) fn send_to(&self, peer: Option<NodeId>, remote: SocketAddr, bytes: &[u8]) -> Result<usize> {
            match &self.inner {
                SenderInner::Owned(inner) => {
                    if let Some(permit) = &inner.permit {
                        inner.check()?;
                        let allowed = platform::allowed(permit, peer, remote);
                        let accepted = peer.is_none()
                            && inner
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
                    Ok(inner.socket.send_to(bytes, remote)?)
                }
                #[cfg(target_os = "linux")]
                SenderInner::Shared(inner) => {
                    if peer.is_some() {
                        return Err(Error::Invalid("NATIVE_PEER_REQUIRED"));
                    }
                    let mut guard = inner
                        .socket
                        .lock()
                        .map_err(|_| Error::Invalid("NATIVE_SOCKET_POISONED"))?;
                    if inner.lifetime.upgrade().is_none() || guard.is_none() {
                        guard.take();
                        return Err(Error::Invalid("NO_SOCKET"));
                    }
                    let socket = guard.as_ref().expect("checked shared socket");
                    match &inner.authority {
                        SharedAuthority::Permit(permit) => {
                            platform::check_socket(permit, socket)?;
                            let allowed = platform::allowed(permit, None, remote);
                            let accepted = inner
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
                        SharedAuthority::Policy(policy) => {
                            policy.check_alive()?;
                            if policy.check_endpoint(bee_core::native::Protocol::Udp, remote).is_err() {
                                return Err(Error::Rpc(RpcFailure::PermissionDenied));
                            }
                            policy.charge_datagram(bytes.len())?;
                        }
                    }
                    Ok(socket.send_to(bytes, remote)?)
                }
            }
        }

        /// 记录由共享 Member socket 接受的实际来源，供既有回包窗口使用。
        pub(crate) fn record_accepted(&self, remote: SocketAddr) {
            match &self.inner {
                SenderInner::Owned(inner) => record_remote(&inner.accepted, remote),
                #[cfg(target_os = "linux")]
                SenderInner::Shared(inner) => {
                    if matches!(&inner.authority, SharedAuthority::Permit(_)) {
                        record_remote(&inner.accepted, remote);
                    }
                }
            }
        }
    }

    fn record_remote(accepted: &Mutex<BTreeMap<SocketAddr, Instant>>, remote: SocketAddr) {
        let now = Instant::now();
        let mut accepted = match accepted.lock() {
            Ok(accepted) => accepted,
            Err(_) => return,
        };
        accepted.retain(|_, deadline| *deadline > now);
        if accepted.contains_key(&remote) || accepted.len() < MAX_ACCEPTED_REMOTES {
            accepted.insert(remote, now + ACCEPTED_REPLY_TTL);
        }
    }

    impl PermitUdp {
        /// 精确绑定一个 UDP tuple；有 permit 时只能绑定已声明的 listener。
        pub(crate) fn bind(permit: Option<Permit>, local: SocketAddr) -> Result<Self> {
            let socket = match &permit {
                Some(permit) => {
                    if local.port() == 0 {
                        return Err(Error::Invalid("NATIVE_UDP_PORT_ZERO"));
                    }
                    permit.check()?;
                    platform::bind(permit, local)?
                }
                None => UdpSocket::bind(local)?,
            };
            Self::from_socket(permit, socket)
        }

        fn from_socket(permit: Option<Permit>, socket: UdpSocket) -> Result<Self> {
            socket.set_nonblocking(true)?;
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
                inner: SenderInner::Owned(Arc::clone(&self.inner)),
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
