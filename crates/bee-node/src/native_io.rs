use super::*;
#[cfg(windows)]
use bee_core::RpcFailure;

#[cfg(target_os = "linux")]
pub(super) const UDP_BATCH: usize = native::UDP_BATCH;
#[cfg(not(target_os = "linux"))]
pub(super) const UDP_BATCH: usize = 1;

pub(crate) fn is_message_too_large(error: &std::io::Error) -> bool {
    #[cfg(windows)]
    let code = windows::Win32::Networking::WinSock::WSAEMSGSIZE.0;
    #[cfg(not(windows))]
    let code = libc::EMSGSIZE;
    error.raw_os_error() == Some(code)
}

/// 只有已加密并添加 HopTag 的发送方，或已验证入口 HopAuth 的中继，才能声明免计。
#[derive(Clone, Copy)]
pub(crate) enum UdpPayload<'a> {
    Metered(&'a [u8]),
    AuthenticatedData(&'a [u8]),
}

impl<'a> UdpPayload<'a> {
    pub(crate) fn bytes(self) -> &'a [u8] {
        match self {
            Self::Metered(bytes) | Self::AuthenticatedData(bytes) => bytes,
        }
    }

    pub(crate) fn charge(self, policy: &dyn TransportPolicy) -> Result<()> {
        match self {
            Self::AuthenticatedData(bytes) if matches!(classify(bytes), FrameKind::Data | FrameKind::Multicast) => {
                Ok(())
            }
            _ => policy.charge_datagram(self.bytes().len()),
        }
    }
}

/// 一个内核消息可能包含多个逻辑数据报。零长 UDP 也占一个接收名额。
#[derive(Clone, Copy)]
pub(crate) struct UdpMessage {
    pub(crate) length: usize,
    pub(crate) segment: usize,
    pub(crate) remote: SocketAddr,
}

impl UdpMessage {
    pub(crate) fn single(length: usize, remote: SocketAddr) -> Self {
        Self {
            length,
            segment: length.max(1),
            remote,
        }
    }

    pub(crate) fn count(self) -> usize {
        self.length.div_ceil(self.segment).max(1)
    }

    /// 保留前 budget 段，返回剩余段的描述。空数据报也必须按到达顺序交付。
    #[cfg(target_os = "linux")]
    fn split_tail(&mut self, budget: usize) -> Option<Self> {
        if self.count() <= budget {
            return None;
        }
        let length = budget * self.segment;
        let tail = Self {
            length: self.length - length,
            ..*self
        };
        self.length = length;
        Some(tail)
    }
}

#[cfg(target_os = "linux")]
struct GroSocket {
    generation: u64,
    enabled: bool,
    // 最多保留上一次 recvmmsg 超出轮次预算的部分，排空前不再读内核。
    pending: VecDeque<(Option<UdpMessage>, Vec<u8>)>,
    segments_per_message: usize,
}

#[cfg(target_os = "linux")]
impl GroSocket {
    fn receive(
        &mut self,
        socket: &runtime::Io<UdpSocket>,
        buffers: &mut [[u8; 65536]],
        received: &mut [Option<UdpMessage>],
        mut budget: usize,
    ) -> Result<usize> {
        if !self.pending.is_empty() {
            let mut count = 0;
            for (buffer, slot) in buffers.iter_mut().zip(received) {
                if budget == 0 {
                    break;
                }
                let Some((message, bytes)) = self.pending.front_mut() else {
                    break;
                };
                *slot = *message;
                let tail = slot.as_mut().and_then(|m| m.split_tail(budget));
                let length = slot.map_or(0, |m| m.length);
                let offset = bytes.len() - message.map_or(0, |m| m.length);
                buffer[..length].copy_from_slice(&bytes[offset..offset + length]);
                budget -= slot.map_or(1, UdpMessage::count);
                if tail.is_some() {
                    *message = tail;
                } else {
                    self.pending.pop_front();
                }
                count += 1;
            }
            return Ok(count);
        }
        // 按上一批的聚合度限制预读。估计偏低时仅复制跨轮次尾部，偏高时继续非阻塞读取。
        let limit = buffers.len().min(budget.div_ceil(self.segments_per_message));
        let n = socket.try_io(tokio::io::Interest::READABLE, |raw| {
            native::recv_batch(raw, &mut buffers[..limit], received)
        })?;
        let mut accepted = 0;
        let mut total = 0;
        for (slot, buffer) in received[..n].iter_mut().zip(buffers) {
            let segments = slot.map_or(1, UdpMessage::count);
            total += segments;
            if budget == 0 {
                let length = slot.map_or(0, |m| m.length);
                self.pending.push_back((*slot, buffer[..length].to_vec()));
                continue;
            }
            if let Some(tail) = slot.as_mut().and_then(|m| m.split_tail(budget)) {
                let start = budget * tail.segment;
                self.pending
                    .push_back((Some(tail), buffer[start..start + tail.length].to_vec()));
            }
            accepted += 1;
            budget = budget.saturating_sub(segments);
        }
        if n != 0 {
            self.segments_per_message = total.div_ceil(n);
        }
        Ok(accepted)
    }
}

/// The capability and policy behind this Node's transport I/O. Transaction depth and
/// cross-component retirement remain owned by `Node`.
///
/// `native` 在 Linux 上是 permit 句柄，在 Android 上是 `Option<Infallible>`：没有声明
/// 就没有受它管辖的 socket，所有 permit 分支在 Android 上编译期即不存在。
pub(super) struct NativeIo {
    pub(super) native: Option<HostPermit>,
    policy: Arc<dyn TransportPolicy>,
    #[cfg(target_os = "linux")]
    gro: BTreeMap<usize, GroSocket>,
    #[cfg(target_os = "linux")]
    pub(super) gro_opt_in: bool,
    #[cfg(target_os = "windows")]
    direct_interfaces: Vec<Option<(Option<permit::interface::Interface>, u64)>>,
    #[cfg(target_os = "windows")]
    direct_pending: BTreeSet<u64>,
    #[cfg(windows)]
    host_tunnel_index: Option<u32>,
    #[cfg(target_os = "linux")]
    pub(super) host_guard: Option<bee_platform::host::guard::Guard>,
}

impl NativeIo {
    pub(super) fn new(native: Option<HostPermit>, policy: Arc<dyn TransportPolicy>) -> Self {
        Self {
            native,
            policy,
            #[cfg(target_os = "linux")]
            gro: BTreeMap::new(),
            #[cfg(target_os = "linux")]
            gro_opt_in: false,
            #[cfg(target_os = "windows")]
            direct_interfaces: Vec::new(),
            #[cfg(target_os = "windows")]
            direct_pending: BTreeSet::new(),
            #[cfg(windows)]
            host_tunnel_index: None,
            #[cfg(target_os = "linux")]
            host_guard: None,
        }
    }

    #[cfg(target_os = "windows")]
    pub(super) fn set_direct_interfaces(
        &mut self,
        interfaces: Vec<(Option<permit::interface::Interface>, u64)>,
        pending: BTreeSet<u64>,
    ) {
        self.direct_interfaces = interfaces.into_iter().map(Some).collect();
        self.direct_pending = pending;
    }

    #[cfg(windows)]
    pub(crate) fn protect_windows_host(&mut self, index: u32) -> Result<()> {
        for (interface, generation) in self.direct_interfaces.iter().flatten() {
            if !self.direct_pending.contains(generation)
                && interface.as_ref().is_none_or(|interface| interface.index() == index)
            {
                return Err(Error::Invalid("WINDOWS_HOST_UNDERLAY_REQUIRED"));
            }
        }
        self.host_tunnel_index = Some(index);
        Ok(())
    }

    #[cfg(all(test, target_os = "windows"))]
    pub(super) fn replace_direct_interface(
        &mut self,
        sockets: &super::neighbor_transports::UdpSockets,
        index: usize,
        interface: Option<permit::interface::Interface>,
        generation: u64,
        pending: bool,
    ) -> Result<()> {
        let socket = sockets
            .get(index)
            .ok_or(Error::Rpc(RpcFailure::WindowsSocketUnauthorized))?;
        if socket.generation() != generation {
            return Err(Error::Rpc(RpcFailure::WindowsSocketUnauthorized));
        }
        if self.direct_interfaces.len() <= index {
            self.direct_interfaces.resize_with(index + 1, || None);
        }
        if let Some((_, old)) = self.direct_interfaces[index].take() {
            self.direct_pending.remove(&old);
        }
        if pending {
            self.direct_pending.insert(generation);
        }
        self.direct_interfaces[index] = Some((interface, generation));
        Ok(())
    }

    #[cfg(target_os = "windows")]
    pub(super) fn ensure_windows_underlay(&self, interface: Option<&permit::interface::Interface>) -> Result<()> {
        if let Some(tunnel) = self.host_tunnel_index
            && interface.is_none_or(|interface| interface.index() == tunnel)
        {
            return Err(Error::Invalid("WINDOWS_HOST_UNDERLAY_REQUIRED"));
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    pub(super) fn install_direct_interface(
        &mut self,
        sockets: &super::neighbor_transports::UdpSockets,
        index: usize,
        interface: Option<permit::interface::Interface>,
        generation: u64,
        pending: bool,
    ) -> Result<()> {
        let socket = sockets
            .get(index)
            .ok_or(Error::Rpc(RpcFailure::WindowsSocketUnauthorized))?;
        if socket.generation() != generation {
            return Err(Error::Rpc(RpcFailure::WindowsSocketUnauthorized));
        }
        if self.direct_interfaces.len() <= index {
            self.direct_interfaces.resize_with(index + 1, || None);
        }
        if self.direct_interfaces[index].is_some() {
            return Err(Error::Rpc(RpcFailure::WindowsSocketUnauthorized));
        }
        if pending {
            self.direct_pending.insert(generation);
        }
        self.direct_interfaces[index] = Some((interface, generation));
        Ok(())
    }

    #[cfg(target_os = "windows")]
    pub(super) fn retire_direct_interface(&mut self, index: usize) {
        if let Some((_, generation)) = self.direct_interfaces.get_mut(index).and_then(Option::take) {
            self.direct_pending.remove(&generation);
        }
    }

    #[cfg(target_os = "windows")]
    fn check_direct_socket(
        &self,
        socket: &runtime::Io<UdpSocket>,
        outbound: bool,
    ) -> Result<Option<permit::interface::SnapshotLease>> {
        let local = socket.local_addr()?;
        if self.direct_pending.contains(&socket.generation()) {
            return Err(permit::interface::snapshot_pending());
        }
        let index = if outbound {
            self.policy
                .check_outbound_source(bee_core::native::Protocol::Udp, local)?
        } else {
            self.policy.check_bind(bee_core::native::Protocol::Udp, local)?
        };
        let (interface, _) = self
            .direct_interfaces
            .iter()
            .flatten()
            .find(|(_, generation)| *generation == socket.generation())
            .ok_or(Error::Rpc(RpcFailure::WindowsSocketUnauthorized))?;
        if let Some(tunnel) = self.host_tunnel_index
            && interface.as_ref().is_none_or(|interface| interface.index() == tunnel)
        {
            return Err(Error::Invalid("WINDOWS_HOST_UNDERLAY_REQUIRED"));
        }
        match interface {
            Some(interface) => {
                if index != 0 && index != interface.index() {
                    return Err(Error::Rpc(RpcFailure::WindowsInterfaceDenied));
                }
                let lease = permit::interface::snapshot()?;
                interface.check(socket, &lease, &*self.policy)?;
                lease.ensure_fresh()?;
                Ok(Some(lease))
            }
            None if index == 0 => Ok(None),
            None => Err(Error::Rpc(RpcFailure::WindowsInterfaceDenied)),
        }
    }

    /// 暴露监听必须沿用当前传输策略、已核验的物理网卡和当前 UDP 绑定代次。
    #[cfg(windows)]
    pub(crate) fn exposure_permit(&self, socket: &runtime::Io<UdpSocket>) -> Result<HostPermit> {
        if let Some(permit) = &self.native {
            permit.check_socket(socket)?;
            return Ok(permit.clone());
        }
        self.check_direct_socket(socket, false)?;
        let (interface, generation) = self
            .direct_interfaces
            .iter()
            .flatten()
            .find(|(_, generation)| *generation == socket.generation())
            .ok_or(Error::Rpc(RpcFailure::WindowsSocketUnauthorized))?;
        let interface = interface
            .clone()
            .ok_or(Error::Rpc(RpcFailure::WindowsInterfaceDenied))?;
        Ok(HostPermit::new(self.policy.clone())?.with_interfaces(vec![(interface, *generation)]))
    }

    #[cfg(target_os = "windows")]
    pub(crate) fn direct_interface_tracked(&self, socket: &runtime::Io<UdpSocket>) -> bool {
        self.direct_interfaces
            .iter()
            .flatten()
            .any(|(interface, generation)| interface.is_some() && *generation == socket.generation())
    }

    #[cfg(test)]
    pub(super) fn replace_direct_policy(
        &mut self,
        sockets: &super::neighbor_transports::UdpSockets,
        policy: Arc<dyn TransportPolicy>,
    ) -> Result<()> {
        if self.native.is_some() {
            return Err(Error::Invalid("NATIVE_SOCKET_UNAUTHORIZED"));
        }
        policy.check_alive()?;
        for socket in sockets {
            policy.check_bind(bee_core::native::Protocol::Udp, socket.local_addr()?)?;
        }
        #[cfg(target_os = "windows")]
        {
            let adapters = if self
                .direct_interfaces
                .iter()
                .flatten()
                .any(|(interface, _)| interface.is_some())
            {
                Some(permit::interface::snapshot()?)
            } else {
                None
            };
            for (index, socket) in sockets.slots() {
                let Some((interface, generation)) = self.direct_interfaces.get(index).and_then(Option::as_ref) else {
                    return Err(Error::Rpc(RpcFailure::WindowsSocketUnauthorized));
                };
                if *generation != socket.generation() {
                    return Err(Error::Rpc(RpcFailure::WindowsSocketUnauthorized));
                }
                let index = policy.check_outbound_source(bee_core::native::Protocol::Udp, socket.local_addr()?)?;
                if let Some(interface) = interface {
                    if index != 0 && index != interface.index() {
                        return Err(Error::Rpc(RpcFailure::WindowsInterfaceDenied));
                    }
                    if let Some(adapters) = &adapters {
                        interface.check(socket, adapters, &*policy)?;
                    }
                } else if index != 0 {
                    return Err(Error::Rpc(RpcFailure::WindowsInterfaceDenied));
                }
            }
        }
        self.policy = policy;
        Ok(())
    }

    #[cfg(target_os = "windows")]
    pub(super) fn poll_interface_ready(&self, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        if self.native.is_some()
            || !self.direct_pending.is_empty()
            || self
                .direct_interfaces
                .iter()
                .flatten()
                .any(|(interface, _)| interface.is_some())
        {
            permit::interface::poll_snapshot(cx)
        } else {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[cfg(target_os = "windows")]
    pub(super) fn upgrade_direct_interfaces(&mut self, transports: &mut NeighborTransports) -> Result<()> {
        if self.native.is_some() || self.direct_pending.is_empty() {
            return Ok(());
        }
        for (index, socket) in transports.sockets.slots() {
            let generation = socket.generation();
            if !self.direct_pending.contains(&generation) {
                continue;
            }
            let Some((_, expected)) = self.direct_interfaces.get(index).and_then(Option::as_ref) else {
                return Err(Error::Rpc(RpcFailure::WindowsSocketUnauthorized));
            };
            if *expected != generation {
                return Err(Error::Rpc(RpcFailure::WindowsSocketUnauthorized));
            }
            let (interface, pending) = permit::interface::Interface::try_bind_direct(socket, &*self.policy)?;
            if pending {
                return Err(permit::interface::snapshot_pending());
            }
            if let Some(tunnel) = self.host_tunnel_index
                && interface.as_ref().is_none_or(|interface| interface.index() == tunnel)
            {
                return Err(Error::Invalid("WINDOWS_HOST_UNDERLAY_REQUIRED"));
            }
            let ready = if interface.is_some() {
                neighbor_transports::configure_windows_udp(socket)?
            } else {
                false
            };
            transports.pmtu_socket_ready[index] = ready.then_some(generation);
            if let Some(entry) = self.direct_interfaces.get_mut(index).and_then(Option::as_mut) {
                entry.0 = interface;
            }
            self.direct_pending.remove(&generation);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(super) fn policy_arc(&self) -> Arc<dyn TransportPolicy> {
        Arc::clone(&self.policy)
    }

    pub(super) fn transport_policy(&self) -> &dyn TransportPolicy {
        #[cfg(target_os = "linux")]
        if let Some(permit) = &self.native {
            return permit;
        }
        &*self.policy
    }

    pub(super) fn policy_name(&self) -> &'static str {
        #[cfg(target_os = "linux")]
        if self.native.is_some() {
            return "file";
        }
        "direct"
    }

    /// Probe authority without retiring Node-owned state; the outer transaction decides when
    /// to stop mapping and discard transport metadata.
    pub(super) fn check_alive(&self) -> Result<()> {
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        if let Some(permit) = &self.native {
            return permit.check();
        }
        self.transport_policy().check_alive()
    }

    pub(super) fn close(&self) {
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        if let Some(permit) = &self.native {
            permit.close();
        }
    }

    pub(super) fn check_sockets(&self, transports: &NeighborTransports) -> Result<()> {
        // 只有 permit 管辖的 socket 需要按声明复核；Android 没有声明，socket 就是它自己。
        #[cfg(target_os = "linux")]
        if let Some(permit) = &self.native {
            transports
                .sockets
                .iter()
                .try_for_each(|socket| native::check_udp_socket(permit, socket).map(|_| ()))?;
        }
        #[cfg(target_os = "windows")]
        if let Some(permit) = &self.native {
            for socket in &transports.sockets {
                permit.check_socket(socket)?;
            }
        } else {
            let needs_snapshot = transports
                .sockets
                .iter()
                .any(|socket| self.direct_interface_tracked(socket));
            let adapters = if needs_snapshot {
                Some(permit::interface::snapshot()?)
            } else {
                None
            };
            for (index, socket) in transports.sockets.slots() {
                let Some((interface, generation)) = self.direct_interfaces.get(index).and_then(Option::as_ref) else {
                    return Err(Error::Rpc(RpcFailure::WindowsSocketUnauthorized));
                };
                if *generation != socket.generation() {
                    return Err(Error::Rpc(RpcFailure::WindowsSocketUnauthorized));
                }
                self.policy
                    .check_bind(bee_core::native::Protocol::Udp, socket.local_addr()?)?;
                if let Some(interface) = interface
                    && let Some(adapters) = &adapters
                {
                    interface.check(socket, adapters, &*self.policy)?;
                }
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        let _ = transports;
        Ok(())
    }

    /// An established identity may only use an endpoint allowed by this transport policy.
    pub(super) fn peer_address_permitted(&self, peer: NodeId, address: SocketAddr) -> bool {
        self.transport_policy()
            .check_peer(bee_core::native::Protocol::Udp, peer, address)
            .is_ok()
    }

    #[cfg(any(
        all(target_os = "linux", feature = "connectivity"),
        all(windows, any(feature = "connectivity-dht", feature = "connectivity-mapping"))
    ))]
    pub(super) fn discovered_peer_address_permitted(&self, peer: NodeId, address: SocketAddr) -> bool {
        #[cfg(target_os = "linux")]
        if let Some(permit) = &self.native {
            // An isolated DHT role only admits explicitly declared peers.
            if permit.core().isolated_dht_role() {
                return address.is_ipv4()
                    && permit
                        .core()
                        .check_peer(bee_core::native::Protocol::Udp, peer, address)
                        .is_ok();
            }
            return permit.core().discovery_peers()
                && permit
                    .core()
                    .check_discovery_peer(bee_core::native::Protocol::Udp, peer, address)
                    .is_ok();
        }
        self.peer_address_permitted(peer, address)
    }

    pub(super) fn send_udp_checked(
        &self,
        socket: &runtime::Io<UdpSocket>,
        peer: Option<NodeId>,
        address: SocketAddr,
        payload: UdpPayload<'_>,
    ) -> Result<usize> {
        #[cfg(target_os = "linux")]
        if let Some(permit) = &self.native {
            return bee_platform::socket::try_udp(socket, tokio::io::Interest::WRITABLE, |socket| {
                native::send_udp(permit, socket, peer, address, payload)
            });
        }
        #[cfg(target_os = "windows")]
        let interface_lease = {
            self.check_alive()?;
            if let Some(permit) = &self.native {
                Some(permit.check_udp_send(socket)?)
            } else {
                self.check_direct_socket(socket, true)?
            }
        };
        let bytes = payload.bytes();
        let policy = self.transport_policy();
        match peer {
            Some(peer) => policy.check_peer(bee_core::native::Protocol::Udp, peer, address)?,
            None if classify(bytes) == FrameKind::Data => {
                return Err(Error::Invalid("NATIVE_PEER_REQUIRED"));
            }
            None => policy.check_endpoint(bee_core::native::Protocol::Udp, address)?,
        }
        payload.charge(policy)?;
        bee_platform::socket::try_udp(socket, tokio::io::Interest::WRITABLE, |socket| {
            #[cfg(target_os = "windows")]
            if let Some(lease) = &interface_lease {
                lease.ensure_fresh()?;
            }
            let sent = match socket.send_to(bytes, address) {
                Ok(sent) => sent,
                #[cfg(target_os = "windows")]
                Err(error) if is_message_too_large(&error) => {
                    super::neighbor_transports::allow_windows_fragmentation(socket)?;
                    socket.send_to(bytes, address)?
                }
                Err(error) => return Err(error.into()),
            };
            #[cfg(target_os = "windows")]
            if let Some(lease) = &interface_lease
                && lease.ensure_fresh().is_err()
            {
                return Err(Error::Invalid("NATIVE_RESULT_UNCERTAIN"));
            }
            Ok(sent)
        })
    }

    pub(super) fn can_batch_send(&self) -> bool {
        cfg!(target_os = "linux") && self.native.is_none()
    }

    pub(super) fn send_udp_frames(
        &self,
        socket: &runtime::Io<UdpSocket>,
        peer: NodeId,
        address: SocketAddr,
        payload: UdpPayload<'_>,
        frames: &[&[u8]],
    ) -> Result<usize> {
        #[cfg(target_os = "linux")]
        if frames.len() > 1 {
            if self.native.is_some() || !matches!(payload, UdpPayload::AuthenticatedData(_)) {
                return Err(Error::Invalid("INVALID_DATA_BATCH"));
            }
            self.transport_policy()
                .check_peer(bee_core::native::Protocol::Udp, peer, address)?;
            return socket
                .try_io(tokio::io::Interest::WRITABLE, |socket| {
                    native::send_batch(socket, address, frames)
                })
                .map_err(Error::Io);
        }
        self.send_udp_checked(socket, Some(peer), address, payload)
            .map(|sent| usize::from(sent == frames[0].len()))
    }

    pub(super) fn can_batch_receive(&self, limit: usize) -> bool {
        cfg!(target_os = "linux") && self.native.is_none() && limit > 1
    }

    #[cfg(target_os = "linux")]
    pub(super) fn gro_pending(&self, generation: u64) -> bool {
        self.gro
            .values()
            .any(|state| state.generation == generation && !state.pending.is_empty())
    }

    pub(super) fn recv_udp_batch(
        &mut self,
        index: usize,
        socket: &runtime::Io<UdpSocket>,
        buffers: &mut [[u8; 65536]],
        received: &mut [Option<UdpMessage>],
        budget: usize,
    ) -> Option<Result<usize>> {
        #[cfg(target_os = "linux")]
        if self.gro_opt_in && self.native.is_none() {
            let generation = socket.generation();
            let init = || GroSocket {
                generation,
                enabled: native::enable_udp_gro(socket),
                pending: VecDeque::new(),
                segments_per_message: 1,
            };
            let state = self.gro.entry(index).or_insert_with(init);
            if state.generation != generation {
                *state = init();
            }
            if state.enabled {
                return Some(state.receive(socket, buffers, received, budget));
            }
        }
        #[cfg(target_os = "linux")]
        if self.can_batch_receive(buffers.len()) {
            return Some(
                socket
                    .try_io(tokio::io::Interest::READABLE, |socket| {
                        native::recv_batch(socket, buffers, received)
                    })
                    .map_err(Error::Io),
            );
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (index, socket, buffers, received, budget);
        None
    }

    #[cfg(target_os = "linux")]
    pub(super) fn recv_udp_shared(
        &self,
        socket: &runtime::Io<UdpSocket>,
        buffer: &mut [u8],
    ) -> Result<(usize, SocketAddr, bool)> {
        if let Some(permit) = &self.native {
            return bee_platform::socket::try_udp(socket, tokio::io::Interest::READABLE, |raw| {
                native::recv_udp_shared(permit, raw, buffer)
            });
        }
        let (length, remote) =
            bee_platform::socket::try_udp(socket, tokio::io::Interest::READABLE, |raw| Ok(raw.recv_from(buffer)?))?;
        let local = socket.local_addr()?;
        let policy = self.transport_policy();
        policy.check_accept(bee_core::native::Protocol::Udp, local, remote)?;
        let endpoint_ok = policy.check_endpoint(bee_core::native::Protocol::Udp, remote).is_ok();
        Ok((length, remote, endpoint_ok))
    }

    pub(super) fn recv_udp(&self, socket: &runtime::Io<UdpSocket>, buffer: &mut [u8]) -> Result<(usize, SocketAddr)> {
        #[cfg(target_os = "windows")]
        if let Some(permit) = &self.native {
            let (length, remote, lease) = permit.recv_udp(socket, buffer)?;
            if let Err(error) = permit.check_udp_accept(socket, remote) {
                self.transport_policy().charge_bytes(length)?;
                return Err(error);
            }
            if lease.ensure_fresh().is_err() {
                return Err(Error::Transport(bee_core::TransportError::PolicyDatagramDenied));
            }
            return Ok((length, remote));
        }
        #[cfg(target_os = "windows")]
        let interface_lease = self.check_direct_socket(socket, false)?;
        let received = bee_platform::socket::try_udp(socket, tokio::io::Interest::READABLE, |raw| {
            #[cfg(target_os = "linux")]
            if let Some(permit) = &self.native {
                return native::recv_udp(permit, raw, buffer);
            }
            #[cfg(target_os = "windows")]
            if let Some((Some(interface), _)) = self
                .direct_interfaces
                .iter()
                .flatten()
                .find(|(_, generation)| *generation == socket.generation())
            {
                return permit::receive::recv(raw, buffer, interface.local(), interface.index());
            }
            raw.recv_from(buffer).map_err(Into::into)
        })?;
        #[cfg(target_os = "windows")]
        {
            self.check_received_udp(socket.local_addr()?, received.1)?;
            if let Some(lease) = &interface_lease
                && lease.ensure_fresh().is_err()
            {
                return Err(Error::Transport(bee_core::TransportError::PolicyDatagramDenied));
            }
        }
        Ok(received)
    }

    pub(super) fn check_received_udp(&self, local: SocketAddr, remote: SocketAddr) -> Result<()> {
        let index = self
            .transport_policy()
            .check_accept(bee_core::native::Protocol::Udp, local, remote)?;
        #[cfg(target_os = "windows")]
        if self.native.is_none() && index != 0 {
            let matching = self
                .direct_interfaces
                .iter()
                .flatten()
                .filter_map(|(interface, _)| interface.as_ref())
                .filter(|interface| interface.local() == local)
                .collect::<Vec<_>>();
            if matching.len() != 1 || matching[0].index() != index {
                return Err(Error::Transport(bee_core::TransportError::PolicyDatagramDenied));
            }
        }
        #[cfg(not(target_os = "windows"))]
        let _ = index;
        self.transport_policy()
            .check_endpoint(bee_core::native::Protocol::Udp, remote)
    }
    #[cfg(target_os = "linux")]
    pub(super) fn check_ingress(
        &self,
        local: SocketAddr,
        address: SocketAddr,
        known: Option<NodeId>,
        transport: Option<TransportKind>,
    ) -> Result<bool> {
        let dynamic_udp = self
            .native
            .as_ref()
            .is_some_and(|permit| native::discovery_udp(permit.core().discovery_peers(), local, address, transport));
        if let Some(permit) = &self.native {
            permit
                .core()
                .check_accept(bee_core::native::Protocol::Udp, local, address)?;
            if dynamic_udp {
                permit
                    .core()
                    .check_discovery_endpoint(bee_core::native::Protocol::Udp, address)?;
                if let Some(peer) = known {
                    permit
                        .core()
                        .check_discovery_peer(bee_core::native::Protocol::Udp, peer, address)?;
                }
            } else {
                permit.core().check_endpoint(bee_core::native::Protocol::Udp, address)?;
            }
        } else if !bee_core::transport::is_unicast_target(address)
            || self
                .transport_policy()
                .check_endpoint(bee_core::native::Protocol::Udp, address)
                .is_err()
        {
            return Err(Error::Transport(bee_core::TransportError::PolicyDatagramDenied));
        }
        Ok(dynamic_udp)
    }
}

#[cfg(all(test, target_os = "windows"))]
pub(crate) mod windows_tests {
    use super::*;
    use crate::telemetry::DropReason;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Fault {
        Receive,
        Dispatch,
        Reply,
        Publications,
    }

    thread_local! {
        static FAULT: std::cell::Cell<Option<(NodeId, Fault)>> = const { std::cell::Cell::new(None) };
    }

    pub(crate) fn inject(node: NodeId, point: Fault) {
        FAULT.with(|fault| assert!(fault.replace(Some((node, point))).is_none()));
    }

    pub(crate) fn fail_once(node: NodeId, point: Fault) -> Result<()> {
        FAULT.with(|fault| {
            if fault.get() == Some((node, point)) {
                fault.set(None);
                Err(crate::permit::interface::snapshot_pending())
            } else {
                Ok(())
            }
        })
    }

    fn unbound_direct_node() -> Node {
        let identity = Identity::generate().unwrap();
        let mut trust = Trust::new(bee_core::identity::network_id(&identity.public()));
        trust.add(identity.public(), true, true);
        let mut node = Node::bind(identity, trust, &["127.0.0.1:0".parse().unwrap()]).unwrap();
        let generation = node.transports.sockets[0].generation();
        node.native_io.direct_interfaces[0] = Some((None, generation));
        node.native_io.direct_pending.clear();
        node.transports.pmtu_socket_ready[0] = None;
        node
    }

    #[test]
    fn poll_does_not_offer_retry_after_first_transaction_consumes_a_datagram() {
        crate::permit::interface::wait_for_snapshot();
        let identity = Identity::generate().unwrap();
        let mut trust = Trust::new(bee_core::identity::network_id(&identity.public()));
        trust.add(identity.public(), true, true);
        let mut node = Node::bind(identity, trust, &["127.0.0.1:0".parse().unwrap()]).unwrap();
        crate::permit::interface::wait_for_snapshot();
        node.check_native_sockets().unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.send_to(&[0xff], node.addresses().unwrap()[0]).unwrap();
        let mut peek = [0; 8];
        node.transports.sockets[0].peek_from(&mut peek).unwrap();
        let dropped = node.stats.dropped;
        inject(node.id(), Fault::Publications);
        let result = node.poll(crate::experiment::WALL, 0);
        assert!(matches!(result, Err(Error::Invalid("NATIVE_RESULT_UNCERTAIN"))));
        assert_eq!(node.stats.dropped, dropped + 1);
        assert_eq!(
            node.transports.sockets[0].peek_from(&mut peek).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        assert!(FAULT.with(|fault| fault.get()).is_none());
    }

    #[test]
    fn udp_snapshot_loss_preserves_message_and_handshake_boundaries() {
        use crate::experiment::{WALL, pump, setup_hop};
        use bee_core::control::{Envelope, Payload};
        use std::io::ErrorKind;

        for point in [Fault::Receive, Fault::Dispatch, Fault::Reply] {
            crate::permit::interface::wait_for_snapshot();
            let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
            for node in &nodes {
                let mut discarded = [0u8; 2048];
                while node.transports.sockets[0].recv_from(&mut discarded).is_ok() {}
            }
            let sender = nodes[0].id();
            let receiver = nodes[1].id();
            let old_epoch = nodes[0].neighbor_epoch(receiver).unwrap();
            let target = nodes[1].addresses().unwrap()[0];
            let handshake = nodes[0].begin_neighbor(receiver, WALL, 0).unwrap();
            let mut frame = [0u8; 2048];
            let (length, source) = nodes[1].transports.sockets[0].peek_from(&mut frame).unwrap();
            let frame = frame[..length].to_vec();
            let envelope = Envelope::decode(&frame, &nodes[1].trust, WALL).unwrap();
            assert!(matches!(&envelope.payload, Payload::Signal { id, step: 1, .. } if *id == handshake));
            assert_eq!(source, nodes[0].addresses().unwrap()[0]);
            let pending_before: BTreeSet<_> = nodes[1].pending.keys().copied().collect();
            let handshakes_before: BTreeSet<_> = nodes[1].session_engine.handshakes.keys().copied().collect();
            let dropped = nodes[1]
                .stats
                .drop_reasons
                .get(&DropReason::Other)
                .copied()
                .unwrap_or(0);
            let noise_before = nodes[1].stats.noise_started;
            inject(receiver, point);
            nodes[1].poll(WALL, 0).unwrap();
            assert_eq!(FAULT.with(|fault| fault.get()), None, "注入点必须被实际经过");
            let mut peek = [0u8; 2048];
            match point {
                Fault::Receive => {
                    let (n, address) = nodes[1].transports.sockets[0].peek_from(&mut peek).unwrap();
                    assert_eq!((&peek[..n], address), (frame.as_slice(), source));
                    assert_eq!(
                        nodes[1]
                            .stats
                            .drop_reasons
                            .get(&DropReason::Other)
                            .copied()
                            .unwrap_or(0),
                        dropped
                    );
                }
                Fault::Publications => unreachable!("此循环只注入 UDP 收发的三个位置"),
                Fault::Dispatch | Fault::Reply => {
                    assert_eq!(
                        nodes[1].transports.sockets[0].peek_from(&mut peek).unwrap_err().kind(),
                        ErrorKind::WouldBlock
                    );
                    assert_eq!(
                        nodes[1]
                            .stats
                            .drop_reasons
                            .get(&DropReason::Other)
                            .copied()
                            .unwrap_or(0),
                        dropped + 1
                    );
                }
            }
            assert_eq!(
                nodes[1].pending.keys().copied().collect::<BTreeSet<_>>(),
                pending_before
            );
            assert_eq!(
                nodes[1]
                    .session_engine
                    .handshakes
                    .keys()
                    .copied()
                    .collect::<BTreeSet<_>>(),
                handshakes_before
            );
            assert!(!nodes[1].session_engine.handshakes.contains_key(&handshake));
            assert!(!nodes[1].responses.contains_key(&(sender, envelope.id)));
            assert_eq!(
                nodes[1].stats.noise_started,
                noise_before + u64::from(point == Fault::Reply)
            );
            // 失败未保留 replay；探查后立即移除本次探查插入的记录。
            assert!(nodes[1].replay.check(&envelope, &frame, WALL).unwrap());
            nodes[1].replay.forget(&envelope);
            if point != Fault::Receive {
                nodes[0].transmit_bytes(receiver, target, &frame, 0).unwrap();
            }
            nodes[1].poll(WALL, 0).unwrap();
            assert!(nodes[1].session_engine.handshakes.contains_key(&handshake));
            assert!(!nodes[1].replay.check(&envelope, &frame, WALL).unwrap());
            pump(&mut nodes, 0).unwrap();
            assert!(!nodes[0].session_engine.handshakes.contains_key(&handshake));
            assert_ne!(nodes[0].neighbor_epoch(receiver), Some(old_epoch));
            assert_eq!(nodes[0].neighbor_epoch(receiver), nodes[1].neighbor_epoch(sender));
        }
    }

    #[test]
    fn transaction_preflight_rejects_before_protocol_effects() {
        let mut node = unbound_direct_node();
        node.native_io.direct_interfaces[0].as_mut().unwrap().1 ^= 1;
        let result: Result<()> = node.native_operation(|node| {
            node.stats.sent_data += 1;
            Ok(())
        });
        assert!(matches!(result, Err(Error::Rpc(RpcFailure::WindowsSocketUnauthorized))));
        assert_eq!(node.stats.sent_data, 0);
    }

    #[test]
    fn snapshot_expiry_after_protocol_effects_is_not_retryable() {
        let mut node = unbound_direct_node();
        let result: Result<()> = node.native_operation(|node| {
            node.stats.sent_data += 1;
            Err(crate::permit::interface::snapshot_pending())
        });
        assert!(matches!(result, Err(Error::Invalid("NATIVE_RESULT_UNCERTAIN"))));
        assert_eq!(node.stats.sent_data, 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn pending_direct_interface_is_upgraded_without_an_inbound_packet() {
        crate::permit::interface::wait_for_snapshot();
        let identity = Identity::generate().unwrap();
        let mut trust = Trust::new(bee_core::identity::network_id(&identity.public()));
        trust.add(identity.public(), true, true);
        let mut node = Node::bind(identity, trust, &["127.0.0.1:0".parse().unwrap()]).unwrap();
        let generation = node.transports.sockets[0].generation();
        node.native_io.direct_interfaces[0] = Some((None, generation));
        node.native_io.direct_pending.insert(generation);
        node.transports.pmtu_socket_ready[0] = None;
        crate::permit::interface::wait_for_snapshot();
        std::future::poll_fn(|cx| {
            if let std::task::Poll::Ready(Err(error)) = node.poll_ready(cx) {
                panic!("direct interface upgrade failed: {error}");
            }
            std::task::Poll::Ready(())
        })
        .await;
        assert!(!node.native_io.direct_pending.contains(&generation));
        assert_eq!(node.native_io.direct_interfaces[0].as_ref().unwrap().1, generation);
        assert!(node.native_io.direct_interfaces[0].as_ref().unwrap().0.is_some());
    }
}
