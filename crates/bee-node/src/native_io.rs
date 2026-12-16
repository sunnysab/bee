use super::*;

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
            Self::AuthenticatedData(bytes) if classify(bytes) == FrameKind::Data => Ok(()),
            _ => policy.charge_datagram(self.bytes().len()),
        }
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
    #[cfg(target_os = "windows")]
    direct_interfaces: Vec<(Option<permit::interface::Interface>, u64)>,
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
        self.direct_interfaces = interfaces;
        self.direct_pending = pending;
    }

    #[cfg(windows)]
    pub(crate) fn protect_windows_host(&mut self, index: u32) -> Result<()> {
        for (interface, generation) in &self.direct_interfaces {
            if !self.direct_pending.contains(generation)
                && interface
                    .as_ref()
                    .is_none_or(|interface| interface.index() == index)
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
        sockets: &[runtime::Io<UdpSocket>],
        index: usize,
        interface: Option<permit::interface::Interface>,
        generation: u64,
        pending: bool,
    ) -> Result<()> {
        if self.direct_interfaces.len() != sockets.len()
            || self
                .direct_interfaces
                .iter()
                .zip(sockets)
                .any(|((_, generation), socket)| *generation != socket.generation())
        {
            return Err(Error::Invalid("WINDOWS_SOCKET_UNAUTHORIZED"));
        }
        self.direct_pending.remove(&self.direct_interfaces[index].1);
        if pending {
            self.direct_pending.insert(generation);
        }
        self.direct_interfaces[index] = (interface, generation);
        Ok(())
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
            self.policy
                .check_bind(bee_core::native::Protocol::Udp, local)?
        };
        let (interface, _) = self
            .direct_interfaces
            .iter()
            .find(|(_, generation)| *generation == socket.generation())
            .ok_or(Error::Invalid("WINDOWS_SOCKET_UNAUTHORIZED"))?;
        if let Some(tunnel) = self.host_tunnel_index
            && interface
                .as_ref()
                .is_none_or(|interface| interface.index() == tunnel)
        {
            return Err(Error::Invalid("WINDOWS_HOST_UNDERLAY_REQUIRED"));
        }
        match interface {
            Some(interface) => {
                if index != 0 && index != interface.index() {
                    return Err(Error::Invalid("WINDOWS_INTERFACE_DENIED"));
                }
                let lease = permit::interface::snapshot()?;
                interface.check(socket, &lease, &*self.policy)?;
                lease.ensure_fresh()?;
                Ok(Some(lease))
            }
            None if index == 0 => Ok(None),
            None => Err(Error::Invalid("WINDOWS_INTERFACE_DENIED")),
        }
    }

    #[cfg(target_os = "windows")]
    fn direct_interface_tracked(&self, socket: &runtime::Io<UdpSocket>) -> bool {
        self.direct_interfaces
            .iter()
            .any(|(interface, generation)| {
                interface.is_some() && *generation == socket.generation()
            })
    }

    #[cfg(test)]
    pub(super) fn replace_direct_policy(
        &mut self,
        sockets: &[runtime::Io<UdpSocket>],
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
            if self.direct_interfaces.len() != sockets.len() {
                return Err(Error::Invalid("WINDOWS_SOCKET_UNAUTHORIZED"));
            }
            let adapters = if self
                .direct_interfaces
                .iter()
                .any(|(interface, _)| interface.is_some())
            {
                Some(permit::interface::snapshot()?)
            } else {
                None
            };
            for ((interface, generation), socket) in self.direct_interfaces.iter().zip(sockets) {
                if *generation != socket.generation() {
                    return Err(Error::Invalid("WINDOWS_SOCKET_UNAUTHORIZED"));
                }
                let index = policy
                    .check_outbound_source(bee_core::native::Protocol::Udp, socket.local_addr()?)?;
                if let Some(interface) = interface {
                    if index != 0 && index != interface.index() {
                        return Err(Error::Invalid("WINDOWS_INTERFACE_DENIED"));
                    }
                    if let Some(adapters) = &adapters {
                        interface.check(socket, adapters, &*policy)?;
                    }
                } else if index != 0 {
                    return Err(Error::Invalid("WINDOWS_INTERFACE_DENIED"));
                }
            }
        }
        self.policy = policy;
        Ok(())
    }

    #[cfg(target_os = "windows")]
    pub(super) fn poll_interface_ready(
        &self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.native.is_some()
            || !self.direct_pending.is_empty()
            || self
                .direct_interfaces
                .iter()
                .any(|(interface, _)| interface.is_some())
        {
            permit::interface::poll_snapshot(cx)
        } else {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[cfg(target_os = "windows")]
    pub(super) fn upgrade_direct_interfaces(
        &mut self,
        transports: &mut NeighborTransports,
    ) -> Result<()> {
        if self.native.is_some() || self.direct_pending.is_empty() {
            return Ok(());
        }
        if self.direct_interfaces.len() != transports.sockets.len()
            || transports.pmtu_socket_ready.len() != transports.sockets.len()
        {
            return Err(Error::Invalid("WINDOWS_SOCKET_UNAUTHORIZED"));
        }
        for (index, socket) in transports.sockets.iter().enumerate() {
            let generation = socket.generation();
            if !self.direct_pending.contains(&generation) {
                continue;
            }
            if self.direct_interfaces[index].1 != generation {
                return Err(Error::Invalid("WINDOWS_SOCKET_UNAUTHORIZED"));
            }
            let (interface, pending) =
                permit::interface::Interface::try_bind_direct(socket, &*self.policy)?;
            if pending {
                return Err(permit::interface::snapshot_pending());
            }
            if let Some(tunnel) = self.host_tunnel_index
                && interface
                    .as_ref()
                    .is_none_or(|interface| interface.index() == tunnel)
            {
                return Err(Error::Invalid("WINDOWS_HOST_UNDERLAY_REQUIRED"));
            }
            let ready = if interface.is_some() {
                neighbor_transports::configure_windows_udp(socket)?
            } else {
                false
            };
            transports.pmtu_socket_ready[index] = ready.then_some(generation);
            self.direct_interfaces[index].0 = interface;
            self.direct_pending.remove(&generation);
        }
        Ok(())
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
            permit.check_sockets(&transports.sockets)?;
        } else {
            if self.direct_interfaces.len() != transports.sockets.len() {
                return Err(Error::Invalid("WINDOWS_SOCKET_UNAUTHORIZED"));
            }
            for ((_, generation), socket) in self.direct_interfaces.iter().zip(&transports.sockets)
            {
                if *generation != socket.generation() {
                    return Err(Error::Invalid("WINDOWS_SOCKET_UNAUTHORIZED"));
                }
            }
            let needs_snapshot = transports
                .sockets
                .iter()
                .any(|socket| self.direct_interface_tracked(socket));
            let adapters = if needs_snapshot {
                Some(permit::interface::snapshot()?)
            } else {
                None
            };
            for socket in &transports.sockets {
                self.policy
                    .check_bind(bee_core::native::Protocol::Udp, socket.local_addr()?)?;
                if let Some((Some(interface), _)) = self
                    .direct_interfaces
                    .iter()
                    .find(|(_, generation)| *generation == socket.generation())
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

    #[cfg(all(
        target_os = "linux",
        any(feature = "connectivity", feature = "connectivity-dht")
    ))]
    pub(super) fn discovered_peer_address_permitted(
        &self,
        peer: NodeId,
        address: SocketAddr,
    ) -> bool {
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
                && address.is_ipv4()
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
            return socket.try_core(tokio::io::Interest::WRITABLE, |socket| {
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
        socket.try_core(tokio::io::Interest::WRITABLE, |socket| {
            #[cfg(target_os = "windows")]
            if let Some(lease) = &interface_lease {
                lease.ensure_fresh()?;
            }
            let sent = socket.send_to(bytes, address)?;
            #[cfg(target_os = "windows")]
            if let Some(lease) = &interface_lease
                && lease.ensure_fresh().is_err()
            {
                return Err(Error::Invalid("NATIVE_RESULT_UNCERTAIN"));
            }
            Ok(sent)
        })
    }

    pub(super) fn recv_udp(
        &self,
        socket: &runtime::Io<UdpSocket>,
        buffer: &mut [u8],
    ) -> Result<(usize, SocketAddr)> {
        #[cfg(target_os = "windows")]
        if let Some(permit) = &self.native {
            let (length, remote, lease) = permit.recv_udp(socket, buffer)?;
            if let Err(error) = permit.check_udp_accept(socket, remote) {
                self.transport_policy().charge_bytes(length)?;
                return Err(error);
            }
            if lease.ensure_fresh().is_err() {
                return Err(Error::Invalid("NATIVE_ACCEPT_DENIED"));
            }
            return Ok((length, remote));
        }
        #[cfg(target_os = "windows")]
        let interface_lease = self.check_direct_socket(socket, false)?;
        let received = socket.try_core(tokio::io::Interest::READABLE, |raw| {
            #[cfg(target_os = "linux")]
            if let Some(permit) = &self.native {
                return native::recv_udp(permit, raw, buffer);
            }
            #[cfg(target_os = "windows")]
            if let Some((Some(interface), _)) = self
                .direct_interfaces
                .iter()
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
                return Err(Error::Invalid("NATIVE_ACCEPT_DENIED"));
            }
        }
        Ok(received)
    }

    pub(super) fn check_received_udp(&self, local: SocketAddr, remote: SocketAddr) -> Result<()> {
        let index =
            self.transport_policy()
                .check_accept(bee_core::native::Protocol::Udp, local, remote)?;
        #[cfg(target_os = "windows")]
        if self.native.is_none() && index != 0 {
            let matching = self
                .direct_interfaces
                .iter()
                .filter_map(|(interface, _)| interface.as_ref())
                .filter(|interface| interface.local() == local)
                .collect::<Vec<_>>();
            if matching.len() != 1 || matching[0].index() != index {
                return Err(Error::Invalid("NATIVE_ACCEPT_DENIED"));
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
        let dynamic_udp4 = self.native.as_ref().is_some_and(|permit| {
            native::discovery_udp4(permit.core().discovery_peers(), local, address, transport)
        });
        if let Some(permit) = &self.native {
            permit
                .core()
                .check_accept(bee_core::native::Protocol::Udp, local, address)?;
            if dynamic_udp4 {
                permit
                    .core()
                    .check_discovery_endpoint(bee_core::native::Protocol::Udp, address)?;
                if let Some(peer) = known {
                    permit.core().check_discovery_peer(
                        bee_core::native::Protocol::Udp,
                        peer,
                        address,
                    )?;
                }
            } else {
                permit
                    .core()
                    .check_endpoint(bee_core::native::Protocol::Udp, address)?;
            }
        } else if !bee_core::transport::is_unicast_target(address)
            || self
                .transport_policy()
                .check_endpoint(bee_core::native::Protocol::Udp, address)
                .is_err()
        {
            return Err(Error::Invalid("POLICY_ENDPOINT_DENIED"));
        }
        Ok(dynamic_udp4)
    }
}

// The transaction itself lives on Node; its retirement spans every owned subsystem.
impl Node {
    /// Re-reads the transport policy before every entry point that touches transport state.
    ///
    /// A policy that has closed tears this Node down instead of limping on: the sockets, the
    /// retransmission tables and the discovery/mapping jobs all belong to the authority that
    /// just ended, so keeping any of them would keep acting without it.
    pub(crate) fn check_native(&mut self) -> Result<()> {
        if let Err(error) = self.native_io.check_alive() {
            #[cfg(target_os = "windows")]
            if matches!(error, Error::Invalid("WINDOWS_TOKEN_QUERY")) {
                return Err(error);
            }
            #[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
            self.port_mapping_stop_native();
            self.native_io.close();
            self.transports.sockets.clear();
            self.transports.tcp.clear();
            return Err(error);
        }
        Ok(())
    }
    /// Re-checks that every bound UDP socket still belongs to the observing namespace.
    ///
    /// Only sockets opened under a permit are re-checked: an ordinary OS socket has no
    /// declaration to compare with, and its namespace is the one it was bound in.
    pub(crate) fn check_native_sockets(&mut self) -> Result<()> {
        self.check_native()?;
        #[cfg(target_os = "windows")]
        self.native_io
            .upgrade_direct_interfaces(&mut self.transports)?;
        #[cfg(target_os = "windows")]
        if self.native_io.native.is_none() {
            for (socket, ready) in self
                .transports
                .sockets
                .iter()
                .zip(&mut self.transports.pmtu_socket_ready)
            {
                if !self.native_io.direct_interface_tracked(socket) {
                    *ready = None;
                }
            }
        }
        if let Err(error) = self.native_io.check_sockets(&self.transports) {
            self.check_native()?;
            return Err(error);
        }
        Ok(())
    }
    /// Drops every piece of transport metadata a closed policy can no longer own.
    ///
    /// Anti-replay tombstones stay: they are what stops a replayed frame from being accepted once
    /// the Node is rebuilt, so retiring them would turn a shutdown into a replay window.
    pub(crate) fn clear_closed_native(&mut self) {
        // The last observed Installer clock preserves quarantine and replay retention.
        let last = self.last_maintenance.unwrap_or(0);
        self.close_peering(last.saturating_mul(1000));
        #[cfg(target_os = "linux")]
        let before = self.active_source_paths();
        self.path_runtime.paths.retire_all(last / 1000);
        #[cfg(target_os = "linux")]
        self.log_lost_paths(before, "native_closed");
        #[cfg(target_os = "linux")]
        for peer in self.session_engine.preferred.keys() {
            crate::service::output::emit_level("warn", || {
                serde_json::json!({
                    "event":"session_dropped", "peer":crate::management_rpc::hex(peer), "reason":"native_closed"
                })
            });
        }
        self.label_rates.clear();
        self.path_runtime.path_metrics.clear();
        self.reassembler = Reassembler::default();
        self.pending.clear();
        self.responses.clear();
        self.session_engine.handshakes.clear();
        self.session_engine.sessions.clear();
        self.session_engine.hop_keys.clear();
        self.session_engine.pmtu_bindings.clear();
        self.session_engine.local_pmtu_bindings.clear();
        self.session_engine.hop_preferred.clear();
        self.session_engine.preferred.clear();
        for peer in self.transports.neighbors.keys().copied() {
            self.transports
                .rebindings
                .invalidate_peer(self.trust.network, peer);
        }
        self.transports.neighbors.clear();
        self.transports.pmtu_egress.clear();
        self.transports.pmtud.clear();
        #[cfg(target_os = "linux")]
        self.transports.pmtu_sent.clear();
        self.path_runtime.routes.clear();
        self.inbox.clear();
        self.challenges.clear();
        self.transports.rebind_probes.clear();
        self.transports.rebind_tuples.clear();
        self.transports.rebind_selected.clear();
        self.transports.rebindings.expire(0);
        self.stun = stun::Collector::new();
        self.candidates.clear();
        self.path_runtime.source_paths.clear();
        self.path_runtime.policy.live_neighbors.clear();
        self.path_runtime.policy.allow_relay = false;
        // 这三个 plane 只在 Linux 上存在：它们的前提是 permit 声明、systemd 激活与
        // `ip` 路由物化，Android 没有对应物，因此也没有可释放的状态。
        #[cfg(target_os = "linux")]
        {
            self.enrollment = None;
            self.service_plane = None;
            self.management_plane = None;
        }
        #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
        {
            // Dropping the handle only signals; the worker closes its own actor thread.
            self.discovery = None;
            self.discovery_cleanup = None;
        }
        self.access_gate.invalidate();
    }
}

#[cfg(all(test, target_os = "windows"))]
pub(crate) mod windows_tests {
    use super::*;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Fault {
        BeforeReceive,
        BeforeDispatch,
        BeforeReply,
        BeforePublications,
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
        node.native_io.direct_interfaces[0] = (None, generation);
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
        sender
            .send_to(&[0xff], node.addresses().unwrap()[0])
            .unwrap();
        let mut peek = [0; 8];
        node.transports.sockets[0].peek_from(&mut peek).unwrap();
        let dropped = node.stats.dropped;
        inject(node.id(), Fault::BeforePublications);
        let result = node.poll(crate::experiment::WALL, 0);
        assert!(matches!(
            result,
            Err(Error::Invalid("NATIVE_RESULT_UNCERTAIN"))
        ));
        assert_eq!(node.stats.dropped, dropped + 1);
        assert_eq!(
            node.transports.sockets[0]
                .peek_from(&mut peek)
                .unwrap_err()
                .kind(),
            ErrorKind::WouldBlock
        );
        assert!(FAULT.with(|fault| fault.get()).is_none());
    }

    #[test]
    fn udp_snapshot_loss_preserves_message_and_handshake_boundaries() {
        use crate::experiment::{WALL, pump, setup_hop};
        use bee_core::control::{Envelope, Payload};
        use std::io::ErrorKind;

        for point in [
            Fault::BeforeReceive,
            Fault::BeforeDispatch,
            Fault::BeforeReply,
        ] {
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
            let (length, source) = nodes[1].transports.sockets[0]
                .peek_from(&mut frame)
                .unwrap();
            let frame = frame[..length].to_vec();
            let envelope = Envelope::decode(&frame, &nodes[1].trust, WALL).unwrap();
            assert!(
                matches!(&envelope.payload, Payload::Signal { id, step: 1, .. } if *id == handshake)
            );
            assert_eq!(source, nodes[0].addresses().unwrap()[0]);
            let pending_before: BTreeSet<_> = nodes[1].pending.keys().copied().collect();
            let handshakes_before: BTreeSet<_> =
                nodes[1].session_engine.handshakes.keys().copied().collect();
            let dropped = nodes[1]
                .stats
                .drop_reasons
                .get("NATIVE_RESULT_UNCERTAIN")
                .copied()
                .unwrap_or(0);
            let noise_before = nodes[1].stats.noise_started;
            inject(receiver, point);
            nodes[1].poll(WALL, 0).unwrap();
            assert_eq!(
                FAULT.with(|fault| fault.get()),
                None,
                "注入点必须被实际经过"
            );
            let mut peek = [0u8; 2048];
            match point {
                Fault::BeforeReceive => {
                    let (n, address) = nodes[1].transports.sockets[0].peek_from(&mut peek).unwrap();
                    assert_eq!((&peek[..n], address), (frame.as_slice(), source));
                    assert_eq!(
                        nodes[1]
                            .stats
                            .drop_reasons
                            .get("NATIVE_RESULT_UNCERTAIN")
                            .copied()
                            .unwrap_or(0),
                        dropped
                    );
                }
                Fault::BeforePublications => unreachable!("此循环只注入 UDP 收发的三个位置"),
                Fault::BeforeDispatch | Fault::BeforeReply => {
                    assert_eq!(
                        nodes[1].transports.sockets[0]
                            .peek_from(&mut peek)
                            .unwrap_err()
                            .kind(),
                        ErrorKind::WouldBlock
                    );
                    assert_eq!(
                        nodes[1]
                            .stats
                            .drop_reasons
                            .get("NATIVE_RESULT_UNCERTAIN")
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
                noise_before + u64::from(point == Fault::BeforeReply)
            );
            // 失败未保留 replay；探查后立即移除本次探查插入的记录。
            assert!(nodes[1].replay.check(&envelope, &frame, WALL).unwrap());
            nodes[1].replay.forget(&envelope);
            if point != Fault::BeforeReceive {
                nodes[0]
                    .transmit_bytes(receiver, target, &frame, 0)
                    .unwrap();
            }
            nodes[1].poll(WALL, 0).unwrap();
            assert!(nodes[1].session_engine.handshakes.contains_key(&handshake));
            assert!(!nodes[1].replay.check(&envelope, &frame, WALL).unwrap());
            pump(&mut nodes, 0).unwrap();
            assert!(!nodes[0].session_engine.handshakes.contains_key(&handshake));
            assert_ne!(nodes[0].neighbor_epoch(receiver), Some(old_epoch));
            assert_eq!(
                nodes[0].neighbor_epoch(receiver),
                nodes[1].neighbor_epoch(sender)
            );
        }
    }

    #[test]
    fn transaction_preflight_rejects_before_protocol_effects() {
        let mut node = unbound_direct_node();
        node.native_io.direct_interfaces[0].1 ^= 1;
        let result: Result<()> = node.native_operation(|node| {
            node.stats.sent_data += 1;
            Ok(())
        });
        assert!(matches!(
            result,
            Err(Error::Invalid("WINDOWS_SOCKET_UNAUTHORIZED"))
        ));
        assert_eq!(node.stats.sent_data, 0);
    }

    #[test]
    fn snapshot_expiry_after_protocol_effects_is_not_retryable() {
        let mut node = unbound_direct_node();
        let result: Result<()> = node.native_operation(|node| {
            node.stats.sent_data += 1;
            Err(crate::permit::interface::snapshot_pending())
        });
        assert!(matches!(
            result,
            Err(Error::Invalid("NATIVE_RESULT_UNCERTAIN"))
        ));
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
        node.native_io.direct_interfaces[0] = (None, generation);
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
        assert_eq!(node.native_io.direct_interfaces[0].1, generation);
        assert!(node.native_io.direct_interfaces[0].0.is_some());
    }
}
