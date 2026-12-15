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
    #[cfg(target_os = "linux")]
    pub(super) host_guard: Option<service::host::guard::Guard>,
}

impl NativeIo {
    pub(super) fn new(native: Option<HostPermit>, policy: Arc<dyn TransportPolicy>) -> Self {
        Self {
            native,
            policy,
            #[cfg(target_os = "linux")]
            host_guard: None,
        }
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
        #[cfg(target_os = "linux")]
        if let Some(permit) = &self.native {
            return permit.check();
        }
        self.transport_policy().check_alive()
    }

    pub(super) fn close(&self) {
        #[cfg(target_os = "linux")]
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
        #[cfg(not(target_os = "linux"))]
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
        let bytes = payload.bytes();
        if self.native.is_none() {
            let policy = self.transport_policy();
            match peer {
                Some(peer) => policy.check_peer(bee_core::native::Protocol::Udp, peer, address)?,
                None if classify(bytes) == FrameKind::Data => {
                    return Err(Error::Invalid("NATIVE_PEER_REQUIRED"));
                }
                None => policy.check_endpoint(bee_core::native::Protocol::Udp, address)?,
            }
            payload.charge(policy)?;
        }
        socket.try_core(tokio::io::Interest::WRITABLE, |socket| {
            #[cfg(target_os = "linux")]
            if let Some(permit) = &self.native {
                return native::send_udp(permit, socket, peer, address, payload);
            }
            socket.send_to(bytes, address).map_err(Into::into)
        })
    }

    pub(super) fn recv_udp(
        &self,
        socket: &runtime::Io<UdpSocket>,
        buffer: &mut [u8],
    ) -> Result<(usize, SocketAddr)> {
        socket.try_core(tokio::io::Interest::READABLE, |socket| {
            #[cfg(target_os = "linux")]
            if let Some(permit) = &self.native {
                return native::recv_udp(permit, socket, buffer);
            }
            socket.recv_from(buffer).map_err(Into::into)
        })
    }

    pub(super) fn check_received_udp(&self, local: SocketAddr, remote: SocketAddr) -> Result<()> {
        self.transport_policy()
            .check_accept(bee_core::native::Protocol::Udp, local, remote)
            .and_then(|_| {
                self.transport_policy()
                    .check_endpoint(bee_core::native::Protocol::Udp, remote)
            })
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
