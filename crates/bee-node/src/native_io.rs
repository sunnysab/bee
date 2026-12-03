use super::*;

/// The capability and policy behind this Node's transport I/O. Transaction depth and
/// cross-component retirement remain owned by `Node`.
pub(super) struct NativeIo {
    pub(super) native: Option<permit::HostPermit>,
    policy: Arc<dyn TransportPolicy>,
    #[cfg(target_os = "linux")]
    pub(super) host_guard: Option<service::host::guard::Guard>,
}

impl NativeIo {
    pub(super) fn new(
        native: Option<permit::HostPermit>,
        policy: Arc<dyn TransportPolicy>,
    ) -> Self {
        Self {
            native,
            policy,
            #[cfg(target_os = "linux")]
            host_guard: None,
        }
    }

    pub(super) fn transport_policy(&self) -> &dyn TransportPolicy {
        match &self.native {
            Some(permit) => permit,
            None => &*self.policy,
        }
    }

    pub(super) fn policy_name(&self) -> &'static str {
        if self.native.is_some() {
            "file"
        } else {
            "direct"
        }
    }

    /// Probe authority without retiring Node-owned state; the outer transaction decides when
    /// to stop mapping and discard transport metadata.
    pub(super) fn check_alive(&self) -> Result<()> {
        match &self.native {
            Some(permit) => permit.check(),
            None => self.transport_policy().check_alive(),
        }
    }

    pub(super) fn close(&self) {
        if let Some(permit) = &self.native {
            permit.close();
        }
    }

    pub(super) fn check_sockets(&self, transports: &NeighborTransports) -> Result<()> {
        if let Some(permit) = &self.native {
            transports
                .sockets
                .iter()
                .try_for_each(|socket| native::check_udp_socket(permit, socket).map(|_| ()))?;
        }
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

    /// Direct policy charging precedes the send, as it does for a native permit.
    pub(super) fn send_udp_checked(
        &self,
        socket: &runtime::Io<UdpSocket>,
        peer: Option<NodeId>,
        address: SocketAddr,
        bytes: &[u8],
    ) -> Result<usize> {
        if self.native.is_none() {
            // DATA charges bytes; control charges a datagram attempt and one control object.
            let policy = self.transport_policy();
            if classify(bytes) == FrameKind::Data {
                policy
                    .check_peer(
                        bee_core::native::Protocol::Udp,
                        peer.ok_or(Error::Invalid("NATIVE_PEER_REQUIRED"))?,
                        address,
                    )
                    .and_then(|()| policy.charge_bytes(bytes.len()))?;
            } else {
                match peer {
                    Some(peer) => policy.check_peer(bee_core::native::Protocol::Udp, peer, address),
                    None => policy.check_endpoint(bee_core::native::Protocol::Udp, address),
                }
                .and_then(|()| policy.charge_datagram(bytes.len()))?;
            }
        }
        socket.try_core(tokio::io::Interest::WRITABLE, |socket| match &self.native {
            Some(permit) => native::send_udp(permit, socket, peer, address, bytes),
            None => socket.send_to(bytes, address).map_err(Into::into),
        })
    }

    pub(super) fn recv_udp(
        &self,
        socket: &runtime::Io<UdpSocket>,
        buffer: &mut [u8],
    ) -> Result<(usize, SocketAddr)> {
        socket.try_core(tokio::io::Interest::READABLE, |socket| match &self.native {
            Some(permit) => native::recv_udp(permit, socket, buffer),
            None => socket.recv_from(buffer).map_err(Into::into),
        })
    }

    pub(super) fn check_received_udp(
        &self,
        local: SocketAddr,
        remote: SocketAddr,
        n: usize,
    ) -> Result<()> {
        self.transport_policy()
            .check_accept(bee_core::native::Protocol::Udp, local, remote)
            .and_then(|_| {
                self.transport_policy()
                    .check_endpoint(bee_core::native::Protocol::Udp, remote)
            })
            .and_then(|()| self.transport_policy().charge_bytes(n))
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
            #[cfg(feature = "connectivity-mapping")]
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
        self.path_runtime
            .paths
            .retire_all(self.last_maintenance.unwrap_or(0) / 1000);
        self.label_rates.clear();
        self.path_runtime.path_metrics.clear();
        self.reassembler = Reassembler::default();
        self.pending.clear();
        self.responses.clear();
        self.session_engine.handshakes.clear();
        self.session_engine.sessions.clear();
        self.session_engine.hop_keys.clear();
        self.session_engine.hop_preferred.clear();
        self.session_engine.preferred.clear();
        for peer in self.transports.neighbors.keys().copied() {
            self.transports
                .rebindings
                .invalidate_peer(self.trust.network, peer);
        }
        self.transports.neighbors.clear();
        self.transports.pmtu_egress.clear();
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
        self.enrollment = None;
        self.service_plane = None;
        self.management_plane = None;
        #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
        {
            // Dropping the handle only signals; the worker closes its own actor thread.
            self.discovery = None;
            self.discovery_cleanup = None;
        }
        self.access_gate.invalidate();
    }
}
