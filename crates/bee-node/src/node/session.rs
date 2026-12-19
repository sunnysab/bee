use super::Node;
use crate::*;

impl Node {
    pub fn begin_session(&mut self, peer: NodeId, wall: u64, now: u64) -> Result<PathId> {
        self.begin_handshake(peer, Mode::EndToEnd, wall, now)
    }
    pub fn begin_neighbor(&mut self, peer: NodeId, wall: u64, now: u64) -> Result<PathId> {
        self.begin_handshake(peer, Mode::NeighborAuth, wall, now)
    }
    /// Explicitly validate another locally configured transport tuple; this creates a new Hop epoch.
    pub fn begin_neighbor_at(
        &mut self,
        peer: NodeId,
        address: SocketAddr,
        wall: u64,
        now: u64,
    ) -> Result<PathId> {
        self.begin_handshake_at(peer, Mode::NeighborAuth, wall, now, Some(address), None)
    }
    /// Select the actual local socket for an explicitly configured direct Neighbor.
    pub fn begin_neighbor_on(
        &mut self,
        peer: NodeId,
        socket: usize,
        address: SocketAddr,
        wall: u64,
        now: u64,
    ) -> Result<PathId> {
        self.begin_handshake_at(
            peer,
            Mode::NeighborAuth,
            wall,
            now,
            Some(address),
            Some(socket),
        )
    }
    fn begin_handshake(&mut self, peer: NodeId, mode: Mode, wall: u64, now: u64) -> Result<PathId> {
        self.begin_handshake_at(peer, mode, wall, now, None, None)
    }
    fn begin_handshake_at(
        &mut self,
        peer: NodeId,
        mode: Mode,
        wall: u64,
        now: u64,
        address: Option<SocketAddr>,
        socket: Option<usize>,
    ) -> Result<PathId> {
        self.native_operation(|node| {
            node.begin_handshake_at_active(peer, mode, wall, now, address, socket)
        })
    }

    pub(crate) fn begin_handshake_at_active(
        &mut self,
        peer: NodeId,
        mode: Mode,
        wall: u64,
        now: u64,
        address: Option<SocketAddr>,
        socket: Option<usize>,
    ) -> Result<PathId> {
        self.begin_handshake_on_carrier(peer, mode, wall, now, (address, socket, None))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn begin_tcp_neighbor(
        &mut self,
        peer: NodeId,
        socket: usize,
        address: SocketAddr,
        wall: u64,
        now: u64,
    ) -> Result<PathId> {
        self.native_operation(|node| {
            node.begin_handshake_on_carrier(
                peer,
                Mode::NeighborAuth,
                wall,
                now,
                (Some(address), Some(socket), Some(true)),
            )
        })
    }

    fn begin_handshake_on_carrier(
        &mut self,
        peer: NodeId,
        mode: Mode,
        wall: u64,
        now: u64,
        (address, socket, tcp): (Option<SocketAddr>, Option<usize>, Option<bool>),
    ) -> Result<PathId> {
        self.check_native()?;
        if mode == Mode::NeighborAuth {
            self.path_runtime.check_neighbor_policy(peer)?;
            if let Some(address) = address {
                self.path_runtime
                    .check_policy_family(peer, address.is_ipv6())?;
            }
        }
        #[cfg(any(target_os = "linux", windows))]
        self.check_member_lease(peer, now, mode == Mode::EndToEnd)?;
        self.session_engine
            .check_begin_capacity(mode, &self.peering.member_limits(&self.limits))?;
        let next = if mode == Mode::NeighborAuth {
            peer
        } else {
            self.route_next(peer)?
        };
        let address = match address {
            Some(address)
                if mode == Mode::NeighborAuth
                    && self
                        .transports
                        .neighbors
                        .get(&peer)
                        .is_some_and(|n| n.endpoints.contains(&address)) =>
            {
                address
            }
            Some(_) => return Err(Error::Invalid("UNCONFIGURED_ENDPOINT")),
            None => match self.endpoint(next, now, None) {
                Ok(address) => address,
                Err(_) if mode == Mode::NeighborAuth && self.transports.require_hop_auth => *self
                    .transports
                    .neighbors
                    .get(&peer)
                    .and_then(|n| n.endpoints.iter().next())
                    .ok_or(Error::Path(bee_core::PathError::NoNeighbor))?,
                Err(error) => return Err(error),
            },
        };
        self.session_engine
            .check_peer_capacity(peer, &self.limits)?;
        let mut target = self.udp_endpoint(next, address)?;
        if let Some(socket) = socket {
            if self
                .transports
                .sockets
                .get(socket)
                .ok_or(Error::Invalid("NO_SOCKET"))?
                .local_addr()?
                .is_ipv6()
                != address.is_ipv6()
            {
                return Err(Error::Path(bee_core::PathError::SocketFamilyMismatch));
            }
            target.socket = socket;
        }
        let tcp_edge = self
            .transports
            .tcp
            .get(&(target.socket, address))
            .filter(|edge| {
                edge.peer == next
                    && (mode != Mode::NeighborAuth
                        || edge.allows_signal1(tcp::SignalRole::Initiator))
            });
        target.tcp = tcp.unwrap_or_else(|| {
            tcp_edge.is_some_and(|edge| {
                self.transports.tcp_only
                    || (socket.is_none()
                        && (mode == Mode::NeighborAuth || edge.ready && edge.until > now))
            })
        });
        if target.tcp && tcp_edge.is_none() {
            return Err(Error::Invalid("TCP_PEER_MISMATCH"));
        }
        self.session_engine
            .check_neighbor_busy(peer, mode, target.tcp)?;
        #[cfg(any(target_os = "linux", windows))]
        let ticket = if mode == Mode::NeighborAuth {
            self.enrollment
                .as_ref()
                .map(|state| state.own.encode())
                .transpose()?
        } else {
            None
        };
        #[cfg(not(any(target_os = "linux", windows)))]
        let ticket: Option<Vec<u8>> = None;
        let (id, mut half_open, payload) = SessionEngine::begin_signal(
            &self.identity,
            &self.trust,
            (peer, mode),
            (wall, now),
            target,
            ticket,
        )?;
        if mode == Mode::NeighborAuth && !target.tcp {
            half_open.udp_generation = self
                .transports
                .sockets
                .get(target.socket)
                .map(|socket| socket.generation());
        }
        let packet = self.sign_packet(next, peer, &payload, wall, now, Some(target))?;
        if let Err(error) = self.transmit(&packet, now) {
            let message_id: PathId = packet.bytes[9..25].try_into().expect("encoded header");
            self.pending.remove(&message_id);
            return Err(error);
        }
        self.session_engine.handshakes.insert(id, half_open);
        Ok(id)
    }
    /// Expire half-open initial handshakes that never completed. The lab controller does this
    /// itself; a native loop that never dials again would otherwise keep the peer marked busy
    /// and `discover_peers` would skip it forever after one unanswered probe.
    #[cfg(target_os = "linux")]
    pub fn expire_initial_handshakes(&mut self, now: u64) -> usize {
        let expired = self.session_engine.expire_initial_handshakes(now);
        if expired.is_empty() {
            return 0;
        }
        let count = expired.len();
        // This caller's own deadline: one dial that never answered, exactly like the tick's expiry.
        self.telemetry
            .add(crate::telemetry::Counter::DialTimeouts, count as u64);
        self.discard_initial_handshakes(&expired);
        count
    }
    pub(crate) fn discard_initial_handshakes(&mut self, ids: &BTreeSet<PathId>) {
        self.session_engine.discard_initial_handshakes(ids);
        if ids.is_empty() {
            return;
        }
        self.pending.retain(|_,p| {
            let Ok(frame)=bee_wire::envelope::SignedFrame::decode(&p.packet.bytes, bee_wire::envelope::STREAM_MAX) else{return true;};
            !matches!(Payload::decode(frame.header.message_type,frame.payload),Ok(Payload::Signal{id,step:1,..}) if ids.contains(&id))
        });
    }
    pub fn neighbor_epoch(&self, peer: NodeId) -> Option<EpochId> {
        self.session_engine.neighbor_epoch(peer)
    }
    pub fn session_epoch(&self, peer: NodeId) -> Option<EpochId> {
        self.session_engine.session_epoch(peer)
    }
    pub fn session_count(&self) -> usize {
        self.session_engine.session_count()
    }

    #[cfg(test)]
    pub(crate) fn signal(&mut self, e: &Envelope, wall: u64, now: u64) -> Result<Vec<Datagram>> {
        // A direct call carries no received bytes, so no peer Bench capability exists.
        self.signal_at(e, wall, now, (None, false), (false, None), false)
    }
    fn authorize_session(&self, mode: Mode, peer: NodeId, address: Option<Endpoint>) -> Result<()> {
        if mode == Mode::NeighborAuth {
            self.path_runtime.check_neighbor_policy(peer)?;
            if let Some(endpoint) = address {
                self.path_runtime
                    .check_policy_family(peer, endpoint.address.is_ipv6())?;
            }
        }
        Ok(())
    }

    pub(crate) fn session_failure(&mut self, failure: session_engine::Failure) -> Error {
        let (error, retry) = failure.into_parts();
        match retry {
            session_engine::Retry::PendingDelivery(id) => {
                self.pending.remove(&id);
            }
            session_engine::Retry::SameSignal(id) | session_engine::Retry::SameReady(id) => {
                debug_assert!(self.session_engine.handshakes.contains_key(&id));
            }
            session_engine::Retry::Never | session_engine::Retry::FreshBegin => {}
        }
        error
    }

    fn send_session_reply(
        &mut self,
        prepared: session_engine::Prepared,
        (next, peer): (NodeId, NodeId),
        address: Option<Endpoint>,
        announce: bool,
        (wall, now): (u64, u64),
    ) -> Result<(Datagram, session_engine::Prepared)> {
        let announce_pmtu = prepared.mode() == Mode::NeighborAuth
            && matches!(prepared.reply(), Some(Payload::SessionReady { .. }))
            && address.is_some_and(|endpoint| {
                !endpoint.tcp && self.transports.pmtu_platform_ready(endpoint.socket)
            });
        let packet = match self.sign_packet_with(
            next,
            peer,
            prepared.reply().expect("prepared reply"),
            (wall, now),
            address,
            (announce, announce_pmtu),
        ) {
            Ok(packet) => packet,
            Err(error) => {
                let failure = self.session_engine.send_failed(prepared, error, None);
                return Err(self.session_failure(failure));
            }
        };
        #[cfg(all(test, target_os = "windows"))]
        let sent = crate::native_io::windows_tests::fail_once(
            self.id(),
            crate::native_io::windows_tests::Fault::Reply,
        )
        .and_then(|()| self.transmit(&packet, now));
        #[cfg(not(all(test, target_os = "windows")))]
        let sent = self.transmit(&packet, now);
        if let Err(error) = sent {
            let message = packet.bytes[9..25].try_into().expect("signed header");
            let failure = self
                .session_engine
                .send_failed(prepared, error, Some(message));
            return Err(self.session_failure(failure));
        }
        if announce_pmtu
            && let Some(Payload::SessionReady { id, .. }) = prepared.reply()
            && let Some(handshake) = self.session_engine.handshakes.get_mut(id)
        {
            let signed = bee_wire::envelope::SignedFrame::decode(
                &packet.bytes,
                bee_wire::envelope::STREAM_MAX,
            )?;
            handshake.local_pmtu = bee_wire::control::session_ready_pmtu(signed.payload)?;
        }
        Ok((packet, prepared))
    }

    /// The Bench capability must come from the same verified READY bytes.
    pub(super) fn signal_at(
        &mut self,
        e: &Envelope,
        wall: u64,
        now: u64,
        arrival: (Option<Endpoint>, bool),
        (peer_bench, peer_pmtu): (bool, Option<u16>),
        noise_precharged: bool,
    ) -> Result<Vec<Datagram>> {
        let (address, udp_arrival) = arrival;
        let handshake_id = match &e.payload {
            Payload::Signal {
                mode: Mode::NeighborAuth,
                id,
                step: 2 | 3,
                ..
            } => Some(*id),
            Payload::SessionReady { id, .. } => Some(*id),
            _ => None,
        };
        if let Some(handshake) = handshake_id.and_then(|id| self.session_engine.handshakes.get(&id))
            && handshake.mode == Mode::NeighborAuth
            && !handshake.tcp
            && let Some(endpoint) = address
            && handshake.udp_generation
                != self
                    .transports
                    .sockets
                    .get(endpoint.socket)
                    .map(|socket| socket.generation())
        {
            return Err(Error::Invalid("HANDSHAKE_SOCKET_CHANGED"));
        }
        #[cfg(not(all(target_os = "linux", feature = "connectivity-dht")))]
        let _ = udp_arrival;
        let limits = self.peering.member_limits(&self.limits);
        match &e.payload {
            Payload::Signal {
                mode,
                id,
                step,
                noise,
                cookie,
                ticket,
                ..
            } => {
                if let Err(error) = self.session_engine.check_session_capacity(*mode, &limits) {
                    if noise_precharged {
                        self.admission.refund_handshake();
                    }
                    return Err(error);
                }
                #[cfg(any(target_os = "linux", windows))]
                if self.enrollment.is_some() && *mode == Mode::EndToEnd {
                    // Asymmetric Gossip may expose an origin before its return route converges.
                    // Never consume Noise state when no authenticated response can leave yet.
                    let next = self
                        .path_runtime
                        .routes
                        .get(&e.origin)
                        .copied()
                        .or_else(|| {
                            address
                                .filter(|a| {
                                    self.transports
                                        .neighbors
                                        .get(&e.origin)
                                        .is_some_and(|n| n.endpoints.contains(&a.address))
                                })
                                .map(|_| e.origin)
                        })
                        .ok_or(Error::Path(bee_core::PathError::NoPath))?;
                    self.check_member_lease(next, now, false)?;
                    self.endpoint(next, now, None)?;
                }
                if *step == 1 && !self.session_engine.cached_initial(e, address, now) {
                    SessionEngine::check_initial_noise(noise)?;
                    #[cfg(any(target_os = "linux", windows))]
                    let member = self.enrollment.is_some();
                    #[cfg(not(any(target_os = "linux", windows)))]
                    let member = false;
                    let introduction_proven = ticket.is_some()
                        && (*cookie != [0; 16]
                            || address.is_some_and(|a| {
                                self.transports.neighbors.get(&e.origin).is_some_and(|n| {
                                    n.validated
                                        .get(&(a.socket, a.address))
                                        .is_some_and(|until| *until > now)
                                })
                            }));
                    let (discard, result) =
                        self.session_engine
                            .initial_conflicts(session_engine::InitialContext {
                                local: self.id(),
                                peer: e.origin,
                                mode: *mode,
                                tcp: address.is_some_and(|a| a.tcp),
                                member,
                                introduction_proven,
                                placeholder: self.discovery_placeholder(e.origin),
                                live_tuple: self.live(now).contains(&e.origin),
                            });
                    self.discard_initial_handshakes(&discard);
                    if let Err(error) = result {
                        if noise_precharged {
                            self.admission.refund_handshake();
                        }
                        return Err(error);
                    }
                    if let Err(error) = self.session_engine.check_signal_resources(
                        e.origin,
                        *mode,
                        address.is_some_and(|a| a.tcp),
                        *id,
                        &limits,
                    ) {
                        if noise_precharged {
                            self.admission.refund_handshake();
                        }
                        return Err(error);
                    }
                    if !noise_precharged {
                        self.admission.handshake(now)?;
                    }
                    self.stats.noise_started += 1;
                }
                let accepted = self
                    .session_engine
                    .accept_signal(session_engine::SignalInput {
                        envelope: e,
                        identity: &self.identity,
                        trust: &self.trust,
                        address,
                        udp_generation: address
                            .filter(|endpoint| !endpoint.tcp)
                            .and_then(|endpoint| self.transports.sockets.get(endpoint.socket))
                            .map(|socket| socket.generation()),
                        wall,
                        now,
                        limits: &limits,
                    })
                    .map_err(|failure| self.session_failure(failure))?;
                if let Err(error) = self.authorize_session(*mode, e.origin, address) {
                    let failure = self.session_engine.authorization_failed(*id, error);
                    return Err(self.session_failure(failure));
                }
                let prepared = self
                    .session_engine
                    .prepare_signal(accepted)
                    .map_err(|failure| self.session_failure(failure))?;
                let next = if *mode == Mode::NeighborAuth {
                    e.origin
                } else {
                    self.path_runtime
                        .routes
                        .get(&e.origin)
                        .copied()
                        .or_else(|| {
                            address
                                .filter(|address| {
                                    self.transports
                                        .neighbors
                                        .get(&e.origin)
                                        .is_some_and(|n| n.endpoints.contains(&address.address))
                                })
                                .map(|_| e.origin)
                        })
                        .ok_or(Error::Path(bee_core::PathError::NoPath))?
                };
                let reply_address = address.filter(|a| {
                    self.transports
                        .neighbors
                        .get(&next)
                        .is_some_and(|n| n.endpoints.contains(&a.address))
                });
                let announce = matches!(prepared.reply(), Some(Payload::SessionReady { .. }))
                    && *mode == Mode::EndToEnd
                    && self.bench_announce();
                let target = if *step == 1 || *mode == Mode::NeighborAuth {
                    reply_address
                } else {
                    None
                };
                let (packet, prepared) = self.send_session_reply(
                    prepared,
                    (next, e.origin),
                    target,
                    announce,
                    (wall, now),
                )?;
                self.session_engine.sent(prepared, false);
                Ok(vec![packet])
            }
            Payload::SessionReady { id, .. } => {
                let mut prepared =
                    self.session_engine
                        .prepare_ready(session_engine::ReadyInput {
                            envelope: e,
                            address,
                            now,
                            bench: peer_bench && self.bench_announce(),
                            pmtu: if address.is_some_and(|endpoint| {
                                !endpoint.tcp
                                    && self.transports.pmtu_platform_ready(endpoint.socket)
                            }) {
                                peer_pmtu
                            } else {
                                None
                            },
                            max_sessions: limits.sessions,
                        })?;
                let mode = prepared.mode();
                if let Err(error) = self.authorize_session(mode, e.origin, address) {
                    let failure = self.session_engine.authorization_failed(*id, error);
                    return Err(self.session_failure(failure));
                }
                let publish_route = self
                    .transports
                    .neighbors
                    .get(&e.origin)
                    .is_some_and(|n| n.dynamic)
                    && !self.path_runtime.routes.contains_key(&e.origin);
                if publish_route && self.path_runtime.routes.len() >= 4096 {
                    return Err(Error::Path(bee_core::PathError::ResourceLimited));
                }
                // A second carrier must not rotate an already-live UDP seat's epoch.
                let keep_udp_epoch = mode == Mode::NeighborAuth
                    && prepared.tcp()
                    && !self.transports.tcp_only
                    && self.session_engine.hop_preferred.contains_key(&e.origin)
                    && self.transports.neighbors[&e.origin]
                        .validated
                        .values()
                        .any(|until| *until > now);
                #[cfg(target_os = "linux")]
                if mode == Mode::NeighborAuth && !keep_udp_epoch && self.kernel_relay_active() {
                    self.withdraw_relay_peer(e.origin, wall, now)?;
                }
                #[cfg(target_os = "linux")]
                if !keep_udp_epoch {
                    self.retain_kernel_endpoints(now, |hops| {
                        if mode == Mode::NeighborAuth {
                            hops.get(1) != Some(&e.origin)
                        } else {
                            hops.last() != Some(&e.origin)
                        }
                    });
                }
                let packets = if prepared.reply().is_some() {
                    let next = if mode == Mode::NeighborAuth {
                        e.origin
                    } else {
                        self.route_next(e.origin)?
                    };
                    let target = if mode == Mode::NeighborAuth {
                        address
                    } else {
                        None
                    };
                    let (packet, ready) = self.send_session_reply(
                        prepared,
                        (next, e.origin),
                        target,
                        mode == Mode::EndToEnd && self.bench_announce(),
                        (wall, now),
                    )?;
                    prepared = ready;
                    vec![packet]
                } else {
                    Vec::new()
                };
                let effects = self.session_engine.sent(prepared, keep_udp_epoch);
                #[cfg(any(target_os = "linux", windows))]
                if mode == Mode::EndToEnd
                    && let Some(enrollment) = &mut self.enrollment
                {
                    enrollment.controller.session_ready(e.origin);
                }
                if mode == Mode::NeighborAuth
                    && let Payload::SessionReady { epoch, .. } = &e.payload
                    && let Some(maximum) = peer_pmtu
                    && let Some(endpoint) = address.filter(|endpoint| {
                        !endpoint.tcp && self.transports.pmtu_platform_ready(endpoint.socket)
                    })
                    && let Some(socket) = self.transports.sockets.get(endpoint.socket)
                {
                    let key = PmtuKey {
                        peer: e.origin,
                        endpoint,
                        socket_generation: socket.generation(),
                        hop_epoch: *epoch,
                    };
                    self.session_engine.bind_pmtu(key, Some(maximum), None);
                }
                if mode == Mode::NeighborAuth
                    && let Payload::SessionReady { epoch, .. } = &e.payload
                    && let Some(handshake) = effects.handshake.as_ref()
                    && let Some(maximum) = handshake.local_pmtu
                    && let Some(endpoint) = address.filter(|endpoint| !endpoint.tcp)
                    && let Some(generation) = handshake.udp_generation
                {
                    let key = PmtuKey {
                        peer: e.origin,
                        endpoint,
                        socket_generation: generation,
                        hop_epoch: *epoch,
                    };
                    self.session_engine.bind_pmtu(key, None, Some(maximum));
                }
                // 消费这份握手效果的两处都在 Linux：DHT 的成员就绪通知与映射的入向证据。
                #[cfg(all(
                    target_os = "linux",
                    any(feature = "connectivity-dht", feature = "connectivity-mapping")
                ))]
                let h = effects.handshake.expect("committed READY");
                #[cfg(not(all(
                    target_os = "linux",
                    any(feature = "connectivity-dht", feature = "connectivity-mapping")
                )))]
                let _ = effects.handshake;
                if publish_route {
                    self.path_runtime.routes.insert(e.origin, e.origin);
                }
                if mode == Mode::NeighborAuth {
                    #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
                    if h.initiator
                        && let Some(remote) = h.address
                        && let Payload::SessionReady { epoch, .. } = &e.payload
                    {
                        self.discovery_neighbor_ready(
                            h.peer,
                            (h.socket, remote),
                            *id,
                            *epoch,
                            (
                                address.map(|endpoint| (endpoint.socket, endpoint.address)),
                                udp_arrival,
                            ),
                            now,
                        );
                    }
                    if let Some(endpoint) = address.filter(|endpoint| endpoint.tcp) {
                        let edge = self
                            .transports
                            .tcp
                            .get_mut(&(endpoint.socket, endpoint.address))
                            .expect("confirmed stream");
                        edge.until = now.saturating_add(60_000);
                        edge.ready = true;
                    }
                    #[cfg(any(target_os = "linux", windows))]
                    if !keep_udp_epoch {
                        self.announce_to_neighbor(e.origin, wall, now);
                    }
                    if let Some(old) = effects.retired_epoch {
                        #[cfg(any(target_os = "linux", windows))]
                        if let Some(enrollment) = &mut self.enrollment {
                            enrollment.controller.relay_rekeyed(e.origin);
                        }
                        self.forget_udp_pmtu(|key| key.peer == e.origin && key.hop_epoch == old);
                        self.transports.rebindings.invalidate_epoch(old);
                        self.rebind_prune();
                    }
                }
                // Only a peer-initiated path arriving on the mapping's socket proves ingress.
                #[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
                if !h.initiator
                    && mode == Mode::NeighborAuth
                    && udp_arrival
                    && let Some(arrival) = address
                {
                    self.port_mapping_inbound_path(arrival.socket);
                }
                Ok(packets)
            }
            _ => Err(Error::Invalid("BAD_SIGNAL")),
        }
    }

    /// 只有实现测速收发的成员运行时才宣告此能力。
    fn bench_announce(&self) -> bool {
        cfg!(any(target_os = "linux", windows))
    }

    pub(crate) fn rotate_cookies(&mut self, now: u64) -> Result<()> {
        self.stats.cookie_key_rotations += u64::from(self.session_engine.rotate_cookies(now)?);
        Ok(())
    }
}
