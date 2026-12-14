use super::Node;
use crate::*;

pub(crate) struct Neighbor {
    pub(crate) mtus: BTreeMap<Endpoint, usize>,
    /// Endpoints handed to `add_peer`; a rebind candidate never becomes one of these.
    pub(crate) configured: BTreeSet<SocketAddr>,
    /// Configured and temporarily admitted destinations with their validation deadline.
    pub(crate) endpoints: BTreeMap<SocketAddr, u64>,
    pub(crate) validated: BTreeMap<(usize, SocketAddr), u64>,
    pub(crate) dynamic: bool,
    pub(crate) output: Bucket,
    pub(crate) signatures: Bucket,
    pub(crate) probes: BTreeMap<Endpoint, metrics::ProbeMetrics>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Endpoint {
    pub(crate) address: SocketAddr,
    pub(crate) socket: usize,
    pub(crate) tcp: bool,
}

impl Endpoint {
    pub(crate) fn kind(self) -> TransportKind {
        match (self.tcp, self.address.is_ipv6()) {
            (false, false) => TransportKind::Udp4,
            (false, true) => TransportKind::Udp6,
            (true, false) => TransportKind::Tcp4,
            (true, true) => TransportKind::Tcp6,
        }
    }
}

/// Signed challenge bytes kept outside `pending`: a retransmission repeats the identical
/// MessageID and signature, yet is charged against candidate credit every single time.
pub(crate) struct RebindProbe {
    pub(crate) packet: Datagram,
    pub(crate) next_at: u64,
    pub(crate) attempt: usize,
}
pub(crate) struct Challenge {
    pub(crate) peer: NodeId,
    pub(crate) tcp: bool,
    pub(crate) address: SocketAddr,
    pub(crate) socket: usize,
    pub(crate) value: [u8; 16],
    pub(crate) path: PathId,
    pub(crate) candidate: u32,
    pub(crate) message_id: PathId,
    pub(crate) sent_at: Option<u64>,
    pub(crate) retransmitted: bool,
    pub(crate) expires: u64,
}

impl Node {
    pub(crate) fn reserve_discovery_tuple(
        &mut self,
        peer: NodeId,
        address: SocketAddr,
    ) -> Result<(bool, bool)> {
        self.transports
            .reserve_discovery_tuple(peer, address, &self.limits)
    }

    /// Only locally configured endpoints may be probed or used as a forwarding destination.
    pub fn add_peer(&mut self, id: NodeId, addresses: Vec<SocketAddr>) -> Result<()> {
        self.native_operation(|node| node.add_peer_active(id, addresses))
    }

    fn add_peer_active(&mut self, id: NodeId, addresses: Vec<SocketAddr>) -> Result<()> {
        self.check_native()?;
        self.trust.member(&id)?;
        if id == self.id()
            || self.transports.neighbors.len() >= self.limits.neighbors
            || addresses.is_empty()
            || addresses.len() > MAX_NEIGHBOR_ENDPOINTS
        {
            return Err(Error::Invalid("BAD_NEIGHBOR"));
        }
        for address in &addresses {
            if (!self.transports.require_hop_auth && !address.ip().is_loopback())
                || self.peering.occupies(*address)
                || !self.peer_address_permitted(id, *address)
                || address.port() == 0
                || address.ip().is_unspecified()
                || address.ip().is_multicast()
                || self
                    .transports
                    .neighbors
                    .values()
                    .any(|p| p.endpoints.contains_key(address))
            {
                return Err(Error::Invalid("BAD_OR_DUPLICATE_ENDPOINT"));
            }
        }
        self.transports.insert_neighbor(id, addresses, &self.limits);
        self.path_runtime.routes.insert(id, id);
        Ok(())
    }
    pub fn set_route(&mut self, destination: NodeId, next: NodeId) -> Result<()> {
        self.native_operation(|node| node.set_route_active(destination, next))
    }

    fn set_route_active(&mut self, destination: NodeId, next: NodeId) -> Result<()> {
        self.check_native()?;
        #[cfg(target_os = "linux")]
        if let Some(permit) = &self.native_io.native {
            permit.core().check_identity(destination)?;
            permit.core().check_identity(next)?;
        }
        self.trust.member(&destination)?;
        if !self.transports.neighbors.contains_key(&next) {
            return Err(Error::Invalid("NO_NEIGHBOR"));
        }
        if !self.path_runtime.routes.contains_key(&destination)
            && self.path_runtime.routes.len() >= 4096
        {
            return Err(Error::Invalid("ROUTE_RESOURCE_LIMITED"));
        }
        self.path_runtime.routes.insert(destination, next);
        Ok(())
    }
    pub(crate) fn live(&self, now: u64) -> BTreeSet<NodeId> {
        self.transports.live(now, |endpoint| {
            self.path_runtime.endpoint_family_rank(endpoint)
        })
    }
    pub(crate) fn links(&self, now: u64) -> BTreeMap<NodeId, IngressMode> {
        self.transports
            .links(now, &self.session_engine.hop_preferred, |endpoint| {
                self.path_runtime.endpoint_family_rank(endpoint)
            })
    }
    pub(crate) fn epochs(&self) -> BTreeSet<(NodeId, EpochId)> {
        self.session_engine.epochs()
    }
    pub(crate) fn endpoint(
        &self,
        next: NodeId,
        now: u64,
        ipv6: Option<bool>,
    ) -> Result<SocketAddr> {
        Ok(self.ready_endpoint(next, now, ipv6)?.address)
    }

    pub(crate) fn ready_transports(
        &self,
        peer: NodeId,
        now: u64,
    ) -> impl Iterator<Item = (Endpoint, u64)> + '_ {
        self.transports.ready_transports(peer, now)
    }
    pub(crate) fn ready_endpoint(
        &self,
        peer: NodeId,
        now: u64,
        ipv6: Option<bool>,
    ) -> Result<Endpoint> {
        self.transports.ready_endpoint(peer, now, ipv6, |endpoint| {
            self.path_runtime.endpoint_family_rank(endpoint)
        })
    }
    pub(crate) fn ready_data_endpoint(
        &self,
        peer: NodeId,
        now: u64,
        ipv6: Option<bool>,
    ) -> Result<Endpoint> {
        let rank = |endpoint| self.path_runtime.endpoint_family_rank(endpoint);
        let select = |family| {
            self.transports.ready_data_endpoint(
                peer,
                now,
                family,
                &self.session_engine.hop_preferred,
                rank,
            )
        };
        let preferred = select(ipv6)?;
        // 同优先级双栈出口按实际确认的帧预算选族，不随本包长度逐包换路。
        // 指定地址族、已确认的重绑定及 TCP 仍按原规则选择。
        if ipv6.is_none()
            && !preferred.tcp
            && self
                .transports
                .rebind_selected
                .get(&(peer, preferred.socket as u32))
                != Some(&preferred.address)
            && let Ok(other) = select(Some(!preferred.address.is_ipv6()))
            && !other.tcp
            && rank(other) == rank(preferred)
            && let (Ok(current), Ok(alternate)) = (
                self.outbound_budget(peer, preferred, now),
                self.outbound_budget(peer, other, now),
            )
            && alternate > current
        {
            return Ok(other);
        }
        Ok(preferred)
    }
    pub(super) fn ready_control_endpoint(&self, peer: NodeId, now: u64) -> Result<Endpoint> {
        self.transports.ready_control_endpoint(
            peer,
            now,
            &self.session_engine.hop_preferred,
            |endpoint| self.path_runtime.endpoint_family_rank(endpoint),
        )
    }
    pub(super) fn ready_forward_endpoint(
        &self,
        peer: NodeId,
        now: u64,
        len: usize,
        ipv6: Option<bool>,
    ) -> Result<Endpoint> {
        self.transports.ready_forward_endpoint(
            peer,
            now,
            len,
            ipv6,
            &self.session_engine.hop_preferred,
            |endpoint| self.path_runtime.endpoint_family_rank(endpoint),
        )
    }
    pub(super) fn validated_until(&self, peer: NodeId, endpoint: Endpoint) -> Option<u64> {
        self.transports.validated_until(peer, endpoint)
    }
    pub(crate) fn route_next(&self, to: NodeId) -> Result<NodeId> {
        self.path_runtime
            .routes
            .get(&to)
            .copied()
            .ok_or(Error::Invalid("NO_CONTROL_ROUTE"))
    }
    pub(crate) fn udp_endpoint(&self, next: NodeId, address: SocketAddr) -> Result<Endpoint> {
        self.transports.udp_endpoint(next, address)
    }
    #[cfg(test)]
    pub(crate) fn validate_transport(
        &mut self,
        peer: NodeId,
        endpoint: Endpoint,
        until: u64,
    ) -> Result<()> {
        self.transports.validate_transport(peer, endpoint, until)
    }
    pub(crate) fn tuple_owner(&self, address: SocketAddr) -> Option<NodeId> {
        self.transports.tuple_owner(address)
    }
    pub(super) fn discovery_placeholder(&self, peer: NodeId) -> bool {
        self.transports.discovery_placeholder(peer)
    }
    /// Read-only HOP precheck for DATA from a tuple this Node has not validated. Only a genuine
    /// MAC of the Label's fixed key can create a bounded candidate; the triggering frame is still
    /// dropped here, never replayed, forwarded, rewritten or cached, and no failure is answered.
    pub(super) fn rebind_observe(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let local = self
            .transports
            .sockets
            .get(socket_index)
            .ok_or(Error::Invalid("NO_SOCKET"))?
            .local_addr()?;
        // Cheapest checks first, and both before any rate-limited table: an unknown Label must not
        // occupy an active-label limiter, and a revoked or unknown ingress Peer falls out as an
        // unknown tuple exactly like queued DATA from it always did. A Relay is
        // `relay=true/data=false`, so endpoint DATA permission is not re-checked here; Label/Path
        // authorization stays its only owner.
        let (_, label) = bee_wire::hop_fields(bytes)?;
        let (peer, label_epoch) = match self.path_runtime.paths.labels.get(label) {
            Ok(binding) => (
                binding.ingress,
                match binding.mode {
                    IngressMode::HopAuth { epoch } => Some(epoch),
                    IngressMode::TrustedLab => None,
                },
            ),
            Err(_) => return Err(Error::Invalid("UNKNOWN_ENDPOINT")),
        };
        #[cfg(target_os = "linux")]
        if let Some(permit) = &self.native_io.native
            && permit.core().discovery_peers()
            && local.is_ipv4()
            && address.is_ipv4()
        {
            permit
                .core()
                .check_discovery_peer(bee_core::native::Protocol::Udp, peer, address)?;
        }
        if self.trust.member(&peer).is_err() || !self.transports.neighbors.contains_key(&peer) {
            return Err(Error::Invalid("UNKNOWN_ENDPOINT"));
        }
        if let Some(epoch) = label_epoch
            && self.session_engine.hop_preferred.get(&peer).copied() != Some(epoch)
        {
            return Err(Error::Invalid("UNKNOWN_ENDPOINT"));
        }
        let ingress = self.path_runtime.paths.labels.preview_candidate_ms(
            self.trust.network,
            bytes,
            now,
            &self.path_runtime.policy,
        )?;
        if ingress.peer != peer || label_epoch.is_some_and(|epoch| epoch != ingress.hop_epoch) {
            return Err(Error::Invalid("UNKNOWN_ENDPOINT"));
        }
        self.check_data_access(
            ingress.path,
            peer,
            self.path_runtime.paths.labels.get(label)?.action,
            now,
        )?;
        if self.tuple_owner(address).is_some_and(|owner| owner != peer) {
            return Err(Error::Invalid("UNKNOWN_ENDPOINT"));
        }
        if !self.label_rates.contains_key(&label) && self.label_rates.len() >= self.limits.labels {
            return Err(Error::Invalid("LABEL_RATE_RESOURCE_LIMITED"));
        }
        let rate = self.limits.label;
        if !self
            .label_rates
            .entry(label)
            .or_insert_with(|| Bucket::new(rate.burst, rate.per_second))
            .take(1, now)
        {
            return Err(Error::Invalid("LABEL_RATE_LIMITED"));
        }
        let socket = socket_index as u32;
        // Expired descriptors must be reaped before the lookup, otherwise the first packet of a
        // batch would still be credited to a candidate whose challenge deadline has already passed.
        self.rebind_gc(now);
        #[cfg(target_os = "linux")]
        let permit = &self.native_io.native;
        let transport = self.transports.rebind_observe_candidate(
            RebindObservation {
                ingress,
                peer,
                socket,
                local,
                address,
                received_len: bytes.len(),
                now,
                network: self.trust.network,
            },
            &mut self.stats,
            || {
                #[cfg(target_os = "linux")]
                {
                    if let Some(permit) = permit {
                        permit.core().interface_index(local.ip())
                    } else {
                        Ok(socket)
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    Ok(socket)
                }
            },
        )?;
        // Credit may still be short for a signed Probe; the candidate then waits for more
        // authenticated bytes instead of widening the 3x bound.
        let _ = self.rebind_probe(transport, wall, now);
        // The source tuple is still not a validated transport, so the frame is dropped as such.
        Err(Error::Invalid("UNKNOWN_ENDPOINT"))
    }

    /// Signs and caches one challenge. The cached bytes keep their MessageID and signature across
    /// retransmissions, and every attempt is charged again against the candidate's 3x credit.
    fn rebind_probe(&mut self, transport: TransportPathId, wall: u64, now: u64) -> Result<()> {
        let Some(challenge) = self.transports.probe_challenge(transport)? else {
            return Ok(());
        };
        let payload = Payload::Probe {
            id: challenge.id,
            path: challenge.path,
            challenge: challenge.token,
            candidate: challenge.candidate_id,
        };
        let socket = usize::try_from(challenge.socket).map_err(|_| Error::Invalid("NO_SOCKET"))?;
        // Cheapest possible gate first: a read-only credit check on the exact encoded length. Insufficient
        // credit must not even spend an admission.retry token, because the candidate then simply waits
        // for more authenticated bytes and no budget is refunded or invented.
        let len = self.control_frame_len(&payload)?;
        self.transports.rebind_credit_allows(transport, len, now)?;
        // Credit is available: charge the hierarchical retry budget, then the candidate's 3x
        // credit, and only then pay for the signature.
        self.admission
            .retry(challenge.remote_addr.ip(), now, &self.limits)?;
        self.transports
            .rebindings
            .reserve_probe(transport, len, now)?;
        // Reserved against the exact signed length, so the 3x bound is charged real wire bytes.
        let bytes = self.signer.encode(
            &self.identity,
            self.trust.network,
            challenge.peer,
            &payload,
            wall,
        )?;
        if bytes.len() != usize::from(len) {
            return Err(Error::Invalid("CONTROL_TOO_LARGE"));
        }
        let packet = Datagram {
            next: challenge.peer,
            tcp: false,
            address: challenge.remote_addr,
            socket,
            bytes,
        };
        self.transmit_on(
            challenge.peer,
            Endpoint {
                address: packet.address,
                socket,
                tcp: false,
            },
            &packet.bytes,
            now,
            None,
        )?;
        self.transports
            .record_probe(transport, packet, now, len, &mut self.stats);
        Ok(())
    }

    /// Exact wire length of a signed frame before signing it, so both the credit check and the rate
    /// gate can run ahead of the expensive encode.
    pub(super) fn control_frame_len(&self, payload: &Payload) -> Result<u16> {
        let body = bee_core::control::BODY_MIN
            .checked_add(payload.encode()?.len())
            .ok_or(Error::Invalid("CONTROL_TOO_LARGE"))?;
        let total = bee_core::control::HEADER
            .checked_add(body)
            .ok_or(Error::Invalid("CONTROL_TOO_LARGE"))?;
        u16::try_from(total).map_err(|_| Error::Invalid("CONTROL_TOO_LARGE"))
    }

    /// Times out candidates and retransmits cached probes with the identical signed bytes, charging
    /// every retransmission again so a retry can never outgrow the candidate's 3x credit.
    pub(super) fn rebind_tick(&mut self, now: u64) -> Result<()> {
        for transport in self.transports.due_rebind_probes(now) {
            let Some((packet, len, attempt, next_at)) =
                self.transports.prepare_rebind_retry(transport, now)?
            else {
                continue;
            };
            self.transmit(&packet, now)?;
            self.transports
                .finish_rebind_retry(transport, len, attempt, next_at, &mut self.stats);
        }
        self.rebind_gc(now);
        Ok(())
    }

    pub(super) fn rebind_pending_for(
        &mut self,
        message_type: u8,
        payload: &[u8],
        endpoint: Endpoint,
        now: u64,
    ) -> Result<bee_core::rebind::Pending> {
        self.transports.rebind_pending_for(
            message_type,
            payload,
            endpoint,
            now,
            self.trust.network,
            &mut self.stats,
        )
    }
    pub(super) fn rebind_ack_mismatch(
        &mut self,
        ingress: NodeId,
        endpoint: Endpoint,
        payload: &Payload,
        now: u64,
    ) {
        self.transports.rebind_ack_mismatch(
            ingress,
            endpoint,
            payload,
            now,
            self.trust.network,
            &mut self.stats,
        );
    }
    /// Re-checks every fact the challenge depended on, then commits in one transaction. Session,
    /// Counter, Path, Label and Hop keys are untouched: only the Neighbor tuple changes.
    pub(super) fn rebind_confirm(
        &mut self,
        pending: bee_core::rebind::Pending,
        now: u64,
    ) -> Result<()> {
        let challenge = pending.challenge;
        let Ok(binding) = self.path_runtime.paths.labels.get(challenge.label).cloned() else {
            self.stats.rebind_rejected += 1;
            return Err(Error::Invalid("REBIND_CONTEXT_STALE"));
        };
        let usable = binding.scope == SessionScope::Member(self.trust.network)
            && matches!(binding.state, LabelState::Active | LabelState::Draining)
            && binding.lease_until > now / 1000
            && binding.ingress == challenge.peer
            && binding.path == challenge.path
            && binding.generation == challenge.path_generation
            && binding.mode
                == (IngressMode::HopAuth {
                    epoch: challenge.hop_epoch,
                })
            && self
                .session_engine
                .hop_preferred
                .get(&challenge.peer)
                .copied()
                == Some(challenge.hop_epoch);
        // Membership is existence only for the ingress Peer: a legitimate Relay is
        // `relay=true/data=false` and must stay usable as a hop. Endpoint DATA permission is the
        // single owner of the two real roles below, never a blanket neighbour permission.
        let member = self.trust.member(&challenge.peer).is_ok();
        let roles = match binding.action {
            Action::Forward { next, .. } => {
                self.trust.member(&self.id()).is_ok_and(|local| local.relay)
                    && self.trust.member(&next).is_ok()
                    && self.live(now).contains(&next)
            }
            // A delivery label answers for the path origin, not for its adjacent hop.
            Action::Deliver { peer: origin, .. } => {
                self.trust.member(&self.id()).is_ok_and(|local| local.data)
                    && self.trust.member(&origin).is_ok_and(|origin| origin.data)
            }
        };
        let transports = &mut self.transports;
        let stats = &mut self.stats;
        let policy = &mut self.path_runtime.policy;
        #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
        let discovery = &mut self.discovery;
        transports.rebind_confirm(
            challenge,
            now,
            usable && member && roles,
            stats,
            |peer, socket| {
                #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
                connectivity::discovery::forget_transport(discovery, peer, Some(socket));
                #[cfg(not(all(target_os = "linux", feature = "connectivity-dht")))]
                let _ = socket;
                policy.live_neighbors.insert(peer);
            },
        )?;
        self.forget_udp_pmtu(|key| {
            key.peer == challenge.peer && key.endpoint.socket == challenge.socket as usize
        });
        Ok(())
    }

    pub(super) fn rebind_prune(&mut self) {
        self.transports.rebind_prune();
    }
    fn rebind_drop_peer(&mut self, peer: NodeId) {
        self.transports.rebind_drop_peer(peer, self.trust.network);
    }
    pub(crate) fn rebind_gc(&mut self, now: u64) {
        let handshakes = self
            .session_engine
            .handshakes
            .values()
            .filter_map(|handshake| handshake.address.map(|address| (handshake.peer, address)));
        self.transports.rebind_gc(now, handshakes);
    }
    pub fn probe_all(&mut self, wall: u64, now: u64) -> Result<()> {
        self.native_operation(|node| node.probe_all_active(wall, now))
    }

    fn probe_all_active(&mut self, wall: u64, now: u64) -> Result<()> {
        self.check_native()?;
        let mut targets = Vec::new();
        for (&peer, n) in &self.transports.neighbors {
            if !self.transports.tcp_only && !self.transports.require_hop_auth {
                // Trusted lab has signed probes without a prior NeighborAuth exchange.
                targets.extend(n.configured.iter().filter_map(|&address| {
                    self.udp_endpoint(peer, address)
                        .ok()
                        .map(|endpoint| (peer, endpoint))
                }));
            }
            targets.extend(
                self.ready_transports(peer, now)
                    .map(|(endpoint, _)| (peer, endpoint)),
            );
        }
        targets.sort_unstable();
        targets.dedup();
        for (peer, endpoint) in targets {
            #[cfg(any(target_os = "linux", windows))]
            if self.enrollment.is_some() && self.neighbor_epoch(peer).is_none() {
                continue;
            }
            let address = endpoint.address;
            if self.challenges.values().any(|c| {
                c.peer == peer
                    && c.tcp == endpoint.tcp
                    && c.socket == endpoint.socket
                    && c.address == address
                    && c.expires > now
            }) {
                continue;
            }
            if self.challenges.len() >= 128 {
                return Err(Error::Invalid("PROBE_RESOURCE_LIMITED"));
            }
            let id = random()?;
            let challenge = random()?;
            let payload = Payload::Probe {
                id,
                path: [0; 16],
                challenge,
                candidate: 0,
            };
            let packet = self.sign_packet(peer, peer, &payload, wall, now, Some(endpoint))?;
            let message_id = packet.bytes[9..25].try_into().expect("encoded header");
            self.challenges.insert(
                id,
                Challenge {
                    peer,
                    address,
                    tcp: packet.tcp,
                    socket: packet.socket,
                    value: challenge,
                    path: [0; 16],
                    candidate: 0,
                    message_id,
                    sent_at: None,
                    retransmitted: false,
                    expires: now + {
                        #[cfg(target_os = "linux")]
                        {
                            if self.enrollment.is_some() {
                                5000
                            } else {
                                10_000
                            }
                        }
                        #[cfg(not(target_os = "linux"))]
                        {
                            10_000
                        }
                    },
                },
            );
            self.transmit(&packet, now)?;
            if let Some(challenge) = self.challenges.get_mut(&id) {
                challenge.sent_at = Some(now);
            }
        }
        self.last_probe = now;
        Ok(())
    }
    pub(super) fn observe_neighbor_probe(
        &mut self,
        peer: NodeId,
        endpoint: Endpoint,
        received: bool,
        rtt_us: Option<u32>,
    ) {
        if let Some(neighbor) = self.transports.neighbors.get_mut(&peer)
            && (neighbor.probes.contains_key(&endpoint) || neighbor.probes.len() < 128)
        {
            neighbor
                .probes
                .entry(endpoint)
                .or_default()
                .observe(received, rtt_us);
        }
    }

    pub(crate) fn refresh_validated_transport(
        &mut self,
        peer: NodeId,
        endpoint: Endpoint,
        now: u64,
    ) -> Result<()> {
        self.transports
            .refresh_validated_transport(peer, endpoint, now)
    }

    /// One failed tuple must not retire the other family's Hop/Session or validated tuple.
    pub(crate) fn withdraw_endpoint(&mut self, peer: NodeId, endpoint: Endpoint, now: u64) {
        if endpoint.tcp {
            self.retire_tcp(peer, endpoint);
            return;
        }
        #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
        self.discovery_forget_transport(peer, Some(endpoint.socket));
        self.forget_udp_pmtu(|key| key.peer == peer && key.endpoint == endpoint);
        if let Some(neighbor) = self.transports.neighbors.get_mut(&peer) {
            neighbor
                .validated
                .remove(&(endpoint.socket, endpoint.address));
            if !neighbor
                .validated
                .iter()
                .any(|((_, address), until)| *address == endpoint.address && *until > now)
                && let Some(until) = neighbor.endpoints.get_mut(&endpoint.address)
            {
                *until = 0;
            }
        }
    }

    pub fn mark_down(&mut self, peer: NodeId, wall: u64, now: u64) {
        #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
        self.discovery_forget_transport(peer, None);
        self.path_runtime.paths.observe_time(wall, now / 1000);
        let dead: Vec<_> = self
            .transports
            .tcp
            .iter()
            .filter_map(|(&(socket, address), edge)| {
                (edge.peer == peer).then_some(Endpoint {
                    socket,
                    address,
                    tcp: true,
                })
            })
            .collect();
        for endpoint in dead {
            self.retire_tcp(peer, endpoint);
        }
        self.path_runtime.policy.live_neighbors.remove(&peer);
        self.session_engine.hop_preferred.remove(&peer);
        self.last_maintenance = None;
        // A lost Neighbor cannot keep a challenge or a queued probe, and its old verified tuple
        // stops being a destination until the peer is validated again.
        self.rebind_drop_peer(peer);
        if let Some(n) = self.transports.neighbors.get_mut(&peer) {
            n.validated.clear();
            for until in n.endpoints.values_mut() {
                *until = 0;
            }
        }
        #[cfg(target_os = "linux")]
        let effects = if self.enrollment.is_some() {
            self.path_runtime
                .paths
                .invalidate_neighbor(peer, now / 1000)
        } else {
            self.path_runtime.paths.invalidate(peer, now / 1000)
        };
        #[cfg(not(target_os = "linux"))]
        let effects = self.path_runtime.paths.invalidate(peer, now / 1000);
        for effect in effects {
            if self.effects(vec![effect], None, wall, now).is_err() {
                self.stats.control_errors += 1;
            }
        }
    }
    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn retire_peer_business(&mut self, peer: NodeId, wall: u64, now: u64) {
        self.session_engine
            .sessions
            .retain(|(owner, _), _| *owner != peer);
        self.session_engine.preferred.remove(&peer);
        self.session_engine
            .handshakes
            .retain(|_, h| h.mode != Mode::EndToEnd || h.peer != peer);
        self.reassembler
            .remove_scoped_peer(SessionScope::Member(self.trust.network), peer);
        self.inbox.retain(|r| r.peer != peer);
        self.challenges.retain(|_, c| c.peer != peer);
        self.responses.retain(|(origin, _), _| *origin != peer);
        let paths = &self.path_runtime.paths;
        self.pending.retain(|_, p| {
            let Ok(f) = bee_wire::envelope::SignedFrame::decode(
                &p.packet.bytes,
                bee_wire::envelope::STREAM_MAX,
            ) else {
                return false;
            };
            f.recipient != &peer
                && bee_core::identity::node_id(f.origin_public) != peer
                && !Payload::decode(f.header.message_type, f.payload)
                    .ok()
                    .and_then(|p| p.path())
                    .is_some_and(|(id, _)| paths.contains_hop(id, peer))
        });
        for effect in self.path_runtime.paths.invalidate(peer, now / 1000) {
            if self.effects(vec![effect], None, wall, now).is_err() {
                self.stats.control_errors += 1;
            }
        }
    }

    #[cfg(any(test, feature = "test-harness"))]
    pub fn revoke_member(&mut self, peer: NodeId, wall: u64, now: u64) {
        #[cfg(target_os = "linux")]
        if let Some(e) = self.enrollment.as_mut()
            && let Err(error) = e.authorization.deny(peer)
        {
            #[cfg(feature = "connectivity-dht")]
            self.withdraw_native_discovery();
            #[cfg(feature = "connectivity-mapping")]
            self.port_mapping_stop_native();
            self.stats.control_errors += 1;
            self.record_drop(error);
        }
        self.retire_member(peer, wall, now);
    }
    /// 撤销成员租约时同步清除其会话、转发表和排队流量。
    #[cfg(any(test, feature = "test-harness", target_os = "linux", windows))]
    pub(crate) fn retire_member(&mut self, peer: NodeId, wall: u64, now: u64) {
        #[cfg(all(
            target_os = "linux",
            any(feature = "connectivity-dht", feature = "connectivity-mapping")
        ))]
        if peer == self.id() {
            #[cfg(feature = "connectivity-dht")]
            self.withdraw_native_discovery();
            #[cfg(feature = "connectivity-mapping")]
            self.port_mapping_stop_native();
        }
        #[cfg(any(target_os = "linux", windows))]
        if self.enrollment.is_some() && peer == self.id() {
            self.session_engine.sessions.clear();
            self.session_engine.preferred.clear();
            self.session_engine.handshakes.clear();
            self.session_engine.hop_preferred.clear();
        }
        #[cfg(any(target_os = "linux", windows))]
        self.withdraw_topology(peer);
        self.trust.members.remove(&peer);
        let paths = &self.path_runtime.paths;
        let local_revoked = peer == self.id();
        let allowed = |packet: &Datagram| {
            if local_revoked || packet.next == peer {
                return false;
            }
            let Ok(frame) = bee_wire::envelope::SignedFrame::decode(
                &packet.bytes,
                bee_wire::envelope::STREAM_MAX,
            ) else {
                return false;
            };
            if bee_core::identity::node_id(frame.origin_public) == peer || frame.recipient == &peer
            {
                return false;
            }
            let Ok(payload) = Payload::decode(frame.header.message_type, frame.payload) else {
                return false;
            };
            !payload
                .path()
                .is_some_and(|(path, _)| paths.contains_hop(path, peer))
        };
        self.pending.retain(|_, pending| allowed(&pending.packet));
        self.responses.retain(|(origin, _), cached| {
            if local_revoked || *origin == peer {
                return false;
            }
            cached.output.retain(&allowed);
            true
        });
        self.session_engine.handshakes.retain(|_, h| h.peer != peer);
        self.challenges.retain(|_, c| c.peer != peer);
        self.candidates.retain(|(origin, _), _| *origin != peer);
        self.path_runtime
            .routes
            .retain(|destination, next| *destination != peer && *next != peer);
        self.inbox
            .retain(|received| !local_revoked && received.peer != peer);
        self.session_engine
            .sessions
            .retain(|(owner, _), _| *owner != peer);
        if local_revoked {
            self.reassembler
                .retain_scoped_epochs(SessionScope::Member(self.trust.network), &BTreeSet::new());
        } else {
            self.reassembler
                .remove_scoped_peer(SessionScope::Member(self.trust.network), peer);
        }
        self.session_engine.preferred.remove(&peer);
        self.mark_down(peer, wall, now);
        #[cfg(any(target_os = "linux", windows))]
        if self.enrollment.is_some() {
            for effect in self.path_runtime.paths.invalidate(peer, now / 1000) {
                if self.effects(vec![effect], None, wall, now).is_err() {
                    self.stats.control_errors += 1;
                }
            }
        }
    }
}

pub(crate) fn address_fields(address: SocketAddr) -> (u8, u16, [u8; 16]) {
    match address.ip() {
        std::net::IpAddr::V4(ip) => {
            let mut bytes = [0; 16];
            bytes[12..].copy_from_slice(&ip.octets());
            (4, address.port(), bytes)
        }
        std::net::IpAddr::V6(ip) => (6, address.port(), ip.octets()),
    }
}

pub(crate) fn socket_address(family: u8, port: u16, ip: [u8; 16]) -> Result<SocketAddr> {
    let ip = match family {
        4 if ip[..12] == [0; 12] => std::net::IpAddr::V4(std::net::Ipv4Addr::from(
            <[u8; 4]>::try_from(&ip[12..]).expect("fixed size"),
        )),
        6 => std::net::IpAddr::V6(std::net::Ipv6Addr::from(ip)),
        _ => return Err(Error::Invalid("BAD_CANDIDATE_ADDRESS")),
    };
    if port == 0 {
        return Err(Error::Invalid("BAD_CANDIDATE_PORT"));
    }
    Ok(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod probe_tests {
    use super::*;
    use crate::experiment::{WALL, pump};
    use bee_core::identity::{Identity, Trust};

    fn pair() -> Vec<Node> {
        let identities = [Identity::generate().unwrap(), Identity::generate().unwrap()];
        let mut trust = Trust::new([7; 32]);
        for identity in &identities {
            trust.add(identity.public(), true, true);
        }
        let mut nodes: Vec<_> = identities
            .into_iter()
            .map(|identity| {
                Node::bind_trusted_lab(identity, trust.clone(), &[([127, 0, 0, 1], 0).into()])
                    .unwrap()
            })
            .collect();
        let ids = [nodes[0].id(), nodes[1].id()];
        let addresses = [nodes[0].addresses().unwrap(), nodes[1].addresses().unwrap()];
        nodes[0].add_peer(ids[1], addresses[1].clone()).unwrap();
        nodes[1].add_peer(ids[0], addresses[0].clone()).unwrap();
        nodes
    }

    #[test]
    fn neighbor_probe_samples_ack_timeout_and_retransmission() {
        let mut nodes = pair();
        let peer = nodes[1].id();
        nodes[0].probe_all(WALL, 0).unwrap();
        pump(&mut nodes, 100).unwrap();
        let metrics = nodes[0].transports.neighbors[&peer]
            .probes
            .values()
            .next()
            .unwrap();
        assert_eq!(
            (
                metrics.probe_sent,
                metrics.probe_received,
                metrics.rtt_us,
                metrics.loss_ppm
            ),
            (1, 1, Some(100_000), Some(0))
        );
        assert!(nodes[0].path_metrics().is_empty());
        nodes[0].probe_all(WALL + 1, 1000).unwrap();
        nodes[0].maintain(WALL + 11, 11_000).unwrap();
        let metrics = nodes[0].transports.neighbors[&peer]
            .probes
            .values()
            .next()
            .unwrap();
        assert_eq!(
            (
                metrics.probe_sent,
                metrics.probe_received,
                metrics.rtt_us,
                metrics.loss_ppm
            ),
            (2, 1, Some(100_000), Some(500_000))
        );
        let mut retried = pair();
        let peer = retried[1].id();
        retried[0].probe_all(WALL, 0).unwrap();
        retried[0].maintain(WALL, 300).unwrap();
        pump(&mut retried, 300).unwrap();
        let metrics = retried[0].transports.neighbors[&peer]
            .probes
            .values()
            .next()
            .unwrap();
        assert_eq!(
            (
                metrics.probe_sent,
                metrics.probe_received,
                metrics.rtt_us,
                metrics.loss_ppm
            ),
            (1, 1, None, Some(0))
        );
    }
}
