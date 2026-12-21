use super::Node;
use crate::*;

pub(crate) struct Neighbor {
    pub(crate) confirmed_udp: [bool; 2],
    pub(crate) mtus: BTreeMap<Endpoint, usize>,
    /// Endpoints handed to `add_peer`; a rebind candidate never becomes one of these.
    pub(crate) configured: BTreeSet<SocketAddr>,
    /// 配置和临时接纳的目标只占用地址槽位，可达期限由本地套接字和对端地址共同确定。
    pub(crate) endpoints: BTreeSet<SocketAddr>,
    pub(crate) validated: BTreeMap<(usize, SocketAddr), u64>,
    pub(crate) dynamic: bool,
    pub(crate) output: Bucket,
    pub(crate) signatures: Bucket,
    pub(crate) probes: BTreeMap<Endpoint, metrics::ProbeMetrics>,
}
#[cfg(any(test, target_os = "linux", windows))]
impl Neighbor {
    pub(crate) fn live_endpoints(&self, now: u64) -> BTreeSet<SocketAddr> {
        self.validated
            .iter()
            .filter_map(|((_, address), until)| (*until > now).then_some(*address))
            .collect()
    }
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
        #[cfg(target_os = "linux")]
        if (self.relay.is_some() || !self.kernel_endpoints.is_empty())
            && (self.transports.neighbors.contains_key(&id)
                || !bee_platform::dco::compatible_neighbor(
                    self.transports.udp_local(0)?,
                    &addresses,
                ))
        {
            return Err(Error::Invalid("DCO_BAD_NEIGHBOR"));
        }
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
                    .any(|p| p.endpoints.contains(address))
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
            return Err(Error::Path(bee_core::PathError::NoNeighbor));
        }
        if !self.path_runtime.routes.contains_key(&destination)
            && self.path_runtime.routes.len() >= 4096
        {
            return Err(Error::Path(bee_core::PathError::ResourceLimited));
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
        let epochs = self.session_engine.epochs();
        #[cfg(target_os = "linux")]
        if !self.kernel_endpoints.is_empty() {
            let mut epochs = epochs;
            epochs.extend(self.kernel_endpoint_epochs());
            return epochs;
        }
        epochs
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
    fn endpoint_rank(&self, peer: NodeId, now: u64) -> impl Fn(Endpoint) -> u8 + Copy + '_ {
        let confirmed = self
            .transports
            .neighbors
            .get(&peer)
            .map_or([false; 2], |neighbor| neighbor.confirmed_udp);
        let relay_synthetic = self
            .peering
            .relay
            .peers
            .get(&peer)
            .map(|binding| (binding.socket, binding.synthetic));
        move |endpoint| {
            // 真实直连端点始终优先于跨网中继伪端点；伪端点只在直连不可用时承载路径。
            if relay_synthetic == Some((endpoint.socket, endpoint.address)) {
                return 9;
            }
            // 双向公告只调整已验证候选的顺序，不阻止探测和恢复另一地址族。
            let family = usize::from(endpoint.address.is_ipv6());
            if !endpoint.tcp && !confirmed[family] && confirmed[1 - family] {
                return 4;
            }
            if !endpoint.tcp && self.transports.udp_recovering(endpoint.socket, now) {
                return 2 + self.path_runtime.endpoint_family_rank(endpoint);
            }
            self.path_runtime.endpoint_family_rank(endpoint)
        }
    }
    pub(crate) fn ready_endpoint(
        &self,
        peer: NodeId,
        now: u64,
        ipv6: Option<bool>,
    ) -> Result<Endpoint> {
        self.transports
            .ready_endpoint(peer, now, ipv6, self.endpoint_rank(peer, now))
    }
    pub(crate) fn ready_data_endpoint(
        &self,
        peer: NodeId,
        now: u64,
        ipv6: Option<bool>,
    ) -> Result<Endpoint> {
        let rank = self.endpoint_rank(peer, now);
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
            self.endpoint_rank(peer, now),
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
            self.endpoint_rank(peer, now),
        )
    }
    pub(crate) fn validated_until(&self, peer: NodeId, endpoint: Endpoint) -> Option<u64> {
        self.transports.validated_until(peer, endpoint)
    }
    pub(crate) fn route_next(&self, to: NodeId) -> Result<NodeId> {
        self.path_runtime
            .routes
            .get(&to)
            .copied()
            .ok_or(Error::Path(bee_core::PathError::NoPath))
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
            Err(_) => return Err(Error::Path(bee_core::PathError::UnknownEndpoint)),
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
            return Err(Error::Path(bee_core::PathError::UnknownEndpoint));
        }
        if let Some(epoch) = label_epoch
            && self.session_engine.hop_preferred.get(&peer).copied() != Some(epoch)
        {
            return Err(Error::Path(bee_core::PathError::UnknownEndpoint));
        }
        let ingress = self.path_runtime.paths.labels.preview_candidate_ms(
            self.trust.network,
            bytes,
            now,
            &self.path_runtime.policy,
        )?;
        if ingress.peer != peer || label_epoch.is_some_and(|epoch| epoch != ingress.hop_epoch) {
            return Err(Error::Path(bee_core::PathError::UnknownEndpoint));
        }
        self.check_data_access(
            ingress.path,
            peer,
            self.path_runtime.paths.labels.get(label)?.action,
            now,
        )?;
        if self.tuple_owner(address).is_some_and(|owner| owner != peer) {
            return Err(Error::Path(bee_core::PathError::UnknownEndpoint));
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
        Err(Error::Path(bee_core::PathError::UnknownEndpoint))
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
            mtu_blocked: false,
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
            return Err(Error::ControlState(bee_core::ControlStateError::TooLarge));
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
            .ok_or(Error::ControlState(bee_core::ControlStateError::TooLarge))?;
        let total = bee_core::control::HEADER
            .checked_add(body)
            .ok_or(Error::ControlState(bee_core::ControlStateError::TooLarge))?;
        u16::try_from(total).map_err(|_| Error::ControlState(bee_core::ControlStateError::TooLarge))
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
            return Err(Error::Rebind(bee_core::RebindError::ContextStale));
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
        let mut replaced: BTreeSet<Endpoint> = self
            .transports
            .neighbors
            .get(&challenge.peer)
            .into_iter()
            .flat_map(|neighbor| neighbor.validated.keys())
            .filter(|(socket, _)| *socket == challenge.socket as usize)
            .map(|&(socket, address)| Endpoint {
                socket,
                address,
                tcp: false,
            })
            .collect();
        replaced.insert(Endpoint {
            socket: challenge.socket as usize,
            address: challenge.remote_addr,
            tcp: false,
        });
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
                connectivity::discovery::forget_transport(discovery, Some(peer), Some(socket));
                #[cfg(not(all(target_os = "linux", feature = "connectivity-dht")))]
                let _ = socket;
                policy.live_neighbors.insert(peer);
            },
        )?;
        for endpoint in replaced {
            self.clear_neighbor_probe(challenge.peer, endpoint);
        }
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
    pub(super) fn probe_interval(&self) -> u64 {
        #[cfg(any(target_os = "linux", windows))]
        if self.enrollment.is_some() {
            return 5000;
        }
        PROBE_INTERVAL_MS
    }

    pub fn probe_all(&mut self, wall: u64, now: u64) -> Result<()> {
        self.native_operation(|node| node.probe_all_active(wall, now))
    }

    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn probe_first_failover(&mut self, wall: u64, now: u64) {
        if self.next_probe_at.is_none() {
            // 只提前首轮。失败后仍按启动时的常规期限重试，避免每个目标都发起一轮。
            self.next_probe_at = Some(self.probe_interval());
            if let Err(error) = self.probe_all(wall, now) {
                self.stats.control_errors += 1;
                self.record_drop(error);
            }
        }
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
        let mut sent = false;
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
                mtu_blocked: false,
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
                sent = true;
            }
        }
        // 空轮次沿用整秒维护节奏，只有实际发出的探测按发送时刻计算下一轮。
        let base = if sent {
            now
        } else {
            now.div_ceil(1000).saturating_mul(1000)
        };
        self.next_probe_at = Some(base.saturating_add(self.probe_interval()));
        Ok(())
    }
    #[cfg(any(test, target_os = "linux", windows))]
    pub(crate) fn udp_probe_delayed(&self, peer: NodeId, endpoint: Endpoint, now: u64) -> bool {
        !endpoint.tcp
            && self.challenges.values().any(|c| {
                c.retransmitted
                    && c.sent_at.is_some()
                    && c.expires > now
                    && c.peer == peer
                    && !c.tcp
                    && c.socket == endpoint.socket
                    && c.address == endpoint.address
                    && self
                        .pending
                        .get(&c.message_id)
                        .is_some_and(|p| p.attempt >= 2)
            })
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

    pub(crate) fn transport_rtt(
        &self,
        peer: NodeId,
        kind: TransportKind,
        now: u64,
    ) -> (Option<u32>, bool) {
        let Ok(endpoint) = self.transports.ready_data_endpoint_for_kind(
            peer,
            now,
            kind,
            &self.session_engine.hop_preferred,
            |endpoint| self.path_runtime.endpoint_family_rank(endpoint),
        ) else {
            return (None, true);
        };
        let Some(neighbor) = self.transports.neighbors.get(&peer) else {
            return (None, true);
        };
        let metrics = neighbor.probes.get(&endpoint);
        let rtt = metrics.and_then(|probe| probe.rtt_us);
        let mut sent = metrics.is_some_and(|probe| probe.probe_sent > 0);
        for challenge in self.challenges.values() {
            if challenge.peer == peer
                && challenge.tcp == endpoint.tcp
                && challenge.socket == endpoint.socket
                && challenge.address == endpoint.address
                && challenge.path == [0; 16]
                && challenge.candidate == 0
                && let Some(sent_at) = challenge.sent_at
                && sent_at <= now
            {
                // 在途探测尚无结果；过期探测仍按已探测处理。
                if rtt.is_none() && now < challenge.expires {
                    return (None, false);
                }
                sent = true;
            }
        }
        (rtt, sent)
    }

    #[cfg(any(target_os = "linux", windows))]
    fn clear_local_socket_state(&mut self, index: usize, now: u64) -> Vec<(NodeId, SocketAddr)> {
        self.transports
            .rebindings
            .invalidate_socket(self.trust.network, index as u32);
        self.transports
            .rebind_selected
            .retain(|(_, socket), _| *socket != index as u32);
        self.rebind_prune();
        // 旧监听上的握手无法再完成，保留它会阻止自动发现重新拨号直到半开超时。
        self.session_engine
            .handshakes
            .retain(|_, h| h.mode != Mode::NeighborAuth || h.tcp || h.socket != index);
        self.pending
            .retain(|_, p| p.packet.socket != index || p.packet.tcp);
        self.challenges.retain(|_, challenge| {
            if challenge.tcp || challenge.socket != index {
                return true;
            }
            self.pending.remove(&challenge.message_id);
            false
        });
        #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
        connectivity::discovery::forget_transport(&mut self.discovery, None, Some(index));
        let mut targets = Vec::new();
        for (&peer, neighbor) in &mut self.transports.neighbors {
            // 旧地址对只提供重新握手的目标，新监听不能沿用原来的可达性证明。
            let target = neighbor
                .validated
                .iter()
                .filter(|((socket, _), until)| *socket == index && **until > now)
                .max_by_key(|(_, until)| **until)
                .map(|((_, address), _)| *address);
            neighbor.validated.retain(|(socket, _), _| *socket != index);
            neighbor
                .probes
                .retain(|endpoint, _| endpoint.tcp || endpoint.socket != index);
            neighbor
                .mtus
                .retain(|endpoint, _| endpoint.tcp || endpoint.socket != index);
            if let Some(address) = target {
                targets.push((peer, address));
            }
        }
        targets
    }

    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn forget_local_socket_state(&mut self, index: usize, now: u64) {
        let _ = self.clear_local_socket_state(index, now);
        self.peering.local_address_changed(index, now);
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn reauthenticate_local_socket(&mut self, index: usize, wall: u64, now: u64) {
        let targets = self.clear_local_socket_state(index, now);
        for (peer, address) in targets {
            if let Err(error) = self.begin_neighbor_on(peer, index, address, wall, now) {
                self.record_drop(error);
            }
        }
    }

    pub(crate) fn clear_neighbor_probe(&mut self, peer: NodeId, endpoint: Endpoint) {
        if let Some(neighbor) = self.transports.neighbors.get_mut(&peer) {
            neighbor.probes.remove(&endpoint);
        }
        self.challenges.retain(|_, challenge| {
            !(challenge.peer == peer
                && challenge.tcp == endpoint.tcp
                && challenge.socket == endpoint.socket
                && challenge.address == endpoint.address
                && challenge.path == [0; 16]
                && challenge.candidate == 0)
        });
    }

    pub(crate) fn clear_expired_neighbor_probe(
        &mut self,
        peer: NodeId,
        endpoint: Endpoint,
        expired_at: Option<u64>,
    ) {
        if let Some(neighbor) = self.transports.neighbors.get_mut(&peer) {
            neighbor.probes.remove(&endpoint);
        }
        if let Some(expired_at) = expired_at {
            self.challenges.retain(|_, challenge| {
                !(challenge.peer == peer
                    && challenge.tcp == endpoint.tcp
                    && challenge.socket == endpoint.socket
                    && challenge.address == endpoint.address
                    && challenge.path == [0; 16]
                    && challenge.candidate == 0
                    && challenge.sent_at.is_none_or(|sent| sent < expired_at))
            });
        }
    }

    pub(crate) fn refresh_validated_transport(
        &mut self,
        peer: NodeId,
        endpoint: Endpoint,
        now: u64,
    ) -> Result<()> {
        let deadline = self.transports.validated_until(peer, endpoint);
        if !endpoint.tcp && deadline.is_none_or(|until| until <= now) {
            self.clear_expired_neighbor_probe(peer, endpoint, deadline);
        }
        self.transports
            .refresh_validated_transport(peer, endpoint, now)
    }

    /// One failed tuple must not retire the other family's Hop/Session or validated tuple.
    pub(crate) fn withdraw_endpoint(&mut self, peer: NodeId, endpoint: Endpoint) {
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
        }
        self.clear_neighbor_probe(peer, endpoint);
    }

    pub fn mark_down(&mut self, peer: NodeId, wall: u64, now: u64) {
        #[cfg(target_os = "linux")]
        self.retain_kernel_endpoints(now, |hops| hops.get(1) != Some(&peer));
        #[cfg(target_os = "linux")]
        if let Err(error) = self.withdraw_relay_peer(peer, wall, now) {
            self.record_drop(error);
        }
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
            n.probes.retain(|endpoint, _| endpoint.tcp);
        }
        self.challenges.retain(|_, challenge| {
            challenge.peer != peer
                || challenge.tcp
                || challenge.path != [0; 16]
                || challenge.candidate != 0
        });
        #[cfg(target_os = "linux")]
        let before = self.active_source_paths();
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
        #[cfg(target_os = "linux")]
        self.log_lost_paths(before, "neighbor_lost");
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
        if self.session_engine.preferred.remove(&peer).is_some() {
            crate::service::output::emit_level("warn", || {
                crate::service::NodeEvent::SessionDropped {
                    peer: crate::management_rpc::hex(&peer),
                    reason: "policy_changed",
                }
            });
        }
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
        let before = self.active_source_paths();
        let effects = self.path_runtime.paths.invalidate(peer, now / 1000);
        self.log_lost_paths(before, "member_retired");
        for effect in effects {
            if self.effects(vec![effect], None, wall, now).is_err() {
                self.stats.control_errors += 1;
            }
        }
    }

    #[cfg(any(test, feature = "test-support"))]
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
    #[cfg(any(test, feature = "test-support", target_os = "linux", windows))]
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
            for owner in self.session_engine.preferred.keys() {
                crate::service::output::emit_level("warn", || {
                    crate::service::NodeEvent::SessionDropped {
                        peer: crate::management_rpc::hex(owner),
                        reason: "local_member_retired",
                    }
                });
            }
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
        #[cfg(target_os = "linux")]
        let removed = self.session_engine.preferred.remove(&peer).is_some();
        #[cfg(not(target_os = "linux"))]
        self.session_engine.preferred.remove(&peer);
        #[cfg(target_os = "linux")]
        if removed {
            crate::service::output::emit_level("warn", || {
                crate::service::NodeEvent::SessionDropped {
                    peer: crate::management_rpc::hex(&peer),
                    reason: "member_retired",
                }
            });
        }
        self.mark_down(peer, wall, now);
        #[cfg(any(target_os = "linux", windows))]
        if self.enrollment.is_some() {
            let before = self.active_source_paths();
            let effects = self.path_runtime.paths.invalidate(peer, now / 1000);
            self.log_lost_paths(before, "member_retired");
            for effect in effects {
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
        _ => {
            return Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                field: "candidate address",
                reason: "invalid address family or IPv4 encoding",
            }));
        }
    };
    if port == 0 {
        return Err(Error::Decode(bee_core::DecodeError::ZeroField {
            field: "candidate port",
        }));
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
        let mut trust = Trust::new([7; 6]);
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
    fn link_cost_uses_only_selected_ready_data_endpoint() {
        let mut nodes = pair();
        let peer = nodes[1].id();
        let endpoints = [
            Endpoint {
                address: "127.0.0.1:1001".parse().unwrap(),
                socket: 0,
                tcp: false,
            },
            Endpoint {
                address: "127.0.0.1:1002".parse().unwrap(),
                socket: 0,
                tcp: false,
            },
        ];
        for endpoint in endpoints {
            nodes[0]
                .transports
                .neighbors
                .get_mut(&peer)
                .unwrap()
                .validated
                .insert((endpoint.socket, endpoint.address), 100);
        }
        let selected = nodes[0].ready_data_endpoint(peer, 1, Some(false)).unwrap();
        let alternate = *endpoints
            .iter()
            .find(|&&endpoint| endpoint != selected)
            .unwrap();
        nodes[0].observe_neighbor_probe(peer, selected, true, Some(80_000));
        nodes[0].observe_neighbor_probe(peer, alternate, true, Some(1_000));
        assert_eq!(nodes[0].link_cost(peer, TransportKind::Udp4, 1), 85);
        assert_eq!(nodes[0].link_cost(peer, TransportKind::Tcp4, 1), 105);

        let (frames, _other) = crate::stream::lab_pair(0).unwrap();
        let tcp = Endpoint {
            tcp: true,
            ..selected
        };
        let mut edge = crate::tcp::Edge::new(peer, crate::tcp::Carrier::Lab(frames));
        edge.ready = true;
        edge.until = 100;
        nodes[0]
            .transports
            .tcp
            .insert((tcp.socket, tcp.address), edge);
        nodes[0].observe_neighbor_probe(peer, tcp, true, Some(23_000));
        assert_eq!(
            nodes[0].ready_data_endpoint(peer, 1, Some(false)).unwrap(),
            tcp
        );
        assert_eq!(nodes[0].link_cost(peer, TransportKind::Udp4, 1), 85);
        assert_eq!(nodes[0].link_cost(peer, TransportKind::Tcp4, 1), 28);
        nodes[0]
            .transports
            .tcp
            .get_mut(&(tcp.socket, tcp.address))
            .unwrap()
            .ready = false;
        assert_eq!(nodes[0].link_cost(peer, TransportKind::Tcp4, 1), 105);

        nodes[0]
            .transports
            .neighbors
            .get_mut(&peer)
            .unwrap()
            .validated
            .remove(&(selected.socket, selected.address));
        assert_eq!(nodes[0].link_cost(peer, TransportKind::Udp4, 1), 6);
        nodes[0]
            .transports
            .neighbors
            .get_mut(&peer)
            .unwrap()
            .probes
            .remove(&alternate);
        assert_eq!(nodes[0].link_cost(peer, TransportKind::Udp4, 1), 9);
        let id = [1; 16];
        nodes[0].challenges.insert(
            id,
            Challenge {
                peer,
                tcp: alternate.tcp,
                address: alternate.address,
                socket: alternate.socket,
                value: [2; 16],
                path: [0; 16],
                candidate: 0,
                message_id: [3; 16],
                sent_at: None,
                retransmitted: false,
                expires: 100,
            },
        );
        assert_eq!(nodes[0].link_cost(peer, TransportKind::Udp4, 1), 9);
        nodes[0].challenges.get_mut(&id).unwrap().sent_at = Some(1);
        assert_eq!(nodes[0].link_cost(peer, TransportKind::Udp4, 1), 9);
        nodes[0].challenges.remove(&id);
        nodes[0].observe_neighbor_probe(peer, alternate, false, None);
        assert_eq!(nodes[0].link_cost(peer, TransportKind::Udp4, 1), 105);
        assert_eq!(nodes[0].link_cost(peer, TransportKind::Udp4, 100), 105);
    }

    #[test]
    fn probe_metrics_follow_endpoint_lifetime() {
        fn challenge(peer: NodeId, endpoint: Endpoint) -> Challenge {
            Challenge {
                peer,
                tcp: endpoint.tcp,
                address: endpoint.address,
                socket: endpoint.socket,
                value: [2; 16],
                path: [0; 16],
                candidate: 0,
                message_id: [3; 16],
                sent_at: Some(1),
                retransmitted: false,
                expires: 100_000,
            }
        }

        let mut nodes = pair();
        let peer = nodes[1].id();
        let primary = Endpoint {
            address: nodes[1].addresses().unwrap()[0],
            socket: 0,
            tcp: false,
        };
        let alternate = Endpoint {
            address: "127.0.0.2:1001".parse().unwrap(),
            ..primary
        };
        let node = &mut nodes[0];
        let neighbor = node.transports.neighbors.get_mut(&peer).unwrap();
        neighbor.endpoints.insert(alternate.address);
        neighbor
            .validated
            .insert((primary.socket, primary.address), 100);
        neighbor
            .validated
            .insert((alternate.socket, alternate.address), 100_000);
        node.transports
            .rebind_selected
            .insert((peer, primary.socket as u32), primary.address);
        node.observe_neighbor_probe(peer, primary, true, Some(80_000));
        node.observe_neighbor_probe(peer, alternate, true, Some(2_000));
        let other_peer = [9; 32];
        node.transports
            .insert_neighbor(other_peer, vec![primary.address], &node.limits);
        node.observe_neighbor_probe(other_peer, primary, true, Some(7_000));
        node.challenges.insert([1; 16], challenge(peer, primary));
        node.challenges.insert([2; 16], challenge(peer, alternate));
        node.challenges
            .insert([4; 16], challenge(other_peer, primary));
        node.withdraw_endpoint(peer, primary);
        let neighbor = &node.transports.neighbors[&peer];
        assert!(!neighbor.probes.contains_key(&primary));
        assert_eq!(neighbor.probes[&alternate].rtt_us, Some(2_000));
        assert!(!node.challenges.contains_key(&[1; 16]));
        assert!(node.challenges.contains_key(&[2; 16]));
        assert!(node.challenges.contains_key(&[4; 16]));
        assert_eq!(
            node.transports.neighbors[&other_peer].probes[&primary].rtt_us,
            Some(7_000)
        );
        node.challenges.insert([1; 16], challenge(peer, primary));
        node.withdraw_endpoint(peer, primary);
        assert!(!node.challenges.contains_key(&[1; 16]));
        assert!(node.challenges.contains_key(&[2; 16]));
        assert!(node.challenges.contains_key(&[4; 16]));

        node.refresh_validated_transport(peer, primary, 2).unwrap();
        assert_eq!(node.link_cost(peer, TransportKind::Udp4, 2), 9);
        node.observe_neighbor_probe(peer, primary, false, None);
        assert_eq!(node.link_cost(peer, TransportKind::Udp4, 2), 105);
        node.observe_neighbor_probe(peer, primary, true, Some(30_000));
        node.challenges.insert([1; 16], challenge(peer, primary));
        let mut fresh = challenge(peer, primary);
        fresh.sent_at = Some(60_002);
        node.challenges.insert([5; 16], fresh);
        node.refresh_validated_transport(peer, primary, 60_002)
            .unwrap();
        assert_eq!(node.link_cost(peer, TransportKind::Udp4, 60_002), 9);
        assert!(!node.challenges.contains_key(&[1; 16]));
        assert!(node.challenges.remove(&[5; 16]).is_some());
        assert_eq!(node.link_cost(peer, TransportKind::Udp4, 60_002), 9);
        assert!(node.challenges.contains_key(&[2; 16]));
        assert_eq!(
            node.transports.neighbors[&peer].probes[&alternate].rtt_us,
            Some(2_000)
        );

        let (frames, _other) = crate::stream::lab_pair(0).unwrap();
        let tcp = Endpoint {
            tcp: true,
            ..primary
        };
        let mut edge = crate::tcp::Edge::new(peer, crate::tcp::Carrier::Lab(frames));
        edge.ready = true;
        edge.until = 100_000;
        node.transports.tcp.insert((tcp.socket, tcp.address), edge);
        node.observe_neighbor_probe(peer, tcp, true, Some(23_000));
        node.challenges.insert([3; 16], challenge(peer, tcp));
        node.withdraw_endpoint(peer, tcp);
        assert!(!node.challenges.contains_key(&[3; 16]));
        assert!(!node.transports.neighbors[&peer].probes.contains_key(&tcp));
        let (frames, _other) = crate::stream::lab_pair(0).unwrap();
        let mut edge = crate::tcp::Edge::new(peer, crate::tcp::Carrier::Lab(frames));
        edge.ready = true;
        edge.until = 100_000;
        node.transports.tcp.insert((tcp.socket, tcp.address), edge);
        assert_eq!(node.link_cost(peer, TransportKind::Tcp4, 60_002), 9);
        assert_eq!(
            node.transports.neighbors[&peer].probes[&alternate].rtt_us,
            Some(2_000)
        );

        node.observe_neighbor_probe(peer, primary, true, Some(40_000));
        node.challenges.insert([1; 16], challenge(peer, primary));
        node.mark_down(peer, WALL + 60, 60_002);
        assert!(node.transports.neighbors[&peer].probes.is_empty());
        assert!(!node.challenges.contains_key(&[1; 16]));
        assert!(!node.challenges.contains_key(&[2; 16]));
        assert!(node.challenges.contains_key(&[4; 16]));
        assert_eq!(
            node.transports.neighbors[&other_peer].probes[&primary].rtt_us,
            Some(7_000)
        );
        node.refresh_validated_transport(peer, primary, 60_003)
            .unwrap();
        assert_eq!(node.link_cost(peer, TransportKind::Udp4, 60_003), 9);
    }

    #[test]
    fn rebind_discards_only_replaced_endpoint_probes() {
        let mut nodes = crate::experiment::setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
        crate::experiment::session(&mut nodes, 0, 2, 0).unwrap();
        let path = crate::experiment::path(&mut nodes, &[0, 1, 2], 0).unwrap();
        crate::experiment::path(&mut nodes, &[2, 1, 0], 0).unwrap();
        let source = nodes[0].id();
        let other = nodes[2].id();
        let old = Endpoint {
            address: nodes[0].addresses().unwrap()[0],
            socket: 0,
            tcp: false,
        };
        let other_endpoint = Endpoint {
            address: nodes[2].addresses().unwrap()[0],
            ..old
        };
        let replacement = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        replacement.set_nonblocking(true).unwrap();
        let new = Endpoint {
            address: replacement.local_addr().unwrap(),
            ..old
        };
        nodes[0].transports.sockets[0] = replacement.into();
        let relay = &mut nodes[1];
        relay.observe_neighbor_probe(source, old, true, Some(80_000));
        relay.observe_neighbor_probe(source, new, true, Some(30_000));
        relay.observe_neighbor_probe(other, other_endpoint, true, Some(20_000));
        let other_rtt = relay.transports.neighbors[&other].probes[&other_endpoint].rtt_us;
        for (id, peer, endpoint) in [
            ([1; 16], source, old),
            ([2; 16], source, new),
            ([3; 16], other, other_endpoint),
        ] {
            relay.challenges.insert(
                id,
                Challenge {
                    peer,
                    tcp: false,
                    address: endpoint.address,
                    socket: endpoint.socket,
                    value: [4; 16],
                    path: [0; 16],
                    candidate: 0,
                    message_id: [5; 16],
                    sent_at: Some(1),
                    retransmitted: false,
                    expires: 10_000,
                },
            );
        }
        nodes[0]
            .send_ip(path, &crate::experiment::ipv4(&[0x5a; 880]), 8, None, 1000)
            .unwrap();
        nodes[1].poll(WALL + 1, 1000).unwrap();
        nodes[0].poll(WALL + 1, 1000).unwrap();
        nodes[1].poll(WALL + 1, 1000).unwrap();
        let relay = &nodes[1];
        assert_eq!(relay.stats.rebind_commits, 1);
        assert_eq!(relay.endpoint(source, 1000, None).unwrap(), new.address);
        assert_eq!(
            relay.transports.neighbors[&source].live_endpoints(1000),
            BTreeSet::from([new.address])
        );
        assert!(
            !relay.transports.neighbors[&source]
                .probes
                .contains_key(&old)
        );
        assert!(
            !relay.transports.neighbors[&source]
                .probes
                .contains_key(&new)
        );
        assert!(!relay.challenges.contains_key(&[1; 16]));
        assert!(!relay.challenges.contains_key(&[2; 16]));
        assert!(relay.challenges.contains_key(&[3; 16]));
        assert_eq!(
            relay.transports.neighbors[&other].probes[&other_endpoint].rtt_us,
            other_rtt
        );
    }

    #[test]
    fn expired_endpoint_rejects_old_probe_ack_and_accepts_new_sample() {
        let mut nodes = pair();
        let peer = nodes[1].id();
        let endpoint = Endpoint {
            address: nodes[1].addresses().unwrap()[0],
            socket: 0,
            tcp: false,
        };
        nodes[0]
            .transports
            .neighbors
            .get_mut(&peer)
            .unwrap()
            .validated
            .insert((endpoint.socket, endpoint.address), 100);
        nodes[0].observe_neighbor_probe(peer, endpoint, true, Some(80_000));
        nodes[0].probe_all(WALL, 1).unwrap();
        nodes[0].challenges.insert(
            [9; 16],
            Challenge {
                peer,
                tcp: false,
                address: endpoint.address,
                socket: endpoint.socket,
                value: [2; 16],
                path: [0; 16],
                candidate: 0,
                message_id: [3; 16],
                sent_at: Some(100),
                retransmitted: false,
                expires: 10_000,
            },
        );
        pump(&mut nodes, 101).unwrap();
        assert!(
            !nodes[0].transports.neighbors[&peer]
                .probes
                .contains_key(&endpoint)
        );
        assert!(nodes[0].challenges.remove(&[9; 16]).is_some());
        assert!(
            !nodes[0]
                .challenges
                .values()
                .any(|challenge| challenge.peer == peer)
        );
        assert_eq!(nodes[0].link_cost(peer, TransportKind::Udp4, 101), 105);

        nodes[0].probe_all(WALL, 101).unwrap();
        pump(&mut nodes, 102).unwrap();
        assert_eq!(nodes[0].link_cost(peer, TransportKind::Udp4, 102), 6);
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
        nodes[0].probe_all(WALL + 1, 1017).unwrap();
        nodes[0].maintain(WALL + 11, 11_017).unwrap();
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
        // 常规维护先到，探测在同一秒内稍后到期。
        nodes[0].maintain(WALL + 21, 21_000).unwrap();
        assert!(nodes[0].challenges.is_empty());
        nodes[0].maintain(WALL + 21, 21_017).unwrap();
        assert!(
            nodes[0]
                .challenges
                .values()
                .any(|c| c.sent_at == Some(21_017))
        );
        let mut retried = pair();
        let peer = retried[1].id();
        retried[0].probe_all(WALL, 0).unwrap();
        retried[0].maintain(WALL, 300).unwrap();
        let endpoint = retried[0]
            .udp_endpoint(peer, retried[1].addresses().unwrap()[0])
            .unwrap();
        assert!(!retried[0].udp_probe_delayed(peer, endpoint, 300));
        retried[0].maintain(WALL, 700).unwrap();
        assert!(retried[0].udp_probe_delayed(peer, endpoint, 700));
        pump(&mut retried, 700).unwrap();
        assert!(!retried[0].udp_probe_delayed(peer, endpoint, 700));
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
