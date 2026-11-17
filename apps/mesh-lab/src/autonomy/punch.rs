//! Owner-polled rendezvous. A challenge hit hands a tuple to Cookie/Noise, never to routing.
use super::*;
use crate::{Datagram, Endpoint};
use mesh_core::control::{Candidate, Envelope};

const MAX_PEERS: usize = 128;
const WINDOW: u64 = 24_000;

#[derive(Clone)]
struct Round {
    id: [u8; 16],
    remote: Option<([u8; 16], u64)>,
    deadline: u64,
    requests: u8,
    replies: u8,
    sent: BTreeSet<Endpoint>,
    proved: BTreeSet<Endpoint>,
    responses: BTreeMap<Endpoint, u8>,
    tx: u32,
    rx: u32,
}

pub(super) struct Punches {
    generation: u64,
    bindings: Vec<(u64, SocketAddr)>,
    advertised: Vec<SocketAddr>,
    rounds: BTreeMap<NodeId, Round>,
}
impl Punches {
    pub(super) fn contains(&self, peer: &NodeId) -> bool {
        self.rounds.contains_key(peer)
    }
    pub(super) fn peer_count(&self) -> usize {
        self.rounds.len()
    }
    pub(super) fn remove(&mut self, peer: NodeId, own: NodeId) {
        if peer == own {
            self.rounds.clear();
        } else {
            self.rounds.remove(&peer);
        }
    }
}
impl Default for Punches {
    fn default() -> Self {
        Self {
            generation: 1,
            bindings: Vec::new(),
            advertised: Vec::new(),
            rounds: BTreeMap::new(),
        }
    }
}

/// Diagnostic projection only. No credentials, Cookie, Ticket or packet contents.
#[derive(Clone, Debug, serde::Serialize)]
pub struct PunchStatus {
    pub peer: NodeId,
    pub generation: u64,
    pub transaction: [u8; 16],
    pub candidates: Vec<PunchCandidateStatus>,
    pub state: &'static str,
    pub reason: &'static str,
    pub sent: u32,
    pub received: u32,
    pub deadline_ms: u64,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct PunchCandidateStatus {
    pub address: SocketAddr,
    pub socket: usize,
    pub generation: u64,
    pub proved: bool,
}

impl Node {
    fn punch_relay(&self, peer: NodeId, now: u64) -> Option<NodeId> {
        let e = self.enrollment.as_ref()?;
        self.routes
            .get(&peer)
            .copied()
            .filter(|next| *next != peer && self.live(now).contains(next))
            .or_else(|| {
                e.autonomy.seeds.keys().copied().find(|next| {
                    *next != peer
                        && self.live(now).contains(next)
                        && self.trust.member(next).is_ok_and(|m| m.relay)
                })
            })
    }

    fn punch_entries(&self, wall: u64, now: u64) -> Option<(u64, Vec<Candidate>)> {
        self.current_local_publication(now)?;
        let record =
            self.enrollment
                .as_ref()?
                .autonomy
                .topology
                .node_record(&self.id(), wall, now)?;
        let Body::Node { endpoints, .. } = &record.body else {
            return None;
        };
        let entries: Vec<_> = endpoints
            .iter()
            .filter(|h| matches!(h.transport, TransportKind::Udp4 | TransportKind::Udp6))
            .enumerate()
            .map(|(i, h)| {
                let (family, port, ip) = crate::address_fields(h.address);
                Candidate {
                    id: i as u32 + 1,
                    family,
                    transport: 1,
                    kind: 1,
                    priority: h.priority,
                    port,
                    ip,
                }
            })
            .collect();
        (!entries.is_empty()).then_some((record.sequence, entries))
    }

    fn punch_payload(
        &self,
        peer: NodeId,
        phase: u8,
        id: [u8; 16],
        wall: u64,
        now: u64,
        max: usize,
    ) -> Result<Payload> {
        let (announcement, mut entries) = self
            .punch_entries(wall, now)
            .ok_or(Error::Invalid("PUNCH_NO_PUBLICATION"))?;
        entries.truncate(max);
        let p = &self.enrollment.as_ref().expect("enabled").autonomy.punch;
        let r = p
            .rounds
            .get(&peer)
            .ok_or(Error::Invalid("PUNCH_CANCELLED"))?;
        Ok(Payload::Punch {
            id,
            generation: p.generation,
            announcement,
            expires: wall.saturating_add((r.deadline.saturating_sub(now) / 1000).max(1)),
            phase,
            entries,
        })
    }

    pub(crate) fn sync_punches(&mut self, now: u64) {
        let bindings = self
            .sockets
            .iter()
            .filter_map(|s| s.local_addr().ok().map(|a| (s.generation(), a)))
            .collect::<Vec<_>>();
        let mut advertised: Vec<_> = self
            .bootstrap_observations(now)
            .into_iter()
            .map(|o| o.external_addr)
            .collect();
        advertised.extend(
            self.stun_observations(now)
                .into_iter()
                .map(|o| o.external_addr),
        );
        if let Some(m) = self.local_mapping_fingerprint(now) {
            advertised.push(SocketAddr::V4(m.external));
        }
        advertised.sort();
        advertised.dedup();
        let denied =
            self.check_native().is_err() || self.check_member_lease(self.id(), now, false).is_err();
        let invalid: BTreeSet<_> = self
            .enrollment
            .as_ref()
            .map(|e| {
                e.autonomy
                    .punch
                    .rounds
                    .keys()
                    .copied()
                    .filter(|peer| self.check_member_lease(*peer, now, false).is_err())
                    .collect()
            })
            .unwrap_or_default();
        let Some(e) = self.enrollment.as_mut() else {
            return;
        };
        let p = &mut e.autonomy.punch;
        if denied || p.bindings != bindings || p.advertised != advertised {
            p.rounds.clear();
            p.generation = p
                .generation
                .checked_add(1)
                .expect("punch generation exhausted");
            p.bindings = bindings;
            p.advertised = advertised;
        }
        // Keep expired rounds as tombstones until Directory's local backoff grants another attempt.
        p.rounds
            .retain(|peer, r| !invalid.contains(peer) && now < r.deadline.saturating_add(30_000));
        for r in p.rounds.values_mut().filter(|r| r.deadline <= now) {
            r.sent.clear();
            r.proved.clear();
            r.responses.clear();
        }
    }

    /// Called only after Directory charged one fair, per-tuple attempt.
    pub(super) fn punch_candidate(
        &mut self,
        peer: NodeId,
        address: SocketAddr,
        wall: u64,
        now: u64,
    ) -> Result<bool> {
        if !self.require_hop_auth
            || self.tcp_only
            || self.punch_relay(peer, now).is_none()
            || self
                .enrollment
                .as_ref()
                .is_none_or(|e| e.autonomy.seeds.contains_key(&peer))
            || !self.trust.member(&self.id())?.data
            || !self.trust.member(&peer)?.data
            || self.punch_entries(wall, now).is_none()
        {
            return Ok(false);
        }
        self.check_discovery_management(peer, wall, now)?;
        let new = self
            .enrollment
            .as_ref()
            .expect("enabled")
            .autonomy
            .punch
            .rounds
            .get(&peer)
            .is_none_or(|r| r.deadline <= now);
        if new {
            let id = mesh_core::random()?;
            let p = &mut self.enrollment.as_mut().expect("enabled").autonomy.punch;
            if p.rounds.len() >= MAX_PEERS && !p.rounds.contains_key(&peer) {
                return Err(Error::Invalid("PUNCH_RESOURCE_LIMITED"));
            }
            p.rounds.insert(
                peer,
                Round {
                    id,
                    remote: None,
                    deadline: now.saturating_add(WINDOW),
                    requests: 0,
                    replies: 0,
                    sent: BTreeSet::new(),
                    proved: BTreeSet::new(),
                    responses: BTreeMap::new(),
                    tx: 0,
                    rx: 0,
                },
            );
        }
        let (id, request) = {
            let r = self
                .enrollment
                .as_mut()
                .unwrap()
                .autonomy
                .punch
                .rounds
                .get_mut(&peer)
                .unwrap();
            let request = r.requests < 3;
            if request {
                r.requests += 1;
            }
            (r.id, request)
        };
        if request {
            let payload = self.punch_payload(peer, 0, id, wall, now, 4)?;
            let next = self
                .punch_relay(peer, now)
                .ok_or(Error::Invalid("NO_CONTROL_ROUTE"))?;
            if self.send_new(next, peer, &payload, wall, now).is_ok() {
                self.punch_count(peer, true);
            }
        }
        let endpoint = self.udp_endpoint(peer, address)?;
        let r = &self.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
        if !r.sent.contains(&endpoint) && r.sent.len() >= 4 {
            return Err(Error::Invalid("PUNCH_RESOURCE_LIMITED"));
        }
        self.reserve_discovery_tuple(peer, address)?;
        self.enrollment
            .as_mut()
            .unwrap()
            .autonomy
            .punch
            .rounds
            .get_mut(&peer)
            .unwrap()
            .sent
            .insert(endpoint);
        let payload = self.punch_payload(peer, 2, id, wall, now, 1)?;
        let packet = self.sign_packet(peer, peer, &payload, wall, now, Some(endpoint))?;
        self.transmit(&packet, now)?;
        self.punch_count(peer, true);
        Ok(true)
    }

    fn punch_count(&mut self, peer: NodeId, outgoing: bool) {
        if let Some(r) = self
            .enrollment
            .as_mut()
            .and_then(|e| e.autonomy.punch.rounds.get_mut(&peer))
        {
            if outgoing {
                r.tx = r.tx.saturating_add(1);
            } else {
                r.rx = r.rx.saturating_add(1);
            }
        }
    }

    pub(crate) fn receive_punch(
        &mut self,
        e: &Envelope,
        ingress: NodeId,
        raw: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<Vec<Datagram>> {
        let Payload::Punch {
            id,
            generation,
            announcement,
            expires,
            phase,
            entries,
        } = &e.payload
        else {
            unreachable!()
        };
        if *phase > 1 {
            return Err(Error::Invalid("PUNCH_UDP_ONLY"));
        }
        self.check_member_lease(e.origin, now, false)?;
        self.check_member_lease(e.recipient, now, false)?;
        self.check_member_lease(self.id(), now, false)?;
        self.check_discovery_management(e.origin, wall, now)?;
        if *expires <= wall || *expires > wall.saturating_add(24) {
            return Err(Error::Invalid("PUNCH_EXPIRED"));
        }
        if e.recipient != self.id() {
            if !self.trust.member(&self.id())?.relay || !self.management_relay_allowed(now) {
                return Err(Error::Invalid("RELAY_DENIED"));
            }
            let next = self.route_next(e.recipient)?;
            if next == ingress {
                return Err(Error::Invalid("CONTROL_LOOP"));
            }
            let bytes = Envelope::forward(raw)?;
            let target = self.udp_endpoint(next, self.endpoint(next, now, None)?)?;
            let packet = Datagram {
                next,
                address: target.address,
                socket: target.socket,
                bytes,
            };
            self.transmit(&packet, now)?;
            return Ok(Vec::new());
        }
        self.punch_check_entries(e.origin, *announcement, entries, now)?;
        if !self.trust.member(&e.origin)?.data || !self.trust.member(&self.id())?.data {
            return Err(Error::Invalid("DATA_DENIED"));
        }
        // Receiving a request never issues dial credit: only Directory may open a local round.
        // A bounded pending proposal lets the owner's next fair candidate join the same round.
        let p = &mut self
            .enrollment
            .as_mut()
            .ok_or(Error::Invalid("MEMBERSHIP_NOT_ENABLED"))?
            .autonomy
            .punch;
        let fresh_request = *phase == 0
            && p.rounds
                .get(&e.origin)
                .is_some_and(|r| r.deadline <= now && r.remote != Some((*id, *generation)));
        if !p.rounds.contains_key(&e.origin) || fresh_request {
            if *phase != 0 || (p.rounds.len() >= MAX_PEERS && !p.rounds.contains_key(&e.origin)) {
                return Err(Error::Invalid("PUNCH_UNSOLICITED"));
            }
            p.rounds.insert(
                e.origin,
                Round {
                    id: mesh_core::random()?,
                    remote: None,
                    deadline: now.saturating_add(expires.saturating_sub(wall).saturating_mul(1000)),
                    requests: 0,
                    replies: 0,
                    sent: BTreeSet::new(),
                    proved: BTreeSet::new(),
                    responses: BTreeMap::new(),
                    tx: 0,
                    rx: 0,
                },
            );
        }
        let r = p.rounds.get_mut(&e.origin).unwrap();
        if r.deadline <= now {
            return Err(Error::Invalid("PUNCH_EXPIRED"));
        }
        if *phase == 1 {
            if r.id != *id {
                return Err(Error::Invalid("PUNCH_UNSOLICITED"));
            }
        } else {
            if r.remote.is_some_and(|prior| prior != (*id, *generation)) {
                return Err(Error::Invalid("PUNCH_CONFLICT"));
            }
            r.remote = Some((*id, *generation));
        }
        if *phase == 0 && r.replies < 3 {
            r.replies += 1;
            let ack = self.punch_payload(e.origin, 1, *id, wall, now, entries.len())?;
            let packet = self.sign_packet(ingress, e.origin, &ack, wall, now, None)?;
            self.transmit(&packet, now)?;
            self.punch_count(e.origin, true);
        }
        self.punch_count(e.origin, false);
        Ok(Vec::new())
    }

    fn punch_check_entries(
        &self,
        peer: NodeId,
        announcement: u64,
        entries: &[Candidate],
        now: u64,
    ) -> Result<()> {
        let (sequence, hints) = self
            .enrollment
            .as_ref()
            .and_then(|e| e.autonomy.directory.current(&peer, now))
            .ok_or(Error::Invalid("PUNCH_NO_ANNOUNCEMENT"))?;
        if announcement > sequence {
            return Err(Error::Invalid("PUNCH_NO_ANNOUNCEMENT"));
        }
        for entry in entries {
            let address = crate::socket_address(entry.family, entry.port, entry.ip)?;
            if !hints.iter().any(|hint| {
                hint.address == address
                    && matches!(hint.transport, TransportKind::Udp4 | TransportKind::Udp6)
            }) || !self.autonomy_udp_permitted(peer, address)
            {
                return Err(Error::Invalid("PUNCH_UNANNOUNCED_ENDPOINT"));
            }
        }
        Ok(())
    }

    /// Only this transaction's exact announced tuple may enter a signature check before Cookie.
    /// This path cannot validate a transport or install keys, sessions, Labels, routes or READY.
    pub(crate) fn punch_datagram(
        &mut self,
        endpoint: Endpoint,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Option<Result<()>> {
        let frame =
            mesh_wire::envelope::SignedFrame::decode(bytes, mesh_core::control::UDP_MAX).ok()?;
        if frame.header.message_type != 0x15 {
            return None;
        }
        let payload = match Payload::decode(0x15, frame.payload) {
            Ok(p) => p,
            Err(e) => return Some(Err(e.into())),
        };
        let Payload::Punch { phase, .. } = payload else {
            unreachable!()
        };
        if phase < 2 {
            return None;
        }
        self.sync_punches(now);
        Some(self.punch_direct(endpoint, bytes, &payload, wall, now))
    }

    fn punch_direct(
        &mut self,
        endpoint: Endpoint,
        bytes: &[u8],
        payload: &Payload,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let Payload::Punch {
            id,
            generation,
            announcement,
            expires,
            phase,
            entries,
        } = payload
        else {
            unreachable!()
        };
        let frame = mesh_wire::envelope::SignedFrame::decode(bytes, mesh_core::control::UDP_MAX)?;
        let peer = mesh_core::identity::node_id(frame.origin_public);
        let p = &self
            .enrollment
            .as_ref()
            .ok_or(Error::Invalid("PUNCH_UNSOLICITED"))?
            .autonomy
            .punch;
        let r = p
            .rounds
            .get(&peer)
            .ok_or(Error::Invalid("PUNCH_UNSOLICITED"))?;
        if frame.network != &self.trust.network
            || frame.recipient != &self.id()
            || r.deadline <= now
            || *expires <= wall
            || *expires > wall.saturating_add(24)
            || (*phase == 2 && r.remote != Some((*id, *generation)))
            || (*phase == 3 && (r.id != *id || !r.sent.contains(&endpoint)))
            || !p.bindings.contains(&(
                self.sockets[endpoint.socket].generation(),
                self.sockets[endpoint.socket].local_addr()?,
            ))
        {
            return Err(Error::Invalid("PUNCH_UNSOLICITED"));
        }
        self.check_member_lease(peer, now, false)?;
        self.check_member_lease(self.id(), now, false)?;
        self.check_discovery_management(peer, wall, now)?;
        if !self.trust.member(&peer)?.data || !self.trust.member(&self.id())?.data {
            return Err(Error::Invalid("DATA_DENIED"));
        }
        self.punch_check_entries(peer, *announcement, entries, now)?;
        let (_, hints) = self
            .enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .directory
            .current(&peer, now)
            .ok_or(Error::Invalid("PUNCH_NO_ANNOUNCEMENT"))?;
        if !hints.iter().any(|hint| hint.address == endpoint.address)
            || !self.autonomy_udp_permitted(peer, endpoint.address)
        {
            return Err(Error::Invalid("PUNCH_UNANNOUNCED_ENDPOINT"));
        }
        if !r.sent.contains(&endpoint) && r.sent.len() >= 4 {
            return Err(Error::Invalid("PUNCH_RESOURCE_LIMITED"));
        }
        // One peer's unvalidated probe cannot consume unbounded public-key work.
        self.admission.signature(now)?;
        self.stats.signature_checks += 1;
        let envelope = Envelope::decode(bytes, &self.trust, wall)?;
        if let Some(n) = self.neighbors.get_mut(&envelope.origin)
            && (!n.input.take(bytes.len(), now) || !n.signatures.take(1, now))
        {
            return Err(Error::Invalid("SIGNATURE_RESOURCE_LIMITED"));
        }
        if !self.replay.check(&envelope, bytes, wall)? {
            return Ok(());
        }
        self.punch_count(peer, false);
        if *phase == 2 {
            let r = self
                .enrollment
                .as_mut()
                .unwrap()
                .autonomy
                .punch
                .rounds
                .get_mut(&peer)
                .unwrap();
            if (!r.responses.contains_key(&endpoint) && r.responses.len() >= 4)
                || r.responses.get(&endpoint).copied().unwrap_or(0) >= 3
            {
                return Err(Error::Invalid("PUNCH_RESOURCE_LIMITED"));
            }
            *r.responses.entry(endpoint).or_default() += 1;
            // The response has one candidate, as does the request: no reflection amplification.
            let ack = self.punch_payload(peer, 3, *id, wall, now, 1)?;
            self.reserve_discovery_tuple(peer, endpoint.address)?;
            let packet = self.sign_packet(peer, peer, &ack, wall, now, Some(endpoint))?;
            if packet.bytes.len() > bytes.len() {
                return Err(Error::Invalid("AMPLIFICATION_RESOURCE_LIMITED"));
            }
            self.transmit(&packet, now)?;
            self.punch_count(peer, true);
        } else {
            self.enrollment
                .as_mut()
                .unwrap()
                .autonomy
                .punch
                .rounds
                .get_mut(&peer)
                .unwrap()
                .proved
                .insert(endpoint);
            if self.id() < peer
                // Reachability alone must not suppress the Noise chain a missing or expired HopAuth
                // still needs: only a completed epoch plus this exact live tuple makes it redundant.
                && !(self.neighbor_epoch(peer).is_some()
                    && self
                        .neighbors
                        .get(&peer)
                        .and_then(|n| n.validated.get(&(endpoint.socket, endpoint.address)))
                        .is_some_and(|until| *until > now))
                && !self
                    .handshakes
                    .values()
                    .any(|h| h.peer == peer && h.mode == Mode::NeighborAuth)
            {
                self.reserve_discovery_tuple(peer, endpoint.address)?;
                // The original chain remains the only authentication and installation authority.
                self.begin_handshake_at_active(
                    peer,
                    Mode::NeighborAuth,
                    wall,
                    now,
                    Some(endpoint.address),
                    Some(endpoint.socket),
                )?;
            }
        }
        Ok(())
    }

    pub fn punch_status(&self, now: u64) -> Vec<PunchStatus> {
        let Some(e) = &self.enrollment else {
            return Vec::new();
        };
        e.autonomy
            .punch
            .rounds
            .iter()
            .map(|(peer, r)| {
                let direct = self.hop_preferred.contains_key(peer) && self.live(now).contains(peer);
                let auth = self
                    .handshakes
                    .values()
                    .any(|h| h.peer == *peer && h.mode == Mode::NeighborAuth);
                let denied = self.check_member_lease(*peer, now, false).is_err()
                    || self.check_member_lease(self.id(), now, false).is_err()
                    || self.native.as_ref().is_some_and(|p| p.check().is_err());
                PunchStatus {
                    peer: *peer,
                    generation: e.autonomy.punch.generation,
                    transaction: r.id,
                    candidates: r
                        .sent
                        .iter()
                        .filter_map(|endpoint| {
                            self.sockets
                                .get(endpoint.socket)
                                .map(|socket| PunchCandidateStatus {
                                    address: endpoint.address,
                                    socket: endpoint.socket,
                                    generation: socket.generation(),
                                    proved: r.proved.contains(endpoint),
                                })
                        })
                        .collect(),
                    state: if denied {
                        "backoff"
                    } else if direct {
                        "direct"
                    } else if auth {
                        "authenticating"
                    } else if r.deadline <= now {
                        "backoff"
                    } else {
                        "probing"
                    },
                    reason: if denied {
                        "authorization_expired"
                    } else if direct || auth {
                        "none"
                    } else if r.deadline <= now {
                        "no_response"
                    } else {
                        "none"
                    },
                    sent: r.tx,
                    received: r.rx,
                    deadline_ms: r.deadline,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autonomy::punch_tests::Sites;
    use mesh_core::control::ControlSender;
    use mesh_core::session::Handshake;

    #[test]
    fn proved_second_socket_is_preserved_by_neighbor_authentication() {
        let mut sites = Sites::new();
        let victim = if sites.lab.nodes[1].id() < sites.lab.nodes[2].id() {
            1
        } else {
            2
        };
        let sender = 3 - victim;
        let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        sites.lab.nodes[victim]
            .sockets
            .push(crate::runtime::Io::new(socket));
        sites.pump(0, 7500);
        let peer = sites.lab.nodes[sender].id();
        let node = &sites.lab.nodes[victim];
        let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
        let endpoint = Endpoint {
            socket: 1,
            address: round.sent.iter().next().unwrap().address,
        };
        let (announcement, _) = node
            .enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .directory
            .current(&peer, 7500)
            .unwrap();
        let (_, entries) = sites.lab.nodes[sender].punch_entries(1007, 7500).unwrap();
        let payload = Payload::Punch {
            id: round.id,
            generation: round.remote.unwrap().1,
            announcement,
            expires: 1020,
            phase: 3,
            entries,
        };
        let bytes = ControlSender::default()
            .encode(
                &sites.lab.nodes[sender].identity,
                node.trust.network,
                node.id(),
                &payload,
                1007,
            )
            .unwrap();
        let node = &mut sites.lab.nodes[victim];
        // Unit-level handoff: arrange the recorded probe on the second live binding.
        node.enrollment
            .as_mut()
            .unwrap()
            .autonomy
            .punch
            .rounds
            .get_mut(&peer)
            .unwrap()
            .sent
            .insert(endpoint);
        node.punch_direct(endpoint, &bytes, &payload, 1007, 7500)
            .unwrap();
        let handshake = node
            .handshakes
            .values()
            .find(|h| h.peer == peer && h.mode == Mode::NeighborAuth)
            .unwrap();
        assert_eq!(handshake.socket, 1);
        assert_eq!(handshake.address, Some(endpoint.address));
        assert!(!node.hop_preferred.contains_key(&peer));
    }

    /// A phase-3 probe ACK on the exact tuple this Node already authenticated must not open a second
    /// NeighborAuth: a new Hop epoch retires the labels and INSTALL in flight on the current one.
    /// Reachability is not enough, so an expired tuple or a missing HopAuth still needs the chain.
    #[test]
    fn acknowledged_probe_on_authenticated_validation_does_not_restart_neighbor_authentication() {
        let mut sites = Sites::new();
        sites.pump(0, 7500);
        let victim = if sites.lab.nodes[1].id() < sites.lab.nodes[2].id() {
            1
        } else {
            2
        };
        let sender = 3 - victim;
        let peer = sites.lab.nodes[sender].id();
        let local = sites.lab.nodes[victim].id();
        let (now, wall) = (7500, 1007);
        let later = now + 25;
        let (id, remote_generation, round_sent) = {
            let round = &sites.lab.nodes[victim]
                .enrollment
                .as_ref()
                .expect("the fixture is a member")
                .autonomy
                .punch
                .rounds[&peer];
            assert!(
                round.deadline > later,
                "the round outlives every call in this test"
            );
            let remote = round
                .remote
                .expect("the rendezvous completed on both sides");
            (round.id, remote.1, round.sent.clone())
        };
        let (announcement, hints) = sites.lab.nodes[victim]
            .enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .directory
            .current(&peer, now)
            .expect("current signed announcement");
        // Copy the announced UDP candidates out so the mutable borrow below is the only one left.
        let announced: Vec<(std::net::SocketAddr, u16)> = hints
            .iter()
            .filter(|hint| matches!(hint.transport, TransportKind::Udp4 | TransportKind::Udp6))
            .map(|hint| (hint.address, hint.priority))
            .collect();
        // Only a tuple this round charged and the peer still announces passes the phase-3 guards.
        let endpoint = round_sent
            .iter()
            .copied()
            .find(|sent| {
                announced
                    .iter()
                    .any(|(address, _)| *address == sent.address)
            })
            .expect("the probed tuple is announced");
        let priority = announced
            .iter()
            .find(|(address, _)| *address == endpoint.address)
            .expect("selected from the announced hints")
            .1;
        let (family, port, ip) = crate::address_fields(endpoint.address);
        let entry = Candidate {
            id: 1,
            family,
            transport: 1,
            kind: 1,
            priority,
            port,
            ip,
        };
        let payload = Payload::Punch {
            id,
            generation: remote_generation,
            announcement,
            expires: wall + 20,
            phase: 3,
            entries: vec![entry],
        };
        // Three independently signed frames carrying that identical ACK, one per call below.
        let frames: [Vec<u8>; 3] = std::array::from_fn(|_| {
            ControlSender::default()
                .encode(
                    &sites.lab.nodes[sender].identity,
                    sites.lab.nodes[victim].trust.network,
                    local,
                    &payload,
                    wall,
                )
                .unwrap()
        });
        // A real completed NeighborAuth for this peer; only its live tuple and the probe are arranged.
        let trust = sites.lab.nodes[victim].trust.clone();
        let remote = &sites.lab.nodes[sender].identity;
        let handshake = [0x5a; 16];
        let mut initiator = Handshake::new_neighbor(
            &sites.lab.nodes[victim].identity,
            &trust,
            peer,
            true,
            handshake,
            wall,
        )
        .unwrap();
        let mut responder =
            Handshake::new_neighbor(remote, &trust, local, false, handshake, wall).unwrap();
        responder
            .read(&initiator.write().unwrap(), &trust, wall)
            .unwrap();
        initiator
            .read(&responder.write().unwrap(), &trust, wall)
            .unwrap();
        responder
            .read(&initiator.write().unwrap(), &trust, wall)
            .unwrap();
        let session = initiator.finish_neighbor().unwrap();
        let epoch = session.send.epoch();
        let node = &mut sites.lab.nodes[victim];
        // Steady state for the property under test: a half-open attempt would hide the branch.
        assert!(
            !node
                .handshakes
                .values()
                .any(|h| h.peer == peer && h.mode == Mode::NeighborAuth),
            "a half-open attempt would hide the branch under test"
        );
        assert!(
            !node.hop_preferred.contains_key(&peer),
            "the fixture has not authenticated this peer directly yet"
        );
        node.hop_preferred.insert(peer, epoch);
        node.hop_keys.insert((peer, epoch), session);
        let neighbor = node
            .neighbors
            .get_mut(&peer)
            .expect("direct peer of this round");
        neighbor
            .validated
            .insert((endpoint.socket, endpoint.address), now + 30_000);
        neighbor.endpoints.insert(endpoint.address, now + 30_000);
        node.enrollment
            .as_mut()
            .unwrap()
            .autonomy
            .punch
            .rounds
            .get_mut(&peer)
            .expect("captured round")
            .sent
            .insert(endpoint);
        let sent = (
            node.stats.udp_sent_frames,
            node.stats.tcp_sent_frames,
            node.handshakes.len(),
            node.signer.remaining(),
            node.pending.len(),
        );
        let checks = node.stats.signature_checks;
        let received = node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer].rx;
        node.punch_direct(endpoint, &frames[0], &payload, wall, now)
            .unwrap();
        let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
        assert!(
            round.proved.contains(&endpoint),
            "the ACK is still recorded"
        );
        assert_eq!(round.rx, received + 1);
        let restarted = node
            .handshakes
            .values()
            .any(|h| h.peer == peer && h.mode == Mode::NeighborAuth);
        assert!(!restarted, "a validated probe ACK restarted NeighborAuth");
        assert_eq!(node.stats.signature_checks, checks + 1);
        assert_eq!(
            (
                node.stats.udp_sent_frames,
                node.stats.tcp_sent_frames,
                node.handshakes.len(),
                node.signer.remaining(),
                node.pending.len(),
            ),
            sent,
            "a healthy probe ACK starts no NeighborAuth and sends nothing"
        );
        assert_eq!(node.hop_preferred.get(&peer), Some(&epoch));
        assert!(node.hop_keys.contains_key(&(peer, epoch)));
        // The same ACK on a tuple whose validation has just run out still starts the original chain.
        node.neighbors
            .get_mut(&peer)
            .unwrap()
            .validated
            .insert((endpoint.socket, endpoint.address), now);
        node.punch_direct(endpoint, &frames[1], &payload, wall, later)
            .unwrap();
        assert!(
            node.handshakes
                .values()
                .any(|h| h.peer == peer && h.mode == Mode::NeighborAuth),
            "an expired tuple still needs the original chain"
        );
        // Reachability alone cannot suppress the required Noise: drop only this artificial attempt,
        // then keep the exact tuple live while removing the completed HopAuth.
        let started: BTreeSet<_> = node
            .handshakes
            .iter()
            .filter(|(_, h)| h.peer == peer && h.mode == Mode::NeighborAuth)
            .map(|(id, _)| *id)
            .collect();
        assert_eq!(started.len(), 1, "one original chain was started");
        node.discard_initial_handshakes(&started);
        assert!(
            !node
                .handshakes
                .values()
                .any(|h| h.peer == peer && h.mode == Mode::NeighborAuth)
        );
        node.hop_preferred.remove(&peer);
        node.hop_keys.retain(|(owner, _), _| *owner != peer);
        node.neighbors
            .get_mut(&peer)
            .unwrap()
            .validated
            .insert((endpoint.socket, endpoint.address), later + 30_000);
        node.punch_direct(endpoint, &frames[2], &payload, wall, later)
            .unwrap();
        let opened = node
            .handshakes
            .values()
            .find(|h| h.peer == peer && h.mode == Mode::NeighborAuth)
            .expect("a live tuple without a completed HopAuth still needs Noise");
        assert_eq!(opened.socket, endpoint.socket);
        assert_eq!(opened.address, Some(endpoint.address));
        assert!(node.neighbor_epoch(peer).is_none());
    }

    #[test]
    fn fresh_remote_request_during_backoff_does_not_revive_old_ids_or_grant_credit() {
        let mut sites = Sites::new();
        sites.pump(0, 7500);
        let peer = sites.lab.nodes[2].id();
        let home = sites.lab.nodes[0].id();
        let node = &sites.lab.nodes[1];
        let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
        let old_local = round.id;
        let (old_remote, generation) = round.remote.unwrap();
        let (announcement, _) = node
            .enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .directory
            .current(&peer, 7500)
            .unwrap();
        let (_, entries) = sites.lab.nodes[2].punch_entries(1007, 7500).unwrap();
        let request = Payload::Punch {
            id: old_remote,
            generation,
            announcement,
            expires: 1020,
            phase: 0,
            entries,
        };
        let mut fresh = request.clone();
        if let Payload::Punch { id, .. } = &mut fresh {
            id[0] ^= 1;
        }
        let mut late_ack = request.clone();
        if let Payload::Punch { id, phase, .. } = &mut late_ack {
            *id = old_local;
            *phase = 1;
        }
        let packets = [request, fresh, late_ack].map(|payload| {
            ControlSender::default()
                .encode(
                    &sites.lab.nodes[2].identity,
                    node.trust.network,
                    node.id(),
                    &payload,
                    1007,
                )
                .unwrap()
        });
        let node = &mut sites.lab.nodes[1];
        node.enrollment
            .as_mut()
            .unwrap()
            .autonomy
            .punch
            .rounds
            .get_mut(&peer)
            .unwrap()
            .deadline = 7500;
        node.sync_punches(7500);
        let excluded = BTreeSet::from([home]);
        assert!(
            node.enrollment
                .as_mut()
                .unwrap()
                .autonomy
                .directory
                .next_family_attempt(7500, &excluded, &BTreeSet::new())
                .is_none()
        );
        let old = Envelope::decode(&packets[0], &node.trust, 1007).unwrap();
        assert!(matches!(
            node.receive_punch(&old, home, &packets[0], 1007, 7500),
            Err(Error::Invalid("PUNCH_EXPIRED"))
        ));
        let fresh = Envelope::decode(&packets[1], &node.trust, 1007).unwrap();
        node.receive_punch(&fresh, home, &packets[1], 1007, 7500)
            .unwrap();
        let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
        let (id, deadline) = (round.id, round.deadline);
        assert_ne!(id, old_local);
        assert!(round.sent.is_empty());
        assert!(deadline <= 7500 + WINDOW);
        // Exercise idempotence even before the outer CONTROL replay cache filters duplicates.
        for _ in 0..5 {
            node.receive_punch(&fresh, home, &packets[1], 1007, 7500)
                .unwrap();
        }
        assert!(
            node.receive_punch(&old, home, &packets[0], 1007, 7500)
                .is_err()
        );
        let late = Envelope::decode(&packets[2], &node.trust, 1007).unwrap();
        assert!(
            node.receive_punch(&late, home, &packets[2], 1007, 7500)
                .is_err()
        );
        let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
        assert_eq!((round.id, round.deadline), (id, deadline));
        assert!(round.sent.is_empty());
        assert!(round.replies <= 3);
        assert!(
            node.enrollment
                .as_mut()
                .unwrap()
                .autonomy
                .directory
                .next_family_attempt(7500, &excluded, &BTreeSet::new())
                .is_none()
        );
        assert!(!node.hop_preferred.contains_key(&peer));
    }
}
