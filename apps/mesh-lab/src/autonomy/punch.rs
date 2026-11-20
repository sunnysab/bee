//! Owner-polled rendezvous. A challenge hit hands a tuple to Cookie/Noise, never to routing.
use super::*;
use crate::{Datagram, Endpoint};
use mesh_core::control::{Candidate, Envelope};

const MAX_PEERS: usize = 128;
const WINDOW: u64 = 24_000;
const ANNOUNCEMENT_REJECTION_LIMIT: usize = 8;
const DIRECT_PROBE_EVENT_LIMIT: usize = 4;
const RELAY_PUNCH_EVENT_LIMIT: usize = 6;
// Signed frames held until this relay receives and gossips the referenced version (or newer).
// Count-bounded; each frame is at most one CONTROL datagram.
const MAX_DEFERRED: usize = 8;

#[derive(Clone)]
struct Round {
    id: [u8; 16],
    remote: Option<([u8; 16], u64)>,
    announcement: Option<u64>,
    deadline: u64,
    requests: u8,
    acknowledged: bool,
    last_probe: Option<Endpoint>,
    replies: u8,
    sent: BTreeSet<Endpoint>,
    proved: BTreeSet<Endpoint>,
    responses: BTreeMap<Endpoint, u8>,
    tx: u32,
    rx: u32,
}

impl Round {
    fn both_ready(&self) -> bool {
        self.acknowledged && self.remote.is_some()
    }
}

/// One original signed frame, the ingress that authenticated it, and the exact record version it
/// references. Never re-signed or truncated; every field is re-checked before a release.
struct Deferred {
    origin: NodeId,
    ingress: NodeId,
    epoch: mesh_core::EpochId,
    recipient: NodeId,
    id: [u8; 16],
    generation: u64,
    phase: u8,
    sequence: u64,
    expires: u64,
    deadline: u64,
    bytes: Vec<u8>,
}

pub(super) struct Punches {
    generation: u64,
    bindings: Vec<(u64, SocketAddr)>,
    advertised: Vec<SocketAddr>,
    rounds: BTreeMap<NodeId, Round>,
    announcement_rejections: VecDeque<PunchAnnouncementRejection>,
    direct_probe_events: VecDeque<DirectProbeEvent>,
    relay_punch_events: VecDeque<RelayPunchEvent>,
    deferred: VecDeque<Deferred>,
    #[cfg(test)]
    pub(super) immediate_last_probe: bool,
}
impl Punches {
    pub(super) fn contains(&self, peer: &NodeId) -> bool {
        self.rounds.contains_key(peer)
    }
    pub(super) fn expire_deferred(&mut self, wall: u64, now: u64) {
        self.deferred
            .retain(|held| held.expires > wall && held.deadline > now);
    }
    pub(super) fn peer_count(&self) -> usize {
        self.rounds.len()
    }
    pub(super) fn remove(&mut self, peer: NodeId, own: NodeId) {
        if peer == own {
            self.rounds.clear();
            self.announcement_rejections.clear();
            self.direct_probe_events.clear();
            self.relay_punch_events.clear();
            self.deferred.clear();
        } else {
            self.rounds.remove(&peer);
            self.announcement_rejections
                .retain(|event| event.peer != peer && event.ingress != peer);
            self.direct_probe_events.retain(|event| event.peer != peer);
            self.deferred.retain(|held| {
                held.origin != peer && held.ingress != peer && held.recipient != peer
            });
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
            announcement_rejections: VecDeque::new(),
            direct_probe_events: VecDeque::new(),
            relay_punch_events: VecDeque::new(),
            deferred: VecDeque::new(),
            #[cfg(test)]
            immediate_last_probe: false,
        }
    }
}

#[derive(serde::Serialize)]
pub(crate) struct PunchAnnouncementRejection {
    at_ms: u64,
    peer: NodeId,
    ingress: NodeId,
    source: SocketAddr,
    message_id: [u8; 16],
    phase: u8,
    referenced_sequence: u64,
    directory_sequence: Option<u64>,
    directory_candidates: Option<usize>,
    node_sequence: Option<u64>,
}

/// The peer, message ID and phase are claims until the envelope check succeeds.
#[derive(serde::Serialize)]
pub(crate) struct DirectProbeEvent {
    peer: NodeId,
    message_id: [u8; 16],
    phase: u8,
    socket: usize,
    at_ms: u64,
    stage: &'static str,
    verified: bool,
    error: Option<&'static str>,
}

pub(crate) struct RelayPunchEvent {
    pub(crate) message_id: [u8; 16],
    pub(crate) at_ms: u64,
    pub(crate) outcome: &'static str,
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
        &mut self,
        peer: NodeId,
        phase: u8,
        id: [u8; 16],
        wall: u64,
        now: u64,
        max: usize,
    ) -> Result<Payload> {
        let (sequence, mut entries) = self
            .punch_entries(wall, now)
            .ok_or(Error::Invalid("PUNCH_NO_PUBLICATION"))?;
        entries.truncate(max);
        let p = &mut self.enrollment.as_mut().expect("enabled").autonomy.punch;
        let r = p
            .rounds
            .get_mut(&peer)
            .ok_or(Error::Invalid("PUNCH_CANCELLED"))?;
        // Keep this round's offer reference stable, but always use current signed endpoints.
        let announcement = *r.announcement.get_or_insert(sequence);
        if announcement > sequence {
            return Err(Error::Invalid("PUNCH_NO_PUBLICATION"));
        }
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
            p.deferred.clear();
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
        // A held frame never outlives its own window or a lost grant, even before release runs.
        p.deferred.retain(|held| {
            now < held.deadline
                && !invalid.contains(&held.origin)
                && !invalid.contains(&held.ingress)
                && !invalid.contains(&held.recipient)
        });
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
                    announcement: None,
                    deadline: now.saturating_add(WINDOW),
                    requests: 0,
                    acknowledged: false,
                    last_probe: None,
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
        // Spend one already charged repeat only after the relay has carried both sides' consent.
        let wait = request && r.requests == 3 && !r.both_ready() && r.sent.contains(&endpoint);
        #[cfg(test)]
        let wait = wait
            && !self
                .enrollment
                .as_ref()
                .unwrap()
                .autonomy
                .punch
                .immediate_last_probe;
        if wait {
            self.enrollment
                .as_mut()
                .unwrap()
                .autonomy
                .punch
                .rounds
                .get_mut(&peer)
                .unwrap()
                .last_probe = Some(endpoint);
            return Ok(true);
        }
        self.send_punch_probe(peer, endpoint, id, wall, now)?;
        Ok(true)
    }

    fn send_punch_probe(
        &mut self,
        peer: NodeId,
        endpoint: Endpoint,
        id: [u8; 16],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.reserve_discovery_tuple(peer, endpoint.address)?;
        let payload = self.punch_payload(peer, 2, id, wall, now, 1)?;
        let packet = self.sign_packet(peer, peer, &payload, wall, now, Some(endpoint))?;
        self.transmit(&packet, now)?;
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
        self.punch_count(peer, true);
        Ok(())
    }

    pub(super) fn flush_last_probes(&mut self, wall: u64, now: u64) {
        let Some(e) = self.enrollment.as_mut() else {
            return;
        };
        let due: Vec<_> = e
            .autonomy
            .punch
            .rounds
            .iter_mut()
            .filter_map(|(&peer, r)| {
                let ep = r.last_probe?;
                if r.deadline <= now || !r.proved.is_empty() {
                    r.last_probe = None;
                    return None;
                }
                if !r.both_ready() {
                    return None;
                }
                r.last_probe = None;
                Some((peer, ep, r.id))
            })
            .collect();
        for (peer, ep, id) in due {
            if !self.require_hop_auth
                || self.tcp_only
                || self.punch_relay(peer, now).is_none()
                || self.check_member_lease(peer, now, false).is_err()
                || self.check_member_lease(self.id(), now, false).is_err()
                || ![peer, self.id()]
                    .iter()
                    .all(|p| self.trust.member(p).is_ok_and(|m| m.data))
                || self.check_discovery_management(peer, wall, now).is_err()
                || !self.autonomy_udp_permitted(peer, ep.address)
                || !self
                    .enrollment
                    .as_ref()
                    .unwrap()
                    .autonomy
                    .directory
                    .current(&peer, now)
                    .is_some_and(|(_, hints)| hints.iter().any(|h| h.address == ep.address))
                || self.udp_endpoint(peer, ep.address).ok() != Some(ep)
            {
                continue;
            }
            if self.send_punch_probe(peer, ep, id, wall, now).is_err() {
                self.stats.control_errors += 1;
            }
        }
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
        source: SocketAddr,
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
            // Hold while this relay is missing the referenced version or still owes it to the peer.
            if next == e.recipient
                && let Some(reason) =
                    self.relay_punch_wait(e.origin, *announcement, next, wall, now)
            {
                self.hold_punch(raw, e, ingress, wall, now)?;
                self.record_relay_punch(e.id, now, reason);
                return Ok(Vec::new());
            }
            self.forward_punch(raw, e.recipient, next, now)?;
            self.record_relay_punch(e.id, now, "submitted");
            return Ok(Vec::new());
        }
        let mut directory = None;
        let check = self.punch_check_entries(
            e.origin,
            *announcement,
            entries,
            wall,
            now,
            Some(&mut directory),
        );
        if matches!(check, Err(Error::Invalid("PUNCH_NO_ANNOUNCEMENT")))
            && let Some(enrollment) = &mut self.enrollment
        {
            let state = &mut enrollment.autonomy;
            let node_sequence = state
                .topology
                .node_record(&e.origin, wall, now)
                .map(|record| record.sequence);
            let events = &mut state.punch.announcement_rejections;
            if events.len() == ANNOUNCEMENT_REJECTION_LIMIT {
                events.pop_front();
            }
            events.push_back(PunchAnnouncementRejection {
                at_ms: now,
                peer: e.origin,
                ingress,
                source,
                message_id: e.id,
                phase: *phase,
                referenced_sequence: *announcement,
                directory_sequence: directory.map(|(sequence, _)| sequence),
                directory_candidates: directory.map(|(_, count)| count),
                node_sequence,
            });
        }
        check?;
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
                    announcement: None,
                    deadline: now.saturating_add(expires.saturating_sub(wall).saturating_mul(1000)),
                    requests: 0,
                    acknowledged: false,
                    last_probe: None,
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
            r.acknowledged = true;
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

    /// A newer request may arrive before its own publication reaches this relay. If the relay
    /// already knows the version, only ordinary gossip still queued to this peer delays it.
    fn relay_punch_wait(
        &self,
        origin: NodeId,
        announcement: u64,
        next: NodeId,
        wall: u64,
        now: u64,
    ) -> Option<&'static str> {
        let autonomy = &self.enrollment.as_ref()?.autonomy;
        if autonomy
            .topology
            .node_record(&origin, wall, now)
            .is_none_or(|record| record.sequence < announcement)
        {
            return Some("waiting_for_announcement");
        }
        autonomy
            .queue
            .iter()
            .any(|flood| {
                flood.key == Key::Node(origin)
                    && !flood.repair
                    && flood.expires > wall
                    && flood.deadline > now
                    && flood.targets.contains(&next)
                    && Record::decode(&flood.bytes).is_ok_and(|record| {
                        matches!(record.body, Body::Node { .. })
                            && record.id() == origin
                            && record.sequence >= announcement
                    })
            })
            .then_some("announcement_queued")
    }

    /// Keep the original signed frame. Nothing is re-signed, re-parameterized or replayed here.
    fn hold_punch(
        &mut self,
        raw: &[u8],
        e: &Envelope,
        ingress: NodeId,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if e.hop_limit <= 1 {
            return Err(Error::Invalid("CONTROL_TTL"));
        }
        let epoch = self
            .neighbor_epoch(ingress)
            .ok_or(Error::Invalid("PUNCH_REQUIRES_AUTHENTICATED_INGRESS"))?;
        let Payload::Punch {
            id,
            generation,
            announcement,
            expires,
            phase,
            ..
        } = &e.payload
        else {
            unreachable!()
        };
        let p = &mut self
            .enrollment
            .as_mut()
            .ok_or(Error::Invalid("MEMBERSHIP_NOT_ENABLED"))?
            .autonomy
            .punch;
        p.expire_deferred(wall, now);
        // Only retransmissions of the same leg may replace a held frame.
        if let Some(index) = p.deferred.iter().position(|held| {
            held.origin == e.origin
                && held.ingress == ingress
                && held.recipient == e.recipient
                && (held.id, held.generation, held.phase) == (*id, *generation, *phase)
        }) {
            p.deferred.remove(index);
        }
        // Refuse instead of evicting an already accepted frame; the sender retries on its own credit.
        if p.deferred.len() >= MAX_DEFERRED {
            return Err(Error::Invalid("PUNCH_RELAY_LIMITED"));
        }
        let expires = e.expires.min(*expires);
        p.deferred.push_back(Deferred {
            origin: e.origin,
            ingress,
            epoch,
            recipient: e.recipient,
            id: *id,
            generation: *generation,
            phase: *phase,
            sequence: *announcement,
            expires,
            deadline: now.saturating_add(expires.saturating_sub(wall).saturating_mul(1000)),
            bytes: raw.to_vec(),
        });
        Ok(())
    }

    /// The only relay path. Deferred releases reuse it, so both cases pass the same authorization.
    fn forward_punch(
        &mut self,
        raw: &[u8],
        recipient: NodeId,
        expected: NodeId,
        now: u64,
    ) -> Result<()> {
        if !self.trust.member(&self.id())?.relay || !self.management_relay_allowed(now) {
            return Err(Error::Invalid("RELAY_DENIED"));
        }
        if self.route_next(recipient)? != expected {
            return Err(Error::Invalid("NO_CONTROL_ROUTE"));
        }
        let bytes = Envelope::forward(raw)?;
        let target = self.udp_endpoint(expected, self.endpoint(expected, now, None)?)?;
        let packet = Datagram {
            next: expected,
            address: target.address,
            socket: target.socket,
            bytes,
        };
        self.transmit(&packet, now)
    }

    /// Release only frames whose referenced version already left towards the same next hop. Every
    /// stored field is re-derived: membership, relay and discovery grants, the ingress Hop epoch,
    /// the current next hop, the original signature and both deadlines. A failed check discards.
    pub(super) fn release_held_punches(
        &mut self,
        origin: NodeId,
        sequence: u64,
        next: NodeId,
        wall: u64,
        now: u64,
    ) {
        let held = {
            let Some(enrollment) = self.enrollment.as_mut() else {
                return;
            };
            let mut release = Vec::new();
            let mut keep = VecDeque::new();
            for frame in std::mem::take(&mut enrollment.autonomy.punch.deferred) {
                if frame.origin == origin && frame.recipient == next && frame.sequence <= sequence {
                    release.push(frame);
                } else {
                    keep.push_back(frame);
                }
            }
            enrollment.autonomy.punch.deferred = keep;
            release
        };
        for frame in held {
            if frame.deadline <= now || frame.expires <= wall {
                continue;
            }
            if self.neighbor_epoch(frame.ingress) != Some(frame.epoch)
                || !self.live(now).contains(&frame.ingress)
            {
                continue;
            }
            if self.check_member_lease(frame.origin, now, false).is_err()
                || self.check_member_lease(frame.ingress, now, false).is_err()
                || self
                    .check_member_lease(frame.recipient, now, false)
                    .is_err()
                || self.check_member_lease(self.id(), now, false).is_err()
                || self
                    .check_discovery_management(frame.origin, wall, now)
                    .is_err()
                || self.trust.member(&self.id()).is_err()
                || self.trust.member(&frame.origin).is_err()
                || self.trust.member(&frame.recipient).is_err()
            {
                continue;
            }
            let Ok(envelope) = Envelope::decode(&frame.bytes, &self.trust, wall) else {
                continue;
            };
            if envelope.origin != frame.origin || envelope.recipient != frame.recipient {
                continue;
            }
            match self.forward_punch(&frame.bytes, frame.recipient, next, now) {
                Ok(()) => self.record_relay_punch(envelope.id, now, "submitted"),
                Err(error) => {
                    self.record_relay_punch_error(envelope.id, now, &error);
                    self.stats.control_errors += 1;
                    self.record_drop(error);
                }
            }
        }
    }

    fn punch_check_entries(
        &self,
        peer: NodeId,
        announcement: u64,
        entries: &[Candidate],
        wall: u64,
        now: u64,
        observed_directory: Option<&mut Option<(u64, usize)>>,
    ) -> Result<()> {
        let current = self
            .enrollment
            .as_ref()
            .and_then(|e| e.autonomy.directory.current(&peer, now));
        // Use the result of the original permit check, which also reads the real clock.
        if let Some(observed) = observed_directory {
            *observed = current.map(|(sequence, hints)| (sequence, hints.len()));
        }
        let (sequence, hints) = current.ok_or(Error::Invalid("PUNCH_NO_ANNOUNCEMENT"))?;
        if announcement > sequence || hints.is_empty() {
            return Err(Error::Invalid("PUNCH_NO_ANNOUNCEMENT"));
        }
        let record = self
            .enrollment
            .as_ref()
            .and_then(|e| e.autonomy.topology.node_record(&peer, wall, now))
            .filter(|record| announcement <= record.sequence)
            .ok_or(Error::Invalid("PUNCH_NO_ANNOUNCEMENT"))?;
        let Body::Node { endpoints, .. } = &record.body else {
            return Err(Error::Invalid("PUNCH_NO_ANNOUNCEMENT"));
        };
        // Verify the signed offer; Directory and source-tuple guards separately restrict IO.
        for entry in entries {
            let address = crate::socket_address(entry.family, entry.port, entry.ip)?;
            if !endpoints.iter().any(|hint| {
                hint.address == address
                    && matches!(hint.transport, TransportKind::Udp4 | TransportKind::Udp6)
            }) {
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
        let mut stage = "round";
        let result = self.punch_direct(endpoint, bytes, &payload, wall, now, &mut stage);
        let peer = mesh_core::identity::node_id(frame.origin_public);
        if frame.network == &self.trust.network
            && frame.recipient == &self.id()
            && self.trust.member(&peer).is_ok()
            && let Some(e) = self.enrollment.as_mut()
            && e.autonomy
                .directory
                .current(&peer, now)
                .is_some_and(|(_, hints)| {
                    hints.iter().any(|hint| {
                        hint.address == endpoint.address
                            && matches!(hint.transport, TransportKind::Udp4 | TransportKind::Udp6)
                    })
                })
        {
            let events = &mut e.autonomy.punch.direct_probe_events;
            if events.len() == DIRECT_PROBE_EVENT_LIMIT {
                events.pop_front();
            }
            let error = match &result {
                Ok(()) => None,
                Err(Error::Invalid(reason)) => Some(*reason),
                Err(Error::Wire(_)) => Some("wire"),
                Err(Error::Control(_)) => Some("control"),
                Err(Error::Noise(_)) => Some("noise"),
                Err(Error::Io(_)) => Some("io"),
            };
            events.push_back(DirectProbeEvent {
                peer,
                message_id: frame.header.message_id,
                phase,
                socket: endpoint.socket,
                at_ms: now,
                stage,
                verified: matches!(stage, "neighbor_budget" | "replay" | "probe" | "response"),
                error,
            });
        }
        Some(result)
    }

    fn punch_direct(
        &mut self,
        endpoint: Endpoint,
        bytes: &[u8],
        payload: &Payload,
        wall: u64,
        now: u64,
        stage: &mut &'static str,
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
        *stage = "scope";
        if frame.network != &self.trust.network || frame.recipient != &self.id() {
            return Err(Error::Invalid("PUNCH_UNSOLICITED"));
        }
        *stage = "deadline";
        if r.deadline <= now || *expires <= wall || *expires > wall.saturating_add(24) {
            return Err(Error::Invalid("PUNCH_UNSOLICITED"));
        }
        if *phase == 2 && r.remote != Some((*id, *generation)) {
            *stage = match r.remote {
                None => "remote_absent",
                Some((remote_id, _)) if remote_id != *id => "id_mismatch",
                Some(_) => "generation_mismatch",
            };
            return Err(Error::Invalid("PUNCH_UNSOLICITED"));
        }
        if *phase == 3 && (r.id != *id || !r.sent.contains(&endpoint)) {
            *stage = "transaction";
            return Err(Error::Invalid("PUNCH_UNSOLICITED"));
        }
        *stage = "binding";
        if !p.bindings.contains(&(
            self.sockets[endpoint.socket].generation(),
            self.sockets[endpoint.socket].local_addr()?,
        )) {
            return Err(Error::Invalid("PUNCH_UNSOLICITED"));
        }
        *stage = "authorization";
        self.check_member_lease(peer, now, false)?;
        self.check_member_lease(self.id(), now, false)?;
        self.check_discovery_management(peer, wall, now)?;
        if !self.trust.member(&peer)?.data || !self.trust.member(&self.id())?.data {
            return Err(Error::Invalid("DATA_DENIED"));
        }
        *stage = "announcement";
        self.punch_check_entries(peer, *announcement, entries, wall, now, None)?;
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
        *stage = "resource";
        if !r.sent.contains(&endpoint) && r.sent.len() >= 4 {
            return Err(Error::Invalid("PUNCH_RESOURCE_LIMITED"));
        }
        // One peer's unvalidated probe cannot consume unbounded public-key work.
        self.admission.signature(now)?;
        self.stats.signature_checks += 1;
        *stage = "envelope";
        let envelope = Envelope::decode(bytes, &self.trust, wall)?;
        *stage = "neighbor_budget";
        if let Some(n) = self.neighbors.get_mut(&envelope.origin)
            && (!n.input.take(bytes.len(), now) || !n.signatures.take(1, now))
        {
            return Err(Error::Invalid("SIGNATURE_RESOURCE_LIMITED"));
        }
        *stage = "replay";
        if !self.replay.check(&envelope, bytes, wall)? {
            return Ok(());
        }
        self.punch_count(peer, false);
        *stage = if *phase == 2 { "probe" } else { "response" };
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
            // Either side can get the only proof. Resolve crossed attempts in NeighborAuth.
            // Only a completed epoch plus this exact live tuple makes authentication redundant.
            if !(self.neighbor_epoch(peer).is_some()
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

    pub(crate) fn punch_announcement_rejections(&self) -> Vec<&PunchAnnouncementRejection> {
        self.enrollment
            .iter()
            .flat_map(|e| &e.autonomy.punch.announcement_rejections)
            .collect()
    }

    pub(crate) fn direct_probe_events(&self) -> impl Iterator<Item = &DirectProbeEvent> {
        self.enrollment
            .iter()
            .flat_map(|e| &e.autonomy.punch.direct_probe_events)
    }

    pub(crate) fn relay_punch_events(&self) -> impl Iterator<Item = &RelayPunchEvent> {
        self.enrollment
            .iter()
            .flat_map(|e| &e.autonomy.punch.relay_punch_events)
    }

    pub(crate) fn record_relay_punch_error(
        &mut self,
        message_id: [u8; 16],
        now: u64,
        error: &Error,
    ) {
        let outcome = match error {
            Error::Invalid(reason) => reason,
            Error::Io(_) => "IO_ERROR",
            _ => "RELAY_ERROR",
        };
        self.record_relay_punch(message_id, now, outcome);
    }

    fn record_relay_punch(&mut self, message_id: [u8; 16], now: u64, outcome: &'static str) {
        let Some(e) = self.enrollment.as_mut() else {
            return;
        };
        let events = &mut e.autonomy.punch.relay_punch_events;
        if events.len() == RELAY_PUNCH_EVENT_LIMIT {
            events.pop_front();
        }
        events.push_back(RelayPunchEvent {
            message_id,
            at_ms: now,
            outcome,
        });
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
    use crate::autonomy::{punch_tests::Sites, tests::Lab};

    #[test]
    fn relayed_punch_waits_for_the_queued_node_announcement_without_extending_expiry() {
        assert_relay_punch_wait(true);
    }

    #[test]
    fn request_cannot_overtake_an_announcement_the_relay_has_not_seen() {
        assert_relay_punch_wait(false);
    }

    fn assert_relay_punch_wait(record_first: bool) {
        let mut lab = Lab::new(4);
        lab.pump(0, 5000);
        let (home, leaves) = lab.nodes.split_first_mut().unwrap();
        let (sender, receivers) = leaves.split_first_mut().unwrap();
        let receiver = &mut receivers[0];
        let (relay, origin, target) = (home.id(), sender.id(), receiver.id());
        let (wall, now) = (1005, 5000);
        let known = |node: &Node, now| {
            node.enrollment
                .as_ref()
                .unwrap()
                .autonomy
                .directory
                .current(&origin, now)
                .map(|(sequence, _)| sequence)
        };
        let old = known(receiver, now).expect("receiver knows the old signed announcement");
        let state = &mut home.enrollment.as_mut().unwrap().autonomy;
        state.queue.clear();
        state.next_publish = now + 10_000;
        state.next_entropy = now + 10_000;
        state.output = crate::Bucket::new(2, 2);
        assert!(state.output.take(2, now));

        let body = sender
            .enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .topology
            .node_record(&origin, wall, now)
            .unwrap()
            .body
            .clone();
        sender.publish_record(body, wall, now).unwrap();
        let (sequence, entries) = sender.punch_entries(wall, now).unwrap();
        assert!(sequence > old);
        let record = sender
            .enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .topology
            .node_record(&origin, wall, now)
            .unwrap()
            .encode()
            .unwrap();
        let deliver_record = |sender: &mut Node, home: &mut Node| {
            sender
                .send_new(
                    relay,
                    relay,
                    &Payload::Autonomy {
                        record: record.clone(),
                    },
                    wall,
                    now,
                )
                .unwrap();
            home.poll(wall, now).unwrap();
            assert_eq!(known(home, now), Some(sequence));
            let state = &home.enrollment.as_ref().unwrap().autonomy;
            let pending = state
                .queue
                .iter()
                .find(|flood| flood.key == Key::Node(origin) && flood.targets.contains(&target))
                .expect("the exact target is still queued");
            assert_eq!(Record::decode(&pending.bytes).unwrap().sequence, sequence);
        };
        if record_first {
            deliver_record(sender, home);
        } else {
            assert!(known(home, now).is_some_and(|s| s < sequence));
        }

        let transaction = [1; 16];
        let mut message_ids = Vec::new();
        for (phase, expires) in [(0, wall + 20), (1, wall + 1), (0, wall + 25)] {
            let packet = sender
                .send_new(
                    relay,
                    target,
                    &Payload::Punch {
                        id: transaction,
                        generation: 1,
                        announcement: sequence,
                        expires,
                        phase,
                        entries: entries.clone(),
                    },
                    wall,
                    now,
                )
                .unwrap();
            message_ids.push(
                Envelope::decode(&packet.bytes, &home.trust, wall)
                    .unwrap()
                    .id,
            );
        }
        home.poll(wall, now).unwrap();
        let wait_reason = if record_first {
            "announcement_queued"
        } else {
            "waiting_for_announcement"
        };
        assert_eq!(
            home.relay_punch_events()
                .filter(|event| message_ids.contains(&event.message_id))
                .map(|event| (event.message_id, event.at_ms, event.outcome))
                .collect::<Vec<_>>(),
            [
                (message_ids[0], now, wait_reason),
                (message_ids[1], now, wait_reason),
                (message_ids[2], now, "PUNCH_EXPIRED"),
            ]
        );
        assert_eq!(
            home.enrollment
                .as_ref()
                .unwrap()
                .autonomy
                .punch
                .deferred
                .len(),
            2
        );
        receiver.poll(wall, now).unwrap();
        assert_eq!(known(receiver, now), Some(old));
        assert!(
            !receiver
                .punch_announcement_rejections()
                .iter()
                .any(|event| message_ids.contains(&event.message_id))
        );
        if !record_first {
            deliver_record(sender, home);
        }
        let endpoint = Endpoint {
            socket: 0,
            address: sender.sockets[0].local_addr().unwrap(),
        };
        assert!(
            receiver
                .punch_candidate(origin, endpoint.address, wall, now)
                .unwrap()
        );
        let probe = sender
            .sign_packet(
                target,
                target,
                &Payload::Punch {
                    id: transaction,
                    generation: 1,
                    announcement: sequence,
                    expires: wall + 20,
                    phase: 2,
                    entries,
                },
                wall,
                now,
                Some(Endpoint {
                    socket: 0,
                    address: receiver.sockets[0].local_addr().unwrap(),
                }),
            )
            .unwrap();
        let checks = receiver.stats.signature_checks;
        let mut other = transaction;
        other[0] ^= 1;
        for (remote, expected) in [
            (Some((other, 1)), "id_mismatch"),
            (Some((transaction, 2)), "generation_mismatch"),
            (None, "remote_absent"),
        ] {
            receiver
                .enrollment
                .as_mut()
                .unwrap()
                .autonomy
                .punch
                .rounds
                .get_mut(&origin)
                .unwrap()
                .remote = remote;
            assert!(matches!(
                receiver.punch_datagram(endpoint, &probe.bytes, wall, now),
                Some(Err(Error::Invalid("PUNCH_UNSOLICITED")))
            ));
            let rejected = receiver.direct_probe_events().last().unwrap();
            assert_eq!(rejected.stage, expected);
            assert!(!rejected.verified);
            assert_eq!(receiver.stats.signature_checks, checks);
        }

        home.autonomy_tick(1006, 6000).unwrap();
        assert!(
            home.enrollment
                .as_ref()
                .unwrap()
                .autonomy
                .punch
                .deferred
                .is_empty()
        );
        // Inspect the original signed messages before letting the receiver process them.
        let mut observed = Vec::new();
        let mut bytes = [0; 2048];
        while let Ok((size, addr)) = receiver.sockets[0].recv_from(&mut bytes) {
            if let Ok(e) = Envelope::decode(&bytes[..size], &receiver.trust, 1006) {
                match e.payload {
                    Payload::Autonomy { record }
                        if Record::decode(&record)
                            .is_ok_and(|r| r.id() == origin && r.sequence == sequence) =>
                    {
                        observed.push("announcement")
                    }
                    Payload::Punch { .. } if e.id == message_ids[0] => {
                        assert_eq!(known(receiver, 6000), Some(sequence));
                        assert!(matches!(
                            receiver.punch_datagram(endpoint, &probe.bytes, 1006, 6000),
                            Some(Err(Error::Invalid("PUNCH_UNSOLICITED")))
                        ));
                        assert_eq!(
                            receiver.direct_probe_events().last().unwrap().stage,
                            "remote_absent"
                        );
                        observed.push("punch");
                    }
                    Payload::Punch { .. } if message_ids[1..].contains(&e.id) => {
                        panic!("expired Punch was sent")
                    }
                    _ => {}
                }
            }
            receiver
                .datagram_at_from(
                    0,
                    addr,
                    &mut bytes[..size],
                    1006,
                    6000,
                    (true, Some(TransportKind::Udp4)),
                )
                .unwrap();
        }
        assert_eq!(observed, ["announcement", "punch"]);
        assert_eq!(
            home.relay_punch_events()
                .filter(
                    |event| event.outcome == "submitted" && message_ids.contains(&event.message_id)
                )
                .map(|event| (event.message_id, event.at_ms))
                .collect::<Vec<_>>(),
            [(message_ids[0], 6000)]
        );
        assert_eq!(known(receiver, 6000), Some(sequence));
        assert_eq!(
            receiver.enrollment.as_ref().unwrap().autonomy.punch.rounds[&origin].remote,
            Some((transaction, 1))
        );
        receiver
            .punch_datagram(endpoint, &probe.bytes, 1006, 6000)
            .unwrap()
            .unwrap();
        let accepted = receiver.direct_probe_events().last().unwrap();
        assert_eq!(accepted.stage, "probe");
        assert!(accepted.verified);
        assert_eq!(accepted.error, None);
    }
    use mesh_core::control::ControlSender;
    use mesh_core::session::Handshake;

    #[test]
    fn delayed_same_endpoint_renewals_do_not_starve_a_bounded_punch_round() {
        assert_delayed_punch_renewals(2000);
        assert_delayed_punch_renewals(4000);
    }

    #[test]
    fn announcement_after_the_last_attempt_does_not_admit_an_unaccepted_probe() {
        assert_delayed_punch_renewals(6000);
    }

    fn assert_delayed_punch_renewals(first_delivery: u64) {
        let mut sites = Sites::new();
        sites.pump(0, 7500);
        let (sender, receiver) = (1, 2);
        let home = sites.lab.nodes[0].id();
        let peer = sites.lab.nodes[receiver].id();
        let origin = sites.lab.nodes[sender].id();
        let state = &sites.lab.nodes[sender]
            .enrollment
            .as_ref()
            .unwrap()
            .autonomy;
        let old_deadline = state.punch.rounds[&peer].deadline;
        // A warmup round need not have sent all three requests. Stop polling before either
        // its Punch deadline or Directory's earliest possible reset (0 + 24000 + 2000).
        let end = old_deadline.min(WINDOW + 2000) - 25;
        sites.pump(7525, end);
        // Any Directory round already started by 7500 is now beyond its original backoff.
        // No poll in this gap can consume its fresh credit or open another transaction.
        let start = 7500 + WINDOW + 2000;
        let [body, receiver_body] = [sender, receiver].map(|index| {
            let node = &sites.lab.nodes[index];
            let state = &node.enrollment.as_ref().unwrap().autonomy;
            state
                .topology
                .node_record(&node.id(), 1000 + end / 1000, end)
                .unwrap()
                .body
                .clone()
        });
        let Body::Node { endpoints, .. } = &body else {
            unreachable!()
        };
        assert_eq!(endpoints.len(), 1, "only the signed gateway is offered");
        let offered = endpoints[0].address;
        let routes = sites.lab.nodes[receiver].routes.clone();
        let excluded = BTreeSet::from([home]);
        let mut publication: Option<Vec<u8>> = None;
        let mut transaction = None;
        let mut target = None;
        let mut announcements = Vec::new();
        let mut accepted = 0;
        let mut last_probe = None;

        // Keep each publication one attempt behind its offer. When the first delivery
        // is at 4000 ms, the referenced version never arrives, only a signed successor.
        for offset in [0, 2000, 4000] {
            let now = start + offset;
            let wall = 1000 + now / 1000;
            // Renew the reverse hint normally; a newer signed record preserves dial history.
            let node = &mut sites.lab.nodes[receiver];
            node.sync_punches(now);
            node.publish_record(receiver_body.clone(), wall, now)
                .unwrap();
            let state = &node.enrollment.as_ref().unwrap().autonomy;
            let bytes = state
                .topology
                .node_record(&peer, wall, now)
                .unwrap()
                .encode()
                .unwrap();
            sites.lab.nodes[sender]
                .receive_autonomy(home, &bytes, wall, now)
                .unwrap();
            if let Some(bytes) = publication.take().filter(|_| offset >= first_delivery) {
                sites.lab.nodes[receiver]
                    .receive_autonomy(home, &bytes, wall, now)
                    .unwrap();
            }
            let node = &mut sites.lab.nodes[sender];
            node.sync_punches(now);
            node.publish_record(body.clone(), wall, now).unwrap();
            let state = &node.enrollment.as_ref().unwrap().autonomy;
            let record = state.topology.node_record(&origin, wall, now).unwrap();
            assert!(record.expires > wall + 4);
            publication = Some(record.encode().unwrap());
            let current_sequence = record.sequence;
            let directory = &mut node.enrollment.as_mut().unwrap().autonomy.directory;
            let granted = directory
                .next_family_attempt(now, &excluded, &BTreeSet::new())
                .expect("Directory grants each of the original three attempts");
            assert_eq!(granted.0, peer);
            if let Some(address) = target {
                assert_eq!(granted.1, address, "renewal adds no alternative tuple");
            } else {
                target = Some(granted.1);
            }
            assert!(node.punch_candidate(peer, granted.1, wall, now).unwrap());
            let state = &node.enrollment.as_ref().unwrap().autonomy;
            let round = &state.punch.rounds[&peer];
            let current_transaction = (round.id, state.punch.generation, round.deadline);
            if let Some(first) = transaction {
                assert_eq!(current_transaction, first, "no replacement round is opened");
            } else {
                transaction = Some(current_transaction);
                assert_eq!(round.deadline, start + WINDOW);
            }
            assert_eq!(u64::from(round.requests), offset / 2000 + 1);
            assert_eq!(round.sent.len(), 1);
            assert!(round.proved.is_empty());
            let round_id = round.id;
            let offers = [(0, 4), (2, 1)].map(|(phase, max)| {
                node.punch_payload(peer, phase, round_id, wall, now, max)
                    .unwrap()
            });
            let sequences = offers.each_ref().map(|payload| {
                let Payload::Punch {
                    announcement,
                    entries,
                    ..
                } = payload
                else {
                    unreachable!()
                };
                assert_eq!(entries.len(), 1);
                assert_eq!(
                    crate::socket_address(entries[0].family, entries[0].port, entries[0].ip)
                        .unwrap(),
                    offered
                );
                *announcement
            });
            assert_eq!(sequences[0], sequences[1]);
            announcements.push(sequences[0]);
            // Re-sign the ordinary payload for controlled delivery, without polling Gossip
            // and accidentally delivering the withheld newest NodeRecord first.
            let frames = offers.map(|payload| {
                ControlSender::default()
                    .encode(&node.identity, node.trust.network, peer, &payload, wall)
                    .unwrap()
            });
            let node = &mut sites.lab.nodes[receiver];
            let state = &node.enrollment.as_ref().unwrap().autonomy;
            let (seen, hints) = state.directory.current(&origin, now).unwrap();
            assert!(
                seen < current_sequence,
                "the latest renewal is still in flight"
            );
            assert_eq!(hints.len(), 1);
            assert_eq!(hints[0].address, offered);
            let raw = state.topology.node_record(&origin, wall, now).unwrap();
            assert_eq!(
                raw.sequence, seen,
                "both sequence boundaries remain in force"
            );
            assert!(raw.expires > wall);
            assert_eq!(announcements[0] <= seen, offset >= first_delivery);
            if first_delivery == 4000 && offset == first_delivery {
                assert!(
                    announcements[0] < seen,
                    "the referenced version was skipped"
                );
            }
            let envelope = Envelope::decode(&frames[0], &node.trust, wall).unwrap();
            let source = node.endpoint(home, now, None).unwrap();
            let result = node.receive_punch(&envelope, home, source, &frames[0], wall, now);
            if offset < first_delivery {
                assert!(matches!(
                    result,
                    Err(Error::Invalid("PUNCH_NO_ANNOUNCEMENT"))
                ));
            } else {
                result.unwrap();
                accepted += 1;
            }
            last_probe = Some((frames[1].clone(), wall, now));
            assert_eq!(node.routes, routes);
            assert!(!node.hop_preferred.contains_key(&origin));
            assert!(
                !node
                    .handshakes
                    .values()
                    .any(|handshake| handshake.peer == origin)
            );
        }

        let (id, generation, deadline) = transaction.unwrap();
        let node = &mut sites.lab.nodes[sender];
        let ready_at = start + 5000;
        for (ack, remote) in [(false, None), (true, None), (false, Some((id, generation)))] {
            let round = node
                .enrollment
                .as_mut()
                .unwrap()
                .autonomy
                .punch
                .rounds
                .get_mut(&peer)
                .unwrap();
            round.acknowledged = ack;
            round.remote = remote;
            node.flush_last_probes(1000 + ready_at / 1000, ready_at);
            let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
            assert!(
                round.last_probe.is_some(),
                "one-sided readiness must not send"
            );
            assert_eq!(round.tx, 5);
        }
        let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
        assert_eq!(
            (round.id, round.deadline, round.requests),
            (id, deadline, 3)
        );
        assert_eq!(round.announcement, announcements.first().copied());
        assert_eq!((round.tx, round.rx), (5, 0));
        assert!(!node.hop_preferred.contains_key(&peer));
        assert!(
            !node
                .handshakes
                .values()
                .any(|handshake| handshake.peer == peer)
        );
        let directory = &mut node.enrollment.as_mut().unwrap().autonomy.directory;
        assert!(
            directory
                .next_family_attempt(start + 6000, &excluded, &BTreeSet::new())
                .is_none(),
            "same-tuple renewals do not grant a fourth attempt"
        );
        node.flush_last_probes(1000 + deadline / 1000, deadline);
        let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
        assert_eq!(round.tx, 5);
        assert!(
            round.last_probe.is_none(),
            "expiry discards the reserved probe"
        );
        assert_eq!(accepted, 3 - first_delivery / 2000);
        let node = &mut sites.lab.nodes[receiver];
        if accepted == 0 {
            let now = start + first_delivery;
            let wall = 1000 + now / 1000;
            let bytes = publication.expect("the final signed publication is still in flight");
            let sequence = Record::decode(&bytes).unwrap().sequence;
            node.receive_autonomy(home, &bytes, wall, now).unwrap();
            assert_eq!(
                node.enrollment
                    .as_ref()
                    .unwrap()
                    .autonomy
                    .directory
                    .current(&origin, now)
                    .map(|(seq, _)| seq),
                Some(sequence)
            );
            let (probe, _, _) = last_probe.unwrap();
            let id = mesh_wire::envelope::SignedFrame::decode(&probe, mesh_core::control::UDP_MAX)
                .unwrap()
                .header
                .message_id;
            let checks = node.stats.signature_checks;
            assert!(matches!(
                node.punch_datagram(
                    Endpoint {
                        socket: 0,
                        address: "127.0.0.2:9".parse().unwrap(),
                    },
                    &probe,
                    wall,
                    now,
                ),
                Some(Err(Error::Invalid("PUNCH_UNSOLICITED")))
            ));
            assert_eq!(node.direct_probe_events().count(), 0);
            let endpoint = Endpoint {
                socket: 0,
                address: offered,
            };
            assert!(matches!(
                node.punch_datagram(endpoint, &probe, wall, now),
                Some(Err(Error::Invalid("PUNCH_UNSOLICITED")))
            ));
            let event = node.direct_probe_events().next().unwrap();
            assert_eq!(event.message_id, id);
            assert_eq!(event.stage, "deadline");
            assert!(!event.verified);
            node.enrollment
                .as_mut()
                .unwrap()
                .autonomy
                .punch
                .rounds
                .remove(&origin)
                .unwrap();
            for _ in 0..=DIRECT_PROBE_EVENT_LIMIT {
                assert!(matches!(
                    node.punch_datagram(endpoint, &probe, wall, now),
                    Some(Err(Error::Invalid("PUNCH_UNSOLICITED")))
                ));
            }
            assert_eq!(node.stats.signature_checks, checks);
            assert_eq!(node.direct_probe_events().count(), DIRECT_PROBE_EVENT_LIMIT);
            assert!(node.direct_probe_events().all(|event| event.peer == origin
                && event.message_id == id
                && event.stage == "round"
                && !event.verified
                && event.error == Some("PUNCH_UNSOLICITED")));
            assert!(!node.hop_preferred.contains_key(&origin));
            return;
        }
        let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&origin];
        assert_eq!(round.remote, Some((id, generation)));
        assert_eq!(u64::from(round.rx), accepted);
        assert!(
            round.sent.is_empty(),
            "control reception grants no dial credit"
        );
        assert!(round.proved.is_empty());
        assert!(round.responses.is_empty());
        let (bytes, wall, now) = last_probe.unwrap();
        let envelope = Envelope::decode(&bytes, &node.trust, wall).unwrap();
        let checks = node.stats.signature_checks;
        assert!(matches!(
            node.punch_direct(
                Endpoint {
                    socket: 0,
                    address: "127.0.0.2:9".parse().unwrap(),
                },
                &bytes,
                &envelope.payload,
                wall,
                now,
                &mut "round",
            ),
            Err(Error::Invalid("PUNCH_UNANNOUNCED_ENDPOINT"))
        ));
        assert_eq!(node.stats.signature_checks, checks);
        assert_eq!(node.routes, routes);
        assert!(!node.hop_preferred.contains_key(&origin));
        assert!(
            !node
                .handshakes
                .values()
                .any(|handshake| handshake.peer == origin)
        );
        let node = &mut sites.lab.nodes[sender];
        assert!(matches!(
            node.punch_payload(peer, 2, id, wall + 30, now + 30_000, 1),
            Err(Error::Invalid("PUNCH_NO_PUBLICATION"))
        ));
        let (current, _) = node.punch_entries(wall, now).unwrap();
        // Exercise rollback rejection against a real current record, not a forged publication.
        node.enrollment
            .as_mut()
            .unwrap()
            .autonomy
            .punch
            .rounds
            .get_mut(&peer)
            .unwrap()
            .announcement = Some(current + 1);
        assert!(matches!(
            node.punch_payload(peer, 0, id, wall, now, 4),
            Err(Error::Invalid("PUNCH_NO_PUBLICATION"))
        ));
    }

    #[test]
    fn signed_filtered_candidate_does_not_block_remote_rendezvous_or_grant_dial_credit() {
        let mut sites = Sites::new();
        sites.pump(0, 7500);
        let (wall, now) = (1007, 7500);
        let victim = if sites.lab.nodes[1].id() < sites.lab.nodes[2].id() {
            1
        } else {
            2
        };
        let sender = 3 - victim;
        let home = sites.lab.nodes[0].id();
        let peer = sites.lab.nodes[sender].id();
        // Wildcard fixture bindings normally hide this case. Keep a real local alias visible
        // to receive_autonomy without changing the translator or omitting the offered entry.
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let excluded = socket.local_addr().unwrap();
        sites.lab.nodes[victim]
            .sockets
            .push(crate::runtime::Io::new(socket));
        sites.lab.nodes[victim].sync_punches(now);
        sites.lab.nodes[victim]
            .enrollment
            .as_mut()
            .unwrap()
            .autonomy
            .directory
            .remove(&peer);

        let publisher = &mut sites.lab.nodes[sender];
        let mut body = publisher
            .enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .topology
            .node_record(&peer, wall, now)
            .unwrap()
            .body
            .clone();
        let Body::Node { endpoints, .. } = &mut body else {
            unreachable!()
        };
        assert_eq!(endpoints.len(), 1, "the fixture announces its gateway");
        let usable = endpoints[0].address;
        assert_ne!(usable, excluded);
        endpoints.push(EndpointHint {
            address: excluded,
            transport: TransportKind::Udp4,
            priority: 1,
        });
        // Use the ordinary signed local publication and candidate projection, not a Directory edit.
        publisher.publish_record(body, wall, now).unwrap();
        let (announcement, entries) = publisher.punch_entries(wall, now).unwrap();
        assert_eq!(entries.len(), 2);
        let publication = publisher
            .enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .topology
            .node_record(&peer, wall, now)
            .unwrap()
            .encode()
            .unwrap();
        let id = [0x6d; 16];
        let generation = 7;
        let request = Payload::Punch {
            id,
            generation,
            announcement,
            expires: wall + 20,
            phase: 0,
            entries,
        };
        let mut future = request.clone();
        if let Payload::Punch { announcement, .. } = &mut future {
            *announcement += 1;
        }
        let mut unannounced = request.clone();
        if let Payload::Punch { entries, .. } = &mut unannounced {
            let (family, port, ip) = crate::address_fields("127.0.0.2:9".parse().unwrap());
            entries.truncate(1);
            entries[0].family = family;
            entries[0].port = port;
            entries[0].ip = ip;
        }
        let mut filtered_probe = request.clone();
        if let Payload::Punch { phase, entries, .. } = &mut filtered_probe {
            *phase = 2;
            entries.remove(0);
        }
        let frames = [request, future, unannounced, filtered_probe].map(|payload| {
            ControlSender::default()
                .encode(
                    &sites.lab.nodes[sender].identity,
                    sites.lab.nodes[victim].trust.network,
                    sites.lab.nodes[victim].id(),
                    &payload,
                    wall,
                )
                .unwrap()
        });
        let node = &mut sites.lab.nodes[victim];
        let envelopes = frames
            .each_ref()
            .map(|raw| Envelope::decode(raw, &node.trust, wall).unwrap());
        let arrival = Endpoint {
            socket: 0,
            address: node.endpoint(home, now, None).unwrap(),
        };
        let receive = |node: &mut Node, index: usize, ingress| {
            node.control_at(
                &envelopes[index],
                ingress,
                (arrival, true),
                &frames[index],
                wall,
                now,
            )
        };
        let sends = (node.stats.udp_sent_frames, node.stats.tcp_sent_frames);
        assert!(matches!(
            receive(node, 0, peer),
            Err(Error::Invalid("PUNCH_REQUIRES_AUTHENTICATED_INGRESS"))
        ));
        assert!(
            node.punch_announcement_rejections()
                .iter()
                .all(|event| event.message_id != envelopes[0].id)
        );
        assert!(matches!(
            receive(node, 0, home),
            Err(Error::Invalid("PUNCH_NO_ANNOUNCEMENT"))
        ));
        let snapshot = node.punch_announcement_rejections();
        let unavailable = snapshot.last().unwrap();
        assert_eq!((unavailable.peer, unavailable.ingress), (peer, home));
        assert_eq!(unavailable.message_id, envelopes[0].id);
        assert_eq!(unavailable.source, arrival.address);
        assert_eq!((unavailable.at_ms, unavailable.phase), (now, 0));
        assert_eq!(unavailable.referenced_sequence, announcement);
        assert_eq!(unavailable.directory_sequence, None);
        assert_eq!(unavailable.directory_candidates, None);
        node.receive_autonomy(home, &publication, wall, now)
            .unwrap();
        let state = &node.enrollment.as_ref().unwrap().autonomy;
        let raw = state.topology.node_record(&peer, wall, now).unwrap();
        let Body::Node { endpoints, .. } = &raw.body else {
            unreachable!()
        };
        assert_eq!(endpoints.len(), 2);
        assert!(endpoints.iter().any(|hint| hint.address == excluded));
        let (sequence, hints) = state.directory.current(&peer, now).unwrap();
        assert_eq!(sequence, announcement);
        assert_eq!(hints.len(), 1);
        assert_eq!(hints[0].address, usable);
        assert!(node.autonomy_udp_permitted(peer, usable));
        for (index, reason) in [
            (1, "PUNCH_NO_ANNOUNCEMENT"),
            (2, "PUNCH_UNANNOUNCED_ENDPOINT"),
        ] {
            assert!(matches!(
                receive(node, index, home),
                Err(Error::Invalid(error)) if error == reason
            ));
        }
        // Unrelated errors must not overwrite the signed sequence rejection.
        let snapshot = serde_json::to_value(node.punch_announcement_rejections()).unwrap();
        let lagging = snapshot.as_array().unwrap().last().unwrap();
        assert_eq!(lagging["message_id"], serde_json::json!(envelopes[1].id));
        assert_eq!(lagging["referenced_sequence"], announcement + 1);
        assert_eq!(lagging["directory_sequence"], announcement);
        assert_eq!(lagging["directory_candidates"], 1);
        assert_eq!(lagging["node_sequence"], announcement);
        for _ in 1..ANNOUNCEMENT_REJECTION_LIMIT {
            assert!(matches!(
                receive(node, 1, home),
                Err(Error::Invalid("PUNCH_NO_ANNOUNCEMENT"))
            ));
        }
        let snapshot = node.punch_announcement_rejections();
        assert_eq!(snapshot.len(), ANNOUNCEMENT_REJECTION_LIMIT);
        assert!(
            snapshot
                .iter()
                .all(|event| event.message_id == envelopes[1].id)
        );
        assert_eq!(
            (node.stats.udp_sent_frames, node.stats.tcp_sent_frames),
            sends
        );
        assert!(
            !node
                .enrollment
                .as_ref()
                .unwrap()
                .autonomy
                .punch
                .contains(&peer)
        );
        assert!(!node.hop_preferred.contains_key(&peer));
        assert!(
            !node
                .handshakes
                .values()
                .any(|handshake| handshake.peer == peer)
        );
        let routes = node.routes.clone();
        receive(node, 0, home)
            .expect("a signed but locally filtered extra candidate must not veto rendezvous");
        // Signed offer membership must not authorize a probe whose actual source was filtered.
        let before = (
            node.stats.signature_checks,
            node.stats.udp_sent_frames,
            node.stats.tcp_sent_frames,
            node.signer.remaining(),
        );
        assert!(matches!(
            node.punch_direct(
                Endpoint {
                    socket: 0,
                    address: excluded,
                },
                &frames[3],
                &envelopes[3].payload,
                wall,
                now,
                &mut "round",
            ),
            Err(Error::Invalid("PUNCH_UNANNOUNCED_ENDPOINT"))
        ));
        assert_eq!(
            (
                node.stats.signature_checks,
                node.stats.udp_sent_frames,
                node.stats.tcp_sent_frames,
                node.signer.remaining(),
            ),
            before
        );
        assert!(
            node.punch_announcement_rejections()
                .iter()
                .all(|event| event.message_id == envelopes[1].id)
        );
        let state = &node.enrollment.as_ref().unwrap().autonomy;
        let round = &state.punch.rounds[&peer];
        assert_eq!(round.remote, Some((id, generation)));
        assert!(
            round.sent.is_empty(),
            "a remote proposal grants no tuple credit"
        );
        assert!(round.proved.is_empty());
        assert!(round.responses.is_empty());
        let (_, hints) = state.directory.current(&peer, now).unwrap();
        assert_eq!(hints.len(), 1);
        assert_eq!(hints[0].address, usable);
        assert_eq!(node.routes, routes);
        assert!(!node.hop_preferred.contains_key(&peer));
        assert!(
            !node
                .handshakes
                .values()
                .any(|handshake| handshake.peer == peer)
        );
        assert!(node.neighbors.get(&peer).is_none_or(|neighbor| {
            !neighbor.endpoints.contains_key(&excluded)
                && !neighbor
                    .validated
                    .keys()
                    .any(|(_, address)| *address == excluded)
        }));
    }

    fn deliver_probe_ack(sites: &mut Sites, victim: usize, socket: usize) -> Endpoint {
        let sender = 3 - victim;
        let peer = sites.lab.nodes[sender].id();
        let node = &sites.lab.nodes[victim];
        let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
        let endpoint = Endpoint {
            socket,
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
        // The proof is admissible only on a tuple already probed on this binding.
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
        node.punch_direct(endpoint, &bytes, &payload, 1007, 7500, &mut "round")
            .unwrap();
        let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
        assert!(round.proved.contains(&endpoint));
        assert_eq!(node.neighbor_epoch(peer), None);
        endpoint
    }

    fn assert_proved_second_socket_starts_neighbor_authentication(lower_id: bool) {
        let mut sites = Sites::new();
        let victim = if (sites.lab.nodes[1].id() < sites.lab.nodes[2].id()) == lower_id {
            1
        } else {
            2
        };
        let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        sites.lab.nodes[victim]
            .sockets
            .push(crate::runtime::Io::new(socket));
        sites.pump(0, 7500);
        let endpoint = deliver_probe_ack(&mut sites, victim, 1);
        let peer = sites.lab.nodes[3 - victim].id();
        let node = &sites.lab.nodes[victim];
        let handshake = node
            .handshakes
            .values()
            .find(|h| h.peer == peer && h.mode == Mode::NeighborAuth)
            .expect("one-sided signed proof should start NeighborAuth");
        assert_eq!(handshake.socket, 1);
        assert_eq!(handshake.address, Some(endpoint.address));
        assert!(!node.hop_preferred.contains_key(&peer));
    }

    #[test]
    fn proved_second_socket_is_preserved_by_neighbor_authentication() {
        assert_proved_second_socket_starts_neighbor_authentication(true);
    }

    #[test]
    fn higher_id_with_the_only_proof_starts_neighbor_authentication() {
        assert_proved_second_socket_starts_neighbor_authentication(false);
    }

    #[test]
    fn crossed_proofs_converge_on_one_neighbor_epoch() {
        let mut sites = Sites::new();
        sites.pump(0, 7500);
        // Both endpoints have started the real handshake before either receives the other's INIT.
        for (local, remote) in [(1, 2), (2, 1)] {
            deliver_probe_ack(&mut sites, local, 0);
            let peer = sites.lab.nodes[remote].id();
            assert!(
                sites.lab.nodes[local]
                    .handshakes
                    .values()
                    .any(|h| h.peer == peer && h.initiator && h.mode == Mode::NeighborAuth)
            );
        }
        sites.direct = true;
        sites.pump(7525, 15_000);
        let [a, b] = [sites.lab.nodes[1].id(), sites.lab.nodes[2].id()];
        let epoch = sites.lab.nodes[1]
            .neighbor_epoch(b)
            .expect("crossed NeighborAuth completes");
        assert_eq!(sites.lab.nodes[2].neighbor_epoch(a), Some(epoch));
        for (node, peer) in [(&sites.lab.nodes[1], b), (&sites.lab.nodes[2], a)] {
            assert_eq!(
                node.hop_keys.keys().filter(|(id, _)| *id == peer).count(),
                1
            );
        }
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
        node.punch_direct(endpoint, &frames[0], &payload, wall, now, &mut "round")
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
        node.punch_direct(endpoint, &frames[1], &payload, wall, later, &mut "round")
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
        node.punch_direct(endpoint, &frames[2], &payload, wall, later, &mut "round")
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
        let old_announcement = round.announcement.unwrap();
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
        let state = &node.enrollment.as_ref().unwrap().autonomy;
        let body = state
            .topology
            .node_record(&node.id(), 1007, 7500)
            .unwrap()
            .body
            .clone();
        node.publish_record(body, 1007, 7500).unwrap();
        let (renewed, _) = node.punch_entries(1007, 7500).unwrap();
        assert!(renewed > old_announcement);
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
        let source = node.endpoint(home, 7500, None).unwrap();
        let old = Envelope::decode(&packets[0], &node.trust, 1007).unwrap();
        assert!(matches!(
            node.receive_punch(&old, home, source, &packets[0], 1007, 7500),
            Err(Error::Invalid("PUNCH_EXPIRED"))
        ));
        let fresh = Envelope::decode(&packets[1], &node.trust, 1007).unwrap();
        node.receive_punch(&fresh, home, source, &packets[1], 1007, 7500)
            .unwrap();
        let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
        let (id, deadline) = (round.id, round.deadline);
        assert_ne!(id, old_local);
        assert_eq!(round.announcement, Some(renewed));
        assert!(round.sent.is_empty());
        assert!(deadline <= 7500 + WINDOW);
        // Exercise idempotence even before the outer CONTROL replay cache filters duplicates.
        for _ in 0..5 {
            node.receive_punch(&fresh, home, source, &packets[1], 1007, 7500)
                .unwrap();
        }
        assert!(
            node.receive_punch(&old, home, source, &packets[0], 1007, 7500)
                .is_err()
        );
        let late = Envelope::decode(&packets[2], &node.trust, 1007).unwrap();
        assert!(
            node.receive_punch(&late, home, source, &packets[2], 1007, 7500)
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
