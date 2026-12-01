//! Owner-polled rendezvous. A challenge hit hands a tuple to Cookie/Noise, never to routing.
use super::*;
use crate::{Datagram, Endpoint};
use bee_core::control::{Candidate, Envelope};
use bee_wire::control::PUNCH_FINAL_REQUEST;

const MAX_PEERS: usize = 128;
const WINDOW: u64 = 24_000;
const REPEAT_SYNC_WAIT_MS: u64 = 2000;
const MAX_PAIRS: usize = 4;
const ANNOUNCEMENT_REJECTION_LIMIT: usize = 8;
const DIRECT_PROBE_EVENT_LIMIT: usize = 4;
const RELAY_PUNCH_EVENT_LIMIT: usize = 6;
// Signed frames held until this relay receives and gossips the referenced version (or newer).
// Count-bounded; each frame is at most one CONTROL datagram.
const MAX_DEFERRED: usize = 8;
const EGRESS_RETRY_MS: u64 = 100;
// Local send evidence per (origin, next hop). A newer version of the same pair replaces the old.
const MAX_SUBMISSIONS: usize = 32;
// Local work is count-bounded; each entry is revalidated before any packet leaves.
const MAX_REVERSE_CHECKS: usize = MAX_PEERS;
const MAX_AUTH_RETRIES: usize = MAX_PEERS;

/// The exact local/remote pair a Punch candidate is bound to. The local socket generation is part
/// of the identity so a reused socket index can never inherit an old candidate's retry credit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CandidatePairKey {
    local_socket: usize,
    generation: u64,
    remote_address: SocketAddr,
}

impl CandidatePairKey {
    fn endpoint(self) -> Endpoint {
        Endpoint {
            tcp: false,
            socket: self.local_socket,
            address: self.remote_address,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LocalBinding {
    generation: u64,
    address: SocketAddr,
}

/// A Directory credit already spent on this exact pair, waiting for relay synchronization.
#[derive(Clone, Copy)]
struct PendingProbe {
    pair: CandidatePairKey,
    repeat_until: u64,
}

/// One deferred reverse check. It is only a local hint: every field is re-derived before sending.
#[derive(Clone, Copy)]
struct ReverseCheck {
    peer: NodeId,
    pair: CandidatePairKey,
    transaction: [u8; 16],
    deadline: u64,
}

/// A phase-3 proof is final; NeighborAuth setup is separate and may be retried independently.
#[derive(Clone, Copy)]
struct AuthRetry {
    peer: NodeId,
    pair: CandidatePairKey,
    transaction: [u8; 16],
    due: u64,
    deadline: u64,
}

fn pair_is_live(bindings: &BTreeMap<usize, LocalBinding>, pair: &CandidatePairKey) -> bool {
    bindings
        .get(&pair.local_socket)
        .is_some_and(|binding| binding.generation == pair.generation)
}

#[derive(Clone)]
struct Round {
    id: [u8; 16],
    remote: Option<([u8; 16], u64)>,
    announcement: Option<u64>,
    deadline: u64,
    requests: u8,
    acknowledged: bool,
    pending_probe: Option<PendingProbe>,
    // Rotate the starting binding across rounds so addressing more remotes in a later round
    // does not always couple all of them to the same local socket.
    first_socket: usize,
    // Keep selection separate from wire evidence: a failed local submission must not pin
    // subsequent Directory credits to the same socket, or admit an unsolicited phase 3.
    attempted: Vec<CandidatePairKey>,
    remote_final: bool,
    replies: u8,
    sent: BTreeSet<CandidatePairKey>,
    proved: BTreeSet<CandidatePairKey>,
    responses: BTreeMap<CandidatePairKey, u8>,
    tx: u32,
    rx: u32,
}

impl Round {
    fn both_ready(&self) -> bool {
        self.acknowledged && self.remote.is_some()
    }

    fn untried(&self, pair: &CandidatePairKey) -> bool {
        !self.attempted.contains(pair) && !self.sent.contains(pair)
    }

    fn room_for_pair(&self) -> bool {
        self.attempted.len() < MAX_PAIRS && self.sent.len() < MAX_PAIRS
    }

    /// Retire only candidate state whose local socket generation disappeared. Round identity,
    /// counters and deadlines stay untouched for every unaffected pair.
    fn retire_candidates(&mut self, live: impl Fn(&CandidatePairKey) -> bool) {
        self.sent.retain(&live);
        self.proved.retain(&live);
        self.responses.retain(|pair, _| live(pair));
        self.attempted.retain(&live);
        if self.pending_probe.is_some_and(|work| !live(&work.pair)) {
            self.pending_probe = None;
        }
    }
}

/// One local observation fact an own Node record's hints were derived from. The Hop epoch is a
/// local view of the bootstrap link; it is never sent.
#[derive(PartialEq, Eq)]
struct SourceFact {
    bootstrap: NodeId,
    epoch: bee_core::EpochId,
    socket: usize,
    generation: u64,
    local: SocketAddr,
    server: SocketAddr,
    external: SocketAddr,
}

#[derive(PartialEq, Eq)]
enum OfferSource {
    Reflected(Vec<SourceFact>),
    PublicBind(Vec<(SocketAddr, u64)>),
}

/// Publisher-side proof only: an older signed Node record of this node whose body, source, local
/// generation and both windows are still exactly the current ones.
struct Anchor {
    record: Record,
    source: OfferSource,
    /// Earliest of the source leases and the local publication deadline.
    until: u64,
    generation: u64,
}

/// Local send evidence only. Says one successful UDP submission towards this next hop already
/// carried this exact body inside its original window. Says nothing about reception or acceptance.
struct Submission {
    origin: NodeId,
    next: NodeId,
    epoch: bee_core::EpochId,
    sequence: u64,
    body: Body,
    expires: u64,
    deadline: u64,
}

/// One original signed frame, the ingress that authenticated it, and the exact record version it
/// references. Never re-signed or truncated; every field is re-checked before a release.
struct Deferred {
    origin: NodeId,
    ingress: NodeId,
    epoch: bee_core::EpochId,
    recipient: NodeId,
    id: [u8; 16],
    generation: u64,
    phase: u8,
    sequence: u64,
    expires: u64,
    deadline: u64,
    // An egress-limited frame gets one later attempt on the same outgoing Hop.
    egress_retry: Option<(u64, bee_core::EpochId)>,
    bytes: Vec<u8>,
}

pub(super) struct Punches {
    generation: u64,
    bindings: BTreeMap<usize, LocalBinding>,
    context_live: bool,
    rounds: BTreeMap<NodeId, Round>,
    announcement_rejections: VecDeque<PunchAnnouncementRejection>,
    direct_probe_events: VecDeque<DirectProbeEvent>,
    relay_punch_events: VecDeque<RelayPunchEvent>,
    deferred: VecDeque<Deferred>,
    submissions: VecDeque<Submission>,
    reverse_checks: VecDeque<ReverseCheck>,
    auth_retries: VecDeque<AuthRetry>,
    anchor: Option<Anchor>,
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
        // A borrowed reference never outlives the submitted frame's own window.
        self.submissions
            .retain(|sent| sent.expires > wall && sent.deadline > now);
        self.reverse_checks.retain(|check| check.deadline > now);
        self.auth_retries
            .retain(|retry| retry.due < retry.deadline && retry.deadline > now);
    }
    pub(super) fn waiting_punch_target(
        &self,
        flood: &Flood,
        origin: NodeId,
        hops: &BTreeMap<NodeId, bee_core::EpochId>,
    ) -> Option<usize> {
        if !self.deferred.iter().any(|held| held.origin == origin) {
            return None;
        }
        let sequence = Record::decode(&flood.bytes).ok()?.sequence;
        self.deferred.iter().find_map(|held| {
            if held.origin != origin
                || held.egress_retry.is_some()
                || held.sequence > sequence
                || hops.get(&held.ingress) != Some(&held.epoch)
            {
                return None;
            }
            flood
                .targets
                .iter()
                .position(|peer| *peer == held.recipient)
        })
    }
    #[cfg(test)]
    pub(super) fn generation(&self) -> u64 {
        self.generation
    }

    pub(super) fn peer_count(&self) -> usize {
        self.rounds.len()
    }
    fn pair_live(&self, pair: &CandidatePairKey) -> bool {
        pair_is_live(&self.bindings, pair)
    }

    fn pairs(
        &self,
        address: SocketAddr,
        start: usize,
    ) -> impl Iterator<Item = CandidatePairKey> + '_ {
        self.bindings
            .range(start..)
            .chain(self.bindings.range(..start))
            .filter_map(move |(&socket, binding)| {
                (binding.address.is_ipv6() == address.is_ipv6()).then_some(CandidatePairKey {
                    local_socket: socket,
                    generation: binding.generation,
                    remote_address: address,
                })
            })
    }

    pub(super) fn has_alternate(
        &self,
        peer: NodeId,
        address: SocketAddr,
        count: u8,
        now: u64,
    ) -> bool {
        self.rounds.get(&peer).is_some_and(|round| {
            round.deadline > now
                && round.room_for_pair()
                && round
                    .attempted
                    .iter()
                    .filter(|pair| pair.remote_address == address)
                    .count()
                    == usize::from(count)
                && self
                    .pairs(address, round.first_socket)
                    .any(|pair| round.untried(&pair))
        })
    }

    fn active_pair(&self, round: &Round, address: SocketAddr) -> Option<CandidatePairKey> {
        if round.room_for_pair()
            && let Some(pair) = self
                .pairs(address, round.first_socket)
                .find(|pair| round.untried(pair))
        {
            return Some(pair);
        }
        // If a new binding was just sampled, repeat it for the coordinated final probe.
        round
            .attempted
            .iter()
            .rev()
            .find(|pair| pair.remote_address == address && round.sent.contains(pair))
            .copied()
            .or_else(|| {
                self.pairs(address, round.first_socket)
                    .find(|pair| round.sent.contains(pair))
            })
            .or_else(|| {
                self.pairs(address, round.first_socket)
                    .find(|pair| round.attempted.contains(pair))
            })
    }
    /// One authenticated, non-replayed phase 2 may ask for one reverse check on exactly the tuple
    /// that reached us. A retransmission, an already-sent pair or an already-proved pair adds none.
    fn defer_reverse_check(&mut self, peer: NodeId, pair: CandidatePairKey, now: u64) {
        if !self.pair_live(&pair) {
            return;
        }
        let Some(round) = self.rounds.get(&peer) else {
            return;
        };
        let transaction = round.id;
        if round.deadline <= now
            || round.sent.contains(&pair)
            || round.proved.contains(&pair)
            || round.sent.len() >= MAX_PAIRS
        {
            return;
        }
        if self.reverse_checks.iter().any(|check| {
            check.peer == peer && check.pair == pair && check.transaction == transaction
        }) {
            return;
        }
        if self.reverse_checks.len() >= MAX_REVERSE_CHECKS {
            self.reverse_checks.pop_front();
        }
        self.reverse_checks.push_back(ReverseCheck {
            peer,
            pair,
            transaction,
            deadline: round.deadline,
        });
    }
    /// Proof is already committed when this runs; a later tick may retry only the setup.
    fn defer_auth_retry(
        &mut self,
        peer: NodeId,
        pair: CandidatePairKey,
        transaction: [u8; 16],
        now: u64,
    ) {
        if !self.pair_live(&pair) {
            return;
        }
        let Some(round) = self.rounds.get(&peer) else {
            return;
        };
        if round.id != transaction || round.deadline <= now || !round.proved.contains(&pair) {
            return;
        }
        if self.auth_retries.iter().any(|retry| {
            retry.peer == peer && retry.pair == pair && retry.transaction == transaction
        }) {
            return;
        }
        if self.auth_retries.len() >= MAX_AUTH_RETRIES {
            self.auth_retries.pop_front();
        }
        let due = now.saturating_add(EGRESS_RETRY_MS);
        if due < round.deadline {
            self.auth_retries.push_back(AuthRetry {
                peer,
                pair,
                transaction,
                due,
                deadline: round.deadline,
            });
        }
    }
    pub(super) fn remove(&mut self, peer: NodeId, own: NodeId) {
        if peer == own {
            self.rounds.clear();
            self.announcement_rejections.clear();
            self.direct_probe_events.clear();
            self.relay_punch_events.clear();
            self.deferred.clear();
            self.submissions.clear();
            self.reverse_checks.clear();
            self.auth_retries.clear();
            self.anchor = None;
        } else {
            self.rounds.remove(&peer);
            self.announcement_rejections
                .retain(|event| event.peer != peer && event.ingress != peer);
            self.direct_probe_events.retain(|event| event.peer != peer);
            self.deferred.retain(|held| {
                held.origin != peer && held.ingress != peer && held.recipient != peer
            });
            self.submissions
                .retain(|sent| sent.origin != peer && sent.next != peer);
            self.reverse_checks.retain(|check| check.peer != peer);
            self.auth_retries.retain(|retry| retry.peer != peer);
        }
    }
}
impl Default for Punches {
    fn default() -> Self {
        Self {
            generation: 1,
            bindings: BTreeMap::new(),
            context_live: true,
            rounds: BTreeMap::new(),
            announcement_rejections: VecDeque::new(),
            direct_probe_events: VecDeque::new(),
            relay_punch_events: VecDeque::new(),
            deferred: VecDeque::new(),
            submissions: VecDeque::new(),
            reverse_checks: VecDeque::new(),
            auth_retries: VecDeque::new(),
            anchor: None,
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
    node_udp_candidates: Option<usize>,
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
    pub announcement: Option<u64>,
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
    fn punch_pair(&self, endpoint: Endpoint) -> Option<CandidatePairKey> {
        let socket = self.sockets.get(endpoint.socket)?;
        Some(CandidatePairKey {
            local_socket: endpoint.socket,
            generation: socket.generation(),
            remote_address: endpoint.address,
        })
    }

    pub(super) fn punch_relay(&self, peer: NodeId, now: u64) -> Option<NodeId> {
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
        // A still-valid older signed version of this node's own record may stand in for this
        // round's reference. The entries above are always the current ones.
        let reference = self.offer_reference(wall, now).unwrap_or(sequence);
        let p = &mut self.enrollment.as_mut().expect("enabled").autonomy.punch;
        let r = p
            .rounds
            .get_mut(&peer)
            .ok_or(Error::Invalid("PUNCH_CANCELLED"))?;
        // Keep this round's offer reference stable, but always use current signed endpoints.
        let announcement = *r.announcement.get_or_insert(reference);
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
            .enumerate()
            .filter_map(|(index, socket)| {
                socket.local_addr().ok().map(|address| {
                    (
                        index,
                        LocalBinding {
                            generation: socket.generation(),
                            address,
                        },
                    )
                })
            })
            .collect::<BTreeMap<_, _>>();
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
        let remote: BTreeMap<_, BTreeSet<_>> = self
            .enrollment
            .iter()
            .flat_map(|e| {
                let autonomy = &e.autonomy;
                autonomy.punch.rounds.keys().filter_map(|peer| {
                    autonomy.directory.current(peer, now).map(|(_, hints)| {
                        (
                            *peer,
                            hints
                                .iter()
                                .filter(|hint| {
                                    matches!(
                                        hint.transport,
                                        TransportKind::Udp4 | TransportKind::Udp6
                                    ) && self.autonomy_udp_permitted(*peer, hint.address)
                                })
                                .map(|hint| hint.address)
                                .collect(),
                        )
                    })
                })
            })
            .collect();
        let live = |peer: &NodeId, pair: &CandidatePairKey| {
            pair_is_live(&bindings, pair)
                && remote
                    .get(peer)
                    .is_some_and(|addrs| addrs.contains(&pair.remote_address))
        };
        let Some(e) = self.enrollment.as_mut() else {
            return;
        };
        let p = &mut e.autonomy.punch;
        // Only a socket identity replacement (or a lost authorization context) is invalidating.
        // Adding or withdrawing one local binding changes only that binding's candidate state.
        let prior_generations: BTreeSet<_> = p
            .bindings
            .values()
            .map(|binding| binding.generation)
            .collect();
        let replaced = p.bindings.iter().any(|(index, old)| {
            bindings.get(index).is_some_and(|new| {
                new.generation != old.generation && !prior_generations.contains(&new.generation)
            })
        });
        let moved = p.bindings.iter().any(|(index, old)| {
            bindings
                .get(index)
                .is_some_and(|new| new.generation == old.generation && new.address != old.address)
        });
        let invalidating = (denied && p.context_live)
            || replaced
            || moved
            || (!p.bindings.is_empty() && bindings.is_empty());
        p.context_live = !denied;
        if invalidating {
            p.rounds.clear();
            p.deferred.clear();
            p.submissions.clear();
            p.reverse_checks.clear();
            p.auth_retries.clear();
            p.anchor = None;
            p.generation = p
                .generation
                .checked_add(1)
                .expect("punch generation exhausted");
        } else {
            for (peer, round) in &mut p.rounds {
                round.retire_candidates(|pair| live(peer, pair));
            }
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
        p.submissions
            .retain(|sent| now < sent.deadline && !invalid.contains(&sent.origin));
        p.reverse_checks.retain(|check| {
            now < check.deadline && !invalid.contains(&check.peer) && live(&check.peer, &check.pair)
        });
        p.auth_retries.retain(|retry| {
            now < retry.deadline && !invalid.contains(&retry.peer) && live(&retry.peer, &retry.pair)
        });
        p.bindings = bindings;
        for r in p.rounds.values_mut().filter(|r| r.deadline <= now) {
            r.sent.clear();
            r.proved.clear();
            r.responses.clear();
            r.pending_probe = None;
            r.attempted.clear();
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
        let Some(relay) = self.punch_relay(peer, now) else {
            return Ok(false);
        };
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
            let id = bee_core::random()?;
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
                    pending_probe: None,
                    first_socket: p.rounds.get(&peer).map_or(0, |round| {
                        (round.first_socket + 1) % crate::MAX_BIND_ADDRESSES
                    }),
                    attempted: Vec::new(),
                    remote_final: false,
                    replies: 0,
                    sent: BTreeSet::new(),
                    proved: BTreeSet::new(),
                    responses: BTreeMap::new(),
                    tx: 0,
                    rx: 0,
                },
            );
        }
        let p = &self.enrollment.as_ref().expect("enabled").autonomy.punch;
        let pair = p
            .active_pair(&p.rounds[&peer], address)
            .ok_or(Error::Invalid("NO_PUNCH_PAIR"))?;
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
            if !r.attempted.contains(&pair) && r.attempted.len() < MAX_PAIRS {
                r.attempted.push(pair);
            }
            (r.id, request)
        };
        let r = &self.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
        // Coordinate only a repeat already charged by Directory. The new request replaces the
        // ordinary final request, and can release the other side without counting received retries.
        let last = request && r.requests == 3 && r.sent.contains(&pair);
        let synchronize = last && r.both_ready();
        let wait = last && (!r.both_ready() || !r.remote_final);
        if request {
            let phase = if synchronize { PUNCH_FINAL_REQUEST } else { 0 };
            let payload = self.punch_payload(peer, phase, id, wall, now, 4)?;
            if self.send_new(relay, peer, &payload, wall, now).is_ok() {
                self.punch_count(peer, true);
            }
        }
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
                .pending_probe = Some(PendingProbe {
                pair,
                repeat_until: if synchronize {
                    now.saturating_add(REPEAT_SYNC_WAIT_MS)
                } else {
                    now
                },
            });
            return Ok(true);
        }
        self.send_punch_probe(peer, pair, id, wall, now)?;
        Ok(true)
    }

    fn send_punch_probe(
        &mut self,
        peer: NodeId,
        pair: CandidatePairKey,
        id: [u8; 16],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if !self.punch_pair_permitted(peer, pair, wall, now) {
            return Err(Error::Invalid("PUNCH_UNSOLICITED"));
        }
        {
            let p = &self.enrollment.as_ref().expect("enabled").autonomy.punch;
            let round = p
                .rounds
                .get(&peer)
                .filter(|round| round.id == id && round.deadline > now)
                .ok_or(Error::Invalid("PUNCH_CANCELLED"))?;
            if !round.sent.contains(&pair) && round.sent.len() >= MAX_PAIRS {
                return Err(Error::Invalid("PUNCH_RESOURCE_LIMITED"));
            }
        }
        let endpoint = pair.endpoint();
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
            .insert(pair);
        self.punch_count(peer, true);
        Ok(())
    }

    /// Reverse checks run before ordinary last probes: they are the only probes allowed to use the
    /// tuple that just proved inbound reachability, and still respect every existing local budget.
    fn flush_reverse_checks(&mut self, wall: u64, now: u64) {
        let due = {
            let Some(e) = self.enrollment.as_mut() else {
                return;
            };
            let p = &mut e.autonomy.punch;
            if p.reverse_checks.is_empty() {
                return;
            }
            let mut due = Vec::new();
            for _ in 0..p.reverse_checks.len() {
                let check = p.reverse_checks.pop_front().expect("initial queue length");
                if check.deadline <= now || !p.pair_live(&check.pair) {
                    continue;
                }
                let Some(round) = p.rounds.get(&check.peer) else {
                    continue;
                };
                if round.id != check.transaction
                    || round.deadline <= now
                    || round.sent.contains(&check.pair)
                    || round.proved.contains(&check.pair)
                    || round.sent.len() >= MAX_PAIRS
                {
                    continue;
                }
                if !round.both_ready() {
                    p.reverse_checks.push_back(check);
                    continue;
                }
                due.push(check);
            }
            due
        };
        for check in due {
            if self
                .send_punch_probe(check.peer, check.pair, check.transaction, wall, now)
                .is_err()
            {
                self.stats.control_errors += 1;
            }
        }
    }

    fn flush_auth_retries(&mut self, wall: u64, now: u64) {
        let due = {
            let Some(e) = self.enrollment.as_mut() else {
                return;
            };
            let p = &mut e.autonomy.punch;
            if p.auth_retries.is_empty() {
                return;
            }
            let mut due = Vec::new();
            for _ in 0..p.auth_retries.len() {
                let retry = p.auth_retries.pop_front().expect("initial queue length");
                if retry.deadline <= now || !p.pair_live(&retry.pair) {
                    continue;
                }
                if retry.due > now {
                    p.auth_retries.push_back(retry);
                    continue;
                }
                let Some(round) = p.rounds.get(&retry.peer) else {
                    continue;
                };
                if round.id != retry.transaction
                    || round.deadline <= now
                    || !round.proved.contains(&retry.pair)
                {
                    continue;
                }
                due.push(retry);
            }
            due
        };
        for retry in due {
            if !self.punch_pair_permitted(retry.peer, retry.pair, wall, now) {
                continue;
            }
            // A live tuple plus a completed epoch makes authentication redundant. A half-open
            // attempt is also not duplicated; only the retryable setup itself is repeated.
            let authenticated = self.neighbor_epoch(retry.peer).is_some()
                && self
                    .neighbors
                    .get(&retry.peer)
                    .and_then(|neighbor| {
                        neighbor
                            .validated
                            .get(&(retry.pair.local_socket, retry.pair.remote_address))
                    })
                    .is_some_and(|until| *until > now);
            let busy = self.handshakes.values().any(|handshake| {
                handshake.peer == retry.peer && handshake.mode == Mode::NeighborAuth
            });
            if authenticated {
                continue;
            }
            let started = (!busy).then(|| {
                self.reserve_discovery_tuple(retry.peer, retry.pair.remote_address)
                    .and_then(|_| {
                        self.begin_handshake_at_active(
                            retry.peer,
                            Mode::NeighborAuth,
                            wall,
                            now,
                            Some(retry.pair.remote_address),
                            Some(retry.pair.local_socket),
                        )
                    })
            });
            if started.as_ref().is_some_and(Result::is_ok) {
                continue;
            }
            if started.is_some() {
                self.stats.control_errors += 1;
            }
            let due = now.saturating_add(EGRESS_RETRY_MS);
            if due >= retry.deadline {
                continue;
            }
            if let Some(e) = self.enrollment.as_mut() {
                let retries = &mut e.autonomy.punch.auth_retries;
                if retries.len() >= MAX_AUTH_RETRIES {
                    retries.pop_front();
                }
                retries.push_back(AuthRetry { due, ..retry });
            }
        }
    }

    /// Every remote candidate fact is re-derived from the current signed directory and bindings.
    fn punch_pair_permitted(
        &self,
        peer: NodeId,
        pair: CandidatePairKey,
        wall: u64,
        now: u64,
    ) -> bool {
        if !self.require_hop_auth
            || self.tcp_only
            || self.punch_relay(peer, now).is_none()
            || self.check_member_lease(peer, now, false).is_err()
            || self.check_member_lease(self.id(), now, false).is_err()
            || ![peer, self.id()]
                .iter()
                .all(|member| self.trust.member(member).is_ok_and(|m| m.data))
            || self.check_discovery_management(peer, wall, now).is_err()
            || !self.autonomy_udp_permitted(peer, pair.remote_address)
            || self.punch_pair(pair.endpoint()) != Some(pair)
        {
            return false;
        }
        let Some(state) = self.enrollment.as_ref().map(|e| &e.autonomy) else {
            return false;
        };
        if !state.punch.pair_live(&pair) {
            return false;
        }
        state
            .directory
            .current(&peer, now)
            .is_some_and(|(_, hints)| {
                hints.iter().any(|hint| {
                    hint.address == pair.remote_address
                        && matches!(hint.transport, TransportKind::Udp4 | TransportKind::Udp6)
                })
            })
            && self.sockets[pair.local_socket]
                .local_addr()
                .is_ok_and(|local| local.is_ipv6() == pair.remote_address.is_ipv6())
    }

    pub(super) fn flush_last_probes(&mut self, wall: u64, now: u64) {
        self.flush_reverse_checks(wall, now);
        self.flush_auth_retries(wall, now);
        let Some(e) = self.enrollment.as_mut() else {
            return;
        };
        let due: Vec<_> = e
            .autonomy
            .punch
            .rounds
            .iter_mut()
            .filter_map(|(&peer, r)| {
                let work = r.pending_probe?;
                if r.deadline <= now
                    || r.proved.iter().any(|pair| {
                        pair.remote_address.is_ipv6() == work.pair.remote_address.is_ipv6()
                    })
                {
                    r.pending_probe = None;
                    return None;
                }
                if !r.both_ready() || (now < work.repeat_until && !r.remote_final) {
                    return None;
                }
                r.pending_probe = None;
                Some((peer, work.pair, r.id))
            })
            .collect();
        for (peer, pair, id) in due {
            if self.send_punch_probe(peer, pair, id, wall, now).is_err() {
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
        if !matches!(*phase, 0 | 1 | PUNCH_FINAL_REQUEST) {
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
                self.hold_punch(raw, e, ingress, (wall, now), None)?;
                self.record_relay_punch(e.id, now, reason);
                return Ok(Vec::new());
            }
            let result = self.forward_punch(raw, e.recipient, next, now);
            if matches!(result, Err(Error::Invalid("NATIVE_RATE_LIMIT")))
                && next == e.recipient
                && let Some(epoch) = self.neighbor_epoch(next)
            {
                self.hold_punch(raw, e, ingress, (wall, now), Some(epoch))?;
                self.record_relay_punch(e.id, now, "egress_rate_queued");
                return Ok(Vec::new());
            }
            result?;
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
            let record = state.topology.node_record(&e.origin, wall, now);
            let node_sequence = record.map(|record| record.sequence);
            let node_udp_candidates = record.and_then(|record| match &record.body {
                Body::Node { endpoints, .. } => Some(
                    endpoints
                        .iter()
                        .filter(|hint| {
                            matches!(hint.transport, TransportKind::Udp4 | TransportKind::Udp6)
                        })
                        .count(),
                ),
                _ => None,
            });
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
                node_udp_candidates,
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
                    id: bee_core::random()?,
                    remote: None,
                    announcement: None,
                    deadline: now.saturating_add(expires.saturating_sub(wall).saturating_mul(1000)),
                    requests: 0,
                    acknowledged: false,
                    pending_probe: None,
                    first_socket: p.rounds.get(&e.origin).map_or(0, |round| {
                        (round.first_socket + 1) % crate::MAX_BIND_ADDRESSES
                    }),
                    attempted: Vec::new(),
                    remote_final: false,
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
            let remote = Some((*id, *generation));
            if *phase == PUNCH_FINAL_REQUEST && r.remote != remote {
                return Err(Error::Invalid("PUNCH_UNSOLICITED"));
            }
            if r.remote.is_some() && r.remote != remote {
                return Err(Error::Invalid("PUNCH_CONFLICT"));
            }
            r.remote = remote;
            r.remote_final |= *phase == PUNCH_FINAL_REQUEST;
        }
        if matches!(*phase, 0 | PUNCH_FINAL_REQUEST) && r.replies < 3 {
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
        // The same body already left towards this same next hop on a successful UDP submission.
        // That is send evidence, not delivery: the receiver still runs its own version checks.
        if self.submission_covers(origin, announcement, next, wall, now) {
            return None;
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
        (wall, now): (u64, u64),
        retry_epoch: Option<bee_core::EpochId>,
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
                && (held.id, held.generation) == (*id, *generation)
                && (held.phase == *phase || (held.phase != 1 && *phase != 1))
        }) {
            // An older ordinary request cannot overwrite the final request for the same leg.
            if p.deferred[index].phase == PUNCH_FINAL_REQUEST && *phase == 0 {
                return Ok(());
            }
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
            egress_retry: retry_epoch.map(|epoch| (now.saturating_add(EGRESS_RETRY_MS), epoch)),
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
            tcp: false,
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
        self.flush_held_punches(wall, now, |frame| {
            frame.egress_retry.is_none()
                && frame.origin == origin
                && frame.recipient == next
                && frame.sequence <= sequence
        });
    }

    pub(super) fn retry_relay_egress(&mut self, wall: u64, now: u64) {
        self.flush_held_punches(wall, now, |frame| {
            frame.egress_retry.is_some_and(|(due, _)| due <= now)
        });
    }

    fn flush_held_punches(&mut self, wall: u64, now: u64, due: impl Fn(&Deferred) -> bool) {
        let held = {
            let Some(enrollment) = self.enrollment.as_mut() else {
                return;
            };
            let queue = &mut enrollment.autonomy.punch.deferred;
            if !queue.iter().any(&due) {
                return;
            }
            let mut release = Vec::new();
            for frame in std::mem::take(queue) {
                if due(&frame) {
                    release.push(frame);
                } else {
                    queue.push_back(frame);
                }
            }
            release
        };
        for mut frame in held {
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
            let next = frame.recipient;
            if frame.egress_retry.is_some_and(|(_, epoch)| {
                self.neighbor_epoch(next) != Some(epoch)
                    || self
                        .relay_punch_wait(frame.origin, frame.sequence, next, wall, now)
                        .is_some()
            }) {
                continue;
            }
            match self.forward_punch(&frame.bytes, frame.recipient, next, now) {
                Ok(()) => self.record_relay_punch(envelope.id, now, "submitted"),
                Err(Error::Invalid("NATIVE_RATE_LIMIT"))
                    if frame.egress_retry.is_none() && self.neighbor_epoch(next).is_some() =>
                {
                    frame.egress_retry = self
                        .neighbor_epoch(next)
                        .map(|epoch| (now.saturating_add(EGRESS_RETRY_MS), epoch));
                    self.enrollment
                        .as_mut()
                        .expect("relay is enrolled")
                        .autonomy
                        .punch
                        .deferred
                        .push_back(frame);
                    self.record_relay_punch(envelope.id, now, "egress_rate_queued");
                }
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
            bee_wire::envelope::SignedFrame::decode(bytes, bee_core::control::UDP_MAX).ok()?;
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
        if !matches!(phase, 2 | 3) {
            return None;
        }
        self.sync_punches(now);
        let mut stage = "round";
        let result = self.punch_direct(endpoint, bytes, &payload, wall, now, &mut stage);
        let peer = bee_core::identity::node_id(frame.origin_public);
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
        let frame = bee_wire::envelope::SignedFrame::decode(bytes, bee_core::control::UDP_MAX)?;
        let peer = bee_core::identity::node_id(frame.origin_public);
        let pair = self.punch_pair(endpoint);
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
        if *phase == 3 && (r.id != *id || pair.is_none_or(|pair| !r.sent.contains(&pair))) {
            *stage = "transaction";
            return Err(Error::Invalid("PUNCH_UNSOLICITED"));
        }
        *stage = "binding";
        let binding_ok = pair.is_some_and(|pair| {
            self.sockets.get(pair.local_socket).is_some_and(|socket| {
                socket.generation() == pair.generation
                    && socket.local_addr().is_ok_and(|address| {
                        p.bindings.get(&pair.local_socket)
                            == Some(&LocalBinding {
                                generation: pair.generation,
                                address,
                            })
                    })
            })
        });
        if !binding_ok {
            return Err(Error::Invalid("PUNCH_UNSOLICITED"));
        }
        let pair = pair.expect("binding checked");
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
        if !r.sent.contains(&pair) && r.sent.len() >= MAX_PAIRS {
            return Err(Error::Invalid("PUNCH_RESOURCE_LIMITED"));
        }
        // One peer's unvalidated probe cannot consume unbounded public-key work.
        self.admission.signature(now)?;
        self.stats.signature_checks += 1;
        *stage = "envelope";
        let envelope = Envelope::decode(bytes, &self.trust, wall)?;
        *stage = "replay";
        if !self.replay.check(&envelope, bytes, wall)? {
            return Ok(());
        }
        *stage = "neighbor_budget";
        if let Some(n) = self.neighbors.get_mut(&envelope.origin)
            && !n.signatures.take(1, now)
        {
            self.replay.forget(&envelope);
            return Err(Error::Invalid("SIGNATURE_RESOURCE_LIMITED"));
        }
        if let Some(permit) = &self.native
            && let Err(error) = permit.core().charge_control(1)
        {
            self.replay.forget(&envelope);
            return Err(error);
        }
        self.punch_count(peer, false);
        *stage = if *phase == 2 { "probe" } else { "response" };
        if *phase == 2 {
            {
                let r = self
                    .enrollment
                    .as_mut()
                    .unwrap()
                    .autonomy
                    .punch
                    .rounds
                    .get_mut(&peer)
                    .unwrap();
                if (!r.responses.contains_key(&pair) && r.responses.len() >= 4)
                    || r.responses.get(&pair).copied().unwrap_or(0) >= 3
                {
                    return Err(Error::Invalid("PUNCH_RESOURCE_LIMITED"));
                }
                *r.responses.entry(pair).or_default() += 1;
            }
            // The inbound tuple is authenticated and not a replay. Ask for at most one reverse
            // phase-2 check on that exact pair; a later tick still revalidates every budget.
            if let Some(e) = self.enrollment.as_mut() {
                e.autonomy.punch.defer_reverse_check(peer, pair, now);
            }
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
            // The signed proof is final. It is committed before any retryable authentication setup.
            self.enrollment
                .as_mut()
                .unwrap()
                .autonomy
                .punch
                .rounds
                .get_mut(&peer)
                .unwrap()
                .proved
                .insert(pair);
            // Either side can get the only proof. Resolve crossed attempts in NeighborAuth.
            // Only a completed epoch plus this exact live tuple makes authentication redundant.
            let redundant = self.neighbor_epoch(peer).is_some()
                && self
                    .neighbors
                    .get(&peer)
                    .and_then(|n| n.validated.get(&(pair.local_socket, pair.remote_address)))
                    .is_some_and(|until| *until > now);
            let busy = self
                .handshakes
                .values()
                .any(|h| h.peer == peer && h.mode == Mode::NeighborAuth);
            if !redundant && !busy {
                let started = self
                    .reserve_discovery_tuple(peer, pair.remote_address)
                    .and_then(|_| {
                        // The original chain remains the only authentication and installation
                        // authority. A failure here never rolls back the proof above.
                        self.begin_handshake_at_active(
                            peer,
                            Mode::NeighborAuth,
                            wall,
                            now,
                            Some(pair.remote_address),
                            Some(pair.local_socket),
                        )
                    });
                if started.is_err()
                    && let Some(e) = self.enrollment.as_mut()
                {
                    e.autonomy.punch.defer_auth_retry(peer, pair, *id, now);
                }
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

    /// The source of the published UDP offer, not proof that a peer can reach it.
    fn offer_source(&self, record: &Record, now: u64) -> Option<(OfferSource, u64)> {
        if self.stun.counts().1 != 0 {
            return None;
        }
        let observations = self.bootstrap_observations(now);
        if observations.is_empty() {
            // A literal public bind needs no reflection, but it must still be the original FD.
            let permit = self
                .native
                .as_ref()
                .filter(|permit| permit.core().discovery_peers())?;
            let Body::Node { endpoints, .. } = &record.body else {
                return None;
            };
            let mut sources = Vec::new();
            for hint in endpoints {
                let SocketAddr::V4(bound) = hint.address else {
                    continue;
                };
                if hint.transport != TransportKind::Udp4
                    || !bee_core::native::public_dht_target(bound)
                {
                    continue;
                }
                let Some(socket) = self.sockets.iter().find(|socket| {
                    crate::native::udp_local_addr(socket).ok() == Some(hint.address)
                }) else {
                    continue;
                };
                if crate::native::check_udp_socket(permit, socket).ok() != Some(hint.address) {
                    return None;
                }
                sources.push((hint.address, socket.generation()));
            }
            return (!sources.is_empty()).then_some((OfferSource::PublicBind(sources), u64::MAX));
        }
        let until = observations.iter().map(|o| o.expires_at).min()?;
        let facts = observations
            .iter()
            .map(|o| {
                Some(SourceFact {
                    bootstrap: o.bootstrap,
                    epoch: self.neighbor_epoch(o.bootstrap)?,
                    socket: o.socket,
                    generation: o.generation,
                    local: o.local_addr,
                    server: o.server,
                    external: o.external_addr,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some((OfferSource::Reflected(facts), until))
    }

    /// Capture, not publish: the signed bytes and the send budget are untouched.
    pub(super) fn note_offer_anchor(&mut self, record: &Record, wall: u64, now: u64) {
        if !matches!(record.body, Body::Node { .. }) {
            return;
        }
        let source = self.offer_source(record, now);
        let own_deadline = self
            .enrollment
            .as_ref()
            .and_then(|e| e.autonomy.own_node.as_ref().map(|(_, _, at)| *at));
        let Some(e) = self.enrollment.as_mut() else {
            return;
        };
        let state = &mut e.autonomy;
        let Some((source, until)) = source.filter(|_| state.mapping.is_none()) else {
            state.punch.anchor = None;
            return;
        };
        let Some(own_deadline) = own_deadline else {
            state.punch.anchor = None;
            return;
        };
        // Keep the oldest still-valid citation: refreshing identical content must not move it.
        let unchanged = state.punch.anchor.as_ref().is_some_and(|anchor| {
            anchor.generation == state.punch.generation
                && anchor.until > now
                && anchor.record.expires > wall
                && anchor.record.body == record.body
                && anchor.source == source
        });
        if unchanged {
            return;
        }
        state.punch.anchor = Some(Anchor {
            record: record.clone(),
            source,
            until: until.min(own_deadline),
            generation: state.punch.generation,
        });
    }

    /// An older signed version of this node's own record that may still be cited. Every condition
    /// is re-derived here; anything that changed falls back to the newest publication.
    fn offer_reference(&self, wall: u64, now: u64) -> Option<u64> {
        let state = &self.enrollment.as_ref()?.autonomy;
        let anchor = state.punch.anchor.as_ref()?;
        let current = state.topology.node_record(&self.id(), wall, now)?;
        (self.current_local_publication(now).is_some()
            && anchor.until > now
            && anchor.record.expires > wall
            && anchor.generation == state.punch.generation
            && state.mapping.is_none()
            && anchor.record.sequence <= current.sequence
            && anchor.record.body == current.body
            && self.offer_source(current, now)?.0 == anchor.source)
            .then_some(anchor.record.sequence)
    }

    /// Record a successful UDP submission, still bounded by the queued record's original window.
    pub(super) fn note_submission(
        &mut self,
        origin: NodeId,
        sequence: u64,
        next: NodeId,
        (wall, now): (u64, u64),
        deadline: u64,
    ) {
        if origin == self.id() {
            return;
        }
        let Some(epoch) = self.neighbor_epoch(next) else {
            return;
        };
        let record = self
            .enrollment
            .as_ref()
            .and_then(|e| e.autonomy.topology.node_record(&origin, wall, now))
            .filter(|record| record.sequence == sequence && record.expires > wall)
            .cloned();
        let Some(record) = record else {
            return;
        };
        let Some(e) = self.enrollment.as_mut() else {
            return;
        };
        let sent = &mut e.autonomy.punch.submissions;
        // One entry per pair, always the newest version that actually left this node.
        sent.retain(|prior| {
            prior.deadline > now && !(prior.origin == origin && prior.next == next)
        });
        if sent.len() >= MAX_SUBMISSIONS {
            sent.pop_front();
        }
        sent.push_back(Submission {
            origin,
            next,
            epoch,
            sequence,
            expires: record.expires,
            body: record.body,
            deadline,
        });
    }

    /// True only if this exact body, inside its original window, already left this node towards
    /// this same next hop on the same Hop epoch. Never a delivery claim, and never a substitute
    /// for the receiver's own authorization, sequence and expiry checks.
    fn submission_covers(
        &self,
        origin: NodeId,
        reference: u64,
        next: NodeId,
        wall: u64,
        now: u64,
    ) -> bool {
        let Some(state) = self.enrollment.as_ref().map(|e| &e.autonomy) else {
            return false;
        };
        let Some(epoch) = self.neighbor_epoch(next) else {
            return false;
        };
        if !self.live(now).contains(&next)
            || self.check_member_lease(origin, now, false).is_err()
            || self.check_member_lease(next, now, false).is_err()
            || self.check_discovery_management(origin, wall, now).is_err()
        {
            return false;
        }
        // A retired or rolled-back record never becomes current again.
        let Some(current) = state
            .topology
            .node_record(&origin, wall, now)
            .filter(|record| record.sequence >= reference)
        else {
            return false;
        };
        state.punch.submissions.iter().any(|sent| {
            sent.origin == origin
                && sent.next == next
                && sent.epoch == epoch
                && sent.sequence >= reference
                && sent.sequence <= current.sequence
                && sent.deadline > now
                && sent.expires > wall
                && sent.body == current.body
        })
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

    #[cfg(test)]
    pub(in crate::autonomy) fn diagnostic_punch_ready(&self, peer: NodeId) -> bool {
        self.enrollment
            .as_ref()
            .and_then(|e| e.autonomy.punch.rounds.get(&peer))
            .is_some_and(Round::both_ready)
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
                    announcement: r.announcement,
                    candidates: r
                        .sent
                        .iter()
                        .filter_map(|pair| {
                            self.sockets
                                .get(pair.local_socket)
                                .filter(|socket| socket.generation() == pair.generation)
                                .map(|_| PunchCandidateStatus {
                                    address: pair.remote_address,
                                    socket: pair.local_socket,
                                    generation: pair.generation,
                                    proved: r.proved.contains(pair),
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
    fn final_request_needs_the_already_installed_remote_transaction() {
        let mut lab = Lab::new(3);
        lab.pump(0, 5000);
        let [home, sender, receiver] = lab.nodes.as_mut_slice() else {
            unreachable!()
        };
        let (wall, now) = (1005, 5000);
        let (origin, target, relay) = (sender.id(), receiver.id(), home.id());
        let source = home.addresses().unwrap()[0];
        let (announcement, entries) = sender.punch_entries(wall, now).unwrap();
        let raw = |phase, id| {
            ControlSender::default()
                .encode(
                    &sender.identity,
                    sender.trust.network,
                    target,
                    &Payload::Punch {
                        id,
                        generation: 1,
                        announcement,
                        expires: wall + 6,
                        phase,
                        entries: entries.clone(),
                    },
                    wall,
                )
                .unwrap()
        };
        receiver
            .enrollment
            .as_mut()
            .unwrap()
            .autonomy
            .punch
            .rounds
            .remove(&origin);
        for (phase, id, accepted) in [
            (PUNCH_FINAL_REQUEST, [7; 16], false),
            (0, [7; 16], true),
            (PUNCH_FINAL_REQUEST, [8; 16], false),
            (PUNCH_FINAL_REQUEST, [7; 16], true),
        ] {
            let packet = raw(phase, id);
            let envelope = Envelope::decode(&packet, &receiver.trust, wall).unwrap();
            let result = receiver.receive_punch(&envelope, relay, source, &packet, wall, now);
            if accepted {
                result.unwrap();
            } else {
                assert!(matches!(result, Err(Error::Invalid("PUNCH_UNSOLICITED"))));
            }
        }
        let round = &receiver.enrollment.as_ref().unwrap().autonomy.punch.rounds[&origin];
        assert_eq!(round.remote, Some(([7; 16], 1)));
        assert!(round.remote_final && round.pending_probe.is_none());
        assert_eq!(round.requests, 0);
    }

    #[test]
    fn verified_relay_request_outlives_one_rate_limited_egress_attempt() {
        use crate::native::socket_test;
        use std::os::fd::AsRawFd;
        use std::time::{Duration, Instant};

        let mut lab = Lab::new(3);
        lab.pump(0, 5000);
        let [home, sender, target] = lab.nodes.as_mut_slice() else {
            unreachable!()
        };
        let (wall, now) = (1005, 5000);
        let (origin, recipient) = (sender.id(), target.id());
        let source = sender.addresses().unwrap()[0];
        let (announcement, entries) = sender.punch_entries(wall, now).unwrap();
        let raw = ControlSender::default()
            .encode(
                &sender.identity,
                sender.trust.network,
                recipient,
                &Payload::Punch {
                    phase: 0,
                    id: [43; 16],
                    generation: 1,
                    announcement,
                    expires: wall + 6,
                    entries,
                },
                wall,
            )
            .unwrap();
        let envelope = Envelope::decode(&raw, &home.trust, wall).unwrap();
        home.enrollment.as_mut().unwrap().autonomy.queue.clear();
        crate::permit::tests::with_synthetic_native(
            home,
            &[sender.identity.public(), target.identity.public()],
            |home| {
                let remote = "192.0.2.4:49000".parse().unwrap();
                let neighbor = home.neighbors.get_mut(&recipient).unwrap();
                neighbor.configured = BTreeSet::from([remote]);
                neighbor.endpoints = BTreeMap::from([(remote, now + 5000)]);
                neighbor.validated = BTreeMap::from([((0, remote), now + 5000)]);
                let local = "192.0.2.1:49001".parse().unwrap();
                let socket = socket_test::identity(home.sockets[0].as_raw_fd());
                socket_test::with(vec![socket], local, |spy| {
                    let permit = home.native.as_ref().unwrap().core();
                    let rate = u64::from(permit.control_objects_per_second());
                    permit.charge_control(rate as usize).unwrap();
                    let refill_at =
                        Instant::now() + Duration::from_nanos(1_000_000_000u64.div_ceil(rate));
                    assert!(
                        home.receive_punch(&envelope, origin, source, &raw, wall, now)
                            .is_ok(),
                        "a verified frame must not be discarded on temporary egress rate exhaustion"
                    );
                    assert_eq!(spy.borrow().io.sendto, 0);
                    assert!(home.relay_punch_events().any(|event| {
                        event.message_id == envelope.id && event.outcome == "egress_rate_queued"
                    }));
                    let state = &mut home.enrollment.as_mut().unwrap().autonomy;
                    state.next_publish = 20_000;
                    state.next_entropy = 20_000;
                    // Native control credit refills on the real monotonic clock. Probing the
                    // bucket would consume the credit, and an early tick could consume the retry.
                    while let Some(remaining) = refill_at.checked_duration_since(Instant::now()) {
                        std::thread::park_timeout(remaining);
                    }
                    home.autonomy_tick(wall, now + 150).unwrap();
                    assert_eq!(spy.borrow().io.sendto, 1);
                    assert!(home.relay_punch_events().any(
                        |event| event.message_id == envelope.id && event.outcome == "submitted"
                    ));
                    home.autonomy_tick(wall, now + 300).unwrap();
                    assert_eq!(
                        spy.borrow().io.sendto,
                        1,
                        "one successful retry, no retransmit"
                    );
                });
            },
        );
    }

    #[test]
    fn literal_public_offer_can_reuse_only_the_same_live_socket_and_signed_body() {
        use crate::{native::socket_test, runtime::Io};
        use std::{net::UdpSocket, os::fd::AsRawFd};

        let mut lab = Lab::new(2);
        lab.pump(0, 5000);
        let [node, peer] = lab.nodes.as_mut_slice() else {
            unreachable!()
        };
        let (wall, now) = (1005, 5000);
        let own = node.id();
        let bound: SocketAddr = "219.218.158.30:48101".parse().unwrap();
        let mut body = node
            .enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .topology
            .node_record(&own, wall, now)
            .unwrap()
            .body
            .clone();
        let Body::Node { endpoints, .. } = &mut body else {
            unreachable!()
        };
        *endpoints = vec![EndpointHint {
            address: bound,
            transport: TransportKind::Udp4,
            priority: 1,
        }];
        let spare = UdpSocket::bind("127.0.0.1:0").unwrap();
        spare.set_nonblocking(true).unwrap();
        let fds = vec![
            socket_test::identity(node.sockets[0].as_raw_fd()),
            socket_test::identity(spare.as_raw_fd()),
        ];
        crate::permit::tests::with_synthetic_native_spec(
            node,
            &[peer.identity.public()],
            |spec| {
                spec.discovery_peers = true;
                spec.interfaces[0].addresses = vec![bound.ip()];
                spec.listeners[0].address = bound;
            },
            |node| {
                socket_test::with(fds, bound, |spy| {
                    assert!(node.bootstrap_observations(now).is_empty());
                    node.publish_record(body.clone(), wall, now).unwrap();
                    let first = node.current_local_publication(now).unwrap();
                    node.publish_record(body.clone(), wall + 1, now + 1000)
                        .unwrap();
                    assert!(node.current_local_publication(now + 1000).unwrap() > first);
                    assert_eq!(node.offer_reference(wall + 1, now + 1000), Some(first));
                    assert_eq!(
                        node.offer_reference(wall + 30, now + 29_999),
                        None,
                        "old wire expiry remains binding"
                    );
                    let mut changed = body;
                    let Body::Node { endpoints, .. } = &mut changed else {
                        unreachable!()
                    };
                    endpoints[0].priority = 0;
                    node.publish_record(changed, wall + 2, now + 2000).unwrap();
                    assert_eq!(
                        node.offer_reference(wall + 2, now + 2000),
                        node.current_local_publication(now + 2000)
                    );
                    assert_ne!(node.offer_reference(wall + 2, now + 2000), Some(first));
                    node.sockets[0] = Io::new(spare);
                    assert_eq!(
                        node.offer_reference(wall + 2, now + 2000),
                        None,
                        "same address on a replaced FD is not the original binding"
                    );
                    assert_eq!(spy.borrow().io.sendto, 0);
                });
            },
        );
    }

    #[test]
    fn multi_socket_offer_matches_public_hints_and_tracks_each_fd() {
        use crate::{native::socket_test, runtime::Io};
        use std::{net::UdpSocket, os::fd::AsRawFd};

        let mut lab = Lab::new(1);
        let node = &mut lab.nodes[0];
        let (wall, now) = (1000, 0);
        node.autonomy_tick(wall, now).unwrap();
        let mut record = node
            .enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .topology
            .node_record(&node.id(), wall, now)
            .unwrap()
            .clone();
        let first: SocketAddr = "8.8.8.8:48101".parse().unwrap();
        let last: SocketAddr = "8.8.4.4:48104".parse().unwrap();
        let unused = "1.1.1.1:48105".parse().unwrap();
        let open = || {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_nonblocking(true).unwrap();
            Io::new(socket)
        };
        node.sockets.extend((1..4).map(|_| open()));
        let spare = open();
        let entries = [
            (&node.sockets[0], first),
            (&node.sockets[3], last),
            (&spare, last),
        ]
        .map(|(socket, address)| (socket_test::identity(socket.as_raw_fd()), address));
        crate::permit::tests::with_synthetic_native_spec(
            node,
            &[],
            |spec| {
                spec.discovery_peers = true;
                spec.interfaces[0].addresses = vec![first.ip(), last.ip()];
                spec.listeners[0].address = first;
                spec.listeners.push(bee_core::native::Listener {
                    address: last,
                    ..spec.listeners[0].clone()
                });
            },
            |node| {
                socket_test::with_entries(entries, |_| {
                    let hint = |address| EndpointHint {
                        address,
                        transport: TransportKind::Udp4,
                        priority: 1,
                    };
                    let Body::Node { endpoints, .. } = &mut record.body else {
                        unreachable!()
                    };
                    *endpoints = vec![hint(unused), hint(last), hint(first)];
                    let source = node.offer_source(&record, now).unwrap();
                    assert!(
                        source
                            == (
                                OfferSource::PublicBind(vec![
                                    (last, node.sockets[3].generation()),
                                    (first, node.sockets[0].generation()),
                                ]),
                                u64::MAX
                            )
                    );
                    node.sockets[3] = spare;
                    assert!(node.offer_source(&record, now).unwrap() != source);
                    let Body::Node { endpoints, .. } = &mut record.body else {
                        unreachable!()
                    };
                    *endpoints = vec![hint(unused)];
                    assert!(node.offer_source(&record, now).is_none());
                    assert!(
                        node.native.as_ref().unwrap().check().is_ok(),
                        "unmatched sockets are not checked as native offers"
                    );
                });
            },
        );
    }

    #[test]
    fn still_valid_bootstrap_offer_survives_identical_signed_refresh_only() {
        let mut sites = Sites::new();
        sites.pump(0, 6500);
        let node = &mut sites.lab.nodes[1];
        let (wall, now) = (1006, 6500);
        let prior = node
            .offer_reference(wall, now)
            .expect("signed reflected offer");
        let mut body = node
            .enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .topology
            .node_record(&node.id(), wall, now)
            .unwrap()
            .body
            .clone();
        node.publish_record(body.clone(), wall, now).unwrap();
        assert!(node.current_local_publication(now).unwrap() > prior);
        assert_eq!(node.offer_reference(wall, now), Some(prior));
        let Body::Node {
            ref mut endpoints, ..
        } = body
        else {
            unreachable!()
        };
        endpoints[0].priority = 1;
        node.publish_record(body, wall, now).unwrap();
        assert_eq!(
            node.offer_reference(wall, now),
            node.current_local_publication(now)
        );
        node.enrollment
            .as_mut()
            .unwrap()
            .autonomy
            .punch
            .anchor
            .as_mut()
            .unwrap()
            .until = now;
        assert!(node.offer_reference(wall, now).is_none());
    }

    #[test]
    fn announcement_sent_to_one_hop_cannot_release_a_different_hop_or_expired_reference() {
        let mut lab = Lab::new(4);
        lab.pump(0, 5000);
        let [home, author, recipient, other] = lab.nodes.as_mut_slice() else {
            unreachable!()
        };
        let (wall, now) = (1005, 5000);
        let (origin, next) = (author.id(), recipient.id());
        let old = home
            .enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .topology
            .node_record(&origin, wall, now)
            .unwrap()
            .clone();
        home.enrollment
            .as_mut()
            .unwrap()
            .autonomy
            .punch
            .submissions
            .clear();
        home.note_submission(origin, old.sequence, next, (wall, now), now + 500);
        author
            .publish_record(old.body.clone(), wall + 1, now + 25)
            .unwrap();
        let updated = author
            .enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .topology
            .node_record(&origin, wall + 1, now + 25)
            .unwrap();
        assert_ne!(updated.expires, old.expires);
        home.receive_autonomy(origin, &updated.encode().unwrap(), wall + 1, now + 25)
            .unwrap();
        assert!(home.submission_covers(origin, old.sequence, next, wall + 1, now + 25));
        assert!(!home.submission_covers(origin, updated.sequence, next, wall + 1, now + 25));
        assert!(!home.submission_covers(origin, old.sequence, other.id(), wall + 1, now + 25));
        assert!(!home.submission_covers(origin, old.sequence, next, wall + 1, now + 500));
        let sent = home
            .enrollment
            .as_mut()
            .unwrap()
            .autonomy
            .punch
            .submissions
            .front_mut()
            .unwrap();
        sent.epoch[0] ^= 1;
        assert!(!home.submission_covers(origin, old.sequence, next, wall + 1, now + 25));
    }

    #[test]
    fn relayed_punch_waits_for_the_queued_node_announcement_without_extending_expiry() {
        assert_relay_punch_wait(true);
    }

    #[test]
    fn request_cannot_overtake_an_announcement_the_relay_has_not_seen() {
        assert_relay_punch_wait(false);
    }

    #[test]
    fn waiting_punch_target_and_ordinary_recipient_take_turns() {
        let mut lab = Lab::new(5);
        lab.pump(0, 5000);
        let (home, leaves) = lab.nodes.split_first_mut().unwrap();
        let (sender, receivers) = leaves.split_first_mut().unwrap();
        receivers.sort_unstable_by_key(|node| node.id());
        let [ordinary, second, target] = receivers else {
            unreachable!();
        };
        let (wall, now) = (1005, 5000);
        let (relay, origin, ordinary_id) = (home.id(), sender.id(), ordinary.id());
        let (earlier, later) = (second.id(), target.id());
        let state = &mut home.enrollment.as_mut().unwrap().autonomy;
        state.queue.clear();
        state.next_publish = now + 10_000;
        state.next_entropy = now + 10_000;
        state.output = crate::Bucket::new(2, 2);
        assert!(state.output.take(2, now));
        state.prefer_repair = false;
        state.prefer_node = true;
        state.prefer_own_node = false;
        state.prefer_waiting_punch = true;
        let before = state.sent;

        // One record with an ordinary recipient first. The two others have genuine held requests.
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
        let signed = sender
            .enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .topology
            .node_record(&origin, wall, now)
            .unwrap()
            .encode()
            .unwrap();
        home.receive_autonomy(origin, &signed, wall, now).unwrap();
        let (sequence, entries) = sender.punch_entries(wall, now).unwrap();
        let mut messages = Vec::new();
        for peer in [later, earlier] {
            let packet = sender
                .send_new(
                    relay,
                    peer,
                    &Payload::Punch {
                        id: [9; 16],
                        generation: 1,
                        announcement: sequence,
                        expires: wall + 20,
                        phase: 0,
                        entries: entries.clone(),
                    },
                    wall,
                    now,
                )
                .unwrap();
            messages.push(
                Envelope::decode(&packet.bytes, &home.trust, wall)
                    .unwrap()
                    .id,
            );
        }
        home.poll(wall, now).unwrap();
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
        let submitted = |node: &Node| {
            node.relay_punch_events()
                .filter(|event| {
                    event.outcome == "submitted" && messages.contains(&event.message_id)
                })
                .map(|event| event.message_id)
                .collect::<Vec<_>>()
        };

        home.autonomy_tick(1005, 5500).unwrap();
        assert_eq!(
            submitted(home),
            [messages[0]],
            "the waiting target must get the first forwarded Node turn"
        );
        let mut wire_order = Vec::new();
        let mut bytes = [0; 2048];
        while let Ok((size, _)) = target.sockets[0].recv_from(&mut bytes) {
            let Ok(envelope) = Envelope::decode(&bytes[..size], &target.trust, 1005) else {
                continue;
            };
            match envelope.payload {
                Payload::Autonomy { record }
                    if Record::decode(&record)
                        .is_ok_and(|r| r.id() == origin && r.sequence == sequence) =>
                {
                    wire_order.push("announcement");
                }
                Payload::Punch { .. } if envelope.id == messages[0] => wire_order.push("punch"),
                _ => {}
            }
        }
        assert_eq!(wire_order, ["announcement", "punch"]);

        home.autonomy_tick(1006, 6000).unwrap();
        assert_eq!(submitted(home), [messages[0]]);
        assert!(home.node_gossip_events().any(|event| event.origin == origin
            && event.neighbor == ordinary_id
            && event.stage == "udp_sent"
            && event.at_ms == 6000));
        home.autonomy_tick(1006, 6500).unwrap();
        assert_eq!(submitted(home), messages);
        assert_eq!(home.enrollment.as_ref().unwrap().autonomy.sent - before, 3);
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
            tcp: false,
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
                    tcp: false,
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
    use bee_core::control::ControlSender;
    use bee_core::session::Handshake;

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
            // This negative case withholds a sufficient signed version, including any reusable one.
            if offset == 0 {
                node.enrollment.as_mut().unwrap().autonomy.punch.anchor = None;
            }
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
                round.pending_probe.is_some(),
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
            round.pending_probe.is_none(),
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
            let id = bee_wire::envelope::SignedFrame::decode(&probe, bee_core::control::UDP_MAX)
                .unwrap()
                .header
                .message_id;
            let checks = node.stats.signature_checks;
            assert!(matches!(
                node.punch_datagram(
                    Endpoint {
                        tcp: false,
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
                tcp: false,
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
                    tcp: false,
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
        // Adding a local binding now preserves unrelated rounds. This test starts from a clean
        // rendezvous so its signed-candidate rejection is the only thing under test.
        sites.lab.nodes[victim]
            .enrollment
            .as_mut()
            .unwrap()
            .autonomy
            .punch
            .rounds
            .remove(&peer);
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
            tcp: false,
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
                    tcp: false,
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

    fn probe_ack_frame(
        sites: &Sites,
        victim: usize,
        socket: usize,
    ) -> (Endpoint, CandidatePairKey, Vec<u8>, Payload) {
        let sender = 3 - victim;
        let peer = sites.lab.nodes[sender].id();
        let node = &sites.lab.nodes[victim];
        let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
        let endpoint = Endpoint {
            tcp: false,
            socket,
            address: round.sent.iter().next().unwrap().remote_address,
        };
        let pair = node.punch_pair(endpoint).expect("local socket");
        assert!(
            round.sent.contains(&pair),
            "only an actually probed pair can be proved"
        );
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
        (endpoint, pair, bytes, payload)
    }

    fn deliver_probe_ack(sites: &mut Sites, victim: usize, socket: usize) -> Endpoint {
        let peer = sites.lab.nodes[3 - victim].id();
        let (endpoint, pair, bytes, payload) = probe_ack_frame(sites, victim, socket);
        let node = &mut sites.lab.nodes[victim];
        node.punch_direct(endpoint, &bytes, &payload, 1007, 7500, &mut "round")
            .unwrap();
        let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
        assert!(round.proved.contains(&pair));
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
        sites.bind_direct_socket(victim - 1);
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
        let pair = round_sent
            .iter()
            .copied()
            .find(|sent| {
                announced
                    .iter()
                    .any(|(address, _)| *address == sent.remote_address)
            })
            .expect("the probed tuple is announced");
        let endpoint = pair.endpoint();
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
            .insert(pair);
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
        assert!(round.proved.contains(&pair), "the ACK is still recorded");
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
        // Keep the fresh request test on the path where the prior publication cannot be cited.
        node.enrollment.as_mut().unwrap().autonomy.punch.anchor = None;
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

    #[test]
    fn candidate_set_diff_retains_unaffected_round_and_generation() {
        let mut sites = Sites::new();
        sites.pump(0, 7500);
        let victim = if sites.lab.nodes[1].id() < sites.lab.nodes[2].id() {
            1
        } else {
            2
        };
        let peer = sites.lab.nodes[3 - victim].id();
        let node = &mut sites.lab.nodes[victim];
        let now = 7500;
        node.sync_punches(now);
        let (generation, id, deadline, tx, rx, pair) = {
            let p = &node.enrollment.as_ref().unwrap().autonomy.punch;
            let round = &p.rounds[&peer];
            (
                p.generation,
                round.id,
                round.deadline,
                round.tx,
                round.rx,
                *round
                    .sent
                    .iter()
                    .next()
                    .expect("the fixture charged one candidate"),
            )
        };
        let unchanged = |node: &crate::Node| {
            let p = &node.enrollment.as_ref().unwrap().autonomy.punch;
            let round = &p.rounds[&peer];
            assert_eq!(p.generation, generation);
            assert_eq!(
                (round.id, round.deadline, round.tx, round.rx),
                (id, deadline, tx, rx)
            );
        };

        // A candidate on a newly added binding is independent of the existing pair.
        let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        node.sockets.push(crate::runtime::Io::new(socket));
        let extra_endpoint = Endpoint {
            tcp: false,
            socket: 1,
            address: pair.remote_address,
        };
        let extra = node.punch_pair(extra_endpoint).unwrap();
        {
            let round = node
                .enrollment
                .as_mut()
                .unwrap()
                .autonomy
                .punch
                .rounds
                .get_mut(&peer)
                .unwrap();
            round.sent.insert(extra);
            round.proved.insert(extra);
            round.responses.insert(extra, 1);
        }
        node.sync_punches(now + 2);
        unchanged(node);
        {
            let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
            assert!(round.sent.contains(&pair));
            assert!(round.sent.contains(&extra));
            assert!(round.proved.contains(&extra));
            assert!(round.responses.contains_key(&extra));
        }

        // Withdrawing that binding retires only its candidate, never the round or its counters.
        node.sockets.pop();
        node.sync_punches(now + 3);
        unchanged(node);
        {
            let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
            assert!(round.sent.contains(&pair));
            assert!(!round.sent.contains(&extra));
            assert!(!round.proved.contains(&extra));
            assert!(!round.responses.contains_key(&extra));
        }
        node.enrollment
            .as_mut()
            .unwrap()
            .autonomy
            .directory
            .remove(&peer);
        node.sync_punches(now + 4);
        unchanged(node);
        assert!(
            node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer]
                .sent
                .is_empty()
        );
    }

    #[test]
    fn authenticated_phase_two_enqueues_one_deduplicated_reverse_check() {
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
        let (wall, now) = (1007, 7500);
        let (id, generation, announcement, entries, endpoint) = {
            let node = &sites.lab.nodes[sender];
            let state = &node.enrollment.as_ref().unwrap().autonomy;
            let transaction = state.punch.rounds[&local].id;
            let (announcement, entries) = node.punch_entries(wall, now).unwrap();
            let Candidate {
                family, port, ip, ..
            } = entries[0];
            let address = crate::socket_address(family, port, ip).unwrap();
            (
                transaction,
                state.punch.generation,
                announcement,
                entries,
                Endpoint {
                    tcp: false,
                    socket: 0,
                    address,
                },
            )
        };
        let payload = Payload::Punch {
            id,
            generation,
            announcement,
            expires: wall + 20,
            phase: 2,
            entries,
        };
        // Two independently signed frames with the same semantic payload simulate retransmission
        // past replay de-duplication; only the first may enqueue the reverse check.
        let frames: [Vec<u8>; 2] = std::array::from_fn(|_| {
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
        let node = &mut sites.lab.nodes[victim];
        let pair = node.punch_pair(endpoint).unwrap();
        {
            let round = node
                .enrollment
                .as_mut()
                .unwrap()
                .autonomy
                .punch
                .rounds
                .get_mut(&peer)
                .unwrap();
            round.sent.clear();
            round.proved.clear();
            round.responses.clear();
            round.pending_probe = None;
            round.remote = Some((id, generation));
            round.acknowledged = true;
        }
        assert!(matches!(
            node.punch_datagram(endpoint, &frames[0], wall, now),
            Some(Ok(()))
        ));
        {
            let p = &node.enrollment.as_ref().unwrap().autonomy.punch;
            assert_eq!(p.reverse_checks.len(), 1);
            let check = p.reverse_checks.front().unwrap();
            assert_eq!(
                (check.peer, check.pair, check.transaction),
                (peer, pair, p.rounds[&peer].id)
            );
            assert!(p.rounds[&peer].sent.is_empty());
        }
        assert!(matches!(
            node.punch_datagram(endpoint, &frames[1], wall, now),
            Some(Ok(()))
        ));
        assert_eq!(
            node.enrollment
                .as_ref()
                .unwrap()
                .autonomy
                .punch
                .reverse_checks
                .len(),
            1
        );
        let before = {
            let round = &node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer];
            round.tx
        };
        // Reverse checks are flushed before ordinary last probes and stay inside the round budget.
        node.flush_last_probes(wall, now + 1);
        {
            let p = &node.enrollment.as_ref().unwrap().autonomy.punch;
            assert!(p.reverse_checks.is_empty());
            let round = &p.rounds[&peer];
            assert_eq!(round.sent.len(), 1);
            assert!(round.sent.contains(&pair));
            assert_eq!(round.tx, before + 1);
        }
        node.flush_last_probes(wall, now + 2);
        assert_eq!(
            node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer].tx,
            before + 1,
            "one reverse check is never replenished"
        );
    }

    #[test]
    fn phase_three_proof_survives_retryable_neighbor_auth_setup() {
        let mut sites = Sites::new();
        sites.pump(0, 7500);
        let victim = if sites.lab.nodes[1].id() < sites.lab.nodes[2].id() {
            1
        } else {
            2
        };
        let peer = sites.lab.nodes[3 - victim].id();
        let (endpoint, pair, bytes, payload) = probe_ack_frame(&sites, victim, 0);
        let node = &mut sites.lab.nodes[victim];
        node.enrollment
            .as_mut()
            .unwrap()
            .autonomy
            .punch
            .rounds
            .get_mut(&peer)
            .unwrap()
            .pending_probe = None;
        let limit = node.limits.handshakes;
        node.limits.handshakes = 0;
        let tx = node.enrollment.as_ref().unwrap().autonomy.punch.rounds[&peer].tx;
        node.punch_direct(endpoint, &bytes, &payload, 1007, 7500, &mut "round")
            .expect("proof must commit even when NeighborAuth setup is temporarily refused");
        {
            let p = &node.enrollment.as_ref().unwrap().autonomy.punch;
            let round = &p.rounds[&peer];
            assert!(round.proved.contains(&pair));
            assert_eq!(round.tx, tx);
            assert_eq!(p.auth_retries.len(), 1);
            assert_eq!(p.auth_retries.front().unwrap().pair, pair);
        }
        assert!(node.handshakes.is_empty());
        node.limits.handshakes = limit;
        node.flush_last_probes(1007, 7500 + EGRESS_RETRY_MS);
        assert!(
            node.handshakes
                .values()
                .any(|handshake| handshake.peer == peer && handshake.mode == Mode::NeighborAuth),
            "the separated setup is retried on a later tick"
        );
        assert!(
            node.enrollment
                .as_ref()
                .unwrap()
                .autonomy
                .punch
                .auth_retries
                .is_empty()
        );
    }
}
