//! Bounded rebinding state machine for one Node.
//!
//! This module never verifies a MAC, checks ACL/lease/epoch, allocates a token or writes a
//! datagram. Only contexts that already passed the caller's read-only prechecks may be
//! observed. Native instances additionally recheck their shared capability against the exact
//! registered UDP tuple; external-address metadata never grants send authority. It owns the
//! bounded candidate records, the per-candidate probe credit
//! (cumulative sent bytes <= 3 * cumulative authenticated DATA bytes), the per-peer-socket
//! transport generation watermark with its cooldown, and the validated selection. Session,
//! Counter, Label, keys and the failed-switch fallback stay with the caller. Hop keys are never
//! derived here: they stay bound to Network/Neighbor/HopEpoch, not to a UDP tuple.
//!
//! Credit is per candidate because every authenticated DATA byte is credited to exactly the
//! tuple it arrived from; summing the per-candidate inequalities therefore also bounds the whole
//! Node by 3x its cumulative authenticated input, so no second global ledger can drift.
use crate::native::{NativePermit, Protocol};
use crate::transport::{
    Candidate, NeighborId, NetScope, PathChallenge, PathState, TransportKind, TransportPathId,
};
use crate::{EpochId, Error, NetworkId, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

/// Candidate quota is aggregated per peer across all of its local sockets.
type PeerKey = (NetworkId, NeighborId);
/// A validated selection is per peer *and* per local socket, so a dual-stack peer can keep one
/// Active transport on its IPv4 socket and another on its IPv6 socket at the same time.
type SeatKey = (NetworkId, NeighborId, u32);

/// Local bounds only; never populated from a received packet or a remote hint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub max_candidates: usize,
    pub max_per_peer: usize,
    pub max_peers: usize,
    pub max_probes: u8,
    pub candidate_ttl_ms: u64,
    pub challenge_ttl_ms: u64,
    pub cooldown_ms: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_candidates: 128,
            max_per_peer: 4,
            max_peers: 64,
            max_probes: 4,
            candidate_ttl_ms: 30_000,
            challenge_ttl_ms: 5_000,
            cooldown_ms: 3_000,
        }
    }
}

/// Output of an authenticated-DATA observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observed {
    /// Local transport id of the tuple this observation maps to (existing or new).
    pub transport: TransportPathId,
    /// True when the tuple was already known; its stored context was reused, not replaced.
    pub existing: bool,
}

/// Read-only snapshot. Deadlines stay in `candidate.expires_at` and `challenge.expires_at`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pending {
    pub candidate: Candidate,
    pub challenge: PathChallenge,
    pub state: PathState,
    pub received_bytes: u64,
    pub sent_bytes: u64,
    pub attempts: u8,
}

impl Pending {
    /// The pending record stops being usable at the earlier of its two local deadlines.
    pub fn usable_until(&self) -> u64 {
        self.candidate.expires_at.min(self.challenge.expires_at)
    }
}

/// Current validated selection for one peer on one local socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Current {
    /// Last committed transport on this socket, even after it is no longer active.
    pub transport: TransportPathId,
    pub generation: u64,
    pub cooldown_until: u64,
    pub active: bool,
}

/// A charged probe attempt. Retransmissions are charged like first attempts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attempt {
    pub challenge: PathChallenge,
    pub number: u8,
}

/// Result of a successful single-candidate switch. The caller applies or discards it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Committed {
    pub transport: TransportPathId,
    pub previous: Option<TransportPathId>,
    pub generation: u64,
}

/// A context that already passed the caller's MAC/ACL/lease/current-epoch precheck.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation {
    pub challenge: PathChallenge,
    pub local_interface: u32,
    pub kind: TransportKind,
    pub scope: NetScope,
    pub observed_external_addr: Option<SocketAddr>,
    /// Authenticated DATA bytes actually received from this tuple, wire length included.
    pub received_len: u16,
}

struct Entry {
    candidate: Candidate,
    challenge: PathChallenge,
    received_bytes: u64,
    sent_bytes: u64,
    attempts: u8,
}

impl Entry {
    /// Pending usability ends at the earlier of the candidate and challenge deadlines.
    fn usable_until(&self) -> u64 {
        self.candidate.expires_at.min(self.challenge.expires_at)
    }
}

/// Classifies an expired pending record while preserving the caller-visible reason. The
/// classification is only reached after the earlier of the two deadlines has passed.
fn deadline_error(entry: &Entry, now: u64) -> Option<Error> {
    if now < entry.usable_until() {
        return None;
    }
    if now >= entry.candidate.expires_at {
        Some(Error::Invalid("REBIND_EXPIRED"))
    } else {
        Some(Error::Invalid("REBIND_CHALLENGE_EXPIRED"))
    }
}

/// One committed local socket. Bounded by `max_peers * 2`, i.e. one IPv4 and one IPv6 socket per
/// peer; entries are never silently evicted because that would forget the generation watermark.
struct Seat {
    transport: TransportPathId,
    /// High-water mark of committed transport generations on this socket. No per-generation table
    /// exists: older and repeated generations are rejected by comparison alone.
    generation: u64,
    /// Hop epoch of the committed transport. Stored here so retiring an epoch still clears an
    /// Active selection after its pending candidate has been reaped.
    hop_epoch: EpochId,
    cooldown_until: u64,
    active: bool,
    /// Retained after candidate expiry so capability checks still bind the selected tuple.
    candidate: Candidate,
}

pub struct Rebindings {
    config: Config,
    native: Option<NativePermit>,
    candidates: BTreeMap<TransportPathId, Entry>,
    seats: BTreeMap<SeatKey, Seat>,
}

impl Rebindings {
    pub fn new(config: Config) -> Result<Self> {
        // `cooldown_ms < challenge_ttl_ms` matters: a tuple observed inside a cooldown must
        // still be probeable once the cooldown ends, or the record dies unused.
        if !(1..=4096).contains(&config.max_candidates)
            || config.max_per_peer == 0
            || config.max_per_peer > config.max_candidates
            || !(1..=65536).contains(&config.max_peers)
            || !(1..=8).contains(&config.max_probes)
            || config.candidate_ttl_ms == 0
            || config.challenge_ttl_ms == 0
            || config.challenge_ttl_ms > config.candidate_ttl_ms
            || config.cooldown_ms >= config.challenge_ttl_ms
        {
            return Err(Error::Invalid("BAD_REBIND_CONFIG"));
        }
        Ok(Self {
            config,
            native: None,
            candidates: BTreeMap::new(),
            seats: BTreeMap::new(),
        })
    }

    /// Uses one shared, revocable capability; observation metadata never widens its endpoints.
    pub fn new_native(config: Config, permit: NativePermit) -> Result<Self> {
        let mut rebindings = Self::new(config)?;
        permit.check()?;
        rebindings.native = Some(permit);
        Ok(rebindings)
    }

    /// Revocation only removes usable state, never generation or cooldown watermarks.
    fn reap_unpermitted(&mut self) {
        let Some(permit) = self.native.as_ref() else {
            return;
        };
        self.candidates
            .retain(|_, entry| check_permission(Some(permit), &entry.candidate).is_ok());
        for seat in self.seats.values_mut() {
            if check_permission(Some(permit), &seat.candidate).is_err() {
                seat.active = false;
            }
        }
    }

    pub fn candidate_count(&self) -> usize {
        self.candidates.len()
    }

    /// Hard bound on the ancillary selection table: two local sockets per peer.
    fn max_seats(&self) -> usize {
        self.config.max_peers.saturating_mul(2)
    }

    /// A single peer may hold two local socket selections, both of the same family: dual-stack is
    /// what a two-socket interface usually is, not a requirement.
    const MAX_SEATS_PER_PEER: usize = 2;

    pub fn seat_count(&self) -> usize {
        self.seats.len()
    }

    /// Distinct peers across pending candidates and committed selections.
    pub fn peer_count(&self) -> usize {
        let mut peers = BTreeSet::new();
        peers.extend(
            self.candidates
                .values()
                .map(|entry| peer_key(&entry.candidate)),
        );
        peers.extend(
            self.seats
                .keys()
                .map(|(network, peer, _)| (*network, *peer)),
        );
        peers.len()
    }

    /// The first observation of a tuple creates a bounded record; later ones only add credit.
    /// Deadline, token, attempt counter and stored context are never reset, so repeating an
    /// observation cannot refresh a budget. A reused transport id or a changed context for a
    /// known tuple is rejected instead of guessed: the caller must invalidate the old pending
    /// entry (or let it expire) and re-observe with a fresh id.
    pub fn observe(&mut self, obs: Observation, now: u64) -> Result<Observed> {
        self.reap_unpermitted();
        let challenge = obs.challenge;
        if obs.received_len == 0 {
            return Err(Error::Invalid("REBIND_NO_BYTES"));
        }
        if self.native.is_none() {
            obs.scope.ensure_lab()?;
        }
        if challenge.transport == 0
            || challenge.generation == 0
            || challenge.network == [0; 32]
            || challenge.peer == [0; 32]
            || challenge.path == [0; 16]
            || challenge.path_generation == 0
            || challenge.label == 0
            || challenge.id == [0; 16]
            || challenge.token == [0; 16]
            || challenge.expires_at <= now
        {
            return Err(Error::Invalid("BAD_REBIND_CONTEXT"));
        }
        // Local-only boundary checks: a zero candidate id, a zero port, a non-UDP transport or a
        // tuple whose address family contradicts the declared transport kind is never a valid
        // local record. Udp4/Udp6 are required even in lab mode.
        if challenge.candidate_id == 0
            || challenge.local_addr.port() == 0
            || challenge.remote_addr.port() == 0
            || !is_udp(obs.kind)
            || challenge.local_addr.is_ipv4() != matches!(obs.kind, TransportKind::Udp4)
            || challenge.remote_addr.is_ipv4() != matches!(obs.kind, TransportKind::Udp4)
        {
            return Err(Error::Invalid("BAD_REBIND_TUPLE"));
        }
        // The scope is an address policy over the addresses we would actually use. An
        // `observed_external_addr` is only untrusted observation metadata and is never a send
        // target, so it is deliberately not checked against the scope.
        let candidate = Candidate {
            id: challenge.transport,
            network: challenge.network,
            peer: challenge.peer,
            local_interface: obs.local_interface,
            socket: challenge.socket,
            transport: obs.kind,
            local_addr: challenge.local_addr,
            remote_addr: challenge.remote_addr,
            observed_external_addr: obs.observed_external_addr,
            observed_at: now,
            expires_at: now.saturating_add(self.config.candidate_ttl_ms),
            scope: obs.scope,
        };
        check_permission(self.native.as_ref(), &candidate)?;
        if let Some(error) = self
            .candidates
            .get(&challenge.transport)
            .and_then(|entry| deadline_error(entry, now))
        {
            return Err(error);
        }
        // Reaping first keeps capacity checks on live records and bounds the ancillary table.
        self.expire(now);
        let key = (challenge.network, challenge.peer);
        let mut own = 0;
        let mut existing = None;
        for (id, entry) in &self.candidates {
            if peer_key(&entry.candidate) == key {
                own += 1;
            }
            if same_tuple(&entry.candidate, &challenge) {
                existing = Some(*id);
            }
        }
        if let Some(id) = existing {
            // A known tuple keeps its transport id; a different id is a collision rather than a
            // silent credit transfer into another record.
            if id != challenge.transport {
                return Err(Error::Invalid("REBIND_ID_COLLISION"));
            }
            let entry = self.candidates.get_mut(&id).ok_or_else(unknown)?;
            if !same_context(&entry.challenge, &challenge) {
                return Err(Error::Invalid("REBIND_CONTEXT_CONFLICT"));
            }
            entry.received_bytes = entry.received_bytes.saturating_add(obs.received_len as u64);
            return Ok(Observed {
                transport: id,
                existing: true,
            });
        }
        if self.candidates.contains_key(&challenge.transport) {
            return Err(Error::Invalid("REBIND_ID_COLLISION"));
        }
        if self.candidates.len() >= self.config.max_candidates {
            return Err(Error::Invalid("REBIND_CAPACITY"));
        }
        if own >= self.config.max_per_peer {
            return Err(Error::Invalid("REBIND_PEER_CAPACITY"));
        }
        self.ensure_peer(key)?;
        // The caller's probe deadline is honoured but also clamped to the local challenge bound.
        let ttl = self.config.challenge_ttl_ms;
        let challenge = PathChallenge {
            expires_at: challenge.expires_at.min(now.saturating_add(ttl)),
            ..challenge
        };
        let id = candidate.id;
        self.candidates.insert(
            id,
            Entry {
                candidate,
                challenge,
                received_bytes: obs.received_len as u64,
                sent_bytes: 0,
                attempts: 0,
            },
        );
        Ok(Observed {
            transport: id,
            existing: false,
        })
    }

    pub fn pending(&self, transport: TransportPathId) -> Result<Pending> {
        let entry = self.candidates.get(&transport).ok_or_else(unknown)?;
        check_permission(self.native.as_ref(), &entry.candidate)?;
        Ok(self.snapshot(entry))
    }

    fn snapshot(&self, entry: &Entry) -> Pending {
        let seat = self.seats.get(&seat_key_of(&entry.challenge));
        let active = seat.filter(|seat| seat.active).map(|seat| seat.transport);
        Pending {
            candidate: entry.candidate,
            challenge: entry.challenge,
            state: if active == Some(entry.candidate.id) {
                PathState::Active
            } else if entry.attempts > 0 {
                PathState::Challenged
            } else {
                PathState::Candidate
            },
            received_bytes: entry.received_bytes,
            sent_bytes: entry.sent_bytes,
            attempts: entry.attempts,
        }
    }

    /// Read-only bounded tuple lookup so the Node can map a repeated DATA tuple back to its
    /// original transport id and token without building a second index. Repeated observations
    /// still never reset the deadline, token or spent credit.
    ///
    /// This signature stays compatible with existing applications and therefore has no clock:
    /// use `usable_until` on the result or `by_tuple_at` to exclude expired records. The record
    /// still disappears from here once `expire` reaps it.
    pub fn by_tuple(
        &self,
        network: NetworkId,
        peer: NeighborId,
        socket: u32,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
    ) -> Option<Pending> {
        self.entry_by_tuple(network, peer, socket, local_addr, remote_addr)
            .filter(|entry| check_permission(self.native.as_ref(), &entry.candidate).is_ok())
            .map(|entry| self.snapshot(entry))
    }

    /// Time-aware tuple lookup. Unlike the compatibility `by_tuple`, it refuses a record whose
    /// earlier candidate/challenge deadline has already passed, even before `expire` reaps it.
    pub fn by_tuple_at(
        &self,
        network: NetworkId,
        peer: NeighborId,
        socket: u32,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
        now: u64,
    ) -> Option<Pending> {
        self.entry_by_tuple(network, peer, socket, local_addr, remote_addr)
            .filter(|entry| now < entry.usable_until())
            .filter(|entry| check_permission(self.native.as_ref(), &entry.candidate).is_ok())
            .map(|entry| self.snapshot(entry))
    }

    fn entry_by_tuple(
        &self,
        network: NetworkId,
        peer: NeighborId,
        socket: u32,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
    ) -> Option<&Entry> {
        self.candidates.values().find(|entry| {
            let candidate = &entry.candidate;
            candidate.network == network
                && candidate.peer == peer
                && candidate.socket == socket
                && candidate.local_addr == local_addr
                && candidate.remote_addr == remote_addr
        })
    }

    /// Validated selection of one peer on one local socket.
    pub fn current(&self, network: NetworkId, peer: NeighborId, socket: u32) -> Option<Current> {
        let seat = self.seats.get(&(network, peer, socket))?;
        check_permission(self.native.as_ref(), &seat.candidate).ok()?;
        Some(Current {
            transport: seat.transport,
            generation: seat.generation,
            cooldown_until: seat.cooldown_until,
            active: seat.active,
        })
    }

    /// Both sockets of one peer; at most two entries exist per peer.
    pub fn selections(
        &self,
        network: NetworkId,
        peer: NeighborId,
    ) -> impl Iterator<Item = (u32, Current)> + '_ {
        self.seats
            .range((network, peer, u32::MIN)..=(network, peer, u32::MAX))
            .filter(|(_, seat)| check_permission(self.native.as_ref(), &seat.candidate).is_ok())
            .map(|((_, _, socket), seat)| {
                (
                    *socket,
                    Current {
                        transport: seat.transport,
                        generation: seat.generation,
                        cooldown_until: seat.cooldown_until,
                        active: seat.active,
                    },
                )
            })
    }

    /// Charges `probe_len` bytes before the caller sends the signed PROBE. A small DATA never
    /// widens the 3x bound: an attempt that does not fit is refused whole and the caller may
    /// keep accumulating credit for later. Retransmissions are charged like first attempts, and
    /// the attempt cap bounds how often one candidate may be probed.
    ///
    /// The cooldown gates *starting* an attempt on a socket that already has a selection, which
    /// is what stops oscillation: a flap needs a fresh observable tuple plus a fresh charged probe
    /// after the cooldown, while the peer keeps using the old Active transport until then. Sockets
    /// are independent, so switching the IPv4 socket does not block the IPv6 socket.
    pub fn reserve_probe(
        &mut self,
        transport: TransportPathId,
        probe_len: u16,
        now: u64,
    ) -> Result<Attempt> {
        self.reap_unpermitted();
        if probe_len == 0 {
            return Err(Error::Invalid("BAD_PROBE_LENGTH"));
        }
        let key = self
            .candidates
            .get(&transport)
            .map(|entry| seat_key_of(&entry.challenge))
            .ok_or_else(unknown)?;
        let seat = self.seats.get(&key);
        if seat.is_some_and(|seat| seat.active && seat.transport == transport) {
            return Err(Error::Invalid("REBIND_ALREADY_ACTIVE"));
        }
        let cooldown = seat.is_some_and(|seat| seat.active && now < seat.cooldown_until);
        let max_probes = self.config.max_probes;
        let entry = self.candidates.get_mut(&transport).ok_or_else(unknown)?;
        if let Some(error) = deadline_error(entry, now) {
            return Err(error);
        }
        if cooldown {
            return Err(Error::Invalid("REBIND_COOLDOWN"));
        }
        if entry.attempts >= max_probes {
            return Err(Error::Invalid("REBIND_PROBE_LIMIT"));
        }
        let sent = entry.sent_bytes.saturating_add(probe_len as u64);
        if sent > entry.received_bytes.saturating_mul(3) {
            return Err(Error::Invalid("REBIND_PROBE_CREDIT"));
        }
        entry.sent_bytes = sent;
        entry.attempts += 1;
        Ok(Attempt {
            challenge: entry.challenge,
            number: entry.attempts,
        })
    }

    /// Advisory precheck so a caller can drop an ACK before queuing work. Only `commit` is
    /// authoritative, and it repeats every check under the same `&mut self`.
    pub fn validate(&self, ack: &PathChallenge, now: u64) -> Result<()> {
        self.check(ack, now)
    }

    /// Validates and commits in one mutable transaction. At most one candidate wins a
    /// generation and every older generation reply is rejected, so a replayed ACK cannot
    /// reinstall a retired transport. Session/Counter are untouched; the caller keeps its own
    /// fallback and may still discard this result.
    pub fn commit(&mut self, ack: &PathChallenge, now: u64) -> Result<Committed> {
        self.reap_unpermitted();
        self.check(ack, now)?;
        let cooldown = self.config.cooldown_ms;
        let entry = self.candidates.get(&ack.transport).ok_or_else(unknown)?;
        let hop_epoch = entry.challenge.hop_epoch;
        let candidate = entry.candidate;
        let key = seat_key_of(ack);
        if !self.seats.contains_key(&key) {
            // The per-peer bound is checked first so one peer can never reserve the global table,
            // and so the reported reason is precise when both bounds coincide.
            let peer_seats = self
                .seats
                .keys()
                .filter(|(network, peer, _)| (*network, *peer) == (ack.network, ack.peer))
                .count();
            if peer_seats >= Self::MAX_SEATS_PER_PEER {
                return Err(Error::Invalid("REBIND_PEER_SEAT_CAPACITY"));
            }
            if self.seats.len() >= self.max_seats() {
                return Err(Error::Invalid("REBIND_SEAT_CAPACITY"));
            }
        }
        let seat = self.seats.entry(key).or_insert(Seat {
            transport: ack.transport,
            generation: 0,
            hop_epoch,
            cooldown_until: 0,
            active: false,
            candidate,
        });
        let previous = seat.active.then_some(seat.transport);
        seat.transport = ack.transport;
        seat.generation = ack.generation;
        seat.hop_epoch = hop_epoch;
        seat.cooldown_until = now.saturating_add(cooldown);
        seat.active = true;
        seat.candidate = candidate;
        Ok(Committed {
            transport: ack.transport,
            previous,
            generation: ack.generation,
        })
    }

    /// Drops candidates once either their candidate or challenge deadline has passed, and idle
    /// socket records. A selection, its cooldown, its Hop epoch
    /// and its generation watermark outlive the pending record, so the caller keeps serving the
    /// Active transport and a replayed ACK stays dead. Selections are never evicted: they are
    /// bounded by `max_seats()` and refuse new sockets instead of forgetting a watermark.
    pub fn expire(&mut self, now: u64) -> usize {
        let before = self.candidates.len();
        self.reap_unpermitted();
        self.candidates
            .retain(|_, entry| now < entry.usable_until());
        let removed = before - self.candidates.len();
        // Keep only the ancillary records that still carry state worth remembering.
        let live: BTreeSet<PeerKey> = self
            .candidates
            .values()
            .map(|entry| peer_key(&entry.candidate))
            .collect();
        self.seats.retain(|(network, peer, _), seat| {
            seat.active
                || seat.generation > 0
                || seat.cooldown_until > now
                || live.contains(&(*network, *peer))
        });
        removed
    }

    /// Revocation or neighbour failure. The generation watermark of the live socket records
    /// survives, so a replayed reply cannot reopen a retired transport.
    pub fn invalidate_peer(&mut self, network: NetworkId, peer: NeighborId) -> usize {
        let key = (network, peer);
        let before = self.candidates.len();
        self.candidates
            .retain(|_, entry| peer_key(&entry.candidate) != key);
        for ((network, seat_peer, _), seat) in self.seats.iter_mut() {
            if (*network, *seat_peer) == key {
                seat.active = false;
            }
        }
        before - self.candidates.len()
    }

    /// A retired Hop epoch stops every Active selection bound to it, including one whose pending
    /// candidate was already reaped, and drops its pending candidates. The generation watermark
    /// stays on the socket record, so a reply echoing the retired epoch cannot be replayed.
    pub fn invalidate_epoch(&mut self, hop_epoch: EpochId) -> usize {
        let before = self.candidates.len();
        self.candidates
            .retain(|_, entry| entry.challenge.hop_epoch != hop_epoch);
        for seat in self.seats.values_mut() {
            if seat.hop_epoch == hop_epoch {
                seat.active = false;
            }
        }
        before - self.candidates.len()
    }

    /// Explicitly reclaims one peer's generation and cooldown metadata so the bounded tables can
    /// admit a new peer again. This is the only way to forget a watermark: `invalidate_peer`
    /// deliberately keeps it. It refuses while any pending candidate or Active seat still exists,
    /// so a live selection can never lose its replay protection; the caller must revoke the old
    /// authenticated context first. Afterwards the old ACK cannot validate (its candidate and
    /// token are gone) and new admission must allocate fresh random ids/tokens.
    pub fn forget_peer(&mut self, network: NetworkId, peer: NeighborId) -> Result<usize> {
        let key = (network, peer);
        let seats: Vec<SeatKey> = self
            .seats
            .keys()
            .filter(|(seat_network, seat_peer, _)| (*seat_network, *seat_peer) == key)
            .copied()
            .collect();
        if self
            .candidates
            .values()
            .any(|entry| peer_key(&entry.candidate) == key)
            || seats
                .iter()
                .any(|seat| self.seats.get(seat).is_some_and(|seat| seat.active))
        {
            return Err(Error::Invalid("REBIND_PEER_STILL_LIVE"));
        }
        for seat in &seats {
            self.seats.remove(seat);
        }
        Ok(seats.len())
    }

    fn check(&self, ack: &PathChallenge, now: u64) -> Result<()> {
        let entry = self.candidates.get(&ack.transport).ok_or_else(unknown)?;
        check_permission(self.native.as_ref(), &entry.candidate)?;
        if !same_context(&entry.challenge, ack) {
            return Err(Error::Invalid("REBIND_CONTEXT_MISMATCH"));
        }
        // No reply may confirm a challenge that was never sent.
        if entry.attempts == 0 {
            return Err(Error::Invalid("REBIND_NO_CHALLENGE"));
        }
        if let Some(error) = deadline_error(entry, now) {
            return Err(error);
        }
        // Generations are compared per local socket, so the IPv4 and IPv6 sockets of one peer can
        // each commit the same generation once while a repeat on either socket is already stale.
        if let Some(seat) = self.seats.get(&seat_key_of(ack))
            && ack.generation <= seat.generation
        {
            return Err(Error::Invalid("REBIND_STALE_GENERATION"));
        }
        Ok(())
    }

    /// Refuses the new peer at its accounting boundaries. Socket records are created by `commit`,
    /// so a peer only occupies the ancillary table once it really has a selection.
    fn ensure_peer(&mut self, key: PeerKey) -> Result<()> {
        if self.peer_count() >= self.config.max_peers && !self.peer_known(key) {
            return Err(Error::Invalid("REBIND_PEER_CAPACITY"));
        }
        Ok(())
    }

    fn peer_known(&self, key: PeerKey) -> bool {
        self.candidates
            .values()
            .any(|entry| peer_key(&entry.candidate) == key)
            || self
                .seats
                .keys()
                .any(|(network, peer, _)| (*network, *peer) == key)
    }
}

fn check_permission(permit: Option<&NativePermit>, candidate: &Candidate) -> Result<()> {
    if let Some(permit) = permit {
        permit.check()?;
        if candidate.scope != NetScope::ControlledPublic
            || permit.network_id() != candidate.network
            || !is_udp(candidate.transport)
        {
            return Err(Error::Invalid("REBIND_NATIVE_CONTEXT"));
        }
        let interface = permit.check_bind(Protocol::Udp, candidate.local_addr)?;
        if candidate.local_interface != interface {
            return Err(Error::Invalid("REBIND_NATIVE_INTERFACE"));
        }
        if permit.discovery_peers() && candidate.transport == TransportKind::Udp4 {
            permit.check_discovery_peer(Protocol::Udp, candidate.peer, candidate.remote_addr)
        } else {
            permit.check_peer(Protocol::Udp, candidate.peer, candidate.remote_addr)
        }
    } else {
        candidate.scope.ensure_lab()?;
        // Lab mode still only ever uses UDP: TCP has no path-challenge transport here.
        if !is_udp(candidate.transport) {
            return Err(Error::Invalid("BAD_REBIND_TUPLE"));
        }
        if !candidate.scope.permits_address(candidate.local_addr.ip())
            || !candidate.scope.permits_address(candidate.remote_addr.ip())
        {
            return Err(Error::Invalid("REBIND_SCOPE_ADDRESS"));
        }
        Ok(())
    }
}

fn is_udp(kind: TransportKind) -> bool {
    matches!(kind, TransportKind::Udp4 | TransportKind::Udp6)
}

fn unknown() -> Error {
    Error::Invalid("UNKNOWN_CANDIDATE")
}

fn peer_key(candidate: &Candidate) -> PeerKey {
    (candidate.network, candidate.peer)
}

fn seat_key_of(challenge: &PathChallenge) -> SeatKey {
    (challenge.network, challenge.peer, challenge.socket)
}

/// The tuple is the local socket plus both addresses. A different family or port is a different
/// candidate, never an update of a known one.
fn same_tuple(candidate: &Candidate, challenge: &PathChallenge) -> bool {
    candidate.network == challenge.network
        && candidate.peer == challenge.peer
        && candidate.socket == challenge.socket
        && candidate.local_addr == challenge.local_addr
        && candidate.remote_addr == challenge.remote_addr
}

/// Every binding a reply must echo. `expires_at` is a local deadline, not challenged context.
fn same_context(stored: &PathChallenge, ack: &PathChallenge) -> bool {
    stored.id == ack.id
        && stored.candidate_id == ack.candidate_id
        && stored.transport == ack.transport
        && stored.generation == ack.generation
        && stored.network == ack.network
        && stored.peer == ack.peer
        && stored.path == ack.path
        && stored.path_generation == ack.path_generation
        && stored.label == ack.label
        && stored.hop_epoch == ack.hop_epoch
        && stored.socket == ack.socket
        && stored.local_addr == ack.local_addr
        && stored.remote_addr == ack.remote_addr
        && stored.token == ack.token
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), port)
    }

    fn challenge(seed: u8, peer_byte: u8) -> PathChallenge {
        PathChallenge {
            id: [seed; 16],
            candidate_id: seed as u32,
            transport: 100 + seed as u64,
            generation: seed as u64,
            network: [0x11; 32],
            peer: [peer_byte; 32],
            path: [0x33; 16],
            path_generation: 1,
            label: 100,
            hop_epoch: [0x44; 16],
            socket: 2,
            local_addr: addr(7_000),
            remote_addr: addr(8_000 + seed as u16),
            token: [0x55; 16],
            // Far future; the state machine clamps it to challenge_ttl_ms from `now`.
            expires_at: 10_000_000,
        }
    }

    fn obs(challenge: PathChallenge, received_len: u16) -> Observation {
        Observation {
            challenge,
            local_interface: 1,
            kind: TransportKind::Udp4,
            scope: NetScope::LoopbackLab,
            observed_external_addr: None,
            received_len,
        }
    }

    fn v6_addr(port: u16) -> SocketAddr {
        SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), port)
    }

    /// Same peer, other local socket and IPv6 family, so both sockets can hold a selection.
    /// The id seed keeps the global transport/probe/candidate ids distinct from the IPv4 helper
    /// while the generation still comes from `seed`.
    fn challenge_v6(seed: u8, peer_byte: u8, id_seed: u8) -> (PathChallenge, Observation) {
        let mut c = challenge(seed, peer_byte);
        c.id = [id_seed; 16];
        c.candidate_id = 100 + id_seed as u32;
        c.transport = 200 + id_seed as u64;
        c.socket = 3;
        c.local_addr = v6_addr(7_001);
        c.remote_addr = v6_addr(9_000 + seed as u16);
        let mut o = obs(c, 1_000);
        o.kind = TransportKind::Udp6;
        (c, o)
    }

    /// A tuple on the given local socket, used to fill the bounded selection table.
    fn challenge_on(seed: u8, peer_byte: u8, socket: u32) -> PathChallenge {
        let mut c = challenge(seed, peer_byte);
        c.socket = socket;
        c.remote_addr = addr(8_000 + seed as u16 + socket as u16 * 100);
        c
    }

    fn ready(challenge: PathChallenge, received_len: u16) -> Rebindings {
        let mut rebindings = Rebindings::new(Config::default()).unwrap();
        rebindings.observe(obs(challenge, received_len), 0).unwrap();
        rebindings
    }

    fn native_fixture() -> (NativePermit, Observation, Observation) {
        native_fixture_with_role(false)
    }

    fn native_fixture_with_role(role: bool) -> (NativePermit, Observation, Observation) {
        use crate::identity::node_id;
        use crate::native::{
            Endpoint, Group, Host, HostBinding, Interface, Limits, Listener, Pins, Source, Spec,
        };
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let local4 = "100.64.1.2:4000".parse::<SocketAddr>().unwrap();
        let remote4 = "100.64.1.3:4000".parse::<SocketAddr>().unwrap();
        let local6 = "[2001:db8::2]:4000".parse::<SocketAddr>().unwrap();
        let remote6 = "[2001:db8::3]:4000".parse::<SocketAddr>().unwrap();
        let spec = Spec {
            network_id: [0x11; 32],
            local_node_id: node_id(&[2; 32]),
            pins: Pins {
                source: [3; 32],
                review: [4; 32],
                authorization: [5; 32],
            },
            created_at: wall,
            expires_at: wall + 900,
            hosts: vec![
                HostBinding {
                    host: Host::from_static("local"),
                    public_key: [2; 32],
                    group: Group::from_static("local"),
                },
                HostBinding {
                    host: Host::from_static("peer"),
                    public_key: [6; 32],
                    group: Group::from_static("peer"),
                },
            ],
            interfaces: vec![Interface {
                name: "eth0".into(),
                index: 7,
                addresses: vec![local4.ip(), local6.ip()],
            }],
            allowed_endpoints: [remote4, remote6]
                .into_iter()
                .map(|address| Endpoint {
                    host: Host::from_static("peer"),
                    protocol: Protocol::Udp,
                    address,
                })
                .collect(),
            listeners: [local4, local6]
                .into_iter()
                .map(|address| Listener {
                    protocol: Protocol::Udp,
                    address,
                    sources: vec![Source {
                        network: if address.is_ipv4() {
                            "100.64.0.0".parse().unwrap()
                        } else {
                            "2001:db8::".parse().unwrap()
                        },
                        prefix: if address.is_ipv4() { 10 } else { 32 },
                    }],
                })
                .collect(),
            limits: Limits {
                max_connections: 1,
                max_bytes_per_second: 1,
                control_objects_per_second: 1,
            },
            cleanup_id: [8; 16],
            public_dht: false,
            discovery_peers: role,
            gateway_mapping: None,
        };
        let mut authority = spec.clone();
        authority.allowed_endpoints.push(Endpoint {
            host: Host::from_static("peer"),
            protocol: Protocol::Udp,
            address: "8.8.8.8:4000".parse().unwrap(),
        });
        let permit = NativePermit::authorize(spec, &authority).unwrap();
        let mut v4 = obs(challenge(1, 0x22), 1_000);
        v4.scope = NetScope::ControlledPublic;
        v4.local_interface = 7;
        v4.challenge.peer = node_id(&[6; 32]);
        v4.challenge.local_addr = local4;
        v4.challenge.remote_addr = remote4;
        let mut v6 = v4;
        v6.kind = TransportKind::Udp6;
        v6.challenge.transport += 1;
        v6.challenge.candidate_id += 1;
        v6.challenge.socket += 1;
        v6.challenge.local_addr = local6;
        v6.challenge.remote_addr = remote6;
        (permit, v4, v6)
    }

    #[test]
    fn native_dynamic_rebinding_preserves_identity_and_parent_reservations() {
        let (permit, mut v4, mut v6) = native_fixture_with_role(true);
        v4.challenge.remote_addr = "8.8.4.4:4000".parse().unwrap();
        let mut r = Rebindings::new_native(Config::default(), permit).unwrap();
        r.observe(v4, 0).unwrap();
        v4.challenge.transport += 1;
        v4.challenge.remote_addr = "8.8.8.8:4000".parse().unwrap();
        assert!(r.observe(v4, 0).is_err());
        v4.challenge.remote_addr = "8.8.4.4:4000".parse().unwrap();
        v4.challenge.peer = [99; 32];
        assert!(r.observe(v4, 0).is_err());
        v6.challenge.remote_addr = "[2001:4860:4860::8888]:4000".parse().unwrap();
        assert!(r.observe(v6, 0).is_err());
        assert_eq!(r.candidate_count(), 1);
    }

    #[test]
    fn native_registered_tuples_work_without_trusting_external_metadata() {
        let (permit, mut v4, v6) = native_fixture();
        let mut r = Rebindings::new_native(Config::default(), permit.clone()).unwrap();
        let external = "8.8.8.8:9000".parse().unwrap();
        v4.observed_external_addr = Some(external);
        for observation in [v4, v6] {
            let c = observation.challenge;
            r.observe(observation, 0).unwrap();
            assert!(r.observe(observation, 1).unwrap().existing);
            r.reserve_probe(c.transport, 10, 1).unwrap();
            r.validate(&c, 1).unwrap();
            r.commit(&c, 1).unwrap();
            assert!(r.current(c.network, c.peer, c.socket).unwrap().active);
        }
        assert_eq!(
            r.selections(v4.challenge.network, v4.challenge.peer)
                .count(),
            2
        );
        assert_eq!(
            r.pending(v4.challenge.transport)
                .unwrap()
                .candidate
                .observed_external_addr,
            Some(external)
        );
        // A MAC-authenticated observation still cannot promote metadata into send authority.
        let mut widened = v4;
        widened.challenge.transport += 10;
        widened.challenge.remote_addr = external;
        assert!(r.observe(widened, 2).is_err());
        assert!(
            permit
                .check_peer(Protocol::Udp, v4.challenge.peer, external)
                .is_err()
        );
        // Rebinding does not spend the shared wire/control budget.
        permit.charge_bytes(1).unwrap();
        permit.charge_control(1).unwrap();
    }

    #[test]
    fn native_observations_require_exact_registered_context() {
        let (permit, v4, v6) = native_fixture();
        let changes: &[fn(&mut Observation)] = &[
            |o| o.scope = NetScope::LoopbackLab,
            |o| o.challenge.network = [0x99; 32],
            |o| o.challenge.peer = [0x99; 32],
            |o| o.local_interface += 1,
            |o| o.challenge.local_addr.set_port(4001),
            |o| o.challenge.remote_addr.set_port(4001),
            |o| o.challenge.local_addr.set_ip("100.64.1.9".parse().unwrap()),
            |o| {
                o.challenge
                    .remote_addr
                    .set_ip("100.64.1.9".parse().unwrap())
            },
            |o| o.kind = TransportKind::Tcp4,
            |o| o.kind = TransportKind::Tcp6,
        ];
        for original in [v4, v6] {
            for change in changes {
                let mut r = Rebindings::new_native(Config::default(), permit.clone()).unwrap();
                let mut invalid = original;
                change(&mut invalid);
                assert!(r.observe(invalid, 0).is_err(), "accepted {invalid:?}");
                assert_eq!(r.candidate_count(), 0);
            }
        }
        let mut legacy = Rebindings::new(Config::default()).unwrap();
        assert!(matches!(
            legacy.observe(v4, 0),
            Err(Error::Invalid("PUBLIC_TEST_GATE_CLOSED"))
        ));
        permit.close();
        assert!(Rebindings::new_native(Config::default(), permit).is_err());
    }

    #[test]
    fn native_close_denies_snapshots_and_reaps_without_forgetting_watermarks() {
        assert!(
            std::mem::size_of::<(SeatKey, Seat)>() + 64 <= 512,
            "retained tuple must stay inside the Node per-seat allowance"
        );
        let (permit, v4, v6) = native_fixture();
        let mut instances = Vec::new();
        for _ in 0..4 {
            let mut r = Rebindings::new_native(Config::default(), permit.clone()).unwrap();
            for o in [v4, v6] {
                r.observe(o, 0).unwrap();
                r.reserve_probe(o.challenge.transport, 10, 0).unwrap();
            }
            r.commit(&v4.challenge, 0).unwrap();
            // The active tuple must still be checked even after its candidate was reaped.
            r.candidates.remove(&v4.challenge.transport);
            instances.push(r);
        }
        permit.close();
        for (index, mut r) in instances.into_iter().enumerate() {
            let c = v6.challenge;
            assert!(r.pending(c.transport).is_err());
            assert!(
                r.by_tuple(c.network, c.peer, c.socket, c.local_addr, c.remote_addr)
                    .is_none()
            );
            assert!(r.current(c.network, c.peer, v4.challenge.socket).is_none());
            assert_eq!(r.selections(c.network, c.peer).count(), 0);
            assert!(r.validate(&c, 1).is_err());
            match index {
                0 => assert_eq!(r.expire(1), 1),
                1 => assert!(r.observe(v6, 1).is_err()),
                2 => assert!(r.reserve_probe(c.transport, 10, 1).is_err()),
                _ => assert!(r.commit(&c, 1).is_err()),
            }
            assert!(r.candidates.is_empty());
            assert_eq!(r.seat_count(), 1);
            let seat = &r.seats[&seat_key_of(&v4.challenge)];
            assert!(!seat.active);
            assert_eq!(seat.generation, v4.challenge.generation);
            assert_eq!(seat.cooldown_until, Config::default().cooldown_ms);
            assert!(r.reserve_probe(c.transport, 10, 1).is_err());
            assert!(r.commit(&c, 1).is_err());
        }
    }

    #[test]
    fn credit_is_three_times_received_bytes_including_repeats_and_tiny_data() {
        let c = challenge(1, 0x22);
        let mut r = ready(c, 44);
        assert_eq!(r.candidate_count(), 1);
        // 44 authenticated bytes pay at most 132 probe bytes; anything larger must wait.
        assert!(matches!(
            r.reserve_probe(c.transport, 133, 0),
            Err(Error::Invalid("REBIND_PROBE_CREDIT"))
        ));
        assert_eq!(r.reserve_probe(c.transport, 100, 0).unwrap().number, 1);
        assert!(matches!(
            r.reserve_probe(c.transport, 33, 0),
            Err(Error::Invalid("REBIND_PROBE_CREDIT"))
        ));
        assert_eq!(r.reserve_probe(c.transport, 32, 0).unwrap().number, 2);
        assert!(matches!(
            r.reserve_probe(c.transport, 1, 0),
            Err(Error::Invalid("REBIND_PROBE_CREDIT"))
        ));
        let pending = r.pending(c.transport).unwrap();
        assert_eq!((pending.received_bytes, pending.sent_bytes), (44, 132));
        // A repeated observation adds real credit but never rewrites what was already spent.
        assert!(r.observe(obs(c, 400), 1).unwrap().existing);
        assert_eq!(r.pending(c.transport).unwrap().sent_bytes, 132);
        assert_eq!(r.reserve_probe(c.transport, 132, 2).unwrap().number, 3);
        // One received byte pays exactly three sent bytes.
        let tiny = challenge(2, 0x22);
        r.observe(obs(tiny, 1), 0).unwrap();
        assert!(matches!(
            r.reserve_probe(tiny.transport, 4, 0),
            Err(Error::Invalid("REBIND_PROBE_CREDIT"))
        ));
        r.reserve_probe(tiny.transport, 3, 0).unwrap();
        assert!(matches!(
            r.reserve_probe(tiny.transport, 0, 0),
            Err(Error::Invalid("BAD_PROBE_LENGTH"))
        ));
    }

    #[test]
    fn retransmissions_are_charged_and_do_not_reset_the_deadline() {
        let mut r = Rebindings::new(Config {
            max_probes: 2,
            ..Config::default()
        })
        .unwrap();
        let c = challenge(1, 0x22);
        let id = r.observe(obs(c, 100), 0).unwrap().transport;
        let first = r.reserve_probe(id, 10, 0).unwrap();
        assert_eq!(first.challenge, r.pending(id).unwrap().challenge);
        r.reserve_probe(id, 10, 1).unwrap();
        assert!(matches!(
            r.reserve_probe(id, 10, 2),
            Err(Error::Invalid("REBIND_PROBE_LIMIT"))
        ));
        let pending = r.pending(id).unwrap();
        assert_eq!((pending.attempts, pending.sent_bytes), (2, 20));
        assert_eq!(
            pending.candidate.expires_at,
            Config::default().candidate_ttl_ms
        );
        assert_eq!(pending.state, PathState::Challenged);
        // A repeat before the earlier deadline does not move either deadline or reset credit.
        r.observe(obs(c, 100), 4_999).unwrap();
        let pending = r.pending(id).unwrap();
        assert_eq!(pending.usable_until(), Config::default().challenge_ttl_ms);
        assert_eq!(pending.attempts, 2);
        assert!(matches!(
            r.observe(obs(c, 100), 5_000),
            Err(Error::Invalid("REBIND_CHALLENGE_EXPIRED"))
        ));
        assert!(matches!(
            r.reserve_probe(id, 1, 5_000),
            Err(Error::Invalid("REBIND_CHALLENGE_EXPIRED"))
        ));
    }

    #[test]
    fn a_reused_transport_id_or_changed_context_is_rejected() {
        let c = challenge(1, 0x22);
        let mut r = ready(c, 100);
        let mut collided = c;
        collided.remote_addr = addr(9_000);
        assert!(matches!(
            r.observe(obs(collided, 100), 0),
            Err(Error::Invalid("REBIND_ID_COLLISION"))
        ));
        let mut changed = c;
        changed.token = [0x99; 16];
        assert!(matches!(
            r.observe(obs(changed, 100), 0),
            Err(Error::Invalid("REBIND_CONTEXT_CONFLICT"))
        ));
        let pending = r.pending(c.transport).unwrap();
        assert_eq!(pending.candidate.remote_addr, c.remote_addr);
        // The caller's deadline is honoured but clamped to the local challenge bound.
        assert_eq!(
            pending.challenge.expires_at,
            Config::default().challenge_ttl_ms
        );
        assert_eq!(r.candidate_count(), 1);
    }

    #[test]
    fn capacity_is_enforced_globally_and_per_peer() {
        let mut r = Rebindings::new(Config {
            max_candidates: 3,
            max_per_peer: 2,
            max_peers: 4,
            ..Config::default()
        })
        .unwrap();
        r.observe(obs(challenge(1, 0x22), 100), 0).unwrap();
        r.observe(obs(challenge(2, 0x22), 100), 0).unwrap();
        assert!(matches!(
            r.observe(obs(challenge(3, 0x22), 100), 0),
            Err(Error::Invalid("REBIND_PEER_CAPACITY"))
        ));
        r.observe(obs(challenge(4, 0x23), 100), 0).unwrap();
        assert!(matches!(
            r.observe(obs(challenge(5, 0x24), 100), 0),
            Err(Error::Invalid("REBIND_CAPACITY"))
        ));
        assert_eq!((r.candidate_count(), r.peer_count()), (3, 2));
        // Expiry frees both tables again and leaves nothing behind.
        assert_eq!(r.expire(30_000), 3);
        assert_eq!((r.candidate_count(), r.peer_count()), (0, 0));
        r.observe(obs(challenge(6, 0x24), 100), 30_001).unwrap();
        assert_eq!(r.candidate_count(), 1);
    }

    #[test]
    fn peer_table_is_bounded_and_keeps_committed_selections() {
        let mut r = Rebindings::new(Config {
            max_peers: 2,
            ..Config::default()
        })
        .unwrap();
        let a = challenge(1, 0x22);
        r.observe(obs(a, 1_000), 0).unwrap();
        r.reserve_probe(a.transport, 100, 0).unwrap();
        r.commit(&a, 0).unwrap();
        r.observe(obs(challenge(2, 0x23), 1_000), 0).unwrap();
        assert_eq!(r.peer_count(), 2);
        // A committed peer is never evicted, so a third peer is refused while the table is full.
        assert!(matches!(
            r.observe(obs(challenge(3, 0x24), 1_000), 0),
            Err(Error::Invalid("REBIND_PEER_CAPACITY"))
        ));
        // The pending peer expires away; the committed one keeps its selection and watermark.
        r.expire(600_000);
        assert_eq!(r.peer_count(), 1);
        let kept = r.current([0x11; 32], [0x22; 32], 2).unwrap();
        assert!(kept.active);
        r.observe(obs(challenge(3, 0x24), 1_000), 600_001).unwrap();
        assert_eq!(r.peer_count(), 2);
    }

    #[test]
    fn timeouts_clear_candidates_and_pending_state() {
        let c = challenge(1, 0x22);
        let mut r = ready(c, 1_000);
        r.reserve_probe(c.transport, 10, 0).unwrap();
        assert_eq!(r.pending(c.transport).unwrap().state, PathState::Challenged);
        // The challenge deadline is shorter than the candidate deadline.
        assert!(matches!(
            r.reserve_probe(c.transport, 10, 5_000),
            Err(Error::Invalid("REBIND_CHALLENGE_EXPIRED"))
        ));
        assert!(matches!(
            r.commit(&c, 5_000),
            Err(Error::Invalid("REBIND_CHALLENGE_EXPIRED"))
        ));
        // Pending usability ends at the challenge deadline, not the longer candidate deadline.
        assert_eq!(r.expire(5_000), 1);
        assert_eq!(r.expire(30_000), 0);
        assert!(matches!(
            r.pending(c.transport),
            Err(Error::Invalid("UNKNOWN_CANDIDATE"))
        ));
        assert!(matches!(
            r.commit(&c, 30_000),
            Err(Error::Invalid("UNKNOWN_CANDIDATE"))
        ));
    }

    #[test]
    fn pending_is_unusable_after_the_earlier_deadline() {
        let mut c = challenge(1, 0x22);
        // The caller's earlier challenge deadline wins over the local candidate TTL.
        c.expires_at = 1_234;
        let mut r = ready(c, 1_000);
        r.reserve_probe(c.transport, 10, 0).unwrap();
        let pending = r.pending(c.transport).unwrap();
        assert_eq!(pending.usable_until(), 1_234);
        assert_eq!(pending.challenge.expires_at, 1_234);
        assert_eq!(
            pending.candidate.expires_at,
            Config::default().candidate_ttl_ms
        );
        // Every time-aware entry point agrees before the reaper runs.
        assert!(matches!(
            r.reserve_probe(c.transport, 10, 1_234),
            Err(Error::Invalid("REBIND_CHALLENGE_EXPIRED"))
        ));
        assert!(matches!(
            r.validate(&c, 1_234),
            Err(Error::Invalid("REBIND_CHALLENGE_EXPIRED"))
        ));
        assert!(matches!(
            r.commit(&c, 1_234),
            Err(Error::Invalid("REBIND_CHALLENGE_EXPIRED"))
        ));
        assert!(
            r.by_tuple_at(
                c.network,
                c.peer,
                c.socket,
                c.local_addr,
                c.remote_addr,
                1_234,
            )
            .is_none()
        );
        // The compatibility lookup has no clock and still returns the stored record.
        assert!(
            r.by_tuple(c.network, c.peer, c.socket, c.local_addr, c.remote_addr,)
                .is_some()
        );
        assert_eq!(r.expire(1_234), 1);
        assert!(
            r.by_tuple(c.network, c.peer, c.socket, c.local_addr, c.remote_addr,)
                .is_none()
        );
        // A fresh observation after the deadline is admitted again, with a fresh budget.
        let mut fresh = c;
        fresh.expires_at = 10_000;
        assert!(!r.observe(obs(fresh, 1_000), 1_234).unwrap().existing);
    }

    #[test]
    fn every_challenged_field_is_bound_on_commit() {
        let mutators: [fn(&mut PathChallenge); 14] = [
            |c| c.id = [0x99; 16],
            |c| c.candidate_id = 7,
            |c| c.transport = 999,
            |c| c.generation = 9,
            |c| c.network = [0x99; 32],
            |c| c.peer = [0x99; 32],
            |c| c.path = [0x99; 16],
            |c| c.path_generation = 2,
            |c| c.label = 42,
            |c| c.hop_epoch = [0x99; 16],
            |c| c.socket = 3,
            |c| c.local_addr = addr(1),
            |c| c.remote_addr = addr(2),
            |c| c.token = [0x99; 16],
        ];
        let c = challenge(1, 0x22);
        for mutate in mutators {
            let mut r = ready(c, 1_000);
            r.reserve_probe(c.transport, 10, 0).unwrap();
            let mut ack = c;
            mutate(&mut ack);
            assert!(r.validate(&ack, 0).is_err(), "validate accepted {ack:?}");
            assert!(r.commit(&ack, 0).is_err(), "commit accepted {ack:?}");
            assert!(r.current([0x11; 32], [0x22; 32], 2).is_none());
        }
        // A local deadline difference is not part of the challenged context.
        let mut r = ready(c, 1_000);
        r.reserve_probe(c.transport, 10, 0).unwrap();
        let mut ack = c;
        ack.expires_at = 1;
        r.validate(&ack, 0).unwrap();
    }

    #[test]
    fn commit_requires_a_sent_challenge_and_one_candidate_per_generation() {
        let a = challenge(1, 0x22);
        let mut b = challenge(2, 0x22);
        b.generation = a.generation;
        let mut r = Rebindings::new(Config::default()).unwrap();
        r.observe(obs(a, 1_000), 0).unwrap();
        r.observe(obs(b, 1_000), 0).unwrap();
        assert!(matches!(
            r.validate(&a, 0),
            Err(Error::Invalid("REBIND_NO_CHALLENGE"))
        ));
        assert!(matches!(
            r.commit(&a, 0),
            Err(Error::Invalid("REBIND_NO_CHALLENGE"))
        ));
        r.reserve_probe(a.transport, 10, 0).unwrap();
        r.reserve_probe(b.transport, 10, 0).unwrap();
        r.validate(&a, 0).unwrap();
        let committed = r.commit(&a, 0).unwrap();
        assert_eq!(committed.previous, None);
        let current = r.current([0x11; 32], [0x22; 32], 2).unwrap();
        assert_eq!(current.transport, a.transport);
        assert!(current.active);
        assert_eq!(current.generation, a.generation);
        assert_eq!(r.pending(a.transport).unwrap().state, PathState::Active);
        // The losing candidate cannot claim the same generation afterwards.
        assert!(matches!(
            r.commit(&b, 0),
            Err(Error::Invalid("REBIND_STALE_GENERATION"))
        ));
        assert!(matches!(
            r.reserve_probe(a.transport, 1, 0),
            Err(Error::Invalid("REBIND_ALREADY_ACTIVE"))
        ));
    }

    #[test]
    fn cooldown_blocks_a_new_probe_and_old_generations_stay_dead() {
        let a = challenge(1, 0x22);
        let mut b = challenge(2, 0x22);
        b.generation = 10;
        let mut r = Rebindings::new(Config {
            cooldown_ms: 1_000,
            ..Config::default()
        })
        .unwrap();
        r.observe(obs(a, 1_000), 0).unwrap();
        r.reserve_probe(a.transport, 10, 0).unwrap();
        r.commit(&a, 0).unwrap();
        r.observe(obs(b, 1_000), 100).unwrap();
        // A fresh tuple cannot start probing during the cooldown, so a flap needs real bytes and
        // a new attempt after the cooldown rather than one packet per direction.
        assert!(matches!(
            r.reserve_probe(b.transport, 10, 500),
            Err(Error::Invalid("REBIND_COOLDOWN"))
        ));
        assert_eq!(r.pending(b.transport).unwrap().attempts, 0);
        assert_eq!(
            r.current([0x11; 32], [0x22; 32], 2).unwrap().transport,
            a.transport
        );
        r.reserve_probe(b.transport, 10, 1_000).unwrap();
        let switched = r.commit(&b, 1_000).unwrap();
        assert_eq!(switched.previous, Some(a.transport));
        assert_eq!(switched.generation, 10);
        assert_eq!(r.pending(a.transport).unwrap().state, PathState::Challenged);
        // Replaying the retired transport's reply cannot come back.
        assert!(matches!(
            r.commit(&a, 2_000),
            Err(Error::Invalid("REBIND_STALE_GENERATION"))
        ));
    }

    #[test]
    fn invalidation_drops_pending_state_but_keeps_the_generation_watermark() {
        let mut r = Rebindings::new(Config::default()).unwrap();
        let a = challenge(1, 0x22);
        r.observe(obs(a, 1_000), 0).unwrap();
        r.reserve_probe(a.transport, 10, 0).unwrap();
        r.commit(&a, 0).unwrap();
        assert_eq!(r.invalidate_peer([0x11; 32], [0x22; 32]), 1);
        assert!(!r.current([0x11; 32], [0x22; 32], 2).unwrap().active);
        let mut stale = challenge(2, 0x22);
        stale.generation = 1;
        r.observe(obs(stale, 1_000), 1).unwrap();
        r.reserve_probe(stale.transport, 10, 1).unwrap();
        assert!(matches!(
            r.commit(&stale, 1),
            Err(Error::Invalid("REBIND_STALE_GENERATION"))
        ));
        let mut newer = challenge(3, 0x22);
        newer.generation = 9;
        r.observe(obs(newer, 1_000), 2).unwrap();
        r.reserve_probe(newer.transport, 10, 2).unwrap();
        assert_eq!(r.commit(&newer, 2).unwrap().previous, None);
        // A retired Hop epoch removes every candidate bound to it.
        r.observe(obs(challenge(4, 0x25), 1_000), 3).unwrap();
        assert_eq!(r.invalidate_epoch([0x44; 16]), 3);
        assert_eq!(r.candidate_count(), 0);
    }

    #[test]
    fn scope_and_context_prechecks_fail_closed() {
        let c = challenge(1, 0x22);
        let mut r = Rebindings::new(Config::default()).unwrap();
        let mut wide = obs(c, 100);
        wide.scope = NetScope::ControlledPublic;
        assert!(matches!(
            r.observe(wide, 0),
            Err(Error::Invalid("PUBLIC_TEST_GATE_CLOSED"))
        ));
        assert!(matches!(
            r.observe(obs(c, 0), 0),
            Err(Error::Invalid("REBIND_NO_BYTES"))
        ));
        let mutators: [fn(&mut PathChallenge); 10] = [
            |c| c.transport = 0,
            |c| c.generation = 0,
            |c| c.network = [0; 32],
            |c| c.peer = [0; 32],
            |c| c.path = [0; 16],
            |c| c.path_generation = 0,
            |c| c.label = 0,
            |c| c.id = [0; 16],
            |c| c.token = [0; 16],
            |c| c.expires_at = 0,
        ];
        for mutate in mutators {
            let mut bad = c;
            mutate(&mut bad);
            assert!(matches!(
                r.observe(obs(bad, 100), 0),
                Err(Error::Invalid("BAD_REBIND_CONTEXT"))
            ));
        }
        for config in [
            Config {
                max_candidates: 0,
                ..Config::default()
            },
            Config {
                max_per_peer: 0,
                ..Config::default()
            },
            Config {
                max_per_peer: 200,
                ..Config::default()
            },
            Config {
                max_peers: 0,
                ..Config::default()
            },
            Config {
                max_probes: 0,
                ..Config::default()
            },
            Config {
                challenge_ttl_ms: 60_000,
                ..Config::default()
            },
            Config {
                candidate_ttl_ms: 0,
                ..Config::default()
            },
            Config {
                cooldown_ms: 5_000,
                ..Config::default()
            },
        ] {
            assert!(matches!(
                Rebindings::new(config),
                Err(Error::Invalid("BAD_REBIND_CONFIG"))
            ));
        }
        assert_eq!(r.candidate_count(), 0);
    }

    #[test]
    fn one_hundred_and_twenty_eight_workers_commit_at_most_one_generation() {
        let c = challenge(1, 0x22);
        let mut rebindings = Rebindings::new(Config::default()).unwrap();
        let id = rebindings.observe(obs(c, 4_096), 0).unwrap().transport;
        rebindings.reserve_probe(id, 10, 0).unwrap();
        let shared = Arc::new(Mutex::new(rebindings));
        let accepted = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..128)
                .map(|_| {
                    let shared = Arc::clone(&shared);
                    scope.spawn(move || shared.lock().unwrap().commit(&c, 1).is_ok())
                })
                .collect();
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .filter(|accepted| *accepted)
                .count()
        });
        assert_eq!(accepted, 1);
        let guard = shared.lock().unwrap();
        let current = guard.current([0x11; 32], [0x22; 32], 2).unwrap();
        assert_eq!(current.transport, id);
        assert!(current.active);
        assert_eq!(current.generation, c.generation);
        assert_eq!(guard.pending(id).unwrap().state, PathState::Active);
    }

    #[test]
    fn dual_stack_sockets_commit_the_same_generation_independently() {
        let a = challenge(1, 0x22);
        let (b, b_obs) = challenge_v6(1, 0x22, 2);
        assert_eq!(a.generation, b.generation);
        assert_ne!(a.socket, b.socket);
        assert_ne!(a.transport, b.transport);
        let mut r = Rebindings::new(Config::default()).unwrap();
        r.observe(obs(a, 1_000), 0).unwrap();
        r.observe(b_obs, 0).unwrap();
        r.reserve_probe(a.transport, 10, 0).unwrap();
        r.reserve_probe(b.transport, 10, 0).unwrap();
        // One generation, two sockets: each socket commits once and neither replaces the other.
        assert_eq!(r.commit(&a, 0).unwrap().previous, None);
        assert_eq!(r.commit(&b, 0).unwrap().previous, None);
        let v4 = r.current([0x11; 32], [0x22; 32], a.socket).unwrap();
        let v6 = r.current([0x11; 32], [0x22; 32], b.socket).unwrap();
        assert_eq!((v4.transport, v4.active), (a.transport, true));
        assert_eq!((v6.transport, v6.active), (b.transport, true));
        assert_eq!(r.selections([0x11; 32], [0x22; 32]).count(), 2);
        assert_eq!(r.peer_count(), 1);
        // A repeat on either socket is already stale for that socket's watermark.
        assert!(matches!(
            r.commit(&a, 1_000),
            Err(Error::Invalid("REBIND_STALE_GENERATION"))
        ));
        assert!(matches!(
            r.commit(&b, 1_000),
            Err(Error::Invalid("REBIND_STALE_GENERATION"))
        ));
    }

    #[test]
    fn one_socket_commits_at_most_one_of_one_hundred_and_twenty_eight_racers() {
        let c = challenge(1, 0x22);
        let mut r = Rebindings::new(Config::default()).unwrap();
        let id = r.observe(obs(c, 4_096), 0).unwrap().transport;
        r.reserve_probe(id, 10, 0).unwrap();
        let shared = Arc::new(Mutex::new(r));
        let accepted = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..128)
                .map(|_| {
                    let shared = Arc::clone(&shared);
                    scope.spawn(move || shared.lock().unwrap().commit(&c, 1).is_ok())
                })
                .collect();
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .filter(|accepted| *accepted)
                .count()
        });
        assert_eq!(accepted, 1);
        let guard = shared.lock().unwrap();
        assert_eq!(guard.seat_count(), 1);
        assert!(
            guard
                .current([0x11; 32], [0x22; 32], c.socket)
                .unwrap()
                .active
        );
    }

    #[test]
    fn retired_epoch_clears_an_active_selection_after_its_candidate_expired() {
        let a = challenge(1, 0x22);
        let mut r = Rebindings::new(Config::default()).unwrap();
        r.observe(obs(a, 1_000), 0).unwrap();
        r.reserve_probe(a.transport, 10, 0).unwrap();
        r.commit(&a, 0).unwrap();
        // The pending candidate is reaped, so the epoch can no longer be found through it.
        assert_eq!(r.expire(30_000), 1);
        assert_eq!(r.candidate_count(), 0);
        assert!(matches!(
            r.pending(a.transport),
            Err(Error::Invalid("UNKNOWN_CANDIDATE"))
        ));
        assert_eq!(r.invalidate_epoch([0x44; 16]), 0);
        let current = r.current([0x11; 32], [0x22; 32], a.socket).unwrap();
        assert!(!current.active);
        assert_eq!(r.selections([0x11; 32], [0x22; 32]).count(), 1);
        // The generation watermark survives the epoch retirement, so the old reply stays dead.
        let mut replay = challenge(2, 0x22);
        replay.generation = a.generation;
        r.observe(obs(replay, 1_000), 30_001).unwrap();
        r.reserve_probe(replay.transport, 10, 30_001).unwrap();
        assert!(matches!(
            r.commit(&replay, 30_001),
            Err(Error::Invalid("REBIND_STALE_GENERATION"))
        ));
    }

    #[test]
    fn ancillary_selection_table_is_bounded_per_peer_socket() {
        let mut r = Rebindings::new(Config {
            max_peers: 1,
            ..Config::default()
        })
        .unwrap();
        let first = challenge_on(1, 0x22, 2);
        let second = challenge_on(2, 0x22, 3);
        let third = challenge_on(3, 0x22, 4);
        for c in [first, second, third] {
            r.observe(obs(c, 1_000), 0).unwrap();
            r.reserve_probe(c.transport, 10, 0).unwrap();
        }
        r.commit(&first, 0).unwrap();
        r.commit(&second, 0).unwrap();
        // max_peers = 1 allows exactly two local socket records for the single peer.
        assert_eq!(r.seat_count(), 2);
        assert!(matches!(
            r.commit(&third, 0),
            Err(Error::Invalid("REBIND_PEER_SEAT_CAPACITY"))
        ));
        assert_eq!(r.seat_count(), 2);
        assert!(r.current([0x11; 32], [0x22; 32], 4).is_none());
    }

    #[test]
    fn one_peer_cannot_consume_every_socket_record_of_the_table() {
        let mut r = Rebindings::new(Config {
            max_peers: 2,
            ..Config::default()
        })
        .unwrap();
        let mut challenges = Vec::new();
        for (seed, socket) in [(1u8, 2u32), (2, 3), (3, 4), (4, 5)] {
            let c = challenge_on(seed, 0x22, socket);
            r.observe(obs(c, 1_000), 0).unwrap();
            r.reserve_probe(c.transport, 10, 0).unwrap();
            challenges.push(c);
        }
        r.commit(&challenges[0], 0).unwrap();
        r.commit(&challenges[1], 0).unwrap();
        // Two peers would fit four seats globally, but one peer is capped at two sockets.
        assert_eq!(r.max_seats(), 4);
        assert!(matches!(
            r.commit(&challenges[2], 0),
            Err(Error::Invalid("REBIND_PEER_SEAT_CAPACITY"))
        ));
        assert_eq!(r.seat_count(), 2);
        // Another peer still gets its own seat, so the global bound is not reserved by one peer.
        let other = challenge_on(5, 0x23, 6);
        r.observe(obs(other, 1_000), 0).unwrap();
        r.reserve_probe(other.transport, 10, 0).unwrap();
        r.commit(&other, 0).unwrap();
        assert_eq!(r.seat_count(), 3);
        assert_eq!(r.peer_count(), 2);
    }

    #[test]
    fn forgotten_peer_frees_the_bounded_tables_only_when_it_is_idle() {
        let mut r = Rebindings::new(Config {
            max_peers: 1,
            ..Config::default()
        })
        .unwrap();
        let a = challenge(1, 0x22);
        r.observe(obs(a, 1_000), 0).unwrap();
        // Pending candidate: never forgettable.
        assert!(matches!(
            r.forget_peer([0x11; 32], [0x22; 32]),
            Err(Error::Invalid("REBIND_PEER_STILL_LIVE"))
        ));
        r.reserve_probe(a.transport, 10, 0).unwrap();
        r.commit(&a, 0).unwrap();
        // Active selection: never forgettable.
        assert!(matches!(
            r.forget_peer([0x11; 32], [0x22; 32]),
            Err(Error::Invalid("REBIND_PEER_STILL_LIVE"))
        ));
        assert_eq!(r.invalidate_peer([0x11; 32], [0x22; 32]), 1);
        // The caller revoked the old authenticated context, so only metadata is left.
        assert_eq!(r.forget_peer([0x11; 32], [0x22; 32]).unwrap(), 1);
        assert_eq!((r.seat_count(), r.peer_count()), (0, 0));
        // The old ACK can no longer validate: its candidate and token are gone.
        assert!(matches!(
            r.commit(&a, 1_000),
            Err(Error::Invalid("UNKNOWN_CANDIDATE"))
        ));
        assert!(matches!(
            r.validate(&a, 1_000),
            Err(Error::Invalid("UNKNOWN_CANDIDATE"))
        ));
        // New admission fits again, and the forgotten peer may reuse its old generation because
        // the watermark is gone; only a fresh id/token pair is required.
        let mut fresh = challenge(3, 0x22);
        fresh.generation = a.generation;
        let admitted = r.observe(obs(fresh, 1_000), 2_000).unwrap();
        assert!(!admitted.existing);
        assert_eq!(admitted.transport, fresh.transport);
        // With max_peers = 1 the slot is now taken again, so a second peer is refused.
        let b = challenge(2, 0x23);
        assert!(matches!(
            r.observe(obs(b, 1_000), 2_000),
            Err(Error::Invalid("REBIND_PEER_CAPACITY"))
        ));
        assert_eq!(r.peer_count(), 1);
    }

    #[test]
    fn scope_rejects_addresses_it_does_not_own() {
        let c = challenge(1, 0x22);
        let mut r = Rebindings::new(Config::default()).unwrap();
        // LoopbackLab only accepts loopback tuples.
        let mut global4 = c;
        global4.remote_addr = SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
            9_000,
        );
        assert!(matches!(
            r.observe(obs(global4, 100), 0),
            Err(Error::Invalid("REBIND_SCOPE_ADDRESS"))
        ));
        // An untrusted observed_external_addr is never a send target and is not scope-checked.
        let mut mapped = obs(c, 100);
        mapped.observed_external_addr = Some(SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
            9_000,
        ));
        r.observe(mapped, 0).unwrap();
        assert_eq!(r.candidate_count(), 1);
        // IsolatedLab accepts private/ULA but still rejects a global address.
        let mut isolated = Rebindings::new(Config::default()).unwrap();
        let mut private4 = obs(c, 100);
        private4.scope = NetScope::IsolatedLab;
        private4.challenge.remote_addr = SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
            9_001,
        );
        isolated.observe(private4, 0).unwrap();
        let mut ula6 = challenge_v6(2, 0x22, 3);
        ula6.1.scope = NetScope::IsolatedLab;
        ula6.0.remote_addr = SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
            9_002,
        );
        ula6.1.challenge = ula6.0;
        isolated.observe(ula6.1, 0).unwrap();
        assert_eq!(isolated.candidate_count(), 2);
        let mut global6 = challenge_v6(3, 0x22, 4);
        global6.1.scope = NetScope::IsolatedLab;
        global6.0.remote_addr = SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            9_003,
        );
        global6.1.challenge = global6.0;
        assert!(matches!(
            isolated.observe(global6.1, 0),
            Err(Error::Invalid("REBIND_SCOPE_ADDRESS"))
        ));
    }

    #[test]
    fn tuple_lookup_returns_the_stored_candidate_without_resetting_it() {
        let c = challenge(1, 0x22);
        let mut r = ready(c, 44);
        r.reserve_probe(c.transport, 20, 0).unwrap();
        let found = r
            .by_tuple(
                [0x11; 32],
                [0x22; 32],
                c.socket,
                c.local_addr,
                c.remote_addr,
            )
            .unwrap();
        assert_eq!(found.challenge, r.pending(c.transport).unwrap().challenge);
        assert_eq!((found.sent_bytes, found.attempts), (20, 1));
        // A repeated observation still only adds credit; deadline and token are not rewritten.
        r.observe(obs(c, 100), 10).unwrap();
        let again = r
            .by_tuple(
                [0x11; 32],
                [0x22; 32],
                c.socket,
                c.local_addr,
                c.remote_addr,
            )
            .unwrap();
        assert_eq!(again.received_bytes, 144);
        assert_eq!(again.sent_bytes, 20);
        assert_eq!(again.challenge, found.challenge);
        assert!(
            r.by_tuple([0x11; 32], [0x22; 32], c.socket, c.local_addr, addr(1))
                .is_none()
        );
    }

    #[test]
    fn zero_and_contradictory_tuple_fields_are_rejected() {
        let c = challenge(1, 0x22);
        let mut r = Rebindings::new(Config::default()).unwrap();
        let mut zero_candidate = c;
        zero_candidate.candidate_id = 0;
        assert!(matches!(
            r.observe(obs(zero_candidate, 100), 0),
            Err(Error::Invalid("BAD_REBIND_TUPLE"))
        ));
        let mut zero_local = c;
        zero_local.local_addr = addr(0);
        assert!(matches!(
            r.observe(obs(zero_local, 100), 0),
            Err(Error::Invalid("BAD_REBIND_TUPLE"))
        ));
        let mut zero_remote = c;
        zero_remote.remote_addr = addr(0);
        assert!(matches!(
            r.observe(obs(zero_remote, 100), 0),
            Err(Error::Invalid("BAD_REBIND_TUPLE"))
        ));
        // An IPv4 tuple declared as Udp6 (or the reverse) is refused rather than guessed.
        let mut mismatch = obs(c, 100);
        mismatch.kind = TransportKind::Udp6;
        assert!(matches!(
            r.observe(mismatch, 0),
            Err(Error::Invalid("BAD_REBIND_TUPLE"))
        ));
        // Lab mode explicitly requires a UDP transport, even with matching address families.
        for kind in [TransportKind::Tcp4, TransportKind::Tcp6] {
            let mut tcp = obs(c, 100);
            tcp.kind = kind;
            assert!(matches!(
                r.observe(tcp, 0),
                Err(Error::Invalid("BAD_REBIND_TUPLE"))
            ));
        }
        let observation = obs(c, 100);
        let stored = {
            r.observe(observation, 0).unwrap();
            r.pending(observation.challenge.transport)
                .unwrap()
                .candidate
        };
        for kind in [TransportKind::Tcp4, TransportKind::Tcp6] {
            let mut tcp = stored;
            tcp.transport = kind;
            assert!(matches!(
                check_permission(None, &tcp),
                Err(Error::Invalid("BAD_REBIND_TUPLE"))
            ));
        }
        r.candidates.clear();
        let (v6, mut v6_obs) = challenge_v6(1, 0x22, 2);
        v6_obs.kind = TransportKind::Udp4;
        assert!(matches!(
            r.observe(v6_obs, 0),
            Err(Error::Invalid("BAD_REBIND_TUPLE"))
        ));
        assert_eq!(r.candidate_count(), 0);
        // The consistent records are still accepted; the IPv6 one keeps its own family.
        r.observe(obs(c, 100), 0).unwrap();
        v6_obs.kind = TransportKind::Udp6;
        r.observe(v6_obs, 0).unwrap();
        assert_eq!(r.candidate_count(), 2);
        assert_eq!(r.pending(v6.transport).unwrap().candidate.socket, v6.socket);
    }
}
