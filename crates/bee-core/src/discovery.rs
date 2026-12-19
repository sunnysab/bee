//! Bounded endpoint hints and the local dial candidate directory.
//!
//! A hint is only a *pending probe address*: it never grants identity, reachability,
//! a Hop key, a Session, or a validated Link. Identity comes from `membership`, and
//! every successful probe still has to pass the existing Cookie/Noise/READY gates.
#[cfg(test)]
use crate::RpcFailure;
use crate::membership::Members;
use crate::native::{NativePermit, Protocol};
use crate::transport::TransportKind;
use crate::{Error, HintError, NodeId, Result, SequenceError};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Longest hint validity the ADR allows.
const TTL_MAX: u64 = 30;
/// At most 128 candidate peers with at most 4 hints each.
const MAX_PEERS: usize = 128;
const MAX_HINTS: usize = 4;
/// Normally at most 3 automatic attempts per tuple in a locally timed round.
const HINT_ATTEMPTS: u8 = 3;
const ROUND_MS: u64 = 24_000;
const BACKOFF_MS: [u64; 5] = [2_000, 4_000, 8_000, 16_000, 30_000];
const PEER_ATTEMPTS: u8 = MAX_HINTS as u8 * HINT_ATTEMPTS;
/// At least 2000 ms between two automatic attempts towards the same peer.
const PEER_COOLDOWN: u64 = 2_000;
/// At most 8 automatic attempts per 1000 ms across all peers.
const RATE_BURST: usize = 8;
const RATE_WINDOW: u64 = 1_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointHint {
    pub address: SocketAddr,
    pub transport: TransportKind,
    pub priority: u16,
}

impl EndpointHint {
    fn family(&self) -> u8 {
        if self.address.is_ipv6() { 6 } else { 4 }
    }

    fn transport_code(&self) -> u8 {
        match self.transport {
            TransportKind::Udp4 | TransportKind::Udp6 => 1,
            TransportKind::Tcp4 | TransportKind::Tcp6 => 2,
        }
    }

    fn protocol(&self) -> Protocol {
        match self.transport {
            TransportKind::Udp4 | TransportKind::Udp6 => Protocol::Udp,
            TransportKind::Tcp4 | TransportKind::Tcp6 => Protocol::Tcp,
        }
    }

    fn check_native_peer(&self, permit: &NativePermit, peer: NodeId) -> Result<()> {
        if permit.discovery_peers() && self.transport == TransportKind::Udp4 {
            permit.check_discovery_peer(self.protocol(), peer, self.address)
        } else {
            permit.check_peer(self.protocol(), peer, self.address)
        }
    }

    /// Rejects anything that is not a unicast, family-consistent probe target.
    fn validate(&self) -> Result<()> {
        if self.address.port() == 0 {
            return Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "hint port",
            }));
        }
        if self.address.ip().is_unspecified() || self.address.ip().is_multicast() {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "hint address",
                reason: "unspecified, multicast or broadcast address",
            }));
        }
        match self.address.ip() {
            IpAddr::V4(ip) => {
                if ip.is_broadcast() {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "hint address",
                        reason: "unspecified, multicast or broadcast address",
                    }));
                }
                if !matches!(self.transport, TransportKind::Udp4 | TransportKind::Tcp4) {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "hint transport",
                        reason: "address family mismatch",
                    }));
                }
            }
            IpAddr::V6(ip) => {
                // A mapped alias would let a v4 address be checked as v6 and slip past
                // the family-specific target rules.
                if ip.to_ipv4_mapped().is_some() {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "hint address",
                        reason: "IPv4-mapped IPv6 address",
                    }));
                }
                if !matches!(self.transport, TransportKind::Udp6 | TransportKind::Tcp6) {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "hint transport",
                        reason: "address family mismatch",
                    }));
                }
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; 22]> {
        self.validate()?;
        let mut out = [0u8; 22];
        out[0] = self.family();
        out[1] = self.transport_code();
        out[2..4].copy_from_slice(&self.address.port().to_be_bytes());
        out[20..22].copy_from_slice(&self.priority.to_be_bytes());
        match self.address.ip() {
            // The leading 12 bytes of an IPv4 entry stay zero.
            IpAddr::V4(ip) => out[16..20].copy_from_slice(&ip.octets()),
            IpAddr::V6(ip) => out[4..20].copy_from_slice(&ip.octets()),
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 22 {
            return Err(crate::DecodeError::length("endpoint hint", 22, bytes.len()).into());
        }
        let transport = match (bytes[0], bytes[1]) {
            (4, 1) => TransportKind::Udp4,
            (4, 2) => TransportKind::Tcp4,
            (6, 1) => TransportKind::Udp6,
            (6, 2) => TransportKind::Tcp6,
            (4 | 6, _) => {
                return Err(Error::Decode(crate::DecodeError::InvalidValue {
                    field: "hint transport",
                    reason: "unknown transport",
                }));
            }
            _ => {
                return Err(Error::Decode(crate::DecodeError::InvalidValue {
                    field: "hint address family",
                    reason: "unknown address family",
                }));
            }
        };
        let port = u16::from_be_bytes([bytes[2], bytes[3]]);
        let ip = match transport {
            TransportKind::Udp4 | TransportKind::Tcp4 => {
                if bytes[4..16].iter().any(|byte| *byte != 0) {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "hint address padding",
                        reason: "padding must be zero",
                    }));
                }
                IpAddr::V4(Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]))
            }
            TransportKind::Udp6 | TransportKind::Tcp6 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&bytes[4..20]);
                IpAddr::V6(Ipv6Addr::from(octets))
            }
        };
        let hint = Self {
            address: SocketAddr::new(ip, port),
            transport,
            priority: u16::from_be_bytes([bytes[20], bytes[21]]),
        };
        hint.validate()?;
        Ok(hint)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HintUpdate {
    pub peer: NodeId,
    pub sequence: u64,
    pub expires: u64,
    pub hints: Vec<EndpointHint>,
}

struct Peer {
    sequence: u64,
    /// Signed expiry in wall-clock seconds; a replay must match it exactly.
    expires: u64,
    /// Remaining validity converted to a local monotonic-millisecond deadline
    /// (exclusive).
    deadline: u64,
    hints: Vec<EndpointHint>,
    /// At most twelve attempted tuples, including withdrawn hints, per local round.
    history: Vec<(SocketAddr, TransportKind, u8)>,
    used: u8,
    round_start: Option<u64>,
    round: usize,
    /// Monotonic time of the last automatic attempt, `None` if never attempted.
    last_attempt: Option<u64>,
}

impl Peer {
    fn backoff(&self) -> u64 {
        BACKOFF_MS[self.round.min(BACKOFF_MS.len() - 1)]
    }
}

/// Best pending dial target during one `next_attempt` scan.
struct Probe {
    count: u8,
    last_attempt: Option<u64>,
    alternate: bool,
    priority: u16,
    address: SocketAddr,
    peer: NodeId,
    hint: usize,
}

/// Automatic UDP attempt accounting for one peer, without exposing its hints.
#[derive(Clone, Copy, Debug)]
pub struct Attempted {
    /// When this local round began, monotonic ms.
    pub round_start: Option<u64>,
    /// The backoff round index.
    pub round: usize,
    /// Attempts in this local round, including repeated tuples.
    pub used: u8,
    /// Distinct tuples attempted in this local round, including withdrawn hints.
    pub history: usize,
    /// Monotonic time of the last automatic attempt.
    pub last_attempt: Option<u64>,
}

pub struct Directory {
    native: Option<NativePermit>,
    peers: BTreeMap<NodeId, Peer>,
    /// Monotonic clock floor in milliseconds, so a rollback cannot earn credit.
    clock: u64,
    /// Timestamps (monotonic ms) of the recent attempts inside the rate window.
    attempts: VecDeque<u64>,
}

impl Default for Directory {
    fn default() -> Self {
        Self::new()
    }
}

impl Directory {
    /// Directory without an allowlist: hints are bounded by the unicast address rules and the
    /// shared attempt rate, never by a fixed scope.
    pub fn new() -> Self {
        Self {
            native: None,
            peers: BTreeMap::new(),
            clock: 0,
            attempts: VecDeque::new(),
        }
    }

    /// Explicit capability-gated directory; this does not grant membership or reachability.
    pub fn new_native(permit: NativePermit) -> Result<Self> {
        permit.check()?;
        Ok(Self {
            native: Some(permit),
            peers: BTreeMap::new(),
            clock: 0,
            attempts: VecDeque::new(),
        })
    }

    fn check_native(&mut self) -> Result<()> {
        if let Some(permit) = &self.native
            && let Err(error) = permit.check()
        {
            self.peers.clear();
            self.attempts.clear();
            return Err(error);
        }
        Ok(())
    }

    /// All times here are local monotonic **milliseconds**; the signed `expires` stays
    /// UNIX seconds and is converted to a remaining monotonic deadline on arrival.
    /// `members` must hold `update.peer` as a *currently* valid member; a hint never
    /// creates membership, and an expired or revoked member cannot add hints.
    /// Returns `true` only when the stored version actually changed.
    pub fn update(
        &mut self,
        update: HintUpdate,
        members: &Members,
        wall: u64,
        now: u64,
    ) -> Result<bool> {
        self.check_native()?;
        let claims = members.get(&update.peer, wall, now)?;
        if let Some(permit) = &self.native
            && claims.network != permit.network_id()
        {
            return Err(Error::Hint(HintError::NetworkMismatch));
        }
        if update.sequence == 0 {
            return Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "sequence",
            }));
        }
        if update.expires <= wall {
            return Err(Error::Hint(HintError::Expired));
        }
        let remaining = update.expires - wall;
        if remaining > TTL_MAX {
            return Err(Error::Hint(HintError::TtlTooLong));
        }
        if update.hints.len() > MAX_HINTS {
            return Err(Error::Hint(HintError::TooMany));
        }
        let now = now.max(self.clock);
        self.clock = now;
        let mut hints: Vec<EndpointHint> = Vec::with_capacity(update.hints.len());
        for hint in update.hints {
            if let Some(permit) = &self.native
                && let Err(error) = hint.check_native_peer(permit, update.peer)
            {
                self.check_native()?;
                return Err(error);
            }
            hint.validate()?;
            if !hints
                .iter()
                .any(|known| known.address == hint.address && known.transport == hint.transport)
            {
                hints.push(hint);
            }
        }
        self.check_native()?;
        let deadline = now.saturating_add(remaining.saturating_mul(1000));
        if let Some(peer) = self.peers.get_mut(&update.peer) {
            match update.sequence.cmp(&peer.sequence) {
                Ordering::Less => return Err(Error::Sequence(SequenceError::StaleSequence)),
                Ordering::Equal => {
                    if peer.expires != update.expires || peer.hints != hints {
                        return Err(Error::Sequence(SequenceError::SequenceConflict));
                    }
                    // Idempotent replay: deadline and attempt credit stay untouched.
                    return Ok(false);
                }
                Ordering::Greater => {
                    // Freshness and ordering do not issue new local attempt credit.
                    peer.sequence = update.sequence;
                    peer.expires = update.expires;
                    peer.deadline = deadline;
                    peer.hints = hints;
                    return Ok(true);
                }
            }
        }
        if self.peers.len() >= MAX_PEERS {
            return Err(Error::Hint(HintError::DirectoryFull));
        }
        self.peers.insert(
            update.peer,
            Peer {
                sequence: update.sequence,
                expires: update.expires,
                deadline,
                hints,
                history: Vec::new(),
                used: 0,
                round_start: None,
                round: 0,
                last_attempt: None,
            },
        );
        Ok(true)
    }

    /// Next UDP probe target, honouring the per-hint, per-peer and global budgets.
    /// TCP hints are cached but never dialed from here.
    pub fn next_attempt(&mut self, now: u64) -> Option<(NodeId, SocketAddr)> {
        self.next_attempt_excluding(now, &BTreeSet::new())
    }

    /// Ready/pending peers consume no dial credit and cannot starve undiscovered peers.
    pub fn next_attempt_excluding(
        &mut self,
        now: u64,
        excluded: &BTreeSet<NodeId>,
    ) -> Option<(NodeId, SocketAddr)> {
        self.next_family_attempt(now, excluded, &BTreeSet::new())
    }

    /// 已建立的 UDP 地址不再消耗探测额度，其他地址仍可认证。
    pub fn next_family_attempt(
        &mut self,
        now: u64,
        excluded: &BTreeSet<NodeId>,
        validated: &BTreeSet<(NodeId, SocketAddr)>,
    ) -> Option<(NodeId, SocketAddr)> {
        self.next_family_attempt_with_alternate(now, excluded, validated, |_, _, _| false)
    }

    /// Prefer one alternate local binding after a tuple's first attempt, then prioritize wider
    /// remote coverage in the next two rounds. A fourth distinct local binding may earn one extra
    /// tuple attempt without changing peer or global limits. The owner reports only eligible,
    /// untried pairs via `has_alternate`.
    pub fn next_family_attempt_with_alternate(
        &mut self,
        now: u64,
        excluded: &BTreeSet<NodeId>,
        validated: &BTreeSet<(NodeId, SocketAddr)>,
        has_alternate: impl Fn(NodeId, SocketAddr, u8) -> bool,
    ) -> Option<(NodeId, SocketAddr)> {
        self.check_native().ok()?;
        let now = now.max(self.clock);
        self.clock = now;
        while let Some(front) = self.attempts.front() {
            if now.saturating_sub(*front) < RATE_WINDOW {
                break;
            }
            self.attempts.pop_front();
        }
        if self.attempts.len() >= RATE_BURST {
            return None;
        }
        let mut best: Option<Probe> = None;
        for (id, peer) in &mut self.peers {
            if now >= peer.deadline || excluded.contains(id) {
                continue;
            }
            if let Some(start) = peer.round_start {
                let ready = start
                    .saturating_add(ROUND_MS)
                    .saturating_add(peer.backoff());
                if now >= ready {
                    peer.history.clear();
                    peer.used = 0;
                    peer.round_start = None;
                    peer.round = peer.round.saturating_add(1);
                } else if now >= start.saturating_add(ROUND_MS) {
                    continue;
                }
            }
            if peer.used >= PEER_ATTEMPTS {
                continue;
            }
            if let Some(last) = peer.last_attempt
                && now < last.saturating_add(PEER_COOLDOWN)
            {
                continue;
            }
            for (index, hint) in peer.hints.iter().enumerate() {
                let count = peer
                    .history
                    .iter()
                    .find(|(address, transport, _)| {
                        *address == hint.address && *transport == hint.transport
                    })
                    .map_or(0, |(_, _, count)| *count);
                if validated.contains(&(*id, hint.address))
                    || !matches!(hint.transport, TransportKind::Udp4 | TransportKind::Udp6)
                    || self
                        .native
                        .as_ref()
                        .is_some_and(|permit| hint.check_native_peer(permit, *id).is_err())
                {
                    continue;
                }
                let alternate = match count {
                    1 if peer.round.is_multiple_of(3) => has_alternate(*id, hint.address, count),
                    HINT_ATTEMPTS => has_alternate(*id, hint.address, count),
                    _ => false,
                };
                if count >= HINT_ATTEMPTS && !alternate {
                    continue;
                }
                let alternate = count == 1 && alternate;
                let better = match &best {
                    Some(probe) => {
                        (
                            peer.last_attempt,
                            !alternate,
                            count,
                            hint.priority,
                            hint.address,
                            *id,
                        ) < (
                            probe.last_attempt,
                            !probe.alternate,
                            probe.count,
                            probe.priority,
                            probe.address,
                            probe.peer,
                        )
                    }
                    None => true,
                };
                if better {
                    best = Some(Probe {
                        count,
                        last_attempt: peer.last_attempt,
                        alternate,
                        priority: hint.priority,
                        address: hint.address,
                        peer: *id,
                        hint: index,
                    });
                }
            }
        }
        self.check_native().ok()?;
        let probe = best?;
        let peer = self
            .peers
            .get_mut(&probe.peer)
            .expect("peer iterated above");
        peer.last_attempt = Some(now);
        peer.round_start.get_or_insert(now);
        peer.used += 1;
        let hint = &peer.hints[probe.hint];
        if let Some((_, _, count)) = peer.history.iter_mut().find(|(address, transport, _)| {
            *address == hint.address && *transport == hint.transport
        }) {
            *count += 1;
        } else {
            peer.history.push((hint.address, hint.transport, 1));
        }
        self.attempts.push_back(now);
        Some((probe.peer, probe.address))
    }

    /// Effective signed hints only; callers must still check identity and IO budgets.
    pub fn current(&self, peer: &NodeId, now: u64) -> Option<(u64, &[EndpointHint])> {
        if self
            .native
            .as_ref()
            .is_some_and(|permit| permit.check().is_err())
        {
            return None;
        }
        self.peers
            .get(peer)
            .filter(|p| p.deadline > now.max(self.clock))
            .map(|p| (p.sequence, p.hints.as_slice()))
    }

    /// Automatic UDP attempt accounting for one peer, without exposing the hints.
    ///
    /// `round` is the backoff round index, `used` counts attempts in the current
    /// local round, and `history` counts distinct tuples attempted in that round.
    pub fn attempted(&self, peer: &NodeId) -> Option<Attempted> {
        self.peers.get(peer).map(|peer| Attempted {
            round_start: peer.round_start,
            round: peer.round,
            used: peer.used,
            history: peer.history.len(),
            last_attempt: peer.last_attempt,
        })
    }

    pub fn remove(&mut self, peer: &NodeId) {
        let _ = self.check_native();
        self.peers.remove(peer);
    }

    /// Drops entries whose remaining validity ran out; returns the dropped peers.
    /// The durable sequence/revocation floor lives in `membership`/`topology`, not here.
    pub fn expire(&mut self, now: u64) -> Vec<NodeId> {
        let cached: Vec<NodeId> = self.peers.keys().copied().collect();
        if self.check_native().is_err() {
            return cached;
        }
        let now = now.max(self.clock);
        self.clock = now;
        let dead: Vec<NodeId> = self
            .peers
            .iter()
            .filter(|(_, peer)| now >= peer.deadline)
            .map(|(id, _)| *id)
            .collect();
        for id in &dead {
            let peer = &self.peers[id];
            // Retain a bounded tombstone until local credit could legitimately renew.
            // Expiring or withdrawing a signed announcement cannot restart a round.
            let retain = peer.round_start.is_some_and(|start| {
                now < start
                    .saturating_add(ROUND_MS)
                    .saturating_add(peer.backoff())
            });
            if !retain {
                self.peers.remove(id);
            }
        }
        dead
    }

    /// Occupied slots as `(peers, hints)`.
    pub fn resources(&self) -> (usize, usize) {
        if self
            .native
            .as_ref()
            .is_some_and(|permit| permit.check().is_err())
        {
            return (0, 0);
        }
        (
            self.peers.len(),
            self.peers.values().map(|peer| peer.hints.len()).sum(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NetworkId;
    use crate::identity::{Identity, node_id};
    use crate::membership::{Ticket, TicketClaims};

    const NET: NetworkId = [3; 6];

    fn root() -> Identity {
        Identity::fixture([1; 32], [1; 32], [2; 32])
    }

    fn ticket(subject: [u8; 32]) -> Ticket {
        Ticket::sign(
            TicketClaims {
                network: NET,
                subject,
                revision: 1,
                not_before: 1000,
                expires: 1060,
                relay: true,
                data: true,
                revoked: false,
            },
            &root(),
        )
        .unwrap()
    }

    /// Members table holding exactly one valid member between wall 1000..1060.
    fn join(subject: [u8; 32]) -> (Members, NodeId) {
        let mut members = Members::new(NET, vec![root().public()]).unwrap();
        assert!(members.apply(ticket(subject), 1000, 0).unwrap());
        (members, node_id(&subject))
    }

    fn hint(address: &str, transport: TransportKind, priority: u16) -> EndpointHint {
        EndpointHint {
            address: address.parse().unwrap(),
            transport,
            priority,
        }
    }

    fn update(peer: NodeId, sequence: u64, hints: Vec<EndpointHint>) -> HintUpdate {
        HintUpdate {
            peer,
            sequence,
            expires: 1030,
            hints,
        }
    }

    #[test]
    fn validated_address_does_not_hide_other_ipv4_candidates() {
        let (members, peer) = join([9; 32]);
        let established = hint("127.0.0.1:9000", TransportKind::Udp4, 0);
        let alternate = hint("127.0.0.2:9000", TransportKind::Udp4, 1);
        let mut directory = Directory::new();
        directory
            .update(
                update(peer, 1, vec![established.clone(), alternate.clone()]),
                &members,
                1000,
                0,
            )
            .unwrap();
        assert_eq!(
            directory.next_family_attempt(
                0,
                &BTreeSet::new(),
                &BTreeSet::from([(peer, established.address)])
            ),
            Some((peer, alternate.address))
        );
    }

    #[test]
    fn alternate_bindings_require_individual_directory_attempts() {
        let (members, peer) = join([9; 32]);
        let target = hint("127.0.0.1:9000", TransportKind::Udp4, 0);
        let other = hint("[::1]:9000", TransportKind::Udp6, 1);
        let mut directory = Directory::new();
        directory
            .update(
                update(peer, 1, vec![target.clone(), other.clone()]),
                &members,
                1000,
                0,
            )
            .unwrap();
        let excluded = BTreeSet::new();
        let mut validated = BTreeSet::new();
        let has_alternate = |_, address, _| address == target.address;
        for (now, expected) in [
            (0, target.address),
            (2000, target.address),
            (4000, other.address),
        ] {
            assert_eq!(
                directory.next_family_attempt_with_alternate(
                    now,
                    &excluded,
                    &validated,
                    has_alternate
                ),
                Some((peer, expected))
            );
            assert_eq!(
                directory.next_family_attempt_with_alternate(
                    now + 1999,
                    &excluded,
                    &validated,
                    has_alternate
                ),
                None
            );
        }
        validated.insert((peer, other.address));
        assert_eq!(
            directory.next_family_attempt(6000, &excluded, &validated),
            Some((peer, target.address))
        );
        assert_eq!(
            directory.next_family_attempt(8000, &excluded, &validated),
            None
        );
        assert_eq!(
            directory.next_family_attempt_with_alternate(
                8000,
                &excluded,
                &validated,
                has_alternate
            ),
            Some((peer, target.address))
        );
        assert_eq!(
            directory.next_family_attempt_with_alternate(
                10_000,
                &excluded,
                &validated,
                has_alternate
            ),
            None
        );
        validated.clear();
        for (now, expected) in [(26_000, target.address), (28_000, other.address)] {
            assert_eq!(
                directory.next_family_attempt_with_alternate(
                    now,
                    &excluded,
                    &validated,
                    has_alternate
                ),
                Some((peer, expected)),
                "after backoff a different remote is tried before another local binding"
            );
        }
    }

    fn native_fixture() -> (NativePermit, Members, NodeId, u64) {
        native_fixture_with_role(false)
    }

    fn native_fixture_with_role(role: bool) -> (NativePermit, Members, NodeId, u64) {
        use crate::native::{Endpoint, Group, Host, HostBinding, Interface, Limits, Pins, Spec};
        use std::time::{SystemTime, UNIX_EPOCH};

        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let subject = Identity::fixture([9; 32], [1; 32], [2; 32]).public();
        let peer = node_id(&subject);
        let spec = Spec {
            network_id: NET,
            local_node_id: node_id(&root().public()),
            pins: Some(Pins {
                source: [1; 32],
                review: [2; 32],
                authorization: [3; 32],
            }),
            created_at: Some(wall),
            expires_at: Some(wall + 300),
            hosts: vec![
                HostBinding {
                    host: Host::from_static("local"),
                    public_key: root().public(),
                    group: Group::from_static("local"),
                },
                HostBinding {
                    host: Host::from_static("peer"),
                    public_key: subject,
                    group: Group::from_static("peer"),
                },
            ],
            interfaces: vec![Interface {
                name: "eth0".into(),
                index: 2,
                addresses: vec!["100.64.1.2".parse().unwrap()],
            }],
            allowed_endpoints: vec![
                Endpoint {
                    host: Host::from_static("peer"),
                    protocol: Protocol::Udp,
                    address: "100.64.1.3:9000".parse().unwrap(),
                },
                Endpoint {
                    host: Host::from_static("peer"),
                    protocol: Protocol::Udp,
                    address: "203.0.113.3:9000".parse().unwrap(),
                },
                Endpoint {
                    host: Host::from_static("peer"),
                    protocol: Protocol::Tcp,
                    address: "[2001:db8::3]:443".parse().unwrap(),
                },
                Endpoint {
                    host: Host::from_static("peer"),
                    protocol: Protocol::Udp,
                    address: "[2001:db8::3]:9000".parse().unwrap(),
                },
            ],
            listeners: vec![],
            limits: Limits {
                max_connections: 1,
                max_bytes_per_second: 10,
                control_objects_per_second: 2,
            },
            cleanup_id: Some([1; 16]),
            public_dht: false,
            discovery_peers: role,
            gateway_mapping: None,
        };
        let mut authority = spec.clone();
        authority.allowed_endpoints.push(Endpoint {
            host: Host::from_static("peer"),
            protocol: Protocol::Udp,
            address: "8.8.8.8:9000".parse().unwrap(),
        });
        let permit = NativePermit::authorize(spec, &authority).unwrap();
        let mut members = Members::new(NET, vec![root().public()]).unwrap();
        let mut claims = ticket(subject).claims;
        claims.not_before = wall;
        claims.expires = wall + 60;
        members
            .apply(Ticket::sign(claims, &root()).unwrap(), wall, 0)
            .unwrap();
        (permit, members, peer, wall)
    }

    fn native_update(peer: NodeId, wall: u64, hints: Vec<EndpointHint>) -> HintUpdate {
        HintUpdate {
            peer,
            sequence: 1,
            expires: wall + 30,
            hints,
        }
    }

    #[test]
    fn native_dynamic_hints_are_udp4_only_and_preserve_reservations() {
        let (permit, members, peer, wall) = native_fixture_with_role(true);
        let mut directory = Directory::new_native(permit).unwrap();
        let dynamic = hint("8.8.4.4:9000", TransportKind::Udp4, 0);
        assert!(
            directory
                .update(
                    native_update(peer, wall, vec![dynamic.clone()]),
                    &members,
                    wall,
                    0
                )
                .unwrap()
        );
        assert_eq!(directory.next_attempt(0), Some((peer, dynamic.address)));
        directory.remove(&peer);
        for target in [
            hint("8.8.8.8:9000", TransportKind::Udp4, 0),
            hint("8.8.4.4:9000", TransportKind::Tcp4, 0),
            hint("[2001:4860:4860::8888]:9000", TransportKind::Udp6, 0),
        ] {
            assert!(
                directory
                    .update(native_update(peer, wall, vec![target]), &members, wall, 0)
                    .is_err()
            );
        }
        assert!(
            dynamic
                .check_native_peer(directory.native.as_ref().unwrap(), [8; 32])
                .is_err()
        );
    }

    #[test]
    fn native_directory_requires_exact_member_endpoint_and_network() {
        let (permit, mut members, peer, wall) = native_fixture();
        let mut directory = Directory::new_native(permit.clone()).unwrap();
        let unknown = node_id(&[8; 32]);
        let mut claims = ticket([8; 32]).claims;
        claims.not_before = wall;
        claims.expires = wall + 60;
        members
            .apply(Ticket::sign(claims, &root()).unwrap(), wall, 0)
            .unwrap();
        for (id, address, transport, hidden_peer) in [
            (unknown, "100.64.1.3:9000", TransportKind::Udp4, true),
            (peer, "100.64.1.3:9000", TransportKind::Tcp4, false),
            (peer, "100.64.1.3:9001", TransportKind::Udp4, false),
            (peer, "100.64.1.4:9000", TransportKind::Udp4, false),
            (peer, "[2001:db8::3]:443", TransportKind::Udp6, false),
        ] {
            let result = directory.update(
                native_update(id, wall, vec![hint(address, transport, 0)]),
                &members,
                wall,
                0,
            );
            if hidden_peer {
                assert!(matches!(
                    result,
                    Err(Error::Rpc(RpcFailure::PermissionDenied))
                ));
            } else {
                assert!(matches!(
                    result,
                    Err(Error::Transport(
                        crate::TransportError::PolicyDatagramDenied
                    ))
                ));
            }
            assert_eq!(directory.resources(), (0, 0));
            assert!(directory.next_attempt(0).is_none());
        }
        assert!(matches!(
            directory.update(
                native_update(
                    [7; 32],
                    wall,
                    vec![hint("100.64.1.3:9000", TransportKind::Udp4, 0)]
                ),
                &members,
                wall,
                0
            ),
            Err(Error::Rpc(RpcFailure::NotAuthorized))
        ));
        assert!(
            directory
                .update(
                    native_update(
                        peer,
                        wall,
                        vec![
                            hint("100.64.1.3:9000", TransportKind::Udp4, 0),
                            hint("100.64.1.4:9000", TransportKind::Udp4, 0),
                        ]
                    ),
                    &members,
                    wall,
                    0
                )
                .is_err()
        );
        assert_eq!(directory.resources(), (0, 0));
        let mut other = Members::new([4; 6], vec![root().public()]).unwrap();
        let mut claims = members.get(&peer, wall, 0).unwrap().clone();
        claims.network = [4; 6];
        other
            .apply(Ticket::sign(claims, &root()).unwrap(), wall, 0)
            .unwrap();
        assert!(matches!(
            directory.update(native_update(peer, wall, vec![]), &other, wall, 0),
            Err(Error::Hint(HintError::NetworkMismatch))
        ));
        assert_eq!(directory.resources(), (0, 0));
        // Directory metadata operations do not spend wire-control tokens.
        permit.charge_control(2).unwrap();
    }

    #[test]
    fn native_directory_allows_registered_public_and_cgnat_hints_but_only_dials_udp() {
        let (permit, members, peer, wall) = native_fixture();
        let mut directory = Directory::new_native(permit).unwrap();
        for (address, transport) in [
            ("100.64.1.3:9000", TransportKind::Udp4),
            ("203.0.113.3:9000", TransportKind::Udp4),
            ("[2001:db8::3]:9000", TransportKind::Udp6),
            ("[2001:db8::3]:443", TransportKind::Tcp6),
        ] {
            let target = hint(address, transport, 0);
            directory.remove(&peer);
            assert!(
                directory
                    .update(
                        native_update(peer, wall, vec![target.clone()]),
                        &members,
                        wall,
                        0
                    )
                    .unwrap()
            );
            assert_eq!(directory.resources(), (1, 1));
            let expected = if matches!(transport, TransportKind::Tcp6) {
                None
            } else {
                Some((peer, target.address))
            };
            assert_eq!(directory.next_attempt(0), expected);
        }
    }

    #[test]
    fn native_close_invalidates_cached_candidates_at_every_entry_point() {
        for entry in 0..6 {
            let (permit, members, peer, wall) = native_fixture();
            let mut directory = Directory::new_native(permit.clone()).unwrap();
            let update = native_update(
                peer,
                wall,
                vec![hint("100.64.1.3:9000", TransportKind::Udp4, 0)],
            );
            directory.update(update.clone(), &members, wall, 0).unwrap();
            assert!(directory.next_attempt(0).is_some());
            assert_eq!(directory.attempts.len(), 1);
            permit.close();
            assert_eq!(directory.resources(), (0, 0));
            match entry {
                0 => assert!(directory.next_attempt(2000).is_none()),
                1 => assert!(
                    directory
                        .next_attempt_excluding(2000, &BTreeSet::new())
                        .is_none()
                ),
                2 => assert!(
                    directory
                        .next_family_attempt(2000, &BTreeSet::new(), &BTreeSet::new())
                        .is_none()
                ),
                3 => assert_eq!(directory.expire(2000), vec![peer]),
                4 => assert!(
                    directory
                        .update(update.clone(), &members, wall, 2000)
                        .is_err()
                ),
                _ => directory.remove(&peer),
            }
            assert!(directory.peers.is_empty());
            assert!(directory.attempts.is_empty());
            assert!(directory.update(update, &members, wall, 2000).is_err());
            directory.remove(&peer);
            assert!(Directory::new_native(permit).is_err());
        }
    }

    #[test]
    fn hint_encoding_is_fixed_22_bytes_at_frozen_offsets() {
        let v4 = hint("127.0.0.1:9000", TransportKind::Udp4, 7);
        let bytes = v4.encode().unwrap();
        assert_eq!(bytes.len(), 22);
        assert_eq!(bytes[0], 4);
        assert_eq!(bytes[1], 1);
        assert_eq!(&bytes[2..4], &9000u16.to_be_bytes());
        assert_eq!(&bytes[4..16], &[0u8; 12]);
        assert_eq!(&bytes[16..20], &[127, 0, 0, 1]);
        assert_eq!(&bytes[20..22], &7u16.to_be_bytes());
        assert_eq!(EndpointHint::decode(&bytes).unwrap(), v4);

        let v6 = hint("[fd00::1]:443", TransportKind::Tcp6, 1);
        let bytes = v6.encode().unwrap();
        assert_eq!(bytes[0], 6);
        assert_eq!(bytes[1], 2);
        assert_eq!(EndpointHint::decode(&bytes).unwrap(), v6);

        let tcp = hint("10.0.0.2:443", TransportKind::Tcp4, 0);
        assert_eq!(tcp.encode().unwrap()[1], 2);
    }

    #[test]
    fn hint_rejects_bad_length_family_transport_and_addresses() {
        let good = hint("127.0.0.1:9000", TransportKind::Udp4, 1)
            .encode()
            .unwrap();
        assert!(matches!(
            EndpointHint::decode(&good[..21]),
            Err(Error::Decode(crate::DecodeError::InvalidLength {
                field: "endpoint hint",
                ..
            }))
        ));
        let mut long = good.to_vec();
        long.push(0);
        assert!(matches!(
            EndpointHint::decode(&long),
            Err(Error::Decode(crate::DecodeError::InvalidLength {
                field: "endpoint hint",
                ..
            }))
        ));
        let mut family = good;
        family[0] = 5;
        assert!(matches!(
            EndpointHint::decode(&family),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "hint address family",
                reason: "unknown address family"
            }))
        ));
        let mut transport = good;
        transport[1] = 3;
        assert!(matches!(
            EndpointHint::decode(&transport),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "hint transport",
                reason: "unknown transport"
            }))
        ));
        let mut padding = good;
        padding[4] = 1;
        assert!(matches!(
            EndpointHint::decode(&padding),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "hint address padding",
                reason: "padding must be zero"
            }))
        ));
        let mut port = good;
        port[2..4].copy_from_slice(&0u16.to_be_bytes());
        assert!(matches!(
            EndpointHint::decode(&port),
            Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "hint port"
            }))
        ));

        for (address, transport) in [
            ("0.0.0.0:1", TransportKind::Udp4),
            ("239.1.1.1:1", TransportKind::Udp4),
            ("255.255.255.255:1", TransportKind::Udp4),
            ("[::]:1", TransportKind::Udp6),
            ("[ff02::1]:1", TransportKind::Udp6),
        ] {
            assert!(
                hint(address, transport, 1).encode().is_err(),
                "{address} accepted"
            );
        }
        // A mapped alias must not smuggle a v4 address in as v6.
        assert!(matches!(
            hint("[::ffff:127.0.0.1]:1", TransportKind::Udp6, 1).encode(),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "hint address",
                reason: "IPv4-mapped IPv6 address"
            }))
        ));
        assert!(matches!(
            hint("127.0.0.1:1", TransportKind::Udp6, 1).encode(),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "hint transport",
                reason: "address family mismatch"
            }))
        ));
        assert!(matches!(
            hint("[fd00::1]:1", TransportKind::Udp4, 1).encode(),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "hint transport",
                reason: "address family mismatch"
            }))
        ));
    }

    #[test]
    fn directory_requires_current_membership_and_bounded_updates() {
        let (members, peer) = join([9; 32]);
        let mut directory = Directory::new();
        let ok = update(
            peer,
            1,
            vec![hint("127.0.0.1:9000", TransportKind::Udp4, 1)],
        );
        assert!(directory.update(ok, &members, 1000, 0).unwrap());
        assert_eq!(directory.resources(), (1, 1));

        // Not a member at all.
        assert!(matches!(
            directory.update(update([8; 32], 1, vec![]), &members, 1000, 0),
            Err(Error::Rpc(RpcFailure::NotAuthorized))
        ));
        // The peer's ticket expired, so it may no longer publish hints.
        assert!(members.get(&peer, 1060, 0).is_err());
        assert!(matches!(
            directory.update(update(peer, 2, vec![]), &members, 1060, 0),
            Err(Error::Rpc(RpcFailure::NotAuthorized))
        ));
        // Zero sequence, already expired, and too long a validity window.
        let mut zero = update(peer, 2, vec![]);
        zero.sequence = 0;
        assert!(matches!(
            directory.update(zero, &members, 1000, 0),
            Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "sequence"
            }))
        ));
        let mut expired = update(peer, 2, vec![]);
        expired.expires = 1000;
        assert!(matches!(
            directory.update(expired, &members, 1000, 0),
            Err(Error::Hint(HintError::Expired))
        ));
        let mut too_long = update(peer, 2, vec![]);
        too_long.expires = 1000 + TTL_MAX + 1;
        assert!(matches!(
            directory.update(too_long, &members, 1000, 0),
            Err(Error::Hint(HintError::TtlTooLong))
        ));
        // Five hints, a wildcard address, a port-0 hint, a wrong transport family.
        let five: Vec<EndpointHint> = (1..=5)
            .map(|port| hint(&format!("127.0.0.1:{port}"), TransportKind::Udp4, 1))
            .collect();
        assert!(matches!(
            directory.update(update(peer, 2, five), &members, 1000, 0),
            Err(Error::Hint(HintError::TooMany))
        ));
        // A globally routable address is an ordinary hint; only its shape can refuse it.
        assert!(
            directory
                .update(
                    update(peer, 2, vec![hint("8.8.8.8:1", TransportKind::Udp4, 1)]),
                    &members,
                    1000,
                    0
                )
                .unwrap()
        );
        directory.remove(&peer);
        for address in ["0.0.0.0:1", "255.255.255.255:1", "[ff02::1]:1"] {
            assert!(
                matches!(
                    directory.update(
                        update(
                            peer,
                            3,
                            [address]
                                .into_iter()
                                .map(|address| hint(
                                    address,
                                    if address.starts_with('[') {
                                        TransportKind::Udp6
                                    } else {
                                        TransportKind::Udp4
                                    },
                                    1
                                ))
                                .collect()
                        ),
                        &members,
                        1000,
                        0
                    ),
                    Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "hint address",
                        reason: "unspecified, multicast or broadcast address"
                    }))
                ),
                "{address}"
            );
        }
        assert!(matches!(
            directory.update(
                update(peer, 2, vec![hint("127.0.0.1:0", TransportKind::Udp4, 1)]),
                &members,
                1000,
                0
            ),
            Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "hint port"
            }))
        ));
        // Duplicates are collapsed, keeping the first occurrence.
        assert!(
            directory
                .update(
                    update(
                        peer,
                        2,
                        vec![
                            hint("127.0.0.1:1", TransportKind::Udp4, 9),
                            hint("127.0.0.1:1", TransportKind::Udp4, 9),
                            hint("127.0.0.1:2", TransportKind::Udp4, 1),
                        ]
                    ),
                    &members,
                    1000,
                    0
                )
                .unwrap()
        );
        assert_eq!(directory.resources(), (1, 2));
    }

    #[test]
    fn duplicate_sequence_neither_extends_nor_resets_credit() {
        let (members, peer) = join([9; 32]);
        let mut directory = Directory::new();
        let first = update(
            peer,
            5,
            vec![hint("127.0.0.1:9000", TransportKind::Udp4, 1)],
        );
        assert!(directory.update(first.clone(), &members, 1000, 0).unwrap());

        // An already expired version and a stale version are refused before storing.
        let mut expired = first.clone();
        expired.sequence = 6;
        expired.expires = 1000;
        assert!(matches!(
            directory.update(expired, &members, 1000, 0),
            Err(Error::Hint(HintError::Expired))
        ));
        let stale = update(
            peer,
            4,
            vec![hint("127.0.0.1:9000", TransportKind::Udp4, 1)],
        );
        assert!(matches!(
            directory.update(stale, &members, 1000, 0),
            Err(Error::Sequence(SequenceError::StaleSequence))
        ));
        let mut conflicting = first.clone();
        conflicting.expires = 1029;
        assert!(matches!(
            directory.update(conflicting, &members, 1000, 0),
            Err(Error::Sequence(SequenceError::SequenceConflict))
        ));

        // Three attempts for the only hint, at least 2000 ms apart.
        for at in [0, 2_000, 4_000] {
            assert!(directory.next_attempt(at).is_some());
        }
        assert!(directory.next_attempt(6_000).is_none());

        // Replaying the same version later keeps both the deadline (0 + 30_000 ms)
        // and the attempt credit.
        assert!(!directory.update(first, &members, 1000, 12_000).unwrap());
        assert!(directory.next_attempt(12_000).is_none());
        assert!(directory.expire(29_999).is_empty());
        assert_eq!(directory.expire(30_000), vec![peer]);
        assert_eq!(directory.resources(), (0, 0));
    }

    #[test]
    fn renewal_does_not_starve_fallback_candidates() {
        let (members, peer) = join([9; 32]);
        let mut directory = Directory::new();
        let hints = vec![
            hint("127.0.0.1:9000", TransportKind::Udp4, 1),
            hint("127.0.0.1:9001", TransportKind::Udp4, 5),
        ];
        directory
            .update(update(peer, 1, hints.clone()), &members, 1000, 0)
            .unwrap();
        assert_eq!(directory.next_attempt(0), Some((peer, hints[0].address)));
        // A ten-second NeighborAuth timeout overlaps the next announcement.
        directory
            .update(update(peer, 2, hints.clone()), &members, 1010, 10_000)
            .unwrap();
        assert_eq!(
            directory.next_attempt(10_000),
            Some((peer, hints[1].address))
        );
    }

    #[test]
    fn a_new_version_preserves_credit_and_local_round_backoff() {
        let (members, peer) = join([9; 32]);
        let mut directory = Directory::new();
        let v1 = update(
            peer,
            1,
            vec![hint("127.0.0.1:9000", TransportKind::Udp4, 1)],
        );
        assert!(directory.update(v1, &members, 1000, 0).unwrap());
        for at in [0, 2_000, 4_000] {
            assert!(directory.next_attempt(at).is_some());
        }
        // Exhausted for v1 and still inside the peer cooldown.
        assert!(directory.next_attempt(5_000).is_none());
        let v2 = update(
            peer,
            2,
            vec![hint("127.0.0.1:9000", TransportKind::Udp4, 1)],
        );
        assert!(directory.update(v2, &members, 1000, 5_000).unwrap());
        // Neither a new sequence nor expiry renewal resets local credit.
        assert!(directory.next_attempt(5_999).is_none());
        assert!(directory.next_attempt(6_000).is_none());
        assert!(directory.next_attempt(25_999).is_none());
        assert_eq!(
            directory.next_attempt(26_000),
            Some((peer, "127.0.0.1:9000".parse().unwrap()))
        );
    }

    #[test]
    fn attempts_are_rate_limited_per_peer_and_globally() {
        let mut members = Members::new(NET, vec![root().public()]).unwrap();
        let mut directory = Directory::new();
        // One peer with two hints: hints are dialed in priority order, the 2000 ms
        // peer cooldown bounds the rate on its own, and each hint gets 3 attempts.
        let mut subject = [0u8; 32];
        subject[1] = 1;
        assert!(members.apply(ticket(subject), 1000, 0).unwrap());
        let peer = node_id(&subject);
        assert!(
            directory
                .update(
                    update(
                        peer,
                        1,
                        vec![
                            hint("127.0.0.1:9000", TransportKind::Udp4, 1),
                            hint("127.0.0.1:9001", TransportKind::Udp4, 5),
                        ]
                    ),
                    &members,
                    1000,
                    0
                )
                .unwrap()
        );
        let lower: SocketAddr = "127.0.0.1:9000".parse().unwrap();
        let higher: SocketAddr = "127.0.0.1:9001".parse().unwrap();
        for (at, address) in [
            (0, lower),
            (2_000, higher),
            (4_000, lower),
            (6_000, higher),
            (8_000, lower),
            (10_000, higher),
        ] {
            assert_eq!(directory.next_attempt(at), Some((peer, address)));
        }
        // Both hints are exhausted for this local round.
        assert!(directory.next_attempt(12_000).is_none());

        // Fresh peers at 20_000 ms: the global budget is 8 attempts per 1000 ms, not
        // 8 per millisecond, so the next try is still refused one ms later.
        for index in 2..12u8 {
            let mut subject = [0u8; 32];
            subject[1] = index;
            assert!(members.apply(ticket(subject), 1000, 20_000).unwrap());
            let extra = node_id(&subject);
            assert!(
                directory
                    .update(
                        update(
                            extra,
                            1,
                            vec![hint("127.0.0.1:9000", TransportKind::Udp4, 1)]
                        ),
                        &members,
                        1000,
                        20_000
                    )
                    .unwrap()
            );
        }
        for expected in 0..RATE_BURST {
            assert!(
                directory.next_attempt(20_000).is_some(),
                "attempt {expected}"
            );
        }
        assert!(directory.next_attempt(20_000).is_none());
        assert!(directory.next_attempt(20_001).is_none());
        assert!(directory.next_attempt(20_999).is_none());
        // A monotonic rollback earns no credit: the clock floor keeps the window full.
        assert!(directory.next_attempt(0).is_none());
        assert!(directory.next_attempt(21_000).is_some());
    }

    #[test]
    fn directory_is_capped_at_128_peers() {
        let mut members = Members::new(NET, vec![root().public()]).unwrap();
        let mut directory = Directory::new();
        let mut subject = [0u8; 32];
        for index in 0..MAX_PEERS as u8 {
            subject[0] = index;
            subject[1] = 1;
            assert!(members.apply(ticket(subject), 1000, 0).unwrap());
            assert!(
                directory
                    .update(
                        update(
                            node_id(&subject),
                            1,
                            vec![hint("127.0.0.1:9000", TransportKind::Udp4, 1)]
                        ),
                        &members,
                        1000,
                        0
                    )
                    .unwrap()
            );
        }
        assert_eq!(directory.resources(), (MAX_PEERS, MAX_PEERS));

        // The old tickets are stale on the wall clock but the directory entries are
        // still cached, so a fresh member cannot enlarge the bounded candidate table.
        subject[1] = 2;
        let fresh = Ticket::sign(
            TicketClaims {
                network: NET,
                subject,
                revision: 1,
                not_before: 1060,
                expires: 1080,
                relay: true,
                data: true,
                revoked: false,
            },
            &root(),
        )
        .unwrap();
        assert!(members.apply(fresh, 1060, 30_000).unwrap());
        let fresh = node_id(&subject);
        let probe = |sequence: u64, hints: Vec<EndpointHint>| HintUpdate {
            peer: fresh,
            sequence,
            // 20 s validity: exactly 20_000 ms of monotonic deadline.
            expires: 1080,
            hints,
        };
        assert!(matches!(
            directory.update(probe(1, vec![]), &members, 1060, 29_999),
            Err(Error::Hint(HintError::DirectoryFull))
        ));

        // Expiry first drops the stale entries, then a freed slot accepts the peer.
        assert_eq!(directory.expire(30_000).len(), MAX_PEERS);
        assert_eq!(directory.resources(), (0, 0));
        assert!(
            directory
                .update(
                    probe(
                        1,
                        vec![
                            hint("127.0.0.1:443", TransportKind::Tcp4, 0),
                            hint("127.0.0.1:9000", TransportKind::Udp4, 1),
                        ]
                    ),
                    &members,
                    1060,
                    30_000
                )
                .unwrap()
        );
        assert_eq!(directory.resources(), (1, 2));
        // A 20 s deadline is 20_000 ms: still valid at 49_999 ms, gone at 50_000 ms.
        // Cached TCP hints are never dialed; the UDP hint still is.
        assert_eq!(
            directory.next_attempt(49_999),
            Some((fresh, "127.0.0.1:9000".parse().unwrap()))
        );
        assert_eq!(directory.expire(50_000), vec![fresh]);
    }

    #[test]
    fn tcp_only_hints_are_cached_but_never_dialed() {
        let (members, peer) = join([9; 32]);
        let mut directory = Directory::new();
        assert!(
            directory
                .update(
                    update(peer, 1, vec![hint("127.0.0.1:443", TransportKind::Tcp4, 0)]),
                    &members,
                    1000,
                    0
                )
                .unwrap()
        );
        assert_eq!(directory.resources(), (1, 1));
        assert!(directory.next_attempt(0).is_none());
        assert!(directory.next_attempt(29_999).is_none());
        directory.remove(&peer);
        assert_eq!(directory.resources(), (0, 0));
    }
}
