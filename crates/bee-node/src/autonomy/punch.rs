//! Owner-polled rendezvous. A challenge hit hands a tuple to Cookie/Noise, never to routing.
use super::*;
use crate::{Datagram, Endpoint};
use bee_core::RpcFailure;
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

/// 诊断事件使用的粗粒度错误标签；只描述顶层错误类别，不构成稳定短码。
fn error_label(error: &Error) -> &'static str {
    match error {
        Error::Governance(_) => "governance",
        Error::ManagementState(_) => "management_state",
        Error::Membership(_) => "membership",
        Error::Label(_) => "label",
        Error::Ipam(_) => "ipam",
        Error::Sequence(_) => "sequence",
        Error::Topology(_) => "topology",
        Error::Hint(_) => "hint",
        Error::Rebind(_) => "rebind",
        Error::ControlState(_) => "control_state",
        Error::Session(_) => "session",
        Error::Host(_) => "host",
        Error::Store(_) => "store",
        Error::Capacity(_) => "capacity",
        Error::Transport(_) => "transport",
        Error::Access(_) => "access",
        Error::Dht(_) => "dht",
        Error::Discovery(_) => "discovery",
        Error::PortMapping(_) => "port_mapping",
        Error::Punch(_) => "punch",
        Error::Guest(_) => "guest",
        Error::Service(_) => "service",
        Error::ServiceRuntime(_) => "service_runtime",
        Error::Path(_) => "path",
        Error::OutcomeUnknown { .. } => "outcome_unknown",
        Error::Identifier(_) => "identifier",
        Error::Rpc(failure) => failure.reason(),
        Error::Invalid(reason) => reason,
        Error::Wire(_) => "wire",
        Error::Control(_) => "control",
        Error::Noise(_) => "noise",
        Error::Io(_) => "io",
    }
}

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
    /// 本项是否为端口漂移验证。为 true 时，发送必须带专用挑战，
    /// 且对端应答必须回显该挑战，未回显或值不符一律拒绝。
    drift: bool,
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
    /// 本轮已发送专用挑战的 pair；即使观察被清理，应答仍须回显挑战。
    drift_sent: BTreeSet<CandidatePairKey>,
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
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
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

/// 一个经签名验证、但尚未经过回程挑战确认的远端地址。
///
/// 对称 NAT 会为每个目的地分配不同端口，所以通告的候选端口不可信。
/// 进入这里只说明报文确实是这个成员签的，不说明这个地址真的可达。
#[derive(Clone, Debug)]
pub struct DriftObservation {
    /// 观察到该地址的那一轮事务标识。
    pub round: [u8; 16],
    /// 仅发往该地址的随机挑战。
    pub challenge: [u8; 16],
    /// 本地 socket 编号。
    pub socket: usize,
    /// 本地 socket 代际；变了就作废。
    pub generation: u64,
    /// 实际观察到的远端完整地址。
    pub remote: SocketAddr,
    /// 截止时刻（单调毫秒）。
    pub expires_at_ms: u64,
}

pub(super) struct Punches {
    generation: u64,
    bindings: BTreeMap<usize, LocalBinding>,
    context_live: bool,
    rounds: BTreeMap<NodeId, Round>,
    /// 每个 peer 最多一个未完成的端口漂移观察。
    drift: BTreeMap<NodeId, DriftObservation>,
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
    /// 记录一个漂移观察，每个 peer 最多保留一个未过期的观察。
    ///
    /// 返回 false 表示已有观察且未过期，本次不覆盖也不延期。
    pub fn observe_drift(&mut self, peer: NodeId, observation: DriftObservation, now: u64) -> bool {
        if self
            .drift
            .get(&peer)
            .is_some_and(|existing| existing.expires_at_ms > now)
        {
            return false;
        }
        self.drift.insert(peer, observation);
        true
    }

    /// 取一个尚未过期的漂移观察。
    pub fn drift(&self, peer: NodeId, now: u64) -> Option<&DriftObservation> {
        self.drift.get(&peer).filter(|o| o.expires_at_ms > now)
    }

    /// 移除所有过期的漂移观察。
    pub fn expire_drift(&mut self, now: u64) {
        self.drift.retain(|_, o| o.expires_at_ms > now);
    }

    pub(super) fn contains(&self, peer: &NodeId) -> bool {
        self.rounds.contains_key(peer)
    }
    pub(super) fn expire_deferred(&mut self, wall: u64, now: u64) {
        self.expire_drift(now);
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
    #[cfg(all(test, target_os = "linux"))]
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

    fn active_pair(
        &self,
        round: &Round,
        address: SocketAddr,
        mapped: impl Fn(&CandidatePairKey) -> bool,
    ) -> Option<CandidatePairKey> {
        let pairs = || self.pairs(address, round.first_socket);
        if round.room_for_pair()
            && let Some(pair) = pairs()
                .filter(|pair| round.untried(pair))
                .min_by_key(|pair| !mapped(pair))
        {
            return Some(pair);
        }
        // 重试优先复用有公网映射的 socket；同级时保留最近一次尝试。
        round
            .attempted
            .iter()
            .rev()
            .filter(|pair| pair.remote_address == address && round.sent.contains(pair))
            .min_by_key(|pair| !mapped(pair))
            .copied()
            .or_else(|| pairs().find(|pair| round.sent.contains(pair)))
            .or_else(|| pairs().find(|pair| round.attempted.contains(pair)))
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
        let drift = self.drift.get(&peer).is_some_and(|observation| {
            observation.remote == pair.remote_address
                && observation.socket == pair.local_socket
                && observation.generation == pair.generation
                && observation.expires_at_ms > now
        });
        self.reverse_checks.push_back(ReverseCheck {
            peer,
            pair,
            transaction,
            deadline: round.deadline,
            drift,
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
            self.drift.clear();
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
            self.drift.remove(&peer);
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
            drift: BTreeMap::new(),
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
    pub(crate) at_ms: u64,
    pub(crate) peer: NodeId,
    pub(crate) ingress: NodeId,
    pub(crate) source: SocketAddr,
    pub(crate) message_id: [u8; 16],
    pub(crate) phase: u8,
    pub(crate) referenced_sequence: u64,
    pub(crate) directory_sequence: Option<u64>,
    pub(crate) directory_candidates: Option<usize>,
    pub(crate) node_sequence: Option<u64>,
    pub(crate) node_udp_candidates: Option<usize>,
}

/// The peer, message ID and phase are claims until the envelope check succeeds.
#[derive(serde::Serialize)]
pub(crate) struct DirectProbeEvent {
    pub(crate) peer: NodeId,
    pub(crate) message_id: [u8; 16],
    pub(crate) phase: u8,
    pub(crate) socket: usize,
    pub(crate) at_ms: u64,
    pub(crate) stage: &'static str,
    pub(crate) verified: bool,
    pub(crate) error: Option<&'static str>,
}

pub(crate) struct RelayPunchEvent {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) message_id: [u8; 16],
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) at_ms: u64,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) outcome: &'static str,
}

/// Diagnostic projection only. No credentials, Cookie, Ticket or packet contents.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct PunchStatus {
    pub peer: NodeId,
    pub generation: u64,
    pub transaction: [u8; 16],
    pub announcement: Option<u64>,
    pub candidates: Vec<PunchCandidateStatus>,
    pub state: String,
    pub reason: String,
    pub sent: u32,
    pub received: u32,
    pub deadline_ms: u64,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct PunchCandidateStatus {
    pub address: SocketAddr,
    pub socket: usize,
    pub generation: u64,
    pub proved: bool,
}

impl Node {
    /// 排除与本机 UDP socket 绑定地址完全相同的来源地址。
    fn local_binding(&self, address: SocketAddr) -> bool {
        self.transports
            .sockets
            .iter()
            .filter_map(|socket| socket.local_addr().ok())
            .any(|local| local == address)
    }

    fn punch_pair(&self, endpoint: Endpoint) -> Option<CandidatePairKey> {
        let socket = self.transports.sockets.get(endpoint.socket)?;
        Some(CandidatePairKey {
            local_socket: endpoint.socket,
            generation: socket.generation(),
            remote_address: endpoint.address,
        })
    }

    pub(super) fn punch_relays(&self, peer: NodeId, now: u64) -> Vec<NodeId> {
        let Some(enrollment) = self.enrollment.as_ref() else {
            return Vec::new();
        };
        let live = self.live(now);
        let mut relays = Vec::new();
        let mut add = |candidate| {
            if relays.len() < 8 && !relays.contains(&candidate) {
                relays.push(candidate);
            }
        };
        if let Some(next) = self.path_runtime.routes.get(&peer).copied()
            && next != peer
            && live.contains(&next)
        {
            add(next);
        }
        for next in enrollment.autonomy.seeds.keys().copied() {
            if next != peer
                && live.contains(&next)
                && self.trust.member(&next).is_ok_and(|m| m.relay)
            {
                add(next);
            }
        }
        if live.contains(&peer) {
            add(peer);
        }
        // 动态跨网会话待会话登记接入后填充。
        relays
    }

    pub(super) fn punch_relay(&self, peer: NodeId, now: u64) -> Option<NodeId> {
        self.punch_relays(peer, now).first().copied()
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

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn manual_punch_ready(
        &self,
        peer: NodeId,
        address: SocketAddr,
        wall: u64,
        now: u64,
    ) -> bool {
        self.check_discovery_management(peer, wall, now).is_ok()
            && self.punch_entries(wall, now).is_some()
            && self.punch_relay(peer, now).is_some()
            && self
                .enrollment
                .as_ref()
                .unwrap()
                .autonomy
                .directory
                .current(&peer, now)
                .is_some_and(|(_, hints)| hints.iter().any(|hint| hint.address == address))
    }

    fn punch_payload(
        &mut self,
        peer: NodeId,
        phase: u8,
        id: [u8; 16],
        drift_challenge: Option<[u8; 16]>,
        (wall, now): (u64, u64),
        max: usize,
    ) -> Result<Payload> {
        let (sequence, mut entries) = self
            .punch_entries(wall, now)
            .ok_or(Error::Punch(bee_core::PunchError::NoPublication))?;
        entries.truncate(max);
        // A still-valid older signed version of this node's own record may stand in for this
        // round's reference. The entries above are always the current ones.
        let reference = self.offer_reference(wall, now).unwrap_or(sequence);
        let p = &mut self.enrollment.as_mut().expect("enabled").autonomy.punch;
        let r = p
            .rounds
            .get_mut(&peer)
            .ok_or(Error::Punch(bee_core::PunchError::Cancelled))?;
        // Keep this round's offer reference stable, but always use current signed endpoints.
        let announcement = *r.announcement.get_or_insert(reference);
        if announcement > sequence {
            return Err(Error::Punch(bee_core::PunchError::NoPublication));
        }
        Ok(Payload::Punch {
            id,
            generation: p.generation,
            announcement,
            expires: wall.saturating_add((r.deadline.saturating_sub(now) / 1000).max(1)),
            phase,
            entries,
            drift_challenge,
        })
    }

    pub(crate) fn sync_punches(&mut self, now: u64) {
        let bindings = self
            .transports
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
        let drift: BTreeMap<_, _> = self
            .enrollment
            .iter()
            .flat_map(|e| e.autonomy.punch.drift.iter())
            .filter(|(_, observation)| observation.expires_at_ms > now)
            .map(|(peer, observation)| {
                (
                    *peer,
                    CandidatePairKey {
                        local_socket: observation.socket,
                        generation: observation.generation,
                        remote_address: observation.remote,
                    },
                )
            })
            .collect();
        let live = |peer: &NodeId, pair: &CandidatePairKey| {
            pair_is_live(&bindings, pair)
                && (remote
                    .get(peer)
                    .is_some_and(|addrs| addrs.contains(&pair.remote_address))
                    || drift.get(peer) == Some(pair))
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
            p.drift.clear();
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
        if !self.transports.require_hop_auth
            || self.transports.tcp_only
            || self.enrollment.is_none()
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
                return Err(Error::Punch(bee_core::PunchError::ResourceLimited));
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
                    drift_sent: BTreeSet::new(),
                    proved: BTreeSet::new(),
                    responses: BTreeMap::new(),
                    tx: 0,
                    rx: 0,
                },
            );
        }
        // STUN 只决定公网候选先走哪个出口，仍由签名应答和 NeighborAuth 验证路径。
        let public_v4 =
            matches!(address, SocketAddr::V4(v4) if bee_core::native::public_dht_target(v4));
        let p = &self.enrollment.as_ref().expect("enabled").autonomy.punch;
        let pair = p
            .active_pair(&p.rounds[&peer], address, |pair| {
                public_v4
                    && p.bindings.get(&pair.local_socket).is_some_and(|binding| {
                        self.stun.has_public_v4_mapping(
                            pair.local_socket,
                            pair.generation,
                            binding.address,
                            now,
                        )
                    })
            })
            .ok_or(Error::Punch(bee_core::PunchError::NoPair))?;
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
            let payload = self.punch_payload(peer, phase, id, None, (wall, now), 4)?;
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
        self.send_punch_probe(peer, pair, id, None, wall, now)?;
        Ok(true)
    }

    fn send_punch_probe(
        &mut self,
        peer: NodeId,
        pair: CandidatePairKey,
        id: [u8; 16],
        drift_challenge: Option<[u8; 16]>,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if !self.punch_pair_permitted(peer, pair, wall, now) {
            return Err(Error::Punch(bee_core::PunchError::Unsolicited));
        }
        {
            let p = &self.enrollment.as_ref().expect("enabled").autonomy.punch;
            let round = p
                .rounds
                .get(&peer)
                .filter(|round| round.id == id && round.deadline > now)
                .ok_or(Error::Punch(bee_core::PunchError::Cancelled))?;
            if !round.sent.contains(&pair) && round.sent.len() >= MAX_PAIRS {
                return Err(Error::Punch(bee_core::PunchError::ResourceLimited));
            }
        }
        let endpoint = pair.endpoint();
        self.reserve_discovery_tuple(peer, endpoint.address)?;
        let payload = self.punch_payload(peer, 2, id, drift_challenge, (wall, now), 1)?;
        let packet = self.sign_packet(peer, peer, &payload, wall, now, Some(endpoint))?;
        self.transmit(&packet, now)?;
        let round = self
            .enrollment
            .as_mut()
            .unwrap()
            .autonomy
            .punch
            .rounds
            .get_mut(&peer)
            .unwrap();
        round.sent.insert(pair);
        if drift_challenge.is_some() {
            round.drift_sent.insert(pair);
        }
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
            let mut due: Vec<(ReverseCheck, Option<[u8; 16]>)> = Vec::new();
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
                let challenge = if check.drift {
                    let Some(challenge) = p.drift.get(&check.peer).and_then(|observation| {
                        (observation.round == check.transaction
                            && observation.remote == check.pair.remote_address
                            && observation.socket == check.pair.local_socket
                            && observation.generation == check.pair.generation
                            && observation.expires_at_ms > now)
                            .then_some(observation.challenge)
                    }) else {
                        continue;
                    };
                    Some(challenge)
                } else {
                    None
                };
                due.push((check, challenge));
            }
            due
        };
        for (check, challenge) in due {
            if self
                .send_punch_probe(
                    check.peer,
                    check.pair,
                    check.transaction,
                    challenge,
                    wall,
                    now,
                )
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
                    .transports
                    .neighbors
                    .get(&retry.peer)
                    .and_then(|neighbor| {
                        neighbor
                            .validated
                            .get(&(retry.pair.local_socket, retry.pair.remote_address))
                    })
                    .is_some_and(|until| *until > now);
            let busy = self.session_engine.handshakes.values().any(|handshake| {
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

    /// 根据 Directory 或未过期的漂移观察重新检查远端候选。
    fn punch_pair_permitted(
        &self,
        peer: NodeId,
        pair: CandidatePairKey,
        wall: u64,
        now: u64,
    ) -> bool {
        if !self.transports.require_hop_auth
            || self.transports.tcp_only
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
        (state
            .directory
            .current(&peer, now)
            .is_some_and(|(_, hints)| {
                hints.iter().any(|hint| {
                    hint.address == pair.remote_address
                        && matches!(hint.transport, TransportKind::Udp4 | TransportKind::Udp6)
                })
            })
            || state.punch.drift(peer, now).is_some_and(|observation| {
                observation.remote == pair.remote_address
                    && observation.socket == pair.local_socket
                    && observation.generation == pair.generation
            }))
            && self.transports.sockets[pair.local_socket]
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
            if self
                .send_punch_probe(peer, pair, id, None, wall, now)
                .is_err()
            {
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
            ..
        } = &e.payload
        else {
            unreachable!()
        };
        if !matches!(*phase, 0 | 1 | PUNCH_FINAL_REQUEST) {
            return Err(Error::Punch(bee_core::PunchError::UdpOnly));
        }
        self.check_member_lease(e.origin, now, false)?;
        self.check_member_lease(e.recipient, now, false)?;
        self.check_member_lease(self.id(), now, false)?;
        self.check_discovery_management(e.origin, wall, now)?;
        if *expires <= wall || *expires > wall.saturating_add(24) {
            return Err(Error::Punch(bee_core::PunchError::Expired));
        }
        if e.recipient != self.id() {
            if !self.trust.member(&self.id())?.relay || !self.management_relay_allowed(now) {
                return Err(Error::Access(bee_core::AccessError::RelayDenied));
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
            if matches!(
                result,
                Err(Error::Transport(
                    bee_core::TransportError::NativeRateLimited
                ))
            ) && next == e.recipient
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
        if matches!(
            check,
            Err(Error::Punch(bee_core::PunchError::NoAnnouncement))
        ) && let Some(enrollment) = &mut self.enrollment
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
            return Err(Error::Rpc(RpcFailure::DataDenied));
        }
        // Receiving a request never issues dial credit: only Directory may open a local round.
        // A bounded pending proposal lets the owner's next fair candidate join the same round.
        let p = &mut self
            .enrollment
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?
            .autonomy
            .punch;
        let fresh_request = *phase == 0
            && p.rounds
                .get(&e.origin)
                .is_some_and(|r| r.deadline <= now && r.remote != Some((*id, *generation)));
        if !p.rounds.contains_key(&e.origin) || fresh_request {
            if *phase != 0 || (p.rounds.len() >= MAX_PEERS && !p.rounds.contains_key(&e.origin)) {
                return Err(Error::Punch(bee_core::PunchError::Unsolicited));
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
                    drift_sent: BTreeSet::new(),
                    proved: BTreeSet::new(),
                    responses: BTreeMap::new(),
                    tx: 0,
                    rx: 0,
                },
            );
        }
        let r = p.rounds.get_mut(&e.origin).unwrap();
        if r.deadline <= now {
            return Err(Error::Punch(bee_core::PunchError::Expired));
        }
        if *phase == 1 {
            if r.id != *id {
                return Err(Error::Punch(bee_core::PunchError::Unsolicited));
            }
            r.acknowledged = true;
        } else {
            let remote = Some((*id, *generation));
            if *phase == PUNCH_FINAL_REQUEST && r.remote != remote {
                return Err(Error::Punch(bee_core::PunchError::Unsolicited));
            }
            if r.remote.is_some() && r.remote != remote {
                return Err(Error::Punch(bee_core::PunchError::Conflict));
            }
            r.remote = remote;
            r.remote_final |= *phase == PUNCH_FINAL_REQUEST;
        }
        if matches!(*phase, 0 | PUNCH_FINAL_REQUEST) && r.replies < 3 {
            r.replies += 1;
            let ack = self.punch_payload(e.origin, 1, *id, None, (wall, now), entries.len())?;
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
            return Err(Error::ControlState(bee_core::ControlStateError::Ttl));
        }
        let epoch = self.neighbor_epoch(ingress).ok_or(Error::Punch(
            bee_core::PunchError::RequiresAuthenticatedIngress,
        ))?;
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
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?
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
            return Err(Error::Punch(bee_core::PunchError::RelayLimited));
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
            return Err(Error::Access(bee_core::AccessError::RelayDenied));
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
                Err(Error::Transport(bee_core::TransportError::NativeRateLimited))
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
        let (sequence, hints) =
            current.ok_or(Error::Punch(bee_core::PunchError::NoAnnouncement))?;
        if announcement > sequence || hints.is_empty() {
            return Err(Error::Punch(bee_core::PunchError::NoAnnouncement));
        }
        let record = self
            .enrollment
            .as_ref()
            .and_then(|e| e.autonomy.topology.node_record(&peer, wall, now))
            .filter(|record| announcement <= record.sequence)
            .ok_or(Error::Punch(bee_core::PunchError::NoAnnouncement))?;
        let Body::Node { endpoints, .. } = &record.body else {
            return Err(Error::Punch(bee_core::PunchError::NoAnnouncement));
        };
        // Verify the signed offer; Directory and source-tuple guards separately restrict IO.
        for entry in entries {
            let address = crate::socket_address(entry.family, entry.port, entry.ip)?;
            if !endpoints.iter().any(|hint| {
                hint.address == address
                    && matches!(hint.transport, TransportKind::Udp4 | TransportKind::Udp6)
            }) {
                return Err(Error::Punch(bee_core::PunchError::UnannouncedEndpoint));
            }
        }
        Ok(())
    }

    /// 验签前检查事务、候选 IP 和本机绑定；phase 3 仍要求精确匹配已发送的地址对。
    /// 此路径不验证传输，也不安装密钥、会话、Label、路由或 READY。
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
        if frame.network == &bee_core::SessionScope::Member(self.trust.network).bytes()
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
            let error = result.as_ref().err().map(error_label);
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
            drift_challenge,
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
            .ok_or(Error::Punch(bee_core::PunchError::Unsolicited))?
            .autonomy
            .punch;
        let r = p
            .rounds
            .get(&peer)
            .ok_or(Error::Punch(bee_core::PunchError::Unsolicited))?;
        *stage = "scope";
        if frame.network != &bee_core::SessionScope::Member(self.trust.network).bytes()
            || frame.recipient != &self.id()
        {
            return Err(Error::Punch(bee_core::PunchError::Unsolicited));
        }
        *stage = "deadline";
        if r.deadline <= now || *expires <= wall || *expires > wall.saturating_add(24) {
            return Err(Error::Punch(bee_core::PunchError::Unsolicited));
        }
        if *phase == 2 && r.remote != Some((*id, *generation)) {
            *stage = match r.remote {
                None => "remote_absent",
                Some((remote_id, _)) if remote_id != *id => "id_mismatch",
                Some(_) => "generation_mismatch",
            };
            return Err(Error::Punch(bee_core::PunchError::Unsolicited));
        }
        if *phase == 3 && (r.id != *id || pair.is_none_or(|pair| !r.sent.contains(&pair))) {
            *stage = "transaction";
            return Err(Error::Punch(bee_core::PunchError::Unsolicited));
        }
        *stage = "binding";
        let binding_ok = pair.is_some_and(|pair| {
            self.transports
                .sockets
                .get(pair.local_socket)
                .is_some_and(|socket| {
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
            return Err(Error::Punch(bee_core::PunchError::Unsolicited));
        }
        let pair = pair.expect("binding checked");
        *stage = "authorization";
        self.check_member_lease(peer, now, false)?;
        self.check_member_lease(self.id(), now, false)?;
        self.check_discovery_management(peer, wall, now)?;
        if !self.trust.member(&peer)?.data || !self.trust.member(&self.id())?.data {
            return Err(Error::Rpc(RpcFailure::DataDenied));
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
            .ok_or(Error::Punch(bee_core::PunchError::NoAnnouncement))?;
        // 对称 NAT 的端口可能随目的地变化，实际地址仍需经过回程挑战验证。
        if !hints
            .iter()
            .any(|hint| hint.address.ip() == endpoint.address.ip())
            || self.local_binding(endpoint.address)
            || !self.autonomy_udp_permitted(peer, endpoint.address)
        {
            return Err(Error::Punch(bee_core::PunchError::UnannouncedEndpoint));
        }
        *stage = "resource";
        if !r.sent.contains(&pair) && r.sent.len() >= MAX_PAIRS {
            return Err(Error::Punch(bee_core::PunchError::ResourceLimited));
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
        if let Some(n) = self.transports.neighbors.get_mut(&envelope.origin)
            && !n.signatures.take(1, now)
        {
            self.replay.forget(&envelope);
            return Err(Error::Invalid("SIGNATURE_RESOURCE_LIMITED"));
        }
        #[cfg(target_os = "linux")]
        if let Some(permit) = &self.native_io.native
            && let Err(error) = permit.core().charge_control(1)
        {
            self.replay.forget(&envelope);
            return Err(error);
        }
        self.punch_count(peer, false);
        *stage = if *phase == 2 { "probe" } else { "response" };
        if *phase == 2 {
            let round_id = {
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
                    return Err(Error::Punch(bee_core::PunchError::ResourceLimited));
                }
                *r.responses.entry(pair).or_default() += 1;
                r.id
            };
            // The inbound tuple is authenticated and not a replay. Ask for at most one reverse
            // phase-2 check on that exact pair; a later tick still revalidates every budget.
            if let Some(e) = self.enrollment.as_mut() {
                // 对称 NAT 会为每个目的地分配不同端口，通告的候选端口不可信。
                // 端口与候选不同的源地址先记为待验证观察，只有回程挑战能证明它可达。
                if endpoint.address.ip().is_ipv4()
                    && e.autonomy
                        .directory
                        .current(&peer, now)
                        .is_some_and(|(_, hints)| {
                            !hints.iter().any(|hint| hint.address == endpoint.address)
                        })
                {
                    let observation = DriftObservation {
                        round: round_id,
                        challenge: bee_core::random()?,
                        socket: endpoint.socket,
                        generation: pair.generation,
                        remote: endpoint.address,
                        expires_at_ms: now.saturating_add(30_000),
                    };
                    e.autonomy.punch.observe_drift(peer, observation, now);
                }
                e.autonomy.punch.defer_reverse_check(peer, pair, now);
            }
            // The response has one candidate, as does the request: no reflection amplification.
            let ack = self.punch_payload(peer, 3, *id, *drift_challenge, (wall, now), 1)?;
            self.reserve_discovery_tuple(peer, endpoint.address)?;
            let packet = self.sign_packet(peer, peer, &ack, wall, now, Some(endpoint))?;
            if packet.bytes.len() > bytes.len() {
                return Err(Error::Transport(
                    bee_core::TransportError::AmplificationLimited,
                ));
            }
            self.transmit(&packet, now)?;
            self.punch_count(peer, true);
        } else {
            self.accept_punch_response(peer, pair, *id, *drift_challenge, wall, now)?;
        }
        Ok(())
    }

    /// 在事务、签名和重放检查通过后核对回显，再将证明交给 NeighborAuth。
    fn accept_punch_response(
        &mut self,
        peer: NodeId,
        pair: CandidatePairKey,
        id: [u8; 16],
        drift_challenge: Option<[u8; 16]>,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let punch = &mut self.enrollment.as_mut().expect("enabled").autonomy.punch;
        let round = punch.rounds.get_mut(&peer).expect("round checked");
        if round.drift_sent.contains(&pair) {
            let observation = punch
                .drift
                .get(&peer)
                .filter(|o| {
                    o.round == id
                        && o.remote == pair.remote_address
                        && o.socket == pair.local_socket
                        && o.generation == pair.generation
                })
                .ok_or(Error::Punch(
                    bee_core::PunchError::DriftChallengeUnverifiable,
                ))?;
            if drift_challenge != Some(observation.challenge) {
                return Err(Error::Punch(bee_core::PunchError::DriftChallengeMismatch));
            }
        } else if drift_challenge.is_some() {
            return Err(Error::Punch(bee_core::PunchError::DriftChallengeUnexpected));
        }
        // The signed proof is final. It is committed before any retryable authentication setup.
        round.proved.insert(pair);
        // Either side can get the only proof. Resolve crossed attempts in NeighborAuth.
        // Only a completed epoch plus this exact live tuple makes authentication redundant.
        let redundant = self.neighbor_epoch(peer).is_some()
            && self
                .transports
                .neighbors
                .get(&peer)
                .and_then(|n| n.validated.get(&(pair.local_socket, pair.remote_address)))
                .is_some_and(|until| *until > now);
        let busy = self
            .session_engine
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
                e.autonomy.punch.defer_auth_retry(peer, pair, id, now);
            }
        }
        Ok(())
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn punch_announcement_rejections(&self) -> Vec<&PunchAnnouncementRejection> {
        self.enrollment
            .iter()
            .flat_map(|e| &e.autonomy.punch.announcement_rejections)
            .collect()
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn direct_probe_events(&self) -> impl Iterator<Item = &DirectProbeEvent> {
        self.enrollment
            .iter()
            .flat_map(|e| &e.autonomy.punch.direct_probe_events)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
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
            Error::Access(_) => "access",
            Error::Dht(_) => "dht",
            Error::Discovery(_) => "discovery",
            Error::PortMapping(_) => "port_mapping",
            Error::Punch(_) => "punch",
            Error::Guest(_) => "guest",
            Error::Service(_) => "service",
            Error::ServiceRuntime(_) => "service_runtime",
            Error::Path(_) => "path",
            Error::Transport(_) => "transport",
            Error::Invalid(reason) => reason,
            Error::Io(_) => "IO_ERROR",
            _ => "RELAY_ERROR",
        };
        self.record_relay_punch(message_id, now, outcome);
    }

    /// The source of the published UDP offer, not proof that a peer can reach it.
    fn offer_source(&self, _record: &Record, now: u64) -> Option<(OfferSource, u64)> {
        if self.stun.counts().1 != 0 {
            return None;
        }
        let observations = self.bootstrap_observations(now);
        #[cfg(windows)]
        if observations.is_empty() {
            return None;
        }
        #[cfg(target_os = "linux")]
        if observations.is_empty() {
            // A literal public bind needs no reflection, but it must still be the original FD.
            let permit = self
                .native_io
                .native
                .as_ref()
                .filter(|permit| permit.core().discovery_peers())?;
            let Body::Node { endpoints, .. } = &_record.body else {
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
                let Some(socket) = self.transports.sockets.iter().find(|socket| {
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

    #[cfg(all(test, target_os = "linux"))]
    pub(in crate::autonomy) fn diagnostic_punch_ready(&self, peer: NodeId) -> bool {
        self.enrollment
            .as_ref()
            .and_then(|e| e.autonomy.punch.rounds.get(&peer))
            .is_some_and(Round::both_ready)
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn diagnostic_punch_round(
        &self,
        peer: NodeId,
    ) -> Option<(u8, u64, bool, bool, bool)> {
        self.enrollment
            .as_ref()?
            .autonomy
            .punch
            .rounds
            .get(&peer)
            .map(|round| {
                (
                    round.requests,
                    round.deadline,
                    round.acknowledged,
                    round.remote_final,
                    round.pending_probe.is_some(),
                )
            })
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn diagnostic_punch_sent(&self, peer: NodeId) -> Vec<(usize, u64, SocketAddr)> {
        self.enrollment
            .as_ref()
            .and_then(|e| e.autonomy.punch.rounds.get(&peer))
            .map(|round| {
                round
                    .sent
                    .iter()
                    .map(|pair| (pair.local_socket, pair.generation, pair.remote_address))
                    .collect()
            })
            .unwrap_or_default()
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
                let direct = self.session_engine.hop_preferred.contains_key(peer)
                    && self.live(now).contains(peer);
                let auth = self
                    .session_engine
                    .handshakes
                    .values()
                    .any(|h| h.peer == *peer && h.mode == Mode::NeighborAuth);
                let denied = self.check_member_lease(*peer, now, false).is_err()
                    || self.check_member_lease(self.id(), now, false).is_err()
                    || self
                        .native_io
                        .native
                        .as_ref()
                        .is_some_and(|p| p.check().is_err());
                PunchStatus {
                    peer: *peer,
                    generation: e.autonomy.punch.generation,
                    transaction: r.id,
                    announcement: r.announcement,
                    candidates: r
                        .sent
                        .iter()
                        .filter_map(|pair| {
                            self.transports
                                .sockets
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
                        "backoff".into()
                    } else if direct {
                        "direct".into()
                    } else if auth {
                        "authenticating".into()
                    } else if r.deadline <= now {
                        "backoff".into()
                    } else {
                        "probing".into()
                    },
                    reason: if denied {
                        "authorization_expired".into()
                    } else if direct || auth {
                        "none".into()
                    } else if r.deadline <= now {
                        "no_response".into()
                    } else {
                        "none".into()
                    },
                    sent: r.tx,
                    received: r.rx,
                    deadline_ms: r.deadline,
                }
            })
            .collect()
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
