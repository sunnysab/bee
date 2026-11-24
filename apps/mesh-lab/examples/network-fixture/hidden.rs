//! `network-fixture --json nat_hidden`: one role of the controlled dual-NAT cell whose A/B adjacency is
//! discovered by real hole punching and then validated by the existing Cookie and signed Noise
//! exchange.
//!
//! Every role binds one private address, sends four same-socket Binding requests and reports the
//! observations it really received. A mapping is a local fact: it is never membership, a Neighbor,
//! a Path or a destination. A and B only preset the two endpoints they observed themselves; the
//! private routed Relay presets nothing and admits A and B through its own Cookie/Noise gate.
//!
//! The phase order is fixed and driven by one bounded stdin reader: `hints`, `open`, `direct`,
//! `neighbor`, `paths`, `data` and then either `finish`, or the remap branch `trigger_a`,
//! `trigger_b`, `post`, `old_source`, `verify`, `finish`. The opening request of `open` only leaves
//! a NAT filter open; it is not an observation and it authorizes nothing. A remap is reachable
//! only on a relayed path, and no phase rewrites a Neighbor endpoint, Label, key or Counter by
//! hand: the Actor only sends real DATA frames and reads the Node's own state back.
//!
//! Output is one `ready` line, one `bound` line, one `observed` line, one line per phase and one
//! final `result` line. Private keys, Hop/Session/business keys, raw payloads and ciphertext never
//! leave the process; neither does an internal frame length.
use mesh_core::{
    EpochId, NetworkId, NodeId, PathId,
    identity::{Identity, Trust, node_id},
    transport::NetScope,
};
use mesh_lab::{Limits, Node, ReadyTransport, Resources, Stats};
use mesh_wire::DataHeader;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{BufRead, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::mpsc,
    time::{Duration, Instant},
};

const ROLE_ENV: &str = "MESH_LAB_HIDDEN_ROLE";
const SCENARIO: &str = "nat_hidden";
/// The owned address of each role, on the port that role binds and keeps for the whole run.
const A_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
const B_IP: Ipv4Addr = Ipv4Addr::new(10, 78, 0, 2);
const R_IP: Ipv4Addr = Ipv4Addr::new(10, 79, 0, 2);
const OWN_PORT: u16 = 47777;
/// The one socket every role uses, and the socket every observation and delivery must name.
const SOCKET: usize = 0;
/// The four listeners each role's own public `/24` really offers: two ports on two addresses.
const SERVERS_PER_ROLE: usize = 4;
const STUN_PORTS: [u16; 2] = [3478, 3479];
/// Eight synthetic inner packets per direction, and the sixteen DATA frames R forwards for them.
const PACKETS: usize = 8;
const FORWARDED: u64 = (2 * PACKETS) as u64;
/// The business sequences before the remap, the ones after it and the single final probe.
const DATA_SEQS: [u8; PACKETS] = [0, 1, 2, 3, 4, 5, 6, 7];
const POST_SEQS: [u8; PACKETS] = [9, 10, 11, 12, 13, 14, 15, 16];
const VERIFY_SEQ: u8 = 17;
/// The one reused trigger sequence: its DATA frame carries the remap probe and is never delivered.
const TRIGGER_SEQ: u8 = 8;
/// What R really forwards per phase: the two trigger frames on top of the business blocks.
const FORWARDED_TRIGGER_A: u64 = FORWARDED + 1;
const FORWARDED_TRIGGER_B: u64 = FORWARDED + 2;
const FORWARDED_POST: u64 = FORWARDED + 2 + 2 * PACKETS as u64;
const FORWARDED_REBIND: u64 = FORWARDED_POST + 2;
/// Eighteen sends and seventeen deliveries per endpoint once the remap branch has run.
const REBIND_SENT: u64 = 2 * PACKETS as u64 + 2;
const REBIND_RECEIVED: u64 = 2 * PACKETS as u64 + 1;
/// Each remap step is bounded so the whole process still ends inside the fixed wall.
const REBIND_WAIT_MS: u64 = 6_000;
/// The old source stays observable past the 5s candidate TTL and the Core cooldown.
const OLD_SOURCE_MS: u64 = 9_000;
/// Hard wall for the whole process; the harness wrapper is wider than this.
const DEADLINE_MS: u64 = 30_000;
/// Bound on waiting for the controlled config, so the protocol keeps most of the deadline.
const CONFIG_WAIT_MS: u64 = 5_000;
/// The four observations must all be in within 3s; each request is bounded to one slice.
const STUN_END_MS: u64 = 3_000;
const STUN_SLICE_MS: u64 = 750;
/// The direct attempt alone is bounded; a failure is reported and the phase still ends.
const DIRECT_WAIT_MS: u64 = 1_500;
/// One fixed bounded reader serves every phase document; thirteen are read at most, counting the
/// config, the seven setup phases and the six-phase remap branch.
const MAX_INPUT: usize = 4096;
const MAX_DOCUMENTS: usize = 13;
const STEP_MS: u64 = 2;
/// One fixed wall clock for all three processes: Cookie retries are bucketed by `wall / 10`, so
/// independently started roles must not disagree about it. Freshness stays real because every
/// local deadline below uses the monotonic millisecond clock instead.
const WALL: u64 = 1_800_000_000;
const LEASE: u16 = 60;
const TTL: u8 = 8;
const INNER_HEADER: usize = 20;
/// The inner payload floor: a later rebind probe must be paid for with real bytes, so every
/// synthetic packet is already this large.
const INNER_FLOOR: usize = 128;
const INNER_PROTOCOL: u8 = 253;
const PAD: u8 = 0xa5;
const MARKER: &[u8] = b"mesh-hidden-v1";
/// The whole fixed phase vocabulary of this scenario, in the only order it may arrive.
const PHASES: [&str; 12] = [
    "hints",
    "open",
    "direct",
    "neighbor",
    "paths",
    "data",
    "finish",
    "trigger_a",
    "trigger_b",
    "post",
    "old_source",
    "verify",
];

pub struct Probe {
    verdict: Verdict,
    report: Value,
}
impl Probe {
    /// One compact JSON line; the harness parses exactly this.
    pub fn line(&self) -> String {
        self.report.to_string()
    }
    pub fn exit_code(&self) -> u8 {
        self.verdict.code()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Pass,
    Fail,
    Blocked,
}
impl Verdict {
    fn name(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Blocked => "BLOCKED",
        }
    }
    fn code(self) -> u8 {
        match self {
            Self::Pass => 0,
            Self::Fail => 1,
            Self::Blocked => 2,
        }
    }
}

/// The role and its permissions are fixed at compile time; nothing about them is configurable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Role {
    A,
    B,
    R,
}
impl Role {
    fn from_env() -> Option<Self> {
        match std::env::var(ROLE_ENV).ok()?.as_str() {
            "A" => Some(Self::A),
            "B" => Some(Self::B),
            "R" => Some(Self::R),
            _ => None,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
            Self::R => "R",
        }
    }
    fn byte(self) -> u8 {
        match self {
            Self::A => 0,
            Self::B => 1,
            Self::R => 2,
        }
    }
    /// A/B are the two data endpoints; R only relays and never holds a business key.
    fn relay(self) -> bool {
        self == Self::R
    }
    fn data(self) -> bool {
        self != Self::R
    }
    /// The two roles this role's config map must name, and nobody else.
    fn others(self) -> [Self; 2] {
        match self {
            Self::A => [Self::B, Self::R],
            Self::B => [Self::A, Self::R],
            Self::R => [Self::A, Self::B],
        }
    }
    fn counterpart(self) -> Option<Self> {
        match self {
            Self::A => Some(Self::B),
            Self::B => Some(Self::A),
            Self::R => None,
        }
    }
    /// The roles a Neighbor READY is required from: A/B need the Relay, R needs both endpoints.
    fn neighbors(self) -> Vec<Self> {
        match self {
            Self::A | Self::B => vec![Self::R],
            Self::R => vec![Self::A, Self::B],
        }
    }
    fn owned(self) -> Ipv4Addr {
        match self {
            Self::A => A_IP,
            Self::B => B_IP,
            Self::R => R_IP,
        }
    }
    /// The fixed one-address bind of this role; the port is pinned, not ephemeral.
    fn binds(self) -> Vec<SocketAddr> {
        vec![SocketAddr::new(IpAddr::V4(self.owned()), OWN_PORT)]
    }
    /// The fixed public mapping the lab NAT really gives this role's private socket.
    fn public(self) -> Ipv4Addr {
        match self {
            Self::A => Ipv4Addr::new(192, 168, 170, 2),
            Self::B => Ipv4Addr::new(192, 168, 170, 3),
            Self::R => Ipv4Addr::new(192, 168, 170, 4),
        }
    }
    fn server_ips(self) -> [Ipv4Addr; 2] {
        match self {
            Self::A => [
                Ipv4Addr::new(192, 168, 170, 10),
                Ipv4Addr::new(192, 168, 170, 11),
            ],
            Self::B => [
                Ipv4Addr::new(192, 168, 170, 12),
                Ipv4Addr::new(192, 168, 170, 13),
            ],
            Self::R => [
                Ipv4Addr::new(192, 168, 170, 14),
                Ipv4Addr::new(192, 168, 170, 15),
            ],
        }
    }
    /// The four fixed observers this role asks from its one socket.
    fn servers(self) -> [SocketAddr; SERVERS_PER_ROLE] {
        let [low, high] = self.server_ips();
        let mut servers = [SocketAddr::new(IpAddr::V4(low), STUN_PORTS[0]); SERVERS_PER_ROLE];
        servers[1] = SocketAddr::new(IpAddr::V4(low), STUN_PORTS[1]);
        servers[2] = SocketAddr::new(IpAddr::V4(high), STUN_PORTS[0]);
        servers[3] = SocketAddr::new(IpAddr::V4(high), STUN_PORTS[1]);
        servers
    }
}

/// The one connection kind the parent may select for the `paths` phase. It never decides by itself
/// that a path is ready; it only names which adjacency the installed path must use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConnectionKind {
    Direct,
    Relayed,
}
impl ConnectionKind {
    fn name(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Relayed => "relayed",
        }
    }
    fn next(self, other: Role) -> Role {
        match self {
            Self::Direct => other,
            Self::Relayed => Role::R,
        }
    }
    /// The hops this role installs, starting at itself.
    fn hops(self, own: Role, other: Role) -> Vec<Role> {
        match self {
            Self::Direct => vec![own, other],
            Self::Relayed => vec![own, Role::R, other],
        }
    }
}

enum Outcome {
    Blocked(&'static str, String),
    Failed(&'static str, String),
}

pub fn run() -> Probe {
    let started = Instant::now();
    let mut state = State::default();
    match session(&mut state, started) {
        Ok(()) => state.report(Verdict::Pass, None, started),
        Err(Outcome::Blocked(code, reason)) => {
            state.report(Verdict::Blocked, Some((code, reason)), started)
        }
        Err(Outcome::Failed(code, reason)) => {
            state.report(Verdict::Fail, Some((code, reason)), started)
        }
    }
}

fn session(state: &mut State, started: Instant) -> Result<(), Outcome> {
    let role = Role::from_env().ok_or(Outcome::Blocked(
        "BAD_ROLE",
        format!("{ROLE_ENV} must be exactly A, B or R"),
    ))?;
    state.role = Some(role);
    // The owned namespace guard runs before any bind or public-key exchange. Its actual JSON is
    // the only isolation evidence this process reports; nothing is re-read from the environment.
    let isolation = super::probe::guard_isolation().map_err(|code| {
        Outcome::Blocked(
            code,
            "the owned namespace guard rejected this process".into(),
        )
    })?;
    state.isolation = Some(isolation);
    let identity = Identity::generate()
        .map_err(|error| Outcome::Failed("IDENTITY", format!("identity: {error:?}")))?;
    let public = identity.public();
    state.self_id = Some(identity.id());
    // The only bytes on stdout before the result are the local public bootstrap key.
    emit(&json!({
        "event": "ready",
        "scenario_id": SCENARIO,
        "role": role.name(),
        "public_key_hex": hex(&public),
    }))
    .map_err(|()| Outcome::Failed("READY_WRITE", "the ready line could not be written".into()))?;
    // One bounded stdin reader serves the config and every phase document; it is never joined.
    let lines = Lines::spawn();
    let wait_ms = CONFIG_WAIT_MS.min(DEADLINE_MS.saturating_sub(now_ms(started)));
    let line = lines.next(wait_ms).map_err(|code| {
        let code = if code == "DOCUMENT_TIMEOUT" {
            "CONFIG_TIMEOUT"
        } else {
            code
        };
        Outcome::Failed(code, "the controlled config was not received".into())
    })?;
    let config = config(&line, role, public)
        .map_err(|code| Outcome::Failed(code, "the controlled config was rejected".into()))?;
    // `network_id_hex` already is the 32-byte NetworkId of this cell; it is not hashed again.
    let mut trust = Trust::new(config.network);
    // Exactly this role's fixed permission and the two named roles of the cell; nothing else.
    trust.add(public, role.relay(), role.data());
    for (other, key) in &config.peers {
        trust.add(*key, other.relay(), other.data());
        state.peers.insert(*other, node_id(key));
    }
    let binds = role.binds();
    let mut node = Node::bind_in_scope(
        identity,
        trust,
        &binds,
        NetScope::IsolatedLab,
        Limits::default(),
    )
    .map_err(|error| Outcome::Failed("BIND", format!("bind: {error:?}")))?;
    let local_addrs = node
        .addresses()
        .map_err(|error| Outcome::Failed("LOCAL_ADDRESS", format!("local address: {error:?}")))?;
    if local_addrs.len() != binds.len()
        || local_addrs.iter().zip(&binds).any(|(actual, wanted)| {
            actual.ip() != wanted.ip() || (wanted.port() != 0 && actual.port() != wanted.port())
        })
    {
        return Err(Outcome::Failed(
            "BIND_ADDRESSES",
            format!("bound {local_addrs:?} instead of the fixed {:?}", binds),
        ));
    }
    state.local_addrs = local_addrs.clone();
    // Bind barrier: the harness waits for this line before configuring the next role.
    emit(&json!({
        "event": "bound",
        "scenario_id": SCENARIO,
        "role": role.name(),
        "socket": SOCKET,
        "local_addrs": local_addrs.iter().map(SocketAddr::to_string).collect::<Vec<_>>(),
        "isolation": state.isolation.clone(),
    }))
    .map_err(|()| Outcome::Failed("BOUND_WRITE", "the bound line could not be written".into()))?;
    // Four same-socket observations, then the fixed phase order. The partial set is reported as
    // measured even when a request or a reply is missing.
    let (observations, failure) = observe(&mut node, started, role);
    state.measured.observations = observations;
    emit(&json!({
        "event": "observed",
        "scenario_id": SCENARIO,
        "role": role.name(),
        "socket": SOCKET,
        "observations": state.measured.observations.iter().map(Obs::json).collect::<Vec<_>>(),
    }))
    .map_err(|()| {
        Outcome::Failed(
            "OBSERVED_WRITE",
            "the observed line could not be written".into(),
        )
    })?;
    if let Some(outcome) = failure {
        return Err(outcome);
    }
    observations_complete(role, &state.measured.observations)
        .map_err(|(code, reason)| Outcome::Failed(code, reason))?;
    let outcome = phases(
        &mut node,
        role,
        &state.peers,
        &lines,
        &mut state.measured,
        started,
    );
    // Every measured value is kept even when a phase failed: nothing is inferred from the spawn.
    state.measured.tested |= node.stats.noise_started > 0;
    state.measured.session_count = node.session_count();
    state.measured.session_epoch = role
        .counterpart()
        .and_then(|other| state.peers.get(&other).copied())
        .and_then(|id| node.session_epoch(id));
    state.measured.resources = Some(node.resources());
    state.measured.stats = Some(std::mem::take(&mut node.stats));
    outcome?;
    state
        .measured
        .verdict(Some(role))
        .map_err(|(code, reason)| Outcome::Failed(code, reason))
}

fn phases(
    node: &mut Node,
    role: Role,
    peers: &BTreeMap<Role, NodeId>,
    lines: &Lines,
    measured: &mut Measured,
    started: Instant,
) -> Result<(), Outcome> {
    hints_phase(node, role, peers, lines, measured, started)?;
    open_phase(node, role, lines, measured, started)?;
    direct_phase(node, role, peers, lines, measured, started)?;
    neighbor_phase(node, role, peers, lines, measured, started)?;
    let live = paths_phase(node, role, peers, lines, measured, started)?;
    data_phase(node, role, peers, lines, measured, started, live)?;
    // The next document decides the branch; the fixed eight-packet matrix run ends here.
    let next = peek(lines, node, started)?;
    match phase_name(&next).as_deref() {
        Some("finish") => finish_document(&next),
        Some("trigger_a") => {
            trigger_a_phase(node, role, peers, &next, measured, started)?;
            trigger_b_phase(node, role, peers, lines, measured, started)?;
            post_phase(node, role, peers, lines, measured, started)?;
            old_source_phase(node, role, lines, measured, started)?;
            verify_phase(node, role, peers, lines, measured, started)?;
            finish_phase(node, lines, started)
        }
        _ => Err(Outcome::Failed(
            "PHASE_ORDER",
            "after `data` only `finish` or `trigger_a` may follow".into(),
        )),
    }
}

/// A and B may preset only the address each of them observed itself; the Relay presets nothing,
/// because its own Cookie and Noise gate is what admits the two endpoints.
fn hints_phase(
    node: &mut Node,
    role: Role,
    peers: &BTreeMap<Role, NodeId>,
    lines: &Lines,
    measured: &mut Measured,
    started: Instant,
) -> Result<(), Outcome> {
    let document = document(lines, node, started, "hints")?;
    let endpoints = hints(&document)
        .map_err(|code| Outcome::Failed(code, "the hints document was rejected".into()))?;
    if let Some(other) = role.counterpart() {
        node.add_peer(peers[&other], vec![endpoints[&other]])
            .map_err(|error| {
                Outcome::Failed("PEER_ADD", format!("add_peer {}: {error:?}", other.name()))
            })?;
        node.add_peer(peers[&Role::R], vec![endpoints[&Role::R]])
            .map_err(|error| Outcome::Failed("PEER_ADD", format!("add_peer R: {error:?}")))?;
    }
    measured.hints = endpoints.clone();
    emit(&json!({
        "event": "hints",
        "scenario_id": SCENARIO,
        "role": role.name(),
        "endpoints": endpoints_json(&endpoints),
        "peers_added": match role.counterpart() {
            Some(other) => vec![other.name(), Role::R.name()],
            None => Vec::new(),
        },
    }))
    .map_err(|()| Outcome::Failed("HINTS_WRITE", "the hints line could not be written".into()))
}

/// One same-socket Binding request towards the counterpart's observed mapping. The remote is not a
/// STUN service, so no observation is invented: the running transaction simply ages out. This only
/// opens the local NAT filter for the direct attempt that follows.
fn open_phase(
    node: &mut Node,
    role: Role,
    lines: &Lines,
    measured: &mut Measured,
    started: Instant,
) -> Result<(), Outcome> {
    let document = document(lines, node, started, "open")?;
    only_phase(&document, "open")
        .map_err(|code| Outcome::Failed(code, "the open document was rejected".into()))?;
    let mut opening = Vec::new();
    if let Some(other) = role.counterpart() {
        let server = hint(measured, other)?;
        let (sent, error) = match node.begin_stun(SOCKET, server, now_ms(started)) {
            Ok(_) => (true, Value::Null),
            Err(error) => (false, Value::from(format!("{error:?}"))),
        };
        opening.push(json!({"server": server.to_string(), "sent": sent, "error": error}));
    }
    emit(&json!({
        "event": "opened",
        "scenario_id": SCENARIO,
        "role": role.name(),
        "opening": opening,
        // The whole same-socket request count, so the opening stays visible next to the four
        // observations instead of being folded into them.
        "stun_requests_total": node.stats.stun_requests,
    }))
    .map_err(|()| {
        Outcome::Failed(
            "OPENED_WRITE",
            "the opened line could not be written".into(),
        )
    })
}

/// Only A starts the direct Noise handshake; B only answers, so two initiators never collide with
/// `HOP_HANDSHAKE_BUSY`. A failure is recorded as the real timeout and the process keeps the same
/// Node, socket and session state for the Relay fallback that follows.
fn direct_phase(
    node: &mut Node,
    role: Role,
    peers: &BTreeMap<Role, NodeId>,
    lines: &Lines,
    measured: &mut Measured,
    started: Instant,
) -> Result<(), Outcome> {
    let document = document(lines, node, started, "direct")?;
    only_phase(&document, "direct")
        .map_err(|code| Outcome::Failed(code, "the direct document was rejected".into()))?;
    let begin = now_ms(started);
    let until = begin.saturating_add(DIRECT_WAIT_MS);
    let mut attempted = false;
    if role == Role::A {
        let other = Role::B;
        let target = hint(measured, other)?;
        node.begin_neighbor_on(peers[&other], SOCKET, target, WALL, begin)
            .map_err(|error| {
                Outcome::Failed("DIRECT_START", format!("begin_neighbor_on: {error:?}"))
            })?;
        attempted = true;
        measured.tested = true;
    }
    let ready = match role.counterpart() {
        Some(other) => wait_bounded(node, started, until, |node, _| {
            node.neighbor_epoch(peers[&other]).is_some()
        })
        .map_err(|error| Outcome::Failed("DIRECT_POLL", error))?,
        None => {
            pump_until(node, started, until)
                .map_err(|error| Outcome::Failed("DIRECT_POLL", error))?;
            false
        }
    };
    let mut epoch = None;
    if let Some(other) = role.counterpart()
        && let Some(found) = node.neighbor_epoch(peers[&other])
    {
        epoch = Some(found);
        measured.neighbor_epochs.insert(other, found);
    }
    measured.direct = DirectAttempt {
        attempted,
        ready,
        elapsed_ms: now_ms(started).saturating_sub(begin),
        epoch,
        // The only failure that is not fatal here is the real timeout of this attempt.
        failure: (role.counterpart().is_some() && !ready).then(|| "DIRECT_TIMEOUT".to_string()),
    };
    emit(&json!({
        "event": "direct",
        "scenario_id": SCENARIO,
        "role": role.name(),
        "attempted": measured.direct.attempted,
        "ready": measured.direct.ready,
        "neighbor_epoch": measured.direct.epoch.map(|epoch| hex(&epoch)),
        "elapsed_ms": measured.direct.elapsed_ms,
        "failure": measured.direct.failure,
        "stats": stats_json(&node.stats),
    }))
    .map_err(|()| {
        Outcome::Failed(
            "DIRECT_WRITE",
            "the direct line could not be written".into(),
        )
    })
}

/// A/B validate their own mapping towards the Relay and R admits them dynamically. A successful
/// direct adjacency is kept as the available fallback; it is never torn down here.
fn neighbor_phase(
    node: &mut Node,
    role: Role,
    peers: &BTreeMap<Role, NodeId>,
    lines: &Lines,
    measured: &mut Measured,
    started: Instant,
) -> Result<(), Outcome> {
    let document = document(lines, node, started, "neighbor")?;
    only_phase(&document, "neighbor")
        .map_err(|code| Outcome::Failed(code, "the neighbor document was rejected".into()))?;
    if role.counterpart().is_some() {
        let relay = hint(measured, Role::R)?;
        node.begin_neighbor_on(peers[&Role::R], SOCKET, relay, WALL, now_ms(started))
            .map_err(|error| {
                Outcome::Failed("NEIGHBOR_START", format!("begin_neighbor_on R: {error:?}"))
            })?;
        measured.tested = true;
    }
    let required = role.neighbors();
    let ready = wait(node, started, |node, _| {
        required
            .iter()
            .all(|other| node.neighbor_epoch(peers[other]).is_some())
    })
    .map_err(|error| Outcome::Failed("NEIGHBOR_POLL", error))?;
    for other in &required {
        if let Some(epoch) = node.neighbor_epoch(peers[other]) {
            measured.neighbor_epochs.insert(*other, epoch);
        }
    }
    if !ready {
        return Err(Outcome::Failed(
            "NEIGHBOR_TIMEOUT",
            format!(
                "Neighbor READY did not complete for {} before the deadline",
                names(&required)
            ),
        ));
    }
    if role == Role::R && !distinct_epochs(&measured.neighbor_epochs) {
        return Err(Outcome::Failed(
            "HOP_EPOCH_ALIASED",
            "the two Relay hop epochs must stay distinct".into(),
        ));
    }
    emit(&json!({
        "event": "neighbor_ready",
        "scenario_id": SCENARIO,
        "role": role.name(),
        "node_id": hex(&node.id()),
        "neighbor_epochs": epochs_json(&measured.neighbor_epochs),
    }))
    .map_err(|()| {
        Outcome::Failed(
            "NEIGHBOR_READY_WRITE",
            "the neighbor_ready line could not be written".into(),
        )
    })
}

/// One end-to-end Session, started by A alone, and one installed path per endpoint. The path only
/// counts as ready through the Installer's own `is_active` and the authoritative read-only
/// transport view; no STUN mapping and no phase field can set it.
fn paths_phase(
    node: &mut Node,
    role: Role,
    peers: &BTreeMap<Role, NodeId>,
    lines: &Lines,
    measured: &mut Measured,
    started: Instant,
) -> Result<Option<ReadyTransport>, Outcome> {
    let document = document(lines, node, started, "paths")?;
    let kind = connection_kind(&document)
        .map_err(|code| Outcome::Failed(code, "the paths document was rejected".into()))?;
    measured.connection_kind = Some(kind);
    let Some(other) = role.counterpart() else {
        // R forwards control frames for a relayed path and sources neither a Session nor a Path.
        emit(&json!({
            "event": "paths_ready",
            "scenario_id": SCENARIO,
            "role": role.name(),
            "connection_kind": kind.name(),
            "session_epoch": Value::Null,
            "session_count": node.session_count(),
            "path_active": false,
            "path_hops": Vec::<&'static str>::new(),
            "selected_transport": Value::Null,
        }))
        .map_err(|()| {
            Outcome::Failed(
                "PATHS_WRITE",
                "the paths_ready line could not be written".into(),
            )
        })?;
        return Ok(None);
    };
    let peer = peers[&other];
    // The route decides which adjacency both the handshake and the installed path use, so it is
    // set before the single end-to-end handshake is started.
    let next = kind.next(other);
    node.set_route(peer, peers[&next])
        .map_err(|error| Outcome::Failed("ROUTE_ADD", format!("set_route: {error:?}")))?;
    if role == Role::A {
        // The single end-to-end handshake of this cell; B only answers it.
        node.begin_session(peer, WALL, now_ms(started))
            .map_err(|error| {
                Outcome::Failed("SESSION_START", format!("begin_session: {error:?}"))
            })?;
    }
    let ready = wait(node, started, |node, _| node.session_epoch(peer).is_some())
        .map_err(|error| Outcome::Failed("SESSION_POLL", error))?;
    if !ready {
        return Err(Outcome::Failed(
            "SESSION_TIMEOUT",
            "end-to-end Session READY did not complete before the deadline".into(),
        ));
    }
    let epoch = node.session_epoch(peer).ok_or(Outcome::Failed(
        "SESSION_LOST",
        "the end-to-end Session disappeared".into(),
    ))?;
    measured.session_epoch = Some(epoch);
    measured.path_hops = kind.hops(role, other);
    let mut hops = vec![node.id()];
    match kind {
        ConnectionKind::Direct => hops.push(peer),
        ConnectionKind::Relayed => {
            hops.push(peers[&Role::R]);
            hops.push(peer);
        }
    }
    let path = node
        .install(hops, LEASE, WALL, now_ms(started))
        .map_err(|error| Outcome::Failed("PATH_INSTALL", format!("install: {error:?}")))?;
    let active = wait(node, started, |node, now| node.is_active(path, now))
        .map_err(|error| Outcome::Failed("PATH_POLL", error))?;
    if !active {
        return Err(Outcome::Failed(
            "PATH_INACTIVE",
            "the installed path never became active".into(),
        ));
    }
    measured.path_active = true;
    let live = node
        .path_transport(path, false, now_ms(started))
        .map_err(|error| Outcome::Failed("PATH_TRANSPORT", format!("path_transport: {error:?}")))?;
    if live.peer != peer || live.epoch != epoch {
        return Err(Outcome::Failed(
            "TRANSPORT_MISMATCH",
            "the transport view named a different peer or end-to-end epoch".into(),
        ));
    }
    if live.next_hop != peers[&next] {
        return Err(Outcome::Failed(
            "TRANSPORT_NEXT_HOP",
            format!("the transport view named a hop other than {}", next.name()),
        ));
    }
    if live.hop_epoch == epoch {
        return Err(Outcome::Failed(
            "EPOCH_ALIASED",
            "the end-to-end epoch must differ from the hop epoch".into(),
        ));
    }
    measured.transport = Some(snapshot(&live));
    emit(&json!({
        "event": "paths_ready",
        "scenario_id": SCENARIO,
        "role": role.name(),
        "connection_kind": kind.name(),
        "session_epoch": hex(&epoch),
        "session_count": node.session_count(),
        "path_active": measured.path_active,
        "path_hops": measured.path_hops.iter().map(|hop| hop.name()).collect::<Vec<_>>(),
        "selected_transport": measured.transport.as_ref().map(transport_snapshot_json),
    }))
    .map_err(|()| {
        Outcome::Failed(
            "PATHS_WRITE",
            "the paths_ready line could not be written".into(),
        )
    })?;
    Ok(Some(live))
}

/// Eight synthetic packets each way, verified byte for byte, by peer, by epoch, by sequence and by
/// the actual receiving socket. R never holds a business packet: it either forwards the sixteen
/// frames of a relayed path or stays at zero for a direct one. Only the Relay's own forwarded count
/// is read back here; the target is never written into the measurement.
fn data_phase(
    node: &mut Node,
    role: Role,
    peers: &BTreeMap<Role, NodeId>,
    lines: &Lines,
    measured: &mut Measured,
    started: Instant,
    live: Option<ReadyTransport>,
) -> Result<(), Outcome> {
    let document = document(lines, node, started, "data")?;
    only_phase(&document, "data")
        .map_err(|code| Outcome::Failed(code, "the data document was rejected".into()))?;
    let Some(other) = role.counterpart() else {
        let target = match measured.connection_kind {
            Some(ConnectionKind::Relayed) => FORWARDED,
            _ => 0,
        };
        wait_forwarded(node, started, target)
            .map_err(|error| Outcome::Failed("FORWARD_POLL", error))?;
        // The measurement is whatever the Relay really forwarded, even when it fell short.
        measured.forwarded = Some(node.stats.forwarded);
        if measured.forwarded != Some(target) {
            return Err(Outcome::Failed(
                "FORWARD_TIMEOUT",
                format!(
                    "forwarded {:?} of {target} DATA frames before the deadline",
                    measured.forwarded
                ),
            ));
        }
        emit(&json!({
            "event": "data",
            "scenario_id": SCENARIO,
            "role": role.name(),
            "sent": 0,
            "received": 0,
            "payload_verified": 0,
            "unique_sent_counters": 0,
            "unique_received_sequences": 0,
            "counter_contiguous": Value::Null,
            "epoch_stable": Value::Null,
            "forwarded": measured.forwarded,
            "wire_sent_data": node.stats.wire_sent_data,
        }))
        .map_err(|()| Outcome::Failed("DATA_WRITE", "the data line could not be written".into()))?;
        return Ok(());
    };
    let transport = live.ok_or(Outcome::Failed(
        "NO_PATH",
        "no active path transport to send on".into(),
    ))?;
    let path = transport.path;
    let peer = peers[&other];
    let mut block = Block::default();
    send_block(node, role, path, &DATA_SEQS, measured, started)?;
    let complete = receive_block(node, peer, other, &DATA_SEQS, measured, started, &mut block)
        .map_err(|error| Outcome::Failed("DATA_POLL", error))?;
    recount(measured);
    let stable = epoch_stable(measured);
    measured.epoch_stable = stable;
    emit(&json!({        "event": "data",
        "scenario_id": SCENARIO,
        "role": role.name(),
        "sent": measured.sent,
        "received": measured.received,
        "payload_verified": measured.payload_verified,
        "unique_sent_counters": measured.unique_sent_counters,
        "unique_received_sequences": measured.unique_received_sequences,
        "counter_contiguous": measured.counter_contiguous,
        "epoch_stable": measured.epoch_stable,
        "wire_sent_data": node.stats.wire_sent_data,
    }))
    .map_err(|()| Outcome::Failed("DATA_WRITE", "the data line could not be written".into()))?;
    block.judge("data", measured, &DATA_SEQS, complete, true)
}

/// One DATA frame of a fixed block, with its real wire Counter returned; the caller records it so a
/// phase that must justify a drop can report the actual Counter it spent.
fn send_seq(node: &mut Node, role: Role, path: PathId, seq: u8, now: u64) -> Result<u64, Outcome> {
    let packet = inner_packet(role, seq);
    let wire = node
        .send_ip(path, &packet, TTL, Some(false), now)
        .map_err(|error| Outcome::Failed("DATA_SEND", format!("send_ip seq {seq}: {error:?}")))?;
    let header = DataHeader::decode(&wire).map_err(|error| {
        Outcome::Failed("DATA_HEADER", format!("DataHeader::decode: {error:?}"))
    })?;
    Ok(header.counter)
}

/// Sends one fixed block on the already-resolved path, counting every frame it really sent.
fn send_block(
    node: &mut Node,
    role: Role,
    path: PathId,
    seqs: &[u8],
    measured: &mut Measured,
    started: Instant,
) -> Result<(), Outcome> {
    for seq in seqs {
        let counter = send_seq(node, role, path, *seq, now_ms(started))?;
        measured.sent_counters.push(counter);
        measured.sent += 1;
    }
    Ok(())
}

/// Drains whatever the Node really delivered and attributes it to one fixed block. A packet only
/// counts once, under its real `(epoch, sequence)`, so a repeat or a foreign tuple stays visible.
fn receive_block(
    node: &mut Node,
    peer: NodeId,
    other: Role,
    seqs: &[u8],
    measured: &mut Measured,
    started: Instant,
    block: &mut Block,
) -> Result<bool, String> {
    let expected: Vec<Vec<u8>> = seqs.iter().map(|seq| inner_packet(other, *seq)).collect();
    wait(node, started, |node, _| {
        while let Some(received) = node.receive_ip() {
            measured.received += 1;
            if received.peer != peer {
                block.foreign = true;
            }
            if received.socket != SOCKET {
                block.wrong_socket = true;
            }
            match expected
                .iter()
                .position(|packet| packet.as_slice() == received.packet.as_slice())
            {
                Some(index) => {
                    if !measured.received_set.insert((received.epoch, seqs[index])) {
                        block.duplicate = true;
                    }
                }
                None => block.unexpected = true,
            }
        }
        seqs.iter()
            .all(|seq| measured.received_set.iter().any(|(_, seen)| seen == seq))
    })
}

/// The raw Counters and deliveries turned into the counts the result reports; recomputed from the
/// measured values so no block can seed a number of its own.
fn recount(measured: &mut Measured) {
    measured.unique_sent_counters = measured.sent_counters.iter().collect::<BTreeSet<_>>().len();
    measured.counter_contiguous = counters_contiguous(&measured.sent_counters);
    measured.unique_received_sequences = measured.received_set.len();
    measured.payload_verified = measured.received_set.len() as u64;
    measured.epoch_stable = epoch_stable(measured);
}

/// Every Counter the run sent, unique and numbered `0..n` with no gap and no restart.
fn counters_contiguous(counters: &[u64]) -> bool {
    let unique = counters.iter().collect::<BTreeSet<_>>().len();
    let mut sorted = counters.to_vec();
    sorted.sort_unstable();
    unique == counters.len()
        && sorted
            .iter()
            .enumerate()
            .all(|(index, counter)| *counter == index as u64)
}

/// All deliveries must carry the one end-to-end epoch of this cell.
fn epoch_stable(measured: &Measured) -> bool {
    measured.session_epoch.is_some()
        && measured
            .received_set
            .iter()
            .all(|(epoch, _)| Some(*epoch) == measured.session_epoch)
}

/// Per-block bookkeeping only; the accumulated Counters and deliveries live in `Measured`.
#[derive(Default)]
struct Block {
    foreign: bool,
    wrong_socket: bool,
    duplicate: bool,
    unexpected: bool,
}

/// The faults a delivered block can produce, mapped to the code of the branch that hit it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    Timeout,
    Duplicate,
    Payload,
    Peer,
    Socket,
    Epoch,
}
impl Fault {
    /// `matrix` is the plain eight-packet branch; its codes stay the ones the first slice reported.
    fn outcome(self, matrix: bool, detail: String) -> Outcome {
        let code = match (self, matrix) {
            (Self::Timeout, true) => "DATA_TIMEOUT",
            (Self::Duplicate, true) => "DATA_DUPLICATE",
            (Self::Payload, true) => "PAYLOAD_MISMATCH",
            (Self::Peer, true) => "PEER_MISMATCH",
            (Self::Socket, true) => "SOCKET_MISMATCH",
            (Self::Epoch, true) => "EPOCH_UNSTABLE",
            (Self::Timeout, false) => "REBIND_TIMEOUT",
            (Self::Duplicate, false) => "REBIND_DELIVERY",
            (Self::Payload, false) => "REBIND_DELIVERY",
            (Self::Peer, false) => "REBIND_PEER",
            (Self::Socket, false) => "REBIND_SOCKET",
            (Self::Epoch, false) => "REBIND_EPOCH",
        };
        Outcome::Failed(code, detail)
    }
}
impl Block {
    /// One judgement for every block, so no phase can accept fewer packets than it claims.
    fn judge(
        &self,
        phase: &'static str,
        measured: &Measured,
        seqs: &[u8],
        complete: bool,
        matrix: bool,
    ) -> Result<(), Outcome> {
        let missing = seqs
            .iter()
            .filter(|seq| !measured.received_set.iter().any(|(_, seen)| seen == *seq))
            .count();
        if !complete {
            return Err(Fault::Timeout.outcome(
                matrix,
                format!(
                    "{phase}: {missing} of {} expected packets missing",
                    seqs.len()
                ),
            ));
        }
        if self.foreign {
            return Err(Fault::Peer.outcome(
                matrix,
                format!("{phase}: a delivery came from a foreign peer"),
            ));
        }
        if self.wrong_socket {
            return Err(Fault::Socket.outcome(
                matrix,
                format!("{phase}: a delivery did not arrive on socket {SOCKET}"),
            ));
        }
        if self.duplicate {
            return Err(
                Fault::Duplicate.outcome(matrix, format!("{phase}: a packet was delivered twice"))
            );
        }
        if self.unexpected {
            return Err(Fault::Payload.outcome(
                matrix,
                format!("{phase}: a delivered packet did not match the expected bytes"),
            ));
        }
        if !epoch_stable(measured) {
            return Err(Fault::Epoch.outcome(
                matrix,
                format!("{phase}: a delivery did not carry the current end-to-end epoch"),
            ));
        }
        Ok(())
    }
}

/// Waits until the Relay really forwarded `target` DATA frames; a shortfall is reported with the
/// measured value, never with the target it was hoping for.
fn wait_forwarded(node: &mut Node, started: Instant, target: u64) -> Result<(), String> {
    if target == 0 {
        return Ok(());
    }
    wait(node, started, |node, _| node.stats.forwarded >= target).map(|_| ())
}

/// The Path id of this endpoint; it never changes, not even across a remap.
fn path_id(measured: &Measured) -> Result<PathId, Outcome> {
    measured
        .transport
        .as_ref()
        .map(|view| view.path)
        .ok_or(Outcome::Failed(
            "NO_PATH",
            "no active path transport to send on".into(),
        ))
}

/// The current authoritative view, re-read from the Node through the same Path id.
fn endpoint_view(node: &Node, measured: &Measured, now: u64) -> Result<TransportSnapshot, Outcome> {
    let path = path_id(measured)?;
    node.path_transport(path, false, now)
        .map(|live| snapshot(&live))
        .map_err(|error| Outcome::Failed("PATH_TRANSPORT", format!("path_transport: {error:?}")))
}

/// The first field a remap is not allowed to touch, or `None` when only the remote tuple moved.
/// The generation here is the Path's own `u32` generation, not the Core transport `u64` CAS.
fn diff(before: &TransportSnapshot, after: &TransportSnapshot) -> Option<&'static str> {
    for (name, changed) in [
        ("path", before.path != after.path),
        ("peer", before.peer != after.peer),
        ("epoch", before.epoch != after.epoch),
        ("next_hop", before.next_hop != after.next_hop),
        ("hop_epoch", before.hop_epoch != after.hop_epoch),
        ("generation", before.generation != after.generation),
        ("label", before.label != after.label),
        ("socket", before.socket != after.socket),
        ("kind", before.kind != after.kind),
        ("local_addr", before.local_addr != after.local_addr),
    ] {
        if changed {
            return Some(name);
        }
    }
    None
}

/// A rebind only exists on a relayed path: the private Relay is what remaps, so a direct selection
/// is refused instead of being reported as an exercised branch.
/// Once committed, even the remote tuple must stay fixed during the old-source window.
fn steady_diff(before: &TransportSnapshot, after: &TransportSnapshot) -> Option<&'static str> {
    diff(before, after)
        .or_else(|| (before.remote_addr != after.remote_addr).then_some("remote_addr"))
}

fn require_relayed(measured: &Measured) -> Result<(), Outcome> {
    match measured.connection_kind {
        Some(ConnectionKind::Relayed) => Ok(()),
        _ => Err(Outcome::Failed(
            "REBIND_DIRECT_DENIED",
            "a remap branch requires the relayed connection kind".into(),
        )),
    }
}

/// Every field here was read back from the Node; a step that failed returned before writing this.
fn rebind_event(
    event: &'static str,
    role: Role,
    node: &Node,
    measured: &Measured,
    sent_now: usize,
    received_now: usize,
) -> Value {
    json!({
        "event": event,
        "scenario_id": SCENARIO,
        "role": role.name(),
        "sent_now": sent_now,
        "received_now": received_now,
        "sent": measured.sent,
        "received": measured.received,
        "payload_verified": measured.payload_verified,
        "commits": node.stats.rebind_commits,
        "rejected": node.stats.rebind_rejected,
        "forwarded": measured.forwarded,
        "remote_addr": measured.transport.as_ref().map(|view| view.remote_addr.to_string()),
        "remote_changed": measured.rebind.remote_changed,
        "live_candidates": node.resources().rebind_candidates,
        "live_probes": node.resources().rebind_probes,
        "window_ms": measured.rebind.old_source_ms,
        "steady_samples": measured.rebind.steady_samples,
        "credited_bytes": node.stats.rebind_credited_bytes,
        "probe_bytes": node.stats.rebind_probe_bytes,
    })
}

/// Only B sends the first trigger frame: the Relay's next DATA towards A is what carries the new
/// source tuple, so A alone can commit it. The frame itself is never a business delivery.
fn trigger_a_phase(
    node: &mut Node,
    role: Role,
    peers: &BTreeMap<Role, NodeId>,
    document: &Value,
    measured: &mut Measured,
    started: Instant,
) -> Result<(), Outcome> {
    only_phase(document, "trigger_a")
        .map_err(|code| Outcome::Failed(code, "the trigger_a document was rejected".into()))?;
    require_relayed(measured)?;
    measured.rebind.exercised = true;
    if measured.rebind.initial.is_none() {
        measured.rebind.initial = measured.transport.clone();
    }
    let initial = measured.rebind.initial.clone();
    if role != Role::R && initial.is_none() {
        return Err(Outcome::Failed(
            "NO_TRANSPORT",
            "the pre-remap transport view is missing".into(),
        ));
    }
    let mut sent_now = 0;
    match role {
        Role::B => {
            // The trigger frame is B's `seq 8`; its real Counter is reported, not assumed.
            let path = path_id(measured)?;
            let counter = send_seq(node, role, path, TRIGGER_SEQ, now_ms(started))?;
            measured.sent_counters.push(counter);
            measured.sent += 1;
            measured.rebind.trigger_dropped += 1;
            sent_now = 1;
            if node.stats.rebind_commits != 0 {
                return Err(Outcome::Failed(
                    "TRIGGER_A_COMMIT",
                    format!(
                        "B committed {} tuples before its own trigger",
                        node.stats.rebind_commits
                    ),
                ));
            }
        }
        Role::A => {
            if node.stats.rebind_commits != 0 {
                return Err(Outcome::Failed(
                    "TRIGGER_A_COMMIT",
                    "A had already committed a tuple before the remap".into(),
                ));
            }
            let until = now_ms(started).saturating_add(REBIND_WAIT_MS);
            let committed = wait_bounded(node, started, until, |node, _| {
                node.stats.rebind_commits > 0
            })
            .map_err(|error| Outcome::Failed("REBIND_POLL", error))?;
            if !committed {
                return Err(
                    Fault::Timeout.outcome(false, "trigger_a: no rebind commit was reached".into())
                );
            }
            // The trigger frame is a probe, never business state.
            if measured.received != PACKETS as u64 || node.resources().inbox > 0 {
                return Err(Outcome::Failed(
                    "REBIND_DELIVERY",
                    format!(
                        "trigger_a: {} business deliveries and {} queued packets",
                        measured.received,
                        node.resources().inbox
                    ),
                ));
            }
        }
        Role::R => {
            if node.stats.rebind_commits != 0 || node.stats.rebind_probes != 0 {
                return Err(Outcome::Failed(
                    "RELAY_REBIND",
                    "the Relay must own no remap state".into(),
                ));
            }
            wait_forwarded(node, started, FORWARDED_TRIGGER_A)
                .map_err(|error| Outcome::Failed("REBIND_POLL", error))?;
            measured.forwarded = Some(node.stats.forwarded);
            if measured.forwarded != Some(FORWARDED_TRIGGER_A) {
                return Err(Fault::Timeout.outcome(
                    false,
                    format!(
                        "trigger_a: forwarded {:?} of {FORWARDED_TRIGGER_A} DATA frames",
                        measured.forwarded
                    ),
                ));
            }
        }
    }
    if role == Role::A {
        commit_step(
            node,
            peers[&Role::B],
            initial.as_ref().expect("endpoint role checked"),
            measured,
            "trigger_a",
            started,
        )?;
    } else if role == Role::B && node.stats.rebind_commits != 0 {
        // B's own tuple only moves on the Relay's next DATA towards B, which is trigger_b.
        return Err(Outcome::Failed(
            "REBIND_COMMIT_COUNT",
            format!(
                "trigger_a: B holds {} commits before its own trigger",
                node.stats.rebind_commits
            ),
        ));
    }
    recount(measured);
    emit(&rebind_event(
        "trigger_a",
        role,
        node,
        measured,
        sent_now,
        measured.received as usize,
    ))
    .map_err(|()| {
        Outcome::Failed(
            "TRIGGER_A_WRITE",
            "the trigger_a line could not be written".into(),
        )
    })
}

/// The commit side of a remap step: the new tuple must be the only thing that moved, and the
/// end-to-end epoch the view reports must still be the Node's current one.
fn commit_step(
    node: &mut Node,
    peer: NodeId,
    initial: &TransportSnapshot,
    measured: &mut Measured,
    phase: &'static str,
    started: Instant,
) -> Result<(), Outcome> {
    if node.stats.rebind_commits != 1 {
        return Err(Outcome::Failed(
            "REBIND_COMMIT_COUNT",
            format!(
                "{phase}: {} commits instead of exactly one",
                node.stats.rebind_commits
            ),
        ));
    }
    let current = endpoint_view(node, measured, now_ms(started))?;
    if let Some(field) = diff(initial, &current) {
        return Err(Outcome::Failed(
            "REBIND_CONTEXT",
            format!("{phase}: the `{field}` field changed during the remap"),
        ));
    }
    if current.remote_addr == initial.remote_addr {
        return Err(Outcome::Failed(
            "REBIND_NOT_MOVED",
            format!("{phase}: the remote tuple did not change"),
        ));
    }
    if node.session_epoch(peer) != Some(current.epoch) {
        return Err(Outcome::Failed(
            "REBIND_EPOCH",
            format!("{phase}: the view names an epoch the Node no longer holds"),
        ));
    }
    measured.rebind.remote_changed = true;
    measured.rebind.current = Some(current.clone());
    measured.transport = Some(current);
    Ok(())
}

/// Only A sends the second trigger frame; the Relay's next DATA towards B carries the new tuple, so
/// B alone can commit it while A's own view stays exactly as it was.
fn trigger_b_phase(
    node: &mut Node,
    role: Role,
    peers: &BTreeMap<Role, NodeId>,
    lines: &Lines,
    measured: &mut Measured,
    started: Instant,
) -> Result<(), Outcome> {
    let document = document(lines, node, started, "trigger_b")?;
    only_phase(&document, "trigger_b")
        .map_err(|code| Outcome::Failed(code, "the trigger_b document was rejected".into()))?;
    require_relayed(measured)?;
    let initial = measured.rebind.initial.clone();
    if role != Role::R && initial.is_none() {
        return Err(Outcome::Failed(
            "NO_TRANSPORT",
            "the pre-remap transport view is missing".into(),
        ));
    }
    let mut sent_now = 0;
    match role {
        Role::A => {
            let path = path_id(measured)?;
            let counter = send_seq(node, role, path, TRIGGER_SEQ, now_ms(started))?;
            measured.sent_counters.push(counter);
            measured.sent += 1;
            measured.rebind.trigger_dropped += 1;
            sent_now = 1;
        }
        Role::B => {
            let until = now_ms(started).saturating_add(REBIND_WAIT_MS);
            let committed = wait_bounded(node, started, until, |node, _| {
                node.stats.rebind_commits > 0
            })
            .map_err(|error| Outcome::Failed("REBIND_POLL", error))?;
            if !committed {
                return Err(
                    Fault::Timeout.outcome(false, "trigger_b: no rebind commit was reached".into())
                );
            }
            // The second trigger frame is a probe for B, so nothing may be delivered here either.
            if measured.received != PACKETS as u64 || node.resources().inbox > 0 {
                return Err(Outcome::Failed(
                    "REBIND_DELIVERY",
                    format!(
                        "trigger_b: {} business deliveries and {} queued packets",
                        measured.received,
                        node.resources().inbox
                    ),
                ));
            }
        }
        Role::R => {
            wait_forwarded(node, started, FORWARDED_TRIGGER_B)
                .map_err(|error| Outcome::Failed("REBIND_POLL", error))?;
            measured.forwarded = Some(node.stats.forwarded);
            if measured.forwarded != Some(FORWARDED_TRIGGER_B) {
                return Err(Fault::Timeout.outcome(
                    false,
                    format!(
                        "trigger_b: forwarded {:?} of {FORWARDED_TRIGGER_B} DATA frames",
                        measured.forwarded
                    ),
                ));
            }
        }
    }
    if role == Role::B {
        commit_step(
            node,
            peers[&Role::A],
            initial.as_ref().expect("endpoint role checked"),
            measured,
            "trigger_b",
            started,
        )?;
    } else if role == Role::A {
        // A already committed; a second commit would mean the context was rebuilt.
        if node.stats.rebind_commits != 1 {
            return Err(Outcome::Failed(
                "REBIND_COMMIT_COUNT",
                format!("trigger_b: A holds {} commits", node.stats.rebind_commits),
            ));
        }
    }
    recount(measured);
    emit(&rebind_event(
        "trigger_b",
        role,
        node,
        measured,
        sent_now,
        measured.received as usize,
    ))
    .map_err(|()| {
        Outcome::Failed(
            "TRIGGER_B_WRITE",
            "the trigger_b line could not be written".into(),
        )
    })
}

/// The business block after the remap: eight more packets each way on the committed tuple.
fn post_phase(
    node: &mut Node,
    role: Role,
    peers: &BTreeMap<Role, NodeId>,
    lines: &Lines,
    measured: &mut Measured,
    started: Instant,
) -> Result<(), Outcome> {
    let document = document(lines, node, started, "post")?;
    only_phase(&document, "post")
        .map_err(|code| Outcome::Failed(code, "the post document was rejected".into()))?;
    require_relayed(measured)?;
    let mut sent_now = 0;
    match role.counterpart() {
        Some(other) => {
            let path = path_id(measured)?;
            let mut block = Block::default();
            send_block(node, role, path, &POST_SEQS, measured, started)?;
            sent_now = POST_SEQS.len();
            let complete = receive_block(
                node,
                peers[&other],
                other,
                &POST_SEQS,
                measured,
                started,
                &mut block,
            )
            .map_err(|error| Outcome::Failed("REBIND_POLL", error))?;
            recount(measured);
            block.judge("post", measured, &POST_SEQS, complete, false)?;
        }
        None => {
            wait_forwarded(node, started, FORWARDED_POST)
                .map_err(|error| Outcome::Failed("REBIND_POLL", error))?;
            measured.forwarded = Some(node.stats.forwarded);
            if measured.forwarded != Some(FORWARDED_POST) {
                return Err(Fault::Timeout.outcome(
                    false,
                    format!(
                        "post: forwarded {:?} of {FORWARDED_POST} DATA frames",
                        measured.forwarded
                    ),
                ));
            }
        }
    }
    emit(&rebind_event(
        "post",
        role,
        node,
        measured,
        sent_now,
        measured.received as usize,
    ))
    .map_err(|()| Outcome::Failed("POST_WRITE", "the post line could not be written".into()))
}

/// The old source window: the retained old external socket is replayed at A while the candidates
/// expire. Nothing may be delivered, and no Context may move back, so nine real seconds of polling
/// is the evidence, not a flag.
fn old_source_phase(
    node: &mut Node,
    role: Role,
    lines: &Lines,
    measured: &mut Measured,
    started: Instant,
) -> Result<(), Outcome> {
    let document = document(lines, node, started, "old_source")?;
    only_phase(&document, "old_source")
        .map_err(|code| Outcome::Failed(code, "the old_source document was rejected".into()))?;
    require_relayed(measured)?;
    let begin = now_ms(started);
    let until = now_ms(started).saturating_add(OLD_SOURCE_MS);
    let before = measured.transport.clone();
    let received = measured.received;
    let mut extra = None::<u64>;
    let mut moved = None::<&'static str>;
    let mut lost = false;
    let mut current = before.clone();
    loop {
        let now = pump(node, started).map_err(|error| Outcome::Failed("REBIND_POLL", error))?;
        measured.rebind.steady_samples += 1;
        // A packet queued on this node is business state the old source must not be able to create.
        let inbox = node.resources().inbox;
        if extra.is_none() && inbox > 0 {
            extra = Some(inbox as u64);
        }
        if role != Role::R {
            // The current tuple must stay readable for the whole window; a vanished view is a
            // real failure, not a value to carry forward.
            match endpoint_view(node, measured, now) {
                Ok(view) => {
                    if let Some(field) = before
                        .as_ref()
                        .and_then(|before| steady_diff(before, &view))
                    {
                        moved = Some(field);
                    }
                    current = Some(view);
                }
                Err(_) => lost = true,
            }
        }
        if now >= until.min(DEADLINE_MS) {
            break;
        }
        std::thread::sleep(Duration::from_millis(STEP_MS));
    }
    measured.transport = current.clone();
    measured.rebind.current = current;
    measured.rebind.old_source_ms = now_ms(started).saturating_sub(begin);
    if measured.rebind.old_source_ms < OLD_SOURCE_MS {
        return Err(Outcome::Failed(
            "OLD_SOURCE_SHORT",
            "the old-source observation was cut short by the process deadline".into(),
        ));
    }
    if lost {
        return Err(Outcome::Failed(
            "PATH_TRANSPORT",
            "old_source: the committed transport view was not readable for the whole window".into(),
        ));
    }
    if let Some(queued) = extra {
        return Err(Outcome::Failed(
            "REBIND_OLD_SOURCE",
            format!("old_source: {queued} packets were delivered from the old source"),
        ));
    }
    if measured.received != received {
        return Err(Outcome::Failed(
            "REBIND_OLD_SOURCE",
            format!(
                "old_source: {} deliveries arrived instead of {received}",
                measured.received
            ),
        ));
    }
    if let Some(field) = moved {
        return Err(Outcome::Failed(
            "REBIND_CONTEXT",
            format!("old_source: the `{field}` field moved"),
        ));
    }
    if role != Role::R {
        if node.stats.rebind_commits != 1 {
            return Err(Outcome::Failed(
                "REBIND_COMMIT_COUNT",
                format!(
                    "old_source: {} commits instead of one",
                    node.stats.rebind_commits
                ),
            ));
        }
        let resources = node.resources();
        if resources.rebind_candidates != 0 || resources.rebind_probes != 0 {
            return Err(Outcome::Failed(
                "REBIND_LEFTOVER",
                format!(
                    "old_source: {} candidates and {} probes survived the 5s TTL",
                    resources.rebind_candidates, resources.rebind_probes
                ),
            ));
        }
        if resources.rebind_seats == 0 || resources.rebind_selected == 0 {
            return Err(Outcome::Failed(
                "REBIND_SEAT",
                "old_source: the committed seat and selection were not retained".into(),
            ));
        }
    }
    recount(measured);
    emit(&rebind_event(
        "old_source",
        role,
        node,
        measured,
        0,
        measured.received as usize,
    ))
    .map_err(|()| {
        Outcome::Failed(
            "OLD_SOURCE_WRITE",
            "the old_source line could not be written".into(),
        )
    })
}

/// One more packet each way on the committed tuple, so the new path is proven still usable.
fn verify_phase(
    node: &mut Node,
    role: Role,
    peers: &BTreeMap<Role, NodeId>,
    lines: &Lines,
    measured: &mut Measured,
    started: Instant,
) -> Result<(), Outcome> {
    let document = document(lines, node, started, "verify")?;
    only_phase(&document, "verify")
        .map_err(|code| Outcome::Failed(code, "the verify document was rejected".into()))?;
    require_relayed(measured)?;
    let seqs = [VERIFY_SEQ];
    let mut sent_now = 0;
    match role.counterpart() {
        Some(other) => {
            let path = path_id(measured)?;
            let mut block = Block::default();
            send_block(node, role, path, &seqs, measured, started)?;
            sent_now = 1;
            let complete = receive_block(
                node,
                peers[&other],
                other,
                &seqs,
                measured,
                started,
                &mut block,
            )
            .map_err(|error| Outcome::Failed("REBIND_POLL", error))?;
            recount(measured);
            block.judge("verify", measured, &seqs, complete, false)?;
        }
        None => {
            wait_forwarded(node, started, FORWARDED_REBIND)
                .map_err(|error| Outcome::Failed("REBIND_POLL", error))?;
            measured.forwarded = Some(node.stats.forwarded);
            if measured.forwarded != Some(FORWARDED_REBIND) {
                return Err(Fault::Timeout.outcome(
                    false,
                    format!(
                        "verify: forwarded {:?} of {FORWARDED_REBIND} DATA frames",
                        measured.forwarded
                    ),
                ));
            }
        }
    }
    emit(&rebind_event(
        "verify",
        role,
        node,
        measured,
        sent_now,
        measured.received as usize,
    ))
    .map_err(|()| {
        Outcome::Failed(
            "VERIFY_WRITE",
            "the verify line could not be written".into(),
        )
    })
}

fn finish_phase(node: &mut Node, lines: &Lines, started: Instant) -> Result<(), Outcome> {
    let document = document(lines, node, started, "finish")?;
    finish_document(&document)
}

fn finish_document(document: &Value) -> Result<(), Outcome> {
    only_phase(document, "finish")
        .map_err(|code| Outcome::Failed(code, "the finish document was rejected".into()))
}

/// Everything the result line may report; every field keeps the value that was measured.
#[derive(Default)]
struct Measured {
    tested: bool,
    observations: Vec<Obs>,
    hints: BTreeMap<Role, SocketAddr>,
    neighbor_epochs: BTreeMap<Role, EpochId>,
    direct: DirectAttempt,
    session_epoch: Option<EpochId>,
    session_count: usize,
    path_active: bool,
    path_hops: Vec<Role>,
    transport: Option<TransportSnapshot>,
    connection_kind: Option<ConnectionKind>,
    sent: u64,
    received: u64,
    /// Every Counter this endpoint really sent, in send order; the counts below are derived.
    sent_counters: Vec<u64>,
    /// Every delivery this endpoint really received, as `(epoch, sequence)`; the counts are derived.
    received_set: BTreeSet<(EpochId, u8)>,
    unique_sent_counters: usize,
    counter_contiguous: bool,
    unique_received_sequences: usize,
    payload_verified: u64,
    epoch_stable: bool,
    /// What the Relay really forwarded: sixteen for the plain run, thirty-six after a remap.
    forwarded: Option<u64>,
    rebind: Rebind,
    stats: Option<Stats>,
    resources: Option<Resources>,
}

/// The remap branch as it actually ran. Nothing here is filled in unless a phase measured it; every
/// Counter, seat and probe count is read from the Node's own snapshot in the result instead.
#[derive(Default)]
struct Rebind {
    /// Set once the remap branch was entered; it says the branch ran, not that it succeeded.
    exercised: bool,
    initial: Option<TransportSnapshot>,
    current: Option<TransportSnapshot>,
    remote_changed: bool,
    /// The measured length of the old-source window, not its configured bound.
    old_source_ms: u64,
    steady_samples: u64,
    /// The trigger frames this endpoint spent that were never delivered as business traffic.
    trigger_dropped: u64,
}
impl Measured {
    /// One place decides what a PASS claims, so no reporting shortcut can substitute for a fact.
    fn verdict(&self, role: Option<Role>) -> Result<(), (&'static str, String)> {
        let role = role.ok_or(("NO_ROLE", "the role is unknown".to_string()))?;
        require(
            self.tested,
            "NOT_TESTED",
            "no real protocol attempt was recorded",
        )?;
        observations_complete(role, &self.observations)?;
        require(
            self.hints.len() == 3,
            "HINTS_MISSING",
            "the three observed endpoints were not accepted",
        )?;
        let kind = self.connection_kind.ok_or((
            "NO_CONNECTION_KIND",
            "no connection kind was selected".to_string(),
        ))?;
        let stats = self.stats.as_ref();
        let resources = self.resources.as_ref();
        match role {
            Role::R => {
                require(
                    self.neighbor_epochs.len() == 2
                        && resources.is_some_and(|resources| resources.neighbors == 2),
                    "RELAY_NEIGHBORS",
                    "the Relay must hold exactly its two admitted Neighbors",
                )?;
                require(
                    resources.is_some_and(|resources| resources.hop_epochs == 2),
                    "RELAY_HOP_EPOCHS",
                    "the Relay must hold two Neighbor hop epochs",
                )?;
                require(
                    distinct_epochs(&self.neighbor_epochs),
                    "HOP_EPOCH_ALIASED",
                    "the two Relay hop epochs must stay distinct",
                )?;
                require(
                    self.session_count == 0 && self.session_epoch.is_none(),
                    "RELAY_SESSION",
                    "the Relay must hold no business Session",
                )?;
                require(
                    !self.path_active && self.path_hops.is_empty() && self.transport.is_none(),
                    "RELAY_PATH",
                    "the Relay must not source a Path",
                )?;
                require(
                    stats.is_some_and(|stats| stats.sent_data == 0 && stats.delivered == 0),
                    "RELAY_BUSINESS",
                    "the Relay must not send or deliver business DATA",
                )?;
                require(
                    self.sent == 0 && self.received == 0 && self.payload_verified == 0,
                    "RELAY_DATA",
                    "the Relay must not report business packet counts",
                )?;
                require(
                    resources
                        .is_some_and(|resources| resources.inbox == 0 && resources.sessions == 0),
                    "RELAY_INBOX",
                    "the Relay must not hold a delivered packet or a Session",
                )?;
                // Strict, never `>=` and never the Relay's own `forwarded` field read back: the
                // plain run is sixteen frames, a direct one none, and the remap branch thirty-six.
                let expected = if self.rebind.exercised {
                    FORWARDED_REBIND
                } else {
                    match kind {
                        ConnectionKind::Relayed => FORWARDED,
                        ConnectionKind::Direct => 0,
                    }
                };
                require(
                    stats.is_some_and(|stats| {
                        stats.forwarded == expected && stats.wire_sent_data == expected
                    }),
                    "RELAY_FORWARDED",
                    "the Relay did not forward exactly the frames of the selected kind",
                )?;
                require(
                    self.forwarded == stats.map(|stats| stats.forwarded),
                    "RELAY_MEASUREMENT_MISMATCH",
                    "the reported forwarding measurement differs from the actual Node snapshot",
                )?;
                // The Relay owns no remap state of its own; the parent's NAT does the remapping.
                require(
                    stats
                        .is_some_and(|stats| stats.rebind_commits == 0 && stats.rebind_probes == 0),
                    "RELAY_REBIND",
                    "the Relay must own no remap state",
                )?;
            }
            Role::A | Role::B => {
                require(
                    self.stats.is_some(),
                    "NO_STATS",
                    "the real statistics snapshot is missing",
                )?;
                require(
                    self.neighbor_epochs.contains_key(&Role::R),
                    "NO_NEIGHBOR_EPOCH",
                    "the Relay Neighbor epoch is missing",
                )?;
                require(
                    self.session_epoch.is_some(),
                    "NO_SESSION_EPOCH",
                    "the end-to-end Session epoch is missing",
                )?;
                require(
                    self.session_count == 1,
                    "SESSION_COUNT",
                    "exactly one end-to-end Session is required",
                )?;
                require(
                    self.path_active,
                    "PATH_INACTIVE",
                    "the installed path never became active",
                )?;
                require(
                    self.transport.is_some(),
                    "NO_TRANSPORT",
                    "the authoritative transport view is missing",
                )?;
                let other = role.counterpart().expect("endpoint role");
                require(
                    self.path_hops == kind.hops(role, other),
                    "PATH_HOPS",
                    "the installed hops do not match the selected kind",
                )?;
                require(
                    role != Role::A || self.direct.attempted,
                    "DIRECT_NOT_ATTEMPTED",
                    "A must have attempted the direct adjacency",
                )?;
                require(
                    kind != ConnectionKind::Direct || self.direct.ready,
                    "DIRECT_NOT_READY",
                    "a direct path was selected without a validated A/B adjacency",
                )?;
                if self.rebind.exercised {
                    return self.rebind_verdict(stats, resources);
                }
                // A plain run may not carry any remap evidence at all.
                require(
                    self.rebind.initial.is_none()
                        && self.rebind.current.is_none()
                        && !self.rebind.remote_changed,
                    "REBIND_UNEXERCISED",
                    "a plain run reported remap state",
                )?;
                require(
                    self.sent == PACKETS as u64
                        && self.received == PACKETS as u64
                        && self.payload_verified == PACKETS as u64,
                    "DATA_COUNT",
                    "the measured packet counts are not eight per direction",
                )?;
                require(
                    self.unique_sent_counters == PACKETS && self.counter_contiguous,
                    "COUNTER_INVALID",
                    "the sent Counters were not eight unique, contiguous values",
                )?;
                require(
                    self.unique_received_sequences == PACKETS,
                    "SEQUENCE_INVALID",
                    "the received packets were not eight unique sequences",
                )?;
                require(
                    self.epoch_stable,
                    "EPOCH_UNSTABLE",
                    "a delivery did not carry the stable end-to-end epoch",
                )?;
            }
        }
        Ok(())
    }

    /// The remap branch for an endpoint: nothing here is asked of a plain eight-packet run, and a
    /// plain run may not claim any of it either. Every count is read back from the Node snapshot.
    fn rebind_verdict(
        &self,
        stats: Option<&Stats>,
        resources: Option<&Resources>,
    ) -> Result<(), (&'static str, String)> {
        let rebind = &self.rebind;
        require(
            rebind.old_source_ms >= OLD_SOURCE_MS && rebind.steady_samples > 0,
            "OLD_SOURCE_SHORT",
            "the full old-source observation window is missing",
        )?;
        require(
            self.connection_kind == Some(ConnectionKind::Relayed),
            "REBIND_DIRECT_DENIED",
            "the remap branch requires the relayed connection kind",
        )?;
        let initial = rebind.initial.as_ref().ok_or((
            "REBIND_CONTEXT",
            "the pre-remap transport view is missing".to_string(),
        ))?;
        let current = rebind.current.as_ref().ok_or((
            "REBIND_CONTEXT",
            "the post-remap transport view is missing".to_string(),
        ))?;
        if let Some(field) = diff(initial, current) {
            return Err((
                "REBIND_CONTEXT",
                format!("the `{field}` field changed during the remap"),
            ));
        }
        require(
            rebind.remote_changed && current.remote_addr != initial.remote_addr,
            "REBIND_NOT_MOVED",
            "the remote tuple did not change",
        )?;
        require(
            self.session_epoch == Some(current.epoch),
            "NO_SESSION_EPOCH",
            "the view names an epoch the Node no longer holds",
        )?;
        require(
            stats.is_some_and(|stats| stats.rebind_commits == 1),
            "REBIND_COMMIT_COUNT",
            "exactly one rebind commit is required per endpoint",
        )?;
        // The candidates and probes must have expired; the committed seat stays.
        require(
            resources.is_some_and(|resources| {
                resources.rebind_candidates == 0
                    && resources.rebind_probes == 0
                    && resources.rebind_seats > 0
                    && resources.rebind_selected > 0
            }),
            "REBIND_LEFTOVER",
            "a candidate or probe outlived the window, or the committed seat is gone",
        )?;
        require(
            self.sent == REBIND_SENT
                && self.received == REBIND_RECEIVED
                && self.payload_verified == REBIND_RECEIVED
                && self.rebind.trigger_dropped == 1,
            "DATA_COUNT",
            "the remap branch must end at 18 sends, 17 deliveries and one dropped trigger",
        )?;
        require(
            self.sent_counters.len() as u64 == REBIND_SENT
                && self.unique_sent_counters as u64 == REBIND_SENT
                && self.counter_contiguous,
            "COUNTER_INVALID",
            "the sent Counters were not eighteen unique, contiguous values",
        )?;
        require(
            self.unique_received_sequences as u64 == REBIND_RECEIVED,
            "SEQUENCE_INVALID",
            "the deliveries were not seventeen unique sequences",
        )?;
        // The trigger sequences were spent and never delivered as business traffic.
        require(
            !self.received_set.iter().any(|(_, seq)| *seq == TRIGGER_SEQ),
            "REBIND_DELIVERY",
            "the trigger sequence was delivered as business traffic",
        )
    }
}

/// The attempt itself, with the real duration and the exact failure the timeout produced.
#[derive(Default)]
struct DirectAttempt {
    attempted: bool,
    ready: bool,
    elapsed_ms: u64,
    epoch: Option<EpochId>,
    failure: Option<String>,
}

/// A read-only copy of the transport view taken once the path was active; it is a report, never a
/// source of permission.
#[derive(Clone, Debug)]
struct TransportSnapshot {
    path: PathId,
    peer: NodeId,
    epoch: EpochId,
    next_hop: NodeId,
    hop_epoch: EpochId,
    generation: u32,
    label: u16,
    socket: usize,
    kind: String,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    expires_at: u64,
}

#[derive(Default)]
struct State {
    role: Option<Role>,
    self_id: Option<NodeId>,
    peers: BTreeMap<Role, NodeId>,
    isolation: Option<Value>,
    local_addrs: Vec<SocketAddr>,
    measured: Measured,
}
impl State {
    fn report(
        self,
        verdict: Verdict,
        error: Option<(&'static str, String)>,
        started: Instant,
    ) -> Probe {
        let elapsed_ms = now_ms(started);
        // The last word on the total wall: a PASS is impossible once the deadline is spent.
        if verdict == Verdict::Pass && elapsed_ms > DEADLINE_MS {
            let error = Some((
                "DEADLINE_EXCEEDED",
                format!("the run finished after {elapsed_ms}ms"),
            ));
            return Probe {
                verdict: Verdict::Fail,
                report: self.result(Verdict::Fail, error, elapsed_ms),
            };
        }
        let report = self.result(verdict, error, elapsed_ms);
        Probe { verdict, report }
    }

    fn result(
        &self,
        verdict: Verdict,
        error: Option<(&'static str, String)>,
        elapsed_ms: u64,
    ) -> Value {
        let (code, reason) = match error {
            Some((code, reason)) => (Value::from(code), Value::from(reason)),
            None => (Value::Null, Value::Null),
        };
        let measured = &self.measured;
        let rebind = json!({
            "exercised": measured.rebind.exercised,
            "initial_transport": measured
                .rebind
                .initial
                .as_ref()
                .map(transport_snapshot_json),
            "current_transport": measured
                .rebind
                .current
                .as_ref()
                .map(transport_snapshot_json),
            "remote_changed": measured.rebind.remote_changed,
            "trigger_dropped": measured.rebind.trigger_dropped,
            "old_source_window_ms": measured.rebind.old_source_ms,
            // These are the Node's own counts, never constants of this report.
            "commits": measured.stats.as_ref().map(|stats| stats.rebind_commits),
            "rejected": measured.stats.as_ref().map(|stats| stats.rebind_rejected),
            "probes": measured.stats.as_ref().map(|stats| stats.rebind_probes),
            "probe_bytes": measured.stats.as_ref().map(|stats| stats.rebind_probe_bytes),
            "candidates_live": measured
                .resources
                .as_ref()
                .map(|resources| resources.rebind_candidates),
            "probes_live": measured
                .resources
                .as_ref()
                .map(|resources| resources.rebind_probes),
            "seats": measured.resources.as_ref().map(|resources| resources.rebind_seats),
            "selected": measured
                .resources
                .as_ref()
                .map(|resources| resources.rebind_selected),
        });
        json!({
            "event": "result",
            "scenario_id": SCENARIO,
            "role": self.role.map(Role::name),
            "status": verdict.name(),
            "error_code": code,
            "reason": reason,
            "node_id": self.self_id.map(|id| hex(&id)),
            "peer_node_ids": nodes_json(&self.peers),
            "neighbor_epochs": epochs_json(&measured.neighbor_epochs),
            "local_addrs": self.local_addrs.iter().map(SocketAddr::to_string).collect::<Vec<_>>(),
            "isolation": self.isolation.clone(),
            "session_epoch": measured.session_epoch.map(|epoch| hex(&epoch)),
            "session_count": measured.session_count,
            "path_active": measured.path_active,
            "path_id": measured.transport.as_ref().map(|transport| hex(&transport.path)),
            "path_hops": measured.path_hops.iter().map(|hop| hop.name()).collect::<Vec<_>>(),
            "selected_transport": measured.transport.as_ref().map(transport_snapshot_json),
            "connection_kind": measured.connection_kind.map(ConnectionKind::name),
            "sent": measured.sent,
            "received": measured.received,
            "payload_verified": measured.payload_verified,
            "unique_sent_counters": measured.unique_sent_counters,
            "unique_received_sequences": measured.unique_received_sequences,
            "counter_contiguous": self
                .role
                .and_then(|role| (role != Role::R).then_some(measured.counter_contiguous)),
            "epoch_stable": self
                .role
                .and_then(|role| (role != Role::R).then_some(measured.epoch_stable)),
            "direct": {
                "attempted": measured.direct.attempted,
                "ready": measured.direct.ready,
                "elapsed_ms": measured.direct.elapsed_ms,
                "neighbor_epoch": measured.direct.epoch.map(|epoch| hex(&epoch)),
                "failure": measured.direct.failure,
            },
            "forwarded": measured.forwarded,
            "observations": measured.observations.iter().map(Obs::json).collect::<Vec<_>>(),
            "stats": measured.stats.as_ref().map(stats_json),
            "resources": measured.resources.as_ref().map(resources_json),
            "elapsed_ms": elapsed_ms,
            "mesh_protocol_tested": measured.tested,
            "mode": "HOP_AUTH",
            "scope": "triple_nat_hidden_actor",
            // This CLI does implement the remap branch; `rebind_exercised` says whether this run
            // really went through it, so support is never claimed as evidence.
            "rebind_supported": true,
            "rebind_exercised": measured.rebind.exercised,
            "rebind": rebind,
            "latency_ms": Value::Null,
            "throughput": Value::Null,
            "controlled_public_relay_test_allowed": mesh_lab::CONTROLLED_PUBLIC_RELAY_TEST_ALLOWED,
            "public_deployment_allowed": mesh_lab::PUBLIC_DEPLOYMENT_ALLOWED,
        })
    }
}

fn require(
    condition: bool,
    code: &'static str,
    reason: &str,
) -> Result<(), (&'static str, String)> {
    if condition {
        Ok(())
    } else {
        Err((code, reason.to_string()))
    }
}

/// A real same-socket observation copied from `Node::stun_observations`. A mapping is a local
/// fact, never a peer endpoint, a Candidate or a path permission.
#[derive(Clone, Copy, Debug)]
struct Obs {
    server: SocketAddr,
    socket: u32,
    local_addr: SocketAddr,
    external_addr: SocketAddr,
    observed_at: u64,
    expires_at: u64,
}
impl Obs {
    fn json(&self) -> Value {
        json!({
            "server": self.server.to_string(),
            "socket": self.socket,
            "local_addr": self.local_addr.to_string(),
            "external_addr": self.external_addr.to_string(),
            "observed_at_ms": self.observed_at,
            "expires_at_ms": self.expires_at,
        })
    }
}

/// Asks each fixed observer once from the one real socket and polls until its observation appears,
/// then reports the actual partial set instead of a substituted value.
fn observe(node: &mut Node, started: Instant, role: Role) -> (Vec<Obs>, Option<Outcome>) {
    let mut observations = Vec::with_capacity(SERVERS_PER_ROLE);
    for server in role.servers() {
        let now = now_ms(started);
        if now >= STUN_END_MS {
            break;
        }
        if let Err(error) = node.begin_stun(SOCKET, server, now) {
            return (
                observations,
                Some(Outcome::Failed(
                    "STUN_REQUEST",
                    format!("begin_stun {server}: {error:?}"),
                )),
            );
        }
        let slice_end = (now + STUN_SLICE_MS).min(STUN_END_MS);
        loop {
            let now = match pump(node, started) {
                Ok(now) => now,
                Err(error) => return (observations, Some(Outcome::Failed("STUN_POLL", error))),
            };
            if let Some(found) = node
                .stun_observations(now)
                .into_iter()
                .find(|observation| observation.server == server)
            {
                observations.push(Obs {
                    server: found.server,
                    socket: found.socket,
                    local_addr: found.local_addr,
                    external_addr: found.external_addr,
                    observed_at: found.observed_at,
                    expires_at: found.expires_at,
                });
                break;
            }
            if now >= slice_end || now >= DEADLINE_MS {
                break;
            }
            std::thread::sleep(Duration::from_millis(STEP_MS));
        }
    }
    (observations, None)
}

/// Four complete same-socket records of exactly this role's four observers.
fn observations_complete(role: Role, observations: &[Obs]) -> Result<(), (&'static str, String)> {
    let servers: BTreeSet<SocketAddr> = role.servers().into_iter().collect();
    if observations.len() != SERVERS_PER_ROLE
        || observations
            .iter()
            .map(|observation| observation.server)
            .collect::<BTreeSet<_>>()
            != servers
    {
        return Err((
            "STUN_INCOMPLETE",
            format!(
                "{} of {SERVERS_PER_ROLE} same-socket observations arrived before 3s",
                observations.len()
            ),
        ));
    }
    if observations.iter().any(|observation| {
        observation.socket != SOCKET as u32 || observation.expires_at <= observation.observed_at
    }) {
        return Err((
            "STUN_INCOMPLETE",
            "an observation was not a complete same-socket record".into(),
        ));
    }
    let local = observations[0].local_addr;
    if observations
        .iter()
        .any(|observation| observation.local_addr != local)
    {
        return Err((
            "STUN_SOCKET_MISMATCH",
            "the observations did not share one local address".into(),
        ));
    }
    Ok(())
}

struct Config {
    peers: BTreeMap<Role, [u8; 32]>,
    network: NetworkId,
}
/// The whole first stdin contract: a map naming exactly the other two roles, plus the 32-byte
/// NetworkId of this cell. Nothing about roles, addresses or permissions can be configured.
fn config(line: &str, own: Role, own_public: [u8; 32]) -> Result<Config, &'static str> {
    let value: Value = serde_json::from_str(line).map_err(|_| "CONFIG_NOT_JSON")?;
    let object = value.as_object().ok_or("CONFIG_NOT_OBJECT")?;
    if object.len() != 2
        || !object.contains_key("peer_public_key_hex")
        || !object.contains_key("network_id_hex")
    {
        return Err("CONFIG_KEYS");
    }
    let named = object["peer_public_key_hex"]
        .as_object()
        .ok_or("CONFIG_PEER_MAP")?;
    let expected = own.others();
    if named.len() != expected.len() || !expected.iter().all(|role| named.contains_key(role.name()))
    {
        return Err("CONFIG_PEER_ROLES");
    }
    let mut peers = BTreeMap::new();
    for other in expected {
        let key = named[other.name()]
            .as_str()
            .and_then(unhex)
            .ok_or("CONFIG_PEER_KEY")?;
        if key == own_public {
            return Err("CONFIG_SELF_PEER");
        }
        peers.insert(other, key);
    }
    if peers.values().collect::<BTreeSet<_>>().len() != expected.len() {
        return Err("CONFIG_DUPLICATE_PEER");
    }
    let network = object["network_id_hex"]
        .as_str()
        .and_then(unhex)
        .ok_or("CONFIG_NETWORK_ID")?;
    Ok(Config { peers, network })
}

/// The `hints` document: the three mappings the three roles observed of themselves. Only the fixed
/// public address of that role is acceptable, on a non-zero port; the fixed address is not global,
/// not unspecified and not multicast, so no wildcard or global mapping can pass here.
fn hints(value: &Value) -> Result<BTreeMap<Role, SocketAddr>, &'static str> {
    let object = value.as_object().ok_or("HINTS_NOT_OBJECT")?;
    if object.len() != 2 {
        return Err("HINTS_KEYS");
    }
    let endpoints = object
        .get("endpoints")
        .and_then(Value::as_object)
        .ok_or("HINTS_ENDPOINTS")?;
    if endpoints.len() != 3 {
        return Err("HINTS_ROLES");
    }
    let mut hints = BTreeMap::new();
    for role in [Role::A, Role::B, Role::R] {
        let address = endpoints
            .get(role.name())
            .and_then(Value::as_str)
            .and_then(|text| text.parse::<SocketAddr>().ok())
            .ok_or("HINTS_ADDRESS")?;
        if address.ip() != IpAddr::V4(role.public()) || address.port() == 0 {
            return Err("HINTS_ADDRESS");
        }
        hints.insert(role, address);
    }
    if hints.values().collect::<BTreeSet<_>>().len() != 3 {
        return Err("HINTS_DUPLICATE");
    }
    Ok(hints)
}

/// The `paths` document names exactly one kind; the phase never guesses one from the STUN state.
fn connection_kind(value: &Value) -> Result<ConnectionKind, &'static str> {
    let object = value.as_object().ok_or("PATHS_NOT_OBJECT")?;
    if object.len() != 2 {
        return Err("PATHS_KEYS");
    }
    match object.get("connection_kind").and_then(Value::as_str) {
        Some("direct") => Ok(ConnectionKind::Direct),
        Some("relayed") => Ok(ConnectionKind::Relayed),
        _ => Err("PATHS_KIND"),
    }
}

/// Every document except `hints` and `paths` carries its phase name and nothing else.
fn only_phase(value: &Value, phase: &str) -> Result<(), &'static str> {
    let object = value.as_object().ok_or("PHASE_NOT_OBJECT")?;
    if object.len() != 1 || object.get("phase").and_then(Value::as_str) != Some(phase) {
        return Err("PHASE_DOCUMENT");
    }
    Ok(())
}

/// The phase gate: the next document must name exactly the phase this role is waiting for. A name
/// outside the fixed sequence is refused instead of being skipped.
fn classify<'a>(
    value: &'a Value,
    expected: &'static str,
) -> Result<&'a Value, (&'static str, String)> {
    if !value.is_object() {
        return Err((
            "PHASE_NOT_OBJECT",
            "a phase document must be a JSON object".into(),
        ));
    }
    match value.get("phase").and_then(Value::as_str) {
        Some(name) if name == expected => Ok(value),
        Some(name) if !PHASES.contains(&name) => Err((
            "PHASE_UNKNOWN",
            format!("`{name}` is not a phase of this scenario"),
        )),
        Some(name) => Err((
            "PHASE_ORDER",
            format!("expected `{expected}`, received `{name}`"),
        )),
        None => Err((
            "PHASE_MISSING",
            "a phase document did not name its phase".into(),
        )),
    }
}

/// The name a fetched document really carries; the branch selector reads it once.
fn phase_name(value: &Value) -> Option<String> {
    value
        .get("phase")
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// Fetches the next document only to look at its phase, so the branch after `data` is decided by
/// the parent's document and never by a local guess.
fn peek(lines: &Lines, node: &mut Node, started: Instant) -> Result<Value, Outcome> {
    loop {
        let now = pump(node, started).map_err(|error| Outcome::Failed("PHASE_POLL", error))?;
        match lines.pending() {
            Some(Ok(line)) => {
                let value: Value = serde_json::from_str(&line).map_err(|_| {
                    Outcome::Failed("DOCUMENT_NOT_JSON", "a phase document was not JSON".into())
                })?;
                // Only the branch selector reads it here; the phase validates its own document.
                match phase_name(&value) {
                    Some(name) if PHASES.contains(&name.as_str()) => return Ok(value),
                    Some(name) => {
                        return Err(Outcome::Failed(
                            "PHASE_UNKNOWN",
                            format!("`{name}` is not a phase of this scenario"),
                        ));
                    }
                    None => {
                        return Err(Outcome::Failed(
                            "PHASE_MISSING",
                            "the document after `data` did not name its phase".into(),
                        ));
                    }
                }
            }
            Some(Err(code)) => {
                return Err(Outcome::Failed(
                    code,
                    "a phase document was not received".into(),
                ));
            }
            None => {}
        }
        if now >= DEADLINE_MS {
            return Err(Outcome::Failed(
                "PHASE_TIMEOUT",
                "the document after `data` did not arrive before the deadline".into(),
            ));
        }
        std::thread::sleep(Duration::from_millis(STEP_MS));
    }
}

/// The next fixed phase document, taken from the reader while the Node keeps being polled, so
/// waiting for stdin never blocks the network.
fn document(
    lines: &Lines,
    node: &mut Node,
    started: Instant,
    expected: &'static str,
) -> Result<Value, Outcome> {
    loop {
        let now = pump(node, started).map_err(|error| Outcome::Failed("PHASE_POLL", error))?;
        match lines.pending() {
            Some(Ok(line)) => {
                let value: Value = serde_json::from_str(&line).map_err(|_| {
                    Outcome::Failed("DOCUMENT_NOT_JSON", "a phase document was not JSON".into())
                })?;
                classify(&value, expected)
                    .map_err(|(code, reason)| Outcome::Failed(code, reason))?;
                return Ok(value);
            }
            Some(Err(code)) => {
                return Err(Outcome::Failed(
                    code,
                    "a phase document was not received".into(),
                ));
            }
            None => {}
        }
        if now >= DEADLINE_MS {
            return Err(Outcome::Failed(
                "PHASE_TIMEOUT",
                format!("the `{expected}` document did not arrive before the deadline"),
            ));
        }
        std::thread::sleep(Duration::from_millis(STEP_MS));
    }
}

/// Bounded stdin lines read by one separate thread, so a stdin that stays open can never keep the
/// process alive and the reader thread is never joined. The config and every phase come from it.
struct Lines {
    receiver: mpsc::Receiver<std::io::Result<Vec<u8>>>,
}
impl Lines {
    fn spawn() -> Self {
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let mut stdin = std::io::stdin().lock();
            for _ in 0..MAX_DOCUMENTS {
                match line(&mut stdin) {
                    Ok(buffer) => {
                        let last = buffer.is_empty();
                        let _ = sender.send(Ok(buffer));
                        if last {
                            break;
                        }
                    }
                    Err(error) => {
                        let _ = sender.send(Err(error));
                        break;
                    }
                }
            }
        });
        Self { receiver }
    }
    fn text(read: std::io::Result<Vec<u8>>) -> Result<String, &'static str> {
        let buffer = read.map_err(|_| "DOCUMENT_READ")?;
        if buffer.is_empty() {
            return Err("DOCUMENT_EMPTY");
        }
        if buffer.len() > MAX_INPUT {
            return Err("DOCUMENT_TOO_LARGE");
        }
        String::from_utf8(buffer)
            .map(|line| line.trim_end().to_string())
            .map_err(|_| "DOCUMENT_UTF8")
    }
    /// The next document, or a timeout while the reader has not finished a whole line yet.
    fn next(&self, wait_ms: u64) -> Result<String, &'static str> {
        match self.receiver.recv_timeout(Duration::from_millis(wait_ms)) {
            Ok(read) => Self::text(read),
            Err(mpsc::RecvTimeoutError::Timeout) => Err("DOCUMENT_TIMEOUT"),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err("DOCUMENT_READ"),
        }
    }
    /// `None` while the reader has not completed a whole line yet.
    fn pending(&self) -> Option<Result<String, &'static str>> {
        match self.receiver.try_recv() {
            Ok(read) => Some(Self::text(read)),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => Some(Err("DOCUMENT_READ")),
        }
    }
}

/// One newline-terminated document, bounded to `MAX_INPUT + 1` bytes before it is even allocated
/// past that. A shorter read means EOF, and the caller reports it as an absent document.
fn line(reader: &mut impl BufRead) -> std::io::Result<Vec<u8>> {
    let mut buffer = Vec::new();
    loop {
        let used = {
            let available = reader.fill_buf()?;
            if available.is_empty() {
                return Ok(buffer);
            }
            let room = MAX_INPUT + 1 - buffer.len();
            let chunk = &available[..available.len().min(room)];
            let used = chunk
                .iter()
                .position(|byte| *byte == b'\n')
                .map_or(chunk.len(), |end| end + 1);
            buffer.extend_from_slice(&chunk[..used]);
            used
        };
        reader.consume(used);
        if buffer.last() == Some(&b'\n') || buffer.len() > MAX_INPUT {
            return Ok(buffer);
        }
    }
}

fn emit(value: &Value) -> Result<(), ()> {
    let mut stdout = std::io::stdout();
    writeln!(stdout, "{value}")
        .and_then(|()| stdout.flush())
        .map_err(|_| ())
}

fn pump(node: &mut Node, started: Instant) -> Result<u64, String> {
    let now = now_ms(started);
    node.poll(WALL, now)
        .map_err(|error| format!("poll: {error:?}"))?;
    probe_tick(node, now)?;
    Ok(now)
}

/// One `probe_all` every 20s of the real clock, on the transports that already exist. A probe is a
/// control frame, so the DATA and delivery counters this scenario asserts on stay untouched.
const PROBE_EVERY_MS: u64 = 20_000;
thread_local! {
    /// One Node runs on this thread per process, so this watermark needs no wider scope.
    static LAST_PROBE: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// A refused probe is a real error: it is reported, never treated as liveness.
fn probe_tick(node: &mut Node, now: u64) -> Result<(), String> {
    let due = LAST_PROBE.with(|last| {
        let previous = last.get();
        if previous == 0 {
            // The first poll only starts the interval; nothing is probed before a Neighbor exists.
            last.set(now);
            return false;
        }
        if now.saturating_sub(previous) < PROBE_EVERY_MS {
            return false;
        }
        last.set(now);
        true
    });
    if !due {
        return Ok(());
    }
    node.probe_all(WALL, now)
        .map_err(|error| format!("probe_all: {error:?}"))
}

fn wait(
    node: &mut Node,
    started: Instant,
    done: impl FnMut(&mut Node, u64) -> bool,
) -> Result<bool, String> {
    wait_bounded(node, started, DEADLINE_MS, done)
}

/// Polls until `done` or `until_ms`; the Node is always polled before the deadline is checked.
fn wait_bounded(
    node: &mut Node,
    started: Instant,
    until: u64,
    mut done: impl FnMut(&mut Node, u64) -> bool,
) -> Result<bool, String> {
    loop {
        let now = pump(node, started)?;
        if done(node, now) {
            return Ok(true);
        }
        if now >= until.min(DEADLINE_MS) {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(STEP_MS));
    }
}

fn pump_until(node: &mut Node, started: Instant, until: u64) -> Result<(), String> {
    wait_bounded(node, started, until, |_, _| false).map(|_| ())
}

fn now_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn hint(measured: &Measured, role: Role) -> Result<SocketAddr, Outcome> {
    measured.hints.get(&role).copied().ok_or(Outcome::Failed(
        "HINTS_MISSING",
        format!("the {} endpoint hint is missing", role.name()),
    ))
}

fn names(roles: &[Role]) -> String {
    roles
        .iter()
        .map(|role| role.name())
        .collect::<Vec<_>>()
        .join("+")
}

/// The two Relay hop epochs are per Neighbor, so the same value twice is not two hops.
fn distinct_epochs(epochs: &BTreeMap<Role, EpochId>) -> bool {
    epochs.values().collect::<BTreeSet<_>>().len() == epochs.len()
}

fn endpoints_json(endpoints: &BTreeMap<Role, SocketAddr>) -> Value {
    Value::Object(
        endpoints
            .iter()
            .map(|(role, address)| (role.name().to_string(), Value::from(address.to_string())))
            .collect(),
    )
}

fn epochs_json(epochs: &BTreeMap<Role, EpochId>) -> Value {
    Value::Object(
        epochs
            .iter()
            .map(|(role, epoch)| (role.name().to_string(), Value::from(hex(epoch))))
            .collect(),
    )
}

fn nodes_json(peers: &BTreeMap<Role, NodeId>) -> Value {
    Value::Object(
        peers
            .iter()
            .map(|(role, id)| (role.name().to_string(), Value::from(hex(id))))
            .collect(),
    )
}

/// The read-only transport view, copied field by field from the authoritative getter.
fn snapshot(transport: &ReadyTransport) -> TransportSnapshot {
    TransportSnapshot {
        path: transport.path,
        peer: transport.peer,
        epoch: transport.epoch,
        next_hop: transport.next_hop,
        hop_epoch: transport.hop_epoch,
        generation: transport.generation,
        label: transport.label,
        socket: transport.socket,
        kind: format!("{:?}", transport.kind),
        local_addr: transport.local_addr,
        remote_addr: transport.remote_addr,
        expires_at: transport.expires_at,
    }
}

fn transport_snapshot_json(transport: &TransportSnapshot) -> Value {
    json!({
        "path": hex(&transport.path),
        "peer": hex(&transport.peer),
        "epoch": hex(&transport.epoch),
        "next_hop": hex(&transport.next_hop),
        "hop_epoch": hex(&transport.hop_epoch),
        "generation": transport.generation,
        "label": transport.label,
        "socket": transport.socket,
        "kind": transport.kind,
        "local_addr": transport.local_addr.to_string(),
        "remote_addr": transport.remote_addr.to_string(),
        "expires_at": transport.expires_at,
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// One fixed, complete and checksummed IPv4 packet per (role, sequence), padded to the inner floor
/// so a later rebind probe is paid for with real bytes. The receiver compares the bytes it gets
/// against its own expected packet, so shape and payload are part of the check.
fn inner_packet(role: Role, seq: u8) -> Vec<u8> {
    let (source, destination) = if role == Role::A {
        ([10, 250, 0, 1], [10, 250, 0, 2])
    } else {
        ([10, 250, 0, 2], [10, 250, 0, 1])
    };
    let mut header = [0u8; INNER_HEADER];
    header[0] = 0x45;
    header[2..4].copy_from_slice(&(INNER_FLOOR as u16).to_be_bytes());
    header[8] = 64;
    header[9] = INNER_PROTOCOL;
    header[12..16].copy_from_slice(&source);
    header[16..20].copy_from_slice(&destination);
    checksum(&mut header);
    let mut packet = header.to_vec();
    packet.extend_from_slice(MARKER);
    packet.resize(INNER_FLOOR - 2, PAD);
    packet.push(role.byte());
    packet.push(seq);
    packet
}

/// RFC 791 header checksum: the words of the finished header sum to 0xffff.
fn checksum(header: &mut [u8; INNER_HEADER]) {
    header[10..12].fill(0);
    let mut sum: u32 = header
        .as_chunks::<2>()
        .0
        .iter()
        .map(|word| u16::from_be_bytes([word[0], word[1]]) as u32)
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    header[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
}

fn stats_json(stats: &Stats) -> Value {
    json!({
        "sent_data": stats.sent_data,
        "wire_sent_data": stats.wire_sent_data,
        "forwarded": stats.forwarded,
        "delivered": stats.delivered,
        "dropped": stats.dropped,
        "retries": stats.retries,
        "control_errors": stats.control_errors,
        "unverified_input_bytes": stats.unverified_input_bytes,
        "unverified_response_bytes": stats.unverified_response_bytes,
        "cookie_retries_sent": stats.cookie_retries_sent,
        "cookies_validated": stats.cookies_validated,
        "signature_checks": stats.signature_checks,
        "noise_started": stats.noise_started,
        "cookie_key_rotations": stats.cookie_key_rotations,
        "rebind_candidates": stats.rebind_candidates,
        "rebind_probes": stats.rebind_probes,
        "rebind_probe_bytes": stats.rebind_probe_bytes,
        "rebind_credited_bytes": stats.rebind_credited_bytes,
        "rebind_rejected": stats.rebind_rejected,
        "rebind_commits": stats.rebind_commits,
        "stun_requests": stats.stun_requests,
        "stun_replies": stats.stun_replies,
        "stun_rejected": stats.stun_rejected,
        "last_drop": stats.last_drop,
        "drop_reasons": stats.drop_reasons,
    })
}

fn resources_json(resources: &Resources) -> Value {
    json!({
        "neighbors": resources.neighbors,
        "handshakes": resources.handshakes,
        "sessions": resources.sessions,
        "hop_epochs": resources.hop_epochs,
        "paths": resources.paths,
        "labels": resources.labels,
        "routes": resources.routes,
        "inbox": resources.inbox,
        "pending": resources.pending,
        "responses": resources.responses,
        "candidates": resources.candidates,
        "challenges": resources.challenges,
        "rebind_candidates": resources.rebind_candidates,
        "rebind_probes": resources.rebind_probes,
        "rebind_seats": resources.rebind_seats,
        "rebind_selected": resources.rebind_selected,
        "rebind_tuples": resources.rebind_tuples,
        "rebind_endpoints": resources.rebind_endpoints,
        "stun_pending": resources.stun_pending,
        "stun_observations": resources.stun_observations,
        "label_limiters": resources.label_limiters,
        "admission_source_ips": resources.source_ips,
        "admission_prefixes": resources.prefixes,
        "retained_packet_bytes": resources.retained_packet_bytes,
        "memory_bound": resources.memory_bound,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_line(peers: &[(&str, [u8; 32])], network: [u8; 32]) -> String {
        let map: Vec<String> = peers
            .iter()
            .map(|(role, key)| format!(r#""{role}":"{}""#, hex(key)))
            .collect();
        format!(
            r#"{{"peer_public_key_hex":{{{}}},"network_id_hex":"{}"}}"#,
            map.join(","),
            hex(&network)
        )
    }

    #[test]
    fn config_requires_exactly_the_two_controlled_keys() {
        let own = [7u8; 32];
        let network = [3u8; 32];
        let good = config_line(&[("B", [1u8; 32]), ("R", [2u8; 32])], network);
        let parsed = config(&good, Role::A, own).expect("two controlled keys");
        assert_eq!(parsed.peers[&Role::B], [1u8; 32]);
        assert_eq!(parsed.network, network);
        for line in [
            // A must name B and R, never another set and never itself.
            config_line(&[("A", [1u8; 32]), ("R", [2u8; 32])], network),
            config_line(&[("B", [1u8; 32])], network),
            config_line(
                &[("B", [1u8; 32]), ("R", [2u8; 32]), ("A", [9u8; 32])],
                network,
            ),
            config_line(&[("B", [1u8; 32]), ("R", [1u8; 32])], network),
            config_line(&[("B", [7u8; 32]), ("R", [2u8; 32])], network),
            format!(
                r#"{{"peer_public_key_hex":{{"B":"{}","R":"{}"}},"network_id_hex":"{}","extra":1}}"#,
                hex(&[1u8; 32]),
                hex(&[2u8; 32]),
                hex(&network)
            ),
            format!(
                r#"{{"peer_public_key_hex":{{"B":"{}","R":"{}"}},"network_id_hex":"{}"}}"#,
                hex(&[1u8; 32]),
                hex(&[2u8; 32]),
                hex(&[3u8; 31])
            ),
            "[]".to_string(),
            "not json".to_string(),
        ] {
            assert!(config(&line, Role::A, own).is_err(), "{line}");
        }
        assert_eq!(unhex(&hex(&[9u8; 32])), Some([9u8; 32]));
        assert_eq!(unhex("00"), None);
        assert_eq!(unhex(&"AB".repeat(32)), None);
    }

    fn hints_line(endpoints: [&str; 3], extra: bool) -> String {
        let extra = if extra { r#","extra":1"# } else { "" };
        format!(
            r#"{{"phase":"hints","endpoints":{{"A":"{}","B":"{}","R":"{}"}}{extra}}}"#,
            endpoints[0], endpoints[1], endpoints[2]
        )
    }

    #[test]
    fn hints_accept_only_the_three_fixed_public_mappings() {
        let good = hints_line(
            [
                "192.168.170.2:40001",
                "192.168.170.3:40002",
                "192.168.170.4:47777",
            ],
            false,
        );
        let value: Value = serde_json::from_str(&good).expect("json");
        let parsed = hints(&value).expect("three fixed mappings");
        assert_eq!(
            parsed[&Role::A],
            SocketAddr::from(([192, 168, 170, 2], 40_001))
        );
        assert_eq!(parsed.len(), 3);
        for line in [
            // A foreign public address, a zero port, a global or wildcard mapping and a duplicate.
            hints_line(
                [
                    "192.168.170.9:40001",
                    "192.168.170.3:40002",
                    "192.168.170.4:47777",
                ],
                false,
            ),
            hints_line(
                [
                    "192.168.170.2:0",
                    "192.168.170.3:40002",
                    "192.168.170.4:47777",
                ],
                false,
            ),
            hints_line(
                [
                    "203.0.113.7:40001",
                    "192.168.170.3:40002",
                    "192.168.170.4:47777",
                ],
                false,
            ),
            hints_line(
                [
                    "0.0.0.0:40001",
                    "192.168.170.3:40002",
                    "192.168.170.4:47777",
                ],
                false,
            ),
            hints_line(
                [
                    "192.168.170.2:40001",
                    "192.168.170.2:40001",
                    "192.168.170.4:47777",
                ],
                false,
            ),
            hints_line(
                [
                    "192.168.170.2:40001",
                    "192.168.170.3:40002",
                    "192.168.170.4:47777",
                ],
                true,
            ),
            r#"{"phase":"hints","endpoints":{"A":"192.168.170.2:1","B":"192.168.170.3:2"}}"#
                .to_string(),
        ] {
            let value: Value = serde_json::from_str(&line).expect("json");
            assert!(hints(&value).is_err(), "{line}");
        }
    }

    #[test]
    fn phase_documents_are_ordered_and_the_remap_branch_is_a_separate_word() {
        let open: Value = serde_json::from_str(r#"{"phase":"open"}"#).expect("json");
        assert!(classify(&open, "open").is_ok());
        assert!(only_phase(&open, "open").is_ok());
        assert!(only_phase(&open, "direct").is_err());
        // An out-of-order phase is refused, not skipped.
        let (code, _) = classify(&open, "direct").expect_err("wrong order");
        assert_eq!(code, "PHASE_ORDER");
        // Every phase of the scenario is a real phase name, including the remap branch.
        assert_eq!(PHASES.len(), 12);
        for phase in PHASES {
            let document: Value =
                serde_json::from_str(&format!(r#"{{"phase":"{phase}"}}"#)).expect("json");
            assert_eq!(phase_name(&document).as_deref(), Some(phase));
            assert!(classify(&document, phase).is_ok(), "{phase}");
            // A known phase still may not arrive where it is not expected.
            let wrong = if phase == "finish" { "open" } else { "finish" };
            let (code, _) = classify(&document, wrong).expect_err("out of turn");
            assert_eq!(code, "PHASE_ORDER", "{phase} -> {code}");
        }
        // A name outside the fixed vocabulary is refused as unknown, never accepted.
        for name in ["rebind", "start", "paths_ready", ""] {
            let document: Value =
                serde_json::from_str(&format!(r#"{{"phase":"{name}"}}"#)).expect("json");
            let (code, _) = classify(&document, "finish").expect_err("unknown");
            assert_eq!(code, "PHASE_UNKNOWN", "{name}");
            assert!(peek_rejects(&document));
        }
        let missing: Value = serde_json::from_str(r#"{"step":1}"#).expect("json");
        assert_eq!(
            classify(&missing, "finish").expect_err("no phase").0,
            "PHASE_MISSING"
        );
        let not_object: Value = serde_json::from_str("[1]").expect("json");
        assert_eq!(
            classify(&not_object, "finish").expect_err("not object").0,
            "PHASE_NOT_OBJECT"
        );
        // Extra keys in a plain phase document are refused, including a rebind request.
        for (line, phase) in [
            (r#"{"phase":"open","rebind":true}"#, "open"),
            (r#"{"phase":"post","trigger":1}"#, "post"),
        ] {
            let extra: Value = serde_json::from_str(line).expect("json");
            assert!(only_phase(&extra, phase).is_err(), "{line}");
        }
    }

    /// The branch selector refuses a name outside the fixed vocabulary before any phase sees it.
    fn peek_rejects(value: &Value) -> bool {
        match phase_name(value) {
            Some(name) => !PHASES.contains(&name.as_str()),
            None => true,
        }
    }

    #[test]
    fn paths_document_names_exactly_one_connection_kind() {
        let direct: Value =
            serde_json::from_str(r#"{"phase":"paths","connection_kind":"direct"}"#).expect("json");
        assert_eq!(
            connection_kind(&direct).expect("direct"),
            ConnectionKind::Direct
        );
        let relayed: Value =
            serde_json::from_str(r#"{"phase":"paths","connection_kind":"relayed"}"#).expect("json");
        assert_eq!(
            connection_kind(&relayed).expect("relayed"),
            ConnectionKind::Relayed
        );
        for line in [
            r#"{"phase":"paths","connection_kind":"hop"}"#,
            r#"{"phase":"paths"}"#,
            r#"{"phase":"paths","connection_kind":"direct","rebind":true}"#,
        ] {
            let value: Value = serde_json::from_str(line).expect("json");
            assert!(connection_kind(&value).is_err(), "{line}");
        }
        assert_eq!(
            ConnectionKind::Direct.hops(Role::A, Role::B),
            vec![Role::A, Role::B]
        );
        assert_eq!(
            ConnectionKind::Relayed.hops(Role::B, Role::A),
            vec![Role::B, Role::R, Role::A]
        );
    }

    #[test]
    fn synthetic_packets_are_valid_and_pay_for_a_future_probe() {
        for role in [Role::A, Role::B] {
            for seq in 0..PACKETS as u8 {
                let packet = inner_packet(role, seq);
                assert_eq!(packet.len(), INNER_FLOOR);
                assert!(packet.len() >= 128);
                assert_eq!(packet[0], 0x45);
                assert_eq!(
                    u16::from_be_bytes([packet[2], packet[3]]) as usize,
                    packet.len()
                );
                assert_eq!(packet[9], INNER_PROTOCOL);
                let sum: u32 = packet[..INNER_HEADER]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|word| u16::from_be_bytes([word[0], word[1]]) as u32)
                    .sum();
                assert_eq!(sum, 0xffff);
                assert_eq!(&packet[INNER_HEADER..INNER_HEADER + MARKER.len()], MARKER);
                assert_eq!(packet[packet.len() - 2], role.byte());
                assert_eq!(packet[packet.len() - 1], seq);
            }
        }
        let a = inner_packet(Role::A, 0);
        let b = inner_packet(Role::B, 0);
        assert_eq!(a[12..16], b[16..20]);
        for seq in 0..PACKETS as u8 {
            assert_ne!(inner_packet(Role::A, seq), b);
            if seq > 0 {
                assert_ne!(inner_packet(Role::A, seq), inner_packet(Role::A, seq - 1));
            }
        }
    }

    fn observation(server: SocketAddr) -> Obs {
        Obs {
            server,
            socket: SOCKET as u32,
            local_addr: SocketAddr::from(([10, 77, 0, 2], OWN_PORT)),
            external_addr: SocketAddr::from(([192, 168, 170, 2], 40_001)),
            observed_at: 10,
            expires_at: 30_000,
        }
    }

    fn observations(role: Role) -> Vec<Obs> {
        role.servers().into_iter().map(observation).collect()
    }

    fn own_transport() -> TransportSnapshot {
        TransportSnapshot {
            path: [5u8; 16],
            peer: [4u8; 32],
            epoch: [1u8; 16],
            next_hop: [4u8; 32],
            hop_epoch: [2u8; 16],
            generation: 1,
            label: 7,
            socket: SOCKET,
            kind: "HopAuth".to_string(),
            local_addr: SocketAddr::from(([10, 77, 0, 2], OWN_PORT)),
            remote_addr: SocketAddr::from(([192, 168, 170, 4], 40_004)),
            expires_at: 1_800_060_000,
        }
    }

    /// The same path identity with the Relay's new external tuple: only the remote did move.
    fn moved_transport() -> TransportSnapshot {
        TransportSnapshot {
            remote_addr: SocketAddr::from(([192, 168, 170, 4], 40_005)),
            ..own_transport()
        }
    }

    fn passing(kind: ConnectionKind) -> Measured {
        let ready = kind == ConnectionKind::Direct;
        Measured {
            tested: true,
            observations: observations(Role::A),
            hints: BTreeMap::from([
                (Role::A, SocketAddr::from(([192, 168, 170, 2], 40_001))),
                (Role::B, SocketAddr::from(([192, 168, 170, 3], 40_002))),
                (Role::R, SocketAddr::from(([192, 168, 170, 4], OWN_PORT))),
            ]),
            neighbor_epochs: BTreeMap::from([(Role::B, [3u8; 16]), (Role::R, [2u8; 16])]),
            direct: DirectAttempt {
                attempted: true,
                ready,
                elapsed_ms: 40,
                epoch: ready.then_some([3u8; 16]),
                failure: (!ready).then(|| "DIRECT_TIMEOUT".to_string()),
            },
            session_epoch: Some([1u8; 16]),
            session_count: 1,
            path_active: true,
            path_hops: kind.hops(Role::A, Role::B),
            transport: Some(own_transport()),
            connection_kind: Some(kind),
            sent: PACKETS as u64,
            received: PACKETS as u64,
            sent_counters: (0..PACKETS as u64).collect(),
            received_set: DATA_SEQS.iter().map(|seq| ([1u8; 16], *seq)).collect(),
            unique_sent_counters: PACKETS,
            counter_contiguous: true,
            unique_received_sequences: PACKETS,
            payload_verified: PACKETS as u64,
            epoch_stable: true,
            forwarded: None,
            rebind: Rebind::default(),
            stats: Some(Stats::default()),
            resources: None,
        }
    }

    /// A passing remap branch: the plain block, the two dropped triggers, the eight-packet block and
    /// the single final probe, all on one path whose remote tuple moved once.
    fn passing_rebind() -> Measured {
        let mut measured = passing(ConnectionKind::Relayed);
        // Data before the remap, both triggers, the block after it and the final probe.
        measured.sent_counters = (0..REBIND_SENT).collect();
        measured.sent = REBIND_SENT;
        measured.received = REBIND_RECEIVED;
        measured.received_set = DATA_SEQS
            .iter()
            .chain(POST_SEQS.iter())
            .chain([VERIFY_SEQ].iter())
            .map(|seq| ([1u8; 16], *seq))
            .collect();
        recount(&mut measured);
        measured.transport = Some(moved_transport());
        measured.rebind = Rebind {
            exercised: true,
            initial: Some(own_transport()),
            current: Some(moved_transport()),
            remote_changed: true,
            old_source_ms: OLD_SOURCE_MS,
            steady_samples: 1,
            trigger_dropped: 1,
        };
        measured.forwarded = Some(FORWARDED_REBIND);
        measured.stats = Some(Stats {
            rebind_commits: 1,
            ..Stats::default()
        });
        measured.resources = Some(rebind_resources());
        measured
    }

    /// An endpoint's resources after a committed remap that let its candidates expire.
    fn rebind_resources() -> Resources {
        Resources {
            path_metrics: 0,
            #[cfg(target_os = "linux")]
            autonomy: None,
            reassembly_groups: 0,
            reassembly_reserved_bytes: 0,
            tcp_connections: 0,
            tcp_queued_frames: 0,
            neighbors: 2,
            handshakes: 0,
            sessions: 1,
            hop_epochs: 2,
            paths: 1,
            labels: 2,
            pending: 0,
            responses: 0,
            inbox: 0,
            source_ips: 2,
            prefixes: 2,
            routes: 2,
            candidates: 0,
            challenges: 0,
            rebind_candidates: 0,
            rebind_probes: 0,
            rebind_seats: 1,
            rebind_selected: 1,
            rebind_tuples: 0,
            rebind_endpoints: 3,
            stun_pending: 0,
            stun_observations: SERVERS_PER_ROLE,
            label_limiters: 2,
            retained_packet_bytes: 0,
            memory_bound: 1 << 20,
        }
    }

    fn relay_resources(forwarded: u64) -> Resources {
        Resources {
            path_metrics: 0,
            #[cfg(target_os = "linux")]
            autonomy: None,
            reassembly_groups: 0,
            reassembly_reserved_bytes: 0,
            tcp_connections: 0,
            tcp_queued_frames: 0,
            neighbors: 2,
            handshakes: 0,
            sessions: 0,
            hop_epochs: 2,
            paths: if forwarded > 0 { 2 } else { 0 },
            labels: if forwarded > 0 { 2 } else { 0 },
            pending: 0,
            responses: 0,
            inbox: 0,
            source_ips: 2,
            prefixes: 2,
            routes: 2,
            candidates: 0,
            challenges: 0,
            rebind_candidates: 0,
            rebind_probes: 0,
            rebind_seats: 0,
            rebind_selected: 0,
            rebind_tuples: 0,
            rebind_endpoints: 4,
            stun_pending: 0,
            stun_observations: SERVERS_PER_ROLE,
            label_limiters: 2,
            retained_packet_bytes: 0,
            memory_bound: 1 << 20,
        }
    }

    fn passing_relay(kind: ConnectionKind) -> Measured {
        let forwarded = u64::from(kind == ConnectionKind::Relayed) * FORWARDED;
        Measured {
            tested: true,
            observations: observations(Role::R),
            hints: BTreeMap::from([
                (Role::A, SocketAddr::from(([192, 168, 170, 2], 40_001))),
                (Role::B, SocketAddr::from(([192, 168, 170, 3], 40_002))),
                (Role::R, SocketAddr::from(([192, 168, 170, 4], OWN_PORT))),
            ]),
            neighbor_epochs: BTreeMap::from([(Role::A, [4u8; 16]), (Role::B, [5u8; 16])]),
            connection_kind: Some(kind),
            forwarded: Some(forwarded),
            stats: Some(Stats {
                forwarded,
                wire_sent_data: forwarded,
                ..Stats::default()
            }),
            resources: Some(relay_resources(forwarded)),
            ..Measured::default()
        }
    }

    /// A passing Relay measurement of the remap branch: thirty-six frames, still no business state.
    fn passing_relay_rebind() -> Measured {
        Measured {
            forwarded: Some(FORWARDED_REBIND),
            rebind: Rebind {
                exercised: true,
                ..Rebind::default()
            },
            stats: Some(Stats {
                forwarded: FORWARDED_REBIND,
                wire_sent_data: FORWARDED_REBIND,
                ..Stats::default()
            }),
            ..passing_relay(ConnectionKind::Relayed)
        }
    }

    /// A passing endpoint measurement, edited in one place and then re-judged.
    fn fails_actor(edit: impl Fn(&mut Measured)) {
        let mut measured = passing(ConnectionKind::Relayed);
        assert!(measured.verdict(Some(Role::A)).is_ok());
        edit(&mut measured);
        assert!(measured.verdict(Some(Role::A)).is_err());
    }

    /// A passing Relay measurement, edited in one place and then re-judged.
    fn fails_relay(edit: impl Fn(&mut Measured)) {
        let mut measured = passing_relay(ConnectionKind::Relayed);
        assert!(measured.verdict(Some(Role::R)).is_ok());
        edit(&mut measured);
        assert!(measured.verdict(Some(Role::R)).is_err());
    }

    /// The same, for the remap branch at an endpoint.
    fn fails_rebind(edit: impl Fn(&mut Measured)) {
        let mut measured = passing_rebind();
        assert!(measured.verdict(Some(Role::A)).is_ok());
        edit(&mut measured);
        assert!(measured.verdict(Some(Role::A)).is_err());
    }

    #[test]
    fn the_two_branches_have_their_own_exact_counts() {
        // The plain matrix branch stays at eight per direction and sixteen forwarded frames.
        let plain = passing(ConnectionKind::Relayed);
        assert!(plain.verdict(Some(Role::A)).is_ok());
        assert_eq!(plain.sent, PACKETS as u64);
        assert_eq!(plain.received, PACKETS as u64);
        assert!(!plain.rebind.exercised);
        // The remap branch is eighteen sends, seventeen deliveries and thirty-six frames.
        let rebind = passing_rebind();
        assert!(rebind.verdict(Some(Role::A)).is_ok());
        assert_eq!(rebind.sent, REBIND_SENT);
        assert_eq!(rebind.received, REBIND_RECEIVED);
        assert_eq!(rebind.unique_received_sequences as u64, REBIND_RECEIVED);
        assert_eq!(rebind.forwarded, Some(FORWARDED_REBIND));
        assert!(passing_relay_rebind().verdict(Some(Role::R)).is_ok());
        assert_eq!(FORWARDED_TRIGGER_A, FORWARDED + 1);
        assert_eq!(FORWARDED_TRIGGER_B, FORWARDED + 2);
        assert_eq!(FORWARDED_POST, FORWARDED + 2 + 2 * PACKETS as u64);
        assert_eq!(FORWARDED_REBIND, FORWARDED_POST + 2);
        assert_eq!(REBIND_SENT, 2 * PACKETS as u64 + 2);
        assert_eq!(REBIND_RECEIVED, 2 * PACKETS as u64 + 1);
        // A plain run may not claim the branch, and a branch run may not claim eight packets.
        let mut plain_claims = passing(ConnectionKind::Relayed);
        plain_claims.sent = REBIND_SENT;
        assert!(plain_claims.verdict(Some(Role::A)).is_err());
        fails_rebind(|measured| measured.sent = PACKETS as u64);
        // The Relay may not report the branch budget when the run never entered the branch.
        let mut plain_relay = passing_relay(ConnectionKind::Relayed);
        plain_relay.stats = Some(Stats {
            forwarded: FORWARDED_REBIND,
            wire_sent_data: FORWARDED_REBIND,
            ..Stats::default()
        });
        assert!(plain_relay.verdict(Some(Role::R)).is_err());
    }

    #[test]
    fn a_direct_path_can_never_exercise_the_remap_branch() {
        let mut direct = passing_rebind();
        direct.connection_kind = Some(ConnectionKind::Direct);
        direct.path_hops = ConnectionKind::Direct.hops(Role::A, Role::B);
        direct.direct.ready = true;
        let (code, _) = direct.verdict(Some(Role::A)).expect_err("direct remap");
        assert_eq!(code, "REBIND_DIRECT_DENIED");
        // The same selection is refused by the phase gate before any frame is sent.
        let mut direct_measured = passing(ConnectionKind::Direct);
        direct_measured.rebind.exercised = true;
        assert!(require_relayed(&direct_measured).is_err());
        assert!(require_relayed(&passing(ConnectionKind::Relayed)).is_ok());
    }

    #[test]
    fn the_trigger_sequence_is_spent_and_never_delivered() {
        let rebind = passing_rebind();
        assert!(
            !rebind
                .received_set
                .iter()
                .any(|(_, seq)| *seq == TRIGGER_SEQ)
        );
        assert_eq!(rebind.rebind.trigger_dropped, 1);
        // Seventeen delivered sequences out of eighteen sent Counters: the gap is the trigger.
        assert_eq!(rebind.sent_counters.len() as u64, REBIND_SENT);
        assert_eq!(rebind.received_set.len() as u64, REBIND_RECEIVED);
        assert!(counters_contiguous(&rebind.sent_counters));
        // A branch that claims the trigger was delivered cannot pass.
        fails_rebind(|measured| {
            measured.received_set.insert(([1u8; 16], TRIGGER_SEQ));
            measured.received += 1;
            measured.sent += 1;
            measured.sent_counters.push(REBIND_SENT);
            recount(measured);
        });
        // A missing delivery is a short count, not a silently reduced target.
        fails_rebind(|measured| {
            measured.received_set.remove(&([1u8; 16], VERIFY_SEQ));
            measured.received -= 1;
            recount(measured);
        });
    }

    #[test]
    fn counters_stay_contiguous_across_the_remap() {
        let rebind = passing_rebind();
        assert_eq!(rebind.sent_counters.first(), Some(&0));
        assert_eq!(rebind.sent_counters.last(), Some(&(REBIND_SENT - 1)));
        assert_eq!(rebind.unique_sent_counters as u64, REBIND_SENT);
        assert!(rebind.counter_contiguous);
        // A reset, a repeat or a gap after the trigger is refused.
        for broken in [
            (0..REBIND_SENT)
                .map(|n| n % PACKETS as u64)
                .collect::<Vec<_>>(),
            (0..REBIND_SENT).map(|n| n + 1).collect::<Vec<_>>(),
            (0..REBIND_SENT - 1).chain([99]).collect::<Vec<_>>(),
        ] {
            assert!(!counters_contiguous(&broken), "{broken:?}");
            let mut measured = passing_rebind();
            measured.sent_counters = broken;
            recount(&mut measured);
            assert!(measured.verdict(Some(Role::A)).is_err());
        }
        assert!(counters_contiguous(&[]));
    }

    #[test]
    fn an_old_source_window_cut_short_cannot_pass() {
        let mut measured = passing_rebind();
        measured.rebind.old_source_ms = OLD_SOURCE_MS - 1;
        assert!(measured.verdict(Some(Role::A)).is_err());
        measured.rebind.old_source_ms = OLD_SOURCE_MS;
        measured.rebind.steady_samples = 0;
        assert!(measured.verdict(Some(Role::A)).is_err());
    }

    #[test]
    fn the_committed_window_also_rejects_a_remote_only_move() {
        let before = passing(ConnectionKind::Relayed).transport.unwrap();
        let mut after = before.clone();
        assert_eq!(steady_diff(&before, &after), None);
        after.remote_addr.set_port(before.remote_addr.port() + 1);
        assert_eq!(
            diff(&before, &after),
            None,
            "a transition may change only its remote"
        );
        assert_eq!(steady_diff(&before, &after), Some("remote_addr"));
    }

    #[test]
    fn the_old_source_window_rejects_extra_business_state() {
        let rebind = passing_rebind();
        // A delivery attributed to the old source is an extra sequence, which the window forbids.
        fails_rebind(|measured| {
            measured.received_set.insert(([1u8; 16], 18));
            measured.received += 1;
            recount(measured);
        });
        // A survived candidate or probe means the window did not really expire them.
        for edit in [
            (|resources: &mut Resources| resources.rebind_candidates = 1) as fn(&mut Resources),
            (|resources: &mut Resources| resources.rebind_probes = 1) as fn(&mut Resources),
        ] {
            let mut measured = passing_rebind();
            let mut resources = rebind_resources();
            edit(&mut resources);
            measured.resources = Some(resources);
            let (code, _) = measured.verdict(Some(Role::A)).expect_err("leftover");
            assert_eq!(code, "REBIND_LEFTOVER");
        }
        // A lost seat means the committed tuple was not retained either.
        let mut lost = passing_rebind();
        let mut resources = rebind_resources();
        resources.rebind_seats = 0;
        lost.resources = Some(resources);
        assert!(lost.verdict(Some(Role::A)).is_err());
        assert!(rebind.verdict(Some(Role::A)).is_ok());
    }

    #[test]
    fn only_the_remote_tuple_may_move_and_the_epoch_must_stay_current() {
        let initial = own_transport();
        let moved = moved_transport();
        assert_eq!(diff(&initial, &moved), None);
        assert_eq!(
            initial.remote_addr,
            SocketAddr::from(([192, 168, 170, 4], 40_004))
        );
        assert_ne!(initial.remote_addr, moved.remote_addr);
        // Each field a remap is not allowed to touch is caught by itself.
        for (field, edit) in [
            (
                "path",
                (|t: &mut TransportSnapshot| t.path = [6u8; 16]) as fn(&mut TransportSnapshot),
            ),
            (
                "peer",
                (|t: &mut TransportSnapshot| t.peer = [9u8; 32]) as fn(&mut TransportSnapshot),
            ),
            (
                "epoch",
                (|t: &mut TransportSnapshot| t.epoch = [9u8; 16]) as fn(&mut TransportSnapshot),
            ),
            (
                "next_hop",
                (|t: &mut TransportSnapshot| t.next_hop = [7u8; 32]) as fn(&mut TransportSnapshot),
            ),
            (
                "hop_epoch",
                (|t: &mut TransportSnapshot| t.hop_epoch = [8u8; 16]) as fn(&mut TransportSnapshot),
            ),
            (
                "generation",
                (|t: &mut TransportSnapshot| t.generation = 2) as fn(&mut TransportSnapshot),
            ),
            (
                "label",
                (|t: &mut TransportSnapshot| t.label = 8) as fn(&mut TransportSnapshot),
            ),
            (
                "socket",
                (|t: &mut TransportSnapshot| t.socket = 1) as fn(&mut TransportSnapshot),
            ),
            (
                "kind",
                (|t: &mut TransportSnapshot| t.kind = "TrustedLab".to_string())
                    as fn(&mut TransportSnapshot),
            ),
            (
                "local_addr",
                (|t: &mut TransportSnapshot| {
                    t.local_addr = SocketAddr::from(([10, 77, 0, 2], 40_000));
                }) as fn(&mut TransportSnapshot),
            ),
        ] {
            let mut changed = moved_transport();
            edit(&mut changed);
            assert_eq!(diff(&initial, &changed), Some(field), "{field}");
        }
        // The verdict refuses the same changes.
        for edit in [
            (|view: &mut TransportSnapshot| view.label = 8) as fn(&mut TransportSnapshot),
            (|view: &mut TransportSnapshot| view.epoch = [9u8; 16]) as fn(&mut TransportSnapshot),
        ] {
            let mut measured = passing_rebind();
            let mut current = moved_transport();
            edit(&mut current);
            measured.rebind.current = Some(current.clone());
            measured.transport = Some(current);
            let (code, _) = measured.verdict(Some(Role::A)).expect_err("context");
            assert_eq!(code, "REBIND_CONTEXT");
        }
        // An unchanged remote address is not a remap.
        let mut still = passing_rebind();
        still.rebind.current = Some(own_transport());
        still.transport = Some(own_transport());
        let (code, _) = still.verdict(Some(Role::A)).expect_err("not moved");
        assert_eq!(code, "REBIND_NOT_MOVED");
        // The view's epoch must still be the Node's current one, not a drained old epoch.
        let mut stale = passing_rebind();
        stale.session_epoch = Some([2u8; 16]);
        stale.epoch_stable = true;
        let (code, _) = stale.verdict(Some(Role::A)).expect_err("stale epoch");
        assert_eq!(code, "NO_SESSION_EPOCH");
    }

    #[test]
    fn the_relay_reports_no_remap_state_and_no_business_frame() {
        // Thirty-six forwarded frames with a zero commit is the Relay's correct picture.
        assert!(passing_relay_rebind().verdict(Some(Role::R)).is_ok());
        let mut commits = passing_relay_rebind();
        commits.stats = Some(Stats {
            forwarded: FORWARDED_REBIND,
            wire_sent_data: FORWARDED_REBIND,
            rebind_commits: 1,
            ..Stats::default()
        });
        let (code, _) = commits.verdict(Some(Role::R)).expect_err("relay commit");
        assert_eq!(code, "RELAY_REBIND");
        let mut probes = passing_relay_rebind();
        probes.stats = Some(Stats {
            forwarded: FORWARDED_REBIND,
            wire_sent_data: FORWARDED_REBIND,
            rebind_probes: 1,
            ..Stats::default()
        });
        assert!(probes.verdict(Some(Role::R)).is_err());
        // Thirty-five or thirty-seven frames are not the measured branch either.
        for forwarded in [FORWARDED_REBIND - 1, FORWARDED_REBIND + 1] {
            let mut measured = passing_relay_rebind();
            measured.stats = Some(Stats {
                forwarded,
                wire_sent_data: forwarded,
                ..Stats::default()
            });
            assert!(measured.verdict(Some(Role::R)).is_err(), "{forwarded}");
        }
    }

    #[test]
    fn pass_requires_every_measured_fact() {
        for kind in [ConnectionKind::Direct, ConnectionKind::Relayed] {
            assert!(passing(kind).verdict(Some(Role::A)).is_ok(), "{kind:?}");
        }
        fails_actor(|measured| measured.tested = false);
        fails_actor(|measured| measured.observations.truncate(3));
        fails_actor(|measured| measured.observations[2].socket = 1);
        fails_actor(|measured| {
            measured.observations[3].local_addr = SocketAddr::from(([10, 77, 0, 2], 40_000));
        });
        fails_actor(|measured| {
            measured.observations[1].server = measured.observations[0].server;
        });
        fails_actor(|measured| {
            measured.hints.remove(&Role::R);
        });
        // The Relay epoch is required even on a direct run: the fallback adjacency stays real.
        fails_actor(|measured| {
            measured.neighbor_epochs = BTreeMap::from([(Role::B, [3u8; 16])]);
        });
        fails_actor(|measured| measured.direct.attempted = false);
        fails_actor(|measured| measured.session_epoch = None);
        fails_actor(|measured| measured.session_count = 2);
        fails_actor(|measured| measured.path_active = false);
        fails_actor(|measured| measured.transport = None);
        fails_actor(|measured| measured.connection_kind = None);
        fails_actor(|measured| measured.path_hops = vec![Role::A, Role::B]);
        fails_actor(|measured| measured.sent = 7);
        fails_actor(|measured| measured.received = 7);
        fails_actor(|measured| measured.payload_verified = 7);
        fails_actor(|measured| measured.unique_sent_counters = 7);
        fails_actor(|measured| measured.counter_contiguous = false);
        fails_actor(|measured| measured.unique_received_sequences = 7);
        fails_actor(|measured| measured.epoch_stable = false);
        fails_actor(|measured| measured.stats = None);
        // A direct selection without a validated A/B adjacency can never PASS.
        let mut direct = passing(ConnectionKind::Direct);
        direct.direct.ready = false;
        assert!(direct.verdict(Some(Role::A)).is_err());
    }

    #[test]
    fn relay_pass_requires_zero_business_state() {
        assert!(
            passing_relay(ConnectionKind::Relayed)
                .verdict(Some(Role::R))
                .is_ok()
        );
        assert!(
            passing_relay(ConnectionKind::Direct)
                .verdict(Some(Role::R))
                .is_ok()
        );
        // R holds no business Session, no Path and no delivered packet.
        fails_relay(|measured| measured.session_count = 1);
        fails_relay(|measured| measured.session_epoch = Some([1u8; 16]));
        fails_relay(|measured| {
            measured.path_active = true;
            measured.path_hops = vec![Role::R, Role::A];
        });
        fails_relay(|measured| measured.sent = 8);
        fails_relay(|measured| measured.received = 8);
        fails_relay(|measured| measured.payload_verified = 8);
        fails_relay(|measured| {
            measured.stats = Some(Stats {
                forwarded: FORWARDED,
                wire_sent_data: FORWARDED,
                delivered: 1,
                ..Stats::default()
            });
        });
        fails_relay(|measured| {
            measured.stats = Some(Stats {
                forwarded: FORWARDED,
                wire_sent_data: FORWARDED,
                sent_data: 1,
                ..Stats::default()
            });
        });
        fails_relay(|measured| {
            measured.stats = Some(Stats {
                forwarded: 15,
                wire_sent_data: FORWARDED,
                ..Stats::default()
            });
        });
        fails_relay(|measured| {
            let mut resources = relay_resources(FORWARDED);
            resources.inbox = 1;
            measured.resources = Some(resources);
        });
        fails_relay(|measured| {
            let mut resources = relay_resources(FORWARDED);
            resources.sessions = 1;
            measured.resources = Some(resources);
        });
        fails_relay(|measured| {
            let mut resources = relay_resources(FORWARDED);
            resources.neighbors = 1;
            measured.resources = Some(resources);
        });
        fails_relay(|measured| {
            measured.neighbor_epochs = BTreeMap::from([(Role::A, [4u8; 16]), (Role::B, [4u8; 16])]);
        });
        // The Relay must own no remap state of its own, whatever branch the run took.
        fails_relay(|measured| {
            measured.stats = Some(Stats {
                forwarded: FORWARDED,
                wire_sent_data: FORWARDED,
                rebind_commits: 1,
                ..Stats::default()
            });
        });
        // A direct run may not report forwarded business frames, and vice versa.
        let mut direct = passing_relay(ConnectionKind::Direct);
        direct.stats = Some(Stats {
            forwarded: FORWARDED,
            wire_sent_data: FORWARDED,
            ..Stats::default()
        });
        assert!(direct.verdict(Some(Role::R)).is_err());
        let mut relayed = passing_relay(ConnectionKind::Relayed);
        relayed.forwarded = Some(0);
        assert!(relayed.verdict(Some(Role::R)).is_err());
        // A forwarding Relay is not a data endpoint and must not pass as one.
        assert!(
            passing_relay(ConnectionKind::Relayed)
                .verdict(Some(Role::A))
                .is_err()
        );
        assert!(
            passing(ConnectionKind::Relayed)
                .verdict(Some(Role::R))
                .is_err()
        );
    }

    #[test]
    fn blocked_report_claims_no_protocol_and_no_public_scope() {
        let block = State {
            role: Some(Role::R),
            ..State::default()
        }
        .report(
            Verdict::Blocked,
            Some(("UID_MAP_INITIAL", "guard".into())),
            Instant::now(),
        );
        assert_eq!(block.verdict, Verdict::Blocked);
        assert_eq!(block.exit_code(), 2);
        let report = block.report;
        assert_eq!(report["event"], json!("result"));
        assert_eq!(report["scenario_id"], json!("nat_hidden"));
        assert_eq!(report["status"], json!("BLOCKED"));
        assert_eq!(report["role"], json!("R"));
        assert_eq!(report["error_code"], json!("UID_MAP_INITIAL"));
        assert_eq!(report["mode"], json!("HOP_AUTH"));
        assert_eq!(report["mesh_protocol_tested"], json!(false));
        assert_eq!(report["rebind_supported"], json!(true));
        assert_eq!(report["rebind_exercised"], json!(false));
        assert_eq!(report["path_active"], json!(false));
        assert_eq!(report["path_id"], Value::Null);
        assert_eq!(report["selected_transport"], Value::Null);
        assert_eq!(report["session_epoch"], Value::Null);
        assert_eq!(report["session_count"], json!(0));
        assert_eq!(report["observations"], json!([]));
        assert_eq!(report["stats"], Value::Null);
        assert_eq!(report["isolation"], Value::Null);
        assert_eq!(report["scope"], json!("triple_nat_hidden_actor"));
        assert_eq!(report["controlled_public_relay_test_allowed"], json!(false));
        assert_eq!(report["public_deployment_allowed"], json!(false));
        // The zeroed result must not look like a completed run.
        assert_ne!(block.verdict, Verdict::Pass);
        assert_eq!(report["direct"]["attempted"], json!(false));
        assert_eq!(report["forwarded"], Value::Null);
    }
}
