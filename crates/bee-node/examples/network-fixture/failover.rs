//! `network-fixture --json nat_failover`: one role of the four-process failover cell.
//!
//! Four independent processes each build exactly one `Node` on one owned IPv4 socket, publish four
//! same-socket STUN observations, admit each other through the existing Cookie and signed Noise
//! NeighborAuth exchange, install three paths (`P1` via R1, `P2` via R2 and the serial `PS`
//! R1->R2) and then measure a fixed `CYCLES = 10` real switches. A sends over the path the real
//! Manager selected; a trusted NAT controller drops that frame; A first observes the missing echo,
//! only then invalidates the Manager view and moves the same Flow to the other endpoint path. No
//! Counter is reset, no Label, MAC or key is edited, nothing is encrypted by hand and no clock is
//! faked: every wire frame comes from `Node::send_ip`, every path view is read back through
//! `Node::path_transport` and every switch is driven by one real `Faulted`/`Restored` document
//! pair from the controlling fixture.
//!
//! Output is `ready`, `observed`, `hints`, `neighbors_ready`, `session_ready`, `paths_ready`,
//! `serving`, `prelude_done`, `fault_request`, `recovered`, `cycle_done`, `summary_ready` and one
//! final `result` line. Private, Noise, Hop, Session and business keys, ciphertext and raw payloads
//! never leave the process; a sent frame is reduced to its literal `SHA256(DATA[4:-16])` digest.
use super::helpers::{
    IPV4_HEADER as INNER_HEADER, MAX_INPUT, ResourceFields, StatsFields, checksum, hex, line,
    resources_json, stats_json, unhex,
};
use bee_core::{
    EpochId, NetworkId, NodeId, PathId,
    identity::{Identity, Trust, node_id},
    transport::TransportKind,
};
use bee_node::{Limits, NetScope, Node, ReadyTransport, Resources, Stats};
use bee_path::manager::{COOLDOWN_MS, FlowKey, Manager, ReadyPath, Selected};
use bee_wire::DataHeader;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::Write,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::mpsc,
    time::{Duration, Instant},
};

const ROLE_ENV: &str = "BEE_LAB_FAILOVER_ROLE";
const SCENARIO: &str = "nat_failover";
/// The single owned address and pinned port of every role in its own namespace.
const OWN_PORT: u16 = 47_777;
/// The one socket each role uses; no observation or delivery may name another.
const SOCKET: usize = 0;
const SERVERS_PER_ROLE: usize = 4;
const STUN_PORTS: [u16; 2] = [3478, 3479];
/// The four observations must all be in within this slice budget.
const STUN_END_MS: u64 = 3_000;
/// Hard wall for the whole actor, on the real local clock; the exec wrapper is slightly wider.
const DEADLINE_MS: u64 = 90_000;
/// Bound on waiting for the controlled config, so the protocol keeps most of the deadline.
const CONFIG_WAIT_MS: u64 = 5_000;
const STEP_MS: u64 = 2;
/// Config, hints, neighbors, sessions, paths, serve and finish, plus two documents per switch.
const MAX_DOCUMENTS: usize = 7 + CYCLE_STEPS;
const PROBE_EVERY_MS: u64 = 20_000;
/// One fixed wall clock for the whole cell: Cookie retries are bucketed by `wall / 10`, so
/// independently started roles must not disagree. It is a fixed fixture clock, not a real NTP
/// value; every local deadline below uses the monotonic millisecond clock instead.
const WALL: u64 = 1_800_000_000;
const LEASE: u16 = 60;
const TTL: u8 = 8;
/// How long a dropped frame may stay silent before it counts as lost.
const LOSS_WAIT_MS: u64 = 150;
/// How long an expected echo may take before the measurement itself failed.
const ECHO_WAIT_MS: u64 = 2_000;
const INNER_PROTOCOL: u8 = 253;
const MARKER: &[u8] = b"mesh-failover-v1";
/// The one direction marker A writes; an echo is the peer's request bytes verbatim.
const REQUEST: u8 = 0;

/// The serial prelude: one TTL-3 echo, then the two frames the relays must drop.
const PRELUDE: [(u16, u8); 3] = [(0, 3), (1, 2), (2, 1)];
/// The four real application samples, two per non-serial path.
const SAMPLES: [(u16, Route); 4] = [
    (3, Route::P1),
    (4, Route::P1),
    (5, Route::P2),
    (6, Route::P2),
];
/// The three inner sequences of cycle 0; every cycle adds three, so the last one is 36.
const FAULT_SEQ: u16 = 7;
const BACKUP_SEQ: u16 = 8;
const RESTORE_SEQ: u16 = 9;
/// The fixed number of real switches this cell measures, one trusted NAT drop each.
const CYCLES: u64 = 10;
/// A sends the three prelude frames, four samples, then one fault and two echoes per cycle.
const SENT: u64 = 7 + 3 * CYCLES;
/// Every accepted request is echoed once: the prelude echo, four samples, two per cycle.
const ECHOES: u64 = 5 + 2 * CYCLES;
/// Two TTL drops plus the one dropped frame of every cycle are the only allowed losses.
const LOST: u64 = 2 + CYCLES;
/// The two cycle documents of one switch; only A is sent them.
const CYCLE_STEPS: usize = 2 * CYCLES as usize;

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

/// The four fixed roles; permissions and addresses are compile-time facts, never configurable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Role {
    A,
    B,
    R1,
    R2,
}
impl Role {
    const ALL: [Role; 4] = [Role::A, Role::B, Role::R1, Role::R2];
    fn from_env() -> Option<Self> {
        match std::env::var(ROLE_ENV).ok()?.as_str() {
            "A" => Some(Self::A),
            "B" => Some(Self::B),
            "R1" => Some(Self::R1),
            "R2" => Some(Self::R2),
            _ => None,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
            Self::R1 => "R1",
            Self::R2 => "R2",
        }
    }
    fn byte(self) -> u8 {
        self as u8
    }
    /// A/B hold the business key; the two relays only forward.
    fn data(self) -> bool {
        matches!(self, Self::A | Self::B)
    }
    fn relay(self) -> bool {
        !self.data()
    }
    fn other(self) -> Option<Self> {
        match self {
            Self::A => Some(Self::B),
            Self::B => Some(Self::A),
            Self::R1 | Self::R2 => None,
        }
    }
    /// The roles this role's config map must name, and nobody else.
    fn others(self) -> Vec<Self> {
        Self::ALL.into_iter().filter(|role| *role != self).collect()
    }
    fn owned(self) -> Ipv4Addr {
        match self {
            Self::A => Ipv4Addr::new(10, 77, 0, 2),
            Self::B => Ipv4Addr::new(10, 78, 0, 2),
            Self::R1 => Ipv4Addr::new(10, 79, 0, 2),
            Self::R2 => Ipv4Addr::new(10, 80, 0, 2),
        }
    }
    /// The one pinned IPv4 bind of this role; socket 0 is the only socket.
    fn binds(self) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(self.owned()), OWN_PORT)
    }
    /// The fixed public mapping the controlled NAT really gives this role's private socket.
    fn public(self) -> Ipv4Addr {
        match self {
            Self::A => Ipv4Addr::new(192, 168, 170, 2),
            Self::B => Ipv4Addr::new(192, 168, 170, 3),
            Self::R1 => Ipv4Addr::new(192, 168, 170, 4),
            Self::R2 => Ipv4Addr::new(192, 168, 170, 5),
        }
    }
    /// The four fixed same-socket observers of this role's own controlled NAT.
    fn servers(self) -> [SocketAddr; SERVERS_PER_ROLE] {
        let (low, high) = match self {
            Self::A => (10, 11),
            Self::B => (12, 13),
            Self::R1 => (14, 15),
            Self::R2 => (16, 17),
        };
        let address = |host: u8, port: u16| {
            SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(
                    self.public().octets()[0],
                    self.public().octets()[1],
                    self.public().octets()[2],
                    host,
                )),
                port,
            )
        };
        [
            address(low, STUN_PORTS[0]),
            address(low, STUN_PORTS[1]),
            address(high, STUN_PORTS[0]),
            address(high, STUN_PORTS[1]),
        ]
    }
    /// The NeighborAuth hops this role initiates; the same pair is never started from both ends.
    fn initiates(self) -> &'static [Role] {
        match self {
            Self::A | Self::B => &[Role::R1, Role::R2],
            Self::R1 => &[Role::R2],
            Self::R2 => &[],
        }
    }
    /// The only endpoints this role presets: a relay presets the other relay and never an endpoint.
    fn configured(self) -> &'static [Role] {
        match self {
            Self::A | Self::B => &[Role::R1, Role::R2],
            Self::R1 => &[Role::R2],
            Self::R2 => &[Role::R1],
        }
    }
    /// Every adjacency that must be READY before the paths phase: two for A/B, three per relay.
    fn required_neighbors(self) -> &'static [Role] {
        match self {
            Self::A | Self::B => &[Role::R1, Role::R2],
            Self::R1 => &[Role::R2, Role::A, Role::B],
            Self::R2 => &[Role::R1, Role::A, Role::B],
        }
    }
    fn expected_sessions(self) -> usize {
        usize::from(self.data())
    }
    /// Only an endpoint installs source paths; a relay never holds a business Session or path.
    fn installs_paths(self) -> bool {
        self.data()
    }
}

/// The three installed paths; a route tag travels inside the AEAD-protected inner payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route {
    P1,
    P2,
    Serial,
}
impl Route {
    const ALL: [Route; 3] = [Self::P1, Self::P2, Self::Serial];
    fn name(self) -> &'static str {
        match self {
            Self::P1 => "P1",
            Self::P2 => "P2",
            Self::Serial => "PS",
        }
    }
    fn byte(self) -> u8 {
        match self {
            Self::P1 => 1,
            Self::P2 => 2,
            Self::Serial => 3,
        }
    }
    fn parse(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::P1),
            2 => Some(Self::P2),
            3 => Some(Self::Serial),
            _ => None,
        }
    }
    fn slot(self) -> usize {
        match self {
            Self::P1 => 0,
            Self::P2 => 1,
            Self::Serial => 2,
        }
    }
}

/// One role's refusal to continue, carrying the contract code the parent reads.
#[derive(Debug)]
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
        format!("{ROLE_ENV} must be exactly A, B, R1 or R2"),
    ))?;
    state.role = Some(role);
    // The owned namespace guard runs before any bind or public-key exchange; its actual JSON is
    // the only isolation evidence this process reports.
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
    let self_id = identity.id();
    state.self_id = Some(self_id);
    // The only bytes on stdout before the result are this local public bootstrap key.
    emit(&json!({
        "event": "ready",
        "scenario_id": SCENARIO,
        "role": role.name(),
        "public_key_hex": hex(&public),
    }))
    .map_err(|()| Outcome::Failed("READY_WRITE", "the ready line could not be written".into()))?;
    // One bounded stdin reader serves every fixed document of this process.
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
    state.network = Some(config.network);
    state.peers = config
        .publics
        .iter()
        .map(|(other, key)| (*other, node_id(key)))
        .collect();
    // Exactly the four controlled members: A/B data endpoints, R1/R2 relays, never both.
    let mut trust = Trust::new(config.network);
    for (other, key) in &config.publics {
        trust.add(*key, other.relay(), other.data());
    }
    trust.add(public, role.relay(), role.data());
    let mut node = Node::bind_in_scope(
        identity,
        trust,
        &[role.binds()],
        NetScope::IsolatedLab,
        Limits::default(),
    )
    .map_err(|error| Outcome::Failed("BIND", format!("bind: {error:?}")))?;
    let local = node
        .addresses()
        .map_err(|error| Outcome::Failed("LOCAL_ADDRESS", format!("local address: {error:?}")))?;
    if local.len() != 1 || local[0] != role.binds() {
        return Err(Outcome::Failed(
            "BIND_ADDRESSES",
            format!("bound {local:?} instead of the fixed {:?}", role.binds()),
        ));
    }
    state.local = local;
    // Bind barrier: the parent waits for this line before it configures the other three roles.
    emit(&json!({
        "event": "bound",
        "scenario_id": SCENARIO,
        "role": role.name(),
        "node_id": hex(&self_id),
        "socket": SOCKET,
        "local_addrs": state.local.iter().map(SocketAddr::to_string).collect::<Vec<_>>(),
        "isolation": state.isolation.clone(),
    }))
    .map_err(|()| Outcome::Failed("BOUND_WRITE", "the bound line could not be written".into()))?;
    let mut gate = Gate::for_role(role);
    let mut measured = Measured::default();
    let outcome = flow(
        &mut node,
        role,
        state,
        &lines,
        &mut gate,
        &mut measured,
        started,
    );
    // Every measured value survives a phase failure; nothing is inferred from the spawn.
    measured.tested |= node.stats.noise_started > 0 || measured.sent > 0;
    measured.session_count = Some(node.session_count());
    measured.session_epoch = measured.session_epoch.or_else(|| {
        role.other()
            .and_then(|other| node.session_epoch(state.peers[&other]))
    });
    measured.hops = role
        .required_neighbors()
        .iter()
        .filter_map(|other| {
            node.neighbor_epoch(state.peers[other])
                .map(|epoch| (other.name(), epoch))
        })
        .collect();
    measured.resources = Some(node.resources());
    measured.stats = Some(std::mem::take(&mut node.stats));
    state.measured = measured;
    outcome?;
    state
        .measured
        .judge(role)
        .map_err(|(code, reason)| Outcome::Failed(code, reason))
}

fn flow(
    node: &mut Node,
    role: Role,
    state: &mut State,
    lines: &Lines,
    gate: &mut Gate,
    measured: &mut Measured,
    started: Instant,
) -> Result<(), Outcome> {
    let observations = observe(node, role, started)?;
    let external = observations[0].external_addr;
    emit(&json!({
        "event": "observed",
        "scenario_id": SCENARIO,
        "role": role.name(),
        "own_external_addr": external.to_string(),
        "observations": observations.iter().map(Obs::json).collect::<Vec<_>>(),
    }))
    .map_err(|()| {
        Outcome::Failed(
            "OBSERVED_WRITE",
            "the observed line could not be written".into(),
        )
    })?;
    state.observations = observations;

    let value = document(lines, node, started, gate, Phase::Hints)?;
    let endpoints = hints(&value)
        .map_err(|code| Outcome::Failed(code, "the hints document was rejected".into()))?;
    emit(&json!({
        "event": "hints",
        "scenario_id": SCENARIO,
        "role": role.name(),
        "endpoints": endpoints_json(&endpoints),
    }))
    .map_err(|()| Outcome::Failed("HINTS_WRITE", "the hints line could not be written".into()))?;
    // Only the preset endpoints are configured: A/B reach the relays and each relay reaches the
    // other one for the serial path. A relay never presets an endpoint; A and B are admitted by
    // its own Cookie+Noise gate, which is the only way into a relay.
    for other in role.configured() {
        node.add_peer(state.peers[other], vec![endpoints[other]])
            .map_err(|error| {
                Outcome::Failed("PEER_ADD", format!("add_peer {}: {error:?}", other.name()))
            })?;
    }

    document(lines, node, started, gate, Phase::Neighbors)?;
    for other in role.initiates() {
        node.begin_neighbor(state.peers[other], WALL, now_ms(started))
            .map_err(|error| {
                Outcome::Failed(
                    "NEIGHBOR_START",
                    format!("begin_neighbor {}: {error:?}", other.name()),
                )
            })?;
        measured.tested = true;
    }
    let required: Vec<NodeId> = role
        .required_neighbors()
        .iter()
        .map(|other| state.peers[other])
        .collect();
    let ready = wait(node, started, DEADLINE_MS, |node, _| {
        required
            .iter()
            .all(|peer| node.neighbor_epoch(*peer).is_some())
    })
    .map_err(|error| Outcome::Failed("NEIGHBOR_POLL", error))?;
    if !ready {
        return Err(Outcome::Failed(
            "NEIGHBOR_TIMEOUT",
            "a required NeighborAuth hop was not READY before the deadline".into(),
        ));
    }
    let hops: BTreeMap<&'static str, EpochId> = role
        .required_neighbors()
        .iter()
        .filter_map(|other| {
            node.neighbor_epoch(state.peers[other])
                .map(|epoch| (other.name(), epoch))
        })
        .collect();
    emit(&json!({
        "event": "neighbors_ready",
        "scenario_id": SCENARIO,
        "role": role.name(),
        "node_id": hex(&peer(state, role)?),
        "neighbor_epochs": epochs_json(&hops),
        "neighbor_count": hops.len(),
    }))
    .map_err(|()| {
        Outcome::Failed(
            "NEIGHBORS_WRITE",
            "the neighbors_ready line could not be written".into(),
        )
    })?;

    document(lines, node, started, gate, Phase::Sessions)?;
    sessions_stage(node, role, state, measured, started)?;
    document(lines, node, started, gate, Phase::Paths)?;
    paths_stage(node, role, state, measured, started)?;

    document(lines, node, started, gate, Phase::Serve)?;
    // All four roles announce the serve phase once; only A then drives the measurement.
    emit(&json!({
        "event": "serving",
        "scenario_id": SCENARIO,
        "role": role.name(),
        "session_count": node.session_count(),
    }))
    .map_err(|()| {
        Outcome::Failed(
            "SERVING_WRITE",
            "the serving line could not be written".into(),
        )
    })?;
    match role {
        Role::A => a_serve(node, state, lines, gate, measured, started),
        Role::B | Role::R1 | Role::R2 => {
            if role == Role::B {
                let other = role.other().ok_or(Outcome::Failed(
                    "NO_PEER",
                    "the peer identity is missing".into(),
                ))?;
                // The echo target is the peer's real NodeId, resolved from this cell's own map.
                let peer_id = peer(state, other)?;
                let epoch = measured.session_epoch.ok_or(Outcome::Failed(
                    "NO_SESSION_EPOCH",
                    "the end-to-end Session epoch is missing".into(),
                ))?;
                await_finish(node, started, lines, gate, |node, started| {
                    echo_ready(node, measured, peer_id, epoch, started)
                })
            } else {
                await_finish(node, started, lines, gate, |_, _| Ok(()))
            }
        }
    }
}

/// Four real same-socket STUN observations. A mapping is a local fact: it is never membership, a
/// Neighbor, a Path or a destination, and it authorizes nothing.
fn observe(node: &mut Node, role: Role, started: Instant) -> Result<Vec<Obs>, Outcome> {
    let servers = role.servers();
    let now = now_ms(started);
    for server in servers {
        node.begin_stun(SOCKET, server, now).map_err(|error| {
            Outcome::Failed(
                "STUN_REQUEST",
                format!("begin_stun {server} on socket {SOCKET}: {error:?}"),
            )
        })?;
    }
    let complete = wait(node, started, STUN_END_MS, |node, now| {
        let observations = node.stun_observations(now);
        servers.iter().all(|server| {
            observations
                .iter()
                .any(|o| o.socket == SOCKET as u32 && o.server == *server)
        })
    })
    .map_err(|error| Outcome::Failed("STUN_POLL", error))?;
    let ours: Vec<Obs> = node
        .stun_observations(now_ms(started))
        .into_iter()
        .filter(|o| o.socket == SOCKET as u32 && servers.contains(&o.server))
        .map(Obs::of)
        .collect();
    if !complete || ours.len() != SERVERS_PER_ROLE {
        return Err(Outcome::Failed(
            "STUN_TIMEOUT",
            format!(
                "{} of {SERVERS_PER_ROLE} same-socket observations arrived before 3s",
                ours.len()
            ),
        ));
    }
    if ours
        .iter()
        .any(|o| o.socket != SOCKET as u32 || o.expires_at <= o.observed_at)
    {
        return Err(Outcome::Failed(
            "STUN_INCOMPLETE",
            "an observation was not a complete same-socket record".into(),
        ));
    }
    let local = ours[0].local_addr;
    if ours.iter().any(|o| o.local_addr != local) {
        return Err(Outcome::Failed(
            "STUN_SOCKET_MISMATCH",
            "the observations did not share one local address".into(),
        ));
    }
    let expected = role.servers();
    let mapped = expected.map(|server| {
        ours.iter()
            .find(|o| o.server == server)
            .map(|o| o.external_addr)
    });
    let profile_matches = mapping_profile(mapped, role.data());
    if ours
        .iter()
        .any(|o| o.external_addr.ip() != IpAddr::V4(role.public()))
        || !profile_matches
    {
        return Err(Outcome::Failed(
            "STUN_MAPPING_MISMATCH",
            "same-socket observations did not match the role's calibrated mapping profile".into(),
        ));
    }
    Ok(ours)
}

/// The calibrated mapping profile of one role, indexed by `Role::servers`: A and B map per
/// destination address, so the two ports on one observer address share a tuple while the two
/// observer addresses differ; R1 and R2 keep one tuple for all four. Pure, so the calibration is
/// checkable without a socket, and never a configurable policy.
fn mapping_profile(mapped: [Option<SocketAddr>; SERVERS_PER_ROLE], data: bool) -> bool {
    if mapped.iter().any(Option::is_none) {
        return false;
    }
    if data {
        mapped[0] == mapped[1] && mapped[2] == mapped[3] && mapped[0] != mapped[2]
    } else {
        mapped.iter().all(|address| *address == mapped[0])
    }
}

/// Both endpoints confirm the Session before any path can overtake its final handshake packet.
fn sessions_stage(
    node: &mut Node,
    role: Role,
    state: &State,
    measured: &mut Measured,
    started: Instant,
) -> Result<(), Outcome> {
    if role.data() {
        let other = role.other().ok_or(Outcome::Failed(
            "NOT_ENDPOINT",
            "only an endpoint establishes a business Session".into(),
        ))?;
        let other_id = peer(state, other)?;
        let setup_until = now_ms(started).saturating_add(3_000).min(DEADLINE_MS);
        node.set_route(other_id, peer(state, Role::R1)?)
            .map_err(|error| Outcome::Failed("ROUTE", format!("set_route: {error:?}")))?;
        if role == Role::A {
            // The one end-to-end handshake of this cell; B only answers it.
            node.begin_session(other_id, WALL, now_ms(started))
                .map_err(|error| {
                    Outcome::Failed("SESSION_START", format!("begin_session: {error:?}"))
                })?;
            measured.tested = true;
        }
        let ready = wait(node, started, setup_until, |node, _| {
            node.session_epoch(other_id).is_some()
        })
        .map_err(|error| Outcome::Failed("SESSION_POLL", error))?;
        if !ready {
            return Err(Outcome::Failed(
                "SESSION_TIMEOUT",
                format!("Session not READY: {:?}", node.stats),
            ));
        }
        let epoch = node.session_epoch(other_id).ok_or(Outcome::Failed(
            "NO_SESSION_EPOCH",
            "the end-to-end Session epoch disappeared".into(),
        ))?;
        measured.session_epoch = Some(epoch);
    }
    emit(&json!({
        "event": "session_ready",
        "scenario_id": SCENARIO,
        "role": role.name(),
        "session_epoch": measured.session_epoch.map(|epoch| hex(&epoch)),
        "session_count": node.session_count(),
    }))
    .map_err(|()| {
        Outcome::Failed(
            "SESSION_WRITE",
            "the Session barrier could not be written".into(),
        )
    })?;
    Ok(())
}

/// The three real path views, installed only after the shared Session barrier.
fn paths_stage(
    node: &mut Node,
    role: Role,
    state: &State,
    measured: &mut Measured,
    started: Instant,
) -> Result<(), Outcome> {
    if !role.installs_paths() {
        // A relay holds no business Session and no SourcePath; it only keeps polling control.
        emit(&json!({
            "event": "paths_ready",
            "scenario_id": SCENARIO,
            "role": role.name(),
            "node_id": hex(&peer(state, role)?),
            "session_epoch": Value::Null,
            "session_count": node.session_count(),
            "paths": Value::Object(serde_json::Map::new()),
            "paths_installed": 0,
        }))
        .map_err(|()| {
            Outcome::Failed(
                "PATHS_WRITE",
                "the paths_ready line could not be written".into(),
            )
        })?;
        return Ok(());
    }
    let other = role.other().ok_or(Outcome::Failed(
        "NOT_ENDPOINT",
        "only an endpoint installs source paths".into(),
    ))?;
    let other_id = peer(state, other)?;
    let epoch = measured.session_epoch.ok_or(Outcome::Failed(
        "NO_SESSION_EPOCH",
        "the shared Session barrier is missing".into(),
    ))?;
    if node.session_epoch(other_id) != Some(epoch) {
        return Err(Outcome::Failed(
            "SESSION_CHANGED",
            "the Session changed after the barrier".into(),
        ));
    }
    let setup_until = now_ms(started).saturating_add(3_000).min(DEADLINE_MS);
    let mut installed: [Option<PathId>; 3] = [None; 3];
    for route in Route::ALL {
        let path = node
            .install(state.hops(route)?, LEASE, WALL, now_ms(started))
            .map_err(|error| {
                Outcome::Failed(
                    "PATH_INSTALL",
                    format!("install {}: {error:?}", route.name()),
                )
            })?;
        installed[route.slot()] = Some(path);
    }
    let active = wait(node, started, setup_until, |node, now| {
        installed
            .iter()
            .flatten()
            .all(|path| node.is_active(*path, now))
    })
    .map_err(|error| Outcome::Failed("PATH_POLL", error))?;
    if !active {
        return Err(Outcome::Failed(
            "PATH_INACTIVE",
            format!(
                "paths {:?} not all ACTIVE: {:?}",
                installed.map(|p| p.map(|p| node.is_active(p, now_ms(started)))),
                node.stats
            ),
        ));
    }
    for route in Route::ALL {
        let path = installed[route.slot()].ok_or(Outcome::Failed(
            "NO_PATH",
            "the installed path id is missing".into(),
        ))?;
        let view = check_view(node, path, epoch, state.next_hop(route)?, other_id, started)?;
        measured.views[route.slot()] = Some(view);
    }
    emit(&json!({
        "event": "paths_ready",
        "scenario_id": SCENARIO,
        "role": role.name(),
        "node_id": hex(&peer(state, role)?),
        "session_epoch": hex(&epoch),
        "session_count": node.session_count(),
        "paths": measured.path_views(),
        "paths_installed": Route::ALL.len(),
    }))
    .map_err(|()| {
        Outcome::Failed(
            "PATHS_WRITE",
            "the paths_ready line could not be written".into(),
        )
    })?;
    Ok(())
}

/// A's whole measurement: the serial prelude, four real app samples, then the fixed switches.
fn a_serve(
    node: &mut Node,
    state: &State,
    lines: &Lines,
    gate: &mut Gate,
    measured: &mut Measured,
    started: Instant,
) -> Result<(), Outcome> {
    let mut serve = Serve::new(node, state, lines, gate, measured, started)?;
    serve.prelude()?;
    serve.samples()?;
    let mut sticky = serve.seed_manager()?;
    serve.cycles(&mut sticky)?;
    serve.summary()?;
    serve.finish()
}

/// The mutable context of A's serve phase: the Node, its documents, the measurement and the two
/// fixed identities every focused step below needs.
struct Serve<'a> {
    node: &'a mut Node,
    state: &'a State,
    lines: &'a Lines,
    gate: &'a mut Gate,
    measured: &'a mut Measured,
    started: Instant,
    /// B's real NodeId; every echo A waits for must come from it.
    other: NodeId,
    /// The end-to-end Session epoch both endpoints share.
    epoch: EpochId,
}

impl<'a> Serve<'a> {
    fn new(
        node: &'a mut Node,
        state: &'a State,
        lines: &'a Lines,
        gate: &'a mut Gate,
        measured: &'a mut Measured,
        started: Instant,
    ) -> Result<Self, Outcome> {
        let other = peer(state, Role::B)?;
        let epoch = measured.session_epoch.ok_or(Outcome::Failed(
            "NO_SESSION_EPOCH",
            "the end-to-end Session epoch is missing".into(),
        ))?;
        Ok(Self {
            node,
            state,
            lines,
            gate,
            measured,
            started,
            other,
            epoch,
        })
    }

    /// The serial prelude: one real serial echo, then the two frames the relays must drop.
    fn prelude(&mut self) -> Result<(), Outcome> {
        let serial = self.measured.view(Route::Serial).ok_or(Outcome::Failed(
            "NO_PATH_VIEW",
            "the serial path view is missing".into(),
        ))?;
        // Only the first step may come back; a TTL-2 and TTL-1 frame are the two expected losses.
        let mut prelude = Vec::new();
        for (index, (seq, ttl)) in PRELUDE.iter().copied().enumerate() {
            let since = Instant::now();
            let counter = send(
                self.node,
                self.measured,
                &serial,
                Route::Serial,
                seq,
                ttl,
                self.started,
            )?;
            // The frame `send` just recorded: its real wire length and protected digest are reused
            // here instead of being re-encrypted or recomputed.
            let (wire_len, sha256) = self
                .measured
                .frames
                .last()
                .map_or((0, String::new()), |frame| {
                    (frame.wire_len, frame.digest.clone())
                });
            let window = self::window(
                self.node,
                self.started,
                since,
                self.other,
                self.epoch,
                &inner(seq, Route::Serial),
                if index == 0 {
                    ECHO_WAIT_MS
                } else {
                    LOSS_WAIT_MS
                },
            )?;
            self.measured.absorb(&window);
            if let Some((rtt, _)) = window.matched {
                if index != 0 {
                    return Err(Outcome::Failed(
                        "PRELUDE_TTL_NOT_ENFORCED",
                        format!("inner sequence {seq} with TTL {ttl} came back"),
                    ));
                }
                self.measured.received += 1;
                self.measured.payload_verified += 1;
                self.measured.seqs.push(seq);
                self.measured.rtts.push((Route::Serial, rtt));
                prelude.push(json!({
                    "seq": seq,
                    "ttl": ttl,
                    "counter": counter,
                    "wire_len": wire_len,
                    "sha256": sha256,
                    "echoed": true,
                    "rtt_us": rtt,
                    "waited_ms": 0,
                }));
            } else {
                if index == 0 {
                    return Err(Outcome::Failed(
                        "PRELUDE_ECHO_TIMEOUT",
                        format!("the TTL-{ttl} serial echo for sequence {seq} never arrived"),
                    ));
                }
                prelude.push(json!({
                    "seq": seq,
                    "ttl": ttl,
                    "counter": counter,
                    "wire_len": wire_len,
                    "sha256": sha256,
                    "echoed": false,
                    "rtt_us": Value::Null,
                    "waited_ms": LOSS_WAIT_MS,
                }));
            }
        }
        self.measured.prelude = Some(Value::Array(prelude.clone()));
        emit(&json!({
            "event": "prelude_done",
            "scenario_id": SCENARIO,
            "role": Role::A.name(),
            "steps": prelude,
            "echoed": 1,
            "timed_out": PRELUDE.len() - 1,
        }))
        .map_err(|()| {
            Outcome::Failed(
                "PRELUDE_WRITE",
                "the prelude_done line could not be written".into(),
            )
        })?;
        Ok(())
    }

    /// Two real application echoes per non-serial path, each measured on the local clock.
    fn samples(&mut self) -> Result<(), Outcome> {
        for (seq, route) in SAMPLES {
            let view = self.measured.view(route).ok_or(Outcome::Failed(
                "NO_PATH_VIEW",
                format!("the {} path view is missing", route.name()),
            ))?;
            let (_, rtt, _) =
                expect_echo(self.node, self.measured, &view, route, seq, self.started)?;
            self.measured.rtts.push((route, rtt));
        }
        Ok(())
    }

    /// The seeded sticky Flow and the two direct views every switch is decided on.
    fn seed_manager(&mut self) -> Result<Sticky, Outcome> {
        let network = self.state.network.ok_or(Outcome::Failed(
            "NO_NETWORK",
            "the controlled NetworkId is missing".into(),
        ))?;
        let mut manager = Manager::new(network, NetScope::IsolatedLab)
            .map_err(|error| Outcome::Failed("MANAGER", format!("Manager::new: {error:?}")))?;
        let p1 = self.measured.view(Route::P1).ok_or(Outcome::Failed(
            "NO_PATH_VIEW",
            "the P1 view is missing".into(),
        ))?;
        let p2 = self.measured.view(Route::P2).ok_or(Outcome::Failed(
            "NO_PATH_VIEW",
            "the P2 view is missing".into(),
        ))?;
        let flow = flow_key();
        // Seed the sticky flow on the one view the Manager may see first, with a real sample.
        manager
            .ready(
                ready_path(
                    &p1,
                    network,
                    self.measured.min_rtt(Route::P1)?,
                    self.measured.loss_ppm(Route::P1),
                    now_ms(self.started),
                ),
                now_ms(self.started),
            )
            .map_err(|error| Outcome::Failed("MANAGER_READY", format!("ready P1: {error:?}")))?;
        let selected = manager
            .select(self.other, flow, self.epoch, now_ms(self.started))
            .map_err(|error| Outcome::Failed("MANAGER_SELECT", format!("select: {error:?}")))?;
        if selected.path != p1.path {
            return Err(Outcome::Failed(
                "STICKY_SEED",
                "the seeded flow did not start on P1".into(),
            ));
        }
        manager
            .ready(
                ready_path(
                    &p2,
                    network,
                    self.measured.min_rtt(Route::P2)?,
                    self.measured.loss_ppm(Route::P2),
                    now_ms(self.started),
                ),
                now_ms(self.started),
            )
            .map_err(|error| Outcome::Failed("MANAGER_READY", format!("ready P2: {error:?}")))?;
        Ok(Sticky {
            manager,
            network,
            flow,
            p1,
            p2,
            selected,
        })
    }

    /// All fixed switches, one trusted NAT drop each.
    fn cycles(&mut self, sticky: &mut Sticky) -> Result<(), Outcome> {
        for cycle in 0..CYCLES {
            if cycle > 0 {
                self.reselect(sticky)?;
            }
            let fault = self.fault(cycle, sticky)?;
            self.recover(cycle, sticky, fault)?;
        }
        Ok(())
    }

    /// From the second switch on, the real Manager decides which path the next cycle faults: both
    /// views are re-read from the Node and reported with their measured RTT and real loss.
    fn reselect(&mut self, sticky: &mut Sticky) -> Result<(), Outcome> {
        for route in [Route::P1, Route::P2] {
            let known = self.measured.view(route).ok_or(Outcome::Failed(
                "NO_PATH_VIEW",
                format!("the {} view is missing", route.name()),
            ))?;
            let view = check_view(
                self.node,
                known.path,
                self.epoch,
                known.next_hop,
                self.other,
                self.started,
            )?;
            self.measured.views[route.slot()] = Some(view);
            sticky
                .manager
                .ready(
                    ready_path(
                        &view,
                        sticky.network,
                        self.measured.min_rtt(route)?,
                        self.measured.loss_ppm(route),
                        now_ms(self.started),
                    ),
                    now_ms(self.started),
                )
                .map_err(|error| {
                    Outcome::Failed(
                        "MANAGER_READY",
                        format!("ready {}: {error:?}", route.name()),
                    )
                })?;
        }
        sticky.selected = sticky
            .manager
            .select(self.other, sticky.flow, self.epoch, now_ms(self.started))
            .map_err(|error| Outcome::Failed("MANAGER_SELECT", format!("reselect: {error:?}")))?;
        Ok(())
    }

    /// The first half of one switch: request the drop, prove the frame is lost, then invalidate the
    /// Manager view only after that observation.
    fn fault(&mut self, cycle: u64, sticky: &mut Sticky) -> Result<Fault, Outcome> {
        let current = direct_route(sticky.selected.path, &sticky.p1, &sticky.p2)?;
        let standby = if current == Route::P1 {
            Route::P2
        } else {
            Route::P1
        };
        let (fault_seq, backup_seq, restore_seq) = cycle_seqs(cycle)?;
        let faulted_view = self.measured.view(current).ok_or(Outcome::Failed(
            "NO_PATH_VIEW",
            format!("the {} view is missing", current.name()),
        ))?;
        let standby_view = self.measured.view(standby).ok_or(Outcome::Failed(
            "NO_PATH_VIEW",
            format!("the {} view is missing", standby.name()),
        ))?;
        emit(&json!({
            "event": "fault_request",
            "scenario_id": SCENARIO,
            "role": Role::A.name(),
            "cycle": cycle,
            "relay": relay_name(current),
            "path_id": hex(&sticky.selected.path),
        }))
        .map_err(|()| {
            Outcome::Failed(
                "FAULT_WRITE",
                "the fault_request line could not be written".into(),
            )
        })?;

        // The trusted NAT controller has already confirmed its drop before this document arrives.
        let faulted = document(
            self.lines,
            self.node,
            self.started,
            self.gate,
            Phase::Faulted,
        )?;
        cycle_document(&faulted, cycle)?;
        let faulted_at = Instant::now();

        // The same real selected path, one more frame: it must stay silent, and the address proof
        // that carries it must still be valid, so the loss is the controller's and not an expiry.
        let since = Instant::now();
        let missing_counter = send(
            self.node,
            self.measured,
            &faulted_view,
            current,
            fault_seq,
            TTL,
            self.started,
        )?;
        let window = self::window(
            self.node,
            self.started,
            since,
            self.other,
            self.epoch,
            &inner(fault_seq, current),
            LOSS_WAIT_MS,
        )?;
        self.measured.absorb(&window);
        let detect_us = u32::try_from(since.elapsed().as_micros()).unwrap_or(u32::MAX);
        if window.matched.is_some() {
            return Err(Outcome::Failed(
                "NO_FAULT",
                format!(
                    "inner sequence {fault_seq} was echoed over the dropped {}",
                    current.name()
                ),
            ));
        }
        self.node
            .path_transport(faulted_view.path, false, now_ms(self.started))
            .map_err(|error| {
                Outcome::Failed(
                    "ADDRESS_PROOF_LOST",
                    format!(
                        "the {} transport proof went away before invalidation: {error:?}",
                        current.name()
                    ),
                )
            })?;
        let invalidated_at = now_ms(self.started);
        sticky.manager.invalidate(faulted_view.path, invalidated_at);
        Ok(Fault {
            current,
            standby,
            faulted_view,
            standby_view,
            fault_seq,
            backup_seq,
            restore_seq,
            missing_counter,
            detect_us,
            faulted_at,
            invalidated_at,
        })
    }

    /// The second half of one switch: move the same Flow, prove the backup echo, then let the old
    /// path recover and wait out the real cooldown.
    fn recover(&mut self, cycle: u64, sticky: &mut Sticky, fault: Fault) -> Result<(), Outcome> {
        let Fault {
            current,
            standby,
            faulted_view,
            standby_view,
            fault_seq,
            backup_seq,
            restore_seq,
            missing_counter,
            detect_us,
            faulted_at,
            invalidated_at,
        } = fault;
        // Re-read the standby view from the Node, then let the Manager move the very same Flow.
        let backup = check_view(
            self.node,
            standby_view.path,
            self.epoch,
            standby_view.next_hop,
            self.other,
            self.started,
        )?;
        self.measured.views[standby.slot()] = Some(backup);
        let moved = sticky
            .manager
            .select(self.other, sticky.flow, self.epoch, now_ms(self.started))
            .map_err(|error| Outcome::Failed("MANAGER_SELECT", format!("reselect: {error:?}")))?;
        if moved.path != backup.path {
            return Err(Outcome::Failed(
                "BACKUP_NOT_SELECTED",
                format!(
                    "the Manager did not move the flow to the standby {}",
                    standby.name()
                ),
            ));
        }
        let (backup_counter, backup_rtt, echoed_at) = expect_echo(
            self.node,
            self.measured,
            &backup,
            standby,
            backup_seq,
            self.started,
        )?;
        self.measured.rtts.push((standby, backup_rtt));
        let failover_us =
            u32::try_from(echoed_at.saturating_duration_since(faulted_at).as_micros())
                .unwrap_or(u32::MAX);
        self.measured.failovers.push(failover_us);
        emit(&json!({
            "event": "recovered",
            "scenario_id": SCENARIO,
            "role": Role::A.name(),
            "cycle": cycle,
            // The switch names the relays it moved between; the actual Path IDs stay beside them.
            "from": relay_name(current),
            "to": relay_name(standby),
            "failover_us": failover_us,
            "detect_us": detect_us,
            "missing_seq": fault_seq,
            "missing_counter": missing_counter,
            "backup_seq": backup_seq,
            "backup_counter": backup_counter,
            "backup_rtt_us": backup_rtt,
            "from_path": hex(&faulted_view.path),
            "to_path": hex(&backup.path),
            "late": self.measured.strays.len(),
        }))
        .map_err(|()| {
            Outcome::Failed(
                "RECOVERED_WRITE",
                "the recovered line could not be written".into(),
            )
        })?;

        let restored = document(
            self.lines,
            self.node,
            self.started,
            self.gate,
            Phase::Restored,
        )?;
        cycle_document(&restored, cycle)?;
        // The old path is still a real, active transport: one echo proves the drop is really gone.
        let old = check_view(
            self.node,
            faulted_view.path,
            self.epoch,
            faulted_view.next_hop,
            self.other,
            self.started,
        )?;
        let (restore_counter, restore_rtt, _) = expect_echo(
            self.node,
            self.measured,
            &old,
            current,
            restore_seq,
            self.started,
        )?;
        self.measured.rtts.push((current, restore_rtt));
        self.measured.views[current.slot()] = Some(old);
        // A fresh authoritative view with a real recovery sample and the loss measured so far;
        // the cooldown is intentionally kept, so the recovered path is not forced back at once.
        sticky
            .manager
            .ready(
                ready_path(
                    &old,
                    sticky.network,
                    restore_rtt,
                    self.measured.loss_ppm(current),
                    now_ms(self.started),
                ),
                now_ms(self.started),
            )
            .map_err(|error| {
                Outcome::Failed(
                    "MANAGER_READY",
                    format!("ready recovered {}: {error:?}", current.name()),
                )
            })?;
        let until = invalidated_at.saturating_add(COOLDOWN_MS);
        let waited = wait(self.node, self.started, until, |_, now| now >= until)
            .map_err(|error| Outcome::Failed("COOLDOWN_POLL", error))?;
        if !waited {
            return Err(Outcome::Failed(
                "COOLDOWN_TIMEOUT",
                "the real cooldown did not elapse before the deadline".into(),
            ));
        }
        let cooldown_ms = now_ms(self.started).saturating_sub(invalidated_at);
        // Only the cycles that really completed are ever reported, never the planned count.
        self.measured.cycles_completed = cycle + 1;
        self.measured.cycles.push(json!({
            "cycle": cycle,
            "from": relay_name(current),
            "to": relay_name(standby),
            "detect_us": detect_us,
            "failover_us": failover_us,
            "missing_seq": fault_seq,
            "missing_counter": missing_counter,
            "backup_seq": backup_seq,
            "backup_counter": backup_counter,
            "backup_rtt_us": backup_rtt,
            "restore_seq": restore_seq,
            "restore_counter": restore_counter,
            "restore_rtt_us": restore_rtt,
            "cooldown_ms": cooldown_ms,
            "cooldown_target_ms": COOLDOWN_MS,
            "from_path": hex(&faulted_view.path),
            "to_path": hex(&backup.path),
            "cycles_completed": cycle + 1,
        }));
        emit(&json!({
            "event": "cycle_done",
            "scenario_id": SCENARIO,
            "role": Role::A.name(),
            "cycle": cycle,
            // The actual re-read transport view after the restore echo, not a stored template.
            "current": old.json(),
            "cooldown_ms": cooldown_ms,
            "cooldown_target_ms": COOLDOWN_MS,
            "failover_us": failover_us,
            "restore_counter": restore_counter,
            "restore_rtt_us": restore_rtt,
            "manager_paths": sticky.manager.path_count(),
            "sent": self.measured.sent,
            "received": self.measured.received,
        }))
        .map_err(|()| {
            Outcome::Failed(
                "CYCLE_WRITE",
                "the cycle_done line could not be written".into(),
            )
        })?;
        Ok(())
    }

    /// The short summary; the full per-cycle records are in the final result line only.
    fn summary(&self) -> Result<(), Outcome> {
        emit(&json!({
            "event": "summary_ready",
            "scenario_id": SCENARIO,
            "role": Role::A.name(),
            "cycles_completed": self.measured.cycles_completed,
            "sent": self.measured.sent,
            "received": self.measured.received,
            "lost": self.measured.lost(),
            "failover_p50_us": self.measured.failover_percentile(50),
            "failover_p95_us": self.measured.failover_percentile(95),
            "failover_max_us": self.measured.failovers.iter().max().copied(),
        }))
        .map_err(|()| {
            Outcome::Failed(
                "SUMMARY_WRITE",
                "the summary_ready line could not be written".into(),
            )
        })?;
        Ok(())
    }

    /// The final serve loop: keep polling and draining until the parent's finish document.
    fn finish(self) -> Result<(), Outcome> {
        let Self {
            node,
            lines,
            gate,
            measured,
            started,
            ..
        } = self;
        await_finish(node, started, lines, gate, |node, _| {
            while let Some(received) = node.receive_ip() {
                let sequence = parse_inner(&received.packet).map(|inner| inner.seq);
                if sequence.is_some_and(|seq| measured.seqs.contains(&seq)) {
                    measured.duplicate += 1;
                } else {
                    measured.strays.push(sequence.unwrap_or(u16::MAX));
                }
            }
            Ok(())
        })
    }
}

/// The seeded Manager, the sticky Flow and the two direct views every switch is decided on.
struct Sticky {
    manager: Manager,
    network: NetworkId,
    flow: FlowKey,
    p1: View,
    p2: View,
    selected: Selected,
}

/// The measured first half of one switch: the trusted drop, the missing echo and the invalidation.
struct Fault {
    current: Route,
    standby: Route,
    faulted_view: View,
    standby_view: View,
    fault_seq: u16,
    backup_seq: u16,
    restore_seq: u16,
    missing_counter: u64,
    detect_us: u32,
    faulted_at: Instant,
    invalidated_at: u64,
}

/// The two direct endpoint paths the Manager may select; the serial path is never a route here.
fn direct_route(path: PathId, p1: &View, p2: &View) -> Result<Route, Outcome> {
    if path == p1.path {
        Ok(Route::P1)
    } else if path == p2.path {
        Ok(Route::P2)
    } else {
        Err(Outcome::Failed(
            "SELECTED_ROUTE",
            "the Manager selected a path that is neither P1 nor P2".into(),
        ))
    }
}

/// The single relay a direct endpoint path traverses; the serial path has two and is no route.
fn relay_name(route: Route) -> &'static str {
    match route {
        Route::P1 => Role::R1.name(),
        Route::P2 => Role::R2.name(),
        Route::Serial => "R1+R2",
    }
}

/// The three inner sequences of one cycle; the fixed last cycle ends at sequence 36.
fn cycle_seqs(cycle: u64) -> Result<(u16, u16, u16), Outcome> {
    let at = |base: u16| {
        u16::try_from(u64::from(base) + 3 * cycle).map_err(|_| {
            Outcome::Failed(
                "SEQUENCE_OVERFLOW",
                "the cycle sequences left the inner sequence space".into(),
            )
        })
    };
    Ok((at(FAULT_SEQ)?, at(BACKUP_SEQ)?, at(RESTORE_SEQ)?))
}

/// B's side: every accepted request is echoed verbatim over the reverse path of its route tag.
fn echo_ready(
    node: &mut Node,
    measured: &mut Measured,
    peer: NodeId,
    epoch: EpochId,
    started: Instant,
) -> Result<(), Outcome> {
    while let Some(received) = node.receive_ip() {
        if received.peer != peer {
            return Err(Outcome::Failed(
                "PEER_MISMATCH",
                "a delivery came from a foreign peer".into(),
            ));
        }
        if received.epoch != epoch {
            return Err(Outcome::Failed(
                "EPOCH_UNSTABLE",
                "a delivery carried a different end-to-end epoch".into(),
            ));
        }
        if received.socket != SOCKET {
            return Err(Outcome::Failed(
                "SOCKET_MISMATCH",
                format!("a delivery arrived on socket {}", received.socket),
            ));
        }
        let inner = parse_inner(&received.packet).ok_or(Outcome::Failed(
            "INNER_PACKET",
            "a delivery did not carry a valid synthetic inner packet".into(),
        ))?;
        if inner.role != Role::A.byte() || inner.direction != REQUEST {
            return Err(Outcome::Failed(
                "INNER_ROLE",
                "the peer's inner packet is not an A request".into(),
            ));
        }
        // Byte-exact: the request must be exactly the packet this side rebuilds for that tag.
        if inner_packet(inner.role, REQUEST, inner.seq, inner.route) != received.packet {
            return Err(Outcome::Failed(
                "INNER_BYTES",
                format!(
                    "inner sequence {} does not match its expected bytes",
                    inner.seq
                ),
            ));
        }
        if measured.seqs.contains(&inner.seq) {
            return Err(Outcome::Failed(
                "SEQUENCE_DUPLICATE",
                format!("inner sequence {} arrived twice", inner.seq),
            ));
        }
        let route = measured.view(inner.route).ok_or(Outcome::Failed(
            "NO_PATH_VIEW",
            format!("the {} view is missing", inner.route.name()),
        ))?;
        // The echo leaves over this side's reverse path of the very same route tag.
        send(node, measured, &route, inner.route, inner.seq, TTL, started)?;
        measured.received += 1;
        measured.payload_verified += 1;
        measured.seqs.push(inner.seq);
    }
    Ok(())
}

/// One send on an already verified view. The Counter comes only from the returned `DataHeader`.
fn send(
    node: &mut Node,
    measured: &mut Measured,
    view: &View,
    route: Route,
    seq: u16,
    ttl: u8,
    started: Instant,
) -> Result<u64, Outcome> {
    let now = now_ms(started);
    let current = node
        .path_transport(view.path, false, now)
        .map_err(|error| {
            Outcome::Failed(
                "TRANSPORT_VIEW",
                format!("path_transport {}: {error:?}", route.name()),
            )
        })?;
    let live = View::of(&current);
    if live.epoch != view.epoch
        || live.hop_epoch != view.hop_epoch
        || live.label != view.label
        || live.socket != view.socket
        || live.next_hop != view.next_hop
        || live.path != view.path
    {
        return Err(Outcome::Failed(
            "TRANSPORT_CHANGED",
            format!(
                "the {} transport drifted before sequence {seq}",
                route.name()
            ),
        ));
    }
    let wire = node
        .send_ip(view.path, &inner(seq, route), ttl, Some(false), now)
        .map_err(|error| {
            Outcome::Failed(
                "DATA_SEND",
                format!("send_ip {} seq {seq}: {error:?}", route.name()),
            )
        })?;
    let header = DataHeader::decode(&wire).map_err(|error| {
        Outcome::Failed("DATA_HEADER", format!("DataHeader::decode: {error:?}"))
    })?;
    if header.label != view.label || header.ttl != ttl {
        return Err(Outcome::Failed(
            "FRAME_METADATA",
            format!(
                "sequence {seq} left with label {} TTL {}",
                header.label, header.ttl
            ),
        ));
    }
    measured.frames.push(Frame {
        counter: header.counter,
        route,
        ttl,
        wire_len: wire.len(),
        digest: digest(&wire),
    });
    measured.counters.push(header.counter);
    measured.sent += 1;
    Ok(header.counter)
}

/// One request on a real view and its bounded wait for the byte-identical echo.
fn expect_echo(
    node: &mut Node,
    measured: &mut Measured,
    view: &View,
    route: Route,
    seq: u16,
    started: Instant,
) -> Result<(u64, u32, Instant), Outcome> {
    let since = Instant::now();
    let counter = send(node, measured, view, route, seq, TTL, started)?;
    let window = window(
        node,
        started,
        since,
        view.peer,
        view.epoch,
        &inner(seq, route),
        ECHO_WAIT_MS,
    )?;
    measured.absorb(&window);
    if window.duplicate > 0 {
        return Err(Outcome::Failed(
            "ECHO_DUPLICATE",
            format!("inner sequence {seq} was echoed twice"),
        ));
    }
    let (rtt, echoed_at) = window.matched.ok_or(Outcome::Failed(
        "DATA_ECHO_TIMEOUT",
        format!(
            "no echo for inner sequence {seq} on {} arrived before the deadline",
            route.name()
        ),
    ))?;
    measured.received += 1;
    measured.payload_verified += 1;
    measured.seqs.push(seq);
    Ok((counter, rtt, echoed_at))
}

/// Everything one bounded window really delivered: the matching echo, strays and duplicates.
#[derive(Default)]
struct Window {
    matched: Option<(u32, Instant)>,
    /// Sequences of deliveries that were not the expected echo; a fault window must see none.
    strays: Vec<Option<u16>>,
    duplicate: u64,
}

fn window(
    node: &mut Node,
    started: Instant,
    since: Instant,
    peer: NodeId,
    epoch: EpochId,
    inner: &[u8],
    wait_ms: u64,
) -> Result<Window, Outcome> {
    let mut window = Window::default();
    loop {
        let now = pump(node, started).map_err(|error| Outcome::Failed("DATA_POLL", error))?;
        while let Some(received) = node.receive_ip() {
            if received.peer != peer {
                return Err(Outcome::Failed(
                    "PEER_MISMATCH",
                    "a delivery came from a foreign peer".into(),
                ));
            }
            if received.epoch != epoch {
                return Err(Outcome::Failed(
                    "EPOCH_UNSTABLE",
                    "a delivery carried a different end-to-end epoch".into(),
                ));
            }
            if received.socket != SOCKET {
                return Err(Outcome::Failed(
                    "SOCKET_MISMATCH",
                    format!("a delivery arrived on socket {}", received.socket),
                ));
            }
            if received.packet.as_slice() == inner {
                if window.matched.is_some() {
                    window.duplicate += 1;
                } else {
                    let us = u32::try_from(since.elapsed().as_micros()).unwrap_or(u32::MAX);
                    window.matched = Some((us, Instant::now()));
                }
            } else {
                window
                    .strays
                    .push(parse_inner(&received.packet).map(|inner| inner.seq));
            }
        }
        // Millisecond truncation can otherwise end a 150ms loss window almost 1ms early.
        if window.matched.is_some()
            || since.elapsed() >= Duration::from_millis(wait_ms)
            || now >= DEADLINE_MS
        {
            return Ok(window);
        }
        std::thread::sleep(Duration::from_millis(STEP_MS));
    }
}

/// The next fixed phase document, taken while the Node keeps being polled, so waiting for stdin
/// never stops the network.
fn document(
    lines: &Lines,
    node: &mut Node,
    started: Instant,
    gate: &mut Gate,
    expected: Phase,
) -> Result<Value, Outcome> {
    loop {
        let now = pump(node, started).map_err(|error| Outcome::Failed("PHASE_POLL", error))?;
        match lines.pending() {
            Some(Ok(line)) => {
                let value: Value = serde_json::from_str(&line).map_err(|_| {
                    Outcome::Failed("DOCUMENT_NOT_JSON", "a phase document was not JSON".into())
                })?;
                let name = value
                    .get("phase")
                    .and_then(Value::as_str)
                    .ok_or(Outcome::Failed(
                        "PHASE_MISSING",
                        "a phase document did not name its phase".into(),
                    ))?;
                let phase = Phase::parse(name).ok_or(Outcome::Failed(
                    "PHASE_UNKNOWN",
                    format!("`{name}` is not a phase of this scenario"),
                ))?;
                gate.accept(phase).map_err(|code| {
                    Outcome::Failed(
                        code,
                        format!("expected `{}`, received `{name}`", expected.name()),
                    )
                })?;
                if phase != expected {
                    return Err(Outcome::Failed(
                        "PHASE_ORDER",
                        format!("expected `{}`, received `{name}`", expected.name()),
                    ));
                }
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
                format!(
                    "the `{}` document did not arrive before the deadline",
                    expected.name()
                ),
            ));
        }
        std::thread::sleep(Duration::from_millis(STEP_MS));
    }
}

/// Polls and keeps serving until the parent's `finish` document arrives; a role never exits early.
fn await_finish(
    node: &mut Node,
    started: Instant,
    lines: &Lines,
    gate: &mut Gate,
    mut each: impl FnMut(&mut Node, Instant) -> Result<(), Outcome>,
) -> Result<(), Outcome> {
    loop {
        let now = pump(node, started).map_err(|error| Outcome::Failed("SERVE_POLL", error))?;
        each(node, started)?;
        match lines.pending() {
            Some(Ok(line)) => {
                let value: Value = serde_json::from_str(&line).map_err(|_| {
                    Outcome::Failed(
                        "DOCUMENT_NOT_JSON",
                        "the finish document was not JSON".into(),
                    )
                })?;
                let name = value
                    .get("phase")
                    .and_then(Value::as_str)
                    .ok_or(Outcome::Failed(
                        "PHASE_MISSING",
                        "the finish document did not name its phase".into(),
                    ))?;
                let phase = Phase::parse(name).ok_or(Outcome::Failed(
                    "PHASE_UNKNOWN",
                    format!("`{name}` is not a phase of this scenario"),
                ))?;
                if !gate.endpoint && matches!(phase, Phase::Faulted | Phase::Restored) {
                    // The parent may broadcast the cycle documents; they are not this role's step.
                    continue;
                }
                gate.accept(phase).map_err(|code| {
                    Outcome::Failed(code, format!("expected `finish`, received `{name}`"))
                })?;
                if phase != Phase::Finish {
                    return Err(Outcome::Failed(
                        "PHASE_ORDER",
                        format!("expected `finish`, received `{name}`"),
                    ));
                }
                return Ok(());
            }
            Some(Err(code)) => {
                return Err(Outcome::Failed(
                    code,
                    "the finish document was not received".into(),
                ));
            }
            None => {}
        }
        if now >= DEADLINE_MS {
            return Err(Outcome::Failed(
                "FINISH_TIMEOUT",
                "the finish document did not arrive before the deadline".into(),
            ));
        }
        std::thread::sleep(Duration::from_millis(STEP_MS));
    }
}

/// The fixed phase vocabulary of this scenario, in the only orders it may arrive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Hints,
    Neighbors,
    Sessions,
    Paths,
    Serve,
    Faulted,
    Restored,
    Finish,
}
impl Phase {
    fn name(self) -> &'static str {
        match self {
            Self::Hints => "hints",
            Self::Neighbors => "neighbors",
            Self::Sessions => "sessions",
            Self::Paths => "paths",
            Self::Serve => "serve",
            Self::Faulted => "faulted",
            Self::Restored => "restored",
            Self::Finish => "finish",
        }
    }
    fn parse(text: &str) -> Option<Self> {
        match text {
            "hints" => Some(Self::Hints),
            "neighbors" => Some(Self::Neighbors),
            "sessions" => Some(Self::Sessions),
            "paths" => Some(Self::Paths),
            "serve" => Some(Self::Serve),
            "faulted" => Some(Self::Faulted),
            "restored" => Some(Self::Restored),
            "finish" => Some(Self::Finish),
            _ => None,
        }
    }
}

/// The fixed phase grammar of this scenario, identical for every role up to `Serve`.
const PREFIX: [Phase; 5] = [
    Phase::Hints,
    Phase::Neighbors,
    Phase::Sessions,
    Phase::Paths,
    Phase::Serve,
];

/// The next document must be exactly the next phase: the shared prefix, then for an endpoint
/// exactly `CYCLES` `Faulted`/`Restored` pairs, then the single `Finish`. A repeat, a skip, an extra
/// cycle or a second `Finish` is refused; a relay jumps from the prefix straight to `Finish`.
struct Gate {
    endpoint: bool,
    prefix: usize,
    /// How many of the `CYCLE_STEPS` cycle documents an endpoint has already accepted.
    cycles: usize,
    finished: bool,
}
impl Gate {
    fn for_role(role: Role) -> Self {
        Self {
            // Only A is sent the cycle documents; B and both relays go straight to finish.
            endpoint: role == Role::A,
            prefix: 0,
            cycles: 0,
            finished: false,
        }
    }
    fn accept(&mut self, phase: Phase) -> Result<(), &'static str> {
        if !self.endpoint && matches!(phase, Phase::Faulted | Phase::Restored) {
            // A document the parent broadcasts anyway is not this role's step.
            return Ok(());
        }
        if self.finished {
            return Err("PHASE_ORDER");
        }
        if let Some(expected) = PREFIX.get(self.prefix) {
            if *expected != phase {
                return Err("PHASE_ORDER");
            }
            self.prefix += 1;
            return Ok(());
        }
        let expected = if self.endpoint && self.cycles < CYCLE_STEPS {
            if self.cycles.is_multiple_of(2) {
                Phase::Faulted
            } else {
                Phase::Restored
            }
        } else {
            Phase::Finish
        };
        if expected != phase {
            return Err("PHASE_ORDER");
        }
        if self.endpoint && self.cycles < CYCLE_STEPS {
            self.cycles += 1;
        } else {
            self.finished = true;
        }
        Ok(())
    }
}

/// The two cycle documents carry their cycle number and nothing else.
fn cycle_document(value: &Value, cycle: u64) -> Result<(), Outcome> {
    let object = value.as_object().ok_or(Outcome::Failed(
        "PHASE_NOT_OBJECT",
        "a cycle document must be a JSON object".into(),
    ))?;
    if object.len() != 2 || object.get("cycle").and_then(Value::as_u64) != Some(cycle) {
        return Err(Outcome::Failed(
            "CYCLE_DOCUMENT",
            format!("a cycle document must name exactly cycle {cycle}"),
        ));
    }
    Ok(())
}

/// Bounded stdin lines read by one separate thread, so a stdin that stays open can never keep the
/// process alive and the reader thread is never joined.
struct Lines {
    receiver: mpsc::Receiver<std::io::Result<Vec<u8>>>,
}
impl Lines {
    fn spawn() -> Self {
        let (sender, receiver) = mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let mut stdin = std::io::stdin().lock();
            for _ in 0..MAX_DOCUMENTS {
                match line(&mut stdin) {
                    Ok(buffer) => {
                        let last = buffer.is_empty();
                        if sender.send(Ok(buffer)).is_err() || last {
                            return;
                        }
                    }
                    Err(error) => {
                        let _ = sender.send(Err(error));
                        return;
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
    fn next(&self, wait_ms: u64) -> Result<String, &'static str> {
        match self.receiver.recv_timeout(Duration::from_millis(wait_ms)) {
            Ok(read) => Self::text(read),
            Err(mpsc::RecvTimeoutError::Timeout) => Err("DOCUMENT_TIMEOUT"),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err("DOCUMENT_READ"),
        }
    }
    fn pending(&self) -> Option<Result<String, &'static str>> {
        match self.receiver.try_recv() {
            Ok(read) => Some(Self::text(read)),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => Some(Err("DOCUMENT_READ")),
        }
    }
}

struct Config {
    publics: BTreeMap<Role, [u8; 32]>,
    network: NetworkId,
}

/// The whole config contract: the three other public keys plus the 32-byte NetworkId.
fn config(line: &str, role: Role, own: [u8; 32]) -> Result<Config, &'static str> {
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
    let expected = role.others();
    if named.len() != expected.len()
        || !expected
            .iter()
            .all(|other| named.contains_key(other.name()))
    {
        return Err("CONFIG_PEER_ROLES");
    }
    let mut publics = BTreeMap::new();
    for other in expected {
        let key = named[other.name()]
            .as_str()
            .and_then(unhex)
            .ok_or("CONFIG_PEER_KEY")?;
        if key == own {
            return Err("CONFIG_SELF_PEER");
        }
        publics.insert(other, key);
    }
    if publics
        .values()
        .collect::<std::collections::BTreeSet<_>>()
        .len()
        != publics.len()
    {
        return Err("CONFIG_DUPLICATE_PEER");
    }
    let network = object["network_id_hex"]
        .as_str()
        .and_then(unhex)
        .ok_or("CONFIG_NETWORK_ID")?;
    Ok(Config { publics, network })
}

/// The `hints` document: the four mappings the roles observed of themselves. Each must be that
/// role's fixed controlled public address on a non-zero port.
fn hints(value: &Value) -> Result<BTreeMap<Role, SocketAddr>, &'static str> {
    let object = value.as_object().ok_or("HINTS_NOT_OBJECT")?;
    if object.len() != 2 {
        return Err("HINTS_KEYS");
    }
    let endpoints = object
        .get("endpoints")
        .and_then(Value::as_object)
        .ok_or("HINTS_ENDPOINTS")?;
    if endpoints.len() != Role::ALL.len() {
        return Err("HINTS_ROLES");
    }
    let mut named = BTreeMap::new();
    for role in Role::ALL {
        let address = endpoints
            .get(role.name())
            .and_then(Value::as_str)
            .and_then(|text| text.parse::<SocketAddr>().ok())
            .ok_or("HINTS_ADDRESS")?;
        if address.ip() != IpAddr::V4(role.public()) || address.port() == 0 {
            return Err("HINTS_ADDRESS");
        }
        named.insert(role, address);
    }
    if named
        .values()
        .collect::<std::collections::BTreeSet<_>>()
        .len()
        != named.len()
    {
        return Err("HINTS_DUPLICATE");
    }
    Ok(named)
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

thread_local! {
    /// One Node runs on this thread per process, so this watermark needs no wider scope.
    static LAST_PROBE: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// One `probe_all` every 20s of the real clock, on the transports that already exist. A probe is a
/// control frame, so the DATA and delivery counters this actor reports stay untouched.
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

fn now_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// The literal fixture digest `SHA256(DATA[4:-16])`: the hop-mutable prefix and the trailing
/// HopAuth tag are excluded, so the digest identifies the protected DATA bytes and no key.
fn digest(wire: &[u8]) -> String {
    let end = wire.len().saturating_sub(16);
    hex(&Sha256::digest(wire.get(4..end).unwrap_or_default()))
}

/// The inner marker A writes and B rebuilds: origin role, direction, sequence and route tag.
struct Inner {
    role: u8,
    direction: u8,
    seq: u16,
    route: Route,
}

/// One fixed, complete and checksummed inner IPv4 packet (protocol 253) per (role, seq, route).
fn inner_packet(role: u8, direction: u8, seq: u16, route: Route) -> Vec<u8> {
    let mut header = [0u8; INNER_HEADER];
    header[0] = 0x45;
    let length = (INNER_HEADER + MARKER.len() + 5) as u16;
    header[2..4].copy_from_slice(&length.to_be_bytes());
    header[8] = 64;
    header[9] = INNER_PROTOCOL;
    header[12..16].copy_from_slice(&[10, 250, 0, 1]);
    header[16..20].copy_from_slice(&[10, 250, 0, 2]);
    checksum(&mut header);
    let mut packet = header.to_vec();
    packet.extend_from_slice(MARKER);
    packet.push(role);
    packet.push(direction);
    packet.extend_from_slice(&seq.to_be_bytes());
    packet.push(route.byte());
    packet
}

/// The synthetic request this actor sends on one route; A's only origin role.
fn inner(seq: u16, route: Route) -> Vec<u8> {
    inner_packet(Role::A.byte(), REQUEST, seq, route)
}

fn parse_inner(packet: &[u8]) -> Option<Inner> {
    if packet.first()? >> 4 != 4 {
        return None;
    }
    if usize::from(u16::from_be_bytes([*packet.get(2)?, *packet.get(3)?])) != packet.len() {
        return None;
    }
    if packet.get(9) != Some(&INNER_PROTOCOL) {
        return None;
    }
    let rest = packet.get(INNER_HEADER..)?;
    if rest.len() != MARKER.len() + 5 || !rest.starts_with(MARKER) {
        return None;
    }
    let tail = &rest[MARKER.len()..];
    Some(Inner {
        role: tail[0],
        direction: tail[1],
        seq: u16::from_be_bytes([tail[2], tail[3]]),
        route: Route::parse(tail[4])?,
    })
}

/// RFC 791 header checksum: the words of the finished header sum to 0xffff.
/// The inner 5-tuple of the synthetic packets; this actor parses no other flow.
fn flow_key() -> FlowKey {
    FlowKey {
        source: IpAddr::V4(Ipv4Addr::new(10, 250, 0, 1)),
        destination: IpAddr::V4(Ipv4Addr::new(10, 250, 0, 2)),
        source_port: 0,
        destination_port: 0,
        protocol: INNER_PROTOCOL,
    }
}

/// One authoritative read-only transport view, read back from the Node's own getter.
#[derive(Clone, Copy, Debug)]
struct View {
    path: PathId,
    peer: NodeId,
    epoch: EpochId,
    next_hop: NodeId,
    hop_epoch: EpochId,
    generation: u32,
    label: u16,
    socket: usize,
    kind: TransportKind,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    expires_at: u64,
}
impl View {
    fn of(transport: &ReadyTransport) -> Self {
        Self {
            path: transport.path,
            peer: transport.peer,
            epoch: transport.epoch,
            next_hop: transport.next_hop,
            hop_epoch: transport.hop_epoch,
            generation: transport.generation,
            label: transport.label,
            socket: transport.socket,
            kind: transport.kind,
            local_addr: transport.local_addr,
            remote_addr: transport.remote_addr,
            expires_at: transport.expires_at,
        }
    }
    fn json(self) -> Value {
        json!({
            "path": hex(&self.path),
            "peer": hex(&self.peer),
            "epoch": hex(&self.epoch),
            "next_hop": hex(&self.next_hop),
            "hop_epoch": hex(&self.hop_epoch),
            "generation": self.generation,
            "label": self.label,
            "socket": self.socket,
            "kind": format!("{:?}", self.kind),
            "local_addr": self.local_addr.to_string(),
            "remote_addr": self.remote_addr.to_string(),
            "expires_at": self.expires_at,
        })
    }
}

/// Re-reads one path and refuses a view that is not the current, usable transport of this path.
fn check_view(
    node: &Node,
    path: PathId,
    epoch: EpochId,
    next: NodeId,
    peer: NodeId,
    started: Instant,
) -> Result<View, Outcome> {
    let now = now_ms(started);
    let transport = node.path_transport(path, false, now).map_err(|error| {
        Outcome::Failed(
            "TRANSPORT_VIEW",
            format!("path_transport {path:?}: {error:?}"),
        )
    })?;
    let view = View::of(&transport);
    if view.epoch != epoch {
        return Err(Outcome::Failed(
            "STALE_SESSION_EPOCH",
            "the transport view names another Session epoch".into(),
        ));
    }
    if view.peer != peer || view.next_hop != next || view.path != path {
        return Err(Outcome::Failed(
            "TRANSPORT_CONTEXT",
            "the transport view names another peer, next hop or path".into(),
        ));
    }
    if view.label == 0 || view.generation == 0 {
        return Err(Outcome::Failed(
            "TRANSPORT_LABEL",
            "the transport view carries no label or generation".into(),
        ));
    }
    if view.socket != SOCKET || !matches!(view.kind, TransportKind::Udp4) {
        return Err(Outcome::Failed(
            "TRANSPORT_SOCKET",
            "the transport view is not the one IPv4 socket".into(),
        ));
    }
    if view.expires_at <= now {
        return Err(Outcome::Failed(
            "TRANSPORT_EXPIRED",
            "the transport proof already expired".into(),
        ));
    }
    Ok(view)
}

/// One caller-verified READY view; the Manager sees only what this side really measured.
fn ready_path(view: &View, network: NetworkId, rtt_us: u32, loss_ppm: u32, now: u64) -> ReadyPath {
    ReadyPath {
        path: view.path,
        peer: view.peer,
        epoch: view.epoch,
        network,
        // A local view selector only, never a Core transport or nonce.
        transport: view.socket as u64 + 1,
        kind: view.kind,
        next_hop: view.next_hop,
        validated_at: now,
        expires_at: view.expires_at,
        rtt_us: Some(rtt_us),
        // The loss this route really showed so far, not a constant: a dropped cycle frame stays
        // counted after the path recovers.
        loss_ppm: Some(loss_ppm),
    }
}

/// The NodeId of one member of this cell, including this process's own.
fn peer(state: &State, role: Role) -> Result<NodeId, Outcome> {
    state.id(role)
}

fn endpoints_json(endpoints: &BTreeMap<Role, SocketAddr>) -> Value {
    Value::Object(
        endpoints
            .iter()
            .map(|(role, address)| (role.name().to_string(), Value::from(address.to_string())))
            .collect(),
    )
}

fn epochs_json(epochs: &BTreeMap<&'static str, EpochId>) -> Value {
    Value::Object(
        epochs
            .iter()
            .map(|(role, epoch)| ((*role).to_string(), Value::from(hex(epoch))))
            .collect(),
    )
}

/// One real same-socket STUN observation, copied from the Node and nothing else.
#[derive(Clone, Copy)]
struct Obs {
    socket: u32,
    local_addr: SocketAddr,
    server: SocketAddr,
    external_addr: SocketAddr,
    observed_at: u64,
    expires_at: u64,
}
impl Obs {
    fn of(observation: bee_node::StunObservation) -> Self {
        Self {
            socket: observation.socket,
            local_addr: observation.local_addr,
            server: observation.server,
            external_addr: observation.external_addr,
            observed_at: observation.observed_at,
            expires_at: observation.expires_at,
        }
    }
    fn json(&self) -> Value {
        json!({
            "socket": self.socket,
            "local_addr": self.local_addr.to_string(),
            "server": self.server.to_string(),
            "external_addr": self.external_addr.to_string(),
            "observed_at_ms": self.observed_at,
            "expires_at_ms": self.expires_at,
        })
    }
}

#[derive(Default)]
struct State {
    role: Option<Role>,
    self_id: Option<NodeId>,
    peers: BTreeMap<Role, NodeId>,
    network: Option<NetworkId>,
    isolation: Option<Value>,
    local: Vec<SocketAddr>,
    observations: Vec<Obs>,
    measured: Measured,
}
impl State {
    fn id(&self, role: Role) -> Result<NodeId, Outcome> {
        if self.role == Some(role) {
            return self.self_id.ok_or(Outcome::Failed(
                "NO_NODE_ID",
                "this role's own NodeId is missing".into(),
            ));
        }
        self.peers.get(&role).copied().ok_or(Outcome::Failed(
            "NO_PEER",
            format!("the {} NodeId is missing", role.name()),
        ))
    }
    /// The hops this role installs for one route, starting at itself.
    fn hops(&self, route: Route) -> Result<Vec<NodeId>, Outcome> {
        let own = self
            .role
            .ok_or(Outcome::Failed("NO_ROLE", "the role is missing".into()))?;
        let me = self.id(own)?;
        let other = own.other().ok_or(Outcome::Failed(
            "NOT_ENDPOINT",
            "a Relay installs no source path".into(),
        ))?;
        let other = self.id(other)?;
        let r1 = self.id(Role::R1)?;
        let r2 = self.id(Role::R2)?;
        Ok(match (own, route) {
            (Role::A, Route::P1) | (Role::B, Route::P1) => vec![me, r1, other],
            (Role::A, Route::P2) | (Role::B, Route::P2) => vec![me, r2, other],
            (Role::A, Route::Serial) => vec![me, r1, r2, other],
            (Role::B, Route::Serial) => vec![me, r2, r1, other],
            (Role::R1 | Role::R2, _) => {
                return Err(Outcome::Failed(
                    "NOT_ENDPOINT",
                    "a Relay installs no source path".into(),
                ));
            }
        })
    }
    /// The first hop of one route; a relay asks for no view at all.
    fn next_hop(&self, route: Route) -> Result<NodeId, Outcome> {
        let own = self
            .role
            .ok_or(Outcome::Failed("NO_ROLE", "the role is missing".into()))?;
        let next = match (own, route) {
            (Role::A | Role::B, Route::P1) => Role::R1,
            (Role::A | Role::B, Route::P2) => Role::R2,
            (Role::A, Route::Serial) => Role::R1,
            (Role::B, Route::Serial) => Role::R2,
            (Role::R1 | Role::R2, _) => {
                return Err(Outcome::Failed(
                    "NOT_ENDPOINT",
                    "a Relay asks for no source-path view".into(),
                ));
            }
        };
        self.id(next)
    }
    fn report(
        self,
        verdict: Verdict,
        error: Option<(&'static str, String)>,
        started: Instant,
    ) -> Probe {
        let elapsed_ms = now_ms(started);
        // The last word on the total wall: a PASS is impossible once the 90s deadline is spent.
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
        let observations = self.observations.iter().map(Obs::json).collect::<Vec<_>>();
        let peers = Value::Object(
            self.peers
                .iter()
                .map(|(role, id)| (role.name().to_string(), Value::from(hex(id))))
                .collect(),
        );
        let locals = self
            .local
            .iter()
            .map(SocketAddr::to_string)
            .collect::<Vec<_>>();
        let counters = measured.counters.clone();
        let stats = measured
            .stats
            .as_ref()
            .map(|stats| stats_json(stats, StatsFields::StunRejections));
        let resources = measured
            .resources
            .as_ref()
            .map(|resources| resources_json(resources, ResourceFields::Rebind));
        let prelude = measured.prelude.clone().unwrap_or(Value::Null);
        let cycles = Value::Array(measured.cycles.clone());
        let rtts = measured
            .rtts
            .iter()
            .map(|(route, us)| json!({"route": route.name(), "rtt_us": us}))
            .collect::<Vec<_>>();
        // The expected send count is this role's own: A sends 37 frames, B echoes 25, and a
        // Relay originates none.
        let expected = match self.role {
            Some(Role::A) => SENT as usize,
            Some(Role::B) => ECHOES as usize,
            _ => 0,
        };
        let contiguous = measured.counter_contiguous(expected);
        let mut report = json!({
            "event": "result",
            "scenario_id": SCENARIO,
            "role": self.role.map(Role::name),
            "status": verdict.name(),
            "error_code": code,
            "reason": reason,
            "node_id": self.self_id.map(|id| hex(&id)),
            "peer_node_ids": peers,
            "local_addrs": locals,
            "socket": SOCKET,
            "isolation": self.isolation.clone(),
            "observations": observations,
            "neighbor_epochs": epochs_json(&measured.hops),
            "session_epoch": measured.session_epoch.map(|epoch| hex(&epoch)),
            "session_count": measured.session_count,
            "paths": measured.path_views(),
            "sent_frames": measured.frames.iter().map(Frame::json).collect::<Vec<_>>(),
            "sent": measured.sent,
            "received": measured.received,
            "payload_verified": measured.payload_verified,
            "received_sequences": measured.seqs.clone(),
            "unique_sent_counters": measured.unique_counters(),
        });
        let rest = json!({
            "counter_contiguous": contiguous,
            "sent_counters": counters,
            "late": measured.late(),
            "duplicate": measured.duplicate,
            "lost": measured.lost(),
            "stray_sequences": measured.strays.clone(),
            "prelude": prelude,
            "cycles": cycles,
            "cycles_completed": measured.cycles_completed,
            "cycles_target": CYCLES,
            "acceptance": "ten_cycle_functional_not_hundred_cycle_stability",
            "percentile_scope": "descriptive_nearest_rank_p95_equals_sample_max_not_tail_guarantee",
            "failover_p50_us": measured.failover_percentile(50),
            "failover_p95_us": measured.failover_percentile(95),
        "failover_max_us": measured.failovers.iter().max().copied(),
            "app_rtt_us": rtts,
            "scope": "controlled_four_process_nat_failover",
            "mode": "HOP_AUTH",
            "wall_clock": WALL,
            "cooldown_ms": COOLDOWN_MS,
            "elapsed_ms": elapsed_ms,
            "deadline_ms": DEADLINE_MS,
            "stats": stats,
            "resources": resources,
            "controlled_public_relay_test_allowed": bee_node::CONTROLLED_PUBLIC_RELAY_TEST_ALLOWED,
            "public_deployment_allowed": bee_node::PUBLIC_DEPLOYMENT_ALLOWED,
            "mesh_protocol_tested": measured.tested,
        });
        report
            .as_object_mut()
            .expect("fixed report object")
            .extend(rest.as_object().expect("fixed measurement object").clone());
        report
    }
}

struct Frame {
    counter: u64,
    route: Route,
    ttl: u8,
    wire_len: usize,
    digest: String,
}
impl Frame {
    fn json(&self) -> Value {
        json!({
            "counter": self.counter,
            "route": self.route.name(),
            "ttl": self.ttl,
            "wire_len": self.wire_len,
            "sha256": self.digest,
        })
    }
}

/// Everything the result line may report; every field keeps the value that was measured.
#[derive(Default)]
struct Measured {
    tested: bool,
    session_epoch: Option<EpochId>,
    session_count: Option<usize>,
    hops: BTreeMap<&'static str, EpochId>,
    views: [Option<View>; 3],
    sent: u64,
    received: u64,
    payload_verified: u64,
    frames: Vec<Frame>,
    counters: Vec<u64>,
    seqs: Vec<u16>,
    strays: Vec<u16>,
    duplicate: u64,
    rtts: Vec<(Route, u32)>,
    /// Every measured fault-to-backup-echo latency of a completed cycle.
    failovers: Vec<u32>,
    prelude: Option<Value>,
    cycles: Vec<Value>,
    cycles_completed: u64,
    stats: Option<Stats>,
    resources: Option<Resources>,
}
impl Measured {
    fn view(&self, route: Route) -> Option<View> {
        self.views[route.slot()]
    }
    /// The loss one direct route really showed: sent frames that never came back as an echo.
    /// The TTL prelude and the fault frame of a cycle stay counted, so a recovered path is not
    /// reported as lossless; an unmeasured route is reported as lossless, never as a guess.
    fn loss_ppm(&self, route: Route) -> u32 {
        let sent = self
            .frames
            .iter()
            .filter(|frame| frame.route == route)
            .count() as u64;
        let success = self
            .rtts
            .iter()
            .filter(|(sample, _)| *sample == route)
            .count() as u64;
        let failed = sent.saturating_sub(success);
        u32::try_from(failed.saturating_mul(1_000_000) / sent.max(1)).unwrap_or(1_000_000)
    }
    /// Nearest-rank percentile of the measured failover latencies; `None` until one completed.
    fn failover_percentile(&self, percent: usize) -> Option<u32> {
        if self.failovers.is_empty() {
            return None;
        }
        let mut sorted = self.failovers.clone();
        sorted.sort_unstable();
        let rank = (percent * sorted.len()).div_ceil(100).max(1);
        sorted.get(rank - 1).copied()
    }
    /// The actual views keyed by route tag; a relay reports an empty object, never a source view.
    fn path_views(&self) -> Value {
        Value::Object(
            Route::ALL
                .iter()
                .filter_map(|route| {
                    self.view(*route)
                        .map(|view| (route.name().to_string(), view.json()))
                })
                .collect(),
        )
    }
    /// A stray echo is recorded, never swallowed: a recorded late delivery fails the slice.
    fn absorb(&mut self, window: &Window) {
        self.duplicate += window.duplicate;
        for stray in &window.strays {
            // An unknown sequence is reported as u16::MAX, still a recorded stray.
            self.strays.push(stray.unwrap_or(u16::MAX));
        }
    }
    fn late(&self) -> u64 {
        self.strays.len() as u64
    }
    fn lost(&self) -> u64 {
        self.sent.saturating_sub(self.received)
    }
    fn unique_counters(&self) -> usize {
        self.counters
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    }
    /// The sent Counters must be unique and contiguous from 0: a restarted Counter is refused.
    fn counter_contiguous(&self, expected: usize) -> bool {
        if self.counters.len() != expected || self.unique_counters() != expected {
            return false;
        }
        if expected == 0 {
            // A Relay originates no DATA, so an empty Counter list is the contiguous one.
            return true;
        }
        let mut sorted = self.counters.clone();
        sorted.sort_unstable();
        sorted.first() == Some(&0) && sorted.windows(2).all(|pair| pair[1] == pair[0] + 1)
    }
    fn min_rtt(&self, route: Route) -> Result<u32, Outcome> {
        self.rtts
            .iter()
            .filter(|(sample, _)| *sample == route)
            .map(|(_, us)| *us)
            .min()
            .ok_or(Outcome::Failed(
                "NO_ECHO_SAMPLE",
                format!("no real echo sample exists for {}", route.name()),
            ))
    }
    /// Every recorded cycle must be its own real switch: the next index in order, two distinct
    /// direct relays, positive measured latencies, a real cooldown and the three counters this
    /// cycle's send order derives. A padded or reordered cycle list is refused.
    fn cycles_valid(&self) -> Result<(), (&'static str, &'static str)> {
        if self.failovers.len() as u64 != CYCLES {
            return Err((
                "CYCLE_INVALID",
                "a switch latency sample is missing for a recorded cycle",
            ));
        }
        for (index, cycle) in self.cycles.iter().enumerate() {
            let at = index as u64;
            let number = |key: &str| cycle.get(key).and_then(Value::as_u64);
            let positive = |key: &str| number(key).is_some_and(|value| value > 0);
            if number("cycle") != Some(at)
                || !matches!(cycle.get("from").and_then(Value::as_str), Some("R1" | "R2"))
                || !matches!(cycle.get("to").and_then(Value::as_str), Some("R1" | "R2"))
                || cycle.get("from") == cycle.get("to")
                || !number("detect_us").is_some_and(|us| us >= LOSS_WAIT_MS * 1000)
                || !number("failover_us")
                    .zip(number("detect_us"))
                    .is_some_and(|(total, detection)| total >= detection)
                || number("failover_us") != self.failovers.get(index).map(|us| u64::from(*us))
                || !positive("restore_rtt_us")
                || !number("cooldown_ms").is_some_and(|ms| ms >= COOLDOWN_MS)
            {
                return Err((
                    "CYCLE_INVALID",
                    "a cycle is not its own ordered, timed real switch",
                ));
            }
            // A sends three frames per cycle after the prelude and samples, so the Counters are
            // fixed: a gap, a repeat or a restarted Counter is refused here.
            let expected = [7 + 3 * at, 8 + 3 * at, 9 + 3 * at];
            if ["missing_counter", "backup_counter", "restore_counter"]
                .iter()
                .zip(expected)
                .any(|(key, counter)| number(key) != Some(counter))
            {
                return Err((
                    "COUNTER_INVALID",
                    "a cycle did not use its own contiguous Counters",
                ));
            }
        }
        Ok(())
    }

    /// One place decides what a PASS claims, per role, so no reporting shortcut substitutes a fact.
    fn judge(&self, role: Role) -> Result<(), (&'static str, String)> {
        require(
            self.tested,
            "NOT_TESTED",
            "no real protocol attempt was recorded",
        )?;
        require(
            self.session_count == Some(role.expected_sessions()),
            "SESSION_COUNT",
            "the end-to-end Session count is not the one this role may hold",
        )?;
        if role.installs_paths() {
            require(
                self.session_epoch.is_some(),
                "NO_SESSION_EPOCH",
                "the end-to-end Session epoch is missing",
            )?;
            require(
                self.views.iter().all(Option::is_some),
                "NO_PATH_VIEWS",
                "all three installed path views must be measured",
            )?;
            require(
                self.stats.is_some(),
                "NO_STATS",
                "the Node counters were not read back",
            )?;
            require(
                self.counter_contiguous(if role == Role::A {
                    SENT as usize
                } else {
                    ECHOES as usize
                }),
                "COUNTER_INVALID",
                "the sent Counters were not unique and contiguous from 0",
            )?;
            require(
                self.sent == if role == Role::A { SENT } else { ECHOES }
                    && self.received == ECHOES
                    && self.payload_verified == ECHOES,
                "DATA_COUNT",
                "the measured counts are not the fixed verified delivery/echo pairs",
            )?;
            let stats = self.stats.as_ref().ok_or((
                "NO_STATS",
                "the Node counters were not read back".to_string(),
            ))?;
            require(
                stats.sent_data == self.sent,
                "NODE_COUNTERS",
                "the Node's own sent_data disagrees with the recorded frames",
            )?;
            match role {
                Role::A => {
                    require(
                        self.prelude.is_some(),
                        "NO_PRELUDE",
                        "the serial TTL prelude was not measured",
                    )?;
                    require(
                        self.cycles_completed == CYCLES && self.cycles.len() as u64 == CYCLES,
                        "CYCLES",
                        "exactly the fixed number of real switches must be measured",
                    )?;
                    self.cycles_valid()
                        .map_err(|(code, reason)| (code, reason.to_string()))?;
                    // Both non-serial paths must carry real samples, not a substituted constant.
                    require(
                        self.rtts
                            .iter()
                            .filter(|(route, _)| *route == Route::P1)
                            .count()
                            >= 2
                            && self
                                .rtts
                                .iter()
                                .filter(|(route, _)| *route == Route::P2)
                                .count()
                                >= 2,
                        "NO_ECHO_SAMPLE",
                        "at least two real application samples per path are required",
                    )?;
                    require(self.late() == 0, "STRAY_ECHO", "a late echo was recorded")?;
                    require(
                        self.duplicate == 0,
                        "ECHO_DUPLICATE",
                        "an echo arrived twice",
                    )?;
                    require(
                        self.lost() == LOST,
                        "LOSS_COUNT",
                        "the two TTL drops and one dropped frame per cycle are the only allowed losses",
                    )?;
                }
                _ => require(
                    self.cycles.is_empty() && self.cycles_completed == 0 && self.rtts.is_empty(),
                    "RESPONDER_DROVE",
                    "only A drives the switch and samples echo latency",
                )?,
            }
            return Ok(());
        }
        // A Relay holds no business Session, path, SourcePath, send, delivery or inbox entry.
        require(
            self.session_epoch.is_none() && self.views.iter().all(Option::is_none),
            "RELAY_HAS_SESSION",
            "a Relay must hold no business Session and no source path",
        )?;
        require(
            self.sent == 0
                && self.received == 0
                && self.payload_verified == 0
                && self.frames.is_empty(),
            "RELAY_BUSINESS",
            "a Relay sends and delivers no business frame",
        )?;
        let resources = self.resources.as_ref().ok_or((
            "NO_RESOURCES",
            "the Node resources were not read back".to_string(),
        ))?;
        require(
            resources.inbox == 0,
            "RELAY_INBOX",
            "a Relay queued a business delivery",
        )?;
        let stats = self.stats.as_ref().ok_or((
            "NO_STATS",
            "the Node counters were not read back".to_string(),
        ))?;
        require(
            stats.forwarded > 0,
            "RELAY_FORWARDED",
            "the Relay has no real forwarding evidence",
        )?;
        require(
            stats.sent_data == 0 && stats.delivered == 0,
            "RELAY_BUSINESS",
            "a Relay originated or delivered business DATA",
        )?;
        Ok(())
    }
}

fn require(ok: bool, code: &'static str, reason: &str) -> Result<(), (&'static str, String)> {
    if ok {
        Ok(())
    } else {
        Err((code, reason.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_line(peers: &[(&str, [u8; 32])], network: [u8; 32], extra: &str) -> String {
        let map: Vec<String> = peers
            .iter()
            .map(|(role, key)| format!(r#""{role}":"{}""#, hex(key)))
            .collect();
        format!(
            r#"{{"peer_public_key_hex":{{{}}},"network_id_hex":"{}"{extra}}}"#,
            map.join(","),
            hex(&network)
        )
    }

    #[test]
    fn config_requires_exactly_the_three_controlled_keys() {
        let own = [7u8; 32];
        let network = [3u8; 32];
        let good = config_line(
            &[("B", [1u8; 32]), ("R1", [2u8; 32]), ("R2", [4u8; 32])],
            network,
            "",
        );
        let parsed = config(&good, Role::A, own).expect("three controlled keys");
        assert_eq!(parsed.publics[&Role::B], [1u8; 32]);
        assert_eq!(parsed.publics[&Role::R2], [4u8; 32]);
        assert_eq!(parsed.network, network);
        for line in [
            // A must name B, R1 and R2, never itself and never another set.
            config_line(
                &[("A", [1u8; 32]), ("R1", [2u8; 32]), ("R2", [4u8; 32])],
                network,
                "",
            ),
            config_line(&[("B", [1u8; 32]), ("R1", [2u8; 32])], network, ""),
            config_line(
                &[
                    ("B", [1u8; 32]),
                    ("R1", [2u8; 32]),
                    ("R2", [4u8; 32]),
                    ("A", [9u8; 32]),
                ],
                network,
                "",
            ),
            config_line(
                &[("B", [1u8; 32]), ("R1", [2u8; 32]), ("R2", [1u8; 32])],
                network,
                "",
            ),
            config_line(
                &[("B", [7u8; 32]), ("R1", [2u8; 32]), ("R2", [4u8; 32])],
                network,
                "",
            ),
            config_line(
                &[("B", [1u8; 32]), ("R1", [2u8; 32]), ("R2", [4u8; 32])],
                network,
                r#","extra":1"#,
            ),
            // A 31-byte NetworkId stays a negative case: only the hex string is shortened here.
            config_line(
                &[("B", [1u8; 32]), ("R1", [2u8; 32]), ("R2", [4u8; 32])],
                network,
                "",
            )
            .replace(&hex(&network), &hex(&network[..31])),
            "[]".to_string(),
            "not json".to_string(),
        ] {
            assert!(config(&line, Role::A, own).is_err(), "{line}");
        }
        // A relay names the two endpoints plus the other relay, and rejects a duplicated key.
        assert!(
            config(
                &config_line(
                    &[("A", [1u8; 32]), ("B", [2u8; 32]), ("R2", [1u8; 32])],
                    network,
                    ""
                ),
                Role::R1,
                own
            )
            .is_err()
        );
        assert_eq!(unhex(&hex(&[9u8; 32])), Some([9u8; 32]));
        assert_eq!(unhex("00"), None);
        assert_eq!(unhex(&"AB".repeat(32)), None);
    }

    fn hints_line(endpoints: [(&str, String); 4], extra: bool) -> String {
        let extra = if extra { r#","extra":1"# } else { "" };
        let map: Vec<String> = endpoints
            .iter()
            .map(|(role, address)| format!(r#""{role}":"{address}""#))
            .collect();
        format!(
            r#"{{"phase":"hints","endpoints":{{{}}}{extra}}}"#,
            map.join(",")
        )
    }

    fn published(role: Role) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(role.public()), 40_000 + role.byte() as u16)
    }

    #[test]
    fn mapping_profile_calibrates_endpoints_and_relays_differently() {
        let first = "192.168.170.40:40001".parse().expect("address");
        let second = "192.168.170.41:40002".parse().expect("address");
        // A/B: the two ports of one observer address share a tuple, the two addresses differ.
        assert!(mapping_profile(
            [Some(first), Some(first), Some(second), Some(second)],
            true
        ));
        // The same IP on two different ports is not an endpoint's calibrated pair.
        assert!(!mapping_profile(
            [Some(first), Some(second), Some(first), Some(second)],
            true
        ));
        // One shared tuple across four destinations is the endpoint's other failure mode.
        assert!(!mapping_profile([Some(first); SERVERS_PER_ROLE], true));
        // R1/R2 keep one tuple for all four observers, and nothing else is accepted.
        assert!(mapping_profile([Some(first); SERVERS_PER_ROLE], false));
        assert!(!mapping_profile(
            [Some(first), Some(first), Some(first), Some(second)],
            false
        ));
        assert!(!mapping_profile([None; SERVERS_PER_ROLE], false));
        assert!(!mapping_profile([None; SERVERS_PER_ROLE], true));
    }

    #[test]
    fn hints_require_the_four_fixed_public_addresses() {
        let value: Value = serde_json::from_str(&hints_line(
            [
                ("A", published(Role::A).to_string()),
                ("B", published(Role::B).to_string()),
                ("R1", published(Role::R1).to_string()),
                ("R2", published(Role::R2).to_string()),
            ],
            false,
        ))
        .expect("hints json");
        let parsed = hints(&value).expect("four fixed public mappings");
        assert_eq!(parsed[&Role::R1], published(Role::R1));
        assert_eq!(parsed.len(), 4);
        for bad in [
            // A private role address, a zero port, a wrong fixed public IP and a duplicate.
            hints_line(
                [
                    ("A", "10.77.0.2:40000".to_string()),
                    ("B", published(Role::B).to_string()),
                    ("R1", published(Role::R1).to_string()),
                    ("R2", published(Role::R2).to_string()),
                ],
                false,
            ),
            hints_line(
                [
                    ("A", format!("{}:0", published(Role::A).ip())),
                    ("B", published(Role::B).to_string()),
                    ("R1", published(Role::R1).to_string()),
                    ("R2", published(Role::R2).to_string()),
                ],
                false,
            ),
            hints_line(
                [
                    ("A", published(Role::B).to_string()),
                    ("B", published(Role::B).to_string()),
                    ("R1", published(Role::R1).to_string()),
                    ("R2", published(Role::R2).to_string()),
                ],
                false,
            ),
            hints_line(
                [
                    ("A", published(Role::A).to_string()),
                    ("B", published(Role::B).to_string()),
                    ("R1", published(Role::R1).to_string()),
                    ("R2", published(Role::R1).to_string()),
                ],
                false,
            ),
            hints_line(
                [
                    ("A", published(Role::A).to_string()),
                    ("B", published(Role::B).to_string()),
                    ("R1", published(Role::R1).to_string()),
                    ("R2", published(Role::R2).to_string()),
                ],
                true,
            ),
        ] {
            let value: Value = serde_json::from_str(&bad).expect("json");
            assert!(hints(&value).is_err(), "{bad}");
        }
    }

    #[test]
    fn phase_order_is_fixed_and_the_endpoint_needs_every_cycle_before_finish() {
        let mut endpoint = Gate::for_role(Role::A);
        for phase in PREFIX {
            assert!(endpoint.accept(phase).is_ok());
        }
        // The cycle documents alternate, so a restore before any fault is refused, and so is the
        // finish that would skip them all.
        assert_eq!(endpoint.accept(Phase::Restored), Err("PHASE_ORDER"));
        assert_eq!(endpoint.accept(Phase::Finish), Err("PHASE_ORDER"));
        for cycle in 0..CYCLES {
            assert!(endpoint.accept(Phase::Faulted).is_ok(), "cycle {cycle}");
            assert_eq!(endpoint.accept(Phase::Faulted), Err("PHASE_ORDER"));
            assert!(endpoint.accept(Phase::Restored).is_ok(), "cycle {cycle}");
            if cycle + 1 < CYCLES {
                // An unfinished endpoint may never be finished.
                assert_eq!(endpoint.accept(Phase::Finish), Err("PHASE_ORDER"));
            }
        }
        assert!(endpoint.accept(Phase::Finish).is_ok());
        // Neither a second finish nor an extra cycle is accepted.
        assert_eq!(endpoint.accept(Phase::Finish), Err("PHASE_ORDER"));
        assert_eq!(endpoint.accept(Phase::Faulted), Err("PHASE_ORDER"));
        let mut relay = Gate::for_role(Role::R1);
        for phase in PREFIX {
            assert!(relay.accept(phase).is_ok());
        }
        // A broadcast cycle document is skipped, not an order violation; the next real step holds.
        assert!(relay.accept(Phase::Faulted).is_ok());
        assert!(relay.accept(Phase::Restored).is_ok());
        assert!(relay.accept(Phase::Finish).is_ok());
        assert_eq!(relay.accept(Phase::Finish), Err("PHASE_ORDER"));
        let mut strict = Gate::for_role(Role::R1);
        for phase in PREFIX {
            assert!(strict.accept(phase).is_ok());
        }
        assert_eq!(strict.accept(Phase::Neighbors), Err("PHASE_ORDER"));
        let mut skipping = Gate::for_role(Role::A);
        assert_eq!(skipping.accept(Phase::Paths), Err("PHASE_ORDER"));
        assert!(skipping.accept(Phase::Hints).is_ok());
        assert!(skipping.accept(Phase::Neighbors).is_ok());
        assert_eq!(skipping.accept(Phase::Paths), Err("PHASE_ORDER"));
        assert!(skipping.accept(Phase::Sessions).is_ok());
        assert!(skipping.accept(Phase::Paths).is_ok());
        let mut skipping_sessions = Gate::for_role(Role::A);
        assert!(skipping_sessions.accept(Phase::Hints).is_ok());
        assert!(skipping_sessions.accept(Phase::Neighbors).is_ok());
        assert_eq!(skipping_sessions.accept(Phase::Paths), Err("PHASE_ORDER"));
        assert_eq!(Phase::parse("faulted"), Some(Phase::Faulted));
        assert_eq!(Phase::parse("recovered"), None);
        // A cycle document carries its number and nothing else.
        let ok: Value = serde_json::from_str(r#"{"phase":"faulted","cycle":0}"#).expect("json");
        assert!(cycle_document(&ok, 0).is_ok());
        assert!(cycle_document(&ok, 1).is_err());
        let extra: Value =
            serde_json::from_str(r#"{"phase":"restored","cycle":0,"x":1}"#).expect("json");
        assert!(cycle_document(&extra, 0).is_err());
    }

    #[test]
    fn inner_packet_is_one_fixed_protocol_253_packet() {
        for seq in [0u16, 7, 9, 300] {
            for route in Route::ALL {
                let packet = inner(seq, route);
                assert_eq!(packet.len(), INNER_HEADER + MARKER.len() + 5);
                assert_eq!(packet[0], 0x45);
                assert_eq!(packet[9], INNER_PROTOCOL);
                let words = packet[..INNER_HEADER].as_chunks::<2>().0;
                let sum: u32 = words
                    .iter()
                    .map(|word| u16::from_be_bytes([word[0], word[1]]) as u32)
                    .sum();
                assert_eq!(sum & 0xffff, 0xffff);
                let parsed = parse_inner(&packet).expect("round trip");
                assert_eq!(
                    (parsed.role, parsed.direction, parsed.seq, parsed.route),
                    (Role::A.byte(), REQUEST, seq, route)
                );
                // A different route tag or sequence is never the same packet.
                assert_ne!(packet, inner(seq + 1, route));
            }
        }
        assert_ne!(inner(0, Route::P1), inner(0, Route::Serial));
        let mut truncated = inner(0, Route::P1);
        truncated.truncate(INNER_HEADER + MARKER.len());
        assert!(parse_inner(&truncated).is_none());
        let mut wrong_protocol = inner(0, Route::P1);
        wrong_protocol[9] = 6;
        assert!(parse_inner(&wrong_protocol).is_none());
        assert!(parse_inner(&[0x60]).is_none());
    }

    #[test]
    fn frame_digest_is_the_literal_protected_data_slice() {
        // 12 header bytes, some protected DATA, then the 16-byte HopAuth tag.
        let mut wire = vec![0x11, 8, 0, 42, 0, 0, 0, 0, 0, 0, 0, 1];
        wire.extend([0xa5; 24]);
        wire.extend([0x5a; 16]);
        assert_eq!(wire.len(), 52);
        let first = digest(&wire);
        assert_eq!(first.len(), 64);
        assert!(first.bytes().all(|byte| byte.is_ascii_hexdigit()));
        // The hop-mutable prefix and the trailing tag are not part of the protected digest.
        wire[1] = 7;
        wire[3] = 9;
        let tag_at = wire.len() - 16;
        wire[tag_at] ^= 0xff;
        assert_eq!(digest(&wire), first);
        // One protected byte really changes it.
        wire[INNER_HEADER] ^= 0x01;
        assert_ne!(digest(&wire), first);
    }

    #[test]
    fn counters_must_be_contiguous_from_zero_and_never_restart() {
        let mut measured = Measured {
            counters: (0..SENT).collect(),
            ..Default::default()
        };
        assert!(measured.counter_contiguous(SENT as usize));
        assert_eq!(measured.unique_counters(), SENT as usize);
        // A Counter that restarted after the failover is refused.
        measured.counters = vec![0, 1, 2, 3, 4, 5, 6, 7, 0, 8];
        assert!(!measured.counter_contiguous(SENT as usize));
        measured.counters = vec![0, 1, 2, 3, 4, 5, 6, 7, 9, 10];
        assert!(!measured.counter_contiguous(SENT as usize));
        measured.counters = (1..=SENT).collect();
        assert!(!measured.counter_contiguous(SENT as usize));
        measured.counters = (0..ECHOES).collect();
        assert!(!measured.counter_contiguous(SENT as usize));
        assert!(measured.counter_contiguous(ECHOES as usize));
        // A Relay originates no DATA, so its empty Counter list is the contiguous one.
        measured.counters.clear();
        assert!(measured.counter_contiguous(0));
        assert!(!measured.counter_contiguous(ECHOES as usize));
    }

    /// The route each fixed Counter of the cell really left on: three prelude frames on the serial
    /// path, four samples, then per cycle the fault on the selected path and both echoes on the
    /// other one. `cycle_record` names P1 for even cycles, so this follows the same fixture.
    fn fixture_route(counter: u64) -> Route {
        match counter {
            0..=2 => Route::Serial,
            3..=4 => Route::P1,
            5..=6 => Route::P2,
            _ => {
                let cycle = (counter - 7) / 3;
                let selected = if cycle.is_multiple_of(2) {
                    Route::P1
                } else {
                    Route::P2
                };
                // Offset 0 is dropped; offset 1 uses the backup and offset 2 the restored path.
                if (counter - 7) % 3 != 1 {
                    selected
                } else if selected == Route::P1 {
                    Route::P2
                } else {
                    Route::P1
                }
            }
        }
    }

    /// The two TTL prelude frames and one frame per cycle are the only frames that never returned.
    fn fixture_echoed(counter: u64) -> bool {
        match counter {
            0 | 3..=6 => true,
            1..=2 => false,
            _ => !(counter - 7).is_multiple_of(3),
        }
    }

    fn endpoint(state: &mut State) -> Measured {
        state.role = Some(Role::A);
        state.self_id = Some([1; 32]);
        state.peers.insert(Role::B, [2; 32]);
        state.peers.insert(Role::R1, [3; 32]);
        state.peers.insert(Role::R2, [4; 32]);
        let mut measured = Measured {
            tested: true,
            session_epoch: Some([5; 16]),
            session_count: Some(1),
            counters: (0..SENT).collect(),
            sent: SENT,
            received: ECHOES,
            payload_verified: ECHOES,
            prelude: Some(Value::Array(Vec::new())),
            cycles_completed: CYCLES,
            ..Default::default()
        };
        measured.cycles = (0..CYCLES).map(cycle_record).collect();
        measured.failovers = (0..CYCLES).map(|cycle| 150_400 + cycle as u32).collect();
        // The frames of the fixed cell: three prelude frames, four samples, three per cycle.
        measured.frames = (0..SENT)
            .map(|counter| Frame {
                counter,
                route: fixture_route(counter),
                ttl: TTL,
                wire_len: 48 + counter as usize,
                digest: hex(&counter.to_be_bytes()),
            })
            .collect();
        // One real echo sample per frame that came back, so the fixture's loss matches its frames.
        measured.rtts = measured
            .frames
            .iter()
            .filter(|frame| fixture_echoed(frame.counter))
            .map(|frame| (frame.route, 100 + frame.counter as u32))
            .collect();
        for route in Route::ALL {
            measured.views[route.slot()] = Some(View {
                path: [route.byte(); 16],
                peer: [2; 32],
                epoch: [5; 16],
                next_hop: [3; 32],
                hop_epoch: [6; 16],
                generation: 1,
                label: 100 + u16::from(route.byte()),
                socket: SOCKET,
                kind: TransportKind::Udp4,
                local_addr: "10.77.0.2:47777".parse().expect("address"),
                remote_addr: "192.168.170.4:40000".parse().expect("address"),
                expires_at: 60_000,
            });
        }
        measured.stats = Some(Stats {
            sent_data: SENT,
            noise_started: 2,
            ..Stats::default()
        });
        measured.resources = Some(Resources {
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
            paths: 3,
            labels: 3,
            pending: 0,
            responses: 0,
            inbox: 0,
            source_ips: 1,
            prefixes: 1,
            routes: 2,
            candidates: 0,
            challenges: 0,
            rebind_candidates: 0,
            rebind_probes: 0,
            rebind_seats: 0,
            rebind_selected: 0,
            rebind_tuples: 0,
            rebind_endpoints: 2,
            stun_pending: 0,
            stun_observations: 4,
            label_limiters: 3,
            retained_packet_bytes: 0,
            memory_bound: 1 << 20,
        });
        measured
    }

    #[test]
    fn a_pass_needs_the_measured_loss_and_no_stray_echo() {
        let mut state = State::default();
        let good = endpoint(&mut state);
        assert!(good.judge(Role::A).is_ok());
        assert_eq!(good.lost(), LOST);

        let mut no_fault = endpoint(&mut state);
        no_fault.received = SENT;
        assert_eq!(
            no_fault.judge(Role::A).unwrap_err().0,
            "DATA_COUNT",
            "a slice without the dropped fault frame is not a pass"
        );

        let mut late = endpoint(&mut state);
        late.strays.push(1);
        assert_eq!(late.judge(Role::A).unwrap_err().0, "STRAY_ECHO");

        let mut duplicate = endpoint(&mut state);
        duplicate.duplicate = 1;
        assert_eq!(duplicate.judge(Role::A).unwrap_err().0, "ECHO_DUPLICATE");

        let mut extra_loss = endpoint(&mut state);
        extra_loss.received = ECHOES - 1;
        assert_eq!(extra_loss.judge(Role::A).unwrap_err().0, "DATA_COUNT");

        let mut no_cycle = endpoint(&mut state);
        no_cycle.cycles.clear();
        no_cycle.cycles_completed = 0;
        assert_eq!(no_cycle.judge(Role::A).unwrap_err().0, "CYCLES");

        let mut no_prelude = endpoint(&mut state);
        no_prelude.prelude = None;
        assert_eq!(no_prelude.judge(Role::A).unwrap_err().0, "NO_PRELUDE");

        let mut two_views = endpoint(&mut state);
        two_views.views[Route::P2.slot()] = None;
        assert_eq!(two_views.judge(Role::A).unwrap_err().0, "NO_PATH_VIEWS");

        // B answers the switches: it never drives one, and it echoes the fixed count instead.
        let mut responder = endpoint(&mut state);
        responder.sent = ECHOES;
        responder.counters = (0..ECHOES).collect();
        responder.cycles.clear();
        responder.cycles_completed = 0;
        responder.prelude = None;
        responder.rtts.clear();
        responder.stats = Some(Stats {
            sent_data: ECHOES,
            noise_started: 3,
            ..Stats::default()
        });
        assert!(responder.judge(Role::B).is_ok());
        responder.cycles.push(json!({"cycle": 0}));
        assert_eq!(responder.judge(Role::B).unwrap_err().0, "RESPONDER_DROVE");
    }

    /// The per-cycle record A really emits, for one cycle index.
    fn cycle_record(cycle: u64) -> Value {
        let (fault, backup, restore) = cycle_seqs(cycle).expect("cycle sequences");
        json!({
            "cycle": cycle,
            "from": if cycle.is_multiple_of(2) { "R1" } else { "R2" },
            "to": if cycle.is_multiple_of(2) { "R2" } else { "R1" },
            "detect_us": 150_000 + cycle,
            "failover_us": 150_400 + cycle,
            "missing_seq": fault,
            "missing_counter": 7 + 3 * cycle,
            "backup_seq": backup,
            "backup_counter": 8 + 3 * cycle,
            "restore_seq": restore,
            "restore_counter": 9 + 3 * cycle,
            "restore_rtt_us": 500 + cycle,
            "cooldown_ms": COOLDOWN_MS + cycle,
            "cooldown_target_ms": COOLDOWN_MS,
            "cycles_completed": cycle + 1,
        })
    }

    #[test]
    fn cycle_sequences_are_fixed_and_the_last_one_ends_at_36() {
        assert_eq!(cycle_seqs(0).expect("cycle 0"), (7, 8, 9));
        assert_eq!(cycle_seqs(1).expect("cycle 1"), (10, 11, 12));
        let last = cycle_seqs(CYCLES - 1).expect("last cycle");
        assert_eq!(last, (34, 35, 36));
        // The derived counts are the fixed ten cycles, not a stored total.
        assert_eq!((SENT, ECHOES, LOST), (37, 25, 12));
        assert_eq!(MAX_DOCUMENTS, 27);
    }

    #[test]
    fn every_cycle_must_be_its_own_ordered_real_switch() {
        let mut state = State::default();
        let good = endpoint(&mut state);
        assert_eq!(good.cycles.len(), CYCLES as usize);
        assert!(good.judge(Role::A).is_ok());
        // One missing switch is not the fixed ten cycles.
        let mut short = endpoint(&mut state);
        short.cycles.pop();
        short.cycles_completed = CYCLES - 1;
        assert_eq!(short.judge(Role::A).unwrap_err().0, "CYCLES");
        // A filled-in extra record is refused instead of being read as an extra switch.
        let mut long = endpoint(&mut state);
        long.cycles.push(cycle_record(CYCLES));
        long.cycles_completed = CYCLES + 1;
        assert_eq!(long.judge(Role::A).unwrap_err().0, "CYCLES");
        // A padded list of the right length still has to name its own index.
        let mut reordered = endpoint(&mut state);
        reordered.cycles.swap(0, 1);
        assert_eq!(reordered.judge(Role::A).unwrap_err().0, "CYCLE_INVALID");
        // A zero latency is a missing measurement, not a fast switch.
        let mut instant = endpoint(&mut state);
        instant.cycles[7] = {
            let mut record = cycle_record(7);
            record["failover_us"] = json!(0);
            record
        };
        assert_eq!(instant.judge(Role::A).unwrap_err().0, "CYCLE_INVALID");
        let mut early = endpoint(&mut state);
        early.cycles[0]["detect_us"] = json!(149_999);
        assert_eq!(early.judge(Role::A).unwrap_err().0, "CYCLE_INVALID");
        let mut contradictory = endpoint(&mut state);
        contradictory.cycles[0]["failover_us"] = json!(149_999);
        assert_eq!(contradictory.judge(Role::A).unwrap_err().0, "CYCLE_INVALID");
        // Swapping ends would claim a switch that never happened.
        let mut same_relay = endpoint(&mut state);
        same_relay.cycles[3] = {
            let mut record = cycle_record(3);
            record["to"] = record["from"].clone();
            record
        };
        assert_eq!(same_relay.judge(Role::A).unwrap_err().0, "CYCLE_INVALID");
        // A cooldown shorter than the real one, or a restarted Counter, is refused.
        let mut no_cooldown = endpoint(&mut state);
        no_cooldown.cycles[5] = {
            let mut record = cycle_record(5);
            record["cooldown_ms"] = json!(COOLDOWN_MS - 1);
            record
        };
        assert_eq!(no_cooldown.judge(Role::A).unwrap_err().0, "CYCLE_INVALID");
        let mut restarted = endpoint(&mut state);
        restarted.cycles[6] = {
            let mut record = cycle_record(6);
            record["restore_counter"] = json!(0);
            record
        };
        assert_eq!(restarted.judge(Role::A).unwrap_err().0, "COUNTER_INVALID");
    }

    #[test]
    fn failover_percentiles_use_the_measured_samples_only() {
        let mut measured = Measured::default();
        assert_eq!(measured.failover_percentile(50), None);
        assert_eq!(measured.failover_percentile(95), None);
        measured.failovers = vec![900];
        assert_eq!(measured.failover_percentile(50), Some(900));
        assert_eq!(measured.failover_percentile(95), Some(900));
        // Ten samples: descriptive P95 is the maximum, not a tail-latency guarantee.
        measured.failovers = (1..=CYCLES as u32).collect();
        assert_eq!(measured.failover_percentile(50), Some(5));
        assert_eq!(measured.failover_percentile(95), Some(10));
    }

    #[test]
    fn loss_is_the_measured_share_of_frames_that_never_came_back() {
        let mut measured = Measured::default();
        // A route with no sample yet is reported lossless, never as a guess.
        assert_eq!(measured.loss_ppm(Route::P1), 0);
        measured.frames = (0..4u64)
            .map(|counter| Frame {
                counter,
                route: Route::P1,
                ttl: TTL,
                wire_len: 48,
                digest: String::new(),
            })
            .collect();
        measured.rtts = vec![(Route::P1, 10), (Route::P1, 20), (Route::P1, 30)];
        // One of four frames was dropped: a quarter, and not a constant zero.
        assert_eq!(measured.loss_ppm(Route::P1), 250_000);
        measured.rtts.push((Route::P1, 40));
        assert_eq!(measured.loss_ppm(Route::P1), 0);
    }

    #[test]
    fn a_relay_never_holds_a_business_session_or_source_path() {
        let mut state = State {
            role: Some(Role::R1),
            self_id: Some([3; 32]),
            ..Default::default()
        };
        state.peers.insert(Role::A, [1; 32]);
        state.peers.insert(Role::B, [2; 32]);
        state.peers.insert(Role::R2, [4; 32]);
        // A relay is never asked for a source-path view and never gets one.
        assert!(matches!(
            state.hops(Route::P1),
            Err(Outcome::Failed("NOT_ENDPOINT", _))
        ));
        assert!(matches!(
            state.next_hop(Route::P1),
            Err(Outcome::Failed("NOT_ENDPOINT", _))
        ));
        let measured = Measured {
            tested: true,
            session_count: Some(0),
            stats: Some(Stats {
                forwarded: 5,
                ..Stats::default()
            }),
            resources: Some(Resources {
                path_metrics: 0,
                #[cfg(target_os = "linux")]
                autonomy: None,
                reassembly_groups: 0,
                reassembly_reserved_bytes: 0,
                tcp_connections: 0,
                tcp_queued_frames: 0,
                neighbors: 3,
                handshakes: 0,
                sessions: 0,
                hop_epochs: 3,
                paths: 0,
                labels: 0,
                pending: 0,
                responses: 0,
                inbox: 0,
                source_ips: 1,
                prefixes: 1,
                routes: 0,
                candidates: 0,
                challenges: 0,
                rebind_candidates: 0,
                rebind_probes: 0,
                rebind_seats: 0,
                rebind_selected: 0,
                rebind_tuples: 0,
                rebind_endpoints: 2,
                stun_pending: 0,
                stun_observations: 4,
                label_limiters: 0,
                retained_packet_bytes: 0,
                memory_bound: 1 << 20,
            }),
            ..Default::default()
        };
        assert!(measured.judge(Role::R1).is_ok());

        let mut with_session = Measured {
            session_count: Some(1),
            ..Measured::default()
        };
        with_session.tested = true;
        assert_eq!(with_session.judge(Role::R2).unwrap_err().0, "SESSION_COUNT");

        let mut with_path = Measured {
            tested: true,
            session_count: Some(0),
            ..Default::default()
        };
        with_path.views[0] = endpoint(&mut state).views[0];
        assert_eq!(
            with_path.judge(Role::R1).unwrap_err().0,
            "RELAY_HAS_SESSION"
        );

        let no_forward = Measured {
            tested: true,
            session_count: Some(0),
            stats: Some(Stats::default()),
            resources: Some(Resources {
                path_metrics: 0,
                #[cfg(target_os = "linux")]
                autonomy: None,
                reassembly_groups: 0,
                reassembly_reserved_bytes: 0,
                tcp_connections: 0,
                tcp_queued_frames: 0,
                neighbors: 3,
                handshakes: 0,
                sessions: 0,
                hop_epochs: 3,
                paths: 0,
                labels: 0,
                pending: 0,
                responses: 0,
                inbox: 0,
                source_ips: 1,
                prefixes: 1,
                routes: 0,
                candidates: 0,
                challenges: 0,
                rebind_candidates: 0,
                rebind_probes: 0,
                rebind_seats: 0,
                rebind_selected: 0,
                rebind_tuples: 0,
                rebind_endpoints: 2,
                stun_pending: 0,
                stun_observations: 4,
                label_limiters: 0,
                retained_packet_bytes: 0,
                memory_bound: 1 << 20,
            }),
            ..Default::default()
        };
        assert_eq!(no_forward.judge(Role::R1).unwrap_err().0, "RELAY_FORWARDED");

        let business = Measured {
            tested: true,
            session_count: Some(0),
            sent: 1,
            ..Default::default()
        };
        assert_eq!(business.judge(Role::R2).unwrap_err().0, "RELAY_BUSINESS");
    }

    #[test]
    fn spawn_or_an_empty_measurement_is_never_a_pass() {
        let empty = Measured::default();
        assert_eq!(empty.judge(Role::A).unwrap_err().0, "NOT_TESTED");
        assert_eq!(empty.judge(Role::R1).unwrap_err().0, "NOT_TESTED");
        // A spawn alone is not protocol evidence: only a real attempt sets `tested`.
        let spawned = Measured {
            session_count: Some(1),
            ..Default::default()
        };
        assert_eq!(spawned.judge(Role::B).unwrap_err().0, "NOT_TESTED");
        // A blocked verdict never becomes a PASS.
        let report = State::default().report(
            Verdict::Blocked,
            Some(("BAD_ROLE", "role".into())),
            Instant::now(),
        );
        assert_eq!(report.report["status"], json!("BLOCKED"));
        assert_eq!(report.report["scenario_id"], json!("nat_failover"));
        assert_eq!(
            report.report["controlled_public_relay_test_allowed"],
            json!(false)
        );
        assert_eq!(report.report["public_deployment_allowed"], json!(false));
        assert_eq!(report.report["mesh_protocol_tested"], json!(false));
        assert_eq!(report.report["sent"], json!(0));
        assert_eq!(report.exit_code(), 2);
    }

    #[test]
    fn per_role_routes_and_neighbors_are_fixed() {
        let mut state = State {
            role: Some(Role::A),
            self_id: Some([1; 32]),
            ..Default::default()
        };
        state.peers.insert(Role::B, [2; 32]);
        state.peers.insert(Role::R1, [3; 32]);
        state.peers.insert(Role::R2, [4; 32]);
        assert_eq!(
            state.hops(Route::P1).unwrap(),
            vec![[1; 32], [3; 32], [2; 32]]
        );
        assert_eq!(
            state.hops(Route::P2).unwrap(),
            vec![[1; 32], [4; 32], [2; 32]]
        );
        assert_eq!(
            state.hops(Route::Serial).unwrap(),
            vec![[1; 32], [3; 32], [4; 32], [2; 32]]
        );
        assert_eq!(state.next_hop(Route::Serial).unwrap(), [3; 32]);
        state.role = Some(Role::B);
        state.self_id = Some([2; 32]);
        state.peers.remove(&Role::B);
        state.peers.insert(Role::A, [1; 32]);
        assert_eq!(
            state.hops(Route::Serial).unwrap(),
            vec![[2; 32], [4; 32], [3; 32], [1; 32]]
        );
        assert_eq!(state.next_hop(Route::Serial).unwrap(), [4; 32]);
        // Fixed role facts: permissions, initiation and the required adjacency sets.
        assert!(Role::A.data() && !Role::A.relay());
        assert!(Role::R2.relay() && !Role::R2.data());
        assert_eq!(Role::A.initiates(), &[Role::R1, Role::R2]);
        assert_eq!(Role::R2.initiates(), &[]);
        assert_eq!(Role::R1.required_neighbors().len(), 3);
        assert_eq!(Role::A.required_neighbors().len(), 2);
        assert_eq!(Role::A.expected_sessions(), 1);
        assert_eq!(Role::R1.expected_sessions(), 0);
        assert!(!Role::R1.installs_paths() && Role::B.installs_paths());
        assert_eq!(Role::A.others(), vec![Role::B, Role::R1, Role::R2]);
        assert_eq!(Role::R1.others(), vec![Role::A, Role::B, Role::R2]);
        assert_eq!(Role::A.servers().len(), SERVERS_PER_ROLE);
        assert_eq!(
            Role::R2.servers()[0],
            "192.168.170.16:3478".parse().expect("address")
        );
        assert_eq!(Route::parse(4), None);
    }
}
