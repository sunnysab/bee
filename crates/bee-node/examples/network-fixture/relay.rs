//! `network-fixture --json nat_relay`: one role of the controlled dual-NAT cell whose only working path
//! runs through the private routed Relay R.
//!
//! A and B each bind one client address, send out to the one Relay address of their own public
//! `/24`, and are admitted by R through the existing Cookie and signed Noise exchange; R never
//! `add_peer`s either endpoint and the two public `/24`s are not routed for each other. Only A
//! starts the single end-to-end Session and both endpoints install `[A,R,B]`/`[B,R,A]`, so every
//! DATA frame is forwarded by R. R keeps no business Session, no delivery and no inbox.
//!
//! Output is one `ready` line with the local public bootstrap key, one `bound` line, one
//! `neighbor_ready` line and one final `result` line. Private keys, Hop/Session/business keys,
//! raw payloads and ciphertext never leave the process; neither does an internal frame length.
use bee_core::{
    EpochId, Error, NetworkId, NodeId,
    identity::{Identity, Trust, node_id},
    transport::NetScope,
};
use bee_node::{Limits, Node, Resources, Stats};
use bee_wire::DataHeader;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{BufRead, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::mpsc,
    time::{Duration, Instant},
};

const ROLE_ENV: &str = "BEE_LAB_RELAY_ROLE";
const SCENARIO: &str = "nat_relay";
/// The owned client address of each endpoint; the Node binds one ephemeral port on it.
const A_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
const B_IP: Ipv4Addr = Ipv4Addr::new(10, 78, 0, 2);
/// The one Relay address each endpoint is configured with, on its own public `/24`.
const R_AT_A: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 170, 10)), 47777);
const R_AT_B: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 171, 10)), 47777);
/// The endpoint socket index both sides must use; R binds both of its addresses instead.
const SOCKET: usize = 0;
/// Eight synthetic inner packets per direction, and the sixteen DATA frames R forwards for them.
const PACKETS: usize = 8;
const FORWARDED: usize = 2 * PACKETS;
/// Hard wall for the whole process; the harness wrapper is wider than this.
const DEADLINE_MS: u64 = 12_000;
/// Bound on waiting for the controlled config, so the protocol keeps most of the deadline.
const CONFIG_WAIT_MS: u64 = 5_000;
const MAX_INPUT: usize = 4096;
const STEP_MS: u64 = 2;
/// One fixed wall clock for all three processes: Cookie retries are bucketed by `wall / 10`, so
/// independently started roles must not disagree about it. Freshness stays real because every
/// local deadline below uses the monotonic millisecond clock instead.
const WALL: u64 = 1_800_000_000;
const LEASE: u16 = 60;
const TTL: u8 = 8;
const INNER_HEADER: usize = 20;
const INNER_PROTOCOL: u8 = 253;
const MARKER: &[u8] = b"mesh-pair-v1";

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
    /// The roles a Neighbor READY is required from: A/B only ever need the Relay.
    fn neighbors(self) -> Vec<Self> {
        match self {
            Self::A | Self::B => vec![Self::R],
            Self::R => vec![Self::A, Self::B],
        }
    }
    fn binds(self) -> Vec<SocketAddr> {
        match self {
            Self::A => vec![SocketAddr::new(IpAddr::V4(A_IP), 0)],
            Self::B => vec![SocketAddr::new(IpAddr::V4(B_IP), 0)],
            Self::R => vec![R_AT_A, R_AT_B],
        }
    }
    fn socket(self) -> Option<usize> {
        match self {
            Self::A | Self::B => Some(SOCKET),
            Self::R => None,
        }
    }
    fn relay_address(self) -> Option<SocketAddr> {
        match self {
            Self::A => Some(R_AT_A),
            Self::B => Some(R_AT_B),
            Self::R => None,
        }
    }
    fn counterpart(self) -> Option<Self> {
        match self {
            Self::A => Some(Self::B),
            Self::B => Some(Self::A),
            Self::R => None,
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
    // One bounded stdin reader serves both fixed documents; it is never joined.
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
    // The bound set is the fixed one this role asked for: same IPs in the same order, and the
    // fixed Relay port where one is pinned (A/B ask for an ephemeral port).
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
    state.socket = role.socket();
    state.local_addrs = local_addrs.clone();
    // Bind barrier: the harness waits for this line before configuring the next role, so no sleep
    // has to guess whether a fixed endpoint exists yet.
    emit(&json!({
        "event": "bound",
        "scenario_id": SCENARIO,
        "role": role.name(),
        "socket": state.socket,
        "local_addrs": local_addrs.iter().map(SocketAddr::to_string).collect::<Vec<_>>(),
        "isolation": state.isolation.clone(),
    }))
    .map_err(|()| Outcome::Failed("BOUND_WRITE", "the bound line could not be written".into()))?;
    let outcome = protocol(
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
    state.measured.session_epoch = match role.counterpart() {
        Some(other) => state
            .peers
            .get(&other)
            .copied()
            .and_then(|id| node.session_epoch(id)),
        None => None,
    };
    state.measured.resources = Some(node.resources());
    state.measured.stats = Some(std::mem::take(&mut node.stats));
    outcome?;
    state
        .measured
        .verdict(Some(role))
        .map_err(|(code, reason)| Outcome::Failed(code, reason))
}

fn protocol(
    node: &mut Node,
    role: Role,
    peers: &BTreeMap<Role, NodeId>,
    lines: &Lines,
    measured: &mut Measured,
    started: Instant,
) -> Result<(), Outcome> {
    if let Some(address) = role.relay_address() {
        let relay = peers[&Role::R];
        let other = peers[&role.counterpart().expect("endpoint role")];
        node.add_peer(relay, vec![address])
            .map_err(|error| Outcome::Failed("PEER_ADD", format!("add_peer: {error:?}")))?;
        // The other endpoint is reached only through the Relay; it is never a direct Neighbor.
        node.set_route(other, relay)
            .map_err(|error| Outcome::Failed("ROUTE_ADD", format!("set_route: {error:?}")))?;
        // Only the endpoint side starts its Neighbor handshake; R admits it dynamically.
        node.begin_neighbor_on(relay, SOCKET, address, WALL, now_ms(started))
            .map_err(|error| {
                Outcome::Failed("NEIGHBOR_START", format!("begin_neighbor_on: {error:?}"))
            })?;
        // A real Neighbor attempt has started, so this is no longer a pure setup failure.
        measured.tested = true;
    }
    wait_neighbors(node, role, peers, measured, started)?;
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
    })?;
    // The second document is a fixed local go signal, not a network control protocol. The Node is
    // still polled while it is awaited, so no sleep has to guess that the routes became usable.
    await_start(node, lines, started)?;
    business(node, role, peers, measured, started)
}

/// Waits for this role's required Neighbor READYs and records whatever epochs really exist, so a
/// partial wait still reports the measured hops instead of an empty map.
fn wait_neighbors(
    node: &mut Node,
    role: Role,
    peers: &BTreeMap<Role, NodeId>,
    measured: &mut Measured,
    started: Instant,
) -> Result<(), Outcome> {
    let required = role.neighbors();
    let ready = wait(node, started, |node, _| {
        required.iter().all(|other| {
            peers
                .get(other)
                .and_then(|id| node.neighbor_epoch(*id))
                .is_some()
        })
    })
    .map_err(|error| Outcome::Failed("NEIGHBOR_POLL", error))?;
    for other in &required {
        if let Some(epoch) = peers.get(other).and_then(|id| node.neighbor_epoch(*id)) {
            measured.neighbor_epochs.insert(*other, epoch);
        }
    }
    if !ready {
        return Err(Outcome::Failed(
            "NEIGHBOR_TIMEOUT",
            format!(
                "Neighbor READY did not complete for {} before the deadline",
                required
                    .iter()
                    .map(|role| role.name())
                    .collect::<Vec<_>>()
                    .join("+")
            ),
        ));
    }
    if role == Role::R && !distinct_epochs(&measured.neighbor_epochs) {
        return Err(Outcome::Failed(
            "HOP_EPOCH_ALIASED",
            "the two Relay hop epochs must stay distinct".into(),
        ));
    }
    Ok(())
}

/// Polls the Node until the second fixed document arrives, so no sleep has to guess that the relay
/// routes became usable. The reader thread owns the blocking read.
fn await_start(node: &mut Node, lines: &Lines, started: Instant) -> Result<(), Outcome> {
    loop {
        let now = pump(node, started).map_err(|error| Outcome::Failed("START_POLL", error))?;
        match lines.pending() {
            Some(Ok(line)) => {
                if let Err(code) = start_document(&line) {
                    return Err(Outcome::Failed(
                        code,
                        "the start document was rejected".into(),
                    ));
                }
                return Ok(());
            }
            Some(Err(code)) => {
                return Err(Outcome::Failed(
                    code,
                    "the start document was not received".into(),
                ));
            }
            None => {}
        }
        if now >= DEADLINE_MS {
            return Err(Outcome::Failed(
                "START_TIMEOUT",
                "the fixed start document did not arrive before the deadline".into(),
            ));
        }
        std::thread::sleep(Duration::from_millis(STEP_MS));
    }
}

fn business(
    node: &mut Node,
    role: Role,
    peers: &BTreeMap<Role, NodeId>,
    measured: &mut Measured,
    started: Instant,
) -> Result<(), Outcome> {
    match role.counterpart() {
        Some(other) => {
            let peer = peers[&other];
            let relay = peers[&Role::R];
            endpoint(node, role, peer, relay, measured, started)
        }
        None => relay_only(node, started),
    }
}

/// One end-to-end Session, one logical direct negative control at A, one relay path per side and
/// eight packets each. Every wait polls the real Node and stops at the process deadline.
fn endpoint(
    node: &mut Node,
    role: Role,
    peer: NodeId,
    relay: NodeId,
    measured: &mut Measured,
    started: Instant,
) -> Result<(), Outcome> {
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
    if Some(&epoch) == measured.neighbor_epochs.get(&Role::R) {
        return Err(Outcome::Failed(
            "EPOCH_ALIASED",
            "the end-to-end epoch must differ from the Relay hop epoch".into(),
        ));
    }
    measured.session_epoch = Some(epoch);
    let own = node.id();
    if role == Role::A {
        // Logical direct negative control: there is no direct Neighbor to B, so the direct install
        // must be refused. This says nothing about whether any UDP hole punching would work.
        let now = now_ms(started);
        match node.install(vec![own, peer], LEASE, WALL, now) {
            Err(Error::Invalid("NO_NEIGHBOR")) => measured.direct_denied = Some("NO_NEIGHBOR"),
            Err(error) => {
                return Err(Outcome::Failed(
                    "DIRECT_NEGATIVE",
                    format!("the logical direct install failed with {error:?}, not NO_NEIGHBOR"),
                ));
            }
            Ok(path) => {
                return Err(Outcome::Failed(
                    "DIRECT_NEGATIVE_ACCEPTED",
                    format!(
                        "the logical direct install returned a path (active={})",
                        node.is_active(path, now)
                    ),
                ));
            }
        }
    }
    let path = node
        .install(vec![own, relay, peer], LEASE, WALL, now_ms(started))
        .map_err(|error| Outcome::Failed("PATH_INSTALL", format!("install: {error:?}")))?;
    let active = wait(node, started, |node, now| node.is_active(path, now))
        .map_err(|error| Outcome::Failed("PATH_POLL", error))?;
    if !active {
        return Err(Outcome::Failed(
            "PATH_INACTIVE",
            "the installed relay path never became active".into(),
        ));
    }
    measured.path_active = true;
    let mut counters = Vec::with_capacity(PACKETS);
    for seq in 0..PACKETS as u8 {
        let packet = inner_packet(role, seq);
        let wire = node
            .send_ip(path, &packet, TTL, Some(false), now_ms(started))
            .map_err(|error| {
                Outcome::Failed("DATA_SEND", format!("send_ip seq {seq}: {error:?}"))
            })?;
        let header = DataHeader::decode(&wire).map_err(|error| {
            Outcome::Failed("DATA_HEADER", format!("DataHeader::decode: {error:?}"))
        })?;
        counters.push(header.counter);
        measured.sent += 1;
    }
    measured.unique_sent_counters = counters.iter().collect::<BTreeSet<_>>().len();
    let mut sorted = counters;
    sorted.sort_unstable();
    // The fresh end-to-end Session starts its DATA counter at zero.
    measured.counter_contiguous = sorted.into_iter().eq(0..PACKETS as u64);
    // The expected deliveries are the counterpart's packets, not our own.
    let other = role.counterpart().expect("endpoint role");
    let expected: Vec<Vec<u8>> = (0..PACKETS as u8)
        .map(|seq| inner_packet(other, seq))
        .collect();
    let mut verified = [false; PACKETS];
    let mut conformant = true;
    let mut foreign = false;
    let mut duplicate = false;
    let mut unexpected = false;
    let complete = wait(node, started, |node, _| {
        while let Some(received) = node.receive_ip() {
            measured.received += 1;
            if received.peer != peer {
                foreign = true;
            }
            if Some(received.epoch) != node.session_epoch(peer) {
                conformant = false;
            }
            match expected
                .iter()
                .position(|packet| packet.as_slice() == received.packet.as_slice())
            {
                Some(seq) if !verified[seq] => verified[seq] = true,
                Some(_) => duplicate = true,
                None => unexpected = true,
            }
        }
        verified.iter().all(|seen| *seen)
    })
    .map_err(|error| Outcome::Failed("DATA_POLL", error))?;
    measured.unique_received_sequences = verified.iter().filter(|seen| **seen).count();
    measured.payload_verified = measured.unique_received_sequences as u64;
    measured.epoch_stable = conformant && node.session_epoch(peer) == Some(epoch);
    if !complete {
        return Err(Outcome::Failed(
            "DATA_TIMEOUT",
            format!(
                "received {} of {PACKETS} expected packets before the deadline",
                measured.received
            ),
        ));
    }
    if foreign {
        return Err(Outcome::Failed(
            "PEER_MISMATCH",
            "a delivery came from a foreign peer".into(),
        ));
    }
    if duplicate || measured.received != PACKETS as u64 {
        return Err(Outcome::Failed(
            "DATA_DUPLICATE",
            format!("{} deliveries for {PACKETS} packets", measured.received),
        ));
    }
    if unexpected || measured.payload_verified != PACKETS as u64 {
        return Err(Outcome::Failed(
            "PAYLOAD_MISMATCH",
            "a delivered packet did not match the expected bytes".into(),
        ));
    }
    if !measured.epoch_stable {
        return Err(Outcome::Failed(
            "EPOCH_UNSTABLE",
            "a delivery did not carry the current end-to-end epoch".into(),
        ));
    }
    if measured.unique_sent_counters != PACKETS || !measured.counter_contiguous {
        return Err(Outcome::Failed(
            "COUNTER_INVALID",
            "the sent Counters were not eight unique, contiguous values".into(),
        ));
    }
    Ok(())
}

/// R has no business state at all: it only polls and forwards until both directions are through.
fn relay_only(node: &mut Node, started: Instant) -> Result<(), Outcome> {
    let complete = wait(node, started, |node, _| {
        node.stats.forwarded >= FORWARDED as u64
    })
    .map_err(|error| Outcome::Failed("FORWARD_POLL", error))?;
    if !complete {
        return Err(Outcome::Failed(
            "FORWARD_TIMEOUT",
            format!(
                "forwarded {} of {FORWARDED} DATA frames before the deadline",
                node.stats.forwarded
            ),
        ));
    }
    Ok(())
}

/// Everything the result line may report; every field keeps the value that was measured.
#[derive(Default)]
struct Measured {
    tested: bool,
    neighbor_epochs: BTreeMap<Role, EpochId>,
    session_epoch: Option<EpochId>,
    session_count: usize,
    path_active: bool,
    sent: u64,
    received: u64,
    unique_sent_counters: usize,
    counter_contiguous: bool,
    unique_received_sequences: usize,
    payload_verified: u64,
    epoch_stable: bool,
    /// The exact error of A's logical direct install; never a substituted value.
    direct_denied: Option<&'static str>,
    stats: Option<Stats>,
    resources: Option<Resources>,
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
                    stats.is_some_and(|stats| stats.sent_data == 0 && stats.delivered == 0),
                    "RELAY_BUSINESS",
                    "the Relay must not send or deliver business DATA",
                )?;
                require(
                    resources.is_some_and(|resources| resources.inbox == 0),
                    "RELAY_INBOX",
                    "the Relay must not hold a delivered packet",
                )?;
                require(
                    stats.is_some_and(|stats| stats.forwarded == FORWARDED as u64),
                    "RELAY_FORWARDED",
                    "the Relay did not forward exactly the sixteen DATA frames",
                )?;
                require(
                    stats.is_some_and(|stats| stats.wire_sent_data == FORWARDED as u64),
                    "RELAY_WIRE_DATA",
                    "the Relay did not transmit exactly the sixteen DATA frames",
                )?;
            }
            Role::A | Role::B => {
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
                    "the relay path never became active",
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
                if role == Role::A {
                    require(
                        self.direct_denied == Some("NO_NEIGHBOR"),
                        "DIRECT_NEGATIVE",
                        "the logical direct install must be refused with NO_NEIGHBOR",
                    )?;
                } else {
                    require(
                        self.direct_denied.is_none(),
                        "DIRECT_NEGATIVE",
                        "only A runs the logical direct negative control",
                    )?;
                }
            }
        }
        Ok(())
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

#[derive(Default)]
struct State {
    role: Option<Role>,
    self_id: Option<NodeId>,
    peers: BTreeMap<Role, NodeId>,
    isolation: Option<Value>,
    socket: Option<usize>,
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
        // The last word on the total wall: a PASS is impossible once the 12s deadline is spent.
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
        let mut report = json!({
            "event": "result",
            "scenario_id": SCENARIO,
            "role": self.role.map(Role::name),
            "status": verdict.name(),
            "error_code": code,
            "reason": reason,
            "node_id": self.self_id.map(|id| hex(&id)),
            "peer_node_ids": nodes_json(&self.peers),
            "neighbor_epochs": epochs_json(&measured.neighbor_epochs),
            "socket": self.socket,
            "local_addrs": self.local_addrs.iter().map(SocketAddr::to_string).collect::<Vec<_>>(),
            "isolation": self.isolation.clone(),
            "session_epoch": measured.session_epoch.map(|epoch| hex(&epoch)),
            "session_count": measured.session_count,
            "elapsed_ms": elapsed_ms,
            "mode": "HOP_AUTH",
            "scope": "dual_nat_routed_relay",
            "mesh_protocol_tested": measured.tested,
            "latency_ms": Value::Null,
            "throughput": Value::Null,
            "stats": measured.stats.as_ref().map(stats_json),
            "resources": measured.resources.as_ref().map(resources_json),
            "controlled_public_relay_test_allowed": bee_node::CONTROLLED_PUBLIC_RELAY_TEST_ALLOWED,
            "public_deployment_allowed": bee_node::PUBLIC_DEPLOYMENT_ALLOWED,
        });
        let extra = match self.role {
            Some(Role::R) => json!({}),
            _ => json!({
                "path_active": measured.path_active,
                "sent": measured.sent,
                "received": measured.received,
                "payload_verified": measured.payload_verified,
                "unique_sent_counters": measured.unique_sent_counters,
                "unique_received_sequences": measured.unique_received_sequences,
                "counter_contiguous": measured.counter_contiguous,
                "epoch_stable": measured.epoch_stable,
                "direct_install_error": measured.direct_denied,
            }),
        };
        report
            .as_object_mut()
            .expect("report object")
            .extend(extra.as_object().expect("extra object").clone());
        report
    }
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

/// The second stdin document is exactly `{"start":true}`; it is a local go signal, not a peer.
fn start_document(line: &str) -> Result<(), &'static str> {
    let value: Value = serde_json::from_str(line).map_err(|_| "START_NOT_JSON")?;
    let object = value.as_object().ok_or("START_NOT_OBJECT")?;
    if object.len() != 1 || object.get("start") != Some(&Value::Bool(true)) {
        return Err("START_DOCUMENT");
    }
    Ok(())
}

/// Bounded stdin lines read by one separate thread, so a stdin that stays open can never keep the
/// process alive and the reader thread is never joined. Both documents of this role come from it.
struct Lines {
    receiver: mpsc::Receiver<std::io::Result<Vec<u8>>>,
}
impl Lines {
    fn spawn() -> Self {
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let mut stdin = std::io::stdin().lock();
            for _ in 0..2 {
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
    Ok(now)
}

fn wait(
    node: &mut Node,
    started: Instant,
    mut done: impl FnMut(&mut Node, u64) -> bool,
) -> Result<bool, String> {
    loop {
        let now = pump(node, started)?;
        if done(node, now) {
            return Ok(true);
        }
        if now >= DEADLINE_MS {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(STEP_MS));
    }
}

fn now_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// The two Relay hop epochs are per Neighbor, so the same value twice is not two hops.
fn distinct_epochs(epochs: &BTreeMap<Role, EpochId>) -> bool {
    epochs.values().collect::<BTreeSet<_>>().len() == epochs.len()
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

/// One fixed, complete and checksummed IPv4 packet per (role, sequence), so the receiving side can
/// compare the delivered bytes against its own expected packet. Shape and payload are the ones the
/// controlled single-NAT pair already uses.
fn inner_packet(role: Role, seq: u8) -> Vec<u8> {
    let (source, destination) = if role == Role::A {
        ([10, 250, 0, 1], [10, 250, 0, 2])
    } else {
        ([10, 250, 0, 2], [10, 250, 0, 1])
    };
    let mut header = [0u8; INNER_HEADER];
    header[0] = 0x45;
    let length = (INNER_HEADER + MARKER.len() + 2) as u16;
    header[2..4].copy_from_slice(&length.to_be_bytes());
    header[8] = 64;
    header[9] = INNER_PROTOCOL;
    header[12..16].copy_from_slice(&source);
    header[16..20].copy_from_slice(&destination);
    checksum(&mut header);
    let mut packet = header.to_vec();
    packet.extend(MARKER);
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
        "rebind_candidates": stats.rebind_candidates,
        "rebind_probes": stats.rebind_probes,
        "rebind_commits": stats.rebind_commits,
        "stun_requests": stats.stun_requests,
        "stun_replies": stats.stun_replies,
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
    fn config_names_exactly_the_other_two_roles() {
        let own = [1u8; 32];
        let network = [3u8; 32];
        let good = config_line(&[("B", [9u8; 32]), ("R", [7u8; 32])], network);
        let parsed = config(&good, Role::A, own).expect("two named roles");
        assert_eq!(parsed.network, network);
        assert_eq!(
            parsed.peers.keys().copied().collect::<Vec<_>>(),
            vec![Role::B, Role::R]
        );
        assert_eq!(parsed.peers[&Role::R], [7u8; 32]);
        // R names A and B only, and never itself.
        let relay = config_line(&[("A", [9u8; 32]), ("B", [7u8; 32])], network);
        assert!(config(&relay, Role::R, own).is_ok());
        assert!(config(&relay, Role::A, own).is_err());
        for line in [
            // the own role must not appear
            config_line(&[("A", [9u8; 32]), ("B", [7u8; 32])], network),
            // an unknown or extra role is an error
            config_line(
                &[("B", [9u8; 32]), ("R", [7u8; 32]), ("C", [5u8; 32])],
                network,
            ),
            // exactly two named roles are required
            config_line(&[("B", [9u8; 32])], network),
            // the same key twice is not two roles
            config_line(&[("B", [9u8; 32]), ("R", [9u8; 32])], network),
            // the network id is a strict 32-byte lowercase hex string
            format!(
                r#"{{"peer_public_key_hex":{{"B":"{}","R":"{}"}},"network_id_hex":"{}"}}"#,
                hex(&[9u8; 32]),
                hex(&[7u8; 32]),
                "3".repeat(62)
            ),
            format!(
                r#"{{"peer_public_key_hex":{{"B":"{}","R":"{}"}},"network_id_hex":"{}"}}"#,
                "AB".repeat(32),
                hex(&[7u8; 32]),
                hex(&network)
            ),
            r#"{"peer_public_key_hex":{"B":"00","R":"11"},"network_id_hex":"22"}"#.to_string(),
            r#"{"peer_public_key_hex":{"B":"00","R":"11"}}"#.to_string(),
            r#"{"peer_public_key_hex":{"B":1,"R":2},"network_id_hex":"33"}"#.to_string(),
            r#"{"peer_public_key_hex":[1,2],"network_id_hex":"33"}"#.to_string(),
            r#"{"peer_public_key_hex":{"B":"00","R":"11"},"network_id_hex":"33","x":1}"#
                .to_string(),
            "[]".to_string(),
            "not json".to_string(),
        ] {
            assert!(config(&line, Role::A, own).is_err(), "{line}");
        }
        // A peer key that is the own key is rejected outright.
        let self_named = config_line(&[("B", own), ("R", [7u8; 32])], network);
        assert!(matches!(
            config(&self_named, Role::A, own),
            Err("CONFIG_SELF_PEER")
        ));
        assert_eq!(unhex(&hex(&own)), Some(own));
        assert_eq!(unhex("00"), None);
        assert_eq!(unhex(&"AB".repeat(32)), None);
    }

    #[test]
    fn start_document_is_exactly_the_fixed_local_signal() {
        assert!(start_document(r#"{"start":true}"#).is_ok());
        for line in [
            r#"{"start":false}"#,
            r#"{"start":true,"more":1}"#,
            r#"{"start":1}"#,
            r#"{"start":"true"}"#,
            r#"{"go":true}"#,
            "[]",
            "not json",
        ] {
            assert!(start_document(line).is_err(), "{line}");
        }
    }

    #[test]
    fn roles_addresses_and_permissions_are_compile_time_fixed() {
        assert!(Role::A.data() && !Role::A.relay());
        assert!(Role::B.data() && !Role::B.relay());
        assert!(Role::R.relay() && !Role::R.data());
        assert_eq!(Role::A.binds(), vec![SocketAddr::new(IpAddr::V4(A_IP), 0)]);
        assert_eq!(Role::B.binds(), vec![SocketAddr::new(IpAddr::V4(B_IP), 0)]);
        assert_eq!(Role::R.binds(), vec![R_AT_A, R_AT_B]);
        assert_eq!(Role::A.socket(), Some(0));
        assert_eq!(Role::B.socket(), Some(0));
        assert_eq!(Role::R.socket(), None);
        assert_eq!(Role::A.relay_address(), Some(R_AT_A));
        assert_eq!(Role::B.relay_address(), Some(R_AT_B));
        assert_eq!(Role::R.relay_address(), None);
        assert_eq!(Role::A.others(), [Role::B, Role::R]);
        assert_eq!(Role::B.others(), [Role::A, Role::R]);
        assert_eq!(Role::R.others(), [Role::A, Role::B]);
        assert_eq!(Role::A.neighbors(), vec![Role::R]);
        assert_eq!(Role::R.neighbors(), vec![Role::A, Role::B]);
        assert_eq!(Role::A.counterpart(), Some(Role::B));
        assert_eq!(Role::B.counterpart(), Some(Role::A));
        assert_eq!(Role::R.counterpart(), None);
        // The two Relay addresses are different sockets on different public /24s.
        assert_ne!(R_AT_A, R_AT_B);
        assert_eq!(R_AT_A.port(), 47777);
        assert_eq!(R_AT_B.port(), 47777);
        assert!(A_IP.is_private() && B_IP.is_private());
        assert_ne!(A_IP, B_IP);
        // Each endpoint's Relay address is the .10 host of a different public /24.
        assert_ne!(R_AT_A.ip(), R_AT_B.ip());
        assert_eq!(R_AT_A, Role::R.binds()[0]);
        assert_eq!(R_AT_B, Role::R.binds()[1]);
    }

    fn endpoint_measured(role: Role) -> Measured {
        Measured {
            tested: true,
            neighbor_epochs: BTreeMap::from([(Role::R, [2u8; 16])]),
            session_epoch: Some([1u8; 16]),
            session_count: 1,
            path_active: true,
            sent: PACKETS as u64,
            received: PACKETS as u64,
            unique_sent_counters: PACKETS,
            counter_contiguous: true,
            unique_received_sequences: PACKETS,
            payload_verified: PACKETS as u64,
            epoch_stable: true,
            direct_denied: (role == Role::A).then_some("NO_NEIGHBOR"),
            stats: Some(Stats::default()),
            resources: None,
        }
    }

    fn relay_resources() -> Resources {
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
            paths: 2,
            labels: 2,
            pending: 0,
            responses: 0,
            inbox: 0,
            source_ips: 2,
            prefixes: 0,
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
            stun_observations: 0,
            label_limiters: 2,
            retained_packet_bytes: 0,
            memory_bound: 1 << 20,
        }
    }

    fn relay_measured() -> Measured {
        Measured {
            tested: true,
            neighbor_epochs: BTreeMap::from([(Role::A, [2u8; 16]), (Role::B, [3u8; 16])]),
            session_epoch: None,
            session_count: 0,
            stats: Some(Stats {
                forwarded: FORWARDED as u64,
                wire_sent_data: FORWARDED as u64,
                ..Stats::default()
            }),
            resources: Some(relay_resources()),
            ..Measured::default()
        }
    }

    fn endpoint_fails(edit: impl Fn(&mut Measured)) {
        let mut measured = endpoint_measured(Role::A);
        assert!(measured.verdict(Some(Role::A)).is_ok());
        edit(&mut measured);
        assert!(measured.verdict(Some(Role::A)).is_err());
    }

    fn relay_fails(edit: impl Fn(&mut Measured)) {
        let mut measured = relay_measured();
        assert!(measured.verdict(Some(Role::R)).is_ok());
        edit(&mut measured);
        assert!(measured.verdict(Some(Role::R)).is_err());
    }

    #[test]
    fn endpoint_pass_needs_every_measured_fact() {
        assert!(endpoint_measured(Role::A).verdict(Some(Role::A)).is_ok());
        assert!(endpoint_measured(Role::B).verdict(Some(Role::B)).is_ok());
        // A's negative control is A's alone, and B must not claim it.
        assert!(endpoint_measured(Role::A).verdict(Some(Role::B)).is_err());
        assert!(endpoint_measured(Role::B).verdict(Some(Role::A)).is_err());
        assert!(endpoint_measured(Role::A).verdict(Some(Role::R)).is_err());
        endpoint_fails(|measured| measured.tested = false);
        endpoint_fails(|measured| measured.neighbor_epochs.clear());
        endpoint_fails(|measured| measured.session_epoch = None);
        endpoint_fails(|measured| measured.session_count = 0);
        endpoint_fails(|measured| measured.session_count = 2);
        endpoint_fails(|measured| measured.path_active = false);
        endpoint_fails(|measured| measured.sent = 7);
        endpoint_fails(|measured| measured.received = 7);
        endpoint_fails(|measured| measured.payload_verified = 7);
        endpoint_fails(|measured| measured.unique_sent_counters = 7);
        endpoint_fails(|measured| measured.counter_contiguous = false);
        endpoint_fails(|measured| measured.unique_received_sequences = 7);
        endpoint_fails(|measured| measured.epoch_stable = false);
        endpoint_fails(|measured| measured.direct_denied = Some("NO_CONTROL_ROUTE"));
        endpoint_fails(|measured| measured.direct_denied = None);
        // A partial or missing measurement can never be signed as a PASS by other facts.
        endpoint_fails(|measured| {
            *measured = Measured {
                session_epoch: Some([1u8; 16]),
                session_count: 1,
                path_active: true,
                ..Measured::default()
            };
        });
        // Nothing is signed as a PASS without a role at all.
        assert!(endpoint_measured(Role::A).verdict(None).is_err());
    }

    #[test]
    fn relay_pass_forbids_any_business_state() {
        assert!(relay_measured().verdict(Some(Role::R)).is_ok());
        assert!(relay_measured().verdict(Some(Role::A)).is_err());
        relay_fails(|measured| measured.tested = false);
        relay_fails(|measured| {
            measured.neighbor_epochs.remove(&Role::B);
        });
        relay_fails(|measured| {
            // two Neighbors that share one hop epoch are one hop, not two.
            let shared = measured.neighbor_epochs[&Role::A];
            measured.neighbor_epochs.insert(Role::B, shared);
        });
        relay_fails(|measured| measured.session_count = 1);
        relay_fails(|measured| measured.session_epoch = Some([1u8; 16]));
        relay_fails(|measured| {
            measured.resources.as_mut().expect("resources").inbox = 1;
        });
        relay_fails(|measured| {
            measured.resources.as_mut().expect("resources").hop_epochs = 1;
        });
        relay_fails(|measured| {
            measured.resources.as_mut().expect("resources").neighbors = 1;
        });
        relay_fails(|measured| measured.resources = None);
        relay_fails(|measured| measured.stats = None);
        relay_fails(|measured| {
            measured.stats.as_mut().expect("stats").forwarded = 15;
        });
        relay_fails(|measured| {
            measured.stats.as_mut().expect("stats").wire_sent_data = 15;
        });
        relay_fails(|measured| {
            measured.stats.as_mut().expect("stats").sent_data = 1;
        });
        relay_fails(|measured| {
            measured.stats.as_mut().expect("stats").delivered = 1;
        });
    }

    #[test]
    fn distinct_hop_epochs_are_two_hops() {
        let one = BTreeMap::from([(Role::A, [1u8; 16]), (Role::B, [2u8; 16])]);
        assert!(distinct_epochs(&one));
        let aliased = BTreeMap::from([(Role::A, [1u8; 16]), (Role::B, [1u8; 16])]);
        assert!(!distinct_epochs(&aliased));
        let single = BTreeMap::from([(Role::R, [1u8; 16])]);
        assert!(distinct_epochs(&single));
        assert!(distinct_epochs(&BTreeMap::new()));
    }

    #[test]
    fn synthetic_packets_are_valid_and_role_specific() {
        for role in [Role::A, Role::B] {
            for seq in 0..PACKETS as u8 {
                let packet = inner_packet(role, seq);
                assert_eq!(packet.len(), INNER_HEADER + MARKER.len() + 2);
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
        assert_ne!(a, b);
        assert_ne!(inner_packet(Role::A, 1), a);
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
        assert_eq!(report["scenario_id"], json!("nat_relay"));
        assert_eq!(report["status"], json!("BLOCKED"));
        assert_eq!(report["role"], json!("R"));
        assert_eq!(report["error_code"], json!("UID_MAP_INITIAL"));
        assert_eq!(report["mode"], json!("HOP_AUTH"));
        assert_eq!(report["scope"], json!("dual_nat_routed_relay"));
        assert_eq!(report["mesh_protocol_tested"], json!(false));
        assert_eq!(report["session_epoch"], Value::Null);
        assert_eq!(report["session_count"], json!(0));
        assert_eq!(report["stats"], Value::Null);
        assert_eq!(report["resources"], Value::Null);
        assert_eq!(report["latency_ms"], Value::Null);
        assert_eq!(report["socket"], Value::Null);
        assert_eq!(report["local_addrs"], json!([]));
        assert_eq!(report["neighbor_epochs"], json!({}));
        assert_eq!(report["peer_node_ids"], json!({}));
        assert_eq!(report["isolation"], Value::Null);
        // R reports its forward-only counters, and nothing that a business key would imply.
        assert_eq!(report.get("neighbors"), None);
        assert_eq!(report.get("hop_epochs"), None);
        assert_eq!(report.get("sent_data"), None);
        assert_eq!(report.get("delivered"), None);
        assert_eq!(report.get("inbox"), None);
        assert_eq!(report.get("forwarded"), None);
        assert_eq!(report.get("wire_sent_data"), None);
        assert_eq!(report.get("frame_len"), None);
        assert_eq!(report["controlled_public_relay_test_allowed"], json!(false));
        assert_eq!(report["public_deployment_allowed"], json!(false));
    }

    #[test]
    fn endpoint_result_names_the_logical_direct_error_and_never_a_frame_length() {
        let state = State {
            role: Some(Role::A),
            socket: Some(0),
            local_addrs: vec![SocketAddr::new(IpAddr::V4(A_IP), 41_000)],
            measured: endpoint_measured(Role::A),
            ..State::default()
        };
        let report = state.report(Verdict::Pass, None, Instant::now()).report;
        assert_eq!(report["status"], json!("PASS"));
        assert_eq!(report["socket"], json!(0));
        assert_eq!(report["local_addrs"], json!(["10.77.0.2:41000"]));
        assert_eq!(report["sent"], json!(8));
        assert_eq!(report["received"], json!(8));
        assert_eq!(report["payload_verified"], json!(8));
        assert_eq!(report["direct_install_error"], json!("NO_NEIGHBOR"));
        assert_eq!(report["neighbor_epochs"], json!({"R": hex(&[2u8; 16])}));
        assert_eq!(report.get("frame_len"), None);
    }
}
