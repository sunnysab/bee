//! `network-fixture --json nat_peer`: one real `Node` of the controlled single-NAT pair fixture.
//!
//! Role A binds the owned client address and connects out to the routed peer B; role B binds the
//! fixed peer endpoint and must admit A through the existing Cookie and signed Noise Neighbor
//! exchange, so no core, ABI, authentication or budget rule is relaxed for this one NAT.
//!
//! Output is one `ready` line carrying only the local public bootstrap key, and one final
//! `result` line. Private keys, Noise/Session/Hop keys, ciphertext and payload bytes never leave
//! the process, and no STUN mapping is ever used as a peer endpoint.
use bee_core::{
    EpochId, NetworkId, NodeId,
    identity::{Identity, Trust, node_id},
    transport::NetScope,
};
use bee_node::{Limits, Node, Resources, Stats};
use bee_wire::DataHeader;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    io::{BufRead, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::mpsc,
    time::{Duration, Instant},
};

const ROLE_ENV: &str = "BEE_LAB_PAIR_ROLE";
/// The owned client address of the NAT lab; the Node binds one ephemeral port on it.
const A_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
/// The routed peer endpoint: B binds it, A only ever sends to it.
const B_ENDPOINT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 170, 10)), 47777);
/// Eight synthetic inner packets per direction, numbered 0..7.
const PACKETS: usize = 8;
/// Hard wall for the whole process; the harness wrapper is wider than this.
const DEADLINE_MS: u64 = 12_000;
/// Bound on waiting for the controlled config, so the protocol keeps most of the deadline.
const CONFIG_WAIT_MS: u64 = 5_000;
const MAX_INPUT: usize = 4096;
const STEP_MS: u64 = 2;
/// A's four same-socket observations, bounded so they cannot consume the protocol deadline.
const STUN_END_MS: u64 = 2_000;
const STUN_SLICE_MS: u64 = 500;
/// The one Node socket every observation must come from.
const SOCKET: usize = 0;
/// The four listeners the lab's observer really binds: two ports on each public address.
const SERVERS: [SocketAddr; 4] = [
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 170, 10)), 3478),
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 170, 10)), 3479),
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 170, 11)), 3478),
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 170, 11)), 3479),
];
/// One fixed wall clock for both processes: Cookie retries are bucketed by `wall / 10`, so two
/// independently started processes must not disagree about it. Freshness stays real because every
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    A,
    B,
}
impl Role {
    fn from_env() -> Option<Self> {
        match std::env::var(ROLE_ENV).ok()?.as_str() {
            "A" => Some(Self::A),
            "B" => Some(Self::B),
            _ => None,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
        }
    }
    fn byte(self) -> u8 {
        self as u8
    }
    fn peer(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
    fn bind(self) -> SocketAddr {
        match self {
            Self::A => SocketAddr::new(IpAddr::V4(A_IP), 0),
            Self::B => B_ENDPOINT,
        }
    }
}

pub fn run() -> Probe {
    let started = Instant::now();
    let mut state = State::default();
    let Some(role) = Role::from_env() else {
        return state.report(
            Verdict::Blocked,
            Some(("BAD_ROLE", format!("{ROLE_ENV} must be exactly A or B"))),
            started,
        );
    };
    state.role = Some(role);
    // The owned namespace guard runs before any bind or public-key exchange. Its actual JSON is
    // the only isolation evidence this process reports; nothing is re-read from the environment.
    match super::probe::guard_isolation() {
        Ok(isolation) => state.isolation = Some(isolation),
        Err(code) => {
            return state.report(
                Verdict::Blocked,
                Some((
                    code,
                    "the owned namespace guard rejected this process".into(),
                )),
                started,
            );
        }
    }
    let identity = match Identity::generate() {
        Ok(identity) => identity,
        Err(error) => {
            return state.report(
                Verdict::Fail,
                Some(("IDENTITY", format!("identity: {error:?}"))),
                started,
            );
        }
    };
    let public = identity.public();
    state.self_id = Some(identity.id());
    // The only bytes on stdout before the result are this local public bootstrap key.
    let ready = json!({
        "event": "ready",
        "scenario_id": "nat_peer",
        "role": role.name(),
        "public_key_hex": hex(&public),
    });
    let mut stdout = std::io::stdout();
    if writeln!(stdout, "{ready}")
        .and_then(|()| stdout.flush())
        .is_err()
    {
        return state.report(
            Verdict::Fail,
            Some(("READY_WRITE", "the ready line could not be written".into())),
            started,
        );
    }
    let wait_ms = CONFIG_WAIT_MS.min(DEADLINE_MS.saturating_sub(now_ms(started)));
    let line = match read_config_line(wait_ms) {
        Ok(line) => line,
        Err(code) => {
            return state.report(
                Verdict::Fail,
                Some((code, "the controlled config was not received".into())),
                started,
            );
        }
    };
    let config = match config(&line, public) {
        Ok(config) => config,
        Err(code) => {
            return state.report(
                Verdict::Fail,
                Some((code, "the controlled config was rejected".into())),
                started,
            );
        }
    };
    let peer = node_id(&config.peer);
    state.peer_id = Some(peer);
    // `network_id_hex` already is the 32-byte NetworkId of this cell; it is not hashed again.
    let mut trust = Trust::new(config.network);
    // Exactly the two members of this cell, and neither is a Relay: (public, relay, data).
    trust.add(public, false, true);
    trust.add(config.peer, false, true);
    let mut node = match Node::bind_in_scope(
        identity,
        trust,
        &[role.bind()],
        NetScope::IsolatedLab,
        Limits::default(),
    ) {
        Ok(node) => node,
        Err(error) => {
            return state.report(
                Verdict::Fail,
                Some(("BIND", format!("bind: {error:?}"))),
                started,
            );
        }
    };
    let local = match node.addresses() {
        Ok(addresses) => addresses.first().copied(),
        Err(error) => {
            return state.report(
                Verdict::Fail,
                Some(("LOCAL_ADDRESS", format!("local address: {error:?}"))),
                started,
            );
        }
    };
    state.socket = SOCKET;
    state.local = local;
    // Bind barrier: the harness waits for this line before configuring the other side, so no
    // sleep has to guess whether the peer endpoint exists yet.
    let bound = json!({
        "event": "bound",
        "scenario_id": "nat_peer",
        "role": role.name(),
        "socket": SOCKET,
        "local_addr": state.local.map(|address| address.to_string()),
        "isolation": state.isolation.clone(),
    });
    if writeln!(stdout, "{bound}")
        .and_then(|()| stdout.flush())
        .is_err()
    {
        return state.report(
            Verdict::Fail,
            Some(("BOUND_WRITE", "the bound line could not be written".into())),
            started,
        );
    }
    let mut measured = Measured::default();
    if role == Role::A {
        // A alone makes the four same-socket observations, before any Neighbor attempt; a mapping
        // is a local fact and is never installed as a peer endpoint.
        measured.observations = match observe(&mut node, started) {
            (observations, None) => observations,
            (observations, Some(error)) => {
                // The partial set is reported as measured; a failed request is never a PASS.
                state.measured.observations = observations;
                return state.report(Verdict::Fail, Some(error), started);
            }
        };
        // Only A presets the peer endpoint and starts the Neighbor handshake. B must admit A
        // dynamically through the existing Cookie and signed Noise exchange.
        let now = now_ms(started);
        let started_peer = node
            .add_peer(peer, vec![B_ENDPOINT])
            .and_then(|()| node.begin_neighbor(peer, WALL, now));
        if let Err(error) = started_peer {
            return state.report(
                Verdict::Fail,
                Some(("NEIGHBOR_START", format!("neighbor start: {error:?}"))),
                started,
            );
        }
        // A real Neighbor attempt has started, so this is no longer a pure setup failure.
        measured.tested = true;
    }
    let Protocol { measured, error } = protocol(node, role, peer, started, measured);
    state.measured = measured;
    let passed = state.measured.passed(state.role);
    match error {
        Some(error) => state.report(Verdict::Fail, Some(error), started),
        None if passed => state.report(Verdict::Pass, None, started),
        None => {
            let measured = &state.measured;
            let reason = format!(
                "final checks: neighbor_ready={} session_count={} path_active={} sent={} received={} unique_sent_counters={} counter_contiguous={} unique_received_sequences={} payload_verified={} epoch_stable={} observations={} isolation={}",
                measured.neighbor_ready,
                measured.session_count,
                measured.path_active,
                measured.sent,
                measured.received,
                measured.unique_sent_counters,
                measured.counter_contiguous,
                measured.unique_received_sequences,
                measured.payload_verified,
                measured.epoch_stable,
                measured.observations.len(),
                state.isolation.is_some(),
            );
            state.report(Verdict::Fail, Some(("CHECKS", reason)), started)
        }
    }
}

/// Everything the result line may report; every field keeps the value that was measured.
#[derive(Default)]
struct Measured {
    tested: bool,
    observations: Vec<Entry>,
    session_epoch: Option<EpochId>,
    neighbor_epoch: Option<EpochId>,
    session_count: usize,
    neighbor_ready: bool,
    path_active: bool,
    sent: u64,
    received: u64,
    unique_sent_counters: usize,
    counter_contiguous: bool,
    unique_received_sequences: usize,
    payload_verified: u64,
    epoch_stable: bool,
    stats: Option<Stats>,
    resources: Option<Resources>,
}
impl Measured {
    fn passed(&self, role: Option<Role>) -> bool {
        self.tested
            && self.observations_ok(role)
            && self.neighbor_ready
            && self.session_count == 1
            && self.path_active
            && self.sent == PACKETS as u64
            && self.received == PACKETS as u64
            && self.unique_sent_counters == PACKETS
            && self.counter_contiguous
            && self.unique_received_sequences == PACKETS
            && self.payload_verified == PACKETS as u64
            && self.epoch_stable
    }
    /// A must carry the four real same-socket observations of the fixed servers; B must carry an
    /// empty array. Both are part of PASS, so no counting shortcut can substitute for them.
    fn observations_ok(&self, role: Option<Role>) -> bool {
        match role {
            Some(Role::A) => {
                self.observations.len() == SERVERS.len()
                    && self
                        .observations
                        .iter()
                        .map(|entry| entry.server)
                        .collect::<BTreeSet<_>>()
                        == SERVERS.into_iter().collect()
                    && self.observations.iter().all(Entry::complete)
                    && self
                        .observations
                        .iter()
                        .all(|entry| entry.socket == SOCKET as u32)
                    && self
                        .observations
                        .first()
                        .is_some_and(|first| self.observations.iter().all(|e| e.local_addr == first.local_addr))
                    // The Node's own counters must agree with the reported observations.
                    && self.stats.as_ref().is_some_and(|stats| {
                        stats.stun_requests == SERVERS.len() as u64
                            && stats.stun_replies == SERVERS.len() as u64
                    })
            }
            Some(Role::B) => self.observations.is_empty(),
            None => false,
        }
    }
}

#[derive(Default)]
struct State {
    role: Option<Role>,
    self_id: Option<NodeId>,
    peer_id: Option<NodeId>,
    isolation: Option<Value>,
    socket: usize,
    local: Option<SocketAddr>,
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
        json!({
                "event": "result",
                "scenario_id": "nat_peer",
                "role": self.role.map(Role::name),
                "status": verdict.name(),
                "error_code": code,
                "reason": reason,
                "node_id": self.self_id.map(|id| hex(&id)),
                "peer_node_id": self.peer_id.map(|id| hex(&id)),
                "socket": self.socket,
                "local_addr": self.local.map(|address| address.to_string()),
                "observations": measured.observations.iter().map(Entry::json).collect::<Vec<_>>(),
                "isolation": self.isolation.clone(),
                "session_epoch": measured.session_epoch.map(|epoch| hex(&epoch)),
                "neighbor_epoch": measured.neighbor_epoch.map(|epoch| hex(&epoch)),
                "session_count": measured.session_count,
                "neighbor_ready": measured.neighbor_ready,
                "path_active": measured.path_active,
                "mode": "HOP_AUTH",
                "sent": measured.sent,
                "received": measured.received,
                "unique_sent_counters": measured.unique_sent_counters,
                "counter_contiguous": measured.counter_contiguous,
                "unique_received_sequences": measured.unique_received_sequences,
                "payload_verified": measured.payload_verified,
                "epoch_stable": measured.epoch_stable,
                "elapsed_ms": elapsed_ms,
                "scope": "single_nat_routed_peer",
                "mesh_protocol_tested": measured.tested,
                "latency_ms": Value::Null,
                "throughput": Value::Null,
                "stats": measured.stats.as_ref().map(stats_json),
                "resources": measured.resources.as_ref().map(resources_json),
                "controlled_public_relay_test_allowed": bee_node::CONTROLLED_PUBLIC_RELAY_TEST_ALLOWED,
                "public_deployment_allowed": bee_node::PUBLIC_DEPLOYMENT_ALLOWED,
        })
    }
}

/// A real same-socket STUN observation copied from `Node::stun_observations`. A mapping is a local
/// fact, never a peer endpoint, a Candidate or a path permission.
#[derive(Clone, Copy, Debug)]
struct Entry {
    server: SocketAddr,
    socket: u32,
    local_addr: SocketAddr,
    external_addr: SocketAddr,
    observed_at: u64,
    expires_at: u64,
    request_sent: bool,
    error: Option<&'static str>,
}
impl Entry {
    /// Only a real observation copied from the Node can be reported; a request alone is not one.
    fn complete(&self) -> bool {
        self.request_sent && self.error.is_none() && self.expires_at > self.observed_at
    }
    fn json(&self) -> Value {
        json!({
            "server": self.server.to_string(),
            "socket": self.socket,
            "local_addr": self.local_addr.to_string(),
            "external_addr": self.external_addr.to_string(),
            "observed_at_ms": self.observed_at,
            "expires_at_ms": self.expires_at,
            "request_sent": self.request_sent,
            "error": self.error,
        })
    }
}

/// Asks each fixed server once from the one real Node socket, then polls until its observation
/// appears or that slice ends. Nothing is retried. A server that never answered is simply absent,
/// so the caller reports the actual partial set instead of a substituted value.
fn observe(node: &mut Node, started: Instant) -> (Vec<Entry>, Option<(&'static str, String)>) {
    let mut entries = Vec::with_capacity(SERVERS.len());
    for server in SERVERS {
        let now = now_ms(started);
        if now >= STUN_END_MS {
            break;
        }
        if let Err(error) = node.begin_stun(SOCKET, server, now) {
            return (
                entries,
                Some(("STUN_REQUEST", format!("begin_stun {server}: {error:?}"))),
            );
        }
        let slice_end = (now + STUN_SLICE_MS).min(STUN_END_MS);
        loop {
            let now = now_ms(started);
            if let Err(error) = node.poll(WALL, now) {
                return (entries, Some(("STUN_POLL", format!("poll: {error:?}"))));
            }
            if let Some(found) = node
                .stun_observations(now)
                .into_iter()
                .find(|observation| observation.server == server)
            {
                entries.push(Entry {
                    server: found.server,
                    socket: found.socket,
                    local_addr: found.local_addr,
                    external_addr: found.external_addr,
                    observed_at: found.observed_at,
                    expires_at: found.expires_at,
                    request_sent: true,
                    error: None,
                });
                break;
            }
            if now >= slice_end {
                break;
            }
            std::thread::sleep(Duration::from_millis(STEP_MS));
        }
    }
    (entries, None)
}

struct Protocol {
    measured: Measured,
    error: Option<(&'static str, String)>,
}

fn protocol(
    mut node: Node,
    role: Role,
    peer: NodeId,
    started: Instant,
    mut measured: Measured,
) -> Protocol {
    let error = phases(&mut node, role, peer, started, &mut measured).err();
    // A Neighbor Noise step is the first real protocol attempt an admitted B can show.
    measured.tested |= node.stats.noise_started > 0;
    measured.neighbor_epoch = node.neighbor_epoch(peer);
    measured.neighbor_ready = measured.neighbor_epoch.is_some();
    if let Some(epoch) = node.session_epoch(peer) {
        measured.session_epoch = Some(epoch);
    }
    measured.session_count = node.session_count();
    measured.resources = Some(node.resources());
    measured.stats = Some(std::mem::take(&mut node.stats));
    Protocol { measured, error }
}

/// One Neighbor READY, one end-to-end Session, one direct path per side, then eight packets
/// each. Every wait polls the real Node and stops at the process deadline.
fn phases(
    node: &mut Node,
    role: Role,
    peer: NodeId,
    started: Instant,
    measured: &mut Measured,
) -> Result<(), (&'static str, String)> {
    if !wait(node, started, |node, _| node.neighbor_epoch(peer).is_some())
        .map_err(|error| ("NEIGHBOR_POLL", error))?
    {
        return Err((
            "NEIGHBOR_TIMEOUT",
            "Neighbor READY did not complete before the deadline".into(),
        ));
    }
    // A real Neighbor exchange completed; from here on this is protocol evidence, not setup.
    measured.tested = true;
    if role == Role::A {
        // The single end-to-end handshake of this cell; B only answers it.
        node.begin_session(peer, WALL, now_ms(started))
            .map_err(|error| ("SESSION_START", format!("begin_session: {error:?}")))?;
    }
    if !wait(node, started, |node, _| node.session_epoch(peer).is_some())
        .map_err(|error| ("SESSION_POLL", error))?
    {
        return Err((
            "SESSION_TIMEOUT",
            "end-to-end Session READY did not complete before the deadline".into(),
        ));
    }
    let own = node.id();
    let path = node
        .install(vec![own, peer], LEASE, WALL, now_ms(started))
        .map_err(|error| ("PATH_INSTALL", format!("install: {error:?}")))?;
    if !wait(node, started, |node, now| node.is_active(path, now))
        .map_err(|error| ("PATH_POLL", error))?
    {
        return Err((
            "PATH_INACTIVE",
            "the installed direct path never became active".into(),
        ));
    }
    measured.path_active = true;
    let epoch = node.session_epoch(peer).ok_or((
        "SESSION_LOST",
        "the end-to-end Session disappeared".to_string(),
    ))?;
    let neighbor = node.neighbor_epoch(peer).ok_or((
        "NEIGHBOR_LOST",
        "the Neighbor epoch disappeared".to_string(),
    ))?;
    if neighbor == epoch {
        return Err((
            "EPOCH_ALIASED",
            "the Neighbor and end-to-end epochs must stay distinct".into(),
        ));
    }
    measured.session_epoch = Some(epoch);
    measured.neighbor_epoch = Some(neighbor);
    measured.neighbor_ready = true;
    let mut counters = Vec::with_capacity(PACKETS);
    for seq in 0..PACKETS as u8 {
        let packet = inner_packet(role, seq);
        let wire = node
            .send_ip(path, &packet, TTL, Some(false), now_ms(started))
            .map_err(|error| ("DATA_SEND", format!("send_ip seq {seq}: {error:?}")))?;
        let header = DataHeader::decode(&wire)
            .map_err(|error| ("DATA_HEADER", format!("DataHeader::decode: {error:?}")))?;
        counters.push(header.counter);
        measured.sent += 1;
    }
    measured.unique_sent_counters = counters.iter().collect::<BTreeSet<_>>().len();
    let mut sorted = counters;
    sorted.sort_unstable();
    // The fresh end-to-end Session starts its DATA counter at zero.
    measured.counter_contiguous = sorted.into_iter().eq(0..PACKETS as u64);
    let expected: Vec<Vec<u8>> = (0..PACKETS as u8)
        .map(|seq| inner_packet(role.peer(), seq))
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
    .map_err(|error| ("DATA_POLL", error))?;
    measured.unique_received_sequences = verified.iter().filter(|seen| **seen).count();
    measured.payload_verified = measured.unique_received_sequences as u64;
    measured.epoch_stable = conformant && node.session_epoch(peer) == Some(epoch);
    if !complete {
        return Err((
            "DATA_TIMEOUT",
            format!(
                "received {} of {PACKETS} expected packets before the deadline",
                measured.received
            ),
        ));
    }
    if foreign {
        return Err((
            "PEER_MISMATCH",
            "a delivery came from a foreign peer".into(),
        ));
    }
    if duplicate || measured.received != PACKETS as u64 {
        return Err((
            "DATA_DUPLICATE",
            format!("{} deliveries for {PACKETS} packets", measured.received),
        ));
    }
    if unexpected || measured.payload_verified != PACKETS as u64 {
        return Err((
            "PAYLOAD_MISMATCH",
            "a delivered packet did not match the expected bytes".into(),
        ));
    }
    if !measured.epoch_stable {
        return Err((
            "EPOCH_UNSTABLE",
            "a delivery did not carry the current end-to-end epoch".into(),
        ));
    }
    if measured.unique_sent_counters != PACKETS || !measured.counter_contiguous {
        return Err((
            "COUNTER_INVALID",
            "the sent Counters were not eight unique, contiguous values".into(),
        ));
    }
    Ok(())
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

/// One fixed, complete and checksummed IPv4 packet per (role, sequence), so the receiving side can
/// compare the delivered bytes against its own expected packet.
fn inner_packet(role: Role, seq: u8) -> Vec<u8> {
    let (source, destination) = match role {
        Role::A => ([10, 250, 0, 1], [10, 250, 0, 2]),
        Role::B => ([10, 250, 0, 2], [10, 250, 0, 1]),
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

struct Config {
    peer: [u8; 32],
    network: NetworkId,
}

/// The whole stdin contract: exactly two non-secret keys, both 32 bytes of hex.
fn config(line: &str, own: [u8; 32]) -> Result<Config, &'static str> {
    let value: Value = serde_json::from_str(line).map_err(|_| "CONFIG_NOT_JSON")?;
    let object = value.as_object().ok_or("CONFIG_NOT_OBJECT")?;
    if object.len() != 2
        || !object.contains_key("peer_public_key_hex")
        || !object.contains_key("network_id_hex")
    {
        return Err("CONFIG_KEYS");
    }
    let peer = object["peer_public_key_hex"]
        .as_str()
        .and_then(unhex)
        .ok_or("CONFIG_PEER_KEY")?;
    let network = object["network_id_hex"]
        .as_str()
        .and_then(unhex)
        .ok_or("CONFIG_NETWORK_ID")?;
    if peer == own {
        return Err("CONFIG_SELF_PEER");
    }
    Ok(Config { peer, network })
}

/// Bounded read of the single config line. The reader is a separate thread so the deadline is a
/// `recv_timeout`; it is never joined, so a stdin that stays open cannot keep the process alive.
fn read_config_line(wait_ms: u64) -> Result<String, &'static str> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buffer = Vec::new();
        let read = std::io::stdin()
            .lock()
            .take(MAX_INPUT as u64 + 1)
            .read_until(b'\n', &mut buffer);
        let _ = sender.send(read.map(|_| buffer));
    });
    match receiver.recv_timeout(Duration::from_millis(wait_ms)) {
        Ok(Ok(buffer)) if buffer.is_empty() => Err("CONFIG_EMPTY"),
        Ok(Ok(buffer)) if buffer.len() > MAX_INPUT => Err("CONFIG_TOO_LARGE"),
        Ok(Ok(buffer)) => String::from_utf8(buffer)
            .map(|line| line.trim_end().to_string())
            .map_err(|_| "CONFIG_UTF8"),
        Ok(Err(_)) => Err("CONFIG_READ"),
        Err(_) => Err("CONFIG_TIMEOUT"),
    }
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

    fn entry(server: SocketAddr) -> Entry {
        Entry {
            server,
            socket: SOCKET as u32,
            local_addr: SocketAddr::from(([10, 77, 0, 2], 41_000)),
            external_addr: SocketAddr::from(([192, 168, 170, 200], 40_001)),
            observed_at: 10,
            expires_at: 30_000,
            request_sent: true,
            error: None,
        }
    }

    fn passing() -> Measured {
        Measured {
            tested: true,
            observations: SERVERS.iter().copied().map(entry).collect(),
            session_epoch: Some([1; 16]),
            neighbor_epoch: Some([2; 16]),
            session_count: 1,
            neighbor_ready: true,
            path_active: true,
            sent: PACKETS as u64,
            received: PACKETS as u64,
            unique_sent_counters: PACKETS,
            counter_contiguous: true,
            unique_received_sequences: PACKETS,
            payload_verified: PACKETS as u64,
            epoch_stable: true,
            stats: Some(Stats {
                stun_requests: SERVERS.len() as u64,
                stun_replies: SERVERS.len() as u64,
                ..Stats::default()
            }),
            resources: None,
        }
    }

    fn fails(edit: impl FnOnce(&mut Measured)) {
        let mut measured = passing();
        assert!(measured.passed(Some(Role::A)));
        edit(&mut measured);
        assert!(!measured.passed(Some(Role::A)));
    }

    #[test]
    fn pass_requires_every_measured_fact() {
        assert!(passing().passed(Some(Role::A)));
        fails(|measured| measured.tested = false);
        fails(|measured| measured.neighbor_ready = false);
        fails(|measured| measured.session_count = 2);
        fails(|measured| measured.session_count = 0);
        fails(|measured| measured.path_active = false);
        fails(|measured| measured.sent = 7);
        fails(|measured| measured.received = 7);
        fails(|measured| measured.unique_sent_counters = 7);
        fails(|measured| measured.counter_contiguous = false);
        fails(|measured| measured.unique_received_sequences = 7);
        fails(|measured| measured.payload_verified = 7);
        fails(|measured| measured.epoch_stable = false);
        fails(|measured| measured.observations.truncate(3));
        fails(|measured| measured.observations.clear());
        fails(|measured| measured.observations[2].socket = 1);
        fails(|measured| {
            measured.observations[3].local_addr = SocketAddr::from(([10, 77, 0, 2], 41_001));
        });
        fails(|measured| measured.observations[0].error = Some("STUN_UNSOLICITED_RESPONSE"));
        fails(|measured| measured.observations[0].request_sent = false);
        fails(|measured| measured.observations[1].server = measured.observations[0].server);
        fails(|measured| measured.stats = None);
        fails(|measured| {
            measured.stats = Some(Stats {
                stun_requests: 4,
                stun_replies: 3,
                ..Stats::default()
            });
        });
        // A partial or missing observation array can never be signed as a PASS by other facts.
        let mut partial = passing();
        partial.observations.truncate(3);
        assert!(!partial.passed(Some(Role::A)));
        assert!(!passing().passed(None));
    }

    #[test]
    fn only_a_reports_observations_and_b_stays_empty() {
        let measured = passing();
        assert!(!measured.passed(Some(Role::B)));
        let mut b = measured;
        b.observations.clear();
        assert!(b.passed(Some(Role::B)));
        assert!(!b.passed(Some(Role::A)));
        assert!(!b.passed(None));
        let entries: Vec<Value> = SERVERS
            .iter()
            .copied()
            .map(entry)
            .map(|e| e.json())
            .collect();
        assert_eq!(entries.len(), 4);
        for (index, value) in entries.iter().enumerate() {
            assert_eq!(value["server"], json!(SERVERS[index].to_string()));
            assert_eq!(value["socket"], json!(0));
            assert_eq!(value["local_addr"], json!("10.77.0.2:41000"));
            assert_eq!(value["external_addr"], json!("192.168.170.200:40001"));
            assert_eq!(value["observed_at_ms"], json!(10));
            assert_eq!(value["expires_at_ms"], json!(30_000));
            assert_eq!(value["request_sent"], json!(true));
            assert_eq!(value["error"], Value::Null);
        }
        let incomplete = Entry {
            error: Some("STUN_UNSOLICITED_RESPONSE"),
            ..entry(SERVERS[0])
        };
        assert!(!incomplete.complete());
        assert_eq!(
            incomplete.json()["error"],
            json!("STUN_UNSOLICITED_RESPONSE")
        );
    }

    #[test]
    fn config_requires_exactly_the_two_controlled_keys() {
        let own = [7u8; 32];
        let peer = [9u8; 32];
        let network = hex(&[3u8; 32]);
        let good = format!(
            r#"{{"peer_public_key_hex":"{}","network_id_hex":"{network}"}}"#,
            hex(&peer)
        );
        let parsed = config(&good, own).expect("two controlled keys");
        assert_eq!(parsed.peer, peer);
        assert_eq!(parsed.network, [3u8; 32]);
        for line in [
            format!(
                r#"{{"peer_public_key_hex":"{}","network_id_hex":"{network}","extra":1}}"#,
                hex(&peer)
            ),
            format!(r#"{{"peer_public_key_hex":"{}"}}"#, hex(&peer)),
            format!(r#"{{"peer_public_key_hex":7,"network_id_hex":"{network}"}}"#),
            format!(
                r#"{{"peer_public_key_hex":"{}","network_id_hex":"{}"}}"#,
                hex(&peer),
                hex(&[3u8; 31])
            ),
            format!(
                r#"{{"peer_public_key_hex":"{}","network_id_hex":"{network}"}}"#,
                hex(&own)
            ),
            "[]".to_string(),
            "not json".to_string(),
        ] {
            assert!(config(&line, own).is_err(), "{line}");
        }
        assert_eq!(unhex(&hex(&peer)), Some(peer));
        assert_eq!(unhex("00"), None);
        assert_eq!(unhex(&"AB".repeat(32)), None);
        assert_eq!(unhex(&"z".repeat(64)), None);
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
            role: Some(Role::B),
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
        assert_eq!(report["scenario_id"], json!("nat_peer"));
        assert_eq!(report["status"], json!("BLOCKED"));
        assert_eq!(report["role"], json!("B"));
        assert_eq!(report["error_code"], json!("UID_MAP_INITIAL"));
        assert_eq!(report["mode"], json!("HOP_AUTH"));
        assert_eq!(report["mesh_protocol_tested"], json!(false));
        assert_eq!(report["neighbor_ready"], json!(false));
        assert_eq!(report["path_active"], json!(false));
        assert_eq!(report["payload_verified"], json!(0));
        assert_eq!(report["session_epoch"], Value::Null);
        assert_eq!(report["stats"], Value::Null);
        assert_eq!(report["latency_ms"], Value::Null);
        assert_eq!(report["socket"], json!(0));
        assert_eq!(report["local_addr"], Value::Null);
        assert_eq!(report["observations"], json!([]));
        assert_eq!(report["isolation"], Value::Null);
        assert_eq!(report["scope"], json!("single_nat_routed_peer"));
        assert_eq!(report["controlled_public_relay_test_allowed"], json!(false));
        assert_eq!(report["public_deployment_allowed"], json!(false));
    }
}
