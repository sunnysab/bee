//! `network-fixture --json nat_dual`: one role of the controlled two-namespace dual-active cell.
//!
//! A and B are two independent processes; each builds exactly one Node with one owned address per
//! family, observes its own public mapping with same-socket STUN, and then performs the two
//! NeighborAuth handshakes in one fixed order (IPv4 first, IPv6 second). Only after both hops are
//! READY does A start the single end-to-end Session, and only then does each side install its two
//! paths, so no path is ever installed on a Hop epoch that the next handshake retires.
//!
//! Output is `ready`, `bound`, `observed`, `neighbor4`, `neighbor6`, `paths_ready` and one final
//! `result` line. Private keys, Hop/Session/business keys, raw payloads and ciphertext never leave
//! the process; no internal frame length is reported. The only RTT-like number is a local `Instant`
//! measurement of a real end-to-end application request and its echo, which includes both
//! endpoints' scheduling and is not an underlay latency.
use bee_core::{
    EpochId, NetworkId, NodeId, PathId,
    identity::{Identity, Trust, node_id},
    transport::{NetScope, TransportKind},
};
use bee_node::{Limits, Node, ReadyTransport, Received, Resources, Stats, StunObservation};
use bee_path::manager::{FlowKey, Manager, REASON_QUALITY, REASON_STICKY, ReadyPath};
use bee_wire::DataHeader;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    io::{BufRead, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::mpsc,
    time::{Duration, Instant},
};

const ROLE_ENV: &str = "BEE_LAB_DUAL_ROLE";
const SCENARIO: &str = "nat_dual";
/// Hard wall for the whole process; the harness wrapper is wider than this.
const DEADLINE_MS: u64 = 20_000;
/// Bound on waiting for the controlled config, so the protocol keeps most of the deadline.
const CONFIG_WAIT_MS: u64 = 5_000;
const STEP_MS: u64 = 2;
const MAX_INPUT: usize = 4096;
/// The bounded stdin reader serves at most this many documents (this role is sent six).
const MAX_DOCUMENTS: usize = 8;
/// One fixed wall clock for the cell: Cookie retries are bucketed by `wall / 10`, so independently
/// started roles must not disagree about it. Freshness stays real because every local deadline
/// uses the monotonic millisecond clock.
const WALL: u64 = 1_800_000_000;
const LEASE: u16 = 60;
const TTL: u8 = 8;
const INNER_PROTOCOL: u8 = 253;
const INNER_MARKER: &[u8] = b"mesh-dual-v1";
/// Known-path requests per family, then the Manager-selected requests.
const KNOWN_PER_FAMILY: u8 = 4;
const SELECTED: u8 = 16;
/// 24 requests and 24 echoes per direction, Counter 0..23 on both sides.
const REQUESTS: u8 = 2 * KNOWN_PER_FAMILY + SELECTED;
/// The one public `/24` of the controlled upstream, holding both NAT addresses and the STUN
/// servers. A peer hint must be private, inside it and carry a real port.
const PUBLIC_PREFIX: [u8; 3] = [192, 168, 170];
const IPV4_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;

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

/// The two roles are two processes with one Node each: nothing here ever builds two Nodes.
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
        match self {
            Self::A => 0,
            Self::B => 1,
        }
    }
    /// The owned addresses in socket order: socket 0 is IPv4, socket 1 is IPv6.
    fn binds(self) -> Vec<SocketAddr> {
        match self {
            Self::A => vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 77, 0, 2)), 47_777),
                SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::new(0xfd77, 0, 0, 0, 0, 0, 0, 2)),
                    47_777,
                ),
            ],
            Self::B => vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 78, 0, 2)), 47_777),
                SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::new(0xfd78, 0, 0, 0, 0, 0, 0, 2)),
                    47_777,
                ),
            ],
        }
    }
    /// The peer's fixed ULA: its IPv6 NeighborAuth destination and second `add_peer` address.
    fn peer_ula(self) -> SocketAddr {
        let host = match self {
            Self::A => 0xfd78,
            Self::B => 0xfd77,
        };
        SocketAddr::new(IpAddr::V6(Ipv6Addr::new(host, 0, 0, 0, 0, 0, 0, 2)), 47_777)
    }
    /// The one fixed public IPv4 mapping of the other endpoint behind its controlled NAT.
    fn peer_public(self) -> Ipv4Addr {
        let host = match self {
            Self::A => 3,
            Self::B => 2,
        };
        Ipv4Addr::new(PUBLIC_PREFIX[0], PUBLIC_PREFIX[1], PUBLIC_PREFIX[2], host)
    }
    /// The four fixed same-socket STUN destinations of this role's own controlled NAT.
    fn stun_servers(self) -> Vec<SocketAddr> {
        let (first, second) = match self {
            Self::A => (10, 11),
            Self::B => (12, 13),
        };
        let mut servers = Vec::with_capacity(4);
        for host in [first, second] {
            for port in [3478u16, 3479] {
                servers.push(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(
                        PUBLIC_PREFIX[0],
                        PUBLIC_PREFIX[1],
                        PUBLIC_PREFIX[2],
                        host,
                    )),
                    port,
                ));
            }
        }
        servers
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
        format!("{ROLE_ENV} must be exactly A or B"),
    ))?;
    state.role = Some(role);
    // The owned namespace guard runs before any bind or public-key exchange. Its actual JSON is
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
    state.self_id = Some(identity.id());
    emit(&json!({
        "event": "ready",
        "scenario_id": SCENARIO,
        "role": role.name(),
        "public_key_hex": hex(&public),
    }))
    .map_err(|()| Outcome::Failed("READY_WRITE", "the ready line could not be written".into()))?;
    // One bounded stdin reader serves every fixed document of this process; it is never joined.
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
    let config = config(&line, public)
        .map_err(|code| Outcome::Failed(code, "the controlled config was rejected".into()))?;
    let peer = node_id(&config.peer);
    state.peer = Some(peer);
    state.network = Some(config.network);
    // Exactly self plus the one peer, both data endpoints and neither a Relay.
    let mut trust = Trust::new(config.network);
    trust.add(public, false, true);
    trust.add(config.peer, false, true);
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
    // The bound set is exactly this role's fixed pair: same IPs in the same order, same port,
    // socket 0 IPv4 and socket 1 IPv6.
    if local_addrs.len() != binds.len()
        || local_addrs
            .iter()
            .zip(&binds)
            .any(|(actual, wanted)| *actual != *wanted)
    {
        return Err(Outcome::Failed(
            "BIND_ADDRESSES",
            format!("bound {local_addrs:?} instead of the fixed {binds:?}"),
        ));
    }
    state.local_addrs = local_addrs.clone();
    state.sockets = (0..local_addrs.len()).collect();
    emit(&json!({
        "event": "bound",
        "scenario_id": SCENARIO,
        "role": role.name(),
        "sockets": &state.sockets,
        "local_addrs": local_addrs.iter().map(SocketAddr::to_string).collect::<Vec<_>>(),
        "isolation": state.isolation.clone(),
    }))
    .map_err(|()| Outcome::Failed("BOUND_WRITE", "the bound line could not be written".into()))?;
    let mut measured = std::mem::take(&mut state.measured);
    let outcome = protocol(&mut node, role, state, &lines, &mut measured, started);
    // Every measured value survives a phase failure; nothing is inferred from the spawn.
    measured.tested |= node.stats.noise_started > 0;
    measured.session_count = Some(node.session_count());
    measured.session_epoch = measured.session_epoch.or_else(|| node.session_epoch(peer));
    measured.resources = Some(node.resources());
    measured.stats = Some(std::mem::take(&mut node.stats));
    measured.finish();
    state.measured = measured;
    outcome?;
    state
        .measured
        .verdict(role)
        .map_err(|(code, reason)| Outcome::Failed(code, reason))
}

fn protocol(
    node: &mut Node,
    role: Role,
    state: &mut State,
    lines: &Lines,
    measured: &mut Measured,
    started: Instant,
) -> Result<(), Outcome> {
    let peer = state.peer.ok_or(Outcome::Failed(
        "NO_PEER",
        "the peer identity is missing".into(),
    ))?;
    observe(node, role, started)?;
    let hints = read_hints(node, role, lines, started)?;
    // Two fixed addresses only: the peer's real public mapping and its fixed ULA. Neither is a
    // validated endpoint yet, and no Path is installed from them.
    node.add_peer(peer, vec![hints.peer_external_v4, role.peer_ula()])
        .map_err(|error| Outcome::Failed("PEER_ADD", format!("add_peer: {error:?}")))?;
    let mut stages = Stages::default();

    // Stage 1: IPv4 NeighborAuth. Only A starts it; B only answers.
    read_phase(Phase::Neighbor4, node, &mut stages, lines, started)?;
    if role == Role::A {
        node.begin_neighbor_on(peer, 0, hints.peer_external_v4, WALL, now_ms(started))
            .map_err(|error| {
                Outcome::Failed("NEIGHBOR4_START", format!("begin_neighbor_on: {error:?}"))
            })?;
        // A real Neighbor attempt has started, so this is no longer a pure setup failure.
        measured.tested = true;
    }
    let hop_v4 = await_hop(node, peer, started, None, "NEIGHBOR4_TIMEOUT")?;
    measured.hop_v4 = Some(hop_v4);
    emit(&json!({
        "event": "neighbor4",
        "scenario_id": SCENARIO,
        "role": role.name(),
        "hop_epoch": hex(&hop_v4),
    }))
    .map_err(|()| {
        Outcome::Failed(
            "NEIGHBOR4_WRITE",
            "the neighbor4 line could not be written".into(),
        )
    })?;

    // Stage 2: IPv6 NeighborAuth on the second socket, only after both sides saw the IPv4 hop.
    read_phase(Phase::Neighbor6, node, &mut stages, lines, started)?;
    if role == Role::A {
        node.begin_neighbor_on(peer, 1, role.peer_ula(), WALL, now_ms(started))
            .map_err(|error| {
                Outcome::Failed("NEIGHBOR6_START", format!("begin_neighbor_on: {error:?}"))
            })?;
    }
    // The current Hop epoch must have moved off the IPv4 value before any Path is installed.
    let hop = await_hop(node, peer, started, Some(hop_v4), "NEIGHBOR6_TIMEOUT")?;
    measured.hop_epoch = Some(hop);
    emit(&json!({
        "event": "neighbor6",
        "scenario_id": SCENARIO,
        "role": role.name(),
        "hop_epoch": hex(&hop),
        "previous_hop_epoch": hex(&hop_v4),
    }))
    .map_err(|()| {
        Outcome::Failed(
            "NEIGHBOR6_WRITE",
            "the neighbor6 line could not be written".into(),
        )
    })?;

    // Stage 3: the single end-to-end Session, then the two paths on the current Hop epoch.
    read_phase(Phase::Paths, node, &mut stages, lines, started)?;
    let transports = paths_stage(node, role, state, hop, measured, started)?;

    // Stage 4: real application data over the two actual transports.
    read_phase(Phase::Data, node, &mut stages, lines, started)?;
    match role {
        Role::A => drive(node, state, peer, &transports, measured, started)?,
        Role::B => echo(node, state, &transports, measured, started)?,
    }
    Ok(())
}

/// Four real same-socket STUN observations on the IPv4 socket; a mapping is a local fact, not
/// membership and not a validated endpoint.
fn observe(node: &mut Node, role: Role, started: Instant) -> Result<(), Outcome> {
    let servers = role.stun_servers();
    let now = now_ms(started);
    for server in &servers {
        node.begin_stun(0, *server, now).map_err(|error| {
            Outcome::Failed(
                "STUN_REQUEST",
                format!("begin_stun {server} on socket 0: {error:?}"),
            )
        })?;
    }
    let complete = wait(node, started, |node, now| {
        let observations = node.stun_observations(now);
        servers.iter().all(|server| {
            observations
                .iter()
                .any(|o| o.socket == 0 && o.server == *server)
        })
    })
    .map_err(|error| Outcome::Failed("STUN_POLL", error))?;
    let ours: Vec<StunObservation> = node
        .stun_observations(now_ms(started))
        .into_iter()
        .filter(|observation| observation.socket == 0 && servers.contains(&observation.server))
        .collect();
    if !complete || ours.len() != servers.len() {
        return Err(Outcome::Failed(
            "STUN_TIMEOUT",
            format!(
                "{} of {} same-socket STUN observations arrived before the deadline",
                ours.len(),
                servers.len()
            ),
        ));
    }
    // Completeness is the whole record: one socket, one local address and an unexpired mapping.
    if ours
        .iter()
        .any(|o| o.socket != 0 || o.expires_at <= o.observed_at)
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
    let our_external = ours[0].external_addr;
    emit(&json!({
        "event": "observed",
        "scenario_id": SCENARIO,
        "role": role.name(),
        "own_external_addr": our_external.to_string(),
        "observations": ours.iter().map(|o| json!({
            "socket": o.socket,
            "local_addr": o.local_addr.to_string(),
            "server": o.server.to_string(),
            "external_addr": o.external_addr.to_string(),
            "observed_at": o.observed_at,
            "expires_at": o.expires_at,
        })).collect::<Vec<_>>(),
    }))
    .map_err(|()| {
        Outcome::Failed(
            "OBSERVED_WRITE",
            "the observed line could not be written".into(),
        )
    })?;
    Ok(())
}

/// Waits for the single peer hint document while still polling the Node.
fn read_hints(
    node: &mut Node,
    role: Role,
    lines: &Lines,
    started: Instant,
) -> Result<Hints, Outcome> {
    loop {
        let now = pump(node, started).map_err(|error| Outcome::Failed("HINT_POLL", error))?;
        match lines.pending() {
            Some(Ok(line)) => {
                return hints(&line, role).map_err(|code| {
                    Outcome::Failed(code, "the peer hint document was rejected".into())
                });
            }
            Some(Err(code)) => {
                return Err(Outcome::Failed(
                    code,
                    "the peer hint document was not received".into(),
                ));
            }
            None => {}
        }
        if now >= DEADLINE_MS {
            return Err(Outcome::Failed(
                "HINT_TIMEOUT",
                "the peer hint document did not arrive before the deadline".into(),
            ));
        }
        std::thread::sleep(Duration::from_millis(STEP_MS));
    }
}

fn read_phase(
    phase: Phase,
    node: &mut Node,
    stages: &mut Stages,
    lines: &Lines,
    started: Instant,
) -> Result<(), Outcome> {
    loop {
        let now = pump(node, started).map_err(|error| Outcome::Failed("PHASE_POLL", error))?;
        match lines.pending() {
            Some(Ok(line)) => {
                let got = phase_document(&line).map_err(|code| {
                    Outcome::Failed(code, "the phase document was rejected".into())
                })?;
                if got != phase {
                    return Err(Outcome::Failed(
                        "PHASE_ORDER",
                        format!("expected phase {} but got {}", phase.name(), got.name()),
                    ));
                }
                stages
                    .accept(got)
                    .map_err(|code| Outcome::Failed(code, "the phase order was rejected".into()))?;
                return Ok(());
            }
            Some(Err(code)) => {
                return Err(Outcome::Failed(
                    code,
                    "the phase document was not received".into(),
                ));
            }
            None => {}
        }
        if now >= DEADLINE_MS {
            return Err(Outcome::Failed(
                "PHASE_TIMEOUT",
                format!("phase {} did not start before the deadline", phase.name()),
            ));
        }
        std::thread::sleep(Duration::from_millis(STEP_MS));
    }
}

/// Waits for the current Hop epoch of the peer, optionally requiring that it moved off `previous`.
fn await_hop(
    node: &mut Node,
    peer: NodeId,
    started: Instant,
    previous: Option<EpochId>,
    code: &'static str,
) -> Result<EpochId, Outcome> {
    let ready = wait(node, started, |node, _| {
        node.neighbor_epoch(peer)
            .is_some_and(|epoch| Some(epoch) != previous)
    })
    .map_err(|error| Outcome::Failed("NEIGHBOR_POLL", error))?;
    match (ready, node.neighbor_epoch(peer)) {
        (true, Some(epoch)) => Ok(epoch),
        _ => Err(Outcome::Failed(
            code,
            "the NeighborAuth hop did not complete before the deadline".into(),
        )),
    }
}

/// The single end-to-end Session and the two paths, installed only after both hops are READY.
fn paths_stage(
    node: &mut Node,
    role: Role,
    state: &State,
    hop: EpochId,
    measured: &mut Measured,
    started: Instant,
) -> Result<[ReadyTransport; 2], Outcome> {
    let peer = state.peer.ok_or(Outcome::Failed(
        "NO_PEER",
        "the peer identity is missing".into(),
    ))?;
    if role == Role::A {
        node.begin_session(peer, WALL, now_ms(started))
            .map_err(|error| {
                Outcome::Failed("SESSION_START", format!("begin_session: {error:?}"))
            })?;
        measured.tested = true;
    }
    let ready = wait(node, started, |node, _| node.session_epoch(peer).is_some())
        .map_err(|error| Outcome::Failed("SESSION_POLL", error))?;
    let epoch = match (ready, node.session_epoch(peer)) {
        (true, Some(epoch)) => epoch,
        _ => {
            return Err(Outcome::Failed(
                "SESSION_TIMEOUT",
                "the end-to-end Session did not become READY before the deadline".into(),
            ));
        }
    };
    measured.session_epoch = Some(epoch);
    let own = node.id();
    let mut paths: [PathId; 2] = [[0; 16]; 2];
    for path in &mut paths {
        *path = node
            .install(vec![own, peer], LEASE, WALL, now_ms(started))
            .map_err(|error| Outcome::Failed("PATH_INSTALL", format!("install: {error:?}")))?;
    }
    let active = wait(node, started, |node, now| {
        paths.iter().all(|path| node.is_active(*path, now))
    })
    .map_err(|error| Outcome::Failed("PATH_POLL", error))?;
    if !active {
        return Err(Outcome::Failed(
            "PATH_INACTIVE",
            "an installed path never became active before the deadline".into(),
        ));
    }
    let v4 = check_transport(node, state, paths[0], false, epoch, hop, started)?;
    let v6 = check_transport(node, state, paths[1], true, epoch, hop, started)?;
    // Two families really means two sockets, two labels and two endpoint pairs.
    if v4.socket == v6.socket
        || v4.label == v6.label
        || v4.label == 0
        || v6.label == 0
        || v4.local_addr == v6.local_addr
        || v4.remote_addr == v6.remote_addr
        || !kind_matches(v4.kind, false)
        || !kind_matches(v6.kind, true)
    {
        return Err(Outcome::Failed(
            "TRANSPORT_ALIASED",
            "the two ready transports are not distinct sockets, labels and endpoints".into(),
        ));
    }
    let transports = [v4, v6];
    measured.transports = Some(transports.iter().map(transport_json).collect());
    emit(&json!({
        "event": "paths_ready",
        "scenario_id": SCENARIO,
        "role": role.name(),
        "session_epoch": hex(&epoch),
        "session_count": node.session_count(),
        "hop_epoch": hex(&hop),
        "ready_transports": transports.iter().map(transport_json).collect::<Vec<_>>(),
    }))
    .map_err(|()| {
        Outcome::Failed(
            "PATHS_WRITE",
            "the paths_ready line could not be written".into(),
        )
    })?;
    Ok(transports)
}

/// One authoritative read-only transport view, checked against the current Session and Hop epoch.
fn check_transport(
    node: &Node,
    state: &State,
    path: PathId,
    is6: bool,
    epoch: EpochId,
    hop: EpochId,
    started: Instant,
) -> Result<ReadyTransport, Outcome> {
    let peer = state.peer.ok_or(Outcome::Failed(
        "NO_PEER",
        "the peer identity is missing".into(),
    ))?;
    if node.session_epoch(peer) != Some(epoch) || node.neighbor_epoch(peer) != Some(hop) {
        return Err(Outcome::Failed(
            "STALE_CURRENT_CONTEXT",
            "the current Session or Hop epoch changed".into(),
        ));
    }
    let now = now_ms(started);
    let transport = node.path_transport(path, is6, now).map_err(|error| {
        Outcome::Failed(
            "TRANSPORT_VIEW",
            format!("path_transport {path:?} ipv6={is6}: {error:?}"),
        )
    })?;
    view_check(&view_of(&transport), is6, epoch, hop, now)
        .map_err(|code| Outcome::Failed(code, "the ready transport view was rejected".into()))?;
    if transport.peer != peer || transport.path != path {
        return Err(Outcome::Failed(
            "TRANSPORT_PEER",
            "the ready transport view names another peer or path".into(),
        ));
    }
    match family_of(&state.local_addrs, transport.socket) {
        Some(family) if family == is6 => Ok(transport),
        Some(_) => Err(Outcome::Failed(
            "SOCKET_FAMILY_MISMATCH",
            "the actual socket family is not the requested one".into(),
        )),
        None => Err(Outcome::Failed(
            "NO_SUCH_SOCKET",
            format!(
                "the transport view names socket {} of {}",
                transport.socket,
                state.local_addrs.len()
            ),
        )),
    }
}

/// A's side of the application exchange: two known per-family requests, then the Manager's picks.
fn drive(
    node: &mut Node,
    state: &State,
    peer: NodeId,
    transports: &[ReadyTransport; 2],
    measured: &mut Measured,
    started: Instant,
) -> Result<(), Outcome> {
    let network = state.network.ok_or(Outcome::Failed(
        "NO_NETWORK",
        "the controlled NetworkId is missing".into(),
    ))?;
    let epoch = measured.session_epoch.ok_or(Outcome::Failed(
        "NO_SESSION_EPOCH",
        "the end-to-end Session epoch is missing".into(),
    ))?;
    let mut seq = 0u8;
    for (index, transport) in transports.iter().enumerate() {
        for _ in 0..KNOWN_PER_FAMILY {
            let inner = inner_packet(Role::A, seq, index == 1);
            request(node, state, transport, &inner, seq, measured, started)?;
            seq += 1;
        }
    }
    // The Manager only ever sees the two authoritative views and the real echo samples.
    let mut manager = Manager::new(network, NetScope::IsolatedLab)
        .map_err(|error| Outcome::Failed("MANAGER", format!("Manager::new: {error:?}")))?;
    for (index, transport) in transports.iter().enumerate() {
        let now = now_ms(started);
        let rtt_us = measured
            .rtts
            .iter()
            .filter(|sample| sample.0 == (index == 1))
            .map(|sample| sample.1)
            .min()
            .ok_or(Outcome::Failed(
                "NO_ECHO_SAMPLE",
                format!("no real echo sample exists for ipv6={}", index == 1),
            ))?;
        manager
            .ready(
                ReadyPath {
                    path: transport.path,
                    peer: transport.peer,
                    epoch: transport.epoch,
                    network,
                    // A local view selector only, never a Core transport or nonce.
                    transport: (transport.socket as u64) + 1,
                    kind: transport.kind,
                    next_hop: transport.next_hop,
                    validated_at: now,
                    expires_at: transport.expires_at,
                    rtt_us: Some(rtt_us),
                    // Every request of this family came back: the loss is measured, not assumed.
                    loss_ppm: Some(0),
                },
                now,
            )
            .map_err(|error| Outcome::Failed("MANAGER_READY", format!("ready: {error:?}")))?;
    }
    let mut selects = 0u64;
    let mut sticky = 0u64;
    let mut moves = 0u64;
    // The previous path of each of the two known flows: 0 is the IPv4 flow, 1 the IPv6 one.
    let mut last: [Option<PathId>; 2] = [None, None];
    for round in 0..SELECTED {
        let inner6 = round % 2 == 1;
        let selected = manager
            .select(
                peer,
                if inner6 { flow_v6() } else { flow_v4() },
                epoch,
                now_ms(started),
            )
            .map_err(|error| Outcome::Failed("MANAGER_SELECT", format!("select: {error:?}")))?;
        selects += 1;
        let flow = family_slot(inner6);
        match last[flow] {
            // A flow that keeps its path is the stickiness this stage exists to prove.
            Some(previous) if previous == selected.path => {
                if selected.reason != REASON_STICKY {
                    return Err(Outcome::Failed(
                        "STICKY_REASON",
                        format!("a kept flow reported {}", selected.reason),
                    ));
                }
                sticky += 1;
            }
            // A real quality move is allowed, but only with the quality reason.
            Some(_) => {
                if selected.reason != REASON_QUALITY {
                    return Err(Outcome::Failed(
                        "MOVE_REASON",
                        format!("a moved flow reported {}", selected.reason),
                    ));
                }
                moves += 1;
            }
            None => {}
        }
        last[flow] = Some(selected.path);
        let index = transports
            .iter()
            .position(|transport| transport.path == selected.path)
            .ok_or(Outcome::Failed(
                "SELECT_UNKNOWN_PATH",
                "the Manager selected a path this side never installed".into(),
            ))?;
        if !kind_matches(selected.kind, index == 1) {
            return Err(Outcome::Failed(
                "SELECT_TRANSPORT_KIND",
                "the selected transport kind is not the selected path's family".into(),
            ));
        }
        // The inner flow family is independent of the family that actually carries the frame.
        let inner = inner_packet(Role::A, seq, inner6);
        request(
            node,
            state,
            &transports[index],
            &inner,
            seq,
            measured,
            started,
        )?;
        seq += 1;
    }
    measured.manager_selects = Some(selects);
    measured.flow_sticky = Some(sticky);
    measured.flow_moves = Some(moves);
    Ok(())
}

/// B's side: every accepted request is echoed back over the same actual family.
fn echo(
    node: &mut Node,
    state: &State,
    transports: &[ReadyTransport; 2],
    measured: &mut Measured,
    started: Instant,
) -> Result<(), Outcome> {
    let mut failure: Option<(&'static str, String)> = None;
    let mut seen: BTreeSet<u8> = BTreeSet::new();
    let complete = wait(node, started, |node, _| {
        while let Some(received) = node.receive_ip() {
            if let Err((code, reason)) = echo_one(
                node, state, transports, &received, started, measured, &mut seen,
            ) {
                failure = Some((code, reason));
                return true;
            }
        }
        measured.received.unwrap_or(0) >= u64::from(REQUESTS)
    })
    .map_err(|error| Outcome::Failed("DATA_POLL", error))?;
    if let Some((code, reason)) = failure {
        return Err(Outcome::Failed(code, reason));
    }
    if !complete || measured.received.unwrap_or(0) != u64::from(REQUESTS) {
        return Err(Outcome::Failed(
            "DATA_TIMEOUT",
            format!(
                "received {} of {REQUESTS} requests before the deadline",
                measured.received.unwrap_or(0)
            ),
        ));
    }
    // Every delivery carried the current epoch; a mismatch returned above.
    if measured.epoch_stable.is_none() {
        measured.epoch_stable = Some(true);
    }
    Ok(())
}

fn echo_one(
    node: &mut Node,
    state: &State,
    transports: &[ReadyTransport; 2],
    received: &Received,
    started: Instant,
    measured: &mut Measured,
    seen: &mut BTreeSet<u8>,
) -> Result<(), (&'static str, String)> {
    let epoch = measured.session_epoch.ok_or((
        "NO_SESSION_EPOCH",
        "the end-to-end Session epoch is missing".to_string(),
    ))?;
    if received.epoch != epoch {
        measured.epoch_stable = Some(false);
        return Err((
            "EPOCH_UNSTABLE",
            "a delivery carried a different end-to-end epoch".to_string(),
        ));
    }
    let (inner6, role, seq) = parse_inner(&received.packet).ok_or((
        "INNER_PACKET",
        "a delivery did not carry a valid synthetic inner packet".to_string(),
    ))?;
    if role != Role::A {
        return Err((
            "INNER_ROLE",
            "the peer's inner packet is not labelled with its role".to_string(),
        ));
    }
    // Byte-exact: the request must be exactly the packet this role expects for that sequence.
    if inner_packet(Role::A, seq, inner6) != received.packet {
        return Err((
            "INNER_BYTES",
            format!("inner sequence {seq} does not match its expected bytes"),
        ));
    }
    if !seen.insert(seq) {
        return Err((
            "SEQUENCE_DUPLICATE",
            format!("inner sequence {seq} arrived twice"),
        ));
    }
    let family = family_of(&state.local_addrs, received.socket).ok_or((
        "NO_SUCH_SOCKET",
        format!("delivery on socket {}", received.socket),
    ))?;
    let transport = &transports[family_slot(family)];
    if received.peer != transport.peer {
        return Err((
            "PEER_MISMATCH",
            "a delivery came from a foreign peer".to_string(),
        ));
    }
    // Re-read the authoritative view: the echo must leave on the current Hop and Session epoch.
    let now = now_ms(started);
    let hop = node.neighbor_epoch(transport.peer).ok_or((
        "NO_HOP_EPOCH",
        "the current Hop epoch disappeared".to_string(),
    ))?;
    let current = match check_transport(node, state, transport.path, family, epoch, hop, started) {
        Ok(current) => current,
        Err(Outcome::Failed(code, reason)) | Err(Outcome::Blocked(code, reason)) => {
            return Err((code, reason));
        }
    };
    if current.label != transport.label || current.socket != transport.socket {
        return Err((
            "TRANSPORT_CHANGED",
            format!(
                "the ready transport moved to label {} socket {} before the echo",
                current.label, current.socket
            ),
        ));
    }
    // The echo is the peer's request bytes over the same actual family as it arrived on.
    let wire = node
        .send_ip(transport.path, &received.packet, TTL, Some(family), now)
        .map_err(|error| ("DATA_SEND", format!("send_ip echo seq {seq}: {error:?}")))?;
    let counter = wire_counter(&wire)?;
    let (label, _) = wire_header(&wire)?;
    if label != transport.label {
        return Err((
            "LABEL_MISMATCH",
            format!(
                "the wire label {label} is not the ready transport label {}",
                transport.label
            ),
        ));
    }
    bump(&mut measured.received);
    bump_family(&mut measured.received_by_family, family_slot(family));
    bump(&mut measured.payload_verified);
    bump(&mut measured.sent);
    bump_family(&mut measured.sent_by_family, family_slot(family));
    measured.counters.push(counter);
    if inner6 != family {
        measured.inner_mismatch = measured.inner_mismatch.saturating_add(1);
    }
    Ok(())
}

/// One request and its bounded wait for the matching echo; the sample is a local `Instant`.
fn request(
    node: &mut Node,
    state: &State,
    transport: &ReadyTransport,
    inner: &[u8],
    seq: u8,
    measured: &mut Measured,
    started: Instant,
) -> Result<(), Outcome> {
    let peer = state.peer.ok_or(Outcome::Failed(
        "NO_PEER",
        "the peer identity is missing".into(),
    ))?;
    let epoch = measured.session_epoch.ok_or(Outcome::Failed(
        "NO_SESSION_EPOCH",
        "the end-to-end Session epoch is missing".into(),
    ))?;
    let now = now_ms(started);
    let is6 = transport.kind == TransportKind::Udp6;
    let current = node
        .path_transport(transport.path, is6, now)
        .map_err(|error| Outcome::Failed("TRANSPORT_VIEW", format!("path_transport: {error:?}")))?;
    let hop = node.neighbor_epoch(peer).ok_or(Outcome::Failed(
        "NO_HOP_EPOCH",
        "the current Hop epoch is missing".into(),
    ))?;
    view_check(&view_of(&current), is6, epoch, hop, now)
        .map_err(|code| Outcome::Failed(code, "the ready transport view went stale".into()))?;
    if !node.is_active(transport.path, now) {
        return Err(Outcome::Failed(
            "PATH_INACTIVE",
            format!("path for sequence {seq} is no longer active"),
        ));
    }
    if current.label != transport.label
        || current.socket != transport.socket
        || current.local_addr != transport.local_addr
        || current.remote_addr != transport.remote_addr
    {
        return Err(Outcome::Failed(
            "TRANSPORT_CHANGED",
            format!("the ready transport label/socket/endpoints changed before sequence {seq}"),
        ));
    }
    let sent_at = Instant::now();
    let wire = node
        .send_ip(transport.path, inner, TTL, Some(is6), now)
        .map_err(|error| Outcome::Failed("DATA_SEND", format!("send_ip seq {seq}: {error:?}")))?;
    let counter = wire_counter(&wire).map_err(|(code, reason)| Outcome::Failed(code, reason))?;
    let (wire_label, _) =
        wire_header(&wire).map_err(|(code, reason)| Outcome::Failed(code, reason))?;
    if wire_label != transport.label {
        return Err(Outcome::Failed(
            "LABEL_MISMATCH",
            format!(
                "the wire label {wire_label} is not the ready transport label {}",
                transport.label
            ),
        ));
    }
    let index = family_slot(is6);
    bump(&mut measured.sent);
    bump_family(&mut measured.sent_by_family, index);
    measured.counters.push(counter);
    let (inner6, _, _) = parse_inner(inner).ok_or(Outcome::Failed(
        "INNER_PACKET",
        "the synthetic request packet is malformed".into(),
    ))?;

    let mut echoes: Vec<Received> = Vec::new();
    let complete = wait(node, started, |node, _| {
        while let Some(received) = node.receive_ip() {
            echoes.push(received);
        }
        echoes.iter().any(|received| received.packet == inner)
    })
    .map_err(|error| Outcome::Failed("DATA_POLL", error))?;
    if !complete {
        return Err(Outcome::Failed(
            "DATA_ECHO_TIMEOUT",
            format!("no echo for inner sequence {seq} arrived before the deadline"),
        ));
    }
    let elapsed = sent_at.elapsed();
    let mut matched = false;
    for received in &echoes {
        if received.peer != peer {
            return Err(Outcome::Failed(
                "PEER_MISMATCH",
                "an echo came from a foreign peer".into(),
            ));
        }
        if received.epoch != epoch {
            measured.epoch_stable = Some(false);
            return Err(Outcome::Failed(
                "EPOCH_UNSTABLE",
                "an echo carried a different end-to-end epoch".into(),
            ));
        }
        if received.packet != inner {
            return Err(Outcome::Failed(
                "ECHO_UNEXPECTED",
                format!("an echo for another sequence arrived while {seq} was outstanding"),
            ));
        }
        if matched {
            return Err(Outcome::Failed(
                "ECHO_DUPLICATE",
                format!("inner sequence {seq} was echoed twice"),
            ));
        }
        let family = family_of(&state.local_addrs, received.socket).ok_or(Outcome::Failed(
            "NO_SUCH_SOCKET",
            format!("an echo arrived on socket {}", received.socket),
        ))?;
        if family != is6 {
            return Err(Outcome::Failed(
                "ECHO_FAMILY",
                "an echo arrived on a different actual socket family than the request used".into(),
            ));
        }
        matched = true;
        bump(&mut measured.received);
        bump_family(&mut measured.received_by_family, family_slot(family));
        bump(&mut measured.payload_verified);
    }
    if inner6 != is6 {
        // The inner family and the actual carrying family are separate facts; both are recorded.
        measured.inner_mismatch = measured.inner_mismatch.saturating_add(1);
    }
    if measured.epoch_stable.is_none() {
        measured.epoch_stable = Some(true);
    }
    let us = u32::try_from(elapsed.as_micros()).unwrap_or(u32::MAX);
    measured.rtts.push((is6, us));
    Ok(())
}

/// The frozen read-only view checks that keep a stale or unlabelled transport out of a send.
fn view_check(
    view: &View,
    want: bool,
    epoch: EpochId,
    hop: EpochId,
    now: u64,
) -> Result<(), &'static str> {
    if view.epoch != epoch {
        return Err("STALE_SESSION_EPOCH");
    }
    if view.hop_epoch != hop {
        return Err("STALE_HOP_EPOCH");
    }
    if view.label == 0 {
        return Err("NO_LABEL");
    }
    if view.generation == 0 {
        return Err("NO_GENERATION");
    }
    if !kind_matches(view.kind, want) {
        return Err("TRANSPORT_FAMILY");
    }
    if view.expires_at <= now {
        return Err("TRANSPORT_EXPIRED");
    }
    if view.socket > 1 {
        return Err("NO_SUCH_SOCKET");
    }
    Ok(())
}

fn view_of(transport: &ReadyTransport) -> View {
    View {
        epoch: transport.epoch,
        hop_epoch: transport.hop_epoch,
        generation: transport.generation,
        label: transport.label,
        socket: transport.socket,
        kind: transport.kind,
        expires_at: transport.expires_at,
    }
}

fn kind_matches(kind: TransportKind, ipv6: bool) -> bool {
    matches!(
        (kind, ipv6),
        (TransportKind::Udp4, false) | (TransportKind::Udp6, true)
    )
}

/// The actual family of an actual socket index, never inferred from an inner header.
fn family_of(local_addrs: &[SocketAddr], socket: usize) -> Option<bool> {
    local_addrs.get(socket).map(SocketAddr::is_ipv6)
}

/// The two fixed sockets of this cell: slot 0 is IPv4, slot 1 is IPv6.
fn family_slot(ipv6: bool) -> usize {
    usize::from(ipv6 as u8)
}

fn wire_header(wire: &[u8]) -> Result<(u16, u64), (&'static str, String)> {
    let header = DataHeader::decode(wire)
        .map_err(|error| ("DATA_HEADER", format!("DataHeader::decode: {error:?}")))?;
    Ok((header.label, header.counter))
}

fn wire_counter(wire: &[u8]) -> Result<u64, (&'static str, String)> {
    wire_header(wire).map(|(_, counter)| counter)
}

fn bump(slot: &mut Option<u64>) {
    *slot = Some(slot.unwrap_or(0) + 1);
}

fn bump_family(slot: &mut Option<[u64; 2]>, index: usize) {
    let mut counts = slot.unwrap_or([0; 2]);
    counts[index] += 1;
    *slot = Some(counts);
}

/// Everything the result line may report; every field keeps the value that was measured.
#[derive(Default)]
struct Measured {
    tested: bool,
    hop_v4: Option<EpochId>,
    hop_epoch: Option<EpochId>,
    session_epoch: Option<EpochId>,
    session_count: Option<usize>,
    transports: Option<Vec<Value>>,
    sent: Option<u64>,
    received: Option<u64>,
    payload_verified: Option<u64>,
    counters: Vec<u64>,
    counter_contiguous: Option<bool>,
    epoch_stable: Option<bool>,
    sent_by_family: Option<[u64; 2]>,
    received_by_family: Option<[u64; 2]>,
    /// Local `Instant` samples of a real request and its real echo, tagged by actual family.
    rtts: Vec<(bool, u32)>,
    manager_selects: Option<u64>,
    flow_sticky: Option<u64>,
    /// Legitimate quality moves: at most one per known flow, never a silent re-pick.
    flow_moves: Option<u64>,
    /// Deliveries whose inner family differed from the carrying family: a recorded fact.
    inner_mismatch: u64,
    stats: Option<Stats>,
    resources: Option<Resources>,
}
impl Measured {
    /// Derived values are computed once from what was really recorded, never defaulted.
    fn finish(&mut self) {
        self.counter_contiguous = if self.counters.is_empty() {
            None
        } else {
            Some(counter_shape(&self.counters, usize::from(REQUESTS)))
        };
    }

    fn unique_counters(&self) -> Option<usize> {
        (!self.counters.is_empty()).then(|| self.counters.iter().collect::<BTreeSet<_>>().len())
    }

    /// One place decides what a PASS claims, so no reporting shortcut can substitute for a fact.
    fn verdict(&self, role: Role) -> Result<(), (&'static str, String)> {
        require(
            self.tested,
            "NOT_TESTED",
            "no real protocol attempt was recorded",
        )?;
        require(
            self.session_epoch.is_some(),
            "NO_SESSION_EPOCH",
            "the end-to-end Session epoch is missing",
        )?;
        let hop = self.hop_epoch.ok_or((
            "NO_HOP_EPOCH",
            "the current Hop epoch is missing".to_string(),
        ))?;
        require(
            self.hop_v4.is_some_and(|v4| v4 != hop),
            "HOP_EPOCH_ALIASED",
            "the two NeighborAuth hops must not report the same current epoch",
        )?;
        require(
            self.session_count == Some(1),
            "SESSION_COUNT",
            "exactly one end-to-end Session is required",
        )?;
        require(
            self.transports
                .as_ref()
                .is_some_and(|views| views.len() == 2),
            "NO_TRANSPORTS",
            "both family transport views must be measured",
        )?;
        require(
            self.counter_contiguous == Some(true),
            "COUNTER_INVALID",
            "the sent Counters were not 24 unique, contiguous values starting at 0",
        )?;
        let sent = self.sent.unwrap_or(0);
        let received = self.received.unwrap_or(0);
        require(
            sent == u64::from(REQUESTS)
                && received == u64::from(REQUESTS)
                && self.payload_verified == Some(u64::from(REQUESTS)),
            "DATA_COUNT",
            "the measured counts are not 24 frames per direction with 24 verified payloads",
        )?;
        let sent_families = self.sent_by_family.unwrap_or([0; 2]);
        let received_families = self.received_by_family.unwrap_or([0; 2]);
        require(
            sent_families
                .iter()
                .chain(received_families.iter())
                .all(|count| *count >= u64::from(KNOWN_PER_FAMILY)),
            "FAMILY_COVERAGE",
            "each actual family must carry at least four independent successes",
        )?;
        require(
            self.epoch_stable == Some(true),
            "EPOCH_UNSTABLE",
            "a delivery did not carry the stable end-to-end epoch",
        )?;
        match role {
            Role::A => {
                require(
                    self.rtts.len() == usize::from(REQUESTS)
                        && self.rtts.iter().filter(|sample| !sample.0).count()
                            >= usize::from(KNOWN_PER_FAMILY)
                        && self.rtts.iter().filter(|sample| sample.0).count()
                            >= usize::from(KNOWN_PER_FAMILY),
                    "NO_ECHO_SAMPLE",
                    "the app echo samples are missing or not per family",
                )?;
                require(
                    self.manager_selects == Some(u64::from(SELECTED)),
                    "MANAGER_SELECT_COUNT",
                    "the Manager did not select exactly sixteen times",
                )?;
                let sticky = self.flow_sticky.unwrap_or(0);
                let moves = self.flow_moves.unwrap_or(u64::MAX);
                require(
                    moves <= 2 && sticky.saturating_add(moves) == u64::from(SELECTED) - 2,
                    "FLOW_NOT_STICKY",
                    "the two known flows did not keep their chosen transports",
                )?;
            }
            Role::B => require(
                self.manager_selects.is_none() && self.rtts.is_empty(),
                "RESPONDER_SELECTED",
                "only A selects transports and samples echo latency",
            )?,
        }
        require(
            !bee_node::CONTROLLED_PUBLIC_RELAY_TEST_ALLOWED && !bee_node::PUBLIC_DEPLOYMENT_ALLOWED,
            "PUBLIC_GATE",
            "both public gates must stay closed",
        )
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

/// 24 sent Counters must be exactly 0..23 once each.
fn counter_shape(counters: &[u64], expected: usize) -> bool {
    if counters.len() != expected {
        return false;
    }
    let mut sorted = counters.to_vec();
    sorted.sort_unstable();
    sorted.iter().copied().eq(0..expected as u64)
}

#[derive(Default)]
struct State {
    role: Option<Role>,
    self_id: Option<NodeId>,
    peer: Option<NodeId>,
    network: Option<NetworkId>,
    isolation: Option<Value>,
    sockets: Vec<usize>,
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
        json!({
            "event": "result",
            "scenario_id": SCENARIO,
            "role": self.role.map(Role::name),
            "status": verdict.name(),
            "error_code": code,
            "reason": reason,
            "node_id": self.self_id.map(|id| hex(&id)),
            "peer_node_id": self.peer.map(|id| hex(&id)),
            "sockets": &self.sockets,
            "local_addrs": self.local_addrs.iter().map(SocketAddr::to_string).collect::<Vec<_>>(),
            "isolation": self.isolation.clone(),
            "session_epoch": measured.session_epoch.map(|epoch| hex(&epoch)),
            "session_count": measured.session_count,
            "hop_epoch": measured.hop_epoch.map(|epoch| hex(&epoch)),
            "ready_transports": measured.transports.clone(),
            "sent": measured.sent,
            "received": measured.received,
            "payload_verified": measured.payload_verified,
            "unique_sent_counters": measured.unique_counters(),
            "counter_contiguous": measured.counter_contiguous,
            "epoch_stable": measured.epoch_stable,
            "received_by_family": measured.received_by_family.map(
                |counts| json!({"ipv4": counts[0], "ipv6": counts[1]})
            ),
            "sent_by_family": measured.sent_by_family.map(
                |counts| json!({"ipv4": counts[0], "ipv6": counts[1]})
            ),
            "app_echo_rtt_us": {
                "source": "local_instant_app_echo",
                "samples": measured.rtts.iter()
                    .map(|sample| json!({"ipv6": sample.0, "us": sample.1}))
                    .collect::<Vec<_>>(),
            },
            "manager_select_count": measured.manager_selects,
            "flow_sticky_count": measured.flow_sticky,
            "flow_move_count": measured.flow_moves,
            "inner_family_mismatch_count": measured.inner_mismatch,
            "stats": measured.stats.as_ref().map(stats_json),
            "resources": measured.resources.as_ref().map(resources_json),
            "elapsed_ms": elapsed_ms,
            "mode": "HOP_AUTH",
            "mesh_protocol_tested": measured.tested,
            "scope": "dual_nat_dual_active",
            "clock": "monotonic_ms_since_process_start",
            "controlled_public_relay_test_allowed": bee_node::CONTROLLED_PUBLIC_RELAY_TEST_ALLOWED,
            "public_deployment_allowed": bee_node::PUBLIC_DEPLOYMENT_ALLOWED,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Config {
    peer: [u8; 32],
    network: NetworkId,
}
/// The whole first stdin contract: exactly the peer's public bootstrap key and the cell NetworkId.
fn config(line: &str, own_public: [u8; 32]) -> Result<Config, &'static str> {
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
    if peer == own_public {
        return Err("CONFIG_SELF_PEER");
    }
    let network = object["network_id_hex"]
        .as_str()
        .and_then(unhex)
        .ok_or("CONFIG_NETWORK_ID")?;
    Ok(Config { peer, network })
}

#[derive(Debug, PartialEq, Eq)]
struct Hints {
    peer_external_v4: SocketAddr,
}
/// The second stdin contract: exactly one string, the peer's observed public IPv4 mapping. It must
/// be the other endpoint's fixed controlled public IP with a real (NAT-assigned) port.
fn hints(line: &str, role: Role) -> Result<Hints, &'static str> {
    let value: Value = serde_json::from_str(line).map_err(|_| "HINTS_NOT_JSON")?;
    let object = value.as_object().ok_or("HINTS_NOT_OBJECT")?;
    if object.len() != 1 || !object.contains_key("peer_external_v4") {
        return Err("HINTS_KEYS");
    }
    let text = object["peer_external_v4"]
        .as_str()
        .ok_or("HINTS_PEER_ADDRESS")?;
    let address: SocketAddr = text.parse().map_err(|_| "HINTS_PEER_ADDRESS")?;
    let IpAddr::V4(v4) = address.ip() else {
        return Err("HINTS_NOT_IPV4");
    };
    if address.port() == 0 {
        return Err("HINTS_ZERO_PORT");
    }
    if v4 != role.peer_public() {
        return Err("HINTS_NOT_PEER_PUBLIC");
    }
    Ok(Hints {
        peer_external_v4: address,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Neighbor4,
    Neighbor6,
    Paths,
    Data,
}
impl Phase {
    fn name(self) -> &'static str {
        match self {
            Self::Neighbor4 => "neighbor4",
            Self::Neighbor6 => "neighbor6",
            Self::Paths => "paths",
            Self::Data => "data",
        }
    }
    fn parse(text: &str) -> Option<Self> {
        match text {
            "neighbor4" => Some(Self::Neighbor4),
            "neighbor6" => Some(Self::Neighbor6),
            "paths" => Some(Self::Paths),
            "data" => Some(Self::Data),
            _ => None,
        }
    }
}

/// The four phases happen once each, in this order; a repeat or a skip is refused.
#[derive(Default)]
struct Stages {
    next: usize,
}
impl Stages {
    fn accept(&mut self, phase: Phase) -> Result<(), &'static str> {
        let order = [
            Phase::Neighbor4,
            Phase::Neighbor6,
            Phase::Paths,
            Phase::Data,
        ];
        if order.get(self.next) != Some(&phase) {
            return Err("PHASE_ORDER");
        }
        self.next += 1;
        Ok(())
    }
}

/// A phase document is exactly `{"phase":"<name>"}`.
fn phase_document(line: &str) -> Result<Phase, &'static str> {
    let value: Value = serde_json::from_str(line).map_err(|_| "PHASE_NOT_JSON")?;
    let object = value.as_object().ok_or("PHASE_NOT_OBJECT")?;
    if object.len() != 1 {
        return Err("PHASE_KEYS");
    }
    object["phase"]
        .as_str()
        .and_then(Phase::parse)
        .ok_or("PHASE_NAME")
}

/// Bounded stdin lines read by one separate thread, so a stdin that stays open can never keep the
/// process alive and the reader thread is never joined.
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

/// One newline-terminated document, bounded to `MAX_INPUT + 1` bytes before it is allocated past
/// that. A shorter read means EOF, which the caller reports as an absent document.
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

fn transport_json(transport: &ReadyTransport) -> Value {
    json!({
        "path": hex(&transport.path),
        "peer": hex(&transport.peer),
        "epoch": hex(&transport.epoch),
        "next_hop": hex(&transport.next_hop),
        "hop_epoch": hex(&transport.hop_epoch),
        "generation": transport.generation,
        "label": transport.label,
        "socket": transport.socket,
        "kind": format!("{:?}", transport.kind),
        "local_addr": transport.local_addr.to_string(),
        "remote_addr": transport.remote_addr.to_string(),
        "expires_at": transport.expires_at,
    })
}

fn flow_v4() -> FlowKey {
    FlowKey {
        source: IpAddr::V4(Ipv4Addr::new(10, 250, 0, 1)),
        destination: IpAddr::V4(Ipv4Addr::new(10, 250, 0, 2)),
        source_port: 0,
        destination_port: 0,
        protocol: INNER_PROTOCOL,
    }
}

fn flow_v6() -> FlowKey {
    FlowKey {
        source: IpAddr::V6(Ipv6Addr::new(0xfd00, 0x250, 0, 0, 0, 0, 0, 1)),
        destination: IpAddr::V6(Ipv6Addr::new(0xfd00, 0x250, 0, 0, 0, 0, 0, 2)),
        source_port: 0,
        destination_port: 0,
        protocol: INNER_PROTOCOL,
    }
}

/// One fixed, complete and checksummed inner packet per (role, sequence, family). Both sides share
/// only the shape and the role/sequence marker, so a receiver can compare the bytes it gets.
fn inner_packet(role: Role, seq: u8, ipv6: bool) -> Vec<u8> {
    let mut payload = Vec::with_capacity(INNER_MARKER.len() + 2);
    payload.extend_from_slice(INNER_MARKER);
    payload.push(role.byte());
    payload.push(seq);
    if ipv6 {
        let (source, destination) = if role == Role::A {
            (
                Ipv6Addr::new(0xfd00, 0x250, 0, 0, 0, 0, 0, 1),
                Ipv6Addr::new(0xfd00, 0x250, 0, 0, 0, 0, 0, 2),
            )
        } else {
            (
                Ipv6Addr::new(0xfd00, 0x250, 0, 0, 0, 0, 0, 2),
                Ipv6Addr::new(0xfd00, 0x250, 0, 0, 0, 0, 0, 1),
            )
        };
        let mut packet = vec![0u8; IPV6_HEADER];
        packet[0] = 0x60;
        let length = u16::try_from(payload.len()).expect("inner payload fits");
        packet[4..6].copy_from_slice(&length.to_be_bytes());
        packet[6] = INNER_PROTOCOL;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&source.octets());
        packet[24..40].copy_from_slice(&destination.octets());
        packet.extend(payload);
        packet
    } else {
        let (source, destination) = if role == Role::A {
            ([10, 250, 0, 1], [10, 250, 0, 2])
        } else {
            ([10, 250, 0, 2], [10, 250, 0, 1])
        };
        let mut header = [0u8; IPV4_HEADER];
        header[0] = 0x45;
        let length = u16::try_from(IPV4_HEADER + payload.len()).expect("inner packet fits");
        header[2..4].copy_from_slice(&length.to_be_bytes());
        header[8] = 64;
        header[9] = INNER_PROTOCOL;
        header[12..16].copy_from_slice(&source);
        header[16..20].copy_from_slice(&destination);
        checksum(&mut header);
        let mut packet = header.to_vec();
        packet.extend(payload);
        packet
    }
}

/// RFC 791 header checksum: the words of the finished header sum to 0xffff.
fn checksum(header: &mut [u8; IPV4_HEADER]) {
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

/// The inner version, the sender role and the inner sequence of a synthetic packet.
fn parse_inner(packet: &[u8]) -> Option<(bool, Role, u8)> {
    let version = packet.first()? >> 4;
    let (ipv6, header, length) = match version {
        4 => (
            false,
            IPV4_HEADER,
            usize::from(u16::from_be_bytes([*packet.get(2)?, *packet.get(3)?])),
        ),
        6 => (
            true,
            IPV6_HEADER,
            usize::from(u16::from_be_bytes([*packet.get(4)?, *packet.get(5)?])),
        ),
        _ => return None,
    };
    if packet.len() < header {
        return None;
    }
    let total = if ipv6 { length + IPV6_HEADER } else { length };
    if total != packet.len() {
        return None;
    }
    let rest = packet.get(header..)?;
    if rest.len() != INNER_MARKER.len() + 2 || !rest.starts_with(INNER_MARKER) {
        return None;
    }
    let role = match rest[INNER_MARKER.len()] {
        0 => Role::A,
        1 => Role::B,
        _ => return None,
    };
    Some((ipv6, role, rest[INNER_MARKER.len() + 1]))
}

/// The frozen read-only transport view, kept as a local value so its checks stay pure.
#[derive(Clone, Copy)]
struct View {
    epoch: EpochId,
    hop_epoch: EpochId,
    generation: u32,
    label: u16,
    socket: usize,
    kind: TransportKind,
    expires_at: u64,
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

    fn line_with(peer: &str, network: &str) -> String {
        format!(r#"{{"peer_public_key_hex":"{peer}","network_id_hex":"{network}"}}"#)
    }

    #[test]
    fn config_requires_exactly_the_peer_key_and_network_id() {
        let own = [0x11u8; 32];
        let parsed = config(&line_with(&"aa".repeat(32), &"ab".repeat(32)), own).expect("valid");
        assert_eq!(parsed.peer, [0xaa; 32]);
        assert_eq!(parsed.network, [0xab; 32]);
        // Extra or missing fields are refused, never tolerated.
        assert_eq!(
            config(
                &format!(
                    r#"{{"peer_public_key_hex":"{}","network_id_hex":"{}","extra":1}}"#,
                    "aa".repeat(32),
                    "ab".repeat(32)
                ),
                own
            ),
            Err("CONFIG_KEYS")
        );
        assert_eq!(
            config(
                &format!(r#"{{"peer_public_key_hex":"{}"}}"#, "aa".repeat(32)),
                own
            ),
            Err("CONFIG_KEYS")
        );
        // A peer key must be 64 lowercase hex characters and not this process's own key.
        assert_eq!(
            config(&line_with(&"A".repeat(64), &"ab".repeat(32)), own),
            Err("CONFIG_PEER_KEY")
        );
        assert_eq!(
            config(&line_with(&"aa".repeat(31), &"ab".repeat(32)), own),
            Err("CONFIG_PEER_KEY")
        );
        assert_eq!(
            config(&line_with(&"11".repeat(32), &"ab".repeat(32)), own),
            Err("CONFIG_SELF_PEER")
        );
        assert_eq!(
            config(&line_with(&"aa".repeat(32), &"AB".repeat(32)), own),
            Err("CONFIG_NETWORK_ID")
        );
        assert_eq!(config("not json", own), Err("CONFIG_NOT_JSON"));
        assert_eq!(config("[]", own), Err("CONFIG_NOT_OBJECT"));
    }

    #[test]
    fn hints_require_one_peer_public_mapping_for_this_role() {
        // A always expects B's fixed public IP, B expects A's; only the NAT port varies.
        assert_eq!(
            hints(r#"{"peer_external_v4":"192.168.170.3:40100"}"#, Role::A)
                .expect("valid hint")
                .peer_external_v4,
            "192.168.170.3:40100".parse::<SocketAddr>().unwrap()
        );
        assert!(hints(r#"{"peer_external_v4":"192.168.170.2:40100"}"#, Role::B).is_ok());
        for (bad, code) in [
            (
                r#"{"peer_external_v4":"192.168.170.3:40100","x":1}"#,
                "HINTS_KEYS",
            ),
            (r#"{}"#, "HINTS_KEYS"),
            (r#"{"peer_external_v4":1}"#, "HINTS_PEER_ADDRESS"),
            (
                r#"{"peer_external_v4":"192.168.170.3"}"#,
                "HINTS_PEER_ADDRESS",
            ),
            (
                r#"{"peer_external_v4":"[fd00::1]:40100"}"#,
                "HINTS_NOT_IPV4",
            ),
            (
                r#"{"peer_external_v4":"192.168.170.3:0"}"#,
                "HINTS_ZERO_PORT",
            ),
            (
                r#"{"peer_external_v4":"192.168.170.2:40100"}"#,
                "HINTS_NOT_PEER_PUBLIC",
            ),
            (
                r#"{"peer_external_v4":"10.78.0.2:40100"}"#,
                "HINTS_NOT_PEER_PUBLIC",
            ),
            (
                r#"{"peer_external_v4":"192.168.171.3:40100"}"#,
                "HINTS_NOT_PEER_PUBLIC",
            ),
            (
                r#"{"peer_external_v4":"8.8.8.8:40100"}"#,
                "HINTS_NOT_PEER_PUBLIC",
            ),
        ] {
            assert_eq!(hints(bad, Role::A), Err(code), "for {bad}");
        }
        // A's own mapping is not B's, so it can never be adopted as the peer.
        assert_eq!(
            hints(r#"{"peer_external_v4":"192.168.170.2:40100"}"#, Role::A),
            Err("HINTS_NOT_PEER_PUBLIC")
        );
    }

    #[test]
    fn each_role_owns_its_fixed_addresses_and_stun_servers() {
        assert_eq!(
            Role::A.binds(),
            vec![
                "10.77.0.2:47777".parse::<SocketAddr>().unwrap(),
                "[fd77::2]:47777".parse::<SocketAddr>().unwrap(),
            ]
        );
        assert_eq!(
            Role::B.binds(),
            vec![
                "10.78.0.2:47777".parse::<SocketAddr>().unwrap(),
                "[fd78::2]:47777".parse::<SocketAddr>().unwrap(),
            ]
        );
        // The peer ULA is the other role's fixed IPv6 address, never this one's.
        assert_eq!(Role::A.peer_ula(), "[fd78::2]:47777".parse().unwrap());
        assert_eq!(Role::B.peer_ula(), "[fd77::2]:47777".parse().unwrap());
        assert_ne!(Role::A.peer_ula(), Role::A.binds()[1]);
        assert_eq!(Role::A.peer_public().to_string(), "192.168.170.3");
        assert_eq!(Role::B.peer_public().to_string(), "192.168.170.2");
        // Four distinct same-NAT STUN servers per role, on the two fixed ports.
        for role in [Role::A, Role::B] {
            let servers = role.stun_servers();
            assert_eq!(servers.len(), 4);
            assert_eq!(servers.iter().collect::<BTreeSet<_>>().len(), 4);
            assert!(servers.iter().all(|server| {
                server.ip().to_string().starts_with("192.168.170.")
                    && [3478, 3479].contains(&server.port())
            }));
        }
        assert_eq!(
            Role::A.stun_servers()[0],
            "192.168.170.10:3478".parse().unwrap()
        );
        assert_eq!(
            Role::B.stun_servers()[3],
            "192.168.170.13:3479".parse().unwrap()
        );
    }

    #[test]
    fn phase_documents_and_phase_order_are_fixed() {
        assert_eq!(
            phase_document(r#"{"phase":"neighbor4"}"#),
            Ok(Phase::Neighbor4)
        );
        assert_eq!(phase_document(r#"{"phase":"data"}"#), Ok(Phase::Data));
        for bad in [
            r#"{"phase":"neighbor4","x":1}"#,
            r#"{"phase":"neighbour4"}"#,
            r#"{"phase":null}"#,
            r#"[]"#,
            r#"{"phase":4}"#,
        ] {
            assert!(phase_document(bad).is_err(), "accepted {bad}");
        }
        let mut stages = Stages::default();
        assert_eq!(stages.accept(Phase::Neighbor6), Err("PHASE_ORDER"));
        assert!(stages.accept(Phase::Neighbor4).is_ok());
        assert_eq!(stages.accept(Phase::Neighbor4), Err("PHASE_ORDER"));
        assert!(stages.accept(Phase::Neighbor6).is_ok());
        assert_eq!(stages.accept(Phase::Data), Err("PHASE_ORDER"));
        assert!(stages.accept(Phase::Paths).is_ok());
        assert!(stages.accept(Phase::Data).is_ok());
        assert_eq!(stages.accept(Phase::Data), Err("PHASE_ORDER"));
    }

    #[test]
    fn inner_packets_are_well_formed_and_carry_role_and_sequence() {
        for ipv6 in [false, true] {
            for role in [Role::A, Role::B] {
                for seq in [0u8, 1, 23] {
                    let packet = inner_packet(role, seq, ipv6);
                    assert_eq!(parse_inner(&packet), Some((ipv6, role, seq)));
                    assert_eq!(packet[0] >> 4, if ipv6 { 6 } else { 4 });
                }
            }
        }
        // The IPv4 header is checksummed and its total length covers the whole packet.
        let packet = inner_packet(Role::A, 7, false);
        let header: [u8; IPV4_HEADER] = packet[..IPV4_HEADER].try_into().unwrap();
        let sum: u32 = header
            .as_chunks::<2>()
            .0
            .iter()
            .map(|word| u16::from_be_bytes([word[0], word[1]]) as u32)
            .sum();
        assert_eq!(sum, 0xffff);
        assert_eq!(
            usize::from(u16::from_be_bytes([packet[2], packet[3]])),
            packet.len()
        );
        // The IPv6 payload length excludes its fixed header.
        let packet6 = inner_packet(Role::B, 23, true);
        assert_eq!(
            usize::from(u16::from_be_bytes([packet6[4], packet6[5]])),
            packet6.len() - IPV6_HEADER
        );
        // Truncated, mis-framed and foreign payloads are refused.
        assert_eq!(parse_inner(&[]), None);
        assert_eq!(parse_inner(&packet[..IPV4_HEADER]), None);
        let mut truncated = packet.clone();
        truncated.truncate(packet.len() - 1);
        assert_eq!(parse_inner(&truncated), None);
        let mut wrong = packet.clone();
        wrong[IPV4_HEADER..IPV4_HEADER + INNER_MARKER.len()].fill(b'x');
        assert_eq!(parse_inner(&wrong), None);
        let mut role = packet.clone();
        role[IPV4_HEADER + INNER_MARKER.len()] = 9;
        assert_eq!(parse_inner(&role), None);
    }

    #[test]
    fn counter_shape_requires_twenty_four_unique_values_from_zero() {
        let good: Vec<u64> = (0..u64::from(REQUESTS)).collect();
        assert!(counter_shape(&good, usize::from(REQUESTS)));
        let mut reversed = good.clone();
        reversed.reverse();
        assert!(counter_shape(&reversed, usize::from(REQUESTS)));
        let mut duplicate = good.clone();
        duplicate[3] = 2;
        assert!(!counter_shape(&duplicate, usize::from(REQUESTS)));
        let mut gap = good.clone();
        gap[23] = 24;
        assert!(!counter_shape(&gap, usize::from(REQUESTS)));
        assert!(!counter_shape(&good, 23));
        assert!(!counter_shape(&[], usize::from(REQUESTS)));
    }

    #[test]
    fn stale_hop_and_session_views_are_refused_before_sending() {
        let epoch = [3u8; 16];
        let hop = [4u8; 16];
        let view = View {
            epoch,
            hop_epoch: hop,
            generation: 1,
            label: 7,
            socket: 0,
            kind: TransportKind::Udp4,
            expires_at: 1_000,
        };
        assert_eq!(view_check(&view, false, epoch, hop, 0), Ok(()));
        // The second NeighborAuth retires the old Hop epoch: the old path view is never used.
        assert_eq!(
            view_check(&view, false, epoch, [9u8; 16], 0),
            Err("STALE_HOP_EPOCH")
        );
        assert_eq!(
            view_check(&view, false, [9u8; 16], hop, 0),
            Err("STALE_SESSION_EPOCH")
        );
        assert_eq!(
            view_check(&View { label: 0, ..view }, false, epoch, hop, 0),
            Err("NO_LABEL")
        );
        assert_eq!(
            view_check(&view, true, epoch, hop, 0),
            Err("TRANSPORT_FAMILY")
        );
        assert_eq!(
            view_check(
                &View {
                    kind: TransportKind::Udp6,
                    ..view
                },
                false,
                epoch,
                hop,
                0
            ),
            Err("TRANSPORT_FAMILY")
        );
        assert_eq!(
            view_check(&view, false, epoch, hop, 1_000),
            Err("TRANSPORT_EXPIRED")
        );
        assert_eq!(
            view_check(
                &View {
                    generation: 0,
                    ..view
                },
                false,
                epoch,
                hop,
                0
            ),
            Err("NO_GENERATION")
        );
    }

    #[test]
    fn selector_flow_keys_describe_the_actual_inner_protocol_and_addresses() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let packet4 = inner_packet(Role::A, 0, false);
        let flow4 = flow_v4();
        assert_eq!(flow4.protocol, packet4[9]);
        assert_eq!((flow4.source_port, flow4.destination_port), (0, 0));
        assert_eq!(
            flow4.source,
            IpAddr::V4(Ipv4Addr::from(
                <[u8; 4]>::try_from(&packet4[12..16]).unwrap()
            ))
        );
        assert_eq!(
            flow4.destination,
            IpAddr::V4(Ipv4Addr::from(
                <[u8; 4]>::try_from(&packet4[16..20]).unwrap()
            ))
        );
        let packet6 = inner_packet(Role::A, 0, true);
        let flow6 = flow_v6();
        assert_eq!(flow6.protocol, packet6[6]);
        assert_eq!((flow6.source_port, flow6.destination_port), (0, 0));
        assert_eq!(
            flow6.source,
            IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet6[8..24]).unwrap()
            ))
        );
        assert_eq!(
            flow6.destination,
            IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet6[24..40]).unwrap()
            ))
        );
    }

    #[test]
    fn a_family_is_read_from_the_actual_socket_not_the_inner_header() {
        let addrs = vec![
            "10.77.0.2:47777".parse::<SocketAddr>().unwrap(),
            "[fd77::2]:47777".parse::<SocketAddr>().unwrap(),
        ];
        assert_eq!(family_of(&addrs, 0), Some(false));
        assert_eq!(family_of(&addrs, 1), Some(true));
        assert_eq!(family_of(&addrs, 2), None);
    }

    #[test]
    fn a_run_without_measurements_is_not_a_pass() {
        assert_eq!(
            Measured::default().verdict(Role::A),
            Err((
                "NOT_TESTED",
                "no real protocol attempt was recorded".to_string()
            ))
        );
        // A pass needs a real Session, two distinct hops and the measured counters.
        let mut measured = Measured {
            tested: true,
            ..Measured::default()
        };
        assert_eq!(
            measured.verdict(Role::B).map_err(|(code, _)| code),
            Err("NO_SESSION_EPOCH")
        );
        measured.session_epoch = Some([3; 16]);
        assert_eq!(
            measured.verdict(Role::B).map_err(|(code, _)| code),
            Err("NO_HOP_EPOCH")
        );
        measured.hop_epoch = Some([4; 16]);
        assert_eq!(
            measured.verdict(Role::B).map_err(|(code, _)| code),
            Err("HOP_EPOCH_ALIASED")
        );
        // A stale IPv4 hop equal to the current one cannot stand in for two real hops.
        measured.hop_v4 = Some([4; 16]);
        assert_eq!(
            measured.verdict(Role::B).map_err(|(code, _)| code),
            Err("HOP_EPOCH_ALIASED")
        );
        measured.hop_v4 = Some([5; 16]);
        assert_eq!(
            measured.verdict(Role::B).map_err(|(code, _)| code),
            Err("SESSION_COUNT")
        );
        measured.session_count = Some(1);
        assert_eq!(
            measured.verdict(Role::B).map_err(|(code, _)| code),
            Err("NO_TRANSPORTS")
        );
        measured.transports = Some(vec![json!({}), json!({})]);
        assert_eq!(
            measured.verdict(Role::B).map_err(|(code, _)| code),
            Err("COUNTER_INVALID")
        );
        // A Straw sample alone cannot make a run pass without the per-family data counts.
        measured.counters = (0..u64::from(REQUESTS)).collect();
        measured.finish();
        assert_eq!(
            measured.verdict(Role::B).map_err(|(code, _)| code),
            Err("DATA_COUNT")
        );
        measured.sent = Some(u64::from(REQUESTS));
        measured.received = Some(u64::from(REQUESTS));
        measured.payload_verified = Some(u64::from(REQUESTS));
        // Only one family carrying everything is not dual-active.
        measured.sent_by_family = Some([u64::from(REQUESTS), 0]);
        measured.received_by_family = Some([u64::from(REQUESTS), 0]);
        measured.epoch_stable = Some(true);
        assert_eq!(
            measured.verdict(Role::B).map_err(|(code, _)| code),
            Err("FAMILY_COVERAGE")
        );
        measured.sent_by_family = Some([12, 12]);
        measured.received_by_family = Some([12, 12]);
        assert_eq!(measured.verdict(Role::B), Ok(()));
        // A's pass additionally needs real per-family echo samples and sixteen selections.
        assert_eq!(
            measured.verdict(Role::A).map_err(|(code, _)| code),
            Err("NO_ECHO_SAMPLE")
        );
        measured.rtts = (0..u64::from(REQUESTS))
            .map(|seq| (seq % 2 == 1, 1_000))
            .collect();
        assert_eq!(
            measured.verdict(Role::A).map_err(|(code, _)| code),
            Err("MANAGER_SELECT_COUNT")
        );
        measured.manager_selects = Some(u64::from(SELECTED));
        assert_eq!(
            measured.verdict(Role::A).map_err(|(code, _)| code),
            Err("FLOW_NOT_STICKY")
        );
        // Two flows that keep their paths on the remaining fourteen picks are sticky.
        measured.flow_sticky = Some(u64::from(SELECTED) - 2);
        measured.flow_moves = Some(0);
        assert_eq!(measured.verdict(Role::A), Ok(()));
    }

    #[test]
    fn counters_are_only_validated_once_they_were_recorded() {
        let mut measured = Measured {
            tested: true,
            session_epoch: Some([3; 16]),
            hop_epoch: Some([4; 16]),
            hop_v4: Some([5; 16]),
            session_count: Some(1),
            transports: Some(vec![json!({}), json!({})]),
            sent: Some(u64::from(REQUESTS)),
            received: Some(u64::from(REQUESTS)),
            payload_verified: Some(u64::from(REQUESTS)),
            sent_by_family: Some([12, 12]),
            received_by_family: Some([12, 12]),
            epoch_stable: Some(true),
            counters: (0..u64::from(REQUESTS)).collect(),
            ..Measured::default()
        };
        measured.finish();
        assert_eq!(measured.counter_contiguous, Some(true));
        assert_eq!(measured.unique_counters(), Some(usize::from(REQUESTS)));
        assert_eq!(measured.verdict(Role::B), Ok(()));
        // A missing recorded Counter refuses the run instead of passing on a template value.
        measured.counters.pop();
        measured.finish();
        assert_eq!(measured.counter_contiguous, Some(false));
        assert_eq!(
            measured.verdict(Role::B).map_err(|(code, _)| code),
            Err("COUNTER_INVALID")
        );
        // A responder that selected transports or sampled latency is not a responder.
        let mut responder = Measured {
            tested: true,
            session_epoch: Some([3; 16]),
            hop_epoch: Some([4; 16]),
            hop_v4: Some([5; 16]),
            session_count: Some(1),
            transports: Some(vec![json!({}), json!({})]),
            sent: Some(u64::from(REQUESTS)),
            received: Some(u64::from(REQUESTS)),
            payload_verified: Some(u64::from(REQUESTS)),
            sent_by_family: Some([12, 12]),
            received_by_family: Some([12, 12]),
            epoch_stable: Some(true),
            counters: (0..u64::from(REQUESTS)).collect(),
            manager_selects: Some(u64::from(SELECTED)),
            ..Measured::default()
        };
        responder.finish();
        assert_eq!(
            responder.verdict(Role::B).map_err(|(code, _)| code),
            Err("RESPONDER_SELECTED")
        );
    }
}
