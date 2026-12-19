//! Connectivity matrix for the ordinary lab profile over real kernel namespaces.
//!
//! Every Node is a real `bind_member` Node bound inside an owned netns, the NAT hops are real
//! kernel rules and the outside witness is a real Node. Nothing here is a public-network claim:
//! the CGNAT-like case is two stateful kernel NAT hops, the DHT case is a private testnet reached
//! through a second egress, and the IPv6 case is an on-link ULA. Every case is `#[ignore]` and
//! stays refused without the owner proof of [`guard`], so the module adds no production API.
//!
//! One process owns every netns: it enters the router/carrier/witness namespace only to create the
//! sockets that must live there, then restores its own client namespace before any further test
//! logic runs. Each entered fd is proven to belong to this run's user namespace first, so a caller
//! supplied path can never select a foreign namespace.
use super::{guard, read_identity, require};
use crate::{
    Limits, Node,
    connectivity::{
        DiscoverySeeds,
        dht::{self, DhtBackend, verify_announce},
        discovery::{Config as DiscoveryConfig, TestAnnounceOutcome},
        mapping::{
            Reachability, injected_discovery_watch,
            tests::{announced, bump_mapping_metrics},
        },
        test_fixtures::member_ticket,
    },
    enrollment::Config,
    experiment::{WALL, ipv4, ipv6, path, pump, session},
    stream,
    telemetry::Counter,
};
use bee_core::{
    EpochId, Error, NodeId, Result,
    identity::{Identity, Trust, network_id},
    membership::Ticket,
    transport::TransportKind,
};
use mainline::Testnet;
use portmapper::GatewayBinding;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    future::Future,
    io::Write,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            process::ExitStatusExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command},
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

/// Client LAN; the only default gateway of the client namespace.
const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
/// Router1's LAN address, and this namespace's only default gateway.
///
/// The refused-mapping case binds its mapping to this real default gateway while starting no daemon
/// in `router1`: the kernel binding stays valid, the request is really sent, and nothing ever answers
/// on the mapping port — a timeout, never a binding error.
const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
/// Router1 WAN-inner, the address the mapping answer must carry in the double-NAT case.
const WAN1: Ipv4Addr = Ipv4Addr::new(172, 31, 252, 2);
const WITNESS: Ipv4Addr = Ipv4Addr::new(172, 31, 254, 2);
/// Second carrier egress and the private DHT router behind it.
const WAN2: Ipv4Addr = Ipv4Addr::new(172, 31, 255, 1);
const DHT_WITNESS: Ipv4Addr = Ipv4Addr::new(172, 31, 255, 2);
/// On-link ULA of the IPv6 case; no namespace gets an IPv6 default route.
const ULA_A: Ipv6Addr = Ipv6Addr::new(0xfd42, 0x77, 0, 0, 0, 0, 0, 1);
const ULA_B: Ipv6Addr = Ipv6Addr::new(0xfd42, 0x77, 0, 0, 0, 0, 0, 3);
/// Unbound client-LAN address so the only rendezvous never answers.
const RENDEZVOUS: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 3);

const PORT_A: u16 = 47881;
const PORT_R: u16 = 47891;
const PORT_B: u16 = 47882;
const PORT_W: u16 = 47883;
const PORT_RENDEZVOUS: u16 = 47884;
/// Unauthorized peer and admitted member of the SEC-01 ingress case.
const PORT_UNAUTHORIZED: u16 = 47885;
const PORT_MEMBER: u16 = 47886;
const OBSERVATION_WAIT: Duration = Duration::from_secs(12);
const DISCOVERY_WAIT: Duration = Duration::from_secs(15);

fn addr(ip: Ipv4Addr, port: u16) -> SocketAddr {
    SocketAddr::from(SocketAddrV4::new(ip, port))
}

fn addr6(ip: Ipv6Addr, port: u16) -> SocketAddr {
    SocketAddr::from((ip, port))
}

fn emit(value: Value) {
    println!("NETWORK_JSON {value}");
}

fn inode_of(path: &str) -> Result<u64> {
    Ok(fs::metadata(path)?.ino())
}

/// `setns` is per-thread, so "which namespace am I in" is always asked of *this* thread.
///
/// `/proc/self` resolves to the thread-group leader, and libtest runs a test body on a worker
/// thread, so a `/proc/self/ns/net` question keeps naming the leader's namespace after an `enter`.
/// A foreign child is still addressed through its own `/proc/<pid>/ns/...` path.
const THREAD_NETNS: &str = "/proc/thread-self/ns/net";
const THREAD_USERNS: &str = "/proc/thread-self/ns/user";

/// One namespace is the router/carrier/witness of this run only when its fd is a different owned
/// namespace: the caller's expected inode is data, the kernel owner of the fd is the proof.
fn ns_decision(client: u64, candidate: u64, owner: u64, userns: u64) -> Result<()> {
    require(candidate != client, "NETWORK_NS_ALIAS")?;
    require(owner == userns, "NETWORK_NS_OWNER")
}

/// Index of the socket whose family matches the requested transport, if this bind list has one.
fn family_index(locals: &[bool], ipv6: bool) -> Result<usize> {
    locals
        .iter()
        .position(|socket| *socket == ipv6)
        .ok_or(Error::Invalid("NO_SOCKET_FAMILY"))
}

fn families(addresses: &[SocketAddr]) -> Vec<bool> {
    addresses.iter().map(SocketAddr::is_ipv6).collect()
}

/// Readiness of the double-NAT relay: each of the two hops publishes an epoch in both directions.
///
/// The case polls until this holds, so a hop that never authenticates still fails with
/// `NETWORK_HOP_NOT_READY` instead of passing on a partial set.
fn hops_ready(epochs: [Option<EpochId>; 4]) -> bool {
    epochs.iter().all(Option::is_some)
}

/// Which of the four hop directions still has no epoch, plus what the Nodes really counted.
///
/// `require` carries a fixed code only, so a stalled wait prints this record instead of naming a
/// guessed cause: the missing direction is the fact, and a counter this API does not expose is
/// reported as `NOT_EXPOSED` rather than as zero.
fn hop_diagnostics(epochs: [Option<EpochId>; 4], nodes: &[Node]) -> Value {
    let directions = ["a_to_r", "b_to_r", "r_to_a", "r_to_b"];
    let ready = directions
        .into_iter()
        .zip(epochs)
        .map(|(direction, epoch)| (direction.to_string(), json!(epoch.is_some())))
        .collect::<serde_json::Map<String, Value>>();
    let roles = ["a", "relay", "b", "witness"];
    json!({
        "directions": ready,
        "nodes": nodes
            .iter()
            .zip(roles)
            .map(|(node, role)| json!({
                "node": role,
                "diagnose": node.diagnose(),
                "handshakes": node.session_engine.handshakes.len(),
                "neighbors": node.transports.neighbors.len(),
                "hop_keys": node.session_engine.hop_keys.len(),
                "sent_data": node.stats.sent_data,
                "wire_sent_data": node.stats.wire_sent_data,
                "forwarded": node.stats.forwarded,
                "delivered": node.stats.delivered,
                "retries": node.stats.retries,
                "control_errors": node.stats.control_errors,
                "last_drop": node.stats.last_drop,
                "drop_reasons": node.stats.drop_reasons,
                "signature_failures": "NOT_EXPOSED",
            }))
            .collect::<Vec<_>>(),
    })
}

/// What the bound Node really holds for one peer, plus the refusal it recorded itself.
///
/// Every field is a real Node field; the case is an ingress security claim, so an absent counter is
/// printed as `NOT_EXPOSED` instead of being read as a zero that would look like a pass.
fn ingress_diagnostics(node: &Node, peer: NodeId) -> Value {
    json!({
        "neighbor_epoch": node.neighbor_epoch(peer).is_some(),
        "session_epoch": node.session_epoch(peer).is_some(),
        "neighbor": node.transports.neighbors.contains_key(&peer),
        "route": node.path_runtime.routes.contains_key(&peer),
        "hop_keys": node.session_engine.hop_keys.keys().filter(|key| key.0 == peer).count(),
        "sessions": node.session_engine.sessions.keys().filter(|key| key.0 == peer).count(),
        "handshakes": node.session_engine.handshakes.values().filter(|h| h.peer == peer).count(),
        "paths": node.path_runtime.paths.path_count(),
        "dropped": node.stats.dropped,
        "last_drop": node.stats.last_drop,
        "drop_reasons": node.stats.drop_reasons,
        "control_errors": node.stats.control_errors,
        "cookie_retries_sent": node.stats.cookie_retries_sent,
        "cookies_validated": node.stats.cookies_validated,
        "unverified_input_bytes": node.stats.unverified_input_bytes,
        "signature_failures": "NOT_EXPOSED",
    })
}

struct Ns {
    file: File,
    inode: u64,
}

/// The client namespace of this run plus the owned witness namespace its peers must live in.
///
/// The router and carrier namespaces are pure kernel NAT forwarding, so this process never enters
/// them: no test socket may be created there.
struct Owned {
    client: File,
    client_inode: u64,
    witness: Ns,
}

/// Restores the client namespace on every exit path, including an early `?` or a panic.
struct Entered<'a> {
    owned: &'a Owned,
}

impl Drop for Entered<'_> {
    fn drop(&mut self) {
        // SAFETY: our own client netns fd; a failed restore is reported by `confirmed`.
        unsafe { libc::setns(self.owned.client.as_raw_fd(), libc::CLONE_NEWNET) };
    }
}

impl Owned {
    fn new() -> Result<Self> {
        let client_inode = inode_of(THREAD_NETNS)?;
        let userns = inode_of(THREAD_USERNS)?;
        // The client namespace is the one this thread was started in.
        let client = File::open(THREAD_NETNS)?;
        Ok(Self {
            client,
            client_inode,
            witness: Ns::open("BEE_NETWORK_NS_WITNESS", client_inode, userns)?,
        })
    }

    fn enter(&self, ns: &Ns) -> Result<Entered<'_>> {
        // SAFETY: a live owned netns fd and the matching namespace type are passed.
        require(
            unsafe { libc::setns(ns.file.as_raw_fd(), libc::CLONE_NEWNET) } == 0,
            "NETWORK_SETNS_FAILED",
        )?;
        // The proof reads the current thread's own path and compares it with the namespace fd's
        // inode: `setns` moved only this thread, never the whole thread group.
        require(inode_of(THREAD_NETNS)? == ns.inode, "NETWORK_NS_ENTER")?;
        Ok(Entered { owned: self })
    }

    fn confirmed(&self) -> Result<()> {
        require(
            inode_of(THREAD_NETNS)? == self.client_inode,
            "NETWORK_NS_RESTORE",
        )
    }
}

impl Ns {
    fn open(key: &str, client: u64, userns: u64) -> Result<Self> {
        let path =
            PathBuf::from(std::env::var(key).map_err(|_| Error::Invalid("NETWORK_NS_PATH"))?);
        let file = File::open(&path)?;
        let inode = file.metadata()?.ino();
        // SAFETY: NS_GET_USERNS takes a live netns fd, no pointer, and returns a new owned fd.
        let owner = unsafe { libc::ioctl(file.as_raw_fd(), 0xb701 as libc::c_ulong) };
        require(owner >= 0, "NETWORK_NS_OWNER")?;
        // SAFETY: the successful ioctl returned a fresh descriptor owned exactly once here.
        let owner = File::from(unsafe { OwnedFd::from_raw_fd(owner) });
        ns_decision(client, inode, owner.metadata()?.ino(), userns)?;
        Ok(Self { file, inode })
    }
}

/// One real member Node of this Root, bound to its own addresses inside its own namespace.
fn member_at(
    input: &Path,
    scratch: &super::super::Scratch,
    root: &Identity,
    name: &str,
    addresses: &[SocketAddr],
) -> Result<(Node, Ticket)> {
    let identity = read_identity(input, name)?;
    let ticket = member_ticket(
        network_id(&root.public()),
        identity.public(),
        root,
        WALL,
        WALL + 60,
    )?;
    let node = Node::bind_member(
        identity,
        Config {
            ticket: ticket.clone(),
            authorities: vec![root.public()],
            sequence_file: scratch.0.join(name),
            management: bee_local_config::management_store::Config {
                state_file: scratch.0.join(format!("{name}.management")),
                governance_public: root.public(),
                epoch: 1,
                realm: [1; 16].try_into().unwrap(),
                initialize: true,
            },
        },
        addresses,
        Limits::default(),
        WALL,
        0,
    )?;
    Ok((node, ticket))
}

/// What the DHT case's refusal really proved; the three states are exclusive.
///
/// `dht::announce` reports one refusal code for a learned-but-different WAN and for an unknown WAN,
/// so a refusal alone never proves a mismatch. Only `DHT_WAN_MISMATCH` is this case's fact, an
/// unknown WAN keeps every measured field in its own non-passing status, and anything else fails.
const REFUSAL_PROVEN_CAUSE_MISMATCH: &str = "REFUSAL_PROVEN_CAUSE_MISMATCH";
const REFUSAL_PROVEN_CAUSE_UNPROVEN: &str = "REFUSAL_PROVEN_CAUSE_UNPROVEN";
const REFUSAL_CAUSE_NOT_PROVEN: &str = "REFUSAL_CAUSE_NOT_PROVEN";
/// A record status of its own, so the unproven cause is never counted as a pass or a plain failure.
const REFUSAL_CAUSE_UNPROVEN_STATUS: &str = "RECORDED_REFUSAL_CAUSE_UNPROVEN";

/// The record is emitted for a failed case too, with the counters it never observed left null.
///
/// A case may reach an honest negative verdict while still holding every measured field: it is then
/// `FAILED` and keeps its evidence, so a missing observation is never rounded up to a pass. The DHT
/// case has one further honest outcome: its refusal happened, only its cause stayed unproven.
fn case_record(case: &str, outcome: &Result<Value>) -> Value {
    let denied = outcome
        .as_ref()
        .ok()
        .is_some_and(|evidence| evidence.get("verdict") == Some(&Value::Bool(false)));
    let recorded = outcome.is_ok() && !denied;
    let cause = outcome
        .as_ref()
        .ok()
        .and_then(|evidence| evidence.get("refusal_cause"))
        .and_then(Value::as_str);
    let unproven = !recorded && cause == Some(REFUSAL_PROVEN_CAUSE_UNPROVEN);
    let error = match outcome {
        Ok(evidence) if recorded => Value::Null,
        Ok(evidence) => evidence
            .get("verdict_error")
            .cloned()
            .unwrap_or_else(|| json!("NETWORK_CASE_VERDICT_NOT_RECORDED")),
        Err(error) => json!(error.to_string()),
    };
    json!({
        "case": case,
        "status": if recorded {
            "RECORDED"
        } else if unproven {
            REFUSAL_CAUSE_UNPROVEN_STATUS
        } else {
            "FAILED"
        },
        "error": error,
        "evidence": match outcome {
            Ok(evidence) => evidence.clone(),
            Err(_) => Value::Null,
        },
        // Kernel counters belong to the runner's own netns proof; this process never guesses them.
        "kernel_counters": null,
        "kernel_counters_status": "NOT_OBSERVED",
        "wire_capture": null,
        "public_network_tested": false,
    })
}

fn run_case(case: &str, body: impl FnOnce() -> Result<Value>) -> Result<()> {
    let outcome = body();
    let record = case_record(case, &outcome);
    let recorded = record["status"] == "RECORDED";
    emit(record);
    // A printed negative verdict is not a passing test: the case fails after its evidence is out.
    if recorded {
        Ok(())
    } else {
        Err(Error::Invalid("NETWORK_CASE_NOT_RECORDED"))
    }
}

/// Simulated Node time of one wait: the real time it spent, added to the clock it entered with.
///
/// `pump` hands `now` straight to `Node::poll` and adds no increment of its own, so a wait that kept
/// passing a constant zero would leave every retransmit, half-open and maintenance period due
/// forever. Anchoring on the clock the wait started with keeps successive waits monotonic.
fn advance(base: u64, start: Instant) -> u64 {
    base + start.elapsed().as_millis() as u64
}

fn wait_observation(
    nodes: &mut [Node],
    runtime: &tokio::runtime::Runtime,
    now: &mut u64,
) -> Result<()> {
    let start = Instant::now();
    let base = *now;
    let deadline = start + OBSERVATION_WAIT;
    while Instant::now() < deadline {
        runtime.block_on(async { tokio::time::sleep(Duration::from_millis(10)).await });
        *now = advance(base, start);
        pump(nodes, *now)?;
        if nodes[0].port_mapping_observation().is_some() {
            return Ok(());
        }
    }
    Err(Error::Invalid("NETWORK_MAPPING_NO_OBSERVATION"))
}

fn wait_batch(nodes: &mut [Node], previous: u64, now: &mut u64) -> Result<()> {
    let start = Instant::now();
    let base = *now;
    let deadline = start + DISCOVERY_WAIT;
    while Instant::now() < deadline {
        *now = advance(base, start);
        pump(nodes, *now)?;
        if nodes[0]
            .discovery
            .as_ref()
            .and_then(|discovery| discovery.test_batches())
            .is_some_and(|sequence| sequence > previous)
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Err(Error::Invalid("NETWORK_DISCOVERY_NO_BATCH"))
}

/// Only the correlated worker return can prove a refusal.
const WORKER_ATTEMPT_REFUSED: &str = "ATTEMPTED_AND_REFUSED";
const WORKER_ATTEMPT_FAILED: &str = "FAILED";

fn before_deadline<T>(now: Instant, deadline: Instant, value: Option<T>) -> Option<T> {
    if now < deadline { value } else { None }
}

fn tracked_cycle_ready(
    now: Instant,
    deadline: Instant,
    outcome: Option<&TestAnnounceOutcome>,
    previous: u64,
    sequence: Option<u64>,
) -> bool {
    now < deadline
        && matches!(outcome, Some(TestAnnounceOutcome::Refused(_)))
        && sequence.is_some_and(|sequence| sequence > previous)
}

fn worker_attempt(outcome: Option<&TestAnnounceOutcome>) -> (&'static str, &str) {
    match outcome {
        Some(TestAnnounceOutcome::Refused(code)) => (WORKER_ATTEMPT_REFUSED, code),
        Some(TestAnnounceOutcome::Succeeded) => (WORKER_ATTEMPT_FAILED, "SUCCEEDED"),
        Some(TestAnnounceOutcome::Failed(error)) => (WORKER_ATTEMPT_FAILED, error),
        Some(TestAnnounceOutcome::NotAttempted) => (WORKER_ATTEMPT_FAILED, "NOT_ATTEMPTED"),
        Some(TestAnnounceOutcome::Stale) => (WORKER_ATTEMPT_FAILED, "STALE"),
        Some(TestAnnounceOutcome::WorkerStopped) => (WORKER_ATTEMPT_FAILED, "WORKER_STOPPED"),
        None => (WORKER_ATTEMPT_FAILED, "TIMEOUT_OR_NOT_REQUESTED"),
    }
}

/// Codes the worker publishes when the rendezvous answered nothing at all.
///
/// `EMPTY` is a completed query that found no peer, `FAILED` is a query the DHT itself ended with
/// an error. The SDK reports both for a router that never answers and for one that answers without
/// a peer, so neither code proves the cause. Every other exit (open, secret, cancel, busy) is a
/// different failure and may never be counted as this case's pass.
const RENDEZVOUS_UNAVAILABLE_CODES: [&str; 2] =
    ["DISCOVERY_LOOKUP_EMPTY", "DISCOVERY_LOOKUP_FAILED"];

/// A JOIN that failed explicitly: one no-result discovery code, no peer state on either end and no
/// mapping tuple. Silence alone is a timeout rather than a failure, and a code next to a live
/// artifact is a connection, so neither of them can satisfy this.
fn join_failed_without_any_path(
    code: Option<&str>,
    artifacts: &[(&str, usize)],
    mapped: bool,
) -> bool {
    code.is_some_and(|code| RENDEZVOUS_UNAVAILABLE_CODES.contains(&code))
        && artifacts.iter().all(|(_, count)| *count == 0)
        && !mapped
}

/// Facts of the discovery sub-item, read from the live Node before any teardown removes them.
///
/// A failed case keeps the same fields as a passing one: the mapping answer, whether the host ever
/// captured an announcement approval, what the worker looked up and which discovery codes the Node
/// already recorded in its own stats.
fn discovery_diagnostics(node: &Node) -> Value {
    let observation = node.port_mapping_observation();
    let external = observation
        .as_ref()
        .map(|observation| observation.external.to_string());
    let reachability_unknown = observation
        .as_ref()
        .is_some_and(|observation| observation.reachable == Reachability::Unknown);
    let mapping = json!({"external": external, "reachability_unknown": reachability_unknown});
    let drops = node
        .stats
        .drop_reasons
        .iter()
        .filter(|(code, _)| code.starts_with("DISCOVERY_") || code.starts_with("DHT_"))
        .map(|(code, count)| (code.to_string(), json!(count)))
        .collect::<serde_json::Map<String, Value>>();
    let Some(discovery) = node.discovery.as_ref() else {
        return json!({
            "enabled": false,
            "mapping": mapping,
            "control_errors": node.stats.control_errors,
            "discovery_drops": drops,
        });
    };
    let (approved, queued, clock, lookup, announce, wan, batch) = discovery.test_status();
    let observed = batch.map(|(generation, sequence, hints, attempted)| {
        json!([generation, sequence, hints, attempted])
    });
    // The same batch also lands in the Node's own stats, so both real exits are read, not inferred.
    let reported = announce == Some("DISCOVERY_ANNOUNCE_FAILED")
        || node
            .stats
            .drop_reasons
            .contains_key("DISCOVERY_ANNOUNCE_FAILED");
    json!({
        "enabled": true,
        "mapping": mapping,
        "approval_captured": approved,
        "approval_queued": queued,
        "worker_clock_known": clock,
        "lookup_error": lookup,
        "announce_error": announce,
        "announce_refusal_reported": reported,
        "worker_attempt": WORKER_ATTEMPT_FAILED,
        "worker_attempt_reason": "CYCLE_OUTCOME_NOT_CORRELATED",
        "worker_wan_observed": wan.ok(),
        "observed_batch": observed,
        "control_errors": node.stats.control_errors,
        "last_drop": node.stats.last_drop,
        "discovery_drops": drops,
    })
}

/// Dummy identities of this run, written once before any case process starts.
#[test]
#[ignore = "requires the owned network matrix runner"]
fn owned_network_owner() -> Result<()> {
    let input = guard()?;
    for name in ["a", "b", "relay", "witness"] {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(input.join(name))?;
        Identity::generate()?.write_private(&mut file)?;
    }
    // Written last, so a failed identity write never leaves a usable authority behind.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(input.join("root"))?;
    Identity::generate()?.write_private(&mut file)?;
    emit(json!({"case": "owner", "status": "RECORDED", "identities": 5}));
    Ok(())
}

#[test]
#[ignore = "requires owned four-namespace double NAT fixture"]
fn owned_double_nat_witness_challenge_fails_while_relay_data_continues() -> Result<()> {
    let input = guard()?;
    let owned = Owned::new()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let scratch = super::super::Scratch::new()?;
    let root = read_identity(&input, "root")?;
    run_case("double-nat", || {
        // The client node lives in this process's own namespace.
        let (a, a_ticket) = member_at(&input, &scratch, &root, "a", &[addr(CLIENT, PORT_A)])?;
        // Relay, endpoint and outside witness live in the witness namespace.
        let ((r, r_ticket), (b, b_ticket), (w, w_ticket)) = {
            let _witness = owned.enter(&owned.witness)?;
            (
                member_at(&input, &scratch, &root, "relay", &[addr(WITNESS, PORT_R)])?,
                member_at(&input, &scratch, &root, "b", &[addr(WITNESS, PORT_B)])?,
                member_at(&input, &scratch, &root, "witness", &[addr(WITNESS, PORT_W)])?,
            )
        };
        owned.confirmed()?;
        let mut nodes = vec![a, r, b, w];
        let (a_id, r_id, b_id, w_id) = (nodes[0].id(), nodes[1].id(), nodes[2].id(), nodes[3].id());
        let relay = SocketAddr::V4(SocketAddrV4::new(WITNESS, PORT_R));
        nodes[0].add_bootstrap(r_ticket.clone(), vec![relay], WALL, 0)?;
        nodes[2].add_bootstrap(r_ticket, vec![relay], WALL, 0)?;
        nodes[0].admit_member_ticket(b_ticket, WALL, 0)?;
        nodes[2].admit_member_ticket(a_ticket.clone(), WALL, 0)?;
        nodes[0].admit_member_ticket(w_ticket.clone(), WALL, 0)?;
        nodes[3].admit_member_ticket(a_ticket, WALL, 0)?;
        nodes[0].set_route(b_id, r_id)?;
        nodes[2].set_route(a_id, r_id)?;
        // Both hops are initiated from inside; the double NAT only carries established flows.
        nodes[0].begin_neighbor(r_id, WALL, 0)?;
        nodes[2].begin_neighbor(r_id, WALL, 0)?;
        // Real kernel hops authenticate asynchronously, so one immediate sample can only be too
        // early. Poll the existing `OBSERVATION_WAIT` in 20 ms pump steps, which stays far inside
        // the runner's 75 s per-case budget (a stuck hop is then bounded by the case, not by a new
        // window), and still require every direction: readiness is what the last require proves.
        //
        // `pump` adds no increment of its own, so each round hands the poll the real time this wait
        // already spent: retransmit and half-open periods are due at a simulated `now`, and a
        // constant zero would leave all of them due forever. 12 s stays far inside the member
        // ticket window (`WALL..WALL + 60`), so advancing the clock changes no window's meaning.
        let hop_epochs = |nodes: &[Node]| {
            [
                nodes[0].neighbor_epoch(r_id),
                nodes[2].neighbor_epoch(r_id),
                nodes[1].neighbor_epoch(a_id),
                nodes[1].neighbor_epoch(b_id),
            ]
        };
        let mut now = 0u64;
        let start = Instant::now();
        let deadline = start + OBSERVATION_WAIT;
        while Instant::now() < deadline && !hops_ready(hop_epochs(&nodes)) {
            now = start.elapsed().as_millis() as u64;
            pump(&mut nodes, now)?;
            runtime.block_on(async { tokio::time::sleep(Duration::from_millis(20)).await });
        }
        if !hops_ready(hop_epochs(&nodes)) {
            // The fixed code cannot say which direction is missing, so the fact is printed with it.
            println!(
                "NETWORK_DIAG {}",
                hop_diagnostics(hop_epochs(&nodes), &nodes)
            );
        }
        require(hops_ready(hop_epochs(&nodes)), "NETWORK_HOP_NOT_READY")?;
        session(&mut nodes, 0, 2, now)?;
        let route = path(&mut nodes, &[0, 1, 2], now)?;
        let epoch = nodes[0].session_epoch(b_id);
        let hop = nodes[0].neighbor_epoch(r_id);
        let before = nodes[0].path_transport(route, false, now)?;
        require(before.remote_addr == relay, "NETWORK_RELAY_TUPLE_NOT_USED")?;
        // Baseline: the authenticated relay already carries A to B before any mapping exists.
        let before_mapping = ipv4(b"relay before double NAT");
        let baseline = nodes[0].send_ip(route, &before_mapping, 8, None, now)?;
        pump(&mut nodes, now)?;
        require(
            nodes[2]
                .receive_ip()
                .is_some_and(|received| received.packet == before_mapping),
            "NETWORK_RELAY_DATA",
        )?;
        let forwarded = nodes[1].stats.forwarded;

        nodes[0].enable_port_mapping(
            GatewayBinding {
                local_addr: CLIENT,
                gateway_addr: GATEWAY,
                interface: "veth-a".to_string(),
            },
            runtime.handle(),
        )?;
        wait_observation(&mut nodes, &runtime, &mut now)?;
        let observation = nodes[0]
            .port_mapping_observation()
            .ok_or(Error::Invalid("NETWORK_MAPPING_NO_OBSERVATION"))?;
        require(
            observation.external.ip() == &WAN1 && observation.reachable == Reachability::Unknown,
            "NETWORK_MAPPING_WAN_OR_REACHABILITY",
        )?;
        require(
            observation.external.port() != 0
                && SocketAddr::V4(observation.external) != relay
                && observation.local == SocketAddrV4::new(CLIENT, PORT_A),
            "NETWORK_MAPPING_TUPLE",
        )?;
        let mapped = SocketAddr::V4(observation.external);

        // The outside witness targets the mapped inner tuple; the carrier has no inbound forward
        // and no DNAT, so the attempt is dropped there and never reaches the client namespace.
        nodes[3].add_peer(a_id, vec![mapped])?;
        nodes[3].begin_neighbor_on(a_id, 0, mapped, WALL, now)?;
        pump(&mut nodes, now)?;
        require(
            nodes[3].neighbor_epoch(a_id).is_none() && nodes[3].session_engine.hop_keys.is_empty(),
            "NETWORK_WITNESS_BECAME_DIRECT",
        )?;
        // Only the witness peer is asserted absent. This Node's relay hop and session must keep
        // working, so "no handshake at all" or "exactly one hop key" would contradict the case.
        // `hop_keys` is keyed by `(NodeId, EpochId)`, so one peer is counted by its node id.
        let witness_epoch = nodes[0].neighbor_epoch(w_id);
        let witness_entry = nodes[0].transports.neighbors.contains_key(&w_id);
        let witness_hops = nodes[0]
            .session_engine
            .hop_keys
            .keys()
            .filter(|key| key.0 == w_id)
            .count();
        let relay_hops = nodes[0]
            .session_engine
            .hop_keys
            .keys()
            .filter(|key| key.0 == r_id)
            .count();
        if witness_epoch.is_some() || witness_entry || witness_hops > 0 {
            // A fixed code cannot name which entry appeared, so the measured facts go with it.
            println!(
                "NETWORK_DIAG {}",
                json!({
                    "witness_neighbor_epoch": witness_epoch.is_some(),
                    "witness_neighbor_entry": witness_entry,
                    "witness_hop_keys": witness_hops,
                    "relay_neighbor_epoch": nodes[0].neighbor_epoch(r_id).is_some(),
                    "relay_hop_keys": relay_hops,
                    "client_neighbors": nodes[0].transports.neighbors.len(),
                    "client_hop_keys": nodes[0].session_engine.hop_keys.len(),
                    "client_handshakes": nodes[0].session_engine.handshakes.len(),
                })
            );
        }
        require(
            witness_epoch.is_none(),
            "NETWORK_CLIENT_WITNESS_NEIGHBOR_EPOCH",
        )?;
        require(!witness_entry, "NETWORK_CLIENT_WITNESS_NEIGHBOR_ENTRY")?;
        require(witness_hops == 0, "NETWORK_CLIENT_WITNESS_HOP_KEY")?;
        // Positive control: the authenticated relay relation that carried DATA before the mapping
        // is still there, so the three absences above are about the witness alone.
        require(
            nodes[0].neighbor_epoch(r_id).is_some() && relay_hops > 0,
            "NETWORK_CLIENT_LOST_RELAY_HOP",
        )?;

        // The mapping is not a transport: the very same hop/session/path keeps carrying DATA.
        let after_mapping = ipv4(b"relay after double NAT");
        let after = nodes[0].send_ip(route, &after_mapping, 8, None, now)?;
        pump(&mut nodes, now)?;
        require(
            nodes[2]
                .receive_ip()
                .is_some_and(|received| received.packet == after_mapping),
            "NETWORK_RELAY_DATA_AFTER_MAPPING",
        )?;
        let transport = nodes[0].path_transport(route, false, now)?;
        require(
            transport.kind == TransportKind::Udp4
                && transport.remote_addr == before.remote_addr
                && transport.socket == before.socket
                && transport.hop_epoch == before.hop_epoch
                && transport.epoch == before.epoch,
            "NETWORK_RELAY_CONTEXT_RESET",
        )?;
        require(
            nodes[0].session_epoch(b_id) == epoch && nodes[0].neighbor_epoch(r_id) == hop,
            "NETWORK_EPOCH_RESET",
        )?;
        require(
            bee_wire::DataHeader::decode(&after)?.counter
                > bee_wire::DataHeader::decode(&baseline)?.counter,
            "NETWORK_COUNTER_RESET",
        )?;
        require(
            nodes[1].stats.forwarded > forwarded && nodes[1].session_count() == 0,
            "NETWORK_RELAY_NOT_FORWARDING",
        )?;
        let external = observation.external.to_string();
        runtime.block_on(nodes[0].disable_port_mapping())?;
        pump(&mut nodes, now)?;
        require(
            nodes[0].port_mapping_observation().is_none() && nodes[0].port_mapping.is_none(),
            "NETWORK_MAPPING_CLEANUP",
        )?;
        Ok(json!({
            "mapping_external": external,
            "mapping_reachability": "UNKNOWN",
            "witness_neighbor_epoch": witness_epoch.is_some(),
            "witness_neighbor_entry": witness_entry,
            "witness_hop_keys": witness_hops,
            "relay_hop_keys": relay_hops,
            "relay_forwarded_delta": nodes[1].stats.forwarded - forwarded,
            "relay_session_count": nodes[1].session_count(),
            "session_epoch_unchanged": nodes[0].session_epoch(b_id) == epoch,
            "hop_epoch_unchanged": nodes[0].neighbor_epoch(r_id) == hop,
        }))
    })
}

/// Plan §5.1 `VERIFY_EXTERNAL` positive: an inbound authenticated path on the mapped socket is the
/// only reachability proof, and it turns exactly that one mapping `Verified`.
///
/// Router1 is a NAT where the stock gateway daemon installs DNAT. The carrier only routes
/// packets, and the witness is outside the NAT. The
/// witness's dial to `WAN1:port` is carried to the client's real socket by the DNAT the gateway
/// granted, and by nothing else.
///
/// The two facts this case exists to separate: a successful answer is still `Unknown`, and only the
/// peer-initiated path that really arrived on the mapped socket makes it `Verified`. A Relay-carried
/// Session, the answer itself, a lease and any publication are never accepted.
#[test]
#[ignore = "requires owned four-namespace single-NAT fixture"]
fn owned_single_nat_witness_confirms_the_mapping_is_reachable() -> Result<()> {
    let input = guard()?;
    let owned = Owned::new()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let scratch = super::super::Scratch::new()?;
    let root = read_identity(&input, "root")?;
    run_case("single-nat-witness", || {
        // The client lives in this process's own namespace; the witness is outside the NAT.
        let (a, a_ticket) = member_at(&input, &scratch, &root, "a", &[addr(CLIENT, PORT_A)])?;
        let (w, w_ticket) = {
            let _witness = owned.enter(&owned.witness)?;
            member_at(&input, &scratch, &root, "witness", &[addr(WITNESS, PORT_W)])?
        };
        owned.confirmed()?;
        let mut nodes = vec![a, w];
        let (a_id, w_id) = (nodes[0].id(), nodes[1].id());
        // Only the witness may originate here: the client never dials it in this case.
        nodes[0].admit_member_ticket(w_ticket, WALL, 0)?;
        nodes[1].admit_member_ticket(a_ticket, WALL, 0)?;
        let mut now = 0u64;
        nodes[0].enable_port_mapping(
            GatewayBinding {
                local_addr: CLIENT,
                gateway_addr: GATEWAY,
                interface: "veth-a".to_string(),
            },
            runtime.handle(),
        )?;
        wait_observation(&mut nodes, &runtime, &mut now)?;
        let mapped = nodes[0]
            .port_mapping_observation()
            .ok_or(Error::Invalid("NETWORK_MAPPING_NO_OBSERVATION"))?;
        // MAPPED is not REACHABLE: the stock daemon's answer proves the gateway's own tuple only.
        require(
            mapped.local == SocketAddrV4::new(CLIENT, PORT_A)
                && mapped.external.ip() == &WAN1
                && mapped.external.port() != 0
                && mapped.reachable == Reachability::Unknown,
            "NETWORK_MAPPED_IS_NOT_REACHABLE",
        )?;
        let external = SocketAddr::V4(mapped.external);
        let generation = mapped.generation;

        // The outside witness dials the mapped WAN tuple. router1's DNAT is the only rule that can
        // carry it to the client's real socket: the carrier forwards and never rewrites.
        nodes[1].add_peer(a_id, vec![external])?;
        nodes[1].begin_neighbor_on(a_id, 0, external, WALL, now)?;
        let base = now;
        let start = Instant::now();
        let deadline = start + OBSERVATION_WAIT;
        let hop_ready = |nodes: &[Node]| {
            nodes[0].neighbor_epoch(w_id).is_some() && nodes[1].neighbor_epoch(a_id).is_some()
        };
        while Instant::now() < deadline && !hop_ready(&nodes) {
            now = advance(base, start);
            pump(&mut nodes, now)?;
            runtime.block_on(async { tokio::time::sleep(Duration::from_millis(20)).await });
        }
        require(hop_ready(&nodes), "NETWORK_WITNESS_HOP_NOT_READY")?;
        let hop = nodes[0].neighbor_epoch(w_id);
        // The proof is the arrived path itself: the answer, its lease and the DHT publication that
        // the same observation feeds are all still exactly as they were.
        let verified = nodes[0]
            .port_mapping_observation()
            .ok_or(Error::Invalid("NETWORK_MAPPING_NO_OBSERVATION"))?;
        require(
            verified.reachable == Reachability::Verified
                && verified.external == mapped.external
                && verified.local == mapped.local
                && verified.lease == mapped.lease
                && verified.generation == generation,
            "NETWORK_INBOUND_PATH_NOT_VERIFIED",
        )?;

        // The authenticated path is a transport, not the claim: it carries a real Session and DATA
        // into the mapped socket, which is what the witness measured on the wire.
        session(&mut nodes, 1, 0, now)?;
        let route = path(&mut nodes, &[1, 0], now)?;
        let packet = ipv4(b"inbound single NAT data");
        nodes[1].send_ip(route, &packet, 8, None, now)?;
        pump(&mut nodes, now)?;
        require(
            nodes[0]
                .receive_ip()
                .is_some_and(|received| received.packet == packet),
            "NETWORK_INBOUND_DATA",
        )?;
        let after = nodes[0]
            .port_mapping_observation()
            .ok_or(Error::Invalid("NETWORK_MAPPING_NO_OBSERVATION"))?;
        require(
            after.reachable == Reachability::Verified
                && after.external == mapped.external
                && after.generation == generation
                && nodes[0].neighbor_epoch(w_id) == hop
                && nodes[0].session_epoch(w_id).is_some(),
            "NETWORK_MAPPING_CHANGED_BY_DATA",
        )?;
        runtime.block_on(nodes[0].disable_port_mapping())?;
        pump(&mut nodes, now)?;
        require(
            nodes[0].port_mapping_observation().is_none() && nodes[0].port_mapping.is_none(),
            "NETWORK_MAPPING_CLEANUP",
        )?;
        Ok(json!({
            "mapping_external": external.to_string(),
            "mapping_reachability_before_inbound": "UNKNOWN",
            "mapping_reachability_after_inbound": "VERIFIED",
            "mapping_generation_unchanged": after.generation == generation,
            "witness_hop_epoch": hop.is_some(),
            "client_session_epoch": nodes[0].session_epoch(w_id).is_some(),
            "inbound_data_delivered": true,
        }))
    })
}

/// `stats.drop_reasons` is the only mapping failure slot the Node exposes today: a request that is
/// never answered leaves no entry there, so that absence is a recorded status, never an invented
/// code.
const MAPPING_FAILURE_EXPOSED: &str = "EXPOSED";
const MAPPING_FAILURE_NOT_EXPOSED: &str = "NOT_EXPOSED_BY_API";

/// What this Node itself says about a mapping request that never produced an answer.
///
/// The slot is the enable's own fact and the drop reasons are read, never inferred; a failure code
/// this API does not publish is reported as `NOT_EXPOSED_BY_API` instead of a zero or a guess.
fn mapping_failure_evidence(node: &Node) -> Value {
    let drops = node
        .stats
        .drop_reasons
        .iter()
        .filter(|(code, _)| code.starts_with("PORT_MAPPING") || code.starts_with("MAPPING"))
        .map(|(code, count)| (code.to_string(), json!(count)))
        .collect::<serde_json::Map<String, Value>>();
    json!({
        "status": if drops.is_empty() {
            MAPPING_FAILURE_NOT_EXPOSED
        } else {
            MAPPING_FAILURE_EXPOSED
        },
        "drop_reasons": drops,
        "node": node.diagnose(),
    })
}

/// PM-03 half two: a mapping request that is never answered leaves the data path as it was.
///
/// This is the *timeout* half of PM-03. The binding keeps [`GATEWAY`], the kernel's own default
/// gateway (so the binding really validates), while no stock daemon runs in `router1` at all: the
/// PCP/NAT-PMP request is sent and simply never answered. The Node keeps its slot and publishes no
/// observation for the whole [`OBSERVATION_WAIT`], while the already authenticated client -> relay
/// Hop/Session/Path keeps carrying DATA with the same epochs and an advanced Counter.
///
/// `shortcut:` the *refused* half of PM-03 is deliberately not provoked here. A refused MAP against
/// the stock daemon expands its `suggested external port = 0` (any) over 1..65535 and logs one
/// `LOG_DEBUG` line per port — ~4.9 MiB for a single request — which would fill this run's whole log
/// budget; that half stays covered by the legacy mismatch evidence
/// (`BOUND_GATEWAY_MAPPING_DEADLINE_EXCEEDED`, `PORT_MAPPING_BAD_BINDING`). The Node also publishes
/// no mapping failure code, so an unanswered request is proven by a held slot with no observation,
/// never by a code; upgrade when the backend surfaces one (the drop reasons are already scanned).
/// One owned UDP drop, deleted on every exit path including an early `?` or a panic.
struct UdpBlock {
    table: String,
    active: bool,
}

impl UdpBlock {
    /// Drop all UDP in both hooks of this process's client namespace.
    fn install() -> Result<Self> {
        let table = format!("bee_d5_udp_{}", std::process::id());
        nft(&["add", "table", "inet", table.as_str()])?;
        let block = Self {
            table,
            active: true,
        };
        nft(&[
            "add",
            "chain",
            "inet",
            block.table.as_str(),
            "out",
            "{ type filter hook output priority 0; }",
        ])?;
        nft(&[
            "add",
            "rule",
            "inet",
            block.table.as_str(),
            "out",
            "meta",
            "l4proto",
            "udp",
            "drop",
        ])?;
        nft(&[
            "add",
            "chain",
            "inet",
            block.table.as_str(),
            "in",
            "{ type filter hook input priority 0; }",
        ])?;
        nft(&[
            "add",
            "rule",
            "inet",
            block.table.as_str(),
            "in",
            "meta",
            "l4proto",
            "udp",
            "drop",
        ])?;
        Ok(block)
    }

    /// A local UDP datagram must not survive the rule; this is the physical block, not a flag.
    ///
    /// The rule is on the `output` hook too, so the kernel may refuse the `sendto` itself instead of
    /// dropping the datagram later: either the send is refused with `EPERM`/`EACCES`, or it leaves
    /// and nothing arrives within 2s. The returned string is which of the two was observed.
    fn prove_udp_is_dropped(&self) -> Result<&'static str> {
        let receiver = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
        receiver.set_read_timeout(Some(Duration::from_secs(2)))?;
        let sender = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
        match sender.send_to(b"udp must be dropped", receiver.local_addr()?) {
            Err(error) if error.raw_os_error() == Some(libc::EPERM) => Ok("sendto refused EPERM"),
            Err(error) if error.raw_os_error() == Some(libc::EACCES) => Ok("sendto refused EACCES"),
            Err(error) => Err(Error::Io(error)),
            Ok(_) => {
                let mut buffer = [0u8; 32];
                udp_drop_receive(receiver.recv_from(&mut buffer).map(|(size, _)| size))?;
                Ok("sent, not received within 2s")
            }
        }
    }

    fn remove(mut self) -> Result<()> {
        nft(&["delete", "table", "inet", self.table.as_str()])?;
        self.active = false;
        Ok(())
    }
}

/// Only an actual receive timeout proves that a sent datagram did not arrive.
fn udp_drop_receive(result: std::io::Result<usize>) -> Result<()> {
    match result {
        Ok(_) => Err(Error::Invalid("NETWORK_UDP_NOT_DROPPED")),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(Error::Io(error)),
    }
}

#[test]
fn udp_drop_receive_accepts_only_timeout_errors() {
    use std::io::{Error as IoError, ErrorKind};

    for kind in [ErrorKind::WouldBlock, ErrorKind::TimedOut] {
        assert!(udp_drop_receive(Err(IoError::from(kind))).is_ok());
    }
    for kind in [ErrorKind::Interrupted, ErrorKind::ConnectionReset] {
        assert!(matches!(udp_drop_receive(Err(IoError::from(kind))),
            Err(Error::Io(error)) if error.kind() == kind));
    }
    assert!(matches!(
        udp_drop_receive(Ok(0)),
        Err(Error::Invalid("NETWORK_UDP_NOT_DROPPED"))
    ));
}

impl Drop for UdpBlock {
    fn drop(&mut self) {
        if self.active {
            let _ = Command::new("nft")
                .args(["delete", "table", "inet", self.table.as_str()])
                .output();
        }
    }
}

/// One `nft` invocation in this process's namespace; a failed command is an explicit test error.
fn nft(args: &[&str]) -> Result<String> {
    let output = Command::new("nft").args(args).output()?;
    require(output.status.success(), "NETWORK_NFT_COMMAND")?;
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn nft_ruleset() -> Result<String> {
    nft(&["-j", "list", "ruleset"])
}

fn require_code(result: Result<()>, expected: &str, code: &'static str) -> Result<()> {
    match result {
        Err(Error::Invalid(actual)) if actual == expected => Ok(()),
        Err(Error::Invalid(actual)) => {
            println!(
                "NETWORK_DIAG {}",
                json!({"expected": expected, "actual": actual})
            );
            Err(Error::Invalid(code))
        }
        Err(error) => Err(error),
        Ok(()) => Err(Error::Invalid(code)),
    }
}

/// A real kernel UDP drop leaves only the explicitly configured TCP fallback.
///
/// The drop is installed in the client namespace before any Node is asked to use UDP, and a local
/// datagram proves it (refused with `EPERM`/`EACCES`, or sent and never received). The three
/// surfaces then keep their existing codes (`require_tcp` is the product's only "UDP unavailable"
/// input) and the known peer authenticates over the existing TCP carrier and carries one business
/// DATA packet with zero UDP frames. The TCP pair is the existing `stream::lab_pair` test entry,
/// not a production TCP listener: this is "physical block plus the existing TCP capability", never
/// a claim that the product discovered the block alone.
#[test]
#[ignore = "requires owned client namespace with nft"]
fn owned_udp_block_reports_existing_codes_and_tcp_carries_data() -> Result<()> {
    let _input = guard()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let scratch = super::super::Scratch::new()?;
    run_case("udp-block", || {
        let baseline = nft_ruleset()?;
        let block = UdpBlock::install()?;
        let udp_block_evidence = block.prove_udp_is_dropped()?;
        println!(
            "NETWORK_DIAG {}",
            json!({"udp_block_evidence": udp_block_evidence})
        );

        let identities = [
            Identity::generate()?,
            Identity::generate()?,
            Identity::generate()?,
        ];
        let mut trust = Trust::new(network_id(&identities[0].public()));
        for identity in &identities {
            trust.add(identity.public(), true, true);
        }
        let mut nodes = identities
            .into_iter()
            .map(|identity| {
                Node::bind(
                    identity,
                    trust.clone(),
                    &[SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
                )
            })
            .collect::<Result<Vec<_>>>()?;
        let ids = [nodes[0].id(), nodes[1].id(), nodes[2].id()];
        let addresses = [
            nodes[0].addresses()?[0],
            nodes[1].addresses()?[0],
            nodes[2].addresses()?[0],
        ];
        for node in &mut nodes {
            node.require_tcp();
        }
        let binding = GatewayBinding {
            local_addr: CLIENT,
            gateway_addr: GATEWAY,
            interface: "veth-a".to_string(),
        };
        require_code(
            nodes[0].enable_port_mapping(binding, runtime.handle()),
            "PORT_MAPPING_TCP_ONLY_UNSUPPORTED",
            "NETWORK_UDP_BLOCK_MAPPING_NOT_EXPLICIT",
        )?;
        let discovery = DiscoveryConfig {
            secret: scratch.record(),
            seeds: vec![ids[2]],
            bootstrap: Vec::new(),
            bootstrap_names: Vec::new(),
            options: Default::default(),
            source_socket: None,
            announce: false,
        };
        require_code(
            nodes[0].enable_discovery(discovery, runtime.handle()),
            "DISCOVERY_UNSUPPORTED",
            "NETWORK_UDP_BLOCK_DISCOVERY_NOT_EXPLICIT",
        )?;
        require_code(
            nodes[0]
                .begin_stun(0, addr(Ipv4Addr::LOCALHOST, 3478), 0)
                .map(drop),
            "UDP_BLOCKED",
            "NETWORK_UDP_BLOCK_STUN_NOT_EXPLICIT",
        )?;
        require(
            !nodes[0].discovery_enabled()
                && nodes[0].port_mapping.is_none()
                && nodes[0].port_mapping_observation().is_none(),
            "NETWORK_UDP_BLOCK_CREATED_A_SURFACE",
        )?;

        // The only addresses are the existing configured Neighbor entries; the relay is 1.
        for (a, b) in [(0, 1), (1, 2)] {
            nodes[a].add_peer(ids[b], vec![addresses[b]])?;
            nodes[b].add_peer(ids[a], vec![addresses[a]])?;
        }
        nodes[0].set_route(ids[2], ids[1])?;
        nodes[2].set_route(ids[0], ids[1])?;
        for (a, b) in [(0, 1), (1, 2)] {
            let (client, server) = stream::lab_pair(0)?;
            nodes[a].attach_tcp(ids[b], 0, addresses[b], client, WALL, 0)?;
            nodes[b].attach_tcp(ids[a], 0, addresses[a], server, WALL, 0)?;
            nodes[a].begin_neighbor(ids[b], WALL, 0)?;
        }
        for _ in 0..30 {
            pump(&mut nodes, 0)?;
            std::thread::sleep(Duration::from_millis(1));
        }
        session(&mut nodes, 0, 2, 0)?;
        let route = path(&mut nodes, &[0, 1, 2], 0)?;
        let packet = ipv4(b"TCP fallback under a real UDP drop");
        nodes[0].send_packet(route, &packet, 8, None, 0)?;
        for _ in 0..30 {
            pump(&mut nodes, 0)?;
            std::thread::sleep(Duration::from_millis(1));
        }
        let delivered = nodes[2]
            .receive_ip()
            .is_some_and(|received| received.packet == packet);
        let tcp_used = nodes[0].path_transport(route, false, 0)?.kind == TransportKind::Tcp6;
        let relay_sessions = nodes[1].session_count();
        let udp_frames = nodes
            .iter()
            .map(|node| node.stats.udp_sent_frames)
            .sum::<u64>();
        require(delivered, "NETWORK_UDP_BLOCK_TCP_DATA")?;
        require(tcp_used, "NETWORK_UDP_BLOCK_TCP_NOT_USED")?;
        require(relay_sessions == 0, "NETWORK_UDP_BLOCK_RELAY_HAS_SESSION")?;
        require(udp_frames == 0, "NETWORK_UDP_BLOCK_SENT_UDP")?;

        // `finally`: remove the table, then prove the ruleset is the baseline again.
        block.remove()?;
        require(nft_ruleset()? == baseline, "NETWORK_UDP_BLOCK_NOT_CLEANED")?;
        Ok(json!({
            "udp_block": "nft inet filter input+output meta l4proto udp drop",
            "udp_block_evidence": udp_block_evidence,
            "mapping": "PORT_MAPPING_TCP_ONLY_UNSUPPORTED",
            "discovery": "DISCOVERY_UNSUPPORTED",
            "stun": "UDP_BLOCKED",
            "tcp_transport": "Tcp6",
            "tcp_relay_hops": [0, 1, 2],
            "relay_sessions": relay_sessions,
            "tcp_data_delivered": delivered,
            "udp_frames_sent": udp_frames,
            "tcp_entry": "stream::lab_pair (existing test-only carrier)",
            "cleanup": "ruleset equals baseline",
        }))
    })
}

/// Drive the real nonblocking loopback TCP streams as in the stream regression tests.
fn tcp_recovery_settle(nodes: &mut [Node], now: u64) -> Result<()> {
    for _ in 0..30 {
        pump(nodes, now)?;
        std::thread::sleep(Duration::from_millis(1));
    }
    Ok(())
}

fn tcp_recovery_attach(nodes: &mut [Node], a: usize, b: usize, now: u64) -> Result<()> {
    let ids = [nodes[a].id(), nodes[b].id()];
    let addresses = [nodes[a].addresses()?[0], nodes[b].addresses()?[0]];
    let (client, server) = stream::lab_pair(now)?;
    nodes[a].attach_tcp(ids[1], 0, addresses[1], client, WALL, now)?;
    nodes[b].attach_tcp(ids[0], 0, addresses[0], server, WALL, now)?;
    Ok(())
}

/// Real loopback TCP is kept alive while the same Node's private DHT worker loses UDP.
#[test]
#[ignore = "requires owned client namespace with nft and a private DHT testnet"]
fn owned_tcp_dht_failure_preserves_and_restores_data() -> Result<()> {
    let _input = guard()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let scratch = super::super::Scratch::new()?;
    run_case("tcp-dht-recovery", || {
        let baseline = nft_ruleset()?;
        let identities = [
            Identity::generate()?,
            Identity::generate()?,
            Identity::generate()?,
        ];
        let mut trust = Trust::new(network_id(&identities[0].public()));
        for identity in &identities {
            trust.add(identity.public(), true, true);
        }
        let mut nodes = identities
            .into_iter()
            .map(|identity| Node::bind(identity, trust.clone(), &[addr(Ipv4Addr::LOCALHOST, 0)]))
            .collect::<Result<Vec<_>>>()?;
        let ids = [nodes[0].id(), nodes[1].id(), nodes[2].id()];
        let addresses = [
            nodes[0].addresses()?[0],
            nodes[1].addresses()?[0],
            nodes[2].addresses()?[0],
        ];
        let _key = super::super::protected_key(&scratch, nodes[0].trust.network)?;
        let testnet = Testnet::builder(3)
            .bind_address(Ipv4Addr::LOCALHOST)
            .build()
            .map_err(|_| Error::Invalid("NETWORK_TESTNET_BUILD"))?;
        let bootstrap = testnet
            .bootstrap
            .iter()
            .map(|address| address.parse::<SocketAddrV4>())
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| Error::Invalid("NETWORK_DHT_BOOTSTRAP"))?;
        require(
            !bootstrap.is_empty() && bootstrap.iter().all(|address| address.ip().is_loopback()),
            "NETWORK_DHT_BOOTSTRAP_SCOPE",
        )?;
        let mut block = None;
        let mut facts = json!({});
        let start = Instant::now();
        let measured = (|| -> Result<()> {
            for (a, b) in [(0, 1), (1, 2)] {
                nodes[a].add_peer(ids[b], vec![addresses[b]])?;
                nodes[b].add_peer(ids[a], vec![addresses[a]])?;
            }
            nodes[0].set_route(ids[2], ids[1])?;
            nodes[2].set_route(ids[0], ids[1])?;
            for (a, b) in [(0, 1), (1, 2)] {
                tcp_recovery_attach(&mut nodes, a, b, 0)?;
                nodes[a].begin_neighbor(ids[b], WALL, 0)?;
            }
            tcp_recovery_settle(&mut nodes, 0)?;
            require(
                nodes[1].stats.cookie_retries_sent > 0
                    && nodes[1].stats.cookies_validated > 0
                    && nodes[0].stats.signature_checks > 0
                    && nodes[1].stats.signature_checks > 0,
                "NETWORK_TCP_AUTH_NOT_PROVEN",
            )?;
            session(&mut nodes, 0, 2, 0)?;
            let route = path(&mut nodes, &[0, 1, 2], 0)?;
            let before = nodes[0].path_transport(route, false, 0)?;
            require(before.kind == TransportKind::Tcp6, "NETWORK_TCP_TRANSPORT")?;
            let tcp = &nodes[0]
                .transports
                .tcp
                .get(&(0, addresses[1]))
                .ok_or(Error::Invalid("NETWORK_TCP_CONNECTION_MISSING"))?
                .carrier;
            let tuple = (tcp.local_addr()?, tcp.peer_addr()?);
            let relay_tcp = &nodes[1]
                .transports
                .tcp
                .get(&(0, addresses[2]))
                .ok_or(Error::Invalid("NETWORK_TCP_CONNECTION_MISSING"))?
                .carrier;
            let relay_tuple = (relay_tcp.local_addr()?, relay_tcp.peer_addr()?);
            let session_epoch = nodes[0].session_epoch(ids[2]);
            let hops = [
                nodes[0].neighbor_epoch(ids[1]),
                nodes[1].neighbor_epoch(ids[0]),
                nodes[1].neighbor_epoch(ids[2]),
                nodes[2].neighbor_epoch(ids[1]),
            ];
            require(
                session_epoch.is_some() && hops_ready(hops),
                "NETWORK_TCP_EPOCHS",
            )?;
            let first_packet = ipv4(b"TCP before DHT failure");
            let first = nodes[0].send_ip(route, &first_packet, 8, None, 0)?;
            tcp_recovery_settle(&mut nodes, 0)?;
            require(
                nodes[2]
                    .receive_ip()
                    .is_some_and(|received| received.packet == first_packet)
                    && nodes[1].session_count() == 0
                    && nodes[1].stats.forwarded > 0
                    && nodes.iter().all(|node| node.stats.tcp_received_frames > 0),
                "NETWORK_TCP_BASELINE_DATA",
            )?;
            let forwarded = nodes[1].stats.forwarded;
            let udp_frames: Vec<_> = nodes
                .iter()
                .map(|node| node.stats.udp_sent_frames)
                .collect();
            nodes[0].enable_discovery(
                DiscoveryConfig {
                    secret: scratch.record(),
                    seeds: vec![ids[1]],
                    bootstrap,
                    bootstrap_names: Vec::new(),
                    options: Default::default(),
                    source_socket: None,
                    announce: false,
                },
                runtime.handle(),
            )?;
            let mut previous = 0;
            let mut next_keepalive = Instant::now() + Duration::from_secs(1);
            let deadline = Instant::now() + DISCOVERY_WAIT;
            let first_batch = loop {
                require(
                    Instant::now() < deadline,
                    "NETWORK_DHT_INITIAL_RESPONSE_TIMEOUT",
                )?;
                let now = start.elapsed().as_millis() as u64;
                pump(&mut nodes, now)?;
                if Instant::now() >= next_keepalive {
                    let packet = ipv4(b"TCP during private DHT lookup");
                    nodes[0].send_ip(route, &packet, 8, None, now)?;
                    tcp_recovery_settle(&mut nodes, now)?;
                    require(
                        nodes[2]
                            .receive_ip()
                            .is_some_and(|received| received.packet == packet),
                        "NETWORK_TCP_KEEPALIVE_DATA",
                    )?;
                    next_keepalive = Instant::now() + Duration::from_secs(1);
                }
                let discovery = nodes[0]
                    .discovery
                    .as_ref()
                    .ok_or(Error::Invalid("NETWORK_DHT_WORKER_MISSING"))?;
                let status = discovery.test_status();
                if let Some(batch) = status.6 {
                    if status.5.ok() == Some(true) && Instant::now() < deadline {
                        break batch;
                    }
                    if batch.1 > previous {
                        previous = batch.1;
                        discovery.test_cycle();
                    }
                }
                std::thread::sleep(Duration::from_millis(20));
            };
            block = Some(UdpBlock::install()?);
            let physical = block.as_ref().expect("installed").prove_udp_is_dropped()?;
            let discovery = nodes[0]
                .discovery
                .as_ref()
                .ok_or(Error::Invalid("NETWORK_DHT_WORKER_MISSING"))?;
            // Only the schedule is accelerated; the same worker performs the real lookup.
            discovery.test_cycle();
            let deadline = Instant::now() + DISCOVERY_WAIT;
            let (failed_batch, lookup_error) = loop {
                require(
                    Instant::now() < deadline,
                    "NETWORK_DHT_FAILURE_NOT_OBSERVED",
                )?;
                let now = start.elapsed().as_millis() as u64;
                pump(&mut nodes, now)?;
                if Instant::now() >= next_keepalive {
                    let packet = ipv4(b"TCP during UDP drop");
                    nodes[0].send_ip(route, &packet, 8, None, now)?;
                    tcp_recovery_settle(&mut nodes, now)?;
                    require(
                        nodes[2]
                            .receive_ip()
                            .is_some_and(|received| received.packet == packet),
                        "NETWORK_TCP_KEEPALIVE_DATA",
                    )?;
                    next_keepalive = Instant::now() + Duration::from_secs(1);
                }
                let status = nodes[0]
                    .discovery
                    .as_ref()
                    .ok_or(Error::Invalid("NETWORK_DHT_WORKER_MISSING"))?
                    .test_status();
                if let (Some(batch), Some(code)) = (status.6, status.3)
                    && Instant::now() < deadline
                    && batch.0 == first_batch.0
                    && batch.1 > first_batch.1
                    && RENDEZVOUS_UNAVAILABLE_CODES.contains(&code)
                {
                    break (batch, code);
                }
                std::thread::sleep(Duration::from_millis(20));
            };
            let now = start.elapsed().as_millis() as u64;
            let second_packet = ipv4(b"TCP preserved after DHT failure");
            let second = nodes[0].send_ip(route, &second_packet, 8, None, now)?;
            tcp_recovery_settle(&mut nodes, now)?;
            let after = nodes[0].path_transport(route, false, now)?;
            let tuple_after = {
                let tcp = &nodes[0]
                    .transports
                    .tcp
                    .get(&(0, addresses[1]))
                    .ok_or(Error::Invalid("NETWORK_TCP_CONNECTION_MISSING"))?
                    .carrier;
                (tcp.local_addr()?, tcp.peer_addr()?)
            };
            let relay_tuple_after = {
                let tcp = &nodes[1]
                    .transports
                    .tcp
                    .get(&(0, addresses[2]))
                    .ok_or(Error::Invalid("NETWORK_TCP_CONNECTION_MISSING"))?
                    .carrier;
                (tcp.local_addr()?, tcp.peer_addr()?)
            };
            require(
                nodes[2]
                    .receive_ip()
                    .is_some_and(|received| received.packet == second_packet)
                    && after.kind == before.kind
                    && after.socket == before.socket
                    && after.remote_addr == before.remote_addr
                    && after.epoch == before.epoch
                    && after.hop_epoch == before.hop_epoch
                    && tuple_after == tuple
                    && relay_tuple_after == relay_tuple
                    && nodes[0].session_epoch(ids[2]) == session_epoch
                    && [
                        nodes[0].neighbor_epoch(ids[1]),
                        nodes[1].neighbor_epoch(ids[0]),
                        nodes[1].neighbor_epoch(ids[2]),
                        nodes[2].neighbor_epoch(ids[1]),
                    ] == hops
                    && bee_wire::DataHeader::decode(&second)?.counter
                        > bee_wire::DataHeader::decode(&first)?.counter
                    && nodes[1].session_count() == 0
                    && nodes[1].stats.forwarded > forwarded
                    && nodes
                        .iter()
                        .map(|node| node.stats.udp_sent_frames)
                        .collect::<Vec<_>>()
                        == udp_frames,
                "NETWORK_TCP_PRESERVATION_FAILED",
            )?;
            let disconnects_before = nodes[0].stats.tcp_disconnects;
            nodes[1].mark_down(ids[0], WALL, now);
            tcp_recovery_settle(&mut nodes, now)?;
            require(
                !nodes[0].is_active(route, now)
                    && nodes[0].resources().tcp_connections == 0
                    && nodes[0].stats.tcp_disconnects > disconnects_before,
                "NETWORK_TCP_EOF_NOT_OBSERVED",
            )?;
            let reconnect_at = start.elapsed().as_millis() as u64;
            let forwarded_before_reconnect = nodes[1].stats.forwarded;
            let signatures_before_reconnect = nodes[0].stats.signature_checks;
            tcp_recovery_attach(&mut nodes, 0, 1, reconnect_at)?;
            nodes[0].begin_neighbor(ids[1], WALL, reconnect_at)?;
            tcp_recovery_settle(&mut nodes, reconnect_at)?;
            let restored = path(&mut nodes, &[0, 1, 2], reconnect_at)?;
            let third_packet = ipv4(b"TCP after manual reconnect");
            let third = nodes[0].send_ip(restored, &third_packet, 8, None, reconnect_at)?;
            tcp_recovery_settle(&mut nodes, reconnect_at)?;
            require(
                nodes[2]
                    .receive_ip()
                    .is_some_and(|received| received.packet == third_packet)
                    && nodes[0].path_transport(restored, false, reconnect_at)?.kind
                        == TransportKind::Tcp6
                    && nodes[0].neighbor_epoch(ids[1]).is_some()
                    && nodes[0].neighbor_epoch(ids[1]) == nodes[1].neighbor_epoch(ids[0])
                    && nodes[0].stats.signature_checks > signatures_before_reconnect
                    && nodes[1].stats.forwarded > forwarded_before_reconnect
                    && nodes[1].session_count() == 0
                    && nodes
                        .iter()
                        .map(|node| node.stats.udp_sent_frames)
                        .collect::<Vec<_>>()
                        == udp_frames,
                "NETWORK_TCP_RECONNECT_DATA",
            )?;
            facts = json!({
                "tcp_entry": "real loopback stream::lab_pair; not native or CLI",
                "tcp_local": tuple.0.to_string(), "tcp_peer": tuple.1.to_string(),
                "relay_tcp_local": relay_tuple.0.to_string(), "relay_tcp_peer": relay_tuple.1.to_string(),
                "same_connection_preserved": true, "manual_reconnect": true,
                "data_delivered_before": true, "data_delivered_after": true,
                "data_delivered_reconnected": true, "tcp_kind": "TCP6",
                "old_path_inactive": true, "new_path_active": true,
                "data_counter_before": bee_wire::DataHeader::decode(&first)?.counter,
                "data_counter_after": bee_wire::DataHeader::decode(&second)?.counter,
                "data_counter_reconnected": bee_wire::DataHeader::decode(&third)?.counter,
                "reconnected_session_epoch_unchanged": nodes[0].session_epoch(ids[2]) == session_epoch,
                "first_batch": first_batch.1, "failed_batch": failed_batch.1,
                "worker_generation_unchanged": failed_batch.0 == first_batch.0,
                "worker_wan_observed_before_drop": true, "lookup_error": lookup_error,
                "lookup_error_cause": "not_proven_by_empty_or_failed_result",
                "physical_udp_drop": physical, "mesh_udp_frames_unchanged": true,
                "mesh_udp_counter_scope": "Mesh frames only; excludes DHT UDP",
                "relay_forwarded": true, "relay_e2e_session_count": 0,
            });
            Ok(())
        })();
        let mut teardown_errors = Vec::new();
        let cleanup = nodes[0].stop_discovery();
        if let Err(error) = runtime.block_on(cleanup.wait()) {
            teardown_errors.push(error.to_string());
        }
        if let Some(block) = block.take()
            && let Err(error) = block.remove()
        {
            teardown_errors.push(error.to_string());
        }
        let baseline_restored = match nft_ruleset() {
            Ok(after) if after == baseline => Some(true),
            Ok(_) => {
                teardown_errors.push("NETWORK_UDP_BLOCK_NOT_CLEANED".to_string());
                Some(false)
            }
            Err(error) => {
                teardown_errors.push(error.to_string());
                None
            }
        };
        drop(testnet);
        runtime.shutdown_timeout(Duration::from_secs(5));
        let verdict_error = measured
            .err()
            .map(|error| error.to_string())
            .or_else(|| teardown_errors.first().cloned());
        facts["nft_baseline_restored"] = json!(baseline_restored);
        facts["teardown_errors"] = json!(teardown_errors);
        facts["verdict"] = json!(verdict_error.is_none());
        facts["verdict_error"] = json!(verdict_error);
        Ok(facts)
    })
}

type LifecycleResources = (BTreeSet<u64>, usize, Vec<(u32, String)>);

/// A point-in-time view of this process only; the fd directory iterator is closed before sampling.
fn lifecycle_resources() -> Result<LifecycleResources> {
    let entries = fs::read_dir("/proc/self/fd")?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    let mut sockets = BTreeSet::new();
    let mut fds = 0;
    for path in entries {
        let target = match fs::read_link(path) {
            Ok(target) => target,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(Error::Io(error)),
        };
        fds += 1;
        if let Some(inode) = target
            .to_str()
            .and_then(|s| s.strip_prefix("socket:["))
            .and_then(|s| s.strip_suffix(']'))
            .and_then(|s| s.parse::<u64>().ok())
        {
            sockets.insert(inode);
        }
    }
    let mut threads = Vec::new();
    for entry in fs::read_dir("/proc/self/task")? {
        let entry = entry?;
        let tid = entry
            .file_name()
            .to_string_lossy()
            .parse::<u32>()
            .map_err(|_| Error::Invalid("LIFECYCLE_THREAD_ID_INVALID"))?;
        let name = match fs::read_to_string(entry.path().join("comm")) {
            Ok(name) => name.trim_end_matches('\n').to_string(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(Error::Io(error)),
        };
        threads.push((tid, name));
    }
    threads.sort_unstable_by_key(|(tid, _)| *tid);
    Ok((sockets, fds, threads))
}

fn lifecycle_resource_evidence(resources: &LifecycleResources) -> Value {
    json!({"fds": resources.1, "threads": resources.2.len(), "thread_details": resources.2,
        "sockets": resources.0.len(), "socket_inodes": resources.0})
}

/// Ten real mapping and lookup-worker lifecycles on one owned Node and one runtime.
#[test]
#[ignore = "requires owned client namespace and the harness stock gateway"]
fn owned_mapping_discovery_cycles_release_resources() -> Result<()> {
    let input = guard()?;
    let scratch = super::super::Scratch::new()?;
    let root = read_identity(&input, "root")?;
    run_case("lifecycle-cycles", || {
        let deadline = Instant::now() + Duration::from_secs(70);
        let (node, _) = member_at(&input, &scratch, &root, "a", &[addr(CLIENT, PORT_A)])?;
        let _key = super::super::protected_key(&scratch, node.trust.network)?;
        let mut nodes = vec![node];
        let pre_runtime = match lifecycle_resources() {
            Ok(resources) => resources,
            Err(error) => {
                return Ok(json!({"pre_runtime_resources": null,
                "post_runtime_resources": null, "verdict": false,
                "verdict_error": error.to_string(), "cleanup_errors": []}));
            }
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let initial = runtime
            .block_on(runtime.spawn_blocking(|| ()))
            .map_err(|_| Error::Invalid("LIFECYCLE_WARMUP_FAILED"))
            .and_then(|()| lifecycle_resources());
        let (mut baseline_sockets, mut baseline_fds, initial_threads) = match initial {
            Ok(resources) => resources,
            Err(error) => {
                runtime.shutdown_timeout(deadline.saturating_duration_since(Instant::now()));
                let post = lifecycle_resources();
                return Ok(
                    json!({"pre_runtime_resources": lifecycle_resource_evidence(&pre_runtime),
                    "post_runtime_resources": post.as_ref().ok().map(lifecycle_resource_evidence),
                    "verdict": false, "verdict_error": error.to_string(),
                    "cleanup_errors": post.err().map(|error| vec![error.to_string()]).unwrap_or_default()}),
                );
            }
        };
        let initial_resources = json!({"fds": baseline_fds, "threads": initial_threads.len(),
            "thread_details": initial_threads, "sockets": baseline_sockets.len(),
            "socket_inodes": baseline_sockets});
        let mut baseline_threads = initial_threads.len();
        let mut baseline_thread_details = initial_threads;
        let mut warmup = json!({"phase": "WARMUP", "cycle": 0, "completed": false});
        let mut warmup_completed = false;
        let mut rows = Vec::new();
        let mut previous_generation = 0;
        let mut completed_cycles = 0usize;
        let mut now = 0u64;
        let mut max_fds = baseline_fds;
        let mut max_threads = baseline_threads;
        let mut max_sockets = baseline_sockets.len();
        let mut cleanup_errors = Vec::new();
        let measured = (|| -> Result<()> {
            for cycle in 0..=10u64 {
                let row = if cycle == 0 {
                    &mut warmup
                } else {
                    rows.push(json!({"phase": "MEASURED", "cycle": cycle, "completed": false}));
                    rows.last_mut().expect("inserted")
                };
                // Keep the existing bounded waits wholly inside the case deadline.
                require(
                    deadline.saturating_duration_since(Instant::now()) >= OBSERVATION_WAIT,
                    "LIFECYCLE_DEADLINE",
                )?;
                nodes[0].enable_port_mapping(
                    GatewayBinding {
                        local_addr: CLIENT,
                        gateway_addr: GATEWAY,
                        interface: "veth-a".to_string(),
                    },
                    runtime.handle(),
                )?;
                wait_observation(&mut nodes, &runtime, &mut now)?;
                let mapping = nodes[0]
                    .port_mapping_observation()
                    .ok_or(Error::Invalid("LIFECYCLE_MAPPING_MISSING"))?;
                row["mapping_generation"] = json!(mapping.generation);
                row["mapping_local"] = json!(mapping.local.to_string());
                row["mapping_external"] = json!(mapping.external.to_string());
                require(
                    mapping.socket == 0
                        && mapping.local == SocketAddrV4::new(CLIENT, PORT_A)
                        && mapping.external.port() != 0
                        && mapping.generation > previous_generation,
                    "LIFECYCLE_MAPPING_UNEXPECTED",
                )?;
                previous_generation = mapping.generation;
                nodes[0].enable_discovery(
                    DiscoveryConfig {
                        secret: scratch.record(),
                        seeds: Vec::new(),
                        bootstrap: Vec::new(),
                        bootstrap_names: Vec::new(),
                        options: Default::default(),
                        source_socket: None,
                        announce: false,
                    },
                    runtime.handle(),
                )?;
                require(
                    deadline.saturating_duration_since(Instant::now()) >= DISCOVERY_WAIT,
                    "LIFECYCLE_DEADLINE",
                )?;
                wait_batch(&mut nodes, 0, &mut now)?;
                let discovery = nodes[0]
                    .discovery
                    .as_ref()
                    .ok_or(Error::Invalid("LIFECYCLE_DISCOVERY_MISSING"))?;
                let status = discovery.test_status();
                let batch = status
                    .6
                    .ok_or(Error::Invalid("LIFECYCLE_BATCH_NOT_OBSERVED"))?;
                row["discovery_lookup_error"] = json!(status.3);
                row["discovery_generation"] = json!(batch.0);
                row["discovery_batch"] = json!(batch.1);
                require(
                    status.2
                        && batch.1 > 0
                        && (status.3.is_none()
                            || status
                                .3
                                .is_some_and(|code| RENDEZVOUS_UNAVAILABLE_CODES.contains(&code))),
                    "LIFECYCLE_LOOKUP_NOT_COMPLETED",
                )?;
                let dht_local = nodes[0]
                    .discovery_local_addr()
                    .ok_or(Error::Invalid("LIFECYCLE_DHT_SOCKET_MISSING"))?;
                row["dht_local"] = json!(dht_local.to_string());
                let (active_sockets, active_fds, active_threads) = lifecycle_resources()?;
                max_fds = max_fds.max(active_fds);
                max_threads = max_threads.max(active_threads.len());
                max_sockets = max_sockets.max(active_sockets.len());
                row["active_fds"] = json!(active_fds);
                row["active_threads"] = json!(active_threads.len());
                row["active_thread_details"] = json!(active_threads);
                row["active_sockets"] = json!(active_sockets.len());
                require(
                    dht_local.ip() == &CLIENT
                        && dht_local.port() != 0
                        && dht_local.port() != PORT_A,
                    "LIFECYCLE_DHT_SOCKET_INVALID",
                )?;

                let mut first = Box::pin(nodes[0].disable_port_mapping());
                let mut second = Box::pin(nodes[0].disable_port_mapping());
                let cleanup = nodes[0].stop_discovery();
                let shared = cleanup.clone();
                let discovery_poll = {
                    let _entered = runtime.enter();
                    let mut cx = Context::from_waker(Waker::noop());
                    let first_pending = match first.as_mut().poll(&mut cx) {
                        Poll::Pending => {
                            row["mapping_first_poll"] = json!("PENDING");
                            true
                        }
                        Poll::Ready(Ok(())) => {
                            row["mapping_first_poll"] = json!("READY_OK");
                            false
                        }
                        Poll::Ready(Err(error)) => {
                            row["mapping_first_poll"] = json!(error.to_string());
                            false
                        }
                    };
                    let second_pending = match second.as_mut().poll(&mut cx) {
                        Poll::Pending => {
                            row["mapping_second_poll"] = json!("PENDING");
                            true
                        }
                        Poll::Ready(Ok(())) => {
                            row["mapping_second_poll"] = json!("READY_OK");
                            false
                        }
                        Poll::Ready(Err(error)) => {
                            row["mapping_second_poll"] = json!(error.to_string());
                            false
                        }
                    };
                    require(
                        first_pending && second_pending,
                        "LIFECYCLE_MAPPING_NOT_PENDING",
                    )?;
                    let mut wait = Box::pin(cleanup.wait());
                    match wait.as_mut().poll(&mut cx) {
                        Poll::Pending => "PENDING",
                        Poll::Ready(Ok(())) => "READY_OK",
                        Poll::Ready(Err(error)) => {
                            row["discovery_first_poll"] = json!(error.to_string());
                            cleanup_errors.push(error.to_string());
                            return Err(Error::Invalid("LIFECYCLE_DISCOVERY_POLL_FAILED"));
                        }
                    }
                };
                row["discovery_first_poll"] = json!(discovery_poll);
                drop(first);
                require(
                    nodes[0].port_mapping_observation().is_none(),
                    "LIFECYCLE_MAPPING_STILL_VISIBLE",
                )?;
                require_code(
                    nodes[0].enable_port_mapping(
                        GatewayBinding {
                            local_addr: CLIENT,
                            gateway_addr: GATEWAY,
                            interface: "veth-a".to_string(),
                        },
                        runtime.handle(),
                    ),
                    "PORT_MAPPING_CLEANUP_PENDING",
                    "LIFECYCLE_ENABLE_NOT_FENCED",
                )?;
                let remaining = deadline.saturating_duration_since(Instant::now());
                require(!remaining.is_zero(), "LIFECYCLE_DEADLINE")?;
                runtime
                    .block_on(async { tokio::time::timeout(remaining, second.as_mut()).await })
                    .map_err(|_| Error::Invalid("LIFECYCLE_MAPPING_JOIN_TIMEOUT"))??;
                row["mapping_join"] = json!("OK");
                let remaining = deadline.saturating_duration_since(Instant::now());
                require(!remaining.is_zero(), "LIFECYCLE_DEADLINE")?;
                runtime
                    .block_on(async { tokio::time::timeout(remaining, shared.wait()).await })
                    .map_err(|_| Error::Invalid("LIFECYCLE_DISCOVERY_JOIN_TIMEOUT"))??;
                row["discovery_join"] = json!("OK");
                now = now.saturating_add(1);
                nodes[0].poll(WALL + now / 1000, now)?;
                require(
                    nodes[0].port_mapping.is_none()
                        && nodes[0].port_mapping_observation().is_none()
                        && !nodes[0].discovery_enabled()
                        && !nodes[0].discovery_cleanup_pending()
                        && nodes[0].discovery_cleanup.is_none(),
                    "LIFECYCLE_SLOT_NOT_REAPED",
                )?;
                drop(std::net::UdpSocket::bind(dht_local)?);
                row["dht_socket_rebind"] = json!(true);
                // A bounded yield allows already-joined threads to leave /proc without changing limits.
                let stable_deadline = (Instant::now() + Duration::from_millis(500)).min(deadline);
                loop {
                    let (sockets, fds, threads) = lifecycle_resources()?;
                    max_fds = max_fds.max(fds);
                    max_threads = max_threads.max(threads.len());
                    max_sockets = max_sockets.max(sockets.len());
                    row["fds"] = json!(fds);
                    row["threads"] = json!(threads.len());
                    row["thread_details"] = json!(threads);
                    row["sockets"] = json!(sockets.len());
                    row["extra_socket_inodes"] =
                        json!(sockets.difference(&baseline_sockets).collect::<Vec<_>>());
                    row["missing_socket_inodes"] =
                        json!(baseline_sockets.difference(&sockets).collect::<Vec<_>>());
                    if sockets == baseline_sockets
                        && fds == baseline_fds
                        && (cycle == 0 || threads.len() == baseline_threads)
                    {
                        if cycle == 0 {
                            baseline_sockets = sockets;
                            baseline_fds = fds;
                            baseline_threads = threads.len();
                            baseline_thread_details = threads;
                            warmup_completed = true;
                        }
                        row["completed"] = json!(true);
                        break;
                    }
                    require(
                        Instant::now() < stable_deadline,
                        "LIFECYCLE_RESOURCES_NOT_BASELINE",
                    )?;
                    std::thread::yield_now();
                    runtime.block_on(tokio::task::yield_now());
                }
                if cycle != 0 {
                    completed_cycles += 1;
                }
            }
            Ok(())
        })();
        // Retry both owned stops on every error; a timed-out cleanup remains an explicit failure.
        {
            let mapping_cleanup = nodes[0].disable_port_mapping();
            let discovery_cleanup = nodes[0].stop_discovery();
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                cleanup_errors.push("LIFECYCLE_CLEANUP_DEADLINE".to_string());
            } else {
                match runtime
                    .block_on(async { tokio::time::timeout(remaining, mapping_cleanup).await })
                {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => cleanup_errors.push(error.to_string()),
                    Err(_) => cleanup_errors.push("LIFECYCLE_MAPPING_CLEANUP_TIMEOUT".to_string()),
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    cleanup_errors.push("LIFECYCLE_DISCOVERY_CLEANUP_DEADLINE".to_string());
                } else {
                    match runtime.block_on(async {
                        tokio::time::timeout(remaining, discovery_cleanup.wait()).await
                    }) {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => cleanup_errors.push(error.to_string()),
                        Err(_) => {
                            cleanup_errors.push("LIFECYCLE_DISCOVERY_CLEANUP_TIMEOUT".to_string())
                        }
                    }
                }
            }
            drop(discovery_cleanup);
        }
        if let Err(error) = nodes[0].poll(WALL + now / 1000, now) {
            cleanup_errors.push(error.to_string());
        }
        if nodes[0].port_mapping.is_some()
            || nodes[0].discovery_enabled()
            || nodes[0].discovery_cleanup_pending()
            || nodes[0].discovery_cleanup.is_some()
        {
            cleanup_errors.push("LIFECYCLE_CLEANUP_SLOT_REMAINS".to_string());
        }
        let final_resources = match lifecycle_resources() {
            Ok((sockets, fds, threads)) => {
                max_fds = max_fds.max(fds);
                max_threads = max_threads.max(threads.len());
                max_sockets = max_sockets.max(sockets.len());
                if sockets != baseline_sockets
                    || fds != baseline_fds
                    || (warmup_completed && threads.len() != baseline_threads)
                {
                    cleanup_errors.push("LIFECYCLE_FINAL_RESOURCES_NOT_BASELINE".to_string());
                }
                json!({"fds": fds, "threads": threads.len(), "thread_details": threads,
                    "sockets": sockets.len(),
                    "extra_socket_inodes": sockets.difference(&baseline_sockets).collect::<Vec<_>>(),
                    "missing_socket_inodes": baseline_sockets.difference(&sockets).collect::<Vec<_>>()})
            }
            Err(error) => {
                cleanup_errors.push(error.to_string());
                Value::Null
            }
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            cleanup_errors.push("LIFECYCLE_RUNTIME_SHUTDOWN_DEADLINE".to_string());
        }
        runtime.shutdown_timeout(remaining);
        let post_runtime = match lifecycle_resources() {
            Ok(resources) => {
                if resources != pre_runtime {
                    cleanup_errors.push("LIFECYCLE_POST_RUNTIME_NOT_BASELINE".to_string());
                }
                lifecycle_resource_evidence(&resources)
            }
            Err(error) => {
                cleanup_errors.push(error.to_string());
                Value::Null
            }
        };
        let primary = measured.err().map(|error| error.to_string());
        let verdict_error = primary.clone().or_else(|| cleanup_errors.first().cloned());
        let evidence = json!({
            "pre_runtime_resources": lifecycle_resource_evidence(&pre_runtime),
            "post_runtime_resources": post_runtime,
            "warmup": warmup, "initial_resources": initial_resources,
            "cycles": rows, "completed_cycles": completed_cycles,
            "final_resources": final_resources,
            "baseline": if warmup_completed { json!({"fds": baseline_fds, "threads": baseline_threads,
                         "thread_details": baseline_thread_details,
                         "sockets": baseline_sockets.len(), "socket_inodes": baseline_sockets}) }
                         else { Value::Null },
            "max": {"fds": max_fds, "threads": max_threads, "sockets": max_sockets},
            "queue_depth": "NOT_MEASURED", "active_tasks": "NOT_MEASURED",
            "discovery_queue_capacity": 8, "mapping_queue_capacity": 8,
            "gateway_release": "bounded_attempt_remote_lease_not_measured",
            "socket_inode_reuse": "may_underreport",
            "primary_error": primary, "cleanup_errors": cleanup_errors,
            "verdict": verdict_error.is_none(), "verdict_error": verdict_error,
        });
        Ok(evidence)
    })
}

#[test]
#[ignore = "requires owned four-namespace fixture whose mapping gateway never answers"]
fn owned_refused_mapping_leaves_relay_data_intact() -> Result<()> {
    let input = guard()?;
    let owned = Owned::new()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let scratch = super::super::Scratch::new()?;
    let root = read_identity(&input, "root")?;
    run_case("refused-mapping", || {
        // The client Node lives in this process's own namespace, the relay in the witness one: the
        // refusal must leave the one hop that authenticated before it as it was.
        let (a, a_ticket) = member_at(&input, &scratch, &root, "a", &[addr(CLIENT, PORT_A)])?;
        let (r, r_ticket) = {
            let _witness = owned.enter(&owned.witness)?;
            member_at(&input, &scratch, &root, "relay", &[addr(WITNESS, PORT_R)])?
        };
        owned.confirmed()?;
        let mut nodes = vec![a, r];
        let (a_id, r_id) = (nodes[0].id(), nodes[1].id());
        let relay = SocketAddr::V4(SocketAddrV4::new(WITNESS, PORT_R));
        nodes[0].add_bootstrap(r_ticket, vec![relay], WALL, 0)?;
        nodes[1].admit_member_ticket(a_ticket, WALL, 0)?;
        // The NAT'd client is the only side that can start: the relay answers the tuple it receives.
        nodes[0].begin_neighbor(r_id, WALL, 0)?;
        let hops_ready = |nodes: &[Node]| {
            nodes[0].neighbor_epoch(r_id).is_some() && nodes[1].neighbor_epoch(a_id).is_some()
        };
        // Real kernel hops answer asynchronously, so the wait owns the clock it pumps forward.
        let mut now = 0u64;
        let start = Instant::now();
        let deadline = start + OBSERVATION_WAIT;
        while Instant::now() < deadline && !hops_ready(&nodes) {
            now = advance(0, start);
            pump(&mut nodes, now)?;
            std::thread::sleep(Duration::from_millis(20));
        }
        if !hops_ready(&nodes) {
            println!(
                "NETWORK_DIAG {}",
                json!({
                    "a_hop_epoch": nodes[0].neighbor_epoch(r_id).is_some(),
                    "relay_hop_epoch": nodes[1].neighbor_epoch(a_id).is_some(),
                    "a_diagnose": nodes[0].diagnose(),
                    "relay_diagnose": nodes[1].diagnose(),
                })
            );
        }
        require(hops_ready(&nodes), "NETWORK_HOP_NOT_READY")?;
        session(&mut nodes, 0, 1, now)?;
        let route = path(&mut nodes, &[0, 1], now)?;
        let epoch = nodes[0].session_epoch(r_id);
        let hop = nodes[0].neighbor_epoch(r_id);
        let before = nodes[0].path_transport(route, false, now)?;
        require(before.remote_addr == relay, "NETWORK_RELAY_TUPLE_NOT_USED")?;
        // Baseline: the authenticated relay already carries A before any mapping is requested.
        let first = ipv4(b"relay before refused mapping");
        let baseline = nodes[0].send_ip(route, &first, 8, None, now)?;
        pump(&mut nodes, now)?;
        let before_delivered = nodes[1]
            .receive_ip()
            .is_some_and(|received| received.packet == first);
        require(before_delivered, "NETWORK_RELAY_DATA")?;

        // The binding keeps the real default gateway, so the kernel binding validates, and no daemon
        // listens on it: the request is really sent and never answered.
        let binding = GatewayBinding {
            local_addr: CLIENT,
            gateway_addr: GATEWAY,
            interface: "veth-a".to_string(),
        };
        if let Err(error) = nodes[0].enable_port_mapping(binding, runtime.handle()) {
            // The binding-error half is legacy evidence, not this case: an enable that fails anyway
            // is printed with its own code instead of being read as a timeout.
            println!(
                "NETWORK_DIAG {}",
                json!({"enable_error": error.to_string()})
            );
            return Err(error);
        }
        // One monotonic clock again: the refusal wait only moves the Node clock forward.
        let base = now;
        let start = Instant::now();
        let deadline = start + OBSERVATION_WAIT;
        let mut observed = false;
        while Instant::now() < deadline && !observed {
            now = advance(base, start);
            pump(&mut nodes, now)?;
            observed = nodes[0].port_mapping_observation().is_some();
            runtime.block_on(async { tokio::time::sleep(Duration::from_millis(20)).await });
        }
        // Read every fact before the teardown, so a negative case keeps all of them.
        let slot_present = nodes[0].port_mapping.is_some();
        let mapping_absent = nodes[0].port_mapping_observation().is_none();
        let failure = mapping_failure_evidence(&nodes[0]);
        if observed || !slot_present {
            println!(
                "NETWORK_DIAG {}",
                json!({
                    "observation_after_refusal": observed,
                    "mapping_slot_present": slot_present,
                    "refusal": failure,
                })
            );
        }
        require(!observed, "NETWORK_REFUSED_MAPPING_OBSERVED")?;
        require(slot_present, "NETWORK_MAPPING_SLOT_LOST")?;

        // The mapping is not a transport: the very same hop/session/path keeps carrying DATA.
        let second = ipv4(b"relay after refused mapping");
        let after = nodes[0].send_ip(route, &second, 8, None, now)?;
        pump(&mut nodes, now)?;
        let delivered = nodes[1]
            .receive_ip()
            .is_some_and(|received| received.packet == second);
        require(delivered, "NETWORK_RELAY_DATA_AFTER_REFUSAL")?;
        let transport = nodes[0].path_transport(route, false, now)?;
        let transport_unchanged = transport.kind == TransportKind::Udp4
            && transport.remote_addr == before.remote_addr
            && transport.socket == before.socket
            && transport.hop_epoch == before.hop_epoch
            && transport.epoch == before.epoch;
        let session_epoch_unchanged = nodes[0].session_epoch(r_id) == epoch;
        let hop_epoch_unchanged = nodes[0].neighbor_epoch(r_id) == hop;
        let counter_advanced = bee_wire::DataHeader::decode(&after)?.counter
            > bee_wire::DataHeader::decode(&baseline)?.counter;
        require(transport_unchanged, "NETWORK_RELAY_CONTEXT_RESET")?;
        require(session_epoch_unchanged, "NETWORK_SESSION_EPOCH_RESET")?;
        require(hop_epoch_unchanged, "NETWORK_HOP_EPOCH_RESET")?;
        require(counter_advanced, "NETWORK_COUNTER_RESET")?;

        runtime.block_on(nodes[0].disable_port_mapping())?;
        pump(&mut nodes, now)?;
        let cleaned =
            nodes[0].port_mapping_observation().is_none() && nodes[0].port_mapping.is_none();
        require(cleaned, "NETWORK_MAPPING_CLEANUP")?;
        Ok(json!({
            "relay_tuple": relay.to_string(),
            "gateway_target": GATEWAY.to_string(),
            "mapping_absent": mapping_absent,
            "mapping_slot_present": slot_present,
            "mapping_failure_evidence": failure,
            // An unanswered request grants nothing, so there is no lease to report.
            "mapping_lease": Value::Null,
            // Kernel DNAT rules are the runner's own measurement, never this Node's.
            "mapping_kernel_rules_status": "NOT_OBSERVED_BY_NODE",
            "data_before_refusal": before_delivered,
            "data_after_refusal": delivered,
            "transport_unchanged": transport_unchanged,
            "session_epoch_unchanged": session_epoch_unchanged,
            "hop_epoch_unchanged": hop_epoch_unchanged,
            "counter_advanced": counter_advanced,
            "mapping_cleanup": cleaned,
        }))
    })
}

#[test]
#[ignore = "requires owned second-egress DHT fixture"]
fn owned_second_egress_dht_wan_refuses_the_mapped_tuple_before_any_put() -> Result<()> {
    let input = guard()?;
    let owned = Owned::new()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let scratch = super::super::Scratch::new()?;
    let root = read_identity(&input, "root")?;
    run_case("dht-wan-mismatch", || {
        let (a, _ticket) = member_at(&input, &scratch, &root, "a", &[addr(CLIENT, PORT_A)])?;
        let key = super::super::protected_key(&scratch, a.trust.network)?;
        // The private routers live in the witness namespace and only the second egress reaches them.
        let testnet = {
            let _witness = owned.enter(&owned.witness)?;
            Testnet::builder(3)
                .bind_address(DHT_WITNESS)
                .build()
                .map_err(|_| Error::Invalid("NETWORK_TESTNET_BUILD"))?
        };
        owned.confirmed()?;
        let bootstrap: Vec<SocketAddrV4> = testnet
            .bootstrap
            .iter()
            .map(|address| address.parse::<SocketAddrV4>())
            .collect::<std::result::Result<_, _>>()
            .map_err(|_| Error::Invalid("NETWORK_DHT_BOOTSTRAP"))?;
        require(
            !bootstrap.is_empty() && bootstrap.iter().all(|router| router.ip() == &DHT_WITNESS),
            "NETWORK_DHT_BOOTSTRAP_SCOPE",
        )?;
        // The mesh socket keeps the single mesh default route; the DHT reaches WAN2 through the
        // per-destination route only, so the SDK's one-WAN rule is not weakened.
        let backend = DhtBackend::open(CLIENT, &bootstrap)?;
        super::super::settle();
        let mut nodes = vec![a];
        // Every fact is collected before the teardown, so a failed check can neither skip the
        // teardown nor lose what was already measured.
        let mut facts = json!({});
        // One monotonic case clock: the waits below only ever move the Node clock forward.
        let mut now = 0u64;
        let mut worker_outcome = None;
        let measured = (|| -> Result<()> {
            // The announce gate compares the mapping against the address the SDK learned from
            // completed responses, and one vote is already an answer. A lookup that ends before
            // its responders answer therefore votes nothing, and every later refusal can only be
            // `DHT_WAN_UNKNOWN`. So the lookup is repeated inside the existing discovery budget
            // until a real vote exists, and the announce never runs ahead of it.
            //
            // `shortcut:` a single pass is not enough and there is no vote-count getter in this
            // API, so `test_wan_observed` is the only signal; upgrade when the backend exposes the
            // learned address itself.
            let started = Instant::now();
            let mut attempts = 0u32;
            let mut wan_observed = false;
            while !wan_observed && started.elapsed() < DISCOVERY_WAIT {
                backend.lookup(key)?;
                attempts += 1;
                wan_observed = backend.test_wan_observed()?;
            }
            // Side evidence only: it says whether the SDK learned a public address, never which one.
            facts["dht_wan_observed"] = json!(wan_observed);
            facts["dht_wan_lookup_attempts"] = json!(attempts);
            // Without a vote the refusal cannot be a mismatch, so this case fails here with the
            // attempt count instead of announcing against an address it never learned.
            if !wan_observed {
                println!(
                    "NETWORK_DIAG {}",
                    json!({
                        "dht_wan_observed": wan_observed,
                        "dht_wan_lookup_attempts": attempts,
                        "dht_local": backend.local_addr().to_string(),
                    })
                );
            }
            require(wan_observed, "NETWORK_DHT_WAN_NOT_OBSERVED")?;
            nodes[0].enable_port_mapping(
                GatewayBinding {
                    local_addr: CLIENT,
                    gateway_addr: GATEWAY,
                    interface: "veth-a".to_string(),
                },
                runtime.handle(),
            )?;
            wait_observation(&mut nodes, &runtime, &mut now)?;
            let observation = nodes[0]
                .port_mapping_observation()
                .ok_or(Error::Invalid("NETWORK_MAPPING_NO_OBSERVATION"))?;
            require(
                observation.external.ip() == &WAN1 && observation.external.ip() != &WAN2,
                "NETWORK_MAPPING_WAN",
            )?;
            require(
                observation.reachable == Reachability::Unknown,
                "NETWORK_MAPPING_REACHABILITY",
            )?;
            facts["mapping_external"] = json!(observation.external.to_string());
            facts["mapping_reachability"] = json!("UNKNOWN");
            // `verify_announce` runs before the SDK PUT, so a refusal here is already the no-PUT path.
            let refusal = match backend.announce(key, observation.external) {
                Ok(()) => return Err(Error::Invalid("NETWORK_ANNOUNCE_ACCEPTED_WRONG_WAN")),
                Err(Error::Invalid(code)) => code,
                Err(error) => return Err(error),
            };
            require(
                matches!(refusal, "DHT_WAN_MISMATCH" | "DHT_WAN_UNKNOWN"),
                "NETWORK_ANNOUNCE_NOT_REFUSED",
            )?;
            facts["announce_refusal"] = json!(refusal);
            // A refused announce publishes nothing; this lookup is corroboration, not a wire capture.
            let contains = backend.lookup(key)?.contains(&observation.external);
            facts["lookup_contains_refused_tuple"] = json!(contains);
            // A tuple the lookup does not return is absence of evidence only: no wire capture exists,
            // so this field never claims that a PUT was seen or that none was sent.
            facts["lookup_contains_refused_tuple_status"] = json!("ABSENCE_ONLY");

            // The production announcement path must refuse the same tuple without creating a peer.
            let options = DiscoveryConfig {
                secret: scratch.record(),
                seeds: Vec::new(),
                bootstrap: bootstrap.clone(),
                bootstrap_names: Vec::new(),
                options: Default::default(),
                source_socket: None,
                announce: true,
            };
            nodes[0].enable_discovery(options, runtime.handle())?;
            let start = Instant::now();
            let base = now;
            let deadline = start + DISCOVERY_WAIT;
            let approval = loop {
                now = advance(base, start);
                pump(&mut nodes, now)?;
                require(Instant::now() < deadline, "NETWORK_DISCOVERY_NO_APPROVAL")?;
                if let Some(approval) = nodes[0].discovery.as_ref().and_then(|d| d.test_approval())
                {
                    require(
                        approval.external == observation.external,
                        "NETWORK_DISCOVERY_WRONG_APPROVAL",
                    )?;
                    break approval;
                }
                runtime.block_on(async { tokio::time::sleep(Duration::from_millis(20)).await });
            };
            let previous = nodes[0]
                .discovery
                .as_ref()
                .and_then(|discovery| discovery.test_batches())
                .unwrap_or(0);
            let handle = nodes[0]
                .discovery
                .as_mut()
                .expect("enabled")
                .test_tracked_cycle()?;
            let mut cycle_ready = false;
            while Instant::now() < deadline {
                now = advance(base, start);
                pump(&mut nodes, now)?;
                if Instant::now() >= deadline {
                    break;
                }
                if worker_outcome.is_none() {
                    let outcome = nodes[0]
                        .discovery
                        .as_mut()
                        .expect("enabled")
                        .test_announce_result(handle.clone(), approval);
                    worker_outcome = before_deadline(Instant::now(), deadline, outcome);
                }
                let sequence = nodes[0]
                    .discovery
                    .as_ref()
                    .and_then(|discovery| discovery.test_batches());
                cycle_ready = tracked_cycle_ready(
                    Instant::now(),
                    deadline,
                    worker_outcome.as_ref(),
                    previous,
                    sequence,
                );
                if cycle_ready {
                    break;
                }
                runtime.block_on(async { tokio::time::sleep(Duration::from_millis(20)).await });
            }
            require(cycle_ready, "NETWORK_DISCOVERY_CYCLE_INCOMPLETE")?;
            let dht_local = nodes[0]
                .discovery_local_addr()
                .ok_or(Error::Invalid("NETWORK_DHT_SOCKET"))?;
            require(
                dht_local.port() != PORT_A && nodes[0].transports.neighbors.is_empty(),
                "NETWORK_DISCOVERY_CREATED_PEER",
            )?;
            require(!contains, "NETWORK_ANNOUNCE_VISIBLE")?;
            facts["dht_local"] = json!(dht_local.to_string());
            Ok(())
        })();

        // Diagnostics and teardown run on both paths, in the order the case budget expects.
        let mut diagnostics = discovery_diagnostics(&nodes[0]);
        let (attempt, reason) = worker_attempt(worker_outcome.as_ref());
        diagnostics["worker_attempt"] = json!(attempt);
        diagnostics["worker_attempt_reason"] = json!(reason);
        facts["node_announce_error"] = diagnostics["announce_error"].clone();
        // The current diagnostics cannot correlate a worker outcome with the requested cycle.
        facts["worker_attempt"] = diagnostics["worker_attempt"].clone();
        facts["worker_attempt_reason"] = diagnostics["worker_attempt_reason"].clone();
        facts["diagnostics"] = diagnostics;
        let mut teardown_errors: Vec<String> = Vec::new();
        // End discovery exactly the way the fixtures that already enable and close it do: the stop is
        // the ticket's synchronous signal (`automatic_join_tests`, `discovery_tests`), and the
        // confirmed close is that ticket's bounded join, awaited on this runtime before the runtime
        // is shut down (`perf_tests::owned_mode`). The join is the part that needs the runtime: the
        // worker is a blocking task of this same runtime, its five-second budget is served by the
        // runtime timer, and the Node stays pollable meanwhile, so the wait is awaited in `block_on`
        // and never observed from the test thread. An expired budget is kept as the teardown error
        // it is, so a close that cannot finish still fails this case instead of reading as a pass.
        let discovery_cleanup = nodes[0].stop_discovery();
        if let Err(error) = runtime.block_on(discovery_cleanup.wait()) {
            teardown_errors.push(error.to_string());
        }
        if let Err(error) = runtime.block_on(nodes[0].disable_port_mapping()) {
            teardown_errors.push(error.to_string());
        }
        if let Err(error) = pump(&mut nodes, now) {
            teardown_errors.push(error.to_string());
        }
        if let Err(error) = backend.close() {
            teardown_errors.push(error.to_string());
        }
        drop(testnet);
        // The worker thread owns the last SDK drop, which is unbounded in the product; a bounded
        // runtime shutdown keeps a stuck close from outliving the case budget instead of waiting.
        runtime.shutdown_timeout(Duration::from_secs(5));
        facts["teardown_errors"] = json!(teardown_errors);

        // Only a real mismatch proves that the backend learned a WAN different from the mapping; an
        // unknown WAN is still a refusal, but it is not this case's fact and must not pass.
        let refusal = facts["announce_refusal"]
            .as_str()
            .unwrap_or("NONE")
            .to_string();
        let teardown_error = facts["teardown_errors"]
            .get(0)
            .and_then(Value::as_str)
            .map(|code| code.to_string());
        // A refusal whose only open question is the cause keeps every measured field: the announce
        // really returned an error, the worker really reported it, and the mapping really answered
        // WAN1 as UNKNOWN. Any other obstacle still makes the case a plain failure.
        let cause_unproven = measured.is_ok()
            && facts["diagnostics"]["worker_attempt"] == json!(WORKER_ATTEMPT_REFUSED)
            && teardown_error.is_none()
            && refusal == "DHT_WAN_UNKNOWN";
        let verdict_error = if let Err(error) = &measured {
            json!(error.to_string())
        } else if facts["diagnostics"]["worker_attempt"] == json!(WORKER_ATTEMPT_FAILED) {
            json!("NETWORK_DISCOVERY_CYCLE_OUTCOME_UNPROVEN")
        } else if facts["diagnostics"]["worker_attempt_reason"] != json!("DHT_WAN_MISMATCH") {
            json!("NETWORK_WORKER_WAN_MISMATCH_NOT_PROVEN")
        } else if let Some(code) = teardown_error {
            json!(code)
        } else if cause_unproven {
            json!(format!("NETWORK_REFUSAL_CAUSE_UNPROVEN:{refusal}"))
        } else if refusal != "DHT_WAN_MISMATCH" {
            json!(format!("NETWORK_DHT_WAN_NOT_PROVEN:{refusal}"))
        } else {
            Value::Null
        };
        // The refusal state is a fact of its own, so neither an unknown cause nor a proven mismatch
        // can ever be read as the other one.
        let refusal_cause = if verdict_error.is_null() {
            REFUSAL_PROVEN_CAUSE_MISMATCH
        } else if cause_unproven {
            REFUSAL_PROVEN_CAUSE_UNPROVEN
        } else {
            REFUSAL_CAUSE_NOT_PROVEN
        };
        facts["refusal_cause"] = json!(refusal_cause);
        // The record is never a pass: it is `FAILED` or the unproven-cause status, and only now
        // carries every field it measured.
        facts["observed_wan_ip"] = Value::Null;
        facts["observed_wan_ip_status"] = json!("NOT_EXPOSED_BY_API");
        facts["intended_dht_source_wan"] = json!(WAN2.to_string());
        facts["verdict"] = json!(verdict_error.is_null());
        facts["verdict_error"] = verdict_error;
        Ok(facts)
    })
}

/// A join behind hard NAT must fail explicitly if its only rendezvous is unreachable.
///
/// A is the client behind this fixture's home NAT and never asks for a mapping, the one JOIN target
/// is a real member on the carrier side (where the fixture has no inbound forward and no DNAT), and
/// the only DHT router is a client-LAN address this run never binds. So the JOIN holds an admitted
/// target and no way at all to learn an address, which must end in the discovery's own no-result
/// code plus no Neighbor, Hop key, Session, Path, route or mapping tuple on either end.
///
/// `shortcut:` the SDK reports the same two codes for an unreachable router and for a reachable one
/// without peers, so this case cannot name the cause; `worker_wan_observed` is its closest evidence
/// that no router ever answered. A dedicated "no reachable rendezvous" code would have to come from
/// the product, so none is invented here.
#[test]
#[ignore = "requires owned hard-NAT fixture without a reachable rendezvous"]
fn owned_hard_nat_without_reachable_rendezvous_fails_explicitly() -> Result<()> {
    let input = guard()?;
    let owned = Owned::new()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let scratch = super::super::Scratch::new()?;
    let root = read_identity(&input, "root")?;
    run_case("hard-nat-no-rendezvous", || {
        // `guard` already proved the only default route leaves through `veth-a`, so A is a real
        // client of this home NAT; nothing below ever asks for a mapping for it.
        let (a, _) = member_at(&input, &scratch, &root, "a", &[addr(CLIENT, PORT_A)])?;
        // The JOIN target is a real member of this Root on the carrier side of the same NAT.
        let (b, b_ticket) = {
            let _witness = owned.enter(&owned.witness)?;
            member_at(&input, &scratch, &root, "b", &[addr(WITNESS, PORT_B)])?
        };
        owned.confirmed()?;
        let mut nodes = vec![a, b];
        let (a_id, b_id) = (nodes[0].id(), nodes[1].id());
        // A missing record would make this case a setup failure instead of the fact it measures.
        let _key = super::super::protected_key(&scratch, nodes[0].trust.network)?;
        let seeds_path =
            super::super::protected_seeds::seed_file(&scratch, &nodes[0], &[b_ticket])?;
        let seeds = DiscoverySeeds::load(&seeds_path, nodes[0].trust.network, a_id)?;
        // The one bootstrap entry is a client-LAN address no host of this run binds.
        let rendezvous = SocketAddrV4::new(RENDEZVOUS, PORT_RENDEZVOUS);
        let mut options = super::super::protected_seeds::config(&scratch, vec![rendezvous]);
        options.seeds = vec![b_id];
        let mut now = 0u64;
        let measured = (|| -> Result<()> {
            nodes[0].enable_discovery_with_seeds(seeds, options, runtime.handle(), WALL, 0)?;
            // The seed ticket was really admitted, so a pass here is never "nothing to join".
            require(
                nodes[0].member_count() == Some(2),
                "NETWORK_NO_RENDEZVOUS_SEED_NOT_ADMITTED",
            )?;
            require(
                nodes[0].transports.neighbors.is_empty() && nodes[0].path_runtime.routes.is_empty(),
                "NETWORK_NO_RENDEZVOUS_ENABLE_CREATED_PEER",
            )?;
            // One completed cycle inside the existing discovery budget is all this case waits for.
            wait_batch(&mut nodes, 0, &mut now)
        })();
        // Every fact is read before the teardown, so a negative verdict still keeps all of them.
        let diagnostics = discovery_diagnostics(&nodes[0]);
        let code = diagnostics["lookup_error"].as_str().map(str::to_owned);
        let artifacts = [
            (
                "neighbor_epoch",
                usize::from(nodes[0].neighbor_epoch(b_id).is_some()),
            ),
            (
                "session_epoch",
                usize::from(nodes[0].session_epoch(b_id).is_some()),
            ),
            ("neighbors", nodes[0].transports.neighbors.len()),
            ("sessions", nodes[0].session_engine.sessions.len()),
            ("hop_keys", nodes[0].session_engine.hop_keys.len()),
            ("routes", nodes[0].path_runtime.routes.len()),
            ("paths", nodes[0].path_runtime.paths.path_count()),
            ("handshakes", nodes[0].session_engine.handshakes.len()),
            (
                "peer_neighbor_epoch",
                usize::from(nodes[1].neighbor_epoch(a_id).is_some()),
            ),
            ("peer_neighbors", nodes[1].transports.neighbors.len()),
            ("peer_sessions", nodes[1].session_engine.sessions.len()),
            ("peer_hop_keys", nodes[1].session_engine.hop_keys.len()),
        ];
        // No mapping was ever requested, so nothing was punched open and no tuple exists that a
        // direct attempt could have been reported against.
        let mapped =
            nodes[0].port_mapping.is_some() || nodes[0].port_mapping_observation().is_some();
        let cleanup = nodes[0].stop_discovery();
        let mut teardown_errors: Vec<String> = Vec::new();
        if let Err(error) = runtime.block_on(cleanup.wait()) {
            teardown_errors.push(error.to_string());
        }
        // The worker owns the last SDK drop, which is unbounded in the product: a bounded shutdown
        // keeps a stuck close inside the case budget instead of outliving it.
        runtime.shutdown_timeout(Duration::from_secs(5));
        let verdict_error = if let Err(error) = &measured {
            json!(error.to_string())
        } else if let Some(error) = teardown_errors.first() {
            json!(error)
        } else if join_failed_without_any_path(code.as_deref(), &artifacts, mapped) {
            Value::Null
        } else {
            // The record itself names the missing fact; it never falls back to a pass.
            json!("NETWORK_NO_RENDEZVOUS_NOT_AN_EXPLICIT_FAILURE")
        };
        Ok(json!({
            "rendezvous": rendezvous.to_string(),
            "rendezvous_source": "fixture client LAN, bound by no host of this run",
            "join_targets": nodes[0].member_count(),
            "discovery_error": code,
            "worker_wan_observed": diagnostics["worker_wan_observed"].clone(),
            "discovery_drops": diagnostics["discovery_drops"].clone(),
            "path_artifacts": artifacts,
            "mapping_published": mapped,
            "teardown_errors": teardown_errors,
            "verdict": verdict_error.is_null(),
            "verdict_error": verdict_error,
        }))
    })
}

#[test]
#[ignore = "requires owned IPv6 ULA fixture"]
fn owned_ipv6_transport_stays_active_across_a_real_mapping_cycle() -> Result<()> {
    let input = guard()?;
    let owned = Owned::new()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let scratch = super::super::Scratch::new()?;
    let root = read_identity(&input, "root")?;
    run_case("ipv6-active", || {
        let (a, a_ticket) = member_at(
            &input,
            &scratch,
            &root,
            "a",
            &[addr(CLIENT, PORT_A), addr6(ULA_A, PORT_A)],
        )?;
        // Both families are real sockets of one legal member Node; B is only reachable on-link.
        let (b, b_ticket) = {
            let _witness = owned.enter(&owned.witness)?;
            member_at(&input, &scratch, &root, "b", &[addr6(ULA_B, PORT_B)])?
        };
        owned.confirmed()?;
        let mut nodes = vec![a, b];
        let (a_id, b_id) = (nodes[0].id(), nodes[1].id());
        let v6 = family_index(&families(&nodes[0].addresses()?), true)?;
        require(v6 == 1, "NETWORK_IPV6_SOCKET_INDEX")?;
        let peer_v6 = SocketAddr::V6(std::net::SocketAddrV6::new(ULA_B, PORT_B, 0, 0));
        nodes[0].add_bootstrap(b_ticket, vec![peer_v6], WALL, 0)?;
        nodes[1].admit_member_ticket(a_ticket, WALL, 0)?;
        // The explicit socket keeps the handshake on the IPv6 transport, not on the IPv4 one.
        nodes[0].begin_neighbor_on(b_id, v6, peer_v6, WALL, 0)?;
        pump(&mut nodes, 0)?;
        let hop = nodes[0]
            .neighbor_epoch(b_id)
            .ok_or(Error::Invalid("NETWORK_IPV6_HOP"))?;
        require(
            nodes[1].neighbor_epoch(a_id) == Some(hop),
            "NETWORK_IPV6_HOP",
        )?;
        session(&mut nodes, 0, 1, 0)?;
        let route = path(&mut nodes, &[0, 1], 0)?;
        let ready = nodes[0].path_transport(route, true, 0)?;
        require(
            ready.kind == TransportKind::Udp6
                && ready.socket == v6
                && ready.remote_addr == peer_v6
                && ready.hop_epoch == hop,
            "NETWORK_IPV6_TRANSPORT",
        )?;
        let epoch = ready.epoch;
        let first = nodes[0].send_ip(route, &ipv6(b"ULA DATA before mapping"), 8, Some(true), 0)?;
        pump(&mut nodes, 0)?;
        require(
            nodes[1]
                .receive_ip()
                .is_some_and(|received| received.packet == ipv6(b"ULA DATA before mapping")),
            "NETWORK_IPV6_DATA",
        )?;

        nodes[0].enable_port_mapping(
            GatewayBinding {
                local_addr: CLIENT,
                gateway_addr: GATEWAY,
                interface: "veth-a".to_string(),
            },
            runtime.handle(),
        )?;
        // One monotonic case clock: the mapping wait below only ever moves the Node clock forward.
        let mut now = 0u64;
        wait_observation(&mut nodes, &runtime, &mut now)?;
        let observation = nodes[0]
            .port_mapping_observation()
            .ok_or(Error::Invalid("NETWORK_MAPPING_NO_OBSERVATION"))?;
        // The backend maps the one IPv4 mesh socket; the IPv6 socket is never its target.
        require(
            observation.socket == 0
                && observation.local == SocketAddrV4::new(CLIENT, PORT_A)
                && observation.reachable == Reachability::Unknown,
            "NETWORK_MAPPING_WRONG_SOCKET",
        )?;
        let local = observation.local.to_string();
        // Both socket indices come from real observations: the mapped IPv4 socket and the v6 transport.
        let mapping_socket = observation.socket;
        runtime.block_on(nodes[0].disable_port_mapping())?;
        pump(&mut nodes, now)?;
        require(
            nodes[0].port_mapping_observation().is_none() && nodes[0].port_mapping.is_none(),
            "NETWORK_MAPPING_CLEANUP",
        )?;

        // The IPv6 transport, its Hop/Session epoch and the path all survive the mapping cycle.
        let second =
            nodes[0].send_ip(route, &ipv6(b"ULA DATA after mapping"), 8, Some(true), now)?;
        pump(&mut nodes, now)?;
        require(
            nodes[1]
                .receive_ip()
                .is_some_and(|received| received.packet == ipv6(b"ULA DATA after mapping")),
            "NETWORK_IPV6_DATA_AFTER_MAPPING",
        )?;
        let after = nodes[0].path_transport(route, true, now)?;
        require(
            after.kind == TransportKind::Udp6
                && after.socket == ready.socket
                && after.remote_addr == ready.remote_addr
                && after.epoch == epoch
                && after.hop_epoch == hop
                && nodes[0].is_active(route, now),
            "NETWORK_IPV6_CONTEXT_RESET",
        )?;
        require(
            bee_wire::DataHeader::decode(&second)?.counter
                > bee_wire::DataHeader::decode(&first)?.counter,
            "NETWORK_COUNTER_RESET",
        )?;
        Ok(json!({
            "transport_kind": "UDP6",
            "socket_index": after.socket,
            "ipv6_transport_socket": after.socket,
            "mapping_local": local,
            "mapping_socket": mapping_socket,
            "session_epoch_unchanged": after.epoch == epoch,
            "hop_epoch_unchanged": after.hop_epoch == hop,
            "path_active": true,
        }))
    })
}

/// SEC-01 ingress: an unauthenticated peer of this run never becomes a Neighbor of the bound Node.
///
/// The target is a real `bind_member` Node of the owned client namespace, bound to a real UDP socket.
/// The unauthorized peer is a second real Node of the same process: it names A in its own `Trust`
/// while A's member table never names it, so its production-encoded NeighborAuth step 1 arrives on
/// A's real socket. A must answer the Cookie challenge, validate the answer and still refuse the
/// handshake; the only progress this case accepts is that refusal in A's own stats.
///
/// `shortcut:` `INSUFFICIENT_API` for a host-level injector: the lab exposes no public raw-datagram
/// path into an already bound socket (`transmit_bytes` is crate-private, `datagram` is test-only),
/// so the unauthorized frame is produced by a Node instead of a bare socket. Every admission step
/// still runs for real, in order, on the socket (`Cookie` challenge -> validation -> signature ->
/// membership), so no ACL entry is bypassed; a public injector would only replace the sender. When
/// one exists, feed the identical bytes from a non-Node socket instead.
#[test]
#[ignore = "requires the owned network matrix runner"]
fn owned_unauthenticated_ingress_to_the_bound_socket_is_rejected() -> Result<()> {
    let input = guard()?;
    let scratch = super::super::Scratch::new()?;
    let root = read_identity(&input, "root")?;
    run_case("unauthenticated-ingress", || {
        let (a, a_ticket) = member_at(&input, &scratch, &root, "a", &[addr(CLIENT, PORT_A)])?;
        let a_id = a.id();
        // The admitted control of this case: root-signed, exactly like every other member here.
        let (member, member_ticket) = member_at(
            &input,
            &scratch,
            &root,
            "witness",
            &[addr(CLIENT, PORT_MEMBER)],
        )?;
        let member_id = member.id();
        // The unauthorized peer holds no authority ticket at all; only its own Trust names A, which
        // is what lets it address the socket and never what authorizes it there.
        let unauthorized = read_identity(&input, "b")?;
        let mut unauthorized_trust = Trust::new(network_id(&root.public()));
        unauthorized_trust.add(unauthorized.public(), true, true);
        unauthorized_trust.add(read_identity(&input, "a")?.public(), true, true);
        let unauthorized = Node::bind_with_limits(
            unauthorized,
            unauthorized_trust,
            &[addr(CLIENT, PORT_UNAUTHORIZED)],
            Limits::default(),
        )?;
        let unauthorized_id = unauthorized.id();
        let mut nodes = vec![a, unauthorized, member];
        nodes[0].admit_member_ticket(member_ticket, WALL, 0)?;
        nodes[0].add_peer(member_id, vec![addr(CLIENT, PORT_MEMBER)])?;
        nodes[2].admit_member_ticket(a_ticket, WALL, 0)?;
        nodes[2].add_peer(a_id, vec![addr(CLIENT, PORT_A)])?;
        nodes[1].add_peer(a_id, vec![addr(CLIENT, PORT_A)])?;
        // A real step 1 on the real socket: A is reachable, so nothing here can be a no-op send.
        nodes[1].begin_neighbor_at(a_id, addr(CLIENT, PORT_A), WALL, 0)?;

        // Real kernel delivery, so one immediate sample could only be too early; `pump` adds no
        // increment of its own, so each round hands it the real time this wait already spent.
        let mut now = 0u64;
        let start = Instant::now();
        let refusals = |node: &Node| {
            node.stats
                .drop_reasons
                .get("NOT_AUTHORIZED")
                .copied()
                .unwrap_or(0)
        };
        let deadline = start + OBSERVATION_WAIT;
        while Instant::now() < deadline && refusals(&nodes[0]) == 0 {
            now = start.elapsed().as_millis() as u64;
            pump(&mut nodes, now)?;
            std::thread::sleep(Duration::from_millis(10));
        }
        let rejected = ingress_diagnostics(&nodes[0], unauthorized_id);
        let (challenges, validated, last_drop) = (
            nodes[0].stats.cookie_retries_sent,
            nodes[0].stats.cookies_validated,
            nodes[0].stats.last_drop,
        );
        if refusals(&nodes[0]) == 0 || challenges == 0 || validated == 0 {
            // A fixed code cannot name the missing step, so the measured facts go with it.
            println!(
                "NETWORK_DIAG {}",
                json!({"unauthorized_ingress": &rejected, "pump_now": now})
            );
        }
        // The Cookie challenge and its validation are A's own counters: the refusal happened after
        // real admission work, not instead of it.
        require(refusals(&nodes[0]) > 0, "NETWORK_UNAUTHORIZED_NO_REJECTION")?;
        require(
            last_drop == Some("NOT_AUTHORIZED"),
            "NETWORK_UNAUTHORIZED_DROP_REASON",
        )?;
        require(
            challenges > 0 && validated > 0,
            "NETWORK_UNAUTHORIZED_NO_COOKIE_ADMISSION",
        )?;
        // ① No grant of any kind: no Hop epoch, Session, Neighbor entry, route or Path.
        let (neighbor_epoch, session_epoch, neighbor, route) = (
            nodes[0].neighbor_epoch(unauthorized_id).is_some(),
            nodes[0].session_epoch(unauthorized_id).is_some(),
            nodes[0].transports.neighbors.contains_key(&unauthorized_id),
            nodes[0].path_runtime.routes.contains_key(&unauthorized_id),
        );
        let hops = nodes[0]
            .session_engine
            .hop_keys
            .keys()
            .filter(|key| key.0 == unauthorized_id)
            .count();
        let sessions = nodes[0]
            .session_engine
            .sessions
            .keys()
            .filter(|key| key.0 == unauthorized_id)
            .count();
        let paths = nodes[0].path_runtime.paths.path_count();
        require(
            !neighbor_epoch
                && !session_epoch
                && !neighbor
                && !route
                && hops == 0
                && sessions == 0
                && paths == 0,
            "NETWORK_UNAUTHORIZED_GRANTED",
        )?;

        // ③ The refusal must not have broken normal admission: an authorized member still reaches
        // Neighbor and Session over its own real socket.
        nodes[2].begin_neighbor_on(a_id, 0, addr(CLIENT, PORT_A), WALL, now)?;
        let ready = |nodes: &[Node]| {
            nodes[0].neighbor_epoch(member_id).is_some()
                && nodes[0].neighbor_epoch(member_id) == nodes[2].neighbor_epoch(a_id)
        };
        let deadline = Instant::now() + OBSERVATION_WAIT;
        while Instant::now() < deadline && !ready(nodes.as_slice()) {
            now = start.elapsed().as_millis() as u64;
            pump(&mut nodes, now)?;
            std::thread::sleep(Duration::from_millis(10));
        }
        if !ready(nodes.as_slice()) {
            println!(
                "NETWORK_DIAG {}",
                json!({
                    "member_ingress": ingress_diagnostics(&nodes[2], a_id),
                    "member_at_target": ingress_diagnostics(&nodes[0], member_id),
                })
            );
        }
        require(ready(nodes.as_slice()), "NETWORK_MEMBER_NOT_READY")?;
        session(&mut nodes, 2, 0, now)?;
        require(
            nodes[0].neighbor_epoch(unauthorized_id).is_none()
                && !nodes[0].transports.neighbors.contains_key(&unauthorized_id),
            "NETWORK_UNAUTHORIZED_NEIGHBOR_AFTER_ADMISSION",
        )?;
        Ok(json!({
            "unauthorized_ingress": rejected,
            "unauthorized_rejections": refusals(&nodes[0]),
            "unauthorized_cookie_challenges": challenges,
            "unauthorized_cookies_validated": validated,
            "unauthorized_last_drop": last_drop,
            "unauthorized_state": {
                "neighbor_epoch": neighbor_epoch,
                "session_epoch": session_epoch,
                "neighbor": neighbor,
                "route": route,
                "hop_keys": hops,
                "sessions": sessions,
                "paths": paths,
            },
            "member_ingress": ingress_diagnostics(&nodes[2], a_id),
            "member_at_target": ingress_diagnostics(&nodes[0], member_id),
            "member_session": nodes[0].session_epoch(member_id).is_some(),
            "sender": "second real Node of this owned process (INSUFFICIENT_API for a raw injector)",
            "public_network_tested": false,
        }))
    })
}

#[test]
fn announce_gate_refuses_unknown_mismatched_and_unnumbered_wan_before_any_put() -> Result<()> {
    let external = SocketAddrV4::new(WAN1, PORT_A);
    let dht_port = 40000;
    // This fixture is a private testnet, so it is the lab backend (`private = true`) that may
    // announce its own private WAN. A production backend keeps the public-only rule below.
    let mesh = |ip| dht::ObservedWan {
        mesh: None,
        public: Some(ip),
    };
    assert!(matches!(
        verify_announce(dht::ObservedWan::default(), external, dht_port, true),
        Err(Error::Connectivity(
            bee_core::ConnectivityError::DhtWanUnknown
        ))
    ));
    assert!(matches!(
        verify_announce(mesh(WAN2), external, dht_port, true),
        Err(Error::Connectivity(
            bee_core::ConnectivityError::DhtWanMismatch
        ))
    ));
    assert!(verify_announce(mesh(WAN1), external, dht_port, true).is_ok());
    // A production backend never publishes this private tuple, whatever WAN it observed.
    assert!(matches!(
        verify_announce(mesh(WAN1), external, dht_port, false),
        Err(Error::Connectivity(
            bee_core::ConnectivityError::DhtMeshAddressNotPermitted
        ))
    ));
    // A CGNAT observation is a real answer, but it names a translated address no other node can
    // dial, so it is reported and never announced.
    assert!(matches!(
        verify_announce(
            mesh(WAN1),
            SocketAddrV4::new(Ipv4Addr::new(100, 64, 0, 1), PORT_A),
            dht_port,
            true,
        ),
        Err(Error::Connectivity(
            bee_core::ConnectivityError::DhtMeshAddressNotPermitted
        ))
    ));
    // The DHT socket's own port is never borrowed, and an answer whose WAN differs is refused
    // whatever else the tuple looks like.
    assert!(matches!(
        verify_announce(mesh(WAN1), external, PORT_A, true),
        Err(Error::Connectivity(
            bee_core::ConnectivityError::DhtMeshPortRefused
        ))
    ));
    assert!(matches!(
        verify_announce(mesh(WAN2), external, dht_port, true),
        Err(Error::Connectivity(
            bee_core::ConnectivityError::DhtWanMismatch
        ))
    ));
    Ok(())
}

#[test]
fn the_namespace_proof_asks_this_thread_and_never_the_thread_group() -> Result<()> {
    // `setns` is per-thread: `/proc/self` names the leader, which libtest does not run this body on.
    assert_eq!(THREAD_NETNS, "/proc/thread-self/ns/net");
    assert_eq!(THREAD_USERNS, "/proc/thread-self/ns/user");
    // Before this thread ever enters, both paths name the same namespace, so the switch can only
    // change what an already-entered thread sees and never a verdict taken before entering.
    assert_eq!(inode_of(THREAD_NETNS)?, inode_of("/proc/self/ns/net")?);
    assert_eq!(inode_of(THREAD_USERNS)?, inode_of("/proc/self/ns/user")?);
    Ok(())
}

#[test]
fn a_namespace_fd_of_another_userns_or_this_client_is_refused() -> Result<()> {
    let (client, userns) = (7, 9);
    ns_decision(client, 8, userns, userns)?;
    for (candidate, owner) in [(client, userns), (8, 10)] {
        assert!(ns_decision(client, candidate, owner, userns).is_err());
    }
    Ok(())
}

#[test]
fn a_case_record_keeps_unobserved_counters_null_and_reports_its_error() -> Result<()> {
    let failed = case_record("case", &Err(Error::Invalid("INJECTED")));
    assert_eq!(failed["status"], "FAILED");
    assert_eq!(failed["error"], "INJECTED");
    assert!(failed["evidence"].is_null());
    assert!(failed["kernel_counters"].is_null());
    assert_eq!(failed["kernel_counters_status"], "NOT_OBSERVED");
    assert_eq!(failed["public_network_tested"], false);
    let recorded = case_record("case", &Ok(json!({"packets": 0})));
    assert_eq!(recorded["status"], "RECORDED");
    assert_eq!(recorded["evidence"]["packets"], 0);
    assert!(recorded["error"].is_null());
    Ok(())
}

#[test]
fn a_negative_case_verdict_is_failed_and_keeps_its_evidence() -> Result<()> {
    // The unknown-WAN outcome prints a complete record, and that record may not read as a pass.
    let unknown = case_record(
        "dht-wan-mismatch",
        &Ok(
            json!({"verdict": false, "verdict_error": "NETWORK_DHT_WAN_NOT_PROVEN:DHT_WAN_UNKNOWN",
            "announce_refusal": "DHT_WAN_UNKNOWN", "observed_wan_ip": null}),
        ),
    );
    assert_eq!(unknown["status"], "FAILED");
    assert_eq!(
        unknown["error"],
        "NETWORK_DHT_WAN_NOT_PROVEN:DHT_WAN_UNKNOWN"
    );
    assert_eq!(unknown["evidence"]["announce_refusal"], "DHT_WAN_UNKNOWN");
    assert!(unknown["evidence"]["observed_wan_ip"].is_null());
    let mismatch = case_record(
        "dht-wan-mismatch",
        &Ok(json!({"verdict": true, "announce_refusal": "DHT_WAN_MISMATCH"})),
    );
    assert_eq!(mismatch["status"], "RECORDED");
    // A refusal whose cause stayed unproven is a third status: never a pass, never a failure that
    // drops its evidence, and never readable as a proven mismatch.
    let unproven = case_record(
        "dht-wan-mismatch",
        &Ok(
            json!({"verdict": false, "refusal_cause": REFUSAL_PROVEN_CAUSE_UNPROVEN,
            "verdict_error": "NETWORK_REFUSAL_CAUSE_UNPROVEN:DHT_WAN_UNKNOWN",
            "announce_refusal": "DHT_WAN_UNKNOWN", "observed_wan_ip": null}),
        ),
    );
    assert_eq!(unproven["status"], REFUSAL_CAUSE_UNPROVEN_STATUS);
    assert_eq!(
        unproven["error"],
        "NETWORK_REFUSAL_CAUSE_UNPROVEN:DHT_WAN_UNKNOWN"
    );
    assert_eq!(unproven["evidence"]["announce_refusal"], "DHT_WAN_UNKNOWN");
    assert_eq!(unproven["evidence"]["verdict"], false);
    assert_eq!(unproven["kernel_counters_status"], "NOT_OBSERVED");
    // Every other cause state stays a plain failure with the same evidence kept.
    for cause in [REFUSAL_CAUSE_NOT_PROVEN, REFUSAL_PROVEN_CAUSE_MISMATCH] {
        let other = case_record(
            "dht-wan-mismatch",
            &Ok(json!({"verdict": false, "refusal_cause": cause,
                "verdict_error": "NETWORK_DHT_WAN_NOT_PROVEN:NONE"})),
        );
        assert_eq!(other["status"], "FAILED");
        assert_eq!(other["evidence"]["refusal_cause"], cause);
    }
    // Every other case relies on a plain record without an explicit verdict.
    let plain = case_record("ipv6-active", &Ok(json!({"transport_kind": "UDP6"})));
    assert_eq!(plain["status"], "RECORDED");
    Ok(())
}

#[test]
fn tracked_outcome_is_decidable_only_before_deadline() {
    let deadline = Instant::now();
    let refusal = TestAnnounceOutcome::Refused("DHT_WAN_MISMATCH");
    assert_eq!(
        before_deadline(
            deadline - Duration::from_nanos(1),
            deadline,
            Some(refusal.clone())
        ),
        Some(refusal.clone())
    );
    assert_eq!(
        before_deadline(deadline, deadline, Some(refusal.clone())),
        None
    );
    assert_eq!(
        before_deadline(deadline + Duration::from_nanos(1), deadline, Some(refusal)),
        None
    );
}

#[test]
fn tracked_cycle_requires_refusal_and_a_new_batch_before_deadline() {
    let deadline = Instant::now();
    let timely = deadline - Duration::from_nanos(1);
    let refusal = TestAnnounceOutcome::Refused("DHT_WAN_MISMATCH");
    assert!(!tracked_cycle_ready(
        timely,
        deadline,
        Some(&refusal),
        4,
        Some(4)
    ));
    assert!(!tracked_cycle_ready(timely, deadline, None, 4, Some(5)));
    assert!(tracked_cycle_ready(
        timely,
        deadline,
        Some(&refusal),
        4,
        Some(5)
    ));
    assert!(!tracked_cycle_ready(
        deadline,
        deadline,
        Some(&refusal),
        4,
        Some(5)
    ));
    assert!(!tracked_cycle_ready(
        deadline + Duration::from_nanos(1),
        deadline,
        Some(&refusal),
        4,
        Some(5)
    ));
}

#[test]
fn only_a_correlated_refusal_proves_a_cycle_outcome() {
    assert_eq!(
        worker_attempt(Some(&TestAnnounceOutcome::Refused("DHT_WAN_UNKNOWN"))).0,
        WORKER_ATTEMPT_REFUSED
    );
    for outcome in [
        TestAnnounceOutcome::Succeeded,
        TestAnnounceOutcome::NotAttempted,
        TestAnnounceOutcome::Stale,
        TestAnnounceOutcome::WorkerStopped,
        TestAnnounceOutcome::Failed("other".into()),
    ] {
        assert_eq!(worker_attempt(Some(&outcome)).0, WORKER_ATTEMPT_FAILED);
    }
    assert_eq!(worker_attempt(None).0, WORKER_ATTEMPT_FAILED);
    assert_ne!(
        worker_attempt(Some(&TestAnnounceOutcome::Refused("DHT_WAN_UNKNOWN"))).1,
        "DHT_WAN_MISMATCH"
    );
    for code in ["DHT_BUSY", "DHT_CANCELLED", "DHT_WAN_MISMATCH"] {
        let outcome = TestAnnounceOutcome::Failed(code.into());
        assert_eq!(
            worker_attempt(Some(&outcome)),
            (WORKER_ATTEMPT_FAILED, code)
        );
    }
}

#[test]
fn a_join_failure_needs_a_recorded_code_and_no_peer_state_at_all() {
    let none = [("neighbors", 0usize), ("paths", 0usize)];
    // Both real exits of an unanswered rendezvous satisfy the case.
    assert!(join_failed_without_any_path(
        Some("DISCOVERY_LOOKUP_EMPTY"),
        &none,
        false
    ));
    assert!(join_failed_without_any_path(
        Some("DISCOVERY_LOOKUP_FAILED"),
        &none,
        false
    ));
    // A silent timeout is not an explicit failure.
    assert!(!join_failed_without_any_path(None, &none, false));
    // One live artifact in any position is a connection, not a failure.
    for artifact in 0..none.len() {
        let mut live = none;
        live[artifact].1 = 1;
        assert!(!join_failed_without_any_path(
            Some("DISCOVERY_LOOKUP_EMPTY"),
            &live,
            false
        ));
    }
    // A published mapping tuple means something was punched open.
    assert!(!join_failed_without_any_path(
        Some("DISCOVERY_LOOKUP_EMPTY"),
        &none,
        true
    ));
    // Another subsystem's or another discovery exit is not this case's failure.
    for code in ["NETWORK_HOP_NOT_READY", "DISCOVERY_SECRET_MISSING"] {
        assert!(!join_failed_without_any_path(Some(code), &none, false));
    }
}

#[test]
fn a_hop_is_ready_only_when_all_four_directions_hold_an_epoch() {
    let epoch: EpochId = [7; 16];
    assert!(hops_ready([Some(epoch); 4]));
    for missing in 0..4 {
        let mut epochs = [Some(epoch); 4];
        epochs[missing] = None;
        assert!(!hops_ready(epochs));
    }
    assert!(!hops_ready([None; 4]));
}

#[test]
fn a_wait_only_moves_the_node_clock_forward() {
    // `pump` adds no increment of its own, so the wait owns it and a second wait continues from the
    // value the first one reached: the polled Node time never goes backwards.
    let first = advance(0, Instant::now() - Duration::from_millis(250));
    assert!(first >= 250, "{first}");
    let second = advance(first, Instant::now() - Duration::from_millis(20));
    assert!(second > first, "{second}");
}

/// Restarting after an owner disappears without releasing its lease starts with no local mapping.
///
/// The restart is a real reload of the same private identity from disk and a rebind of the *same*
/// local tuple; the dead owner is dropped instead of disabled, so no release is ever requested
/// (`disable_port_mapping` is the only release path and this case never calls it there). Dropping
/// is what a `SIGKILL` does to this state: the socket and the backend client go with the process.
/// The old gateway lease may outlive it (ADR `connectivity-portmapping`), so the old tuple may
/// still exist at the gateway; nothing here may read it as its own mapping. The backend answer is
/// injected after the ordinary enable gates, as every mapping fixture does: no daemon is driven.
#[test]
fn restart_without_a_release_requests_a_new_generation() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let scratch = super::super::Scratch::new()?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(scratch.0.join("a"))?;
    Identity::generate()?.write_private(&mut file)?;
    let public = read_identity(&scratch.0, "a")?.public();
    let mut trust = Trust::new(network_id(&public));
    trust.add(public, true, true);
    let external_a = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40_000);
    let external_b = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40_001);
    run_case("restart-without-release", || {
        // The owner that dies: it answers a mapping, and the block ends with a drop, not a disable.
        let port = {
            let mut a = Node::bind(
                read_identity(&scratch.0, "a")?,
                trust.clone(),
                &[addr(Ipv4Addr::LOCALHOST, 0)],
            )?;
            let answer = injected_discovery_watch(&mut a, &runtime)?;
            let SocketAddr::V4(local) = a.addresses()?[0] else {
                return Err(Error::Invalid("RESTART_SOCKET_FAMILY"));
            };
            announced(&answer, local, external_a, Some(Duration::from_secs(120)));
            a.poll(WALL, 0)?;
            let first = a
                .port_mapping_observation()
                .ok_or(Error::Invalid("RESTART_FIRST_MAPPING_MISSING"))?;
            require(
                first.local == local
                    && first.external == external_a
                    && first.generation == 1
                    && a.port_mapping_serial == 1
                    && first.reachable == Reachability::Unknown,
                "RESTART_FIRST_MAPPING_NOT_ITS_OWN_ANSWER",
            )?;
            local.port()
        };

        // The restart: the same private identity is read again and the same tuple rebound.
        let mut b = Node::bind(
            read_identity(&scratch.0, "a")?,
            trust.clone(),
            &[addr(Ipv4Addr::LOCALHOST, port)],
        )?;
        // Nothing of the dead owner is readable here: no slot, no answer, no generation.
        let before = b.statistics_snapshot(WALL, 0);
        require(
            b.port_mapping.is_none()
                && b.port_mapping_observation().is_none()
                && b.port_mapping_serial == 0
                && before.counters[Counter::PortMappingAttempts as usize] == 0,
            "RESTART_INHERITED_THE_OLD_MAPPING",
        )?;

        // Its own enable is a new request, and the answer it publishes is the new one, never A's.
        let answer = injected_discovery_watch(&mut b, &runtime)?;
        let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        bump_mapping_metrics(&b, 1, 1, 0);
        announced(&answer, local, external_b, Some(Duration::from_secs(120)));
        b.poll(WALL, 0)?;
        let second = b
            .port_mapping_observation()
            .ok_or(Error::Invalid("RESTART_SECOND_MAPPING_MISSING"))?;
        let counters = b.statistics_snapshot(WALL, 0);
        let renewals = counters.counters[Counter::PortMappingRenewSuccess as usize];
        require(
            second.local == local
                && second.external == external_b
                && second.external != external_a
                && second.generation == 1
                && b.port_mapping_serial == 1
                && counters.counters[Counter::PortMappingAttempts as usize] == 1
                && counters.counters[Counter::PortMappingSuccess as usize] == 1
                // A renewal would mean an earlier lease was reused; a restart requests a new one.
                && renewals == 0,
            "RESTART_DID_NOT_REQUEST_A_NEW_MAPPING",
        )?;
        runtime.block_on(b.disable_port_mapping())?;
        Ok(json!({
            "dead_owner_local": local.to_string(),
            "dead_owner_external": external_a.to_string(),
            "restarted_owner_external": second.external.to_string(),
            "restarted_owner_generation": second.generation,
            "restarted_owner_renewals": renewals,
            "old_mapping_readable_after_restart": false,
            "release_requested_before_restart": false,
            "old_gateway_lease": "may_outlive_the_process",
        }))
    })
}

/// Where the killed child publishes its own facts, as `key=value` lines, before it blocks.
const SIGKILL_REPORT: &str = "BEE_SIGKILL_REPORT";
/// Bound on the child's own probe plus its one bounded observation wait, never an open loop.
const SIGKILL_CHILD_WAIT: Duration = Duration::from_secs(30);
const RESTART_PARENT_PID: &str = "BEE_RESTART_PARENT_PID";

fn restart_parent_pid(value: &str) -> Result<libc::pid_t> {
    let pid: libc::pid_t = value
        .parse()
        .map_err(|_| Error::Invalid("RESTART_PARENT_PID_INVALID"))?;
    require(pid > 1, "RESTART_PARENT_PID_INVALID")?;
    Ok(pid)
}

#[test]
fn restart_parent_pid_rejects_nonpositive_or_invalid_values() {
    assert_eq!(restart_parent_pid("42").unwrap(), 42);
    for value in ["", "0", "1", "-1", "abc", "999999999999999999999"] {
        assert!(restart_parent_pid(value).is_err());
    }
}

/// Optional outside the restart runner, whose parent PID enables the death-protection chain.
fn restart_parent_guard() -> Result<bool> {
    let value = match std::env::var(RESTART_PARENT_PID) {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return Ok(false),
        Err(_) => return Err(Error::Invalid("RESTART_PARENT_PID_INVALID")),
    };
    let expected = restart_parent_pid(&value)?;
    // SAFETY: prctl takes integer arguments; this affects only this test process.
    if unsafe {
        libc::prctl(
            libc::PR_SET_PDEATHSIG,
            libc::SIGKILL as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    // Linux tracks the creating parent thread; recheck after installation to close the race.
    require(
        unsafe { libc::getppid() } == expected,
        "RESTART_PARENT_CHANGED",
    )?;
    Ok(true)
}

/// One fact the child published; a missing line is `None` instead of an invented default.
fn sigkill_field<'a>(report: &'a str, key: &str) -> Option<&'a str> {
    report
        .lines()
        .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
}

/// Publishes the child's facts atomically: the parent's poll never parses half a report.
fn write_sigkill_report(path: &Path, fields: &[(&str, String)]) -> Result<()> {
    let staging = path.with_extension("part");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staging)?;
    for (key, value) in fields {
        writeln!(file, "{key}={value}")?;
    }
    file.sync_all()?;
    fs::rename(&staging, path)?;
    Ok(())
}

/// UDP sockets this namespace really lists on `port`, as the kernel spells them.
///
/// `/proc/net/udp` is per namespace and read-only, so the parent reads exactly the sockets the dead
/// child left behind. `None` means the table could not be read at all, never "no socket".
fn udp_sockets_on(port: u16) -> Option<Vec<String>> {
    let table = fs::read_to_string("/proc/net/udp").ok()?;
    Some(
        table
            .lines()
            .skip(1)
            .filter_map(|line| line.split_whitespace().nth(1))
            .filter(|local| {
                local
                    .split_once(':')
                    .and_then(|(_, port)| u16::from_str_radix(port, 16).ok())
                    == Some(port)
            })
            .map(str::to_string)
            .collect(),
    )
}

/// The process a real `SIGKILL` or default `SIGTERM` ends: it holds a mapping and blocks.
///
/// This role runs in the harness's owned client namespace, asks the harness-owned stock gateway at
/// `GATEWAY` for the one internal port that fixture permits, and never releases anything: the
/// mapping, the socket and the backend client go with the process when the parent kills it. Nothing
/// here removes the gateway entry either, so the next owner of that internal tuple may still be
/// answered with the same external tuple after the lease it was granted
/// (ADR `connectivity-portmapping`). That residue is the parent's measured fact, not an assumption
/// made here.
#[test]
#[ignore = "child role: spawned by the restart case, blocks until the parent's controlled signal"]
fn owned_sigkill_child_holds_a_mapping_until_killed() -> Result<()> {
    restart_parent_guard()?;
    let input = guard()?;
    let report = PathBuf::from(
        std::env::var(SIGKILL_REPORT).map_err(|_| Error::Invalid("SIGKILL_REPORT_UNSET"))?,
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let scratch = super::super::Scratch::new()?;
    let root = read_identity(&input, "root")?;
    run_case("sigkill-child", || {
        let (mut node, _) = member_at(&input, &scratch, &root, "a", &[addr(CLIENT, PORT_A)])?;
        node.enable_port_mapping(
            GatewayBinding {
                local_addr: CLIENT,
                gateway_addr: GATEWAY,
                interface: "veth-a".to_string(),
            },
            runtime.handle(),
        )?;
        let mut now = 0u64;
        wait_observation(std::slice::from_mut(&mut node), &runtime, &mut now)?;
        let observation = node
            .port_mapping_observation()
            .ok_or(Error::Invalid("SIGKILL_CHILD_NO_OBSERVATION"))?;
        write_sigkill_report(
            &report,
            &[
                ("pid", std::process::id().to_string()),
                ("local", observation.local.to_string()),
                ("external", observation.external.to_string()),
                ("generation", observation.generation.to_string()),
                ("observed_ms", observation.observed_ms.to_string()),
                (
                    "lease_ms",
                    observation.lease.map_or_else(
                        || "unknown".to_string(),
                        |lease| lease.as_millis().to_string(),
                    ),
                ),
            ],
        )?;
        println!(
            "NETWORK_DIAG {}",
            json!({
                "case": "sigkill-child",
                "pid": std::process::id(),
                "report": report.display().to_string(),
                "external": observation.external.to_string(),
                "generation": observation.generation,
            })
        );
        // Held until killed: no disable, no drop and no release ever runs in this process.
        loop {
            std::thread::sleep(Duration::from_secs(1));
        }
    })
}

/// After a real `SIGKILL`, the restarted owner has fresh state; the gateway's answer is
/// measured instead of assumed.
///
/// The child is this same test binary spawned with `--exact` into the role above, inside the
/// harness's owned client namespace, and it is killed with `SIGKILL`, so none of its cleanup can
/// run: no release is requested and its socket and backend client die with it. Only its gateway
/// lease can outlive it, and the stock gateway replaces rather than bypasses that entry, so the
/// restart may be answered with the *same* external tuple. That is recorded as
/// `gateway_lease: REUSED_SAME_INTERNAL_TUPLE` / `external_is_new: false` and never counted as a
/// new external; what is asserted is that the restarted owner starts a generation of its own and
/// reads nothing of the dead one.
#[test]
#[ignore = "needs the owned client namespace, the harness stock gateway and a spawnable test binary"]
fn owned_sigkill_restart_requests_a_new_generation() -> Result<()> {
    owned_signal_restart(false)
}

#[test]
#[ignore = "needs the owned client namespace, the harness stock gateway and a spawnable test binary"]
fn owned_sigterm_without_release_reaps_process_and_restarts_mapping() -> Result<()> {
    owned_signal_restart(true)
}

/// Ensures every early return or panic kills and reaps the owned child.
struct RestartChild(Child, bool);

impl Drop for RestartChild {
    fn drop(&mut self) {
        if !self.1 {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

/// Socket inodes in the current network namespace for the fixture's internal port.
fn udp_inodes_on(port: u16) -> Option<Vec<String>> {
    let table = fs::read_to_string("/proc/net/udp").ok()?;
    Some(
        table
            .lines()
            .skip(1)
            .filter_map(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                let local = *fields.get(1)?;
                let inode = *fields.get(9)?;
                (local
                    .split_once(':')
                    .and_then(|(_, p)| u16::from_str_radix(p, 16).ok())
                    == Some(port))
                .then(|| inode.to_string())
            })
            .collect(),
    )
}

fn owned_signal_restart(sigterm: bool) -> Result<()> {
    let guarded = restart_parent_guard()?;
    let input = guard()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let scratch = super::super::Scratch::new()?;
    let root = read_identity(&input, "root")?;
    // One more caller-owned 0700 directory under `TMPDIR` for the report, removed with the case.
    let reports = super::super::Scratch::new()?;
    let report = reports.0.join("sigkill-report");
    run_case(
        if sigterm {
            "sigterm-restart"
        } else {
            "sigkill-restart"
        },
        || {
            let mut command = Command::new(std::env::current_exe()?);
            command.args([
                "--exact",
                "connectivity::join_tests::perf::network::owned_sigkill_child_holds_a_mapping_until_killed",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(SIGKILL_REPORT, &report);
            if guarded {
                command.env(RESTART_PARENT_PID, std::process::id().to_string());
            }
            let mut child = RestartChild(command.spawn()?, false);
            let pid = child.0.id();
            // Bounded poll of a file the child publishes once and then only holds: no open wait.
            let deadline = Instant::now() + SIGKILL_CHILD_WAIT;
            let mut published = None;
            while Instant::now() < deadline && published.is_none() {
                published = fs::read_to_string(&report).ok();
                if published.is_none() {
                    // A child that died before publishing can never publish: stop on the real exit.
                    if child.0.try_wait()?.is_some() {
                        child.1 = true;
                        return Err(Error::Invalid("SIGKILL_CHILD_EXITED_WITHOUT_A_REPORT"));
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
            let Some(published) = published else {
                // A child that failed before publishing emitted its own record on this stdout.
                child.0.kill()?;
                child.0.wait()?;
                child.1 = true;
                return Err(Error::Invalid("SIGKILL_CHILD_NO_REPORT"));
            };
            let reported_pid = sigkill_field(&published, "pid").and_then(|pid| pid.parse().ok());
            let child_external = sigkill_field(&published, "external")
                .ok_or(Error::Invalid("SIGKILL_CHILD_REPORT_EXTERNAL"))?;
            require(reported_pid == Some(pid), "SIGKILL_CHILD_REPORT_PID")?;
            if std::env::var_os("BEE_RESTART_FAULT_HOLD").is_some() {
                println!("NETWORK_RESTART_FAULT_READY {{\"child_pid\":{pid}}}");
                std::io::stdout().flush()?;
                loop {
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
            let sockets_held = udp_sockets_on(PORT_A);
            let inodes_held = if sigterm { udp_inodes_on(PORT_A) } else { None };
            let signal = if sigterm {
                libc::SIGTERM
            } else {
                libc::SIGKILL
            };
            if sigterm {
                require(
                    pid > 0 && pid <= libc::pid_t::MAX as u32,
                    "SIGTERM_CHILD_PID_INVALID",
                )?;
                // SAFETY: the positive PID comes from our live owned Child, never from its report.
                if unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) } != 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
            } else {
                child.0.kill()?;
            }
            let status = if sigterm {
                let deadline = Instant::now() + Duration::from_secs(5);
                loop {
                    if let Some(status) = child.0.try_wait()? {
                        break status;
                    }
                    require(Instant::now() < deadline, "SIGTERM_CHILD_DID_NOT_EXIT")?;
                    std::thread::sleep(Duration::from_millis(50));
                }
            } else {
                child.0.wait()?
            };
            child.1 = true;
            let sockets_after = udp_sockets_on(PORT_A);
            let inodes_after = if sigterm { udp_inodes_on(PORT_A) } else { None };
            // A signaled status and an ESRCH probe after wait prove termination and reaping.
            let signaled = status.signal() == Some(signal);
            // SAFETY: signal 0 sends nothing; it only asks the kernel whether this pid still exists.
            let reaped = unsafe { libc::kill(pid as libc::pid_t, 0) } == -1
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
            require(signaled && reaped, "SIGKILL_CHILD_SURVIVED")?;
            let socket_table = match (&sockets_held, &sockets_after) {
                (Some(held), Some(after)) => {
                    require(
                        !held.is_empty() && after.is_empty(),
                        "SIGKILL_CHILD_SOCKET_SURVIVED",
                    )?;
                    "MEASURED"
                }
                _ => "NOT_MEASURED",
            };

            if sigterm {
                require(
                    socket_table == "MEASURED",
                    "SIGTERM_SOCKET_TABLE_UNAVAILABLE",
                )?;
                let held = inodes_held
                    .as_ref()
                    .ok_or(Error::Invalid("SIGTERM_INODES_UNAVAILABLE"))?;
                let after = inodes_after
                    .as_ref()
                    .ok_or(Error::Invalid("SIGTERM_INODES_UNAVAILABLE"))?;
                require(
                    !held.is_empty() && held.iter().all(|inode| !after.contains(inode)),
                    "SIGTERM_CHILD_INODE_SURVIVED",
                )?;
                require(
                    sigkill_field(&published, "local")
                        == Some(SocketAddrV4::new(CLIENT, PORT_A).to_string().as_str())
                        && sigkill_field(&published, "generation") == Some("1"),
                    "SIGTERM_CHILD_MAPPING_UNEXPECTED",
                )?;
            }

            // The restarted owner is the same identity and the same internal tuple: nothing of the
            // dead process may be readable here before its own enable.
            let (mut node, _) = member_at(&input, &scratch, &root, "a", &[addr(CLIENT, PORT_A)])?;
            let before = node.statistics_snapshot(WALL, 0);
            require(
                node.port_mapping.is_none()
                    && node.port_mapping_observation().is_none()
                    && node.port_mapping_serial == 0
                    && before.counters[Counter::PortMappingAttempts as usize] == 0,
                "SIGKILL_RESTART_READ_THE_DEAD_OWNER",
            )?;
            node.enable_port_mapping(
                GatewayBinding {
                    local_addr: CLIENT,
                    gateway_addr: GATEWAY,
                    interface: "veth-a".to_string(),
                },
                runtime.handle(),
            )?;
            let mut now = 0u64;
            wait_observation(std::slice::from_mut(&mut node), &runtime, &mut now)?;
            let observation = node
                .port_mapping_observation()
                .ok_or(Error::Invalid("SIGKILL_RESTART_NO_OBSERVATION"))?;
            let snapshot = node.statistics_snapshot(WALL, now);
            let renewals = snapshot.counters[Counter::PortMappingRenewSuccess as usize];
            require(
                observation.generation == 1
                && node.port_mapping_serial == 1
                && snapshot.counters[Counter::PortMappingAttempts as usize] == 1
                && snapshot.counters[Counter::PortMappingSuccess as usize] == 1
                // A renewal would mean this process re-read an earlier lease instead of asking.
                && renewals == 0,
                "SIGKILL_RESTART_DID_NOT_REQUEST_A_NEW_GENERATION",
            )?;
            require(
                observation.local == SocketAddrV4::new(CLIENT, PORT_A) && observation.socket == 0,
                "SIGKILL_RESTART_MAPPING_NOT_ITS_OWN",
            )?;
            // Measured, never assumed: the gateway may hand back the very tuple the dead owner held.
            let external_is_new = observation.external.to_string() != child_external;
            let gateway_lease = if external_is_new {
                "NEW"
            } else {
                "REUSED_SAME_INTERNAL_TUPLE"
            };
            let evidence = json!({
                "child_pid": pid,
                "child_local": sigkill_field(&published, "local"),
                "child_external": child_external,
                "child_generation": sigkill_field(&published, "generation"),
                "child_observed_ms": sigkill_field(&published, "observed_ms"),
                "child_lease_ms": sigkill_field(&published, "lease_ms"),
                "child_exit_signaled": signaled,
                "child_exit_signal": status.signal(),
                "requested_signal": signal,
                "signal_mode": if sigterm { "DEFAULT_SIGTERM" } else { "SIGKILL" },
                "child_socket_inodes_while_held": inodes_held,
                "child_socket_inodes_after_exit": inodes_after,
                "child_exit_status": status.to_string(),
                "child_pid_reaped_esrch": reaped,
                "child_sockets_while_held": sockets_held,
                "child_sockets_after_kill": sockets_after,
                "socket_table_status": socket_table,
                "restarted_external": observation.external.to_string(),
                "restarted_generation": observation.generation,
                "restarted_serial": node.port_mapping_serial,
                "restarted_attempts": snapshot.counters[Counter::PortMappingAttempts as usize],
                "restarted_success": snapshot.counters[Counter::PortMappingSuccess as usize],
                "restarted_renewals": renewals,
                "external_is_new": external_is_new,
                "gateway_lease": gateway_lease,
                "gateway_log_evidence": "NOT_CAPTURED",
                "gateway_log_evidence_reason": "THE_DAEMON_SYSLOG_PATH_IS_NOT_PASSED_TO_THE_CASE",
                "dead_owner_slot_readable_after_restart": false,
                "release_requested_before_kill": false,
                "old_gateway_lease": "replaced_by_the_gateway_on_the_same_internal_tuple",
            });
            runtime.block_on(node.disable_port_mapping())?;
            Ok(evidence)
        },
    )
}

#[test]
fn a_transport_family_without_a_local_socket_is_refused() -> Result<()> {
    assert_eq!(family_index(&[false, true], true)?, 1);
    // The index follows the family's own position: with IPv6 on socket 0, IPv4 is socket 1.
    assert_eq!(family_index(&[true, false], false)?, 1);
    assert!(matches!(
        family_index(&[false], true),
        Err(Error::Invalid("NO_SOCKET_FAMILY"))
    ));
    assert_eq!(
        families(&[addr(CLIENT, 1), addr6(ULA_A, 1)]),
        vec![false, true]
    );
    Ok(())
}
