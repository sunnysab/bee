//! `network-fixture --json nat_stun`: four same-socket STUN observations taken by one real `Node`
//! socket bound inside the already verified owned client namespace of the NAT lab.
//!
//! This exercises the public `Node::begin_stun`/`stun_observations` path. It is not mesh
//! traversal: no Peer, Session, Path, Label or business packet is created, a received STUN
//! success is never installed as an Endpoint, and `mesh_protocol_tested` stays false.
//!
//! The guard below only refuses an obviously wrong context (initial user namespace, missing or
//! mismatching owned-child netns inodes). Network isolation itself is proven by the harness
//! preflight and its owned child chain; these values are not an OS sandbox.
use mesh_core::{
    identity::{Identity, Trust, network_id},
    transport::NetScope,
};
use mesh_lab::{Limits, Node, Resources, Stats};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::{Duration, Instant},
};

/// The owned client address of the NAT lab; the Node binds an ephemeral port on it.
const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
/// The four listeners the lab's observer really binds: two ports on each public address.
const SERVERS: [SocketAddr; 4] = [
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 170, 10)), 3478),
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 170, 10)), 3479),
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 170, 11)), 3478),
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 170, 11)), 3479),
];
/// Every observation must come from this one Node-owned socket index.
const SOCKET_INDEX: usize = 0;
const SOCKET: u32 = SOCKET_INDEX as u32;
/// Hard wall for the whole measurement; four slices never exceed it.
const DEADLINE_MS: u64 = 3_000;
const SLICE_MS: u64 = 600;
const SLEEP_MS: u64 = 5;
/// Fixed wall clock for `Node::poll`; the security-relevant input is the monotonic clock.
const WALL: u64 = 1_800_000_000;
/// The initial user namespace maps exactly this single range.
const INITIAL_UID_MAP: (u64, u64, u64) = (0, 0, 4_294_967_295);

pub struct Probe {
    verdict: Verdict,
    report: Value,
}
impl Probe {
    /// One compact JSON line; the harness parses exactly this.
    pub fn line(&self) -> String {
        self.report.to_string()
    }
    pub fn exit_code(&self) -> std::process::ExitCode {
        std::process::ExitCode::from(self.verdict.code())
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

pub fn run() -> Probe {
    let started = Instant::now();
    let isolation = match read_isolation() {
        Ok(isolation) => isolation,
        Err(reason) => return blocked(reason),
    };
    measure(isolation, started)
}

fn blocked(reason: &'static str) -> Probe {
    Probe {
        verdict: Verdict::Blocked,
        report: json!({
            "status": Verdict::Blocked.name(),
            "scenario_id": "nat_stun",
            "local_addr": null,
            "socket": SOCKET,
            "observations": [],
            "requests": 0,
            "replies": 0,
            "rejected": 0,
            "pending": 0,
            "observation_count": 0,
            "elapsed_ms": 0,
            "deadline_ms": DEADLINE_MS,
            "slice_ms": SLICE_MS,
            "checks": Value::Null,
            "state": Value::Null,
            "stats": Value::Null,
            "isolation": Value::Null,
            "controlled_public_relay_test_allowed": false,
            "public_deployment_allowed": false,
            "mesh_protocol_tested": false,
            "reason": reason,
        }),
    }
}

fn measure(isolation: Isolation, started: Instant) -> Probe {
    let identity = match Identity::generate() {
        Ok(identity) => identity,
        Err(error) => {
            return fail(
                isolation,
                None,
                now_ms(started),
                format!("identity: {error:?}"),
            );
        }
    };
    let mut trust = Trust::new(network_id(&identity.public()));
    // Self-only temporary Trust: no Peer credential and no relay/data role is granted.
    trust.add(identity.public(), false, false);
    let binds = [SocketAddr::new(IpAddr::V4(CLIENT_IP), 0)];
    let mut node = match Node::bind_in_scope(
        identity,
        trust,
        &binds,
        NetScope::IsolatedLab,
        Limits::default(),
    ) {
        Ok(node) => node,
        Err(error) => return fail(isolation, None, now_ms(started), format!("bind: {error:?}")),
    };
    let local = match node.addresses() {
        Ok(addresses) => addresses.first().copied(),
        Err(error) => {
            return fail(
                isolation,
                None,
                now_ms(started),
                format!("local address: {error:?}"),
            );
        }
    };
    let entries: Vec<Entry> = SERVERS
        .iter()
        .map(|server| probe_server(&mut node, *server, local, started))
        .collect();
    let resources = node.resources();
    let counts = Counts::of(&node.stats, &resources);
    // A business packet would only be visible in the inbox; draining one is the proof.
    let inbox_used = node.receive_ip().is_some();
    let checks = judge(
        &entries,
        local,
        zero_authorization_state(&resources),
        counts.business_zero() && !inbox_used,
    );
    let elapsed_ms = now_ms(started);
    let complete = checks.all() && counts.exchange_complete() && elapsed_ms <= DEADLINE_MS;
    let verdict = if complete {
        Verdict::Pass
    } else {
        Verdict::Fail
    };
    let reason = (!complete).then(|| {
        if !counts.exchange_complete() {
            "incomplete request/reply accounting".to_string()
        } else if elapsed_ms > DEADLINE_MS {
            "measurement deadline exceeded".to_string()
        } else {
            failure_reason(&entries, checks)
        }
    });
    let measurement = Measurement {
        isolation: Some(isolation),
        local,
        entries,
        counts,
        state: state_json(&resources),
        checks,
        elapsed_ms,
    };
    Probe {
        verdict,
        report: measurement.report(verdict, reason),
    }
}

fn fail(isolation: Isolation, local: Option<SocketAddr>, elapsed_ms: u64, reason: String) -> Probe {
    let measurement = Measurement {
        isolation: Some(isolation),
        local,
        entries: SERVERS
            .iter()
            .map(|server| Entry::unobserved(*server, local))
            .collect(),
        counts: Counts::default(),
        state: Value::Null,
        checks: Checks::default(),
        elapsed_ms,
    };
    Probe {
        verdict: Verdict::Fail,
        report: measurement.report(Verdict::Fail, Some(reason)),
    }
}

fn now_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// One already-bound Node socket asks each server once, then polls its own socket until the
/// observation appears or this server's slice ends. Nothing is retried and no second socket is
/// opened, so the mapping under test stays the one the Node really uses.
fn probe_server(
    node: &mut Node,
    server: SocketAddr,
    local: Option<SocketAddr>,
    started: Instant,
) -> Entry {
    let mut entry = Entry::unobserved(server, local);
    let now = now_ms(started);
    if now >= DEADLINE_MS {
        return entry;
    }
    let slice_end = (now + SLICE_MS).min(DEADLINE_MS);
    match node.begin_stun(SOCKET_INDEX, server, now) {
        Ok(_transaction) => entry.request_sent = true,
        Err(error) => {
            entry.error = Some(format!("begin_stun: {error:?}"));
            return entry;
        }
    }
    loop {
        let now = now_ms(started);
        if let Err(error) = node.poll(WALL + now / 1000, now) {
            entry.error = Some(format!("poll: {error:?}"));
            return entry;
        }
        if let Some(found) = node
            .stun_observations(now)
            .into_iter()
            .find(|observation| observation.socket == SOCKET && observation.server == server)
        {
            entry.socket = found.socket;
            entry.server = found.server;
            entry.local_addr = Some(found.local_addr);
            entry.external_addr = Some(found.external_addr);
            entry.observed_at = Some(found.observed_at);
            entry.expires_at = Some(found.expires_at);
            return entry;
        }
        if now >= slice_end {
            return entry;
        }
        std::thread::sleep(Duration::from_millis(SLEEP_MS));
    }
}

#[derive(Clone, Debug)]
struct Entry {
    server: SocketAddr,
    socket: u32,
    local_addr: Option<SocketAddr>,
    external_addr: Option<SocketAddr>,
    observed_at: Option<u64>,
    expires_at: Option<u64>,
    request_sent: bool,
    error: Option<String>,
}
impl Entry {
    fn unobserved(server: SocketAddr, local_addr: Option<SocketAddr>) -> Self {
        Self {
            server,
            socket: SOCKET,
            local_addr,
            external_addr: None,
            observed_at: None,
            expires_at: None,
            request_sent: false,
            error: None,
        }
    }
    fn json(&self) -> Value {
        json!({
            "server": self.server.to_string(),
            "socket": self.socket,
            "local_addr": self.local_addr.map(|address| address.to_string()),
            "external_addr": self.external_addr.map(|address| address.to_string()),
            "observed_at_ms": self.observed_at,
            "expires_at_ms": self.expires_at,
            "request_sent": self.request_sent,
            "error": self.error,
        })
    }
}

/// Numeric counters only: no transaction id, key, cookie or payload ever leaves the process.
#[derive(Clone, Copy, Debug, Default)]
struct Counts {
    requests: u64,
    replies: u64,
    rejected: u64,
    pending: u64,
    observation_count: u64,
    inbox: u64,
    data_sent: u64,
    wire_sent: u64,
    forwarded: u64,
    delivered: u64,
    noise_started: u64,
    signatures: u64,
    cookie_retries: u64,
    cookies_validated: u64,
    unverified_input_bytes: u64,
}
impl Counts {
    fn of(stats: &Stats, resources: &Resources) -> Self {
        Self {
            requests: stats.stun_requests,
            replies: stats.stun_replies,
            rejected: stats.stun_rejected,
            pending: resources.stun_pending as u64,
            observation_count: resources.stun_observations as u64,
            inbox: resources.inbox as u64,
            data_sent: stats.sent_data,
            wire_sent: stats.wire_sent_data,
            forwarded: stats.forwarded,
            delivered: stats.delivered,
            noise_started: stats.noise_started,
            signatures: stats.signature_checks,
            cookie_retries: stats.cookie_retries_sent,
            cookies_validated: stats.cookies_validated,
            unverified_input_bytes: stats.unverified_input_bytes,
        }
    }
    /// A STUN reply is unverified input by definition, so that byte counter is intentionally
    /// not part of the business set; every authorization-implying counter is.
    fn business_zero(self) -> bool {
        self.data_sent == 0
            && self.wire_sent == 0
            && self.forwarded == 0
            && self.delivered == 0
            && self.noise_started == 0
            && self.signatures == 0
            && self.cookie_retries == 0
            && self.cookies_validated == 0
    }
    fn exchange_complete(self) -> bool {
        self.requests == 4
            && self.replies == 4
            && self.rejected == 0
            && self.pending == 0
            && self.observation_count == 4
    }
    fn json(self) -> Value {
        json!({
            "stun_requests": self.requests,
            "stun_replies": self.replies,
            "stun_rejected": self.rejected,
            "stun_pending": self.pending,
            "stun_observation_count": self.observation_count,
            "inbox": self.inbox,
            "sent_data": self.data_sent,
            "wire_sent_data": self.wire_sent,
            "forwarded": self.forwarded,
            "delivered": self.delivered,
            "noise_started": self.noise_started,
            "signature_checks": self.signatures,
            "cookie_retries_sent": self.cookie_retries,
            "cookies_validated": self.cookies_validated,
            "unverified_input_bytes": self.unverified_input_bytes,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Checks {
    four_servers_observed: bool,
    same_socket: bool,
    same_local_addr: bool,
    zero_authorization_state: bool,
    zero_business_output: bool,
}
impl Checks {
    fn all(self) -> bool {
        self.four_servers_observed
            && self.same_socket
            && self.same_local_addr
            && self.zero_authorization_state
            && self.zero_business_output
    }
    fn json(self) -> Value {
        json!({
            "four_servers_observed": self.four_servers_observed,
            "same_socket": self.same_socket,
            "same_local_addr": self.same_local_addr,
            "zero_authorization_state": self.zero_authorization_state,
            "zero_business_output": self.zero_business_output,
        })
    }
}

fn judge(
    entries: &[Entry],
    local: Option<SocketAddr>,
    authorization_zero: bool,
    business_zero: bool,
) -> Checks {
    let four = entries.len() == SERVERS.len()
        && entries
            .iter()
            .map(|entry| entry.server)
            .collect::<BTreeSet<_>>()
            == SERVERS.into_iter().collect();
    Checks {
        four_servers_observed: four
            && entries
                .iter()
                .all(|entry| entry.request_sent && entry.external_addr.is_some()),
        same_socket: four && entries.iter().all(|entry| entry.socket == SOCKET),
        same_local_addr: four
            && local.is_some()
            && entries.iter().all(|entry| entry.local_addr == local),
        zero_authorization_state: authorization_zero,
        zero_business_output: business_zero,
    }
}

fn failure_reason(entries: &[Entry], checks: Checks) -> String {
    let mut parts = Vec::new();
    let missing: Vec<String> = entries
        .iter()
        .filter(|entry| entry.external_addr.is_none())
        .map(|entry| entry.server.to_string())
        .collect();
    if !missing.is_empty() {
        parts.push(format!("no observation from {}", missing.join(", ")));
    }
    if !checks.same_socket {
        parts.push("observations did not all come from the one Node socket".into());
    }
    if !checks.same_local_addr {
        parts.push("observations disagree on the actual local address".into());
    }
    if !checks.zero_authorization_state {
        parts.push("the STUN probe changed authorization state".into());
    }
    if !checks.zero_business_output {
        parts.push("the STUN probe produced business output".into());
    }
    if parts.is_empty() {
        parts.push("four servers were not all observed".into());
    }
    parts.join("; ")
}

/// `Resources` minus the admission rate-limit bookkeeping, which is input pacing rather than
/// authorization; the zero check below deliberately ignores `source_ips`/`prefixes`.
fn zero_authorization_state(resources: &Resources) -> bool {
    resources.neighbors == 0
        && resources.handshakes == 0
        && resources.sessions == 0
        && resources.hop_epochs == 0
        && resources.paths == 0
        && resources.labels == 0
        && resources.routes == 0
        && resources.inbox == 0
        && resources.pending == 0
        && resources.responses == 0
        && resources.candidates == 0
        && resources.challenges == 0
        && resources.rebind_candidates == 0
        && resources.rebind_probes == 0
        && resources.rebind_seats == 0
        && resources.rebind_selected == 0
        && resources.rebind_tuples == 0
        && resources.rebind_endpoints == 0
        && resources.label_limiters == 0
}

fn state_json(resources: &Resources) -> Value {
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
        "label_limiters": resources.label_limiters,
        "admission_source_ips": resources.source_ips,
        "admission_prefixes": resources.prefixes,
    })
}

struct Measurement {
    isolation: Option<Isolation>,
    local: Option<SocketAddr>,
    entries: Vec<Entry>,
    counts: Counts,
    state: Value,
    checks: Checks,
    elapsed_ms: u64,
}
impl Measurement {
    fn report(&self, verdict: Verdict, reason: Option<String>) -> Value {
        json!({
            "status": verdict.name(),
            "scenario_id": "nat_stun",
            "local_addr": self.local.map(|address| address.to_string()),
            "socket": SOCKET,
            "observations": self.entries.iter().map(Entry::json).collect::<Vec<_>>(),
            "requests": self.counts.requests,
            "replies": self.counts.replies,
            "rejected": self.counts.rejected,
            "pending": self.counts.pending,
            "observation_count": self.counts.observation_count,
            "elapsed_ms": self.elapsed_ms,
            "deadline_ms": DEADLINE_MS,
            "slice_ms": SLICE_MS,
            "checks": self.checks.json(),
            "state": self.state,
            "stats": self.counts.json(),
            "isolation": self.isolation.map(Isolation::json),
            "controlled_public_relay_test_allowed": mesh_lab::CONTROLLED_PUBLIC_RELAY_TEST_ALLOWED,
            "public_deployment_allowed": mesh_lab::PUBLIC_DEPLOYMENT_ALLOWED,
            "mesh_protocol_tested": false,
            "reason": reason,
        })
    }
}

/// The owned-child identity the parent harness handed over. Only these three numbers are used;
/// no other process of the host is inspected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Isolation {
    node_inode: u64,
    parent_inode: u64,
    own_inode: u64,
}
impl Isolation {
    fn json(self) -> Value {
        json!({
            "uid_map_initial": false,
            "child_netns_inode": self.node_inode,
            "parent_netns_inode": self.parent_inode,
            "own_netns_inode": self.own_inode,
            "note": "ownership is proven by the harness preflight and owned child chain, not here",
        })
    }
}

fn uid_map_rows(text: &str) -> Vec<(u64, u64, u64)> {
    text.lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let row = (
                parts.next()?.parse().ok()?,
                parts.next()?.parse().ok()?,
                parts.next()?.parse().ok()?,
            );
            parts.next().is_none().then_some(row)
        })
        .collect()
}

/// A missing map or a row covering the whole uid space means this is not a nested namespace.
fn uid_map_blocked(text: &str) -> bool {
    let rows = uid_map_rows(text);
    rows.is_empty() || rows.contains(&INITIAL_UID_MAP)
}

/// `/proc/self/ns/net` reads as `net:[4026532508]`.
fn link_inode(link: &str) -> Option<u64> {
    link.get(link.find('[')? + 1..)?
        .strip_suffix(']')?
        .parse()
        .ok()
}

/// Pure decision for the two harness-provided inodes, so the rejection paths stay testable
/// without touching a namespace, a socket or the network.
fn isolation_verdict(
    uid_map: &str,
    node_env: Option<&str>,
    parent_env: Option<&str>,
    own_link: Option<&str>,
) -> Result<Isolation, &'static str> {
    if uid_map_blocked(uid_map) {
        return Err("UID_MAP_INITIAL");
    }
    let node = node_env
        .and_then(|value| value.trim().parse::<u64>().ok())
        .ok_or("MESH_LAB_NODE_NETNS_INODE_MISSING")?;
    let parent = parent_env
        .and_then(|value| value.trim().parse::<u64>().ok())
        .ok_or("MESH_LAB_PARENT_NETNS_INODE_MISSING")?;
    if node == parent {
        return Err("NETNS_INODE_ENV_EQUAL");
    }
    let own = own_link
        .and_then(link_inode)
        .ok_or("OWN_NETNS_INODE_UNKNOWN")?;
    if own != node {
        return Err("OWN_NETNS_INODE_MISMATCH");
    }
    Ok(Isolation {
        node_inode: node,
        parent_inode: parent,
        own_inode: own,
    })
}

/// Minimal wrapper for the isolated-pair mode: the same guard verdict plus its actual JSON form,
/// so the pair reports the values this module really read instead of trusting the environment.
pub(super) fn guard_isolation() -> Result<Value, &'static str> {
    read_isolation().map(|isolation| isolation.json())
}

fn read_isolation() -> Result<Isolation, &'static str> {
    let uid_map =
        std::fs::read_to_string("/proc/self/uid_map").map_err(|_| "UID_MAP_UNREADABLE")?;
    let node_env = std::env::var("MESH_LAB_NODE_NETNS_INODE").ok();
    let parent_env = std::env::var("MESH_LAB_PARENT_NETNS_INODE").ok();
    let own_link = std::fs::read_link("/proc/self/ns/net")
        .ok()
        .map(|path| path.to_string_lossy().into_owned());
    isolation_verdict(
        &uid_map,
        node_env.as_deref(),
        parent_env.as_deref(),
        own_link.as_deref(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observed(server: SocketAddr, socket: u32, local: SocketAddr, external: SocketAddr) -> Entry {
        Entry {
            server,
            socket,
            local_addr: Some(local),
            external_addr: Some(external),
            observed_at: Some(7),
            expires_at: Some(30),
            request_sent: true,
            error: None,
        }
    }

    #[test]
    fn uid_map_gate_rejects_the_initial_user_namespace() {
        assert!(uid_map_blocked("0 0 4294967295\n"));
        assert!(uid_map_blocked(""));
        assert!(!uid_map_blocked("0 1000 1\n"));
        assert!(!uid_map_blocked("0 1000 1\n1 200000 65536\n"));
        assert_eq!(uid_map_rows("0 1000 1\n1 2\n"), vec![(0, 1000, 1)]);
    }

    #[test]
    fn isolation_guard_needs_two_distinct_inodes_and_the_owned_child() {
        let nested = "0 1000 1\n";
        let link = "net:[4026532508]";
        let ok = isolation_verdict(nested, Some("4026532508"), Some("7"), Some(link))
            .expect("owned child context");
        assert_eq!(
            (ok.node_inode, ok.parent_inode, ok.own_inode),
            (4_026_532_508, 7, 4_026_532_508)
        );
        assert_eq!(
            isolation_verdict(nested, Some("5"), Some("6"), Some(link)),
            Err("OWN_NETNS_INODE_MISMATCH")
        );
        assert_eq!(
            isolation_verdict(nested, Some("5"), Some("5"), Some("net:[5]")),
            Err("NETNS_INODE_ENV_EQUAL")
        );
        assert_eq!(
            isolation_verdict(nested, None, Some("6"), Some(link)),
            Err("MESH_LAB_NODE_NETNS_INODE_MISSING")
        );
        assert_eq!(
            isolation_verdict(nested, Some("5"), None, Some(link)),
            Err("MESH_LAB_PARENT_NETNS_INODE_MISSING")
        );
        assert_eq!(
            isolation_verdict("0 0 4294967295\n", Some("5"), Some("6"), Some(link)),
            Err("UID_MAP_INITIAL")
        );
        assert_eq!(
            isolation_verdict(nested, Some("5"), Some("6"), Some("net:[]")),
            Err("OWN_NETNS_INODE_UNKNOWN")
        );
    }

    #[test]
    fn pass_needs_four_same_socket_and_same_local_observations() {
        let local = SocketAddr::from(([10, 77, 0, 2], 41_000));
        let external = SocketAddr::from(([192, 168, 170, 2], 40_001));
        let good: Vec<Entry> = SERVERS
            .iter()
            .map(|server| observed(*server, SOCKET, local, external))
            .collect();
        assert!(judge(&good, Some(local), true, true).all());
        let mut duplicate = good.clone();
        duplicate[1].server = duplicate[0].server;
        assert!(!judge(&duplicate, Some(local), true, true).all());
        let complete = Counts {
            requests: 4,
            replies: 4,
            observation_count: 4,
            ..Counts::default()
        };
        assert!(complete.exchange_complete());
        assert!(
            !Counts {
                requests: 0,
                ..complete
            }
            .exchange_complete()
        );
        assert!(
            !Counts {
                pending: 1,
                ..complete
            }
            .exchange_complete()
        );
        assert!(
            !Counts {
                rejected: 1,
                ..complete
            }
            .exchange_complete()
        );
        assert!(!judge(&good[..3], Some(local), true, true).all());
        let mut other_local = good.clone();
        other_local[2].local_addr = Some(SocketAddr::from(([10, 77, 0, 2], 41_001)));
        assert!(!judge(&other_local, Some(local), true, true).same_local_addr);
        let mut other_socket = good.clone();
        other_socket[1].socket = 1;
        assert!(!judge(&other_socket, Some(local), true, true).same_socket);
        assert!(!judge(&good, Some(local), false, true).all());
        assert!(!judge(&good, Some(local), true, false).all());
    }

    #[test]
    fn business_or_signature_traffic_is_never_a_pass() {
        let zero = Counts::default();
        assert!(zero.business_zero());
        assert!(
            !Counts {
                delivered: 1,
                ..zero
            }
            .business_zero()
        );
        assert!(
            !Counts {
                signatures: 1,
                ..zero
            }
            .business_zero()
        );
        assert!(
            !Counts {
                noise_started: 1,
                ..zero
            }
            .business_zero()
        );
        let report = blocked("UID_MAP_INITIAL").report;
        assert_eq!(report["status"], json!("BLOCKED"));
        assert_eq!(report["observations"], json!([]));
        assert_eq!(report["controlled_public_relay_test_allowed"], json!(false));
        assert_eq!(report["public_deployment_allowed"], json!(false));
        assert_eq!(report["mesh_protocol_tested"], json!(false));
    }
}
