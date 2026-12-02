//! Default-off background discovery: one blocking worker per Node owns the DHT actor
//! and the protected secret, runs one lookup every 60 s and publishes at most 64 addresses.
//!
//! The Node pairs each published address with an already trusted seed and hands the pair to the
//! existing authenticated Neighbor entry (`begin_discovered_neighbor`). An address never becomes an
//! identity, a route or a permission; a refused or expired hint is dropped and the ordinary
//! PROBE/PEX/Relay/Session heuristics stay untouched.
//!
//! Announcement is never the worker's own idea. The Node captures at most one approval per tick —
//! the exact external tuple of its own mesh socket, the generation it was captured in and an
//! absolute deadline — and the worker publishes it only with the same key it just queried, while
//! that generation and deadline still hold. An observation is not a reachability proof, so the
//! side is gated by the local opt-in and the strict `Announce` policy, and the compensating gate is
//! [`dht::verify_announce`]: the published tuple must name the WAN this backend really observed and
//! may not borrow the DHT socket's own port.
//!
//! Lifecycle: only the worker owns the DHT actor, the secret and the last close, and it does so on
//! its own blocking thread. A stop is signalled synchronously (hints and approvals of the old
//! generation are void at once) and the caller gets a ticket that owns nothing of the Node, so
//! business polling never waits for the SDK's blocking join.
#[cfg(test)]
#[path = "batch_tests.rs"]
mod batch_tests;
#[cfg(test)]
#[path = "membership_tests.rs"]
mod membership_tests;

use super::{
    DiscoverySecret, DiscoverySeeds,
    dht::{DhtBackend, MAX_BOOTSTRAP, MAX_RESULTS, unicast},
};
use crate::{Bucket, Node, native::member::MemberFence};
use bee_core::{Error, NetworkId, NodeId, PathId, Result, identity::Trust, management::DhtMode};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs},
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard, TryLockError,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError},
    },
    thread,
    time::{Duration, Instant},
};

/// Fixed lookup period; the current and the rotated-out key take turns in the same budget.
pub const LOOKUP_PERIOD_MS: u64 = 60_000;
/// Local validity of one published batch, counted from its first local observation.
pub const HINT_TTL_MS: u64 = 75_000;
/// Addresses accepted from one batch.
pub const MAX_HINTS: usize = MAX_RESULTS;
/// Hints and distinct seeds admitted per poll.
pub const MAX_POLL_HINTS: usize = 4;
pub const MAX_POLL_SEEDS: usize = 4;
/// Control queue depth: a full queue refuses instead of blocking the Node.
const CONTROL_QUEUE: usize = 8;
/// Bounded wait so a parked worker reacts to stop without spinning.
const PARK_MS: u64 = 500;
/// Retry after a failed open or a missing record; never a tight loop on the blocking thread.
const RETRY_MS: u64 = 5_000;
/// One extra close attempt, then the failure is reported instead of a fake success.
const CLOSE_RETRY_MS: u64 = 250;
/// Bounded drop join of the SDK actor thread, restated from `vendor/mainline/src/dht/lifecycle.rs`
/// (`DROP_JOIN_WAIT`): that crate keeps the value private and does not export it.
const DHT_DROP_JOIN_WAIT: Duration = Duration::from_secs(1);
/// Tail one bounded close may still need beyond its own sum: the actor ends its current round after
/// the stop flag, and a join that outlived its bounded wait is entered unconditionally.
const CLOSE_BUDGET_SLACK: Duration = Duration::from_secs(2);
/// Worker clock before its first sample; a deadline is never converted with an unknown origin.
const CLOCK_UNKNOWN: u64 = u64::MAX;

/// Time one close-path step, so a close that outlives its budget is a measurement.
///
/// Only the test build records the mapping close sequence.
pub(super) fn timed<T>(label: &str, step: impl FnOnce() -> T) -> T {
    let started = Instant::now();
    let value = step();
    close_trace(label, started.elapsed());
    value
}

/// Report one close-path measurement of `timed`; disabled builds keep the call site free of `cfg`.
pub(super) fn close_trace(_label: &str, _took: Duration) {
    #[cfg(all(test, feature = "connectivity-mapping"))]
    eprintln!("DHT_CLOSE_TRACE {} {}us", _label, _took.as_micros());
}

/// Automatic attempts allowed per (seed, address) and per address before a new batch is needed.
const HINT_ATTEMPTS: u8 = 3;
/// A timed-out NeighborAuth delays only the exact discovery pair, without renewing its budget.
const FAILURE_BACKOFF_MS: u64 = 5_000;
/// Total attempt records kept for the whole Node; a full table refuses a new pair and never
/// evicts a live one.
pub(super) const MAX_CONTAINER: usize = 64;
/// At most 4 attempts per /24, from at most 16 remembered prefixes.
pub(super) const PREFIX_LIMIT: u64 = 4;
pub(super) const MAX_PREFIXES: usize = 16;
/// A stale pair keeps its spent credit for four lookup periods before a sweep may reuse the slot.
pub(super) const ATTEMPT_RETENTION_MS: u64 = LOOKUP_PERIOD_MS * 4;
/// A prefix slot follows its last admitted attempt for the same bounded window.
pub(super) const PREFIX_RETENTION_MS: u64 = ATTEMPT_RETENTION_MS;
/// At most 8 auth attempts per second across every seed, separate from the DATA buckets.
const ATTEMPTS_BURST: u64 = 8;
/// A trusted seed is dialed at most once per two seconds.
const SEED_COOLDOWN_MS: u64 = 2_000;

/// Optional DHT actor settings.
#[derive(Clone, Copy, Debug, Default)]
pub struct DhtOptions {
    /// Force query-only participation; HostPermit requires it, even when unset.
    pub read_only: Option<bool>,
    pub listen_port: Option<u16>,
    pub public_ip: Option<Ipv4Addr>,
    /// Operator-declared external mesh tuple, still requiring corroboration.
    pub public_endpoint: Option<SocketAddrV4>,
    /// Recompute the local seed set from Trust on each tick.
    pub dynamic_seeds: bool,
}

/// One protected secret record plus the bounded list of already trusted seeds it may be paired
/// with, and at most 8 literal IPv4 DHT routers or host names. Nothing here is a mesh address or
/// a port.
pub struct Config {
    /// Protected record read, rotated and never created by the worker. The Node only passes the
    /// path; every file access stays on the blocking thread.
    pub secret: PathBuf,
    /// At most [`MAX_POLL_SEEDS`] unique, currently trusted identities; an address carries none.
    pub seeds: Vec<NodeId>,
    /// At most [`MAX_BOOTSTRAP`] literal IPv4 routers; never a mesh endpoint.
    pub bootstrap: Vec<SocketAddrV4>,
    /// At most [`MAX_BOOTSTRAP`] host names, resolved once when discovery starts. Only IPv4
    /// answers are accepted; the adapter still receives literals and never resolves anything.
    pub bootstrap_names: Vec<String>,
    /// Direct-policy actor configuration; native permits remain client-only.
    pub options: DhtOptions,
    /// Local opt-in of the announcement side; the lookup side never needs it.
    pub announce: bool,
    /// Optional index of the local IPv4 socket the DHT source is bound on.
    ///
    /// A host with a public address and a management address has two IPv4 sockets, so the source
    /// cannot be inferred. Absent, a single IPv4 socket is chosen automatically and two are
    /// refused; naming one removes the ambiguity without relaxing anything else.
    pub source_socket: Option<usize>,
}
#[cfg(test)]
static RESOLVER_PAUSE: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>> = Mutex::new(None);

#[cfg(test)]
thread_local! {
    static OPEN_PAUSE: std::cell::RefCell<Option<super::dht::OpenPause>> = const { std::cell::RefCell::new(None) };
}

impl Config {
    /// Resolve the host names once, then hand only literals to the adapter.
    ///
    /// The merged list stays within [`MAX_BOOTSTRAP`] and every resolved address must pass the
    /// same target rule as [`DhtBackend::open`]; a name with no IPv4 answer is an explicit failure,
    /// never an empty bootstrap that would look like a working lookup.
    fn resolved(bootstrap: Vec<SocketAddrV4>, names: Vec<String>) -> Result<Vec<SocketAddrV4>> {
        let mut bootstrap = bootstrap;
        if bootstrap.len().saturating_add(names.len()) > MAX_BOOTSTRAP {
            return Err(Error::Invalid("DHT_BOOTSTRAP_LIMIT"));
        }
        for name in names {
            #[cfg(test)]
            if name == "resolver-failure.invalid:6881" {
                return Err(Error::Invalid("DHT_BOOTSTRAP_UNRESOLVED"));
            }
            #[cfg(test)]
            if name == "resolver-pause.invalid:6881" {
                let pause = lock(&RESOLVER_PAUSE).take().expect("resolver test hook");
                let _ = pause.0.send(());
                let _ = pause.1.recv_timeout(Duration::from_secs(10));
                Self::append_resolved(
                    &mut bootstrap,
                    SocketAddrV4::new(Ipv4Addr::LOCALHOST, 6881),
                )?;
                continue;
            }
            let mut ipv4 = name
                .as_str()
                .to_socket_addrs()
                .map_err(|_| Error::Invalid("DHT_BOOTSTRAP_UNRESOLVED"))?
                .filter_map(|address| match address {
                    SocketAddr::V4(address) => Some(address),
                    SocketAddr::V6(_) => None,
                })
                .peekable();
            if ipv4.peek().is_none() {
                return Err(Error::Invalid("DHT_BOOTSTRAP_UNRESOLVED"));
            }
            for address in ipv4 {
                Self::append_resolved(&mut bootstrap, address)?;
            }
        }
        Ok(bootstrap)
    }

    fn append_resolved(bootstrap: &mut Vec<SocketAddrV4>, address: SocketAddrV4) -> Result<()> {
        if address.port() == 0 {
            return Err(Error::Invalid("DISCOVERY_BOOTSTRAP_PORT"));
        }
        if !unicast(address) {
            return Err(Error::Invalid("DHT_BOOTSTRAP_NOT_PERMITTED"));
        }
        if !bootstrap.contains(&address) {
            if bootstrap.len() >= MAX_BOOTSTRAP {
                return Err(Error::Invalid("DHT_BOOTSTRAP_LIMIT"));
            }
            bootstrap.push(address);
        }
        Ok(())
    }

    fn validate(&self, trust: &Trust, own: NodeId) -> Result<()> {
        if self
            .source_socket
            .is_some_and(|index| index >= crate::MAX_BIND_ADDRESSES)
        {
            return Err(Error::Invalid("DISCOVERY_SOURCE_SOCKET"));
        }
        if self.secret.as_os_str().is_empty() {
            return Err(Error::Invalid("DISCOVERY_SECRET_PATH"));
        }
        if self
            .options
            .public_endpoint
            .is_some_and(|endpoint| !unicast(endpoint))
        {
            return Err(Error::Invalid("DHT_ANNOUNCE_NOT_PERMITTED"));
        }
        if self.seeds.len() > MAX_POLL_SEEDS {
            return Err(Error::Invalid("DISCOVERY_SEED_LIMIT"));
        }
        if self
            .bootstrap
            .len()
            .saturating_add(self.bootstrap_names.len())
            > MAX_BOOTSTRAP
        {
            return Err(Error::Invalid("DHT_BOOTSTRAP_LIMIT"));
        }
        if self.bootstrap.is_empty()
            && self.bootstrap_names.is_empty()
            && self.options.read_only == Some(true)
        {
            return Err(Error::Invalid("DHT_BOOTSTRAP_LIMIT"));
        }
        for address in &self.bootstrap {
            if address.port() == 0 {
                return Err(Error::Invalid("DISCOVERY_BOOTSTRAP_PORT"));
            }
            // A public rendezvous and a private bootstrap may be mixed in one list: both only
            // have to be tuples the backend's own request filter would admit.
            if !unicast(*address) {
                return Err(Error::Invalid("DHT_BOOTSTRAP_NOT_PERMITTED"));
            }
        }
        for name in &self.bootstrap_names {
            let (host, port) = name
                .rsplit_once(':')
                .ok_or(Error::Invalid("DHT_BOOTSTRAP_UNRESOLVED"))?;
            let port: u16 = port
                .parse()
                .map_err(|_| Error::Invalid("DHT_BOOTSTRAP_UNRESOLVED"))?;
            if host.is_empty()
                || host
                    .bytes()
                    .any(|byte| byte.is_ascii_whitespace() || byte == b':' || byte == 0)
            {
                return Err(Error::Invalid("DHT_BOOTSTRAP_UNRESOLVED"));
            }
            if port == 0 {
                return Err(Error::Invalid("DISCOVERY_BOOTSTRAP_PORT"));
            }
            if let Ok(ip) = host.parse::<Ipv4Addr>()
                && !unicast(SocketAddrV4::new(ip, port))
            {
                return Err(Error::Invalid("DHT_BOOTSTRAP_NOT_PERMITTED"));
            }
        }
        let mut seen = BTreeSet::new();
        for seed in &self.seeds {
            if *seed == own {
                return Err(Error::Invalid("DISCOVERY_SEED_SELF"));
            }
            if !seen.insert(*seed) {
                return Err(Error::Invalid("DISCOVERY_SEED_DUPLICATE"));
            }
            // Identity is asserted here, from `Trust`; a lookup result never creates a member.
            trust.member(seed)?;
        }
        // An announce opt-in without the mapping backend has no tuple to publish at all.
        #[cfg(not(feature = "connectivity-mapping"))]
        {
            if self.announce {
                return Err(Error::Invalid("DISCOVERY_ANNOUNCE_UNSUPPORTED"));
            }
        }
        Ok(())
    }
}

/// Managed participation rule: a healthy committed view and a policy that is not `Off`.
pub(super) fn policy_allows(healthy: bool, dht: Option<DhtMode>) -> bool {
    healthy && dht.is_some_and(|mode| mode != DhtMode::Off)
}

/// Three-state gate: `None` means "this Node has no management plane at all".
///
/// A plane that is enabled without a published view is a managed Node without a committed policy,
/// so it denies; it is never treated as unmanaged.
pub(super) fn managed_policy_allows(gate: Option<(bool, Option<DhtMode>)>) -> bool {
    match gate {
        None => true,
        Some((healthy, dht)) => policy_allows(healthy, dht),
    }
}

fn native_participation_allows(gate: Option<(bool, Option<DhtMode>)>, member: Result<()>) -> bool {
    member.is_ok() && gate.is_some_and(|(healthy, dht)| policy_allows(healthy, dht))
}

/// Announcement is stricter than participation: only the committed `Announce` mode publishes, while
/// `Lookup` and `Off` never do — "not `Off`" is not an announcement permit.
#[cfg(feature = "connectivity-mapping")]
pub(super) fn announce_policy_allows(healthy: bool, dht: Option<DhtMode>) -> bool {
    healthy && matches!(dht, Some(DhtMode::Announce))
}

/// Three-state variant of [`announce_policy_allows`]; `None` is a Node with no management plane.
#[cfg(feature = "connectivity-mapping")]
pub(super) fn managed_announce_allows(gate: Option<(bool, Option<DhtMode>)>) -> bool {
    match gate {
        None => true,
        Some((healthy, dht)) => announce_policy_allows(healthy, dht),
    }
}

/// The host-side conditions of one announcement; each field is its own authorization.
#[cfg(feature = "connectivity-mapping")]
#[derive(Clone, Copy)]
pub(super) struct AnnounceGate {
    /// Local opt-in from [`Config`]; the announcement side stays default-off.
    pub(super) enabled: bool,
    /// `(healthy, committed mode)`; `None` means the Node has no management plane at all.
    pub(super) policy: Option<(bool, Option<DhtMode>)>,
    /// The answer still belongs to this Node's own bound socket tuple.
    pub(super) exact: bool,
    /// A current member term, so a policy record never outlives its member.
    pub(super) member: bool,
}

/// The one external mesh tuple this tick may publish, or nothing at all.
///
/// Every condition is checked on its own and none is inferred from another: the local opt-in, the
/// strict `Announce` policy, a current member term, the exact own tuple and an answer whose own
/// window has not ended. Publishing is *not* additionally gated on a reachability proof: the
/// announcement path itself re-derives the mesh port and compares the tuple with the WAN the DHT
/// confirmed, so an unpublishable answer is refused there rather than silently dropped here. This
/// never upgrades a mapping answer to a verified transport.
#[cfg(feature = "connectivity-mapping")]
pub(super) fn announce_candidate(
    gate: AnnounceGate,
    answer: Option<(SocketAddrV4, u64)>,
    now: u64,
) -> Option<SocketAddrV4> {
    if !gate.enabled || !gate.exact || !gate.member {
        return None;
    }
    if !managed_announce_allows(gate.policy) {
        return None;
    }
    let (external, deadline) = answer?;
    (now < deadline).then_some(external)
}

/// One bounded poll's worth of paired dials.
pub(super) type DialAttempts = Vec<(NodeId, SocketAddrV4)>;

/// A batch is only publishable while the generation its query started in is still current.
pub(super) fn batch_valid(start: u64, current: u64) -> bool {
    start == current
}

/// The single key of one cycle and whether it is the rotated-out one.
#[derive(Clone, Copy)]
pub(super) struct CycleKey {
    pub(super) bytes: [u8; 20],
    /// The rotated-out key must still be inside its window when the announcement runs.
    pub(super) rotated: bool,
}

/// The one key of a cycle: the current key, and on every other cycle the rotated-out key while its
/// window is open.
///
/// Both keys share the same period, the same single active query and the same attempt budget, so a
/// rotation never doubles the query rate or the announcement rate.
pub(super) fn cycle_key(secret: &DiscoverySecret, cycle: u64, now: u64) -> Option<CycleKey> {
    if cycle % 2 == 1
        && let Ok(Some(key)) = secret.previous(now)
    {
        return Some(CycleKey {
            bytes: *key.as_bytes(),
            rotated: true,
        });
    }
    secret.current().ok().map(|key| CycleKey {
        bytes: *key.as_bytes(),
        rotated: false,
    })
}

/// Read-only summary of the latest discovery worker publication.
#[derive(Clone, Debug)]
pub(crate) struct Diagnostics {
    pub(crate) sequence: u64,
    pub(crate) generation: u64,
    pub(crate) hints_count: usize,
    pub(crate) error: Option<&'static str>,
    pub(crate) announce_error: Option<&'static str>,
}

/// One published lookup batch: the latest value only, replaced in place.
#[derive(Clone, Debug, Default)]
pub(super) struct Snapshot {
    pub(super) sequence: u64,
    pub(super) generation: u64,
    pub(super) hints: Vec<SocketAddrV4>,
    pub(super) error: Option<&'static str>,
    /// Announcement outcome of the same batch; it never replaces the hints of that batch.
    pub(super) announce_error: Option<&'static str>,
    /// First Node logical observation and a latched expiry bit; never a worker clock sample.
    pub(super) observed: Option<(u64, bool)>,
}

/// A non-owner SDK fence tied to the mapping snapshot that authorized this announcement.
#[cfg(feature = "connectivity-mapping")]
#[derive(Clone)]
struct BindingFence {
    reader: tokio::sync::watch::Receiver<portmapper::BindingState>,
    expected_revision: u64,
    #[cfg(target_os = "linux")]
    native: Option<crate::native::mapping::MappingFence>,
    /// Retains a local synthetic watch for non-mapping observations.
    _source: Option<tokio::sync::watch::Sender<portmapper::BindingState>>,
    socket: Option<std::sync::Weak<()>>,
    policy: Option<PolicyFence>,
}

#[cfg(feature = "connectivity-mapping")]
#[derive(Clone)]
struct PolicyFence {
    ready: Arc<AtomicBool>,
    version: Arc<AtomicU64>,
    expected: u64,
}

#[cfg(feature = "connectivity-mapping")]
impl BindingFence {
    fn current(&self) -> bool {
        let state = *self.reader.borrow();
        let current = self.reader.has_changed().is_ok()
            && state.valid
            && state.revision != u64::MAX
            && state.revision == self.expected_revision;
        #[cfg(target_os = "linux")]
        let current = current && self.native.as_ref().is_none_or(|fence| fence.current());
        current
            && self
                .socket
                .as_ref()
                .is_none_or(|socket| socket.upgrade().is_some())
            && self.policy.as_ref().is_none_or(|policy| {
                policy.ready.load(Ordering::Acquire)
                    && policy.version.load(Ordering::Acquire) == policy.expected
            })
    }

    fn same_fact(&self, other: &Self) -> bool {
        let same = self.expected_revision == other.expected_revision;
        #[cfg(target_os = "linux")]
        let same = same
            && match (&self.native, &other.native) {
                (None, None) => true,
                (Some(a), Some(b)) => a.same_fact(b),
                _ => false,
            };
        same && match (&self.socket, &other.socket) {
            (None, None) => true,
            (Some(a), Some(b)) => std::sync::Weak::ptr_eq(a, b),
            _ => false,
        } && match (&self.policy, &other.policy) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(&a.version, &b.version) && a.expected == b.expected,
            _ => false,
        }
    }

    /// Synthetic source for legacy control/clock units only, never for a Node/kernel fixture.
    #[cfg(test)]
    fn synthetic() -> Self {
        let (source, reader) = tokio::sync::watch::channel(portmapper::BindingState {
            revision: 7,
            valid: true,
        });
        Self {
            reader,
            expected_revision: 7,
            #[cfg(target_os = "linux")]
            native: None,
            _source: Some(source),
            socket: None,
            policy: None,
        }
    }
}

/// One host-approved announcement, captured by the Node and never re-stamped by the worker.
#[derive(Clone)]
struct Approval {
    generation: u64,
    epoch: u64,
    external: SocketAddrV4,
    /// Absolute deadline in this worker's own clock.
    expires: u64,
    #[cfg(feature = "connectivity-mapping")]
    binding: Option<BindingFence>,
}

/// Identity of a mapping observation, kept independently of discovery's generation.
#[derive(Clone)]
struct Candidate {
    mapping_generation: u64,
    observed_ms: u64,
    revision: u64,
    socket: usize,
    local: SocketAddrV4,
    external: SocketAddrV4,
    deadline: u64,
    #[cfg(feature = "connectivity-mapping")]
    binding: Option<BindingFence>,
}

impl Candidate {
    fn stamp(&self) -> (u64, u64) {
        (self.mapping_generation, self.revision)
    }

    /// Mapping revisions and STUN revisions are independent; only their observation clock is
    /// shared. Prefer a gateway fact if both were observed in the same poll.
    fn newer_than(&self, previous: &Self) -> bool {
        #[cfg(feature = "connectivity-mapping")]
        {
            let from_observation = |candidate: &Self| {
                candidate
                    .binding
                    .as_ref()
                    .is_some_and(|fence| fence._source.is_some())
            };
            let observed = from_observation(self);
            let previous_observed = from_observation(previous);
            if observed != previous_observed {
                return (self.observed_ms, !observed) > (previous.observed_ms, !previous_observed);
            }
        }
        self.stamp() > previous.stamp()
    }

    fn same_fact(&self, other: &Self) -> bool {
        let same = self.stamp() == other.stamp()
            && self.observed_ms == other.observed_ms
            && self.socket == other.socket
            && self.local == other.local
            && self.external == other.external;
        #[cfg(feature = "connectivity-mapping")]
        let same = same
            && match (&self.binding, &other.binding) {
                (None, None) => true,
                (Some(a), Some(b)) => a.same_fact(b),
                _ => false,
            };
        same
    }
}

/// Node-owned single slot: stopping a worker never resets a mapping fact's real-time window.
pub(crate) struct AnnouncementWindow {
    fact: Candidate,
    expires: Instant,
}

#[cfg(all(test, feature = "connectivity-mapping"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TestApproval {
    generation: u64,
    epoch: u64,
    pub(super) external: SocketAddrV4,
}

#[cfg(all(test, feature = "connectivity-mapping"))]
#[derive(Clone)]
pub(super) struct TestCycleHandle {
    worker: Arc<()>,
    id: u64,
    approval: Option<TestApproval>,
    binding: Option<BindingFence>,
    expires: Option<u64>,
    generation: u64,
    epoch: u64,
    approved: Option<(u64, SocketAddrV4, u64)>,
    queued: bool,
}

#[cfg(all(test, feature = "connectivity-mapping"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum TestAnnounceOutcome {
    Succeeded,
    Failed(String),
    Refused(&'static str),
    NotAttempted,
    Stale,
    WorkerStopped,
}

#[cfg(all(test, feature = "connectivity-mapping"))]
#[derive(Clone, Debug, PartialEq, Eq)]
struct TestAnnounceResult {
    id: u64,
    approval: Option<TestApproval>,
    outcome: TestAnnounceOutcome,
}

enum Command {
    Stop,
    Rotate(u64),
    /// Mirror the Node's trusted seed selection on the worker control stream.
    ReplaceSeeds(Vec<NodeId>),
    /// Host decision: publish `external` for the generation it was captured in until it expires.
    Approve(Approval),
    /// Void the current approval at once, so a pending or revoked authorization is never handed
    /// back by a later cycle.
    Revoke,
    /// Test-only: run one cycle instead of waiting out the production period.
    #[cfg(all(test, feature = "connectivity-mapping"))]
    Cycle,
    #[cfg(all(test, feature = "connectivity-mapping"))]
    TrackedCycle(u64),
}

#[derive(Clone, Copy, Default)]
pub(super) struct Attempt {
    pub(super) count: u8,
    pub(super) inflight: Option<(PathId, u64)>,
    pub(super) inflight_socket: Option<usize>,
    /// Current generation and exact authenticated first-hop socket/epoch; the address is the key.
    pub(super) authenticated: Option<(u64, usize, bee_core::EpochId, u64)>,
    pub(super) failure: Option<(u64, u64)>,
    /// Latest monotonic observation of this pair; only a stale, inactive record is swept.
    pub(super) last: u64,
}
impl Attempt {
    /// A live dial, an unexpired authentication or a pending backoff is never swept for age.
    fn active(&self, now: u64) -> bool {
        self.inflight.is_some()
            || self
                .authenticated
                .is_some_and(|(_, _, _, until)| until > now)
            || self.failure.is_some_and(|(_, until)| until > now)
    }

    fn touch(&mut self, now: u64) {
        self.last = self.last.max(now);
    }
}

/// One remembered /24: its token bucket plus the last monotonic use of the slot itself.
pub(super) struct Prefix {
    pub(super) bucket: Bucket,
    pub(super) last: u64,
}
impl Prefix {
    pub(super) fn new(now: u64) -> Self {
        Self {
            bucket: Bucket::new(PREFIX_LIMIT, PREFIX_LIMIT),
            last: now,
        }
    }

    fn touch(&mut self, now: u64) {
        self.last = self.last.max(now);
    }
}

/// Per-poll admission of published addresses; a Node-side table only, never a Peer or Path one.
pub(super) struct Admission {
    pub(super) seen: u64,
    pub(super) received_at: u64,
    pub(super) attempts: BTreeMap<(NodeId, SocketAddrV4), Attempt>,
    pub(super) prefixes: BTreeMap<[u8; 3], Prefix>,
    seeds: BTreeMap<NodeId, u64>,
    budget: Bucket,
    /// Where the next poll starts inside one batch, so the tail is not starved by the budget.
    cursor: usize,
    /// Monotonic floor: a regressed Node clock can neither expire nor refresh a record.
    clock: u64,
}
impl Admission {
    pub(super) fn new() -> Self {
        Self {
            seen: 0,
            received_at: 0,
            attempts: BTreeMap::new(),
            prefixes: BTreeMap::new(),
            seeds: BTreeMap::new(),
            budget: Bucket::new(ATTEMPTS_BURST, ATTEMPTS_BURST),
            cursor: 0,
            clock: 0,
        }
    }

    fn observe(&mut self, now: u64) -> u64 {
        self.clock = self.clock.max(now);
        self.clock
    }

    /// Drop only records that are both old and inactive, so live dials and their slots survive.
    ///
    /// Work is bounded by the two hard capacities. A prefix is removed only after no retained
    /// attempt still names it, and a regressed clock never shortens a record's lifetime.
    pub(super) fn sweep(&mut self, now: u64) {
        let now = self.observe(now);
        self.attempts.retain(|_, attempt| {
            attempt.active(now) || now.saturating_sub(attempt.last) < ATTEMPT_RETENTION_MS
        });
        let named: BTreeSet<[u8; 3]> = self
            .attempts
            .keys()
            .map(|(_, address)| prefix_of(*address))
            .collect();
        self.prefixes.retain(|prefix, entry| {
            named.contains(prefix) || now.saturating_sub(entry.last) < PREFIX_RETENTION_MS
        });
    }

    /// Associate only an actually started discovery dial with its existing bounded pair.
    pub(super) fn started(
        &mut self,
        peer: NodeId,
        address: SocketAddrV4,
        id: PathId,
        generation: u64,
    ) {
        if let Some(entry) = self.attempts.get_mut(&(peer, address)) {
            entry.inflight = Some((id, generation));
            entry.inflight_socket = None;
            entry.authenticated = None;
            entry.failure = None;
        }
    }

    /// A transient local refusal started no dial, so its reserved attempt is returned.
    ///
    /// The empty record and its now-unused prefix are dropped, which immediately frees one slot of
    /// each hard capacity. A live or authenticated pair is never refunded.
    pub(super) fn refund(&mut self, peer: NodeId, address: SocketAddrV4, now: u64) {
        let now = self.observe(now);
        let key = (peer, address);
        let empty = match self.attempts.get_mut(&key) {
            Some(entry)
                if entry.inflight.is_none() && entry.authenticated.is_none() && entry.count > 0 =>
            {
                entry.count -= 1;
                entry.touch(now);
                entry.count == 0 && !entry.active(now)
            }
            _ => false,
        };
        if !empty {
            return;
        }
        self.attempts.remove(&key);
        let prefix = prefix_of(address);
        let orphan = !self
            .attempts
            .keys()
            .any(|(_, other)| prefix_of(*other) == prefix);
        if orphan {
            self.prefixes.remove(&prefix);
        }
    }

    /// Feedback never creates a pair, and old IDs and generations cannot affect a newer dial.
    pub(super) fn finished(
        &mut self,
        peer: NodeId,
        address: SocketAddrV4,
        id: PathId,
        generation: u64,
        timed_out: bool,
        now: u64,
    ) {
        let now = self.observe(now);
        let Some(entry) = self.attempts.get_mut(&(peer, address)) else {
            return;
        };
        if entry.inflight != Some((id, generation)) {
            return;
        }
        entry.inflight = None;
        entry.inflight_socket = None;
        entry.failure = timed_out.then_some((generation, now.saturating_add(FAILURE_BACKOFF_MS)));
        entry.touch(now);
    }

    /// Whether every pair is permanently refused, not merely cooling down or rate limited.
    fn exhausted(&self, snapshot: &Snapshot, seeds: &[NodeId]) -> bool {
        !snapshot.hints.is_empty()
            && !seeds.is_empty()
            && snapshot.hints.iter().all(|address| {
                seeds.iter().all(|seed| {
                    let entry = self.attempts.get(&(*seed, *address));
                    if entry.is_some_and(|entry| {
                        entry
                            .inflight
                            .is_some_and(|(_, generation)| generation == snapshot.generation)
                    }) {
                        return false;
                    }
                    let known = entry.map_or(0, |entry| entry.count);
                    known >= HINT_ATTEMPTS
                        || (known == 0 && self.attempts.len() >= MAX_CONTAINER)
                        || (!self.prefixes.contains_key(&prefix_of(*address))
                            && self.prefixes.len() >= MAX_PREFIXES)
                })
            })
    }

    /// Bounded selection for exactly one poll.
    ///
    /// A stale generation, an expired batch or a refused budget yields nothing: the caller then
    /// only keeps its ordinary heuristics. Seed pairing happens here because an address carries no
    /// identity at all.
    pub(super) fn poll(
        &mut self,
        snapshot: &Snapshot,
        seeds: &[NodeId],
        generation: u64,
        now: u64,
    ) -> DialAttempts {
        let now = self.observe(now);
        self.sweep(now);
        if snapshot.generation != generation {
            return Vec::new();
        }
        // The first local observation starts the short TTL; a replay never extends it. A regressed
        // clock cannot move that origin backwards and shorten the window.
        if self.seen != snapshot.sequence {
            self.seen = snapshot.sequence;
            self.received_at = now;
        }
        if now.saturating_sub(self.received_at) >= HINT_TTL_MS {
            return Vec::new();
        }
        let mut picked = Vec::new();
        let mut used = BTreeSet::new();
        let total = snapshot.hints.len();
        if total == 0 {
            return Vec::new();
        }
        let start = self.cursor % total;
        let mut examined = 0;
        while examined < total {
            if picked.len() >= MAX_POLL_HINTS || used.len() >= MAX_POLL_SEEDS {
                break;
            }
            let address = snapshot.hints[(start + examined) % total];
            examined += 1;
            for seed in seeds.iter().take(MAX_POLL_SEEDS) {
                let key = (*seed, address);
                let entry = self.attempts.get_mut(&key);
                let known = if let Some(entry) = entry {
                    if entry
                        .inflight
                        .is_some_and(|(_, started_generation)| started_generation == generation)
                    {
                        continue;
                    }
                    if let Some((failed_generation, until)) = entry.failure {
                        if failed_generation == generation && now < until {
                            continue;
                        }
                        entry.failure = None;
                    }
                    entry.count
                } else {
                    0
                };
                if known >= HINT_ATTEMPTS {
                    continue;
                }
                if known == 0 && self.attempts.len() >= MAX_CONTAINER {
                    // A full container refuses a new pair and never evicts a live one.
                    break;
                }
                if self
                    .seeds
                    .get(seed)
                    .is_some_and(|last| now < last.saturating_add(SEED_COOLDOWN_MS))
                {
                    continue;
                }
                let prefix = prefix_of(address);
                if !self.prefixes.contains_key(&prefix) && self.prefixes.len() >= MAX_PREFIXES {
                    continue;
                }
                // A saturated prefix must not spend global credit, and a saturated global
                // bucket must not allocate a prefix slot or spend local credit.
                if self
                    .prefixes
                    .get(&prefix)
                    .is_some_and(|entry| !entry.bucket.has_credit(1, now))
                    || !self.budget.has_credit(1, now)
                {
                    continue;
                }
                self.budget.take(1, now);
                let entry = self
                    .prefixes
                    .entry(prefix)
                    .or_insert_with(|| Prefix::new(now));
                entry.bucket.take(1, now);
                entry.touch(now);
                let entry = self.attempts.entry(key).or_default();
                entry.count += 1;
                entry.touch(now);
                self.seeds.insert(*seed, now);
                used.insert(*seed);
                picked.push(key);
                break;
            }
        }
        // The next poll starts where this one stopped: the tail of a long batch gets its turn
        // instead of every budget always landing on the first entries.
        self.cursor = (start + examined) % total;
        picked
    }
}

#[cfg(test)]
type RefreshPause = (mpsc::Sender<(bool, Instant)>, mpsc::Receiver<()>);

#[cfg(test)]
thread_local! {
    static REFRESH_PAUSE: std::cell::RefCell<Option<RefreshPause>> =
        const { std::cell::RefCell::new(None) };
    static GUARD_PAUSE: std::cell::RefCell<Option<(
        mpsc::Sender<()>,
        mpsc::Receiver<()>,
    )>> = const { std::cell::RefCell::new(None) };
}

fn member_fence_current(member: &Option<Arc<Mutex<MemberFence>>>) -> bool {
    member.as_ref().is_none_or(|member| {
        member
            .try_lock()
            .is_ok_and(|fence| fence.current_at(Instant::now()))
    })
}

fn member_generation_current(
    member: &Option<Arc<Mutex<MemberFence>>>,
    generation: &AtomicU64,
    expected: u64,
    allowed: &AtomicBool,
    stopping: &AtomicBool,
) -> bool {
    if !member_fence_current(member) {
        return false;
    }
    #[cfg(test)]
    GUARD_PAUSE.with(|slot| {
        if let Some((entered, release)) = slot.borrow_mut().take() {
            let _ = entered.send(());
            let _ = release.recv_timeout(Duration::from_secs(10));
        }
    });
    allowed.load(Ordering::Acquire)
        && !stopping.load(Ordering::Acquire)
        && generation.load(Ordering::Acquire) == expected
}

#[derive(Clone)]
struct NativeContext {
    permit: crate::permit::HostPermit,
    source: SocketAddrV4,
    member: Arc<Mutex<MemberFence>>,
}

/// Node-side control, snapshot slot, admission table and the latest host decision of one worker.
pub(crate) struct Discovery {
    control: SyncSender<Command>,
    results: Arc<Mutex<Option<Snapshot>>>,
    /// Filled by the worker after it opened the actor, cleared before it closes it. The Node only
    /// ever asks for a stop through this pointer, so an in-flight lookup ends quickly.
    backend: Arc<Mutex<Option<Arc<DhtBackend>>>>,
    allowed: Arc<AtomicBool>,
    member: Option<Arc<Mutex<MemberFence>>>,
    stopping: Arc<AtomicBool>,
    /// Cancellation a busy slot could not deliver; the worker still owes the actor that stop.
    stop_requested: Arc<AtomicBool>,
    generation: Arc<AtomicU64>,
    read_only: bool,
    #[cfg(feature = "connectivity-mapping")]
    public_endpoint: Option<SocketAddrV4>,
    #[cfg(feature = "connectivity-mapping")]
    source_socket: Option<usize>,
    dynamic_seeds: bool,
    seeds: Vec<NodeId>,
    admission: Admission,
    /// Local opt-in of the announcement side, from [`Config`].
    #[cfg(feature = "connectivity-mapping")]
    announce: bool,
    /// The latest offered host decision; `queued` tracks whether its notification was accepted.
    /// The worker generation is independent of the mapping observation identity.
    approved: Option<(u64, SocketAddrV4, u64)>,
    queued: bool,
    /// Synchronous announcement-only fence, independent of the lookup generation and queue.
    permit_epoch: Arc<AtomicU64>,
    /// The worker's own clock, published by that thread once per loop. The Node converts its
    /// deadlines with it instead of assuming the two clocks share an origin.
    clock: Arc<AtomicU64>,
    /// Stable origin also lets the Node retain the exact first conservative worker deadline.
    started: Instant,
    /// Generation and sequence already diagnosed; never count one failure on every poll.
    reported: Option<(u64, u64)>,
    completion: Arc<Completion>,
    #[cfg(all(test, feature = "connectivity-mapping"))]
    test_announce: Arc<Mutex<Option<TestAnnounceResult>>>,
    #[cfg(all(test, feature = "connectivity-mapping"))]
    test_next_id: u64,
    #[cfg(all(test, feature = "connectivity-mapping"))]
    test_worker: Arc<()>,
    #[cfg(all(test, feature = "connectivity-mapping"))]
    test_pending: Option<u64>,
    #[cfg(all(test, feature = "connectivity-mapping"))]
    test_binding: Option<BindingFence>,
}

/// Result the worker publishes as its very last action, before the task ends.
///
/// A task that ends without publishing it panicked: the Node then reports an error instead of
/// waiting forever or claiming a clean exit.
#[derive(Default)]
struct Outcome {
    state: AtomicU8,
}
impl Outcome {
    const UNKNOWN: u8 = 0;
    const CLEAN: u8 = 1;
    const DIRTY: u8 = 2;
    const PANIC: u8 = 3;

    fn set(&self, state: u8) {
        self.state.store(state, Ordering::Release);
    }

    fn get(&self) -> u8 {
        self.state.load(Ordering::Acquire)
    }

    fn result(&self) -> Result<()> {
        match self.get() {
            Self::CLEAN => Ok(()),
            Self::DIRTY => Err(Error::Invalid("DISCOVERY_CLOSE_FAILED")),
            Self::PANIC => Err(Error::Invalid("DISCOVERY_WORKER_JOIN_FAILED")),
            _ => Err(Error::Invalid("DISCOVERY_CLEANUP_PENDING")),
        }
    }
}

/// Shared completion of one worker shutdown.
///
/// It owns the join handle and the outcome cell, never the Node. The handle stays in its slot until
/// a join actually completes, so a cancelled or dropped `wait` keeps the owner and a retry awaits
/// the same task; only a task that already ended may be reaped without awaiting.
struct Completion {
    outcome: Arc<Outcome>,
    worker: tokio::sync::Mutex<Option<tokio::task::JoinHandle<bool>>>,
    /// A wait that ran out of its budget stays an error forever: it never turns a later, untimed
    /// join into a success, and it never counts as "finished".
    wait_timeout: AtomicBool,
    /// A manually driven fixture has no task whose termination can be observed or joined.
    #[cfg(test)]
    manual: bool,
}
impl Completion {
    fn new(outcome: Arc<Outcome>, worker: tokio::task::JoinHandle<bool>) -> Arc<Self> {
        Arc::new(Self {
            outcome,
            worker: tokio::sync::Mutex::new(Some(worker)),
            wait_timeout: AtomicBool::new(false),
            #[cfg(test)]
            manual: false,
        })
    }

    /// A ticket for a stop that had nothing left to reclaim.
    fn done() -> Arc<Self> {
        let outcome = Arc::new(Outcome::default());
        outcome.set(Outcome::CLEAN);
        Arc::new(Self {
            outcome,
            worker: tokio::sync::Mutex::new(None),
            wait_timeout: AtomicBool::new(false),
            #[cfg(test)]
            manual: false,
        })
    }

    fn result(&self) -> Result<()> {
        // A bounded wait that expired is reported as such even once the join really completes.
        if self.wait_timeout.load(Ordering::Acquire) {
            return Err(Error::Invalid("DISCOVERY_CLOSE_TIMEOUT"));
        }
        #[cfg(test)]
        if self.manual {
            return Err(Error::Invalid("DISCOVERY_CLEANUP_PENDING"));
        }
        self.outcome.result()
    }
}

/// Outstanding cleanup of one stopped worker; it borrows nothing of the Node.
///
/// It is a shareable ticket: every clone observes the same join, so a cancelled or dropped wait can
/// be retried without losing the owner.
#[derive(Clone)]
pub struct DiscoveryCleanup {
    completion: Arc<Completion>,
    results: Option<Arc<Mutex<Option<Snapshot>>>>,
    reported: Option<(u64, u64)>,
}
impl DiscoveryCleanup {
    /// Total budget of one [`Self::wait`], derived from the bounded close chain it must outlast.
    ///
    /// That chain belongs to the worker: two `DhtBackend::close` attempts of
    /// `dht::CLOSE_TIMEOUT` each with one [`CLOSE_RETRY_MS`] pause between them, then the SDK's own
    /// bounded actor drop. A budget below their sum reports `DISCOVERY_CLOSE_TIMEOUT` for a close
    /// that is still inside its own bounds, which is why the budget is derived instead of guessed.
    const WAIT_BUDGET: Duration = super::dht::CLOSE_TIMEOUT
        .saturating_mul(2)
        .saturating_add(Duration::from_millis(CLOSE_RETRY_MS))
        .saturating_add(DHT_DROP_JOIN_WAIT)
        .saturating_add(CLOSE_BUDGET_SLACK);

    /// Await the confirmed close, within [`Self::WAIT_BUDGET`].
    ///
    /// `Ok` means the actor thread and its socket are gone. The join handle is only taken once the
    /// join really returned, so a cancellation or an expiring budget keeps the owner and a retry
    /// awaits the same task. An expired budget is reported as `DISCOVERY_CLOSE_TIMEOUT` and stays
    /// an error for every later result, even when the join eventually completes. DNS cannot be
    /// forcibly cancelled: a timeout retains the worker until resolution returns.
    ///
    /// Needs a Tokio context with the time driver enabled; without a context this returns
    /// `DISCOVERY_WAIT_NO_TIMER` and keeps the owner instead of building a timer.
    pub async fn wait(&self) -> Result<()> {
        self.wait_for(Self::WAIT_BUDGET).await
    }

    /// One absolute deadline for both the lock and the join.
    async fn wait_for(&self, budget: Duration) -> Result<()> {
        let started = Instant::now();
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(Error::Invalid("DISCOVERY_WAIT_NO_TIMER"));
        }
        let deadline = tokio::time::Instant::now() + budget;
        let mut slot = match tokio::time::timeout_at(deadline, self.completion.worker.lock()).await
        {
            Ok(slot) => slot,
            Err(_) => {
                close_trace("cleanup.wait.lock", started.elapsed());
                return self.timed_out();
            }
        };
        close_trace("cleanup.wait.lock", started.elapsed());
        if slot.is_none() {
            // Nothing to join: the result was already settled.
            return self.completion.result();
        }
        let joined = {
            let worker = slot.as_mut().expect("checked above");
            tokio::time::timeout_at(deadline, worker).await
        };
        close_trace("cleanup.wait.join", started.elapsed());
        match joined {
            Ok(joined) => {
                // Only a real join frees the slot.
                slot.take();
                self.completion.outcome.set(match joined {
                    Ok(true) => Outcome::CLEAN,
                    Ok(false) => Outcome::DIRTY,
                    Err(_) => Outcome::PANIC,
                });
            }
            // The handle stays in its slot: the task still owns the last close.
            Err(_) => return self.timed_out(),
        }
        close_trace("cleanup.wait.total", started.elapsed());
        self.completion.result()
    }

    /// Sticky: an expired budget is an error, and it is not a finished task.
    fn timed_out(&self) -> Result<()> {
        self.completion.wait_timeout.store(true, Ordering::Release);
        Err(Error::Invalid("DISCOVERY_CLOSE_TIMEOUT"))
    }

    /// Whether the worker task has really ended; checked with `try_lock`, never awaited.
    pub fn is_finished(&self) -> bool {
        match self.completion.worker.try_lock() {
            #[cfg(test)]
            Ok(slot) if slot.is_none() && self.completion.manual => false,
            // No handle left: a `done` ticket or a join that already completed.
            Ok(slot) => slot.as_ref().is_none_or(|worker| worker.is_finished()),
            // An in-flight `wait` owns the handle; nothing may be reaped yet.
            Err(_) => false,
        }
    }

    /// Settle a really finished task without awaiting: an unpublished result is a panic.
    /// Returns false while the owner is busy or the task has not ended.
    pub(super) fn seal(&self) -> bool {
        let Ok(mut slot) = self.completion.worker.try_lock() else {
            return false;
        };
        #[cfg(test)]
        if self.completion.manual {
            return false;
        }
        let Some(worker) = slot.as_ref() else {
            return true;
        };
        if !worker.is_finished() {
            return false;
        }
        if self.completion.outcome.get() == Outcome::UNKNOWN {
            self.completion.outcome.set(Outcome::PANIC);
        }
        slot.take();
        true
    }

    /// The recorded result, without awaiting.
    pub(super) fn result(&self) -> Result<()> {
        self.completion.result()
    }
}
impl Discovery {
    fn start(
        config: Config,
        local: Ipv4Addr,
        network: NetworkId,
        runtime: &tokio::runtime::Handle,
        telemetry: Arc<crate::telemetry::Registry>,
        native: Option<NativeContext>,
    ) -> Self {
        let (control, receiver) = mpsc::sync_channel(CONTROL_QUEUE);
        let results = Arc::new(Mutex::new(None));
        let backend = Arc::new(Mutex::new(None));
        let allowed = Arc::new(AtomicBool::new(true));
        let stopping = Arc::new(AtomicBool::new(false));
        let generation = Arc::new(AtomicU64::new(1));
        let clock = Arc::new(AtomicU64::new(CLOCK_UNKNOWN));
        let permit_epoch = Arc::new(AtomicU64::new(1));
        let stop_requested = Arc::new(AtomicBool::new(false));
        let outcome = Arc::new(Outcome::default());
        let started = Instant::now();
        let member = native.as_ref().map(|native| Arc::clone(&native.member));
        let read_only = native.is_some() || config.options.read_only == Some(true);
        #[cfg(all(test, feature = "connectivity-mapping"))]
        let test_announce = Arc::new(Mutex::new(None));
        let worker = Worker {
            secret: config.secret,
            network,
            local,
            bootstrap: config.bootstrap,
            bootstrap_names: config.bootstrap_names,
            options: config.options,
            seeds: config.seeds.clone(),
            native,
            control: receiver,
            results: Arc::clone(&results),
            backend: Arc::clone(&backend),
            allowed: Arc::clone(&allowed),
            stopping: Arc::clone(&stopping),
            stop_requested: Arc::clone(&stop_requested),
            generation: Arc::clone(&generation),
            clock: Arc::clone(&clock),
            outcome: Arc::clone(&outcome),
            started,
            clean: true,
            sequence: 0,
            cycles: 0,
            rotation_deadline: None,
            pending_announce: None,
            approval: None,
            permit_epoch: Arc::clone(&permit_epoch),
            telemetry,
            #[cfg(all(test, feature = "connectivity-mapping"))]
            forced: false,
            #[cfg(all(test, feature = "connectivity-mapping"))]
            test_announce: Arc::clone(&test_announce),
            #[cfg(all(test, feature = "connectivity-mapping"))]
            test_cycle_id: None,
            #[cfg(all(test, feature = "connectivity-mapping"))]
            test_cycle_result: None,
            #[cfg(test)]
            empty_result_barrier: None,
            #[cfg(test)]
            open_pause: OPEN_PAUSE.with(|pause| pause.borrow_mut().take()),
        };
        let completion = Completion::new(outcome, runtime.spawn_blocking(move || worker.run()));
        Self {
            control,
            results,
            backend,
            allowed,
            member,
            stopping,
            stop_requested,
            generation,
            read_only,
            #[cfg(feature = "connectivity-mapping")]
            public_endpoint: config.options.public_endpoint,
            #[cfg(feature = "connectivity-mapping")]
            source_socket: config.source_socket,
            dynamic_seeds: config.options.dynamic_seeds,
            seeds: config.seeds,
            admission: Admission::new(),
            #[cfg(feature = "connectivity-mapping")]
            announce: config.announce,
            approved: None,
            queued: false,
            permit_epoch,
            clock,
            started,
            reported: None,
            completion,
            #[cfg(all(test, feature = "connectivity-mapping"))]
            test_announce,
            #[cfg(all(test, feature = "connectivity-mapping"))]
            test_next_id: 0,
            #[cfg(all(test, feature = "connectivity-mapping"))]
            test_worker: Arc::new(()),
            #[cfg(all(test, feature = "connectivity-mapping"))]
            test_pending: None,
            #[cfg(all(test, feature = "connectivity-mapping"))]
            test_binding: None,
        }
    }

    /// Policy allows lookups again; a parked worker reopens its actor itself.
    fn allow(&mut self) {
        self.allowed.store(true, Ordering::Release);
    }

    fn is_allowed(&self) -> bool {
        self.allowed.load(Ordering::Acquire) && member_fence_current(&self.member)
    }

    fn refresh_member(&mut self, next: MemberFence) -> bool {
        let Some(member) = self.member.as_ref().cloned() else {
            return true;
        };
        let mut fence = match member.try_lock() {
            Ok(fence) => fence,
            Err(_) => {
                if self.allowed.load(Ordering::Acquire) {
                    self.withdraw();
                }
                return false;
            }
        };
        let merged = match fence.merge(next, next.sampled) {
            Ok(merged) => merged,
            Err(_) => {
                drop(fence);
                if self.allowed.load(Ordering::Acquire) {
                    self.withdraw();
                }
                return false;
            }
        };
        let expired = !fence.current_at(Instant::now());
        #[cfg(test)]
        REFRESH_PAUSE.with(|slot| {
            if let Some((entered, release)) = slot.borrow_mut().take() {
                let deadline = fence
                    .management_deadline
                    .map_or(fence.deadline, |managed| managed.min(fence.deadline));
                let _ = entered.send((expired, deadline));
                let _ = release.recv_timeout(Duration::from_secs(10));
            }
        });
        let extends_management = match (fence.management_deadline, merged.management_deadline) {
            (Some(old), Some(new)) => new > old,
            (Some(_), None) => true,
            _ => false,
        };
        if expired || merged.deadline > fence.deadline || extends_management {
            drop(fence);
            if self.allowed.load(Ordering::Acquire) {
                self.withdraw();
            }
            let Ok(mut fence) = member.try_lock() else {
                return false;
            };
            *fence = merged;
        } else {
            *fence = merged;
        }
        merged.current_at(Instant::now())
    }

    /// Fail closed if the worker has ended or its completion state cannot be inspected.
    fn provenance_current(&self) -> bool {
        if !self.is_allowed() || self.stopping.load(Ordering::Acquire) {
            return false;
        }
        let Ok(worker) = self.completion.worker.try_lock() else {
            return false;
        };
        #[cfg(test)]
        if self.completion.manual {
            return true;
        }
        worker.as_ref().is_some_and(|worker| !worker.is_finished())
    }

    /// Policy withdrew: hints of this generation are void and the running lookup is interrupted.
    #[cfg_attr(all(test, feature = "connectivity-mapping"), track_caller)]
    fn withdraw(&mut self) {
        self.allowed.store(false, Ordering::Release);
        self.generation.fetch_add(1, Ordering::AcqRel);
        for attempt in self.admission.attempts.values_mut() {
            attempt.inflight = None;
            attempt.inflight_socket = None;
            attempt.authenticated = None;
        }
        // The worker voids the approval by generation; this mirror owns nothing any more either.
        self.revoke();
        self.request_stop();
        #[cfg(all(test, feature = "connectivity-mapping"))]
        eprintln!(
            "discovery_withdraw caller={}",
            std::panic::Location::caller()
        );
    }

    /// Signal every part of the worker; never waits and never joins.
    fn stop(&mut self) {
        timed("discovery.stop", || {
            self.stopping.store(true, Ordering::Release);
            self.allowed.store(false, Ordering::Release);
            self.generation.fetch_add(1, Ordering::AcqRel);
            self.revoke();
            let _ = self.control.try_send(Command::Stop);
            self.request_stop();
        });
    }

    /// Invalidate synchronously; queue traffic is only a worker notification.
    fn revoke(&mut self) {
        if self.approved.take().is_some() {
            self.permit_epoch.fetch_add(1, Ordering::AcqRel);
            self.queued = false;
            let _ = self.control.try_send(Command::Revoke);
        }
    }

    /// The Node retains the first absolute window even across worker stop and reconstruction.
    fn approve(
        &mut self,
        now: u64,
        candidate: Option<Candidate>,
        window: &mut Option<AnnouncementWindow>,
    ) {
        let Some(candidate) = candidate else {
            self.revoke();
            return;
        };
        let at = Instant::now();
        // Overflow denies instead of inventing an unlimited window; time zero remains valid.
        let converted = at
            .checked_add(Duration::from_millis(
                candidate.deadline.saturating_sub(now),
            ))
            .unwrap_or(at);
        let new_fact = window
            .as_ref()
            .is_none_or(|old| !old.fact.same_fact(&candidate));
        let expires = match window.as_ref() {
            Some(old) if old.fact.same_fact(&candidate) => old.expires.min(converted),
            Some(old) if !candidate.newer_than(&old.fact) => {
                self.revoke();
                return;
            }
            _ => converted,
        };
        *window = Some(AnnouncementWindow {
            fact: candidate.clone(),
            expires,
        });
        let Some(sample) = self.worker_clock() else {
            self.revoke();
            return;
        };
        // Both owners share this exact origin; re-projecting with an old sample would repeatedly
        // subtract its lag and replace the permit even though the mapping fact never changed.
        let expires = u64::try_from(expires.saturating_duration_since(self.started).as_millis())
            .unwrap_or(u64::MAX);
        if let Some(window) = window.as_mut() {
            window.expires = window.expires.min(
                self.started
                    .checked_add(Duration::from_millis(expires))
                    .unwrap_or(at),
            );
        }
        if now >= candidate.deadline
            || sample >= expires
            || window
                .as_ref()
                .is_some_and(|window| Instant::now() >= window.expires)
        {
            self.revoke();
            return;
        }
        let generation = self.generation.load(Ordering::Acquire);
        let approval = (generation, candidate.external, expires);
        if self.approved != Some(approval) || new_fact {
            // Replacement invalidates the old tuple even when the control queue is full.
            self.permit_epoch.fetch_add(1, Ordering::AcqRel);
            self.approved = Some(approval);
            self.queued = false;
        }
        if !self.queued {
            #[cfg(all(test, feature = "connectivity-mapping"))]
            {
                self.test_binding = candidate.binding.clone();
            }
            self.queued = self
                .control
                .try_send(Command::Approve(Approval {
                    generation,
                    epoch: self.permit_epoch.load(Ordering::Acquire),
                    external: candidate.external,
                    expires,
                    #[cfg(feature = "connectivity-mapping")]
                    binding: candidate.binding.clone(),
                }))
                .is_ok();
        }
    }

    /// The worker's own clock as last published by that thread; `None` before its first sample.
    fn worker_clock(&self) -> Option<u64> {
        let sample = self.clock.load(Ordering::Acquire);
        (sample != CLOCK_UNKNOWN).then_some(sample)
    }

    /// Hand the stop to the actor, or record it for the worker when the way is busy.
    ///
    /// Never blocks and never retries here: a borrowed slot leaves the request set and the worker
    /// delivers it on its own next turn, so a caller holding only a shared pointer still interrupts
    /// a running lookup without waiting for the thread that owns the actor.
    fn request_stop(&self) {
        let slot = match self.backend.try_lock() {
            Ok(slot) => slot,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => {
                self.stop_requested.store(true, Ordering::Release);
                return;
            }
        };
        self.stop_requested
            .store(!stop_delivered(slot.as_ref()), Ordering::Release);
    }

    /// Bounded slice of the latest batch for one poll.
    ///
    /// The shared slot is only borrowed, never emptied: the batch stays available for later polls,
    /// so every address beyond the per-poll budget gets its turn instead of being dropped. A busy
    /// slot reports nothing, and one published error is reported once per sequence.
    #[cfg(test)]
    fn take(&mut self, now: u64) -> Option<(Option<&'static str>, DialAttempts)> {
        let seeds = self.seeds.clone();
        self.take_available(now, &seeds)
    }

    fn take_available(
        &mut self,
        now: u64,
        seeds: &[NodeId],
    ) -> Option<(Option<&'static str>, DialAttempts)> {
        if !self.is_allowed() {
            return None;
        }
        let mut slot = match self.results.try_lock() {
            Ok(slot) => slot,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return None,
        };
        let snapshot = slot.as_mut()?;
        if !self.is_allowed() {
            return None;
        }
        let generation = self.generation.load(Ordering::Acquire);
        if snapshot.generation != generation {
            return None;
        }
        // Select hints and mark their observation under the same guard used by publication.
        let mut hints = self.admission.poll(snapshot, seeds, generation, now);
        let observed = snapshot
            .observed
            .get_or_insert((self.admission.received_at, false));
        observed.1 |= now.saturating_sub(observed.0) >= HINT_TTL_MS;
        let expired = observed.1;
        if expired {
            hints.clear();
        }
        let error = snapshot.error.or(snapshot.announce_error).or_else(|| {
            // Selected dials are not yet associated: dispatch records their IDs after this call.
            (!expired && hints.is_empty() && self.admission.exhausted(snapshot, &self.seeds))
                .then_some("DISCOVERY_ADMISSION_EXHAUSTED")
        });
        drop(slot);
        let error = error.filter(|_| self.report());
        if hints.is_empty() && error.is_none() {
            return None;
        }
        Some((error, hints))
    }

    fn report(&mut self) -> bool {
        let batch = (self.generation.load(Ordering::Acquire), self.admission.seen);
        if self.reported == Some(batch) {
            return false;
        }
        self.reported = Some(batch);
        true
    }

    #[cfg(all(test, feature = "isolated-kernel-fixture"))]
    pub(super) fn test_snapshot(&self) -> Option<(u64, Snapshot)> {
        let slot = self.results.try_lock().ok()?;
        Some((
            self.generation.load(Ordering::Acquire),
            slot.as_ref()?.clone(),
        ))
    }

    fn local_addr(&self) -> Option<SocketAddrV4> {
        let slot = self.backend.try_lock().ok()?;
        slot.as_ref().map(|backend| backend.local_addr())
    }
}
impl Drop for Discovery {
    fn drop(&mut self) {
        // Signal only: the worker owns the last close and drops the actor on its own thread.
        self.stop();
    }
}

#[cfg(all(test, feature = "connectivity-mapping"))]
type ObservedBatchMetadata = (u64, u64, usize, usize);
#[cfg(all(test, feature = "connectivity-mapping"))]
type TestDiscoveryStatus = (
    bool,
    bool,
    bool,
    Option<&'static str>,
    Option<&'static str>,
    Result<bool>,
    Option<ObservedBatchMetadata>,
);

/// Fixture hooks of the announcement side: they enqueue exactly the control messages the Node
/// would, so the worker path stays the production one and no entry point is widened for tests.
#[cfg(all(test, feature = "connectivity-mapping"))]
impl Discovery {
    /// Offer the approval a mapping answer would produce. `generation` is explicit so a stale one
    /// can be exercised; the worker starts at generation 1. The binding here is synthetic too:
    /// production Node/kernel fixtures must capture the real SDK reader instead.
    fn test_approve(
        &mut self,
        external: SocketAddrV4,
        generation: Option<u64>,
        lease_ms: u64,
    ) -> Result<()> {
        let generation = generation.unwrap_or_else(|| self.generation.load(Ordering::Acquire));
        let expires = self.worker_clock().unwrap_or(0).saturating_add(lease_ms);
        self.permit_epoch.fetch_add(1, Ordering::AcqRel);
        let epoch = self.permit_epoch.load(Ordering::Acquire);
        self.approved = Some((generation, external, expires));
        self.queued = false;
        self.test_binding = Some(BindingFence::synthetic());
        self.control
            .try_send(Command::Approve(Approval {
                generation,
                epoch,
                external,
                expires,
                binding: self.test_binding.clone(),
            }))
            .map_err(|error| match error {
                TrySendError::Full(_) => Error::Invalid("DISCOVERY_QUEUE_FULL"),
                TrySendError::Disconnected(_) => Error::Invalid("DISCOVERY_WORKER_GONE"),
            })?;
        self.queued = true;
        Ok(())
    }

    /// Withdraw the approval through the same command the Node sends.
    fn test_revoke(&mut self) {
        self.revoke();
    }

    /// Run one cycle instead of waiting out the production period.
    pub(super) fn test_cycle(&self) {
        let _ = self.control.try_send(Command::Cycle);
    }

    /// Capture only an approval successfully queued for this worker.
    pub(super) fn test_approval(&self) -> Option<TestApproval> {
        let (generation, external, _) = self.approved.filter(|_| self.queued)?;
        (generation == self.generation.load(Ordering::Acquire)).then_some(TestApproval {
            generation,
            epoch: self.permit_epoch.load(Ordering::Acquire),
            external,
        })
    }

    /// Request one separately identified cycle; at most one may be outstanding.
    pub(super) fn test_tracked_cycle(&mut self) -> Result<TestCycleHandle> {
        if self.test_pending.is_some() {
            return Err(Error::Invalid("DISCOVERY_TEST_CYCLE_PENDING"));
        }
        let id = self
            .test_next_id
            .checked_add(1)
            .ok_or(Error::Invalid("DISCOVERY_TEST_ID_EXHAUSTED"))?;
        self.control
            .try_send(Command::TrackedCycle(id))
            .map_err(|error| match error {
                TrySendError::Full(_) => Error::Invalid("DISCOVERY_QUEUE_FULL"),
                TrySendError::Disconnected(_) => Error::Invalid("DISCOVERY_WORKER_GONE"),
            })?;
        self.test_next_id = id;
        self.test_pending = Some(id);
        let handle = TestCycleHandle {
            worker: Arc::clone(&self.test_worker),
            id,
            approval: self.test_approval(),
            binding: self.test_binding.clone(),
            expires: self.approved.map(|(_, _, expires)| expires),
            generation: self.generation.load(Ordering::Acquire),
            epoch: self.permit_epoch.load(Ordering::Acquire),
            approved: self.approved,
            queued: self.queued,
        };
        eprintln!(
            "discovery_tracked_cycle_queued id={} generation={} epoch={} approval={} queued={}",
            handle.id,
            handle.generation,
            handle.epoch,
            handle.approval.is_some(),
            handle.queued
        );
        Ok(handle)
    }

    /// Consume a completed result independently of whether its approval is still valid.
    pub(super) fn test_announce_result(
        &mut self,
        handle: TestCycleHandle,
        approval: TestApproval,
    ) -> Option<TestAnnounceOutcome> {
        if !Arc::ptr_eq(&self.test_worker, &handle.worker) || self.test_pending != Some(handle.id) {
            return None;
        }
        let slot = self.test_announce.try_lock().ok()?;
        let result = match slot.as_ref().filter(|result| result.id == handle.id) {
            Some(result) => result.clone(),
            None if self
                .completion
                .worker
                .try_lock()
                .ok()?
                .as_ref()
                .is_some_and(|worker| worker.is_finished()) =>
            {
                self.test_pending = None;
                return Some(TestAnnounceOutcome::WorkerStopped);
            }
            None => return None,
        };
        drop(slot);
        self.test_pending = None;
        if let Some(reason) = self.test_announce_stale_reason(&handle, &result, approval) {
            let raw_outcome = match &result.outcome {
                TestAnnounceOutcome::Succeeded => "succeeded",
                TestAnnounceOutcome::Failed(_) => "failed",
                TestAnnounceOutcome::Refused(_) => "refused",
                TestAnnounceOutcome::NotAttempted => "not_attempted",
                TestAnnounceOutcome::Stale => "stale",
                TestAnnounceOutcome::WorkerStopped => "worker_stopped",
            };
            eprintln!(
                "discovery_tracked_cycle_stale id={} reason={reason} raw_outcome={raw_outcome} \
                 raw_approval={} captured_generation={} captured_epoch={}",
                handle.id,
                result.approval.is_some(),
                handle.generation,
                handle.epoch
            );
            return Some(TestAnnounceOutcome::Stale);
        }
        Some(result.outcome)
    }

    /// Preserve the original short-circuit order; diagnostics must not add binding checks.
    fn test_announce_stale_reason(
        &self,
        handle: &TestCycleHandle,
        result: &TestAnnounceResult,
        approval: TestApproval,
    ) -> Option<&'static str> {
        if handle.approval.is_none() && result.outcome == TestAnnounceOutcome::NotAttempted {
            if handle.generation != self.generation.load(Ordering::Acquire) {
                Some("generation_changed")
            } else if handle.epoch != self.permit_epoch.load(Ordering::Acquire) {
                Some("epoch_changed")
            } else if handle.approved != self.approved {
                Some("approval_mirror_changed")
            } else if handle.queued != self.queued {
                Some("queue_state_changed")
            } else if self.test_approval() != handle.approval {
                Some("visible_approval_changed")
            } else if result.approval.is_some() {
                Some("result_has_approval")
            } else {
                None
            }
        } else if handle.approval != Some(approval) {
            Some("handle_approval_mismatch")
        } else if result.approval.is_some_and(|actual| actual != approval) {
            Some("result_approval_mismatch")
        } else if self.test_approval() != Some(approval) {
            Some("visible_approval_mismatch")
        } else if handle
            .expires
            .is_none_or(|expires| self.now_for_test() >= expires)
        {
            Some("approval_expired")
        } else if !handle.binding.as_ref().is_some_and(BindingFence::current) {
            Some("binding_not_current")
        } else {
            None
        }
    }

    fn now_for_test(&self) -> u64 {
        elapsed(self.started)
    }

    /// Discard only a completed request; an in-flight request retains its slot.
    pub(super) fn test_cancel_cycle(&mut self, handle: TestCycleHandle) -> bool {
        if !Arc::ptr_eq(&self.test_worker, &handle.worker) || self.test_pending != Some(handle.id) {
            return false;
        }
        let Ok(slot) = self.test_announce.try_lock() else {
            return false;
        };
        if !slot.as_ref().is_some_and(|result| result.id == handle.id) {
            return false;
        }
        self.test_pending = None;
        true
    }

    /// Safe fixture diagnostics only; busy reads remain errors, never a false WAN observation.
    /// Final metadata is a current, observed, unexpired batch: generation, sequence, unique hint
    /// count and attempted_unique_hints_in_observed_batch (addresses, never retry counts).
    /// Attempts intersect the cumulative Admission table; cold metrics use only its first nonempty
    /// batch after enable, when no earlier hint could have populated that table.
    pub(super) fn test_status(&self) -> TestDiscoveryStatus {
        let (lookup, announce, observed_batch) = match self.results.try_lock() {
            Ok(slot) => slot.as_ref().map_or((None, None, None), |snapshot| {
                let observed_batch = (snapshot.generation
                    == self.generation.load(Ordering::Acquire)
                    && snapshot.sequence == self.admission.seen
                    && snapshot.observed.is_some_and(|(_, expired)| !expired))
                .then(|| {
                    // DhtBackend already de-duplicates the addresses of a production batch.
                    let attempted_unique_hints_in_observed_batch = snapshot
                        .hints
                        .iter()
                        .filter(|address| {
                            self.seeds.iter().any(|seed| {
                                self.admission
                                    .attempts
                                    .get(&(*seed, **address))
                                    .is_some_and(|attempt| attempt.count > 0)
                            })
                        })
                        .count();
                    (
                        snapshot.generation,
                        snapshot.sequence,
                        snapshot.hints.len(),
                        attempted_unique_hints_in_observed_batch,
                    )
                });
                (snapshot.error, snapshot.announce_error, observed_batch)
            }),
            Err(_) => (Some("DISCOVERY_STATUS_BUSY"), None, None),
        };
        let wan = match self.backend.try_lock() {
            Ok(slot) => match slot.as_ref() {
                Some(backend) => backend.test_wan_observed(),
                None => Err(Error::Invalid("DHT_CLOSED")),
            },
            Err(_) => Err(Error::Invalid("DHT_BUSY")),
        };
        (
            self.approved.is_some(),
            self.queued,
            self.worker_clock().is_some(),
            lookup,
            announce,
            wan,
            observed_batch,
        )
    }

    /// Batches this worker published so far, so a fixture can wait for a real cycle.
    pub(super) fn test_batches(&self) -> Option<u64> {
        let slot = self.results.try_lock().ok()?;
        slot.as_ref().map(|snapshot| snapshot.sequence)
    }
}

#[cfg(all(test, feature = "isolated-kernel-fixture"))]
pub(super) fn lookup_trace_clock_ns() -> u128 {
    static ORIGIN: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    ORIGIN.get_or_init(Instant::now).elapsed().as_nanos()
}

#[cfg(all(test, feature = "isolated-kernel-fixture"))]
#[derive(serde::Serialize)]
struct LookupTrace {
    generation: u64,
    query_sequence: u64,
    started_ns: u128,
    returned_ns: u128,
    elapsed_ns: u128,
    hints: usize,
    error: Option<&'static str>,
    discarded: bool,
    published_sequence: Option<u64>,
    retained: bool,
}

#[cfg(all(test, feature = "isolated-kernel-fixture"))]
impl LookupTrace {
    fn json(&self) -> String {
        serde_json::to_string(self).expect("serialize the fixed lookup observation")
    }

    fn emit(&self) {
        eprintln!("DHT_LOOKUP_JSON {}", self.json());
    }
}

/// The single blocking worker. Every file access, DHT query and close happens on this thread.
struct Worker {
    secret: PathBuf,
    network: NetworkId,
    local: Ipv4Addr,
    bootstrap: Vec<SocketAddrV4>,
    bootstrap_names: Vec<String>,
    options: DhtOptions,
    seeds: Vec<NodeId>,
    native: Option<NativeContext>,
    control: Receiver<Command>,
    results: Arc<Mutex<Option<Snapshot>>>,
    backend: Arc<Mutex<Option<Arc<DhtBackend>>>>,
    allowed: Arc<AtomicBool>,
    stopping: Arc<AtomicBool>,
    /// Cancellation the Node could not hand to the actor; this thread delivers it on its own turn.
    stop_requested: Arc<AtomicBool>,
    generation: Arc<AtomicU64>,
    clock: Arc<AtomicU64>,
    outcome: Arc<Outcome>,
    /// Own monotonic origin of this worker; the Node never shares its own clock domain.
    started: Instant,
    /// Sticky close state: one-way to `false`, so a failed close can never be reported as a later
    /// success just because the slot it was taken from is now empty.
    clean: bool,
    sequence: u64,
    /// Cycles this worker ran; the parity of this counter, never of `sequence`, picks the key.
    cycles: u64,
    rotation_deadline: Option<u64>,
    /// Key retained until a live approval succeeds, is refused, or expires.
    pending_announce: Option<(u64, CycleKey)>,
    /// The latest host decision; `None` means this cycle announces nothing at all.
    approval: Option<Approval>,
    permit_epoch: Arc<AtomicU64>,
    /// The Node's fixed-shape registry; every write here is one relaxed atomic add.
    telemetry: Arc<crate::telemetry::Registry>,
    /// Test-only: run the next loop iteration as if the period had elapsed.
    #[cfg(all(test, feature = "connectivity-mapping"))]
    forced: bool,
    #[cfg(all(test, feature = "connectivity-mapping"))]
    test_announce: Arc<Mutex<Option<TestAnnounceResult>>>,
    #[cfg(all(test, feature = "connectivity-mapping"))]
    test_cycle_id: Option<u64>,
    #[cfg(all(test, feature = "connectivity-mapping"))]
    test_cycle_result: Option<(TestApproval, TestAnnounceOutcome)>,
    #[cfg(test)]
    empty_result_barrier: Option<Arc<std::sync::Barrier>>,
    #[cfg(test)]
    open_pause: Option<super::dht::OpenPause>,
}

enum Woke {
    Stop,
    Rotate(u64),
    Timeout,
    Gone,
}

impl Worker {
    /// Runs the state machine, then closes and publishes its result as the very last action.
    ///
    /// A panic must not skip the close: this blocking thread stays the last owner of the actor, so
    /// the SDK's blocking drop stays here, and the Node still receives an honest, unclean result.
    fn run(mut self) -> bool {
        let clean = timed("worker.work", || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.work())).unwrap_or(false)
        });
        #[cfg(all(test, feature = "connectivity-mapping"))]
        self.finish_test_cycle();
        let reaped = timed("worker.close", || self.close());
        let clean = clean && reaped;
        self.outcome.set(if clean {
            Outcome::CLEAN
        } else {
            Outcome::DIRTY
        });
        clean
    }

    /// Runs until an explicit stop or a disconnected control queue, then confirms the close.
    fn work(&mut self) -> bool {
        let mut secret: Option<DiscoverySecret> = None;
        let mut resolution = Some(std::mem::take(&mut self.bootstrap_names));
        let mut open = false;
        let mut actor_generation = 0;
        let mut pending_rotate: Option<u64> = None;
        let mut due = 0u64;
        loop {
            if self.stopping.load(Ordering::Acquire) {
                break;
            }
            // A cancellation the Node could not deliver is handed over on this thread's turn.
            self.deliver_stop();
            if open && self.backend_fatal() {
                self.publish(Vec::new(), Some("DHT_NATIVE_IO_FAILED"));
                open = false;
                if !self.close() {
                    return false;
                }
                match self.wait(RETRY_MS) {
                    Woke::Stop | Woke::Gone => return self.close(),
                    Woke::Rotate(overlap) => pending_rotate = Some(overlap),
                    Woke::Timeout => {}
                }
                due = 0;
                continue;
            }
            // The Node converts its own deadlines with this sample, so every iteration publishes it.
            self.clock.store(self.now(), Ordering::Release);
            #[cfg(all(test, feature = "connectivity-mapping"))]
            {
                if std::mem::take(&mut self.forced) {
                    due = 0;
                }
            }
            if open && actor_generation != self.generation.load(Ordering::Acquire) {
                open = false;
                if !self.close() {
                    return false;
                }
            }
            if !self.allowed.load(Ordering::Acquire) || !self.member_current() {
                #[cfg(all(test, feature = "connectivity-mapping"))]
                self.finish_test_cycle();
                // Withdrawn policy: confirm the actor is gone, then park until it is allowed again.
                if open {
                    open = false;
                    // A close that cannot be confirmed ends this worker instead of opening a second
                    // actor later behind the first one.
                    if !self.close() {
                        return false;
                    }
                }
                match self.wait(PARK_MS) {
                    Woke::Stop | Woke::Gone => return self.close(),
                    Woke::Rotate(overlap) => pending_rotate = Some(overlap),
                    Woke::Timeout => {}
                }
                due = 0;
                continue;
            }
            if let Some(names) = resolution.take() {
                let generation = self.generation.load(Ordering::Acquire);
                let resolved = Config::resolved(std::mem::take(&mut self.bootstrap), names);
                if self.stopping.load(Ordering::Acquire)
                    || !self.allowed.load(Ordering::Acquire)
                    || !batch_valid(generation, self.generation.load(Ordering::Acquire))
                {
                    if !self.stopping.load(Ordering::Acquire) {
                        self.publish(Vec::new(), Some("DISCOVERY_START_REVOKED"));
                    }
                    return self.close();
                }
                match resolved {
                    Ok(bootstrap) => self.bootstrap = bootstrap,
                    Err(Error::Invalid(code)) => {
                        self.telemetry
                            .add(crate::telemetry::Counter::DhtBootstrapFailures, 1);
                        self.publish_at(generation, Vec::new(), Some(code));
                        return self.close();
                    }
                    Err(_) => {
                        self.telemetry
                            .add(crate::telemetry::Counter::DhtBootstrapFailures, 1);
                        self.publish_at(generation, Vec::new(), Some("DHT_BOOTSTRAP_UNRESOLVED"));
                        return self.close();
                    }
                }
            }
            let now = self.now();
            if let Some(overlap) = pending_rotate.take() {
                match secret.as_mut() {
                    Some(secret) => {
                        if secret.rotate(now, overlap).is_err() {
                            self.publish(Vec::new(), Some("DISCOVERY_ROTATE_FAILED"));
                        } else {
                            self.rotation_deadline = Some(now.saturating_add(overlap));
                        }
                    }
                    // No record loaded yet: keep the request until one is.
                    None => pending_rotate = Some(overlap),
                }
            }
            if secret.is_none() {
                // The protected record is read before any actor exists: a missing or foreign
                // record is an error, never a reason to create one, and it must not leave a DHT
                // socket running that this worker cannot query with.
                match DiscoverySecret::load(&self.secret, self.network) {
                    Ok(loaded) => secret = Some(loaded),
                    Err(_) => {
                        #[cfg(all(test, feature = "connectivity-mapping"))]
                        self.finish_test_cycle();
                        self.publish(Vec::new(), Some("DISCOVERY_SECRET_MISSING"));
                        match self.wait(RETRY_MS) {
                            Woke::Stop | Woke::Gone => return self.close(),
                            Woke::Rotate(overlap) => pending_rotate = Some(overlap),
                            Woke::Timeout => {}
                        }
                        continue;
                    }
                }
            }
            if !open {
                let open_generation = self.generation.load(Ordering::Acquire);
                if self.stopping.load(Ordering::Acquire) || !self.allowed.load(Ordering::Acquire) {
                    continue;
                }
                let current = Arc::clone(&self.generation);
                let allowed = Arc::clone(&self.allowed);
                let stopping = Arc::clone(&self.stopping);
                let member = self
                    .native
                    .as_ref()
                    .map(|native| Arc::clone(&native.member));
                let guard = Arc::new(move || {
                    member_generation_current(
                        &member,
                        &current,
                        open_generation,
                        &allowed,
                        &stopping,
                    )
                });
                let opened = if let Some(native) = &self.native {
                    DhtBackend::open_native_guarded(
                        native.permit.clone(),
                        native.source,
                        &self.bootstrap,
                        guard,
                    )
                } else {
                    DhtBackend::open_configured_guarded(
                        self.local,
                        &self.bootstrap,
                        self.options,
                        Some(guard),
                        #[cfg(test)]
                        self.open_pause.take(),
                    )
                };
                match opened {
                    Ok(backend) => {
                        let backend = Arc::new(backend);
                        let mut slot = lock(&self.backend);
                        if self.stopping.load(Ordering::Acquire)
                            || !self.allowed.load(Ordering::Acquire)
                            || !self.member_current()
                            || !batch_valid(
                                open_generation,
                                self.generation.load(Ordering::Acquire),
                            )
                        {
                            drop(slot);
                            if !self.close_backend(backend) {
                                return false;
                            }
                            continue;
                        }
                        // The worker retains ownership through publication. A concurrent stop that
                        // cannot lock this slot records a request for the worker's next turn; the
                        // SDK guard fences sends even before that request is delivered.
                        *slot = Some(backend);
                        drop(slot);
                        open = true;
                        actor_generation = open_generation;
                    }
                    Err(_) => {
                        #[cfg(all(test, feature = "connectivity-mapping"))]
                        self.finish_test_cycle();
                        // A DHT actor that neither binds nor reaches a bootstrap router is one
                        // failed bootstrap round, reported and retried after `RETRY_MS`.
                        self.telemetry
                            .add(crate::telemetry::Counter::DhtBootstrapFailures, 1);
                        self.publish(Vec::new(), Some("DISCOVERY_DHT_OPEN_FAILED"));
                        match self.wait(RETRY_MS) {
                            Woke::Stop | Woke::Gone => return self.close(),
                            Woke::Rotate(overlap) => pending_rotate = Some(overlap),
                            Woke::Timeout => {}
                        }
                        continue;
                    }
                }
            }
            if self.stopping.load(Ordering::Acquire)
                || !self.allowed.load(Ordering::Acquire)
                || !self.member_current()
                || actor_generation != self.generation.load(Ordering::Acquire)
            {
                continue;
            }
            if now >= due
                && self.pending_announce.is_some()
                && self.approval.as_ref().is_some_and(|approval| {
                    approval.generation == self.generation.load(Ordering::Acquire)
                        && approval.epoch == self.permit_epoch.load(Ordering::Acquire)
                        && now < approval.expires
                })
            {
                // Never replace a still-authorized busy PUT with a later lookup key.
                due = now.saturating_add(100);
            } else if now >= due {
                // A cycle is the only blocking step of the loop: its duration is the latency a stop
                // can be seen with.
                timed("worker.cycle", || {
                    self.cycle(secret.as_ref().expect("loaded"))
                });
                due = self.now().saturating_add(LOOKUP_PERIOD_MS);
                if self.backend_fatal() {
                    continue;
                }
                // Bound this drain even if a producer refills the queue concurrently.
                for _ in 0..CONTROL_QUEUE {
                    let Ok(command) = self.control.try_recv() else {
                        break;
                    };
                    match self.command(command) {
                        Woke::Stop | Woke::Gone => return self.close(),
                        Woke::Rotate(overlap) => pending_rotate = Some(overlap),
                        Woke::Timeout => {}
                    }
                }
            }
            // A rotation queued during lookup takes precedence over publishing its old key.
            if let Some(overlap) = pending_rotate.take() {
                let rotated_at = self.now();
                if secret
                    .as_mut()
                    .expect("loaded")
                    .rotate(rotated_at, overlap)
                    .is_err()
                {
                    self.publish(Vec::new(), Some("DISCOVERY_ROTATE_FAILED"));
                } else {
                    self.rotation_deadline = Some(rotated_at.saturating_add(overlap));
                }
            }
            if let Some((generation, key)) = self.pending_announce
                && self.announce(secret.as_ref().expect("loaded"), generation, key)
            {
                self.pending_announce = None;
            }
            #[cfg(all(test, feature = "connectivity-mapping"))]
            self.finish_test_cycle();
            let mut wait = due.saturating_sub(self.now()).clamp(1, LOOKUP_PERIOD_MS);
            if self.pending_announce.is_some() {
                wait = wait.min(100);
            }
            if open && self.native.is_some() {
                wait = wait.min(PARK_MS);
            }
            match self.wait(wait) {
                Woke::Stop | Woke::Gone => break,
                Woke::Rotate(overlap) => pending_rotate = Some(overlap),
                Woke::Timeout => {}
            }
        }
        self.close()
    }

    fn member_current(&self) -> bool {
        self.native.as_ref().is_none_or(|native| {
            native
                .member
                .try_lock()
                .is_ok_and(|fence| fence.current_at(Instant::now()))
        })
    }

    fn backend_fatal(&self) -> bool {
        lock(&self.backend)
            .as_ref()
            .is_some_and(|backend| backend.native_fatal())
    }

    /// This worker's monotonic clock, the domain of the secret window and of every approval.
    fn now(&self) -> u64 {
        elapsed(self.started)
    }

    /// Deliver one cancellation the Node could not hand to the actor.
    ///
    /// This runs on the worker's own turn, so a busy state table costs one turn and never a spin:
    /// the flag stays set and the next turn tries again.
    fn deliver_stop(&mut self) {
        if !self.stop_requested.load(Ordering::Acquire) {
            return;
        }
        let delivered = stop_delivered(lock(&self.backend).as_ref());
        if delivered {
            self.stop_requested.store(false, Ordering::Release);
        }
    }

    /// One blocking cycle: the key is chosen once here and then used by both the query and the
    /// announcement, so publishing a batch can never make the two disagree about the key.
    fn cycle(&mut self, secret: &DiscoverySecret) {
        // The batch belongs to the generation the query started in, never to whatever generation
        // happens to be current when the reply arrives.
        let generation = self.generation.load(Ordering::Acquire);
        let Some(key) = cycle_key(secret, self.cycles, self.now()) else {
            self.publish_at(generation, Vec::new(), Some("DISCOVERY_SECRET_UNPUBLISHED"));
            #[cfg(all(test, feature = "connectivity-mapping"))]
            self.finish_test_cycle();
            return;
        };
        self.cycles = self.cycles.wrapping_add(1);
        self.lookup(generation, key.bytes);
        // Keep the queried key while approvals and actor capacity are pending.
        self.pending_announce = Some((generation, key));
    }

    #[cfg(all(test, feature = "connectivity-mapping"))]
    fn finish_test_cycle(&mut self) {
        if let Some(id) = self.test_cycle_id.take() {
            let (approval, outcome) = match self.test_cycle_result.take() {
                Some((approval, outcome)) => (Some(approval), outcome),
                None => (None, TestAnnounceOutcome::NotAttempted),
            };
            *lock(&self.test_announce) = Some(TestAnnounceResult {
                id,
                approval,
                outcome,
            });
        }
    }

    /// One blocking lookup of `key`; the rotated-out key takes only its alternate cycle, so both
    /// keys share this single active query and its budget.
    fn lookup(&mut self, generation: u64, key: [u8; 20]) {
        let backend = lock(&self.backend).as_ref().cloned();
        let Some(backend) = backend else {
            self.publish_at(generation, Vec::new(), Some("DISCOVERY_DHT_CLOSED"));
            return;
        };
        // One query really handed to the actor.
        self.telemetry
            .add(crate::telemetry::Counter::DhtLookupAttempts, 1);
        #[cfg(all(test, feature = "isolated-kernel-fixture"))]
        let started_ns = lookup_trace_clock_ns();
        let result = backend.lookup(key);
        #[cfg(all(test, feature = "isolated-kernel-fixture"))]
        let returned_ns = lookup_trace_clock_ns();
        #[cfg(all(test, feature = "isolated-kernel-fixture"))]
        let hints = result.as_ref().map_or(0, Vec::len);
        let found: std::result::Result<Vec<SocketAddrV4>, &'static str> = match result {
            Ok(peers) => Ok(peers.into_iter().take(MAX_HINTS).collect()),
            Err(Error::Invalid("DHT_CLOSED")) => Err("DISCOVERY_DHT_CLOSED"),
            Err(Error::Invalid("DHT_BUSY")) => Err("DISCOVERY_BUSY"),
            Err(Error::Invalid("DHT_CANCELLED")) => Err("DISCOVERY_LOOKUP_CANCELLED"),
            Err(Error::Invalid("DHT_NATIVE_IO_FAILED")) => Err("DHT_NATIVE_IO_FAILED"),
            Err(Error::Invalid("DHT_NATIVE_IO_RETRY")) => Err("DHT_NATIVE_IO_RETRY"),
            Err(_) => Err("DISCOVERY_LOOKUP_FAILED"),
        };
        if let Ok(peers) = &found {
            // The accepted count of a query that really returned, independent of the batch it may
            // or may not end up in.
            self.telemetry.record_lookup_result(peers.len());
        }
        #[cfg(all(test, feature = "isolated-kernel-fixture"))]
        let mut trace = LookupTrace {
            generation,
            query_sequence: self.cycles,
            started_ns,
            returned_ns,
            elapsed_ns: returned_ns - started_ns,
            hints,
            error: found.as_ref().err().copied(),
            discarded: false,
            published_sequence: None,
            retained: false,
        };
        // A query that overlapped a withdrawal, a restore or any other generation change is void:
        // its addresses must not be re-stamped with the newer generation.
        if !batch_valid(generation, self.generation.load(Ordering::Acquire))
            || !self.member_current()
        {
            #[cfg(all(test, feature = "isolated-kernel-fixture"))]
            {
                trace.discarded = true;
                trace.emit();
            }
            return;
        }
        #[cfg(all(test, feature = "isolated-kernel-fixture"))]
        let retained = self.lookup_result(generation, found);
        #[cfg(not(all(test, feature = "isolated-kernel-fixture")))]
        self.lookup_result(generation, found);
        #[cfg(all(test, feature = "isolated-kernel-fixture"))]
        {
            trace.retained = retained;
            if !retained {
                let slot = lock(&self.results);
                trace.published_sequence = slot.as_ref().and_then(|snapshot| {
                    (snapshot.generation == generation && snapshot.sequence == self.sequence)
                        .then_some(snapshot.sequence)
                });
            }
            trace.emit();
        }
    }

    fn lookup_result(
        &mut self,
        generation: u64,
        found: std::result::Result<Vec<SocketAddrV4>, &'static str>,
    ) -> bool {
        match found {
            Ok(hints) if hints.is_empty() => {
                // Observation cannot interleave between the retention check and replacement.
                let mut slot = lock(&self.results);
                let retain = slot.as_ref().is_some_and(|snapshot| {
                    snapshot.generation == generation
                        && !snapshot.hints.is_empty()
                        && snapshot.observed.is_some_and(|(_, expired)| !expired)
                });
                #[cfg(test)]
                if let Some(barrier) = &self.empty_result_barrier {
                    barrier.wait();
                    barrier.wait();
                }
                // Retention keeps the old batch sequence and TTL; cycle parity is independent.
                self.sequence = self.sequence.wrapping_add(1);
                if !retain {
                    *slot = Some(Snapshot {
                        sequence: self.sequence,
                        generation,
                        hints,
                        error: Some("DISCOVERY_LOOKUP_EMPTY"),
                        ..Snapshot::default()
                    });
                }
                retain
            }
            Ok(hints) => {
                self.publish_at(generation, hints, None);
                false
            }
            Err(error) => {
                self.publish_at(generation, Vec::new(), Some(error));
                false
            }
        }
    }

    /// Announce this cycle's key under the approval the host captured, or publish nothing.
    ///
    /// A failure never blocks the lookup or the batch it already published: it is recorded on the
    /// same snapshot instead. The approval keeps the generation it was captured in and is never
    /// re-stamped, and the rotated-out key is re-checked here, so a query that outlived its window
    /// announces nothing.
    /// Returns false while the announcement is still pending.
    fn announce(&mut self, secret: &DiscoverySecret, generation: u64, key: CycleKey) -> bool {
        if generation != self.generation.load(Ordering::Acquire)
            || self.stopping.load(Ordering::Acquire)
        {
            return true;
        }
        let Some(approval) = self.approval.clone() else {
            return false;
        };
        let now = self.now();
        if approval.generation != generation
            || generation != self.generation.load(Ordering::Acquire)
            || !self.allowed.load(Ordering::Acquire)
            || self.stopping.load(Ordering::Acquire)
            || approval.epoch != self.permit_epoch.load(Ordering::Acquire)
            || now >= approval.expires
        {
            // A dead approval is dropped once and never revived by a later generation.
            self.approval = None;
            return false;
        }
        let is_current_key = match secret.current() {
            Ok(current) => !key.rotated && *current.as_bytes() == key.bytes,
            Err(_) => return true,
        };
        if !is_current_key
            && !matches!(secret.previous(now), Ok(Some(previous)) if *previous.as_bytes() == key.bytes)
        {
            // A retry may cross a rotation: never treat the old key as current afterwards.
            return true;
        }
        let backend = lock(&self.backend).as_ref().cloned();
        let Some(backend) = backend else {
            return true;
        };
        let epoch = Arc::clone(&self.permit_epoch);
        let current = Arc::clone(&self.generation);
        let allowed = Arc::clone(&self.allowed);
        let stopping = Arc::clone(&self.stopping);
        let started = self.started;
        let member = self
            .native
            .as_ref()
            .map(|native| Arc::clone(&native.member));
        let expires = if !is_current_key {
            approval.expires.min(self.rotation_deadline.unwrap_or(0))
        } else {
            approval.expires
        };
        #[cfg(feature = "connectivity-mapping")]
        let binding = approval.binding.clone();
        #[cfg(all(test, feature = "connectivity-mapping"))]
        let test_approval = TestApproval {
            generation: approval.generation,
            epoch: approval.epoch,
            external: approval.external,
        };
        let guard = Arc::new(move || {
            member_generation_current(&member, &current, approval.generation, &allowed, &stopping)
                && elapsed(started) < expires
                && epoch.load(Ordering::Acquire) == approval.epoch
                && {
                    #[cfg(feature = "connectivity-mapping")]
                    {
                        binding.as_ref().is_some_and(BindingFence::current)
                    }
                    #[cfg(not(feature = "connectivity-mapping"))]
                    {
                        false
                    }
                }
                && allowed.load(Ordering::Acquire)
                && !stopping.load(Ordering::Acquire)
                && current.load(Ordering::Acquire) == approval.generation
        });
        self.telemetry
            .add(crate::telemetry::Counter::DhtAnnounceAttempts, 1);
        // The approval was captured from this Node's own mapping slot for its own bound socket,
        // so the external tuple *is* the mesh-socket WAN observation. Passing it explicitly keeps
        // a public announcement from relying on the DHT's untrusted KRPC majority vote.
        let outcome = backend.announce_with(
            key.bytes,
            approval.external,
            Some(*approval.external.ip()),
            Some(guard),
        );
        let busy = matches!(outcome, Err(Error::Invalid("DHT_BUSY")));
        #[cfg(all(test, feature = "connectivity-mapping"))]
        if self.test_cycle_id.is_some() {
            self.test_cycle_result = Some((
                test_approval,
                match &outcome {
                    Ok(()) => TestAnnounceOutcome::Succeeded,
                    Err(Error::Invalid(code @ ("DHT_WAN_MISMATCH" | "DHT_WAN_UNKNOWN"))) => {
                        TestAnnounceOutcome::Refused(code)
                    }
                    Err(error) => TestAnnounceOutcome::Failed(error.to_string()),
                },
            ));
        }
        if outcome.is_ok() {
            self.telemetry
                .add(crate::telemetry::Counter::DhtAnnounceSuccess, 1);
        }
        // A record that really left this Node stays counted even if the generation moved meanwhile;
        // an already published BEP5 record cannot be retracted, and claiming otherwise would lie.
        if !batch_valid(generation, self.generation.load(Ordering::Acquire)) {
            return true;
        }
        // Keep the stable refusal code instead of collapsing every failure into one label: the
        // exact reason is what makes an announce diagnosable after the fact.
        let error = outcome.err().map(|error| match error {
            Error::Invalid(code) => code,
            _ => "DISCOVERY_ANNOUNCE_FAILED",
        });
        self.publish_announce(generation, error);
        !busy
    }

    fn publish(&mut self, hints: Vec<SocketAddrV4>, error: Option<&'static str>) {
        let generation = self.generation.load(Ordering::Acquire);
        self.publish_at(generation, hints, error);
    }

    /// Publish for one explicit generation.
    fn publish_at(
        &mut self,
        generation: u64,
        hints: Vec<SocketAddrV4>,
        error: Option<&'static str>,
    ) {
        self.sequence = self.sequence.wrapping_add(1);
        let snapshot = Snapshot {
            sequence: self.sequence,
            generation,
            hints,
            error,
            ..Snapshot::default()
        };
        // Latest value only; the Node reads it with `try_lock` and never waits here.
        *lock(&self.results) = Some(snapshot);
    }

    /// Record the latest announcement outcome without renewing a retained lookup batch.
    fn publish_announce(&mut self, generation: u64, error: Option<&'static str>) {
        let mut slot = lock(&self.results);
        if let Some(snapshot) = slot.as_mut()
            && snapshot.generation == generation
            && batch_valid(generation, self.generation.load(Ordering::Acquire))
        {
            snapshot.announce_error = error;
        }
    }

    /// Wait for control traffic without blocking the stop path longer than `ms`.
    ///
    /// Approval changes are applied here so the worker always holds the latest host decision; a
    /// cycle is only forced by the test-only command.
    fn wait(&mut self, ms: u64) -> Woke {
        // Never park on a pending cancellation: the actor gets it before this block.
        self.deliver_stop();
        match self.control.recv_timeout(Duration::from_millis(ms.max(1))) {
            Ok(command) => self.command(command),
            Err(RecvTimeoutError::Timeout) => Woke::Timeout,
            Err(RecvTimeoutError::Disconnected) => Woke::Gone,
        }
    }

    fn command(&mut self, command: Command) -> Woke {
        match command {
            Command::Stop => Woke::Stop,
            Command::Rotate(overlap) => Woke::Rotate(overlap),
            Command::ReplaceSeeds(seeds) => {
                if self.seeds != seeds {
                    self.seeds = seeds;
                }
                Woke::Timeout
            }
            Command::Approve(approval) => {
                self.approval = Some(approval);
                Woke::Timeout
            }
            Command::Revoke => {
                self.approval = None;
                Woke::Timeout
            }
            #[cfg(all(test, feature = "connectivity-mapping"))]
            Command::Cycle => {
                self.forced = true;
                Woke::Timeout
            }
            #[cfg(all(test, feature = "connectivity-mapping"))]
            Command::TrackedCycle(id) => {
                self.test_cycle_id = Some(id);
                self.forced = true;
                Woke::Timeout
            }
        }
    }

    /// Close and drop the actor on this blocking thread.
    ///
    /// The only `Arc<DhtBackend>` a Node can reach is borrowed under `try_lock` for one
    /// `request_stop`; every owned clone lives on this thread, so this task holds the last owner and
    /// its blocking SDK drop can never land on a Node thread. The result is sticky: once a close is
    /// unconfirmed, an empty slot reports the same failure instead of a success.
    fn close(&mut self) -> bool {
        let backend = lock(&self.backend).take();
        let Some(backend) = backend else {
            // An empty slot is not a success: a close that already failed stays failed.
            return self.clean;
        };
        self.close_backend(backend)
    }

    fn close_backend(&mut self, backend: Arc<DhtBackend>) -> bool {
        let mut closed = timed("worker.close.attempt1", || backend.close()).is_ok();
        if !closed {
            timed("worker.close.retry_pause", || {
                thread::sleep(Duration::from_millis(CLOSE_RETRY_MS))
            });
            closed = timed("worker.close.attempt2", || backend.close()).is_ok();
        }
        if closed {
            timed("worker.close.drop", || drop(backend));
            return self.clean;
        }
        // Not reclaimed, and it stays that way. Report it before the possibly unbounded SDK drop, so
        // the real state is visible even if this task never finishes; then keep the last owner here,
        // on the blocking thread, never on a Node thread.
        self.clean = false;
        self.publish(Vec::new(), Some("DISCOVERY_CLOSE_TIMEOUT"));
        timed("worker.close.drop_unclean", || drop(backend));
        self.clean
    }
}

fn elapsed(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Whether the actor really has the stop: a closed or absent actor has nothing left to cancel.
fn stop_delivered(backend: Option<&Arc<DhtBackend>>) -> bool {
    match backend.map(|backend| backend.request_stop()) {
        None | Some(Ok(())) | Some(Err(Error::Invalid("DHT_CLOSED"))) => true,
        Some(Err(_)) => false,
    }
}

fn prefix_of(address: SocketAddrV4) -> [u8; 3] {
    let octets = address.ip().octets();
    [octets[0], octets[1], octets[2]]
}

pub(super) fn own_tuple(own: &[SocketAddr], address: SocketAddrV4) -> bool {
    // Only this Node's exact bound tuples are skipped: another Node on the same host keeps its own
    // port and stays a legitimate target.
    own.contains(&SocketAddr::V4(address))
}

fn lock<T>(slot: &Mutex<T>) -> MutexGuard<'_, T> {
    slot.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Node {
    pub(crate) fn preflight_discovery_seeds(
        &self,
        seeds: &DiscoverySeeds,
        wall: u64,
        now: u64,
    ) -> Result<(bee_core::membership::Members, Vec<NodeId>)> {
        if seeds.network != self.trust.network || seeds.owner != self.id() {
            return Err(Error::Invalid("DISCOVERY_SEEDS_CONTEXT"));
        }
        let state = self
            .enrollment
            .as_ref()
            .ok_or(Error::Invalid("MEMBERSHIP_NOT_ENABLED"))?;
        state.authorization.ensure_healthy()?;
        state.members.get(&self.id(), wall, now)?;
        let mut staged = state.members.clone();
        let mut ids = Vec::with_capacity(seeds.tickets.len());
        for ticket in &seeds.tickets {
            let id = bee_core::identity::node_id(&ticket.claims.subject);
            state.preflight_member_ticket(
                ticket,
                &mut staged,
                self.trust.members.contains_key(&id),
                wall,
                now,
            )?;
            staged.get(&id, wall, now)?;
            ids.push(id);
        }
        if self.management_plane.is_some() || self.management_view.is_some() {
            let view = self.authorized_config()?;
            let at = self
                .management_view
                .as_ref()
                .map_or(wall, |view| view.wall_at(Some(now)).max(wall));
            for id in std::iter::once(self.id()).chain(ids.iter().copied()) {
                if view.member(&id, at).is_none() {
                    return Err(Error::Invalid("NOT_AUTHORIZED"));
                }
            }
        }
        Ok((staged, ids))
    }

    /// Applies operator-selected protected tickets, then uses the ordinary discovery entry point.
    /// `DiscoverySeeds::load` must have run outside polling; this call reads no seed file.
    /// All tickets are preflighted before admission. A durable admission failure can retain earlier
    /// valid admissions, but never starts a worker or creates an endpoint, Session or Path.
    pub fn enable_discovery_with_seeds(
        &mut self,
        seeds: DiscoverySeeds,
        mut config: Config,
        runtime: &tokio::runtime::Handle,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let (staged, ids) = self.preflight_discovery_seeds(&seeds, wall, now)?;
        config.seeds = ids;
        self.reap_discovery();
        let (_, config, _) = self.validate_discovery_start(config, &staged.trust(wall, now))?;
        for ticket in seeds.tickets.iter().cloned() {
            self.admit_member_ticket(ticket, wall, now)?;
        }
        self.enable_discovery(config, runtime)
    }

    /// Withdrawal of a mapping or STUN observation invalidates only announcement permission,
    /// never lookup or sessions.
    pub(crate) fn discovery_revoke_announcement(&mut self) {
        if let Some(discovery) = self.discovery.as_mut() {
            discovery.revoke();
        }
    }

    /// Start the default-off worker on the caller's runtime handle.
    ///
    /// Refused unless the Node is a real HopAuth member with a selected IPv4 source and — when a
    /// management plane is present — its committed connectivity policy allows lookups and the
    /// view is healthy. Name resolution, the record, the DHT actor
    /// and every query stay on the blocking thread. Success means the worker was started, not that
    /// resolution or bootstrap succeeded; subsequent failures appear in diagnostics.
    ///
    /// `Config::announce` only opts in the local side: the worker publishes nothing unless the host
    /// captures a fresh mapping answer of this Node's own socket and the committed policy is
    /// strictly `DhtMode::Announce`.
    pub fn enable_discovery(
        &mut self,
        config: Config,
        runtime: &tokio::runtime::Handle,
    ) -> Result<()> {
        self.reap_discovery();
        let (local, config, native) = self.validate_discovery_start(config, &self.trust)?;
        let network = self.trust.network;
        self.discovery = Some(Discovery::start(
            config,
            local,
            network,
            runtime,
            self.telemetry.clone(),
            native,
        ));
        Ok(())
    }

    fn validate_discovery_start(
        &self,
        config: Config,
        trust: &Trust,
    ) -> Result<(Ipv4Addr, Config, Option<NativeContext>)> {
        if self.discovery.is_some() {
            return Err(Error::Invalid("DISCOVERY_ENABLED"));
        }
        if self.discovery_cleanup.is_some() {
            return Err(Error::Invalid("DISCOVERY_CLEANUP_PENDING"));
        }
        if !self.require_hop_auth || self.tcp_only {
            return Err(Error::Invalid("DISCOVERY_UNSUPPORTED"));
        }
        let (local, native) = if let Some(permit) = &self.native {
            if permit.network_id() != trust.network
                || permit.local_node_id() != self.id()
                || !(permit.core().public_dht() || permit.core().isolated_dht_role())
                || config.options.read_only == Some(false)
                || config.options.listen_port.is_some()
                || config.options.public_ip.is_some()
                || config.options.public_endpoint.is_some()
                || !config.bootstrap_names.is_empty()
                || !(1..=MAX_BOOTSTRAP).contains(&config.bootstrap.len())
            {
                return Err(Error::Invalid("DISCOVERY_UNSUPPORTED"));
            }
            permit.check()?;
            let (local, source) = self.discovery_native_source(permit, config.source_socket)?;
            for target in &config.bootstrap {
                permit.core().check_dht_endpoint(*target)?;
            }
            let now = self.native_member_now(0);
            let member = self.native_member_fence(now, 0)?;
            (
                local,
                Some(NativeContext {
                    permit: permit.clone(),
                    source,
                    member: Arc::new(Mutex::new(member)),
                }),
            )
        } else {
            (self.discovery_local_v4(config.source_socket)?, None)
        };
        config.validate(trust, self.id())?;
        let at = if native.is_some() {
            self.native_member_now(0)
        } else {
            self.management_view.as_ref().map_or(0, |view| view.now)
        };
        if !self.discovery_permitted(at)
            || (native.is_some()
                && !self
                    .discovery_gate(at)
                    .is_some_and(|(healthy, dht)| policy_allows(healthy, dht)))
        {
            return Err(Error::Invalid("DISCOVERY_POLICY_DENIED"));
        }
        Ok((local, config, native))
    }

    /// Signal the worker and hand back a ticket that owns only the SDK and worker handles.
    ///
    /// Synchronous on purpose: hints of this generation are void and the stop signal is already
    /// sent before this returns, while the caller keeps `&mut Node` for its own poll loop. Await
    /// [`DiscoveryCleanup::wait`] elsewhere to learn that the actor thread and its socket are gone;
    /// dropping that ticket loses no owner and can be retried.
    pub fn stop_discovery(&mut self) -> DiscoveryCleanup {
        self.reap_discovery();
        if self.discovery.is_none()
            && let Some(cleanup) = self.discovery_cleanup.as_ref()
        {
            return cleanup.clone();
        }
        let Some(mut discovery) = self.discovery.take() else {
            return self
                .discovery_cleanup
                .clone()
                .unwrap_or_else(|| DiscoveryCleanup {
                    completion: Completion::done(),
                    results: None,
                    reported: None,
                });
        };
        discovery.stop();
        let cleanup = DiscoveryCleanup {
            completion: Arc::clone(&discovery.completion),
            results: Some(Arc::clone(&discovery.results)),
            reported: discovery.reported,
        };
        self.discovery_cleanup = Some(cleanup.clone());
        self.reap_discovery();
        cleanup
    }

    /// Stop and wait in one call.
    ///
    /// The returned future captures nothing of the Node, so `&mut Node` is free immediately; only
    /// the ticket is borrowed. A failed close or join keeps its record and is reported, never as a
    /// success. A busy diagnostic slot is delivered when the Node is next polled or reaped;
    /// waiting on the ticket alone cannot update Node statistics.
    pub fn disable_discovery(&mut self) -> impl Future<Output = Result<()>> + use<> {
        let cleanup = self.stop_discovery();
        async move { cleanup.wait().await }
    }

    /// Clear a finished cleanup and record its real outcome; a running cleanup is left alone.
    ///
    /// A published flag is never enough: only a join handle that already ended is reaped, and a
    /// task that ended without publishing is reported as a panic, never as a quiet success.
    fn reap_discovery(&mut self) {
        if self.discovery.as_ref().is_some_and(|discovery| {
            DiscoveryCleanup {
                completion: Arc::clone(&discovery.completion),
                results: None,
                reported: None,
            }
            .is_finished()
        }) {
            let discovery = self.discovery.take().expect("checked above");
            self.discovery_cleanup = Some(DiscoveryCleanup {
                completion: Arc::clone(&discovery.completion),
                results: Some(Arc::clone(&discovery.results)),
                reported: discovery.reported,
            });
        }
        let Some(cleanup) = self.discovery_cleanup.as_mut() else {
            return;
        };
        let finished = cleanup.is_finished();
        let diagnostic = if let Some(results) = &cleanup.results {
            let slot = match results.try_lock() {
                Ok(slot) => slot,
                Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
                Err(TryLockError::WouldBlock) => return,
            };
            slot.as_ref().and_then(|snapshot| {
                let batch = (snapshot.generation, snapshot.sequence);
                let error = snapshot.error.or(snapshot.announce_error)?;
                if cleanup.reported == Some(batch) {
                    return None;
                }
                cleanup.reported = Some(batch);
                Some(error)
            })
        } else {
            None
        };
        let outcome = if finished && cleanup.seal() {
            Some(cleanup.result())
        } else {
            None
        };
        if let Some(code) = diagnostic {
            self.stats.control_errors += 1;
            self.record_drop(Error::Invalid(code));
        }
        if let Some(outcome) = outcome {
            if let Err(error) = outcome {
                self.stats.control_errors += 1;
                self.record_drop(error);
            }
            self.discovery_cleanup = None;
        }
    }

    /// Read the latest worker snapshot without waiting for a lookup.
    pub(crate) fn discovery_diagnostics(&self) -> Option<Diagnostics> {
        let discovery = self.discovery.as_ref()?;
        let results = discovery.results.try_lock().ok()?;
        let snapshot = results.as_ref()?;
        Some(Diagnostics {
            sequence: snapshot.sequence,
            generation: snapshot.generation,
            hints_count: snapshot.hints.len(),
            error: snapshot.error,
            announce_error: snapshot.announce_error,
        })
    }

    /// Whether this worker was configured to permit announcements (not a reachability proof).
    pub(crate) fn discovery_announce_enabled(&self) -> bool {
        #[cfg(feature = "connectivity-mapping")]
        {
            self.discovery
                .as_ref()
                .is_some_and(|discovery| discovery.announce)
        }
        #[cfg(not(feature = "connectivity-mapping"))]
        {
            false
        }
    }

    /// Whether the live worker is restricted to query-only participation, if enabled.
    pub(crate) fn discovery_read_only(&self) -> Option<bool> {
        self.discovery.as_ref().map(|discovery| discovery.read_only)
    }

    /// Whether a worker is registered (not whether its actor is currently open).
    pub fn discovery_enabled(&self) -> bool {
        self.discovery.is_some()
    }

    /// Whether a previous shutdown has not been reaped yet; at most one worker runs per Node.
    pub fn discovery_cleanup_pending(&self) -> bool {
        self.discovery_cleanup
            .as_ref()
            .is_some_and(|cleanup| !cleanup.is_finished())
    }

    /// The actual DHT socket of the running worker, for a fixture's port check only.
    pub fn discovery_local_addr(&self) -> Option<SocketAddrV4> {
        self.discovery.as_ref()?.local_addr()
    }

    /// Queue a secret rotation; the worker alone touches the record.
    ///
    /// The window is validated here so an out-of-range value never reaches the worker.
    pub fn rotate_discovery_secret(&mut self, overlap_ms: u64) -> Result<()> {
        if overlap_ms > super::DISCOVERY_OVERLAP_MS_MAX {
            return Err(Error::Invalid("DISCOVERY_OVERLAP_MS_INVALID"));
        }
        let Some(discovery) = self.discovery.as_mut() else {
            return Err(Error::Invalid("DISCOVERY_DISABLED"));
        };
        discovery
            .control
            .try_send(Command::Rotate(overlap_ms))
            .map_err(|error| match error {
                TrySendError::Full(_) => Error::Invalid("DISCOVERY_QUEUE_FULL"),
                TrySendError::Disconnected(_) => Error::Invalid("DISCOVERY_WORKER_GONE"),
            })
    }

    /// Refresh unpinned discovery seeds from the current Trust snapshot.
    pub fn refresh_discovery_seeds(&mut self) -> Result<usize> {
        let own = self.id();
        let seeds: Vec<_> = self
            .trust
            .members
            .keys()
            .copied()
            .filter(|id| *id != own)
            .take(MAX_POLL_SEEDS)
            .collect();
        let discovery = self
            .discovery
            .as_mut()
            .ok_or(Error::Invalid("DISCOVERY_DISABLED"))?;
        if !discovery.dynamic_seeds {
            return Err(Error::Invalid("DISCOVERY_SEEDS_PINNED"));
        }
        if discovery.seeds != seeds {
            discovery
                .control
                .try_send(Command::ReplaceSeeds(seeds.clone()))
                .map_err(|error| match error {
                    TrySendError::Full(_) => Error::Invalid("DISCOVERY_QUEUE_FULL"),
                    TrySendError::Disconnected(_) => Error::Invalid("DISCOVERY_WORKER_GONE"),
                })?;
            discovery.seeds = seeds;
        }
        Ok(discovery.seeds.len())
    }

    /// One bounded poll of the published batch and of the host's own announcement decision; never
    /// fails the surrounding poll.
    pub(crate) fn discovery_tick(&mut self, wall: u64, now: u64) -> Result<()> {
        self.reap_discovery();
        let now = if self.native.is_some() {
            self.native_member_now(now)
        } else {
            now
        };
        let lease = self
            .native
            .as_ref()
            .map(|_| self.native_member_fence(now, wall));
        let permitted = if let Some(lease) = &lease {
            native_participation_allows(
                self.discovery_gate(now),
                lease
                    .as_ref()
                    .map(|_| ())
                    .map_err(|_| Error::Invalid("NOT_AUTHORIZED")),
            )
        } else {
            self.discovery_permitted(now)
        };
        if self
            .discovery
            .as_ref()
            .is_some_and(|discovery| discovery.dynamic_seeds)
        {
            // A full queue leaves the previous set in place and retries on the next tick.
            let _ = self.refresh_discovery_seeds();
        }
        let Some(mut discovery) = self.discovery.take() else {
            return Ok(());
        };
        let permitted = permitted
            && lease.is_none_or(|lease| lease.is_ok_and(|fence| discovery.refresh_member(fence)));
        if !permitted {
            // One withdrawal per policy change, not per poll: the generation is a hint watermark and
            // voids the approval as well, so no separate revoke command is needed here.
            if discovery.allowed.load(Ordering::Acquire) {
                discovery.withdraw();
            }
        } else {
            discovery.allow();
            #[cfg(feature = "connectivity-mapping")]
            let candidate = self.discovery_announcement(&discovery, now);
            #[cfg(not(feature = "connectivity-mapping"))]
            let candidate = None;
            // Nothing is announced without a decision of this very tick.
            discovery.approve(now, candidate, &mut self.discovery_announcement_window);
            let generation = discovery.generation.load(Ordering::Acquire);
            // Cancellation and collision resolution remove the half-open without remote failure.
            for ((peer, address), attempt) in &mut discovery.admission.attempts {
                if let Some((id, started_generation)) = attempt.inflight {
                    let current = started_generation == generation
                        && self.handshakes.get(&id).is_some_and(|handshake| {
                            handshake.mode == bee_core::session::Mode::NeighborAuth
                                && handshake.initiator
                                && handshake.peer == *peer
                                && handshake.address == Some(SocketAddr::V4(*address))
                        });
                    if !current {
                        attempt.inflight = None;
                        attempt.inflight_socket = None;
                    }
                }
                if let Some((authenticated_generation, socket, epoch, until)) =
                    attempt.authenticated
                {
                    let valid = authenticated_generation == generation
                        && until > now
                        && self.neighbor_epoch(*peer) == Some(epoch)
                        && self.neighbors.get(peer).is_some_and(|neighbor| {
                            neighbor
                                .validated
                                .get(&(socket, SocketAddr::V4(*address)))
                                .is_some_and(|until| *until > now)
                        });
                    if !valid {
                        attempt.authenticated = None;
                    }
                }
            }
            // The real start gate rejects any NeighborAuth already in flight for this peer,
            // regardless of address or initiator. Skip it before consuming admission budgets.
            let available: Vec<_> = discovery
                .seeds
                .iter()
                .copied()
                .filter(|peer| {
                    !self.handshakes.values().any(|handshake| {
                        handshake.mode == bee_core::session::Mode::NeighborAuth
                            && handshake.peer == *peer
                    })
                })
                .collect();
            if let Some((error, hints)) = discovery.take_available(now, &available) {
                let healthy = discovery.seeds.iter().any(|seed| {
                    self.neighbor_epoch(*seed).is_some() && self.endpoint(*seed, now, None).is_ok()
                });
                if let Some(code) = error
                    && !(healthy
                        && matches!(
                            code,
                            "DISCOVERY_LOOKUP_EMPTY" | "DISCOVERY_ADMISSION_EXHAUSTED"
                        ))
                {
                    self.stats.control_errors += 1;
                    self.record_drop(Error::Invalid(code));
                }
                // A published address is never this Node's own listener: only the exact tuples this
                // Node bound are skipped, so another Node on the same loopback address stays a
                // legitimate target. A failed read skips this round instead of filtering nothing.
                if !hints.is_empty() {
                    match self.addresses() {
                        Ok(own) => {
                            for (seed, address) in hints {
                                if !discovery.is_allowed() {
                                    break;
                                }
                                // The seed is the identity and the address is only a destination; a
                                // refusal here leaves the ordinary Neighbor heuristics untouched.
                                if own_tuple(&own, address) {
                                    if discovery.report() {
                                        self.stats.control_errors += 1;
                                        self.record_drop(Error::Invalid(
                                            "DISCOVERED_NEIGHBOR_BAD_ADDRESS",
                                        ));
                                    }
                                    continue;
                                }
                                match self.begin_discovered_neighbor(
                                    seed,
                                    SocketAddr::V4(address),
                                    wall,
                                    now,
                                ) {
                                    Ok(id) => {
                                        let generation =
                                            discovery.generation.load(Ordering::Acquire);
                                        if let Some(handshake) = self.handshakes.get(&id)
                                            && handshake.initiator
                                            && handshake.mode
                                                == bee_core::session::Mode::NeighborAuth
                                            && handshake.peer == seed
                                            && handshake.address == Some(SocketAddr::V4(address))
                                        {
                                            discovery
                                                .admission
                                                .started(seed, address, id, generation);
                                            if let Some(attempt) = discovery
                                                .admission
                                                .attempts
                                                .get_mut(&(seed, address))
                                            {
                                                attempt.inflight_socket = Some(handshake.socket);
                                            }
                                        }
                                    }
                                    Err(Error::Invalid("HOP_HANDSHAKE_BUSY"))
                                    | Err(Error::Invalid("DISCOVERED_NEIGHBOR_ALREADY_ACTIVE")) => {
                                        // No new dial started, so the reserved admission attempt is
                                        // returned instead of spending one of the three tries.
                                        discovery.admission.refund(seed, address, now);
                                    }
                                    Err(error) => {
                                        // A published pair the Node really refused, counted once
                                        // per attempt while the diagnosis below stays deduplicated.
                                        self.telemetry.add(
                                            crate::telemetry::Counter::DiscoveryCandidatesRejected,
                                            1,
                                        );
                                        if discovery.report() {
                                            self.stats.control_errors += 1;
                                            self.record_drop(error);
                                        }
                                    }
                                }
                            }
                        }
                        Err(error) => {
                            self.stats.control_errors += 1;
                            self.record_drop(error);
                        }
                    }
                }
            }
        }
        self.discovery = Some(discovery);
        Ok(())
    }

    /// Only silent NeighborAuth timeout and mutual READY reach this feedback path.
    pub(crate) fn discovery_neighbor_finished(
        &mut self,
        peer: NodeId,
        address: SocketAddr,
        id: PathId,
        timed_out: bool,
        now: u64,
    ) {
        let Some(discovery) = self.discovery.as_mut() else {
            return;
        };
        if !discovery.is_allowed() || discovery.stopping.load(Ordering::Acquire) {
            return;
        }
        let SocketAddr::V4(address) = address else {
            return;
        };
        let generation = discovery.generation.load(Ordering::Acquire);
        discovery
            .admission
            .finished(peer, address, id, generation, timed_out, now);
    }

    /// Account for READY only when the actual arrival matches the exact discovery dial.
    pub(crate) fn discovery_neighbor_ready(
        &mut self,
        peer: NodeId,
        endpoint: (usize, SocketAddr),
        id: PathId,
        epoch: bee_core::EpochId,
        arrival: (Option<(usize, SocketAddr)>, bool),
        now: u64,
    ) {
        if !self.discovery_permitted(now) {
            return;
        }
        let validated_until = self
            .neighbors
            .get(&peer)
            .and_then(|neighbor| neighbor.validated.get(&endpoint))
            .copied()
            .filter(|until| *until > now);
        let Some(discovery) = self.discovery.as_mut() else {
            return;
        };
        if !discovery.provenance_current() {
            return;
        }
        let SocketAddr::V4(address) = endpoint.1 else {
            return;
        };
        let generation = discovery.generation.load(Ordering::Acquire);
        let Some(attempt) = discovery.admission.attempts.get_mut(&(peer, address)) else {
            return;
        };
        if attempt.inflight != Some((id, generation)) {
            return;
        }
        let (arrival, udp_arrival) = arrival;
        let authenticated =
            udp_arrival && attempt.inflight_socket == Some(endpoint.0) && arrival == Some(endpoint);
        attempt.inflight = None;
        attempt.inflight_socket = None;
        attempt.failure = None;
        attempt.touch(now);
        if authenticated {
            attempt.authenticated =
                validated_until.map(|until| (generation, endpoint.0, epoch, until));
            self.telemetry.add(
                crate::telemetry::Counter::DiscoveryCandidatesAuthenticated,
                1,
            );
        }
    }

    /// READY actually arrived over the live UDP tuple authenticated by discovery.
    pub(crate) fn discovery_path_proven(
        &self,
        peer: NodeId,
        endpoint: (usize, SocketAddr),
        epoch: bee_core::EpochId,
        udp_arrival: bool,
        now: u64,
    ) -> bool {
        if !udp_arrival
            || !self.discovery_permitted(now)
            || self.neighbor_epoch(peer) != Some(epoch)
            || !self.hop_keys.contains_key(&(peer, epoch))
            || !self
                .sockets
                .get(endpoint.0)
                .and_then(|socket| socket.local_addr().ok())
                .is_some_and(|address| address.is_ipv4())
            || !self
                .neighbors
                .get(&peer)
                .and_then(|neighbor| neighbor.validated.get(&endpoint))
                .is_some_and(|until| *until > now)
        {
            return false;
        }
        let Some(discovery) = self.discovery.as_ref() else {
            return false;
        };
        if !discovery.provenance_current() {
            return false;
        }
        let SocketAddr::V4(address) = endpoint.1 else {
            return false;
        };
        let generation = discovery.generation.load(Ordering::Acquire);
        discovery
            .admission
            .attempts
            .get(&(peer, address))
            .and_then(|attempt| attempt.authenticated)
            .is_some_and(|(owner_generation, socket, owner_epoch, until)| {
                owner_generation == generation
                    && socket == endpoint.0
                    && owner_epoch == epoch
                    && until > now
            })
    }

    /// Tuple or hop withdrawal invalidates the provenance, never a Neighbor or Path itself.
    pub(crate) fn discovery_forget_transport(&mut self, peer: NodeId, socket: Option<usize>) {
        let Some(discovery) = self.discovery.as_mut() else {
            return;
        };
        for ((owner, _), attempt) in &mut discovery.admission.attempts {
            if *owner == peer
                && attempt.authenticated.is_some_and(|(_, old_socket, _, _)| {
                    socket.is_none_or(|socket| socket == old_socket)
                })
            {
                attempt.authenticated = None;
            }
        }
    }

    /// Native discovery needs the exact socket, not just its IP, to check the owned FD and select
    /// the separately registered DHT source. Only inspect other sockets when no index was named.
    fn discovery_native_source(
        &self,
        permit: &crate::permit::HostPermit,
        declared: Option<usize>,
    ) -> Result<(Ipv4Addr, SocketAddrV4)> {
        let socket = if let Some(index) = declared {
            let socket = self
                .sockets
                .get(index)
                .ok_or(Error::Invalid("DISCOVERY_SOURCE_SOCKET"))?;
            if !socket.local_addr()?.is_ipv4() {
                return Err(Error::Invalid("DISCOVERY_SOURCE_SOCKET"));
            }
            socket
        } else {
            let mut found = None;
            for socket in &self.sockets {
                if socket.local_addr()?.is_ipv4() && found.replace(socket).is_some() {
                    return Err(Error::Invalid("DISCOVERY_LOCAL_IPV4"));
                }
            }
            found.ok_or(Error::Invalid("DISCOVERY_LOCAL_IPV4"))?
        };
        let SocketAddr::V4(mesh) = crate::native::check_udp_socket(permit, socket)? else {
            return Err(Error::Invalid("DISCOVERY_LOCAL_IPV4"));
        };
        let source = permit.core().dht_source_for_mesh(mesh)?;
        Ok((*mesh.ip(), source))
    }

    /// The IPv4 address the DHT source binds on, honouring one declared socket index.
    fn discovery_local_v4(&self, declared: Option<usize>) -> Result<Ipv4Addr> {
        if let Some(index) = declared {
            let socket = self
                .sockets
                .get(index)
                .ok_or(Error::Invalid("DISCOVERY_SOURCE_SOCKET"))?;
            return match socket.local_addr()? {
                SocketAddr::V4(address) => Ok(*address.ip()),
                SocketAddr::V6(_) => Err(Error::Invalid("DISCOVERY_SOURCE_SOCKET")),
            };
        }
        self.discovery_local_v4_auto()
    }

    fn discovery_local_v4_auto(&self) -> Result<Ipv4Addr> {
        let mut found = None;
        for address in self.addresses()? {
            if let SocketAddr::V4(address) = address
                && found
                    .replace(*address.ip())
                    .is_some_and(|old| old != *address.ip())
            {
                return Err(Error::Invalid("DISCOVERY_LOCAL_IPV4"));
            }
        }
        found.ok_or(Error::Invalid("DISCOVERY_LOCAL_IPV4"))
    }

    /// The one external mesh tuple this tick may announce, with its own deadline in this Node's
    /// clock; the worker converts it into its own domain.
    ///
    /// The answer is read from this Node's single mapping slot, so its external port is the one the
    /// gateway granted for this exact bound socket — never a caller port, the DHT socket, a TUN or an
    /// administrative endpoint. Nothing here creates a verified tuple: a mapping stays an
    /// unverified hint.
    #[cfg(feature = "connectivity-mapping")]
    fn discovery_announcement(&mut self, discovery: &Discovery, now: u64) -> Option<Candidate> {
        let Some(observation) = self.port_mapping_observation() else {
            return self.discovery_observed_announcement(discovery, now);
        };
        // The answer belongs to one exact socket tuple; a rebound or replaced tuple is not this
        // Node's mesh endpoint any more.
        let exact = self
            .sockets
            .get(observation.socket)
            .and_then(|socket| socket.local_addr().ok())
            == Some(SocketAddr::V4(observation.local));
        let policy = self.discovery_gate(now);
        // A policy record never outlives its member term, so neither does an approval.
        let member = self.management_view.as_ref().is_none_or(|view| {
            let at = view.wall_at(Some(now));
            view.state
                .member(&self.id(), at)
                .is_some_and(|member| at < member.expires)
        });
        let gate = AnnounceGate {
            enabled: discovery.announce,
            policy,
            exact,
            member,
        };
        let state = self.port_mapping.as_ref()?;
        let revision = state.observation_revision();
        let (reader, expected_revision) = state.announcement_binding()?;
        #[cfg(target_os = "linux")]
        let native = if self.native.is_some() {
            Some(state.announcement_owner()?)
        } else {
            None
        };
        let deadline = self.discovery_member_deadline(now, observation.validation_deadline_ms)?;
        announce_candidate(gate, Some((observation.external, deadline)), now).map(|external| {
            Candidate {
                mapping_generation: observation.generation,
                observed_ms: observation.observed_ms,
                revision,
                socket: observation.socket,
                local: observation.local,
                external,
                deadline,
                binding: Some(BindingFence {
                    reader,
                    expected_revision,
                    #[cfg(target_os = "linux")]
                    native,
                    _source: None,
                    socket: self
                        .sockets
                        .get(observation.socket)
                        .map(|socket| socket.lifetime()),
                    policy: self.discovery_policy_fence(),
                }),
            }
        })
    }

    #[cfg(feature = "connectivity-mapping")]
    fn discovery_member_deadline(&self, now: u64, mut deadline: u64) -> Option<u64> {
        self.check_member_lease(self.id(), now, false).ok()?;
        if let Some(state) = &self.enrollment {
            let wall = self
                .management_view
                .as_ref()
                .map_or(state.wall, |view| state.wall.max(view.wall_at(Some(now))));
            let ticket = state.members.ticket(&self.id())?;
            let remaining = state.members.remaining(&self.id(), wall, now).ok()?;
            let wall_remaining = ticket
                .claims
                .expires
                .saturating_sub(wall)
                .saturating_mul(1000)
                .saturating_sub(999);
            deadline =
                deadline.min(now.saturating_add(remaining.saturating_sub(1).min(wall_remaining)));
        }
        if let Some(view) = &self.management_view {
            let at = view.wall_at(Some(now));
            let member = view.state.member(&self.id(), at)?;
            let remaining = member
                .expires
                .saturating_sub(at)
                .saturating_mul(1000)
                .saturating_sub(999);
            deadline = deadline.min(now.saturating_add(remaining));
        }
        (deadline > now).then_some(deadline)
    }

    #[cfg(feature = "connectivity-mapping")]
    fn discovery_policy_fence(&self) -> Option<PolicyFence> {
        self.management_view.as_ref().map(|view| PolicyFence {
            ready: Arc::clone(&view.ready),
            version: Arc::clone(&view.version),
            expected: view.version.load(Ordering::Acquire),
        })
    }

    /// Construct a short-lived mesh-side observation; it never relies on KRPC votes.
    #[cfg(feature = "connectivity-mapping")]
    fn discovery_observed_announcement(
        &mut self,
        discovery: &Discovery,
        now: u64,
    ) -> Option<Candidate> {
        // Native policy has not declared this external tuple; do not widen its authority.
        if self.native.is_some()
            || !discovery.announce
            || !managed_announce_allows(self.discovery_gate(now))
        {
            return None;
        }
        let index = match discovery.source_socket {
            Some(index) => index,
            None => {
                let mut ipv4 = self
                    .sockets
                    .iter()
                    .enumerate()
                    .filter(|(_, socket)| socket.local_addr().is_ok_and(|addr| addr.is_ipv4()));
                let index = ipv4.next()?.0;
                if ipv4.next().is_some() {
                    return None;
                }
                index
            }
        };
        let socket = self.sockets.get(index)?;
        let SocketAddr::V4(local) = socket.local_addr().ok()? else {
            return None;
        };
        let generation = socket.generation();
        let lifetime = socket.lifetime();
        let observations: Vec<_> = self
            .stun_observations(now)
            .into_iter()
            .filter(|fact| {
                fact.socket as usize == index
                    && fact.generation == generation
                    && fact.local_addr == SocketAddr::V4(local)
                    && fact.expires_at > now
            })
            .collect();
        let reflections = self.bootstrap_observations(now);
        let candidate = if let Some(endpoint) = discovery.public_endpoint {
            let bind_match = endpoint == local && super::dht::public_target(local);
            let stun = observations
                .iter()
                .filter(|fact| fact.external_addr.ip() == std::net::IpAddr::V4(*endpoint.ip()))
                .max_by_key(|fact| fact.expires_at)
                .map(|fact| (fact.observed_at, fact.expires_at));
            let reflection = reflections
                .iter()
                .filter(|fact| {
                    fact.socket == index
                        && fact.generation == generation
                        && fact.local_addr == SocketAddr::V4(local)
                        && fact.external_addr.ip() == std::net::IpAddr::V4(*endpoint.ip())
                })
                .max_by_key(|fact| fact.expires_at)
                .map(|fact| (fact.observed_at, fact.expires_at));
            if bind_match {
                let observed = now / 20_000 * 20_000;
                Some((endpoint, observed, observed.saturating_add(30_000)))
            } else {
                stun.or(reflection)
                    .map(|(observed, expires)| (endpoint, observed, expires))
            }
        } else {
            let first = observations.first()?;
            let SocketAddr::V4(external) = first.external_addr else {
                return None;
            };
            let distinct: BTreeSet<_> = observations.iter().map(|fact| fact.server.ip()).collect();
            if distinct.len() < 2
                || external.port() != local.port()
                || observations
                    .iter()
                    .any(|fact| fact.external_addr != first.external_addr)
                || reflections.iter().any(|fact| {
                    fact.socket == index
                        && fact.generation == generation
                        && fact.local_addr == SocketAddr::V4(local)
                        && fact.external_addr != first.external_addr
                })
            {
                return None;
            }
            Some((
                external,
                observations.iter().map(|fact| fact.observed_at).max()?,
                observations.iter().map(|fact| fact.expires_at).min()?,
            ))
        }?;
        let (external, observed_ms, deadline) = candidate;
        if !super::dht::public_target(external) {
            return None;
        }
        let deadline = self.discovery_member_deadline(now, deadline)?;
        let (source, reader) = tokio::sync::watch::channel(portmapper::BindingState {
            revision: 1,
            valid: true,
        });
        Some(Candidate {
            mapping_generation: generation,
            observed_ms,
            revision: observed_ms,
            socket: index,
            local,
            external,
            deadline,
            binding: Some(BindingFence {
                reader,
                expected_revision: 1,
                #[cfg(target_os = "linux")]
                native: None,
                _source: Some(source),
                socket: Some(lifetime),
                policy: self.discovery_policy_fence(),
            }),
        })
    }

    /// Managed networks deny by default; only a Node with no management plane at all is unmanaged.
    ///
    /// An enabled plane without a published view has no committed policy, so it denies instead of
    /// silently falling back to the local opt-in. Both the lookup and the announcement gate read
    /// this one value, so they can never disagree about the committed mode.
    fn discovery_gate(&self, now: u64) -> Option<(bool, Option<DhtMode>)> {
        if self.management_plane.is_none() && self.management_view.is_none() {
            return None;
        }
        let Some(view) = &self.management_view else {
            return Some((false, None));
        };
        let at = view.wall_at(Some(now));
        Some((
            view.active(),
            view.state
                .connectivity_policy(&self.id(), at)
                .map(|policy| policy.dht_allow),
        ))
    }

    pub(crate) fn withdraw_native_discovery(&mut self) {
        if let Some(discovery) = self.discovery.as_mut()
            && discovery.allowed.load(Ordering::Acquire)
        {
            discovery.withdraw();
        }
    }

    fn discovery_permitted(&self, now: u64) -> bool {
        if self.trust.member(&self.id()).is_err()
            || self.check_member_lease(self.id(), now, false).is_err()
        {
            return false;
        }
        if self.native.is_some() {
            let now = self.native_member_now(now);
            let member = self.native_member_fence(now, 0).map(|_| ());
            native_participation_allows(self.discovery_gate(now), member)
        } else {
            managed_policy_allows(self.discovery_gate(now))
        }
    }
}

#[cfg(test)]
#[path = "announce_tests.rs"]
mod announce_tests;

/// A tiny budget needs no public option: the private `wait_for` is enough to prove the bound, and
/// the ticket is built here so no production entry point is widened for tests.
#[cfg(test)]
mod wait_tests {
    use super::*;
    use crate::{
        Node,
        experiment::{WALL, ipv4, path, pump, session},
    };
    use bee_core::identity::{Identity, Trust, network_id};

    static RESOLVER_TEST: Mutex<()> = Mutex::new(());

    #[cfg(feature = "connectivity-mapping")]
    #[test]
    fn stun_public_endpoint_is_corroborated_and_socket_fenced() -> Result<()> {
        use std::net::UdpSocket;
        let identity = Identity::generate()?;
        let mut trust = Trust::new([0x11; 32]);
        trust.add(identity.public(), true, true);
        let mut node = Node::bind(identity, trust, &["127.0.0.1:0".parse().unwrap()])?;
        let server = UdpSocket::bind("127.0.0.1:0")?;
        server.set_read_timeout(Some(Duration::from_secs(2)))?;
        let (mut discovery, _) = diagnostic_fixture();
        discovery.announce = true;
        discovery.public_endpoint = Some("8.8.8.8:4000".parse().unwrap());
        assert!(
            node.discovery_observed_announcement(&discovery, 0)
                .is_none()
        );
        node.begin_stun(0, server.local_addr()?, 0)?;
        let mut request = [0u8; 64];
        let (_, peer) = server.recv_from(&mut request)?;
        let transaction = request[8..20].try_into().unwrap();
        let external = "8.8.8.8:4999".parse().unwrap();
        server.send_to(
            &bee_wire::stun::binding_success(&transaction, external),
            peer,
        )?;
        for _ in 0..100 {
            node.poll(WALL, 0)?;
            if !node.stun_observations(0).is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        let fact = node
            .discovery_observed_announcement(&discovery, 0)
            .expect("STUN corroborates declared public IP");
        assert_eq!(fact.external, discovery.public_endpoint.unwrap());
        assert!(fact.binding.as_ref().unwrap().current());
        assert!(
            node.discovery_observed_announcement(&discovery, fact.deadline)
                .is_none()
        );
        let replacement = UdpSocket::bind("127.0.0.1:0")?;
        node.sockets[0] = replacement.into();
        assert!(!fact.binding.unwrap().current());
        Ok(())
    }

    #[cfg(feature = "connectivity-mapping")]
    #[test]
    fn policy_and_socket_fences_are_revoked_synchronously() {
        let mut fence = BindingFence::synthetic();
        let socket = Arc::new(());
        let ready = Arc::new(AtomicBool::new(true));
        let version = Arc::new(AtomicU64::new(4));
        fence.socket = Some(Arc::downgrade(&socket));
        fence.policy = Some(PolicyFence {
            ready: Arc::clone(&ready),
            version: Arc::clone(&version),
            expected: 4,
        });
        assert!(fence.current());
        ready.store(false, Ordering::Release);
        assert!(!fence.current());
        ready.store(true, Ordering::Release);
        version.store(5, Ordering::Release);
        assert!(!fence.current());
        version.store(4, Ordering::Release);
        drop(socket);
        assert!(!fence.current());
    }

    #[cfg(feature = "connectivity-mapping")]
    #[test]
    fn pending_key_is_not_announced_after_zero_overlap_rotation() -> Result<()> {
        let scratch = crate::connectivity::discovery_tests::Scratch::new()?;
        let mut secret = DiscoverySecret::create(&scratch.record(), [12; 32])?;
        let old = CycleKey {
            bytes: *secret.current()?.as_bytes(),
            rotated: false,
        };
        secret.rotate(0, 0)?;
        let (_discovery, mut worker) = diagnostic_fixture();
        *lock(&worker.backend) = Some(Arc::new(DhtBackend::test_fatal_backend()));
        worker.publish_at(1, Vec::new(), None);
        worker.approval = Some(Approval {
            generation: 1,
            epoch: worker.permit_epoch.load(Ordering::Acquire),
            external: "127.0.0.1:40401".parse().unwrap(),
            expires: worker.now().saturating_add(10_000),
            binding: Some(BindingFence::synthetic()),
        });
        assert!(worker.announce(&secret, 1, old));
        assert_eq!(lock(&worker.results).as_ref().unwrap().announce_error, None);
        Ok(())
    }

    #[cfg(feature = "connectivity-mapping")]
    #[test]
    fn busy_announce_retains_approval_for_retry() -> Result<()> {
        let (_network, bootstrap) = crate::connectivity::discovery_tests::testnet();
        let scratch = crate::connectivity::discovery_tests::Scratch::new()?;
        let secret = DiscoverySecret::create(&scratch.record(), [11; 32])?;
        let key = CycleKey {
            bytes: *secret.current()?.as_bytes(),
            rotated: false,
        };
        let backend = Arc::new(DhtBackend::open(Ipv4Addr::LOCALHOST, &bootstrap)?);
        backend.lookup(key.bytes)?;
        let (_discovery, mut worker) = diagnostic_fixture();
        *lock(&worker.backend) = Some(Arc::clone(&backend));
        worker.approval = Some(Approval {
            generation: 1,
            epoch: worker.permit_epoch.load(Ordering::Acquire),
            external: "127.0.0.1:40401".parse().unwrap(),
            expires: worker.now().saturating_add(15_000),
            binding: Some(BindingFence::synthetic()),
        });
        let active = backend.test_hold_active();
        assert!(!worker.announce(&secret, 1, key));
        assert!(worker.approval.is_some());
        drop(active);
        assert!(worker.announce(&secret, 1, key));
        assert!(worker.approval.is_some());
        worker.close();
        Ok(())
    }

    #[cfg(feature = "connectivity-mapping")]
    #[test]
    fn consistent_stun_requires_distinct_servers_and_local_port() -> Result<()> {
        use std::net::UdpSocket;
        let identity = Identity::generate()?;
        let mut trust = Trust::new([0x11; 32]);
        trust.add(identity.public(), true, true);
        let mut node = Node::bind(identity, trust, &["127.0.0.1:0".parse().unwrap()])?;
        let local = node.addresses()?[0];
        let external = SocketAddr::new("8.8.8.8".parse().unwrap(), local.port());
        let (mut discovery, _) = diagnostic_fixture();
        discovery.announce = true;
        for (index, bind) in ["127.0.0.1:0", "127.0.0.2:0", "127.0.0.3:0"]
            .into_iter()
            .enumerate()
        {
            let server = UdpSocket::bind(bind)?;
            server.set_read_timeout(Some(Duration::from_secs(2)))?;
            node.begin_stun(0, server.local_addr()?, 0)?;
            let mut request = [0u8; 64];
            let (_, peer) = server.recv_from(&mut request)?;
            let transaction = request[8..20].try_into().unwrap();
            let answer = if index == 2 {
                SocketAddr::new("8.8.4.4".parse().unwrap(), local.port())
            } else {
                external
            };
            server.send_to(&bee_wire::stun::binding_success(&transaction, answer), peer)?;
            for _ in 0..100 {
                node.poll(WALL, 0)?;
                if node.stun_observations(0).len() == index + 1 {
                    break;
                }
                thread::sleep(Duration::from_millis(2));
            }
            let found = node.discovery_observed_announcement(&discovery, 0);
            assert_eq!(found.is_some(), index == 1, "sample {index}");
        }
        Ok(())
    }

    #[test]
    fn unpinned_seeds_refresh_and_pinned_seeds_refuse_replacement() -> Result<()> {
        let (a, b) = (Identity::generate()?, Identity::generate()?);
        let peer = b.id();
        let mut nodes = crate::connectivity::discovery_tests::pair(a, b)?;
        let (discovery, mut worker) = diagnostic_fixture();
        nodes[0].discovery = Some(discovery);
        assert!(matches!(
            nodes[0].refresh_discovery_seeds(),
            Err(Error::Invalid("DISCOVERY_SEEDS_PINNED"))
        ));
        nodes[0].discovery.as_mut().unwrap().dynamic_seeds = true;
        assert_eq!(nodes[0].refresh_discovery_seeds()?, 1);
        assert!(matches!(worker.wait(1), Woke::Timeout));
        assert_eq!(worker.seeds, vec![peer]);
        nodes[0].trust.members.remove(&peer);
        assert_eq!(nodes[0].refresh_discovery_seeds()?, 0);
        assert!(matches!(worker.wait(1), Woke::Timeout));
        assert!(worker.seeds.is_empty());
        Ok(())
    }

    #[test]
    fn resolved_addresses_stop_at_the_unique_limit() -> Result<()> {
        let mut addresses = Vec::new();
        for index in 1..=MAX_BOOTSTRAP {
            Config::append_resolved(
                &mut addresses,
                SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, index as u8), 6881),
            )?;
        }
        let duplicate = addresses[0];
        Config::append_resolved(&mut addresses, duplicate)?;
        assert!(matches!(
            Config::append_resolved(
                &mut addresses,
                SocketAddrV4::new(Ipv4Addr::new(127, 0, 1, 1), 6881),
            ),
            Err(Error::Invalid("DHT_BOOTSTRAP_LIMIT"))
        ));
        assert_eq!(addresses.len(), MAX_BOOTSTRAP);
        Ok(())
    }

    #[test]
    fn native_discovery_uses_the_named_mesh_socket_before_requiring_a_member_fence() {
        use crate::{native::socket_test, runtime::Io};
        use bee_core::native::{Endpoint, Listener, Protocol};
        use std::{net::UdpSocket, os::fd::AsRawFd};

        // This socket-selection test deliberately has no enrollment or management view.
        let identity = Identity::generate().unwrap();
        let mut trust = Trust::new(bee_core::identity::network_id(&identity.public()));
        trust.add(identity.public(), true, true);
        let mut node = Node::bind(identity, trust, &["127.0.0.1:0".parse().unwrap()]).unwrap();
        for address in ["127.0.0.2:0", "[::1]:0"] {
            let socket = UdpSocket::bind(address).unwrap();
            socket.set_nonblocking(true).unwrap();
            node.sockets.push(Io::new(socket));
        }
        let mesh: [SocketAddrV4; 2] =
            ["192.0.2.10:49000", "192.0.2.11:49000"].map(|a| a.parse().unwrap());
        let dht = mesh.map(|a| SocketAddrV4::new(*a.ip(), 49001));
        let entries = std::array::from_fn::<_, 2, _>(|i| {
            (
                socket_test::identity(node.sockets[i].as_raw_fd()),
                SocketAddr::V4(mesh[i]),
            )
        });
        crate::permit::tests::with_synthetic_native_spec(
            &mut node,
            &[],
            |spec| {
                spec.public_dht = true;
                spec.interfaces[0].addresses = mesh.map(|a| (*a.ip()).into()).to_vec();
                let listener = spec.listeners.pop().unwrap();
                for address in mesh.into_iter().chain(dht).map(SocketAddr::V4) {
                    spec.listeners.push(Listener {
                        address,
                        ..listener.clone()
                    });
                    spec.allowed_endpoints.push(Endpoint {
                        address,
                        protocol: Protocol::Udp,
                        host: spec.hosts[0].host,
                    });
                }
            },
            |node| {
                socket_test::with_entries(entries, |_| {
                    let permit = node.native.as_ref().unwrap();
                    for index in 0..2 {
                        let (local, source) =
                            node.discovery_native_source(permit, Some(index)).unwrap();
                        assert_eq!((local, source), (*mesh[index].ip(), dht[index]));
                    }
                    let config = |source_socket| Config {
                        secret: PathBuf::from("unused"),
                        seeds: Vec::new(),
                        bootstrap: vec!["8.8.8.8:6881".parse().unwrap()],
                        bootstrap_names: Vec::new(),
                        source_socket,
                        announce: false,
                        options: Default::default(),
                    };
                    for read_only in [None, Some(true)] {
                        let mut allowed = config(Some(1));
                        allowed.options.read_only = read_only;
                        assert!(matches!(
                            node.validate_discovery_start(allowed, &node.trust),
                            Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"))
                        ));
                    }
                    let mut refused = config(Some(1));
                    refused.options.read_only = Some(false);
                    assert!(matches!(
                        node.validate_discovery_start(refused, &node.trust),
                        Err(Error::Invalid("DISCOVERY_UNSUPPORTED"))
                    ));
                    for invalid in [Some(2), Some(3)] {
                        assert!(matches!(
                            node.validate_discovery_start(config(invalid), &node.trust),
                            Err(Error::Invalid("DISCOVERY_SOURCE_SOCKET"))
                        ));
                    }
                    assert!(matches!(
                        node.validate_discovery_start(config(None), &node.trust),
                        Err(Error::Invalid("DISCOVERY_LOCAL_IPV4"))
                    ));
                    assert!(permit.check().is_ok());
                });
            },
        );
    }

    #[test]
    fn node_stop_during_guarded_open_closes_unpublished_actor_without_probe() -> Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?;
        let scratch = crate::connectivity::discovery_tests::Scratch::new()?;
        let (a, b) = (Identity::generate()?, Identity::generate()?);
        let seed = b.id();
        crate::connectivity::discovery_tests::protected_key(&scratch, network_id(&a.public()))?;
        let mut nodes = crate::connectivity::discovery_tests::pair(a, b)?;
        let witness = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        witness.set_read_timeout(Some(Duration::from_millis(250)))?;
        let SocketAddr::V4(address) = witness.local_addr()? else {
            unreachable!()
        };
        let (entered, observed) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        let (local, constructed) = mpsc::channel();
        OPEN_PAUSE.with(|pause| {
            *pause.borrow_mut() = Some(super::super::dht::OpenPause {
                entered,
                release: gate,
                local,
            })
        });
        nodes[0].enable_discovery(
            Config {
                secret: scratch.record(),
                seeds: vec![seed],
                bootstrap: vec![address],
                bootstrap_names: Vec::new(),
                options: Default::default(),
                source_socket: None,
                announce: false,
            },
            runtime.handle(),
        )?;
        observed
            .recv_timeout(Duration::from_secs(2))
            .expect("open reached before build");
        let discovery = nodes[0].discovery.as_ref().expect("worker");
        let backend = Arc::clone(&discovery.backend);
        let results = Arc::clone(&discovery.results);
        assert!(lock(&backend).is_none());
        assert!(nodes[0].neighbors.is_empty() && nodes[0].routes.is_empty());
        let cleanup = nodes[0].stop_discovery();
        assert!(!nodes[0].discovery_enabled());
        release.send(()).expect("open still paused");
        let local = constructed
            .recv_timeout(Duration::from_secs(5))
            .expect("actor constructed");
        runtime.block_on(cleanup.wait())?;
        assert!(lock(&backend).is_none());
        assert!(lock(&results).is_none());
        assert!(std::net::UdpSocket::bind(local).is_ok());
        let counters = nodes[0].statistics_snapshot(WALL, 0);
        assert_eq!(
            counters.counters[crate::telemetry::Counter::DhtLookupAttempts as usize],
            0
        );
        assert_eq!(
            counters.counters[crate::telemetry::Counter::DhtAnnounceAttempts as usize],
            0
        );
        assert!(nodes[0].neighbors.is_empty() && nodes[0].routes.is_empty());
        assert!(nodes[0].sessions.is_empty() && nodes[0].hop_keys.is_empty());
        assert_eq!(nodes[0].paths.path_count(), 0);
        let mut packet = [0; 2048];
        let error = witness
            .recv_from(&mut packet)
            .expect_err("no bootstrap probe");
        assert!(matches!(
            error.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ));
        Ok(())
    }

    #[test]
    fn mechanism_withdraw_allow_during_resolution_never_opens_an_actor() {
        let _serial = lock(&RESOLVER_TEST);
        let (mut discovery, mut worker) = diagnostic_fixture();
        worker.bootstrap_names = vec!["resolver-pause.invalid:6881".to_string()];
        let (entered, observed) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        *lock(&RESOLVER_PAUSE) = Some((entered, gate));
        let task = thread::spawn(move || worker.run());
        observed
            .recv_timeout(Duration::from_secs(2))
            .expect("resolver on worker");
        discovery.withdraw();
        discovery.allow();
        release.send(()).expect("resolver still blocked");
        assert!(task.join().expect("worker did not panic"));
        assert!(lock(&discovery.backend).is_none());
        assert_eq!(
            lock(&discovery.results)
                .as_ref()
                .and_then(|snapshot| snapshot.error),
            Some("DISCOVERY_START_REVOKED")
        );
    }

    // Mechanism-only lifecycle fixtures; real management policy coverage remains unchanged.
    fn failed_worker_node() -> Result<(tokio::runtime::Runtime, Vec<Node>, NodeId)> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?;
        let (a, b) = (Identity::generate()?, Identity::generate()?);
        let seed = b.id();
        let mut nodes = crate::connectivity::discovery_tests::pair(a, b)?;
        nodes[0].enable_discovery(failure_config(seed), runtime.handle())?;
        let discovery = nodes[0].discovery.as_ref().expect("worker");
        let cleanup = DiscoveryCleanup {
            completion: Arc::clone(&discovery.completion),
            results: None,
            reported: None,
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        while !cleanup.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(cleanup.is_finished());
        Ok((runtime, nodes, seed))
    }

    fn failure_config(seed: NodeId) -> Config {
        Config {
            secret: PathBuf::from("unused"),
            seeds: vec![seed],
            bootstrap: Vec::new(),
            bootstrap_names: vec!["resolver-failure.invalid:6881".to_string()],
            options: Default::default(),
            source_socket: None,
            announce: false,
        }
    }

    #[test]
    fn finished_panic_with_busy_waiter_keeps_cleanup_until_sealed() -> Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?;
        let task = runtime.spawn(async { panic!("worker panic") });
        let completion = Completion::new(Arc::new(Outcome::default()), task);
        let results = Arc::new(Mutex::new(Some(Snapshot {
            generation: 1,
            sequence: 1,
            error: Some("DISCOVERY_LOOKUP_FAILED"),
            ..Snapshot::default()
        })));
        let cleanup = DiscoveryCleanup {
            completion: Arc::clone(&completion),
            results: Some(results),
            reported: None,
        };
        runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(2), async {
                while !cleanup.is_finished() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("worker finished");
        });
        assert_eq!(completion.outcome.get(), Outcome::UNKNOWN);
        let (a, b) = (Identity::generate()?, Identity::generate()?);
        let mut nodes = crate::connectivity::discovery_tests::pair(a, b)?;
        nodes[0].discovery_cleanup = Some(cleanup.clone());

        // A waiter takes the lock after the finished observation and before sealing.
        let guard = completion.worker.try_lock().expect("worker lock");
        assert!(!cleanup.seal());
        nodes[0].reap_discovery();
        assert!(Arc::ptr_eq(
            &nodes[0]
                .discovery_cleanup
                .as_ref()
                .expect("retained")
                .completion,
            &completion
        ));
        assert_eq!(completion.outcome.get(), Outcome::UNKNOWN);
        assert!(
            !nodes[0]
                .stats
                .drop_reasons
                .contains_key("DISCOVERY_CLEANUP_PENDING")
        );
        assert_eq!(
            nodes[0].stats.drop_reasons.get("DISCOVERY_LOOKUP_FAILED"),
            Some(&1)
        );
        drop(guard);

        nodes[0].reap_discovery();
        nodes[0].reap_discovery();
        assert!(nodes[0].discovery_cleanup.is_none());
        assert_eq!(completion.outcome.get(), Outcome::PANIC);
        assert_eq!(
            nodes[0]
                .stats
                .drop_reasons
                .get("DISCOVERY_WORKER_JOIN_FAILED"),
            Some(&1)
        );
        assert_eq!(
            nodes[0].stats.drop_reasons.get("DISCOVERY_LOOKUP_FAILED"),
            Some(&1)
        );
        Ok(())
    }

    #[test]
    fn finished_failure_stop_reports_once_without_poll() -> Result<()> {
        let (runtime, mut nodes, _) = failed_worker_node()?;
        let cleanup = nodes[0].stop_discovery();
        assert_eq!(
            nodes[0].stats.drop_reasons.get("DHT_BOOTSTRAP_UNRESOLVED"),
            Some(&1)
        );
        runtime.block_on(cleanup.wait())?;
        nodes[0].reap_discovery();
        nodes[0].stop_discovery();
        assert_eq!(
            nodes[0].stats.drop_reasons.get("DHT_BOOTSTRAP_UNRESOLVED"),
            Some(&1)
        );
        Ok(())
    }

    #[test]
    fn finished_failure_enable_reaps_and_restarts_without_poll() -> Result<()> {
        let (runtime, mut nodes, seed) = failed_worker_node()?;
        let previous = Arc::clone(&nodes[0].discovery.as_ref().expect("worker").completion);
        nodes[0].enable_discovery(failure_config(seed), runtime.handle())?;
        assert!(!Arc::ptr_eq(
            &previous,
            &nodes[0].discovery.as_ref().expect("new worker").completion
        ));
        assert_eq!(
            nodes[0].stats.drop_reasons.get("DHT_BOOTSTRAP_UNRESOLVED"),
            Some(&1)
        );
        let cleanup = nodes[0].stop_discovery();
        runtime.block_on(cleanup.wait())?;
        Ok(())
    }

    #[test]
    fn finished_failure_busy_results_survive_stop_until_reap() -> Result<()> {
        let (runtime, mut nodes, _) = failed_worker_node()?;
        let results = Arc::clone(&nodes[0].discovery.as_ref().expect("worker").results);
        let guard = lock(&results);
        let cleanup = nodes[0].stop_discovery();
        assert!(
            !nodes[0]
                .stats
                .drop_reasons
                .contains_key("DHT_BOOTSTRAP_UNRESOLVED")
        );
        runtime.block_on(cleanup.wait())?;
        drop(guard);
        nodes[0].reap_discovery();
        nodes[0].reap_discovery();
        assert_eq!(
            nodes[0].stats.drop_reasons.get("DHT_BOOTSTRAP_UNRESOLVED"),
            Some(&1)
        );
        Ok(())
    }

    #[test]
    fn node_reclaims_revoked_resolution_and_can_restart() -> Result<()> {
        let _serial = lock(&RESOLVER_TEST);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?;
        let (a, b) = (Identity::generate()?, Identity::generate()?);
        let seed = b.id();
        let mut nodes = crate::connectivity::discovery_tests::pair(a, b)?;
        let config = || Config {
            secret: PathBuf::from("unused"),
            seeds: vec![seed],
            bootstrap: Vec::new(),
            bootstrap_names: vec!["resolver-pause.invalid:6881".to_string()],
            options: Default::default(),
            source_socket: None,
            announce: false,
        };
        let (entered, observed) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        *lock(&RESOLVER_PAUSE) = Some((entered, gate));
        nodes[0].enable_discovery(config(), runtime.handle())?;
        observed
            .recv_timeout(Duration::from_secs(2))
            .expect("resolver entered");
        let discovery = nodes[0].discovery.as_mut().expect("worker");
        discovery.withdraw();
        discovery.allow();
        release.send(()).expect("resolver blocked");
        let deadline = Instant::now() + Duration::from_secs(2);
        while nodes[0].discovery_enabled() && Instant::now() < deadline {
            nodes[0].discovery_tick(WALL, 0)?;
            thread::sleep(Duration::from_millis(5));
        }
        assert!(!nodes[0].discovery_enabled());
        assert!(
            nodes[0]
                .stats
                .drop_reasons
                .contains_key("DISCOVERY_START_REVOKED")
        );
        let (entered, observed) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        *lock(&RESOLVER_PAUSE) = Some((entered, gate));
        nodes[0].enable_discovery(config(), runtime.handle())?;
        observed
            .recv_timeout(Duration::from_secs(2))
            .expect("second resolver entered");
        assert!(matches!(
            nodes[0].enable_discovery(config(), runtime.handle()),
            Err(Error::Invalid("DISCOVERY_ENABLED"))
        ));
        let cleanup = nodes[0].stop_discovery();
        release.send(()).expect("second resolver blocked");
        runtime.block_on(cleanup.wait())?;
        Ok(())
    }

    #[test]
    fn blocked_resolution_does_not_block_node_or_allow_a_second_worker() -> Result<()> {
        let _serial = lock(&RESOLVER_TEST);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?;
        let (a, b) = (Identity::generate()?, Identity::generate()?);
        let (a_id, seed) = (a.id(), b.id());
        let mut nodes = crate::connectivity::discovery_tests::pair(a, b)?;
        let (a_mesh, b_mesh) = (
            crate::connectivity::discovery_tests::mesh_addr(&nodes[0])?,
            crate::connectivity::discovery_tests::mesh_addr(&nodes[1])?,
        );
        nodes[0].add_peer(seed, vec![SocketAddr::from(b_mesh)])?;
        nodes[1].add_peer(a_id, vec![SocketAddr::from(a_mesh)])?;
        nodes[0].begin_neighbor_at(seed, SocketAddr::from(b_mesh), WALL, 0)?;
        pump(&mut nodes, 0)?;
        assert!(nodes[0].neighbor_epoch(seed).is_some());
        assert!(nodes[1].neighbor_epoch(a_id).is_some());
        session(&mut nodes, 0, 1, 0)?;
        let route = path(&mut nodes, &[0, 1], 0)?;
        let config = || Config {
            secret: PathBuf::from("unused"),
            seeds: vec![seed],
            bootstrap: Vec::new(),
            bootstrap_names: vec!["resolver-pause.invalid:6881".to_string()],
            options: Default::default(),
            source_socket: None,
            announce: false,
        };
        let (entered, observed) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        *lock(&RESOLVER_PAUSE) = Some((entered, gate));
        nodes[0].enable_discovery(config(), runtime.handle())?;
        observed
            .recv_timeout(Duration::from_secs(2))
            .expect("resolver on worker");
        assert!(nodes[0].discovery_local_addr().is_none());
        let backend = Arc::clone(&nodes[0].discovery.as_ref().expect("worker").backend);
        // This is a test-only resolver pause, not a real DNS timeout.
        let packet = ipv4(b"authorized data while resolution is paused");
        nodes[0].send_ip(route, &packet, 8, None, 0)?;
        pump(&mut nodes, 0)?;
        assert_eq!(
            nodes[1].receive_ip().map(|received| received.packet),
            Some(packet)
        );
        let cleanup = nodes[0].stop_discovery();
        let second_cleanup = nodes[0].stop_discovery();
        assert!(Arc::ptr_eq(&cleanup.completion, &second_cleanup.completion));
        assert!(matches!(
            runtime.block_on(second_cleanup.wait_for(Duration::from_millis(20))),
            Err(Error::Invalid("DISCOVERY_CLOSE_TIMEOUT"))
        ));
        assert!(matches!(
            runtime.block_on(cleanup.wait_for(Duration::from_millis(20))),
            Err(Error::Invalid("DISCOVERY_CLOSE_TIMEOUT"))
        ));
        assert!(nodes[0].discovery_cleanup_pending());
        assert!(matches!(
            nodes[0].enable_discovery(config(), runtime.handle()),
            Err(Error::Invalid("DISCOVERY_CLEANUP_PENDING"))
        ));
        release.send(()).expect("resolver still blocked");
        let deadline = Instant::now() + Duration::from_secs(2);
        while !cleanup.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(cleanup.is_finished());
        assert!(lock(&backend).is_none());
        assert!(nodes[0].discovery_local_addr().is_none());
        assert!(nodes[0].neighbor_epoch(seed).is_some());
        assert!(matches!(
            runtime.block_on(cleanup.wait()),
            Err(Error::Invalid("DISCOVERY_CLOSE_TIMEOUT"))
        ));
        assert!(matches!(
            runtime.block_on(second_cleanup.wait()),
            Err(Error::Invalid("DISCOVERY_CLOSE_TIMEOUT"))
        ));
        Ok(())
    }

    pub(super) fn diagnostic_fixture() -> (Discovery, Worker) {
        let (control, receiver) = mpsc::sync_channel(CONTROL_QUEUE);
        let results = Arc::new(Mutex::new(None));
        let backend = Arc::new(Mutex::new(None));
        let allowed = Arc::new(AtomicBool::new(true));
        let stopping = Arc::new(AtomicBool::new(false));
        let generation = Arc::new(AtomicU64::new(1));
        let clock = Arc::new(AtomicU64::new(CLOCK_UNKNOWN));
        let permit_epoch = Arc::new(AtomicU64::new(1));
        let started = Instant::now();
        let stop_requested = Arc::new(AtomicBool::new(false));
        let outcome = Arc::new(Outcome::default());
        #[cfg(feature = "connectivity-mapping")]
        let test_announce = Arc::new(Mutex::new(None));
        let worker = Worker {
            secret: PathBuf::from("unused"),
            network: [0; 32],
            local: Ipv4Addr::LOCALHOST,
            bootstrap: Vec::new(),
            bootstrap_names: Vec::new(),
            options: Default::default(),
            seeds: Vec::new(),
            native: None,
            control: receiver,
            results: Arc::clone(&results),
            backend: Arc::clone(&backend),
            allowed: Arc::clone(&allowed),
            stopping: Arc::clone(&stopping),
            stop_requested: Arc::clone(&stop_requested),
            generation: Arc::clone(&generation),
            clock: Arc::clone(&clock),
            outcome: Arc::clone(&outcome),
            started,
            clean: true,
            sequence: 0,
            cycles: 0,
            rotation_deadline: None,
            pending_announce: None,
            approval: None,
            permit_epoch: Arc::clone(&permit_epoch),
            telemetry: Arc::new(crate::telemetry::Registry::default()),
            #[cfg(feature = "connectivity-mapping")]
            forced: false,
            #[cfg(feature = "connectivity-mapping")]
            test_announce: Arc::clone(&test_announce),
            #[cfg(feature = "connectivity-mapping")]
            test_cycle_id: None,
            #[cfg(feature = "connectivity-mapping")]
            test_cycle_result: None,
            empty_result_barrier: None,
            open_pause: None,
        };
        let discovery = Discovery {
            control,
            results,
            backend,
            allowed,
            member: None,
            stopping,
            stop_requested,
            generation,
            read_only: false,
            #[cfg(feature = "connectivity-mapping")]
            public_endpoint: None,
            #[cfg(feature = "connectivity-mapping")]
            source_socket: None,
            dynamic_seeds: false,
            seeds: Vec::new(),
            admission: Admission::new(),
            #[cfg(feature = "connectivity-mapping")]
            announce: false,
            approved: None,
            queued: false,
            permit_epoch,
            clock,
            started,
            reported: None,
            completion: Arc::new(Completion {
                outcome,
                worker: tokio::sync::Mutex::new(None),
                wait_timeout: AtomicBool::new(false),
                manual: true,
            }),
            #[cfg(feature = "connectivity-mapping")]
            test_announce,
            #[cfg(feature = "connectivity-mapping")]
            test_next_id: 0,
            #[cfg(feature = "connectivity-mapping")]
            test_worker: Arc::new(()),
            #[cfg(feature = "connectivity-mapping")]
            test_pending: None,
            #[cfg(feature = "connectivity-mapping")]
            test_binding: Some(BindingFence::synthetic()),
        };
        (discovery, worker)
    }

    #[cfg(feature = "isolated-kernel-fixture")]
    #[test]
    fn lookup_trace_records_new_retained_discarded_and_error() {
        let before = lookup_trace_clock_ns();
        let other = thread::spawn(lookup_trace_clock_ns).join().unwrap();
        let after = lookup_trace_clock_ns();
        assert!(before <= other && other <= after);

        let (_discovery, mut worker) = diagnostic_fixture();
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1234);
        let mut trace = LookupTrace {
            generation: 1,
            query_sequence: 1,
            started_ns: 100,
            returned_ns: 142,
            elapsed_ns: 42,
            hints: 1,
            error: None,
            discarded: false,
            published_sequence: None,
            retained: false,
        };
        assert!(!worker.lookup_result(1, Ok(vec![address])));
        trace.published_sequence = Some(worker.sequence);
        assert_eq!(
            trace.json(),
            "{\"generation\":1,\"query_sequence\":1,\"started_ns\":100,\"returned_ns\":142,\"elapsed_ns\":42,\"hints\":1,\"error\":null,\"discarded\":false,\"published_sequence\":1,\"retained\":false}"
        );

        lock(&worker.results).as_mut().unwrap().observed = Some((0, false));
        trace.query_sequence = 2;
        trace.hints = 0;
        trace.retained = worker.lookup_result(1, Ok(Vec::new()));
        trace.published_sequence = None;
        assert!(trace.retained);
        assert_eq!(worker.sequence, 2);
        assert_eq!(lock(&worker.results).as_ref().unwrap().sequence, 1);
        assert_eq!(
            trace.json(),
            "{\"generation\":1,\"query_sequence\":2,\"started_ns\":100,\"returned_ns\":142,\"elapsed_ns\":42,\"hints\":0,\"error\":null,\"discarded\":false,\"published_sequence\":null,\"retained\":true}"
        );

        trace.query_sequence = 3;
        trace.retained = false;
        trace.discarded = true;
        trace.hints = 2;
        assert_eq!(
            trace.json(),
            "{\"generation\":1,\"query_sequence\":3,\"started_ns\":100,\"returned_ns\":142,\"elapsed_ns\":42,\"hints\":2,\"error\":null,\"discarded\":true,\"published_sequence\":null,\"retained\":false}"
        );

        trace.query_sequence = 4;
        trace.discarded = false;
        trace.hints = 0;
        trace.error = Some("DISCOVERY_BUSY");
        assert!(!worker.lookup_result(1, Err("DISCOVERY_BUSY")));
        trace.published_sequence = Some(worker.sequence);
        assert_eq!(
            trace.json(),
            "{\"generation\":1,\"query_sequence\":4,\"started_ns\":100,\"returned_ns\":142,\"elapsed_ns\":42,\"hints\":0,\"error\":\"DISCOVERY_BUSY\",\"discarded\":false,\"published_sequence\":3,\"retained\":false}"
        );
    }

    #[test]
    fn fatal_status_is_not_empty_lookup_and_worker_closes_its_backend() {
        let (_discovery, mut worker) = diagnostic_fixture();
        let backend = Arc::new(DhtBackend::test_fatal_backend());
        assert!(matches!(
            backend.lookup([0; 20]),
            Err(Error::Invalid("DHT_NATIVE_IO_FAILED"))
        ));
        *lock(&worker.backend) = Some(backend);
        assert!(worker.backend_fatal());
        assert!(worker.close());
        assert!(lock(&worker.backend).is_none());
        assert!(!worker.backend_fatal());
    }

    #[test]
    fn exhausted_discovery_prefix_preserves_global_credit_for_another_prefix() {
        let mut admission = Admission::new();
        let mut batch = Snapshot {
            sequence: 1,
            generation: 1,
            ..Snapshot::default()
        };
        for i in 1..=u8::try_from(PREFIX_LIMIT).unwrap() {
            let seed = [i; 32];
            let address = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, i), 4000);
            batch.hints = vec![address];
            assert_eq!(admission.poll(&batch, &[seed], 1, 0), vec![(seed, address)]);
        }
        let seed = [99; 32];
        batch.hints = vec!["192.0.2.99:4000".parse().unwrap()];
        for _ in 0..ATTEMPTS_BURST {
            assert!(admission.poll(&batch, &[seed], 1, 1).is_empty());
        }
        assert_eq!(admission.attempts.len(), PREFIX_LIMIT as usize);
        assert_eq!(admission.prefixes[&[192, 0, 2]].last, 0);

        let other = "192.0.3.1:4000".parse().unwrap();
        batch.hints.push(other);
        assert_eq!(admission.poll(&batch, &[seed], 1, 1), vec![(seed, other)]);
    }

    #[test]
    fn exhausted_global_discovery_budget_does_not_charge_or_create_prefixes() {
        let mut admission = Admission::new();
        assert!(admission.budget.take(ATTEMPTS_BURST as usize, 0));
        let existing: SocketAddrV4 = "192.0.2.1:4000".parse().unwrap();
        let other = "192.0.3.1:4000".parse().unwrap();
        let prefix = prefix_of(existing);
        admission.prefixes.insert(prefix, Prefix::new(0));
        let batch = Snapshot {
            sequence: 1,
            generation: 1,
            hints: vec![existing, other],
            ..Snapshot::default()
        };
        assert!(admission.poll(&batch, &[[7; 32]], 1, 1).is_empty());
        assert!(admission.attempts.is_empty());
        assert_eq!(admission.prefixes.len(), 1);
        let entry = &admission.prefixes[&prefix];
        assert_eq!(entry.last, 0);
        assert_eq!(entry.bucket.last, 0);
        assert!(entry.bucket.has_credit(PREFIX_LIMIT as usize, 1));
    }

    #[test]
    fn discovery_pair_backoff_is_bounded_and_generation_fenced() {
        let peer = [7u8; 32];
        let address: SocketAddrV4 = "127.0.0.9:4000".parse().unwrap();
        let other: SocketAddrV4 = "127.0.1.9:4001".parse().unwrap();
        let batch = Snapshot {
            sequence: 1,
            generation: 1,
            hints: vec![address],
            ..Snapshot::default()
        };
        let mut admission = Admission::new();
        assert_eq!(admission.poll(&batch, &[peer], 1, 0), vec![(peer, address)]);
        let old = [1u8; 16];
        let id = [2u8; 16];
        admission.started(peer, address, id, 1);
        admission.finished(peer, address, old, 1, true, 10_000);
        admission.finished(peer, address, id, 2, true, 10_000);
        admission.finished(peer, other, id, 1, true, 10_000);
        assert!(admission.attempts[&(peer, address)].failure.is_none());
        admission.finished(peer, address, id, 1, true, 10_000);
        assert!(admission.poll(&batch, &[peer], 1, 10_001).is_empty());
        assert_eq!(admission.attempts[&(peer, address)].count, 1);
        // The same trusted peer may still use another tuple during this pair's backoff.
        let alternate = Snapshot {
            hints: vec![other],
            ..batch.clone()
        };
        assert_eq!(
            admission.poll(&alternate, &[peer], 1, 11_000),
            vec![(peer, other)]
        );
        assert_eq!(
            admission.poll(&batch, &[peer], 1, 15_000),
            vec![(peer, address)]
        );
        admission.started(peer, address, old, 1);
        admission.started(peer, address, id, 1);
        admission.finished(peer, address, old, 1, true, 15_001);
        assert_eq!(admission.attempts[&(peer, address)].inflight, Some((id, 1)));
        assert!(admission.attempts[&(peer, address)].failure.is_none());
        admission.finished(peer, address, id, 1, false, 15_001);
        assert!(admission.attempts[&(peer, address)].inflight.is_none());
        assert!(admission.attempts[&(peer, address)].failure.is_none());
        assert_eq!(
            admission.poll(&batch, &[peer], 1, 17_000),
            vec![(peer, address)]
        );
        admission.started(peer, address, id, 1);
        assert!(!admission.exhausted(&batch, &[peer]));
        let stale_generation = Snapshot {
            generation: 2,
            ..batch.clone()
        };
        assert!(admission.exhausted(&stale_generation, &[peer]));
        assert!(admission.poll(&batch, &[peer], 1, 19_000).is_empty());
        admission.finished(peer, address, id, 1, true, 19_000);
        assert!(admission.exhausted(&batch, &[peer]));
        assert_eq!(admission.attempts[&(peer, address)].count, 3);
        assert!(admission.poll(&batch, &[peer], 1, HINT_TTL_MS).is_empty());

        // No insertion on a feedback callback, even after the table reaches capacity.
        for index in 0..MAX_CONTAINER - admission.attempts.len() {
            let endpoint = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, index as u8 + 1), 1);
            admission
                .attempts
                .insert((peer, endpoint), Attempt::default());
        }
        let length = admission.attempts.len();
        admission.finished(peer, "127.0.2.1:2".parse().unwrap(), id, 1, true, 20_000);
        assert_eq!(length, MAX_CONTAINER);
        assert_eq!(admission.attempts.len(), length);
        // A policy generation change invalidates both old feedback and old cooldown.
        let mut next = Admission::new();
        assert_eq!(next.poll(&batch, &[peer], 1, 0), vec![(peer, address)]);
        next.started(peer, address, old, 1);
        next.finished(peer, address, old, 2, true, 10_000);
        assert!(next.attempts[&(peer, address)].failure.is_none());
        next.finished(peer, address, old, 1, true, 10_000);
        let fresh = Snapshot {
            sequence: 2,
            generation: 2,
            ..batch.clone()
        };
        assert_eq!(next.poll(&fresh, &[peer], 2, 10_001), vec![(peer, address)]);
        assert_eq!(next.attempts[&(peer, address)].count, 2);
    }

    #[test]
    fn discovery_started_silent_neighbor_timeout_updates_only_its_pair() -> Result<()> {
        let (a, b) = (Identity::generate()?, Identity::generate()?);
        let seed = b.id();
        let mut nodes = crate::connectivity::discovery_tests::pair(a, b)?;
        let silent = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let SocketAddr::V4(address) = silent.local_addr()? else {
            unreachable!()
        };
        let (mut discovery, _worker) = diagnostic_fixture();
        discovery.seeds = vec![seed];
        let batch = Snapshot {
            sequence: 1,
            generation: 1,
            hints: vec![address],
            ..Snapshot::default()
        };
        *lock(&discovery.results) = Some(batch.clone());
        nodes[0].discovery = Some(discovery);
        nodes[0].discovery_tick(WALL, 0)?;
        let (&id, handshake) = nodes[0]
            .handshakes
            .iter()
            .next()
            .expect("started NeighborAuth");
        assert_eq!(handshake.address, Some(SocketAddr::V4(address)));
        let expiry = handshake.expires;
        assert_eq!(
            nodes[0].discovery.as_ref().unwrap().admission.attempts[&(seed, address)].inflight,
            Some((id, 1))
        );
        // Local refusal to start a second dial is not a timeout or failure feedback.
        assert!(matches!(
            nodes[0].begin_discovered_neighbor(seed, address.into(), WALL, 0),
            Err(Error::Invalid("HOP_HANDSHAKE_BUSY"))
        ));
        assert!(
            nodes[0].discovery.as_ref().unwrap().admission.attempts[&(seed, address)]
                .failure
                .is_none()
        );
        nodes[0].maintain(WALL + expiry / 1000, expiry)?;
        let entry = &nodes[0].discovery.as_ref().unwrap().admission.attempts[&(seed, address)];
        assert_eq!(
            entry.failure,
            Some((1, expiry.saturating_add(FAILURE_BACKOFF_MS)))
        );
        assert!(entry.inflight.is_none());
        assert!(nodes[0].neighbor_epoch(seed).is_none());
        assert!(nodes[0].sessions.is_empty() && nodes[0].hop_keys.is_empty());
        assert!(!nodes[0].routes.contains_key(&seed));
        let admission = &mut nodes[0].discovery.as_mut().unwrap().admission;
        assert!(admission.poll(&batch, &[seed], 1, expiry + 1).is_empty());
        assert_eq!(admission.attempts[&(seed, address)].count, 1);
        // Stopping discovery discards its bounded table; late callbacks do not recreate it.
        drop(nodes[0].discovery.take());
        nodes[0].discovery_neighbor_finished(seed, address.into(), id, true, expiry + 1);
        assert!(nodes[0].discovery.is_none());
        Ok(())
    }

    #[test]
    fn silent_discovery_dial_does_not_spend_busy_attempts_and_cancellation_unblocks() -> Result<()>
    {
        let (a, b) = (Identity::generate()?, Identity::generate()?);
        let peer = b.id();
        let mut nodes = crate::connectivity::discovery_tests::pair(a, b)?;
        let silent = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let other = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let SocketAddr::V4(address) = silent.local_addr()? else {
            unreachable!()
        };
        let SocketAddr::V4(alternate) = other.local_addr()? else {
            unreachable!()
        };
        let (mut discovery, _worker) = diagnostic_fixture();
        assert!(discovery.take(0).is_none());
        discovery.seeds = vec![peer];
        *lock(&discovery.results) = Some(Snapshot {
            sequence: 1,
            generation: 1,
            hints: vec![address, alternate],
            ..Snapshot::default()
        });
        nodes[0].discovery = Some(discovery);
        nodes[0].poll(WALL, 0)?;
        let (&first_id, handshake) = nodes[0]
            .handshakes
            .iter()
            .next()
            .expect("first started dial");
        assert_eq!(handshake.address, Some(address.into()));
        assert_eq!(handshake.expires, 10_000);
        for now in [2_000, 4_000] {
            nodes[0].poll(WALL + now / 1000, now)?;
            assert_eq!(nodes[0].handshakes.len(), 1);
            assert!(nodes[0].handshakes.contains_key(&first_id));
            let admission = &nodes[0].discovery.as_ref().unwrap().admission;
            assert_eq!(admission.attempts[&(peer, address)].count, 1);
            assert!(!admission.attempts.contains_key(&(peer, alternate)));
        }
        // Keep the original snapshot sequence and TTL while isolating the backed-off pair.
        let discovery = nodes[0].discovery.as_ref().unwrap();
        lock(&discovery.results).as_mut().unwrap().hints = vec![address];
        nodes[0].poll(WALL + 10, 10_000)?;
        assert!(nodes[0].handshakes.is_empty());
        let entry = &nodes[0].discovery.as_ref().unwrap().admission.attempts[&(peer, address)];
        assert_eq!(entry.count, 1);
        assert_eq!(entry.failure, Some((1, 10_000 + FAILURE_BACKOFF_MS)));
        nodes[0].poll(WALL + 14, 14_999)?;
        assert!(nodes[0].handshakes.is_empty());
        assert_eq!(
            nodes[0].discovery.as_ref().unwrap().admission.attempts[&(peer, address)].count,
            1
        );
        let retry_at = 10_000 + FAILURE_BACKOFF_MS;
        nodes[0].poll(WALL + retry_at / 1000, retry_at)?;
        let (&second_id, _) = nodes[0]
            .handshakes
            .iter()
            .next()
            .expect("second started dial");
        assert_ne!(first_id, second_id);
        assert_eq!(
            nodes[0].discovery.as_ref().unwrap().admission.attempts[&(peer, address)].count,
            2
        );
        // A locally cancelled half-open is reconciled without a failure and a third dial can start.
        nodes[0].handshakes.remove(&second_id);
        let after_cancel = retry_at + 2_000;
        nodes[0].poll(WALL + after_cancel / 1000, after_cancel)?;
        let (&third_id, _) = nodes[0]
            .handshakes
            .iter()
            .next()
            .expect("dial after cancellation");
        assert_ne!(second_id, third_id);
        let entry = &nodes[0].discovery.as_ref().unwrap().admission.attempts[&(peer, address)];
        assert_eq!(entry.count, 3);
        assert_eq!(entry.inflight, Some((third_id, 1)));
        assert!(entry.failure.is_none());
        Ok(())
    }

    #[test]
    fn unrelated_neighbor_handshake_blocks_peer_selection_without_spending_credit() -> Result<()> {
        let (a, b) = (Identity::generate()?, Identity::generate()?);
        let peer = b.id();
        let mut nodes = crate::connectivity::discovery_tests::pair(a, b)?;
        let silent = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let SocketAddr::V4(address) = silent.local_addr()? else {
            unreachable!()
        };
        let id = nodes[0].begin_discovered_neighbor(peer, address.into(), WALL, 0)?;
        let (mut discovery, _worker) = diagnostic_fixture();
        discovery.seeds = vec![peer];
        *lock(&discovery.results) = Some(Snapshot {
            sequence: 1,
            generation: 1,
            hints: vec![address],
            ..Snapshot::default()
        });
        nodes[0].discovery = Some(discovery);
        nodes[0].poll(WALL + 2, 2_000)?;
        assert!(
            nodes[0]
                .discovery
                .as_ref()
                .unwrap()
                .admission
                .attempts
                .is_empty()
        );
        nodes[0].handshakes.remove(&id);
        nodes[0].poll(WALL + 4, 4_000)?;
        let admission = &nodes[0].discovery.as_ref().unwrap().admission;
        assert_eq!(admission.attempts[&(peer, address)].count, 1);
        assert!(admission.attempts[&(peer, address)].inflight.is_some());
        assert!(admission.attempts[&(peer, address)].failure.is_none());
        Ok(())
    }

    #[test]
    fn discovered_neighbor_ready_clears_its_exact_inflight_association() -> Result<()> {
        let (a, b) = (Identity::generate()?, Identity::generate()?);
        let (a_id, b_id) = (a.id(), b.id());
        let mut nodes = crate::connectivity::discovery_tests::pair(a, b)?;
        let a_addr = nodes[0].addresses()?[0];
        let SocketAddr::V4(b_addr) = nodes[1].addresses()?[0] else {
            unreachable!()
        };
        nodes[1].add_peer(a_id, vec![a_addr])?;
        let (mut discovery, _worker) = diagnostic_fixture();
        discovery.seeds = vec![b_id];
        *lock(&discovery.results) = Some(Snapshot {
            sequence: 1,
            generation: 1,
            hints: vec![b_addr],
            ..Snapshot::default()
        });
        nodes[0].discovery = Some(discovery);
        nodes[0].discovery_tick(WALL, 0)?;
        assert!(
            nodes[0].discovery.as_ref().unwrap().admission.attempts[&(b_id, b_addr)]
                .inflight
                .is_some()
        );
        for _ in 0..30 {
            pump(&mut nodes, 0)?;
            if nodes[0].neighbor_epoch(b_id).is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert!(nodes[0].neighbor_epoch(b_id).is_some());
        let entry = &nodes[0].discovery.as_ref().unwrap().admission.attempts[&(b_id, b_addr)];
        assert!(entry.inflight.is_none() && entry.failure.is_none());
        let stats = nodes[0].statistics_snapshot(WALL, 0);
        assert_eq!(
            stats.counters[crate::telemetry::Counter::DiscoveryCandidatesAuthenticated as usize],
            1
        );
        assert_eq!(
            stats.counters[crate::telemetry::Counter::CandidateToPathSuccess as usize],
            0
        );
        session(&mut nodes, 0, 1, 0)?;
        let route = path(&mut nodes, &[0, 1], 0)?;
        assert_eq!(
            nodes[0].statistics_snapshot(WALL, 0).counters
                [crate::telemetry::Counter::CandidateToPathSuccess as usize],
            1
        );
        let transport = nodes[0].path_transport(route, false, 0)?;
        let peer = transport.next_hop;
        let endpoint = (transport.socket, transport.remote_addr);
        let epoch = transport.hop_epoch;
        assert!(nodes[0].discovery_path_proven(peer, endpoint, epoch, true, 0));
        assert!(!nodes[0].discovery_path_proven(
            peer,
            (
                endpoint.0,
                SocketAddr::from(([127, 0, 0, 2], b_addr.port()))
            ),
            epoch,
            true,
            0
        ));
        assert!(!nodes[0].discovery_path_proven(
            peer,
            (endpoint.0 + 1, endpoint.1),
            epoch,
            true,
            0
        ));
        assert!(!nodes[0].discovery_path_proven(peer, endpoint, [0; 16], true, 0));
        assert!(!nodes[0].discovery_path_proven(peer, endpoint, epoch, false, 0));
        assert!(!nodes[0].discovery_path_proven(peer, endpoint, epoch, true, 60_000));
        nodes[0]
            .discovery
            .as_ref()
            .unwrap()
            .generation
            .fetch_add(1, Ordering::AcqRel);
        assert!(!nodes[0].discovery_path_proven(peer, endpoint, epoch, true, 0));
        nodes[0].mark_down(b_id, WALL, 1);
        assert!(
            nodes[0].discovery.as_ref().unwrap().admission.attempts[&(b_id, b_addr)]
                .authenticated
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn path_ready_requires_the_actual_discovery_udp_arrival() -> Result<()> {
        use crate::telemetry::Counter;
        use bee_core::control::Payload;

        // The real signed READY is produced by the peer; the ingress tuple/carrier is varied at
        // the private dispatch seam to model independently validated alternate transports.
        for case in 0..4 {
            let (a, b) = (Identity::generate()?, Identity::generate()?);
            let (a_id, b_id) = (a.id(), b.id());
            let mut trust = Trust::new(network_id(&a.public()));
            trust.add(a.public(), true, true);
            trust.add(b.public(), true, true);
            let mut nodes = vec![
                Node::bind(
                    a,
                    trust.clone(),
                    &[
                        SocketAddr::from(([127, 0, 0, 1], 0)),
                        SocketAddr::from(([0u16, 0, 0, 0, 0, 0, 0, 1], 0)),
                    ],
                )?,
                Node::bind(b, trust, &[SocketAddr::from(([127, 0, 0, 1], 0))])?,
            ];
            let a_addr = nodes[0].addresses()?[0];
            let SocketAddr::V4(b_addr) = nodes[1].addresses()?[0] else {
                unreachable!()
            };
            nodes[1].add_peer(a_id, vec![a_addr])?;
            let (mut discovery, _worker) = diagnostic_fixture();
            discovery.seeds = vec![b_id];
            *lock(&discovery.results) = Some(Snapshot {
                sequence: 1,
                generation: 1,
                hints: vec![b_addr],
                ..Snapshot::default()
            });
            nodes[0].discovery = Some(discovery);
            nodes[0].discovery_tick(WALL, 0)?;
            pump(&mut nodes, 0)?;
            assert!(nodes[0].neighbor_epoch(b_id).is_some());
            session(&mut nodes, 0, 1, 0)?;

            let alternate4 = SocketAddr::from(([127, 0, 0, 2], b_addr.port()));
            let alternate6 = SocketAddr::from(([0u16, 0, 0, 0, 0, 0, 0, 1], b_addr.port()));
            let neighbor = nodes[0].neighbors.get_mut(&b_id).unwrap();
            neighbor.endpoints.insert(alternate4, 60_000);
            neighbor.validated.insert((0, alternate4), 60_000);
            neighbor.endpoints.insert(alternate6, 60_000);
            neighbor.validated.insert((1, alternate6), 60_000);

            let path = nodes[0].install(vec![a_id, b_id], 60, WALL, 0)?;
            let mut buffer = [0u8; 65536];
            let mut ready = None;
            // Drive the real Request/Grant/Commit exchange without letting source poll consume READY.
            for _ in 0..16 {
                nodes[1].poll(WALL, 0)?;
                for _ in 0..128 {
                    match nodes[0].sockets[0].recv_from(&mut buffer) {
                        Ok((size, address)) => {
                            let bytes = &buffer[..size];
                            if let Ok(frame) =
                                bee_wire::envelope::SignedFrame::decode(bytes, crate::UDP_MAX)
                                && matches!(Payload::decode(frame.header.message_type, frame.payload),
                                    Ok(Payload::Ready { path: id, .. }) if id == path)
                            {
                                assert_eq!(address, SocketAddr::V4(b_addr));
                                ready = Some(bytes.to_vec());
                                break;
                            }
                            let require_hop_auth = !nodes[0].trusted_sockets.contains(&0);
                            if let Err(error) = nodes[0].datagram_at_from(
                                0,
                                address,
                                &mut buffer[..size],
                                WALL,
                                0,
                                (require_hop_auth, Some(crate::TransportKind::Udp4)),
                            ) {
                                nodes[0].record_drop(error);
                            }
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(error) => return Err(error.into()),
                    }
                }
                if ready.is_some() {
                    break;
                }
            }
            let mut ready = ready.expect("peer must send Path READY");
            let (socket, address, transport) = match case {
                0 => (0, SocketAddr::V4(b_addr), crate::TransportKind::Udp4),
                1 => (0, alternate4, crate::TransportKind::Udp4),
                2 => (1, alternate6, crate::TransportKind::Udp6),
                _ => (0, SocketAddr::V4(b_addr), crate::TransportKind::Tcp4),
            };
            if case == 3 {
                // Model an already authenticated alternate TCP seat. Merely labeling the
                // dispatch as TCP must not borrow the proof of the same logical UDP tuple.
                assert!(
                    nodes[0]
                        .datagram_at_from(
                            socket,
                            address,
                            &mut ready,
                            WALL,
                            0,
                            (true, Some(transport))
                        )
                        .is_err()
                );
                let (left, _right) = crate::stream::lab_pair(0)?;
                let mut edge = crate::tcp::Edge::new(b_id, crate::tcp::Carrier::Lab(left));
                edge.until = 60_000;
                edge.ready = true;
                nodes[0].tcp.insert((socket, address), edge);
            }
            let duplicate = ready.clone();
            nodes[0].datagram_at_from(
                socket,
                address,
                &mut ready,
                WALL,
                0,
                (true, Some(transport)),
            )?;
            assert!(nodes[0].is_active(path, 0));
            if case != 3 {
                assert_eq!(
                    nodes[0].path_transport(path, false, 0)?.remote_addr,
                    SocketAddr::V4(b_addr)
                );
            }
            assert_eq!(
                nodes[0].statistics_snapshot(WALL, 0).counters
                    [Counter::CandidateToPathSuccess as usize],
                u64::from(case == 0)
            );
            let mut duplicate = duplicate;
            let _ = nodes[0].datagram_at_from(
                socket,
                address,
                &mut duplicate,
                WALL,
                0,
                (true, Some(transport)),
            );
            assert_eq!(
                nodes[0].statistics_snapshot(WALL, 0).counters
                    [Counter::CandidateToPathSuccess as usize],
                u64::from(case == 0)
            );
        }
        Ok(())
    }

    #[test]
    fn ready_attribution_requires_the_exact_live_pair_generation_and_arrival() -> Result<()> {
        use crate::telemetry::Counter;
        let (a, b) = (Identity::generate()?, Identity::generate()?);
        let peer = b.id();
        let mut nodes = crate::connectivity::discovery_tests::pair(a, b)?;
        let address: SocketAddrV4 = "127.0.0.9:4000".parse().unwrap();
        let endpoint = (0, SocketAddr::V4(address));
        let id = [7; 16];
        let epoch = [8; 16];
        for case in 0..8 {
            let (mut discovery, _worker) = diagnostic_fixture();
            let batch = Snapshot {
                sequence: 1,
                generation: 1,
                hints: vec![address],
                ..Snapshot::default()
            };
            assert_eq!(
                discovery.admission.poll(&batch, &[peer], 1, 0),
                vec![(peer, address)]
            );
            discovery.admission.started(peer, address, id, 1);
            discovery
                .admission
                .attempts
                .get_mut(&(peer, address))
                .unwrap()
                .inflight_socket = Some(0);
            if case == 5 {
                discovery.generation.fetch_add(1, Ordering::AcqRel);
            }
            if case == 6 {
                discovery.withdraw();
            }
            nodes[0].discovery = Some(discovery);
            let actual_peer = if case == 1 { [99; 32] } else { peer };
            let target = if case == 2 {
                (endpoint.0, SocketAddr::from(([127, 0, 0, 8], 4000)))
            } else if case == 3 {
                (1, endpoint.1)
            } else {
                endpoint
            };
            let arrival = if case == 4 { None } else { Some(endpoint) };
            nodes[0].discovery_neighbor_ready(
                actual_peer,
                target,
                if case == 0 { [6; 16] } else { id },
                epoch,
                (arrival, case != 7),
                0,
            );
            assert_eq!(
                nodes[0].statistics_snapshot(WALL, 0).counters
                    [Counter::DiscoveryCandidatesAuthenticated as usize],
                0
            );
            drop(nodes[0].discovery.take());
        }
        let (mut discovery, _worker) = diagnostic_fixture();
        let batch = Snapshot {
            sequence: 1,
            generation: 1,
            hints: vec![address],
            ..Snapshot::default()
        };
        discovery.admission.poll(&batch, &[peer], 1, 0);
        discovery.admission.started(peer, address, id, 1);
        discovery
            .admission
            .attempts
            .get_mut(&(peer, address))
            .unwrap()
            .inflight_socket = Some(0);
        nodes[0].discovery = Some(discovery);
        nodes[0].discovery_neighbor_ready(peer, endpoint, id, epoch, (Some(endpoint), true), 0);
        nodes[0].discovery_neighbor_ready(peer, endpoint, id, epoch, (Some(endpoint), true), 0);
        assert_eq!(
            nodes[0].statistics_snapshot(WALL, 0).counters
                [Counter::DiscoveryCandidatesAuthenticated as usize],
            1
        );
        Ok(())
    }

    #[test]
    fn non_discovery_and_cancelled_dials_do_not_report_remote_failure() -> Result<()> {
        let (a, b) = (Identity::generate()?, Identity::generate()?);
        let peer = b.id();
        let mut nodes = crate::connectivity::discovery_tests::pair(a, b)?;
        let silent = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let SocketAddr::V4(address) = silent.local_addr()? else {
            unreachable!()
        };
        let (mut discovery, _worker) = diagnostic_fixture();
        let batch = Snapshot {
            sequence: 1,
            generation: 1,
            hints: vec![address],
            ..Snapshot::default()
        };
        assert_eq!(
            discovery.admission.poll(&batch, &[peer], 1, 0),
            vec![(peer, address)]
        );
        nodes[0].discovery = Some(discovery);
        // Same tuple, but this dial did not come from the discovery worker's dispatch.
        let id = nodes[0].begin_discovered_neighbor(peer, address.into(), WALL, 0)?;
        let expiry = nodes[0].handshakes[&id].expires;
        nodes[0].maintain(WALL + expiry / 1000, expiry)?;
        assert!(
            nodes[0].discovery.as_ref().unwrap().admission.attempts[&(peer, address)]
                .failure
                .is_none()
        );
        // An associated attempt explicitly removed before its deadline cannot manufacture feedback.
        let id = nodes[0].begin_discovered_neighbor(peer, address.into(), WALL, expiry + 1)?;
        nodes[0]
            .discovery
            .as_mut()
            .unwrap()
            .admission
            .started(peer, address, id, 1);
        let expires = nodes[0].handshakes[&id].expires;
        nodes[0].handshakes.remove(&id);
        nodes[0].maintain(WALL + expires / 1000, expires)?;
        assert!(
            nodes[0].discovery.as_ref().unwrap().admission.attempts[&(peer, address)]
                .failure
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn discovery_feedback_does_not_revoke_healthy_data_path() -> Result<()> {
        let mut nodes = crate::experiment::setup_hop(2, &[(0, 1)], false)?;
        let peer = nodes[1].id();
        session(&mut nodes, 0, 1, 0)?;
        let route = path(&mut nodes, &[0, 1], 0)?;
        let hop = nodes[0].neighbor_epoch(peer);
        let epoch = nodes[0].session_epoch(peer);
        let address: SocketAddrV4 = "127.0.0.9:4000".parse().unwrap();
        let batch = Snapshot {
            sequence: 1,
            generation: 1,
            hints: vec![address],
            ..Snapshot::default()
        };
        let (mut discovery, _worker) = diagnostic_fixture();
        assert_eq!(
            discovery.admission.poll(&batch, &[peer], 1, 0),
            vec![(peer, address)]
        );
        let id = [3u8; 16];
        discovery.admission.started(peer, address, id, 1);
        nodes[0].discovery = Some(discovery);
        nodes[0].discovery_neighbor_finished(peer, address.into(), id, true, 1);
        assert_eq!(nodes[0].neighbor_epoch(peer), hop);
        assert_eq!(nodes[0].session_epoch(peer), epoch);
        assert!(nodes[0].is_active(route, 1));
        let packet = ipv4(b"healthy path survives endpoint feedback");
        nodes[0].send_ip(route, &packet, 8, None, 1)?;
        pump(&mut nodes, 1)?;
        assert!(
            nodes[1]
                .receive_ip()
                .is_some_and(|received| received.packet == packet)
        );
        Ok(())
    }

    #[test]
    fn timeout_metric_distinguishes_responder_and_initiator_half_open() -> Result<()> {
        let (a, b) = (Identity::generate()?, Identity::generate()?);
        let peer = b.id();
        let mut nodes = crate::connectivity::discovery_tests::pair(a, b)?;
        let silent = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let address = silent.local_addr()?;
        let id = nodes[0].begin_discovered_neighbor(peer, address, WALL, 0)?;
        // This is a role-classification unit, not a simulated remote handshake result.
        let handshake = nodes[0].handshakes.get_mut(&id).unwrap();
        handshake.initiator = false;
        let expires = handshake.expires;
        nodes[0].maintain(WALL + expires / 1000, expires)?;
        assert_eq!(
            nodes[0].statistics_snapshot(WALL, expires).counters
                [crate::telemetry::Counter::DialTimeouts as usize],
            0
        );
        let now = expires + 1;
        let id = nodes[0].begin_discovered_neighbor(peer, address, WALL, now)?;
        let expires = nodes[0].handshakes[&id].expires;
        nodes[0].maintain(WALL + expires / 1000, expires)?;
        assert_eq!(
            nodes[0].statistics_snapshot(WALL, expires).counters
                [crate::telemetry::Counter::DialTimeouts as usize],
            1
        );
        Ok(())
    }

    #[test]
    fn manual_fixture_does_not_claim_a_join() {
        let (discovery, worker) = diagnostic_fixture();
        let cleanup = DiscoveryCleanup {
            completion: Arc::clone(&discovery.completion),
            results: None,
            reported: None,
        };
        assert!(!cleanup.is_finished());
        assert!(!cleanup.seal());
        assert!(matches!(
            cleanup.result(),
            Err(Error::Invalid("DISCOVERY_CLEANUP_PENDING"))
        ));
        worker.outcome.set(Outcome::CLEAN);
        assert_eq!(cleanup.completion.outcome.get(), Outcome::CLEAN);
        assert!(matches!(
            cleanup.result(),
            Err(Error::Invalid("DISCOVERY_CLEANUP_PENDING"))
        ));
        assert!(!cleanup.is_finished());
        assert!(
            DiscoveryCleanup {
                completion: Completion::done(),
                results: None,
                reported: None,
            }
            .is_finished()
        );
    }

    #[cfg(feature = "connectivity-mapping")]
    #[test]
    fn tracked_unattempted_and_stale_cycles_release_only_finished_slots() {
        let (mut discovery, mut worker) = diagnostic_fixture();
        let external = "127.0.0.1:4000".parse().expect("address");
        let approval = TestApproval {
            generation: 1,
            epoch: 1,
            external,
        };
        for _ in 0..CONTROL_QUEUE {
            assert!(discovery.control.try_send(Command::Cycle).is_ok());
        }
        let next_id = discovery.test_next_id;
        assert!(matches!(
            discovery.test_tracked_cycle(),
            Err(Error::Invalid("DISCOVERY_QUEUE_FULL"))
        ));
        assert_eq!(discovery.test_next_id, next_id);
        assert_eq!(discovery.test_pending, None);
        for _ in 0..CONTROL_QUEUE {
            assert!(matches!(worker.control.try_recv(), Ok(Command::Cycle)));
        }
        let handle = discovery.test_tracked_cycle().expect("queued");
        assert_eq!(discovery.test_next_id, next_id + 1);
        assert_eq!(discovery.test_pending, Some(handle.id));
        assert!(!discovery.test_cancel_cycle(handle.clone()));
        assert!(matches!(worker.wait(1), Woke::Timeout));
        worker.finish_test_cycle();
        assert_eq!(
            discovery.test_announce_result(handle, approval),
            Some(TestAnnounceOutcome::NotAttempted)
        );

        discovery.approved = Some((1, external, u64::MAX));
        discovery.queued = true;
        let approval = discovery.test_approval().expect("approval");
        let handle = discovery.test_tracked_cycle().expect("queued");
        assert!(matches!(worker.wait(1), Woke::Timeout));
        worker.test_cycle_result = Some((approval, TestAnnounceOutcome::Succeeded));
        worker.finish_test_cycle();
        discovery.permit_epoch.fetch_add(1, Ordering::AcqRel);
        assert_eq!(
            discovery.test_announce_result(handle, approval),
            Some(TestAnnounceOutcome::Stale)
        );
        let next = discovery.test_tracked_cycle().expect("new request");
        assert!(!discovery.test_cancel_cycle(next.clone()));
        assert!(matches!(worker.wait(1), Woke::Timeout));
        worker.finish_test_cycle();
        assert!(discovery.test_cancel_cycle(next));
    }

    #[cfg(feature = "connectivity-mapping")]
    #[test]
    fn stopped_worker_releases_only_its_unconsumed_cycle() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        for outcome in [Outcome::CLEAN, Outcome::DIRTY, Outcome::UNKNOWN] {
            let (mut discovery, worker) = diagnostic_fixture();
            let (mut other, _other_worker) = diagnostic_fixture();
            let (release, blocked) = tokio::sync::oneshot::channel::<()>();
            let task = runtime.spawn(async move {
                let _ = blocked.await;
                true
            });
            discovery.completion = Completion::new(Arc::new(Outcome::default()), task);
            let approval = TestApproval {
                generation: 1,
                epoch: 1,
                external: "127.0.0.1:4000".parse().expect("address"),
            };
            let handle = discovery.test_tracked_cycle().expect("queued");
            let other_handle = other.test_tracked_cycle().expect("queued");
            assert!(
                matches!(worker.control.try_recv(), Ok(Command::TrackedCycle(id)) if id == handle.id)
            );
            assert_eq!(
                discovery.test_announce_result(handle.clone(), approval),
                None
            );
            assert_eq!(discovery.test_pending, Some(handle.id));
            discovery.completion.outcome.set(outcome);
            assert_eq!(
                discovery.test_announce_result(handle.clone(), approval),
                None
            );
            assert_eq!(discovery.test_pending, Some(handle.id));
            assert_eq!(discovery.test_announce_result(other_handle, approval), None);
            assert_eq!(discovery.test_pending, Some(handle.id));
            let slot = Arc::clone(&discovery.test_announce);
            let guard = lock(&slot);
            assert_eq!(
                discovery.test_announce_result(handle.clone(), approval),
                None
            );
            assert_eq!(discovery.test_pending, Some(handle.id));
            drop(guard);
            let completion = Arc::clone(&discovery.completion);
            let guard = completion.worker.try_lock().expect("worker lock");
            assert_eq!(
                discovery.test_announce_result(handle.clone(), approval),
                None
            );
            drop(guard);
            release.send(()).expect("release worker");
            runtime.block_on(async {
                tokio::time::timeout(Duration::from_secs(2), async {
                    loop {
                        if completion
                            .worker
                            .try_lock()
                            .ok()
                            .and_then(|slot| slot.as_ref().map(|task| task.is_finished()))
                            .unwrap_or(false)
                        {
                            break;
                        }
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("worker finished");
            });
            assert_eq!(
                discovery.test_announce_result(handle, approval),
                Some(TestAnnounceOutcome::WorkerStopped)
            );
            assert_eq!(discovery.test_pending, None);
            assert!(discovery.test_tracked_cycle().is_ok());
        }
    }

    #[cfg(feature = "connectivity-mapping")]
    #[test]
    fn unattempted_cycle_is_stale_after_authorization_changes() {
        for change in 0..6 {
            let (mut discovery, worker) = diagnostic_fixture();
            let approval = TestApproval {
                generation: 1,
                epoch: 1,
                external: "127.0.0.1:4000".parse().expect("address"),
            };
            let handle = discovery.test_tracked_cycle().expect("queued");
            let mut result = TestAnnounceResult {
                id: handle.id,
                approval: None,
                outcome: TestAnnounceOutcome::NotAttempted,
            };
            assert_eq!(
                discovery.test_announce_stale_reason(&handle, &result, approval),
                None
            );
            match change {
                0 => {
                    discovery.generation.fetch_add(1, Ordering::AcqRel);
                }
                1 => {
                    discovery.permit_epoch.fetch_add(1, Ordering::AcqRel);
                }
                2 => {
                    discovery.approved = Some((1, approval.external, u64::MAX));
                    discovery.queued = true;
                }
                3 => discovery.queued = true,
                4 => result.approval = Some(approval),
                _ => {
                    discovery.generation.fetch_add(1, Ordering::AcqRel);
                    discovery.permit_epoch.fetch_add(1, Ordering::AcqRel);
                }
            }
            *lock(&worker.test_announce) = Some(result.clone());
            let expected = [
                "generation_changed",
                "epoch_changed",
                "approval_mirror_changed",
                "queue_state_changed",
                "result_has_approval",
                "generation_changed",
            ][change];
            assert_eq!(
                discovery.test_announce_stale_reason(&handle, &result, approval),
                Some(expected)
            );
            assert_eq!(
                discovery.test_announce_result(handle, approval),
                Some(TestAnnounceOutcome::Stale)
            );
            assert_eq!(discovery.test_pending, None);
        }
    }

    #[cfg(feature = "connectivity-mapping")]
    #[test]
    fn synthetic_approval_reports_full_and_disconnected_queue() {
        let (mut discovery, worker) = diagnostic_fixture();
        let external = "127.0.0.1:4000".parse().expect("address");
        for _ in 0..CONTROL_QUEUE {
            assert!(discovery.control.try_send(Command::Cycle).is_ok());
        }
        assert!(matches!(
            discovery.test_approve(external, None, 100),
            Err(Error::Invalid("DISCOVERY_QUEUE_FULL"))
        ));
        assert!(!discovery.queued);
        assert!(discovery.test_approval().is_none());
        drop(worker);
        assert!(matches!(
            discovery.test_approve(external, None, 100),
            Err(Error::Invalid("DISCOVERY_WORKER_GONE"))
        ));
        assert!(!discovery.queued);
        assert!(discovery.test_approval().is_none());
    }

    #[cfg(feature = "connectivity-mapping")]
    #[test]
    fn mapping_replaces_earlier_stun_approval_without_reviving_it() {
        let (mut discovery, _worker) = diagnostic_fixture();
        discovery.clock.store(0, Ordering::Release);
        let local = "192.168.2.5:47818".parse().unwrap();
        let make_candidate = |observed: bool, observed_ms, revision, port| {
            let (source, reader) = tokio::sync::watch::channel(portmapper::BindingState {
                revision: 1,
                valid: true,
            });
            Candidate {
                mapping_generation: 1,
                observed_ms,
                revision,
                socket: 0,
                local,
                external: SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), port),
                deadline: 30_000,
                binding: Some(BindingFence {
                    reader,
                    expected_revision: 1,
                    #[cfg(target_os = "linux")]
                    native: None,
                    _source: observed.then_some(source),
                    socket: None,
                    policy: None,
                }),
            }
        };
        let stun = make_candidate(true, 120, 120, 47818);
        let mapped = make_candidate(false, 625, 1, 50575);
        let mut window = None;
        discovery.approve(120, Some(stun.clone()), &mut window);
        let first = discovery.test_approval().unwrap();
        discovery.approve(625, Some(mapped.clone()), &mut window);
        let next = discovery.test_approval().unwrap();
        assert_eq!(next.external, mapped.external);
        assert_ne!(next.epoch, first.epoch);
        discovery.approve(626, Some(stun), &mut window);
        assert!(discovery.test_approval().is_none());
        assert_eq!(window.unwrap().fact.external, mapped.external);
    }

    #[cfg(feature = "connectivity-mapping")]
    #[test]
    fn tracked_result_checks_binding_without_host_revocation() {
        for close in [false, true] {
            let (mut discovery, worker) = diagnostic_fixture();
            discovery.clock.store(0, Ordering::Release);
            let external = "127.0.0.1:4000".parse().expect("address");
            let (source, reader) = tokio::sync::watch::channel(portmapper::BindingState {
                revision: 7,
                valid: true,
            });
            let candidate = Candidate {
                mapping_generation: 1,
                observed_ms: 0,
                revision: 7,
                socket: 0,
                local: external,
                external,
                deadline: 60_000,
                binding: Some(BindingFence {
                    reader,
                    expected_revision: 7,
                    #[cfg(target_os = "linux")]
                    native: None,
                    _source: None,
                    socket: None,
                    policy: None,
                }),
            };
            discovery.approve(0, Some(candidate), &mut None);
            let approval = discovery.test_approval().expect("approval");
            let handle = discovery.test_tracked_cycle().expect("queued");
            *lock(&worker.test_announce) = Some(TestAnnounceResult {
                id: handle.id,
                approval: Some(approval),
                outcome: TestAnnounceOutcome::Succeeded,
            });
            if close {
                drop(source);
            } else {
                source
                    .send(portmapper::BindingState {
                        revision: 8,
                        valid: true,
                    })
                    .expect("receiver");
            }
            assert_eq!(discovery.test_approval(), Some(approval));
            assert_eq!(
                discovery.test_announce_result(handle, approval),
                Some(TestAnnounceOutcome::Stale)
            );
            assert!(discovery.test_tracked_cycle().is_ok());
        }
    }

    #[cfg(feature = "connectivity-mapping")]
    #[test]
    fn tracked_announcement_rejects_old_epoch() {
        let (mut discovery, worker) = diagnostic_fixture();
        let external = "127.0.0.1:4000".parse().expect("address");
        discovery.approved = Some((1, external, 100));
        discovery.queued = true;
        let approval = discovery.test_approval().expect("approval");
        let id = discovery.test_tracked_cycle().expect("queued");
        *lock(&worker.test_announce) = Some(TestAnnounceResult {
            id: id.id,
            approval: Some(TestApproval {
                epoch: approval.epoch + 1,
                ..approval
            }),
            outcome: TestAnnounceOutcome::Failed("refused".to_string()),
        });
        assert_eq!(
            discovery.test_announce_result(id.clone(), approval),
            Some(TestAnnounceOutcome::Stale)
        );
        discovery.permit_epoch.fetch_add(1, Ordering::AcqRel);
        assert_eq!(discovery.test_announce_result(id, approval), None);
    }

    #[cfg(feature = "connectivity-mapping")]
    #[test]
    fn tracked_success_is_not_a_refusal_or_a_different_cycle() {
        let (mut discovery, worker) = diagnostic_fixture();
        discovery.completion.outcome.set(Outcome::UNKNOWN);
        let external = "127.0.0.1:4000".parse().expect("address");
        discovery.approved = Some((1, external, 100));
        discovery.queued = true;
        let approval = discovery.test_approval().expect("approval");
        let id = discovery.test_tracked_cycle().expect("queued");
        *lock(&worker.test_announce) = Some(TestAnnounceResult {
            id: id.id + 1,
            approval: Some(approval),
            outcome: TestAnnounceOutcome::Succeeded,
        });
        assert_eq!(discovery.test_announce_result(id.clone(), approval), None);
        lock(&worker.test_announce).as_mut().expect("result").id = id.id;
        assert_eq!(
            discovery.test_announce_result(id, approval),
            Some(TestAnnounceOutcome::Succeeded)
        );
    }

    #[cfg(feature = "connectivity-mapping")]
    #[test]
    fn tracked_cycle_handles_belong_to_one_worker() {
        let (mut first, first_worker) = diagnostic_fixture();
        let (mut second, second_worker) = diagnostic_fixture();
        let external = "127.0.0.1:4000".parse().expect("address");
        for discovery in [&mut first, &mut second] {
            discovery.approved = Some((1, external, 100));
            discovery.queued = true;
        }
        let approval = first.test_approval().expect("approval");
        assert_eq!(second.test_approval(), Some(approval));
        let first_handle = first.test_tracked_cycle().expect("queued");
        let second_handle = second.test_tracked_cycle().expect("queued");
        assert_eq!(first_handle.id, second_handle.id);
        for worker in [&first_worker, &second_worker] {
            *lock(&worker.test_announce) = Some(TestAnnounceResult {
                id: first_handle.id,
                approval: Some(approval),
                outcome: TestAnnounceOutcome::Succeeded,
            });
        }
        assert_eq!(
            first.test_announce_result(second_handle.clone(), approval),
            None
        );
        assert_eq!(
            second.test_announce_result(first_handle.clone(), approval),
            None
        );
        assert_eq!(
            first.test_announce_result(first_handle.clone(), approval),
            Some(TestAnnounceOutcome::Succeeded)
        );
        drop(first);
        drop(first_worker);
        assert_eq!(second.test_announce_result(first_handle, approval), None);
        assert_eq!(
            second.test_announce_result(second_handle, approval),
            Some(TestAnnounceOutcome::Succeeded)
        );
    }

    #[test]
    fn lookup_results_preserve_fresh_hints_and_report_errors_without_stale_revival() {
        let (mut discovery, mut worker) = diagnostic_fixture();
        let hint = "127.0.0.9:4000".parse().expect("literal hint");
        worker.lookup_result(1, Ok(vec![hint]));
        assert!(discovery.take(0).is_none());
        worker.lookup_result(1, Ok(Vec::new()));
        let retained = lock(&worker.results).as_ref().expect("published").clone();
        assert_eq!(retained.sequence, 1);
        assert_eq!(retained.hints, vec![hint]);
        assert_eq!(retained.error, None);
        assert_eq!(retained.observed, Some((0, false)));
        // A retained sequence still receives the independent announcement outcome, not a new TTL.
        worker.publish_announce(1, Some("DISCOVERY_ANNOUNCE_FAILED"));
        let announced = lock(&worker.results).as_ref().expect("retained").clone();
        assert_eq!(announced.sequence, retained.sequence);
        assert_eq!(announced.hints, retained.hints);
        assert_eq!(announced.observed, retained.observed);
        assert_eq!(announced.error, None);
        assert_eq!(announced.announce_error, Some("DISCOVERY_ANNOUNCE_FAILED"));
        assert_eq!(
            discovery.take(1),
            Some((Some("DISCOVERY_ANNOUNCE_FAILED"), Vec::new()))
        );
        assert!(discovery.take(2).is_none());
        worker.publish_announce(1, None);
        assert!(discovery.take(HINT_TTL_MS).is_none());
        worker.lookup_result(1, Ok(Vec::new()));
        assert_eq!(
            discovery.take(HINT_TTL_MS),
            Some((Some("DISCOVERY_LOOKUP_EMPTY"), Vec::new()))
        );
        assert!(discovery.take(HINT_TTL_MS).is_none());
        // A valid new result clears the slot error, but an empty result cannot revive it later.
        worker.lookup_result(1, Ok(vec![hint]));
        assert!(discovery.take(HINT_TTL_MS + 1).is_none());
        assert_eq!(
            lock(&worker.results).as_ref().expect("published").error,
            None
        );
        worker.lookup_result(1, Err("DISCOVERY_LOOKUP_CANCELLED"));
        worker.publish_announce(1, Some("DISCOVERY_ANNOUNCE_FAILED"));
        assert_eq!(
            discovery.take(HINT_TTL_MS + 2),
            Some((Some("DISCOVERY_LOOKUP_CANCELLED"), Vec::new()))
        );
        worker.lookup_result(1, Ok(Vec::new()));
        assert_eq!(
            discovery.take(HINT_TTL_MS + 3),
            Some((Some("DISCOVERY_LOOKUP_EMPTY"), Vec::new()))
        );
        worker.publish_at(0, Vec::new(), Some("DISCOVERY_LOOKUP_EMPTY"));
        worker.publish_announce(1, Some("DISCOVERY_ANNOUNCE_FAILED"));
        assert!(discovery.take(HINT_TTL_MS + 4).is_none());
        assert_eq!(
            lock(&worker.results)
                .as_ref()
                .expect("stale")
                .announce_error,
            None
        );
        assert_eq!(
            lock(&worker.results).as_ref().expect("stale").observed,
            None
        );
    }

    #[test]
    fn a_delayed_first_observation_keeps_hints_until_the_node_deadline_without_renewal() {
        let (mut discovery, mut worker) = diagnostic_fixture();
        let hint = "127.0.0.9:4000".parse().expect("literal hint");
        let seed = [3; 32];
        discovery.seeds.push(seed);
        worker.lookup_result(1, Ok(vec![hint]));
        assert_eq!(
            lock(&worker.results).as_ref().expect("unobserved").observed,
            None
        );
        assert_eq!(discovery.take(50_000), Some((None, vec![(seed, hint)])));
        assert!(discovery.take(50_001).is_none());
        // The next lookup completed empty; no worker time is compared with the Node's 50s.
        worker.lookup_result(1, Ok(Vec::new()));
        let retained = lock(&worker.results).as_ref().expect("retained").clone();
        assert_eq!(retained.sequence, 1);
        assert_eq!(retained.hints, vec![hint]);
        assert_eq!(retained.error, None);
        assert_eq!(retained.observed, Some((50_000, false)));
        assert_eq!(worker.sequence, 2, "the next key must still get its turn");
        worker.publish_announce(1, Some("DISCOVERY_ANNOUNCE_FAILED"));
        assert_eq!(
            discovery.take(60_000),
            Some((Some("DISCOVERY_ANNOUNCE_FAILED"), vec![(seed, hint)]))
        );
        assert!(discovery.take(60_001).is_none());
        assert_eq!(discovery.admission.received_at, 50_000);
        assert!(discovery.take(50_000 + HINT_TTL_MS).is_none());
        assert!(discovery.take(50_001 + HINT_TTL_MS).is_none());
        assert_eq!(
            lock(&worker.results).as_ref().expect("expired").observed,
            Some((50_000, true))
        );
        // Even a repeated read with a regressed sample cannot revive an expired batch.
        assert!(discovery.take(49_999 + HINT_TTL_MS).is_none());
        assert_eq!(discovery.admission.received_at, 50_000);
        worker.lookup_result(1, Ok(Vec::new()));
        assert_eq!(
            discovery.take(50_002 + HINT_TTL_MS),
            Some((Some("DISCOVERY_LOOKUP_EMPTY"), Vec::new()))
        );
        assert!(discovery.take(50_003 + HINT_TTL_MS).is_none());
        // A newer batch that has never been observed keeps the original latest-value behavior.
        worker.lookup_result(1, Ok(vec![hint]));
        worker.lookup_result(1, Ok(Vec::new()));
        assert_eq!(
            discovery.take(50_004 + HINT_TTL_MS),
            Some((Some("DISCOVERY_LOOKUP_EMPTY"), Vec::new()))
        );
        assert!(
            lock(&worker.results)
                .as_ref()
                .expect("latest")
                .hints
                .is_empty()
        );
    }

    #[test]
    fn empty_publication_and_first_observation_share_one_linearization_boundary() {
        for node_first in [true, false] {
            let (mut discovery, mut worker) = diagnostic_fixture();
            let hint = "127.0.0.9:4000".parse().expect("literal hint");
            let seed = [3; 32];
            discovery.seeds.push(seed);
            worker.lookup_result(1, Ok(vec![hint]));
            if node_first {
                assert_eq!(discovery.take(50_000), Some((None, vec![(seed, hint)])));
                assert_eq!(
                    lock(&discovery.results)
                        .as_ref()
                        .expect("observed")
                        .observed,
                    Some((50_000, false))
                );
            }
            let before = (discovery.admission.seen, discovery.admission.received_at);
            let barrier = Arc::new(std::sync::Barrier::new(2));
            worker.empty_result_barrier = Some(Arc::clone(&barrier));
            let publish = thread::spawn(move || {
                worker.lookup_result(1, Ok(Vec::new()));
                worker
            });
            // The worker has checked retention and still owns the publication guard.
            barrier.wait();
            let busy = discovery.take(60_000);
            let during = (discovery.admission.seen, discovery.admission.received_at);
            // Release before asserting, so a regression cannot strand the worker at the barrier.
            barrier.wait();
            let worker = publish.join().expect("empty result worker");
            assert!(busy.is_none());
            assert_eq!(during, before, "a busy slot is not a first observation");
            assert_eq!(worker.sequence, 2);
            let snapshot = lock(&discovery.results).as_ref().expect("latest").clone();
            if node_first {
                assert_eq!(snapshot.sequence, 1);
                assert_eq!(snapshot.hints, vec![hint]);
                assert_eq!(snapshot.error, None);
                assert_eq!(snapshot.observed, Some((50_000, false)));
                assert_eq!(discovery.take(60_000), Some((None, vec![(seed, hint)])));
                assert!(discovery.take(50_000 + HINT_TTL_MS).is_none());
                assert!(discovery.take(50_001 + HINT_TTL_MS).is_none());
            } else {
                assert_eq!(snapshot.sequence, 2);
                assert!(snapshot.hints.is_empty());
                assert_eq!(snapshot.error, Some("DISCOVERY_LOOKUP_EMPTY"));
                assert_eq!(snapshot.observed, None);
                assert_eq!(
                    discovery.take(60_000),
                    Some((Some("DISCOVERY_LOOKUP_EMPTY"), Vec::new()))
                );
                assert!(discovery.take(60_001).is_none());
            }
        }
    }

    #[test]
    fn a_refused_candidate_reports_the_existing_reason_once_per_batch() -> Result<()> {
        let (a, b, c) = (
            Identity::generate()?,
            Identity::generate()?,
            Identity::generate()?,
        );
        let mut trust = Trust::new(network_id(&a.public()));
        for identity in [&a, &b, &c] {
            trust.add(identity.public(), true, true);
        }
        let address = SocketAddr::from(([127, 0, 0, 1], 0));
        let mut node = Node::bind(a, trust, &[address])?;
        let claimed = std::net::UdpSocket::bind(address)?;
        let SocketAddr::V4(hint) = claimed.local_addr()? else {
            unreachable!()
        };
        node.add_peer(c.id(), vec![SocketAddr::V4(hint)])?;
        let (mut discovery, mut worker) = diagnostic_fixture();
        discovery.seeds.push(b.id());
        worker.lookup_result(1, Ok(vec![hint]));
        node.discovery = Some(discovery);
        for now in [0, 1, 2_000, 2_001, 4_000, 4_001] {
            node.discovery_tick(WALL, now)?;
        }
        assert_eq!(
            node.stats
                .drop_reasons
                .get("DISCOVERED_NEIGHBOR_CROSS_PEER"),
            Some(&1)
        );
        // The counter follows every real refusal, not the once-per-batch diagnosis above.
        assert!(
            node.statistics_snapshot(WALL, 0).counters
                [crate::telemetry::Counter::DiscoveryCandidatesRejected as usize]
                >= 1
        );
        assert!(node.handshakes.is_empty());
        assert!(node.neighbor_epoch(b.id()).is_none());
        Ok(())
    }

    #[test]
    fn admission_exhaustion_is_once_not_a_failed_pending_handshake_and_new_hints_recover()
    -> Result<()> {
        let (a, b) = (Identity::generate()?, Identity::generate()?);
        let (a_id, b_id) = (a.id(), b.id());
        let mut trust = Trust::new(network_id(&a.public()));
        trust.add(a.public(), true, true);
        trust.add(b.public(), true, true);
        let address = SocketAddr::from(([127, 0, 0, 1], 0));
        let mut node = Node::bind(a, trust.clone(), &[address])?;
        let mut peer = Node::bind(b, trust, &[address])?;
        let silent = std::net::UdpSocket::bind(address)?;
        let SocketAddr::V4(silent_address) = silent.local_addr()? else {
            unreachable!()
        };
        let (mut discovery, mut worker) = diagnostic_fixture();
        discovery.seeds.push(b_id);
        node.discovery = Some(discovery);
        let mut started_ids = BTreeSet::new();
        for attempt in 0..3u64 {
            let started_at = attempt * 15_000;
            // A real later publication renews this snapshot's TTL, never the pair's attempt count.
            worker.lookup_result(1, Ok(vec![silent_address]));
            node.poll(WALL + started_at / 1000, started_at)?;
            let (&id, handshake) = node.handshakes.iter().next().expect("actual silent dial");
            assert_eq!(handshake.peer, b_id);
            assert_eq!(handshake.address, Some(silent_address.into()));
            assert_eq!(handshake.expires, started_at + 10_000);
            assert!(
                started_ids.insert(id),
                "each attempt starts a new handshake"
            );
            assert_eq!(
                node.discovery.as_ref().unwrap().admission.attempts[&(b_id, silent_address)].count,
                (attempt + 1) as u8
            );
            for offset in [1, 2_000, 4_000, 9_999] {
                let now = started_at + offset;
                node.poll(WALL + now / 1000, now)?;
                assert!(
                    node.handshakes.contains_key(&id),
                    "pending dial must not be replaced"
                );
                let admission = &node.discovery.as_ref().unwrap().admission;
                assert_eq!(
                    admission.attempts[&(b_id, silent_address)].count,
                    (attempt + 1) as u8
                );
                assert!(!admission.exhausted(
                    &Snapshot {
                        sequence: 1,
                        generation: 1,
                        hints: vec![silent_address],
                        ..Snapshot::default()
                    },
                    &[b_id]
                ));
                assert!(
                    !node
                        .stats
                        .drop_reasons
                        .contains_key("DISCOVERY_ADMISSION_EXHAUSTED")
                );
                assert!(!node.stats.drop_reasons.contains_key("HOP_HANDSHAKE_BUSY"));
            }
            let expires = started_at + 10_000;
            node.poll(WALL + expires / 1000, expires)?;
            assert!(!node.handshakes.contains_key(&id));
            let entry =
                &node.discovery.as_ref().unwrap().admission.attempts[&(b_id, silent_address)];
            assert_eq!(entry.count, (attempt + 1) as u8);
            assert_eq!(entry.failure, Some((1, expires + FAILURE_BACKOFF_MS)));
            if attempt < 2 {
                for offset in [1, FAILURE_BACKOFF_MS - 1] {
                    let now = expires + offset;
                    node.poll(WALL + now / 1000, now)?;
                    assert!(
                        node.handshakes.is_empty(),
                        "backoff must prevent a new dial"
                    );
                    assert!(
                        !node
                            .stats
                            .drop_reasons
                            .contains_key("DISCOVERY_ADMISSION_EXHAUSTED")
                    );
                }
            }
        }
        assert_eq!(started_ids.len(), 3);
        for now in [40_001, 40_002] {
            node.poll(WALL + now / 1000, now)?;
        }
        assert_eq!(
            node.stats.drop_reasons.get("DISCOVERY_ADMISSION_EXHAUSTED"),
            Some(&1)
        );
        assert!(!node.stats.drop_reasons.contains_key("HOP_HANDSHAKE_BUSY"));
        assert!(
            !node
                .stats
                .drop_reasons
                .contains_key("DISCOVERY_LOOKUP_EMPTY")
        );
        assert!(node.handshakes.is_empty());
        assert!(node.neighbor_epoch(b_id).is_none());
        let SocketAddr::V4(fresh) = peer.addresses()?[0] else {
            unreachable!()
        };
        worker.lookup_result(1, Ok(vec![fresh]));
        for _ in 0..64 {
            node.poll(WALL + 40, 40_003)?;
            peer.poll(WALL + 40, 40_003)?;
        }
        assert!(node.neighbor_epoch(b_id).is_some());
        assert_eq!(node.neighbor_epoch(b_id), peer.neighbor_epoch(a_id));
        let epoch = node.neighbor_epoch(b_id);
        // A healthy seed suppresses empty lookup diagnostics without rekeying or disconnecting.
        worker.publish_at(1, Vec::new(), Some("DISCOVERY_LOOKUP_EMPTY"));
        node.discovery_tick(WALL + 40, 40_004)?;
        assert!(
            !node
                .stats
                .drop_reasons
                .contains_key("DISCOVERY_LOOKUP_EMPTY")
        );
        assert_eq!(node.neighbor_epoch(b_id), epoch);
        assert_eq!(
            node.stats.drop_reasons.get("DISCOVERY_ADMISSION_EXHAUSTED"),
            Some(&1)
        );
        Ok(())
    }

    #[test]
    fn an_expired_wait_budget_keeps_the_owner_and_never_reports_success() -> Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?;
        // A blocking task that cannot finish until the test releases it.
        let (release, gate) = mpsc::channel::<()>();
        let outcome = Arc::new(Outcome::default());
        let worker = runtime.handle().spawn_blocking(move || {
            let _ = gate.recv();
            true
        });
        let completion = Completion::new(outcome, worker);
        let cleanup = DiscoveryCleanup {
            completion: Arc::clone(&completion),
            results: None,
            reported: None,
        };

        // A ten-millisecond budget, so the test never waits the public one.
        let expired = runtime.block_on(async { cleanup.wait_for(Duration::from_millis(10)).await });
        assert!(matches!(
            expired,
            Err(Error::Invalid("DISCOVERY_CLOSE_TIMEOUT"))
        ));
        // The owner is kept: the handle is still in its slot and the task really is unfinished.
        assert!(
            completion
                .worker
                .try_lock()
                .is_ok_and(|slot| slot.is_some())
        );
        assert!(!cleanup.is_finished());

        // A business Node keeps polling with that ticket parked in its slot.
        let identity = Identity::generate()?;
        let mut trust = Trust::new(network_id(&identity.public()));
        trust.add(identity.public(), true, true);
        let mut node = Node::bind(identity, trust, &[SocketAddr::from(([127, 0, 0, 1], 0))])?;
        node.discovery_cleanup = Some(cleanup.clone());
        node.poll(WALL, 0)?;
        assert!(node.discovery_cleanup_pending());
        // An expired wait is not a finished task, so a second worker stays refused.
        let handle = runtime.handle().clone();
        assert!(matches!(
            node.enable_discovery(
                Config {
                    secret: PathBuf::from("unused"),
                    seeds: Vec::new(),
                    bootstrap: Vec::new(),
                    bootstrap_names: Vec::new(),
                    options: Default::default(),
                    source_socket: None,
                    announce: false,
                },
                &handle,
            ),
            Err(Error::Invalid("DISCOVERY_CLEANUP_PENDING"))
        ));

        // Releasing the worker lets the same owner join for real.
        release.send(()).expect("blocking worker still parked");
        assert!(matches!(
            runtime.block_on(async { cleanup.wait_for(Duration::from_secs(1)).await }),
            Err(Error::Invalid("DISCOVERY_CLOSE_TIMEOUT"))
        ));
        assert!(cleanup.is_finished());

        // The sticky timeout is recorded once and the finished cleanup is reaped.
        node.poll(WALL, 0)?;
        assert!(!node.discovery_cleanup_pending());
        assert!(
            node.stats
                .drop_reasons
                .contains_key("DISCOVERY_CLOSE_TIMEOUT")
        );
        // Nothing is left behind: the real join consumed the handle and no thread survives it.
        assert!(
            completion
                .worker
                .try_lock()
                .is_ok_and(|slot| slot.is_none())
        );
        Ok(())
    }

    #[test]
    fn a_cancellation_the_node_cannot_deliver_is_kept_for_the_worker() {
        let (discovery, mut worker) = diagnostic_fixture();
        // The slot is briefly borrowed by another reader: the request must be recorded, not lost.
        let busy = lock(&discovery.backend);
        discovery.request_stop();
        assert!(
            discovery
                .stop_requested
                .load(std::sync::atomic::Ordering::Acquire)
        );
        drop(busy);
        // The worker's own turn is the delivery point. This fixture has no actor to cancel, so the
        // request is settled instead of being retried forever.
        worker.deliver_stop();
        assert!(
            !discovery
                .stop_requested
                .load(std::sync::atomic::Ordering::Acquire)
        );
    }

    #[test]
    fn the_wait_budget_outlasts_the_bounded_close_chain() {
        // The SDK's own drop join is private to `mainline`, so `DHT_DROP_JOIN_WAIT` restates it and
        // this sum is the whole chain this crate can bound.
        let chain = crate::connectivity::dht::CLOSE_TIMEOUT
            .saturating_mul(2)
            .saturating_add(Duration::from_millis(CLOSE_RETRY_MS))
            .saturating_add(DHT_DROP_JOIN_WAIT);
        // `>=` is the requirement; it is asserted as `>` because a budget exactly equal to the chain
        // would still race its last millisecond.
        assert!(
            DiscoveryCleanup::WAIT_BUDGET > chain,
            "the wait budget must outlast the product's own bounded close chain"
        );
    }
}
