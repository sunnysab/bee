//! 默认关闭的后台发现：每族独立持有 DHT，共享密钥、结果预算与准入表。
//! 常规查询间隔为 60 秒，外部地址变化或已连接邻居失联时提前查询，每次最多返回 64 个地址。
//!
//! The Node pairs each published address with an already trusted seed and hands the pair to the
//! existing authenticated Neighbor entry (`begin_discovered_neighbor`). An address never becomes an
//! identity, a route or a permission; a refused or expired hint is dropped and the ordinary
//! PROBE/PEX/Relay/Session heuristics stay untouched.
//!
//! Announcement is never the worker's own idea. The Node captures at most one approval per family per tick —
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
use bee_core::RpcFailure;
#[cfg(all(test, target_os = "linux"))]
#[path = "batch_tests.rs"]
mod batch_tests;
#[cfg(all(test, target_os = "linux"))]
#[path = "membership_tests.rs"]
mod membership_tests;
mod recovery;

use super::{
    DiscoverySecret, DiscoverySeeds,
    dht::{DhtBackend, MAX_BOOTSTRAP, MAX_RESULTS, unicast},
};
use crate::{Bucket, Node, native::member::MemberFence};
use bee_core::{Error, NetworkId, NodeId, PathId, Result, identity::Trust, management::DhtMode};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    net::{IpAddr, Ipv4Addr, SocketAddr},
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
use super::runtime::{self, CLOSE_RETRY_MS, Source};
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
    #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
    eprintln!("DHT_CLOSE_TRACE {} {}us", _label, _took.as_micros());
}

/// Automatic attempts allowed per (seed, address) and per address before a new batch is needed.
const HINT_ATTEMPTS: u8 = 3;
/// A timed-out NeighborAuth delays only the exact discovery pair, without renewing its budget.
const FAILURE_BACKOFF_MS: u64 = 5_000;
/// Total attempt records kept for the whole Node; a full table refuses a new pair and never
/// evicts a live one.
pub(super) const MAX_CONTAINER: usize = 64;
/// 每个 IPv4 /24 或 IPv6 /64 最多 4 次尝试，最多记住 16 个前缀。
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
    /// 显式指定固定监听槽时保留声明的地址族，动态接口不从当前地址推断。
    #[cfg(windows)]
    pub fixed_source_ipv6: Option<bool>,
    /// 仅允许已核对监听声明的槽位等待接口就绪。
    #[cfg(windows)]
    pub(crate) declared_source_socket: Option<usize>,
    /// Force query-only participation; HostPermit requires it, even when unset.
    pub read_only: Option<bool>,
    pub listen_port: Option<u16>,
    pub public_ip: Option<IpAddr>,
    /// Operator-declared external mesh tuple, still requiring corroboration.
    pub public_endpoint: Option<SocketAddr>,
    /// Recompute the local seed set from Trust on each tick.
    pub dynamic_seeds: bool,
}

/// One protected secret record plus the bounded list of already trusted seeds it may be paired
/// with, and at most 8 literal DHT routers or host names. Nothing here is a mesh address or
/// a port.
pub struct Config {
    /// Protected record read, rotated and never created by the worker. The Node only passes the
    /// path; every file access stays on the blocking thread.
    pub secret: PathBuf,
    /// At most [`MAX_POLL_SEEDS`] unique, currently trusted identities; an address carries none.
    pub seeds: Vec<NodeId>,
    /// At most [`MAX_BOOTSTRAP`] literal routers; never a mesh endpoint.
    pub bootstrap: Vec<SocketAddr>,
    /// At most [`MAX_BOOTSTRAP`] host names, resolved once when discovery starts. The adapter
    /// receives only literals and never resolves anything.
    pub bootstrap_names: Vec<String>,
    /// Direct-policy actor configuration; native permits remain client-only.
    pub options: DhtOptions,
    /// Local opt-in of the announcement side; the lookup side never needs it.
    pub announce: bool,
    /// 指定 Mesh 出口后只用该套接字的地址族；自动选择时按族分别检查来源是否唯一。
    pub source_socket: Option<usize>,
}
#[cfg(test)]
static RESOLVER_PAUSE: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>> = Mutex::new(None);

#[cfg(test)]
thread_local! {
    static OPEN_PAUSE: std::cell::RefCell<Option<super::dht::OpenPause>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(super) fn fixture_resolution(name: &str) -> Option<Result<SocketAddr>> {
    match name {
        "resolver-failure.invalid:6881" => Some(Err(Error::Dht(bee_core::DhtError::BootstrapUnresolved))),
        "resolver-pause.invalid:6881" => {
            let pause = lock(&RESOLVER_PAUSE).take().expect("resolver test hook");
            let _ = pause.0.send(());
            let _ = pause.1.recv_timeout(Duration::from_secs(10));
            Some(Ok(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 6881)))
        }
        _ => None,
    }
}
impl Config {
    // 只有同一族的明示地址才限定来源；主机名由工作线程解析。
    fn source_family(&self) -> Option<bool> {
        source_family(&self.options, &self.bootstrap, &self.bootstrap_names)
    }
}

pub(crate) fn source_family(options: &DhtOptions, bootstrap: &[SocketAddr], names: &[String]) -> Option<bool> {
    #[cfg(windows)]
    if let Some(ipv6) = options.fixed_source_ipv6 {
        return Some(ipv6);
    }
    if let Some(ip) = options.public_ip {
        return Some(ip.is_ipv6());
    }
    if let Some(endpoint) = options.public_endpoint {
        return Some(endpoint.is_ipv6());
    }
    if !names.is_empty() {
        return None;
    }
    let ipv6 = bootstrap.first()?.is_ipv6();
    bootstrap.iter().all(|addr| addr.is_ipv6() == ipv6).then_some(ipv6)
}

impl Config {
    fn validate(&self, trust: &Trust, own: NodeId) -> Result<()> {
        if self.secret.as_os_str().is_empty() {
            return Err(Error::Invalid("DISCOVERY_SECRET_PATH"));
        }
        if self.options.public_endpoint.is_some_and(|endpoint| !unicast(endpoint)) {
            return Err(Error::Dht(bee_core::DhtError::AnnounceNotPermitted));
        }
        if self.seeds.len() > MAX_POLL_SEEDS {
            return Err(Error::Invalid("DISCOVERY_SEED_LIMIT"));
        }
        if self.bootstrap.len().saturating_add(self.bootstrap_names.len()) > MAX_BOOTSTRAP {
            return Err(Error::Invalid("DHT_BOOTSTRAP_LIMIT"));
        }
        if self.bootstrap.is_empty() && self.bootstrap_names.is_empty() && self.options.read_only == Some(true) {
            return Err(Error::Invalid("DHT_BOOTSTRAP_LIMIT"));
        }
        for address in &self.bootstrap {
            if address.port() == 0 {
                return Err(Error::Invalid("DISCOVERY_BOOTSTRAP_PORT"));
            }
            // A public rendezvous and a private bootstrap may be mixed in one list: both only
            // have to be tuples the backend's own request filter would admit.
            if !unicast(*address) {
                return Err(Error::Rpc(RpcFailure::DhtBootstrapNotPermitted));
            }
        }
        for name in &self.bootstrap_names {
            let (host, port) = name
                .rsplit_once(':')
                .ok_or(Error::Dht(bee_core::DhtError::BootstrapUnresolved))?;
            let port: u16 = port
                .parse()
                .map_err(|_| Error::Dht(bee_core::DhtError::BootstrapUnresolved))?;
            if host.is_empty()
                || host
                    .bytes()
                    .any(|byte| byte.is_ascii_whitespace() || byte == b':' || byte == 0)
            {
                return Err(Error::Dht(bee_core::DhtError::BootstrapUnresolved));
            }
            if port == 0 {
                return Err(Error::Invalid("DISCOVERY_BOOTSTRAP_PORT"));
            }
            if let Ok(ip) = host.parse::<Ipv4Addr>()
                && !unicast(SocketAddr::new(IpAddr::V4(ip), port))
            {
                return Err(Error::Rpc(RpcFailure::DhtBootstrapNotPermitted));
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
    answer: Option<(std::net::SocketAddrV4, u64)>,
    now: u64,
) -> Option<std::net::SocketAddrV4> {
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
pub(super) type DialAttempts = Vec<(NodeId, SocketAddr)>;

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
pub(crate) struct FamilyDiagnostics {
    pub(crate) source: Option<SocketAddr>,
    pub(crate) local: Option<SocketAddr>,
    pub(crate) generation: u64,
    pub(crate) state: &'static str,
    pub(crate) retry_ms: Option<u64>,
    pub(crate) sequence: u64,
    pub(crate) hints_count: usize,
    pub(crate) error: Option<&'static str>,
    pub(crate) announce_error: Option<&'static str>,
    pub(crate) last_attempt: Option<SocketAddr>,
    pub(crate) last_published: Option<SocketAddr>,
    pub(crate) querying: bool,
    pub(crate) announce_retry_ms: Option<u64>,
    pub(crate) permit_ms: Option<u64>,
}

#[derive(Clone, Default, Debug)]
pub(super) struct Batch {
    hints: Vec<SocketAddr>,
    observed: Option<u64>,
    deadline: Option<Instant>,
}
#[derive(Clone, Debug, Default)]
pub(super) struct Snapshot {
    pub(super) families: [Batch; 2],
    // 空查询保留有效批次时，仅测试记录查询进度，批次序号和过期时间不变。
    #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
    pub(super) retained_sequence: u64,
    pub(super) sequence: u64,
    pub(super) generation: u64,
    pub(super) hints: Vec<SocketAddr>,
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
            && self.socket.as_ref().is_none_or(|socket| socket.upgrade().is_some())
            && self.policy.as_ref().is_none_or(|policy| {
                policy.ready.load(Ordering::Acquire) && policy.version.load(Ordering::Acquire) == policy.expected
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
    external: SocketAddr,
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
    local: SocketAddr,
    external: SocketAddr,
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
            let from_observation =
                |candidate: &Self| candidate.binding.as_ref().is_some_and(|fence| fence._source.is_some());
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

#[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TestApproval {
    generation: u64,
    epoch: u64,
    pub(super) external: SocketAddr,
}

#[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
#[derive(Clone)]
pub(super) struct TestCycleHandle {
    worker: Arc<()>,
    id: u64,
    approval: Option<TestApproval>,
    binding: Option<BindingFence>,
    expires: Option<u64>,
    generation: u64,
    epoch: u64,
    approved: Option<(u64, SocketAddr, u64)>,
    queued: bool,
}

#[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum TestAnnounceOutcome {
    Succeeded,
    Failed(String),
    Refused(&'static str),
    NotAttempted,
    Stale,
    WorkerStopped,
}

#[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
#[derive(Clone, Debug, PartialEq, Eq)]
struct TestAnnounceResult {
    id: u64,
    approval: Option<TestApproval>,
    outcome: TestAnnounceOutcome,
}

enum Command {
    Stop,
    Wake,
    Rotate(u64, Arc<Outcome>),
    /// Mirror the Node's trusted seed selection on the worker control stream.
    ReplaceSeeds(Vec<NodeId>),
    /// Host decision: publish `external` for the generation it was captured in until it expires.
    Approve(Approval),
    /// Void the current approval at once, so a pending or revoked authorization is never handed
    /// back by a later cycle.
    Revoke,
    /// Test-only: run one cycle instead of waiting out the production period.
    #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
    Cycle,
    #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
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
            || self.authenticated.is_some_and(|(_, _, _, until)| until > now)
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
    recovery: recovery::Recovery,
    pub(super) seen: u64,
    pub(super) received_at: u64,
    pub(super) attempts: BTreeMap<(NodeId, SocketAddr), Attempt>,
    pub(super) prefixes: BTreeMap<[u8; 9], Prefix>,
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
            recovery: recovery::Recovery::default(),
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
        self.attempts
            .retain(|_, attempt| attempt.active(now) || now.saturating_sub(attempt.last) < ATTEMPT_RETENTION_MS);
        let attempts = &self.attempts;
        self.prefixes.retain(|prefix, entry| {
            now.saturating_sub(entry.last) < PREFIX_RETENTION_MS
                || attempts.keys().any(|(_, address)| prefix_of(*address) == *prefix)
        });
    }

    /// Associate only an actually started discovery dial with its existing bounded pair.
    pub(super) fn started(&mut self, peer: NodeId, address: SocketAddr, id: PathId, generation: u64) {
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
    pub(super) fn refund(&mut self, peer: NodeId, address: SocketAddr, now: u64) {
        let now = self.observe(now);
        let key = (peer, address);
        let empty = match self.attempts.get_mut(&key) {
            Some(entry) if entry.inflight.is_none() && entry.authenticated.is_none() && entry.count > 0 => {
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
        let orphan = !self.attempts.keys().any(|(_, other)| prefix_of(*other) == prefix);
        if orphan {
            self.prefixes.remove(&prefix);
        }
    }

    /// Feedback never creates a pair, and old IDs and generations cannot affect a newer dial.
    pub(super) fn finished(
        &mut self,
        peer: NodeId,
        address: SocketAddr,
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
        if timed_out {
            self.recovery.log_dial(peer, address, now, "timeout");
        }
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
                    known >= self.recovery.limit(seed, *address, self.clock)
                        || (known == 0 && self.attempts.len() >= MAX_CONTAINER)
                        || (!self.prefixes.contains_key(&prefix_of(*address)) && self.prefixes.len() >= MAX_PREFIXES)
                })
            })
    }

    /// Bounded selection for exactly one poll.
    ///
    /// A stale generation, an expired batch or a refused budget yields nothing: the caller then
    /// only keeps its ordinary heuristics. Seed pairing happens here because an address carries no
    /// identity at all.
    pub(super) fn poll(&mut self, snapshot: &Snapshot, seeds: &[NodeId], generation: u64, now: u64) -> DialAttempts {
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
                if known >= self.recovery.limit(seed, address, now) {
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
                let entry = self.prefixes.entry(prefix).or_insert_with(|| Prefix::new(now));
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
    member
        .as_ref()
        .is_none_or(|member| member.try_lock().is_ok_and(|fence| fence.current_at(Instant::now())))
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
    #[cfg(target_os = "linux")]
    permit: crate::permit::HostPermit,
    #[cfg(target_os = "linux")]
    source: SocketAddr,
    member: Arc<Mutex<MemberFence>>,
}
type Sources = [Source; 2];

#[derive(Default)]
struct Keys {
    secret: Option<DiscoverySecret>,
    deadline: Option<u64>,
    revision: Arc<AtomicU64>,
}

#[derive(Default)]
struct Scope {
    keys: Mutex<Keys>,
    // 公私引导分开；不同节点和不同作用域不共享记录。
    peers: [mainline::SharedPeers; 2],
    routers: Mutex<Option<Vec<SocketAddr>>>,
    own: Mutex<[[Option<SocketAddr>; 4]; 2]>,
}

struct Family {
    source: Arc<Mutex<Source>>,
    revision: Arc<AtomicU64>,
    status: Arc<Mutex<FamilyDiagnostics>>,
    control: SyncSender<Command>,
    /// Filled by the worker after it opened the actor, cleared before it closes it. The Node only
    /// ever asks for a stop through this pointer, so an in-flight lookup ends quickly.
    backend: Arc<Mutex<Option<Arc<DhtBackend>>>>,
    /// Cancellation a busy slot could not deliver; the worker still owes the actor that stop.
    stop_requested: Arc<AtomicBool>,
    /// The latest offered host decision; `queued` tracks whether its notification was accepted.
    /// The worker generation is independent of the mapping observation identity.
    approved: Option<(u64, SocketAddr, u64)>,
    queued: bool,
    /// Synchronous announcement-only fence, independent of the lookup generation and queue.
    permit_epoch: Arc<AtomicU64>,
}
impl Family {
    /// Invalidate synchronously; queue traffic is only a worker notification.
    fn revoke(&mut self) {
        if self.approved.take().is_some() {
            self.permit_epoch.fetch_add(1, Ordering::AcqRel);
            self.queued = false;
            let _ = self.control.try_send(Command::Revoke);
        }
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
    fn local_addr(&self) -> Option<SocketAddr> {
        let slot = self.backend.try_lock().ok()?;
        slot.as_ref().map(|backend| backend.local_addr())
    }
}
/// Node-side control, snapshot slot, admission table and the latest host decision of one worker.
pub(crate) struct Discovery {
    families: [Family; 2],
    results: Arc<Mutex<Option<Snapshot>>>,
    allowed: Arc<AtomicBool>,
    member: Option<Arc<Mutex<MemberFence>>>,
    stopping: Arc<AtomicBool>,
    generation: Arc<AtomicU64>,
    read_only: bool,
    #[cfg(feature = "connectivity-mapping")]
    public_endpoint: Option<SocketAddr>,
    source_socket: Option<usize>,
    source_family: Option<bool>,
    dynamic_seeds: bool,
    seeds: Vec<NodeId>,
    admission: Admission,
    /// Local opt-in of the announcement side, from [`Config`].
    #[cfg(feature = "connectivity-mapping")]
    announce: bool,
    /// The worker's own clock, published by that thread once per loop. The Node converts its
    /// deadlines with it instead of assuming the two clocks share an origin.
    clock: Arc<AtomicU64>,
    /// Stable origin also lets the Node retain the exact first conservative worker deadline.
    started: Instant,
    /// Generation and sequence already diagnosed; never count one failure on every poll.
    reported: Option<(u64, u64)>,
    completion: Arc<Completion>,
    #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
    test_announce: Arc<Mutex<Option<TestAnnounceResult>>>,
    #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
    test_next_id: u64,
    #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
    test_worker: Arc<()>,
    #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
    test_pending: Option<u64>,
    #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
    test_binding: Option<BindingFence>,
}

/// Result the worker publishes as its very last action, before the task ends.
///
/// A task that ends without publishing it panicked: the Node then reports an error instead of
/// waiting forever or claiming a clean exit.
#[derive(Default)]
struct Outcome {
    state: AtomicU8,
    // 轮换不产生查询批次；失败不能随地址族提示合并或重绑而丢失。
    rotation_failures: AtomicU64,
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
            Self::DIRTY => Err(Error::Discovery(bee_core::DiscoveryError::CloseFailed)),
            Self::PANIC => Err(Error::Discovery(bee_core::DiscoveryError::WorkerJoinFailed)),
            _ => Err(Error::Discovery(bee_core::DiscoveryError::CleanupPending)),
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
            return Err(Error::Discovery(bee_core::DiscoveryError::CloseTimeout));
        }
        #[cfg(test)]
        if self.manual {
            return Err(Error::Discovery(bee_core::DiscoveryError::CleanupPending));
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
            return Err(Error::Discovery(bee_core::DiscoveryError::WaitNoTimer));
        }
        let deadline = tokio::time::Instant::now() + budget;
        let mut slot = match tokio::time::timeout_at(deadline, self.completion.worker.lock()).await {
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
        Err(Error::Discovery(bee_core::DiscoveryError::CloseTimeout))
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
        local: Sources,
        network: NetworkId,
        runtime: &tokio::runtime::Handle,
        telemetry: Arc<crate::telemetry::Registry>,
        native: Option<NativeContext>,
    ) -> Self {
        // Windows 的接口槽可在重绑时切换地址族，不能把首次解析结果固定为配置。
        #[cfg(windows)]
        let source_family = config.source_family();
        #[cfg(target_os = "linux")]
        let source_family = config.source_family().or_else(|| {
            config
                .source_socket
                .and_then(|_| local.iter().find_map(|s| s.ip().map(|ip| ip.is_ipv6())))
        });
        let results = Arc::new(Mutex::new(None));
        let allowed = Arc::new(AtomicBool::new(true));
        let stopping = Arc::new(AtomicBool::new(false));
        let generation = Arc::new(AtomicU64::new(1));
        let clock = Arc::new(AtomicU64::new(CLOCK_UNKNOWN));
        let outcome = Arc::new(Outcome::default());
        let started = Instant::now();
        let member = native.as_ref().map(|native| Arc::clone(&native.member));
        let read_only = native.is_some() || config.options.read_only == Some(true);
        #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
        let test_announce = Arc::new(Mutex::new(None));
        let admission = Admission::new();
        let scope = Arc::new(Scope::default());
        let mut workers = Vec::with_capacity(2);
        let families = std::array::from_fn(|index| {
            let source = Arc::new(Mutex::new(local[index]));
            let revision = Arc::new(AtomicU64::new(1));
            let status = Arc::new(Mutex::new(FamilyDiagnostics::default()));
            let (control, receiver) = mpsc::sync_channel(CONTROL_QUEUE);
            let backend = Arc::new(Mutex::new(None));
            let permit_epoch = Arc::new(AtomicU64::new(1));
            let stop_requested = Arc::new(AtomicBool::new(false));
            let worker = Worker {
                recovery_requested: Arc::clone(&admission.recovery.requested[index]),
                secret: config.secret.clone(),
                network,
                index,
                scope: Arc::clone(&scope),
                source: Arc::clone(&source),
                revision: Arc::clone(&revision),
                status: Arc::clone(&status),
                binding: 1,
                key_epoch: 0,
                bootstrap: config.bootstrap.clone(),
                bootstrap_names: config.bootstrap_names.clone(),
                options: config.options,
                seeds: config.seeds.clone(),
                native: native.clone(),
                control: receiver,
                results: Arc::clone(&results),
                backend: Arc::clone(&backend),
                allowed: Arc::clone(&allowed),
                stopping: Arc::clone(&stopping),
                stop_requested: Arc::clone(&stop_requested),
                generation: Arc::clone(&generation),
                clock: Arc::clone(&clock),
                started,
                clean: true,
                sequence: 0,
                cycles: 0,
                rotation_deadline: None,
                pending_announce: None,
                approval: None,
                permit_epoch: Arc::clone(&permit_epoch),
                telemetry: Arc::clone(&telemetry),
                #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
                forced: false,
                #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
                test_announce: Arc::clone(&test_announce),
                #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
                test_cycle_id: None,
                #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
                test_cycle_result: None,
                #[cfg(test)]
                empty_result_barrier: None,
                #[cfg(test)]
                open_pause: if local[index].ip().is_some() {
                    OPEN_PAUSE.with(|pause| pause.borrow_mut().take())
                } else {
                    None
                },
            };
            if local[index] != Source::Disabled || cfg!(windows) && source_family.is_none() {
                workers.push(worker);
            }
            Family {
                control,
                backend,
                stop_requested,
                permit_epoch,
                approved: None,
                queued: false,
                source,
                revision,
                status,
            }
        });
        let finished = Arc::clone(&outcome);
        let completion = Completion::new(
            outcome,
            runtime.spawn_blocking(move || {
                let clean = thread::scope(|scope| {
                    let first = workers.pop().expect("validated source");
                    let concurrent = workers.pop().map(|worker| scope.spawn(move || worker.run()));
                    let clean = first.run();
                    concurrent.is_none_or(|task| task.join().unwrap_or(false)) && clean
                });
                finished.set(if clean { Outcome::CLEAN } else { Outcome::DIRTY });
                clean
            }),
        );
        Self {
            families,
            results,
            allowed,
            member,
            stopping,
            generation,
            read_only,
            #[cfg(feature = "connectivity-mapping")]
            public_endpoint: config.options.public_endpoint,
            source_socket: config.source_socket,
            source_family,
            dynamic_seeds: config.options.dynamic_seeds,
            seeds: config.seeds,
            admission,
            #[cfg(feature = "connectivity-mapping")]
            announce: config.announce,
            clock,
            started,
            reported: None,
            completion,
            #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
            test_announce,
            #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
            test_next_id: 0,
            #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
            test_worker: Arc::new(()),
            #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
            test_pending: None,
            #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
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
        self.admission.recovery.clear();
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
        #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
        eprintln!("discovery_withdraw caller={}", std::panic::Location::caller());
    }

    /// Signal every part of the worker; never waits and never joins.
    fn stop(&mut self) {
        timed("discovery.stop", || {
            self.stopping.store(true, Ordering::Release);
            self.allowed.store(false, Ordering::Release);
            self.generation.fetch_add(1, Ordering::AcqRel);
            self.revoke();
            for family in &self.families {
                let _ = family.control.try_send(Command::Stop);
            }
            self.request_stop();
        });
    }

    fn revoke(&mut self) {
        for family in &mut self.families {
            family.revoke();
        }
    }
    fn request_stop(&self) {
        for family in &self.families {
            family.request_stop();
            let _ = family.control.try_send(Command::Wake);
        }
    }
    fn control(&self) -> &SyncSender<Command> {
        &self
            .families
            .iter()
            .find(|family| lock(&family.source).ip().is_some())
            .unwrap_or(&self.families[0])
            .control
    }

    /// The Node retains the first absolute window even across worker stop and reconstruction.
    fn approval_window(
        &self,
        now: u64,
        candidate: Option<Candidate>,
        window: &mut Option<AnnouncementWindow>,
    ) -> Option<(Candidate, u64, bool)> {
        let candidate = candidate?;
        let at = Instant::now();
        // Overflow denies instead of inventing an unlimited window; time zero remains valid.
        let converted = at
            .checked_add(Duration::from_millis(candidate.deadline.saturating_sub(now)))
            .unwrap_or(at);
        let new_fact = window.as_ref().is_none_or(|old| !old.fact.same_fact(&candidate));
        let expires = match window.as_ref() {
            Some(old) if old.fact.same_fact(&candidate) => old.expires.min(converted),
            Some(old) if old.fact.local.is_ipv4() == candidate.local.is_ipv4() && !candidate.newer_than(&old.fact) => {
                return None;
            }
            _ => converted,
        };
        *window = Some(AnnouncementWindow {
            fact: candidate.clone(),
            expires,
        });
        let sample = self.worker_clock()?;
        // Both owners share this exact origin; re-projecting with an old sample would repeatedly
        // subtract its lag and replace the permit even though the mapping fact never changed.
        let expires = u64::try_from(expires.saturating_duration_since(self.started).as_millis()).unwrap_or(u64::MAX);
        if let Some(window) = window.as_mut() {
            window.expires = window
                .expires
                .min(self.started.checked_add(Duration::from_millis(expires)).unwrap_or(at));
        }
        if now >= candidate.deadline
            || sample >= expires
            || window.as_ref().is_some_and(|window| Instant::now() >= window.expires)
        {
            return None;
        }
        Some((candidate, expires, new_fact))
    }

    fn approve(
        &mut self,
        index: usize,
        now: u64,
        candidate: Option<Candidate>,
        window: &mut Option<AnnouncementWindow>,
    ) {
        let Some((candidate, expires, new_fact)) = self.approval_window(now, candidate, window) else {
            self.families[index].revoke();
            return;
        };
        let generation = self.generation.load(Ordering::Acquire);
        let family = &mut self.families[index];
        let approval = (generation, candidate.external, expires);
        if family.approved != Some(approval) || new_fact {
            // Replacement invalidates the old tuple even when the control queue is full.
            family.permit_epoch.fetch_add(1, Ordering::AcqRel);
            family.approved = Some(approval);
            family.queued = false;
        }
        if !family.queued {
            #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
            {
                self.test_binding = candidate.binding.clone();
            }
            family.queued = family
                .control
                .try_send(Command::Approve(Approval {
                    generation,
                    epoch: family.permit_epoch.load(Ordering::Acquire),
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

    fn take_available(&mut self, now: u64, seeds: &[NodeId]) -> Option<(Option<&'static str>, DialAttempts)> {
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
        snapshot.trim(now);
        // Select hints and mark their observation under the same guard used by publication.
        let mut hints = self.admission.poll(snapshot, seeds, generation, now);
        let observed = snapshot.observed.get_or_insert((self.admission.received_at, false));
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
        Some((self.generation.load(Ordering::Acquire), slot.as_ref()?.clone()))
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.families.iter().find_map(Family::local_addr)
    }
}
impl Drop for Discovery {
    fn drop(&mut self) {
        // Signal only: the worker owns the last close and drops the actor on its own thread.
        self.stop();
    }
}

#[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
type ObservedBatchMetadata = (u64, u64, usize, usize);
#[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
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
#[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
impl Discovery {
    /// Offer the approval a mapping answer would produce. `generation` is explicit so a stale one
    /// can be exercised; the worker starts at generation 1. The binding here is synthetic too:
    /// production Node/kernel fixtures must capture the real SDK reader instead.
    fn test_approve(&mut self, external: SocketAddr, generation: Option<u64>, lease_ms: u64) -> Result<()> {
        let generation = generation.unwrap_or_else(|| self.generation.load(Ordering::Acquire));
        let expires = self.worker_clock().unwrap_or(0).saturating_add(lease_ms);
        self.families[0].permit_epoch.fetch_add(1, Ordering::AcqRel);
        let epoch = self.families[0].permit_epoch.load(Ordering::Acquire);
        self.families[0].approved = Some((generation, external, expires));
        self.families[0].queued = false;
        self.test_binding = Some(BindingFence::synthetic());
        self.families[0]
            .control
            .try_send(Command::Approve(Approval {
                generation,
                epoch,
                external,
                expires,
                binding: self.test_binding.clone(),
            }))
            .map_err(|error| match error {
                TrySendError::Full(_) => Error::Discovery(bee_core::DiscoveryError::QueueFull),
                TrySendError::Disconnected(_) => Error::Discovery(bee_core::DiscoveryError::WorkerGone),
            })?;
        self.families[0].queued = true;
        Ok(())
    }

    /// Withdraw the approval through the same command the Node sends.
    fn test_revoke(&mut self) {
        self.revoke();
    }

    /// Run one cycle instead of waiting out the production period.
    pub(super) fn test_cycle(&self) {
        let _ = self.families[0].control.try_send(Command::Cycle);
    }

    /// Capture only an approval successfully queued for this worker.
    pub(super) fn test_approval(&self) -> Option<TestApproval> {
        let (generation, external, _) = self.families[0].approved.filter(|_| self.families[0].queued)?;
        (generation == self.generation.load(Ordering::Acquire)).then_some(TestApproval {
            generation,
            epoch: self.families[0].permit_epoch.load(Ordering::Acquire),
            external,
        })
    }

    /// Request one separately identified cycle; at most one may be outstanding.
    pub(super) fn test_tracked_cycle(&mut self) -> Result<TestCycleHandle> {
        if self.test_pending.is_some() {
            return Err(Error::Discovery(bee_core::DiscoveryError::TestCyclePending));
        }
        let id = self
            .test_next_id
            .checked_add(1)
            .ok_or(Error::Discovery(bee_core::DiscoveryError::TestIdExhausted))?;
        self.families[0]
            .control
            .try_send(Command::TrackedCycle(id))
            .map_err(|error| match error {
                TrySendError::Full(_) => Error::Discovery(bee_core::DiscoveryError::QueueFull),
                TrySendError::Disconnected(_) => Error::Discovery(bee_core::DiscoveryError::WorkerGone),
            })?;
        self.test_next_id = id;
        self.test_pending = Some(id);
        let handle = TestCycleHandle {
            worker: Arc::clone(&self.test_worker),
            id,
            approval: self.test_approval(),
            binding: self.test_binding.clone(),
            expires: self.families[0].approved.map(|(_, _, expires)| expires),
            generation: self.generation.load(Ordering::Acquire),
            epoch: self.families[0].permit_epoch.load(Ordering::Acquire),
            approved: self.families[0].approved,
            queued: self.families[0].queued,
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
            } else if handle.epoch != self.families[0].permit_epoch.load(Ordering::Acquire) {
                Some("epoch_changed")
            } else if handle.approved != self.families[0].approved {
                Some("approval_mirror_changed")
            } else if handle.queued != self.families[0].queued {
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
        } else if handle.expires.is_none_or(|expires| self.now_for_test() >= expires) {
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
                let observed_batch = (snapshot.generation == self.generation.load(Ordering::Acquire)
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
        let wan = match self.families[0].backend.try_lock() {
            Ok(slot) => match slot.as_ref() {
                Some(backend) => backend.test_wan_observed(),
                None => Err(Error::Dht(bee_core::DhtError::Closed)),
            },
            Err(_) => Err(Error::Dht(bee_core::DhtError::Busy)),
        };
        (
            self.families[0].approved.is_some(),
            self.families[0].queued,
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
    index: usize,
    scope: Arc<Scope>,
    source: Arc<Mutex<Source>>,
    revision: Arc<AtomicU64>,
    status: Arc<Mutex<FamilyDiagnostics>>,
    binding: u64,
    key_epoch: u64,
    bootstrap: Vec<SocketAddr>,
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
    /// Own monotonic origin of this worker; the Node never shares its own clock domain.
    started: Instant,
    /// Sticky close state: one-way to `false`, so a failed close can never be reported as a later
    /// success just because the slot it was taken from is now empty.
    clean: bool,
    sequence: u64,
    /// Cycles this worker ran; the parity of this counter, never of `sequence`, picks the key.
    cycles: u64,
    rotation_deadline: Option<u64>,
    recovery_requested: Arc<AtomicBool>,
    /// Key retained until a live approval succeeds, is refused, or expires.
    pending_announce: Option<(u64, CycleKey)>,
    /// The latest host decision; `None` means this cycle announces nothing at all.
    approval: Option<Approval>,
    permit_epoch: Arc<AtomicU64>,
    /// The Node's fixed-shape registry; every write here is one relaxed atomic add.
    telemetry: Arc<crate::telemetry::Registry>,
    /// Test-only: run the next loop iteration as if the period had elapsed.
    #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
    forced: bool,
    #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
    test_announce: Arc<Mutex<Option<TestAnnounceResult>>>,
    #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
    test_cycle_id: Option<u64>,
    #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
    test_cycle_result: Option<(TestApproval, TestAnnounceOutcome)>,
    #[cfg(test)]
    empty_result_barrier: Option<Arc<std::sync::Barrier>>,
    #[cfg(test)]
    open_pause: Option<super::dht::OpenPause>,
}

enum Woke {
    Stop,
    Rotate(u64, Arc<Outcome>),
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
        #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
        self.finish_test_cycle();
        let reaped = timed("worker.close", || self.close());
        clean && reaped
    }

    fn current(&self, generation: u64) -> bool {
        self.binding == self.revision.load(Ordering::Acquire)
            && self.generation.load(Ordering::Acquire) == generation
            && self.allowed.load(Ordering::Acquire)
            && !self.stopping.load(Ordering::Acquire)
            && self.member_current()
    }

    fn prepare(&mut self, local: IpAddr, generation: u64) -> Result<Arc<DhtBackend>> {
        let all = {
            let mut cache = lock(&self.scope.routers);
            if cache.is_none() {
                *cache = Some(runtime::resolve_bootstrap(&self.bootstrap, &self.bootstrap_names)?);
            }
            cache.clone().expect("resolved")
        };
        let routers = runtime::family_bootstrap(&all, local)?;
        let current = Arc::clone(&self.generation);
        let allowed = Arc::clone(&self.allowed);
        let stopping = Arc::clone(&self.stopping);
        let member = self.native.as_ref().map(|n| Arc::clone(&n.member));
        let revision = Arc::clone(&self.revision);
        let binding = self.binding;
        let guard: runtime::Guard = Arc::new(move || {
            member_generation_current(&member, &current, generation, &allowed, &stopping)
                && revision.load(Ordering::Acquire) == binding
        });
        self.load_key()?;
        #[cfg(target_os = "linux")]
        if let Some(native) = &self.native {
            if native.source.ip() != local {
                return Err(Error::Invalid("DISCOVERY_SOURCE_SOCKET"));
            }
            return DhtBackend::open_native_guarded(native.permit.clone(), native.source, &routers, guard)
                .map(Arc::new);
        }
        let private = if routers.is_empty() {
            !super::dht::public_target(SocketAddr::new(self.options.public_ip.unwrap_or(local), 1))
        } else {
            routers.iter().any(|addr| !super::dht::public_target(*addr))
        };
        let peers = (self.options.read_only != Some(true)).then(|| self.scope.peers[usize::from(private)].clone());
        runtime::open_direct(
            local,
            &routers,
            self.options,
            peers,
            guard,
            #[cfg(test)]
            self.open_pause.take(),
        )
    }

    fn load_key(&self) -> Result<()> {
        let mut keys = lock(&self.scope.keys);
        if keys.secret.is_none() {
            keys.secret = Some(
                DiscoverySecret::load(&self.secret, self.network)
                    .map_err(|_| Error::Invalid("DISCOVERY_SECRET_MISSING"))?,
            );
        }
        Ok(())
    }

    fn rotate(&mut self, overlap: u64, outcome: &Outcome, ready: bool) {
        if !ready {
            outcome.rotation_failures.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let now = self.now();
        let mut keys = lock(&self.scope.keys);
        // 写入前撤销两族的在途许可，避免替换成功但确认失败时仍使用旧记录。
        // 即使发布前失败，也只让后续周期在锁内重新取得仍有效的记录。
        keys.revision.fetch_add(1, Ordering::AcqRel);
        if keys
            .secret
            .as_mut()
            .is_some_and(|secret| secret.rotate(now, overlap).is_ok())
        {
            keys.deadline = Some(now.saturating_add(overlap));
        } else {
            outcome.rotation_failures.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn work(&mut self) -> bool {
        let mut actor = None;
        let mut due = self.started;
        let mut retry = 0;
        let mut last_attempt = None;
        loop {
            if self.stopping.load(Ordering::Acquire) {
                break;
            }
            self.deliver_stop();
            let now = self.now();
            self.clock.store(now, Ordering::Release);
            let generation = self.generation.load(Ordering::Acquire);
            let binding = self.revision.load(Ordering::Acquire);
            let local = lock(&self.source).ip();
            let allowed = self.allowed.load(Ordering::Acquire) && self.member_current();
            let fatal = self.backend_fatal();
            if self.binding != binding || actor.is_some_and(|g| g != generation || !allowed || fatal) {
                self.pending_announce = None;
                self.binding = binding;
                actor = None;
                retry = 0;
                last_attempt = None;
                due = Instant::now();
                if !self.close() {
                    return false;
                }
                *lock(&self.status) = FamilyDiagnostics::default();
                if fatal {
                    self.failure(generation, "DHT_NATIVE_IO_FAILED");
                }
            }
            if let Some(local) = local.filter(|_| allowed) {
                let retry_at = lock(&self.status).retry_ms.unwrap_or(0);
                if actor.is_none() && now >= retry_at {
                    lock(&self.status).state = "starting";
                    let opened = self.prepare(local, generation);
                    if !self.current(generation) {
                        if let Ok(backend) = opened
                            && !self.close_backend(backend)
                        {
                            return false;
                        }
                        if self.stopping.load(Ordering::Acquire) {
                            break;
                        }
                        if self.generation.load(Ordering::Acquire) != generation {
                            self.stopping.store(true, Ordering::Release);
                            self.publish(Vec::new(), Some("DISCOVERY_START_REVOKED"));
                            return self.close();
                        }
                        continue;
                    }
                    match opened {
                        Ok(backend) => {
                            *lock(&self.backend) = Some(backend);
                            actor = Some(generation);
                            let mut status = lock(&self.status);
                            status.state = "running";
                            status.retry_ms = None;
                            status.error = None;
                        }
                        Err(error) => {
                            let code = match error {
                                Error::Dht(bee_core::DhtError::BootstrapUnresolved) => "DHT_BOOTSTRAP_UNRESOLVED",
                                Error::Invalid(code) => code,
                                Error::Rpc(failure) => failure.reason(),
                                _ => "DISCOVERY_DHT_OPEN_FAILED",
                            };
                            self.failure(generation, code);
                            if code == "DHT_BOOTSTRAP_UNRESOLVED" {
                                *lock(&self.scope.routers) = None;
                            }
                        }
                    }
                }
            }
            let mut wait = PARK_MS;
            if actor == Some(generation) && self.current(generation) {
                #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
                if std::mem::take(&mut self.forced) {
                    due = Instant::now();
                }
                let current = self.now();
                if self.approval.as_ref().is_some_and(|a| {
                    a.generation != generation
                        || a.epoch != self.permit_epoch.load(Ordering::Acquire)
                        || a.expires <= current
                }) {
                    self.approval = None;
                }
                let mut scheduled = due;
                if last_attempt.is_none() && self.approval.is_some() && self.pending_announce.is_none() {
                    scheduled = Instant::now();
                }
                if let (Some((address, at)), Some(approval)) = (last_attempt, &self.approval)
                    && approval.external != address
                    && retry == 0
                {
                    scheduled = scheduled.min(at);
                }
                if self.recovery_requested.swap(false, Ordering::AcqRel) {
                    scheduled = Instant::now();
                }
                if scheduled <= Instant::now() && (retry == 0 || self.approval.is_none()) {
                    let key = {
                        let keys = lock(&self.scope.keys);
                        self.key_epoch = keys.revision.load(Ordering::Acquire);
                        self.rotation_deadline = keys.deadline;
                        cycle_key(keys.secret.as_ref().expect("loaded"), self.cycles, current)
                    };
                    if let Some(key) = key {
                        self.cycles = self.cycles.wrapping_add(1);
                        self.lookup(generation, key.bytes, last_attempt.map(|(addr, _)| addr));
                        self.pending_announce = Some((generation, key));
                        retry = 0;
                    } else {
                        self.publish_at(generation, Vec::new(), Some("DISCOVERY_SECRET_UNPUBLISHED"));
                    }
                    due = runtime::next_lookup_deadline(
                        scheduled < due,
                        due,
                        Instant::now(),
                        Duration::from_millis(LOOKUP_PERIOD_MS),
                    );
                    for _ in 0..CONTROL_QUEUE {
                        let Ok(command) = self.control.try_recv() else {
                            break;
                        };
                        match self.command(command) {
                            Woke::Stop | Woke::Gone => return self.close(),
                            Woke::Rotate(overlap, outcome) => self.rotate(overlap, &outcome, self.current(generation)),
                            Woke::Timeout => {}
                        }
                    }
                }
                if !self.current(generation) {
                    continue;
                }
                if self.approval.is_none() {
                    self.pending_announce = None;
                    retry = 0;
                }
                if let Some((stamp, key)) = self.pending_announce
                    && let Some(approval) = self.approval.clone()
                    && self.now() >= retry
                {
                    let address = approval.external;
                    let valid = {
                        let keys = lock(&self.scope.keys);
                        self.key_epoch == keys.revision.load(Ordering::Acquire)
                            && self.key_live(keys.secret.as_ref().expect("loaded"), key)
                    };
                    if !valid || self.announce_one(stamp, key, approval, Arc::clone(&self.permit_epoch)) {
                        self.pending_announce = None;
                        retry = 0;
                        if valid {
                            last_attempt = Some((address, Instant::now() + Duration::from_millis(RETRY_MS)));
                        }
                    } else {
                        retry = self.now().saturating_add(100);
                    }
                    lock(&self.status).announce_retry_ms = (retry != 0).then_some(retry);
                }
                if retry != 0 && self.approval.is_some() {
                    wait = wait.min(retry.saturating_sub(self.now()));
                } else {
                    wait = wait.min(due.saturating_duration_since(Instant::now()).as_millis() as u64);
                }
            }
            #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
            if !self.forced {
                self.finish_test_cycle();
            }
            match self.wait(wait) {
                Woke::Stop | Woke::Gone => break,
                Woke::Rotate(overlap, outcome) => {
                    self.rotate(overlap, &outcome, actor == Some(generation) && self.current(generation))
                }
                Woke::Timeout => {}
            }
        }
        self.close()
    }

    fn failure(&mut self, generation: u64, code: &'static str) {
        if code != "DISCOVERY_SECRET_MISSING" {
            self.telemetry.add(crate::telemetry::Counter::DhtBootstrapFailures, 1);
        }
        let mut status = lock(&self.status);
        status.state = if code == "DHT_BOOTSTRAP_UNRESOLVED" {
            "resolution_failed"
        } else {
            "unavailable"
        };
        status.error = Some(code);
        status.retry_ms = Some(self.now().saturating_add(RETRY_MS));
        drop(status);
        self.publish_at(generation, Vec::new(), Some(code));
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

    #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
    fn finish_test_cycle(&mut self) {
        if let Some(id) = self.test_cycle_id.take() {
            let (approval, outcome) = match self.test_cycle_result.take() {
                Some((approval, outcome)) => (Some(approval), outcome),
                None => (None, TestAnnounceOutcome::NotAttempted),
            };
            *lock(&self.test_announce) = Some(TestAnnounceResult { id, approval, outcome });
        }
    }

    /// One blocking lookup of `key`; the rotated-out key takes only its alternate cycle, so both
    /// keys share this single active query and its budget.
    fn lookup(&mut self, generation: u64, key: [u8; 20], previous: Option<SocketAddr>) {
        let backend = lock(&self.backend).as_ref().cloned();
        let Some(backend) = backend else {
            self.publish_at(generation, Vec::new(), Some("DISCOVERY_DHT_CLOSED"));
            return;
        };
        // One query really handed to the actor.
        self.telemetry.add(crate::telemetry::Counter::DhtLookupAttempts, 1);
        #[cfg(all(test, feature = "isolated-kernel-fixture"))]
        let started_ns = lookup_trace_clock_ns();
        lock(&self.status).querying = true;
        let result = runtime::lookup(&backend, key, || self.current(generation));
        lock(&self.status).querying = false;
        #[cfg(all(test, feature = "isolated-kernel-fixture"))]
        let returned_ns = lookup_trace_clock_ns();
        #[cfg(all(test, feature = "isolated-kernel-fixture"))]
        let hints = result.as_ref().map_or(0, Vec::len);
        let found: std::result::Result<Vec<SocketAddr>, &'static str> = match result {
            // 切换地址的查询常常只读到本机上次的公告。向该地址握手会占用
            // 对端唯一的 NeighborAuth 名额，妨碍对端用新地址发起认证。
            Ok(peers) => {
                let own = *lock(&self.scope.own);
                Ok(peers
                    .into_iter()
                    .filter(|addr| Some(*addr) != previous && !own.iter().flatten().any(|a| *a == Some(*addr)))
                    .take(MAX_HINTS)
                    .collect())
            }
            Err(Error::Dht(bee_core::DhtError::Closed)) => Err("DISCOVERY_DHT_CLOSED"),
            Err(Error::Dht(bee_core::DhtError::Busy)) => Err("DISCOVERY_BUSY"),
            Err(Error::Dht(bee_core::DhtError::Cancelled)) => Err("DISCOVERY_LOOKUP_CANCELLED"),
            Err(Error::Dht(bee_core::DhtError::NativeIoFailed)) => Err("DHT_NATIVE_IO_FAILED"),
            Err(Error::Dht(bee_core::DhtError::NativeIoRetry)) => Err("DHT_NATIVE_IO_RETRY"),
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
        if !self.current(generation) || self.key_epoch != lock(&self.scope.keys).revision.load(Ordering::Acquire) {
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

    fn lookup_result(&mut self, generation: u64, found: std::result::Result<Vec<SocketAddr>, &'static str>) -> bool {
        let mut status = lock(&self.status);
        status.sequence = status.sequence.wrapping_add(1);
        status.hints_count = found.as_ref().map_or(0, Vec::len);
        status.error = match &found {
            Ok(hints) if hints.is_empty() => Some("DISCOVERY_LOOKUP_EMPTY"),
            Err(error) => Some(*error),
            _ => None,
        };
        drop(status);
        match found {
            Ok(hints) if hints.is_empty() => {
                // Observation cannot interleave between the retention check and replacement.
                let mut slot = lock(&self.results);
                if self.revision.load(Ordering::Acquire) != self.binding
                    || self.generation.load(Ordering::Acquire) != generation
                {
                    return false;
                }
                let retain = slot.as_ref().is_some_and(|snapshot| {
                    snapshot.generation == generation
                        && !snapshot.hints.is_empty()
                        && (snapshot.observed.is_some_and(|(_, expired)| !expired)
                            || !snapshot.families[1 - self.index].hints.is_empty())
                });
                #[cfg(test)]
                if let Some(barrier) = &self.empty_result_barrier {
                    barrier.wait();
                    barrier.wait();
                }
                // Retention keeps the old batch sequence and TTL; cycle parity is independent.
                self.sequence = slot
                    .as_ref()
                    .map_or(self.sequence, |snapshot| snapshot.sequence.max(self.sequence))
                    .wrapping_add(1);
                if !retain {
                    *slot = Some(Snapshot {
                        sequence: self.sequence,
                        generation,
                        hints,
                        error: Some("DISCOVERY_LOOKUP_EMPTY"),
                        ..Snapshot::default()
                    });
                }
                #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
                if retain {
                    slot.as_mut().expect("retained batch").retained_sequence = self.sequence;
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

    fn key_live(&self, secret: &DiscoverySecret, key: CycleKey) -> bool {
        (!key.rotated && secret.current().is_ok_and(|current| *current.as_bytes() == key.bytes))
            || matches!(secret.previous(self.now()),Ok(Some(previous)) if *previous.as_bytes()==key.bytes)
    }
    #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
    fn announce(&mut self, secret: &DiscoverySecret, generation: u64, key: CycleKey) -> bool {
        !self.key_live(secret, key)
            || self
                .approval
                .clone()
                .is_some_and(|approval| self.announce_one(generation, key, approval, Arc::clone(&self.permit_epoch)))
    }
    fn announce_one(&mut self, generation: u64, key: CycleKey, approval: Approval, epoch: Arc<AtomicU64>) -> bool {
        let now = self.now();
        if approval.generation != generation
            || generation != self.generation.load(Ordering::Acquire)
            || !self.allowed.load(Ordering::Acquire)
            || self.stopping.load(Ordering::Acquire)
            || approval.epoch != epoch.load(Ordering::Acquire)
            || now >= approval.expires
        {
            // A dead approval is dropped once and never revived by a later generation.
            {
                self.approval = None;
            }
            return false;
        }
        let backend = lock(&self.backend).as_ref().cloned();
        let backend = backend.filter(|b| b.local_addr().is_ipv4() == approval.external.is_ipv4());
        let Some(backend) = backend else {
            return false;
        };
        let current = Arc::clone(&self.generation);
        let allowed = Arc::clone(&self.allowed);
        let stopping = Arc::clone(&self.stopping);
        let started = self.started;
        let member = self.native.as_ref().map(|native| Arc::clone(&native.member));
        let expires = if key.rotated {
            approval.expires.min(self.rotation_deadline.unwrap_or(0))
        } else {
            approval.expires
        };
        #[cfg(feature = "connectivity-mapping")]
        let binding = approval.binding.clone();
        #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
        let test_approval = TestApproval {
            generation: approval.generation,
            epoch: approval.epoch,
            external: approval.external,
        };
        let revision = Arc::clone(&self.revision);
        let expected = self.binding;
        let key_revision = Arc::clone(&lock(&self.scope.keys).revision);
        let key_epoch = self.key_epoch;
        lock(&self.status).last_attempt = Some(approval.external);
        lock(&self.scope.own)[self.index][2] = Some(approval.external);
        let guard = Arc::new(move || {
            member_generation_current(&member, &current, approval.generation, &allowed, &stopping)
                && revision.load(Ordering::Acquire) == expected
                && key_revision.load(Ordering::Acquire) == key_epoch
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
        self.telemetry.add(crate::telemetry::Counter::DhtAnnounceAttempts, 1);
        // The approval was captured from this Node's own mapping slot for its own bound socket,
        // so the external tuple *is* the mesh-socket WAN observation. Passing it explicitly keeps
        // a public announcement from relying on the DHT's untrusted KRPC majority vote.
        let outcome = backend.announce_with(key.bytes, approval.external, Some(approval.external.ip()), Some(guard));
        let busy = matches!(outcome, Err(Error::Dht(bee_core::DhtError::Busy)));
        #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
        if self.test_cycle_id.is_some() {
            self.test_cycle_result = Some((
                test_approval,
                match &outcome {
                    Ok(()) => TestAnnounceOutcome::Succeeded,
                    Err(Error::Dht(code @ (bee_core::DhtError::WanMismatch | bee_core::DhtError::WanUnknown))) => {
                        TestAnnounceOutcome::Refused(match code {
                            bee_core::DhtError::WanMismatch => "DHT_WAN_MISMATCH",
                            _ => "DHT_WAN_UNKNOWN",
                        })
                    }
                    Err(error) => TestAnnounceOutcome::Failed(error.to_string()),
                },
            ));
        }
        if outcome.is_ok() {
            self.telemetry.add(crate::telemetry::Counter::DhtAnnounceSuccess, 1);
        }
        // A record that really left this Node stays counted even if the generation moved meanwhile;
        // an already published BEP5 record cannot be retracted, and claiming otherwise would lie.
        if !self.current(generation)
            || self.permit_epoch.load(Ordering::Acquire) != approval.epoch
            || self.key_epoch != lock(&self.scope.keys).revision.load(Ordering::Acquire)
        {
            return true;
        }
        if outcome.is_ok() {
            lock(&self.status).last_published = Some(approval.external);
            lock(&self.scope.own)[self.index][3] = Some(approval.external);
        }
        // Record a coarse refusal class; the exact typed reason stays in the error itself.
        // Domain errors no longer carry stable short codes.
        let error = outcome.err().map(|error| match error {
            Error::Dht(_) => "DHT_ANNOUNCE_FAILED",
            Error::Discovery(_) => "DISCOVERY_ANNOUNCE_FAILED",
            Error::PortMapping(_) => "PORT_MAPPING_ANNOUNCE_FAILED",
            Error::Invalid(code) => code,
            _ => "DISCOVERY_ANNOUNCE_FAILED",
        });
        lock(&self.status).announce_error = error;
        self.publish_announce(generation, error);
        !busy
    }

    fn publish(&mut self, hints: Vec<SocketAddr>, error: Option<&'static str>) {
        let generation = self.generation.load(Ordering::Acquire);
        self.publish_at(generation, hints, error);
    }

    /// Publish for one explicit generation.
    fn publish_at(&mut self, generation: u64, hints: Vec<SocketAddr>, error: Option<&'static str>) {
        let mut slot = lock(&self.results);
        if self.revision.load(Ordering::Acquire) != self.binding
            || generation != self.generation.load(Ordering::Acquire)
        {
            return;
        }
        let snapshot = slot.get_or_insert_with(Snapshot::default);
        if snapshot.generation != generation {
            *snapshot = Snapshot {
                generation,
                ..Default::default()
            };
        }
        self.sequence = self.sequence.max(snapshot.sequence).wrapping_add(1);
        if hints.is_empty() && !snapshot.families[1 - self.index].hints.is_empty() {
            return;
        }
        snapshot.families[self.index] = Batch {
            hints,
            observed: None,
            deadline: Some(Instant::now() + Duration::from_millis(HINT_TTL_MS)),
        };
        snapshot.merge();
        snapshot.sequence = self.sequence;
        snapshot.error = error;
        snapshot.observed = None;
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
    /// 收到批准后由工作循环判断外部地址是否变化。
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
            Command::Wake => Woke::Timeout,
            Command::Rotate(overlap, outcome) => Woke::Rotate(overlap, outcome),
            Command::ReplaceSeeds(seeds) => {
                if self.seeds != seeds {
                    self.seeds = seeds;
                }
                Woke::Timeout
            }
            Command::Approve(approval) => {
                let mut own = lock(&self.scope.own);
                let slots = &mut own[self.index];
                if slots[0] != Some(approval.external) {
                    slots[1] = slots[0];
                    slots[0] = Some(approval.external);
                }
                self.approval = Some(approval);
                Woke::Timeout
            }
            Command::Revoke => {
                self.approval = None;
                Woke::Timeout
            }
            #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
            Command::Cycle => {
                self.forced = true;
                Woke::Timeout
            }
            #[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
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
        let closed = runtime::close_backend(&backend);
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
    backend.is_none_or(|b| runtime::request_stop(b))
}
impl Snapshot {
    fn trim(&mut self, now: u64) {
        let mut changed = false;
        for batch in &mut self.families {
            if !batch.hints.is_empty()
                && (now.saturating_sub(*batch.observed.get_or_insert(now)) >= HINT_TTL_MS
                    || batch.deadline.is_some_and(|at| at <= Instant::now()))
            {
                *batch = Batch::default();
                changed = true;
            }
        }
        if changed {
            self.merge();
        }
    }
    fn merge(&mut self) {
        self.hints.clear();
        for offset in 0..MAX_HINTS {
            for batch in &self.families {
                if let Some(addr) = batch.hints.get(offset)
                    && !self.hints.contains(addr)
                {
                    self.hints.push(*addr);
                }
                if self.hints.len() == MAX_HINTS {
                    for batch in &mut self.families {
                        batch.hints.retain(|addr| self.hints.contains(addr));
                    }
                    return;
                }
            }
        }
    }
}
pub(super) fn prefix_of(address: SocketAddr) -> [u8; 9] {
    let mut prefix = [0; 9];
    match address.ip() {
        std::net::IpAddr::V4(ip) => prefix[1..4].copy_from_slice(&ip.octets()[..3]),
        std::net::IpAddr::V6(ip) => {
            prefix[0] = 1;
            prefix[1..].copy_from_slice(&ip.octets()[..8]);
        }
    }
    prefix
}

pub(super) fn own_tuple(own: &[SocketAddr], address: SocketAddr) -> bool {
    // Only this Node's exact bound tuples are skipped: another Node on the same host keeps its own
    // port and stays a legitimate target.
    own.contains(&address)
}

fn lock<T>(slot: &Mutex<T>) -> MutexGuard<'_, T> {
    slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Node {
    pub(crate) fn preflight_discovery_seeds(
        &self,
        seeds: &DiscoverySeeds,
        wall: u64,
        now: u64,
    ) -> Result<(bee_core::membership::Members, Vec<NodeId>)> {
        if seeds.network() != self.trust.network || seeds.owner() != self.id() {
            return Err(Error::Store(bee_core::StoreError::DiscoverySeedsContext));
        }
        let state = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?;
        state.authorization.ensure_healthy()?;
        state.members.get(&self.id(), wall, now)?;
        let mut staged = state.members.clone();
        let mut ids = Vec::with_capacity(seeds.tickets().len());
        for ticket in seeds.tickets() {
            let id = bee_core::identity::node_id(&ticket.claims.subject);
            state.preflight_member_ticket(ticket, &mut staged, self.trust.members.contains_key(&id), wall, now)?;
            staged.get(&id, wall, now)?;
            ids.push(id);
        }
        if self.management_plane.is_some() || self.access_gate.management_view.is_some() {
            let view = self.authorized_config()?;
            let at = self
                .access_gate
                .management_view
                .as_ref()
                .map_or(wall, |view| view.wall_at(Some(now)).max(wall));
            for id in std::iter::once(self.id()).chain(ids.iter().copied()) {
                if view.member(&id, at).is_none() {
                    return Err(Error::Rpc(RpcFailure::NotAuthorized));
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
        for ticket in seeds.tickets().iter().cloned() {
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
    /// Refused unless the Node is a real HopAuth member with a selected UDP source and — when a
    /// management plane is present — its committed connectivity policy allows lookups and the
    /// view is healthy. Name resolution, the record, the DHT actor
    /// and every query stay on the blocking thread. Success means the worker was started, not that
    /// resolution or bootstrap succeeded; subsequent failures appear in diagnostics.
    ///
    /// `Config::announce` only opts in the local side: the worker publishes nothing unless the host
    /// captures a fresh mapping answer of this Node's own socket and the committed policy is
    /// strictly `DhtMode::Announce`.
    pub fn enable_discovery(&mut self, config: Config, runtime: &tokio::runtime::Handle) -> Result<()> {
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
    ) -> Result<(Sources, Config, Option<NativeContext>)> {
        if self.discovery.is_some() {
            return Err(Error::Invalid("DISCOVERY_ENABLED"));
        }
        if self.discovery_cleanup.is_some() {
            return Err(Error::Discovery(bee_core::DiscoveryError::CleanupPending));
        }
        if !self.transports.require_hop_auth || self.transports.tcp_only {
            return Err(Error::Discovery(bee_core::DiscoveryError::Unsupported));
        }
        #[cfg(target_os = "linux")]
        let (local, native) = if let Some(permit) = &self.native_io.native {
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
                return Err(Error::Discovery(bee_core::DiscoveryError::Unsupported));
            }
            permit.check()?;
            // 先核对引导和绑定的地址族，不能让无效输入触发受控套接字的许可撤销。
            if let Some(index) = config.source_socket {
                let mesh = self
                    .transports
                    .sockets
                    .get(index)
                    .ok_or(Error::Invalid("DISCOVERY_SOURCE_SOCKET"))?
                    .local_addr()?;
                if !config.bootstrap.iter().any(|addr| addr.is_ipv4() == mesh.is_ipv4()) {
                    return Err(Error::Invalid("DISCOVERY_SOURCE_SOCKET"));
                }
            }
            let (local, source) = self.discovery_native_source(permit, config.source_socket)?;
            for target in &config.bootstrap {
                permit.core().check_dht_endpoint(*target)?;
            }
            let now = self.native_member_now(0);
            let member = self.native_member_fence(now, 0)?;
            (
                self.discovery_sources(config.source_socket, Some(local.is_ipv6()))?,
                Some(NativeContext {
                    permit: permit.clone(),
                    source,
                    member: Arc::new(Mutex::new(member)),
                }),
            )
        } else {
            (
                self.discovery_sources(config.source_socket, config.source_family())?,
                None,
            )
        };
        #[cfg(windows)]
        let (local, native) = {
            if self.native_io.native.is_some() {
                return Err(Error::Discovery(bee_core::DiscoveryError::Unsupported));
            }
            if let Some(index) = config.source_socket
                && config.options.declared_source_socket != Some(index)
                && self.transports.sockets.get(index).is_none()
            {
                return Err(Error::Invalid("DISCOVERY_SOURCE_SOCKET"));
            }
            (
                self.discovery_sources(config.source_socket, config.source_family())?,
                None,
            )
        };
        if !local.iter().any(|s| s.ip().is_some()) && !(cfg!(windows) && local.contains(&Source::Missing)) {
            return Err(Error::Invalid("DISCOVERY_SOURCE_SOCKET"));
        }
        config.validate(trust, self.id())?;
        let at = if native.is_some() {
            self.native_member_now(0)
        } else {
            self.access_gate.management_view.as_ref().map_or(0, |view| view.now)
        };
        if !self.discovery_permitted(at)
            || (native.is_some()
                && !self
                    .discovery_gate(at)
                    .is_some_and(|(healthy, dht)| policy_allows(healthy, dht)))
        {
            return Err(Error::Rpc(RpcFailure::DiscoveryPolicyDenied));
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
            return self.discovery_cleanup.clone().unwrap_or_else(|| DiscoveryCleanup {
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
        if let Some(discovery) = &self.discovery {
            let failures = discovery
                .completion
                .outcome
                .rotation_failures
                .swap(0, Ordering::Relaxed);
            self.report_rotation_failures(failures);
        }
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
        let failures = cleanup.completion.outcome.rotation_failures.swap(0, Ordering::Relaxed);
        self.report_rotation_failures(failures);
        if let Some(code) = diagnostic {
            self.stats.control_errors += 1;
            self.record_drop_code(code, 1);
        }
        if let Some(outcome) = outcome {
            if let Err(error) = outcome {
                self.stats.control_errors += 1;
                self.record_drop(error);
            }
            self.discovery_cleanup = None;
        }
    }

    fn report_rotation_failures(&mut self, failures: u64) {
        if failures != 0 {
            self.stats.control_errors = self.stats.control_errors.saturating_add(failures);
            self.telemetry
                .add(crate::telemetry::Counter::DiscoveryRotationFailures, failures);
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
            self.discovery.as_ref().is_some_and(|discovery| discovery.announce)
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
    pub fn discovery_local_addr(&self) -> Option<SocketAddr> {
        self.discovery.as_ref()?.local_addr()
    }

    pub(crate) fn discovery_family_diagnostics(&self, ipv6: bool) -> Option<FamilyDiagnostics> {
        let discovery = self.discovery.as_ref()?;
        let family = &discovery.families[usize::from(ipv6)];
        let mut diag = lock(&family.status).clone();
        diag.generation = family.revision.load(Ordering::Acquire);
        diag.local = family.local_addr();
        match *lock(&family.source) {
            Source::Disabled => diag.state = "not_configured",
            Source::Missing => diag.state = "no_listener",
            Source::Ambiguous => diag.state = "ambiguous_source",
            Source::Bound { local, .. } => {
                diag.source = Some(local);
                if !discovery.is_allowed() {
                    diag.state = "unavailable";
                } else if diag.state.is_empty() {
                    diag.state = "starting";
                }
            }
        }
        let now = elapsed(discovery.started);
        diag.retry_ms = diag.retry_ms.map(|at| at.saturating_sub(now));
        diag.announce_retry_ms = diag.announce_retry_ms.map(|at| at.saturating_sub(now));
        diag.permit_ms = family
            .approved
            .filter(|(_, _, expires)| *expires > now && family.queued)
            .map(|(_, _, expires)| expires - now);
        Some(diag)
    }
    /// Queue a secret rotation; the worker alone touches the record.
    ///
    /// The window is validated here so an out-of-range value never reaches the worker.
    pub fn rotate_discovery_secret(&mut self, overlap_ms: u64) -> Result<()> {
        if overlap_ms > super::DISCOVERY_OVERLAP_MS_MAX {
            return Err(bee_core::DecodeError::OutOfRange {
                field: "discovery secret overlap milliseconds",
                actual: overlap_ms,
            }
            .into());
        }
        let Some(discovery) = self.discovery.as_mut() else {
            return Err(Error::Discovery(bee_core::DiscoveryError::Disabled));
        };
        discovery
            .control()
            .try_send(Command::Rotate(overlap_ms, Arc::clone(&discovery.completion.outcome)))
            .map_err(|error| match error {
                TrySendError::Full(_) => Error::Discovery(bee_core::DiscoveryError::QueueFull),
                TrySendError::Disconnected(_) => Error::Discovery(bee_core::DiscoveryError::WorkerGone),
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
            .ok_or(Error::Discovery(bee_core::DiscoveryError::Disabled))?;
        if !discovery.dynamic_seeds {
            return Err(Error::Invalid("DISCOVERY_SEEDS_PINNED"));
        }
        if discovery.seeds != seeds {
            discovery
                .control()
                .try_send(Command::ReplaceSeeds(seeds.clone()))
                .map_err(|error| match error {
                    TrySendError::Full(_) => Error::Discovery(bee_core::DiscoveryError::QueueFull),
                    TrySendError::Disconnected(_) => Error::Discovery(bee_core::DiscoveryError::WorkerGone),
                })?;
            discovery.seeds = seeds;
        }
        Ok(discovery.seeds.len())
    }

    /// One bounded poll of the published batch and of the host's own announcement decision; never
    /// fails the surrounding poll.
    pub(crate) fn discovery_tick(&mut self, wall: u64, now: u64) -> Result<()> {
        self.reap_discovery();
        let now = if self.native_io.native.is_some() {
            self.native_member_now(now)
        } else {
            now
        };
        let lease = self
            .native_io
            .native
            .as_ref()
            .map(|_| self.native_member_fence(now, wall));
        let permitted = if let Some(lease) = &lease {
            native_participation_allows(
                self.discovery_gate(now),
                lease
                    .as_ref()
                    .map(|_| ())
                    .map_err(|_| Error::Rpc(RpcFailure::NotAuthorized)),
            )
        } else {
            self.discovery_permitted(now)
        };
        if self.discovery.as_ref().is_some_and(|discovery| discovery.dynamic_seeds) {
            // A full queue leaves the previous set in place and retries on the next tick.
            let _ = self.refresh_discovery_seeds();
        }
        let Some(mut discovery) = self.discovery.take() else {
            return Ok(());
        };
        let permitted = permitted && lease.is_none_or(|lease| lease.is_ok_and(|fence| discovery.refresh_member(fence)));
        if !permitted {
            // One withdrawal per policy change, not per poll: the generation is a hint watermark and
            // voids the approval as well, so no separate revoke command is needed here.
            if discovery.allowed.load(Ordering::Acquire) {
                discovery.withdraw();
            }
        } else {
            discovery.allow();
            for index in 0..2 {
                #[cfg(feature = "connectivity-mapping")]
                let candidate = {
                    let ip = lock(&discovery.families[index].source).ip();
                    ip.and_then(|ip| self.discovery_announcement(&discovery, now, ip))
                };
                #[cfg(not(feature = "connectivity-mapping"))]
                let candidate = None;
                discovery.approve(index, now, candidate, &mut self.discovery_announcement_windows[index]);
            }
            let generation = discovery.generation.load(Ordering::Acquire);
            discovery.admission.recovery.observe(
                self,
                &discovery.seeds,
                discovery.families.each_ref().map(|f| &f.control),
                now,
            );
            // Cancellation and collision resolution remove the half-open without remote failure.
            for ((peer, address), attempt) in &mut discovery.admission.attempts {
                if let Some((id, started_generation)) = attempt.inflight {
                    let current = started_generation == generation
                        && self.session_engine.handshakes.get(&id).is_some_and(|handshake| {
                            handshake.mode == bee_core::session::Mode::NeighborAuth
                                && handshake.initiator
                                && handshake.peer == *peer
                                && handshake.address == Some(*address)
                        });
                    if !current {
                        attempt.inflight = None;
                        attempt.inflight_socket = None;
                    }
                }
                if let Some((authenticated_generation, socket, epoch, until)) = attempt.authenticated {
                    let valid = authenticated_generation == generation
                        && until > now
                        && self.neighbor_epoch(*peer) == Some(epoch)
                        && self.transports.neighbors.get(peer).is_some_and(|neighbor| {
                            neighbor
                                .validated
                                .get(&(socket, *address))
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
                    !self.session_engine.handshakes.values().any(|handshake| {
                        handshake.mode == bee_core::session::Mode::NeighborAuth && handshake.peer == *peer
                    })
                })
                .collect();
            if let Some((error, hints)) = discovery.take_available(now, &available) {
                let healthy = discovery
                    .seeds
                    .iter()
                    .any(|seed| self.neighbor_epoch(*seed).is_some() && self.endpoint(*seed, now, None).is_ok());
                if let Some(code) = error
                    && !(healthy && matches!(code, "DISCOVERY_LOOKUP_EMPTY" | "DISCOVERY_ADMISSION_EXHAUSTED"))
                {
                    self.stats.control_errors += 1;
                    self.record_drop_code(code, 1);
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
                                        self.record_drop_code("DISCOVERED_NEIGHBOR_BAD_ADDRESS", 1);
                                    }
                                    continue;
                                }
                                match self.begin_discovered_neighbor(seed, address, wall, now) {
                                    Ok(id) => {
                                        let generation = discovery.generation.load(Ordering::Acquire);
                                        if let Some(handshake) = self.session_engine.handshakes.get(&id)
                                            && handshake.initiator
                                            && handshake.mode == bee_core::session::Mode::NeighborAuth
                                            && handshake.peer == seed
                                            && handshake.address == Some(address)
                                        {
                                            discovery.admission.started(seed, address, id, generation);
                                            discovery.admission.recovery.log_dial(seed, address, now, "started");
                                            if let Some(attempt) =
                                                discovery.admission.attempts.get_mut(&(seed, address))
                                            {
                                                attempt.inflight_socket = Some(handshake.socket);
                                            }
                                        }
                                    }
                                    Err(Error::Invalid("HOP_HANDSHAKE_BUSY"))
                                    | Err(Error::Discovery(bee_core::DiscoveryError::AlreadyActive)) => {
                                        // No new dial started, so the reserved admission attempt is
                                        // returned instead of spending one of the three tries.
                                        discovery.admission.refund(seed, address, now);
                                    }
                                    Err(error) => {
                                        // A published pair the Node really refused, counted once
                                        // per attempt while the diagnosis below stays deduplicated.
                                        self.telemetry
                                            .add(crate::telemetry::Counter::DiscoveryCandidatesRejected, 1);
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
            .transports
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
        let address = endpoint.1;
        let generation = discovery.generation.load(Ordering::Acquire);
        let Some(attempt) = discovery.admission.attempts.get_mut(&(peer, address)) else {
            return;
        };
        if attempt.inflight != Some((id, generation)) {
            return;
        }
        let (arrival, udp_arrival) = arrival;
        let authenticated = udp_arrival && attempt.inflight_socket == Some(endpoint.0) && arrival == Some(endpoint);
        attempt.inflight = None;
        attempt.inflight_socket = None;
        attempt.failure = None;
        attempt.touch(now);
        if authenticated {
            attempt.authenticated = validated_until.map(|until| (generation, endpoint.0, epoch, until));
            self.telemetry
                .add(crate::telemetry::Counter::DiscoveryCandidatesAuthenticated, 1);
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
            || !self.session_engine.hop_keys.contains_key(&(peer, epoch))
            || !self
                .transports
                .sockets
                .get(endpoint.0)
                .and_then(|socket| socket.local_addr().ok())
                .is_some_and(|address| address.is_ipv4() == endpoint.1.is_ipv4())
            || !self
                .transports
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
        let address = endpoint.1;
        let generation = discovery.generation.load(Ordering::Acquire);
        discovery
            .admission
            .attempts
            .get(&(peer, address))
            .and_then(|attempt| attempt.authenticated)
            .is_some_and(|(owner_generation, socket, owner_epoch, until)| {
                owner_generation == generation && socket == endpoint.0 && owner_epoch == epoch && until > now
            })
    }

    /// Tuple or hop withdrawal invalidates the provenance, never a Neighbor or Path itself.
    pub(crate) fn discovery_forget_transport(&mut self, peer: NodeId, socket: Option<usize>) {
        forget_transport(&mut self.discovery, Some(peer), socket);
    }

    /// Native discovery needs the exact socket, not just its IP, to check the owned FD and select
    /// the separately registered DHT source. Only inspect other sockets when no index was named.
    #[cfg(target_os = "linux")]
    fn discovery_native_source(
        &self,
        permit: &crate::permit::HostPermit,
        declared: Option<usize>,
    ) -> Result<(IpAddr, SocketAddr)> {
        let socket = match declared {
            Some(index) => self
                .transports
                .sockets
                .get(index)
                .ok_or(Error::Invalid("DISCOVERY_SOURCE_SOCKET"))?,
            None => {
                let mut sockets = self.transports.sockets.iter();
                let first = sockets.next().ok_or(Error::Invalid("DISCOVERY_SOURCE_SOCKET"))?;
                if sockets.next().is_some() {
                    return Err(Error::Invalid("DISCOVERY_SOURCE_SOCKET"));
                }
                first
            }
        };
        let mesh = crate::native::check_udp_socket(permit, socket)?;
        Ok((mesh.ip(), permit.core().dht_source_for_mesh(mesh)?))
    }

    pub(crate) fn refresh_discovery_source(&mut self) {
        let Some(current) = &self.discovery else {
            return;
        };
        #[cfg(target_os = "linux")]
        if self.native_io.native.is_some() {
            return;
        }
        let sources = self
            .discovery_sources(current.source_socket, current.source_family)
            .unwrap_or([Source::Missing; 2]);
        let discovery = self.discovery.as_mut().expect("checked");
        for (index, source) in sources.into_iter().enumerate() {
            let family = &mut discovery.families[index];
            let mut slot = lock(&family.source);
            if *slot == source {
                continue;
            }
            family.revision.fetch_add(1, Ordering::AcqRel);
            family.request_stop();
            *slot = source;
            drop(slot);
            family.revoke();
            if let Some(snapshot) = lock(&discovery.results).as_mut() {
                snapshot.families[index] = Batch::default();
                snapshot.merge();
            }
            let _ = family.control.try_send(Command::Wake);
        }
    }
    fn discovery_sources(&self, declared: Option<usize>, family: Option<bool>) -> Result<Sources> {
        let mut listeners = Vec::new();
        for (index, socket) in self.transports.sockets.slots() {
            if declared.is_none_or(|id| id == index) && self.transports.udp_available(index) {
                listeners.push((index, socket.local_addr()?, socket.generation()));
            }
        }
        Ok(std::array::from_fn(|index| {
            let ipv6 = index == 1;
            if family.is_some_and(|f| f != ipv6)
                || !cfg!(windows)
                    && declared.is_some()
                    && listeners.first().is_some_and(|(_, addr, _)| addr.is_ipv6() != ipv6)
            {
                Source::Disabled
            } else {
                runtime::select_source(&listeners, declared, ipv6)
            }
        }))
    }
    /// The one external mesh tuple this tick may announce, with its own deadline in this Node's
    /// clock; the worker converts it into its own domain.
    ///
    /// The answer is read from this Node's single mapping slot, so its external port is the one the
    /// gateway granted for this exact bound socket — never a caller port, the DHT socket, a TUN or an
    /// administrative endpoint. Nothing here creates a verified tuple: a mapping stays an
    /// unverified hint.
    #[cfg(feature = "connectivity-mapping")]
    fn discovery_announcement(&mut self, discovery: &Discovery, now: u64, source: IpAddr) -> Option<Candidate> {
        let Some(observation) = self.port_mapping_observation().filter(|fact| {
            source == *fact.local.ip() && discovery.source_socket.is_none_or(|index| index == fact.socket)
        }) else {
            return self.observed_on(discovery, now, source);
        };
        // The answer belongs to one exact socket tuple; a rebound or replaced tuple is not this
        // Node's mesh endpoint any more.
        let exact = self
            .transports
            .sockets
            .get(observation.socket)
            .and_then(|socket| socket.local_addr().ok())
            == Some(SocketAddr::V4(observation.local));
        let policy = self.discovery_gate(now);
        // A policy record never outlives its member term, so neither does an approval.
        let member = self.access_gate.management_view.as_ref().is_none_or(|view| {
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
        let native = if self.native_io.native.is_some() {
            Some(state.announcement_owner()?)
        } else {
            None
        };
        let deadline = self.discovery_member_deadline(now, observation.validation_deadline_ms)?;
        announce_candidate(gate, Some((observation.external, deadline)), now).map(|external| Candidate {
            mapping_generation: observation.generation,
            observed_ms: observation.observed_ms,
            revision,
            socket: observation.socket,
            local: observation.local.into(),
            external: external.into(),
            deadline,
            binding: Some(BindingFence {
                reader,
                expected_revision,
                #[cfg(target_os = "linux")]
                native,
                _source: None,
                socket: self
                    .transports
                    .sockets
                    .get(observation.socket)
                    .map(|socket| socket.lifetime()),
                policy: self.discovery_policy_fence(),
            }),
        })
    }

    #[cfg(feature = "connectivity-mapping")]
    fn discovery_member_deadline(&self, now: u64, mut deadline: u64) -> Option<u64> {
        self.check_member_lease(self.id(), now, false).ok()?;
        if let Some(state) = &self.enrollment {
            let wall = self
                .access_gate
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
            deadline = deadline.min(now.saturating_add(remaining.saturating_sub(1).min(wall_remaining)));
        }
        if let Some(view) = &self.access_gate.management_view {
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
        self.access_gate.management_view.as_ref().map(|view| PolicyFence {
            ready: Arc::clone(&view.ready),
            version: Arc::clone(&view.version),
            expected: view.version.load(Ordering::Acquire),
        })
    }

    #[cfg(feature = "connectivity-mapping")]
    fn observed_on(&mut self, discovery: &Discovery, now: u64, ip: IpAddr) -> Option<Candidate> {
        // Native policy has not declared this external tuple; do not widen its authority.
        if self.native_io.native.is_some() || !discovery.announce || !managed_announce_allows(self.discovery_gate(now))
        {
            return None;
        }
        let index = match discovery.source_socket {
            Some(index) => index,
            None => {
                let mut sockets = self
                    .transports
                    .sockets
                    .slots()
                    .filter(|(_, socket)| socket.local_addr().is_ok_and(|a| a.ip() == ip));
                let index = sockets.next()?.0;
                if sockets.next().is_some() {
                    return None;
                }
                index
            }
        };
        let socket = self.transports.sockets.get(index)?;
        let local = socket.local_addr().ok()?;
        let generation = socket.generation();
        let lifetime = socket.lifetime();
        let observations: Vec<_> = self
            .stun_observations(now)
            .into_iter()
            .filter(|fact| {
                fact.socket as usize == index
                    && fact.generation == generation
                    && fact.local_addr == local
                    && fact.expires_at > now
            })
            .collect();
        let reflections = self.bootstrap_observations(now);
        let candidate = if let Some(endpoint) = discovery.public_endpoint {
            if endpoint.is_ipv4() != local.is_ipv4() {
                return None;
            }
            let bind_match = endpoint == local && super::dht::public_target(local);
            let stun = observations
                .iter()
                .filter(|fact| fact.external_addr.ip() == endpoint.ip())
                .max_by_key(|fact| fact.expires_at)
                .map(|fact| (fact.observed_at, fact.expires_at));
            let reflection = reflections
                .iter()
                .filter(|fact| {
                    fact.socket == index
                        && fact.generation == generation
                        && fact.local_addr == local
                        && fact.external_addr.ip() == endpoint.ip()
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
            let external = crate::stun::consistent_mapping(&observations)?;
            if external.port() != local.port()
                || reflections.iter().any(|fact| {
                    fact.socket == index
                        && fact.generation == generation
                        && fact.local_addr == local
                        && fact.external_addr != external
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
        if self.management_plane.is_none() && self.access_gate.management_view.is_none() {
            return None;
        }
        let Some(view) = &self.access_gate.management_view else {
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
        if self.trust.member(&self.id()).is_err() || self.check_member_lease(self.id(), now, false).is_err() {
            return false;
        }
        if self.native_io.native.is_some() {
            let now = self.native_member_now(now);
            let member = self.native_member_fence(now, 0).map(|_| ());
            native_participation_allows(self.discovery_gate(now), member)
        } else {
            managed_policy_allows(self.discovery_gate(now))
        }
    }
}

/// Tuple or hop withdrawal invalidates provenance before a new transport is published.
pub(crate) fn forget_transport(discovery: &mut Option<Discovery>, peer: Option<NodeId>, socket: Option<usize>) {
    let Some(discovery) = discovery.as_mut() else {
        return;
    };
    for ((owner, _), attempt) in &mut discovery.admission.attempts {
        if peer.is_none_or(|peer| *owner == peer)
            && attempt
                .authenticated
                .is_some_and(|(_, old_socket, _, _)| socket.is_none_or(|socket| socket == old_socket))
        {
            attempt.authenticated = None;
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "announce_tests.rs"]
mod announce_tests;

/// A tiny budget needs no public option: the private `wait_for` is enough to prove the bound, and
/// the ticket is built here so no production entry point is widened for tests.
#[cfg(all(test, target_os = "linux"))]
mod wait_tests;

#[cfg(all(test, target_os = "linux"))]
mod rebind_proof_tests {
    use super::*;
    use crate::connectivity::discovery_tests::{Scratch, protected_key};
    use crate::{PmtuLimit, PmtuSent, experiment};
    use std::net::UdpSocket;

    #[test]
    fn successful_rebind_revokes_pmtu_and_discovery_source_proofs_together() -> Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
        let scratch = Scratch::new()?;
        let mut nodes = experiment::setup_hop(2, &[(0, 1)], true)?;
        experiment::session(&mut nodes, 0, 1, 0)?;
        let path = experiment::path(&mut nodes, &[0, 1], 0)?;
        let source = nodes[0].id();
        let old_address = nodes[0].addresses()?[0];
        assert!(old_address.is_ipv4());
        let _key = protected_key(&scratch, nodes[1].trust.network)?;
        nodes[1].enable_discovery(
            Config {
                secret: scratch.record(),
                seeds: vec![source],
                bootstrap: Vec::new(),
                bootstrap_names: Vec::new(),
                options: Default::default(),
                source_socket: None,
                announce: false,
            },
            runtime.handle(),
        )?;
        let epoch = nodes[1].neighbor_epoch(source).expect("authenticated neighbor");
        let endpoint = nodes[1].ready_data_endpoint(source, 0, Some(false))?;
        let sibling = nodes[1].ready_data_endpoint(source, 0, Some(true))?;
        let sibling_key = nodes[1]
            .udp_pmtu_key(source, sibling, 0)
            .expect("validated sibling UDP tuple");
        let key = nodes[1].udp_pmtu_key(source, endpoint, 0).expect("validated UDP tuple");
        nodes[1].transports.pmtu_egress.insert(
            (source, endpoint),
            PmtuLimit {
                key,
                limit: 1190,
                valid_until: 60_000,
            },
        );
        nodes[1].transports.pmtu_sent.push_back(PmtuSent {
            key,
            sent_at: 1_000,
            len: 1200,
            quote: [0; crate::native::PMTU_QUOTE_LEN],
        });
        nodes[1].transports.pmtu_sent.push_back(PmtuSent {
            key: sibling_key,
            sent_at: 1_000,
            len: 1200,
            quote: [0x5a; crate::native::PMTU_QUOTE_LEN],
        });
        let discovery = nodes[1].discovery.as_mut().expect("enabled discovery");
        let generation = discovery.generation.load(Ordering::Acquire);
        discovery.admission.attempts.insert(
            (source, old_address),
            Attempt {
                authenticated: Some((generation, endpoint.socket, epoch, 60_000)),
                ..Attempt::default()
            },
        );
        assert_eq!(nodes[1].observed_udp_limit(source, endpoint, 0), Some(1190));
        assert!(
            nodes[1].discovery.as_ref().unwrap().admission.attempts[&(source, old_address)]
                .authenticated
                .is_some()
        );

        let replacement = UdpSocket::bind(("127.0.0.1", 0))?;
        replacement.set_nonblocking(true)?;
        nodes[0].transports.sockets[0] = replacement.into();
        let frame = experiment::ipv4(&[0x5a; 880]);
        nodes[0].send_ip(path, &frame, 8, Some(false), 1_000)?;
        nodes[1].poll(experiment::WALL + 1, 1_000)?;
        nodes[0].poll(experiment::WALL + 1, 1_000)?;
        nodes[1].poll(experiment::WALL + 1, 1_000)?;

        assert_eq!(nodes[1].stats.rebind_commits, 1);
        assert!(!nodes[1].transports.pmtu_egress.contains_key(&(source, endpoint)));
        assert!(nodes[1].transports.pmtu_sent.iter().all(|sent| sent.key != key));
        assert!(
            nodes[1]
                .transports
                .pmtu_sent
                .iter()
                .any(|sent| { sent.key == sibling_key && sent.quote == [0x5a; crate::native::PMTU_QUOTE_LEN] })
        );
        assert_eq!(
            nodes[1].discovery.as_ref().unwrap().admission.attempts[&(source, old_address)].authenticated,
            None
        );
        runtime.block_on(nodes[1].disable_discovery())?;
        Ok(())
    }
}
