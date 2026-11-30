//! Fixed-shape local telemetry: bounded counters, gauges, drop classes, claim
//! phases and fixed-bucket histograms behind relaxed atomics, plus an immutable snapshot.
//!
//! Every label is one of six closed enums, so no Node, Path, Session, Op, token, Cookie,
//! Ticket, address, DiscoveryKey or secret ever becomes a metric label and cardinality is fixed
//! by construction.
//! Recording is a local collection switch only: each write operation checks it once. An operation
//! that already saw collection enabled may finish after it is turned off. The switch never touches
//! the Node/Path safety budgets or the accounting `Node::Stats` already keeps.
//! It also never resets accumulated history, so re-enabling continues from the old totals.
use bee_core::transport::TransportKind;
use std::sync::atomic::{AtomicU64, Ordering};

/// Monotone counters. `ALL` is the one source of index order and names.
#[repr(usize)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Counter {
    PacketsSent,
    BytesSent,
    PacketsReceived,
    BytesReceived,
    TcpEnqueued,
    TcpEnqueuedBytes,
    DeliveredPackets,
    DeliveredBytes,
    ForwardedPackets,
    PathQualityMoves,
    ConfigSubmitAccepted,
    ConfigSubmitRejected,
    ConfigCommitted,
    IpConflicts,
    HopAuthFailures,
    ReplayRejects,
    RebindProbeStarted,
    RebindProbeSucceeded,
    /// Logical SDK create/renew tasks started, not wire RPC attempts.
    PortMappingAttempts,
    /// Accepted SDK create-task successes, not API enables or external reachability.
    PortMappingSuccess,
    /// Accepted SDK renewal-task successes, including the same external tuple.
    PortMappingRenewSuccess,
    PortMappingGatewayChanged,
    /// Mapping answers contradicting this slot's local tuple, not all gateway refusals.
    PortMappingConflicts,
    DhtLookupAttempts,
    DhtAnnounceAttempts,
    DhtAnnounceSuccess,
    DhtBootstrapFailures,
    /// Node-refused selected discovery pairs, not all filtered raw addresses or cooldowns.
    DiscoveryCandidatesRejected,
    /// This Node's exact discovery-origin NeighborAuth attempts that reached mutual READY.
    DiscoveryCandidatesAuthenticated,
    /// Source Path READY received via its discovery-authenticated UDP4 first hop; not DATA use.
    CandidateToPathSuccess,
    /// A source-side READY made a single-hop path usable.
    DirectSuccess,
    /// The flow's active path left a dead single-hop path for a relayed one.
    RelayFallback,
    /// The flow's active path moved to a different hop sequence, whatever the reason.
    PathSwitches,
    /// Initiator half-open handshakes that reached their deadline.
    DialTimeouts,
    /// Calls to the Node mapping enable API, including refused calls.
    PortMappingEnableAttempts,
    /// Enable calls that created a local client, not gateway successes.
    PortMappingEnableAccepted,
}

impl Counter {
    pub const ALL: [Self; 36] = [
        Self::PacketsSent,
        Self::BytesSent,
        Self::PacketsReceived,
        Self::BytesReceived,
        Self::TcpEnqueued,
        Self::TcpEnqueuedBytes,
        Self::DeliveredPackets,
        Self::DeliveredBytes,
        Self::ForwardedPackets,
        Self::PathQualityMoves,
        Self::ConfigSubmitAccepted,
        Self::ConfigSubmitRejected,
        Self::ConfigCommitted,
        Self::IpConflicts,
        Self::HopAuthFailures,
        Self::ReplayRejects,
        Self::RebindProbeStarted,
        Self::RebindProbeSucceeded,
        Self::PortMappingAttempts,
        Self::PortMappingSuccess,
        Self::PortMappingRenewSuccess,
        Self::PortMappingGatewayChanged,
        Self::PortMappingConflicts,
        Self::DhtLookupAttempts,
        Self::DhtAnnounceAttempts,
        Self::DhtAnnounceSuccess,
        Self::DhtBootstrapFailures,
        Self::DiscoveryCandidatesRejected,
        Self::DiscoveryCandidatesAuthenticated,
        Self::CandidateToPathSuccess,
        Self::DirectSuccess,
        Self::RelayFallback,
        Self::PathSwitches,
        Self::DialTimeouts,
        Self::PortMappingEnableAttempts,
        Self::PortMappingEnableAccepted,
    ];
    pub const COUNT: usize = Self::ALL.len();

    pub fn name(self) -> &'static str {
        match self {
            Self::PacketsSent => "packets_sent_total",
            Self::BytesSent => "bytes_sent_total",
            Self::PacketsReceived => "packets_received_total",
            Self::BytesReceived => "bytes_received_total",
            Self::TcpEnqueued => "tcp_enqueued_total",
            Self::TcpEnqueuedBytes => "tcp_enqueued_bytes_total",
            Self::DeliveredPackets => "delivered_packets_total",
            Self::DeliveredBytes => "delivered_bytes_total",
            Self::ForwardedPackets => "forwarded_packets_total",
            Self::PathQualityMoves => "path_quality_moves_total",
            Self::ConfigSubmitAccepted => "config_submit_accepted_total",
            Self::ConfigSubmitRejected => "config_submit_rejected_total",
            Self::ConfigCommitted => "config_committed_total",
            Self::IpConflicts => "ipam_conflicts_total",
            Self::HopAuthFailures => "hop_auth_failures_total",
            Self::ReplayRejects => "replay_rejects_total",
            Self::RebindProbeStarted => "rebind_probe_started_total",
            Self::RebindProbeSucceeded => "rebind_probe_succeeded_total",
            Self::PortMappingAttempts => "port_mapping_attempts_total",
            Self::PortMappingSuccess => "port_mapping_success_total",
            Self::PortMappingRenewSuccess => "port_mapping_renew_success_total",
            Self::PortMappingGatewayChanged => "port_mapping_gateway_changed_total",
            Self::PortMappingConflicts => "port_mapping_conflicts_total",
            Self::DhtLookupAttempts => "dht_lookup_attempts_total",
            Self::DhtAnnounceAttempts => "dht_announce_attempts_total",
            Self::DhtAnnounceSuccess => "dht_announce_success_total",
            Self::DhtBootstrapFailures => "dht_bootstrap_failures_total",
            Self::DiscoveryCandidatesRejected => "discovery_candidates_rejected_total",
            Self::DiscoveryCandidatesAuthenticated => "discovery_candidates_authenticated_total",
            Self::CandidateToPathSuccess => "candidate_to_path_success_total",
            Self::DirectSuccess => "direct_success_total",
            Self::RelayFallback => "relay_fallback_total",
            Self::PathSwitches => "path_switches_total",
            Self::DialTimeouts => "dial_timeouts_total",
            Self::PortMappingEnableAttempts => "port_mapping_enable_attempts_total",
            Self::PortMappingEnableAccepted => "port_mapping_enable_accepted_total",
        }
    }
}

/// Current levels; a later `set` replaces the previous value.
#[repr(usize)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gauge {
    Neighbors,
    Routes,
    Pending,
    Inbox,
    TcpQueued,
    RetainedBytes,
    ReassemblyBytes,
    SyncPending,
    SyncLagSeconds,
    GuestLeases,
    PortMappingActive,
    PortMappingVerified,
}

impl Gauge {
    pub const ALL: [Self; 12] = [
        Self::Neighbors,
        Self::Routes,
        Self::Pending,
        Self::Inbox,
        Self::TcpQueued,
        Self::RetainedBytes,
        Self::ReassemblyBytes,
        Self::SyncPending,
        Self::SyncLagSeconds,
        Self::GuestLeases,
        Self::PortMappingActive,
        Self::PortMappingVerified,
    ];
    pub const COUNT: usize = Self::ALL.len();

    pub fn name(self) -> &'static str {
        match self {
            Self::Neighbors => "neighbors",
            Self::Routes => "routes",
            Self::Pending => "pending",
            Self::Inbox => "inbox",
            Self::TcpQueued => "tcp_queued",
            Self::RetainedBytes => "retained_bytes",
            Self::ReassemblyBytes => "reassembly_bytes",
            Self::SyncPending => "sync_pending",
            Self::SyncLagSeconds => "sync_lag_seconds",
            Self::GuestLeases => "guest_leases",
            Self::PortMappingActive => "port_mapping_active",
            Self::PortMappingVerified => "port_mapping_verified",
        }
    }
}

/// Closed drop classes. `classify` maps a stable error code to one of them; the code
/// itself is never emitted, so an attacker-controlled string cannot create a label.
#[repr(usize)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    Malformed,
    Unauthorized,
    Replay,
    HopAuth,
    Capacity,
    Expired,
    Transport,
    Other,
    PacketAclDenied,
}

impl DropReason {
    pub const ALL: [Self; 9] = [
        Self::Malformed,
        Self::Unauthorized,
        Self::Replay,
        Self::HopAuth,
        Self::Capacity,
        Self::Expired,
        Self::Transport,
        Self::Other,
        Self::PacketAclDenied,
    ];
    pub const COUNT: usize = Self::ALL.len();

    /// Classifies stable codes without retaining peer-controlled strings as labels.
    pub fn classify(code: &str) -> Self {
        if code.ends_with("_RESOURCE_LIMITED")
            || code.ends_with("_RATE_LIMITED")
            || code.ends_with("_CAPACITY")
            || code.ends_with("_BUSY")
            || code.starts_with("CAPACITY")
            || matches!(code, "RESOURCE_LIMITED" | "REBIND_PROBE_CREDIT")
        {
            return Self::Capacity;
        }
        if code.ends_with("_EXPIRED") || code == "EXPIRED" {
            return Self::Expired;
        }
        match code {
            "BAD_HOP_MAC" | "BAD_HOP_TAG_LENGTH" | "HOP_AUTH_FAILED" | "HOP_AUTH_NOT_INSTALLED" => {
                Self::HopAuth
            }
            "BAD_DATA" | "BAD_CONTROL_PAYLOAD" | "BAD_HOP_FRAME_LENGTH" | "BAD_INGRESS_LABEL" => {
                Self::Malformed
            }
            "IO_ERROR" | "UNEXPECTED_TCP_CARRIER" => Self::Transport,
            "PACKET_ACL_DENIED" => Self::PacketAclDenied,
            "MANAGEMENT_QUEUED_ACCESS_REJECTED" => Self::Unauthorized,
            _ if code.starts_with("REPLAY") => Self::Replay,
            _ if ["COOKIE", "UNAUTHORIZED", "FORBIDDEN"]
                .iter()
                .any(|prefix| code.starts_with(prefix)) =>
            {
                Self::Unauthorized
            }
            _ if ["MALFORMED", "BAD_FRAME"]
                .iter()
                .any(|prefix| code.starts_with(prefix)) =>
            {
                Self::Malformed
            }
            _ if code.starts_with("NO_VALIDATED_TRANSPORT") => Self::Transport,
            _ => Self::Other,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::Unauthorized => "unauthorized",
            Self::Replay => "replay",
            Self::HopAuth => "hop_auth",
            Self::Capacity => "capacity",
            Self::Expired => "expired",
            Self::Transport => "transport",
            Self::Other => "other",
            Self::PacketAclDenied => "packet_acl_denied",
        }
    }
}

/// Why a port mapping request failed. The exact error code stays out of the
/// label, so the closed set below is the whole cardinality of the series.
#[repr(usize)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MappingFailure {
    /// Lab scope, HopAuth or TCP-only precondition.
    Scope,
    /// Management policy is absent, denied, pending or unavailable.
    Policy,
    /// The caller's binding does not name this Node's single IPv4 socket.
    Binding,
    /// The backend client, the slot lifecycle or the local generation.
    Backend,
    /// A refusal this module does not know, including a lost membership.
    Other,
    /// The gateway operation timed out.
    Timeout,
    /// The gateway explicitly refused the request.
    Refused,
    /// The requested operation is explicitly unsupported.
    Unsupported,
    /// Another asynchronous mapping failure.
    Failed,
}

impl MappingFailure {
    pub const ALL: [Self; 9] = [
        Self::Scope,
        Self::Policy,
        Self::Binding,
        Self::Backend,
        Self::Other,
        Self::Timeout,
        Self::Refused,
        Self::Unsupported,
        Self::Failed,
    ];
    pub const COUNT: usize = Self::ALL.len();

    /// Classifies stable mapping failure codes without keeping the string.
    pub fn classify(code: &str) -> Self {
        match code {
            "PORT_MAPPING_NATIVE_UNSUPPORTED"
            | "PORT_MAPPING_REQUIRES_HOP_AUTH"
            | "PORT_MAPPING_TCP_ONLY_UNSUPPORTED"
            | "PORT_MAPPING_SCOPE_DENIED" => Self::Scope,
            "PORT_MAPPING_POLICY_PENDING"
            | "PORT_MAPPING_POLICY_DENIED"
            | "PORT_MAPPING_POLICY_UNAVAILABLE"
            | "PORT_MAPPING_POLICY_UNKNOWN" => Self::Policy,
            "PORT_MAPPING_BAD_BINDING"
            | "PORT_MAPPING_BINDING_MISMATCH"
            | "PORT_MAPPING_BAD_PORT"
            | "PORT_MAPPING_SOURCE_SOCKET"
            | "PORT_MAPPING_SOCKET_AMBIGUOUS" => Self::Binding,
            "PORT_MAPPING_CLIENT_FAILED"
            | "PORT_MAPPING_ALREADY_ACTIVE"
            | "PORT_MAPPING_CLEANUP_PENDING"
            | "PORT_MAPPING_GENERATION_EXHAUSTED" => Self::Backend,
            "PORT_MAPPING_TIMEOUT" => Self::Timeout,
            "PORT_MAPPING_REFUSED" => Self::Refused,
            "PORT_MAPPING_UNSUPPORTED" => Self::Unsupported,
            "PORT_MAPPING_FAILED" => Self::Failed,
            _ => Self::Other,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Scope => "scope",
            Self::Policy => "policy",
            Self::Binding => "binding",
            Self::Backend => "backend",
            Self::Other => "other",
            Self::Timeout => "timeout",
            Self::Refused => "refused",
            Self::Unsupported => "unsupported",
            Self::Failed => "failed",
        }
    }
}

/// Result-count bucket of one completed DHT lookup: `0`, `1..=8`, `9..=32`, `33..=64`.
#[repr(usize)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookupSize {
    Empty,
    UpTo8,
    UpTo32,
    UpTo64,
}

impl LookupSize {
    pub const ALL: [Self; 4] = [Self::Empty, Self::UpTo8, Self::UpTo32, Self::UpTo64];
    pub const COUNT: usize = Self::ALL.len();

    /// One bucket per count; anything above 64 lands in the last bucket, because the DHT accepts
    /// at most 64 results per lookup.
    pub fn of(count: usize) -> Self {
        match count {
            0 => Self::Empty,
            1..=8 => Self::UpTo8,
            9..=32 => Self::UpTo32,
            _ => Self::UpTo64,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::UpTo8 => "1_8",
            Self::UpTo32 => "9_32",
            Self::UpTo64 => "33_64",
        }
    }
}

#[repr(usize)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistogramKind {
    /// Confirmed application-probe RTT, never an underlay guess.
    PathRttMicros,
    ManagementPersistMicros,
}

impl HistogramKind {
    pub const ALL: [Self; 2] = [Self::PathRttMicros, Self::ManagementPersistMicros];
    pub const COUNT: usize = Self::ALL.len();

    pub fn name(self) -> &'static str {
        match self {
            Self::PathRttMicros => "path_rtt_micros",
            Self::ManagementPersistMicros => "management_persist_micros",
        }
    }
}

/// Upper bounds in microseconds; a sample equal to a bound stays in that bound's bucket and
/// anything above the last bound lands in the single overflow bucket.
pub const BOUNDS_US: [u64; 8] = [100, 500, 1000, 5000, 10000, 50000, 250000, 1000000];
const BUCKETS: usize = BOUNDS_US.len() + 1;

/// Address claim phases of `bee_core::ipam::Phase` 1..8, in that order.
pub const CLAIM_STATES: [&str; 8] = [
    "unassigned",
    "proposed",
    "tentative",
    "active",
    "conflict",
    "renumbering",
    "released",
    "expired",
];

/// Fixed ceiling for the atomic table plus one snapshot, so `Limits` can own a number instead
/// of asking this module for a runtime size.
pub const MEMORY_BOUND: usize = 16 * 1024;

/// Ordered Udp4, Udp6, Tcp4, Tcp6; matches `TransportKind`.
const TRANSPORTS: usize = 4;

fn slot(kind: TransportKind) -> usize {
    match kind {
        TransportKind::Udp4 => 0,
        TransportKind::Udp6 => 1,
        TransportKind::Tcp4 => 2,
        TransportKind::Tcp6 => 3,
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct HistogramSnapshot {
    /// Non-cumulative: one sample increments exactly one bucket. `sum(buckets) == count`.
    pub buckets: [u64; BUCKETS],
    pub count: u64,
    pub sum_us: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct TransportSnapshot {
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
}

/// Numbers and fixed enum indices only; nothing here can carry a Node, address or payload.
#[derive(Clone, Debug, serde::Serialize)]
pub struct Snapshot {
    pub enabled: bool,
    /// Wall-clock event time supplied by the caller.
    pub event_time: u64,
    /// Local monotonic milliseconds supplied by the caller.
    pub monotonic_ms: u64,
    #[serde(serialize_with = "serialize_counters")]
    pub counters: [u64; Counter::COUNT],
    pub gauges: [u64; Gauge::COUNT],
    pub drops: [u64; DropReason::COUNT],
    /// One bucket per closed [`MappingFailure`] reason.
    pub mapping_failures: [u64; MappingFailure::COUNT],
    /// One bucket per completed DHT lookup size.
    pub lookup_results: [u64; LookupSize::COUNT],
    pub claims: [u64; 8],
    pub histograms: [HistogramSnapshot; HistogramKind::COUNT],
    /// Udp4, Udp6, Tcp4, Tcp6.
    pub transports: [TransportSnapshot; 4],
}

/// `serde` derives only cover arrays up to 32, so the fixed counter table serializes as a slice.
fn serialize_counters<S: serde::Serializer>(
    counters: &[u64; Counter::COUNT],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(counters)
}

#[derive(Default)]
struct Histogram {
    buckets: [AtomicU64; BUCKETS],
    count: AtomicU64,
    sum_us: AtomicU64,
}

impl Histogram {
    fn observe(&self, value_us: u64) {
        saturating_add(&self.count, 1);
        saturating_add(&self.sum_us, value_us);
        saturating_add(&self.buckets[bucket(value_us)], 1);
    }

    fn snapshot(&self) -> HistogramSnapshot {
        HistogramSnapshot {
            buckets: std::array::from_fn(|i| self.buckets[i].load(Ordering::Relaxed)),
            count: self.count.load(Ordering::Relaxed),
            sum_us: self.sum_us.load(Ordering::Relaxed),
        }
    }
}

#[derive(Default)]
struct TransportTotals {
    tx_packets: AtomicU64,
    tx_bytes: AtomicU64,
    rx_packets: AtomicU64,
    rx_bytes: AtomicU64,
}

impl TransportTotals {
    fn snapshot(&self) -> TransportSnapshot {
        TransportSnapshot {
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
        }
    }
}

/// Fixed-size, lock-free local registry. Counter writes are relaxed atomics; switch transitions
/// use a coherent atomic fingerprint and are deliberately not a cross-field transaction.
pub struct Registry {
    collection_state: AtomicU64,
    counters: [AtomicU64; Counter::COUNT],
    gauges: [AtomicU64; Gauge::COUNT],
    drops: [AtomicU64; DropReason::COUNT],
    mapping_failures: [AtomicU64; MappingFailure::COUNT],
    lookup_results: [AtomicU64; LookupSize::COUNT],
    claims: [AtomicU64; 8],
    histograms: [Histogram; HistogramKind::COUNT],
    transports: [TransportTotals; TRANSPORTS],
}

const _: () = assert!(
    std::mem::size_of::<Registry>() <= MEMORY_BOUND,
    "the telemetry table must stay inside MEMORY_BOUND"
);

impl Registry {
    pub fn new(enabled: bool) -> Self {
        Self {
            collection_state: AtomicU64::new(u64::from(enabled)),
            counters: std::array::from_fn(|_| AtomicU64::new(0)),
            gauges: std::array::from_fn(|_| AtomicU64::new(0)),
            drops: std::array::from_fn(|_| AtomicU64::new(0)),
            mapping_failures: std::array::from_fn(|_| AtomicU64::new(0)),
            lookup_results: std::array::from_fn(|_| AtomicU64::new(0)),
            claims: std::array::from_fn(|_| AtomicU64::new(0)),
            histograms: std::array::from_fn(|_| Histogram::default()),
            transports: std::array::from_fn(|_| TransportTotals::default()),
        }
    }

    pub fn enabled(&self) -> bool {
        self.collection_state() & 1 != 0
    }

    /// Coherent switch and revision; only real changes advance the revision.
    pub(crate) fn collection_state(&self) -> u64 {
        self.collection_state.load(Ordering::Acquire)
    }

    /// Local collection switch only: false prevents new recording operations and leaves every
    /// Node/Path budget, `Node::Stats` field and already accumulated total untouched. At revision
    /// exhaustion collection is permanently disabled instead of reusing a previous fingerprint.
    pub fn set_enabled(&self, enabled: bool) {
        const TERMINAL: u64 = u64::MAX - 1;
        let mut state = self.collection_state();
        loop {
            if state == TERMINAL || (state & 1 != 0) == enabled {
                return;
            }
            let revision = state >> 1;
            let next = if revision >= (u64::MAX >> 1) - 1 {
                TERMINAL
            } else {
                ((revision + 1) << 1) | u64::from(enabled)
            };
            match self.collection_state.compare_exchange_weak(
                state,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => state = actual,
            }
        }
    }

    /// Saturating add, so a counter pins at `u64::MAX` instead of wrapping or panicking.
    pub fn add(&self, counter: Counter, value: u64) {
        if !self.enabled() {
            return;
        }
        self.add_counter(counter, value);
    }

    // Callers have already checked the collection switch for this operation.
    fn add_counter(&self, counter: Counter, value: u64) {
        saturating_add(&self.counters[counter as usize], value);
    }

    /// Monotone store: a lower late value never rewinds what was already published.
    pub fn set_counter(&self, counter: Counter, value: u64) {
        if !self.enabled() {
            return;
        }
        monotone_max(&self.counters[counter as usize], value);
    }

    pub fn set(&self, gauge: Gauge, value: u64) {
        if !self.enabled() {
            return;
        }
        self.gauges[gauge as usize].store(value, Ordering::Relaxed);
    }

    /// Count one drop by class. HopAuth and Replay also feed their dedicated counters, so an
    /// existing `stats` reader keeps working. The original string is never stored.
    pub fn record_drop(&self, reason: &str) {
        self.record_drop_count(reason, 1);
    }

    /// Count a bounded batch of drops without iterating once per event.
    pub fn record_drop_count(&self, reason: &str, count: u64) {
        if !self.enabled() {
            return;
        }
        let class = DropReason::classify(reason);
        saturating_add(&self.drops[class as usize], count);
        match class {
            DropReason::HopAuth => self.add_counter(Counter::HopAuthFailures, count),
            DropReason::Replay => self.add_counter(Counter::ReplayRejects, count),
            _ => {}
        }
    }

    /// Count one mapping failure by class; the code itself is never stored.
    pub fn record_mapping_failure(&self, code: &str) {
        self.record_mapping_failure_count(code, 1);
    }

    /// Count a bounded batch of mapping failures by class.
    pub fn record_mapping_failure_count(&self, code: &str, count: u64) {
        if !self.enabled() {
            return;
        }
        let class = MappingFailure::classify(code);
        saturating_add(&self.mapping_failures[class as usize], count);
    }

    /// Count one completed lookup in its result-count bucket.
    pub fn record_lookup_result(&self, count: usize) {
        if !self.enabled() {
            return;
        }
        let size = LookupSize::of(count);
        saturating_add(&self.lookup_results[size as usize], 1);
    }

    /// One sample per observation: count, sum and exactly one fixed bucket.
    pub fn observe(&self, kind: HistogramKind, value_us: u64) {
        if !self.enabled() {
            return;
        }
        self.histograms[kind as usize].observe(value_us);
    }

    /// `bytes` is what the transport actually accepted. A partial TCP write counts bytes only;
    /// a packet is recorded once the whole frame is out.
    pub fn tx(&self, kind: TransportKind, bytes: usize, complete: bool) {
        if !self.enabled() {
            return;
        }
        let bytes = bytes as u64;
        let totals = &self.transports[slot(kind)];
        self.add_counter(Counter::BytesSent, bytes);
        saturating_add(&totals.tx_bytes, bytes);
        if complete {
            self.add_counter(Counter::PacketsSent, 1);
            saturating_add(&totals.tx_packets, 1);
        }
    }

    /// One complete received frame, after transport-level verification.
    pub fn rx(&self, kind: TransportKind, bytes: usize) {
        if !self.enabled() {
            return;
        }
        let bytes = bytes as u64;
        let totals = &self.transports[slot(kind)];
        self.add_counter(Counter::PacketsReceived, 1);
        self.add_counter(Counter::BytesReceived, bytes);
        saturating_add(&totals.rx_packets, 1);
        saturating_add(&totals.rx_bytes, bytes);
    }

    /// A queued frame is not an online send: only the two enqueue counters move.
    pub fn tcp_enqueue(&self, bytes: usize) {
        if !self.enabled() {
            return;
        }
        self.add_counter(Counter::TcpEnqueued, 1);
        self.add_counter(Counter::TcpEnqueuedBytes, bytes as u64);
    }

    /// End-to-end delivery, once the receiving Node accepted the frame.
    pub fn delivered(&self, bytes: usize) {
        if !self.enabled() {
            return;
        }
        self.add_counter(Counter::DeliveredPackets, 1);
        self.add_counter(Counter::DeliveredBytes, bytes as u64);
    }

    pub fn set_claims(&self, counts: [u64; 8]) {
        if !self.enabled() {
            return;
        }
        for (atomic, value) in self.claims.iter().zip(counts) {
            atomic.store(value, Ordering::Relaxed);
        }
    }

    /// Bounded, lock-free read of every fixed table. Each field is individually atomic, so this
    /// is not one transaction across counters and cannot prove two counts happened together.
    pub fn snapshot(&self, wall: u64, now_ms: u64) -> Snapshot {
        Snapshot {
            enabled: self.enabled(),
            event_time: wall,
            monotonic_ms: now_ms,
            counters: std::array::from_fn(|i| self.counters[i].load(Ordering::Relaxed)),
            gauges: std::array::from_fn(|i| self.gauges[i].load(Ordering::Relaxed)),
            drops: std::array::from_fn(|i| self.drops[i].load(Ordering::Relaxed)),
            mapping_failures: std::array::from_fn(|i| {
                self.mapping_failures[i].load(Ordering::Relaxed)
            }),
            lookup_results: std::array::from_fn(|i| self.lookup_results[i].load(Ordering::Relaxed)),
            claims: std::array::from_fn(|i| self.claims[i].load(Ordering::Relaxed)),
            histograms: std::array::from_fn(|i| self.histograms[i].snapshot()),
            transports: std::array::from_fn(|i| self.transports[i].snapshot()),
        }
    }
}

impl Default for Registry {
    /// Collection is on by default; an operator turns it off explicitly.
    fn default() -> Self {
        Self::new(true)
    }
}

fn bucket(value_us: u64) -> usize {
    BOUNDS_US
        .iter()
        .position(|bound| value_us <= *bound)
        .unwrap_or(BOUNDS_US.len())
}

/// `AtomicU64::fetch_add` wraps on overflow in every build; telemetry counters must saturate.
fn saturating_add(atom: &AtomicU64, value: u64) {
    let mut current = atom.load(Ordering::Relaxed);
    loop {
        let next = current.saturating_add(value);
        match atom.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return,
            Err(actual) => current = actual,
        }
    }
}

fn monotone_max(atom: &AtomicU64, value: u64) {
    let mut current = atom.load(Ordering::Relaxed);
    while value > current {
        match atom.compare_exchange_weak(current, value, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return,
            Err(actual) => current = actual,
        }
    }
}

#[cfg(test)]
mod switch_tests {
    use super::*;

    #[test]
    fn switch_revision_changes_only_on_transitions_and_exhaustion_fails_closed() {
        let registry = Registry::new(true);
        let initial = registry.collection_state();
        registry.set_enabled(true);
        assert_eq!(registry.collection_state(), initial);
        registry.set_enabled(false);
        let disabled = registry.collection_state();
        assert_ne!(disabled, initial);
        assert!(!registry.enabled());
        registry.set_enabled(false);
        assert_eq!(registry.collection_state(), disabled);
        registry.set_enabled(true);
        assert!(registry.enabled());
        assert_ne!(registry.collection_state(), initial);
        registry
            .collection_state
            .store(u64::MAX - 2, Ordering::Release);
        registry.set_enabled(false);
        assert_eq!(registry.collection_state(), u64::MAX - 1);
        registry.set_enabled(true);
        assert!(!registry.enabled());
        assert_eq!(registry.collection_state(), u64::MAX - 1);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod benchmark;
#[cfg(test)]
mod integration;
mod node;
#[cfg(feature = "otel")]
pub mod otel;
#[cfg(test)]
mod tests;
