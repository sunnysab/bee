//! M8-04 fixed-shape local telemetry (ADR M8): bounded counters, gauges, drop classes, claim
//! phases and fixed-bucket histograms behind relaxed atomics, plus an immutable snapshot.
//!
//! Every label is one of four closed enums, so no Node, Path, Session, Op, token, Cookie,
//! Ticket or payload ever becomes a metric label and cardinality is fixed by construction.
//! Recording is a local collection switch only: turning it off stops writes in this module and
//! never touches the Node/Path safety budgets or the accounting `Node::Stats` already keeps.
//! It also never resets accumulated history, so re-enabling continues from the old totals.
use mesh_core::transport::TransportKind;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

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
    PunchStarted,
    PunchSucceeded,
}

impl Counter {
    pub const ALL: [Self; 18] = [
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
        Self::PunchStarted,
        Self::PunchSucceeded,
    ];
    pub const COUNT: usize = Self::ALL.len();

    pub fn name(self) -> &'static str {
        match self {
            Self::PacketsSent => "mesh_packets_sent_total",
            Self::BytesSent => "mesh_bytes_sent_total",
            Self::PacketsReceived => "mesh_packets_received_total",
            Self::BytesReceived => "mesh_bytes_received_total",
            Self::TcpEnqueued => "mesh_tcp_enqueued_total",
            Self::TcpEnqueuedBytes => "mesh_tcp_enqueued_bytes_total",
            Self::DeliveredPackets => "mesh_delivered_packets_total",
            Self::DeliveredBytes => "mesh_delivered_bytes_total",
            Self::ForwardedPackets => "mesh_forwarded_packets_total",
            Self::PathQualityMoves => "mesh_path_quality_moves_total",
            Self::ConfigSubmitAccepted => "mesh_config_submit_accepted_total",
            Self::ConfigSubmitRejected => "mesh_config_submit_rejected_total",
            Self::ConfigCommitted => "mesh_config_committed_total",
            Self::IpConflicts => "mesh_ipam_conflicts_total",
            Self::HopAuthFailures => "mesh_hop_auth_failures_total",
            Self::ReplayRejects => "mesh_replay_rejects_total",
            Self::PunchStarted => "mesh_rebind_probe_started_total",
            Self::PunchSucceeded => "mesh_rebind_probe_succeeded_total",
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
}

impl Gauge {
    pub const ALL: [Self; 10] = [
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
    ];
    pub const COUNT: usize = Self::ALL.len();

    pub fn name(self) -> &'static str {
        match self {
            Self::Neighbors => "mesh_neighbors",
            Self::Routes => "mesh_routes",
            Self::Pending => "mesh_pending",
            Self::Inbox => "mesh_inbox",
            Self::TcpQueued => "mesh_tcp_queued",
            Self::RetainedBytes => "mesh_retained_bytes",
            Self::ReassemblyBytes => "mesh_reassembly_bytes",
            Self::SyncPending => "mesh_sync_pending",
            Self::SyncLagSeconds => "mesh_sync_lag_seconds",
            Self::GuestLeases => "mesh_guest_leases",
        }
    }
}

/// Exactly eight drop classes. `classify` maps a stable error code to one of them; the code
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
}

impl DropReason {
    pub const ALL: [Self; 8] = [
        Self::Malformed,
        Self::Unauthorized,
        Self::Replay,
        Self::HopAuth,
        Self::Capacity,
        Self::Expired,
        Self::Transport,
        Self::Other,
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
            "M8_QUEUED_ACCESS_REJECTED" => Self::Unauthorized,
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
            Self::PathRttMicros => "mesh_path_rtt_micros",
            Self::ManagementPersistMicros => "mesh_management_persist_micros",
        }
    }
}

/// Upper bounds in microseconds; a sample equal to a bound stays in that bound's bucket and
/// anything above the last bound lands in the single overflow bucket.
pub const BOUNDS_US: [u64; 8] = [100, 500, 1000, 5000, 10000, 50000, 250000, 1000000];
const BUCKETS: usize = BOUNDS_US.len() + 1;

/// Address claim phases of `mesh_core::ipam::Phase` 1..8, in that order.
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
    pub counters: [u64; Counter::COUNT],
    pub gauges: [u64; Gauge::COUNT],
    pub drops: [u64; DropReason::COUNT],
    pub claims: [u64; 8],
    pub histograms: [HistogramSnapshot; HistogramKind::COUNT],
    /// Udp4, Udp6, Tcp4, Tcp6.
    pub transports: [TransportSnapshot; 4],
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

/// Fixed-size, lock-free local registry. All writes are relaxed atomics: cheap on the send and
/// receive path, and deliberately not a cross-field transaction.
pub struct Registry {
    enabled: AtomicBool,
    counters: [AtomicU64; Counter::COUNT],
    gauges: [AtomicU64; Gauge::COUNT],
    drops: [AtomicU64; DropReason::COUNT],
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
            enabled: AtomicBool::new(enabled),
            counters: std::array::from_fn(|_| AtomicU64::new(0)),
            gauges: std::array::from_fn(|_| AtomicU64::new(0)),
            drops: std::array::from_fn(|_| AtomicU64::new(0)),
            claims: std::array::from_fn(|_| AtomicU64::new(0)),
            histograms: std::array::from_fn(|_| Histogram::default()),
            transports: std::array::from_fn(|_| TransportTotals::default()),
        }
    }

    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// Local collection switch only: false silences this module and leaves every Node/Path
    /// budget, `Node::Stats` field and already accumulated total untouched.
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    /// Saturating add, so a counter pins at `u64::MAX` instead of wrapping or panicking.
    pub fn add(&self, counter: Counter, value: u64) {
        if !self.enabled() {
            return;
        }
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
        if !self.enabled() {
            return;
        }
        let class = DropReason::classify(reason);
        saturating_add(&self.drops[class as usize], 1);
        match class {
            DropReason::HopAuth => self.add(Counter::HopAuthFailures, 1),
            DropReason::Replay => self.add(Counter::ReplayRejects, 1),
            _ => {}
        }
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
        self.add(Counter::BytesSent, bytes);
        saturating_add(&totals.tx_bytes, bytes);
        if complete {
            self.add(Counter::PacketsSent, 1);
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
        self.add(Counter::PacketsReceived, 1);
        self.add(Counter::BytesReceived, bytes);
        saturating_add(&totals.rx_packets, 1);
        saturating_add(&totals.rx_bytes, bytes);
    }

    /// A queued frame is not an online send: only the two enqueue counters move.
    pub fn tcp_enqueue(&self, bytes: usize) {
        if !self.enabled() {
            return;
        }
        self.add(Counter::TcpEnqueued, 1);
        self.add(Counter::TcpEnqueuedBytes, bytes as u64);
    }

    /// End-to-end delivery, once the receiving Node accepted the frame.
    pub fn delivered(&self, bytes: usize) {
        if !self.enabled() {
            return;
        }
        self.add(Counter::DeliveredPackets, 1);
        self.add(Counter::DeliveredBytes, bytes as u64);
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

/// A plain atomic add wraps in release and panics in a debug build, which is not a counter.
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

#[cfg(all(test, target_os = "linux"))]
mod benchmark;
#[cfg(test)]
mod integration;
mod node;
#[cfg(feature = "otel")]
pub mod otel;
#[cfg(test)]
mod tests;
