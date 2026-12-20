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
//!
//! The collection tables, sampling and exporters compile only with the `telemetry` Cargo feature.
//! Without it the label and snapshot types remain available with a zero-cost no-op registry so
//! status encodings and callers stay compatible.
use bee_core::transport::TransportKind;
#[cfg(feature = "telemetry")]
use std::sync::atomic::{AtomicU64, Ordering};

macro_rules! metric_labels {
    ($(#[$doc:meta])* $kind:ident { $($(#[$variant_doc:meta])* $variant:ident => $label:literal),+ $(,)? }) => {
        $(#[$doc])*
        #[repr(usize)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub enum $kind {
            $($(#[$variant_doc])* $variant),+
        }

        impl $kind {
            pub const COUNT: usize = [$($label),+].len();
            pub const ALL: [Self; Self::COUNT] = [$(Self::$variant),+];

            pub fn name(self) -> &'static str {
                match self { $(Self::$variant => $label),+ }
            }
        }
    };
}

metric_labels! {
    /// 单调递增的计数器，声明顺序与快照中的下标一致。
    Counter {
        PacketsSent => "packets_sent_total",
        BytesSent => "bytes_sent_total",
        PacketsReceived => "packets_received_total",
        BytesReceived => "bytes_received_total",
        TcpEnqueued => "tcp_enqueued_total",
        TcpEnqueuedBytes => "tcp_enqueued_bytes_total",
        DeliveredPackets => "delivered_packets_total",
        DeliveredBytes => "delivered_bytes_total",
        ForwardedPackets => "forwarded_packets_total",
        PathQualityMoves => "path_quality_moves_total",
        ConfigSubmitAccepted => "config_submit_accepted_total",
        ConfigSubmitRejected => "config_submit_rejected_total",
        ConfigCommitted => "config_committed_total",
        IpConflicts => "ipam_conflicts_total",
        HopAuthFailures => "hop_auth_failures_total",
        ReplayRejects => "replay_rejects_total",
        RebindProbeStarted => "rebind_probe_started_total",
        RebindProbeSucceeded => "rebind_probe_succeeded_total",
        /// Logical SDK create/renew tasks started, not wire RPC attempts.
        PortMappingAttempts => "port_mapping_attempts_total",
        /// Accepted SDK create-task successes, not API enables or external reachability.
        PortMappingSuccess => "port_mapping_success_total",
        /// Accepted SDK renewal-task successes, including the same external tuple.
        PortMappingRenewSuccess => "port_mapping_renew_success_total",
        PortMappingGatewayChanged => "port_mapping_gateway_changed_total",
        /// Mapping answers contradicting this slot's local tuple, not all gateway refusals.
        PortMappingConflicts => "port_mapping_conflicts_total",
        DhtLookupAttempts => "dht_lookup_attempts_total",
        DhtAnnounceAttempts => "dht_announce_attempts_total",
        DhtAnnounceSuccess => "dht_announce_success_total",
        DhtBootstrapFailures => "dht_bootstrap_failures_total",
        /// Node-refused selected discovery pairs, not all filtered raw addresses or cooldowns.
        DiscoveryCandidatesRejected => "discovery_candidates_rejected_total",
        /// This Node's exact discovery-origin NeighborAuth attempts that reached mutual READY.
        DiscoveryCandidatesAuthenticated => "discovery_candidates_authenticated_total",
        /// Source Path READY received via its discovery-authenticated UDP4 first hop; not DATA use.
        CandidateToPathSuccess => "candidate_to_path_success_total",
        /// A source-side READY made a single-hop path usable.
        DirectSuccess => "direct_success_total",
        /// The flow's active path left a dead single-hop path for a relayed one.
        RelayFallback => "relay_fallback_total",
        /// The flow's active path moved to a different hop sequence, whatever the reason.
        PathSwitches => "path_switches_total",
        /// Initiator half-open handshakes that reached their deadline.
        DialTimeouts => "dial_timeouts_total",
        /// Calls to the Node mapping enable API, including refused calls.
        PortMappingEnableAttempts => "port_mapping_enable_attempts_total",
        /// Enable calls that created a local client, not gateway successes.
        PortMappingEnableAccepted => "port_mapping_enable_accepted_total",
    }
}

metric_labels! {
    /// Current levels; a later `set` replaces the previous value.
    Gauge {
        Neighbors => "neighbors",
        Routes => "routes",
        Pending => "pending",
        Inbox => "inbox",
        TcpQueued => "tcp_queued",
        RetainedBytes => "retained_bytes",
        ReassemblyBytes => "reassembly_bytes",
        SyncPending => "sync_pending",
        SyncLagSeconds => "sync_lag_seconds",
        GuestLeases => "guest_leases",
        PortMappingActive => "port_mapping_active",
        PortMappingVerified => "port_mapping_verified",
    }
}

metric_labels! {
    /// Closed drop classes. `classify` maps a stable error code to one of them; the code
    /// itself is never emitted, so an attacker-controlled string cannot create a label.
    DropReason {
        Malformed => "malformed",
        Unauthorized => "unauthorized",
        Replay => "replay",
        HopAuth => "hop_auth",
        Capacity => "capacity",
        Expired => "expired",
        Transport => "transport",
        Other => "other",
        PacketAclDenied => "packet_acl_denied",
    }
}

impl DropReason {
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
        if code.ends_with("_EXPIRED") || code.ends_with("_TIMEOUT") || code == "EXPIRED" {
            return Self::Expired;
        }
        match code {
            "BAD_HOP_MAC" | "BAD_HOP_TAG_LENGTH" | "HOP_AUTH_FAILED" | "HOP_AUTH_NOT_INSTALLED" => {
                Self::HopAuth
            }
            "BAD_DATA"
            | "BAD_CONTROL_PAYLOAD"
            | "BAD_HOP_FRAME_LENGTH"
            | "BAD_INGRESS_LABEL"
            | "INVALID_LABEL" => Self::Malformed,
            "IO_ERROR" | "UNEXPECTED_TCP_CARRIER" => Self::Transport,
            "PACKET_ACL_DENIED" => Self::PacketAclDenied,
            "MANAGEMENT_QUEUED_ACCESS_REJECTED" => Self::Unauthorized,
            _ if code.starts_with("REPLAY") => Self::Replay,
            _ if ["COOKIE", "UNAUTHORIZED", "FORBIDDEN"]
                .iter()
                .any(|prefix| code.starts_with(prefix))
                || code.ends_with("_DENIED")
                || code.ends_with("_FORBIDDEN")
                || matches!(
                    code,
                    "NOT_AUTHORIZED" | "UNVERIFIED_CONTROL_DENIED" | "INSTANCE_NOT_DELEGATED"
                ) =>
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
}

impl DropReason {
    /// Classifies a typed error. `Invalid`/`Rpc` still carry static codes, so they reuse the
    /// string classifier; domain variants are matched directly. No peer-controlled string is kept.
    pub fn from_error(error: &bee_core::Error) -> Self {
        use bee_core::{
            ControlStateError, DhtError, DiscoveryError, Error, LabelError, MulticastError,
            PathError, RebindError, ReservationFailure, ServiceRuntimeError, SessionError,
            TransportError,
        };
        match error {
            Error::Invalid(code) => Self::classify(code),
            Error::Rpc(failure) => Self::classify(failure.reason()),
            Error::Decode(_) | Error::Wire(_) | Error::Control(_) => Self::Malformed,
            Error::Fragment(
                bee_core::FragmentError::Decode(_)
                | bee_core::FragmentError::Overlap
                | bee_core::FragmentError::Conflict
                | bee_core::FragmentError::TooManyFragments,
            ) => Self::Malformed,
            Error::Fragment(bee_core::FragmentError::ReassemblyLimitExceeded { .. }) => {
                Self::Capacity
            }
            Error::Noise(_) => Self::Unauthorized,
            Error::Io(_) => Self::Transport,
            Error::Session(SessionError::ReplayOrTooOld) => Self::Replay,
            Error::ControlState(ControlStateError::ExpiredOrBadSequence) => Self::Replay,
            Error::Label(LabelError::HopAuthNotInstalled | LabelError::HopKeyMismatch) => {
                Self::HopAuth
            }
            Error::Label(
                LabelError::TtlExpired | LabelError::LeaseExpired | LabelError::StaleOrExpired,
            ) => Self::Expired,
            Error::Label(
                LabelError::IngressForbidden
                | LabelError::TrustedIngressForbidden
                | LabelError::LabelNotActive
                | LabelError::PeeringLabelInactive,
            ) => Self::Unauthorized,
            Error::Label(LabelError::NextHopDown) => Self::Transport,
            Error::ControlState(ControlStateError::Ttl) => Self::Expired,
            Error::Discovery(DiscoveryError::CloseTimeout) => Self::Expired,
            Error::Dht(DhtError::CloseTimeout | DhtError::PutTimeout) => Self::Expired,
            Error::Capacity(_) | Error::Membership(_) => Self::Capacity,
            Error::Transport(TransportError::PolicyDatagramDenied) => Self::Unauthorized,
            Error::Transport(
                TransportError::NativeConnectionLimited
                | TransportError::NativeRateLimited
                | TransportError::PolicyRateLimited
                | TransportError::AmplificationLimited
                | TransportError::InboxLimited
                | TransportError::OutputLimited
                | TransportError::TcpLimited
                | TransportError::NeighborLimited
                | TransportError::EndpointLimited
                | TransportError::MtuStateLimited
                | TransportError::StunLimited
                | TransportError::PathLimited
                | TransportError::PendingLimited
                | TransportError::RebindEndpointCapacity
                | TransportError::PathMtuCapacity,
            ) => Self::Capacity,
            Error::Transport(_) => Self::Transport,
            Error::Path(
                PathError::ResourceLimited
                | PathError::FlowResourceLimited
                | PathError::SourcePathLimit,
            ) => Self::Capacity,
            Error::Path(
                PathError::Expired
                | PathError::StaleGeneration
                | PathError::StaleHopEpoch
                | PathError::StalePathRequest
                | PathError::StaleReadyView
                | PathError::PathDead
                | PathError::PathNotActive,
            ) => Self::Expired,
            Error::Path(
                PathError::NetworkDenied
                | PathError::NativeNetworkDenied
                | PathError::PolicyFamilyDenied
                | PathError::PolicyDirectOnly
                | PathError::PolicyNoDirectPath
                | PathError::PolicyNoRelayPath
                | PathError::PolicyConflict,
            ) => Self::Unauthorized,
            Error::Access(_) => Self::Unauthorized,
            Error::Rebind(
                RebindError::Expired
                | RebindError::ChallengeExpired
                | RebindError::StaleGeneration
                | RebindError::Cooldown,
            ) => Self::Expired,
            Error::Rebind(
                RebindError::Capacity
                | RebindError::PeerCapacity
                | RebindError::ProbeLimit
                | RebindError::ProbeCredit
                | RebindError::PeerSeatCapacity
                | RebindError::SeatCapacity,
            ) => Self::Capacity,
            Error::ServiceRuntime(ServiceRuntimeError::OutputBackpressure) => Self::Capacity,
            Error::Multicast(reason) => match reason {
                MulticastError::Decode(_)
                | MulticastError::ProtectionContext
                | MulticastError::KeyContext
                | MulticastError::PublisherMismatch
                | MulticastError::InvalidEpoch
                | MulticastError::InvalidSequence
                | MulticastError::KeySetup
                | MulticastError::Encryption
                | MulticastError::Membership(_) => Self::Malformed,
                MulticastError::Authorization(_)
                | MulticastError::Unauthorized
                | MulticastError::Revoked
                | MulticastError::Authentication => Self::Unauthorized,
                MulticastError::HopAuthentication => Self::HopAuth,
                MulticastError::Replay => Self::Replay,
                MulticastError::Expired
                | MulticastError::Stale
                | MulticastError::Reservation(ReservationFailure::Stale)
                | MulticastError::Lease(
                    bee_core::multicast::lease::LeaseError::LeaseExpired
                    | bee_core::multicast::lease::LeaseError::LeaseTooLong { .. }
                    | bee_core::multicast::lease::LeaseError::LeaseTimeOverflow,
                ) => Self::Expired,
                MulticastError::Capacity
                | MulticastError::Exhausted
                | MulticastError::Reservation(
                    ReservationFailure::Capacity | ReservationFailure::Limit,
                )
                | MulticastError::Lease(
                    bee_core::multicast::lease::LeaseError::LeaseLimitReached { .. }
                    | bee_core::multicast::lease::LeaseError::SourceLimitReached { .. }
                    | bee_core::multicast::lease::LeaseError::TotalSourceLimitReached { .. }
                    | bee_core::multicast::lease::LeaseError::TombstoneLimitReached { .. },
                ) => Self::Capacity,
                MulticastError::DeliveryFailed => Self::Transport,
                _ => Self::Other,
            },
            _ => Self::Other,
        }
    }
}

/// 输出边界按分类名序列化；统计容器内部持有枚举，指标基数固定为分类数。
impl serde::Serialize for DropReason {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

metric_labels! {
    /// Why a port mapping request failed. The exact error code stays out of the
    /// label, so the closed set below is the whole cardinality of the series.
    MappingFailure {
        /// Lab scope, HopAuth or TCP-only precondition.
        Scope => "scope",
        /// Management policy is absent, denied, pending or unavailable.
        Policy => "policy",
        /// The caller's binding does not name this Node's single IPv4 socket.
        Binding => "binding",
        /// The backend client, the slot lifecycle or the local generation.
        Backend => "backend",
        /// A refusal this module does not know, including a lost membership.
        Other => "other",
        /// The gateway operation timed out.
        Timeout => "timeout",
        /// The gateway explicitly refused the request.
        Refused => "refused",
        /// The requested operation is explicitly unsupported.
        Unsupported => "unsupported",
        /// Another asynchronous mapping failure.
        Failed => "failed",
    }
}

impl MappingFailure {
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
}

impl MappingFailure {
    /// Classifies a typed mapping refusal; `Invalid`/`Rpc` reuse the string classifier.
    pub fn from_error(error: &bee_core::Error) -> Self {
        use bee_core::{Error, PortMappingError};
        match error {
            Error::Invalid(code) => Self::classify(code),
            Error::Rpc(failure) => Self::classify(failure.reason()),
            Error::PortMapping(reason) => match reason {
                PortMappingError::RequiresHopAuth
                | PortMappingError::TcpOnlyUnsupported
                | PortMappingError::NoGateway
                | PortMappingError::NoInterface => Self::Scope,
                PortMappingError::PolicyPending
                | PortMappingError::PolicyUnavailable
                | PortMappingError::PolicyUnknown => Self::Policy,
                PortMappingError::BindingMismatch
                | PortMappingError::AmbiguousInterface
                | PortMappingError::SocketAmbiguous => Self::Binding,
                PortMappingError::ClientFailed { .. }
                | PortMappingError::AlreadyActive
                | PortMappingError::CleanupPending
                | PortMappingError::GenerationExhausted
                | PortMappingError::NoRuntime
                | PortMappingError::ShutdownFailed => Self::Backend,
                PortMappingError::ObservationFailed => Self::Failed,
            },
            _ => Self::Other,
        }
    }
}

metric_labels! {
    /// Result-count bucket of one completed DHT lookup: `0`, `1..=8`, `9..=32`, `33..=64`.
    LookupSize {
        Empty => "empty",
        UpTo8 => "1_8",
        UpTo32 => "9_32",
        UpTo64 => "33_64",
    }
}

impl LookupSize {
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
}

metric_labels! {
    HistogramKind {
        /// Confirmed application-probe RTT, never an underlay guess.
        PathRttMicros => "path_rtt_micros",
        ManagementPersistMicros => "management_persist_micros",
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
const TRANSPORTS: usize = TransportKind::NAMES.len();

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HistogramSnapshot {
    /// Non-cumulative: one sample increments exactly one bucket. `sum(buckets) == count`.
    pub buckets: [u64; BUCKETS],
    pub count: u64,
    pub sum_us: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TransportSnapshot {
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
}

/// Numbers and fixed enum indices only; nothing here can carry a Node, address or payload.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Snapshot {
    pub enabled: bool,
    /// Wall-clock event time supplied by the caller.
    pub event_time: u64,
    /// Local monotonic milliseconds supplied by the caller.
    pub monotonic_ms: u64,
    #[serde(with = "counters_serde")]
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
    pub transports: [TransportSnapshot; TRANSPORTS],
}

/// `serde` derives only cover arrays up to 32, so the fixed counter table uses a slice.
mod counters_serde {
    use super::Counter;
    use serde::Deserialize;

    pub fn serialize<S: serde::Serializer>(
        counters: &[u64; Counter::COUNT],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(counters)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<[u64; Counter::COUNT], D::Error> {
        let values = Vec::<u64>::deserialize(deserializer)?;
        let len = values.len();
        values
            .try_into()
            .map_err(|_| serde::de::Error::invalid_length(len, &"counter table"))
    }
}

#[cfg(feature = "telemetry")]
#[derive(Default)]
struct Histogram {
    buckets: [AtomicU64; BUCKETS],
    count: AtomicU64,
    sum_us: AtomicU64,
}

#[cfg(feature = "telemetry")]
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

#[cfg(feature = "telemetry")]
#[derive(Default)]
struct TransportTotals {
    tx_packets: AtomicU64,
    tx_bytes: AtomicU64,
    rx_packets: AtomicU64,
    rx_bytes: AtomicU64,
}

#[cfg(feature = "telemetry")]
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
#[cfg(feature = "telemetry")]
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

#[cfg(feature = "telemetry")]
const _: () = assert!(
    std::mem::size_of::<Registry>() <= MEMORY_BOUND,
    "the telemetry table must stay inside MEMORY_BOUND"
);

#[cfg(feature = "telemetry")]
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
        self.record_drop_class(DropReason::classify(reason), count);
    }

    /// Count a bounded batch of drops already classified from a typed error.
    pub fn record_drop_class(&self, class: DropReason, count: u64) {
        if !self.enabled() {
            return;
        }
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
        self.record_mapping_class(MappingFailure::classify(code), count);
    }

    /// Count a bounded batch of mapping failures already classified from a typed error.
    pub fn record_mapping_class(&self, class: MappingFailure, count: u64) {
        if !self.enabled() {
            return;
        }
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
        let totals = &self.transports[kind.index()];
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
        let totals = &self.transports[kind.index()];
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

#[cfg(feature = "telemetry")]
impl Default for Registry {
    /// Collection is on by default; an operator turns it off explicitly.
    fn default() -> Self {
        Self::new(true)
    }
}

#[cfg(not(feature = "telemetry"))]
#[derive(Default)]
pub struct Registry;

#[cfg(not(feature = "telemetry"))]
impl Registry {
    pub fn new(_enabled: bool) -> Self {
        Self
    }

    pub fn enabled(&self) -> bool {
        false
    }

    pub(crate) fn collection_state(&self) -> u64 {
        0
    }

    pub fn set_enabled(&self, _enabled: bool) {}

    pub fn add(&self, _counter: Counter, _value: u64) {}

    pub fn set_counter(&self, _counter: Counter, _value: u64) {}

    pub fn set(&self, _gauge: Gauge, _value: u64) {}

    pub fn record_drop(&self, _reason: &str) {}

    pub fn record_drop_count(&self, _reason: &str, _count: u64) {}

    pub fn record_drop_class(&self, _class: DropReason, _count: u64) {}

    pub fn record_mapping_failure(&self, _code: &str) {}

    pub fn record_mapping_failure_count(&self, _code: &str, _count: u64) {}

    pub fn record_mapping_class(&self, _class: MappingFailure, _count: u64) {}

    pub fn record_lookup_result(&self, _count: usize) {}

    pub fn observe(&self, _kind: HistogramKind, _value_us: u64) {}

    pub fn tx(&self, _kind: TransportKind, _bytes: usize, _complete: bool) {}

    pub fn rx(&self, _kind: TransportKind, _bytes: usize) {}

    pub fn tcp_enqueue(&self, _bytes: usize) {}

    pub fn delivered(&self, _bytes: usize) {}

    pub fn set_claims(&self, _counts: [u64; 8]) {}

    pub fn snapshot(&self, wall: u64, now_ms: u64) -> Snapshot {
        Snapshot {
            enabled: false,
            event_time: wall,
            monotonic_ms: now_ms,
            counters: [0; Counter::COUNT],
            gauges: [0; Gauge::COUNT],
            drops: [0; DropReason::COUNT],
            mapping_failures: [0; MappingFailure::COUNT],
            lookup_results: [0; LookupSize::COUNT],
            claims: [0; 8],
            histograms: [HistogramSnapshot::default(); HistogramKind::COUNT],
            transports: [TransportSnapshot::default(); TRANSPORTS],
        }
    }
}

#[cfg(feature = "telemetry")]
fn bucket(value_us: u64) -> usize {
    BOUNDS_US
        .iter()
        .position(|bound| value_us <= *bound)
        .unwrap_or(BOUNDS_US.len())
}

/// `AtomicU64::fetch_add` wraps on overflow in every build; telemetry counters must saturate.
#[cfg(feature = "telemetry")]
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

#[cfg(feature = "telemetry")]
fn monotone_max(atom: &AtomicU64, value: u64) {
    let mut current = atom.load(Ordering::Relaxed);
    while value > current {
        match atom.compare_exchange_weak(current, value, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return,
            Err(actual) => current = actual,
        }
    }
}

#[cfg(all(test, feature = "telemetry"))]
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

#[cfg(all(test, target_os = "linux", feature = "telemetry"))]
mod benchmark;
pub(crate) mod config;
#[cfg(all(test, feature = "telemetry"))]
mod integration;
mod node;
#[cfg(all(feature = "telemetry", feature = "otel"))]
pub mod otel;
#[cfg(all(test, feature = "telemetry"))]
mod tests;

/// 本地控制接口的统计响应；不同平台只追加各自的事件列表。
pub(crate) fn statistics_event(mode: &'static str, snapshot: Snapshot) -> serde_json::Value {
    serde_json::json!({
        "event": "statistics",
        "mode": mode,
        "snapshot": snapshot,
        "counter_names": Counter::ALL.map(|counter| counter.name()).to_vec(),
        "gauge_names": Gauge::ALL.map(|gauge| gauge.name()).to_vec(),
        "drop_reasons": DropReason::ALL.map(|reason| reason.name()).to_vec(),
        "mapping_failure_reasons": MappingFailure::ALL.map(|reason| reason.name()).to_vec(),
        "lookup_size_buckets": LookupSize::ALL.map(|bucket| bucket.name()).to_vec(),
        "claim_states": CLAIM_STATES,
        "histogram_names": HistogramKind::ALL.map(|kind| kind.name()).to_vec(),
        "histogram_bounds_us": BOUNDS_US,
        "transport_order": TransportKind::NAMES,
    })
}
