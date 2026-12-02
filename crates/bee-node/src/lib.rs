//! Bounded UDP runtime with Cookie admission and authenticated NAT rebinding.
//!
//! Rebinding only republishes the validated `(local socket, remote)` pair of one Neighbor; the
//! end-to-end Session, Counter, Path, Label and Hop keys stay exactly where they were.
use bee_core::path_policy::{
    CompiledPathPolicy, Effective, PathFamily, PolicyAuthority, RoutePolicy,
};
use bee_core::transport::{PathChallenge, TransportKind, TransportPathId};
use bee_core::{
    EpochId, Error, NodeId, PathId, Result,
    control::{ControlReplay, ControlSender, Envelope, IngressMode, Payload, Request, UDP_MAX},
    cookie::CookieKeys,
    fragment::Reassembler,
    identity::{Identity, Trust},
    label::{Action, Ingress, RelayPolicy, State as LabelState},
    random,
    rebind::{Config as RebindConfig, Observation, Rebindings},
    session::{E2ePayload, Handshake, Mode, NeighborSession, Session},
};
use bee_path::{Access, Effect, Installer};
use bee_wire::{DATA_FRAME_MIN, FrameKind, classify};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io::ErrorKind,
    net::{SocketAddr, UdpSocket},
    sync::Arc,
};
mod admission;
#[cfg(test)]
mod admission_tests;
#[cfg(test)]
mod audit_tests;
#[cfg(target_os = "linux")]
mod authorization;
#[cfg(target_os = "linux")]
pub mod autonomy;
#[cfg(target_os = "linux")]
mod bench;
#[cfg(target_os = "linux")]
pub mod bind;
#[cfg(all(
    target_os = "linux",
    any(feature = "connectivity", feature = "connectivity-dht")
))]
pub mod connectivity;
#[cfg(target_os = "linux")]
pub mod controller;
#[cfg(all(test, target_os = "linux"))]
mod device_fault_tests;
#[cfg(test)]
mod egress_tests;
#[cfg(target_os = "linux")]
pub mod enrollment;
#[cfg(any(test, feature = "lab"))]
pub mod experiment;
#[cfg(any(
    test,
    feature = "lab",
    all(target_os = "linux", feature = "isolated-kernel-fixture")
))]
mod fixture_packet;
#[cfg(test)]
mod fragment_tests;
#[cfg(target_os = "linux")]
pub mod fs;
#[cfg(target_os = "linux")]
pub mod hostconfig;
#[cfg(target_os = "linux")]
pub mod identity;
#[cfg(test)]
mod install_fault;
#[cfg(all(target_os = "linux", feature = "isolated-kernel-fixture"))]
pub mod joint;
#[cfg(target_os = "linux")]
pub mod journal;
#[cfg(target_os = "linux")]
pub mod management;
#[cfg(target_os = "linux")]
pub mod management_rpc;
pub mod metrics;
#[cfg(test)]
mod metrics_tests;
#[cfg(all(test, target_os = "linux"))]
mod mtu_tests;
#[cfg(target_os = "linux")]
mod native;
#[cfg(test)]
mod neighbor_tests;
#[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
mod netif;
pub mod network_config;
#[cfg(test)]
mod packet_acl_tests;
#[cfg(target_os = "linux")]
pub mod permit;
#[cfg(target_os = "linux")]
pub mod rejoin;
mod runtime;
#[cfg(test)]
mod runtime_tests;
#[cfg(target_os = "linux")]
pub mod service;
#[cfg(test)]
mod stabilization_tests;
pub mod stream;
#[cfg(test)]
mod stream_tests;
mod stun;
#[cfg(test)]
mod stun_tests;
mod tcp;
#[cfg(test)]
mod tcp_tests;
pub mod telemetry;
pub mod toml_config;
#[cfg(target_os = "linux")]
pub mod tun;
use admission::{Admission, MAX_OUTPUTS};
pub use admission::{Limits, Rate};
pub use bee_core::policy::{DirectPolicy, Limits as PolicyLimits, TransportPolicy};
pub use stun::StunObservation;
#[cfg(target_os = "linux")]
pub use stun::{MappingSample, MappingSummary};

pub(crate) const MAX_BIND_ADDRESSES: usize = 8;
pub(crate) const MAX_NEIGHBOR_ENDPOINTS: usize = 4;
const RETRIES: [u64; 5] = [200, 400, 800, 1600, 3200];
const HALF_OPEN_TTL_MS: u64 = 10_000;
/// Longest scheduled interval between transport probes.
const PROBE_INTERVAL_MS: u64 = 20_000;
// Output credits cover control-plane work only, never established DATA.
const NODE_CONTROL_OUTPUT_BYTES: u64 = 4 << 20;
const PEER_CONTROL_OUTPUT_BYTES: u64 = 1 << 20;
/// Local challenge deadline; a candidate that is not confirmed inside it is dropped.
const REBIND_CHALLENGE_TTL_MS: u64 = 5_000;
/// Bound on destinations that are temporarily addressable for one charged probe.
const REBIND_MAX_ENDPOINTS: usize = 8;
const PMTU_SENT_LIMIT: usize = 128;
const PMTU_QUOTE_TTL_MS: u64 = 3_000;
const PMTU_ERRORS_PER_POLL: usize = 16;

#[cfg(all(test, target_os = "linux"))]
fn tuple_is_validated(
    validated: &BTreeMap<(usize, SocketAddr), u64>,
    socket: usize,
    address: SocketAddr,
    now: u64,
) -> bool {
    validated
        .get(&(socket, address))
        .is_some_and(|until| *until > now)
}

#[cfg(target_os = "linux")]
fn validated_native_direct(
    dynamic_udp4: bool,
    direct: bool,
    known: Option<NodeId>,
    claimed: NodeId,
    validated: bool,
) -> bool {
    dynamic_udp4 && direct && validated && known == Some(claimed)
}

/// Whether one received datagram was refused instead of the listener being unusable.
///
/// A permit answers with `NATIVE_*` and the direct policy with `POLICY_*`; both describe a
/// single refused datagram, so the poll loop records one drop and keeps receiving. Only a
/// closed, expired or unusable carrier stays fatal.
fn datagram_refused(error: &Error) -> bool {
    matches!(
        error,
        Error::Invalid(
            "NATIVE_RATE_LIMIT"
                | "NATIVE_ACCEPT_DENIED"
                | "NATIVE_ENDPOINT_DENIED"
                | "POLICY_RATE_LIMIT"
                | "POLICY_ACCEPT_DENIED"
                | "POLICY_ENDPOINT_DENIED"
        )
    )
}

#[cfg(all(test, target_os = "linux"))]
mod native_direct_tuple_tests {
    use super::*;

    #[test]
    fn reauthentication_requires_current_exact_direct_udp4_tuple() {
        let peer = [1; 32];
        let address: SocketAddr = "8.8.4.4:9000".parse().unwrap();
        let other: SocketAddr = "8.8.4.4:9001".parse().unwrap();
        let tuples = BTreeMap::from([((2, address), 101)]);
        let valid = tuple_is_validated(&tuples, 2, address, 100);
        assert!(validated_native_direct(true, true, Some(peer), peer, valid));
        for invalid in [
            tuple_is_validated(&tuples, 3, address, 100),
            tuple_is_validated(&tuples, 2, other, 100),
            tuple_is_validated(&tuples, 2, address, 101),
        ] {
            assert!(!validated_native_direct(
                true,
                true,
                Some(peer),
                peer,
                invalid
            ));
        }
        assert!(!validated_native_direct(true, true, None, peer, valid));
        assert!(!validated_native_direct(
            true,
            true,
            Some([2; 32]),
            peer,
            valid
        ));
        assert!(!validated_native_direct(
            false,
            true,
            Some(peer),
            peer,
            valid
        ));
        assert!(!validated_native_direct(
            true,
            false,
            Some(peer),
            peer,
            valid
        ));
    }
}

struct Bucket {
    tokens: u64,
    last: u64,
    capacity: u64,
    rate: u64,
    remainder: u64,
}
impl Bucket {
    fn new(capacity: u64, rate: u64) -> Self {
        Self {
            tokens: capacity,
            last: 0,
            capacity,
            rate,
            remainder: 0,
        }
    }
    fn refilled(&self, now: u64) -> (u64, u64) {
        let credit = now
            .saturating_sub(self.last)
            .saturating_mul(self.rate)
            .saturating_add(self.remainder);
        (
            self.capacity.min(self.tokens.saturating_add(credit / 1000)),
            credit % 1000,
        )
    }
    fn has_credit(&self, n: usize, now: u64) -> bool {
        n as u64 <= self.refilled(now).0
    }
    fn can_take(&mut self, n: usize, now: u64) -> bool {
        (self.tokens, self.remainder) = self.refilled(now);
        self.last = self.last.max(now);
        n as u64 <= self.tokens
    }
    fn take(&mut self, n: usize, now: u64) -> bool {
        if !self.can_take(n, now) {
            false
        } else {
            self.tokens -= n as u64;
            true
        }
    }
}
struct Neighbor {
    mtus: BTreeMap<Endpoint, usize>,
    /// Endpoints handed to `add_peer`; a rebind candidate never becomes one of these.
    configured: BTreeSet<SocketAddr>,
    /// Configured and temporarily admitted destinations with their validation deadline.
    endpoints: BTreeMap<SocketAddr, u64>,
    validated: BTreeMap<(usize, SocketAddr), u64>,
    dynamic: bool,
    output: Bucket,
    signatures: Bucket,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Endpoint {
    address: SocketAddr,
    socket: usize,
    tcp: bool,
}

impl Endpoint {
    fn kind(self) -> TransportKind {
        match (self.tcp, self.address.is_ipv6()) {
            (false, false) => TransportKind::Udp4,
            (false, true) => TransportKind::Udp6,
            (true, false) => TransportKind::Tcp4,
            (true, true) => TransportKind::Tcp6,
        }
    }
}

/// Direction is always local egress: a measured UDP route says nothing about inbound DATA.
#[derive(Clone, Copy, PartialEq, Eq)]
struct PmtuKey {
    peer: NodeId,
    endpoint: Endpoint,
    socket_generation: u64,
    hop_epoch: EpochId,
}

struct PmtuSent {
    key: PmtuKey,
    sent_at: u64,
    len: usize,
    quote: [u8; native::PMTU_QUOTE_LEN],
}

struct PmtuLimit {
    key: PmtuKey,
    limit: usize,
}

struct ControlArrival {
    endpoint: Endpoint,
    udp_arrival: bool,
    noise_precharged: bool,
}

#[derive(Clone)]
struct Datagram {
    next: NodeId,
    tcp: bool,
    address: SocketAddr,
    socket: usize,
    bytes: Vec<u8>,
}
struct Pending {
    packet: Datagram,
    next_at: u64,
    attempt: usize,
    probe: bool,
}
/// Signed challenge bytes kept outside `pending`: a retransmission repeats the identical
/// MessageID and signature, yet is charged against candidate credit every single time.
struct RebindProbe {
    packet: Datagram,
    next_at: u64,
    attempt: usize,
}
enum HandshakeProgress {
    Noise(Box<Handshake>),
    Reply(Box<NoiseReply>),
}

struct NoiseReply {
    request: PathId,
    request_noise: Vec<u8>,
    payload: Payload,
    keys: NoiseKeys,
}

enum NoiseKeys {
    EndToEnd(Box<Session>),
    Neighbor(NeighborSession),
}

struct HalfOpen {
    mode: Mode,
    neighbor: Option<NeighborSession>,
    peer: NodeId,
    state: Option<HandshakeProgress>,
    expected_epoch: Option<EpochId>,
    initiator: bool,
    tcp: bool,
    socket: usize,
    /// Exact tuple of this attempt, so a not-yet-validated address stays addressable until it ends.
    address: Option<SocketAddr>,
    cookie_retries: u8,
    expires: u64,
}
struct Challenge {
    peer: NodeId,
    tcp: bool,
    address: SocketAddr,
    socket: usize,
    value: [u8; 16],
    path: PathId,
    candidate: u32,
    message_id: PathId,
    expires: u64,
}
struct Cached {
    expires: u64,
    output: Vec<Datagram>,
}

#[derive(Default, Debug)]
pub struct Stats {
    pub sent_data: u64,
    pub wire_sent_data: u64,
    pub udp_sent_frames: u64,
    pub tcp_sent_frames: u64,
    pub tcp_received_frames: u64,
    pub tcp_disconnects: u64,
    pub forwarded: u64,
    pub delivered: u64,
    pub dropped: u64,
    pub retries: u64,
    pub control_errors: u64,
    pub unverified_input_bytes: u64,
    pub unverified_response_bytes: u64,
    pub cookie_retries_sent: u64,
    pub cookies_validated: u64,
    pub signature_checks: u64,
    pub noise_started: u64,
    pub cookie_key_rotations: u64,
    pub rebind_candidates: u64,
    pub rebind_probes: u64,
    pub rebind_probe_bytes: u64,
    /// Actual whole-wire bytes MAC-checked and credited to an admitted candidate.
    pub rebind_credited_bytes: u64,
    pub rebind_rejected: u64,
    pub rebind_commits: u64,
    pub stun_requests: u64,
    pub stun_replies: u64,
    pub stun_rejected: u64,
    pub last_drop: Option<&'static str>,
    pub drop_reasons: BTreeMap<&'static str, u64>,
}
pub struct Received {
    /// Index of the actual receiving UDP socket, not inferred from the inner packet.
    pub socket: usize,
    /// Authenticated immediate Neighbor of the final datagram (last fragment if reassembled).
    pub ingress: NodeId,
    pub peer: NodeId,
    pub epoch: EpochId,
    pub packet: Vec<u8>,
}

/// Read-only, current HopAuth transport behind an ACTIVE source path.
/// All addresses and the socket come from the same lookup used by DATA transmission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadyTransport {
    pub path: PathId,
    pub peer: NodeId,
    pub epoch: EpochId,
    pub next_hop: NodeId,
    pub hop_epoch: EpochId,
    pub generation: u32,
    pub label: u16,
    pub socket: usize,
    pub kind: TransportKind,
    pub local_addr: SocketAddr,
    pub remote_addr: SocketAddr,
    /// Minimum actual Path/tuple lease, in local monotonic milliseconds.
    pub expires_at: u64,
}

#[derive(Debug)]
pub struct Resources {
    #[cfg(target_os = "linux")]
    pub autonomy: Option<autonomy::Resources>,
    pub neighbors: usize,
    pub handshakes: usize,
    pub sessions: usize,
    pub hop_epochs: usize,
    pub paths: usize,
    pub labels: usize,
    pub path_metrics: usize,
    pub pending: usize,
    pub responses: usize,
    pub inbox: usize,
    pub source_ips: usize,
    pub prefixes: usize,
    pub routes: usize,
    pub candidates: usize,
    pub challenges: usize,
    pub rebind_candidates: usize,
    pub rebind_probes: usize,
    /// Committed selection records, one per (Peer, local socket).
    pub rebind_seats: usize,
    /// Published send targets that survived GC.
    pub rebind_selected: usize,
    /// Candidate tuple index entries, bounded by the candidate table itself.
    pub rebind_tuples: usize,
    /// Configured plus temporarily admitted endpoint entries across all Neighbors.
    pub rebind_endpoints: usize,
    pub stun_pending: usize,
    pub stun_observations: usize,
    pub label_limiters: usize,
    pub retained_packet_bytes: usize,
    pub tcp_connections: usize,
    pub tcp_queued_frames: usize,
    pub reassembly_groups: usize,
    pub reassembly_reserved_bytes: usize,
}

pub(crate) struct ManagementView {
    pub(crate) state: std::sync::Arc<bee_core::management::State>,
    pub(crate) ready: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pub(crate) version: std::sync::Arc<std::sync::atomic::AtomicU64>,
    pub(crate) addresses: std::sync::Arc<bee_core::ipam::State>,
    pub(crate) routes_required: bool,
    pub(crate) routes_version: u64,
    pub(crate) transport_version: u64,
    pub(crate) wall: u64,
    pub(crate) now: u64,
    pub(crate) observed: std::time::Instant,
    // Deterministic tests can advance the management clock without real elapsed time.
    #[cfg(test)]
    pub(crate) simulated_clock: bool,
}
impl ManagementView {
    pub(crate) fn wall_at(&self, now: Option<u64>) -> u64 {
        let elapsed = now.unwrap_or(self.now).saturating_sub(self.now) / 1000;
        #[cfg(test)]
        if self.simulated_clock {
            return self.wall.saturating_add(elapsed);
        }
        self.wall
            .saturating_add(elapsed.max(self.observed.elapsed().as_secs()))
    }
    pub(crate) fn address_for(
        &self,
        peer: NodeId,
        ipv6: bool,
        wall: u64,
    ) -> Option<std::net::IpAddr> {
        if !self.active() {
            return None;
        }
        self.addresses
            .active()
            .into_iter()
            .filter(|entry| {
                entry.node == peer
                    && entry.address.is_ipv6() == ipv6
                    && entry.kind != bee_core::management::ClaimKind::Guest
                    && self.addresses.owner_at(entry.address, &self.state, wall) == Some(peer)
            })
            .map(|entry| entry.address)
            .min()
    }
    fn active(&self) -> bool {
        self.ready.load(std::sync::atomic::Ordering::Acquire)
            && !self.state.is_unavailable()
            && (!self.routes_required
                || self.routes_version == self.version.load(std::sync::atomic::Ordering::Acquire))
    }
}

struct PathPolicyRuntime {
    local: CompiledPathPolicy,
    authority: PolicyAuthority,
    governed: BTreeMap<NodeId, Effective>,
    generation: u64,
    blocked: BTreeSet<NodeId>,
    fallback_count: u64,
    fallback_paths: BTreeSet<PathId>,
    bind_stale: bool,
}

impl Default for PathPolicyRuntime {
    fn default() -> Self {
        Self {
            local: CompiledPathPolicy::default(),
            authority: PolicyAuthority::Off,
            governed: BTreeMap::new(),
            generation: 0,
            blocked: BTreeSet::new(),
            fallback_count: 0,
            fallback_paths: BTreeSet::new(),
            bind_stale: false,
        }
    }
}

pub struct Node {
    #[cfg(target_os = "linux")]
    alias: String,
    #[cfg(all(
        target_os = "linux",
        any(feature = "connectivity-dht", feature = "connectivity-mapping")
    ))]
    native_member_anchor: std::sync::Mutex<native::member::MemberAnchor>,
    management_view: Option<ManagementView>,
    local_packet_acl: Vec<bee_core::management::PacketFilterRule>,
    management_failed: bool,
    #[cfg(target_os = "linux")]
    management_plane: Option<management::Plane>,
    #[cfg(target_os = "linux")]
    enrollment: Option<enrollment::Enrollment>,
    #[cfg(target_os = "linux")]
    service_plane: Option<service::Plane>,
    #[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
    port_mapping: Option<connectivity::mapping::PortMapping>,
    /// Monotonic generation source of this Node's mapping slots; a new enable never reuses one.
    #[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
    port_mapping_serial: u64,
    /// Latest logical time this Node was polled with, the bound a new mapping slot inherits.
    ///
    /// `enable_port_mapping` has no clock of its own and the backend publishes on its own schedule,
    /// so without this the first tick would date a value that waited out the enable as fresh.
    #[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
    port_mapping_polled_at: u64,
    /// Default-off background discovery; a shared pointer and a join slot only, never an actor.
    #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
    discovery: Option<connectivity::discovery::Discovery>,
    /// Outstanding shutdown of the worker above; it borrows no Node state, so a poll can reap it.
    #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
    discovery_cleanup: Option<connectivity::discovery::DiscoveryCleanup>,
    /// One mapping fact's first real-time deadline, retained across discovery reconstruction.
    #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
    discovery_announcement_window: Option<connectivity::discovery::AnnouncementWindow>,
    identity: Identity,
    trust: Trust,
    limits: Limits,
    admission: Admission,
    cookies: CookieKeys,
    cookie_rotated: u64,
    label_rates: BTreeMap<u16, Bucket>,
    sockets: Vec<runtime::Io<UdpSocket>>,
    tcp: BTreeMap<(usize, SocketAddr), tcp::Edge>,
    tcp_only: bool,
    /// The declared host permit, when the deployment adopted one.
    ///
    /// Native sockets are always opened through this handle, so the field is present on every
    /// platform even when it stays `None`.
    native: Option<permit::HostPermit>,
    /// The one policy that answers every transport question for this Node.
    native_policy: Arc<dyn TransportPolicy>,
    /// Re-entrancy depth of `native_operation`; metadata cleanup is deferred to the outer exit.
    native_depth: usize,
    #[cfg(target_os = "linux")]
    host_guard: Option<service::host::guard::Guard>,
    require_hop_auth: bool,
    trusted_sockets: BTreeSet<usize>,
    neighbors: BTreeMap<NodeId, Neighbor>,
    pmtu_egress: BTreeMap<(NodeId, Endpoint), PmtuLimit>,
    pmtu_sent: VecDeque<PmtuSent>,
    routes: BTreeMap<NodeId, NodeId>,
    paths: Installer,
    path_metrics: BTreeMap<PathId, metrics::PathMetrics>,
    signer: ControlSender,
    replay: ControlReplay,
    pending: BTreeMap<PathId, Pending>,
    responses: BTreeMap<(NodeId, PathId), Cached>,
    handshakes: BTreeMap<PathId, HalfOpen>,
    sessions: BTreeMap<(NodeId, EpochId), Session>,
    reassembler: Reassembler,
    fragmentation_enabled: bool,
    #[cfg(target_os = "linux")]
    bench: bench::State,
    preferred: BTreeMap<NodeId, EpochId>,
    hop_keys: BTreeMap<(NodeId, EpochId), NeighborSession>,
    hop_preferred: BTreeMap<NodeId, EpochId>,
    challenges: BTreeMap<PathId, Challenge>,
    rebindings: Rebindings,
    rebind_probes: BTreeMap<TransportPathId, RebindProbe>,
    /// Candidate tuple index only; it carries no key, payload or peer mapping beyond the id.
    rebind_tuples: BTreeMap<(u32, SocketAddr), TransportPathId>,
    /// The published remote address of each committed local socket, so a replaced tuple stops
    /// being a send target without deleting the configured fallback.
    rebind_selected: BTreeMap<(NodeId, u32), SocketAddr>,
    next_transport: TransportPathId,
    /// Bounded same-socket STUN transactions and observations; never a peer or path table.
    stun: stun::Collector,
    candidates: BTreeMap<(NodeId, u32), (SocketAddr, u64)>,
    source_paths: BTreeSet<PathId>,
    inbox: VecDeque<Received>,
    last_probe: u64,
    last_maintenance: Option<u64>,
    output: Bucket,
    policy: RelayPolicy,
    path_policy: PathPolicyRuntime,
    #[cfg(target_os = "linux")]
    family_preferences: Vec<bind::FamilyPreference>,
    pub stats: Stats,
    telemetry: std::sync::Arc<telemetry::Registry>,
    telemetry_at: u64,
    telemetry_pending_since: Option<u64>,
}
impl Node {
    fn endpoint_family_rank(&self, endpoint: Endpoint) -> u8 {
        #[cfg(target_os = "linux")]
        {
            let preferred = self
                .family_preferences
                .get(endpoint.socket)
                .copied()
                .unwrap_or_default();
            u8::from(matches!(
                (preferred, endpoint.address.is_ipv6()),
                (bind::FamilyPreference::PreferIpv4, true)
                    | (bind::FamilyPreference::PreferIpv6, false)
            ))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = endpoint;
            0
        }
    }

    fn effective_path_rule(&self, peer: NodeId) -> Option<Effective> {
        self.path_policy.governed.get(&peer).copied().or_else(|| {
            bee_core::path_policy::effective(
                self.path_policy
                    .local
                    .rule_for(&peer)
                    .map(|(rule, _, _)| rule),
                None,
                self.path_policy.authority,
            )
        })
    }

    fn check_policy_distance(&self, peer: NodeId, distance: usize) -> Result<()> {
        match self.effective_path_rule(peer) {
            Some(Effective::Conflict) => Err(Error::Invalid("POLICY_CONFLICT")),
            Some(Effective::Rule { route, .. })
                if !bee_core::path_policy::allows_hop_count(route, distance) =>
            {
                Err(Error::Invalid(match route {
                    RoutePolicy::RelayOnly => "POLICY_NO_RELAY_PATH",
                    _ => "POLICY_DIRECT_ONLY",
                }))
            }
            _ => Ok(()),
        }
    }

    fn check_neighbor_policy(&self, peer: NodeId) -> Result<()> {
        self.check_policy_distance(peer, 1)
    }

    fn check_policy_family(&self, peer: NodeId, ipv6: bool) -> Result<()> {
        match self.effective_path_rule(peer) {
            Some(Effective::Conflict) => Err(Error::Invalid("POLICY_CONFLICT")),
            Some(Effective::Rule { family, .. })
                if matches!(
                    (family, ipv6),
                    (PathFamily::Ipv4Only, true) | (PathFamily::Ipv6Only, false)
                ) =>
            {
                Err(Error::Invalid("POLICY_FAMILY_DENIED"))
            }
            _ => Ok(()),
        }
    }

    fn check_path_policy_hops(&self, hops: &[NodeId]) -> Result<()> {
        if self.path_policy.local.is_empty() && self.path_policy.governed.is_empty() {
            return Ok(());
        }
        let at = hops
            .iter()
            .position(|peer| *peer == self.id())
            .ok_or(Error::Invalid("NOT_ON_PATH"))?;
        for (index, peer) in hops.iter().enumerate() {
            if index != at {
                self.check_policy_distance(*peer, at.abs_diff(index))?;
            }
        }
        Ok(())
    }

    fn path_policy_family(&self, path: PathId, requested: Option<bool>) -> Result<Option<bool>> {
        if self.path_policy.local.is_empty() && self.path_policy.governed.is_empty() {
            return Ok(requested);
        }
        let hops = self
            .paths
            .hops(path)
            .ok_or(Error::Invalid("UNKNOWN_PATH"))?;
        self.hops_policy_family(hops, requested)
    }

    fn hops_policy_family(&self, hops: &[NodeId], requested: Option<bool>) -> Result<Option<bool>> {
        if self.path_policy.local.is_empty() && self.path_policy.governed.is_empty() {
            return Ok(requested);
        }
        self.check_path_policy_hops(hops)?;
        let mut required = requested;
        for peer in hops.iter().filter(|peer| **peer != self.id()) {
            if let Some(Effective::Rule { family, .. }) = self.effective_path_rule(*peer) {
                let family = match family {
                    PathFamily::Any => continue,
                    PathFamily::Ipv4Only => false,
                    PathFamily::Ipv6Only => true,
                };
                if required.is_some_and(|value| value != family) {
                    return Err(Error::Invalid("POLICY_FAMILY_DENIED"));
                }
                required = Some(family);
            }
        }
        Ok(required)
    }

    fn policy_control_family(&self, payload: &Payload) -> Result<Option<bool>> {
        if matches!(payload, Payload::Release { .. } | Payload::Abort { .. }) {
            return Ok(None);
        }
        let hops = match payload {
            Payload::Request(request) => Some(request.hops.as_slice()),
            _ => payload.path().and_then(|(path, _)| self.paths.hops(path)),
        };
        hops.map_or(Ok(None), |hops| self.hops_policy_family(hops, None))
    }

    /// Explicit isolated fallback policy: neither authentication nor DATA may use UDP.
    #[cfg(any(test, feature = "lab"))]
    pub fn require_tcp(&mut self) {
        self.tcp_only = true;
    }

    pub fn bind(identity: Identity, trust: Trust, addresses: &[SocketAddr]) -> Result<Self> {
        Self::bind_with_limits(identity, trust, addresses, Limits::default())
    }
    /// Binds a Node that needs no per-hop authentication, for local loopback labs only.
    ///
    /// Every address must be loopback: a Node that skips HopAuth has no authenticated ingress,
    /// so it may never be reachable from off-host. The gate is enforced here, at the one place
    /// that can turn the mode on, instead of being re-derived by each caller.
    #[cfg(any(test, feature = "lab"))]
    pub fn bind_trusted_lab(
        identity: Identity,
        trust: Trust,
        addresses: &[SocketAddr],
    ) -> Result<Self> {
        Self::bind_policy(
            identity,
            trust,
            addresses,
            false,
            Limits::default(),
            Arc::new(DirectPolicy::default()),
            None,
        )
    }
    pub fn bind_with_limits(
        identity: Identity,
        trust: Trust,
        addresses: &[SocketAddr],
        limits: Limits,
    ) -> Result<Self> {
        Self::bind_policy(
            identity,
            trust,
            addresses,
            true,
            limits,
            Arc::new(DirectPolicy::default()),
            None,
        )
    }
    /// Binds under an explicit transport policy that owns no permit.
    ///
    /// [`DirectPolicy`] is the production default. A deployment that loads a protected permit
    /// uses [`Self::bind_with_permit`] instead, because the permit is both the policy and the
    /// handle every native socket is opened through.
    pub fn bind_with_policy(
        identity: Identity,
        trust: Trust,
        addresses: &[SocketAddr],
        limits: Limits,
        policy: Arc<dyn TransportPolicy>,
    ) -> Result<Self> {
        Self::bind_policy(identity, trust, addresses, true, limits, policy, None)
    }
    /// Binds under one verified host permit.
    ///
    /// The permit answers every transport question and is the only handle the native sockets are
    /// opened through, so the policy and the sockets can never come from different declarations.
    pub fn bind_with_permit(
        identity: Identity,
        trust: Trust,
        addresses: &[SocketAddr],
        limits: Limits,
        permit: permit::HostPermit,
    ) -> Result<Self> {
        Self::bind_policy(
            identity,
            trust,
            addresses,
            true,
            limits,
            Arc::new(permit.clone()),
            Some(permit),
        )
    }
    pub(crate) fn bind_policy(
        identity: Identity,
        trust: Trust,
        addresses: &[SocketAddr],
        require_hop_auth: bool,
        limits: Limits,
        policy: Arc<dyn TransportPolicy>,
        permit: Option<permit::HostPermit>,
    ) -> Result<Self> {
        policy.check_alive()?;
        if !(1..=MAX_BIND_ADDRESSES).contains(&addresses.len())
            || addresses
                .iter()
                .enumerate()
                .any(|(index, address)| addresses[..index].contains(address))
        {
            return Err(Error::Invalid("BAD_BIND_ADDRESSES"));
        }
        #[cfg(not(any(test, feature = "lab")))]
        assert!(
            require_hop_auth,
            "trusted ingress is only available in lab builds"
        );
        // Trusted mode is loopback-only for the same reason it exists: without HopAuth there is
        // no authenticated ingress, so a non-loopback listener would be reachable unauthenticated.
        if !require_hop_auth && addresses.iter().any(|address| !address.ip().is_loopback()) {
            return Err(Error::Invalid("TRUSTED_LAB_REQUIRES_LOOPBACK"));
        }
        // A permit is a declaration about one network and one node. Binding it elsewhere would
        // let a permit issued for one identity answer for every later transport decision of
        // another, so the binding is checked on every entry point, not only the member loader.
        if let Some(permit) = &permit
            && (permit.network_id() != trust.network || permit.local_node_id() != identity.id())
        {
            return Err(Error::Invalid("NATIVE_IDENTITY_CONTEXT"));
        }
        // The policy authorizes the bind on both paths: a permit answers with its own declared
        // listener set, and the default direct policy applies the unicast shape rule. Skipping
        // the call for one path would leave the documented policy unenforced on it.
        for address in addresses {
            policy.check_bind(bee_core::native::Protocol::Udp, *address)?;
        }
        let allow_relay = trust.member(&identity.id())?.relay;
        let mut paths = Installer::new(identity.id(), trust.network);
        paths.labels = bee_core::label::Labels::with_start(u16::from_be_bytes(random()?));
        limits.validate(trust.members.len())?;
        let rebind_config = RebindConfig {
            max_candidates: limits.rebind_candidates,
            max_per_peer: limits.rebind_per_peer,
            max_peers: limits.neighbors,
            max_probes: RebindConfig::default().max_probes,
            // Both bounds are the same local constant: a candidate must not outlive the challenge
            // it was created for, or an expired descriptor would keep being reused.
            candidate_ttl_ms: REBIND_CHALLENGE_TTL_MS,
            challenge_ttl_ms: REBIND_CHALLENGE_TTL_MS,
            cooldown_ms: RebindConfig::default().cooldown_ms,
        };
        let rebindings = match &permit {
            Some(permit) => Rebindings::new_native(rebind_config, permit.core().clone())?,
            None => Rebindings::new(rebind_config)?,
        };
        let mut sockets = Vec::new();
        for address in addresses {
            let socket = match &permit {
                Some(permit) => native::bind_udp(permit, *address)?,
                None => UdpSocket::bind(address)?,
            };
            socket.set_nonblocking(true)?;
            native::configure_mesh_pmtu(&socket)?;
            sockets.push(socket.into());
        }
        Ok(Self {
            #[cfg(target_os = "linux")]
            alias: "bee".to_owned(),
            #[cfg(all(
                target_os = "linux",
                any(feature = "connectivity-dht", feature = "connectivity-mapping")
            ))]
            native_member_anchor: std::sync::Mutex::new(native::member::MemberAnchor::default()),
            management_view: None,
            local_packet_acl: Vec::new(),
            management_failed: false,
            path_policy: PathPolicyRuntime::default(),
            #[cfg(target_os = "linux")]
            family_preferences: Vec::new(),
            #[cfg(target_os = "linux")]
            management_plane: None,
            #[cfg(target_os = "linux")]
            enrollment: None,
            #[cfg(target_os = "linux")]
            service_plane: None,
            #[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
            port_mapping: None,
            #[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
            port_mapping_serial: 0,
            #[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
            port_mapping_polled_at: 0,
            #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
            discovery: None,
            #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
            discovery_cleanup: None,
            #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
            discovery_announcement_window: None,
            identity,
            trust,
            admission: Admission::new(&limits),
            limits,
            cookies: CookieKeys::new()?,
            cookie_rotated: 0,
            label_rates: BTreeMap::new(),
            trusted_sockets: if require_hop_auth {
                BTreeSet::new()
            } else {
                (0..sockets.len()).collect()
            },
            sockets,
            tcp: BTreeMap::new(),
            tcp_only: false,
            native: permit.clone(),
            native_policy: policy,
            native_depth: 0,
            #[cfg(target_os = "linux")]
            host_guard: None,
            require_hop_auth,
            neighbors: BTreeMap::new(),
            pmtu_egress: BTreeMap::new(),
            pmtu_sent: VecDeque::new(),
            routes: BTreeMap::new(),
            paths,
            path_metrics: BTreeMap::new(),
            signer: ControlSender::default(),
            replay: ControlReplay::default(),
            pending: BTreeMap::new(),
            responses: BTreeMap::new(),
            handshakes: BTreeMap::new(),
            sessions: BTreeMap::new(),
            reassembler: Reassembler::default(),
            fragmentation_enabled: true,
            #[cfg(target_os = "linux")]
            bench: bench::State::default(),
            preferred: BTreeMap::new(),
            hop_keys: BTreeMap::new(),
            hop_preferred: BTreeMap::new(),
            challenges: BTreeMap::new(),
            rebindings,
            rebind_probes: BTreeMap::new(),
            rebind_tuples: BTreeMap::new(),
            rebind_selected: BTreeMap::new(),
            next_transport: 1,
            stun: stun::Collector::new(),
            candidates: BTreeMap::new(),
            source_paths: BTreeSet::new(),
            inbox: VecDeque::new(),
            last_probe: 0,
            last_maintenance: None,

            output: Bucket::new(NODE_CONTROL_OUTPUT_BYTES, NODE_CONTROL_OUTPUT_BYTES),
            policy: RelayPolicy {
                allow_relay,
                live_neighbors: BTreeSet::new(),
            },
            stats: Stats::default(),
            telemetry: std::sync::Arc::new(telemetry::Registry::default()),
            telemetry_at: 0,
            telemetry_pending_since: None,
        })
    }
    /// Re-reads the transport policy before every entry point that touches transport state.
    ///
    /// A policy that has closed tears this Node down instead of limping on: the sockets, the
    /// retransmission tables and the discovery/mapping jobs all belong to the authority that
    /// just ended, so keeping any of them would keep acting without it.
    fn check_native(&mut self) -> Result<()> {
        // A permit revalidates the kernel facts it declared; a direct policy has none to re-read.
        let alive = match &self.native {
            Some(permit) => permit.check(),
            None => self.transport_policy().check_alive(),
        };
        if let Err(error) = alive {
            #[cfg(feature = "connectivity-mapping")]
            self.port_mapping_stop_native();
            if let Some(permit) = &self.native {
                permit.close();
            }
            self.sockets.clear();
            self.tcp.clear();
            return Err(error);
        }
        Ok(())
    }

    fn check_management_available(&self) -> Result<()> {
        if self.management_failed {
            return Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"));
        }
        Ok(())
    }

    /// Runs one unit of work under the transport policy, so a closed policy cleans up exactly once.
    ///
    /// The depth counter is the re-entrancy floor: a nested call never clears metadata an outer
    /// call still owns, and a panic unwinds through the same decrement so the depth cannot leak.
    fn native_operation<T>(&mut self, operation: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        self.native_depth += 1;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_management_available()?;
            // A policy that is already closed refuses the work itself, at the outermost entry.
            if self.native_depth == 1
                && let Err(error) = self.transport_policy().check_alive()
            {
                self.clear_closed_native();
                return Err(error);
            }
            operation(self)
        }));
        self.native_depth -= 1;
        let permission = self.check_native();
        if self.native_depth == 0 && permission.is_err() {
            self.clear_closed_native();
        }
        match result {
            Ok(result) => {
                permission?;
                result
            }
            Err(payload) => std::panic::resume_unwind(payload),
        }
    }

    /// Re-checks that every bound UDP socket still belongs to the observing namespace.
    ///
    /// Only sockets opened under a permit are re-checked: an ordinary OS socket has no
    /// declaration to compare with, and its namespace is the one it was bound in.
    fn check_native_sockets(&mut self) -> Result<()> {
        self.check_native()?;
        if let Some(permit) = &self.native {
            let result = self
                .sockets
                .iter()
                .try_for_each(|socket| native::check_udp_socket(permit, socket).map(|_| ()));
            if let Err(error) = result {
                self.check_native()?;
                return Err(error);
            }
        }
        Ok(())
    }

    /// Drops every piece of transport metadata a closed policy can no longer own.
    ///
    /// Anti-replay tombstones stay: they are what stops a replayed frame from being accepted once
    /// the Node is rebuilt, so retiring them would turn a shutdown into a replay window.
    fn clear_closed_native(&mut self) {
        // The last observed Installer clock preserves quarantine and replay retention.
        self.paths
            .retire_all(self.last_maintenance.unwrap_or(0) / 1000);
        self.label_rates.clear();
        self.path_metrics.clear();
        self.reassembler = Reassembler::default();
        self.pending.clear();
        self.responses.clear();
        self.handshakes.clear();
        self.sessions.clear();
        self.hop_keys.clear();
        self.hop_preferred.clear();
        self.preferred.clear();
        for peer in self.neighbors.keys().copied() {
            self.rebindings.invalidate_peer(self.trust.network, peer);
        }
        self.neighbors.clear();
        self.pmtu_egress.clear();
        self.pmtu_sent.clear();
        self.routes.clear();
        self.inbox.clear();
        self.challenges.clear();
        self.rebind_probes.clear();
        self.rebind_tuples.clear();
        self.rebind_selected.clear();
        self.rebindings.expire(0);
        self.stun = stun::Collector::new();
        self.candidates.clear();
        self.source_paths.clear();
        self.policy.live_neighbors.clear();
        self.policy.allow_relay = false;
        self.enrollment = None;
        self.service_plane = None;
        self.management_plane = None;
        #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
        {
            // Dropping the handle only signals; the worker closes its own actor thread.
            self.discovery = None;
            self.discovery_cleanup = None;
        }
        if let Some(view) = &self.management_view {
            view.ready
                .store(false, std::sync::atomic::Ordering::Release);
        }
    }

    /// Whether this Node's policy admits `address` as a transport for the already-trusted `peer`.
    ///
    /// The identity has to be in `Trust` before this is asked, so a policy answer can only narrow
    /// an established membership; it never establishes one.
    fn peer_address_permitted(&self, peer: NodeId, address: SocketAddr) -> bool {
        self.transport_policy()
            .check_peer(bee_core::native::Protocol::Udp, peer, address)
            .is_ok()
    }

    #[cfg(all(
        target_os = "linux",
        any(feature = "connectivity", feature = "connectivity-dht")
    ))]
    fn discovered_peer_address_permitted(&self, peer: NodeId, address: SocketAddr) -> bool {
        if let Some(permit) = &self.native {
            // The isolated DHT role admits discovered peers only through the declared endpoint
            // list; it never implies the dynamic `discovery_peers` capability.
            if permit.core().isolated_dht_role() {
                return address.is_ipv4()
                    && permit
                        .core()
                        .check_peer(bee_core::native::Protocol::Udp, peer, address)
                        .is_ok();
            }
            return permit.core().discovery_peers()
                && address.is_ipv4()
                && permit
                    .core()
                    .check_discovery_peer(bee_core::native::Protocol::Udp, peer, address)
                    .is_ok();
        }
        self.peer_address_permitted(peer, address)
    }

    #[cfg(target_os = "linux")]
    fn check_discovery_management(&self, peer: NodeId, wall: u64, now: u64) -> Result<()> {
        if self.management_plane.is_some() && self.management_view.is_none() {
            return Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"));
        }
        if let Some(view) = &self.management_view {
            let wall = view.wall_at(Some(now)).max(wall);
            if !view.active()
                || view.state.member(&self.id(), wall).is_none()
                || view.state.member(&peer, wall).is_none()
            {
                return Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"));
            }
        }
        Ok(())
    }

    // Callers must first validate the identity and tuple; this only reserves a bounded placeholder.
    fn reserve_discovery_tuple(
        &mut self,
        peer: NodeId,
        address: SocketAddr,
    ) -> Result<(bool, bool)> {
        if self.tuple_owner(address).is_some_and(|owner| owner != peer) {
            return Err(Error::Invalid("DISCOVERED_NEIGHBOR_CROSS_PEER"));
        }
        let created = !self.neighbors.contains_key(&peer);
        if created {
            if self.neighbors.len() >= self.limits.neighbors {
                return Err(Error::Invalid("NEIGHBOR_RESOURCE_LIMITED"));
            }
            self.neighbors.insert(
                peer,
                Neighbor {
                    mtus: BTreeMap::new(),
                    configured: BTreeSet::new(),
                    validated: BTreeMap::new(),
                    endpoints: BTreeMap::new(),
                    dynamic: true,

                    output: Bucket::new(PEER_CONTROL_OUTPUT_BYTES, PEER_CONTROL_OUTPUT_BYTES),
                    signatures: Bucket::new(
                        self.limits.neighbor.burst,
                        self.limits.neighbor.per_second,
                    ),
                },
            );
        }
        let neighbor = self.neighbors.get_mut(&peer).expect("reserved neighbor");
        let known = neighbor.endpoints.contains_key(&address);
        if !known && neighbor.endpoints.len() >= REBIND_MAX_ENDPOINTS {
            return Err(Error::Invalid("REBIND_ENDPOINT_CAPACITY"));
        }
        if !known {
            neighbor.endpoints.insert(address, 0);
        }
        Ok((created, known))
    }

    /// One outbound datagram, authorized and charged by the Node's transport policy.
    ///
    /// A permit-backed Node delegates to the native path, which re-checks its own declaration and
    /// spends the permit's shared buckets. The direct path answers the same questions through
    /// [`Self::transport_policy`], so `DirectPolicy`'s ceilings are enforced on the node that
    /// actually runs it instead of only being declared.
    fn send_udp_checked(
        &mut self,
        index: usize,
        peer: Option<NodeId>,
        address: SocketAddr,
        bytes: &[u8],
    ) -> Result<usize> {
        #[cfg(target_os = "linux")]
        self.check_host_endpoint(address.ip())?;
        self.check_native_sockets()?;
        let socket = self.sockets.get(index).ok_or(Error::Invalid("NO_SOCKET"))?;
        let direct = self.native.is_none().then(|| {
            // Data spends bytes; control and other frames spend one datagram attempt (bytes plus
            // one control object), which is the same split the native path uses.
            let policy = self.transport_policy();
            if classify(bytes) == FrameKind::Data {
                policy
                    .check_peer(
                        bee_core::native::Protocol::Udp,
                        peer.ok_or(Error::Invalid("NATIVE_PEER_REQUIRED"))?,
                        address,
                    )
                    .and_then(|()| policy.charge_bytes(bytes.len()))
            } else {
                match peer {
                    Some(peer) => policy.check_peer(bee_core::native::Protocol::Udp, peer, address),
                    None => policy.check_endpoint(bee_core::native::Protocol::Udp, address),
                }
                .and_then(|()| policy.charge_datagram(bytes.len()))
            }
        });
        if let Some(Err(error)) = direct {
            self.check_native()?;
            return Err(error);
        }
        let result = socket.try_core(tokio::io::Interest::WRITABLE, |socket| match &self.native {
            Some(permit) => native::send_udp(permit, socket, peer, address, bytes),
            None => socket.send_to(bytes, address).map_err(Into::into),
        });
        if result.is_err() {
            self.check_native()?;
        }
        result
    }

    /// One inbound datagram, accepted, authorized and charged by the transport policy.
    ///
    /// The receive itself has to happen before the policy can be asked about the source, so a
    /// refusal drops the datagram exactly as the native path does. Only the direct path charges
    /// here: the native path already spent its own bytes inside `native::recv_udp`.
    fn recv_udp_checked(&mut self, index: usize, buffer: &mut [u8]) -> Result<(usize, SocketAddr)> {
        self.check_native_sockets()?;
        let socket = self.sockets.get(index).ok_or(Error::Invalid("NO_SOCKET"))?;
        let result = socket.try_core(tokio::io::Interest::READABLE, |socket| match &self.native {
            Some(permit) => native::recv_udp(permit, socket, buffer),
            None => socket.recv_from(buffer).map_err(Into::into),
        });
        if result.is_err() {
            self.check_native()?;
        }
        let (n, remote) = result?;
        if self.native.is_none() {
            let local = self.sockets[index].local_addr()?;
            let policy = self.transport_policy();
            let outcome = policy
                .check_accept(bee_core::native::Protocol::Udp, local, remote)
                .and_then(|_| policy.check_endpoint(bee_core::native::Protocol::Udp, remote))
                .and_then(|()| policy.charge_bytes(n));
            if let Err(error) = outcome {
                self.check_native()?;
                return Err(error);
            }
        }
        Ok((n, remote))
    }

    pub fn id(&self) -> NodeId {
        self.identity.id()
    }
    pub fn addresses(&self) -> Result<Vec<SocketAddr>> {
        self.sockets
            .iter()
            .map(|s| s.local_addr().map_err(Into::into))
            .collect()
    }
    /// Only locally configured endpoints may be probed or used as a forwarding destination.
    pub fn add_peer(&mut self, id: NodeId, addresses: Vec<SocketAddr>) -> Result<()> {
        self.native_operation(|node| node.add_peer_active(id, addresses))
    }

    fn add_peer_active(&mut self, id: NodeId, addresses: Vec<SocketAddr>) -> Result<()> {
        self.check_native()?;
        self.trust.member(&id)?;
        if id == self.id()
            || self.neighbors.len() >= self.limits.neighbors
            || addresses.is_empty()
            || addresses.len() > MAX_NEIGHBOR_ENDPOINTS
        {
            return Err(Error::Invalid("BAD_NEIGHBOR"));
        }
        for address in &addresses {
            if (!self.require_hop_auth && !address.ip().is_loopback())
                || !self.peer_address_permitted(id, *address)
                || address.port() == 0
                || address.ip().is_unspecified()
                || address.ip().is_multicast()
                || self
                    .neighbors
                    .values()
                    .any(|p| p.endpoints.contains_key(address))
            {
                return Err(Error::Invalid("BAD_OR_DUPLICATE_ENDPOINT"));
            }
        }
        self.neighbors.insert(
            id,
            Neighbor {
                mtus: BTreeMap::new(),
                configured: addresses.iter().copied().collect(),
                endpoints: addresses.into_iter().map(|a| (a, 0)).collect(),
                validated: BTreeMap::new(),
                dynamic: false,

                output: Bucket::new(PEER_CONTROL_OUTPUT_BYTES, PEER_CONTROL_OUTPUT_BYTES),
                signatures: Bucket::new(
                    self.limits.neighbor.burst,
                    self.limits.neighbor.per_second,
                ),
            },
        );
        self.routes.insert(id, id);
        Ok(())
    }
    pub fn set_route(&mut self, destination: NodeId, next: NodeId) -> Result<()> {
        self.native_operation(|node| node.set_route_active(destination, next))
    }

    fn set_route_active(&mut self, destination: NodeId, next: NodeId) -> Result<()> {
        self.check_native()?;
        #[cfg(target_os = "linux")]
        if let Some(permit) = &self.native {
            permit.core().check_identity(destination)?;
            permit.core().check_identity(next)?;
        }
        self.trust.member(&destination)?;
        if !self.neighbors.contains_key(&next) {
            return Err(Error::Invalid("NO_NEIGHBOR"));
        }
        if !self.routes.contains_key(&destination) && self.routes.len() >= 4096 {
            return Err(Error::Invalid("ROUTE_RESOURCE_LIMITED"));
        }
        self.routes.insert(destination, next);
        Ok(())
    }
    fn live(&self, now: u64) -> BTreeSet<NodeId> {
        self.neighbors
            .keys()
            .copied()
            .filter(|peer| self.ready_endpoint(*peer, now, None).is_ok())
            .collect()
    }
    fn links(&self, now: u64) -> BTreeMap<NodeId, IngressMode> {
        self.live(now)
            .into_iter()
            .filter_map(|peer| {
                if self.require_hop_auth {
                    self.neighbor_epoch(peer)
                        .map(|epoch| (peer, IngressMode::HopAuth { epoch }))
                } else {
                    Some((peer, IngressMode::TrustedLab))
                }
            })
            .collect()
    }
    fn epochs(&self) -> BTreeSet<(NodeId, EpochId)> {
        self.sessions
            .keys()
            .copied()
            .filter(|(peer, epoch)| {
                // Split keys are staged before mutual READY; keep confirmed retired epochs.
                !self.handshakes.values().any(|h| {
                    h.mode == Mode::EndToEnd && h.peer == *peer && h.expected_epoch == Some(*epoch)
                })
            })
            .collect()
    }
    fn endpoint(&self, next: NodeId, now: u64, ipv6: Option<bool>) -> Result<SocketAddr> {
        Ok(self.ready_endpoint(next, now, ipv6)?.address)
    }

    fn ready_transports(
        &self,
        peer: NodeId,
        now: u64,
    ) -> impl Iterator<Item = (Endpoint, u64)> + '_ {
        self.tcp
            .iter()
            .filter_map(move |(&(socket, address), edge)| {
                (edge.peer == peer && edge.ready && edge.until > now).then_some((
                    Endpoint {
                        socket,
                        address,
                        tcp: true,
                    },
                    edge.until,
                ))
            })
            .chain(
                self.neighbors
                    .get(&peer)
                    .into_iter()
                    .flat_map(move |neighbor| {
                        neighbor
                            .validated
                            .iter()
                            .filter_map(move |(&(socket, address), &until)| {
                                (!self.tcp_only && until > now).then_some((
                                    Endpoint {
                                        socket,
                                        address,
                                        tcp: false,
                                    },
                                    until,
                                ))
                            })
                    }),
            )
    }

    fn ready_endpoint(&self, peer: NodeId, now: u64, ipv6: Option<bool>) -> Result<Endpoint> {
        self.select_ready_endpoint(peer, now, ipv6, |_| true)
            .ok_or(Error::Invalid("NO_VALIDATED_TRANSPORT"))
    }

    fn select_ready_endpoint(
        &self,
        peer: NodeId,
        now: u64,
        ipv6: Option<bool>,
        allowed: impl Fn(Endpoint) -> bool,
    ) -> Option<Endpoint> {
        self.ready_transports(peer, now)
            .filter(|(endpoint, _)| {
                ipv6.is_none_or(|v| endpoint.address.is_ipv6() == v) && allowed(*endpoint)
            })
            .min_by_key(|(endpoint, _)| {
                let rebound = !endpoint.tcp
                    && self.rebind_selected.get(&(peer, endpoint.socket as u32))
                        == Some(&endpoint.address);
                (
                    self.endpoint_family_rank(*endpoint),
                    !rebound,
                    !endpoint.tcp,
                    endpoint.address,
                    endpoint.socket,
                )
            })
            .map(|(endpoint, _)| endpoint)
    }

    fn ready_data_endpoint(&self, peer: NodeId, now: u64, ipv6: Option<bool>) -> Result<Endpoint> {
        let preferred = self.ready_endpoint(peer, now, ipv6)?;
        let usable = |endpoint| {
            self.observed_udp_limit(peer, endpoint, now)
                .is_none_or(|limit| limit >= DATA_FRAME_MIN)
        };
        if usable(preferred) {
            return Ok(preferred);
        }
        self.select_ready_endpoint(peer, now, ipv6, usable)
            .ok_or(Error::Invalid("MTU_TOO_SMALL"))
    }

    fn ready_control_endpoint(&self, peer: NodeId, now: u64) -> Result<Endpoint> {
        match self.ready_data_endpoint(peer, now, None) {
            // Keep small controls, including recovery and teardown, possible on the last tuple.
            Err(Error::Invalid("MTU_TOO_SMALL")) => self.ready_endpoint(peer, now, None),
            endpoint => endpoint,
        }
    }

    fn ready_forward_endpoint(
        &self,
        peer: NodeId,
        now: u64,
        len: usize,
        ipv6: Option<bool>,
    ) -> Result<Endpoint> {
        let preferred = self.ready_data_endpoint(peer, now, ipv6)?;
        if self
            .observed_udp_limit(peer, preferred, now)
            .is_none_or(|limit| limit >= len)
        {
            return Ok(preferred);
        }
        self.select_ready_endpoint(peer, now, ipv6, |endpoint| {
            endpoint != preferred
                && self
                    .outbound_budget(peer, endpoint, now)
                    .is_ok_and(|limit| limit >= len)
        })
        .ok_or(Error::Invalid("PATH_MTU_EXCEEDED"))
    }

    fn validated_until(&self, peer: NodeId, endpoint: Endpoint) -> Option<u64> {
        let key = (endpoint.socket, endpoint.address);
        if endpoint.tcp {
            self.tcp
                .get(&key)
                .filter(|edge| edge.peer == peer)
                .map(|edge| edge.until)
        } else {
            self.neighbors.get(&peer)?.validated.get(&key).copied()
        }
    }
    fn route_next(&self, to: NodeId) -> Result<NodeId> {
        self.routes
            .get(&to)
            .copied()
            .ok_or(Error::Invalid("NO_CONTROL_ROUTE"))
    }
    fn udp_endpoint(&self, next: NodeId, address: SocketAddr) -> Result<Endpoint> {
        let known = self.neighbors.get(&next).and_then(|n| {
            n.validated
                .iter()
                .filter(|((_, remote), _)| *remote == address)
                .max_by_key(|(_, until)| *until)
                .map(|((socket, _), _)| *socket)
        });
        let socket = known
            .or_else(|| {
                self.sockets.iter().position(|s| {
                    s.local_addr()
                        .is_ok_and(|a| a.is_ipv6() == address.is_ipv6())
                })
            })
            .ok_or(Error::Invalid("NO_SOCKET_FAMILY"))?;
        Ok(Endpoint {
            address,
            socket,
            tcp: false,
        })
    }
    fn validate_transport(&mut self, peer: NodeId, endpoint: Endpoint, until: u64) -> Result<()> {
        if endpoint.tcp {
            let edge = self
                .tcp
                .get_mut(&(endpoint.socket, endpoint.address))
                .filter(|edge| edge.peer == peer)
                .ok_or(Error::Invalid("TCP_PEER_MISMATCH"))?;
            edge.until = edge.until.max(until);
            return Ok(());
        }
        let n = self
            .neighbors
            .get_mut(&peer)
            .ok_or(Error::Invalid("NO_NEIGHBOR"))?;
        let deadline = n
            .endpoints
            .get_mut(&endpoint.address)
            .ok_or(Error::Invalid("UNKNOWN_ENDPOINT"))?;
        if n.validated.len() >= 4
            && !n
                .validated
                .contains_key(&(endpoint.socket, endpoint.address))
        {
            return Err(Error::Invalid("TRANSPORT_RESOURCE_LIMITED"));
        }
        *deadline = (*deadline).max(until);
        n.validated
            .insert((endpoint.socket, endpoint.address), until);
        Ok(())
    }

    /// The single Neighbor an address belongs to, if any. Candidate addresses are admitted into
    /// the same bounded table, so an already claimed tuple is never re-owned.
    fn tuple_owner(&self, address: SocketAddr) -> Option<NodeId> {
        self.neighbors
            .iter()
            .find(|(_, neighbor)| neighbor.endpoints.contains_key(&address))
            .map(|(id, _)| *id)
    }

    /// A Neighbor with neither a configured nor a validated tuple is only the placeholder of a
    /// discovered attempt: no operator transport and no verified one exists to be rebound.
    fn discovery_placeholder(&self, peer: NodeId) -> bool {
        self.neighbors
            .get(&peer)
            .is_some_and(|neighbor| neighbor.configured.is_empty() && neighbor.validated.is_empty())
    }

    /// Pure capacity precheck for one probe destination, so a full table rejects before any
    /// candidate or placeholder is created.
    fn endpoint_capacity(&self, peer: NodeId, address: SocketAddr) -> bool {
        self.neighbors.get(&peer).is_some_and(|neighbor| {
            neighbor.endpoints.contains_key(&address)
                || neighbor.endpoints.len() < REBIND_MAX_ENDPOINTS
        })
    }

    /// Temporarily admits one probe destination. Bounded per peer and pruned by `rebind_gc`:
    /// only configured addresses, live selections and pending candidates may stay.
    fn rebind_endpoint(&mut self, peer: NodeId, address: SocketAddr) -> Result<()> {
        let neighbor = self
            .neighbors
            .get_mut(&peer)
            .ok_or(Error::Invalid("NO_NEIGHBOR"))?;
        if neighbor.endpoints.contains_key(&address) {
            return Ok(());
        }
        if neighbor.endpoints.len() >= REBIND_MAX_ENDPOINTS {
            return Err(Error::Invalid("REBIND_ENDPOINT_CAPACITY"));
        }
        neighbor.endpoints.insert(address, 0);
        Ok(())
    }

    /// Read-only HOP precheck for DATA from a tuple this Node has not validated. Only a genuine
    /// MAC of the Label's fixed key can create a bounded candidate; the triggering frame is still
    /// dropped here, never replayed, forwarded, rewritten or cached, and no failure is answered.
    fn rebind_observe(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let local = self
            .sockets
            .get(socket_index)
            .ok_or(Error::Invalid("NO_SOCKET"))?
            .local_addr()?;
        // Cheapest checks first, and both before any rate-limited table: an unknown Label must not
        // occupy an active-label limiter, and a revoked or unknown ingress Peer falls out as an
        // unknown tuple exactly like queued DATA from it always did. A Relay is
        // `relay=true/data=false`, so endpoint DATA permission is not re-checked here; Label/Path
        // authorization stays its only owner.
        let (_, label) = bee_wire::hop_fields(bytes)?;
        let (peer, label_epoch) = match self.paths.labels.get(label) {
            Ok(binding) => (
                binding.ingress,
                match binding.mode {
                    IngressMode::HopAuth { epoch } => Some(epoch),
                    IngressMode::TrustedLab => None,
                },
            ),
            Err(_) => return Err(Error::Invalid("UNKNOWN_ENDPOINT")),
        };
        #[cfg(target_os = "linux")]
        if let Some(permit) = &self.native
            && permit.core().discovery_peers()
            && local.is_ipv4()
            && address.is_ipv4()
        {
            permit
                .core()
                .check_discovery_peer(bee_core::native::Protocol::Udp, peer, address)?;
        }
        if self.trust.member(&peer).is_err() || !self.neighbors.contains_key(&peer) {
            return Err(Error::Invalid("UNKNOWN_ENDPOINT"));
        }
        if let Some(epoch) = label_epoch
            && self.hop_preferred.get(&peer).copied() != Some(epoch)
        {
            return Err(Error::Invalid("UNKNOWN_ENDPOINT"));
        }
        let ingress =
            self.paths
                .labels
                .preview_candidate_ms(self.trust.network, bytes, now, &self.policy)?;
        if ingress.peer != peer || label_epoch.is_some_and(|epoch| epoch != ingress.hop_epoch) {
            return Err(Error::Invalid("UNKNOWN_ENDPOINT"));
        }
        self.check_data_access(
            ingress.path,
            peer,
            self.paths.labels.get(label)?.action,
            now,
        )?;
        if self.tuple_owner(address).is_some_and(|owner| owner != peer) {
            return Err(Error::Invalid("UNKNOWN_ENDPOINT"));
        }
        if !self.label_rates.contains_key(&label) && self.label_rates.len() >= self.limits.labels {
            return Err(Error::Invalid("LABEL_RATE_RESOURCE_LIMITED"));
        }
        let rate = self.limits.label;
        if !self
            .label_rates
            .entry(label)
            .or_insert_with(|| Bucket::new(rate.burst, rate.per_second))
            .take(1, now)
        {
            return Err(Error::Invalid("LABEL_RATE_LIMITED"));
        }
        let socket = socket_index as u32;
        // Expired descriptors must be reaped before the lookup, otherwise the first packet of a
        // batch would still be credited to a candidate whose challenge deadline has already passed.
        self.rebind_gc(now);
        let existing =
            self.rebindings
                .by_tuple_at(self.trust.network, peer, socket, local, address, now);
        // Capacity is a pure precheck: a full table must not grow a candidate or an endpoint
        // placeholder, and a later insert cannot leave an orphan candidate behind.
        if existing.is_none() && !self.endpoint_capacity(peer, address) {
            return Err(Error::Invalid("REBIND_ENDPOINT_CAPACITY"));
        }
        let challenge = match existing {
            // A known tuple keeps its id, token and deadline; repeating it only adds credit.
            Some(pending) => pending.challenge,
            None => {
                let transport = self.next_transport;
                self.next_transport = transport
                    .checked_add(1)
                    .ok_or(Error::Invalid("TRANSPORT_ID_EXHAUSTED"))?;
                PathChallenge {
                    id: random()?,
                    candidate_id: u32::try_from(transport)
                        .map_err(|_| Error::Invalid("TRANSPORT_ID_EXHAUSTED"))?,
                    transport,
                    // One generation per seat, not per candidate: rivals share the next value.
                    generation: self
                        .rebindings
                        .current(self.trust.network, peer, socket)
                        .map_or(1, |current| current.generation.saturating_add(1)),
                    network: self.trust.network,
                    peer,
                    path: ingress.path,
                    path_generation: ingress.generation,
                    label: ingress.label,
                    hop_epoch: ingress.hop_epoch,
                    socket,
                    local_addr: local,
                    remote_addr: address,
                    token: random()?,
                    expires_at: now.saturating_add(REBIND_CHALLENGE_TTL_MS),
                }
            }
        };
        let observed = self.rebindings.observe(
            Observation {
                challenge,
                local_interface: {
                    #[cfg(target_os = "linux")]
                    if let Some(permit) = &self.native {
                        permit.core().interface_index(local.ip())?
                    } else {
                        socket
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        socket
                    }
                },
                kind: if local.is_ipv6() {
                    TransportKind::Udp6
                } else {
                    TransportKind::Udp4
                },
                observed_external_addr: None,
                received_len: bytes.len() as u16,
            },
            now,
        )?;
        self.stats.rebind_credited_bytes = self
            .stats
            .rebind_credited_bytes
            .saturating_add(bytes.len() as u64);
        // Same mutable transaction as the successful observation: a newly created candidate can no
        // longer appear without its endpoint, and no placeholder is inserted before the candidate.
        // Reaching this error is already excluded by the pure capacity precheck above.
        if let Err(error) = self.rebind_endpoint(peer, address) {
            if !observed.existing {
                self.rebindings.invalidate_peer(self.trust.network, peer);
                self.rebind_prune();
            }
            return Err(error);
        }
        self.rebind_tuples
            .insert((socket, address), observed.transport);
        if !observed.existing {
            self.stats.rebind_candidates += 1;
        }
        // Credit may still be short for a signed Probe; the candidate then waits for more
        // authenticated bytes instead of widening the 3x bound.
        let _ = self.rebind_probe(observed.transport, wall, now);
        // The source tuple is still not a validated transport, so the frame is dropped as such.
        Err(Error::Invalid("UNKNOWN_ENDPOINT"))
    }

    /// Signs and caches one challenge. The cached bytes keep their MessageID and signature across
    /// retransmissions, and every attempt is charged again against the candidate's 3x credit.
    fn rebind_probe(&mut self, transport: TransportPathId, wall: u64, now: u64) -> Result<()> {
        if self.rebind_probes.contains_key(&transport) {
            return Ok(());
        }
        let challenge = self.rebindings.pending(transport)?.challenge;
        let payload = Payload::Probe {
            id: challenge.id,
            path: challenge.path,
            challenge: challenge.token,
            candidate: challenge.candidate_id,
        };
        let socket = usize::try_from(challenge.socket).map_err(|_| Error::Invalid("NO_SOCKET"))?;
        // Cheapest possible gate first: a read-only credit check on the exact encoded length. Insufficient
        // credit must not even spend an admission.retry token, because the candidate then simply waits
        // for more authenticated bytes and no budget is refunded or invented.
        let len = self.control_frame_len(&payload)?;
        self.rebind_credit_allows(transport, len, now)?;
        // Credit is available: charge the hierarchical retry budget, then the candidate's 3x
        // credit, and only then pay for the signature.
        self.admission
            .retry(challenge.remote_addr.ip(), now, &self.limits)?;
        self.rebindings.reserve_probe(transport, len, now)?;
        // Reserved against the exact signed length, so the 3x bound is charged real wire bytes.
        let bytes = self.signer.encode(
            &self.identity,
            self.trust.network,
            challenge.peer,
            &payload,
            wall,
        )?;
        if bytes.len() != usize::from(len) {
            return Err(Error::Invalid("CONTROL_TOO_LARGE"));
        }
        let packet = Datagram {
            next: challenge.peer,
            tcp: false,
            address: challenge.remote_addr,
            socket,
            bytes,
        };
        self.transmit_on(
            challenge.peer,
            Endpoint {
                address: packet.address,
                socket,
                tcp: false,
            },
            &packet.bytes,
            now,
            None,
        )?;
        self.rebind_probes.insert(
            transport,
            RebindProbe {
                packet,
                next_at: now.saturating_add(RETRIES[0]),
                attempt: 0,
            },
        );
        self.stats.rebind_probes += 1;
        self.stats.rebind_probe_bytes =
            self.stats.rebind_probe_bytes.saturating_add(u64::from(len));
        Ok(())
    }

    /// Read-only precheck of the candidate's probe credit. `reserve_probe` still performs the
    /// authoritative check under `&mut self`; this only avoids spending other budgets on a probe
    /// that cannot be paid for yet.
    fn rebind_credit_allows(&self, transport: TransportPathId, len: u16, now: u64) -> Result<()> {
        let pending = self.rebindings.pending(transport)?;
        if now >= pending.candidate.expires_at {
            return Err(Error::Invalid("REBIND_EXPIRED"));
        }
        if now >= pending.challenge.expires_at {
            return Err(Error::Invalid("REBIND_CHALLENGE_EXPIRED"));
        }
        if pending.sent_bytes.saturating_add(u64::from(len))
            > pending.received_bytes.saturating_mul(3)
        {
            return Err(Error::Invalid("REBIND_PROBE_CREDIT"));
        }
        Ok(())
    }

    /// Exact wire length of a signed frame before signing it, so both the credit check and the rate
    /// gate can run ahead of the expensive encode.
    fn control_frame_len(&self, payload: &Payload) -> Result<u16> {
        let body = bee_core::control::BODY_MIN
            .checked_add(payload.encode()?.len())
            .ok_or(Error::Invalid("CONTROL_TOO_LARGE"))?;
        let total = bee_core::control::HEADER
            .checked_add(body)
            .ok_or(Error::Invalid("CONTROL_TOO_LARGE"))?;
        u16::try_from(total).map_err(|_| Error::Invalid("CONTROL_TOO_LARGE"))
    }

    /// Times out candidates and retransmits cached probes with the identical signed bytes, charging
    /// every retransmission again so a retry can never outgrow the candidate's 3x credit.
    fn rebind_tick(&mut self, now: u64) -> Result<()> {
        let due: Vec<TransportPathId> = self
            .rebind_probes
            .iter()
            .filter(|(_, probe)| probe.next_at <= now)
            .map(|(transport, _)| *transport)
            .collect();
        for transport in due {
            let Some(probe) = self.rebind_probes.get(&transport) else {
                continue;
            };
            if probe.attempt >= RETRIES.len() {
                self.rebind_probes.remove(&transport);
                continue;
            }
            let len = u16::try_from(probe.packet.bytes.len())
                .map_err(|_| Error::Invalid("CONTROL_TOO_LARGE"))?;
            let packet = probe.packet.clone();
            let attempt = probe.attempt + 1;
            let next_at = now.saturating_add(RETRIES[attempt.min(RETRIES.len() - 1)]);
            match self.rebindings.reserve_probe(transport, len, now) {
                Ok(_) => {
                    self.transmit(&packet, now)?;
                    if let Some(probe) = self.rebind_probes.get_mut(&transport) {
                        probe.attempt = attempt;
                        probe.next_at = next_at;
                    }
                    self.stats.rebind_probes += 1;
                    self.stats.rebind_probe_bytes =
                        self.stats.rebind_probe_bytes.saturating_add(u64::from(len));
                }
                // No credit for another copy: keep the cached bytes and wait for real bytes.
                Err(_) => {
                    if let Some(probe) = self.rebind_probes.get_mut(&transport) {
                        probe.next_at = next_at;
                    }
                }
            }
        }
        self.rebind_gc(now);
        Ok(())
    }

    /// One already-pending, already-charged descriptor is the only reason to verify an
    /// unvalidated CONTROL frame without Cookie admission. Nothing else skips Cookie admission.
    /// A descriptor that exists for this tuple but carries a wrong id/token/path/candidate is a
    /// cheap rejection: it is counted and dropped before any Ed25519 work, never verified.
    fn rebind_pending_for(
        &mut self,
        message_type: u8,
        payload: &[u8],
        socket_index: usize,
        address: SocketAddr,
        now: u64,
    ) -> Result<bee_core::rebind::Pending> {
        let Ok(Payload::ProbeAck {
            id,
            path,
            challenge,
            candidate,
            ..
        }) = Payload::decode(message_type, payload)
        else {
            return Err(Error::Invalid("COOKIE_REQUIRED"));
        };
        let known = self
            .neighbors
            .iter()
            .find(|(_, neighbor)| neighbor.endpoints.contains_key(&address))
            .map(|(id, _)| *id)
            .ok_or(Error::Invalid("COOKIE_REQUIRED"))?;
        let local = self
            .sockets
            .get(socket_index)
            .and_then(|socket| socket.local_addr().ok())
            .ok_or(Error::Invalid("COOKIE_REQUIRED"))?;
        let pending = self
            .rebindings
            .by_tuple_at(
                self.trust.network,
                known,
                socket_index as u32,
                local,
                address,
                now,
            )
            .ok_or(Error::Invalid("COOKIE_REQUIRED"))?;
        let expected = pending.challenge;
        if pending.attempts == 0
            || expected.expires_at <= now
            || expected.id != id
            || expected.path != path
            || expected.candidate_id != candidate
            || expected.token != challenge
        {
            self.stats.rebind_rejected += 1;
            return Err(Error::Invalid("BAD_REBIND_ACK"));
        }
        Ok(pending)
    }

    /// The same cheap rejection, for an ACK that reached a validated tuple instead of the pending
    /// one. A descriptor that exists but disagrees is counted before anything expensive runs.
    fn rebind_ack_mismatch(
        &mut self,
        ingress: NodeId,
        endpoint: Endpoint,
        payload: &Payload,
        now: u64,
    ) {
        let Payload::ProbeAck {
            id,
            path,
            candidate,
            challenge: token,
            ..
        } = payload
        else {
            return;
        };
        let Ok(local) = self
            .sockets
            .get(endpoint.socket)
            .ok_or(Error::Invalid("NO_SOCKET"))
            .and_then(|socket| socket.local_addr().map_err(Error::from))
        else {
            return;
        };
        let Some(pending) = self.rebindings.by_tuple_at(
            self.trust.network,
            ingress,
            endpoint.socket as u32,
            local,
            endpoint.address,
            now,
        ) else {
            return;
        };
        let expected = pending.challenge;
        if expected.id != *id
            || expected.path != *path
            || expected.candidate_id != *candidate
            || expected.token != *token
            || expected.expires_at <= now
        {
            self.stats.rebind_rejected += 1;
        }
    }

    /// Re-checks every fact the challenge depended on, then commits in one transaction. Session,
    /// Counter, Path, Label and Hop keys are untouched: only the Neighbor tuple changes.
    fn rebind_confirm(&mut self, pending: bee_core::rebind::Pending, now: u64) -> Result<()> {
        let challenge = pending.challenge;
        let Ok(binding) = self.paths.labels.get(challenge.label).cloned() else {
            self.stats.rebind_rejected += 1;
            return Err(Error::Invalid("REBIND_CONTEXT_STALE"));
        };
        let usable = binding.network == self.trust.network
            && matches!(binding.state, LabelState::Active | LabelState::Draining)
            && binding.lease_until > now / 1000
            && binding.ingress == challenge.peer
            && binding.path == challenge.path
            && binding.generation == challenge.path_generation
            && binding.mode
                == (IngressMode::HopAuth {
                    epoch: challenge.hop_epoch,
                })
            && self.hop_preferred.get(&challenge.peer).copied() == Some(challenge.hop_epoch);
        // Membership is existence only for the ingress Peer: a legitimate Relay is
        // `relay=true/data=false` and must stay usable as a hop. Endpoint DATA permission is the
        // single owner of the two real roles below, never a blanket neighbour permission.
        let member = self.trust.member(&challenge.peer).is_ok();
        let roles = match binding.action {
            Action::Forward { next, .. } => {
                self.trust.member(&self.id()).is_ok_and(|local| local.relay)
                    && self.trust.member(&next).is_ok()
                    && self.live(now).contains(&next)
            }
            // A delivery label answers for the path origin, not for its adjacent hop.
            Action::Deliver { peer: origin, .. } => {
                self.trust.member(&self.id()).is_ok_and(|local| local.data)
                    && self.trust.member(&origin).is_ok_and(|origin| origin.data)
            }
        };
        if !usable || !member || !roles || !self.neighbors.contains_key(&challenge.peer) {
            self.stats.rebind_rejected += 1;
            return Err(Error::Invalid("REBIND_CONTEXT_STALE"));
        }
        let socket = usize::try_from(challenge.socket).map_err(|_| Error::Invalid("NO_SOCKET"))?;
        // Capacity of the per-peer verified table is checked before the commit, so a refused
        // publish cannot leave a seat advanced without a matching transport.
        let retained = self.neighbors[&challenge.peer]
            .validated
            .keys()
            .filter(|(index, _)| *index != socket)
            .count();
        if retained >= 4 {
            self.stats.rebind_rejected += 1;
            return Err(Error::Invalid("TRANSPORT_RESOURCE_LIMITED"));
        }
        if let Err(error) = self.rebindings.commit(&challenge, now) {
            self.stats.rebind_rejected += 1;
            return Err(error);
        }
        let until = now.saturating_add(60_000);
        #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
        self.discovery_forget_transport(challenge.peer, Some(socket));
        self.forget_udp_pmtu(|key| key.peer == challenge.peer && key.endpoint.socket == socket);
        let previous = self
            .rebind_selected
            .insert((challenge.peer, challenge.socket), challenge.remote_addr);
        let neighbor = self
            .neighbors
            .get_mut(&challenge.peer)
            .ok_or(Error::Invalid("NO_NEIGHBOR"))?;
        // Replace only this local socket's verified pair; the other family keeps its own.
        neighbor.validated.retain(|(index, _), _| *index != socket);
        if let Some(old) = previous
            && old != challenge.remote_addr
        {
            // The replaced tuple stops being a destination unless another socket still uses it.
            let shared = self.rebind_selected.iter().any(|((peer, other), addr)| {
                *peer == challenge.peer && *other != challenge.socket && *addr == old
            });
            if !shared && let Some(deadline) = neighbor.endpoints.get_mut(&old) {
                *deadline = 0;
            }
        }
        neighbor
            .validated
            .insert((socket, challenge.remote_addr), until);
        neighbor.endpoints.insert(challenge.remote_addr, until);
        // The cached challenge is spent; the descriptor itself may age out, and any repeat of
        // this ACK is already dead by generation comparison.
        self.rebind_probes.remove(&challenge.transport);
        self.rebind_prune();
        self.policy.live_neighbors.insert(challenge.peer);
        self.stats.rebind_commits += 1;
        Ok(())
    }

    fn rebind_prune(&mut self) {
        let live: Vec<((u32, SocketAddr), TransportPathId)> = self
            .rebind_tuples
            .iter()
            .map(|(key, transport)| (*key, *transport))
            .collect();
        for (key, transport) in live {
            if self.rebindings.pending(transport).is_err() {
                self.rebind_tuples.remove(&key);
            }
        }
        self.rebind_probes
            .retain(|transport, _| self.rebindings.pending(*transport).is_ok());
    }

    /// Revocation, Neighbor failure or a retired Hop epoch: no candidate or cached probe may
    /// outlive the context that authorized it. The generation watermark is reclaimed only when the
    /// state machine confirms the peer has no pending candidate and no Active seat left.
    fn rebind_drop_peer(&mut self, peer: NodeId) {
        self.forget_udp_pmtu(|key| key.peer == peer);
        self.rebindings.invalidate_peer(self.trust.network, peer);
        self.rebind_selected.retain(|(owner, _), _| *owner != peer);
        self.rebind_prune();
        let _ = self.rebindings.forget_peer(self.trust.network, peer);
    }

    fn rebind_gc(&mut self, now: u64) {
        self.rebindings.expire(now);
        self.rebind_prune();
        let mut pending: BTreeMap<NodeId, BTreeSet<SocketAddr>> = BTreeMap::new();
        for ((_, address), transport) in &self.rebind_tuples {
            if let Ok(entry) = self.rebindings.pending(*transport) {
                pending
                    .entry(entry.candidate.peer)
                    .or_default()
                    .insert(*address);
            }
        }
        // A published selection is only a send target while its verified pair is still live or a
        // candidate for the same tuple is still pending. Expired ports are dropped here, so churn
        // cannot leave a zero-deadline destination; the Core generation watermark is untouched.
        let live: BTreeSet<(NodeId, u32, SocketAddr)> = self
            .neighbors
            .iter()
            .flat_map(|(peer, neighbor)| {
                neighbor
                    .validated
                    .iter()
                    .filter(|(_, until)| **until > now)
                    .map(move |((socket, address), _)| (*peer, *socket as u32, *address))
            })
            .collect();
        self.rebind_selected.retain(|(peer, socket), address| {
            live.contains(&(*peer, *socket, *address))
                || pending
                    .get(peer)
                    .is_some_and(|addresses| addresses.contains(address))
        });
        // An in-flight handshake keeps its own tuple addressable even when it is neither configured
        // nor validated yet: `transmit_on` and the reply lookup both key off this table, and the
        // attempt itself is already bounded by the handshake limits.
        let mut attempted: BTreeMap<NodeId, BTreeSet<SocketAddr>> = BTreeMap::new();
        for handshake in self.handshakes.values() {
            if let Some(address) = handshake.address {
                attempted.entry(handshake.peer).or_default().insert(address);
            }
        }
        for (target, neighbor) in &mut self.neighbors {
            // Keep the table bounded: configured addresses, live selections, this peer's pending
            // candidates and the tuple of its in-flight handshake only, so port churn cannot leave
            // zero-deadline entries.
            let keep: BTreeSet<SocketAddr> = neighbor
                .configured
                .iter()
                .copied()
                .chain(
                    neighbor
                        .validated
                        .iter()
                        .filter(|(_, until)| **until > now)
                        .map(|((_, address), _)| *address),
                )
                .chain(
                    self.rebind_selected
                        .iter()
                        .filter(|((peer, _), _)| peer == target)
                        .map(|(_, address)| *address),
                )
                .chain(pending.get(target).into_iter().flatten().copied())
                .chain(attempted.get(target).into_iter().flatten().copied())
                .collect();
            neighbor
                .endpoints
                .retain(|address, _| keep.contains(address));
        }
    }
    fn transmit(&mut self, packet: &Datagram, now: u64) -> Result<()> {
        self.transmit_on(
            packet.next,
            Endpoint {
                address: packet.address,
                socket: packet.socket,
                tcp: packet.tcp,
            },
            &packet.bytes,
            now,
            None,
        )
    }
    // Unattributed lab fault injection; normal DATA uses transmit_data or send_packet.
    #[cfg(any(
        test,
        feature = "lab",
        all(target_os = "linux", feature = "isolated-kernel-fixture")
    ))]
    fn transmit_bytes(
        &mut self,
        next: NodeId,
        address: SocketAddr,
        bytes: &[u8],
        now: u64,
    ) -> Result<()> {
        let endpoint = self.udp_endpoint(next, address)?;
        self.transmit_on(next, endpoint, bytes, now, None)
    }
    fn transmit_data(
        &mut self,
        next: NodeId,
        endpoint: Endpoint,
        bytes: &[u8],
        now: u64,
        path: PathId,
        mode: IngressMode,
    ) -> Result<()> {
        self.path_policy_family(path, Some(endpoint.address.is_ipv6()))?;
        self.transmit_on_with_mode(next, endpoint, bytes, now, Some(path), Some(mode))
    }
    fn transmit_on(
        &mut self,
        next: NodeId,
        endpoint: Endpoint,
        bytes: &[u8],
        now: u64,
        path: Option<PathId>,
    ) -> Result<()> {
        let mode = path.and_then(|path| {
            self.paths
                .route(path, now / 1000)
                .ok()
                .map(|route| route.mode)
        });
        self.transmit_on_with_mode(next, endpoint, bytes, now, path, mode)
    }

    fn transmit_on_with_mode(
        &mut self,
        next: NodeId,
        endpoint: Endpoint,
        bytes: &[u8],
        now: u64,
        path: Option<PathId>,
        mode: Option<IngressMode>,
    ) -> Result<()> {
        self.check_native()?;
        #[cfg(target_os = "linux")]
        self.check_native_sockets()?;
        #[cfg(target_os = "linux")]
        self.check_member_lease(next, now, false)?;
        if !endpoint.tcp && self.tcp_only {
            return Err(Error::Invalid("UDP_BLOCKED"));
        }
        let address = endpoint.address;
        #[cfg(target_os = "linux")]
        if self.host_guard.is_some() {
            self.check_host_endpoint(address.ip())?;
            if endpoint.tcp
                && let Some(edge) = self.tcp.get(&(endpoint.socket, address))
            {
                let remote = edge.carrier.peer_addr()?.ip();
                self.check_host_endpoint(remote)?;
            }
        }
        self.trust.member(&self.id())?;
        self.trust.member(&next)?;
        let control_limit = self.control_carrier_limit(endpoint);
        let kind = classify(bytes);
        let publication = if kind == FrameKind::Control {
            let frame = bee_wire::envelope::SignedFrame::decode(bytes, control_limit)?;
            if frame.network != &self.trust.network {
                return Err(Error::Invalid("NETWORK_DENIED"));
            }
            self.trust
                .member(&bee_core::identity::node_id(frame.origin_public))?;
            #[cfg(target_os = "linux")]
            {
                if let Ok(Payload::Autonomy { record }) =
                    Payload::decode(frame.header.message_type, frame.payload)
                {
                    self.local_publication_tag(&record, now)?
                } else {
                    None
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                None
            }
        } else {
            None
        };
        if kind == FrameKind::Data {
            let budget = self.outbound_budget(next, endpoint, now)?;
            if bytes.len() > budget {
                return Err(Error::Invalid("PATH_MTU_EXCEEDED"));
            }
        }
        let peer = self
            .neighbors
            .get_mut(&next)
            .ok_or(Error::Invalid("NO_NEIGHBOR"))?;
        if !peer.endpoints.contains_key(&address) {
            return Err(Error::Invalid("UNKNOWN_ENDPOINT"));
        }
        if classify(bytes) != FrameKind::Data
            && (!peer.output.take(bytes.len(), now) || !self.output.take(bytes.len(), now))
        {
            return Err(Error::Invalid("OUTPUT_RESOURCE_LIMITED"));
        }
        let socket = self
            .sockets
            .get(endpoint.socket)
            .ok_or(Error::Invalid("NO_SOCKET"))?;
        if socket.local_addr()?.is_ipv6() != address.is_ipv6() {
            return Err(Error::Invalid("SOCKET_FAMILY_MISMATCH"));
        }
        let is_tcp = endpoint.tcp;
        if is_tcp {
            let edge = self
                .tcp
                .get_mut(&(endpoint.socket, address))
                .filter(|edge| edge.peer == next)
                .ok_or(Error::Invalid("TCP_PEER_MISMATCH"))?;
            let stream = &mut edge.carrier;
            #[cfg(target_os = "linux")]
            if let Some(permit) = &self.native {
                stream.check_native(permit)?;
            }
            if classify(bytes) == FrameKind::Control {
                stream.charge_control()?;
            }
            if let Some(path) = path {
                stream.enqueue_path(path, bytes)?;
            } else if let Some(sequence) = publication {
                stream.enqueue_local_publication(sequence, bytes)?;
            } else {
                stream.enqueue(bytes)?;
            }
            self.stats.tcp_sent_frames += 1;
        } else {
            if kind != FrameKind::Data {
                // A queued asynchronous error for an earlier destination must not abort a
                // control transaction aimed at a fresh tuple on this unconnected socket.
                self.drain_udp_errors(endpoint.socket, now, None);
                if self
                    .observed_udp_limit(next, endpoint, now)
                    .is_some_and(|limit| bytes.len() > limit)
                {
                    return Err(Error::Invalid("PATH_MTU_EXCEEDED"));
                }
            }
            let key = match mode {
                Some(IngressMode::HopAuth { epoch }) if kind == FrameKind::Data => self
                    .udp_pmtu_key(next, endpoint, now)
                    .filter(|key| key.hop_epoch == epoch),
                _ => None,
            };
            let sent = match self.send_udp_checked(endpoint.socket, Some(next), address, bytes) {
                Ok(sent) => sent,
                Err(error) => {
                    if let Error::Io(io) = &error
                        && !matches!(io.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted)
                    {
                        // The errno on an unconnected socket can belong to any earlier datagram.
                        // Only a matching kernel-local failure or authenticated quotation can lower it.
                        let emsgsize = io.raw_os_error() == Some(libc::EMSGSIZE);
                        let failed = key.filter(|_| emsgsize).map(|key| (key, bytes.len()));
                        if self.drain_udp_errors(endpoint.socket, now, failed) && !emsgsize {
                            return Err(Error::Invalid("UDP_ASYNC_ERROR"));
                        }
                    }
                    return Err(error);
                }
            };
            if sent != bytes.len() {
                return Err(Error::Invalid("PARTIAL_DATAGRAM"));
            }
            if let Some(key) = key {
                self.remember_udp_send(key, bytes, now);
            }
            self.stats.udp_sent_frames += 1;
        }
        if let Some(metrics) = path.and_then(|path| self.path_metrics.get_mut(&path)) {
            if is_tcp {
                metrics.record_tcp_enqueue(bytes.len() + 2);
            } else {
                let kind = if address.is_ipv6() {
                    TransportKind::Udp6
                } else {
                    TransportKind::Udp4
                };
                metrics.record_udp_send(kind, bytes.len());
                metrics.first_tx_ms.get_or_insert(now);
                metrics.last_tx_ms = Some(now);
            }
        }
        if classify(bytes) == FrameKind::Data {
            self.stats.wire_sent_data += 1;
            if is_tcp {
                self.telemetry.tcp_enqueue(bytes.len() + 2);
            } else {
                self.telemetry.tx(
                    if address.is_ipv6() {
                        TransportKind::Udp6
                    } else {
                        TransportKind::Udp4
                    },
                    bytes.len(),
                    true,
                );
            }
        }
        Ok(())
    }
    fn sign_packet(
        &mut self,
        next: NodeId,
        recipient: NodeId,
        payload: &Payload,
        wall: u64,
        now: u64,
        target: Option<Endpoint>,
    ) -> Result<Datagram> {
        self.sign_packet_with(next, recipient, payload, (wall, now), target, false)
    }

    /// `announce_bench` is set only for an E2E SESSION_READY this build can answer;
    /// it adds the non-critical capability TLV to the signature domain and nothing else.
    fn sign_packet_with(
        &mut self,
        next: NodeId,
        recipient: NodeId,
        payload: &Payload,
        (wall, now): (u64, u64),
        target: Option<Endpoint>,
        announce_bench: bool,
    ) -> Result<Datagram> {
        self.paths.observe_time(wall, now / 1000);
        self.trust.member(&self.id())?;
        if payload.needs_ack() && self.pending.len() >= self.limits.pending {
            return Err(Error::Invalid("PENDING_RESOURCE_LIMITED"));
        }
        let family = self.policy_control_family(payload)?;
        let target = match target {
            Some(target) => target,
            None => match family {
                Some(ipv6) => self.ready_data_endpoint(next, now, Some(ipv6))?,
                None => self.ready_control_endpoint(next, now)?,
            },
        };
        #[cfg(test)]
        if let Payload::Request(request) = payload {
            install_fault::run(
                install_fault::Stage::RequestRandom,
                self,
                Some(request.path),
            )?;
        }
        let limit = self.control_carrier_limit(target);
        let bytes = if announce_bench {
            self.signer.encode_session_ready_with_bench_with_limit(
                &self.identity,
                self.trust.network,
                recipient,
                payload,
                wall,
                limit,
            )?
        } else {
            self.signer.encode_with_limit(
                &self.identity,
                self.trust.network,
                recipient,
                payload,
                wall,
                limit,
            )?
        };
        let id = bytes[9..25].try_into().expect("encoded header");
        let signed = bee_wire::envelope::SignedFrame::decode(&bytes, limit)?;
        self.paths
            .observe_sent(payload, signed.issued, signed.expires);
        if matches!(payload, Payload::Commit { .. } | Payload::Refresh { .. }) {
            self.paths.sent(payload, id, now / 1000)?;
        }
        let packet = Datagram {
            next,
            address: target.address,
            socket: target.socket,
            tcp: target.tcp,
            bytes,
        };
        if payload.needs_ack() {
            self.pending.insert(
                id,
                Pending {
                    packet: packet.clone(),
                    next_at: now + RETRIES[0],
                    attempt: 0,
                    probe: matches!(payload, Payload::Probe { .. }),
                },
            );
        }
        Ok(packet)
    }
    fn send_new(
        &mut self,
        next: NodeId,
        recipient: NodeId,
        payload: &Payload,
        wall: u64,
        now: u64,
    ) -> Result<Datagram> {
        self.send_new_with(next, recipient, payload, wall, now, false)
    }
    fn send_new_with(
        &mut self,
        next: NodeId,
        recipient: NodeId,
        payload: &Payload,
        wall: u64,
        now: u64,
        announce_bench: bool,
    ) -> Result<Datagram> {
        let packet =
            self.sign_packet_with(next, recipient, payload, (wall, now), None, announce_bench)?;
        self.transmit(&packet, now)?;
        Ok(packet)
    }
    /// Bench is a Linux member-session capability. Other targets and non-member
    /// Sessions never announce it, so their READY bytes stay exactly as before.
    fn bench_announce(&self) -> bool {
        cfg!(target_os = "linux")
    }
    fn effects(
        &mut self,
        effects: Vec<Effect>,
        original: Option<&[u8]>,
        wall: u64,
        now: u64,
    ) -> Result<Vec<Datagram>> {
        let mut packets = Vec::new();
        for effect in effects {
            #[cfg(test)]
            let request_path = match &effect {
                Effect::New {
                    payload: Payload::Request(request),
                    ..
                } => Some(request.path),
                _ => None,
            };
            let packet = match effect {
                Effect::New {
                    next,
                    recipient,
                    payload,
                } => {
                    if let Payload::Offer {
                        label,
                        ingress: IngressMode::HopAuth { epoch },
                        ..
                    } = &payload
                    {
                        let peer = self.paths.labels.get(*label)?.ingress;
                        let key = self
                            .hop_keys
                            .get(&(peer, *epoch))
                            .ok_or(Error::Invalid("HOP_KEY_NOT_FOUND"))?;
                        self.paths
                            .labels
                            .authenticate(*label, std::sync::Arc::clone(&key.receive))?;
                    }
                    self.sign_packet(next, recipient, &payload, wall, now, None)?
                }
                Effect::Forward { next } => {
                    let bytes = Envelope::forward(
                        original.ok_or(Error::Invalid("MISSING_FORWARD_FRAME"))?,
                    )?;
                    let id = bytes[9..25].try_into().expect("validated header");
                    if self.pending.len() >= self.limits.pending && !self.pending.contains_key(&id)
                    {
                        return Err(Error::Invalid("PENDING_RESOURCE_LIMITED"));
                    }
                    let family = if self.path_policy.local.is_empty()
                        && self.path_policy.governed.is_empty()
                    {
                        None
                    } else {
                        let raw = bee_wire::envelope::SignedFrame::decode(
                            &bytes,
                            bee_wire::envelope::STREAM_MAX,
                        )?;
                        let payload = Payload::decode(raw.header.message_type, raw.payload)?;
                        self.policy_control_family(&payload)?
                    };
                    let target = match family {
                        Some(ipv6) => self.ready_data_endpoint(next, now, Some(ipv6))?,
                        None => self.ready_control_endpoint(next, now)?,
                    };
                    let packet = Datagram {
                        next,
                        address: target.address,
                        socket: target.socket,
                        tcp: target.tcp,
                        bytes,
                    };
                    self.pending.insert(
                        id,
                        Pending {
                            packet: packet.clone(),
                            next_at: now + 200,
                            attempt: 0,
                            probe: false,
                        },
                    );
                    packet
                }
            };
            #[cfg(test)]
            if let Some(path) = request_path {
                install_fault::run(install_fault::Stage::RequestSigned, self, Some(path))?;
            }
            self.transmit(&packet, now)?;
            packets.push(packet);
        }
        Ok(packets)
    }
    pub fn probe_all(&mut self, wall: u64, now: u64) -> Result<()> {
        self.native_operation(|node| node.probe_all_active(wall, now))
    }

    fn probe_all_active(&mut self, wall: u64, now: u64) -> Result<()> {
        self.check_native()?;
        let mut targets = Vec::new();
        for (&peer, n) in &self.neighbors {
            if !self.tcp_only && !self.require_hop_auth {
                // Trusted lab has signed probes without a prior NeighborAuth exchange.
                targets.extend(n.configured.iter().filter_map(|&address| {
                    self.udp_endpoint(peer, address)
                        .ok()
                        .map(|endpoint| (peer, endpoint))
                }));
            }
            targets.extend(
                self.ready_transports(peer, now)
                    .map(|(endpoint, _)| (peer, endpoint)),
            );
        }
        targets.sort_unstable();
        targets.dedup();
        for (peer, endpoint) in targets {
            #[cfg(target_os = "linux")]
            if self.enrollment.is_some() && self.neighbor_epoch(peer).is_none() {
                continue;
            }
            let address = endpoint.address;
            if self.challenges.values().any(|c| {
                c.peer == peer
                    && c.tcp == endpoint.tcp
                    && c.socket == endpoint.socket
                    && c.address == address
                    && c.expires > now
            }) {
                continue;
            }
            if self.challenges.len() >= 128 {
                return Err(Error::Invalid("PROBE_RESOURCE_LIMITED"));
            }
            let id = random()?;
            let challenge = random()?;
            let payload = Payload::Probe {
                id,
                path: [0; 16],
                challenge,
                candidate: 0,
            };
            let packet = self.sign_packet(peer, peer, &payload, wall, now, Some(endpoint))?;
            let message_id = packet.bytes[9..25].try_into().expect("encoded header");
            self.challenges.insert(
                id,
                Challenge {
                    peer,
                    address,
                    tcp: packet.tcp,
                    socket: packet.socket,
                    value: challenge,
                    path: [0; 16],
                    candidate: 0,
                    message_id,
                    expires: now + {
                        #[cfg(target_os = "linux")]
                        {
                            if self.enrollment.is_some() {
                                5000
                            } else {
                                10_000
                            }
                        }
                        #[cfg(not(target_os = "linux"))]
                        {
                            10_000
                        }
                    },
                },
            );
            self.transmit(&packet, now)?;
        }
        self.last_probe = now;
        Ok(())
    }
    pub fn begin_session(&mut self, peer: NodeId, wall: u64, now: u64) -> Result<PathId> {
        self.begin_handshake(peer, Mode::EndToEnd, wall, now)
    }
    pub fn begin_neighbor(&mut self, peer: NodeId, wall: u64, now: u64) -> Result<PathId> {
        self.begin_handshake(peer, Mode::NeighborAuth, wall, now)
    }
    /// Explicitly validate another locally configured transport tuple; this creates a new Hop epoch.
    pub fn begin_neighbor_at(
        &mut self,
        peer: NodeId,
        address: SocketAddr,
        wall: u64,
        now: u64,
    ) -> Result<PathId> {
        self.begin_handshake_at(peer, Mode::NeighborAuth, wall, now, Some(address), None)
    }
    /// Select the actual local socket for an explicitly configured direct Neighbor.
    pub fn begin_neighbor_on(
        &mut self,
        peer: NodeId,
        socket: usize,
        address: SocketAddr,
        wall: u64,
        now: u64,
    ) -> Result<PathId> {
        self.begin_handshake_at(
            peer,
            Mode::NeighborAuth,
            wall,
            now,
            Some(address),
            Some(socket),
        )
    }
    fn begin_handshake(&mut self, peer: NodeId, mode: Mode, wall: u64, now: u64) -> Result<PathId> {
        self.begin_handshake_at(peer, mode, wall, now, None, None)
    }
    fn begin_handshake_at(
        &mut self,
        peer: NodeId,
        mode: Mode,
        wall: u64,
        now: u64,
        address: Option<SocketAddr>,
        socket: Option<usize>,
    ) -> Result<PathId> {
        self.native_operation(|node| {
            node.begin_handshake_at_active(peer, mode, wall, now, address, socket)
        })
    }

    fn begin_handshake_at_active(
        &mut self,
        peer: NodeId,
        mode: Mode,
        wall: u64,
        now: u64,
        address: Option<SocketAddr>,
        socket: Option<usize>,
    ) -> Result<PathId> {
        self.begin_handshake_on_carrier(peer, mode, wall, now, (address, socket, None))
    }

    #[cfg(target_os = "linux")]
    fn begin_tcp_neighbor(
        &mut self,
        peer: NodeId,
        socket: usize,
        address: SocketAddr,
        wall: u64,
        now: u64,
    ) -> Result<PathId> {
        self.native_operation(|node| {
            node.begin_handshake_on_carrier(
                peer,
                Mode::NeighborAuth,
                wall,
                now,
                (Some(address), Some(socket), Some(true)),
            )
        })
    }

    fn begin_handshake_on_carrier(
        &mut self,
        peer: NodeId,
        mode: Mode,
        wall: u64,
        now: u64,
        (address, socket, tcp): (Option<SocketAddr>, Option<usize>, Option<bool>),
    ) -> Result<PathId> {
        self.check_native()?;
        if mode == Mode::NeighborAuth {
            self.check_neighbor_policy(peer)?;
            if let Some(address) = address {
                self.check_policy_family(peer, address.is_ipv6())?;
            }
        }
        #[cfg(target_os = "linux")]
        self.check_member_lease(peer, now, mode == Mode::EndToEnd)?;
        if self.handshakes.len() >= self.limits.handshakes
            || (mode == Mode::EndToEnd && self.sessions.len() >= self.limits.sessions)
            || (mode == Mode::NeighborAuth && self.hop_keys.len() >= self.limits.sessions)
        {
            return Err(Error::Invalid("SESSION_RESOURCE_LIMITED"));
        }
        let next = if mode == Mode::NeighborAuth {
            peer
        } else {
            self.route_next(peer)?
        };
        let address = match address {
            Some(address)
                if mode == Mode::NeighborAuth
                    && self
                        .neighbors
                        .get(&peer)
                        .is_some_and(|n| n.endpoints.contains_key(&address)) =>
            {
                address
            }
            Some(_) => return Err(Error::Invalid("UNCONFIGURED_ENDPOINT")),
            None => match self.endpoint(next, now, None) {
                Ok(address) => address,
                Err(_) if mode == Mode::NeighborAuth && self.require_hop_auth => *self
                    .neighbors
                    .get(&peer)
                    .and_then(|n| n.endpoints.keys().next())
                    .ok_or(Error::Invalid("NO_NEIGHBOR"))?,
                Err(error) => return Err(error),
            },
        };
        if self.handshakes.values().filter(|h| h.peer == peer).count()
            >= self.limits.handshakes_per_peer
        {
            return Err(Error::Invalid("PEER_HANDSHAKE_RESOURCE_LIMITED"));
        }
        let mut target = self.udp_endpoint(next, address)?;
        if let Some(socket) = socket {
            if self
                .sockets
                .get(socket)
                .ok_or(Error::Invalid("NO_SOCKET"))?
                .local_addr()?
                .is_ipv6()
                != address.is_ipv6()
            {
                return Err(Error::Invalid("SOCKET_FAMILY_MISMATCH"));
            }
            target.socket = socket;
        }
        let tcp_edge = self.tcp.get(&(target.socket, address)).filter(|edge| {
            edge.peer == next
                && (mode != Mode::NeighborAuth || edge.allows_signal1(tcp::SignalRole::Initiator))
        });
        target.tcp = tcp.unwrap_or_else(|| {
            tcp_edge.is_some_and(|edge| {
                self.tcp_only
                    || (socket.is_none()
                        && (mode == Mode::NeighborAuth || edge.ready && edge.until > now))
            })
        });
        if target.tcp && tcp_edge.is_none() {
            return Err(Error::Invalid("TCP_PEER_MISMATCH"));
        }
        if mode == Mode::NeighborAuth
            && self
                .handshakes
                .values()
                .any(|h| h.mode == mode && h.peer == peer && h.tcp == target.tcp)
        {
            return Err(Error::Invalid("HOP_HANDSHAKE_BUSY"));
        }
        let id = random()?;
        let constructor = match mode {
            Mode::EndToEnd => Handshake::new,
            Mode::NeighborAuth => Handshake::new_neighbor,
        };
        let mut state = constructor(&self.identity, &self.trust, peer, true, id, wall)?;
        let noise = state.write()?;
        #[cfg(target_os = "linux")]
        let ticket = if mode == Mode::NeighborAuth {
            self.enrollment
                .as_ref()
                .map(|state| state.own.encode())
                .transpose()?
        } else {
            None
        };
        #[cfg(not(target_os = "linux"))]
        let ticket: Option<Vec<u8>> = None;
        let packet = self.sign_packet(
            next,
            peer,
            &Payload::Signal {
                ticket,
                mode,
                id,
                step: 1,
                cookie: [0; 16],
                noise,
            },
            wall,
            now,
            Some(target),
        )?;
        if let Err(error) = self.transmit(&packet, now) {
            let message_id: PathId = packet.bytes[9..25].try_into().expect("encoded header");
            self.pending.remove(&message_id);
            return Err(error);
        }
        self.handshakes.insert(
            id,
            HalfOpen {
                mode,
                neighbor: None,
                peer,
                state: Some(HandshakeProgress::Noise(Box::new(state))),
                expected_epoch: None,
                initiator: true,
                tcp: target.tcp,
                socket: target.socket,
                address: Some(target.address),
                cookie_retries: 0,
                expires: now + HALF_OPEN_TTL_MS,
            },
        );
        Ok(id)
    }
    /// Expire half-open initial handshakes that never completed. The lab controller does this
    /// itself; a native loop that never dials again would otherwise keep the peer marked busy
    /// and `discover_peers` would skip it forever after one unanswered probe.
    #[cfg(target_os = "linux")]
    pub fn expire_initial_handshakes(&mut self, now: u64) -> usize {
        let expired: BTreeSet<PathId> = self
            .handshakes
            .iter()
            // EndToEnd only, matching the controller's own expiry: a NeighborAuth half-open is
            // left to discovery so its retry accounting stays the thing that re-drives it.
            .filter(|(_, h)| {
                h.mode == Mode::EndToEnd
                    && h.initiator
                    && h.expected_epoch.is_none()
                    && now >= h.expires
            })
            .map(|(id, _)| *id)
            .collect();
        if expired.is_empty() {
            return 0;
        }
        let count = expired.len();
        // This caller's own deadline: one dial that never answered, exactly like the tick's expiry.
        self.telemetry
            .add(crate::telemetry::Counter::DialTimeouts, count as u64);
        self.discard_initial_handshakes(&expired);
        count
    }
    fn discard_initial_handshakes(&mut self, ids: &BTreeSet<PathId>) {
        self.handshakes.retain(|id, _| !ids.contains(id));
        if ids.is_empty() {
            return;
        }
        self.pending.retain(|_,p| {
            let Ok(frame)=bee_wire::envelope::SignedFrame::decode(&p.packet.bytes, bee_wire::envelope::STREAM_MAX) else{return true;};
            !matches!(Payload::decode(frame.header.message_type,frame.payload),Ok(Payload::Signal{id,step:1,..}) if ids.contains(&id))
        });
    }
    pub fn neighbor_epoch(&self, peer: NodeId) -> Option<EpochId> {
        self.hop_preferred.get(&peer).copied()
    }
    pub fn session_epoch(&self, peer: NodeId) -> Option<EpochId> {
        self.preferred.get(&peer).copied()
    }
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }
    pub fn install(
        &mut self,
        hops: Vec<NodeId>,
        lease: u16,
        wall: u64,
        now: u64,
    ) -> Result<PathId> {
        self.install_budgeted(hops, lease, 1200, wall, now)
    }

    /// Effective PMTU of one explicitly configured, actual socket/remote transport.
    /// Unknown and rebound tuples remain at the conservative 1200-byte default.
    #[cfg(any(test, feature = "lab"))]
    pub fn set_transport_mtu(
        &mut self,
        peer: NodeId,
        socket: usize,
        remote: SocketAddr,
        mtu: usize,
    ) -> Result<()> {
        if self.paths.path_count() != 0 {
            return Err(Error::Invalid("LINK_BUDGET_FROZEN"));
        }
        let local = self
            .sockets
            .get(socket)
            .ok_or(Error::Invalid("NO_SOCKET"))?
            .local_addr()?;
        let kind = if local.is_ipv6() {
            TransportKind::Udp6
        } else {
            TransportKind::Udp4
        };
        bee_core::packetizer::frame_budget(Some(mtu), local, remote, kind)?;
        let neighbor = self
            .neighbors
            .get_mut(&peer)
            .ok_or(Error::Invalid("NO_NEIGHBOR"))?;
        if !neighbor.configured.contains(&remote) {
            return Err(Error::Invalid("UNCONFIGURED_ENDPOINT"));
        }
        let endpoint = Endpoint {
            socket,
            address: remote,
            tcp: false,
        };
        if !neighbor.mtus.contains_key(&endpoint) && neighbor.mtus.len() >= 4 {
            return Err(Error::Invalid("MTU_RESOURCE_LIMITED"));
        }
        neighbor.mtus.insert(endpoint, mtu);
        Ok(())
    }

    fn control_carrier_limit(&self, endpoint: Endpoint) -> usize {
        if endpoint.tcp {
            bee_wire::envelope::STREAM_MAX
        } else {
            UDP_MAX
        }
    }

    fn egress_budget(&self, peer: NodeId, endpoint: Endpoint) -> Result<usize> {
        let neighbor = self
            .neighbors
            .get(&peer)
            .ok_or(Error::Invalid("NO_NEIGHBOR"))?;
        let local = self
            .sockets
            .get(endpoint.socket)
            .ok_or(Error::Invalid("NO_SOCKET"))?
            .local_addr()?;
        if local.is_ipv6() != endpoint.address.is_ipv6() {
            return Err(Error::Invalid("SOCKET_FAMILY_MISMATCH"));
        }
        if endpoint.tcp {
            let edge = self
                .tcp
                .get(&(endpoint.socket, endpoint.address))
                .filter(|edge| edge.peer == peer)
                .ok_or(Error::Invalid("TCP_PEER_MISMATCH"))?;
            let local = edge.carrier.local_addr()?;
            let remote = edge.carrier.peer_addr()?;
            let kind = if local.is_ipv6() {
                TransportKind::Tcp6
            } else {
                TransportKind::Tcp4
            };
            bee_core::packetizer::frame_budget(None, local, remote, kind)
        } else {
            let kind = if local.is_ipv6() {
                TransportKind::Udp6
            } else {
                TransportKind::Udp4
            };
            bee_core::packetizer::frame_budget(
                neighbor.mtus.get(&endpoint).copied(),
                local,
                endpoint.address,
                kind,
            )
        }
    }

    fn udp_pmtu_key(&self, peer: NodeId, endpoint: Endpoint, now: u64) -> Option<PmtuKey> {
        if endpoint.tcp || self.tcp_only || self.validated_until(peer, endpoint)? <= now {
            return None;
        }
        Some(PmtuKey {
            peer,
            endpoint,
            socket_generation: self.sockets.get(endpoint.socket)?.generation(),
            hop_epoch: self.neighbor_epoch(peer)?,
        })
    }

    fn observed_udp_limit(&self, peer: NodeId, endpoint: Endpoint, now: u64) -> Option<usize> {
        let observation = self.pmtu_egress.get(&(peer, endpoint))?;
        (self.udp_pmtu_key(peer, endpoint, now) == Some(observation.key))
            .then_some(observation.limit)
    }

    fn outbound_budget(&self, peer: NodeId, endpoint: Endpoint, now: u64) -> Result<usize> {
        let base = self.egress_budget(peer, endpoint)?;
        match self.observed_udp_limit(peer, endpoint, now) {
            Some(limit) if limit < DATA_FRAME_MIN => Err(Error::Invalid("MTU_TOO_SMALL")),
            Some(limit) => Ok(base.min(limit)),
            None => Ok(base),
        }
    }

    fn next_hop_budget(&self, peer: NodeId, now: u64) -> Result<usize> {
        let mut budget = None;
        let mut too_small = false;
        for (endpoint, _) in self.ready_transports(peer, now) {
            match self.outbound_budget(peer, endpoint, now) {
                Ok(value) => {
                    budget = Some(budget.map_or(value, |minimum: usize| minimum.min(value)))
                }
                Err(Error::Invalid("MTU_TOO_SMALL")) => too_small = true,
                Err(error) => return Err(error),
            }
        }
        budget.ok_or(Error::Invalid(if too_small {
            "MTU_TOO_SMALL"
        } else {
            "NO_NEIGHBOR"
        }))
    }

    fn remember_udp_send(&mut self, key: PmtuKey, bytes: &[u8], now: u64) {
        let Some(quote) = bytes.first_chunk::<{ native::PMTU_QUOTE_LEN }>() else {
            return;
        };
        if self.pmtu_sent.len() == PMTU_SENT_LIMIT {
            self.pmtu_sent.pop_front();
        }
        self.pmtu_sent.push_back(PmtuSent {
            key,
            sent_at: now,
            len: bytes.len(),
            quote: *quote,
        });
    }

    fn forget_udp_pmtu(&mut self, matches: impl Fn(PmtuKey) -> bool) {
        self.pmtu_egress.retain(|_, value| !matches(value.key));
        self.pmtu_sent.retain(|sent| !matches(sent.key));
    }

    fn refresh_validated_transport(
        &mut self,
        peer: NodeId,
        endpoint: Endpoint,
        now: u64,
    ) -> Result<()> {
        if !endpoint.tcp
            && self
                .validated_until(peer, endpoint)
                .is_none_or(|until| until <= now)
        {
            self.forget_udp_pmtu(|key| key.peer == peer && key.endpoint == endpoint);
        }
        self.validate_transport(peer, endpoint, now.saturating_add(60_000))
    }

    fn expire_udp_pmtu(&mut self, now: u64) {
        let neighbors = &self.neighbors;
        let sockets = &self.sockets;
        let epochs = &self.hop_preferred;
        self.pmtu_egress.retain(|_, value| {
            let key = value.key;
            sockets
                .get(key.endpoint.socket)
                .is_some_and(|socket| socket.generation() == key.socket_generation)
                && epochs.get(&key.peer) == Some(&key.hop_epoch)
                && neighbors
                    .get(&key.peer)
                    .and_then(|n| {
                        n.validated
                            .get(&(key.endpoint.socket, key.endpoint.address))
                    })
                    .is_some_and(|until| *until > now)
        });
        while self
            .pmtu_sent
            .front()
            .is_some_and(|sent| now.saturating_sub(sent.sent_at) >= PMTU_QUOTE_TTL_MS)
        {
            self.pmtu_sent.pop_front();
        }
    }

    fn lower_udp_pmtu(&mut self, key: PmtuKey, limit: usize, now: u64) {
        if self.udp_pmtu_key(key.peer, key.endpoint, now) != Some(key) {
            return;
        }
        let Ok(base) = self.egress_budget(key.peer, key.endpoint) else {
            return;
        };
        if base.min(
            self.observed_udp_limit(key.peer, key.endpoint, now)
                .unwrap_or(base),
        ) <= limit
        {
            return;
        }
        // One live observation per already bounded validated pair. Expire obsolete entries before
        // introducing a new one; never evict a live limit to accept an unrelated measurement.
        if !self.pmtu_egress.contains_key(&(key.peer, key.endpoint)) {
            self.expire_udp_pmtu(now);
        }
        self.pmtu_egress
            .insert((key.peer, key.endpoint), PmtuLimit { key, limit });
    }

    fn apply_udp_error(
        &mut self,
        socket: usize,
        error: native::MeshUdpError,
        failed: Option<(PmtuKey, usize)>,
        now: u64,
    ) {
        match error {
            native::MeshUdpError::LocalMtu { remote, mtu } => {
                if let Some((key, len)) = failed
                    && key.endpoint.socket == socket
                    && (key.endpoint.address == remote
                        // Linux can report its synchronous IPv4 route check before filling in
                        // UDP ports. The failing send's actual tuple supplies the missing port;
                        // ICMP, in contrast, never gets this exception.
                        || (remote.port() == 0 && remote.ip().to_canonical().is_ipv4()
                            && key.endpoint.address.ip() == remote.ip()))
                {
                    let limit = if mtu == 0 {
                        DATA_FRAME_MIN.min(len.saturating_sub(1))
                    } else {
                        bee_core::packetizer::udp_payload_limit(mtu, remote.is_ipv6())
                    };
                    if limit < len {
                        self.lower_udp_pmtu(key, limit, now);
                    }
                }
            }
            native::MeshUdpError::PacketTooBig { remote, mtu, quote } => {
                let limit = bee_core::packetizer::udp_payload_limit(mtu, remote.is_ipv6());
                let Some(position) = self.pmtu_sent.iter().rposition(|sent| {
                    sent.key.endpoint.socket == socket
                        && sent.key.endpoint.address == remote
                        && sent.quote == quote
                        && limit < sent.len
                        && sent.sent_at <= now
                        && now - sent.sent_at < PMTU_QUOTE_TTL_MS
                        && self.udp_pmtu_key(sent.key.peer, sent.key.endpoint, now)
                            == Some(sent.key)
                }) else {
                    return;
                };
                let sent = self.pmtu_sent.remove(position).expect("matched datagram");
                self.lower_udp_pmtu(sent.key, limit, now);
            }
            native::MeshUdpError::Other => {}
        }
    }

    fn drain_udp_errors(
        &mut self,
        socket: usize,
        now: u64,
        failed: Option<(PmtuKey, usize)>,
    ) -> bool {
        let mut drained = false;
        for _ in 0..PMTU_ERRORS_PER_POLL {
            let Ok(Some(error)) = native::mesh_udp_error(&self.sockets[socket]) else {
                break;
            };
            drained = true;
            self.apply_udp_error(socket, error, failed, now);
        }
        drained
    }

    fn check_path_budget(&self, request: &Request, now: u64) -> Result<()> {
        request.validate()?;
        self.check_path_policy_hops(&request.hops)?;
        let index = request
            .hops
            .iter()
            .position(|id| *id == self.id())
            .ok_or(Error::Invalid("NOT_ON_PATH"))?;
        let previous = index.checked_sub(1).map(|index| request.hops[index]);
        let next = request.hops.get(index + 1).copied();
        // Preserve the Installer's missing-adjacency semantics before considering MTU.
        let links = self.links(now);
        if [previous, next]
            .into_iter()
            .flatten()
            .any(|peer| !links.contains_key(&peer))
        {
            return Err(Error::Invalid("NO_NEIGHBOR"));
        }
        let budget = usize::from(request.frame_budget);
        // Ingress retains the declared receive ceiling. Local outbound observations are not
        // evidence about packets flowing to this Node on the preceding directed leg.
        if let Some(peer) = previous {
            for (endpoint, _) in self.ready_transports(peer, now) {
                if self.egress_budget(peer, endpoint)? < budget {
                    return Err(Error::Invalid("PATH_MTU_EXCEEDED"));
                }
            }
        }
        if let Some(peer) = next
            && self.next_hop_budget(peer, now)? < budget
        {
            return Err(Error::Invalid("PATH_MTU_EXCEEDED"));
        }
        Ok(())
    }

    /// Install an explicit frame budget in a controlled lab topology.
    #[cfg(any(test, feature = "lab"))]
    pub fn install_with_budget(
        &mut self,
        hops: Vec<NodeId>,
        lease: u16,
        frame_budget: u16,
        wall: u64,
        now: u64,
    ) -> Result<PathId> {
        self.install_budgeted(hops, lease, frame_budget, wall, now)
    }

    fn install_budgeted(
        &mut self,
        hops: Vec<NodeId>,
        lease: u16,
        frame_budget: u16,
        wall: u64,
        now: u64,
    ) -> Result<PathId> {
        self.native_operation(|node| {
            node.install_with_budget_active(hops, lease, frame_budget, wall, now)
        })
    }

    fn install_with_budget_active(
        &mut self,
        hops: Vec<NodeId>,
        lease: u16,
        frame_budget: u16,
        wall: u64,
        now: u64,
    ) -> Result<PathId> {
        self.check_native()?;
        self.paths.observe_time(wall, now / 1000);
        if hops.first() != Some(&self.id()) {
            return Err(Error::Invalid("WRONG_SOURCE"));
        }
        let target = *hops.last().ok_or(Error::Invalid("EMPTY_PATH"))?;
        #[cfg(target_os = "linux")]
        self.check_member_lease(target, now, true)?;
        let epoch = self
            .session_epoch(target)
            .ok_or(Error::Invalid("SESSION_NOT_READY"))?;
        if self.paths.path_count() >= self.limits.paths {
            return Err(Error::Invalid("PATH_RESOURCE_LIMITED"));
        }
        #[cfg(test)]
        install_fault::run(install_fault::Stage::PathRandom, self, None)?;
        let path = random()?;
        let request = Request {
            path,
            generation: 1,
            epoch,
            source: self.id(),
            target,
            hops,
            lease,
            policy_hint: 0,
            frame_budget,
        };
        self.check_path_budget(&request, now)?;
        let live = self.links(now);
        let epochs = self.epochs();
        let access = Access {
            trust: &self.trust,
            neighbors: &live,
            epochs: &epochs,
        };
        self.paths.check_start(&request, &access)?;
        if self.pending.len() >= self.limits.pending {
            return Err(Error::Invalid("PENDING_RESOURCE_LIMITED"));
        }
        let next = request.hops[1];
        let endpoint = self.ready_data_endpoint(next, now, None)?;
        if self.signer.remaining() == 0 {
            return Err(Error::Invalid("SEQUENCE_EXHAUSTED"));
        }
        let bytes = usize::from(self.control_frame_len(&Payload::Request(request.clone()))?);
        let peer = self
            .neighbors
            .get_mut(&next)
            .expect("checked adjacent peer");
        if !peer.endpoints.contains_key(&endpoint.address)
            || !peer.output.can_take(bytes, now)
            || !self.output.can_take(bytes, now)
        {
            return Err(Error::Invalid("OUTPUT_RESOURCE_LIMITED"));
        }
        if endpoint.tcp
            && let Some(edge) = self.tcp.get(&(endpoint.socket, endpoint.address))
            && edge.carrier.queued_frames() >= stream::MAX_QUEUE
        {
            return Err(std::io::Error::new(ErrorKind::WouldBlock, "STREAM_BACKPRESSURE").into());
        }
        let effects = self.paths.start(request, now / 1000, &access)?;
        if let Err(error) = self.effects(effects, None, wall, now) {
            self.abort_failed_install(path, wall, now);
            return Err(error);
        }
        self.source_paths.insert(path);
        Ok(path)
    }
    /// Retain the signed transaction's retirement metadata, but never retry its REQUEST.
    /// A first install has one effect; TCP enqueue is atomic and nothing fallible follows it,
    /// so an Err here cannot leave a successfully queued TCP REQUEST to withdraw.
    fn abort_failed_install(&mut self, path: PathId, wall: u64, now: u64) {
        let public = self.identity.public();
        self.pending.retain(|_, pending| {
            let Ok(frame) = bee_wire::envelope::SignedFrame::decode(&pending.packet.bytes, bee_wire::envelope::STREAM_MAX)
            else {
                return true;
            };
            !(frame.origin_public == &public
                && matches!(Payload::decode(frame.header.message_type, frame.payload),
                    Ok(Payload::Request(request)) if request.path == path && request.generation == 1))
        });
        // Transition before best-effort teardown, even if signing or sending RELEASE also fails.
        // Preserve the original installation error; never clear signature windows or floors.
        if let Ok(effects) = self.paths.release(path, now / 1000) {
            let _ = self.effects(effects, None, wall, now);
        }
    }
    pub fn is_active(&self, path: PathId, now: u64) -> bool {
        self.paths.route(path, now / 1000).is_ok()
    }
    /// Resolve an ACTIVE path to a current, actually validated transport without refreshing it.
    pub fn path_transport(&self, path: PathId, ipv6: bool, now: u64) -> Result<ReadyTransport> {
        self.path_policy_family(path, Some(ipv6))?;
        self.path_transport_ready(path, ipv6, now)
    }

    // Readiness only: candidate activation must inspect a different family before publication.
    fn path_transport_ready(&self, path: PathId, ipv6: bool, now: u64) -> Result<ReadyTransport> {
        let route = self.paths.route(path, now / 1000)?;
        if !self.trust.member(&self.id())?.data || !self.trust.member(&route.peer)?.data {
            return Err(Error::Invalid("DATA_DENIED"));
        }
        let next = self.trust.member(&route.next)?;
        if route.next != route.peer && !next.relay {
            return Err(Error::Invalid("RELAY_DENIED"));
        }
        let IngressMode::HopAuth { epoch: hop_epoch } = route.mode else {
            return Err(Error::Invalid("HOP_AUTH_REQUIRED"));
        };
        if self.neighbor_epoch(route.next) != Some(hop_epoch) {
            return Err(Error::Invalid("STALE_HOP_EPOCH"));
        }
        if !self.hop_keys.contains_key(&(route.next, hop_epoch)) {
            return Err(Error::Invalid("HOP_KEY_NOT_FOUND"));
        }
        if !self.sessions.contains_key(&(route.peer, route.epoch)) {
            return Err(Error::Invalid("SESSION_NOT_FOUND"));
        }
        let endpoint = self.ready_data_endpoint(route.next, now, Some(ipv6))?;
        let until = self
            .validated_until(route.next, endpoint)
            .ok_or(Error::Invalid("NO_VALIDATED_TRANSPORT"))?;
        let (local_addr, remote_addr) = if endpoint.tcp {
            let edge = &self.tcp[&(endpoint.socket, endpoint.address)];
            (edge.carrier.local_addr()?, edge.carrier.peer_addr()?)
        } else {
            (
                self.sockets
                    .get(endpoint.socket)
                    .ok_or(Error::Invalid("NO_SOCKET"))?
                    .local_addr()?,
                endpoint.address,
            )
        };
        if local_addr.is_ipv6() != remote_addr.is_ipv6() {
            return Err(Error::Invalid("SOCKET_FAMILY_MISMATCH"));
        }
        let kind = Endpoint {
            address: remote_addr,
            ..endpoint
        }
        .kind();
        Ok(ReadyTransport {
            path,
            peer: route.peer,
            epoch: route.epoch,
            next_hop: route.next,
            hop_epoch,
            generation: route.generation,
            label: route.label,
            socket: endpoint.socket,
            kind,
            local_addr,
            remote_addr,
            expires_at: until.min(route.lease_deadline_secs.saturating_mul(1000)),
        })
    }

    /// Compatibility entry for callers expecting exactly one wire frame.
    pub fn send_ip(
        &mut self,
        path: PathId,
        packet: &[u8],
        ttl: u8,
        ipv6: Option<bool>,
        now: u64,
    ) -> Result<Vec<u8>> {
        self.native_operation(|node| node.send_ip_active(path, packet, ttl, ipv6, now))
    }

    fn send_ip_active(
        &mut self,
        path: PathId,
        packet: &[u8],
        ttl: u8,
        ipv6: Option<bool>,
        now: u64,
    ) -> Result<Vec<u8>> {
        self.check_native()?;
        #[cfg(target_os = "linux")]
        self.check_member_lease(self.paths.route(path, now / 1000)?.peer, now, true)?;
        let route = self.paths.route(path, now / 1000)?;
        let ipv6 = self.path_policy_family(path, ipv6)?;
        let overhead = if matches!(route.mode, IngressMode::HopAuth { .. }) {
            44
        } else {
            28
        };
        self.neighbors
            .get(&route.next)
            .ok_or(Error::Invalid("NO_NEIGHBOR"))?;
        let endpoint = self.ready_data_endpoint(route.next, now, ipv6)?;
        let budget =
            usize::from(route.frame_budget).min(self.outbound_budget(route.next, endpoint, now)?);
        if packet.len() + overhead > budget {
            return Err(Error::Invalid("MTU_TOO_SMALL"));
        }
        self.send_packet(path, packet, ttl, ipv6, now)?
            .pop()
            .ok_or(Error::Invalid("EMPTY_PACKETIZATION"))
    }

    fn project_management_graph(
        &self,
        graph: &mut bee_core::topology::GraphSnapshot,
        wall: u64,
        now: u64,
    ) {
        let Some(view) = &self.management_view else {
            return;
        };
        let wall = view.wall_at(Some(now)).max(wall);
        graph.nodes.retain(|id, node| {
            let Some(member) = view.state.member(id, wall) else {
                return false;
            };
            node.data &= member.data;
            node.relay &= member.relay;
            true
        });
        graph
            .links
            .retain(|link| graph.nodes.contains_key(&link.a) && graph.nodes.contains_key(&link.b));
    }

    /// Authorize a DATA binding without committing replay or touching the frame.
    fn check_data_access(
        &self,
        path: PathId,
        ingress: NodeId,
        action: Action,
        now: u64,
    ) -> Result<()> {
        self.trust.member(&ingress)?;
        self.trust.member(&self.id())?;
        self.check_member_lease(ingress, now, false)?;
        let hops = self.paths.hops(path);
        if let Some(hops) = hops {
            self.check_path_policy_hops(hops)?;
        }
        if self.management_view.is_some() {
            self.check_management_hops(
                hops.ok_or(Error::Invalid("MANAGEMENT_UNKNOWN_PATH"))?,
                now,
            )?;
        }
        match action {
            Action::Forward { next, .. } => {
                if !self.management_relay_allowed(now) {
                    return Err(Error::Invalid("MANAGEMENT_RELAY_DENIED"));
                }
                self.trust.member(&next)?;
                self.check_member_lease(next, now, false)?;
                if let Some(hops) = hops {
                    for endpoint in [hops.first(), hops.last()].into_iter().flatten() {
                        if !self.trust.member(endpoint)?.data {
                            return Err(Error::Invalid("DATA_DENIED"));
                        }
                        // The local node is a relay, so it need not have DATA permission.
                        self.check_member_lease(*endpoint, now, false)?;
                    }
                }
            }
            Action::Deliver { peer: source, .. } => {
                self.check_management_access(source, false, Some(now))?;
                self.check_member_lease(source, now, true)?;
                if !self.trust.member(&source)?.data || !self.trust.member(&self.id())?.data {
                    return Err(Error::Invalid("DATA_DENIED"));
                }
            }
        }
        Ok(())
    }

    fn check_management_hops(&self, hops: &[NodeId], now: u64) -> Result<()> {
        let Some(view) = &self.management_view else {
            return Ok(());
        };
        if !view.active() {
            return Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"));
        }
        if hops.len() < 2 {
            return Err(Error::Invalid("MANAGEMENT_UNKNOWN_PATH"));
        }
        let wall = view.wall_at(Some(now));
        for (index, hop) in hops.iter().enumerate() {
            let member = view
                .state
                .member(hop, wall)
                .ok_or(Error::Invalid("MANAGEMENT_PATH_MEMBER_DENIED"))?;
            if if index == 0 || index + 1 == hops.len() {
                !member.data
            } else {
                !member.relay
            } {
                return Err(Error::Invalid("MANAGEMENT_PATH_ROLE_DENIED"));
            }
        }
        Ok(())
    }

    fn check_management_access(
        &self,
        peer: NodeId,
        outgoing: bool,
        now: Option<u64>,
    ) -> Result<()> {
        self.check_management_available()?;
        let Some(view) = &self.management_view else {
            return Ok(());
        };
        if !view.active() {
            return Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"));
        }
        let wall = view.wall_at(now);
        if !view
            .state
            .member(&self.id(), wall)
            .is_some_and(|member| member.data)
            || !view
                .state
                .member(&peer, wall)
                .is_some_and(|member| member.data)
        {
            return Err(Error::Invalid("MANAGEMENT_MEMBER_DATA_DENIED"));
        }
        let (subject, destination) = if outgoing {
            (self.id(), peer)
        } else {
            (peer, self.id())
        };
        if view.state.acl(
            &subject,
            &bee_core::management::node_resource(&destination),
            wall,
        ) != bee_core::management::Access::Allow
        {
            return Err(Error::Invalid("MANAGEMENT_ACL_DENIED"));
        }
        Ok(())
    }

    fn check_management_packet(
        &self,
        peer: NodeId,
        outgoing: bool,
        packet: &[u8],
        now: Option<u64>,
    ) -> Result<()> {
        let Some(view) = &self.management_view else {
            return Ok(());
        };
        if !view.active() {
            return Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"));
        }
        bee_core::session::validate_ip(packet)?;
        let (source, destination) = if packet[0] >> 4 == 4 {
            (
                std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                    <[u8; 4]>::try_from(&packet[12..16]).expect("validated IP"),
                )),
                std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                    <[u8; 4]>::try_from(&packet[16..20]).expect("validated IP"),
                )),
            )
        } else {
            (
                std::net::IpAddr::V6(std::net::Ipv6Addr::from(
                    <[u8; 16]>::try_from(&packet[8..24]).expect("validated IP"),
                )),
                std::net::IpAddr::V6(std::net::Ipv6Addr::from(
                    <[u8; 16]>::try_from(&packet[24..40]).expect("validated IP"),
                )),
            )
        };
        let (from, to) = if outgoing {
            (self.id(), peer)
        } else {
            (peer, self.id())
        };
        let wall = view.wall_at(now);
        let source_owner = view.addresses.owner_at(source, &view.state, wall);
        let destination_owner = view.addresses.owner_at(destination, &view.state, wall);
        if source_owner != Some(from) || destination_owner != Some(to) {
            return Err(Error::Invalid("MANAGEMENT_ADDRESS_DENIED"));
        }
        Ok(())
    }

    /// Replace the local packet policy. Local rules can only restrict access.
    /// Callers retain responsibility for updating local rules when their validity changes.
    pub fn set_local_packet_acl(&mut self, rules: Vec<bee_core::management::PacketFilterRule>) {
        self.local_packet_acl = rules;
    }

    fn check_packet_acl(
        &self,
        peer: NodeId,
        outgoing: bool,
        packet: &[u8],
        now: Option<u64>,
    ) -> Result<()> {
        use bee_core::management::{Access, evaluate_packet_rules};
        let (src, dst) = if outgoing {
            (self.id(), peer)
        } else {
            (peer, self.id())
        };
        if !self.local_packet_acl.is_empty()
            && evaluate_packet_rules(&self.local_packet_acl, src, dst, packet) == Access::Deny
        {
            return Err(Error::Invalid("PACKET_ACL_DENIED"));
        }
        if let Some(view) = &self.management_view {
            if !view.active() {
                return Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"));
            }
            let wall = view.wall_at(now);
            if view.state.has_active_packet_rules(wall)
                && view.state.packet_acl(src, dst, packet, wall) == Access::Deny
            {
                return Err(Error::Invalid("PACKET_ACL_DENIED"));
            }
        }
        Ok(())
    }

    fn management_relay_allowed(&self, now: u64) -> bool {
        self.management_view.as_ref().is_none_or(|view| {
            view.active()
                && view
                    .state
                    .member(&self.id(), view.wall_at(Some(now)))
                    .is_some_and(|member| member.relay)
        })
    }

    /// Complete IP packet entry; every output fragment uses the existing Session and Hop gates.
    pub fn send_packet(
        &mut self,
        path: PathId,
        packet: &[u8],
        ttl: u8,
        ipv6: Option<bool>,
        now: u64,
    ) -> Result<Vec<Vec<u8>>> {
        self.native_operation(|node| node.send_packet_active(path, packet, ttl, ipv6, now))
    }

    fn send_packet_active(
        &mut self,
        path: PathId,
        packet: &[u8],
        ttl: u8,
        ipv6: Option<bool>,
        now: u64,
    ) -> Result<Vec<Vec<u8>>> {
        self.check_native()?;
        #[cfg(target_os = "linux")]
        self.check_member_lease(self.paths.route(path, now / 1000)?.peer, now, true)?;
        let route = self.paths.route(path, now / 1000)?;
        let ipv6 = self.path_policy_family(path, ipv6)?;
        self.check_management_access(route.peer, true, Some(now))?;
        self.check_management_packet(route.peer, true, packet, Some(now))?;
        if let Err(error) = self.check_packet_acl(route.peer, true, packet, Some(now)) {
            if matches!(error, Error::Invalid("PACKET_ACL_DENIED")) {
                self.record_drop(Error::Invalid("PACKET_ACL_DENIED"));
            }
            return Err(error);
        }
        if self.management_view.is_some() {
            self.check_management_hops(
                self.paths
                    .hops(path)
                    .ok_or(Error::Invalid("MANAGEMENT_UNKNOWN_PATH"))?,
                now,
            )?;
        }
        let hop_auth = matches!(route.mode, IngressMode::HopAuth { .. });
        if self.require_hop_auth && !hop_auth {
            return Err(Error::Invalid("MODE_DOWNGRADE"));
        }
        if !self.trust.member(&route.peer)?.data || !self.trust.member(&self.id())?.data {
            return Err(Error::Invalid("DATA_DENIED"));
        }
        self.neighbors
            .get(&route.next)
            .ok_or(Error::Invalid("NO_NEIGHBOR"))?;
        let endpoint = self.ready_data_endpoint(route.next, now, ipv6)?;
        let budget =
            usize::from(route.frame_budget).min(self.outbound_budget(route.next, endpoint, now)?);
        let session = self
            .sessions
            .get(&(route.peer, route.epoch))
            .ok_or(Error::Invalid("SESSION_NOT_FOUND"))?;
        let mut frames =
            session.encrypt_packet(packet, route.label, ttl, budget, hop_auth, now / 1000)?;
        self.path_metrics
            .entry(path)
            .or_insert_with(|| metrics::PathMetrics {
                generation: route.generation,
                via_relay: route.next != route.peer,
                ..metrics::PathMetrics::default()
            });
        for frame in &mut frames {
            if let IngressMode::HopAuth { epoch } = route.mode {
                let key = self
                    .hop_keys
                    .get(&(route.next, epoch))
                    .ok_or(Error::Invalid("HOP_KEY_NOT_FOUND"))?;
                frame.extend(key.send.tag(path, route.generation, frame)?);
            }
            self.transmit_data(route.next, endpoint, frame, now, path, route.mode)?;
            self.stats.sent_data += 1;
        }
        Ok(frames)
    }
    pub fn release(&mut self, path: PathId, wall: u64, now: u64) -> Result<()> {
        self.native_operation(|node| node.release_active(path, wall, now))
    }

    fn release_active(&mut self, path: PathId, wall: u64, now: u64) -> Result<()> {
        self.paths.observe_time(wall, now / 1000);
        let effects = self.paths.release(path, now / 1000)?;
        self.source_paths.remove(&path);
        self.effects(effects, None, wall, now)?;
        Ok(())
    }
    pub fn receive_ip(&mut self) -> Option<Received> {
        self.native_operation(|node| {
            #[cfg(target_os = "linux")]
            node.check_native_sockets()?;
            while let Some(packet) = node.inbox.pop_front() {
                let allowed = node
                    .check_policy_distance(
                        packet.peer,
                        if packet.peer == packet.ingress { 1 } else { 2 },
                    )
                    .and_then(|()| {
                        let ipv6 = node
                            .sockets
                            .get(packet.socket)
                            .ok_or(Error::Invalid("NO_SOCKET"))?
                            .local_addr()?
                            .is_ipv6();
                        node.check_policy_family(packet.peer, ipv6)
                    });
                if let Err(error) = allowed {
                    node.record_drop(error);
                    continue;
                }
                #[cfg(target_os = "linux")]
                {
                    let now = node
                        .enrollment
                        .as_ref()
                        .map_or(0, |state| state.current_now());
                    if node.check_member_lease(packet.peer, now, true).is_err() {
                        node.stats.dropped += 1;
                        node.telemetry.record_drop("MEMBER_QUEUED_ACCESS_REJECTED");
                        continue;
                    }
                }
                if node
                    .check_management_access(packet.peer, false, None)
                    .and_then(|()| {
                        node.check_management_packet(packet.peer, false, &packet.packet, None)
                    })
                    .is_err()
                {
                    node.stats.dropped += 1;
                    node.telemetry
                        .record_drop("MANAGEMENT_QUEUED_ACCESS_REJECTED");
                    continue;
                }
                if let Err(error) = node.check_packet_acl(packet.peer, false, &packet.packet, None)
                {
                    node.record_drop(error);
                    continue;
                }
                node.telemetry.delivered(packet.packet.len());
                return Ok(Some(packet));
            }
            Ok(None)
        })
        .ok()
        .flatten()
    }
    /// One failed tuple must not retire the other family's Hop/Session or validated tuple.
    fn withdraw_endpoint(&mut self, peer: NodeId, endpoint: Endpoint, now: u64) {
        if endpoint.tcp {
            self.retire_tcp(peer, endpoint);
            return;
        }
        #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
        self.discovery_forget_transport(peer, Some(endpoint.socket));
        self.forget_udp_pmtu(|key| key.peer == peer && key.endpoint == endpoint);
        if let Some(neighbor) = self.neighbors.get_mut(&peer) {
            neighbor
                .validated
                .remove(&(endpoint.socket, endpoint.address));
            if !neighbor
                .validated
                .iter()
                .any(|((_, address), until)| *address == endpoint.address && *until > now)
                && let Some(until) = neighbor.endpoints.get_mut(&endpoint.address)
            {
                *until = 0;
            }
        }
    }

    pub fn mark_down(&mut self, peer: NodeId, wall: u64, now: u64) {
        #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
        self.discovery_forget_transport(peer, None);
        self.paths.observe_time(wall, now / 1000);
        let dead: Vec<_> = self
            .tcp
            .iter()
            .filter_map(|(&(socket, address), edge)| {
                (edge.peer == peer).then_some(Endpoint {
                    socket,
                    address,
                    tcp: true,
                })
            })
            .collect();
        for endpoint in dead {
            self.retire_tcp(peer, endpoint);
        }
        self.policy.live_neighbors.remove(&peer);
        self.hop_preferred.remove(&peer);
        self.last_maintenance = None;
        // A lost Neighbor cannot keep a challenge or a queued probe, and its old verified tuple
        // stops being a destination until the peer is validated again.
        self.rebind_drop_peer(peer);
        if let Some(n) = self.neighbors.get_mut(&peer) {
            n.validated.clear();
            for until in n.endpoints.values_mut() {
                *until = 0;
            }
        }
        #[cfg(target_os = "linux")]
        let effects = if self.enrollment.is_some() {
            self.paths.invalidate_neighbor(peer, now / 1000)
        } else {
            self.paths.invalidate(peer, now / 1000)
        };
        #[cfg(not(target_os = "linux"))]
        let effects = self.paths.invalidate(peer, now / 1000);
        for effect in effects {
            if self.effects(vec![effect], None, wall, now).is_err() {
                self.stats.control_errors += 1;
            }
        }
    }
    #[cfg(target_os = "linux")]
    fn retire_peer_business(&mut self, peer: NodeId, wall: u64, now: u64) {
        self.sessions.retain(|(owner, _), _| *owner != peer);
        self.preferred.remove(&peer);
        self.handshakes
            .retain(|_, h| h.mode != Mode::EndToEnd || h.peer != peer);
        self.reassembler.remove_peer(peer);
        self.inbox.retain(|r| r.peer != peer);
        self.challenges.retain(|_, c| c.peer != peer);
        self.responses.retain(|(origin, _), _| *origin != peer);
        let paths = &self.paths;
        self.pending.retain(|_, p| {
            let Ok(f) = bee_wire::envelope::SignedFrame::decode(
                &p.packet.bytes,
                bee_wire::envelope::STREAM_MAX,
            ) else {
                return false;
            };
            f.recipient != &peer
                && bee_core::identity::node_id(f.origin_public) != peer
                && !Payload::decode(f.header.message_type, f.payload)
                    .ok()
                    .and_then(|p| p.path())
                    .is_some_and(|(id, _)| paths.contains_hop(id, peer))
        });
        for effect in self.paths.invalidate(peer, now / 1000) {
            if self.effects(vec![effect], None, wall, now).is_err() {
                self.stats.control_errors += 1;
            }
        }
    }

    #[cfg(any(test, feature = "lab"))]
    pub fn revoke_member(&mut self, peer: NodeId, wall: u64, now: u64) {
        #[cfg(target_os = "linux")]
        if let Some(e) = self.enrollment.as_mut()
            && let Err(error) = e.authorization.deny(peer)
        {
            #[cfg(feature = "connectivity-dht")]
            self.withdraw_native_discovery();
            #[cfg(feature = "connectivity-mapping")]
            self.port_mapping_stop_native();
            self.stats.control_errors += 1;
            self.record_drop(error);
        }
        self.retire_member(peer, wall, now);
    }
    fn retire_member(&mut self, peer: NodeId, wall: u64, now: u64) {
        #[cfg(all(
            target_os = "linux",
            any(feature = "connectivity-dht", feature = "connectivity-mapping")
        ))]
        if peer == self.id() {
            #[cfg(feature = "connectivity-dht")]
            self.withdraw_native_discovery();
            #[cfg(feature = "connectivity-mapping")]
            self.port_mapping_stop_native();
        }
        #[cfg(target_os = "linux")]
        if self.enrollment.is_some() && peer == self.id() {
            self.sessions.clear();
            self.preferred.clear();
            self.handshakes.clear();
            self.hop_preferred.clear();
        }
        #[cfg(target_os = "linux")]
        self.withdraw_topology(peer);
        self.trust.members.remove(&peer);
        let paths = &self.paths;
        let local_revoked = peer == self.id();
        let allowed = |packet: &Datagram| {
            if local_revoked || packet.next == peer {
                return false;
            }
            let Ok(frame) = bee_wire::envelope::SignedFrame::decode(
                &packet.bytes,
                bee_wire::envelope::STREAM_MAX,
            ) else {
                return false;
            };
            if bee_core::identity::node_id(frame.origin_public) == peer || frame.recipient == &peer
            {
                return false;
            }
            let Ok(payload) = Payload::decode(frame.header.message_type, frame.payload) else {
                return false;
            };
            !payload
                .path()
                .is_some_and(|(path, _)| paths.contains_hop(path, peer))
        };
        self.pending.retain(|_, pending| allowed(&pending.packet));
        self.responses.retain(|(origin, _), cached| {
            if local_revoked || *origin == peer {
                return false;
            }
            cached.output.retain(&allowed);
            true
        });
        self.handshakes.retain(|_, h| h.peer != peer);
        self.challenges.retain(|_, c| c.peer != peer);
        self.candidates.retain(|(origin, _), _| *origin != peer);
        self.routes
            .retain(|destination, next| *destination != peer && *next != peer);
        self.inbox
            .retain(|received| !local_revoked && received.peer != peer);
        self.sessions.retain(|(owner, _), _| *owner != peer);
        if local_revoked {
            self.reassembler = Reassembler::default();
        } else {
            self.reassembler.remove_peer(peer);
        }
        self.preferred.remove(&peer);
        self.mark_down(peer, wall, now);
        #[cfg(target_os = "linux")]
        if self.enrollment.is_some() {
            for effect in self.paths.invalidate(peer, now / 1000) {
                if self.effects(vec![effect], None, wall, now).is_err() {
                    self.stats.control_errors += 1;
                }
            }
        }
    }

    /// Waits for transport I/O without processing packets. The caller also schedules
    /// protocol maintenance deadlines and samples both clocks after this wait.
    pub async fn ready(&mut self) -> Result<()> {
        std::future::poll_fn(|cx| self.poll_ready(cx)).await
    }

    pub(crate) fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<()>> {
        if let Err(error) = self
            .check_native()
            .and_then(|()| self.check_management_available())
        {
            return std::task::Poll::Ready(Err(error));
        }
        let mut readiness = runtime::Readiness::default();
        #[cfg(target_os = "linux")]
        if let Some(plane) = &mut self.service_plane {
            readiness.add(plane.poll_ready(cx));
        }
        if !self.tcp_only {
            for socket in &mut self.sockets {
                readiness.add(socket.poll_read_ready(cx));
            }
        }
        for edge in self.tcp.values_mut() {
            let carrier = &mut edge.carrier;
            readiness.add(carrier.poll_ready(cx));
        }
        readiness.finish().map(|result| result.map_err(Into::into))
    }

    /// Process a bounded batch, then timers. Callers own the monotonic/wall clock sources.
    pub fn poll(&mut self, wall: u64, now: u64) -> Result<()> {
        self.native_operation(|node| node.poll_active(wall, now))
    }

    fn poll_active(&mut self, wall: u64, now: u64) -> Result<()> {
        self.check_native()?;
        #[cfg(target_os = "linux")]
        self.check_native_sockets()?;
        self.paths.observe_time(wall, now / 1000);
        #[cfg(target_os = "linux")]
        // shortcut: 授权下限同步落盘；若持久化耗时影响收发，再移出收发线程。
        let enrollment = self.enrollment_tick(wall, now);
        #[cfg(all(
            target_os = "linux",
            any(feature = "connectivity-dht", feature = "connectivity-mapping")
        ))]
        if enrollment.is_err() {
            #[cfg(feature = "connectivity-dht")]
            self.withdraw_native_discovery();
            #[cfg(feature = "connectivity-mapping")]
            self.port_mapping_stop_native();
        }
        #[cfg(target_os = "linux")]
        enrollment?;
        #[cfg(target_os = "linux")]
        if let Err(error) = self.service_advance(wall, now)
            && !matches!(error, Error::Invalid("SERVICE_COMMIT_BUSY"))
        {
            self.stats.control_errors += 1;
            self.record_drop(error);
        }
        #[cfg(target_os = "linux")]
        if let Err(error) = self.management_tick(wall, now) {
            self.stats.control_errors += 1;
            self.record_drop(error);
        }
        #[cfg(all(
            target_os = "linux",
            any(feature = "connectivity-dht", feature = "connectivity-mapping")
        ))]
        if self.native.is_some() {
            // Preserve the owner's deadline ceiling even without an active consumer.
            let _ = self.native_member_fence(now, wall);
        }
        // Re-reads local mapping authority only; the backend owns all mapping IO and renewal.
        #[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
        self.port_mapping_tick(now);
        if let Some(view) = &mut self.management_view {
            let version = view.version.load(std::sync::atomic::Ordering::Acquire);
            if !view.active() || version != view.transport_version {
                let stale: Vec<_> = self
                    .tcp
                    .iter()
                    .filter(|(_, edge)| edge.carrier.has_queued_data())
                    .map(|(key, edge)| (*key, edge.peer))
                    .collect();
                if view.active() {
                    view.transport_version = version;
                }
                // A partially emitted TCP frame cannot be removed without corrupting the stream.
                for ((socket, address), peer) in stale {
                    self.withdraw_endpoint(
                        peer,
                        Endpoint {
                            socket,
                            address,
                            tcp: true,
                        },
                        now,
                    );
                }
            }
        }
        self.rotate_cookies(now)?;
        self.admission.prune(now);
        self.policy.live_neighbors = self.live(now);
        self.policy.allow_relay = self.trust.member(&self.id()).is_ok_and(|m| m.relay)
            && self.management_relay_allowed(now);
        let connections: Vec<_> = self.tcp.keys().copied().collect();
        for key in connections {
            // Node mutation is exclusive during this bounded poll; refresh the fence for each carrier.
            #[cfg(target_os = "linux")]
            self.sync_mapping_publication(now);
            #[cfg(target_os = "linux")]
            let publication = self.current_local_publication(now);
            #[cfg(not(target_os = "linux"))]
            let publication = None;
            let Some(edge) = self.tcp.get_mut(&key) else {
                continue;
            };
            let owner = edge.peer;
            let transport = &mut edge.carrier;
            let kind = if transport.local_addr().is_ok_and(|addr| addr.is_ipv6()) {
                TransportKind::Tcp6
            } else {
                TransportKind::Tcp4
            };
            let metrics = &mut self.path_metrics;
            let telemetry = &self.telemetry;
            let result =
                transport.poll_tracked_publication(now, publication, |path, bytes, complete| {
                    telemetry.tx(kind, bytes, complete);
                    if let Some(metrics) = metrics.get_mut(&path) {
                        metrics.record_tcp_write(kind, bytes, complete);
                        metrics.first_tx_ms.get_or_insert(now);
                        metrics.last_tx_ms = Some(now);
                    }
                });
            match result {
                Ok(frames) => {
                    for mut frame in frames {
                        self.stats.tcp_received_frames += 1;
                        if let Err(error) = self.datagram_at_from(
                            key.0,
                            key.1,
                            &mut frame,
                            wall,
                            now,
                            (true, Some(kind)),
                        ) {
                            self.record_drop(error);
                        }
                    }
                }
                Err(_) => {
                    self.withdraw_endpoint(
                        owner,
                        Endpoint {
                            socket: key.0,
                            address: key.1,
                            tcp: true,
                        },
                        now,
                    );
                    if !self.live(now).contains(&owner) {
                        self.mark_down(owner, wall, now);
                    }
                }
            }
        }
        let mut buffer = [0u8; 65536];
        self.expire_udp_pmtu(now);
        for socket_index in 0..if self.tcp_only { 0 } else { self.sockets.len() } {
            self.drain_udp_errors(socket_index, now, None);
            for _ in 0..128 {
                let (n, address) = match self.recv_udp_checked(socket_index, &mut buffer) {
                    Ok(v) => v,
                    Err(Error::Io(error)) if error.kind() == ErrorKind::WouldBlock => break,
                    Err(Error::Io(error))
                        if self.drain_udp_errors(socket_index, now, None)
                            || error.raw_os_error() == Some(libc::EMSGSIZE) =>
                    {
                        continue;
                    }
                    Err(error) => {
                        // Both carriers refuse one datagram the same way, so neither can end
                        // the daemon loop: an unfillable bucket is a drop, not a shutdown.
                        if datagram_refused(&error) {
                            self.record_drop(error);
                            continue;
                        }
                        return Err(error);
                    }
                };
                if let Err(error) = self.datagram_at_from(
                    socket_index,
                    address,
                    &mut buffer[..n],
                    wall,
                    now,
                    (
                        !self.trusted_sockets.contains(&socket_index),
                        Some(if address.is_ipv6() {
                            TransportKind::Udp6
                        } else {
                            TransportKind::Udp4
                        }),
                    ),
                ) {
                    self.record_drop(error);
                }
            }
        }
        self.maintain(wall, now)?;
        #[cfg(target_os = "linux")]
        if let Err(error) = self.service_tick(wall, now)
            && !matches!(error, Error::Invalid("SERVICE_COMMIT_BUSY"))
        {
            self.stats.control_errors += 1;
            self.record_drop(error);
        }
        #[cfg(target_os = "linux")]
        if let Err(error) = self.autonomy_tick(wall, now) {
            self.stats.control_errors += 1;
            self.record_drop(error);
        }
        #[cfg(target_os = "linux")]
        if let Err(error) = self.controller_tick(wall, now) {
            self.stats.control_errors += 1;
            self.record_drop(error);
        }
        // Discovery never fails the poll: a refused hint keeps every other heuristic intact.
        #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
        if let Err(error) = self.discovery_tick(wall, now) {
            self.stats.control_errors += 1;
            self.record_drop(error);
        }
        self.statistics_tick(wall, now);
        Ok(())
    }
    fn record_drop(&mut self, error: Error) {
        self.record_drop_count(error, 1);
    }
    fn record_drop_count(&mut self, error: Error, count: u64) {
        if count == 0 {
            return;
        }
        self.stats.dropped = self.stats.dropped.saturating_add(count);
        let reason = match error {
            Error::Invalid(reason) => reason,
            Error::Wire(_) => "BAD_DATA",
            Error::Control(_) => "BAD_CONTROL_PAYLOAD",
            Error::Noise(_) => "NOISE_INVALID",
            Error::Io(_) => "IO_ERROR",
        };
        self.telemetry.record_drop_count(reason, count);
        self.stats.last_drop = Some(reason);
        let total = self.stats.drop_reasons.entry(reason).or_default();
        *total = total.saturating_add(count);
    }
    #[cfg(test)]
    fn datagram(
        &mut self,
        address: SocketAddr,
        bytes: &mut [u8],
        wall: u64,
        now: u64,
        require_hop_auth: bool,
    ) -> Result<()> {
        let socket = self
            .sockets
            .iter()
            .position(|s| {
                s.local_addr()
                    .is_ok_and(|a| a.is_ipv6() == address.is_ipv6())
            })
            .ok_or(Error::Invalid("NO_SOCKET_FAMILY"))?;
        self.datagram_at(socket, address, bytes, wall, now, require_hop_auth)
    }
    #[cfg(test)]
    fn datagram_at(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &mut [u8],
        wall: u64,
        now: u64,
        require_hop_auth: bool,
    ) -> Result<()> {
        // Injection and logical-frame delivery do not prove the physical arrival transport.
        self.datagram_at_from(
            socket_index,
            address,
            bytes,
            wall,
            now,
            (require_hop_auth, None),
        )
    }

    fn datagram_at_from(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &mut [u8],
        wall: u64,
        now: u64,
        context: (bool, Option<TransportKind>),
    ) -> Result<()> {
        let (require_hop_auth, transport) = context;
        let udp_arrival = matches!(transport, Some(TransportKind::Udp4 | TransportKind::Udp6));
        self.check_native()?;
        let kind = classify(bytes);
        let control_limit = if matches!(transport, Some(TransportKind::Tcp4 | TransportKind::Tcp6))
        {
            bee_wire::envelope::STREAM_MAX
        } else {
            UDP_MAX
        };
        let arrival = Endpoint {
            address,
            socket: socket_index,
            tcp: control_limit == bee_wire::envelope::STREAM_MAX,
        };
        let local = self
            .sockets
            .get(socket_index)
            .ok_or(Error::Invalid("NO_SOCKET"))?
            .local_addr()?;
        if local.is_ipv6() != address.is_ipv6() {
            return Err(Error::Invalid("SOCKET_FAMILY_MISMATCH"));
        }
        let known = if arrival.tcp {
            self.tcp.get(&(socket_index, address)).map(|edge| edge.peer)
        } else {
            self.tuple_owner(address)
        };
        let validated = known.is_some_and(|peer| {
            self.validated_until(peer, arrival)
                .is_some_and(|until| until > now)
        });
        #[cfg(target_os = "linux")]
        let member_introduction = self.enrollment.is_some()
            && validated
            && bee_wire::envelope::SignedFrame::decode(bytes, control_limit).is_ok_and(|frame| {
                frame.network == &self.trust.network
                    && frame.recipient == &self.id()
                    && frame.header.message_type == 1
                    && matches!(
                        Payload::decode(frame.header.message_type, frame.payload),
                        Ok(Payload::Signal {
                            mode: Mode::NeighborAuth,
                            step: 1,
                            ticket: Some(_),
                            ..
                        })
                    )
            });
        #[cfg(not(target_os = "linux"))]
        let member_introduction = false;
        let cookie_admission = require_hop_auth && (!validated || member_introduction);
        if cookie_admission {
            self.stats.unverified_input_bytes = self
                .stats
                .unverified_input_bytes
                .saturating_add(bytes.len() as u64);
        }
        let limit = if kind == FrameKind::Data {
            if let Some(peer) = known {
                self.egress_budget(peer, arrival)?
            } else {
                1200
            }
        } else {
            control_limit
        };
        if bytes.len() > limit {
            return Err(Error::Invalid("DATAGRAM_TOO_LARGE"));
        }
        #[cfg(target_os = "linux")]
        let dynamic_udp4 = self.native.as_ref().is_some_and(|permit| {
            native::discovery_udp4(permit.core().discovery_peers(), local, address, transport)
        });
        #[cfg(target_os = "linux")]
        if let Some(permit) = &self.native {
            permit
                .core()
                .check_accept(bee_core::native::Protocol::Udp, local, address)?;
            if dynamic_udp4 {
                permit
                    .core()
                    .check_discovery_endpoint(bee_core::native::Protocol::Udp, address)?;
                if let Some(peer) = known {
                    permit.core().check_discovery_peer(
                        bee_core::native::Protocol::Udp,
                        peer,
                        address,
                    )?;
                }
            } else {
                permit
                    .core()
                    .check_endpoint(bee_core::native::Protocol::Udp, address)?;
            }
        } else if !bee_core::transport::is_unicast_target(address)
            || self
                .transport_policy()
                .check_endpoint(bee_core::native::Protocol::Udp, address)
                .is_err()
        {
            return Err(Error::Invalid("POLICY_ENDPOINT_DENIED"));
        }
        // A strict pending match is the only frame STUN may take. Everything else keeps its
        // existing Cookie, DATA and Control path, including unknown tuples.
        if !arrival.tcp
            && let Some(result) = self.stun_at(socket_index, address, bytes, now)
        {
            return result;
        }
        match kind {
            FrameKind::Unknown | FrameKind::Stun => {
                return Err(Error::Invalid(if known.is_none() {
                    "UNKNOWN_ENDPOINT"
                } else {
                    "BAD_TYPE"
                }));
            }
            FrameKind::Data => {
                bee_wire::hop_fields(bytes)?;
            }
            _ => {}
        }
        #[cfg(target_os = "linux")]
        if udp_arrival
            && kind == FrameKind::Control
            && let Some(result) = self.punch_datagram(arrival, bytes, wall, now)
        {
            return result;
        }
        if kind == FrameKind::Cookie {
            return self.cookie_retry(arrival, bytes, wall, now);
        }
        let mut initial = false;
        let mut solicited = false;
        let mut rebind = false;
        if cookie_admission {
            if kind == FrameKind::Data {
                // The only entry that may create a bounded candidate; the frame still drops.
                if arrival.tcp {
                    return Err(Error::Invalid("INGRESS_NOT_VALIDATED"));
                }
                return self.rebind_observe(socket_index, address, bytes, wall, now);
            }
            if kind != FrameKind::Control {
                return Err(Error::Invalid("UNKNOWN_ENDPOINT"));
            }
            let parsed = bee_wire::envelope::SignedFrame::decode(bytes, control_limit)?;
            if parsed.network != &self.trust.network || parsed.recipient != &self.id() {
                return Err(Error::Invalid("UNVERIFIED_CONTROL_DENIED"));
            }
            if parsed.header.message_type != 1 {
                // An existing pending descriptor of this exact tuple is the only ticket into a
                // rate-limited signature check; nothing else skips Cookie admission.
                if arrival.tcp {
                    return Err(Error::Invalid("COOKIE_REQUIRED"));
                }
                self.rebind_pending_for(
                    parsed.header.message_type,
                    parsed.payload,
                    socket_index,
                    address,
                    now,
                )?;
                rebind = true;
            } else {
                let payload = Payload::decode(1, parsed.payload)?;
                let expected_response = match &payload {
                    Payload::Signal {
                        id, mode, step: 2, ..
                    } => {
                        let waiting = self.handshakes.get(id).filter(|h| {
                            h.initiator
                                && h.mode == *mode
                                && h.tcp == arrival.tcp
                                && h.cookie_retries > 0
                                && h.expected_epoch.is_none()
                                && h.expires > now
                                && known == Some(h.peer)
                        });
                        waiting.is_some_and(|h| match &h.state {
                            // The original SIGNAL1 delivery record may be gone while the reply to
                            // SIGNAL2 is blocked. Retry only the request processed on this tuple.
                            Some(HandshakeProgress::Reply(reply)) => {
                                reply.request == parsed.header.message_id
                                    && h.socket == socket_index && h.address == Some(address)
                            }
                            Some(HandshakeProgress::Noise(_)) => self.pending.values().any(|p| {
                                if p.packet.address != address || p.packet.socket != socket_index || p.packet.tcp != arrival.tcp { return false; }
                                let Ok(raw) = bee_wire::envelope::SignedFrame::decode(&p.packet.bytes, bee_wire::envelope::STREAM_MAX) else { return false; };
                                matches!(Payload::decode(raw.header.message_type, raw.payload), Ok(Payload::Signal {id:pending_id,step:1,..}) if pending_id == *id)
                            }),
                            None => false,
                        })
                    }
                    _ => false,
                };
                if expected_response {
                    solicited = true;
                } else {
                    let Payload::Signal {
                        id,
                        mode,
                        step: 1,
                        cookie,
                        ref noise,
                        ..
                    } = payload
                    else {
                        return Err(Error::Invalid("COOKIE_REQUIRED"));
                    };
                    if arrival.tcp
                        && mode == Mode::NeighborAuth
                        && self
                            .tcp
                            .get(&(socket_index, address))
                            .is_some_and(|edge| !edge.allows_signal1(tcp::SignalRole::Responder))
                    {
                        return Err(Error::Invalid("TCP_SIGNAL1_ROLE"));
                    }
                    if noise.len() != 32 || noise.iter().all(|byte| *byte == 0) {
                        return Err(Error::Invalid("BAD_INITIAL_NOISE"));
                    }
                    self.rotate_cookies(now)?;
                    if cookie == [0; 16] {
                        self.admission.retry(address.ip(), now, &self.limits)?;
                        let retry = self
                            .cookies
                            .retry(self.trust.network, address, id, wall)?
                            .encode()?;
                        // One reply per received datagram, never queued/retransmitted. Summing this
                        // inequality preserves the per-source <=3x bound without spoofable credits.
                        if retry.len() > bytes.len().saturating_mul(3)
                            || !self.output.take(retry.len(), now)
                        {
                            return Err(Error::Invalid("AMPLIFICATION_RESOURCE_LIMITED"));
                        }
                        #[cfg(target_os = "linux")]
                        self.check_host_endpoint(address.ip())?;
                        if arrival.tcp {
                            let edge = self
                                .tcp
                                .get_mut(&(socket_index, address))
                                .ok_or(Error::Invalid("TCP_PEER_MISMATCH"))?;
                            edge.carrier.enqueue(&retry)?;
                            self.stats.tcp_sent_frames += 1;
                        } else {
                            if self.tcp_only {
                                return Err(Error::Invalid("UDP_BLOCKED"));
                            }
                            if self.send_udp_checked(socket_index, None, address, &retry)?
                                != retry.len()
                            {
                                return Err(Error::Invalid("PARTIAL_DATAGRAM"));
                            }
                            self.stats.udp_sent_frames += 1;
                        }
                        self.stats.unverified_response_bytes = self
                            .stats
                            .unverified_response_bytes
                            .saturating_add(retry.len() as u64);
                        self.stats.cookie_retries_sent += 1;
                        return Ok(());
                    }
                    if !self
                        .cookies
                        .verify(self.trust.network, address, id, &cookie, wall)
                    {
                        return Err(Error::Invalid("COOKIE_INVALID"));
                    }
                    self.stats.cookies_validated += 1;
                    initial = !validated;
                }
            }
        } else {
            // Rate buckets are bounded; unknown frames never allocate protocol state or elicit replies.
            if known.is_none() {
                return Err(Error::Invalid("UNKNOWN_ENDPOINT"));
            }
        }
        // Dynamic peers are committed only after signed membership/Noise processing below.
        let peer = known.unwrap_or_default();
        if !initial {
            self.trust.member(&peer)?;
        }
        match kind {
            FrameKind::Data => {
                if !validated || (arrival.tcp && !self.tcp[&(socket_index, address)].ready) {
                    return Err(Error::Invalid("INGRESS_NOT_VALIDATED"));
                }
                let (_, label) = bee_wire::hop_fields(bytes)?;
                let binding = self.paths.labels.get(label)?;
                let (path, generation, mode) = (binding.path, binding.generation, binding.mode);
                if binding.ingress != peer {
                    return Err(Error::Invalid("INGRESS_FORBIDDEN"));
                }
                self.check_data_access(path, peer, binding.action, now)?;
                self.path_policy_family(path, Some(address.is_ipv6()))?;
                let data_len = if matches!(mode, IngressMode::HopAuth { .. }) {
                    bytes
                        .len()
                        .checked_sub(16)
                        .ok_or(Error::Invalid("BAD_HOP_FRAME_LENGTH"))?
                } else {
                    bytes.len()
                };
                let target = match binding.action {
                    Action::Forward { next, mode, .. } => {
                        if let IngressMode::HopAuth { epoch } = mode
                            && !self.hop_keys.contains_key(&(next, epoch))
                        {
                            return Err(Error::Invalid("HOP_KEY_NOT_FOUND"));
                        }
                        let len = data_len
                            + if matches!(mode, IngressMode::HopAuth { .. }) {
                                bee_wire::HOP_TAG_LEN
                            } else {
                                0
                            };
                        let family = self.path_policy_family(path, None)?;
                        let endpoint = self.ready_forward_endpoint(next, now, len, family)?;
                        Some(endpoint)
                    }
                    Action::Deliver {
                        peer: source,
                        epoch,
                    } => {
                        if self.inbox.len() >= self.limits.inbox {
                            return Err(Error::Invalid("INBOX_RESOURCE_LIMITED"));
                        }
                        if !self.sessions.contains_key(&(source, epoch)) {
                            return Err(Error::Invalid("SESSION_NOT_FOUND"));
                        }
                        None
                    }
                };
                let ingress = Ingress {
                    network: self.trust.network,
                    peer,
                    require_hop_auth,
                };
                let action = self
                    .paths
                    .labels
                    .receive_ms(ingress, bytes, now, &self.policy)?;
                let via_relay = match &action {
                    Action::Forward { .. } => true,
                    Action::Deliver { peer: origin, .. } => *origin != peer,
                };
                let metrics =
                    self.path_metrics
                        .entry(path)
                        .or_insert_with(|| metrics::PathMetrics {
                            generation,
                            via_relay,
                            ..metrics::PathMetrics::default()
                        });
                let tcp = arrival.tcp;
                let kind = transport.unwrap_or_else(|| arrival.kind());
                metrics.record_receive(kind, bytes.len());
                self.telemetry
                    .rx(kind, bytes.len() + if tcp { 2 } else { 0 });
                metrics.last_rx_ms = Some(now);
                match action {
                    Action::Forward {
                        next,
                        mode: outbound,
                        ..
                    } => {
                        let target = target.expect("checked forward endpoint");
                        match outbound {
                            IngressMode::TrustedLab => self.transmit_data(
                                next,
                                target,
                                &bytes[..data_len],
                                now,
                                path,
                                outbound,
                            )?,
                            IngressMode::HopAuth { epoch } => {
                                let key = self
                                    .hop_keys
                                    .get(&(next, epoch))
                                    .ok_or(Error::Invalid("HOP_KEY_NOT_FOUND"))?;
                                let tag = key.send.tag(path, generation, &bytes[..data_len])?;
                                if bytes.len() == data_len + 16 {
                                    bytes[data_len..].copy_from_slice(&tag);
                                    self.transmit_data(next, target, bytes, now, path, outbound)?;
                                } else {
                                    let mut output = bytes[..data_len].to_vec();
                                    output.extend(tag);
                                    self.transmit_data(next, target, &output, now, path, outbound)?;
                                }
                            }
                        }
                        self.stats.forwarded += 1;
                        self.telemetry.add(telemetry::Counter::ForwardedPackets, 1);
                    }
                    Action::Deliver {
                        peer: source,
                        epoch,
                    } => {
                        let decoded = self
                            .sessions
                            .get_mut(&(source, epoch))
                            .ok_or(Error::Invalid("SESSION_NOT_FOUND"))?
                            .decrypt_e2e(&bytes[..data_len])?;
                        let packet = match decoded {
                            E2ePayload::Packet(packet) => packet,
                            E2ePayload::Fragment(fragment) => {
                                let Some(packet) =
                                    self.reassembler.insert(source, epoch, fragment, now)?
                                else {
                                    return Ok(());
                                };
                                packet
                            }
                            E2ePayload::Bench(message) => {
                                if !matches!(mode, IngressMode::HopAuth { .. }) {
                                    return Err(Error::Invalid("HOP_AUTH_REQUIRED"));
                                }
                                #[cfg(target_os = "linux")]
                                {
                                    self.bench_deliver(source, epoch, peer, kind, message, now)?;
                                    return Ok(());
                                }
                                #[cfg(not(target_os = "linux"))]
                                {
                                    let _ = message;
                                    return Err(Error::Invalid("BENCH_UNSUPPORTED"));
                                }
                            }
                        };
                        self.check_management_packet(source, false, &packet, Some(now))?;
                        self.inbox.push_back(Received {
                            socket: socket_index,
                            ingress: peer,
                            peer: source,
                            epoch,
                            packet,
                        });
                        self.stats.delivered += 1;
                    }
                }
                Ok(())
            }
            FrameKind::Control => {
                let parsed = bee_wire::envelope::SignedFrame::decode(bytes, control_limit)?;
                if parsed.network != &self.trust.network {
                    return Err(Error::Invalid("NETWORK_DENIED"));
                }
                #[cfg(target_os = "linux")]
                let mut verified_native_direct = false;
                #[cfg(not(target_os = "linux"))]
                let verified_native_direct = false;
                #[cfg(target_os = "linux")]
                if dynamic_udp4 {
                    let direct = parsed.header.message_type == 1
                        && matches!(
                            Payload::decode(parsed.header.message_type, parsed.payload)?,
                            Payload::Signal {
                                mode: Mode::NeighborAuth,
                                step: 1,
                                ..
                            }
                        );
                    if initial || solicited || direct {
                        let claimed = bee_core::identity::node_id(parsed.origin_public);
                        if known.is_some_and(|known| known != claimed) {
                            return Err(Error::Invalid("WRONG_DIRECT_ORIGIN"));
                        }
                        let permit = self.native.as_ref().expect("dynamic native permit");
                        permit.core().check_discovery_peer(
                            bee_core::native::Protocol::Udp,
                            claimed,
                            address,
                        )?;
                        let unconfigured = permit
                            .core()
                            .check_peer(bee_core::native::Protocol::Udp, claimed, address)
                            .is_err();
                        if initial && !direct && unconfigured {
                            return Err(Error::Invalid("NEIGHBOR_NOT_DIRECT"));
                        }
                        if unconfigured && (initial || direct || solicited) {
                            self.check_discovery_management(claimed, wall, now)?;
                        }
                        verified_native_direct = unconfigured
                            && validated_native_direct(
                                dynamic_udp4,
                                direct,
                                known,
                                claimed,
                                validated,
                            );
                        if unconfigured
                            && (initial || direct)
                            && !verified_native_direct
                            && self.neighbors.contains_key(&claimed)
                            && !self.discovery_placeholder(claimed)
                        {
                            return Err(Error::Invalid("REBINDING_REQUIRES_CHALLENGE"));
                        }
                    }
                }
                self.admission.signature(now)?;
                self.stats.signature_checks += 1;
                #[cfg(target_os = "linux")]
                let (envelope, member_ticket) =
                    self.decode_member_envelope(bytes, control_limit, wall)?;
                #[cfg(target_os = "linux")]
                let introduces_member = member_ticket.is_some();
                #[cfg(not(target_os = "linux"))]
                let (envelope, introduces_member) = (
                    Envelope::decode_with_limit(bytes, &self.trust, wall, control_limit)?,
                    false,
                );
                // Registering the codec must not activate service handling or transit by itself.
                #[cfg(target_os = "linux")]
                let service_enabled = self.service_plane.is_some();
                #[cfg(not(target_os = "linux"))]
                let service_enabled = false;
                if matches!(envelope.payload, Payload::Management { .. })
                    && self.management_view.is_none()
                {
                    return Err(Error::Invalid("MANAGEMENT_NOT_ENABLED"));
                }
                if matches!(envelope.payload, Payload::ServiceObject { .. }) && !service_enabled {
                    return Err(Error::Invalid("SERVICE_NOT_ENABLED"));
                }
                let peer = if initial || introduces_member {
                    if known.is_some_and(|peer| peer != envelope.origin) {
                        return Err(Error::Invalid("WRONG_DIRECT_ORIGIN"));
                    }
                    if introduces_member && envelope.recipient != self.id() {
                        return Err(Error::Invalid("NEIGHBOR_NOT_DIRECT"));
                    }
                    envelope.origin
                } else {
                    peer
                };
                #[cfg(target_os = "linux")]
                let unconfigured_native = dynamic_udp4
                    && self.native.as_ref().is_some_and(|permit| {
                        permit
                            .core()
                            .check_peer(bee_core::native::Protocol::Udp, peer, address)
                            .is_err()
                    });
                #[cfg(not(target_os = "linux"))]
                let unconfigured_native = false;
                #[cfg(target_os = "linux")]
                if initial && unconfigured_native && !introduces_member {
                    self.check_member_lease(peer, now, false)?;
                    if let Some(enrollment) = &self.enrollment {
                        enrollment.members.get(&self.id(), wall, now)?;
                        enrollment.members.get(&peer, wall, now)?;
                    }
                }
                if arrival.tcp && !self.tcp[&(socket_index, address)].ready {
                    let authenticating = match &envelope.payload {
                        Payload::Signal {
                            mode: Mode::NeighborAuth,
                            ..
                        }
                        | Payload::Ack { .. } => true,
                        Payload::SessionReady { id, .. } => self
                            .handshakes
                            .get(id)
                            .is_some_and(|h| h.mode == Mode::NeighborAuth && h.tcp),
                        _ => false,
                    };
                    if !authenticating {
                        return Err(Error::Invalid("INGRESS_NOT_VALIDATED"));
                    }
                }
                if require_hop_auth && !initial && !solicited && !rebind && !validated {
                    return Err(Error::Invalid("COOKIE_REQUIRED"));
                }
                let bootstrap = matches!(
                    envelope.payload,
                    Payload::Probe { .. } | Payload::ProbeAck { .. } | Payload::Ack { .. }
                );
                if !initial && !solicited && !bootstrap && !validated {
                    return Err(Error::Invalid("INGRESS_NOT_VALIDATED"));
                }
                let autonomy = matches!(
                    envelope.payload,
                    Payload::Autonomy { .. }
                        | Payload::ServiceObject { .. }
                        | Payload::Management { .. }
                );
                if autonomy
                    && (envelope.origin != peer
                        || envelope.recipient != self.id()
                        || !validated
                        || !self.hop_preferred.contains_key(&peer))
                {
                    return Err(Error::Invalid("AUTONOMY_REQUIRES_DIRECT_NEIGHBOR"));
                }
                if let Payload::Request(request) = &envelope.payload {
                    self.check_management_hops(&request.hops, now)?;
                    if let Some(view) = &self.management_view {
                        let source = request
                            .hops
                            .first()
                            .ok_or(Error::Invalid("MANAGEMENT_UNKNOWN_PATH"))?;
                        let target = request
                            .hops
                            .last()
                            .ok_or(Error::Invalid("MANAGEMENT_UNKNOWN_PATH"))?;
                        if view.state.acl(
                            source,
                            &bee_core::management::node_resource(target),
                            view.wall_at(Some(now)),
                        ) != bee_core::management::Access::Allow
                        {
                            return Err(Error::Invalid("MANAGEMENT_ACL_DENIED"));
                        }
                    }
                }
                if matches!(
                    envelope.payload,
                    Payload::Signal {
                        mode: Mode::NeighborAuth,
                        ..
                    }
                ) {
                    self.check_neighbor_policy(envelope.origin)?;
                    self.check_policy_family(envelope.origin, address.is_ipv6())?;
                }
                if self
                    .policy_control_family(&envelope.payload)?
                    .is_some_and(|ipv6| ipv6 != address.is_ipv6())
                {
                    return Err(Error::Invalid("POLICY_FAMILY_DENIED"));
                }
                if !self.replay.check(&envelope, bytes, wall)? {
                    let outputs = self
                        .responses
                        .get(&(envelope.origin, envelope.id))
                        .map(|c| c.output.clone())
                        .unwrap_or_default();
                    for mut packet in outputs {
                        // A retry may return through a loop with less budget: never restore cached TTL.
                        if packet.bytes[9..25] == envelope.id {
                            packet.bytes = Envelope::forward(bytes)?;
                        }
                        self.transmit(&packet, now)?;
                    }
                    return Ok(());
                }
                if let Err(error) = self.control_budget(&envelope) {
                    self.replay.forget(&envelope);
                    return Err(error);
                }
                if let Some(neighbor) = self.neighbors.get_mut(&peer)
                    && !neighbor.signatures.take(1, now)
                {
                    self.replay.forget(&envelope);
                    return Err(Error::Invalid("SIGNATURE_RESOURCE_LIMITED"));
                }
                #[cfg(target_os = "linux")]
                if let Some(permit) = &self.native
                    && let Err(error) = permit.core().charge_control(1)
                {
                    self.replay.forget(&envelope);
                    return Err(error);
                }
                self.responses.retain(|_, c| c.expires > wall);
                if !autonomy && self.responses.len() >= self.limits.responses {
                    self.replay.forget(&envelope);
                    return Err(Error::Invalid("RESPONSE_RESOURCE_LIMITED"));
                }
                #[cfg(target_os = "linux")]
                if let Some(ticket) = member_ticket {
                    let admit = (|| {
                        if unconfigured_native {
                            self.enrollment.as_ref().expect("enrolled").members.get(
                                &self.id(),
                                wall,
                                now,
                            )?;
                        }
                        self.admission.handshake(now)?;
                        let prior = self.trust.members.contains_key(&peer);
                        let changed = self.admit_member_ticket(ticket, wall, now)?;
                        self.enrollment
                            .as_ref()
                            .expect("enrolled")
                            .members
                            .get(&peer, wall, now)?;
                        Ok(changed && prior)
                    })();
                    match admit {
                        // The old tuple admitted this exact introduction. A new Authority
                        // revision retires that context, so rebuild rather than reusing it.
                        Ok(retired) => initial |= retired && validated,
                        Err(error) => {
                            self.replay.forget(&envelope);
                            return Err(error);
                        }
                    }
                }
                let dynamic = initial && !self.neighbors.contains_key(&peer);
                let previous_route = self.routes.get(&peer).copied();
                let mut reserved_tuple = false;
                // Only a locally configured tuple may be validated by Cookie+Noise: a rebind
                // candidate lives in `endpoints` with a zero deadline, so reading that table here
                // would let it skip the PathChallenge and become a verified transport. A discovered
                // placeholder owns neither table, so this chain installs its first transport
                // instead of replacing one.
                // shortcut: a validation that expired makes the tuple a rebind candidate again, so
                // such a peer must return through the PathChallenge path.
                if initial
                    && !dynamic
                    && !verified_native_direct
                    && !self.discovery_placeholder(peer)
                    && !self.neighbors[&peer].configured.contains(&address)
                {
                    #[cfg(target_os = "linux")]
                    let reintroduce = self.enrollment.is_some()
                        && matches!(
                            &envelope.payload,
                            Payload::Signal {
                                mode: Mode::NeighborAuth,
                                step: 1,
                                ticket: Some(_),
                                ..
                            }
                        );
                    #[cfg(not(target_os = "linux"))]
                    let reintroduce = false;
                    if unconfigured_native {
                        self.replay.forget(&envelope);
                        return Err(Error::Invalid("REBINDING_REQUIRES_CHALLENGE"));
                    }
                    if !reintroduce {
                        self.replay.forget(&envelope);
                        return Err(Error::Invalid("REBINDING_REQUIRES_CHALLENGE"));
                    }
                    // Cookie, Subject signature, authority and replay passed; still no new live tuple/Hop.
                    let alternative = self.neighbors[&peer]
                        .validated
                        .iter()
                        .any(|((_, a), until)| *until > now && a.is_ipv6() != address.is_ipv6())
                        && !self.neighbors[&peer]
                            .configured
                            .iter()
                            .any(|a| a.is_ipv6() == address.is_ipv6())
                        && self.neighbors[&peer].configured.len() < 2;
                    if alternative {
                        let n = self.neighbors.get_mut(&peer).expect("known peer");
                        n.configured.insert(address);
                        n.endpoints.insert(address, 0);
                    } else {
                        self.mark_down(peer, wall, now);
                        let n = self.neighbors.get_mut(&peer).expect("known peer");
                        n.configured = BTreeSet::from([address]);
                        n.endpoints = BTreeMap::from([(address, 0)]);
                    }
                }
                if dynamic {
                    if self.neighbors.len() >= self.limits.neighbors || self.routes.len() >= 4096 {
                        self.replay.forget(&envelope);
                        return Err(Error::Invalid("NEIGHBOR_RESOURCE_LIMITED"));
                    }
                    if !unconfigured_native && let Err(error) = self.add_peer(peer, vec![address]) {
                        self.replay.forget(&envelope);
                        return Err(error);
                    }
                    if let Some(next) = previous_route {
                        self.routes.insert(peer, next);
                    } else {
                        // A Cookie-authenticated transport reservation is not a ready Neighbor.
                        self.routes.remove(&peer);
                    }
                    if !unconfigured_native {
                        self.neighbors.get_mut(&peer).expect("inserted").dynamic = true;
                    }
                }
                if initial && unconfigured_native {
                    if peer == self.id()
                        || self
                            .sockets
                            .iter()
                            .any(|socket| socket.local_addr().is_ok_and(|local| local == address))
                    {
                        self.replay.forget(&envelope);
                        return Err(Error::Invalid("DISCOVERED_NEIGHBOR_BAD_ADDRESS"));
                    }
                    match self.reserve_discovery_tuple(peer, address) {
                        Ok((_, known)) => reserved_tuple = !known,
                        Err(error) => {
                            self.replay.forget(&envelope);
                            return Err(error);
                        }
                    }
                }
                let mut outputs = Vec::new();
                // Other ACKs track transport receipt, not business success. For local Noise
                // completion a failed reply must leave the peer free to retry this message.
                let completion = envelope.recipient == self.id()
                    && matches!(envelope.payload, Payload::Signal { step: 2 | 3, .. });
                if !initial
                    && !completion
                    && envelope.payload.needs_ack()
                    && !matches!(envelope.payload, Payload::Probe { .. })
                {
                    let ack = self.sign_packet(
                        peer,
                        peer,
                        &Payload::Ack {
                            id: envelope.id,
                            stage: 0,
                        },
                        wall,
                        now,
                        Some(arrival),
                    );
                    let result = ack.and_then(|ack| {
                        self.transmit(&ack, now)?;
                        Ok(ack)
                    });
                    match result {
                        Ok(ack) => outputs.push(ack),
                        Err(error) => {
                            self.replay.forget(&envelope);
                            return Err(error);
                        }
                    }
                }
                let result = self.control_admitted_at(
                    &envelope,
                    peer,
                    ControlArrival {
                        endpoint: arrival,
                        udp_arrival,
                        noise_precharged: introduces_member,
                    },
                    bytes,
                    wall,
                    now,
                );
                match result {
                    Ok(packets) => outputs.extend(packets),
                    Err(error) => {
                        self.stats.control_errors += 1;
                        self.replay.forget(&envelope);
                        if initial && let Payload::Signal { id, .. } = envelope.payload {
                            self.handshakes.remove(&id);
                            self.pending.retain(|_, p| {
                                let Ok(raw) = bee_wire::envelope::SignedFrame::decode(&p.packet.bytes, bee_wire::envelope::STREAM_MAX) else { return true; };
                                !matches!(Payload::decode(raw.header.message_type, raw.payload), Ok(Payload::Signal {id:pending_id,..}) if pending_id == id)
                            });
                        }
                        if reserved_tuple
                            && !dynamic
                            && let Some(neighbor) = self.neighbors.get_mut(&peer)
                        {
                            neighbor.endpoints.remove(&address);
                        }
                        if dynamic {
                            self.neighbors.remove(&peer);
                            if previous_route.is_none() {
                                self.routes.remove(&peer);
                            }
                        }
                        return Err(error);
                    }
                }
                let mut deferred_ack = None;
                let mut response_error = None;
                if initial || solicited {
                    self.refresh_validated_transport(peer, arrival, now)?;
                    self.policy.live_neighbors.insert(peer);
                }
                if initial || completion {
                    match self.sign_packet(
                        peer,
                        peer,
                        &Payload::Ack {
                            id: envelope.id,
                            stage: 0,
                        },
                        wall,
                        now,
                        Some(arrival),
                    ) {
                        Ok(ack) => {
                            outputs.push(ack.clone());
                            deferred_ack = Some(ack);
                        }
                        Err(error) => response_error = Some(error),
                    }
                }
                if outputs.len() > MAX_OUTPUTS {
                    self.replay.forget(&envelope);
                    return Err(Error::Invalid("RESPONSE_RESOURCE_LIMITED"));
                }
                if !autonomy {
                    self.responses.insert(
                        (envelope.origin, envelope.id),
                        Cached {
                            expires: envelope.expires,
                            output: outputs,
                        },
                    );
                }
                // The Noise reply succeeded: cache its exact bytes before a fallible ACK send.
                if let Some(error) = response_error {
                    return Err(error);
                }
                if let Some(ack) = deferred_ack {
                    self.transmit(&ack, now)?;
                }
                Ok(())
            }
            _ => Err(Error::Invalid("UNSUPPORTED_DATAGRAM")),
        }
    }
    #[cfg(test)]
    fn control(
        &mut self,
        e: &Envelope,
        ingress: NodeId,
        address: SocketAddr,
        raw: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<Vec<Datagram>> {
        let endpoint = self.udp_endpoint(ingress, address)?;
        self.control_at(e, ingress, (endpoint, false), raw, wall, now)
    }
    #[cfg(test)]
    fn control_at(
        &mut self,
        e: &Envelope,
        ingress: NodeId,
        (endpoint, udp_arrival): (Endpoint, bool),
        raw: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<Vec<Datagram>> {
        self.control_admitted_at(
            e,
            ingress,
            ControlArrival {
                endpoint,
                udp_arrival,
                noise_precharged: false,
            },
            raw,
            wall,
            now,
        )
    }
    fn control_admitted_at(
        &mut self,
        e: &Envelope,
        ingress: NodeId,
        arrival: ControlArrival,
        raw: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<Vec<Datagram>> {
        let ControlArrival {
            endpoint,
            udp_arrival,
            noise_precharged,
        } = arrival;
        let address = endpoint.address;
        match &e.payload {
            #[cfg(target_os = "linux")]
            Payload::Punch { .. } => {
                if !self.live(now).contains(&ingress) || !self.hop_preferred.contains_key(&ingress)
                {
                    return Err(Error::Invalid("PUNCH_REQUIRES_AUTHENTICATED_INGRESS"));
                }
                let result = self.receive_punch(e, ingress, address, raw, wall, now);
                if e.recipient != self.id()
                    && let Err(error) = &result
                {
                    self.record_relay_punch_error(e.id, now, error);
                }
                result
            }
            #[cfg(target_os = "linux")]
            Payload::Management { message } => {
                if e.origin != ingress
                    || e.recipient != self.id()
                    || !self
                        .validated_until(ingress, endpoint)
                        .is_some_and(|until| until > now)
                    || !self.hop_preferred.contains_key(&ingress)
                {
                    return Err(Error::Invalid("MANAGEMENT_REQUIRES_DIRECT_NEIGHBOR"));
                }
                self.receive_management(ingress, message, wall, now)?;
                Ok(Vec::new())
            }
            #[cfg(target_os = "linux")]
            Payload::Autonomy { record } => {
                if e.origin != ingress
                    || e.recipient != self.id()
                    || !self
                        .validated_until(ingress, endpoint)
                        .is_some_and(|until| until > now)
                    || !self.hop_preferred.contains_key(&ingress)
                {
                    return Err(Error::Invalid("AUTONOMY_REQUIRES_DIRECT_NEIGHBOR"));
                }
                self.receive_autonomy_message(ingress, record, wall, now, Some(e.id))?;
                Ok(Vec::new())
            }
            #[cfg(target_os = "linux")]
            Payload::ServiceObject {
                record,
                historical_ticket,
            } => {
                if e.origin != ingress
                    || e.recipient != self.id()
                    || !self
                        .validated_until(ingress, endpoint)
                        .is_some_and(|until| until > now)
                    || !self.hop_preferred.contains_key(&ingress)
                {
                    return Err(Error::Invalid("SERVICE_REQUIRES_DIRECT_NEIGHBOR"));
                }
                self.receive_service_record(
                    ingress,
                    record,
                    historical_ticket.as_deref(),
                    wall,
                    now,
                )?;
                Ok(Vec::new())
            }
            Payload::Ack { id, .. } => {
                if e.recipient != self.id() || e.origin != ingress {
                    return Err(Error::Invalid("BAD_ACK"));
                }
                if self.pending.get(id).is_some_and(|p| {
                    p.packet.next == ingress
                        && !p.probe
                        && p.packet.tcp == endpoint.tcp
                        && p.packet.socket == endpoint.socket
                        && p.packet.address == address
                }) {
                    self.pending.remove(id);
                }
                Ok(Vec::new())
            }
            Payload::Probe {
                id,
                path,
                challenge,
                candidate,
            } => {
                if e.recipient != self.id() || e.origin != ingress {
                    return Err(Error::Invalid("BAD_PROBE"));
                }
                // The nil-Path/zero-candidate PROBE keeps its original lab meaning. A rebinding
                // challenge must instead name an installed directed path this node sends on.
                if *path != [0; 16] || *candidate != 0 {
                    if *path == [0; 16] || *candidate == 0 {
                        return Err(Error::Invalid("BAD_PROBE"));
                    }
                    // Direct authenticated Neighbor that this node sends to on that directed path;
                    // the observed fields come from the real source, never from the payload.
                    if !self.neighbors.contains_key(&ingress)
                        || !self.paths.sends_to(*path, ingress)
                    {
                        return Err(Error::Invalid("PROBE_NOT_AUTHORIZED"));
                    }
                }
                let (family, port, ip) = address_fields(address);
                let ack = Payload::ProbeAck {
                    id: *id,
                    path: *path,
                    challenge: *challenge,
                    candidate: *candidate,
                    family,
                    port,
                    ip,
                };
                let packet = self.sign_packet(ingress, ingress, &ack, wall, now, Some(endpoint))?;
                self.transmit(&packet, now)?;
                Ok(vec![packet])
            }
            Payload::ProbeAck {
                id,
                path,
                challenge,
                candidate,
                family,
                port,
                ip,
            } => {
                if e.recipient != self.id() || e.origin != ingress {
                    return Err(Error::Invalid("BAD_PROBE_ACK"));
                }
                if *candidate != 0 || *path != [0; 16] {
                    if endpoint.tcp {
                        return Err(Error::Invalid("UNSOLICITED_PROBE_ACK"));
                    }
                    // Only the pending descriptor of this exact received tuple may authorize it.
                    let local = self
                        .sockets
                        .get(endpoint.socket)
                        .ok_or(Error::Invalid("NO_SOCKET"))?
                        .local_addr()?;
                    let pending = self.rebindings.by_tuple_at(
                        self.trust.network,
                        ingress,
                        endpoint.socket as u32,
                        local,
                        address,
                        now,
                    );
                    let Some(pending) = pending else {
                        self.stats.rebind_rejected += 1;
                        return Err(Error::Invalid("UNSOLICITED_PROBE_ACK"));
                    };
                    let expected = pending.challenge;
                    if expected.id != *id
                        || expected.path != *path
                        || expected.candidate_id != *candidate
                        || expected.token != *challenge
                    {
                        self.stats.rebind_rejected += 1;
                        return Err(Error::Invalid("BAD_REBIND_ACK"));
                    }
                    self.rebind_confirm(pending, now)?;
                    return Ok(Vec::new());
                }
                // A nil-path/zero-candidate ACK on a tuple that also has a live challenge is a
                // mismatch, not the lab PROBE: count it and keep the descriptor untouched.
                if !endpoint.tcp {
                    self.rebind_ack_mismatch(ingress, endpoint, &e.payload, now);
                }
                let c = self
                    .challenges
                    .get(id)
                    .ok_or(Error::Invalid("UNSOLICITED_PROBE_ACK"))?;
                if e.recipient != self.id()
                    || e.origin != ingress
                    || c.peer != ingress
                    || c.address != address
                    || c.socket != endpoint.socket
                    || c.tcp != endpoint.tcp
                    || c.value != *challenge
                    || c.path != *path
                    || c.candidate != *candidate
                    || c.expires <= now
                {
                    return Err(Error::Invalid("BAD_PROBE_ACK"));
                }
                let message_id = c.message_id;
                self.pending.remove(&message_id);
                self.challenges.remove(id);
                self.refresh_validated_transport(ingress, endpoint, now)?;
                if udp_arrival && let Ok(external) = socket_address(*family, *port, *ip) {
                    self.observe_bootstrap_address(ingress, endpoint, external, now);
                }
                self.policy.live_neighbors.insert(ingress);
                Ok(Vec::new())
            }
            Payload::Candidate { entries, .. } => {
                if e.recipient != self.id() || e.origin != ingress {
                    return Err(Error::Invalid("BAD_CANDIDATE"));
                }
                let mut staged = Vec::with_capacity(entries.len());
                for entry in entries {
                    let candidate = socket_address(entry.family, entry.port, entry.ip)?;
                    if entry.transport != 1
                        || !self.neighbors[&ingress].endpoints.contains_key(&candidate)
                    {
                        return Err(Error::Invalid("BAD_CANDIDATE"));
                    }
                    staged.push(((ingress, entry.id), (candidate, e.expires)));
                }
                let added = staged
                    .iter()
                    .filter(|(key, _)| !self.candidates.contains_key(key))
                    .count();
                if self.candidates.len() + added > 128 {
                    return Err(Error::Invalid("CANDIDATE_RESOURCE_LIMITED"));
                }
                self.candidates.extend(staged);
                Ok(Vec::new())
            }
            Payload::Signal { .. } | Payload::SessionReady { .. } => {
                let neighbor_mode = matches!(
                    &e.payload,
                    Payload::Signal {
                        mode: Mode::NeighborAuth,
                        ..
                    }
                ) || matches!(&e.payload,Payload::SessionReady {id,..} if self.handshakes.get(id).is_some_and(|h| h.mode == Mode::NeighborAuth));
                if neighbor_mode && (e.origin != ingress || e.recipient != self.id()) {
                    return Err(Error::Invalid("NEIGHBOR_NOT_DIRECT"));
                }
                if e.recipient != self.id() {
                    if !self.trust.member(&self.id())?.relay {
                        return Err(Error::Invalid("RELAY_DENIED"));
                    }
                    let next = self.route_next(e.recipient)?;
                    if next == ingress {
                        return Err(Error::Invalid("CONTROL_LOOP"));
                    }
                    return self.effects(vec![Effect::Forward { next }], Some(raw), wall, now);
                }
                // Read Bench support from the bytes that just verified this signature, before the
                // handler freezes it into the Session. A legacy sender reports false.
                let peer_bench =
                    matches!(&e.payload, Payload::SessionReady { .. }) && e.bench_supported(raw)?;
                self.signal_at(
                    e,
                    wall,
                    now,
                    (Some(endpoint), udp_arrival),
                    peer_bench,
                    noise_precharged,
                )
            }
            p if p.path().is_some() => {
                if let Payload::Request(request) = p {
                    self.check_path_budget(request, now)?;
                    self.hops_policy_family(&request.hops, Some(address.is_ipv6()))?;
                }
                if !matches!(p, Payload::Release { .. } | Payload::Abort { .. })
                    && let Some(hops) = p.path().and_then(|(path, _)| self.paths.hops(path))
                {
                    self.check_path_policy_hops(hops)?;
                    self.hops_policy_family(hops, Some(address.is_ipv6()))?;
                }
                // The source-side READY is the one transition that makes a path usable.
                let established = match p {
                    Payload::Ready { path, .. }
                        if self.paths.phase(*path) == Some(bee_path::Phase::Pending) =>
                    {
                        Some(*path)
                    }
                    _ => None,
                };
                let neighbors = self.links(now);
                let epochs = self.epochs();
                let access = Access {
                    trust: &self.trust,
                    neighbors: &neighbors,
                    epochs: &epochs,
                };
                let effects = self.paths.handle(e, ingress, now / 1000, &access)?;
                if established.is_some_and(|path| {
                    self.paths.route(path, now / 1000).is_ok()
                        && self.paths.hops(path).is_some_and(|hops| hops.len() == 2)
                }) {
                    self.telemetry
                        .add(crate::telemetry::Counter::DirectSuccess, 1);
                }
                #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
                if let Some(path) = established
                    && let Ok(route) = self.paths.route(path, now / 1000)
                    && route.next == ingress
                    && self
                        .trust
                        .member(&self.id())
                        .is_ok_and(|member| member.data)
                    && self
                        .trust
                        .member(&route.peer)
                        .is_ok_and(|member| member.data)
                    && self
                        .trust
                        .member(&route.next)
                        .is_ok_and(|member| route.next == route.peer || member.relay)
                    && self.sessions.contains_key(&(route.peer, route.epoch))
                    && let IngressMode::HopAuth { epoch } = route.mode
                    && self.discovery_path_proven(
                        ingress,
                        (endpoint.socket, endpoint.address),
                        epoch,
                        udp_arrival,
                        now,
                    )
                {
                    self.telemetry
                        .add(crate::telemetry::Counter::CandidateToPathSuccess, 1);
                }
                self.effects(effects, Some(raw), wall, now)
            }
            Payload::Error { .. } => Ok(Vec::new()),
            _ => Err(Error::Invalid("UNSUPPORTED_CONTROL")),
        }
    }
    #[cfg(test)]
    fn signal(&mut self, e: &Envelope, wall: u64, now: u64) -> Result<Vec<Datagram>> {
        // A direct call carries no received bytes, so no peer Bench capability exists.
        self.signal_at(e, wall, now, (None, false), false, false)
    }
    /// `peer_bench` is the Bench capability the caller read out of the same
    /// SESSION_READY bytes whose signature was verified; every other payload passes `false`.
    fn signal_at(
        &mut self,
        e: &Envelope,
        wall: u64,
        now: u64,
        arrival: (Option<Endpoint>, bool),
        peer_bench: bool,
        noise_precharged: bool,
    ) -> Result<Vec<Datagram>> {
        let (address, udp_arrival) = arrival;
        #[cfg(not(all(target_os = "linux", feature = "connectivity-dht")))]
        let _ = udp_arrival;
        match &e.payload {
            Payload::Signal {
                mode,
                id,
                step,
                noise,
                cookie,
                ticket,
                ..
            } => {
                if (*mode == Mode::EndToEnd && self.sessions.len() >= self.limits.sessions)
                    || (*mode == Mode::NeighborAuth && self.hop_keys.len() >= self.limits.sessions)
                {
                    return Err(Error::Invalid("SESSION_RESOURCE_LIMITED"));
                }
                #[cfg(target_os = "linux")]
                if self.enrollment.is_some() && *mode == Mode::EndToEnd {
                    // Asymmetric Gossip may expose an origin before its return route converges.
                    // Never consume Noise state when no authenticated response can leave yet.
                    let next = self
                        .routes
                        .get(&e.origin)
                        .copied()
                        .or_else(|| {
                            address
                                .filter(|a| {
                                    self.neighbors
                                        .get(&e.origin)
                                        .is_some_and(|n| n.endpoints.contains_key(&a.address))
                                })
                                .map(|_| e.origin)
                        })
                        .ok_or(Error::Invalid("NO_CONTROL_ROUTE"))?;
                    self.check_member_lease(next, now, false)?;
                    self.endpoint(next, now, None)?;
                }
                let response = match step {
                    1 => {
                        if noise.len() != 32 || noise.iter().all(|byte| *byte == 0) {
                            return Err(Error::Invalid("BAD_INITIAL_NOISE"));
                        }
                        #[cfg(target_os = "linux")]
                        if self.enrollment.is_some() && *mode == Mode::EndToEnd {
                            let initial: BTreeSet<_> = self
                                .handshakes
                                .iter()
                                .filter(|(_, h)| {
                                    h.peer == e.origin
                                        && h.mode == Mode::EndToEnd
                                        && h.initiator
                                        && h.expected_epoch.is_none()
                                })
                                .map(|(id, _)| *id)
                                .collect();
                            // Crossed initial E2E handshakes otherwise publish different preferred epochs.
                            if !initial.is_empty() && self.id() < e.origin {
                                return Err(Error::Invalid("E2E_HANDSHAKE_BUSY"));
                            }
                            self.discard_initial_handshakes(&initial);
                            if self
                                .handshakes
                                .values()
                                .any(|h| h.peer == e.origin && h.mode == Mode::EndToEnd)
                            {
                                return Err(Error::Invalid("E2E_HANDSHAKE_BUSY"));
                            }
                        }
                        #[cfg(target_os = "linux")]
                        if self.enrollment.is_some()
                            && *mode == Mode::NeighborAuth
                            && ticket.is_some()
                            && (*cookie != [0; 16]
                                || address.is_some_and(|a| {
                                    self.neighbors.get(&e.origin).is_some_and(|n| {
                                        n.validated
                                            .get(&(a.socket, a.address))
                                            .is_some_and(|until| *until > now)
                                    })
                                }))
                        {
                            let had_live_tuple = self.live(now).contains(&e.origin);
                            let collisions = self
                                .handshakes
                                .iter()
                                .filter(|(_, h)| {
                                    h.peer == e.origin
                                        && h.mode == Mode::NeighborAuth
                                        && h.tcp == address.is_some_and(|a| a.tcp)
                                        && h.initiator
                                        && h.expected_epoch.is_none()
                                        && ((h.cookie_retries == 0 && !had_live_tuple)
                                            || e.origin < self.id())
                                })
                                .map(|(id, _)| *id)
                                .collect();
                            self.discard_initial_handshakes(&collisions);
                        }
                        // Crossed first contact on a discovered placeholder: both sides started
                        // the same NeighborAuth, so only one may keep its initiation or the two
                        // halves would install different Hop epochs. The lower id initiates, the
                        // other side drops its own attempt and answers this one.
                        if *mode == Mode::NeighborAuth && self.discovery_placeholder(e.origin) {
                            let crossed: BTreeSet<_> = self
                                .handshakes
                                .iter()
                                .filter(|(_, h)| {
                                    h.peer == e.origin
                                        && h.mode == Mode::NeighborAuth
                                        && h.tcp == address.is_some_and(|a| a.tcp)
                                        && h.initiator
                                        && h.expected_epoch.is_none()
                                })
                                .map(|(id, _)| *id)
                                .collect();
                            if !crossed.is_empty() && self.id() < e.origin {
                                return Err(Error::Invalid("HOP_HANDSHAKE_BUSY"));
                            }
                            self.discard_initial_handshakes(&crossed);
                        }
                        if *mode == Mode::NeighborAuth
                            && self.handshakes.values().any(|h| {
                                h.mode == *mode
                                    && h.peer == e.origin
                                    && h.tcp == address.is_some_and(|a| a.tcp)
                            })
                        {
                            return Err(Error::Invalid("HOP_HANDSHAKE_BUSY"));
                        }
                        if self
                            .handshakes
                            .values()
                            .filter(|h| h.peer == e.origin)
                            .count()
                            >= self.limits.handshakes_per_peer
                        {
                            return Err(Error::Invalid("PEER_HANDSHAKE_RESOURCE_LIMITED"));
                        }
                        if self.handshakes.len() >= self.limits.handshakes
                            || self.handshakes.contains_key(id)
                        {
                            return Err(Error::Invalid("HANDSHAKE_RESOURCE_OR_ID_COLLISION"));
                        }
                        let constructor = match mode {
                            Mode::EndToEnd => Handshake::new,
                            Mode::NeighborAuth => Handshake::new_neighbor,
                        };
                        // Ticket-bearing member introductions already took this quota before
                        // persisting their Authority revision in the datagram admission path.
                        if !noise_precharged {
                            self.admission.handshake(now)?;
                        }
                        self.stats.noise_started += 1;
                        let mut state =
                            constructor(&self.identity, &self.trust, e.origin, false, *id, wall)?;
                        state.read(noise, &self.trust, wall)?;
                        let noise = state.write()?;
                        self.handshakes.insert(
                            *id,
                            HalfOpen {
                                mode: *mode,
                                neighbor: None,
                                peer: e.origin,
                                state: Some(HandshakeProgress::Noise(Box::new(state))),
                                expected_epoch: None,
                                initiator: false,
                                tcp: address.is_some_and(|target| target.tcp),
                                socket: address.map_or(0, |target| target.socket),
                                address: address.map(|target| target.address),
                                cookie_retries: 0,
                                expires: now + HALF_OPEN_TTL_MS,
                            },
                        );
                        Payload::Signal {
                            ticket: None,
                            mode: *mode,
                            id: *id,
                            step: 2,
                            cookie: [0; 16],
                            noise,
                        }
                    }
                    2 | 3 => {
                        let h = self
                            .handshakes
                            .get(id)
                            .ok_or(Error::Invalid("UNKNOWN_HANDSHAKE"))?;
                        if h.peer != e.origin
                            || h.initiator != (*step == 2)
                            || h.mode != *mode
                            || (h.mode == Mode::NeighborAuth
                                && address.is_some_and(|a| {
                                    a.socket != h.socket
                                        || a.tcp != h.tcp
                                        || h.address.is_some_and(|remote| a.address != remote)
                                }))
                            || h.expires <= now
                        {
                            return Err(Error::Invalid("BAD_HANDSHAKE_ROLE_OR_MODE"));
                        }
                        match &h.state {
                            Some(HandshakeProgress::Reply(reply))
                                if reply.request == e.id && reply.request_noise == *noise =>
                            {
                                reply.payload.clone()
                            }
                            Some(HandshakeProgress::Noise(_)) => {
                                let mut h = self.handshakes.remove(id).expect("checked handshake");
                                let Some(HandshakeProgress::Noise(mut state)) = h.state.take()
                                else {
                                    unreachable!("checked Noise state");
                                };
                                state.read(noise, &self.trust, wall)?;
                                let outgoing = if *step == 2 {
                                    Some(state.write()?)
                                } else {
                                    None
                                };
                                let (keys, epoch, hash) = match mode {
                                    Mode::EndToEnd => {
                                        let session = state.finish(now / 1000)?;
                                        let (epoch, hash) = (session.epoch, session.hash);
                                        (NoiseKeys::EndToEnd(Box::new(session)), epoch, hash)
                                    }
                                    Mode::NeighborAuth => {
                                        let session = state.finish_neighbor()?;
                                        self.check_neighbor_policy(e.origin)?;
                                        if let Some(endpoint) = address {
                                            self.check_policy_family(
                                                e.origin,
                                                endpoint.address.is_ipv6(),
                                            )?;
                                        }
                                        let (epoch, hash) = (session.send.epoch(), session.hash);
                                        (NoiseKeys::Neighbor(session), epoch, hash)
                                    }
                                };
                                let payload = match outgoing {
                                    Some(noise) => Payload::Signal {
                                        ticket: None,
                                        mode: *mode,
                                        id: *id,
                                        step: 3,
                                        cookie: [0; 16],
                                        noise,
                                    },
                                    None => Payload::SessionReady {
                                        id: *id,
                                        epoch,
                                        hash,
                                        data_version: 1,
                                        control_version: 1,
                                        fragmentation: *mode == Mode::EndToEnd
                                            && self.fragmentation_enabled,
                                    },
                                };
                                // Noise has been consumed, but selection, signing and transmit
                                // can still fail. Preserve the reply and its keys until sent.
                                h.state = Some(HandshakeProgress::Reply(Box::new(NoiseReply {
                                    request: e.id,
                                    request_noise: noise.clone(),
                                    payload: payload.clone(),
                                    keys,
                                })));
                                self.handshakes.insert(*id, h);
                                payload
                            }
                            _ => return Err(Error::Invalid("HANDSHAKE_ALREADY_FINISHED")),
                        }
                    }
                    _ => return Err(Error::Invalid("BAD_SIGNAL_STEP")),
                };
                let next = if *mode == Mode::NeighborAuth {
                    e.origin
                } else {
                    self.routes
                        .get(&e.origin)
                        .copied()
                        .or_else(|| {
                            address
                                .filter(|address| {
                                    self.neighbors
                                        .get(&e.origin)
                                        .is_some_and(|n| n.endpoints.contains_key(&address.address))
                                })
                                .map(|_| e.origin)
                        })
                        .ok_or(Error::Invalid("NO_CONTROL_ROUTE"))?
                };
                let reply_address = address.filter(|a| {
                    self.neighbors
                        .get(&next)
                        .is_some_and(|n| n.endpoints.contains_key(&a.address))
                });
                let announce = matches!(&response, Payload::SessionReady { .. })
                    && *mode == Mode::EndToEnd
                    && self.bench_announce();
                let packet = if announce {
                    self.sign_packet_with(next, e.origin, &response, (wall, now), None, true)?
                } else if *step == 1 || *mode == Mode::NeighborAuth {
                    self.sign_packet(next, e.origin, &response, wall, now, reply_address)?
                } else {
                    self.sign_packet(next, e.origin, &response, wall, now, None)?
                };
                if *step == 1 {
                    self.transmit(&packet, now)?;
                } else {
                    if let Err(error) = self.transmit(&packet, now) {
                        // Only a successful send arms delivery retransmits. A retry of the
                        // inbound step can sign again, even if the return route has changed.
                        let message: PathId =
                            packet.bytes[9..25].try_into().expect("signed header");
                        self.pending.remove(&message);
                        return Err(error);
                    }
                    let h = self.handshakes.get_mut(id).expect("staged Noise reply");
                    let Some(HandshakeProgress::Reply(reply)) = h.state.take() else {
                        unreachable!("checked Noise reply");
                    };
                    h.expected_epoch = Some(match reply.keys {
                        NoiseKeys::EndToEnd(session) => {
                            let epoch = session.epoch;
                            self.sessions.insert((e.origin, epoch), *session);
                            epoch
                        }
                        NoiseKeys::Neighbor(session) => {
                            let epoch = session.send.epoch();
                            h.neighbor = Some(session);
                            epoch
                        }
                    });
                }
                Ok(vec![packet])
            }
            Payload::SessionReady {
                id,
                epoch,
                hash,
                data_version,
                control_version,
                fragmentation,
            } => {
                let h = self
                    .handshakes
                    .get(id)
                    .ok_or(Error::Invalid("UNSOLICITED_SESSION_READY"))?;
                let expected_hash = match h.mode {
                    Mode::EndToEnd => self
                        .sessions
                        .get(&(e.origin, *epoch))
                        .map(|session| session.hash),
                    Mode::NeighborAuth => h.neighbor.as_ref().map(|session| session.hash),
                };
                if h.peer != e.origin
                    || h.expected_epoch != Some(*epoch)
                    || h.expires <= now
                    || (h.mode == Mode::NeighborAuth
                        && address.is_some_and(|a| {
                            a.socket != h.socket
                                || a.tcp != h.tcp
                                || h.address.is_some_and(|remote| a.address != remote)
                        }))
                    || *data_version != 1
                    || *control_version != 1
                    || (h.mode == Mode::NeighborAuth && *fragmentation)
                    || expected_hash != Some(*hash)
                {
                    return Err(Error::Invalid("BAD_SESSION_READY"));
                }
                let mode = h.mode;
                if mode == Mode::NeighborAuth {
                    self.check_neighbor_policy(e.origin)?;
                    if let Some(endpoint) = address {
                        self.check_policy_family(e.origin, endpoint.address.is_ipv6())?;
                    }
                }
                let publish_route = self.neighbors.get(&e.origin).is_some_and(|n| n.dynamic)
                    && !self.routes.contains_key(&e.origin);
                if publish_route && self.routes.len() >= 4096 {
                    return Err(Error::Invalid("ROUTE_RESOURCE_LIMITED"));
                }
                if mode == Mode::NeighborAuth && self.hop_keys.contains_key(&(e.origin, *epoch)) {
                    return Err(Error::Invalid("HOP_EPOCH_REUSE"));
                }
                if mode == Mode::NeighborAuth && self.hop_keys.len() >= self.limits.sessions {
                    return Err(Error::Invalid("HOP_KEY_RESOURCE_LIMITED"));
                }
                let negotiated =
                    mode == Mode::EndToEnd && self.fragmentation_enabled && *fragmentation;
                // Bench is frozen by the same signed READY: this build must announce it, the peer
                // must announce it, and only an E2E Session can carry it. A legacy peer announces
                // nothing, so the unchanged Session keeps refusing Bench with BENCH_UNSUPPORTED.
                let negotiated_bench =
                    mode == Mode::EndToEnd && peer_bench && self.bench_announce();
                if mode == Mode::EndToEnd {
                    let session = self
                        .sessions
                        .get_mut(&(e.origin, *epoch))
                        .ok_or(Error::Invalid("SESSION_NOT_FOUND"))?;
                    session.negotiate_fragmentation(negotiated)?;
                    session.negotiate_bench(negotiated_bench)?;
                }
                let mut confirmation = e.payload.clone();
                if let Payload::SessionReady { fragmentation, .. } = &mut confirmation {
                    *fragmentation = negotiated;
                }
                let packets = if h.initiator {
                    let next = if mode == Mode::NeighborAuth {
                        e.origin
                    } else {
                        self.route_next(e.origin)?
                    };
                    let packet = if mode == Mode::NeighborAuth {
                        let packet =
                            self.sign_packet(next, e.origin, &confirmation, wall, now, address)?;
                        self.transmit(&packet, now)?;
                        packet
                    } else {
                        // The confirming READY carries the same capability TLV, so the other
                        // side freezes the identical value from its own verified bytes.
                        self.send_new_with(
                            next,
                            e.origin,
                            &confirmation,
                            wall,
                            now,
                            self.bench_announce(),
                        )?
                    };
                    vec![packet]
                } else {
                    Vec::new()
                };
                let h = self.handshakes.remove(id).expect("checked handshake");
                #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
                let address_arrival = address;
                if publish_route {
                    self.routes.insert(e.origin, e.origin);
                }
                match mode {
                    Mode::EndToEnd => {
                        self.preferred.insert(e.origin, *epoch);
                    }
                    Mode::NeighborAuth => {
                        self.hop_keys.insert(
                            (e.origin, *epoch),
                            h.neighbor.expect("verified neighbor payload"),
                        );
                        #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
                        if h.initiator
                            && let Some(address) = h.address
                        {
                            self.discovery_neighbor_ready(
                                h.peer,
                                (h.socket, address),
                                *id,
                                *epoch,
                                (
                                    address_arrival
                                        .map(|endpoint| (endpoint.socket, endpoint.address)),
                                    udp_arrival,
                                ),
                                now,
                            );
                        }
                        if let Some(endpoint) = address.filter(|endpoint| endpoint.tcp) {
                            let edge = self
                                .tcp
                                .get_mut(&(endpoint.socket, endpoint.address))
                                .expect("confirmed stream");
                            edge.until = now.saturating_add(60_000);
                            edge.ready = true;
                        }
                        // A second carrier authenticates the same neighbor without rotating the
                        // epoch used by an already-live UDP seat or its installed Labels.
                        let keep_udp_epoch = h.tcp
                            && !self.tcp_only
                            && self.hop_preferred.contains_key(&e.origin)
                            && self.neighbors[&e.origin]
                                .validated
                                .values()
                                .any(|until| *until > now);
                        // A retired Hop epoch cannot authorize a candidate or a cached probe, but
                        // the new key never re-validates an endpoint: reachability stays proven by
                        // the existing tuple until a fresh challenge succeeds.
                        if !keep_udp_epoch
                            && let Some(old) = self.hop_preferred.insert(e.origin, *epoch)
                            && old != *epoch
                        {
                            self.forget_udp_pmtu(|key| key.peer == e.origin);
                            self.rebindings.invalidate_epoch(old);
                            self.rebind_prune();
                        }
                    }
                }
                // The mapping's only inbound proof: this Node accepted a path the peer initiated,
                // and the frame really arrived on the socket the mapping was installed for. A
                // Session carried through a Relay, a gateway answer, a lease, STUN, DHT and a
                // publication are all indirect and never reach this call.
                #[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
                if !h.initiator
                    && mode == Mode::NeighborAuth
                    && udp_arrival
                    && let Some(arrival) = address
                {
                    self.port_mapping_inbound_path(arrival.socket);
                }
                Ok(packets)
            }
            _ => Err(Error::Invalid("BAD_SIGNAL")),
        }
    }
    fn maintain(&mut self, wall: u64, now: u64) -> Result<()> {
        self.reassembler.expire(now);
        let expired: Vec<_> = self
            .pending
            .iter()
            .filter(|(_, p)| p.next_at <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            let mut p = self.pending.remove(&id).expect("collected");
            if p.attempt >= RETRIES.len() {
                continue;
            }
            let valid = p.probe
                || self
                    .neighbors
                    .get(&p.packet.next)
                    .and_then(|n| n.validated.get(&(p.packet.socket, p.packet.address)))
                    .is_some_and(|t| *t > now)
                // A locally initiated NeighborAuth request must survive loss before Cookie proof.
                || bee_wire::envelope::SignedFrame::decode(&p.packet.bytes, bee_wire::envelope::STREAM_MAX)
                    .is_ok_and(|frame| {
                        if frame.origin_public != &self.identity.public()
                            || frame.recipient != &p.packet.next
                        {
                            return false;
                        }
                        let Ok(Payload::Signal {
                            id, mode: Mode::NeighborAuth, step: 1, ..
                        }) = Payload::decode(frame.header.message_type, frame.payload) else {
                            return false;
                        };
                        self.handshakes.get(&id).is_some_and(|h| {
                            h.initiator && h.mode == Mode::NeighborAuth
                                && h.expected_epoch.is_none() && h.expires > now
                                && h.peer == p.packet.next && h.socket == p.packet.socket
                                && h.address == Some(p.packet.address)
                        })
                    });
            if valid {
                let _ = self.transmit(&p.packet, now);
                self.check_native()?;
                self.stats.retries += 1;
            }
            p.attempt += 1;
            p.next_at = now + RETRIES.get(p.attempt).copied().unwrap_or(3200);
            self.pending.insert(id, p);
        }
        if self.last_maintenance == Some(now / 1000) {
            return Ok(());
        }
        self.last_maintenance = Some(now / 1000);
        let neighbors = self.links(now);
        let epochs = self.epochs();
        let access = Access {
            trust: &self.trust,
            neighbors: &neighbors,
            epochs: &epochs,
        };
        let effects = self.paths.tick(now / 1000, &access);
        let _ = self.effects(effects, None, wall, now);
        let mut retained_paths = BTreeSet::new();
        for edge in self.tcp.values() {
            let stream = &edge.carrier;
            stream.retain_path_ids(&mut retained_paths);
        }
        for retired in self.paths.reap_retired(wall, now / 1000, &retained_paths) {
            self.source_paths.remove(&retired);
            self.path_metrics.remove(&retired);
        }
        let dead: Vec<_> = self
            .handshakes
            .iter()
            .filter(|(_, h)| h.expires <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in dead {
            let Some(h) = self.handshakes.remove(&id) else {
                continue;
            };
            // A feedback entry belongs only to a started discovery-origin NeighborAuth dial.
            #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
            if h.mode == Mode::NeighborAuth
                && h.initiator
                && let Some(address) = h.address
            {
                self.discovery_neighbor_finished(h.peer, address, id, true, now);
            }
            // One half-open dial that reached its own deadline instead of a mutual READY.
            if h.initiator {
                self.telemetry
                    .add(crate::telemetry::Counter::DialTimeouts, 1);
            }
            if h.mode == Mode::EndToEnd
                && let Some(epoch) = h.expected_epoch
            {
                self.sessions.remove(&(h.peer, epoch));
            }
        }
        #[cfg(target_os = "linux")]
        if self.enrollment.is_some() {
            let failed: Vec<_> = self
                .challenges
                .values()
                .filter(|c| c.expires <= now && c.path == [0; 16] && c.candidate == 0)
                .map(|c| {
                    (
                        c.peer,
                        Endpoint {
                            socket: c.socket,
                            address: c.address,
                            tcp: c.tcp,
                        },
                        c.message_id,
                    )
                })
                .collect();
            for (peer, endpoint, message) in failed {
                self.pending.remove(&message);
                self.withdraw_endpoint(peer, endpoint, now);
                if !self.live(now).contains(&peer) {
                    self.mark_down(peer, wall, now);
                }
            }
        }
        self.challenges.retain(|_, c| c.expires > now);
        self.candidates.retain(|_, (_, expires)| *expires > wall);
        self.label_rates
            .retain(|label, _| self.paths.labels.get(*label).is_ok());
        // Candidate/probe expiry, bounded probe retransmission and endpoint-table GC.
        if self.rebind_tick(now).is_err() {
            self.stats.control_errors += 1;
        }
        if let Err(error) = self.stun_tick_active(now) {
            self.record_drop(error);
        }
        let idle: Vec<_> = self
            .neighbors
            .iter()
            .filter(|(peer, neighbor)| {
                // An in-flight attempt owns its tuple before that tuple is validated, so the
                // placeholder lives exactly as long as the attempt does.
                let attempting = self.handshakes.values().any(|h| h.peer == **peer);
                neighbor.dynamic
                    && !attempting
                    && (neighbor.endpoints.values().all(|until| *until <= now)
                        || (!self.hop_preferred.contains_key(*peer)
                            && !self.preferred.contains_key(*peer)))
            })
            .map(|(peer, _)| *peer)
            .collect();
        for peer in idle {
            self.mark_down(peer, wall, now);
            self.neighbors.remove(&peer);
            self.routes.retain(|_, next| *next != peer);
        }
        self.responses.retain(|_, c| c.expires > wall);
        // Keep old keys while labels or source paths still reference their Epoch.
        let mut needed = BTreeSet::new();
        for label in 1..=u16::MAX {
            if let Ok(b) = self.paths.labels.get(label)
                && b.lease_until > now / 1000
                && let Action::Deliver { peer, epoch } = b.action
            {
                needed.insert((peer, epoch));
            }
        }
        for path in &self.source_paths {
            if let Ok(r) = self.paths.route(*path, now / 1000) {
                needed.insert((r.peer, r.epoch));
            }
        }
        for h in self.handshakes.values() {
            if h.mode == Mode::EndToEnd
                && let Some(epoch) = h.expected_epoch
            {
                needed.insert((h.peer, epoch));
            }
        }
        for (peer, epoch) in &self.preferred {
            if self.trust.members.contains_key(peer) {
                needed.insert((*peer, *epoch));
            }
        }
        self.sessions.retain(|key, _| needed.contains(key));
        self.reassembler
            .retain_epochs(&self.sessions.keys().copied().collect());
        let mut hop_needed = self.paths.hop_references();
        hop_needed.extend(
            self.hop_preferred
                .iter()
                .map(|(peer, epoch)| (*peer, *epoch)),
        );
        self.hop_keys.retain(|key, _| hop_needed.contains(key));
        #[cfg(target_os = "linux")]
        let probe_interval = if self.enrollment.is_some() {
            5000
        } else {
            PROBE_INTERVAL_MS
        };
        #[cfg(not(target_os = "linux"))]
        let probe_interval = PROBE_INTERVAL_MS;
        if now.saturating_sub(self.last_probe) >= probe_interval {
            let result = self.probe_all(wall, now);
            #[cfg(target_os = "linux")]
            if self.enrollment.is_some() && result.is_err() {
                self.stats.control_errors += 1;
            }
        }
        Ok(())
    }
    /// Historical counters grant no send authority; TCP queue bytes include framing.
    pub fn path_metrics(&self) -> Vec<(PathId, metrics::PathMetrics)> {
        self.path_metrics
            .iter()
            .map(|(path, metrics)| {
                let mut snapshot = metrics.clone();
                for edge in self.tcp.values() {
                    let stream = &edge.carrier;
                    let (frames, bytes) = stream.queued_path(*path);
                    snapshot.queued_frames += frames;
                    snapshot.queued_bytes += bytes;
                }
                (*path, snapshot)
            })
            .collect()
    }

    /// Record a host-confirmed application probe, never an unauthenticated peer claim.
    #[cfg(any(test, feature = "lab"))]
    pub fn record_path_probe(&mut self, path: PathId, rtt_us: Option<u32>, now: u64) -> Result<()> {
        self.native_operation(|node| {
            let route = node
                .path_transport(path, false, now)
                .or_else(|_| node.path_transport(path, true, now))?;
            node.path_metrics
                .entry(path)
                .or_insert_with(|| metrics::PathMetrics {
                    generation: route.generation,
                    via_relay: route.next_hop != route.peer,
                    ..metrics::PathMetrics::default()
                })
                .observe_probe(rtt_us);
            if let Some(sample) = rtt_us {
                node.telemetry
                    .observe(telemetry::HistogramKind::PathRttMicros, u64::from(sample));
            }
            Ok(())
        })
    }

    pub fn resources(&self) -> Resources {
        let (source_ips, prefixes) = self.admission.entries();
        Resources {
            #[cfg(target_os = "linux")]
            autonomy: self.autonomy_resources(),
            neighbors: self.neighbors.len(),
            handshakes: self.handshakes.len(),
            sessions: self.sessions.len(),
            hop_epochs: self.hop_keys.len(),
            paths: self.paths.path_count(),
            labels: self.paths.labels.occupied(),
            path_metrics: self.path_metrics.len(),
            pending: self.pending.len(),
            responses: self.responses.len(),
            inbox: self.inbox.len(),
            source_ips,
            prefixes,
            routes: self.routes.len(),
            candidates: self.candidates.len(),
            challenges: self.challenges.len(),
            rebind_candidates: self.rebindings.candidate_count(),
            rebind_probes: self.rebind_probes.len(),
            rebind_seats: self.rebindings.seat_count(),
            rebind_selected: self.rebind_selected.len(),
            rebind_tuples: self.rebind_tuples.len(),
            rebind_endpoints: self
                .neighbors
                .values()
                .map(|neighbor| neighbor.endpoints.len())
                .sum(),
            stun_pending: self.stun.counts().0,
            stun_observations: self.stun.counts().1,
            label_limiters: self.label_rates.len(),
            retained_packet_bytes: self
                .tcp
                .values()
                .map(|edge| edge.carrier.retained_bytes())
                .sum::<usize>()
                + self.reassembler.resources().1
                + self
                    .pending
                    .values()
                    .map(|p| p.packet.bytes.capacity())
                    .sum::<usize>()
                + self
                    .responses
                    .values()
                    .flat_map(|c| &c.output)
                    .map(|p| p.bytes.capacity())
                    .sum::<usize>()
                + self
                    .inbox
                    .iter()
                    .map(|p| p.packet.capacity())
                    .sum::<usize>()
                + self
                    .rebind_probes
                    .values()
                    .map(|probe| probe.packet.bytes.capacity())
                    .sum::<usize>(),
            tcp_connections: self.tcp.len(),
            tcp_queued_frames: self
                .tcp
                .values()
                .map(|edge| edge.carrier.queued_frames())
                .sum(),
            reassembly_groups: self.reassembler.resources().0,
            reassembly_reserved_bytes: self.reassembler.resources().1,
        }
    }

    fn rotate_cookies(&mut self, now: u64) -> Result<()> {
        let elapsed = now.saturating_sub(self.cookie_rotated);
        if elapsed >= 120_000 {
            self.cookies = CookieKeys::new()?;
            self.cookie_rotated = now;
            self.stats.cookie_key_rotations += 1;
        } else if elapsed >= 60_000 {
            self.cookies.rotate()?;
            self.cookie_rotated = now;
            self.stats.cookie_key_rotations += 1;
        }
        Ok(())
    }

    fn cookie_retry(
        &mut self,
        endpoint: Endpoint,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let address = endpoint.address;
        let retry = bee_wire::cookie::Retry::decode(bytes)?;
        let bucket = wall / 10;
        if retry.cookie == [0; 16]
            || (u64::from(retry.bucket) != bucket
                && u64::from(retry.bucket).checked_add(1) != Some(bucket))
        {
            return Err(Error::Invalid("STALE_COOKIE_RETRY"));
        }
        let h = self
            .handshakes
            .get(&retry.handshake)
            .ok_or(Error::Invalid("UNSOLICITED_COOKIE_RETRY"))?;
        if !h.initiator
            || h.socket != endpoint.socket
            || h.tcp != endpoint.tcp
            || h.expected_epoch.is_some()
            || h.expires <= now
            || h.cookie_retries >= 2
        {
            return Err(Error::Invalid("COOKIE_RETRY_RESOURCE_LIMITED"));
        }
        let (old_id, pending) = self.pending.iter().find(|(_, p)| {
            if p.packet.address != address || p.packet.socket != endpoint.socket || p.packet.tcp != endpoint.tcp { return false; }
            bee_wire::envelope::SignedFrame::decode(&p.packet.bytes, bee_wire::envelope::STREAM_MAX).is_ok_and(|e|
                matches!(Payload::decode(e.header.message_type, e.payload), Ok(Payload::Signal {id,step:1,..}) if id == retry.handshake))
        }).ok_or(Error::Invalid("COOKIE_RETRY_WRONG_SOURCE"))?;
        let old_id = *old_id;
        let next = pending.packet.next;
        let socket = pending.packet.socket;
        if next != h.peer {
            return Err(Error::Invalid("COOKIE_RETRY_NOT_DIRECT"));
        }
        // Locally generated bytes need framing, not another Ed25519 verification.
        let parsed = bee_wire::envelope::SignedFrame::decode(
            &pending.packet.bytes,
            bee_wire::envelope::STREAM_MAX,
        )?;
        let mut payload = Payload::decode(1, parsed.payload)?;
        let Payload::Signal { cookie, .. } = &mut payload else {
            return Err(Error::Invalid("BAD_COOKIE_RETRY"));
        };
        *cookie = retry.cookie;
        // Reserve before removing the old retransmission. It is replaced, never appended.
        let encoded =
            self.signer
                .encode(&self.identity, self.trust.network, next, &payload, wall)?;
        let id = encoded[9..25].try_into().expect("encoded header");
        let packet = Datagram {
            next,
            address,
            socket,
            tcp: endpoint.tcp,
            bytes: encoded,
        };
        self.transmit(&packet, now)?;
        self.pending.remove(&old_id);
        self.pending.insert(
            id,
            Pending {
                packet,
                next_at: now.saturating_add(RETRIES[0]),
                attempt: 0,
                probe: false,
            },
        );
        self.handshakes
            .get_mut(&retry.handshake)
            .expect("checked")
            .cookie_retries += 1;
        // Retry is not authentication: it only enables the expected signed Noise msg2.
        // Do not revive an old live link or Hop epoch on an unauthenticated COOK.
        Ok(())
    }

    fn control_budget(&self, envelope: &Envelope) -> Result<()> {
        let payload = &envelope.payload;
        if let Some((path, _)) = payload.path() {
            if !self.paths.contains_path(path) && self.paths.path_count() >= self.limits.paths {
                return Err(Error::Invalid("PATH_RESOURCE_LIMITED"));
            }
            if matches!(payload, Payload::Request(_) | Payload::Offer { .. })
                && self.paths.labels.occupied() >= self.limits.labels
                && !self
                    .paths
                    .labels
                    .bindings()
                    .any(|(_, binding)| binding.path == path)
            {
                return Err(Error::Invalid("LABEL_RESOURCE_LIMITED"));
            }
        }
        if let Payload::Signal { id, step: 1, .. } = payload {
            if envelope.recipient != self.id() {
                return Ok(());
            }
            if self.handshakes.len() >= self.limits.handshakes || self.handshakes.contains_key(id) {
                return Err(Error::Invalid("HANDSHAKE_RESOURCE_OR_ID_COLLISION"));
            }
            if self.pending.len() >= self.limits.pending {
                return Err(Error::Invalid("PENDING_RESOURCE_LIMITED"));
            }
        }
        Ok(())
    }

    /// The transport policy that currently answers for this Node.
    ///
    /// A permit, when one is attached, *is* the policy: it is the same capability the native
    /// sockets are opened through, so consulting anything else would let a socket and its
    /// authority disagree. Without one the Node runs the policy it was bound with.
    pub(crate) fn transport_policy(&self) -> &dyn TransportPolicy {
        match &self.native {
            Some(permit) => permit,
            None => &*self.native_policy,
        }
    }

    /// The transport policy this Node runs under, as a stable short label.
    ///
    /// `direct` means the unicast-shape default; `file` means one verified permit declaration
    /// narrows every transport decision. Diagnostics name the mode instead of restating a gate.
    pub fn policy_name(&self) -> &'static str {
        if self.native.is_some() {
            "file"
        } else {
            "direct"
        }
    }

    /// Diagnostic output deliberately includes the security limitation.
    pub fn diagnose(&self) -> String {
        format!(
            "node={:02x?} neighbors={} sessions={} paths={} labels={} data(sent/forwarded/delivered)={}/{}/{} dropped={} retries={} control_errors={} last_drop={:?} per_packet_ingress_auth={} trusted_udp_only={} policy={}",
            &self.id()[..4],
            self.neighbors.len(),
            self.sessions.len(),
            self.paths.active_count(),
            self.paths.labels.occupied(),
            self.stats.sent_data,
            self.stats.forwarded,
            self.stats.delivered,
            self.stats.dropped,
            self.stats.retries,
            self.stats.control_errors,
            self.stats.last_drop,
            self.require_hop_auth,
            !self.require_hop_auth,
            self.policy_name(),
        )
    }
}

fn address_fields(address: SocketAddr) -> (u8, u16, [u8; 16]) {
    match address.ip() {
        std::net::IpAddr::V4(ip) => {
            let mut bytes = [0; 16];
            bytes[12..].copy_from_slice(&ip.octets());
            (4, address.port(), bytes)
        }
        std::net::IpAddr::V6(ip) => (6, address.port(), ip.octets()),
    }
}

fn socket_address(family: u8, port: u16, ip: [u8; 16]) -> Result<SocketAddr> {
    let ip = match family {
        4 if ip[..12] == [0; 12] => std::net::IpAddr::V4(std::net::Ipv4Addr::from(
            <[u8; 4]>::try_from(&ip[12..]).expect("fixed size"),
        )),
        6 => std::net::IpAddr::V6(std::net::Ipv6Addr::from(ip)),
        _ => return Err(Error::Invalid("BAD_CANDIDATE_ADDRESS")),
    };
    if port == 0 {
        return Err(Error::Invalid("BAD_CANDIDATE_PORT"));
    }
    Ok(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod node_flow_tests {
    use super::*;
    use crate::experiment::{WALL, setup_hop};

    fn receive_signal(node: &Node, step: u8) -> (SocketAddr, Vec<u8>) {
        let mut buf = [0; UDP_MAX];
        while let Ok((n, address)) = node.sockets[0].recv_from(&mut buf) {
            let envelope = Envelope::decode(&buf[..n], &node.trust, WALL).unwrap();
            if matches!(envelope.payload, Payload::Signal { step: actual, .. } if actual == step) {
                return (address, buf[..n].to_vec());
            }
        }
        panic!("missing Noise step {step}");
    }

    #[test]
    fn noise_completion_retries_after_signing_and_transmit_failures() {
        let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
        let [a, b] = nodes.as_mut_slice() else {
            unreachable!()
        };
        let id = a.begin_session(b.id(), WALL, 0).unwrap();
        let (source, mut first) = receive_signal(b, 1);
        b.datagram(source, &mut first, WALL, 0, true).unwrap();

        for (node, step) in [(&mut *a, 2), (&mut *b, 3)] {
            let (source, mut frame) = receive_signal(node, step);
            let before = node.stats.udp_sent_frames;
            let pending = node.pending.len();
            let limit = std::mem::replace(&mut node.limits.pending, pending);
            assert!(matches!(
                node.datagram(source, &mut frame, WALL, 0, true),
                Err(Error::Invalid("PENDING_RESOURCE_LIMITED"))
            ));
            node.limits.pending = limit;
            let output = std::mem::replace(&mut node.output, Bucket::new(0, 0));
            assert!(matches!(
                node.datagram(source, &mut frame, WALL, 0, true),
                Err(Error::Invalid("OUTPUT_RESOURCE_LIMITED"))
            ));
            node.output = output;
            assert_eq!(node.stats.udp_sent_frames, before, "no early ACK");
            assert_eq!(node.pending.len(), pending, "no queued unsent reply");
            assert!(node.handshakes[&id].expected_epoch.is_none());
            assert!(node.sessions.is_empty());
            node.datagram(source, &mut frame, WALL, 0, true).unwrap();
            assert_eq!(node.pending.len(), pending + 1);
            let epoch = node.handshakes[&id].expected_epoch.unwrap();
            assert_eq!(node.sessions.len(), 1);
            // Ordinary replay now resends the cached reply without re-completing Noise.
            node.datagram(source, &mut frame, WALL, 0, true).unwrap();
            assert_eq!(node.pending.len(), pending + 1);
            assert_eq!(node.handshakes[&id].expected_epoch, Some(epoch));
            assert_eq!(node.sessions.len(), 1);
        }
        experiment::pump(&mut nodes, 0).unwrap();
        let epoch = nodes[0].session_epoch(nodes[1].id()).unwrap();
        assert_eq!(nodes[1].session_epoch(nodes[0].id()), Some(epoch));
        assert!(nodes.iter().all(|node| node.handshakes.is_empty()));
    }

    #[test]
    fn solicited_noise_retry_survives_retirement_of_the_initial_delivery() {
        let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
        let [a, b] = nodes.as_mut_slice() else {
            unreachable!()
        };
        a.mark_down(b.id(), WALL, 0);
        b.mark_down(a.id(), WALL, 0);
        let id = a.begin_neighbor(b.id(), WALL, 0).unwrap();
        let (source, mut first) = receive_signal(b, 1);
        b.datagram(source, &mut first, WALL, 0, true).unwrap();
        let mut cookie = [0; UDP_MAX];
        let (n, source) = a.sockets[0].recv_from(&mut cookie).unwrap();
        a.datagram(source, &mut cookie[..n], WALL, 0, true).unwrap();
        let (source, mut first) = receive_signal(b, 1);
        b.datagram(source, &mut first, WALL, 0, true).unwrap();
        let (source, mut second) = receive_signal(a, 2);

        let output = std::mem::replace(&mut a.output, Bucket::new(0, 0));
        assert!(matches!(
            a.datagram(source, &mut second, WALL, 0, true),
            Err(Error::Invalid("OUTPUT_RESOURCE_LIMITED"))
        ));
        a.output = output;
        assert!(!a.live(0).contains(&b.id()));
        assert!(a.handshakes[&id].expected_epoch.is_none());
        let first_id: PathId = first[9..25].try_into().unwrap();
        assert!(a.pending.remove(&first_id).is_some());
        a.datagram(source, &mut second, WALL, 0, true).unwrap();
        assert!(a.live(0).contains(&b.id()));
        experiment::pump(&mut nodes, 0).unwrap();
        let epoch = nodes[0].neighbor_epoch(nodes[1].id()).unwrap();
        assert_eq!(nodes[1].neighbor_epoch(nodes[0].id()), Some(epoch));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn management_accepts_a_validated_tcp_only_neighbor() {
        use crate::management::sync::{Message, Packet};

        const WALL: u64 = 1000;
        let mut lab = crate::autonomy::tests::Lab::with_limits(2, true, Limits::default());
        let [receiver, sender] = lab.nodes.as_mut_slice() else {
            unreachable!()
        };
        let a = receiver.id();
        let b = sender.id();
        let a_addr = receiver.addresses().unwrap()[0];
        let b_addr = sender.addresses().unwrap()[0];
        let ticket = sender.enrollment.as_ref().unwrap().own.clone();
        receiver
            .add_bootstrap(ticket, vec![b_addr], WALL, 0)
            .unwrap();
        let (left, right) = stream::lab_pair(0).unwrap();
        receiver.require_tcp();
        sender.require_tcp();
        receiver.attach_tcp(b, 0, b_addr, left, WALL, 0).unwrap();
        sender.attach_tcp(a, 0, a_addr, right, WALL, 0).unwrap();
        sender.begin_tcp_neighbor(a, 0, a_addr, WALL, 0).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while !receiver.tcp[&(0, b_addr)].ready || !sender.tcp[&(0, a_addr)].ready {
            assert!(
                std::time::Instant::now() < deadline,
                "TCP NeighborAuth did not finish"
            );
            receiver.poll(WALL, 0).unwrap();
            sender.poll(WALL, 0).unwrap();
            std::thread::yield_now();
        }
        assert!(receiver.neighbors[&b].validated.is_empty());
        assert!(receiver.neighbor_epoch(b).is_some());
        let head = receiver.management_view.as_ref().unwrap().state.head();
        let message = Packet {
            network: sender.trust.network,
            epoch: 1,
            round: 1,
            message: Message::Ack { head },
        }
        .encode()
        .unwrap();
        let mut frame = sender
            .signer
            .encode(
                &sender.identity,
                sender.trust.network,
                a,
                &Payload::Management { message },
                WALL,
            )
            .unwrap();
        receiver
            .datagram_at_from(
                0,
                b_addr,
                &mut frame,
                WALL,
                0,
                (true, Some(TransportKind::Tcp4)),
            )
            .unwrap();
    }
}

#[cfg(test)]
mod quota_tests {
    use super::Bucket;
    #[test]
    fn preflight_preserves_fractional_credit_without_spending_it_twice() {
        let mut checked = Bucket::new(1, 128);
        let mut direct = Bucket::new(1, 128);
        for now in [0, 1, 7, 8, 8, 9, 100, 1000, 0, 1000, 1008] {
            let allowed = checked.can_take(1, now);
            let credit = (checked.tokens, checked.last, checked.remainder);
            assert_eq!(checked.can_take(1, now), allowed);
            assert_eq!((checked.tokens, checked.last, checked.remainder), credit);
            assert_eq!(checked.take(1, now), direct.take(1, now));
            assert_eq!(
                (checked.tokens, checked.last, checked.remainder),
                (direct.tokens, direct.last, direct.remainder)
            );
        }
    }
    #[test]
    fn fractional_refill_does_not_starve_busy_neighbors() {
        let mut b = Bucket::new(1, 128);
        assert!(b.take(1, 0));
        let accepted = (1..=1000).filter(|now| b.take(1, *now)).count();
        assert_eq!(accepted, 128);
        assert!(!b.take(1, 0));
        assert!(!b.take(1, 1000));
        assert!(b.take(1, 1008));
    }
}

#[cfg(test)]
mod manager_tests;
#[cfg(test)]
mod rebind_tests;
#[cfg(test)]
mod security_tests;

#[cfg(test)]
mod rebind_guard_tests;
#[cfg(test)]
mod rebind_lifecycle_tests;

#[cfg(test)]
mod rebind_race_tests;

#[cfg(test)]
mod transport_tests;
