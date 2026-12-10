use crate::*;

mod control;
mod data;
mod ingress;
mod neighbor;
mod path;
mod poll;
mod send;
mod session;

use neighbor::Challenge;
pub(super) use neighbor::{Endpoint, Neighbor, RebindProbe, address_fields, socket_address};
#[cfg(target_os = "linux")]
pub(super) use path::PmtuSent;
pub(super) use path::{PmtuKey, PmtuLimit};
pub(super) use send::{Datagram, Pending};

pub(crate) struct Bucket {
    pub(crate) tokens: u64,
    pub(crate) last: u64,
    pub(crate) capacity: u64,
    pub(crate) rate: u64,
    pub(crate) remainder: u64,
}
impl Bucket {
    pub(crate) fn new(capacity: u64, rate: u64) -> Self {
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
    pub(crate) fn has_credit(&self, n: usize, now: u64) -> bool {
        n as u64 <= self.refilled(now).0
    }
    pub(crate) fn can_take(&mut self, n: usize, now: u64) -> bool {
        (self.tokens, self.remainder) = self.refilled(now);
        self.last = self.last.max(now);
        n as u64 <= self.tokens
    }
    pub(crate) fn take(&mut self, n: usize, now: u64) -> bool {
        if !self.can_take(n, now) {
            false
        } else {
            self.tokens -= n as u64;
            true
        }
    }
}
pub(crate) struct Cached {
    pub(crate) expires: u64,
    pub(crate) output: Vec<Datagram>,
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
    pub scope: SessionScope,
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

pub struct Node {
    #[cfg(target_os = "linux")]
    pub(crate) alias: String,
    #[cfg(target_os = "linux")]
    pub(crate) peer_names: BTreeMap<NodeId, String>,
    #[cfg(all(
        target_os = "linux",
        any(feature = "connectivity-dht", feature = "connectivity-mapping")
    ))]
    pub(crate) native_member_anchor: std::sync::Mutex<native::member::MemberAnchor>,
    pub(crate) access_gate: AccessGate,
    #[cfg(target_os = "linux")]
    pub(crate) management_plane: Option<management::Plane>,
    #[cfg(target_os = "linux")]
    pub(crate) enrollment: Option<enrollment::Enrollment>,
    #[cfg(target_os = "linux")]
    pub(crate) service_plane: Option<service::Plane>,
    #[cfg(target_os = "linux")]
    pub(crate) routing: Option<routing::Routes>,
    #[cfg(target_os = "linux")]
    pub(crate) routing_store: Option<routing::Store>,
    #[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
    pub(crate) port_mapping: Option<connectivity::mapping::PortMapping>,
    /// Monotonic generation source of this Node's mapping slots; a new enable never reuses one.
    #[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
    pub(crate) port_mapping_serial: u64,
    /// Latest logical time this Node was polled with, the bound a new mapping slot inherits.
    ///
    /// `enable_port_mapping` has no clock of its own and the backend publishes on its own schedule,
    /// so without this the first tick would date a value that waited out the enable as fresh.
    #[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
    pub(crate) port_mapping_polled_at: u64,
    /// Default-off background discovery; a shared pointer and a join slot only, never an actor.
    #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
    pub(crate) discovery: Option<connectivity::discovery::Discovery>,
    /// Outstanding shutdown of the worker above; it borrows no Node state, so a poll can reap it.
    #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
    pub(crate) discovery_cleanup: Option<connectivity::discovery::DiscoveryCleanup>,
    /// One mapping fact's first real-time deadline, retained across discovery reconstruction.
    #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
    pub(crate) discovery_announcement_window: Option<connectivity::discovery::AnnouncementWindow>,
    pub(crate) identity: Identity,
    pub(crate) trust: Trust,
    pub(crate) limits: Limits,
    pub(crate) admission: Admission,
    pub(crate) label_rates: BTreeMap<u16, Bucket>,
    pub(crate) transports: NeighborTransports,
    pub(crate) native_io: NativeIo,
    /// Re-entrancy depth of `native_operation`; metadata cleanup is deferred to the outer exit.
    pub(crate) native_depth: usize,
    pub(crate) signer: ControlSender,
    pub(crate) replay: ControlReplay,
    pub(crate) pending: BTreeMap<PathId, Pending>,
    pub(crate) responses: BTreeMap<(NodeId, PathId), Cached>,
    pub(crate) session_engine: SessionEngine,
    pub(crate) peering: peering::Peering,
    pub(crate) reassembler: Reassembler,
    #[cfg(target_os = "linux")]
    pub(crate) bench: bench::State,
    pub(crate) challenges: BTreeMap<PathId, Challenge>,
    /// Bounded same-socket STUN transactions and observations; never a peer or path table.
    pub(crate) stun: stun::Collector,
    pub(crate) candidates: BTreeMap<(NodeId, u32), (SocketAddr, u64)>,
    pub(crate) inbox: VecDeque<Received>,
    last_probe: u64,
    pub(crate) last_maintenance: Option<u64>,
    pub(crate) output: Bucket,
    pub(crate) path_runtime: PathPolicyRuntime,
    pub stats: Stats,
    pub(crate) telemetry: std::sync::Arc<telemetry::Registry>,
    pub(crate) telemetry_at: u64,
    pub(crate) telemetry_pending_since: Option<u64>,
}
impl Node {
    /// Explicit isolated fallback policy: neither authentication nor DATA may use UDP.
    #[cfg(any(test, feature = "test-harness"))]
    pub fn require_tcp(&mut self) {
        self.transports.tcp_only = true;
    }

    pub fn bind(identity: Identity, trust: Trust, addresses: &[SocketAddr]) -> Result<Self> {
        Self::bind_with_limits(identity, trust, addresses, Limits::default())
    }
    /// Binds a Node that needs no per-hop authentication, for local loopback labs only.
    ///
    /// Every address must be loopback: a Node that skips HopAuth has no authenticated ingress,
    /// so it may never be reachable from off-host. The gate is enforced here, at the one place
    /// that can turn the mode on, instead of being re-derived by each caller.
    #[cfg(any(test, feature = "test-harness"))]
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
    ///
    /// Android 没有 permit 这种内核声明（权限由 VpnService 与文件属主承担），因此该入口
    /// 只存在于 Linux；Android 走 [`Self::bind_with_policy`]，不存在「空 permit」的伪装。
    #[cfg(target_os = "linux")]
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
        permit: Option<HostPermit>,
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
        #[cfg(not(any(test, feature = "test-harness")))]
        assert!(
            require_hop_auth,
            "trusted ingress is only available in test-harness builds"
        );
        // Trusted mode is loopback-only for the same reason it exists: without HopAuth there is
        // no authenticated ingress, so a non-loopback listener would be reachable unauthenticated.
        if !require_hop_auth && addresses.iter().any(|address| !address.ip().is_loopback()) {
            return Err(Error::Invalid("TRUSTED_LAB_REQUIRES_LOOPBACK"));
        }
        // A permit is a declaration about one network and one node. Binding it elsewhere would
        // let a permit issued for one identity answer for every later transport decision of
        // another, so the binding is checked on every entry point, not only the member loader.
        #[cfg(target_os = "linux")]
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
        // 只有 Linux 的 permit 能成为重绑定观察的内核凭据；Android 只有直接策略。
        #[cfg(target_os = "linux")]
        let rebindings = match &permit {
            Some(permit) => Rebindings::new_native(rebind_config, permit.core().clone())?,
            None => Rebindings::new(rebind_config)?,
        };
        #[cfg(not(target_os = "linux"))]
        let rebindings = Rebindings::new(rebind_config)?;
        let mut sockets = Vec::new();
        for address in addresses {
            // Linux 的外层 socket 由 permit 声明并在创建后开启 PMTU 错误归属；
            // Android 没有 permit，也没有 `IP_RECVERR` 错误队列，直接建普通 UDP socket。
            #[cfg(target_os = "linux")]
            let socket = match &permit {
                Some(permit) => native::bind_udp(permit, *address)?,
                None => UdpSocket::bind(address)?,
            };
            #[cfg(not(target_os = "linux"))]
            let socket = UdpSocket::bind(address)?;
            socket.set_nonblocking(true)?;
            #[cfg(target_os = "linux")]
            native::configure_mesh_pmtu(&socket)?;
            sockets.push(socket.into());
        }
        Ok(Self {
            #[cfg(target_os = "linux")]
            alias: "bee".to_owned(),
            #[cfg(target_os = "linux")]
            peer_names: BTreeMap::new(),
            #[cfg(all(
                target_os = "linux",
                any(feature = "connectivity-dht", feature = "connectivity-mapping")
            ))]
            native_member_anchor: std::sync::Mutex::new(native::member::MemberAnchor::default()),
            access_gate: AccessGate::new(),
            #[cfg(target_os = "linux")]
            management_plane: None,
            #[cfg(target_os = "linux")]
            enrollment: None,
            #[cfg(target_os = "linux")]
            service_plane: None,
            #[cfg(target_os = "linux")]
            routing: None,
            #[cfg(target_os = "linux")]
            routing_store: None,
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
            label_rates: BTreeMap::new(),
            transports: NeighborTransports::new(sockets, require_hop_auth, rebindings),
            native_io: NativeIo::new(permit, policy),
            native_depth: 0,
            signer: ControlSender::default(),
            replay: ControlReplay::default(),
            pending: BTreeMap::new(),
            responses: BTreeMap::new(),
            session_engine: SessionEngine::new()?,
            peering: peering::Peering::default(),
            reassembler: Reassembler::default(),
            #[cfg(target_os = "linux")]
            bench: bench::State::default(),
            challenges: BTreeMap::new(),
            stun: stun::Collector::new(),
            candidates: BTreeMap::new(),
            inbox: VecDeque::new(),
            last_probe: 0,
            last_maintenance: None,

            output: Bucket::new(NODE_CONTROL_OUTPUT_BYTES, NODE_CONTROL_OUTPUT_BYTES),
            path_runtime: PathPolicyRuntime::new(paths, allow_relay),
            stats: Stats::default(),
            telemetry: std::sync::Arc::new(telemetry::Registry::default()),
            telemetry_at: 0,
            telemetry_pending_since: None,
        })
    }

    pub(crate) fn check_management_available(&self) -> Result<()> {
        self.access_gate.check_management_available()
    }

    /// Runs one unit of work under the transport policy, so a closed policy cleans up exactly once.
    ///
    /// The depth counter is the re-entrancy floor: a nested call never clears metadata an outer
    /// call still owns, and a panic unwinds through the same decrement so the depth cannot leak.
    pub(crate) fn native_operation<T>(
        &mut self,
        operation: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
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

    /// The policy only narrows an already-trusted peer's transport endpoints.
    pub(crate) fn peer_address_permitted(&self, peer: NodeId, address: SocketAddr) -> bool {
        self.native_io.peer_address_permitted(peer, address)
    }

    #[cfg(all(
        target_os = "linux",
        any(feature = "connectivity", feature = "connectivity-dht")
    ))]
    pub(crate) fn discovered_peer_address_permitted(
        &self,
        peer: NodeId,
        address: SocketAddr,
    ) -> bool {
        self.native_io
            .discovered_peer_address_permitted(peer, address)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn check_discovery_management(
        &self,
        peer: NodeId,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.access_gate.check_discovery_management(
            self.id(),
            peer,
            wall,
            now,
            self.management_plane.is_some(),
        )
    }

    pub fn id(&self) -> NodeId {
        self.identity.id()
    }
    pub fn addresses(&self) -> Result<Vec<SocketAddr>> {
        self.transports
            .sockets
            .iter()
            .map(|s| s.local_addr().map_err(Into::into))
            .collect()
    }
    /// 管理面拓扑投影的调用方只有 `autonomy` 与 `controller`（均为 linux-only）。
    #[cfg(target_os = "linux")]
    pub(crate) fn project_management_graph(
        &self,
        graph: &mut bee_core::topology::GraphSnapshot,
        wall: u64,
        now: u64,
    ) {
        self.access_gate.project_management_graph(graph, wall, now);
    }

    fn check_management_hops(&self, hops: &[NodeId], now: u64) -> Result<()> {
        self.access_gate.check_management_hops(hops, now)
    }

    pub(crate) fn check_management_access(
        &self,
        peer: NodeId,
        outgoing: bool,
        now: Option<u64>,
    ) -> Result<()> {
        self.access_gate
            .check_management_access(self.id(), peer, outgoing, now)
    }

    pub(crate) fn management_relay_allowed(&self, now: u64) -> bool {
        self.access_gate.management_relay_allowed(self.id(), now)
    }

    pub fn resources(&self) -> Resources {
        let (source_ips, prefixes) = self.admission.entries();
        Resources {
            #[cfg(target_os = "linux")]
            autonomy: self.autonomy_resources(),
            neighbors: self.transports.neighbors.len(),
            handshakes: self.session_engine.handshakes.len() + self.peering.handshakes(),
            sessions: self.session_engine.sessions.len() + self.peering.sessions(),
            hop_epochs: self.session_engine.hop_keys.len(),
            paths: self.path_runtime.paths.path_count(),
            labels: self.path_runtime.paths.labels.occupied(),
            path_metrics: self.path_runtime.path_metrics.len(),
            pending: self.pending.len(),
            responses: self.responses.len(),
            inbox: self.inbox.len() + self.peering.inbox_len(),
            source_ips,
            prefixes,
            routes: self.path_runtime.routes.len(),
            candidates: self.candidates.len(),
            challenges: self.challenges.len(),
            rebind_candidates: self.transports.rebindings.candidate_count(),
            rebind_probes: self.transports.rebind_probes.len(),
            rebind_seats: self.transports.rebindings.seat_count(),
            rebind_selected: self.transports.rebind_selected.len(),
            rebind_tuples: self.transports.rebind_tuples.len(),
            rebind_endpoints: self
                .transports
                .neighbors
                .values()
                .map(|neighbor| neighbor.endpoints.len())
                .sum(),
            stun_pending: self.stun.counts().0,
            stun_observations: self.stun.counts().1,
            label_limiters: self.label_rates.len(),
            retained_packet_bytes: self
                .transports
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
                    .transports
                    .rebind_probes
                    .values()
                    .map(|probe| probe.packet.bytes.capacity())
                    .sum::<usize>(),
            tcp_connections: self.transports.tcp.len(),
            tcp_queued_frames: self
                .transports
                .tcp
                .values()
                .map(|edge| edge.carrier.queued_frames())
                .sum(),
            reassembly_groups: self.reassembler.resources().0,
            reassembly_reserved_bytes: self.reassembler.resources().1,
        }
    }

    /// The transport policy currently answering for this Node.
    pub(crate) fn transport_policy(&self) -> &dyn TransportPolicy {
        self.native_io.transport_policy()
    }

    /// The transport policy this Node runs under, as a stable short label.
    pub fn policy_name(&self) -> &'static str {
        self.native_io.policy_name()
    }

    /// Diagnostic output deliberately includes the security limitation.
    pub fn diagnose(&self) -> String {
        format!(
            "node={:02x?} neighbors={} sessions={} paths={} labels={} data(sent/forwarded/delivered)={}/{}/{} dropped={} retries={} control_errors={} last_drop={:?} per_packet_ingress_auth={} trusted_udp_only={} policy={}",
            &self.id()[..4],
            self.transports.neighbors.len(),
            self.session_engine.sessions.len(),
            self.path_runtime.paths.active_count(),
            self.path_runtime.paths.labels.occupied(),
            self.stats.sent_data,
            self.stats.forwarded,
            self.stats.delivered,
            self.stats.dropped,
            self.stats.retries,
            self.stats.control_errors,
            self.stats.last_drop,
            self.transports.require_hop_auth,
            !self.transports.require_hop_auth,
            self.policy_name(),
        )
    }
}

#[cfg(test)]
mod node_flow_tests {
    use super::*;
    use crate::experiment::{WALL, setup_hop};

    fn receive_signal(node: &Node, step: u8) -> (SocketAddr, Vec<u8>) {
        let mut buf = [0; UDP_MAX];
        while let Ok((n, address)) = node.transports.sockets[0].recv_from(&mut buf) {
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
            assert!(node.session_engine.handshakes[&id].expected_epoch.is_none());
            assert!(node.session_engine.sessions.is_empty());
            node.datagram(source, &mut frame, WALL, 0, true).unwrap();
            assert_eq!(node.pending.len(), pending + 1);
            let epoch = node.session_engine.handshakes[&id].expected_epoch.unwrap();
            assert_eq!(node.session_engine.sessions.len(), 1);
            // Ordinary replay now resends the cached reply without re-completing Noise.
            node.datagram(source, &mut frame, WALL, 0, true).unwrap();
            assert_eq!(node.pending.len(), pending + 1);
            assert_eq!(
                node.session_engine.handshakes[&id].expected_epoch,
                Some(epoch)
            );
            assert_eq!(node.session_engine.sessions.len(), 1);
        }
        experiment::pump(&mut nodes, 0).unwrap();
        let epoch = nodes[0].session_epoch(nodes[1].id()).unwrap();
        assert_eq!(nodes[1].session_epoch(nodes[0].id()), Some(epoch));
        assert!(
            nodes
                .iter()
                .all(|node| node.session_engine.handshakes.is_empty())
        );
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
        let (n, source) = a.transports.sockets[0].recv_from(&mut cookie).unwrap();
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
        assert!(a.session_engine.handshakes[&id].expected_epoch.is_none());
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
        while !receiver.transports.tcp[&(0, b_addr)].ready
            || !sender.transports.tcp[&(0, a_addr)].ready
        {
            assert!(
                std::time::Instant::now() < deadline,
                "TCP NeighborAuth did not finish"
            );
            receiver.poll(WALL, 0).unwrap();
            sender.poll(WALL, 0).unwrap();
            std::thread::yield_now();
        }
        assert!(receiver.transports.neighbors[&b].validated.is_empty());
        assert!(receiver.neighbor_epoch(b).is_some());
        let head = receiver
            .access_gate
            .management_view
            .as_ref()
            .unwrap()
            .state
            .head();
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
