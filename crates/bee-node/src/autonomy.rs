//! Signed public-object flooding over real direct Neighbors; never a Label installer.
use bee_core::RpcFailure;
mod punch;
mod reflection;
pub use punch::{PunchCandidateStatus, PunchStatus};
pub use reflection::BootstrapObservation;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use reflection::reflected_observation_refused;

use crate::{Bucket, MAX_NEIGHBOR_ENDPOINTS, Node};
#[cfg(target_os = "linux")]
use bee_core::topology::CrossLinkSession;
use bee_core::{
    Error, NetworkId, NodeId, Result,
    control::Payload,
    discovery::{Directory, EndpointHint, HintUpdate},
    membership::Ticket,
    native::NativePermit,
    session::Mode,
    topology::{Body, GraphSnapshot, MAX_HINTS, Record, Topology},
    transport::TransportKind,
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
};

const QUEUE: usize = 64;
const MAX_GOSSIP_PEERS: usize = 64;
const NODE_GOSSIP_HISTORY: usize = 8;
const REFRESH: u64 = 10_000;
#[cfg(target_os = "linux")]
const CROSS_LINK_RETRY: u64 = 1_000;
const MAX_LOCAL_LINKS: usize = 16;

/// 逐邻居发送一条记录。路由广告有自己的专用载荷；把它们塞进 Autonomy 会让
/// 接收方仅按“拓扑/票据记录”解析，且违反“路由广告不得随 bond 泛洪”的约定。
fn record_payload(bytes: Vec<u8>) -> Payload {
    if bee_core::routing::is_route_record(&bytes) {
        Payload::Route { record: bytes }
    } else {
        Payload::Autonomy { record: bytes }
    }
}

type LinkKey = (NodeId, TransportKind);
type LinkFact = ([u8; 16], [u8; 32], u32);

#[cfg(target_os = "linux")]
fn same_cross_session(a: &CrossLinkSession, b: &CrossLinkSession) -> bool {
    (a.local, a.peer, a.peer_network, a.local_boot, a.peer_boot)
        == (b.local, b.peer, b.peer_network, b.local_boot, b.peer_boot)
        && (a.peering, a.transport, a.proof) == (b.peering, b.transport, b.proof)
}

#[derive(Clone, PartialEq, Eq)]
enum Key {
    Ticket(NodeId),
    Gateways(NodeId),
    Node(NodeId),
    Link(NodeId, NodeId, TransportKind),
    CrossLink(NetworkId, NodeId, NetworkId, NodeId, TransportKind),
}
enum FloodSource {
    Local,
    LocalFor(NodeId),
    Peer(NodeId),
    Repair,
}
struct Flood {
    key: Key,
    bytes: Vec<u8>,
    targets: VecDeque<NodeId>,
    expires: u64,
    deadline: u64,
    repair: bool,
}
#[derive(Clone)]
pub(crate) struct NodeGossipEvent {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub message_id: Option<[u8; 16]>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub origin: NodeId,
    pub neighbor: NodeId,
    pub sequence: u64,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub at_ms: u64,
    pub stage: &'static str,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub error: Option<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MappingFingerprint {
    #[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
    native: Option<crate::native::mapping::MappingFence>,
    generation: u64,
    socket: usize,
    local: SocketAddrV4,
    binding: (Ipv4Addr, Ipv4Addr, String),
    external: SocketAddrV4,
    observed: u64,
    deadline: u64,
}

pub(crate) struct State {
    punch: punch::Punches,
    // Local publication provenance only; never a remote candidate or a wire field.
    mapping: Option<MappingFingerprint>,
    own_node: Option<(u64, Option<MappingFingerprint>, u64)>,
    reflections: BTreeMap<(NodeId, usize), BootstrapObservation>,
    own_reflections: Vec<BootstrapObservation>,
    pub(crate) topology: Topology,
    directory: Directory,
    #[cfg(test)]
    manual_punch_peers: BTreeSet<NodeId>,
    tickets: BTreeMap<NodeId, Ticket>,
    ticket_cursor: usize,
    bootstrap: BTreeSet<NodeId>,
    // Exact operator pins, not signed hints: a wildcard listener publishes none, yet the
    // configured bootstrap address stays the only way to redial it after a restart.
    seeds: BTreeMap<NodeId, Vec<SocketAddr>>,
    boot: [u8; 16],
    links: BTreeMap<LinkKey, LinkFact>,
    #[cfg(target_os = "linux")]
    cross_links: Vec<(CrossLinkSession, u64)>,
    first_links: BTreeMap<LinkKey, bee_core::EpochId>,
    prefer_first_link: bool,
    observed_hops: BTreeMap<NodeId, bee_core::EpochId>,
    dial_after: BTreeMap<NodeId, u64>,
    queue: VecDeque<Flood>,
    node_gossip: VecDeque<NodeGossipEvent>,
    local_node_gossip: VecDeque<NodeGossipEvent>,
    prefer_repair: bool,
    prefer_node: bool,
    prefer_own_node: bool,
    prefer_waiting_punch: bool,
    output: Bucket,
    next_publish: u64,
    next_entropy: u64,
    cursor: usize,
    accepted: u64,
    sent: u64,
    dials: u64,
    queue_dropped: u64,
}
impl State {
    fn observe_local_node(&mut self, event: NodeGossipEvent) {
        let history = &mut self.local_node_gossip;
        if let Some(index) = history
            .iter()
            .position(|prior| prior.neighbor == event.neighbor)
        {
            if event.stage == "queued" && history[index].sequence == event.sequence {
                return;
            }
            history.remove(index);
        }
        if history.len() == NODE_GOSSIP_HISTORY {
            history.pop_front();
        }
        history.push_back(event);
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn bootstrap_peers(&self) -> impl Iterator<Item = NodeId> + '_ {
        self.seeds.keys().copied()
    }

    pub(crate) fn request_refresh(&mut self) {
        self.next_publish = 0;
    }
    /// 本进程的公开启动标识，用于区分一次重启前后的路由广告。
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn boot_id(&self) -> [u8; 16] {
        self.boot
    }
    pub(crate) fn restore_authority(&mut self, ticket: Ticket) -> Result<()> {
        self.check_ticket(&ticket)?;
        let id = bee_core::identity::node_id(&ticket.claims.subject);
        if !self.tickets.contains_key(&id) && self.tickets.len() >= 256 {
            return Err(Error::Invalid("AUTHORITY_CACHE_FULL"));
        }
        self.tickets.insert(id, ticket);
        Ok(())
    }
    pub(crate) fn check_ticket(&self, ticket: &Ticket) -> Result<()> {
        let id = bee_core::identity::node_id(&ticket.claims.subject);
        if let Some(prior) = self.tickets.get(&id) {
            if prior.claims.revision > ticket.claims.revision {
                return Err(Error::Rpc(RpcFailure::StaleRevision));
            }
            if prior.claims.revision == ticket.claims.revision && prior != ticket {
                return Err(Error::Rpc(RpcFailure::RevisionConflict));
            }
        }
        Ok(())
    }
    pub(crate) fn new(network: [u8; 6]) -> Result<Self> {
        Self::from_parts(Topology::new(network)?, Directory::new())
    }
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn new_native(network: NetworkId, permit: NativePermit) -> Result<Self> {
        permit.check()?;
        if permit.network_id() != network {
            return Err(Error::Path(bee_core::PathError::NativeNetworkDenied));
        }
        // Gossip competes with peer ingress, authentication, paths and probes in one hard budget.
        let background = u64::from(permit.control_objects_per_second() / 16);
        let mut state = Self::from_parts(Topology::new(network)?, Directory::new_native(permit)?)?;
        state.output = Bucket::new(background, background);
        Ok(state)
    }
    fn from_parts(topology: Topology, directory: Directory) -> Result<Self> {
        Ok(Self {
            punch: punch::Punches::default(),
            mapping: None,
            own_node: None,
            reflections: BTreeMap::new(),
            own_reflections: Vec::new(),
            topology,
            directory,
            #[cfg(test)]
            manual_punch_peers: BTreeSet::new(),
            tickets: BTreeMap::new(),
            ticket_cursor: 0,
            bootstrap: BTreeSet::new(),
            seeds: BTreeMap::new(),
            boot: bee_core::random()?,
            links: BTreeMap::new(),
            #[cfg(target_os = "linux")]
            cross_links: Vec::new(),
            first_links: BTreeMap::new(),
            prefer_first_link: true,
            observed_hops: BTreeMap::new(),
            dial_after: BTreeMap::new(),
            queue: VecDeque::new(),
            node_gossip: VecDeque::new(),
            local_node_gossip: VecDeque::new(),
            prefer_repair: false,
            prefer_node: true,
            prefer_own_node: true,
            prefer_waiting_punch: true,
            output: Bucket::new(32, 32),
            next_publish: 0,
            next_entropy: 0,
            cursor: 0,
            accepted: 0,
            sent: 0,
            dials: 0,
            queue_dropped: 0,
        })
    }
}
#[derive(Debug, Clone)]
pub struct Resources {
    pub members: usize,
    pub authority_tickets: usize,
    pub durable_floors: usize,
    pub authorization_healthy: bool,
    pub node_slots: usize,
    pub link_slots: usize,
    pub observed_hops: usize,
    pub dial_after: usize,
    pub candidate_peers: usize,
    pub bootstrap_seeds: usize,
    pub hints: usize,
    pub queued_objects: usize,
    pub queued_targets: usize,
    pub accepted: u64,
    pub sent: u64,
    pub dials: u64,
    pub queue_dropped: u64,
    pub punch_peers: usize,
    pub punch_bytes_bound: usize,
}
fn endpoint_hint(address: SocketAddr, priority: u16) -> EndpointHint {
    EndpointHint {
        address,
        transport: if address.is_ipv6() {
            TransportKind::Udp6
        } else {
            TransportKind::Udp4
        },
        priority,
    }
}

fn bound_endpoint_hints(addresses: impl IntoIterator<Item = SocketAddr>) -> Vec<EndpointHint> {
    let mut endpoints = Vec::new();
    for address in addresses.into_iter().filter(|a| !a.ip().is_unspecified()) {
        if endpoints
            .iter()
            .any(|hint: &EndpointHint| hint.address == address)
        {
            continue;
        }
        let hint = endpoint_hint(address, 1);
        if endpoints.len() < MAX_HINTS {
            endpoints.push(hint);
        } else if endpoints.iter().all(|old| old.transport != hint.transport) {
            // Keep both families represented if a future bind limit exceeds MAX_HINTS.
            endpoints[MAX_HINTS - 1] = hint;
        }
    }
    endpoints
}

fn append_observed_hints(
    endpoints: &mut Vec<EndpointHint>,
    mut stun: impl Iterator<Item = SocketAddr>,
    mapped: Option<SocketAddr>,
    mut reflected: impl Iterator<Item = SocketAddr>,
) {
    // Keep the first observation from each source ahead of additional samples. When literal
    // binds fill the record, replace only redundant ones without dropping a family or every bind.
    let primary = [stun.next(), mapped, reflected.next()];
    for address in primary.into_iter().flatten().chain(stun).chain(reflected) {
        if endpoints.iter().any(|hint| hint.address == address) {
            continue;
        }
        let hint = endpoint_hint(address, 0);
        if endpoints.len() == MAX_HINTS {
            if endpoints.iter().filter(|hint| hint.priority == 1).count() <= 1 {
                break;
            }
            let Some((index, _)) = endpoints.iter().enumerate().rfind(|&(index, bound)| {
                bound.priority == 1
                    && !primary.contains(&Some(bound.address))
                    && (bound.transport == hint.transport
                        || endpoints.iter().enumerate().any(|(other_index, other)| {
                            other_index != index && other.transport == bound.transport
                        }))
            }) else {
                continue;
            };
            endpoints.remove(index);
        }
        endpoints.push(hint);
    }
}

impl Node {
    fn local_mapping_fingerprint(&self, now: u64) -> Option<MappingFingerprint> {
        #[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
        {
            if self.transports.tcp_only
                || !self.transports.require_hop_auth
                || self.trust.member(&self.id()).is_err()
            {
                return None;
            }
            let observation = self.port_mapping_observation()?;
            let local = self
                .transports
                .sockets
                .get(observation.socket)?
                .local_addr()
                .ok()?;
            if !self.transports.udp_available(observation.socket)
                || observation.validation_deadline_ms <= now
                || local != SocketAddr::V4(observation.local)
                || *observation.local.ip() != observation.binding.local_addr
                || observation.binding.interface.is_empty()
            {
                return None;
            }
            Some(MappingFingerprint {
                #[cfg(target_os = "linux")]
                native: if self.native_io.native.is_some() {
                    Some(self.port_mapping.as_ref()?.announcement_owner()?)
                } else {
                    None
                },
                generation: observation.generation,
                socket: observation.socket,
                local: observation.local,
                binding: (
                    observation.binding.local_addr,
                    observation.binding.gateway_addr,
                    observation.binding.interface,
                ),
                external: observation.external,
                observed: observation.observed_ms,
                deadline: observation.validation_deadline_ms,
            })
        }
        #[cfg(not(all(target_os = "linux", feature = "connectivity-mapping")))]
        {
            let _ = now;
            None
        }
    }

    /// Invalidate queued local provenance before retrying a signed replacement on the normal budget.
    pub(crate) fn sync_mapping_publication(&mut self, now: u64) {
        let mapping = self.local_mapping_fingerprint(now);
        let reflections = self.bootstrap_observations(now);
        let Some(e) = self.enrollment.as_mut() else {
            return;
        };
        let s = &mut e.autonomy;
        s.reflections.retain(|_, fact| reflections.contains(fact));
        if s.mapping != mapping || s.own_reflections != reflections {
            s.mapping = mapping;
            self.invalidate_local_publication();
        }
    }

    pub(crate) fn invalidate_local_publication(&mut self) {
        let own = self.id();
        if let Some(e) = self.enrollment.as_mut() {
            let s = &mut e.autonomy;
            s.own_node = None;
            s.queue.retain(|f| f.key != Key::Node(own));
            s.request_refresh();
            for edge in self.transports.tcp.values_mut() {
                let carrier = &mut edge.carrier;
                carrier.discard_local_publications(None);
            }
        }
    }

    pub(crate) fn current_local_publication(&self, now: u64) -> Option<u64> {
        let e = self.enrollment.as_ref()?;
        let (sequence, mapping, deadline) = e.autonomy.own_node.as_ref()?;
        (*deadline > now
            && *mapping == self.local_mapping_fingerprint(now)
            && *mapping == e.autonomy.mapping
            && e.autonomy.own_reflections == self.bootstrap_observations(now)
            && self.check_member_lease(self.id(), now, false).is_ok())
        .then_some(*sequence)
    }

    pub(crate) fn local_publication_tag(&self, bytes: &[u8], now: u64) -> Result<Option<u64>> {
        let Ok(record) = Record::decode(bytes) else {
            return Ok(None);
        };
        if matches!(record.body, Body::CrossLink { .. }) {
            return Ok(None);
        }
        let key = member_record_key(&record.body, record.id())?;
        if key != Key::Node(self.id()) {
            return Ok(None);
        }
        if !self.current_local_record(&key, bytes, now) {
            return Err(Error::Invalid("STALE_LOCAL_PUBLICATION"));
        }
        Ok(Some(record.sequence))
    }

    fn current_local_record(&self, key: &Key, bytes: &[u8], now: u64) -> bool {
        if *key != Key::Node(self.id()) {
            return true;
        }
        self.current_local_publication(now).is_some_and(|sequence| {
            Record::decode(bytes).is_ok_and(|r| {
                r.sequence == sequence && r.id() == self.id() && matches!(r.body, Body::Node { .. })
            })
        })
    }

    fn local_node_endpoints(&mut self, now: u64) -> Result<Vec<EndpointHint>> {
        let active: Vec<_> = self
            .transports
            .sockets
            .slots()
            .filter(|(socket, _)| self.transports.udp_available(*socket))
            .map(|(_, socket_addr)| socket_addr.local_addr())
            .collect::<std::io::Result<Vec<_>>>()?;
        let mut endpoints = bound_endpoint_hints(active);
        let observed = self
            .stun_observations(now)
            .into_iter()
            .filter(|o| o.expires_at > now)
            .map(|o| o.external_addr);
        let mapped = self
            .local_mapping_fingerprint(now)
            .map(|m| SocketAddr::V4(m.external));
        // These are signed hints, never dial targets or reachability proofs.
        let reflected = self.bootstrap_observations(now);
        append_observed_hints(
            &mut endpoints,
            observed,
            mapped,
            reflected.into_iter().map(|o| o.external_addr),
        );
        Ok(endpoints)
    }

    pub fn autonomy_resources(&self) -> Option<Resources> {
        let e = self.enrollment.as_ref()?;
        let s = &e.autonomy;
        let (node_slots, link_slots) = s.topology.resources();
        let (candidate_peers, hints) = s.directory.resources();
        Some(Resources {
            members: e.members.resources(),
            authority_tickets: s.tickets.len(),
            durable_floors: e.authorization.resources(),
            authorization_healthy: e.authorization.ensure_healthy().is_ok(),
            node_slots,
            link_slots,
            observed_hops: s.observed_hops.len(),
            dial_after: s.dial_after.len(),
            candidate_peers,
            bootstrap_seeds: s.seeds.len(),
            hints,
            queued_objects: s.queue.len(),
            queued_targets: s.queue.iter().map(|f| f.targets.len()).sum(),
            accepted: s.accepted,
            sent: s.sent,
            dials: s.dials,
            queue_dropped: s.queue_dropped,
            punch_peers: s.punch.peer_count(),
            punch_bytes_bound: 128 * 8192,
        })
    }
    /// Planning input only: the final per-hop Installer/HopAuth/READY gates are still mandatory.
    pub fn mesh_topology(&self, wall: u64, now: u64) -> Option<GraphSnapshot> {
        let e = self.enrollment.as_ref()?;
        let mut graph = e.autonomy.topology.snapshot(&e.members, wall, now);
        self.project_management_graph(&mut graph, wall, now);
        Some(graph)
    }
    pub(crate) fn seed_bootstrap(
        &mut self,
        peer: NodeId,
        addresses: Vec<SocketAddr>,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let e = self
            .enrollment
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?;
        let expires = e
            .members
            .get(&peer, wall, now)?
            .expires
            .min(wall.saturating_add(30));
        e.autonomy.directory.update(
            HintUpdate {
                peer,
                sequence: 1,
                expires,
                hints: addresses
                    .iter()
                    .copied()
                    .map(|address| {
                        // 同一对端的下一次尝试有冷却时间，首次引导就按本地出口偏好排序。
                        let rank = self
                            .transports
                            .udp_endpoint(peer, address)
                            .map_or(2, |endpoint| {
                                self.path_runtime.endpoint_family_rank(endpoint)
                            });
                        endpoint_hint(address, u16::from(rank))
                    })
                    .collect(),
            },
            &e.members,
            wall,
            now,
        )?;
        e.autonomy.bootstrap.insert(peer);
        // Only the two operator pins worth redialing are retained; hints themselves stay as given.
        let mut pinned = addresses;
        pinned.truncate(2);
        e.autonomy.seeds.insert(peer, pinned);
        Ok(())
    }
    /// Reject every bootstrap change that cannot be proven safe before it is applied.
    ///
    /// An unchanged pin keeps its Neighbor, Hop epoch, Session and retained addresses. The only
    /// hot changes are adding a peer that owns no placeholder yet and removing a declared pin.
    /// A ticket or retained-address change for an already-pinned peer, a Neighbor-table capacity
    /// conflict, or an endpoint already owned by another Neighbor requires a restart, and the
    /// caller must not persist the candidate first.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn validate_bootstrap_reload(
        &self,
        pins: &[(Ticket, Vec<SocketAddr>)],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.check_management_available()?;
        self.transport_policy().check_alive()?;
        let state = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?;
        let mut members = state.members.clone();
        let own = self.addresses()?;
        let old: BTreeSet<NodeId> = state
            .autonomy
            .seeds
            .keys()
            .chain(state.autonomy.bootstrap.iter())
            .copied()
            .collect();
        let mut declared = BTreeSet::new();
        let mut endpoints = BTreeSet::new();
        let mut additions = 0usize;
        for (ticket, addresses) in pins {
            let id = bee_core::identity::node_id(&ticket.claims.subject);
            if id == self.id() {
                return Err(Error::Rpc(bee_core::RpcFailure::SelfBootstrapTicket));
            }
            if !declared.insert(id) {
                return Err(Error::Invalid("BOOTSTRAP_ALREADY_CONFIGURED"));
            }
            let (_, active) = state.preflight_member_ticket(
                ticket,
                &mut members,
                self.trust.members.contains_key(&id),
                wall,
                now,
            )?;
            if !active {
                return Err(Error::Invalid("INACTIVE_BOOTSTRAP_TICKET"));
            }
            if addresses.is_empty() || addresses.len() > MAX_NEIGHBOR_ENDPOINTS {
                return Err(Error::Invalid("BAD_NEIGHBOR"));
            }
            for address in addresses {
                let direct = self.peer_address_permitted(id, *address);
                #[cfg(all(target_os = "linux", feature = "connectivity"))]
                let dynamic = self.native_io.native.is_some()
                    && self.discovered_peer_address_permitted(id, *address);
                #[cfg(not(all(target_os = "linux", feature = "connectivity")))]
                let dynamic = false;
                if own.contains(address)
                    || address.port() == 0
                    || address.ip().is_unspecified()
                    || address.ip().is_multicast()
                    || !bee_core::transport::is_unicast_target(*address)
                    || (!self.transports.require_hop_auth && !address.ip().is_loopback())
                    || !(direct || dynamic)
                    || !endpoints.insert(*address)
                {
                    return Err(Error::Invalid("BAD_OR_DUPLICATE_ENDPOINT"));
                }
            }
            if old.contains(&id) {
                // The same peer may keep its Neighbor only for an identical declaration; a
                // changed ticket or endpoint would need a teardown followed by a fresh add.
                if !self.bootstrap_pin_unchanged(state, id, ticket, addresses) {
                    return Err(Error::Rpc(RpcFailure::RestartRequired));
                }
            } else {
                // `add_bootstrap` refuses an existing Neighbor after admission; refuse while the
                // rejection is still free of persistent or transport state.
                if self.transports.neighbors.contains_key(&id) {
                    return Err(Error::Rpc(RpcFailure::RestartRequired));
                }
                additions += 1;
            }
            // New pins are installed before a removed pin is withdrawn, so a tuple that any
            // Neighbor still owns is a temporary overlap the current table cannot hold.
            for (peer, neighbor) in &self.transports.neighbors {
                if *peer != id
                    && addresses
                        .iter()
                        .any(|address| neighbor.endpoints.contains(address))
                {
                    return Err(Error::Rpc(RpcFailure::RestartRequired));
                }
            }
        }
        if self.transports.neighbors.len().saturating_add(additions) > self.limits.neighbors {
            return Err(Error::Rpc(RpcFailure::RestartRequired));
        }
        Ok(())
    }

    /// Whether the declared pin is exactly what this Node already installed.
    ///
    /// The first two addresses are compared in order against `seeds`; those are the only
    /// operator addresses this Node retains. A two-address `seeds` entry proves the original
    /// declaration had at least two endpoints. A non-dynamic Neighbor carrying two or more
    /// configured addresses is the only complete record this Node has, so its length and set
    /// must match the declaration exactly; discovery only narrows to one address or adds an
    /// alternative to a one-address pin. Without that evidence, only a declaration fully covered
    /// by the retained seeds is provable; a longer declaration would guess about addresses that
    /// were never saved, so it is refused.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn bootstrap_pin_unchanged(
        &self,
        state: &crate::enrollment::Enrollment,
        id: NodeId,
        ticket: &Ticket,
        addresses: &[SocketAddr],
    ) -> bool {
        let Some(seeds) = state.autonomy.seeds.get(&id) else {
            return false;
        };
        if state.members.ticket(&id) != Some(ticket) {
            return false;
        }
        let retained = addresses.len().min(2);
        if seeds.len() != retained || seeds.as_slice() != &addresses[..retained] {
            return false;
        }
        // A single seed proves the original declaration had exactly one endpoint. A second
        // configured address can only be a discovery-added alternative, never saved config.
        if seeds.len() == 1 {
            return addresses.len() == 1;
        }
        if let Some(neighbor) = self.transports.neighbors.get(&id)
            && !neighbor.dynamic
            && neighbor.configured.len() >= 2
        {
            // Complete Neighbor evidence: length and set must both match the declaration.
            return neighbor.configured.len() == addresses.len()
                && addresses
                    .iter()
                    .all(|address| neighbor.configured.contains(address));
        }
        // Without complete evidence, only the two retained addresses are provable.
        addresses.len() == 2
    }

    /// Install new pins while the old ones still own their Neighbors, then withdraw only the
    /// pins this declaration removed.
    ///
    /// A failure while installing leaves every old pin untouched. Successful additions are not
    /// rolled back, and the durable member admission they performed is never reverted; the
    /// caller reports the activation failure instead of claiming an unchanged runtime.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn replace_bootstraps(
        &mut self,
        pins: Vec<(Ticket, Vec<SocketAddr>)>,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.validate_bootstrap_reload(&pins, wall, now)?;
        // Admission persists before the transport policy is re-read; refuse a closed policy now.
        self.check_native()?;
        let (removals, additions) = {
            let state = &self
                .enrollment
                .as_ref()
                .expect("validated membership")
                .autonomy;
            let mut declared = BTreeSet::new();
            let mut additions = Vec::new();
            for (ticket, addresses) in pins {
                let id = bee_core::identity::node_id(&ticket.claims.subject);
                declared.insert(id);
                if !state.seeds.contains_key(&id) && !state.bootstrap.contains(&id) {
                    additions.push((ticket, addresses));
                }
            }
            let mut removals = BTreeSet::new();
            for peer in state.seeds.keys().chain(state.bootstrap.iter()) {
                if !declared.contains(peer) {
                    removals.insert(*peer);
                }
            }
            (removals, additions)
        };
        // Every old pin keeps its Neighbor, seeds and Session until all additions succeeded.
        for (ticket, addresses) in additions {
            self.add_bootstrap(ticket, addresses, wall, now)?;
        }
        // Withdraw only the pins the new declaration removed.
        for peer in removals {
            let autonomy = &mut self
                .enrollment
                .as_mut()
                .expect("validated membership")
                .autonomy;
            autonomy.bootstrap.remove(&peer);
            autonomy.seeds.remove(&peer);
            autonomy
                .reflections
                .retain(|(bootstrap, _), _| *bootstrap != peer);
            autonomy.request_refresh();
            self.withdraw_topology(peer);
            self.mark_down(peer, wall, now);
            self.transports.neighbors.remove(&peer);
            self.path_runtime.routes.retain(|_, next| *next != peer);
        }
        Ok(())
    }

    pub(crate) fn withdraw_topology(&mut self, peer: NodeId) {
        let own = self.id();
        let Some(e) = self.enrollment.as_mut() else {
            return;
        };
        let s = &mut e.autonomy;
        s.topology.remove_member(peer);
        s.directory.remove(&peer);
        s.punch.remove(peer, own);
        s.observed_hops.remove(&peer);
        s.dial_after.remove(&peer);
        s.links.retain(|(id, _), _| *id != peer);
        if peer == own {
            #[cfg(target_os = "linux")]
            for (session, _) in s.cross_links.drain(..) {
                s.topology.remove_cross_link_session(&session);
            }
            s.queue.clear();
            s.links.clear();
            return;
        }
        s.queue.retain_mut(|f| {
            f.targets.retain(|id| *id != peer);
            !matches!(f.key,Key::Node(id) if id==peer)
                && !matches!(f.key,Key::Link(a,b,_) if a==peer || b==peer)
        });
    }
    /// Public authority objects are cached/relayed without making their subject a live peer.
    pub fn publish_member_ticket(&mut self, ticket: Ticket, wall: u64, now: u64) -> Result<()> {
        self.accept_authority_ticket(ticket, None, wall, now)
    }
    fn accept_authority_ticket(
        &mut self,
        ticket: Ticket,
        ingress: Option<NodeId>,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?;
        ticket.verify(self.trust.network, &e.roots, wall)?;
        e.authorization.check_ticket(&ticket)?;
        e.autonomy.check_ticket(&ticket)?;
        let id = bee_core::identity::node_id(&ticket.claims.subject);
        if let Some(prior) = e.members.ticket(&id) {
            if prior.claims.revision > ticket.claims.revision {
                return Err(Error::Rpc(RpcFailure::StaleRevision));
            }
            if prior.claims.revision == ticket.claims.revision && prior != &ticket {
                return Err(Error::Rpc(RpcFailure::RevisionConflict));
            }
        }
        if e.autonomy.tickets.get(&id) == Some(&ticket) {
            return Ok(());
        }
        if !e.autonomy.tickets.contains_key(&id) && e.autonomy.tickets.len() >= 256 {
            return Err(Error::Invalid("AUTHORITY_CACHE_FULL"));
        }
        let changed = e
            .members
            .ticket(&id)
            .is_none_or(|t| t.claims.revision < ticket.claims.revision);
        self.enrollment
            .as_mut()
            .expect("enabled")
            .authorization
            .remember(ticket.clone(), ticket.claims.revoked, false, true)?;
        if changed && id != self.id() && self.gossip_peers(now).contains(&id) {
            // Best effort before closing the subject's transport; safety never depends on delivery.
            let _ = self.send_new(id, id, &record_payload(ticket.encode()?), wall, now);
        }
        if ticket.claims.revoked || id == self.id() {
            self.admit_member_ticket(ticket.clone(), wall, now)?;
        } else if changed && self.trust.members.contains_key(&id) {
            // A new Authority decision retires old rights immediately; granting new rights waits for PoP.
            self.retire_member(id, wall, now);
        }
        let bytes = ticket.encode()?;
        let expires = ticket.claims.expires;
        self.enrollment
            .as_mut()
            .expect("present")
            .autonomy
            .tickets
            .insert(id, ticket);
        self.flood(
            Key::Ticket(id),
            bytes,
            expires,
            ingress.map_or(FloodSource::Local, FloodSource::Peer),
            wall,
            now,
        );
        Ok(())
    }
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn node_gossip_events(&self) -> impl Iterator<Item = &NodeGossipEvent> {
        self.enrollment.iter().flat_map(|e| &e.autonomy.node_gossip)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn local_node_gossip_events(
        &self,
        sequence: Option<u64>,
    ) -> impl Iterator<Item = &NodeGossipEvent> {
        self.enrollment
            .iter()
            .flat_map(|e| &e.autonomy.local_node_gossip)
            .filter(move |event| Some(event.sequence) == sequence)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn local_node_gossip_pending(&self) -> impl Iterator<Item = &NodeId> {
        let own = Key::Node(self.id());
        self.enrollment
            .iter()
            .flat_map(|e| &e.autonomy.queue)
            .filter(move |entry| entry.key == own)
            .flat_map(|entry| &entry.targets)
            .take(NODE_GOSSIP_HISTORY)
    }

    fn record_node_gossip(&mut self, event: NodeGossipEvent) {
        if let Some(e) = self.enrollment.as_mut() {
            let history = &mut e.autonomy.node_gossip;
            if history.len() == NODE_GOSSIP_HISTORY {
                history.pop_front();
            }
            history.push_back(event);
        }
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn receive_autonomy(
        &mut self,
        ingress: NodeId,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.receive_autonomy_message(ingress, bytes, wall, now, None)
    }

    pub(crate) fn receive_autonomy_message(
        &mut self,
        ingress: NodeId,
        bytes: &[u8],
        wall: u64,
        now: u64,
        message_id: Option<[u8; 16]>,
    ) -> Result<()> {
        self.check_member_lease(ingress, now, false)?;
        if bytes.starts_with(b"TCKT") {
            return self.accept_authority_ticket(Ticket::decode(bytes)?, Some(ingress), wall, now);
        }
        let record = Record::decode(bytes)?;
        if !matches!(record.body, Body::CrossLink { .. }) {
            record.verify_origin(self.trust.network, wall)?;
        }
        let fact = message_id
            .filter(|_| matches!(record.body, Body::Node { .. }))
            .map(|id| (id, record.id(), record.sequence));
        let result = self.accept_autonomy_record(ingress, bytes, record, wall, now);
        if let Some((message_id, origin, sequence)) = fact {
            self.record_node_gossip(NodeGossipEvent {
                message_id: Some(message_id),
                origin,
                neighbor: ingress,
                sequence,
                at_ms: now,
                stage: "received",
                error: result.as_ref().err().map(|error| match error {
                    Error::Invalid(reason) => *reason,
                    Error::Rpc(failure) => failure.reason(),
                    Error::Sequence(_) => "sequence",
                    Error::Topology(_) => "topology",
                    Error::Hint(_) => "hint",
                    Error::Path(_) => "path",
                    _ => "RECORD_ERROR",
                }),
            });
        }
        result
    }

    fn accept_autonomy_record(
        &mut self,
        ingress: NodeId,
        bytes: &[u8],
        record: Record,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let id = record.id();
        if matches!(record.body, Body::CrossLink { .. }) {
            let e = self
                .enrollment
                .as_mut()
                .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?;
            if e.autonomy.topology.insert_forwarded_cross_link(
                record.clone(),
                &e.members,
                ingress,
                wall,
                now,
            )? {
                e.autonomy.accepted += 1;
                self.flood(
                    cross_record_key(&record)?,
                    bytes.to_vec(),
                    record.expires,
                    FloodSource::Peer(ingress),
                    wall,
                    now,
                );
            }
            return Ok(());
        }
        if id == self.id() {
            return Ok(());
        }
        if !self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?
            .autonomy
            .topology
            .check_sequence(&record)?
        {
            return Ok(());
        }
        if let Body::Node { ticket, boot, .. } = &record.body {
            let ticket = Ticket::decode(ticket)?;
            if ticket.claims.subject != record.public {
                return Err(Error::Invalid("TICKET_SUBJECT_MISMATCH"));
            }
            // Signed Node facts stay valid when another NAT uses the same private tuple.
            // Scope/self aliases are filtered only from the local dial directory below.
            let s = &self.enrollment.as_ref().expect("enabled").autonomy;
            let old_boot = s.topology.known_boot(&id);
            let old_hop = s.observed_hops.get(&id).copied();
            self.admit_member_ticket(ticket.clone(), wall, now)?;
            if old_boot.is_some_and(|old| old != *boot) {
                let fresh = self
                    .neighbor_epoch(id)
                    .is_some_and(|epoch| Some(epoch) != old_hop);
                self.retire_peer_business(id, wall, now);
                if !fresh {
                    self.mark_down(id, wall, now);
                }
            }
        }
        let observed_hop = self.neighbor_epoch(id);
        let own = self.addresses()?;
        let observed = match &record.body {
            Body::Node { endpoints, .. } => endpoints
                .iter()
                .filter(|h| {
                    !own.contains(&h.address)
                        && match h.transport {
                            TransportKind::Udp4 | TransportKind::Udp6 => {
                                self.autonomy_udp_permitted(id, h.address)
                            }
                            TransportKind::Tcp4 | TransportKind::Tcp6 => self
                                .transport_policy()
                                .check_peer(bee_core::native::Protocol::Tcp, id, h.address)
                                .is_ok(),
                        }
                })
                .cloned()
                .collect::<Vec<EndpointHint>>(),
            _ => Vec::new(),
        };
        // A restart may leave the record without a dialable listener (wildcard bind or a
        // hidden mapping correctly publishes no private tuple). The operator's exact pin is
        // trusted host configuration rather than a reachability claim, so keep it a local
        // candidate. Membership, policy, TTL and sequence still gate the update.
        let pinned = self
            .enrollment
            .as_ref()
            .and_then(|e| e.autonomy.seeds.get(&id))
            .map(Vec::as_slice)
            .unwrap_or_default();
        // Merge by address and transport: signed record hints keep their exact order and
        // priority, and an exact pin only fills a free slot. The directory caps hints at four.
        let mut hints = observed;
        for address in pinned
            .iter()
            .copied()
            .filter(|address| !own.contains(address))
        {
            if hints.len() >= 4 {
                break;
            }
            let transport = if address.is_ipv6() {
                TransportKind::Udp6
            } else {
                TransportKind::Udp4
            };
            if self.autonomy_udp_permitted(id, address)
                && !hints
                    .iter()
                    .any(|hint| hint.address == address && hint.transport == transport)
            {
                hints.push(EndpointHint {
                    address,
                    transport,
                    priority: 0,
                });
            }
        }
        let e = self
            .enrollment
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?;
        if !e
            .autonomy
            .topology
            .insert(record.clone(), &e.members, wall, now)?
        {
            return Ok(());
        }
        e.autonomy.accepted += 1;
        let joined_bootstrap =
            matches!(&record.body, Body::Node { .. }) && e.autonomy.bootstrap.remove(&id);
        if matches!(&record.body, Body::Node { .. }) {
            if let Some(epoch) = observed_hop {
                e.autonomy.observed_hops.insert(id, epoch);
            }
            e.autonomy
                .dial_after
                .entry(id)
                .or_insert(now.saturating_add(1000));
            if joined_bootstrap {
                e.autonomy.directory.remove(&id);
            }
            e.autonomy.directory.update(
                HintUpdate {
                    peer: id,
                    sequence: record.sequence,
                    expires: record.expires,
                    hints,
                },
                &e.members,
                wall,
                now,
            )?;
        }
        if joined_bootstrap {
            self.announce_to_neighbor(id, wall, now);
        }
        self.flood(
            member_record_key(&record.body, id)?,
            bytes.to_vec(),
            record.expires,
            FloodSource::Peer(ingress),
            wall,
            now,
        );
        Ok(())
    }
    fn gossip_peers(&self, now: u64) -> VecDeque<NodeId> {
        self.session_engine
            .hop_preferred
            .keys()
            .copied()
            .filter(|peer| {
                self.ready_transports(*peer, now).next().is_some()
                    && self.check_member_lease(*peer, now, false).is_ok()
            })
            .take(MAX_GOSSIP_PEERS)
            .collect()
    }

    pub(crate) fn announce_to_neighbor(&mut self, peer: NodeId, wall: u64, now: u64) {
        let own = self.id();
        let Some(e) = self.enrollment.as_mut() else {
            return;
        };
        let state = &mut e.autonomy;
        // 引导方先发。入网方收到引导公告后再回复，避免其他成员过早开始打洞。
        if state.bootstrap.contains(&peer) {
            return;
        }
        let Some(record) = state.topology.node_record(&own, wall, now) else {
            return;
        };
        // 只用空闲配额提前通知，给队列和常规补发的一份票据、一份拓扑记录留出位置。
        let pending: usize = state.queue.iter().map(|entry| entry.targets.len()).sum();
        if !state.output.can_take(pending + 3, now) {
            return;
        }
        // 邻居可能在本机公告发出后才上线，复用原签名和期限，不等整轮拓扑补发。
        let expires = record.expires;
        match record.encode() {
            Ok(bytes) => self.flood(
                Key::Node(own),
                bytes,
                expires,
                FloodSource::LocalFor(peer),
                wall,
                now,
            ),
            Err(error) => self.record_drop(error),
        }
    }

    fn flood(
        &mut self,
        key: Key,
        bytes: Vec<u8>,
        expires: u64,
        source: FloodSource,
        wall: u64,
        now: u64,
    ) {
        if !self.current_local_record(&key, &bytes, now) {
            return;
        }
        let repair = matches!(source, FloodSource::Repair);
        let mut targets = self.gossip_peers(now);
        if let FloodSource::LocalFor(peer) = source {
            targets.retain(|id| *id == peer);
        }
        if let FloodSource::Peer(ingress) = source {
            targets.retain(|peer| *peer != ingress);
        }
        // A member ignores topology records signed by itself; tickets are different.
        if let Key::Node(author) | Key::Gateways(author) | Key::Link(author, ..) = &key {
            targets.retain(|peer| peer != author);
        }
        if targets.is_empty() {
            return;
        }
        let own = self.id();
        let Some(e) = self.enrollment.as_mut() else {
            return;
        };
        let s = &mut e.autonomy;
        // Coalesce a newer signed version; identical anti-entropy must not reset an in-flight cursor.
        let replace = s.queue.iter().position(|f| f.key == key);
        if let Some(index) = replace {
            let f = &mut s.queue[index];
            if f.bytes == bytes {
                f.repair &= repair;
                if let FloodSource::LocalFor(peer) = source
                    && !f.targets.contains(&peer)
                    && f.targets.len() < MAX_GOSSIP_PEERS
                {
                    f.targets.push_back(peer);
                }
                return;
            }
            if matches!(
                key,
                Key::Node(_) | Key::Gateways(_) | Key::Link(..) | Key::CrossLink(..)
            ) {
                // A refresh must not move unsent neighbors behind ones already served.
                let mut pending = std::mem::take(&mut f.targets);
                pending.retain(|peer| targets.contains(peer));
                targets.retain(|peer| !pending.contains(peer));
                pending.append(&mut targets);
                targets = pending;
            }
        } else if s.queue.len() >= QUEUE {
            s.queue_dropped += 1;
            let local = |key: &Key| matches!(key,Key::Node(id)|Key::Link(id,_,_) if *id==own);
            if local(&key) {
                if let Some(i) = s.queue.iter().position(|f| !local(&f.key)) {
                    s.queue.remove(i);
                } else {
                    return;
                }
            } else {
                return;
            }
        }
        if key == Key::Node(own)
            && let Some((sequence, _, _)) = s.own_node
        {
            for &peer in &targets {
                s.observe_local_node(NodeGossipEvent {
                    message_id: None,
                    origin: own,
                    neighbor: peer,
                    sequence,
                    at_ms: now,
                    stage: "queued",
                    error: None,
                });
            }
        }
        let entry = Flood {
            key,
            bytes,
            targets,
            expires,
            deadline: now.saturating_add(expires.saturating_sub(wall).saturating_mul(1000)),
            repair,
        };
        if let Some(index) = replace {
            s.queue[index] = entry;
        } else {
            s.queue.push_back(entry);
        }
    }
    fn publish_record(&mut self, body: Body, wall: u64, now: u64) -> Result<()> {
        let key = member_record_key(&body, self.id())?;
        let sequence = self.next_record_sequence()?;
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?;
        let expires = e.own.claims.expires.min(wall.saturating_add(30));
        let record = Record::sign(
            body,
            &self.identity,
            self.trust.network,
            sequence,
            wall,
            expires,
        )?;
        let bytes = record.encode()?;
        let reflections = self.bootstrap_observations(now);
        let e = self.enrollment.as_mut().expect("present");
        e.autonomy
            .topology
            .insert(record.clone(), &e.members, wall, now)?;
        if matches!(record.body, Body::Node { .. }) {
            e.autonomy.own_reflections = reflections;
            e.autonomy.own_node = Some((
                sequence,
                e.autonomy.mapping.clone(),
                now.saturating_add(expires.saturating_sub(wall).saturating_mul(1000)),
            ));
        }
        // Publisher-side proof only; it changes neither the signed bytes nor the send budget.
        self.note_offer_anchor(&record, wall, now);
        self.flood(key, bytes, expires, FloodSource::Local, wall, now);
        Ok(())
    }
    /// 动态层仅在核验当前 READY 会话及实际报文来源后调用。
    #[cfg(target_os = "linux")]
    pub(crate) fn receive_cross_link(
        &mut self,
        session: &CrossLinkSession,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let record = Record::decode(bytes)?;
        if session.local != self.id()
            || record.id() != session.peer
            || record.network != session.peer_network
        {
            return Err(Error::Invalid("CROSS_PEERING_MISMATCH"));
        }
        let state = self
            .enrollment
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?;
        if session.local_boot != state.autonomy.boot {
            return Err(Error::Invalid("CROSS_PEERING_MISMATCH"));
        }
        state.members.get(&session.local, wall, now)?;
        let inserted =
            state
                .autonomy
                .topology
                .insert_cross_link(record.clone(), session, wall, now)?;
        if !state
            .autonomy
            .cross_links
            .iter()
            .any(|(prior, _)| same_cross_session(prior, session))
        {
            state.autonomy.cross_links.push((*session, 0));
        }
        if inserted {
            self.flood(
                cross_record_key(&record)?,
                bytes.to_vec(),
                record.expires,
                FloodSource::Local,
                wall,
                now,
            );
        }
        Ok(())
    }

    /// 会话关闭或替换时撤销旧事实；迟到的关闭不会撤销新会话。
    #[cfg(target_os = "linux")]
    pub(crate) fn withdraw_cross_link(&mut self, session: &CrossLinkSession) {
        if let Some(state) = self.enrollment.as_mut() {
            state.autonomy.topology.remove_cross_link_session(session);
            state
                .autonomy
                .cross_links
                .retain(|(prior, _)| !same_cross_session(prior, session));
        }
    }

    /// 只在旧会话仍处于 READY 且授权有效时发布撤销声明。
    #[cfg(target_os = "linux")]
    pub(crate) fn publish_cross_link_down(
        &mut self,
        session: &CrossLinkSession,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if !self.cross_link_sessions(wall, now).iter().any(|current| {
            same_cross_session(current, session)
                && current.expires == session.expires
                && current.deadline == session.deadline
        }) {
            return Err(Error::Rpc(RpcFailure::PeeringNotReady));
        }
        self.publish_cross_link(session, false, wall, now)
    }

    #[cfg(target_os = "linux")]
    fn publish_cross_link(
        &mut self,
        session: &CrossLinkSession,
        up: bool,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let expires = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?
            .own
            .claims
            .expires
            .min(session.expires)
            .min(wall.saturating_add(30));
        let sequence = self.next_record_sequence()?;
        let record = Record::sign(
            Body::CrossLink {
                peer_network: session.peer_network,
                neighbor: session.peer,
                boot: session.local_boot,
                peer_boot: session.peer_boot,
                proof: session.proof,
                up,
                transport: session.transport,
                cost: crate::metrics::link_cost(None, true),
                peering: session.peering,
            },
            &self.identity,
            self.trust.network,
            sequence,
            wall,
            expires,
        )?;
        let bytes = record.encode()?;
        self.enrollment
            .as_mut()
            .expect("membership checked")
            .autonomy
            .topology
            .insert_cross_link(record.clone(), session, wall, now)?;
        self.flood(
            cross_record_key(&record)?,
            bytes.clone(),
            expires,
            FloodSource::Local,
            wall,
            now,
        );
        self.send_cross_link(session, &bytes, wall, now)
    }

    #[cfg(target_os = "linux")]
    fn sync_cross_links(&mut self, wall: u64, now: u64) {
        let sessions = self.cross_link_sessions(wall, now);
        let own = self.id();
        let Some(state) = self.enrollment.as_mut() else {
            return;
        };
        let boot = state.autonomy.boot;
        let authorized = state.members.get(&own, wall, now).is_ok();
        let sessions: Vec<_> = sessions
            .into_iter()
            .filter(|session| {
                authorized
                    && session.local == own
                    && session.local_boot == boot
                    && session.expires > wall
                    && session.deadline > now
            })
            .collect();
        let prior = std::mem::take(&mut state.autonomy.cross_links);
        for (old, _) in &prior {
            if !sessions.iter().any(|current| {
                same_cross_session(old, current)
                    && old.expires == current.expires
                    && old.deadline == current.deadline
            }) {
                state.autonomy.topology.remove_cross_link_session(old);
            }
        }
        let mut tracked = Vec::with_capacity(sessions.len());
        for session in sessions {
            let next = prior
                .iter()
                .find(|(old, _)| {
                    same_cross_session(old, &session)
                        && old.expires == session.expires
                        && old.deadline == session.deadline
                })
                .map_or(0, |(_, next)| *next);
            tracked.push((session, next));
        }
        state.autonomy.cross_links = tracked;
        let due: Vec<_> = state
            .autonomy
            .cross_links
            .iter_mut()
            .filter_map(|(session, next)| {
                if *next > now {
                    return None;
                }
                *next = now.saturating_add(REFRESH);
                Some(*session)
            })
            .collect();
        for session in due {
            if let Err(error) = self.publish_cross_link(&session, true, wall, now) {
                if let Some(state) = self.enrollment.as_mut()
                    && let Some((_, next)) =
                        state.autonomy.cross_links.iter_mut().find(|(current, _)| {
                            same_cross_session(current, &session)
                                && current.expires == session.expires
                                && current.deadline == session.deadline
                        })
                {
                    *next = now.saturating_add(CROSS_LINK_RETRY);
                }
                self.stats.control_errors += 1;
                self.record_drop(error);
            }
        }
    }

    // 周期重发用于修复公告丢失，控制器另在代发许可或会话变化时提前发布。
    #[cfg(target_os = "linux")]
    pub(crate) fn publish_gateways(&mut self, wall: u64, now: u64, periodic: bool) {
        let Some(contexts) = self.gateway_advertisement(wall, now, periodic) else {
            return;
        };
        let Some(state) = self.enrollment.as_ref() else {
            return;
        };
        let boot = state.autonomy.boot;
        if !periodic {
            let topology = &state.autonomy.topology;
            if !self.management_ready()
                || topology.node_record(&self.id(), wall, now).is_none()
                || topology
                    .gateway_contexts(&self.id(), wall, now)
                    .unwrap_or_default()
                    == contexts
            {
                return;
            }
        }
        if let Err(error) = self.publish_record(Body::Gateways { boot, contexts }, wall, now) {
            self.stats.control_errors += 1;
            self.record_drop(error);
        }
    }

    pub(crate) fn autonomy_tick(&mut self, wall: u64, now: u64) -> Result<()> {
        #[cfg(target_os = "linux")]
        self.sync_cross_links(wall, now);
        self.sync_mapping_publication(now);
        self.sync_punches(now);
        self.retry_relay_egress(wall, now);
        self.flush_last_probes(wall, now);
        // 邻居只向声明治理同步能力的节点发送更新，Windows 也需要持续接收地址和撤销。
        let features = if self.access_gate.management_view.is_some() {
            crate::management::FEATURE
        } else {
            0
        };
        #[cfg(target_os = "linux")]
        let features = if self.service_plane.is_some() {
            features | crate::service::FEATURE
        } else {
            features
        };
        let Some(e) = self.enrollment.as_mut() else {
            return Ok(());
        };
        e.autonomy.topology.expire(wall, now);
        e.autonomy.directory.expire(now);
        e.autonomy.punch.expire_deferred(wall, now);
        e.autonomy
            .queue
            .retain(|f| f.expires > wall && f.deadline > now && !f.targets.is_empty());
        if e.members.get(&self.identity.id(), wall, now).is_err() {
            return Ok(());
        }
        let refresh = now >= e.autonomy.next_publish;
        if refresh {
            // Failures retain the same bounded retry, including sequence persistence failures.
            e.autonomy.next_publish = now.saturating_add(REFRESH);
            let boot = e.autonomy.boot;
            let relay = e.own.claims.relay;
            let ticket = e.own.encode()?;
            let noise_static = self
                .identity
                .certificate(self.trust.network, wall, wall + 30)[38..70]
                .try_into()
                .expect("certificate width");
            let endpoints = self.local_node_endpoints(now)?;
            let published = self.publish_record(
                Body::Node {
                    noise_static,
                    boot,
                    features,
                    relay,
                    ticket,
                    endpoints,
                },
                wall,
                now,
            );
            if let Err(error) = published {
                self.stats.control_errors += 1;
                self.record_drop(error);
            }
            #[cfg(target_os = "linux")]
            self.publish_gateways(wall, now, true);
        }
        if let Err(error) = self.publish_links(refresh, wall, now) {
            self.stats.control_errors += 1;
            self.record_drop(error);
        }
        self.reseed_bootstrap(wall, now);
        self.discover_peers(wall, now)?;
        let e = self.enrollment.as_mut().expect("present");
        if now >= e.autonomy.next_entropy {
            e.autonomy.next_entropy = now.saturating_add(100);
            let authority = e
                .autonomy
                .tickets
                .values()
                .filter(|t| t.claims.expires > wall)
                .nth(e.autonomy.ticket_cursor)
                .cloned();
            e.autonomy.ticket_cursor = if authority.is_some() {
                e.autonomy.ticket_cursor + 1
            } else {
                0
            };
            let record = e
                .autonomy
                .topology
                .next_record(&mut e.autonomy.cursor, wall, now);
            if let Some(t) = authority {
                self.flood(
                    Key::Ticket(bee_core::identity::node_id(&t.claims.subject)),
                    t.encode()?,
                    t.claims.expires,
                    FloodSource::Repair,
                    wall,
                    now,
                );
            }
            if let Some(r) = record {
                let key = match r.body {
                    Body::CrossLink { .. } => cross_record_key(&r)?,
                    _ => member_record_key(&r.body, r.id())?,
                };
                self.flood(key, r.encode()?, r.expires, FloodSource::Repair, wall, now);
            }
        }
        let own = self.id();
        let own_node = Key::Node(own);
        let s = &mut self.enrollment.as_mut().expect("present").autonomy;
        let pending_targets = s.queue.iter().map(|f| f.targets.len()).sum();
        let congested = !s.output.can_take(pending_targets, now);
        for _ in 0..32 {
            let s = &mut self.enrollment.as_mut().expect("present").autonomy;
            if s.queue.is_empty() || !s.output.take(1, now) {
                break;
            }
            // Keep FIFO without pressure and preserve the repair/fresh and Node/other turns.
            // Inside the fresh Node share, alternate local and forwarded announcements.
            let index = if congested {
                s.queue
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, f)| {
                        let node = matches!(f.key, Key::Node(_));
                        let other_fresh_class = !f.repair && s.prefer_node != node;
                        let other_node_class =
                            !f.repair && node && s.prefer_own_node != (f.key == own_node);
                        (
                            f.repair != s.prefer_repair,
                            other_fresh_class,
                            other_node_class,
                        )
                    })
                    .map(|(index, _)| index)
                    .expect("nonempty")
            } else {
                0
            };
            // Do not overtake another announcement. Within this one record, alternate
            // the recipient blocking a held Punch with the ordinary pending order.
            let f = &s.queue[index];
            let waiting = match f.key {
                Key::Node(origin)
                    if origin != own && congested && !f.repair && s.prefer_waiting_punch =>
                {
                    s.punch
                        .waiting_punch_target(f, origin, &self.session_engine.hop_preferred)
                        .filter(|&target| target != 0)
                }
                _ => None,
            }
            .map(|target| (target, f.targets[target]));
            let waiting = waiting
                .filter(|(_, peer)| self.gossip_peers(now).contains(peer))
                .map(|(target, _)| target);
            let repair = self.enrollment.as_ref().expect("present").autonomy.queue[index].repair;
            let first_link = congested
                .then(|| self.first_link_slot(index, own, now))
                .flatten();
            let (index, target) = first_link.unwrap_or((index, waiting.unwrap_or(0)));
            let s = &mut self.enrollment.as_mut().expect("present").autonomy;
            let f = &mut s.queue[index];
            if !f.repair && matches!(f.key, Key::Link(..)) {
                s.prefer_first_link = first_link.is_none();
            }
            s.prefer_repair = !repair;
            if !repair {
                let node = matches!(f.key, Key::Node(_));
                s.prefer_node = !node;
                if node {
                    s.prefer_own_node = f.key != own_node;
                    if s.prefer_own_node {
                        s.prefer_waiting_punch = waiting.is_none();
                    }
                }
            }
            let peer = f.targets.remove(target).expect("queued target");
            let key = f.key.clone();
            if let Key::Link(author, neighbor, transport) = key
                && author == own
                && neighbor == peer
            {
                s.first_links.remove(&(peer, transport));
            }
            let deadline = f.deadline;
            let bytes = if f.targets.is_empty() {
                let bytes = std::mem::take(&mut f.bytes);
                s.queue.remove(index);
                bytes
            } else {
                f.bytes.clone()
            };
            // Never flush stale local provenance or force-validate withdrawn recipients.
            if !self.current_local_record(&key, &bytes, now)
                || !self.gossip_peers(now).contains(&peer)
            {
                continue;
            }
            let node_record = match key {
                Key::Node(origin) => Record::decode(&bytes).ok().map(|r| (origin, r.sequence)),
                _ => None,
            };
            let payload = record_payload(bytes);
            let result = self.send_new(peer, peer, &payload, wall, now);
            match &result {
                Ok(_) => self.enrollment.as_mut().expect("present").autonomy.sent += 1,
                Err(_) => self.stats.control_errors += 1,
            }
            if let Some((origin, sequence)) = node_record {
                let (message_id, stage, error) = match &result {
                    Ok(packet) => (
                        Some(packet.bytes[9..25].try_into().expect("signed header")),
                        if packet.tcp {
                            "tcp_enqueued"
                        } else {
                            "udp_sent"
                        },
                        None,
                    ),
                    Err(Error::Invalid(reason)) => (None, "send_failed", Some(*reason)),
                    Err(Error::Path(bee_core::PathError::NoNeighbor)) => {
                        (None, "send_failed", Some("NO_NEIGHBOR"))
                    }
                    Err(Error::Path(bee_core::PathError::NoSession)) => {
                        (None, "send_failed", Some("SESSION_NOT_READY"))
                    }
                    Err(Error::Path(bee_core::PathError::SocketFamilyMismatch)) => {
                        (None, "send_failed", Some("SOCKET_FAMILY_MISMATCH"))
                    }
                    Err(Error::Label(bee_core::LabelError::HopAuthNotInstalled)) => {
                        (None, "send_failed", Some("HOP_KEY_NOT_FOUND"))
                    }
                    Err(Error::Transport(_)) => (None, "send_failed", Some("transport")),
                    Err(Error::Rpc(failure)) => (None, "send_failed", Some(failure.reason())),
                    Err(_) => (None, "send_failed", Some("SEND_ERROR")),
                };
                let event = NodeGossipEvent {
                    message_id,
                    origin,
                    neighbor: peer,
                    sequence,
                    at_ms: now,
                    stage,
                    error,
                };
                if origin == self.id() {
                    self.enrollment
                        .as_mut()
                        .expect("present")
                        .autonomy
                        .observe_local_node(event.clone());
                }
                if result.is_ok() {
                    self.record_node_gossip(event);
                }
                if stage == "udp_sent" {
                    self.note_submission(origin, sequence, peer, (wall, now), deadline);
                    self.release_held_punches(origin, sequence, peer, wall, now);
                }
            }
            self.check_native()?;
        }
        Ok(())
    }
    fn first_link_slot(&self, ordinary: usize, own: NodeId, now: u64) -> Option<(usize, usize)> {
        let s = &self.enrollment.as_ref()?.autonomy;
        if !s.prefer_first_link
            || s.first_links.is_empty()
            || !matches!(s.queue[ordinary].key, Key::Link(..))
        {
            return None;
        }
        // Borrow only a Link slot, never a Node or authority-ticket turn.
        let live = self.gossip_peers(now);
        s.queue.iter().enumerate().find_map(|(index, flood)| {
            let Key::Link(author, peer, transport) = flood.key else {
                return None;
            };
            if flood.repair || author != own || !live.contains(&peer) {
                return None;
            }
            let epoch = *s.first_links.get(&(peer, transport))?;
            if self.neighbor_epoch(peer) != Some(epoch) {
                return None;
            }
            let hop = self.session_engine.hop_keys.get(&(peer, epoch))?;
            if !Record::decode(&flood.bytes).is_ok_and(|record| {
                matches!(record.body, Body::Link { up: true, proof, .. } if proof == hop.hash)
            }) {
                return None;
            }
            let target = flood.targets.iter().position(|&target| target == peer)?;
            Some((index, target))
        })
    }

    fn publish_links(&mut self, refresh: bool, wall: u64, now: u64) -> Result<()> {
        let graph = self.mesh_topology(wall, now).expect("enabled");
        let boot = self.enrollment.as_ref().expect("present").autonomy.boot;
        let mut actual = BTreeMap::new();
        for peer in self.gossip_peers(now) {
            let Some(view) = graph.nodes.get(&peer) else {
                continue;
            };
            let epoch = self.session_engine.hop_preferred[&peer];
            let Some(hop) = self.session_engine.hop_keys.get(&(peer, epoch)) else {
                continue;
            };
            for (endpoint, _) in self.ready_transports(peer, now) {
                let transport = endpoint.kind();
                if actual.len() < MAX_LOCAL_LINKS {
                    actual.insert(
                        (peer, transport),
                        (view.boot, hop.hash, self.link_cost(peer, transport, now)),
                    );
                }
            }
        }
        let prior = self
            .enrollment
            .as_ref()
            .expect("present")
            .autonomy
            .links
            .clone();
        self.enrollment
            .as_mut()
            .expect("present")
            .autonomy
            .first_links
            .retain(|link, _| actual.contains_key(link));
        for (key, fact) in &actual {
            if refresh || prior.get(key) != Some(fact) {
                self.publish_record(
                    Body::Link {
                        neighbor: key.0,
                        boot,
                        peer_boot: fact.0,
                        proof: fact.1,
                        up: true,
                        transport: key.1,
                        cost: fact.2,
                    },
                    wall,
                    now,
                )?;
                let state = &mut self.enrollment.as_mut().expect("present").autonomy;
                let session_changed = prior
                    .get(key)
                    .is_none_or(|old| (old.0, old.1) != (fact.0, fact.1));
                // 普通首次引导保留队列顺序，避免推迟其他成员的地址公告。
                let restarted = prior.get(key).is_some_and(|old| old.0 != fact.0);
                if restarted || (session_changed && state.punch.contains(&key.0)) {
                    state
                        .first_links
                        .insert(*key, self.session_engine.hop_preferred[&key.0]);
                }
                state.links.insert(*key, *fact);
            }
        }
        if prior.is_empty() && !actual.is_empty() {
            let missed: Vec<_> = self
                .enrollment
                .as_ref()
                .expect("present")
                .autonomy
                .topology
                .withdrawn_links(self.id(), wall, now)
                .cloned()
                .collect();
            for record in missed {
                self.flood(
                    member_record_key(&record.body, self.id())?,
                    record.encode()?,
                    record.expires,
                    FloodSource::Repair,
                    wall,
                    now,
                );
            }
        }
        for (key, fact) in &prior {
            if !actual.contains_key(key) {
                if self.trust.member(&key.0).is_ok() {
                    self.publish_record(
                        Body::Link {
                            neighbor: key.0,
                            boot,
                            peer_boot: fact.0,
                            proof: fact.1,
                            up: false,
                            transport: key.1,
                            cost: 1,
                        },
                        wall,
                        now,
                    )?;
                }
                self.enrollment
                    .as_mut()
                    .expect("present")
                    .autonomy
                    .links
                    .remove(key);
            }
        }
        Ok(())
    }
    fn autonomy_udp_permitted(&self, peer: NodeId, address: SocketAddr) -> bool {
        let listed = self.peer_address_permitted(peer, address);
        #[cfg(all(target_os = "linux", feature = "connectivity"))]
        let listed = listed || self.discovered_peer_address_permitted(peer, address);
        listed
    }

    /// Signed hints expire with their record; the pinned bootstrap is configuration and must
    /// stay dialable. Only reseed after the Directory dropped the peer, so a retained
    /// tombstone keeps its higher sequence until local history expires. Never reset history.
    fn reseed_bootstrap(&mut self, wall: u64, now: u64) {
        let stale: Vec<(NodeId, Vec<SocketAddr>)> = self
            .enrollment
            .as_ref()
            .map(|e| {
                e.autonomy
                    .seeds
                    .iter()
                    .filter(|(peer, _)| e.autonomy.directory.current(peer, now).is_none())
                    .map(|(peer, addresses)| (*peer, addresses.clone()))
                    .collect()
            })
            .unwrap_or_default();
        for (peer, addresses) in stale {
            // Best effort: membership and the transport policy still gate this exactly as in
            // `add_bootstrap`, and a still-retained tombstone rejects the lower sequence.
            let _ = self.seed_bootstrap(peer, addresses, wall, now);
        }
    }

    #[cfg(target_os = "linux")]
    fn wait_for_native_punch_offer(&self, wall: u64, now: u64) -> bool {
        let Some(e) = &self.enrollment else {
            return false;
        };
        if !self.transports.require_hop_auth
            || self.transports.tcp_only
            || e.autonomy.seeds.is_empty()
            || !self
                .native_io
                .native
                .as_ref()
                .is_some_and(|permit| permit.core().discovery_peers())
        {
            return false;
        }
        self.current_local_publication(now).is_none()
            || e.autonomy.topology.node_record(&self.id(), wall, now).is_none_or(|record| {
                !matches!(&record.body, Body::Node { endpoints, .. } if endpoints.iter().any(|hint| {
                    matches!(hint.address, SocketAddr::V4(address)
                        if hint.transport == TransportKind::Udp4
                            && bee_core::native::public_dht_target(address))
                }))
            })
    }

    fn discover_peers(&mut self, wall: u64, now: u64) -> Result<()> {
        let mut excluded = BTreeSet::from([self.id()]);
        #[cfg(test)]
        excluded.extend(
            self.enrollment
                .as_ref()
                .expect("enabled")
                .autonomy
                .manual_punch_peers
                .iter()
                .copied(),
        );
        let validated: BTreeSet<_> = self
            .transports
            .neighbors
            .iter()
            .flat_map(|(id, n)| {
                n.validated
                    .iter()
                    .filter(|(_, until)| **until > now)
                    .map(move |((_, address), _)| (*id, *address))
            })
            .collect();
        #[cfg(target_os = "linux")]
        let mut validated = validated;
        #[cfg(target_os = "linux")]
        if self.wait_for_native_punch_offer(wall, now) {
            let state = &self.enrollment.as_ref().expect("enabled").autonomy;
            // A relay-mediated IPv4 attempt needs a signed public offer. Suppress this family
            // before Directory charges it, without pausing bootstrap, local LAN pins or IPv6.
            validated.extend(
                self.trust
                    .members
                    .keys()
                    .copied()
                    .filter(|peer| {
                        *peer != self.id()
                            && !state.seeds.contains_key(peer)
                            && self.punch_relay(*peer, now).is_some()
                            && !state
                                .directory
                                .current(peer, now)
                                .is_some_and(|(_, hints)| {
                                    hints.iter().any(|hint| {
                                        matches!(hint.address, SocketAddr::V4(address)
                                if hint.transport == TransportKind::Udp4
                                    && !bee_core::native::public_dht_target(address)
                                    && self.peer_address_permitted(*peer, hint.address))
                                    })
                                })
                    })
                    .flat_map(|peer| {
                        state.directory.current(&peer, now).into_iter().flat_map(
                            move |(_, hints)| {
                                hints
                                    .iter()
                                    .filter(|hint| hint.address.is_ipv4())
                                    .map(move |hint| (peer, hint.address))
                            },
                        )
                    }),
            );
        }
        excluded.extend(self.trust.members.keys().copied().filter(|peer| {
            let state = self.enrollment.as_ref().expect("enabled");
            // Relay-only nodes accept endpoint-initiated joins instead of reverse-dialing
            // every private DATA hint. Explicit seeds and other relays remain eligible.
            let endpoint_only = !state.own.claims.data
                && !state.autonomy.seeds.contains_key(peer)
                && state
                    .members
                    .get(peer, wall, now)
                    .is_ok_and(|claims| claims.data);
            let waiting_for_initiator = self.id() > *peer
                && now < state.autonomy.dial_after.get(peer).copied().unwrap_or(0)
                && !state.autonomy.bootstrap.contains(peer);
            // Filter before Directory charges an attempt. The lower ID dials first
            // to avoid simultaneous Noise handshakes; bootstrap has no such wait.
            endpoint_only
                || self.path_runtime.check_neighbor_policy(*peer).is_err()
                || self.check_member_lease(*peer, now, false).is_err()
                || waiting_for_initiator
        }));
        excluded.extend(
            self.session_engine
                .handshakes
                .values()
                .filter(|h| {
                    h.mode == Mode::NeighborAuth
                        && !self
                            .enrollment
                            .as_ref()
                            .unwrap()
                            .autonomy
                            .punch
                            .contains(&h.peer)
                })
                .map(|h| h.peer),
        );
        for _ in 0..8 {
            self.check_native()?;
            let state = &mut self.enrollment.as_mut().expect("present").autonomy;
            let Some((peer, address)) = state.directory.next_family_attempt_with_alternate(
                now,
                &excluded,
                &validated,
                |peer, address, count| state.punch.has_alternate(peer, address, count, now),
            ) else {
                break;
            };
            if self.check_member_lease(peer, now, false).is_err()
                || self
                    .path_runtime
                    .check_policy_family(peer, address.is_ipv6())
                    .is_err()
                || !self.autonomy_udp_permitted(peer, address)
            {
                continue;
            }
            match self.punch_candidate(peer, address, wall, now) {
                Ok(true) => {
                    continue;
                }
                Err(_) => {
                    self.check_native()?;
                    continue;
                }
                Ok(false) => {}
            }
            #[cfg(all(target_os = "linux", feature = "connectivity"))]
            if !self.peer_address_permitted(peer, address) {
                // Signed hints use the existing dynamic discovery gate, never trusted add_peer.
                let initiated = match self.begin_discovered_neighbor(peer, address, wall, now) {
                    Ok(_) => true,
                    Err(error) => {
                        self.stats.control_errors += 1;
                        self.record_drop(error);
                        false
                    }
                };
                self.check_native()?;
                if initiated {
                    self.enrollment.as_mut().expect("present").autonomy.dials += 1;
                    excluded.insert(peer);
                }
                continue;
            }
            if !self.transports.neighbors.contains_key(&peer) {
                if self.add_peer(peer, vec![address]).is_err() {
                    continue;
                }
            } else if !self.transports.neighbors[&peer]
                .configured
                .contains(&address)
            {
                let n = self.transports.neighbors.get_mut(&peer).expect("present");
                if n.validated.values().any(|until| *until > now) {
                    // An alternative family is still only a candidate, never an overwrite.
                    if n.configured.len() >= 2
                        || n.configured
                            .iter()
                            .any(|a| a.is_ipv6() == address.is_ipv6())
                    {
                        continue;
                    }
                    n.configured.insert(address);
                    n.endpoints.insert(address);
                } else {
                    n.configured = BTreeSet::from([address]);
                    n.endpoints = BTreeSet::from([address]);
                }
            }
            let initiated = match self.begin_neighbor_at(peer, address, wall, now) {
                Ok(_) => true,
                Err(error) => {
                    self.stats.control_errors += 1;
                    self.record_drop(error);
                    false
                }
            };
            self.check_native()?;
            if initiated {
                self.enrollment.as_mut().expect("present").autonomy.dials += 1;
                excluded.insert(peer);
            }
        }
        Ok(())
    }
}
fn cross_record_key(record: &Record) -> Result<Key> {
    match &record.body {
        Body::CrossLink {
            peer_network,
            neighbor,
            transport,
            ..
        } => Ok(Key::CrossLink(
            record.network,
            record.id(),
            *peer_network,
            *neighbor,
            *transport,
        )),
        _ => Err(bee_core::DecodeError::InvalidValue {
            field: "topology record kind",
            reason: "expected cross-link record",
        }
        .into()),
    }
}

fn member_record_key(body: &Body, origin: NodeId) -> Result<Key> {
    match body {
        Body::Node { .. } => Ok(Key::Node(origin)),
        Body::Gateways { .. } => Ok(Key::Gateways(origin)),
        Body::Link {
            neighbor,
            transport,
            ..
        } => Ok(Key::Link(origin, *neighbor, *transport)),
        Body::CrossLink { .. } => Err(bee_core::DecodeError::InvalidValue {
            field: "topology record kind",
            reason: "expected member record",
        }
        .into()),
    }
}

#[cfg(all(test, target_os = "linux"))]
fn record_key(record: &Record) -> Key {
    member_record_key(&record.body, record.id()).expect("成员拓扑记录")
}

#[cfg(all(test, target_os = "linux"))]
mod punch_tests;
#[cfg(all(test, target_os = "linux"))]
mod reflection_tests;

#[cfg(all(test, target_os = "linux"))]
pub(crate) mod tests {
    use super::*;
    use crate::{Limits, enrollment::Config, telemetry::DropReason};
    use bee_core::{identity::Identity, membership::TicketClaims};
    use std::path::PathBuf;
    const WALL: u64 = 1000;
    #[test]
    fn publishes_three_and_four_bound_endpoints_in_bind_order() {
        let binds = ["127.0.0.1:0", "127.0.0.2:0", "127.0.0.3:0", "[::1]:0"]
            .map(|text| text.parse().unwrap());
        for count in 3..=4 {
            let mut lab =
                Lab::with_bindings(1, true, Limits::default(), |_| binds[..count].to_vec());
            let node = &mut lab.nodes[0];
            let addresses = node.addresses().unwrap();
            assert_eq!(addresses.len(), count);
            for (bound, requested) in addresses.iter().zip(binds) {
                assert_eq!(bound.ip(), requested.ip());
                assert_ne!(bound.port(), 0);
            }
            node.autonomy_tick(WALL, 0).unwrap();
            let record = node
                .enrollment
                .as_ref()
                .unwrap()
                .autonomy
                .topology
                .node_record(&node.id(), WALL, 0)
                .expect("signed local record");
            let Body::Node { endpoints, .. } = &record.body else {
                unreachable!()
            };
            assert_eq!(
                *endpoints,
                addresses
                    .into_iter()
                    .map(|address| endpoint_hint(address, 1))
                    .collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn four_binds_leave_signed_slots_for_external_observations() {
        let bound = ["127.0.0.1:1", "127.0.0.2:2", "127.0.0.3:3", "[::1]:4"]
            .map(|address| address.parse().unwrap());
        let [stun, mapped, reflected, extra] = [
            "198.51.100.1:1",
            "198.51.100.2:2",
            "198.51.100.3:3",
            "198.51.100.4:4",
        ]
        .map(|address| address.parse().unwrap());
        let mut endpoints = bound_endpoint_hints(bound);
        append_observed_hints(
            &mut endpoints,
            [stun, extra].into_iter(),
            Some(mapped),
            [reflected].into_iter(),
        );
        assert_eq!(
            endpoints,
            vec![
                endpoint_hint(bound[3], 1),
                endpoint_hint(stun, 0),
                endpoint_hint(mapped, 0),
                endpoint_hint(reflected, 0),
            ]
        );
    }

    #[test]
    fn bind_rejects_duplicate_socket_addresses_before_opening_any() {
        for text in ["127.0.0.1:0", "127.0.0.1:47817", "[::1]:47817"] {
            let address = text.parse().unwrap();
            let identity = Identity::generate().unwrap();
            let mut trust = bee_core::identity::Trust::new([1; 6]);
            trust.add(identity.public(), true, true);
            assert!(matches!(
                Node::bind(identity, trust, &[address; 2]),
                Err(Error::Invalid("BAD_BIND_ADDRESSES"))
            ));
        }
    }

    #[test]
    fn publishes_distinct_live_stun_observations_from_both_bound_sockets() {
        use bee_wire::stun::binding_success;
        let mut lab = Lab::with_bindings(1, true, Limits::default(), |_| {
            ["127.0.0.1:0", "127.0.0.2:0"]
                .map(|a| a.parse().unwrap())
                .to_vec()
        });
        let node = &mut lab.nodes[0];
        let bound = node.addresses().unwrap();
        let mapped = ["192.0.2.1:40101", "192.0.2.2:40102"].map(|a| a.parse().unwrap());
        let mut servers = Vec::new();
        for (socket, external, now) in [(0, bound[0], 0), (0, mapped[0], 0), (1, mapped[1], 1)] {
            let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let address = server.local_addr().unwrap();
            let tx = node.begin_stun(socket, address, now).unwrap();
            node.stun_at(socket, address, &binding_success(&tx, external), now)
                .unwrap()
                .unwrap();
            servers.push(server);
        }
        let expected: Vec<_> = bound
            .iter()
            .map(|&address| endpoint_hint(address, 1))
            .chain(mapped.map(|address| endpoint_hint(address, 0)))
            .collect();
        assert_eq!(node.local_node_endpoints(1).unwrap(), expected);
        let after_expiry = node.local_node_endpoints(30_000).unwrap();
        assert_eq!(after_expiry.len(), 3);
        assert_eq!(after_expiry[2].address, mapped[1]);
        assert_eq!(node.local_node_endpoints(30_001).unwrap().len(), 2);
        #[cfg(target_os = "linux")]
        {
            let server = servers[1].local_addr().unwrap();
            let tx = node.begin_stun(0, server, 30_002).unwrap();
            node.stun_at(0, server, &binding_success(&tx, mapped[0]), 30_002)
                .unwrap()
                .unwrap();
            assert_eq!(node.local_node_endpoints(30_002).unwrap(), expected[..3]);
            let binds = [mapped[0], bound[1]];
            assert!(
                node.transports
                    .refresh_udp_links(&Vec::new(), &binds, &[None, None], 30_003)
            );
            assert_eq!(node.local_node_endpoints(30_003).unwrap(), expected[1..2]);
            assert!(
                node.transports
                    .refresh_udp_links(&Vec::new(), &bound, &[None, None], 30_004)
            );
            assert!(node.transports.udp_available(0));
            assert!(node.transports.udp_recovering(0, 30_004));
            assert!(!node.transports.udp_recovering(1, 30_004));
            assert!(!node.transports.udp_recovering(0, 32_004));
            assert_eq!(node.local_node_endpoints(30_004).unwrap(), expected[..2]);
        }
    }

    #[test]
    fn cross_link_receive_and_local_withdrawal() {
        let mut lab = Lab::new(1);
        let node = &mut lab.nodes[0];
        let remote = Identity::generate().unwrap();
        let session = CrossLinkSession {
            local: node.id(),
            peer: remote.id(),
            peer_network: [8; 6],
            local_boot: node.enrollment.as_ref().unwrap().autonomy.boot,
            peer_boot: [2; 16],
            peering: [3; 16],
            transport: TransportKind::Udp4,
            proof: [4; 32],
            expires: WALL + 30,
            deadline: 30_000,
        };
        let record = |identity: &Identity, network, peer_network, neighbor, boot, peer_boot| {
            Record::sign(
                Body::CrossLink {
                    peer_network,
                    neighbor,
                    boot,
                    peer_boot,
                    proof: session.proof,
                    up: true,
                    transport: session.transport,
                    cost: 105,
                    peering: session.peering,
                },
                identity,
                network,
                1,
                WALL,
                WALL + 30,
            )
            .unwrap()
        };
        let local = record(
            &node.identity,
            [7; 6],
            session.peer_network,
            session.peer,
            session.local_boot,
            session.peer_boot,
        );
        let incoming = record(
            &remote,
            session.peer_network,
            [7; 6],
            session.local,
            session.peer_boot,
            session.local_boot,
        );
        assert!(
            node.receive_cross_link(&session, &local.encode().unwrap(), WALL, 0)
                .is_err()
        );
        let mut wrong_boot = session;
        wrong_boot.local_boot = [9; 16];
        assert!(
            node.receive_cross_link(&wrong_boot, &incoming.encode().unwrap(), WALL, 0)
                .is_err()
        );
        node.receive_cross_link(&session, &incoming.encode().unwrap(), WALL, 0)
            .unwrap();
        let topology = &mut node.enrollment.as_mut().unwrap().autonomy.topology;
        topology
            .insert_cross_link(local.clone(), &session, WALL, 0)
            .unwrap();
        assert_eq!(topology.cross_adjacency(WALL, 0).edges.len(), 1);
        assert!(matches!(
            node.publish_cross_link_down(&session, WALL, 0),
            Err(Error::Rpc(RpcFailure::PeeringNotReady))
        ));
        assert_eq!(
            node.enrollment
                .as_ref()
                .unwrap()
                .autonomy
                .topology
                .cross_adjacency(WALL, 0)
                .edges
                .len(),
            1
        );
        node.withdraw_topology(session.local);
        let state = &mut node.enrollment.as_mut().unwrap().autonomy;
        assert!(state.cross_links.is_empty());
        assert!(state.topology.cross_adjacency(WALL, 0).edges.is_empty());
        assert!(
            !state
                .topology
                .insert_cross_link(local, &session, WALL, 0)
                .unwrap()
        );
    }

    #[test]
    fn cross_link_flood_reaches_member_without_peering_session() {
        let mut lab = Lab::new(2);
        lab.pump(0, 5000);
        let remote = Identity::generate().unwrap();
        let gateway = &mut lab.nodes[0];
        let session = CrossLinkSession {
            local: gateway.id(),
            peer: remote.id(),
            peer_network: [8; 6],
            local_boot: gateway.enrollment.as_ref().unwrap().autonomy.boot,
            peer_boot: [2; 16],
            peering: [3; 16],
            transport: TransportKind::Udp4,
            proof: [4; 32],
            expires: WALL + 30,
            deadline: 30_000,
        };
        let incoming = Record::sign(
            Body::CrossLink {
                peer_network: [7; 6],
                neighbor: gateway.id(),
                boot: session.peer_boot,
                peer_boot: session.local_boot,
                proof: session.proof,
                up: true,
                transport: session.transport,
                cost: 105,
                peering: session.peering,
            },
            &remote,
            session.peer_network,
            1,
            WALL + 5,
            WALL + 25,
        )
        .unwrap();
        gateway
            .receive_cross_link(&session, &incoming.encode().unwrap(), WALL + 5, 5000)
            .unwrap();
        // 本测试没有真实 peering 会话，单播失败，但签名记录仍进入本网泛洪。
        assert!(
            gateway
                .publish_cross_link(&session, true, WALL + 5, 5000)
                .is_err()
        );
        assert_eq!(
            gateway
                .enrollment
                .as_ref()
                .unwrap()
                .autonomy
                .queue
                .iter()
                .filter(|f| matches!(f.key, Key::CrossLink(..)))
                .count(),
            2
        );
        lab.pump(5025, 6000);
        let state = &lab.nodes[1].enrollment.as_ref().unwrap();
        assert_eq!(
            state
                .autonomy
                .topology
                .cross_adjacency(WALL + 6, 6000)
                .edges
                .len(),
            1
        );
        assert!(state.members.get(&remote.id(), WALL + 6, 6000).is_err());
        assert!(
            !state
                .autonomy
                .topology
                .snapshot(&state.members, WALL + 6, 6000)
                .nodes
                .contains_key(&remote.id())
        );
    }

    #[test]
    fn link_cost_changes_publish_once_and_retry_after_failure() {
        let mut lab = Lab::new(2);
        lab.pump(0, 5000);
        let peer = lab.nodes[1].id();
        let node = &mut lab.nodes[0];
        let wall = WALL + 5;
        let now = 5000;
        let endpoint = node.ready_data_endpoint(peer, now, Some(false)).unwrap();
        let key = (peer, endpoint.kind());
        assert!(
            node.enrollment
                .as_ref()
                .unwrap()
                .autonomy
                .links
                .contains_key(&key)
        );
        node.enrollment.as_mut().unwrap().autonomy.queue.clear();
        node.transports
            .neighbors
            .get_mut(&peer)
            .unwrap()
            .probes
            .entry(endpoint)
            .or_default()
            .rtt_us = Some(500_001);
        node.publish_links(false, wall, now).unwrap();
        let state = &node.enrollment.as_ref().unwrap().autonomy;
        assert_eq!(state.links[&key].2, 506);
        let record = Record::decode(
            &state
                .queue
                .iter()
                .find(|f| f.key == Key::Link(node.id(), peer, key.1))
                .unwrap()
                .bytes,
        )
        .unwrap();
        assert!(matches!(record.body, Body::Link { cost: 506, .. }));

        node.transports
            .neighbors
            .get_mut(&peer)
            .unwrap()
            .probes
            .get_mut(&endpoint)
            .unwrap()
            .rtt_us = Some(500_999);
        node.publish_links(false, wall, now).unwrap();
        let state = &node.enrollment.as_ref().unwrap().autonomy;
        let unchanged = Record::decode(
            &state
                .queue
                .iter()
                .find(|f| f.key == Key::Link(node.id(), peer, key.1))
                .unwrap()
                .bytes,
        )
        .unwrap();
        assert_eq!(unchanged.sequence, record.sequence);

        node.transports
            .neighbors
            .get_mut(&peer)
            .unwrap()
            .probes
            .get_mut(&endpoint)
            .unwrap()
            .rtt_us = Some(700_000);
        let expires = node.enrollment.as_ref().unwrap().own.claims.expires;
        node.enrollment.as_mut().unwrap().own.claims.expires = wall;
        assert!(node.publish_links(false, wall, now).is_err());
        assert_eq!(
            node.enrollment.as_ref().unwrap().autonomy.links[&key].2,
            506
        );
        node.enrollment.as_mut().unwrap().own.claims.expires = expires;
        node.publish_links(false, wall, now).unwrap();
        assert_eq!(
            node.enrollment.as_ref().unwrap().autonomy.links[&key].2,
            705
        );
    }

    #[test]
    fn bound_hints_skip_wildcards_and_duplicates_and_keep_both_families() {
        let addresses = [
            "0.0.0.0:1",
            "127.0.0.1:1",
            "127.0.0.1:1",
            "127.0.0.1:2",
            "127.0.0.2:1",
            "127.0.0.3:1",
            "[::]:1",
            "[::1]:1",
        ]
        .map(|text| text.parse().unwrap());
        let hints = bound_endpoint_hints(addresses);
        assert_eq!(
            hints.iter().map(|hint| hint.address).collect::<Vec<_>>(),
            [addresses[1], addresses[3], addresses[4], addresses[7]]
        );
    }

    pub(crate) struct Lab {
        pub(crate) nodes: Vec<Node>,
        pub(crate) root: Identity,
        pub(crate) dir: PathBuf,
    }
    impl Drop for Lab {
        fn drop(&mut self) {
            self.nodes.clear();
            std::fs::remove_dir_all(&self.dir).unwrap();
        }
    }
    impl Lab {
        pub(crate) fn new(count: usize) -> Self {
            Self::with_relay_data(count, true)
        }
        pub(crate) fn with_relay_data(count: usize, relay_data: bool) -> Self {
            Self::with_families(count, relay_data, false)
        }
        pub(crate) fn dual(count: usize) -> Self {
            Self::with_families(count, true, true)
        }
        pub(crate) fn with_management(
            count: usize,
            seed: bool,
            limits: Limits,
            config: impl Fn(usize, &std::path::Path) -> bee_local_config::management_store::Config,
        ) -> Self {
            Self::with_prepared_management(count, seed, limits, |_, identities, dir| {
                (0..identities.len()).map(|i| config(i, dir)).collect()
            })
        }

        pub(crate) fn with_prepared_management(
            count: usize,
            seed: bool,
            limits: Limits,
            prepare: impl FnOnce(
                &Identity,
                &[Identity],
                &std::path::Path,
            ) -> Vec<bee_local_config::management_store::Config>,
        ) -> Self {
            Self::with_prepared_bindings(
                (0..count).map(|_| Identity::generate().unwrap()).collect(),
                seed,
                limits,
                |_| vec!["127.0.0.1:0".parse().unwrap()],
                prepare,
            )
        }

        pub(crate) fn with_limits(count: usize, relay_data: bool, limits: Limits) -> Self {
            Self::with_families_and_limits(count, relay_data, false, limits)
        }
        fn with_families(count: usize, relay_data: bool, dual: bool) -> Self {
            Self::with_families_and_limits(count, relay_data, dual, Limits::default())
        }
        fn with_families_and_limits(
            count: usize,
            relay_data: bool,
            dual: bool,
            limits: Limits,
        ) -> Self {
            let addresses = if dual {
                vec!["127.0.0.1:0".parse().unwrap(), "[::1]:0".parse().unwrap()]
            } else {
                vec!["127.0.0.1:0".parse().unwrap()]
            };
            Self::with_bindings(count, relay_data, limits, |_| addresses.clone())
        }

        pub(crate) fn with_bindings(
            count: usize,
            relay_data: bool,
            limits: Limits,
            addresses: impl Fn(usize) -> Vec<SocketAddr>,
        ) -> Self {
            Self::with_identities_and_bindings(
                (0..count).map(|_| Identity::generate().unwrap()),
                relay_data,
                limits,
                addresses,
            )
        }

        pub(super) fn with_identities_and_bindings(
            identities: impl IntoIterator<Item = Identity>,
            relay_data: bool,
            limits: Limits,
            addresses: impl Fn(usize) -> Vec<SocketAddr>,
        ) -> Self {
            Self::with_prepared_bindings(
                identities.into_iter().collect(),
                relay_data,
                limits,
                addresses,
                |root, identities, dir| {
                    let state = Self::management_state(root, identities, relay_data, []);
                    Self::management_configs(root, identities, dir, &state)
                },
            )
        }

        pub(crate) fn management_state(
            root: &Identity,
            identities: &[Identity],
            relay_data: bool,
            extra: impl IntoIterator<Item = bee_core::management::Action>,
        ) -> bee_core::management::State {
            use bee_core::management::{
                self as gov, Action, Op, OperationClaims, PERMANENT, State,
            };
            let mut state = State::new([7; 6], root.public(), 1).unwrap();
            let mut apply = |action| {
                let op = Op::signed(
                    root,
                    OperationClaims {
                        network: [7; 6],
                        epoch: 1,
                        author_seq: state.next_root_sequence().unwrap(),
                        issued: WALL,
                        expires: WALL + 3600,
                        capability_proof: bee_core::management::OpId::NONE,
                        parents: vec![],
                    },
                    action,
                )
                .unwrap();
                let commit = state.prepare(op, root, WALL).unwrap();
                state.accept(commit).unwrap();
            };
            for (pool, address, prefix_len) in
                [([0xa1; 16], "10.0.0.0", 24), ([0xa2; 16], "fd00::", 64)]
            {
                apply(Action::SetIpPool(gov::SetIpPool {
                    pool: pool.try_into().unwrap(),
                    realm: [1; 16].try_into().unwrap(),
                    address: address.parse().unwrap(),
                    prefix_len,
                    kind: gov::PoolKind::Member,
                    lease_secs: 3600,
                }));
            }
            for (i, identity) in identities.iter().enumerate() {
                apply(Action::AddMember(gov::AddMember {
                    group: None,
                    node: identity.id(),
                    expires: PERMANENT,
                    relay: true,
                    data: i != 0 || relay_data,
                }));
                apply(Action::SetConnectivityPolicy(gov::SetConnectivityPolicy {
                    node: identity.id(),
                    mapping_allow: true,
                    dht_allow: gov::DhtMode::Announce,
                }));
                apply(Action::GrantCapability(gov::GrantCapability {
                    subject: gov::principal_id(&identity.public()),
                    mask: gov::PUBLISH_SERVICES | gov::MANAGE_ACL | gov::ALLOCATE_ADDRESSES,
                    scope: gov::Scope::Network,
                    not_before: WALL,
                    expires: PERMANENT,
                }));
                for (j, peer) in identities.iter().enumerate() {
                    let mut rule = [0; 16];
                    rule[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
                    rule[8..].copy_from_slice(&(j as u64 + 1).to_be_bytes());
                    apply(Action::PutAclRule(gov::PutAclRule {
                        rule: rule.try_into().unwrap(),
                        subject: identity.id(),
                        resource: gov::node_resource(&peer.id()),
                        effect: gov::Effect::Allow,
                        valid_until: PERMANENT,
                    }));
                }
                for (family, pool, address) in [
                    (4, [0xa1; 16], format!("10.0.0.{}", i + 1)),
                    (6, [0xa2; 16], format!("fd00::{:x}", i + 1)),
                ] {
                    let mut claim = [family; 32];
                    claim[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
                    apply(Action::ReserveAddress(gov::ReserveAddress {
                        claim: gov::AddressClaimId::new(claim).unwrap(),
                        realm: [1; 16].try_into().unwrap(),
                        pool: pool.try_into().unwrap(),
                        node: identity.id(),
                        address: address.parse().unwrap(),
                        kind: gov::AddressClaimKind::Static,
                        generation: 1,
                        valid_until: PERMANENT,
                    }));
                }
            }
            for action in extra {
                apply(action);
            }
            state
        }

        pub(crate) fn management_configs(
            root: &Identity,
            identities: &[Identity],
            dir: &std::path::Path,
            state: &bee_core::management::State,
        ) -> Vec<bee_local_config::management_store::Config> {
            identities
                .iter()
                .enumerate()
                .map(|(i, identity)| {
                    let mut config = bee_local_config::management_store::Config {
                        state_file: dir.join(format!("{i}.management")),
                        governance_public: root.public(),
                        epoch: 1,
                        realm: [1; 16].try_into().unwrap(),
                        initialize: true,
                    };
                    bee_local_config::management_store::initialize_rejoin(
                        &config,
                        [7; 6],
                        identity.id(),
                        state.clone(),
                    )
                    .unwrap();
                    config.initialize = false;
                    config
                })
                .collect()
        }

        fn with_prepared_bindings(
            identities: Vec<Identity>,
            relay_data: bool,
            limits: Limits,
            addresses: impl Fn(usize) -> Vec<SocketAddr>,
            prepare: impl FnOnce(
                &Identity,
                &[Identity],
                &std::path::Path,
            ) -> Vec<bee_local_config::management_store::Config>,
        ) -> Self {
            let root = Identity::generate().unwrap();
            let n = u64::from_be_bytes(bee_core::random().unwrap());
            let dir = std::env::temp_dir().join(format!("bee-live-{}-{n:x}", std::process::id()));
            std::fs::create_dir(&dir).unwrap();
            let configs = prepare(&root, &identities, &dir);
            assert_eq!(configs.len(), identities.len());
            let mut nodes = Vec::new();
            for (i, (identity, management)) in identities.into_iter().zip(configs).enumerate() {
                let mut ticket = grant(&root, identity.public(), 1, false);
                if i == 0 && !relay_data {
                    let mut claims = ticket.claims;
                    claims.data = false;
                    ticket = Ticket::sign(claims, &root).unwrap();
                }
                nodes.push(
                    Node::bind_member(
                        identity,
                        Config {
                            ticket,
                            authorities: vec![root.public()],
                            sequence_file: dir.join(i.to_string()),
                            management,
                        },
                        &addresses(i),
                        limits.clone(),
                        WALL,
                        0,
                    )
                    .unwrap(),
                );
            }
            let rt = nodes[0].enrollment.as_ref().unwrap().own.clone();
            let addr = nodes[0].addresses().unwrap();
            for node in &mut nodes[1..] {
                let local = node.addresses().unwrap();
                let shared = addr
                    .iter()
                    .copied()
                    .filter(|address| local.iter().any(|own| own.is_ipv6() == address.is_ipv6()))
                    .collect();
                node.add_bootstrap(rt.clone(), shared, WALL, 0).unwrap();
            }
            Self { nodes, root, dir }
        }
        pub(crate) fn ipv4(source: usize, target: usize, payload: &[u8]) -> Vec<u8> {
            // These are the per-member static reservations signed by management_state.
            let mut packet = crate::experiment::ipv4(payload);
            packet[15] = u8::try_from(source + 1).unwrap();
            packet[19] = u8::try_from(target + 1).unwrap();
            packet[10..12].fill(0);
            let mut sum: u32 = packet[..20]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|word| u32::from(u16::from_be_bytes(*word)))
                .sum();
            while sum > u32::from(u16::MAX) {
                sum = (sum & u32::from(u16::MAX)) + (sum >> 16);
            }
            packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
            packet
        }

        pub(crate) fn pump(&mut self, start: u64, end: u64) {
            fn socket_pending(node: &Node) -> bool {
                !node.transports.tcp_only
                    && node.transports.sockets.iter().any(|socket| {
                        loop {
                            match socket.peek_from(&mut [0; 1]) {
                                Ok(_) => break true,
                                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                                    break false;
                                }
                                // Peeking clears the ICMP error; data can still be queued behind it.
                                Err(error)
                                    if error.kind() == std::io::ErrorKind::ConnectionRefused => {}
                                Err(error) => panic!("lab socket peek: {error}"),
                            }
                        }
                    })
            }

            let started = std::time::Instant::now();
            // This is a fixture wall-clock safeguard, not a protocol timing bound.
            let deadline = started + std::time::Duration::from_secs(30);
            let mut ticks = 0usize;
            let mut rounds = 0usize;
            for now in (start..=end).step_by(25) {
                ticks += 1;
                loop {
                    rounds += 1;
                    let mut worked = false;
                    for index in 0..self.nodes.len() {
                        let n = &mut self.nodes[index];
                        let pending = socket_pending(n);
                        let before = (
                            n.stats.udp_sent_frames,
                            n.stats.tcp_sent_frames,
                            n.stats.tcp_received_frames,
                            n.stats.stun_requests,
                        );
                        n.poll(WALL + now / 1000, now).unwrap();
                        worked |= pending
                            || before
                                != (
                                    n.stats.udp_sent_frames,
                                    n.stats.tcp_sent_frames,
                                    n.stats.tcp_received_frames,
                                    n.stats.stun_requests,
                                );
                        if n.service_pending() {
                            worked = true;
                            let result = crate::runtime::handle().block_on(async {
                                tokio::time::timeout_at(
                                    tokio::time::Instant::from_std(deadline),
                                    n.flush_service(),
                                )
                                .await
                            });
                            if let Ok(result) = result {
                                result.unwrap();
                            }
                        }
                        // Drain signed management/IPAM publication just like service commits;
                        // otherwise the next simulated tick can race the real disk worker.
                        while self.nodes[index].management_pending()
                            && std::time::Instant::now() < deadline
                        {
                            worked = true;
                            std::thread::sleep(std::time::Duration::from_millis(1));
                            self.nodes[index]
                                .management_tick(WALL + now / 1000, now)
                                .unwrap();
                        }
                        if std::time::Instant::now() >= deadline {
                            break;
                        }
                    }
                    assert!(
                        std::time::Instant::now() < deadline,
                        "lab pump stalled at simulated {now}ms after {:?}; nodes \
                         (index, service_pending, management_pending, socket_pending, stats): {:?}",
                        started.elapsed(),
                        self.nodes
                            .iter()
                            .enumerate()
                            .map(|(index, node)| (
                                index,
                                node.service_pending(),
                                node.management_pending(),
                                socket_pending(node),
                                &node.stats,
                            ))
                            .collect::<Vec<_>>()
                    );
                    if !worked
                        && !self.nodes.iter().any(|node| {
                            node.service_pending()
                                || node.management_pending()
                                || socket_pending(node)
                        })
                    {
                        break;
                    }
                }
            }
            let elapsed = started.elapsed();
            if elapsed > std::time::Duration::from_secs(15) {
                eprintln!(
                    "lab pump {start}..={end}: elapsed {elapsed:?}, ticks {ticks}, rounds {rounds}, wall limit 30s"
                );
            }
        }
    }
    fn grant(root: &Identity, subject: [u8; 32], revision: u64, revoked: bool) -> Ticket {
        Ticket::sign(
            TicketClaims {
                network: [7; 6],
                subject,
                revision,
                not_before: WALL,
                expires: WALL + 3600,
                relay: !revoked,
                data: !revoked,
                revoked,
            },
            root,
        )
        .unwrap()
    }
    #[test]
    fn non_expiring_ticket_flood_keeps_a_bounded_queue_without_deadline_overflow() {
        let mut lab = Lab::new(2);
        lab.pump(0, 1000);
        let peer = lab.nodes[1].id();
        let node = &mut lab.nodes[0];
        node.enrollment.as_mut().unwrap().autonomy.queue.clear();
        node.flood(
            Key::Ticket(peer),
            vec![1],
            u64::MAX,
            FloodSource::Local,
            WALL + 1,
            1000,
        );
        let queue = &node.enrollment.as_ref().unwrap().autonomy.queue;
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].deadline, u64::MAX);
        node.flood(
            Key::Ticket(peer),
            vec![2],
            u64::MAX,
            FloodSource::Local,
            WALL + 1,
            1000,
        );
        let queue = &node.enrollment.as_ref().unwrap().autonomy.queue;
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].bytes, [2]);
        assert_eq!(queue[0].deadline, u64::MAX);
    }

    #[test]
    fn new_signed_announcement_overtakes_cached_repairs_without_more_gossip_slots() {
        let mut lab = Lab::new(4);
        lab.pump(0, 5000);
        let tickets: Vec<_> = lab
            .nodes
            .iter()
            .map(|node| node.enrollment.as_ref().unwrap().own.clone())
            .collect();
        let mut nodes = lab.nodes.iter_mut();
        let relay = nodes.next().unwrap();
        let subject = nodes.next().unwrap();
        let recipients: Vec<_> = nodes.collect();
        let now = 5000;
        let wall = WALL + now / 1000;
        let id = subject.id();
        assert_eq!(relay.session_engine.hop_preferred.len(), 3);
        let state = &mut relay.enrollment.as_mut().unwrap().autonomy;
        state.next_publish = now + 10_000;
        state.next_entropy = now;
        state.ticket_cursor = 0;
        state.queue.clear();
        for ticket in tickets {
            state.restore_authority(ticket).unwrap();
        }
        state.output = Bucket::new(2, 2);
        assert!(state.output.take(2, now));
        for tick in [5000, 5100, 5200] {
            relay.autonomy_tick(wall, tick).unwrap();
        }
        let state = &mut relay.enrollment.as_mut().unwrap().autonomy;
        assert!(state.queue.len() >= 3);
        state.next_entropy = now + 10_000;
        let before = state.sent;
        let previous = state.topology.node_record(&id, wall, now).unwrap();
        let sequence = previous.sequence + 1;
        let bytes = Record::sign(
            previous.body.clone(),
            &subject.identity,
            subject.trust.network,
            sequence,
            wall,
            wall + 30,
        )
        .unwrap()
        .encode()
        .unwrap();
        relay.receive_autonomy(id, &bytes, wall, 5300).unwrap();
        for tick in [5500, 6000, 6500, 7000] {
            relay.autonomy_tick(WALL + tick / 1000, tick).unwrap();
        }
        let relay_state = &relay.enrollment.as_ref().unwrap().autonomy;
        assert_eq!(relay_state.sent - before, 4);
        for recipient in recipients {
            recipient.poll(WALL + 7, 7000).unwrap();
            let observed = recipient
                .enrollment
                .as_ref()
                .unwrap()
                .autonomy
                .topology
                .node_record(&id, WALL + 7, 7000)
                .unwrap()
                .sequence;
            assert_eq!(
                observed, sequence,
                "latest signed announcement missed a recipient"
            );
            let sent = relay
                .node_gossip_events()
                .find(|event| {
                    event.stage == "udp_sent"
                        && event.neighbor == recipient.id()
                        && event.origin == id
                        && event.sequence == sequence
                })
                .expect("sent signed Node announcement");
            let mut events = recipient.node_gossip_events();
            assert!(events.any(|event| {
                event.stage == "received"
                    && event.neighbor == relay.id()
                    && event.origin == id
                    && event.sequence == sequence
                    && event.message_id == sent.message_id
                    && event.error.is_none()
            }));
            assert!(recipient.node_gossip_events().count() <= NODE_GOSSIP_HISTORY);
        }
    }

    #[test]
    fn refreshing_local_announcement_does_not_starve_pending_neighbors() {
        let mut lab = Lab::new(4);
        lab.pump(0, 5000);
        let (relay, recipients) = lab.nodes.split_first_mut().unwrap();
        let own = relay.id();
        assert_eq!(relay.gossip_peers(5000).len(), 3);
        let state = &mut relay.enrollment.as_mut().unwrap().autonomy;
        state.queue.clear();
        state.next_publish = 10_000;
        state.next_entropy = 10_000;
        state.output = Bucket::new(64, 64);
        let before = state.sent;
        let advertised = state.topology.node_record(&own, WALL + 5, 5000).unwrap();
        let original = advertised.sequence;
        let body = advertised.body.clone();
        let first = recipients[0].id();
        let second = recipients[1].id();
        for peer in [first, first, second] {
            relay.announce_to_neighbor(peer, WALL + 5, 5000);
        }
        assert_eq!(
            relay
                .local_node_gossip_pending()
                .copied()
                .collect::<Vec<_>>(),
            [first, second]
        );
        for now in [5000, 6000, 7000] {
            let wall = WALL + now / 1000;
            relay.publish_record(body.clone(), wall, now).unwrap();
            relay.autonomy_tick(wall, now).unwrap();
        }
        // Repairs share the budget, so only the lower bound is deterministic here.
        assert!(relay.enrollment.as_ref().unwrap().autonomy.sent >= before + 3);
        for node in recipients {
            node.poll(WALL + 7, 7000).unwrap();
            assert!(
                node.node_gossip_events().any(|event| {
                    event.stage == "received"
                        && event.origin == own
                        && event.sequence > original
                        && event.error.is_none()
                }),
                "neighbor {:?} missed every newly signed version",
                node.id()
            );
        }
    }

    #[test]
    fn refreshing_a_signed_link_does_not_starve_pending_neighbors() {
        let mut lab = Lab::new(4);
        lab.pump(0, 5000);
        let (origin, recipients) = lab.nodes.split_first_mut().unwrap();
        let id = origin.id();
        let targets = origin.gossip_peers(5000);
        assert_eq!(targets.len(), 3);
        let state = &mut origin.enrollment.as_mut().unwrap().autonomy;
        let prior = state
            .topology
            .records(WALL + 5, 5000)
            .into_iter()
            .find(|record| record.id() == id && matches!(record.body, Body::Link { up: true, .. }))
            .expect("authenticated link");
        let key = record_key(&prior);
        state.queue.clear();
        state.next_publish = 10_000;
        state.next_entropy = 10_000;
        state.output = Bucket::new(1, 1);
        let before = state.sent;
        for (now, target) in [5000, 6000, 7000].into_iter().zip(targets) {
            let wall = WALL + now / 1000;
            origin
                .publish_record(prior.body.clone(), wall, now)
                .unwrap();
            let state = &origin.enrollment.as_ref().unwrap().autonomy;
            assert_eq!(state.queue.len(), 1);
            assert!(state.queue[0].key == key);
            assert_eq!(state.queue[0].targets.front(), Some(&target));
            origin.autonomy_tick(wall, now).unwrap();
        }
        assert_eq!(
            origin.enrollment.as_ref().unwrap().autonomy.sent,
            before + 3
        );
        for recipient in recipients {
            recipient.poll(WALL + 7, 7000).unwrap();
            assert!(
                recipient
                    .enrollment
                    .as_ref()
                    .unwrap()
                    .autonomy
                    .topology
                    .records(WALL + 7, 7000)
                    .iter()
                    .any(|record| record_key(record) == key && record.sequence > prior.sequence),
                "neighbor {:?} missed every refreshed link record",
                recipient.id()
            );
        }
    }

    #[test]
    fn replacing_a_forwarded_announcement_keeps_pending_recipients_first() {
        let mut lab = Lab::new(4);
        lab.pump(0, 5000);
        let [relay, origin, first, second] = lab.nodes.as_mut_slice() else {
            unreachable!();
        };
        let peer = origin.id();
        assert_eq!(relay.gossip_peers(5000).len(), 3);
        let state = &mut relay.enrollment.as_mut().unwrap().autonomy;
        state.queue.clear();
        state.next_publish = 10_000;
        state.next_entropy = 10_000;
        state.output = Bucket::new(1, 1);
        let before = state.sent;
        let old = state.topology.node_record(&peer, WALL + 5, 5000).unwrap();
        let (sequence, body) = (old.sequence, old.body.clone());
        for (increment, now) in [(1, 5000), (2, 6000)] {
            let wall = WALL + now / 1000;
            let bytes = Record::sign(
                body.clone(),
                &origin.identity,
                origin.trust.network,
                sequence + increment,
                wall,
                wall + 30,
            )
            .unwrap()
            .encode()
            .unwrap();
            relay.receive_autonomy(peer, &bytes, wall, now).unwrap();
            relay.autonomy_tick(wall, now).unwrap();
        }
        assert_eq!(relay.enrollment.as_ref().unwrap().autonomy.sent, before + 2);
        for recipient in [first, second] {
            recipient.poll(WALL + 6, 6000).unwrap();
            assert!(
                recipient.node_gossip_events().any(|event| {
                    event.stage == "received"
                        && event.origin == peer
                        && event.neighbor == relay.id()
                        && event.sequence > sequence
                        && event.error.is_none()
                }),
                "neighbor {:?} missed both forwarded versions",
                recipient.id()
            );
        }
    }

    #[test]
    fn restarted_peer_uses_one_link_slot_for_its_authenticated_link() {
        let mut lab = Lab::new(3);
        lab.pump(0, 5000);
        let [home, peer, other] = lab.nodes.as_mut_slice() else {
            unreachable!();
        };
        let (wall, now) = (WALL + 5, 5000);
        let ticket = other.enrollment.as_ref().unwrap().own.clone();
        let (own, peer, other) = (home.id(), peer.id(), other.id());
        let epoch = home.neighbor_epoch(peer).unwrap();
        let direct = Key::Link(own, peer, TransportKind::Udp4);
        let repair = Key::Link(other, own, TransportKind::Udp4);
        let s = &mut home.enrollment.as_mut().unwrap().autonomy;
        let records = s.topology.records(wall, now);
        s.queue.clear();
        s.next_publish = 20_000;
        s.next_entropy = 20_000;
        s.output = Bucket::new(2, 2);
        assert!(s.output.take(2, now));
        s.prefer_repair = true;
        let before = s.sent;
        s.links.get_mut(&(peer, TransportKind::Udp4)).unwrap().0[0] ^= 1;
        let record = records.iter().find(|r| record_key(r) == repair).unwrap();
        home.flood(
            repair.clone(),
            record.encode().unwrap(),
            record.expires,
            FloodSource::Repair,
            wall,
            now,
        );
        home.publish_links(false, wall, now).unwrap();
        let state = &home.enrollment.as_ref().unwrap().autonomy;
        assert_eq!(
            state.first_links.get(&(peer, TransportKind::Udp4)),
            Some(&epoch)
        );
        home.flood(
            Key::Ticket(other),
            ticket.encode().unwrap(),
            ticket.claims.expires,
            FloodSource::Repair,
            wall,
            now,
        );
        assert!(
            home.first_link_slot(2, own, now).is_none(),
            "must not borrow a ticket slot"
        );
        home.autonomy_tick(wall, 5500).unwrap();
        let state = &home.enrollment.as_ref().unwrap().autonomy;
        assert_eq!(state.sent, before + 1);
        assert!(!state.prefer_first_link && !state.prefer_repair);
        assert!(state.first_links.is_empty());
        assert_eq!(
            state
                .queue
                .iter()
                .find(|f| f.key == direct)
                .unwrap()
                .targets,
            [other]
        );
        assert_eq!(
            state
                .queue
                .iter()
                .find(|f| f.key == repair)
                .unwrap()
                .targets,
            [peer]
        );
    }

    #[test]
    fn topology_repair_sends_to_neighbors_other_than_the_author() {
        let mut lab = Lab::new(3);
        lab.pump(0, 5000);
        let [home, author, recipient] = lab.nodes.as_mut_slice() else {
            unreachable!();
        };
        let now = 5000;
        let wall = WALL + now / 1000;
        assert_eq!(home.gossip_peers(now).len(), 2);
        let state = &mut home.enrollment.as_mut().unwrap().autonomy;
        state.queue.clear();
        let records = state.topology.records(wall, now);
        let own_records = records.iter().filter(|record| record.id() == author.id());
        for node_record in [true, false] {
            let record = own_records
                .clone()
                .find(|record| matches!(record.body, Body::Node { .. }) == node_record)
                .expect("the fixture provides both Node and Link records");
            let key = record_key(record);
            home.flood(
                key.clone(),
                record.encode().unwrap(),
                record.expires,
                FloodSource::Repair,
                wall,
                now,
            );
            let state = &home.enrollment.as_ref().unwrap().autonomy;
            let flood = state.queue.iter().find(|flood| flood.key == key).unwrap();
            assert_eq!(flood.targets, [recipient.id()]);
        }
    }

    #[test]
    fn own_node_and_forwarded_nodes_both_get_fresh_announcement_turns() {
        let mut lab = Lab::new(4);
        lab.pump(0, 5000);
        let [home, work, campus, workstation] = lab.nodes.as_mut_slice() else {
            unreachable!();
        };
        let now = 5000;
        let wall = WALL + now / 1000;
        let own = home.id();
        assert_eq!(home.gossip_peers(now).len(), 3);
        let state = &mut home.enrollment.as_mut().unwrap().autonomy;
        state.queue.clear();
        state.next_publish = 10_000;
        state.next_entropy = 10_000;
        state.output = Bucket::new(2, 2);
        assert!(state.output.take(2, now));
        state.prefer_repair = false;
        state.prefer_node = true;
        state.prefer_own_node = true;
        let before = state.sent;
        let body = state
            .topology
            .node_record(&own, wall, now)
            .unwrap()
            .body
            .clone();
        let link = state
            .topology
            .records(wall, now)
            .into_iter()
            .find(|r| r.id() == own && matches!(r.body, Body::Link { .. }))
            .unwrap();
        home.flood(
            record_key(&link),
            link.encode().unwrap(),
            link.expires,
            FloodSource::Local,
            wall,
            now,
        );
        for peer in [&*work, &*campus, &*workstation] {
            let ticket = &peer.enrollment.as_ref().unwrap().own;
            home.flood(
                Key::Ticket(peer.id()),
                ticket.encode().unwrap(),
                ticket.claims.expires,
                FloodSource::Repair,
                wall,
                now,
            );
            let prior = home
                .enrollment
                .as_ref()
                .unwrap()
                .autonomy
                .topology
                .node_record(&peer.id(), wall, now)
                .unwrap();
            let signed = Record::sign(
                prior.body.clone(),
                &peer.identity,
                peer.trust.network,
                prior.sequence + 1,
                wall,
                wall + 30,
            )
            .unwrap();
            home.receive_autonomy(peer.id(), &signed.encode().unwrap(), wall, now)
                .unwrap();
        }
        home.publish_record(body, wall, now).unwrap();
        let sequence = home.current_local_publication(now).unwrap();
        let pending_repairs = |node: &Node| {
            node.enrollment
                .as_ref()
                .unwrap()
                .autonomy
                .queue
                .iter()
                .filter(|flood| flood.repair)
                .map(|flood| flood.targets.len())
                .sum::<usize>()
        };
        let repairs_before = pending_repairs(home);
        for tick in (5500..=9000).step_by(500) {
            let wall = WALL + tick / 1000;
            home.autonomy_tick(wall, tick).unwrap();
            for peer in [&mut *work, &mut *campus, &mut *workstation] {
                peer.poll(wall, tick).unwrap();
            }
        }
        assert_eq!(home.enrollment.as_ref().unwrap().autonomy.sent - before, 8);
        assert_eq!(repairs_before - pending_repairs(home), 4);
        let refreshed = home
            .local_node_gossip_events(Some(sequence))
            .find(|event| event.stage == "udp_sent")
            .expect("the forwarded Node backlog consumed every fresh Node turn");
        assert!(
            home.node_gossip_events()
                .any(|event| event.stage == "udp_sent"
                    && event.origin != own
                    && event.at_ms > refreshed.at_ms)
        );
        let peer = [work, campus, workstation]
            .into_iter()
            .find(|peer| peer.id() == refreshed.neighbor)
            .unwrap();
        assert_eq!(
            peer.enrollment
                .as_ref()
                .unwrap()
                .autonomy
                .topology
                .node_record(&own, WALL + 9, 9000)
                .map(|record| record.sequence),
            Some(sequence),
            "recipient did not apply the signed Home announcement; drops {:?}",
            peer.stats.drop_reasons,
        );
    }

    #[test]
    fn own_announcement_status_distinguishes_a_pending_target_from_a_udp_send() {
        let mut lab = Lab::new(2);
        lab.pump(0, 5000);
        let [node, peer] = lab.nodes.as_mut_slice() else {
            unreachable!();
        };
        let own = node.id();
        let destination = peer.id();
        let now = 5000;
        let wall = WALL + now / 1000;
        let state = &mut node.enrollment.as_mut().unwrap().autonomy;
        state.queue.clear();
        state.manual_punch_peers.insert(destination);
        state.next_publish = 10_000;
        state.next_entropy = 10_000;
        let body = state
            .topology
            .node_record(&own, wall, now)
            .unwrap()
            .body
            .clone();
        node.publish_record(body.clone(), wall, now).unwrap();
        let sequence = node.current_local_publication(now).unwrap();
        assert!(node.local_node_gossip_pending().eq([&destination]));
        let mut peers = node.local_node_gossip_events(Some(sequence));
        let queued = peers.next().unwrap();
        assert_eq!(
            (queued.neighbor, queued.stage, queued.message_id),
            (destination, "queued", None)
        );
        assert_eq!(peers.count(), 0);

        node.autonomy_tick(wall, now).unwrap();
        assert_eq!(node.local_node_gossip_pending().count(), 0);
        let sent = node
            .local_node_gossip_events(Some(sequence))
            .next()
            .unwrap();
        assert_eq!((sent.neighbor, sent.stage), (destination, "udp_sent"));
        assert!(sent.message_id.is_some());
        peer.poll(wall, now).unwrap();
        assert!(peer.node_gossip_events().any(|event| {
            event.stage == "received"
                && event.message_id == sent.message_id
                && event.error.is_none()
        }));

        // The fixture marks a live address with no matching socket family. No packet is sent.
        let neighbor = node.transports.neighbors.get_mut(&destination).unwrap();
        let address = "[::1]:1".parse().unwrap();
        neighbor.validated = BTreeMap::from([((0, address), now + 1000)]);
        neighbor.endpoints = BTreeSet::from([address]);
        node.publish_record(body, wall, now).unwrap();
        let before = node.stats.udp_sent_frames;
        let fresh = node.current_local_publication(now).unwrap();
        assert_ne!(fresh, sequence);
        node.autonomy_tick(wall, now).unwrap();
        assert_eq!(node.stats.udp_sent_frames, before);
        assert_eq!(node.local_node_gossip_pending().count(), 0);
        let mut events = node.local_node_gossip_events(Some(fresh));
        let failed = events.next().unwrap();
        assert_eq!(failed.neighbor, destination);
        assert_eq!(failed.stage, "send_failed");
        assert_eq!(failed.error, Some("SOCKET_FAMILY_MISMATCH"));
        assert_eq!(failed.message_id, None);
        assert_eq!(events.count(), 0);
    }

    #[test]
    fn native_dynamic_peer_does_not_consume_an_attempt_before_a_public_offer() {
        let mut lab = Lab::new(3);
        lab.pump(0, 5000);
        let [home, node, remote] = lab.nodes.as_mut_slice() else {
            unreachable!()
        };
        let (wall, now) = (WALL + 5, 5000);
        let peer = remote.id();
        let address = "11.0.0.4:49000".parse().unwrap();
        node.mark_down(peer, wall, now);
        node.path_runtime.routes.insert(peer, home.id());
        crate::permit::tests::with_synthetic_native_spec(
            node,
            &[home.identity.public(), remote.identity.public()],
            |spec| {
                spec.discovery_peers = true;
            },
            |node| {
                let permit = node.native_io.native.as_ref().unwrap().core().clone();
                let e = node.enrollment.as_mut().unwrap();
                e.autonomy.directory = Directory::new_native(permit).unwrap();
                e.autonomy
                    .directory
                    .update(
                        HintUpdate {
                            peer,
                            sequence: 2,
                            expires: wall + 30,
                            hints: vec![EndpointHint {
                                address,
                                priority: 0,
                                transport: TransportKind::Udp4,
                            }],
                        },
                        &e.members,
                        wall,
                        now,
                    )
                    .unwrap();
                let signed = node.signer.remaining();
                node.discover_peers(wall, now).unwrap();
                assert_eq!(
                    node.signer.remaining(),
                    signed,
                    "no request signed before a viable offer"
                );
                let own = node.id();
                let e = node.enrollment.as_mut().unwrap();
                assert_eq!(
                    e.autonomy.directory.next_attempt(now),
                    Some((peer, address)),
                    "the first attempt is still available"
                );
                let mut body = e
                    .autonomy
                    .topology
                    .node_record(&own, wall, now)
                    .unwrap()
                    .body
                    .clone();
                let Body::Node {
                    ref mut endpoints, ..
                } = body
                else {
                    unreachable!()
                };
                endpoints.push(EndpointHint {
                    address: "11.0.0.5:49000".parse().unwrap(),
                    priority: 0,
                    transport: TransportKind::Udp4,
                });
                node.publish_record(body, wall, now).unwrap();
                assert!(!node.wait_for_native_punch_offer(wall, now));
            },
        );
    }

    #[test]
    fn deferred_initiator_can_dial_at_deadline_without_spending_an_early_attempt() {
        let mut identities = [Identity::generate().unwrap(), Identity::generate().unwrap()];
        identities.sort_by_key(Identity::id);
        let mut lab =
            Lab::with_identities_and_bindings(identities, true, Limits::default(), |_| {
                vec!["127.0.0.1:0".parse().unwrap()]
            });
        let peer = lab.nodes[0].id();
        let node = &mut lab.nodes[1];
        assert!(node.id() > peer);
        let state = &mut node.enrollment.as_mut().unwrap().autonomy;
        assert!(state.bootstrap.remove(&peer));
        state.dial_after.insert(peer, 1_000);

        node.discover_peers(WALL, 999).unwrap();
        assert!(node.session_engine.handshakes.is_empty());
        node.discover_peers(WALL + 1, 1_000).unwrap();
        assert!(
            node.session_engine
                .handshakes
                .values()
                .any(|h| h.peer == peer && h.initiator)
        );
    }

    #[test]
    fn native_dial_failure_stops_discovery_without_reinserting_work() {
        let mut lab = Lab::new(2);
        let peer = lab.nodes[0].id();
        let public = lab.nodes[0].identity.public();
        let node = &mut lab.nodes[1];
        let bound = node.addresses().unwrap()[0];
        let sent = (node.stats.udp_sent_frames, node.stats.tcp_sent_frames);
        crate::permit::tests::with_synthetic_native(node, &[public], |node| {
            let permit = node.native_io.native.as_ref().unwrap().core().clone();
            let state = &mut node.enrollment.as_mut().unwrap().autonomy;
            state.directory = Directory::new_native(permit).unwrap();
            state.bootstrap.insert(peer);
            let e = node.enrollment.as_mut().unwrap();
            e.autonomy
                .directory
                .update(
                    HintUpdate {
                        peer,
                        sequence: 2,
                        expires: WALL + 30,
                        hints: vec![EndpointHint {
                            address: "192.0.2.3:49000".parse().unwrap(),
                            transport: TransportKind::Udp4,
                            priority: 0,
                        }],
                    },
                    &e.members,
                    WALL,
                    0,
                )
                .unwrap();
            assert_eq!(e.autonomy.directory.resources(), (1, 1));
            let dials = e.autonomy.dials;
            let remaining = node.signer.remaining();
            let pending: std::collections::BTreeSet<_> = node.pending.keys().copied().collect();
            let result = node.native_operation(|node| {
                // The real handshake signs a request, then rejects the non-native local FD.
                let result = node.discover_peers(WALL, 0);
                assert!(result.is_err());
                let e = node.enrollment.as_ref().expect("deferred metadata");
                assert_eq!(e.autonomy.dials, dials);
                assert_eq!(node.signer.remaining(), remaining - 1);
                assert_eq!(
                    node.pending
                        .keys()
                        .copied()
                        .collect::<std::collections::BTreeSet<_>>(),
                    pending
                );
                assert!(
                    node.session_engine.handshakes.is_empty(),
                    "failed dial must not become half-open"
                );
                result
            });
            assert!(result.is_err());
        });
        crate::permit::tests::assert_closed(node, bound, sent);
    }

    #[test]
    fn native_flood_send_failure_stops_with_remaining_targets_owned_by_outer_operation() {
        let mut lab = Lab::new(2);
        lab.pump(0, 1000);
        let public = lab.nodes[1].identity.public();
        let peer = lab.nodes[1].id();
        let node = &mut lab.nodes[0];
        assert!(node.gossip_peers(1000).contains(&peer));
        let bound = node.addresses().unwrap()[0];
        let sent = (node.stats.udp_sent_frames, node.stats.tcp_sent_frames);
        let errors = node.stats.control_errors;
        let state = &mut node.enrollment.as_mut().unwrap().autonomy;
        state.next_publish = 10_000;
        state.next_entropy = 10_000;
        state.queue.clear();
        state.queue.push_back(Flood {
            key: Key::Ticket(peer),
            bytes: vec![1, 2, 3],
            targets: VecDeque::from([peer, peer]),
            expires: WALL + 30,
            deadline: 30_000,
            repair: false,
        });
        let before = state.sent;
        crate::permit::tests::with_synthetic_native(node, &[public], |node| {
            let result = node.native_operation(|node| {
                let result = node.autonomy_tick(WALL + 1, 1000);
                assert!(result.is_err());
                assert_eq!(
                    node.stats.control_errors,
                    errors + 1,
                    "flood send error branch"
                );
                let state = &node
                    .enrollment
                    .as_ref()
                    .expect("deferred metadata")
                    .autonomy;
                assert_eq!(state.sent, before);
                assert_eq!(state.queue.len(), 1);
                assert_eq!(state.queue[0].targets.len(), 1, "only one send attempted");
                result
            });
            assert!(result.is_err());
        });
        crate::permit::tests::assert_closed(node, bound, sent);
    }

    #[test]
    fn bootstrap_only_nodes_discover_peers_and_confirm_real_bilateral_links_without_paths() {
        let mut lab = Lab::new(3);
        lab.pump(0, 5000);
        for n in &lab.nodes {
            let g = n.mesh_topology(WALL + 5, 5000).unwrap();
            assert_eq!(
                g.nodes.len(),
                3,
                "node={:?} resources={:?} stats={:?}",
                n.id(),
                n.autonomy_resources(),
                n.stats
            );
            assert_eq!(g.links.len(), 3, "graph={g:?} stats={:?}", n.stats);
            assert_eq!(n.resources().paths, 0);
            assert_eq!(n.resources().labels, 0);
            assert_eq!(n.session_count(), 0);
            assert!(n.autonomy_resources().unwrap().sent > 0);
            assert!(
                n.resources().responses < 40,
                "Gossip never needs an ACK/response cache slot"
            );
        }
        let a = lab.nodes[1].id();
        let b = lab.nodes[2].id();
        let ae = lab.nodes[1].neighbor_epoch(b).unwrap();
        let be = lab.nodes[2].neighbor_epoch(a).unwrap();
        assert_eq!(
            lab.nodes[1].session_engine.hop_keys[&(b, ae)].hash,
            lab.nodes[2].session_engine.hop_keys[&(a, be)].hash
        );
    }
    #[test]
    fn dualstack_bootstrap_dead_first_ipv4_pin_still_validates_the_live_ipv6_pin() {
        let mut lab = Lab::dual(2);
        let root = lab.nodes[0].id();
        let pinned = lab.nodes[1]
            .enrollment
            .as_ref()
            .expect("enabled")
            .autonomy
            .seeds[&root]
            .clone();
        assert!(
            pinned.iter().any(SocketAddr::is_ipv4) && pinned.iter().any(SocketAddr::is_ipv6),
            "fixture pins both families, actual {pinned:?}"
        );
        // Keep the real IPv4 descriptor and its port alive but out of the poll list, so every
        // IPv4 reply lands in a socket nothing ever reads.
        let index = lab.nodes[0]
            .transports
            .sockets
            .iter()
            .position(|socket| socket.local_addr().is_ok_and(|local| local.is_ipv4()))
            .expect("dual-stack lab binds one IPv4 socket per node");
        let dead_v4 = lab.nodes[0]
            .transports
            .sockets
            .remove(index)
            .expect("IPv4 socket");
        let end = 19_500;
        lab.pump(0, 0);
        assert!(lab.nodes[1].session_engine.handshakes.values().any(|h| {
            h.mode == Mode::NeighborAuth
                && h.peer == root
                && h.address.is_some_and(|address| address.is_ipv4())
        }));
        lab.pump(25, end);
        let leaf = &lab.nodes[1];
        let root_node = &lab.nodes[0];
        let leaf_v6 = leaf.transports.neighbors[&root]
            .validated
            .iter()
            .filter(|(_, until)| **until > end)
            .any(|((socket, address), _)| {
                address.is_ipv6()
                    && leaf.transports.sockets[*socket]
                        .local_addr()
                        .is_ok_and(|local| local.is_ipv6())
            });
        let root_v6 = root_node.transports.neighbors[&leaf.id()]
            .validated
            .iter()
            .filter(|(_, until)| **until > end)
            .any(|((socket, address), _)| {
                address.is_ipv6()
                    && root_node.transports.sockets[*socket]
                        .local_addr()
                        .is_ok_and(|local| local.is_ipv6())
            });
        assert!(
            leaf_v6 && root_v6,
            "the live IPv6 pin never authenticated: leaf={leaf_v6} root={root_v6} half_open={} dials={:?} stats={:?}",
            leaf.session_engine
                .handshakes
                .values()
                .filter(|h| h.peer == root)
                .count(),
            leaf.enrollment.as_ref().map(|e| e.autonomy.dials),
            leaf.stats
        );
        // The existing busy guard is untouched: one NeighborAuth attempt per peer, ever.
        assert!(
            leaf.session_engine
                .handshakes
                .values()
                .filter(|h| h.mode == Mode::NeighborAuth && h.peer == root)
                .count()
                <= 1
        );
        // An authenticated tuple, not merely a returned directory candidate.
        let epoch = leaf
            .neighbor_epoch(root)
            .expect("an authenticated IPv6 tuple installs its Hop epoch");
        assert!(leaf.session_engine.hop_keys.contains_key(&(root, epoch)));
        let mut buffer = [0u8; 1200];
        assert!(
            dead_v4.recv_from(&mut buffer).is_ok(),
            "the IPv4 pin has to be a real attempt first: stats={:?}",
            leaf.stats
        );
    }
    #[test]
    fn failed_bootstrap_dial_records_the_error_without_granting_new_attempts() {
        let mut lab = Lab::dual(2);
        let root = lab.nodes[0].id();
        // Neither parked socket is polled: IPv4 times out, then IPv6 has no local socket.
        let _dead_v4 = lab.nodes[0].transports.sockets.remove(0);
        let _missing_v6 = lab.nodes[1].transports.sockets.remove(1);
        lab.pump(0, 10_500);
        let leaf = &lab.nodes[1];
        assert_eq!(leaf.stats.control_errors, 1);
        assert_eq!(leaf.stats.last_drop, Some(DropReason::Other));
        assert_eq!(leaf.stats.drop_reasons.get(&DropReason::Other), Some(&1));
        assert_eq!(leaf.enrollment.as_ref().unwrap().autonomy.dials, 1);
        assert!(
            !leaf
                .session_engine
                .handshakes
                .values()
                .any(|h| h.peer == root)
        );
    }

    #[test]
    fn cached_records_repair_a_lost_initial_node_flood_without_a_new_signed_version() {
        let mut lab = Lab::new(3);
        let b = lab.nodes[2].id();
        let mut dropped = 0;
        for now in (0..=3000).step_by(25) {
            for _ in 0..4 {
                lab.nodes[0].poll(WALL + now / 1000, now).unwrap();
                lab.nodes[2].poll(WALL + now / 1000, now).unwrap();
                let a = &mut lab.nodes[1];
                a.enrollment_tick(WALL + now / 1000, now).unwrap();
                let mut buf = [0; 1200];
                while let Ok((len, src)) = a.transports.sockets[0].recv_from(&mut buf) {
                    let discard = bee_wire::envelope::SignedFrame::decode(&buf[..len], 1200)
                        .ok()
                        .and_then(|f| Payload::decode(f.header.message_type, f.payload).ok())
                        .and_then(|p| {
                            if let Payload::Autonomy { record } = p {
                                Record::decode(&record).ok()
                            } else {
                                None
                            }
                        })
                        .is_some_and(|r| r.id() == b && matches!(r.body, Body::Node { .. }));
                    if discard {
                        dropped += 1;
                    } else if let Err(error) =
                        a.datagram(src, &mut buf[..len], WALL + now / 1000, now, true)
                    {
                        a.record_drop(error);
                    }
                }
                a.poll(WALL + now / 1000, now).unwrap();
            }
        }
        assert!(dropped > 0);
        assert!(
            !lab.nodes[1]
                .mesh_topology(WALL + 3, 3000)
                .unwrap()
                .nodes
                .contains_key(&b)
        );
        let sequence = lab.nodes[2]
            .enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .topology
            .records(WALL + 3, 3000)
            .into_iter()
            .find(|r| r.id() == b && matches!(r.body, Body::Node { .. }))
            .unwrap()
            .sequence;
        lab.pump(3025, 9000);
        let e = lab.nodes[1].enrollment.as_ref().unwrap();
        assert!(
            e.autonomy
                .topology
                .snapshot(&e.members, WALL + 9, 9000)
                .nodes
                .contains_key(&b)
        );
        assert!(
            e.autonomy
                .topology
                .records(WALL + 9, 9000)
                .iter()
                .any(|r| r.id() == b
                    && matches!(r.body, Body::Node { .. })
                    && r.sequence == sequence)
        );
    }
    #[test]
    fn discovered_peers_continue_gossip_after_the_only_bootstrap_stops_polling() {
        let mut lab = Lab::new(3);
        lab.pump(0, 3000);
        for now in (3025..=35_000).step_by(25) {
            for _ in 0..4 {
                for n in &mut lab.nodes[1..] {
                    n.poll(WALL + now / 1000, now).unwrap();
                }
            }
        }
        for n in &lab.nodes[1..] {
            let graph = n.mesh_topology(WALL + 35, 35_000).unwrap();
            assert_eq!(graph.nodes.len(), 2);
            assert_eq!(graph.links.len(), 1);
        }
    }
    #[test]
    fn authority_revocation_is_relayed_and_old_records_cannot_restore_the_subject() {
        let mut lab = Lab::new(3);
        lab.pump(0, 3000);
        let b = lab.nodes[2].id();
        let old = lab.nodes[2].enrollment.as_ref().unwrap().own.clone();
        let revoke = grant(&lab.root, old.claims.subject, 2, true);
        lab.nodes[0]
            .publish_member_ticket(revoke, WALL + 3, 3000)
            .unwrap();
        lab.pump(3025, 6500);
        for n in &lab.nodes[..2] {
            assert!(n.trust.member(&b).is_err(), "stats={:?}", n.stats);
            assert!(
                !n.mesh_topology(WALL + 6, 6500)
                    .unwrap()
                    .nodes
                    .contains_key(&b)
            );
            assert!(n.neighbor_epoch(b).is_none());
        }
        assert!(
            lab.nodes[1]
                .admit_member_ticket(old, WALL + 6, 6500)
                .is_err()
        );
        assert!(lab.nodes[2].session_engine.hop_preferred.is_empty());
    }
    #[test]
    fn unpossessed_authority_grants_are_only_relay_material_not_membership() {
        let mut lab = Lab::new(2);
        lab.pump(0, 1500);
        let identity = Identity::generate().unwrap();
        let id = identity.id();
        let t = grant(&lab.root, identity.public(), 1, false);
        lab.nodes[0]
            .publish_member_ticket(t, WALL + 1, 1500)
            .unwrap();
        lab.pump(1525, 2500);
        for n in &lab.nodes {
            assert!(n.trust.member(&id).is_err());
            assert!(n.enrollment.as_ref().unwrap().members.ticket(&id).is_none());
            assert!(
                n.enrollment
                    .as_ref()
                    .unwrap()
                    .autonomy
                    .tickets
                    .contains_key(&id)
            );
        }
    }
    #[test]
    fn a_signed_rumor_and_a_valid_authority_ticket_still_need_the_subject_signature() {
        let mut lab = Lab::new(2);
        lab.pump(0, 1500);
        let peer = lab.nodes[0].id();
        let target = lab.nodes[1].id();
        let stranger = Identity::generate().unwrap();
        let t = grant(&lab.root, stranger.public(), 1, false);
        let mut r = Record::sign(
            Body::Node {
                noise_static: [1; 32],
                boot: [2; 16],
                features: 0,
                relay: true,
                ticket: t.encode().unwrap(),
                endpoints: vec![],
            },
            &stranger,
            [7; 6],
            1,
            WALL + 1,
            WALL + 21,
        )
        .unwrap();
        r.signature[0] ^= 1;
        let members = lab.nodes[1].member_count();
        lab.nodes[0]
            .send_new(
                target,
                target,
                &Payload::Autonomy {
                    record: r.encode().unwrap(),
                },
                WALL + 1,
                1500,
            )
            .unwrap();
        lab.nodes[1].poll(WALL + 1, 1500).unwrap();
        assert_eq!(lab.nodes[1].member_count(), members);
        assert!(lab.nodes[1].trust.member(&stranger.id()).is_err());
        // A third-party wrapper may be verified, but it is not the direct carrier signer.
        let endpoint = lab.nodes[1]
            .udp_endpoint(peer, lab.nodes[0].addresses().unwrap()[0])
            .unwrap();
        let e = bee_core::control::Envelope {
            id: [1; 16],
            origin: stranger.id(),
            recipient: target,
            sequence: 1,
            issued: WALL,
            expires: WALL + 30,
            hop_limit: 8,
            payload: Payload::Autonomy {
                record: r.encode().unwrap(),
            },
        };
        assert!(matches!(
            lab.nodes[1].control_at(&e, peer, (endpoint, false), &[], WALL + 1, 1500),
            Err(Error::Rpc(bee_core::RpcFailure::NotAuthorized))
        ));
    }
    #[test]
    fn cached_revision_five_prevents_intermediate_revision_three_from_rolling_back_authority() {
        let mut lab = Lab::new(3);
        lab.pump(0, 2000);
        let subject = lab.nodes[2].id();
        let old = lab.nodes[2].enrollment.as_ref().unwrap().own.clone();
        let mut claims = old.claims.clone();
        claims.revision = 5;
        claims.relay = false;
        let latest = Ticket::sign(claims.clone(), &lab.root).unwrap();
        lab.nodes[0]
            .publish_member_ticket(latest, WALL + 2, 2000)
            .unwrap();
        claims.revision = 3;
        claims.relay = true;
        let intermediate = Ticket::sign(claims, &lab.root).unwrap();
        assert!(matches!(
            lab.nodes[0].admit_member_ticket(intermediate.clone(), WALL + 2, 2000),
            Err(Error::Rpc(RpcFailure::StaleRevision))
        ));
        let record = Record::sign(
            Body::Node {
                noise_static: [3; 32],
                boot: [4; 16],
                features: 0,
                relay: true,
                ticket: intermediate.encode().unwrap(),
                endpoints: vec![],
            },
            &lab.nodes[2].identity,
            [7; 6],
            100_000,
            WALL + 2,
            WALL + 22,
        )
        .unwrap();
        let ingress = lab.nodes[1].id();
        assert!(matches!(
            lab.nodes[0].receive_autonomy(ingress, &record.encode().unwrap(), WALL + 2, 2000),
            Err(Error::Rpc(RpcFailure::StaleRevision))
        ));
        assert!(lab.nodes[0].trust.member(&subject).is_err());
        assert_eq!(
            lab.nodes[0]
                .enrollment
                .as_ref()
                .unwrap()
                .members
                .ticket(&subject)
                .unwrap()
                .claims
                .revision,
            1
        );
        assert_eq!(
            lab.nodes[0].enrollment.as_ref().unwrap().autonomy.tickets[&subject]
                .claims
                .revision,
            5
        );
    }
    #[test]
    fn stale_signed_boot_record_cannot_retire_the_current_boot_before_replay_rejection() {
        let mut lab = Lab::new(3);
        lab.pump(0, 2000);
        let b = lab.nodes[2].id();
        let ingress = lab.nodes[1].id();
        let prior = lab.nodes[0]
            .enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .topology
            .records(WALL + 2, 2000)
            .into_iter()
            .find(|r| r.id() == b && matches!(r.body, Body::Node { .. }))
            .unwrap();
        let mut body = prior.body.clone();
        if let Body::Node { boot, .. } = &mut body {
            *boot = [19; 16];
        }
        let fresh = Record::sign(
            body,
            &lab.nodes[2].identity,
            [7; 6],
            100_000,
            WALL + 2,
            WALL + 22,
        )
        .unwrap();
        lab.nodes[0]
            .receive_autonomy(ingress, &fresh.encode().unwrap(), WALL + 2, 2000)
            .unwrap();
        assert_eq!(
            lab.nodes[0].mesh_topology(WALL + 2, 2000).unwrap().nodes[&b].boot,
            [19; 16]
        );
        assert!(matches!(
            lab.nodes[0].receive_autonomy(ingress, &prior.encode().unwrap(), WALL + 2, 2000),
            Err(Error::Sequence(bee_core::SequenceError::StaleSequence))
        ));
        assert_eq!(
            lab.nodes[0].mesh_topology(WALL + 2, 2000).unwrap().nodes[&b].boot,
            [19; 16]
        );
    }
    #[test]
    fn pending_authority_floor_survives_reopen_without_granting_until_subject_proof() {
        let mut lab = Lab::new(3);
        lab.pump(0, 1500);
        let peer = lab.nodes[2].id();
        let mut claims = lab.nodes[2].enrollment.as_ref().unwrap().own.claims.clone();
        claims.revision = 5;
        claims.relay = false;
        let latest = Ticket::sign(claims.clone(), &lab.root).unwrap();
        lab.nodes[0]
            .publish_member_ticket(latest.clone(), WALL + 1, 1500)
            .unwrap();
        let old = lab.nodes.remove(0);
        let own = old.enrollment.as_ref().unwrap().own.clone();
        let Node {
            identity,
            enrollment,
            management_plane,
            ..
        } = old;
        let management = enrollment.as_ref().unwrap().management_config.clone();
        drop((enrollment, management_plane));
        let mut reopened = Node::bind_member(
            identity,
            Config {
                ticket: own,
                authorities: vec![lab.root.public()],
                sequence_file: lab.dir.join("0"),
                management,
            },
            &["127.0.0.1:0".parse().unwrap()],
            Limits::default(),
            WALL + 1,
            0,
        )
        .unwrap();
        assert!(reopened.trust.member(&peer).is_err());
        assert!(
            reopened
                .enrollment
                .as_ref()
                .unwrap()
                .members
                .get(&peer, WALL + 1, 0)
                .is_err()
        );
        assert_eq!(
            reopened
                .enrollment
                .as_ref()
                .unwrap()
                .members
                .ticket(&peer)
                .unwrap()
                .claims
                .revision,
            5
        );
        reopened.poll(WALL + 1, 1).unwrap();
        claims.revision = 3;
        claims.relay = true;
        let stale = Ticket::sign(claims, &lab.root).unwrap();
        assert!(matches!(
            reopened.admit_member_ticket(stale, WALL + 1, 2),
            Err(Error::Rpc(RpcFailure::StaleRevision))
        ));
        assert!(reopened.admit_member_ticket(latest, WALL + 1, 2).unwrap());
        assert!(!reopened.trust.member(&peer).unwrap().relay);
        assert!(reopened.neighbor_epoch(peer).is_none());
    }
    #[test]
    fn expired_pinned_bootstrap_waits_for_retained_attempt_history_before_reseeding() {
        let mut lab = Lab::new(2);
        let peer = lab.nodes[0].id();
        let address = lab.nodes[0].addresses().unwrap()[0];
        let node = &mut lab.nodes[1];
        let enrollment = node.enrollment.as_mut().unwrap();
        let state = &mut enrollment.autonomy;
        state
            .directory
            .update(
                HintUpdate {
                    peer,
                    sequence: 99,
                    expires: WALL + 1,
                    hints: vec![EndpointHint {
                        address,
                        transport: TransportKind::Udp4,
                        priority: 0,
                    }],
                },
                &enrollment.members,
                WALL,
                0,
            )
            .unwrap();
        assert_eq!(state.directory.next_attempt(0), Some((peer, address)));
        state.directory.expire(1000);
        let before = (node.stats.udp_sent_frames, node.signer.remaining());
        node.reseed_bootstrap(WALL + 1, 1000);
        let state = &mut node.enrollment.as_mut().unwrap().autonomy;
        assert_eq!(state.directory.resources(), (1, 1));
        assert!(state.directory.current(&peer, 1000).is_none());
        state.directory.expire(26_000);
        assert_eq!(state.directory.resources(), (0, 0));
        node.reseed_bootstrap(WALL + 26, 26_000);
        let (sequence, hints) = node
            .enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .directory
            .current(&peer, 26_000)
            .unwrap();
        assert_eq!(sequence, 1);
        assert_eq!(hints[0].address, address);
        assert_eq!(
            (node.stats.udp_sent_frames, node.signer.remaining()),
            before
        );
    }

    #[test]
    fn colliding_private_tuple_is_not_identity_and_never_becomes_a_local_dial_target() {
        let stranger = Identity::generate().unwrap();
        let mut lab =
            Lab::with_prepared_management(2, true, Limits::default(), |root, identities, dir| {
                let state = Lab::management_state(
                    root,
                    identities,
                    true,
                    [bee_core::management::Action::AddMember(
                        bee_core::management::AddMember {
                            group: None,
                            node: stranger.id(),
                            expires: bee_core::management::PERMANENT,
                            relay: true,
                            data: true,
                        },
                    )],
                );
                Lab::management_configs(root, identities, dir, &state)
            });
        lab.pump(0, 1000);
        let ingress = lab.nodes[1].id();
        let ticket = grant(&lab.root, stranger.public(), 1, false);
        let own = lab.nodes[0].addresses().unwrap()[0];
        let record = Record::sign(
            Body::Node {
                noise_static: [3; 32],
                boot: [4; 16],
                features: 0,
                relay: true,
                ticket: ticket.encode().unwrap(),
                endpoints: vec![EndpointHint {
                    address: own,
                    transport: TransportKind::Udp4,
                    priority: 0,
                }],
            },
            &stranger,
            [7; 6],
            1,
            WALL + 1,
            WALL + 21,
        )
        .unwrap();
        lab.nodes[0]
            .receive_autonomy(ingress, &record.encode().unwrap(), WALL + 1, 1000)
            .unwrap();
        assert!(
            lab.nodes[0]
                .mesh_topology(WALL + 1, 1000)
                .unwrap()
                .nodes
                .contains_key(&stranger.id())
        );
        assert!(lab.nodes[0].neighbor_epoch(stranger.id()).is_none());
        let exclude = BTreeSet::from([lab.nodes[0].id(), ingress]);
        let next = lab.nodes[0]
            .enrollment
            .as_mut()
            .unwrap()
            .autonomy
            .directory
            .next_attempt_excluding(1000, &exclude);
        assert!(next.is_none());
    }
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) mod native_tests {
    use super::*;
    use bee_core::native::{
        Endpoint, Group, Host, HostBinding, Interface, Limits, Pins, Protocol, Spec,
    };
    use std::time::{SystemTime, UNIX_EPOCH};

    pub(crate) fn permit() -> NativePermit {
        permit_with_control_rate(1)
    }
    fn permit_with_control_rate(rate: u16) -> NativePermit {
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let spec = Spec {
            network_id: [1; 6],
            local_node_id: bee_core::identity::node_id(&[2; 32]),
            pins: Some(Pins {
                source: [3; 32],
                review: [4; 32],
                authorization: [5; 32],
            }),
            created_at: Some(wall),
            expires_at: Some(wall + 900),
            hosts: vec![HostBinding {
                host: Host::new("local").unwrap(),
                public_key: [2; 32],
                group: Group::new("local").unwrap(),
            }],
            interfaces: vec![Interface {
                name: "eth0".into(),
                index: 2,
                addresses: vec!["192.0.2.1".parse().unwrap()],
            }],
            allowed_endpoints: vec![Endpoint {
                host: Host::new("local").unwrap(),
                protocol: Protocol::Udp,
                address: "192.0.2.1:4000".parse().unwrap(),
            }],
            listeners: vec![],
            limits: Limits {
                max_connections: 1,
                max_bytes_per_second: 1024,
                control_objects_per_second: rate,
            },
            cleanup_id: Some([6; 16]),
            public_dht: false,
            discovery_peers: false,
            gateway_mapping: None,
        };
        NativePermit::authorize(spec.clone(), &spec).unwrap()
    }

    #[test]
    fn native_gossip_leaves_shared_control_capacity_for_auth_paths_and_probes() {
        for rate in [1, 15, 16, 31, 32] {
            let permit = permit_with_control_rate(rate);
            let mut state = State::new_native([1; 6], permit).unwrap();
            let gossip = usize::from(rate / 16);
            assert!(state.output.take(gossip, 0));
            assert!(
                !state.output.take(1, 0),
                "background burst consumed hard quota {rate}"
            );
            assert!(!state.output.take(1, 499));
            if rate == 32 {
                assert!(state.output.take(1, 500));
                assert!(!state.output.take(1, 500));
            }
        }
        let mut lab = State::new([1; 6]).unwrap();
        assert!(lab.output.take(32, 0));
    }

    #[test]
    fn native_state_checks_network_and_shared_close_without_io() {
        let permit = permit();
        assert!(matches!(
            State::new_native([9; 6], permit.clone()),
            Err(Error::Path(bee_core::PathError::NativeNetworkDenied))
        ));
        // A direct state needs no topology declaration at all, so any network id is accepted.
        assert!(State::new([1; 6]).is_ok());
        assert!(State::new([2; 6]).is_ok());
        let mut state = State::new_native([1; 6], permit.clone()).unwrap();
        assert_eq!(state.topology.resources(), (0, 0));
        assert_eq!(state.directory.resources(), (0, 0));
        assert!(state.queue.is_empty());
        permit.close();
        assert_eq!(state.directory.resources(), (0, 0));
        assert!(state.directory.next_attempt(0).is_none());
        assert!(matches!(
            State::new_native([1; 6], permit),
            Err(Error::Transport(bee_core::TransportError::PolicyClosed))
        ));
    }
}

#[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
#[path = "autonomy/mapping_tests.rs"]
mod mapping_tests;

#[cfg(test)]
#[path = "../tests/support/catalog.rs"]
mod catalog_tests;
