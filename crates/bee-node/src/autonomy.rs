//! Signed public-object flooding over real direct Neighbors; never a Label installer.
use bee_core::RpcFailure;
mod bootstrap;
mod cross_link;
mod gossip;
mod publication;
mod punch;
mod query;
mod reflection;
mod tick;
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
pub(crate) mod tests;

#[cfg(all(test, target_os = "linux"))]
pub(crate) mod native_tests;

#[cfg(all(test, target_os = "linux", feature = "connectivity-mapping"))]
#[path = "autonomy/mapping_tests.rs"]
mod mapping_tests;

#[cfg(test)]
#[path = "../tests/support/catalog.rs"]
mod catalog_tests;
