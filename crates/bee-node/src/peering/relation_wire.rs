//! 关系内成员 UDP 会话：成员凭据认证、独立 Noise 传输和双端访问执法。
//!
//! 该路径直接连接两个网络的最终成员，不经传统动态/静态 Peering 配置。

mod relay;

use relay::{RelayPending, RelayedFlowPin, RelayedSession};

#[cfg(any(target_os = "linux", windows))]
use super::ForwardingSession;
use super::gateway_wire::{self, RouteId};
use crate::Node;
use bee_core::routing::reserved_destination;
use bee_core::{
    Error, NetworkId, NodeId, Result, RpcFailure,
    management::{DISCOVERY_FIELD_CANDIDATES, DISCOVERY_FIELD_MEMBERS},
    packet::{PacketView, parse_quoted_transport},
    peering::{
        authorization::{
            AccessDirection, AccessRequest, ActiveFlow, PROTOCOL_ICMP, PROTOCOL_ICMPV6, PeeringAccessCredential,
            PeeringAccessQuery, PeeringFlowKey, PeeringMemberInfo, PeeringRelationId,
        },
        discovery::{DirectoryRecord, evaluate_discovery},
        relation_link::{
            PeeringMemberCredential, RelationHandshake, RelationHandshakeFrame, RelationProbe, RelationTransport,
            RelationTransportFrame,
        },
    },
};
use bee_path::manager::FlowKey as PathFlowKey;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    net::{IpAddr, SocketAddr},
};

const RELATION_PENDING_LIMIT: usize = 256;
const RELATION_INBOX_LIMIT: usize = 1024;
pub(crate) const RELATION_RENEW_BEFORE_SECS: u64 = 20;
const GATEWAY_RELATION_RENEW_BEFORE_SECS: u64 = 10;
const RELATION_RENEW_RETRY_SECS: u64 = 2;
const PEER_ENDPOINT_LIMIT: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PeerEndpoint {
    socket: usize,
    endpoint: SocketAddr,
    expires: u64,
    gateway: bool,
}

#[derive(Default)]
pub(crate) struct RelationWireState {
    local_credentials: BTreeMap<PeeringRelationId, PeeringMemberCredential>,
    pending: BTreeMap<(PeeringRelationId, SocketAddr, usize), RelationPending>,
    sessions: BTreeMap<(PeeringRelationId, NodeId), RelationSession>,
    renewal_attempts: BTreeMap<(PeeringRelationId, NodeId), u64>,
    direct_attempts: BTreeMap<(PeeringRelationId, NodeId), u64>,
    relayed_pending: BTreeMap<(PeeringRelationId, NodeId), RelayPending>,
    relayed_sessions: BTreeMap<(PeeringRelationId, NodeId), RelayedSession>,
    relayed_flows: BTreeMap<(PeeringRelationId, PathFlowKey), RelayedFlowPin>,
    remote_addresses: BTreeMap<IpAddr, Vec<(PeeringRelationId, NodeId, u64)>>,
    peer_endpoints: BTreeMap<(PeeringRelationId, NodeId), Vec<PeerEndpoint>>,
    forward_routes: BTreeMap<(PeeringRelationId, NodeId), (NodeId, u64)>,
    inbox: VecDeque<(PeeringRelationId, NodeId, Vec<u8>)>,
}

enum PendingRole {
    Initiator { remote: NodeId },
    Responder { remote: NodeId },
}

struct RelationPending {
    handshake: RelationHandshake,
    role: PendingRole,
    local_credential: PeeringMemberCredential,
    local_expires: u64,
    socket_generation: Option<u64>,
    return_authorization: Option<super::directory::ReturnAuthorization>,
    started: u64,
    gateway_route: Option<RouteId>,
}

impl RelationPending {
    fn remote(&self) -> NodeId {
        match &self.role {
            PendingRole::Initiator { remote } | PendingRole::Responder { remote } => *remote,
        }
    }
}

struct RelationSession {
    transport: RelationTransport,
    peer: NodeId,
    local_credential: PeeringMemberCredential,
    peer_credential: PeeringMemberCredential,
    socket: usize,
    socket_generation: Option<u64>,
    address: SocketAddr,
    expires: u64,
    gateway_route: Option<RouteId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RelationTransportBinding {
    /// GRT1 已把路由绑定到具体 Guest；只允许该 Guest 的网关关系会话。
    Gateway { route_id: RouteId, peer: NodeId },
    /// 无封装的物理关系帧：只匹配普通 Member 或已认证的 direct 候选会话。
    Plain,
}

#[derive(Clone, Copy)]
struct PeeringIpAdmission {
    admission: (Option<PeeringRelationId>, Option<PeeringFlowKey>),
    flow: PeeringFlowKey,
    path_flow: PathFlowKey,
    expires: u64,
}

fn socket_generation_matches(generations: &[Option<u64>], socket: usize, generation: Option<u64>) -> bool {
    generation.is_some_and(|generation| generations.get(socket).copied().flatten() == Some(generation))
}

fn unique_plain_transport_key<I>(candidates: I) -> Option<(PeeringRelationId, NodeId)>
where
    I: IntoIterator<Item = ((PeeringRelationId, NodeId), bool)>,
{
    let mut plain = candidates
        .into_iter()
        .filter_map(|(key, gateway_bound)| (!gateway_bound).then_some(key));
    let key = plain.next()?;
    plain.next().is_none().then_some(key)
}

fn renewal_attempt_allowed(
    attempts: &BTreeMap<(PeeringRelationId, NodeId), u64>,
    relation: PeeringRelationId,
    peer: NodeId,
    wall: u64,
) -> bool {
    !attempts
        .get(&(relation, peer))
        .is_some_and(|started| wall.saturating_sub(*started) < RELATION_RENEW_RETRY_SECS)
}

fn encode_relation_handshake_frame(relation: PeeringRelationId, peer: NodeId, message: Vec<u8>) -> Result<Vec<u8>> {
    RelationHandshakeFrame {
        relation,
        peer,
        message,
    }
    .encode()
}

fn seal_relation_transport_frame(
    relation: PeeringRelationId,
    transport: &mut RelationTransport,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let sealed = transport.seal(plaintext)?;
    RelationTransportFrame {
        relation,
        nonce: sealed.nonce,
        ciphertext: sealed.ciphertext,
    }
    .encode()
}

impl RelationWireState {
    pub(crate) fn has_pending(&self) -> bool {
        !self.inbox.is_empty()
    }

    #[cfg(all(test, target_os = "linux"))]
    fn test_candidates(&self, relation: PeeringRelationId, peer: NodeId, wall: u64) -> Vec<(usize, SocketAddr)> {
        self.peer_endpoints
            .get(&(relation, peer))
            .map(|entries| {
                entries
                    .iter()
                    .filter(|entry| entry.expires > wall)
                    .map(|entry| (entry.socket, entry.endpoint))
                    .collect()
            })
            .unwrap_or_default()
    }
    /// 仅撤销 Access 用途时清理跨网业务会话、挂起握手和待交付队列，保留目录地址与中继配置。
    pub(crate) fn revoke_access(&mut self, relation: PeeringRelationId) {
        self.pending.retain(|(entry, _, _), _| *entry != relation);
        self.sessions.retain(|(entry, _), _| *entry != relation);
        self.renewal_attempts.retain(|(entry, _), _| *entry != relation);
        self.revoke_relay_access(relation);
        self.forward_routes.retain(|(entry, _), _| *entry != relation);
        self.inbox.retain(|(entry, _, _)| *entry != relation);
    }

    pub(crate) fn local_credential_for_refresh(&self, relation: PeeringRelationId) -> Option<&PeeringMemberCredential> {
        self.local_credentials.get(&relation)
    }

    pub(crate) fn revoke_relation(&mut self, relation: PeeringRelationId) {
        self.local_credentials.remove(&relation);
        self.pending.retain(|(entry, _, _), _| *entry != relation);
        self.sessions.retain(|(entry, _), _| *entry != relation);
        self.renewal_attempts.retain(|(entry, _), _| *entry != relation);
        self.revoke_relay_relation(relation);
        for entries in self.remote_addresses.values_mut() {
            entries.retain(|(entry, _, _)| *entry != relation);
        }
        self.remote_addresses.retain(|_, entries| !entries.is_empty());
        self.peer_endpoints.retain(|(entry, _), _| *entry != relation);
        self.forward_routes.retain(|(entry, _), _| *entry != relation);
        self.inbox.retain(|(entry, _, _)| *entry != relation);
    }

    pub(crate) fn prune(&mut self, wall: u64) {
        self.pending
            .retain(|_, pending| pending.started.saturating_add(10) > wall);
        self.sessions.retain(|_, session| session.expires > wall);
        self.renewal_attempts
            .retain(|_, started| wall.saturating_sub(*started) < RELATION_RENEW_RETRY_SECS);
        self.prune_relay(wall);
        self.peer_endpoints.retain(|_, entries| {
            entries.retain(|entry| entry.expires > wall);
            !entries.is_empty()
        });
        self.forward_routes.retain(|_, (_, expires)| *expires > wall);
    }

    pub(crate) fn register_forward_route(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        forwarder: NodeId,
        expires: u64,
        wall: u64,
    ) {
        if expires <= wall || forwarder == [0; 32] {
            return;
        }
        self.forward_routes.insert((relation, peer), (forwarder, expires));
    }

    pub(crate) fn forward_route(&self, relation: PeeringRelationId, peer: NodeId, wall: u64) -> Option<NodeId> {
        self.forward_routes
            .get(&(relation, peer))
            .filter(|(_, expires)| *expires > wall)
            .map(|(forwarder, _)| *forwarder)
    }

    pub(crate) fn forward_routes_for_relation(
        &self,
        relation: PeeringRelationId,
        wall: u64,
    ) -> Vec<(NodeId, NodeId, u64)> {
        self.forward_routes
            .iter()
            .filter(|((entry, _), (_, expires))| *entry == relation && *expires > wall)
            .map(|((_, peer), (forwarder, expires))| (*peer, *forwarder, *expires))
            .collect()
    }

    pub(crate) fn prune_stale_sessions(&mut self, generations: &[Option<u64>]) {
        self.sessions
            .retain(|_, session| socket_generation_matches(generations, session.socket, session.socket_generation));
        self.pending.retain(|(_, _, socket), pending| {
            pending
                .socket_generation
                .is_none_or(|generation| socket_generation_matches(generations, *socket, Some(generation)))
        });
    }

    pub(crate) fn session_descriptors(
        &self,
        relation: PeeringRelationId,
        wall: u64,
    ) -> Vec<(NodeId, usize, SocketAddr, u64)> {
        self.sessions
            .iter()
            .filter(|((entry_relation, _), session)| *entry_relation == relation && session.expires > wall)
            .map(|((_, peer), session)| (*peer, session.socket, session.address, session.expires))
            .collect()
    }

    pub(crate) fn local_member_credential(
        &self,
        relation: PeeringRelationId,
        wall: u64,
    ) -> Option<PeeringMemberCredential> {
        self.local_credential(relation, wall)
    }

    pub(crate) fn local_credential(&self, relation: PeeringRelationId, wall: u64) -> Option<PeeringMemberCredential> {
        self.local_credentials
            .get(&relation)
            .cloned()
            .filter(|credential| credential.expires > wall)
    }

    /// 将已通过签名校验的目录回复源地址记为单一成员的首选传输提示。目录里公告的候选可能位于 NAT 后，
    /// 到达地址只是未认证传输提示：不记入口验证、不构成已认证回程，后续关系握手仍验证成员身份与凭据。
    pub(crate) fn observe_peer_endpoint(
        &mut self,
        relation: PeeringRelationId,
        node: NodeId,
        socket: usize,
        endpoint: SocketAddr,
        expires: u64,
        wall: u64,
    ) {
        if node == [0; 32] || endpoint.port() == 0 || expires <= wall || reserved_destination(endpoint.ip()) {
            return;
        }
        let entries = self.peer_endpoints.entry((relation, node)).or_default();
        entries.retain(|entry| !(entry.socket == socket && entry.endpoint == endpoint));
        entries.insert(
            0,
            PeerEndpoint {
                socket,
                endpoint,
                expires,
                gateway: false,
            },
        );
        entries.truncate(PEER_ENDPOINT_LIMIT);
    }

    pub(crate) fn needs_member_credential(&self, relation: PeeringRelationId, wall: u64) -> bool {
        !self
            .local_credentials
            .get(&relation)
            .is_some_and(|credential| credential.expires > wall.saturating_add(RELATION_RENEW_BEFORE_SECS))
    }

    pub(crate) fn privacy_provider_endpoints(
        &self,
        relation: PeeringRelationId,
        local: NodeId,
        wall: u64,
    ) -> Vec<(NodeId, usize, SocketAddr)> {
        self.peer_endpoints
            .iter()
            .filter_map(|((entry_relation, peer), entries)| {
                if *entry_relation != relation || *peer == local {
                    return None;
                }
                entries
                    .iter()
                    .find(|entry| entry.expires > wall)
                    .map(|entry| (*peer, entry.socket, entry.endpoint))
            })
            .collect()
    }

    /// 选择需要续签的关系会话。仅由 NodeID 较小一侧发起，避免双方同时握手；
    /// 同一关系/peer 的续期尝试最多每 2 秒发起一次，不修改现有会话期限。
    pub(crate) fn renewal_candidate(
        &mut self,
        relation: PeeringRelationId,
        local: NodeId,
        wall: u64,
        generations: &[Option<u64>],
        gateway_tcp_active: bool,
    ) -> Option<(NodeId, usize, SocketAddr)> {
        // 本侧成员凭据尚未刷新时先用旧会话等待，避免用同一临近到期凭据反复握手。
        let local_credential = self
            .local_credentials
            .get(&relation)
            .filter(|credential| credential.expires > wall.saturating_add(RELATION_RENEW_BEFORE_SECS))?;
        let candidate = self.sessions.iter().find_map(|((entry, peer), session)| {
            let renew_required = if session.gateway_route.is_some() {
                gateway_tcp_active
            } else {
                local < *peer
            };
            if *entry != relation
                || session.expires <= wall
                || !renew_required
                || !socket_generation_matches(generations, session.socket, session.socket_generation)
            {
                return None;
            }
            if !renewal_attempt_allowed(&self.renewal_attempts, relation, *peer, wall) {
                return None;
            }
            let local_changed = *local_credential != session.local_credential;
            let renewal_margin = if session.gateway_route.is_some() {
                GATEWAY_RELATION_RENEW_BEFORE_SECS
            } else {
                RELATION_RENEW_BEFORE_SECS
            };
            let near_expiry = session.expires <= wall.saturating_add(renewal_margin);
            if !local_changed && !near_expiry {
                return None;
            }
            if self.pending.iter().any(|((pending_relation, _, _), pending)| {
                *pending_relation == relation
                    && matches!(pending.role, PendingRole::Initiator { remote } if remote == *peer)
            }) {
                return None;
            }
            Some((*peer, session.socket, session.address))
        })?;
        self.renewal_attempts.insert((relation, candidate.0), wall);
        Some(candidate)
    }

    pub(crate) fn index_credential(
        &mut self,
        credential: &bee_core::peering::authorization::PeeringAccessCredential,
        local: NodeId,
        protected: &BTreeSet<IpAddr>,
    ) {
        let (address, remote) = if credential.target == local {
            (credential.source, credential.subject)
        } else if credential.subject == local {
            (credential.destination, credential.target)
        } else {
            return;
        };
        if reserved_destination(address) || protected.contains(&address) {
            return;
        }
        let entries = self.remote_addresses.entry(address).or_default();
        if let Some(existing) = entries
            .iter_mut()
            .find(|(relation, node, _)| *relation == credential.relation && *node == remote)
        {
            existing.2 = existing.2.max(credential.expires);
        } else {
            entries.push((credential.relation, remote, credential.expires));
        }
    }

    pub(crate) fn index_directory(
        &mut self,
        record: &DirectoryRecord,
        socket_v4: Option<usize>,
        socket_v6: Option<usize>,
        wall: u64,
        protected: &BTreeSet<IpAddr>,
    ) {
        self.index_directory_impl(record, socket_v4, socket_v6, wall, protected, true);
    }

    /// 地址目标查询的回复只补充新增地址，不能清掉原有完整成员视图的地址。
    pub(crate) fn index_directory_targeted(
        &mut self,
        record: &DirectoryRecord,
        socket_v4: Option<usize>,
        socket_v6: Option<usize>,
        wall: u64,
        protected: &BTreeSet<IpAddr>,
    ) {
        self.index_directory_impl(record, socket_v4, socket_v6, wall, protected, false);
    }

    fn index_directory_impl(
        &mut self,
        record: &DirectoryRecord,
        socket_v4: Option<usize>,
        socket_v6: Option<usize>,
        wall: u64,
        protected: &BTreeSet<IpAddr>,
        replace_members: bool,
    ) {
        let expires = record.expires;
        if record.fields & DISCOVERY_FIELD_MEMBERS != 0 {
            if replace_members {
                // 一条完整成员视图替代该关系旧地址；新记录期限变短也不能保留已移除的旧地址。
                for entries in self.remote_addresses.values_mut() {
                    entries.retain(|(relation, node, _)| {
                        *relation != record.relation
                            || record
                                .delegation
                                .as_ref()
                                .is_some_and(|d| d.scope.is_some() && bee_core::identity::node_id(&d.issuer) != *node)
                    });
                }
                self.remote_addresses.retain(|_, entries| !entries.is_empty());
            }
            for member in &record.members {
                for address in &member.addresses {
                    if reserved_destination(*address) || protected.contains(address) {
                        continue;
                    }
                    let entries = self.remote_addresses.entry(*address).or_default();
                    if let Some(existing) = entries
                        .iter_mut()
                        .find(|(relation, node, _)| *relation == record.relation && *node == member.node)
                    {
                        existing.2 = if replace_members {
                            expires
                        } else {
                            existing.2.max(expires)
                        };
                    } else {
                        entries.push((record.relation, member.node, expires));
                    }
                }
            }
        }
        if record.fields & DISCOVERY_FIELD_CANDIDATES != 0 {
            let mut grouped: BTreeMap<(NodeId, bool), Vec<(usize, SocketAddr)>> = BTreeMap::new();
            for candidate in &record.candidates {
                let ipv6 = candidate.endpoint.is_ipv6();
                let socket = if ipv6 { socket_v6 } else { socket_v4 };
                let Some(socket) = socket else {
                    continue;
                };
                let entries = grouped.entry((candidate.node, ipv6)).or_default();
                if entries.len() < PEER_ENDPOINT_LIMIT
                    && !entries.iter().any(|(_, address)| *address == candidate.endpoint)
                {
                    entries.push((socket, candidate.endpoint));
                }
            }
            for ((node, ipv6), endpoints) in grouped {
                let gateway = record
                    .members
                    .iter()
                    .any(|member| member.node == node && member.subject.is_guest());
                let mut entries = self.peer_endpoints.remove(&(record.relation, node)).unwrap_or_default();
                // 同一地址族的新提示替换旧候选；另一地址族的仍在有效期内的候选保留。
                entries.retain(|entry| entry.endpoint.is_ipv6() != ipv6 && entry.expires > wall);
                for (socket, endpoint) in endpoints {
                    if entries.len() < PEER_ENDPOINT_LIMIT && !entries.iter().any(|entry| entry.endpoint == endpoint) {
                        entries.push(PeerEndpoint {
                            socket,
                            endpoint,
                            expires,
                            gateway,
                        });
                    }
                }
                if let Some(session) = self.sessions.get(&(record.relation, node))
                    && !entries.iter().any(|entry| entry.endpoint == session.address)
                {
                    self.sessions.remove(&(record.relation, node));
                }
                self.pending.retain(|(relation, endpoint, _), pending| {
                    if *relation != record.relation {
                        return true;
                    }
                    let remote = match &pending.role {
                        PendingRole::Initiator { remote } | PendingRole::Responder { remote } => *remote,
                    };
                    remote != node || entries.iter().any(|entry| entry.endpoint == *endpoint)
                });
                if !entries.is_empty() {
                    self.peer_endpoints.insert((record.relation, node), entries);
                }
            }
        }
        self.peer_endpoints.retain(|_, entries| {
            entries.retain(|entry| {
                entry.expires > wall
                    && if entry.endpoint.is_ipv6() {
                        socket_v6.is_some()
                    } else {
                        socket_v4.is_some()
                    }
            });
            !entries.is_empty()
        });
    }

    pub(crate) fn protected_underlay_addresses(&self) -> BTreeSet<IpAddr> {
        let mut addresses = BTreeSet::new();
        for entry in self.peer_endpoints.values().flatten() {
            addresses.insert(entry.endpoint.ip());
        }
        for session in self.sessions.values() {
            addresses.insert(session.address.ip());
        }
        for (_, endpoint, _) in self.pending.keys() {
            addresses.insert(endpoint.ip());
        }
        addresses
    }

    pub(crate) fn active_sessions(&self, relation: PeeringRelationId, wall: u64) -> u64 {
        self.sessions
            .iter()
            .filter(|((entry, _), session)| *entry == relation && session.expires > wall)
            .count() as u64
    }

    pub(crate) fn forward_route_count(&self, relation: PeeringRelationId, wall: u64) -> u64 {
        self.forward_routes
            .iter()
            .filter(|((entry, _), (_, expires))| *entry == relation && *expires > wall)
            .count() as u64
    }

    pub(crate) fn peer_candidate_count(&self, relation: PeeringRelationId, wall: u64) -> u64 {
        self.peer_endpoints
            .iter()
            .filter(|((entry, _), _)| *entry == relation)
            .flat_map(|(_, entries)| entries.iter())
            .filter(|entry| entry.expires > wall)
            .count() as u64
    }

    pub(crate) fn remote_address_counts(&self, wall: u64) -> Vec<(IpAddr, usize)> {
        self.remote_addresses
            .iter()
            .filter_map(|(address, entries)| {
                let count = entries.iter().filter(|(_, _, expires)| *expires > wall).count();
                (count > 0).then_some((*address, count))
            })
            .collect()
    }
}

#[cfg(any(target_os = "linux", windows))]
impl Node {
    fn relation_session_credentials_permitted(
        &self,
        relation: PeeringRelationId,
        local_credential: &PeeringMemberCredential,
        peer_credential: &PeeringMemberCredential,
    ) -> Result<()> {
        if self.peering_member_credential_permits_data(relation, local_credential.issuing_network, local_credential)
            && self.peering_member_credential_permits_data(relation, peer_credential.issuing_network, peer_credential)
        {
            Ok(())
        } else {
            Err(Error::Rpc(RpcFailure::PeeringRevoked))
        }
    }

    fn peering_gateway_route_ids(&self, relation: PeeringRelationId, peer: NodeId, wall: u64) -> Vec<RouteId> {
        let Some(state) = self.management_state() else {
            return Vec::new();
        };
        let Some(entry) = state.peering_relation(&relation.bytes()) else {
            return Vec::new();
        };
        let remote_network = entry.relation.remote_network;
        let generation = entry.relation.generation;
        self.peering
            .enforcement
            .credentials_for(relation, remote_network, generation)
            .filter(move |credential| {
                credential.expires > wall
                    && credential.generation == generation
                    && ((credential.subject_identity.is_guest() && credential.subject_identity.id() == peer)
                        || (credential.target_identity.is_guest() && credential.target_identity.id() == peer))
                    && self.peering.enforcement.floors.permits(
                        relation,
                        remote_network,
                        bee_core::peering::authorization::RevocationPurpose::Access,
                        credential.generation,
                        credential.policy_version,
                    )
            })
            .filter_map(|credential| gateway_wire::route_id_for_credential(credential).ok())
            .collect()
    }

    fn peering_gateway_route_id(&self, relation: PeeringRelationId, peer: NodeId, wall: u64) -> Option<RouteId> {
        let state = self.management_state()?;
        let entry = state.peering_relation(&relation.bytes())?;
        let remote_network = entry.relation.remote_network;
        let generation = entry.relation.generation;
        let mut selected: Option<((u64, u64, u64), RouteId)> = None;
        for credential in self
            .peering
            .enforcement
            .credentials_for(relation, remote_network, generation)
        {
            if credential.expires <= wall
                || credential.generation != generation
                || !((credential.subject_identity.is_guest() && credential.subject_identity.id() == peer)
                    || (credential.target_identity.is_guest() && credential.target_identity.id() == peer))
                || !self.peering.enforcement.floors.permits(
                    relation,
                    remote_network,
                    bee_core::peering::authorization::RevocationPurpose::Access,
                    credential.generation,
                    credential.policy_version,
                )
            {
                continue;
            }
            let Ok(route_id) = gateway_wire::route_id_for_credential(credential) else {
                continue;
            };
            let score = (credential.generation, credential.policy_version, credential.expires);
            if selected.is_none_or(|(current, _)| score > current) {
                selected = Some((score, route_id));
            }
        }
        selected.map(|(_, route_id)| route_id)
    }

    /// 按当前出站流匹配到的访问凭据绑定 GRT1 路由，避免同一 Guest 的并发流 PAC 之间
    /// 按 route_id 字典序任取一个。凭据必须仍满足当前策略水位与请求匹配条件。
    fn peering_gateway_flow_route(
        &self,
        relation: PeeringRelationId,
        peer: NodeId,
        packet: &[u8],
        wall: u64,
    ) -> Option<RouteId> {
        let ip = PacketView::parse(packet).ok()?;
        let transport = ip.firewall_related_transport()?;
        let (source_port, destination_port) = transport.ports().unwrap_or((0, 0));
        let request = AccessRequest {
            relation,
            direction: AccessDirection::LocalToRemote,
            initiator: self.id(),
            target: peer,
            initiator_address: ip.source(),
            target_address: ip.destination(),
            protocol: transport.protocol(),
            source_port,
            destination_port,
        };
        let state = self.management_state()?;
        let entry = state.peering_relation(&relation.bytes())?;
        let remote_network = entry.relation.remote_network;
        let generation = entry.relation.generation;
        let routes = self.peering_gateway_route_ids(relation, peer, wall);
        let mut selected: Option<((u64, u64, u64), RouteId)> = None;
        for credential in self
            .peering
            .enforcement
            .credentials_for(relation, remote_network, generation)
        {
            if credential.expires <= wall
                || credential.generation != generation
                || !credential.matches_request(&request, wall)
                || !self.peering.enforcement.floors.permits(
                    relation,
                    remote_network,
                    bee_core::peering::authorization::RevocationPurpose::Access,
                    credential.generation,
                    credential.policy_version,
                )
            {
                continue;
            }
            let Ok(route_id) = gateway_wire::route_id_for_credential(credential) else {
                continue;
            };
            if !routes.contains(&route_id) {
                continue;
            }
            let score = (credential.generation, credential.policy_version, credential.expires);
            if selected.is_none_or(|(current, _)| score > current) {
                selected = Some((score, route_id));
            }
        }
        selected.map(|(_, route_id)| route_id)
    }

    fn peering_gateway_route_allows(
        &self,
        relation: PeeringRelationId,
        peer: NodeId,
        route_id: RouteId,
        wall: u64,
    ) -> bool {
        self.peering_gateway_route_ids(relation, peer, wall).contains(&route_id)
    }

    fn peering_gateway_route_known(
        &self,
        relation: PeeringRelationId,
        peer: NodeId,
        route_id: RouteId,
        wall: u64,
    ) -> bool {
        if self.peering_gateway_route_allows(relation, peer, route_id, wall) {
            return true;
        }
        let wire = &self.peering.enforcement.relation_wire;
        wire.sessions
            .get(&(relation, peer))
            .is_some_and(|session| session.expires > wall && session.gateway_route == Some(route_id))
            || wire.pending.iter().any(|((entry, _, _), pending)| {
                *entry == relation
                    && pending.started.saturating_add(10) > wall
                    && pending.gateway_route == Some(route_id)
                    && matches!(
                        pending.role,
                        PendingRole::Initiator { remote } | PendingRole::Responder { remote } if remote == peer
                    )
            })
    }

    fn peering_gateway_endpoint(
        &self,
        relation: PeeringRelationId,
        peer: NodeId,
        endpoint: SocketAddr,
        wall: u64,
    ) -> bool {
        self.peering
            .enforcement
            .relation_wire
            .peer_endpoints
            .get(&(relation, peer))
            .is_some_and(|entries| {
                entries
                    .iter()
                    .any(|entry| entry.gateway && entry.endpoint == endpoint && entry.expires > wall)
            })
    }

    fn wrap_relation_frame(&self, gateway_route: Option<RouteId>, frame: &[u8]) -> Result<Vec<u8>> {
        match gateway_route {
            Some(route_id) => gateway_wire::encode(&route_id, frame),
            None => Ok(frame.to_vec()),
        }
    }

    pub(crate) fn guest_gateway_outbound_fits(&self, local: SocketAddr, frame_len: usize) -> bool {
        let Some(socket) = self
            .transports
            .sockets
            .iter()
            .position(|io| io.local_addr().ok() == Some(local))
        else {
            return false;
        };
        self.peering_wire_frame_fits(socket, frame_len, 0).is_ok()
    }

    #[allow(clippy::too_many_arguments)]
    fn relation_handshake_credentials(
        &self,
        relation: PeeringRelationId,
        remote_network: NetworkId,
        handshake: &RelationHandshake,
        local_credential: &PeeringMemberCredential,
        local_expires: u64,
        relation_expires: u64,
        wall: u64,
    ) -> Result<(PeeringMemberCredential, u64)> {
        let peer_credential = handshake
            .peer_credential()
            .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?
            .clone();
        if !self.peering_member_credential_permits_data(relation, remote_network, &peer_credential)
            || !self.peering_member_credential_permits_data(
                relation,
                local_credential.issuing_network,
                local_credential,
            )
        {
            return Err(Error::Rpc(RpcFailure::PeeringRevoked));
        }
        let expires = local_expires.min(peer_credential.expires).min(relation_expires);
        if expires <= wall {
            return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
        }
        Ok((peer_credential, expires))
    }

    fn relation_handshake_initiator(
        &self,
        relation: PeeringRelationId,
        peer: NodeId,
        wall: u64,
    ) -> Result<(RelationHandshake, Vec<u8>)> {
        let mut handshake = RelationHandshake::initiator(&self.identity, relation, peer)?;
        let message = handshake.write(None, wall)?;
        let frame = encode_relation_handshake_frame(relation, self.id(), message)?;
        Ok((handshake, frame))
    }

    #[allow(clippy::too_many_arguments)]
    fn relation_note_handshake_return(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        socket: usize,
        address: SocketAddr,
        wall: u64,
        socket_generation: Option<u64>,
        return_authorization: Option<&super::directory::ReturnAuthorization>,
        peer_credential: &PeeringMemberCredential,
        relation_expires: u64,
    ) {
        let Some(generation) = socket_generation else {
            return;
        };
        if let Some(authorization) = return_authorization {
            self.peering_record_return_endpoint(
                relation,
                peer,
                socket,
                address,
                wall,
                generation,
                authorization,
                peer_credential,
                relation_expires,
            );
        } else {
            self.peering_refresh_return_endpoint(
                relation,
                peer,
                socket,
                address,
                wall,
                generation,
                peer_credential,
                relation_expires,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn relation_handshake_responder(
        &self,
        relation: PeeringRelationId,
        peer: NodeId,
        message: &[u8],
        remote_root: [u8; 32],
        remote_network: NetworkId,
        wall: u64,
    ) -> Result<(RelationHandshake, PeeringMemberCredential, Vec<u8>)> {
        let local = self
            .peering
            .enforcement
            .relation_wire
            .local_credentials
            .get(&relation)
            .cloned()
            .filter(|credential| credential.expires > wall && credential.data)
            .ok_or(Error::Rpc(RpcFailure::PeeringMemberInactive))?;
        let mut handshake = RelationHandshake::responder(&self.identity, relation, peer)?;
        handshake.read(message, remote_root, remote_network, relation, peer, true, wall)?;
        let message = handshake.write(Some(&local), wall)?;
        let response = encode_relation_handshake_frame(relation, self.id(), message)?;
        Ok((handshake, local, response))
    }

    pub(crate) fn peering_relation_target_tun_fits(&self, packet: &[u8]) -> Result<()> {
        if packet.len() > self.transports.tun_mtu {
            return Err(Error::Transport(bee_core::TransportError::PeeringMtuExceeded));
        }
        Ok(())
    }

    fn peering_relation_packet_flow_key(
        &self,
        relation: PeeringRelationId,
        peer: NodeId,
        outbound: bool,
        packet: &[u8],
    ) -> Result<PeeringFlowKey> {
        let denied = if outbound {
            RpcFailure::PeeringMemberEgressDenied
        } else {
            RpcFailure::PeeringMemberIngressDenied
        };
        let ip = PacketView::parse(packet)?;
        let transport = ip.firewall_related_transport().ok_or(Error::Rpc(denied))?;
        let protocol = transport.protocol();
        let echo = transport.echo();
        if matches!(protocol, PROTOCOL_ICMP | PROTOCOL_ICMPV6) && echo.is_none() {
            let quoted = parse_quoted_transport(transport.icmp_quote().map_err(|_| Error::Rpc(denied))?)?;
            let (initiator, target) = if outbound { (peer, self.id()) } else { (self.id(), peer) };
            return Ok(PeeringFlowKey {
                relation,
                initiator,
                target,
                source: quoted.source,
                destination: quoted.destination,
                protocol: quoted.protocol,
                source_port: quoted.source_port,
                destination_port: quoted.destination_port,
                echo: quoted.echo,
            });
        }
        let (source_port, destination_port) = transport.ports().unwrap_or((0, 0));
        let (initiator, target) = if outbound { (self.id(), peer) } else { (peer, self.id()) };
        Ok(PeeringFlowKey {
            relation,
            initiator,
            target,
            source: ip.source(),
            destination: ip.destination(),
            protocol,
            source_port,
            destination_port,
            echo: echo.map(|echo| (echo.identifier, echo.sequence)),
        })
    }

    fn peering_relation_resolve_active_flow(
        &self,
        relation: PeeringRelationId,
        peer: NodeId,
        outbound: bool,
        packet: &[u8],
        wall: u64,
    ) -> Result<(PeeringFlowKey, ActiveFlow)> {
        let key = self.peering_relation_packet_flow_key(relation, peer, outbound, packet)?;
        if let Some(active) = self.peering.enforcement.flows.active_flow(key, wall) {
            return Ok((key, active));
        }
        let reverse = key.reverse();
        if let Some(active) = self.peering.enforcement.flows.active_flow(reverse, wall) {
            return Ok((reverse, active));
        }
        Err(Error::Rpc(if outbound {
            RpcFailure::PeeringMemberEgressDenied
        } else {
            RpcFailure::PeeringMemberIngressDenied
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn peering_relation_authorize_outbound_ip(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        local_credential: &PeeringMemberCredential,
        peer_credential: &PeeringMemberCredential,
        packet: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<PeeringIpAdmission> {
        self.relation_session_credentials_permitted(relation, local_credential, peer_credential)?;
        let forwarding = ForwardingSession { remote: peer };
        let ip = PacketView::parse(packet)?;
        let transport = ip.tun_transport()?;
        if !self.peering_relation_owns_address(ip.source(), wall) {
            return Err(Error::Rpc(RpcFailure::PeeringMemberEgressDenied));
        }
        self.check_packet_acl(peer, true, packet, Some(now))?;
        let admission = self.peering_authorize_relation(relation, forwarding, self.id(), true, packet, wall)?;
        let (flow, active) = match self.peering_relation_resolve_active_flow(relation, peer, true, packet, wall) {
            Ok(value) => value,
            Err(error) => {
                self.peering_cancel_admission(admission);
                return Err(error);
            }
        };
        let (source_port, destination_port) = transport.ports().unwrap_or((0, 0));
        Ok(PeeringIpAdmission {
            admission,
            flow,
            path_flow: PathFlowKey {
                source: ip.source(),
                destination: ip.destination(),
                source_port,
                destination_port,
                protocol: ip.protocol(),
            },
            expires: active.expires.min(active.association_expires),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn peering_relation_accept_inbound_ip(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        plaintext: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<PeeringIpAdmission> {
        let forwarding = ForwardingSession { remote: peer };
        let ip = PacketView::parse(plaintext)?;
        let transport = ip.tun_transport()?;
        self.peering_relation_target_tun_fits(plaintext)?;
        if !self.peering_relation_owns_address(ip.destination(), wall) {
            return Err(Error::Rpc(RpcFailure::PeeringMemberIngressDenied));
        }
        let admission = self.peering_authorize_relation(relation, forwarding, self.id(), false, plaintext, wall)?;
        let (flow, active) = match self.peering_relation_resolve_active_flow(relation, peer, false, plaintext, wall) {
            Ok(value) => value,
            Err(error) => {
                self.peering_cancel_admission(admission);
                return Err(error);
            }
        };
        if let Err(error) = self.check_packet_acl(peer, false, plaintext, Some(now)) {
            self.peering_cancel_admission(admission);
            return Err(error);
        }
        if ip.protocol() == 6 {
            let Some((_, destination_port)) = transport.ports() else {
                self.peering_cancel_admission(admission);
                return Err(Error::Rpc(RpcFailure::PeeringMemberIngressDenied));
            };
            if let Err(error) = self.service_external_tcp_allowed(destination_port, wall, now) {
                self.peering_cancel_admission(admission);
                return Err(error);
            }
        }
        if self.peering.enforcement.relation_wire.inbox.len() >= RELATION_INBOX_LIMIT {
            self.peering_cancel_admission(admission);
            return Err(Error::Rpc(RpcFailure::RateLimited));
        }
        let (source_port, destination_port) = transport.ports().unwrap_or((0, 0));
        Ok(PeeringIpAdmission {
            admission,
            flow,
            path_flow: PathFlowKey {
                source: ip.source(),
                destination: ip.destination(),
                source_port,
                destination_port,
                protocol: ip.protocol(),
            },
            expires: active.expires.min(active.association_expires),
        })
    }

    fn relation_session_capacity(&self, relation: PeeringRelationId, peer: NodeId, wall: u64) -> Result<()> {
        let Some(state) = self.management_state() else {
            return Ok(());
        };
        let Some(entry) = state.peering_resources(&relation.bytes()) else {
            return Ok(());
        };
        let policy = &entry.policy;
        if !policy.enabled || (policy.valid_until != u64::MAX && policy.valid_until <= wall) {
            return Err(Error::Rpc(RpcFailure::RateLimited));
        }
        let active = self
            .peering
            .enforcement
            .relation_wire
            .sessions
            .iter()
            .filter(|((entry_relation, entry_peer), session)| {
                *entry_relation == relation
                    && *entry_peer != peer
                    && session.expires > wall
                    && self.relation_session_socket_valid(session)
            })
            .count();
        if active >= usize::from(policy.max_sessions) {
            return Err(Error::Rpc(RpcFailure::RateLimited));
        }
        Ok(())
    }

    fn relation_session_endpoint_matches(
        &self,
        relation: PeeringRelationId,
        socket_index: usize,
        address: SocketAddr,
        wall: u64,
        session_relation: PeeringRelationId,
        session: &RelationSession,
    ) -> bool {
        session_relation == relation
            && session.socket == socket_index
            && session.address == address
            && session.expires > wall
            && self.relation_session_socket_valid(session)
    }

    fn relation_session_socket_valid(&self, session: &RelationSession) -> bool {
        let Some(generation) = session.socket_generation else {
            return false;
        };
        self.transports
            .sockets
            .get(session.socket)
            .is_some_and(|io| io.generation() == generation)
            && self.transports.udp_available(session.socket)
            && self
                .transports
                .udp_local(session.socket)
                .is_ok_and(|local| local.is_ipv6() == session.address.is_ipv6())
    }

    pub(crate) fn peering_relation_prune_stale_sessions(&mut self, generations: &[Option<u64>]) {
        self.peering.enforcement.relation_wire.prune_stale_sessions(generations);
    }

    pub(crate) fn relation_context(
        &self,
        relation: PeeringRelationId,
        wall: u64,
    ) -> Result<(NetworkId, [u8; 32], u64)> {
        let (remote_network, remote_root) = self.privacy_relation_remote(relation, wall)?;
        let state = self
            .management_state()
            .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
        let expires = state
            .peering_relation(&relation.bytes())
            .map(|entry| entry.relation.expires)
            .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
        Ok((remote_network, remote_root, expires))
    }

    /// 使用当前根本地密钥或成员委托为自身签发临时关系身份凭据。
    pub fn peering_prepare_member_credential(
        &mut self,
        relation: PeeringRelationId,
        data: bool,
        relay: bool,
        wall: u64,
    ) -> Result<()> {
        let (network, generation, relation_expires, member_group, member_expires) = {
            let state = self
                .management_state()
                .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
            let entry = state
                .peering_relation(&relation.bytes())
                .filter(|entry| entry.relation.active_at(wall))
                .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
            if entry.relation.id(state.network(), state.root()).ok() != Some(relation) {
                return Err(Error::Rpc(RpcFailure::PolicyUnavailable));
            }
            let member = state
                .member(&self.id(), wall)
                .filter(|member| (!data || member.data) && (!relay || member.relay))
                .ok_or(Error::Rpc(RpcFailure::PeeringMemberInactive))?;
            (
                state.network(),
                entry.relation.generation,
                entry.relation.expires,
                member.group.map(|value| value.get()),
                member.expires,
            )
        };
        let expires = relation_expires.min(member_expires).min(wall.saturating_add(60));
        if expires <= wall {
            return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
        }
        let credential = PeeringMemberCredential::new(
            relation,
            network,
            &self.identity,
            member_group,
            data,
            relay,
            generation,
            1,
            wall,
            expires,
        )?;
        let credential = self.sign_peering_member_credential(credential, relation, wall)?;
        if !self.peering_member_credential_permits_floors(relation, credential.issuing_network, &credential) {
            return Err(Error::Rpc(RpcFailure::PeeringRevoked));
        }
        self.peering
            .enforcement
            .relation_wire
            .local_credentials
            .insert(relation, credential);
        Ok(())
    }

    /// 安装本节点身份由本网络根或 Member 委派签发的成员凭据。
    pub fn install_peering_member_credential(&mut self, bytes: &[u8], wall: u64) -> Result<()> {
        let credential = PeeringMemberCredential::decode(bytes)?;
        let relation = credential.relation;
        let state = self
            .management_state()
            .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
        let entry = state
            .peering_relation(&relation.bytes())
            .filter(|entry| entry.relation.active_at(wall))
            .ok_or(Error::Rpc(RpcFailure::PeeringMemberInactive))?;
        if entry.relation.id(state.network(), state.root()).ok() != Some(relation) {
            return Err(Error::Rpc(RpcFailure::PeeringMemberInactive));
        }
        credential.verify_for_peer(
            state.root(),
            state.network(),
            relation,
            self.id(),
            &self.identity.noise_public(),
            wall,
            false,
        )?;
        state
            .member(&self.id(), wall)
            .filter(|member| (!credential.data || member.data) && (!credential.relay || member.relay))
            .ok_or(Error::Rpc(RpcFailure::PeeringMemberInactive))?;
        if !self.peering_member_credential_permits_floors(relation, credential.issuing_network, &credential) {
            return Err(Error::Rpc(RpcFailure::PeeringRevoked));
        }
        self.peering
            .enforcement
            .relation_wire
            .local_credentials
            .insert(relation, credential);
        Ok(())
    }

    /// 向已发现的对端成员发起关系内 Noise 握手。
    pub fn peering_relation_connect(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        socket: usize,
        endpoint: SocketAddr,
        wall: u64,
    ) -> Result<()> {
        self.peering_relation_connect_inner(relation, peer, socket, endpoint, wall, None)
    }

    /// 仅为已授权的回程观察在该成员与 socket 代次上发起身份往返验证。
    pub(crate) fn peering_relation_connect_authorized(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        socket: usize,
        endpoint: SocketAddr,
        wall: u64,
        authorization: super::directory::ReturnAuthorization,
    ) -> Result<()> {
        self.peering_relation_connect_inner(relation, peer, socket, endpoint, wall, Some(authorization))
    }

    fn peering_relation_connect_inner(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        socket: usize,
        endpoint: SocketAddr,
        wall: u64,
        return_authorization: Option<super::directory::ReturnAuthorization>,
    ) -> Result<()> {
        if peer == self.id() || peer == [0; 32] {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let socket_generation = self.transports.sockets.get(socket).map(|io| io.generation());
        if let Some(authorization) = &return_authorization
            && (authorization.peer != peer || Some(authorization.generation) != socket_generation)
        {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        let _ = self.relation_context(relation, wall)?;
        let local = self
            .peering
            .enforcement
            .relation_wire
            .local_credentials
            .get(&relation)
            .cloned()
            .filter(|credential| credential.expires > wall && credential.data)
            .ok_or(Error::Rpc(RpcFailure::PeeringMemberInactive))?;
        if !self.peering_member_credential_permits_data(relation, local.issuing_network, &local) {
            return Err(Error::Rpc(RpcFailure::PeeringRevoked));
        }
        let existing_session = self
            .peering
            .enforcement
            .relation_wire
            .sessions
            .get(&(relation, peer))
            .map(|session| (session.expires, session.gateway_route, session.address));
        let existing_session_valid = self
            .peering
            .enforcement
            .relation_wire
            .sessions
            .get(&(relation, peer))
            .is_some_and(|session| self.relation_session_socket_valid(session));
        let existing_gateway_route = existing_session.and_then(|(_, route, _)| route);
        let selected_gateway_route = self.peering_gateway_route_id(relation, peer, wall);
        let gateway_route =
            if self.peering_gateway_endpoint(relation, peer, endpoint, wall) || existing_gateway_route.is_some() {
                Some(
                    selected_gateway_route
                        .or(existing_gateway_route)
                        .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?,
                )
            } else {
                None
            };
        let key = (relation, endpoint, socket);
        let wire = &mut self.peering.enforcement.relation_wire;
        wire.prune(wall);
        if wire.pending.contains_key(&key)
            || wire.pending.iter().any(|((entry, _, _), pending)| {
                *entry == relation
                    && matches!(
                        pending.role,
                        PendingRole::Initiator { remote } | PendingRole::Responder { remote } if remote == peer
                    )
            })
        {
            return Err(Error::Rpc(RpcFailure::Conflict));
        }
        if existing_session_valid
            && wire.sessions.get(&(relation, peer)).is_some_and(|session| {
                session.expires > wall
                    && session.local_credential == local
                    && session.expires > wall.saturating_add(RELATION_RENEW_BEFORE_SECS)
            })
        {
            return Err(Error::Rpc(RpcFailure::Conflict));
        }
        if wire.pending.len() >= RELATION_PENDING_LIMIT {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        // 续期握手与旧会话重叠进行，完成前保留旧会话用于业务收发，避免空窗掉包。
        let (handshake, inner) = self.relation_handshake_initiator(relation, peer, wall)?;
        let frame = self.wrap_relation_frame(gateway_route, &inner)?;
        self.peering_wire_frame_fits(socket, frame.len(), 0)?;
        if self.send_udp_checked(socket, None, endpoint, &frame)? != frame.len() {
            return Err(Error::Transport(bee_core::TransportError::PartialDatagram));
        }
        self.peering.enforcement.relation_wire.pending.insert(
            key,
            RelationPending {
                handshake,
                role: PendingRole::Initiator { remote: peer },
                local_expires: local.expires,
                local_credential: local,
                socket_generation,
                return_authorization,
                started: wall,
                gateway_route,
            },
        );
        Ok(())
    }

    /// 仅解析当前有效目录记录的地址归属，不要求会话已建立。
    pub(crate) fn peering_relation_protected_addresses(&self) -> BTreeSet<IpAddr> {
        let mut addresses = self.peering.enforcement.relation_wire.protected_underlay_addresses();
        addresses.extend(self.peering.enforcement.directory_return.protected_addresses());
        #[cfg(target_os = "linux")]
        if let Ok(endpoints) = self.host_endpoints() {
            addresses.extend(endpoints);
        }
        for socket in &self.transports.sockets {
            if let Ok(local) = socket.local_addr() {
                addresses.insert(local.ip());
            }
        }
        for neighbor in self.transports.neighbors.values() {
            addresses.extend(neighbor.configured.iter().map(|address| address.ip()));
            addresses.extend(neighbor.endpoints.iter().map(|address| address.ip()));
            addresses.extend(neighbor.validated.keys().map(|(_, address)| address.ip()));
        }
        for ((_, address), edge) in &self.transports.tcp {
            addresses.insert(address.ip());
            if let Ok(local) = edge.carrier.local_addr() {
                addresses.insert(local.ip());
            }
            if let Ok(peer) = edge.carrier.peer_addr() {
                addresses.insert(peer.ip());
            }
        }
        addresses.extend(self.candidates.values().map(|(address, _)| address.ip()));
        addresses.extend(self.transports.rebind_tuples.keys().map(|(_, address)| address.ip()));
        addresses.extend(self.transports.rebind_selected.values().map(|address| address.ip()));
        if let Some(state) = self.management_state() {
            addresses.extend(state.claims().into_iter().map(|claim| claim.address));
        }
        if let Some(view) = self.address_view() {
            addresses.extend(
                view.entries
                    .into_iter()
                    .filter(|entry| entry.kind != bee_core::management::AddressClaimKind::Guest)
                    .map(|entry| entry.address),
            );
        }
        addresses
    }

    pub(crate) fn peering_relation_address_conflict(&self, address: IpAddr, wall: u64) -> bool {
        self.peering
            .enforcement
            .relation_wire
            .remote_address_counts(wall)
            .into_iter()
            .any(|(entry, count)| entry == address && count > 1)
    }

    /// 活动关系上由治理规则明确授权的本地到远端目的前缀。
    ///
    /// 这里只生成引流前缀路由：规则必须是当前生效、适用于本成员的本地到远端允许规则，
    /// 且明确写出目的前缀。这些路由只把报文引入 TUN，仍由普通按需目录查询与精确流授权
    /// 决定是否允许投递；它们本身不授权投递，也不包含默认路由。
    pub(crate) fn peering_access_target_prefixes_by_relation(
        &self,
        wall: u64,
    ) -> BTreeMap<PeeringRelationId, BTreeSet<bee_core::routing::CidrPrefix>> {
        let Some(state) = self.management_state() else {
            return BTreeMap::new();
        };
        let local = self.id();
        let group = state
            .member(&local, wall)
            .and_then(|member| member.group.map(|group| group.get()));
        let local_subject = bee_core::peering::authorization::PeeringSubject::Member(local);
        let mut prefixes: BTreeMap<PeeringRelationId, BTreeSet<bee_core::routing::CidrPrefix>> = BTreeMap::new();
        for relation in state.peering_relations() {
            if !relation.relation.active_at(wall) {
                continue;
            }
            let Ok(relation_id) = relation.relation.id(state.network(), state.root()) else {
                continue;
            };
            for entry in state.peering_access_rules(&relation_id.bytes()) {
                let rule = &entry.rule;
                if rule.direction != AccessDirection::LocalToRemote
                    || rule.effect != bee_core::management::Effect::Allow
                    || (rule.valid_until != bee_core::management::PERMANENT && rule.valid_until <= wall)
                {
                    continue;
                }
                let Some(prefix) = rule.destination else {
                    continue;
                };
                if !rule.subject.matches_subject(&local_subject, group, true) {
                    continue;
                }
                if matches!(
                    rule.target,
                    bee_core::peering::authorization::PeeringMemberSelector::Fixed(node) if node == local
                ) {
                    continue;
                }
                prefixes.entry(relation_id).or_default().insert(prefix);
            }
        }
        prefixes
    }

    /// 为宿主安装远程关系成员的单主机路由；仅唯一且不触碰本机地址/底层端点的地址获准。
    #[cfg(any(test, windows))]
    pub(crate) fn peering_relation_host_routes(&self, wall: u64) -> (Vec<bee_core::routing::CidrPrefix>, usize) {
        let (routes, conflicts) = self.peering_relation_host_routes_by_relation(wall);
        (routes.into_iter().map(|(_, prefix)| prefix).collect(), conflicts)
    }

    /// 与 [`Self::peering_relation_host_routes`] 相同的主机路由，并附带来源关系。
    pub(crate) fn peering_relation_host_routes_by_relation(
        &self,
        wall: u64,
    ) -> (Vec<(PeeringRelationId, bee_core::routing::CidrPrefix)>, usize) {
        let protected = self.peering_relation_protected_addresses();
        let mut routes = Vec::new();
        let mut conflicts = 0usize;
        for (address, entries) in &self.peering.enforcement.relation_wire.remote_addresses {
            let active = entries
                .iter()
                .filter(|(_, _, expires)| *expires > wall)
                .collect::<Vec<_>>();
            if active.len() != 1 || reserved_destination(*address) || protected.contains(address) {
                conflicts += 1;
                continue;
            }
            let &(relation, _, _) = active[0];
            let length = if address.is_ipv4() { 32 } else { 128 };
            if let Ok(prefix) = bee_core::routing::CidrPrefix::new(*address, length) {
                routes.push((relation, prefix));
            }
        }
        routes.sort_unstable();
        (routes, conflicts)
    }

    pub(crate) fn peering_relation_destination(
        &self,
        destination: IpAddr,
        wall: u64,
    ) -> Option<(PeeringRelationId, NodeId)> {
        let entries = self
            .peering
            .enforcement
            .relation_wire
            .remote_addresses
            .get(&destination)?;
        let active = entries
            .iter()
            .filter(|(_, _, expires)| *expires > wall)
            .collect::<Vec<_>>();
        if active.len() != 1 {
            return None;
        }
        let (relation, peer, _) = *active[0];
        Some((relation, peer))
    }

    pub(crate) fn peering_has_active_relation(&self, wall: u64) -> bool {
        self.management_state()
            .is_some_and(|state| state.peering_relations().any(|entry| entry.relation.active_at(wall)))
    }

    pub(crate) fn peering_relation_send_plaintext(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        plaintext: &[u8],
        wall: u64,
    ) -> Result<()> {
        let Some((socket, address, gateway_route)) = self
            .peering
            .enforcement
            .relation_wire
            .sessions
            .get(&(relation, peer))
            .filter(|session| session.expires > wall && self.relation_session_socket_valid(session))
            .map(|session| (session.socket, session.address, session.gateway_route))
        else {
            return Err(Error::Rpc(RpcFailure::PeeringNotReady));
        };
        let route_overhead = if gateway_route.is_some() {
            gateway_wire::ROUTE_HEADER_LEN
        } else {
            0
        };
        self.peering_wire_frame_fits(
            socket,
            plaintext.len(),
            bee_core::packetizer::RELATION_TRANSPORT_OVERHEAD + route_overhead,
        )?;
        let frame = {
            let session = self
                .peering
                .enforcement
                .relation_wire
                .sessions
                .get_mut(&(relation, peer))
                .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
            seal_relation_transport_frame(relation, &mut session.transport, plaintext)?
        };
        let frame = self.wrap_relation_frame(gateway_route, &frame)?;
        if self.send_udp_checked(socket, None, address, &frame)? != frame.len() {
            return Err(Error::Invalid("RELATION_FORWARD_SHORT_WRITE"));
        }
        Ok(())
    }

    pub(crate) fn peering_relation_send_probe(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        nonce: u64,
        packet_size: u16,
        wall: u64,
    ) -> Result<Option<u16>> {
        let Some((socket, address, local_credential, peer_credential, gateway_route)) = self
            .peering
            .enforcement
            .relation_wire
            .sessions
            .get(&(relation, peer))
            .filter(|session| session.expires > wall && self.relation_session_socket_valid(session))
            .map(|session| {
                (
                    session.socket,
                    session.address,
                    session.local_credential.clone(),
                    session.peer_credential.clone(),
                    session.gateway_route,
                )
            })
        else {
            return Ok(None);
        };
        self.relation_session_credentials_permitted(relation, &local_credential, &peer_credential)?;
        let route_overhead = if gateway_route.is_some() {
            gateway_wire::ROUTE_HEADER_LEN
        } else {
            0
        };
        let packet_size = self.peering_probe_packet_size(
            socket,
            bee_core::packetizer::RELATION_TRANSPORT_OVERHEAD + route_overhead,
            packet_size,
        );
        let request = crate::peering::path::probe_request(nonce, packet_size)?;
        let frame = {
            let session = self
                .peering
                .enforcement
                .relation_wire
                .sessions
                .get_mut(&(relation, peer))
                .filter(|session| session.expires > wall)
                .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
            seal_relation_transport_frame(relation, &mut session.transport, &request)?
        };
        let frame = self.wrap_relation_frame(gateway_route, &frame)?;
        if self.send_udp_checked(socket, None, address, &frame)? != frame.len() {
            return Err(Error::Invalid("RELATION_PROBE_SHORT_WRITE"));
        }
        Ok(Some(packet_size))
    }

    pub(crate) fn peering_relation_peer_endpoint(
        &self,
        relation: PeeringRelationId,
        peer: NodeId,
        wall: u64,
    ) -> Option<(usize, SocketAddr)> {
        let wire = &self.peering.enforcement.relation_wire;
        let guest_peer = wire
            .sessions
            .get(&(relation, peer))
            .is_some_and(|session| session.peer_credential.is_guest());
        let mut endpoints = self.peering_return_endpoints(relation, peer, wall);
        if let Some(entries) = wire.peer_endpoints.get(&(relation, peer)) {
            endpoints.extend(
                entries
                    .iter()
                    .filter(|entry| entry.expires > wall && (!guest_peer || entry.gateway))
                    .map(|entry| (entry.socket, entry.endpoint)),
            );
        }
        // 仅在没有任何已验证回程/目录候选时，才把当前已认证且仍满足发现条款的直接会话
        // tuple 作为临时端点回退；不新增发现入口，也不抢占已有入口。Guest 的直连会话
        // 只承载 Guest 数据传输，PAC 控制/握手仍必须走其成员网关。
        if endpoints.is_empty()
            && !guest_peer
            && let Some(session) = wire
                .sessions
                .get(&(relation, peer))
                .filter(|session| session.expires > wall && self.relation_session_socket_valid(session))
            && self
                .relation_session_credentials_permitted(relation, &session.local_credential, &session.peer_credential)
                .is_ok()
            && self.peering_session_endpoint_discovery_allowed(relation, peer, &session.peer_credential, wall)
        {
            endpoints.push((session.socket, session.address));
        }
        let mut first = None;
        for (socket, endpoint) in endpoints {
            if first.is_none() {
                first = Some((socket, endpoint));
            }
            if !wire.pending.contains_key(&(relation, endpoint, socket)) {
                return Some((socket, endpoint));
            }
        }
        first
    }

    pub fn peering_relation_route(&self, destination: IpAddr, wall: u64) -> Option<(PeeringRelationId, NodeId)> {
        let entries = self
            .peering
            .enforcement
            .relation_wire
            .remote_addresses
            .get(&destination)?;
        let active = entries
            .iter()
            .filter(|(_, _, expires)| *expires > wall)
            .collect::<Vec<_>>();
        if active.len() != 1 {
            return None;
        }
        let (relation, peer, _) = *active[0];
        let session = self.peering.enforcement.relation_wire.sessions.get(&(relation, peer))?;
        (session.expires > wall && self.relation_session_socket_valid(session)).then_some((relation, peer))
    }

    pub(crate) fn peering_relation_owns_address(&self, address: IpAddr, wall: u64) -> bool {
        self.management_state().is_some_and(|state| {
            state
                .claims()
                .into_iter()
                .any(|claim| claim.node == self.id() && claim.address == address && claim.valid_until > wall)
        }) || self.address_view().is_some_and(|view| {
            view.entries.into_iter().any(|entry| {
                entry.node == self.id()
                    && entry.address == address
                    && matches!(entry.phase, bee_core::ipam::Phase::Active)
                    && entry.valid_until > wall
            })
        })
    }

    pub(crate) fn peering_relation_take(&mut self) -> Option<(PeeringRelationId, NodeId, Vec<u8>)> {
        self.peering.enforcement.relation_wire.inbox.pop_front()
    }

    pub(crate) fn peering_relation_requeue(&mut self, relation: PeeringRelationId, peer: NodeId, packet: Vec<u8>) {
        self.peering
            .enforcement
            .relation_wire
            .inbox
            .push_front((relation, peer, packet));
    }

    pub(crate) fn peering_relation_push_inbox(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        packet: Vec<u8>,
    ) -> Result<()> {
        self.peering_relation_target_tun_fits(&packet)?;
        if self.peering.enforcement.relation_wire.inbox.len() >= RELATION_INBOX_LIMIT {
            return Err(Error::Rpc(RpcFailure::RateLimited));
        }
        self.peering
            .enforcement
            .relation_wire
            .inbox
            .push_back((relation, peer, packet));
        Ok(())
    }

    pub fn peering_relation_session_ready(&self, relation: PeeringRelationId, peer: NodeId, wall: u64) -> bool {
        self.peering
            .enforcement
            .relation_wire
            .sessions
            .get(&(relation, peer))
            .is_some_and(|session| session.expires > wall && self.relation_session_socket_valid(session))
    }

    /// 对业务 IP 包执行本侧关系/访问规则，再经关系 Noise 传输发送给对端成员。
    pub fn peering_relation_send_ip(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        packet: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let (socket, address, local_credential, peer_credential, gateway_route) = {
            let session = self
                .peering
                .enforcement
                .relation_wire
                .sessions
                .get(&(relation, peer))
                .filter(|session| session.expires > wall && self.relation_session_socket_valid(session))
                .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
            (
                session.socket,
                session.address,
                session.local_credential.clone(),
                session.peer_credential.clone(),
                session.gateway_route,
            )
        };
        let gateway_route = if gateway_route.is_some() {
            self.peering_gateway_flow_route(relation, peer, packet, wall)
                .or(gateway_route)
        } else {
            None
        };
        let route_overhead = if gateway_route.is_some() {
            gateway_wire::ROUTE_HEADER_LEN
        } else {
            0
        };
        self.peering_wire_frame_fits(
            socket,
            packet.len(),
            bee_core::packetizer::RELATION_TRANSPORT_OVERHEAD + route_overhead,
        )?;
        let accepted = self.peering_relation_authorize_outbound_ip(
            relation,
            peer,
            &local_credential,
            &peer_credential,
            packet,
            wall,
            now,
        )?;
        let admission = accepted.admission;
        let frame = {
            let session = self
                .peering
                .enforcement
                .relation_wire
                .sessions
                .get_mut(&(relation, peer))
                .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
            seal_relation_transport_frame(relation, &mut session.transport, packet)?
        };
        let frame = self.wrap_relation_frame(gateway_route, &frame)?;
        let sent = self.send_udp_checked(socket, None, address, &frame);
        if !matches!(sent, Ok(bytes) if bytes == frame.len()) {
            self.peering_cancel_admission(admission);
            self.peering_direct_failed(relation, peer, now);
            return Err(sent
                .err()
                .unwrap_or(Error::Transport(bee_core::TransportError::PartialDatagram)));
        }
        self.peering_forwarded(admission.0, packet.len());
        Ok(())
    }

    pub fn peering_relation_delivered(&mut self) -> Vec<(PeeringRelationId, NodeId, Vec<u8>)> {
        self.peering.enforcement.relation_wire.inbox.drain(..).collect()
    }

    pub(crate) fn relation_wire_datagram(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        #[cfg(any(target_os = "linux", windows))]
        if gateway_wire::is_route_frame(bytes) {
            let local = self.transports.udp_local(socket_index)?;
            let Some((route_id, inner)) = gateway_wire::decode(bytes)? else {
                return Ok(());
            };
            if self.guest_gateway_has_route(&route_id) {
                let _ = self.guest_gateway_peer_datagram(local, address, bytes, wall, now)?;
                return Ok(());
            }
            if inner.starts_with(b"RLH1") {
                let frame = RelationHandshakeFrame::decode(inner)?;
                if !self.peering_gateway_route_known(frame.relation, frame.peer, route_id, wall) {
                    return Ok(());
                }
                return self.relation_handshake_datagram(socket_index, address, inner, wall, Some(route_id));
            }
            if inner.starts_with(b"RLT1") {
                let frame = RelationTransportFrame::decode(inner)?;
                let peers = self
                    .peering
                    .enforcement
                    .relation_wire
                    .sessions
                    .iter()
                    .filter(|((relation, _), session)| {
                        *relation == frame.relation
                            && session.gateway_route.is_some()
                            && session.address == address
                            && session.socket == socket_index
                            && session.expires > wall
                    })
                    .filter_map(|((relation, peer), session)| {
                        (session.gateway_route == Some(route_id)
                            || self.peering_gateway_route_allows(*relation, *peer, route_id, wall))
                        .then_some(*peer)
                    })
                    .collect::<Vec<_>>();
                if peers.len() != 1 {
                    return Ok(());
                }
                return self.relation_transport_datagram(
                    socket_index,
                    address,
                    inner,
                    wall,
                    now,
                    RelationTransportBinding::Gateway {
                        route_id,
                        peer: peers[0],
                    },
                );
            }
            return Ok(());
        }
        if bytes.starts_with(b"RLH1") {
            self.relation_handshake_datagram(socket_index, address, bytes, wall, None)
        } else if bytes.starts_with(b"RLT1") {
            self.relation_transport_datagram(socket_index, address, bytes, wall, now, RelationTransportBinding::Plain)
        } else {
            Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                field: "relation frame",
                reason: "unknown frame magic",
            }))
        }
    }

    fn relation_handshake_datagram(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &[u8],
        wall: u64,
        gateway_route: Option<RouteId>,
    ) -> Result<()> {
        let frame = RelationHandshakeFrame::decode(bytes)?;
        let relation = frame.relation;
        if frame.peer == [0; 32] || frame.peer == self.id() {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        let (remote_network, remote_root, relation_expires) = self.relation_context(relation, wall)?;
        let key = (relation, address, socket_index);
        let pending_binding = self.peering.enforcement.relation_wire.pending.get(&key).map(|pending| {
            (
                pending.started.saturating_add(10) > wall,
                pending.gateway_route,
                pending.remote(),
            )
        });
        let pending = match pending_binding {
            Some((true, route, remote)) if route == gateway_route && remote == frame.peer => {
                self.peering.enforcement.relation_wire.pending.remove(&key)
            }
            Some((true, _, _)) => return Err(Error::Rpc(RpcFailure::PeeringDenied)),
            Some((false, _, _)) => {
                self.peering.enforcement.relation_wire.pending.remove(&key);
                None
            }
            None => None,
        };
        let mut response = None;
        let response_route;
        if let Some(pending) = pending {
            response_route = pending.gateway_route;
            let expected = pending.remote();
            let socket_generation = pending.socket_generation;
            let return_authorization = pending.return_authorization;
            if let Some(expected_generation) = socket_generation
                && self.transports.sockets.get(socket_index).map(|io| io.generation()) != Some(expected_generation)
            {
                return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
            }
            let mut handshake = pending.handshake;
            handshake.read(
                &frame.message,
                remote_root,
                remote_network,
                relation,
                expected,
                true,
                wall,
            )?;
            match pending.role {
                PendingRole::Initiator { remote } => {
                    let local = self
                        .peering
                        .enforcement
                        .relation_wire
                        .local_credentials
                        .get(&relation)
                        .cloned()
                        .filter(|credential| credential.expires > wall && credential.data)
                        .ok_or(Error::Rpc(RpcFailure::PeeringMemberInactive))?;
                    let (peer_credential, expires) = self.relation_handshake_credentials(
                        relation,
                        remote_network,
                        &handshake,
                        &local,
                        local.expires,
                        relation_expires,
                        wall,
                    )?;
                    let message = handshake.write(Some(&local), wall)?;
                    response = Some(encode_relation_handshake_frame(relation, self.id(), message)?);
                    let transport = handshake.finish()?;
                    self.relation_session_capacity(relation, remote, wall)?;
                    self.peering
                        .enforcement
                        .endpoints
                        .note_verified(relation, socket_index, address, wall);
                    self.relation_note_handshake_return(
                        relation,
                        remote,
                        socket_index,
                        address,
                        wall,
                        socket_generation,
                        return_authorization.as_ref(),
                        &peer_credential,
                        relation_expires,
                    );
                    self.peering.enforcement.relation_wire.sessions.insert(
                        (relation, remote),
                        RelationSession {
                            transport,
                            peer: remote,
                            local_credential: local,
                            peer_credential,
                            socket: socket_index,
                            socket_generation,
                            address,
                            expires,
                            gateway_route: pending.gateway_route,
                        },
                    );
                    self.peering_relation_clear_direct_attempt(relation, remote);
                }
                PendingRole::Responder { remote } => {
                    let (peer_credential, expires) = self.relation_handshake_credentials(
                        relation,
                        remote_network,
                        &handshake,
                        &pending.local_credential,
                        pending.local_expires,
                        relation_expires,
                        wall,
                    )?;
                    let transport = handshake.finish()?;
                    self.relation_session_capacity(relation, remote, wall)?;
                    self.peering
                        .enforcement
                        .endpoints
                        .note_verified(relation, socket_index, address, wall);
                    self.relation_note_handshake_return(
                        relation,
                        remote,
                        socket_index,
                        address,
                        wall,
                        socket_generation,
                        return_authorization.as_ref(),
                        &peer_credential,
                        relation_expires,
                    );
                    self.peering.enforcement.relation_wire.sessions.insert(
                        (relation, remote),
                        RelationSession {
                            transport,
                            peer: remote,
                            local_credential: pending.local_credential,
                            peer_credential,
                            socket: socket_index,
                            socket_generation,
                            address,
                            expires,
                            gateway_route: pending.gateway_route,
                        },
                    );
                    self.peering_relation_clear_direct_attempt(relation, remote);
                }
            }
        } else {
            response_route = gateway_route;
            let (handshake, local, response_bytes) = self.relation_handshake_responder(
                relation,
                frame.peer,
                &frame.message,
                remote_root,
                remote_network,
                wall,
            )?;
            response = Some(response_bytes);
            self.peering.enforcement.relation_wire.prune(wall);
            if !self.peering.enforcement.relation_wire.pending.contains_key(&key)
                && self.peering.enforcement.relation_wire.pending.len() >= RELATION_PENDING_LIMIT
            {
                return Err(Error::Rpc(RpcFailure::ResourceExhausted));
            }
            let socket_generation = self.transports.sockets.get(socket_index).map(|io| io.generation());
            let return_authorization = socket_generation.and_then(|generation| {
                self.peering
                    .enforcement
                    .directory_return
                    .authorization_for(relation, frame.peer, socket_index, address, wall)
                    .filter(|authorization| authorization.generation == generation)
            });
            self.peering.enforcement.relation_wire.pending.insert(
                key,
                RelationPending {
                    handshake,
                    role: PendingRole::Responder { remote: frame.peer },
                    local_expires: local.expires,
                    local_credential: local,
                    socket_generation,
                    return_authorization,
                    started: wall,
                    gateway_route,
                },
            );
        }
        if let Some(response) = response {
            let response = self.wrap_relation_frame(response_route, &response)?;
            self.peering_wire_frame_fits(socket_index, response.len(), 0)?;
            if self.send_udp_checked(socket_index, None, address, &response)? != response.len() {
                return Err(Error::Transport(bee_core::TransportError::PartialDatagram));
            }
        }
        Ok(())
    }

    fn relation_transport_datagram(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &[u8],
        wall: u64,
        now: u64,
        binding: RelationTransportBinding,
    ) -> Result<()> {
        let frame = RelationTransportFrame::decode(bytes)?;
        let relation = frame.relation;
        let session_key = match binding {
            RelationTransportBinding::Plain => {
                let candidates = self
                    .peering
                    .enforcement
                    .relation_wire
                    .sessions
                    .iter()
                    .filter(|((entry_relation, _), session)| {
                        self.relation_session_endpoint_matches(
                            relation,
                            socket_index,
                            address,
                            wall,
                            *entry_relation,
                            session,
                        )
                    })
                    .map(|(key, session)| (*key, session.gateway_route.is_some()));
                unique_plain_transport_key(candidates).ok_or(Error::Rpc(RpcFailure::PeeringDenied))?
            }
            RelationTransportBinding::Gateway {
                route_id,
                peer: expected,
            } => {
                let mut candidates = self
                    .peering
                    .enforcement
                    .relation_wire
                    .sessions
                    .iter()
                    .filter(|((entry_relation, peer), session)| {
                        self.relation_session_endpoint_matches(
                            relation,
                            socket_index,
                            address,
                            wall,
                            *entry_relation,
                            session,
                        ) && *peer == expected
                            && session.gateway_route.is_some()
                            && (session.gateway_route == Some(route_id)
                                || self.peering_gateway_route_allows(relation, *peer, route_id, wall))
                    })
                    .map(|(key, _)| *key);
                let Some(session_key) = candidates.next() else {
                    return Err(Error::Rpc(RpcFailure::PeeringDenied));
                };
                if candidates.next().is_some() {
                    return Err(Error::Rpc(RpcFailure::PeeringDenied));
                }
                session_key
            }
        };
        let (peer, plaintext, local_credential, peer_credential) = {
            let session = self
                .peering
                .enforcement
                .relation_wire
                .sessions
                .get_mut(&session_key)
                .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
            if session.expires <= wall {
                return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
            }
            let plaintext = session.transport.open(frame.nonce, &frame.ciphertext)?;
            (
                session.peer,
                plaintext,
                session.local_credential.clone(),
                session.peer_credential.clone(),
            )
        };
        self.relation_session_credentials_permitted(relation, &local_credential, &peer_credential)?;
        if crate::peering::forward::is_relation_envelope(&plaintext) {
            return self.peering_forward_relation_datagram(relation, peer, &plaintext, wall, now);
        }
        if RelationProbe::is_probe(&plaintext) {
            let probe = RelationProbe::decode(&plaintext)?;
            if probe.response {
                self.peering_path_probe_response(
                    relation,
                    peer,
                    crate::peering::path::PathKind::Direct,
                    probe.nonce,
                    probe.packet_size,
                    now,
                );
                return Ok(());
            }
            let packet_size = self.peering_probe_packet_size(
                socket_index,
                bee_core::packetizer::RELATION_TRANSPORT_OVERHEAD,
                probe.packet_size,
            );
            let response = crate::peering::path::probe_response(probe.nonce, packet_size)?;
            let (frame, gateway_route) = {
                let session = self
                    .peering
                    .enforcement
                    .relation_wire
                    .sessions
                    .get_mut(&session_key)
                    .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
                (
                    seal_relation_transport_frame(relation, &mut session.transport, &response)?,
                    session.gateway_route,
                )
            };
            let gateway_route = match binding {
                RelationTransportBinding::Gateway { route_id, .. } if gateway_route.is_some() => Some(route_id),
                _ => gateway_route,
            };
            let frame = self.wrap_relation_frame(gateway_route, &frame)?;
            if self.send_udp_checked(socket_index, None, address, &frame)? != frame.len() {
                return Err(Error::Invalid("RELATION_PROBE_SHORT_WRITE"));
            }
            return Ok(());
        }
        let accepted = self.peering_relation_accept_inbound_ip(relation, peer, &plaintext, wall, now)?;
        if let Err(error) = self.peering_relation_push_inbox(relation, peer, plaintext) {
            self.peering_cancel_admission(accepted.admission);
            return Err(error);
        }
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn directory_refresh_replaces_dynamic_addresses_and_candidates() {
    use bee_core::management::{DISCOVERY_FIELD_CANDIDATES, DISCOVERY_FIELD_MEMBERS};
    let relation = PeeringRelationId::from_bytes([6; 32]).unwrap();
    let node1 = [1; 32];
    let node2 = [2; 32];
    let record = |members: Vec<(NodeId, Vec<IpAddr>)>, endpoint: SocketAddr, expires: u64| {
        bee_core::peering::discovery::DirectoryRecord {
            relation,
            publisher_network: [2; 6],
            requester: [3; 32],
            requester_identity: bee_core::peering::authorization::PeeringSubject::Member([3; 32]),
            version: 1,
            fields: DISCOVERY_FIELD_MEMBERS | DISCOVERY_FIELD_CANDIDATES,
            members: members
                .into_iter()
                .map(|(node, addresses)| bee_core::peering::discovery::DirectoryMember {
                    node,
                    subject: bee_core::peering::authorization::PeeringSubject::Member(node),
                    group: None,
                    addresses,
                    services: Vec::new(),
                })
                .collect(),
            services: Vec::new(),
            candidates: vec![bee_core::peering::discovery::DirectoryCandidate { node: node1, endpoint }],
            not_before: 0,
            expires,
            issuer: [0; 32],
            delegation: None,
            signature: [0; 64],
        }
    };
    let old_endpoint: SocketAddr = "127.0.0.1:4000".parse().unwrap();
    let new_endpoint: SocketAddr = "127.0.0.1:4100".parse().unwrap();
    let own = "10.2.0.2".parse().unwrap();
    let protected = BTreeSet::from([own]);
    let mut wire = RelationWireState::default();
    wire.index_directory(
        &record(
            vec![
                (
                    node1,
                    vec!["10.2.0.1".parse().unwrap(), own, "127.0.0.1".parse().unwrap()],
                ),
                (node2, vec!["10.2.0.1".parse().unwrap()]),
            ],
            old_endpoint,
            200,
        ),
        Some(0),
        Some(1),
        10,
        &protected,
    );
    let counts = wire.remote_address_counts(20);
    assert_eq!(
        counts
            .iter()
            .find(|(address, _)| *address == "10.2.0.1".parse::<IpAddr>().unwrap())
            .map(|(_, count)| *count),
        Some(2)
    );
    assert!(
        counts
            .iter()
            .all(|(address, _)| *address != own && !address.is_loopback())
    );
    assert_eq!(wire.test_candidates(relation, node1, 20), vec![(0, old_endpoint)]);

    // 新记录期限更短且换址后，旧地址、旧候选与旧握手不得继续保留。
    wire.index_directory(
        &record(vec![(node1, vec!["10.2.0.3".parse().unwrap()])], new_endpoint, 100),
        Some(0),
        Some(1),
        20,
        &protected,
    );
    let counts = wire.remote_address_counts(20);
    assert_eq!(counts.len(), 1);
    assert_eq!(counts[0].0, "10.2.0.3".parse::<IpAddr>().unwrap());
    assert_eq!(wire.test_candidates(relation, node1, 20), vec![(0, new_endpoint)]);
    assert!(wire.protected_underlay_addresses().contains(&new_endpoint.ip()));
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn directory_refresh_keeps_valid_peer_candidates_and_both_families() {
    let relation = PeeringRelationId::from_bytes([4; 32]).unwrap();
    let peer = [2; 32];
    let v4: SocketAddr = "127.0.0.1:4000".parse().unwrap();
    let v6: SocketAddr = "[::1]:4001".parse().unwrap();
    let record = |candidate: SocketAddr, expires: u64| bee_core::peering::discovery::DirectoryRecord {
        relation,
        publisher_network: [2; 6],
        requester: [1; 32],
        requester_identity: bee_core::peering::authorization::PeeringSubject::Member([1; 32]),
        version: 1,
        fields: bee_core::management::DISCOVERY_FIELD_CANDIDATES,
        members: Vec::new(),
        services: Vec::new(),
        candidates: vec![bee_core::peering::discovery::DirectoryCandidate {
            node: peer,
            endpoint: candidate,
        }],
        not_before: 0,
        expires,
        issuer: [0; 32],
        delegation: None,
        signature: [0; 64],
    };
    let mut wire = RelationWireState::default();
    let protected = BTreeSet::new();
    wire.index_directory(&record(v4, 100), Some(0), Some(1), 10, &protected);
    wire.index_directory(&record(v6, 200), Some(0), Some(1), 20, &protected);
    let candidates = wire.test_candidates(relation, peer, 30);
    assert_eq!(candidates.len(), 2);
    assert!(candidates.contains(&(0, v4)));
    assert!(candidates.contains(&(1, v6)));
    // 缺少某地址族本机 socket 时只移除该族候选，仍保留其他族有效地址。
    wire.index_directory(&record(v4, 120), None, Some(1), 30, &protected);
    let candidates = wire.test_candidates(relation, peer, 40);
    assert_eq!(candidates, vec![(1, v6)]);
    wire.prune(101);
    let candidates = wire.test_candidates(relation, peer, 101);
    assert_eq!(candidates, vec![(1, v6)]);
    wire.prune(201);
    assert!(wire.test_candidates(relation, peer, 201).is_empty());
}
