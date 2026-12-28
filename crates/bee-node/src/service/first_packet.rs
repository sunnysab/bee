//! 普通首包共用包数、内存与单调等待期限。发现和关系等待在同一 FIFO 内原地转移。
use crate::Node;
use crate::peering::path::PathKind;
use bee_core::{
    Error, NodeId, RpcFailure,
    peering::authorization::{AccessDirection, AccessRequest, PeeringRelationId},
};
use bee_path::manager::FlowKey;
use std::collections::VecDeque;

use std::net::IpAddr;
type Service = (u8, u16);
pub(crate) fn parse_target(
    p: &bee_control_protocol::proto::NodeStatusRequest,
) -> Option<(Option<IpAddr>, Option<Service>)> {
    let target = p.peering_target.as_deref().map(str::parse).transpose().ok()?;
    let service = match (target, p.protocol, p.destination_port) {
        (_, None, None) => None,
        (Some(_), Some(protocol @ (6 | 17)), Some(port @ 1..=65535)) => Some((protocol as u8, port as u16)),
        _ => return None,
    };
    Some((target, service))
}

/// 使用业务地址和目录视图，不执行发现、策略写入或路径选择。
pub(super) fn target_status(
    node: &Node,
    destination: IpAddr,
    service: Option<Service>,
    source: Option<IpAddr>,
    wall: u64,
    now: u64,
    next_hop: impl FnOnce(&Node, &std::collections::BTreeMap<IpAddr, NodeId>, IpAddr) -> Option<NodeId>,
) -> crate::status::TargetStatus {
    use crate::management_rpc::hex;
    let mut result = crate::status::TargetStatus {
        source: source.map(|ip| ip.to_string()),
        ..Default::default()
    };
    let Some(view) = node.address_view() else { return result };
    let addresses: std::collections::BTreeMap<_, _> = view
        .entries
        .iter()
        .filter(|e| e.kind != bee_core::management::AddressClaimKind::Guest)
        .map(|e| (e.address, e.node))
        .collect();
    let owner = addresses.get(&destination).copied();
    let remote = node.peering_relation_destination(destination, wall);
    let mut policy_peer = None;
    let kind = if owner == Some(node.id()) || node.peering_relation_owns_address(destination, wall) {
        "local"
    } else if bee_core::routing::reserved_destination(destination) {
        "reserved"
    } else if (owner.is_some() && remote.is_some()) || node.peering_relation_address_conflict(destination, wall) {
        "conflict"
    } else if let Some((id, peer)) = remote {
        policy_peer = Some(peer);
        result.peer = Some(hex(&peer));
        result.relation = Some(hex(&id.bytes()));
        result.relation_paths = Some(node.peering_target_paths(id, peer, wall, now));
        result.source_owned = source.map(|ip| node.peering_relation_owns_address(ip, wall));
        if let (Some(source), Some((protocol, destination_port))) = (source, service) {
            let flow = FlowKey {
                source,
                destination,
                protocol,
                source_port: 0,
                destination_port,
            };
            let request = relation_request(id, node.id(), peer, &flow);
            result.initiate_access = node.peering_initiate_access(&request, wall);
            result.credential = Some(node.peering_credential_matches(&request, wall, 5, true));
        }
        "relation"
    } else if let Some(peer) = next_hop(node, &addresses, destination) {
        policy_peer = Some(peer);
        result.peer = Some(hex(&peer));
        result.mesh_ready = Some(node.mesh_path_ready(peer, now));
        result.lease_valid = Some(node.check_member_lease(peer, now, true).is_ok());
        result.privacy_ready = Some(owner == Some(peer) && node.privacy_relay_member_ready(peer, wall));
        if owner == Some(peer) { "member" } else { "route" }
    } else if let Some(peer) = owner {
        policy_peer = Some(peer);
        result.peer = Some(hex(&peer));
        "unrouted_member"
    } else {
        "unknown"
    };
    if let Some(peer) = policy_peer {
        let gate = &node.access_gate;
        if remote.is_none() {
            result.node_acl = match node.check_management_access(peer, true, Some(now)) {
                Ok(()) => Some(true),
                Err(Error::Governance(bee_core::management::GovernanceError::AclDenied)) => Some(false),
                Err(_) => None,
            };
        }
        if let (Some(source), Some((protocol, port))) = (source, service) {
            use bee_core::management::packet_service_allowed;
            let src = (node.id(), source);
            let dst = (peer, destination);
            result.packet_acl = packet_service_allowed(gate.local_packet_acl.iter(), src, dst, protocol, port);
            if let Some(view) = gate.management_view.as_ref().filter(|view| view.active()) {
                let at = view.wall_at(Some(now));
                let active = view
                    .state
                    .configured_packet_acls()
                    .map(|(rule, _)| rule)
                    .filter(|rule| at < rule.valid_until);
                result.managed_acl = packet_service_allowed(active, src, dst, protocol, port);
            }
        }
    }
    result.ownership = Some(kind.into());
    result
}

pub(super) const PATH_WAIT_MS: u64 = 5_000;
#[derive(Default, Debug, Clone, serde::Serialize)]
pub struct QueueStats {
    pub pending: usize,
    pub sent: u64,
    pub total_wait_ms: u64,
    pub max_wait_ms: u64,
    pub full: u64,
    pub invalidated: u64,
    pub send_failed: u64,
}

impl QueueStats {
    pub(crate) fn sent(&mut self, queued_at: u64, now: u64) {
        let wait = now.saturating_sub(queued_at);
        self.sent += 1;
        self.total_wait_ms = self.total_wait_ms.saturating_add(wait);
        self.max_wait_ms = self.max_wait_ms.max(wait);
    }
}

#[derive(Default, Debug, Clone, serde::Serialize)]
pub struct Stats {
    pub reads: u64,
    pub writes: u64,
    pub no_tun: u64,
    pub dropped: u64,
    pub membership_controls: u64,
    pub membership_accepted: u64,
    pub membership_rejected: u64,
    pub membership_transitions: u64,
    pub membership_authorized: u64,
    pub membership_denied: u64,
    pub membership_last_rejection: Option<&'static str>,
    pub membership_last_denial: Option<&'static str>,
    pub sent: u64,
    pub queued: u64,
    pub queued_packets: usize,
    pub queued_retained_bytes: usize,
    pub queue_peak_bytes: usize,
    pub paced: u64,
    pub path_wait: QueueStats,
    pub path_wait_expired: u64,
    pub aggregate_queue: QueueStats,
    pub discovery_queue_expired: u64,
    pub relation_queue_expired: u64,
    pub relation_queue: QueueStats,
    pub discovery_queue: QueueStats,
}

pub(super) fn relation_request(
    relation: PeeringRelationId,
    local: NodeId,
    peer: NodeId,
    flow: &FlowKey,
) -> AccessRequest {
    AccessRequest {
        relation,
        direction: AccessDirection::LocalToRemote,
        initiator: local,
        target: peer,
        initiator_address: flow.source,
        target_address: flow.destination,
        protocol: flow.protocol,
        source_port: flow.source_port,
        destination_port: flow.destination_port,
    }
}

type Target = (PeeringRelationId, NodeId);
struct Pending {
    queued_at: u64,
    target: Option<Target>,
    flow: FlowKey,
    packet: Vec<u8>,
}

#[derive(Default)]
pub(super) struct PeeringQueue {
    entries: VecDeque<Pending>,
    retained: usize,
}

impl PeeringQueue {
    pub(super) fn target_counts(&self, matches: impl Fn(&FlowKey) -> bool) -> (u64, u64) {
        let mut discovery = 0;
        let mut relation = 0;
        for entry in self.entries.iter().filter(|q| matches(&q.flow)) {
            if entry.target.is_some() {
                relation += 1;
            } else {
                discovery += 1;
            }
        }
        (discovery, relation)
    }

    pub(super) fn fits(&self, ordinary: (usize, usize), capacity: usize) -> bool {
        self.entries.len() + ordinary.0 < 32 && (self.retained + ordinary.1).saturating_add(capacity) <= 32 * 1024
    }
    pub(super) fn usage(&self) -> (usize, usize) {
        (self.entries.len(), self.retained)
    }
    pub(super) fn has_flow(&self, flow: FlowKey) -> bool {
        self.entries.iter().any(|q| q.flow == flow)
    }
    pub(super) fn clear(&mut self, stats: &mut Stats) {
        stats.dropped += self.entries.len() as u64;
        stats.discovery_queue.invalidated += stats.discovery_queue.pending as u64;
        stats.relation_queue.invalidated += stats.relation_queue.pending as u64;
        stats.discovery_queue.pending = 0;
        stats.relation_queue.pending = 0;
        self.entries.clear();
        self.retained = 0;
    }
    pub(super) fn push(
        &mut self,
        stats: &mut Stats,
        ordinary: (usize, usize),
        target: Option<Target>,
        flow: FlowKey,
        mut packet: Vec<u8>,
        now: u64,
    ) -> bool {
        packet.shrink_to_fit();
        let stage = if target.is_some() {
            &mut stats.relation_queue
        } else {
            &mut stats.discovery_queue
        };
        if !self.fits(ordinary, packet.capacity()) {
            stage.full += 1;
            stats.dropped += 1;
            return false;
        }
        self.retained += packet.capacity();
        stage.pending += 1;
        self.entries.push_back(Pending {
            queued_at: now,
            target,
            flow,
            packet,
        });
        true
    }
    pub(super) fn flush(
        &mut self,
        node: &mut Node,
        stats: &mut Stats,
        addresses: &std::collections::BTreeMap<std::net::IpAddr, NodeId>,
        (wall, now): (u64, u64),
    ) {
        let mut blocked = Vec::new();
        self.entries.retain_mut(|q| {
            let destination = q.flow.destination;
            let expired = now.saturating_sub(q.queued_at) >= PATH_WAIT_MS;
            let mut result = Err(Error::Rpc(RpcFailure::PeeringEndpointCollision));
            if !expired
                && !addresses.contains_key(&destination)
                && node.peering_relation_owns_address(q.flow.source, wall)
                && !node.peering_relation_owns_address(destination, wall)
                && !node.peering_relation_address_conflict(destination, wall)
            {
                match (q.target, node.peering_relation_destination(destination, wall)) {
                    (None, None) if node.peering_has_active_relation(wall) => return true,
                    (locked, Some(target)) if locked.is_none_or(|id| id == target) => {
                        if locked.is_none() {
                            stats.discovery_queue.pending -= 1;
                            stats.relation_queue.pending += 1;
                            q.target = Some(target);
                        }
                        if blocked.contains(&q.flow) {
                            return true;
                        }
                        result = q.try_send(node, target, wall, now);
                        if matches!(result, Ok(false)) {
                            blocked.push(q.flow);
                            return true;
                        }
                    }
                    _ => {}
                }
            }
            let (stage, timeouts) = if q.target.is_some() {
                (&mut stats.relation_queue, &mut stats.relation_queue_expired)
            } else {
                (&mut stats.discovery_queue, &mut stats.discovery_queue_expired)
            };
            stage.pending -= 1;
            self.retained -= q.packet.capacity();
            if expired {
                *timeouts += 1;
                stats.dropped += 1;
                node.record_drop(Error::Transport(bee_core::TransportError::PendingTimedOut));
            } else if let Err(error) = result {
                if matches!(error, Error::Io(_) | Error::Transport(_)) {
                    stage.send_failed += 1;
                } else {
                    stage.invalidated += 1;
                }
                stats.dropped += 1;
                node.record_drop(error);
            } else {
                stage.sent(q.queued_at, now);
                stats.sent += 1;
            }
            false
        });
    }
}

impl Pending {
    fn try_send(&self, node: &mut Node, (relation, peer): Target, wall: u64, now: u64) -> bee_core::Result<bool> {
        let request = relation_request(relation, node.id(), peer, &self.flow);
        let Some((selected, meta)) =
            node.peering_path_select(self.flow.destination, self.flow, self.packet.len(), wall, now)?
        else {
            node.peering_relation_demand(request, wall, now)?;
            return Ok(false);
        };
        if (meta.relation, meta.peer) != (relation, peer) || meta.kind == PathKind::PrivacyRelay {
            return Err(Error::Rpc(RpcFailure::PeeringEndpointCollision));
        }
        if self.packet.len() > node.transports.tun_mtu {
            return Err(Error::Transport(bee_core::TransportError::PeeringMtuExceeded));
        }
        if meta.kind != PathKind::Forwarded && !node.peering_relation_prepare_flow(request, wall, now)? {
            return Ok(false);
        }
        let sent = match meta.kind {
            PathKind::Direct => node.peering_relation_send_ip(relation, peer, &self.packet, wall, now),
            PathKind::Relayed => {
                node.peering_relation_send_ip_relayed(relation, peer, meta.via, &self.packet, wall, now)
            }
            PathKind::Forwarded => node.peering_forward_selected(meta, self.flow, &self.packet, wall, now),
            PathKind::PrivacyRelay => unreachable!(),
        };
        if matches!(sent, Err(Error::Rpc(RpcFailure::PeeringNotReady))) {
            return Ok(false);
        }
        sent?;
        node.peering_path_note_bytes(selected.path, self.packet.len(), true, now);
        Ok(true)
    }
}
