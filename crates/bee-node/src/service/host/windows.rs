//! Windows host 只交付给本机，通过指定的本网网关访问跨网前缀，不转发 LAN 流量。
use crate::{Node, service::flow::ip_flow};
use bee_core::{
    EpochId, Error, NodeId, Result,
    management::AddressClaimKind,
    peering::authorization::{AccessDirection, AccessRequest, PeeringRelationId},
};
use bee_path::manager::FlowKey;
pub(super) use bee_platform::tun::require_admin;
use bee_platform::{
    AddressPlan, Applied,
    tun::{MTU, Tunnel, TunnelIdentity, host_prefix},
};
use std::{collections::BTreeMap, future::pending, io, net::IpAddr, path::Path};

const BATCH: usize = 32;
const PATH_WAIT_MS: u64 = 5_000;
const MAX_WAITING_PACKETS: usize = 32;
const MAX_WAITING_BYTES: usize = 32 * 1024;
const RELATION_WAIT_MS: u64 = 5_000;
const MAX_RELATION_WAITING_PACKETS: usize = 64;
const MAX_RELATION_WAITING_BYTES: usize = 64 * 1024;

struct WaitingPacket {
    deadline: u64,
    view_version: u64,
    peer: NodeId,
    epoch: Option<EpochId>,
    flow: FlowKey,
    packet: Vec<u8>,
}

struct RelationWait {
    deadline: u64,
    relation: PeeringRelationId,
    peer: NodeId,
    flow: FlowKey,
    packet: Vec<u8>,
}

fn relation_request(relation: PeeringRelationId, local: NodeId, peer: NodeId, flow: &FlowKey) -> AccessRequest {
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

pub(super) struct Host {
    device: Tunnel,
    plan: AddressPlan,
    applied: Option<Applied>,
    next_check: u64,
    dad_deadline: u64,
    ring_full: u64,
    privacy_flows: BTreeMap<FlowKey, (NodeId, u64)>,
    waiting: Vec<WaitingPacket>,
    waiting_bytes: usize,
    relation_waiting: Vec<RelationWait>,
    relation_waiting_bytes: usize,
}

fn member_peer(peers: &BTreeMap<IpAddr, NodeId>, own: NodeId, remote: IpAddr) -> Option<NodeId> {
    peers.get(&remote).copied().filter(|&owner| owner != own)
}

impl Host {
    pub async fn prepare(
        network: bee_core::NetworkId,
        member: NodeId,
        state_dir: &Path,
        profile: &str,
    ) -> Result<TunnelIdentity> {
        // 网络与成员共同标识一个本机实例。重建适配器后仍能匹配原来的接口规则。
        use sha2::{Digest, Sha256};
        let digest = Sha256::new()
            .chain_update(b"bee/windows/tunnel/v1")
            .chain_update(network)
            .chain_update(member)
            .finalize();
        let slot_file = state_dir.join("windows-adapter");
        Ok(TunnelIdentity::prepare(
            *digest.first_chunk::<16>().expect("SHA-256 digest"),
            Some(&slot_file),
            profile,
        )
        .await?)
    }

    pub fn open(node: &mut Node, identity: TunnelIdentity) -> Result<Self> {
        let device = Tunnel::create(identity)?;
        node.native_io.protect_windows_host(device.index())?;
        node.require_address_forwarding()?;
        Ok(Self {
            device,
            plan: AddressPlan::default(),
            applied: None,
            next_check: 0,
            dad_deadline: 0,
            ring_full: 0,
            privacy_flows: BTreeMap::new(),
            waiting: Vec::new(),
            waiting_bytes: 0,
            relation_waiting: Vec::new(),
            relation_waiting_bytes: 0,
        })
    }
    pub fn status(&self) -> crate::status::WindowsTunStatus {
        crate::status::WindowsTunStatus {
            name: self.device.name().to_owned(),
            index: self.device.index(),
            mtu: MTU,
            ring_full_drops: self.ring_full,
            waiting_packets: self.waiting.len().saturating_add(self.relation_waiting.len()),
            waiting_bytes: self.waiting_bytes.saturating_add(self.relation_waiting_bytes),
            applied: self.applied.map(|a| crate::status::WindowsTunApplied {
                version: a.version,
                generation: a.generation,
            }),
        }
    }

    pub async fn ready(&self) -> Result<()> {
        if self.applied.is_none() || self.plan.addresses.is_empty() {
            return pending().await;
        }
        Ok(self.device.ready().await?)
    }

    pub fn close(mut self, node: &mut Node) -> Result<()> {
        node.withdraw_address_forwarding();
        Ok(self.device.fence()?)
    }

    fn discard_waiting(&mut self, node: &mut Node) {
        node.record_drop_count(Error::Invalid("MANAGEMENT_STALE_ROUTE_VIEW"), self.waiting.len() as u64);
        self.waiting.clear();
        self.waiting_bytes = 0;
    }

    fn discard_relation_waiting(&mut self, node: &mut Node) {
        node.record_drop_count(
            Error::Invalid("MANAGEMENT_STALE_ROUTE_VIEW"),
            self.relation_waiting.len() as u64,
        );
        self.relation_waiting.clear();
        self.relation_waiting_bytes = 0;
    }

    fn enqueue_relation_waiting(
        &mut self,
        node: &mut Node,
        relation: PeeringRelationId,
        peer: NodeId,
        flow: FlowKey,
        mut packet: Vec<u8>,
        now: u64,
    ) -> bool {
        packet.shrink_to_fit();
        let bytes = self.relation_waiting_bytes.saturating_add(packet.capacity());
        if self.relation_waiting.len() >= MAX_RELATION_WAITING_PACKETS || bytes > MAX_RELATION_WAITING_BYTES {
            node.record_drop(Error::Transport(bee_core::TransportError::PathLimited));
            return false;
        }
        self.relation_waiting_bytes = bytes;
        self.relation_waiting.push(RelationWait {
            deadline: now.saturating_add(RELATION_WAIT_MS),
            relation,
            peer,
            flow,
            packet,
        });
        true
    }

    fn materialize(&mut self, node: &mut Node, mut plan: AddressPlan, view_version: u64, now: u64) -> Result<bool> {
        if self.plan.version == 0 || self.plan != plan {
            self.discard_waiting(node);
            plan.version = self
                .plan
                .version
                .checked_add(1)
                .ok_or(Error::Host(bee_core::HostError::HostRoutesVersionExhausted))?;
            node.withdraw_address_forwarding();
            self.applied = None;
            self.device.apply(&plan)?;
            self.plan = plan;
            self.dad_deadline = now.saturating_add(5_000);
            self.next_check = now;
        }
        if now >= self.next_check {
            self.applied = self
                .device
                .verify(&self.plan)
                .inspect_err(|_| node.withdraw_address_forwarding())?;
            self.next_check = now.saturating_add(if self.applied.is_some() { 1_000 } else { 50 });
            if self.applied.is_none() && now >= self.dad_deadline {
                return Err(
                    io::Error::new(io::ErrorKind::TimedOut, "Windows address duplicate detection timed out").into(),
                );
            }
        }
        let applied = self
            .applied
            .is_some_and(|a| a.matches(self.plan.version, self.device.generation()));
        if applied {
            node.confirm_address_forwarding(view_version)?;
        } else {
            node.withdraw_address_forwarding();
        }
        Ok(applied)
    }

    pub fn pump(&mut self, node: &mut Node, wall: u64, now: u64) -> Result<()> {
        self.privacy_flows.retain(|_, (_, at)| now.saturating_sub(*at) < 60_000);
        let Some(view) = node.address_view() else {
            self.discard_waiting(node);
            self.discard_relation_waiting(node);
            node.withdraw_address_forwarding();
            if self.applied.is_some() || !self.plan.addresses.is_empty() || !self.plan.routes.is_empty() {
                self.applied = None;
                self.device.fence()?;
                self.plan.version = self
                    .plan
                    .version
                    .checked_add(1)
                    .ok_or(Error::Host(bee_core::HostError::HostRoutesVersionExhausted))?;
                self.plan.addresses.clear();
                self.plan.routes.clear();
                self.next_check = 0;
            }
            node.inbox.clear();
            return Ok(());
        };
        let own = node.id();
        let peers: BTreeMap<IpAddr, NodeId> = view
            .entries
            .into_iter()
            .filter(|entry| entry.kind != AddressClaimKind::Guest)
            .map(|entry| (entry.address, entry.node))
            .collect();
        if peers.keys().any(|ip| match ip {
            IpAddr::V4(ip) => !ip.is_private(),
            IpAddr::V6(ip) => !ip.is_unique_local(),
        }) {
            node.withdraw_address_forwarding();
            return Err(bee_core::DecodeError::InvalidValue {
                field: "host address",
                reason: "address is not private",
            }
            .into());
        }
        let mut plan = AddressPlan::new(
            self.plan.version,
            peers.iter().filter_map(|(&ip, &peer)| (own == peer).then_some(ip)),
            [],
        );
        let ipv4 = plan.addresses.iter().any(IpAddr::is_ipv4);
        let ipv6 = plan.addresses.iter().any(IpAddr::is_ipv6);
        plan.routes = peers
            .iter()
            .filter(|&(&ip, &peer)| peer != own && if ip.is_ipv4() { ipv4 } else { ipv6 })
            .map(|(&ip, _)| host_prefix(ip))
            .collect();
        let (relation_routes, relation_rejected) = node.peering_relation_host_routes(wall);
        if relation_rejected > 0 {
            node.record_drop_count(
                Error::Rpc(bee_core::RpcFailure::PeeringUnderlayPrefixConflict),
                relation_rejected as u64,
            );
        }
        for prefix in relation_routes {
            if plan.addresses.iter().any(|address| prefix.contains(*address))
                || plan.routes.iter().any(|other| other.overlaps(&prefix))
            {
                node.record_drop(Error::Invalid("ROUTE_LOCAL_CONFLICT"));
                continue;
            }
            plan.routes.insert(prefix);
        }
        if !self.materialize(node, plan, view.version, now)? {
            self.discard_waiting(node);
            node.inbox.clear();
            return Ok(());
        }
        self.flush_waiting(node, &peers, view.version, wall, now);
        self.flush_relation_waiting(node, wall, now);
        self.deliver_relation(node, wall, now)?;
        self.deliver_privacy_relay(node, wall, now)?;
        self.deliver(node, &peers, wall, now)?;
        if !self.plan.addresses.is_empty() {
            for _ in 0..BATCH {
                let Some(packet) = self.device.read()? else {
                    break;
                };
                let result = (|| {
                    let flow = ip_flow(&packet)?;
                    if packet.len() > MTU || !self.plan.addresses.contains(&flow.source) {
                        return Err(Error::Invalid("WINDOWS_HOST_SOURCE_OR_MTU"));
                    }
                    if node.peering_relation_address_conflict(flow.destination, wall) {
                        return Err(Error::Rpc(bee_core::RpcFailure::PeeringEndpointCollision));
                    }
                    let privacy_peer = node.privacy_relay_member_route(flow.destination, wall);
                    let sticky_privacy = privacy_peer.is_some_and(|peer| {
                        self.privacy_flows
                            .get(&flow)
                            .is_some_and(|(entry_peer, at)| *entry_peer == peer && now.saturating_sub(*at) < 60_000)
                    });
                    if sticky_privacy {
                        let peer = privacy_peer.expect("checked sticky peer");
                        node.privacy_relay_member_send_ip(peer, &packet, wall, now)?;
                        self.privacy_flows.insert(flow, (peer, now));
                        return Ok(());
                    }
                    self.privacy_flows.remove(&flow);
                    if let Some((selected, meta)) =
                        node.peering_path_select(flow.destination, flow, packet.len(), wall, now)?
                    {
                        match meta.kind {
                            crate::peering::path::PathKind::Direct => {
                                let request = relation_request(meta.relation, node.id(), meta.peer, &flow);
                                let prepared = node.peering_relation_prepare_flow(request, wall, now)?;
                                if prepared && node.peering_relation_session_ready(meta.relation, meta.peer, wall) {
                                    node.peering_relation_send_ip(meta.relation, meta.peer, &packet, wall, now)?;
                                    return Ok(());
                                }
                                if prepared {
                                    node.peering_relation_demand(request, wall, now)?;
                                }
                                let _ =
                                    self.enqueue_relation_waiting(node, meta.relation, meta.peer, flow, packet, now);
                                return Ok(());
                            }
                            crate::peering::path::PathKind::Relayed => {
                                let request = relation_request(meta.relation, node.id(), meta.peer, &flow);
                                let prepared = node.peering_relation_prepare_flow(request, wall, now)?;
                                if prepared {
                                    node.peering_relation_send_ip_relayed(
                                        meta.relation,
                                        meta.peer,
                                        meta.via,
                                        &packet,
                                        wall,
                                        now,
                                    )?;
                                    node.peering_path_note_bytes(selected.path, packet.len(), true, now);
                                    return Ok(());
                                }
                                let _ =
                                    self.enqueue_relation_waiting(node, meta.relation, meta.peer, flow, packet, now);
                                return Ok(());
                            }
                            crate::peering::path::PathKind::Forwarded => {
                                node.peering_forward_selected(meta, flow, &packet, wall, now)?;
                                return Ok(());
                            }
                            crate::peering::path::PathKind::PrivacyRelay => {
                                node.privacy_relay_member_send_ip(meta.peer, &packet, wall, now)?;
                                self.privacy_flows.insert(flow, (meta.peer, now));
                                return Ok(());
                            }
                        }
                    }
                    if let Some((relation, peer)) = node.peering_relation_destination(flow.destination, wall) {
                        let request = relation_request(relation, node.id(), peer, &flow);
                        node.peering_relation_demand(request, wall, now)?;
                        let _ = self.enqueue_relation_waiting(node, relation, peer, flow, packet, now);
                        return Ok(());
                    }
                    if let Some(peer) = privacy_peer
                        && !(peers.get(&flow.destination) == Some(&peer) && node.mesh_path_ready(peer, now))
                    {
                        node.privacy_relay_member_send_ip(peer, &packet, wall, now)?;
                        self.privacy_flows.insert(flow, (peer, now));
                        return Ok(());
                    }
                    let peer = member_peer(&peers, node.id(), flow.destination)
                        .ok_or(Error::Invalid("WINDOWS_HOST_DESTINATION"))?;
                    if peers.get(&flow.destination) == Some(&peer) {
                        let _ = node.privacy_relay_request_member(peer, wall);
                    }
                    node.connect_mesh(peer)?;
                    if !node.is_aggregate_flow(flow) && !node.mesh_path_ready(peer, now) {
                        node.check_management_access(peer, true, Some(now))?;
                        let bytes = self.waiting_bytes + packet.capacity();
                        if self.waiting.len() >= MAX_WAITING_PACKETS || bytes > MAX_WAITING_BYTES {
                            return Err(Error::Transport(bee_core::TransportError::PathLimited));
                        }
                        self.waiting.push(WaitingPacket {
                            deadline: now.saturating_add(PATH_WAIT_MS),
                            view_version: view.version,
                            peer,
                            epoch: node.session_epoch(peer),
                            flow,
                            packet,
                        });
                        self.waiting_bytes = bytes;
                        return Ok(());
                    }
                    node.send_mesh(peer, flow, &packet, 8, now)?;
                    Ok(())
                })();
                if let Err(error) = result {
                    node.record_drop(error);
                }
            }
        }
        Ok(())
    }

    fn flush_waiting(
        &mut self,
        node: &mut Node,
        peers: &BTreeMap<IpAddr, NodeId>,
        view_version: u64,
        wall: u64,
        now: u64,
    ) {
        self.waiting_bytes = 0;
        self.waiting.retain_mut(|queued| {
            let peer = queued.peer;
            let flow = queued.flow;
            let epoch = node.session_epoch(peer);
            if now >= queued.deadline {
                node.record_drop(Error::Transport(bee_core::TransportError::PendingTimedOut));
                return false;
            }
            if queued.view_version != view_version
                || !self.plan.addresses.contains(&flow.source)
                || member_peer(peers, node.id(), flow.destination) != Some(peer)
                || (!node.mesh_target_registered(peer) && !node.privacy_relay_member_ready(peer, wall))
                || node.is_aggregate_flow(flow)
                || queued.epoch.is_some() && queued.epoch != epoch
            {
                node.record_drop(Error::Invalid("WINDOWS_HOST_STALE_PACKET"));
                return false;
            }
            if let Err(error) = node.check_management_access(peer, true, Some(now)) {
                node.record_drop(error);
                return false;
            }
            queued.epoch = epoch;
            if !node.mesh_path_ready(peer, now) && !node.privacy_relay_member_ready(peer, wall) {
                self.waiting_bytes += queued.packet.capacity();
                return true;
            }
            // 进入发送流程后即使报错也不能重发。
            if !node.mesh_path_ready(peer, now) {
                match node.privacy_relay_member_send_ip(peer, &queued.packet, wall, now) {
                    Ok(()) => {
                        self.privacy_flows.insert(flow, (peer, now));
                    }
                    Err(error) => node.record_drop(error),
                }
            } else if let Err(error) = node.send_mesh(peer, flow, &queued.packet, 8, now) {
                node.record_drop(error);
            }
            false
        });
    }

    fn flush_relation_waiting(&mut self, node: &mut Node, wall: u64, now: u64) {
        if self.relation_waiting.is_empty() {
            return;
        }
        let mut remaining = Vec::new();
        let mut remaining_bytes = 0usize;
        for queued in std::mem::take(&mut self.relation_waiting) {
            let capacity = queued.packet.capacity();
            let mut keep = false;
            if now >= queued.deadline {
                node.record_drop(Error::Transport(bee_core::TransportError::PendingTimedOut));
                continue;
            }
            if !node.peering_relation_owns_address(queued.flow.source, wall) {
                node.record_drop(Error::Invalid("WINDOWS_HOST_STALE_PACKET"));
                continue;
            }
            let selected =
                match node.peering_path_select(queued.flow.destination, queued.flow, queued.packet.len(), wall, now) {
                    Ok(selected) => selected,
                    Err(error) => {
                        node.record_drop(error);
                        continue;
                    }
                };
            match selected {
                Some((_, meta)) if meta.kind == crate::peering::path::PathKind::Direct => {
                    if meta.relation != queued.relation || meta.peer != queued.peer {
                        node.record_drop(Error::Invalid("WINDOWS_HOST_STALE_PACKET"));
                        continue;
                    }
                    let request = relation_request(meta.relation, node.id(), meta.peer, &queued.flow);
                    match node.peering_relation_prepare_flow(request, wall, now) {
                        Ok(true) => {
                            if node.peering_relation_session_ready(meta.relation, meta.peer, wall) {
                                if let Err(error) =
                                    node.peering_relation_send_ip(meta.relation, meta.peer, &queued.packet, wall, now)
                                {
                                    node.record_drop(error);
                                }
                            } else if let Err(error) = node.peering_relation_demand(request, wall, now) {
                                node.record_drop(error);
                            } else {
                                keep = true;
                            }
                        }
                        Ok(false) => keep = true,
                        Err(error) => node.record_drop(error),
                    }
                }
                Some((_, meta)) if meta.kind == crate::peering::path::PathKind::Relayed => {
                    let request = relation_request(meta.relation, node.id(), meta.peer, &queued.flow);
                    match node.peering_relation_prepare_flow(request, wall, now) {
                        Ok(true) => match node.peering_relation_send_ip_relayed(
                            meta.relation,
                            meta.peer,
                            meta.via,
                            &queued.packet,
                            wall,
                            now,
                        ) {
                            Ok(()) => {}
                            Err(bee_core::Error::Rpc(
                                bee_core::RpcFailure::PeeringNotReady
                                | bee_core::RpcFailure::Conflict
                                | bee_core::RpcFailure::PeeringMemberInactive,
                            )) => keep = true,
                            Err(error) => node.record_drop(error),
                        },
                        Ok(false) => keep = true,
                        Err(error) => node.record_drop(error),
                    }
                }
                Some((_, meta)) if meta.kind == crate::peering::path::PathKind::Forwarded => {
                    match node.peering_forward_selected(meta, queued.flow, &queued.packet, wall, now) {
                        Ok(()) => {}
                        Err(Error::Rpc(
                            bee_core::RpcFailure::PeeringNotReady
                            | bee_core::RpcFailure::Conflict
                            | bee_core::RpcFailure::PeeringMemberInactive,
                        )) => keep = true,
                        Err(error) => node.record_drop(error),
                    }
                }
                Some((_, meta)) if meta.kind == crate::peering::path::PathKind::PrivacyRelay => {
                    match node.privacy_relay_member_send_ip(meta.peer, &queued.packet, wall, now) {
                        Ok(()) => {
                            self.privacy_flows.insert(queued.flow, (meta.peer, now));
                        }
                        Err(error) => node.record_drop(error),
                    }
                }
                Some(_) => node.record_drop(Error::Invalid("WINDOWS_HOST_STALE_PACKET")),
                None => {
                    if let Some((relation, peer)) = node.peering_relation_destination(queued.flow.destination, wall) {
                        if relation != queued.relation || peer != queued.peer {
                            node.record_drop(Error::Invalid("WINDOWS_HOST_STALE_PACKET"));
                            continue;
                        }
                        let request = relation_request(relation, node.id(), peer, &queued.flow);
                        if let Err(error) = node.peering_relation_demand(request, wall, now) {
                            node.record_drop(error);
                        } else {
                            keep = true;
                        }
                    } else {
                        node.record_drop(Error::Invalid("WINDOWS_HOST_STALE_PACKET"));
                    }
                }
            }
            if keep {
                remaining_bytes = remaining_bytes.saturating_add(capacity);
                remaining.push(queued);
            }
        }
        self.relation_waiting = remaining;
        self.relation_waiting_bytes = remaining_bytes;
    }

    fn deliver_relation(&mut self, node: &mut Node, wall: u64, now: u64) -> Result<()> {
        while let Some((relation, peer, packet)) = node.peering_relation_take() {
            if let Err(error) = node.peering_authorize_relation_delivery(relation, peer, &packet, wall, now) {
                node.record_drop(error);
                continue;
            }
            match self.device.write(&packet) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.ring_full = self.ring_full.saturating_add(1);
                    node.peering_relation_requeue(relation, peer, packet);
                    break;
                }
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    fn deliver_privacy_relay(&mut self, node: &mut Node, wall: u64, now: u64) -> Result<()> {
        while let Some((relation, peer, packet)) = node.privacy_relay_member_take() {
            if let Err(error) = node.peering_authorize_privacy_delivery(relation, peer, &packet, wall, now) {
                node.record_drop(error);
                continue;
            }
            match self.device.write(&packet) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.ring_full = self.ring_full.saturating_add(1);
                    node.privacy_relay_member_requeue(relation, peer, packet);
                    break;
                }
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    fn deliver(&mut self, node: &mut Node, peers: &BTreeMap<IpAddr, NodeId>, wall: u64, now: u64) -> Result<()> {
        for _ in 0..BATCH {
            let Some(received) = node.receive_ip_if(|_| true) else {
                break;
            };
            if let Ok(flow) = ip_flow(&received.packet)
                && flow.protocol == 17
                && flow.source_port == crate::peering::forward::FORWARD_PORT
                && flow.destination_port == crate::peering::forward::FORWARD_PORT
                && self.plan.addresses.contains(&flow.destination)
            {
                if peers.get(&flow.source) != Some(&received.peer) {
                    node.record_drop(Error::Rpc(bee_core::RpcFailure::PeeringDenied));
                    continue;
                }
                match node.peering_forward_member_packet(received.peer, &received.packet, wall, now) {
                    Ok(true) => continue,
                    Ok(false) => {}
                    Err(error) => {
                        node.record_drop(error);
                        continue;
                    }
                }
            }
            let valid = received.packet.len() <= MTU
                && ip_flow(&received.packet).is_ok_and(|flow| {
                    member_peer(peers, node.id(), flow.source) == Some(received.peer)
                        && self.plan.addresses.contains(&flow.destination)
                });
            if !valid {
                node.record_drop(Error::Invalid("WINDOWS_HOST_DESTINATION_OR_MTU"));
                continue;
            }
            match node.deliver_member_ip(&received, Some(now), || {
                self.device.write(&received.packet).map_err(Error::Io)
            }) {
                Ok(()) => {}
                Err(Error::Io(error)) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.ring_full = self.ring_full.saturating_add(1);
                    node.record_drop(Error::Invalid("WINDOWS_HOST_RING_FULL"));
                }
                Err(error @ Error::Io(_)) => return Err(error),
                Err(error) => node.record_drop(error),
            }
        }
        Ok(())
    }
}
