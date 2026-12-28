use super::{Bridge, ip_flow};
use crate::Node;
use bee_core::{Error, NodeId, Result, RpcFailure};
use bee_path::manager::FlowKey;
#[cfg(test)]
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ForwardTo {
    Refused,
    Tun,
    Lan,
}

impl ForwardTo {
    pub(super) fn service_gated(self) -> bool {
        self == Self::Tun
    }
}

impl Bridge {
    pub(super) fn local_relation(
        &mut self,
        node: &mut Node,
        relation: bee_core::peering::authorization::PeeringRelationId,
        peer: NodeId,
        packet: Vec<u8>,
        (wall, now): (u64, u64),
    ) -> Result<()> {
        let flow = ip_flow(&packet)?;
        if !node.peering_relation_owns_address(flow.source, wall) {
            return Err(Error::Rpc(RpcFailure::PeeringMemberEgressDenied));
        }
        check_len(&packet, node.transports.tun_mtu)?;
        node.peering_relation_send_ip(relation, peer, &packet, wall, now)?;
        if !self.first_peering_tx && self.host.is_some() {
            super::super::runtime::startup_stage("first_peering_tx");
            self.first_peering_tx = true;
        }
        self.stats.sent += 1;
        Ok(())
    }

    pub(super) fn local_relayed_relation(
        &mut self,
        node: &mut Node,
        meta: crate::peering::path::PathMeta,
        packet: &[u8],
        (wall, now): (u64, u64),
    ) -> Result<()> {
        let flow = ip_flow(packet)?;
        if !node.peering_relation_owns_address(flow.source, wall) {
            return Err(Error::Rpc(RpcFailure::PeeringMemberEgressDenied));
        }
        check_len(packet, node.transports.tun_mtu)?;
        node.peering_relation_send_ip_relayed(meta.relation, meta.peer, meta.via, packet, wall, now)?;
        if !self.first_peering_tx && self.host.is_some() {
            super::super::runtime::startup_stage("first_peering_tx");
            self.first_peering_tx = true;
        }
        self.stats.sent += 1;
        Ok(())
    }

    pub(super) fn local_forwarded(
        &mut self,
        node: &mut Node,
        meta: crate::peering::path::PathMeta,
        flow: FlowKey,
        packet: &[u8],
        (wall, now): (u64, u64),
    ) -> Result<()> {
        check_len(packet, node.transports.tun_mtu)?;
        node.peering_forward_selected(meta, flow, packet, wall, now)?;
        if !self.first_peering_tx && self.host.is_some() {
            super::super::runtime::startup_stage("first_peering_tx");
            self.first_peering_tx = true;
        }
        self.stats.sent += 1;
        Ok(())
    }

    pub(super) fn deliver_relation(&mut self, node: &mut Node, wall: u64, now: u64) {
        while let Some((relation, peer, packet)) = node.peering_relation_take() {
            let Some(host) = self.host.as_mut() else {
                self.stats.no_tun += 1;
                self.stats.dropped += 1;
                continue;
            };
            if host.write_blocked {
                node.peering_relation_requeue(relation, peer, packet);
                break;
            }
            if let Err(error) = node.peering_authorize_relation_delivery(relation, peer, &packet, wall, now) {
                self.stats.dropped += 1;
                node.record_drop(error);
                continue;
            }
            match host.tun.write_packet(&packet) {
                Ok(()) => self.stats.writes += 1,
                Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    self.stats.dropped += 1;
                    host.write_blocked = true;
                    node.peering_relation_requeue(relation, peer, packet);
                    break;
                }
                Err(error) => {
                    self.stats.dropped += 1;
                    node.record_drop(error);
                }
            }
        }
    }

    pub(super) fn local_privacy_relay(
        &mut self,
        node: &mut Node,
        peer: NodeId,
        packet: Vec<u8>,
        (wall, now): (u64, u64),
    ) -> Result<()> {
        let flow = ip_flow(&packet)?;
        if !node.peering_relation_owns_address(flow.source, wall) {
            return Err(Error::Rpc(RpcFailure::PeeringMemberEgressDenied));
        }
        check_len(&packet, node.transports.tun_mtu)?;
        node.privacy_relay_member_send_ip(peer, &packet, wall, now)?;
        self.stats.sent += 1;
        Ok(())
    }

    pub(super) fn deliver_privacy_relay(&mut self, node: &mut Node, wall: u64, now: u64) {
        while let Some((relation, peer, packet)) = node.privacy_relay_member_take() {
            let Some(host) = self.host.as_mut() else {
                self.stats.no_tun += 1;
                self.stats.dropped += 1;
                continue;
            };
            if host.write_blocked {
                node.privacy_relay_member_requeue(relation, peer, packet);
                break;
            }
            if let Err(error) = node.peering_authorize_privacy_delivery(relation, peer, &packet, wall, now) {
                self.stats.dropped += 1;
                node.record_drop(error);
                continue;
            }
            match host.tun.write_packet(&packet) {
                Ok(()) => self.stats.writes += 1,
                Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    self.stats.dropped += 1;
                    host.write_blocked = true;
                    node.privacy_relay_member_requeue(relation, peer, packet);
                    break;
                }
                Err(error) => {
                    self.stats.dropped += 1;
                    node.record_drop(error);
                }
            }
        }
    }
}

fn check_len(packet: &[u8], mtu: usize) -> Result<()> {
    if packet.len() > mtu {
        return Err(Error::Transport(bee_core::TransportError::PeeringMtuExceeded));
    }
    Ok(())
}

#[cfg(test)]
impl Bridge {
    pub(crate) fn test_privacy_relay_send(&mut self, node: &mut Node, packet: &[u8], clock: (u64, u64)) -> Result<()> {
        let flow = ip_flow(packet)?;
        let (selected, meta) = node
            .peering_path_select(flow.destination, flow, packet.len(), clock.0, clock.1)?
            .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
        match meta.kind {
            crate::peering::path::PathKind::PrivacyRelay => {
                self.local_privacy_relay(node, meta.peer, packet.to_vec(), clock)?;
                node.peering_path_note_bytes(selected.path, packet.len(), true, clock.1);
                Ok(())
            }
            crate::peering::path::PathKind::Direct
            | crate::peering::path::PathKind::Forwarded
            | crate::peering::path::PathKind::Relayed => Err(Error::Rpc(RpcFailure::PeeringNotReady)),
        }
    }

    pub(crate) fn test_privacy_relay_receive(&mut self, node: &mut Node, clock: (u64, u64)) -> Result<()> {
        self.deliver_privacy_relay(node, clock.0, clock.1);
        Ok(())
    }

    pub(crate) fn test_relation_forward_send(
        &mut self,
        node: &mut Node,
        packet: &[u8],
        clock: (u64, u64),
    ) -> Result<()> {
        let flow = ip_flow(packet)?;
        let (selected, meta) = node
            .peering_path_select(flow.destination, flow, packet.len(), clock.0, clock.1)?
            .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
        match meta.kind {
            crate::peering::path::PathKind::Forwarded => {
                self.local_forwarded(node, meta, flow, packet, clock)?;
                node.peering_path_note_bytes(selected.path, packet.len(), true, clock.1);
                Ok(())
            }
            _ => Err(Error::Rpc(RpcFailure::PeeringNotReady)),
        }
    }

    pub(crate) fn test_relation_send(&mut self, node: &mut Node, packet: &[u8], clock: (u64, u64)) -> Result<()> {
        let flow = ip_flow(packet)?;
        let (selected, meta) = node
            .peering_path_select(flow.destination, flow, packet.len(), clock.0, clock.1)?
            .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
        match meta.kind {
            crate::peering::path::PathKind::Direct => {
                self.local_relation(node, meta.relation, meta.peer, packet.to_vec(), clock)?;
                node.peering_path_note_bytes(selected.path, packet.len(), true, clock.1);
                Ok(())
            }
            crate::peering::path::PathKind::PrivacyRelay
            | crate::peering::path::PathKind::Forwarded
            | crate::peering::path::PathKind::Relayed => Err(Error::Rpc(RpcFailure::PeeringNotReady)),
        }
    }

    pub(crate) fn test_relation_receive(&mut self, node: &mut Node, clock: (u64, u64)) -> Result<()> {
        self.deliver_relation(node, clock.0, clock.1);
        Ok(())
    }

    pub(crate) fn test_member_receive(&mut self, node: &mut Node, (wall, now): (u64, u64)) {
        let Some(view) = node.address_view() else {
            return;
        };
        let mut local = Vec::new();
        let mut addresses = BTreeMap::new();
        for entry in view
            .entries
            .into_iter()
            .filter(|entry| entry.kind != bee_core::management::AddressClaimKind::Guest)
        {
            addresses.insert(entry.address, entry.node);
            if entry.node == node.id() {
                local.push(entry.address);
            }
        }
        self.deliver_member(node, &local, &addresses, wall, now);
    }

    pub(crate) fn test_relation_flush(&mut self, node: &mut Node, clock: (u64, u64)) {
        let addresses: BTreeMap<_, _> = node
            .address_view()
            .unwrap()
            .entries
            .into_iter()
            .map(|e| (e.address, e.node))
            .collect();
        self.flush_peering(node, &addresses, clock);
    }

    pub(crate) fn test_discovery_submit(&mut self, node: &mut Node, packet: &[u8], clock: (u64, u64)) -> Result<()> {
        let flow = ip_flow(packet)?;
        if !node.peering_relation_owns_address(flow.source, clock.0) {
            return Err(Error::Rpc(RpcFailure::PeeringMemberEgressDenied));
        }
        let _ = node.peering_material_tick(clock.0, clock.1);
        if !self.enqueue_discovery_waiting(flow, packet.to_vec(), clock.1) {
            return Err(Error::Rpc(RpcFailure::PeeringFlowCapacity));
        }
        Ok(())
    }

    pub(crate) fn test_discovery_flush(&mut self, node: &mut Node, clock: (u64, u64)) {
        self.test_relation_flush(node, clock);
    }
}
