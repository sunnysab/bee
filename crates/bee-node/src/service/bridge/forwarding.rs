use super::{Bridge, HostIo, ip_flow, relation_request};
use crate::{
    Node, Received,
    peering::{ForwardingIdentity, ForwardingSession},
};
use bee_core::RpcFailure;
use bee_core::{
    Error, NodeId, PeerContextId, Result, SessionScope,
    conntrack::{self, Conntrack, DynamicLease},
    firewall::{self, Authorization, DenyReason, Direction, RuleSet, Verdict},
    packet::PacketView,
};
use bee_path::manager::FlowKey;
use std::{
    collections::BTreeMap,
    net::IpAddr,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

mod hop;
#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ForwardTo {
    Refused,
    Tun,
    Lan,
    Member(NodeId),
    Peering(PeerContextId),
}

impl ForwardTo {
    pub(super) fn service_gated(self) -> bool {
        self == Self::Tun
    }
}

#[derive(Clone, Copy)]
pub(super) enum LocalIngress {
    Tun,
    Member(NodeId),
}

pub(super) struct Forwarding {
    table: Conntrack,
    scopes: BTreeMap<PeerContextId, Policy>,
}

struct Policy {
    facts: (u64, ForwardingIdentity),
    pending: Option<Arc<crate::management::PendingFirewall>>,
    version: u64,
    rules: RuleSet,
}

impl Default for Forwarding {
    fn default() -> Self {
        Self {
            table: Conntrack::new(conntrack::MAX_ENTRIES),
            scopes: BTreeMap::new(),
        }
    }
}

impl Forwarding {
    fn policy(
        &mut self,
        node: &Node,
        context: PeerContextId,
        session: ForwardingSession,
        instant: Instant,
        (wall, now): (u64, u64),
    ) -> Result<(&mut Conntrack, &RuleSet, Authorization)> {
        let state = node.authorized_config()?;
        let view = node
            .access_gate
            .management_view
            .as_ref()
            .filter(|view| view.active())
            .ok_or(Error::Governance(
                bee_core::management::GovernanceError::ViewUnavailable,
            ))?;
        let facts = (view.version.load(Ordering::Acquire), session.identity);
        let pending = node.pending_firewall(&context.bytes());
        let new_rules = || {
            state
                .configured_firewall_rules(&context.bytes())
                .into_iter()
                .map(|(mut rule, _)| {
                    // 旧规则按原范围拒绝，新拒绝同时生效，新放行须等提交。
                    if pending.is_some_and(|change| change.rule == rule.rule) {
                        rule.effect = bee_core::management::Effect::Deny;
                    }
                    rule
                })
                .chain(pending.and_then(|change| change.deny.clone()))
                .collect()
        };
        let policy = self.scopes.entry(context).or_insert_with(|| Policy {
            facts,
            pending: pending.cloned(),
            version: 1,
            rules: new_rules(),
        });
        let rules_changed = policy.facts.0 != facts.0 || policy.pending.as_ref() != pending;
        if policy.facts.1 != facts.1 || rules_changed {
            policy.version = policy
                .version
                .checked_add(1)
                .ok_or(Error::Invalid("PEERING_POLICY_VERSION_EXHAUSTED"))?;
            if rules_changed {
                let rules = new_rules();
                // 同一视图内也要即时撤权。跳过治理版本或会话换代时清空整个上下文。
                let affected = if policy.facts.0 == facts.0 {
                    Some(&[][..])
                } else if policy.facts.0.checked_add(1) == Some(facts.0) {
                    node.management_plane
                        .as_ref()
                        .and_then(|plane| plane.changed_member_addresses())
                } else {
                    None
                };
                if policy.facts.1 == facts.1
                    && let Some(addresses) = affected
                {
                    self.table
                        .advance_firewall(context.bytes(), policy.version, &policy.rules, &rules, addresses);
                }
                policy.rules = rules;
                policy.pending = pending.cloned();
            }
            policy.facts = facts;
        }
        let dynamic_lease = match session.identity {
            ForwardingIdentity::Static(_) => None,
            ForwardingIdentity::Dynamic(_) => Some(DynamicLease {
                generation: session.generation,
                valid_until: session.authorized_until,
                deadline: instant
                    .checked_add(Duration::from_millis(session.expires_at_ms.saturating_sub(now)))
                    .ok_or(Error::Rpc(RpcFailure::PeeringSessionExpired))?,
            }),
        };
        Ok((
            &mut self.table,
            &policy.rules,
            Authorization {
                wall_now: view.wall_at(Some(now)).max(wall),
                valid_until: session.authorized_until,
                dynamic_lease,
                version: policy.version,
            },
        ))
    }
}

impl Bridge {
    pub(super) fn local_peering(
        &mut self,
        node: &mut Node,
        ingress: LocalIngress,
        flow: FlowKey,
        mut packet: Vec<u8>,
        clock @ (wall, now): (u64, u64),
    ) -> Result<()> {
        let route = node.peering_egress(flow.source, flow.destination, wall)?;
        let own = node.id();
        let context = route.context;
        let egress = match ingress {
            LocalIngress::Tun
                if route.exports(flow.source)
                    && route.imports(flow.destination)
                    && node.peering_is_member_address(flow.source, own, now)
                    && node.peering_is_external(flow.destination, now) =>
            {
                ForwardTo::Peering(context)
            }
            LocalIngress::Member(peer)
                if node.peering_gateway_member_shape(context, peer, flow.source, flow.destination, now) =>
            {
                ForwardTo::Peering(context)
            }
            _ => ForwardTo::Refused,
        };
        let ForwardTo::Peering(context) = egress else {
            return Err(Error::Rpc(RpcFailure::PeeringMemberIngressDenied));
        };
        let session = node.peering_forwarding_session(context, wall, now)?;
        // 成员过境包不经过本机 TUN，由下一段的实际帧预算决定是否分片。
        if matches!(ingress, LocalIngress::Tun) {
            check_len(&packet, node.transports.tun_mtu)?;
            node.check_packet_acl(session.remote, true, &packet, Some(now))?;
        }
        let instant = Instant::now();
        let (table, rules, authorization) = self.forwarding.policy(node, context, session, instant, clock)?;
        let ip = PacketView::parse(&packet)?;
        let Verdict::Allow { change, .. } = table.evaluate(
            context.bytes(),
            ip,
            Direction::LocalToRemote,
            rules,
            (authorization, instant),
            None,
        ) else {
            return Err(Error::Rpc(RpcFailure::PeeringFirewallDenied));
        };
        let local = match ingress {
            LocalIngress::Tun => own,
            LocalIngress::Member(peer) => peer,
        };
        let admission = node.peering_authorize_packet(context, session, local, true, &packet, wall)?;
        let delivery = (|| -> Result<()> {
            if let LocalIngress::Member(peer) = ingress
                && !hop::decrement(&mut packet)?
            {
                Self::return_time_exceeded(node, &packet, ForwardTo::Member(peer), context, clock)?;
                self.stats.sent += 1;
                return Err(Error::Invalid("PEERING_HOP_LIMIT_EXCEEDED"));
            }
            node.send_peering_ip(context, &packet, wall, now)
        })();
        if let Err(error) = delivery {
            node.peering_cancel_admission(admission);
            return Err(error);
        }
        node.peering_forwarded(admission.0, packet.len());
        if !self.first_peering_tx && self.host.is_some() {
            super::super::runtime::startup_stage("first_peering_tx");
            self.first_peering_tx = true;
        }
        change.commit();
        self.stats.sent += 1;
        Ok(())
    }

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

    pub(super) fn local_forwarded(
        &mut self,
        node: &mut Node,
        meta: crate::peering::path::PathMeta,
        flow: FlowKey,
        packet: &[u8],
        (wall, now): (u64, u64),
    ) -> Result<()> {
        check_len(packet, node.transports.tun_mtu)?;
        let relation = meta.relation;
        let peer = meta.peer;
        let via = meta.via;
        if node.peering_forward_route(relation, peer, wall) == Some(via) {
            node.peering_forward_member_reply(relation, peer, via, packet, wall, now)?;
        } else {
            let request = relation_request(relation, node.id(), peer, &flow);
            if node.peering_access_credential_current(&request, wall, 5) {
                node.peering_forward_member_data(relation, peer, via, packet, wall, now)?;
            } else {
                node.peering_forward_ensure_access_credential(relation, request, via, wall, now)?;
                return Err(Error::Rpc(RpcFailure::PeeringNotReady));
            }
        }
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
            let flow = match ip_flow(&packet) {
                Ok(flow) => flow,
                Err(_) => {
                    self.stats.dropped += 1;
                    continue;
                }
            };
            if !node.peering_relation_owns_address(flow.destination, wall) {
                self.stats.dropped += 1;
                continue;
            }
            let forwarding = ForwardingSession {
                identity: ForwardingIdentity::Dynamic([0; 16]),
                generation: 1,
                data_epoch: [0; 16],
                authorized_until: wall.saturating_add(60),
                expires_at_ms: 0,
                remote: peer,
            };
            if let Err(error) = node.peering_authorize_relation(relation, forwarding, node.id(), false, &packet, wall) {
                self.stats.dropped += 1;
                node.record_drop(error);
                continue;
            }
            if let Err(error) = node.check_packet_acl(peer, false, &packet, Some(now)) {
                self.stats.dropped += 1;
                node.record_drop(error);
                continue;
            }
            if flow.protocol == 6 {
                match node.service_external_tcp_allowed(flow.destination_port, wall, now) {
                    Ok(true) => {}
                    Ok(false) => {
                        self.stats.dropped += 1;
                        node.record_drop(Error::Rpc(RpcFailure::ServiceAclDenied));
                        continue;
                    }
                    Err(error) => {
                        self.stats.dropped += 1;
                        node.record_drop(error);
                        continue;
                    }
                }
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
            let flow = match ip_flow(&packet) {
                Ok(flow) => flow,
                Err(_) => {
                    self.stats.dropped += 1;
                    continue;
                }
            };
            if !node.peering_relation_owns_address(flow.destination, wall) {
                self.stats.dropped += 1;
                continue;
            }
            let active = node
                .management_state()
                .and_then(|state| state.peering_relation(&relation.bytes()).cloned())
                .is_some_and(|entry| entry.relation.active_at(wall));
            if !active || !node.privacy_member_eligible(node.id(), wall) || !node.privacy_member_eligible(peer, wall) {
                self.stats.dropped += 1;
                continue;
            }
            if let Err(error) = node.check_management_access(peer, false, Some(now)) {
                self.stats.dropped += 1;
                node.record_drop(error);
                continue;
            }
            if let Err(error) = node.check_packet_acl(peer, false, &packet, Some(now)) {
                self.stats.dropped += 1;
                node.record_drop(error);
                continue;
            }
            if flow.protocol == 6 {
                match node.service_external_tcp_allowed(flow.destination_port, wall, now) {
                    Ok(true) => {}
                    Ok(false) => {
                        self.stats.dropped += 1;
                        node.record_drop(Error::Rpc(RpcFailure::ServiceAclDenied));
                        continue;
                    }
                    Err(error) => {
                        self.stats.dropped += 1;
                        node.record_drop(error);
                        continue;
                    }
                }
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

    pub(super) fn remote_peering(
        &mut self,
        node: &mut Node,
        mut received: Received,
        addresses: &BTreeMap<IpAddr, NodeId>,
        clock @ (wall, now): (u64, u64),
    ) -> Result<()> {
        let ip = PacketView::parse(&received.packet)?;
        let source = ip.source();
        let destination = ip.destination();
        let (context, session, grant) = match received.scope {
            SessionScope::Peering(context) => {
                let forwarding = node.peering_forwarding_session(context, wall, now)?;
                if forwarding.data_epoch != received.epoch
                    && !node.static_ingress_epoch(context, received.epoch, wall, now)
                {
                    return Err(Error::Rpc(RpcFailure::PeeringWrongOrigin));
                }
                (context, forwarding, None)
            }
            SessionScope::Dynamic(link) => {
                let ingress = node.dynamic_ingress_session(link, received.epoch, clock)?;
                (ingress.context, ingress.forwarding, Some(ingress.grant))
            }
            SessionScope::Member(_) => return Err(Error::Invalid("PEERING_WRONG_SCOPE")),
        };
        let remote = session.remote;
        if remote != received.peer || remote != received.ingress {
            return Err(Error::Rpc(RpcFailure::PeeringWrongOrigin));
        }
        if grant.is_some_and(|grant| grant.node_id() != remote) {
            return Err(Error::Rpc(RpcFailure::PeeringSourceNotGranted));
        }
        if let Some(grant) = grant
            && !grant.addresses.iter().any(|entry| entry.address == source)
        {
            node.transit_authorizes(context, grant, source, destination, wall)
                .map_err(|_| Error::Rpc(RpcFailure::PeeringSourceNotGranted))?;
        }
        let route = node
            .peering_import(source)
            .filter(|route| {
                route.context == context
                    && route.local_gateway == node.id()
                    && route.imports(source)
                    && route.exports(destination)
            })
            .ok_or(Error::Rpc(RpcFailure::PeeringPrefixDenied))?;
        let own = node.id();
        let egress = match addresses.get(&destination).copied() {
            Some(owner)
                if owner == own
                    && node.peering_is_external(source, now)
                    && node.peering_is_member_address(destination, own, now) =>
            {
                ForwardTo::Tun
            }
            Some(owner) if node.peering_gateway_member_shape(context, owner, destination, source, now) => {
                ForwardTo::Member(owner)
            }
            _ => return Err(Error::Rpc(RpcFailure::PeeringMemberEgressDenied)),
        };
        let flow = super::flow::from_view(ip)?;
        let quote = hop::quoted_error(ip, &received.packet, node.transports.tun_mtu);
        let quoted = quote.as_deref().map(PacketView::parse).transpose()?;
        if quoted.is_some_and(|quoted| {
            quoted.source() != destination
                || !route.imports(quoted.destination())
                || !node.peering_is_external(quoted.destination(), now)
        }) {
            return Err(Error::Rpc(RpcFailure::PeeringFirewallDenied));
        }
        if egress == ForwardTo::Tun {
            node.check_packet_acl(remote, false, &received.packet, Some(now))?;
            if flow.protocol == 6 && !node.service_external_tcp_allowed(flow.destination_port, wall, now)? {
                return Err(Error::Rpc(RpcFailure::ServiceAclDenied));
            }
        }
        let instant = Instant::now();
        let (table, rules, authorization) = self.forwarding.policy(node, context, session, instant, clock)?;
        let change = if let Some(quoted) = quoted {
            if !firewall::allows_related(
                table,
                context.bytes(),
                quoted,
                Direction::LocalToRemote,
                rules,
                authorization,
                instant,
            ) {
                return Err(Error::Rpc(RpcFailure::PeeringFirewallDenied));
            }
            None
        } else {
            match table.evaluate(
                context.bytes(),
                ip,
                Direction::RemoteToLocal,
                rules,
                (authorization, instant),
                Some(&received.scope),
            ) {
                Verdict::Allow { change, .. } => Some(change),
                Verdict::Deny(DenyReason::Capacity) if matches!(received.scope, SessionScope::Dynamic(_)) => {
                    return Err(Error::Rpc(RpcFailure::PeeringFlowCapacity));
                }
                Verdict::Deny(_) => return Err(Error::Rpc(RpcFailure::PeeringFirewallDenied)),
            }
        };
        let local = match egress {
            ForwardTo::Tun => own,
            ForwardTo::Member(peer) => peer,
            _ => unreachable!("peering ingress exits only on the local network"),
        };
        let admission = node.peering_authorize_packet(context, session, local, false, &received.packet, wall)?;
        if let ForwardTo::Member(peer) = egress
            && !node.is_aggregate_flow(flow)
            && !node.mesh_path_ready(peer, now)
        {
            node.peering_cancel_admission(admission);
            node.connect_mesh(peer)?;
            return self.wait_for_path(node, peer, flow, super::WaitingSource::Peering(Box::new(received)), now);
        }
        let admitted_bytes = received.packet.len();
        let delivery = (|| -> Result<()> {
            match egress {
                ForwardTo::Tun => {
                    let mtu = node.transports.tun_mtu;
                    if received.packet.len() > mtu {
                        // 仅对获准且要求禁止分片的原始业务包回应，不为丢弃的包提交连接状态。
                        if self.host.is_some()
                            && quoted.is_none()
                            && (source.is_ipv6() || received.packet[6] & 0x40 != 0)
                        {
                            let error = hop::error_packet(
                                hop::IcmpError::PacketTooBig,
                                &received.packet,
                                destination,
                                source,
                                mtu,
                            )?;
                            node.check_packet_acl(remote, true, &error, Some(now))?;
                            node.send_peering_ip(context, &error, wall, now)?;
                            self.stats.sent += 1;
                        }
                        return Err(Error::Transport(bee_core::TransportError::PeeringMtuExceeded));
                    }
                    write_tun(self.host.as_mut(), &received.packet)?;
                }
                ForwardTo::Member(peer) => {
                    if !hop::decrement(&mut received.packet)? {
                        if quoted.is_none() {
                            Self::return_time_exceeded(
                                node,
                                &received.packet,
                                ForwardTo::Peering(context),
                                context,
                                clock,
                            )?;
                            self.stats.sent += 1;
                        }
                        return Err(Error::Invalid("PEERING_HOP_LIMIT_EXCEEDED"));
                    }
                    node.send_peering_to_member(context, peer, flow, &received.packet, now)?;
                }
                _ => unreachable!("peering ingress exits only on the local network"),
            }
            Ok(())
        })();
        if let Err(error) = delivery {
            node.peering_cancel_admission(admission);
            return Err(error);
        }
        node.peering_forwarded(admission.0, admitted_bytes);
        if !self.first_peering_rx && self.host.is_some() {
            super::super::runtime::startup_stage("first_peering_rx");
            self.first_peering_rx = true;
        }
        if let Some(change) = change {
            change.commit();
        }
        match egress {
            ForwardTo::Tun => self.stats.writes += 1,
            _ => self.stats.sent += 1,
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn peering_test_ingress(node: &mut Node, received: Received, clock: (u64, u64)) -> Result<()> {
        Self::default().remote_peering(node, received, &BTreeMap::new(), clock)
    }

    fn return_time_exceeded(
        node: &mut Node,
        original: &[u8],
        reverse: ForwardTo,
        context: PeerContextId,
        (wall, now): (u64, u64),
    ) -> Result<()> {
        let ip = PacketView::parse(original)?;
        let is_v6 = ip.source().is_ipv6();
        let own = node.id();
        let source = if reverse == ForwardTo::Peering(context) {
            node.peering_import(ip.source()).and_then(|route| {
                node.address_view()?.entries.into_iter().find_map(|entry| {
                    (entry.node == own && entry.address.is_ipv6() == is_v6 && route.exports(entry.address))
                        .then_some(entry.address)
                })
            })
        } else {
            node.business_ip(own, is_v6, wall)
        }
        .ok_or(Error::Invalid("PEERING_ICMP_NO_SOURCE"))?;
        let error = hop::error_packet(
            hop::IcmpError::TimeExceeded,
            original,
            source,
            ip.source(),
            node.transports.tun_mtu,
        )?;
        match reverse {
            ForwardTo::Member(peer) => {
                node.send_mesh(peer, ip_flow(&error)?, &error, 8, now)?;
            }
            ForwardTo::Peering(context) => {
                if node.peering_egress(source, ip.source(), wall)?.context != context {
                    return Err(Error::Rpc(RpcFailure::PeeringRouteDenied));
                }
                let remote = node.peering_forwarding_session(context, wall, now)?.remote;
                node.check_packet_acl(remote, true, &error, Some(now))?;
                node.send_peering_ip(context, &error, wall, now)?;
            }
            _ => unreachable!("a router sends time exceeded back through the ingress network"),
        }
        Ok(())
    }
}

fn check_len(packet: &[u8], mtu: usize) -> Result<()> {
    if packet.len() > mtu {
        return Err(Error::Transport(bee_core::TransportError::PeeringMtuExceeded));
    }
    Ok(())
}

fn write_tun(host: Option<&mut HostIo>, packet: &[u8]) -> Result<()> {
    let host = host.ok_or(Error::Invalid("PEERING_NO_TUN"))?;
    if host.write_blocked {
        return Err(Error::Invalid("PEERING_TUN_BLOCKED"));
    }
    host.tun.write_packet(packet).inspect_err(|error| {
        if matches!(error, Error::Io(error) if error.kind() == std::io::ErrorKind::WouldBlock) {
            host.write_blocked = true;
        }
    })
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
            crate::peering::path::PathKind::Direct | crate::peering::path::PathKind::Forwarded => {
                Err(Error::Rpc(RpcFailure::PeeringNotReady))
            }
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
            crate::peering::path::PathKind::PrivacyRelay | crate::peering::path::PathKind::Forwarded => {
                Err(Error::Rpc(RpcFailure::PeeringNotReady))
            }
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
        self.flush_relation_waiting(node, clock);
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
        self.flush_discovery_waiting(node, clock);
        self.flush_relation_waiting(node, clock);
    }
}
