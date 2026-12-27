//! 目标网中继：在 A-B 已认证关系会话与 B-C 本网加密 Mesh 之间转交 A-C 端到端关系帧。
//!
//! B 只转交不透明关系帧并核对外层关系、目标成员、授权与资源限额；A-C 握手和业务授权仍由
//! 端点通过既有关系会话状态机完成。

use super::*;

const RELAY_PENDING_LIMIT: usize = 64;
const RELAY_SESSION_LIMIT: usize = 128;
const RELAY_FLOW_LIMIT: usize = 2048;
const RELAY_FLOW_PER_RELATION: usize = 1024;
const RELAY_PENDING_TTL_SECS: u64 = 10;
const RELAY_RETRANSMIT_SECS: u64 = 2;
const DIRECT_FALLBACK_SECS: u64 = 3;
const DIRECT_ATTEMPT_TTL_SECS: u64 = 30;

pub(super) struct RelayPending {
    handshake: RelationHandshake,
    role: PendingRole,
    gateway: NodeId,
    local_credential: PeeringMemberCredential,
    local_expires: u64,
    local_address: IpAddr,
    peer_address: IpAddr,
    started: u64,
    last_frame: Vec<u8>,
    last_sent: u64,
    first_message: Option<Vec<u8>>,
}

pub(super) struct RelayedSession {
    session: RelationSession,
    gateway: NodeId,
    local_address: IpAddr,
    peer_address: IpAddr,
}

#[derive(Clone, Copy)]
pub(super) struct RelayedFlowPin {
    gateway: NodeId,
    expires: u64,
    flow: PeeringFlowKey,
}

impl RelationWireState {
    pub(super) fn revoke_relay_access(&mut self, relation: PeeringRelationId) {
        self.direct_attempts.retain(|(entry, _), _| *entry != relation);
        self.relayed_pending.retain(|(entry, _), _| *entry != relation);
        self.relayed_sessions.retain(|(entry, _), _| *entry != relation);
        self.relayed_flows.retain(|(entry, _), _| *entry != relation);
    }

    pub(super) fn revoke_relay_relation(&mut self, relation: PeeringRelationId) {
        self.revoke_relay_access(relation);
    }

    pub(super) fn prune_relay(&mut self, wall: u64) {
        self.direct_attempts
            .retain(|_, started| wall.saturating_sub(*started) < DIRECT_ATTEMPT_TTL_SECS);
        self.relayed_pending
            .retain(|_, pending| pending.started.saturating_add(RELAY_PENDING_TTL_SECS) > wall);
        self.relayed_sessions
            .retain(|_, session| session.session.expires > wall);
        // relayed_flows 仅在低频维护及单 pin 使用时校验清理，避免每个中继帧全表扫描。
    }

    pub(crate) fn relayed_session_descriptors(
        &self,
        relation: PeeringRelationId,
        wall: u64,
    ) -> Vec<(NodeId, NodeId, u64)> {
        self.relayed_sessions
            .iter()
            .filter(|((entry, _), session)| *entry == relation && session.session.expires > wall)
            .map(|((_, peer), session)| (*peer, session.gateway, session.session.expires))
            .collect()
    }

    pub(crate) fn relayed_session(
        &self,
        relation: PeeringRelationId,
        peer: NodeId,
        wall: u64,
    ) -> Option<(NodeId, u64)> {
        self.relayed_sessions
            .get(&(relation, peer))
            .filter(|session| session.session.expires > wall)
            .map(|session| (session.gateway, session.session.expires))
    }

    pub(crate) fn relayed_pending_gateway(
        &self,
        relation: PeeringRelationId,
        peer: NodeId,
        wall: u64,
    ) -> Option<NodeId> {
        self.relayed_pending
            .get(&(relation, peer))
            .filter(|pending| pending.started.saturating_add(RELAY_PENDING_TTL_SECS) > wall)
            .map(|pending| pending.gateway)
    }

    fn relayed_flow(&self, relation: PeeringRelationId, flow: &PathFlowKey) -> Option<RelayedFlowPin> {
        self.relayed_flows.get(&(relation, *flow)).copied()
    }

    fn remove_relayed_flow(&mut self, relation: PeeringRelationId, flow: PeeringFlowKey) {
        self.relayed_flows
            .retain(|(entry_relation, _), pin| *entry_relation != relation || pin.flow != flow);
    }

    fn refresh_relayed_flow(&mut self, relation: PeeringRelationId, flow: PeeringFlowKey, expires: u64, wall: u64) {
        if expires <= wall {
            self.remove_relayed_flow(relation, flow);
            return;
        }
        for ((entry_relation, _), pin) in &mut self.relayed_flows {
            if *entry_relation == relation && pin.flow == flow {
                pin.expires = expires;
            }
        }
    }

    fn record_relayed_flow(
        &mut self,
        relation: PeeringRelationId,
        flow: PathFlowKey,
        flow_key: PeeringFlowKey,
        gateway: NodeId,
        expires: u64,
        wall: u64,
    ) -> Result<()> {
        if expires <= wall {
            return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
        }
        let reverse = PathFlowKey {
            source: flow.destination,
            destination: flow.source,
            source_port: flow.destination_port,
            destination_port: flow.source_port,
            protocol: flow.protocol,
        };
        let keys = [(relation, flow), (relation, reverse)];
        // 已绑定双向键且仍有效、同网关同授权流时只刷新期限，避免每包清理全表和统计容量。
        let bound = keys.iter().all(|key| {
            self.relayed_flows
                .get(key)
                .is_some_and(|pin| pin.expires > wall && pin.gateway == gateway && pin.flow == flow_key)
        });
        if bound {
            for key in keys {
                if let Some(pin) = self.relayed_flows.get_mut(&key) {
                    pin.expires = expires;
                }
            }
            return Ok(());
        }
        self.relayed_flows.retain(|_, pin| pin.expires > wall);
        for key in keys {
            if let Some(pin) = self.relayed_flows.get(&key)
                && (pin.gateway != gateway || pin.flow != flow_key)
            {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
        }
        let missing = keys.iter().filter(|key| !self.relayed_flows.contains_key(key)).count();
        let relation_count = self
            .relayed_flows
            .keys()
            .filter(|(entry_relation, _)| *entry_relation == relation)
            .count();
        if self.relayed_flows.len().saturating_add(missing) > RELAY_FLOW_LIMIT
            || relation_count.saturating_add(missing) > RELAY_FLOW_PER_RELATION
        {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        for key in keys {
            self.relayed_flows.insert(
                key,
                RelayedFlowPin {
                    gateway,
                    expires,
                    flow: flow_key,
                },
            );
        }
        Ok(())
    }
}

#[cfg(any(target_os = "linux", windows))]
impl Node {
    pub(crate) fn peering_relation_note_direct_attempt(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        wall: u64,
    ) {
        self.peering
            .enforcement
            .relation_wire
            .direct_attempts
            .entry((relation, peer))
            .or_insert(wall);
    }

    pub(crate) fn peering_relation_clear_direct_attempt(&mut self, relation: PeeringRelationId, peer: NodeId) {
        self.peering
            .enforcement
            .relation_wire
            .direct_attempts
            .remove(&(relation, peer));
    }

    pub(crate) fn peering_relation_direct_stalled(&self, relation: PeeringRelationId, peer: NodeId, wall: u64) -> bool {
        self.peering
            .enforcement
            .relation_wire
            .direct_attempts
            .get(&(relation, peer))
            .is_some_and(|started| wall.saturating_sub(*started) >= DIRECT_FALLBACK_SECS)
    }

    pub(crate) fn peering_relation_relay_relation_active(&self, relation: PeeringRelationId, wall: u64) -> bool {
        let Some(state) = self.management_state() else {
            return false;
        };
        let Some(entry) = state
            .peering_relation(&relation.bytes())
            .filter(|entry| entry.relation.active_at(wall))
        else {
            return false;
        };
        entry.relation.id(state.network(), state.root()).ok() == Some(relation)
    }

    pub(crate) fn peering_relation_relay_gateway_allowed(
        &self,
        relation: PeeringRelationId,
        gateway: NodeId,
        wall: u64,
    ) -> bool {
        if !self.peering_relation_relay_relation_active(relation, wall) {
            return false;
        }
        let Some(state) = self.management_state() else {
            return false;
        };
        if !state.member(&gateway, wall).is_some_and(|member| member.data) {
            return false;
        }
        state
            .peering_resources(&relation.bytes())
            .map(|entry| &entry.policy)
            .is_some_and(|policy| {
                policy.enabled && policy.access_forward && (policy.valid_until == u64::MAX || policy.valid_until > wall)
            })
    }

    /// 目录受众/目标可见性：请求者可见目标，且目标是当前活动的本网成员。
    pub(crate) fn peering_relation_relay_target_allowed(
        &self,
        relation: PeeringRelationId,
        requester: NodeId,
        requester_group: Option<u32>,
        target: NodeId,
        target_address: IpAddr,
        wall: u64,
    ) -> bool {
        if requester == target || requester == [0; 32] || target == [0; 32] {
            return false;
        }
        let Some(state) = self.management_state() else {
            return false;
        };
        let Some(relation_entry) = state
            .peering_relation(&relation.bytes())
            .filter(|entry| entry.relation.active_at(wall))
        else {
            return false;
        };
        if relation_entry.relation.id(state.network(), state.root()).ok() != Some(relation) {
            return false;
        }
        let Some(target_member) = state.member(&target, wall).filter(|member| member.data) else {
            return false;
        };
        if !self.peering_forward_node_owns_address(target, target_address, wall) {
            return false;
        }
        let Some(policy_entry) = state.peering_discovery(&relation.bytes()) else {
            return false;
        };
        let policy = &policy_entry.policy;
        let requester_info = PeeringMemberInfo {
            node: requester,
            group: requester_group,
            active: true,
        };
        let target_info = PeeringMemberInfo {
            node: target,
            group: target_member.group.map(|group| group.get()),
            active: true,
        };
        if !policy.enabled
            || (policy.valid_until != u64::MAX && policy.valid_until <= wall)
            || !policy.audience.matches(&requester_info)
            || !policy.targets.matches(&target_info)
        {
            return false;
        }
        evaluate_discovery(
            &relation_entry.relation,
            Some(policy),
            &requester_info,
            wall,
            false,
            DISCOVERY_FIELD_MEMBERS,
        )
        .allowed()
    }

    pub(crate) fn peering_relation_relay_peer_group(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        wall: u64,
    ) -> Option<Option<u32>> {
        {
            let wire = &self.peering.enforcement.relation_wire;
            if let Some(session) = wire
                .sessions
                .get(&(relation, peer))
                .filter(|session| session.expires > wall && self.relation_session_socket_valid(session))
            {
                return Some(session.peer_credential.group);
            }
            if let Some(session) = wire
                .relayed_sessions
                .get(&(relation, peer))
                .filter(|session| session.session.expires > wall)
            {
                return Some(session.session.peer_credential.group);
            }
        }
        self.peering_directory_cached(relation, wall)
            .and_then(|record| record.members.into_iter().find(|member| member.node == peer))
            .map(|member| member.group)
    }

    pub(crate) fn peering_relation_relay_gateway_pinned(
        &self,
        relation: PeeringRelationId,
        peer: NodeId,
        gateway: NodeId,
        wall: u64,
    ) -> bool {
        let wire = &self.peering.enforcement.relation_wire;
        wire.relayed_pending_gateway(relation, peer, wall) == Some(gateway)
            || wire
                .relayed_session(relation, peer, wall)
                .is_some_and(|(current, _)| current == gateway)
    }

    pub(crate) fn peering_relation_relay_session(
        &self,
        relation: PeeringRelationId,
        peer: NodeId,
        wall: u64,
    ) -> Option<(NodeId, u64)> {
        self.peering
            .enforcement
            .relation_wire
            .relayed_session(relation, peer, wall)
    }

    pub(crate) fn peering_relation_relay_flow_gateway(
        &mut self,
        relation: PeeringRelationId,
        flow: &PathFlowKey,
        wall: u64,
    ) -> Option<NodeId> {
        let pin = self.peering.enforcement.relation_wire.relayed_flow(relation, flow)?;
        let generation = self
            .management_state()
            .and_then(|state| state.peering_relation(&relation.bytes()))
            .filter(|entry| entry.relation.active_at(wall))
            .map(|entry| entry.relation.generation);
        let active = self.peering.enforcement.flows.active_flow(pin.flow, wall);
        if pin.expires > wall
            && generation.is_some_and(|generation| active.is_some_and(|active| active.generation == generation))
        {
            Some(pin.gateway)
        } else {
            self.peering
                .enforcement
                .relation_wire
                .remove_relayed_flow(relation, pin.flow);
            None
        }
    }

    pub(crate) fn peering_relation_refresh_relayed_flow_pin(
        &mut self,
        relation: PeeringRelationId,
        flow: PeeringFlowKey,
        expires: u64,
        wall: u64,
    ) {
        self.peering
            .enforcement
            .relation_wire
            .refresh_relayed_flow(relation, flow, expires, wall);
    }

    pub(crate) fn peering_relation_prune_inactive_relayed_flows(&mut self, wall: u64) {
        let enforcement = &mut self.peering.enforcement;
        let flows = &enforcement.flows;
        let relation_wire = &mut enforcement.relation_wire;
        relation_wire
            .relayed_flows
            .retain(|_, pin| pin.expires > wall && flows.active_flow(pin.flow, wall).is_some());
    }

    fn peering_relation_pin_relayed_flow(
        &mut self,
        relation: PeeringRelationId,
        path_flow: PathFlowKey,
        flow: PeeringFlowKey,
        expires: u64,
        gateway: NodeId,
        wall: u64,
    ) -> Result<()> {
        self.peering
            .enforcement
            .relation_wire
            .record_relayed_flow(relation, path_flow, flow, gateway, expires, wall)
    }

    fn peering_relation_relay_capacity(&self, relation: PeeringRelationId, peer: NodeId, wall: u64) -> Result<()> {
        let wire = &self.peering.enforcement.relation_wire;
        if wire.relayed_pending.len() >= RELAY_PENDING_LIMIT || wire.relayed_sessions.len() >= RELAY_SESSION_LIMIT {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        if let Some(state) = self.management_state()
            && let Some(entry) = state.peering_resources(&relation.bytes())
        {
            let policy = &entry.policy;
            if !policy.enabled || (policy.valid_until != u64::MAX && policy.valid_until <= wall) {
                return Err(Error::Rpc(RpcFailure::RateLimited));
            }
            let active = wire
                .sessions
                .iter()
                .filter(|((entry_relation, _), session)| {
                    *entry_relation == relation && session.expires > wall && self.relation_session_socket_valid(session)
                })
                .count()
                + wire
                    .relayed_sessions
                    .iter()
                    .filter(|((entry_relation, _), session)| {
                        *entry_relation == relation && session.session.expires > wall
                    })
                    .count();
            if active >= usize::from(policy.max_sessions) {
                return Err(Error::Rpc(RpcFailure::RateLimited));
            }
            let pending = wire
                .relayed_pending
                .keys()
                .filter(|(entry, entry_peer)| *entry == relation && *entry_peer != peer)
                .count();
            if pending >= usize::from(policy.max_pending) {
                return Err(Error::Rpc(RpcFailure::RateLimited));
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn peering_relation_relay_send_raw(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        gateway: NodeId,
        local_address: IpAddr,
        peer_address: IpAddr,
        inner: &[u8],
        control: bool,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let envelope = crate::peering::forward::ForwardEnvelope {
            relation,
            kind: crate::peering::forward::ForwardKind::Relayed,
            sender: self.id(),
            sender_address: local_address,
            target: peer,
            target_address: peer_address,
            payload_kind: if control {
                crate::peering::forward::PAYLOAD_CONTROL
            } else {
                crate::peering::forward::PAYLOAD_DATA
            },
            fragment_id: 0,
            fragment_index: 0,
            fragment_count: 1,
            credential: None,
            payload: inner.to_vec(),
        };
        let gateway_local = self
            .management_state()
            .is_some_and(|state| state.member(&gateway, wall).is_some());
        if gateway_local {
            self.peering_relay_send_member_envelope(gateway, envelope, wall, now)
        } else {
            self.peering_relay_send_relation_envelope(relation, gateway, envelope, wall)
        }
    }

    /// 已经存在的 A-C 关系会话在关系密文中发送控制或探测明文。
    pub(crate) fn peering_relation_relay_send_plaintext(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        gateway: NodeId,
        plaintext: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let key = (relation, peer);
        let (local_address, peer_address, local_credential, peer_credential) = {
            let session = self
                .peering
                .enforcement
                .relation_wire
                .relayed_sessions
                .get(&key)
                .filter(|session| session.gateway == gateway && session.session.expires > wall)
                .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
            (
                session.local_address,
                session.peer_address,
                session.session.local_credential.clone(),
                session.session.peer_credential.clone(),
            )
        };
        self.relation_session_credentials_permitted(relation, &local_credential, &peer_credential)?;
        let frame = {
            let session = self
                .peering
                .enforcement
                .relation_wire
                .relayed_sessions
                .get_mut(&key)
                .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
            seal_relation_transport_frame(relation, &mut session.session.transport, plaintext)?
        };
        self.peering_relation_relay_send_raw(
            relation,
            peer,
            gateway,
            local_address,
            peer_address,
            &frame,
            false,
            wall,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn peering_relation_send_ip_relayed(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        gateway: NodeId,
        packet: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let key = (relation, peer);
        let (local_address, peer_address, local_credential, peer_credential) = {
            let session = self
                .peering
                .enforcement
                .relation_wire
                .relayed_sessions
                .get(&key)
                .filter(|session| session.gateway == gateway && session.session.expires > wall)
                .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
            (
                session.local_address,
                session.peer_address,
                session.session.local_credential.clone(),
                session.session.peer_credential.clone(),
            )
        };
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
        if let Err(error) = self.peering_relation_pin_relayed_flow(
            relation,
            accepted.path_flow,
            accepted.flow,
            accepted.expires,
            gateway,
            wall,
        ) {
            self.peering_cancel_admission(admission);
            return Err(error);
        }
        let frame = match self
            .peering
            .enforcement
            .relation_wire
            .relayed_sessions
            .get_mut(&key)
            .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))
            .and_then(|session| seal_relation_transport_frame(relation, &mut session.session.transport, packet))
        {
            Ok(frame) => frame,
            Err(error) => {
                self.peering_cancel_admission(admission);
                if admission.1.is_some() {
                    self.peering
                        .enforcement
                        .relation_wire
                        .remove_relayed_flow(relation, accepted.flow);
                }
                return Err(error);
            }
        };
        if let Err(error) = self.peering_relation_relay_send_raw(
            relation,
            peer,
            gateway,
            local_address,
            peer_address,
            &frame,
            false,
            wall,
            now,
        ) {
            self.peering_cancel_admission(admission);
            if admission.1.is_some() {
                self.peering
                    .enforcement
                    .relation_wire
                    .remove_relayed_flow(relation, accepted.flow);
            }
            return Err(error);
        }
        self.peering_forwarded(admission.0, packet.len());
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn peering_relation_relay_send_probe(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        gateway: NodeId,
        nonce: u64,
        packet_size: u16,
        wall: u64,
        now: u64,
    ) -> Result<Option<u16>> {
        let key = (relation, peer);
        let (local_address, peer_address, local_credential, peer_credential, socket) = {
            let Some(session) = self
                .peering
                .enforcement
                .relation_wire
                .relayed_sessions
                .get(&key)
                .filter(|session| session.gateway == gateway && session.session.expires > wall)
            else {
                return Ok(None);
            };
            let socket = self
                .peering
                .enforcement
                .relation_wire
                .sessions
                .get(&(relation, gateway))
                .filter(|gateway_session| {
                    gateway_session.expires > wall && self.relation_session_socket_valid(gateway_session)
                })
                .map(|gateway_session| gateway_session.socket)
                .unwrap_or(0);
            (
                session.local_address,
                session.peer_address,
                session.session.local_credential.clone(),
                session.session.peer_credential.clone(),
                socket,
            )
        };
        self.relation_session_credentials_permitted(relation, &local_credential, &peer_credential)?;
        let packet_size =
            self.peering_probe_packet_size(socket, bee_core::packetizer::RELATION_TRANSPORT_OVERHEAD, packet_size);
        let request = crate::peering::path::probe_request(nonce, packet_size)?;
        let frame = {
            let session = self
                .peering
                .enforcement
                .relation_wire
                .relayed_sessions
                .get_mut(&key)
                .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
            seal_relation_transport_frame(relation, &mut session.session.transport, &request)?
        };
        self.peering_relation_relay_send_raw(
            relation,
            peer,
            gateway,
            local_address,
            peer_address,
            &frame,
            false,
            wall,
            now,
        )?;
        Ok(Some(packet_size))
    }

    /// 每轮每关系最多尝试一个目标。仅使用对本机签发的目录和目标网中继的端到端身份，
    /// 不向中继转交候选，不从隐私会话提取身份或地址。既有流仍绑定原网关。
    pub(crate) fn peering_retry_relayed_direct(&mut self, relation: PeeringRelationId, wall: u64) {
        let wire = &self.peering.enforcement.relation_wire;
        if !wire.relayed_sessions.keys().any(|(id, _)| *id == relation)
            || self.privacy_relay_borrow_configured(relation, wall)
            || !self.peering_forward_endpoint_allowed(relation, wall)
        {
            return;
        }
        let Some(directory) = self.peering_directory_cached(relation, wall) else {
            return;
        };
        if directory.fields & DISCOVERY_FIELD_CANDIDATES == 0 {
            return;
        }
        let wire = &self.peering.enforcement.relation_wire;
        for (&(id, peer), relay) in &wire.relayed_sessions {
            let session = &relay.session;
            if id != relation
                || session.expires <= wall
                || session.peer_credential.is_guest()
                || wire.direct_attempts.contains_key(&(relation, peer))
                || self.peering_relation_session_ready(relation, peer, wall)
                || !self.peering_session_endpoint_discovery_allowed(relation, peer, &session.peer_credential, wall)
                || self
                    .relation_session_credentials_permitted(
                        relation,
                        &session.local_credential,
                        &session.peer_credential,
                    )
                    .is_err()
                || !directory
                    .members
                    .iter()
                    .any(|member| member.node == peer && !member.subject.is_guest())
            {
                continue;
            }
            self.peering_try_directory_direct(relation, peer, &directory, wall);
            break;
        }
    }

    /// 控制回执与目标网中继共用同一握手预算；候选只取本机受众的签名目录。
    pub(crate) fn peering_try_directory_direct(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        directory: &DirectoryRecord,
        wall: u64,
    ) {
        if self
            .peering
            .enforcement
            .relation_wire
            .direct_attempts
            .contains_key(&(relation, peer))
            || self.peering_relation_session_ready(relation, peer, wall)
            || directory.relation != relation
            || directory.expires <= wall
            || directory.fields & DISCOVERY_FIELD_CANDIDATES == 0
            || self.privacy_relay_borrow_configured(relation, wall)
        {
            return;
        }
        // 直发握手也会暴露本机源地址。对端属于受众之外，本机还必须是允许发布的目标。
        let Some(state) = self.management_state() else {
            return;
        };
        let Some(local) = state.member(&self.id(), wall).filter(|member| member.data) else {
            return;
        };
        let Some(discovery) = state.peering_discovery(&relation.bytes()) else {
            return;
        };
        if !discovery.policy.targets.matches(&PeeringMemberInfo {
            node: self.id(),
            group: local.group.map(|group| group.get()),
            active: true,
        }) {
            return;
        }
        let endpoints = directory
            .candidates
            .iter()
            .filter(|candidate| candidate.node == peer)
            .filter_map(|candidate| {
                self.transports
                    .udp_local_for_family(candidate.endpoint.is_ipv6())
                    .map(|(socket, _)| (socket, candidate.endpoint))
            })
            .take(PEER_ENDPOINT_LIMIT)
            .collect::<Vec<_>>();
        if endpoints.is_empty() {
            return;
        }
        let index = (wall / DIRECT_ATTEMPT_TTL_SECS) as usize % endpoints.len();
        let (socket, endpoint) = endpoints[index];
        self.peering_relation_note_direct_attempt(relation, peer, wall);
        if let Err(error) = self.peering_relation_connect(relation, peer, socket, endpoint, wall)
            && !matches!(error, Error::Rpc(RpcFailure::Conflict))
        {
            self.record_drop(error);
        }
    }

    /// A 在直连目标不可达时，经目录中可见且可达的 B 发起 A-C 端到端关系握手。
    pub(crate) fn peering_relation_relay_ensure(
        &mut self,
        relation: PeeringRelationId,
        target: NodeId,
        target_address: IpAddr,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if !self.peering_relation_relay_relation_active(relation, wall) || target == self.id() || target == [0; 32] {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        if (self.peering_relation_session_ready(relation, target, wall)
            && !self.peering_direct_unhealthy(relation, target))
            || self.peering_relation_relay_session(relation, target, wall).is_some()
        {
            return Ok(());
        }
        self.peering.enforcement.relation_wire.prune(wall);
        let key = (relation, target);
        let retransmit = self
            .peering
            .enforcement
            .relation_wire
            .relayed_pending
            .get(&key)
            .and_then(|pending| {
                if wall.saturating_sub(pending.last_sent) < RELAY_RETRANSMIT_SECS {
                    return None;
                }
                Some((
                    pending.gateway,
                    pending.local_address,
                    pending.peer_address,
                    pending.last_frame.clone(),
                ))
            });
        if let Some((gateway, local_address, peer_address, frame)) = retransmit {
            self.peering_relation_relay_send_raw(
                relation,
                target,
                gateway,
                local_address,
                peer_address,
                &frame,
                true,
                wall,
                now,
            )?;
            if let Some(pending) = self.peering.enforcement.relation_wire.relayed_pending.get_mut(&key) {
                pending.last_sent = wall;
            }
            return Ok(());
        } else if self
            .peering
            .enforcement
            .relation_wire
            .relayed_pending
            .contains_key(&key)
        {
            return Ok(());
        }
        let Some(directory) = self.peering_directory_cached(relation, wall) else {
            return Err(Error::Rpc(RpcFailure::PeeringNotReady));
        };
        let target_visible = directory
            .members
            .iter()
            .any(|member| member.node == target && member.addresses.contains(&target_address));
        if !target_visible {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        let ingress = self
            .peering
            .enforcement
            .endpoints
            .select_sendable(relation, wall, &self.peering_endpoint_generations(), 1)
            .into_iter()
            .next();
        let gateway = directory
            .members
            .iter()
            .filter(|member| member.node != self.id() && member.node != target && !member.subject.is_guest())
            .map(|member| member.node)
            .filter(|gateway| !self.peering_direct_unhealthy(relation, *gateway))
            .filter_map(|gateway| {
                let rank = if self.peering_relation_session_ready(relation, gateway, wall) {
                    0
                } else if self.peering_relation_peer_endpoint(relation, gateway, wall).is_some() {
                    1
                } else {
                    ingress?;
                    2
                };
                Some((rank, gateway))
            })
            .min_by_key(|(rank, _)| *rank)
            .map(|(_, gateway)| gateway)
            .ok_or(Error::Path(bee_core::PathError::PolicyNoRelayPath))?;
        if !self.peering_relation_session_ready(relation, gateway, wall) {
            let Some((socket, endpoint)) = self.peering_relation_peer_endpoint(relation, gateway, wall).or(ingress)
            else {
                return Err(Error::Rpc(RpcFailure::PeeringNotReady));
            };
            self.peering_ensure_member_credential(relation, wall, now)?;
            if self
                .peering
                .enforcement
                .relation_wire
                .local_credential(relation, wall)
                .is_some()
            {
                let _ = self.peering_relation_connect(relation, gateway, socket, endpoint, wall);
            }
            return Err(Error::Rpc(RpcFailure::PeeringNotReady));
        }
        self.peering_ensure_member_credential(relation, wall, now)?;
        let local_credential = self
            .peering
            .enforcement
            .relation_wire
            .local_credentials
            .get(&relation)
            .cloned()
            .filter(|credential| credential.expires > wall && credential.data)
            .ok_or(Error::Rpc(RpcFailure::PeeringMemberInactive))?;
        if !self.peering_member_credential_permits_data(relation, local_credential.issuing_network, &local_credential) {
            return Err(Error::Rpc(RpcFailure::PeeringRevoked));
        }
        let local_address = self
            .peering_forward_address(self.id(), wall, target_address.is_ipv6())
            .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
        self.peering_relation_relay_capacity(relation, target, wall)?;
        let local_expires = local_credential.expires;
        let (handshake, frame) = self.relation_handshake_initiator(relation, target, wall)?;
        let pending = RelayPending {
            handshake,
            role: PendingRole::Initiator { remote: target },
            gateway,
            local_credential,
            local_expires,
            local_address,
            peer_address: target_address,
            started: wall,
            last_frame: frame.clone(),
            last_sent: wall,
            first_message: None,
        };
        self.peering
            .enforcement
            .relation_wire
            .relayed_pending
            .insert(key, pending);
        if let Err(error) = self.peering_relation_relay_send_raw(
            relation,
            target,
            gateway,
            local_address,
            target_address,
            &frame,
            true,
            wall,
            now,
        ) {
            self.peering.enforcement.relation_wire.relayed_pending.remove(&key);
            return Err(error);
        }
        Ok(())
    }

    /// 端点（A 或 C）收到经 B 携带的端到端关系帧：只在这里完成身份/会话与业务授权。
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn peering_relation_relay_inner(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        gateway: NodeId,
        local_address: IpAddr,
        peer_address: IpAddr,
        inner: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if peer == self.id()
            || peer == gateway
            || gateway == self.id()
            || !self.peering_relation_relay_relation_active(relation, wall)
        {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        self.peering.enforcement.relation_wire.prune(wall);
        if inner.starts_with(b"RLH1") {
            let frame = RelationHandshakeFrame::decode(inner)?;
            if frame.relation != relation || frame.peer != peer {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
            let (remote_network, remote_root, relation_expires) = self.relation_context(relation, wall)?;
            let key = (relation, peer);
            if let Some(mut pending) = self
                .peering
                .enforcement
                .relation_wire
                .relayed_pending
                .remove(&key)
                .filter(|pending| pending.started.saturating_add(RELAY_PENDING_TTL_SECS) > wall)
            {
                if pending.gateway != gateway
                    || pending.local_address != local_address
                    || pending.peer_address != peer_address
                {
                    return Err(Error::Rpc(RpcFailure::PeeringDenied));
                }
                if matches!(&pending.role, PendingRole::Responder { .. })
                    && pending.first_message.as_deref() == Some(frame.message.as_slice())
                {
                    let response = pending.last_frame.clone();
                    let response_gateway = pending.gateway;
                    let response_local = pending.local_address;
                    let response_peer = pending.peer_address;
                    pending.last_sent = wall;
                    self.peering
                        .enforcement
                        .relation_wire
                        .relayed_pending
                        .insert(key, pending);
                    let _ = self.peering_relation_relay_send_raw(
                        relation,
                        peer,
                        response_gateway,
                        response_local,
                        response_peer,
                        &response,
                        true,
                        wall,
                        now,
                    );
                    return Ok(());
                }
                pending
                    .handshake
                    .read(&frame.message, remote_root, remote_network, relation, peer, true, wall)?;
                match pending.role {
                    PendingRole::Initiator { remote } => {
                        if remote != peer {
                            return Err(Error::Rpc(RpcFailure::PeeringDenied));
                        }
                        let (peer_credential, expires) = self.relation_handshake_credentials(
                            relation,
                            remote_network,
                            &pending.handshake,
                            &pending.local_credential,
                            pending.local_expires,
                            relation_expires,
                            wall,
                        )?;
                        let local_credential = pending.local_credential.clone();
                        let message = pending.handshake.write(Some(&local_credential), wall)?;
                        let response = encode_relation_handshake_frame(relation, self.id(), message)?;
                        let transport = pending.handshake.finish()?;
                        self.peering_relation_relay_capacity(relation, peer, wall)?;
                        self.peering.enforcement.relation_wire.relayed_sessions.insert(
                            key,
                            RelayedSession {
                                session: RelationSession {
                                    transport,
                                    peer,
                                    local_credential: pending.local_credential,
                                    peer_credential,
                                    socket: 0,
                                    socket_generation: None,
                                    address: SocketAddr::from(([0, 0, 0, 0], 0)),
                                    expires,
                                    gateway_route: None,
                                },
                                gateway,
                                local_address,
                                peer_address,
                            },
                        );
                        self.peering_relation_clear_direct_attempt(relation, peer);
                        if let Err(error) = self.peering_relation_relay_send_raw(
                            relation,
                            peer,
                            gateway,
                            local_address,
                            peer_address,
                            &response,
                            true,
                            wall,
                            now,
                        ) {
                            self.peering.enforcement.relation_wire.relayed_sessions.remove(&key);
                            return Err(error);
                        }
                        Ok(())
                    }
                    PendingRole::Responder { remote } => {
                        if remote != peer {
                            return Err(Error::Rpc(RpcFailure::PeeringDenied));
                        }
                        let (peer_credential, expires) = self.relation_handshake_credentials(
                            relation,
                            remote_network,
                            &pending.handshake,
                            &pending.local_credential,
                            pending.local_expires,
                            relation_expires,
                            wall,
                        )?;
                        if !self.peering_relation_relay_gateway_allowed(relation, gateway, wall)
                            || !self.peering_relation_relay_target_allowed(
                                relation,
                                peer,
                                peer_credential.group,
                                self.id(),
                                local_address,
                                wall,
                            )
                        {
                            return Err(Error::Rpc(RpcFailure::PeeringDenied));
                        }
                        let transport = pending.handshake.finish()?;
                        self.peering_relation_relay_capacity(relation, peer, wall)?;
                        self.peering.enforcement.relation_wire.relayed_sessions.insert(
                            key,
                            RelayedSession {
                                session: RelationSession {
                                    transport,
                                    peer,
                                    local_credential: pending.local_credential,
                                    peer_credential,
                                    socket: 0,
                                    socket_generation: None,
                                    address: SocketAddr::from(([0, 0, 0, 0], 0)),
                                    expires,
                                    gateway_route: None,
                                },
                                gateway,
                                local_address,
                                peer_address,
                            },
                        );
                        self.peering_relation_clear_direct_attempt(relation, peer);
                        Ok(())
                    }
                }
            } else {
                if self
                    .peering
                    .enforcement
                    .relation_wire
                    .relayed_sessions
                    .contains_key(&key)
                {
                    return Ok(());
                }
                if gateway == self.id()
                    || !self.peering_relation_relay_gateway_allowed(relation, gateway, wall)
                    || !self.peering_relation_owns_address(local_address, wall)
                {
                    return Err(Error::Rpc(RpcFailure::PeeringDenied));
                }
                let (handshake, local_credential, response) = self.relation_handshake_responder(
                    relation,
                    peer,
                    &frame.message,
                    remote_root,
                    remote_network,
                    wall,
                )?;
                let local_expires = local_credential.expires;
                self.peering_relation_relay_capacity(relation, peer, wall)?;
                let pending = RelayPending {
                    handshake,
                    role: PendingRole::Responder { remote: peer },
                    gateway,
                    local_credential,
                    local_expires,
                    local_address,
                    peer_address,
                    started: wall,
                    last_frame: response.clone(),
                    last_sent: wall,
                    first_message: Some(frame.message),
                };
                self.peering
                    .enforcement
                    .relation_wire
                    .relayed_pending
                    .insert(key, pending);
                if let Err(error) = self.peering_relation_relay_send_raw(
                    relation,
                    peer,
                    gateway,
                    local_address,
                    peer_address,
                    &response,
                    true,
                    wall,
                    now,
                ) {
                    self.peering.enforcement.relation_wire.relayed_pending.remove(&key);
                    return Err(error);
                }
                Ok(())
            }
        } else if inner.starts_with(b"RLT1") {
            let frame = RelationTransportFrame::decode(inner)?;
            if frame.relation != relation {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
            let key = (relation, peer);
            let (plaintext, local_credential, peer_credential) = {
                let session = self
                    .peering
                    .enforcement
                    .relation_wire
                    .relayed_sessions
                    .get_mut(&key)
                    .filter(|session| {
                        session.gateway == gateway
                            && session.session.expires > wall
                            && session.local_address == local_address
                            && session.peer_address == peer_address
                    })
                    .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
                let plaintext = session.session.transport.open(frame.nonce, &frame.ciphertext)?;
                (
                    plaintext,
                    session.session.local_credential.clone(),
                    session.session.peer_credential.clone(),
                )
            };
            self.relation_session_credentials_permitted(relation, &local_credential, &peer_credential)?;
            if peer_credential
                .delegation
                .as_ref()
                .and_then(|d| d.scope)
                .is_some_and(|scope| !scope.owns(peer_address))
            {
                return Err(Error::Rpc(RpcFailure::PeeringGrantOutOfScope));
            }
            let gateway_local = self
                .management_state()
                .is_some_and(|state| state.member(&gateway, wall).is_some());
            if gateway_local
                && (!self.peering_relation_relay_gateway_allowed(relation, gateway, wall)
                    || !self.peering_relation_relay_target_allowed(
                        relation,
                        peer,
                        peer_credential.group,
                        self.id(),
                        local_address,
                        wall,
                    ))
            {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
            if plaintext.starts_with(b"PAQ1") {
                let query = PeeringAccessQuery::decode(&plaintext)?;
                if query.relation != relation
                    || query.request.direction != AccessDirection::LocalToRemote
                    || query.request.initiator != peer
                    || query.request.target != self.id()
                    || query.request.target_address != local_address
                {
                    return Err(Error::Rpc(RpcFailure::PeeringDenied));
                }
                let response = self.peering_access_query_response(&plaintext, wall)?;
                return self.peering_relation_relay_send_plaintext(relation, peer, gateway, &response, wall, now);
            }
            if plaintext.starts_with(b"PAC1") {
                let credential = PeeringAccessCredential::decode(&plaintext)?;
                if credential.relation != relation
                    || credential.subject != self.id()
                    || credential.target != peer
                    || credential.destination != peer_address
                {
                    return Err(Error::Rpc(RpcFailure::PeeringDenied));
                }
                return self.access_credential_datagram(&plaintext, wall);
            }
            if plaintext.starts_with(b"PDQ1") || plaintext.starts_with(b"PDR1") {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
            if RelationProbe::is_probe(&plaintext) {
                let probe = RelationProbe::decode(&plaintext)?;
                if probe.response {
                    self.peering_path_probe_response(
                        relation,
                        peer,
                        crate::peering::path::PathKind::Relayed,
                        probe.nonce,
                        probe.packet_size,
                        now,
                    );
                    return Ok(());
                }
                let socket = self
                    .peering
                    .enforcement
                    .relation_wire
                    .sessions
                    .get(&(relation, gateway))
                    .filter(|session| session.expires > wall && self.relation_session_socket_valid(session))
                    .map(|session| session.socket)
                    .unwrap_or(0);
                let packet_size = self.peering_probe_packet_size(
                    socket,
                    bee_core::packetizer::RELATION_TRANSPORT_OVERHEAD,
                    probe.packet_size,
                );
                let response = crate::peering::path::probe_response(probe.nonce, packet_size)?;
                return self.peering_relation_relay_send_plaintext(relation, peer, gateway, &response, wall, now);
            }
            if crate::peering::forward::is_relation_envelope(&plaintext) {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
            let accepted = self.peering_relation_accept_inbound_ip(relation, peer, &plaintext, wall, now)?;
            if let Err(error) = self.peering_relation_target_tun_fits(&plaintext) {
                self.peering_cancel_admission(accepted.admission);
                return Err(error);
            }
            if let Err(error) = self.peering_relation_pin_relayed_flow(
                relation,
                accepted.path_flow,
                accepted.flow,
                accepted.expires,
                gateway,
                wall,
            ) {
                self.peering_cancel_admission(accepted.admission);
                return Err(error);
            }
            if let Err(error) = self.peering_relation_push_inbox(relation, peer, plaintext) {
                self.peering_cancel_admission(accepted.admission);
                self.peering
                    .enforcement
                    .relation_wire
                    .remove_relayed_flow(relation, accepted.flow);
                return Err(error);
            }
            Ok(())
        } else {
            Err(Error::Rpc(RpcFailure::PeeringDenied))
        }
    }
}
