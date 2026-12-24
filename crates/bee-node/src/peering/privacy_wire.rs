//! 隐私中继的节点间 UDP 承载：临时身份注册、独立 Noise 握手、局部通道映射和数据转发。
//!
//! 提供者只保存随机 `RelayID`、`CircuitID`、临时凭据和加密传输状态；真实成员身份、
//! 虚拟地址和内层业务帧不进入提供者的中继映射。通道表在撤销关系或会话过期后立即删除。

use crate::Node;
use bee_core::{
    Error, NetworkId, NodeId, Result, RpcFailure,
    identity::Identity,
    management::RelayPolicyRole,
    peering::{
        authorization::{DELEGATION_PURPOSE_RELAY, PeeringMemberInfo, PeeringRelationId, RevocationPurpose},
        privacy_relay::{
            CircuitId, PrivacyRelayHandshake, PrivacyRelayHandshakeFrame, PrivacyRelayTransportFrame, RelayCredential,
            RelayEndpoint, RelayId, RelayInner, RelayRegistration, RelaySession, RendezvousId, RendezvousKey,
            RendezvousLocation, RendezvousOperation, RendezvousRequest, RendezvousResponse, RendezvousStatus,
            SealedRendezvous,
        },
        relation_link::PeeringMemberCredential,
    },
};
use std::{collections::BTreeMap, net::SocketAddr};

mod state;
use state::*;
pub(crate) use state::{PrivacyWireState, RendezvousControl};

mod circuit;
mod rendezvous;
mod transport;

#[cfg(all(test, target_os = "linux"))]
mod tests;

#[cfg(any(target_os = "linux", windows))]
impl Node {
    pub(crate) fn privacy_relation_remote(
        &self,
        relation: PeeringRelationId,
        wall: u64,
    ) -> Result<(NetworkId, [u8; 32])> {
        let state = self
            .management_state()
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        let entry = state
            .peering_relation(&relation.bytes())
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        let value = &entry.relation;
        if !value.active_at(wall) || value.id(state.network(), state.root()).ok() != Some(relation) {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        Ok((value.remote_network, value.remote_root))
    }

    fn privacy_relay_borrow_deadline(&self, relation: PeeringRelationId, provider: NodeId, wall: u64) -> Option<u64> {
        let state = self.management_state()?;
        let relation_entry = state
            .peering_relation(&relation.bytes())
            .filter(|entry| entry.relation.active_at(wall))?;
        let member = state
            .member(&self.id(), wall)
            .filter(|member| member.data && member.relay)?;
        let member_info = PeeringMemberInfo {
            node: self.id(),
            group: member.group.map(|group| group.get()),
            active: true,
        };
        let provider_info = PeeringMemberInfo {
            node: provider,
            group: None,
            active: true,
        };
        let borrow = state
            .peering_relay_policy(&relation.bytes(), RelayPolicyRole::Borrow)
            .map(|entry| &entry.policy)
            .filter(|policy| {
                policy.enabled
                    && (policy.valid_until == u64::MAX || policy.valid_until > wall)
                    && policy.members.matches(&member_info)
                    && policy.providers.matches(&provider_info)
            })?;
        let resources = state
            .peering_resources(&relation.bytes())
            .map(|entry| &entry.policy)
            .filter(|policy| {
                policy.enabled && policy.relay_forward && (policy.valid_until == u64::MAX || policy.valid_until > wall)
            })?;
        if borrow.max_circuits.min(resources.max_circuits) == 0
            || borrow.max_bytes_per_sec.min(resources.max_bytes_per_sec) == 0
        {
            return None;
        }
        let deadline = borrow
            .valid_until
            .min(resources.valid_until)
            .min(member.expires)
            .min(relation_entry.relation.expires);
        (deadline > wall).then_some(deadline)
    }

    fn privacy_relay_borrow_allowed(&self, relation: PeeringRelationId, provider: NodeId, wall: u64) -> bool {
        self.privacy_relay_borrow_deadline(relation, provider, wall).is_some()
    }

    /// 本机当前是否具备为该关系借用隐私中继的本地条件与会合配置。
    pub(crate) fn privacy_relay_borrow_configured(&self, relation: PeeringRelationId, wall: u64) -> bool {
        if !self
            .peering
            .enforcement
            .privacy
            .rendezvous_controls
            .contains_key(&relation)
            || !self.privacy_member_eligible(self.id(), wall)
        {
            return false;
        }
        let Some(state) = self.management_state() else {
            return false;
        };
        let Some(entry) = state
            .peering_relation(&relation.bytes())
            .filter(|entry| entry.relation.active_at(wall))
        else {
            return false;
        };
        if entry.relation.id(state.network(), state.root()).ok() != Some(relation) {
            return false;
        }
        let Some(member) = state
            .member(&self.id(), wall)
            .filter(|member| member.data && member.relay)
        else {
            return false;
        };
        let member_info = PeeringMemberInfo {
            node: self.id(),
            group: member.group.map(|group| group.get()),
            active: true,
        };
        let Some(borrow) = state
            .peering_relay_policy(&relation.bytes(), RelayPolicyRole::Borrow)
            .map(|entry| &entry.policy)
            .filter(|policy| {
                policy.enabled
                    && (policy.valid_until == u64::MAX || policy.valid_until > wall)
                    && policy.members.matches(&member_info)
            })
        else {
            return false;
        };
        let Some(resources) = state
            .peering_resources(&relation.bytes())
            .map(|entry| &entry.policy)
            .filter(|policy| {
                policy.enabled && policy.relay_forward && (policy.valid_until == u64::MAX || policy.valid_until > wall)
            })
        else {
            return false;
        };
        borrow.max_circuits.min(resources.max_circuits) > 0
            && borrow.max_bytes_per_sec.min(resources.max_bytes_per_sec) > 0
    }

    fn privacy_relay_provide_allowed(&self, relation: PeeringRelationId, wall: u64) -> bool {
        let Some(state) = self.management_state() else {
            return false;
        };
        let Some(member) = state.member(&self.id(), wall).filter(|member| member.relay) else {
            return false;
        };
        let provider_info = PeeringMemberInfo {
            node: self.id(),
            group: member.group.map(|group| group.get()),
            active: true,
        };
        let Some(provide) = state
            .peering_relay_policy(&relation.bytes(), RelayPolicyRole::Provide)
            .map(|entry| &entry.policy)
            .filter(|policy| {
                policy.enabled
                    && (policy.valid_until == u64::MAX || policy.valid_until > wall)
                    && policy.providers.matches(&provider_info)
            })
        else {
            return false;
        };
        let Some(resources) = state
            .peering_resources(&relation.bytes())
            .map(|entry| &entry.policy)
            .filter(|policy| {
                policy.enabled && policy.relay_forward && (policy.valid_until == u64::MAX || policy.valid_until > wall)
            })
        else {
            return false;
        };
        provide.max_circuits.min(resources.max_circuits) > 0
            && provide.max_bytes_per_sec.min(resources.max_bytes_per_sec) > 0
    }

    /// 使用本机签发资格和本机治理策略生成短期临时凭据，发起注册与独立 Noise 握手。
    ///
    /// 调用方只提供关系、提供者和运输地址；临时密钥、RelayID、额度和期限在本机生成，
    /// 真实成员身份不会交给提供者。
    #[allow(clippy::too_many_arguments)]
    pub fn privacy_relay_issue_and_start(
        &mut self,
        relation: PeeringRelationId,
        provider: NodeId,
        socket: usize,
        provider_address: SocketAddr,
        wall: u64,
        now: u64,
    ) -> Result<RelayId> {
        let (network, generation, policy_version, max_circuits, max_pending, max_bytes_per_sec, expires) = {
            let state = self
                .management_state()
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
            let entry = state
                .peering_relation(&relation.bytes())
                .filter(|entry| entry.relation.active_at(wall))
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
            if entry.relation.id(state.network(), state.root()).ok() != Some(relation) {
                return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
            }
            let member_node = self.id();
            let member = state
                .member(&member_node, wall)
                .filter(|member| member.relay)
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
            let member_info = PeeringMemberInfo {
                node: member_node,
                group: member.group.map(|group| group.get()),
                active: true,
            };
            let provider_info = PeeringMemberInfo {
                node: provider,
                group: None,
                active: true,
            };
            let borrow = state
                .peering_relay_policy(&relation.bytes(), RelayPolicyRole::Borrow)
                .map(|entry| &entry.policy)
                .filter(|policy| {
                    policy.enabled
                        && (policy.valid_until == u64::MAX || policy.valid_until > wall)
                        && policy.members.matches(&member_info)
                        && policy.providers.matches(&provider_info)
                })
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
            let resources = state
                .peering_resources(&relation.bytes())
                .map(|entry| &entry.policy)
                .filter(|policy| {
                    policy.enabled
                        && policy.relay_forward
                        && (policy.valid_until == u64::MAX || policy.valid_until > wall)
                })
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
            let max_circuits = borrow.max_circuits.min(resources.max_circuits);
            let max_pending = borrow.max_pending.min(resources.max_pending);
            let max_bytes_per_sec = borrow.max_bytes_per_sec.min(resources.max_bytes_per_sec);
            if max_circuits == 0 || max_bytes_per_sec == 0 {
                return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
            }
            let deadline = wall.saturating_add(120);
            let expires = deadline
                .min(borrow.valid_until)
                .min(resources.valid_until)
                .min(member.expires)
                .min(entry.relation.expires);
            if expires <= wall {
                return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
            }
            (
                state.network(),
                entry.relation.generation,
                borrow.version,
                max_circuits,
                max_pending,
                max_bytes_per_sec,
                expires,
            )
        };
        let holder = Identity::generate()?;
        let not_before = wall.saturating_sub(30);
        let credential = RelayCredential::new(
            relation,
            network,
            provider,
            &holder,
            generation,
            policy_version,
            max_circuits,
            max_pending,
            max_bytes_per_sec,
            not_before,
            expires,
        )?;
        let credential = self.sign_peering_relay_credential(credential, relation, wall)?;
        self.privacy_relay_start(&holder, &credential, socket, provider_address, wall, now)
    }

    /// 当目录已提供符合借用策略的提供者候选且本机有 Relay 签发资格时，自动启动临时身份注册。
    pub(crate) fn privacy_relay_auto_start(
        &mut self,
        relation: PeeringRelationId,
        wall: u64,
        now: u64,
    ) -> Result<Option<RelayId>> {
        const ROTATE_BEFORE_SECS: u64 = 30;
        if self
            .peering
            .enforcement
            .privacy
            .holder_expiry(relation, wall)
            .is_some_and(|expires| expires > wall.saturating_add(ROTATE_BEFORE_SECS))
        {
            return Ok(None);
        }
        let candidates = {
            let Some(state) = self.management_state() else {
                return Ok(None);
            };
            let Some(entry) = state
                .peering_relation(&relation.bytes())
                .filter(|entry| entry.relation.active_at(wall))
            else {
                return Ok(None);
            };
            if entry.relation.id(state.network(), state.root()).ok() != Some(relation) {
                return Ok(None);
            }
            let local = self.id();
            let Some(member) = state.member(&local, wall).filter(|member| member.relay) else {
                return Ok(None);
            };
            let member_info = PeeringMemberInfo {
                node: local,
                group: member.group.map(|group| group.get()),
                active: true,
            };
            let Some(borrow) = state
                .peering_relay_policy(&relation.bytes(), RelayPolicyRole::Borrow)
                .map(|entry| &entry.policy)
                .filter(|policy| {
                    policy.enabled
                        && (policy.valid_until == u64::MAX || policy.valid_until > wall)
                        && policy.members.matches(&member_info)
                })
            else {
                return Ok(None);
            };
            let Some(resources) = state
                .peering_resources(&relation.bytes())
                .map(|entry| &entry.policy)
                .filter(|policy| {
                    policy.enabled
                        && policy.relay_forward
                        && (policy.valid_until == u64::MAX || policy.valid_until > wall)
                })
            else {
                return Ok(None);
            };
            if borrow.max_circuits.min(resources.max_circuits) == 0
                || borrow.max_bytes_per_sec.min(resources.max_bytes_per_sec) == 0
            {
                return Ok(None);
            }
            self.peering
                .enforcement
                .relation_wire
                .privacy_provider_endpoints(relation, local, wall)
                .into_iter()
                .filter(|(provider, _, _)| {
                    borrow.providers.matches(&PeeringMemberInfo {
                        node: *provider,
                        group: None,
                        active: true,
                    })
                })
                .collect::<Vec<_>>()
        };
        for (provider, socket, endpoint) in candidates {
            if self.peering_can_issue_purpose(relation, DELEGATION_PURPOSE_RELAY, wall) {
                if let Ok(relay_id) =
                    self.privacy_relay_issue_and_start(relation, provider, socket, endpoint, wall, now)
                {
                    return Ok(Some(relay_id));
                }
            } else if self.peering_request_relay_credential(relation, provider, socket, endpoint, wall, now)? {
                return Ok(None);
            }
        }
        Ok(None)
    }

    /// 借用侧以临时身份发起注册、独立 Noise 握手；完成前不会派生任何实名会话。
    #[allow(clippy::too_many_arguments)]
    pub fn privacy_relay_start(
        &mut self,
        holder: &Identity,
        credential: &RelayCredential,
        socket: usize,
        provider_address: SocketAddr,
        wall: u64,
        _now: u64,
    ) -> Result<RelayId> {
        let state = self
            .management_state()
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        let local_network = state.network();
        let local_root = state.root();
        let entry = state
            .peering_relation(&credential.relation.bytes())
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        let relation_value = &entry.relation;
        if !relation_value.active_at(wall)
            || relation_value.id(local_network, local_root).ok() != Some(credential.relation)
        {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        credential.verify_for_provider(
            local_root,
            local_network,
            credential.relation,
            credential.provider,
            wall,
        )?;
        let member_node = self.id();
        let member = state
            .member(&member_node, wall)
            .filter(|member| member.relay)
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        let member_info = PeeringMemberInfo {
            node: member_node,
            group: member.group.map(|group| group.get()),
            active: true,
        };
        let provider_info = PeeringMemberInfo {
            node: credential.provider,
            group: None,
            active: true,
        };
        let borrow = state
            .peering_relay_policy(&credential.relation.bytes(), RelayPolicyRole::Borrow)
            .map(|entry| &entry.policy)
            .filter(|policy| {
                policy.enabled
                    && (policy.valid_until == u64::MAX || policy.valid_until > wall)
                    && policy.members.matches(&member_info)
                    && policy.providers.matches(&provider_info)
            })
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        let resources = state
            .peering_resources(&credential.relation.bytes())
            .map(|entry| &entry.policy)
            .filter(|policy| {
                policy.enabled && policy.relay_forward && (policy.valid_until == u64::MAX || policy.valid_until > wall)
            })
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        if credential.max_circuits > borrow.max_circuits.min(resources.max_circuits)
            || credential.max_pending > borrow.max_pending.min(resources.max_pending)
            || credential.max_bytes_per_sec > borrow.max_bytes_per_sec.min(resources.max_bytes_per_sec)
        {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        if !self.peering.enforcement.floors.permits(
            credential.relation,
            local_network,
            RevocationPurpose::Relay,
            credential.generation,
            credential.policy_version,
        ) {
            return Err(Error::Rpc(RpcFailure::PeeringRevoked));
        }
        let nonce = bee_core::random::<32>()?;
        let proof = credential.prove(holder, &nonce, wall)?;
        let registration = RelayRegistration {
            credential: credential.clone(),
            nonce,
            proof,
        };
        let registration_bytes = registration.encode()?;
        let mut handshake = PrivacyRelayHandshake::holder(holder, credential)?;
        let first = handshake.write(None, wall)?;
        let first_frame = PrivacyRelayHandshakeFrame {
            relay_id: credential.relay_id,
            message: first,
        }
        .encode()?;
        let key = (credential.relay_id, provider_address, socket);
        let active_holders = self
            .peering
            .enforcement
            .privacy
            .holders
            .values()
            .filter(|session| session.relation == credential.relation && session.expires > wall)
            .count()
            + self
                .peering
                .enforcement
                .privacy
                .holder_pending
                .values()
                .filter(|pending| {
                    pending.relation == credential.relation
                        && pending.expires > wall
                        && pending.started.saturating_add(10) > wall
                })
                .count();
        if self.peering.enforcement.privacy.holder_pending.contains_key(&key)
            || self.peering.enforcement.privacy.holders.contains_key(&key)
        {
            return Err(Error::Rpc(RpcFailure::Conflict));
        }
        if active_holders >= MAX_HOLDERS_PER_RELATION {
            return Err(Error::Rpc(RpcFailure::RateLimited));
        }
        self.peering.enforcement.privacy.holder_pending.insert(
            key,
            HolderPending {
                handshake,
                relation: credential.relation,
                provider: credential.provider,
                expires: credential.expires,
                started: wall,
            },
        );
        self.send_udp_checked(socket, None, provider_address, &registration_bytes)?;
        self.send_udp_checked(socket, None, provider_address, &first_frame)?;
        Ok(credential.relay_id)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn privacy_relay_connect(
        &mut self,
        relay_id: RelayId,
        provider_address: SocketAddr,
        socket: usize,
        target: RelayId,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let key = (relay_id, provider_address, socket);
        self.peering.enforcement.privacy.prune(wall);
        let (relation, provider) = self
            .peering
            .enforcement
            .privacy
            .holders
            .get(&key)
            .map(|session| (session.relation, session.provider))
            .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
        if !self.privacy_relay_borrow_allowed(relation, provider, wall) {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let frame = {
            let session = self
                .peering
                .enforcement
                .privacy
                .holders
                .get_mut(&key)
                .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
            if session.expires <= wall {
                return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
            }
            if target == relay_id {
                return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
            }
            session.pending_target = Some(target);
            seal_inner(relay_id, &mut session.transport, RelayInner::Connect { target })?
        };
        let _ = now;
        self.send_udp_checked(socket, None, provider_address, &frame)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn privacy_relay_send(
        &mut self,
        relay_id: RelayId,
        provider_address: SocketAddr,
        socket: usize,
        circuit: CircuitId,
        payload: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let key = (relay_id, provider_address, socket);
        self.peering.enforcement.privacy.prune(wall);
        let (relation, provider) = self
            .peering
            .enforcement
            .privacy
            .holders
            .get(&key)
            .map(|session| (session.relation, session.provider))
            .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
        if !self.privacy_relay_borrow_allowed(relation, provider, wall) {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let frame = {
            let session = self
                .peering
                .enforcement
                .privacy
                .holders
                .get_mut(&key)
                .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
            if session.expires <= wall {
                return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
            }
            if !session.channels.contains_key(&circuit) {
                return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
            }
            seal_inner(
                relay_id,
                &mut session.transport,
                RelayInner::Data {
                    circuit,
                    payload: payload.to_vec(),
                },
            )?
        };
        let _ = now;
        self.send_udp_checked(socket, None, provider_address, &frame)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn privacy_relay_close(
        &mut self,
        relay_id: RelayId,
        provider_address: SocketAddr,
        socket: usize,
        circuit: CircuitId,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let key = (relay_id, provider_address, socket);
        self.peering.enforcement.privacy.prune(wall);
        let frame = {
            let session = self
                .peering
                .enforcement
                .privacy
                .holders
                .get_mut(&key)
                .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
            if session.channels.remove(&circuit).is_none() {
                return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
            }
            seal_inner(relay_id, &mut session.transport, RelayInner::Close { circuit })?
        };
        let _ = now;
        self.send_udp_checked(socket, None, provider_address, &frame)?;
        self.peering
            .enforcement
            .privacy_member
            .close_circuit(relay_id, provider_address, socket, circuit);
        Ok(())
    }

    /// 返回借用到指定对端时由提供者分配的本地通道编号。
    pub fn privacy_relay_channel(
        &self,
        relay_id: RelayId,
        provider_address: SocketAddr,
        socket: usize,
        peer: RelayId,
    ) -> Option<CircuitId> {
        self.peering
            .enforcement
            .privacy
            .holders
            .get(&(relay_id, provider_address, socket))?
            .channels
            .iter()
            .find_map(|(circuit, target)| (*target == peer).then_some(*circuit))
    }

    /// 在本网会合服务保存有期限的不透明记录；存储只按关系与随机索引检索。
    pub fn privacy_relay_rendezvous_insert(
        &mut self,
        relation: PeeringRelationId,
        sealed: SealedRendezvous,
        wall: u64,
    ) -> Result<()> {
        let _ = self.privacy_relation_remote(relation, wall)?;
        self.peering
            .enforcement
            .privacy
            .rendezvous
            .insert(relation, sealed, wall)
    }

    pub fn privacy_relay_rendezvous_lookup(
        &self,
        relation: PeeringRelationId,
        index: RendezvousId,
        wall: u64,
    ) -> Option<SealedRendezvous> {
        self.peering
            .enforcement
            .privacy
            .rendezvous
            .lookup(relation, index, wall)
    }

    pub fn privacy_relay_rendezvous_remove(&mut self, relation: PeeringRelationId, index: RendezvousId) -> bool {
        self.peering.enforcement.privacy.rendezvous.remove(relation, index)
    }

    /// 取出经提供者转发后到达的端到端密文和本地通道编号。
    pub fn privacy_relay_delivered(&mut self) -> Vec<(RelayId, CircuitId, Vec<u8>)> {
        self.peering.enforcement.privacy.delivered.drain(..).collect()
    }

    /// 在已配置会合服务的同网关系中按目标成员派生索引并查询临时转发位置。
    pub(crate) fn privacy_relay_request_member(&mut self, peer: NodeId, wall: u64) -> Result<bool> {
        if self.privacy_relay_member_ready(peer, wall) {
            return Ok(false);
        }
        if !self.privacy_member_eligible(self.id(), wall) || !self.privacy_member_eligible(peer, wall) {
            return Ok(false);
        }
        let relations = self
            .peering
            .enforcement
            .privacy
            .rendezvous_controls
            .keys()
            .copied()
            .collect::<Vec<_>>();
        for relation in relations {
            if self
                .peering
                .enforcement
                .privacy
                .rendezvous_fetches
                .get(&(relation, peer))
                .is_some_and(|sent| wall.saturating_sub(*sent) < 10)
            {
                continue;
            }
            let Some((_, provider, _, _, _)) = self.peering.enforcement.privacy.holder_for_relation(relation, wall)
            else {
                continue;
            };
            if !self.privacy_relay_borrow_allowed(relation, provider, wall)
                || self
                    .peering
                    .enforcement
                    .relation_wire
                    .local_credential(relation, wall)
                    .is_none()
            {
                continue;
            }
            let (service_address, socket, index) = {
                let control = self
                    .peering
                    .enforcement
                    .privacy
                    .rendezvous_controls
                    .get(&relation)
                    .expect("collected configured relation");
                (
                    control.service_address,
                    control.socket,
                    control.key.index_for(relation, peer)?,
                )
            };
            self.peering
                .enforcement
                .privacy
                .rendezvous_fetches
                .insert((relation, peer), wall);
            self.privacy_relay_rendezvous_get(service_address, socket, relation, index, wall)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// 周期推进已配置关系的会合发布、查询结果处理和按需通道建立。
    pub(crate) fn privacy_relay_tick(&mut self, relation: PeeringRelationId, wall: u64) -> Result<()> {
        if !self
            .peering
            .enforcement
            .privacy
            .rendezvous_controls
            .contains_key(&relation)
        {
            return Ok(());
        }
        let fetches = self
            .peering
            .enforcement
            .privacy
            .rendezvous_fetches
            .iter()
            .filter(|((entry, _), _)| *entry == relation)
            .map(|((_, peer), sent)| (*peer, *sent))
            .collect::<Vec<_>>();
        for (peer, sent) in fetches {
            let index = {
                let control = self
                    .peering
                    .enforcement
                    .privacy
                    .rendezvous_controls
                    .get(&relation)
                    .expect("checked relation control");
                control.key.index_for(relation, peer)?
            };
            let Some(result) = self
                .peering
                .enforcement
                .privacy
                .rendezvous_results
                .remove(&(relation, index))
            else {
                if wall.saturating_sub(sent) >= 10 {
                    // 允许下一批业务触发查询，不在网络静默期间无限重试。
                    self.peering
                        .enforcement
                        .privacy
                        .rendezvous_fetches
                        .remove(&(relation, peer));
                }
                continue;
            };
            self.peering
                .enforcement
                .privacy
                .rendezvous_fetches
                .remove(&(relation, peer));
            let Some(sealed) = result else {
                continue;
            };
            let location = {
                let control = self
                    .peering
                    .enforcement
                    .privacy
                    .rendezvous_controls
                    .get(&relation)
                    .expect("checked relation control");
                let plaintext = control.key.open(relation, &sealed, wall)?;
                RendezvousLocation::decode(&plaintext)?
            };
            let Some((local_relay, _, provider_address, socket, _)) = self
                .peering
                .enforcement
                .privacy
                .holders
                .values()
                .filter(|session| {
                    session.relation == relation && session.provider == location.provider && session.expires > wall
                })
                .max_by_key(|session| session.expires)
                .map(|session| {
                    (
                        session.relay_id,
                        session.provider,
                        session.provider_address,
                        session.socket,
                        session.expires,
                    )
                })
            else {
                continue;
            };
            self.peering
                .enforcement
                .privacy
                .connect_members
                .insert((local_relay, location.relay_id), (relation, peer));
            if let Err(error) =
                self.privacy_relay_connect(local_relay, provider_address, socket, location.relay_id, wall, 0)
            {
                self.peering
                    .enforcement
                    .privacy
                    .connect_members
                    .remove(&(local_relay, location.relay_id));
                return Err(error);
            }
        }
        let Some((relay_id, provider, _, _, expires)) =
            self.peering.enforcement.privacy.holder_for_relation(relation, wall)
        else {
            return Ok(());
        };
        let (service_address, socket, index, due) = {
            let control = self
                .peering
                .enforcement
                .privacy
                .rendezvous_controls
                .get(&relation)
                .expect("checked relation control");
            let index = control.key.index_for(relation, self.id())?;
            let due = !matches!(
                control.last_published,
                Some((last_relay, at)) if last_relay == relay_id && wall.saturating_sub(at) < 45
            );
            (control.service_address, control.socket, index, due)
        };
        if !due
            || self
                .peering
                .enforcement
                .relation_wire
                .local_credential(relation, wall)
                .is_none()
        {
            return Ok(());
        }
        let Some(deadline) = self.privacy_relay_borrow_deadline(relation, provider, wall) else {
            return Ok(());
        };
        let expires = wall.saturating_add(60).min(expires).min(deadline);
        if expires <= wall {
            return Ok(());
        }
        let sealed = {
            let control = self
                .peering
                .enforcement
                .privacy
                .rendezvous_controls
                .get(&relation)
                .expect("checked relation control");
            let location = RendezvousLocation { provider, relay_id }.encode()?;
            control.key.seal(relation, index, expires, &location)?
        };
        self.privacy_relay_rendezvous_put(service_address, socket, relation, sealed, wall)?;
        if let Some(control) = self.peering.enforcement.privacy.rendezvous_controls.get_mut(&relation) {
            control.last_published = Some((relay_id, wall));
        }
        Ok(())
    }
}
