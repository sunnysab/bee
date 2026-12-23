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
            CircuitId, PrivacyRelayHandshake, PrivacyRelayHandshakeFrame, PrivacyRelayTransport,
            PrivacyRelayTransportFrame, RelayCredential, RelayEndpoint, RelayId, RelayInner, RelayQuota,
            RelayRegistration, RelaySession, RelaySessionKey, RendezvousId, RendezvousKey, RendezvousLocation,
            RendezvousOperation, RendezvousRequest, RendezvousResponse, RendezvousStatus, RendezvousStore,
            SealedRendezvous,
        },
        relation_link::PeeringMemberCredential,
    },
};
use std::{
    collections::{BTreeMap, VecDeque},
    net::SocketAddr,
};

const REGISTRATION_MAGIC: &[u8; 4] = b"PRG1";
const HANDSHAKE_MAGIC: &[u8; 4] = b"PRH1";
const TRANSPORT_MAGIC: &[u8; 4] = b"PRT1";
const RENDEZVOUS_REQUEST_MAGIC: &[u8; 4] = b"RVRQ";
const RENDEZVOUS_RESPONSE_MAGIC: &[u8; 4] = b"RVRS";
const RELAY_QUOTA_QUEUED: usize = 64 * 1024;
/// 轮换重叠期最多保留新旧两个临时身份；过期条目在计数时忽略。
const MAX_HOLDERS_PER_RELATION: usize = 2;
/// 未消费的原始隐私密文投递队列上限；正常成员流量走内层成员会话和 TUN 队列。
const PRIVACY_DELIVERED_LIMIT: usize = 1024;

#[derive(Default)]
pub(crate) struct PrivacyWireState {
    providers: BTreeMap<RelayId, ProviderSession>,
    provider_pending: BTreeMap<(RelayId, SocketAddr), ProviderPending>,
    registration_sources: BTreeMap<RelayId, (usize, SocketAddr)>,
    registration_nonces: BTreeMap<RelayId, [u8; 32]>,
    registrations: BTreeMap<RelayId, (PeeringRelationId, u64)>,
    holders: BTreeMap<(RelayId, SocketAddr, usize), HolderSession>,
    holder_pending: BTreeMap<(RelayId, SocketAddr, usize), HolderPending>,
    pending_connects: BTreeMap<(RelayId, RelayId), (PeeringRelationId, u64)>,
    endpoints: BTreeMap<(RelayId, CircuitId), (RelayId, CircuitId)>,
    channel_quotas: BTreeMap<(RelayId, CircuitId), RelayQuota>,
    session_relays: BTreeMap<RelaySessionKey, RelayId>,
    rendezvous: RendezvousStore,
    rendezvous_pending: BTreeMap<(PeeringRelationId, RendezvousId), (usize, SocketAddr, u64)>,
    rendezvous_results: BTreeMap<(PeeringRelationId, RendezvousId), Option<SealedRendezvous>>,
    pub(crate) rendezvous_controls: BTreeMap<PeeringRelationId, RendezvousControl>,
    rendezvous_fetches: BTreeMap<(PeeringRelationId, NodeId), u64>,
    connect_members: BTreeMap<(RelayId, RelayId), (PeeringRelationId, NodeId)>,
    relation_windows: BTreeMap<PeeringRelationId, (u64, u64)>,
    delivered: VecDeque<(RelayId, CircuitId, Vec<u8>)>,
    #[cfg(test)]
    pub(crate) forwarded_plaintexts: Vec<(PeeringRelationId, Vec<u8>)>,
}

pub(crate) struct RendezvousControl {
    pub(crate) service_address: SocketAddr,
    pub(crate) socket: usize,
    pub(crate) key: RendezvousKey,
    pub(crate) last_published: Option<(RelayId, u64)>,
}

struct ProviderPending {
    handshake: PrivacyRelayHandshake,
    relation: PeeringRelationId,
    phase: u8,
    started: u64,
}

struct ProviderSession {
    transport: PrivacyRelayTransport,
    key: RelaySessionKey,
    relation: PeeringRelationId,
    socket: usize,
    address: SocketAddr,
    expires: u64,
    max_circuits: u16,
    max_pending: u16,
    max_bytes_per_sec: u32,
    max_queued_bytes: u32,
}

struct HolderPending {
    handshake: PrivacyRelayHandshake,
    relation: PeeringRelationId,
    provider: NodeId,
    expires: u64,
    started: u64,
}

struct HolderSession {
    transport: PrivacyRelayTransport,
    relay_id: RelayId,
    relation: PeeringRelationId,
    provider: NodeId,
    provider_address: SocketAddr,
    socket: usize,
    expires: u64,
    channels: BTreeMap<CircuitId, RelayId>,
    pending_target: Option<RelayId>,
}

impl PrivacyWireState {
    pub(crate) fn has_active_holder(&self, relation: PeeringRelationId, wall: u64) -> bool {
        self.holder_expiry(relation, wall).is_some()
    }

    pub(crate) fn rendezvous_snapshot(&self) -> Vec<(PeeringRelationId, usize, SocketAddr, [u8; 32])> {
        self.rendezvous_controls
            .iter()
            .map(|(relation, control)| {
                (
                    *relation,
                    control.socket,
                    control.service_address,
                    *control.key.to_bytes(),
                )
            })
            .collect()
    }

    fn holder_for_relation(
        &self,
        relation: PeeringRelationId,
        wall: u64,
    ) -> Option<(RelayId, NodeId, SocketAddr, usize, u64)> {
        self.holders
            .values()
            .filter(|session| session.relation == relation && session.expires > wall)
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
    }

    pub(crate) fn holder_expiry(&self, relation: PeeringRelationId, wall: u64) -> Option<u64> {
        self.holders
            .values()
            .filter(|session| session.relation == relation && session.expires > wall)
            .map(|session| session.expires)
            .chain(
                self.holder_pending
                    .values()
                    .filter(|pending| {
                        pending.relation == relation
                            && pending.expires > wall
                            && pending.started.saturating_add(10) > wall
                    })
                    .map(|pending| pending.expires),
            )
            .max()
    }

    pub(crate) fn revoke_relation(&mut self, relation: PeeringRelationId) {
        self.clear_relation(relation, false);
    }

    pub(crate) fn clear_relation_runtime(&mut self, relation: PeeringRelationId) {
        self.clear_relation(relation, false);
    }

    fn clear_relation(&mut self, relation: PeeringRelationId, retire_controls: bool) {
        let revoked_relays: Vec<RelayId> = self
            .providers
            .iter()
            .filter(|(_, session)| session.relation == relation)
            .map(|(relay_id, _)| *relay_id)
            .chain(
                self.registrations
                    .iter()
                    .filter(|(_, (entry, _))| *entry == relation)
                    .map(|(relay_id, _)| *relay_id),
            )
            .collect();
        for relay_id in &revoked_relays {
            self.providers.remove(relay_id);
            self.registration_sources.remove(relay_id);
            self.registration_nonces.remove(relay_id);
            self.registrations.remove(relay_id);
        }
        self.provider_pending.retain(|_, pending| pending.relation != relation);
        self.holders.retain(|_, session| session.relation != relation);
        self.holder_pending.retain(|_, pending| pending.relation != relation);
        self.pending_connects.retain(|_, (entry, _)| *entry != relation);
        self.endpoints
            .retain(|left, right| !revoked_relays.contains(&left.0) && !revoked_relays.contains(&right.0));
        self.channel_quotas
            .retain(|(relay_id, _), _| !revoked_relays.contains(relay_id));
        let revoked_keys: Vec<RelaySessionKey> = self
            .session_relays
            .iter()
            .filter(|(_, relay_id)| revoked_relays.contains(relay_id))
            .map(|(key, _)| *key)
            .collect();
        for key in revoked_keys {
            self.session_relays.remove(&key);
        }
        self.rendezvous.remove_relation(relation);
        self.rendezvous_pending.retain(|(entry, _), _| *entry != relation);
        self.rendezvous_results.retain(|(entry, _), _| *entry != relation);
        if retire_controls {
            self.rendezvous_controls.remove(&relation);
        }
        self.rendezvous_fetches.retain(|(entry, _), _| *entry != relation);
        self.connect_members.retain(|_, (entry, _)| *entry != relation);
        self.delivered
            .retain(|(relay_id, _, _)| !revoked_relays.contains(relay_id));
    }

    fn note_registration(&mut self, relay_id: RelayId, socket: usize, address: SocketAddr, now: u64) {
        self.registration_sources.insert(relay_id, (socket, address));
        self.provider_pending.retain(|(id, source), _| {
            *id != relay_id || (*source == address && self.registration_sources.contains_key(id))
        });
        // 每个提供者会话的凭据期限是绝对墙钟秒；会话查找时再清理。
        self.providers.retain(|_, session| session.expires > now);
        self.holders.retain(|_, session| session.expires > now);
    }

    fn prune(&mut self, now: u64) {
        let mut expired: Vec<RelayId> = self
            .providers
            .iter()
            .filter(|(_, session)| session.expires <= now)
            .map(|(relay_id, _)| *relay_id)
            .chain(
                self.registrations
                    .iter()
                    .filter(|(_, (_, expires))| *expires <= now)
                    .map(|(relay_id, _)| *relay_id),
            )
            .collect();
        expired.sort_unstable();
        expired.dedup();
        if !expired.is_empty() {
            self.endpoints
                .retain(|left, right| !expired.contains(&left.0) && !expired.contains(&right.0));
            for relay_id in &expired {
                self.providers.remove(relay_id);
                self.registration_sources.remove(relay_id);
                self.registration_nonces.remove(relay_id);
                self.registrations.remove(relay_id);
                self.pending_connects
                    .retain(|(requester, target), _| requester != relay_id && target != relay_id);
            }
            self.session_relays.retain(|_, relay_id| !expired.contains(relay_id));
        }
        self.provider_pending
            .retain(|_, pending| pending.started.saturating_add(10) > now);
        self.pending_connects
            .retain(|_, (_, started)| started.saturating_add(10) > now);
        self.rendezvous_pending
            .retain(|_, (_, _, sent)| sent.saturating_add(120) > now);
        self.holders.retain(|_, session| session.expires > now);
        self.holder_pending
            .retain(|_, pending| pending.expires > now && pending.started.saturating_add(10) > now);
        let holders = &self.holders;
        self.connect_members.retain(|(local_relay, _), _| {
            holders
                .values()
                .any(|session| session.relay_id == *local_relay && session.expires > now)
        });
    }
}

fn relay_session_key(binding: &[u8; 32]) -> RelaySessionKey {
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&binding[..16]);
    if bytes == [0; 16] {
        bytes[15] = 1;
    }
    RelaySessionKey::new(bytes, 1).expect("non-zero session key and generation")
}

fn channel_quota(left: &ProviderSession, right: &ProviderSession) -> RelayQuota {
    RelayQuota {
        max_channels: usize::from(left.max_circuits.min(right.max_circuits)).max(1),
        max_pending: usize::from(left.max_pending.min(right.max_pending)),
        max_queued_bytes: usize::try_from(left.max_queued_bytes.min(right.max_queued_bytes))
            .unwrap_or(RELAY_QUOTA_QUEUED),
        max_bytes_per_window: u64::from(left.max_bytes_per_sec.min(right.max_bytes_per_sec)).max(1),
        window_ms: 1_000,
    }
}

fn seal_inner(relay_id: RelayId, transport: &mut PrivacyRelayTransport, inner: RelayInner) -> Result<Vec<u8>> {
    let plaintext = inner.encode()?;
    let ciphertext = transport.seal(&plaintext)?;
    PrivacyRelayTransportFrame { relay_id, ciphertext }.encode()
}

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

    fn privacy_send_responses(&mut self, responses: Vec<(usize, SocketAddr, Vec<u8>)>) -> Result<()> {
        for (socket, address, bytes) in responses {
            if self.send_udp_checked(socket, None, address, &bytes)? != bytes.len() {
                return Err(Error::Invalid("PRIVACY_RELAY_SHORT_WRITE"));
            }
        }
        Ok(())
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

    pub(crate) fn privacy_relay_datagram(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.peering.enforcement.privacy.prune(wall);
        let mut responses = Vec::new();
        if bytes.starts_with(REGISTRATION_MAGIC) {
            self.privacy_relay_registration(socket_index, address, bytes, wall)?;
        } else if bytes.starts_with(HANDSHAKE_MAGIC) {
            self.privacy_relay_handshake(socket_index, address, bytes, wall, &mut responses)?;
        } else if bytes.starts_with(TRANSPORT_MAGIC) {
            self.privacy_relay_transport(socket_index, address, bytes, wall, &mut responses)?;
        } else {
            return Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                field: "privacy relay frame",
                reason: "unknown frame magic",
            }));
        }
        let _ = now;
        self.privacy_send_responses(responses)?;
        #[cfg(any(target_os = "linux", windows))]
        self.privacy_member_process(wall, now)?;
        Ok(())
    }

    fn privacy_relay_registration(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &[u8],
        wall: u64,
    ) -> Result<()> {
        let registration = RelayRegistration::decode(bytes)?;
        let relay_id = registration.credential.relay_id;
        let nonce = registration.nonce;
        let credential = &registration.credential;
        let relation = credential.relation;
        let (remote_network, remote_root) = self.privacy_relation_remote(relation, wall)?;
        if credential.issuing_network != remote_network {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let replay = self
            .peering
            .enforcement
            .privacy
            .registration_nonces
            .get(&relay_id)
            .copied()
            == Some(nonce);
        if replay
            && self
                .peering
                .enforcement
                .privacy
                .registration_sources
                .get(&relay_id)
                .copied()
                != Some((socket_index, address))
        {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        self.install_peering_relay_registration(&registration, &remote_root, remote_network, relation, wall)?;
        {
            let privacy = &mut self.peering.enforcement.privacy;
            privacy.registrations.insert(relay_id, (relation, credential.expires));
            privacy.registration_nonces.insert(relay_id, nonce);
            privacy.note_registration(relay_id, socket_index, address, wall);
        }
        Ok(())
    }

    fn privacy_relay_handshake(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &[u8],
        wall: u64,
        responses: &mut Vec<(usize, SocketAddr, Vec<u8>)>,
    ) -> Result<()> {
        let frame = PrivacyRelayHandshakeFrame::decode(bytes)?;
        let relay_id = frame.relay_id;
        let holder_key = (relay_id, address, socket_index);
        if self
            .peering
            .enforcement
            .privacy
            .holder_pending
            .contains_key(&holder_key)
        {
            let pending = self
                .peering
                .enforcement
                .privacy
                .holder_pending
                .remove(&holder_key)
                .expect("checked pending");
            let _ = self.privacy_relation_remote(pending.relation, wall)?;
            if !self.privacy_relay_borrow_allowed(pending.relation, pending.provider, wall) {
                return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
            }
            let mut handshake = pending.handshake;
            handshake.read(&frame.message, wall)?;
            let third = handshake.write(None, wall)?;
            let third_frame = PrivacyRelayHandshakeFrame {
                relay_id,
                message: third,
            }
            .encode()?;
            let transport = handshake.finish()?;
            let session = HolderSession {
                transport,
                relay_id,
                relation: pending.relation,
                provider: pending.provider,
                provider_address: address,
                socket: socket_index,
                expires: pending.expires,
                channels: BTreeMap::new(),
                pending_target: None,
            };
            responses.push((socket_index, address, third_frame));
            self.peering.enforcement.privacy.holders.insert(holder_key, session);
            return Ok(());
        }

        let pending_key = (relay_id, address);
        let phase = self
            .peering
            .enforcement
            .privacy
            .provider_pending
            .get(&pending_key)
            .map(|pending| pending.phase)
            .unwrap_or(0);
        match phase {
            0 => {
                let registration_source = self
                    .peering
                    .enforcement
                    .privacy
                    .registration_sources
                    .get(&relay_id)
                    .copied()
                    .filter(|(socket, source)| *socket == socket_index && *source == address)
                    .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
                let _ = registration_source;
                if self.peering.enforcement.registry.lookup(relay_id, wall).is_none() {
                    return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
                }
                let credential = self
                    .peering
                    .enforcement
                    .relay_credentials
                    .get(&relay_id)
                    .cloned()
                    .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
                let relation = credential.relation;
                let (remote_network, remote_root) = self.privacy_relation_remote(relation, wall)?;
                if credential.issuing_network != remote_network || !self.privacy_relay_provide_allowed(relation, wall) {
                    return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
                }
                let mut handshake = PrivacyRelayHandshake::provider(
                    &self.identity,
                    &credential,
                    remote_root,
                    remote_network,
                    relation,
                    wall,
                )?;
                handshake.read(&frame.message, wall)?;
                let second = handshake.write(Some(&self.identity), wall)?;
                let second_frame = PrivacyRelayHandshakeFrame {
                    relay_id,
                    message: second,
                }
                .encode()?;
                responses.push((socket_index, address, second_frame));
                self.peering.enforcement.privacy.provider_pending.insert(
                    pending_key,
                    ProviderPending {
                        handshake,
                        relation,
                        phase: 1,
                        started: wall,
                    },
                );
                Ok(())
            }
            1 => {
                let relation = self
                    .peering
                    .enforcement
                    .privacy
                    .provider_pending
                    .get(&pending_key)
                    .map(|pending| pending.relation)
                    .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
                let _ = self.privacy_relation_remote(relation, wall)?;
                if !self.privacy_relay_provide_allowed(relation, wall) {
                    return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
                }
                let pending = self
                    .peering
                    .enforcement
                    .privacy
                    .provider_pending
                    .remove(&pending_key)
                    .expect("checked pending");
                let mut handshake = pending.handshake;
                handshake.read(&frame.message, wall)?;
                let transport = handshake.finish()?;
                let registered = self
                    .peering
                    .enforcement
                    .registry
                    .lookup(relay_id, wall)
                    .cloned()
                    .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
                if registered.relation != pending.relation {
                    return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
                }
                let key = relay_session_key(&transport.binding());
                let (max_sessions, max_queued_bytes) = self
                    .management_state()
                    .and_then(|state| state.peering_resources(&pending.relation.bytes()))
                    .map(|entry| (usize::from(entry.policy.max_sessions), entry.policy.max_queued_bytes))
                    .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
                let active_sessions = self
                    .peering
                    .enforcement
                    .privacy
                    .providers
                    .values()
                    .filter(|session| session.relation == registered.relation && session.expires > wall)
                    .count();
                if active_sessions >= max_sessions {
                    return Err(Error::Rpc(RpcFailure::RateLimited));
                }
                let session = RelaySession {
                    key,
                    relay_id,
                    relation: registered.relation,
                    max_circuits: registered.max_circuits,
                    max_pending: registered.max_pending,
                    max_bytes_per_sec: registered.max_bytes_per_sec,
                    expires: registered.expires,
                };
                self.peering.enforcement.channels.register_session(session, wall)?;
                self.peering.enforcement.privacy.session_relays.insert(key, relay_id);
                self.peering.enforcement.privacy.providers.insert(
                    relay_id,
                    ProviderSession {
                        transport,
                        key,
                        relation: registered.relation,
                        socket: socket_index,
                        address,
                        expires: registered.expires,
                        max_circuits: registered.max_circuits,
                        max_pending: registered.max_pending,
                        max_bytes_per_sec: registered.max_bytes_per_sec,
                        max_queued_bytes,
                    },
                );
                Ok(())
            }
            _ => Err(Error::Invalid("PRIVACY_RELAY_HANDSHAKE_PHASE")),
        }
    }

    fn privacy_relay_transport(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &[u8],
        wall: u64,
        responses: &mut Vec<(usize, SocketAddr, Vec<u8>)>,
    ) -> Result<()> {
        let frame = PrivacyRelayTransportFrame::decode(bytes)?;
        let relay_id = frame.relay_id;
        let holder_key = (relay_id, address, socket_index);
        if self.peering.enforcement.privacy.holders.contains_key(&holder_key) {
            return self.privacy_relay_holder_transport(holder_key, &frame.ciphertext, wall, responses);
        }
        let provider_key = (relay_id, socket_index, address);
        if self
            .peering
            .enforcement
            .privacy
            .providers
            .get(&relay_id)
            .is_some_and(|session| {
                (session.socket, session.address) == (provider_key.1, provider_key.2) && session.expires > wall
            })
        {
            return self.privacy_relay_provider_transport(provider_key, &frame.ciphertext, wall, responses);
        }
        Err(Error::Rpc(RpcFailure::PeeringRelayDenied))
    }

    fn privacy_relay_holder_transport(
        &mut self,
        holder_key: (RelayId, SocketAddr, usize),
        ciphertext: &[u8],
        wall: u64,
        responses: &mut Vec<(usize, SocketAddr, Vec<u8>)>,
    ) -> Result<()> {
        let (relation, provider) = self
            .peering
            .enforcement
            .privacy
            .holders
            .get(&holder_key)
            .map(|session| (session.relation, session.provider))
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        let _ = self.privacy_relation_remote(relation, wall)?;
        if !self.privacy_relay_borrow_allowed(relation, provider, wall) {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let session = self
            .peering
            .enforcement
            .privacy
            .holders
            .get_mut(&holder_key)
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        if session.expires <= wall {
            return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
        }
        let relation = session.relation;
        let relay_id = session.relay_id;
        let provider_address = session.provider_address;
        let socket = session.socket;
        let plaintext = session.transport.open(ciphertext)?;
        let inner = RelayInner::decode(&plaintext)?;
        let mut accepted_target = None;
        match inner {
            RelayInner::ConnectResult { accepted, circuit } => {
                let target = session.pending_target.take();
                match (accepted, circuit) {
                    (true, Some(circuit)) => {
                        let target = target.ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
                        session.channels.insert(circuit, target);
                        accepted_target = Some((circuit, target));
                    }
                    (false, None) => {}
                    _ => return Err(Error::Rpc(RpcFailure::PeeringRelayDenied)),
                }
            }
            RelayInner::ChannelReady { peer, circuit } => {
                if peer == relay_id {
                    return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
                }
                session.channels.insert(circuit, peer);
            }
            RelayInner::Data { circuit, payload } => {
                let peer = *session
                    .channels
                    .get(&circuit)
                    .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
                if payload.starts_with(b"RLM1") || payload.starts_with(b"RLT1") {
                    self.peering
                        .enforcement
                        .privacy_member
                        .push_event(super::privacy_member::PrivacyMemberEvent {
                            relation,
                            relay_id: holder_key.0,
                            provider_address: holder_key.1,
                            socket: holder_key.2,
                            circuit,
                            payload,
                        });
                } else {
                    if self.peering.enforcement.privacy.delivered.len() >= PRIVACY_DELIVERED_LIMIT {
                        return Err(Error::Rpc(RpcFailure::RateLimited));
                    }
                    self.peering
                        .enforcement
                        .privacy
                        .delivered
                        .push_back((peer, circuit, payload));
                }
            }
            RelayInner::Close { circuit } => {
                session.channels.remove(&circuit);
                self.peering.enforcement.privacy_member.close_circuit(
                    holder_key.0,
                    holder_key.1,
                    holder_key.2,
                    circuit,
                );
            }
            RelayInner::ConnectAsk { requester } => {
                if requester == relay_id {
                    return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
                }
                let frame = seal_inner(
                    relay_id,
                    &mut session.transport,
                    RelayInner::ConnectAccept {
                        requester,
                        accept: true,
                    },
                )?;
                responses.push((socket, provider_address, frame));
            }
            _ => return Err(Error::Rpc(RpcFailure::PeeringRelayDenied)),
        }
        if let Some((circuit, target)) = accepted_target {
            let connect_key = (relay_id, target);
            if let Some((relation, peer)) = self.peering.enforcement.privacy.connect_members.remove(&connect_key) {
                self.privacy_relay_member_connect(
                    relay_id,
                    provider_address,
                    socket,
                    circuit,
                    relation,
                    peer,
                    wall,
                    0,
                )?;
            }
        }
        Ok(())
    }

    #[cfg(any(target_os = "linux", windows))]
    fn privacy_rendezvous_credential(&self, relation: PeeringRelationId, wall: u64) -> Result<PeeringMemberCredential> {
        let credential = self
            .peering
            .enforcement
            .relation_wire
            .local_credential(relation, wall)
            .filter(|credential| credential.relay)
            .ok_or(Error::Rpc(RpcFailure::PeeringMemberInactive))?;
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
            .ok_or(Error::Rpc(RpcFailure::PeeringMemberInactive))?;
        if !credential.relay || !member.relay {
            return Err(Error::Rpc(RpcFailure::PeeringMemberInactive));
        }
        if !self.peering_member_credential_permits_relay(relation, credential.issuing_network, &credential) {
            return Err(Error::Rpc(RpcFailure::PeeringRevoked));
        }
        Ok(credential)
    }

    #[cfg(any(target_os = "linux", windows))]
    fn privacy_rendezvous_send_request(
        &mut self,
        service_address: SocketAddr,
        socket: usize,
        relation: PeeringRelationId,
        index: RendezvousId,
        operation: RendezvousOperation,
        wall: u64,
    ) -> Result<()> {
        let credential = self.privacy_rendezvous_credential(relation, wall)?;
        let request =
            RendezvousRequest::new(credential.encode()?, relation, index, wall, operation)?.sign(&self.identity)?;
        let encoded = request.encode()?;
        if self.send_udp_checked(socket, None, service_address, &encoded)? != encoded.len() {
            return Err(Error::Invalid("RENDEZVOUS_REQUEST_SHORT_WRITE"));
        }
        let pending = &mut self.peering.enforcement.privacy.rendezvous_pending;
        let key = (relation, index);
        if !pending.contains_key(&key) && pending.len() >= 1024 {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        pending.insert(key, (socket, service_address, wall));
        Ok(())
    }

    #[cfg(any(target_os = "linux", windows))]
    pub fn privacy_relay_rendezvous_put(
        &mut self,
        service_address: SocketAddr,
        socket: usize,
        relation: PeeringRelationId,
        sealed: SealedRendezvous,
        wall: u64,
    ) -> Result<()> {
        let index = sealed.index;
        self.privacy_rendezvous_send_request(
            service_address,
            socket,
            relation,
            index,
            RendezvousOperation::Put(sealed),
            wall,
        )
    }

    #[cfg(any(target_os = "linux", windows))]
    pub fn privacy_relay_rendezvous_get(
        &mut self,
        service_address: SocketAddr,
        socket: usize,
        relation: PeeringRelationId,
        index: RendezvousId,
        wall: u64,
    ) -> Result<()> {
        self.privacy_rendezvous_send_request(service_address, socket, relation, index, RendezvousOperation::Get, wall)
    }

    #[cfg(any(target_os = "linux", windows))]
    pub fn privacy_relay_rendezvous_delete(
        &mut self,
        service_address: SocketAddr,
        socket: usize,
        relation: PeeringRelationId,
        index: RendezvousId,
        wall: u64,
    ) -> Result<()> {
        self.privacy_rendezvous_send_request(
            service_address,
            socket,
            relation,
            index,
            RendezvousOperation::Delete,
            wall,
        )
    }

    /// 登记本关系的会合服务地址和本网共享会合密钥；后续调度自动发布位置并按需查询成员。
    pub fn privacy_relay_set_rendezvous_endpoint(
        &mut self,
        relation: PeeringRelationId,
        service_address: SocketAddr,
        socket: usize,
        key: [u8; 32],
        wall: u64,
    ) -> Result<()> {
        if key.iter().all(|byte| *byte == 0) || service_address.port() == 0 {
            return Err(Error::Rpc(RpcFailure::InvalidArgument));
        }
        let local = self.transports.udp_local(socket)?;
        if local.is_ipv6() != service_address.is_ipv6() {
            return Err(Error::Path(bee_core::PathError::SocketFamilyMismatch));
        }
        let _ = self.privacy_relation_remote(relation, wall)?;
        let key = RendezvousKey::from_slice(&key)?;
        self.peering.enforcement.privacy.rendezvous_controls.insert(
            relation,
            RendezvousControl {
                service_address,
                socket,
                key,
                last_published: None,
            },
        );
        self.peering
            .enforcement
            .privacy
            .rendezvous_fetches
            .retain(|(entry, _), _| *entry != relation);
        self.persist_peering_control()?;
        Ok(())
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

    /// 将本机已认证的临时转发位置加密后发布到在线会合服务。
    #[allow(clippy::too_many_arguments)]
    pub fn privacy_relay_rendezvous_publish_location(
        &mut self,
        service_address: SocketAddr,
        socket: usize,
        relation: PeeringRelationId,
        key: &RendezvousKey,
        index: RendezvousId,
        provider: NodeId,
        relay_id: RelayId,
        wall: u64,
    ) -> Result<()> {
        let active = self.peering.enforcement.privacy.holders.values().any(|session| {
            session.relation == relation
                && session.relay_id == relay_id
                && session.provider == provider
                && session.expires > wall
        });
        if !active {
            return Err(Error::Rpc(RpcFailure::PeeringNotReady));
        }
        let location = RendezvousLocation { provider, relay_id }.encode()?;
        let sealed = key.seal(relation, index, wall.saturating_add(60), &location)?;
        self.privacy_relay_rendezvous_put(service_address, socket, relation, sealed, wall)
    }

    /// 取出已返回的会合密文，按本机会合密钥解密并解析临时转发位置。
    #[cfg(any(target_os = "linux", windows))]
    pub fn privacy_relay_rendezvous_take_location(
        &mut self,
        relation: PeeringRelationId,
        index: RendezvousId,
        key: &RendezvousKey,
        wall: u64,
    ) -> Result<Option<RendezvousLocation>> {
        let Some(result) = self.privacy_relay_rendezvous_take_result(relation, index) else {
            return Ok(None);
        };
        let Some(sealed) = result else {
            return Ok(None);
        };
        let plaintext = key.open(relation, &sealed, wall)?;
        Ok(Some(RendezvousLocation::decode(&plaintext)?))
    }

    #[cfg(any(target_os = "linux", windows))]
    pub fn privacy_relay_rendezvous_take_result(
        &mut self,
        relation: PeeringRelationId,
        index: RendezvousId,
    ) -> Option<Option<SealedRendezvous>> {
        self.peering
            .enforcement
            .privacy
            .rendezvous_results
            .remove(&(relation, index))
    }

    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn privacy_rendezvous_datagram(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &[u8],
        wall: u64,
    ) -> Result<()> {
        if bytes.starts_with(RENDEZVOUS_REQUEST_MAGIC) {
            self.privacy_rendezvous_service(socket_index, address, bytes, wall)
        } else if bytes.starts_with(RENDEZVOUS_RESPONSE_MAGIC) {
            let response = RendezvousResponse::decode(bytes)?;
            let key = (response.relation, response.index);
            let Some((expected_socket, expected_address, _)) =
                self.peering.enforcement.privacy.rendezvous_pending.get(&key).copied()
            else {
                return Ok(());
            };
            if expected_socket != socket_index || expected_address != address {
                return Ok(());
            }
            self.peering.enforcement.privacy.rendezvous_pending.remove(&key);
            let value = match response.status {
                RendezvousStatus::Hit(sealed) => Some(sealed),
                RendezvousStatus::Miss
                | RendezvousStatus::Stored
                | RendezvousStatus::Deleted
                | RendezvousStatus::Denied => None,
            };
            if self.peering.enforcement.privacy.rendezvous_results.len() < 1024
                || self.peering.enforcement.privacy.rendezvous_results.contains_key(&key)
            {
                self.peering.enforcement.privacy.rendezvous_results.insert(key, value);
            }
            Ok(())
        } else {
            Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                field: "rendezvous frame",
                reason: "unknown frame magic",
            }))
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    fn privacy_rendezvous_service(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &[u8],
        wall: u64,
    ) -> Result<()> {
        let request = RendezvousRequest::decode(bytes)?;
        if request.issued > wall.saturating_add(120) || wall > request.issued.saturating_add(120) {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let credential = PeeringMemberCredential::decode(&request.credential)?;
        if credential.relation != request.relation {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        {
            let state = self
                .management_state()
                .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
            let entry = state
                .peering_relation(&request.relation.bytes())
                .filter(|entry| entry.relation.active_at(wall))
                .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
            let member = state
                .member(&credential.member, wall)
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
            let service = state
                .member(&self.id(), wall)
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
            if credential.issuing_network != state.network()
                || entry.relation.id(state.network(), state.root()).ok() != Some(request.relation)
                || !(service.data || service.relay)
                || !credential.relay
                || !member.relay
            {
                return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
            }
            credential.verify_for_peer(
                state.root(),
                state.network(),
                request.relation,
                credential.member,
                &credential.holder_noise,
                wall,
                false,
            )?;
        }
        if !self.peering_member_credential_permits_relay(request.relation, credential.issuing_network, &credential) {
            return Err(Error::Rpc(RpcFailure::PeeringRevoked));
        }
        request.verify_signature(credential.holder_public)?;
        let status = match request.operation {
            RendezvousOperation::Get => {
                match self.privacy_relay_rendezvous_lookup(request.relation, request.index, wall) {
                    Some(sealed) => RendezvousStatus::Hit(sealed),
                    None => RendezvousStatus::Miss,
                }
            }
            RendezvousOperation::Put(sealed) => {
                if sealed.index != request.index {
                    return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
                }
                self.peering
                    .enforcement
                    .privacy
                    .rendezvous
                    .replace(request.relation, sealed, wall)?;
                RendezvousStatus::Stored
            }
            RendezvousOperation::Delete => {
                if self.privacy_relay_rendezvous_remove(request.relation, request.index) {
                    RendezvousStatus::Deleted
                } else {
                    RendezvousStatus::Miss
                }
            }
        };
        let response = RendezvousResponse {
            relation: request.relation,
            index: request.index,
            status,
        }
        .encode()?;
        if self.send_udp_checked(socket_index, None, address, &response)? != response.len() {
            return Err(Error::Invalid("RENDEZVOUS_RESPONSE_SHORT_WRITE"));
        }
        Ok(())
    }

    fn privacy_relay_provider_transport(
        &mut self,
        provider_key: (RelayId, usize, SocketAddr),
        ciphertext: &[u8],
        wall: u64,
        responses: &mut Vec<(usize, SocketAddr, Vec<u8>)>,
    ) -> Result<()> {
        let (relay_id, _, _) = provider_key;
        let relation = self
            .peering
            .enforcement
            .privacy
            .providers
            .get(&relay_id)
            .map(|session| session.relation)
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        let _ = self.privacy_relation_remote(relation, wall)?;
        if !self.privacy_relay_provide_allowed(relation, wall) {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let plaintext = {
            let session = self
                .peering
                .enforcement
                .privacy
                .providers
                .get_mut(&relay_id)
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
            if session.expires <= wall {
                return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
            }
            session.transport.open(ciphertext)?
        };
        let inner = RelayInner::decode(&plaintext)?;
        match inner {
            RelayInner::Connect { target } => self.privacy_relay_connect_request(relay_id, target, wall, responses),
            RelayInner::ConnectAccept { requester, accept } => {
                self.privacy_relay_connect_response(relay_id, requester, accept, wall, responses)
            }
            RelayInner::Data { circuit, payload } => {
                self.privacy_relay_forward_data(relay_id, circuit, payload, wall, responses)
            }
            RelayInner::Close { circuit } => self.privacy_relay_close_provider(relay_id, circuit, wall, responses),
            _ => Err(Error::Rpc(RpcFailure::PeeringRelayDenied)),
        }
    }

    fn privacy_relay_live_policy(&self, relation: PeeringRelationId, wall: u64) -> Result<(u64, u16, u16, u64)> {
        let state = self
            .management_state()
            .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
        let policy = state
            .peering_resources(&relation.bytes())
            .map(|entry| &entry.policy)
            .filter(|policy| {
                policy.enabled
                    && policy.relay_forward
                    && (policy.valid_until == u64::MAX || wall < policy.valid_until)
                    && policy.max_circuits > 0
                    && policy.max_bytes_per_sec > 0
            })
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        Ok((
            u64::from(policy.max_bytes_per_sec),
            policy.max_circuits,
            policy.max_pending,
            u64::from(policy.max_queued_bytes),
        ))
    }

    fn privacy_relay_charge_relation(&mut self, relation: PeeringRelationId, bytes: usize, wall: u64) -> Result<()> {
        let (max_bytes, _, _, max_queued) = self.privacy_relay_live_policy(relation, wall)?;
        if bytes == 0 || bytes as u64 > max_queued {
            return Err(Error::Rpc(RpcFailure::RateLimited));
        }
        let windows = &mut self.peering.enforcement.privacy.relation_windows;
        let window = windows.entry(relation).or_insert((wall, 0));
        if wall.saturating_sub(window.0) >= 1 {
            window.0 = wall;
            window.1 = 0;
        }
        if window.1.saturating_add(bytes as u64) > max_bytes {
            return Err(Error::Rpc(RpcFailure::RateLimited));
        }
        window.1 = window.1.saturating_add(bytes as u64);
        Ok(())
    }

    fn privacy_relay_channel_capacity(&self, relation: PeeringRelationId, wall: u64) -> Result<()> {
        let (_, max_circuits, _, _) = self.privacy_relay_live_policy(relation, wall)?;
        let active = self.peering.enforcement.channels.relation_channel_count(relation, wall);
        if active >= max_circuits as usize {
            return Err(Error::Rpc(RpcFailure::RateLimited));
        }
        Ok(())
    }

    fn privacy_relay_connect_request(
        &mut self,
        requester: RelayId,
        target: RelayId,
        wall: u64,
        responses: &mut Vec<(usize, SocketAddr, Vec<u8>)>,
    ) -> Result<()> {
        self.peering.enforcement.privacy.prune(wall);
        if requester == target {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let (relation, max_pending) = {
            let source = self
                .peering
                .enforcement
                .privacy
                .providers
                .get(&requester)
                .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
            (source.relation, source.max_pending)
        };
        let (_, _, max_pending_limit, _) = self.privacy_relay_live_policy(relation, wall)?;
        let relation_pending_limit = max_pending_limit as usize;
        let enforcement = &mut self.peering.enforcement;
        let target_session = enforcement
            .privacy
            .providers
            .get(&target)
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        if target_session.relation != relation || target_session.expires <= wall {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let active_pending = enforcement
            .privacy
            .pending_connects
            .keys()
            .filter(|(requester_id, _)| *requester_id == requester)
            .count();
        let relation_pending = enforcement
            .privacy
            .pending_connects
            .values()
            .filter(|(entry, _)| *entry == relation)
            .count();
        if active_pending >= usize::from(max_pending.max(1)) || relation_pending >= relation_pending_limit {
            return Err(Error::Rpc(RpcFailure::RateLimited));
        }
        let pending_key = (requester, target);
        if enforcement.privacy.pending_connects.contains_key(&pending_key) {
            return Err(Error::Rpc(RpcFailure::Conflict));
        }
        enforcement
            .privacy
            .pending_connects
            .insert(pending_key, (relation, wall));
        let target_socket = target_session.socket;
        let target_address = target_session.address;
        let frame = {
            let target_session = enforcement
                .privacy
                .providers
                .get_mut(&target)
                .expect("checked target session");
            seal_inner(
                target,
                &mut target_session.transport,
                RelayInner::ConnectAsk { requester },
            )?
        };
        responses.push((target_socket, target_address, frame));
        Ok(())
    }

    fn privacy_relay_connect_response(
        &mut self,
        target: RelayId,
        requester: RelayId,
        accept: bool,
        wall: u64,
        responses: &mut Vec<(usize, SocketAddr, Vec<u8>)>,
    ) -> Result<()> {
        let pending_key = (requester, target);
        let relation = {
            let enforcement = &mut self.peering.enforcement;
            enforcement.privacy.prune(wall);
            enforcement
                .privacy
                .pending_connects
                .remove(&pending_key)
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?
                .0
        };
        if accept {
            self.privacy_relay_channel_capacity(relation, wall)?;
        }
        let enforcement = &mut self.peering.enforcement;
        let source = enforcement
            .privacy
            .providers
            .get(&requester)
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        if source.relation != relation || source.expires <= wall {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        if !accept {
            let frame = {
                let source = enforcement
                    .privacy
                    .providers
                    .get_mut(&requester)
                    .expect("checked source session");
                seal_inner(
                    requester,
                    &mut source.transport,
                    RelayInner::ConnectResult {
                        accepted: false,
                        circuit: None,
                    },
                )?
            };
            let source = &enforcement.privacy.providers[&requester];
            responses.push((source.socket, source.address, frame));
            return Ok(());
        }
        let target_session = enforcement
            .privacy
            .providers
            .get(&target)
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        if target_session.relation != relation || target_session.expires <= wall {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let source_key = source.key;
        let target_key = target_session.key;
        let quota = channel_quota(source, target_session);
        let expires = source.expires.min(target_session.expires);
        let source_circuit = enforcement.channels.allocate_circuit(source_key, wall)?;
        let target_circuit = enforcement.channels.allocate_circuit(target_key, wall)?;
        let source_endpoint = RelayEndpoint {
            session: source_key,
            circuit: source_circuit,
        };
        let target_endpoint = RelayEndpoint {
            session: target_key,
            circuit: target_circuit,
        };
        let channel =
            enforcement
                .channels
                .bind_channel(relation, source_endpoint, target_endpoint, expires, wall, &quota)?;
        let _ = channel;
        enforcement
            .privacy
            .channel_quotas
            .insert((requester, source_circuit), quota);
        enforcement
            .privacy
            .channel_quotas
            .insert((target, target_circuit), quota);
        enforcement
            .privacy
            .endpoints
            .insert((requester, source_circuit), (target, target_circuit));
        enforcement
            .privacy
            .endpoints
            .insert((target, target_circuit), (requester, source_circuit));
        let source_frame = {
            let source = enforcement
                .privacy
                .providers
                .get_mut(&requester)
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
            seal_inner(
                requester,
                &mut source.transport,
                RelayInner::ConnectResult {
                    accepted: true,
                    circuit: Some(source_circuit),
                },
            )?
        };
        let target_frame = {
            let target_session = enforcement
                .privacy
                .providers
                .get_mut(&target)
                .expect("checked target session");
            seal_inner(
                target,
                &mut target_session.transport,
                RelayInner::ChannelReady {
                    peer: requester,
                    circuit: target_circuit,
                },
            )?
        };
        let source = &enforcement.privacy.providers[&requester];
        responses.push((source.socket, source.address, source_frame));
        let target_session = &enforcement.privacy.providers[&target];
        responses.push((target_session.socket, target_session.address, target_frame));
        Ok(())
    }

    fn privacy_relay_forward_data(
        &mut self,
        from_relay: RelayId,
        circuit: CircuitId,
        payload: Vec<u8>,
        wall: u64,
        responses: &mut Vec<(usize, SocketAddr, Vec<u8>)>,
    ) -> Result<()> {
        let relation = self
            .peering
            .enforcement
            .privacy
            .providers
            .get(&from_relay)
            .map(|session| session.relation)
            .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
        let payload_len = payload.len();
        self.privacy_relay_charge_relation(relation, payload_len, wall)?;
        let enforcement = &mut self.peering.enforcement;
        enforcement.privacy.prune(wall);
        let (from_key, relation) = {
            let session = enforcement
                .privacy
                .providers
                .get(&from_relay)
                .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
            (session.key, session.relation)
        };
        let quota = enforcement
            .privacy
            .channel_quotas
            .get(&(from_relay, circuit))
            .copied()
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        #[cfg(test)]
        enforcement
            .privacy
            .forwarded_plaintexts
            .push((relation, payload.clone()));
        let forward = enforcement.channels.forward(
            RelayEndpoint {
                session: from_key,
                circuit,
            },
            payload_len,
            wall,
            &quota,
        )?;
        let target_relay = *enforcement
            .privacy
            .session_relays
            .get(&forward.target.session)
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        {
            let counters = enforcement.forwarded.entry(relation).or_default();
            counters.0 = counters.0.saturating_add(1);
            counters.1 = counters.1.saturating_add(payload_len as u64);
        }
        let target_session = enforcement
            .privacy
            .providers
            .get_mut(&target_relay)
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        let frame = seal_inner(
            target_relay,
            &mut target_session.transport,
            RelayInner::Data {
                circuit: forward.target.circuit,
                payload,
            },
        )?;
        let socket = target_session.socket;
        let address = target_session.address;
        let _ = forward;
        responses.push((socket, address, frame));
        Ok(())
    }

    fn privacy_relay_close_provider(
        &mut self,
        from_relay: RelayId,
        circuit: CircuitId,
        wall: u64,
        responses: &mut Vec<(usize, SocketAddr, Vec<u8>)>,
    ) -> Result<()> {
        let enforcement = &mut self.peering.enforcement;
        let (from_key, _) = {
            let session = enforcement
                .privacy
                .providers
                .get(&from_relay)
                .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
            (session.key, session.relation)
        };
        let endpoint = RelayEndpoint {
            session: from_key,
            circuit,
        };
        let Some(forward) = enforcement.channels.close_local(endpoint) else {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        };
        let target_relay = *enforcement
            .privacy
            .session_relays
            .get(&forward.target.session)
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        enforcement.privacy.endpoints.remove(&(from_relay, circuit));
        enforcement
            .privacy
            .endpoints
            .remove(&(target_relay, forward.target.circuit));
        enforcement.privacy.channel_quotas.remove(&(from_relay, circuit));
        enforcement
            .privacy
            .channel_quotas
            .remove(&(target_relay, forward.target.circuit));
        let frame = {
            let target_session = enforcement
                .privacy
                .providers
                .get_mut(&target_relay)
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
            seal_inner(
                target_relay,
                &mut target_session.transport,
                RelayInner::Close {
                    circuit: forward.target.circuit,
                },
            )?
        };
        let target_session = &enforcement.privacy.providers[&target_relay];
        responses.push((target_session.socket, target_session.address, frame));
        let _ = wall;
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::{service::bridge::Bridge, test_support::TempDir};
    use bee_core::{
        NodeId,
        identity::{Identity, Trust},
        management::{self as gov, Action, Op, OperationClaims, PERMANENT},
        membership::{Ticket, TicketClaims},
        peering::{
            authorization::{PeeringMemberSelector, PeeringRelationId, PeeringRevocation, RevocationPurpose},
            discovery::{DirectoryCandidate, DirectoryRecord},
            privacy_relay::{RendezvousId, RendezvousKey},
        },
        session::Handshake,
    };
    use std::{
        net::SocketAddr,
        time::{Duration, Instant},
    };

    const WALL: u64 = crate::peering::tests::WALL;

    fn duplicate_identity(identity: &Identity) -> Identity {
        let mut bytes = Vec::new();
        identity.write_private(&mut bytes).unwrap();
        let mut cursor = bytes.as_slice();
        Identity::read_private(&mut cursor).unwrap()
    }

    fn tcp_packet(
        source: [u8; 4],
        destination: [u8; 4],
        source_port: u16,
        destination_port: u16,
        flags: u8,
        seq: u32,
        ack: u32,
    ) -> Vec<u8> {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&40u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        packet[20..22].copy_from_slice(&source_port.to_be_bytes());
        packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
        packet[24..28].copy_from_slice(&seq.to_be_bytes());
        packet[28..32].copy_from_slice(&ack.to_be_bytes());
        packet[32] = 0x50;
        packet[33] = flags;
        packet[34..36].copy_from_slice(&65535u16.to_be_bytes());
        packet
    }

    fn ticket(issuer: &Identity, network: NetworkId, subject: &Identity) -> Ticket {
        Ticket::sign(
            TicketClaims {
                network,
                subject: subject.public(),
                revision: 1,
                not_before: WALL,
                expires: u64::MAX,
                relay: true,
                data: true,
                revoked: false,
            },
            issuer,
        )
        .unwrap()
    }

    fn apply_actions(node: &mut Node, root: &Identity, actions: Vec<Action>) {
        let state = std::sync::Arc::make_mut(&mut node.access_gate.management_view.as_mut().unwrap().state);
        for action in actions {
            let op = Op::signed(
                root,
                OperationClaims {
                    network: state.network(),
                    epoch: state.epoch(),
                    author_seq: state.next_root_sequence().unwrap(),
                    issued: WALL,
                    expires: PERMANENT,
                    capability_proof: gov::OpId::NONE,
                    parents: Vec::new(),
                },
                action,
            )
            .unwrap();
            let commit = state.prepare(op, root, WALL).unwrap();
            state.accept(commit).unwrap();
        }
    }

    fn receive(node: &mut Node) -> (SocketAddr, Vec<u8>) {
        let mut buffer = vec![0u8; 4096];
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match node.recv_udp_checked(0, &mut buffer) {
                Ok((length, remote)) => return (remote, buffer[..length].to_vec()),
                Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "privacy relay UDP receive timed out");
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(error) => panic!("privacy relay UDP receive failed: {error:?}"),
            }
        }
    }

    fn deliver(node: &mut Node, remote: SocketAddr, bytes: Vec<u8>) {
        deliver_at(node, remote, bytes, WALL);
    }

    fn deliver_at(node: &mut Node, remote: SocketAddr, bytes: Vec<u8>, wall: u64) {
        let mut bytes = bytes;
        node.datagram_at(0, remote, &mut bytes, wall, 0, true).unwrap();
    }

    fn ipv4_packet(payload: &[u8]) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut packet = vec![0u8; total];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 1, 0, 1]);
        packet[16..20].copy_from_slice(&[10, 1, 0, 2]);
        packet[20..].copy_from_slice(payload);
        packet
    }

    fn relay_round(
        from: &mut Node,
        to: &mut Node,
        provider: &mut Node,
        relay_id: RelayId,
        provider_address: SocketAddr,
        circuit: CircuitId,
        payload: &[u8],
    ) -> Vec<u8> {
        from.privacy_relay_send(relay_id, provider_address, 0, circuit, payload, WALL, 0)
            .unwrap();
        let (remote, data) = receive(provider);
        if payload.len() >= 32 {
            assert!(!data.windows(32).any(|window| window == &payload[..32]));
        }
        deliver(provider, remote, data);
        let (from_provider, forwarded) = receive(to);
        deliver(to, from_provider, forwarded);
        let mut delivered = to.privacy_relay_delivered();
        assert_eq!(delivered.len(), 1);
        delivered.remove(0).2
    }

    #[test]
    fn privacy_relay_udp_handshake_forwarding_and_revocation() {
        let dir = TempDir::new("bee-privacy-relay-wire");
        let root_a = Identity::generate().unwrap();
        let root_b = Identity::generate().unwrap();
        let x_identity = Identity::generate().unwrap();
        let y_identity = Identity::generate().unwrap();
        let b_identity = Identity::generate().unwrap();
        let a_ticket_x = ticket(&root_a, [1; 6], &x_identity);
        let a_ticket_y = ticket(&root_a, [1; 6], &y_identity);
        let b_ticket = ticket(&root_b, [2; 6], &b_identity);
        let mut x = crate::peering::tests::bind_member(dir.path(), x_identity, &a_ticket_x, root_a.public(), "x");
        let mut y = crate::peering::tests::bind_member(dir.path(), y_identity, &a_ticket_y, root_a.public(), "y");
        let mut b = crate::peering::tests::bind_member(dir.path(), b_identity, &b_ticket, root_b.public(), "b");
        let relation = PeeringRelationId::derive([1; 6], &root_a.public(), [2; 6], &root_b.public()).unwrap();
        let relation_action = |remote_network, remote_root| {
            Action::PutPeeringRelation(gov::PeeringRelation {
                remote_network,
                remote_root,
                generation: 1,
                not_before: WALL - 1,
                expires: WALL + 300,
                expected_op: gov::OpId::NONE,
                enabled: true,
            })
        };
        let borrow = |local: NodeId| {
            Action::PutPeeringRelayPolicy(gov::PeeringRelayPolicy {
                relation,
                role: gov::RelayPolicyRole::Borrow,
                version: 1,
                members: PeeringMemberSelector::Fixed(local),
                providers: PeeringMemberSelector::Fixed(b.id()),
                max_circuits: 4,
                max_pending: 2,
                max_queued_bytes: 4096,
                max_bytes_per_sec: 4096,
                valid_until: WALL + 200,
                expected_op: gov::OpId::NONE,
                enabled: true,
            })
        };
        let provider = Action::PutPeeringRelayPolicy(gov::PeeringRelayPolicy {
            relation,
            role: gov::RelayPolicyRole::Provide,
            version: 1,
            members: PeeringMemberSelector::Dynamic {
                group: None,
                include_future: true,
            },
            providers: PeeringMemberSelector::Fixed(b.id()),
            max_circuits: 4,
            max_pending: 2,
            max_queued_bytes: 4096,
            max_bytes_per_sec: 4096,
            valid_until: WALL + 200,
            expected_op: gov::OpId::NONE,
            enabled: true,
        });
        let resources = Action::PutPeeringResources(gov::PeeringResourcesPolicy {
            relation,
            version: 1,
            access_forward: true,
            relay_forward: true,
            max_sessions: 4,
            max_circuits: 4,
            max_pending: 2,
            max_queued_bytes: 4096,
            max_bytes_per_sec: 4096,
            valid_until: WALL + 200,
            expected_op: gov::OpId::NONE,
            enabled: true,
        });
        let member = |node: NodeId| {
            Action::AddMember(gov::AddMember {
                group: None,
                node,
                expires: PERMANENT,
                relay: true,
                data: true,
            })
        };
        let x_id = x.id();
        let y_id = y.id();
        let b_id = b.id();
        x.attach_management_signer(duplicate_identity(&root_a)).unwrap();
        y.attach_management_signer(duplicate_identity(&root_a)).unwrap();
        let pool: [u8; 16] = [1; 16];
        let realm: [u8; 16] = [1; 16];
        let pool_action = Action::SetIpPool(gov::SetIpPool {
            pool: pool.try_into().unwrap(),
            realm: realm.try_into().unwrap(),
            address: [10, 1, 0, 0].into(),
            prefix_len: 24,
            kind: gov::PoolKind::Member,
            lease_secs: 3600,
        });
        let reserve = |node: NodeId, claim: [u8; 32], last: u8| {
            Action::ReserveAddress(gov::ReserveAddress {
                claim: gov::AddressClaimId::new(claim).unwrap(),
                realm: realm.try_into().unwrap(),
                pool: pool.try_into().unwrap(),
                node,
                address: [10, 1, 0, last].into(),
                kind: gov::AddressClaimKind::Static,
                generation: 1,
                valid_until: PERMANENT,
            })
        };
        apply_actions(
            &mut x,
            &root_a,
            vec![
                pool_action.clone(),
                member(x_id),
                member(y_id),
                reserve(x_id, [1; 32], 1),
                reserve(y_id, [2; 32], 2),
                relation_action([2; 6], root_b.public()),
                Action::SetNodeDefault(gov::Effect::Allow),
                borrow(x_id),
                resources.clone(),
            ],
        );
        apply_actions(
            &mut y,
            &root_a,
            vec![
                pool_action,
                member(y_id),
                member(x_id),
                reserve(y_id, [2; 32], 2),
                reserve(x_id, [1; 32], 1),
                relation_action([2; 6], root_b.public()),
                Action::SetNodeDefault(gov::Effect::Allow),
                borrow(y_id),
                resources.clone(),
            ],
        );
        apply_actions(
            &mut b,
            &root_b,
            vec![
                member(b_id),
                relation_action([1; 6], root_a.public()),
                provider,
                resources,
            ],
        );

        let b_address = b.transports.udp_local(0).unwrap();
        let candidate_record = |requester: NodeId| DirectoryRecord {
            relation,
            publisher_network: [2; 6],
            requester,
            version: 1,
            fields: bee_core::management::DISCOVERY_FIELD_CANDIDATES,
            members: Vec::new(),
            services: Vec::new(),
            candidates: vec![DirectoryCandidate {
                node: b_id,
                endpoint: b_address,
            }],
            not_before: WALL - 1,
            expires: WALL + 100,
            issuer: [0; 32],
            delegation: None,
            signature: [0; 64],
        };
        x.peering.enforcement.relation_wire.index_directory(
            &candidate_record(x_id),
            Some(0),
            Some(0),
            WALL,
            &std::collections::BTreeSet::new(),
        );
        y.peering.enforcement.relation_wire.index_directory(
            &candidate_record(y_id),
            Some(0),
            Some(0),
            WALL,
            &std::collections::BTreeSet::new(),
        );

        let handshake = |node: &mut Node, provider: &mut Node, wall: u64| {
            let relay_id = node
                .privacy_relay_auto_start(relation, wall, 0)
                .unwrap()
                .expect("automatic privacy relay start");
            let (remote, registration) = receive(provider);
            let (_, first_handshake) = receive(provider);
            assert!(!registration.windows(32).any(|window| window == x_id || window == y_id));
            assert!(
                !first_handshake
                    .windows(32)
                    .any(|window| window == x_id || window == y_id || window == b_id)
            );
            let mut replay = registration.clone();
            deliver_at(provider, remote, registration, wall);
            deliver_at(provider, remote, first_handshake, wall);
            let (from_b, second) = receive(node);
            deliver_at(node, from_b, second, wall);
            let (remote, third) = receive(provider);
            deliver_at(provider, remote, third, wall);
            let mut replay_source = remote;
            replay_source.set_port(remote.port().wrapping_add(1));
            assert!(
                provider
                    .datagram_at(0, replay_source, &mut replay, wall, 0, true)
                    .is_err()
            );
            relay_id
        };
        let relay_x = handshake(&mut x, &mut b, WALL);
        let relay_y = handshake(&mut y, &mut b, WALL);
        x.peering_prepare_member_credential(relation, None, true, true, WALL)
            .unwrap();
        y.peering_prepare_member_credential(relation, None, true, true, WALL)
            .unwrap();

        let y_service = y.transports.udp_local(0).unwrap();
        let rendezvous_key = [7; 32];
        x.privacy_relay_set_rendezvous_endpoint(relation, y_service, 0, rendezvous_key, WALL)
            .unwrap();
        y.privacy_relay_set_rendezvous_endpoint(relation, y_service, 0, rendezvous_key, WALL)
            .unwrap();

        y.privacy_relay_tick(relation, WALL).unwrap();
        let (remote, request) = receive(&mut y);
        assert!(request.starts_with(b"RVRQ"));
        deliver(&mut y, remote, request);
        let (remote, response) = receive(&mut y);
        assert!(response.starts_with(b"RVRS"));
        deliver(&mut y, remote, response);

        y.privacy_relay_tick(relation, WALL + 45).unwrap();
        let (remote, request) = receive(&mut y);
        assert!(request.starts_with(b"RVRQ"));
        deliver_at(&mut y, remote, request, WALL + 45);
        let (remote, response) = receive(&mut y);
        assert!(response.starts_with(b"RVRS"));
        deliver_at(&mut y, remote, response, WALL + 45);

        assert!(x.privacy_relay_request_member(y_id, WALL).unwrap());
        let (remote, request) = receive(&mut y);
        assert!(request.starts_with(b"RVRQ"));
        deliver(&mut y, remote, request);
        let (from_y, response) = receive(&mut x);
        assert!(response.starts_with(b"RVRS"));
        deliver(&mut x, from_y, response);

        x.privacy_relay_tick(relation, WALL).unwrap();
        let (remote, request) = receive(&mut y);
        assert!(request.starts_with(b"RVRQ"));
        deliver(&mut y, remote, request);
        let (from_y, response) = receive(&mut x);
        assert!(response.starts_with(b"RVRS"));
        deliver(&mut x, from_y, response);

        let (remote, connect) = receive(&mut b);
        assert!(connect.starts_with(b"PRT1"));
        assert!(
            !connect
                .windows(32)
                .any(|window| window == x_id || window == y_id || window == b_id)
        );
        deliver(&mut b, remote, connect);
        let (from_b, ask) = receive(&mut y);
        deliver(&mut y, from_b, ask);
        let (remote, accept) = receive(&mut b);
        deliver(&mut b, remote, accept);
        let (from_b, result) = receive(&mut x);
        deliver(&mut x, from_b, result);
        let (from_b, ready) = receive(&mut y);
        deliver(&mut y, from_b, ready);

        // ConnectResult 触发自动内层成员握手。
        let (remote, first) = receive(&mut b);
        assert!(first.starts_with(b"PRT1"));
        deliver(&mut b, remote, first);
        let (from_b, first) = receive(&mut y);
        deliver(&mut y, from_b, first);
        let (remote, second) = receive(&mut b);
        deliver(&mut b, remote, second);
        let (from_b, second) = receive(&mut x);
        deliver(&mut x, from_b, second);
        let (remote, third) = receive(&mut b);
        deliver(&mut b, remote, third);
        let (from_b, third) = receive(&mut y);
        deliver(&mut y, from_b, third);
        assert!(x.privacy_relay_member_ready(y_id, WALL));
        assert!(y.privacy_relay_member_ready(x_id, WALL));
        let x_public = x.identity.public();
        let y_public = y.identity.public();
        assert!(!b.peering.enforcement.privacy.forwarded_plaintexts.is_empty());
        for (_, payload) in &b.peering.enforcement.privacy.forwarded_plaintexts {
            assert!(!payload.windows(32).any(|window| {
                window == x_id.as_slice()
                    || window == y_id.as_slice()
                    || window == x_public.as_slice()
                    || window == y_public.as_slice()
            }));
        }

        let x_circuit = x
            .privacy_relay_channel(relay_x, b_address, 0, relay_y)
            .expect("x channel");
        let y_circuit = y
            .privacy_relay_channel(relay_y, b_address, 0, relay_x)
            .expect("y channel");

        let mut member_trust = Trust::new([1; 6]);
        member_trust.add(x.identity.public(), true, true);
        member_trust.add(y.identity.public(), true, true);
        let mut initiator = Handshake::new(&x.identity, &member_trust, y_id, true, [9; 16], WALL).unwrap();
        let mut responder = Handshake::new(&y.identity, &member_trust, x_id, false, [9; 16], WALL).unwrap();
        let handshake_first = initiator.write().unwrap();
        let first = relay_round(&mut x, &mut y, &mut b, relay_x, b_address, x_circuit, &handshake_first);
        responder.read(&first, &member_trust, WALL).unwrap();
        let second = responder.write().unwrap();
        let second = relay_round(&mut y, &mut x, &mut b, relay_y, b_address, y_circuit, &second);
        initiator.read(&second, &member_trust, WALL).unwrap();
        let third = initiator.write().unwrap();
        let third = relay_round(&mut x, &mut y, &mut b, relay_x, b_address, x_circuit, &third);
        responder.read(&third, &member_trust, WALL).unwrap();
        let sender_session = initiator.finish(0).unwrap();
        let mut receiver_session = responder.finish(0).unwrap();
        let payload: Vec<u8> = (0..256).map(|value| (value as u8).wrapping_mul(37)).collect();
        let inner_ciphertext = sender_session.encrypt(&ipv4_packet(&payload), 1, 64, 0).unwrap();
        let received = relay_round(&mut x, &mut y, &mut b, relay_x, b_address, x_circuit, &inner_ciphertext);
        assert_eq!(receiver_session.decrypt(&received).unwrap(), ipv4_packet(&payload));
        assert!(b.privacy_relay_delivered().is_empty());
        let relay_x_record = b
            .peering
            .enforcement
            .privacy
            .providers
            .get(&relay_x)
            .expect("provider session");
        assert!(!relay_x_record.transport.binding().is_empty());
        assert!(b.peering.enforcement.privacy.providers.contains_key(&relay_y));
        assert!(
            !b.peering
                .enforcement
                .privacy
                .providers
                .contains_key(&RelayId::from_bytes(x_id[..16].try_into().unwrap()).unwrap_or(relay_x))
        );
        let key = RendezvousKey::generate().unwrap();
        let index = RendezvousId::random().unwrap();
        let location = b"y-relay-location".to_vec();
        let sealed = key.seal(relation, index, WALL + 50, &location).unwrap();
        y.privacy_relay_rendezvous_insert(relation, sealed.clone(), WALL)
            .unwrap();
        let stored = y
            .privacy_relay_rendezvous_lookup(relation, index, WALL + 1)
            .expect("stored rendezvous");
        assert_eq!(stored, sealed);
        assert!(
            !stored
                .ciphertext
                .windows(location.len())
                .any(|window| window == location)
        );
        assert_eq!(key.open(relation, &stored, WALL + 1).unwrap(), location);
        assert!(x.privacy_relay_rendezvous_lookup(relation, index, WALL + 1).is_none());
        assert!(y.privacy_relay_rendezvous_remove(relation, index));
        assert!(y.privacy_relay_rendezvous_lookup(relation, index, WALL + 1).is_none());
        let _ = third;

        let status = x.peering_relation_status(WALL, 0);
        let relation_status = status
            .iter()
            .find(|entry| {
                entry.relation
                    == relation
                        .bytes()
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>()
            })
            .expect("relation status");
        let provider_status = serde_json::to_string(&b.peering_relation_status(WALL, 0)).unwrap();
        assert!(!provider_status.contains(&crate::management_rpc::hex(&x_id)));
        assert!(!provider_status.contains(&crate::management_rpc::hex(&y_id)));
        assert!(relation_status.member_sessions >= 1);
        assert!(relation_status.privacy_member_sessions >= 1);
        assert!(relation_status.local_member_credential);
        assert!(!relation_status.missing.iter().any(|reason| {
            matches!(
                reason.as_str(),
                "member_session" | "privacy_relay_credential" | "relay_registration"
            )
        }));

        let (x_device, x_tun) = bee_platform::tun::Tun::test_pair().unwrap();
        let (y_device, y_tun) = bee_platform::tun::Tun::test_pair().unwrap();
        x_tun.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        y_tun.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut x_bridge = Bridge::host(
            x_device,
            bee_platform::routes::Routes::new(std::process::id(), 1, "test").unwrap(),
        );
        let mut y_bridge = Bridge::host(
            y_device,
            bee_platform::routes::Routes::new(std::process::id(), 2, "test").unwrap(),
        );
        let syn = tcp_packet([10, 1, 0, 1], [10, 1, 0, 2], 30000, 8443, 0x02, 10, 0);
        assert!(x.peering_relation_route(syn_destination(&syn), WALL).is_none());
        assert_eq!(x.privacy_relay_member_route(syn_destination(&syn), WALL), Some(y_id));
        x_bridge.test_privacy_relay_send(&mut x, &syn, (WALL, 0)).unwrap();
        let (remote, frame) = receive(&mut b);
        assert!(frame.starts_with(b"PRT1"));
        assert!(!frame.windows(16).any(|window| window == &syn[..16]));
        deliver(&mut b, remote, frame);
        let (from_b, frame) = receive(&mut y);
        deliver(&mut y, from_b, frame);
        y_bridge.test_privacy_relay_receive(&mut y, (WALL, 0)).unwrap();
        let mut packet_buf = [0u8; 1500];
        let length = y_tun.recv(&mut packet_buf).unwrap();
        assert_eq!(&packet_buf[..length], syn.as_slice());
        let b_status = b.peering_relation_status(WALL, 0);
        let b_relation = b_status
            .iter()
            .find(|entry| {
                entry.relation
                    == relation
                        .bytes()
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>()
            })
            .expect("provider relation status");
        assert!(b_relation.forwarded_frames >= 1);
        assert!(b_relation.forwarded_bytes >= syn.len() as u64);
        let syn_ack = tcp_packet([10, 1, 0, 2], [10, 1, 0, 1], 8443, 30000, 0x12, 50, 11);
        y_bridge.test_privacy_relay_send(&mut y, &syn_ack, (WALL, 0)).unwrap();
        let (remote, frame) = receive(&mut b);
        deliver(&mut b, remote, frame);
        let (from_b, frame) = receive(&mut x);
        deliver(&mut x, from_b, frame);
        x_bridge.test_privacy_relay_receive(&mut x, (WALL, 0)).unwrap();
        let length = x_tun.recv(&mut packet_buf).unwrap();
        assert_eq!(&packet_buf[..length], syn_ack.as_slice());

        let access_revocation = PeeringRevocation::unsigned(relation, [1; 6], RevocationPurpose::Access, 2, 1)
            .unwrap()
            .sign(&root_a)
            .unwrap();
        assert!(
            b.install_peering_revocation(&access_revocation.encode(), root_a.public(), [1; 6], relation)
                .unwrap()
        );
        assert!(!b.peering.enforcement.privacy.providers.is_empty());
        assert!(!b.peering.enforcement.privacy.endpoints.is_empty());

        let local_access_revocation = PeeringRevocation::unsigned(relation, [1; 6], RevocationPurpose::Access, 2, 1)
            .unwrap()
            .sign(&root_a)
            .unwrap();
        x.install_peering_revocation(&local_access_revocation.encode(), root_a.public(), [1; 6], relation)
            .unwrap();
        y.install_peering_revocation(&local_access_revocation.encode(), root_a.public(), [1; 6], relation)
            .unwrap();
        // 撤销访问用途只停止跨网业务，独立的同网隐私中继路径继续可用。
        let after_revoke = tcp_packet([10, 1, 0, 1], [10, 1, 0, 2], 30001, 8443, 0x02, 10, 0);
        x_bridge
            .test_privacy_relay_send(&mut x, &after_revoke, (WALL, 0))
            .unwrap();
        let (remote, frame) = receive(&mut b);
        assert!(frame.starts_with(b"PRT1"));
        deliver(&mut b, remote, frame);
        let (from_b, frame) = receive(&mut y);
        deliver(&mut y, from_b, frame);
        y_bridge.test_privacy_relay_receive(&mut y, (WALL, 0)).unwrap();
        let length = y_tun.recv(&mut packet_buf).unwrap();
        assert_eq!(&packet_buf[..length], after_revoke.as_slice());

        let rotated_relay = handshake(&mut x, &mut b, WALL + 95);
        assert_ne!(rotated_relay, relay_x);
        assert!(x.peering.enforcement.privacy.holder_expiry(relation, WALL + 95) > Some(WALL + 125));
        assert!(x.privacy_relay_auto_start(relation, WALL + 95, 0).unwrap().is_none());
        assert!(matches!(
            x.privacy_relay_issue_and_start(relation, b_id, 0, b_address, WALL + 95, 0),
            Err(Error::Rpc(RpcFailure::RateLimited))
        ));

        x.privacy_relay_close(relay_x, b_address, 0, x_circuit, WALL, 0)
            .unwrap();
        let (remote, close) = receive(&mut b);
        deliver(&mut b, remote, close);
        let (from_b, close_peer) = receive(&mut y);
        deliver(&mut y, from_b, close_peer);
        assert!(y.privacy_relay_channel(relay_y, b_address, 0, relay_x).is_none());
        assert!(
            x.privacy_relay_send(relay_x, b_address, 0, x_circuit, &payload, WALL, 0)
                .is_err()
        );

        let revocation = PeeringRevocation::unsigned(relation, [1; 6], RevocationPurpose::Relay, 1, 1)
            .unwrap()
            .sign(&root_a)
            .unwrap();
        assert!(
            b.install_peering_revocation(&revocation.encode(), root_a.public(), [1; 6], relation)
                .unwrap()
        );
        assert!(b.peering.enforcement.privacy.providers.is_empty());
        assert!(b.privacy_relay_delivered().is_empty());
        x.install_peering_revocation(&revocation.encode(), root_a.public(), [1; 6], relation)
            .unwrap();
        y.install_peering_revocation(&revocation.encode(), root_a.public(), [1; 6], relation)
            .unwrap();
        let blocked = tcp_packet([10, 1, 0, 1], [10, 1, 0, 2], 30002, 8443, 0x02, 10, 0);
        assert!(x_bridge.test_privacy_relay_send(&mut x, &blocked, (WALL, 0)).is_err());
        // 关系级字节额度不随 RelayID/通道轮换重置，新时间窗才重新计数。
        b.privacy_relay_charge_relation(relation, 4096, WALL + 150).unwrap();
        assert!(matches!(
            b.privacy_relay_charge_relation(relation, 1, WALL + 150),
            Err(Error::Rpc(RpcFailure::RateLimited))
        ));
        b.privacy_relay_charge_relation(relation, 4096, WALL + 151).unwrap();
    }

    fn syn_destination(packet: &[u8]) -> std::net::IpAddr {
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]))
    }
}
