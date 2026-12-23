//! 隐私中继的节点间 UDP 承载：临时身份注册、独立 Noise 握手、局部通道映射和数据转发。
//!
//! 提供者只保存随机 `RelayID`、`CircuitID`、临时凭据和加密传输状态；真实成员身份、
//! 虚拟地址和内层业务帧不进入提供者的中继映射。通道表在撤销关系或会话过期后立即删除。

use bee_core::{
    NodeId, Result,
    peering::{
        authorization::PeeringRelationId,
        privacy_relay::{
            CircuitId, PrivacyRelayHandshake, PrivacyRelayTransport, PrivacyRelayTransportFrame, RelayId, RelayInner,
            RelayQuota, RelaySessionKey, RendezvousId, RendezvousKey, RendezvousStore, SealedRendezvous,
        },
    },
};
use std::{
    collections::{BTreeMap, VecDeque},
    net::SocketAddr,
};

pub(super) const REGISTRATION_MAGIC: &[u8; 4] = b"PRG1";
pub(super) const HANDSHAKE_MAGIC: &[u8; 4] = b"PRH1";
pub(super) const TRANSPORT_MAGIC: &[u8; 4] = b"PRT1";
pub(super) const RENDEZVOUS_REQUEST_MAGIC: &[u8; 4] = b"RVRQ";
pub(super) const RENDEZVOUS_RESPONSE_MAGIC: &[u8; 4] = b"RVRS";
pub(super) const RELAY_QUOTA_QUEUED: usize = 64 * 1024;
/// 轮换重叠期最多保留新旧两个临时身份；过期条目在计数时忽略。
pub(super) const MAX_HOLDERS_PER_RELATION: usize = 2;
/// 未消费的原始隐私密文投递队列上限；正常成员流量走内层成员会话和 TUN 队列。
pub(super) const PRIVACY_DELIVERED_LIMIT: usize = 1024;

#[derive(Default)]
pub(crate) struct PrivacyWireState {
    pub(super) providers: BTreeMap<RelayId, ProviderSession>,
    pub(super) provider_pending: BTreeMap<(RelayId, SocketAddr), ProviderPending>,
    pub(super) registration_sources: BTreeMap<RelayId, (usize, SocketAddr)>,
    pub(super) registration_nonces: BTreeMap<RelayId, [u8; 32]>,
    pub(super) registrations: BTreeMap<RelayId, (PeeringRelationId, u64)>,
    pub(super) holders: BTreeMap<(RelayId, SocketAddr, usize), HolderSession>,
    pub(super) holder_pending: BTreeMap<(RelayId, SocketAddr, usize), HolderPending>,
    pub(super) pending_connects: BTreeMap<(RelayId, RelayId), (PeeringRelationId, u64)>,
    pub(super) endpoints: BTreeMap<(RelayId, CircuitId), (RelayId, CircuitId)>,
    pub(super) channel_quotas: BTreeMap<(RelayId, CircuitId), RelayQuota>,
    pub(super) session_relays: BTreeMap<RelaySessionKey, RelayId>,
    pub(super) rendezvous: RendezvousStore,
    pub(super) rendezvous_pending: BTreeMap<(PeeringRelationId, RendezvousId), (usize, SocketAddr, u64)>,
    pub(super) rendezvous_results: BTreeMap<(PeeringRelationId, RendezvousId), Option<SealedRendezvous>>,
    pub(crate) rendezvous_controls: BTreeMap<PeeringRelationId, RendezvousControl>,
    pub(super) rendezvous_fetches: BTreeMap<(PeeringRelationId, NodeId), u64>,
    pub(super) connect_members: BTreeMap<(RelayId, RelayId), (PeeringRelationId, NodeId)>,
    pub(super) relation_windows: BTreeMap<PeeringRelationId, (u64, u64)>,
    pub(super) delivered: VecDeque<(RelayId, CircuitId, Vec<u8>)>,
    #[cfg(test)]
    pub(crate) forwarded_plaintexts: Vec<(PeeringRelationId, Vec<u8>)>,
}

pub(crate) struct RendezvousControl {
    pub(crate) service_address: SocketAddr,
    pub(crate) socket: usize,
    pub(crate) key: RendezvousKey,
    pub(crate) last_published: Option<(RelayId, u64)>,
}

pub(super) struct ProviderPending {
    pub(super) handshake: PrivacyRelayHandshake,
    pub(super) relation: PeeringRelationId,
    pub(super) phase: u8,
    pub(super) started: u64,
}

pub(super) struct ProviderSession {
    pub(super) transport: PrivacyRelayTransport,
    pub(super) key: RelaySessionKey,
    pub(super) relation: PeeringRelationId,
    pub(super) socket: usize,
    pub(super) address: SocketAddr,
    pub(super) expires: u64,
    pub(super) max_circuits: u16,
    pub(super) max_pending: u16,
    pub(super) max_bytes_per_sec: u32,
    pub(super) max_queued_bytes: u32,
}

pub(super) struct HolderPending {
    pub(super) handshake: PrivacyRelayHandshake,
    pub(super) relation: PeeringRelationId,
    pub(super) provider: NodeId,
    pub(super) expires: u64,
    pub(super) started: u64,
}

pub(super) struct HolderSession {
    pub(super) transport: PrivacyRelayTransport,
    pub(super) relay_id: RelayId,
    pub(super) relation: PeeringRelationId,
    pub(super) provider: NodeId,
    pub(super) provider_address: SocketAddr,
    pub(super) socket: usize,
    pub(super) expires: u64,
    pub(super) channels: BTreeMap<CircuitId, RelayId>,
    pub(super) pending_target: Option<RelayId>,
}

impl PrivacyWireState {
    pub(crate) fn has_delivered(&self) -> bool {
        !self.delivered.is_empty()
    }

    pub(crate) fn has_active_holder(&self, relation: PeeringRelationId, wall: u64) -> bool {
        self.holder_expiry(relation, wall).is_some()
    }

    #[cfg(test)]
    pub(crate) fn established_holder(&self, relation: PeeringRelationId, wall: u64) -> bool {
        self.holders
            .values()
            .any(|session| session.relation == relation && session.expires > wall)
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

    pub(super) fn holder_for_relation(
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

    pub(super) fn clear_relation(&mut self, relation: PeeringRelationId, retire_controls: bool) {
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

    pub(super) fn note_registration(&mut self, relay_id: RelayId, socket: usize, address: SocketAddr, now: u64) {
        self.registration_sources.insert(relay_id, (socket, address));
        self.provider_pending.retain(|(id, source), _| {
            *id != relay_id || (*source == address && self.registration_sources.contains_key(id))
        });
        // 每个提供者会话的凭据期限是绝对墙钟秒；会话查找时再清理。
        self.providers.retain(|_, session| session.expires > now);
        self.holders.retain(|_, session| session.expires > now);
    }

    pub(super) fn prune(&mut self, now: u64) {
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

pub(super) fn relay_session_key(binding: &[u8; 32]) -> RelaySessionKey {
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&binding[..16]);
    if bytes == [0; 16] {
        bytes[15] = 1;
    }
    RelaySessionKey::new(bytes, 1).expect("non-zero session key and generation")
}

pub(super) fn channel_quota(left: &ProviderSession, right: &ProviderSession) -> RelayQuota {
    RelayQuota {
        max_channels: usize::from(left.max_circuits.min(right.max_circuits)).max(1),
        max_pending: usize::from(left.max_pending.min(right.max_pending)),
        max_queued_bytes: usize::try_from(left.max_queued_bytes.min(right.max_queued_bytes))
            .unwrap_or(RELAY_QUOTA_QUEUED),
        max_bytes_per_window: u64::from(left.max_bytes_per_sec.min(right.max_bytes_per_sec)).max(1),
        window_ms: 1_000,
    }
}

pub(super) fn seal_inner(
    relay_id: RelayId,
    transport: &mut PrivacyRelayTransport,
    inner: RelayInner,
) -> Result<Vec<u8>> {
    let plaintext = inner.encode()?;
    let ciphertext = transport.seal(&plaintext)?;
    PrivacyRelayTransportFrame { relay_id, ciphertext }.encode()
}
