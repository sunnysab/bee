//! 关系回程运输地址：只复用经成员身份往返验证的短期地址。
//!
//! 目录查询的来源地址只产生待验证观察；只有在本机同一 UDP socket 上完成关系成员
//! `RLH1` 握手（核对成员凭据与 Noise 公钥）后，才把该 tuple 记为短期回程候选。
//! 候选绑定关系代次、发现策略版本、远端成员身份、成员凭据撤销水位和本机 socket
//! 代次，只保存在内存中，并且只能用于该成员，不用于其他成员或持久入口。

use bee_core::{NetworkId, NodeId, peering::authorization::PeeringRelationId};
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
};

const RETURN_PATH_TTL_SECS: u64 = 60;
const RETURN_PATH_TTL_MS: u64 = 60_000;
const RETURN_PATH_RETRY_MS: u64 = 5_000;
const RETURN_PATH_SMALL_GRACE_MS: u64 = 250;
const RETURN_PATH_LARGE_GRACE_MS: u64 = 1_000;
const RETURN_PATH_MAX_ATTEMPTS: u8 = 4;
const RETURN_PATH_LIMIT: usize = 64;
const RETURN_PATH_PER_RELATION: usize = 16;
const RETURN_PATH_PER_PEER: usize = 8;
const RETURN_PATH_TICK_BATCH: usize = 8;

#[derive(Clone, Debug)]
pub(crate) struct ReturnObservation {
    pub(crate) relation: PeeringRelationId,
    pub(crate) peer: NodeId,
    pub(crate) socket: usize,
    pub(crate) generation: u64,
    pub(crate) address: SocketAddr,
    pub(crate) relation_generation: u64,
    pub(crate) policy_version: u64,
    pub(crate) peer_group: Option<u32>,
    pub(crate) expires_wall: u64,
    pub(crate) expires_now: u64,
    pub(crate) next_attempt: u64,
    pub(crate) attempts: u8,
}

#[derive(Clone, Debug)]
pub(crate) struct ReturnAuthorization {
    pub(crate) peer: NodeId,
    pub(crate) peer_group: Option<u32>,
    pub(crate) generation: u64,
    pub(crate) relation_generation: u64,
    pub(crate) policy_version: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct ReturnEndpoint {
    pub(crate) relation: PeeringRelationId,
    pub(crate) peer: NodeId,
    pub(crate) socket: usize,
    pub(crate) generation: u64,
    pub(crate) address: SocketAddr,
    pub(crate) relation_generation: u64,
    pub(crate) policy_version: u64,
    pub(crate) peer_network: NetworkId,
    pub(crate) peer_generation: u64,
    pub(crate) peer_policy_version: u64,
    pub(crate) peer_group: Option<u32>,
    pub(crate) peer_expires: u64,
    pub(crate) expires_wall: u64,
}

fn return_path_grace_ms(local: NodeId, peer: NodeId) -> u64 {
    if local > peer {
        RETURN_PATH_LARGE_GRACE_MS
    } else {
        RETURN_PATH_SMALL_GRACE_MS
    }
}

#[derive(Default)]
pub(crate) struct ReturnPathState {
    observations: BTreeMap<(PeeringRelationId, NodeId, usize, SocketAddr), ReturnObservation>,
    verified: BTreeMap<(PeeringRelationId, NodeId), Vec<ReturnEndpoint>>,
}

impl ReturnPathState {
    /// 记录一个由有效目录查询源地址产生的待验证观察。过期或上下文变化的旧观察立即替换；
    /// 上下文未变化时保留原观察，不续期。新观察容量满时先清理过期项。
    pub(crate) fn observe(&mut self, observation: ReturnObservation, wall: u64, now: u64) -> bool {
        let key = (
            observation.relation,
            observation.peer,
            observation.socket,
            observation.address,
        );
        if let Some(existing) = self.observations.get(&key) {
            let same_context = existing.generation == observation.generation
                && existing.relation_generation == observation.relation_generation
                && existing.policy_version == observation.policy_version
                && existing.peer_group == observation.peer_group;
            let still_valid = existing.expires_wall > wall
                && existing.expires_now > now
                && existing.attempts < RETURN_PATH_MAX_ATTEMPTS;
            if same_context && still_valid {
                return false;
            }
            self.observations.insert(key, observation);
            return true;
        }
        if self.observations.len() >= RETURN_PATH_LIMIT
            || self
                .observations
                .keys()
                .filter(|existing| existing.0 == observation.relation)
                .count()
                >= RETURN_PATH_PER_RELATION
        {
            self.prune(wall, now);
        }
        if self.observations.len() >= RETURN_PATH_LIMIT
            || self
                .observations
                .keys()
                .filter(|existing| existing.0 == observation.relation)
                .count()
                >= RETURN_PATH_PER_RELATION
        {
            return false;
        }
        self.observations.insert(key, observation);
        true
    }

    /// 取出到期的待验证观察，调用方必须先完成过期清理并在同一 socket 上发起成员身份握手。
    pub(crate) fn due(&mut self, now: u64, limit: usize) -> Vec<ReturnObservation> {
        self.observations
            .values()
            .filter(|observation| observation.next_attempt <= now)
            .take(limit)
            .cloned()
            .collect()
    }

    pub(crate) fn defer(&mut self, key: &(PeeringRelationId, NodeId, usize, SocketAddr), now: u64, delay: u64) {
        if let Some(observation) = self.observations.get_mut(key) {
            observation.next_attempt = now.saturating_add(delay);
        }
    }

    pub(crate) fn record_attempt(
        &mut self,
        key: &(PeeringRelationId, NodeId, usize, SocketAddr),
        now: u64,
        delay: u64,
    ) {
        let Some(observation) = self.observations.get_mut(key) else {
            return;
        };
        observation.attempts = observation.attempts.saturating_add(1);
        observation.next_attempt = now.saturating_add(delay);
        if observation.attempts >= RETURN_PATH_MAX_ATTEMPTS {
            self.observations.remove(key);
        }
    }

    pub(crate) fn remove_observation(&mut self, key: &(PeeringRelationId, NodeId, usize, SocketAddr)) {
        self.observations.remove(key);
    }

    pub(crate) fn authorization_for(
        &self,
        relation: PeeringRelationId,
        peer: NodeId,
        socket: usize,
        address: SocketAddr,
        wall: u64,
    ) -> Option<ReturnAuthorization> {
        self.observations
            .get(&(relation, peer, socket, address))
            .filter(|observation| observation.expires_wall > wall)
            .map(|observation| ReturnAuthorization {
                peer: observation.peer,
                peer_group: observation.peer_group,
                generation: observation.generation,
                relation_generation: observation.relation_generation,
                policy_version: observation.policy_version,
            })
    }

    pub(crate) fn verified_authorization_for(
        &self,
        relation: PeeringRelationId,
        peer: NodeId,
        socket: usize,
        address: SocketAddr,
        wall: u64,
    ) -> Option<ReturnAuthorization> {
        self.verified
            .get(&(relation, peer))
            .and_then(|entries| {
                entries
                    .iter()
                    .find(|entry| entry.expires_wall > wall && entry.socket == socket && entry.address == address)
            })
            .map(|entry| ReturnAuthorization {
                peer,
                peer_group: entry.peer_group,
                generation: entry.generation,
                relation_generation: entry.relation_generation,
                policy_version: entry.policy_version,
            })
    }

    pub(crate) fn is_verified(
        &self,
        observation: &ReturnObservation,
        relation_generation: u64,
        policy_version: u64,
        wall: u64,
    ) -> bool {
        self.verified
            .get(&(observation.relation, observation.peer))
            .is_some_and(|entries| {
                entries.iter().any(|entry| {
                    entry.relation_generation == relation_generation
                        && entry.policy_version == policy_version
                        && entry.peer_group == observation.peer_group
                        && entry.socket == observation.socket
                        && entry.address == observation.address
                        && entry.expires_wall > wall
                })
            })
    }

    pub(crate) fn record_verified(&mut self, endpoint: ReturnEndpoint, wall: u64) {
        let key = (endpoint.relation, endpoint.peer, endpoint.socket, endpoint.address);
        self.observations.remove(&key);
        let entries = self.verified.entry((endpoint.relation, endpoint.peer)).or_default();
        entries.retain(|entry| {
            entry.expires_wall > wall && !(entry.socket == endpoint.socket && entry.address == endpoint.address)
        });
        entries.insert(0, endpoint);
        entries.truncate(RETURN_PATH_PER_PEER);
    }

    pub(crate) fn verified(&self, relation: PeeringRelationId, peer: NodeId, wall: u64) -> Vec<ReturnEndpoint> {
        self.verified
            .get(&(relation, peer))
            .map(|entries| {
                entries
                    .iter()
                    .filter(|entry| entry.expires_wall > wall)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(crate) fn protected_addresses(&self) -> Vec<IpAddr> {
        self.verified
            .values()
            .flatten()
            .map(|entry| entry.address.ip())
            .collect()
    }

    pub(crate) fn clear_relation(&mut self, relation: PeeringRelationId) {
        self.observations.retain(|(entry, _, _, _), _| *entry != relation);
        self.verified.retain(|(entry, _), _| *entry != relation);
    }

    pub(crate) fn prune(&mut self, wall: u64, now: u64) {
        self.observations.retain(|_, observation| {
            observation.expires_wall > wall
                && observation.expires_now > now
                && observation.attempts < RETURN_PATH_MAX_ATTEMPTS
        });
        self.verified.retain(|_, entries| {
            entries.retain(|entry| entry.expires_wall > wall);
            !entries.is_empty()
        });
    }
}

#[cfg(any(target_os = "linux", windows))]
use crate::Node;
#[cfg(any(target_os = "linux", windows))]
use bee_core::{
    Error, RpcFailure,
    peering::{
        authorization::{PeeringMemberInfo, RevocationPurpose},
        relation_link::PeeringMemberCredential,
    },
};

#[cfg(any(target_os = "linux", windows))]
impl Node {
    /// 有效目录查询来自候选授权字段时记录回程观察，并立即尝试成员身份往返确认。
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn peering_observe_return_candidate(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        peer_group: Option<u32>,
        socket: usize,
        address: SocketAddr,
        wall: u64,
        now: u64,
        query_expires: u64,
    ) {
        if peer == self.id()
            || peer == [0; 32]
            || address.port() == 0
            || bee_core::routing::reserved_destination(address.ip())
        {
            return;
        }
        let Some(generation) = self.transports.sockets.get(socket).map(|io| io.generation()) else {
            return;
        };
        if !self.transports.udp_available(socket) {
            return;
        }
        let Ok(local) = self.transports.udp_local(socket) else {
            return;
        };
        if local.is_ipv6() != address.is_ipv6() {
            return;
        }
        let Some(state) = self.management_state() else {
            return;
        };
        let Some(relation_entry) = state
            .peering_relation(&relation.bytes())
            .filter(|entry| entry.relation.active_at(wall))
        else {
            return;
        };
        let Some(policy_entry) = state.peering_discovery(&relation.bytes()).filter(|entry| {
            entry.policy.enabled
                && (entry.policy.valid_until == u64::MAX || wall < entry.policy.valid_until)
                && entry.policy.fields & bee_core::management::DISCOVERY_FIELD_CANDIDATES != 0
        }) else {
            return;
        };
        if !policy_entry.policy.audience.matches(&PeeringMemberInfo {
            node: peer,
            group: peer_group,
            active: true,
        }) {
            return;
        }
        let observation = ReturnObservation {
            relation,
            peer,
            socket,
            generation,
            address,
            relation_generation: relation_entry.relation.generation,
            policy_version: policy_entry.policy.version,
            peer_group,
            expires_wall: wall
                .saturating_add(RETURN_PATH_TTL_SECS)
                .min(relation_entry.relation.expires)
                .min(policy_entry.policy.valid_until)
                .min(query_expires),
            expires_now: now.saturating_add(RETURN_PATH_TTL_MS),
            next_attempt: now.saturating_add(return_path_grace_ms(self.id(), peer)),
            attempts: 0,
        };
        if observation.expires_wall <= wall {
            return;
        }
        // 只登记观察；握手尝试与凭据/会话处理统一留给下一轮 material tick。
        self.peering
            .enforcement
            .directory_return
            .observe(observation, wall, now);
    }

    /// 对已有经授权确认的同一 tuple 回程地址，在当前成员握手续期成功后随新对端凭据刷新期限；
    /// 不新增地址，也不复活已过期或其他 tuple 的候选。
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn peering_refresh_return_endpoint(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        socket: usize,
        address: SocketAddr,
        wall: u64,
        socket_generation: u64,
        peer_credential: &PeeringMemberCredential,
        relation_expires: u64,
    ) {
        let Some(authorization) = self
            .peering
            .enforcement
            .directory_return
            .verified_authorization_for(relation, peer, socket, address, wall)
        else {
            return;
        };
        self.peering_record_return_endpoint(
            relation,
            peer,
            socket,
            address,
            wall,
            socket_generation,
            &authorization,
            peer_credential,
            relation_expires,
        );
    }

    /// 在已完成身份验证的关系握手中记录该成员在本机 socket 上的短期回程地址。
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn peering_record_return_endpoint(
        &mut self,
        relation: PeeringRelationId,
        peer: NodeId,
        socket: usize,
        address: SocketAddr,
        wall: u64,
        socket_generation: u64,
        authorization: &ReturnAuthorization,
        peer_credential: &PeeringMemberCredential,
        relation_expires: u64,
    ) {
        if peer == self.id()
            || peer == [0; 32]
            || address.port() == 0
            || bee_core::routing::reserved_destination(address.ip())
        {
            return;
        }
        let Some(generation) = self.transports.sockets.get(socket).map(|io| io.generation()) else {
            return;
        };
        if generation != socket_generation
            || authorization.generation != generation
            || authorization.peer != peer
            || authorization.peer_group != peer_credential.group
            || !self.transports.udp_available(socket)
        {
            return;
        }
        let Ok(local) = self.transports.udp_local(socket) else {
            return;
        };
        if local.is_ipv6() != address.is_ipv6() {
            return;
        }
        if !self.return_path_member_allowed(relation, peer, authorization.peer_group, wall) {
            return;
        }
        let Some((relation_generation, policy_version, policy_valid_until, remote_network)) =
            self.return_path_context(relation, wall)
        else {
            return;
        };
        if authorization.relation_generation != relation_generation
            || authorization.policy_version != policy_version
            || peer_credential.issuing_network != remote_network
            || peer_credential.expires <= wall
            || !peer_credential.data
            || !self.return_path_floors_permit(
                relation,
                remote_network,
                peer_credential.generation,
                peer_credential.policy_version,
            )
        {
            return;
        }
        let expires_wall = wall
            .saturating_add(RETURN_PATH_TTL_SECS)
            .min(relation_expires)
            .min(policy_valid_until)
            .min(peer_credential.expires);
        if expires_wall <= wall {
            return;
        }
        self.peering.enforcement.directory_return.record_verified(
            ReturnEndpoint {
                relation,
                peer,
                socket,
                generation,
                address,
                relation_generation,
                policy_version,
                peer_network: remote_network,
                peer_generation: peer_credential.generation,
                peer_policy_version: peer_credential.policy_version,
                peer_group: authorization.peer_group,
                peer_expires: peer_credential.expires,
                expires_wall,
            },
            wall,
        );
    }

    /// 直接会话端点作为临时回退时，必须仍满足当前发现候选字段、受众、关系/策略期限、
    /// 对端成员凭据网络与撤销水位；只读检查，不写入新的发现入口或回程记录。
    pub(crate) fn peering_session_endpoint_discovery_allowed(
        &self,
        relation: PeeringRelationId,
        peer: NodeId,
        peer_credential: &PeeringMemberCredential,
        wall: u64,
    ) -> bool {
        let Some((_, _, _, remote_network)) = self.return_path_context(relation, wall) else {
            return false;
        };
        peer_credential.issuing_network == remote_network
            && peer_credential.expires > wall
            && peer_credential.data
            && self.return_path_member_allowed(relation, peer, peer_credential.group, wall)
            && self.return_path_floors_permit(
                relation,
                peer_credential.issuing_network,
                peer_credential.generation,
                peer_credential.policy_version,
            )
    }

    /// 当前仍获授权、绑定代次和策略版本均匹配的回程候选；只返回目标成员的地址。
    pub(crate) fn peering_return_endpoints(
        &self,
        relation: PeeringRelationId,
        peer: NodeId,
        wall: u64,
    ) -> Vec<(usize, SocketAddr)> {
        let Some((relation_generation, policy_version, _, remote_network)) = self.return_path_context(relation, wall)
        else {
            return Vec::new();
        };
        self.peering
            .enforcement
            .directory_return
            .verified(relation, peer, wall)
            .into_iter()
            .filter(|entry| {
                entry.relation_generation == relation_generation
                    && entry.policy_version == policy_version
                    && entry.peer_network == remote_network
                    && entry.peer_expires > wall
                    && self.return_path_member_allowed(relation, peer, entry.peer_group, wall)
                    && self.return_path_floors_permit(
                        relation,
                        entry.peer_network,
                        entry.peer_generation,
                        entry.peer_policy_version,
                    )
                    && self
                        .transports
                        .sockets
                        .get(entry.socket)
                        .is_some_and(|io| io.generation() == entry.generation)
                    && self.transports.udp_available(entry.socket)
                    && self
                        .transports
                        .udp_local(entry.socket)
                        .is_ok_and(|local| local.is_ipv6() == entry.address.is_ipv6())
                    && !bee_core::routing::reserved_destination(entry.address.ip())
            })
            .map(|entry| (entry.socket, entry.address))
            .collect()
    }

    /// 周期清理并按有界退避重试观察：每次只尝试当前授权仍允许且未过期的回程地址。
    pub(crate) fn peering_directory_return_tick(&mut self, wall: u64, now: u64) {
        self.peering.enforcement.directory_return.prune(wall, now);
        self.peering_directory_return_attempts(wall, now);
    }

    fn peering_directory_return_attempts(&mut self, wall: u64, now: u64) {
        let due = self
            .peering
            .enforcement
            .directory_return
            .due(now, RETURN_PATH_TICK_BATCH);
        for observation in due {
            let key = (
                observation.relation,
                observation.peer,
                observation.socket,
                observation.address,
            );
            // 双侧都先让出短暂窗口给正常业务发起；较小 NodeID 延后 250ms，较大 NodeID 延后 1s。
            // 冲突后重试保持同样错开，避免双方反复同时发起 RLH1。
            let retry_delay = RETURN_PATH_RETRY_MS + return_path_grace_ms(self.id(), observation.peer);
            let Some((relation_generation, policy_version, _, _)) =
                self.return_path_context(observation.relation, wall)
            else {
                self.peering.enforcement.directory_return.remove_observation(&key);
                continue;
            };
            if relation_generation != observation.relation_generation
                || policy_version != observation.policy_version
                || !self.return_path_member_allowed(
                    observation.relation,
                    observation.peer,
                    observation.peer_group,
                    wall,
                )
                || self.peering.enforcement.directory_return.is_verified(
                    &observation,
                    relation_generation,
                    policy_version,
                    wall,
                )
                || !self
                    .transports
                    .sockets
                    .get(observation.socket)
                    .is_some_and(|io| io.generation() == observation.generation)
                || !self.transports.udp_available(observation.socket)
            {
                self.peering.enforcement.directory_return.remove_observation(&key);
                continue;
            }
            if self.peering_relation_session_ready(observation.relation, observation.peer, wall) {
                // 已有健康或正在续期的成员会话时，不由回程验证替换它。
                self.peering.enforcement.directory_return.defer(&key, now, retry_delay);
                continue;
            }
            let _ = self.peering_ensure_member_credential(observation.relation, wall, now);
            if self
                .peering
                .enforcement
                .relation_wire
                .local_credential(observation.relation, wall)
                .is_none()
            {
                self.peering.enforcement.directory_return.defer(&key, now, retry_delay);
                continue;
            }
            let authorization = ReturnAuthorization {
                peer: observation.peer,
                peer_group: observation.peer_group,
                generation: observation.generation,
                relation_generation: observation.relation_generation,
                policy_version: observation.policy_version,
            };
            match self.peering_relation_connect_authorized(
                observation.relation,
                observation.peer,
                observation.socket,
                observation.address,
                wall,
                authorization,
            ) {
                Err(Error::Rpc(
                    RpcFailure::PeeringRevoked | RpcFailure::PeeringDenied | RpcFailure::PolicyUnavailable,
                )) => {
                    self.peering.enforcement.directory_return.remove_observation(&key);
                }
                Err(Error::Rpc(RpcFailure::Conflict | RpcFailure::PeeringMemberInactive)) => {
                    // 已有合法握手在途或本侧成员凭据仍在申请；在观察期限内继续等待。
                    self.peering.enforcement.directory_return.defer(&key, now, retry_delay);
                }
                _ => {
                    self.peering
                        .enforcement
                        .directory_return
                        .record_attempt(&key, now, retry_delay);
                }
            }
        }
    }

    /// 该成员当前是否仍获准交换候选地址（发现策略候选字段与受众选择器同时匹配）。
    fn return_path_member_allowed(
        &self,
        relation: PeeringRelationId,
        peer: NodeId,
        peer_group: Option<u32>,
        wall: u64,
    ) -> bool {
        let Some(state) = self.management_state() else {
            return false;
        };
        let Some(policy_entry) = state.peering_discovery(&relation.bytes()) else {
            return false;
        };
        let policy = &policy_entry.policy;
        policy.enabled
            && (policy.valid_until == u64::MAX || wall < policy.valid_until)
            && policy.fields & bee_core::management::DISCOVERY_FIELD_CANDIDATES != 0
            && policy.audience.matches(&PeeringMemberInfo {
                node: peer,
                group: peer_group,
                active: true,
            })
    }

    /// 返回当前关系代次、发现策略版本和有效期；要求关系有效且允许候选字段。
    fn return_path_context(&self, relation: PeeringRelationId, wall: u64) -> Option<(u64, u64, u64, NetworkId)> {
        let state = self.management_state()?;
        let relation_entry = state
            .peering_relation(&relation.bytes())
            .filter(|entry| entry.relation.active_at(wall))?;
        let policy_entry = state.peering_discovery(&relation.bytes()).filter(|entry| {
            entry.policy.enabled
                && (entry.policy.valid_until == u64::MAX || wall < entry.policy.valid_until)
                && entry.policy.fields & bee_core::management::DISCOVERY_FIELD_CANDIDATES != 0
        })?;
        Some((
            relation_entry.relation.generation,
            policy_entry.policy.version,
            policy_entry.policy.valid_until,
            relation_entry.relation.remote_network,
        ))
    }

    fn return_path_floors_permit(
        &self,
        relation: PeeringRelationId,
        network: NetworkId,
        generation: u64,
        policy_version: u64,
    ) -> bool {
        self.peering.enforcement.floors.permits(
            relation,
            network,
            RevocationPurpose::Access,
            generation,
            policy_version,
        ) && self.peering.enforcement.floors.permits(
            relation,
            network,
            RevocationPurpose::Relation,
            generation,
            policy_version,
        )
    }
}
