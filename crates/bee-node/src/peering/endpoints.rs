//! 关系发现入口候选：管理员声明与运行时提示分开保存。
//!
//! 固定入口没有期限；DHT 与签发服务返回的地址仅是短期提示，不写回控制文件。
//! 候选按 `(socket, address)` 去重，同地址可以同时来自多个来源。

use crate::Node;
use bee_core::{Error, Result, management::DhtMode, peering::authorization::PeeringRelationId};
use std::{collections::BTreeMap, net::SocketAddr, path::PathBuf};

/// 单条关系的候选上限；单轮发送仍受 `PEERING_SERVICE_ENDPOINT_LIMIT` 约束。
pub(crate) const PEERING_ENDPOINT_LIMIT: usize = 32;
/// 签发服务返回地址的本地有效时间。
pub(crate) const SERVICE_HINT_TTL_SECS: u64 = 60;
/// 未确认 DHT 入口的确认重试间隔。
pub(crate) const CONFIRM_RETRY_SECS: u64 = 5;
/// 单条关系 DHT 绑定的引导路由器数量上限。
pub(crate) const MAX_DHT_BOOTSTRAP: usize = 8;

/// 一条关系的本地 DHT 绑定声明；密钥文件只记录路径，不记录内容。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RelationDhtBinding {
    pub(crate) socket: usize,
    pub(crate) mode: DhtMode,
    pub(crate) key_file: PathBuf,
    pub(crate) key_generation: u64,
    pub(crate) bootstrap: Vec<String>,
}

/// 返回指定 DHT 代理地址列表是否合法：最多 8 条，每条形如 `host:port`。
pub(crate) fn validate_dht_bootstrap(bootstrap: &[String]) -> Result<()> {
    if bootstrap.len() > MAX_DHT_BOOTSTRAP {
        return Err(Error::Invalid("PEERING_DHT_BOOTSTRAP_LIMIT"));
    }
    for entry in bootstrap {
        let Some((host, port)) = entry.split_once(':') else {
            return Err(Error::Invalid("PEERING_DHT_BOOTSTRAP"));
        };
        if host.is_empty()
            || host.chars().any(|c| c.is_whitespace() || c == ':' || c == '\0')
            || port.is_empty()
            || port.contains(':')
            || !port.chars().all(|c| c.is_ascii_digit())
        {
            return Err(Error::Invalid("PEERING_DHT_BOOTSTRAP"));
        }
        match port.parse::<u16>() {
            Ok(0) | Err(_) => return Err(Error::Invalid("PEERING_DHT_BOOTSTRAP")),
            Ok(_) => {}
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ServiceHint {
    generation: u64,
    expires_at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DhtHint {
    generation: u64,
    expires_at: u64,
    confirmed_at: Option<u64>,
    last_confirm_at: Option<u64>,
}

#[derive(Clone, Debug, Default)]
struct Candidate {
    fixed: bool,
    dht: Option<DhtHint>,
    service: Option<ServiceHint>,
    last_attempt: Option<u64>,
    last_verified: Option<u64>,
}

impl Candidate {
    fn expired_dynamic(&self, wall: u64) -> bool {
        !self.fixed
            && self.dht.as_ref().is_none_or(|hint| hint.expires_at <= wall)
            && self.service.as_ref().is_none_or(|hint| hint.expires_at <= wall)
    }

    fn service_active(&self, wall: u64, generations: &[Option<u64>], socket: usize) -> bool {
        self.service
            .as_ref()
            .is_some_and(|hint| hint.expires_at > wall && generation_matches(generations, socket, hint.generation))
    }

    fn dht_active(&self, wall: u64, generations: &[Option<u64>], socket: usize) -> bool {
        self.dht
            .as_ref()
            .is_some_and(|hint| hint.expires_at > wall && generation_matches(generations, socket, hint.generation))
    }

    fn sendable(&self, wall: u64, generations: &[Option<u64>], socket: usize) -> bool {
        self.fixed
            || self.service_active(wall, generations, socket)
            || (self.dht.as_ref().is_some_and(|hint| hint.confirmed_at.is_some())
                && self.dht_active(wall, generations, socket))
    }

    fn unconfirmed_eligible(&self, wall: u64, generations: &[Option<u64>], socket: usize) -> bool {
        let Some(hint) = self.dht.as_ref() else {
            return false;
        };
        !self.fixed
            && !self.service_active(wall, generations, socket)
            && self.dht_active(wall, generations, socket)
            && hint.confirmed_at.is_none()
            && hint
                .last_confirm_at
                .is_none_or(|at| wall.saturating_sub(at) >= CONFIRM_RETRY_SECS)
    }
}

fn generation_matches(generations: &[Option<u64>], socket: usize, generation: u64) -> bool {
    generations.get(socket).copied().flatten() == Some(generation)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct EndpointStats {
    pub(crate) candidates: usize,
    pub(crate) fixed: usize,
    pub(crate) service: usize,
    pub(crate) dht: usize,
    pub(crate) dht_confirmed: usize,
    pub(crate) sendable: usize,
    pub(crate) unconfirmed: usize,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct EndpointStore {
    relations: BTreeMap<PeeringRelationId, BTreeMap<(usize, SocketAddr), Candidate>>,
}

impl EndpointStore {
    /// 登记管理员固定入口；超限时显式报错，不静默丢弃。
    pub(crate) fn set_fixed(&mut self, relation: PeeringRelationId, socket: usize, address: SocketAddr) -> Result<()> {
        let entries = self.relations.entry(relation).or_default();
        if let Some(candidate) = entries.get_mut(&(socket, address)) {
            candidate.fixed = true;
            return Ok(());
        }
        if entries.len() >= PEERING_ENDPOINT_LIMIT {
            return Err(Error::Invalid("PEERING_ENDPOINT_LIMIT"));
        }
        entries.insert(
            (socket, address),
            Candidate {
                fixed: true,
                ..Candidate::default()
            },
        );
        Ok(())
    }

    /// 精确移除一条固定声明；同地址的其他来源继续保留。
    pub(crate) fn remove_fixed(&mut self, relation: PeeringRelationId, socket: usize, address: SocketAddr) -> bool {
        let Some(entries) = self.relations.get_mut(&relation) else {
            return false;
        };
        let Some(candidate) = entries.get_mut(&(socket, address)) else {
            return false;
        };
        if !candidate.fixed {
            return false;
        }
        candidate.fixed = false;
        if candidate.dht.is_none() && candidate.service.is_none() {
            entries.remove(&(socket, address));
        }
        if entries.is_empty() {
            self.relations.remove(&relation);
        }
        true
    }

    fn dynamic_candidate(
        &mut self,
        relation: PeeringRelationId,
        socket: usize,
        address: SocketAddr,
        wall: u64,
    ) -> Result<&mut Candidate> {
        let key = (socket, address);
        let entries = self.relations.entry(relation).or_default();
        if !entries.contains_key(&key) && entries.len() >= PEERING_ENDPOINT_LIMIT {
            entries.retain(|_, candidate| !candidate.expired_dynamic(wall));
            if entries.len() >= PEERING_ENDPOINT_LIMIT {
                return Err(Error::Invalid("PEERING_ENDPOINT_LIMIT"));
            }
        }
        Ok(entries.entry(key).or_default())
    }

    /// 记录一条尚未确认的 DHT 地址提示。
    #[cfg_attr(not(all(target_os = "linux", feature = "connectivity-dht")), allow(dead_code))]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn add_dht(
        &mut self,
        relation: PeeringRelationId,
        socket: usize,
        address: SocketAddr,
        generation: u64,
        expires_at: u64,
        wall: u64,
    ) -> Result<()> {
        let candidate = self.dynamic_candidate(relation, socket, address, wall)?;
        let existing = candidate
            .dht
            .filter(|hint| hint.generation == generation && hint.expires_at > wall);
        candidate.dht = Some(DhtHint {
            generation,
            expires_at,
            confirmed_at: existing.and_then(|hint| hint.confirmed_at),
            last_confirm_at: existing.and_then(|hint| hint.last_confirm_at),
        });
        Ok(())
    }

    /// 记录一条签发服务返回的短期地址提示。
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn add_service(
        &mut self,
        relation: PeeringRelationId,
        socket: usize,
        address: SocketAddr,
        generation: u64,
        expires_at: u64,
        wall: u64,
    ) -> Result<()> {
        let candidate = self.dynamic_candidate(relation, socket, address, wall)?;
        candidate.service = Some(ServiceHint { generation, expires_at });
        Ok(())
    }

    /// 入口确认通过后标记 DHT 地址可信；代次或期限不符时忽略。
    #[cfg_attr(not(all(target_os = "linux", feature = "connectivity-dht")), allow(dead_code))]
    pub(crate) fn confirm(
        &mut self,
        relation: PeeringRelationId,
        socket: usize,
        address: SocketAddr,
        generation: u64,
        wall: u64,
    ) -> bool {
        let Some(hint) = self
            .relations
            .get_mut(&relation)
            .and_then(|entries| entries.get_mut(&(socket, address)))
            .and_then(|candidate| candidate.dht.as_mut())
        else {
            return false;
        };
        if hint.generation != generation || hint.expires_at <= wall {
            return false;
        }
        hint.confirmed_at = Some(wall);
        true
    }

    /// 记录一次入口确认请求的发送时间，用于限制重试频率。
    #[cfg_attr(not(all(target_os = "linux", feature = "connectivity-dht")), allow(dead_code))]
    pub(crate) fn note_confirm_sent(
        &mut self,
        relation: PeeringRelationId,
        socket: usize,
        address: SocketAddr,
        wall: u64,
    ) -> bool {
        let Some(hint) = self
            .relations
            .get_mut(&relation)
            .and_then(|entries| entries.get_mut(&(socket, address)))
            .and_then(|candidate| candidate.dht.as_mut())
        else {
            return false;
        };
        hint.last_confirm_at = Some(wall);
        true
    }

    /// 目录查询写入成功后记录一次尝试；只更新已存在候选。
    pub(crate) fn note_attempt(
        &mut self,
        relation: PeeringRelationId,
        socket: usize,
        address: SocketAddr,
        wall: u64,
    ) -> bool {
        let Some(candidate) = self
            .relations
            .get_mut(&relation)
            .and_then(|entries| entries.get_mut(&(socket, address)))
        else {
            return false;
        };
        candidate.last_attempt = Some(wall);
        true
    }

    /// 收到并验证目录记录后记录最近一次可达验证时间。
    pub(crate) fn note_verified(
        &mut self,
        relation: PeeringRelationId,
        socket: usize,
        address: SocketAddr,
        wall: u64,
    ) -> bool {
        let Some(candidate) = self
            .relations
            .get_mut(&relation)
            .and_then(|entries| entries.get_mut(&(socket, address)))
        else {
            return false;
        };
        candidate.last_verified = Some(wall);
        true
    }

    /// 清理过期或本机 socket 代次已变化的动态提示；固定声明始终保留。
    pub(crate) fn prune(&mut self, relation: PeeringRelationId, wall: u64, generations: &[Option<u64>]) {
        let Some(entries) = self.relations.get_mut(&relation) else {
            return;
        };
        entries.retain(|&(socket, _), candidate| {
            if candidate.service.as_ref().is_some_and(|hint| {
                hint.expires_at <= wall || !generation_matches(generations, socket, hint.generation)
            }) {
                candidate.service = None;
            }
            if candidate.dht.as_ref().is_some_and(|hint| {
                hint.expires_at <= wall || !generation_matches(generations, socket, hint.generation)
            }) {
                candidate.dht = None;
            }
            candidate.fixed || candidate.service.is_some() || candidate.dht.is_some()
        });
        if entries.is_empty() {
            self.relations.remove(&relation);
        }
    }

    fn ordered_candidates(
        &self,
        relation: PeeringRelationId,
        filter: impl Fn(&Candidate, usize) -> bool,
        limit: usize,
    ) -> Vec<(usize, SocketAddr)> {
        let Some(entries) = self.relations.get(&relation) else {
            return Vec::new();
        };
        let mut selected: Vec<((usize, SocketAddr), &Candidate)> = entries
            .iter()
            .filter(|((socket, _), candidate)| filter(candidate, *socket))
            .map(|(key, candidate)| (*key, candidate))
            .collect();
        selected.sort_by(
            |((socket_a, address_a), candidate_a), ((socket_b, address_b), candidate_b)| {
                candidate_a
                    .last_attempt
                    .unwrap_or(0)
                    .cmp(&candidate_b.last_attempt.unwrap_or(0))
                    .then_with(|| {
                        candidate_b
                            .last_verified
                            .unwrap_or(0)
                            .cmp(&candidate_a.last_verified.unwrap_or(0))
                    })
                    .then_with(|| address_a.cmp(address_b))
                    .then_with(|| socket_a.cmp(socket_b))
            },
        );
        selected
            .into_iter()
            .take(limit)
            .map(|((socket, address), _)| (socket, address))
            .collect()
    }

    /// 选择本轮可发送目录查询的入口：固定、有效签发服务地址或已确认的有效 DHT 地址。
    pub(crate) fn select_sendable(
        &self,
        relation: PeeringRelationId,
        wall: u64,
        generations: &[Option<u64>],
        limit: usize,
    ) -> Vec<(usize, SocketAddr)> {
        self.ordered_candidates(
            relation,
            |candidate, socket| candidate.sendable(wall, generations, socket),
            limit,
        )
    }

    /// 选择需要发送入口确认的 DHT 候选；固定或签发服务地址不参与确认。
    #[cfg_attr(not(all(target_os = "linux", feature = "connectivity-dht")), allow(dead_code))]
    pub(crate) fn select_unconfirmed(
        &self,
        relation: PeeringRelationId,
        wall: u64,
        generations: &[Option<u64>],
        limit: usize,
    ) -> Vec<(usize, SocketAddr)> {
        self.ordered_candidates(
            relation,
            |candidate, socket| candidate.unconfirmed_eligible(wall, generations, socket),
            limit,
        )
    }

    /// 清理指定关系的 DHT 提示；固定声明与签发服务提示继续保留。
    #[cfg_attr(not(all(target_os = "linux", feature = "connectivity-dht")), allow(dead_code))]
    pub(crate) fn clear_dht(&mut self, relation: PeeringRelationId) {
        let Some(entries) = self.relations.get_mut(&relation) else {
            return;
        };
        entries.retain(|_, candidate| {
            candidate.dht = None;
            candidate.fixed || candidate.service.is_some()
        });
        if entries.is_empty() {
            self.relations.remove(&relation);
        }
    }

    /// 清理运行时提示，保留固定入口声明。
    pub(crate) fn clear_runtime(&mut self, relation: PeeringRelationId) {
        let Some(entries) = self.relations.get_mut(&relation) else {
            return;
        };
        entries.retain(|_, candidate| candidate.fixed);
        for candidate in entries.values_mut() {
            candidate.dht = None;
            candidate.service = None;
            candidate.last_attempt = None;
            candidate.last_verified = None;
        }
        if entries.is_empty() {
            self.relations.remove(&relation);
        }
    }

    /// 测试清空全部候选。
    #[cfg(test)]
    pub(crate) fn clear(&mut self) {
        self.relations.clear();
    }

    /// 返回一条关系的全部固定声明。
    #[cfg(test)]
    pub(crate) fn fixed(&self, relation: PeeringRelationId) -> Vec<(usize, SocketAddr)> {
        self.relations
            .get(&relation)
            .into_iter()
            .flat_map(|entries| entries.iter())
            .filter(|(_, candidate)| candidate.fixed)
            .map(|(key, _)| *key)
            .collect()
    }

    /// 返回全局固定声明快照，供控制文件持久化。
    pub(crate) fn fixed_snapshot(&self) -> Vec<(PeeringRelationId, usize, SocketAddr)> {
        let mut snapshot = Vec::new();
        for (relation, entries) in &self.relations {
            for ((socket, address), candidate) in entries {
                if candidate.fixed {
                    snapshot.push((*relation, *socket, *address));
                }
            }
        }
        snapshot
    }

    /// 汇总有效候选数量，不暴露具体地址。
    pub(crate) fn stats(&self, relation: PeeringRelationId, wall: u64, generations: &[Option<u64>]) -> EndpointStats {
        let mut stats = EndpointStats::default();
        let Some(entries) = self.relations.get(&relation) else {
            return stats;
        };
        for (&(socket, _), candidate) in entries {
            stats.candidates += 1;
            if candidate.fixed {
                stats.fixed += 1;
            }
            if candidate.service_active(wall, generations, socket) {
                stats.service += 1;
            }
            if candidate.dht_active(wall, generations, socket) {
                stats.dht += 1;
                if candidate.dht.as_ref().is_some_and(|hint| hint.confirmed_at.is_some()) {
                    stats.dht_confirmed += 1;
                }
            }
            if candidate.sendable(wall, generations, socket) {
                stats.sendable += 1;
            }
            if candidate.unconfirmed_eligible(wall, generations, socket) {
                stats.unconfirmed += 1;
            }
        }
        stats
    }
}

#[cfg(any(target_os = "linux", windows))]
impl Node {
    /// 当前可用的本机 UDP socket 代次列表；缺位、不可用或取不到本地地址时为空。
    pub(crate) fn peering_endpoint_generations(&self) -> Vec<Option<u64>> {
        let mut generations = Vec::new();
        for (index, socket) in self.transports.sockets.slots() {
            if generations.len() <= index {
                generations.resize(index + 1, None);
            }
            if self.transports.udp_available(index) && self.transports.udp_local(index).is_ok() {
                generations[index] = Some(socket.generation());
            }
        }
        generations
    }
}
