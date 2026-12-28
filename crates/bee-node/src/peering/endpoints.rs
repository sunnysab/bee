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
/// 未确认 DHT 入口的确认重试基数。
pub(crate) const CONFIRM_RETRY_SECS: u64 = 5;
/// DHT 入口确认的独立有效期；查询结果续期不会延长已经完成的确认。
pub(crate) const DHT_CONFIRM_TTL_SECS: u64 = 60;
/// 同一地址前缀内允许来自 DHT 的候选数量。
pub(crate) const DHT_PREFIX_LIMIT: usize = 4;
/// 候选发送失败后的退避基数与上限；上限小于目录 45 秒刷新间隔，避免健康路径被退避拖过目录期限。
pub(crate) const CANDIDATE_BACKOFF_BASE_SECS: u64 = 5;
pub(crate) const CANDIDATE_BACKOFF_MAX_SECS: u64 = 40;
/// 入口确认探测的退避上限。
const CONFIRM_BACKOFF_MAX_SECS: u64 = 60;
/// 相邻尝试间隔达到该值时视为新的尝试序列，避免正常目录刷新累积为连续失败。
pub(crate) const CANDIDATE_ATTEMPT_DECAY_SECS: u64 = 30;
/// 单条关系 DHT 绑定的引导路由器数量上限。
pub(crate) const MAX_DHT_BOOTSTRAP: usize = 8;

/// 一条关系的本地 DHT 绑定声明；密钥文件只记录路径，不记录内容。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RelationDhtBinding {
    pub(crate) ipv4_socket: Option<usize>,
    pub(crate) ipv6_socket: Option<usize>,
    pub(crate) mode: DhtMode,
    pub(crate) key_file: PathBuf,
    pub(crate) key_generation: u64,
    pub(crate) bootstrap: Vec<String>,
}

pub(crate) fn validate_dht_sockets(ipv4: Option<usize>, ipv6: Option<usize>) -> Result<()> {
    // 动态槽位允许待就绪；运行时按实际套接字代次和地址族选择来源。
    if ipv4 == ipv6 {
        return Err(Error::Invalid("PEERING_DHT_SOCKET"));
    }
    Ok(())
}

/// 返回指定 DHT 代理地址列表是否合法：最多 8 条，每条形如 `host:port`。
pub(crate) fn validate_dht_bootstrap(bootstrap: &[String]) -> Result<()> {
    if bootstrap.len() > MAX_DHT_BOOTSTRAP {
        return Err(Error::Invalid("PEERING_DHT_BOOTSTRAP_LIMIT"));
    }
    for entry in bootstrap {
        if let Ok(address) = entry.parse::<SocketAddr>() {
            if address.port() == 0
                || matches!(address, SocketAddr::V6(v6) if v6.scope_id() != 0 || v6.flowinfo() != 0 || v6.ip().to_ipv4_mapped().is_some())
            {
                return Err(Error::Invalid("PEERING_DHT_BOOTSTRAP"));
            }
            continue;
        }
        let Some((host, port)) = entry.split_once(':') else {
            return Err(Error::Invalid("PEERING_DHT_BOOTSTRAP"));
        };
        if host.is_empty()
            || host
                .chars()
                .any(|c| c.is_whitespace() || matches!(c, ':' | '\0' | '[' | ']'))
            || port.is_empty()
            || !port.chars().all(|c| c.is_ascii_digit())
            || !matches!(port.parse::<u16>(), Ok(1..=u16::MAX))
        {
            return Err(Error::Invalid("PEERING_DHT_BOOTSTRAP"));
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
    confirmed_until: Option<u64>,
    last_confirm_at: Option<u64>,
    confirm_failures: u32,
    first_seen: u64,
    insert_batch: u64,
}

impl DhtHint {
    fn active(&self, wall: u64) -> bool {
        self.expires_at > wall
    }

    fn confirmed(&self, wall: u64) -> bool {
        self.confirmed_until.is_some_and(|until| until > wall)
    }

    fn expire_confirmation(&mut self, wall: u64) {
        if self.confirmed_until.is_some_and(|until| until <= wall) {
            self.confirmed_at = None;
            self.confirmed_until = None;
            self.last_confirm_at = None;
            self.confirm_failures = 0;
        }
    }

    fn confirm_ready(&self, wall: u64) -> bool {
        if self.confirmed(wall) {
            return false;
        }
        self.last_confirm_at.is_none_or(|at| {
            wall.saturating_sub(at)
                >= failure_backoff_secs(CONFIRM_RETRY_SECS, self.confirm_failures, CONFIRM_BACKOFF_MAX_SECS)
        })
    }
}

#[derive(Clone, Debug, Default)]
struct Candidate {
    fixed: bool,
    dht: Option<DhtHint>,
    service: Option<ServiceHint>,
    last_attempt: Option<u64>,
    last_verified: Option<u64>,
    attempt_failures: u32,
}

impl Candidate {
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

    fn dht_confirmed(&self, wall: u64, generations: &[Option<u64>], socket: usize) -> bool {
        self.dht
            .as_ref()
            .is_some_and(|hint| hint.active(wall) && hint.confirmed(wall))
            && self.dht_active(wall, generations, socket)
    }

    fn sendable(&self, wall: u64, generations: &[Option<u64>], socket: usize) -> bool {
        self.fixed || self.service_active(wall, generations, socket) || self.dht_confirmed(wall, generations, socket)
    }

    fn backoff_due(&self, wall: u64) -> bool {
        self.last_attempt.is_none_or(|at| {
            self.attempt_failures == 0
                || wall.saturating_sub(at)
                    >= failure_backoff_secs(
                        CANDIDATE_BACKOFF_BASE_SECS,
                        self.attempt_failures,
                        CANDIDATE_BACKOFF_MAX_SECS,
                    )
        })
    }

    fn unconfirmed_eligible(&self, wall: u64, generations: &[Option<u64>], socket: usize) -> bool {
        let Some(hint) = self.dht.as_ref() else {
            return false;
        };
        !self.fixed
            && !self.service_active(wall, generations, socket)
            && self.dht_active(wall, generations, socket)
            && !hint.confirmed(wall)
            && hint.confirm_ready(wall)
    }

    fn source_rank(&self) -> u8 {
        if self.fixed {
            0
        } else if self.service.is_some() {
            1
        } else {
            2
        }
    }

    fn reset_attempts(&mut self) {
        self.last_attempt = None;
        self.last_verified = None;
        self.attempt_failures = 0;
    }
}

fn failure_backoff_secs(base: u64, attempts: u32, max: u64) -> u64 {
    let shift = attempts.saturating_sub(1).min(4);
    base.saturating_mul(1u64 << shift).min(max)
}

fn generation_matches(generations: &[Option<u64>], socket: usize, generation: u64) -> bool {
    generations.get(socket).copied().flatten() == Some(generation)
}

fn dht_prefix(address: SocketAddr) -> (u8, [u8; 16]) {
    match address {
        SocketAddr::V4(address) => {
            let octets = address.ip().octets();
            let mut prefix = [0u8; 16];
            prefix[..3].copy_from_slice(&octets[..3]);
            (24, prefix)
        }
        SocketAddr::V6(address) => {
            let octets = address.ip().octets();
            let mut prefix = [0u8; 16];
            prefix[..8].copy_from_slice(&octets[..8]);
            (64, prefix)
        }
    }
}

fn prune_expired_dynamic(entries: &mut BTreeMap<(usize, SocketAddr), Candidate>, wall: u64) {
    for candidate in entries.values_mut() {
        if let Some(hint) = &mut candidate.dht {
            hint.expire_confirmation(wall);
        }
        if candidate.dht.as_ref().is_some_and(|hint| hint.expires_at <= wall) {
            candidate.dht = None;
        }
        if candidate.service.as_ref().is_some_and(|hint| hint.expires_at <= wall) {
            candidate.service = None;
        }
    }
    entries.retain(|_, candidate| candidate.fixed || candidate.service.is_some() || candidate.dht.is_some());
}

fn dht_eviction_rank(
    socket: usize,
    address: SocketAddr,
    candidate: &Candidate,
) -> (u8, u64, u64, u64, u64, usize, SocketAddr) {
    let hint = *candidate.dht.as_ref().expect("filtered dht hint");
    let eviction_priority = if candidate.attempt_failures > 0 || hint.confirm_failures > 0 {
        0u8
    } else if hint.confirmed_until.is_none() {
        1
    } else {
        2
    };
    (
        eviction_priority,
        hint.first_seen,
        hint.insert_batch,
        candidate.last_verified.unwrap_or(0),
        candidate.last_attempt.unwrap_or(0),
        socket,
        address,
    )
}

/// 淘汰一个仅由 DHT 支撑的候选：固定与签发服务提示始终优先保留。
/// `protect_batch` 防止同一轮导入的新地址互相挤走；`prefix` 和 `exclude` 用于前缀限额替换。
fn evict_one_dht(
    entries: &mut BTreeMap<(usize, SocketAddr), Candidate>,
    protect_batch: Option<u64>,
    prefix: Option<(u8, [u8; 16])>,
    exclude: Option<(usize, SocketAddr)>,
) -> bool {
    let victim = entries
        .iter()
        .filter(|((socket, address), candidate)| {
            Some((*socket, *address)) != exclude
                && !candidate.fixed
                && candidate.service.is_none()
                && candidate
                    .dht
                    .as_ref()
                    .is_some_and(|hint| protect_batch.is_none_or(|batch| hint.insert_batch != batch))
                && prefix.is_none_or(|prefix| dht_prefix(*address) == prefix)
        })
        .min_by_key(|((socket, address), candidate)| dht_eviction_rank(*socket, *address, candidate))
        .map(|(key, _)| *key);
    if let Some(key) = victim {
        entries.remove(&key);
        true
    } else {
        false
    }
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
    dht_batch: u64,
    dht_batch_wall: Option<u64>,
}

impl EndpointStore {
    /// 开始一轮 DHT 查询结果导入；同一轮插入的新地址受到保护，不会互相立刻替换。
    #[cfg_attr(
        not(all(any(target_os = "linux", windows), feature = "connectivity-dht")),
        allow(dead_code)
    )]
    pub(crate) fn begin_dht_batch(&mut self, wall: u64) {
        self.dht_batch = self.dht_batch.wrapping_add(1);
        if self.dht_batch == 0 {
            self.dht_batch = 1;
        }
        self.dht_batch_wall = Some(wall);
    }

    fn dht_batch_for(&mut self, wall: u64) -> u64 {
        if self.dht_batch_wall == Some(wall) {
            self.dht_batch
        } else {
            self.dht_batch = self.dht_batch.wrapping_add(1);
            if self.dht_batch == 0 {
                self.dht_batch = 1;
            }
            self.dht_batch_wall = Some(wall);
            self.dht_batch
        }
    }
    /// 登记管理员固定入口；超限时显式报错，不静默丢弃。
    pub(crate) fn set_fixed(&mut self, relation: PeeringRelationId, socket: usize, address: SocketAddr) -> Result<()> {
        let entries = self.relations.entry(relation).or_default();
        if let Some(candidate) = entries.get_mut(&(socket, address)) {
            candidate.fixed = true;
            return Ok(());
        }
        if entries.len() >= PEERING_ENDPOINT_LIMIT && !evict_one_dht(entries, None, None, Some((socket, address))) {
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

    /// 记录一条尚未确认的 DHT 地址提示。
    ///
    /// 32 个候选满时只替换仅由 DHT 支撑的候选，固定声明与签发服务提示优先保留；
    /// 同一前缀的 DHT 候选数量受 [`DHT_PREFIX_LIMIT`] 限制。查询续期只延长提示期限，
    /// 不延长独立确认期限。
    #[cfg_attr(
        not(all(any(target_os = "linux", windows), feature = "connectivity-dht")),
        allow(dead_code)
    )]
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
        if expires_at <= wall {
            return Ok(());
        }
        let key = (socket, address);
        let prefix = dht_prefix(address);
        let batch = self.dht_batch_for(wall);
        let entries = self.relations.entry(relation).or_default();
        prune_expired_dynamic(entries, wall);
        let existing_active = entries
            .get(&key)
            .and_then(|candidate| candidate.dht)
            .filter(|hint| hint.generation == generation && hint.expires_at > wall);
        if existing_active.is_none() {
            let prefix_count = entries
                .iter()
                .filter(|((other_socket, other_address), candidate)| {
                    (*other_socket, *other_address) != key
                        && candidate
                            .dht
                            .as_ref()
                            .is_some_and(|hint| hint.expires_at > wall && dht_prefix(*other_address) == prefix)
                })
                .count();
            if prefix_count >= DHT_PREFIX_LIMIT && !evict_one_dht(entries, Some(batch), Some(prefix), Some(key)) {
                return Err(Error::Invalid("PEERING_DHT_PREFIX_LIMIT"));
            }
            if !entries.contains_key(&key)
                && entries.len() >= PEERING_ENDPOINT_LIMIT
                && !evict_one_dht(entries, Some(batch), None, Some(key))
            {
                return Err(Error::Invalid("PEERING_ENDPOINT_LIMIT"));
            }
        }
        let fresh = entries.get(&key).is_none_or(|candidate| {
            candidate
                .dht
                .is_none_or(|hint| hint.generation != generation || hint.expires_at <= wall)
        });
        let candidate = entries.entry(key).or_default();
        let previous = candidate.dht.take();
        if fresh && !candidate.fixed && candidate.service.is_none() {
            candidate.reset_attempts();
        }
        let hint = match previous {
            Some(mut hint) if !fresh => {
                hint.expire_confirmation(wall);
                hint.expires_at = hint.expires_at.max(expires_at);
                hint
            }
            _ => DhtHint {
                generation,
                expires_at,
                confirmed_at: None,
                confirmed_until: None,
                last_confirm_at: None,
                confirm_failures: 0,
                first_seen: wall,
                insert_batch: batch,
            },
        };
        candidate.dht = Some(hint);
        Ok(())
    }

    /// 记录一条签发服务返回的短期地址提示；容量满时优先替换 DHT 候选。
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
        if expires_at <= wall {
            return Ok(());
        }
        let key = (socket, address);
        let entries = self.relations.entry(relation).or_default();
        prune_expired_dynamic(entries, wall);
        if !entries.contains_key(&key)
            && entries.len() >= PEERING_ENDPOINT_LIMIT
            && !evict_one_dht(entries, None, None, Some(key))
        {
            return Err(Error::Invalid("PEERING_ENDPOINT_LIMIT"));
        }
        let candidate = entries.entry(key).or_default();
        candidate.service = Some(ServiceHint { generation, expires_at });
        Ok(())
    }

    /// 入口确认通过后标记 DHT 地址可信；代次或期限不符时忽略。
    #[cfg_attr(
        not(all(any(target_os = "linux", windows), feature = "connectivity-dht")),
        allow(dead_code)
    )]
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
        let until = wall.saturating_add(DHT_CONFIRM_TTL_SECS);
        hint.confirmed_at = Some(wall);
        hint.confirmed_until = Some(hint.confirmed_until.map_or(until, |previous| previous.max(until)));
        hint.confirm_failures = 0;
        true
    }

    /// 记录一次入口确认请求的发送时间，用于限制重试频率。
    #[cfg_attr(
        not(all(any(target_os = "linux", windows), feature = "connectivity-dht")),
        allow(dead_code)
    )]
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
        hint.confirm_failures = hint.confirm_failures.saturating_add(1);
        true
    }

    /// 目录查询的每次发送尝试都记录一次；未收到验证前按失败次数退避。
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
        if candidate
            .last_attempt
            .is_some_and(|at| wall.saturating_sub(at) >= CANDIDATE_ATTEMPT_DECAY_SECS)
        {
            candidate.attempt_failures = 0;
        }
        candidate.last_attempt = Some(wall);
        candidate.attempt_failures = candidate.attempt_failures.saturating_add(1);
        true
    }

    /// 收到并验证目录记录后记录最近一次可达验证时间，并清除失败退避。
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
        candidate.attempt_failures = 0;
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
            if let Some(hint) = &mut candidate.dht {
                hint.expire_confirmation(wall);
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
                    .then_with(|| candidate_a.source_rank().cmp(&candidate_b.source_rank()))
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
    /// 失败退避只限制本机重试，不把仍有来源有效性的入口从轮转中永久移除。
    pub(crate) fn select_sendable(
        &self,
        relation: PeeringRelationId,
        wall: u64,
        generations: &[Option<u64>],
        limit: usize,
    ) -> Vec<(usize, SocketAddr)> {
        self.ordered_candidates(
            relation,
            |candidate, socket| candidate.sendable(wall, generations, socket) && candidate.backoff_due(wall),
            limit,
        )
    }

    /// 按需 Guest 网关查询的入口选择：保留来源有效性检查，但不继承周期成员目录刷新的失败退避。
    /// 普通成员目录刷新可能因受众只允许 Guest 而得到空回复，不能让该退避阻塞 Guest 的按需查询；
    /// 单次 Guest 流已由自身的有界重试和期限约束。
    pub(crate) fn select_sendable_for_guest(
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

    /// 选择可下发给普通成员的具体入口；不套用本机发送失败退避，但仍只返回有效来源。
    pub(crate) fn select_publishable(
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
    /// 按最近一次确认探测时间轮转，避免少量持续失效地址占满每轮批次。
    #[cfg_attr(
        not(all(any(target_os = "linux", windows), feature = "connectivity-dht")),
        allow(dead_code)
    )]
    pub(crate) fn select_unconfirmed(
        &self,
        relation: PeeringRelationId,
        wall: u64,
        generations: &[Option<u64>],
        limit: usize,
    ) -> Vec<(usize, SocketAddr)> {
        let Some(entries) = self.relations.get(&relation) else {
            return Vec::new();
        };
        let mut selected: Vec<((usize, SocketAddr), &Candidate)> = entries
            .iter()
            .filter(|((socket, _), candidate)| candidate.unconfirmed_eligible(wall, generations, *socket))
            .map(|(key, candidate)| (*key, candidate))
            .collect();
        selected.sort_by(
            |((socket_a, address_a), candidate_a), ((socket_b, address_b), candidate_b)| {
                let last_a = candidate_a
                    .dht
                    .as_ref()
                    .and_then(|hint| hint.last_confirm_at)
                    .unwrap_or(0);
                let last_b = candidate_b
                    .dht
                    .as_ref()
                    .and_then(|hint| hint.last_confirm_at)
                    .unwrap_or(0);
                last_a
                    .cmp(&last_b)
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

    /// 清理指定关系的 DHT 提示；固定声明与签发服务提示继续保留。
    #[cfg_attr(
        not(all(any(target_os = "linux", windows), feature = "connectivity-dht")),
        allow(dead_code)
    )]
    pub(crate) fn clear_dht(&mut self, relation: PeeringRelationId) {
        let Some(entries) = self.relations.get_mut(&relation) else {
            return;
        };
        entries.retain(|_, candidate| {
            if candidate.dht.take().is_some() && !candidate.fixed && candidate.service.is_none() {
                candidate.reset_attempts();
            }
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
            candidate.attempt_failures = 0;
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
                if candidate
                    .dht
                    .as_ref()
                    .is_some_and(|hint| hint.active(wall) && hint.confirmed(wall))
                {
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
