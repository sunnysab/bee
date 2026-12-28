//! 关系 DHT 节点侧调度：有效模式、输入失效、入口确认和公告证明边界。
//!
//! 节点线程只计算输入并读取有界结果；引导解析、查询、公告、关闭都在每条关系的
//! 独立工作线程完成。关系 DHT 不共享同网发现后端，也不引入新的 DNS 发现路径。

use crate::Node;
use bee_core::{Error, Result, management::DhtMode, peering::authorization::PeeringRelationId};
use std::path::PathBuf;

#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
use bee_core::{NetworkId, peering::authorization::DELEGATION_PURPOSE_DISCOVERY};
#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
const RELATION_DHT_HEARTBEAT_MS: u64 = 2_000;
#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
const RELATION_DHT_DEADLINE_SEND_MARGIN_MS: u64 = 250;
#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
const DHT_AVAILABLE_DIRECTORY: u8 = 1 << 0;
#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
const DHT_AVAILABLE_SENDABLE: u8 = 1 << 1;
#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
const DHT_AVAILABLE_SESSION: u8 = 1 << 2;
#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
const DHT_AVAILABLE_FORWARD: u8 = 1 << 3;
#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
const DHT_AVAILABLE_PEER: u8 = 1 << 4;
#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
const ENTRY_CONFIRM_BATCH: usize = 4;
#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
const ENTRY_CONFIRM_PENDING_LIMIT: usize = 256;
#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
const ENTRY_CONFIRM_RELATION_LIMIT: usize = 16;
#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
const ENTRY_CONFIRM_TTL_SECS: u64 = 5;
#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
const KEY_FILE_CHECK_MS: u64 = 1_000;

#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
fn availability_dropped(previous: u8, available: u8) -> bool {
    previous & !available != 0
}

#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
fn intersect_dht_mode(configured: DhtMode, local: DhtMode) -> DhtMode {
    match (configured, local) {
        (DhtMode::Off, _) | (_, DhtMode::Off) => DhtMode::Off,
        (DhtMode::Announce, DhtMode::Announce) => DhtMode::Announce,
        _ => DhtMode::Lookup,
    }
}

#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
fn relation_key_error_code(error: &Error) -> &'static str {
    match error {
        Error::Invalid("PEERING_RELATION_KEY_PERMISSIONS") => "DHT_KEY_PERMISSIONS",
        Error::Invalid("PEERING_RELATION_KEY_NOT_FILE") => "DHT_KEY_NOT_FILE",
        Error::Invalid("PEERING_RELATION_KEY_LENGTH") => "DHT_KEY_LENGTH",
        _ => "DHT_KEY_UNREADABLE",
    }
}

#[cfg(any(target_os = "linux", windows))]
impl Node {
    /// 登记或更新一条关系的本机 DHT 绑定；返回绑定是否发生变化。
    #[allow(clippy::too_many_arguments)]
    pub fn peering_set_dht_binding(
        &mut self,
        relation: PeeringRelationId,
        ipv4_socket: Option<usize>,
        ipv6_socket: Option<usize>,
        mode: DhtMode,
        key_file: Option<PathBuf>,
        key_generation: Option<u64>,
        bootstrap: Vec<String>,
        wall: u64,
    ) -> Result<bool> {
        let changed = self.apply_set_dht_binding(
            relation,
            ipv4_socket,
            ipv6_socket,
            mode,
            key_file,
            key_generation,
            bootstrap,
            wall,
        )?;
        self.persist_peering_control()?;
        Ok(changed)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_set_dht_binding(
        &mut self,
        relation: PeeringRelationId,
        ipv4_socket: Option<usize>,
        ipv6_socket: Option<usize>,
        mode: DhtMode,
        key_file: Option<PathBuf>,
        key_generation: Option<u64>,
        bootstrap: Vec<String>,
        wall: u64,
    ) -> Result<bool> {
        let _ = self.privacy_relation_remote(relation, wall)?;
        super::endpoints::validate_dht_sockets(ipv4_socket, ipv6_socket)?;
        if !bootstrap.is_empty() {
            super::endpoints::validate_dht_bootstrap(&bootstrap)?;
        }
        let existing = self.peering.enforcement.relation_dht_bindings.get(&relation).cloned();
        let (key_file, key_generation) = match mode {
            DhtMode::Off => match &existing {
                Some(binding) => (binding.key_file.clone(), binding.key_generation),
                None => (PathBuf::new(), 0),
            },
            _ => {
                let key_file = match key_file {
                    Some(path) => {
                        if path.as_os_str().is_empty() {
                            return Err(Error::Invalid("PEERING_DHT_KEY_FILE"));
                        }
                        path
                    }
                    None => match existing.as_ref() {
                        Some(binding) if !binding.key_file.as_os_str().is_empty() => binding.key_file.clone(),
                        _ => return Err(Error::Invalid("PEERING_DHT_KEY_FILE")),
                    },
                };
                let key_generation = match key_generation {
                    Some(0) => return Err(Error::Invalid("PEERING_DHT_KEY_GENERATION")),
                    Some(generation) => generation,
                    None => match existing.as_ref() {
                        Some(binding) if binding.key_generation != 0 => binding.key_generation,
                        _ => return Err(Error::Invalid("PEERING_DHT_KEY_GENERATION")),
                    },
                };
                (key_file, key_generation)
            }
        };
        let bootstrap = if bootstrap.is_empty() {
            existing
                .as_ref()
                .map(|binding| binding.bootstrap.clone())
                .unwrap_or_default()
        } else {
            bootstrap
        };
        if mode != DhtMode::Off && !key_file.is_absolute() {
            return Err(Error::Invalid("PEERING_DHT_KEY_FILE"));
        }
        let binding = super::endpoints::RelationDhtBinding {
            ipv4_socket,
            ipv6_socket,
            mode,
            key_file,
            key_generation,
            bootstrap,
        };
        if existing.as_ref() == Some(&binding) {
            return Ok(false);
        }
        #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
        if existing.as_ref().is_none_or(|old| {
            old.mode != binding.mode
                || old.key_file != binding.key_file
                || old.key_generation != binding.key_generation
                || old.bootstrap != binding.bootstrap
        }) {
            self.peering_relation_dht_invalidate(relation, true);
        }
        self.peering.enforcement.relation_dht_bindings.insert(relation, binding);
        Ok(true)
    }
}

#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
struct RelationDhtInput {
    relation: PeeringRelationId,
    local_network: NetworkId,
    remote_network: NetworkId,
    configured: DhtMode,
    relation_generation: u64,
    policy_version: u64,
}

#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
impl Node {
    /// 把节点单调毫秒截止稳定换算为进程 `Instant`，避免采样时延抖动改变同一证明截止。
    fn relation_dht_deadline_instant(&mut self, deadline_ms: u64, now: u64) -> Instant {
        let (base_now, base_instant) = match self.peering.enforcement.relation_dht_clock {
            Some(anchor) => anchor,
            None => {
                let anchor = (now, Instant::now());
                self.peering.enforcement.relation_dht_clock = Some(anchor);
                anchor
            }
        };
        if deadline_ms >= base_now {
            base_instant + Duration::from_millis(deadline_ms - base_now)
        } else {
            base_instant
                .checked_sub(Duration::from_millis(base_now - deadline_ms))
                .unwrap_or_else(Instant::now)
        }
    }

    /// 清除指定关系的 DHT 提示、状态、在途确认与失败退避；固定声明和签发服务提示不受影响。
    fn peering_relation_dht_invalidate(&mut self, relation: PeeringRelationId, drop_key: bool) {
        self.peering.enforcement.endpoints.clear_dht(relation);
        self.peering
            .enforcement
            .entry_confirmations
            .retain(|(pending_relation, _, _), _| *pending_relation != relation);
        self.peering
            .enforcement
            .relation_dht_status
            .retain(|(id, _), _| *id != relation);
        self.peering.enforcement.relation_dht_availability.remove(&relation);
        if drop_key {
            self.peering.enforcement.relation_dht_keys.remove(&relation);
        }
    }

    /// 关系 DHT 周期调度：计算有效能力、失效旧输入并收集有界查询结果。
    pub(crate) fn peering_relation_dht_tick(
        &mut self,
        relations: &[PeeringRelationId],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let inputs = {
            let Some(state) = self.management_state() else {
                return Ok(());
            };
            let local_network = state.network();
            let local_root = state.root();
            let mut inputs = Vec::new();
            for &relation in relations {
                let Some(entry) = state
                    .peering_relation(&relation.bytes())
                    .filter(|entry| entry.relation.active_at(wall))
                else {
                    continue;
                };
                if entry.relation.id(local_network, local_root).ok() != Some(relation) {
                    continue;
                }
                let (configured, policy_version) = match state.peering_discovery(&relation.bytes()) {
                    Some(entry) => (
                        if entry.policy.enabled && entry.policy.valid_until > wall {
                            entry.policy.dht
                        } else {
                            DhtMode::Off
                        },
                        entry.policy.version,
                    ),
                    None => (DhtMode::Off, 0),
                };
                inputs.push(RelationDhtInput {
                    relation,
                    local_network,
                    remote_network: entry.relation.remote_network,
                    configured,
                    relation_generation: entry.relation.generation,
                    policy_version,
                });
            }
            inputs
        };

        let previous_effective = self.peering.enforcement.relation_dht_effective.clone();
        let previous_sent: BTreeMap<_, _> = self
            .peering
            .enforcement
            .relation_dht_sent
            .iter()
            .cloned()
            .map(|config| (config.family_key(), config))
            .collect();
        let generations = self.peering_endpoint_generations();
        let native_blocked = self.native_io.native.is_some();
        let mut effective_modes = BTreeMap::new();
        let mut configs = Vec::new();
        let mut processed = BTreeSet::new();

        for input in inputs {
            let relation = input.relation;
            let binding = self.peering.enforcement.relation_dht_bindings.get(&relation).cloned();
            let local_mode = binding.as_ref().map_or(DhtMode::Off, |binding| binding.mode);
            let mut effective = intersect_dht_mode(input.configured, local_mode);
            let mut blocked_reason: Option<&'static str> = None;

            if input.configured == DhtMode::Off && local_mode == DhtMode::Off {
                effective = DhtMode::Off;
            } else if native_blocked {
                blocked_reason = Some("DHT_NATIVE_UNSUPPORTED");
                effective = DhtMode::Off;
            } else if input.configured == DhtMode::Off {
                blocked_reason = Some("DHT_POLICY_DENIED");
                effective = DhtMode::Off;
            } else if local_mode == DhtMode::Off {
                blocked_reason = Some("DHT_LOCAL_OFF");
                effective = DhtMode::Off;
            } else if !self.peering_can_issue_purpose(relation, DELEGATION_PURPOSE_DISCOVERY, wall) {
                blocked_reason = Some("DHT_ISSUER_NOT_DELEGATED");
                effective = DhtMode::Off;
            }

            let mut key = None;
            let mut key_rotated = false;
            let mut key_cache_missed = false;

            if effective != DhtMode::Off
                && let Some(binding) = binding.as_ref()
            {
                let cached = self.peering.enforcement.relation_dht_keys.get(&relation).cloned();
                let mut cache_valid = cached.as_ref().is_some_and(|cached| {
                    cached.key_file == binding.key_file && cached.key_generation == binding.key_generation
                });
                if cache_valid
                    && let Some(cached) = cached.as_ref()
                    && now.saturating_sub(cached.checked_at) >= KEY_FILE_CHECK_MS
                {
                    if super::relation_dht::relation_key_stamp(&binding.key_file)
                        .is_ok_and(|stamp| stamp == cached.stamp)
                    {
                        if let Some(entry) = self.peering.enforcement.relation_dht_keys.get_mut(&relation) {
                            entry.checked_at = now;
                        }
                    } else {
                        cache_valid = false;
                    }
                }
                let loaded = if cache_valid {
                    cached.map(|cached| cached.key)
                } else {
                    key_cache_missed = true;
                    key_rotated = self.peering.enforcement.relation_dht_keys.remove(&relation).is_some();
                    if key_rotated {
                        self.peering_relation_dht_invalidate(relation, false);
                    }
                    match super::relation_dht::load_relation_key_with_stamp(&binding.key_file) {
                        Ok((loaded, stamp)) => {
                            self.peering.enforcement.relation_dht_keys.insert(
                                relation,
                                super::relation_dht::RelationDhtKey {
                                    key_file: binding.key_file.clone(),
                                    key_generation: binding.key_generation,
                                    key: loaded,
                                    stamp,
                                    checked_at: now,
                                },
                            );
                            Some(loaded)
                        }
                        Err(error) => {
                            blocked_reason = Some(relation_key_error_code(&error));
                            effective = DhtMode::Off;
                            None
                        }
                    }
                };
                if let Some(loaded_key) = loaded {
                    key = Some(loaded_key);
                }
            }
            let previous = previous_effective.get(&relation);
            let policy_changed = key_rotated
                || key_cache_missed
                || previous.is_none_or(|old| {
                    old.relation_generation != input.relation_generation
                        || old.policy_version != input.policy_version
                        || old.configured != input.configured
                        || old.local != local_mode
                });
            let allowed = effective;
            let policy_reason = blocked_reason;
            let mut families = [None, None];
            for (index, socket) in binding
                .as_ref()
                .map_or([None, None], |b| [b.ipv4_socket, b.ipv6_socket])
                .into_iter()
                .enumerate()
            {
                let Some(socket) = socket else { continue };
                let ipv6 = index == 1;
                let mut effective = allowed;
                let mut blocked_reason = policy_reason;
                let socket_generation = generations.get(socket).copied().flatten();
                let local_ip = socket_generation.and_then(|generation| {
                    let local = self.transports.udp_local(socket).ok()?;
                    crate::connectivity::runtime::select_source(&[(socket, local, generation)], Some(socket), ipv6).ip()
                });
                if effective != DhtMode::Off && (local_ip.is_none() || socket_generation.is_none()) {
                    effective = DhtMode::Off;
                    blocked_reason = Some("DHT_SOCKET_UNAVAILABLE");
                }
                let mut announce_ready = false;
                let mut announce_external = None;
                let mut announce_deadline = None;
                if effective == DhtMode::Announce {
                    let proof = self.peering_relation_external(socket, now);
                    match proof {
                        Some((external, deadline))
                            if deadline > now && bee_core::native::public_dht_target(external) =>
                        {
                            let deadline_instant = self.relation_dht_deadline_instant(deadline, now);
                            announce_ready = true;
                            announce_external = Some(external);
                            announce_deadline = Some(deadline_instant);
                        }
                        _ => {
                            effective = DhtMode::Lookup;
                            blocked_reason = Some("DHT_WAN_UNVERIFIED");
                        }
                    }
                }

                let candidate_config = if effective != DhtMode::Off {
                    match (binding.as_ref(), local_ip, socket_generation, key) {
                        (Some(binding), Some(local_ip), Some(socket_generation), Some(key)) => {
                            Some(super::relation_dht::RelationDhtBindingConfig {
                                relation,
                                socket,
                                socket_generation,
                                local_ip,
                                local_network: input.local_network,
                                remote_network: input.remote_network,
                                key,
                                key_generation: binding.key_generation,
                                lookup: true,
                                announce: announce_ready && announce_external.is_some(),
                                announce_external,
                                announce_deadline,
                                bootstrap: binding.bootstrap.clone(),
                                key_file: binding.key_file.clone(),
                                input_generation: 0,
                            })
                        }
                        _ => None,
                    }
                } else {
                    None
                };

                let prior = previous.and_then(|entry| entry.families[index]);
                let changed = policy_changed
                    || prior.is_none_or(|old| {
                        old.socket != socket || old.socket_generation != socket_generation || old.effective != effective
                    })
                    || candidate_config.as_ref().is_some_and(|c| {
                        previous_sent
                            .get(&c.family_key())
                            .is_none_or(|old| !old.same_identity(c))
                    });
                let mut generation = prior.map_or(0, |old| old.generation);
                if changed {
                    generation = generation.wrapping_add(1).max(1);
                }
                if let Some(mut config) = candidate_config {
                    config.input_generation = generation;
                    configs.push(config);
                }
                families[index] = Some(super::relation_dht::EffectiveFamily {
                    socket,
                    socket_generation,
                    effective,
                    blocked_reason,
                    generation,
                });
            }
            let effective = families
                .iter()
                .flatten()
                .map(|f| f.effective)
                .max_by_key(|mode| match mode {
                    DhtMode::Off => 0,
                    DhtMode::Lookup => 1,
                    DhtMode::Announce => 2,
                })
                .unwrap_or(DhtMode::Off);
            let mut input_generation = previous.map_or(0, |old| old.input_generation);
            if policy_changed
                || previous.is_some_and(|old| (old.effective == DhtMode::Off) != (effective == DhtMode::Off))
            {
                input_generation = input_generation.wrapping_add(1).max(1);
                self.peering_relation_dht_invalidate(relation, allowed == DhtMode::Off);
            }
            effective_modes.insert(
                relation,
                super::relation_dht::RelationDhtEffective {
                    configured: input.configured,
                    local: local_mode,
                    effective,
                    families,
                    blocked_reason: policy_reason
                        .or_else(|| families.iter().flatten().find_map(|family| family.blocked_reason)),
                    announce_ready: effective == DhtMode::Announce,
                    relation_generation: input.relation_generation,
                    policy_version: input.policy_version,
                    input_generation,
                },
            );
            processed.insert(relation);
        }

        let stale: BTreeSet<PeeringRelationId> = previous_effective
            .keys()
            .copied()
            .chain(previous_sent.keys().map(|key| key.0))
            .chain(self.peering.enforcement.relation_dht_keys.keys().copied())
            .chain(self.peering.enforcement.relation_dht_availability.keys().copied())
            .chain(
                self.peering
                    .enforcement
                    .entry_confirmations
                    .keys()
                    .map(|(relation, _, _)| *relation),
            )
            .filter(|relation| !processed.contains(relation))
            .collect();
        for relation in stale {
            self.peering_relation_dht_invalidate(relation, true);
        }
        self.peering.enforcement.relation_dht_effective = effective_modes;
        configs.sort_by_key(|config| config.relation);

        if configs.is_empty() {
            if let Some(worker) = self.peering.enforcement.relation_dht.take() {
                drop(worker);
            }
            self.peering.enforcement.relation_dht_sent.clear();
            self.peering.enforcement.relation_dht_sent_at = 0;
            self.peering.enforcement.relation_dht_status.clear();
            return Ok(());
        }

        if self.peering.enforcement.relation_dht.is_none() {
            self.peering.enforcement.relation_dht = Some(super::relation_dht::RelationDht::start(
                self.peering.enforcement.relation_dht_quota.clone(),
            )?);
            self.peering.enforcement.relation_dht_sent.clear();
            self.peering.enforcement.relation_dht_sent_at = 0;
        }
        let sent_same = configs.len() == self.peering.enforcement.relation_dht_sent.len()
            && configs.iter().all(|config| {
                self.peering
                    .enforcement
                    .relation_dht_sent
                    .iter()
                    .find(|sent| sent.family_key() == config.family_key())
                    .is_some_and(|sent| sent.same_inputs(config))
            });
        let deadline_changed = configs.iter().any(|config| {
            let previous = self
                .peering
                .enforcement
                .relation_dht_sent
                .iter()
                .find(|sent| sent.family_key() == config.family_key())
                .and_then(|sent| sent.announce_deadline);
            match (config.announce_deadline, previous) {
                (Some(new), Some(old)) if new < old => true,
                (Some(new), Some(old)) => new - old > Duration::from_millis(RELATION_DHT_DEADLINE_SEND_MARGIN_MS),
                (None, None) => false,
                _ => true,
            }
        });
        let mut update_error = None;
        if (!sent_same
            || deadline_changed
            || now.saturating_sub(self.peering.enforcement.relation_dht_sent_at) >= RELATION_DHT_HEARTBEAT_MS)
            && let Some(worker) = &self.peering.enforcement.relation_dht
        {
            match worker.update(configs.clone()) {
                Ok(blocked) => {
                    let next_sent = configs
                        .iter()
                        .filter(|config| !blocked.contains(&config.family_key()))
                        .cloned()
                        .collect();
                    self.peering.enforcement.relation_dht_sent = next_sent;
                    self.peering.enforcement.relation_dht_sent_at = now;
                    if !blocked.is_empty() {
                        update_error = Some(Error::Invalid("PEERING_RELATION_DHT_WORKERS"));
                    }
                }
                Err(error) => update_error = Some(error),
            }
        }

        let (results, statuses) = match self.peering.enforcement.relation_dht.as_ref() {
            Some(worker) => (worker.take_results(), worker.statuses()),
            None => (Vec::new(), BTreeMap::new()),
        };
        self.peering.enforcement.relation_dht_status = statuses;

        if results
            .iter()
            .any(|result| result.error.is_none() && !result.addresses.is_empty())
        {
            let protected = self.peering_dht_protected_addresses();
            let mut batch_started = false;
            for result in results {
                if result.error.is_some() {
                    continue;
                }
                let Some(config) = configs.iter().find(|config| config.family_key() == result.relation) else {
                    continue;
                };
                if result.input_generation != config.input_generation
                    || result.key_generation != config.key_generation
                    || result.socket_generation != config.socket_generation
                    || generations.get(config.socket).copied().flatten() != Some(config.socket_generation)
                {
                    continue;
                }
                let relation = result.relation.0;
                for address in result.addresses {
                    if address.port() == 0 || address.ip().to_canonical() != address.ip() {
                        continue;
                    }
                    // 仅 KRPC 使用发现绑定；与目录提示一样，入口确认走候选所属地址族的 Mesh 出口。
                    let socket = if address.is_ipv4() == config.local_ip.is_ipv4() {
                        config.socket
                    } else if let Some((socket, _)) = self.transports.udp_local_for_family(address.is_ipv6()) {
                        socket
                    } else {
                        continue;
                    };
                    let Some(socket_generation) = generations.get(socket).copied().flatten() else {
                        continue;
                    };
                    let ip = address.ip();
                    if bee_core::routing::reserved_destination(ip) || protected.contains(&ip) {
                        continue;
                    }
                    if !batch_started {
                        self.peering.enforcement.endpoints.begin_dht_batch(wall);
                        batch_started = true;
                    }
                    let _ = self.peering.enforcement.endpoints.add_dht(
                        relation,
                        socket,
                        address,
                        socket_generation,
                        wall.saturating_add(super::relation_dht::RELATION_DHT_HINT_TTL_MS / 1000),
                        wall,
                    );
                }
            }
        }

        // 按位分别记录目录、可发送入口、活动会话、转发路由和 peer candidate 的可用性；
        // 任一位从可用降为不可用就请求一次提前刷新，冷启动由立即执行的首次查询覆盖。
        for relation in configs.iter().map(|c| c.relation).collect::<BTreeSet<_>>() {
            let mut available = 0u8;
            if self.peering_directory_cached(relation, wall).is_some() {
                available |= DHT_AVAILABLE_DIRECTORY;
            }
            if !self
                .peering
                .enforcement
                .endpoints
                .select_sendable(relation, wall, &generations, 1)
                .is_empty()
            {
                available |= DHT_AVAILABLE_SENDABLE;
            }
            if self.peering.enforcement.relation_wire.active_sessions(relation, wall) > 0 {
                available |= DHT_AVAILABLE_SESSION;
            }
            if self
                .peering
                .enforcement
                .relation_wire
                .forward_route_count(relation, wall)
                > 0
            {
                available |= DHT_AVAILABLE_FORWARD;
            }
            if self
                .peering
                .enforcement
                .relation_wire
                .peer_candidate_count(relation, wall)
                > 0
            {
                available |= DHT_AVAILABLE_PEER;
            }
            let previous = self
                .peering
                .enforcement
                .relation_dht_availability
                .insert(relation, available);
            if let Some(previous) = previous
                && availability_dropped(previous, available)
                && let Some(worker) = &self.peering.enforcement.relation_dht
            {
                worker.request_refresh(relation);
            }
        }
        if let Some(error) = update_error {
            return Err(error);
        }
        Ok(())
    }

    /// 发送独立入口确认；确认期限与查询提示期限分开计算。
    pub(crate) fn peering_relation_confirm_tick(
        &mut self,
        relation: PeeringRelationId,
        wall: u64,
        generations: &[Option<u64>],
    ) -> Result<()> {
        let effective = self.peering.enforcement.relation_dht_effective.get(&relation).copied();
        let binding = self.peering.enforcement.relation_dht_bindings.get(&relation).cloned();
        let cached = self.peering.enforcement.relation_dht_keys.get(&relation).cloned();
        self.peering
            .enforcement
            .entry_confirmations
            .retain(|(pending_relation, socket, _), pending| {
                if pending.expires_at <= wall {
                    return false;
                }
                if *pending_relation != relation {
                    return true;
                }
                let Some(effective) = effective else {
                    return false;
                };
                if effective.effective == DhtMode::Off
                    || pending.input_generation != effective.input_generation
                    || generations.get(*socket).copied().flatten() != Some(pending.socket_generation)
                {
                    return false;
                }
                let Some(binding) = binding.as_ref() else {
                    return false;
                };
                if binding.mode == DhtMode::Off || pending.key_generation != binding.key_generation {
                    return false;
                }
                let Some(cached) = cached.as_ref() else {
                    return false;
                };
                cached.key_file == binding.key_file
                    && cached.key_generation == binding.key_generation
                    && cached.key_generation == pending.key_generation
            });
        let Some(effective) = effective else {
            return Ok(());
        };
        if effective.effective == DhtMode::Off {
            return Ok(());
        }
        let Some(binding) = binding else {
            return Ok(());
        };
        if binding.mode == DhtMode::Off {
            return Ok(());
        }
        let Some(cached) = cached else {
            return Ok(());
        };
        if cached.key_file != binding.key_file || cached.key_generation != binding.key_generation {
            return Ok(());
        }
        let key = cached.key;
        let key_generation = binding.key_generation;
        let Some(remote_network) = self.management_state().and_then(|state| {
            state
                .peering_relation(&relation.bytes())
                .filter(|entry| entry.relation.active_at(wall))
                .map(|entry| entry.relation.remote_network)
        }) else {
            return Ok(());
        };
        let tag = super::relation_dht::relation_dht_tag(&key, relation, remote_network, key_generation);
        let candidates =
            self.peering
                .enforcement
                .endpoints
                .select_unconfirmed(relation, wall, generations, ENTRY_CONFIRM_BATCH);
        for (socket, address) in candidates {
            if self
                .peering
                .enforcement
                .entry_confirmations
                .contains_key(&(relation, socket, address))
            {
                continue;
            }
            let pending_relation = self
                .peering
                .enforcement
                .entry_confirmations
                .keys()
                .filter(|key| key.0 == relation)
                .count();
            if pending_relation >= ENTRY_CONFIRM_RELATION_LIMIT
                || self.peering.enforcement.entry_confirmations.len() >= ENTRY_CONFIRM_PENDING_LIMIT
            {
                break;
            }
            let Some(socket_generation) = generations.get(socket).copied().flatten() else {
                continue;
            };
            let nonce = bee_core::random::<16>()?;
            let request = super::relation_dht::EntryConfirmRequest::new(tag, nonce);
            let encoded = request.encode();
            let sent = self.send_udp_checked(socket, None, address, &encoded);
            self.peering
                .enforcement
                .endpoints
                .note_confirm_sent(relation, socket, address, wall);
            match sent {
                Ok(length) if length == encoded.len() => {}
                _ => continue,
            }
            self.peering.enforcement.entry_confirmations.insert(
                (relation, socket, address),
                super::relation_dht::EntryConfirmation {
                    tag,
                    nonce,
                    key_generation,
                    socket_generation,
                    input_generation: effective.input_generation,
                    expires_at: wall.saturating_add(ENTRY_CONFIRM_TTL_SECS),
                },
            );
        }
        Ok(())
    }

    pub(crate) fn peering_entry_confirm_datagram(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if bytes.starts_with(b"PEV1") {
            let request = super::relation_dht::EntryConfirmRequest::decode(bytes)?;
            if request.tag == [0u8; 8] {
                return Ok(());
            }
            let Some((external, expires)) = self.peering_relation_external(socket_index, now) else {
                return Ok(());
            };
            if expires <= now
                || !bee_core::native::public_dht_target(external)
                || external.is_ipv6() != address.is_ipv6()
            {
                return Ok(());
            }
            let reply = {
                let Some(state) = self.management_state() else {
                    return Ok(());
                };
                let local_network = state.network();
                let local_root = state.root();
                let mut key = None;
                for (&relation, binding) in &self.peering.enforcement.relation_dht_bindings {
                    let selected = if address.is_ipv6() {
                        binding.ipv6_socket
                    } else {
                        binding.ipv4_socket
                    };
                    if selected != Some(socket_index) || binding.mode != DhtMode::Announce {
                        continue;
                    }
                    let Some(entry) = state
                        .peering_relation(&relation.bytes())
                        .filter(|entry| entry.relation.active_at(wall))
                    else {
                        continue;
                    };
                    if entry.relation.id(local_network, local_root).ok() != Some(relation) {
                        continue;
                    }
                    let Some(policy) = state
                        .peering_discovery(&relation.bytes())
                        .filter(|entry| entry.policy.enabled && entry.policy.valid_until > wall)
                        .map(|entry| &entry.policy)
                    else {
                        continue;
                    };
                    if policy.dht != DhtMode::Announce {
                        continue;
                    }
                    if !self.peering_can_issue_purpose(relation, DELEGATION_PURPOSE_DISCOVERY, wall) {
                        continue;
                    }
                    let Some(cached) = self.peering.enforcement.relation_dht_keys.get(&relation) else {
                        continue;
                    };
                    if cached.key_file != binding.key_file || cached.key_generation != binding.key_generation {
                        continue;
                    }
                    if super::relation_dht::relation_dht_tag(
                        &cached.key,
                        relation,
                        local_network,
                        binding.key_generation,
                    ) == request.tag
                    {
                        key = Some(cached.key);
                        break;
                    }
                }
                key.map(|key| request.reply(&key).encode())
            };
            let Some(encoded) = reply else {
                return Ok(());
            };
            if self.send_udp_checked(socket_index, None, address, &encoded)? != encoded.len() {
                return Err(Error::Invalid("ENTRY_CONFIRM_REPLY_SHORT_WRITE"));
            }
            return Ok(());
        }
        if bytes.starts_with(b"PER1") {
            let reply = super::relation_dht::EntryConfirmReply::decode(bytes)?;
            let socket_generation = self
                .transports
                .sockets
                .get(socket_index)
                .map(|socket| socket.generation());
            let matched = {
                let mut matched = None;
                for ((relation, socket, pending_address), pending) in &self.peering.enforcement.entry_confirmations {
                    if *socket != socket_index
                        || *pending_address != address
                        || pending.expires_at <= wall
                        || pending.tag != reply.tag
                        || socket_generation != Some(pending.socket_generation)
                    {
                        continue;
                    }
                    let Some(effective) = self.peering.enforcement.relation_dht_effective.get(relation) else {
                        continue;
                    };
                    if effective.effective == DhtMode::Off || effective.input_generation != pending.input_generation {
                        continue;
                    }
                    let Some(binding) = self.peering.enforcement.relation_dht_bindings.get(relation) else {
                        continue;
                    };
                    if binding.mode == DhtMode::Off || pending.key_generation != binding.key_generation {
                        continue;
                    }
                    let Some(cached) = self.peering.enforcement.relation_dht_keys.get(relation) else {
                        continue;
                    };
                    if cached.key_file != binding.key_file
                        || cached.key_generation != binding.key_generation
                        || cached.key_generation != pending.key_generation
                    {
                        continue;
                    }
                    let request = super::relation_dht::EntryConfirmRequest::new(pending.tag, pending.nonce);
                    if reply.verify_for(&cached.key, &request) {
                        matched = Some(*relation);
                        break;
                    }
                }
                matched
            };
            let Some(relation) = matched else {
                return Ok(());
            };
            let stale_policy = {
                let Some(state) = self.management_state() else {
                    return Ok(());
                };
                let Some(entry) = state
                    .peering_relation(&relation.bytes())
                    .filter(|entry| entry.relation.active_at(wall))
                else {
                    return Ok(());
                };
                let Some(effective) = self.peering.enforcement.relation_dht_effective.get(&relation) else {
                    return Ok(());
                };
                let policy_version = state
                    .peering_discovery(&relation.bytes())
                    .map_or(0, |entry| entry.policy.version);
                effective.effective == DhtMode::Off
                    || effective.relation_generation != entry.relation.generation
                    || effective.policy_version != policy_version
            };
            if stale_policy {
                self.peering
                    .enforcement
                    .entry_confirmations
                    .remove(&(relation, socket_index, address));
                return Ok(());
            }
            let current_tag = {
                let Some(state) = self.management_state() else {
                    return Ok(());
                };
                let Some(entry) = state
                    .peering_relation(&relation.bytes())
                    .filter(|entry| entry.relation.active_at(wall))
                else {
                    return Ok(());
                };
                let Some(cached) = self.peering.enforcement.relation_dht_keys.get(&relation) else {
                    return Ok(());
                };
                let Some(pending) =
                    self.peering
                        .enforcement
                        .entry_confirmations
                        .get(&(relation, socket_index, address))
                else {
                    return Ok(());
                };
                super::relation_dht::relation_dht_tag(
                    &cached.key,
                    relation,
                    entry.relation.remote_network,
                    pending.key_generation,
                ) == pending.tag
            };
            if !current_tag {
                self.peering
                    .enforcement
                    .entry_confirmations
                    .remove(&(relation, socket_index, address));
                return Ok(());
            }
            self.peering
                .enforcement
                .entry_confirmations
                .remove(&(relation, socket_index, address));
            let Some(generation) = socket_generation else {
                return Ok(());
            };
            if self
                .peering
                .enforcement
                .endpoints
                .confirm(relation, socket_index, address, generation, wall)
            {
                self.peering.enforcement.directory_refreshed.remove(&relation);
            }
            return Ok(());
        }
        Ok(())
    }

    fn peering_dht_protected_addresses(&self) -> BTreeSet<IpAddr> {
        let mut addresses = BTreeSet::new();
        #[cfg(target_os = "linux")]
        if let Ok(endpoints) = self.host_endpoints() {
            addresses.extend(endpoints);
        }
        for socket in &self.transports.sockets {
            if let Ok(local) = socket.local_addr() {
                addresses.insert(local.ip());
            }
        }
        for neighbor in self.transports.neighbors.values() {
            addresses.extend(neighbor.configured.iter().map(|address| address.ip()));
            addresses.extend(neighbor.endpoints.iter().map(|address| address.ip()));
            addresses.extend(neighbor.validated.keys().map(|(_, address)| address.ip()));
        }
        for ((_, address), edge) in &self.transports.tcp {
            addresses.insert(address.ip());
            if let Ok(local) = edge.carrier.local_addr() {
                addresses.insert(local.ip());
            }
            if let Ok(peer) = edge.carrier.peer_addr() {
                addresses.insert(peer.ip());
            }
        }
        addresses.extend(self.candidates.values().map(|(address, _)| address.ip()));
        addresses.extend(self.transports.rebind_tuples.keys().map(|(_, address)| address.ip()));
        addresses.extend(self.transports.rebind_selected.values().map(|address| address.ip()));
        if let Some(state) = self.management_state() {
            addresses.extend(state.claims().into_iter().map(|claim| claim.address));
        }
        if let Some(view) = self.address_view() {
            addresses.extend(view.entries.into_iter().map(|entry| entry.address));
        }
        addresses
    }

    /// 返回本机指定 socket 当前可用的外部 Mesh 入口及本地单调期限。
    pub(crate) fn peering_relation_external(&mut self, socket: usize, now: u64) -> Option<(SocketAddr, u64)> {
        if self.native_io.native.is_some() {
            return None;
        }
        let local = self.transports.udp_local(socket).ok()?;
        let generation = self.transports.sockets.get(socket)?.generation();
        #[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
        if let Some(observation) = self.port_mapping_observation()
            && observation.socket == socket
            && SocketAddr::V4(observation.local) == local
            && observation.validation_deadline_ms > now
            && bee_core::native::public_dht_target(SocketAddr::V4(observation.external))
        {
            return Some((SocketAddr::V4(observation.external), observation.validation_deadline_ms));
        }
        let observations = self
            .stun_observations(now)
            .into_iter()
            .filter(|fact| {
                fact.socket as usize == socket
                    && fact.generation == generation
                    && fact.local_addr == local
                    && fact.expires_at > now
            })
            .collect::<Vec<_>>();
        let external = crate::stun::consistent_mapping(&observations)?;
        if external.is_ipv4() != local.is_ipv4()
            || external.port() != local.port()
            || !bee_core::native::public_dht_target(external)
        {
            return None;
        }
        let deadline = observations.iter().map(|fact| fact.expires_at).min()?;
        Some((external, deadline))
    }
}
