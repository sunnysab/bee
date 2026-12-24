//! 跨网关系公共 Mainline DHT 后台工作线程与入口确认线格式。
//!
//! 每条关系拥有独立的 DHT 后端实例和引导绑定；节点线程只提交配置与读取状态，
//! 所有引导解析、查询、公告与关闭都在工作线程完成。密钥不进入 Debug、错误或状态。

use crate::connectivity::dht::{DhtBackend, MAX_BOOTSTRAP};
use bee_core::{
    DecodeError, DhtError, Error, NetworkId, Result, RpcFailure, management::DhtMode,
    peering::authorization::PeeringRelationId, transport::is_unicast_target,
};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::{
    collections::BTreeMap,
    io::Read,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

/// 查询周期。
pub(crate) const RELATION_DHT_LOOKUP_MS: u64 = 10_000;
/// 公告成功后再次续期的间隔。
pub(crate) const RELATION_DHT_ANNOUNCE_RENEW_MS: u64 = 60_000;
/// 外部入口变化后的合并窗口。
pub(crate) const RELATION_DHT_CHANGE_COALESCE_MS: u64 = 5_000;
/// 查询提示在节点侧建议的短期有效时间。
pub(crate) const RELATION_DHT_HINT_TTL_MS: u64 = 60_000;

const RELATION_DHT_RETRY_MS: u64 = 5_000;
const RELATION_DHT_ANNOUNCE_BACKOFF_MS: u64 = 5_000;
const RELATION_DHT_RESULTS_LIMIT: usize = 64;

const ENTRY_KEY_DOMAIN: &[u8] = b"bee-peering-entry-v1\0";
const ENTRY_TAG_DOMAIN: &[u8] = b"bee-peering-entry-tag-v1\0";
const ENTRY_REPLY_DOMAIN: &[u8] = b"bee-peering-entry-reply-v1\0";
const ENTRY_REQUEST_MAGIC: &[u8; 4] = b"PEV1";
const ENTRY_REPLY_MAGIC: &[u8; 4] = b"PER1";
pub(crate) const ENTRY_CONFIRM_REQUEST_LEN: usize = 28;
pub(crate) const ENTRY_CONFIRM_REPLY_LEN: usize = 60;

type HmacSha256 = Hmac<Sha256>;

/// 单条关系的一次输入绑定；密钥不实现 Debug 或序列化。
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RelationDhtBindingConfig {
    pub(crate) relation: PeeringRelationId,
    pub(crate) socket: usize,
    pub(crate) local_ip: Ipv4Addr,
    pub(crate) local_network: NetworkId,
    pub(crate) remote_network: NetworkId,
    pub(crate) key: [u8; 32],
    pub(crate) key_generation: u64,
    pub(crate) lookup: bool,
    pub(crate) announce: bool,
    pub(crate) announce_external: Option<SocketAddrV4>,
    pub(crate) announce_ttl_ms: u64,
    pub(crate) bootstrap: Vec<String>,
}

/// 一次查询的结果；输入代次变化后不会被投递。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RelationLookupResult {
    pub(crate) relation: PeeringRelationId,
    pub(crate) key_generation: u64,
    pub(crate) addresses: Vec<SocketAddrV4>,
    pub(crate) error: Option<&'static str>,
}

/// 已加载的关系发现密钥缓存；密钥不实现 Debug。
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RelationDhtKey {
    pub(crate) key_file: PathBuf,
    pub(crate) key_generation: u64,
    pub(crate) key: [u8; 32],
}

/// 治理策略与本地绑定取交集后的有效模式及阻断原因。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RelationDhtEffective {
    pub(crate) configured: DhtMode,
    pub(crate) local: DhtMode,
    pub(crate) effective: DhtMode,
    pub(crate) blocked_reason: Option<&'static str>,
    pub(crate) announce_ready: bool,
}

/// 一条待确认的 DHT 入口探测；`expires_at` 为 wall 秒。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EntryConfirmation {
    pub(crate) tag: [u8; 8],
    pub(crate) nonce: [u8; 16],
    pub(crate) key_generation: u64,
    pub(crate) expires_at: u64,
}

/// 状态快照；不包含密钥或完整发现索引。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RelationDhtStatus {
    pub(crate) relation: PeeringRelationId,
    pub(crate) bootstrap_ready: bool,
    pub(crate) last_lookup_age_ms: Option<u64>,
    pub(crate) last_lookup_error: Option<&'static str>,
    pub(crate) lookup_results: u32,
    pub(crate) last_announce_age_ms: Option<u64>,
    pub(crate) last_announce_error: Option<&'static str>,
    pub(crate) announced_external: Option<SocketAddrV4>,
    pub(crate) announce_renewals: u32,
}

struct Shared {
    state: Mutex<SharedState>,
    wake: Condvar,
    stopping: Arc<AtomicBool>,
    generation: Arc<AtomicU64>,
}

#[derive(Default)]
struct SharedState {
    configs: Vec<RelationDhtBindingConfig>,
    generation: u64,
    heartbeat: u64,
    arrival: Option<Instant>,
    stop: bool,
    results: Vec<RelationLookupResult>,
    statuses: BTreeMap<PeeringRelationId, LiveStatus>,
    active_backends: Vec<Arc<DhtBackend>>,
}

#[derive(Clone, Default)]
struct LiveStatus {
    bootstrap_ready: bool,
    last_lookup: Option<Instant>,
    last_lookup_error: Option<&'static str>,
    lookup_results: u32,
    last_announce: Option<Instant>,
    last_announce_error: Option<&'static str>,
    announced_external: Option<SocketAddrV4>,
    announce_renewals: u32,
}

struct Slot {
    config: RelationDhtBindingConfig,
    input_arrived: Instant,
    backend: Option<Arc<DhtBackend>>,
    bootstrap: Option<Vec<SocketAddrV4>>,
    prepare_attempt: Option<Instant>,
    prepare_error: Option<&'static str>,
    next_lookup: Instant,
    last_lookup: Option<Instant>,
    last_lookup_error: Option<&'static str>,
    lookup_results: u32,
    next_announce: Option<Instant>,
    last_announce: Option<Instant>,
    last_announce_error: Option<&'static str>,
    announced_external: Option<SocketAddrV4>,
    announce_renewals: u32,
    announce_permit: Arc<AtomicBool>,
}

impl Slot {
    fn new(config: RelationDhtBindingConfig, now: Instant) -> Self {
        let key_ok = key_valid(&config);
        let lookup_error = (config.lookup && !key_ok).then_some("DHT_KEY_INVALID");
        let announce_error = (config.announce && !key_ok).then_some("DHT_KEY_INVALID");
        Self {
            config,
            input_arrived: now,
            backend: None,
            bootstrap: None,
            prepare_attempt: None,
            prepare_error: None,
            next_lookup: now,
            last_lookup: None,
            last_lookup_error: lookup_error,
            lookup_results: 0,
            next_announce: None,
            last_announce: None,
            last_announce_error: announce_error,
            announced_external: None,
            announce_renewals: 0,
            announce_permit: Arc::new(AtomicBool::new(false)),
        }
    }
}

#[derive(Clone, Copy)]
enum Action {
    Prepare(PeeringRelationId),
    Lookup(PeeringRelationId),
    Announce(PeeringRelationId),
}

struct Plan {
    action: Option<Action>,
    deadline: Option<Instant>,
}

/// 关系 DHT 后台工作句柄。
pub(crate) struct RelationDht {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl RelationDht {
    pub(crate) fn start() -> Result<Self> {
        let shared = Arc::new(Shared {
            state: Mutex::new(SharedState::default()),
            wake: Condvar::new(),
            stopping: Arc::new(AtomicBool::new(false)),
            generation: Arc::new(AtomicU64::new(0)),
        });
        let worker_shared = Arc::clone(&shared);
        let thread = std::thread::Builder::new()
            .name("bee-relation-dht".into())
            .spawn(move || run_worker(worker_shared))
            .map_err(Error::Io)?;
        Ok(Self {
            shared,
            thread: Some(thread),
        })
    }

    /// 提交当前绑定集合并刷新输入到达心跳。
    ///
    /// 输入完全相同时只刷新到达时间与心跳，不 bump 代次、不清结果也不重启后端；
    /// 只有配置变化才换代、清结果并更新槽位计划。
    pub(crate) fn update(&self, configs: Vec<RelationDhtBindingConfig>) {
        let mut state = lock(&self.shared.state);
        state.arrival = Some(Instant::now());
        state.heartbeat = state.heartbeat.wrapping_add(1);
        if state.configs != configs {
            state.configs = configs;
            state.generation = state.generation.wrapping_add(1);
            state.results.clear();
            self.shared.generation.store(state.generation, Ordering::Release);
        }
        self.shared.wake.notify_all();
    }

    pub(crate) fn take_results(&self) -> Vec<RelationLookupResult> {
        std::mem::take(&mut lock(&self.shared.state).results)
    }

    pub(crate) fn statuses(&self) -> BTreeMap<PeeringRelationId, RelationDhtStatus> {
        let state = lock(&self.shared.state);
        let now = Instant::now();
        let mut out = BTreeMap::new();
        for config in &state.configs {
            let live = state.statuses.get(&config.relation).cloned().unwrap_or_default();
            out.entry(config.relation).or_insert_with(|| RelationDhtStatus {
                relation: config.relation,
                bootstrap_ready: live.bootstrap_ready,
                last_lookup_age_ms: live.last_lookup.map(|at| age_ms(now, at)),
                last_lookup_error: live.last_lookup_error,
                lookup_results: live.lookup_results,
                last_announce_age_ms: live.last_announce.map(|at| age_ms(now, at)),
                last_announce_error: live.last_announce_error,
                announced_external: live.announced_external,
                announce_renewals: live.announce_renewals,
            });
        }
        out
    }

    pub(crate) fn stop(&mut self) {
        self.shared.stopping.store(true, Ordering::Release);
        let backends = {
            let mut state = lock(&self.shared.state);
            state.stop = true;
            self.shared.wake.notify_all();
            state.active_backends.clone()
        };
        for backend in backends {
            let _ = backend.request_stop();
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for RelationDht {
    fn drop(&mut self) {
        self.stop();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn age_ms(now: Instant, then: Instant) -> u64 {
    u64::try_from(now.saturating_duration_since(then).as_millis()).unwrap_or(u64::MAX)
}

fn run_worker(shared: Arc<Shared>) {
    let mut applied_generation = 0u64;
    let mut applied_heartbeat = 0u64;
    let mut slots: BTreeMap<PeeringRelationId, Slot> = BTreeMap::new();
    loop {
        if shared.stopping.load(Ordering::Acquire) {
            break;
        }
        let pending = {
            let state = lock(&shared.state);
            if state.stop || shared.stopping.load(Ordering::Acquire) {
                break;
            }
            if state.generation != applied_generation {
                Some((
                    Some(state.generation),
                    state.heartbeat,
                    state.configs.clone(),
                    state.arrival.unwrap_or_else(Instant::now),
                ))
            } else if state.heartbeat != applied_heartbeat {
                Some((
                    None,
                    state.heartbeat,
                    Vec::new(),
                    state.arrival.unwrap_or_else(Instant::now),
                ))
            } else {
                None
            }
        };
        if let Some((generation, heartbeat, configs, arrival)) = pending {
            if let Some(generation) = generation {
                apply_configs(&mut slots, configs, arrival);
                applied_generation = generation;
            }
            for slot in slots.values_mut() {
                slot.input_arrived = arrival;
            }
            applied_heartbeat = heartbeat;
            if shared.generation.load(Ordering::Acquire) == applied_generation {
                sync_shared(&shared, &slots);
            }
            continue;
        }
        let now = Instant::now();
        let plan = plan_actions(&slots, now);
        if let Some(action) = plan.action {
            match action {
                Action::Prepare(relation) => prepare_slot(&shared, &mut slots, relation, applied_generation),
                Action::Lookup(relation) => lookup_slot(&shared, &mut slots, relation, applied_generation),
                Action::Announce(relation) => announce_slot(&shared, &mut slots, relation, applied_generation),
            }
            if shared.stopping.load(Ordering::Acquire) {
                break;
            }
            if shared.generation.load(Ordering::Acquire) == applied_generation {
                sync_shared(&shared, &slots);
            }
            continue;
        }
        if wait_for_wake(&shared, applied_generation, applied_heartbeat, plan.deadline) {
            break;
        }
    }
    for slot in slots.values() {
        if let Some(backend) = &slot.backend {
            close_backend(backend);
        }
    }
    let mut state = lock(&shared.state);
    state.statuses.clear();
    state.active_backends.clear();
}

fn plan_actions(slots: &BTreeMap<PeeringRelationId, Slot>, now: Instant) -> Plan {
    let mut selected: Option<(Instant, Action)> = None;
    let mut deadline: Option<Instant> = None;
    let mut offer = |due: Instant, action: Action| {
        if due <= now {
            if selected.is_none_or(|(at, _)| due < at) {
                selected = Some((due, action));
            }
        } else if deadline.is_none_or(|at| due < at) {
            deadline = Some(due);
        }
    };
    for (&relation, slot) in slots {
        let config = &slot.config;
        let valid = key_valid(config);
        let wants_lookup = config.lookup && valid;
        let wants_announce = announce_configured(config) && valid;
        if !wants_lookup && !wants_announce {
            continue;
        }
        if slot.backend.is_none() {
            let prepare_due = match slot.prepare_attempt {
                Some(at) => at + Duration::from_millis(RELATION_DHT_RETRY_MS),
                None => now,
            };
            offer(prepare_due, Action::Prepare(relation));
            // A lookup is only reported as unavailable after a prepare attempt failed; before the
            // first attempt there is no error to deliver and the actor is still being prepared.
            if wants_lookup && slot.prepare_error.is_some() {
                offer(slot.next_lookup, Action::Lookup(relation));
            }
            continue;
        }
        if wants_announce {
            let expires = slot.input_arrived + Duration::from_millis(config.announce_ttl_ms);
            let due = slot.next_announce.unwrap_or(now);
            if now < expires && due < expires {
                offer(due, Action::Announce(relation));
            }
        }
        if wants_lookup {
            offer(slot.next_lookup, Action::Lookup(relation));
        }
    }
    Plan {
        action: selected.map(|(_, action)| action),
        deadline,
    }
}

fn wait_for_wake(shared: &Shared, applied_generation: u64, applied_heartbeat: u64, deadline: Option<Instant>) -> bool {
    let mut state = lock(&shared.state);
    loop {
        if state.stop || shared.stopping.load(Ordering::Acquire) {
            return true;
        }
        if state.generation != applied_generation || state.heartbeat != applied_heartbeat {
            return false;
        }
        state = match deadline {
            Some(deadline) => {
                let now = Instant::now();
                if now >= deadline {
                    return false;
                }
                match shared.wake.wait_timeout(state, deadline.saturating_duration_since(now)) {
                    Ok((guard, _)) => guard,
                    Err(poisoned) => poisoned.into_inner().0,
                }
            }
            None => shared.wake.wait(state).unwrap_or_else(|poisoned| poisoned.into_inner()),
        };
    }
}

fn apply_configs(
    slots: &mut BTreeMap<PeeringRelationId, Slot>,
    configs: Vec<RelationDhtBindingConfig>,
    arrival: Instant,
) {
    let mut desired = BTreeMap::new();
    for config in configs {
        desired.insert(config.relation, config);
    }
    let removed: Vec<_> = slots
        .keys()
        .copied()
        .filter(|relation| !desired.contains_key(relation))
        .collect();
    for relation in removed {
        if let Some(slot) = slots.remove(&relation)
            && let Some(backend) = &slot.backend
        {
            close_backend(backend);
        }
    }
    for (relation, config) in desired {
        match slots.get_mut(&relation) {
            Some(slot) => update_slot(slot, config, arrival),
            None => {
                slots.insert(relation, Slot::new(config, arrival));
            }
        }
    }
}

fn update_slot(slot: &mut Slot, config: RelationDhtBindingConfig, arrival: Instant) {
    let old = &slot.config;
    let old_active = task_active(old);
    let new_active = task_active(&config);
    let old_announce = announce_configured(old) && key_valid(old);
    let backend_restart = old.socket != config.socket
        || old.local_ip != config.local_ip
        || old.bootstrap != config.bootstrap
        || old_active != new_active;
    let key_changed = old.key != config.key || old.key_generation != config.key_generation;
    let lookup_changed = old.lookup != config.lookup || key_changed || old.remote_network != config.remote_network;
    let announce_changed = old.announce != config.announce
        || old.local_network != config.local_network
        || old.announce_external != config.announce_external
        || old.announce_ttl_ms != config.announce_ttl_ms
        || key_changed;
    let external_changed =
        old.announce_external != config.announce_external || old.local_network != config.local_network || key_changed;
    let reset_announced = key_changed || old.local_network != config.local_network;
    slot.config = config;
    slot.input_arrived = arrival;
    let config = &slot.config;
    let key_ok = key_valid(config);
    if backend_restart {
        if let Some(backend) = slot.backend.take() {
            close_backend(&backend);
        }
        slot.bootstrap = None;
        slot.prepare_attempt = None;
        slot.prepare_error = None;
    }
    if backend_restart || key_changed {
        slot.next_lookup = arrival;
        slot.last_lookup_error = None;
        slot.last_announce_error = None;
        slot.next_announce = None;
    } else if lookup_changed {
        slot.next_lookup = arrival;
        if config.lookup {
            slot.last_lookup_error = None;
        }
    }
    if !config.lookup {
        slot.last_lookup_error = None;
    }
    if !config.announce {
        slot.last_announce_error = None;
    }
    if external_changed {
        slot.last_announce_error = None;
    }
    if config.lookup && !key_ok {
        slot.last_lookup_error = Some("DHT_KEY_INVALID");
    }
    if config.announce && !key_ok {
        slot.last_announce_error = Some("DHT_KEY_INVALID");
    }
    let announce_now = announce_configured(config) && key_ok;
    if !announce_now {
        slot.next_announce = None;
    } else if !old_announce || external_changed || announce_changed || backend_restart || slot.next_announce.is_none() {
        let expires = arrival + Duration::from_millis(config.announce_ttl_ms);
        slot.next_announce = Some(coalesce_due(arrival, slot.last_announce, expires));
    }
    if reset_announced {
        slot.announced_external = None;
        slot.announce_renewals = 0;
    }
}

fn coalesce_due(now: Instant, last_announce: Option<Instant>, expires: Instant) -> Instant {
    let mut due = now;
    if let Some(last) = last_announce {
        let coalesced = last + Duration::from_millis(RELATION_DHT_CHANGE_COALESCE_MS);
        if coalesced > now {
            due = coalesced;
        }
    }
    if due >= expires { now } else { due }
}

fn prepare_slot(
    shared: &Shared,
    slots: &mut BTreeMap<PeeringRelationId, Slot>,
    relation: PeeringRelationId,
    generation: u64,
) {
    let Some(slot) = slots.get_mut(&relation) else {
        return;
    };
    slot.prepare_attempt = Some(Instant::now());
    slot.prepare_error = None;
    if !task_active(&slot.config) {
        return;
    }
    if slot.bootstrap.is_none() {
        match resolve_bootstrap(&slot.config.bootstrap) {
            Ok(bootstrap) => slot.bootstrap = Some(bootstrap),
            Err(error) => {
                let code = error_code(&error);
                let state = lock(&shared.state);
                if state.stop || state.generation != generation || shared.stopping.load(Ordering::Acquire) {
                    return;
                }
                slot.prepare_error = Some(code);
                if slot.config.lookup && key_valid(&slot.config) {
                    slot.last_lookup_error = Some(code);
                }
                if slot.config.announce && key_valid(&slot.config) && slot.config.announce_external.is_some() {
                    slot.last_announce_error = Some(code);
                }
                return;
            }
        }
    }
    {
        let state = lock(&shared.state);
        if state.stop || state.generation != generation || shared.stopping.load(Ordering::Acquire) {
            return;
        }
    }
    let Some(bootstrap) = slot.bootstrap.clone() else {
        return;
    };
    let local_ip = slot.config.local_ip;
    match DhtBackend::open(local_ip, &bootstrap) {
        Ok(backend) => {
            let backend = Arc::new(backend);
            let current = {
                let state = lock(&shared.state);
                !state.stop && state.generation == generation && !shared.stopping.load(Ordering::Acquire)
            };
            if !current {
                close_backend(&backend);
                return;
            }
            slot.backend = Some(backend);
            slot.prepare_attempt = None;
            slot.prepare_error = None;
            slot.next_lookup = Instant::now();
            slot.last_lookup_error = None;
            slot.last_announce_error = None;
            if announce_configured(&slot.config) && key_valid(&slot.config) {
                if slot.next_announce.is_none() {
                    slot.next_announce = Some(Instant::now());
                }
            } else {
                slot.next_announce = None;
            }
        }
        Err(error) => {
            let code = error_code(&error);
            let state = lock(&shared.state);
            if state.stop || state.generation != generation || shared.stopping.load(Ordering::Acquire) {
                return;
            }
            slot.prepare_error = Some(code);
            if slot.config.lookup && key_valid(&slot.config) {
                slot.last_lookup_error = Some(code);
            }
            if slot.config.announce && key_valid(&slot.config) && slot.config.announce_external.is_some() {
                slot.last_announce_error = Some(code);
            }
        }
    }
}

fn lookup_slot(
    shared: &Shared,
    slots: &mut BTreeMap<PeeringRelationId, Slot>,
    relation: PeeringRelationId,
    generation: u64,
) {
    let Some(slot) = slots.get_mut(&relation) else {
        return;
    };
    let relation_id = slot.config.relation;
    let key_generation = slot.config.key_generation;
    if !slot.config.lookup || !key_valid(&slot.config) {
        return;
    }
    let Some(backend) = slot.backend.clone() else {
        let code = slot.prepare_error.unwrap_or("DHT_BOOTSTRAP_UNRESOLVED");
        let now = Instant::now();
        let mut state = lock(&shared.state);
        if state.stop || state.generation != generation || shared.stopping.load(Ordering::Acquire) {
            return;
        }
        slot.last_lookup = Some(now);
        slot.last_lookup_error = Some(code);
        slot.next_lookup = now + Duration::from_millis(RELATION_DHT_LOOKUP_MS);
        push_result_locked(
            &mut state,
            RelationLookupResult {
                relation: relation_id,
                key_generation,
                addresses: Vec::new(),
                error: Some(code),
            },
        );
        return;
    };
    let key = relation_dht_key(
        &slot.config.key,
        relation_id,
        slot.config.remote_network,
        key_generation,
    );
    let outcome = backend.lookup(key);
    if shared.stopping.load(Ordering::Acquire) {
        return;
    }
    let now = Instant::now();
    let mut state = lock(&shared.state);
    if state.stop || state.generation != generation {
        return;
    }
    let (addresses, error) = match outcome {
        Ok(addresses) => {
            slot.last_lookup = Some(now);
            slot.last_lookup_error = None;
            slot.lookup_results = slot.lookup_results.saturating_add(1);
            slot.next_lookup = now + Duration::from_millis(RELATION_DHT_LOOKUP_MS);
            (addresses, None)
        }
        Err(error) => {
            let code = error_code(&error);
            slot.last_lookup = Some(now);
            slot.last_lookup_error = Some(code);
            slot.next_lookup = now + Duration::from_millis(RELATION_DHT_LOOKUP_MS);
            (Vec::new(), Some(code))
        }
    };
    push_result_locked(
        &mut state,
        RelationLookupResult {
            relation: relation_id,
            key_generation,
            addresses,
            error,
        },
    );
}

fn announce_slot(
    shared: &Shared,
    slots: &mut BTreeMap<PeeringRelationId, Slot>,
    relation: PeeringRelationId,
    generation: u64,
) {
    let Some(slot) = slots.get_mut(&relation) else {
        return;
    };
    if shared.generation.load(Ordering::Acquire) != generation {
        return;
    }
    let Some(external) = slot.config.announce_external else {
        return;
    };
    if !slot.config.announce || !key_valid(&slot.config) || slot.config.announce_ttl_ms == 0 {
        return;
    }
    let Some(backend) = slot.backend.clone() else {
        return;
    };
    let key = relation_dht_key(
        &slot.config.key,
        relation,
        slot.config.local_network,
        slot.config.key_generation,
    );
    let expires = slot.input_arrived + Duration::from_millis(slot.config.announce_ttl_ms);
    if Instant::now() >= expires {
        return;
    }
    let permit = Arc::clone(&slot.announce_permit);
    let guard_permit = Arc::clone(&permit);
    let stopping = Arc::clone(&shared.stopping);
    let generation_atom = Arc::clone(&shared.generation);
    let guard: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(move || {
        !stopping.load(Ordering::Acquire)
            && generation_atom.load(Ordering::Acquire) == generation
            && guard_permit.load(Ordering::Acquire)
            && Instant::now() < expires
    });
    permit.store(true, Ordering::Release);
    let outcome = backend.announce_relation_guarded(key, external, guard);
    permit.store(false, Ordering::Release);
    if shared.stopping.load(Ordering::Acquire) {
        return;
    }
    let now = Instant::now();
    let state = lock(&shared.state);
    if state.stop || state.generation != generation {
        return;
    }
    match outcome {
        Ok(()) => {
            slot.last_announce = Some(now);
            slot.last_announce_error = None;
            if slot.announced_external == Some(external) {
                slot.announce_renewals = slot.announce_renewals.saturating_add(1);
            } else {
                slot.announce_renewals = 0;
            }
            slot.announced_external = Some(external);
            slot.next_announce = Some(now + Duration::from_millis(RELATION_DHT_ANNOUNCE_RENEW_MS));
        }
        Err(error) => {
            let code = error_code(&error);
            slot.last_announce = Some(now);
            slot.last_announce_error = Some(code);
            slot.next_announce = Some(now + Duration::from_millis(RELATION_DHT_ANNOUNCE_BACKOFF_MS));
        }
    }
}

fn sync_shared(shared: &Shared, slots: &BTreeMap<PeeringRelationId, Slot>) {
    let statuses = slots
        .iter()
        .map(|(&relation, slot)| {
            (
                relation,
                LiveStatus {
                    bootstrap_ready: slot.backend.is_some(),
                    last_lookup: slot.last_lookup,
                    last_lookup_error: slot.last_lookup_error,
                    lookup_results: slot.lookup_results,
                    last_announce: slot.last_announce,
                    last_announce_error: slot.last_announce_error,
                    announced_external: slot.announced_external,
                    announce_renewals: slot.announce_renewals,
                },
            )
        })
        .collect();
    let active_backends = slots.values().filter_map(|slot| slot.backend.clone()).collect();
    let mut state = lock(&shared.state);
    state.statuses = statuses;
    state.active_backends = active_backends;
}

fn push_result_locked(state: &mut SharedState, result: RelationLookupResult) {
    if state.results.len() >= RELATION_DHT_RESULTS_LIMIT {
        state.results.remove(0);
    }
    state.results.push(result);
}

fn close_backend(backend: &Arc<DhtBackend>) {
    let _ = backend.request_stop();
    let _ = backend.close();
}

fn key_valid(config: &RelationDhtBindingConfig) -> bool {
    config.key.iter().any(|byte| *byte != 0)
}

fn announce_configured(config: &RelationDhtBindingConfig) -> bool {
    config.announce && config.announce_external.is_some() && config.announce_ttl_ms > 0
}

fn task_active(config: &RelationDhtBindingConfig) -> bool {
    key_valid(config) && (config.lookup || announce_configured(config))
}

fn resolve_bootstrap(entries: &[String]) -> Result<Vec<SocketAddrV4>> {
    let defaults;
    let source = if entries.is_empty() {
        defaults = mainline::DEFAULT_BOOTSTRAP_NODES
            .iter()
            .map(|entry| (*entry).to_owned())
            .collect::<Vec<_>>();
        defaults.as_slice()
    } else {
        entries
    };
    if source.len() > MAX_BOOTSTRAP {
        return Err(Error::Invalid("DHT_BOOTSTRAP_LIMIT"));
    }
    let mut resolved = Vec::new();
    for entry in source {
        let (host, port) = entry
            .rsplit_once(':')
            .ok_or(Error::Dht(DhtError::BootstrapUnresolved))?;
        let port: u16 = port.parse().map_err(|_| Error::Dht(DhtError::BootstrapUnresolved))?;
        if port == 0
            || host.is_empty()
            || host
                .bytes()
                .any(|byte| byte.is_ascii_whitespace() || byte == b':' || byte == 0)
        {
            return Err(Error::Dht(DhtError::BootstrapUnresolved));
        }
        let mut ips = Vec::new();
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            ips.push(ip);
        } else {
            for address in (host, port)
                .to_socket_addrs()
                .map_err(|_| Error::Dht(DhtError::BootstrapUnresolved))?
            {
                if let SocketAddr::V4(address) = address
                    && !ips.contains(address.ip())
                {
                    ips.push(*address.ip());
                }
            }
            if ips.is_empty() {
                return Err(Error::Dht(DhtError::BootstrapUnresolved));
            }
        }
        for ip in ips {
            let address = SocketAddrV4::new(ip, port);
            if !is_unicast_target(SocketAddr::V4(address)) {
                return Err(Error::Rpc(RpcFailure::DhtBootstrapNotPermitted));
            }
            if !resolved.contains(&address) {
                if resolved.len() >= MAX_BOOTSTRAP {
                    return Err(Error::Invalid("DHT_BOOTSTRAP_LIMIT"));
                }
                resolved.push(address);
            }
        }
    }
    Ok(resolved)
}

fn error_code(error: &Error) -> &'static str {
    match error {
        Error::Invalid(code) => code,
        Error::Rpc(failure) => failure.reason(),
        Error::Dht(DhtError::BootstrapUnresolved) => "DHT_BOOTSTRAP_UNRESOLVED",
        Error::Dht(DhtError::Busy) => "DHT_BUSY",
        Error::Dht(DhtError::Cancelled) => "DHT_CANCELLED",
        Error::Dht(DhtError::Closed) => "DHT_CLOSED",
        Error::Dht(DhtError::WanUnknown) => "DHT_WAN_UNKNOWN",
        Error::Dht(DhtError::WanMismatch) => "DHT_WAN_MISMATCH",
        Error::Dht(DhtError::MeshPortRefused) => "DHT_MESH_PORT_REFUSED",
        Error::Dht(DhtError::MeshAddressNotPermitted) => "DHT_MESH_ADDRESS_NOT_PERMITTED",
        Error::Dht(DhtError::AnnounceNotPermitted | DhtError::AnnounceGuardRequired) => "DHT_ANNOUNCE_DENIED",
        Error::Dht(DhtError::BuildFailed { .. }) => "DHT_BUILD_FAILED",
        Error::Dht(DhtError::LocalAddressNotPermitted) => "DHT_LOCAL_ADDRESS_NOT_PERMITTED",
        _ => "DHT_FAILED",
    }
}

fn hmac_sha256(key: &[u8; 32]) -> HmacSha256 {
    <HmacSha256 as KeyInit>::new_from_slice(key).expect("HMAC accepts a 32-byte key")
}

/// 关系入口的 20 字节 Mainline 索引，按契约做域分离。
pub(crate) fn relation_dht_key(
    secret: &[u8; 32],
    relation: PeeringRelationId,
    publisher: NetworkId,
    generation: u64,
) -> [u8; 20] {
    let mut mac = hmac_sha256(secret);
    mac.update(ENTRY_KEY_DOMAIN);
    mac.update(&relation.bytes());
    mac.update(&publisher);
    mac.update(&generation.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let mut key = [0u8; 20];
    key.copy_from_slice(&digest[..20]);
    key
}

/// 入口确认 tag，按契约做域分离。
pub(crate) fn relation_dht_tag(
    secret: &[u8; 32],
    relation: PeeringRelationId,
    publisher: NetworkId,
    generation: u64,
) -> [u8; 8] {
    let mut mac = hmac_sha256(secret);
    mac.update(ENTRY_TAG_DOMAIN);
    mac.update(&relation.bytes());
    mac.update(&publisher);
    mac.update(&generation.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&digest[..8]);
    tag
}

/// 入口确认应答 proof，按契约做域分离。
pub(crate) fn entry_confirm_proof(secret: &[u8; 32], tag: &[u8; 8], nonce: &[u8; 16]) -> [u8; 32] {
    let mut mac = hmac_sha256(secret);
    mac.update(ENTRY_REPLY_DOMAIN);
    mac.update(tag);
    mac.update(nonce);
    let digest = mac.finalize().into_bytes();
    let mut proof = [0u8; 32];
    proof.copy_from_slice(&digest);
    proof
}

/// 读取恰好 32 字节的关系发现密钥；Unix 上拒绝非 0600 权限。
pub(crate) fn load_relation_key(path: &Path) -> Result<[u8; 32]> {
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)?
    };
    #[cfg(not(unix))]
    let mut file = std::fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(Error::Invalid("PEERING_RELATION_KEY_NOT_FILE"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o7777 != 0o600 {
            return Err(Error::Invalid("PEERING_RELATION_KEY_PERMISSIONS"));
        }
    }
    let mut bytes = [0u8; 33];
    let mut read = 0usize;
    while read < bytes.len() {
        match file.read(&mut bytes[read..]) {
            Ok(0) => break,
            Ok(count) => read += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    }
    if read != 32 {
        return Err(Error::Invalid("PEERING_RELATION_KEY_LENGTH"));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes[..32]);
    Ok(key)
}

/// 入口确认请求：`PEV1 || tag || nonce`，固定 28 字节。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EntryConfirmRequest {
    pub(crate) tag: [u8; 8],
    pub(crate) nonce: [u8; 16],
}

impl EntryConfirmRequest {
    pub(crate) fn new(tag: [u8; 8], nonce: [u8; 16]) -> Self {
        Self { tag, nonce }
    }

    pub(crate) fn encode(&self) -> [u8; ENTRY_CONFIRM_REQUEST_LEN] {
        let mut out = [0u8; ENTRY_CONFIRM_REQUEST_LEN];
        out[..4].copy_from_slice(ENTRY_REQUEST_MAGIC);
        out[4..12].copy_from_slice(&self.tag);
        out[12..28].copy_from_slice(&self.nonce);
        out
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != ENTRY_CONFIRM_REQUEST_LEN {
            return Err(
                DecodeError::length("peering entry confirm request", ENTRY_CONFIRM_REQUEST_LEN, bytes.len()).into(),
            );
        }
        if &bytes[..4] != ENTRY_REQUEST_MAGIC {
            return Err(DecodeError::InvalidMagic {
                field: "peering entry confirm request",
            }
            .into());
        }
        let mut tag = [0u8; 8];
        tag.copy_from_slice(&bytes[4..12]);
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&bytes[12..28]);
        Ok(Self { tag, nonce })
    }

    /// 用本地密钥构造应答；调用方必须先核对 tag 属于本地有效绑定。
    pub(crate) fn reply(&self, secret: &[u8; 32]) -> EntryConfirmReply {
        EntryConfirmReply::new(
            self.tag,
            self.nonce,
            entry_confirm_proof(secret, &self.tag, &self.nonce),
        )
    }
}

/// 入口确认应答：`PER1 || tag || nonce || proof`，固定 60 字节。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EntryConfirmReply {
    pub(crate) tag: [u8; 8],
    pub(crate) nonce: [u8; 16],
    pub(crate) proof: [u8; 32],
}

impl EntryConfirmReply {
    pub(crate) fn new(tag: [u8; 8], nonce: [u8; 16], proof: [u8; 32]) -> Self {
        Self { tag, nonce, proof }
    }

    pub(crate) fn encode(&self) -> [u8; ENTRY_CONFIRM_REPLY_LEN] {
        let mut out = [0u8; ENTRY_CONFIRM_REPLY_LEN];
        out[..4].copy_from_slice(ENTRY_REPLY_MAGIC);
        out[4..12].copy_from_slice(&self.tag);
        out[12..28].copy_from_slice(&self.nonce);
        out[28..60].copy_from_slice(&self.proof);
        out
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != ENTRY_CONFIRM_REPLY_LEN {
            return Err(
                DecodeError::length("peering entry confirm reply", ENTRY_CONFIRM_REPLY_LEN, bytes.len()).into(),
            );
        }
        if &bytes[..4] != ENTRY_REPLY_MAGIC {
            return Err(DecodeError::InvalidMagic {
                field: "peering entry confirm reply",
            }
            .into());
        }
        let mut tag = [0u8; 8];
        tag.copy_from_slice(&bytes[4..12]);
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&bytes[12..28]);
        let mut proof = [0u8; 32];
        proof.copy_from_slice(&bytes[28..60]);
        Ok(Self { tag, nonce, proof })
    }

    /// 常量时间校验 proof。
    pub(crate) fn verify(&self, secret: &[u8; 32]) -> bool {
        let mut mac = hmac_sha256(secret);
        mac.update(ENTRY_REPLY_DOMAIN);
        mac.update(&self.tag);
        mac.update(&self.nonce);
        mac.verify_slice(&self.proof).is_ok()
    }

    /// 同时核对请求回显的 tag、nonce 与 proof。
    pub(crate) fn verify_for(&self, secret: &[u8; 32], request: &EntryConfirmRequest) -> bool {
        self.tag == request.tag && self.nonce == request.nonce && self.verify(secret)
    }
}
