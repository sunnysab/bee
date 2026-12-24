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
    collections::{BTreeMap, VecDeque},
    io::Read,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant, SystemTime},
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
const RELATION_DHT_ANNOUNCE_BACKOFF_MAX_MS: u64 = 60_000;
const RELATION_DHT_REFRESH_COALESCE_MS: u64 = 5_000;
const RELATION_DHT_RESULTS_LIMIT: usize = 64;
const RELATION_DHT_RETIRED_LIMIT: usize = 8;
const RELATION_DHT_WORKER_LIMIT: usize = 16;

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
    pub(crate) socket_generation: u64,
    pub(crate) local_ip: Ipv4Addr,
    pub(crate) local_network: NetworkId,
    pub(crate) remote_network: NetworkId,
    pub(crate) key: [u8; 32],
    pub(crate) key_generation: u64,
    pub(crate) lookup: bool,
    pub(crate) announce: bool,
    pub(crate) announce_external: Option<SocketAddrV4>,
    /// 节点采样时换算的证明绝对截止时刻；不参与绑定身份比较，随心跳更新。
    pub(crate) announce_deadline: Option<Instant>,
    pub(crate) bootstrap: Vec<String>,
    pub(crate) key_file: PathBuf,
    /// 节点侧输入代次；关系、策略、密钥、绑定或 socket 代次变化时递增。
    pub(crate) input_generation: u64,
}

impl RelationDhtBindingConfig {
    /// 比较除公告证明截止时刻和输入代次外的绑定输入。
    pub(crate) fn same_identity(&self, other: &Self) -> bool {
        self.relation == other.relation
            && self.socket == other.socket
            && self.socket_generation == other.socket_generation
            && self.local_ip == other.local_ip
            && self.local_network == other.local_network
            && self.remote_network == other.remote_network
            && self.key == other.key
            && self.key_generation == other.key_generation
            && self.lookup == other.lookup
            && self.announce == other.announce
            && self.announce_external == other.announce_external
            && self.bootstrap == other.bootstrap
            && self.key_file == other.key_file
    }

    /// 绑定输入完全一致（忽略随心跳更新的公告证明截止时刻）。
    pub(crate) fn same_inputs(&self, other: &Self) -> bool {
        self.same_identity(other) && self.input_generation == other.input_generation
    }
}

/// 一次查询的结果；输入代次变化后不会被投递。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RelationLookupResult {
    pub(crate) relation: PeeringRelationId,
    pub(crate) input_generation: u64,
    pub(crate) key_generation: u64,
    pub(crate) socket_generation: u64,
    pub(crate) addresses: Vec<SocketAddrV4>,
    pub(crate) error: Option<&'static str>,
}

/// 关系发现密钥文件元数据；用于在不读取内容的情况下识别文件变化。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct KeyFileStamp {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    inode: u64,
}

/// 已加载的关系发现密钥缓存；密钥不实现 Debug。
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RelationDhtKey {
    pub(crate) key_file: PathBuf,
    pub(crate) key_generation: u64,
    pub(crate) key: [u8; 32],
    pub(crate) stamp: KeyFileStamp,
    pub(crate) checked_at: u64,
}

/// 治理策略与本地绑定取交集后的有效模式及阻断原因。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RelationDhtEffective {
    pub(crate) configured: DhtMode,
    pub(crate) local: DhtMode,
    pub(crate) effective: DhtMode,
    pub(crate) blocked_reason: Option<&'static str>,
    pub(crate) announce_ready: bool,
    pub(crate) relation_generation: u64,
    pub(crate) policy_version: u64,
    pub(crate) socket_generation: Option<u64>,
    pub(crate) input_generation: u64,
}

/// 一条待确认的 DHT 入口探测；`expires_at` 为 wall 秒。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EntryConfirmation {
    pub(crate) tag: [u8; 8],
    pub(crate) nonce: [u8; 16],
    pub(crate) key_generation: u64,
    pub(crate) socket_generation: u64,
    pub(crate) input_generation: u64,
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

/// 全节点关系 DHT 实际工作线程配额；线程退出后才归还，防止反复启停累积线程。
#[derive(Clone)]
pub(crate) struct RelationDhtQuota {
    active: Arc<AtomicUsize>,
}

impl Default for RelationDhtQuota {
    fn default() -> Self {
        Self {
            active: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl RelationDhtQuota {
    fn try_acquire(&self) -> Option<RelationDhtPermit> {
        let mut current = self.active.load(Ordering::Acquire);
        loop {
            if current >= RELATION_DHT_WORKER_LIMIT {
                return None;
            }
            match self
                .active
                .compare_exchange_weak(current, current + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    return Some(RelationDhtPermit { quota: self.clone() });
                }
                Err(actual) => current = actual,
            }
        }
    }
}

struct RelationDhtPermit {
    quota: RelationDhtQuota,
}

impl Drop for RelationDhtPermit {
    fn drop(&mut self) {
        self.quota.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// 单条关系的工作句柄；每个关系拥有独立线程和 DHT 后端，互不阻塞。
struct ManagerShared {
    stopping: Arc<AtomicBool>,
    quota: RelationDhtQuota,
    tasks: Mutex<ManagerState>,
    report: Arc<Report>,
    next_instance: AtomicU64,
}

#[derive(Default)]
struct ManagerState {
    tasks: BTreeMap<PeeringRelationId, TaskHandle>,
    retired: Vec<JoinHandle<()>>,
}

struct TaskHandle {
    task: Arc<TaskShared>,
    thread: Option<JoinHandle<()>>,
}

struct TaskShared {
    relation: PeeringRelationId,
    instance: u64,
    epoch: Arc<AtomicU64>,
    stopping: Arc<AtomicBool>,
    announce_deadline: Arc<Mutex<Option<Instant>>>,
    state: Mutex<TaskState>,
    wake: Condvar,
    report: Arc<Report>,
}

struct TaskState {
    config: Option<RelationDhtBindingConfig>,
    refresh: bool,
    stop: bool,
    revision: u64,
    backend: Option<Arc<DhtBackend>>,
}

struct Report {
    state: Mutex<ReportState>,
}

#[derive(Default)]
struct ReportState {
    owners: BTreeMap<PeeringRelationId, u64>,
    results: VecDeque<RelationLookupResult>,
    statuses: BTreeMap<PeeringRelationId, LiveStatus>,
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

struct TaskSlot {
    config: RelationDhtBindingConfig,
    epoch: u64,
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
    announce_failures: u32,
    announce_permit: Arc<AtomicBool>,
}

impl TaskSlot {
    fn new(previous: Option<&TaskSlot>, config: RelationDhtBindingConfig, epoch: u64, arrival: Instant) -> Self {
        let key_ok = key_valid(&config);
        let lookup_error = (config.lookup && !key_ok).then_some("DHT_KEY_INVALID");
        let announce_error = (config.announce && !key_ok).then_some("DHT_KEY_INVALID");
        let announce_now = announce_configured_at(&config, arrival) && key_ok;
        let key_changed = previous.is_some_and(|old| {
            old.config.key != config.key
                || old.config.key_generation != config.key_generation
                || old.config.key_file != config.key_file
                || old.config.local_network != config.local_network
                || old.config.remote_network != config.remote_network
        });
        let external_changed = previous.is_some_and(|old| old.config.announce_external != config.announce_external);
        let reset_announced = previous.is_none() || key_changed || external_changed || !announce_now;
        let last_announce = previous.and_then(|old| old.last_announce);
        let announced_external = if reset_announced {
            None
        } else {
            previous.and_then(|old| old.announced_external)
        };
        let announce_renewals = if reset_announced {
            0
        } else {
            previous.map_or(0, |old| old.announce_renewals)
        };
        let announce_failures = if previous.is_none() || key_changed || external_changed || !announce_now {
            0
        } else {
            previous.map_or(0, |old| old.announce_failures)
        };
        let next_announce = if announce_now {
            config
                .announce_deadline
                .map(|deadline| coalesce_due(arrival, last_announce, deadline))
        } else {
            None
        };
        Self {
            epoch,
            backend: None,
            bootstrap: None,
            prepare_attempt: None,
            prepare_error: None,
            next_lookup: arrival,
            last_lookup: previous.and_then(|old| old.last_lookup),
            last_lookup_error: lookup_error,
            lookup_results: previous.map_or(0, |old| old.lookup_results),
            next_announce,
            last_announce,
            last_announce_error: announce_error,
            announced_external,
            announce_renewals,
            announce_failures,
            announce_permit: Arc::new(AtomicBool::new(false)),
            config,
        }
    }
}

#[derive(Clone, Copy)]
enum TaskAction {
    Prepare,
    Lookup { early: bool },
    Announce,
}

struct TaskPlan {
    action: Option<TaskAction>,
    deadline: Option<Instant>,
}

/// 关系 DHT 后台工作句柄；`stop` 只发信号并分离回收，不阻塞节点线程。
pub(crate) struct RelationDht {
    shared: Arc<ManagerShared>,
}

impl RelationDht {
    pub(crate) fn start(quota: RelationDhtQuota) -> Result<Self> {
        Ok(Self {
            shared: Arc::new(ManagerShared {
                stopping: Arc::new(AtomicBool::new(false)),
                quota,
                tasks: Mutex::new(ManagerState::default()),
                report: Arc::new(Report {
                    state: Mutex::new(ReportState::default()),
                }),
                next_instance: AtomicU64::new(0),
            }),
        })
    }

    /// 提交当前绑定集合；返回因全节点工作线程配额而暂未启动的关系。
    pub(crate) fn update(&self, configs: Vec<RelationDhtBindingConfig>) -> Result<Vec<PeeringRelationId>> {
        if self.shared.stopping.load(Ordering::Acquire) {
            return Ok(Vec::new());
        }
        let desired: BTreeMap<PeeringRelationId, RelationDhtBindingConfig> =
            configs.into_iter().map(|config| (config.relation, config)).collect();
        let mut state = lock(&self.shared.tasks);
        let mut removed = Vec::new();
        let mut changed = Vec::new();
        let mut blocked = Vec::new();
        let removed_keys: Vec<_> = state
            .tasks
            .keys()
            .copied()
            .filter(|relation| !desired.contains_key(relation))
            .collect();
        for relation in removed_keys {
            if let Some(handle) = state.tasks.remove(&relation) {
                handle.task.epoch.fetch_add(1, Ordering::AcqRel);
                let backend = {
                    let mut control = lock(&handle.task.state);
                    control.stop = true;
                    control.config = None;
                    control.refresh = false;
                    control.revision = control.revision.wrapping_add(1);
                    *lock(handle.task.announce_deadline.as_ref()) = None;
                    control.backend.take()
                };
                handle.task.wake.notify_all();
                if let Some(backend) = backend {
                    let _ = backend.request_stop();
                }
                if let Some(thread) = handle.thread {
                    state.retired.push(thread);
                }
            }
            removed.push(relation);
        }
        for (relation, config) in desired {
            let deadline = config.announce_deadline;
            match state.tasks.entry(relation) {
                std::collections::btree_map::Entry::Occupied(mut occupied) => {
                    let handle = occupied.get_mut();
                    let mut inputs_changed = false;
                    let mut updated = false;
                    let backend = {
                        let mut control = lock(&handle.task.state);
                        if control.config.as_ref() == Some(&config) {
                            None
                        } else {
                            updated = true;
                            let next_identity_changed = control
                                .config
                                .as_ref()
                                .is_none_or(|previous| !previous.same_identity(&config));
                            inputs_changed = control
                                .config
                                .as_ref()
                                .is_none_or(|previous| !previous.same_inputs(&config));
                            control.config = Some(config);
                            control.revision = control.revision.wrapping_add(1);
                            *lock(handle.task.announce_deadline.as_ref()) = deadline;
                            if inputs_changed {
                                handle.task.epoch.fetch_add(1, Ordering::AcqRel);
                                if handle.task.epoch.load(Ordering::Acquire) == 0 {
                                    handle.task.epoch.store(1, Ordering::Release);
                                }
                                control.refresh = false;
                                if next_identity_changed {
                                    control.backend.take()
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        }
                    };
                    if let Some(backend) = backend {
                        let _ = backend.request_stop();
                    }
                    if updated {
                        handle.task.wake.notify_all();
                    }
                    if inputs_changed {
                        changed.push(relation);
                    }
                }
                std::collections::btree_map::Entry::Vacant(vacant) => {
                    let Some(permit) = self.shared.quota.try_acquire() else {
                        blocked.push(relation);
                        continue;
                    };
                    let instance = self
                        .shared
                        .next_instance
                        .fetch_add(1, Ordering::AcqRel)
                        .wrapping_add(1)
                        .max(1);
                    let epoch = Arc::new(AtomicU64::new(1));
                    let task = Arc::new(TaskShared {
                        relation,
                        instance,
                        epoch,
                        stopping: Arc::clone(&self.shared.stopping),
                        announce_deadline: Arc::new(Mutex::new(deadline)),
                        state: Mutex::new(TaskState {
                            config: Some(config),
                            refresh: false,
                            stop: false,
                            revision: 0,
                            backend: None,
                        }),
                        wake: Condvar::new(),
                        report: Arc::clone(&self.shared.report),
                    });
                    {
                        let mut report = lock(&self.shared.report.state);
                        report.owners.insert(relation, instance);
                        report.results.retain(|result| result.relation != relation);
                        report.statuses.remove(&relation);
                    }
                    let worker = Arc::clone(&task);
                    let thread = match std::thread::Builder::new()
                        .name("bee-relation-dht".into())
                        .spawn(move || {
                            let _permit = permit;
                            run_task(worker)
                        }) {
                        Ok(thread) => thread,
                        Err(error) => {
                            let mut report = lock(&self.shared.report.state);
                            if report.owners.get(&relation).copied() == Some(instance) {
                                report.owners.remove(&relation);
                            }
                            return Err(Error::Io(error));
                        }
                    };
                    vacant.insert(TaskHandle {
                        task,
                        thread: Some(thread),
                    });
                }
            }
        }
        reap_finished(&mut *state);
        drop(state);
        if !removed.is_empty() || !changed.is_empty() {
            let mut report = lock(&self.shared.report.state);
            for relation in removed {
                if report.owners.contains_key(&relation) {
                    report.owners.remove(&relation);
                }
                report.results.retain(|result| result.relation != relation);
                report.statuses.remove(&relation);
            }
            for relation in changed {
                report.results.retain(|result| result.relation != relation);
                report.statuses.remove(&relation);
            }
        }
        Ok(blocked)
    }

    pub(crate) fn take_results(&self) -> Vec<RelationLookupResult> {
        let mut report = lock(&self.shared.report.state);
        report.results.drain(..).collect()
    }

    pub(crate) fn statuses(&self) -> BTreeMap<PeeringRelationId, RelationDhtStatus> {
        let report = lock(&self.shared.report.state);
        let now = Instant::now();
        let mut out = BTreeMap::new();
        for (&relation, live) in &report.statuses {
            if !report.owners.contains_key(&relation) {
                continue;
            }
            out.insert(
                relation,
                RelationDhtStatus {
                    relation,
                    bootstrap_ready: live.bootstrap_ready,
                    last_lookup_age_ms: live.last_lookup.map(|at| age_ms(now, at)),
                    last_lookup_error: live.last_lookup_error,
                    lookup_results: live.lookup_results,
                    last_announce_age_ms: live.last_announce.map(|at| age_ms(now, at)),
                    last_announce_error: live.last_announce_error,
                    announced_external: live.announced_external,
                    announce_renewals: live.announce_renewals,
                },
            );
        }
        out
    }

    /// 请求对指定关系尽快重新查询；工作线程按 5 秒窗口合并，且不推迟正常周期。
    pub(crate) fn request_refresh(&self, relation: PeeringRelationId) {
        if self.shared.stopping.load(Ordering::Acquire) {
            return;
        }
        let task = lock(&self.shared.tasks)
            .tasks
            .get(&relation)
            .map(|handle| Arc::clone(&handle.task));
        if let Some(task) = task {
            let changed = {
                let mut state = lock(&task.state);
                if !state.stop && state.config.is_some() && !state.refresh {
                    state.refresh = true;
                    state.revision = state.revision.wrapping_add(1);
                    true
                } else {
                    false
                }
            };
            if changed {
                task.wake.notify_all();
            }
        }
    }

    pub(crate) fn stop(&mut self) {
        self.shared.stopping.store(true, Ordering::Release);
        let handles: Vec<_> = {
            let mut state = lock(&self.shared.tasks);
            let handles = std::mem::take(&mut state.tasks)
                .into_iter()
                .map(|(_, handle)| handle)
                .collect();
            state.retired.clear();
            handles
        };
        for handle in handles {
            handle.task.epoch.fetch_add(1, Ordering::AcqRel);
            let backend = {
                let mut control = lock(&handle.task.state);
                control.stop = true;
                control.config = None;
                control.refresh = false;
                control.revision = control.revision.wrapping_add(1);
                *lock(handle.task.announce_deadline.as_ref()) = None;
                control.backend.take()
            };
            handle.task.wake.notify_all();
            if let Some(backend) = backend {
                let _ = backend.request_stop();
            }
            drop(handle.thread);
        }
        let mut report = lock(&self.shared.report.state);
        report.owners.clear();
        report.statuses.clear();
        report.results.clear();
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

/// 仅回收已结束线程；超过上限的句柄被分离，但线程仍持有配额，直至真正退出才归还。
fn reap_finished(state: &mut ManagerState) {
    let mut keep = Vec::with_capacity(state.retired.len());
    for handle in state.retired.drain(..) {
        if handle.is_finished() {
            let _ = handle.join();
        } else {
            keep.push(handle);
        }
    }
    while keep.len() > RELATION_DHT_RETIRED_LIMIT {
        keep.remove(0);
    }
    state.retired = keep;
}

fn task_active_epoch(task: &TaskShared, epoch: u64) -> bool {
    !task.stopping.load(Ordering::Acquire) && task.epoch.load(Ordering::Acquire) == epoch
}

fn publish_result(task: &TaskShared, result: RelationLookupResult) {
    let mut report = lock(&task.report.state);
    if report.owners.get(&task.relation).copied() != Some(task.instance) {
        return;
    }
    if report.results.len() >= RELATION_DHT_RESULTS_LIMIT {
        report.results.pop_front();
    }
    report.results.push_back(result);
}

fn sync_status(task: &TaskShared, slot: &TaskSlot) {
    let mut report = lock(&task.report.state);
    if report.owners.get(&task.relation).copied() != Some(task.instance) {
        return;
    }
    report.statuses.insert(
        task.relation,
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
    );
}

fn wait_for_control(task: &TaskShared, deadline: Option<Instant>, revision: u64) {
    let mut state = lock(&task.state);
    loop {
        if state.stop || task.stopping.load(Ordering::Acquire) || state.revision != revision {
            return;
        }
        match deadline {
            Some(deadline) => {
                let now = Instant::now();
                if now >= deadline {
                    return;
                }
                state = match task.wake.wait_timeout(state, deadline.saturating_duration_since(now)) {
                    Ok((guard, _)) => guard,
                    Err(poisoned) => poisoned.into_inner().0,
                };
            }
            None => {
                state = task.wake.wait(state).unwrap_or_else(|poisoned| poisoned.into_inner());
            }
        }
    }
}

fn plan_task(slot: &TaskSlot, refresh: bool, now: Instant, announce_deadline: Option<Instant>) -> TaskPlan {
    let config = &slot.config;
    let valid = key_valid(config);
    let wants_lookup = config.lookup && valid;
    let wants_announce = config.announce
        && config.announce_external.is_some()
        && valid
        && announce_deadline.is_some_and(|deadline| deadline > now);
    if !wants_lookup && !wants_announce {
        return TaskPlan {
            action: None,
            deadline: None,
        };
    }
    let mut selected: Option<(Instant, TaskAction)> = None;
    let mut deadline: Option<Instant> = None;
    let mut offer = |due: Instant, action: TaskAction| {
        if due <= now {
            if selected.is_none_or(|(at, _)| due < at) {
                selected = Some((due, action));
            }
        } else if deadline.is_none_or(|at| due < at) {
            deadline = Some(due);
        }
    };
    if slot.backend.is_none() {
        let prepare_due = match slot.prepare_attempt {
            Some(at) => at + Duration::from_millis(RELATION_DHT_RETRY_MS),
            None => now,
        };
        offer(prepare_due, TaskAction::Prepare);
        if wants_lookup && slot.prepare_error.is_some() {
            offer(slot.next_lookup, TaskAction::Lookup { early: false });
        }
    } else {
        if wants_announce {
            let expires = announce_deadline.unwrap_or(now);
            let due = slot.next_announce.unwrap_or(now);
            if now < expires && due < expires {
                offer(due, TaskAction::Announce);
            }
        }
        if wants_lookup {
            offer(slot.next_lookup, TaskAction::Lookup { early: false });
            if refresh {
                let coalesced = slot.last_lookup.map_or(now, |last| {
                    (last + Duration::from_millis(RELATION_DHT_REFRESH_COALESCE_MS)).max(now)
                });
                if coalesced < slot.next_lookup {
                    offer(coalesced, TaskAction::Lookup { early: true });
                }
            }
        }
    }
    TaskPlan {
        action: selected.map(|(_, action)| action),
        deadline,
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

fn apply_runtime_update(slot: &mut TaskSlot, config: RelationDhtBindingConfig, now: Instant) {
    let was_ready = announce_configured_at(&slot.config, now);
    slot.config = config;
    let is_ready = announce_configured_at(&slot.config, now);
    if !is_ready {
        slot.next_announce = None;
    } else if !was_ready || slot.next_announce.is_none() {
        if let Some(deadline) = slot.config.announce_deadline {
            slot.next_announce = Some(coalesce_due(now, slot.last_announce, deadline));
        }
    }
}

fn prepare_task(task: &TaskShared, slot: &mut TaskSlot, epoch: u64) {
    if !task_active_epoch(task, epoch) {
        return;
    }
    slot.prepare_attempt = Some(Instant::now());
    slot.prepare_error = None;
    if !task_active(&slot.config) {
        return;
    }
    if slot.bootstrap.is_none() {
        match resolve_bootstrap(&slot.config.bootstrap) {
            Ok(bootstrap) => slot.bootstrap = Some(bootstrap),
            Err(error) => {
                if !task_active_epoch(task, epoch) {
                    return;
                }
                let code = error_code(&error);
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
    if !task_active_epoch(task, epoch) {
        return;
    }
    let Some(bootstrap) = slot.bootstrap.clone() else {
        return;
    };
    match DhtBackend::open(slot.config.local_ip, &bootstrap) {
        Ok(backend) => {
            let backend = Arc::new(backend);
            if !task_active_epoch(task, epoch) {
                close_backend(&backend);
                return;
            }
            {
                let mut state = lock(&task.state);
                if state.stop || task.epoch.load(Ordering::Acquire) != epoch {
                    drop(state);
                    close_backend(&backend);
                    return;
                }
                state.backend = Some(Arc::clone(&backend));
            }
            slot.backend = Some(backend);
            slot.prepare_attempt = None;
            slot.prepare_error = None;
            let now = Instant::now();
            slot.next_lookup = now;
            slot.last_lookup_error = None;
            slot.last_announce_error = None;
            if announce_configured_at(&slot.config, now) && key_valid(&slot.config) {
                if slot.next_announce.is_none() {
                    if let Some(deadline) = slot.config.announce_deadline {
                        slot.next_announce = Some(coalesce_due(now, slot.last_announce, deadline));
                    }
                }
            } else {
                slot.next_announce = None;
            }
        }
        Err(error) => {
            if !task_active_epoch(task, epoch) {
                return;
            }
            let code = error_code(&error);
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

/// 提前查询未跨过原常规档期时保留原截止；否则视为已覆盖常规档，统一按完成后 10 秒。
fn next_lookup_deadline(early: bool, scheduled: Instant, now: Instant) -> Instant {
    if early && scheduled > now {
        scheduled
    } else {
        now + Duration::from_millis(RELATION_DHT_LOOKUP_MS)
    }
}

fn lookup_task(task: &TaskShared, slot: &mut TaskSlot, epoch: u64, early: bool) {
    if !slot.config.lookup || !key_valid(&slot.config) {
        return;
    }
    let relation = slot.config.relation;
    let input_generation = slot.config.input_generation;
    let key_generation = slot.config.key_generation;
    let socket_generation = slot.config.socket_generation;
    let Some(backend) = slot.backend.clone() else {
        if !task_active_epoch(task, epoch) {
            return;
        }
        let code = slot.prepare_error.unwrap_or("DHT_BOOTSTRAP_UNRESOLVED");
        let now = Instant::now();
        slot.last_lookup = Some(now);
        slot.last_lookup_error = Some(code);
        slot.next_lookup = now + Duration::from_millis(RELATION_DHT_LOOKUP_MS);
        publish_result(
            task,
            RelationLookupResult {
                relation,
                input_generation,
                key_generation,
                socket_generation,
                addresses: Vec::new(),
                error: Some(code),
            },
        );
        return;
    };
    {
        let mut state = lock(&task.state);
        if task.epoch.load(Ordering::Acquire) == epoch {
            state.refresh = false;
        }
    }
    if !task_active_epoch(task, epoch) {
        return;
    }
    let key = relation_dht_key(&slot.config.key, relation, slot.config.remote_network, key_generation);
    let outcome = backend.lookup(key);
    if !task_active_epoch(task, epoch) {
        return;
    }
    let now = Instant::now();
    let (addresses, error) = match outcome {
        Ok(addresses) => {
            slot.lookup_results = slot.lookup_results.saturating_add(1);
            (addresses, None)
        }
        Err(error) => (Vec::new(), Some(error_code(&error))),
    };
    slot.last_lookup = Some(now);
    slot.last_lookup_error = error;
    slot.next_lookup = next_lookup_deadline(early, slot.next_lookup, now);
    publish_result(
        task,
        RelationLookupResult {
            relation,
            input_generation,
            key_generation,
            socket_generation,
            addresses,
            error,
        },
    );
}

fn announce_task(task: &TaskShared, slot: &mut TaskSlot, epoch: u64) {
    if !task_active_epoch(task, epoch) {
        return;
    }
    let Some(external) = slot.config.announce_external else {
        return;
    };
    if !slot.config.announce || !key_valid(&slot.config) {
        return;
    }
    let Some(expires) = lock(task.announce_deadline.as_ref()).as_ref().copied() else {
        return;
    };
    if Instant::now() >= expires {
        return;
    }
    let Some(backend) = slot.backend.clone() else {
        return;
    };
    let key = relation_dht_key(
        &slot.config.key,
        slot.config.relation,
        slot.config.local_network,
        slot.config.key_generation,
    );
    let permit = Arc::clone(&slot.announce_permit);
    let guard: Arc<dyn Fn() -> bool + Send + Sync> = {
        let epoch_atom = Arc::clone(&task.epoch);
        let stopping = Arc::clone(&task.stopping);
        let deadline = Arc::clone(&task.announce_deadline);
        let guard_permit = Arc::clone(&permit);
        Arc::new(move || {
            !stopping.load(Ordering::Acquire)
                && epoch_atom.load(Ordering::Acquire) == epoch
                && guard_permit.load(Ordering::Acquire)
                && lock(deadline.as_ref())
                    .as_ref()
                    .is_some_and(|deadline| Instant::now() < *deadline)
        })
    };
    permit.store(true, Ordering::Release);
    let outcome = backend.announce_relation_guarded(key, external, guard);
    permit.store(false, Ordering::Release);
    if !task_active_epoch(task, epoch) {
        return;
    }
    let current_deadline = lock(task.announce_deadline.as_ref()).as_ref().copied();
    if current_deadline.is_none_or(|deadline| Instant::now() >= deadline) {
        return;
    }
    let now = Instant::now();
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
            slot.announce_failures = 0;
            slot.next_announce = Some(now + Duration::from_millis(RELATION_DHT_ANNOUNCE_RENEW_MS));
        }
        Err(error) => {
            let code = error_code(&error);
            slot.last_announce = Some(now);
            slot.last_announce_error = Some(code);
            slot.announce_failures = slot.announce_failures.saturating_add(1);
            let shift = slot.announce_failures.saturating_sub(1).min(4);
            let backoff = RELATION_DHT_ANNOUNCE_BACKOFF_MS
                .saturating_mul(1u64 << shift)
                .min(RELATION_DHT_ANNOUNCE_BACKOFF_MAX_MS);
            slot.next_announce = Some(now + Duration::from_millis(backoff));
        }
    }
}

fn run_task(task: Arc<TaskShared>) {
    let mut slot: Option<TaskSlot> = None;
    loop {
        let (config, refresh, epoch, revision) = {
            let state = lock(&task.state);
            if state.stop || task.stopping.load(Ordering::Acquire) {
                break;
            }
            (
                state.config.clone(),
                state.refresh,
                task.epoch.load(Ordering::Acquire),
                state.revision,
            )
        };
        let Some(config) = config else {
            wait_for_control(task.as_ref(), None, revision);
            continue;
        };
        let now = Instant::now();
        let replaced = slot
            .as_ref()
            .is_none_or(|current| !current.config.same_identity(&config));
        if replaced {
            let previous = slot.take();
            if let Some(previous) = previous.as_ref() {
                let mut backend = previous.backend.clone();
                {
                    let mut state = lock(&task.state);
                    let mirror = state.backend.take();
                    if backend.is_none() {
                        backend = mirror;
                    }
                }
                if let Some(backend) = backend {
                    close_backend(&backend);
                }
            }
            slot = Some(TaskSlot::new(previous.as_ref(), config, epoch, now));
        } else if let Some(current) = slot.as_mut() {
            if current.epoch != epoch {
                current.epoch = epoch;
                current.next_lookup = now;
                current.last_lookup_error = None;
                current.prepare_error = None;
                current.announced_external = None;
                current.announce_renewals = 0;
                current.announce_failures = 0;
                current.last_announce_error = None;
                current.next_announce = if announce_configured_at(&config, now) {
                    config
                        .announce_deadline
                        .map(|deadline| coalesce_due(now, current.last_announce, deadline))
                } else {
                    None
                };
            }
            apply_runtime_update(current, config, now);
        }
        let slot = slot.as_mut().expect("task slot initialized");
        sync_status(task.as_ref(), slot);
        let deadline_guard = lock(task.announce_deadline.as_ref());
        let announce_deadline = deadline_guard.as_ref().copied();
        drop(deadline_guard);
        let plan = plan_task(slot, refresh, Instant::now(), announce_deadline);
        if let Some(action) = plan.action {
            let action_epoch = epoch;
            match action {
                TaskAction::Prepare => prepare_task(task.as_ref(), slot, action_epoch),
                TaskAction::Lookup { early } => lookup_task(task.as_ref(), slot, action_epoch, early),
                TaskAction::Announce => announce_task(task.as_ref(), slot, action_epoch),
            }
            if task.stopping.load(Ordering::Acquire) {
                break;
            }
            sync_status(task.as_ref(), slot);
            continue;
        }
        wait_for_control(task.as_ref(), plan.deadline, revision);
    }
    if let Some(slot) = slot.take() {
        let mut backend = slot.backend;
        {
            let mut state = lock(&task.state);
            let mirror = state.backend.take();
            if backend.is_none() {
                backend = mirror;
            }
        }
        if let Some(backend) = backend {
            close_backend(&backend);
        }
    }
    *lock(task.announce_deadline.as_ref()) = None;
    let mut report = lock(&task.report.state);
    if report.owners.get(&task.relation).copied() == Some(task.instance) {
        report.owners.remove(&task.relation);
        report.statuses.remove(&task.relation);
    }
}

fn close_backend(backend: &Arc<DhtBackend>) {
    let _ = backend.request_stop();
    let _ = backend.close();
}

fn key_valid(config: &RelationDhtBindingConfig) -> bool {
    config.key.iter().any(|byte| *byte != 0)
}

fn announce_configured_at(config: &RelationDhtBindingConfig, now: Instant) -> bool {
    config.announce
        && config.announce_external.is_some()
        && config.announce_deadline.is_some_and(|deadline| deadline > now)
}

fn task_active(config: &RelationDhtBindingConfig) -> bool {
    key_valid(config)
        && (config.lookup
            || (config.announce && config.announce_external.is_some() && config.announce_deadline.is_some()))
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

impl KeyFileStamp {
    fn new(metadata: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        let inode = {
            use std::os::unix::fs::MetadataExt;
            metadata.ino()
        };
        Self {
            len: metadata.len(),
            modified: metadata.modified().ok(),
            #[cfg(unix)]
            inode,
        }
    }
}

/// 读取密钥文件元数据；只用于判断缓存是否需要重新加载。
pub(crate) fn relation_key_stamp(path: &Path) -> Result<KeyFileStamp> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_file() {
        return Err(Error::Invalid("PEERING_RELATION_KEY_NOT_FILE"));
    }
    Ok(KeyFileStamp::new(&metadata))
}

/// 读取恰好 32 字节的关系发现密钥及其文件元数据；Unix 上拒绝非 0600 权限。
pub(crate) fn load_relation_key_with_stamp(path: &Path) -> Result<([u8; 32], KeyFileStamp)> {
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
    let stamp = KeyFileStamp::new(&metadata);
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
    Ok((key, stamp))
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
