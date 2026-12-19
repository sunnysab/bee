//! Signed multi-hop PATH installation (`REQUEST/OFFER/COMMIT/READY`) and local label leases.
//!
//! This crate is pure state: it consumes CONTROL envelopes that the runtime has
//! already cryptographically verified and returns [`Effect`]s for it to sign
//! (`New`) or forward (`Forward`). It never touches keys, sockets or DATA crypto;
//! [`Labels`] stays the only gate between a path transaction and the DATA plane.
//! `start`/`handle`/`tick`/`release` are idempotent per `path + generation` and
//! never reallocate a live label.
use bee_core::RpcFailure;
use bee_core::control::{Envelope, FUTURE_ISSUE_SKEW_SECS, IngressMode, Payload, Request};
use bee_core::identity::Trust;
use bee_core::label::{Action, Binding, Labels};
use bee_core::{EpochId, Error, NetworkId, NodeId, PathId, Result};
use std::collections::{BTreeMap, BTreeSet};

/// Install and wait-for-READY budget in local monotonic seconds.
pub const INSTALL_TIMEOUT: u64 = 10;
pub mod routing;
pub use routing::{
    CrossGraph, CrossPlannedRoute, PlanConstraints, PlannedLink, PlannedRoute, Planner,
};
/// Refresh interval cap; short leases refresh every `lease / 3`.
pub const REFRESH_CAP: u16 = 20;
/// Bound on live-plus-tombstone path entries per node.
pub const MAX_PATHS: usize = 1024;
/// Bound on outstanding source requests awaiting a correlated READY.
pub const MAX_PENDING: usize = 32;

pub const REASON_TIMEOUT: u16 = 4;
pub const REASON_EXPIRED: u16 = 4;
pub const REASON_REVOKED: u16 = 3;

/// 一条路径上某一跳能承载的 Mesh 帧长。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Capacity {
    /// 该出口不能承载 DATA。
    Unusable,
    /// 可用帧长，字节。
    Bytes(u16),
}

/// 向上游通告的路径容量。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TerminalReport {
    pub path: PathId,
    pub generation: u32,
    /// 0 表示路径不可用。
    pub capacity: u16,
    pub reference: [u8; 16],
}

/// 下游通告的容量样本，带自己的有效期。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample {
    /// 可用帧长；0 表示已证不可用。
    pub capacity: u16,
    /// 样本的单调时钟截止时间，单位为毫秒。
    pub expires_at_ms: u64,
}

/// 一条路径的容量属性，随路径释放。
#[derive(Clone, Debug, Default)]
pub struct PathMtu {
    /// 下游报告的值；None 表示没有当前报告，不是 0 也不是 1472。
    pub downstream: Option<Sample>,
    /// 上次通告给上游的值，只在变化时才需异步通知。
    pub advertised: Option<usize>,
    /// 当前轮次的标识和实际采纳报告的截止时间。
    pub sample_round: Option<([u8; 16], u64)>,
    /// 紧邻上一轮的确认样本及其 REFRESH 标识。
    pub previous: Option<Sample>,
    pub previous_round: Option<[u8; 16]>,
    /// 同一下游签名者的最近报告序号。
    pub last_report_seq: Option<u64>,
    /// 当前期望的 REFRESH 消息 ID。
    expected_refresh: Option<[u8; 16]>,
    /// 当前轮的最晚确认截止时间，后续报告只能收紧。
    round_deadline: Option<u64>,
    /// 中继已处理的最新源 REFRESH 序号。
    last_refresh_seq: Option<u64>,
}

impl PathMtu {
    #[cfg(test)]
    fn expect_refresh(&mut self, id: [u8; 16]) {
        self.expect_refresh_at(id, 0);
    }

    fn expect_refresh_at(&mut self, id: [u8; 16], now_ms: u64) {
        if self.expected_refresh != Some(id) {
            let previous = self.sample_round.and_then(|(reference, deadline)| {
                if reference == [0; 16] || self.expected_refresh != Some(reference) {
                    return None;
                }
                let mut sample = self.downstream?;
                sample.expires_at_ms = sample.expires_at_ms.min(deadline);
                Some((sample, reference))
            });
            self.previous = previous.map(|(sample, _)| sample);
            self.previous_round = previous.map(|(_, reference)| reference);
            self.expected_refresh = Some(id);
            self.sample_round = None;
            self.round_deadline = Some(now_ms.saturating_add(40_000));
        }
    }

    /// 返回当前有效的下游容量，过期时返回 None。
    pub fn effective_downstream(&self, now_ms: u64) -> Option<Capacity> {
        let sample = self.downstream?;
        if sample.expires_at_ms <= now_ms {
            return None;
        }
        if sample.capacity == 0 {
            Some(Capacity::Unusable)
        } else {
            Some(Capacity::Bytes(sample.capacity))
        }
    }

    fn confirmed_capacity(&self, now_ms: u64) -> Option<Capacity> {
        let (reference, deadline) = self.sample_round?;
        if reference == [0; 16] || self.expected_refresh != Some(reference) || deadline <= now_ms {
            return None;
        }
        self.effective_downstream(now_ms)
    }

    /// 返回紧邻两轮均未过期的确认容量中较小的值。
    pub fn stable_capacity(&self, now_ms: u64) -> Option<Capacity> {
        let current = self.confirmed_capacity(now_ms)?;
        let (reference, _) = self.sample_round?;
        let previous_reference = self.previous_round?;
        let previous = self.previous?;
        if previous_reference == [0; 16]
            || previous_reference == reference
            || previous.expires_at_ms <= now_ms
        {
            return None;
        }
        let capacity = match previous.capacity {
            0 => Capacity::Unusable,
            bytes => Capacity::Bytes(bytes),
        };
        Some(fold_capacity(current, capacity))
    }

    /// 记录样本；调用方负责检查报告序号。
    pub fn record(&mut self, sample: Sample) {
        self.downstream = Some(sample);
    }

    /// 更新通告值，并返回该值是否发生变化。
    pub fn advertise(&mut self, value: Option<usize>) -> bool {
        if self.advertised == value {
            return false;
        }
        self.advertised = value;
        true
    }
}

/// 折叠本跳与下游通告的容量，取较小值。
///
/// 任一跳不可用则整条路径不可用：下游送不到，上游再宽也没意义。
pub fn fold_capacity(local: Capacity, downstream: Capacity) -> Capacity {
    match (local, downstream) {
        (Capacity::Unusable, _) | (_, Capacity::Unusable) => Capacity::Unusable,
        (Capacity::Bytes(a), Capacity::Bytes(b)) => Capacity::Bytes(a.min(b)),
    }
}

/// What the runtime must do with one control action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    /// Sign with the local identity addressed to `recipient` and send to `next`.
    New {
        next: NodeId,
        recipient: NodeId,
        payload: Payload,
    },
    /// Decrement the incoming frame's hop_limit and send the unchanged signed frame to `next`.
    Forward { next: NodeId },
}

/// Local view the runtime must supply on every state transition.
pub struct Access<'a> {
    pub trust: &'a Trust,
    pub neighbors: &'a BTreeMap<NodeId, IngressMode>,
    pub epochs: &'a BTreeSet<(NodeId, EpochId)>,
}

/// A source's usable outbound binding: label belongs to the first hop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outbound {
    pub next: NodeId,
    pub label: u16,
    pub peer: NodeId,
    pub epoch: EpochId,
    pub mode: IngressMode,
    pub generation: u32,
    pub frame_budget: u16,
    /// Actual source lease deadline in the Installer's monotonic second domain.
    pub lease_deadline_secs: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Pending,
    Active,
    Draining,
    Dead,
}

struct Path {
    generation: u32,
    /// 当前路径代次的容量属性。
    mtu: PathMtu,
    hops: Vec<NodeId>,
    index: usize,
    epoch: EpochId,
    lease: u16,
    policy_hint: u16,
    frame_budget: u16,
    /// Source: label the first hop asked for. Otherwise: this node's inbound label.
    label: Option<u16>,
    /// Intermediate: label the next hop asked for.
    next_label: u16,
    input_mode: Option<IngressMode>,
    next_mode: Option<IngressMode>,
    phase: Phase,
    install_at: u64,
    /// Source only: monotonic instant the active outbound lease ends.
    deadline: u64,
    /// Source only: next periodic REFRESH instant.
    refresh_at: u64,
    /// Source only: signed request id -> (sent instant, requested lease).
    pending: BTreeMap<PathId, (u64, u16)>,
    retired: Option<(u64, u64)>,
    request_issued: Option<u64>,
    signature_until: u64,
}

const RETENTION_SECS: u64 = 1440;
const MAX_REPLAY_SOURCES: usize = 256;
// The maximum signed lifetime enforced by CONTROL decoding.
const CONTROL_LIFETIME_SECS: u64 = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ReplayFloor {
    issued_until: u64,
    /// Keep source-specific protection for this long in monotonic seconds after GC.
    retain_until: u64,
}

impl ReplayFloor {
    fn valid_until(self) -> u64 {
        self.issued_until.saturating_add(CONTROL_LIFETIME_SECS)
    }
}

struct ChurnPolicy {
    source_limit: usize,
    wall: u64,
    mono: u64,
    clock_ready: bool,
    floors: BTreeMap<NodeId, ReplayFloor>,
    /// Highest possible expiry covered by a pruned floor; never moves backwards.
    replay_wall_floor: u64,
}

pub struct Installer {
    local: NodeId,
    network: NetworkId,
    pub labels: Labels,
    paths: BTreeMap<PathId, Path>,
    churn: Option<ChurnPolicy>,
}

impl Installer {
    /// Every tracked path, including relay/destination paths and retained tombstones.
    /// Callers use `phase` and `hops` to decide which live paths need retirement.
    pub fn path_ids(&self) -> impl Iterator<Item = PathId> + '_ {
        self.paths.keys().copied()
    }

    /// Immediately revoke one path at any role and notify its adjacent hops.
    /// Unlike graceful source release, existing labels stop accepting DATA now.
    pub fn retire_path(&mut self, path: PathId, now: u64) -> Vec<Effect> {
        self.abort_path(path, now, REASON_REVOKED)
    }

    pub fn new(local: NodeId, network: NetworkId) -> Self {
        Self::with_label_start(local, network, 1)
    }

    /// 创建路径表时直接指定标签分配起点，避免构造后再替换整张标签表。
    pub fn with_label_start(local: NodeId, network: NetworkId, seed: u16) -> Self {
        Self {
            local,
            network,
            labels: Labels::with_start(seed),
            paths: BTreeMap::new(),
            churn: None,
        }
    }

    /// Opt-in extended retirement policy; existing tombstones and wire/state transitions remain unchanged.
    pub fn enable_churn_policy(&mut self, source_limit: usize) -> Result<()> {
        if !self.paths.is_empty()
            || self.churn.is_some()
            || !(1..=MAX_PATHS / 2).contains(&source_limit)
        {
            return Err(Error::Path(bee_core::PathError::BadPathChurnPolicy));
        }
        self.churn = Some(ChurnPolicy {
            source_limit,
            wall: 0,
            mono: 0,
            clock_ready: false,
            floors: BTreeMap::new(),
            replay_wall_floor: 0,
        });
        Ok(())
    }

    /// Trusted host clocks: wall seconds and the Installer's existing monotonic seconds.
    pub fn observe_time(&mut self, wall: u64, now_secs: u64) {
        if let Some(policy) = &mut self.churn {
            policy.wall = wall;
            policy.mono = policy.mono.max(now_secs);
            policy.clock_ready = true;
            let retired = self.retirement(now_secs);
            for path in self.paths.values_mut() {
                if matches!(path.phase, Phase::Dead | Phase::Draining) {
                    path.retired = path.retired.or(retired);
                }
            }
        }
    }

    pub fn observe_sent(&mut self, payload: &Payload, issued: u64, expires: u64) {
        if payload
            .path()
            .and_then(|(id, _)| self.paths.get(&id))
            .is_some_and(|path| path.retired.is_none())
        {
            self.remember_control(payload, issued, expires);
        }
    }

    fn remember_control(&mut self, payload: &Payload, issued: u64, expires: u64) {
        if self.churn.is_none() {
            return;
        }
        if let Some((id, generation)) = payload.path()
            && let Some(path) = self.paths.get_mut(&id)
            && path.generation == generation
        {
            path.signature_until = path.signature_until.max(expires);
            if matches!(payload, Payload::Request(_)) {
                path.request_issued =
                    Some(path.request_issued.map_or(issued, |old| old.max(issued)));
            }
        }
    }

    fn retirement(&self, now: u64) -> Option<(u64, u64)> {
        self.churn
            .as_ref()
            .filter(|policy| policy.clock_ready)
            .map(|policy| {
                (
                    now.max(policy.mono).saturating_add(RETENTION_SECS),
                    policy.wall.saturating_add(RETENTION_SECS),
                )
            })
    }

    /// Reclaims metadata only after clocks, signed windows, Labels and host I/O references retire.
    pub fn reap_retired(
        &mut self,
        wall: u64,
        now_secs: u64,
        retained_paths: &BTreeSet<PathId>,
    ) -> Vec<PathId> {
        self.observe_time(wall, now_secs);
        let Some(policy) = &mut self.churn else {
            return Vec::new();
        };
        // A floor's signed window usually predates path GC. Keep the per-source
        // cutoff for a separate monotonic window, then fold it into a wall expiry
        // watermark so even a later rollback cannot revive the covered requests.
        policy.floors.retain(|_, floor| {
            let valid_until = floor.valid_until();
            if policy.mono < floor.retain_until || wall < valid_until {
                return true;
            }
            policy.replay_wall_floor = policy.replay_wall_floor.max(valid_until);
            false
        });
        let mut removed = Vec::new();
        for (id, path) in &self.paths {
            if retained_paths.contains(id) || !matches!(path.phase, Phase::Dead | Phase::Draining) {
                continue;
            }
            let Some((mono_after, wall_after)) = path.retired else {
                continue;
            };
            let Some(issued) = path.request_issued else {
                continue;
            };
            if policy.mono < mono_after || wall < wall_after || wall < path.signature_until {
                continue;
            }
            if path.index > 0
                && path.label.is_some_and(|label| {
                    self.labels
                        .get(label)
                        .is_ok_and(|binding| binding.path == *id)
                })
            {
                continue;
            }
            let issued_until = issued
                .max(wall_after.saturating_sub(RETENTION_SECS))
                .saturating_add(FUTURE_ISSUE_SKEW_SECS);
            let floor = ReplayFloor {
                issued_until,
                retain_until: policy.mono.saturating_add(RETENTION_SECS),
            };
            let source = path.hops[0];
            if !policy.floors.contains_key(&source) && policy.floors.len() >= MAX_REPLAY_SOURCES {
                continue;
            }
            policy
                .floors
                .entry(source)
                .and_modify(|existing| {
                    existing.issued_until = existing.issued_until.max(floor.issued_until);
                    existing.retain_until = existing.retain_until.max(floor.retain_until);
                })
                .or_insert(floor);
            removed.push(*id);
        }
        for id in &removed {
            self.paths.remove(id);
        }
        removed
    }

    /// Checks source admission without allocating; `start` repeats these checks before mutation.
    pub fn check_start(&self, r: &Request, access: &Access) -> Result<()> {
        r.validate()?;
        self.access_ok(access)?;
        if r.source != self.local {
            return Err(Error::Path(bee_core::PathError::NotSource));
        }
        let index = self.index_of(&r.hops)?;
        if index != 0 {
            return Err(Error::Path(bee_core::PathError::NotSource));
        }
        self.validate_chain(r, 0, access)?;
        if let Some(policy) = &self.churn
            && !policy.clock_ready
        {
            return Err(Error::Path(bee_core::PathError::PathClockRequired));
        }
        if let Some(p) = self.paths.get(&r.path) {
            if p.generation == r.generation
                && p.hops == r.hops
                && p.epoch == r.epoch
                && p.lease == r.lease
                && p.policy_hint == r.policy_hint
                && p.frame_budget == r.frame_budget
            {
                return Ok(());
            }
            return Err(Error::Path(bee_core::PathError::ImmutablePath));
        }
        self.reserve_slot(r.source)
    }

    /// Source-side request. Installs the transaction and returns the REQUEST to sign.
    pub fn start(&mut self, r: Request, now: u64, access: &Access) -> Result<Vec<Effect>> {
        self.check_start(&r, access)?;
        if self.paths.contains_key(&r.path) {
            return Ok(Vec::new());
        }
        self.paths.insert(
            r.path,
            Path {
                generation: r.generation,
                mtu: PathMtu::default(),
                hops: r.hops.clone(),
                index: 0,
                epoch: r.epoch,
                lease: r.lease,
                policy_hint: r.policy_hint,
                frame_budget: r.frame_budget,
                label: None,
                next_label: 0,
                input_mode: None,
                // 首个 OFFER 可能在换钥后才到达，REQUEST 发出时就要固定下一跳代次。
                next_mode: Some(access.neighbors[&r.hops[1]]),
                phase: Phase::Pending,
                install_at: now,
                deadline: 0,
                refresh_at: 0,
                pending: BTreeMap::new(),
                retired: None,
                request_issued: self.churn.as_ref().map(|policy| policy.wall),
                signature_until: 0,
            },
        );
        Ok(vec![Effect::New {
            next: r.hops[1],
            recipient: r.target,
            payload: Payload::Request(r),
        }])
    }

    /// Process one already-verified CONTROL envelope received from `ingress`.
    pub fn handle(
        &mut self,
        e: &Envelope,
        ingress: NodeId,
        now: u64,
        access: &Access,
    ) -> Result<Vec<Effect>> {
        self.handle_at(e, ingress, now, now.saturating_mul(1000), access)
    }

    /// 使用单调毫秒精度处理 CONTROL；其他路径状态沿用秒时钟。
    pub fn handle_ms(
        &mut self,
        e: &Envelope,
        ingress: NodeId,
        now_ms: u64,
        access: &Access,
    ) -> Result<Vec<Effect>> {
        self.handle_at(e, ingress, now_ms / 1000, now_ms, access)
    }

    fn handle_at(
        &mut self,
        e: &Envelope,
        ingress: NodeId,
        now: u64,
        now_ms: u64,
        access: &Access,
    ) -> Result<Vec<Effect>> {
        self.access_ok(access)?;
        let was_retired = e
            .payload
            .path()
            .and_then(|(id, _)| self.paths.get(&id))
            .is_some_and(|path| path.retired.is_some());
        let effects = match &e.payload {
            Payload::Request(r) => self.on_request(r, e, ingress, now, access),
            Payload::Offer { .. } => self.on_offer(e, ingress, now, access),
            Payload::Commit { .. } => self.on_commit(e, ingress, now, access),
            Payload::Ready { .. } => self.on_ready(e, ingress, now, access),
            Payload::Refresh { .. } => self.on_refresh(e, ingress, now, now_ms, access),
            // Teardown keeps its own origin/ingress checks; it must work after ACL loss.
            Payload::Release { .. } => self.on_release(e, ingress, now),
            Payload::Abort { .. } => self.on_abort(e, ingress, now),
            _ => Err(Error::Path(bee_core::PathError::UnsupportedPathMessage)),
        }?;
        if !was_retired {
            self.remember_control(&e.payload, e.issued, e.expires);
        }
        Ok(effects)
    }

    /// Record the id the runtime assigned to a source-signed COMMIT/REFRESH so a
    /// READY can be correlated. `deadline` is later derived from this sent instant,
    /// never from READY receipt.
    pub fn sent(&mut self, payload: &Payload, id: PathId, now: u64) -> Result<()> {
        self.sent_at(payload, id, now, now.saturating_mul(1000))
    }

    /// 使用单调毫秒精度记录源端签出的消息。
    pub fn sent_ms(&mut self, payload: &Payload, id: PathId, now_ms: u64) -> Result<()> {
        self.sent_at(payload, id, now_ms / 1000, now_ms)
    }

    fn sent_at(&mut self, payload: &Payload, id: PathId, now: u64, now_ms: u64) -> Result<()> {
        let (path, generation, lease) = match payload {
            Payload::Commit { path, generation } => (*path, *generation, None),
            Payload::Refresh {
                path,
                generation,
                lease,
            } => (*path, *generation, Some(*lease)),
            _ => return Err(Error::Path(bee_core::PathError::NotSourceRequest)),
        };
        let p = self
            .paths
            .get_mut(&path)
            .ok_or(Error::Path(bee_core::PathError::NoPath))?;
        if p.index != 0
            || p.generation != generation
            || matches!(p.phase, Phase::Dead | Phase::Draining)
        {
            return Err(Error::Path(bee_core::PathError::NotSourceRequest));
        }
        let lease = lease.unwrap_or(p.lease);
        // First call wins: a repeat of the same id must not move the sent instant,
        // which READY turns into the lease deadline. An uncorrelated request only
        // holds a slot for one install window.
        p.pending
            .retain(|_, (sent_at, _)| now < sent_at.saturating_add(INSTALL_TIMEOUT));
        if !p.pending.contains_key(&id)
            && p.pending.len() >= MAX_PENDING
            && let Some(oldest) = p
                .pending
                .iter()
                .min_by_key(|(req_id, (sent_at, _))| (*sent_at, **req_id))
                .map(|(req_id, _)| *req_id)
        {
            p.pending.remove(&oldest);
        }
        p.pending.entry(id).or_insert((now, lease));
        if matches!(payload, Payload::Refresh { .. }) {
            p.mtu.expect_refresh_at(id, now_ms);
        }
        Ok(())
    }

    /// Outbound binding for DATA. Only an active, unexpired source path is usable.
    pub fn route(&self, path: PathId, now: u64) -> Result<Outbound> {
        let p = self
            .paths
            .get(&path)
            .ok_or(Error::Path(bee_core::PathError::NoPath))?;
        if p.index != 0 {
            return Err(Error::Path(bee_core::PathError::NotSource));
        }
        if p.phase != Phase::Active || p.deadline <= now {
            return Err(Error::Path(bee_core::PathError::PathNotActive));
        }
        let label = p.label.ok_or(Error::Path(bee_core::PathError::NoLabel))?;
        Ok(Outbound {
            next: p.hops[1],
            label,
            peer: p.hops[p.hops.len() - 1],
            epoch: p.epoch,
            mode: p
                .next_mode
                .ok_or(Error::Path(bee_core::PathError::NoEgressMode))?,
            generation: p.generation,
            lease_deadline_secs: p.deadline,
            frame_budget: p.frame_budget,
        })
    }

    /// Source-initiated graceful teardown; downstream labels drain, never revoke.
    /// `_now` is part of the runtime contract but a source owns no inbound label.
    pub fn release(&mut self, path: PathId, now: u64) -> Result<Vec<Effect>> {
        let p = self
            .paths
            .get(&path)
            .ok_or(Error::Path(bee_core::PathError::NoPath))?;
        if p.index != 0 {
            return Err(Error::Path(bee_core::PathError::NotSource));
        }
        match p.phase {
            Phase::Dead => return Err(Error::Path(bee_core::PathError::PathDead)),
            Phase::Draining => return Ok(Vec::new()),
            _ => {}
        }
        let hops = p.hops.clone();
        let generation = p.generation;
        let retired = self.retirement(now);
        let p = self.paths.get_mut(&path).expect("checked");
        p.phase = Phase::Draining;
        p.mtu = PathMtu::default();
        p.retired = p.retired.or(retired);
        p.deadline = 0;
        p.refresh_at = 0;
        p.pending.clear();
        Ok(vec![Effect::New {
            next: hops[1],
            recipient: hops[hops.len() - 1],
            payload: Payload::Release { path, generation },
        }])
    }

    /// Periodic driver: lease/install timeouts, authorization and neighbor loss,
    /// and source REFRESH generation. Returns ABORT effects for revoked paths.
    pub fn tick(&mut self, now: u64, access: &Access) -> Vec<Effect> {
        self.labels.reap(now);
        if access.trust.network != self.network {
            return Vec::new();
        }
        let mut effects = Vec::new();
        let ids: Vec<PathId> = self.paths.keys().copied().collect();
        for id in ids {
            let Some(p) = self.paths.get(&id) else {
                continue;
            };
            if p.phase == Phase::Dead {
                continue;
            }
            let (index, n, hops, generation, phase, label, lease, epoch) = (
                p.index,
                p.hops.len(),
                p.hops.clone(),
                p.generation,
                p.phase,
                p.label,
                p.lease,
                p.epoch,
            );
            // 待安装路径已绑定的逐跳代次过期后，后续 COMMIT 或 READY 无法再通过校验。
            if !self.authorized(&hops, index, epoch, access)
                || (phase == Phase::Pending && !self.current_modes(id, access))
            {
                effects.extend(self.abort_path(id, now, REASON_REVOKED));
                continue;
            }
            match phase {
                Phase::Pending => {
                    let install_at = self.paths[&id].install_at;
                    if now >= install_at.saturating_add(INSTALL_TIMEOUT) {
                        effects.extend(self.abort_path(id, now, REASON_TIMEOUT));
                    }
                }
                Phase::Active if index > 0 => {
                    let expired = match label {
                        Some(l) => self
                            .labels
                            .get(l)
                            .map(|b| b.lease_until <= now)
                            .unwrap_or(true),
                        None => true,
                    };
                    if expired {
                        effects.extend(self.abort_path(id, now, REASON_EXPIRED));
                    }
                }
                Phase::Active => {
                    let (deadline, refresh_at) = {
                        let p = self.paths.get_mut(&id).expect("checked");
                        // Pruning an uncorrelated pending entry must never abort a path
                        // whose active deadline is still in the future.
                        p.pending.retain(|_, (sent_at, _)| {
                            now < sent_at.saturating_add(INSTALL_TIMEOUT)
                        });
                        (p.deadline, p.refresh_at)
                    };
                    if deadline <= now {
                        effects.extend(self.abort_path(id, now, REASON_EXPIRED));
                    } else if now >= refresh_at {
                        effects.push(Effect::New {
                            next: hops[1],
                            recipient: hops[n - 1],
                            payload: Payload::Refresh {
                                path: id,
                                generation,
                                lease,
                            },
                        });
                        let p = self.paths.get_mut(&id).expect("checked");
                        p.refresh_at = now.saturating_add(interval(lease));
                    }
                }
                Phase::Draining | Phase::Dead => {}
            }
        }
        effects
    }

    /// A transport loss only invalidates paths using that peer as this node's adjacent hop.
    pub fn invalidate_neighbor(&mut self, peer: NodeId, now: u64) -> Vec<Effect> {
        let affected: Vec<_> = self
            .paths
            .iter()
            .filter(|(_, p)| {
                p.phase != Phase::Dead
                    && (p.index.checked_sub(1).and_then(|i| p.hops.get(i)) == Some(&peer)
                        || p.hops.get(p.index + 1) == Some(&peer))
            })
            .map(|(id, _)| *id)
            .collect();
        let mut effects = Vec::new();
        for id in affected {
            effects.extend(self.abort_path(id, now, REASON_REVOKED));
        }
        effects
    }

    /// Event-driven invalidation must precede the next queued DATA batch.
    pub fn invalidate(&mut self, peer: NodeId, now: u64) -> Vec<Effect> {
        let affected: Vec<_> = self
            .paths
            .iter()
            .filter(|(_, p)| p.hops.contains(&peer) && p.phase != Phase::Dead)
            .map(|(id, _)| *id)
            .collect();
        let mut effects = Vec::new();
        for path in affected {
            effects.extend(self.abort_path(path, now, REASON_REVOKED));
        }
        effects
    }

    /// Retire every local path without emitting network effects; retain replay tombstones.
    pub fn retire_all(&mut self, now: u64) {
        let ids: Vec<_> = self
            .paths
            .iter()
            .filter(|(_, path)| path.phase != Phase::Dead)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            self.kill(id, now);
        }
    }

    /// Paths in the ACTIVE phase; pending and draining paths do not count.
    pub fn active_count(&self) -> usize {
        self.paths
            .values()
            .filter(|p| p.phase == Phase::Active)
            .count()
    }

    fn on_request(
        &mut self,
        r: &Request,
        e: &Envelope,
        ingress: NodeId,
        now: u64,
        access: &Access,
    ) -> Result<Vec<Effect>> {
        // Cheap public-API defense: envelopes may arrive fabricated in tests.
        r.validate()?;
        if e.origin != r.source || e.recipient != r.target {
            return Err(Error::Path(bee_core::PathError::BadRequestOrigin));
        }
        let index = self.index_of(&r.hops)?;
        if index == 0 {
            return Err(Error::Path(bee_core::PathError::SourceReflected));
        }
        self.validate_chain(r, index, access)?;
        if let Some(policy) = &self.churn {
            if !policy.clock_ready {
                return Err(Error::Path(bee_core::PathError::PathClockRequired));
            }
            if !self.paths.contains_key(&r.path)
                && (e.expires <= policy.replay_wall_floor
                    || policy
                        .floors
                        .get(&r.source)
                        .is_some_and(|floor| e.issued <= floor.issued_until))
            {
                return Err(Error::Path(bee_core::PathError::StalePathRequest));
            }
        }
        if ingress != r.hops[index - 1] {
            return Err(Error::Path(bee_core::PathError::BadIngress));
        }
        if let Some(p) = self.paths.get(&r.path) {
            if p.generation != r.generation
                || p.hops != r.hops
                || p.epoch != r.epoch
                || p.lease != r.lease
                || p.policy_hint != r.policy_hint
                || p.frame_budget != r.frame_budget
            {
                return Err(Error::Path(bee_core::PathError::ImmutablePath));
            }
            return match p.phase {
                Phase::Dead | Phase::Draining => Err(Error::Path(bee_core::PathError::PathDead)),
                Phase::Pending if !self.current_modes(r.path, access) => {
                    Err(Error::Path(bee_core::PathError::StaleHopEpoch))
                }
                _ if index + 1 == r.hops.len() => Ok(vec![self.offer(r.path)?]),
                _ => Ok(vec![Effect::Forward {
                    next: r.hops[index + 1],
                }]),
            };
        }
        self.reserve_slot(r.source)?;
        let label = if index + 1 == r.hops.len() {
            let action = Action::Deliver {
                peer: r.source,
                epoch: r.epoch,
            };
            Some(self.allocate(
                r.path,
                r.generation,
                (ingress, access.neighbors[&ingress]),
                action,
                now.saturating_add(INSTALL_TIMEOUT),
            )?)
        } else {
            None
        };
        self.paths.insert(
            r.path,
            Path {
                generation: r.generation,
                mtu: PathMtu::default(),
                hops: r.hops.clone(),
                index,
                epoch: r.epoch,
                lease: r.lease,
                policy_hint: r.policy_hint,
                frame_budget: r.frame_budget,
                label,
                next_label: 0,
                input_mode: Some(access.neighbors[&ingress]),
                next_mode: r.hops.get(index + 1).map(|next| access.neighbors[next]),
                phase: Phase::Pending,
                install_at: now,
                deadline: 0,
                refresh_at: 0,
                pending: BTreeMap::new(),
                retired: None,
                request_issued: Some(e.issued),
                signature_until: e.expires,
            },
        );
        match label {
            Some(_) => Ok(vec![self.offer(r.path)?]),
            None => Ok(vec![Effect::Forward {
                next: r.hops[index + 1],
            }]),
        }
    }

    fn on_offer(
        &mut self,
        e: &Envelope,
        ingress: NodeId,
        now: u64,
        access: &Access,
    ) -> Result<Vec<Effect>> {
        let Payload::Offer {
            path,
            index,
            label,
            downstream,
            downstream_label,
            generation,
            action,
            lease: granted,
            ingress: offered_ingress,
            capacity: _,
        } = &e.payload
        else {
            return Err(Error::Path(bee_core::PathError::UnsupportedPathMessage));
        };
        let (pindex, n, hops, epoch, phase, stored, stored_down, lease, stored_gen) = {
            let p = self
                .paths
                .get(path)
                .ok_or(Error::Path(bee_core::PathError::NoPath))?;
            (
                p.index,
                p.hops.len(),
                p.hops.clone(),
                p.epoch,
                p.phase,
                p.label,
                p.next_label,
                p.lease,
                p.generation,
            )
        };
        if *generation != stored_gen {
            return Err(Error::Path(bee_core::PathError::StaleGeneration));
        }
        match phase {
            Phase::Dead | Phase::Draining => {
                return Err(Error::Path(bee_core::PathError::PathDead));
            }
            _ => {}
        }
        if pindex + 1 != usize::from(*index) || pindex + 1 >= n {
            return Err(Error::Path(bee_core::PathError::BadOfferIndex));
        }
        let up = hops[pindex + 1];
        if e.origin != up || ingress != up || e.recipient != self.local {
            return Err(Error::Path(bee_core::PathError::BadIngress));
        }
        // ACL, adjacency and Session can be revoked between ticks; re-check per message.
        if !self.authorized(&hops, pindex, epoch, access) {
            return Err(Error::Rpc(RpcFailure::NotAuthorized));
        }
        if *label == 0 {
            return Err(Error::Path(bee_core::PathError::InvalidLabel));
        }
        if *granted != lease {
            return Err(Error::Path(bee_core::PathError::LeaseMismatch));
        }
        let expected_action = if pindex + 1 == n - 1 { 1 } else { 2 };
        if *action != expected_action {
            return Err(Error::Path(bee_core::PathError::BadOfferAction));
        }
        if pindex + 1 == n - 1 {
            if *downstream != [0; 32] || *downstream_label != 0 {
                return Err(Error::Path(bee_core::PathError::BadOfferDownstream));
            }
        } else if *downstream != hops[pindex + 2] || *downstream_label == 0 {
            return Err(Error::Path(bee_core::PathError::BadOfferDownstream));
        }
        let p = &self.paths[path];
        if stored.is_some() && p.next_mode != Some(*offered_ingress) {
            return Err(Error::Path(bee_core::PathError::OfferModeChanged));
        }
        if phase == Phase::Pending
            && (p.next_mode != Some(*offered_ingress) || !self.current_modes(*path, access))
        {
            return Err(Error::Path(bee_core::PathError::StaleHopEpoch));
        }
        if phase == Phase::Pending && now >= p.install_at.saturating_add(INSTALL_TIMEOUT) {
            return Err(Error::Path(bee_core::PathError::Expired));
        }
        let install_deadline = p.install_at.saturating_add(INSTALL_TIMEOUT);
        if let Some(existing) = stored {
            if pindex == 0 {
                if existing != *label {
                    return Err(Error::Path(bee_core::PathError::OfferChanged));
                }
                if phase == Phase::Active || !self.paths[path].pending.is_empty() {
                    // An outstanding COMMIT/REFRESH keeps its original id and sent
                    // instant; the transport retransmits it instead of a new one.
                    return Ok(Vec::new());
                }
                let target = hops[n - 1];
                return Ok(vec![Effect::New {
                    next: up,
                    recipient: target,
                    payload: Payload::Commit {
                        path: *path,
                        generation: *generation,
                    },
                }]);
            }
            if stored_down != *label {
                return Err(Error::Path(bee_core::PathError::OfferChanged));
            }
            return Ok(vec![self.offer(*path)?]);
        }
        if pindex == 0 {
            let p = self.paths.get_mut(path).expect("checked");
            p.label = Some(*label);
            let target = hops[n - 1];
            Ok(vec![Effect::New {
                next: up,
                recipient: target,
                payload: Payload::Commit {
                    path: *path,
                    generation: *generation,
                },
            }])
        } else {
            let next = hops[pindex + 1];
            // DATA arrives from the upstream hop, not from the OFFER's downstream sender.
            let own = self.allocate(
                *path,
                *generation,
                (
                    hops[pindex - 1],
                    self.paths[path].input_mode.expect("inbound path mode"),
                ),
                Action::Forward {
                    next,
                    label: *label,
                    mode: *offered_ingress,
                },
                install_deadline,
            )?;
            let p = self.paths.get_mut(path).expect("checked");
            p.label = Some(own);
            p.next_label = *label;
            Ok(vec![self.offer(*path)?])
        }
    }

    fn on_commit(
        &mut self,
        e: &Envelope,
        ingress: NodeId,
        now: u64,
        access: &Access,
    ) -> Result<Vec<Effect>> {
        let Payload::Commit { path, generation } = &e.payload else {
            return Err(Error::Path(bee_core::PathError::UnsupportedPathMessage));
        };
        let (pindex, n, hops, epoch, phase, label, lease, stored_gen) = {
            let p = self
                .paths
                .get(path)
                .ok_or(Error::Path(bee_core::PathError::NoPath))?;
            (
                p.index,
                p.hops.len(),
                p.hops.clone(),
                p.epoch,
                p.phase,
                p.label,
                p.lease,
                p.generation,
            )
        };
        if *generation != stored_gen {
            return Err(Error::Path(bee_core::PathError::StaleGeneration));
        }
        if pindex == 0 {
            return Err(Error::Path(bee_core::PathError::SourceReflected));
        }
        if e.origin != hops[0] {
            return Err(Error::Path(bee_core::PathError::BadCommitOrigin));
        }
        if e.recipient != hops[n - 1] {
            return Err(Error::Path(bee_core::PathError::BadCommitRecipient));
        }
        if ingress != hops[pindex - 1] {
            return Err(Error::Path(bee_core::PathError::BadIngress));
        }
        // Activation is state-changing: re-check ACL, adjacency and Session now.
        if !self.authorized(&hops, pindex, epoch, access) {
            return Err(Error::Rpc(RpcFailure::NotAuthorized));
        }
        match phase {
            Phase::Dead | Phase::Draining => {
                return Err(Error::Path(bee_core::PathError::PathDead));
            }
            _ => {}
        }
        if phase == Phase::Pending
            && now >= self.paths[path].install_at.saturating_add(INSTALL_TIMEOUT)
        {
            return Err(Error::Path(bee_core::PathError::Expired));
        }
        let label = label.ok_or(Error::Path(bee_core::PathError::NoLabel))?;
        if self.labels.get(label)?.lease_until <= now {
            return Err(Error::Path(bee_core::PathError::Expired));
        }
        if phase == Phase::Pending {
            if !self.current_modes(*path, access) {
                return Err(Error::Path(bee_core::PathError::StaleHopEpoch));
            }
            self.labels.activate(label, *path, stored_gen, now)?;
            self.labels
                .refresh(label, now.saturating_add(u64::from(lease)), now)?;
            self.paths.get_mut(path).expect("checked").phase = Phase::Active;
        }
        if pindex + 1 == n {
            Ok(vec![Effect::New {
                next: hops[pindex - 1],
                recipient: hops[0],
                payload: Payload::Ready {
                    path: *path,
                    generation: stored_gen,
                    lease,
                    request_id: e.id,
                },
            }])
        } else {
            Ok(vec![Effect::Forward {
                next: hops[pindex + 1],
            }])
        }
    }

    fn on_ready(
        &mut self,
        e: &Envelope,
        ingress: NodeId,
        now: u64,
        access: &Access,
    ) -> Result<Vec<Effect>> {
        let Payload::Ready {
            path,
            generation,
            lease,
            request_id,
        } = &e.payload
        else {
            return Err(Error::Path(bee_core::PathError::UnsupportedPathMessage));
        };
        let (pindex, n, hops, epoch, phase, stored_gen) = {
            let p = self
                .paths
                .get(path)
                .ok_or(Error::Path(bee_core::PathError::NoPath))?;
            (
                p.index,
                p.hops.len(),
                p.hops.clone(),
                p.epoch,
                p.phase,
                p.generation,
            )
        };
        if *generation != stored_gen {
            return Err(Error::Path(bee_core::PathError::StaleGeneration));
        }
        if pindex + 1 == n {
            return Err(Error::Path(bee_core::PathError::DestinationReady));
        }
        if e.origin != hops[n - 1] {
            return Err(Error::Path(bee_core::PathError::BadReadySigner));
        }
        if e.recipient != hops[0] {
            return Err(Error::Path(bee_core::PathError::BadReadyRecipient));
        }
        if ingress != hops[pindex + 1] {
            return Err(Error::Path(bee_core::PathError::BadIngress));
        }
        if !self.authorized(&hops, pindex, epoch, access) {
            return Err(Error::Rpc(RpcFailure::NotAuthorized));
        }
        match phase {
            Phase::Dead | Phase::Draining => {
                return Err(Error::Path(bee_core::PathError::PathDead));
            }
            _ => {}
        }
        if pindex != 0 {
            if phase != Phase::Active {
                return Err(Error::Path(bee_core::PathError::PathNotActive));
            }
            return Ok(vec![Effect::Forward {
                next: hops[pindex - 1],
            }]);
        }
        if phase == Phase::Pending {
            if now >= self.paths[path].install_at.saturating_add(INSTALL_TIMEOUT) {
                return Err(Error::Path(bee_core::PathError::Expired));
            }
            if !self.current_modes(*path, access) {
                return Err(Error::Path(bee_core::PathError::StaleHopEpoch));
            }
        }
        let Some((sent_at, expected_lease)) = self.paths[path].pending.get(request_id).copied()
        else {
            // Stale or duplicate READY: it must never extend a newer refresh.
            return Ok(Vec::new());
        };
        if *lease != expected_lease {
            return Err(Error::Path(bee_core::PathError::LeaseMismatch));
        }
        let candidate = sent_at.saturating_add(u64::from(*lease));
        if phase == Phase::Pending && candidate <= now {
            return Ok(Vec::new());
        }
        let p = self.paths.get_mut(path).expect("checked");
        p.pending.remove(request_id);
        if phase == Phase::Pending {
            p.phase = Phase::Active;
            p.deadline = candidate;
            p.refresh_at = now.saturating_add(interval(*lease));
        } else if candidate > p.deadline {
            p.deadline = candidate;
            p.refresh_at = p.refresh_at.min(now.saturating_add(interval(*lease)));
        }
        let deadline = p.deadline;
        p.pending
            .retain(|_, (sent, req_lease)| sent.saturating_add(u64::from(*req_lease)) > deadline);
        Ok(Vec::new())
    }

    fn on_refresh(
        &mut self,
        e: &Envelope,
        ingress: NodeId,
        now: u64,
        now_ms: u64,
        access: &Access,
    ) -> Result<Vec<Effect>> {
        let Payload::Refresh {
            path,
            generation,
            lease,
        } = &e.payload
        else {
            return Err(Error::Path(bee_core::PathError::UnsupportedPathMessage));
        };
        let (pindex, n, hops, epoch, phase, label, stored_gen, requested) = {
            let p = self
                .paths
                .get(path)
                .ok_or(Error::Path(bee_core::PathError::NoPath))?;
            (
                p.index,
                p.hops.len(),
                p.hops.clone(),
                p.epoch,
                p.phase,
                p.label,
                p.generation,
                p.lease,
            )
        };
        if *generation != stored_gen {
            return Err(Error::Path(bee_core::PathError::StaleGeneration));
        }
        if pindex == 0 {
            return Err(Error::Path(bee_core::PathError::SourceReflected));
        }
        if e.origin != hops[0] {
            return Err(Error::Path(bee_core::PathError::BadRefreshOrigin));
        }
        if e.recipient != hops[n - 1] {
            return Err(Error::Path(bee_core::PathError::BadRefreshRecipient));
        }
        if ingress != hops[pindex - 1] {
            return Err(Error::Path(bee_core::PathError::BadIngress));
        }
        // Extending a lease is state-changing; revoked ACL/adjacency/Session must fail.
        if !self.authorized(&hops, pindex, epoch, access) {
            return Err(Error::Rpc(RpcFailure::NotAuthorized));
        }
        if phase != Phase::Active {
            return Err(Error::Path(bee_core::PathError::PathNotActive));
        }
        if *lease != requested {
            return Err(Error::Path(bee_core::PathError::LeaseMismatch));
        }
        if !self.current_modes(*path, access) {
            return Err(Error::Path(bee_core::PathError::StaleHopEpoch));
        }
        let label = label.ok_or(Error::Path(bee_core::PathError::NoLabel))?;
        self.labels
            .refresh(label, now.saturating_add(u64::from(*lease)), now)?;
        let mtu = &mut self.paths.get_mut(path).expect("checked").mtu;
        if mtu
            .last_refresh_seq
            .is_none_or(|sequence| e.sequence > sequence)
        {
            mtu.last_refresh_seq = Some(e.sequence);
            mtu.expect_refresh_at(e.id, now_ms);
        }
        if pindex + 1 == n {
            Ok(vec![Effect::New {
                next: hops[pindex - 1],
                recipient: hops[0],
                payload: Payload::Ready {
                    path: *path,
                    generation: stored_gen,
                    lease: *lease,
                    request_id: e.id,
                },
            }])
        } else {
            Ok(vec![Effect::Forward {
                next: hops[pindex + 1],
            }])
        }
    }

    fn on_release(&mut self, e: &Envelope, ingress: NodeId, now: u64) -> Result<Vec<Effect>> {
        let Payload::Release { path, generation } = &e.payload else {
            return Err(Error::Path(bee_core::PathError::UnsupportedPathMessage));
        };
        let (pindex, n, hops, phase, label) = {
            let p = self
                .paths
                .get(path)
                .ok_or(Error::Path(bee_core::PathError::NoPath))?;
            (p.index, p.hops.len(), p.hops.clone(), p.phase, p.label)
        };
        if *generation != self.paths[path].generation {
            return Err(Error::Path(bee_core::PathError::StaleGeneration));
        }
        if pindex == 0 {
            return Err(Error::Path(bee_core::PathError::SourceReflected));
        }
        if e.origin != hops[0] {
            return Err(Error::Path(bee_core::PathError::BadReleaseOrigin));
        }
        if e.recipient != hops[n - 1] {
            return Err(Error::Path(bee_core::PathError::BadReleaseRecipient));
        }
        if ingress != hops[pindex - 1] {
            return Err(Error::Path(bee_core::PathError::BadIngress));
        }
        if phase == Phase::Dead {
            return Err(Error::Path(bee_core::PathError::PathDead));
        }
        if let Some(label) = label
            && self
                .labels
                .get(label)
                .is_ok_and(|binding| binding.path == *path && binding.generation == *generation)
        {
            self.labels.release(label, now)?;
        }
        let retired = self.retirement(now);
        let path_state = self.paths.get_mut(path).expect("checked");
        path_state.phase = Phase::Draining;
        path_state.mtu = PathMtu::default();
        path_state.retired = path_state.retired.or(retired);
        if pindex + 1 == n {
            Ok(Vec::new())
        } else {
            Ok(vec![Effect::Forward {
                next: hops[pindex + 1],
            }])
        }
    }

    fn on_abort(&mut self, e: &Envelope, ingress: NodeId, now: u64) -> Result<Vec<Effect>> {
        let Payload::Abort {
            path,
            generation,
            reason,
        } = &e.payload
        else {
            return Err(Error::Path(bee_core::PathError::UnsupportedPathMessage));
        };
        let (pindex, n, hops, phase) = {
            let p = self
                .paths
                .get(path)
                .ok_or(Error::Path(bee_core::PathError::NoPath))?;
            (p.index, p.hops.len(), p.hops.clone(), p.phase)
        };
        if *generation != self.paths[path].generation {
            return Err(Error::Path(bee_core::PathError::StaleGeneration));
        }
        if !hops.contains(&e.origin) || e.recipient != self.local {
            return Err(Error::Path(bee_core::PathError::BadAbortOrigin));
        }
        let prev = if pindex > 0 {
            Some(hops[pindex - 1])
        } else {
            None
        };
        let next = if pindex + 1 < n {
            Some(hops[pindex + 1])
        } else {
            None
        };
        if Some(ingress) != prev && Some(ingress) != next {
            return Err(Error::Path(bee_core::PathError::BadIngress));
        }
        if phase == Phase::Dead {
            return Ok(Vec::new());
        }
        self.kill(*path, now);
        let onward = if Some(ingress) == prev { next } else { prev };
        Ok(onward
            .map(|t| {
                vec![Effect::New {
                    next: t,
                    recipient: t,
                    payload: Payload::Abort {
                        path: *path,
                        generation: *generation,
                        reason: *reason,
                    },
                }]
            })
            .unwrap_or_default())
    }

    fn kill(&mut self, path: PathId, now: u64) {
        let retired = self.retirement(now);
        let Some(p) = self.paths.get_mut(&path) else {
            return;
        };
        p.phase = Phase::Dead;
        p.mtu = PathMtu::default();
        p.retired = p.retired.or(retired);
        p.deadline = 0;
        p.refresh_at = 0;
        p.pending.clear();
        // Only index > 0 owns an inbound label; a source's `label` belongs to the first hop.
        if p.index > 0
            && let Some(label) = p.label
            && self
                .labels
                .get(label)
                .is_ok_and(|binding| binding.path == path && binding.generation == p.generation)
        {
            let _ = self.labels.revoke(label, now);
        }
    }

    /// Revoke locally and ABORT every adjacent hop on the path.
    fn abort_path(&mut self, path: PathId, now: u64, reason: u16) -> Vec<Effect> {
        let Some(p) = self.paths.get(&path) else {
            return Vec::new();
        };
        if p.phase == Phase::Dead {
            return Vec::new();
        }
        let (index, n, hops, generation) = (p.index, p.hops.len(), p.hops.clone(), p.generation);
        self.kill(path, now);
        let mut out = Vec::new();
        if index > 0 {
            out.push(abort_effect(&hops, index - 1, path, generation, reason));
        }
        if index + 1 < n {
            out.push(abort_effect(&hops, index + 1, path, generation, reason));
        }
        out
    }

    fn allocate(
        &mut self,
        path: PathId,
        generation: u32,
        ingress: (NodeId, IngressMode),
        action: Action,
        install_deadline: u64,
    ) -> Result<u16> {
        self.labels.allocate(Binding::pending(
            self.network,
            path,
            generation,
            ingress.0,
            action,
            ingress.1,
            install_deadline,
        ))
    }

    fn offer(&self, path: PathId) -> Result<Effect> {
        let p = self
            .paths
            .get(&path)
            .ok_or(Error::Path(bee_core::PathError::NoPath))?;
        let label = p.label.ok_or(Error::Path(bee_core::PathError::NoLabel))?;
        let binding = self.labels.get(label)?;
        let prev = p.hops[p.index - 1];
        let terminal = p.index + 1 == p.hops.len();
        Ok(Effect::New {
            next: prev,
            recipient: prev,
            payload: Payload::Offer {
                ingress: binding.mode,
                path,
                index: p.index as u8,
                label,
                downstream: if terminal {
                    [0; 32]
                } else {
                    p.hops[p.index + 1]
                },
                downstream_label: p.next_label,
                generation: p.generation,
                action: if terminal { 1 } else { 2 },
                lease: p.lease,
                capacity: None,
            },
        })
    }

    fn current_modes(&self, path: PathId, access: &Access) -> bool {
        let p = &self.paths[&path];
        if p.input_mode
            .is_some_and(|mode| access.neighbors.get(&p.hops[p.index - 1]) != Some(&mode))
        {
            return false;
        }
        if p.index + 1 < p.hops.len()
            && p.next_mode
                .is_some_and(|mode| access.neighbors.get(&p.hops[p.index + 1]) != Some(&mode))
        {
            return false;
        }
        true
    }

    /// Includes draining/quarantined labels so retired keys cannot be freed too early.
    pub fn hop_references(&self) -> BTreeSet<(NodeId, EpochId)> {
        let mut needed = BTreeSet::new();
        for p in self.paths.values() {
            if p.index == 0
                && matches!(p.phase, Phase::Pending | Phase::Active)
                && let Some(IngressMode::HopAuth { epoch }) = p.next_mode
            {
                needed.insert((p.hops[1], epoch));
            }
        }
        for (_, b) in self.labels.bindings() {
            if let IngressMode::HopAuth { epoch } = b.mode {
                needed.insert((b.ingress, epoch));
            }
            if let Action::Forward {
                next,
                mode: IngressMode::HopAuth { epoch },
                ..
            } = b.action
            {
                needed.insert((next, epoch));
            }
        }
        needed
    }

    /// Includes tombstones; runtime admission must not recycle protocol state to evade a budget.
    pub fn path_count(&self) -> usize {
        self.paths.len()
    }

    /// 终点构造本机接收容量报告。
    ///
    /// `reference` 为本次刷新的签名消息 ID，全零用于异步下调。
    pub fn terminal_report(
        &self,
        path: PathId,
        generation: u32,
        local_ceiling: u16,
        reference: [u8; 16],
    ) -> Option<TerminalReport> {
        let p = self.paths.get(&path)?;
        if p.generation != generation || p.phase != Phase::Active || p.index + 1 != p.hops.len() {
            return None;
        }
        Some(TerminalReport {
            path,
            generation,
            capacity: local_ceiling,
            reference,
        })
    }

    /// 中继根据本地出站容量和有效的下游报告构造上游报告。
    pub fn relay_report(
        &self,
        path: PathId,
        generation: u32,
        local_egress: Capacity,
        reference: [u8; 16],
        now_ms: u64,
    ) -> Option<TerminalReport> {
        let p = self.paths.get(&path)?;
        if p.generation != generation
            || p.phase != Phase::Active
            || p.index == 0
            || p.index + 1 == p.hops.len()
        {
            return None;
        }
        if reference != [0; 16]
            && !p
                .mtu
                .sample_round
                .is_some_and(|(id, expires)| id == reference && expires > now_ms)
        {
            return None;
        }
        let downstream = p.mtu.effective_downstream(now_ms)?;
        let capacity = match fold_capacity(local_egress, downstream) {
            Capacity::Unusable => 0,
            Capacity::Bytes(bytes) => bytes,
        };
        Some(TerminalReport {
            path,
            generation,
            capacity,
            reference,
        })
    }

    /// 判断中继报告是否需要先发送零引用的下调通知。
    ///
    /// 调用方只传入刚由 `relay_report` 生成的报告。首次同步确认无需
    /// 下调通知；首次异步负限制和较已通告值严格下降的报告需要通知。
    pub fn needs_async_relay_report(&self, report: TerminalReport) -> bool {
        let Some(p) = self.paths.get(&report.path) else {
            return false;
        };
        if p.generation != report.generation
            || p.phase != Phase::Active
            || p.index == 0
            || p.index + 1 == p.hops.len()
        {
            return false;
        }
        match p.mtu.advertised {
            Some(old) => usize::from(report.capacity) < old,
            None => report.reference == [0; 16] && report.capacity <= p.frame_budget,
        }
    }

    /// 发送成功后记录由 `relay_report` 生成的中继报告。
    pub fn note_relay_report(&mut self, report: TerminalReport) {
        let Some(p) = self.paths.get_mut(&report.path) else {
            return;
        };
        if p.generation != report.generation
            || p.phase != Phase::Active
            || p.index == 0
            || p.index + 1 == p.hops.len()
        {
            return;
        }
        let capacity = usize::from(report.capacity);
        if report.reference != [0; 16]
            || match p.mtu.advertised {
                Some(old) => capacity < old,
                None => report.capacity <= p.frame_budget,
            }
        {
            p.mtu.advertised = Some(capacity);
        }
    }

    /// 记录下游通告的容量。
    ///
    /// 只在采纳报告时推进序号水位；被忽略的报告不影响后续有效报告。
    pub fn record_remote_capacity(
        &mut self,
        report: TerminalReport,
        downstream: NodeId,
        expires_at_ms: u64,
        sequence: u64,
        now_ms: u64,
    ) -> Result<bool> {
        let TerminalReport {
            path,
            generation,
            capacity,
            reference,
        } = report;
        let mut sample = Sample {
            capacity,
            expires_at_ms,
        };
        let p = self
            .paths
            .get_mut(&path)
            .ok_or(Error::Path(bee_core::PathError::NoPath))?;
        if p.generation != generation {
            return Err(Error::Path(bee_core::PathError::StaleGeneration));
        }
        if !matches!(p.phase, Phase::Pending | Phase::Active) {
            return Err(Error::Path(bee_core::PathError::PathDead));
        }
        if p.hops.get(p.index + 1) != Some(&downstream) {
            return Err(Error::Path(bee_core::PathError::BadIngress));
        }
        if p.mtu.last_report_seq.is_some_and(|old| sequence <= old) {
            return Ok(false);
        }
        if sample.expires_at_ms <= now_ms {
            return Ok(false);
        }
        if reference == [0; 16] {
            if let Some(old) = p.mtu.downstream.filter(|old| old.expires_at_ms > now_ms) {
                if sample.capacity >= old.capacity {
                    return Ok(false);
                }
                sample.expires_at_ms = sample.expires_at_ms.min(old.expires_at_ms);
            } else if sample.capacity > p.frame_budget {
                return Ok(false);
            }
            p.mtu.sample_round = None;
            p.mtu.previous = None;
            p.mtu.previous_round = None;
            if let Some(deadline) = &mut p.mtu.round_deadline {
                *deadline = (*deadline).min(sample.expires_at_ms);
            }
        } else {
            if p.mtu.expected_refresh != Some(reference) {
                return Ok(false);
            }
            if let Some(deadline) = p.mtu.round_deadline {
                sample.expires_at_ms = sample.expires_at_ms.min(deadline);
                if sample.expires_at_ms <= now_ms {
                    return Ok(false);
                }
            }
            p.mtu.round_deadline = Some(sample.expires_at_ms);
            p.mtu.sample_round = Some((reference, sample.expires_at_ms));
        }
        p.mtu.last_report_seq = Some(sequence);
        p.mtu.record(sample);
        Ok(true)
    }

    /// 读取路径当前有效的下游容量，供发送端计算帧长。
    pub fn remote_capacity(&self, path: PathId, generation: u32, now_ms: u64) -> Option<Capacity> {
        let p = self.paths.get(&path)?;
        if p.generation != generation {
            return None;
        }
        p.mtu.effective_downstream(now_ms)
    }

    /// 源端有效路径上最近一轮的新鲜确认容量。
    pub fn confirmed_capacity(
        &self,
        path: PathId,
        generation: u32,
        now_ms: u64,
    ) -> Option<Capacity> {
        let route = self.route(path, now_ms / 1000).ok()?;
        if route.generation != generation {
            return None;
        }
        self.paths.get(&path)?.mtu.confirmed_capacity(now_ms)
    }

    /// 源端有效路径上连续两轮的新鲜确认容量。
    pub fn stable_capacity(&self, path: PathId, generation: u32, now_ms: u64) -> Option<Capacity> {
        let route = self.route(path, now_ms / 1000).ok()?;
        if route.generation != generation {
            return None;
        }
        self.paths.get(&path)?.mtu.stable_capacity(now_ms)
    }

    /// 本跳应向入口通告的容量：本地与下游取较小值。
    pub fn advertised_capacity(
        &self,
        path: PathId,
        generation: u32,
        local: Capacity,
        now_ms: u64,
    ) -> Capacity {
        let Some(p) = self.paths.get(&path) else {
            return local;
        };
        if p.generation != generation {
            return local;
        }
        let downstream = p
            .mtu
            .effective_downstream(now_ms)
            .unwrap_or(Capacity::Unusable);
        fold_capacity(local, downstream)
    }

    /// Signed DATA frame budget for the exact path generation, including draining paths.
    pub fn signed_frame_budget(&self, path: PathId, generation: u32) -> Result<u16> {
        let entry = self
            .paths
            .get(&path)
            .ok_or(Error::Path(bee_core::PathError::NoPath))?;
        if entry.generation != generation {
            return Err(Error::Path(bee_core::PathError::StaleGeneration));
        }
        Ok(entry.frame_budget)
    }

    /// Local transaction state for the controller; not a wire admission or READY proof.
    pub fn phase(&self, path: PathId) -> Option<Phase> {
        self.paths.get(&path).map(|p| p.phase)
    }

    pub fn contains_path(&self, path: PathId) -> bool {
        self.paths.contains_key(&path)
    }

    /// Read-only authenticated path identity list for additional governance checks.
    pub fn hops(&self, path: PathId) -> Option<&[NodeId]> {
        self.paths.get(&path).map(|entry| entry.hops.as_slice())
    }

    /// Used by runtime revocation to discard queued controls for affected paths.
    pub fn contains_hop(&self, path: PathId, peer: NodeId) -> bool {
        self.paths
            .get(&path)
            .is_some_and(|p| p.hops.contains(&peer))
    }

    /// True only for a prepared outgoing leg of a locally usable directed overlay path.
    pub fn sends_to(&self, path: PathId, peer: NodeId) -> bool {
        self.paths.get(&path).is_some_and(|p| {
            matches!(p.phase, Phase::Active | Phase::Draining)
                && p.hops.get(p.index + 1) == Some(&peer)
        })
    }

    /// Live per-source admission (`Pending | Active`); retired tombstones remain bounded by `MAX_PATHS`.
    fn reserve_slot(&self, source: NodeId) -> Result<()> {
        if let Some(policy) = &self.churn
            && self
                .paths
                .values()
                .filter(|path| {
                    matches!(path.phase, Phase::Pending | Phase::Active)
                        && path.hops.first() == Some(&source)
                })
                .count()
                >= policy.source_limit
        {
            return Err(Error::Path(bee_core::PathError::SourcePathLimit));
        }
        if self.paths.len() >= MAX_PATHS {
            return Err(Error::Path(bee_core::PathError::ResourceLimited));
        }
        Ok(())
    }

    fn access_ok(&self, access: &Access) -> Result<()> {
        if access.trust.network != self.network {
            return Err(Error::Path(bee_core::PathError::NetworkDenied));
        }
        access.trust.member(&self.local)?;
        Ok(())
    }

    fn index_of(&self, hops: &[NodeId]) -> Result<usize> {
        hops.iter()
            .position(|h| *h == self.local)
            .ok_or(Error::Path(bee_core::PathError::NotOnPath))
    }

    fn validate_chain(&self, r: &Request, index: usize, access: &Access) -> Result<()> {
        let n = r.hops.len();
        if index >= n {
            return Err(Error::Path(bee_core::PathError::NotOnPath));
        }
        for (i, hop) in r.hops.iter().enumerate() {
            let m = access.trust.member(hop)?;
            if i == 0 || i == n - 1 {
                if !m.data {
                    return Err(Error::Rpc(RpcFailure::DataDenied));
                }
            } else if !m.relay {
                return Err(Error::Path(bee_core::PathError::RelayDenied));
            }
        }
        if index > 0 && !access.neighbors.contains_key(&r.hops[index - 1]) {
            return Err(Error::Path(bee_core::PathError::NoNeighbor));
        }
        if index + 1 < n && !access.neighbors.contains_key(&r.hops[index + 1]) {
            return Err(Error::Path(bee_core::PathError::NoNeighbor));
        }
        if index == 0 && !access.epochs.contains(&(r.target, r.epoch)) {
            return Err(Error::Path(bee_core::PathError::NoSessionEpoch));
        }
        if index + 1 == n && !access.epochs.contains(&(r.source, r.epoch)) {
            return Err(Error::Path(bee_core::PathError::NoSessionEpoch));
        }
        Ok(())
    }

    fn authorized(&self, hops: &[NodeId], index: usize, epoch: EpochId, access: &Access) -> bool {
        if access.trust.member(&self.local).is_err() {
            return false;
        }
        let n = hops.len();
        for (i, hop) in hops.iter().enumerate() {
            match access.trust.member(hop) {
                Ok(m) if i == 0 || i == n - 1 => {
                    if !m.data {
                        return false;
                    }
                }
                Ok(m) => {
                    if !m.relay {
                        return false;
                    }
                }
                Err(_) => return false,
            }
        }
        if index > 0 && !access.neighbors.contains_key(&hops[index - 1]) {
            return false;
        }
        if index + 1 < n && !access.neighbors.contains_key(&hops[index + 1]) {
            return false;
        }
        if index == 0 && !access.epochs.contains(&(hops[n - 1], epoch)) {
            return false;
        }
        if index + 1 == n && !access.epochs.contains(&(hops[0], epoch)) {
            return false;
        }
        true
    }
}

fn abort_effect(hops: &[NodeId], at: usize, path: PathId, generation: u32, reason: u16) -> Effect {
    let hop = hops[at];
    Effect::New {
        next: hop,
        recipient: hop,
        payload: Payload::Abort {
            path,
            generation,
            reason,
        },
    }
}

fn interval(lease: u16) -> u64 {
    u64::from(lease / 3).clamp(1, u64::from(REFRESH_CAP))
}

pub mod manager;

#[cfg(test)]
mod retention_tests {
    use super::*;
    use bee_core::{control::Envelope, identity::Identity};

    #[test]
    fn any_unusable_makes_the_path_unusable() {
        assert_eq!(
            fold_capacity(Capacity::Unusable, Capacity::Bytes(1400)),
            Capacity::Unusable
        );
        assert_eq!(
            fold_capacity(Capacity::Bytes(1400), Capacity::Unusable),
            Capacity::Unusable
        );
        assert_eq!(
            fold_capacity(Capacity::Unusable, Capacity::Unusable),
            Capacity::Unusable
        );
    }

    #[test]
    fn the_narrower_side_wins() {
        assert_eq!(
            fold_capacity(Capacity::Bytes(1472), Capacity::Bytes(1400)),
            Capacity::Bytes(1400)
        );
        assert_eq!(
            fold_capacity(Capacity::Bytes(1400), Capacity::Bytes(1472)),
            Capacity::Bytes(1400)
        );
        assert_eq!(
            fold_capacity(Capacity::Bytes(1400), Capacity::Bytes(1400)),
            Capacity::Bytes(1400)
        );
    }

    #[test]
    fn folding_is_idempotent_only_when_both_sides_agree() {
        let once = fold_capacity(Capacity::Bytes(1472), Capacity::Bytes(1300));
        assert_eq!(fold_capacity(once, Capacity::Bytes(1472)), once);
    }

    #[test]
    fn path_mtu_expires_by_its_own_deadline() {
        let mut p = PathMtu::default();
        p.record(Sample {
            capacity: 1400,
            expires_at_ms: 1000,
        });
        assert_eq!(p.effective_downstream(999), Some(Capacity::Bytes(1400)));
        assert_eq!(p.effective_downstream(1000), None);
        assert_eq!(p.effective_downstream(2000), None);
    }

    #[test]
    fn zero_capacity_is_unusable_not_absent() {
        let mut p = PathMtu::default();
        p.record(Sample {
            capacity: 0,
            expires_at_ms: 1000,
        });
        assert_eq!(p.effective_downstream(500), Some(Capacity::Unusable));
    }

    #[test]
    fn advertise_reports_only_real_changes() {
        let mut p = PathMtu::default();
        assert!(p.advertise(Some(1400)));
        assert!(!p.advertise(Some(1400)));
        assert!(p.advertise(Some(1200)));
    }

    struct Fixture {
        source: NodeId,
        target: NodeId,
        trust: Trust,
        neighbors: BTreeMap<NodeId, IngressMode>,
        epochs: BTreeSet<(NodeId, EpochId)>,
    }
    impl Fixture {
        fn new() -> Self {
            let a = Identity::generate().unwrap();
            let b = Identity::generate().unwrap();
            let mut trust = Trust::new([9; 6]);
            trust.add(a.public(), true, true);
            trust.add(b.public(), true, true);
            Self {
                source: a.id(),
                target: b.id(),
                trust,
                neighbors: BTreeMap::from([
                    (a.id(), IngressMode::TrustedLab),
                    (b.id(), IngressMode::TrustedLab),
                ]),
                epochs: BTreeSet::from([(a.id(), [7; 16]), (b.id(), [7; 16])]),
            }
        }
        fn access(&self) -> Access<'_> {
            Access {
                trust: &self.trust,
                neighbors: &self.neighbors,
                epochs: &self.epochs,
            }
        }
        fn request(&self, id: u8) -> Request {
            Request {
                path: [id; 16],
                generation: 1,
                epoch: [7; 16],
                source: self.source,
                target: self.target,
                hops: vec![self.source, self.target],
                lease: 600,
                policy_hint: 0,
                frame_budget: 1200,
                family: 0,
            }
        }
        fn envelope(&self, r: Request, issued: u64) -> Envelope {
            Envelope {
                id: r.path,
                origin: self.source,
                recipient: self.target,
                sequence: 10,
                issued,
                expires: issued + 300,
                hop_limit: 8,
                payload: Payload::Request(r),
            }
        }
        fn receiver(&self) -> Installer {
            let mut i = Installer::new(self.target, self.trust.network);
            i.enable_churn_policy(2).unwrap();
            i.observe_time(100, 0);
            i
        }
    }
    fn report_paths() -> (Installer, Installer, Installer) {
        let mut f = Fixture::new();
        let relay = Identity::generate().unwrap();
        f.trust.add(relay.public(), true, true);
        f.neighbors.insert(relay.id(), IngressMode::TrustedLab);
        let mut request = f.request(1);
        request.hops.insert(1, relay.id());
        let mut source = Installer::new(f.source, f.trust.network);
        let mut middle = Installer::new(relay.id(), f.trust.network);
        let mut target = Installer::new(f.target, f.trust.network);
        source.start(request.clone(), 0, &f.access()).unwrap();
        let envelope = f.envelope(request, 100);
        middle.handle(&envelope, f.source, 0, &f.access()).unwrap();
        target
            .handle(&envelope, relay.id(), 0, &f.access())
            .unwrap();
        for installer in [&mut source, &mut middle, &mut target] {
            installer.paths.get_mut(&[1; 16]).unwrap().phase = Phase::Active;
        }
        (source, middle, target)
    }

    #[test]
    fn only_the_terminal_reports_its_own_ceiling() {
        let (mut source, mut relay, mut terminal) = report_paths();
        let path = [1; 16];
        let reference = [2; 16];
        let report = TerminalReport {
            path,
            generation: 1,
            capacity: 1400,
            reference,
        };
        assert_eq!(
            terminal.terminal_report(path, 1, 1400, reference),
            Some(report)
        );
        assert_eq!(terminal.terminal_report(path, 2, 1400, reference), None);
        assert_eq!(relay.terminal_report(path, 1, 1400, reference), None);
        assert_eq!(source.terminal_report(path, 1, 1400, reference), None);
        relay
            .paths
            .get_mut(&path)
            .unwrap()
            .mtu
            .expect_refresh(reference);
        relay
            .record_remote_capacity(report, terminal.local, 1000, 1, 0)
            .unwrap();
        assert!(
            source
                .record_remote_capacity(
                    TerminalReport {
                        capacity: 1200,
                        reference: [0; 16],
                        ..report
                    },
                    relay.local,
                    1000,
                    1,
                    0,
                )
                .unwrap()
        );
        assert_eq!(
            relay.relay_report(path, 1, Capacity::Bytes(1500), reference, 999),
            Some(report)
        );
        assert_eq!(
            relay.relay_report(path, 1, Capacity::Bytes(1200), reference, 999),
            Some(TerminalReport {
                capacity: 1200,
                ..report
            })
        );
        assert_eq!(
            relay.relay_report(path, 1, Capacity::Unusable, reference, 999),
            Some(TerminalReport {
                capacity: 0,
                ..report
            })
        );
        assert_eq!(
            relay.relay_report(path, 2, Capacity::Bytes(1500), reference, 999),
            None
        );
        assert_eq!(
            source.relay_report(path, 1, Capacity::Bytes(1500), reference, 999),
            None
        );
        assert_eq!(
            terminal.relay_report(path, 1, Capacity::Bytes(1500), reference, 999),
            None
        );
        terminal.paths.get_mut(&path).unwrap().phase = Phase::Dead;
        assert_eq!(terminal.terminal_report(path, 1, 1400, reference), None);
        relay.paths.get_mut(&path).unwrap().phase = Phase::Draining;
        assert_eq!(
            relay.relay_report(path, 1, Capacity::Bytes(1500), reference, 999),
            None
        );
    }

    #[test]
    fn relay_advertisement_tracks_successful_reports_and_folded_capacity() {
        let (mut source, mut relay, mut terminal) = report_paths();
        let path = [1; 16];
        let reference = [2; 16];
        let downstream = TerminalReport {
            path,
            generation: 1,
            capacity: 1472,
            reference,
        };
        relay
            .paths
            .get_mut(&path)
            .unwrap()
            .mtu
            .expect_refresh(reference);
        assert!(
            relay
                .record_remote_capacity(downstream, terminal.local, 1000, 1, 0)
                .unwrap()
        );
        let initial = relay
            .relay_report(path, 1, Capacity::Bytes(1472), reference, 0)
            .unwrap();
        assert!(!relay.needs_async_relay_report(initial));
        // 只读判断不登记通告，发送失败后仍是首次同步确认。
        assert_eq!(relay.paths[&path].mtu.advertised, None);
        relay.note_relay_report(initial);
        assert_eq!(relay.paths[&path].mtu.advertised, Some(1472));

        let folded = relay
            .relay_report(path, 1, Capacity::Bytes(1200), reference, 0)
            .unwrap();
        assert!(relay.needs_async_relay_report(folded));
        // 未记录发送成功时，后续判断仍要求异步通知。
        assert!(relay.needs_async_relay_report(folded));
        let zero = TerminalReport {
            reference: [0; 16],
            ..folded
        };
        relay.note_relay_report(zero);
        assert!(!relay.needs_async_relay_report(folded));
        relay.note_relay_report(folded);

        assert!(
            relay
                .record_remote_capacity(
                    TerminalReport {
                        capacity: 1400,
                        reference: [0; 16],
                        ..downstream
                    },
                    terminal.local,
                    1000,
                    2,
                    0,
                )
                .unwrap()
        );
        let unchanged = relay
            .relay_report(path, 1, Capacity::Bytes(1200), [0; 16], 0)
            .unwrap();
        assert_eq!(unchanged.capacity, 1200);
        assert!(!relay.needs_async_relay_report(unchanged));
        let higher = relay
            .relay_report(path, 1, Capacity::Bytes(1472), [0; 16], 0)
            .unwrap();
        relay.note_relay_report(higher);
        assert_eq!(relay.paths[&path].mtu.advertised, Some(1200));

        // 源端、终点、错误代次和非活动路径不记录中继通告。
        assert!(!source.needs_async_relay_report(initial));
        source.note_relay_report(initial);
        terminal.note_relay_report(initial);
        assert_eq!(source.paths[&path].mtu.advertised, None);
        assert_eq!(terminal.paths[&path].mtu.advertised, None);
        let wrong_generation = TerminalReport {
            generation: 2,
            ..initial
        };
        assert!(!relay.needs_async_relay_report(wrong_generation));
        relay.note_relay_report(wrong_generation);
        relay.paths.get_mut(&path).unwrap().phase = Phase::Draining;
        assert!(!relay.needs_async_relay_report(initial));
        relay.note_relay_report(initial);
        assert_eq!(relay.paths[&path].mtu.advertised, Some(1200));
    }

    #[test]
    fn relay_first_async_negative_limit_is_advertised_once() {
        let (_, mut relay, terminal) = report_paths();
        let path = [1; 16];
        let confirmed = TerminalReport {
            path,
            generation: 1,
            capacity: 1472,
            reference: [2; 16],
        };
        relay
            .paths
            .get_mut(&path)
            .unwrap()
            .mtu
            .expect_refresh(confirmed.reference);
        assert!(
            relay
                .record_remote_capacity(confirmed, terminal.local, 1000, 1, 0)
                .unwrap()
        );
        let lowered = TerminalReport {
            capacity: 1400,
            reference: [0; 16],
            ..confirmed
        };
        assert!(
            relay
                .record_remote_capacity(lowered, terminal.local, 1000, 2, 0)
                .unwrap()
        );
        let lowered = relay
            .relay_report(path, 1, Capacity::Bytes(1472), [0; 16], 0)
            .unwrap();
        assert!(!relay.needs_async_relay_report(lowered));
        relay.note_relay_report(lowered);
        assert_eq!(relay.paths[&path].mtu.advertised, None);
        let report = TerminalReport {
            path,
            generation: 1,
            capacity: 1200,
            reference: [0; 16],
        };
        assert!(
            relay
                .record_remote_capacity(report, terminal.local, 1000, 3, 0)
                .unwrap()
        );
        let report = relay
            .relay_report(path, 1, Capacity::Bytes(1472), [0; 16], 0)
            .unwrap();
        assert!(relay.needs_async_relay_report(report));
        relay.note_relay_report(report);
        assert!(!relay.needs_async_relay_report(report));
    }

    #[test]
    fn a_relay_without_a_downstream_report_says_nothing() {
        let (_, mut relay, terminal) = report_paths();
        let path = [1; 16];
        let reference = [0; 16];
        assert_eq!(
            relay.relay_report(path, 1, Capacity::Bytes(1500), reference, 0),
            None
        );
        relay
            .record_remote_capacity(
                TerminalReport {
                    path,
                    generation: 1,
                    capacity: 0,
                    reference,
                },
                terminal.local,
                1000,
                1,
                0,
            )
            .unwrap();
        assert_eq!(
            relay.relay_report(path, 1, Capacity::Bytes(1500), reference, 999),
            Some(TerminalReport {
                path,
                generation: 1,
                capacity: 0,
                reference
            })
        );
        assert_eq!(
            relay.relay_report(path, 1, Capacity::Bytes(1500), reference, 1000),
            None
        );
    }

    #[test]
    fn relay_refresh_round_requires_a_current_downstream_confirmation() {
        let mut f = Fixture::new();
        let relay_id = Identity::generate().unwrap();
        f.trust.add(relay_id.public(), true, true);
        f.neighbors.insert(relay_id.id(), IngressMode::TrustedLab);
        let mut request = f.request(1);
        request.hops.insert(1, relay_id.id());
        let path = request.path;
        let mut relay = Installer::new(relay_id.id(), f.trust.network);
        let mut envelope = f.envelope(request, 100);
        relay.handle(&envelope, f.source, 0, &f.access()).unwrap();
        let label = relay
            .allocate(
                path,
                1,
                (f.source, IngressMode::TrustedLab),
                Action::Forward {
                    next: f.target,
                    label: 42,
                    mode: IngressMode::TrustedLab,
                },
                10,
            )
            .unwrap();
        relay.labels.activate(label, path, 1, 0).unwrap();
        let entry = relay.paths.get_mut(&path).unwrap();
        entry.label = Some(label);
        entry.phase = Phase::Active;
        envelope.payload = Payload::Refresh {
            path,
            generation: 1,
            lease: 600,
        };
        envelope.id = [2; 16];
        envelope.sequence = 10;
        envelope.origin = f.target;
        assert!(relay.handle(&envelope, f.source, 0, &f.access()).is_err());
        assert_eq!(relay.paths[&path].mtu.expected_refresh, None);
        envelope.origin = f.source;
        relay.handle(&envelope, f.source, 0, &f.access()).unwrap();

        let report = |capacity, reference| TerminalReport {
            path,
            generation: 1,
            capacity,
            reference,
        };
        let record = |relay: &mut Installer, capacity, reference, expires, sequence, now| {
            relay
                .record_remote_capacity(
                    report(capacity, reference),
                    f.target,
                    expires,
                    sequence,
                    now,
                )
                .unwrap()
        };
        assert!(!record(&mut relay, 1400, [3; 16], 1000, 100, 0));
        assert!(record(&mut relay, 1400, [2; 16], 1000, 1, 0));
        assert_eq!(
            relay.relay_report(path, 1, Capacity::Bytes(1472), [2; 16], 0),
            Some(report(1400, [2; 16]))
        );
        // 同 ID 的重复 REFRESH 不清除确认。
        relay.handle(&envelope, f.source, 0, &f.access()).unwrap();
        assert!(
            relay
                .relay_report(path, 1, Capacity::Bytes(1472), [2; 16], 0)
                .is_some()
        );
        assert!(record(&mut relay, 1450, [2; 16], 2000, 2, 0));
        assert_eq!(relay.paths[&path].mtu.sample_round, Some(([2; 16], 1000)));
        assert!(record(&mut relay, 1200, [0; 16], 3000, 3, 0));
        assert_eq!(relay.paths[&path].mtu.sample_round, None);
        assert!(
            relay
                .relay_report(path, 1, Capacity::Bytes(1472), [2; 16], 0)
                .is_none()
        );
        assert_eq!(
            relay.relay_report(path, 1, Capacity::Bytes(1472), [0; 16], 0),
            Some(report(1200, [0; 16]))
        );
        assert!(record(&mut relay, 1400, [2; 16], 3000, 4, 0));
        assert_eq!(relay.paths[&path].mtu.sample_round, Some(([2; 16], 1000)));
        assert!(!record(&mut relay, 1450, [2; 16], 3000, 5, 1000));
        assert!(
            relay
                .relay_report(path, 1, Capacity::Bytes(1472), [2; 16], 1000)
                .is_none()
        );

        envelope.id = [3; 16];
        envelope.sequence = 11;
        relay.handle(&envelope, f.source, 1, &f.access()).unwrap();
        assert!(
            relay
                .relay_report(path, 1, Capacity::Bytes(1472), [3; 16], 1000)
                .is_none()
        );
        envelope.id = [2; 16];
        envelope.sequence = 10;
        relay.handle(&envelope, f.source, 1, &f.access()).unwrap();
        assert_eq!(relay.paths[&path].mtu.expected_refresh, Some([3; 16]));
        assert!(!record(&mut relay, 1472, [2; 16], 3000, 100, 1000));
        assert!(record(&mut relay, 1300, [3; 16], 3000, 5, 1000));
        assert_eq!(
            relay.relay_report(path, 1, Capacity::Bytes(1472), [3; 16], 1000),
            Some(report(1300, [3; 16]))
        );
    }

    #[test]
    fn refresh_report_deadline_uses_exact_source_and_relay_start_times() {
        let mut f = Fixture::new();
        let r1_id = Identity::generate().unwrap();
        let r2_id = Identity::generate().unwrap();
        for identity in [&r1_id, &r2_id] {
            f.trust.add(identity.public(), true, true);
            f.neighbors.insert(identity.id(), IngressMode::TrustedLab);
        }
        let mut request = f.request(1);
        request.hops = vec![f.source, r1_id.id(), r2_id.id(), f.target];
        let path = request.path;
        let mut source = Installer::new(f.source, f.trust.network);
        let mut r1 = Installer::new(r1_id.id(), f.trust.network);
        let mut r2 = Installer::new(r2_id.id(), f.trust.network);
        source.start(request.clone(), 0, &f.access()).unwrap();
        let mut envelope = f.envelope(request, 100);
        for (relay, previous, next) in [
            (&mut r1, f.source, r2_id.id()),
            (&mut r2, r1_id.id(), f.target),
        ] {
            relay
                .handle_ms(&envelope, previous, 0, &f.access())
                .unwrap();
            let label = relay
                .allocate(
                    path,
                    1,
                    (previous, IngressMode::TrustedLab),
                    Action::Forward {
                        next,
                        label: 42,
                        mode: IngressMode::TrustedLab,
                    },
                    10,
                )
                .unwrap();
            relay.labels.activate(label, path, 1, 0).unwrap();
            let entry = relay.paths.get_mut(&path).unwrap();
            entry.label = Some(label);
            entry.phase = Phase::Active;
        }
        let refresh = Payload::Refresh {
            path,
            generation: 1,
            lease: 600,
        };
        envelope.payload = refresh.clone();
        envelope.id = [2; 16];
        envelope.sequence = 10;
        source.sent_ms(&refresh, envelope.id, 1000).unwrap();
        r1.handle_ms(&envelope, f.source, 1234, &f.access())
            .unwrap();
        r2.handle_ms(&envelope, r1_id.id(), 2345, &f.access())
            .unwrap();
        let report = TerminalReport {
            path,
            generation: 1,
            capacity: 1400,
            reference: envelope.id,
        };
        // 两个中继各自用收到并验证 REFRESH 时的本地毫秒起点。
        for (installer, downstream, deadline) in [
            (&mut source, r1_id.id(), 41_000),
            (&mut r1, r2_id.id(), 41_234),
            (&mut r2, f.target, 42_345),
        ] {
            assert!(
                installer
                    .record_remote_capacity(report, downstream, 73_000, 1, 33_000)
                    .unwrap()
            );
            assert_eq!(
                installer.paths[&path].mtu.sample_round,
                Some((envelope.id, deadline))
            );
        }
        source.sent_ms(&refresh, envelope.id, 34_000).unwrap();
        envelope.sequence = 11;
        r1.handle_ms(&envelope, f.source, 34_000, &f.access())
            .unwrap();
        r2.handle_ms(&envelope, r1_id.id(), 34_000, &f.access())
            .unwrap();
        for (installer, downstream, deadline) in [
            (&mut source, r1_id.id(), 41_000),
            (&mut r1, r2_id.id(), 41_234),
            (&mut r2, f.target, 42_345),
        ] {
            assert!(
                installer
                    .record_remote_capacity(report, downstream, 80_000, 2, deadline - 1)
                    .unwrap()
            );
            assert_eq!(
                installer.remote_capacity(path, 1, deadline - 1),
                Some(Capacity::Bytes(1400))
            );
            assert!(
                !installer
                    .record_remote_capacity(report, downstream, 80_000, 3, deadline)
                    .unwrap()
            );
            assert_eq!(installer.remote_capacity(path, 1, deadline), None);
        }
        envelope.id = [3; 16];
        envelope.sequence = 12;
        source.sent_ms(&refresh, envelope.id, 50_000).unwrap();
        r1.handle_ms(&envelope, f.source, 51_234, &f.access())
            .unwrap();
        r2.handle_ms(&envelope, r1_id.id(), 52_345, &f.access())
            .unwrap();
        let late = TerminalReport {
            reference: envelope.id,
            ..report
        };
        let negative = TerminalReport {
            capacity: 1200,
            reference: [0; 16],
            ..report
        };
        for (installer, downstream, deadline) in [
            (&mut source, r1_id.id(), 90_000),
            (&mut r1, r2_id.id(), 91_234),
            (&mut r2, f.target, 92_345),
        ] {
            // 无正向确认也拒绝超时报告，初始负限制仍独立有效。
            assert!(
                !installer
                    .record_remote_capacity(late, downstream, 130_000, 3, deadline)
                    .unwrap()
            );
            assert!(
                installer
                    .record_remote_capacity(negative, downstream, 130_000, 3, deadline)
                    .unwrap()
            );
            assert_eq!(
                installer.remote_capacity(path, 1, deadline),
                Some(Capacity::Bytes(1200))
            );
        }
    }

    #[test]
    fn relay_new_refresh_does_not_confirm_an_old_live_sample() {
        let (_, mut relay, terminal) = report_paths();
        let path = [1; 16];
        let report = |capacity, reference| TerminalReport {
            path,
            generation: 1,
            capacity,
            reference,
        };
        relay
            .paths
            .get_mut(&path)
            .unwrap()
            .mtu
            .expect_refresh([2; 16]);
        assert!(
            relay
                .record_remote_capacity(report(1400, [2; 16]), terminal.local, 1000, 1, 0)
                .unwrap()
        );
        relay
            .paths
            .get_mut(&path)
            .unwrap()
            .mtu
            .expect_refresh([3; 16]);
        assert_eq!(
            relay.remote_capacity(path, 1, 0),
            Some(Capacity::Bytes(1400))
        );
        assert_eq!(
            relay.relay_report(path, 1, Capacity::Bytes(1472), [3; 16], 0),
            None
        );
        assert!(
            !relay
                .record_remote_capacity(report(1400, [3; 16]), terminal.local, 0, 2, 0)
                .unwrap()
        );
        assert!(
            relay
                .record_remote_capacity(report(1300, [3; 16]), terminal.local, 1000, 2, 0)
                .unwrap()
        );
        assert_eq!(
            relay.relay_report(path, 1, Capacity::Bytes(1472), [3; 16], 0),
            Some(report(1300, [3; 16]))
        );
    }

    #[test]
    fn mtu_report_requires_the_current_downstream_and_a_live_phase() {
        let f = Fixture::new();
        let mut source = Installer::new(f.source, f.trust.network);
        let request = f.request(1);
        let path = request.path;
        source.start(request, 0, &f.access()).unwrap();
        assert!(matches!(
            source.record_remote_capacity(
                TerminalReport {
                    path,
                    generation: 1,
                    capacity: 1252,
                    reference: [0; 16]
                },
                f.source,
                5000,
                1,
                0
            ),
            Err(Error::Path(bee_core::PathError::BadIngress))
        ));
        assert!(!source.sends_to(path, f.target));
        for phase in [Phase::Draining, Phase::Dead] {
            source.paths.get_mut(&path).unwrap().phase = phase;
            assert!(matches!(
                source.record_remote_capacity(
                    TerminalReport {
                        path,
                        generation: 1,
                        capacity: 1400,
                        reference: [0; 16]
                    },
                    f.target,
                    5000,
                    1,
                    0
                ),
                Err(Error::Path(bee_core::PathError::PathDead))
            ));
            assert_eq!(source.remote_capacity(path, 1, 1000), None);
        }
    }

    #[test]
    fn a_stale_report_never_restores_a_lowered_value() {
        let f = Fixture::new();
        let mut installer = Installer::new(f.source, f.trust.network);
        let path = [1; 16];
        installer.start(f.request(1), 0, &f.access()).unwrap();
        assert_eq!(installer.remote_capacity(path, 1, 0), None);
        assert_eq!(
            installer.advertised_capacity(path, 1, Capacity::Bytes(1500), 0),
            Capacity::Unusable
        );
        let refresh = Payload::Refresh {
            path,
            generation: 1,
            lease: 600,
        };
        installer.sent(&refresh, [2; 16], 0).unwrap();
        assert!(
            installer
                .record_remote_capacity(
                    TerminalReport {
                        path,
                        generation: 1,
                        capacity: 1400,
                        reference: [2; 16]
                    },
                    f.target,
                    1000,
                    5,
                    0
                )
                .unwrap()
        );
        assert_eq!(
            installer.remote_capacity(path, 1, 0),
            Some(Capacity::Bytes(1400))
        );
        assert!(
            installer
                .record_remote_capacity(
                    TerminalReport {
                        path,
                        generation: 1,
                        capacity: 1200,
                        reference: [0; 16]
                    },
                    f.target,
                    1000,
                    6,
                    0
                )
                .unwrap()
        );
        for stale in [5, 6] {
            assert!(
                !installer
                    .record_remote_capacity(
                        TerminalReport {
                            path,
                            generation: 1,
                            capacity: 1400,
                            reference: [2; 16]
                        },
                        f.target,
                        2000,
                        stale,
                        0
                    )
                    .unwrap()
            );
        }
        assert_eq!(
            installer.remote_capacity(path, 1, 0),
            Some(Capacity::Bytes(1200))
        );
        assert_eq!(
            installer.advertised_capacity(path, 1, Capacity::Bytes(1500), 0),
            Capacity::Bytes(1200)
        );
        assert_eq!(installer.remote_capacity(path, 1, 1000), None);
        assert_eq!(installer.remote_capacity(path, 2, 0), None);
        assert!(matches!(
            installer.record_remote_capacity(
                TerminalReport {
                    path,
                    generation: 2,
                    capacity: 1400,
                    reference: [2; 16]
                },
                f.target,
                1000,
                7,
                0
            ),
            Err(Error::Path(bee_core::PathError::StaleGeneration))
        ));
    }

    #[test]
    fn source_reports_require_the_latest_signed_refresh() {
        let f = Fixture::new();
        let mut source = Installer::new(f.source, f.trust.network);
        let path = [1; 16];
        source.start(f.request(1), 0, &f.access()).unwrap();
        let record = |source: &mut Installer, capacity, reference, expires, sequence| {
            source
                .record_remote_capacity(
                    TerminalReport {
                        path,
                        generation: 1,
                        capacity,
                        reference,
                    },
                    f.target,
                    expires,
                    sequence,
                    0,
                )
                .unwrap()
        };
        let commit = Payload::Commit {
            path,
            generation: 1,
        };
        source.sent(&commit, [1; 16], 0).unwrap();
        assert!(!record(&mut source, 1400, [1; 16], 1000, 1));
        let refresh = Payload::Refresh {
            path,
            generation: 1,
            lease: 600,
        };
        source.sent(&refresh, [2; 16], 0).unwrap();
        assert!(record(&mut source, 1300, [2; 16], 1000, 2));
        assert!(!record(&mut source, 1472, [3; 16], 2000, 100));
        assert!(record(&mut source, 1400, [2; 16], 2000, 3));
        // 同轮的后到报告仍可替换先到的缓存报告。
        assert!(record(&mut source, 1450, [2; 16], 2500, 4));
        source.sent(&refresh, [3; 16], 0).unwrap();
        assert!(!record(&mut source, 1472, [2; 16], 3000, 100));
        assert!(record(&mut source, 1200, [0; 16], 3000, 5));
        assert_eq!(
            source.paths[&path].mtu.downstream,
            Some(Sample {
                capacity: 1200,
                expires_at_ms: 1000
            })
        );
        assert!(record(&mut source, 1400, [3; 16], 3000, 6));
        assert_eq!(
            source.remote_capacity(path, 1, 0),
            Some(Capacity::Bytes(1400))
        );
        // 无效的 sent 调用不能改变最近签出的 REFRESH。
        let wrong_generation = Payload::Refresh {
            path,
            generation: 2,
            lease: 600,
        };
        assert!(source.sent(&wrong_generation, [4; 16], 0).is_err());
        assert!(!record(&mut source, 1472, [4; 16], 3000, 7));
        assert!(record(&mut source, 1450, [3; 16], 3000, 7));
    }

    #[test]
    fn stable_capacity_requires_two_adjacent_fresh_rounds() {
        let (mut source, relay, _) = report_paths();
        let path = [1; 16];
        let entry = source.paths.get_mut(&path).unwrap();
        entry.label = Some(1);
        entry.next_mode = Some(IngressMode::TrustedLab);
        entry.deadline = 100;
        let refresh = Payload::Refresh {
            path,
            generation: 1,
            lease: 600,
        };
        let record = |source: &mut Installer, reference, capacity, expires, sequence| {
            source
                .record_remote_capacity(
                    TerminalReport {
                        path,
                        generation: 1,
                        capacity,
                        reference,
                    },
                    relay.local,
                    expires,
                    sequence,
                    0,
                )
                .unwrap()
        };
        source.sent(&refresh, [1; 16], 0).unwrap();
        assert!(record(&mut source, [1; 16], 1400, 7000, 1));
        assert_eq!(
            source.confirmed_capacity(path, 1, 0),
            Some(Capacity::Bytes(1400))
        );
        assert_eq!(source.stable_capacity(path, 1, 0), None);
        source.sent(&refresh, [2; 16], 0).unwrap();
        assert!(record(&mut source, [2; 16], 1300, 8000, 2));
        assert_eq!(
            source.stable_capacity(path, 1, 0),
            Some(Capacity::Bytes(1300))
        );
        source.sent(&refresh, [2; 16], 0).unwrap();
        assert!(record(&mut source, [2; 16], 1450, 10000, 3));
        assert_eq!(
            source.stable_capacity(path, 1, 0),
            Some(Capacity::Bytes(1400))
        );
        assert_eq!(source.stable_capacity(path, 1, 7000), None);
        assert_eq!(
            source.confirmed_capacity(path, 1, 7000),
            Some(Capacity::Bytes(1450))
        );
        assert_eq!(source.confirmed_capacity(path, 1, 8000), None);
        source.sent(&refresh, [3; 16], 0).unwrap();
        assert!(record(&mut source, [3; 16], 0, 10000, 4));
        assert_eq!(source.stable_capacity(path, 1, 0), Some(Capacity::Unusable));
        assert_eq!(source.stable_capacity(path, 1, 8000), None);
        source.sent(&refresh, [4; 16], 0).unwrap();
        assert!(record(&mut source, [4; 16], 1400, 10000, 5));
        assert_eq!(source.stable_capacity(path, 1, 0), Some(Capacity::Unusable));
        source.sent(&refresh, [5; 16], 0).unwrap();
        source.sent(&refresh, [6; 16], 0).unwrap();
        assert!(record(&mut source, [6; 16], 1400, 10000, 6));
        assert_eq!(source.stable_capacity(path, 1, 0), None);
    }

    #[test]
    fn asynchronous_reduction_breaks_stable_rounds_and_source_route_is_required() {
        let (mut source, relay, _) = report_paths();
        let path = [1; 16];
        let entry = source.paths.get_mut(&path).unwrap();
        entry.label = Some(1);
        entry.next_mode = Some(IngressMode::TrustedLab);
        entry.deadline = 5;
        let refresh = Payload::Refresh {
            path,
            generation: 1,
            lease: 600,
        };
        let record = |source: &mut Installer, reference, capacity, sequence| {
            source
                .record_remote_capacity(
                    TerminalReport {
                        path,
                        generation: 1,
                        capacity,
                        reference,
                    },
                    relay.local,
                    10000,
                    sequence,
                    0,
                )
                .unwrap()
        };
        source.sent(&refresh, [1; 16], 0).unwrap();
        assert!(record(&mut source, [1; 16], 1400, 1));
        source.sent(&refresh, [2; 16], 0).unwrap();
        assert!(record(&mut source, [2; 16], 1400, 2));
        assert_eq!(
            source.stable_capacity(path, 1, 0),
            Some(Capacity::Bytes(1400))
        );
        assert_eq!(source.stable_capacity(path, 2, 0), None);
        assert_eq!(source.stable_capacity(path, 1, 5000), None);
        assert_eq!(source.confirmed_capacity(path, 1, 5000), None);
        assert_eq!(relay.stable_capacity(path, 1, 0), None);
        assert!(record(&mut source, [0; 16], 1200, 3));
        assert_eq!(source.confirmed_capacity(path, 1, 0), None);
        assert_eq!(source.stable_capacity(path, 1, 0), None);
        assert!(record(&mut source, [2; 16], 1300, 4));
        assert_eq!(
            source.confirmed_capacity(path, 1, 0),
            Some(Capacity::Bytes(1300))
        );
        assert_eq!(source.stable_capacity(path, 1, 0), None);
        source.sent(&refresh, [3; 16], 0).unwrap();
        assert!(record(&mut source, [3; 16], 1400, 5));
        assert_eq!(
            source.stable_capacity(path, 1, 0),
            Some(Capacity::Bytes(1300))
        );
        source.paths.get_mut(&path).unwrap().phase = Phase::Draining;
        assert_eq!(source.stable_capacity(path, 1, 0), None);
        assert_eq!(source.confirmed_capacity(path, 1, 0), None);
    }

    #[test]
    fn source_zero_reference_only_applies_negative_limits() {
        let f = Fixture::new();
        let mut source = Installer::new(f.source, f.trust.network);
        let path = [1; 16];
        source.start(f.request(1), 0, &f.access()).unwrap();
        let record = |source: &mut Installer, capacity, expires, sequence, now| {
            source
                .record_remote_capacity(
                    TerminalReport {
                        path,
                        generation: 1,
                        capacity,
                        reference: [0; 16],
                    },
                    f.target,
                    expires,
                    sequence,
                    now,
                )
                .unwrap()
        };
        assert!(!record(&mut source, 1400, 1000, 1, 0));
        assert!(record(&mut source, 1200, 1000, 1, 0));
        assert!(!record(&mut source, 1200, 2000, 100, 0));
        assert!(!record(&mut source, 1400, 2000, 100, 0));
        assert!(record(&mut source, 0, 2000, 2, 0));
        assert_eq!(
            source.paths[&path].mtu.downstream,
            Some(Sample {
                capacity: 0,
                expires_at_ms: 1000
            })
        );
        assert!(!record(&mut source, 0, 3000, 3, 999));
        assert_eq!(source.remote_capacity(path, 1, 1000), None);
        assert!(!record(&mut source, 1400, 3000, 3, 1000));
        assert!(!record(&mut source, 1200, 1000, 3, 1000));
        assert!(record(&mut source, 1200, 3000, 3, 1000));
        assert_eq!(
            source.remote_capacity(path, 1, 1000),
            Some(Capacity::Bytes(1200))
        );
    }

    fn retired(f: &Fixture) -> Installer {
        let mut i = f.receiver();
        i.handle(&f.envelope(f.request(1), 100), f.source, 0, &f.access())
            .unwrap();
        i.invalidate(f.source, 0);
        i
    }
    #[test]
    fn source_preflight_preserves_admission_order_without_allocating() {
        let mut f = Fixture::new();
        let mut installer = Installer::new(f.source, f.trust.network);
        installer.enable_churn_policy(1).unwrap();
        let request = f.request(1);
        assert!(matches!(
            installer.check_start(&request, &f.access()),
            Err(Error::Path(bee_core::PathError::PathClockRequired))
        ));
        assert_eq!(installer.path_count(), 0);
        installer.observe_time(100, 0);
        installer.check_start(&request, &f.access()).unwrap();
        assert_eq!(installer.path_count(), 0);
        assert_eq!(installer.labels.occupied(), 0);
        assert_eq!(
            installer
                .start(request.clone(), 0, &f.access())
                .unwrap()
                .len(),
            1
        );
        // An existing identical request remains idempotent even with its source quota full.
        installer.check_start(&request, &f.access()).unwrap();
        assert!(installer.start(request, 0, &f.access()).unwrap().is_empty());
        assert!(matches!(
            installer.check_start(&f.request(2), &f.access()),
            Err(Error::Path(bee_core::PathError::SourcePathLimit))
        ));
        let mut conflicting = f.request(1);
        conflicting.lease -= 1;
        assert!(matches!(
            installer.check_start(&conflicting, &f.access()),
            Err(Error::Path(bee_core::PathError::ImmutablePath))
        ));
        installer.churn.as_mut().unwrap().floors.insert(
            f.source,
            ReplayFloor {
                issued_until: 100,
                retain_until: 1440,
            },
        );
        // A local source never consults its own replay floor; only remote requests do.
        installer.release([1; 16], 0).unwrap();
        installer.check_start(&f.request(2), &f.access()).unwrap();
        f.trust.members.get_mut(&f.source).unwrap().data = false;
        assert!(matches!(
            installer.check_start(&f.request(2), &f.access()),
            Err(Error::Rpc(RpcFailure::DataDenied))
        ));
        assert!(matches!(
            installer.start(f.request(2), 0, &f.access()),
            Err(Error::Rpc(RpcFailure::DataDenied))
        ));
        f.trust.members.get_mut(&f.source).unwrap().data = true;
        f.epochs.clear();
        assert!(matches!(
            installer.check_start(&f.request(2), &f.access()),
            Err(Error::Path(bee_core::PathError::NoSessionEpoch))
        ));
        assert_eq!(installer.path_count(), 1);
        assert_eq!(installer.labels.occupied(), 0);
    }

    #[test]
    fn source_quota_keeps_another_source_and_active_slots_available() {
        let f = Fixture::new();
        let mut i = f.receiver();
        for id in [1, 2] {
            i.handle(&f.envelope(f.request(id), 100), f.source, 0, &f.access())
                .unwrap();
        }
        assert!(matches!(
            i.handle(&f.envelope(f.request(3), 100), f.source, 0, &f.access()),
            Err(Error::Path(bee_core::PathError::SourcePathLimit))
        ));
        assert!(i.reserve_slot([4; 32]).is_ok());
        assert_eq!(i.path_count(), 2);
        for p in i.paths.values_mut() {
            p.phase = Phase::Active;
        }
        assert!(i.reap_retired(10_000, 10_000, &BTreeSet::new()).is_empty());
        assert_eq!(i.path_count(), 2);
    }
    #[test]
    fn retire_all_preserves_generation_retention_and_replay_floors() {
        let f = Fixture::new();
        let mut i = f.receiver();
        let old = f.envelope(f.request(1), 100);
        i.handle(&old, f.source, 0, &f.access()).unwrap();
        let label = i.paths[&[1; 16]].label.unwrap();
        i.labels.activate(label, [1; 16], 1, 0).unwrap();
        i.paths.get_mut(&[1; 16]).unwrap().phase = Phase::Active;
        i.retire_all(0);
        assert_eq!(i.phase([1; 16]), Some(Phase::Dead));
        assert_eq!(i.paths[&[1; 16]].generation, 1);
        assert_eq!(i.paths[&[1; 16]].retired, Some((1440, 1540)));
        assert_eq!(i.labels.get(label).unwrap().lease_until, 0);
        i.retire_all(100);
        assert_eq!(i.paths[&[1; 16]].retired, Some((1440, 1540)));
        assert!(i.handle(&old, f.source, 100, &f.access()).is_err());
        i.labels.reap(1440);
        i.labels.reap(1440);
        assert_eq!(i.reap_retired(1540, 1440, &BTreeSet::new()), vec![[1; 16]]);
        let floor = i.churn.as_ref().unwrap().floors[&f.source];
        i.retire_all(1441);
        assert_eq!(i.churn.as_ref().unwrap().floors[&f.source], floor);
        i.observe_time(100, 1441);
        assert!(matches!(
            i.handle(&old, f.source, 1441, &f.access()),
            Err(Error::Path(bee_core::PathError::StalePathRequest))
        ));
    }

    #[test]
    fn gc_waits_for_both_clocks_and_never_frees_a_referenced_label() {
        let f = Fixture::new();
        let mut i = retired(&f);
        assert!(i.reap_retired(1540, 1439, &BTreeSet::new()).is_empty());
        assert!(i.reap_retired(1539, 1440, &BTreeSet::new()).is_empty());
        assert!(i.reap_retired(100, 1, &BTreeSet::new()).is_empty());
        // Reaching both clocks is insufficient while the old Label still exists.
        assert!(i.reap_retired(1540, 1440, &BTreeSet::new()).is_empty());
        i.labels.reap(1440);
        i.labels.reap(1440);
        assert_eq!(i.reap_retired(1540, 1440, &BTreeSet::new()), vec![[1; 16]]);
        assert_eq!(i.path_count(), 0);
    }
    #[test]
    fn signed_expiry_is_an_additional_not_a_replacement_gc_guard() {
        let f = Fixture::new();
        let mut i = f.receiver();
        i.handle(&f.envelope(f.request(1), 100), f.source, 0, &f.access())
            .unwrap();
        i.observe_sent(
            &Payload::Abort {
                path: [1; 16],
                generation: 1,
                reason: 1,
            },
            1600,
            1900,
        );
        i.invalidate(f.source, 0);
        i.labels.reap(1440);
        i.labels.reap(1440);
        // A fresh no-op on a retired transaction cannot pin its tombstone indefinitely.
        let mut noop = f.envelope(f.request(1), 2000);
        noop.payload = Payload::Abort {
            path: [1; 16],
            generation: 1,
            reason: 1,
        };
        i.handle(&noop, f.source, 1440, &f.access()).unwrap();
        i.observe_sent(&noop.payload, 2000, 2300);
        assert!(i.reap_retired(1899, 1440, &BTreeSet::new()).is_empty());
        assert_eq!(i.reap_retired(1900, 1440, &BTreeSet::new()), vec![[1; 16]]);
    }

    #[test]
    fn queued_io_keeps_only_its_own_retired_path_until_the_reference_is_gone() {
        let f = Fixture::new();
        let mut i = f.receiver();
        for id in [1, 2] {
            i.handle(&f.envelope(f.request(id), 100), f.source, 0, &f.access())
                .unwrap();
        }
        i.invalidate(f.source, 0);
        i.labels.reap(1440);
        i.labels.reap(1440);
        let retained = BTreeSet::from([[1; 16]]);
        assert_eq!(i.reap_retired(1540, 1440, &retained), vec![[2; 16]]);
        assert_eq!(i.path_count(), 1);
        assert_ne!(i.phase([1; 16]), Some(Phase::Active));
        assert_eq!(i.reap_retired(1540, 1440, &BTreeSet::new()), vec![[1; 16]]);
        assert_eq!(i.path_count(), 0);
    }

    #[test]
    fn old_request_cannot_reallocate_after_repeated_gc_and_wall_rollback() {
        let f = Fixture::new();
        let old = f.envelope(f.request(1), 100);
        let mut i = retired(&f);
        i.labels.reap(1440);
        i.labels.reap(1440);
        let retained = BTreeSet::new();
        assert_eq!(i.reap_retired(1540, 1440, &retained), vec![[1; 16]]);
        let floor = i.churn.as_ref().unwrap().floors[&f.source];
        for (wall, mono) in [(1540, 1440), (1541, 1441), (10_000, 1442), (100, 1443)] {
            assert!(i.reap_retired(wall, mono, &retained).is_empty());
            assert_eq!(i.churn.as_ref().unwrap().floors[&f.source], floor);
        }
        assert!(matches!(
            i.handle(&old, f.source, 1443, &f.access()),
            Err(Error::Path(bee_core::PathError::StalePathRequest))
        ));
        assert_eq!(i.path_count(), 0);
        assert_eq!(i.labels.occupied(), 0);
        let unseen_future = f.envelope(f.request(1), 400);
        i.observe_time(401, 1443);
        assert!(matches!(
            i.handle(&unseen_future, f.source, 1443, &f.access()),
            Err(Error::Path(bee_core::PathError::StalePathRequest))
        ));
        // Lower RPC sequence is not a global replay rule; a fresh request time is accepted.
        let mut fresh = f.envelope(f.request(2), 401);
        fresh.sequence = 1;
        assert!(i.handle(&fresh, f.source, 1443, &f.access()).is_ok());
        assert_eq!(i.path_count(), 1);
    }

    #[test]
    fn pruned_floor_still_blocks_old_requests_after_wall_rollback() {
        let f = Fixture::new();
        let mut i = retired(&f);
        i.labels.reap(RETENTION_SECS);
        i.labels.reap(RETENTION_SECS);
        let retained = BTreeSet::new();
        assert_eq!(
            i.reap_retired(1540, RETENTION_SECS, &retained),
            vec![[1; 16]]
        );
        let floor = i.churn.as_ref().unwrap().floors[&f.source];
        // Neither clock alone is enough to reclaim the replay source slot.
        i.reap_retired(floor.valid_until(), floor.retain_until - 1, &retained);
        i.reap_retired(floor.valid_until() - 1, floor.retain_until, &retained);
        assert_eq!(i.churn.as_ref().unwrap().floors[&f.source], floor);
        i.reap_retired(floor.valid_until(), floor.retain_until, &retained);
        assert!(i.churn.as_ref().unwrap().floors.is_empty());

        i.reap_retired(400, floor.retain_until + 1, &retained);
        let old = f.envelope(f.request(1), floor.issued_until);
        assert!(matches!(
            i.handle(&old, f.source, floor.retain_until + 1, &f.access()),
            Err(Error::Path(bee_core::PathError::StalePathRequest))
        ));
        assert_eq!(i.path_count(), 0);
        let fresh = f.envelope(f.request(2), floor.issued_until + 1);
        assert!(
            i.handle(&fresh, f.source, floor.retain_until + 1, &f.access())
                .is_ok()
        );
    }
    #[test]
    fn source_draining_metadata_is_collectable_and_legacy_mode_is_unchanged() {
        let f = Fixture::new();
        let mut source = Installer::new(f.source, f.trust.network);
        source.enable_churn_policy(2).unwrap();
        source.observe_time(100, 0);
        source.start(f.request(1), 0, &f.access()).unwrap();
        source.observe_sent(&Payload::Request(f.request(1)), 100, 160);
        source.release([1; 16], 0).unwrap();
        assert_eq!(
            source.reap_retired(1540, 1440, &BTreeSet::new()),
            vec![[1; 16]]
        );
        // A failed unsigned source attempt must not leak an uncollectable quota slot.
        source.observe_time(1600, 1500);
        source.start(f.request(2), 1500, &f.access()).unwrap();
        source.release([2; 16], 1500).unwrap();
        assert_eq!(
            source.reap_retired(3040, 2940, &BTreeSet::new()),
            vec![[2; 16]]
        );
        let mut legacy = Installer::new(f.target, f.trust.network);
        legacy
            .handle(&f.envelope(f.request(1), 100), f.source, 0, &f.access())
            .unwrap();
        legacy.invalidate(f.source, 0);
        legacy.labels.reap(100_000);
        legacy.labels.reap(100_000);
        assert!(
            legacy
                .reap_retired(100_000, 100_000, &BTreeSet::new())
                .is_empty()
        );
        assert_eq!(legacy.path_count(), 1);
    }
    #[test]
    fn sent_prunes_expired_pending_and_evicts_the_oldest_when_full() {
        let f = Fixture::new();
        let mut i = Installer::new(f.source, f.trust.network);
        i.enable_churn_policy(2).unwrap();
        i.observe_time(100, 0);
        i.start(f.request(1), 0, &f.access()).unwrap();
        let commit = Payload::Commit {
            path: [1; 16],
            generation: 1,
        };
        for n in 0..MAX_PENDING as u8 {
            i.sent(&commit, [n.wrapping_add(1); 16], 0).unwrap();
        }
        let pending = &i.paths[&[1; 16]].pending;
        assert_eq!(pending.len(), MAX_PENDING);
        // A full table admits the newest request by dropping the oldest one.
        i.sent(&commit, [0xf0; 16], 0).unwrap();
        let pending = &i.paths[&[1; 16]].pending;
        assert_eq!(pending.len(), MAX_PENDING);
        assert!(pending.contains_key(&[0xf0; 16]));
        assert!(!pending.contains_key(&[1; 16]));
        // Uncorrelated entries only hold a slot for one install window.
        i.sent(&commit, [0xf1; 16], INSTALL_TIMEOUT).unwrap();
        let pending = &i.paths[&[1; 16]].pending;
        assert_eq!(pending.len(), 1);
        assert!(pending.contains_key(&[0xf1; 16]));
    }

    #[test]
    fn observe_time_backfills_retirement_for_tombstones_created_before_trusted_clocks() {
        let f = Fixture::new();
        let mut i = f.receiver();
        i.handle(&f.envelope(f.request(1), 100), f.source, 0, &f.access())
            .unwrap();
        i.invalidate(f.source, 0);
        // Model a tombstone that was killed while the policy was not clock-ready yet.
        i.paths.get_mut(&[1; 16]).unwrap().retired = None;
        i.churn.as_mut().unwrap().clock_ready = false;
        assert!(i.paths[&[1; 16]].retired.is_none());
        i.labels.reap(1440);
        i.labels.reap(1440);
        // Becoming clock-ready backfills both retention clocks exactly once.
        i.observe_time(100, 0);
        assert_eq!(i.paths[&[1; 16]].retired, Some((1440, 1540)));
        i.observe_time(200, 100);
        assert_eq!(i.paths[&[1; 16]].retired, Some((1440, 1540)));
        assert_eq!(i.reap_retired(1540, 1440, &BTreeSet::new()), vec![[1; 16]]);
        assert_eq!(i.path_count(), 0);
    }

    #[test]
    fn request_clock_is_required_even_for_known_paths() {
        let f = Fixture::new();
        let mut i = Installer::new(f.target, f.trust.network);
        i.enable_churn_policy(2).unwrap();
        let env = f.envelope(f.request(1), 100);
        assert!(matches!(
            i.handle(&env, f.source, 0, &f.access()),
            Err(Error::Path(bee_core::PathError::PathClockRequired))
        ));
        i.observe_time(100, 0);
        i.handle(&env, f.source, 0, &f.access()).unwrap();
        // The transaction is known now, but a clock-less node must still reject it.
        i.churn.as_mut().unwrap().clock_ready = false;
        assert!(matches!(
            i.handle(&env, f.source, 0, &f.access()),
            Err(Error::Path(bee_core::PathError::PathClockRequired))
        ));
        i.observe_time(100, 0);
        i.handle(&env, f.source, 0, &f.access()).unwrap();
    }

    #[test]
    fn replay_floor_capacity_prevents_gc_instead_of_forgetting_history() {
        let f = Fixture::new();
        let mut i = retired(&f);
        i.labels.reap(1440);
        i.labels.reap(1440);
        for byte in 0..=255u8 {
            i.churn.as_mut().unwrap().floors.insert(
                [byte; 32],
                ReplayFloor {
                    issued_until: 1,
                    retain_until: 10_000,
                },
            );
        }
        assert!(i.reap_retired(1540, 1440, &BTreeSet::new()).is_empty());
        assert_eq!(i.path_count(), 1);
        assert_eq!(i.churn.as_ref().unwrap().floors.len(), MAX_REPLAY_SOURCES);
        assert_eq!(i.churn.as_ref().unwrap().replay_wall_floor, 0);
    }

    #[test]
    fn expired_floors_are_pruned_so_a_full_table_cannot_pin_retired_paths() {
        let f = Fixture::new();
        let mut i = retired(&f);
        i.labels.reap(1440);
        i.labels.reap(1440);
        for byte in 0..=255u8 {
            i.churn.as_mut().unwrap().floors.insert(
                [byte; 32],
                ReplayFloor {
                    issued_until: 1,
                    retain_until: 100,
                },
            );
        }
        // Every stale floor is reclaimable, so the full table does not block GC.
        assert_eq!(i.reap_retired(1540, 1440, &BTreeSet::new()), vec![[1; 16]]);
        assert_eq!(i.path_count(), 0);
        assert!(i.churn.as_ref().unwrap().floors.len() <= MAX_REPLAY_SOURCES);
        let floor = i.churn.as_ref().unwrap().floors[&f.source];
        assert_eq!(floor.issued_until, 400);
        assert!(floor.retain_until > 1440);
    }

    #[test]
    fn only_unexpired_floors_consume_the_replay_source_budget() {
        // More than `MAX_REPLAY_SOURCES` expired floors are pruned, never counted.
        let f = Fixture::new();
        let mut i = retired(&f);
        i.labels.reap(1440);
        i.labels.reap(1440);
        for n in 0..300u16 {
            let mut key = [0x01; 32];
            key[..2].copy_from_slice(&n.to_be_bytes());
            i.churn.as_mut().unwrap().floors.insert(
                key,
                ReplayFloor {
                    issued_until: 1,
                    retain_until: 100,
                },
            );
        }
        assert_eq!(i.reap_retired(1540, 1440, &BTreeSet::new()), vec![[1; 16]]);
        assert_eq!(i.path_count(), 0);
        assert_eq!(i.churn.as_ref().unwrap().floors.len(), 1);

        // Exactly `MAX_REPLAY_SOURCES` unexpired floors still block GC by capacity.
        let mut i = retired(&f);
        i.labels.reap(1440);
        i.labels.reap(1440);
        for n in 0..MAX_REPLAY_SOURCES as u16 {
            let mut key = [0x02; 32];
            key[..2].copy_from_slice(&n.to_be_bytes());
            i.churn.as_mut().unwrap().floors.insert(
                key,
                ReplayFloor {
                    issued_until: 100,
                    retain_until: 10_000,
                },
            );
        }
        assert!(i.reap_retired(1540, 1440, &BTreeSet::new()).is_empty());
        assert_eq!(i.path_count(), 1);
        assert_eq!(i.churn.as_ref().unwrap().floors.len(), MAX_REPLAY_SOURCES);
        // Once those floors reach their validity horizon, GC can proceed again.
        assert_eq!(
            i.reap_retired(20_000, 20_000, &BTreeSet::new()),
            vec![[1; 16]]
        );
        assert_eq!(i.path_count(), 0);
    }

    #[test]
    fn a_late_abort_for_draining_metadata_cannot_revoke_a_reused_numeric_label() {
        let f = Fixture::new();
        let mut i = f.receiver();
        i.handle(&f.envelope(f.request(1), 100), f.source, 0, &f.access())
            .unwrap();
        let label = i.paths[&[1; 16]].label.unwrap();
        i.labels.activate(label, [1; 16], 1, 0).unwrap();
        i.paths.get_mut(&[1; 16]).unwrap().phase = Phase::Active;
        let mut release = f.envelope(f.request(1), 100);
        release.payload = Payload::Release {
            path: [1; 16],
            generation: 1,
        };
        i.handle(&release, f.source, 0, &f.access()).unwrap();
        i.labels.reap(1440);
        i.labels.reap(1440);
        // Equivalent to the allocator wrapping after old isolation has completed.
        i.labels = Labels::with_start(label);
        let reused = i
            .labels
            .allocate(Binding::pending(
                f.trust.network,
                [9; 16],
                1,
                f.source,
                Action::Deliver {
                    peer: f.source,
                    epoch: [7; 16],
                },
                IngressMode::TrustedLab,
                2000,
            ))
            .unwrap();
        assert_eq!(reused, label);
        i.labels.activate(reused, [9; 16], 1, 0).unwrap();
        let mut abort = f.envelope(f.request(1), 101);
        abort.payload = Payload::Abort {
            path: [1; 16],
            generation: 1,
            reason: 1,
        };
        i.handle(&abort, f.source, 1440, &f.access()).unwrap();
        assert_eq!(i.labels.get(reused).unwrap().path, [9; 16]);
        assert_eq!(
            i.labels.get(reused).unwrap().state,
            bee_core::label::State::Active
        );
    }
}
