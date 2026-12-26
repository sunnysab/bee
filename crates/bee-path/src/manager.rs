//! Bounded local selector over transports that are already READY.
//!
//! Callers pass only views they already proved (HopAuth/Noise READY) plus the
//! Session epoch they hold. This module never observes STUN or candidates, never
//! allocates a Counter, Label, key or Session, and never replaces [`crate::Installer`];
//! a selection is only a hint the caller must still confirm with `Installer::route`.
//! Failures and quality moves are both rate limited by [`COOLDOWN_MS`], while a dead,
//! expired or released path is dropped from every flow at once.
use crate::routing::{MAX_ROUTE_NODES, PlanConstraints};
use bee_core::{
    EpochId, Error, NetworkId, NodeId, PathId, Result,
    native::NativePermit,
    path_policy::{Family, allows_family, allows_hop_count},
    transport::{TransportKind, TransportPathId},
};
use std::{collections::BTreeMap, io, net::IpAddr};

/// 所有可用路径都达到了预发送节奏限制，调用方可以稍后重试。
#[derive(Debug, thiserror::Error)]
#[error("AGGREGATE_PACING")]
pub struct AggregatePacing;

impl From<AggregatePacing> for Error {
    fn from(error: AggregatePacing) -> Self {
        io::Error::new(io::ErrorKind::WouldBlock, error).into()
    }
}

/// Bound on distinct PathIDs across the path and cooldown tables together; both
/// fail closed rather than evicting a live cooldown.
pub const MAX_READY_PATHS: usize = 256;
/// Bound on sticky flow decisions; the least-recently-used ordinary flow is evicted
/// deterministically to admit a new one.
pub const MAX_FLOWS: usize = 1024;
/// Idle lifetime of a cached flow binding; active selections extend it.
pub const FLOW_LEASE_MS: u64 = 60_000;
/// Rate limit for a failing path and for moving a flow to a cheaper path.
pub const COOLDOWN_MS: u64 = 200;
/// A challenger must be cheaper than the sticky path by at least these microseconds.
pub const HYSTERESIS_US: u32 = 5_000;
/// Largest skew between local virtual start times that aggregate scheduling will admit.
pub const AGGREGATE_LEAD_US: u64 = 20_000;
/// Upper bound of the configured one-way latency model.
pub const AGGREGATE_MAX_LATENCY_US: u32 = 1_000_000;
/// Conservative Session replay budget for a controlled aggregate experiment.
pub const AGGREGATE_REPLAY_BUDGET: u128 = 1024;

/// Local policy for assigning flows to already-READY paths.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ScheduleMode {
    #[default]
    Failover,
    FlowBalance,
    Aggregate,
}

impl ScheduleMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Failover => "failover",
            Self::FlowBalance => "flow_balance",
            Self::Aggregate => "aggregate",
        }
    }
}

/// The flow kept the path it already used.
pub const REASON_STICKY: &str = "flow_sticky";
/// A new flow took the selected candidate, or the sticky path left.
pub const REASON_QUALITY: &str = "best_quality";
/// A new flow took the least occupied capacity-weighted path.
pub const REASON_BALANCE: &str = "flow_balance";
/// A controlled aggregate packet took the candidate with the earliest virtual ETA.
pub const REASON_AGGREGATE: &str = "aggregate_eta";

/// A caller-verified READY path. Local DTO, not a wire type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadyPath {
    pub path: PathId,
    pub peer: NodeId,
    /// Business Session epoch the path was installed for.
    pub epoch: EpochId,
    pub network: NetworkId,
    pub transport: TransportPathId,
    pub kind: TransportKind,
    pub next_hop: NodeId,
    /// Local monotonic milliseconds when validation completed.
    pub validated_at: u64,
    /// Local monotonic milliseconds when the transport/label proof expires.
    pub expires_at: u64,
    /// A local sample, or `None` when this path has no RTT measurement yet.
    pub rtt_us: Option<u32>,
    /// A local sample, or `None` when this path has no loss measurement yet.
    pub loss_ppm: Option<u32>,
}

/// An already-parsed inner 5-tuple; this module does not parse IP or transport headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FlowKey {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub source_port: u16,
    pub destination_port: u16,
    pub protocol: u8,
}

/// Frozen local model for one explicitly controlled aggregate TCP flow. Capacity and
/// latency are configuration, not measurements; the arrays are ordered IPv4, IPv6.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AggregateConfig {
    pub flow: FlowKey,
    pub capacity_bps: [u64; 2],
    pub latency_us: [u32; 2],
}

/// What the caller should try next, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selected {
    pub path: PathId,
    pub peer: NodeId,
    pub epoch: EpochId,
    pub transport: TransportPathId,
    pub kind: TransportKind,
    pub next_hop: NodeId,
    pub reason: &'static str,
}

#[derive(Clone, Copy, Debug)]
struct Binding {
    path: PathId,
    peer: NodeId,
    epoch: EpochId,
    /// When this flow last moved to `path`; the next quality move waits a cooldown.
    since: u64,
    until: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct LoadWindow {
    window_start_ms: u64,
    bytes: u128,
    last_ms: u64,
}

impl LoadWindow {
    fn record(&mut self, bytes: usize, now: u64) {
        if self.last_ms == 0 || now.saturating_sub(self.window_start_ms) >= 1_000 {
            self.window_start_ms = now;
            self.bytes = 0;
        }
        self.bytes = self.bytes.saturating_add(bytes as u128);
        self.last_ms = now;
    }

    fn current(&self, now: u64) -> u128 {
        if self.last_ms == 0 || now.saturating_sub(self.last_ms) >= 1_000 {
            0
        } else {
            self.bytes
        }
    }
}
/// Bounded selector: READY views, sticky flows and cooldowns. It holds no packet state.
pub struct Manager {
    network: NetworkId,
    native: Option<NativePermit>,
    mode: ScheduleMode,
    aggregate_session: Option<(NodeId, EpochId)>,
    paths: BTreeMap<PathId, ReadyPath>,
    priorities: BTreeMap<PathId, u64>,
    weights: BTreeMap<PathId, u8>,
    flows: BTreeMap<FlowKey, Binding>,
    cooling: BTreeMap<PathId, u64>,
    aggregate: Option<AggregateConfig>,
    /// Bounded per-Path virtual finish time in microseconds; never a real send queue.
    aggregate_finish: BTreeMap<PathId, u128>,
    /// 近期实际发送字节，按路径维度的固定一秒窗口记录；只有本机已见路径才占位。
    path_load: BTreeMap<PathId, LoadWindow>,
    /// 调用方提供的路径可用容量；未知时保留原有按流数比较，不视为无限容量。
    path_capacity_bps: BTreeMap<PathId, u64>,
    /// 调用方提供的路径待发送时间估计（毫秒）；未知时不参与比较。
    path_pending_ms: BTreeMap<PathId, u64>,
    path_mtu: BTreeMap<PathId, u16>,
}

impl Manager {
    /// Recheck hard constraints before installing a plan or switching its transport.
    /// `hops` counts links, not nodes; preferences never reject a usable fallback.
    pub fn admits(&self, constraints: PlanConstraints, hops: usize, family: Family) -> bool {
        (1..MAX_ROUTE_NODES).contains(&hops)
            && constraints.route.is_none_or(|route| allows_hop_count(route, hops))
            && allows_family(constraints.family, family)
    }

    /// Selector without an allowlist: the caller has already proved every view it installs,
    /// so this constructor adds no transport authority of its own.
    pub fn new(network: NetworkId) -> Result<Self> {
        Ok(Self {
            network,
            native: None,
            aggregate_session: None,
            mode: ScheduleMode::Failover,
            paths: BTreeMap::new(),
            priorities: BTreeMap::new(),
            weights: BTreeMap::new(),
            flows: BTreeMap::new(),
            cooling: BTreeMap::new(),
            aggregate: None,
            aggregate_finish: BTreeMap::new(),
            path_load: BTreeMap::new(),
            path_capacity_bps: BTreeMap::new(),
            path_pending_ms: BTreeMap::new(),
            path_mtu: BTreeMap::new(),
        })
    }

    /// Shares a host-validated native lease; it creates no path or socket permission.
    pub fn new_native(network: NetworkId, permit: NativePermit) -> Result<Self> {
        permit.check()?;
        if permit.network_id() != network {
            return Err(Error::Path(bee_core::PathError::NativeNetworkDenied));
        }
        Ok(Self {
            network,
            native: Some(permit),
            aggregate_session: None,
            mode: ScheduleMode::Failover,
            paths: BTreeMap::new(),
            priorities: BTreeMap::new(),
            weights: BTreeMap::new(),
            flows: BTreeMap::new(),
            cooling: BTreeMap::new(),
            aggregate: None,
            aggregate_finish: BTreeMap::new(),
            path_load: BTreeMap::new(),
            path_capacity_bps: BTreeMap::new(),
            path_pending_ms: BTreeMap::new(),
            path_mtu: BTreeMap::new(),
        })
    }

    fn check_native(&mut self) -> Result<()> {
        if let Some(permit) = &self.native
            && let Err(error) = permit.check()
        {
            self.paths.clear();
            self.priorities.clear();
            self.weights.clear();
            self.flows.clear();
            self.cooling.clear();
            self.path_load.clear();
            self.path_capacity_bps.clear();
            self.path_pending_ms.clear();
            self.path_mtu.clear();
            self.clear_aggregate();
            return Err(error);
        }
        Ok(())
    }

    /// Install or refresh one caller-verified READY view; a rejected view never enters.
    pub fn ready(&mut self, view: ReadyPath, now: u64) -> Result<()> {
        self.ready_inner(view, now, true)
    }

    /// Install a READY view whose endpoints were authenticated by the peering relation
    /// layer (including Guest subjects that are not native permit hosts).
    pub fn ready_peering(&mut self, view: ReadyPath, now: u64) -> Result<()> {
        self.ready_inner(view, now, false)
    }

    fn ready_inner(&mut self, view: ReadyPath, now: u64, require_native_identity: bool) -> Result<()> {
        self.check_native()?;
        if view.network != self.network {
            return Err(Error::Path(bee_core::PathError::NetworkDenied));
        }
        if require_native_identity && let Some(permit) = &self.native {
            permit.check_identity(view.peer)?;
            permit.check_identity(view.next_hop)?;
        }
        if view.path == [0; 16]
            || view.transport == 0
            || view.peer == [0; 32]
            || view.epoch == [0; 16]
            || view.next_hop == [0; 32]
            || view.loss_ppm.is_some_and(|loss| loss > 1_000_000)
            || view.validated_at > now
            || view.expires_at <= now
            || view.expires_at <= view.validated_at
        {
            return Err(Error::Invalid("BAD_READY_VIEW"));
        }
        // Reap first so an already-expired snapshot cannot block a newer authoritative way in.
        self.reap(now);
        if let Some(old) = self.paths.get(&view.path) {
            // A PathID may migrate its verified underlay and refresh quality, but peer,
            // Session epoch and overlay next hop are fixed for the life of the path.
            if old.peer != view.peer || old.epoch != view.epoch || old.next_hop != view.next_hop {
                return Err(Error::Path(bee_core::PathError::ImmutablePath));
            }
            // 只有更新的验证结果才能迁移到期限更短的出口。新出口不能继承旧出口的租期。
            let migrated =
                view.validated_at > old.validated_at && (view.transport != old.transport || view.kind != old.kind);
            if view.validated_at < old.validated_at || (view.expires_at < old.expires_at && !migrated) {
                return Err(Error::Path(bee_core::PathError::StaleReadyView));
            }
        }
        let known = self.paths.contains_key(&view.path) || self.cooling.contains_key(&view.path);
        // Path and cooldown tables share one budget, so a rejected view never evicts a cooldown.
        if !known && self.occupied() >= MAX_READY_PATHS {
            return Err(Error::Transport(bee_core::TransportError::PathLimited));
        }
        self.paths.insert(view.path, view);
        if aggregate_carrier(view.kind).is_none() {
            self.aggregate_finish.remove(&view.path);
            self.reconcile_aggregate(Some(now));
        }
        Ok(())
    }

    /// Optional local route-policy rank, separate from measured RTT/loss; lower is preferred.
    pub fn prioritize(&mut self, path: PathId, priority: u64) -> Result<()> {
        self.check_native()?;
        if !self.paths.contains_key(&path) {
            return Err(Error::Path(bee_core::PathError::NoValidatedPath));
        }
        self.priorities.insert(path, priority);
        Ok(())
    }

    pub fn mode(&self) -> ScheduleMode {
        self.mode
    }

    /// Mode changes retarget new selections while preserving ordinary sticky flows;
    /// leaving `Aggregate` retires its owner binding, virtual timing, and session latch.
    pub fn set_mode(&mut self, mode: ScheduleMode) -> Result<()> {
        self.check_native()?;
        if self.mode == mode {
            return Ok(());
        }
        if mode == ScheduleMode::Aggregate && self.aggregate.is_none() {
            return Err(Error::Path(bee_core::PathError::AggregateNotConfigured));
        }
        if self.mode == ScheduleMode::Aggregate
            && let Some(config) = self.aggregate
        {
            self.flows.remove(&config.flow);
        }
        self.clear_aggregate();
        self.mode = mode;
        Ok(())
    }

    /// Freeze the one explicitly controlled TCP flow. Validation only stores a local
    /// model: it grants no I/O permission and does not enable aggregate mode.
    pub fn configure_aggregate(&mut self, config: AggregateConfig) -> Result<()> {
        self.check_native()?;
        // Reject a bad model before touching any live timing, latch or binding.
        if config.flow.protocol != 6
            || config.flow.source_port == 0
            || config.flow.destination_port == 0
            || config.capacity_bps.contains(&0)
            || config
                .latency_us
                .iter()
                .any(|latency| *latency > AGGREGATE_MAX_LATENCY_US)
        {
            return Err(Error::Invalid("BAD_AGGREGATE_CONFIG"));
        }
        // Capacity is unclamped, so replay safety is the binding constraint: the
        // conservative estimate over the whole shared Session must stay inside budget.
        let sum_bps = u128::from(config.capacity_bps[0]).saturating_add(u128::from(config.capacity_bps[1]));
        let frame_bits = 84u128 * 8;
        let pps = sum_bps.div_ceil(frame_bits);
        let skew = u128::from(config.latency_us[0].abs_diff(config.latency_us[1]));
        let budget = pps.saturating_mul(skew.saturating_add(40_000)) / 1_000_000;
        if budget >= AGGREGATE_REPLAY_BUDGET {
            return Err(Error::Invalid("BAD_AGGREGATE_CONFIG"));
        }
        // Validation passed: drop the old model's binding, virtual timing and latch.
        if let Some(old) = self.aggregate {
            self.flows.remove(&old.flow);
        }
        self.clear_aggregate();
        self.aggregate = Some(config);
        Ok(())
    }

    /// Copy of the frozen aggregate model; holding it does not authorize any send.
    pub fn aggregate_config(&self) -> Option<AggregateConfig> {
        self.aggregate
    }

    /// Local exact-match eligibility only; this never grants I/O permission.
    pub fn is_aggregate_flow(&self, flow: FlowKey) -> bool {
        self.mode == ScheduleMode::Aggregate && self.aggregate.is_some_and(|config| config.flow == flow)
    }

    /// Virtual remaining service estimate per Path in microseconds. Not a real queue.
    pub fn aggregate_queue(&self, now_ms: u64) -> Vec<(PathId, u64)> {
        if self.native.as_ref().is_some_and(|permit| permit.check().is_err()) {
            return Vec::new();
        }
        let now_us = u128::from(now_ms).saturating_mul(1_000);
        self.aggregate_finish
            .iter()
            .filter(|(path, _)| self.paths.contains_key(*path))
            .map(|(path, finish)| {
                let remaining = finish.saturating_sub(now_us).min(u128::from(u64::MAX)) as u64;
                (*path, remaining)
            })
            .collect()
    }

    /// Local capacity hint in `1..=64`; unknown capacity is implicitly 1.
    pub fn set_weight(&mut self, path: PathId, weight: u8) -> Result<()> {
        self.check_native()?;
        if !self.paths.contains_key(&path) {
            return Err(Error::Path(bee_core::PathError::NoValidatedPath));
        }
        if !(1..=64).contains(&weight) {
            return Err(Error::Invalid("BAD_PATH_WEIGHT"));
        }
        self.weights.insert(path, weight);
        Ok(())
    }

    /// Bounded read-only view of current sticky bindings; expiry still happens in `tick`.
    pub fn flow_bindings(&self) -> Vec<(FlowKey, PathId)> {
        if self.native.as_ref().is_some_and(|permit| permit.check().is_err()) {
            return Vec::new();
        }
        self.flows.iter().map(|(flow, binding)| (*flow, binding.path)).collect()
    }

    /// 只记录本机当前已知路径的近期实际发送字节；未知 PathID 不创建条目。
    pub fn note_path_bytes(&mut self, path: PathId, bytes: usize, now: u64) {
        if !self.paths.contains_key(&path) {
            return;
        }
        self.path_load.entry(path).or_default().record(bytes, now);
    }

    /// 设置或清除一条已知路径的可用容量；未知容量不参与容量利用率比较。
    pub fn set_path_capacity(&mut self, path: PathId, capacity_bps: Option<u64>) -> Result<()> {
        self.check_native()?;
        if !self.paths.contains_key(&path) {
            return Err(Error::Path(bee_core::PathError::NoValidatedPath));
        }
        match capacity_bps {
            Some(bps) if bps > 0 => {
                self.path_capacity_bps.insert(path, bps);
            }
            Some(_) => return Err(Error::Path(bee_core::PathError::InvalidCapacity)),
            None => {
                self.path_capacity_bps.remove(&path);
            }
        }
        Ok(())
    }

    /// 设置或清除一条已知路径的待发送时间估计；未知时不作为比较依据。
    pub fn set_path_pending_ms(&mut self, path: PathId, pending_ms: Option<u64>) -> Result<()> {
        self.check_native()?;
        if !self.paths.contains_key(&path) {
            return Err(Error::Path(bee_core::PathError::NoValidatedPath));
        }
        match pending_ms {
            Some(ms) => {
                self.path_pending_ms.insert(path, ms);
            }
            None => {
                self.path_pending_ms.remove(&path);
            }
        }
        Ok(())
    }

    /// 设置或清除一条已知路径可承载的内层 IP 报文长度上限；未知时不按 MTU 排除。
    pub fn set_path_mtu(&mut self, path: PathId, mtu: Option<u16>) -> Result<()> {
        self.check_native()?;
        if !self.paths.contains_key(&path) {
            return Err(Error::Path(bee_core::PathError::NoValidatedPath));
        }
        match mtu {
            Some(0) => return Err(Error::Invalid("BAD_PATH_MTU")),
            Some(mtu) => {
                self.path_mtu.insert(path, mtu);
            }
            None => {
                self.path_mtu.remove(&path);
            }
        }
        Ok(())
    }

    /// Neighbor loss, ABORT or revocation: the path leaves now and always cools down.
    pub fn invalidate(&mut self, path: PathId, now: u64) -> bool {
        if self.check_native().is_err() {
            return false;
        }
        let removed = self.remove_ready_path(path, Some(now));
        // An unknown ID adds no state; a known one keeps or refreshes its own deadline, so
        // no cooldown is ever skipped for capacity.
        if !removed && !self.cooling.contains_key(&path) {
            return false;
        }
        // A backwards clock may not release an existing cooldown early.
        let until = now.saturating_add(COOLDOWN_MS);
        self.cooling
            .entry(path)
            .and_modify(|entry| *entry = (*entry).max(until))
            .or_insert(until);
        removed
    }

    /// Drop the current view without a new cooldown; an authoritative READY may re-enter later.
    pub fn withdraw(&mut self, path: PathId) -> bool {
        if self.check_native().is_err() {
            return false;
        }
        self.remove_ready_path(path, None)
    }

    fn remove_ready_path(&mut self, path: PathId, now: Option<u64>) -> bool {
        let removed = self.paths.remove(&path).is_some();
        self.priorities.remove(&path);
        self.weights.remove(&path);
        self.aggregate_finish.remove(&path);
        self.path_load.remove(&path);
        self.path_capacity_bps.remove(&path);
        self.path_pending_ms.remove(&path);
        self.path_mtu.remove(&path);
        self.reconcile_aggregate(now);
        self.flows.retain(|_, binding| binding.path != path);
        removed
    }

    /// Pick (or keep) one validated path for this inner flow.
    pub fn select(&mut self, peer: NodeId, flow: FlowKey, epoch: EpochId, now: u64) -> Result<Selected> {
        self.select_inner(peer, flow, epoch, None, now)
    }

    fn select_inner(
        &mut self,
        peer: NodeId,
        flow: FlowKey,
        epoch: EpochId,
        packet_bytes: Option<usize>,
        now: u64,
    ) -> Result<Selected> {
        self.check_native()?;
        // A controlled aggregate flow has no known packet size here; never guess one.
        if self.is_aggregate_flow(flow) {
            return Err(Error::Path(bee_core::PathError::AggregatePacketSizeRequired));
        }
        self.reap(now);
        if self.aggregate_session == Some((peer, epoch)) {
            return Err(Error::Path(bee_core::PathError::AggregateSessionExclusive));
        }
        if self.mode == ScheduleMode::FlowBalance {
            // A live flow keeps its path without a table-wide weighted scan.
            if let Some(binding) = self.sticky(flow, peer, epoch, packet_bytes, now) {
                return self.bind(flow, binding.path, peer, epoch, now, REASON_STICKY);
            }
            let path = self.balance_best(peer, epoch, packet_bytes, now)?;
            return self.bind(flow, path, peer, epoch, now, REASON_BALANCE);
        }
        let best = self.best(peer, epoch, packet_bytes, now)?;
        let sticky = self.flows.get(&flow).copied().filter(|b| {
            b.peer == peer
                && b.epoch == epoch
                // A dead, expired or cooling path is never kept: fail over at once.
                && self
                    .paths
                    .get(&b.path)
                    .is_some_and(|view| self.usable(view, peer, epoch, now) && self.fits(view.path, packet_bytes))
                && (b.path == best
                    // Hysteresis: a challenger must be clearly cheaper to move a flow.
                    || !(self.priority(best) < self.priority(b.path) || (self.priority(best) == self.priority(b.path) && self
                        .paths
                        .get(&best)
                        .zip(self.paths.get(&b.path))
                        .is_some_and(|(challenger, current)| better(challenger, current))))
                    // Quality moves are rate limited too, or flapping RTTs oscillate.
                    || now < b.since.saturating_add(COOLDOWN_MS))
        });
        let (path, reason) = match sticky {
            Some(b) => (b.path, REASON_STICKY),
            None => (best, REASON_QUALITY),
        };
        self.bind(flow, path, peer, epoch, now, reason)
    }

    /// Size-aware entry for one already-parsed inner IP packet. Controlled aggregate
    /// flows use capacity/ETA pacing; every other flow keeps the original selector.
    pub fn select_packet(
        &mut self,
        peer: NodeId,
        flow: FlowKey,
        epoch: EpochId,
        ip_bytes: usize,
        now: u64,
    ) -> Result<Selected> {
        self.check_native()?;
        if !self.is_aggregate_flow(flow) {
            return self.select_inner(peer, flow, epoch, Some(ip_bytes), now);
        }
        if ip_bytes == 0 {
            return Err(Error::Transport(bee_core::TransportError::AggregateMtuUnsupported));
        }
        let config = self
            .aggregate
            .ok_or(Error::Path(bee_core::PathError::AggregateNotConfigured))?;
        self.reap(now);
        // Exclusivity is checked before any pacing advance or binding is written, so a
        // rejected aggregate packet leaves the live Session and virtual time alone.
        if self.aggregate_session.is_some_and(|session| session != (peer, epoch))
            || self.flows.iter().any(|(key, binding)| {
                binding.peer == peer
                    && binding.epoch == epoch
                    && *key != flow
                    && self
                        .paths
                        .get(&binding.path)
                        .is_some_and(|view| self.usable(view, peer, epoch, now))
            })
        {
            return Err(Error::Path(bee_core::PathError::AggregateSessionExclusive));
        }
        let now_us = u128::from(now).saturating_mul(1_000);
        let lead_us = now_us.saturating_add(u128::from(AGGREGATE_LEAD_US));
        let mut any_candidate = false;
        let mut best: Option<(u128, PathId, u128)> = None;
        for view in self.paths.values() {
            if !self.usable(view, peer, epoch, now) {
                continue;
            }
            let Some((family, outer_bytes)) = aggregate_carrier(view.kind) else {
                continue;
            };
            any_candidate = true;
            let service = aggregate_service_us(ip_bytes, outer_bytes, u128::from(config.capacity_bps[family]));
            let previous = self.aggregate_finish.get(&view.path).copied().unwrap_or(0);
            // A backwards clock may not release virtual timing early.
            let start = now_us.max(previous);
            if start > lead_us {
                continue;
            }
            // A host-confirmed RTT sample replaces the configured one-way model.
            let one_way = view
                .rtt_us
                .map(|rtt| u128::from(rtt / 2))
                .unwrap_or_else(|| u128::from(config.latency_us[family]));
            let eta = start.saturating_add(service).saturating_add(one_way);
            let finish = start.saturating_add(service);
            let candidate = (eta, view.path, finish);
            if best.is_none_or(|current| (candidate.0, candidate.1) < (current.0, current.1)) {
                best = Some(candidate);
            }
        }
        if !any_candidate {
            return Err(Error::Path(bee_core::PathError::NoValidatedPath));
        }
        // Every usable path is already ahead of the lead budget: no binding, no advance.
        let (_, path, finish) = best.ok_or(AggregatePacing)?;
        let selected = self.bind(flow, path, peer, epoch, now, REASON_AGGREGATE)?;
        self.aggregate_session = Some((peer, epoch));
        self.aggregate_finish
            .entry(path)
            .and_modify(|entry| *entry = (*entry).max(finish))
            .or_insert(finish);
        Ok(selected)
    }

    /// Like [`Self::select_packet`], but distinguishes a usable path whose recorded
    /// MTU rejects the packet from having no usable path at all.
    pub fn select_packet_mtu(
        &mut self,
        peer: NodeId,
        flow: FlowKey,
        epoch: EpochId,
        ip_bytes: usize,
        now: u64,
    ) -> Result<Selected> {
        match self.select_packet(peer, flow, epoch, ip_bytes, now) {
            Err(Error::Path(bee_core::PathError::NoValidatedPath))
                if !self.is_aggregate_flow(flow) && self.has_usable_path(peer, epoch, now) =>
            {
                Err(Error::Transport(bee_core::TransportError::PathMtuExceeded))
            }
            other => other,
        }
    }

    fn has_usable_path(&self, peer: NodeId, epoch: EpochId, now: u64) -> bool {
        self.paths.values().any(|view| self.usable(view, peer, epoch, now))
    }

    fn sticky(
        &self,
        flow: FlowKey,
        peer: NodeId,
        epoch: EpochId,
        packet_bytes: Option<usize>,
        now: u64,
    ) -> Option<Binding> {
        self.flows.get(&flow).copied().filter(|b| {
            b.peer == peer
                && b.epoch == epoch
                && self
                    .paths
                    .get(&b.path)
                    .is_some_and(|view| self.usable(view, peer, epoch, now) && self.fits(view.path, packet_bytes))
        })
    }

    fn bind(
        &mut self,
        flow: FlowKey,
        path: PathId,
        peer: NodeId,
        epoch: EpochId,
        now: u64,
        reason: &'static str,
    ) -> Result<Selected> {
        let view = self
            .paths
            .get(&path)
            .copied()
            .ok_or(Error::Path(bee_core::PathError::NoValidatedPath))?;
        if !self.flows.contains_key(&flow) && self.flows.len() >= MAX_FLOWS {
            // Bounded table: evict the least recently used ordinary flow deterministically;
            // the aggregate owner is pinned so a live latch never loses its binding.
            let owner = self.aggregate_session.and(self.aggregate.map(|config| config.flow));
            let victim = self
                .flows
                .iter()
                .filter(|(key, _)| Some(**key) != owner)
                .min_by_key(|(key, binding)| (binding.until, **key))
                .map(|(key, _)| *key);
            let Some(victim) = victim else {
                return Err(Error::Path(bee_core::PathError::FlowResourceLimited));
            };
            self.flows.remove(&victim);
        }
        // Keep the moment of the last move, so the next quality switch waits a cooldown.
        let since = self
            .flows
            .get(&flow)
            .filter(|b| b.path == path)
            .map_or(now, |b| b.since);
        self.flows.insert(
            flow,
            Binding {
                path,
                peer,
                epoch,
                since,
                until: now.saturating_add(FLOW_LEASE_MS),
            },
        );
        Ok(Selected {
            path,
            peer,
            epoch,
            transport: view.transport,
            kind: view.kind,
            next_hop: view.next_hop,
            reason,
        })
    }

    /// Runtime driver: drops expired leases, dead bindings and stale cooldowns.
    pub fn tick(&mut self, now: u64) {
        if self.check_native().is_ok() {
            self.reap(now);
        }
    }

    pub fn path_count(&self) -> usize {
        if self.native.as_ref().is_some_and(|permit| permit.check().is_err()) {
            0
        } else {
            self.paths.len()
        }
    }

    /// 按调度器当前会话与冷却状态判断，不产生流绑定。
    pub fn path_usable(&self, path: PathId, peer: NodeId, epoch: EpochId, now: u64) -> bool {
        self.native.as_ref().is_none_or(|permit| permit.check().is_ok())
            && self
                .paths
                .get(&path)
                .is_some_and(|view| self.usable(view, peer, epoch, now))
    }

    /// Passive diagnostic lookup; it never chooses or changes a flow binding.
    pub fn bound_path(&self, flow: FlowKey) -> Option<PathId> {
        self.flows.get(&flow).map(|binding| binding.path)
    }

    pub fn flow_count(&self) -> usize {
        if self.native.as_ref().is_some_and(|permit| permit.check().is_err()) {
            0
        } else {
            self.flows.len()
        }
    }

    /// Distinct PathIDs in the path and cooldown tables; they share one budget.
    fn occupied(&self) -> usize {
        self.paths.len()
            + self
                .cooling
                .keys()
                .filter(|path| !self.paths.contains_key(*path))
                .count()
    }

    fn priority(&self, path: PathId) -> u64 {
        self.priorities.get(&path).copied().unwrap_or(0)
    }

    fn fits(&self, path: PathId, packet_bytes: Option<usize>) -> bool {
        packet_bytes.is_none_or(|bytes| self.path_mtu.get(&path).is_none_or(|mtu| bytes <= usize::from(*mtu)))
    }

    fn best(&self, peer: NodeId, epoch: EpochId, packet_bytes: Option<usize>, now: u64) -> Result<PathId> {
        self.paths
            .values()
            .filter(|view| self.usable(view, peer, epoch, now) && self.fits(view.path, packet_bytes))
            .min_by_key(|view| (self.priority(view.path), cost(view), view.path))
            .map(|view| view.path)
            .ok_or(Error::Path(bee_core::PathError::NoValidatedPath))
    }

    fn balance_best(&self, peer: NodeId, epoch: EpochId, packet_bytes: Option<usize>, now: u64) -> Result<PathId> {
        let mut loads: BTreeMap<PathId, u64> = BTreeMap::new();
        for binding in self.flows.values() {
            *loads.entry(binding.path).or_default() += 1;
        }
        let mut candidates: Vec<&ReadyPath> = self
            .paths
            .values()
            .filter(|view| self.usable(view, peer, epoch, now) && self.fits(view.path, packet_bytes))
            .collect();
        // Local priority is authoritative: only the best class competes at all.
        let Some(priority) = candidates.iter().map(|view| self.priority(view.path)).min() else {
            return Err(Error::Path(bee_core::PathError::NoValidatedPath));
        };
        candidates.retain(|view| self.priority(view.path) == priority);
        // Inside that class, costs within the hysteresis margin are treated as equal, so a
        // noisy sample cannot outrank load; weighted load decides, then (cost, path).
        let cheapest = candidates.iter().map(|view| cost(view)).min().expect("non-empty class");
        let margin = u64::from(HYSTERESIS_US);
        let capacities_known = candidates
            .iter()
            .all(|view| self.path_capacity_bps.get(&view.path).is_some_and(|bps| *bps > 0));
        candidates
            .into_iter()
            .filter(|view| cost(view) <= cheapest.saturating_add(margin))
            .min_by(|a, b| {
                let a_weight = u128::from(self.weight(a.path));
                let b_weight = u128::from(self.weight(b.path));
                let load_cmp = if capacities_known {
                    // All candidates have an explicitly known capacity: compare weighted
                    // recent byte rate / effective capacity, never treating unknown as infinite.
                    let a_capacity = u128::from(self.path_capacity_bps[&a.path]).saturating_mul(a_weight);
                    let b_capacity = u128::from(self.path_capacity_bps[&b.path]).saturating_mul(b_weight);
                    let a_bytes = self.path_load.get(&a.path).map_or(0, |window| window.current(now));
                    let b_bytes = self.path_load.get(&b.path).map_or(0, |window| window.current(now));
                    (a_bytes.saturating_mul(b_capacity)).cmp(&(b_bytes.saturating_mul(a_capacity)))
                } else {
                    let a_load = u128::from(loads.get(&a.path).copied().unwrap_or(0));
                    let b_load = u128::from(loads.get(&b.path).copied().unwrap_or(0));
                    // Compare load/weight by integer cross multiplication; no float rounding.
                    (a_load * b_weight).cmp(&(b_load * a_weight))
                };
                let pending_cmp = match (self.path_pending_ms.get(&a.path), self.path_pending_ms.get(&b.path)) {
                    (Some(a_ms), Some(b_ms)) => a_ms.cmp(b_ms),
                    _ => std::cmp::Ordering::Equal,
                };
                load_cmp
                    .then(pending_cmp)
                    .then_with(|| {
                        let a_load = u128::from(loads.get(&a.path).copied().unwrap_or(0));
                        let b_load = u128::from(loads.get(&b.path).copied().unwrap_or(0));
                        (a_load * b_weight).cmp(&(b_load * a_weight))
                    })
                    .then_with(|| (cost(a), a.path).cmp(&(cost(b), b.path)))
            })
            .map(|view| view.path)
            .ok_or(Error::Path(bee_core::PathError::NoValidatedPath))
    }
    fn weight(&self, path: PathId) -> u8 {
        self.weights.get(&path).copied().unwrap_or(1)
    }

    fn usable(&self, view: &ReadyPath, peer: NodeId, epoch: EpochId, now: u64) -> bool {
        view.peer == peer
            && view.epoch == epoch
            && view.validated_at <= now
            && view.expires_at > now
            && !self.cooling.contains_key(&view.path)
    }

    /// The owner binding represents the aggregate Session lease, not just the
    /// last path chosen by ETA. Keep it on a live member of that Session without
    /// renewing the idle lease or disturbing the other members' virtual timing.
    fn reconcile_aggregate(&mut self, now: Option<u64>) {
        let Some(((peer, epoch), config)) = self.aggregate_session.zip(self.aggregate) else {
            return;
        };
        if let Some(binding) = self.flows.get_mut(&config.flow)
            && now.is_none_or(|now| binding.until > now)
        {
            let live = |view: &ReadyPath| {
                (view.peer, view.epoch) == (peer, epoch)
                    && aggregate_carrier(view.kind).is_some()
                    && !self.cooling.contains_key(&view.path)
                    // `withdraw` has no clock; expiry is driven by timed operations.
                    && now.is_none_or(|now| view.expires_at > now)
            };
            if self.paths.get(&binding.path).is_some_and(live) {
                return;
            }
            if let Some(view) = self.paths.values().find(|view| live(view)) {
                binding.path = view.path;
                return;
            }
        }
        self.flows.remove(&config.flow);
        self.clear_aggregate();
    }

    fn clear_aggregate(&mut self) {
        self.aggregate_finish.clear();
        self.aggregate_session = None;
    }

    fn reap(&mut self, now: u64) {
        self.paths.retain(|_, view| view.expires_at > now);
        self.priorities.retain(|path, _| self.paths.contains_key(path));
        self.weights.retain(|path, _| self.paths.contains_key(path));
        self.cooling.retain(|_, until| *until > now);
        self.aggregate_finish.retain(|path, _| self.paths.contains_key(path));
        self.path_load.retain(|path, _| self.paths.contains_key(path));
        self.path_capacity_bps.retain(|path, _| self.paths.contains_key(path));
        self.path_pending_ms.retain(|path, _| self.paths.contains_key(path));
        self.path_mtu.retain(|path, _| self.paths.contains_key(path));
        self.reconcile_aggregate(Some(now));
        let (paths, cooling) = (&self.paths, &self.cooling);
        self.flows.retain(|_, binding| {
            binding.until > now && !cooling.contains_key(&binding.path) && paths.contains_key(&binding.path)
        });
    }
}

/// Aggregate striping is only defined for UDP; the model is indexed by IP family.
fn aggregate_carrier(kind: TransportKind) -> Option<(usize, u128)> {
    match kind {
        TransportKind::Udp4 => Some((0, 28)),
        TransportKind::Udp6 => Some((1, 48)),
        _ => None,
    }
}

/// Strict improvement of at least the hysteresis margin, not just a noisy sample.
fn better(challenger: &ReadyPath, current: &ReadyPath) -> bool {
    cost(challenger).saturating_add(u64::from(HYSTERESIS_US)) < cost(current)
}

/// Ceiling service time for one DATA frame: inner IP plus 44 B DATA/HopAuth plus the
/// outer UDP/IP header, over the frozen local capacity. u128 avoids multiplication overflow.
fn aggregate_service_us(ip_bytes: usize, outer_bytes: u128, capacity_bps: u128) -> u128 {
    let bits = (u128::from(ip_bytes as u64))
        .saturating_add(44)
        .saturating_add(outer_bytes)
        .saturating_mul(8);
    bits.saturating_mul(1_000_000).div_ceil(capacity_bps)
}

/// Expected per-packet cost in microseconds; loss inflates the RTT estimate.
/// Unknown RTT uses a conservative local 100 ms estimate, not a measurement, and
/// unknown loss adds no penalty. This only orders candidates locally.
fn cost(view: &ReadyPath) -> u64 {
    let rtt = u64::from(view.rtt_us.unwrap_or(100_000));
    let loss = u64::from(view.loss_ppm.unwrap_or(0).min(1_000_000));
    rtt.saturating_mul(1_000_000 + loss) / 1_000_000
}

#[cfg(test)]
mod tests {
    use super::*;
    use bee_core::path_policy::{PathFamily, RoutePolicy};
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn admission_checks_hard_bounds_without_turning_preferences_into_bans() {
        let m = manager();
        for route in [
            RoutePolicy::PreferDirect,
            RoutePolicy::PreferRelay,
            RoutePolicy::DirectOnly,
            RoutePolicy::RelayOnly,
        ] {
            let constraints = PlanConstraints {
                route: Some(route),
                family: PathFamily::Ipv6Only,
                ..PlanConstraints::default()
            };
            assert_eq!(m.admits(constraints, 1, Family::Ipv6), route != RoutePolicy::RelayOnly);
            assert_eq!(m.admits(constraints, 2, Family::Ipv6), route != RoutePolicy::DirectOnly);
            assert!(!m.admits(constraints, 1, Family::Ipv4));
            assert!(!m.admits(constraints, 2, Family::Ipv4));
            assert!(!m.admits(constraints, 0, Family::Ipv6));
            assert!(!m.admits(constraints, MAX_ROUTE_NODES, Family::Ipv6));
        }
        assert!(m.admits(PlanConstraints::default(), 1, Family::Ipv4));
        assert!(m.admits(PlanConstraints::default(), 7, Family::Ipv6));
        let ipv4 = PlanConstraints {
            family: PathFamily::Ipv4Only,
            ..PlanConstraints::default()
        };
        assert!(m.admits(ipv4, 2, Family::Ipv4));
        assert!(!m.admits(ipv4, 2, Family::Ipv6));
    }

    const NET: NetworkId = [7; 6];
    const PEER: NodeId = [2; 32];
    const EPOCH: EpochId = [3; 16];

    fn path_id(n: u64) -> PathId {
        let mut id = [0; 16];
        id[..8].copy_from_slice(&(n + 1).to_be_bytes());
        id
    }

    fn view(n: u64, kind: TransportKind, rtt_us: u32) -> ReadyPath {
        ReadyPath {
            path: path_id(n),
            peer: PEER,
            epoch: EPOCH,
            network: NET,
            transport: n + 1,
            kind,
            next_hop: PEER,
            validated_at: 0,
            expires_at: 1_000_000,
            rtt_us: Some(rtt_us),
            loss_ppm: Some(0),
        }
    }

    fn flow(port: u16) -> FlowKey {
        FlowKey {
            source: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            destination: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            source_port: port,
            destination_port: 443,
            protocol: 17,
        }
    }

    fn flow6(port: u16) -> FlowKey {
        FlowKey {
            source: IpAddr::V6(Ipv6Addr::LOCALHOST),
            destination: IpAddr::V6(Ipv6Addr::LOCALHOST),
            source_port: port,
            destination_port: 443,
            protocol: 6,
        }
    }

    fn manager() -> Manager {
        Manager::new(NET).unwrap()
    }

    fn balanced() -> Manager {
        let mut m = manager();
        m.set_mode(ScheduleMode::FlowBalance).unwrap();
        m
    }

    fn ready_pair(m: &mut Manager, rtt_us: u32) {
        m.ready(view(1, TransportKind::Udp4, rtt_us), 0).unwrap();
        m.ready(view(2, TransportKind::Udp6, rtt_us), 0).unwrap();
    }

    #[test]
    fn packet_mtu_filters_ineligible_paths_and_moves_sticky_flows() {
        let mut m = manager();
        let low = view(1, TransportKind::Udp4, 10_000);
        let high = view(2, TransportKind::Udp6, 20_000);
        m.ready(low, 0).unwrap();
        m.set_path_mtu(low.path, Some(600)).unwrap();
        m.ready(high, 0).unwrap();
        m.set_path_mtu(high.path, Some(1400)).unwrap();
        let selected = m.select_packet(PEER, flow(1), EPOCH, 1200, 100).unwrap();
        assert_eq!(selected.path, high.path);
        let selected = m.select_packet(PEER, flow(2), EPOCH, 500, 100).unwrap();
        assert_eq!(selected.path, low.path);
        let moved = m.select_packet(PEER, flow(2), EPOCH, 1200, 101).unwrap();
        assert_eq!(moved.path, high.path);
    }

    fn nothing_selected(m: &mut Manager, peer: NodeId, epoch: EpochId, now: u64) -> bool {
        matches!(
            m.select(peer, flow(1), epoch, now),
            Err(Error::Path(bee_core::PathError::NoValidatedPath))
        )
    }

    fn native_permit() -> NativePermit {
        use bee_core::native::{
            Endpoint, Group, Host, HostBinding, Interface, Limits, Listener, Pins, Protocol, Source, Spec,
        };
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let spec = Spec {
            network_id: NET,
            local_node_id: bee_core::identity::node_id(&[42; 32]),
            pins: Some(Pins {
                source: [1; 32],
                review: [2; 32],
                authorization: [3; 32],
            }),
            created_at: Some(wall),
            expires_at: Some(wall + 60),
            hosts: vec![
                HostBinding {
                    host: Host::from_static("local"),
                    public_key: [42; 32],
                    group: Group::from_static("local"),
                },
                HostBinding {
                    host: Host::from_static("peer"),
                    public_key: [43; 32],
                    group: Group::from_static("peer"),
                },
            ],
            interfaces: vec![Interface {
                name: "eth0".into(),
                index: 2,
                addresses: vec!["192.0.2.1".parse().unwrap()],
            }],
            allowed_endpoints: vec![Endpoint {
                host: Host::from_static("peer"),
                protocol: Protocol::Udp,
                address: "192.0.2.2:47817".parse().unwrap(),
            }],
            listeners: vec![Listener {
                protocol: Protocol::Udp,
                address: "192.0.2.1:47817".parse().unwrap(),
                sources: vec![Source {
                    network: "192.0.2.0".parse().unwrap(),
                    prefix: 24,
                }],
            }],
            limits: Limits {
                max_connections: 1,
                max_bytes_per_second: 1024,
                control_objects_per_second: 8,
            },
            cleanup_id: Some([4; 16]),
            public_dht: false,
            discovery_peers: false,
            gateway_mapping: None,
        };
        NativePermit::authorize(spec.clone(), &spec).unwrap()
    }

    #[test]
    fn native_selector_shares_network_and_terminal_permit_lifetime() {
        let permit = native_permit();
        assert!(Manager::new_native([8; 6], permit.clone()).is_err());
        let mut manager = Manager::new_native(NET, permit.clone()).unwrap();
        let peer = bee_core::identity::node_id(&[43; 32]);
        let authorized_view = ReadyPath {
            peer,
            next_hop: peer,
            ..view(0, TransportKind::Udp4, 1000)
        };
        assert!(manager.ready(view(0, TransportKind::Udp4, 1000), 0).is_err());
        assert!(
            manager
                .ready(
                    ReadyPath {
                        next_hop: PEER,
                        ..authorized_view
                    },
                    0
                )
                .is_err()
        );
        manager.ready(authorized_view, 0).unwrap();
        manager.prioritize(path_id(0), 0).unwrap();
        manager.set_weight(path_id(0), 1).unwrap();
        assert_eq!(manager.select(peer, flow(1), EPOCH, 0).unwrap().path, path_id(0));
        assert_eq!(manager.path_count(), 1);
        assert_eq!(manager.flow_count(), 1);
        permit.close();
        assert_eq!(manager.path_count(), 0);
        assert_eq!(manager.flow_count(), 0);
        assert!(manager.select(peer, flow(1), EPOCH, 1).is_err());
        assert!(manager.ready(view(1, TransportKind::Udp4, 1000), 1).is_err());
        assert!(manager.prioritize(path_id(0), 0).is_err());
        assert!(!manager.invalidate(path_id(0), 1));
        assert!(!manager.withdraw(path_id(0)));
        manager.tick(1);
        assert_eq!(manager.occupied(), 0);
        assert!(manager.flows.is_empty() && manager.priorities.is_empty() && manager.weights.is_empty());
        assert!(manager.flow_bindings().is_empty());
    }

    #[test]
    fn unready_expired_stale_epoch_and_foreign_network_are_never_selected() {
        let mut m = manager();
        assert!(nothing_selected(&mut m, PEER, EPOCH, 0));
        // A view whose validation has not completed is refused outright.
        assert!(matches!(
            m.ready(
                ReadyPath {
                    validated_at: 10,
                    ..view(4, TransportKind::Udp4, 1_000)
                },
                0
            ),
            Err(Error::Invalid("BAD_READY_VIEW"))
        ));
        // A view that is already expired on arrival is refused outright.
        assert!(matches!(
            m.ready(
                ReadyPath {
                    expires_at: 0,
                    ..view(5, TransportKind::Udp4, 1_000)
                },
                0
            ),
            Err(Error::Invalid("BAD_READY_VIEW"))
        ));
        // A view that expires later leaves the table when the lease runs out.
        m.ready(
            ReadyPath {
                expires_at: 5,
                ..view(1, TransportKind::Udp4, 1_000)
            },
            0,
        )
        .unwrap();
        assert!(m.path_usable(path_id(1), PEER, EPOCH, 0));
        assert!(!m.path_usable(path_id(1), PEER, EPOCH, 5));
        assert!(nothing_selected(&mut m, PEER, EPOCH, 10));
        assert_eq!(m.path_count(), 0);
        m.ready(view(2, TransportKind::Udp6, 1_000), 0).unwrap();
        assert!(!m.path_usable(path_id(2), [9; 32], EPOCH, 0));
        assert!(!m.path_usable(path_id(2), PEER, [9; 16], 0));
        assert_eq!(m.select(PEER, flow(1), EPOCH, 0).unwrap().path, path_id(2));
        // Wrong peer, wrong business epoch and a foreign NetworkID never match.
        assert!(nothing_selected(&mut m, [9; 32], EPOCH, 0));
        assert!(nothing_selected(&mut m, PEER, [9; 16], 0));
        assert!(matches!(
            m.ready(
                ReadyPath {
                    network: [8; 6],
                    ..view(3, TransportKind::Udp4, 1_000)
                },
                0
            ),
            Err(Error::Path(bee_core::PathError::NetworkDenied))
        ));
        assert_eq!(m.path_count(), 1);
    }

    #[test]
    fn ipv4_and_ipv6_paths_are_both_selectable_and_flows_split_by_cost() {
        let mut m = manager();
        m.ready(view(1, TransportKind::Udp4, 20_000), 0).unwrap();
        m.ready(view(2, TransportKind::Udp6, 12_000), 0).unwrap();
        let first = m.select(PEER, flow(1), EPOCH, 0).unwrap();
        assert_eq!((first.path, first.kind), (path_id(2), TransportKind::Udp6));
        // Heavy loss makes the IPv6 path costlier for a second, sticky-free flow.
        m.ready(
            ReadyPath {
                loss_ppm: Some(1_000_000),
                ..view(2, TransportKind::Udp6, 12_000)
            },
            0,
        )
        .unwrap();
        let second = m.select(PEER, flow6(2), EPOCH, 0).unwrap();
        assert_eq!((second.path, second.kind), (path_id(1), TransportKind::Udp4));
        // One degraded sample does not move the first flow: hysteresis holds it.
        assert_eq!(m.select(PEER, flow(1), EPOCH, 0).unwrap().reason, REASON_STICKY);
    }

    #[test]
    fn a_flow_sticks_to_its_path_and_a_failed_path_cools_down() {
        let mut m = manager();
        m.ready(view(1, TransportKind::Udp4, 10_000), 0).unwrap();
        m.ready(view(2, TransportKind::Udp6, 11_000), 0).unwrap();
        let first = m.select(PEER, flow(1), EPOCH, 0).unwrap();
        assert_eq!((first.path, first.reason), (path_id(1), REASON_QUALITY));
        assert_eq!(m.select(PEER, flow(1), EPOCH, 0).unwrap().reason, REASON_STICKY);
        // A failed path leaves immediately; the surviving path takes over.
        assert!(m.invalidate(path_id(1), 100));
        let moved = m.select(PEER, flow(1), EPOCH, 100).unwrap();
        assert_eq!((moved.path, moved.reason), (path_id(2), REASON_QUALITY));
        // Reporting READY again does not bypass the cooldown.
        m.ready(view(1, TransportKind::Udp4, 1_000), 100).unwrap();
        assert_eq!(
            m.select(PEER, flow(2), EPOCH, 100 + COOLDOWN_MS - 1).unwrap().path,
            path_id(2)
        );
        // After the cooldown a new flow may use the restored path.
        assert_eq!(
            m.select(PEER, flow(3), EPOCH, 100 + COOLDOWN_MS).unwrap().path,
            path_id(1)
        );
    }

    #[test]
    fn invalidated_primary_uses_the_standby_then_withdraw_leaves_nothing() {
        let mut m = manager();
        m.ready(view(1, TransportKind::Udp4, 5_000), 0).unwrap();
        m.ready(view(2, TransportKind::Udp6, 8_000), 0).unwrap();
        assert_eq!(m.select(PEER, flow(1), EPOCH, 0).unwrap().path, path_id(1));
        assert!(m.invalidate(path_id(1), 10));
        // A real failure still fails over immediately, inside the flow cooldown.
        assert_eq!(m.select(PEER, flow(1), EPOCH, 10).unwrap().path, path_id(2));
        // A released lease is permanent for the caller: no path and no stale binding.
        assert!(m.withdraw(path_id(2)));
        assert!(!m.withdraw(path_id(2)));
        assert!(nothing_selected(&mut m, PEER, EPOCH, 10));
        assert_eq!((m.path_count(), m.flow_count()), (0, 0));
        assert!(!m.withdraw(path_id(1)), "an invalidated path is already gone");
    }

    #[test]
    fn cooldown_is_never_skipped_and_the_shared_id_budget_stays_bounded() {
        let mut m = manager();
        // Fill the shared path/cooldown budget with PathIDs that then fail.
        for n in 0..MAX_READY_PATHS as u64 {
            m.ready(view(n, TransportKind::Udp4, 1_000), 0).unwrap();
            assert!(m.invalidate(path_id(n), 0));
        }
        assert_eq!(m.path_count(), 0);
        assert_eq!(m.occupied(), MAX_READY_PATHS);
        // A brand-new PathID is refused while every cooldown is live: no eviction.
        assert!(matches!(
            m.ready(view(MAX_READY_PATHS as u64, TransportKind::Udp4, 1_000), 0),
            Err(Error::Transport(bee_core::TransportError::PathLimited))
        ));
        assert_eq!(m.occupied(), MAX_READY_PATHS);
        // Re-invalidating an already cooling ID refreshes its deadline instead of
        // skipping it, and re-reporting READY cannot leave the cooldown early.
        assert!(!m.invalidate(path_id(0), 100));
        m.ready(view(0, TransportKind::Udp4, 1_000), 100).unwrap();
        assert_eq!((m.path_count(), m.occupied()), (1, MAX_READY_PATHS));
        // Without the refresh this ID would be free at 200; the refresh holds it to 300.
        assert!(nothing_selected(&mut m, PEER, EPOCH, 250));
        assert_eq!(m.select(PEER, flow(1), EPOCH, 300).unwrap().path, path_id(0));
    }

    #[test]
    fn quality_switches_are_rate_limited_per_flow() {
        let mut m = manager();
        let key = flow(9);
        let mut switches = Vec::new();
        let mut last = None;
        for round in 0..200u64 {
            let now = round * 10;
            // Adversarial sampling: each path is far cheaper on alternate samples, so only
            // the cooldown (not hysteresis) can stop a switch every 10ms.
            let (v4, v6) = if round.is_multiple_of(2) {
                (1_000, 30_000)
            } else {
                (30_000, 1_000)
            };
            m.ready(view(1, TransportKind::Udp4, v4), now).unwrap();
            m.ready(view(2, TransportKind::Udp6, v6), now).unwrap();
            let path = m.select(PEER, key, EPOCH, now).unwrap().path;
            if last != Some(path) {
                switches.push(now);
                last = Some(path);
            }
        }
        // At most one move per cooldown window instead of one per sample.
        assert!(switches.len() >= 2, "quality changes must still be acted on");
        let windows = 1 + 2_000usize / COOLDOWN_MS as usize;
        assert!(
            switches.len() <= windows,
            "oscillated {} times, expected at most {windows}: {switches:?}",
            switches.len()
        );
        for pair in switches.windows(2) {
            assert!(
                pair[1] - pair[0] >= COOLDOWN_MS,
                "moved twice inside one cooldown: {pair:?}"
            );
        }
    }

    #[test]
    fn malformed_ready_views_are_refused() {
        let mut m = manager();
        for bad in [
            ReadyPath {
                transport: 0,
                ..view(1, TransportKind::Udp4, 1_000)
            },
            ReadyPath {
                peer: [0; 32],
                ..view(2, TransportKind::Udp4, 1_000)
            },
            ReadyPath {
                epoch: [0; 16],
                ..view(3, TransportKind::Udp4, 1_000)
            },
            ReadyPath {
                next_hop: [0; 32],
                ..view(4, TransportKind::Udp4, 1_000)
            },
            ReadyPath {
                loss_ppm: Some(1_000_001),
                ..view(5, TransportKind::Udp4, 1_000)
            },
        ] {
            assert!(matches!(m.ready(bad, 0), Err(Error::Invalid("BAD_READY_VIEW"))));
        }
        assert_eq!(m.path_count(), 0);
        // A known PathID still cannot be re-pointed at another peer, epoch or next hop.
        m.ready(view(6, TransportKind::Udp4, 1_000), 0).unwrap();
        for moved in [
            ReadyPath {
                peer: [3; 32],
                ..view(6, TransportKind::Udp4, 1_000)
            },
            ReadyPath {
                epoch: [4; 16],
                ..view(6, TransportKind::Udp4, 1_000)
            },
            ReadyPath {
                next_hop: [5; 32],
                ..view(6, TransportKind::Udp4, 1_000)
            },
        ] {
            assert!(matches!(
                m.ready(moved, 0),
                Err(Error::Path(bee_core::PathError::ImmutablePath))
            ));
        }
        // Quality may still be refreshed for the same PathID and peer epoch.
        m.ready(
            ReadyPath {
                rtt_us: Some(20_000),
                ..view(6, TransportKind::Udp4, 1_000)
            },
            0,
        )
        .unwrap();
        assert_eq!(m.path_count(), 1);
    }

    #[test]
    fn stale_ready_snapshots_and_next_hop_changes_are_refused() {
        let mut m = manager();
        m.ready(
            ReadyPath {
                validated_at: 100,
                expires_at: 5_000,
                ..view(1, TransportKind::Udp4, 10_000)
            },
            200,
        )
        .unwrap();
        // An older snapshot must not shorten the live lease...
        assert!(matches!(
            m.ready(
                ReadyPath {
                    validated_at: 50,
                    ..view(1, TransportKind::Udp4, 10_000)
                },
                200
            ),
            Err(Error::Path(bee_core::PathError::StaleReadyView))
        ));
        assert!(matches!(
            m.ready(
                ReadyPath {
                    validated_at: 100,
                    expires_at: 4_000,
                    ..view(1, TransportKind::Udp4, 10_000)
                },
                200
            ),
            Err(Error::Path(bee_core::PathError::StaleReadyView))
        ));
        // ...nor overwrite newer quality, and the overlay next hop stays fixed.
        assert!(matches!(
            m.ready(
                ReadyPath {
                    next_hop: [5; 32],
                    ..view(1, TransportKind::Udp4, 10_000)
                },
                200
            ),
            Err(Error::Path(bee_core::PathError::ImmutablePath))
        ));
        assert_eq!(m.path_count(), 1);
        // A newer snapshot is accepted and may migrate the verified underlay family.
        m.ready(
            ReadyPath {
                validated_at: 150,
                expires_at: 5_000,
                transport: 9,
                kind: TransportKind::Udp6,
                ..view(1, TransportKind::Udp4, 4_000)
            },
            200,
        )
        .unwrap();
        let selected = m.select(PEER, flow(1), EPOCH, 200).unwrap();
        assert_eq!((selected.transport, selected.kind), (9, TransportKind::Udp6));
        m.ready(
            ReadyPath {
                validated_at: 200,
                expires_at: 4_000,
                ..view(1, TransportKind::Udp4, 4_000)
            },
            200,
        )
        .unwrap();
        assert_eq!(m.select(PEER, flow(1), EPOCH, 200).unwrap().kind, TransportKind::Udp4);
        assert!(!m.path_usable(path_id(1), PEER, EPOCH, 4_000));
    }

    #[test]
    fn backwards_clock_cannot_release_an_existing_cooldown() {
        let mut m = manager();
        m.ready(view(1, TransportKind::Udp4, 1_000), 0).unwrap();
        assert!(m.invalidate(path_id(1), 1_000));
        assert!(nothing_selected(&mut m, PEER, EPOCH, 1_000));
        // A replayed failure with an earlier instant keeps the later deadline.
        assert!(!m.invalidate(path_id(1), 0));
        // Re-entering the view does not release the cooldown the later instant set.
        m.ready(
            ReadyPath {
                validated_at: 1_000,
                expires_at: 1_000_000,
                ..view(1, TransportKind::Udp4, 1_000)
            },
            1_000,
        )
        .unwrap();
        assert!(nothing_selected(&mut m, PEER, EPOCH, 1_000 + COOLDOWN_MS - 1));
        assert_eq!(
            m.select(PEER, flow(1), EPOCH, 1_000 + COOLDOWN_MS).unwrap().path,
            path_id(1)
        );
    }

    #[test]
    fn flow_table_evicts_the_least_recently_used_flow_and_reaps_expired_entries() {
        let mut m = manager();
        for n in 0..MAX_READY_PATHS as u64 {
            m.ready(view(n, TransportKind::Udp4, 1_000), 0).unwrap();
        }
        assert_eq!(m.path_count(), MAX_READY_PATHS);
        assert!(matches!(
            m.ready(view(MAX_READY_PATHS as u64, TransportKind::Udp4, 1_000), 0),
            Err(Error::Transport(bee_core::TransportError::PathLimited))
        ));
        // Refreshing an existing PathID is not growth.
        m.ready(view(1, TransportKind::Udp4, 2_000), 0).unwrap();
        assert_eq!(m.path_count(), MAX_READY_PATHS);
        for n in 0..MAX_FLOWS as u16 {
            m.select(PEER, flow(n), EPOCH, 0).unwrap();
        }
        assert_eq!(m.flow_count(), MAX_FLOWS);
        // The bounded flow table evicts instead of failing closed. Every lease here has the
        // same deadline, so the deterministic (until, FlowKey) order drops the lowest key.
        m.select(PEER, flow(MAX_FLOWS as u16), EPOCH, 0).unwrap();
        assert_eq!(m.flow_count(), MAX_FLOWS);
        assert_eq!(m.bound_path(flow(0)), None);
        assert!(m.bound_path(flow(1)).is_some());
        assert!(m.bound_path(flow(MAX_FLOWS as u16)).is_some());
        // Expired leases and bindings are reaped, so the table recovers on its own.
        m.tick(2_000_000);
        assert_eq!((m.path_count(), m.flow_count()), (0, 0));
        m.ready(
            ReadyPath {
                validated_at: 2_000_000,
                expires_at: 3_000_000,
                ..view(1, TransportKind::Udp4, 1_000)
            },
            2_000_000,
        )
        .unwrap();
        assert_eq!(m.select(PEER, flow(0), EPOCH, 2_000_000).unwrap().path, path_id(1));
    }

    #[test]
    fn unknown_and_immutable_path_ids_are_refused() {
        let mut m = manager();
        assert!(matches!(
            m.ready(
                ReadyPath {
                    path: [0; 16],
                    ..view(1, TransportKind::Udp4, 1_000)
                },
                0
            ),
            Err(Error::Invalid("BAD_READY_VIEW"))
        ));
        m.ready(view(1, TransportKind::Udp4, 1_000), 0).unwrap();
        // The same PathID cannot be re-pointed at another peer or epoch.
        assert!(matches!(
            m.ready(
                ReadyPath {
                    epoch: [4; 16],
                    ..view(1, TransportKind::Udp4, 1_000)
                },
                0
            ),
            Err(Error::Path(bee_core::PathError::ImmutablePath))
        ));
        assert!(!m.invalidate([5; 16], 0));
    }
    #[test]
    fn local_policy_priority_is_separate_from_rtt_and_keeps_the_existing_move_cooldown() {
        let mut m = Manager::new(NET).unwrap();
        m.ready(view(0, TransportKind::Udp4, 0), 0).unwrap();
        m.prioritize(path_id(0), 3).unwrap();
        assert_eq!(m.select(PEER, flow(42), EPOCH, 0).unwrap().path, path_id(0));
        m.ready(view(1, TransportKind::Udp4, 0), 0).unwrap();
        m.prioritize(path_id(1), 1).unwrap();
        assert_eq!(m.select(PEER, flow(42), EPOCH, 199).unwrap().path, path_id(0));
        assert_eq!(m.select(PEER, flow(42), EPOCH, 200).unwrap().path, path_id(1));
    }

    #[test]
    fn flow_balance_splits_new_tcp_flows_evenly_and_keeps_them_sticky() {
        let mut m = balanced();
        ready_pair(&mut m, 10_000);
        let mut chosen = Vec::new();
        for port in 0..32u16 {
            let key = flow6(port);
            chosen.push((key, m.select(PEER, key, EPOCH, 0).unwrap().path));
        }
        let v4 = chosen.iter().filter(|(_, path)| *path == path_id(1)).count();
        let v6 = chosen.iter().filter(|(_, path)| *path == path_id(2)).count();
        assert_eq!((v4, v6), (16, 16));
        for (key, path) in chosen {
            assert_eq!(m.select(PEER, key, EPOCH, 1).unwrap().path, path);
        }
        assert_eq!(m.flow_bindings().len(), 32);
    }

    #[test]
    fn flow_balance_honors_weight_ratios_for_new_flows() {
        let mut m = balanced();
        ready_pair(&mut m, 10_000);
        m.set_weight(path_id(1), 4).unwrap();
        m.set_weight(path_id(2), 1).unwrap();
        let mut v4 = 0;
        let mut v6 = 0;
        for port in 0..40u16 {
            if m.select(PEER, flow6(port), EPOCH, 0).unwrap().path == path_id(1) {
                v4 += 1;
            } else {
                v6 += 1;
            }
        }
        assert_eq!((v4, v6), (32, 8));
    }

    #[test]
    fn flow_balance_applies_priority_then_cost_class_then_weighted_load() {
        // Local priority wins over a much cheaper measured cost and over load.
        let mut m = balanced();
        m.ready(view(1, TransportKind::Udp4, 1_000), 0).unwrap();
        m.ready(view(2, TransportKind::Udp6, 50_000), 0).unwrap();
        m.prioritize(path_id(1), 5).unwrap();
        m.prioritize(path_id(2), 0).unwrap();
        for port in 0..8u16 {
            assert_eq!(
                m.select(PEER, flow6(port), EPOCH, 0).unwrap().path,
                path_id(2),
                "the better priority class must carry every new flow"
            );
        }
        // Same priority, costs inside the hysteresis margin: they are one cost class, so
        // the weighted load splits instead of every flow piling onto the sample winner.
        let mut close = balanced();
        close.ready(view(1, TransportKind::Udp4, 10_000), 0).unwrap();
        close.ready(view(2, TransportKind::Udp6, 12_000), 0).unwrap();
        let mut v4 = 0;
        let mut v6 = 0;
        for port in 0..10u16 {
            if close.select(PEER, flow6(port), EPOCH, 0).unwrap().path == path_id(1) {
                v4 += 1;
            } else {
                v6 += 1;
            }
        }
        assert_eq!((v4, v6), (5, 5));
        // Costs further apart than the margin: only the cheaper class competes.
        let mut far = balanced();
        far.ready(view(1, TransportKind::Udp4, 10_000), 0).unwrap();
        far.ready(view(2, TransportKind::Udp6, 20_000), 0).unwrap();
        far.set_weight(path_id(2), 64).unwrap();
        for port in 0..8u16 {
            assert_eq!(far.select(PEER, flow6(port), EPOCH, 0).unwrap().path, path_id(1));
        }
    }

    #[test]
    fn flow_balance_ignores_a_cooling_or_lower_priority_path_and_drops_its_priority() {
        let mut m = balanced();
        ready_pair(&mut m, 1_000);
        m.prioritize(path_id(1), 0).unwrap();
        m.prioritize(path_id(2), 9).unwrap();
        assert_eq!(m.select(PEER, flow6(1), EPOCH, 0).unwrap().path, path_id(1));
        // Cooling removes the path and its priority rank together, so re-entry is neutral.
        assert!(m.invalidate(path_id(1), 10));
        assert!(!m.priorities.contains_key(&path_id(1)));
        m.ready(view(1, TransportKind::Udp4, 1_000), 10).unwrap();
        assert_eq!(
            m.select(PEER, flow6(2), EPOCH, 10 + COOLDOWN_MS).unwrap().path,
            path_id(1),
            "the stale rank must not outlive its path"
        );
        // withdraw drops the rank as well.
        assert!(m.withdraw(path_id(2)));
        assert!(!m.priorities.contains_key(&path_id(2)));
    }

    #[test]
    fn flow_table_eviction_is_least_recently_used_and_never_drops_the_aggregate_owner() {
        let mut m = manager();
        ready_pair(&mut m, 1_000);
        for n in 0..MAX_FLOWS as u16 {
            m.select(PEER, flow(n), EPOCH, 0).unwrap();
        }
        // Refresh the highest key last: its lease is the newest, so it must survive even
        // though the deterministic tie-break would otherwise pick it by key.
        m.select(PEER, flow(MAX_FLOWS as u16 - 1), EPOCH, 1).unwrap();
        m.select(PEER, flow(MAX_FLOWS as u16), EPOCH, 1).unwrap();
        assert_eq!(m.flow_count(), MAX_FLOWS);
        assert_eq!(m.bound_path(flow(MAX_FLOWS as u16 - 1)), Some(path_id(1)));
        assert_eq!(m.bound_path(flow(MAX_FLOWS as u16)), Some(path_id(1)));
        // The oldest untouched lease, flow(0), is the victim.
        assert_eq!(m.bound_path(flow(0)), None);
        // The aggregate owner is pinned: its old lease is not evicted by new ordinary flows
        // from another Session, which share the same table budget.
        let other = [9; 32];
        let mut agg = aggregate_manager(aggregate_config([1_000_000, 1_000_000], [0, 0]));
        ready_pair(&mut agg, 1_000);
        agg.ready(
            ReadyPath {
                peer: other,
                next_hop: other,
                ..view(3, TransportKind::Udp4, 1_000)
            },
            0,
        )
        .unwrap();
        agg.select_packet(PEER, agg_flow(), EPOCH, 1_000, 0).unwrap();
        for n in 0..(MAX_FLOWS as u16 - 1) {
            agg.select(other, flow(n), EPOCH, 0).unwrap();
        }
        // 1023 ordinary flows plus the pinned owner fill the table exactly, and one more
        // ordinary flow evicts the oldest ordinary binding rather than the owner.
        assert_eq!(agg.flow_count(), MAX_FLOWS);
        agg.select(other, flow(MAX_FLOWS as u16 - 1), EPOCH, 0).unwrap();
        assert_eq!(agg.flow_count(), MAX_FLOWS);
        assert_eq!(agg.bound_path(flow(0)), None);
        assert_eq!(agg.bound_path(flow(1)), Some(path_id(3)));
        assert_eq!(agg.bound_path(agg_flow()), Some(path_id(1)));
        assert_eq!(agg.aggregate_session, Some((PEER, EPOCH)));
        // The owner still paces on its retained binding.
        assert!(agg.select_packet(PEER, agg_flow(), EPOCH, 1_000, 0).is_ok());
    }

    #[test]
    fn live_flow_ignores_quality_priority_and_weight_updates() {
        let mut m = balanced();
        ready_pair(&mut m, 10_000);
        let key = flow6(1);
        let chosen = m.select(PEER, key, EPOCH, 0).unwrap().path;
        let other = if chosen == path_id(1) { path_id(2) } else { path_id(1) };
        m.set_weight(chosen, 1).unwrap();
        m.set_weight(other, 64).unwrap();
        m.prioritize(chosen, 10).unwrap();
        m.prioritize(other, 0).unwrap();
        m.ready(
            ReadyPath {
                rtt_us: Some(900_000),
                loss_ppm: Some(1_000_000),
                ..view(1, TransportKind::Udp4, 10_000)
            },
            1,
        )
        .unwrap();
        m.ready(
            ReadyPath {
                rtt_us: Some(1_000),
                loss_ppm: Some(0),
                ..view(2, TransportKind::Udp6, 10_000)
            },
            1,
        )
        .unwrap();
        assert_eq!(m.select(PEER, key, EPOCH, 1).unwrap().path, chosen);
        assert_eq!(m.select(PEER, flow6(2), EPOCH, 1).unwrap().path, other);
    }

    #[test]
    fn flow_balance_fails_over_and_never_uses_a_cooling_path() {
        let mut m = balanced();
        ready_pair(&mut m, 1_000);
        m.set_weight(path_id(1), 8).unwrap();
        let key = flow6(1);
        assert_eq!(m.select(PEER, key, EPOCH, 0).unwrap().path, path_id(1));
        assert!(m.invalidate(path_id(1), 10));
        assert!(!m.weights.contains_key(&path_id(1)));
        assert_eq!(m.select(PEER, key, EPOCH, 10).unwrap().path, path_id(2));
        m.ready(view(1, TransportKind::Udp4, 1_000), 10).unwrap();
        assert_eq!(
            m.select(PEER, flow6(2), EPOCH, 10 + COOLDOWN_MS - 1).unwrap().path,
            path_id(2)
        );
        assert_eq!(
            m.select(PEER, flow6(3), EPOCH, 10 + COOLDOWN_MS).unwrap().path,
            path_id(1)
        );
    }

    #[test]
    fn unknown_quality_is_not_fabricated_as_zero() {
        let unknown = ReadyPath {
            rtt_us: None,
            loss_ppm: None,
            ..view(1, TransportKind::Udp4, 1_000)
        };
        assert_eq!(cost(&unknown), 100_000);
        assert_eq!(unknown.loss_ppm, None);
        let mut m = manager();
        m.ready(unknown, 0).unwrap();
        m.ready(view(2, TransportKind::Udp6, 50_000), 0).unwrap();
        assert_eq!(m.select(PEER, flow6(1), EPOCH, 0).unwrap().path, path_id(2));
        assert_eq!(
            cost(&ReadyPath {
                loss_ppm: None,
                ..view(3, TransportKind::Udp4, 10_000)
            }),
            10_000
        );
    }

    #[test]
    fn mode_and_weight_validation_refuse_bad_state_and_live_switches() {
        let mut m = manager();
        ready_pair(&mut m, 1_000);
        assert!(matches!(
            m.set_weight(path_id(9), 1),
            Err(Error::Path(bee_core::PathError::NoValidatedPath))
        ));
        assert!(matches!(
            m.set_weight(path_id(1), 0),
            Err(Error::Invalid("BAD_PATH_WEIGHT"))
        ));
        assert!(matches!(
            m.set_weight(path_id(1), 65),
            Err(Error::Invalid("BAD_PATH_WEIGHT"))
        ));
        m.set_weight(path_id(1), 64).unwrap();
        assert_eq!(m.mode(), ScheduleMode::Failover);
        assert_eq!(m.mode().as_str(), "failover");
        m.set_mode(ScheduleMode::Failover).unwrap();
        m.set_mode(ScheduleMode::FlowBalance).unwrap();
        assert_eq!(m.mode().as_str(), "flow_balance");
        let key = flow6(7);
        let chosen = m.select(PEER, key, EPOCH, 0).unwrap().path;
        // A live flow table no longer blocks a policy change; ordinary sticky flows stay.
        m.set_mode(ScheduleMode::Failover).unwrap();
        assert_eq!(m.mode(), ScheduleMode::Failover);
        assert_eq!(m.flow_bindings(), vec![(key, chosen)]);
        m.set_mode(ScheduleMode::FlowBalance).unwrap();
        assert_eq!(m.flow_bindings(), vec![(key, chosen)]);
        m.set_weight(path_id(1), 1).unwrap();
        m.set_weight(path_id(2), 64).unwrap();
        assert_eq!(m.select(PEER, key, EPOCH, 1).unwrap().path, chosen);
    }

    #[test]
    fn aggregate_configuration_keeps_ordinary_flows_but_drops_its_old_binding() {
        let mut m = manager();
        ready_pair(&mut m, 1_000);
        // An ordinary flow in another Session; it must survive every aggregate change.
        let other_peer = [9; 32];
        m.ready(
            ReadyPath {
                peer: other_peer,
                next_hop: other_peer,
                ..view(3, TransportKind::Udp4, 1_000)
            },
            0,
        )
        .unwrap();
        let ordinary = flow6(11);
        m.select(other_peer, ordinary, EPOCH, 0).unwrap();
        let first = aggregate_config([1_000_000, 1_000_000], [0, 0]);
        m.configure_aggregate(first).unwrap();
        m.set_mode(ScheduleMode::Aggregate).unwrap();
        m.select_packet(PEER, agg_flow(), EPOCH, 1_000, 0).unwrap();
        assert!(m.bound_path(agg_flow()).is_some());
        assert_eq!(m.aggregate_queue(0).len(), 1);
        assert_eq!(m.aggregate_session, Some((PEER, EPOCH)));
        // A second controlled flow cannot reuse the latched Session.
        assert!(matches!(
            m.select_packet(PEER, flow6(20_002), EPOCH, 1_000, 0),
            Err(Error::Path(bee_core::PathError::AggregateSessionExclusive))
        ));
        // A new accepted model clears the old binding, virtual timing and Session latch,
        // while the ordinary sticky flow is untouched.
        let second = AggregateConfig {
            flow: flow6(20_001),
            ..first
        };
        m.configure_aggregate(second).unwrap();
        assert_eq!(m.bound_path(agg_flow()), None);
        assert!(m.aggregate_queue(0).is_empty());
        assert_eq!(m.aggregate_session, None);
        assert_eq!(m.bound_path(ordinary), Some(path_id(3)));
        assert_eq!(m.flow_count(), 1);
        assert_eq!(m.aggregate_config(), Some(second));
        assert!(m.is_aggregate_flow(flow6(20_001)));
        assert!(!m.is_aggregate_flow(agg_flow()));
        // The replacement flow latches the same Session only after a fresh selection.
        assert!(m.select_packet(PEER, flow6(20_001), EPOCH, 1_000, 0).is_ok());
        assert_eq!(m.aggregate_session, Some((PEER, EPOCH)));
        assert_eq!(m.flow_count(), 2);
    }

    fn agg_flow() -> FlowKey {
        flow6(20000)
    }

    fn aggregate_manager(config: AggregateConfig) -> Manager {
        let mut m = manager();
        m.configure_aggregate(config).unwrap();
        m.set_mode(ScheduleMode::Aggregate).unwrap();
        m
    }

    fn aggregate_config(capacity_bps: [u64; 2], latency_us: [u32; 2]) -> AggregateConfig {
        AggregateConfig {
            flow: agg_flow(),
            capacity_bps,
            latency_us,
        }
    }

    fn ready_unknown_rtt(m: &mut Manager) {
        m.ready(
            ReadyPath {
                rtt_us: None,
                loss_ppm: None,
                ..view(1, TransportKind::Udp4, 0)
            },
            0,
        )
        .unwrap();
        m.ready(
            ReadyPath {
                rtt_us: None,
                loss_ppm: None,
                ..view(2, TransportKind::Udp6, 0)
            },
            0,
        )
        .unwrap();
    }

    #[test]
    fn aggregate_configuration_is_gated_and_does_not_enable_mode() {
        let mut m = manager();
        assert!(matches!(
            m.set_mode(ScheduleMode::Aggregate),
            Err(Error::Path(bee_core::PathError::AggregateNotConfigured))
        ));
        assert_eq!(m.mode(), ScheduleMode::Failover);
        assert_eq!(m.aggregate_config(), None);
        let good = aggregate_config([1_000_000, 1_000_000], [10_000, 10_000]);
        m.configure_aggregate(good).unwrap();
        assert_eq!(m.aggregate_config(), Some(good));
        // Configuration alone grants no eligibility and enables no mode.
        assert_eq!(m.mode(), ScheduleMode::Failover);
        assert!(!m.is_aggregate_flow(agg_flow()));
        m.set_mode(ScheduleMode::Aggregate).unwrap();
        assert_eq!(m.mode().as_str(), "aggregate");
        assert!(m.is_aggregate_flow(agg_flow()));
        assert!(!m.is_aggregate_flow(flow(20000)));
    }

    #[test]
    fn aggregate_configuration_rejects_bad_bounds_and_replay_budget() {
        let mut m = manager();
        let base = aggregate_config([1_000_000, 1_000_000], [10_000, 10_000]);
        m.configure_aggregate(base).unwrap();
        // Capacity has no local ceiling any more; above the old 4 Mbit/s bound only the
        // conservative Session replay estimate can still reject a model.
        let fast = aggregate_config([6_000_000, 6_000_000], [0, 0]);
        m.configure_aggregate(fast).unwrap();
        assert_eq!(m.aggregate_config(), Some(fast));
        m.configure_aggregate(base).unwrap();
        let bad = [
            AggregateConfig {
                flow: FlowKey {
                    protocol: 17,
                    ..agg_flow()
                },
                ..base
            },
            AggregateConfig {
                flow: FlowKey {
                    source_port: 0,
                    ..agg_flow()
                },
                ..base
            },
            AggregateConfig {
                flow: FlowKey {
                    destination_port: 0,
                    ..agg_flow()
                },
                ..base
            },
            aggregate_config([1_000_000, 1_000_000], [1_000_001, 0]),
            // Zero capacity would divide by zero in the service estimate.
            aggregate_config([0, 1_000_000], [0, 0]),
            aggregate_config([1_000_000, 0], [0, 0]),
            // At 8 Mbit/s the conservative replay estimate exceeds the frozen budget.
            aggregate_config([4_000_000, 4_000_000], [0, 1_000_000]),
        ];
        for config in bad {
            assert!(matches!(
                m.configure_aggregate(config),
                Err(Error::Invalid("BAD_AGGREGATE_CONFIG"))
            ));
        }
        // A rejected configuration never replaces the previously accepted one.
        assert_eq!(m.aggregate_config(), Some(base));
    }

    #[test]
    fn aggregate_same_flow_uses_both_udp_families_by_eta() {
        let mut m = aggregate_manager(aggregate_config([1_000_000, 1_000_000], [0, 0]));
        ready_pair(&mut m, 10_000);
        let first = m.select_packet(PEER, agg_flow(), EPOCH, 1_000, 0).unwrap();
        let second = m.select_packet(PEER, agg_flow(), EPOCH, 1_000, 0).unwrap();
        assert_eq!(first.reason, REASON_AGGREGATE);
        assert_eq!(second.reason, REASON_AGGREGATE);
        assert_eq!(first.kind, TransportKind::Udp4);
        assert_eq!(second.kind, TransportKind::Udp6);
        assert_eq!(m.flow_count(), 1);
        assert_eq!(m.aggregate_queue(0).len(), 2);
    }

    #[test]
    fn aggregate_capacity_ratio_shapes_long_run_bytes() {
        let mut m = aggregate_manager(aggregate_config([4_000_000, 1_000_000], [0, 0]));
        ready_pair(&mut m, 0);
        let (mut v4, mut v6) = (0u64, 0u64);
        // Offer more than the combined capacity, drain each virtual queue refused by
        // pacing, then advance the clock: both families stay saturated.
        for now in 0..2_000u64 {
            loop {
                match m.select_packet(PEER, agg_flow(), EPOCH, 1_000, now) {
                    Ok(selected) => {
                        if selected.path == path_id(1) {
                            v4 += 1;
                        } else {
                            v6 += 1;
                        }
                    }
                    Err(Error::Io(ref io)) if io.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(other) => panic!("unexpected aggregate error: {other:?}"),
                }
            }
        }
        assert!(v4 > 0 && v6 > 0, "v4={v4} v6={v6}");
        assert!(v4 >= v6 * 3, "expected roughly 4:1, got {v4}:{v6}");
        assert!(v4 <= v6 * 5, "expected roughly 4:1, got {v4}:{v6}");
    }

    #[test]
    fn aggregate_latency_model_changes_eta_choice() {
        // The faster path is penalised by its configured one-way latency...
        let mut slow_v4 = aggregate_manager(aggregate_config([4_000_000, 1_000_000], [30_000, 0]));
        ready_unknown_rtt(&mut slow_v4);
        assert_eq!(
            slow_v4.select_packet(PEER, agg_flow(), EPOCH, 1_000, 0).unwrap().path,
            path_id(2)
        );
        // ...while the same capacity pair without that penalty prefers IPv4.
        let mut fast_v4 = aggregate_manager(aggregate_config([4_000_000, 1_000_000], [0, 30_000]));
        ready_unknown_rtt(&mut fast_v4);
        assert_eq!(
            fast_v4.select_packet(PEER, agg_flow(), EPOCH, 1_000, 0).unwrap().path,
            path_id(1)
        );
    }

    #[test]
    fn aggregate_lead_budget_returns_wouldblock_without_advance() {
        let mut m = aggregate_manager(aggregate_config([64_000, 64_000], [0, 0]));
        m.ready(view(1, TransportKind::Udp4, 0), 0).unwrap();
        m.select_packet(PEER, agg_flow(), EPOCH, 1_000, 0).unwrap();
        let queue = m.aggregate_queue(0);
        assert_eq!(queue.len(), 1);
        let flows = m.flow_count();
        let error = m.select_packet(PEER, agg_flow(), EPOCH, 1_000, 0).unwrap_err();
        assert!(matches!(
            error,
            Error::Io(ref io) if io.kind() == std::io::ErrorKind::WouldBlock
                && io.get_ref().is_some_and(|source| source.is::<AggregatePacing>())
        ));
        assert_eq!(error.to_string(), "I/O: AGGREGATE_PACING");
        // The rejected packet neither advanced virtual finish nor made a new binding.
        assert_eq!(m.aggregate_queue(0), queue);
        assert_eq!(m.flow_count(), flows);
    }

    #[test]
    fn aggregate_state_is_cleared_on_failure_withdraw_and_native_close() {
        let config = aggregate_config([64_000, 64_000], [0, 0]);
        let mut m = aggregate_manager(config);
        m.ready(view(1, TransportKind::Udp4, 0), 0).unwrap();
        m.select_packet(PEER, agg_flow(), EPOCH, 1_000, 0).unwrap();
        assert_eq!(m.aggregate_queue(0).len(), 1);
        assert!(m.invalidate(path_id(1), 0));
        assert!(m.aggregate_queue(0).is_empty());
        // A cooling path may re-enter READY but is never an aggregate candidate.
        m.ready(view(1, TransportKind::Udp4, 0), 0).unwrap();
        assert!(matches!(
            m.select_packet(PEER, agg_flow(), EPOCH, 1_000, 0),
            Err(Error::Path(bee_core::PathError::NoValidatedPath))
        ));
        assert!(m.withdraw(path_id(1)));
        assert!(m.aggregate_queue(0).is_empty());

        let permit = native_permit();
        let peer = bee_core::identity::node_id(&[43; 32]);
        let mut native = Manager::new_native(NET, permit.clone()).unwrap();
        native.configure_aggregate(config).unwrap();
        native.set_mode(ScheduleMode::Aggregate).unwrap();
        native
            .ready(
                ReadyPath {
                    peer,
                    next_hop: peer,
                    ..view(0, TransportKind::Udp4, 0)
                },
                0,
            )
            .unwrap();
        native.select_packet(peer, agg_flow(), EPOCH, 1_000, 0).unwrap();
        assert_eq!(native.aggregate_queue(0).len(), 1);
        permit.close();
        assert!(native.select_packet(peer, agg_flow(), EPOCH, 1_000, 0).is_err());
        assert!(native.aggregate_queue(0).is_empty());
    }

    #[test]
    fn aggregate_keeps_session_and_pacing_when_last_selected_path_retires() {
        #[derive(Debug)]
        enum Retirement {
            Invalidate,
            Withdraw,
            Expire,
        }

        for retirement in [Retirement::Invalidate, Retirement::Withdraw, Retirement::Expire] {
            let mut m = aggregate_manager(aggregate_config([64_000, 64_000], [0, 0]));
            let v4 = path_id(1);
            let v6 = path_id(2);
            let tcp = path_id(3);
            let other_epoch = [4; 16];
            let mut first = view(1, TransportKind::Udp4, 0);
            if matches!(retirement, Retirement::Expire) {
                first.expires_at = 1;
            }
            m.ready(first, 0).unwrap();
            m.ready(view(2, TransportKind::Udp6, 0), 0).unwrap();
            m.ready(view(3, TransportKind::Tcp4, 0), 0).unwrap();
            m.ready(
                ReadyPath {
                    epoch: other_epoch,
                    ..view(4, TransportKind::Udp4, 0)
                },
                0,
            )
            .unwrap();

            for (bytes, expected) in [(40, v4), (1_000, v6), (1_000, v4)] {
                let selected = m.select_packet(PEER, agg_flow(), EPOCH, bytes, 0).unwrap();
                assert_eq!(selected.path, expected);
            }
            assert_eq!(m.bound_path(agg_flow()), Some(v4));
            let v6_timing = m.aggregate_queue(1).into_iter().find(|(id, _)| *id == v6).unwrap();
            match retirement {
                Retirement::Invalidate => assert!(m.invalidate(v4, 1)),
                Retirement::Withdraw => assert!(m.withdraw(v4)),
                Retirement::Expire => m.tick(1),
            }
            assert_eq!(m.aggregate_session, Some((PEER, EPOCH)), "{retirement:?}");
            assert_eq!(m.bound_path(agg_flow()), Some(v6));
            assert!(matches!(
                m.select(PEER, flow(3000), EPOCH, 1),
                Err(Error::Path(bee_core::PathError::AggregateSessionExclusive))
            ));
            assert!(matches!(
                m.select_packet(PEER, agg_flow(), other_epoch, 40, 1),
                Err(Error::Path(bee_core::PathError::AggregateSessionExclusive))
            ));
            assert!(matches!(
                m.select_packet(PEER, agg_flow(), EPOCH, 40, 1),
                Err(Error::Io(ref io)) if io.kind() == std::io::ErrorKind::WouldBlock
            ));
            assert_eq!(m.aggregate_queue(1), vec![v6_timing]);

            // Neither a non-UDP view nor a UDP view from another epoch can keep the lease.
            assert!(m.withdraw(v6));
            assert_eq!(m.aggregate_session, None);
            assert_eq!(m.bound_path(agg_flow()), None);
            assert!(m.aggregate_queue(1).is_empty());
            assert_eq!(m.select(PEER, flow(3000), EPOCH, 1).unwrap().path, tcp);
            assert!(m.select_packet(PEER, agg_flow(), other_epoch, 40, 1).is_ok());
        }
    }

    #[test]
    fn aggregate_large_clock_does_not_saturate_and_release_pacing() {
        let mut m = aggregate_manager(aggregate_config([1_000_000, 1_000_000], [0, 0]));
        let now = u64::MAX / 2;
        for (id, kind) in [(1, TransportKind::Udp4), (2, TransportKind::Udp6)] {
            m.ready(
                ReadyPath {
                    expires_at: u64::MAX,
                    ..view(id, kind, 0)
                },
                now,
            )
            .unwrap();
        }
        let mut accepted = 0;
        for _ in 0..100 {
            match m.select_packet(PEER, agg_flow(), EPOCH, 1_000, now) {
                Ok(_) => accepted += 1,
                Err(Error::Io(ref error)) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("unexpected error: {error:?}"),
            }
        }
        assert!((2..=8).contains(&accepted), "accepted={accepted}");
        assert!(m.aggregate_queue(now).iter().all(|(_, us)| *us <= 30_000));
    }

    #[test]
    fn aggregate_latches_the_whole_session_against_other_data_flows() {
        let mut m = aggregate_manager(aggregate_config([1_000_000, 1_000_000], [0, 0]));
        ready_pair(&mut m, 0);
        m.select_packet(PEER, agg_flow(), EPOCH, 1_000, 0).unwrap();
        let timing = m.aggregate_queue(0);
        // A live aggregate flow owns the Session: no ordinary packet may join it, and
        // the rejection happens before any binding or virtual timing changes.
        assert!(matches!(
            m.select_packet(PEER, flow(3000), EPOCH, 40, 0),
            Err(Error::Path(bee_core::PathError::AggregateSessionExclusive))
        ));
        assert!(matches!(
            m.select(PEER, flow(3000), EPOCH, 0),
            Err(Error::Path(bee_core::PathError::AggregateSessionExclusive))
        ));
        assert_eq!(m.aggregate_queue(0), timing);
        assert_eq!(m.flow_count(), 1);
        // Even a sibling that hasn't carried a packet yet can keep the Session alive.
        assert!(m.invalidate(path_id(1), 0));
        assert!(matches!(
            m.select(PEER, flow(3000), EPOCH, 0),
            Err(Error::Path(bee_core::PathError::AggregateSessionExclusive))
        ));
        // Losing every path drops the owner binding, so the latch and timing retire with it.
        assert!(m.invalidate(path_id(2), 0));
        assert_eq!(m.flow_count(), 0);
        assert_eq!(m.aggregate_session, None);
        assert!(m.aggregate_queue(0).is_empty());
        m.ready(
            ReadyPath {
                validated_at: 0,
                ..view(1, TransportKind::Udp4, 1_000)
            },
            200,
        )
        .unwrap();
        // The Session is free again once the aggregate binding is gone.
        assert_eq!(m.select(PEER, flow(3001), EPOCH, 200).unwrap().path, path_id(1));
    }

    #[test]
    fn aggregate_is_refused_while_ordinary_flows_hold_the_session() {
        let mut m = aggregate_manager(aggregate_config([1_000_000, 1_000_000], [0, 0]));
        ready_pair(&mut m, 0);
        assert_eq!(m.select(PEER, flow(4000), EPOCH, 0).unwrap().path, path_id(1));
        // Symmetric exclusivity: an existing live non-aggregate binding for this Session
        // blocks aggregation before any pacing state is written.
        assert!(matches!(
            m.select_packet(PEER, agg_flow(), EPOCH, 1_000, 0),
            Err(Error::Path(bee_core::PathError::AggregateSessionExclusive))
        ));
        assert!(m.aggregate_queue(0).is_empty());
        assert_eq!(m.aggregate_session, None);
        // A different Session is still free to aggregate: exclusivity is per peer epoch.
        let other_peer = [9; 32];
        m.ready(
            ReadyPath {
                peer: other_peer,
                next_hop: other_peer,
                ..view(3, TransportKind::Udp4, 1_000)
            },
            0,
        )
        .unwrap();
        assert_eq!(
            m.select_packet(other_peer, agg_flow(), EPOCH, 1_000, 0).unwrap().peer,
            other_peer
        );
        assert_eq!(m.aggregate_session, Some((other_peer, EPOCH)));
        // The original Session still cannot aggregate while its ordinary flow is live.
        assert!(matches!(
            m.select_packet(PEER, agg_flow(), EPOCH, 1_000, 0),
            Err(Error::Path(bee_core::PathError::AggregateSessionExclusive))
        ));
        // Once the ordinary flow leaves its lease, that Session may aggregate again.
        m.tick(FLOW_LEASE_MS + 1);
        assert_eq!(m.flow_count(), 0);
        assert!(m.select_packet(PEER, agg_flow(), EPOCH, 1_000, 0).is_ok());
        assert_eq!(m.aggregate_session, Some((PEER, EPOCH)));
    }

    #[test]
    fn non_aggregate_flows_keep_failover_and_select_requires_size() {
        let mut m = aggregate_manager(aggregate_config([1_000_000, 1_000_000], [0, 0]));
        ready_pair(&mut m, 10_000);
        // The size-free selector must not guess a packet length for a controlled flow.
        assert!(matches!(
            m.select(PEER, agg_flow(), EPOCH, 0),
            Err(Error::Path(bee_core::PathError::AggregatePacketSizeRequired))
        ));
        // An uncontrolled flow keeps the original failover semantics and adds no timing.
        let other = flow(1234);
        let selected = m.select_packet(PEER, other, EPOCH, 1_000, 0).unwrap();
        assert!(selected.reason == REASON_QUALITY || selected.reason == REASON_STICKY);
        assert!(m.aggregate_queue(0).is_empty());
        // Ordinary packets are not size-capped here; the transport budget is the authority.
        assert!(m.select_packet(PEER, other, EPOCH, 100_000, 0).is_ok());
        // Only a zero-length packet is refused outright; every positive size is modelled
        // and either paced in or reported as backpressure, never silently dropped.
        for bytes in [1, 39, 40, 1_154, 1_156, 1_157, 65_535] {
            let mut sized = aggregate_manager(aggregate_config([1_000_000, 1_000_000], [0, 0]));
            ready_pair(&mut sized, 10_000);
            match sized.select_packet(PEER, agg_flow(), EPOCH, bytes, 0) {
                Ok(selected) => assert_eq!(selected.reason, REASON_AGGREGATE),
                Err(Error::Io(ref io)) => {
                    assert_eq!(io.kind(), std::io::ErrorKind::WouldBlock);
                }
                Err(other) => panic!("unexpected aggregate error for {bytes}B: {other:?}"),
            }
            assert_eq!(sized.aggregate_session, Some((PEER, EPOCH)));
        }
        let mut sized = aggregate_manager(aggregate_config([1_000_000, 1_000_000], [0, 0]));
        ready_pair(&mut sized, 10_000);
        for bytes in [0, 0] {
            assert!(matches!(
                sized.select_packet(PEER, agg_flow(), EPOCH, bytes, 0),
                Err(Error::Transport(bee_core::TransportError::AggregateMtuUnsupported))
            ));
        }
        assert!(sized.aggregate_queue(0).is_empty());
        assert_eq!(sized.aggregate_session, None);
    }

    #[test]
    fn leaving_aggregate_mode_retires_owner_and_latch_while_preserving_other_sessions() {
        for next_mode in [ScheduleMode::Failover, ScheduleMode::FlowBalance] {
            let mut m = aggregate_manager(aggregate_config([1_000_000, 1_000_000], [0, 0]));
            ready_pair(&mut m, 10_000);
            let other_peer = [9; 32];
            let other_epoch = [9; 16];
            let other_path = [99; 16];
            m.ready(
                ReadyPath {
                    path: other_path,
                    peer: other_peer,
                    epoch: other_epoch,
                    network: NET,
                    transport: 99,
                    kind: TransportKind::Udp4,
                    next_hop: other_peer,
                    validated_at: 0,
                    expires_at: 10_000,
                    rtt_us: Some(5_000),
                    loss_ppm: Some(0),
                },
                0,
            )
            .unwrap();
            let sticky_other = flow(8888);
            let selected_other = m.select(other_peer, sticky_other, other_epoch, 0).unwrap();
            assert_eq!(selected_other.path, other_path);

            assert!(m.select_packet(PEER, agg_flow(), EPOCH, 1_000, 0).is_ok());
            assert_eq!(m.aggregate_session, Some((PEER, EPOCH)));

            m.set_mode(next_mode).unwrap();
            assert_eq!(m.aggregate_session, None);
            assert!(m.aggregate_queue(0).is_empty());

            // Both the former aggregate flow and sibling flows on the session must select cleanly.
            assert!(m.select(PEER, agg_flow(), EPOCH, 1).is_ok());
            assert!(m.select(PEER, flow(1234), EPOCH, 1).is_ok());
            // Unrelated ordinary sticky bindings remain intact across the mode transition.
            let kept = m.select(other_peer, sticky_other, other_epoch, 1).unwrap();
            assert_eq!(kept.path, other_path);
            assert_eq!(kept.reason, REASON_STICKY);
        }
    }
}
