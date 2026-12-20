//! 运行期出口队列：所有权、优先级、DRR 与出队前复核。
//!
//! 队列保存的已经是不可变线帧，不在出队时切换到新会话或重新加密。出队前再次核对
//! 路径/代次、标签租约、邻居会话、端点验证、PMTU 与剩余时限；不满足即丢弃计数。
use super::{Endpoint, Node};
use crate::egress::{EgressBudget, EgressClass, EgressConfig, EgressStats};
use crate::*;
use bee_core::RpcFailure;
use bee_core::SessionScope;
use bee_core::label::{Action, State as LabelState};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::Ordering;

const MAX_QUEUE_ITEMS: usize = 256;
const MAX_QUEUE_BYTES: usize = 512 * 1024;
const MAX_QUEUE_OWNERS: usize = 128;
const MAX_OWNER_ITEMS: usize = 64;
const MAX_MULTICAST_CHILD_ITEMS: usize = 8;
const DATA_QUEUE_AGE_MS: u64 = 5_000;
const CONTROL_QUEUE_AGE_MS: u64 = 1_000;
const DRAIN_BATCH: usize = 64;
const DRR_QUANTUM_BYTES: u64 = 4_608;
const WIRE_IPV4_OVERHEAD: usize = 28;
const WIRE_IPV6_OVERHEAD: usize = 48;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct OwnerKey {
    class: EgressClass,
    id: NodeId,
    multicast: bool,
}

impl OwnerKey {
    fn new(class: EgressClass, id: NodeId) -> Self {
        Self {
            class,
            id,
            multicast: false,
        }
    }

    fn index(self) -> usize {
        match self.class {
            EgressClass::Control => 0,
            EgressClass::Local => 1,
            EgressClass::Relay => 2,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum FrameContext {
    SourcePath {
        path: PathId,
        route: bee_path::Outbound,
        endpoint: Endpoint,
        management_version: Option<u64>,
        acl_epoch: u64,
    },
    Relay {
        path: PathId,
        generation: u32,
        label: u16,
        action: Action,
        ingress: NodeId,
        endpoint: Endpoint,
    },
    Control {
        next: NodeId,
        endpoint: Endpoint,
        expires_wall: Option<u64>,
    },
    #[cfg(target_os = "linux")]
    Multicast {
        next: NodeId,
        endpoint: Endpoint,
        guard: super::multicast::Guard,
    },
}

impl FrameContext {
    pub(super) fn endpoint(self) -> Endpoint {
        match self {
            Self::SourcePath { endpoint, .. }
            | Self::Relay { endpoint, .. }
            | Self::Control { endpoint, .. } => endpoint,
            #[cfg(target_os = "linux")]
            Self::Multicast { endpoint, .. } => endpoint,
        }
    }

    pub(super) fn next(self) -> NodeId {
        match self {
            Self::SourcePath { route, .. } => route.next,
            Self::Relay { action, .. } => match action {
                Action::Forward { next, .. } => next,
                Action::Deliver { .. } => [0; 32],
            },
            Self::Control { next, .. } => next,
            #[cfg(target_os = "linux")]
            Self::Multicast { next, .. } => next,
        }
    }

    pub(super) fn data(self) -> Option<(PathId, IngressMode)> {
        match self {
            Self::SourcePath { path, route, .. } => Some((path, route.mode)),
            Self::Relay { path, action, .. } => match action {
                Action::Forward { mode, .. } => Some((path, mode)),
                Action::Deliver { .. } => None,
            },
            Self::Control { .. } => None,
            #[cfg(target_os = "linux")]
            Self::Multicast { .. } => None,
        }
    }

    pub(super) fn class(self) -> EgressClass {
        match self {
            Self::SourcePath { .. } => EgressClass::Local,
            Self::Relay { .. } => EgressClass::Relay,
            Self::Control { .. } => EgressClass::Control,
            #[cfg(target_os = "linux")]
            Self::Multicast { guard, .. } => {
                if guard.relay {
                    EgressClass::Relay
                } else {
                    EgressClass::Local
                }
            }
        }
    }

    fn owner(self, local: NodeId) -> OwnerKey {
        match self {
            Self::SourcePath { .. } | Self::Control { .. } => OwnerKey::new(self.class(), local),
            Self::Relay { ingress, .. } => OwnerKey::new(EgressClass::Relay, ingress),
            #[cfg(target_os = "linux")]
            Self::Multicast { guard, .. } => OwnerKey {
                class: self.class(),
                id: guard.key.publisher,
                multicast: true,
            },
        }
    }

    fn expires_wall(self) -> Option<u64> {
        match self {
            Self::Control { expires_wall, .. } => expires_wall,
            _ => None,
        }
    }
}

struct QueuedFrame {
    seq: u64,
    bytes: Vec<u8>,
    memory: usize,
    wire_cost: usize,
    expires_at: u64,
    context: FrameContext,
}

struct OwnerQueue {
    frames: VecDeque<QueuedFrame>,
    deficit: u64,
}

#[derive(Clone, Copy)]
struct Candidate {
    owner: OwnerKey,
    wire_cost: usize,
    seq: u64,
}

pub(crate) struct Egress {
    pub(super) budget: EgressBudget,
    owners: BTreeMap<OwnerKey, OwnerQueue>,
    active: [VecDeque<OwnerKey>; 3],
    class_turn: bool,
    next_seq: u64,
}

impl Default for Egress {
    fn default() -> Self {
        Self {
            budget: EgressBudget::default(),
            owners: BTreeMap::new(),
            active: [VecDeque::new(), VecDeque::new(), VecDeque::new()],
            class_turn: false,
            next_seq: 1,
        }
    }
}

impl Egress {
    fn owner_pending(&self, owner: OwnerKey) -> bool {
        self.owners
            .get(&owner)
            .is_some_and(|queue| !queue.frames.is_empty())
    }

    fn data_pending(&self) -> bool {
        !self.active[1].is_empty() || !self.active[2].is_empty()
    }

    pub(crate) fn enabled(&self) -> bool {
        self.budget.enabled()
    }

    pub(crate) fn pending(&self) -> bool {
        !self.owners.is_empty()
    }

    fn enqueue(
        &mut self,
        owner: OwnerKey,
        context: FrameContext,
        bytes: Vec<u8>,
        endpoint: Endpoint,
        now: u64,
    ) -> Result<()> {
        if self.budget.queued_frames() >= MAX_QUEUE_ITEMS
            || self.budget.queued_bytes().saturating_add(bytes.capacity()) > MAX_QUEUE_BYTES
        {
            self.budget.note_queue_full();
            return Err(Error::Transport(bee_core::TransportError::EgressQueueFull));
        }
        if !self.owners.contains_key(&owner) && self.owners.len() >= MAX_QUEUE_OWNERS {
            self.budget.note_queue_full();
            return Err(Error::Transport(
                bee_core::TransportError::EgressQueueOwnerLimited,
            ));
        }
        if self.owners.get(&owner).is_some_and(|queue| {
            queue.frames.len() >= MAX_OWNER_ITEMS
                || (owner.multicast
                    && queue
                        .frames
                        .iter()
                        .filter(|frame| {
                            frame.context.next() == context.next()
                                && frame.context.endpoint() == endpoint
                        })
                        .count()
                        >= MAX_MULTICAST_CHILD_ITEMS)
        }) {
            self.budget.note_queue_full();
            return Err(Error::Transport(
                bee_core::TransportError::EgressOwnerQueueFull,
            ));
        }
        let cost = bytes.len().saturating_add(if endpoint.address.is_ipv6() {
            WIRE_IPV6_OVERHEAD
        } else {
            WIRE_IPV4_OVERHEAD
        });
        let memory = bytes.capacity();
        let expires_at = now.saturating_add(if context.class() == EgressClass::Control {
            CONTROL_QUEUE_AGE_MS
        } else {
            DATA_QUEUE_AGE_MS
        });
        #[cfg(target_os = "linux")]
        let expires_at = match context {
            FrameContext::Multicast { guard, .. } => expires_at.min(guard.expires),
            _ => expires_at,
        };
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        let frame = QueuedFrame {
            seq,
            bytes,
            memory,
            wire_cost: cost,
            expires_at,
            context,
        };
        let idx = owner.index();
        let queue = self.owners.entry(owner).or_insert_with(|| OwnerQueue {
            frames: VecDeque::new(),
            deficit: 0,
        });
        if queue.frames.is_empty() {
            self.active[idx].push_back(owner);
        }
        queue.frames.push_back(frame);
        self.budget.note_queued(memory, 1);
        Ok(())
    }

    fn expire(&mut self, now: u64) {
        let mut removed_memory = 0usize;
        let mut removed_count = 0usize;
        let mut empty = Vec::new();
        for (&owner, queue) in self.owners.iter_mut() {
            let before = queue.frames.len();
            queue.frames.retain(|frame| {
                if frame.expires_at <= now {
                    removed_memory = removed_memory.saturating_add(frame.memory);
                    removed_count += 1;
                    false
                } else {
                    true
                }
            });
            if before != queue.frames.len() && queue.frames.is_empty() {
                queue.deficit = 0;
                empty.push(owner);
            }
        }
        for owner in empty {
            self.owners.remove(&owner);
            self.active[owner.index()].retain(|key| *key != owner);
        }
        if removed_count > 0 {
            self.budget.note_dequeued(removed_memory, removed_count);
            self.budget.note_expired(removed_count as u64);
        }
    }

    fn snapshot(&self) -> Vec<(OwnerKey, u64, usize, FrameContext)> {
        let mut out = Vec::new();
        for (&owner, queue) in &self.owners {
            for frame in &queue.frames {
                out.push((owner, frame.seq, frame.bytes.len(), frame.context));
            }
        }
        out
    }

    fn frame(&self, owner: OwnerKey, seq: u64) -> Option<&QueuedFrame> {
        self.owners
            .get(&owner)?
            .frames
            .iter()
            .find(|frame| frame.seq == seq)
    }

    fn contains(&self, owner: OwnerKey, seq: u64) -> bool {
        self.owners
            .get(&owner)
            .is_some_and(|queue| queue.frames.iter().any(|frame| frame.seq == seq))
    }

    fn remove_seq(&mut self, owner: OwnerKey, seq: u64) -> bool {
        let mut removed_memory = None;
        let mut empty = false;
        if let Some(queue) = self.owners.get_mut(&owner)
            && let Some(index) = queue.frames.iter().position(|frame| frame.seq == seq)
        {
            let frame = queue.frames.remove(index).expect("index checked");
            removed_memory = Some(frame.memory);
            empty = queue.frames.is_empty();
            if empty {
                queue.deficit = 0;
            }
        }
        if let Some(memory) = removed_memory {
            self.budget.note_dequeued(memory, 1);
            if empty {
                self.owners.remove(&owner);
                self.active[owner.index()].retain(|key| *key != owner);
            }
            true
        } else {
            false
        }
    }

    fn clear_matching(&mut self, mut matches: impl FnMut(FrameContext) -> bool) -> usize {
        let mut removed_memory = 0usize;
        let mut removed_count = 0usize;
        let mut empty = Vec::new();
        for (&owner, queue) in self.owners.iter_mut() {
            let before = queue.frames.len();
            queue.frames.retain(|frame| {
                if matches(frame.context) {
                    removed_memory = removed_memory.saturating_add(frame.memory);
                    removed_count += 1;
                    false
                } else {
                    true
                }
            });
            if before != queue.frames.len() && queue.frames.is_empty() {
                queue.deficit = 0;
                empty.push(owner);
            }
        }
        for owner in empty {
            self.owners.remove(&owner);
            self.active[owner.index()].retain(|key| *key != owner);
        }
        if removed_count > 0 {
            self.budget.note_dequeued(removed_memory, removed_count);
        }
        removed_count
    }

    pub(crate) fn clear(&mut self) {
        let memory: usize = self
            .owners
            .values()
            .flat_map(|queue| queue.frames.iter())
            .map(|frame| frame.memory)
            .sum();
        let count: usize = self.owners.values().map(|queue| queue.frames.len()).sum();
        self.owners.clear();
        for active in &mut self.active {
            active.clear();
        }
        self.class_turn = false;
        if count > 0 {
            self.budget.note_dequeued(memory, count);
        }
    }

    fn try_class(
        &mut self,
        class: EgressClass,
        now: u64,
        blocked: &[(NodeId, Endpoint)],
    ) -> Option<Candidate> {
        let idx = match class {
            EgressClass::Control => 0,
            EgressClass::Local => 1,
            EgressClass::Relay => 2,
        };
        let mut attempts = self.active[idx].len();
        while attempts > 0 {
            let owner = *self.active[idx].front()?;
            let Some(queue) = self.owners.get_mut(&owner) else {
                self.active[idx].pop_front();
                attempts -= 1;
                continue;
            };
            let Some(front) = queue.frames.iter().find(|frame| {
                !owner.multicast
                    || !blocked.contains(&(frame.context.next(), frame.context.endpoint()))
            }) else {
                if queue.frames.is_empty() {
                    self.owners.remove(&owner);
                    self.active[idx].pop_front();
                } else {
                    self.active[idx].rotate_left(1);
                }
                attempts -= 1;
                continue;
            };
            let cost = front.wire_cost;
            let seq = front.seq;
            let cost_units = cost as u64;
            if !self.budget.check(class, cost, now) {
                self.active[idx].pop_front();
                self.active[idx].push_back(owner);
                attempts -= 1;
                continue;
            }
            if queue.deficit < cost_units {
                queue.deficit = queue.deficit.saturating_add(DRR_QUANTUM_BYTES);
            }
            if queue.deficit >= cost_units {
                queue.deficit -= cost_units;
                return Some(Candidate {
                    owner,
                    wire_cost: cost,
                    seq,
                });
            }
            self.active[idx].pop_front();
            self.active[idx].push_back(owner);
            attempts -= 1;
        }
        None
    }

    fn choose(&mut self, now: u64, blocked: &[(NodeId, Endpoint)]) -> Option<Candidate> {
        if let Some(candidate) = self.try_class(EgressClass::Control, now, blocked) {
            return Some(candidate);
        }
        let order = if self.class_turn {
            [EgressClass::Relay, EgressClass::Local]
        } else {
            [EgressClass::Local, EgressClass::Relay]
        };
        for class in order {
            if let Some(candidate) = self.try_class(class, now, blocked) {
                return Some(candidate);
            }
        }
        None
    }

    fn pop_front(&mut self, owner: OwnerKey, seq: u64) -> Option<QueuedFrame> {
        let idx = owner.index();
        let (frame, empty, rotate) = {
            let queue = self.owners.get_mut(&owner)?;
            let index = queue.frames.iter().position(|frame| frame.seq == seq)?;
            let frame = queue.frames.remove(index)?;
            let empty = queue.frames.is_empty();
            let rotate = queue
                .frames
                .front()
                .is_some_and(|next| queue.deficit < next.wire_cost as u64);
            if empty {
                queue.deficit = 0;
            }
            (frame, empty, rotate)
        };
        self.budget.note_dequeued(frame.memory, 1);
        if empty {
            self.owners.remove(&owner);
            self.active[idx].retain(|key| *key != owner);
        } else if rotate {
            self.active[idx].rotate_left(1);
        }
        if owner.class != EgressClass::Control {
            self.class_turn = !self.class_turn;
        }
        Some(frame)
    }

    fn requeue_front(&mut self, owner: OwnerKey, frame: QueuedFrame) {
        let idx = owner.index();
        let memory = frame.memory;
        if let Some(queue) = self.owners.get_mut(&owner) {
            queue.frames.push_front(frame);
        } else {
            self.owners.insert(
                owner,
                OwnerQueue {
                    frames: VecDeque::from([frame]),
                    deficit: 0,
                },
            );
            self.active[idx].push_front(owner);
        }
        self.budget.note_requeued(memory);
    }

    fn ready_now(&self, now: u64) -> bool {
        if !self.budget.enabled() {
            return false;
        }
        self.owners.iter().any(|(owner, queue)| {
            queue.frames.front().is_some_and(|frame| {
                frame.expires_at > now && self.budget.check(owner.class, frame.wire_cost, now)
            })
        })
    }

    fn next_wake(&self, now: u64) -> Option<u64> {
        if !self.budget.enabled() {
            return None;
        }
        let mut wake: Option<u64> = None;
        for (owner, queue) in &self.owners {
            let Some(frame) = queue.frames.front() else {
                continue;
            };
            if let Some(expiry) = queue.frames.iter().map(|frame| frame.expires_at).min() {
                wake = Some(wake.map_or(expiry, |old| old.min(expiry)));
            }
            if frame.expires_at <= now {
                wake = Some(wake.map_or(now, |old| old.min(now)));
                continue;
            }
            let class_wake = self.budget.wake_for(owner.class, frame.wire_cost, now);
            let due = class_wake
                .unwrap_or(now.saturating_add(DATA_QUEUE_AGE_MS))
                .min(frame.expires_at);
            wake = Some(wake.map_or(due, |old| old.min(due)));
        }
        wake
    }
}

impl Node {
    pub fn configure_egress(&mut self, config: Option<EgressConfig>) -> Result<()> {
        self.check_native()?;
        if config.is_some() && (self.transports.tcp_only || !self.transports.tcp.is_empty()) {
            return Err(Error::Transport(
                bee_core::TransportError::EgressUnsupportedBackend,
            ));
        }
        #[cfg(any(target_os = "linux", windows))]
        if config.is_some() && self.aggregate_config().is_some() {
            return Err(Error::Transport(
                bee_core::TransportError::EgressUnsupportedBackend,
            ));
        }
        self.egress.clear();
        self.egress.budget.configure(config);
        Ok(())
    }

    pub fn egress_enabled(&self) -> bool {
        self.egress.enabled()
    }

    pub fn egress_config(&self) -> Option<EgressConfig> {
        self.egress.budget.config()
    }

    pub fn egress_stats(&self, now: u64) -> EgressStats {
        self.egress.budget.stats_snapshot(now)
    }

    pub(crate) fn egress_ready_now(&self, now: u64) -> bool {
        self.egress.ready_now(now)
    }

    pub(crate) fn egress_delay(&self, now: u64) -> Option<std::time::Duration> {
        let due = self.egress.next_wake(now)?;
        Some(std::time::Duration::from_millis(
            due.saturating_sub(now).max(1),
        ))
    }

    pub(super) fn management_view_version(&self) -> Option<u64> {
        self.access_gate
            .management_view
            .as_ref()
            .map(|view| view.version.load(Ordering::Acquire))
    }

    fn validate_queued_frame(&self, context: FrameContext, frame: &[u8], now: u64) -> Result<()> {
        let frame_len = frame.len();
        let endpoint = context.endpoint();
        if endpoint.tcp {
            return Err(Error::Transport(bee_core::TransportError::EgressUdpOnly));
        }
        if self
            .validated_until(context.next(), endpoint)
            .is_none_or(|until| until <= now)
        {
            return Err(Error::Path(bee_core::PathError::NoValidatedPath));
        }
        match context {
            FrameContext::SourcePath {
                path,
                route,
                endpoint,
                management_version,
                acl_epoch,
            } => {
                if acl_epoch != self.packet_acl_epoch
                    || management_version != self.management_view_version()
                {
                    return Err(Error::Transport(
                        bee_core::TransportError::EgressPolicyChanged,
                    ));
                }
                let active = self.path_runtime.paths.route(path, now / 1000)?;
                if active.generation != route.generation
                    || active.next != route.next
                    || active.peer != route.peer
                    || active.epoch != route.epoch
                    || active.label != route.label
                    || active.mode != route.mode
                {
                    return Err(Error::Transport(
                        bee_core::TransportError::EgressPathChanged,
                    ));
                }
                if frame_len > usize::from(active.frame_budget) {
                    return Err(Error::Transport(bee_core::TransportError::PathMtuExceeded));
                }
                #[cfg(any(target_os = "linux", windows))]
                self.check_member_lease(route.peer, now, true)?;
                self.check_management_access(route.peer, true, Some(now))?;
                self.path_runtime.path_policy_family(
                    path,
                    Some(endpoint.address.is_ipv6()),
                    self.id(),
                )?;
                if let Some(hops) = self.path_runtime.paths.hops(path) {
                    self.check_management_hops(hops, now)?;
                    self.path_runtime.check_path_policy_hops(hops, self.id())?;
                }
                if !self.trust.member(&route.peer)?.data || !self.trust.member(&self.id())?.data {
                    return Err(Error::Rpc(RpcFailure::DataDenied));
                }
                if !self
                    .session_engine
                    .sessions
                    .contains_key(&(route.peer, route.epoch))
                {
                    return Err(Error::Path(bee_core::PathError::NoSession));
                }
                if let IngressMode::HopAuth { epoch } = route.mode
                    && !self
                        .session_engine
                        .hop_keys
                        .contains_key(&(route.next, epoch))
                {
                    return Err(Error::Label(bee_core::LabelError::HopAuthNotInstalled));
                }
                let budget = self.outbound_budget(route.next, endpoint, now)?;
                if frame_len > budget {
                    return Err(Error::Transport(bee_core::TransportError::PathMtuExceeded));
                }
                Ok(())
            }
            FrameContext::Relay {
                path,
                generation,
                label,
                action,
                ingress,
                endpoint,
            } => {
                if !self.path_runtime.policy.allow_relay
                    || !self
                        .path_runtime
                        .policy
                        .live_neighbors
                        .contains(&context.next())
                {
                    return Err(Error::Path(bee_core::PathError::NetworkDenied));
                }
                let binding = self.path_runtime.paths.labels.get(label)?;
                if binding.scope != SessionScope::Member(self.trust.network)
                    || binding.ingress != ingress
                    || binding.path != path
                    || binding.generation != generation
                    || binding.action != action
                    || binding.lease_until_ms() <= now
                    || !matches!(binding.state, LabelState::Active | LabelState::Draining)
                {
                    return Err(Error::Label(bee_core::LabelError::IngressForbidden));
                }
                let Action::Forward { next, mode, .. } = action else {
                    return Err(Error::Label(bee_core::LabelError::IngressForbidden));
                };
                if next != context.next() {
                    return Err(Error::Label(bee_core::LabelError::NextHopDown));
                }
                self.check_data_access(path, ingress, action, now)?;
                if !matches!(
                    self.path_runtime.paths.phase(path),
                    Some(bee_path::Phase::Active | bee_path::Phase::Draining)
                ) {
                    return Err(Error::Path(bee_core::PathError::PathNotActive));
                }
                self.path_runtime.path_policy_family(
                    path,
                    Some(endpoint.address.is_ipv6()),
                    self.id(),
                )?;
                if let Some(hops) = self.path_runtime.paths.hops(path) {
                    self.check_management_hops(hops, now)?;
                }
                if let IngressMode::HopAuth { epoch } = mode {
                    let key = self
                        .session_engine
                        .hop_keys
                        .get(&(next, epoch))
                        .ok_or(Error::Label(bee_core::LabelError::HopAuthNotInstalled))?;
                    if key.send.scope() != SessionScope::Member(self.trust.network) {
                        return Err(Error::Label(bee_core::LabelError::HopKeyMismatch));
                    }
                }
                let budget = self.outbound_budget(next, endpoint, now)?;
                if frame_len > budget {
                    return Err(Error::Transport(bee_core::TransportError::PathMtuExceeded));
                }
                Ok(())
            }
            #[cfg(target_os = "linux")]
            FrameContext::Multicast {
                next,
                endpoint,
                guard,
            } => {
                self.validate_multicast_send(guard, next, endpoint, frame, now)?;
                if frame_len > self.outbound_budget(next, endpoint, now)? {
                    return Err(Error::Transport(bee_core::TransportError::PathMtuExceeded));
                }
                Ok(())
            }
            FrameContext::Control { next, .. } => {
                #[cfg(target_os = "linux")]
                if frame.starts_with(b"CTRL")
                    && frame.get(5) == Some(&bee_wire::control::multicast::MESSAGE_TYPE)
                {
                    self.validate_multicast_control(next, frame, now)?;
                }
                self.trust.member(&self.id())?;
                self.trust.member(&next)?;
                #[cfg(any(target_os = "linux", windows))]
                self.check_member_lease(next, now, false)?;
                let neighbor = self
                    .transports
                    .neighbors
                    .get(&next)
                    .ok_or(Error::Path(bee_core::PathError::NoNeighbor))?;
                if !neighbor.endpoints.contains(&endpoint.address) {
                    return Err(Error::Path(bee_core::PathError::UnknownEndpoint));
                }
                if self.transports.udp_local(endpoint.socket)?.is_ipv6()
                    != endpoint.address.is_ipv6()
                {
                    return Err(Error::Path(bee_core::PathError::SocketFamilyMismatch));
                }
                Ok(())
            }
        }
    }

    pub(crate) fn purge_egress(&mut self, wall: u64, now: u64) {
        if !self.egress.enabled() {
            return;
        }
        self.egress.expire(now);
        let mut expired = 0u64;
        let mut invalidated = 0u64;
        let samples = self.egress.snapshot();
        for (owner, seq, _frame_len, context) in samples {
            if !self.egress.contains(owner, seq) {
                continue;
            }
            if context
                .expires_wall()
                .is_some_and(|expires| wall >= expires)
            {
                if self.egress.remove_seq(owner, seq) {
                    expired += 1;
                }
                continue;
            }
            let validation = self
                .egress
                .frame(owner, seq)
                .map(|frame| self.validate_queued_frame(context, &frame.bytes, now));
            if let Some(Err(error)) = validation
                && self.egress.remove_seq(owner, seq)
            {
                invalidated += 1;
                self.record_drop(error);
            }
        }
        if expired > 0 {
            self.egress.budget.note_expired(expired);
        }
        if invalidated > 0 {
            self.egress.budget.note_invalidated(invalidated);
        }
    }

    pub(super) fn purge_egress_matching(&mut self, mut matches: impl FnMut(FrameContext) -> bool) {
        if !self.egress.enabled() {
            return;
        }
        let removed = self.egress.clear_matching(&mut matches);
        if removed > 0 {
            self.egress.budget.note_invalidated(removed as u64);
            self.egress.budget.note_dropped_count(removed as u64);
        }
    }

    pub(crate) fn drain_egress(&mut self, wall: u64, now: u64) -> Result<()> {
        if !self.egress.enabled() || !self.egress.pending() {
            return Ok(());
        }
        self.clock_ms = now;
        self.purge_egress(wall, now);
        let mut blocked = Vec::new();
        for _ in 0..DRAIN_BATCH {
            let Some(candidate) = self.egress.choose(now, &blocked) else {
                break;
            };
            let Some(frame) = self.egress.pop_front(candidate.owner, candidate.seq) else {
                continue;
            };
            if frame.seq != candidate.seq || now >= frame.expires_at {
                self.egress.budget.note_expired(1);
                continue;
            }
            if frame
                .context
                .expires_wall()
                .is_some_and(|expires| wall >= expires)
            {
                self.egress.budget.note_expired(1);
                continue;
            }
            if let Err(error) = self.validate_queued_frame(frame.context, &frame.bytes, now) {
                self.egress.budget.note_invalidated(1);
                self.record_drop(error);
                continue;
            }
            let next = frame.context.next();
            let endpoint = frame.context.endpoint();
            let data = frame.context.data();
            let class = candidate.owner.class;
            let wire_cost = candidate.wire_cost;
            let result = self
                .transmit_frames_core(
                    next,
                    endpoint,
                    super::send::FrameSend {
                        frames: &[&frame.bytes],
                        data,
                        context: Some(frame.context),
                        bypass: true,
                    },
                    now,
                )
                .map(|outcome| outcome.sent);
            match result {
                Ok(sent) if sent > 0 => {
                    self.egress.budget.commit(class, wire_cost, now);
                    match frame.context {
                        FrameContext::SourcePath { .. } => {
                            self.stats.sent_data = self.stats.sent_data.saturating_add(sent as u64);
                        }
                        FrameContext::Relay { .. } => {
                            self.stats.forwarded = self.stats.forwarded.saturating_add(1);
                            self.telemetry.add(telemetry::Counter::ForwardedPackets, 1);
                        }
                        FrameContext::Control { .. } => {}
                        #[cfg(target_os = "linux")]
                        FrameContext::Multicast { guard, next, .. } => {
                            self.note_multicast_sent(guard, next, wire_cost, now);
                        }
                    }
                }
                Err(Error::Io(error))
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::Interrupted =>
                {
                    self.egress.budget.note_would_block();
                    let multicast = candidate.owner.multicast;
                    if multicast {
                        blocked.push((next, endpoint));
                    }
                    self.egress.requeue_front(candidate.owner, frame);
                    if !multicast {
                        break;
                    }
                }
                Err(error) => {
                    self.egress.budget.note_dropped();
                    if !matches!(error, Error::Rpc(RpcFailure::PacketAclDenied)) {
                        self.record_drop(error);
                    }
                }
                Ok(_) => {
                    self.egress.budget.note_dropped();
                }
            }
        }
        Ok(())
    }

    pub(super) fn submit_egress(
        &mut self,
        endpoint: Endpoint,
        bytes: &[u8],
        now: u64,
        context: FrameContext,
    ) -> Result<bool> {
        if endpoint.tcp {
            return Err(Error::Transport(bee_core::TransportError::EgressUdpOnly));
        }
        if context.endpoint() != endpoint {
            return Err(Error::Transport(
                bee_core::TransportError::EgressContextMismatch,
            ));
        }
        let class = context.class();
        if class == EgressClass::Relay && self.egress.budget.relay_limit() == Some(0) {
            return Err(Error::Transport(
                bee_core::TransportError::EgressRelayDisabled,
            ));
        }
        let owner = context.owner(self.id());
        let cost = bytes.len().saturating_add(if endpoint.address.is_ipv6() {
            WIRE_IPV6_OVERHEAD
        } else {
            WIRE_IPV4_OVERHEAD
        });
        let ordered = self.egress.owner_pending(owner)
            || (class != EgressClass::Control && self.egress.data_pending());
        if !ordered && self.egress.budget.check(class, cost, now) {
            return Ok(false);
        }
        self.egress
            .enqueue(owner, context, bytes.to_vec(), endpoint, now)?;
        Ok(true)
    }
}
