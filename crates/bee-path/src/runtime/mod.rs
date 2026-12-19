//! 纯状态的组播安装与查询。每个实例绑定一个本节点；不处理线格式或密钥。
//! 计划与授权输入必须来自调用方最新的已认证快照。

mod budget;
mod forward;
pub mod plan;
mod reservations;
mod scheduler;

pub use forward::{ForwardAction, ForwardChild, Ingress};
pub use plan::BranchKey;
pub use reservations::{ReservationError, Reservations};
pub use scheduler::{Scheduler, SchedulerError};

use crate::multicast::{
    AdjacencyKey, MulticastFlow, MulticastInput, MulticastPlan, PlanViolation,
    validate_multicast_plan,
};
use bee_core::{NetworkId, NodeId};
use budget::Charge;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

const MAX_SESSIONS: usize = 64;
const MAX_BRANCHES: usize = 4096;

/// 完整流身份；短流号不能替代源、组和协议。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SessionKey {
    pub network: NetworkId,
    pub domain: u32,
    pub publisher: NodeId,
    pub instance: [u8; 16],
    pub source: IpAddr,
    pub group: IpAddr,
    pub protocol: u8,
    pub flow_tag: u32,
}

impl SessionKey {
    pub fn of(flow: &MulticastFlow) -> Self {
        Self {
            network: flow.network,
            domain: flow.domain,
            publisher: flow.publisher,
            instance: flow.publisher_instance,
            source: flow.source,
            group: flow.group,
            protocol: flow.protocol,
            flow_tag: flow.flow_tag,
        }
    }
}

struct Session {
    highest: u64,
    highest_revision: u64,
    revoked_revision: Option<u64>,
    generations: BTreeMap<AdjacencyKey, u64>,
    active: Option<plan::Plan>,
    pending: Option<plan::Plan>,
    blocked: bool,
}

impl Session {
    fn promote(&mut self, now: u64) {
        if !self.blocked && self.pending.as_ref().is_some_and(|p| p.forwardable(now)) {
            self.active = self.pending.take();
        }
    }

    fn charge(&self, now: u64) -> Charge {
        let active = self
            .active
            .as_ref()
            .filter(|p| p.expires > now)
            .map_or(Charge::default(), |p| p.charge);
        let pending = self
            .pending
            .as_ref()
            .filter(|p| p.expires > now)
            .map_or(Charge::default(), |p| p.charge);
        active.max(pending)
    }
}

/// 明确撤销的角色。重新打开临时阻断不会恢复已撤销的资格。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorizationAction {
    Publish,
    Subscribe,
    Relay,
}

#[derive(Debug, thiserror::Error)]
pub enum InstallError {
    #[error("independent plan validation failed: {0}")]
    InvalidPlan(#[from] PlanViolation),
    #[error("snapshot time does not match install time")]
    SnapshotTime,
    #[error("version is zero or does not supersede previous versions")]
    StaleVersion,
    #[error("authorization snapshot predates an explicit revocation")]
    StaleAuthorization,
    #[error("lease is zero or overflows")]
    Lease,
    #[error("local node does not participate in any tree")]
    NotParticipant,
    #[error("runtime state limit reached")]
    Limit,
    #[error("insufficient local egress or relay capacity")]
    Capacity,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RuntimeError {
    #[error("unknown session or plan version")]
    UnknownPlan,
    #[error("unknown branch")]
    UnknownBranch,
    #[error("ready confirmation is expired, stale, or has the wrong adjacency generation")]
    StaleReady,
    #[error("plan is not forwardable")]
    NotForwardable,
    #[error("unknown tree or local node")]
    UnknownTree,
    #[error("unexpected ingress")]
    BadIngress,
    #[error("the required role was revoked")]
    Revoked,
}

/// 唯一可变入口；本地容量在所有会话间共享。
pub struct MulticastRuntime {
    local: NodeId,
    egress_bps: u64,
    relay_bps: u64,
    sessions: HashMap<SessionKey, Session>,
}

impl MulticastRuntime {
    pub fn new(local: NodeId, egress_bps: u64, relay_bps: u64) -> Self {
        Self {
            local,
            egress_bps,
            relay_bps,
            sessions: HashMap::new(),
        }
    }

    /// 容量调整不能让有效预留超额；若实际容量已下降，调用方须先阻断并释放相关计划。
    pub fn set_capacity(
        &mut self,
        egress_bps: u64,
        relay_bps: u64,
        now_ms: u64,
    ) -> Result<(), InstallError> {
        let (egress, relay) = self.reserved(now_ms);
        if egress_bps < egress || relay_bps < relay {
            return Err(InstallError::Capacity);
        }
        self.egress_bps = egress_bps;
        self.relay_bps = relay_bps;
        Ok(())
    }

    /// 在独立校验后从树、速率与线长计算本节点预留。新旧版本只能择一
    /// 转发，所以各资源取最大值；其他流仍按总和计费。
    pub fn install(
        &mut self,
        input: &MulticastInput,
        version: u64,
        candidate: &MulticastPlan,
        lease_ms: u64,
        now_ms: u64,
    ) -> Result<(), InstallError> {
        if input.now_ms != now_ms {
            return Err(InstallError::SnapshotTime);
        }
        if version == 0 {
            return Err(InstallError::StaleVersion);
        }
        let expires = now_ms
            .checked_add(lease_ms)
            .filter(|_| lease_ms > 0)
            .ok_or(InstallError::Lease)?;
        validate_multicast_plan(input, candidate)?;
        let key = SessionKey::of(&input.flow);
        if let Some(s) = self.sessions.get(&key) {
            if version <= s.highest {
                return Err(InstallError::StaleVersion);
            }
            if s.revoked_revision
                .is_some_and(|revision| input.input_revision <= revision)
            {
                return Err(InstallError::StaleAuthorization);
            }
        } else if self.sessions.len() >= MAX_SESSIONS {
            return Err(InstallError::Limit);
        }

        let mut branches = BTreeMap::new();
        let mut adjacencies = BTreeSet::new();
        let mut entries = Vec::with_capacity(candidate.trees.len());
        let mut deadline = expires.min(input.authorization.expires_at_ms);
        let previous = self.sessions.get(&key);
        let generation_of = |a: &AdjacencyKey| {
            previous
                .and_then(|s| s.generations.get(a))
                .copied()
                .unwrap_or(0)
        };
        for (index, tree) in candidate.trees.iter().enumerate() {
            let tree_index = u8::try_from(index).map_err(|_| InstallError::Limit)?;
            let mut parent = None;
            // 下游的 Ready 代表该子树已就绪，本机不等待其他节点之间的逐边确认。
            for (&from, children) in &tree.branches {
                for child in children {
                    if from != self.local && child.node != self.local {
                        continue;
                    }
                    deadline = deadline.min(input.nodes[&from].expires_at_ms);
                    let key = BranchKey {
                        tree: tree_index,
                        parent: from,
                        child: child.node,
                        transport: child.transport,
                    };
                    let adjacency = AdjacencyKey::new(from, child.node, child.transport);
                    adjacencies.insert(adjacency);
                    let generation = generation_of(&adjacency);
                    if generation == u64::MAX {
                        return Err(InstallError::Limit);
                    }
                    branches.insert(
                        key,
                        plan::Branch {
                            generation,
                            ready_until: None,
                        },
                    );
                    deadline = deadline.min(input.nodes[&child.node].expires_at_ms);
                    // 独立校验已确认这条边存在且唯一。
                    let edge = input
                        .edges
                        .iter()
                        .find(|e| {
                            e.transport == child.transport
                                && ((e.a == from && e.b == child.node)
                                    || (e.b == from && e.a == child.node))
                        })
                        .ok_or(InstallError::NotParticipant)?;
                    deadline = deadline.min(edge.expires_at_ms);
                    if child.node == self.local {
                        parent = Some(ForwardChild {
                            node: from,
                            transport: child.transport,
                            generation,
                        });
                    }
                }
            }
            if parent.is_none() && self.local != input.flow.publisher {
                entries.push(None);
                continue;
            }
            let children = tree
                .branches
                .get(&self.local)
                .into_iter()
                .flatten()
                .map(|c| {
                    let adjacency = AdjacencyKey::new(self.local, c.node, c.transport);
                    let generation = generation_of(&adjacency);
                    ForwardChild {
                        node: c.node,
                        transport: c.transport,
                        generation,
                    }
                })
                .collect();
            entries.push(Some(forward::Entry { parent, children }));
        }
        if branches.is_empty() {
            return Err(InstallError::NotParticipant);
        }
        let branch_count: usize = self
            .sessions
            .values()
            .map(|s| {
                s.active.as_ref().map_or(0, |p| p.branches.len())
                    + s.pending.as_ref().map_or(0, |p| p.branches.len())
            })
            .sum();
        let replaced = self
            .sessions
            .get(&key)
            .and_then(|s| s.pending.as_ref())
            .map_or(0, |p| p.branches.len());
        if branch_count - replaced + branches.len() > MAX_BRANCHES {
            return Err(InstallError::Limit);
        }
        let prior_adjacencies = self.sessions.get(&key).map(|s| &s.generations);
        let total_adjacencies = prior_adjacencies.map_or(0, BTreeMap::len)
            + adjacencies
                .iter()
                .filter(|a| prior_adjacencies.is_none_or(|old| !old.contains_key(a)))
                .count();
        if total_adjacencies > MAX_BRANCHES {
            return Err(InstallError::Limit);
        }
        let charge = budget::charge(input, candidate, self.local).ok_or(InstallError::Capacity)?;
        let prior = self
            .sessions
            .get(&key)
            .and_then(|s| s.active.as_ref())
            .filter(|p| p.expires > now_ms)
            .map_or(Charge::default(), |p| p.charge);
        let mut total = prior.max(charge);
        for (other_key, session) in &self.sessions {
            if *other_key != key {
                let c = session.charge(now_ms);
                total.egress = total
                    .egress
                    .checked_add(c.egress)
                    .ok_or(InstallError::Capacity)?;
                total.relay = total
                    .relay
                    .checked_add(c.relay)
                    .ok_or(InstallError::Capacity)?;
            }
        }
        if total.egress > self.egress_bps || total.relay > self.relay_bps {
            return Err(InstallError::Capacity);
        }
        let fresh = plan::Plan {
            version,
            expires: deadline,
            last_event: now_ms,
            branches,
            ready_deadline: None,
            entries,
            charge,
            deliver: input.receivers.contains(&self.local)
                && input.authorization.receivers.contains(&self.local),
            publish: input.authorization.publish,
            relay: input.authorization.relays.contains(&self.local),
        };
        let session = self.sessions.entry(key).or_insert(Session {
            highest: 0,
            highest_revision: 0,
            revoked_revision: None,
            generations: BTreeMap::new(),
            active: None,
            pending: None,
            blocked: false,
        });
        for adjacency in adjacencies {
            session.generations.entry(adjacency).or_insert(0);
        }
        session.highest = version;
        session.highest_revision = session.highest_revision.max(input.input_revision);
        session.pending = Some(fresh);
        Ok(())
    }

    /// 返回该邻接当前确认代次，换代后旧确认不能复活分支。
    pub fn branch_generation(
        &self,
        flow: &MulticastFlow,
        version: u64,
        branch: &BranchKey,
    ) -> Option<u64> {
        let s = self.sessions.get(&SessionKey::of(flow))?;
        let p = s
            .pending
            .as_ref()
            .filter(|p| p.version == version)
            .or_else(|| s.active.as_ref().filter(|p| p.version == version))?;
        Some(p.branches.get(branch)?.generation)
    }

    pub fn branch_ready(
        &mut self,
        flow: &MulticastFlow,
        version: u64,
        branch: &BranchKey,
        generation: u64,
        ready_until_ms: u64,
        now_ms: u64,
    ) -> Result<(), RuntimeError> {
        let session = self
            .sessions
            .get_mut(&SessionKey::of(flow))
            .ok_or(RuntimeError::UnknownPlan)?;
        let p = session
            .pending
            .as_mut()
            .filter(|p| p.version == version)
            .or_else(|| session.active.as_mut().filter(|p| p.version == version))
            .ok_or(RuntimeError::UnknownPlan)?;
        if now_ms < p.last_event {
            return Err(RuntimeError::StaleReady);
        }
        if p.expire_ready(now_ms) {
            p.ready_deadline = None;
            // 迟到的确认不能复活已过期的版本。
            p.expires = p.expires.min(now_ms);
            return Err(RuntimeError::StaleReady);
        }
        let b = p
            .branches
            .get_mut(branch)
            .ok_or(RuntimeError::UnknownBranch)?;
        if b.generation != generation || ready_until_ms <= now_ms {
            return Err(RuntimeError::StaleReady);
        }
        b.ready_until = Some(ready_until_ms.min(p.expires));
        p.last_event = now_ms;
        p.recompute();
        session.promote(now_ms);
        Ok(())
    }

    /// 临时复查门不改变角色资格；恢复前仍检查确认和计划截止时间。
    pub fn set_blocked(&mut self, flow: &MulticastFlow, blocked: bool, now_ms: u64) {
        if let Some(s) = self.sessions.get_mut(&SessionKey::of(flow)) {
            s.blocked = blocked;
            s.promote(now_ms);
        }
    }

    /// 显式撤权同时作用于当前和待确认计划，不能通过解除阻断回滚。
    pub fn revoke(&mut self, flow: &MulticastFlow, action: AuthorizationAction) {
        if let Some(s) = self.sessions.get_mut(&SessionKey::of(flow)) {
            s.revoked_revision = Some(s.revoked_revision.unwrap_or(0).max(s.highest_revision));
            for p in s.active.iter_mut().chain(s.pending.iter_mut()) {
                match action {
                    AuthorizationAction::Publish => {
                        p.publish = false;
                        p.charge = Charge::default();
                    }
                    AuthorizationAction::Subscribe => p.deliver = false,
                    AuthorizationAction::Relay => {
                        p.relay = false;
                        if self.local != flow.publisher {
                            p.charge = Charge::default();
                        }
                    }
                }
            }
        }
    }

    /// 换代只影响实际涉及该节点的分支；调用方须取得新 generation 后重新确认。
    pub fn invalidate_node(&mut self, flow: &MulticastFlow, node: NodeId, now_ms: u64) {
        if let Some(s) = self.sessions.get_mut(&SessionKey::of(flow)) {
            if s.active
                .iter()
                .chain(s.pending.iter())
                .any(|p| now_ms < p.last_event)
            {
                return;
            }
            for (adjacency, generation) in &mut s.generations {
                if adjacency.a == node || adjacency.b == node {
                    *generation = generation.saturating_add(1);
                }
            }
            for p in s.active.iter_mut().chain(s.pending.iter_mut()) {
                if p.expire_ready(now_ms) {
                    continue;
                }
                let mut hit = false;
                for (key, branch) in &mut p.branches {
                    if key.parent == node || key.child == node {
                        let adjacency = AdjacencyKey::new(key.parent, key.child, key.transport);
                        let generation = s.generations[&adjacency];
                        if generation == u64::MAX {
                            p.expires = p.expires.min(now_ms);
                            p.ready_deadline = None;
                            continue;
                        }
                        branch.generation = generation;
                        branch.ready_until = None;
                        if let Some(Some(entry)) = p.entries.get_mut(usize::from(key.tree)) {
                            if key.child == self.local
                                && let Some(parent) = &mut entry.parent
                            {
                                parent.generation = generation;
                            } else if key.parent == self.local
                                && let Some(child) = entry
                                    .children
                                    .iter_mut()
                                    .find(|c| c.node == key.child && c.transport == key.transport)
                            {
                                child.generation = generation;
                            }
                        }
                        hit = true;
                    }
                }
                if hit {
                    p.last_event = now_ms;
                    p.recompute();
                }
            }
        }
    }

    /// 常数次散列表/数组查询；不扫描分支。调用方必须使用单调时钟。
    pub fn lookup(
        &self,
        flow: &MulticastFlow,
        version: u64,
        tree: u8,
        ingress: Ingress,
        now_ms: u64,
    ) -> Result<ForwardAction<'_>, RuntimeError> {
        let s = self
            .sessions
            .get(&SessionKey::of(flow))
            .ok_or(RuntimeError::UnknownPlan)?;
        let p = s
            .active
            .as_ref()
            .filter(|p| p.version == version)
            .ok_or(RuntimeError::NotForwardable)?;
        if s.blocked || !p.forwardable(now_ms) {
            return Err(RuntimeError::NotForwardable);
        }
        let entry = p
            .entries
            .get(usize::from(tree))
            .and_then(Option::as_ref)
            .ok_or(RuntimeError::UnknownTree)?;
        match (entry.parent, ingress) {
            (None, Ingress::Local) if self.local == flow.publisher => {}
            (
                Some(parent),
                Ingress::Neighbor {
                    node,
                    transport,
                    generation,
                },
            ) if parent.node == node
                && parent.transport == transport
                && parent.generation == generation => {}
            _ => return Err(RuntimeError::BadIngress),
        }
        if !p.publish {
            return Err(RuntimeError::Revoked);
        }
        let children = if self.local == flow.publisher || p.relay {
            entry.children.as_slice()
        } else {
            &[]
        };
        if !p.deliver && children.is_empty() {
            return Err(RuntimeError::Revoked);
        }
        Ok(ForwardAction {
            deliver: p.deliver,
            children,
        })
    }

    pub fn reserved(&self, now_ms: u64) -> (u64, u64) {
        self.sessions
            .values()
            .fold((0u64, 0u64), |(egress, relay), s| {
                let c = s.charge(now_ms);
                (
                    egress.saturating_add(c.egress),
                    relay.saturating_add(c.relay),
                )
            })
    }

    /// 释放指定版本，但保留会话的版本高水位，防止旧计划重放。
    pub fn release(&mut self, flow: &MulticastFlow, version: u64) {
        if let Some(s) = self.sessions.get_mut(&SessionKey::of(flow)) {
            if s.active.as_ref().is_some_and(|p| p.version == version) {
                s.active = None;
            }
            if s.pending.as_ref().is_some_and(|p| p.version == version) {
                s.pending = None;
            }
        }
    }

    /// Discard all state for an authenticated retired publisher instance.
    /// The caller must first permanently reject further messages from that instance;
    /// otherwise discarding its version and authorization high-water marks is unsafe.
    pub fn retire_instance(&mut self, network: NetworkId, publisher: NodeId, instance: [u8; 16]) {
        self.sessions.retain(|key, _| {
            key.network != network || key.publisher != publisher || key.instance != instance
        });
    }

    pub fn tick(&mut self, now_ms: u64) {
        for s in self.sessions.values_mut() {
            for p in s.active.iter_mut().chain(s.pending.iter_mut()) {
                if now_ms >= p.last_event && p.expire_ready(now_ms) {
                    p.expires = p.expires.min(now_ms);
                    p.ready_deadline = None;
                }
            }
            if s.active.as_ref().is_some_and(|p| p.expires <= now_ms) {
                s.active = None;
            }
            if s.pending.as_ref().is_some_and(|p| p.expires <= now_ms) {
                s.pending = None;
            }
        }
    }
}
