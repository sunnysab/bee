//! 计划代次与分支生命周期。
//!
//! 一个会话同一时刻只有一份当前计划。安装新代次必须严格大于旧代次；
//! 分支从 `Pending` 收到就绪确认后进入 `Ready`，全部就绪且订阅、授权
//! 两个门都打开时计划才进入 `Active`。任何门关闭都会把计划压回
//! `Blocked`，邻接失效或分支过期则直接进入 `Invalid`，需要重新规划或
//! 重新确认，不允许靠时钟回退或重复旧消息恢复。

use super::SessionKey;
use crate::multicast::{MulticastFlow, MulticastPlan};
use bee_core::NodeId;
use bee_core::transport::TransportKind;
use std::collections::BTreeMap;

/// 同时跟踪的会话上限。超出时拒绝安装，而不是挤掉已有会话。
pub const MAX_SESSIONS: usize = 64;
/// 所有会话合计的分支上限。
pub const MAX_BRANCHES: usize = 4096;

/// 分支身份：树序号、父节点、子节点与传输。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct BranchKey {
    pub tree: u8,
    pub parent: NodeId,
    pub child: NodeId,
    pub transport: TransportKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BranchPhase {
    /// 已安装，等待该分支的就绪确认。
    Pending,
    /// 已确认就绪，带本地单调截止时间。
    Ready,
    /// 邻接失效或确认过期；必须重新确认才能再次就绪。
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanPhase {
    /// 等待分支就绪。
    Installing,
    /// 全部分支就绪且订阅、授权均有效。
    Active,
    /// 分支就绪但订阅或授权门关闭；门恢复后可回到 Active。
    Blocked,
    /// 分支失效、计划过期或被取代；不能转发。
    Invalid,
}

#[derive(Clone, Debug)]
struct Branch {
    phase: BranchPhase,
    /// Ready 确认的本地单调截止时刻；Pending/Failed 时为 0。
    ready_until_ms: u64,
}

#[derive(Clone, Debug)]
struct Session {
    version: u64,
    phase: PlanPhase,
    branches: BTreeMap<BranchKey, Branch>,
    subscription_ok: bool,
    authorization_ok: bool,
    /// 计划本身的租约截止时刻。
    expires_at_ms: u64,
}

impl Session {
    fn all_ready(&self) -> bool {
        self.branches
            .values()
            .all(|branch| branch.phase == BranchPhase::Ready)
    }

    fn recompute(&mut self) {
        if self.phase == PlanPhase::Invalid {
            return;
        }
        self.phase = if !self.subscription_ok || !self.authorization_ok {
            PlanPhase::Blocked
        } else if self.all_ready() {
            PlanPhase::Active
        } else {
            PlanPhase::Installing
        };
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PlanError {
    #[error("multicast session limit reached")]
    SessionLimit,
    #[error("multicast branch limit reached")]
    BranchLimit,
    #[error("plan version {offered} does not supersede current {current}")]
    StaleVersion { current: u64, offered: u64 },
    #[error("unknown multicast session")]
    UnknownSession,
    #[error("unknown branch")]
    UnknownBranch,
    #[error("branch has failed and needs re-confirmation")]
    BranchFailed,
    #[error("plan flow does not match the session")]
    FlowMismatch,
    #[error("plan has no branches")]
    EmptyPlan,
    #[error("duplicate branch in plan")]
    DuplicateBranch,
    #[error("lease must be positive")]
    ZeroLease,
    #[error("plan version must be positive")]
    ZeroVersion,
}

impl PlanError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::SessionLimit => "MC_SESSION_LIMIT",
            Self::BranchLimit => "MC_BRANCH_LIMIT",
            Self::StaleVersion { .. } => "MC_STALE_PLAN_VERSION",
            Self::UnknownSession => "MC_UNKNOWN_SESSION",
            Self::UnknownBranch => "MC_UNKNOWN_BRANCH",
            Self::BranchFailed => "MC_BRANCH_FAILED",
            Self::FlowMismatch => "MC_PLAN_FLOW_MISMATCH",
            Self::EmptyPlan => "MC_EMPTY_PLAN",
            Self::DuplicateBranch => "MC_DUPLICATE_BRANCH",
            Self::ZeroLease => "MC_ZERO_LEASE",
            Self::ZeroVersion => "MC_ZERO_PLAN_VERSION",
        }
    }
}

pub struct PlanRuntime {
    sessions: BTreeMap<SessionKey, Session>,
    branch_count: usize,
}

impl PlanRuntime {
    pub fn new() -> Self {
        Self {
            sessions: BTreeMap::new(),
            branch_count: 0,
        }
    }

    /// 安装一份已通过规划器校验的计划。调用方负责先完成授权与订阅检查；
    /// 安装后两个门默认打开，随后的事件负责收紧。
    pub fn install(
        &mut self,
        flow: &MulticastFlow,
        version: u64,
        plan: &MulticastPlan,
        lease_ms: u64,
        now_ms: u64,
    ) -> Result<(), PlanError> {
        if version == 0 {
            return Err(PlanError::ZeroVersion);
        }
        if lease_ms == 0 {
            return Err(PlanError::ZeroLease);
        }
        if plan.flow != *flow {
            return Err(PlanError::FlowMismatch);
        }
        let key = SessionKey::of(flow);
        if let Some(existing) = self.sessions.get(&key) {
            if version <= existing.version {
                return Err(PlanError::StaleVersion {
                    current: existing.version,
                    offered: version,
                });
            }
        } else if self.sessions.len() >= MAX_SESSIONS {
            return Err(PlanError::SessionLimit);
        }
        let mut branches = BTreeMap::new();
        for (tree_index, tree) in plan.trees.iter().enumerate() {
            let tree_index = u8::try_from(tree_index).map_err(|_| PlanError::BranchLimit)?;
            for (&parent, children) in &tree.branches {
                for child in children {
                    let branch_key = BranchKey {
                        tree: tree_index,
                        parent,
                        child: child.node,
                        transport: child.transport,
                    };
                    if branches
                        .insert(
                            branch_key,
                            Branch {
                                phase: BranchPhase::Pending,
                                ready_until_ms: 0,
                            },
                        )
                        .is_some()
                    {
                        return Err(PlanError::DuplicateBranch);
                    }
                }
            }
        }
        if branches.is_empty() {
            return Err(PlanError::EmptyPlan);
        }
        let previous = self.sessions.remove(&key);
        if let Some(old) = &previous {
            self.branch_count -= old.branches.len();
        }
        if self.branch_count + branches.len() > MAX_BRANCHES {
            if let Some(old) = previous {
                self.branch_count += old.branches.len();
                self.sessions.insert(key, old);
            }
            return Err(PlanError::BranchLimit);
        }
        self.branch_count += branches.len();
        self.sessions.insert(
            key,
            Session {
                version,
                phase: PlanPhase::Installing,
                branches,
                subscription_ok: true,
                authorization_ok: true,
                expires_at_ms: now_ms.saturating_add(lease_ms),
            },
        );
        Ok(())
    }

    /// 回滚辅助：仅当当前代次恰为 `version` 时移除会话。
    pub fn drop_plan(&mut self, key: &SessionKey, version: u64) {
        if let Some(session) = self.sessions.get(key)
            && session.version == version
        {
            self.branch_count -= session.branches.len();
            self.sessions.remove(key);
        }
    }

    pub fn current_version(&self, key: &SessionKey) -> Option<u64> {
        self.sessions.get(key).map(|session| session.version)
    }

    pub fn phase(&self, key: &SessionKey) -> Option<PlanPhase> {
        self.sessions.get(key).map(|session| session.phase)
    }

    pub fn branch_phase(&self, key: &SessionKey, branch: &BranchKey) -> Option<BranchPhase> {
        self.sessions
            .get(key)
            .and_then(|session| session.branches.get(branch))
            .map(|branch| branch.phase)
    }

    /// 记录一条分支的就绪确认。重复确认只刷新截止时间，不改变代次；
    /// 已失效的分支拒绝确认，必须等重新安装或显式恢复流程。
    pub fn branch_ready(
        &mut self,
        key: &SessionKey,
        version: u64,
        branch: &BranchKey,
        ready_until_ms: u64,
        now_ms: u64,
    ) -> Result<(), PlanError> {
        let session = self
            .sessions
            .get_mut(key)
            .ok_or(PlanError::UnknownSession)?;
        if session.version != version {
            return Err(PlanError::StaleVersion {
                current: session.version,
                offered: version,
            });
        }
        if ready_until_ms <= now_ms {
            return Err(PlanError::ZeroLease);
        }
        let entry = session
            .branches
            .get_mut(branch)
            .ok_or(PlanError::UnknownBranch)?;
        if entry.phase == BranchPhase::Failed {
            return Err(PlanError::BranchFailed);
        }
        entry.phase = BranchPhase::Ready;
        entry.ready_until_ms = ready_until_ms;
        session.recompute();
        Ok(())
    }

    pub fn set_subscription(&mut self, key: &SessionKey, ok: bool, _now_ms: u64) {
        if let Some(session) = self.sessions.get_mut(key) {
            session.subscription_ok = ok;
            session.recompute();
        }
    }

    pub fn set_authorization(&mut self, key: &SessionKey, ok: bool, _now_ms: u64) {
        if let Some(session) = self.sessions.get_mut(key) {
            session.authorization_ok = ok;
            session.recompute();
        }
    }

    /// 邻接节点失效：凡是把它当父节点或子节点的分支都进入 Failed，
    /// 整个计划随之 Invalid。发布者是根节点，失效即全计划失效。
    pub fn invalidate_node(&mut self, key: &SessionKey, node: NodeId, _now_ms: u64) {
        let Some(session) = self.sessions.get_mut(key) else {
            return;
        };
        let mut hit = false;
        for (branch_key, branch) in &mut session.branches {
            if branch_key.parent == node || branch_key.child == node {
                branch.phase = BranchPhase::Failed;
                branch.ready_until_ms = 0;
                hit = true;
            }
        }
        if hit {
            session.phase = PlanPhase::Invalid;
        }
    }

    /// 数据面查询：只有 Active、代次一致且未过期的计划可以转发。
    pub fn forwardable(&self, key: &SessionKey, version: u64, now_ms: u64) -> bool {
        self.sessions.get(key).is_some_and(|session| {
            session.phase == PlanPhase::Active
                && session.version == version
                && session.expires_at_ms > now_ms
        })
    }

    /// 过期清理：分支确认过期使计划 Invalid；计划租约过期移除会话。
    pub fn tick(&mut self, now_ms: u64) {
        let mut expired_sessions = Vec::new();
        for (key, session) in &mut self.sessions {
            if session.expires_at_ms <= now_ms {
                expired_sessions.push(*key);
                continue;
            }
            if session.phase == PlanPhase::Invalid {
                continue;
            }
            let mut failed = false;
            for branch in session.branches.values_mut() {
                if branch.phase == BranchPhase::Ready && branch.ready_until_ms <= now_ms {
                    branch.phase = BranchPhase::Failed;
                    branch.ready_until_ms = 0;
                    failed = true;
                }
            }
            if failed {
                session.phase = PlanPhase::Invalid;
            }
        }
        for key in expired_sessions {
            if let Some(session) = self.sessions.remove(&key) {
                self.branch_count -= session.branches.len();
            }
        }
    }
}

impl Default for PlanRuntime {
    fn default() -> Self {
        Self::new()
    }
}
