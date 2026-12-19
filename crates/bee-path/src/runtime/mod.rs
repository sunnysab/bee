//! 组播运行态：计划与分支生命周期、中继预算、分支转发表。
//!
//! 本模块是纯状态，不触碰套接字、密钥或正式线编码。它消费已经由规划器
//! 校验过的 [`MulticastPlan`] 和已经由运行时验证过的订阅/授权事件，输出
//! 可供数据面查询的逻辑转发状态。所有容量、版本和时钟检查都 fail-closed：
//! 任一前置条件缺失时宁可拒绝转发，也不放行未确认的分支。
//!
//! 三个子模块各自独立可测：
//! - [`plan`]：计划代次与分支生命周期，订阅/授权/邻接事件衔接。
//! - [`budget`]：中继与出口的字节速率预留、释放与失效。
//! - [`forward`]：不涉及正式线编码的分支转发表。
//!
//! [`MulticastRuntime`] 把三者按事件串起来，是节点侧唯一的聚合入口。

use crate::multicast::MulticastFlow;
use bee_core::{NetworkId, NodeId};

pub mod budget;
pub mod forward;
pub mod plan;

pub use budget::{BudgetError, RelayBudget};
pub use forward::{ForwardError, ForwardTable};
pub use plan::{PlanError, PlanRuntime};

/// 一个协调组播会话的稳定键。短流编号只在已认证上下文内有效，这里用
/// 网络、域、发布者、启动实例与流标签唯一确定一个会话，不携带组地址或
/// 源地址，避免把 IP 成员关系细节带进运行态键。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SessionKey {
    pub network: NetworkId,
    pub domain: u32,
    pub publisher: NodeId,
    pub instance: [u8; 16],
    pub flow_tag: u32,
}

impl SessionKey {
    pub fn of(flow: &MulticastFlow) -> Self {
        Self {
            network: flow.network,
            domain: flow.domain,
            publisher: flow.publisher,
            instance: flow.publisher_instance,
            flow_tag: flow.flow_tag,
        }
    }
}

/// 聚合运行态。事件驱动：订阅、授权、邻接、预算与分支就绪都通过这里
/// 同步到计划生命周期和转发表，保证三者不会出现彼此矛盾的视图。
pub struct MulticastRuntime {
    pub plans: PlanRuntime,
    pub budget: RelayBudget,
    pub forward: ForwardTable,
}

impl MulticastRuntime {
    pub fn new() -> Self {
        Self {
            plans: PlanRuntime::new(),
            budget: RelayBudget::new(),
            forward: ForwardTable::new(),
        }
    }

    /// 安装一份已校验的计划：登记分支生命周期、预留中继预算、写入转发表。
    /// 任一步失败都会回滚此前已做的登记，避免留下半安装状态。
    pub fn install(
        &mut self,
        flow: &MulticastFlow,
        version: u64,
        plan: &crate::multicast::MulticastPlan,
        reservations: &[(NodeId, u64, u64)],
        lease_ms: u64,
        now_ms: u64,
    ) -> Result<(), InstallError> {
        let key = SessionKey::of(flow);
        self.plans
            .install(flow, version, plan, lease_ms, now_ms)
            .map_err(InstallError::Plan)?;
        if let Err(error) = self
            .budget
            .reserve_plan(&key, version, reservations, lease_ms, now_ms)
        {
            self.plans.drop_plan(&key, version);
            return Err(InstallError::Budget(error));
        }
        if let Err(error) = self.forward.install(&key, version, plan, lease_ms, now_ms) {
            self.budget.release_plan(&key, version);
            self.plans.drop_plan(&key, version);
            return Err(InstallError::Forward(error));
        }
        Ok(())
    }

    /// 记录一条分支就绪确认，透传到计划生命周期。
    pub fn branch_ready(
        &mut self,
        flow: &MulticastFlow,
        version: u64,
        branch: &plan::BranchKey,
        ready_until_ms: u64,
        now_ms: u64,
    ) -> Result<(), PlanError> {
        self.plans.branch_ready(
            &SessionKey::of(flow),
            version,
            branch,
            ready_until_ms,
            now_ms,
        )
    }

    /// 订阅有效性变化。门关闭只把计划压回 Blocked 并阻止转发，不销毁
    /// 分支确认与转发表；重新订阅后按同一代次恢复，无需重新规划。
    pub fn set_subscription(&mut self, flow: &MulticastFlow, ok: bool, now_ms: u64) {
        self.plans
            .set_subscription(&SessionKey::of(flow), ok, now_ms);
    }

    /// 授权快照变化。与订阅同样只收紧转发门，预算随计划租约存续。
    pub fn set_authorization(&mut self, flow: &MulticastFlow, ok: bool, now_ms: u64) {
        self.plans
            .set_authorization(&SessionKey::of(flow), ok, now_ms);
    }

    /// 数据面查询：先查计划生命周期门，再查转发表。任一不满足都拒绝。
    pub fn lookup(
        &self,
        flow: &MulticastFlow,
        version: u64,
        tree: u8,
        parent: NodeId,
        ingress: NodeId,
        now_ms: u64,
    ) -> Result<&[forward::ForwardChild], LookupError> {
        let key = SessionKey::of(flow);
        if !self.plans.forwardable(&key, version, now_ms) {
            return Err(LookupError::NotForwardable);
        }
        self.forward
            .lookup(&key, version, tree, parent, ingress, now_ms)
            .map_err(LookupError::Forward)
    }

    /// 主动释放一份计划：移除分支生命周期、预算与转发表。
    pub fn release(&mut self, flow: &MulticastFlow, version: u64) {
        let key = SessionKey::of(flow);
        self.plans.drop_plan(&key, version);
        self.budget.release_plan(&key, version);
        self.forward.release_plan(&key, version);
    }

    /// 某邻接节点失效：计划进入 Invalid，并整体释放该计划的预算与转发
    /// 记录。恢复必须安装更高代次的新计划，不允许旧分支原地复活。
    pub fn invalidate_node(&mut self, flow: &MulticastFlow, node: NodeId, now_ms: u64) {
        let key = SessionKey::of(flow);
        self.plans.invalidate_node(&key, node, now_ms);
        if let Some(version) = self.plans.current_version(&key) {
            self.budget.release_plan(&key, version);
            self.forward.release_plan(&key, version);
        }
    }

    /// 周期驱动：过期分支、预算与转发表条目。
    pub fn tick(&mut self, now_ms: u64) {
        self.plans.tick(now_ms);
        self.budget.tick(now_ms);
        self.forward.tick(now_ms);
    }
}

impl Default for MulticastRuntime {
    fn default() -> Self {
        Self::new()
    }
}

/// 安装失败的来源。调用方据此决定是重试规划还是上报资源不足。
#[derive(Debug, thiserror::Error)]
pub enum InstallError {
    #[error("plan lifecycle rejected the install: {0}")]
    Plan(#[from] PlanError),
    #[error("relay budget rejected the install: {0}")]
    Budget(#[from] BudgetError),
    #[error("forward table rejected the install: {0}")]
    Forward(#[from] ForwardError),
}

impl InstallError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Plan(error) => error.code(),
            Self::Budget(error) => error.code(),
            Self::Forward(error) => error.code(),
        }
    }
}

/// 数据面查询失败：计划门未开，或转发表本身拒绝。
#[derive(Debug, thiserror::Error)]
pub enum LookupError {
    #[error("plan is not forwardable")]
    NotForwardable,
    #[error("forward table rejected the lookup: {0}")]
    Forward(#[from] ForwardError),
}

impl LookupError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotForwardable => "MC_NOT_FORWARDABLE",
            Self::Forward(error) => error.code(),
        }
    }
}
