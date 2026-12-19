//! 分支转发表：只保存逻辑转发状态，不做正式线编码。
//!
//! 每条记录绑定 `(会话, 计划代次, 树序号, 父节点)`，给出按规划顺序排列
//! 的子节点列表。数据面查询必须同时满足：记录存在、未被事件失效、未过
//! 期、入向邻居就是计划中的父节点。任一条件不满足都拒绝转发。标签、
//! 扩展头和签名等线格式由后续阶段另行处理，这里不预占任何编码字段。

use super::SessionKey;
use crate::multicast::MulticastPlan;
use bee_core::NodeId;
use bee_core::transport::TransportKind;
use std::collections::BTreeMap;

/// 全部会话合计的转发记录上限。
pub const MAX_ENTRIES: usize = 4096;
/// 单条记录的子节点上限，与规划器扇出限制相互独立地兜底。
pub const MAX_CHILDREN: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct EntryKey {
    session: SessionKey,
    version: u64,
    tree: u8,
    parent: NodeId,
}

#[derive(Clone, Debug)]
struct Entry {
    children: Vec<ForwardChild>,
    expires_at_ms: u64,
}

/// 一个逻辑子分支：下一跳节点与传输。顺序即发送优先顺序。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForwardChild {
    pub node: NodeId,
    pub transport: TransportKind,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ForwardError {
    #[error("unknown forward entry")]
    UnknownEntry,
    #[error("forward entry expired")]
    Expired,
    #[error("data arrived from a node other than the planned parent")]
    BadIngress,
    #[error("forward entry limit reached")]
    EntryLimit,
    #[error("branch has no children")]
    EmptyBranch,
    #[error("branch fanout exceeds the table limit")]
    FanoutLimit,
    #[error("duplicate branch in plan")]
    DuplicateBranch,
    #[error("plan has no branches")]
    EmptyPlan,
    #[error("lease must be positive")]
    ZeroLease,
    #[error("plan version must be positive")]
    ZeroVersion,
}

impl ForwardError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnknownEntry => "MC_FORWARD_UNKNOWN",
            Self::Expired => "MC_FORWARD_EXPIRED",
            Self::BadIngress => "MC_FORWARD_BAD_INGRESS",
            Self::EntryLimit => "MC_FORWARD_ENTRY_LIMIT",
            Self::EmptyBranch => "MC_FORWARD_EMPTY_BRANCH",
            Self::FanoutLimit => "MC_FORWARD_FANOUT_LIMIT",
            Self::DuplicateBranch => "MC_FORWARD_DUPLICATE_BRANCH",
            Self::EmptyPlan => "MC_FORWARD_EMPTY_PLAN",
            Self::ZeroLease => "MC_FORWARD_ZERO_LEASE",
            Self::ZeroVersion => "MC_FORWARD_ZERO_VERSION",
        }
    }
}

pub struct ForwardTable {
    entries: BTreeMap<EntryKey, Entry>,
}

impl ForwardTable {
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// 安装一份计划的转发记录，替换同一 `(会话, 代次)` 的旧记录。
    pub fn install(
        &mut self,
        session: &SessionKey,
        version: u64,
        plan: &MulticastPlan,
        lease_ms: u64,
        now_ms: u64,
    ) -> Result<(), ForwardError> {
        if version == 0 {
            return Err(ForwardError::ZeroVersion);
        }
        if lease_ms == 0 {
            return Err(ForwardError::ZeroLease);
        }
        let expires_at_ms = now_ms.saturating_add(lease_ms);
        let mut fresh: BTreeMap<EntryKey, Entry> = BTreeMap::new();
        for (tree_index, tree) in plan.trees.iter().enumerate() {
            let tree_index = u8::try_from(tree_index).map_err(|_| ForwardError::EntryLimit)?;
            for (&parent, children) in &tree.branches {
                if children.is_empty() {
                    return Err(ForwardError::EmptyBranch);
                }
                if children.len() > MAX_CHILDREN {
                    return Err(ForwardError::FanoutLimit);
                }
                let key = EntryKey {
                    session: *session,
                    version,
                    tree: tree_index,
                    parent,
                };
                let entry = Entry {
                    children: children
                        .iter()
                        .map(|child| ForwardChild {
                            node: child.node,
                            transport: child.transport,
                        })
                        .collect(),
                    expires_at_ms,
                };
                if fresh.insert(key, entry).is_some() {
                    return Err(ForwardError::DuplicateBranch);
                }
            }
        }
        if fresh.is_empty() {
            return Err(ForwardError::EmptyPlan);
        }
        let replacing = self
            .entries
            .range(
                EntryKey {
                    session: *session,
                    version,
                    tree: 0,
                    parent: [0; 32],
                }..=EntryKey {
                    session: *session,
                    version,
                    tree: u8::MAX,
                    parent: [0xff; 32],
                },
            )
            .count();
        if self.entries.len() - replacing + fresh.len() > MAX_ENTRIES {
            return Err(ForwardError::EntryLimit);
        }
        self.entries
            .retain(|key, _| !(key.session == *session && key.version == version));
        self.entries.append(&mut fresh);
        Ok(())
    }

    /// 数据面查询。`ingress` 是实际收到 DATA 的相邻节点，必须等于计划
    /// 中的父节点；根节点的本地注入由调用方以父节点身份查询。
    pub fn lookup(
        &self,
        session: &SessionKey,
        version: u64,
        tree: u8,
        parent: NodeId,
        ingress: NodeId,
        now_ms: u64,
    ) -> Result<&[ForwardChild], ForwardError> {
        let key = EntryKey {
            session: *session,
            version,
            tree,
            parent,
        };
        let entry = self.entries.get(&key).ok_or(ForwardError::UnknownEntry)?;
        if entry.expires_at_ms <= now_ms {
            return Err(ForwardError::Expired);
        }
        if ingress != parent {
            return Err(ForwardError::BadIngress);
        }
        Ok(&entry.children)
    }

    /// 会话级失效：订阅或授权丢失时移除该会话全部代次的记录。
    pub fn invalidate(&mut self, session: &SessionKey) {
        self.entries.retain(|key, _| key.session != *session);
    }

    /// 邻接失效：移除以该节点为父或子的记录。
    pub fn invalidate_node(&mut self, session: &SessionKey, node: NodeId) {
        self.entries.retain(|key, entry| {
            !(key.session == *session
                && (key.parent == node || entry.children.iter().any(|child| child.node == node)))
        });
    }

    /// 释放一份计划的记录。
    pub fn release_plan(&mut self, session: &SessionKey, version: u64) {
        self.entries
            .retain(|key, _| !(key.session == *session && key.version == version));
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 到期清理。
    pub fn tick(&mut self, now_ms: u64) {
        self.entries.retain(|_, entry| entry.expires_at_ms > now_ms);
    }
}

impl Default for ForwardTable {
    fn default() -> Self {
        Self::new()
    }
}
