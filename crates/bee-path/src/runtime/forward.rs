//! 本节点的一棵树的入向、转发和本地交付动作。
use bee_core::NodeId;
use bee_core::transport::TransportKind;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForwardChild {
    pub node: NodeId,
    pub transport: TransportKind,
    pub generation: u64,
}

#[derive(Clone, Debug)]
pub(super) struct Entry {
    pub parent: Option<ForwardChild>,
    pub children: Vec<ForwardChild>,
}

/// 本地注入与已认证的相邻入站是不同的入口。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ingress {
    Local,
    Neighbor {
        node: NodeId,
        transport: TransportKind,
        generation: u64,
    },
}

/// 只描述逻辑动作；调用方仍须完成内容认证和数据面权限复查。
#[derive(Debug, PartialEq, Eq)]
pub struct ForwardAction<'a> {
    pub deliver: bool,
    pub children: &'a [ForwardChild],
}
