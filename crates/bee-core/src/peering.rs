//! 跨网关系协议与状态类型。

pub mod authorization;
pub mod discovery;
pub mod privacy_relay;
pub mod relation_link;
pub mod service;

use crate::RpcFailure;
use crate::{Error, NetworkId, NodeId, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SessionScope {
    Member(NetworkId),
}

impl SessionScope {
    /// 32 字节的作用域分隔符；短网络编号占用前 6 字节，其余补零。
    pub fn bytes(self) -> [u8; 32] {
        match self {
            Self::Member(network) => {
                let mut out = [0; 32];
                out[..6].copy_from_slice(&network);
                out
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerContextId([u8; 32]);

impl PeerContextId {
    pub fn derive(local: (NetworkId, NodeId), remote: (NetworkId, NodeId)) -> Result<Self> {
        if local.0 == remote.0
            || local.1 == remote.1
            || [local.0, remote.0].contains(&[0; 6])
            || [local.1, remote.1].contains(&[0; 32])
        {
            return Err(crate::DecodeError::InvalidValue {
                field: "peering identities",
                reason: "network and node identities must be nonzero and distinct",
            }
            .into());
        }
        let (low, high) = if local < remote {
            (local, remote)
        } else {
            (remote, local)
        };
        let mut h = blake3::Hasher::new();
        h.update(b"bee-peering-context-v1\0");
        h.update(&low.0);
        h.update(&low.1);
        h.update(&high.0);
        h.update(&high.1);
        let context = *h.finalize().as_bytes();
        if context == [0; 32]
            || context == crate::control::network_scope(local.0)
            || context == crate::control::network_scope(remote.0)
        {
            return Err(Error::Rpc(RpcFailure::PeeringContextCollision));
        }
        Ok(Self(context))
    }

    pub fn bytes(self) -> [u8; 32] {
        self.0
    }
}
