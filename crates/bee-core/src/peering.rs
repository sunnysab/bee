//! 跨网关系协议与状态类型。

pub mod authorization;
pub mod discovery;
pub mod privacy_relay;
pub mod relation_link;
pub mod service;

use crate::NetworkId;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SessionScope {
    Member(NetworkId),
    /// 已授权证明建立的最小会话；与 Member 作用域隔离，身份类别由证明保留。
    Authorized(NetworkId),
}

impl SessionScope {
    /// 32 字节的作用域分隔符；Member 仅前 6 字节为网络号，Authorized 在字节 6 加域标记。
    pub fn bytes(self) -> [u8; 32] {
        match self {
            Self::Member(network) => {
                let mut out = [0; 32];
                out[..6].copy_from_slice(&network);
                out
            }
            Self::Authorized(network) => {
                let mut out = [0; 32];
                out[..6].copy_from_slice(&network);
                out[6] = 1;
                out
            }
        }
    }
}
