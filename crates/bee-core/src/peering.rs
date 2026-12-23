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
