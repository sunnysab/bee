//! 控制协议与领域对象之间的显式转换。字段的文本展示不参与传输。
use crate::management_rpc::{GovernanceView, HeadRef, Hex, OperationCommit};
use bee_control_protocol::proto as p;
use bee_core::{
    Error, Result, RpcFailure,
    management::{CommitId, OpId, PrincipalId, ResourceId, Scope},
    transport::TransportKind,
};
use std::net::{IpAddr, SocketAddr};

mod governance;
mod local;
mod records;
mod services;
mod status;

const BAD: Error = Error::Rpc(RpcFailure::InvalidArgument);

/// 只允许有明确对应关系的协议类型和领域类型互转。
pub trait Wire<T>: Sized {
    fn wire(self) -> Result<T>;
}

pub fn wire<T>(value: impl Wire<T>) -> Result<T> {
    value.wire()
}

impl Wire<crate::management_rpc::PeeringMaterialAccepted> for p::PeeringMaterialAccepted {
    fn wire(self) -> Result<crate::management_rpc::PeeringMaterialAccepted> {
        Ok(crate::management_rpc::PeeringMaterialAccepted {
            accepted: self.accepted.ok_or(BAD)?,
            changed: self.changed,
            durable: self.durable,
            save_error: self.save_error,
        })
    }
}

impl<T: Wire<U>, U> Wire<Vec<U>> for Vec<T> {
    fn wire(self) -> Result<Vec<U>> {
        self.into_iter().map(Wire::wire).collect()
    }
}
impl<T: Wire<U>, U> Wire<Option<U>> for Option<T> {
    fn wire(self) -> Result<Option<U>> {
        self.map(Wire::wire).transpose()
    }
}
impl<const N: usize> Wire<Vec<u8>> for [u8; N] {
    fn wire(self) -> Result<Vec<u8>> {
        Ok(self.into())
    }
}
impl<const N: usize> Wire<[u8; N]> for Vec<u8> {
    fn wire(self) -> Result<[u8; N]> {
        self.try_into().map_err(|_| BAD)
    }
}
impl<const N: usize> Wire<Vec<u8>> for Hex<N> {
    fn wire(self) -> Result<Vec<u8>> {
        wire(self.0)
    }
}
impl<const N: usize> Wire<Hex<N>> for Vec<u8> {
    fn wire(self) -> Result<Hex<N>> {
        wire(self).map(Hex)
    }
}
macro_rules! address {
    ($t:ty) => {
        impl Wire<String> for $t {
            fn wire(self) -> Result<String> {
                Ok(self.to_string())
            }
        }
        impl Wire<$t> for String {
            fn wire(self) -> Result<$t> {
                self.parse().map_err(|_| BAD)
            }
        }
    };
}
address!(IpAddr);
address!(SocketAddr);
macro_rules! identifier {
    ($t:ty, $size:literal, $new:expr) => {
        impl Wire<Vec<u8>> for $t {
            fn wire(self) -> Result<Vec<u8>> {
                Ok(self.as_bytes().to_vec())
            }
        }
        impl Wire<$t> for Vec<u8> {
            fn wire(self) -> Result<$t> {
                ($new)(wire::<[u8; $size]>(self)?)
            }
        }
    };
}
identifier!(CommitId, 32, |bytes| Ok(CommitId::from_bytes(bytes)));
identifier!(OpId, 32, |bytes| Ok(OpId::from_bytes(bytes)));
identifier!(ResourceId, 16, ResourceId::try_from);
impl Wire<Vec<u8>> for PrincipalId {
    fn wire(self) -> Result<Vec<u8>> {
        wire(self.0)
    }
}
impl Wire<PrincipalId> for Vec<u8> {
    fn wire(self) -> Result<PrincipalId> {
        wire(self).map(PrincipalId)
    }
}
impl Wire<p::Scope> for Scope {
    fn wire(self) -> Result<p::Scope> {
        use p::scope::Kind;
        Ok(p::Scope {
            kind: Some(match self {
                Scope::Network => Kind::Network(p::Empty {}),
                Scope::Resource(id) => Kind::Resource(p::ResourceScope {
                    resource_id: Some(wire(id)?),
                }),
            }),
        })
    }
}
impl Wire<Scope> for p::Scope {
    fn wire(self) -> Result<Scope> {
        use p::scope::Kind;
        Ok(match self.kind.ok_or(BAD)? {
            Kind::Network(_) => Scope::Network,
            Kind::Resource(r) => Scope::Resource(wire(r.resource_id.ok_or(BAD)?)?),
        })
    }
}
impl Wire<i32> for TransportKind {
    fn wire(self) -> Result<i32> {
        Ok(match self {
            Self::Udp4 => p::TransportKind::Udp4,
            Self::Udp6 => p::TransportKind::Udp6,
            Self::Tcp4 => p::TransportKind::Tcp4,
            Self::Tcp6 => p::TransportKind::Tcp6,
        } as i32)
    }
}
impl Wire<TransportKind> for i32 {
    fn wire(self) -> Result<TransportKind> {
        use p::TransportKind as Kind;
        Ok(match Kind::try_from(self).map_err(|_| BAD)? {
            Kind::Udp4 => TransportKind::Udp4,
            Kind::Udp6 => TransportKind::Udp6,
            Kind::Tcp4 => TransportKind::Tcp4,
            Kind::Tcp6 => TransportKind::Tcp6,
            Kind::Unspecified => return Err(BAD),
        })
    }
}
macro_rules! commit_ref {
    ($name:ident) => {
        impl Wire<p::$name> for $name {
            fn wire(self) -> Result<p::$name> {
                Ok(p::$name {
                    seq: Some(self.seq),
                    commit_id: Some(wire(self.commit_id)?),
                })
            }
        }
        impl Wire<$name> for p::$name {
            fn wire(self) -> Result<$name> {
                Ok($name {
                    seq: self.seq.ok_or(BAD)?,
                    commit_id: wire(self.commit_id.ok_or(BAD)?)?,
                })
            }
        }
    };
}
commit_ref!(HeadRef);
commit_ref!(OperationCommit);
impl Wire<p::GovernanceView> for GovernanceView {
    fn wire(self) -> Result<p::GovernanceView> {
        Ok(p::GovernanceView {
            network: Some(wire(self.network)?),
            epoch: Some(self.epoch),
            head_seq: Some(self.head_seq),
            head_id: Some(wire(self.head_id)?),
            digest: Some(wire(self.digest)?),
            retained_from: self.retained_from,
            observed_at: None,
        })
    }
}
impl Wire<GovernanceView> for p::GovernanceView {
    fn wire(self) -> Result<GovernanceView> {
        Ok(GovernanceView {
            network: wire(self.network.ok_or(BAD)?)?,
            epoch: self.epoch.ok_or(BAD)?,
            head_seq: self.head_seq.ok_or(BAD)?,
            head_id: wire(self.head_id.ok_or(BAD)?)?,
            digest: wire(self.digest.ok_or(BAD)?)?,
            retained_from: self.retained_from,
        })
    }
}
