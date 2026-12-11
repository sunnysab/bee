mod types;
pub use types::*;

use crate::{Error, NetworkId, Result};

/// 两个不同网络共有的策略作用域，不包含网关身份。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NetworkPairId([u8; 32]);

impl NetworkPairId {
    pub fn derive(first: NetworkId, second: NetworkId) -> Result<Self> {
        if first == second || first == [0; 32] || second == [0; 32] {
            return Err(Error::Invalid("BAD_PEERING_NETWORKS"));
        }
        let (low, high) = if first < second {
            (first, second)
        } else {
            (second, first)
        };
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"bee-peering-network-pair-v1\0");
        hasher.update(&low);
        hasher.update(&high);
        let pair = *hasher.finalize().as_bytes();
        if pair == [0; 32] || pair == low || pair == high {
            return Err(Error::Invalid("PEERING_PAIR_COLLISION"));
        }
        Ok(Self(pair))
    }

    pub fn bytes(self) -> [u8; 32] {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peering_network_pair_is_symmetric_and_domain_separated() {
        let a = [1; 32];
        let b = [2; 32];
        let pair = NetworkPairId::derive(a, b).unwrap();
        assert_eq!(pair, NetworkPairId::derive(b, a).unwrap());
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"bee-peering-network-pair-v1\0");
        hasher.update(&a);
        hasher.update(&b);
        assert_eq!(pair.bytes(), *hasher.finalize().as_bytes());
        assert_ne!(pair, NetworkPairId::derive(a, [3; 32]).unwrap());
    }

    #[test]
    fn peering_network_pair_rejects_equal_and_zero_networks() {
        assert!(NetworkPairId::derive([1; 32], [1; 32]).is_err());
        assert!(NetworkPairId::derive([0; 32], [1; 32]).is_err());
        assert!(NetworkPairId::derive([1; 32], [0; 32]).is_err());
    }
}
