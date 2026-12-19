mod types;
pub use types::*;

use crate::{Error, NetworkId, Result};

/// 两个不同网络共有的策略作用域，不包含网关身份。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NetworkPairId([u8; 32]);

impl NetworkPairId {
    /// 短编号用于寻址，配对身份只取决于无序的两个完整根公钥。
    pub fn derive(
        first: NetworkId,
        first_root: &[u8; 32],
        second: NetworkId,
        second_root: &[u8; 32],
    ) -> Result<Self> {
        if [first, second].contains(&[0; 6])
            || first_root == second_root
            || [first_root, second_root].contains(&&[0; 32])
        {
            return Err(crate::DecodeError::InvalidValue {
                field: "peering networks",
                reason: "network IDs and roots must be nonzero and roots must differ",
            }
            .into());
        }
        let mut roots = [first_root, second_root];
        roots.sort_unstable();
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"bee-peering-network-pair-v2\0");
        for root in roots {
            hasher.update(root);
        }
        let pair = *hasher.finalize().as_bytes();
        if pair == [0; 32] || roots.contains(&&pair) {
            return Err(Error::Rpc(crate::RpcFailure::PeeringContextCollision));
        }
        Ok(Self(pair))
    }

    pub fn bytes(self) -> [u8; 32] {
        self.0
    }

    /// 从已核验的编码重建配对身份；本类型的零值不构成配对。
    pub(super) fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peering_network_pair_is_symmetric_and_domain_separated() {
        let a = [1; 6];
        let b = [2; 6];
        let pair = NetworkPairId::derive(a, &[4; 32], b, &[3; 32]).unwrap();
        assert_eq!(
            pair,
            NetworkPairId::derive(b, &[3; 32], a, &[4; 32]).unwrap()
        );
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"bee-peering-network-pair-v2\0");
        hasher.update(&[3; 32]);
        hasher.update(&[4; 32]);
        assert_eq!(pair.bytes(), *hasher.finalize().as_bytes());
    }

    #[test]
    fn different_roots_distinguish_identical_short_ids() {
        let id = [1; 6];
        let pair = NetworkPairId::derive(id, &[1; 32], id, &[2; 32]).unwrap();
        assert_ne!(
            pair,
            NetworkPairId::derive(id, &[1; 32], id, &[3; 32]).unwrap()
        );
        assert_ne!(
            pair,
            NetworkPairId::derive(id, &[3; 32], id, &[2; 32]).unwrap()
        );
    }

    #[test]
    fn peering_network_pair_rejects_equal_roots_and_zero_fields() {
        assert!(NetworkPairId::derive([1; 6], &[1; 32], [2; 6], &[1; 32]).is_err());
        assert!(NetworkPairId::derive([0; 6], &[1; 32], [2; 6], &[2; 32]).is_err());
        assert!(NetworkPairId::derive([1; 6], &[1; 32], [0; 6], &[2; 32]).is_err());
        assert!(NetworkPairId::derive([1; 6], &[0; 32], [2; 6], &[2; 32]).is_err());
    }
}
