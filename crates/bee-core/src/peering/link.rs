use super::{NetworkPairId, PeerContextId};
use crate::{DecodeError, NetworkId, NodeId, Result};
/// 链路身份的编码长度。
pub const PEER_LINK_ID_BYTES: usize = 32 * 5 + 6 * 2 + 2;
/// 会话实例的编码长度。
pub const SESSION_INSTANCE_BYTES: usize = PEER_LINK_ID_BYTES + 32;
/// Noise prologue 摘要的长度。
pub const PEERING_PROLOGUE_BYTES: usize = 32;

/// 节点在跨网链路上的角色。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Role {
    Member = 1,
    Gateway = 2,
}

impl Role {
    fn decode(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::Member),
            2 => Ok(Self::Gateway),
            _ => Err(DecodeError::OutOfRange {
                field: "peering role",
                actual: value as u64,
            }
            .into()),
        }
    }
}

/// 跨网链路的稳定身份，local 和 remote 相对于本节点。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerLinkId {
    pub pair: NetworkPairId,
    pub local_network: NetworkId,
    pub remote_network: NetworkId,
    /// 双方网络的完整根公钥；配对身份由它们派生。
    pub local_root: [u8; 32],
    pub remote_root: [u8; 32],
    pub local_node: NodeId,
    pub remote_node: NodeId,
    pub local_role: Role,
    pub remote_role: Role,
}

impl PeerLinkId {
    fn validate(&self) -> Result<()> {
        let pair = NetworkPairId::derive(
            self.local_network,
            &self.local_root,
            self.remote_network,
            &self.remote_root,
        )?;
        if self.pair != pair
            || self.local_network == self.remote_network
            || [self.local_node, self.remote_node].contains(&[0; 32])
            || self.local_node == self.remote_node
        {
            return Err(DecodeError::InvalidValue {
                field: "peering link identities",
                reason: "pair must match roots and networks and nodes must be distinct",
            }
            .into());
        }
        Ok(())
    }

    fn encoded(&self) -> [u8; PEER_LINK_ID_BYTES] {
        let mut out = [0; PEER_LINK_ID_BYTES];
        out[..32].copy_from_slice(&self.pair.bytes());
        out[32..38].copy_from_slice(&self.local_network);
        out[38..70].copy_from_slice(&self.local_root);
        out[70..76].copy_from_slice(&self.remote_network);
        out[76..108].copy_from_slice(&self.remote_root);
        out[108..140].copy_from_slice(&self.local_node);
        out[140..172].copy_from_slice(&self.remote_node);
        out[172] = self.local_role as u8;
        out[173] = self.remote_role as u8;
        out
    }

    /// 按双方的网络和节点身份派生转发上下文，忽略链路角色。
    pub fn context(&self) -> Result<PeerContextId> {
        PeerContextId::derive(
            (self.local_network, self.local_node),
            (self.remote_network, self.remote_node),
        )
    }

    /// 返回双方一致的链路身份 BLAKE3 摘要。
    pub fn bytes(&self) -> [u8; 32] {
        let mut link = *self;
        if link.local_network > link.remote_network {
            std::mem::swap(&mut link.local_network, &mut link.remote_network);
            std::mem::swap(&mut link.local_root, &mut link.remote_root);
            std::mem::swap(&mut link.local_node, &mut link.remote_node);
            std::mem::swap(&mut link.local_role, &mut link.remote_role);
        }
        let mut hash = blake3::Hasher::new();
        hash.update(b"bee-peering-link-scope-v1\0");
        hash.update(&link.encoded());
        *hash.finalize().as_bytes()
    }

    pub fn encode(&self) -> Result<[u8; PEER_LINK_ID_BYTES]> {
        self.validate()?;
        Ok(self.encoded())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PEER_LINK_ID_BYTES {
            return Err(crate::DecodeError::length(
                "peering link",
                PEER_LINK_ID_BYTES,
                bytes.len(),
            )
            .into());
        }
        let local_network = bytes[32..38].try_into().expect("checked link length");
        let remote_network = bytes[70..76].try_into().expect("checked link length");
        let pair = NetworkPairId::from_bytes(bytes[..32].try_into().expect("checked link length"));
        let link = Self {
            pair,
            local_network,
            remote_network,
            local_root: bytes[38..70].try_into().expect("checked link length"),
            remote_root: bytes[76..108].try_into().expect("checked link length"),
            local_node: bytes[108..140].try_into().expect("checked link length"),
            remote_node: bytes[140..172].try_into().expect("checked link length"),
            local_role: Role::decode(bytes[172])?,
            remote_role: Role::decode(bytes[173])?,
        };
        link.validate()?;
        Ok(link)
    }
}

/// 一条链路上的单次握手和密钥 epoch。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionInstance {
    pub link: PeerLinkId,
    pub handshake_id: [u8; 16],
    pub epoch: [u8; 16],
}

impl SessionInstance {
    pub fn encode(&self) -> Result<[u8; SESSION_INSTANCE_BYTES]> {
        if self.handshake_id == [0; 16] || self.epoch == [0; 16] {
            return Err(DecodeError::InvalidValue {
                field: "peering session instance",
                reason: "handshake ID and epoch must be nonzero",
            }
            .into());
        }
        let mut out = [0; SESSION_INSTANCE_BYTES];
        out[..PEER_LINK_ID_BYTES].copy_from_slice(&self.link.encode()?);
        out[PEER_LINK_ID_BYTES..PEER_LINK_ID_BYTES + 16].copy_from_slice(&self.handshake_id);
        out[PEER_LINK_ID_BYTES + 16..].copy_from_slice(&self.epoch);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SESSION_INSTANCE_BYTES {
            return Err(crate::DecodeError::length(
                "peering session instance",
                SESSION_INSTANCE_BYTES,
                bytes.len(),
            )
            .into());
        }
        let instance = Self {
            link: PeerLinkId::decode(&bytes[..PEER_LINK_ID_BYTES])?,
            handshake_id: bytes[PEER_LINK_ID_BYTES..PEER_LINK_ID_BYTES + 16]
                .try_into()
                .expect("checked session instance length"),
            epoch: bytes[PEER_LINK_ID_BYTES + 16..]
                .try_into()
                .expect("checked session instance length"),
        };
        if instance.handshake_id == [0; 16] || instance.epoch == [0; 16] {
            return Err(DecodeError::InvalidValue {
                field: "peering session instance",
                reason: "handshake ID and epoch must be nonzero",
            }
            .into());
        }
        Ok(instance)
    }

    /// 对双方按网络 ID 排序后编码；双方须以相同顺序提供授权引用。
    /// 调用方须先通过 `encode` 或 `decode` 验证实例。
    pub fn prologue(&self, version: u8, grants: &[[u8; 32]]) -> [u8; PEERING_PROLOGUE_BYTES] {
        let mut link = self.link;
        if link.local_network > link.remote_network {
            std::mem::swap(&mut link.local_network, &mut link.remote_network);
            std::mem::swap(&mut link.local_root, &mut link.remote_root);
            std::mem::swap(&mut link.local_node, &mut link.remote_node);
            std::mem::swap(&mut link.local_role, &mut link.remote_role);
        }
        let mut hash = blake3::Hasher::new();
        hash.update(b"bee-peering-session-prologue-v1\0");
        hash.update(&[version]);
        hash.update(&link.encoded());
        hash.update(&self.handshake_id);
        hash.update(&self.epoch);
        for grant in grants {
            hash.update(grant);
        }
        *hash.finalize().as_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn instance() -> SessionInstance {
        SessionInstance {
            link: PeerLinkId {
                pair: NetworkPairId::derive([1; 6], &[1; 32], [2; 6], &[2; 32]).unwrap(),
                local_network: [1; 6],
                remote_network: [2; 6],
                local_root: [1; 32],
                remote_root: [2; 32],
                local_node: [3; 32],
                remote_node: [4; 32],
                local_role: Role::Member,
                remote_role: Role::Gateway,
            },
            handshake_id: [5; 16],
            epoch: [6; 16],
        }
    }

    #[test]
    fn peering_context_matches_both_link_perspectives() {
        let link = instance().link;
        let remote = PeerLinkId {
            local_network: link.remote_network,
            remote_network: link.local_network,
            local_root: link.remote_root,
            remote_root: link.local_root,
            local_node: link.remote_node,
            remote_node: link.local_node,
            local_role: link.remote_role,
            remote_role: link.local_role,
            ..link
        };
        let expected = PeerContextId::derive(([1; 6], [3; 32]), ([2; 6], [4; 32])).unwrap();
        assert_eq!(link.context().unwrap(), expected);
        assert_eq!(remote.context().unwrap(), expected);
    }

    #[test]
    fn peering_dynamic_scope_bytes() {
        use super::super::SessionScope;

        let link = instance().link;
        let scope = SessionScope::Dynamic(link);
        let decoded = PeerLinkId::decode(&link.encode().unwrap()).unwrap();
        assert_eq!(scope.bytes(), SessionScope::Dynamic(decoded).bytes());
        assert_eq!(
            scope.bytes(),
            SessionScope::Peering(link.context().unwrap()).bytes()
        );

        let mut remote = link;
        std::mem::swap(&mut remote.local_network, &mut remote.remote_network);
        std::mem::swap(&mut remote.local_root, &mut remote.remote_root);
        std::mem::swap(&mut remote.local_node, &mut remote.remote_node);
        std::mem::swap(&mut remote.local_role, &mut remote.remote_role);
        assert_eq!(scope.bytes(), SessionScope::Dynamic(remote).bytes());

        let mut other = link;
        other.remote_node[0] ^= 1;
        assert_ne!(scope.bytes(), SessionScope::Dynamic(other).bytes());

        other.remote_node = other.local_node;
        assert_eq!(SessionScope::Dynamic(other).bytes(), [0; 32]);
    }

    #[test]
    fn peering_member_scope_pads_the_short_network() {
        use super::super::{PeerContextId, SessionScope};

        let network = [7; 6];
        let context = PeerContextId::derive(([1; 6], [3; 32]), ([2; 6], [4; 32])).unwrap();
        let mut padded = [0; 32];
        padded[..6].copy_from_slice(&network);
        assert_eq!(SessionScope::Member(network).bytes(), padded);
        assert_eq!(SessionScope::Peering(context).bytes(), context.bytes());
    }

    #[test]
    fn peering_link_roundtrip() {
        let link = instance().link;
        let bytes = link.encode().unwrap();
        assert_eq!(bytes.len(), PEER_LINK_ID_BYTES);
        assert_eq!(PeerLinkId::decode(&bytes).unwrap(), link);
        assert!(PeerLinkId::decode(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn peering_link_rejects_mismatched_pair() {
        let mut bytes = instance().link.encode().unwrap();
        bytes[0] ^= 1;
        assert!(PeerLinkId::decode(&bytes).is_err());
    }

    #[test]
    fn peering_link_rejects_same_networks() {
        let mut bytes = instance().link.encode().unwrap();
        bytes[70..76].copy_from_slice(&[1; 6]);
        bytes[76..108].copy_from_slice(&[1; 32]);
        assert!(PeerLinkId::decode(&bytes).is_err());
    }

    #[test]
    fn peering_link_and_session_reject_zero_fields() {
        let bytes = instance().encode().unwrap();
        for (start, len) in [
            (0, 32),
            (32, 6),
            (38, 32),
            (70, 6),
            (76, 32),
            (108, 32),
            (140, 32),
            (174, 16),
            (190, 16),
        ] {
            let mut invalid = bytes;
            invalid[start..start + len].fill(0);
            assert!(SessionInstance::decode(&invalid).is_err());
        }
        for index in [172, 173] {
            let mut invalid = bytes;
            invalid[index] = 0;
            assert!(SessionInstance::decode(&invalid).is_err());
            invalid[index] = 3;
            assert!(SessionInstance::decode(&invalid).is_err());
        }
    }

    #[test]
    fn peering_session_roundtrip() {
        let value = instance();
        let bytes = value.encode().unwrap();
        assert_eq!(bytes.len(), SESSION_INSTANCE_BYTES);
        assert_eq!(SessionInstance::decode(&bytes).unwrap(), value);
        assert!(SessionInstance::decode(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn peering_prologue_binds_instance_and_inputs() {
        let value = instance();
        let grants = [[7; 32], [8; 32]];
        let prologue = value.prologue(1, &grants);
        assert_eq!(prologue.len(), PEERING_PROLOGUE_BYTES);
        assert_ne!(prologue, value.prologue(2, &grants));
        assert_ne!(prologue, value.prologue(1, &[[7; 32], [9; 32]]));
        assert_ne!(prologue, value.prologue(1, &[[8; 32], [7; 32]]));
        let mut changed = value;
        changed.link.local_role = Role::Gateway;
        assert_ne!(prologue, changed.prologue(1, &grants));
        changed = value;
        changed.link.remote_role = Role::Member;
        assert_ne!(prologue, changed.prologue(1, &grants));
        changed = value;
        changed.handshake_id[0] ^= 1;
        assert_ne!(prologue, changed.prologue(1, &grants));
        changed = value;
        changed.epoch[0] ^= 1;
        assert_ne!(prologue, changed.prologue(1, &grants));
        changed = value;
        changed.link.local_node[0] ^= 1;
        assert_ne!(prologue, changed.prologue(1, &grants));
    }

    #[test]
    fn peering_prologue_matches_remote_view() {
        let value = instance();
        let mut remote = value;
        std::mem::swap(
            &mut remote.link.local_network,
            &mut remote.link.remote_network,
        );
        std::mem::swap(&mut remote.link.local_root, &mut remote.link.remote_root);
        std::mem::swap(&mut remote.link.local_node, &mut remote.link.remote_node);
        std::mem::swap(&mut remote.link.local_role, &mut remote.link.remote_role);
        assert_eq!(
            value.prologue(1, &[[7; 32]]),
            remote.prologue(1, &[[7; 32]])
        );
    }
}
