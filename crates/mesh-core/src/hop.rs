//! HopAuth primitives. Derivation alone does not authenticate a Neighbor.
use crate::{EpochId, Error, NetworkId, NodeId, PathId, Result};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

pub(crate) fn mac(key: &[u8; 32], parts: &[&[u8]]) -> HmacSha256 {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key).expect("HMAC accepts a 32-byte key");
    for part in parts {
        mac.update(part);
    }
    mac
}

/// An immutable directional key, bound to one Network and Neighbor handshake epoch.
/// Never serialize or log this type; only authenticated Neighbor code may install it.
pub struct HopKey {
    key: Zeroizing<[u8; 32]>,
    network: NetworkId,
    epoch: EpochId,
}

/// Returns Initiator->Responder and Responder->Initiator keys, in that order.
/// Call only after both encrypted contributions and identity bindings are verified.
pub fn derive(
    network: NetworkId,
    initiator: NodeId,
    responder: NodeId,
    hash: &[u8; 32],
    contribution_i: &[u8; 32],
    contribution_r: &[u8; 32],
) -> Result<(HopKey, HopKey)> {
    if initiator == responder || initiator == [0; 32] || responder == [0; 32] {
        return Err(Error::Invalid("BAD_HOP_PEERS"));
    }
    let mut ikm = Zeroizing::new([0; 64]);
    ikm[..32].copy_from_slice(contribution_i);
    ikm[32..].copy_from_slice(contribution_r);
    let hkdf = Hkdf::<Sha256>::new(Some(hash), &ikm[..]);
    let mut info = b"mesh-hopauth-v1\0".to_vec();
    info.extend(network);
    info.extend(initiator);
    info.extend(responder);
    info.push(0);
    let mut i_to_r = Zeroizing::new([0; 32]);
    let mut r_to_i = Zeroizing::new([0; 32]);
    hkdf.expand(&info, &mut i_to_r[..])
        .map_err(|_| Error::Invalid("HOP_KDF"))?;
    *info.last_mut().expect("direction byte") = 1;
    hkdf.expand(&info, &mut r_to_i[..])
        .map_err(|_| Error::Invalid("HOP_KDF"))?;
    let mut epoch = blake3::Hasher::new();
    epoch.update(b"mesh-hop-key-epoch-v1\0");
    epoch.update(&network);
    epoch.update(hash);
    let epoch = epoch.finalize().as_bytes()[..16]
        .try_into()
        .expect("fixed size");
    Ok((
        HopKey {
            key: i_to_r,
            network,
            epoch,
        },
        HopKey {
            key: r_to_i,
            network,
            epoch,
        },
    ))
}

impl HopKey {
    pub fn network(&self) -> NetworkId {
        self.network
    }
    pub fn epoch(&self) -> EpochId {
        self.epoch
    }

    fn frame_mac(&self, path: PathId, generation: u32, frame: &[u8]) -> Result<HmacSha256> {
        mesh_wire::DataHeader::decode(frame)?;
        if frame.len() > u16::MAX as usize - 16 || path == [0; 16] || generation == 0 {
            return Err(Error::Invalid("BAD_HOP_CONTEXT"));
        }
        Ok(mac(
            &self.key,
            &[
                b"mesh-hop-frame-v1\0",
                &self.network,
                &path,
                &generation.to_be_bytes(),
                &self.epoch,
                frame,
            ],
        ))
    }

    /// Authenticates the entire DATA frame, excluding the HopTag itself.
    pub fn tag(&self, path: PathId, generation: u32, frame: &[u8]) -> Result<[u8; 16]> {
        let bytes = self
            .frame_mac(path, generation, frame)?
            .finalize()
            .into_bytes();
        Ok(bytes[..16].try_into().expect("fixed size"))
    }

    /// Uses the MAC implementation's constant-time, left-truncated verification.
    pub fn verify(&self, path: PathId, generation: u32, frame: &[u8], tag: &[u8]) -> Result<()> {
        if tag.len() != 16 {
            return Err(Error::Invalid("BAD_HOP_TAG_LENGTH"));
        }
        self.frame_mac(path, generation, frame)?
            .verify_truncated_left(tag)
            .map_err(|_| Error::Invalid("BAD_HOP_MAC"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn unhex<const N: usize>(text: &str) -> [u8; N] {
        assert_eq!(text.len(), N * 2);
        std::array::from_fn(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
    }

    #[test]
    fn hkdf_matches_published_vector_and_separates_context() {
        let ci = std::array::from_fn(|i| i as u8);
        let cr = std::array::from_fn(|i| i as u8 + 32);
        let (forward, reverse) =
            derive([0x11; 32], [0x22; 32], [0x33; 32], &[0xaa; 32], &ci, &cr).unwrap();
        assert_eq!(
            *forward.key,
            unhex::<32>("11acc4a774074b32f6bccce0d35126d5cd3a7100e2c5f2ff165ccb1fb9d29a3b")
        );
        assert_eq!(
            *reverse.key,
            unhex::<32>("9cb54d3510edc6814081ef4c1607eee426d2c6053d1c4e788d012c4d4b165f97")
        );
        for (network, peer, hash) in [
            ([0x12; 32], [0x33; 32], [0xaa; 32]),
            ([0x11; 32], [0x34; 32], [0xaa; 32]),
            ([0x11; 32], [0x33; 32], [0xab; 32]),
        ] {
            let (changed, _) = derive(network, [0x22; 32], peer, &hash, &ci, &cr).unwrap();
            assert_ne!(*changed.key, *forward.key);
        }
    }

    #[test]
    fn hop_tag_matches_published_vector_and_covers_every_byte() {
        let key = HopKey {
            key: Zeroizing::new(std::array::from_fn(|i| i as u8)),
            network: [0x11; 32],
            epoch: [0x44; 16],
        };
        let frame = unhex::<32>("110800640000000000000001abcdef0155555555555555555555555555555555");
        let expected = unhex::<16>("1b77b332b7aa3cf3cdaf89dea15b75ce");
        assert_eq!(key.tag([0x33; 16], 1, &frame).unwrap(), expected);
        key.verify([0x33; 16], 1, &frame, &expected).unwrap();
        for index in 0..frame.len() {
            let mut changed = frame;
            changed[index] ^= 1;
            assert!(key.verify([0x33; 16], 1, &changed, &expected).is_err());
        }
        assert!(key.verify([0x34; 16], 1, &frame, &expected).is_err());
        assert!(key.verify([0x33; 16], 2, &frame, &expected).is_err());
        assert!(key.verify([0x33; 16], 1, &frame, &expected[..15]).is_err());
        let mut changed = expected;
        changed[0] ^= 1;
        assert!(key.verify([0x33; 16], 1, &frame, &changed).is_err());
    }
}
