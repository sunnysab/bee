//! HopAuth primitives. Derivation alone does not authenticate a Neighbor.
use crate::replay::Replay;
use crate::{EpochId, Error, NetworkId, NodeId, PathId, Result, SessionError, SessionScope};
use bee_wire::{HOP_TAG_LEN, MIN_LEN};
use ctutils::CtEq;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::sync::Arc;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;
const FRAME_DOMAIN: &[u8] = b"mesh-hop-frame-v1\0";

enum FrameMacKey {
    // 每个方向只初始化一次固定前缀；逐帧克隆并追加路径、代次、epoch 和帧。
    RustCrypto(HmacSha256),
    #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
    AwsLc(Box<aws_lc_rs::hmac::Key>),
}

impl FrameMacKey {
    fn new(key: &[u8; 32], scope: SessionScope) -> Self {
        // 保留 SHA-NI 路径；AWS-LC 自行检查处理器并选择 AVX、SSSE3 或通用实现。
        #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
        if !std::is_x86_feature_detected!("sha") && std::is_x86_feature_detected!("avx") {
            use aws_lc_rs::hmac::{HMAC_SHA256, Key};
            return Self::AwsLc(Box::new(Key::new(HMAC_SHA256, key)));
        }
        Self::RustCrypto(mac(key, &[FRAME_DOMAIN, &scope.bytes()]))
    }
}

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
    #[cfg(target_os = "linux")]
    pub(crate) authorization: Option<crate::session::dco::Authorization>,
    frame_key: FrameMacKey,
    key: Zeroizing<[u8; 32]>,
    scope: SessionScope,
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
    derive_scoped(
        SessionScope::Member(network),
        initiator,
        responder,
        hash,
        contribution_i,
        contribution_r,
    )
}

pub(crate) fn derive_scoped(
    scope: SessionScope,
    initiator: NodeId,
    responder: NodeId,
    hash: &[u8; 32],
    contribution_i: &[u8; 32],
    contribution_r: &[u8; 32],
) -> Result<(HopKey, HopKey)> {
    let network = scope.bytes();
    if initiator == responder || initiator == [0; 32] || responder == [0; 32] {
        return Err(crate::DecodeError::InvalidValue {
            field: "hop peers",
            reason: "peer identities must be nonzero and distinct",
        }
        .into());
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
        HopKey::new(i_to_r, scope, epoch),
        HopKey::new(r_to_i, scope, epoch),
    ))
}

impl HopKey {
    fn new(key: Zeroizing<[u8; 32]>, scope: SessionScope, epoch: EpochId) -> Self {
        // Hmac 0.13 的内、外层摘要都用同一种 Core，另有一个分块缓冲区。
        fn require_zeroize<T: zeroize::ZeroizeOnDrop>() {}
        require_zeroize::<<Sha256 as hmac::EagerHash>::Core>();
        require_zeroize::<hmac::digest::block_api::Buffer<hmac::block_api::HmacCore<Sha256>>>();
        Self {
            #[cfg(target_os = "linux")]
            authorization: None,
            frame_key: FrameMacKey::new(&key, scope),
            key,
            scope,
            epoch,
        }
    }

    pub fn scope(&self) -> SessionScope {
        self.scope
    }
    pub fn epoch(&self) -> EpochId {
        self.epoch
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn append_kernel_key(&self, record: &mut Zeroizing<Vec<u8>>) {
        record.extend_from_slice(&self.key[..]);
    }

    fn frame_tag(&self, path: PathId, generation: u32, frame: &[u8]) -> Result<[u8; HOP_TAG_LEN]> {
        bee_wire::DataHeader::decode(frame)?;
        if frame.len() > u16::MAX as usize - HOP_TAG_LEN || path == [0; 16] || generation == 0 {
            return Err(crate::DecodeError::InvalidValue {
                field: "hop context",
                reason: "frame exceeds the length limit or path or generation is zero",
            }
            .into());
        }
        let parts = [
            path.as_slice(),
            &generation.to_be_bytes(),
            &self.epoch,
            frame,
        ];
        let tag = match &self.frame_key {
            FrameMacKey::RustCrypto(prefix) => {
                let mut mac = prefix.clone();
                for part in parts {
                    mac.update(part);
                }
                mac.finalize().into_bytes()[..HOP_TAG_LEN].try_into()
            }
            #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
            FrameMacKey::AwsLc(key) => {
                let mut mac = aws_lc_rs::hmac::Context::with_key(key);
                mac.update(FRAME_DOMAIN);
                mac.update(&self.scope.bytes());
                for part in parts {
                    mac.update(part);
                }
                mac.sign().as_ref()[..HOP_TAG_LEN].try_into()
            }
        };
        Ok(tag.expect("fixed size"))
    }

    /// 使用独立认证域验证一跳 PMTU 数据报，密钥方向与当前 epoch 保持一致。
    fn pmtu_mac(&self, authenticated: &[u8]) -> HmacSha256 {
        mac(
            &self.key,
            &[
                b"mesh-hop-pmtu-v1\0",
                &self.scope.bytes(),
                &self.epoch,
                authenticated,
            ],
        )
    }

    pub fn pmtu_tag(&self, authenticated: &[u8]) -> [u8; HOP_TAG_LEN] {
        let bytes = self.pmtu_mac(authenticated).finalize().into_bytes();
        bytes[..HOP_TAG_LEN].try_into().expect("fixed size")
    }

    pub fn verify_pmtu(&self, authenticated: &[u8], tag: &[u8]) -> Result<()> {
        if tag.len() != HOP_TAG_LEN {
            return Err(crate::DecodeError::length("hop tag", HOP_TAG_LEN, tag.len()).into());
        }
        self.pmtu_mac(authenticated)
            .verify_truncated_left(tag)
            .map_err(|_| Error::Invalid("BAD_HOP_MAC"))
    }

    /// Authenticates a multicast frame with a separate domain from unicast.
    /// The installed label supplies the plan/tree and its generation; callers
    /// must enforce the expected ingress and a separate replay window.
    pub fn tag_multicast(
        &self,
        frame_without_hop_tag: &[u8],
        plan: u64,
        tree: u8,
    ) -> Result<[u8; HOP_TAG_LEN]> {
        if plan == 0
            || tree >= 16
            || frame_without_hop_tag.len() + HOP_TAG_LEN > bee_wire::DATA_FRAME_MAX
        {
            return Err(Error::Multicast(crate::MulticastError::Decode(
                crate::DecodeError::InvalidValue {
                    field: "multicast hop context",
                    reason: "plan, tree, or frame limit out of range",
                },
            )));
        }
        // Structural validation expects the complete frame. Avoid allocating by
        // checking the fixed header and minimum protected content here.
        if frame_without_hop_tag.len() < bee_wire::multicast::OVERHEAD - HOP_TAG_LEN + 20
            || frame_without_hop_tag[0] != bee_wire::multicast::DATA_PREFIX
            || frame_without_hop_tag[1] == 0
            || frame_without_hop_tag[2..4] == [0, 0]
            || frame_without_hop_tag[4..8] == [0, 0, 0, 0]
        {
            return Err(Error::Multicast(crate::MulticastError::Decode(
                crate::DecodeError::InvalidValue {
                    field: "multicast frame",
                    reason: "malformed multicast data frame",
                },
            )));
        }
        let tag = mac(
            &self.key,
            &[
                b"mesh-hop-multicast-v1\0",
                &self.scope.bytes(),
                &self.epoch,
                &plan.to_be_bytes(),
                &[tree],
                frame_without_hop_tag,
            ],
        )
        .finalize()
        .into_bytes();
        Ok(tag[..HOP_TAG_LEN].try_into().expect("fixed tag"))
    }

    /// Verifies the trailing multicast HopTag in constant time.
    pub fn verify_multicast(&self, whole_frame: &[u8], plan: u64, tree: u8) -> Result<()> {
        let (frame, tag) = whole_frame
            .split_at_checked(whole_frame.len().saturating_sub(HOP_TAG_LEN))
            .ok_or_else(|| {
                Error::Multicast(crate::MulticastError::Decode(
                    crate::DecodeError::InvalidValue {
                        field: "multicast hop tag",
                        reason: "frame is shorter than the hop tag",
                    },
                ))
            })?;
        let expected = self.tag_multicast(frame, plan, tree)?;
        if expected.as_slice().ct_eq(tag).into() {
            Ok(())
        } else {
            Err(Error::Multicast(crate::MulticastError::HopAuthentication))
        }
    }

    /// Authenticates the entire DATA frame, excluding the HopTag itself.
    pub fn tag(&self, path: PathId, generation: u32, frame: &[u8]) -> Result<[u8; HOP_TAG_LEN]> {
        self.frame_tag(path, generation, frame)
    }

    /// Uses constant-time comparison for the left-truncated MAC.
    pub fn verify(&self, path: PathId, generation: u32, frame: &[u8], tag: &[u8]) -> Result<()> {
        if tag.len() != HOP_TAG_LEN {
            return Err(crate::DecodeError::length("hop tag", HOP_TAG_LEN, tag.len()).into());
        }
        let expected = self.frame_tag(path, generation, frame)?;
        if expected.as_slice().ct_eq(tag).into() {
            Ok(())
        } else {
            Err(Error::Invalid("BAD_HOP_MAC"))
        }
    }
}

/// One installed HOP_AUTH ingress Label: a fixed Path/Generation context, one
/// authenticated Neighbor key and its own replay window. Upper layers own ACL,
/// lease, ingress mode and source-tuple validation; this type never selects a
/// key or ingress mode per packet and is not an end-to-end Session.
pub struct IngressAuth {
    label: u16,
    path: PathId,
    generation: u32,
    key: Arc<HopKey>,
    replay: Replay,
}

impl IngressAuth {
    #[cfg(target_os = "linux")]
    pub(crate) fn relay_key(&self, windows: Option<&mut Vec<u8>>) -> Result<&HopKey> {
        if let Some(output) = windows {
            output.extend(self.label.to_be_bytes());
            self.replay.write_window(output);
        } else if !self.replay.unused() {
            return Err(Error::Invalid("DCO_REPLAY_IN_USE"));
        }
        Ok(&self.key)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn import_window(&mut self, bytes: &[u8]) -> Result<()> {
        self.replay.read_window(bytes)
    }

    /// Context and window are local signed-control configuration, never packet input.
    pub fn new(
        label: u16,
        path: PathId,
        generation: u32,
        key: Arc<HopKey>,
        window_bits: usize,
    ) -> Result<Self> {
        if label == 0 || path == [0; 16] || generation == 0 {
            return Err(crate::DecodeError::InvalidValue {
                field: "ingress context",
                reason: "label, path, and generation must be nonzero",
            }
            .into());
        }
        Ok(Self {
            label,
            path,
            generation,
            key,
            replay: Replay::new(window_bits)?,
        })
    }

    /// `&mut self` makes check/authenticate/commit one transaction, so callers
    /// that verify concurrently must hold a single lock across the whole call.
    /// Returns the DataFrame length, i.e. the wire length without its HopTag.
    pub fn verify(&mut self, wire: &[u8]) -> Result<usize> {
        self.verify_checked(wire, None)
    }

    pub(crate) fn verify_checked(
        &mut self,
        wire: &[u8],
        checked: Option<&crate::session::CheckedFrame>,
    ) -> Result<usize> {
        let (len, counter) = self.authenticate(wire, checked)?;
        if !self.replay.commit(counter) {
            return Err(Error::Session(SessionError::ReplayOrTooOld));
        }
        Ok(len)
    }

    /// Authenticate an unvalidated transport candidate without consuming this Label's replay.
    /// The caller must separately prove source reachability before normal DATA acceptance.
    pub fn preview(&self, wire: &[u8]) -> Result<usize> {
        let (len, counter) = self.authenticate(wire, None)?;
        if !self.replay.allows(counter) {
            return Err(Error::Session(SessionError::ReplayOrTooOld));
        }
        Ok(len)
    }

    fn authenticate(
        &self,
        wire: &[u8],
        checked: Option<&crate::session::CheckedFrame>,
    ) -> Result<(usize, u64)> {
        // 12B header + 16B E2E tag + 16B HopTag is the smallest HOP_AUTH frame.
        if !((MIN_LEN + HOP_TAG_LEN)..=u16::MAX as usize).contains(&wire.len()) {
            return Err(crate::DecodeError::OutOfRange {
                field: "hop frame length",
                actual: wire.len() as u64,
            }
            .into());
        }
        // The trailing HopTag belongs to this hop; everything before it is the DataFrame.
        let (frame, tag) = wire.split_at(wire.len() - HOP_TAG_LEN);
        // Decode rejects a wrong DATA prefix and TTL=0; the Label must be this binding's.
        let header = bee_wire::DataHeader::decode(frame)?;
        if header.label != self.label {
            return Err(Error::Invalid("BAD_INGRESS_LABEL"));
        }
        // Authenticate first: a forged Counter must not move the replay window.
        match checked.and_then(|c| c.hop_result(&self.key, self.path, self.generation, wire)) {
            Some(result) => result?,
            None => self.key.verify(self.path, self.generation, frame, tag)?,
        }
        Ok((frame.len(), header.counter))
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
    fn pmtu_mac_binds_bytes_direction_and_epoch() {
        let (forward, reverse) = derive(
            [0x11; 6],
            [0x22; 32],
            [0x33; 32],
            &[0xaa; 32],
            &[0x44; 32],
            &[0x55; 32],
        )
        .unwrap();
        let message = b"PMTU probe";
        let tag = forward.pmtu_tag(message);
        assert!(forward.verify_pmtu(message, &tag).is_ok());
        assert!(reverse.verify_pmtu(message, &tag).is_err());
        assert!(forward.verify_pmtu(b"PMTU altered", &tag).is_err());
        assert!(forward.verify_pmtu(message, &tag[..15]).is_err());
        let (new_epoch, _) = derive(
            [0x11; 6],
            [0x22; 32],
            [0x33; 32],
            &[0xab; 32],
            &[0x44; 32],
            &[0x55; 32],
        )
        .unwrap();
        assert!(new_epoch.verify_pmtu(message, &tag).is_err());
    }

    #[test]
    fn hkdf_matches_published_vector_and_separates_context() {
        let ci = std::array::from_fn(|i| i as u8);
        let cr = std::array::from_fn(|i| i as u8 + 32);
        let (forward, reverse) =
            derive([0x11; 6], [0x22; 32], [0x33; 32], &[0xaa; 32], &ci, &cr).unwrap();
        assert_eq!(
            *forward.key,
            unhex::<32>("42431081a94354a208211e34e26d279b0c455e4f233f91968bfe37718eaa0ec0")
        );
        assert_eq!(
            *reverse.key,
            unhex::<32>("f0c2b9a57cf1e212bcb6ef2ba9ea55e718816d6ca956853eeccfdb2b7b09fcfe")
        );
        for (network, peer, hash) in [
            ([0x12; 6], [0x33; 32], [0xaa; 32]),
            ([0x11; 6], [0x34; 32], [0xaa; 32]),
            ([0x11; 6], [0x33; 32], [0xab; 32]),
        ] {
            let (changed, _) = derive(network, [0x22; 32], peer, &hash, &ci, &cr).unwrap();
            assert_ne!(*changed.key, *forward.key);
        }
    }

    fn key_with_epoch(epoch: EpochId) -> Arc<HopKey> {
        Arc::new(HopKey::new(
            Zeroizing::new(std::array::from_fn(|i| i as u8)),
            SessionScope::Member([0x11; 6]),
            epoch,
        ))
    }

    fn data_frame(label: u16, counter: u64) -> Vec<u8> {
        let mut frame = vec![0x55; 32];
        frame[..12].copy_from_slice(
            &bee_wire::DataHeader {
                ttl: 8,
                label,
                counter,
            }
            .encode_prefix()
            .unwrap(),
        );
        frame[12..16].copy_from_slice(&[0xab, 0xcd, 0xef, 0x01]);
        frame
    }

    fn data_wire(key: &HopKey, label: u16, path: PathId, generation: u32, counter: u64) -> Vec<u8> {
        let mut wire = data_frame(label, counter);
        wire.extend(key.tag(path, generation, &wire).unwrap());
        wire
    }

    fn ingress_auth(label: u16, path: PathId, generation: u32, key: &Arc<HopKey>) -> IngressAuth {
        IngressAuth::new(label, path, generation, Arc::clone(key), 2048).unwrap()
    }

    #[test]
    fn candidate_preview_authenticates_appended_bytes_and_the_fixed_trailing_tag() {
        let key = key_with_epoch([0x44; 16]);
        let wire = data_wire(&key, 100, [0x33; 16], 1, 7);
        let mut auth = ingress_auth(100, [0x33; 16], 1, &key);
        for extra in [1, 16, 256] {
            let mut padded = wire.clone();
            padded.extend(vec![0x77; extra]);
            assert!(matches!(
                auth.preview(&padded),
                Err(Error::Invalid("BAD_HOP_MAC"))
            ));
        }
        let mut reused_tag = wire.clone();
        reused_tag.extend([0u8; 16]);
        reused_tag.extend_from_slice(&wire[wire.len() - 16..]);
        assert!(matches!(
            auth.preview(&reused_tag),
            Err(Error::Invalid("BAD_HOP_MAC"))
        ));
        assert!(
            auth.verify(&wire).is_ok(),
            "invalid tails must not poison the replay window"
        );
    }

    #[test]
    fn candidate_preview_never_consumes_replay_or_changes_input() {
        let key = key_with_epoch([0x44; 16]);
        let wire = data_wire(&key, 100, [0x33; 16], 1, 7);
        let mut auth = ingress_auth(100, [0x33; 16], 1, &key);
        let original = wire.clone();
        assert_eq!(auth.preview(&wire).unwrap(), wire.len() - 16);
        assert_eq!(auth.preview(&wire).unwrap(), wire.len() - 16);
        let mut forged = wire.clone();
        forged[4..12].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(auth.preview(&forged).is_err());
        assert!(auth.verify(&wire).is_ok());
        assert!(matches!(
            auth.preview(&wire),
            Err(Error::Session(SessionError::ReplayOrTooOld))
        ));
        assert_eq!(wire, original);
    }

    #[test]
    fn ingress_auth_accepts_fixed_vector_once_and_tolerates_gaps() {
        let key = key_with_epoch([0x44; 16]);
        let path = [0x33; 16];
        let mut auth = ingress_auth(100, path, 1, &key);
        let first = data_wire(&key, 100, path, 1, 1);
        // Published fixed vector: 32B DataFrame plus its 16B HopTag.
        let mut published = Vec::new();
        published.extend(unhex::<32>(
            "110800640000000000000001abcdef0155555555555555555555555555555555",
        ));
        published.extend(unhex::<16>("d9d1b17b9844d0e67f54b10996dab609"));
        assert_eq!(first, published);
        assert_eq!(auth.verify(&first).unwrap(), 32);
        assert!(auth.verify(&first).is_err());
        for counter in [2, 3, 100_000] {
            assert_eq!(
                auth.verify(&data_wire(&key, 100, path, 1, counter))
                    .unwrap(),
                32
            );
        }
        assert!(auth.verify(&data_wire(&key, 100, path, 1, 1)).is_err());
        // Window is local: 2048 bits, so anything older than the highest - 2048 is gone.
        assert!(
            auth.verify(&data_wire(&key, 100, path, 1, 100_000 - 2048))
                .is_err()
        );
        assert!(
            auth.verify(&data_wire(&key, 100, path, 1, 100_000 - 2047))
                .is_ok()
        );
    }

    #[test]
    fn forged_mac_never_moves_the_window() {
        let key = key_with_epoch([0x44; 16]);
        let path = [0x33; 16];
        let mut auth = ingress_auth(100, path, 1, &key);
        let frame = data_wire(&key, 100, path, 1, 5);
        assert!(auth.verify(&frame).is_ok());
        let mut forged = data_wire(&key, 100, path, 1, 100_000);
        let last = forged.len() - 1;
        forged[last] ^= 1;
        assert!(auth.verify(&forged).is_err());
        let older = data_wire(&key, 100, path, 1, 4);
        assert!(auth.verify(&older).is_ok());
        assert!(auth.verify(&older).is_err());
        assert!(auth.verify(&data_wire(&key, 100, path, 1, 100_000)).is_ok());
    }

    #[test]
    fn ingress_context_and_tampered_bytes_are_rejected() {
        let key = key_with_epoch([0x44; 16]);
        let other_epoch = key_with_epoch([0x45; 16]);
        let path = [0x33; 16];
        let mut auth = ingress_auth(100, path, 1, &key);
        let good = data_wire(&key, 100, path, 1, 1);
        for byte in [0, 1, 2, 3, 4, 7, 11, 12, 16, 31, 32, 47] {
            let mut bad = good.clone();
            bad[byte] ^= 1;
            assert!(auth.verify(&bad).is_err(), "byte {byte}");
        }
        for bad in [
            data_wire(&key, 100, [0x34; 16], 1, 2),
            data_wire(&key, 100, path, 2, 2),
            data_wire(&other_epoch, 100, path, 1, 2),
        ] {
            assert!(auth.verify(&bad).is_err());
        }
        assert!(auth.verify(&good[..43]).is_err());
        assert!(auth.verify(&[0u8; 44]).is_err());
        let mut oversized = good.clone();
        oversized.resize(65_536, 0);
        assert!(auth.verify(&oversized).is_err());
        assert_eq!(auth.verify(&good).unwrap(), 32);
        assert!(IngressAuth::new(0, path, 1, Arc::clone(&key), 2048).is_err());
        assert!(IngressAuth::new(100, [0; 16], 1, Arc::clone(&key), 2048).is_err());
        assert!(IngressAuth::new(100, path, 0, Arc::clone(&key), 2048).is_err());
        assert!(IngressAuth::new(100, path, 1, Arc::clone(&key), 32).is_err());
    }

    #[test]
    fn ingress_accepts_exact_frame_size_limits() {
        let key = key_with_epoch([0x44; 16]);
        let path = [0x33; 16];
        let mut auth = ingress_auth(100, path, 1, &key);
        for (counter, length) in [(1, 28), (2, u16::MAX as usize - 16)] {
            let mut frame = vec![0x55; length];
            frame[..12].copy_from_slice(
                &bee_wire::DataHeader {
                    ttl: 1,
                    label: 100,
                    counter,
                }
                .encode_prefix()
                .unwrap(),
            );
            let tag = key.tag(path, 1, &frame).unwrap();
            let mut wire = frame.clone();
            wire.extend(tag);
            assert_eq!(auth.verify(&wire).unwrap(), length);
            assert_eq!(&wire[..length], frame);
        }
    }

    #[test]
    fn concurrent_verify_accepts_exactly_one_copy() {
        let key = key_with_epoch([0x44; 16]);
        let path = [0x33; 16];
        let auth = Arc::new(std::sync::Mutex::new(ingress_auth(100, path, 1, &key)));
        let wire = data_wire(&key, 100, path, 1, 7);
        let wire = wire.as_slice();
        let accepted = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..32)
                .map(|_| {
                    let auth = Arc::clone(&auth);
                    scope.spawn(move || auth.lock().unwrap().verify(wire).is_ok())
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .filter(|ok| *ok)
                .count()
        });
        assert_eq!(accepted, 1);
    }

    #[test]
    fn relay_swaps_hop_context_without_touching_end_to_end_bytes() {
        let network = [1; 6];
        let (ar_forward, ar_reverse) = derive(
            network,
            [0x22; 32],
            [0x33; 32],
            &[0xa1; 32],
            &[1; 32],
            &[2; 32],
        )
        .unwrap();
        let (rb_forward, _) = derive(
            network,
            [0x33; 32],
            [0x44; 32],
            &[0xb2; 32],
            &[3; 32],
            &[4; 32],
        )
        .unwrap();
        let ar_key = Arc::new(ar_forward);
        let rb_key = Arc::new(rb_forward);
        let path = [0x51; 16];
        let mut r_ingress = ingress_auth(100, path, 1, &ar_key);
        let mut b_ingress = ingress_auth(42, path, 1, &rb_key);
        let packet = crate::session::tests::ip();
        let (a, mut b) = crate::session::tests::pair();
        let e2e = a.encrypt(&packet, 100, 8, 0).unwrap();
        let mut wire = e2e.clone();
        wire.extend(ar_key.tag(path, 1, &e2e).unwrap());
        let inbound = r_ingress.verify(&wire).unwrap();
        assert_eq!(inbound, e2e.len());
        let mut forwarded = wire[..inbound].to_vec();
        forwarded[1] = 7;
        forwarded[3] = 42;
        // Counter, ciphertext and E2E tag stay byte-identical across the hop.
        assert_eq!(&forwarded[4..], &e2e[4..]);
        let mut out = forwarded.clone();
        out.extend(rb_key.tag(path, 1, &forwarded).unwrap());
        let delivered = b_ingress.verify(&out).unwrap();
        assert_eq!(delivered, forwarded.len());
        assert!(b_ingress.verify(&out).is_err());
        assert_eq!(b.decrypt(&out[..delivered]).unwrap(), packet);
        let reverse_key = Arc::new(ar_reverse);
        let mut wrong_direction = ingress_auth(100, path, 1, &reverse_key);
        assert!(wrong_direction.verify(&wire).is_err());
        let (_, mut unrelated) = crate::session::tests::pair();
        assert!(unrelated.decrypt(&out[..delivered]).is_err());
    }

    #[test]
    fn hop_tag_matches_published_vector_and_covers_every_byte() {
        let key = key_with_epoch([0x44; 16]);
        let frame = unhex::<32>("110800640000000000000001abcdef0155555555555555555555555555555555");
        let expected = unhex::<16>("d9d1b17b9844d0e67f54b10996dab609");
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
