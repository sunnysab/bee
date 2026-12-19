//! Deterministic signed CONTROL encoding, bounded freshness and replay handling.
use crate::identity::{Identity, Trust};
use crate::membership::MAX_MEMBERS;
use crate::{ControlStateError, Error, NetworkId, NodeId, PathError, PathId, Result, random};
use std::collections::{BTreeMap, BTreeSet};

pub use bee_wire::control::{Candidate, IngressMode, MAX_HOPS, Payload, Request, SessionMode};
pub use bee_wire::envelope::{BODY_MIN, HEADER_LEN as HEADER, STREAM_MAX, UDP_MAX};
use bee_wire::envelope::{CONTROL_OVERHEAD, SignedFrame};
pub const MAX_CACHE: usize = 4096;
/// Maximum number of seconds a signed CONTROL issue time may be ahead of local wall time.
pub const FUTURE_ISSUE_SKEW_SECS: u64 = 300;

#[derive(Clone, Debug)]
pub struct Envelope {
    pub id: PathId,
    pub origin: NodeId,
    pub recipient: NodeId,
    pub sequence: u64,
    pub issued: u64,
    pub expires: u64,
    pub hop_limit: u8,
    pub payload: Payload,
}
/// 控制帧的作用域字段固定 32 字节：短网络编号占前 6 字节，跨网对等会话占满 32 字节。
pub(crate) fn network_scope(network: NetworkId) -> [u8; 32] {
    let mut out = [0; 32];
    out[..6].copy_from_slice(&network);
    out
}
/// 同一份签名 UDP READY 内协商的能力，不能从其他会话继承。
pub struct MulticastReady {
    pub boot: [u8; 16],
    pub bench: bool,
    pub pmtu: Option<u16>,
}

pub struct ControlSender {
    // shortcut: sequence is in-memory for ephemeral lab identities; persist it before reusing durable identities.
    next: u64,
    end: u64,
}
impl Default for ControlSender {
    fn default() -> Self {
        Self {
            next: 1,
            end: u64::MAX,
        }
    }
}
impl ControlSender {
    /// An exclusive durable reservation supplied by the host; gaps are safe, reuse is not.
    pub fn with_sequence_range(range: std::ops::Range<u64>) -> Result<Self> {
        if range.start == 0 || range.start >= range.end {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "sequence reservation",
                reason: "range must be nonempty and start above zero",
            }));
        }
        Ok(Self {
            next: range.start,
            end: range.end,
        })
    }

    pub fn encode_guest(
        &mut self,
        identity: &Identity,
        network: crate::NetworkId,
        recipient: NodeId,
        payload: &Payload,
        admission: Option<&bee_wire::guest::Admission>,
        now: u64,
    ) -> Result<Vec<u8>> {
        if self.next >= self.end {
            return Err(Error::Store(crate::StoreError::SequenceExhausted));
        }
        let id = random::<16>()?;
        let sequence = self.next;
        self.next = self
            .next
            .checked_add(1)
            .ok_or(Error::Store(crate::StoreError::SequenceExhausted))?;
        crate::service::guest_control::encode(
            identity,
            network,
            recipient,
            payload,
            admission,
            now,
            (id, sequence),
        )
    }

    pub fn remaining(&self) -> u64 {
        self.end.saturating_sub(self.next)
    }

    pub fn encode(
        &mut self,
        identity: &Identity,
        network: NetworkId,
        recipient: NodeId,
        payload: &Payload,
        now: u64,
    ) -> Result<Vec<u8>> {
        self.encode_scoped(
            identity,
            network_scope(network),
            recipient,
            payload,
            now,
            UDP_MAX,
        )
    }

    pub fn encode_peering(
        &mut self,
        identity: &Identity,
        trust: &crate::peering::PeeringTrust,
        payload: &Payload,
        now: u64,
    ) -> Result<Vec<u8>> {
        if identity.id() != trust.local().1 {
            return Err(Error::Invalid("BAD_PEERING_CONTROL"));
        }
        if !matches!(
            payload,
            Payload::Signal {
                mode: SessionMode::Peering,
                ..
            } | Payload::PeeringReady { .. }
                | Payload::Probe { .. }
                | Payload::ProbeAck { .. }
        ) {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "peering control",
                reason: "payload is not permitted in peering scope",
            }));
        }
        let mut frame = self.encode_scoped(
            identity,
            trust.context().bytes(),
            trust.remote().1,
            payload,
            now,
            UDP_MAX,
        )?;
        frame[6] = 1;
        Ok(frame)
    }

    /// 跨网控制帧使用完整的会话上下文，不截短为网络编号。
    pub fn encode_context(
        &mut self,
        identity: &Identity,
        context: [u8; 32],
        recipient: NodeId,
        payload: &Payload,
        now: u64,
    ) -> Result<Vec<u8>> {
        let slot = self.next_id()?;
        let p = payload.encode()?;
        encode_body(
            identity,
            context,
            recipient,
            (payload.code(), &p),
            now,
            slot,
            UDP_MAX,
        )
    }

    /// 在签名控制信封中发送绑定到动态 peering 会话的跨网拓扑记录。
    pub fn encode_cross_link(
        &mut self,
        identity: &Identity,
        context: [u8; 32],
        recipient: NodeId,
        payload: &bee_wire::control::CrossLink<'_>,
        now: u64,
    ) -> Result<Vec<u8>> {
        let payload = bee_wire::control::encode_cross_link(payload)?;
        let slot = self.next_id()?;
        let mut frame = encode_body(
            identity,
            context,
            recipient,
            (bee_wire::control::CROSS_LINK_CODE, &payload),
            now,
            slot,
            UDP_MAX,
        )?;
        frame[6] = 1;
        Ok(frame)
    }

    pub fn encode_with_limit(
        &mut self,
        identity: &Identity,
        network: NetworkId,
        recipient: NodeId,
        payload: &Payload,
        now: u64,
        limit: usize,
    ) -> Result<Vec<u8>> {
        self.encode_scoped(
            identity,
            network_scope(network),
            recipient,
            payload,
            now,
            limit,
        )
    }

    /// 跨网对等会话用自己的 32 字节作用域代替短网络编号。
    fn encode_scoped(
        &mut self,
        identity: &Identity,
        scope: [u8; 32],
        recipient: NodeId,
        payload: &Payload,
        now: u64,
        limit: usize,
    ) -> Result<Vec<u8>> {
        let slot = self.next_id()?;
        let p = payload.encode()?;
        encode_body(
            identity,
            scope,
            recipient,
            (payload.code(), &p),
            now,
            slot,
            limit,
        )
    }

    /// `SESSION_READY` whose signature also covers the Bench capability TLV.
    /// Plain `encode` keeps producing the byte-identical legacy frame.
    pub fn encode_session_ready_with_bench(
        &mut self,
        identity: &Identity,
        network: NetworkId,
        recipient: NodeId,
        payload: &Payload,
        now: u64,
    ) -> Result<Vec<u8>> {
        self.encode_session_ready_with_bench_with_limit(
            identity, network, recipient, payload, now, UDP_MAX,
        )
    }

    pub fn encode_session_ready_with_bench_with_limit(
        &mut self,
        identity: &Identity,
        network: NetworkId,
        recipient: NodeId,
        payload: &Payload,
        now: u64,
        limit: usize,
    ) -> Result<Vec<u8>> {
        if !matches!(payload, Payload::SessionReady { .. }) {
            return Err(Error::ControlState(
                crate::ControlStateError::BenchReadyMismatch,
            ));
        }
        let p = payload.encode_session_ready_with_bench()?;
        let slot = self.next_id()?;
        encode_body(
            identity,
            network_scope(network),
            recipient,
            (payload.code(), &p),
            now,
            slot,
            limit,
        )
    }

    /// 使用签名覆盖邻居 SESSION_READY 中的 PMTU 能力。
    pub fn encode_session_ready_with_pmtu_with_limit(
        &mut self,
        identity: &Identity,
        network: NetworkId,
        recipient: NodeId,
        payload: &Payload,
        now: u64,
        limit: usize,
    ) -> Result<Vec<u8>> {
        let p = payload.encode_session_ready_with_pmtu(bee_wire::DATA_FRAME_MAX as u16)?;
        let slot = self.next_id()?;
        encode_body(
            identity,
            network_scope(network),
            recipient,
            (payload.code(), &p),
            now,
            slot,
            limit,
        )
    }

    /// 组播仅使用 UDP；把能力与握手身份放在同一签名范围内。
    pub fn encode_multicast_ready(
        &mut self,
        identity: &Identity,
        network: NetworkId,
        recipient: NodeId,
        payload: &Payload,
        now: u64,
        capabilities: MulticastReady,
    ) -> Result<Vec<u8>> {
        let limit = UDP_MAX;
        let p = payload.encode_session_ready_with_multicast(
            capabilities.boot,
            capabilities.bench,
            capabilities.pmtu,
        )?;
        let slot = self.next_id()?;
        encode_body(
            identity,
            network_scope(network),
            recipient,
            (payload.code(), &p),
            now,
            slot,
            limit,
        )
    }

    /// One sequence reservation and one random message id for either encoding.
    fn next_id(&mut self) -> Result<(PathId, u64)> {
        if self.next >= self.end {
            return Err(Error::Store(crate::StoreError::SequenceExhausted));
        }
        let id = random::<16>()?;
        let sequence = self.next;
        self.next = self
            .next
            .checked_add(1)
            .ok_or(Error::Store(crate::StoreError::SequenceExhausted))?;
        Ok((id, sequence))
    }
}
#[cfg(test)]
fn encode(
    identity: &Identity,
    network: NetworkId,
    recipient: NodeId,
    payload: &Payload,
    now: u64,
    id: PathId,
    sequence: u64,
) -> Result<Vec<u8>> {
    let p = payload.encode()?;
    encode_body(
        identity,
        network_scope(network),
        recipient,
        (payload.code(), &p),
        now,
        (id, sequence),
        UDP_MAX,
    )
}

/// Envelope framing over already encoded payload bytes; the signature covers them as given.
fn encode_body(
    identity: &Identity,
    network: [u8; 32],
    recipient: NodeId,
    (code, p): (u8, &[u8]),
    now: u64,
    slot: (PathId, u64),
    limit: usize,
) -> Result<Vec<u8>> {
    let (id, sequence) = slot;
    let announce = matches!(code, 13 | 14 | 16);
    if announce != (recipient == [0; 32]) {
        return Err(Error::Decode(crate::DecodeError::InvalidValue {
            field: "control recipient",
            reason: "recipient does not match message scope",
        }));
    }
    let multicast = code == bee_wire::control::multicast::MESSAGE_TYPE;
    let limit = if multicast {
        limit.min(UDP_MAX)
    } else {
        limit.min(STREAM_MAX)
    };
    if CONTROL_OVERHEAD + p.len() > limit {
        return Err(Error::ControlState(ControlStateError::TooLarge));
    }
    let body_len = BODY_MIN + p.len();
    let mut out = b"CTRL".to_vec();
    out.extend([1, code, if multicast { 1 } else { 8 }]);
    out.extend((body_len as u16).to_be_bytes());
    out.extend(id);
    out.extend(network);
    out.extend(identity.public());
    out.extend(recipient);
    out.extend(sequence.to_be_bytes());
    out.extend(now.to_be_bytes());
    // 组播是单跳周期声明，旧反馈不能长时间占用单播共享的重放记录。
    out.extend(
        now.saturating_add(if multicast { 5 } else { 60 })
            .to_be_bytes(),
    );
    out.extend((p.len() as u16).to_be_bytes());
    out.extend(p);
    let input = signature_input(&out)?;
    out.extend(identity.sign(&input));
    Ok(out)
}
fn signature_input(frame: &[u8]) -> Result<Vec<u8>> {
    if frame.len() < HEADER {
        return Err(crate::DecodeError::length("control frame header", HEADER, frame.len()).into());
    }
    let mut input = b"mesh-control-v1\0".to_vec();
    input.extend(&frame[4..6]);
    input.extend(&frame[9..25]);
    input.extend(&frame[25..]);
    Ok(input)
}
impl Envelope {
    /// Bench capability announced by the signed E2E `SESSION_READY` in `frame`.
    ///
    /// This is not an independent verification API. It is meant to be called
    /// inside the receive path that already ran `Envelope::decode(frame, trust,
    /// now)` on these exact bytes; it repeats the frame walk only to read the
    /// TLV out of the signed payload instead of a re-encoding. Callers must pass
    /// the same received bytes, and the fields re-read here must equal the
    /// verified envelope, otherwise `BENCH_READY_MISMATCH` is returned.
    /// Legacy senders and non-`SESSION_READY` messages report `false`.
    pub fn bench_supported(&self, frame: &[u8]) -> Result<bool> {
        self.bench_supported_with_limit(frame, UDP_MAX)
    }

    /// Reparse the same verified bytes with the same carrier limit as `decode_with_limit`.
    pub fn bench_supported_with_limit(&self, frame: &[u8], limit: usize) -> Result<bool> {
        if !matches!(self.payload, Payload::SessionReady { .. }) {
            return Ok(false);
        }
        let parsed = SignedFrame::decode(frame, limit)
            .map_err(|_| Error::ControlState(ControlStateError::BenchReadyMismatch))?;
        if parsed.header.message_id != self.id
            || parsed.header.message_type != 0x02
            || *parsed.recipient != self.recipient
            || parsed.sequence != self.sequence
            || parsed.issued != self.issued
            || parsed.expires != self.expires
            || crate::identity::node_id(parsed.origin_public) != self.origin
            || Payload::decode(parsed.header.message_type, parsed.payload)? != self.payload
        {
            return Err(Error::ControlState(ControlStateError::BenchReadyMismatch));
        }
        Ok(bee_wire::control::session_ready_has_bench(parsed.payload)?)
    }

    pub fn decode(frame: &[u8], trust: &Trust, now: u64) -> Result<Self> {
        Self::decode_with_limit(frame, trust, now, UDP_MAX)
    }

    pub fn decode_with_limit(frame: &[u8], trust: &Trust, now: u64, limit: usize) -> Result<Self> {
        let parsed = SignedFrame::decode(frame, limit)?;
        if *parsed.network != network_scope(trust.network) {
            return Err(Error::Path(PathError::NetworkDenied));
        }
        check_freshness(&parsed, now)?;
        let origin = trust.verify(
            *parsed.origin_public,
            &parsed.signature_input(),
            parsed.signature,
        )?;
        let payload = Payload::decode(parsed.header.message_type, parsed.payload)?;
        if matches!(
            payload,
            Payload::Signal {
                mode: SessionMode::Peering,
                ..
            }
        ) {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "control payload",
                reason: "peering payload is not permitted in member scope",
            }));
        }
        Ok(Self::from_signed(&parsed, origin, payload))
    }

    pub(crate) fn from_signed(parsed: &SignedFrame<'_>, origin: NodeId, payload: Payload) -> Self {
        Self {
            id: parsed.header.message_id,
            origin,
            recipient: *parsed.recipient,
            sequence: parsed.sequence,
            issued: parsed.issued,
            expires: parsed.expires,
            hop_limit: parsed.header.hop_limit,
            payload,
        }
    }
    pub fn forward(frame: &[u8]) -> Result<Vec<u8>> {
        SignedFrame::decode(frame, STREAM_MAX)?;
        if frame[6] <= 1 {
            return Err(Error::ControlState(ControlStateError::Ttl));
        }
        let mut out = frame.to_vec();
        out[6] -= 1;
        Ok(out)
    }
}

pub(crate) fn check_freshness(parsed: &SignedFrame<'_>, now: u64) -> Result<()> {
    if parsed.sequence == 0
        || parsed.expires <= now
        || parsed.issued > now.saturating_add(FUTURE_ISSUE_SKEW_SECS)
        || parsed.expires <= parsed.issued
        || parsed.expires - parsed.issued > 300
        || (parsed.header.message_type == bee_wire::control::multicast::MESSAGE_TYPE
            && (parsed.expires - parsed.issued > 5 || parsed.expires > now.saturating_add(6)))
    {
        return Err(Error::ControlState(ControlStateError::ExpiredOrBadSequence));
    }
    Ok(())
}

// First eight fingerprints per origin use the reserved pool. Any additional
// fingerprint uses the shared pool, even when most origins are idle.
const RESERVED_PER_ORIGIN: usize = 8;
const SHARED_REPLAY_SLOTS: usize = MAX_CACHE - MAX_MEMBERS * RESERVED_PER_ORIGIN;
type ReplayKey = (NodeId, PathId);

/// Expiry is ordered and based on a nondecreasing local wall-time floor.
/// No unexpired fingerprint is ever evicted under pressure.
#[derive(Default)]
pub struct ControlReplay {
    cache: BTreeMap<ReplayKey, ([u8; 32], u64)>,
    expiry: BTreeSet<(u64, ReplayKey)>,
    origins: BTreeMap<NodeId, usize>,
    shared: usize,
    wall_floor: u64,
}
impl ControlReplay {
    fn remove(&mut self, key: ReplayKey) {
        if let Some((_, expires)) = self.cache.remove(&key) {
            self.expiry.remove(&(expires, key));
            let count = self.origins.get_mut(&key.0).expect("live replay origin");
            if *count > RESERVED_PER_ORIGIN {
                self.shared -= 1;
            }
            *count -= 1;
            if *count == 0 {
                self.origins.remove(&key.0);
            }
        }
    }

    /// A rejected semantic action must not poison a later correctly routed retry.
    pub fn forget(&mut self, e: &Envelope) {
        self.remove((e.origin, e.id));
    }
    pub fn check(&mut self, e: &Envelope, frame: &[u8], now: u64) -> Result<bool> {
        if frame.len() < HEADER {
            return Err(
                crate::DecodeError::length("control frame header", HEADER, frame.len()).into(),
            );
        }
        self.wall_floor = self.wall_floor.max(now);
        while let Some(&(expires, key)) = self.expiry.first() {
            if expires > self.wall_floor {
                break;
            }
            self.remove(key);
        }
        if e.expires <= self.wall_floor {
            return Err(Error::ControlState(ControlStateError::ExpiredOrBadSequence));
        }
        let mut hash = blake3::Hasher::new();
        hash.update(&frame[..6]);
        hash.update(&[0]); // Hop limit is mutable in flight.
        hash.update(&frame[7..]);
        let digest = *hash.finalize().as_bytes();
        let key = (e.origin, e.id);
        if let Some((old, _)) = self.cache.get(&key) {
            return if *old == digest {
                Ok(false)
            } else {
                Err(Error::ControlState(ControlStateError::MessageIdCollision))
            };
        }
        let count = self.origins.get(&e.origin).copied().unwrap_or(0);
        let uses_shared = count >= RESERVED_PER_ORIGIN;
        if (count == 0 && self.origins.len() >= MAX_MEMBERS)
            || (uses_shared && self.shared >= SHARED_REPLAY_SLOTS)
        {
            return Err(Error::Path(PathError::ResourceLimited));
        }
        self.cache.insert(key, (digest, e.expires));
        self.expiry.insert((e.expires, key));
        self.origins.insert(e.origin, count + 1);
        self.shared += usize::from(uses_shared);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signed_roundtrip_mutation_and_idempotence() {
        let a = Identity::generate().unwrap();
        let mut t = Trust::new([1; 6]);
        t.add(a.public(), true, true);
        let p = Payload::Commit {
            path: [3; 16],
            generation: 7,
        };
        let frame = encode(&a, t.network, [2; 32], &p, 100, [4; 16], 1).unwrap();
        assert_eq!(&frame[..9], b"CTRL\x01\x08\x08\0\xd0");
        assert_eq!(
            &frame[25 + 122..25 + 142],
            &[3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 0, 0, 0, 7]
        );
        let e = Envelope::decode(&frame, &t, 100).unwrap();
        assert_eq!(e.payload, p);
        let forwarded = Envelope::forward(&frame).unwrap();
        assert!(Envelope::decode(&forwarded, &t, 100).is_ok());
        for n in [4, 5, 9, 25, 57, 89, 121, 129, 137, 147, frame.len() - 1] {
            let mut bad = frame.clone();
            bad[n] ^= 1;
            assert!(Envelope::decode(&bad, &t, 100).is_err());
        }
        assert!(Envelope::decode(&frame, &t, 160).is_err());
        let mut cache = ControlReplay::default();
        assert!(cache.check(&e, &frame, 100).unwrap());
        assert!(!cache.check(&e, &forwarded, 100).unwrap());
        for n in 0..frame.len() {
            assert!(Envelope::decode(&frame[..n], &t, 100).is_err());
        }
    }
    #[test]
    fn rpc_reordering_is_not_limited_by_global_sequence() {
        let a = Identity::generate().unwrap();
        let mut trust = Trust::new([1; 6]);
        trust.add(a.public(), true, true);
        let payload = Payload::Commit {
            path: [3; 16],
            generation: 1,
        };
        let newest = encode(&a, trust.network, [2; 32], &payload, 100, [5; 16], 10000).unwrap();
        let older = encode(&a, trust.network, [2; 32], &payload, 100, [6; 16], 1).unwrap();
        let mut replay = ControlReplay::default();
        for frame in [&newest, &older] {
            let envelope = Envelope::decode(frame, &trust, 100).unwrap();
            assert!(replay.check(&envelope, frame, 100).unwrap());
            assert!(!replay.check(&envelope, frame, 100).unwrap());
        }
        let collision = encode(&a, trust.network, [2; 32], &payload, 100, [6; 16], 2).unwrap();
        let envelope = Envelope::decode(&collision, &trust, 100).unwrap();
        assert!(matches!(
            replay.check(&envelope, &collision, 100),
            Err(Error::ControlState(ControlStateError::MessageIdCollision))
        ));
        // The same ID becomes available only after its signed lifetime has ended.
        let fresh = encode(&a, trust.network, [2; 32], &payload, 161, [6; 16], 3).unwrap();
        let envelope = Envelope::decode(&fresh, &trust, 161).unwrap();
        assert!(replay.check(&envelope, &fresh, 161).unwrap());
    }
    #[test]
    fn forwarding_preserves_unknown_optional_tlv_bytes() {
        let signer = Identity::generate().unwrap();
        let mut trust = Trust::new([1; 6]);
        trust.add(signer.public(), true, true);
        let payload = Payload::Commit {
            path: [2; 16],
            generation: 1,
        };
        let mut frame = encode(&signer, trust.network, [3; 32], &payload, 100, [4; 16], 1).unwrap();
        frame.truncate(frame.len() - 64);
        let ext_offset = frame.len() - 2;
        frame[ext_offset..].copy_from_slice(&5u16.to_be_bytes());
        frame.extend([0, 1, 0, 1, 7]);
        let payload_len = (frame.len() - HEADER - 122) as u16;
        frame[HEADER + 120..HEADER + 122].copy_from_slice(&payload_len.to_be_bytes());
        frame[7..9].copy_from_slice(&(BODY_MIN as u16 + payload_len).to_be_bytes());
        frame.extend(signer.sign(&signature_input(&frame).unwrap()));
        assert_eq!(
            Envelope::decode(&frame, &trust, 100).unwrap().payload,
            payload
        );
        let forwarded = Envelope::forward(&frame).unwrap();
        assert_eq!(&frame[7..], &forwarded[7..]);
        assert_eq!(forwarded[6], 7);
        assert_eq!(
            Envelope::decode(&forwarded, &trust, 100).unwrap().payload,
            payload
        );
    }
    #[test]
    fn carriers_enforce_whole_frame_budgets_in_both_directions() {
        let identity = Identity::generate().unwrap();
        let mut trust = Trust::new([1; 6]);
        trust.add(identity.public(), true, true);
        let mut sender = ControlSender::default();
        for size in [UDP_MAX, UDP_MAX + 1, STREAM_MAX] {
            let payload = Payload::Signal {
                ticket: None,
                mode: SessionMode::EndToEnd,
                id: [1; 16],
                step: 1,
                cookie: [0; 16],
                noise: vec![0; size - CONTROL_OVERHEAD - 42],
            };
            assert!(
                sender
                    .encode_with_limit(&identity, trust.network, [2; 32], &payload, 100, size - 1)
                    .is_err()
            );
            let frame = sender
                .encode_with_limit(&identity, trust.network, [2; 32], &payload, 100, size)
                .unwrap();
            assert_eq!(frame.len(), size);
            assert_eq!(
                Envelope::decode(&frame, &trust, 100).is_ok(),
                size == UDP_MAX
            );
            assert!(Envelope::decode_with_limit(&frame, &trust, 100, size - 1).is_err());
            let forwarded = Envelope::forward(&frame).unwrap();
            assert_eq!(
                Envelope::decode_with_limit(&forwarded, &trust, 100, STREAM_MAX)
                    .unwrap()
                    .payload,
                payload
            );
            assert_eq!(&frame[7..], &forwarded[7..]);
        }
        assert!(
            encode_body(
                &identity,
                network_scope(trust.network),
                [2; 32],
                (1, &vec![0; STREAM_MAX - CONTROL_OVERHEAD + 1]),
                100,
                ([1; 16], 1),
                usize::MAX,
            )
            .is_err()
        );
    }

    #[test]
    fn bench_reparse_uses_the_carrier_limit_and_signed_bytes() {
        let identity = Identity::generate().unwrap();
        let mut trust = Trust::new([1; 6]);
        trust.add(identity.public(), true, true);
        let payload = Payload::SessionReady {
            id: [1; 16],
            epoch: [2; 16],
            hash: [3; 32],
            data_version: 1,
            control_version: 1,
            fragmentation: false,
        };
        let mut sender = ControlSender::default();
        let frame = sender
            .encode_session_ready_with_bench_with_limit(
                &identity,
                trust.network,
                [2; 32],
                &payload,
                100,
                STREAM_MAX,
            )
            .unwrap();
        let mut p = payload.encode_session_ready_with_bench().unwrap();
        let ext_len = u16::from_be_bytes([p[66], p[67]]) as usize;
        let extra_len = UDP_MAX + 1 - CONTROL_OVERHEAD - p.len() - 4;
        p[66..68].copy_from_slice(&((ext_len + 4 + extra_len) as u16).to_be_bytes());
        p.extend(0x1000u16.to_be_bytes());
        p.extend((extra_len as u16).to_be_bytes());
        p.resize(UDP_MAX + 1 - CONTROL_OVERHEAD, 0);
        let large = encode_body(
            &identity,
            network_scope(trust.network),
            [2; 32],
            (payload.code(), &p),
            100,
            ([4; 16], 2),
            STREAM_MAX,
        )
        .unwrap();
        let e = Envelope::decode_with_limit(&large, &trust, 100, STREAM_MAX).unwrap();
        assert!(e.bench_supported(&large).is_err());
        assert!(e.bench_supported_with_limit(&large, STREAM_MAX).unwrap());
        assert!(e.bench_supported_with_limit(&frame, STREAM_MAX).is_err());
    }

    #[test]
    fn signed_ready_pmtu_capability_rejects_tampering() {
        let identity = Identity::generate().unwrap();
        let mut trust = Trust::new([1; 6]);
        trust.add(identity.public(), true, true);
        let payload = Payload::SessionReady {
            id: [1; 16],
            epoch: [2; 16],
            hash: [3; 32],
            data_version: 1,
            control_version: 1,
            fragmentation: false,
        };
        let mut sender = ControlSender::default();
        let frame = sender
            .encode_session_ready_with_pmtu_with_limit(
                &identity,
                trust.network,
                [2; 32],
                &payload,
                100,
                UDP_MAX,
            )
            .unwrap();
        let envelope = Envelope::decode(&frame, &trust, 100).unwrap();
        assert_eq!(envelope.payload, payload);
        let signed = SignedFrame::decode(&frame, UDP_MAX).unwrap();
        assert_eq!(
            bee_wire::control::session_ready_pmtu(signed.payload).unwrap(),
            Some(1472)
        );
        let position = signed.payload.as_ptr() as usize - frame.as_ptr() as usize + 66 + 2 + 4;
        let mut tampered = frame.clone();
        tampered[position..position + 2].copy_from_slice(&1400u16.to_be_bytes());
        assert!(Envelope::decode(&tampered, &trust, 100).is_err());
    }

    #[test]
    fn replay_pressure_preserves_other_origins_reservations_and_expiry_floor() {
        let mut replay = ControlReplay::default();
        let mut e = Envelope {
            id: [0; 16],
            origin: [1; 32],
            recipient: [3; 32],
            sequence: 1,
            issued: 100,
            expires: 160,
            hop_limit: 8,
            payload: Payload::Ack {
                id: [4; 16],
                stage: 0,
            },
        };
        let frame = [0; HEADER];
        for n in 0..RESERVED_PER_ORIGIN + SHARED_REPLAY_SLOTS {
            e.id = (n as u128).to_be_bytes();
            assert!(replay.check(&e, &frame, 100).unwrap());
        }
        let mut fresh = e.clone();
        fresh.id = [0xff; 16];
        assert!(matches!(
            replay.check(&fresh, &frame, 100),
            Err(Error::Path(PathError::ResourceLimited))
        ));
        assert!(!replay.check(&e, &frame, 100).unwrap());
        replay.forget(&e);
        assert!(replay.check(&fresh, &frame, 101).unwrap());
        for n in 1..MAX_MEMBERS {
            e.origin[..8].copy_from_slice(&(n as u64).to_be_bytes());
            for id in 0..RESERVED_PER_ORIGIN {
                e.id = (id as u128).to_be_bytes();
                assert!(replay.check(&e, &frame, 100).unwrap());
            }
        }
        assert_eq!(replay.cache.len(), MAX_CACHE);
        assert!(replay.check(&e, &frame, 160).is_err());
        assert!(replay.cache.is_empty());
        assert!(replay.check(&e, &frame, 159).is_err());
        e.expires = 161;
        assert!(replay.check(&e, &frame, 159).unwrap());
    }

    #[test]
    fn udp_limit_is_checked_by_signed_envelope_before_length_encoding() {
        let identity = Identity::generate().unwrap();
        let exact = Payload::Signal {
            ticket: None,
            mode: bee_wire::control::SessionMode::EndToEnd,
            id: [1; 16],
            step: 1,
            cookie: [0; 16],
            noise: vec![0; 947],
        };
        assert_eq!(exact.encode().unwrap().len(), 989);
        assert_eq!(
            ControlSender::default()
                .encode(&identity, [1; 6], [2; 32], &exact, 100)
                .unwrap()
                .len(),
            UDP_MAX
        );
        let oversized = Payload::Signal {
            ticket: None,
            mode: bee_wire::control::SessionMode::EndToEnd,
            id: [1; 16],
            step: 1,
            cookie: [0; 16],
            noise: vec![0; 948],
        };
        assert!(matches!(
            ControlSender::default().encode(&identity, [1; 6], [2; 32], &oversized, 100),
            Err(Error::ControlState(ControlStateError::TooLarge))
        ));
    }
}

#[cfg(test)]
mod envelope_vectors {
    use super::*;

    #[test]
    fn published_ack_signature_uses_exact_received_bytes() {
        let hex = "4354524c010f0800cd000102030405060708090a0b0c0d0e0f111111111111000000000000000000000000000000000000000000000000000003a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b822222222222222222222222222222222222222222222222222222222222222220000000000000001000000006553f100000000006553f22c0013aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0000001a66180c83c1cd7a323884e7b689939cb44de84cb0c7e4ab695147e377d4501cb10756ac1fe6ee3bd320875019a181df964b02734bd065b164609565e2f2f705";
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|n| u8::from_str_radix(&hex[n..n + 2], 16).unwrap())
            .collect();
        let frame = bee_wire::envelope::SignedFrame::decode(&bytes, UDP_MAX).unwrap();
        assert_eq!(bytes.len(), 230);
        let decoded = Envelope::decode(
            &bytes,
            &{
                let mut trust = Trust::new([0x11; 6]);
                trust.add(
                    Identity::fixture(std::array::from_fn(|i| i as u8), [0; 32], [0; 32]).public(),
                    true,
                    true,
                );
                trust
            },
            1_700_000_000,
        )
        .unwrap();
        assert_eq!(
            decoded.payload,
            Payload::Ack {
                id: [0xaa; 16],
                stage: 0
            }
        );
        assert_eq!(frame.payload, [[0xaa; 16].as_slice(), &[0, 0, 0]].concat());
        let signer = Identity::fixture(std::array::from_fn(|i| i as u8), [0; 32], [0; 32]);
        assert_eq!(signer.public(), *frame.origin_public);
        assert_eq!(signer.sign(&frame.signature_input()), *frame.signature);
        let mut trust = Trust::new([0x11; 6]);
        trust.add(signer.public(), true, true);
        trust
            .verify(
                *frame.origin_public,
                &frame.signature_input(),
                frame.signature,
            )
            .unwrap();
        let mut forwarded = bytes.clone();
        forwarded[6] -= 1;
        let forwarded = bee_wire::envelope::SignedFrame::decode(&forwarded, UDP_MAX).unwrap();
        assert_eq!(frame.signature_input(), forwarded.signature_input());
        for index in [5, 9, 25, 57, 89, 121, 129, 137, 147, 166] {
            let mut bad = bytes.clone();
            bad[index] ^= 1;
            if let Ok(bad) = bee_wire::envelope::SignedFrame::decode(&bad, UDP_MAX) {
                assert!(
                    trust
                        .verify(*bad.origin_public, &bad.signature_input(), bad.signature)
                        .is_err()
                );
            }
        }
    }
}

#[cfg(test)]
mod binding_signature_tests {
    use super::*;

    fn assert_signed_mutation_rejected(payload: Payload, mutate: impl FnOnce(&mut [u8])) {
        let signer = Identity::generate().unwrap();
        let mut trust = Trust::new([1; 6]);
        trust.add(signer.public(), true, true);
        let mut frame = ControlSender::default()
            .encode(&signer, trust.network, [2; 32], &payload, 100)
            .unwrap();
        assert!(Envelope::decode(&frame, &trust, 100).is_ok());
        mutate(&mut frame);
        assert!(Envelope::decode(&frame, &trust, 100).is_err());
    }

    #[test]
    fn changing_signed_session_mode_invalidates_signature() {
        let payload = Payload::Signal {
            ticket: None,
            mode: SessionMode::EndToEnd,
            id: [3; 16],
            step: 1,
            cookie: [0; 16],
            noise: vec![1; 32],
        };
        assert_signed_mutation_rejected(payload, |frame| {
            let mode = frame.len() - 65;
            frame[mode] = SessionMode::NeighborAuth as u8;
        });
    }

    #[test]
    fn changing_signed_offer_epoch_invalidates_signature() {
        let payload = Payload::Offer {
            ingress: IngressMode::HopAuth { epoch: [9; 16] },
            path: [3; 16],
            index: 1,
            label: 42,
            downstream: [0; 32],
            downstream_label: 0,
            generation: 1,
            action: 1,
            lease: 60,
            capacity: None,
        };
        assert_signed_mutation_rejected(payload, |frame| {
            let epoch = frame.len() - 64 - 16;
            frame[epoch] ^= 1;
        });
    }
}

#[cfg(test)]
mod sequence_range_tests {
    use super::*;
    #[test]
    fn a_reserved_range_is_monotonic_and_never_wraps_or_refills_itself() {
        let identity = Identity::generate().unwrap();
        let mut trust = Trust::new([1; 6]);
        trust.add(identity.public(), true, true);
        let payload = Payload::Commit {
            path: [3; 16],
            generation: 1,
        };
        let mut sender = ControlSender::with_sequence_range(10..12).unwrap();
        for sequence in [10, 11] {
            let frame = sender
                .encode(&identity, trust.network, [2; 32], &payload, 100)
                .unwrap();
            assert_eq!(
                Envelope::decode(&frame, &trust, 100).unwrap().sequence,
                sequence
            );
        }
        assert_eq!(sender.remaining(), 0);
        assert!(matches!(
            sender.encode(&identity, trust.network, [2; 32], &payload, 100),
            Err(Error::Store(crate::StoreError::SequenceExhausted))
        ));
        assert!(ControlSender::with_sequence_range(0..1).is_err());
        assert!(ControlSender::with_sequence_range(1..1).is_err());
        let mut exhausted = ControlSender::with_sequence_range((u64::MAX - 1)..u64::MAX).unwrap();
        assert!(
            exhausted
                .encode(&identity, trust.network, [2; 32], &payload, 100)
                .is_ok()
        );
        assert!(
            exhausted
                .encode(&identity, trust.network, [2; 32], &payload, 100)
                .is_err()
        );
    }
}

#[cfg(test)]
mod punch_contract_tests {
    use super::*;

    #[test]
    fn punch_is_signed_unicast_replay_checked_and_forwardable_without_resigning() {
        let signer = Identity::fixture([1; 32], [0; 32], [0; 32]);
        let mut trust = Trust::new([7; 6]);
        trust.add(signer.public(), true, true);
        let payload = Payload::Punch {
            id: [2; 16],
            generation: 1,
            announcement: 3,
            expires: 124,
            phase: 0,
            drift_challenge: None,
            entries: vec![Candidate {
                id: 1,
                family: 4,
                transport: 1,
                kind: 1,
                priority: 100,
                port: 4567,
                ip: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 1],
            }],
        };
        let frame = encode(&signer, trust.network, [3; 32], &payload, 100, [4; 16], 5).unwrap();
        assert_eq!(frame.len(), 282);
        assert_eq!(frame[5], 0x15);
        let envelope = Envelope::decode(&frame, &trust, 100).unwrap();
        assert_eq!(envelope.payload, payload);
        let forwarded = Envelope::forward(&frame).unwrap();
        assert_eq!(
            Envelope::decode(&forwarded, &trust, 100).unwrap().origin,
            signer.id()
        );
        let mut replay = ControlReplay::default();
        assert!(replay.check(&envelope, &frame, 100).unwrap());
        assert!(!replay.check(&envelope, &frame, 100).unwrap());
        assert!(!replay.check(&envelope, &forwarded, 100).unwrap());
        assert!(encode(&signer, trust.network, [0; 32], &payload, 100, [4; 16], 5).is_err());
        assert!(Envelope::decode(&frame, &Trust::new(trust.network), 100).is_err());
        let mut other_network = Trust::new([8; 6]);
        other_network.add(signer.public(), true, true);
        assert!(Envelope::decode(&frame, &other_network, 100).is_err());
        assert!(Envelope::decode(&frame, &trust, 160).is_err());
        // Envelope fields, transaction, binding generation, announcement, expiry, phase and candidate.
        for offset in [25, 89, 146, 162, 170, 178, 186, 194, 214, frame.len() - 1] {
            let mut bad = frame.clone();
            bad[offset] ^= 1;
            assert!(
                Envelope::decode(&bad, &trust, 100).is_err(),
                "offset {offset}"
            );
        }
    }
}

#[cfg(test)]
mod autonomy_carrier_tests {
    use super::*;
    #[test]
    fn record_carrier_keeps_signed_unicast_and_udp_budget() {
        let identity = Identity::generate().unwrap();
        let mut trust = Trust::new([1; 6]);
        trust.add(identity.public(), false, false);
        let payload = Payload::Autonomy {
            record: vec![7; 800],
        };
        let mut sender = ControlSender::default();
        let frame = sender
            .encode(&identity, trust.network, [2; 32], &payload, 100)
            .unwrap();
        assert_eq!(frame.len(), 1015);
        assert_eq!(frame[5], 0x12);
        assert_eq!(HEADER, 25);
        assert_eq!(
            Envelope::decode(&frame, &trust, 100).unwrap().payload,
            payload
        );
        assert!(
            sender
                .encode(&identity, trust.network, [0; 32], &payload, 100)
                .is_err()
        );
        let mut tampered = frame;
        tampered[HEADER + 123] ^= 1;
        assert!(Envelope::decode(&tampered, &trust, 100).is_err());
    }
}

#[cfg(test)]
mod membership_carrier_tests {
    use super::*;
    #[test]
    fn membership_ticket_is_in_the_existing_signature_and_udp_budget() {
        let identity = Identity::generate().unwrap();
        let mut trust = Trust::new([1; 6]);
        trust.add(identity.public(), false, false);
        let mut sender = ControlSender::default();
        let mut payload = Payload::Signal {
            mode: SessionMode::NeighborAuth,
            id: [1; 16],
            step: 1,
            cookie: [0; 16],
            noise: vec![2; 780],
            ticket: Some(vec![3; crate::membership::TICKET_LEN]),
        };
        let frame = sender
            .encode(&identity, trust.network, [2; 32], &payload, 100)
            .unwrap();
        assert_eq!(frame.len(), 1200);
        assert_eq!(
            Envelope::decode(&frame, &trust, 100).unwrap().payload,
            payload
        );
        let mut tampered = frame;
        let last_ticket_byte = tampered.len() - 65;
        tampered[last_ticket_byte] ^= 1;
        assert!(Envelope::decode(&tampered, &trust, 100).is_err());
        if let Payload::Signal { noise, .. } = &mut payload {
            noise.push(2);
        }
        assert!(matches!(
            sender.encode(&identity, trust.network, [2; 32], &payload, 100),
            Err(Error::ControlState(ControlStateError::TooLarge))
        ));
    }
}
