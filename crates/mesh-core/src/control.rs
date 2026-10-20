//! Deterministic signed CONTROL encoding, bounded freshness and replay handling.
use crate::identity::{Identity, Trust};
use crate::{EpochId, Error, NodeId, PathId, Result, random};
use std::collections::BTreeMap;

pub use mesh_wire::envelope::{BODY_MIN, HEADER_LEN as HEADER, UDP_MAX};
pub const MAX_HOPS: usize = 8;
pub const MAX_CACHE: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub path: PathId,
    pub generation: u32,
    pub epoch: EpochId,
    pub source: NodeId,
    pub target: NodeId,
    pub hops: Vec<NodeId>,
    pub lease: u16,
}
impl Request {
    pub fn validate(&self) -> Result<()> {
        if self.path == [0; 16]
            || self.generation == 0
            || !(2..=MAX_HOPS).contains(&self.hops.len())
            || !(1..=600).contains(&self.lease)
            || self.hops.first() != Some(&self.source)
            || self.hops.last() != Some(&self.target)
            || self.hops.contains(&[0; 32])
        {
            return Err(Error::Invalid("BAD_PATH_REQUEST"));
        }
        for (i, n) in self.hops.iter().enumerate() {
            if self.hops[..i].contains(n) {
                return Err(Error::Invalid("PATH_LOOP"));
            }
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Payload {
    Signal {
        id: PathId,
        step: u8,
        noise: Vec<u8>,
    },
    SessionReady {
        id: PathId,
        epoch: EpochId,
    },
    Candidate {
        id: PathId,
        address: std::net::SocketAddr,
        expires: u64,
    },
    Probe {
        id: PathId,
        epoch: EpochId,
        challenge: [u8; 16],
    },
    ProbeAck {
        id: PathId,
        epoch: EpochId,
        challenge: [u8; 16],
    },
    Request(Request),
    Offer {
        path: PathId,
        index: u8,
        label: u16,
        downstream: NodeId,
        downstream_label: u16,
        generation: u32,
    },
    Commit {
        path: PathId,
        generation: u32,
    },
    Ready {
        path: PathId,
        generation: u32,
        lease: u16,
        request_id: PathId,
    },
    Abort {
        path: PathId,
        generation: u32,
        reason: u16,
    },
    Release {
        path: PathId,
        generation: u32,
    },
    Refresh {
        path: PathId,
        generation: u32,
        lease: u16,
    },
    Ack {
        id: PathId,
    },
    Error {
        id: PathId,
        reason: u16,
    },
}
impl Payload {
    pub fn code(&self) -> u8 {
        match self {
            Self::Signal { .. } => 1,
            Self::SessionReady { .. } => 2,
            Self::Candidate { .. } => 3,
            Self::Probe { .. } => 4,
            Self::ProbeAck { .. } => 5,
            Self::Request(_) => 6,
            Self::Offer { .. } => 7,
            Self::Commit { .. } => 8,
            Self::Ready { .. } => 9,
            Self::Abort { .. } => 10,
            Self::Release { .. } => 11,
            Self::Refresh { .. } => 12,
            Self::Ack { .. } => 15,
            Self::Error { .. } => 17,
        }
    }
    pub fn needs_ack(&self) -> bool {
        !matches!(self, Self::Ack { .. } | Self::ProbeAck { .. })
    }
    pub fn path(&self) -> Option<(PathId, u32)> {
        match self {
            Self::Request(r) => Some((r.path, r.generation)),
            Self::Offer {
                path, generation, ..
            }
            | Self::Commit { path, generation }
            | Self::Ready {
                path, generation, ..
            }
            | Self::Abort {
                path, generation, ..
            }
            | Self::Release { path, generation }
            | Self::Refresh {
                path, generation, ..
            } => Some((*path, *generation)),
            _ => None,
        }
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut b = Vec::new();
        match self {
            Self::Signal { id, step, noise } => {
                if !(1..=3).contains(step) || noise.len() > 512 {
                    return Err(Error::Invalid("BAD_SIGNAL"));
                }
                b.extend(id);
                b.push(*step);
                b.extend((noise.len() as u16).to_be_bytes());
                b.extend(noise);
            }
            Self::SessionReady { id, epoch } => {
                b.extend(id);
                b.extend(epoch);
            }
            Self::Candidate {
                id,
                address,
                expires,
            } => {
                b.extend(id);
                match address {
                    std::net::SocketAddr::V4(a) => {
                        b.push(1);
                        b.extend(a.ip().octets());
                        b.extend(a.port().to_be_bytes());
                    }
                    std::net::SocketAddr::V6(a) => {
                        b.push(2);
                        b.extend(a.ip().octets());
                        b.extend(a.port().to_be_bytes());
                        b.extend(a.scope_id().to_be_bytes());
                    }
                }
                b.extend(expires.to_be_bytes());
            }
            Self::Probe {
                id,
                epoch,
                challenge,
            }
            | Self::ProbeAck {
                id,
                epoch,
                challenge,
            } => {
                b.extend(id);
                b.extend(epoch);
                b.extend(challenge);
            }
            Self::Request(r) => {
                r.validate()?;
                b.extend(r.path);
                b.extend(r.generation.to_be_bytes());
                b.extend(r.epoch);
                b.extend(r.source);
                b.extend(r.target);
                b.push(r.hops.len() as u8);
                for hop in &r.hops {
                    b.extend(hop);
                }
                b.extend(r.lease.to_be_bytes());
                b.extend(0u16.to_be_bytes());
            }
            Self::Offer {
                path,
                index,
                label,
                downstream,
                downstream_label,
                generation,
            } => {
                if *label == 0 {
                    return Err(Error::Invalid("INVALID_LABEL"));
                }
                b.extend(path);
                b.push(*index);
                b.extend(label.to_be_bytes());
                b.extend(downstream);
                b.extend(downstream_label.to_be_bytes());
                b.extend(generation.to_be_bytes());
            }
            Self::Commit { path, generation } | Self::Release { path, generation } => {
                b.extend(path);
                b.extend(generation.to_be_bytes());
            }
            Self::Ready {
                path,
                generation,
                lease,
                request_id,
            } => {
                b.extend(path);
                b.extend(generation.to_be_bytes());
                b.extend(lease.to_be_bytes());
                b.extend(request_id);
            }
            Self::Abort {
                path,
                generation,
                reason,
            } => {
                b.extend(path);
                b.extend(generation.to_be_bytes());
                b.extend(reason.to_be_bytes());
            }
            Self::Refresh {
                path,
                generation,
                lease,
            } => {
                b.extend(path);
                b.extend(generation.to_be_bytes());
                b.extend(lease.to_be_bytes());
            }
            Self::Ack { id } => b.extend(id),
            Self::Error { id, reason } => {
                b.extend(id);
                b.extend(reason.to_be_bytes());
            }
        }
        Ok(b)
    }
    pub fn decode(code: u8, b: &[u8]) -> Result<Self> {
        let mut c = Cursor(b);
        let p = match code {
            1 => {
                let id = c.array()?;
                let step = c.u8()?;
                let n = c.u16()? as usize;
                if !(1..=3).contains(&step) || n > 512 {
                    return Err(Error::Invalid("BAD_SIGNAL"));
                }
                Self::Signal {
                    id,
                    step,
                    noise: c.take(n)?.to_vec(),
                }
            }
            2 => Self::SessionReady {
                id: c.array()?,
                epoch: c.array()?,
            },
            3 => {
                let id = c.array()?;
                let address = match c.u8()? {
                    1 => std::net::SocketAddr::from((
                        std::net::Ipv4Addr::from(c.array::<4>()?),
                        c.u16()?,
                    )),
                    2 => {
                        let ip = std::net::Ipv6Addr::from(c.array::<16>()?);
                        let port = c.u16()?;
                        let scope = c.u32()?;
                        std::net::SocketAddr::V6(std::net::SocketAddrV6::new(ip, port, 0, scope))
                    }
                    _ => return Err(Error::Invalid("BAD_TRANSPORT")),
                };
                Self::Candidate {
                    id,
                    address,
                    expires: c.u64()?,
                }
            }
            4 | 5 => {
                let id = c.array()?;
                let epoch = c.array()?;
                let challenge = c.array()?;
                if code == 4 {
                    Self::Probe {
                        id,
                        epoch,
                        challenge,
                    }
                } else {
                    Self::ProbeAck {
                        id,
                        epoch,
                        challenge,
                    }
                }
            }
            6 => {
                let path = c.array()?;
                let generation = c.u32()?;
                let epoch = c.array()?;
                let source = c.array()?;
                let target = c.array()?;
                let n = c.u8()? as usize;
                if !(2..=MAX_HOPS).contains(&n) {
                    return Err(Error::Invalid("BAD_HOPS"));
                }
                let mut hops = Vec::with_capacity(n);
                for _ in 0..n {
                    hops.push(c.array()?);
                }
                let lease = c.u16()?;
                if c.u16()? != 0 {
                    return Err(Error::Invalid("UNSUPPORTED_POLICY"));
                }
                let r = Request {
                    path,
                    generation,
                    epoch,
                    source,
                    target,
                    hops,
                    lease,
                };
                r.validate()?;
                Self::Request(r)
            }
            7 => Self::Offer {
                path: c.array()?,
                index: c.u8()?,
                label: c.u16()?,
                downstream: c.array()?,
                downstream_label: c.u16()?,
                generation: c.u32()?,
            },
            8 => Self::Commit {
                path: c.array()?,
                generation: c.u32()?,
            },
            9 => Self::Ready {
                path: c.array()?,
                generation: c.u32()?,
                lease: c.u16()?,
                request_id: c.array()?,
            },
            10 => Self::Abort {
                path: c.array()?,
                generation: c.u32()?,
                reason: c.u16()?,
            },
            11 => Self::Release {
                path: c.array()?,
                generation: c.u32()?,
            },
            12 => Self::Refresh {
                path: c.array()?,
                generation: c.u32()?,
                lease: c.u16()?,
            },
            15 => Self::Ack { id: c.array()? },
            17 => Self::Error {
                id: c.array()?,
                reason: c.u16()?,
            },
            _ => return Err(Error::Invalid("BAD_CONTROL_TYPE")),
        };
        if !c.0.is_empty() {
            return Err(Error::Invalid("TRAILING_BYTES"));
        }
        // Share encode-side semantic checks, including zero labels.
        p.encode()?;
        Ok(p)
    }
}

pub(crate) struct Cursor<'a>(pub &'a [u8]);
impl<'a> Cursor<'a> {
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.0.len() < n {
            return Err(Error::Invalid("BAD_LENGTH"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("size checked"))
    }
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
}

#[derive(Clone, Debug)]
pub struct Envelope {
    pub id: PathId,
    pub origin: NodeId,
    pub recipient: NodeId,
    pub sequence: u64,
    pub expires: u64,
    pub hop_limit: u8,
    pub payload: Payload,
}
pub struct ControlSender {
    // shortcut: sequence is in-memory for ephemeral lab identities; persist it before reusing durable identities.
    next: u64,
}
impl Default for ControlSender {
    fn default() -> Self {
        Self { next: 1 }
    }
}
impl ControlSender {
    pub fn encode(
        &mut self,
        identity: &Identity,
        network: [u8; 32],
        recipient: NodeId,
        payload: &Payload,
        now: u64,
    ) -> Result<Vec<u8>> {
        let id = random::<16>()?;
        let sequence = self.next;
        self.next = self
            .next
            .checked_add(1)
            .ok_or(Error::Invalid("SEQUENCE_EXHAUSTED"))?;
        encode(identity, network, recipient, payload, now, id, sequence)
    }
}
fn encode(
    identity: &Identity,
    network: [u8; 32],
    recipient: NodeId,
    payload: &Payload,
    now: u64,
    id: PathId,
    sequence: u64,
) -> Result<Vec<u8>> {
    let announce = matches!(payload.code(), 13 | 14 | 16);
    if announce != (recipient == [0; 32]) {
        return Err(Error::Invalid("BAD_CONTROL_RECIPIENT"));
    }
    let p = payload.encode()?;
    let body_len = BODY_MIN + p.len();
    if HEADER + body_len > UDP_MAX {
        return Err(Error::Invalid("CONTROL_TOO_LARGE"));
    }
    let mut out = b"MCTL".to_vec();
    out.extend([1, payload.code(), 8]);
    out.extend((body_len as u16).to_be_bytes());
    out.extend(id);
    out.extend(network);
    out.extend(identity.public());
    out.extend(recipient);
    out.extend(sequence.to_be_bytes());
    out.extend(now.to_be_bytes());
    out.extend(now.saturating_add(60).to_be_bytes());
    out.extend((p.len() as u16).to_be_bytes());
    out.extend(p);
    let input = signature_input(&out)?;
    out.extend(identity.sign(&input));
    Ok(out)
}
fn signature_input(frame: &[u8]) -> Result<Vec<u8>> {
    if frame.len() < HEADER {
        return Err(Error::Invalid("BAD_LENGTH"));
    }
    let mut input = b"mesh-control-v1\0".to_vec();
    input.extend(&frame[4..6]);
    input.extend(&frame[9..25]);
    input.extend(&frame[25..]);
    Ok(input)
}
impl Envelope {
    pub fn decode(frame: &[u8], trust: &Trust, now: u64) -> Result<Self> {
        let parsed = mesh_wire::envelope::SignedFrame::decode(frame, UDP_MAX)?;
        if *parsed.network != trust.network {
            return Err(Error::Invalid("NETWORK_DENIED"));
        }
        if parsed.sequence == 0
            || parsed.expires <= now
            || parsed.issued > now.saturating_add(300)
            || parsed.expires <= parsed.issued
            || parsed.expires - parsed.issued > 300
        {
            return Err(Error::Invalid("EXPIRED_OR_BAD_SEQUENCE"));
        }
        let origin = trust.verify(
            *parsed.origin_public,
            &parsed.signature_input(),
            parsed.signature,
        )?;
        let payload = Payload::decode(parsed.header.message_type, parsed.payload)?;
        Ok(Self {
            id: parsed.header.message_id,
            origin,
            recipient: *parsed.recipient,
            sequence: parsed.sequence,
            expires: parsed.expires,
            hop_limit: parsed.header.hop_limit,
            payload,
        })
    }
    pub fn forward(frame: &[u8]) -> Result<Vec<u8>> {
        mesh_wire::envelope::SignedFrame::decode(frame, mesh_wire::envelope::STREAM_MAX)?;
        if frame[6] <= 1 {
            return Err(Error::Invalid("CONTROL_TTL"));
        }
        let mut out = frame.to_vec();
        out[6] -= 1;
        Ok(out)
    }
}

/// Live entries are never evicted to make space for new requests: fail closed at the bound.
#[derive(Default)]
pub struct ControlReplay {
    cache: BTreeMap<(NodeId, PathId), ([u8; 32], u64)>,
}
impl ControlReplay {
    /// A rejected semantic action must not poison a later correctly routed retry.
    pub fn forget(&mut self, e: &Envelope) {
        self.cache.remove(&(e.origin, e.id));
    }
    pub fn check(&mut self, e: &Envelope, frame: &[u8], now: u64) -> Result<bool> {
        if frame.len() < HEADER {
            return Err(Error::Invalid("BAD_LENGTH"));
        }
        self.cache.retain(|_, (_, expires)| *expires > now);
        let mut canonical = frame.to_vec();
        canonical[6] = 0;
        let digest = *blake3::hash(&canonical).as_bytes();
        let key = (e.origin, e.id);
        if let Some((old, _)) = self.cache.get(&key) {
            return if *old == digest {
                Ok(false)
            } else {
                Err(Error::Invalid("MESSAGE_ID_COLLISION"))
            };
        }
        if self.cache.len() >= MAX_CACHE {
            return Err(Error::Invalid("RESOURCE_LIMITED"));
        }
        self.cache.insert(key, (digest, e.expires));
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signed_roundtrip_mutation_and_idempotence() {
        let a = Identity::generate().unwrap();
        let mut t = Trust::new([1; 32]);
        t.add(a.public(), true, true);
        let p = Payload::Commit {
            path: [3; 16],
            generation: 7,
        };
        let frame = encode(&a, t.network, [2; 32], &p, 100, [4; 16], 1).unwrap();
        assert_eq!(&frame[..9], &[b'M', b'C', b'T', b'L', 1, 8, 8, 0, 206]);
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
        let mut trust = Trust::new([1; 32]);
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
            Err(Error::Invalid("MESSAGE_ID_COLLISION"))
        ));
        // The same ID becomes available only after its signed lifetime has ended.
        let fresh = encode(&a, trust.network, [2; 32], &payload, 161, [6; 16], 3).unwrap();
        let envelope = Envelope::decode(&fresh, &trust, 161).unwrap();
        assert!(replay.check(&envelope, &fresh, 161).unwrap());
    }

    #[test]
    fn every_payload_has_exact_encoding() {
        let r = Request {
            path: [1; 16],
            generation: 1,
            epoch: [2; 16],
            source: [3; 32],
            target: [4; 32],
            hops: vec![[3; 32], [4; 32]],
            lease: 60,
        };
        let payloads = vec![
            Payload::Signal {
                id: [1; 16],
                step: 1,
                noise: vec![2; 32],
            },
            Payload::SessionReady {
                id: [1; 16],
                epoch: [2; 16],
            },
            Payload::Candidate {
                id: [1; 16],
                address: "127.0.0.1:42".parse().unwrap(),
                expires: 100,
            },
            Payload::Candidate {
                id: [1; 16],
                address: "[::1]:42".parse().unwrap(),
                expires: 100,
            },
            Payload::Probe {
                id: [1; 16],
                epoch: [2; 16],
                challenge: [3; 16],
            },
            Payload::ProbeAck {
                id: [1; 16],
                epoch: [2; 16],
                challenge: [3; 16],
            },
            Payload::Request(r),
            Payload::Offer {
                path: [1; 16],
                index: 1,
                label: 42,
                downstream: [0; 32],
                downstream_label: 0,
                generation: 1,
            },
            Payload::Commit {
                path: [1; 16],
                generation: 1,
            },
            Payload::Ready {
                path: [1; 16],
                generation: 1,
                lease: 60,
                request_id: [2; 16],
            },
            Payload::Abort {
                path: [1; 16],
                generation: 1,
                reason: 2,
            },
            Payload::Release {
                path: [1; 16],
                generation: 1,
            },
            Payload::Refresh {
                path: [1; 16],
                generation: 1,
                lease: 60,
            },
            Payload::Ack { id: [1; 16] },
            Payload::Error {
                id: [1; 16],
                reason: 2,
            },
        ];
        for p in payloads {
            let b = p.encode().unwrap();
            assert_eq!(Payload::decode(p.code(), &b).unwrap(), p);
            for n in 0..b.len() {
                assert!(Payload::decode(p.code(), &b[..n]).is_err());
            }
            let mut long = b;
            long.push(0);
            assert!(Payload::decode(p.code(), &long).is_err());
        }
    }
}

#[cfg(test)]
mod envelope_vectors {
    use super::*;

    #[test]
    fn published_ack_signature_uses_exact_received_bytes() {
        let hex = "4d43544c010f0800cd000102030405060708090a0b0c0d0e0f111111111111111111111111111111111111111111111111111111111111111103a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b822222222222222222222222222222222222222222222222222222222222222220000000000000001000000006553f100000000006553f22c0013aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa000000daabe166e67c3835ff67d648ed6692c03b5289a06fc7cbd678615b8742c746dc8b4321339f4fdfe6e64c18b6d22f7bb71dd4ec2b9a08fd186930f84a5c8c0109";
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|n| u8::from_str_radix(&hex[n..n + 2], 16).unwrap())
            .collect();
        let frame = mesh_wire::envelope::SignedFrame::decode(&bytes, UDP_MAX).unwrap();
        assert_eq!(bytes.len(), 230);
        assert_eq!(frame.payload, [[0xaa; 16].as_slice(), &[0, 0, 0]].concat());
        let signer = Identity::fixture(std::array::from_fn(|i| i as u8), [0; 32], [0; 32]);
        assert_eq!(signer.public(), *frame.origin_public);
        assert_eq!(signer.sign(&frame.signature_input()), *frame.signature);
        let mut trust = Trust::new([0x11; 32]);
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
        let forwarded = mesh_wire::envelope::SignedFrame::decode(&forwarded, UDP_MAX).unwrap();
        assert_eq!(frame.signature_input(), forwarded.signature_input());
        for index in [5, 9, 25, 57, 89, 121, 129, 137, 147, 166] {
            let mut bad = bytes.clone();
            bad[index] ^= 1;
            if let Ok(bad) = mesh_wire::envelope::SignedFrame::decode(&bad, UDP_MAX) {
                assert!(
                    trust
                        .verify(*bad.origin_public, &bad.signature_input(), bad.signature)
                        .is_err()
                );
            }
        }
    }
}
