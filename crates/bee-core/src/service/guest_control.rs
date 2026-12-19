//! Signed Guest-only CONTROL over a bounded reliable carrier, never member admission.
use crate::RpcFailure;
use crate::{
    Error, NetworkId, NodeId, PathId, Result,
    control::{Envelope, FUTURE_ISSUE_SKEW_SECS},
    identity::{Identity, node_id},
};
use bee_wire::{
    DATA_FRAME_MAX,
    control::Payload,
    envelope::{CONTROL_OVERHEAD, HEADER_LEN, SignedFrame},
    guest::Admission,
};
use ed25519_dalek::{Signature, VerifyingKey};
/// Whole signed frame limit for the Guest reliable carrier.
pub const FRAME_MAX: usize = DATA_FRAME_MAX;
fn allowed(payload: &Payload) -> bool {
    match payload {
        Payload::Signal {
            mode: bee_wire::control::SessionMode::Peering,
            ..
        } => false,
        Payload::Signal { ticket: None, .. }
        | Payload::SessionReady {
            fragmentation: false,
            ..
        }
        | Payload::Commit { .. }
        | Payload::Ready { .. }
        | Payload::Release { .. }
        | Payload::Abort { .. }
        | Payload::Ack { .. }
        | Payload::Error { .. } => true,
        Payload::Refresh { lease: 5, .. } => true,
        Payload::Request(request) => {
            request.hops.len() == 2
                && request.policy_hint == 0
                && request.frame_budget == DATA_FRAME_MAX as u16
        }
        Payload::Offer {
            ingress: bee_wire::control::IngressMode::HopAuth { .. },
            index: 1,
            action: 1,
            downstream,
            downstream_label: 0,
            ..
        } => *downstream == [0; 32],
        _ => false,
    }
}
/// The host must supply one durable sequence domain, shared with its other signed controls.
pub fn encode(
    identity: &Identity,
    network: NetworkId,
    recipient: NodeId,
    payload: &Payload,
    admission: Option<&Admission>,
    wall: u64,
    correlation: (PathId, u64),
) -> Result<Vec<u8>> {
    let (message, sequence) = correlation;
    if recipient == [0; 32]
        || recipient == identity.id()
        || message == [0; 16]
        || sequence == 0
        || network == [0; 6]
        || !allowed(payload)
    {
        return Err(Error::Guest(crate::GuestError::ControlContext));
    }
    let body = match (payload, admission) {
        (Payload::Signal { step: 1, .. }, Some(admission)) => {
            bee_wire::guest::encode_signal_with_limit(payload, admission, FRAME_MAX)?
        }
        (Payload::Signal { step: 1, .. }, None) => {
            return Err(Error::Guest(crate::GuestError::AdmissionRequired));
        }
        (_, None) => payload.encode()?,
        _ => return Err(Error::Guest(crate::GuestError::AdmissionPlacement)),
    };
    let len = CONTROL_OVERHEAD + body.len();
    if len > FRAME_MAX {
        return Err(Error::Guest(crate::GuestError::Decode(
            crate::DecodeError::OutOfRange {
                field: "control length",
                actual: 0,
            },
        )));
    }
    let header = bee_wire::envelope::Header {
        message_type: payload.code(),
        hop_limit: 1,
        body_len: (len - HEADER_LEN) as u16,
        message_id: message,
    }
    .encode()?;
    let mut out = header.to_vec();
    out.extend(crate::control::network_scope(network));
    out.extend(identity.public());
    out.extend(recipient);
    out.extend(sequence.to_be_bytes());
    out.extend(wall.to_be_bytes());
    out.extend(wall.saturating_add(60).to_be_bytes());
    out.extend((body.len() as u16).to_be_bytes());
    out.extend(body);
    let mut input = b"mesh-control-v1\0".to_vec();
    input.extend(&out[4..6]);
    input.extend(&out[9..]);
    out.extend(identity.sign(&input));
    Ok(out)
}
pub struct VerifiedInitial {
    pub(crate) network: NetworkId,
    pub(crate) envelope: Envelope,
    pub(crate) admission: Admission,
    pub(crate) frame: Vec<u8>,
}

impl VerifiedInitial {
    pub fn admission(&self) -> &Admission {
        &self.admission
    }
}

/// Verify the signed initial once, binding it to the bytes the link will replay-check.
pub fn verify_initial(
    frame: &[u8],
    network: NetworkId,
    expected_public: [u8; 32],
    recipient: NodeId,
    wall: u64,
    before_verify: impl FnOnce() -> Result<()>,
) -> Result<VerifiedInitial> {
    let (envelope, admission) = decode_if(
        frame,
        network,
        expected_public,
        recipient,
        wall,
        before_verify,
    )?;
    Ok(VerifiedInitial {
        network,
        envelope,
        admission: admission.ok_or(Error::Guest(crate::GuestError::AdmissionRequired))?,
        frame: frame.to_vec(),
    })
}

/// `expected_public` comes from verified Grant or a fixed-root Member proof, never a peer hint.
/// The host applies Cookie, source/prefix/signature budgets before this expensive operation.
pub fn decode(
    frame: &[u8],
    network: NetworkId,
    expected_public: [u8; 32],
    recipient: NodeId,
    wall: u64,
) -> Result<(Envelope, Option<Admission>)> {
    decode_if(frame, network, expected_public, recipient, wall, || Ok(()))
}

/// Charge work immediately before checking a structurally eligible signature.
pub fn decode_if(
    frame: &[u8],
    network: NetworkId,
    expected_public: [u8; 32],
    recipient: NodeId,
    wall: u64,
    before_verify: impl FnOnce() -> Result<()>,
) -> Result<(Envelope, Option<Admission>)> {
    let parsed = SignedFrame::decode(frame, FRAME_MAX)?;
    if *parsed.network != crate::control::network_scope(network)
        || *parsed.origin_public != expected_public
        || *parsed.recipient != recipient
        || recipient == [0; 32]
        || parsed.header.hop_limit != 1
        || parsed.header.message_id == [0; 16]
    {
        return Err(Error::Guest(crate::GuestError::ControlPeer));
    }
    if parsed.sequence == 0
        || parsed.expires <= wall
        || parsed.issued > wall.saturating_add(FUTURE_ISSUE_SKEW_SECS)
        || parsed.expires <= parsed.issued
        || parsed.expires - parsed.issued > 300
    {
        return Err(Error::ControlState(
            crate::ControlStateError::ExpiredOrBadSequence,
        ));
    }
    let key = VerifyingKey::from_bytes(&expected_public)
        .map_err(|_| Error::Rpc(RpcFailure::BadPublicKey))?;
    before_verify()?;
    key.verify_strict(
        &parsed.signature_input(),
        &Signature::from_bytes(parsed.signature),
    )
    .map_err(|_| Error::Rpc(RpcFailure::BadSignature))?;
    let (payload, admission) =
        if parsed.header.message_type == 1 && parsed.payload.get(16) == Some(&1) {
            let (payload, admission) =
                bee_wire::guest::decode_signal_with_limit(parsed.payload, FRAME_MAX)?;
            (payload, Some(admission))
        } else {
            (
                Payload::decode(parsed.header.message_type, parsed.payload)?,
                None,
            )
        };
    if !allowed(&payload) {
        return Err(Error::Guest(crate::GuestError::ControlNotAllowed));
    }
    Ok((
        Envelope {
            id: parsed.header.message_id,
            origin: node_id(&expected_public),
            recipient,
            sequence: parsed.sequence,
            issued: parsed.issued,
            expires: parsed.expires,
            hop_limit: 1,
            payload,
        },
        admission,
    ))
}

/// Isolated Noise credential pulls. Neither side receives a service session or Member trust.
pub mod refresh {
    use super::*;
    use crate::identity::{CERT_LEN, NOISE, Trust, verify_signature};
    use bee_wire::guest::refresh as wire;

    pub const LIFETIME: u64 = 30;
    const QUERY_BYTES: usize = 65;
    const REPLY_FIELDS: usize = 69;
    const REPLY_BYTES: usize = REPLY_FIELDS + 64;
    const NOISE_TAG: usize = 16;

    fn bad() -> Error {
        Error::Guest(crate::GuestError::Decode(
            crate::DecodeError::InvalidValue {
                field: "protocol",
                reason: "unknown credential protocol",
            },
        ))
    }

    #[derive(Clone, Copy)]
    pub struct Query {
        pub grant: [u8; 32],
        pub index: u8,
        pub known: [u8; 32],
    }

    impl Query {
        fn encode(self) -> [u8; QUERY_BYTES] {
            let mut out = [0; QUERY_BYTES];
            out[..32].copy_from_slice(&self.grant);
            out[32] = self.index;
            out[33..].copy_from_slice(&self.known);
            out
        }

        fn decode(raw: &[u8]) -> Result<Self> {
            if raw.len() != QUERY_BYTES || raw[..32] == [0; 32] || raw[32] >= 4 {
                return Err(bad());
            }
            Ok(Self {
                grant: raw[..32].try_into().expect("checked width"),
                index: raw[32],
                known: raw[33..].try_into().expect("checked width"),
            })
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    #[repr(u8)]
    pub enum Status {
        Current = 1,
        Unchanged = 2,
        Revoked = 3,
        GuestRevoked = 4,
    }

    impl Status {
        pub fn withdrawn(self) -> bool {
            matches!(self, Self::Revoked | Self::GuestRevoked)
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Reply {
        pub status: Status,
        pub issued: u64,
        pub expires: u64,
        pub version: [u64; 2],
        pub digest: [u8; 32],
        pub len: usize,
    }

    impl Reply {
        fn encode(self) -> Result<[u8; REPLY_FIELDS]> {
            let lifetime = self.expires.saturating_sub(self.issued);
            if !(1..=LIFETIME).contains(&lifetime)
                || self.version.contains(&0)
                || self.len > wire::MAX_BUNDLE
                || match self.status {
                    Status::Current => self.len == 0 || self.digest == [0; 32],
                    Status::Unchanged => self.len != 0 || self.digest == [0; 32],
                    Status::Revoked | Status::GuestRevoked => {
                        self.len != 0 || self.digest != [0; 32]
                    }
                }
            {
                return Err(bad());
            }
            let mut out = [0; REPLY_FIELDS];
            out[0] = self.status as u8;
            out[1..9].copy_from_slice(&self.issued.to_be_bytes());
            out[9..17].copy_from_slice(&self.expires.to_be_bytes());
            out[17..25].copy_from_slice(&self.version[0].to_be_bytes());
            out[25..33].copy_from_slice(&self.version[1].to_be_bytes());
            out[33..65].copy_from_slice(&self.digest);
            out[65..69].copy_from_slice(&(self.len as u32).to_be_bytes());
            Ok(out)
        }

        fn decode(raw: &[u8]) -> Result<Self> {
            if raw.len() != REPLY_FIELDS {
                return Err(bad());
            }
            let value = Self {
                status: match raw[0] {
                    1 => Status::Current,
                    2 => Status::Unchanged,
                    3 => Status::Revoked,
                    4 => Status::GuestRevoked,
                    _ => return Err(bad()),
                },
                issued: u64::from_be_bytes(raw[1..9].try_into().expect("checked width")),
                expires: u64::from_be_bytes(raw[9..17].try_into().expect("checked width")),
                version: [
                    u64::from_be_bytes(raw[17..25].try_into().expect("checked width")),
                    u64::from_be_bytes(raw[25..33].try_into().expect("checked width")),
                ],
                digest: raw[33..65].try_into().expect("checked width"),
                len: u32::from_be_bytes(raw[65..69].try_into().expect("checked width")) as usize,
            };
            value.encode()?;
            Ok(value)
        }
    }

    pub fn digest(proof: &[u8]) -> [u8; 32] {
        *blake3::hash(proof).as_bytes()
    }

    pub struct Handshake(snow::HandshakeState);

    impl Handshake {
        fn new(identity: &Identity, network: NetworkId, initiator: bool) -> Result<Self> {
            let mut prologue = b"mesh-guest-credential-pull-v1\0".to_vec();
            prologue.extend(network);
            let builder = snow::Builder::new(NOISE.parse()?)
                .local_private_key(identity.private())?
                .prologue(&prologue)?;
            Ok(Self(if initiator {
                builder.build_initiator()?
            } else {
                builder.build_responder()?
            }))
        }

        fn write(&mut self, kind: u8, bytes: &[u8]) -> Result<Vec<u8>> {
            let mut out = vec![0; 2 + CERT_LEN + QUERY_BYTES + 96];
            out[1] = kind;
            let len = self.0.write_message(bytes, &mut out[2..])?;
            out.truncate(2 + len);
            Ok(out)
        }

        pub fn initiate(identity: &Identity, network: NetworkId) -> Result<(Self, Vec<u8>)> {
            let mut handshake = Self::new(identity, network, true)?;
            let hello = handshake.write(wire::HELLO, &[])?;
            Ok((handshake, hello))
        }

        pub fn respond(
            identity: &Identity,
            network: NetworkId,
            hello: &[u8],
            wall: u64,
        ) -> Result<(Self, Vec<u8>)> {
            let hello = wire::body(hello, wire::HELLO)?;
            if hello.len() != 32 {
                return Err(bad());
            }
            let mut handshake = Self::new(identity, network, false)?;
            if handshake.0.read_message(hello, &mut [])? != 0 {
                return Err(bad());
            }
            let challenge =
                handshake.write(wire::CHALLENGE, &certificate(identity, network, wall))?;
            Ok((handshake, challenge))
        }

        pub fn query(
            mut self,
            identity: &Identity,
            network: NetworkId,
            pin: [u8; 32],
            challenge: &[u8],
            query: Query,
            wall: u64,
        ) -> Result<(Channel, Vec<u8>)> {
            let mut cert = [0; CERT_LEN];
            if self
                .0
                .read_message(wire::body(challenge, wire::CHALLENGE)?, &mut cert)?
                != CERT_LEN
            {
                return Err(bad());
            }
            self.verify_peer(network, &cert, pin, wall)?;
            let mut payload = certificate(identity, network, wall);
            payload.extend(query.encode());
            let request = self.write(wire::QUERY, &payload)?;
            Ok((self.channel(query)?, request))
        }

        pub fn accept(
            mut self,
            network: NetworkId,
            frame: &[u8],
            wall: u64,
        ) -> Result<(Channel, [u8; 32], Query)> {
            let mut payload = [0; CERT_LEN + QUERY_BYTES];
            if self
                .0
                .read_message(wire::body(frame, wire::QUERY)?, &mut payload)?
                != payload.len()
            {
                return Err(bad());
            }
            let guest = payload[6..38].try_into().expect("fixed certificate");
            self.verify_peer(network, &payload[..CERT_LEN], guest, wall)?;
            let query = Query::decode(&payload[CERT_LEN..])?;
            Ok((self.channel(query)?, guest, query))
        }

        fn verify_peer(
            &self,
            network: NetworkId,
            cert: &[u8],
            key: [u8; 32],
            wall: u64,
        ) -> Result<()> {
            // This temporary trust set checks a key/Noise-static binding only. A Guest key
            // learned here is authenticated, not authorized until the exact Grant lookup.
            let mut trust = Trust::new(network);
            trust.add(key, false, false);
            trust.verify_certificate(
                cert,
                node_id(&key),
                self.0.get_remote_static().ok_or_else(bad)?,
                wall,
            )
        }

        fn channel(self, query: Query) -> Result<Channel> {
            let mut binding = b"mesh-guest-credential-reply-v1\0".to_vec();
            binding.extend(self.0.get_handshake_hash());
            binding.extend(query.encode());
            Ok(Channel {
                noise: self.0.into_transport_mode()?,
                binding,
            })
        }
    }

    fn certificate(identity: &Identity, network: NetworkId, wall: u64) -> Vec<u8> {
        identity.certificate(
            network,
            wall.saturating_sub(5),
            wall.saturating_add(LIFETIME),
        )
    }

    pub struct Channel {
        noise: snow::TransportState,
        binding: Vec<u8>,
    }

    impl Channel {
        pub fn reply(&mut self, member: &Identity, reply: Reply) -> Result<Vec<u8>> {
            let fields = reply.encode()?;
            self.binding.extend(fields);
            let mut data = [0; REPLY_BYTES];
            data[..REPLY_FIELDS].copy_from_slice(&fields);
            data[REPLY_FIELDS..].copy_from_slice(&member.sign(&self.binding));
            self.write(wire::REPLY, &data)
        }

        pub fn read_reply(&mut self, pin: [u8; 32], frame: &[u8], wall: u64) -> Result<Reply> {
            let mut data = [0; REPLY_BYTES];
            if self.read(wire::REPLY, frame, &mut data)? != REPLY_BYTES {
                return Err(bad());
            }
            self.binding.extend(&data[..REPLY_FIELDS]);
            verify_signature(&pin, &self.binding, &data[REPLY_FIELDS..])?;
            let reply = Reply::decode(&data[..REPLY_FIELDS])?;
            if reply.issued > wall.saturating_add(2) || reply.expires <= wall {
                return Err(Error::Guest(crate::GuestError::CredentialExpired));
            }
            Ok(reply)
        }

        pub fn chunk(&mut self, data: &[u8]) -> Result<Vec<u8>> {
            // Pad the final short chunk to the reliable carrier minimum. Its actual length
            // is authenticated by the signed header and the whole bundle digest.
            match data.len() {
                1..=32 => {
                    let mut padded = [0; 32];
                    padded[..data.len()].copy_from_slice(data);
                    self.write(wire::CHUNK, &padded)
                }
                33..=wire::CHUNK_BYTES => self.write(wire::CHUNK, data),
                _ => Err(bad()),
            }
        }

        pub fn read_chunk(
            &mut self,
            frame: &[u8],
            remaining: usize,
            out: &mut Vec<u8>,
        ) -> Result<()> {
            let mut data = [0; wire::CHUNK_BYTES];
            let expected = remaining.min(wire::CHUNK_BYTES);
            if expected == 0
                || self.read(wire::CHUNK, frame, &mut data)? != expected.max(32)
                || data[expected..32.max(expected)]
                    .iter()
                    .any(|&byte| byte != 0)
            {
                return Err(bad());
            }
            out.extend(&data[..expected]);
            Ok(())
        }

        fn write(&mut self, kind: u8, payload: &[u8]) -> Result<Vec<u8>> {
            let mut out = vec![0; 2 + payload.len() + NOISE_TAG];
            out[1] = kind;
            let len = self.noise.write_message(payload, &mut out[2..])?;
            out.truncate(2 + len);
            Ok(out)
        }

        fn read(&mut self, kind: u8, frame: &[u8], out: &mut [u8]) -> Result<usize> {
            let bytes = wire::body(frame, kind)?;
            if bytes.len() > out.len() + NOISE_TAG {
                return Err(bad());
            }
            Ok(self.noise.read_message(bytes, out)?)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        control::{ControlReplay, Envelope},
        identity::Trust,
    };
    #[test]
    fn signed_guest_large_initial_is_not_an_ordinary_member_control() {
        let guest = Identity::generate().unwrap();
        let member = Identity::generate().unwrap();
        let network = [1; 6];
        let mut grant = vec![0; 643];
        grant[..4].copy_from_slice(b"SERV");
        let mut consent = vec![0; 255];
        consent[..4].copy_from_slice(b"SERV");
        let admission = Admission {
            grant,
            grant_id: [3; 32],
            cap_index: 3,
            consent: Some(consent),
        };
        let signal = Payload::Signal {
            mode: bee_wire::control::SessionMode::NeighborAuth,
            id: [2; 16],
            step: 1,
            cookie: [0; 16],
            noise: vec![7; 32],
            ticket: None,
        };
        let wire = encode(
            &guest,
            network,
            member.id(),
            &signal,
            Some(&admission),
            100,
            ([4; 16], 1),
        )
        .unwrap();
        assert_eq!(wire.len(), 1226);
        assert_eq!(FRAME_MAX, bee_wire::DATA_FRAME_MAX);
        assert!(wire.len() > bee_wire::envelope::UDP_MAX);
        assert!(wire.len() <= DATA_FRAME_MAX);
        let mut oversized = wire.clone();
        oversized.resize(DATA_FRAME_MAX + 1, 0);
        assert!(decode(&oversized, network, guest.public(), member.id(), 100).is_err());
        let (envelope, decoded) = decode(&wire, network, guest.public(), member.id(), 100).unwrap();
        assert_eq!(decoded, Some(admission));
        assert_eq!(envelope.payload, signal);
        let mut ordinary = Trust::new(network);
        ordinary.add(guest.public(), false, true);
        assert!(Envelope::decode(&wire, &ordinary, 100).is_err());
        let mut replay = ControlReplay::default();
        assert!(replay.check(&envelope, &wire, 100).unwrap());
        assert!(!replay.check(&envelope, &wire, 100).unwrap());
        for index in [4, 5, 9, 25, 57, 89, 121, 129, 137, 150, wire.len() - 1] {
            let mut bad = wire.clone();
            bad[index] ^= 1;
            assert!(decode(&bad, network, guest.public(), member.id(), 100).is_err());
        }
        assert!(decode(&wire, [9; 6], guest.public(), member.id(), 100).is_err());
        assert!(decode(&wire, network, member.public(), member.id(), 100).is_err());
        assert!(decode(&wire, network, guest.public(), guest.id(), 100).is_err());
        assert!(decode(&wire, network, guest.public(), member.id(), 160).is_err());
        let gossip = Payload::ServiceObject {
            record: vec![0; 176],
            historical_ticket: None,
        };
        assert!(
            encode(
                &guest,
                network,
                member.id(),
                &gossip,
                None,
                100,
                ([5; 16], 2)
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod credential_tests {
    use super::refresh::*;
    use crate::identity::Identity;

    #[test]
    fn credential_pull_authenticates_the_pin_and_rejects_cross_session_replay() {
        let member = Identity::generate().unwrap();
        let guest = Identity::generate().unwrap();
        let network = [7; 6];
        let wall = 100;
        let selector = Query {
            grant: [2; 32],
            index: 1,
            known: [0; 32],
        };
        let (client, hello) = Handshake::initiate(&guest, network).unwrap();
        let (_, challenge) = Handshake::respond(&member, network, &hello, wall).unwrap();
        assert!(
            client
                .query(&guest, network, guest.public(), &challenge, selector, wall)
                .is_err()
        );

        let exchange = || {
            let (client, hello) = Handshake::initiate(&guest, network).unwrap();
            let (server, challenge) = Handshake::respond(&member, network, &hello, wall).unwrap();
            let (client, request) = client
                .query(&guest, network, member.public(), &challenge, selector, wall)
                .unwrap();
            let (server, held_key, received) = server.accept(network, &request, wall).unwrap();
            assert_eq!(held_key, guest.public());
            assert_eq!(received.grant, selector.grant);
            assert_eq!(received.index, 1);
            (client, server)
        };
        let (mut client, mut server) = exchange();
        let proof = b"padded proof";
        let reply = Reply {
            status: Status::Current,
            issued: wall,
            expires: wall + LIFETIME,
            version: [1, 8],
            digest: digest(proof),
            len: proof.len(),
        };
        let frame = server.reply(&member, reply).unwrap();
        assert_eq!(
            client.read_reply(member.public(), &frame, wall).unwrap(),
            reply
        );
        let mut output = Vec::new();
        let encrypted = server.chunk(proof).unwrap();
        client
            .read_chunk(&encrypted, reply.len, &mut output)
            .unwrap();
        assert_eq!(output, proof);
        let (mut another, _) = exchange();
        assert!(another.read_reply(member.public(), &frame, wall).is_err());
    }
}
