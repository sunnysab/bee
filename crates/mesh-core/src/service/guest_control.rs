//! Signed Guest-only CONTROL over a bounded reliable carrier, never member admission.
use crate::{
    Error, NetworkId, NodeId, PathId, Result,
    control::{Envelope, FUTURE_ISSUE_SKEW_SECS},
    identity::{Identity, node_id},
};
use ed25519_dalek::{Signature, VerifyingKey};
use mesh_wire::{
    DATA_FRAME_MAX,
    control::Payload,
    envelope::{CONTROL_OVERHEAD, HEADER_LEN, SignedFrame},
    guest::Admission,
};
/// Whole signed frame limit for the Guest reliable carrier.
pub const FRAME_MAX: usize = DATA_FRAME_MAX;
fn allowed(payload: &Payload) -> bool {
    match payload {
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
            ingress: mesh_wire::control::IngressMode::HopAuth { .. },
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
        || network == [0; 32]
        || !allowed(payload)
    {
        return Err(Error::Invalid("GUEST_CONTROL_CONTEXT"));
    }
    let body = match (payload, admission) {
        (Payload::Signal { step: 1, .. }, Some(admission)) => {
            mesh_wire::guest::encode_signal_with_limit(payload, admission, FRAME_MAX)?
        }
        (Payload::Signal { step: 1, .. }, None) => {
            return Err(Error::Invalid("GUEST_ADMISSION_REQUIRED"));
        }
        (_, None) => payload.encode()?,
        _ => return Err(Error::Invalid("GUEST_ADMISSION_PLACEMENT")),
    };
    let len = CONTROL_OVERHEAD + body.len();
    if len > FRAME_MAX {
        return Err(Error::Invalid("GUEST_CONTROL_TOO_LARGE"));
    }
    let header = mesh_wire::envelope::Header {
        message_type: payload.code(),
        hop_limit: 1,
        body_len: (len - HEADER_LEN) as u16,
        message_id: message,
    }
    .encode()?;
    let mut out = header.to_vec();
    out.extend(network);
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
        admission: admission.ok_or(Error::Invalid("GUEST_ADMISSION_REQUIRED"))?,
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
    if *parsed.network != network
        || *parsed.origin_public != expected_public
        || *parsed.recipient != recipient
        || recipient == [0; 32]
        || parsed.header.hop_limit != 1
        || parsed.header.message_id == [0; 16]
    {
        return Err(Error::Invalid("GUEST_CONTROL_PEER"));
    }
    if parsed.sequence == 0
        || parsed.expires <= wall
        || parsed.issued > wall.saturating_add(FUTURE_ISSUE_SKEW_SECS)
        || parsed.expires <= parsed.issued
        || parsed.expires - parsed.issued > 300
    {
        return Err(Error::Invalid("EXPIRED_OR_BAD_SEQUENCE"));
    }
    let key =
        VerifyingKey::from_bytes(&expected_public).map_err(|_| Error::Invalid("BAD_PUBLIC_KEY"))?;
    before_verify()?;
    key.verify_strict(
        &parsed.signature_input(),
        &Signature::from_bytes(parsed.signature),
    )
    .map_err(|_| Error::Invalid("BAD_SIGNATURE"))?;
    let (payload, admission) =
        if parsed.header.message_type == 1 && parsed.payload.get(16) == Some(&1) {
            let (payload, admission) =
                mesh_wire::guest::decode_signal_with_limit(parsed.payload, FRAME_MAX)?;
            (payload, Some(admission))
        } else {
            (
                Payload::decode(parsed.header.message_type, parsed.payload)?,
                None,
            )
        };
    if !allowed(&payload) {
        return Err(Error::Invalid("GUEST_CONTROL_NOT_ALLOWED"));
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
        let network = [1; 32];
        let mut grant = vec![0; 643];
        grant[..4].copy_from_slice(b"M6R1");
        let mut consent = vec![0; 281];
        consent[..4].copy_from_slice(b"M6R1");
        let admission = Admission {
            grant,
            grant_id: [3; 32],
            cap_index: 3,
            consent: Some(consent),
        };
        let signal = Payload::Signal {
            mode: mesh_wire::control::SessionMode::NeighborAuth,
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
        assert_eq!(wire.len(), 1252);
        assert_eq!(FRAME_MAX, mesh_wire::DATA_FRAME_MAX);
        assert!(wire.len() > mesh_wire::envelope::UDP_MAX);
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
        assert!(decode(&wire, [9; 32], guest.public(), member.id(), 100).is_err());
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
