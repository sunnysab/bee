//! Guest-only SIGNAL1 adjuncts. These opaque records do not establish authorization.
//!
//! Verify the original signed envelope bytes in core, never a reconstructed payload.
use crate::control::{self, ControlError, Payload, SERVICE_OBJECT_MAGIC};
use crate::envelope::{CONTROL_OVERHEAD, UDP_PAYLOAD_MAX};

pub const GUEST_GRANT_TLV: u16 = 0x8007;
pub const GUEST_BINDING_TLV: u16 = 0x8009;

/// Guest-only TCP credential pulls use a zero prefix and a kind byte, outside Mesh envelopes.
/// The carrier owns frame lengths; these bounds additionally cap the reassembled reply.
pub mod refresh {
    pub const HELLO: u8 = 1;
    pub const CHALLENGE: u8 = 2;
    pub const QUERY: u8 = 3;
    pub const REPLY: u8 = 4;
    pub const CHUNK: u8 = 5;
    pub const CHUNK_BYTES: usize = 1024;
    pub const MAX_BUNDLE: usize = 64 * CHUNK_BYTES;

    pub fn kind(frame: &[u8]) -> Option<u8> {
        match frame {
            [0, kind @ HELLO..=CHUNK, ..] => Some(*kind),
            _ => None,
        }
    }

    pub fn body(frame: &[u8], expected: u8) -> Result<&[u8], super::ControlError> {
        if kind(frame) != Some(expected) {
            return Err(super::ControlError::Invalid("guest credential frame"));
        }
        Ok(&frame[2..])
    }
}

const NOISE_LEN: usize = 32;
const EXT_OFFSET: usize = 35 + NOISE_LEN;
const CONSENT_LEN: usize = 255;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Admission {
    pub grant: Vec<u8>,
    pub grant_id: [u8; 32],
    pub cap_index: u8,
    pub consent: Option<Vec<u8>>,
}

fn grant_check(grant: &[u8]) -> Result<(), ControlError> {
    if !(control::SERVICE_OBJECT_MIN..=control::SERVICE_OBJECT_MAX).contains(&grant.len())
        || !grant.starts_with(&SERVICE_OBJECT_MAGIC)
    {
        return Err(ControlError::Invalid("guest grant length or magic"));
    }
    Ok(())
}

fn binding_check(binding: &[u8]) -> Result<(), ControlError> {
    if binding.len() < 35 {
        return Err(ControlError::Invalid("guest binding length"));
    }
    let len = u16::from_be_bytes([binding[33], binding[34]]) as usize;
    if binding[..32].iter().all(|byte| *byte == 0)
        || binding[32] > 3
        || !matches!(len, 0 | CONSENT_LEN)
        || binding.len() != 35 + len
        || (len != 0 && !binding[35..].starts_with(&SERVICE_OBJECT_MAGIC))
    {
        return Err(ControlError::Invalid("guest binding fields"));
    }
    Ok(())
}

/// Encodes only step 1 with a nonzero 32-byte initial Noise XX message and no ticket.
/// Record kinds, signatures, IDs, directions and consent scope are checked by core.
/// This UDP-compatible wrapper limits the whole signed CONTROL frame to `UDP_MAX`.
pub fn encode_signal(payload: &Payload, admission: &Admission) -> Result<Vec<u8>, ControlError> {
    encode_signal_payload(payload, admission, UDP_PAYLOAD_MAX)
}

/// Encodes when the whole signed CONTROL frame, including envelope overhead, fits `frame_max`.
pub fn encode_signal_with_limit(
    payload: &Payload,
    admission: &Admission,
    frame_max: usize,
) -> Result<Vec<u8>, ControlError> {
    encode_signal_payload(
        payload,
        admission,
        frame_max.saturating_sub(CONTROL_OVERHEAD),
    )
}

fn encode_signal_payload(
    payload: &Payload,
    admission: &Admission,
    payload_max: usize,
) -> Result<Vec<u8>, ControlError> {
    match payload {
        Payload::Signal {
            step: 1,
            noise,
            ticket: None,
            ..
        } if noise.len() == NOISE_LEN && noise.iter().any(|byte| *byte != 0) => {}
        _ => {
            return Err(ControlError::Invalid(
                "guest signal context or initial noise",
            ));
        }
    }
    grant_check(&admission.grant)?;
    if admission.grant_id == [0; 32] || admission.cap_index > 3 {
        return Err(ControlError::Invalid("guest binding fields"));
    }
    if let Some(consent) = &admission.consent
        && (consent.len() != CONSENT_LEN || !consent.starts_with(&SERVICE_OBJECT_MAGIC))
    {
        return Err(ControlError::Invalid("guest consent length or magic"));
    }
    let consent = admission.consent.as_deref().unwrap_or_default();
    let extension_len = 5 + 4 + admission.grant.len() + 4 + 35 + consent.len();
    if extension_len > control::MAX_EXTENSION_BYTES || EXT_OFFSET + 2 + extension_len > payload_max
    {
        return Err(ControlError::TooLong);
    }
    let mut bytes = payload.encode()?;
    if bytes.len() > payload_max {
        return Err(ControlError::TooLong);
    }
    bytes[EXT_OFFSET..EXT_OFFSET + 2].copy_from_slice(&(extension_len as u16).to_be_bytes());
    bytes.extend(GUEST_GRANT_TLV.to_be_bytes());
    bytes.extend((admission.grant.len() as u16).to_be_bytes());
    bytes.extend(&admission.grant);
    bytes.extend(GUEST_BINDING_TLV.to_be_bytes());
    bytes.extend(((35 + consent.len()) as u16).to_be_bytes());
    bytes.extend(admission.grant_id);
    bytes.push(admission.cap_index);
    bytes.extend((consent.len() as u16).to_be_bytes());
    bytes.extend(consent);
    Ok(bytes)
}

/// Parses Guest adjuncts without changing the ordinary member codec or verifying trust.
/// Unknown noncritical extensions retain the ordinary decoder's ignore semantics.
/// This UDP-compatible wrapper limits the whole signed CONTROL frame to `UDP_MAX`.
pub fn decode_signal(bytes: &[u8]) -> Result<(Payload, Admission), ControlError> {
    decode_signal_payload(bytes, UDP_PAYLOAD_MAX)
}

/// Decodes only when the whole signed CONTROL frame, including envelope overhead, fits `frame_max`.
pub fn decode_signal_with_limit(
    bytes: &[u8],
    frame_max: usize,
) -> Result<(Payload, Admission), ControlError> {
    decode_signal_payload(bytes, frame_max.saturating_sub(CONTROL_OVERHEAD))
}

fn decode_signal_payload(
    bytes: &[u8],
    payload_max: usize,
) -> Result<(Payload, Admission), ControlError> {
    let signal = scan_signal(bytes, payload_max)?;
    let binding = signal.binding;
    Ok((
        Payload::Signal {
            mode: signal.mode,
            id: signal.id,
            step: 1,
            cookie: signal.cookie,
            noise: bytes[35..EXT_OFFSET].to_vec(),
            ticket: None,
        },
        Admission {
            grant: signal.grant.to_vec(),
            grant_id: binding[..32].try_into().expect("checked binding length"),
            cap_index: binding[32],
            consent: (binding.len() > 35).then(|| binding[35..].to_vec()),
        },
    ))
}

/// Read the initial Cookie and Grant bytes without allocating or interpreting any record.
pub fn peek_initial(bytes: &[u8], frame_max: usize) -> Result<Initial<'_>, ControlError> {
    scan_signal(bytes, frame_max.saturating_sub(CONTROL_OVERHEAD))
}

pub struct Initial<'a> {
    pub id: [u8; 16],
    pub cookie: [u8; 16],
    pub mode: control::SessionMode,
    pub grant: &'a [u8],
    binding: &'a [u8],
}

fn scan_signal(bytes: &[u8], payload_max: usize) -> Result<Initial<'_>, ControlError> {
    if bytes.len() > payload_max {
        return Err(ControlError::TooLong);
    }
    if bytes.len() < 35 {
        return Err(ControlError::Truncated);
    }
    if bytes[16] != 1 || u16::from_be_bytes([bytes[33], bytes[34]]) as usize != NOISE_LEN {
        return Err(ControlError::Invalid(
            "guest signal context or initial noise",
        ));
    }
    if bytes.len() < EXT_OFFSET + 2 {
        return Err(ControlError::Truncated);
    }
    if bytes[35..EXT_OFFSET].iter().all(|byte| *byte == 0) {
        return Err(ControlError::Invalid("guest initial noise is zero"));
    }
    let ext_len = u16::from_be_bytes([bytes[EXT_OFFSET], bytes[EXT_OFFSET + 1]]) as usize;
    if ext_len > control::MAX_EXTENSION_BYTES {
        return Err(ControlError::Extensions("extension block too large"));
    }
    let expected = EXT_OFFSET + 2 + ext_len;
    if bytes.len() < expected {
        return Err(ControlError::Truncated);
    }
    if bytes.len() > expected {
        return Err(ControlError::TrailingBytes);
    }

    let mut mode = None;
    let mut rest = &bytes[EXT_OFFSET + 2..];
    let mut last = None;
    let mut count = 0;
    let mut grant = None;
    let mut binding = None;
    while !rest.is_empty() {
        if rest.len() < 4 {
            return Err(ControlError::Extensions("truncated tlv header"));
        }
        let ty = u16::from_be_bytes([rest[0], rest[1]]);
        let len = u16::from_be_bytes([rest[2], rest[3]]) as usize;
        if len > rest.len() - 4 {
            return Err(ControlError::Extensions("tlv value overrun"));
        }
        count += 1;
        if count > control::MAX_EXTENSIONS {
            return Err(ControlError::Extensions("too many tlvs"));
        }
        if last.is_some_and(|previous| ty <= previous) {
            return Err(ControlError::Extensions("tlv type not ascending"));
        }
        last = Some(ty);
        let value = &rest[4..4 + len];
        match ty {
            GUEST_GRANT_TLV => {
                grant_check(value)?;
                grant = Some(value);
            }
            GUEST_BINDING_TLV => {
                binding_check(value)?;
                binding = Some(value);
            }
            control::MEMBERSHIP_TICKET_TLV => {
                return Err(ControlError::Extensions("member ticket on guest signal"));
            }
            control::SESSION_MODE_TLV => {
                let [value] = value else {
                    return Err(ControlError::Extensions("session mode length"));
                };
                mode = Some(control::SessionMode::try_from(*value)?);
            }
            _ if ty & 0x8000 != 0 => {
                return Err(ControlError::Extensions("unknown critical tlv"));
            }
            _ => {}
        }
        rest = &rest[4 + len..];
    }
    let grant = grant.ok_or(ControlError::Extensions("missing guest grant"))?;
    let binding = binding.ok_or(ControlError::Extensions("missing guest binding"))?;
    let mode = mode.ok_or(ControlError::Extensions("missing session mode"))?;
    if mode == control::SessionMode::Peering {
        return Err(ControlError::Invalid("peering forbidden on guest signal"));
    }
    Ok(Initial {
        id: bytes[..16].try_into().expect("checked signal length"),
        cookie: bytes[17..33].try_into().expect("checked signal length"),
        mode,
        grant,
        binding,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use control::SessionMode;

    fn encode_reliable(payload: &Payload, admission: &Admission) -> Result<Vec<u8>, ControlError> {
        encode_signal_with_limit(payload, admission, crate::DATA_FRAME_MAX)
    }

    fn decode_reliable(bytes: &[u8]) -> Result<(Payload, Admission), ControlError> {
        decode_signal_with_limit(bytes, crate::DATA_FRAME_MAX)
    }

    fn record(len: usize) -> Vec<u8> {
        let mut bytes = vec![0; len];
        bytes[..4].copy_from_slice(&SERVICE_OBJECT_MAGIC);
        bytes
    }

    fn signal(mode: SessionMode, cookie: [u8; 16]) -> Payload {
        Payload::Signal {
            mode,
            id: [9; 16],
            step: 1,
            cookie,
            noise: vec![7; 32],
            ticket: None,
        }
    }

    fn admission() -> Admission {
        Admission {
            grant: record(643),
            grant_id: [3; 32],
            cap_index: 3,
            consent: Some(record(CONSENT_LEN)),
        }
    }

    fn tlv(ty: u16, value: &[u8]) -> Vec<u8> {
        let mut bytes = ty.to_be_bytes().to_vec();
        bytes.extend((value.len() as u16).to_be_bytes());
        bytes.extend(value);
        bytes
    }

    fn extensions(bytes: &[u8], ext: &[u8]) -> Vec<u8> {
        let mut result = bytes[..EXT_OFFSET].to_vec();
        result.extend((ext.len() as u16).to_be_bytes());
        result.extend(ext);
        result
    }

    #[test]
    fn modes_cookie_and_max_four_cap_frame_roundtrip() {
        for mode in [SessionMode::EndToEnd, SessionMode::NeighborAuth] {
            for cookie in [[0; 16], [4; 16]] {
                let payload = signal(mode, cookie);
                let admission = admission();
                let bytes = encode_reliable(&payload, &admission).unwrap();
                assert_eq!(bytes.len() + CONTROL_OVERHEAD, 1226);
                assert_eq!(u16::from_be_bytes([bytes[67], bytes[68]]), 946);
                assert_eq!(decode_reliable(&bytes).unwrap(), (payload, admission));
                assert_eq!(
                    Payload::decode(1, &bytes),
                    Err(ControlError::Extensions("unknown critical tlv"))
                );
            }
        }
    }

    #[test]
    fn no_consent_and_opaque_records_do_not_claim_authorization() {
        let payload = signal(SessionMode::EndToEnd, [0; 16]);
        let mut admission = admission();
        admission.consent = None;
        admission.cap_index = 0;
        for len in [control::SERVICE_OBJECT_MIN, control::SERVICE_OBJECT_MAX] {
            admission.grant = record(len);
            let bytes = encode_reliable(&payload, &admission).unwrap();
            assert_eq!(
                decode_reliable(&bytes).unwrap(),
                (payload.clone(), admission.clone())
            );
        }
    }

    #[test]
    fn ordinary_signal_bytes_and_later_noise_are_unchanged() {
        let payload = signal(SessionMode::NeighborAuth, [4; 16]);
        let mut expected = vec![9; 16];
        expected.push(1);
        expected.extend([4; 16]);
        expected.extend(32u16.to_be_bytes());
        expected.extend([7; 32]);
        expected.extend([0, 5, 0x80, 2, 0, 1, 2]);
        assert_eq!(payload.encode().unwrap(), expected);
        assert_eq!(Payload::decode(1, &expected).unwrap(), payload);
        assert!(decode_reliable(&expected).is_err());
        for step in [2, 3] {
            let payload = Payload::Signal {
                mode: SessionMode::EndToEnd,
                id: [1; 16],
                step,
                cookie: [0; 16],
                noise: vec![8; 1000],
                ticket: None,
            };
            let bytes = payload.encode().unwrap();
            assert_eq!(Payload::decode(1, &bytes).unwrap(), payload);
            assert!(encode_reliable(&payload, &admission()).is_err());
        }
    }

    #[test]
    fn rejects_invalid_admission_and_context() {
        let payload = signal(SessionMode::NeighborAuth, [0; 16]);
        let good = admission();
        for len in [0, 175, 801] {
            let mut bad = good.clone();
            bad.grant = vec![0; len];
            assert!(encode_reliable(&payload, &bad).is_err());
        }
        for len in [0, 280, 282] {
            let mut bad = good.clone();
            bad.consent = Some(vec![0; len]);
            assert!(encode_reliable(&payload, &bad).is_err());
        }
        let mut bad = good.clone();
        bad.grant[0] = 0;
        assert!(encode_reliable(&payload, &bad).is_err());
        let mut bad = good.clone();
        bad.consent.as_mut().unwrap()[0] = 0;
        assert!(encode_reliable(&payload, &bad).is_err());
        let mut bad = good.clone();
        bad.grant_id = [0; 32];
        assert!(encode_reliable(&payload, &bad).is_err());
        let mut bad = good.clone();
        bad.cap_index = 4;
        assert!(encode_reliable(&payload, &bad).is_err());
        let mut bad = good.clone();
        bad.grant = record(800);
        assert!(encode_reliable(&payload, &bad).is_err());
        let mut boundary = good.clone();
        boundary.grant = record(721);
        let bytes = encode_reliable(&payload, &boundary).unwrap();
        assert_eq!(bytes.len() - EXT_OFFSET - 2, control::MAX_EXTENSION_BYTES);
        assert_eq!(decode_reliable(&bytes).unwrap().1, boundary);
        boundary.grant = record(722);
        assert!(encode_reliable(&payload, &boundary).is_err());
        for len in [0, 31, 33, 252] {
            let mut bad = payload.clone();
            if let Payload::Signal { noise, .. } = &mut bad {
                *noise = vec![1; len];
            }
            assert!(encode_reliable(&bad, &good).is_err());
        }
        let mut bad = payload.clone();
        if let Payload::Signal { noise, .. } = &mut bad {
            noise.fill(0);
        }
        assert!(encode_reliable(&bad, &good).is_err());
        if let Payload::Signal { noise, ticket, .. } = &mut bad {
            noise.fill(1);
            *ticket = Some(vec![0; control::MEMBERSHIP_TICKET_LEN]);
        }
        assert!(encode_reliable(&bad, &good).is_err());
        let other = Payload::Ack {
            id: [1; 16],
            stage: 1,
        };
        assert!(encode_reliable(&other, &good).is_err());
        assert!(decode_reliable(&other.encode().unwrap()).is_err());
    }

    #[test]
    fn rejects_truncation_tail_noise_and_value_mutations() {
        let bytes = encode_reliable(&signal(SessionMode::EndToEnd, [0; 16]), &admission()).unwrap();
        for n in 0..bytes.len() {
            assert!(decode_reliable(&bytes[..n]).is_err(), "prefix {n}");
        }
        let mut bad = bytes.clone();
        bad.push(0);
        assert_eq!(decode_reliable(&bad), Err(ControlError::TrailingBytes));
        // Grant begins at 78; binding begins after its 643 bytes and next header.
        let binding = 78 + 643 + 4;
        for (index, value) in [
            (16, 2),
            (34, 31),
            (73, 9),
            (78, 0),
            (binding + 32, 4),
            (binding + 34, 0),
            (binding + 35, 0),
        ] {
            let mut bad = bytes.clone();
            bad[index] = value;
            assert!(decode_reliable(&bad).is_err(), "mutation {index}");
        }
        let mut bad = bytes.clone();
        bad[35..67].fill(0);
        assert!(decode_reliable(&bad).is_err());
        let mut bad = bytes.clone();
        bad[binding..binding + 32].fill(0);
        assert!(decode_reliable(&bad).is_err());
        let mut bad = bytes.clone();
        bad[67..69].copy_from_slice(&1025u16.to_be_bytes());
        assert!(decode_reliable(&bad).is_err());
        assert!(decode_reliable(&vec![0; crate::DATA_FRAME_MAX - CONTROL_OVERHEAD + 1]).is_err());
    }

    #[test]
    fn whole_extension_order_count_pair_mode_and_critical_rules() {
        let bytes =
            encode_reliable(&signal(SessionMode::NeighborAuth, [0; 16]), &admission()).unwrap();
        let mode = &bytes[69..74];
        let grant = &bytes[74..721];
        let binding = &bytes[721..];
        for ext in [
            [grant, binding].concat(),
            [mode, grant].concat(),
            [mode, binding].concat(),
            [mode, mode, grant, binding].concat(),
            [mode, binding, grant].concat(),
            [mode, grant, grant, binding].concat(),
            [mode, grant, binding, &tlv(0x800a, &[])].concat(),
            [
                mode,
                &tlv(
                    control::MEMBERSHIP_TICKET_TLV,
                    &[0; control::MEMBERSHIP_TICKET_LEN],
                ),
                grant,
                binding,
            ]
            .concat(),
            [mode, &tlv(0x8008, &[]), grant, binding].concat(),
            [mode, grant, binding, &[0]].concat(),
            [mode, grant, binding, &[0x80, 10, 0, 1]].concat(),
        ] {
            assert!(decode_reliable(&extensions(&bytes, &ext)).is_err());
        }
        // Use the smaller no-consent fixture to test the count independently of size.
        let mut admission = admission();
        admission.consent = None;
        admission.grant = record(control::SERVICE_OBJECT_MIN);
        let bytes = encode_reliable(&signal(SessionMode::EndToEnd, [0; 16]), &admission).unwrap();
        for count in [29, 30] {
            let mut ext = Vec::new();
            for ty in 1..=count {
                ext.extend(tlv(ty, &[]));
            }
            ext.extend_from_slice(&bytes[69..]);
            let result = decode_reliable(&extensions(&bytes, &ext));
            if count == 29 {
                assert!(result.is_ok());
            } else {
                assert_eq!(result, Err(ControlError::Extensions("too many tlvs")));
            }
        }
    }

    #[test]
    fn udp_wrappers_use_the_udp_whole_frame_limit() {
        let payload = signal(SessionMode::EndToEnd, [0; 16]);
        let mut small = admission();
        small.consent = None;
        small.grant = record(control::SERVICE_OBJECT_MIN);

        let bytes = encode_signal(&payload, &small).unwrap();
        assert!(bytes.len() + CONTROL_OVERHEAD <= crate::envelope::UDP_MAX);
        assert_eq!(decode_signal(&bytes).unwrap(), (payload.clone(), small));

        let full = encode_reliable(&payload, &admission()).unwrap();
        assert!(full.len() + CONTROL_OVERHEAD > crate::envelope::UDP_MAX);
        assert_eq!(
            encode_signal(&payload, &admission()),
            Err(ControlError::TooLong)
        );
        assert_eq!(decode_signal(&full), Err(ControlError::TooLong));
    }

    #[test]
    fn whole_frame_limit_is_exact_for_encode_and_decode() {
        let payload = signal(SessionMode::NeighborAuth, [0; 16]);
        let admission = admission();
        let bytes = encode_reliable(&payload, &admission).unwrap();
        let frame_len = bytes.len() + CONTROL_OVERHEAD;
        assert!(frame_len < crate::DATA_FRAME_MAX);

        assert_eq!(
            encode_signal_with_limit(&payload, &admission, frame_len).unwrap(),
            bytes
        );
        assert_eq!(
            decode_signal_with_limit(&bytes, frame_len).unwrap(),
            (payload.clone(), admission.clone())
        );
        assert_eq!(
            encode_signal_with_limit(&payload, &admission, frame_len - 1),
            Err(ControlError::TooLong)
        );
        assert_eq!(
            decode_signal_with_limit(&bytes, frame_len - 1),
            Err(ControlError::TooLong)
        );
        assert_eq!(
            encode_signal_with_limit(&payload, &admission, CONTROL_OVERHEAD - 1),
            Err(ControlError::TooLong)
        );
        assert_eq!(
            decode_signal_with_limit(&bytes, CONTROL_OVERHEAD - 1),
            Err(ControlError::TooLong)
        );
    }
}
