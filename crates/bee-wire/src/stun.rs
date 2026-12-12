//! Standard STUN Binding framing. A mapped address is a local observation: it is not
//! membership, reachability, PATH_READY or permission to send to anyone.
use crate::WireError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const MAGIC: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
pub const TRANSACTION_LEN: usize = 12;
/// A Binding request carries no attributes, so its wire length is fixed.
pub const REQUEST_LEN: usize = 20;
const HEADER: usize = REQUEST_LEN;
const ATTRIBUTE: usize = 4;
/// The magic cookie doubles as the XOR mask for the port, so both must stay in step.
const PORT_MASK: u16 = u16::from_be_bytes([MAGIC[0], MAGIC[1]]);
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const MAPPED_ADDRESS: u16 = 0x0001;
const XOR_MAPPED_ADDRESS: u16 = 0x0020;
/// Attributes below this range are comprehension-required and cannot be skipped.
const COMPREHENSION_OPTIONAL: u16 = 0x8000;

/// A Binding success: the only response shape this codec accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BindingSuccess {
    pub transaction: [u8; TRANSACTION_LEN],
    pub address: SocketAddr,
}

pub fn binding_request(transaction: &[u8; TRANSACTION_LEN]) -> [u8; REQUEST_LEN] {
    let mut out = [0; REQUEST_LEN];
    out[..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    out[4..8].copy_from_slice(&MAGIC);
    out[8..].copy_from_slice(transaction);
    out
}

/// 仅识别与 `binding_request` 相同的无属性请求，不解释事务 ID。
pub fn is_binding_request(frame: &[u8]) -> bool {
    frame.len() == REQUEST_LEN
        && frame[..2] == BINDING_REQUEST.to_be_bytes()
        && frame[2..4] == [0; 2]
        && frame[4..8] == MAGIC
}

/// XOR mask for an address: RFC 5389/8489 XORs IPv4 with the 4-byte magic cookie only, and
/// IPv6 with cookie + the 12-byte transaction ID of the very same message.
fn address_mask(transaction: &[u8; TRANSACTION_LEN]) -> [u8; 16] {
    let mut mask = [0; 16];
    mask[..4].copy_from_slice(&MAGIC);
    mask[4..].copy_from_slice(transaction);
    mask
}

/// Encodes one XOR-MAPPED-ADDRESS and nothing else, the shape a responder answers with.
pub fn binding_success(transaction: &[u8; TRANSACTION_LEN], address: SocketAddr) -> Vec<u8> {
    let (family, octets) = match address.ip() {
        IpAddr::V4(ip) => (0x01, ip.octets().to_vec()),
        IpAddr::V6(ip) => (0x02, ip.octets().to_vec()),
    };
    let mask = address_mask(transaction);
    // Value is family+port+address; the message length counts the 4-byte attribute header too.
    let value_len = ATTRIBUTE + octets.len();
    let length = ATTRIBUTE + value_len;
    let mut out = vec![0; HEADER + length];
    out[..2].copy_from_slice(&BINDING_SUCCESS.to_be_bytes());
    out[2..4].copy_from_slice(&(length as u16).to_be_bytes());
    out[4..8].copy_from_slice(&MAGIC);
    out[8..20].copy_from_slice(transaction);
    out[20..22].copy_from_slice(&XOR_MAPPED_ADDRESS.to_be_bytes());
    out[22..24].copy_from_slice(&(value_len as u16).to_be_bytes());
    out[25] = family;
    out[26..28].copy_from_slice(&(address.port() ^ PORT_MASK).to_be_bytes());
    for (index, byte) in out[28..].iter_mut().enumerate() {
        // IPv4 keeps the cookie-only mask, so its last 12 mask bytes are never consulted.
        *byte = octets[index] ^ mask[index];
    }
    out
}

/// Parses a Binding success that carries exactly one XOR-MAPPED-ADDRESS with a non-zero port.
/// Every other type is rejected, including the 0x1101 that the DATA demux can classify as a
/// response. A standard MAPPED-ADDRESS is validated but never used as the observation, and only
/// comprehension-optional attributes may be skipped by their strict padded length.
pub fn binding_response(frame: &[u8]) -> Result<BindingSuccess, WireError> {
    if frame.len() < HEADER {
        return Err(WireError::Short);
    }
    if frame[4..8] != MAGIC {
        return Err(WireError::Type);
    }
    if u16::from_be_bytes([frame[0], frame[1]]) != BINDING_SUCCESS {
        return Err(WireError::Type);
    }
    let length = u16::from_be_bytes([frame[2], frame[3]]) as usize;
    if HEADER + length != frame.len() {
        return Err(WireError::Invalid);
    }
    let transaction = frame[8..20].try_into().expect("fixed length");
    let mut address = None;
    let mut offset = HEADER;
    while offset < frame.len() {
        if offset + ATTRIBUTE > frame.len() {
            return Err(WireError::Short);
        }
        let kind = u16::from_be_bytes([frame[offset], frame[offset + 1]]);
        let len = u16::from_be_bytes([frame[offset + 2], frame[offset + 3]]) as usize;
        // The length field excludes padding; every attribute still occupies a 4-byte multiple.
        let padded = (len + 3) & !3;
        let value = offset + ATTRIBUTE;
        if value + padded > frame.len() {
            return Err(WireError::Short);
        }
        match kind {
            XOR_MAPPED_ADDRESS => {
                let parsed = xor_address(&frame[value..value + len], &transaction)?;
                if address.replace(parsed).is_some() {
                    return Err(WireError::Invalid);
                }
            }
            // Never authoritative: a responder may repeat our address unmasked here, but the
            // XOR attribute above stays the only value an observation can come from.
            MAPPED_ADDRESS => mapped_address(&frame[value..value + len])?,
            _ if kind < COMPREHENSION_OPTIONAL => return Err(WireError::Type),
            _ => {}
        }
        offset = value + padded;
    }
    match address {
        Some(address) => Ok(BindingSuccess {
            transaction,
            address,
        }),
        None => Err(WireError::Invalid),
    }
}

fn xor_address(value: &[u8], transaction: &[u8; TRANSACTION_LEN]) -> Result<SocketAddr, WireError> {
    if value.len() < ATTRIBUTE {
        return Err(WireError::Invalid);
    }
    let port = u16::from_be_bytes([value[2], value[3]]) ^ PORT_MASK;
    let encoded = &value[4..];
    let mask = address_mask(transaction);
    let ip = match (value[1], encoded.len()) {
        (0x01, 4) => IpAddr::V4(Ipv4Addr::new(
            encoded[0] ^ mask[0],
            encoded[1] ^ mask[1],
            encoded[2] ^ mask[2],
            encoded[3] ^ mask[3],
        )),
        (0x02, 16) => {
            let mut bytes = [0; 16];
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte = encoded[index] ^ mask[index];
            }
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        _ => return Err(WireError::Invalid),
    };
    if port == 0 {
        return Err(WireError::Invalid);
    }
    Ok(SocketAddr::new(ip, port))
}

/// Strict shape check for the unmasked MAPPED-ADDRESS attribute, whose value is ignored.
fn mapped_address(value: &[u8]) -> Result<(), WireError> {
    if value.len() < ATTRIBUTE {
        return Err(WireError::Invalid);
    }
    match (value[1], value.len()) {
        (0x01, 8) | (0x02, 20) => Ok(()),
        _ => Err(WireError::Invalid),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4() -> SocketAddr {
        "127.0.0.1:40000".parse().unwrap()
    }

    #[test]
    fn request_golden_and_strict_response_round_trip() {
        let request = binding_request(&[7; 12]);
        assert!(is_binding_request(&request));
        assert!(!is_binding_request(&request[..REQUEST_LEN - 1]));
        assert!(!is_binding_request(&binding_success(&[7; 12], v4())));
        for index in 0..8 {
            let mut bad = request;
            bad[index] ^= 1;
            assert!(!is_binding_request(&bad));
        }
        assert_eq!(
            binding_request(&[7; 12]),
            [
                0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7
            ]
        );
        assert_eq!(
            binding_success(&[7; 12], v4()),
            vec![
                0x01, 0x01, 0x00, 0x0c, 0x21, 0x12, 0xa4, 0x42, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
                0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xbd, 0x52, 0x5e, 0x12, 0xa4, 0x43
            ]
        );
        let v6: SocketAddr = "[::1]:4660".parse().unwrap();
        let mut expected = vec![
            0x01, 0x01, 0x00, 0x18, 0x21, 0x12, 0xa4, 0x42, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
            0x00, 0x20, 0x00, 0x14, 0x00, 0x02, 0x33, 0x26,
        ];
        // IPv6 XORs with the cookie followed by this message's own transaction ID.
        expected.extend([0x21, 0x12, 0xa4, 0x42]);
        expected.extend([0x07; 11]);
        expected.push(0x07 ^ 0x01);
        assert_eq!(binding_success(&[7; 12], v6), expected);
        for address in [v4(), v6] {
            let frame = binding_success(&[7; 12], address);
            assert_eq!(
                binding_response(&frame).unwrap(),
                BindingSuccess {
                    transaction: [7; 12],
                    address
                }
            );
        }
    }

    #[test]
    fn truncation_length_padding_and_optional_attributes_are_strict() {
        let frame = binding_success(&[7; 12], v4());
        for len in 0..frame.len() {
            assert!(binding_response(&frame[..len]).is_err(), "{len}");
        }
        for extra in 1..8 {
            let mut longer = frame.clone();
            longer.extend(vec![0; extra]);
            assert_eq!(binding_response(&longer), Err(WireError::Invalid));
        }
        let mut optional = vec![0; 20];
        optional.copy_from_slice(&frame[..20]);
        // A 3-byte unknown optional attribute pads its length to 4, so it occupies 8 bytes;
        // with the XOR attribute (12) after it the message length covers 20 attribute bytes.
        optional[2..4].copy_from_slice(&20u16.to_be_bytes());
        optional.extend([0x80, 0x22, 0x00, 0x03, 1, 2, 3, 0]);
        optional.extend_from_slice(&frame[20..]);
        assert_eq!(
            binding_response(&optional).unwrap(),
            BindingSuccess {
                transaction: [7; 12],
                address: v4()
            }
        );
        // A declared value longer than the remaining frame is a truncation.
        let mut ragged = vec![0; 20];
        ragged.copy_from_slice(&frame[..20]);
        ragged[2..4].copy_from_slice(&8u16.to_be_bytes());
        ragged.extend([0x00, 0x20, 0x00, 0x10, 1, 2, 3, 4]);
        assert_eq!(binding_response(&ragged), Err(WireError::Short));
    }

    #[test]
    fn wrong_type_family_port_and_duplicate_attribute_are_rejected() {
        let frame = binding_success(&[7; 12], v4());
        for message_type in [0x1101u16, 0x0001, 0x0102, 0x0111] {
            let mut wrong = frame.clone();
            wrong[..2].copy_from_slice(&message_type.to_be_bytes());
            assert_eq!(
                binding_response(&wrong),
                Err(WireError::Type),
                "{message_type}"
            );
        }
        let mut magic = frame.clone();
        magic[4] ^= 1;
        assert_eq!(binding_response(&magic), Err(WireError::Type));
        let mut family = frame.clone();
        family[25] = 0x03;
        assert_eq!(binding_response(&family), Err(WireError::Invalid));
        let mut port = frame.clone();
        port[26..28].copy_from_slice(&PORT_MASK.to_be_bytes());
        assert_eq!(binding_response(&port), Err(WireError::Invalid));
        let mut duplicate = frame.clone();
        // One extra well-formed XOR attribute, so only the duplication itself is wrong.
        duplicate.extend_from_slice(&frame[20..]);
        duplicate[2..4].copy_from_slice(&24u16.to_be_bytes());
        assert_eq!(binding_response(&duplicate), Err(WireError::Invalid));
        let mut missing = frame.clone();
        missing[2..4].copy_from_slice(&0u16.to_be_bytes());
        missing.truncate(20);
        assert_eq!(binding_response(&missing), Err(WireError::Invalid));
        let mut oversized_attribute = frame.clone();
        oversized_attribute[23] = 0x0c;
        assert_eq!(
            binding_response(&oversized_attribute),
            Err(WireError::Short)
        );
        // A comprehension-required attribute this codec does not implement must be refused
        // instead of skipped, even though its declared length is well formed.
        let mut required = vec![0; 20];
        required.copy_from_slice(&frame[..20]);
        required[2..4].copy_from_slice(&20u16.to_be_bytes());
        required.extend([0x00, 0x03, 0x00, 0x04, 0, 0, 0, 0]);
        required.extend_from_slice(&frame[20..]);
        assert_eq!(binding_response(&required), Err(WireError::Type));
        // The standard unmasked MAPPED-ADDRESS is checked for shape but never used.
        let mut mapped = vec![0; 20];
        mapped.copy_from_slice(&frame[..20]);
        mapped[2..4].copy_from_slice(&24u16.to_be_bytes());
        mapped.extend([0x00, 0x01, 0x00, 0x08, 0x00, 0x01, 0x99, 0x99, 192, 0, 2, 1]);
        mapped.extend_from_slice(&frame[20..]);
        assert_eq!(
            binding_response(&mapped).unwrap(),
            BindingSuccess {
                transaction: [7; 12],
                address: v4()
            }
        );
        let mut ragged_mapped = mapped.clone();
        // The MAPPED-ADDRESS family byte is not a known family.
        ragged_mapped[25] = 0x07;
        assert_eq!(binding_response(&ragged_mapped), Err(WireError::Invalid));
    }

    #[test]
    fn every_expedited_byte_is_detected_or_visible() {
        let transaction = [7; 12];
        for address in [v4(), "[::1]:4660".parse().unwrap()] {
            let frame = binding_success(&transaction, address);
            for index in 0..frame.len() {
                // Byte 24 is the reserved XOR-MAPPED-ADDRESS field, ignored on reception.
                if index == 24 {
                    continue;
                }
                let mut tampered = frame.clone();
                tampered[index] ^= 1;
                if let Ok(parsed) = binding_response(&tampered) {
                    assert_ne!(
                        (parsed.transaction, parsed.address),
                        (transaction, address),
                        "byte {index}"
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod interoperability_tests {
    use super::*;

    #[test]
    fn rfc5769_ipv6_xor_mapped_address_uses_cookie_and_transaction() {
        // RFC 5769 section 2.3 XOR-MAPPED-ADDRESS, without the unrelated optional attributes.
        let frame = [
            0x01, 0x01, 0x00, 0x18, 0x21, 0x12, 0xa4, 0x42, 0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34,
            0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae, 0x00, 0x20, 0x00, 0x14, 0x00, 0x02, 0xa1, 0x47,
            0x01, 0x13, 0xa9, 0xfa, 0xa5, 0xd3, 0xf1, 0x79, 0xbc, 0x25, 0xf4, 0xb5, 0xbe, 0xd2,
            0xb9, 0xd9,
        ];
        let expected: SocketAddr = "[2001:db8:1234:5678:11:2233:4455:6677]:32853"
            .parse()
            .unwrap();
        let transaction = frame[8..20].try_into().unwrap();
        assert_eq!(
            binding_response(&frame).unwrap(),
            BindingSuccess {
                transaction,
                address: expected
            }
        );
        assert_eq!(binding_success(&transaction, expected), frame);
    }
}
