//! DATA v1 wire format. Header bytes 1–3 are mutable hop-by-hop.
pub mod bench;
pub mod control;
pub mod cookie;
pub mod envelope;
pub mod fragment;
pub mod guest;
pub mod pmtu;
pub mod stun;

pub const HEADER_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
/// Per-hop HopAuth tag appended after the end-to-end DATA frame and its AEAD tag.
pub const HOP_TAG_LEN: usize = 16;
pub const MIN_LEN: usize = HEADER_LEN + TAG_LEN;
/// 最小可接受的 DATA 帧预算。
pub const DATA_FRAME_MIN: usize = 1200;
/// Largest DATA frame budget accepted on a verified path.
pub const DATA_FRAME_MAX: usize = 1472;
pub const DATA_PREFIX: u8 = 0x11;

#[derive(Debug, PartialEq, Eq)]
pub enum WireError {
    Short,
    Type,
    Invalid,
    TooLong,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataHeader {
    pub ttl: u8,
    pub label: u16,
    pub counter: u64,
}

/// Relay validation reads only bytes 0..4, never the Counter or ciphertext.
pub fn hop_fields(frame: &[u8]) -> Result<(u8, u16), WireError> {
    if frame.len() < MIN_LEN {
        return Err(WireError::Short);
    }
    if frame.len() > u16::MAX as usize {
        return Err(WireError::TooLong);
    }
    if !matches!(frame[0], DATA_PREFIX | fragment::DATA_PREFIX) {
        return Err(WireError::Type);
    }
    let ttl = frame[1];
    let label = u16::from_be_bytes([frame[2], frame[3]]);
    if ttl == 0 || label == 0 {
        return Err(WireError::Invalid);
    }
    Ok((ttl, label))
}

impl DataHeader {
    pub fn decode(frame: &[u8]) -> Result<Self, WireError> {
        let (ttl, label) = hop_fields(frame)?;
        Ok(Self {
            ttl,
            label,
            counter: u64::from_be_bytes(frame[4..12].try_into().expect("length checked")),
        })
    }

    pub fn encode_prefix(&self) -> Result<[u8; HEADER_LEN], WireError> {
        self.encode_with_prefix(DATA_PREFIX)
    }

    pub fn encode_with_prefix(&self, prefix: u8) -> Result<[u8; HEADER_LEN], WireError> {
        if !matches!(prefix, DATA_PREFIX | fragment::DATA_PREFIX) {
            return Err(WireError::Type);
        }
        if self.ttl == 0 || self.label == 0 {
            return Err(WireError::Invalid);
        }
        let mut out = [0; HEADER_LEN];
        out[0] = prefix;
        out[1] = self.ttl;
        out[2..4].copy_from_slice(&self.label.to_be_bytes());
        out[4..12].copy_from_slice(&self.counter.to_be_bytes());
        Ok(out)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum FrameKind {
    Data,
    Control,
    Cookie,
    Stun,
    Pmtu,
    Unknown,
}

/// Classifies a datagram without accepting unsolicited STUN responses.
pub fn classify(frame: &[u8]) -> FrameKind {
    classify_with_stun(frame, None)
}

/// Only an outstanding transaction may take precedence over a colliding DATA prefix.
/// The caller must also check the response source against its STUN server.
pub fn classify_with_stun(frame: &[u8], expected_transaction: Option<&[u8; 12]>) -> FrameKind {
    if frame.starts_with(b"CTRL") {
        return FrameKind::Control;
    }
    if frame.starts_with(b"COOK") {
        return FrameKind::Cookie;
    }
    if frame.starts_with(pmtu::MAGIC) {
        return FrameKind::Pmtu;
    }
    if frame.len() >= 20
        && frame[0] & 0xc0 == 0
        && frame[4..8] == [0x21, 0x12, 0xa4, 0x42]
        && u16::from_be_bytes([frame[2], frame[3]]) as usize + 20 == frame.len()
        && (frame.len() - 20).is_multiple_of(4)
    {
        let message_type = u16::from_be_bytes([frame[0], frame[1]]);
        let response = matches!(message_type & 0x0110, 0x0100 | 0x0110);
        let expected = expected_transaction.is_some_and(|id| frame[8..20] == *id);
        if matches!(message_type, 0x0001 | 0x0011) || (response && expected) {
            return FrameKind::Stun;
        }
    }
    if matches!(
        frame.first(),
        Some(&DATA_PREFIX) | Some(&fragment::DATA_PREFIX)
    ) {
        FrameKind::Data
    } else {
        FrameKind::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn golden() {
        let h = DataHeader {
            ttl: 8,
            label: 100,
            counter: 1,
        };
        let expected = [0x11, 8, 0, 100, 0, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(h.encode_prefix().unwrap(), expected);
        let mut frame = expected.to_vec();
        frame.extend([0; 16]);
        assert_eq!(DataHeader::decode(&frame), Ok(h));
        frame[1] = 7;
        frame[3] = 42;
        assert_eq!(
            DataHeader::decode(&frame).unwrap().encode_prefix().unwrap(),
            [0x11, 7, 0, 42, 0, 0, 0, 0, 0, 0, 0, 1]
        );
    }
    #[test]
    fn malformed() {
        for n in [0, 11, 12, 27] {
            assert_eq!(DataHeader::decode(&vec![0; n]), Err(WireError::Short));
        }
        let mut frame = vec![0; MIN_LEN];
        frame[0] = DATA_PREFIX;
        frame[1] = 1;
        frame[3] = 1;
        assert!(DataHeader::decode(&frame).is_ok());
        frame[3] = 0;
        assert_eq!(DataHeader::decode(&frame), Err(WireError::Invalid));
        frame[3] = 1;
        frame[0] = 0x21;
        assert_eq!(DataHeader::decode(&frame), Err(WireError::Type));
        frame[0] = DATA_PREFIX;
        frame.resize(65536, 0);
        assert_eq!(DataHeader::decode(&frame), Err(WireError::TooLong));
        for n in 0..512 {
            let bytes = vec![n as u8; n];
            let _ = DataHeader::decode(&bytes);
            let _ = classify(&bytes);
        }
    }
}

#[cfg(test)]
mod demux_tests {
    use super::*;

    fn stun(message_type: u16) -> Vec<u8> {
        let mut frame = vec![0; 28];
        frame[..2].copy_from_slice(&message_type.to_be_bytes());
        frame[2..4].copy_from_slice(&8u16.to_be_bytes());
        frame[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
        frame[8..20].fill(7);
        frame
    }

    #[test]
    fn only_matching_stun_response_can_override_data_prefix() {
        let mut frame = stun(0x1101);
        assert_eq!(classify(&frame), FrameKind::Data);
        assert_eq!(classify_with_stun(&frame, Some(&[8; 12])), FrameKind::Data);
        assert_eq!(classify_with_stun(&frame, Some(&[7; 12])), FrameKind::Stun);
        frame[4] ^= 1;
        assert_eq!(classify_with_stun(&frame, Some(&[7; 12])), FrameKind::Data);
    }

    #[test]
    fn pmtu_magic_has_its_own_class_even_for_malformed_packets() {
        assert_eq!(classify(b"PMTU"), FrameKind::Pmtu);
        assert_eq!(classify_with_stun(b"PMTU", Some(&[7; 12])), FrameKind::Pmtu);
        assert_eq!(classify(b"PMT"), FrameKind::Unknown);
        assert_eq!(classify(b"CTRL"), FrameKind::Control);
        assert_eq!(classify(b"COOK"), FrameKind::Cookie);
        assert_eq!(classify(&[DATA_PREFIX]), FrameKind::Data);
        assert_eq!(classify(&[fragment::DATA_PREFIX]), FrameKind::Data);
    }

    #[test]
    fn unsolicited_responses_and_unsupported_requests_are_not_stun() {
        assert_eq!(classify(&stun(0x0101)), FrameKind::Unknown);
        assert_eq!(classify(&stun(0x0002)), FrameKind::Unknown);
        assert_eq!(classify(&stun(0x0001)), FrameKind::Stun);
        assert_eq!(classify(&stun(0x0011)), FrameKind::Stun);
        assert_eq!(classify(b"COOK"), FrameKind::Cookie);
        assert_eq!(classify(b"MCK"), FrameKind::Unknown);
    }
}

#[cfg(test)]
mod fragment_type_tests {
    use super::*;
    #[test]
    fn registered_fragment_type_uses_the_same_twelve_byte_header() {
        let header = DataHeader {
            ttl: 8,
            label: 100,
            counter: 1,
        };
        let prefix = header.encode_with_prefix(fragment::DATA_PREFIX).unwrap();
        assert_eq!(prefix, [0x12, 8, 0, 100, 0, 0, 0, 0, 0, 0, 0, 1]);
        let mut frame = prefix.to_vec();
        frame.extend([0; 16]);
        assert_eq!(classify(&frame), FrameKind::Data);
        assert_eq!(DataHeader::decode(&frame), Ok(header));
        frame[0] = 0x13;
        assert_eq!(DataHeader::decode(&frame), Err(WireError::Type));
        assert!(header.encode_with_prefix(0x13).is_err());
    }
}
