//! Borrowed CONTROL framing. Signature verification and membership belong to bee-core.
//!
//! A frame is broadcast-shaped only when its recipient is the all-zero NodeId, and
//! only the ANNOUNCE family (message types 13, 14 and 16 decimal, i.e. 0x0d, 0x0e
//! and 0x10) may use it. `ROUTE` (0x16, decimal 22) is deliberately absent from that
//! set: a route advertisement is propagated hop by hop and signed for one named direct
//! neighbour, so it must carry a non-zero recipient. Making it broadcast-shaped would
//! either hand every member a record only that neighbour can re-sign onward, or invite
//! an implementation to forward the bytes unchanged; both break the per-neighbour
//! unicast that route dissemination requires.
use crate::WireError;

pub const HEADER_LEN: usize = 25;
pub const BODY_MIN: usize = 186;
pub const UDP_MAX: usize = 1200;
pub const STREAM_MAX: usize = u16::MAX as usize;
/// Fixed CONTROL envelope bytes around the variable payload.
pub const CONTROL_OVERHEAD: usize = HEADER_LEN + BODY_MIN;
pub const UDP_PAYLOAD_MAX: usize = UDP_MAX - CONTROL_OVERHEAD;
pub const STREAM_PAYLOAD_MAX: usize = STREAM_MAX - CONTROL_OVERHEAD;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub message_type: u8,
    pub hop_limit: u8,
    pub body_len: u16,
    pub message_id: [u8; 16],
}

impl Header {
    fn validate(&self) -> Result<(), WireError> {
        if !(1..=0x1b).contains(&self.message_type)
            || !(1..=8).contains(&self.hop_limit)
            || (matches!(
                self.message_type,
                crate::control::CROSS_LINK_CODE | crate::control::multicast::MESSAGE_TYPE
            ) && self.hop_limit != 1)
            || (self.message_type == crate::control::multicast::MESSAGE_TYPE
                && HEADER_LEN + self.body_len as usize > UDP_MAX)
            || (self.body_len as usize) < BODY_MIN
            || HEADER_LEN + self.body_len as usize > STREAM_MAX
        {
            return Err(WireError::Invalid);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; HEADER_LEN], WireError> {
        self.validate()?;
        let mut bytes = [0; HEADER_LEN];
        bytes[..4].copy_from_slice(b"CTRL");
        bytes[4..7].copy_from_slice(&[1, self.message_type, self.hop_limit]);
        bytes[7..9].copy_from_slice(&self.body_len.to_be_bytes());
        bytes[9..].copy_from_slice(&self.message_id);
        Ok(bytes)
    }
}

pub struct SignedFrame<'a> {
    pub header: Header,
    /// 成员网络编号（6 字节，右侧补零）或完整的跨网会话上下文。
    pub network: &'a [u8; 32],
    pub origin_public: &'a [u8; 32],
    pub recipient: &'a [u8; 32],
    pub sequence: u64,
    pub issued: u64,
    pub expires: u64,
    pub payload: &'a [u8],
    pub signature: &'a [u8; 64],
    unsigned_body: &'a [u8],
}

impl<'a> SignedFrame<'a> {
    /// `limit` is a local transport policy, never a value read from the peer.
    pub fn decode(frame: &'a [u8], limit: usize) -> Result<Self, WireError> {
        if frame.len() < CONTROL_OVERHEAD {
            return Err(WireError::Short);
        }
        if frame.len() > limit.min(STREAM_MAX) {
            return Err(WireError::TooLong);
        }
        if !frame.starts_with(b"CTRL") || frame[4] != 1 {
            return Err(WireError::Type);
        }
        let header = Header {
            message_type: frame[5],
            hop_limit: frame[6],
            body_len: u16::from_be_bytes([frame[7], frame[8]]),
            message_id: frame[9..25].try_into().expect("checked header length"),
        };
        header.validate()?;
        if frame.len() != HEADER_LEN + header.body_len as usize {
            return Err(WireError::Invalid);
        }
        let body = &frame[HEADER_LEN..];
        let payload_len = u16::from_be_bytes([body[120], body[121]]) as usize;
        if body.len() != BODY_MIN + payload_len {
            return Err(WireError::Invalid);
        }
        let signature_offset = body.len() - 64;
        let recipient = body[64..96].try_into().expect("checked body length");
        let announce = matches!(header.message_type, 13 | 14 | 16);
        if announce != (recipient == &[0; 32]) {
            return Err(WireError::Invalid);
        }
        Ok(Self {
            header,
            network: body[..32].try_into().expect("checked body length"),
            origin_public: body[32..64].try_into().expect("checked body length"),
            recipient,
            sequence: u64::from_be_bytes(body[96..104].try_into().expect("checked body length")),
            issued: u64::from_be_bytes(body[104..112].try_into().expect("checked body length")),
            expires: u64::from_be_bytes(body[112..120].try_into().expect("checked body length")),
            payload: &body[122..signature_offset],
            signature: body[signature_offset..]
                .try_into()
                .expect("checked signature length"),
            unsigned_body: &body[..signature_offset],
        })
    }

    /// Covers the received bytes, not a deserialized and re-encoded payload.
    pub fn signature_input(&self) -> Vec<u8> {
        let mut input = b"mesh-control-v1\0".to_vec();
        input.extend([1, self.header.message_type]);
        input.extend(self.header.message_id);
        input.extend(self.unsigned_body);
        input
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_matches_published_vector() {
        let header = Header {
            message_type: 6,
            hop_limit: 8,
            body_len: 202,
            message_id: std::array::from_fn(|i| i as u8),
        };
        assert_eq!(
            header.encode().unwrap(),
            [
                0x43, 0x54, 0x52, 0x4c, 1, 6, 8, 0, 0xca, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
                13, 14, 15
            ]
        );
        assert!(SignedFrame::decode(&header.encode().unwrap(), UDP_MAX).is_err());
    }

    #[test]
    fn registered_unicast_codes_include_path_mtu_report() {
        let header = Header {
            message_type: 0x13,
            hop_limit: 1,
            body_len: BODY_MIN as u16,
            message_id: [1; 16],
        };
        assert!(header.encode().is_ok());
        for code in [0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b] {
            assert!(
                Header {
                    message_type: code,
                    ..header.clone()
                }
                .encode()
                .is_ok(),
                "registered code {code:#04x}"
            );
        }
        assert!(
            Header {
                message_type: 0x1c,
                ..header.clone()
            }
            .encode()
            .is_err()
        );
        assert!(
            Header {
                message_type: crate::control::CROSS_LINK_CODE,
                hop_limit: 2,
                ..header.clone()
            }
            .encode()
            .is_err()
        );
        let mut frame = header.encode().unwrap().to_vec();
        frame.resize(HEADER_LEN + BODY_MIN, 0);
        assert!(SignedFrame::decode(&frame, UDP_MAX).is_err());
        frame[HEADER_LEN + 64..HEADER_LEN + 96].fill(1);
        assert!(SignedFrame::decode(&frame, UDP_MAX).is_ok());
        for code in [0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b] {
            frame[5] = code;
            frame[HEADER_LEN + 64..HEADER_LEN + 96].fill(1);
            assert!(SignedFrame::decode(&frame, UDP_MAX).is_ok());
            frame[HEADER_LEN + 64..HEADER_LEN + 96].fill(0);
            assert!(SignedFrame::decode(&frame, UDP_MAX).is_err());
        }
        frame[HEADER_LEN + 64..HEADER_LEN + 96].fill(1);
        frame[6] = 2;
        assert!(SignedFrame::decode(&frame, UDP_MAX).is_err());
    }

    #[test]
    fn payload_budgets_match_whole_frame_limits() {
        assert_eq!(CONTROL_OVERHEAD, 211);
        assert_eq!(UDP_PAYLOAD_MAX, 989);
        assert_eq!(STREAM_PAYLOAD_MAX, 65_324);
        for payload in [UDP_PAYLOAD_MAX, UDP_PAYLOAD_MAX + 1, STREAM_PAYLOAD_MAX] {
            let mut frame = Header {
                message_type: 15,
                hop_limit: 8,
                body_len: (BODY_MIN + payload) as u16,
                message_id: [1; 16],
            }
            .encode()
            .unwrap()
            .to_vec();
            frame.resize(CONTROL_OVERHEAD + payload, 0);
            frame[HEADER_LEN + 64] = 1;
            frame[HEADER_LEN + 120..HEADER_LEN + 122]
                .copy_from_slice(&(payload as u16).to_be_bytes());
            assert_eq!(
                SignedFrame::decode(&frame, UDP_MAX).is_ok(),
                payload == UDP_PAYLOAD_MAX
            );
            assert_eq!(
                SignedFrame::decode(&frame, STREAM_MAX)
                    .unwrap()
                    .payload
                    .len(),
                payload
            );
            if frame.len() == STREAM_MAX {
                frame.push(0);
                assert!(matches!(
                    SignedFrame::decode(&frame, usize::MAX),
                    Err(WireError::TooLong)
                ));
            }
        }
    }

    #[test]
    fn transport_limits_broadcast_rules_and_lengths_are_strict() {
        let mut frame = Header {
            message_type: 15,
            hop_limit: 8,
            body_len: (BODY_MIN + 1000) as u16,
            message_id: [1; 16],
        }
        .encode()
        .unwrap()
        .to_vec();
        frame.resize(HEADER_LEN + BODY_MIN + 1000, 0);
        frame[HEADER_LEN + 64..HEADER_LEN + 96].fill(2);
        frame[HEADER_LEN + 120..HEADER_LEN + 122].copy_from_slice(&1000u16.to_be_bytes());
        assert!(SignedFrame::decode(&frame, UDP_MAX).is_err());
        assert!(SignedFrame::decode(&frame, STREAM_MAX).is_ok());
        for n in 0..frame.len() {
            assert!(SignedFrame::decode(&frame[..n], STREAM_MAX).is_err());
        }
        let mut bad = frame.clone();
        bad.push(0);
        assert!(SignedFrame::decode(&bad, STREAM_MAX).is_err());
        for byte in [5, 6] {
            let mut bad = frame.clone();
            bad[byte] = 0;
            assert!(SignedFrame::decode(&bad, STREAM_MAX).is_err());
        }
        frame[6] = 9;
        assert!(SignedFrame::decode(&frame, STREAM_MAX).is_err());
        frame[6] = 8;
        frame[5] = 13;
        assert!(SignedFrame::decode(&frame, STREAM_MAX).is_err());
        frame[HEADER_LEN + 64..HEADER_LEN + 96].fill(0);
        assert!(SignedFrame::decode(&frame, STREAM_MAX).is_ok());
        frame[5] = 15;
        assert!(SignedFrame::decode(&frame, STREAM_MAX).is_err());
    }
}
