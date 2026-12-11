//! 一跳 PMTU 探测数据报的线格式；认证由调用方完成。
use crate::{DATA_FRAME_MAX, DATA_FRAME_MIN, WireError};

pub const MAGIC: &[u8; 4] = b"PMTU";
pub const VERSION: u8 = 1;
pub const HEADER_LEN: usize = 40;
pub const MAC_LEN: usize = 16;
pub const MIN_LEN: usize = HEADER_LEN + MAC_LEN;
pub const MAX_LEN: usize = DATA_FRAME_MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Request,
    Ack,
}

/// 报文字段与认证输入始终来自同一份原始字节。
#[derive(Debug)]
pub struct Packet<'a> {
    bytes: &'a [u8],
    kind: Kind,
}

impl<'a> Packet<'a> {
    pub fn decode(bytes: &'a [u8]) -> Result<Self, WireError> {
        if bytes.len() < MIN_LEN {
            return Err(WireError::Short);
        }
        if bytes.len() > MAX_LEN {
            return Err(WireError::TooLong);
        }
        if &bytes[..4] != MAGIC || bytes[4] != VERSION {
            return Err(WireError::Type);
        }
        let kind = match bytes[5] {
            1 => Kind::Request,
            2 => Kind::Ack,
            _ => return Err(WireError::Type),
        };
        let measured_len = u16::from_be_bytes([bytes[22], bytes[23]]) as usize;
        if !(DATA_FRAME_MIN..=DATA_FRAME_MAX).contains(&measured_len) {
            return Err(WireError::Invalid);
        }
        match kind {
            Kind::Request if bytes.len() != measured_len => return Err(WireError::Invalid),
            Kind::Request
                if bytes[HEADER_LEN..bytes.len() - MAC_LEN]
                    .iter()
                    .any(|b| *b != 0) =>
            {
                return Err(WireError::Invalid);
            }
            Kind::Ack if bytes.len() != MIN_LEN => return Err(WireError::Invalid),
            _ => {}
        }
        Ok(Self { bytes, kind })
    }

    pub fn request(
        nonce: [u8; 16],
        measured_len: u16,
        epoch: [u8; 16],
        mac: [u8; MAC_LEN],
    ) -> Result<Vec<u8>, WireError> {
        Self::encode(Kind::Request, nonce, measured_len, epoch, mac)
    }

    pub fn ack(
        nonce: [u8; 16],
        measured_len: u16,
        epoch: [u8; 16],
        mac: [u8; MAC_LEN],
    ) -> Result<Vec<u8>, WireError> {
        Self::encode(Kind::Ack, nonce, measured_len, epoch, mac)
    }

    fn encode(
        kind: Kind,
        nonce: [u8; 16],
        measured_len: u16,
        epoch: [u8; 16],
        mac: [u8; MAC_LEN],
    ) -> Result<Vec<u8>, WireError> {
        let size = usize::from(measured_len);
        if !(DATA_FRAME_MIN..=DATA_FRAME_MAX).contains(&size) {
            return Err(WireError::Invalid);
        }
        let len = match kind {
            Kind::Request => size,
            Kind::Ack => MIN_LEN,
        };
        let mut bytes = vec![0; len];
        bytes[..4].copy_from_slice(MAGIC);
        bytes[4] = VERSION;
        bytes[5] = match kind {
            Kind::Request => 1,
            Kind::Ack => 2,
        };
        bytes[6..22].copy_from_slice(&nonce);
        bytes[22..24].copy_from_slice(&measured_len.to_be_bytes());
        bytes[24..40].copy_from_slice(&epoch);
        bytes[len - MAC_LEN..].copy_from_slice(&mac);
        Ok(bytes)
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    pub fn nonce(&self) -> &[u8; 16] {
        self.bytes[6..22].try_into().expect("长度已校验")
    }

    pub fn measured_len(&self) -> u16 {
        u16::from_be_bytes([self.bytes[22], self.bytes[23]])
    }

    pub fn epoch(&self) -> &[u8; 16] {
        self.bytes[24..40].try_into().expect("长度已校验")
    }

    /// 不包含尾部 MAC；网络、方向及协议域由认证层绑定。
    pub fn authenticated_bytes(&self) -> &'a [u8] {
        &self.bytes[..self.bytes.len() - MAC_LEN]
    }

    pub fn mac(&self) -> &[u8; MAC_LEN] {
        self.bytes[self.bytes.len() - MAC_LEN..]
            .try_into()
            .expect("长度已校验")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_and_ack_round_trip() {
        for size in [1200, 1400, 1472] {
            for kind in [Kind::Request, Kind::Ack] {
                let encoded = match kind {
                    Kind::Request => Packet::request([1; 16], size, [2; 16], [3; 16]),
                    Kind::Ack => Packet::ack([1; 16], size, [2; 16], [3; 16]),
                }
                .unwrap();
                let packet = Packet::decode(&encoded).unwrap();
                assert_eq!(packet.kind(), kind);
                assert_eq!(packet.nonce(), &[1; 16]);
                assert_eq!(packet.epoch(), &[2; 16]);
                assert_eq!(packet.measured_len(), size);
                assert_eq!(packet.mac(), &[3; 16]);
                assert_eq!(
                    packet.authenticated_bytes(),
                    &encoded[..encoded.len() - MAC_LEN]
                );
                assert_eq!(
                    encoded.len(),
                    if kind == Kind::Request {
                        size as usize
                    } else {
                        MIN_LEN
                    }
                );
            }
        }
    }

    #[test]
    fn malformed_frames_are_rejected() {
        let request = Packet::request([1; 16], 1200, [2; 16], [3; 16]).unwrap();
        assert!(Packet::decode(&request[..MIN_LEN - 1]).is_err());
        assert!(Packet::decode(&request[..request.len() - 1]).is_err());
        let mut frame = request.clone();
        frame[HEADER_LEN] = 1;
        assert!(Packet::decode(&frame).is_err());
        for offset in [0, 4, 5] {
            let mut frame = request.clone();
            frame[offset] = 0;
            assert!(Packet::decode(&frame).is_err());
        }
        for size in [0, 1199, 1473, u16::MAX] {
            assert!(Packet::request([0; 16], size, [0; 16], [0; 16]).is_err());
            assert!(Packet::ack([0; 16], size, [0; 16], [0; 16]).is_err());
        }
        let mut ack = Packet::ack([1; 16], 1200, [2; 16], [3; 16]).unwrap();
        ack.push(0);
        assert!(Packet::decode(&ack).is_err());
        ack.resize(MAX_LEN + 1, 0);
        assert!(matches!(Packet::decode(&ack), Err(WireError::TooLong)));
    }
}
