//! Stateless UDP Retry framing; a Retry is not an identity credential.
use crate::WireError;

pub const RETRY_LEN: usize = 42;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Retry {
    pub handshake: [u8; 16],
    pub bucket: u32,
    pub cookie: [u8; 16],
}

impl Retry {
    pub fn encode(&self) -> Result<[u8; RETRY_LEN], WireError> {
        if self.handshake == [0; 16] {
            return Err(WireError::Invalid);
        }
        let mut out = [0; RETRY_LEN];
        out[..6].copy_from_slice(b"COOK\x01\x01");
        out[6..22].copy_from_slice(&self.handshake);
        out[22..26].copy_from_slice(&self.bucket.to_be_bytes());
        out[26..].copy_from_slice(&self.cookie);
        Ok(out)
    }

    pub fn decode(frame: &[u8]) -> Result<Self, WireError> {
        if frame.len() != RETRY_LEN {
            return Err(WireError::Invalid);
        }
        if &frame[..6] != b"COOK\x01\x01" {
            return Err(WireError::Type);
        }
        let retry = Self {
            handshake: frame[6..22].try_into().expect("fixed length"),
            bucket: u32::from_be_bytes(frame[22..26].try_into().expect("fixed length")),
            cookie: frame[26..].try_into().expect("fixed length"),
        };
        if retry.handshake == [0; 16] {
            return Err(WireError::Invalid);
        }
        Ok(retry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_retry_layout_and_strict_lengths() {
        let retry = Retry {
            handshake: [1; 16],
            bucket: 170_000_000,
            cookie: [2; 16],
        };
        let frame = retry.encode().unwrap();
        assert_eq!(&frame[..6], b"COOK\x01\x01");
        assert_eq!(&frame[22..26], &[0x0a, 0x21, 0xfe, 0x80]);
        assert_eq!(Retry::decode(&frame).unwrap(), retry);
        for n in 0..frame.len() {
            assert!(Retry::decode(&frame[..n]).is_err());
        }
        let mut trailing = frame.to_vec();
        trailing.push(0);
        assert!(Retry::decode(&trailing).is_err());
        for offset in [0, 4, 5] {
            let mut bad = frame;
            bad[offset] ^= 1;
            assert!(Retry::decode(&bad).is_err());
        }
    }
}
