//! End-to-end encrypted fragment payload ABI (DATA Type=2), ADR-0006.
//!
//! The fixed header lives inside the AEAD ciphertext, so a relay never parses it:
//! `FragmentID:u64 || TotalLen:u16 || Offset:u16 || Chunk[1..]`, all big-endian.
use crate::WireError;

/// Fragment header length, distinct from the 12B hop-by-hop DATA header.
pub const HEADER_LEN: usize = 12;
/// Largest inner IP packet this ABI fragments; jumbograms are rejected.
pub const MAX_PACKET_LEN: usize = 65535;
/// Bounded fragment count per group.
pub const MAX_FRAGMENTS: usize = 64;
/// Complete DATA prefix byte of an encrypted fragment; `0x11` stays a whole packet.
pub use bee_dataplane::FRAGMENT_PREFIX as DATA_PREFIX;
/// IPv4 allows 20B inner packets, IPv6 40B; anything shorter is not an IP packet.
const MIN_TOTAL: u16 = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FragmentHeader {
    pub id: u64,
    pub total: u16,
    pub offset: u16,
}

impl FragmentHeader {
    /// Encodes one fragment payload. The chunk must be non-empty and in range.
    pub fn encode(&self, chunk: &[u8]) -> Result<Vec<u8>, WireError> {
        self.check(chunk)?;
        let mut out = Vec::with_capacity(HEADER_LEN + chunk.len());
        out.extend(self.id.to_be_bytes());
        out.extend(self.total.to_be_bytes());
        out.extend(self.offset.to_be_bytes());
        out.extend(chunk);
        Ok(out)
    }

    /// Splits a decrypted payload into header and chunk without trusting either.
    pub fn decode(payload: &[u8]) -> Result<(Self, &[u8]), WireError> {
        if payload.len() < HEADER_LEN {
            return Err(WireError::Short);
        }
        let header = Self {
            id: u64::from_be_bytes(payload[..8].try_into().expect("length checked")),
            total: u16::from_be_bytes([payload[8], payload[9]]),
            offset: u16::from_be_bytes([payload[10], payload[11]]),
        };
        let chunk = &payload[HEADER_LEN..];
        header.check(chunk)?;
        Ok((header, chunk))
    }

    /// Rejects empty fragments, non-IP totals and out-of-range slices.
    fn check(&self, chunk: &[u8]) -> Result<(), WireError> {
        if chunk.is_empty() || self.total < MIN_TOTAL {
            return Err(WireError::Invalid);
        }
        if usize::from(self.offset) + chunk.len() > usize::from(self.total) {
            return Err(WireError::Invalid);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adr_byte_vectors() {
        let header = FragmentHeader {
            id: 0x0102_0304_0506_0708,
            total: 1280,
            offset: 1144,
        };
        assert_eq!(
            header.encode(&[0xaa, 0xbb]).unwrap(),
            [
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x05, 0x00, 0x04, 0x78, 0xaa, 0xbb
            ]
        );
        // A zero FragmentID is legal: it is the group's first reserved Counter.
        let first = FragmentHeader {
            id: 0,
            total: 1280,
            offset: 0,
        };
        let chunk = vec![0; 1144];
        let encoded = first.encode(&chunk).unwrap();
        assert_eq!(
            &encoded[..HEADER_LEN],
            &[0, 0, 0, 0, 0, 0, 0, 0, 0x05, 0x00, 0x00, 0x00][..]
        );
        assert_eq!(encoded.len(), 12 + 1144);
        assert_eq!(FragmentHeader::decode(&encoded), Ok((first, &chunk[..])));
        let last = FragmentHeader {
            id: 0,
            total: 1280,
            offset: 1144,
        };
        let tail = vec![0; 136];
        assert_eq!(
            FragmentHeader::decode(&last.encode(&tail).unwrap()),
            Ok((last, &tail[..]))
        );
    }

    #[test]
    fn rejects_empty_short_and_out_of_range() {
        let min = FragmentHeader {
            id: 1,
            total: 20,
            offset: 0,
        };
        assert_eq!(min.encode(&[]), Err(WireError::Invalid));
        assert!(min.encode(&[0; 20]).is_ok());
        let tiny = FragmentHeader {
            id: 1,
            total: 19,
            offset: 0,
        };
        assert_eq!(tiny.encode(&[0; 19]), Err(WireError::Invalid));
        let past_end = FragmentHeader {
            id: 1,
            total: 40,
            offset: 20,
        };
        assert_eq!(past_end.encode(&[0; 21]), Err(WireError::Invalid));
        assert!(past_end.encode(&[0; 20]).is_ok());

        assert_eq!(FragmentHeader::decode(&[]), Err(WireError::Short));
        assert_eq!(FragmentHeader::decode(&[0; 11]), Err(WireError::Short));
        assert_eq!(FragmentHeader::decode(&[0; 12]), Err(WireError::Invalid));
        let mut short_total = vec![0; 13];
        short_total[8..10].copy_from_slice(&19u16.to_be_bytes());
        assert_eq!(
            FragmentHeader::decode(&short_total),
            Err(WireError::Invalid)
        );
        let mut truncated = vec![0; 33];
        truncated[8..10].copy_from_slice(&20u16.to_be_bytes());
        assert_eq!(FragmentHeader::decode(&truncated), Err(WireError::Invalid));
        let mut oversized = vec![0; HEADER_LEN + MAX_PACKET_LEN + 1];
        oversized[8..10].copy_from_slice(&(MAX_PACKET_LEN as u16).to_be_bytes());
        assert_eq!(FragmentHeader::decode(&oversized), Err(WireError::Invalid));
        assert!(FragmentHeader::decode(&oversized[..HEADER_LEN + MAX_PACKET_LEN]).is_ok());
    }
}
