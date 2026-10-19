//! DATA v1 wire format. Header bytes 1–3 are mutable hop-by-hop.
pub const HEADER_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
pub const MIN_LEN: usize = HEADER_LEN + TAG_LEN;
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
    if frame[0] != DATA_PREFIX {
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
        if self.ttl == 0 || self.label == 0 {
            return Err(WireError::Invalid);
        }
        let mut out = [0; HEADER_LEN];
        out[0] = DATA_PREFIX;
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
    Stun,
    Unknown,
}

pub fn classify(frame: &[u8]) -> FrameKind {
    if frame.first() == Some(&DATA_PREFIX) {
        FrameKind::Data
    } else if frame.starts_with(b"MCTL") {
        FrameKind::Control
    } else if frame.len() >= 20
        && frame[0] & 0xc0 == 0
        && frame[4..8] == [0x21, 0x12, 0xa4, 0x42]
        && u16::from_be_bytes([frame[2], frame[3]]) as usize + 20 == frame.len()
        && (frame.len() - 20).is_multiple_of(4)
    {
        FrameKind::Stun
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
