// SPDX-License-Identifier: GPL-2.0-or-later
pub const DATA_PREFIX: u8 = 0x11;
pub const FRAGMENT_PREFIX: u8 = 0x12;
pub const HEADER_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
pub const MIN_LEN: usize = HEADER_LEN + TAG_LEN;
const DATA_AAD_DOMAIN: &[u8] = b"mesh-data-v1\0";
pub const AAD_LEN: usize = DATA_AAD_DOMAIN.len() + 114;

pub fn data_aad(
    prefix: u8,
    scope: &[u8; 32],
    initiator: &[u8; 32],
    responder: &[u8; 32],
    direction: u8,
    epoch: &[u8; 16],
) -> [u8; AAD_LEN] {
    let mut out = [0; AAD_LEN];
    out[..13].copy_from_slice(DATA_AAD_DOMAIN);
    out[13] = prefix;
    out[14..46].copy_from_slice(scope);
    out[46..78].copy_from_slice(initiator);
    out[78..110].copy_from_slice(responder);
    out[110] = direction;
    out[111..].copy_from_slice(epoch);
    out
}

#[derive(Debug, PartialEq, Eq)]
pub enum WireError {
    Short,
    Type,
    Invalid,
    TooLong,
}

pub fn decode_hop(bytes: [u8; 4], len: usize) -> Result<(u8, u16), WireError> {
    if len < MIN_LEN {
        return Err(WireError::Short);
    }
    if len > u16::MAX as usize {
        return Err(WireError::TooLong);
    }
    let [prefix, ttl, high, low] = bytes;
    if !matches!(prefix, DATA_PREFIX | FRAGMENT_PREFIX) {
        return Err(WireError::Type);
    }
    let label = u16::from_be_bytes([high, low]);
    if ttl == 0 || label == 0 {
        return Err(WireError::Invalid);
    }
    Ok((ttl, label))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataHeader {
    pub ttl: u8,
    pub label: u16,
    pub counter: u64,
}

pub fn hop_fields(frame: &[u8]) -> Result<(u8, u16), WireError> {
    let bytes = frame.first_chunk().ok_or(WireError::Short)?;
    decode_hop(*bytes, frame.len())
}

impl DataHeader {
    pub fn decode(frame: &[u8]) -> Result<Self, WireError> {
        let bytes = frame.first_chunk::<HEADER_LEN>().ok_or(WireError::Short)?;
        Self::decode_header(bytes, frame.len())
    }

    pub fn decode_header(bytes: &[u8; HEADER_LEN], len: usize) -> Result<Self, WireError> {
        let [prefix, ttl, high, low, counter @ ..] = *bytes;
        let (ttl, label) = decode_hop([prefix, ttl, high, low], len)?;
        Ok(Self {
            ttl,
            label,
            counter: u64::from_be_bytes(counter),
        })
    }

    pub fn encode_prefix(&self) -> Result<[u8; HEADER_LEN], WireError> {
        self.encode_with_prefix(DATA_PREFIX)
    }

    pub fn encode_with_prefix(&self, prefix: u8) -> Result<[u8; HEADER_LEN], WireError> {
        if !matches!(prefix, DATA_PREFIX | FRAGMENT_PREFIX) {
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
