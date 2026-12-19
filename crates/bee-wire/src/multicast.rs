//! 组播整帧字节布局。解码成功不代表已认证。
use crate::{DATA_FRAME_MAX, HOP_TAG_LEN, TAG_LEN, WireError};

pub const DATA_PREFIX: u8 = 0x13;
pub const COUNTER_BITS: u32 = 60;
pub const COUNTER_MAX: u64 = (1 << COUNTER_BITS) - 1;

pub fn sequence(tree: u8, counter: u64) -> Option<u64> {
    (tree < 16 && (1..=COUNTER_MAX).contains(&counter))
        .then_some((u64::from(tree) << COUNTER_BITS) | counter)
}
pub const HEADER_LEN: usize = 16;
pub const SIGNATURE_LEN: usize = 64;
pub const OVERHEAD: usize = HEADER_LEN + TAG_LEN + SIGNATURE_LEN + HOP_TAG_LEN;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    pub ttl: u8,
    pub label: u16,
    pub content_epoch: u32,
    pub sequence: u64,
    pub ciphertext: &'a [u8],
    pub content_tag: &'a [u8; TAG_LEN],
    pub signature: &'a [u8; SIGNATURE_LEN],
    pub hop_tag: &'a [u8; HOP_TAG_LEN],
}

impl<'a> Frame<'a> {
    fn validate(&self, budget: usize) -> Result<(), WireError> {
        if self.ttl == 0
            || self.label == 0
            || self.content_epoch == 0
            || self.sequence & COUNTER_MAX == 0
            || self.ciphertext.len() < 20
        {
            return Err(WireError::Invalid);
        }
        if self.ciphertext.len() + OVERHEAD > budget.min(DATA_FRAME_MAX) {
            return Err(WireError::TooLong);
        }
        Ok(())
    }

    /// 写入调用方缓冲区。预算取整棵树的实际可用帧长，不自动分片。
    pub fn encode_into(&self, out: &mut [u8], budget: usize) -> Result<usize, WireError> {
        self.validate(budget)?;
        let len = OVERHEAD + self.ciphertext.len();
        let out = out.get_mut(..len).ok_or(WireError::Short)?;
        out[0] = DATA_PREFIX;
        out[1] = self.ttl;
        out[2..4].copy_from_slice(&self.label.to_be_bytes());
        out[4..8].copy_from_slice(&self.content_epoch.to_be_bytes());
        out[8..HEADER_LEN].copy_from_slice(&self.sequence.to_be_bytes());
        let mut pos = HEADER_LEN;
        for bytes in [
            self.ciphertext,
            self.content_tag,
            self.signature,
            self.hop_tag,
        ] {
            out[pos..pos + bytes.len()].copy_from_slice(bytes);
            pos += bytes.len();
        }
        Ok(len)
    }

    pub fn decode(bytes: &'a [u8], budget: usize) -> Result<Self, WireError> {
        let (header, body) = bytes
            .split_first_chunk::<HEADER_LEN>()
            .ok_or(WireError::Short)?;
        if header[0] != DATA_PREFIX {
            return Err(WireError::Type);
        }
        let (body, hop_tag) = body.split_last_chunk().ok_or(WireError::Short)?;
        let (body, signature) = body.split_last_chunk().ok_or(WireError::Short)?;
        let (ciphertext, content_tag) = body.split_last_chunk().ok_or(WireError::Short)?;
        let frame = Self {
            ttl: header[1],
            label: u16::from_be_bytes([header[2], header[3]]),
            content_epoch: u32::from_be_bytes(header[4..8].try_into().unwrap()),
            sequence: u64::from_be_bytes(header[8..].try_into().unwrap()),
            ciphertext,
            content_tag,
            signature,
            hop_tag,
        };
        frame.validate(budget)?;
        Ok(frame)
    }
}
