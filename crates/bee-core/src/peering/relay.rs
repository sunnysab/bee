//! 跨网密文中继的线格式。外层由已认证的跨网 peering 会话保护；本层只携带
//! 目标地址和中继成员帧，不解释也不解密其中的业务负载。

use crate::{DecodeError, NodeId, Result};

const MAGIC: &[u8; 4] = b"BRF1";
const VERSION: u8 = 1;
pub const RELAY_FRAME_MAGIC: [u8; 4] = *MAGIC;
/// 中继帧头之外的成员帧上限，覆盖普通 DATA 与控制信封。
pub const RELAY_FRAME_MAX_PAYLOAD: usize = 2048;
pub const RELAY_FRAME_OVERHEAD: usize = 4 + 1 + 32 + 32;

/// 中继节点只读该头并转发 `payload`；业务明文只存在于端到端成员加密之内。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayFrame {
    pub source: NodeId,
    pub target: NodeId,
    pub payload: Vec<u8>,
}

impl RelayFrame {
    pub fn validate(&self) -> Result<()> {
        if self.source == [0; 32]
            || self.target == [0; 32]
            || self.source == self.target
            || self.payload.is_empty()
            || self.payload.len() > RELAY_FRAME_MAX_PAYLOAD
        {
            return Err(DecodeError::InvalidValue {
                field: "peering relay frame",
                reason: "identities must be nonzero and distinct, and the payload bounded",
            }
            .into());
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = Vec::with_capacity(RELAY_FRAME_OVERHEAD + self.payload.len());
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        out.extend_from_slice(&self.source);
        out.extend_from_slice(&self.target);
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn is_frame(bytes: &[u8]) -> bool {
        bytes.starts_with(MAGIC)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if !bytes.starts_with(MAGIC) {
            return Err(DecodeError::InvalidMagic {
                field: "peering relay frame",
            }
            .into());
        }
        if bytes.get(4) != Some(&VERSION) || bytes.len() < RELAY_FRAME_OVERHEAD {
            return Err(DecodeError::InvalidValue {
                field: "peering relay frame",
                reason: "unsupported version or truncated header",
            }
            .into());
        }
        let source = bytes[5..37].try_into().expect("width checked");
        let target = bytes[37..69].try_into().expect("width checked");
        let frame = Self {
            source,
            target,
            payload: bytes[69..].to_vec(),
        };
        frame.validate()?;
        Ok(frame)
    }
}
