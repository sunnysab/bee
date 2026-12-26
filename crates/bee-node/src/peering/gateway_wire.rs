//! Guest 网关关系帧的短路由封装。
//!
//! 封装只携带 16 字节不可逆路由标识；目标 Guest、关系、flow 和授权均由本机已验证的
//! flow 状态关联。内部 `RLH1`/`RLT1` 帧和既有签名域保持不变。

use bee_core::{Error, Result, peering::authorization::PeeringAccessCredential};

pub(crate) const ROUTE_MAGIC: &[u8; 4] = b"GRT1";
pub(crate) const ROUTE_ID_LEN: usize = 16;
pub(crate) const ROUTE_HEADER_LEN: usize = 4 + ROUTE_ID_LEN;

pub(crate) type RouteId = [u8; ROUTE_ID_LEN];

pub(crate) fn route_id_for_credential(credential: &PeeringAccessCredential) -> Result<RouteId> {
    let digest = credential.digest()?;
    let mut id = [0u8; ROUTE_ID_LEN];
    id.copy_from_slice(&digest[..ROUTE_ID_LEN]);
    Ok(id)
}

pub(crate) fn route_id_for_credential_bytes(bytes: &[u8]) -> Result<RouteId> {
    let credential = PeeringAccessCredential::decode(bytes)?;
    route_id_for_credential(&credential)
}

pub(crate) fn inner_frame(bytes: &[u8]) -> bool {
    bytes.starts_with(b"RLH1") || bytes.starts_with(b"RLT1")
}

pub(crate) fn encode(route_id: &RouteId, inner: &[u8]) -> Result<Vec<u8>> {
    if !inner_frame(inner) {
        return Err(Error::Invalid("GATEWAY_ROUTE_INNER"));
    }
    let mut out = Vec::with_capacity(ROUTE_HEADER_LEN + inner.len());
    out.extend_from_slice(ROUTE_MAGIC);
    out.extend_from_slice(route_id);
    out.extend_from_slice(inner);
    Ok(out)
}

pub(crate) fn is_route_frame(bytes: &[u8]) -> bool {
    bytes.starts_with(ROUTE_MAGIC)
}

pub(crate) fn decode(bytes: &[u8]) -> Result<Option<(RouteId, &[u8])>> {
    if !is_route_frame(bytes) {
        return Ok(None);
    }
    if bytes.len() <= ROUTE_HEADER_LEN {
        return Err(Error::Decode(bee_core::DecodeError::InvalidLength {
            field: "gateway route frame",
            expected: ROUTE_HEADER_LEN + 1,
            actual: bytes.len(),
        }));
    }
    let mut route_id = [0u8; ROUTE_ID_LEN];
    route_id.copy_from_slice(&bytes[4..ROUTE_HEADER_LEN]);
    let inner = &bytes[ROUTE_HEADER_LEN..];
    if !inner_frame(inner) {
        return Err(Error::Decode(bee_core::DecodeError::InvalidValue {
            field: "gateway route inner frame",
            reason: "unsupported relation frame magic",
        }));
    }
    Ok(Some((route_id, inner)))
}
