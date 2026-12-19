//! 拓扑记录准入、过期、配额和跨域绑定失败；帧结构与字段校验仍保留在通用 Invalid。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TopologyError {
    #[error("topology network mismatch")]
    NetworkMismatch,
    #[error("topology record was issued in the future")]
    IssuedInFuture,
    #[error("topology ticket mismatch")]
    TicketMismatch,
    #[error("topology identity mismatch")]
    IdentityMismatch,
    #[error("relay is not authorized")]
    RelayNotAuthorized,
    #[error("node quota reached")]
    NodeQuota,
    #[error("link quota reached")]
    LinkQuota,
    #[error("link origin quota reached")]
    LinkOriginQuota,
    #[error("cross-link quota reached")]
    CrossLinkQuota,
    #[error("peering has expired")]
    PeeringExpired,
    #[error("cross-peering mismatch")]
    CrossPeeringMismatch,
}
