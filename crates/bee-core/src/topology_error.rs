//! 拓扑记录准入、过期、配额和跨域绑定失败；帧结构与字段校验仍保留在通用 Invalid。
crate::domain_error::domain_errors! {
    TopologyError,
    NetworkMismatch => "BAD_NETWORK",
    IssuedInFuture => "ISSUED_IN_FUTURE",
    TicketMismatch => "TICKET_MISMATCH",
    IdentityMismatch => "IDENTITY_MISMATCH",
    RelayNotAuthorized => "RELAY_NOT_AUTHORIZED",
    NodeQuota => "NODE_QUOTA",
    LinkQuota => "LINK_QUOTA",
    LinkOriginQuota => "LINK_ORIGIN_QUOTA",
    CrossLinkQuota => "CROSS_LINK_QUOTA",
    PeeringExpired => "EXPIRED_PEERING",
    CrossPeeringMismatch => "CROSS_PEERING_MISMATCH",
}
