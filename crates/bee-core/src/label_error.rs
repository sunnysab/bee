//! 标签生命周期与入站权限检查的运行时失败；标签索引编码校验仍保留在通用 Invalid。
crate::domain_error::domain_errors! {
    LabelError,
    StaleOrExpired => "STALE_OR_EXPIRED",
    BadState => "BAD_STATE",
    HopAuthNotInstalled => "HOP_AUTH_NOT_INSTALLED",
    HopKeyMismatch => "HOP_KEY_MISMATCH",
    TrustedIngressForbidden => "TRUSTED_INGRESS_FORBIDDEN",
    IngressForbidden => "INGRESS_FORBIDDEN",
    PeeringLabelInactive => "PEERING_LABEL_INACTIVE",
    LabelNotActive => "LABEL_NOT_ACTIVE",
    LeaseExpired => "LEASE_EXPIRED",
    NextHopDown => "NEXT_HOP_DOWN",
    TtlExpired => "TTL_EXPIRED",
}
