//! 标签生命周期与入站权限检查的运行时失败；标签索引编码校验仍保留在通用 Invalid。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LabelError {
    #[error("label is stale or expired")]
    StaleOrExpired,
    #[error("invalid label state")]
    BadState,
    #[error("hop authorization is not installed")]
    HopAuthNotInstalled,
    #[error("hop key mismatch")]
    HopKeyMismatch,
    #[error("trusted ingress is forbidden")]
    TrustedIngressForbidden,
    #[error("ingress is forbidden")]
    IngressForbidden,
    #[error("peering label is inactive")]
    PeeringLabelInactive,
    #[error("label is not active")]
    LabelNotActive,
    #[error("label lease has expired")]
    LeaseExpired,
    #[error("next hop is down")]
    NextHopDown,
    #[error("label TTL has expired")]
    TtlExpired,
}
