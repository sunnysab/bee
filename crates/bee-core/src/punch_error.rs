//! 自治打洞消息处理与限流的失败；字段语法校验仍保留在通用 Invalid。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PunchError {
    #[error("no punch pair available")]
    NoPair,
    #[error("punch was cancelled")]
    Cancelled,
    #[error("punch conflict")]
    Conflict,
    #[error("punch drift challenge mismatch")]
    DriftChallengeMismatch,
    #[error("unexpected punch drift challenge")]
    DriftChallengeUnexpected,
    #[error("punch drift challenge cannot be verified")]
    DriftChallengeUnverifiable,
    #[error("punch has expired")]
    Expired,
    #[error("no punch announcement available")]
    NoAnnouncement,
    #[error("no punch publication available")]
    NoPublication,
    #[error("punch relay limit reached")]
    RelayLimited,
    #[error("punch requires authenticated ingress")]
    RequiresAuthenticatedIngress,
    #[error("punch resource limit reached")]
    ResourceLimited,
    #[error("punch requires UDP")]
    UdpOnly,
    #[error("punch endpoint was not announced")]
    UnannouncedEndpoint,
    #[error("unsolicited punch")]
    Unsolicited,
}
