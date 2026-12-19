//! 自治打洞消息处理与限流的失败；字段语法校验仍保留在通用 Invalid。
crate::domain_error::domain_errors! {
    PunchError,
    NoPair => "NO_PUNCH_PAIR",
    Cancelled => "PUNCH_CANCELLED",
    Conflict => "PUNCH_CONFLICT",
    DriftChallengeMismatch => "PUNCH_DRIFT_CHALLENGE_MISMATCH",
    DriftChallengeUnexpected => "PUNCH_DRIFT_CHALLENGE_UNEXPECTED",
    DriftChallengeUnverifiable => "PUNCH_DRIFT_CHALLENGE_UNVERIFIABLE",
    Expired => "PUNCH_EXPIRED",
    NoAnnouncement => "PUNCH_NO_ANNOUNCEMENT",
    NoPublication => "PUNCH_NO_PUBLICATION",
    RelayLimited => "PUNCH_RELAY_LIMITED",
    RequiresAuthenticatedIngress => "PUNCH_REQUIRES_AUTHENTICATED_INGRESS",
    ResourceLimited => "PUNCH_RESOURCE_LIMITED",
    UdpOnly => "PUNCH_UDP_ONLY",
    UnannouncedEndpoint => "PUNCH_UNANNOUNCED_ENDPOINT",
    Unsolicited => "PUNCH_UNSOLICITED",
}
