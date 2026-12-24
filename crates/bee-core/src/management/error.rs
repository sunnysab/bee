/// 治理提案、委托证明和节点授权的拒绝原因。仅缺少依赖时可等待治理同步。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum GovernanceError {
    #[error("expected rule is stale")]
    StaleRule,
    #[error("expected rule is not a parent")]
    MissingRuleParent,
    #[error("rule has been removed")]
    RuleRemoved,
    #[error("unknown rule")]
    UnknownRule,
    #[error("member has been removed")]
    MemberRemoved,
    #[error("legacy group is forbidden")]
    LegacyGroupForbidden,
    #[error("legacy groups require migration")]
    LegacyGroupsRequireMigration,
    #[error("node default cannot be reverted")]
    NodeDefaultCannotRevert,
    #[error("unknown member")]
    UnknownMember,
    #[error("claim has been released")]
    ClaimReleased,
    #[error("capability has already been revoked")]
    AlreadyRevoked,
    #[error("record is not an ancestor")]
    NotAncestor,
    #[error("previous record mismatch")]
    PreviousMismatch,
    #[error("snapshot conflict")]
    SnapshotConflict,
    #[error("snapshot is stale")]
    StaleSnapshot,
    #[error("author issued conflicting records")]
    AuthorEquivocation,
    #[error("root issued conflicting records")]
    RootEquivocation,
    #[error("path policy version conflict")]
    PathVersionConflict,
    #[error("firewall rule version conflict")]
    FirewallVersionConflict,
    #[error("peering version conflict")]
    PeeringVersionConflict,
    #[error("unknown peering relation")]
    UnknownPeeringRelation,
    #[error("invalid peering policy")]
    InvalidPeeringPolicy,
    #[error("management is not enabled")]
    NotEnabled,
    #[error("management is unavailable")]
    Unavailable,
    #[error("management view is unavailable")]
    ViewUnavailable,
    #[error("management dependency is missing")]
    MissingDependency,
    #[error("invalid proof")]
    InvalidProof,
    #[error("operation has already been submitted")]
    AlreadySubmitted,
    #[error("member data access denied")]
    MemberDataDenied,
    #[error("guest identity conflicts with member identity")]
    GuestIdentityConflict,
    #[error("access denied by ACL")]
    AclDenied,
    #[error("proof is required")]
    ProofRequired,
    #[error("proof subject mismatch")]
    ProofSubjectMismatch,
    #[error("proof depth exceeded")]
    ProofDepthExceeded,
    #[error("capability has expired")]
    ExpiredCapability,
    #[error("capability has been revoked")]
    RevokedCapability,
    #[error("scope is forbidden")]
    ScopeForbidden,
    #[error("scope escalation is forbidden")]
    ScopeEscalation,
    #[error("mask escalation is forbidden")]
    MaskEscalation,
    #[error("term escalation is forbidden")]
    TermEscalation,
    #[error("management request denied")]
    Denied,
    #[error("author is isolated")]
    AuthorIsolated,
    #[error("required permission is missing")]
    MissingPermission,
    #[error("invalid DNS domain")]
    DnsInvalidDomain,
    #[error("invalid DNS name")]
    DnsInvalidName,
    #[error("DNS name is reserved")]
    DnsNameReserved,
    #[error("DNS name conflict")]
    DnsNameConflict,
    #[error("DNS name is absent")]
    DnsNameAbsent,
    #[error("DNS alias cycle detected")]
    DnsAliasCycle,
    #[error("DNS alias limit exceeded")]
    DnsAliasLimit,
    #[error("invalid DNS service")]
    DnsInvalidService,
    #[error("DNS service limit exceeded")]
    DnsServiceLimit,
    #[error("DNS configuration requires the root")]
    DnsRootRequired,
}
