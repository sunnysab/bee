/// 治理提案、委托证明和节点授权的拒绝原因。仅缺少依赖时可等待治理同步。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{}", self.code())]
pub enum GovernanceError {
    MissingDependency,
    InvalidProof,
    AlreadySubmitted,
    MemberDataDenied,
    AclDenied,
    ProofRequired,
    ProofSubjectMismatch,
    ProofDepthExceeded,
    ExpiredCapability,
    RevokedCapability,
    ScopeForbidden,
    ScopeEscalation,
    MaskEscalation,
    TermEscalation,
    Denied,
    AuthorIsolated,
    MissingPermission,
}

impl GovernanceError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::MissingDependency => "MANAGEMENT_MISSING_DEPS",
            Self::InvalidProof => "MANAGEMENT_BAD_PROOF",
            Self::AlreadySubmitted => "MANAGEMENT_OP_RESUBMITTED",
            Self::MemberDataDenied => "MANAGEMENT_MEMBER_DATA_DENIED",
            Self::AclDenied => "MANAGEMENT_ACL_DENIED",
            Self::ProofRequired => "MANAGEMENT_PROOF_REQUIRED",
            Self::ProofSubjectMismatch => "MANAGEMENT_PROOF_SUBJECT",
            Self::ProofDepthExceeded => "MANAGEMENT_PROOF_DEPTH",
            Self::ExpiredCapability => "MANAGEMENT_EXPIRED_CAPABILITY",
            Self::RevokedCapability => "MANAGEMENT_REVOKED_CAPABILITY",
            Self::ScopeForbidden => "MANAGEMENT_SCOPE_FORBIDDEN",
            Self::ScopeEscalation => "MANAGEMENT_SCOPE_ESCALATION",
            Self::MaskEscalation => "MANAGEMENT_MASK_ESCALATION",
            Self::TermEscalation => "MANAGEMENT_TERM_ESCALATION",
            Self::Denied => "MANAGEMENT_DENIED",
            Self::AuthorIsolated => "MANAGEMENT_AUTHOR_ISOLATED",
            Self::MissingPermission => "MANAGEMENT_MISSING_PERMISSION",
        }
    }
}
