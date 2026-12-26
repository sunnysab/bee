//! 服务定义、实例、策略、注册表和暴露控制的失败，包括服务对象的结构校验。
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ServiceError {
    /// 记录或字段的结构校验失败。
    #[error(transparent)]
    Decode(#[from] crate::DecodeError),
    #[error("service exposure denied by administrator")]
    ExposureAdminDenied,
    #[error("service exposure is disabled")]
    ExposureDisabled,
    #[error("service exposure listen address conflict")]
    ExposureListenConflict,
    #[error("service exposure native context mismatch")]
    ExposureNativeContextMismatch,
    #[error("no service exposure backend available")]
    ExposureNoBackend,
    #[error("service exposure policy is not current")]
    ExposurePolicyNotCurrent,
    #[error("service exposure requires host mode")]
    ExposureRequiresHostMode,
    #[error("service exposure resource limit reached or duplicate")]
    ExposureResourceOrDuplicate,
    #[error("service object is not a registry object")]
    NotRegistryObject,
    #[error("guest grant and consent records are historical facts only")]
    RetiredGuestRecord,
    #[error("service record issuer is not a current member")]
    IssuerNotCurrentMember,
    #[error("service instance definition is not current")]
    InstanceDefinitionInvalid,
    #[error("revocation target is not a registry object")]
    NotRegistryRevocation,
    #[error("service record was issued outside the membership window")]
    IssuedOutsideMembership,
    #[error("service record sequence is not newer than the current one")]
    StaleSequence,
    #[error("unknown service instance definition")]
    InstanceDefinitionUnknown,
    #[error("service instance target mismatch")]
    InstanceTargetMismatch,
    #[error("service policy ID conflict")]
    PolicyIdConflict,
    #[error("service policy was issued outside membership")]
    PolicyIssuedOutsideMembership,
    #[error("service policy issuer is not a current member")]
    PolicyIssuerNotCurrentMember,
    #[error("service policy restore capacity reached")]
    PolicyRestoreCapacity,
    #[error("registry requires member proof")]
    RegistryMemberProofRequired,
    #[error("service registry restore capacity reached")]
    RegistryRestoreCapacity,
    #[error("service registry restore row is malformed, duplicated or of the wrong kind")]
    RestoreMalformed,
    #[error("historical policy ancestor was not requested")]
    PolicyHistoricalParentNotRequested,
    #[error("historical policy record carries an invalid member proof")]
    PolicyHistoricalMemberProof,
    #[error("policy restore rows are inconsistent")]
    PolicyRestoreMalformed,
    #[error("service registry restore lacks a valid member proof")]
    RestoreProof,
    #[error("service registry restore would move a sequence floor down")]
    RestoreFloor,
    #[error("service record has been revoked")]
    Revoked,
    #[error("service command is not allowed")]
    ServiceCommandNotAllowed,
    #[error("service exposure requires a real network permit")]
    ServiceExposureRealNetworkPermitRequired,
    #[error("guest service requires a real network permit")]
    ServiceGuestRealNetworkPermitRequired,
    #[error("service requires member proof")]
    ServiceMemberProofRequired,
}
