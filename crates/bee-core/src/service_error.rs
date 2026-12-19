//! 服务定义、实例、策略、注册表和暴露控制的失败；字段语法校验仍保留在通用 Invalid。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ServiceError {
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
