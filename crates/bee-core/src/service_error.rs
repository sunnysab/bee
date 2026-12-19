//! 服务定义、实例、策略、注册表和暴露控制的失败，包括服务对象的结构校验。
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
    #[error("service definition body length is invalid")]
    DefinitionLength,
    #[error("service definition delegate count is outside 1..=8")]
    DefinitionCount,
    #[error("service definition virtual port is zero")]
    DefinitionVirtualPort,
    #[error("service definition delegate port is zero")]
    DefinitionDelegatePort,
    #[error("service definition delegates are not in canonical ascending order")]
    DefinitionDelegateOrder,
    #[error("service definition requires a non-zero service id")]
    DefinitionZeroServiceId,
    #[error("service definition delegate node is zero")]
    DefinitionZeroDelegateNode,
    #[error("service instance body length is invalid")]
    InstanceLength,
    #[error("service instance target port is zero")]
    InstanceTargetPort,
    #[error("service instance weight is zero")]
    InstanceWeight,
    #[error("service instance requires a non-zero instance id")]
    InstanceZeroId,
    #[error("service instance requires a non-zero target node")]
    InstanceZeroTargetNode,
    #[error("service object is not a registry object")]
    NotRegistryObject,
    #[error("service registry requires a non-zero network id")]
    ZeroNetwork,
    #[error("service instance definition is not current")]
    InstanceDefinitionInvalid,
    #[error("service definition requires a non-zero definition id")]
    DefinitionZeroId,
    #[error("revocation target is not a registry object")]
    NotRegistryRevocation,
    #[error("service record was issued outside the membership window")]
    IssuedOutsideMembership,
    #[error("service record sequence is not newer than the current one")]
    StaleSequence,
    #[error("service object id is zero")]
    ZeroId,
    #[error("registry restore record is malformed")]
    RestoreMalformed,
    #[error("registry restore does not carry a valid root proof")]
    RestoreProof,
    #[error("registry restore floor is below the retained history")]
    RestoreFloor,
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
