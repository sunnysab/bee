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
    #[error("service exposure body length is invalid")]
    ExposureLength,
    #[error("service exposure source count exceeds the maximum")]
    ExposureCount,
    #[error("service exposure flags are invalid")]
    ExposureFlags,
    #[error("service exposure requires a non-zero id, service id and policy head")]
    ExposureZeroField,
    #[error("service exposure connection limit or rate is out of range")]
    ExposureBudget,
    #[error("service exposure listen address is not usable")]
    ExposureListen,
    #[error("service exposure address family is neither IPv4 nor IPv6")]
    ExposureFamily,
    #[error("service exposure IPv4 address padding is not zero")]
    ExposureV4Padding,
    #[error("service exposure source CIDR is not canonically masked")]
    ExposureCidr,
    #[error("service exposure sources are not in canonical ascending order")]
    ExposureSourceOrder,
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
    #[error("service policy subject is invalid for its subject kind")]
    PolicySubject,
    #[error("service policy scope is not allowed")]
    PolicyScope,
    #[error("service policy requires a non-zero resource")]
    PolicyResource,
    #[error("service policy parents are too many, zero or not in canonical order")]
    PolicyParents,
    #[error("service policy body length is invalid")]
    PolicyLength,
    #[error("service policy effect is unknown")]
    PolicyEffect,
    #[error("service policy requires a non-zero network id")]
    PolicyZeroNetwork,
    #[error("service object is not a policy object")]
    NotPolicy,
    #[error("historical policy ancestor was not requested")]
    PolicyHistoricalParentNotRequested,
    #[error("historical policy record carries an invalid member proof")]
    PolicyHistoricalMemberProof,
    #[error("policy restore row is malformed or duplicated")]
    PolicyRestoreMalformed,
}
