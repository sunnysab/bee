//! 访客授权、凭证、链路、数据帧和地址分配的失败，包括访客对象的结构校验。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum GuestError {
    #[error("guest consent network is zero")]
    ZeroNetwork,
    #[error("object is not a guest grant, consent or revocation")]
    NotGuestObject,
    #[error("revocation target is not a guest object")]
    NotGuestRevocation,
    #[error("consent direction is not representable")]
    ConsentDirection,
    #[error("guest restore record is malformed")]
    RestoreMalformed,
    #[error("guest member proof is invalid")]
    MemberProofInvalid,
    #[error("guest leaf only carries TCP")]
    LeafTcpOnly,
    #[error("guest leaf TCP header is invalid")]
    LeafTcpHeader,
    #[error("guest leaf TCP port is zero")]
    LeafTcpPort,
    #[error("guest leaf flow is already finished")]
    LeafFinishedFlow,
    #[error("guest leaf requires a new SYN")]
    LeafNewSynRequired,
    #[error("guest frame exceeds the cap budget")]
    FrameTooLarge,
    #[error("guest frame is not a leaf frame")]
    NonLeafFrame,
    #[error("guest capability share is zero")]
    ZeroCapabilityShare,
    #[error("guest address is outside the managed address space")]
    UnmanagedAddress,
    #[error("guest link random id is zero")]
    LinkZeroRandomId,
    #[error("guest link initial noise length is invalid")]
    LinkInitialNoiseLength,
    #[error("guest credential protocol is unknown")]
    CredentialProtocol,
    #[error("guest control message is too large")]
    ControlTooLarge,
    #[error("consent binding mismatch")]
    ConsentBindingMismatch,
    #[error("consent includes a member ticket")]
    ConsentHasMemberTicket,
    #[error("consent revision conflicts or is stale")]
    ConsentRevisionConflictOrStale,
    #[error("consent scope mismatch")]
    ConsentScopeMismatch,
    #[error("consent sequence regressed")]
    ConsentSequenceRegression,
    #[error("invalid guest address context")]
    AddressContext,
    #[error("invalid guest admission placement")]
    AdmissionPlacement,
    #[error("guest admission is required")]
    AdmissionRequired,
    #[error("guest capability is closed")]
    CapClosed,
    #[error("guest channel binding mismatch")]
    ChannelBindingMismatch,
    #[error("guest command is not allowed")]
    CommandNotAllowed,
    #[error("guest connection worker failed")]
    ConnectWorkerFailed,
    #[error("invalid guest consent placement")]
    ConsentPlacement,
    #[error("guest context has expired")]
    ContextExpired,
    #[error("guest management context is stale")]
    ContextManagementStale,
    #[error("guest context is stale")]
    ContextStale,
    #[error("invalid guest control context")]
    ControlContext,
    #[error("guest control is not allowed")]
    ControlNotAllowed,
    #[error("invalid guest control peer")]
    ControlPeer,
    #[error("guest credential deadline exceeded")]
    CredentialDeadline,
    #[error("guest credential exchange is complete")]
    CredentialDone,
    #[error("guest credential has expired")]
    CredentialExpired,
    #[error("guest credential has no addresses")]
    CredentialNoAddresses,
    #[error("guest credential pin scope mismatch")]
    CredentialPinScope,
    #[error("guest credential exchange was pipelined")]
    CredentialPipelined,
    #[error("guest credential rollback detected")]
    CredentialRollback,
    #[error("invalid guest credential scope")]
    CredentialScope,
    #[error("guest credential is unavailable")]
    CredentialUnavailable,
    #[error("exact native source is required")]
    ExactNativeSourceRequired,
    #[error("explicit local mapping is required")]
    ExplicitLocalMappingRequired,
    #[error("guest frame is not allowed")]
    FrameNotAllowed,
    #[error("invalid guest grant binding")]
    GrantBinding,
    #[error("guest grant or capability conflict")]
    GrantOrCapConflict,
    #[error("guest handshake deadline exceeded")]
    HandshakeDeadline,
    #[error("guest host is closed")]
    HostClosed,
    #[error("guest hosting requires host mode")]
    HostRequiresHostMode,
    #[error("guest host is unavailable")]
    HostUnavailable,
    #[error("guest ID has been revoked")]
    IdRevoked,
    #[error("invalid initial guest context")]
    InitialContext,
    #[error("initial guest deadline exceeded")]
    InitialDeadline,
    #[error("initial guest exchange was pipelined")]
    InitialPipelined,
    #[error("guest issuer is not current")]
    IssuerNotCurrent,
    #[error("guest issuer is not a current member")]
    IssuerNotCurrentMember,
    #[error("invalid guest label binding")]
    LabelBinding,
    #[error("invalid guest leaf address")]
    LeafAddress,
    #[error("guest leaf address collision")]
    LeafAddressCollision,
    #[error("guest leaf address is pending")]
    LeafAddressPending,
    #[error("invalid guest leaf binding")]
    LeafBinding,
    #[error("invalid guest leaf capability")]
    LeafCap,
    #[error("guest leaf quota exceeded")]
    LeafQuota,
    #[error("guest link acceptance refused")]
    LinkAcceptRefused,
    #[error("invalid guest link admission binding")]
    LinkAdmissionBinding,
    #[error("guest link binding was lost")]
    LinkBindingLost,
    #[error("guest link admission changed")]
    LinkChangedAdmission,
    #[error("guest link clock rollback detected")]
    LinkClockRollback,
    #[error("guest link is closed")]
    LinkClosed,
    #[error("invalid guest link commit binding")]
    LinkCommitBinding,
    #[error("invalid guest link commit phase")]
    LinkCommitPhase,
    #[error("invalid guest link consent binding")]
    LinkConsentBinding,
    #[error("guest link consent is required")]
    LinkConsentRequired,
    #[error("invalid guest link context binding")]
    LinkContextBinding,
    #[error("guest link control is not allowed")]
    LinkControlNotAllowed,
    #[error("invalid guest link control phase")]
    LinkControlPhase,
    #[error("invalid guest link grant binding")]
    LinkGrantBinding,
    #[error("guest link handshake ID was reused")]
    LinkHandshakeIdReuse,
    #[error("invalid guest link initiator phase")]
    LinkInitiatorPhase,
    #[error("guest link lease has expired")]
    LinkLeaseExpired,
    #[error("invalid guest link local identity")]
    LinkLocalIdentity,
    #[error("invalid guest link offer binding")]
    LinkOfferBinding,
    #[error("invalid guest link offer phase")]
    LinkOfferPhase,
    #[error("guest link outgoing limit exceeded")]
    LinkOutgoingLimit,
    #[error("guest link path collision")]
    LinkPathCollision,
    #[error("guest link path already exists")]
    LinkPathExists,
    #[error("invalid guest link path-ready binding")]
    LinkPathReadyBinding,
    #[error("invalid guest link path-ready phase")]
    LinkPathReadyPhase,
    #[error("invalid guest link ready binding")]
    LinkReadyBinding,
    #[error("invalid guest link ready phase")]
    LinkReadyPhase,
    #[error("invalid guest link refresh binding")]
    LinkRefreshBinding,
    #[error("invalid guest link refresh phase")]
    LinkRefreshPhase,
    #[error("invalid guest link release binding")]
    LinkReleaseBinding,
    #[error("invalid guest link request binding")]
    LinkRequestBinding,
    #[error("invalid guest link retry phase")]
    LinkRetryPhase,
    #[error("invalid guest link signal attachment")]
    LinkSignalAttachment,
    #[error("invalid guest link signal phase")]
    LinkSignalPhase,
    #[error("local consent is required")]
    LocalConsentRequired,
    #[error("guest local identity mismatch")]
    LocalIdentityMismatch,
    #[error("local service is required")]
    LocalServiceRequired,
    #[error("invalid guest managed address hint")]
    ManagedAddressHint,
    #[error("management is required for guests")]
    ManagementRequired,
    #[error("guest mapping changed")]
    MappingChanged,
    #[error("guest mapping collision")]
    MappingCollision,
    #[error("guest member deadline is missing")]
    MemberDeadlineMissing,
    #[error("guest member proof is required")]
    MemberProofRequired,
    #[error("guest native context mismatch")]
    NativeContextMismatch,
    #[error("guest policy deadline is missing")]
    PolicyDeadlineMissing,
    #[error("guest policy network mismatch")]
    PolicyNetworkMismatch,
    #[error("guest policy record is missing")]
    PolicyRecordMissing,
    #[error("guest rate share changed")]
    RateShareChanged,
    #[error("guest sequence initialization mismatch")]
    SequenceInitializeMismatch,
    #[error("guest sequence is required or already exists")]
    SequenceRequiredOrExists,
    #[error("guest disclosure includes an unrelated member")]
    UnrelatedMemberDisclosure,
    #[error("guest disclosure includes an unrelated policy")]
    UnrelatedPolicyDisclosure,
}
