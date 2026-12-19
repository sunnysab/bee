//! 持久状态不可用、归属冲突和容量限制，不代表管理请求的参数有误。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    #[error("management binding conflict")]
    ManagementBindingConflict,
    #[error("management state context mismatch")]
    ManagementContext,
    #[error("management state already exists")]
    ManagementExists,
    #[error("management state is locked")]
    ManagementLocked,
    #[error("guest budget context mismatch")]
    GuestBudgetContext,
    #[error("guest budget already exists")]
    GuestBudgetExists,
    #[error("guest budget is locked")]
    GuestBudgetLocked,
    #[error("guest budget limit mismatch")]
    GuestBudgetLimitMismatch,
    #[error("IP address management context mismatch")]
    IpamContext,
    #[error("IP address management state already exists")]
    IpamExists,
    #[error("IP address management state is locked")]
    IpamLocked,
    #[error("management state recovery is required")]
    ManagementRecoveryRequired,
    #[error("management state is corrupt")]
    ManagementCorrupt,
    #[error("management binding is invalid")]
    ManagementBindingInvalid,
    #[error("guest budget is corrupt")]
    GuestBudgetCorrupt,
    #[error("guest budget recovery is required")]
    GuestBudgetRecoveryRequired,
    #[error("IP address management recovery is required")]
    IpamRecoveryRequired,
    #[error("IP address management state is poisoned")]
    IpamPoisoned,
    #[error("IP address management state is corrupt")]
    IpamCorrupt,
    #[error("management state format is incompatible")]
    ManagementFormatIncompatible,
    #[error("guest budget format is incompatible")]
    GuestBudgetFormatIncompatible,
    #[error("IP address management format is incompatible")]
    IpamFormatIncompatible,
    #[error("management state is required")]
    ManagementRequired,
    #[error("guest budget is required")]
    GuestBudgetRequired,
    #[error("IP address management state is required")]
    IpamStateRequired,
    #[error("management state generation exhausted")]
    ManagementGenerationExhausted,
    #[error("guest budget generation exhausted")]
    GuestBudgetGenerationExhausted,
    #[error("guest budget tombstones are full")]
    GuestBudgetTombstonesFull,
    #[error("guest budget overflow")]
    GuestBudgetOverflow,
    #[error("IP address management generation exhausted")]
    IpamGenerationExhausted,
    #[error("management state image is too large")]
    ManagementImageTooLarge,
    #[error("IP address management image is too large")]
    IpamImageTooLarge,
    #[error("management state is unsafe")]
    UnsafeManagement,
    #[error("guest budget is unsafe")]
    UnsafeGuestBudget,
    #[error("IP address management state is unsafe")]
    UnsafeIpam,
    #[error("guest budget has been retired")]
    GuestBudgetRetired,
    #[error("route floor store is corrupt")]
    RouteFloorStoreCorrupt,
    #[error("service state is corrupt")]
    ServiceStateCorrupt,
    #[error("service state is full")]
    ServiceStateFull,
    #[error("service state already exists")]
    ServiceStateExists,
    #[error("service state is required")]
    ServiceStateRequired,
    #[error("service state is locked")]
    ServiceStateLocked,
    #[error("service state is unsafe")]
    UnsafeServiceState,
    #[error("service state format is incompatible")]
    ServiceStateFormatIncompatible,
    #[error("service state context mismatch")]
    ServiceStateContext,
    #[error("service state fact was dropped")]
    ServiceStateFactDropped,
    #[error("expired service state was cleared")]
    ServiceStateExpiredCleared,
    #[error("historical service state was cleared")]
    ServiceStateHistoricalCleared,
    #[error("service state remains unavailable")]
    ServiceStateUnavailableSticky,
    #[error("service state generation exhausted")]
    ServiceStateGenerationExhausted,
    #[error("sequence journal is corrupt")]
    SequenceJournalCorrupt,
    #[error("sequence journal is required")]
    SequenceJournalRequired,
    #[error("sequence journal is locked")]
    SequenceJournalLocked,
    #[error("sequence journal is unsafe")]
    UnsafeSequenceJournal,
    #[error("sequence journal format is incompatible")]
    SequenceJournalFormatIncompatible,
    #[error("member state format is incompatible")]
    MemberStateFormatIncompatible,
    #[error("sequence journal context mismatch")]
    SequenceJournalContext,
    #[error("sequence journal is poisoned")]
    SequenceJournalPoisoned,
    #[error("sequence exhausted")]
    SequenceExhausted,
    #[error("authorization store is corrupt")]
    AuthorizationStoreCorrupt,
    #[error("authorization store is required")]
    AuthorizationStoreRequired,
    #[error("authorization store is locked")]
    AuthorizationStoreLocked,
    #[error("authorization store is unsafe")]
    UnsafeAuthorizationStore,
    #[error("authorization store format is incompatible")]
    AuthorizationStoreFormatIncompatible,
    #[error("authorization store context mismatch")]
    AuthorizationStoreContext,
    #[error("authorization generation exhausted")]
    AuthorizationGenerationExhausted,
    #[error("discovery secret has not been published")]
    DiscoverySecretUnpublished,
    #[error("discovery seeds are corrupt")]
    CorruptDiscoverySeeds,
    #[error("discovery seeds context mismatch")]
    DiscoverySeedsContext,
    #[error("discovery secret is locked")]
    DiscoverySecretLocked,
    #[error("discovery secret file is unsafe")]
    UnsafeDiscoverySecretFile,
    #[error("discovery secret directory is unsafe")]
    UnsafeDiscoverySecretDir,
    #[error("invalid discovery secret length")]
    BadDiscoverySecretLength,
    #[error("invalid discovery secret magic")]
    BadDiscoverySecretMagic,
    #[error("discovery secret is corrupt")]
    CorruptDiscoverySecret,
    #[error("discovery secret network mismatch")]
    DiscoverySecretNetwork,
    #[error("identity file is locked")]
    IdentityFileLocked,
    #[error("invalid identity length")]
    BadIdentityLength,
    #[error("invalid management store")]
    BadStore,
    #[error("invalid management store magic")]
    BadStoreMagic,
    #[error("invalid management store schema")]
    BadStoreSchema,
    #[error("management store context mismatch")]
    ManagementStoreContext,
    #[error("management floor regression")]
    FloorRegression,
}
