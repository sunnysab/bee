//! IP 地址分配、声明与尝试的运行时失败；地址和记录字段校验仍保留在通用 Invalid。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IpamError {
    #[error("address claim conflicts with an existing claim")]
    ClaimConflict,
    #[error("static address is pinned")]
    StaticPinned,
    #[error("address allocation generation is stale")]
    StaleGeneration,
    #[error("conflicting address allocation generation")]
    GenerationEquivocation,
    #[error("guest lease is missing")]
    GuestLeaseMissing,
    #[error("guest address allocator is invalid")]
    GuestAllocator,
    #[error("guest is already a member")]
    GuestIsMember,
    #[error("guest address allocation denied by policy")]
    GuestPolicyDenied,
    #[error("invalid address claim term")]
    ClaimTerm,
    #[error("guest claim exceeds the permitted lease duration")]
    GuestLeaseExceeded,
    #[error("address claim has expired")]
    ClaimExpired,
    #[error("preferred IP address conflicts with an existing allocation")]
    PreferredIpConflict,
    #[error("address allocation attempts exhausted")]
    Attempts,
}
