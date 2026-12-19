//! IP 地址分配、声明与尝试的运行时失败；地址和记录字段校验仍保留在通用 Invalid。
crate::domain_error::domain_errors! {
    IpamError,
    ClaimConflict => "MANAGEMENT_CLAIM_CONFLICT",
    StaticPinned => "MANAGEMENT_STATIC_PINNED",
    StaleGeneration => "MANAGEMENT_STALE_GENERATION",
    GenerationEquivocation => "MANAGEMENT_GENERATION_EQUIVOCATION",
    GuestLeaseMissing => "MANAGEMENT_GUEST_LEASE_MISSING",
    GuestAllocator => "MANAGEMENT_GUEST_ALLOCATOR",
    GuestIsMember => "MANAGEMENT_GUEST_IS_MEMBER",
    GuestPolicyDenied => "MANAGEMENT_GUEST_POLICY_DENIED",
    ClaimTerm => "MANAGEMENT_CLAIM_TERM",
    GuestLeaseExceeded => "MANAGEMENT_GUEST_LEASE_EXCEEDED",
    ClaimExpired => "MANAGEMENT_CLAIM_EXPIRED",
    PreferredIpConflict => "MANAGEMENT_PREFERRED_IP_CONFLICT",
    Attempts => "MANAGEMENT_ATTEMPTS",
}
