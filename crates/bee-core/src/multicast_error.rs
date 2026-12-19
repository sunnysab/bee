//! 组播协议、密钥保护、成员控制与运行期状态失败的领域错误。
//!
//! 同类状态差异通过字段或内嵌子错误表达；协议输入结构校验复用 [`DecodeError`]。
//! 这里不复刻旧诊断短码。
use crate::{
    DecodeError,
    multicast::{
        authorization::MulticastAuthError, lease::LeaseError, membership::MembershipError,
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReservationFailure {
    #[error("reservation state is stale")]
    Stale,
    #[error("reserved plan is unknown")]
    UnknownPlan,
    #[error("reserved capacity is exhausted")]
    Capacity,
    #[error("reservation limit is reached")]
    Limit,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MulticastError {
    #[error(transparent)]
    Authorization(#[from] MulticastAuthError),
    #[error(transparent)]
    Lease(#[from] LeaseError),
    #[error(transparent)]
    Membership(#[from] MembershipError),
    #[error(transparent)]
    Decode(#[from] DecodeError),
    #[error(transparent)]
    Reservation(#[from] ReservationFailure),

    #[error("invalid multicast protection context")]
    ProtectionContext,
    #[error("invalid multicast key context")]
    KeyContext,
    #[error("multicast content belongs to another publisher")]
    PublisherMismatch,
    #[error("invalid multicast content epoch")]
    InvalidEpoch,
    #[error("invalid multicast content sequence")]
    InvalidSequence,
    #[error("multicast key setup failed")]
    KeySetup,
    #[error("multicast encryption failed")]
    Encryption,
    #[error("multicast authentication failed")]
    Authentication,
    #[error("multicast hop authentication failed")]
    HopAuthentication,

    #[error("multicast is disabled")]
    Disabled,
    #[error("multicast requires host egress")]
    EgressRequired,
    #[error("multicast is unsupported by the active backend")]
    UnsupportedBackend,
    #[error("multicast requires a direct UDP neighbor")]
    UdpRequired,
    #[error("multicast peer capability is not established")]
    CapabilityRequired,
    #[error("multicast neighbor is not available")]
    NeighborUnavailable,
    #[error("multicast operation is not authorized")]
    Unauthorized,
    #[error("multicast state is stale")]
    Stale,
    #[error("multicast state is unavailable")]
    Unavailable,
    #[error("multicast plan conflicts with existing state")]
    PlanConflict,
    #[error("multicast authorization was revoked")]
    Revoked,
    #[error("multicast packet is a replay")]
    Replay,
    #[error("multicast state has expired")]
    Expired,
    #[error("multicast capacity is exhausted")]
    Capacity,
    #[error("multicast value space is exhausted")]
    Exhausted,
    #[error("multicast delivery failed")]
    DeliveryFailed,
    #[error("multicast operation was rejected")]
    Rejected,
}
