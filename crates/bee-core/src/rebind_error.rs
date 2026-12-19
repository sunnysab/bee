//! NAT 重绑定候选、挑战、容量与权限检查的运行时失败；地址和字节格式校验仍保留在通用 Invalid。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RebindError {
    #[error("rebind has expired")]
    Expired,
    #[error("rebind challenge has expired")]
    ChallengeExpired,
    #[error("rebind ID collision")]
    IdCollision,
    #[error("rebind context conflict")]
    ContextConflict,
    #[error("rebind context mismatch")]
    ContextMismatch,
    #[error("rebind context is stale")]
    ContextStale,
    #[error("rebind is already active")]
    AlreadyActive,
    #[error("rebind is in cooldown")]
    Cooldown,
    #[error("rebind peer is still live")]
    PeerStillLive,
    #[error("no rebind challenge available")]
    NoChallenge,
    #[error("rebind generation is stale")]
    StaleGeneration,
    #[error("rebind capacity reached")]
    Capacity,
    #[error("rebind peer capacity reached")]
    PeerCapacity,
    #[error("rebind probe limit reached")]
    ProbeLimit,
    #[error("insufficient rebind probe credit")]
    ProbeCredit,
    #[error("rebind peer seat capacity reached")]
    PeerSeatCapacity,
    #[error("rebind seat capacity reached")]
    SeatCapacity,
    #[error("invalid native rebind context")]
    NativeContext,
    #[error("invalid native rebind interface")]
    NativeInterface,
    #[error("unknown rebind candidate")]
    UnknownCandidate,
}
