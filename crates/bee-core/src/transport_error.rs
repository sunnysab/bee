//! 传输运行时错误。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    #[error("datagram was only partially sent")]
    PartialDatagram,
    #[error("peering MTU is unsupported")]
    PeeringMtuUnsupported,
    #[error("peering MTU exceeded")]
    PeeringMtuExceeded,
    #[error("path MTU exceeded")]
    PathMtuExceeded,
    #[error("MTU is too small")]
    MtuTooSmall,
    #[error("aggregation MTU is unsupported")]
    AggregateMtuUnsupported,
    #[error("native connection limit reached")]
    NativeConnectionLimited,
    #[error("native rate limit reached")]
    NativeRateLimited,
    #[error("policy rate limit reached")]
    PolicyRateLimited,
    #[error("amplification resource limit reached")]
    AmplificationLimited,
    #[error("inbox resource limit reached")]
    InboxLimited,
    #[error("output resource limit reached")]
    OutputLimited,
    #[error("TCP resource limit reached")]
    TcpLimited,
    #[error("neighbor resource limit reached")]
    NeighborLimited,
    #[error("transport endpoint resource limit reached")]
    EndpointLimited,
    #[error("MTU state resource limit reached")]
    MtuStateLimited,
    #[error("STUN resource limit reached")]
    StunLimited,
    #[error("path resource limit reached")]
    PathLimited,
    #[error("pending resource limit reached")]
    PendingLimited,
    #[error("rebind endpoint capacity reached")]
    RebindEndpointCapacity,
    #[error("path MTU discovery was not negotiated")]
    PmtuNotNegotiated,
    #[error("path MTU discovery is disabled on this platform")]
    PmtuPlatformDisabled,
    #[error("invalid path MTU discovery context")]
    PmtuContext,
    #[error("unsolicited path MTU discovery acknowledgement")]
    PmtuUnsolicitedAck,
    #[error("path MTU readiness requires a neighbor")]
    PmtuReadyRequiresNeighbor,
    #[error("invalid path MTU capacity")]
    PathMtuCapacity,
}
