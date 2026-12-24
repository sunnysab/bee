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
    #[error("transport policy denied this datagram")]
    PolicyDatagramDenied,
    #[error("transport policy is closed")]
    PolicyClosed,
    #[error("transport policy state is poisoned")]
    PolicyPoisoned,
    #[error("write reported more bytes than budgeted")]
    PolicyWriteOverflow,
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
    #[error("pending packet timed out")]
    PendingTimedOut,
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
    #[error("packetization produced no frame")]
    EmptyPacketization,
    #[error("egress rate limit must be positive")]
    BadEgressLimit,
    #[error("egress relay limit exceeds the total limit")]
    BadEgressRelayLimit,
    #[error("egress is disabled")]
    EgressDisabled,
    #[error("invalid egress reservation")]
    BadEgressReservation,
    #[error("egress relay is disabled")]
    EgressRelayDisabled,
    #[error("egress reservation conflicts with existing state")]
    EgressReservationConflict,
    #[error("egress byte budget exceeded")]
    EgressBudgetExceeded,
    #[error("egress reservations exceed capacity")]
    EgressReservationLimited,
    #[error("egress queue is full")]
    EgressQueueFull,
    #[error("egress owner queue is full")]
    EgressOwnerQueueFull,
    #[error("egress queue owner capacity exceeded")]
    EgressQueueOwnerLimited,
    #[error("egress backend is unsupported")]
    EgressUnsupportedBackend,
    #[error("direct data egress is unsupported")]
    EgressUnsupportedDirectData,
    #[error("egress is UDP-only")]
    EgressUdpOnly,
    #[error("egress batching is unsupported")]
    EgressBatchUnsupported,
    #[error("egress policy changed")]
    EgressPolicyChanged,
    #[error("egress path changed")]
    EgressPathChanged,
    #[error("egress context does not match")]
    EgressContextMismatch,
}
