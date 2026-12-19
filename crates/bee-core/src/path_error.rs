//! 多跳路径安装、租约、选择和策略的运行时失败；参数与协议格式校验仍保留在通用 Invalid。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PathError {
    #[error("aggregation is not configured")]
    AggregateNotConfigured,
    #[error("aggregation requires a packet size")]
    AggregatePacketSizeRequired,
    #[error("aggregation requires an exclusive session")]
    AggregateSessionExclusive,
    #[error("destination cannot receive a ready message")]
    DestinationReady,
    #[error("path has expired")]
    Expired,
    #[error("flow resource limit reached")]
    FlowResourceLimited,
    #[error("path is immutable")]
    ImmutablePath,
    #[error("path lease mismatch")]
    LeaseMismatch,
    #[error("native network access denied")]
    NativeNetworkDenied,
    #[error("network access denied")]
    NetworkDenied,
    #[error("node is not on the path")]
    NotOnPath,
    #[error("node is not the path source")]
    NotSource,
    #[error("invalid source path request")]
    NotSourceRequest,
    #[error("no egress mode available")]
    NoEgressMode,
    #[error("no path label available")]
    NoLabel,
    #[error("no path neighbor available")]
    NoNeighbor,
    #[error("no path available")]
    NoPath,
    #[error("no session available")]
    NoSession,
    #[error("no session epoch available")]
    NoSessionEpoch,
    #[error("no validated path available")]
    NoValidatedPath,
    #[error("unknown neighbor endpoint")]
    UnknownEndpoint,
    #[error("endpoint address family does not match the socket")]
    SocketFamilyMismatch,
    #[error("path capacity must be positive")]
    InvalidCapacity,
    #[error("path offer changed")]
    OfferChanged,
    #[error("path offer mode changed")]
    OfferModeChanged,
    #[error("path clock is required")]
    PathClockRequired,
    #[error("path is dead")]
    PathDead,
    #[error("path is not active")]
    PathNotActive,
    #[error("policy does not allow a direct path")]
    PolicyNoDirectPath,
    #[error("policy does not allow a relay path")]
    PolicyNoRelayPath,
    #[error("path resource limit reached")]
    ResourceLimited,
    #[error("source path limit reached")]
    SourcePathLimit,
    #[error("path was reflected to its source")]
    SourceReflected,
    #[error("path generation is stale")]
    StaleGeneration,
    #[error("hop epoch is stale")]
    StaleHopEpoch,
    #[error("path request is stale")]
    StalePathRequest,
    #[error("ready view is stale")]
    StaleReadyView,
    #[error("unsupported path message")]
    UnsupportedPathMessage,
    #[error("path policy conflict")]
    PolicyConflict,
    #[error("address family denied by path policy")]
    PolicyFamilyDenied,
    #[error("path policy permits only direct paths")]
    PolicyDirectOnly,
}
