//! 宿主设备、路由和外部命令的运行时失败。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HostError {
    #[error("host check deadline exceeded")]
    CheckDeadline,
    #[error("host NAT deadline exceeded")]
    NatDeadline,
    #[error("host IP command deadline exceeded")]
    IpDeadline,
    #[error("owned IP operation timed out")]
    OwnedIpTimeout,
    #[error("host network namespace changed")]
    NamespaceChanged,
    #[error("host TUN device was lost")]
    TunLost,
    #[error("invalid host TUN interface index")]
    TunIndex,
    #[error("invalid host TUN name")]
    TunName,
    #[error("foreign host NAT configuration detected")]
    NatForeign,
    #[error("host coexistence rule conflict")]
    CoexistRuleConflict,
    #[error("host policy routing is not configured")]
    PolicyRoutingUnconfigured,
    #[error("host policy table is already in use")]
    PolicyTableConflict,
    #[error("host policy rule conflict")]
    PolicyRuleConflict,
    #[error("host policy rule limit exceeded")]
    PolicyRuleLimit,
    #[error("host link was removed")]
    LinkRemoved,
    #[error("host local configuration conflict")]
    LocalConflict,
    #[error("host route conflict")]
    RouteConflict,
    #[error("owned routes version conflict")]
    OwnedRoutesVersionConflict,
    #[error("host view has not been validated")]
    ViewNotValidated,
    #[error("child network administrator privileges are required")]
    ChildNetAdminRequired,
    #[error("host command refused")]
    CommandRefused,
    #[error("host address was not planned")]
    AddressUnplanned,
    #[error("host route was not planned")]
    RouteUnplanned,
    #[error("host check is busy")]
    CheckBusy,
    #[error("host link event overrun")]
    LinkOverrun,
    #[error("host check stopped")]
    CheckStopped,
    #[error("malformed host snapshot")]
    SnapshotMalformed,
    #[error("failed to write host forwarding configuration")]
    ForwardWrite,
    #[error("failed to restore host forwarding configuration")]
    ForwardRestoreFailed,
    #[error("malformed host NAT snapshot")]
    NatSnapshotMalformed,
    #[error("failed to spawn host NAT command")]
    NatSpawn,
    #[error("host NAT command input failed")]
    NatStdin,
    #[error("failed to list host NAT rules")]
    NatList,
    #[error("failed to write host NAT rules")]
    NatWrite,
    #[error("failed to delete host NAT rules")]
    NatDelete,
    #[error("failed to watch host links")]
    LinkWatch,
    #[error("host link message was truncated")]
    LinkTruncated,
    #[error("malformed host link message")]
    LinkMalformed,
    #[error("host link error")]
    LinkError,
    #[error("host network namespace is unavailable")]
    NamespaceUnavailable,
    #[error("failed to spawn host IP command")]
    IpSpawn,
    #[error("failed to wait for host IP command")]
    IpWait,
    #[error("host IP command output failed")]
    IpOutput,
    #[error("failed to reap host IP command")]
    IpReap,
    #[error("failed to show host IP rules")]
    IpRuleShow,
    #[error("failed to add host IP rule")]
    IpRuleAdd,
    #[error("failed to delete host IP rule")]
    IpRuleDel,
    #[error("failed to bring up owned IP link")]
    OwnedIpLinkUp,
    #[error("failed to add owned IP address")]
    OwnedIpAddressAdd,
    #[error("failed to delete owned IP address")]
    OwnedIpAddressDel,
    #[error("failed to add owned IP route")]
    OwnedIpRouteAdd,
    #[error("failed to delete owned IP route")]
    OwnedIpRouteDel,
    #[error("too many owned routes")]
    OwnedRoutesTooLarge,
    #[error("host routes version is exhausted")]
    HostRoutesVersionExhausted,
    #[error("host routes version is stale")]
    HostRoutesStaleVersion,
    #[error("host routes context is required")]
    HostRoutesContextRequired,
    #[error("gateway requires host mode")]
    GatewayRequiresHostMode,
    #[error("platform routes have not been materialized")]
    PlatformRoutesNotMaterialized,
    #[error("host TUN descriptor mismatch")]
    HostTunDescriptorMismatch,
    #[error("host TUN virtual network mismatch")]
    HostTunVnetMismatch,
    #[error("TUN device is not owned")]
    TunNotOwned,
    #[error("TUN network namespace mismatch")]
    TunNamespaceMismatch,
    #[error("TUN device is closed")]
    TunDeviceClosed,
    #[error("TUN network namespace is not a harness child")]
    TunNamespaceNotHarnessChild,
    #[error("TUN user namespace mismatch")]
    TunUserNamespaceMismatch,
    #[error("TUN namespace inode mismatch")]
    TunNamespaceInodeMismatch,
    #[error("short write to TUN device")]
    TunShortWrite,
    #[error("owned user namespace is required")]
    OwnedUserNamespaceRequired,
    #[error("owned namespace thread failed")]
    OwnedNamespaceThreadFailed,
    #[error("host underlay route conflict")]
    UnderlayRouteConflict,
    #[error("too many host endpoints")]
    EndpointsTooLarge,
    #[error("too many host routes")]
    RoutesTooLarge,
    #[error("host endpoint conflict")]
    EndpointConflict,
    #[error("host route limit exceeded")]
    RouteLimit,
    #[error("host NAT limit exceeded")]
    NatLimit,
    #[error("host forwarding limit exceeded")]
    ForwardLimit,
    #[error("host address limit exceeded")]
    AddressLimit,
    #[error("host endpoint limit exceeded")]
    EndpointLimit,
    #[error("guest-owned network command failed")]
    GuestOwnedNetworkCommandFailed,
    #[error("guest-owned network command timed out")]
    GuestOwnedNetworkCommandTimeout,
    #[error("guest TUN device was lost")]
    GuestTunLost,
    #[error("host configuration is a symbolic link")]
    HostConfigSymlink,
    #[error("invalid host configuration directory")]
    HostConfigDirectory,
    #[error("host configuration is not a file")]
    HostConfigNotFile,
    #[error("invalid host configuration owner")]
    HostConfigOwner,
    #[error("invalid host configuration permissions")]
    HostConfigMode,
    #[error("failed to open host configuration")]
    HostConfigOpen,
    #[error("host executable is a symbolic link")]
    HostExecutableSymlink,
    #[error("invalid host executable directory")]
    HostExecutableDirectory,
    #[error("host executable is not a file")]
    HostExecutableNotFile,
    #[error("invalid host executable owner")]
    HostExecutableOwner,
    #[error("invalid host executable permissions")]
    HostExecutableMode,
    #[error("failed to open host executable")]
    HostExecutableOpen,
}
