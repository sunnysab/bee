//! 宿主设备、路由和外部命令的运行时失败。保留诊断码，单独声明管理端分类。
use crate::RpcFailure;

macro_rules! host_errors {
    ($($name:ident => ($code:literal, $category:ident),)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
        #[error("{}", self.code())]
        pub enum HostError {
            $($name,)*
        }

        impl HostError {
            pub const fn code(self) -> &'static str {
                match self { $(Self::$name => $code,)* }
            }

            pub const fn category(self) -> RpcFailure {
                match self { $(Self::$name => RpcFailure::$category,)* }
            }
        }
    };
}

host_errors! {
    CheckDeadline => ("HOST_CHECK_DEADLINE", WaitTimeout),
    NatDeadline => ("HOST_NAT_DEADLINE", WaitTimeout),
    IpDeadline => ("HOST_IP_DEADLINE", WaitTimeout),
    OwnedIpTimeout => ("OWNED_IP_TIMEOUT", WaitTimeout),
    NamespaceChanged => ("HOST_NETNS_CHANGED", Conflict),
    TunLost => ("HOST_TUN_LOST", Conflict),
    TunIndex => ("HOST_TUN_IFINDEX", Conflict),
    TunName => ("HOST_TUN_NAME", Conflict),
    NatForeign => ("HOST_NAT_FOREIGN", Conflict),
    CoexistRuleConflict => ("HOST_COEXIST_RULE_CONFLICT", Conflict),
    LinkRemoved => ("HOST_LINK_REMOVED", Conflict),
    LocalConflict => ("HOST_LOCAL_CONFLICT", Conflict),
    RouteConflict => ("HOST_ROUTE_CONFLICT", Conflict),
    OwnedRoutesVersionConflict => ("OWNED_ROUTES_VERSION_CONFLICT", Conflict),
    ViewNotValidated => ("HOST_VIEW_NOT_VALIDATED", Conflict),
    ChildNetAdminRequired => ("HOST_CHILD_NET_ADMIN_REQUIRED", PermissionDenied),
    CommandRefused => ("HOST_COMMAND_REFUSED", PermissionDenied),
    AddressUnplanned => ("HOST_ADDRESS_UNPLANNED", PermissionDenied),
    RouteUnplanned => ("HOST_ROUTE_UNPLANNED", PermissionDenied),
    CheckBusy => ("HOST_CHECK_BUSY", ResourceExhausted),
    LinkOverrun => ("HOST_LINK_OVERRUN", ResourceExhausted),
    CheckStopped => ("HOST_CHECK_STOPPED", Internal),
    SnapshotMalformed => ("HOST_SNAPSHOT_MALFORMED", Internal),
    ForwardWrite => ("HOST_FORWARD_WRITE", Internal),
    ForwardRestoreFailed => ("HOST_FORWARD_RESTORE_FAILED", Internal),
    NatSnapshotMalformed => ("HOST_NAT_SNAPSHOT_MALFORMED", Internal),
    NatSpawn => ("HOST_NAT_SPAWN", Internal),
    NatStdin => ("HOST_NAT_STDIN", Internal),
    NatList => ("HOST_NAT_LIST", Internal),
    NatWrite => ("HOST_NAT_WRITE", Internal),
    NatDelete => ("HOST_NAT_DELETE", Internal),
    LinkWatch => ("HOST_LINK_WATCH", Internal),
    LinkTruncated => ("HOST_LINK_TRUNCATED", Internal),
    LinkMalformed => ("HOST_LINK_MALFORMED", Internal),
    LinkError => ("HOST_LINK_ERROR", Internal),
    NamespaceUnavailable => ("HOST_NETNS_UNAVAILABLE", Internal),
    IpSpawn => ("HOST_IP_SPAWN", Internal),
    IpWait => ("HOST_IP_WAIT", Internal),
    IpOutput => ("HOST_IP_OUTPUT", Internal),
    IpReap => ("HOST_IP_REAP", Internal),
    IpRuleShow => ("HOST_IP_RULE_SHOW", Internal),
    IpRuleAdd => ("HOST_IP_RULE_ADD", Internal),
    IpRuleDel => ("HOST_IP_RULE_DEL", Internal),
    OwnedIpLinkUp => ("OWNED_IP_LINK_UP", Internal),
    OwnedIpAddressAdd => ("OWNED_IP_ADDRESS_ADD", Internal),
    OwnedIpAddressDel => ("OWNED_IP_ADDRESS_DEL", Internal),
    OwnedIpRouteAdd => ("OWNED_IP_ROUTE_ADD", Internal),
    OwnedIpRouteDel => ("OWNED_IP_ROUTE_DEL", Internal),
}
