//! 中继转发权限拒绝；与路径选择和打洞处理共享同一稳定短码。
crate::domain_error::domain_errors! {
    AccessError,
    RelayDenied => "RELAY_DENIED",
    ManagementRelayDenied => "MANAGEMENT_RELAY_DENIED",
    DcoRelayDenied => "DCO_RELAY_DENIED",
}
