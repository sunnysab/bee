//! 中继转发权限拒绝；与路径选择和打洞处理共享。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AccessError {
    #[error("relay forwarding denied")]
    RelayDenied,
    #[error("management relay forwarding denied")]
    ManagementRelayDenied,
    #[error("DCO relay forwarding denied")]
    DcoRelayDenied,
}
