//! 统一跨网关系运行时：关系凭据、受限发现、成员直连、隐私中继和公共路径控制。
use crate::Node;
use bee_core::NodeId;

mod access_wire;
mod control_store;
mod directory;
mod endpoints;
mod enforcement;
#[cfg(any(target_os = "linux", windows))]
pub(crate) mod forward;
mod gateway_wire;
#[cfg(any(target_os = "linux", windows))]
pub(crate) mod guest;
mod issuer;
#[cfg(any(target_os = "linux", windows))]
pub(crate) mod path;
mod privacy_member;
mod privacy_wire;
#[cfg(all(any(target_os = "linux", windows), feature = "connectivity-dht"))]
mod relation_dht;
#[cfg(any(target_os = "linux", windows))]
mod relation_dht_runtime;
mod relation_wire;
mod service;
#[cfg(any(target_os = "linux", windows))]
mod status_projection;
#[cfg(all(test, any(target_os = "linux", windows)))]
mod test_support;

pub(crate) const FORWARD_FEATURE: u64 = 1 << 18;

#[cfg(any(target_os = "linux", windows))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ForwardingSession {
    pub remote: NodeId,
}

#[derive(Default)]
pub(crate) struct Peering {
    pub(crate) enforcement: enforcement::EnforcementState,
    #[cfg(any(target_os = "linux", windows))]
    pub(crate) guest: guest::GuestGatewayState,
    #[cfg(any(target_os = "linux", windows))]
    pub(crate) paths: path::PeeringPaths,
    #[cfg(any(target_os = "linux", windows))]
    pub(crate) forward: forward::ForwardState,
}

impl Peering {
    pub(crate) fn member_limits(&self, limits: &crate::Limits) -> crate::Limits {
        limits.clone()
    }
}

#[cfg(any(target_os = "linux", windows))]
impl Node {
    pub(crate) fn peering_pending_delivery(&self) -> bool {
        self.peering.enforcement.relation_wire.has_pending()
            || self.peering.enforcement.privacy_member.has_pending()
            || self.peering.enforcement.privacy.has_delivered()
    }
}
