//! 普通成员和网关共用的跨网地址归属检查。网关会话与转发仍由 Linux 管理。
use super::PeeringRoute;
use crate::Node;
use bee_core::{
    NodeId,
    packet::PacketView,
    routing::{CidrPrefix, reserved_destination},
};
use std::net::IpAddr;

impl PeeringRoute {
    pub(crate) fn exports(&self, address: IpAddr) -> bool {
        self.export_prefixes.iter().any(|p| host(*p, address))
    }

    pub(crate) fn imports(&self, address: IpAddr) -> bool {
        self.import_prefixes.iter().any(|p| host(*p, address))
    }
}

fn host(prefix: CidrPrefix, address: IpAddr) -> bool {
    prefix.contains(address)
        && !reserved_destination(address)
        && (prefix.prefix_len() >= if address.is_ipv4() { 31 } else { 127 }
            || !bee_core::routing::network_or_broadcast(prefix, address))
}

impl Node {
    pub(crate) fn peering_routes(&self) -> &[PeeringRoute] {
        &self.peering.routes
    }

    #[cfg(windows)]
    pub(crate) fn peering_import(&self, remote: IpAddr) -> Option<&PeeringRoute> {
        self.peering_routes().iter().find(|route| {
            route
                .import_prefixes
                .iter()
                .any(|prefix| prefix.contains(remote))
        })
    }

    #[cfg(windows)]
    pub(crate) fn member_gateway(&self, route: &PeeringRoute) -> Option<NodeId> {
        Some(route.local_gateway)
    }

    /// 三段中的成员段只放宽远端 IP 的归属；本网 IP 仍须属于该段的实际成员。
    pub(super) fn peering_member_shape(
        &self,
        route: &PeeringRoute,
        peer: NodeId,
        local: IpAddr,
        remote: IpAddr,
        now: u64,
    ) -> bool {
        let own = self.id();
        let local_owner = if route.local_gateway == own {
            peer
        } else {
            own
        };
        peer != own
            && (route.local_gateway == own || self.member_gateway(route) == Some(peer))
            && route.exports(local)
            && route.imports(remote)
            && self.peering_is_member_address(local, local_owner, now)
            && self.peering_is_external(remote, now)
            && self.check_member_lease(peer, now, true).is_ok()
    }

    /// `None` 表示未命中跨网映射；`Some(false)` 禁止使用较宽的常规路由作为备选。
    pub(crate) fn peering_member_authorizes_packet(
        &self,
        peer: NodeId,
        outgoing: bool,
        packet: &[u8],
        now: Option<u64>,
    ) -> Option<bool> {
        if self.peering_routes().is_empty() {
            return None;
        }
        let packet = PacketView::parse(packet).ok()?;
        let (source, destination) = (packet.source(), packet.destination());
        let now = now?;
        let (local, remote) = if outgoing {
            (source, destination)
        } else {
            (destination, source)
        };
        let own = self.id();
        // 网关出站的跨网形状只由已认证 peering 入口发送，不能用于普通本机发包。
        if let Some(route) = self
            .peering_import(local)
            .filter(|route| route.local_gateway == own)
        {
            return Some(!outgoing && self.peering_member_shape(route, peer, remote, local, now));
        }
        self.peering_member_authorizes_remote(peer, local, remote, now)
    }

    /// `None` 表示未命中导入前缀；`Some(false)` 拒绝使用常规路由授权。
    pub(crate) fn peering_member_authorizes_remote(
        &self,
        peer: NodeId,
        local: IpAddr,
        remote: IpAddr,
        now: u64,
    ) -> Option<bool> {
        self.peering_import(remote).map(|route| {
            route.local_gateway != self.id()
                && self.peering_member_shape(route, peer, local, remote, now)
        })
    }

    pub(crate) fn peering_is_member_address(
        &self,
        address: IpAddr,
        owner: NodeId,
        now: u64,
    ) -> bool {
        self.access_gate
            .management_view
            .as_ref()
            .is_some_and(|view| {
                view.active()
                    && view
                        .addresses
                        .member_owner_at(address, &view.state, view.wall_at(Some(now)))
                        == Some(owner)
            })
    }

    pub(crate) fn peering_is_external(&self, address: IpAddr, now: u64) -> bool {
        self.access_gate
            .management_view
            .as_ref()
            .is_some_and(|view| {
                view.active()
                    && view
                        .addresses
                        .owner_at(address, &view.state, view.wall_at(Some(now)))
                        .is_none()
            })
    }
}
