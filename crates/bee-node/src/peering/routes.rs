use crate::Node;
use bee_core::{
    Error, NodeId, PeerContextId, Result,
    packet::PacketView,
    routing::{CidrPrefix, reserved_destination},
};
use std::{collections::BTreeSet, net::IpAddr};

/// 本机静态批准的跨网地址范围；仅本网指定网关建立对应的 peering 会话。
#[derive(Clone, Debug)]
pub struct PeeringRoute {
    pub context: PeerContextId,
    pub local_gateway: NodeId,
    pub export_prefixes: Vec<CidrPrefix>,
    pub import_prefixes: Vec<CidrPrefix>,
}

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
            || !crate::routing::network_or_broadcast(prefix, address))
}

impl Node {
    /// 启动时固定映射，避免动态路由和返回窗口扩大跨网权限。
    pub fn configure_peering_routes(&mut self, routes: Vec<PeeringRoute>) -> Result<()> {
        if routes.is_empty() {
            return Ok(());
        }
        if !self.peering.routes.is_empty() {
            return Err(Error::Invalid("PEERING_ROUTES_ALREADY_CONFIGURED"));
        }
        super::validate_forwarding_mtu(self.session_engine.supports_fragmentation())?;
        let mut contexts = BTreeSet::new();
        let mut prefixes = BTreeSet::<CidrPrefix>::new();
        for route in &routes {
            if route.context.bytes() == self.trust.network
                || !contexts.insert(route.context)
                || route.local_gateway == [0; 32]
                || (route.local_gateway == self.id())
                    != self.peering.peers.contains_key(&route.context.bytes())
                || route.export_prefixes.is_empty()
                || route.import_prefixes.is_empty()
            {
                return Err(Error::Invalid("BAD_PEERING_ROUTE"));
            }
            for (side, opposite) in [
                (&route.export_prefixes, &route.import_prefixes),
                (&route.import_prefixes, &route.export_prefixes),
            ] {
                for &prefix in side {
                    if prefix.is_default()
                        || !prefix.routable()
                        || prefix.addr().to_canonical() != prefix.addr()
                        || prefixes.iter().any(|p| p.overlaps(&prefix))
                        || !opposite
                            .iter()
                            .any(|p| p.addr().is_ipv4() == prefix.addr().is_ipv4())
                    {
                        return Err(Error::Invalid("BAD_PEERING_ROUTE_PREFIX"));
                    }
                    prefixes.insert(prefix);
                }
            }
        }
        if self
            .peering
            .peers
            .values()
            .any(|peer| !contexts.contains(&peer.config.trust.context()))
        {
            return Err(Error::Invalid("BAD_PEERING_ROUTE"));
        }
        let endpoints = self.host_endpoints()?;
        if prefixes
            .iter()
            .any(|prefix| endpoints.iter().any(|ip| prefix.contains(*ip)))
        {
            return Err(Error::Invalid("PEERING_UNDERLAY_PREFIX_CONFLICT"));
        }
        self.peering.routes = routes;
        Ok(())
    }

    pub(crate) fn peering_routes(&self) -> &[PeeringRoute] {
        &self.peering.routes
    }

    pub(crate) fn peering_import(&self, remote: IpAddr) -> Option<&PeeringRoute> {
        self.peering_routes().iter().find(|route| {
            route
                .import_prefixes
                .iter()
                .any(|prefix| prefix.contains(remote))
        })
    }

    pub(crate) fn peering_member_gateway(&self, destination: IpAddr) -> Option<NodeId> {
        let route = self.peering_import(destination)?;
        (route.local_gateway != self.id() && route.imports(destination))
            .then_some(route.local_gateway)
    }

    /// 三段中的成员段只放宽远端 IP 的归属；本网 IP 仍须属于该段的实际成员。
    fn peering_member_shape(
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
            && (route.local_gateway == own || route.local_gateway == peer)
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
        self.peering_import(remote).map(|route| {
            route.local_gateway != own && self.peering_member_shape(route, peer, local, remote, now)
        })
    }

    pub(crate) fn peering_member_authorizes_ingress(
        &self,
        peer: NodeId,
        source: IpAddr,
        destination: IpAddr,
        now: u64,
    ) -> bool {
        self.peering_import(source).is_some_and(|route| {
            route.local_gateway != self.id()
                && self.peering_member_shape(route, peer, destination, source, now)
        })
    }

    pub(crate) fn peering_gateway_member_shape(
        &self,
        context: PeerContextId,
        peer: NodeId,
        local: IpAddr,
        remote: IpAddr,
        now: u64,
    ) -> bool {
        self.peering_import(remote).is_some_and(|route| {
            route.context == context
                && route.local_gateway == self.id()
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
