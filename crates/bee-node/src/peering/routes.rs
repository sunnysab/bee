use super::{DynamicLink, PeeringRoute};
use crate::Node;
use bee_core::{
    Error, NodeId, PeerContextId, Result,
    packet::PacketView,
    peering::{
        MemberGrant,
        transit::{TransitExpectation, TransitScope},
    },
    routing::{CidrPrefix, reserved_destination},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

pub(crate) fn member_prefix(prefix: CidrPrefix) -> bool {
    prefix.prefix_len() == if prefix.addr().is_ipv4() { 32 } else { 128 }
}

fn granted(prefixes: &[CidrPrefix], grant: &MemberGrant) -> bool {
    prefixes
        .iter()
        .all(|p| grant.addresses.iter().any(|a| a.address == p.addr()))
}

impl PeeringRoute {
    pub(super) fn check_import_grant(&self, grant: &MemberGrant) -> Result<()> {
        if !granted(&self.import_prefixes, grant) {
            return Err(Error::Invalid("PEERING_IMPORT_NOT_GRANTED"));
        }
        Ok(())
    }

    pub(super) fn check_export_grant(&self, grant: &MemberGrant) -> Result<()> {
        if !granted(&self.export_prefixes, grant) {
            return Err(Error::Invalid("PEERING_EXPORT_NOT_GRANTED"));
        }
        Ok(())
    }

    // 动态直连可共享精确导出；匹配的直连与备用路径可共享同侧精确前缀。
    fn check_prefixes(
        &self,
        prefixes: &mut Vec<(CidrPrefix, PeerContextId, bool, bool)>,
        dynamic: bool,
        backups: &BTreeMap<PeerContextId, PeerContextId>,
    ) -> Result<()> {
        // 备用路径沿用对应直连的主机导出，导入仍只能与该直连共享。
        let direct = backups.get(&self.context);
        let dynamic = dynamic || direct.is_some();
        for (side, opposite, export) in [
            (&self.export_prefixes, &self.import_prefixes, true),
            (&self.import_prefixes, &self.export_prefixes, false),
        ] {
            for &prefix in side {
                let shared = dynamic && export;
                if prefix.is_default()
                    || !prefix.routable()
                    || prefix.addr().to_canonical() != prefix.addr()
                    || (dynamic && !member_prefix(prefix))
                    || prefixes
                        .iter()
                        .any(|(other, owner, owner_shared, owner_export)| {
                            if *other != prefix {
                                return other.overlaps(&prefix);
                            }
                            if *owner == self.context || *owner_export != export {
                                return true;
                            }
                            if export {
                                return !(shared && *owner_shared);
                            }
                            direct != Some(owner) && backups.get(owner) != Some(&self.context)
                        })
                    || !opposite
                        .iter()
                        .any(|p| p.addr().is_ipv4() == prefix.addr().is_ipv4())
                {
                    return Err(Error::Invalid("BAD_PEERING_ROUTE_PREFIX"));
                }
                prefixes.push((prefix, self.context, shared, export));
            }
        }
        Ok(())
    }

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
    /// 使用链路声明和远端治理根核验已认证成员的代发许可。
    pub(crate) fn transit_authorizes(
        &self,
        context: PeerContextId,
        grant: &MemberGrant,
        source: IpAddr,
        destination: IpAddr,
        wall: u64,
    ) -> Result<()> {
        let link = self
            .peering
            .dynamic_links
            .get(&context.bytes())
            .filter(|link| link.id.remote_node == grant.node_id())
            .ok_or(Error::Invalid("TRANSIT_DENIED"))?;
        let prefix = |ip: IpAddr| CidrPrefix::new(ip, if ip.is_ipv4() { 32 } else { 128 });
        let scope = TransitScope::for_declaration(
            &link.trust.declaration,
            link.trust.expected.audience,
            prefix(source)?,
            prefix(destination)?,
        )?;
        let mut last = Error::Invalid("TRANSIT_DENIED");
        for transit in &link.transit_grants {
            let expected = TransitExpectation {
                scope,
                issuer: link.id.remote_root,
                ticket_revision: grant.ticket_revision,
                revision: self
                    .access_gate
                    .management_view
                    .as_ref()
                    .filter(|view| {
                        view.state.root() == link.id.remote_root
                            && view.state.network() == link.id.remote_network
                    })
                    // 缺少对端视图时，使用签名许可；许可最长有效期为 300 秒。
                    .map_or(Some(transit.revision), |view| {
                        scope.approved_revision(&view.state).ok()
                    }),
            };
            match transit.authorize(
                &expected,
                grant.node_id(),
                scope.peering(),
                source,
                destination,
                wall,
            ) {
                Ok(()) => return Ok(()),
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    /// 固定路由映射；本机网关须先注册对应的静态或动态跨网会话。
    pub fn configure_peering_routes(&mut self, routes: Vec<PeeringRoute>) -> Result<()> {
        if routes.is_empty() {
            return Ok(());
        }
        if !self.peering.routes.is_empty() {
            return Err(Error::Invalid("PEERING_ROUTES_ALREADY_CONFIGURED"));
        }
        self.validate_peering_routes(&routes, &[])?;
        self.peering.routes = routes;
        Ok(())
    }

    /// 增量添加路由；本机网关须先注册对应的静态或动态跨网会话。
    pub fn add_peering_route(&mut self, route: PeeringRoute) -> Result<()> {
        if self.peering.routes.is_empty() {
            return self.configure_peering_routes(vec![route]);
        }
        self.validate_peering_routes(std::slice::from_ref(&route), &[])?;
        self.peering.routes.push(route);
        Ok(())
    }

    pub(super) fn validate_peering_routes(
        &self,
        routes: &[PeeringRoute],
        candidates: &[DynamicLink],
    ) -> Result<()> {
        super::validate_forwarding_mtu(
            self.transports.tun_mtu,
            self.session_engine.supports_fragmentation(),
        )?;
        let mut contexts = BTreeSet::new();
        let mut endpoints = self.host_endpoints()?;
        let mut prefixes = Vec::new();
        // 备用路径的 context 包含备用网关，因此与本机直连 context 不同。
        // 只有能够由本机已登记链路和备用网关推导、且前缀完全一致的组合才可共存。
        let all_routes = self.peering.routes.iter().chain(routes.iter());
        let mut backups = BTreeMap::new();
        for fallback in all_routes.filter(|route| route.local_gateway != self.id()) {
            for link in self.peering.dynamic_links.values().chain(candidates.iter()) {
                let Some(direct) = &link.route else { continue };
                if direct.export_prefixes != fallback.export_prefixes
                    || direct.import_prefixes != fallback.import_prefixes
                {
                    continue;
                }
                if PeerContextId::derive(
                    (link.id.local_network, fallback.local_gateway),
                    (link.id.remote_network, link.id.remote_node),
                )
                .ok()
                    == Some(fallback.context)
                    && direct.context != fallback.context
                {
                    backups.insert(fallback.context, direct.context);
                }
            }
        }
        for route in &self.peering.routes {
            contexts.insert(route.context);
            let dynamic = self.peering.dynamic_session(route.context).is_some()
                && !self.peering.peers.contains_key(&route.context.bytes());
            route.check_prefixes(&mut prefixes, dynamic, &backups)?;
        }
        let pending = candidates
            .iter()
            .filter_map(|link| link.route.as_ref().map(|route| (route, Some(link))));
        for (route, candidate) in routes.iter().map(|route| (route, None)).chain(pending) {
            let key = route.context.bytes();
            let registered = self.peering.dynamic_links.get(&key);
            if key == crate::SessionScope::Member(self.trust.network).bytes()
                || !contexts.insert(route.context)
                || route.local_gateway == [0; 32]
                || (route.local_gateway == self.id())
                    != (candidate.is_some() || self.has_peering_context(route.context))
                || (candidate.is_none()
                    && registered.is_some()
                    && !self.has_peering_context(route.context))
                || route.export_prefixes.is_empty()
                || route.import_prefixes.is_empty()
            {
                return Err(Error::Invalid("BAD_PEERING_ROUTE"));
            }
            let dynamic =
                candidate.or_else(|| registered.filter(|_| !self.peering.peers.contains_key(&key)));
            route.check_prefixes(&mut prefixes, dynamic.is_some(), &backups)?;
            if let Some(link) = dynamic {
                self.check_direct_route(route, link, registered.is_none())?;
                for &endpoint in &link.endpoints {
                    self.peering_endpoint(endpoint)?;
                    endpoints.insert(endpoint.ip().to_canonical());
                }
            }
        }
        // 尚未完成握手的长期链路也已占用对应前缀。
        for route in self
            .peering
            .dynamic_links
            .values()
            .filter_map(|link| link.route.as_ref())
        {
            if !contexts.contains(&route.context) {
                route.check_prefixes(&mut prefixes, true, &backups)?;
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
        if prefixes
            .iter()
            .any(|(prefix, _, _, _)| endpoints.iter().any(|ip| prefix.contains(*ip)))
        {
            return Err(Error::Invalid("PEERING_UNDERLAY_PREFIX_CONFLICT"));
        }
        Ok(())
    }

    pub(super) fn check_import_grant(
        &self,
        route: &PeeringRoute,
        grant: &MemberGrant,
        wall: u64,
    ) -> Result<()> {
        if route.check_import_grant(grant).is_ok() {
            return Ok(());
        }
        let Some(link) = self.peering.dynamic_links.get(&route.context.bytes()) else {
            return Err(Error::Invalid("PEERING_IMPORT_NOT_GRANTED"));
        };
        let view = self.access_gate.management_view.as_ref().filter(|view| {
            view.state.root() == link.id.remote_root
                && view.state.network() == link.id.remote_network
        });
        if grant.node_id() == link.id.remote_node
            && route.import_prefixes.iter().all(|prefix| {
                granted(std::slice::from_ref(prefix), grant)
                    || link.transit_grants.iter().any(|transit| {
                        if !transit.scope.source.covers(prefix) {
                            return false;
                        }
                        let Ok(scope) = TransitScope::for_declaration(
                            &link.trust.declaration,
                            link.trust.expected.audience,
                            transit.scope.source,
                            transit.scope.destination,
                        ) else {
                            return false;
                        };
                        let expected = TransitExpectation {
                            scope,
                            issuer: link.id.remote_root,
                            ticket_revision: grant.ticket_revision,
                            // 缺少对端视图时，使用签名许可；许可最长有效期为 300 秒。
                            revision: view.map_or(Some(transit.revision), |view| {
                                scope.approved_revision(&view.state).ok()
                            }),
                        };
                        transit
                            .authorize(
                                &expected,
                                grant.node_id(),
                                link.id.pair.bytes()[..16]
                                    .try_into()
                                    .expect("网络对长度固定"),
                                prefix.addr(),
                                scope.destination.addr(),
                                wall,
                            )
                            .is_ok()
                    })
            })
        {
            Ok(())
        } else {
            Err(Error::Invalid("PEERING_IMPORT_NOT_GRANTED"))
        }
    }

    pub(super) fn check_export_grant(
        &self,
        route: &PeeringRoute,
        link: &DynamicLink,
        grant: &MemberGrant,
    ) -> Result<()> {
        if route.check_export_grant(grant).is_ok()
            || route.export_prefixes.iter().all(|prefix| {
                granted(std::slice::from_ref(prefix), grant)
                    || self.transit_covers_export(link, grant, *prefix)
            })
        {
            Ok(())
        } else {
            Err(Error::Invalid("PEERING_EXPORT_NOT_GRANTED"))
        }
    }

    fn transit_covers_export(
        &self,
        link: &DynamicLink,
        member: &MemberGrant,
        prefix: CidrPrefix,
    ) -> bool {
        let Some(declaration) = &link.local_declaration else {
            return false;
        };
        let Some(view) = &self.access_gate.management_view else {
            return false;
        };
        let wall = view.wall_at(None);
        if declaration.issuer != link.id.local_root
            || declaration.publisher_root != link.id.local_root
            || declaration.recipient_root != link.id.remote_root
            || declaration
                .verify_for_network(link.id.local_network, link.id.remote_network, wall)
                .is_err()
        {
            return false;
        }
        link.transit_grants.iter().any(|transit| {
            if !transit.scope.source.covers(&prefix) {
                return false;
            }
            let Ok(scope) = TransitScope::for_declaration(
                declaration,
                member.audience,
                transit.scope.source,
                transit.scope.destination,
            ) else {
                return false;
            };
            let expected = TransitExpectation {
                scope,
                issuer: link.id.local_root,
                ticket_revision: member.ticket_revision,
                revision: scope.approved_revision(&view.state).ok(),
            };
            transit
                .authorize(
                    &expected,
                    self.id(),
                    link.id.pair.bytes()[..16]
                        .try_into()
                        .expect("网络对长度固定"),
                    prefix.addr(),
                    scope.destination.addr(),
                    wall,
                )
                .is_ok()
        })
    }

    pub(super) fn check_direct_route(
        &self,
        route: &PeeringRoute,
        link: &DynamicLink,
        registering: bool,
    ) -> Result<()> {
        self.check_export_grant(route, link, &link.local_grant)?;
        // 启动时转发表尚未发布，直接按当前治理视图核对非 Guest 成员归属。
        let view = self
            .access_gate
            .management_view
            .as_ref()
            .ok_or(Error::Invalid("MANAGEMENT_NOT_ENABLED"))?;
        let wall = view.wall_at(None);
        for prefix in &route.export_prefixes {
            let address = prefix.addr();
            let owner = view.addresses.member_owner_at(address, &view.state, wall);
            if owner == Some(self.id())
                || (owner.is_some() && self.transit_covers_export(link, &link.local_grant, *prefix))
            {
                continue;
            }
            // 重启时 IPAM 从治理记录重建静态保留地址。观察期只允许登记配置，
            // 握手安装路由时必须重新核对已生效的唯一归属。
            if !registering
                || !view.addresses.entries().iter().any(|entry| {
                    entry.address == address
                        && entry.node == self.id()
                        && entry.kind == bee_core::management::ClaimKind::Static
                        && entry.phase == bee_core::ipam::Phase::Tentative
                        && entry.valid_until > wall
                })
            {
                return Err(Error::Invalid("PEERING_EXPORT_NOT_LOCAL"));
            }
        }
        if let Some(entry) = self.peering.dynamic_session(route.context) {
            entry
                .trust
                .check_routes(&route.export_prefixes, &route.import_prefixes)?;
            self.check_import_grant(route, &entry.session.grant, wall)?;
        }
        Ok(())
    }

    pub(crate) fn has_peering_context(&self, context: PeerContextId) -> bool {
        self.peering.peers.contains_key(&context.bytes())
            || self.peering.dynamic_session(context).is_some()
    }

    pub(crate) fn configured_dynamic_routes(
        &self,
    ) -> impl Iterator<Item = (bee_core::peering::PeerLinkId, &PeeringRoute)> {
        self.peering
            .dynamic_links
            .values()
            .filter_map(|link| link.route.as_ref().map(|route| (link.id, route)))
    }

    pub(crate) fn remove_control_peering_route(&mut self, route: &PeeringRoute) {
        self.peering.routes.retain(|installed| installed != route);
    }

    pub(crate) fn peering_routes(&self) -> &[PeeringRoute] {
        &self.peering.routes
    }

    pub(crate) fn member_gateway(&self, route: &PeeringRoute) -> Option<NodeId> {
        match self.peering.gateway_groups.get(&route.context) {
            Some(group) => group.selected.map(|(gateway, _)| gateway),
            None => Some(route.local_gateway),
        }
    }

    pub(crate) fn peering_import(&self, remote: IpAddr) -> Option<&PeeringRoute> {
        self.peering_routes()
            .iter()
            .filter(|route| {
                route
                    .import_prefixes
                    .iter()
                    .any(|prefix| prefix.contains(remote))
            })
            .min_by_key(|route| route.local_gateway != self.id())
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autonomy::tests::Lab;

    fn route(index: u8) -> PeeringRoute {
        PeeringRoute {
            context: PeerContextId::derive(([index; 6], [1; 32]), ([index + 20; 6], [2; 32]))
                .unwrap(),
            local_gateway: [42; 32],
            export_prefixes: vec![CidrPrefix::new([10, index, 0, 0].into(), 24).unwrap()],
            import_prefixes: vec![CidrPrefix::new([10, index + 20, 0, 0].into(), 24).unwrap()],
        }
    }

    #[test]
    fn only_dynamic_host_exports_can_repeat() {
        let mut a = route(1);
        let mut b = route(2);
        a.export_prefixes = vec![CidrPrefix::new("fd40::1".parse().unwrap(), 128).unwrap()];
        b.export_prefixes = a.export_prefixes.clone();
        a.import_prefixes = vec![CidrPrefix::new("fd50::1".parse().unwrap(), 128).unwrap()];
        b.import_prefixes = vec![CidrPrefix::new("fd50::2".parse().unwrap(), 128).unwrap()];
        for (first, second) in [(true, true), (true, false), (false, true), (false, false)] {
            let mut prefixes = Vec::new();
            a.check_prefixes(&mut prefixes, first, &BTreeMap::new())
                .unwrap();
            assert_eq!(
                b.check_prefixes(&mut prefixes, second, &BTreeMap::new())
                    .is_ok(),
                first && second
            );
        }
    }

    #[test]
    fn direct_and_matching_backup_share_exact_prefixes_only() {
        let mut direct = route(1);
        direct.export_prefixes = vec![CidrPrefix::new("10.1.0.1".parse().unwrap(), 32).unwrap()];
        direct.import_prefixes = vec![CidrPrefix::new("10.2.0.1".parse().unwrap(), 32).unwrap()];
        let mut backup = direct.clone();
        backup.context = route(2).context;
        backup.local_gateway = [43; 32];
        let backups = BTreeMap::from([(backup.context, direct.context)]);
        for reverse in [false, true] {
            let mut prefixes = Vec::new();
            if reverse {
                backup
                    .check_prefixes(&mut prefixes, false, &backups)
                    .unwrap();
                direct
                    .check_prefixes(&mut prefixes, true, &backups)
                    .unwrap();
            } else {
                direct
                    .check_prefixes(&mut prefixes, true, &backups)
                    .unwrap();
                backup
                    .check_prefixes(&mut prefixes, false, &backups)
                    .unwrap();
            }
            let mut another = backup.clone();
            another.context = route(3).context;
            another.local_gateway = [44; 32];
            assert!(matches!(
                another.check_prefixes(&mut prefixes, false, &backups),
                Err(Error::Invalid("BAD_PEERING_ROUTE_PREFIX"))
            ));
        }
        let mut prefixes = Vec::new();
        direct
            .check_prefixes(&mut prefixes, true, &backups)
            .unwrap();
        assert!(
            backup
                .check_prefixes(&mut prefixes, false, &BTreeMap::new())
                .is_err()
        );
    }

    #[test]
    fn peering_add_routes_and_reject_conflicts() {
        let mut lab = Lab::new(1);
        let node = &mut lab.nodes[0];
        let first = route(1);
        let second = route(2);
        node.add_peering_route(first.clone()).unwrap();
        assert_eq!(
            node.peering_import([10, 21, 0, 1].into()).unwrap().context,
            first.context
        );
        node.add_peering_route(second.clone()).unwrap();
        assert_eq!(
            node.peering_import([10, 22, 0, 1].into()).unwrap().context,
            second.context
        );
        assert!(matches!(
            node.add_peering_route(first.clone()),
            Err(Error::Invalid("BAD_PEERING_ROUTE"))
        ));
        let mut overlap = route(3);
        overlap.export_prefixes = first.import_prefixes.clone();
        assert!(matches!(
            node.add_peering_route(overlap),
            Err(Error::Invalid("BAD_PEERING_ROUTE_PREFIX"))
        ));
        assert!(matches!(
            node.configure_peering_routes(vec![route(4)]),
            Err(Error::Invalid("PEERING_ROUTES_ALREADY_CONFIGURED"))
        ));
        assert!(node.configure_peering_routes(vec![]).is_ok());
        assert_eq!(node.peering_routes().len(), 2);
    }

    #[test]
    fn peering_add_requires_registered_local_gateway_context() {
        let mut lab = Lab::new(1);
        let node = &mut lab.nodes[0];
        node.add_peering_route(route(1)).unwrap();
        let mut missing = route(2);
        missing.local_gateway = node.id();
        assert!(matches!(
            node.add_peering_route(missing),
            Err(Error::Invalid("BAD_PEERING_ROUTE"))
        ));
        assert_eq!(node.peering_routes().len(), 1);
    }
}
