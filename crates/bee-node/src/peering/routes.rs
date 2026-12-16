use super::{DynamicLink, PeeringRoute};
use crate::Node;
use bee_core::{
    Error, NodeId, PeerContextId, Result,
    packet::PacketView,
    peering::{MemberGrant, transit::TransitExpectation},
    routing::{CidrPrefix, reserved_destination},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

pub(crate) fn member_prefix(prefix: CidrPrefix) -> bool {
    prefix.prefix_len() == if prefix.addr().is_ipv4() { 32 } else { 128 }
}

fn granted(address: IpAddr, grant: &MemberGrant) -> bool {
    grant.addresses.iter().any(|entry| entry.address == address)
}

#[derive(Default)]
struct RouteSharing<'a> {
    backups: BTreeMap<PeerContextId, PeerContextId>,
    links: BTreeMap<PeerContextId, &'a DynamicLink>,
}

impl RouteSharing<'_> {
    // 配置阶段只识别代发候选。握手时再核对实际成员凭据、签名和期限。
    fn transit_pair(&self, left: PeerContextId, right: PeerContextId, prefix: CidrPrefix) -> bool {
        let (Some(a), Some(b)) = (self.links.get(&left), self.links.get(&right)) else {
            return false;
        };
        let (Some(first), Some(second)) = (&a.route, &b.route) else {
            return false;
        };
        let delegated = |link: &DynamicLink| {
            link.transit_grants.iter().any(|grant| {
                grant.subject == link.trust.expected.subject
                    && grant.issuer == link.id.remote_root
                    && grant.scope.pair == link.id.pair
                    && grant.scope.declaration == link.trust.expected.declaration
                    && grant.scope.audience == link.trust.expected.audience
                    && grant.scope.source.covers(&prefix)
                    && first
                        .export_prefixes
                        .iter()
                        .any(|p| grant.scope.destination.covers(p))
            })
        };
        first.export_prefixes == second.export_prefixes
            && a.id.pair == b.id.pair
            && a.trust.expected.declaration == b.trust.expected.declaration
            && a.trust.expected.audience == b.trust.expected.audience
            && delegated(a) != delegated(b)
    }
}

impl PeeringRoute {
    // 动态直连可共享精确导出；匹配的直连与备用路径可共享同侧精确前缀。
    fn check_prefixes(
        &self,
        prefixes: &mut Vec<(CidrPrefix, PeerContextId, bool, bool)>,
        dynamic: bool,
        sharing: &RouteSharing<'_>,
    ) -> Result<()> {
        // 备用路径沿用对应直连的主机导出，导入仍只能与该直连共享。
        let direct = sharing.backups.get(&self.context);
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
                            direct != Some(owner)
                                && sharing.backups.get(owner) != Some(&self.context)
                                && !sharing.transit_pair(self.context, *owner, prefix)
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
            || !bee_core::routing::network_or_broadcast(prefix, address))
}

// 提示只用于筛选候选。签名记录绑定发布者，握手摘要绑定当前双向邻接。
fn transit_hint(
    proof: [u8; 32],
    owner: NodeId,
    grant: &MemberGrant,
    source: IpAddr,
    destination: IpAddr,
) -> [u8; 16] {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"bee-transit-route-v1\0");
    hash.update(proof);
    hash.update(owner);
    hash.update(grant.declaration);
    hash.update(grant.audience);
    for address in [source, destination] {
        match address {
            IpAddr::V4(ip) => hash.update(ip.octets()),
            IpAddr::V6(ip) => hash.update(ip.octets()),
        }
    }
    hash.finalize()[..16].try_into().expect("固定长度")
}

impl PeeringRoute {
    fn address_pairs(&self) -> impl Iterator<Item = (IpAddr, IpAddr)> + '_ {
        self.export_prefixes.iter().flat_map(|source| {
            self.import_prefixes.iter().filter_map(move |destination| {
                let pair = (source.addr(), destination.addr());
                (pair.0.is_ipv4() == pair.1.is_ipv4()).then_some(pair)
            })
        })
    }
}

impl Node {
    pub(super) fn append_transit_hints(&self, hints: &mut Vec<[u8; 16]>, wall: u64, now: u64) {
        let Some(view) = self
            .access_gate
            .management_view
            .as_ref()
            .filter(|v| v.active())
        else {
            return;
        };
        for link in self.peering.dynamic_links.values() {
            let Some(route) = link
                .route
                .as_ref()
                .filter(|_| link.local_declaration.is_some())
            else {
                continue;
            };
            let Some(entry) = self
                .peering
                .dynamic_session(route.context)
                .filter(|entry| self.live_dynamic_forwarding(entry, wall, now))
            else {
                continue;
            };
            for (source, destination) in route.address_pairs() {
                if hints.len() == bee_core::topology::MAX_GATEWAY_HINTS {
                    return;
                }
                let Some(owner) = view.addresses.member_owner_at(source, &view.state, wall) else {
                    continue;
                };
                if owner != self.id()
                    && self.transit_covers_export(
                        link,
                        &entry.local_grant,
                        source,
                        destination,
                        Some(now),
                    )
                {
                    hints.push(transit_hint(
                        entry.session.proof(),
                        owner,
                        &entry.local_grant,
                        source,
                        destination,
                    ));
                }
            }
        }
    }

    pub(crate) fn transit_advertised(
        &self,
        route: &PeeringRoute,
        gateway: NodeId,
        proof: [u8; 32],
        wall: u64,
        now: u64,
    ) -> bool {
        let Some(hints) = self
            .enrollment
            .as_ref()
            .and_then(|e| e.autonomy.topology.gateway_contexts(&gateway, wall, now))
        else {
            return false;
        };
        let link = &self.peering.dynamic_links[&route.context.bytes()];
        // 备用路由完整复用直连的导入和导出范围，不能用一对地址的许可代替整条路由。
        route.address_pairs().all(|(source, destination)| {
            let hint = transit_hint(proof, self.id(), &link.local_grant, source, destination);
            hints.binary_search(&hint).is_ok()
        })
    }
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
        self.check_transit_import(context, grant, source, destination, wall, true)
    }

    // 停用单项代发不能阻止同一会话为网关自己的地址换钥。每个业务包仍须排除已停用的许可。
    fn check_transit_import(
        &self,
        context: PeerContextId,
        grant: &MemberGrant,
        source: IpAddr,
        destination: IpAddr,
        wall: u64,
        forwarding: bool,
    ) -> Result<()> {
        let link = self
            .peering
            .dynamic_links
            .get(&context.bytes())
            .filter(|link| link.id.remote_node == grant.node_id())
            .ok_or(Error::Invalid("TRANSIT_DENIED"))?;
        let mut last = Error::Invalid("TRANSIT_DENIED");
        for (index, transit) in link.transit_grants.iter().enumerate() {
            if forwarding && link.transit_withdrawals.contains_key(&index) {
                continue;
            }
            // 批准和签名绑定整对 CIDR，实际包地址由 authorize 单独核对。
            if !transit.scope.source.contains(source)
                || !transit.scope.destination.contains(destination)
            {
                continue;
            }
            let Ok(scope) = transit.expected_scope(
                &link.trust.declaration.scope,
                link.id.pair,
                link.trust.expected.declaration,
                link.trust.expected.audience,
            ) else {
                continue;
            };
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
                link.id.pair.bytes()[..16]
                    .try_into()
                    .expect("网络对长度固定"),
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
        self.peering.update_failover_probes();
        Ok(())
    }

    /// 增量添加路由；本机网关须先注册对应的静态或动态跨网会话。
    pub fn add_peering_route(&mut self, route: PeeringRoute) -> Result<()> {
        if self.peering.routes.is_empty() {
            return self.configure_peering_routes(vec![route]);
        }
        self.validate_peering_routes(std::slice::from_ref(&route), &[])?;
        self.peering.routes.push(route);
        self.peering.update_failover_probes();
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
        let mut sharing = RouteSharing::default();
        for link in self.peering.dynamic_links.values().chain(candidates) {
            if let Some(route) = &link.route {
                sharing.links.insert(route.context, link);
            }
        }
        for fallback in all_routes.filter(|route| route.local_gateway != self.id()) {
            for link in sharing.links.values() {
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
                    sharing.backups.insert(fallback.context, direct.context);
                }
            }
        }
        for route in &self.peering.routes {
            contexts.insert(route.context);
            let dynamic = self.peering.dynamic_session(route.context).is_some()
                && !self.peering.peers.contains_key(&route.context.bytes());
            route.check_prefixes(&mut prefixes, dynamic, &sharing)?;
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
            route.check_prefixes(&mut prefixes, dynamic.is_some(), &sharing)?;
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
                route.check_prefixes(&mut prefixes, true, &sharing)?;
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
        if route.import_prefixes.iter().all(|prefix| {
            if granted(prefix.addr(), grant) {
                // 不能让两条已认证的直连同时声明同一导入地址。
                return !self.peering.routes.iter().any(|other| {
                    other.context != route.context
                        && other.imports(prefix.addr())
                        && self
                            .peering
                            .dynamic_session(other.context)
                            .is_some_and(|entry| granted(prefix.addr(), &entry.session.grant))
                });
            }
            member_prefix(*prefix)
                && route.export_prefixes.iter().any(|destination| {
                    self.check_transit_import(
                        route.context,
                        grant,
                        prefix.addr(),
                        destination.addr(),
                        wall,
                        false,
                    )
                    .is_ok()
                })
        }) {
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
        if route.export_prefixes.iter().all(|prefix| {
            granted(prefix.addr(), grant)
                || route.import_prefixes.iter().any(|remote| {
                    self.transit_covers_export(link, grant, prefix.addr(), remote.addr(), None)
                })
        }) {
            Ok(())
        } else {
            Err(Error::Invalid("PEERING_EXPORT_NOT_GRANTED"))
        }
    }

    fn transit_covers_export(
        &self,
        link: &DynamicLink,
        member: &MemberGrant,
        source: IpAddr,
        destination: IpAddr,
        now: Option<u64>,
    ) -> bool {
        let Some((declaration, digest)) = &link.local_declaration else {
            return false;
        };
        let Some(view) = &self.access_gate.management_view else {
            return false;
        };
        let Some(enrollment) = &self.enrollment else {
            return false;
        };
        let wall = view.wall_at(now).max(enrollment.wall);
        if !enrollment.own.claims.relay
            || enrollment.own.claims.revision != member.ticket_revision
            || !view
                .state
                .member(&self.id(), wall)
                .is_some_and(|m| m.data && m.relay)
            || declaration.issuer != link.id.local_root
            || declaration.publisher_root != link.id.local_root
            || declaration.recipient_root != link.id.remote_root
            || *digest != member.declaration
            || !(declaration.not_before..declaration.expires).contains(&wall)
        {
            return false;
        }
        link.transit_grants.iter().any(|transit| {
            if !transit.scope.source.contains(source)
                || !transit.scope.destination.contains(destination)
            {
                return false;
            }
            let Ok(scope) =
                transit.expected_scope(&declaration.scope, link.id.pair, *digest, member.audience)
            else {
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
                    source,
                    destination,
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
            .ok_or(Error::Governance(
                bee_core::management::GovernanceError::NotEnabled,
            ))?;
        let wall = view.wall_at(None);
        for prefix in &route.export_prefixes {
            let address = prefix.addr();
            let owner = view.addresses.member_owner_at(address, &view.state, wall);
            // 上面已用成员凭据或过境许可核对导出。成员凭据只能对应本机地址。
            let local = granted(address, &link.local_grant);
            if owner.is_some_and(|id| (id == self.id()) == local) {
                continue;
            }
            // 重启时 IPAM 从治理记录重建静态保留地址。观察期只允许登记配置，
            // 握手安装路由时必须重新核对已生效的唯一归属。
            if !registering
                || !view.addresses.entries().iter().any(|entry| {
                    entry.address == address
                        && (entry.node == self.id()) == local
                        && entry.kind == bee_core::management::AddressClaimKind::Static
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
        self.peering.update_failover_probes();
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
            .min_by_key(|route| {
                let entry = self.peering.dynamic_session(route.context);
                let transit = entry.is_some_and(|entry| !granted(remote, &entry.session.grant));
                let degraded = !transit && entry.is_some_and(|entry| entry.deprioritized());
                (degraded, route.local_gateway != self.id(), transit)
            })
    }

    /// 回程包按原始代发方向核对许可，避免握手后已到期的许可继续承载回流。
    pub(crate) fn peering_egress(
        &self,
        local: IpAddr,
        remote: IpAddr,
        wall: u64,
    ) -> Result<&PeeringRoute> {
        let route = self
            .peering_import(remote)
            .filter(|route| route.local_gateway == self.id())
            .ok_or(Error::Invalid("PEERING_ROUTE_DENIED"))?;
        if let Some(entry) = self.peering.dynamic_session(route.context) {
            let grant = &entry.session.grant;
            if !granted(remote, grant) {
                self.transit_authorizes(route.context, grant, remote, local, wall)
                    .map_err(|_| Error::Invalid("PEERING_IMPORT_NOT_GRANTED"))?;
            }
        }
        Ok(route)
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
        let Some(route) = self.peering_import(remote) else {
            return false;
        };
        if route.context != context
            || route.local_gateway != self.id()
            || !self.peering_member_shape(route, peer, local, remote, now)
        {
            return false;
        }
        if self.peering.peers.contains_key(&context.bytes()) {
            return true;
        }
        // 两个方向都按原始成员发往对端的地址对核验，不能借用尚未握手的续签凭据。
        let Some(entry) = self.peering.dynamic_session(context) else {
            return false;
        };
        let link = &self.peering.dynamic_links[&context.bytes()];
        self.transit_covers_export(link, &entry.local_grant, local, remote, Some(now))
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
            a.check_prefixes(&mut prefixes, first, &RouteSharing::default())
                .unwrap();
            assert_eq!(
                b.check_prefixes(&mut prefixes, second, &RouteSharing::default())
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
        let mut sharing = RouteSharing::default();
        sharing.backups.insert(backup.context, direct.context);
        for reverse in [false, true] {
            let mut prefixes = Vec::new();
            if reverse {
                backup
                    .check_prefixes(&mut prefixes, false, &sharing)
                    .unwrap();
                direct
                    .check_prefixes(&mut prefixes, true, &sharing)
                    .unwrap();
            } else {
                direct
                    .check_prefixes(&mut prefixes, true, &sharing)
                    .unwrap();
                backup
                    .check_prefixes(&mut prefixes, false, &sharing)
                    .unwrap();
            }
            let mut another = backup.clone();
            another.context = route(3).context;
            another.local_gateway = [44; 32];
            assert!(matches!(
                another.check_prefixes(&mut prefixes, false, &sharing),
                Err(Error::Invalid("BAD_PEERING_ROUTE_PREFIX"))
            ));
        }
        let mut prefixes = Vec::new();
        direct
            .check_prefixes(&mut prefixes, true, &sharing)
            .unwrap();
        assert!(
            backup
                .check_prefixes(&mut prefixes, false, &RouteSharing::default())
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
