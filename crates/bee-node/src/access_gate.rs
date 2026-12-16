use bee_core::{Error, NodeId, Result, identity::Trust, label::Action};

pub(crate) struct ManagementView {
    pub(crate) state: std::sync::Arc<bee_core::management::State>,
    pub(crate) ready: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pub(crate) version: std::sync::Arc<std::sync::atomic::AtomicU64>,
    pub(crate) addresses: std::sync::Arc<bee_core::ipam::State>,
    pub(crate) routes_required: bool,
    pub(crate) routes_version: u64,
    pub(crate) transport_version: u64,
    pub(crate) wall: u64,
    pub(crate) now: u64,
    pub(crate) observed: std::time::Instant,
    // Deterministic tests can advance the management clock without real elapsed time.
    #[cfg(test)]
    pub(crate) simulated_clock: bool,
}
impl ManagementView {
    pub(crate) fn wall_at(&self, now: Option<u64>) -> u64 {
        let elapsed = now.unwrap_or(self.now).saturating_sub(self.now) / 1000;
        #[cfg(test)]
        if self.simulated_clock {
            return self.wall.saturating_add(elapsed);
        }
        self.wall
            .saturating_add(elapsed.max(self.observed.elapsed().as_secs()))
    }
    /// 地址归属查询只服务于 Linux 的管理面与业务代理；Android 的地址由 VpnService 声明，
    /// 这里没有可以按成员核对的所有权视图。
    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn address_for(
        &self,
        peer: NodeId,
        ipv6: bool,
        wall: u64,
    ) -> Option<std::net::IpAddr> {
        if !self.active() {
            return None;
        }
        self.addresses
            .member_address_at(peer, ipv6, &self.state, wall)
    }
    pub(crate) fn active(&self) -> bool {
        self.ready.load(std::sync::atomic::Ordering::Acquire)
            && !self.state.is_unavailable()
            && (!self.routes_required
                || self.routes_version == self.version.load(std::sync::atomic::Ordering::Acquire))
    }
}

pub(crate) struct AccessGate {
    pub(crate) management_view: Option<ManagementView>,
    #[cfg(target_os = "linux")]
    pub(crate) pending_acl: Option<(NodeId, bee_core::management::ResourceId)>,
    pub(crate) local_packet_acl: Vec<bee_core::management::PacketFilterRule>,
    pub(crate) management_failed: bool,
}

impl AccessGate {
    pub(crate) fn new() -> Self {
        Self {
            management_view: None,
            #[cfg(target_os = "linux")]
            pending_acl: None,
            local_packet_acl: Vec::new(),
            management_failed: false,
        }
    }

    pub(crate) fn check_management_available(&self) -> Result<()> {
        if self.management_failed {
            return Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"));
        }
        Ok(())
    }

    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn check_discovery_management(
        &self,
        local: NodeId,
        peer: NodeId,
        wall: u64,
        now: u64,
        plane_enabled: bool,
    ) -> Result<()> {
        if plane_enabled && self.management_view.is_none() {
            return Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"));
        }
        if let Some(view) = &self.management_view {
            let wall = view.wall_at(Some(now)).max(wall);
            if !view.active()
                || view.state.member(&local, wall).is_none()
                || view.state.member(&peer, wall).is_none()
            {
                return Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"));
            }
        }
        Ok(())
    }

    /// 拓扑投影只由 `autonomy` 与 `controller` 的 Linux 治理路径调用。
    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn project_management_graph(
        &self,
        graph: &mut bee_core::topology::GraphSnapshot,
        wall: u64,
        now: u64,
    ) {
        let Some(view) = &self.management_view else {
            return;
        };
        let wall = view.wall_at(Some(now)).max(wall);
        graph.nodes.retain(|id, node| {
            let Some(member) = view.state.member(id, wall) else {
                return false;
            };
            node.data &= member.data;
            node.relay &= member.relay;
            true
        });
        graph
            .links
            .retain(|link| graph.nodes.contains_key(&link.a) && graph.nodes.contains_key(&link.b));
    }

    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn check_member_lease(
        &self,
        enrollment: Option<&crate::enrollment::Enrollment>,
        local: NodeId,
        peer: NodeId,
        now: u64,
        data: bool,
    ) -> Result<()> {
        self.check_management_available()?;
        let Some(state) = enrollment else {
            return Ok(());
        };
        state.authorization.ensure_healthy()?;
        let own = state.members.get(&local, state.wall, now)?;
        let remote = state.members.get(&peer, state.wall, now)?;
        if data && (!own.data || !remote.data) {
            return Err(Error::Invalid("DATA_DENIED"));
        }
        Ok(())
    }

    /// Authorize a DATA binding without committing replay or touching the frame.
    /// `path` carries the hops and policy result from one path-runtime view.
    pub(crate) fn check_data_access(
        &self,
        peers: (NodeId, NodeId),
        action: Action,
        now: u64,
        path: (Option<&[NodeId]>, Result<()>),
        trust: &Trust,
        #[cfg(any(target_os = "linux", windows))] enrollment: Option<
            &crate::enrollment::Enrollment,
        >,
    ) -> Result<()> {
        let (local, ingress) = peers;
        let (hops, path_policy) = path;
        trust.member(&ingress)?;
        trust.member(&local)?;
        self.check_management_available()?;
        #[cfg(any(target_os = "linux", windows))]
        self.check_member_lease(enrollment, local, ingress, now, false)?;
        path_policy?;
        if self.management_view.is_some() {
            self.check_management_hops(
                hops.ok_or(Error::Invalid("MANAGEMENT_UNKNOWN_PATH"))?,
                now,
            )?;
        }
        match action {
            Action::Forward { next, .. } => {
                if !self.management_relay_allowed(local, now) {
                    return Err(Error::Invalid("MANAGEMENT_RELAY_DENIED"));
                }
                trust.member(&next)?;
                #[cfg(any(target_os = "linux", windows))]
                self.check_member_lease(enrollment, local, next, now, false)?;
                if let Some(hops) = hops {
                    for endpoint in [hops.first(), hops.last()].into_iter().flatten() {
                        if !trust.member(endpoint)?.data {
                            return Err(Error::Invalid("DATA_DENIED"));
                        }
                        // The local node is a relay, so it need not have DATA permission.
                        #[cfg(any(target_os = "linux", windows))]
                        self.check_member_lease(enrollment, local, *endpoint, now, false)?;
                    }
                }
            }
            Action::Deliver { peer: source, .. } => {
                self.check_management_access(local, source, false, Some(now))?;
                #[cfg(any(target_os = "linux", windows))]
                self.check_member_lease(enrollment, local, source, now, true)?;
                if !trust.member(&source)?.data || !trust.member(&local)?.data {
                    return Err(Error::Invalid("DATA_DENIED"));
                }
            }
        }
        Ok(())
    }

    pub(crate) fn check_management_hops(&self, hops: &[NodeId], now: u64) -> Result<()> {
        let Some(view) = &self.management_view else {
            return Ok(());
        };
        if !view.active() {
            return Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"));
        }
        if hops.len() < 2 {
            return Err(Error::Invalid("MANAGEMENT_UNKNOWN_PATH"));
        }
        let wall = view.wall_at(Some(now));
        for (index, hop) in hops.iter().enumerate() {
            let member = view
                .state
                .member(hop, wall)
                .ok_or(Error::Invalid("MANAGEMENT_PATH_MEMBER_DENIED"))?;
            if if index == 0 || index + 1 == hops.len() {
                !member.data
            } else {
                !member.relay
            } {
                return Err(Error::Invalid("MANAGEMENT_PATH_ROLE_DENIED"));
            }
        }
        Ok(())
    }

    pub(crate) fn acl_allows(
        &self,
        view: &ManagementView,
        subject: NodeId,
        resource: bee_core::management::ResourceId,
        wall: u64,
    ) -> bool {
        // 待写入的变更只能收紧权限，放行仍须以已提交的治理视图为准。
        #[cfg(target_os = "linux")]
        if self.pending_acl == Some((subject, resource)) {
            return false;
        }
        view.state.acl(&subject, &resource, wall) == bee_core::management::Access::Allow
    }

    pub(crate) fn check_management_access(
        &self,
        local: NodeId,
        peer: NodeId,
        outgoing: bool,
        now: Option<u64>,
    ) -> Result<()> {
        self.check_management_available()?;
        let Some(view) = &self.management_view else {
            return Ok(());
        };
        if !view.active() {
            return Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"));
        }
        let wall = view.wall_at(now);
        let (subject, destination) = if outgoing {
            (local, peer)
        } else {
            (peer, local)
        };
        self.check_node_acl(view, subject, destination, wall)
    }

    pub(crate) fn check_node_acl(
        &self,
        view: &ManagementView,
        subject: NodeId,
        destination: NodeId,
        wall: u64,
    ) -> Result<()> {
        #[cfg(target_os = "linux")]
        if self.pending_acl.is_some_and(|(source, resource)| {
            source == subject && resource == bee_core::management::node_resource(&destination)
        }) {
            return Err(Error::Invalid("MANAGEMENT_ACL_DENIED"));
        }
        if view.state.node_acl(&subject, &destination, wall)? != bee_core::management::Access::Allow
        {
            return Err(Error::Invalid("MANAGEMENT_ACL_DENIED"));
        }
        Ok(())
    }

    pub(crate) fn check_management_packet(
        &self,
        local: NodeId,
        peer: NodeId,
        outgoing: bool,
        packet: &[u8],
        now: Option<u64>,
    ) -> Result<()> {
        let Some(view) = &self.management_view else {
            return Ok(());
        };
        if !view.active() {
            return Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"));
        }
        bee_core::session::validate_ip(packet)?;
        let (source, destination) = if packet[0] >> 4 == 4 {
            (
                std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                    <[u8; 4]>::try_from(&packet[12..16]).expect("validated IP"),
                )),
                std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                    <[u8; 4]>::try_from(&packet[16..20]).expect("validated IP"),
                )),
            )
        } else {
            (
                std::net::IpAddr::V6(std::net::Ipv6Addr::from(
                    <[u8; 16]>::try_from(&packet[8..24]).expect("validated IP"),
                )),
                std::net::IpAddr::V6(std::net::Ipv6Addr::from(
                    <[u8; 16]>::try_from(&packet[24..40]).expect("validated IP"),
                )),
            )
        };
        let (from, to) = if outgoing {
            (local, peer)
        } else {
            (peer, local)
        };
        let wall = view.wall_at(now);
        let source_owner = view.addresses.owner_at(source, &view.state, wall);
        let destination_owner = view.addresses.owner_at(destination, &view.state, wall);
        if source_owner != Some(from) || destination_owner != Some(to) {
            return Err(Error::Invalid("MANAGEMENT_ADDRESS_DENIED"));
        }
        Ok(())
    }

    /// 测速帧没有内层 IP 头，不能代替 IP 包匹配过滤规则。
    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn check_bench_ip_policy(
        &self,
        local: NodeId,
        peer: NodeId,
        now: u64,
    ) -> Result<()> {
        let denied = Error::Invalid("BENCH_MANAGED_IP_POLICY_REQUIRED");
        if !self.local_packet_acl.is_empty() {
            return Err(denied);
        }
        if let Some(view) = &self.management_view {
            let wall = view.wall_at(Some(now));
            if view.state.has_active_packet_rules(wall) {
                return Err(denied);
            }
            if ![false, true].into_iter().any(|ipv6| {
                view.address_for(local, ipv6, wall).is_some()
                    && view.address_for(peer, ipv6, wall).is_some()
            }) {
                return Err(Error::Invalid("BENCH_ADDRESS_UNCONFIRMED"));
            }
        }
        Ok(())
    }

    pub(crate) fn set_local_packet_acl(
        &mut self,
        rules: Vec<bee_core::management::PacketFilterRule>,
    ) {
        self.local_packet_acl = rules;
    }

    pub(crate) fn check_packet_acl(
        &self,
        local: NodeId,
        peer: NodeId,
        outgoing: bool,
        packet: &[u8],
        now: Option<u64>,
    ) -> Result<()> {
        use bee_core::management::{Access, evaluate_packet_rules};
        let (src, dst) = if outgoing {
            (local, peer)
        } else {
            (peer, local)
        };
        if !self.local_packet_acl.is_empty()
            && evaluate_packet_rules(&self.local_packet_acl, src, dst, packet) == Access::Deny
        {
            return Err(Error::Invalid("PACKET_ACL_DENIED"));
        }
        if let Some(view) = &self.management_view {
            if !view.active() {
                return Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"));
            }
            let wall = view.wall_at(now);
            if view.state.has_active_packet_rules(wall)
                && view.state.packet_acl(src, dst, packet, wall) == Access::Deny
            {
                return Err(Error::Invalid("PACKET_ACL_DENIED"));
            }
        }
        Ok(())
    }

    pub(crate) fn management_relay_allowed(&self, local: NodeId, now: u64) -> bool {
        self.management_view.as_ref().is_none_or(|view| {
            view.active()
                && view
                    .state
                    .member(&local, view.wall_at(Some(now)))
                    .is_some_and(|member| member.relay)
        })
    }

    pub(crate) fn invalidate(&self) {
        if let Some(view) = &self.management_view {
            view.ready
                .store(false, std::sync::atomic::Ordering::Release);
        }
    }
}
