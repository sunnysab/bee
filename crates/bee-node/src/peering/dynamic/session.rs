//! 动态 peering 会话的登记、关闭与释放。
use super::*;

impl Node {
    /// 登记已收到最终 READY 的接收方会话，容量不足时保留待登记会话。
    pub fn take_dynamic_peering_session(
        &mut self,
        wall: u64,
        now: u64,
    ) -> Result<Option<&DynamicPeeringSession>> {
        self.reap_dynamic_peering_sessions(wall, now);
        let Some((&key, _)) = self.peering.dynamic_links.iter().find(|(_, link)| {
            link.id.local_role == Role::Gateway
                && matches!(&link.attempt, Some(DynamicAttempt::Pending(entry)) if entry.remote_ready.is_some())
        }) else {
            return Ok(None);
        };
        self.activate_dynamic_channel(key, wall, now)
            .inspect_err(|error| self.peering.record_dynamic_rejection(&key, error))?;
        Ok(Some(
            &self.peering.dynamic_links[&key]
                .active
                .as_ref()
                .expect("activated channel")
                .session,
        ))
    }

    /// 按网络和节点筛选会话；None 表示不限制该字段。查询前清理到期项。
    pub fn dynamic_peering_sessions(
        &mut self,
        network: Option<NetworkId>,
        node: Option<NodeId>,
        wall: u64,
        now: u64,
    ) -> impl Iterator<Item = &DynamicPeeringEntry> {
        self.reap_dynamic_peering_sessions(wall, now);
        let local = &*self;
        local.peering.dynamic_sessions().filter(move |entry| {
            entry.trust.check_live_approval(local, wall, now).is_ok()
                && network.is_none_or(|id| entry.instance.link.remote_network == id)
                && node.is_none_or(|id| entry.instance.link.remote_node == id)
        })
    }

    /// 更新活跃时间并提供会话的可变访问；仅在成功处理有效流量时调用。
    pub fn dynamic_peering_session_mut(
        &mut self,
        link: PeerLinkId,
        wall: u64,
        now: u64,
    ) -> Option<&mut DynamicPeeringSession> {
        self.reap_dynamic_peering_sessions(wall, now);
        let context = link.context().ok()?;
        let entry = self.peering.dynamic_session(context)?;
        if entry.instance.link != link {
            return None;
        }
        entry.trust.check_live_approval(self, wall, now).ok()?;
        let entry = self
            .peering
            .dynamic_links
            .get_mut(&context.bytes())?
            .active
            .as_mut()?;
        entry.last_active_ms = entry.last_active_ms.max(now);
        Some(&mut entry.session)
    }

    /// 显式关闭会话。
    pub fn close_dynamic_peering_session(&mut self, link: PeerLinkId) -> bool {
        let Ok(context) = link.context() else {
            return false;
        };
        let key = context.bytes();
        #[cfg(target_os = "linux")]
        let old_fact = self
            .peering
            .dynamic_links
            .get(&key)
            .filter(|registered| registered.id == link)
            .and_then(|registered| registered.active.as_ref())
            .and_then(|entry| self.dynamic_cross_link_fact(entry));
        let Some(registered) = self
            .peering
            .dynamic_links
            .get_mut(&key)
            .filter(|registered| registered.id == link && registered.has_channel())
        else {
            return false;
        };
        let active = registered.active.take();
        let retiring = registered.retiring.take();
        #[cfg(target_os = "linux")]
        if let Some(fact) = old_fact {
            self.withdraw_cross_link(&fact);
        }
        for entry in active.iter().chain(retiring.iter().map(|old| &old.channel)) {
            self.retire_dynamic_channel(entry, entry.expires_at_ms);
        }
        self.release_dynamic_peering_link(key, link);
        true
    }

    pub(super) fn release_dynamic_peering_link(&mut self, key: [u8; 32], link: PeerLinkId) {
        if self.peering.dynamic_links[&key].route.is_none()
            && self.peering.dynamic_links[&key].attempt.is_none()
        {
            self.peering.dynamic_links.remove(&key);
        }
        #[cfg(target_os = "linux")]
        if !self.peering.peers.contains_key(&key) {
            self.peering.routes.retain(|route| {
                route.context.bytes() != key || route.local_gateway != link.local_node
            });
            self.peering.update_failover_probes();
        }
        let node = link.remote_node;
        if !self
            .peering
            .dynamic_links
            .values()
            .any(|other| other.id.remote_node == node && other.has_channel())
        {
            self.trust.external.remove(&node);
        }
    }
}
