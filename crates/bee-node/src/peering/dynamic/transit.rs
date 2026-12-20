//! 已认证的动态通道承载许可续期、持有人停用和独立的治理根撤销查询。
use super::{DynamicLink, Node};
use crate::status::PeeringTransitStatus;
use bee_core::RpcFailure;
use bee_core::{
    Error, Result,
    peering::transit::{
        TransitExpectation, TransitGrant, TransitQuery, TransitScope, TransitWithdrawal,
        VerifiedTransitGrant,
    },
};

enum Outbound {
    Configured(usize),
    Query(TransitQuery),
    Notice(TransitWithdrawal),
}

impl DynamicLink {
    pub(crate) fn transit_status(&self, wall: u64) -> Option<PeeringTransitStatus> {
        let expires = self.transit_grants.iter().map(|g| g.expires).min()?;
        let expired = self
            .transit_grants
            .iter()
            .filter(|g| g.expires <= wall)
            .count();
        let pending = self
            .governance
            .transit_pending
            .iter()
            .filter(|&&i| self.transit_grants[i].expires > wall)
            .count();
        Some(PeeringTransitStatus {
            configured: self.transit_grants.len(),
            earliest_expires: expires,
            expired,
            withdrawn: self.governance.transit_withdrawals.len(),
            root_revoked: self
                .governance
                .transit_withdrawals
                .values()
                .filter(|w| w.from_root())
                .count(),
            pending_ack: pending,
        })
    }

    pub(crate) fn install_remote_withdrawal(
        &mut self,
        withdrawal: TransitWithdrawal,
    ) -> Result<()> {
        let mut found = false;
        for index in 0..self.transit_grants.len() {
            let grant = &self.transit_grants[index];
            if grant.node_id() != self.id.remote_node
                || grant.issuer != self.id.remote_root
                || grant.scope.pair != self.id.pair
                || !withdrawal.matches(grant)
            {
                continue;
            }
            if !found {
                withdrawal.verify(grant)?;
                found = true;
            }
            self.remember_withdrawal(index, withdrawal.clone());
        }
        found
            .then_some(())
            .ok_or(Error::Rpc(RpcFailure::TransitScopeDenied))
    }

    fn remember_withdrawal(&mut self, index: usize, withdrawal: TransitWithdrawal) {
        // 迟到的持有人通知不得覆盖独立的治理根证明。
        if self
            .governance
            .transit_withdrawals
            .get(&index)
            .is_none_or(|old| !old.from_root() && withdrawal.from_root())
        {
            self.governance
                .transit_withdrawals
                .insert(index, withdrawal);
            self.governance.transit_dirty = true;
        }
    }

    pub(crate) fn publish_transit(&mut self, index: usize, grant: VerifiedTransitGrant) {
        self.transit_grants[index] = grant;
        self.governance.transit_pending.insert(index);
        self.governance.transit_dirty = true;
    }
}

impl Node {
    pub(crate) fn withdraw_revoked_transit(&mut self, wall: u64, now: u64) {
        let Ok(state) = self.authorized_config() else {
            return;
        };
        let mut due = Vec::new();
        for (&key, link) in &self.peering.dynamic_links {
            let Some(entry) = &link.active else { continue };
            if link.transit_grants.is_empty() || !self.live_dynamic_forwarding(entry, wall, now) {
                continue;
            }
            for (index, grant) in link.transit_grants.iter().enumerate() {
                if grant.expires > wall
                    && !link.governance.transit_withdrawals.contains_key(&index)
                    && let Some(withdrawal) = grant.withdrawal(&self.identity, state)
                {
                    due.push((key, index, withdrawal));
                }
            }
        }
        for (key, index, withdrawal) in due {
            let link = self
                .peering
                .dynamic_links
                .get_mut(&key)
                .expect("已登记链路");
            link.governance
                .transit_withdrawals
                .insert(index, withdrawal);
            link.governance.transit_pending.insert(index);
            if let Err(error) = self.send_transit_frame(key, Outbound::Configured(index), now) {
                self.record_drop(error);
            }
        }
    }

    // 对端配置中的代发链路可以离线。只通过同一网络对、同一声明和受众的其他会话查询。
    fn remote_transit_slots(
        &self,
        key: [u8; 32],
    ) -> impl Iterator<Item = ([u8; 32], usize, &VerifiedTransitGrant)> {
        let source = &self.peering.dynamic_links[&key];
        let expected = &source.active.as_ref().expect("活动通道").trust.expected;
        self.peering
            .dynamic_links
            .iter()
            .filter(move |(other, link)| {
                **other != key
                    && link.id.pair == source.id.pair
                    && link.id.remote_root == source.id.remote_root
            })
            .flat_map(move |(&other, link)| {
                link.transit_grants
                    .iter()
                    .enumerate()
                    .filter_map(move |(i, grant)| {
                        (grant.issuer == link.id.remote_root
                            && grant.node_id() == link.id.remote_node
                            && grant.scope.pair == link.id.pair
                            && grant.scope.declaration == expected.declaration
                            && grant.scope.audience == expected.audience)
                            .then_some((other, i, grant))
                    })
            })
    }

    pub(super) fn query_transit_revocations(
        &mut self,
        key: [u8; 32],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let queries: std::collections::BTreeSet<_> = self
            .remote_transit_slots(key)
            .filter(|(other, i, grant)| {
                grant.expires > wall
                    && !self.peering.dynamic_links[other]
                        .governance
                        .transit_withdrawals
                        .contains_key(i)
            })
            .map(|(_, _, grant)| TransitQuery::for_grant(grant))
            .collect();
        if queries.is_empty() {
            return Ok(());
        }
        // 每次保活最多查询一条链路的许可容量，轮换起点避免长期遗漏后面的地址对。
        let start = ((now / super::KEEPALIVE_INTERVAL_MS * 16) % queries.len() as u64) as usize;
        for query in queries
            .iter()
            .cycle()
            .skip(start)
            .take(queries.len().min(16))
        {
            self.send_transit_frame(key, Outbound::Query(*query), now)?;
        }
        Ok(())
    }

    pub(super) fn receive_transit_query(
        &mut self,
        key: [u8; 32],
        label: u16,
        query: TransitQuery,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let entry = self.peering.dynamic_links[&key]
            .active
            .as_ref()
            .filter(|entry| {
                entry.local_label == label && self.live_dynamic_forwarding(entry, wall, now)
            })
            .ok_or(Error::Rpc(RpcFailure::PeeringWrongOrigin))?;
        if let Some(notice) = self.answer_transit_query(query, entry.local_grant.declaration) {
            self.send_transit_frame(key, Outbound::Notice(notice), now)?;
        }
        Ok(())
    }

    pub(super) fn receive_transit_withdrawal(
        &mut self,
        key: [u8; 32],
        label: u16,
        withdrawal: TransitWithdrawal,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let link = &self.peering.dynamic_links[&key];
        if !link.active.as_ref().is_some_and(|entry| {
            entry.local_label == label && self.live_dynamic_forwarding(entry, wall, now)
        }) {
            return Err(Error::Rpc(RpcFailure::PeeringWrongOrigin));
        }
        if withdrawal.from_root() {
            let mut matches = self
                .remote_transit_slots(key)
                .filter(|(_, _, grant)| withdrawal.matches(grant))
                .peekable();
            let (_, _, grant) = matches
                .peek()
                .ok_or(Error::Rpc(RpcFailure::TransitScopeDenied))?;
            // 同一组候选已核对同一治理根，签名绑定整个批准版本，不依赖特定持有人。
            withdrawal.verify(grant)?;
            let slots: Vec<_> = matches.map(|(other, i, _)| (other, i)).collect();
            for (other, i) in slots {
                self.peering
                    .dynamic_links
                    .get_mut(&other)
                    .expect("已登记链路")
                    .remember_withdrawal(i, withdrawal.clone());
            }
            return Ok(());
        }
        let own_ack = link
            .governance
            .transit_withdrawals
            .iter()
            .find_map(|(&index, sent)| {
                (sent == &withdrawal && link.transit_grants[index].node_id() == link.id.local_node)
                    .then_some(index)
            });
        let link = self
            .peering
            .dynamic_links
            .get_mut(&key)
            .expect("已登记链路");
        if let Some(index) = own_ack {
            link.governance.transit_pending.remove(&index);
            return Ok(());
        }
        link.install_remote_withdrawal(withdrawal.clone())?;
        self.send_transit_frame(key, Outbound::Notice(withdrawal), now)
    }

    pub(super) fn send_transit_updates(
        &mut self,
        key: [u8; 32],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let link = &self.peering.dynamic_links[&key];
        if link.governance.transit_pending.is_empty() {
            return Ok(());
        }
        let state = self.authorized_config()?;
        let pending: Vec<_> = link
            .governance
            .transit_pending
            .iter()
            .copied()
            .filter(|&i| {
                let grant = &link.transit_grants[i];
                grant.expires > wall
                    && (link.governance.transit_withdrawals.contains_key(&i)
                        || grant.scope.approved_revision(state).ok() == Some(grant.revision))
            })
            .collect();
        for index in pending {
            self.send_transit_frame(key, Outbound::Configured(index), now)?;
        }
        Ok(())
    }

    fn send_transit_frame(&mut self, key: [u8; 32], message: Outbound, now: u64) -> Result<()> {
        let link = &self.peering.dynamic_links[&key];
        let entry = link
            .active
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
        let remote = entry
            .remote_ready
            .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
        let path = self
            .peering_key(link.id.remote_node, entry.endpoint, &entry.session.hop)
            .ok_or(Error::Rpc(RpcFailure::PeeringOutputUnavailable))?;
        let data = &entry.session.data;
        let mut frame = match message {
            Outbound::Configured(index) => match link.governance.transit_withdrawals.get(&index) {
                Some(notice) => {
                    data.encrypt_transit_withdrawal(notice, remote.label, now / 1000)?
                }
                None => {
                    data.encrypt_transit(&link.transit_grants[index], remote.label, now / 1000)?
                }
            },
            Outbound::Query(query) => {
                data.encrypt_transit_query(query, remote.label, now / 1000)?
            }
            Outbound::Notice(notice) => {
                data.encrypt_transit_withdrawal(&notice, remote.label, now / 1000)?
            }
        };
        frame.extend(
            entry
                .session
                .hop
                .send
                .tag(entry.instance.handshake_id, 1, &frame)?,
        );
        if frame.len() > self.peering_budget(path, remote.budget, now)? {
            return Err(Error::Rpc(RpcFailure::PeeringOutputTooLarge));
        }
        if !self.output.take(frame.len(), now) {
            return Err(Error::Rpc(RpcFailure::PeeringOutputRateLimited));
        }
        self.send_peering_frame(
            path,
            crate::native_io::UdpPayload::AuthenticatedData(&frame),
            now,
        )?;
        let traffic = &mut self
            .peering
            .dynamic_links
            .get_mut(&key)
            .expect("active link")
            .traffic;
        traffic.tx_frames += 1;
        traffic.tx_bytes += frame.len() as u64;
        self.stats.wire_sent_data += 1;
        Ok(())
    }

    pub(super) fn receive_transit_update(
        &mut self,
        key: [u8; 32],
        label: u16,
        grant: TransitGrant,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let link = &self.peering.dynamic_links[&key];
        let entry = link
            .active
            .as_ref()
            .filter(|entry| {
                entry.local_label == label && self.live_dynamic_forwarding(entry, wall, now)
            })
            .ok_or(Error::Rpc(RpcFailure::PeeringWrongOrigin))?;
        let index = link
            .transit_grants
            .iter()
            .position(|current| current.same_authorization(&grant))
            .ok_or(Error::Rpc(RpcFailure::TransitScopeDenied))?;
        if link.governance.transit_withdrawals.contains_key(&index) {
            return Err(Error::Rpc(RpcFailure::TransitWithdrawn));
        }
        let current = link.transit_grants[index].original();
        if grant.node_id() == link.id.local_node {
            if current != &grant {
                return Err(Error::Rpc(RpcFailure::PeeringStaleGrant));
            }
            self.peering
                .dynamic_links
                .get_mut(&key)
                .expect("active link")
                .governance
                .transit_pending
                .remove(&index);
            return Ok(());
        }
        if current != &grant
            && (grant.expires <= current.expires || grant.not_before < current.not_before)
        {
            return Err(Error::Rpc(RpcFailure::PeeringStaleGrant));
        }
        let scope = TransitScope::for_declaration(
            &entry.trust.declaration,
            entry.trust.expected.audience,
            current.scope.source,
            current.scope.destination,
        )?;
        let grant = grant.verify()?;
        grant.authorize(
            &TransitExpectation {
                scope,
                issuer: link.id.remote_root,
                ticket_revision: entry.session.grant.ticket_revision,
                revision: Some(current.revision),
            },
            link.id.remote_node,
            scope.peering(),
            scope.source.addr(),
            scope.destination.addr(),
            wall,
        )?;
        if current != grant.original() {
            let link = self
                .peering
                .dynamic_links
                .get_mut(&key)
                .expect("active link");
            link.transit_grants[index] = grant;
            link.governance.transit_dirty = true;
        }
        self.send_transit_frame(key, Outbound::Configured(index), now)
    }
}

impl Node {
    pub(crate) fn restore_transit(
        &self,
        config: &mut super::DynamicLinkConfig,
        grant: TransitGrant,
        wall: u64,
    ) -> Result<()> {
        let Some(current) = config
            .transit_grants
            .iter_mut()
            .find(|g| g.same_authorization(&grant))
        else {
            return Ok(());
        };
        if grant.expires <= wall
            || grant.expires <= current.expires
            || grant.not_before < current.not_before
        {
            return Ok(());
        }
        let id = self.dynamic_link_id(&config.local_grant, &config.trust)?;
        let local = grant.node_id() == id.local_node;
        let (declaration, audience, issuer, subject, ticket_revision) = if local {
            (
                config
                    .local_declaration
                    .as_deref()
                    .ok_or(Error::Rpc(RpcFailure::TransitScopeDenied))?,
                config.local_grant.audience,
                id.local_root,
                id.local_node,
                config.local_grant.ticket_revision,
            )
        } else {
            // 握手时再用对端实际出示的成员凭据核对票据修订号。
            (
                config.trust.declaration.as_ref(),
                config.trust.expected.audience,
                id.remote_root,
                id.remote_node,
                current.ticket_revision,
            )
        };
        let scope = TransitScope::for_declaration(
            declaration,
            audience,
            current.scope.source,
            current.scope.destination,
        )?;
        let revision = if local {
            scope.approved_revision(self.authorized_config()?).ok()
        } else {
            Some(current.revision)
        };
        grant.authorize(
            &TransitExpectation {
                scope,
                issuer,
                ticket_revision,
                revision,
            },
            subject,
            id.pair.bytes()[..16].try_into().expect("固定长度"),
            scope.source.addr(),
            scope.destination.addr(),
            wall,
        )?;
        *current = grant;
        Ok(())
    }
}
