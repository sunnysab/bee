//! 仅在已认证的动态跨网通道上同步同一许可的续期和持有人停用通知。对端回送相同签名作为确认。
use super::{DynamicLink, Node};
use bee_core::{
    Error, Result,
    peering::transit::{
        TransitExpectation, TransitGrant, TransitScope, TransitWithdrawal, VerifiedTransitGrant,
    },
};

impl DynamicLink {
    pub(crate) fn transit_status(&self, wall: u64) -> Option<serde_json::Value> {
        let expires = self.transit_grants.iter().map(|g| g.expires).min()?;
        let expired = self
            .transit_grants
            .iter()
            .filter(|g| g.expires <= wall)
            .count();
        let pending = self
            .transit_pending
            .iter()
            .filter(|&&i| self.transit_grants[i].expires > wall)
            .count();
        Some(serde_json::json!({
            "configured": self.transit_grants.len(),
            "earliest_expires": expires,
            "expired": expired,
            "withdrawn": self.transit_withdrawals.len(),
            "pending_ack": pending,
        }))
    }

    pub(crate) fn install_remote_withdrawal(
        &mut self,
        withdrawal: TransitWithdrawal,
    ) -> Result<usize> {
        let index = self
            .transit_grants
            .iter()
            .position(|grant| {
                grant.node_id() == self.id.remote_node
                    && grant.issuer == self.id.remote_root
                    && withdrawal.matches(grant)
            })
            .ok_or(Error::Invalid("TRANSIT_SCOPE_DENIED"))?;
        withdrawal.verify(&self.transit_grants[index])?;
        if self.transit_withdrawals.insert(index, withdrawal).is_none() {
            self.transit_dirty = true;
        }
        Ok(index)
    }

    pub(crate) fn publish_transit(&mut self, index: usize, grant: VerifiedTransitGrant) {
        self.transit_grants[index] = grant;
        self.transit_pending.insert(index);
        self.transit_dirty = true;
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
                    && !link.transit_withdrawals.contains_key(&index)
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
            link.transit_withdrawals.insert(index, withdrawal);
            link.transit_pending.insert(index);
            if let Err(error) = self.send_transit_frame(key, index, now) {
                self.record_drop(error);
            }
        }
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
            return Err(Error::Invalid("PEERING_WRONG_ORIGIN"));
        }
        let own_ack = link.transit_withdrawals.iter().find_map(|(&index, sent)| {
            (sent == &withdrawal && link.transit_grants[index].node_id() == link.id.local_node)
                .then_some(index)
        });
        let link = self
            .peering
            .dynamic_links
            .get_mut(&key)
            .expect("已登记链路");
        if let Some(index) = own_ack {
            link.transit_pending.remove(&index);
            return Ok(());
        }
        let index = link.install_remote_withdrawal(withdrawal)?;
        self.send_transit_frame(key, index, now)
    }

    pub(super) fn send_transit_updates(
        &mut self,
        key: [u8; 32],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let link = &self.peering.dynamic_links[&key];
        if link.transit_pending.is_empty() {
            return Ok(());
        }
        let state = self.authorized_config()?;
        let pending: Vec<_> = link
            .transit_pending
            .iter()
            .copied()
            .filter(|&i| {
                let grant = &link.transit_grants[i];
                grant.expires > wall
                    && (link.transit_withdrawals.contains_key(&i)
                        || grant.scope.approved_revision(state).ok() == Some(grant.revision))
            })
            .collect();
        for index in pending {
            self.send_transit_frame(key, index, now)?;
        }
        Ok(())
    }

    fn send_transit_frame(&mut self, key: [u8; 32], index: usize, now: u64) -> Result<()> {
        let link = &self.peering.dynamic_links[&key];
        let entry = link
            .active
            .as_ref()
            .ok_or(Error::Invalid("PEERING_NOT_READY"))?;
        let remote = entry
            .remote_ready
            .ok_or(Error::Invalid("PEERING_NOT_READY"))?;
        let path = self
            .peering_key(link.id.remote_node, entry.endpoint, &entry.session.hop)
            .ok_or(Error::Invalid("PEERING_OUTPUT_DENIED"))?;
        let mut frame = if let Some(withdrawal) = link.transit_withdrawals.get(&index) {
            entry
                .session
                .data
                .encrypt_transit_withdrawal(withdrawal, remote.label, now / 1000)?
        } else {
            entry.session.data.encrypt_transit(
                &link.transit_grants[index],
                remote.label,
                now / 1000,
            )?
        };
        frame.extend(
            entry
                .session
                .hop
                .send
                .tag(entry.instance.handshake_id, 1, &frame)?,
        );
        if frame.len() > self.peering_budget(path, remote.budget, now)?
            || !self.output.take(frame.len(), now)
        {
            return Err(Error::Invalid("PEERING_OUTPUT_DENIED"));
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
            .ok_or(Error::Invalid("PEERING_WRONG_ORIGIN"))?;
        let index = link
            .transit_grants
            .iter()
            .position(|current| current.same_authorization(&grant))
            .ok_or(Error::Invalid("TRANSIT_SCOPE_DENIED"))?;
        if link.transit_withdrawals.contains_key(&index) {
            return Err(Error::Invalid("TRANSIT_WITHDRAWN"));
        }
        let current = link.transit_grants[index].original();
        if grant.node_id() == link.id.local_node {
            if current != &grant {
                return Err(Error::Invalid("PEERING_STALE_GRANT"));
            }
            self.peering
                .dynamic_links
                .get_mut(&key)
                .expect("active link")
                .transit_pending
                .remove(&index);
            return Ok(());
        }
        if current != &grant
            && (grant.expires <= current.expires || grant.not_before < current.not_before)
        {
            return Err(Error::Invalid("PEERING_STALE_GRANT"));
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
            link.transit_dirty = true;
        }
        self.send_transit_frame(key, index, now)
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
                    .ok_or(Error::Invalid("TRANSIT_SCOPE_DENIED"))?,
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
