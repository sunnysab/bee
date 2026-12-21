//! 动态通道的激活、路由选择、回收与 Label 准备。
use super::*;

impl Node {
    pub(super) fn activate_dynamic_channel(
        &mut self,
        key: [u8; 32],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let link = &self.peering.dynamic_links[&key];
        let Some(DynamicAttempt::Pending(entry)) = &link.attempt else {
            return Err(Error::Rpc(RpcFailure::UnknownPeeringHandshake));
        };
        if entry.remote_ready.is_none() {
            return Err(Error::Rpc(RpcFailure::PeeringNotReady));
        }
        entry.check_pending(self, wall, now)?;
        self.dynamic_peering_capacity(link.id)?;
        #[cfg(target_os = "linux")]
        let route = self.dynamic_candidate_route(key)?.cloned();
        // 路由在链路存续期间固定，已发布的路由由 dynamic_candidate_route 再次核对。
        // 必须在双方 READY 成功时仍有重叠；不能从已退役的通道恢复连接状态。
        let renewal = link
            .active
            .as_ref()
            .filter(|old| {
                self.live_dynamic_forwarding(old, wall, now) && entry.continues(old, link)
            })
            .map(|old| {
                let generation = old
                    .generation
                    .checked_add(1)
                    .ok_or(Error::Rpc(RpcFailure::PeeringGenerationExhausted))?;
                Ok::<_, Error>((old.continuity, generation))
            })
            .transpose()?;
        let label = entry.local_label;
        let path = entry.instance.handshake_id;
        #[cfg(target_os = "linux")]
        let previous_fact = link
            .active
            .as_ref()
            .filter(|old| self.live_dynamic_cross_link(old, wall, now))
            .and_then(|old| self.dynamic_cross_link_fact(old));
        if link.id.local_role == Role::Member {
            let (endpoint, id, output) = (entry.endpoint, link.id, entry.flight.output());
            self.peering
                .dynamic_links
                .get_mut(&key)
                .expect("registered link")
                .next_attempt_ms = now.saturating_add(RETRY_MS);
            self.send_dynamic_peering(endpoint, id, &output, now)?;
        }
        // 最后一个可失败的步骤。只有完成双方 READY 后才开放新 Label。
        self.path_runtime
            .paths
            .labels
            .activate_ms(label, path, 1, now)?;
        #[cfg(target_os = "linux")]
        if let Some(fact) = previous_fact {
            let sent = self.publish_cross_link_down(&fact, wall, now);
            // 策略关闭或回收会改变会话状态；普通发送错误不阻断仍有效的换代。
            self.check_native()?;
            let link = self
                .peering
                .dynamic_links
                .get(&key)
                .ok_or(Error::Rpc(RpcFailure::UnknownPeeringHandshake))?;
            let Some(DynamicAttempt::Pending(entry)) = &link.attempt else {
                return Err(Error::Rpc(RpcFailure::UnknownPeeringHandshake));
            };
            entry.check_pending(self, wall, now)?;
            if entry.local_label != label
                || entry.instance.handshake_id != path
                || !self
                    .path_runtime
                    .paths
                    .labels
                    .get(label)
                    .is_ok_and(|binding| {
                        binding.state == LabelState::Active
                            && binding.scope == SessionScope::Dynamic(entry.instance.link)
                            && binding.path == path
                            && now < binding.lease_until_ms()
                    })
            {
                return Err(Error::Rpc(RpcFailure::PeeringNotReady));
            }
            if let Err(error) = sent {
                self.record_drop(error);
            }
        }
        let link = self
            .peering
            .dynamic_links
            .get_mut(&key)
            .ok_or(Error::Rpc(RpcFailure::UnknownPeeringHandshake))?;
        let Some(DynamicAttempt::Pending(mut entry)) = link.attempt.take() else {
            return Err(Error::Rpc(RpcFailure::UnknownPeeringHandshake));
        };
        if let Some((continuity, generation)) = renewal {
            entry.continuity = continuity;
            entry.generation = generation;
        }
        entry.keepalive = Keepalive::new(now);
        entry.next_probe = now.saturating_add(FAILOVER_INTERVAL_MS);
        entry.established_at_ms = now;
        entry.last_active_ms = now;
        let subject = entry.session.grant.subject;
        let displaced = link.retiring.take();
        let mut previous = link.active.replace(*entry);
        #[cfg(target_os = "linux")]
        {
            let id = link.id;
            // 重启可能发生在本地保存和对端确认之间。新会话重新同步本机许可。
            if renewal.is_none() && link.governance.renewal.is_some() {
                for (index, grant) in link.transit_grants.iter().enumerate() {
                    if grant.node_id() == id.local_node {
                        link.governance.transit_pending.insert(index);
                    }
                }
            }
            crate::service::output::emit_level("info", || {
                crate::service::NodeEvent::PeeringHandshakeEstablished {
                    context: crate::management_rpc::hex(&SessionScope::Dynamic(id).bytes()),
                    remote_gateway: crate::management_rpc::hex(&id.remote_node),
                    role: if id.local_role == Role::Member {
                        "initiator"
                    } else {
                        "responder"
                    },
                }
            });
        }
        link.last_rejection = None;
        link.rebind_pending = false;
        if renewal.is_some()
            && let Some(old) = previous.take()
        {
            // Draining 会立即拒收 DATA，因此只在授权连续时保留旧 Label。
            link.retiring = Some(RetiringChannel {
                retire_at_ms: old.expires_at_ms.min(now.saturating_add(HALF_OPEN_TTL_MS)),
                channel: old,
            });
        }
        link.next_attempt_ms = 0;
        self.peering.schedule_initial_mtu_probe(now);
        #[cfg(target_os = "linux")]
        if let Some(fact) = previous_fact {
            self.withdraw_cross_link(&fact);
        }
        if let Some(old) = displaced {
            self.retire_dynamic_channel(&old.channel, now);
        }
        if let Some(old) = previous {
            self.retire_dynamic_channel(&old, now);
        }
        self.trust.add_external(subject, false, true);
        #[cfg(target_os = "linux")]
        {
            if let Some(route) = route {
                self.peering.routes.push(route);
            }
            self.peering.update_failover_probes();
        }
        Ok(())
    }

    /// 校验候选路由时尚未发布会话；提交前再检查一次并发握手安装的前缀。
    #[cfg(target_os = "linux")]
    pub(super) fn dynamic_candidate_route(&self, key: [u8; 32]) -> Result<Option<&PeeringRoute>> {
        let Some(link) = self.peering.dynamic_links.get(&key) else {
            return Ok(None);
        };
        let Some(route) = &link.route else {
            return Ok(None);
        };
        if let Some(installed) = self
            .peering
            .routes
            .iter()
            .find(|r| r.context == route.context)
        {
            if installed != route {
                return Err(Error::Invalid("BAD_PEERING_ROUTE"));
            }
            self.check_direct_route(route, link, false)?;
            return Ok(None);
        }
        self.validate_peering_routes(&[], std::slice::from_ref(link))?;
        Ok(Some(route))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn withdraw_unavailable_cross_links(&mut self, wall: u64, now: u64) {
        let unavailable: Vec<_> = self
            .peering
            .dynamic_sessions()
            .filter(|entry| !self.live_dynamic_cross_link(entry, wall, now))
            .filter_map(|entry| self.dynamic_cross_link_fact(entry))
            .collect();
        for fact in unavailable {
            self.withdraw_cross_link(&fact);
        }
    }

    /// 清理到期会话。长期链路保留配置，等待下一次握手。
    pub fn reap_dynamic_peering_sessions(&mut self, wall: u64, now: u64) {
        #[cfg(target_os = "linux")]
        self.withdraw_unavailable_cross_links(wall, now);
        let mut retired = Vec::new();
        let mut unused = Vec::new();
        for (&key, link) in &mut self.peering.dynamic_links {
            if let Some(reason) = link.attempt.as_ref().and_then(|attempt| {
                if now >= attempt.flight().deadline_ms {
                    return Some("PEERING_HANDSHAKE_TIMEOUT");
                }
                match attempt {
                    DynamicAttempt::Noise(a) => (wall
                        >= a.grant.expires.min(a.trust.declaration.expires))
                    .then_some("PEERING_GRANT_EXPIRED"),
                    DynamicAttempt::Pending(entry) => entry
                        .expired(wall, now)
                        .then_some("PEERING_SESSION_EXPIRED"),
                }
            }) {
                #[cfg(target_os = "linux")]
                crate::service::output::emit_level("warn", || {
                    crate::service::NodeEvent::PeeringHandshakeFailed {
                        context: crate::management_rpc::hex(
                            &SessionScope::Dynamic(link.id).bytes(),
                        ),
                        reason: reason.to_owned(),
                    }
                });
                link.last_rejection
                    .get_or_insert_with(|| reason.to_string());
                if let Some(DynamicAttempt::Pending(entry)) = link.attempt.take() {
                    retired.push(*entry);
                }
                link.schedule_retry(now);
            }
            let was_live = link.has_channel();
            if link
                .active
                .as_ref()
                .is_some_and(|entry| entry.expired(wall, now))
            {
                let entry = link.active.take().expect("expired session");
                if now >= entry.keepalive.deadline {
                    link.last_rejection = Some("PEERING_KEEPALIVE_TIMEOUT".to_string());
                    #[cfg(target_os = "linux")]
                    crate::service::output::emit_level("warn", || {
                        crate::service::NodeEvent::PeeringSessionRevoked {
                            context: crate::management_rpc::hex(&key),
                            reason: "PEERING_KEEPALIVE_TIMEOUT",
                            idle_secs: None,
                        }
                    });
                }
                retired.push(entry);
                if link.attempt.is_none() {
                    link.schedule_retry(now);
                }
            }
            if link
                .retiring
                .as_ref()
                .is_some_and(|old| now >= old.retire_at_ms || old.channel.expired(wall, now))
            {
                retired.push(link.retiring.take().expect("retiring session").channel);
            }
            #[cfg(target_os = "linux")]
            link.retire_rotation(wall, now);
            if !link.has_channel() && (was_live || (link.route.is_none() && link.attempt.is_none()))
            {
                unused.push((key, link.id));
            }
        }
        for entry in retired {
            self.retire_dynamic_channel(&entry, now);
        }
        for (key, id) in unused {
            self.release_dynamic_peering_link(key, id);
        }
    }

    pub(super) fn retire_dynamic_channel(&mut self, entry: &DynamicPeeringEntry, now: u64) {
        let link = entry.instance.link;
        self.retire_peering_epoch(
            SessionScope::Dynamic(link),
            link.remote_node,
            entry.session.data.epoch,
            entry.local_label,
            now,
        );
    }

    pub(in crate::peering) fn close_dynamic_link(&mut self, link: DynamicLink, now: u64) {
        #[cfg(target_os = "linux")]
        if let Some(fact) = link
            .active
            .as_ref()
            .and_then(|entry| self.dynamic_cross_link_fact(entry))
        {
            self.withdraw_cross_link(&fact);
        }
        for entry in link.channels() {
            self.retire_dynamic_channel(entry, now);
        }
        if let Some(DynamicAttempt::Pending(entry)) = link.attempt {
            self.retire_dynamic_channel(&entry, now);
        }
        self.trust.external.remove(&link.id.remote_node);
    }

    pub(super) fn dynamic_peering_capacity(&self, link: PeerLinkId) -> Result<()> {
        let key = link.context()?.bytes();
        // 同一条链路的替换握手复用链路名额，但仍单独占用会话和 Label 预算。
        let occupied = self
            .peering
            .dynamic_links
            .iter()
            .filter(|(k, link)| {
                **k != key
                    && (link.has_channel()
                        || matches!(link.attempt, Some(DynamicAttempt::Pending(_))))
            })
            .count();
        if occupied >= DYNAMIC_SESSION_LIMIT {
            return Err(Error::Rpc(RpcFailure::PeeringSessionCapacity));
        }
        Ok(())
    }

    pub(super) fn prepare_dynamic_channel(
        &mut self,
        instance: SessionInstance,
        session: DynamicPeeringSession,
        endpoint: Endpoint,
        local_grant: &MemberGrant,
        (trust, flight): (DynamicPeeringTrust, DynamicFlight),
        (wall, now): (u64, u64),
    ) -> Result<DynamicPeeringEntry> {
        let link = instance.link;
        if self.dynamic_link_id(local_grant, &trust)? != link {
            return Err(Error::Invalid("BAD_PEERING_CONTEXT"));
        }
        local_grant.verify_signature_at(wall)?;
        // 本地上级资格、撤销和期限依赖注册调用方履行现有校验契约。
        // Noise read 已核验对端签名和精确预期。续签只影响后续握手。
        let credential_expires = local_grant
            .expires
            .min(session.grant.expires)
            .min(trust.declaration.expires)
            .min(session.certificate_expires());
        let mut entry = DynamicPeeringEntry {
            instance,
            endpoint,
            flight,
            local_label: 0,
            remote_ready: None,
            local_grant: local_grant.clone(),
            continuity: bee_core::random()?,
            generation: 1,
            established_at_ms: now,
            last_active_ms: now,
            keepalive: Keepalive::new(now),
            has_backup: false,
            local_mtu_blocked: false,
            remote_mtu_blocked: false,
            next_probe: now.saturating_add(FAILOVER_INTERVAL_MS),
            not_before: local_grant
                .not_before
                .max(session.grant.not_before)
                .max(trust.declaration.not_before)
                .max(session.certificate_not_before()),
            credential_expires,
            expires_at_ms: now
                .saturating_add(credential_expires.saturating_sub(wall).saturating_mul(1000)),
            trust,
            session,
        };
        entry.check_pending(self, wall, now)?;
        self.dynamic_peering_capacity(link)?;
        if self.session_engine.session_count() + self.peering.sessions() >= self.limits.sessions
            || self.path_runtime.paths.labels.occupied() >= self.limits.labels
        {
            return Err(Error::Rpc(RpcFailure::PeeringSessionResourceLimited));
        }
        #[cfg(target_os = "linux")]
        if let Some(registered) = self.peering.dynamic_links.get(&link.context()?.bytes())
            && let Some(route) = registered.route.as_ref()
        {
            self.check_export_grant(route, registered, local_grant)?;
            self.dynamic_candidate_route(link.context()?.bytes())?;
        }
        self.prepare_dynamic_label(&mut entry, now)?;
        Ok(entry)
    }

    pub(super) fn prepare_dynamic_label(
        &mut self,
        entry: &mut DynamicPeeringEntry,
        now: u64,
    ) -> Result<()> {
        let link = entry.instance.link;
        let path = entry.instance.handshake_id;
        let hop = &entry.session.hop.receive;
        let binding = Binding::pending_scoped(
            SessionScope::Dynamic(link),
            path,
            1,
            link.remote_node,
            Action::Deliver {
                peer: link.remote_node,
                epoch: entry.session.data.epoch,
            },
            IngressMode::HopAuth { epoch: hop.epoch() },
            entry.expires_at_ms,
        );
        let labels = &mut self.path_runtime.paths.labels;
        let label = labels.allocate_from(DYNAMIC_FIRST_LABEL, binding)?;
        if let Err(error) = labels.authenticate(label, Arc::clone(hop)) {
            let _ = labels.revoke_ms(label, now);
            return Err(error);
        }
        entry.local_label = label;
        Ok(())
    }
}
