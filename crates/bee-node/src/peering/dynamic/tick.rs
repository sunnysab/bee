//! 动态 peering 周期的 tick、保活与打洞发送。
use super::*;

impl Node {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn peering_dynamic_tick(&mut self, wall: u64, now: u64) -> Result<()> {
        self.reap_dynamic_peering_sessions(wall, now);
        // 出站 DATA 和未完成的换钥都不能证明双向可达，旧通道继续独立探测。
        let pending: Vec<_> = self
            .peering
            .dynamic_links
            .iter()
            .filter_map(|(&key, link)| {
                let probe = link.active.as_ref().is_some_and(|entry| {
                    now >= entry.next_probe && (entry.has_backup || now >= entry.keepalive.next)
                });
                let dial = now >= link.next_attempt_ms
                    && (link.attempt.is_some()
                        || link.dial_dns()
                        || (link.active.is_none() && !link.endpoints.is_empty())
                        || link.replace_at_ms().is_some_and(|due| now >= due));
                (probe || dial).then_some((key, probe, dial))
            })
            .collect();
        let mut result = Ok(());
        for (key, probe, dial) in pending {
            if probe {
                result = result.and(self.send_dynamic_keepalive(key, wall, now));
            }
            if dial {
                let tick = self
                    .tick_dynamic_link(key, wall, now)
                    .inspect_err(|error| self.peering.record_dynamic_rejection(&key, error));
                result = result.and(tick);
            }
        }
        result
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn send_dynamic_keepalive(
        &mut self,
        key: [u8; 32],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let entry = self.peering.dynamic_active_mut(&key)?;
        let interval = entry.keepalive_interval();
        entry.next_probe = now.saturating_add(FAILOVER_INTERVAL_MS);
        let sync = now >= entry.keepalive.next;
        if sync {
            entry.keepalive.next = now.saturating_add(KEEPALIVE_INTERVAL_MS);
        }
        let entry = self.peering.dynamic_links[&key]
            .active
            .as_ref()
            .expect("active session");
        if !self.live_dynamic_forwarding(entry, wall, now) {
            return Ok(());
        }
        let endpoint = entry.endpoint;
        let id = entry.instance.link;
        let path = self.peering_key(id.remote_node, endpoint, &entry.session.hop);
        let mtu_blocked = path.zip(entry.remote_ready).is_some_and(|(path, ready)| {
            matches!(
                self.peering_budget(path, ready.budget, now),
                Err(Error::Transport(bee_core::TransportError::MtuTooSmall))
            )
        });
        let payload = Keepalive::probe(entry.instance.handshake_id, mtu_blocked)?;
        self.peering.dynamic_active_mut(&key)?.local_mtu_blocked = mtu_blocked;
        let frame = self.encode_dynamic(id, &payload, wall)?;
        self.send_dynamic_peering(endpoint, id, &frame, now)?;
        self.peering
            .dynamic_active_mut(&key)?
            .keepalive
            .sent(payload, interval);
        #[cfg(target_os = "linux")]
        if sync {
            self.send_transit_updates(key, wall, now)?;
            self.query_transit_revocations(key, wall, now)?;
        }
        Ok(())
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn tick_dynamic_link(&mut self, key: [u8; 32], wall: u64, now: u64) -> Result<()> {
        let link = self
            .peering
            .dynamic_links
            .get_mut(&key)
            .expect("registered link");
        if link.attempt.is_some() {
            return self.flush_dynamic(key, wall, now);
        }
        let id = link.id;
        // 凭据换代优先使用已认证地址。本机换址后仍需从 DNS 重新发现对端。
        let dns = link.dial_dns()
            && (link.rebind_pending || link.replace_at_ms().is_none_or(|due| now < due));
        let address = if dns {
            let address = link.dns_candidates[0];
            link.dns_candidates.rotate_left(1);
            address
        } else if let Some(entry) = &link.active {
            entry.endpoint.address
        } else {
            // 冷启动每次只选一个地址，即使发送失败也按间隔轮换。
            let address = link.endpoints[0];
            link.endpoints.rotate_left(1);
            address
        };
        link.next_attempt_ms = now.saturating_add(PUNCH_INTERVAL_MS);
        if !(link.local_grant.not_before..link.local_grant.expires).contains(&wall)
            || !(link.trust.declaration.not_before..link.trust.declaration.expires).contains(&wall)
        {
            return Ok(());
        }
        if dns && !self.gateway_candidate_available(key, address) {
            return Err(Error::Rpc(RpcFailure::PeeringEndpointCollision));
        }
        let link = &self.peering.dynamic_links[&key];
        if id.local_role == Role::Gateway {
            link.trust.check_live_approval(self, wall, now)?;
            return self.send_dynamic_punch(id, self.peering_endpoint(address)?, now);
        }
        let attempt = self.start_dynamic_peering(
            id.remote_network,
            link.local_grant.clone(),
            link.trust.clone(),
            address,
            wall,
            now,
        )?;
        let link = self
            .peering
            .dynamic_links
            .get_mut(&key)
            .expect("registered link");
        link.attempt = Some(DynamicAttempt::Noise(Box::new(attempt)));
        link.next_attempt_ms = now.saturating_add(RETRY_MS);
        #[cfg(target_os = "linux")]
        crate::service::output::emit_level("info", || {
            crate::service::NodeEvent::PeeringHandshakeStarted {
                context: crate::management_rpc::hex(&SessionScope::Dynamic(id).bytes()),
                remote_network: crate::management_rpc::hex(&id.remote_network),
                remote_gateway: crate::management_rpc::hex(&id.remote_node),
                endpoint: address.to_string(),
            }
        });
        Ok(())
    }

    /// 发往 Bee 对端的单向小数据报，无 STUN 服务器、响应或重传状态。
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn send_dynamic_punch(
        &mut self,
        link: PeerLinkId,
        endpoint: Endpoint,
        now: u64,
    ) -> Result<()> {
        let frame = bee_wire::stun::binding_request(&bee_core::random()?);
        self.send_dynamic_peering(endpoint, link, &frame, now)
    }

    /// 重发当前步骤的原始签名帧。接收方的 READY 已随 Admit 处理成功发出。
    pub(super) fn flush_dynamic(&mut self, key: [u8; 32], wall: u64, now: u64) -> Result<()> {
        let link = &self.peering.dynamic_links[&key];
        let id = link.id;
        let attempt = link
            .attempt
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::UnknownPeeringHandshake))?;
        let endpoint = match attempt {
            DynamicAttempt::Noise(noise) => {
                noise.trust.check_live_approval(self, wall, now)?;
                if !(noise.grant.not_before..noise.grant.expires).contains(&wall)
                    || !(noise.trust.declaration.not_before..noise.trust.declaration.expires)
                        .contains(&wall)
                {
                    return Err(Error::Rpc(RpcFailure::PeeringGrantExpired));
                }
                noise.endpoint
            }
            DynamicAttempt::Pending(entry) if entry.remote_ready.is_some() => {
                return self.activate_dynamic_channel(key, wall, now);
            }
            DynamicAttempt::Pending(entry) => {
                entry.check_pending(self, wall, now)?;
                entry.endpoint
            }
        };
        let output = attempt.flight().output();
        self.peering
            .dynamic_links
            .get_mut(&key)
            .expect("registered link")
            .next_attempt_ms = now.saturating_add(RETRY_MS);
        self.send_dynamic_peering(endpoint, id, &output, now)
    }
}
