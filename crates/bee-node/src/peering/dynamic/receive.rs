//! 动态 peering 的接收、编码与入站会话处理。
use super::*;

impl Node {
    pub(in crate::peering) fn receive_dynamic_peering(
        &mut self,
        endpoint: Endpoint,
        local: SocketAddr,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if self.peering.dynamic_links.is_empty() {
            return Err(Error::Rpc(RpcFailure::PeeringNotConfigured));
        }
        if endpoint.tcp || self.transports.tcp_only {
            return Err(Error::Rpc(RpcFailure::PeeringIngressForbidden));
        }
        let frame = SignedFrame::decode(bytes, UDP_MAX)?;
        let key = *frame.network;
        self.reap_dynamic_peering_sessions(wall, now);
        let link = self
            .peering
            .dynamic_links
            .get(&key)
            .ok_or(Error::Rpc(RpcFailure::PeeringNotConfigured))?;
        let id = link.id;
        #[cfg(target_os = "linux")]
        self.native_io.check_ingress(
            local,
            endpoint.address,
            Some(id.remote_node),
            Some(endpoint.kind()),
        )?;
        #[cfg(not(target_os = "linux"))]
        let _ = local;
        self.admission.signature(now)?;
        verify_dynamic_control(&frame, id, &link.trust, wall)?;
        let payload = Payload::decode_peering(frame.header.message_type, frame.payload)?;
        if matches!(payload, Payload::Probe { .. } | Payload::ProbeAck { .. }) {
            let entry = link
                .active
                .as_ref()
                .filter(|entry| {
                    entry.endpoint == endpoint && self.live_dynamic_forwarding(entry, wall, now)
                })
                .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
            self.transport_policy().check_peer(
                bee_core::native::Protocol::Udp,
                id.remote_node,
                endpoint.address,
            )?;
            let path = entry.instance.handshake_id;
            let entry = self.peering.dynamic_active_mut(&key)?;
            if let Some(reply) =
                entry
                    .keepalive
                    .receive(&payload, path, endpoint, frame.sequence, now)?
            {
                // 只有当前通道通过序号检查的新请求才能更新对端发送方向的状态。
                entry.remote_mtu_blocked = matches!(
                    payload,
                    Payload::Probe {
                        mtu_blocked: true,
                        ..
                    }
                );
                let out = self.encode_dynamic(id, &reply, wall)?;
                self.send_dynamic_peering(endpoint, id, &out, now)?;
            }
            return Ok(());
        }
        if let Payload::PeeringReady {
            id: path,
            previous_epoch,
            ..
        } = payload
        {
            if previous_epoch.is_some() {
                return Err(Error::Invalid("BAD_PEERING_READY"));
            }
            if let Some(active) = &link.active
                && active.instance.handshake_id == path
            {
                if endpoint != active.endpoint || !self.live_dynamic_forwarding(active, wall, now) {
                    return Err(Error::Rpc(RpcFailure::PeeringIngressNotAuthenticated));
                }
                RemoteReady::verify(&payload, path, &active.session.data, active.remote_ready)?;
                if id.local_role == Role::Member {
                    let confirm = active.flight.output();
                    return self.send_dynamic_peering(endpoint, id, &confirm, now);
                }
                return Ok(());
            }
            return self.receive_dynamic_ready(key, endpoint, payload, wall, now);
        }
        let encoded = match &payload {
            Payload::PeeringSignal { instance, .. } | Payload::PeeringAdmit { instance, .. } => {
                instance
            }
            _ => return Err(Error::Invalid("PEERING_UNEXPECTED_SIGNAL")),
        };
        let mut instance = SessionInstance::decode(encoded.as_ref())?;
        let remote = &mut instance.link;
        std::mem::swap(&mut remote.local_network, &mut remote.remote_network);
        std::mem::swap(&mut remote.local_root, &mut remote.remote_root);
        std::mem::swap(&mut remote.local_node, &mut remote.remote_node);
        std::mem::swap(&mut remote.local_role, &mut remote.remote_role);
        if instance.link != id {
            return Err(Error::Invalid("BAD_PEERING_CONTROL"));
        }
        if let Some(active) = &link.active
            && active.instance.handshake_id == instance.handshake_id
        {
            if active.endpoint != endpoint || !self.live_dynamic_forwarding(active, wall, now) {
                return Err(Error::Rpc(RpcFailure::PeeringIngressNotAuthenticated));
            }
            let output = active
                .flight
                .reply(&payload)
                .ok_or(Error::Rpc(RpcFailure::PeeringControlReplay))?;
            return self.send_dynamic_peering(endpoint, id, &output, now);
        }
        if link
            .retiring
            .as_ref()
            .is_some_and(|old| old.channel.instance.handshake_id == instance.handshake_id)
        {
            return Err(Error::Rpc(RpcFailure::PeeringControlReplay));
        }
        if let Some(attempt) = &link.attempt {
            let (expected, source) = match attempt {
                DynamicAttempt::Noise(a) => (a.instance, a.endpoint),
                DynamicAttempt::Pending(entry) => (entry.instance, entry.endpoint),
            };
            if expected != instance || source != endpoint {
                return Err(Error::Rpc(RpcFailure::UnknownPeeringHandshake));
            }
            if let Some(output) = attempt.flight().reply(&payload) {
                link.trust.check_live_approval(self, wall, now)?;
                return self.send_dynamic_peering(endpoint, id, &output, now);
            }
        }
        match (&payload, id.local_role) {
            (Payload::PeeringSignal { step: 0, grant, .. }, Role::Gateway) => {
                if link.attempt.is_some() {
                    return Err(Error::Rpc(RpcFailure::PeeringHandshakeBusy));
                }
                let local_grant = link.local_grant.clone();
                if !(local_grant.not_before..local_grant.expires).contains(&wall) {
                    return Err(Error::Rpc(RpcFailure::PeeringGrantExpired));
                }
                let grant = MemberGrant::decode(grant)?;
                #[cfg(target_os = "linux")]
                let trust = link.handshake_trust(&grant, wall, now)?.clone();
                #[cfg(not(target_os = "linux"))]
                let trust = link.trust.clone();
                trust.check_grant(self, &grant, wall, now)?;
                self.peering_handshake_capacity()?;
                self.admission.handshake(now)?;
                let mut state = DynamicPeeringHandshake::new(
                    &self.identity,
                    instance,
                    bee_wire::control::DYNAMIC_PEERING_VERSION,
                    &[],
                    false,
                    wall,
                    self.dynamic_local_boot(),
                )?;
                state.read(&payload, &grant, &trust.expected, wall)?;
                let reply = Payload::PeeringSignal {
                    instance: Box::new(instance.encode()?),
                    step: 1,
                    cookie: [0; 16],
                    noise: state.write()?,
                    grant: local_grant.encode()?,
                };
                let output = self.encode_dynamic(id, &reply, wall)?;
                self.send_dynamic_peering(endpoint, id, &output, now)?;
                let attempt = DynamicPeeringAttempt {
                    grant: local_grant,
                    trust,
                    state,
                    endpoint,
                    instance,
                    flight: DynamicFlight::new(Some(payload), output, now),
                };
                let link = self
                    .peering
                    .dynamic_links
                    .get_mut(&key)
                    .expect("registered link");
                link.attempt = Some(DynamicAttempt::Noise(Box::new(attempt)));
                link.next_attempt_ms = now.saturating_add(RETRY_MS);
                Ok(())
            }
            (Payload::PeeringAdmit { .. }, Role::Gateway)
            | (Payload::PeeringSignal { step: 1, .. }, Role::Member) => {
                if !matches!(link.attempt, Some(DynamicAttempt::Noise(_))) {
                    return Err(Error::Rpc(RpcFailure::UnknownPeeringHandshake));
                }
                if id.local_role == Role::Gateway {
                    self.admission.handshake(now)?;
                }
                // 静态地址仍在观察时保留 Noise 状态，让同一握手的重发继续推进。
                #[cfg(target_os = "linux")]
                if link.active.is_none()
                    && let Some(route) = &link.route
                {
                    self.check_direct_route(route, link, false)?;
                }
                let link = self
                    .peering
                    .dynamic_links
                    .get_mut(&key)
                    .expect("registered link");
                let Some(DynamicAttempt::Noise(attempt)) = link.attempt.take() else {
                    unreachable!()
                };
                link.schedule_retry(now);
                self.finish_dynamic_noise(*attempt, payload, wall, now)
            }
            _ => Err(Error::Invalid("PEERING_UNEXPECTED_SIGNAL")),
        }
    }

    pub(super) fn receive_dynamic_ready(
        &mut self,
        key: [u8; 32],
        endpoint: Endpoint,
        payload: Payload,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let link = &self.peering.dynamic_links[&key];
        let Some(DynamicAttempt::Pending(entry)) = &link.attempt else {
            return Err(Error::Rpc(RpcFailure::UnknownPeeringHandshake));
        };
        if endpoint != entry.endpoint {
            return Err(Error::Rpc(RpcFailure::PeeringIngressNotAuthenticated));
        }
        entry.check_pending(self, wall, now)?;
        let remote = RemoteReady::verify(
            &payload,
            entry.instance.handshake_id,
            &entry.session.data,
            entry.remote_ready,
        )?;
        let initiator = link.id.local_role == Role::Member;
        if entry.remote_ready.is_none() {
            // 与静态跨网会话相同，本地支持分片；最终确认取双方能力的交集。
            let confirm = if initiator {
                Some(self.encode_dynamic(link.id, &entry.ready(remote.fragmentation), wall)?)
            } else {
                None
            };
            let link = self
                .peering
                .dynamic_links
                .get_mut(&key)
                .expect("registered link");
            let Some(DynamicAttempt::Pending(entry)) = &mut link.attempt else {
                unreachable!()
            };
            entry
                .session
                .data
                .negotiate_fragmentation(remote.fragmentation)?;
            entry.remote_ready = Some(remote);
            link.next_attempt_ms = now;
            if let Some(output) = confirm {
                entry.flight.replies.push((Some(payload), output));
            }
        }
        if initiator {
            self.flush_dynamic(key, wall, now)?;
        }
        Ok(())
    }

    pub(super) fn encode_dynamic(
        &mut self,
        link: PeerLinkId,
        payload: &Payload,
        wall: u64,
    ) -> Result<Arc<[u8]>> {
        let mut frame = self.signer.encode_context(
            &self.identity,
            link.context()?.bytes(),
            link.remote_node,
            payload,
            wall,
        )?;
        frame[6] = 1;
        Ok(frame.into())
    }

    pub(super) fn send_dynamic_peering(
        &mut self,
        endpoint: Endpoint,
        link: PeerLinkId,
        frame: &[u8],
        now: u64,
    ) -> Result<()> {
        if self.transports.tcp_only || endpoint.tcp {
            return Err(Error::Rpc(RpcFailure::PeeringOutputUnavailable));
        }
        if !bee_core::transport::is_unicast_target(endpoint.address) {
            return Err(Error::Rpc(RpcFailure::PeeringOutputInvalidTarget));
        }
        #[cfg(target_os = "linux")]
        self.check_host_endpoint(endpoint.address.ip().to_canonical())?;
        self.native_io.transport_policy().check_peer(
            bee_core::native::Protocol::Udp,
            link.remote_node,
            endpoint.address,
        )?;
        if !self.output.take(frame.len(), now) {
            return Err(Error::Rpc(RpcFailure::PeeringOutputRateLimited));
        }
        if self.send_udp_checked(
            endpoint.socket,
            Some(link.remote_node),
            endpoint.address,
            frame,
        )? != frame.len()
        {
            return Err(Error::Transport(bee_core::TransportError::PartialDatagram));
        }
        self.stats.udp_sent_frames += 1;
        self.telemetry.tx(endpoint.kind(), frame.len(), true);
        Ok(())
    }

    pub(in crate::peering) fn dynamic_ingress_channel(
        &self,
        link: PeerLinkId,
        data_epoch: EpochId,
        (wall, now): (u64, u64),
    ) -> Result<(PeerContextId, &DynamicPeeringEntry)> {
        let context = self.peering.ingress_context(&link)?;
        let entry = self
            .peering
            .dynamic_links
            .get(&context.bytes())
            .filter(|registered| registered.id == link)
            .and_then(|registered| {
                let old = registered
                    .retiring
                    .as_ref()
                    .filter(|old| now < old.retire_at_ms)
                    .map(|old| &old.channel);
                registered
                    .active
                    .iter()
                    .chain(old)
                    .find(|entry| entry.session.data.epoch == data_epoch)
            })
            .filter(|entry| self.live_dynamic_forwarding(entry, wall, now))
            .ok_or(Error::Rpc(RpcFailure::PeeringWrongOrigin))?;
        Ok((context, entry))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn dynamic_ingress_session(
        &self,
        link: PeerLinkId,
        data_epoch: EpochId,
        clock: (u64, u64),
    ) -> Result<DynamicIngress<'_>> {
        let (context, entry) = self.dynamic_ingress_channel(link, data_epoch, clock)?;
        if self.peering.peers.contains_key(&context.bytes()) {
            return Err(Error::Rpc(RpcFailure::PeeringWrongOrigin));
        }
        Ok(DynamicIngress {
            context,
            grant: &entry.session.grant,
            forwarding: entry.forwarding(),
        })
    }
}
