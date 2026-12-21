//! 动态 peering 的数据转发、中继与 IP 承载发送。
use super::*;
use crate::peering::PeerPayload;

impl Node {
    pub(in crate::peering) fn live_dynamic_forwarding(
        &self,
        entry: &DynamicPeeringEntry,
        wall: u64,
        now: u64,
    ) -> bool {
        wall >= entry.not_before
            && !entry.expired(wall, now)
            && entry.trust.check_live_approval(self, wall, now).is_ok()
            && self
                .path_runtime
                .paths
                .labels
                .get(entry.local_label)
                .is_ok_and(|binding| {
                    binding.state == LabelState::Active
                        && binding.scope == SessionScope::Dynamic(entry.instance.link)
                        && binding.path == entry.instance.handshake_id
                        && now < binding.lease_until_ms()
                })
    }

    pub(crate) fn send_dynamic_peering_relay(
        &mut self,
        context: PeerContextId,
        frame: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.check_management_available()?;
        let entry = self
            .peering
            .dynamic_session(context)
            .filter(|entry| self.live_dynamic_forwarding(entry, wall, now))
            .ok_or(Error::Rpc(RpcFailure::UnknownPeeringContext))?;
        let remote = entry.remote_ready.expect("active peering ready");
        let endpoint = entry.endpoint;
        let instance = entry.instance;
        if self.transports.tcp_only || endpoint.tcp {
            return Err(Error::Rpc(RpcFailure::PeeringOutputUnavailable));
        }
        if !bee_core::transport::is_unicast_target(endpoint.address) {
            return Err(Error::Rpc(RpcFailure::PeeringOutputInvalidTarget));
        }
        let key = self
            .peering_key(instance.link.remote_node, endpoint, &entry.session.hop)
            .ok_or(Error::Rpc(RpcFailure::PeeringOutputUnavailable))?;
        let budget = self.peering_budget(key, remote.budget, now)?;
        let mut frames = entry.session.data.encrypt_relay_frame(
            frame,
            remote.label,
            budget,
            true,
            now / 1000,
        )?;
        let hop = &entry.session.hop.send;
        for frame in &mut frames {
            frame.extend(hop.tag(instance.handshake_id, 1, frame)?);
        }
        let mut tx_frames = 0;
        let mut tx_bytes = 0;
        let sent: Result<()> = frames.into_iter().try_for_each(|frame| {
            self.send_peering_frame(
                key,
                crate::native_io::UdpPayload::AuthenticatedData(&frame),
                now,
            )?;
            tx_frames += 1;
            tx_bytes += frame.len() as u64;
            self.stats.wire_sent_data += 1;
            Ok(())
        });
        let link = self
            .peering
            .dynamic_links
            .get_mut(&context.bytes())
            .expect("active link");
        link.traffic.tx_frames += tx_frames;
        link.traffic.tx_bytes += tx_bytes;
        sent?;
        // 外层 DATA 按分片计；完整中继信封只记一次，不属于跨网 IP 包。
        link.traffic.relay_tx_frames += 1;
        link.traffic.relay_tx_bytes += frame.len() as u64;
        self.stats.sent_data += 1;
        let entry = link.active.as_mut().expect("active session");
        entry.last_active_ms = entry.last_active_ms.max(now);
        Ok(())
    }

    pub(in crate::peering) fn send_dynamic_peering_ip(
        &mut self,
        context: PeerContextId,
        packet: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.check_management_available()?;
        let entry = self
            .peering
            .dynamic_session(context)
            .filter(|entry| self.live_dynamic_forwarding(entry, wall, now))
            .ok_or(Error::Rpc(RpcFailure::UnknownPeeringContext))?;
        let remote = entry.remote_ready.expect("active peering ready");
        let endpoint = entry.endpoint;
        let instance = entry.instance;
        if self.transports.tcp_only || endpoint.tcp {
            return Err(Error::Rpc(RpcFailure::PeeringOutputUnavailable));
        }
        if !bee_core::transport::is_unicast_target(endpoint.address) {
            return Err(Error::Rpc(RpcFailure::PeeringOutputInvalidTarget));
        }
        let key = self
            .peering_key(instance.link.remote_node, endpoint, &entry.session.hop)
            .ok_or(Error::Rpc(RpcFailure::PeeringOutputUnavailable))?;
        let mut frames = entry.session.data.encrypt_packet(
            packet,
            remote.label,
            1,
            self.peering_budget(key, remote.budget, now)?,
            true,
            now / 1000,
        )?;
        let hop = &entry.session.hop.send;
        for frame in &mut frames {
            frame.extend(hop.tag(instance.handshake_id, 1, frame)?);
        }
        let frame_count = frames.len();
        let mut tx_frames = 0;
        let mut tx_bytes = 0;
        let sent: Result<()> = frames.into_iter().try_for_each(|frame| {
            self.send_peering_frame(
                key,
                crate::native_io::UdpPayload::AuthenticatedData(&frame),
                now,
            )?;
            tx_frames += 1;
            tx_bytes += frame.len() as u64;
            self.stats.wire_sent_data += 1;
            Ok(())
        });
        let link = self
            .peering
            .dynamic_links
            .get_mut(&context.bytes())
            .expect("active link");
        // 后续分片失败时，已发出的 DATA 仍计入链路流量。
        link.traffic.tx_frames += tx_frames;
        link.traffic.tx_bytes += tx_bytes;
        sent?;
        link.traffic.sent_packet(frame_count);
        self.stats.sent_data += 1;
        let entry = link.active.as_mut().expect("active session");
        entry.last_active_ms = entry.last_active_ms.max(now);
        Ok(())
    }

    pub(in crate::peering) fn dynamic_peering_data(
        &mut self,
        link: PeerLinkId,
        label: u16,
        endpoint: Endpoint,
        local: SocketAddr,
        bytes: &[u8],
        (wall, now): (u64, u64),
    ) -> Result<()> {
        let context = self.peering.ingress_context(&link)?;
        let key = context.bytes();
        // 一批 UDP 可能依次包含最终 READY 和首个 DATA，定时调度在整批读完后才运行。
        if link.local_role == Role::Gateway
            && let Some(DynamicAttempt::Pending(entry)) = self
                .peering
                .dynamic_links
                .get(&key)
                .and_then(|registered| registered.attempt.as_ref())
            && entry.remote_ready.is_some()
            && entry.local_label == label
            && entry.endpoint == endpoint
        {
            self.activate_dynamic_channel(key, wall, now)
                .inspect_err(|error| self.peering.record_dynamic_rejection(&key, error))?;
        }
        // 分流前已经按双时钟回收；只使用帧中 Label 对应的这一代密钥和地址。
        let entry = self
            .peering
            .dynamic_links
            .get(&key)
            .filter(|registered| registered.id == link)
            .and_then(|registered| {
                registered
                    .channels()
                    .find(|entry| entry.local_label == label)
            })
            .ok_or(Error::Rpc(RpcFailure::PeeringSessionExpired))?;
        entry.trust.check_live_approval(self, wall, now)?;
        if entry.endpoint != endpoint
            || endpoint.tcp
            || self.transports.tcp_only
            || entry.expired(wall, now)
        {
            return Err(Error::Rpc(RpcFailure::PeeringIngressNotAuthenticated));
        }
        if bytes.len() > bee_wire::DATA_FRAME_MAX {
            return Err(bee_core::DecodeError::OutOfRange {
                field: "peering datagram length",
                actual: bytes.len() as u64,
            }
            .into());
        }
        if self.inbox.len() + self.peering.inbox.len() >= self.limits.inbox {
            return Err(Error::Transport(bee_core::TransportError::InboxLimited));
        }
        #[cfg(target_os = "linux")]
        self.native_io.check_ingress(
            local,
            endpoint.address,
            Some(link.remote_node),
            Some(endpoint.kind()),
        )?;
        #[cfg(not(target_os = "linux"))]
        let _ = local;
        self.native_io.transport_policy().check_peer(
            bee_core::native::Protocol::Udp,
            link.remote_node,
            endpoint.address,
        )?;
        let scope = SessionScope::Dynamic(link);
        let (source, epoch, len) = self.path_runtime.paths.labels.receive_scoped(
            scope,
            link.remote_node,
            entry.local_label,
            bytes,
            now,
        )?;
        if epoch != entry.session.data.epoch {
            return Err(Error::Rpc(RpcFailure::PeeringEpochMismatch));
        }
        let registered = self
            .peering
            .dynamic_links
            .get_mut(&key)
            .expect("checked link");
        registered.traffic.rx_frames += 1;
        registered.traffic.rx_bytes += bytes.len() as u64;
        let entry = registered
            .active
            .iter_mut()
            .chain(registered.retiring.iter_mut().map(|old| &mut old.channel))
            .find(|entry| entry.local_label == label)
            .expect("checked channel");
        let payload = entry.session.data.decrypt_e2e(&bytes[..len])?;
        #[cfg(target_os = "linux")]
        if let bee_core::session::E2ePayload::TransitQuery(query) = payload {
            self.admission.signature(now)?;
            self.telemetry.rx(endpoint.kind(), bytes.len());
            return self.receive_transit_query(key, label, query, wall, now);
        }
        #[cfg(target_os = "linux")]
        if let bee_core::session::E2ePayload::TransitWithdrawal(withdrawal) = payload {
            self.admission.signature(now)?;
            self.telemetry.rx(endpoint.kind(), bytes.len());
            return self.receive_transit_withdrawal(key, label, withdrawal, wall, now);
        }
        #[cfg(target_os = "linux")]
        if let bee_core::session::E2ePayload::Transit(grant) = payload {
            self.admission.signature(now)?;
            self.telemetry.rx(endpoint.kind(), bytes.len());
            return self.receive_transit_update(key, label, *grant, wall, now);
        }
        let Some(peer_payload) = registered.traffic.receive_packet(
            &mut self.reassembler,
            scope,
            source,
            epoch,
            payload,
            now,
        )?
        else {
            return Ok(());
        };
        entry.last_active_ms = entry.last_active_ms.max(now);
        match peer_payload {
            PeerPayload::Packet(packet) => {
                self.peering.last_ingress_context = Some((link, context));
                self.telemetry.rx(endpoint.kind(), bytes.len());
                self.peering.inbox.push_back(Received {
                    scope,
                    socket: endpoint.socket,
                    ingress: source,
                    peer: source,
                    epoch,
                    packet,
                });
                self.stats.delivered += 1;
                Ok(())
            }
            PeerPayload::Relay(raw) => {
                registered.traffic.relay_rx_frames += 1;
                registered.traffic.relay_rx_bytes += raw.len() as u64;
                self.telemetry.rx(endpoint.kind(), bytes.len());
                self.receive_relay_frame(link, key, endpoint.socket, raw, wall, now)
            }
        }
    }
}
