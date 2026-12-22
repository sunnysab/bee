use super::egress::FrameContext;
use super::send::FrameSend;
use super::{Endpoint, Node, Received};
use crate::egress::TransmitOutcome;
use crate::{
    Action, E2ePayload, EpochId, Error, Ingress, IngressMode, NodeId, PathId, Result, SessionScope,
    TransportKind, metrics, telemetry,
};
use bee_core::RpcFailure;

struct SendOptions {
    single_frame: bool,
    #[cfg(target_os = "linux")]
    outlet: Option<(NodeId, Endpoint)>,
    #[cfg(target_os = "linux")]
    peering: Option<bee_core::PeerContextId>,
}

pub(crate) struct PreparedPacket {
    packet: bee_core::session::SealPacket,
    hop: Option<std::sync::Arc<bee_core::hop::HopKey>>,
    destination: Destination,
}

pub(crate) struct Destination {
    path: PathId,
    route: bee_path::Outbound,
    endpoint: Endpoint,
    #[cfg(target_os = "linux")]
    packet_len: usize,
}

impl PreparedPacket {
    pub(crate) fn seal(self) -> Result<(Destination, Vec<Vec<u8>>)> {
        let mut frames = self.packet.seal()?;
        if let Some(key) = self.hop {
            for frame in &mut frames {
                frame.extend(key.tag(
                    self.destination.path,
                    self.destination.route.generation,
                    frame,
                )?);
            }
        }
        Ok((self.destination, frames))
    }
}

pub(super) struct AdmittedData<'a> {
    bytes: &'a mut [u8],
    data_len: usize,
    path: PathId,
    generation: u32,
    mode: IngressMode,
    label: u16,
    action: Action,
    ingress: NodeId,
    socket: usize,
    #[cfg(any(target_os = "linux", windows))]
    kind: TransportKind,
    target: AdmittedDataTarget,
    checked: Option<bee_core::session::CheckedFrame>,
}

enum AdmittedDataTarget {
    Forward {
        next: NodeId,
        endpoint: Endpoint,
        mode: IngressMode,
    },
    Deliver {
        source: NodeId,
        epoch: EpochId,
    },
}

impl Node {
    pub(super) fn admit_data<'a>(
        &mut self,
        bytes: &'a mut [u8],
        peer: NodeId,
        arrival: Endpoint,
        (require_hop_auth, transport): (bool, Option<TransportKind>),
        now: u64,
        checked: Option<bee_core::session::CheckedFrame>,
    ) -> Result<AdmittedData<'a>> {
        #[cfg(target_os = "linux")]
        if self.kernel_relay_selected() || !self.kernel_endpoints.is_empty() {
            return Err(Error::Invalid("DCO_KERNEL_OWNS_DATA"));
        }
        let (_, label) = bee_wire::hop_fields(bytes)?;
        let binding = self.path_runtime.paths.labels.get(label)?;
        let (path, generation, mode) = (binding.path, binding.generation, binding.mode);
        if binding.scope != SessionScope::Member(self.trust.network) || binding.ingress != peer {
            return Err(Error::Label(bee_core::LabelError::IngressForbidden));
        }
        let budget = usize::from(
            self.path_runtime
                .paths
                .signed_frame_budget(path, generation)?,
        );
        if bytes.len() > budget {
            return Err(Error::Transport(bee_core::TransportError::PathMtuExceeded));
        }
        self.check_data_access(path, peer, binding.action, now)?;
        self.path_runtime
            .path_policy_family(path, Some(arrival.address.is_ipv6()), self.id())?;
        let data_len = if matches!(mode, IngressMode::HopAuth { .. }) {
            bytes.len().checked_sub(16).ok_or_else(|| {
                Error::Decode(bee_core::DecodeError::UnexpectedEof {
                    needed: 16 - bytes.len(),
                })
            })?
        } else {
            bytes.len()
        };
        let target = match binding.action {
            Action::Forward { next, mode, .. } => {
                if let IngressMode::HopAuth { epoch } = mode
                    && !self.session_engine.hop_keys.contains_key(&(next, epoch))
                {
                    return Err(Error::Label(bee_core::LabelError::HopAuthNotInstalled));
                }
                let len = data_len
                    + if matches!(mode, IngressMode::HopAuth { .. }) {
                        bee_wire::HOP_TAG_LEN
                    } else {
                        0
                    };
                if len > budget {
                    return Err(Error::Transport(bee_core::TransportError::PathMtuExceeded));
                }
                match self
                    .path_runtime
                    .paths
                    .remote_capacity(path, generation, now)
                {
                    Some(bee_path::Capacity::Unusable) => {
                        return Err(Error::Transport(bee_core::TransportError::MtuTooSmall));
                    }
                    Some(bee_path::Capacity::Bytes(capacity)) if len > usize::from(capacity) => {
                        return Err(Error::Transport(bee_core::TransportError::PathMtuExceeded));
                    }
                    _ => {}
                }
                let family = self
                    .path_runtime
                    .path_policy_family(path, None, self.id())?;
                let endpoint = self.ready_forward_endpoint(next, now, len, family)?;
                Some(endpoint)
            }
            Action::Deliver {
                peer: source,
                epoch,
            } => {
                if self.inbox.len() + self.peering.inbox_len() >= self.limits.inbox {
                    return Err(Error::Transport(bee_core::TransportError::InboxLimited));
                }
                if !self.session_engine.sessions.contains_key(&(source, epoch)) {
                    return Err(Error::Path(bee_core::PathError::NoSession));
                }
                None
            }
        };
        // 资源预检通过后才登记 Hop 重放并改写转发帧的 TTL/label。
        let ingress = Ingress {
            network: self.trust.network,
            peer,
            require_hop_auth,
        };
        let action = self.path_runtime.paths.labels.receive_checked(
            ingress,
            bytes,
            now,
            &self.path_runtime.policy,
            checked.as_ref(),
        )?;
        let via_relay = match &action {
            Action::Forward { .. } => true,
            Action::Deliver { peer: origin, .. } => *origin != peer,
        };
        let metrics = self
            .path_runtime
            .path_metrics
            .entry(path)
            .or_insert_with(|| metrics::PathMetrics {
                generation,
                via_relay,
                ..metrics::PathMetrics::default()
            });
        let tcp = arrival.tcp;
        let kind = transport.unwrap_or_else(|| arrival.kind());
        metrics.record_receive(kind, bytes.len());
        self.telemetry
            .rx(kind, bytes.len() + if tcp { 2 } else { 0 });
        metrics.last_rx_ms = Some(now);
        Ok(AdmittedData {
            checked,
            bytes,
            data_len,
            path,
            generation,
            mode,
            label,
            action,
            ingress: peer,
            socket: arrival.socket,
            #[cfg(any(target_os = "linux", windows))]
            kind,
            target: match action {
                Action::Forward { next, mode, .. } => AdmittedDataTarget::Forward {
                    next,
                    endpoint: target.expect("checked forward endpoint"),
                    mode,
                },
                Action::Deliver { peer, epoch } => AdmittedDataTarget::Deliver {
                    source: peer,
                    epoch,
                },
            },
        })
    }

    pub(super) fn dispatch_data(&mut self, admitted: AdmittedData<'_>, now: u64) -> Result<()> {
        let AdmittedData {
            checked,
            bytes,
            data_len,
            path,
            generation,
            mode,
            label,
            action,
            ingress: peer,
            socket: socket_index,
            #[cfg(any(target_os = "linux", windows))]
            kind,
            target,
        } = admitted;
        match target {
            AdmittedDataTarget::Forward {
                next,
                endpoint: target,
                mode: outbound,
            } => {
                let context = FrameContext::Relay {
                    path,
                    generation,
                    label,
                    action,
                    ingress: peer,
                    endpoint: target,
                };
                let outcome = match outbound {
                    IngressMode::TrustedLab => {
                        self.transmit_forward_frame(&bytes[..data_len], now, context)?
                    }
                    IngressMode::HopAuth { epoch } => {
                        let key = self
                            .session_engine
                            .hop_keys
                            .get(&(next, epoch))
                            .ok_or(Error::Label(bee_core::LabelError::HopAuthNotInstalled))?;
                        let tag = key.send.tag(path, generation, &bytes[..data_len])?;
                        if bytes.len() == data_len + 16 {
                            bytes[data_len..].copy_from_slice(&tag);
                            self.transmit_forward_frame(bytes, now, context)?
                        } else {
                            let mut output = Vec::with_capacity(data_len + tag.len());
                            output.extend_from_slice(&bytes[..data_len]);
                            output.extend(tag);
                            self.transmit_forward_frame(&output, now, context)?
                        }
                    }
                };
                if outcome.sent > 0 {
                    self.stats.forwarded += 1;
                    self.telemetry.add(telemetry::Counter::ForwardedPackets, 1);
                }
            }
            AdmittedDataTarget::Deliver { source, epoch } => {
                let decoded = self
                    .session_engine
                    .sessions
                    .get_mut(&(source, epoch))
                    .ok_or(Error::Path(bee_core::PathError::NoSession))?
                    .decrypt_checked(&bytes[..data_len], checked)?;
                let packet = match decoded {
                    E2ePayload::Packet(packet) => packet,
                    E2ePayload::Fragment(fragment) => {
                        let Some(packet) = self.reassembler.insert_scoped(
                            SessionScope::Member(self.trust.network),
                            source,
                            epoch,
                            fragment,
                            now,
                        )?
                        else {
                            return Ok(());
                        };
                        packet
                    }
                    E2ePayload::Transit(_)
                    | E2ePayload::TransitWithdrawal(_)
                    | E2ePayload::TransitQuery(_) => {
                        return Err(Error::Rpc(RpcFailure::TransitWrongSession));
                    }
                    E2ePayload::RelayFrame(_) => {
                        return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
                    }
                    E2ePayload::Bench(message) => {
                        if !matches!(mode, IngressMode::HopAuth { .. }) {
                            return Err(Error::Label(bee_core::LabelError::HopAuthNotInstalled));
                        }
                        #[cfg(any(target_os = "linux", windows))]
                        {
                            self.bench_deliver(source, epoch, peer, kind, message, now)?;
                            return Ok(());
                        }
                        #[cfg(not(any(target_os = "linux", windows)))]
                        {
                            let _ = message;
                            return Err(Error::Rpc(RpcFailure::BenchUnsupported));
                        }
                    }
                };
                self.check_management_packet(source, false, &packet, Some(now))?;
                self.inbox.push_back(Received {
                    scope: SessionScope::Member(self.trust.network),
                    socket: socket_index,
                    ingress: peer,
                    peer: source,
                    epoch,
                    packet,
                });
                self.stats.delivered += 1;
            }
        }
        Ok(())
    }

    /// Compatibility entry for callers expecting exactly one wire frame.
    pub fn send_ip(
        &mut self,
        path: PathId,
        packet: &[u8],
        ttl: u8,
        ipv6: Option<bool>,
        now: u64,
    ) -> Result<Vec<u8>> {
        self.native_operation(|node| node.send_ip_active(path, packet, ttl, ipv6, now))
    }

    fn send_ip_active(
        &mut self,
        path: PathId,
        packet: &[u8],
        ttl: u8,
        ipv6: Option<bool>,
        now: u64,
    ) -> Result<Vec<u8>> {
        let (mut frames, _) = self.send_packet_inner(
            path,
            packet,
            ttl,
            ipv6,
            now,
            SendOptions {
                single_frame: true,
                #[cfg(target_os = "linux")]
                outlet: None,
                #[cfg(target_os = "linux")]
                peering: None,
            },
        )?;
        frames.pop().ok_or(Error::Transport(
            bee_core::TransportError::EmptyPacketization,
        ))
    }

    /// Complete IP packet entry; every output fragment uses the existing Session and Hop gates.
    pub fn send_packet(
        &mut self,
        path: PathId,
        packet: &[u8],
        ttl: u8,
        ipv6: Option<bool>,
        now: u64,
    ) -> Result<Vec<Vec<u8>>> {
        self.native_operation(|node| {
            node.send_packet_active(
                path,
                packet,
                ttl,
                ipv6,
                now,
                #[cfg(target_os = "linux")]
                None,
            )
        })
    }

    pub(crate) fn send_packet_active(
        &mut self,
        path: PathId,
        packet: &[u8],
        ttl: u8,
        ipv6: Option<bool>,
        now: u64,
        #[cfg(target_os = "linux")] peering: Option<bee_core::PeerContextId>,
    ) -> Result<Vec<Vec<u8>>> {
        self.send_packet_active_tracked(
            path,
            packet,
            ttl,
            ipv6,
            now,
            #[cfg(target_os = "linux")]
            peering,
        )
        .map(|(frames, _)| frames)
    }

    pub(crate) fn send_packet_active_tracked(
        &mut self,
        path: PathId,
        packet: &[u8],
        ttl: u8,
        ipv6: Option<bool>,
        now: u64,
        #[cfg(target_os = "linux")] peering: Option<bee_core::PeerContextId>,
    ) -> Result<(Vec<Vec<u8>>, TransmitOutcome)> {
        self.send_packet_inner(
            path,
            packet,
            ttl,
            ipv6,
            now,
            SendOptions {
                single_frame: false,
                #[cfg(target_os = "linux")]
                outlet: None,
                #[cfg(target_os = "linux")]
                peering,
            },
        )
    }

    fn send_packet_inner(
        &mut self,
        path: PathId,
        packet: &[u8],
        ttl: u8,
        ipv6: Option<bool>,
        now: u64,
        options: SendOptions,
    ) -> Result<(Vec<Vec<u8>>, TransmitOutcome)> {
        #[cfg(target_os = "linux")]
        let member = options.peering.is_none();
        #[cfg(not(target_os = "linux"))]
        let member = true;
        let prepared = self.prepare_packet(path, packet, ttl, ipv6, now, options)?;
        let (destination, frames) = prepared.seal()?;
        let tcp = destination.endpoint.tcp;
        let mut outcome = TransmitOutcome::default();
        if member
            && (tcp || self.member_firewall_configured())
            && self.member_packet(destination.route.peer, true, packet, Some(now))?
        {
            self.member_transfer(
                packet,
                bee_core::firewall::Direction::LocalToRemote,
                Some(now),
                |node| {
                    if tcp {
                        node.enqueue_member_packet(destination, &frames, packet, now)?;
                        outcome = TransmitOutcome {
                            sent: frames.len(),
                            queued: 0,
                        };
                        Ok(false)
                    } else {
                        outcome = node.transmit_packet_outcome(destination, &frames, now)?;
                        Ok(true)
                    }
                },
            )?;
        } else {
            outcome = self.transmit_packet_outcome(destination, &frames, now)?;
        }
        Ok((frames, outcome))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn prepare_member_packet(
        &mut self,
        path: PathId,
        packet: &[u8],
        ipv6: bool,
        outlet: Option<(NodeId, Endpoint)>,
        now: u64,
    ) -> Result<PreparedPacket> {
        self.prepare_packet(
            path,
            packet,
            8,
            Some(ipv6),
            now,
            SendOptions {
                single_frame: false,
                outlet,
                peering: None,
            },
        )
    }

    fn prepare_packet(
        &mut self,
        path: PathId,
        packet: &[u8],
        ttl: u8,
        ipv6: Option<bool>,
        now: u64,
        options: SendOptions,
    ) -> Result<PreparedPacket> {
        self.check_native()?;
        #[cfg(target_os = "linux")]
        if !self.kernel_endpoints.is_empty() {
            return Err(Error::Invalid("DCO_KERNEL_OWNS_DATA"));
        }
        let route = self.path_runtime.paths.route(path, now / 1000)?;
        #[cfg(any(target_os = "linux", windows))]
        self.check_member_lease(route.peer, now, true)?;
        let ipv6 = self
            .path_runtime
            .path_policy_family(path, ipv6, self.id())?;
        self.check_management_access(route.peer, true, Some(now))?;
        #[cfg(target_os = "linux")]
        if let Some(context) = options.peering {
            let ip = bee_core::packet::PacketView::parse(packet)?;
            if !self.peering_gateway_member_shape(
                context,
                route.peer,
                ip.destination(),
                ip.source(),
                now,
            ) {
                return Err(Error::Rpc(RpcFailure::PeeringMemberEgressDenied));
            }
        } else {
            self.check_management_packet(route.peer, true, packet, Some(now))?;
        }
        #[cfg(not(target_os = "linux"))]
        self.check_management_packet(route.peer, true, packet, Some(now))?;
        if let Err(error) = self.check_packet_acl(route.peer, true, packet, Some(now)) {
            if matches!(error, Error::Rpc(RpcFailure::PacketAclDenied)) {
                self.record_drop(Error::Rpc(RpcFailure::PacketAclDenied));
            }
            return Err(error);
        }
        if self.access_gate.management_view.is_some() {
            self.check_management_hops(
                self.path_runtime
                    .paths
                    .hops(path)
                    .ok_or(Error::Path(bee_core::PathError::NoPath))?,
                now,
            )?;
        }
        let hop_auth = matches!(route.mode, IngressMode::HopAuth { .. });
        if self.transports.require_hop_auth && !hop_auth {
            return Err(Error::Invalid("MODE_DOWNGRADE"));
        }
        if !self.trust.member(&route.peer)?.data || !self.trust.member(&self.id())?.data {
            return Err(Error::Rpc(RpcFailure::DataDenied));
        }
        self.transports
            .neighbors
            .get(&route.next)
            .ok_or(Error::Path(bee_core::PathError::NoNeighbor))?;
        // 同批选路与预留计数之间没有投送。只复用匹配当前首跳和策略地址族的出口；
        // 预算仍按本包路径计算，投送前还会检查端点是否已撤回。
        #[cfg(target_os = "linux")]
        let endpoint = match options.outlet {
            Some((next, endpoint))
                if next == route.next && ipv6 == Some(endpoint.address.is_ipv6()) =>
            {
                endpoint
            }
            _ => self.ready_data_endpoint(route.next, now, ipv6)?,
        };
        #[cfg(not(target_os = "linux"))]
        let endpoint = self.ready_data_endpoint(route.next, now, ipv6)?;
        #[cfg(target_os = "linux")]
        if options.peering.is_some() && endpoint.tcp {
            // TCP 排队成功不等于包已投送，跨网连接跟踪只接受同步投送结果。
            return Err(Error::Invalid("PEERING_MEMBER_TCP_EGRESS_UNSUPPORTED"));
        }
        let budget = self.effective_frame_budget(path, route, endpoint, now)?;
        let overhead = if hop_auth { 44 } else { 28 };
        if options.single_frame && packet.len() + overhead > budget {
            return Err(Error::Transport(bee_core::TransportError::MtuTooSmall));
        }
        let session = self
            .session_engine
            .sessions
            .get(&(route.peer, route.epoch))
            .ok_or(Error::Path(bee_core::PathError::NoSession))?;
        let work =
            session.prepare_packet(packet, route.label, ttl, budget, hop_auth, now / 1000)?;
        let hop = match route.mode {
            IngressMode::TrustedLab => None,
            IngressMode::HopAuth { epoch } => Some(std::sync::Arc::clone(
                &self
                    .session_engine
                    .hop_keys
                    .get(&(route.next, epoch))
                    .ok_or(Error::Label(bee_core::LabelError::HopAuthNotInstalled))?
                    .send,
            )),
        };
        Ok(PreparedPacket {
            packet: work,
            hop,
            destination: Destination {
                path,
                route,
                endpoint,
                #[cfg(target_os = "linux")]
                packet_len: packet.len(),
            },
        })
    }

    fn enqueue_member_packet(
        &mut self,
        destination: Destination,
        frames: &[Vec<u8>],
        packet: &[u8],
        now: u64,
    ) -> Result<()> {
        let endpoint = destination.endpoint;
        let key = (endpoint.socket, endpoint.address);
        let before = self
            .transports
            .tcp
            .get(&key)
            .ok_or(RpcFailure::MemberFirewallAuthorizationExpired)?
            .carrier
            .queued_frames();
        let path = destination.path;
        let route = destination.route;
        let result = self.transmit_packet(destination, frames, now);
        let stream = &mut self
            .transports
            .tcp
            .get_mut(&key)
            .ok_or(RpcFailure::MemberFirewallAuthorizationExpired)?
            .carrier;
        let added = stream.queued_frames().saturating_sub(before);
        if let Err(error) = result {
            stream.discard_member_tail(added)?;
            return Err(error);
        }
        let queued = super::member_firewall::QueuedPacket {
            path,
            route,
            bytes: packet.into(),
        };
        if let Err(error) = stream.mark_member_frames(added, queued) {
            stream.discard_member_tail(added)?;
            return Err(error.into());
        }
        Ok(())
    }
    pub(crate) fn transmit_packet(
        &mut self,
        destination: Destination,
        frames: &[Vec<u8>],
        now: u64,
    ) -> Result<()> {
        self.transmit_run(destination, frames, std::iter::empty(), now)
            .map(|_| ())
    }

    pub(super) fn transmit_packet_outcome(
        &mut self,
        destination: Destination,
        frames: &[Vec<u8>],
        now: u64,
    ) -> Result<TransmitOutcome> {
        self.transmit_run_outcome(destination, frames, std::iter::empty(), now)
            .map(|(_, outcome)| outcome)
    }

    /// 只合并连续、同一出口的单帧包；分片包单独提交，避免部分发送时跨包结算。
    pub(crate) fn transmit_run<'a>(
        &mut self,
        destination: Destination,
        frames: &'a [Vec<u8>],
        following: impl Iterator<Item = &'a (Destination, Vec<Vec<u8>>)>,
        now: u64,
    ) -> Result<usize> {
        self.transmit_run_outcome(destination, frames, following, now)
            .map(|(consumed, _)| consumed)
    }

    fn transmit_run_outcome<'a>(
        &mut self,
        destination: Destination,
        frames: &'a [Vec<u8>],
        following: impl Iterator<Item = &'a (Destination, Vec<Vec<u8>>)>,
        now: u64,
    ) -> Result<(usize, TransmitOutcome)> {
        let Destination {
            path,
            route,
            endpoint,
            #[cfg(target_os = "linux")]
            packet_len,
        } = destination;
        // 同一批中更早的发送错误可能已撤回这个端点。已分配的计数保留，拒绝继续投送。
        if self
            .validated_until(route.next, endpoint)
            .is_none_or(|until| until <= now)
        {
            return Err(Error::Path(bee_core::PathError::NoValidatedPath));
        }
        self.path_runtime
            .path_metrics
            .entry(path)
            .or_insert_with(|| metrics::PathMetrics {
                generation: route.generation,
                via_relay: route.next != route.peer,
                ..metrics::PathMetrics::default()
            });
        let batchable = !endpoint.tcp
            && !self.egress.enabled()
            && matches!(route.mode, IngressMode::HopAuth { .. })
            && self.native_io.can_batch_send()
            && !self.peering.relay.synthetic_for(route.next, endpoint);
        if batchable && let [first] = frames {
            let mut budget = None;
            let mut batch = [first.as_slice(); crate::native_io::UDP_BATCH];
            let mut count = 1;
            for (next, frames) in following.take(batch.len() - 1) {
                let [frame] = frames.as_slice() else { break };
                if next.path != path
                    || next.route != route
                    || next.endpoint != endpoint
                    || (frame.len() > first.len()
                        && frame.len()
                            > *budget.get_or_insert_with(|| {
                                self.outbound_budget(route.next, endpoint, now).unwrap_or(0)
                            }))
                {
                    break;
                }
                batch[count] = frame;
                count += 1;
            }
            if count > 1 {
                self.path_runtime.path_policy_family(
                    path,
                    Some(endpoint.address.is_ipv6()),
                    self.id(),
                )?;
                let outcome = self.transmit_frames_core(
                    route.next,
                    endpoint,
                    FrameSend {
                        frames: &batch[..count],
                        data: Some((path, route.mode)),
                        context: None,
                        bypass: false,
                    },
                    now,
                )?;
                self.stats.sent_data = self.stats.sent_data.saturating_add(outcome.sent as u64);
                return Ok((outcome.sent, outcome));
            }
        }
        let context = FrameContext::SourcePath {
            path,
            route,
            endpoint,
            management_version: self.management_view_version(),
            acl_epoch: self.packet_acl_epoch,
        };
        let mut outcome = TransmitOutcome::default();
        if batchable && frames.len() > 1 {
            self.path_runtime.path_policy_family(
                path,
                Some(endpoint.address.is_ipv6()),
                self.id(),
            )?;
            let mut offset = 0;
            while offset < frames.len() {
                let mut batch = [frames[offset].as_slice(); crate::native_io::UDP_BATCH];
                let count = (frames.len() - offset).min(batch.len());
                for (slot, frame) in batch[..count]
                    .iter_mut()
                    .zip(&frames[offset..offset + count])
                {
                    *slot = frame;
                }
                let part = self.transmit_frames_core(
                    route.next,
                    endpoint,
                    FrameSend {
                        frames: &batch[..count],
                        data: Some((path, route.mode)),
                        context: Some(context),
                        bypass: false,
                    },
                    now,
                )?;
                self.stats.sent_data = self.stats.sent_data.saturating_add(part.sent as u64);
                outcome.sent = outcome.sent.saturating_add(part.sent);
                offset += part.sent;
            }
        } else {
            for frame in frames {
                let part = self.transmit_source_frame(route.next, endpoint, frame, now, context)?;
                self.stats.sent_data = self.stats.sent_data.saturating_add(part.sent as u64);
                outcome.sent = outcome.sent.saturating_add(part.sent);
                outcome.queued = outcome.queued.saturating_add(part.queued);
            }
        }
        #[cfg(target_os = "linux")]
        let overhead = if matches!(route.mode, IngressMode::HopAuth { .. }) {
            44
        } else {
            28
        };
        #[cfg(target_os = "linux")]
        if frames.len() > 1
            && packet_len + overhead > usize::from(route.frame_budget)
            && let Some(bee_path::Capacity::Bytes(confirmed)) = self
                .path_runtime
                .paths
                .confirmed_capacity(path, route.generation, now)
            && let Ok(local) = self.outbound_budget(route.next, endpoint, now)
        {
            let wanted = local.min(usize::from(confirmed));
            if packet_len + overhead <= wanted {
                self.note_budget_pressure(route.peer, path, now, wanted as u16);
            }
        }
        Ok((1, outcome))
    }

    pub fn receive_ip(&mut self) -> Option<Received> {
        while let Some(packet) = self.receive_ip_if(|_| true) {
            match self.deliver_member_ip(&packet, None, || Ok(())) {
                Ok(()) => return Some(packet),
                Err(error) => self.record_drop(error),
            }
        }
        None
    }

    /// 只从队首消费匹配的包。每个出队的包仍单独通过全部交付检查。
    pub(crate) fn receive_ip_if(
        &mut self,
        matches: impl Fn(&Received) -> bool,
    ) -> Option<Received> {
        self.native_operation(|node| {
            #[cfg(target_os = "linux")]
            node.check_native_sockets()?;
            while let Some(packet) = node.inbox.pop_front_if(|p| matches(p)) {
                let allowed = node
                    .path_runtime
                    .check_policy_distance(
                        packet.peer,
                        if packet.peer == packet.ingress { 1 } else { 2 },
                    )
                    .and_then(|()| {
                        let ipv6 = node.transports.udp_local(packet.socket)?.is_ipv6();
                        node.path_runtime.check_policy_family(packet.peer, ipv6)
                    });
                if let Err(error) = allowed {
                    node.record_drop(error);
                    continue;
                }
                // 入队之后、交付之前的最后一次授权：路由表、成员租约与策略都可能已经变化。
                #[cfg(any(target_os = "linux", windows))]
                let queued_at = Some(
                    node.enrollment
                        .as_ref()
                        .map_or(0, |state| state.current_now()),
                );
                #[cfg(not(any(target_os = "linux", windows)))]
                let queued_at: Option<u64> = None;
                #[cfg(any(target_os = "linux", windows))]
                if queued_at
                    .is_some_and(|now| node.check_member_lease(packet.peer, now, true).is_err())
                {
                    node.stats.dropped += 1;
                    node.telemetry.record_drop("MEMBER_QUEUED_ACCESS_REJECTED");
                    continue;
                }
                if node
                    .check_management_access(packet.peer, false, queued_at)
                    .and_then(|()| {
                        node.check_management_packet(packet.peer, false, &packet.packet, queued_at)
                    })
                    .is_err()
                {
                    node.stats.dropped += 1;
                    node.telemetry
                        .record_drop("MANAGEMENT_QUEUED_ACCESS_REJECTED");
                    continue;
                }
                if let Err(error) = node.check_packet_acl(packet.peer, false, &packet.packet, None)
                {
                    node.record_drop(error);
                    continue;
                }
                node.telemetry.delivered(packet.packet.len());
                return Ok(Some(packet));
            }
            Ok(None)
        })
        .ok()
        .flatten()
    }

    pub(super) fn check_data_access(
        &self,
        path: PathId,
        ingress: NodeId,
        action: Action,
        now: u64,
    ) -> Result<()> {
        let hops = self.path_runtime.paths.hops(path);
        let path_policy = hops.map_or(Ok(()), |hops| {
            self.path_runtime.check_path_policy_hops(hops, self.id())
        });
        self.access_gate.check_data_access(
            (self.id(), ingress),
            action,
            now,
            (hops, path_policy),
            &self.trust,
            #[cfg(any(target_os = "linux", windows))]
            self.enrollment.as_ref(),
        )
    }

    pub(super) fn check_management_packet(
        &self,
        peer: NodeId,
        outgoing: bool,
        packet: &[u8],
        now: Option<u64>,
    ) -> Result<()> {
        let checked =
            self.access_gate
                .check_management_packet(self.id(), peer, outgoing, packet, now);
        // 跨网只放宽远端地址归属，成员授权和报文 ACL 仍由收发路径逐包检查。
        #[cfg(any(target_os = "linux", windows))]
        if matches!(
            checked,
            Err(Error::Rpc(RpcFailure::ManagementAddressDenied))
        ) {
            match self.peering_member_authorizes_packet(peer, outgoing, packet, now) {
                Some(true) => return Ok(()),
                #[cfg(target_os = "linux")]
                None if self.routing_authorizes_packet(peer, outgoing, packet, now) => {
                    return Ok(());
                }
                _ => {}
            }
        }
        checked
    }

    /// Replace the local packet policy. Local rules can only restrict access.
    /// Callers retain responsibility for updating local rules when their validity changes.
    pub fn set_local_packet_acl(&mut self, rules: Vec<bee_core::management::PacketFilterRule>) {
        #[cfg(target_os = "linux")]
        if !rules.is_empty() {
            self.revoke_kernel_endpoint();
        }
        self.packet_acl_epoch = self.packet_acl_epoch.wrapping_add(1);
        self.purge_egress_matching(|context| {
            matches!(context, super::egress::FrameContext::SourcePath { .. })
        });
        self.access_gate.set_local_packet_acl(rules);
    }

    pub(crate) fn check_packet_acl(
        &self,
        peer: NodeId,
        outgoing: bool,
        packet: &[u8],
        now: Option<u64>,
    ) -> Result<()> {
        self.access_gate
            .check_packet_acl(self.id(), peer, outgoing, packet, now)
    }
}
