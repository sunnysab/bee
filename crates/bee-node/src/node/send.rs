use super::Node;
use super::egress::FrameContext;
use crate::egress::{EgressClass, TransmitOutcome};
use crate::native_io::UdpPayload;
use crate::*;

#[derive(Clone)]
pub(crate) struct Datagram {
    pub(crate) next: NodeId,
    pub(crate) tcp: bool,
    pub(crate) address: SocketAddr,
    pub(crate) socket: usize,
    pub(crate) bytes: Vec<u8>,
}
pub(crate) struct Pending {
    pub(crate) packet: Datagram,
    pub(crate) next_at: u64,
    pub(crate) attempt: usize,
    pub(crate) probe: bool,
    pub(crate) udp_generation: Option<u64>,
}

pub(super) struct FrameSend<'a> {
    pub(super) frames: &'a [&'a [u8]],
    pub(super) data: Option<(PathId, IngressMode)>,
    pub(super) context: Option<FrameContext>,
    pub(super) bypass: bool,
}

struct PreparedTransmit<'a> {
    kind: FrameKind,
    path: Option<PathId>,
    publication: Option<u64>,
    is_tcp: bool,
    payload: UdpPayload<'a>,
    key: Option<PmtuKey>,
    control_expires: Option<u64>,
}
impl Node {
    pub(super) fn pmtu_bounds(&self, key: PmtuKey, now: u64) -> Result<(u16, u16)> {
        if self.udp_pmtu_key(key.peer, key.endpoint, now) != Some(key) {
            return Err(Error::Rpc(bee_core::RpcFailure::NotAuthorized));
        }
        let peer_max = self.pmtu_capability(key).ok_or(Error::Transport(
            bee_core::TransportError::PmtuNotNegotiated,
        ))?;
        let local = self
            .transports
            .neighbors
            .get(&key.peer)
            .and_then(|neighbor| neighbor.mtus.get(&key.endpoint))
            .map(|mtu| {
                bee_core::packetizer::udp_payload_limit(*mtu, key.endpoint.address.is_ipv6())
            })
            .unwrap_or(bee_wire::DATA_FRAME_MAX);
        let hard = (usize::from(peer_max).min(local) as u16)
            .min(self.transports.link_limit(key.endpoint.socket));
        let cap = self
            .observed_udp_limit(key.peer, key.endpoint, now)
            .unwrap_or(usize::from(hard))
            .min(usize::from(hard)) as u16;
        Ok((hard, cap))
    }

    /// 原始报文默认按控制流量计费。
    pub(crate) fn send_udp_checked(
        &mut self,
        index: usize,
        peer: Option<NodeId>,
        address: SocketAddr,
        bytes: &[u8],
    ) -> Result<usize> {
        self.send_udp_frame(index, peer, address, UdpPayload::Metered(bytes))
    }

    pub(crate) fn send_udp_frame_raw(
        &mut self,
        index: usize,
        peer: Option<NodeId>,
        address: SocketAddr,
        payload: UdpPayload<'_>,
    ) -> Result<usize> {
        #[cfg(target_os = "linux")]
        self.check_host_endpoint(address.ip())?;
        self.check_native_sockets()?;
        let socket = self
            .transports
            .sockets
            .get(index)
            .ok_or(Error::Invalid("NO_SOCKET"))?;
        let result = self
            .native_io
            .send_udp_checked(socket, peer, address, payload);
        if result.is_err() {
            self.check_native()?;
        }
        result
    }

    /// 直接调用方（STUN、Cookie 重试等）也受控制类别出口上限约束；已经由发送路径
    /// 记账的帧走 raw 入口，不重复扣减。
    pub(crate) fn send_udp_frame(
        &mut self,
        index: usize,
        peer: Option<NodeId>,
        address: SocketAddr,
        payload: UdpPayload<'_>,
    ) -> Result<usize> {
        let bytes = payload.bytes();
        if classify(bytes) == FrameKind::Multicast {
            return Err(Error::Transport(
                bee_core::TransportError::EgressUnsupportedDirectData,
            ));
        }
        if !self.egress.enabled() {
            return self.send_udp_frame_raw(index, peer, address, payload);
        }
        if classify(bytes) == FrameKind::Data {
            return Err(Error::Transport(
                bee_core::TransportError::EgressUnsupportedDirectData,
            ));
        }
        let cost = bytes
            .len()
            .saturating_add(if address.is_ipv6() { 48 } else { 28 });
        let now = self.clock_ms;
        if !self.egress.budget.check(EgressClass::Control, cost, now) {
            return Err(Error::Transport(bee_core::TransportError::OutputLimited));
        }
        let len = bytes.len();
        let sent = self.send_udp_frame_raw(index, peer, address, payload)?;
        if sent == len {
            self.egress.budget.commit(EgressClass::Control, cost, now);
        }
        Ok(sent)
    }

    pub(crate) fn transmit(&mut self, packet: &Datagram, now: u64) -> Result<()> {
        self.transmit_on(
            packet.next,
            Endpoint {
                address: packet.address,
                socket: packet.socket,
                tcp: packet.tcp,
            },
            &packet.bytes,
            now,
            None,
        )
    }
    // Unattributed lab fault injection; normal DATA uses transmit_data or send_packet.
    #[cfg(any(
        test,
        feature = "test-harness",
        all(target_os = "linux", feature = "isolated-kernel-fixture")
    ))]
    pub(crate) fn transmit_bytes(
        &mut self,
        next: NodeId,
        address: SocketAddr,
        bytes: &[u8],
        now: u64,
    ) -> Result<()> {
        let endpoint = self.udp_endpoint(next, address)?;
        self.transmit_on(next, endpoint, bytes, now, None)
    }
    pub(super) fn transmit_forward_frame(
        &mut self,
        bytes: &[u8],
        now: u64,
        context: super::egress::FrameContext,
    ) -> Result<TransmitOutcome> {
        let next = context.next();
        let endpoint = context.endpoint();
        let data = context.data();
        self.transmit_frames_core(
            next,
            endpoint,
            FrameSend {
                frames: &[bytes],
                data,
                context: Some(context),
                bypass: false,
            },
            now,
        )
    }
    #[cfg(target_os = "linux")]
    pub(super) fn send_multicast_frame(
        &mut self,
        next: NodeId,
        endpoint: Endpoint,
        bytes: &[u8],
        guard: super::multicast::Guard,
        now: u64,
    ) -> Result<TransmitOutcome> {
        self.transmit_frames_core(
            next,
            endpoint,
            FrameSend {
                frames: &[bytes],
                data: None,
                context: Some(FrameContext::Multicast {
                    next,
                    endpoint,
                    guard,
                }),
                bypass: false,
            },
            now,
        )
    }

    pub(crate) fn transmit_on(
        &mut self,
        next: NodeId,
        endpoint: Endpoint,
        bytes: &[u8],
        now: u64,
        data: Option<(PathId, IngressMode)>,
    ) -> Result<()> {
        self.transmit_frames_core(
            next,
            endpoint,
            FrameSend {
                frames: &[bytes],
                data,
                context: None,
                bypass: false,
            },
            now,
        )
        .map(|_| ())
    }
    fn prepare_transmit<'a>(
        &mut self,
        next: NodeId,
        endpoint: Endpoint,
        frames: &[&'a [u8]],
        now: u64,
        data: Option<(PathId, IngressMode)>,
    ) -> Result<PreparedTransmit<'a>> {
        let bytes = frames[0];
        let (path, mode) = data.unzip();
        self.check_native()?;
        #[cfg(target_os = "linux")]
        self.check_native_sockets()?;
        #[cfg(any(target_os = "linux", windows))]
        self.check_member_lease(next, now, false)?;
        if !endpoint.tcp && self.transports.tcp_only {
            return Err(Error::Invalid("UDP_BLOCKED"));
        }
        let address = endpoint.address;
        #[cfg(target_os = "linux")]
        if self.native_io.host_guard.is_some() {
            self.check_host_endpoint(address.ip())?;
            if endpoint.tcp
                && let Some(edge) = self.transports.tcp.get(&(endpoint.socket, address))
            {
                let remote = edge.carrier.peer_addr()?.ip();
                self.check_host_endpoint(remote)?;
            }
        }
        self.trust.member(&self.id())?;
        self.trust.member(&next)?;
        let control_limit = self.control_carrier_limit(endpoint);
        let kind = classify(bytes);
        let (publication, control_expires) = if kind == FrameKind::Control {
            let frame = bee_wire::envelope::SignedFrame::decode(bytes, control_limit)?;
            if frame.network != &bee_core::SessionScope::Member(self.trust.network).bytes() {
                return Err(Error::Path(bee_core::PathError::NetworkDenied));
            }
            self.trust
                .member(&bee_core::identity::node_id(frame.origin_public))?;
            let expires = frame.expires;
            #[cfg(target_os = "linux")]
            if frame.header.message_type == bee_wire::control::multicast::MESSAGE_TYPE {
                self.validate_multicast_control(next, bytes, now)?;
            }
            #[cfg(any(target_os = "linux", windows))]
            let publication = {
                if let Ok(Payload::Autonomy { record }) =
                    Payload::decode(frame.header.message_type, frame.payload)
                {
                    self.local_publication_tag(&record, now)?
                } else {
                    None
                }
            };
            #[cfg(not(any(target_os = "linux", windows)))]
            let publication = {
                let _ = frame;
                None
            };
            (publication, Some(expires))
        } else {
            (None, None)
        };
        if kind == FrameKind::Pmtu {
            self.path_runtime.check_neighbor_policy(next)?;
            self.path_runtime
                .check_policy_family(next, endpoint.address.is_ipv6())?;
            if endpoint.tcp || !self.transports.pmtu_platform_ready(endpoint.socket) {
                return Err(Error::Transport(
                    bee_core::TransportError::PmtuPlatformDisabled,
                ));
            }
            let packet = bee_wire::pmtu::Packet::decode(bytes)?;
            let key = self
                .udp_pmtu_key(next, endpoint, now)
                .ok_or(Error::Rpc(bee_core::RpcFailure::NotAuthorized))?;
            let peer_max = match packet.kind() {
                bee_wire::pmtu::Kind::Request => self.pmtu_capability(key),
                bee_wire::pmtu::Kind::Ack => self.local_pmtu_capability(key),
            }
            .ok_or(Error::Transport(
                bee_core::TransportError::PmtuNotNegotiated,
            ))?;
            let session = self
                .session_engine
                .hop_keys
                .get(&(next, key.hop_epoch))
                .ok_or(Error::Transport(
                    bee_core::TransportError::PmtuNotNegotiated,
                ))?;
            if packet.epoch() != &key.hop_epoch
                || (packet.kind() == bee_wire::pmtu::Kind::Request
                    && packet.measured_len() > peer_max)
            {
                return Err(Error::Transport(bee_core::TransportError::PmtuContext));
            }
            session
                .send
                .verify_pmtu(packet.authenticated_bytes(), packet.mac())?;
        }
        if matches!(kind, FrameKind::Data | FrameKind::Multicast) {
            let budget = self.outbound_budget(next, endpoint, now)?;
            if bytes.len() > budget {
                return Err(Error::Transport(bee_core::TransportError::PathMtuExceeded));
            }
        }
        let neighbor = self
            .transports
            .neighbors
            .get(&next)
            .ok_or(Error::Path(bee_core::PathError::NoNeighbor))?;
        if !neighbor.endpoints.contains(&address) {
            return Err(Error::Path(bee_core::PathError::UnknownEndpoint));
        }
        if !endpoint.tcp
            && self.transports.udp_local(endpoint.socket)?.is_ipv6() != address.is_ipv6()
        {
            return Err(Error::Path(bee_core::PathError::SocketFamilyMismatch));
        }
        let (key, payload) = if endpoint.tcp {
            (None, UdpPayload::Metered(bytes))
        } else {
            if kind == FrameKind::Pmtu
                && bee_wire::pmtu::Packet::decode(bytes)?.kind() == bee_wire::pmtu::Kind::Request
            {
                let key = self
                    .udp_pmtu_key(next, endpoint, now)
                    .ok_or(Error::Path(bee_core::PathError::NoValidatedPath))?;
                let (_, cap) = self.pmtu_bounds(key, now)?;
                if bytes.len() > usize::from(cap) {
                    return Err(Error::Transport(bee_core::TransportError::PathMtuExceeded));
                }
            }
            let key = match kind {
                FrameKind::Data => match mode {
                    Some(IngressMode::HopAuth { epoch }) => self
                        .udp_pmtu_key(next, endpoint, now)
                        .filter(|key| key.hop_epoch == epoch),
                    Some(IngressMode::TrustedLab) | None => None,
                },
                FrameKind::Pmtu => {
                    let packet = bee_wire::pmtu::Packet::decode(bytes)?;
                    if packet.kind() == bee_wire::pmtu::Kind::Request {
                        self.udp_pmtu_key(next, endpoint, now)
                    } else {
                        None
                    }
                }
                FrameKind::Multicast
                | FrameKind::Control
                | FrameKind::Cookie
                | FrameKind::Stun
                | FrameKind::Unknown => None,
            };
            let payload = match (&kind, mode) {
                (FrameKind::Data, Some(IngressMode::HopAuth { .. }))
                | (FrameKind::Multicast, _) => UdpPayload::AuthenticatedData(bytes),
                _ => UdpPayload::Metered(bytes),
            };
            (key, payload)
        };
        Ok(PreparedTransmit {
            kind,
            path,
            publication,
            is_tcp: endpoint.tcp,
            payload,
            key,
            control_expires,
        })
    }

    fn send_prepared(
        &mut self,
        next: NodeId,
        endpoint: Endpoint,
        frames: &[&[u8]],
        now: u64,
        prepared: PreparedTransmit<'_>,
    ) -> Result<usize> {
        let PreparedTransmit {
            kind,
            path,
            publication,
            is_tcp,
            payload,
            key,
            ..
        } = prepared;
        let bytes = frames[0];
        let address = endpoint.address;
        let mut count = 1;
        {
            let peer = self
                .transports
                .neighbors
                .get_mut(&next)
                .ok_or(Error::Path(bee_core::PathError::NoNeighbor))?;
            if !matches!(kind, FrameKind::Data | FrameKind::Multicast)
                && (!peer.output.take(bytes.len(), now) || !self.output.take(bytes.len(), now))
            {
                return Err(Error::Transport(bee_core::TransportError::OutputLimited));
            }
        }
        if is_tcp {
            let edge = self
                .transports
                .tcp
                .get_mut(&(endpoint.socket, address))
                .filter(|edge| edge.peer == next)
                .ok_or(Error::Invalid("TCP_PEER_MISMATCH"))?;
            let stream = &mut edge.carrier;
            #[cfg(target_os = "linux")]
            if let Some(permit) = &self.native_io.native {
                stream.check_native(permit)?;
            }
            if kind == FrameKind::Control {
                stream.charge_control()?;
            }
            if let Some(path) = path {
                stream.enqueue_path(path, bytes)?;
            } else if let Some(sequence) = publication {
                stream.enqueue_local_publication(sequence, bytes)?;
            } else {
                stream.enqueue(bytes)?;
            }
            self.stats.tcp_sent_frames += 1;
        } else {
            if !matches!(kind, FrameKind::Data | FrameKind::Multicast) {
                // A queued asynchronous error for an earlier destination must not abort a
                // control transaction aimed at a fresh tuple on this unconnected socket.
                self.drain_udp_errors(endpoint.socket, now, None);
                if self
                    .observed_udp_limit(next, endpoint, now)
                    .is_some_and(|limit| bytes.len() > limit)
                {
                    return Err(Error::Transport(bee_core::TransportError::PathMtuExceeded));
                }
            }
            let send_one = |node: &mut Node| {
                node.send_udp_frame_raw(endpoint.socket, Some(next), address, payload)
                    .map(|n| usize::from(n == bytes.len()))
            };
            #[cfg(target_os = "linux")]
            let sent = if frames.len() > 1 {
                // 同一目的地址、路径、长度和授权的成员帧一次提交，前置检查沿用单帧路径。
                if self.native_io.native.is_some()
                    || !matches!(payload, UdpPayload::AuthenticatedData(_))
                {
                    return Err(Error::Invalid("INVALID_DATA_BATCH"));
                }
                self.check_host_endpoint(address.ip())?;
                self.transport_policy().check_peer(
                    bee_core::native::Protocol::Udp,
                    next,
                    address,
                )?;
                self.transports.sockets[endpoint.socket]
                    .try_io(tokio::io::Interest::WRITABLE, |socket| {
                        crate::native::send_batch(socket, address, frames)
                    })
                    .map_err(Error::Io)
            } else {
                send_one(self)
            };
            #[cfg(not(target_os = "linux"))]
            let sent = send_one(self);
            count = match sent {
                Ok(n) => n,
                Err(error) => {
                    if let Error::Io(io) = &error
                        && !matches!(io.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted)
                    {
                        // The errno on an unconnected socket can belong to any earlier datagram.
                        // Only a matching kernel-local failure or authenticated quotation can lower it.
                        let emsgsize = io.raw_os_error() == Some(libc::EMSGSIZE);
                        let failed = key.filter(|_| emsgsize).map(|key| (key, bytes.len()));
                        if self.drain_udp_errors(endpoint.socket, now, failed) && !emsgsize {
                            return Err(Error::Invalid("UDP_ASYNC_ERROR"));
                        }
                    }
                    return Err(error);
                }
            };
            if count == 0 {
                return Err(Error::Transport(bee_core::TransportError::PartialDatagram));
            }
            #[cfg(target_os = "linux")]
            if let Some(key) = key {
                for frame in &frames[..count] {
                    self.remember_udp_send(key, frame, now);
                }
            }
            self.stats.udp_sent_frames += count as u64;
        }
        for _ in 0..count {
            if let Some(metrics) =
                path.and_then(|path| self.path_runtime.path_metrics.get_mut(&path))
            {
                if is_tcp {
                    metrics.record_tcp_enqueue(bytes.len() + 2);
                } else {
                    let kind = if address.is_ipv6() {
                        TransportKind::Udp6
                    } else {
                        TransportKind::Udp4
                    };
                    metrics.record_udp_send(kind, bytes.len());
                    metrics.first_tx_ms.get_or_insert(now);
                    metrics.last_tx_ms = Some(now);
                }
            }
            if kind == FrameKind::Data {
                self.stats.wire_sent_data += 1;
                if is_tcp {
                    self.telemetry.tcp_enqueue(bytes.len() + 2);
                } else {
                    self.telemetry.tx(
                        if address.is_ipv6() {
                            TransportKind::Udp6
                        } else {
                            TransportKind::Udp4
                        },
                        bytes.len(),
                        true,
                    );
                }
            }
        }
        #[cfg(any(target_os = "linux", windows))]
        if kind == FrameKind::Data
            && let Some(path) = path
        {
            self.note_controller_path_bytes(path, bytes.len().saturating_mul(count), now);
        }
        Ok(count)
    }

    pub(super) fn transmit_frames_core(
        &mut self,
        next: NodeId,
        endpoint: Endpoint,
        request: FrameSend<'_>,
        now: u64,
    ) -> Result<TransmitOutcome> {
        let FrameSend {
            frames,
            data,
            context,
            bypass,
        } = request;
        self.clock_ms = now;
        if classify(frames[0]) == FrameKind::Multicast {
            #[cfg(target_os = "linux")]
            {
                let Some(FrameContext::Multicast {
                    next: expected,
                    endpoint: expected_endpoint,
                    guard,
                }) = context
                else {
                    return Err(Error::Multicast(bee_core::MulticastError::Decode(
                        bee_core::DecodeError::InvalidValue {
                            field: "multicast frame context",
                            reason: "multicast context is required",
                        },
                    )));
                };
                if endpoint.tcp
                    || expected != next
                    || expected_endpoint != endpoint
                    || self.dataplane.is_some_and(|selection| selection.kernel())
                {
                    return Err(Error::Transport(
                        bee_core::TransportError::EgressUnsupportedBackend,
                    ));
                }
                if !self.egress.enabled() {
                    return Err(Error::Transport(bee_core::TransportError::EgressDisabled));
                }
                self.validate_multicast_send(guard, next, endpoint, frames[0], now)?;
            }
            #[cfg(not(target_os = "linux"))]
            return Err(Error::Transport(
                bee_core::TransportError::EgressUnsupportedBackend,
            ));
        }
        #[cfg(target_os = "linux")]
        if matches!(context, Some(FrameContext::Multicast { .. }))
            && classify(frames[0]) != FrameKind::Multicast
        {
            return Err(Error::Multicast(bee_core::MulticastError::Decode(
                bee_core::DecodeError::InvalidValue {
                    field: "multicast frame context",
                    reason: "multicast frame is required",
                },
            )));
        }
        let prepared = self.prepare_transmit(next, endpoint, frames, now, data)?;
        if !self.egress.enabled() || bypass {
            let sent = self.send_prepared(next, endpoint, frames, now, prepared)?;
            #[cfg(target_os = "linux")]
            if !bypass
                && sent > 0
                && let Some(FrameContext::Multicast { guard, .. }) = context
            {
                let wire_cost = frames[0]
                    .len()
                    .saturating_add(if endpoint.address.is_ipv6() { 48 } else { 28 });
                self.note_multicast_sent(guard, next, wire_cost, now);
            }
            return Ok(TransmitOutcome { sent, queued: 0 });
        }
        if endpoint.tcp {
            return Err(Error::Transport(bee_core::TransportError::EgressUdpOnly));
        }
        if frames.len() != 1 {
            return Err(Error::Transport(
                bee_core::TransportError::EgressBatchUnsupported,
            ));
        }
        let bytes = frames[0];
        let context = match context {
            Some(context) => context,
            None => match data {
                Some((path, _)) => {
                    let route = self.path_runtime.paths.route(path, now / 1000)?;
                    FrameContext::SourcePath {
                        path,
                        route,
                        endpoint,
                        management_version: self.management_view_version(),
                        acl_epoch: self.packet_acl_epoch,
                    }
                }
                None => FrameContext::Control {
                    next,
                    endpoint,
                    expires_wall: prepared.control_expires,
                },
            },
        };
        if self.submit_egress(endpoint, bytes, now, context)? {
            return Ok(TransmitOutcome { sent: 0, queued: 1 });
        }
        let class = context.class();
        let cost = bytes
            .len()
            .saturating_add(if endpoint.address.is_ipv6() { 48 } else { 28 });
        let sent = self.send_prepared(next, endpoint, frames, now, prepared)?;
        if sent > 0 {
            self.egress.budget.commit(class, cost, now);
            #[cfg(target_os = "linux")]
            if let FrameContext::Multicast { guard, .. } = context {
                self.note_multicast_sent(guard, next, cost, now);
            }
        }
        Ok(TransmitOutcome { sent, queued: 0 })
    }

    pub(super) fn transmit_source_frame(
        &mut self,
        next: NodeId,
        endpoint: Endpoint,
        bytes: &[u8],
        now: u64,
        context: FrameContext,
    ) -> Result<TransmitOutcome> {
        let data = context.data();
        self.transmit_frames_core(
            next,
            endpoint,
            FrameSend {
                frames: &[bytes],
                data,
                context: Some(context),
                bypass: false,
            },
            now,
        )
    }

    pub(crate) fn sign_packet(
        &mut self,
        next: NodeId,
        recipient: NodeId,
        payload: &Payload,
        wall: u64,
        now: u64,
        target: Option<Endpoint>,
    ) -> Result<Datagram> {
        self.sign_packet_with(
            next,
            recipient,
            payload,
            (wall, now),
            target,
            (false, false),
        )
    }

    /// `announce_bench` is set only for an E2E SESSION_READY this build can answer;
    /// it adds the non-critical capability TLV to the signature domain and nothing else.
    pub(super) fn sign_packet_with(
        &mut self,
        next: NodeId,
        recipient: NodeId,
        payload: &Payload,
        (wall, now): (u64, u64),
        target: Option<Endpoint>,
        (announce_bench, announce_pmtu): (bool, bool),
    ) -> Result<Datagram> {
        self.path_runtime.paths.observe_time(wall, now / 1000);
        self.trust.member(&self.id())?;
        if payload.needs_ack() && self.pending.len() >= self.limits.pending {
            return Err(Error::Transport(bee_core::TransportError::PendingLimited));
        }
        let family = self
            .path_runtime
            .policy_control_family(payload, self.id())?;
        let target = match target {
            Some(target) => target,
            None => match family {
                Some(ipv6) => self.ready_data_endpoint(next, now, Some(ipv6))?,
                None => self.ready_control_endpoint(next, now)?,
            },
        };
        #[cfg(test)]
        if let Payload::Request(request) = payload {
            install_fault::run(
                install_fault::Stage::RequestRandom,
                self,
                Some(request.path),
            )?;
        }
        let limit = self.control_carrier_limit(target);
        #[cfg(target_os = "linux")]
        let multicast_boot = if !target.tcp && matches!(payload, Payload::SessionReady { .. }) {
            self.multicast.as_ref().map(|state| state.boot)
        } else {
            None
        };
        #[cfg(not(target_os = "linux"))]
        let multicast_boot: Option<[u8; 16]> = None;
        let bytes = if let Some(boot) = multicast_boot {
            self.signer.encode_multicast_ready(
                &self.identity,
                self.trust.network,
                recipient,
                payload,
                wall,
                bee_core::control::MulticastReady {
                    boot,
                    bench: announce_bench,
                    pmtu: announce_pmtu.then_some(bee_wire::DATA_FRAME_MAX as u16),
                },
            )?
        } else if announce_bench {
            self.signer.encode_session_ready_with_bench_with_limit(
                &self.identity,
                self.trust.network,
                recipient,
                payload,
                wall,
                limit,
            )?
        } else if announce_pmtu {
            self.signer.encode_session_ready_with_pmtu_with_limit(
                &self.identity,
                self.trust.network,
                recipient,
                payload,
                wall,
                limit,
            )?
        } else {
            self.signer.encode_with_limit(
                &self.identity,
                self.trust.network,
                recipient,
                payload,
                wall,
                limit,
            )?
        };
        let id = bytes[9..25].try_into().expect("encoded header");
        let signed = bee_wire::envelope::SignedFrame::decode(&bytes, limit)?;
        self.path_runtime
            .paths
            .observe_sent(payload, signed.issued, signed.expires);
        if matches!(payload, Payload::Commit { .. } | Payload::Refresh { .. }) {
            self.path_runtime.paths.sent_ms(payload, id, now)?;
        }
        let packet = Datagram {
            next,
            address: target.address,
            socket: target.socket,
            tcp: target.tcp,
            bytes,
        };
        if payload.needs_ack() {
            let neighbor_handshake = match payload {
                Payload::Signal {
                    mode: Mode::NeighborAuth,
                    ..
                } => true,
                Payload::SessionReady { id, .. } => self
                    .session_engine
                    .handshakes
                    .get(id)
                    .is_some_and(|handshake| handshake.mode == Mode::NeighborAuth),
                _ => false,
            };
            let udp_generation = (neighbor_handshake && !target.tcp)
                .then(|| self.transports.sockets[target.socket].generation());
            self.pending.insert(
                id,
                Pending {
                    packet: packet.clone(),
                    next_at: now + RETRIES[0],
                    attempt: 0,
                    probe: matches!(payload, Payload::Probe { .. }),
                    udp_generation,
                },
            );
        }
        Ok(packet)
    }
    /// `send_new` 的唯一非测试调用方是 Linux 的自治/管理路径（`autonomy`、`management`、
    /// `routing`、`service`）；Android 不组装这类自命名的既有信封。
    #[cfg(any(test, feature = "test-harness", target_os = "linux", windows))]
    pub(crate) fn send_new(
        &mut self,
        next: NodeId,
        recipient: NodeId,
        payload: &Payload,
        wall: u64,
        now: u64,
    ) -> Result<Datagram> {
        self.send_new_with(next, recipient, payload, wall, now, false)
    }
    /// 与 [`Self::send_new`] 同一组调用方，因此使用同一条平台门控。
    #[cfg(any(test, feature = "test-harness", target_os = "linux", windows))]
    fn send_new_with(
        &mut self,
        next: NodeId,
        recipient: NodeId,
        payload: &Payload,
        wall: u64,
        now: u64,
        announce_bench: bool,
    ) -> Result<Datagram> {
        let packet = self.sign_packet_with(
            next,
            recipient,
            payload,
            (wall, now),
            None,
            (announce_bench, false),
        )?;
        self.transmit(&packet, now)?;
        Ok(packet)
    }
    pub(crate) fn effects(
        &mut self,
        effects: Vec<Effect>,
        original: Option<&[u8]>,
        wall: u64,
        now: u64,
    ) -> Result<Vec<Datagram>> {
        let mut packets = Vec::new();
        for effect in effects {
            #[cfg(test)]
            let request_path = match &effect {
                Effect::New {
                    payload: Payload::Request(request),
                    ..
                } => Some(request.path),
                _ => None,
            };
            let packet = match effect {
                Effect::New {
                    next,
                    recipient,
                    payload,
                } => {
                    if let Payload::Offer {
                        label,
                        ingress: IngressMode::HopAuth { epoch },
                        ..
                    } = &payload
                    {
                        let peer = self.path_runtime.paths.labels.get(*label)?.ingress;
                        let key = self
                            .session_engine
                            .hop_keys
                            .get(&(peer, *epoch))
                            .ok_or(Error::Label(bee_core::LabelError::HopAuthNotInstalled))?;
                        self.path_runtime
                            .paths
                            .labels
                            .authenticate(*label, std::sync::Arc::clone(&key.receive))?;
                    }
                    self.sign_packet(next, recipient, &payload, wall, now, None)?
                }
                Effect::Forward { next } => {
                    let bytes = Envelope::forward(
                        original.ok_or(Error::Invalid("MISSING_FORWARD_FRAME"))?,
                    )?;
                    let id = bytes[9..25].try_into().expect("validated header");
                    if self.pending.len() >= self.limits.pending && !self.pending.contains_key(&id)
                    {
                        return Err(Error::Transport(bee_core::TransportError::PendingLimited));
                    }
                    let family = self
                        .path_runtime
                        .forward_control_family(&bytes, self.id())?;
                    let target = match family {
                        Some(ipv6) => self.ready_data_endpoint(next, now, Some(ipv6))?,
                        None => self.ready_control_endpoint(next, now)?,
                    };
                    let packet = Datagram {
                        next,
                        address: target.address,
                        socket: target.socket,
                        tcp: target.tcp,
                        bytes,
                    };
                    self.pending.insert(
                        id,
                        Pending {
                            packet: packet.clone(),
                            next_at: now + 200,
                            attempt: 0,
                            probe: false,
                            udp_generation: None,
                        },
                    );
                    packet
                }
            };
            #[cfg(test)]
            if let Some(path) = request_path {
                install_fault::run(install_fault::Stage::RequestSigned, self, Some(path))?;
            }
            self.transmit(&packet, now)?;
            packets.push(packet);
        }
        Ok(packets)
    }
}
