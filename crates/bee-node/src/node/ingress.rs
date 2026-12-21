use super::{Cached, Datagram, Endpoint, Node, Pending};
#[cfg(target_os = "linux")]
use crate::validated_native_direct;
use crate::{MAX_OUTPUTS, RETRIES, SessionEngine, session_engine, tcp};
use bee_core::RpcFailure;
use bee_core::{
    Error, NodeId, Result,
    control::{Envelope, Payload, UDP_MAX},
    session::Mode,
    transport::TransportKind,
};
use bee_wire::{FrameKind, classify};
use std::{collections::BTreeSet, net::SocketAddr};

struct DatagramContext {
    require_hop_auth: bool,
    transport: Option<TransportKind>,
    checked: Option<bee_core::session::CheckedFrame>,
    forced: Option<(NodeId, Endpoint)>,
}

pub(super) struct AdmittedControl<'a> {
    envelope: &'a Envelope,
    raw: &'a [u8],
    ingress: NodeId,
    endpoint: Endpoint,
    // 只有显式的 UDP 承载才提供真实的 UDP 入向证据。
    udp_arrival: bool,
    noise_precharged: bool,
    peer_pmtu: Option<u16>,
}

impl<'a> AdmittedControl<'a> {
    pub(super) fn envelope(&self) -> &'a Envelope {
        self.envelope
    }

    pub(super) fn raw(&self) -> &'a [u8] {
        self.raw
    }

    pub(super) fn ingress(&self) -> NodeId {
        self.ingress
    }

    pub(super) fn endpoint(&self) -> Endpoint {
        self.endpoint
    }

    pub(super) fn udp_arrival(&self) -> bool {
        self.udp_arrival
    }

    pub(super) fn peer_pmtu(&self) -> Option<u16> {
        self.peer_pmtu
    }

    pub(super) fn noise_precharged(&self) -> bool {
        self.noise_precharged
    }
}

impl Node {
    pub(crate) fn datagram_at_from(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &mut [u8],
        wall: u64,
        now: u64,
        context: (bool, Option<TransportKind>),
    ) -> Result<()> {
        self.clock_wall = wall;
        // 非批量入口也必须在 DATA 分流前回收已退役的标签和分片。
        if !self.peering.dynamic_links.is_empty() && classify(bytes) == FrameKind::Data {
            self.reap_dynamic_peering_sessions(wall, now);
        }
        self.datagram_checked(
            socket_index,
            address,
            bytes,
            wall,
            now,
            (context.0, context.1, None),
        )
    }

    pub(super) fn datagram_checked(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &mut [u8],
        wall: u64,
        now: u64,
        context: (
            bool,
            Option<TransportKind>,
            Option<bee_core::session::CheckedFrame>,
        ),
    ) -> Result<()> {
        #[cfg(all(test, target_os = "windows"))]
        crate::native_io::windows_tests::fail_once(
            self.id(),
            crate::native_io::windows_tests::Fault::Dispatch,
        )?;
        #[cfg(target_os = "windows")]
        self.check_native_sockets()?;
        let result = self.datagram_checked_active(
            socket_index,
            address,
            bytes,
            wall,
            now,
            DatagramContext {
                require_hop_auth: context.0,
                transport: context.1,
                checked: context.2,
                forced: None,
            },
        );
        #[cfg(target_os = "windows")]
        let result = result.map_err(|error| {
            if crate::permit::interface::is_snapshot_unavailable(&error) {
                Error::Invalid("NATIVE_RESULT_UNCERTAIN")
            } else {
                error
            }
        });
        result
    }

    /// 从已认证的跨网 peering 中继会话送入一个成员帧；伪端点必须仍处于中继授权验证期内。
    pub(crate) fn datagram_relay_at(
        &mut self,
        peer: NodeId,
        bytes: &mut [u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let binding = self
            .peering
            .relay
            .peers
            .get(&peer)
            .cloned()
            .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
        let arrival = Endpoint {
            address: binding.synthetic,
            socket: binding.socket,
            tcp: false,
        };
        if self
            .validated_until(peer, arrival)
            .is_none_or(|until| until <= now)
        {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let require_hop_auth = self.transports.require_hop_auth;
        self.datagram_checked_active(
            binding.socket,
            binding.synthetic,
            bytes,
            wall,
            now,
            DatagramContext {
                require_hop_auth,
                transport: None,
                checked: None,
                forced: Some((peer, arrival)),
            },
        )
    }

    fn datagram_checked_active(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &mut [u8],
        wall: u64,
        now: u64,
        context: DatagramContext,
    ) -> Result<()> {
        let DatagramContext {
            require_hop_auth,
            transport,
            checked,
            forced,
        } = context;
        let forced_peer = forced.map(|(peer, _)| peer);
        let forced_arrival = forced.map(|(_, endpoint)| endpoint);
        let socket_index = forced_arrival.map_or(socket_index, |endpoint| endpoint.socket);
        let address = forced_arrival.map_or(address, |endpoint| endpoint.address);
        let udp_arrival = forced_arrival.is_none()
            && matches!(transport, Some(TransportKind::Udp4 | TransportKind::Udp6));
        self.check_native()?;
        let kind = classify(bytes);
        // DATA 前缀只决定是否推迟扣费。控制、探测和无 HopAuth 的实验端口先扣再处理。
        let defer_charge = udp_arrival && require_hop_auth && kind == FrameKind::Data;
        if udp_arrival && !defer_charge {
            self.transport_policy().charge_bytes(bytes.len())?;
        }
        let control_limit = if matches!(transport, Some(TransportKind::Tcp4 | TransportKind::Tcp6))
        {
            bee_wire::envelope::STREAM_MAX
        } else {
            UDP_MAX
        };
        let arrival = forced_arrival.unwrap_or(Endpoint {
            address,
            socket: socket_index,
            tcp: control_limit == bee_wire::envelope::STREAM_MAX,
        });
        let local = self.transports.udp_local(socket_index)?;
        if local.is_ipv6() != address.is_ipv6() {
            return Err(Error::Path(bee_core::PathError::SocketFamilyMismatch));
        }
        if forced_arrival.is_none()
            && let Some(result) = self.peering_datagram(arrival, local, &kind, bytes, (wall, now))
        {
            if defer_charge && result.is_err() {
                self.transport_policy().charge_bytes(bytes.len())?;
            }
            return result;
        }
        let known = forced_peer.or_else(|| {
            if arrival.tcp {
                self.transports
                    .tcp
                    .get(&(socket_index, address))
                    .map(|edge| edge.peer)
            } else {
                self.tuple_owner(address)
            }
        });
        let validated = known.is_some_and(|peer| {
            self.validated_until(peer, arrival)
                .is_some_and(|until| until > now)
        });
        #[cfg(any(target_os = "linux", windows))]
        let member_introduction = forced_arrival.is_none()
            && kind == FrameKind::Control
            && self.enrollment.is_some()
            && validated
            && bee_wire::envelope::SignedFrame::decode(bytes, control_limit).is_ok_and(|frame| {
                frame.network == &bee_core::SessionScope::Member(self.trust.network).bytes()
                    && frame.recipient == &self.id()
                    && frame.header.message_type == 1
                    && matches!(
                        Payload::decode(frame.header.message_type, frame.payload),
                        Ok(Payload::Signal {
                            mode: Mode::NeighborAuth,
                            step: 1,
                            ticket: Some(_),
                            ..
                        })
                    )
            });
        #[cfg(not(any(target_os = "linux", windows)))]
        let member_introduction = false;
        let cookie_admission =
            forced_arrival.is_none() && require_hop_auth && (!validated || member_introduction);
        if cookie_admission {
            self.stats.unverified_input_bytes = self
                .stats
                .unverified_input_bytes
                .saturating_add(bytes.len() as u64);
        }
        if kind == FrameKind::Data {
            // 未验证地址最多触发一次受限的重绑定观察，必须先扣费再允许创建候选或发送挑战。
            if defer_charge && !validated {
                self.transport_policy().charge_bytes(bytes.len())?;
            }
            let result = (|| {
                let limit = if validated {
                    bee_wire::DATA_FRAME_MAX
                } else {
                    bee_wire::DATA_FRAME_MIN
                };
                if bytes.len() > limit {
                    return Err(Error::Decode(bee_core::DecodeError::OutOfRange {
                        field: "datagram length",
                        actual: bytes.len() as u64,
                    }));
                }
                #[cfg(target_os = "linux")]
                if forced_arrival.is_none() {
                    self.native_io
                        .check_ingress(local, address, known, transport)?;
                }
                if forced_arrival.is_none()
                    && !arrival.tcp
                    && let Some(result) = self.stun_at(socket_index, address, bytes, now)
                {
                    return result;
                }
                bee_wire::hop_fields(bytes)?;
                if cookie_admission {
                    if arrival.tcp {
                        return Err(Error::Rpc(bee_core::RpcFailure::NotAuthorized));
                    }
                    return self.rebind_observe(socket_index, address, bytes, wall, now);
                }
                let peer = known.ok_or(Error::Path(bee_core::PathError::UnknownEndpoint))?;
                self.trust.member(&peer)?;
                if !validated
                    || (arrival.tcp && !self.transports.tcp[&(socket_index, address)].ready)
                {
                    return Err(Error::Rpc(bee_core::RpcFailure::NotAuthorized));
                }
                let admitted = self.admit_data(
                    bytes,
                    peer,
                    arrival,
                    (require_hop_auth, transport),
                    now,
                    checked,
                )?;
                self.dispatch_data(admitted, now)
            })();
            // 地址只能定位会话。中继须通过 HopAuth 和重放检查，本地交付还须通过 E2E 验证。
            if defer_charge && validated && result.is_err() {
                self.transport_policy().charge_bytes(bytes.len())?;
            }
            return result;
        }
        let limit = if kind == FrameKind::Pmtu && validated && udp_arrival {
            bee_wire::DATA_FRAME_MAX
        } else {
            control_limit
        };
        if bytes.len() > limit {
            return Err(Error::Decode(bee_core::DecodeError::OutOfRange {
                field: "datagram length",
                actual: bytes.len() as u64,
            }));
        }
        #[cfg(target_os = "linux")]
        let dynamic_udp4 = if forced_arrival.is_none() {
            self.native_io
                .check_ingress(local, address, known, transport)?
        } else {
            false
        };
        if kind == FrameKind::Pmtu {
            if !udp_arrival || !validated || !self.transports.pmtu_platform_ready(socket_index) {
                return Err(Error::Rpc(bee_core::RpcFailure::NotAuthorized));
            }
            let peer = known.ok_or(Error::Path(bee_core::PathError::UnknownEndpoint))?;
            self.trust.member(&self.id())?;
            self.trust.member(&peer)?;
            self.path_runtime.check_neighbor_policy(peer)?;
            self.path_runtime
                .check_policy_family(peer, address.is_ipv6())?;
            #[cfg(any(target_os = "linux", windows))]
            self.check_member_lease(peer, now, false)?;
            let key = self
                .udp_pmtu_key(peer, arrival, now)
                .ok_or(Error::Rpc(bee_core::RpcFailure::NotAuthorized))?;
            let packet = bee_wire::pmtu::Packet::decode(bytes)?;
            match packet.kind() {
                bee_wire::pmtu::Kind::Request => {
                    let maximum = self.local_pmtu_capability(key).ok_or(Error::Transport(
                        bee_core::TransportError::PmtuNotNegotiated,
                    ))?;
                    if packet.measured_len() > maximum {
                        return Err(Error::Transport(bee_core::TransportError::PmtuContext));
                    }
                }
                bee_wire::pmtu::Kind::Ack => {
                    self.pmtu_capability(key).ok_or(Error::Transport(
                        bee_core::TransportError::PmtuNotNegotiated,
                    ))?;
                }
            }
            let session = self
                .session_engine
                .hop_keys
                .get(&(peer, key.hop_epoch))
                .ok_or(Error::Transport(
                    bee_core::TransportError::PmtuNotNegotiated,
                ))?;
            if packet.epoch() != &key.hop_epoch {
                return Err(Error::Transport(bee_core::TransportError::PmtuContext));
            }
            session
                .receive
                .verify_pmtu(packet.authenticated_bytes(), packet.mac())?;
            let nonce = *packet.nonce();
            let size = packet.measured_len();
            match packet.kind() {
                bee_wire::pmtu::Kind::Request => {
                    let mut reply =
                        bee_wire::pmtu::Packet::ack(nonce, size, key.hop_epoch, [0; 16])?;
                    let tag = session.send.pmtu_tag(&reply[..reply.len() - 16]);
                    let offset = reply.len() - 16;
                    reply[offset..].copy_from_slice(&tag);
                    return self.transmit_on(peer, arrival, &reply, now, None);
                }
                bee_wire::pmtu::Kind::Ack => {
                    let (hard, cap) = self.pmtu_bounds(key, now)?;
                    let state = self
                        .transports
                        .pmtud
                        .get_mut(&(peer, arrival))
                        .filter(|state| state.key == key)
                        .ok_or(Error::Transport(
                            bee_core::TransportError::PmtuUnsolicitedAck,
                        ))?;
                    state.sync_bounds(hard, cap, now);
                    if !state.ack(nonce, size, now) {
                        return Err(Error::Transport(
                            bee_core::TransportError::PmtuUnsolicitedAck,
                        ));
                    }
                    return Ok(());
                }
            }
        }
        // A strict pending match is the only frame STUN may take. Everything else keeps its
        // existing Cookie, DATA and Control path, including unknown tuples.
        if forced_arrival.is_none()
            && !arrival.tcp
            && let Some(result) = self.stun_at(socket_index, address, bytes, now)
        {
            return result;
        }
        if kind == FrameKind::Multicast {
            #[cfg(target_os = "linux")]
            if udp_arrival
                && validated
                && require_hop_auth
                && let Some(peer) = known
            {
                self.native_io
                    .check_ingress(local, address, known, transport)?;
                return self.receive_multicast(peer, arrival, bytes, now);
            }
            return Err(Error::Multicast(bee_core::MulticastError::Decode(
                bee_core::DecodeError::InvalidValue {
                    field: "multicast ingress",
                    reason: "unsupported transport",
                },
            )));
        }
        if matches!(kind, FrameKind::Unknown | FrameKind::Stun) {
            return Err(if known.is_none() {
                Error::Path(bee_core::PathError::UnknownEndpoint)
            } else {
                Error::Decode(bee_core::DecodeError::InvalidValue {
                    field: "datagram type",
                    reason: "unsupported for member ingress",
                })
            });
        }
        #[cfg(any(target_os = "linux", windows))]
        if udp_arrival
            && kind == FrameKind::Control
            && let Some(result) = self.punch_datagram(arrival, bytes, wall, now)
        {
            return result;
        }
        if kind == FrameKind::Cookie {
            return self.cookie_retry(arrival, bytes, wall, now);
        }
        let mut initial = false;
        let mut solicited = false;
        let mut rebind = false;
        if cookie_admission {
            if kind != FrameKind::Control {
                return Err(Error::Path(bee_core::PathError::UnknownEndpoint));
            }
            let parsed = bee_wire::envelope::SignedFrame::decode(bytes, control_limit)?;
            if parsed.network != &bee_core::SessionScope::Member(self.trust.network).bytes()
                || parsed.recipient != &self.id()
            {
                return Err(Error::Invalid("UNVERIFIED_CONTROL_DENIED"));
            }
            if parsed.header.message_type != 1 {
                // An existing pending descriptor of this exact tuple is the only ticket into a
                // rate-limited signature check; nothing else skips Cookie admission.
                if arrival.tcp {
                    return Err(Error::Invalid("COOKIE_REQUIRED"));
                }
                self.rebind_pending_for(parsed.header.message_type, parsed.payload, arrival, now)?;
                rebind = true;
            } else {
                let payload = Payload::decode(1, parsed.payload)?;
                if matches!(
                    payload,
                    Payload::Signal {
                        mode: Mode::Peering,
                        ..
                    }
                ) {
                    return Err(Error::Invalid("PEERING_CONTROL_IN_MEMBER_SCOPE"));
                }
                let expected_response = match &payload {
                    Payload::Signal {
                        id, mode, step: 2, ..
                    } => {
                        match self.session_engine.solicited_signal(
                            (*id, *mode, parsed.header.message_id), (known, arrival, now),
                        ) {
                            session_engine::ResponseAdmission::Cached => true,
                            session_engine::ResponseAdmission::Reject => false,
                            session_engine::ResponseAdmission::InitialDelivery => self.pending.values().any(|p| {
                                if p.packet.address != address || p.packet.socket != socket_index || p.packet.tcp != arrival.tcp { return false; }
                                let Ok(raw) = bee_wire::envelope::SignedFrame::decode(&p.packet.bytes, bee_wire::envelope::STREAM_MAX) else { return false; };
                                matches!(Payload::decode(raw.header.message_type, raw.payload), Ok(Payload::Signal {id:pending_id,step:1,..}) if pending_id == *id)
                            }),
                        }
                    }
                    _ => false,
                };
                if expected_response {
                    solicited = true;
                } else {
                    let Payload::Signal {
                        id,
                        mode,
                        step: 1,
                        cookie,
                        ref noise,
                        ..
                    } = payload
                    else {
                        return Err(Error::Invalid("COOKIE_REQUIRED"));
                    };
                    if arrival.tcp
                        && mode == Mode::NeighborAuth
                        && self
                            .transports
                            .tcp
                            .get(&(socket_index, address))
                            .is_some_and(|edge| !edge.allows_signal1(tcp::SignalRole::Responder))
                    {
                        return Err(Error::Invalid("TCP_SIGNAL1_ROLE"));
                    }
                    if noise.len() != 32 {
                        return Err(Error::Decode(bee_core::DecodeError::length(
                            "initial Noise message",
                            32,
                            noise.len(),
                        )));
                    }
                    if noise.iter().all(|byte| *byte == 0) {
                        return Err(Error::Decode(bee_core::DecodeError::ZeroField {
                            field: "initial Noise message",
                        }));
                    }
                    self.rotate_cookies(now)?;
                    if cookie == [0; 16] {
                        self.admission.retry(address.ip(), now, &self.limits)?;
                        let retry = self
                            .session_engine
                            .cookies()
                            .retry(
                                bee_core::SessionScope::Member(self.trust.network).bytes(),
                                address,
                                id,
                                wall,
                            )?
                            .encode()?;
                        // One reply per received datagram, never queued/retransmitted. Summing this
                        // inequality preserves the per-source <=3x bound without spoofable credits.
                        if retry.len() > bytes.len().saturating_mul(3)
                            || !self.output.take(retry.len(), now)
                        {
                            return Err(Error::Transport(
                                bee_core::TransportError::AmplificationLimited,
                            ));
                        }
                        #[cfg(target_os = "linux")]
                        self.check_host_endpoint(address.ip())?;
                        if arrival.tcp {
                            let edge = self
                                .transports
                                .tcp
                                .get_mut(&(socket_index, address))
                                .ok_or(Error::Invalid("TCP_PEER_MISMATCH"))?;
                            edge.carrier.enqueue(&retry)?;
                            self.stats.tcp_sent_frames += 1;
                        } else {
                            if self.transports.tcp_only {
                                return Err(Error::Invalid("UDP_BLOCKED"));
                            }
                            if self.send_udp_checked(socket_index, None, address, &retry)?
                                != retry.len()
                            {
                                return Err(Error::Transport(
                                    bee_core::TransportError::PartialDatagram,
                                ));
                            }
                            self.stats.udp_sent_frames += 1;
                        }
                        self.stats.unverified_response_bytes = self
                            .stats
                            .unverified_response_bytes
                            .saturating_add(retry.len() as u64);
                        self.stats.cookie_retries_sent += 1;
                        return Ok(());
                    }
                    if !self.session_engine.cookies().verify(
                        bee_core::SessionScope::Member(self.trust.network).bytes(),
                        address,
                        id,
                        &cookie,
                        wall,
                    ) {
                        return Err(Error::Invalid("COOKIE_INVALID"));
                    }
                    self.stats.cookies_validated += 1;
                    initial = !validated;
                }
            }
        } else {
            // Rate buckets are bounded; unknown frames never allocate protocol state or elicit replies.
            if known.is_none() {
                return Err(Error::Path(bee_core::PathError::UnknownEndpoint));
            }
        }
        // Dynamic peers are committed only after signed membership/Noise processing below.
        let peer = known.unwrap_or_default();
        if !initial {
            self.trust.member(&peer)?;
        }
        match kind {
            FrameKind::Control => {
                let parsed = bee_wire::envelope::SignedFrame::decode(bytes, control_limit)?;
                if parsed.network != &bee_core::SessionScope::Member(self.trust.network).bytes() {
                    return Err(Error::Path(bee_core::PathError::NetworkDenied));
                }
                #[cfg(target_os = "linux")]
                let mut verified_native_direct = false;
                #[cfg(not(target_os = "linux"))]
                let verified_native_direct = false;
                #[cfg(target_os = "linux")]
                if dynamic_udp4 {
                    let direct = parsed.header.message_type == 1
                        && matches!(
                            Payload::decode(parsed.header.message_type, parsed.payload)?,
                            Payload::Signal {
                                mode: Mode::NeighborAuth,
                                step: 1,
                                ..
                            }
                        );
                    if initial || solicited || direct {
                        let claimed = bee_core::identity::node_id(parsed.origin_public);
                        if known.is_some_and(|known| known != claimed) {
                            return Err(Error::Invalid("WRONG_DIRECT_ORIGIN"));
                        }
                        let permit = self
                            .native_io
                            .native
                            .as_ref()
                            .expect("dynamic native permit");
                        permit.core().check_discovery_peer(
                            bee_core::native::Protocol::Udp,
                            claimed,
                            address,
                        )?;
                        let unconfigured = permit
                            .core()
                            .check_peer(bee_core::native::Protocol::Udp, claimed, address)
                            .is_err();
                        if initial && !direct && unconfigured {
                            return Err(Error::Invalid("NEIGHBOR_NOT_DIRECT"));
                        }
                        if unconfigured && (initial || direct || solicited) {
                            self.check_discovery_management(claimed, wall, now)?;
                        }
                        verified_native_direct = unconfigured
                            && validated_native_direct(
                                dynamic_udp4,
                                direct,
                                known,
                                claimed,
                                validated,
                            );
                        if unconfigured
                            && (initial || direct)
                            && !verified_native_direct
                            && self.transports.neighbors.contains_key(&claimed)
                            && !self.discovery_placeholder(claimed)
                        {
                            return Err(Error::Invalid("REBINDING_REQUIRES_CHALLENGE"));
                        }
                    }
                }
                self.admission.signature(now)?;
                self.stats.signature_checks += 1;
                #[cfg(any(target_os = "linux", windows))]
                let (envelope, member_ticket) =
                    self.decode_member_envelope(bytes, control_limit, wall)?;
                #[cfg(any(target_os = "linux", windows))]
                let introduces_member = member_ticket.is_some();
                #[cfg(not(any(target_os = "linux", windows)))]
                let (envelope, introduces_member) = (
                    Envelope::decode_with_limit(bytes, &self.trust, wall, control_limit)?,
                    false,
                );
                // 能力只从刚完成签名验证的同一份原始报文提取。
                let peer_pmtu = if matches!(envelope.payload, Payload::SessionReady { .. }) {
                    let signed = bee_wire::envelope::SignedFrame::decode(bytes, control_limit)?;
                    bee_wire::control::session_ready_pmtu(signed.payload)?
                } else {
                    None
                };
                // Registering the codec must not activate service handling or transit by itself.
                #[cfg(target_os = "linux")]
                let service_enabled = self.service_plane.is_some();
                #[cfg(not(target_os = "linux"))]
                let service_enabled = false;
                if matches!(envelope.payload, Payload::Management { .. })
                    && self.access_gate.management_view.is_none()
                {
                    return Err(Error::Governance(
                        bee_core::management::GovernanceError::NotEnabled,
                    ));
                }
                if matches!(envelope.payload, Payload::ServiceObject { .. }) && !service_enabled {
                    return Err(Error::Rpc(RpcFailure::ServiceNotEnabled));
                }
                let peer = if initial || introduces_member {
                    if known.is_some_and(|peer| peer != envelope.origin) {
                        return Err(Error::Invalid("WRONG_DIRECT_ORIGIN"));
                    }
                    if introduces_member && envelope.recipient != self.id() {
                        return Err(Error::Invalid("NEIGHBOR_NOT_DIRECT"));
                    }
                    envelope.origin
                } else {
                    peer
                };
                #[cfg(target_os = "linux")]
                let unconfigured_native = dynamic_udp4
                    && self.native_io.native.as_ref().is_some_and(|permit| {
                        permit
                            .core()
                            .check_peer(bee_core::native::Protocol::Udp, peer, address)
                            .is_err()
                    });
                #[cfg(not(target_os = "linux"))]
                let unconfigured_native = false;
                #[cfg(target_os = "linux")]
                if initial && unconfigured_native && !introduces_member {
                    self.check_member_lease(peer, now, false)?;
                    if let Some(enrollment) = &self.enrollment {
                        enrollment.members.get(&self.id(), wall, now)?;
                        enrollment.members.get(&peer, wall, now)?;
                    }
                }
                if arrival.tcp && !self.transports.tcp[&(socket_index, address)].ready {
                    let authenticating = match &envelope.payload {
                        Payload::Signal {
                            mode: Mode::NeighborAuth,
                            ..
                        }
                        | Payload::Ack { .. } => true,
                        Payload::SessionReady { id, .. } => self
                            .session_engine
                            .handshakes
                            .get(id)
                            .is_some_and(|h| h.mode == Mode::NeighborAuth && h.tcp),
                        _ => false,
                    };
                    if !authenticating {
                        return Err(Error::Rpc(bee_core::RpcFailure::NotAuthorized));
                    }
                }
                if require_hop_auth && !initial && !solicited && !rebind && !validated {
                    return Err(Error::Invalid("COOKIE_REQUIRED"));
                }
                let bootstrap = matches!(
                    envelope.payload,
                    Payload::Probe { .. } | Payload::ProbeAck { .. } | Payload::Ack { .. }
                );
                if !initial && !solicited && !bootstrap && !validated {
                    return Err(Error::Rpc(bee_core::RpcFailure::NotAuthorized));
                }
                let autonomy = matches!(
                    envelope.payload,
                    Payload::Autonomy { .. }
                        | Payload::Route { .. }
                        | Payload::ServiceObject { .. }
                        | Payload::Multicast(_)
                        | Payload::Management { .. }
                );
                if autonomy
                    && (envelope.origin != peer
                        || envelope.recipient != self.id()
                        || !validated
                        || !self.session_engine.hop_preferred.contains_key(&peer))
                {
                    return Err(Error::Rpc(bee_core::RpcFailure::NotAuthorized));
                }
                if let Payload::Request(request) = &envelope.payload {
                    self.check_management_hops(&request.hops, now)?;
                    if let Some(view) = &self.access_gate.management_view {
                        let source = request
                            .hops
                            .first()
                            .ok_or(Error::Path(bee_core::PathError::NoPath))?;
                        let target = request
                            .hops
                            .last()
                            .ok_or(Error::Path(bee_core::PathError::NoPath))?;
                        self.access_gate.check_node_acl(
                            view,
                            *source,
                            *target,
                            view.wall_at(Some(now)),
                        )?;
                        // 地址观察期内暂不确认终点请求，让发起方在同一握手中重传。
                        #[cfg(target_os = "linux")]
                        if self.native_io.host_guard.is_some()
                            && *target == self.id()
                            && self.business_ip(*target, false, wall).is_none()
                            && self.business_ip(*target, true, wall).is_none()
                            && view.addresses.entries().iter().any(|entry| {
                                entry.node == *target
                                    && entry.phase == bee_core::ipam::Phase::Tentative
                            })
                        {
                            return Err(Error::Rpc(RpcFailure::ManagementAddressDenied));
                        }
                    }
                }
                if matches!(
                    envelope.payload,
                    Payload::Signal {
                        mode: Mode::NeighborAuth,
                        ..
                    }
                ) {
                    self.path_runtime.check_neighbor_policy(envelope.origin)?;
                    self.path_runtime
                        .check_policy_family(envelope.origin, address.is_ipv6())?;
                }
                if self
                    .path_runtime
                    .policy_control_family(&envelope.payload, self.id())?
                    .is_some_and(|ipv6| ipv6 != address.is_ipv6())
                {
                    return Err(Error::Path(bee_core::PathError::PolicyFamilyDenied));
                }
                if !self.replay.check(&envelope, bytes, wall)? {
                    let cached = self.responses.get(&(envelope.origin, envelope.id));
                    if cached
                        .and_then(|c| c.ready_ingress)
                        .is_some_and(|(bound, generation)| {
                            bound != arrival
                                || generation.is_some_and(|generation| {
                                    self.transports
                                        .sockets
                                        .get(arrival.socket)
                                        .is_none_or(|socket| socket.generation() != generation)
                                })
                        })
                    {
                        return Err(Error::Invalid("READY_WRONG_TRANSPORT"));
                    }
                    let missing_ready_ack = cached.is_some_and(|c| {
                        matches!(envelope.payload, Payload::SessionReady { .. })
                            && c.ready_ingress.is_some()
                            && !c.output.iter().any(|packet| {
                                bee_wire::envelope::SignedFrame::decode(
                                    &packet.bytes,
                                    bee_wire::envelope::STREAM_MAX,
                                )
                                .ok()
                                .and_then(|frame| {
                                    Payload::decode(frame.header.message_type, frame.payload).ok()
                                })
                                .is_some_and(|payload| {
                                    matches!(
                                        payload,
                                        Payload::Ack { id, stage: 0 } if id == envelope.id
                                    )
                                })
                            })
                    });
                    if missing_ready_ack {
                        if cached.is_some_and(|c| c.output.len() >= MAX_OUTPUTS) {
                            return Err(Error::Transport(bee_core::TransportError::OutputLimited));
                        }
                        let ack = self.sign_packet(
                            peer,
                            peer,
                            &Payload::Ack {
                                id: envelope.id,
                                stage: 0,
                            },
                            wall,
                            now,
                            Some(arrival),
                        )?;
                        self.responses
                            .get_mut(&(envelope.origin, envelope.id))
                            .expect("READY 缓存仍存在")
                            .output
                            .push(ack);
                    }
                    let outputs = self
                        .responses
                        .get(&(envelope.origin, envelope.id))
                        .map(|c| c.output.clone())
                        .unwrap_or_default();
                    for mut packet in outputs {
                        // A retry may return through a loop with less budget: never restore cached TTL.
                        if packet.bytes[9..25] == envelope.id {
                            packet.bytes = Envelope::forward(bytes)?;
                        }
                        self.transmit(&packet, now)?;
                    }
                    return Ok(());
                }
                if let Err(error) = self.control_budget(&envelope) {
                    self.replay.forget(&envelope);
                    return Err(error);
                }
                if let Some(neighbor) = self.transports.neighbors.get_mut(&peer)
                    && !neighbor.signatures.take(1, now)
                {
                    self.replay.forget(&envelope);
                    return Err(Error::Invalid("SIGNATURE_RESOURCE_LIMITED"));
                }
                #[cfg(target_os = "linux")]
                if let Some(permit) = &self.native_io.native
                    && let Err(error) = permit.core().charge_control(1)
                {
                    self.replay.forget(&envelope);
                    return Err(error);
                }
                self.responses.retain(|_, c| c.expires > wall);
                if !autonomy && self.responses.len() >= self.limits.responses {
                    self.replay.forget(&envelope);
                    return Err(Error::Transport(bee_core::TransportError::OutputLimited));
                }
                #[cfg(any(target_os = "linux", windows))]
                let mut noise_precharged = false;
                #[cfg(not(any(target_os = "linux", windows)))]
                let noise_precharged = false;
                #[cfg(any(target_os = "linux", windows))]
                if let Some(ticket) = member_ticket {
                    let admit = (|| {
                        if unconfigured_native {
                            self.enrollment.as_ref().expect("enrolled").members.get(
                                &self.id(),
                                wall,
                                now,
                            )?;
                        }
                        self.admission.handshake(now)?;
                        let prior = self.trust.members.contains_key(&peer);
                        let changed = self.admit_member_ticket(ticket, wall, now)?;
                        self.enrollment
                            .as_ref()
                            .expect("enrolled")
                            .members
                            .get(&peer, wall, now)?;
                        Ok(changed && prior)
                    })();
                    match admit {
                        // The old tuple admitted this exact introduction. A new Authority
                        // revision retires that context, so rebuild rather than reusing it.
                        Ok(retired) => {
                            noise_precharged = true;
                            initial |= retired && validated;
                        }
                        Err(error) => {
                            self.replay.forget(&envelope);
                            return Err(error);
                        }
                    }
                }
                let dynamic = initial && !self.transports.neighbors.contains_key(&peer);
                let previous_route = self.path_runtime.routes.get(&peer).copied();
                let mut reserved_tuple = false;
                // Only a locally configured tuple may be validated by Cookie+Noise: a rebind
                // candidate lives in `endpoints` without validation, so reading that table here
                // would let it skip the PathChallenge and become a verified transport. A discovered
                // placeholder owns neither table, so this chain installs its first transport
                // instead of replacing one.
                // shortcut: a validation that expired makes the tuple a rebind candidate again, so
                // such a peer must return through the PathChallenge path.
                if initial
                    && !dynamic
                    && !verified_native_direct
                    && !self.discovery_placeholder(peer)
                    && !self.transports.neighbors[&peer]
                        .configured
                        .contains(&address)
                {
                    #[cfg(any(target_os = "linux", windows))]
                    let reintroduce = self.enrollment.is_some()
                        && matches!(
                            &envelope.payload,
                            Payload::Signal {
                                mode: Mode::NeighborAuth,
                                step: 1,
                                ticket: Some(_),
                                ..
                            }
                        );
                    #[cfg(not(any(target_os = "linux", windows)))]
                    let reintroduce = false;
                    if unconfigured_native {
                        self.replay.forget(&envelope);
                        return Err(Error::Invalid("REBINDING_REQUIRES_CHALLENGE"));
                    }
                    if !reintroduce {
                        self.replay.forget(&envelope);
                        return Err(Error::Invalid("REBINDING_REQUIRES_CHALLENGE"));
                    }
                    // Cookie, Subject signature, authority and replay passed; still no new live tuple/Hop.
                    let alternative = self.transports.neighbors[&peer]
                        .validated
                        .iter()
                        .any(|((_, a), until)| *until > now && a.is_ipv6() != address.is_ipv6())
                        && !self.transports.neighbors[&peer]
                            .configured
                            .iter()
                            .any(|a| a.is_ipv6() == address.is_ipv6())
                        && self.transports.neighbors[&peer].configured.len() < 2;
                    if alternative {
                        let n = self
                            .transports
                            .neighbors
                            .get_mut(&peer)
                            .expect("known peer");
                        n.configured.insert(address);
                        n.endpoints.insert(address);
                    } else {
                        self.mark_down(peer, wall, now);
                        let n = self
                            .transports
                            .neighbors
                            .get_mut(&peer)
                            .expect("known peer");
                        n.configured = BTreeSet::from([address]);
                        n.endpoints = BTreeSet::from([address]);
                    }
                }
                if dynamic {
                    if self.transports.neighbors.len() >= self.limits.neighbors
                        || self.path_runtime.routes.len() >= 4096
                    {
                        self.replay.forget(&envelope);
                        return Err(Error::Transport(bee_core::TransportError::NeighborLimited));
                    }
                    if !unconfigured_native && let Err(error) = self.add_peer(peer, vec![address]) {
                        self.replay.forget(&envelope);
                        return Err(error);
                    }
                    if let Some(next) = previous_route {
                        self.path_runtime.routes.insert(peer, next);
                    } else {
                        // A Cookie-authenticated transport reservation is not a ready Neighbor.
                        self.path_runtime.routes.remove(&peer);
                    }
                    if !unconfigured_native {
                        self.transports
                            .neighbors
                            .get_mut(&peer)
                            .expect("inserted")
                            .dynamic = true;
                    }
                }
                if initial && unconfigured_native {
                    if peer == self.id()
                        || self
                            .transports
                            .sockets
                            .iter()
                            .any(|socket| socket.local_addr().is_ok_and(|local| local == address))
                    {
                        self.replay.forget(&envelope);
                        return Err(Error::Invalid("DISCOVERED_NEIGHBOR_BAD_ADDRESS"));
                    }
                    match self.reserve_discovery_tuple(peer, address) {
                        Ok((_, known)) => reserved_tuple = !known,
                        Err(error) => {
                            self.replay.forget(&envelope);
                            return Err(error);
                        }
                    }
                }
                let mut outputs = Vec::new();
                // Other ACKs track transport receipt, not business success. For local Noise
                // completion a failed reply must leave the peer free to retry this message.
                let completion = envelope.recipient == self.id()
                    && matches!(
                        envelope.payload,
                        Payload::Signal { step: 2 | 3, .. } | Payload::SessionReady { .. }
                    );
                if !initial
                    && !completion
                    && envelope.payload.needs_ack()
                    && !matches!(envelope.payload, Payload::Probe { .. })
                {
                    let ack = self.sign_packet(
                        peer,
                        peer,
                        &Payload::Ack {
                            id: envelope.id,
                            stage: 0,
                        },
                        wall,
                        now,
                        Some(arrival),
                    );
                    let result = ack.and_then(|ack| {
                        self.transmit(&ack, now)?;
                        Ok(ack)
                    });
                    match result {
                        Ok(ack) => outputs.push(ack),
                        Err(error) => {
                            self.replay.forget(&envelope);
                            return Err(error);
                        }
                    }
                }
                let result = self.dispatch_control(
                    AdmittedControl {
                        envelope: &envelope,
                        raw: bytes,
                        ingress: peer,
                        endpoint: arrival,
                        udp_arrival,
                        noise_precharged,
                        peer_pmtu,
                    },
                    wall,
                    now,
                );
                match result {
                    Ok(packets) => outputs.extend(packets),
                    Err(error) => {
                        self.stats.control_errors += 1;
                        self.replay.forget(&envelope);
                        if initial && let Payload::Signal { id, .. } = envelope.payload {
                            self.session_engine.handshakes.remove(&id);
                            self.pending.retain(|_, p| {
                                let Ok(raw) = bee_wire::envelope::SignedFrame::decode(&p.packet.bytes, bee_wire::envelope::STREAM_MAX) else { return true; };
                                !matches!(Payload::decode(raw.header.message_type, raw.payload), Ok(Payload::Signal {id:pending_id,..}) if pending_id == id)
                            });
                        }
                        if reserved_tuple
                            && !dynamic
                            && let Some(neighbor) = self.transports.neighbors.get_mut(&peer)
                        {
                            neighbor.endpoints.remove(&address);
                        }
                        if dynamic {
                            self.transports.neighbors.remove(&peer);
                            if previous_route.is_none() {
                                self.path_runtime.routes.remove(&peer);
                            }
                        }
                        return Err(error);
                    }
                }
                let mut deferred_ack = None;
                let mut response_error = None;
                if initial || solicited {
                    self.refresh_validated_transport(peer, arrival, now)?;
                    self.path_runtime.policy.live_neighbors.insert(peer);
                }
                if initial || completion {
                    match self.sign_packet(
                        peer,
                        peer,
                        &Payload::Ack {
                            id: envelope.id,
                            stage: 0,
                        },
                        wall,
                        now,
                        Some(arrival),
                    ) {
                        Ok(ack) => {
                            outputs.push(ack.clone());
                            deferred_ack = Some(ack);
                        }
                        Err(error) => response_error = Some(error),
                    }
                }
                if outputs.len() > MAX_OUTPUTS {
                    self.replay.forget(&envelope);
                    return Err(Error::Transport(bee_core::TransportError::OutputLimited));
                }
                if !autonomy {
                    self.responses.insert(
                        (envelope.origin, envelope.id),
                        Cached {
                            expires: envelope.expires,
                            output: outputs,
                            ready_ingress: (envelope.recipient == self.id()
                                && (matches!(envelope.payload, Payload::SessionReady { .. })
                                    || (!arrival.tcp
                                        && matches!(
                                            envelope.payload,
                                            Payload::Signal {
                                                mode: Mode::NeighborAuth,
                                                ..
                                            }
                                        ))))
                            .then(|| {
                                (
                                    arrival,
                                    (!arrival.tcp).then(|| {
                                        self.transports.sockets[arrival.socket].generation()
                                    }),
                                )
                            }),
                        },
                    );
                }
                // The Noise reply succeeded: cache its exact bytes before a fallible ACK send.
                if let Some(error) = response_error {
                    return Err(error);
                }
                if let Some(ack) = deferred_ack {
                    self.transmit(&ack, now)?;
                }
                Ok(())
            }
            _ => Err(Error::Invalid("UNSUPPORTED_DATAGRAM")),
        }
    }

    fn cookie_retry(
        &mut self,
        endpoint: Endpoint,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let address = endpoint.address;
        let retry = bee_wire::cookie::Retry::decode(bytes)?;
        let peer = self
            .session_engine
            .check_cookie_retry(&retry, endpoint, wall, now)?;
        let (old_id, pending) = self.pending.iter().find(|(_, p)| {
            if p.packet.address != address || p.packet.socket != endpoint.socket || p.packet.tcp != endpoint.tcp { return false; }
            bee_wire::envelope::SignedFrame::decode(&p.packet.bytes, bee_wire::envelope::STREAM_MAX).is_ok_and(|e|
                matches!(Payload::decode(e.header.message_type, e.payload), Ok(Payload::Signal {id,step:1,..}) if id == retry.handshake))
        }).ok_or(Error::Invalid("COOKIE_RETRY_WRONG_SOURCE"))?;
        let old_id = *old_id;
        let udp_generation = pending.udp_generation;
        if udp_generation.is_some_and(|generation| {
            self.transports
                .sockets
                .get(endpoint.socket)
                .is_none_or(|socket| socket.generation() != generation)
        }) {
            return Err(Error::Invalid("HANDSHAKE_SOCKET_CHANGED"));
        }
        let next = pending.packet.next;
        let socket = pending.packet.socket;
        if next != peer {
            return Err(Error::Invalid("COOKIE_RETRY_NOT_DIRECT"));
        }
        let payload = SessionEngine::cookie_retry_payload(&pending.packet.bytes, retry.cookie)?;
        // Reserve before removing the old retransmission. It is replaced, never appended.
        let encoded =
            self.signer
                .encode(&self.identity, self.trust.network, next, &payload, wall)?;
        let id = encoded[9..25].try_into().expect("encoded header");
        let packet = Datagram {
            next,
            address,
            socket,
            tcp: endpoint.tcp,
            bytes: encoded,
        };
        self.transmit(&packet, now)?;
        self.pending.remove(&old_id);
        self.pending.insert(
            id,
            Pending {
                packet,
                next_at: now.saturating_add(RETRIES[0]),
                attempt: 0,
                probe: false,
                udp_generation,
            },
        );
        self.session_engine.cookie_retry_sent(retry.handshake);
        // Retry is not authentication: it only enables the expected signed Noise msg2.
        // Do not revive an old live link or Hop epoch on an unauthenticated COOK.
        Ok(())
    }

    fn control_budget(&self, envelope: &Envelope) -> Result<()> {
        let payload = &envelope.payload;
        if let Some((path, _)) = payload.path() {
            if !self.path_runtime.paths.contains_path(path)
                && self.path_runtime.paths.path_count() >= self.limits.paths
            {
                return Err(Error::Transport(bee_core::TransportError::PathLimited));
            }
            if matches!(payload, Payload::Request(_) | Payload::Offer { .. })
                && self.path_runtime.paths.labels.occupied() >= self.limits.labels
                && !self
                    .path_runtime
                    .paths
                    .labels
                    .bindings()
                    .any(|(_, binding)| binding.path == path)
            {
                return Err(Error::Invalid("LABEL_RESOURCE_LIMITED"));
            }
        }
        if let Payload::Signal { id, step: 1, .. } = payload {
            if envelope.recipient != self.id() {
                return Ok(());
            }
            self.session_engine
                .check_initial_capacity(*id, &self.peering.member_limits(&self.limits))?;
            if self.pending.len() >= self.limits.pending {
                return Err(Error::Transport(bee_core::TransportError::PendingLimited));
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn control(
        &mut self,
        e: &Envelope,
        ingress: NodeId,
        address: SocketAddr,
        raw: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<Vec<Datagram>> {
        let endpoint = self.udp_endpoint(ingress, address)?;
        self.control_at(e, ingress, (endpoint, false), raw, wall, now)
    }
    #[cfg(test)]
    pub(crate) fn control_at(
        &mut self,
        e: &Envelope,
        ingress: NodeId,
        (endpoint, udp_arrival): (Endpoint, bool),
        raw: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<Vec<Datagram>> {
        // 单元测试直接提供业务分派的输入，生产入口仍需通过收包校验。
        self.dispatch_control(
            AdmittedControl {
                envelope: e,
                raw,
                ingress,
                endpoint,
                udp_arrival,
                noise_precharged: false,
                peer_pmtu: None,
            },
            wall,
            now,
        )
    }
}
