use super::{Datagram, Node, address_fields, ingress::AdmittedControl, socket_address};
#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
use bee_core::control::IngressMode;
use bee_core::{Error, NodeId, PathId, Result, control::Payload, session::Mode};
use bee_path::{Access, Capacity, Effect, TerminalReport};

fn path_mtu_payload(report: TerminalReport) -> Payload {
    Payload::PathMtuReport {
        path: report.path,
        generation: report.generation,
        capacity: report.capacity,
        reference: report.reference,
    }
}

fn path_mtu_effect(upstream: NodeId, report: TerminalReport) -> Effect {
    Effect::New {
        next: upstream,
        recipient: upstream,
        payload: path_mtu_payload(report),
    }
}

impl Node {
    pub(super) fn dispatch_control(
        &mut self,
        admitted: AdmittedControl<'_>,
        wall: u64,
        now: u64,
    ) -> Result<Vec<Datagram>> {
        let e = admitted.envelope();
        let raw = admitted.raw();
        let ingress = admitted.ingress();
        let endpoint = admitted.endpoint();
        let udp_arrival = admitted.udp_arrival();
        let noise_precharged = admitted.noise_precharged();
        let address = endpoint.address;
        match &e.payload {
            #[cfg(target_os = "linux")]
            Payload::Multicast(control) => {
                if !udp_arrival || e.origin != ingress || e.recipient != self.id() || endpoint.tcp {
                    return Err(Error::Multicast(bee_core::MulticastError::Decode(
                        bee_core::DecodeError::InvalidValue {
                            field: "multicast control",
                            reason: "requires direct UDP ingress",
                        },
                    )));
                }
                self.receive_multicast_control(e, control, wall, now)?;
                Ok(Vec::new())
            }
            #[cfg(any(target_os = "linux", windows))]
            Payload::Punch { .. } => {
                if !self.live(now).contains(&ingress)
                    || !self.session_engine.hop_preferred.contains_key(&ingress)
                {
                    return Err(Error::Punch(
                        bee_core::PunchError::RequiresAuthenticatedIngress,
                    ));
                }
                let result = self.receive_punch(e, ingress, address, raw, wall, now);
                if e.recipient != self.id()
                    && let Err(error) = &result
                {
                    self.record_relay_punch_error(e.id, now, error);
                }
                result
            }
            #[cfg(any(target_os = "linux", windows))]
            Payload::Management { message } => {
                if e.origin != ingress
                    || e.recipient != self.id()
                    || !self
                        .validated_until(ingress, endpoint)
                        .is_some_and(|until| until > now)
                    || !self.session_engine.hop_preferred.contains_key(&ingress)
                {
                    return Err(Error::Rpc(bee_core::RpcFailure::NotAuthorized));
                }
                self.receive_management(ingress, message, wall, now)?;
                Ok(Vec::new())
            }
            #[cfg(any(target_os = "linux", windows))]
            Payload::Autonomy { record } => {
                if e.origin != ingress
                    || e.recipient != self.id()
                    || !self
                        .validated_until(ingress, endpoint)
                        .is_some_and(|until| until > now)
                    || !self.session_engine.hop_preferred.contains_key(&ingress)
                {
                    return Err(Error::Rpc(bee_core::RpcFailure::NotAuthorized));
                }
                self.receive_autonomy_message(ingress, record, wall, now, Some(e.id))?;
                Ok(Vec::new())
            }
            #[cfg(target_os = "linux")]
            Payload::Route { record } => {
                if e.origin != ingress
                    || e.recipient != self.id()
                    || !self
                        .validated_until(ingress, endpoint)
                        .is_some_and(|until| until > now)
                    || !self.session_engine.hop_preferred.contains_key(&ingress)
                {
                    return Err(Error::Rpc(bee_core::RpcFailure::NotAuthorized));
                }
                self.receive_route_record(ingress, record, wall, now)?;
                Ok(Vec::new())
            }
            #[cfg(target_os = "linux")]
            Payload::ServiceObject {
                record,
                historical_ticket,
            } => {
                if e.origin != ingress
                    || e.recipient != self.id()
                    || !self
                        .validated_until(ingress, endpoint)
                        .is_some_and(|until| until > now)
                    || !self.session_engine.hop_preferred.contains_key(&ingress)
                {
                    return Err(Error::Rpc(bee_core::RpcFailure::NotAuthorized));
                }
                self.receive_service_record(
                    ingress,
                    record,
                    historical_ticket.as_deref(),
                    wall,
                    now,
                )?;
                Ok(Vec::new())
            }
            Payload::Ack { id, .. } => {
                if e.recipient != self.id() || e.origin != ingress {
                    return Err(Error::Rpc(bee_core::RpcFailure::NotAuthorized));
                }
                if self.pending.get(id).is_some_and(|p| {
                    p.packet.next == ingress
                        && !p.probe
                        && p.packet.tcp == endpoint.tcp
                        && p.packet.socket == endpoint.socket
                        && p.packet.address == address
                }) {
                    self.pending.remove(id);
                }
                Ok(Vec::new())
            }
            Payload::Probe {
                id,
                path,
                challenge,
                candidate,
                ..
            } => {
                if e.recipient != self.id() || e.origin != ingress {
                    return Err(Error::Rpc(bee_core::RpcFailure::NotAuthorized));
                }
                // The nil-Path/zero-candidate PROBE keeps its original lab meaning. A rebinding
                // challenge must instead name an installed directed path this node sends on.
                if *path != [0; 16] || *candidate != 0 {
                    if *path == [0; 16] || *candidate == 0 {
                        return Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                            field: "probe path and candidate",
                            reason: "both must be zero or both must be nonzero",
                        }));
                    }
                    // Direct authenticated Neighbor that this node sends to on that directed path;
                    // the observed fields come from the real source, never from the payload.
                    if !self.transports.neighbors.contains_key(&ingress)
                        || !self.path_runtime.paths.sends_to(*path, ingress)
                    {
                        return Err(Error::Rpc(bee_core::RpcFailure::NotAuthorized));
                    }
                }
                let (family, port, ip) = address_fields(address);
                let ack = Payload::ProbeAck {
                    id: *id,
                    path: *path,
                    challenge: *challenge,
                    candidate: *candidate,
                    family,
                    port,
                    ip,
                };
                let packet = self.sign_packet(ingress, ingress, &ack, wall, now, Some(endpoint))?;
                self.transmit(&packet, now)?;
                Ok(vec![packet])
            }
            Payload::ProbeAck {
                id,
                path,
                challenge,
                candidate,
                family,
                port,
                ip,
            } => {
                if e.recipient != self.id() || e.origin != ingress {
                    return Err(Error::Rpc(bee_core::RpcFailure::NotAuthorized));
                }
                if *candidate != 0 || *path != [0; 16] {
                    if endpoint.tcp {
                        return Err(Error::Invalid("UNSOLICITED_PROBE_ACK"));
                    }
                    // Only the pending descriptor of this exact received tuple may authorize it.
                    let local = self
                        .transports
                        .sockets
                        .get(endpoint.socket)
                        .ok_or(Error::Invalid("NO_SOCKET"))?
                        .local_addr()?;
                    let pending = self.transports.rebindings.by_tuple_at(
                        self.trust.network,
                        ingress,
                        endpoint.socket as u32,
                        local,
                        address,
                        now,
                    );
                    let Some(pending) = pending else {
                        self.stats.rebind_rejected += 1;
                        return Err(Error::Invalid("UNSOLICITED_PROBE_ACK"));
                    };
                    let expected = pending.challenge;
                    if expected.id != *id
                        || expected.path != *path
                        || expected.candidate_id != *candidate
                        || expected.token != *challenge
                    {
                        self.stats.rebind_rejected += 1;
                        return Err(Error::Rebind(bee_core::RebindError::ContextMismatch));
                    }
                    self.rebind_confirm(pending, now)?;
                    return Ok(Vec::new());
                }
                // A nil-path/zero-candidate ACK on a tuple that also has a live challenge is a
                // mismatch, not the lab PROBE: count it and keep the descriptor untouched.
                if !endpoint.tcp {
                    self.rebind_ack_mismatch(ingress, endpoint, &e.payload, now);
                }
                let c = self
                    .challenges
                    .get(id)
                    .ok_or(Error::Invalid("UNSOLICITED_PROBE_ACK"))?;
                if e.recipient != self.id()
                    || e.origin != ingress
                    || c.peer != ingress
                    || c.address != address
                    || c.socket != endpoint.socket
                    || c.tcp != endpoint.tcp
                    || c.value != *challenge
                    || c.path != *path
                    || c.candidate != *candidate
                    || c.expires <= now
                {
                    return Err(Error::Invalid("BAD_PROBE_ACK"));
                }
                if !endpoint.tcp
                    && let Some(until) = self.validated_until(ingress, endpoint)
                    && until <= now
                    && c.sent_at.is_some_and(|sent| sent < until)
                {
                    self.clear_expired_neighbor_probe(ingress, endpoint, Some(until));
                    return Err(Error::Invalid("UNSOLICITED_PROBE_ACK"));
                }
                let message_id = c.message_id;
                let sent_at = c.sent_at;
                let retransmitted = c.retransmitted;
                self.pending.remove(&message_id);
                self.challenges.remove(id);
                self.refresh_validated_transport(ingress, endpoint, now)?;
                if let Some(sent_at) = sent_at {
                    #[cfg(any(target_os = "linux", windows))]
                    if let Some(enrollment) = &mut self.enrollment {
                        enrollment
                            .controller
                            .confirm_direct(ingress, endpoint, sent_at);
                    }
                    let rtt_us = (!retransmitted)
                        .then(|| now.checked_sub(sent_at))
                        .flatten()
                        .map(|elapsed| elapsed.saturating_mul(1000).min(u32::MAX as u64) as u32);
                    self.observe_neighbor_probe(ingress, endpoint, true, rtt_us);
                }
                // 反射观测定义在 `autonomy::reflection`，其前提是 Linux 的 permit 声明、
                // 成员租约与 DHT 种子集合。Android 不做反射观测：这里不记录任何外部地址，
                // 也就不会把未经声明的地址当作可发布的端点。
                #[cfg(target_os = "linux")]
                if udp_arrival && let Ok(external) = socket_address(*family, *port, *ip) {
                    self.observe_bootstrap_address(ingress, endpoint, external, now);
                }
                #[cfg(not(target_os = "linux"))]
                let _ = (family, port, ip);
                self.path_runtime.policy.live_neighbors.insert(ingress);
                Ok(Vec::new())
            }
            Payload::Candidate { entries, .. } => {
                if e.recipient != self.id() || e.origin != ingress {
                    return Err(Error::Rpc(bee_core::RpcFailure::NotAuthorized));
                }
                let mut staged = Vec::with_capacity(entries.len());
                for entry in entries {
                    let candidate = socket_address(entry.family, entry.port, entry.ip)?;
                    if entry.transport != 1 {
                        return Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                            field: "candidate transport",
                            reason: "only UDP candidates are supported",
                        }));
                    }
                    if !self.transports.neighbors[&ingress]
                        .endpoints
                        .contains(&candidate)
                    {
                        return Err(Error::Path(bee_core::PathError::UnknownEndpoint));
                    }
                    staged.push(((ingress, entry.id), (candidate, e.expires)));
                }
                let added = staged
                    .iter()
                    .filter(|(key, _)| !self.candidates.contains_key(key))
                    .count();
                if self.candidates.len() + added > 128 {
                    return Err(Error::Transport(bee_core::TransportError::EndpointLimited));
                }
                self.candidates.extend(staged);
                Ok(Vec::new())
            }
            Payload::Signal {
                mode: Mode::Peering,
                ..
            }
            | Payload::PeeringReady { .. } => {
                Err(Error::Invalid("PEERING_CONTROL_IN_MEMBER_SCOPE"))
            }
            Payload::Signal { .. } | Payload::SessionReady { .. } => {
                let neighbor_mode = matches!(
                    &e.payload,
                    Payload::Signal {
                        mode: Mode::NeighborAuth,
                        ..
                    }
                ) || matches!(&e.payload,Payload::SessionReady {id,..} if self.session_engine.handshakes.get(id).is_some_and(|h| h.mode == Mode::NeighborAuth));
                if neighbor_mode && (e.origin != ingress || e.recipient != self.id()) {
                    return Err(Error::Invalid("NEIGHBOR_NOT_DIRECT"));
                }
                if e.recipient != self.id() {
                    if !self.trust.member(&self.id())?.relay {
                        return Err(Error::Access(bee_core::AccessError::RelayDenied));
                    }
                    let next = self.route_next(e.recipient)?;
                    if next == ingress {
                        return Err(Error::Invalid("CONTROL_LOOP"));
                    }
                    return self.effects(vec![Effect::Forward { next }], Some(raw), wall, now);
                }
                // Read Bench support from the bytes that just verified this signature, before the
                // handler freezes it into the Session. A legacy sender reports false.
                let peer_bench = matches!(&e.payload, Payload::SessionReady { .. })
                    && e.bench_supported_with_limit(raw, self.control_carrier_limit(endpoint))?;
                let peer_pmtu = admitted.peer_pmtu();
                if !neighbor_mode && peer_pmtu.is_some() {
                    return Err(Error::Transport(
                        bee_core::TransportError::PmtuReadyRequiresNeighbor,
                    ));
                }
                #[cfg(target_os = "linux")]
                let capability = if self.multicast.is_some()
                    && neighbor_mode
                    && udp_arrival
                    && let Payload::SessionReady { epoch, .. } = &e.payload
                {
                    let signed =
                        bee_wire::envelope::SignedFrame::decode(raw, bee_wire::envelope::UDP_MAX)?;
                    Some((
                        *epoch,
                        bee_wire::control::session_ready_multicast(signed.payload)?,
                    ))
                } else {
                    None
                };
                let result = self.signal_at(
                    e,
                    wall,
                    now,
                    (Some(endpoint), udp_arrival),
                    (peer_bench, peer_pmtu),
                    noise_precharged,
                )?;
                #[cfg(target_os = "linux")]
                if let Some((epoch, boot)) = capability {
                    self.multicast_neighbor(e.origin, epoch, boot);
                }
                Ok(result)
            }
            Payload::PathMtuReport {
                path,
                generation,
                capacity,
                reference,
            } => {
                if *capacity != 0 && !(1200..=1472).contains(capacity) {
                    return Err(Error::Transport(bee_core::TransportError::PathMtuCapacity));
                }
                if e.recipient != self.id() || e.origin != ingress {
                    return Err(Error::Invalid("BAD_INGRESS"));
                }
                // Installer 还会按本机轮次起点收紧确认截止时间。
                if !self.path_runtime.paths.record_remote_capacity(
                    TerminalReport {
                        path: *path,
                        generation: *generation,
                        capacity: *capacity,
                        reference: *reference,
                    },
                    ingress,
                    now.saturating_add(40_000),
                    e.sequence,
                    now,
                )? {
                    return Ok(Vec::new());
                }
                let Some(hops) = self.path_runtime.paths.hops(*path) else {
                    return Ok(Vec::new());
                };
                let Some(index) = hops.iter().position(|hop| *hop == self.id()) else {
                    return Ok(Vec::new());
                };
                let Some(upstream) = index
                    .checked_sub(1)
                    .and_then(|index| hops.get(index))
                    .copied()
                else {
                    return Ok(Vec::new());
                };
                let local_egress = hops
                    .get(index + 1)
                    .and_then(|next| self.next_hop_budget(*next, now).ok())
                    .filter(|budget| *budget >= bee_wire::DATA_FRAME_MIN)
                    .map(|budget| Capacity::Bytes(budget.min(bee_wire::DATA_FRAME_MAX) as u16))
                    .unwrap_or(Capacity::Unusable);
                let Some(report) = self.path_runtime.paths.relay_report(
                    *path,
                    *generation,
                    local_egress,
                    *reference,
                    now,
                ) else {
                    return Ok(Vec::new());
                };
                let decreased = self.path_runtime.paths.needs_async_relay_report(report);
                let mut effects = Vec::new();
                if decreased {
                    effects.push(path_mtu_effect(
                        upstream,
                        TerminalReport {
                            reference: [0; 16],
                            ..report
                        },
                    ));
                }
                if *reference != [0; 16] {
                    effects.push(path_mtu_effect(upstream, report));
                }
                if effects.is_empty() {
                    return Ok(Vec::new());
                }
                let sent = self.effects(effects, None, wall, now)?;
                if !sent.is_empty() {
                    self.path_runtime.paths.note_relay_report(report);
                }
                Ok(sent)
            }
            p if p.path().is_some() => {
                if let Payload::Request(request) = p {
                    self.check_path_budget(request, now)?;
                    self.path_runtime.hops_policy_family(
                        &request.hops,
                        Some(address.is_ipv6()),
                        self.id(),
                    )?;
                }
                if !matches!(p, Payload::Release { .. } | Payload::Abort { .. })
                    && let Some(hops) = p
                        .path()
                        .and_then(|(path, _)| self.path_runtime.paths.hops(path))
                {
                    self.path_runtime.check_path_policy_hops(hops, self.id())?;
                    self.path_runtime.hops_policy_family(
                        hops,
                        Some(address.is_ipv6()),
                        self.id(),
                    )?;
                }
                // The source-side READY is the one transition that makes a path usable.
                let established = match p {
                    Payload::Ready { path, .. }
                        if self.path_runtime.paths.phase(*path)
                            == Some(bee_path::Phase::Pending) =>
                    {
                        Some(*path)
                    }
                    _ => None,
                };
                let activated = match p {
                    Payload::Commit { path, .. } => {
                        self.path_runtime.paths.phase(*path) == Some(bee_path::Phase::Pending)
                    }
                    _ => false,
                };
                if let Payload::Commit { path, generation } = p
                    && activated
                {
                    let budget = self
                        .path_runtime
                        .paths
                        .signed_frame_budget(*path, *generation)?;
                    if usize::from(budget) > bee_wire::DATA_FRAME_MIN
                        && let Some(next) = self.path_runtime.paths.hops(*path).and_then(|hops| {
                            hops.iter()
                                .position(|hop| *hop == self.id())
                                .and_then(|index| hops.get(index + 1))
                        })
                        && self.next_hop_budget(*next, now)? < usize::from(budget)
                    {
                        return Err(Error::Transport(bee_core::TransportError::PathMtuExceeded));
                    }
                }
                let neighbors = self.links(now);
                let epochs = self.epochs();
                let access = Access {
                    trust: &self.trust,
                    neighbors: &neighbors,
                    epochs: &epochs,
                };
                #[cfg(target_os = "linux")]
                let before = self.active_source_paths();
                let mut effects = self
                    .path_runtime
                    .paths
                    .handle_ms(e, ingress, now, &access)?;
                #[cfg(target_os = "linux")]
                self.log_lost_paths(before, "remote_control");
                let established = established.and_then(|path| {
                    self.path_runtime
                        .paths
                        .route(path, now / 1000)
                        .ok()
                        .map(|route| (path, route))
                });
                #[cfg(any(target_os = "linux", windows))]
                if let Some((path, route)) = established
                    && route.next != route.peer
                    && let Some(enrollment) = &mut self.enrollment
                {
                    enrollment.controller.relay_ready(route.peer, path);
                }
                #[cfg(target_os = "linux")]
                if let Some((path, route)) = established {
                    let transport = self
                        .path_transport_ready(path, endpoint.address.is_ipv6(), now)
                        .or_else(|_| {
                            self.path_transport_ready(path, !endpoint.address.is_ipv6(), now)
                        })
                        .ok();
                    crate::service::output::emit_level("info", || {
                        let kind = transport.as_ref().map(|transport| transport.kind.name());
                        serde_json::json!({"event":"path_established",
                            "peer":crate::management_rpc::hex(&route.peer),
                            "path_id":crate::management_rpc::hex(&path),
                            "kind":kind,
                            "local":transport.as_ref().map(|t| t.local_addr.to_string()),
                            "remote":transport.as_ref().map(|t| t.remote_addr.to_string())})
                    });
                }
                if established.is_some_and(|(_, route)| route.next == route.peer) {
                    self.telemetry
                        .add(crate::telemetry::Counter::DirectSuccess, 1);
                }
                #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
                if let Some((_, route)) = established
                    && route.next == ingress
                    && self
                        .trust
                        .member(&self.id())
                        .is_ok_and(|member| member.data)
                    && self
                        .trust
                        .member(&route.peer)
                        .is_ok_and(|member| member.data)
                    && self
                        .trust
                        .member(&route.next)
                        .is_ok_and(|member| route.next == route.peer || member.relay)
                    && self
                        .session_engine
                        .sessions
                        .contains_key(&(route.peer, route.epoch))
                    && let IngressMode::HopAuth { epoch } = route.mode
                    && self.discovery_path_proven(
                        ingress,
                        (endpoint.socket, endpoint.address),
                        epoch,
                        udp_arrival,
                        now,
                    )
                {
                    self.telemetry
                        .add(crate::telemetry::Counter::CandidateToPathSuccess, 1);
                }
                let report = match p {
                    Payload::Commit { path, generation } if activated => {
                        self.path_mtu_terminal_report(*path, *generation, e.id)
                    }
                    Payload::Refresh {
                        path, generation, ..
                    } => self.path_mtu_terminal_report(*path, *generation, e.id),
                    _ => None,
                };
                if let Some(effect) = report {
                    effects.push(effect);
                }
                self.effects(effects, Some(raw), wall, now)
            }
            Payload::Error { .. } => Ok(Vec::new()),
            _ => Err(Error::Invalid("UNSUPPORTED_CONTROL")),
        }
    }

    fn path_mtu_terminal_report(
        &self,
        path: PathId,
        generation: u32,
        reference: [u8; 16],
    ) -> Option<Effect> {
        let hops = self.path_runtime.paths.hops(path)?;
        let index = hops.iter().position(|hop| *hop == self.id())?;
        let upstream = *hops.get(index.checked_sub(1)?)?;
        let report = self.path_runtime.paths.terminal_report(
            path,
            generation,
            bee_wire::DATA_FRAME_MAX as u16,
            reference,
        )?;
        Some(path_mtu_effect(upstream, report))
    }
}
