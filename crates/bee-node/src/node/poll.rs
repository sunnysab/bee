use super::Node;
use crate::native_io::UdpMessage;
use crate::*;
#[cfg(any(target_os = "linux", windows))]
use bee_core::RpcFailure;

impl Node {
    pub(crate) const UDP_RECEIVE_BATCH: usize = 128;

    fn udp_receive_enabled(&self) -> bool {
        #[cfg(target_os = "linux")]
        if self
            .management_plane
            .as_ref()
            .is_some_and(|plane| plane.defer_udp_receive())
        {
            return false;
        }
        !self.transports.tcp_only
    }

    fn poll_pmtud(&mut self, now: u64) -> Result<()> {
        let mut paths = Vec::new();
        for &peer in self.transports.neighbors.keys() {
            for (endpoint, _) in self.transports.ready_transports(peer, now) {
                if endpoint.tcp || !self.transports.pmtu_platform_ready(endpoint.socket) {
                    continue;
                }
                let Some(key) = self.udp_pmtu_key(peer, endpoint, now) else {
                    continue;
                };
                if self.pmtu_capability(key).is_none() {
                    continue;
                }
                let allowed = self.path_runtime.check_neighbor_policy(peer).is_ok()
                    && self
                        .path_runtime
                        .check_policy_family(peer, endpoint.address.is_ipv6())
                        .is_ok();
                paths.push((key, allowed));
            }
        }
        if paths.is_empty() {
            return Ok(());
        }
        let start = self.transports.pmtu_cursor % paths.len();
        self.transports.pmtu_cursor = (start + 1) % paths.len();
        for index in 0..paths.len() {
            let (key, allowed) = paths[(start + index) % paths.len()];
            let endpoint = key.endpoint;
            if !allowed {
                if let Some(state) = self
                    .transports
                    .pmtud
                    .get_mut(&(key.peer, endpoint))
                    .filter(|state| state.key == key)
                {
                    state.defer(now);
                }
                continue;
            }
            let (hard_max, cap) = self.pmtu_bounds(key, now)?;
            let state = self
                .transports
                .pmtud
                .entry((key.peer, endpoint))
                .or_insert_with(|| crate::neighbor_transports::Dplpmtud::new(key, hard_max, now));
            if state.key != key {
                *state = crate::neighbor_transports::Dplpmtud::new(key, hard_max, now);
            }
            state.sync_bounds(hard_max, cap, now);
            let Some((size, purpose)) = state.intent(now, cap) else {
                continue;
            };
            if !self.transports.pmtu_requests.take(1, now) {
                continue;
            }
            let nonce = bee_core::random::<16>()?;
            let mut request = bee_wire::pmtu::Packet::request(nonce, size, key.hop_epoch, [0; 16])?;
            let session = &self.session_engine.hop_keys[&(key.peer, key.hop_epoch)];
            let offset = request.len() - 16;
            let tag = session.send.pmtu_tag(&request[..offset]);
            request[offset..].copy_from_slice(&tag);
            if self.transmit_on(key.peer, endpoint, &request, now, None).is_ok() {
                if let Some(state) = self
                    .transports
                    .pmtud
                    .get_mut(&(key.peer, endpoint))
                    .filter(|state| state.key == key)
                {
                    state.sent(nonce, size, purpose, now);
                }
            } else if let Some(state) = self.transports.pmtud.get_mut(&(key.peer, endpoint)) {
                state.last_event = "deferred";
            }
        }
        Ok(())
    }

    /// Waits for transport I/O without processing packets. The caller also schedules
    /// protocol maintenance deadlines and samples both clocks after this wait.
    pub async fn ready(&mut self) -> Result<()> {
        std::future::poll_fn(|cx| self.poll_ready(cx)).await
    }

    pub(crate) fn poll_ready(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<Result<()>> {
        if let Err(error) = self.check_native().and_then(|()| self.check_management_available()) {
            return std::task::Poll::Ready(Err(error));
        }
        #[cfg(target_os = "windows")]
        match self.native_io.poll_interface_ready(cx) {
            std::task::Poll::Pending => return std::task::Poll::Pending,
            std::task::Poll::Ready(Err(error)) => return std::task::Poll::Ready(Err(error.into())),
            std::task::Poll::Ready(Ok(())) => {}
        }
        #[cfg(target_os = "windows")]
        if let Err(error) = self.native_io.upgrade_direct_interfaces(&mut self.transports) {
            if crate::permit::interface::is_snapshot_unavailable(&error) {
                return crate::permit::interface::wait_snapshot_update(cx).map(|result| result.map_err(Into::into));
            }
            return std::task::Poll::Ready(Err(error));
        }
        let mut readiness = runtime::Readiness::default();
        #[cfg(any(target_os = "linux", windows))]
        if let Some(plane) = &mut self.management_plane {
            readiness.add(plane.poll_ready(cx));
        }
        #[cfg(any(target_os = "linux", windows))]
        if let Some(plane) = &mut self.service_plane {
            readiness.add(plane.poll_ready(cx));
        }
        if self.udp_receive_enabled() {
            for socket in &mut self.transports.sockets {
                #[cfg(target_os = "linux")]
                if self.native_io.gro_pending(socket.generation()) {
                    readiness.add(std::task::Poll::Ready(Ok(())));
                    continue;
                }
                readiness.add(socket.poll_read_ready(cx));
            }
        }
        for edge in self.transports.tcp.values_mut() {
            let carrier = &mut edge.carrier;
            readiness.add(carrier.poll_ready(cx));
        }
        readiness.finish().map(|result| result.map_err(Into::into))
    }

    // 只预计算已验证成员的直连帧。控制、重绑定、中继和跨网仍经原有串行入口处理。
    fn prepare_member_frame(
        &self,
        socket: usize,
        address: SocketAddr,
        wire: &[u8],
        now: u64,
    ) -> Option<bee_core::session::OpenFrame> {
        if wire.len() > bee_wire::DATA_FRAME_MAX {
            return None;
        }
        let (_, label) = bee_wire::hop_fields(wire).ok()?;
        let binding = self.path_runtime.paths.labels.get(label).ok()?;
        let Action::Deliver { peer, epoch } = binding.action else {
            return None;
        };
        let IngressMode::HopAuth { epoch: hop_epoch } = binding.mode else {
            return None;
        };
        let endpoint = Endpoint {
            socket,
            address,
            tcp: false,
        };
        if binding.scope != SessionScope::Member(self.trust.network)
            || peer != binding.ingress
            || self.tuple_owner(address) != Some(peer)
            || self.validated_until(peer, endpoint)? <= now
            || binding.lease_until_ms() <= now
        {
            return None;
        }
        let key = self.session_engine.hop_keys.get(&(peer, hop_epoch))?;
        self.session_engine.sessions.get(&(peer, epoch))?.prepare_open(
            wire,
            binding.path,
            binding.generation,
            &key.receive,
        )
    }

    /// Process a bounded batch, then timers. Callers own the monotonic/wall clock sources.
    pub fn poll(&mut self, wall: u64, now: u64) -> Result<()> {
        self.poll_with_buffer(wall, now, &mut [[0; 65536]])?;
        let result = self.poll_publications(wall, now);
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

    pub(crate) fn poll_with_buffer(&mut self, wall: u64, now: u64, buffers: &mut [[u8; 65536]]) -> Result<()> {
        let result = self.native_operation(|node| node.poll_active(wall, now, buffers));
        #[cfg(target_os = "linux")]
        if !self.kernel_endpoints.is_empty() {
            let result = result.and_then(|()| self.poll_kernel_endpoint(wall, now));
            if result.is_err() {
                self.stop_kernel_endpoint(wall, now)?;
            }
            return result;
        }
        #[cfg(target_os = "linux")]
        if self.kernel_relay_selected() {
            let result = result.and_then(|()| self.sync_kernel_relay(wall, now, None));
            if result.is_err() {
                self.stop_kernel_relay(wall, now)?;
            }
            return result;
        }
        result
    }

    fn poll_active(&mut self, wall: u64, now: u64, buffers: &mut [[u8; 65536]]) -> Result<()> {
        self.clock_ms = now;
        self.clock_wall = wall;
        self.check_native()?;
        #[cfg(target_os = "linux")]
        self.check_native_sockets()?;
        self.path_runtime.paths.observe_time(wall, now / 1000);
        #[cfg(any(target_os = "linux", windows))]
        // shortcut: 授权下限同步落盘；若持久化耗时影响收发，再移出收发线程。
        let enrollment = self.enrollment_tick(wall, now);
        #[cfg(any(
            all(any(target_os = "linux", windows), feature = "connectivity-dht"),
            all(any(target_os = "linux", windows), feature = "connectivity-mapping")
        ))]
        if enrollment.is_err() {
            #[cfg(feature = "connectivity-dht")]
            self.withdraw_native_discovery();
            #[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
            self.port_mapping_stop_native();
        }
        #[cfg(any(target_os = "linux", windows))]
        enrollment?;
        #[cfg(any(target_os = "linux", windows))]
        if let Err(error) = self.service_advance(wall, now)
            && !matches!(error, Error::Rpc(RpcFailure::ServiceCommitBusy))
        {
            self.stats.control_errors += 1;
            self.record_drop(error);
        }
        #[cfg(any(target_os = "linux", windows))]
        if let Err(error) = self.management_tick(wall, now) {
            self.stats.control_errors += 1;
            self.record_drop(error);
        }
        #[cfg(any(target_os = "linux", windows))]
        if let Err(error) = self.peering_material_tick(wall, now) {
            self.stats.control_errors += 1;
            self.record_drop(error);
        }
        #[cfg(any(
            all(any(target_os = "linux", windows), feature = "connectivity-dht"),
            all(any(target_os = "linux", windows), feature = "connectivity-mapping")
        ))]
        if self.native_io.native.is_some() {
            // Preserve the owner's deadline ceiling even without an active consumer.
            let _ = self.native_member_fence(now, wall);
        }
        // Re-reads local mapping authority only; the backend owns all mapping IO and renewal.
        #[cfg(all(any(target_os = "linux", windows), feature = "connectivity-mapping"))]
        self.port_mapping_tick(now);
        if let Some(view) = &mut self.access_gate.management_view {
            let version = view.version.load(std::sync::atomic::Ordering::Acquire);
            if !view.active() || version != view.transport_version {
                let stale: Vec<_> = self
                    .transports
                    .tcp
                    .iter()
                    .filter(|(_, edge)| edge.carrier.has_queued_data())
                    .map(|(key, edge)| (*key, edge.peer))
                    .collect();
                if view.active() {
                    view.transport_version = version;
                }
                // A partially emitted TCP frame cannot be removed without corrupting the stream.
                for ((socket, address), peer) in stale {
                    self.withdraw_endpoint(
                        peer,
                        Endpoint {
                            socket,
                            address,
                            tcp: true,
                        },
                    );
                }
            }
        }
        self.rotate_cookies(now)?;
        self.admission.prune(now);
        self.path_runtime.policy.live_neighbors = self.live(now);
        self.path_runtime.policy.allow_relay =
            self.trust.member(&self.id()).is_ok_and(|m| m.relay) && self.management_relay_allowed(now);
        let connections: Vec<_> = self.transports.tcp.keys().copied().collect();
        for key in connections {
            // Node mutation is exclusive during this bounded poll; refresh the fence for each carrier.
            #[cfg(any(target_os = "linux", windows))]
            self.sync_mapping_publication(now);
            #[cfg(any(target_os = "linux", windows))]
            let publication = self.current_local_publication(now);
            #[cfg(not(any(target_os = "linux", windows)))]
            let publication = None;
            let Some(mut edge) = self.transports.tcp.remove(&key) else {
                continue;
            };
            let owner = edge.peer;
            let transport = &mut edge.carrier;
            let kind = if transport.local_addr().is_ok_and(|addr| addr.is_ipv6()) {
                TransportKind::Tcp6
            } else {
                TransportKind::Tcp4
            };
            // 载体不在 map 内时独占其队列；写入回调使用当前治理视图复核原始端点。
            let mut writes = Vec::new();
            let result = transport.poll_member_frames(
                now,
                publication,
                |path, bytes, complete| writes.push((path, bytes, complete)),
                |queued, complete| {
                    self.queued_member_write(queued, complete, now).map_err(|error| {
                        self.record_drop(error);
                        std::io::ErrorKind::PermissionDenied.into()
                    })
                },
            );
            self.transports.tcp.insert(key, edge);
            for (path, bytes, complete) in writes {
                self.telemetry.tx(kind, bytes, complete);
                if let Some(metrics) = self.path_runtime.path_metrics.get_mut(&path) {
                    metrics.record_tcp_write(kind, bytes, complete);
                    metrics.first_tx_ms.get_or_insert(now);
                    metrics.last_tx_ms = Some(now);
                }
            }
            match result {
                Ok(frames) => {
                    for mut frame in frames {
                        self.stats.tcp_received_frames += 1;
                        if let Err(error) =
                            self.datagram_at_from(key.0, key.1, &mut frame, wall, now, (true, Some(kind)))
                        {
                            self.record_drop(error);
                        }
                    }
                }
                #[cfg(target_os = "windows")]
                Err(error) if crate::stream::is_interface_unavailable(&error) => {}
                Err(_) => {
                    self.withdraw_endpoint(
                        owner,
                        Endpoint {
                            socket: key.0,
                            address: key.1,
                            tcp: true,
                        },
                    );
                    if !self.live(now).contains(&owner) {
                        self.mark_down(owner, wall, now);
                    }
                }
            }
        }
        self.expire_udp_pmtu(now);
        let mut jobs = Vec::new();
        let socket_indices: Vec<usize> = if self.udp_receive_enabled() {
            self.transports.sockets.slots().map(|(index, _)| index).collect()
        } else {
            Vec::new()
        };
        for socket_index in socket_indices {
            self.drain_udp_errors(socket_index, now, None);
            #[cfg(target_os = "linux")]
            if self.is_shared_guest_gateway_socket(socket_index) {
                self.poll_shared_guest_gateway_socket(socket_index, wall, now)?;
                continue;
            }
            let mut remaining = Self::UDP_RECEIVE_BATCH;
            let mut received = [None; crate::native_io::UDP_BATCH];
            while remaining > 0 {
                // 当前批次的控制帧也可能触发治理写入。
                if !self.udp_receive_enabled() {
                    break;
                }
                let limit = buffers.len().min(remaining);
                let result = self.recv_udp_batch_checked(socket_index, &mut buffers[..limit], &mut received, remaining);
                let (count, batch) = match result {
                    Ok((0, _)) => break,
                    Ok(result) => result,
                    Err(Error::Io(error)) if error.kind() == ErrorKind::WouldBlock => break,
                    Err(error) => {
                        remaining -= 1;
                        self.check_native()?;
                        if matches!(&error, Error::Io(e) if self.drain_udp_errors(socket_index, now, None)
                            || crate::native_io::is_message_too_large(e))
                        {
                            continue;
                        }
                        if datagram_refused(&error) {
                            self.record_drop(error);
                            continue;
                        }
                        return Err(error);
                    }
                };
                let messages = &received[..count];
                let count = messages.iter().map(|m| m.map_or(1, UdpMessage::count)).sum::<usize>();
                remaining -= count;
                // 两遍遍历使用相同的逻辑顺序。只借用分段范围，不逐帧复制或分配缓冲区。
                let frames = messages.iter().enumerate().flat_map(|(slot, message)| {
                    (0..message.map_or(1, UdpMessage::count)).map(move |part| {
                        message.map(|m| {
                            let start = part * m.segment;
                            (slot, start..m.length.min(start + m.segment), m.remote)
                        })
                    })
                });
                // 跨网、控制和中继帧不占计算线程。只按可预检的成员帧数和字节数分派任务。
                let mut prepared = [false; Self::UDP_RECEIVE_BATCH];
                let mut bytes = 0;
                if batch
                    && self.crypto.parallel(count)
                    && messages.iter().flatten().map(|m| m.length).sum::<usize>() >= crate::crypto::MIN_BATCH_BYTES
                    && !self.transports.trusted_sockets.contains(&socket_index)
                {
                    for (i, frame) in frames.clone().enumerate() {
                        let Some((slot, range, address)) = frame else {
                            continue;
                        };
                        let buffer = &buffers[slot][range];
                        if let Some(job) = self.prepare_member_frame(socket_index, address, buffer, now) {
                            prepared[i] = true;
                            bytes += buffer.len();
                            jobs.push(job);
                        }
                    }
                }
                let mut checked = if self.crypto.parallel(jobs.len()) && bytes >= crate::crypto::MIN_BATCH_BYTES {
                    Some(
                        self.crypto
                            .map(&mut jobs.drain(..), bee_core::session::OpenFrame::check)?,
                    )
                } else {
                    jobs.clear();
                    None
                };
                for (i, frame) in frames.enumerate() {
                    let Some((slot, range, address)) = frame else {
                        self.record_drop(Error::Io(ErrorKind::InvalidData.into()));
                        continue;
                    };
                    let check = checked
                        .as_mut()
                        .filter(|_| prepared[i])
                        .and_then(Iterator::next)
                        .transpose()?;
                    if batch {
                        let local = self.transports.udp_local(socket_index)?;
                        if let Err(error) = self.native_io.check_received_udp(local, address) {
                            self.check_native()?;
                            if datagram_refused(&error) {
                                self.record_drop(error);
                                continue;
                            }
                            return Err(error);
                        }
                    }
                    if let Err(error) = self.datagram_checked(
                        socket_index,
                        address,
                        &mut buffers[slot][range],
                        wall,
                        now,
                        (
                            !self.transports.trusted_sockets.contains(&socket_index),
                            Some(if address.is_ipv6() {
                                TransportKind::Udp6
                            } else {
                                TransportKind::Udp4
                            }),
                            check,
                        ),
                    ) {
                        #[cfg(target_os = "windows")]
                        let error = if crate::permit::interface::is_snapshot_unavailable(&error) {
                            Error::Invalid("NATIVE_RESULT_UNCERTAIN")
                        } else {
                            error
                        };
                        self.record_drop(error);
                    }
                }
            }
        }
        self.maintain(wall, now)?;
        self.poll_pmtud(now)?;
        #[cfg(any(target_os = "linux", windows))]
        if let Err(error) = self.service_tick(wall, now)
            && !matches!(error, Error::Rpc(RpcFailure::ServiceCommitBusy))
        {
            self.stats.control_errors += 1;
            self.record_drop(error);
        }
        // 本机发布与过期清理；未配置路由时是一次常量检查。
        #[cfg(target_os = "linux")]
        if let Err(error) = self.routing_tick(wall, now) {
            self.stats.control_errors += 1;
            self.record_drop(error);
        }
        #[cfg(any(target_os = "linux", windows))]
        if let Err(error) = self.controller_tick(wall, now) {
            self.stats.control_errors += 1;
            self.record_drop(error);
        }
        self.drain_egress(wall, now)?;
        Ok(())
    }

    // 成员守护进程在本批 TUN 收发后再做周期发布，避免数据包等待拓扑通告签名。
    pub(crate) fn poll_publications(&mut self, wall: u64, now: u64) -> Result<()> {
        #[cfg(all(test, target_os = "windows"))]
        crate::native_io::windows_tests::fail_once(self.id(), crate::native_io::windows_tests::Fault::Publications)?;
        self.native_operation(|node| {
            #[cfg(any(target_os = "linux", windows))]
            if let Err(error) = node.autonomy_tick(wall, now) {
                node.stats.control_errors += 1;
                node.record_drop(error);
            }
            #[cfg(all(any(target_os = "linux", windows), feature = "connectivity-dht"))]
            if let Err(error) = node.discovery_tick(wall, now) {
                node.stats.control_errors += 1;
                node.record_drop(error);
            }
            node.statistics_tick(wall, now);
            Ok(())
        })
    }
    pub(crate) fn record_drop(&mut self, error: Error) {
        self.record_drop_count(error, 1);
    }
    pub(crate) fn record_drop_count(&mut self, error: Error, count: u64) {
        self.record_drop_class(crate::telemetry::DropReason::from_error(&error), count);
    }
    #[cfg(any(
        all(any(target_os = "linux", windows), feature = "connectivity-dht"),
        all(any(target_os = "linux", windows), feature = "connectivity-mapping")
    ))]
    pub(crate) fn record_drop_code(&mut self, reason: &'static str, count: u64) {
        self.record_drop_class(crate::telemetry::DropReason::classify(reason), count);
    }
    pub(crate) fn record_drop_class(&mut self, class: crate::telemetry::DropReason, count: u64) {
        if count == 0 {
            return;
        }
        self.stats.dropped = self.stats.dropped.saturating_add(count);
        self.telemetry.record_drop_class(class, count);
        self.stats.last_drop = Some(class);
        let total = self.stats.drop_reasons.entry(class).or_default();
        *total = total.saturating_add(count);
    }
    #[cfg(test)]
    pub(crate) fn datagram(
        &mut self,
        address: SocketAddr,
        bytes: &mut [u8],
        wall: u64,
        now: u64,
        require_hop_auth: bool,
    ) -> Result<()> {
        let socket = self
            .transports
            .sockets
            .iter()
            .position(|s| s.local_addr().is_ok_and(|a| a.is_ipv6() == address.is_ipv6()))
            .ok_or(Error::Invalid("NO_SOCKET_FAMILY"))?;
        self.datagram_at(socket, address, bytes, wall, now, require_hop_auth)
    }
    #[cfg(test)]
    pub(crate) fn datagram_at(
        &mut self,
        socket_index: usize,
        address: SocketAddr,
        bytes: &mut [u8],
        wall: u64,
        now: u64,
        require_hop_auth: bool,
    ) -> Result<()> {
        // Injection and logical-frame delivery do not prove the physical arrival transport.
        self.datagram_at_from(socket_index, address, bytes, wall, now, (require_hop_auth, None))
    }

    pub(crate) fn maintain(&mut self, wall: u64, now: u64) -> Result<()> {
        self.reassembler.expire(now);
        let expired: Vec<_> = self
            .pending
            .iter()
            .filter(|(_, p)| p.next_at <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            let mut p = self.pending.remove(&id).expect("collected");
            if p.udp_generation.is_some_and(|generation| {
                self.transports
                    .sockets
                    .get(p.packet.socket)
                    .is_none_or(|socket| socket.generation() != generation)
            }) {
                continue;
            }
            if p.attempt >= RETRIES.len() {
                continue;
            }
            let valid = p.probe
                || self.transports.neighbors
                    .get(&p.packet.next)
                    .and_then(|n| n.validated.get(&(p.packet.socket, p.packet.address)))
                    .is_some_and(|t| *t > now)
                // A locally initiated NeighborAuth request must survive loss before Cookie proof.
                || bee_wire::envelope::SignedFrame::decode(&p.packet.bytes, bee_wire::envelope::STREAM_MAX)
                    .is_ok_and(|frame| {
                        if frame.origin_public != &self.identity.public()
                            || frame.recipient != &p.packet.next
                        {
                            return false;
                        }
                        let Ok(Payload::Signal {
                            id, mode: Mode::NeighborAuth, step: 1, ..
                        }) = Payload::decode(frame.header.message_type, frame.payload) else {
                            return false;
                        };
                        self.session_engine.handshakes.get(&id).is_some_and(|h| {
                            h.initiator && h.mode == Mode::NeighborAuth
                                && h.expected_epoch.is_none() && h.expires > now
                                && h.peer == p.packet.next && h.socket == p.packet.socket
                                && h.address == Some(p.packet.address)
                        })
                    });
            if valid {
                if p.probe {
                    for challenge in self.challenges.values_mut() {
                        if challenge.message_id == id {
                            challenge.retransmitted = true;
                        }
                    }
                }
                let _ = self.transmit(&p.packet, now);
                self.check_native()?;
                self.stats.retries += 1;
            }
            p.attempt += 1;
            p.next_at = now + RETRIES.get(p.attempt).copied().unwrap_or(3200);
            self.pending.insert(id, p);
        }
        let probe_due = now >= self.next_probe_at.unwrap_or_else(|| self.probe_interval());
        if self.last_maintenance != Some(now / 1000) {
            self.maintain_second(wall, now);
        } else if probe_due {
            // 同一秒内探测可能晚于常规维护到期。发起新一轮前先撤销过期端点。
            self.expire_probes(wall, now);
        }
        if probe_due && self.probe_all(wall, now).is_err() {
            // 资源不足时仍等到下一秒再试，避免每次轮询重发。
            self.next_probe_at = Some(now.saturating_add(1000));
            #[cfg(any(target_os = "linux", windows))]
            if self.enrollment.is_some() {
                self.stats.control_errors += 1;
            }
        }
        Ok(())
    }

    fn expire_probes(
        &mut self,
        #[cfg_attr(not(any(target_os = "linux", windows)), allow(unused_variables))] wall: u64,
        now: u64,
    ) {
        let expired_probes: Vec<_> = self
            .challenges
            .values()
            .filter(|c| c.expires <= now && c.sent_at.is_some())
            .map(|c| {
                (
                    c.peer,
                    Endpoint {
                        socket: c.socket,
                        address: c.address,
                        tcp: c.tcp,
                    },
                )
            })
            .collect();
        for (peer, endpoint) in expired_probes {
            self.observe_neighbor_probe(peer, endpoint, false, None);
        }
        #[cfg(any(target_os = "linux", windows))]
        if self.enrollment.is_some() {
            let failed: Vec<_> = self
                .challenges
                .values()
                .filter(|c| c.expires <= now && c.path == [0; 16] && c.candidate == 0)
                .map(|c| {
                    (
                        c.peer,
                        Endpoint {
                            socket: c.socket,
                            address: c.address,
                            tcp: c.tcp,
                        },
                        c.message_id,
                    )
                })
                .collect();
            for (peer, endpoint, message) in failed {
                self.pending.remove(&message);
                self.withdraw_endpoint(peer, endpoint);
                if !self.live(now).contains(&peer) {
                    self.mark_down(peer, wall, now);
                }
            }
        }
        self.challenges.retain(|_, c| c.expires > now);
    }

    fn maintain_second(&mut self, wall: u64, now: u64) {
        self.last_maintenance = Some(now / 1000);
        let mut neighbors = self.links(now);
        // 本地出口短暂消失时，保留未过期的邻居认证供既有路径维护。发送仍须通过出口检查。
        if !self.transports.tcp_only && self.transports.require_hop_auth {
            for (&peer, neighbor) in &self.transports.neighbors {
                if !neighbors.contains_key(&peer)
                    && let Some(&epoch) = self.session_engine.hop_preferred.get(&peer)
                    && neighbor
                        .validated
                        .iter()
                        .any(|(&(socket, _), &until)| until > now && !self.transports.udp_available(socket))
                {
                    neighbors.insert(peer, IngressMode::HopAuth { epoch });
                }
            }
        }
        let epochs = self.epochs();
        let access = Access {
            trust: &self.trust,
            neighbors: &neighbors,
            epochs: &epochs,
        };
        #[cfg(target_os = "linux")]
        let before = self.active_source_paths();
        let effects = self.path_runtime.paths.tick(now / 1000, &access);
        #[cfg(target_os = "linux")]
        self.log_lost_paths(before, "maintenance");
        let _ = self.effects(effects, None, wall, now);
        let mut retained_paths = BTreeSet::new();
        for edge in self.transports.tcp.values() {
            let stream = &edge.carrier;
            stream.retain_path_ids(&mut retained_paths);
        }
        for retired in self.path_runtime.paths.reap_retired(wall, now / 1000, &retained_paths) {
            self.path_runtime.source_paths.remove(&retired);
            self.path_runtime.path_metrics.remove(&retired);
        }
        for (id, h) in self.session_engine.expire_handshakes(now) {
            if h.mode == Mode::NeighborAuth && h.initiator {
                self.punch_auth_finished(h.peer, id, None);
            }
            // A feedback entry belongs only to a started discovery-origin NeighborAuth dial.
            #[cfg(all(any(target_os = "linux", windows), feature = "connectivity-dht"))]
            if h.mode == Mode::NeighborAuth
                && h.initiator
                && let Some(address) = h.address
            {
                self.discovery_neighbor_finished(h.peer, address, id, true, now);
            }
            // One half-open dial that reached its own deadline instead of a mutual READY.
            if h.initiator {
                self.telemetry.add(crate::telemetry::Counter::DialTimeouts, 1);
            }
        }
        self.expire_probes(wall, now);
        self.candidates.retain(|_, (_, expires)| *expires > wall);
        self.label_rates
            .retain(|label, _| self.path_runtime.paths.labels.get(*label).is_ok());
        // Candidate/probe expiry, bounded probe retransmission and endpoint-table GC.
        if self.rebind_tick(now).is_err() {
            self.stats.control_errors += 1;
        }
        if let Err(error) = self.stun_tick_active(now) {
            self.record_drop(error);
        }
        let idle: Vec<_> = self
            .transports
            .neighbors
            .iter()
            .filter(|(peer, neighbor)| {
                // An in-flight attempt owns its tuple before that tuple is validated, so the
                // placeholder lives exactly as long as the attempt does.
                let attempting = self.session_engine.handshakes.values().any(|h| h.peer == **peer);
                neighbor.dynamic
                    && !attempting
                    && (neighbor.validated.values().all(|until| *until <= now)
                        || (!self.session_engine.hop_preferred.contains_key(*peer)
                            && !self.session_engine.preferred.contains_key(*peer)))
            })
            .map(|(peer, _)| *peer)
            .collect();
        for peer in idle {
            self.mark_down(peer, wall, now);
            self.transports.neighbors.remove(&peer);
            self.path_runtime.routes.retain(|_, next| *next != peer);
        }
        self.responses.retain(|_, c| c.expires > wall);
        // Keep old keys while labels or source paths still reference their Epoch.
        let mut needed = BTreeSet::new();
        for (_, b) in self.path_runtime.paths.labels.bindings() {
            if b.lease_until > now / 1000
                && let Action::Deliver { peer, epoch } = b.action
            {
                needed.insert((peer, epoch));
            }
        }
        for path in &self.path_runtime.source_paths {
            if let Ok(r) = self.path_runtime.paths.route(*path, now / 1000) {
                needed.insert((r.peer, r.epoch));
            }
        }
        self.session_engine
            .retain_epochs(needed, self.path_runtime.paths.hop_references(), &self.trust);
        self.reassembler.retain_scoped_epochs(
            SessionScope::Member(self.trust.network),
            &self.session_engine.sessions.keys().copied().collect(),
        );
    }

    #[cfg(target_os = "linux")]
    fn is_shared_guest_gateway_socket(&self, socket_index: usize) -> bool {
        let Some(gateway) = self.guest_gateway.as_ref() else {
            return false;
        };
        let Ok(local) = self.transports.udp_local(socket_index) else {
            return false;
        };
        gateway.is_shared_local(local)
    }

    /// Member 已绑定且配置显式复用的 socket 仍由这里作为唯一读取者。
    ///
    /// 入口沿用 PermitUdp 的来源范围接受与回包窗口；非网关数据帧在通过原有目标
    /// endpoint 校验后回到同一成员入口路径，字节只按入口限额扣费一次。
    #[cfg(target_os = "linux")]
    fn poll_shared_guest_gateway_socket(&mut self, socket_index: usize, wall: u64, now: u64) -> Result<()> {
        let local = self.transports.udp_local(socket_index)?;
        let trusted = self.transports.trusted_sockets.contains(&socket_index);
        for _ in 0..Self::UDP_RECEIVE_BATCH {
            if !self.udp_receive_enabled() {
                break;
            }
            let mut buffer = [0u8; 65536];
            let received = self
                .native_io
                .recv_udp_shared(&self.transports.sockets[socket_index], &mut buffer);
            let (length, remote, endpoint_ok) = match received {
                Ok(received) => received,
                Err(Error::Io(error))
                    if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::ConnectionRefused) =>
                {
                    break;
                }
                Err(Error::Io(error)) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => {
                    self.check_native()?;
                    if matches!(&error, Error::Io(error) if self.drain_udp_errors(socket_index, now, None)
                        || crate::native_io::is_message_too_large(error))
                    {
                        continue;
                    }
                    if datagram_refused(&error) {
                        self.record_drop(error);
                        continue;
                    }
                    return Err(error);
                }
            };
            if local.is_ipv6() != remote.is_ipv6() {
                self.record_drop(Error::Path(bee_core::PathError::SocketFamilyMismatch));
                continue;
            }
            if let Err(error) = self.transport_policy().charge_bytes(length) {
                self.check_native()?;
                if datagram_refused(&error) {
                    self.record_drop(error);
                    continue;
                }
                return Err(error);
            }
            let bytes = &mut buffer[..length];
            if !Self::member_control_prefix(bytes) {
                let consumed = if let Some(mut gateway) = self.guest_gateway.take() {
                    let result = gateway.handle_shared_datagram(self, local, remote, bytes, wall, now);
                    self.guest_gateway = Some(gateway);
                    match result {
                        Ok(consumed) => consumed,
                        Err(error) => {
                            self.record_drop(error);
                            true
                        }
                    }
                } else {
                    false
                };
                if consumed {
                    continue;
                }
            }
            if !endpoint_ok {
                self.record_drop(Error::Transport(bee_core::TransportError::PolicyDatagramDenied));
                continue;
            }
            let transport = Some(if remote.is_ipv6() {
                TransportKind::Udp6
            } else {
                TransportKind::Udp4
            });
            if let Err(error) =
                self.datagram_checked_precharged(socket_index, remote, bytes, wall, now, (!trusted, transport))
            {
                self.record_drop(error);
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn member_control_prefix(bytes: &[u8]) -> bool {
        [
            b"CTRL".as_slice(),
            b"COOK".as_slice(),
            b"PMTU".as_slice(),
            b"PRG1".as_slice(),
            b"PRH1".as_slice(),
            b"PRT1".as_slice(),
            b"PDQ1".as_slice(),
            b"PDR1".as_slice(),
            b"PEV1".as_slice(),
            b"PER1".as_slice(),
            b"PAQ1".as_slice(),
            b"PAC1".as_slice(),
            b"RLH1".as_slice(),
            b"RLT1".as_slice(),
            b"GRT1".as_slice(),
            b"RVRQ".as_slice(),
            b"RVRS".as_slice(),
        ]
        .iter()
        .any(|prefix| bytes.starts_with(prefix))
    }

    fn recv_udp_batch_checked(
        &mut self,
        index: usize,
        buffers: &mut [[u8; 65536]],
        received: &mut [Option<UdpMessage>],
        budget: usize,
    ) -> Result<(usize, bool)> {
        if self.native_io.can_batch_receive(buffers.len()) {
            self.check_native()?;
        }
        let socket = &self.transports.sockets[index];
        if let Some(result) = self.native_io.recv_udp_batch(index, socket, buffers, received, budget) {
            return result.map(|count| (count, true));
        }
        #[cfg(all(test, target_os = "windows"))]
        crate::native_io::windows_tests::fail_once(self.id(), crate::native_io::windows_tests::Fault::Receive)?;
        let (length, remote) = self.recv_udp_checked(index, &mut buffers[0])?;
        received[0] = Some(UdpMessage::single(length, remote));
        Ok((1, false))
    }

    /// 只校验 socket 和端点；UDP 字节在分流时按认证结果计费。
    pub(crate) fn recv_udp_checked(&mut self, index: usize, buffer: &mut [u8]) -> Result<(usize, SocketAddr)> {
        self.check_native_sockets()?;
        let socket = self.transports.sockets.get(index).ok_or(Error::Invalid("NO_SOCKET"))?;
        let result = self.native_io.recv_udp(socket, buffer);
        if result.is_err() {
            self.check_native()?;
        }
        let (n, remote) = result?;
        if self.native_io.native.is_none() {
            let local = self.transports.udp_local(index)?;
            if let Err(error) = self.native_io.check_received_udp(local, remote) {
                self.check_native()?;
                return Err(error);
            }
        }
        Ok((n, remote))
    }
}
