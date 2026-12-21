use super::{Endpoint, Node, Pending, ReadyTransport};
#[cfg(target_os = "linux")]
use crate::status::MtuStatus;
use crate::*;
use bee_core::RpcFailure;

/// Direction is always local egress: a measured UDP route says nothing about inbound DATA.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PmtuKey {
    pub(crate) peer: NodeId,
    pub(crate) endpoint: Endpoint,
    pub(crate) socket_generation: u64,
    pub(crate) hop_epoch: EpochId,
}

/// 一次值得被内核错误引用的发送。
///
/// 引用比对只发生在 `IP_RECVERR` 的错误队列上；Android 没有该队列，也就无从引用，
/// 因此这条记录连同 [`NeighborTransports::pmtu_sent`] 一起只在 Linux 上存在。
#[cfg(target_os = "linux")]
pub(crate) struct PmtuSent {
    pub(crate) key: PmtuKey,
    pub(crate) sent_at: u64,
    pub(crate) len: usize,
    pub(crate) quote: [u8; native::PMTU_QUOTE_LEN],
}

pub(crate) struct PmtuLimit {
    pub(crate) key: PmtuKey,
    pub(crate) limit: usize,
    pub(crate) valid_until: u64,
}

impl Pending {
    fn initial_request(&self, public: &[u8; 32], peer: Option<NodeId>) -> Option<PathId> {
        let frame = bee_wire::envelope::SignedFrame::decode(
            &self.packet.bytes,
            bee_wire::envelope::STREAM_MAX,
        )
        .ok()?;
        if frame.origin_public != public {
            return None;
        }
        match Payload::decode(frame.header.message_type, frame.payload).ok()? {
            Payload::Request(request)
                if request.generation == 1 && peer.is_none_or(|id| id == request.target) =>
            {
                Some(request.path)
            }
            _ => None,
        }
    }
}

impl Node {
    // 同时入网的对端可能也刚结束地址观察。只提前一次已有重试，保留最后一次重试机会。
    #[cfg(target_os = "linux")]
    pub(crate) fn resume_initial_requests(&mut self, peer: Option<NodeId>, now: u64) {
        let public = self.identity.public();
        let retry = now.saturating_add(RETRIES[0]);
        for pending in self.pending.values_mut() {
            if pending.next_at > retry
                && pending.attempt + 1 < RETRIES.len()
                && let Some(path) = pending.initial_request(&public, peer)
                && self.path_runtime.paths.phase(path) == Some(bee_path::Phase::Pending)
            {
                pending.next_at = retry;
            }
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn active_source_paths(&self) -> Vec<(PathId, NodeId)> {
        self.path_runtime
            .paths
            .path_ids()
            .filter_map(|path| {
                let hops = self.path_runtime.paths.hops(path)?;
                (self.path_runtime.paths.phase(path) == Some(bee_path::Phase::Active)
                    && hops.first() == Some(&self.id()))
                .then(|| hops.last().copied().map(|peer| (path, peer)))
                .flatten()
            })
            .collect()
    }

    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn log_lost_paths(&self, before: Vec<(PathId, NodeId)>, reason: &'static str) {
        for (path, peer) in before {
            if self.path_runtime.paths.phase(path) != Some(bee_path::Phase::Active) {
                crate::service::output::emit_level("warn", || {
                    crate::service::NodeEvent::PathLost {
                        peer: crate::management_rpc::hex(&peer),
                        path_id: crate::management_rpc::hex(&path),
                        reason,
                    }
                });
            }
        }
    }

    pub fn install(
        &mut self,
        hops: Vec<NodeId>,
        lease: u16,
        wall: u64,
        now: u64,
    ) -> Result<PathId> {
        self.install_budgeted(hops, lease, DATA_FRAME_MIN as u16, wall, now)
    }

    /// Effective PMTU of one explicitly configured, actual socket/remote transport.
    /// 未配置或重新绑定的 UDP 元组使用 1200 字节的保守预算。
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_transport_mtu(
        &mut self,
        peer: NodeId,
        socket: usize,
        remote: SocketAddr,
        mtu: usize,
    ) -> Result<()> {
        if self.path_runtime.paths.path_count() != 0 {
            return Err(Error::Invalid("LINK_BUDGET_FROZEN"));
        }
        self.transports.set_transport_mtu(peer, socket, remote, mtu)
    }

    pub(super) fn control_carrier_limit(&self, endpoint: Endpoint) -> usize {
        self.transports.control_carrier_limit(endpoint)
    }
    pub(crate) fn udp_pmtu_key(
        &self,
        peer: NodeId,
        endpoint: Endpoint,
        now: u64,
    ) -> Option<PmtuKey> {
        self.transports
            .udp_pmtu_key(peer, endpoint, now, &self.session_engine.hop_preferred)
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn udp_mtu_status(
        &self,
        endpoint: Endpoint,
        capable: bool,
        state: Option<&crate::neighbor_transports::Dplpmtud>,
        observed_cap: Option<usize>,
        now: u64,
    ) -> MtuStatus {
        let confirmed = state.and_then(|s| s.usable_confirmation(now));
        MtuStatus {
            direction: "tx".into(),
            family: if endpoint.address.is_ipv6() {
                "ipv6".into()
            } else {
                "ipv4".into()
            },
            socket: endpoint.socket,
            state: if !self.transports.pmtu_platform_ready(endpoint.socket) {
                "disabled/platform".into()
            } else if !capable {
                "disabled/capability".into()
            } else {
                state.map_or("base", |s| s.phase.name()).into()
            },
            confirmed_frame_bytes: confirmed.map(|(size, _)| size),
            observed_cap_bytes: observed_cap,
            probe_size_bytes: state.and_then(|s| s.pending.map(|flight| flight.size)),
            probe_count: state.map_or(0, |s| s.failures),
            last_event: state.map_or("base", |s| s.last_event).into(),
            valid_for_ms: confirmed.map(|(_, until)| until - now),
        }
    }

    pub(crate) fn pmtu_capability(&self, key: PmtuKey) -> Option<u16> {
        if !self.transports.pmtu_platform_ready(key.endpoint.socket) {
            return None;
        }
        self.session_engine
            .pmtu_bindings
            .get(&key)
            .filter(|_| {
                self.session_engine
                    .hop_keys
                    .contains_key(&(key.peer, key.hop_epoch))
            })
            .copied()
    }
    pub(crate) fn local_pmtu_capability(&self, key: PmtuKey) -> Option<u16> {
        if !self.transports.pmtu_platform_ready(key.endpoint.socket) {
            return None;
        }
        self.session_engine.local_pmtu_bindings.get(&key).copied()
    }
    pub(crate) fn observed_udp_limit(
        &self,
        peer: NodeId,
        endpoint: Endpoint,
        now: u64,
    ) -> Option<usize> {
        self.transports
            .observed_udp_limit(peer, endpoint, now, &self.session_engine.hop_preferred)
    }
    pub(crate) fn outbound_budget(
        &self,
        peer: NodeId,
        endpoint: Endpoint,
        now: u64,
    ) -> Result<usize> {
        self.transports
            .outbound_budget(peer, endpoint, now, &self.session_engine.hop_preferred)
    }
    pub(crate) fn effective_frame_budget(
        &self,
        path: PathId,
        route: bee_path::Outbound,
        endpoint: Endpoint,
        now: u64,
    ) -> Result<usize> {
        let budget =
            usize::from(route.frame_budget).min(self.outbound_budget(route.next, endpoint, now)?);
        match self
            .path_runtime
            .paths
            .remote_capacity(path, route.generation, now)
        {
            Some(bee_path::Capacity::Unusable) => {
                Err(Error::Transport(bee_core::TransportError::MtuTooSmall))
            }
            Some(bee_path::Capacity::Bytes(capacity)) => Ok(budget.min(usize::from(capacity))),
            None => Ok(budget),
        }
    }
    /// 直连源端可在发送前按实际出口重新分片；中继仍要保证各个可选出口能转发整帧。
    pub(crate) fn path_egress_budget(
        &self,
        hops: &[NodeId],
        peer: NodeId,
        now: u64,
    ) -> Result<usize> {
        if hops.len() == 2 {
            let family = self
                .path_runtime
                .hops_policy_family(hops, None, self.id())?;
            let endpoint = self.ready_data_endpoint(peer, now, family)?;
            return self.outbound_budget(peer, endpoint, now);
        }
        self.next_hop_budget(peer, now)
    }

    pub(crate) fn next_hop_budget(&self, peer: NodeId, now: u64) -> Result<usize> {
        self.transports
            .next_hop_budget(peer, now, &self.session_engine.hop_preferred)
    }
    /// 只有 Linux 的 `IP_RECVERR` 引用会回读发送内容，记录才有意义。
    #[cfg(target_os = "linux")]
    pub(super) fn remember_udp_send(&mut self, key: PmtuKey, bytes: &[u8], now: u64) {
        self.transports.remember_udp_send(key, bytes, now);
    }
    pub(super) fn forget_udp_pmtu(&mut self, matches: impl Fn(PmtuKey) -> bool) {
        self.transports.forget_udp_pmtu(&matches);
        self.session_engine
            .pmtu_bindings
            .retain(|key, _| !matches(*key));
        self.session_engine
            .local_pmtu_bindings
            .retain(|key, _| !matches(*key));
    }

    pub(super) fn expire_udp_pmtu(&mut self, now: u64) {
        self.transports
            .expire_udp_pmtu(now, &self.session_engine.hop_preferred);
        let transports = &self.transports;
        let epochs = &self.session_engine.hop_preferred;
        let live = |key: &PmtuKey| {
            transports.udp_pmtu_key(key.peer, key.endpoint, now, epochs) == Some(*key)
        };
        self.session_engine.pmtu_bindings.retain(|key, _| live(key));
        self.session_engine
            .local_pmtu_bindings
            .retain(|key, _| live(key));
    }
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn lower_udp_pmtu(&mut self, key: PmtuKey, limit: usize, now: u64) {
        self.transports
            .lower_udp_pmtu(key, limit, now, &self.session_engine.hop_preferred);
    }
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn apply_udp_error(
        &mut self,
        socket: usize,
        error: native::MeshUdpError,
        failed: Option<(PmtuKey, usize)>,
        now: u64,
    ) {
        self.transports.apply_udp_error(
            socket,
            error,
            failed,
            now,
            &self.session_engine.hop_preferred,
        );
    }
    /// Drains the kernel's queued per-datagram errors.
    ///
    /// Android 没有 `IP_RECVERR` 错误队列，[`native::mesh_udp_error`] 也无从存在；这里的
    /// 平台分支因此什么都不排空，而 PMTU 观测只能来自显式的 [`Self::lower_udp_pmtu`]。
    #[cfg(target_os = "linux")]
    pub(crate) fn drain_udp_errors(
        &mut self,
        socket: usize,
        now: u64,
        failed: Option<(PmtuKey, usize)>,
    ) -> bool {
        self.transports
            .drain_udp_errors(socket, now, failed, &self.session_engine.hop_preferred)
    }
    #[cfg(not(target_os = "linux"))]
    pub(crate) fn drain_udp_errors(
        &mut self,
        _socket: usize,
        _now: u64,
        _failed: Option<(PmtuKey, usize)>,
    ) -> bool {
        false
    }
    pub(crate) fn check_path_budget(&self, request: &Request, now: u64) -> Result<()> {
        request.validate()?;
        self.path_runtime
            .check_path_policy_hops(&request.hops, self.id())?;
        let index = request
            .hops
            .iter()
            .position(|id| *id == self.id())
            .ok_or(Error::Path(bee_core::PathError::NotOnPath))?;
        let previous = index.checked_sub(1).map(|index| request.hops[index]);
        let next = request.hops.get(index + 1).copied();
        // Preserve the Installer's missing-adjacency semantics before considering MTU.
        let links = self.links(now);
        if [previous, next]
            .into_iter()
            .flatten()
            .any(|peer| !links.contains_key(&peer))
        {
            return Err(Error::Path(bee_core::PathError::NoNeighbor));
        }
        let budget = usize::from(request.frame_budget);
        // 本地出站预算只描述下一跳，不能推断上一跳的入站容量。
        if let Some(peer) = next
            && self.path_egress_budget(&request.hops, peer, now)? < budget
        {
            return Err(Error::Transport(bee_core::TransportError::PathMtuExceeded));
        }
        Ok(())
    }

    /// Install an explicit frame budget in a controlled lab topology.
    #[cfg(any(test, feature = "test-support"))]
    pub fn install_with_budget(
        &mut self,
        hops: Vec<NodeId>,
        lease: u16,
        frame_budget: u16,
        wall: u64,
        now: u64,
    ) -> Result<PathId> {
        self.install_budgeted(hops, lease, frame_budget, wall, now)
    }

    pub(crate) fn install_budgeted(
        &mut self,
        hops: Vec<NodeId>,
        lease: u16,
        frame_budget: u16,
        wall: u64,
        now: u64,
    ) -> Result<PathId> {
        self.native_operation(|node| {
            node.install_with_budget_active(hops, lease, frame_budget, wall, now)
        })
    }

    fn install_with_budget_active(
        &mut self,
        hops: Vec<NodeId>,
        lease: u16,
        frame_budget: u16,
        wall: u64,
        now: u64,
    ) -> Result<PathId> {
        self.check_native()?;
        self.path_runtime.paths.observe_time(wall, now / 1000);
        if hops.first() != Some(&self.id()) {
            return Err(Error::Path(bee_core::PathError::NotSource));
        }
        let target = *hops.last().ok_or(Error::Invalid("EMPTY_PATH"))?;
        #[cfg(any(target_os = "linux", windows))]
        self.check_member_lease(target, now, true)?;
        let epoch = self
            .session_epoch(target)
            .ok_or(Error::Path(bee_core::PathError::NoSession))?;
        if self.path_runtime.paths.path_count() >= self.limits.paths {
            return Err(Error::Transport(bee_core::TransportError::PathLimited));
        }
        #[cfg(test)]
        install_fault::run(install_fault::Stage::PathRandom, self, None)?;
        let path = random()?;
        let request = Request {
            path,
            generation: 1,
            epoch,
            source: self.id(),
            target,
            hops,
            lease,
            policy_hint: 0,
            frame_budget,
            family: 0,
        };
        self.check_path_budget(&request, now)?;
        let live = self.links(now);
        let epochs = self.epochs();
        let access = Access {
            trust: &self.trust,
            neighbors: &live,
            epochs: &epochs,
        };
        self.path_runtime.paths.check_start(&request, &access)?;
        if self.pending.len() >= self.limits.pending {
            return Err(Error::Transport(bee_core::TransportError::PendingLimited));
        }
        let next = request.hops[1];
        let endpoint = self.ready_data_endpoint(next, now, None)?;
        if self.signer.remaining() == 0 {
            return Err(Error::Invalid("SEQUENCE_EXHAUSTED"));
        }
        let bytes = usize::from(self.control_frame_len(&Payload::Request(request.clone()))?);
        let peer = self
            .transports
            .neighbors
            .get_mut(&next)
            .expect("checked adjacent peer");
        if !peer.endpoints.contains(&endpoint.address)
            || !peer.output.can_take(bytes, now)
            || !self.output.can_take(bytes, now)
        {
            return Err(Error::Transport(bee_core::TransportError::OutputLimited));
        }
        if endpoint.tcp
            && let Some(edge) = self
                .transports
                .tcp
                .get(&(endpoint.socket, endpoint.address))
            && edge.carrier.queued_frames() >= stream::MAX_QUEUE
        {
            return Err(std::io::Error::new(ErrorKind::WouldBlock, "STREAM_BACKPRESSURE").into());
        }
        let effects = self
            .path_runtime
            .paths
            .start(request, now / 1000, &access)?;
        if let Err(error) = self.effects(effects, None, wall, now) {
            self.abort_failed_install(path, wall, now);
            return Err(error);
        }
        self.path_runtime.source_paths.insert(path);
        Ok(path)
    }
    /// Retain the signed transaction's retirement metadata, but never retry its REQUEST.
    /// A first install has one effect; TCP enqueue is atomic and nothing fallible follows it,
    /// so an Err here cannot leave a successfully queued TCP REQUEST to withdraw.
    pub(crate) fn abort_failed_install(&mut self, path: PathId, wall: u64, now: u64) {
        let public = self.identity.public();
        self.pending
            .retain(|_, pending| pending.initial_request(&public, None) != Some(path));
        // Transition before best-effort teardown, even if signing or sending RELEASE also fails.
        // Preserve the original installation error; never clear signature windows or floors.
        if let Ok(effects) = self.path_runtime.paths.release(path, now / 1000) {
            let _ = self.effects(effects, None, wall, now);
        }
    }
    pub fn is_active(&self, path: PathId, now: u64) -> bool {
        self.path_runtime.paths.route(path, now / 1000).is_ok()
    }
    /// Resolve an ACTIVE path to a current, actually validated transport without refreshing it.
    pub fn path_transport(&self, path: PathId, ipv6: bool, now: u64) -> Result<ReadyTransport> {
        self.path_runtime
            .path_policy_family(path, Some(ipv6), self.id())?;
        self.path_transport_ready(path, ipv6, now)
    }

    // Readiness only: candidate activation must inspect a different family before publication.
    pub(crate) fn path_transport_ready(
        &self,
        path: PathId,
        ipv6: bool,
        now: u64,
    ) -> Result<ReadyTransport> {
        let route = self.path_runtime.paths.route(path, now / 1000)?;
        if !self.trust.member(&self.id())?.data || !self.trust.member(&route.peer)?.data {
            return Err(Error::Rpc(RpcFailure::DataDenied));
        }
        let next = self.trust.member(&route.next)?;
        if route.next != route.peer && !next.relay {
            return Err(Error::Access(bee_core::AccessError::RelayDenied));
        }
        let IngressMode::HopAuth { epoch: hop_epoch } = route.mode else {
            return Err(Error::Label(bee_core::LabelError::HopAuthNotInstalled));
        };
        if self.neighbor_epoch(route.next) != Some(hop_epoch) {
            return Err(Error::Path(bee_core::PathError::StaleHopEpoch));
        }
        if !self
            .session_engine
            .hop_keys
            .contains_key(&(route.next, hop_epoch))
        {
            return Err(Error::Label(bee_core::LabelError::HopAuthNotInstalled));
        }
        let session_ready = self
            .session_engine
            .sessions
            .contains_key(&(route.peer, route.epoch));
        // 移交内核后用户态不再持有 DATA 密钥，调度器仍需保留有效路径。
        #[cfg(target_os = "linux")]
        let session_ready = session_ready || self.kernel_session_live(route.peer, route.epoch, now);
        if !session_ready {
            return Err(Error::Path(bee_core::PathError::NoSession));
        }
        let endpoint = self.ready_data_endpoint(route.next, now, Some(ipv6))?;
        let until = self
            .validated_until(route.next, endpoint)
            .ok_or(Error::Path(bee_core::PathError::NoValidatedPath))?;
        let (local_addr, remote_addr) = if endpoint.tcp {
            let edge = &self.transports.tcp[&(endpoint.socket, endpoint.address)];
            (edge.carrier.local_addr()?, edge.carrier.peer_addr()?)
        } else {
            (
                self.transports.udp_local(endpoint.socket)?,
                endpoint.address,
            )
        };
        if local_addr.is_ipv6() != remote_addr.is_ipv6() {
            return Err(Error::Path(bee_core::PathError::SocketFamilyMismatch));
        }
        let kind = Endpoint {
            address: remote_addr,
            ..endpoint
        }
        .kind();
        Ok(ReadyTransport {
            path,
            peer: route.peer,
            epoch: route.epoch,
            next_hop: route.next,
            hop_epoch,
            generation: route.generation,
            label: route.label,
            socket: endpoint.socket,
            kind,
            local_addr,
            remote_addr,
            expires_at: until.min(route.lease_deadline_secs.saturating_mul(1000)),
        })
    }

    pub fn release(&mut self, path: PathId, wall: u64, now: u64) -> Result<()> {
        self.native_operation(|node| node.release_active(path, wall, now))
    }

    fn release_active(&mut self, path: PathId, wall: u64, now: u64) -> Result<()> {
        self.path_runtime.paths.observe_time(wall, now / 1000);
        #[cfg(target_os = "linux")]
        let before = self.active_source_paths();
        let effects = self.path_runtime.paths.release(path, now / 1000)?;
        #[cfg(target_os = "linux")]
        self.log_lost_paths(before, "released");
        self.path_runtime.source_paths.remove(&path);
        self.effects(effects, None, wall, now)?;
        Ok(())
    }

    /// Historical counters grant no send authority; TCP queue bytes include framing.
    pub fn path_metrics(&self) -> Vec<(PathId, metrics::PathMetrics)> {
        self.path_runtime
            .path_metrics
            .iter()
            .map(|(path, metrics)| {
                let mut snapshot = metrics.clone();
                for edge in self.transports.tcp.values() {
                    let stream = &edge.carrier;
                    let (frames, bytes) = stream.queued_path(*path);
                    snapshot.queued_frames += frames;
                    snapshot.queued_bytes += bytes;
                }
                (*path, snapshot)
            })
            .collect()
    }

    /// Record a host-confirmed application probe, never an unauthenticated peer claim.
    #[cfg(any(test, feature = "test-support"))]
    pub fn record_path_probe(&mut self, path: PathId, rtt_us: Option<u32>, now: u64) -> Result<()> {
        self.native_operation(|node| {
            let route = node
                .path_transport(path, false, now)
                .or_else(|_| node.path_transport(path, true, now))?;
            node.path_runtime
                .path_metrics
                .entry(path)
                .or_insert_with(|| metrics::PathMetrics {
                    generation: route.generation,
                    via_relay: route.next_hop != route.peer,
                    ..metrics::PathMetrics::default()
                })
                .observe_probe(rtt_us);
            if let Some(sample) = rtt_us {
                node.telemetry
                    .observe(telemetry::HistogramKind::PathRttMicros, u64::from(sample));
            }
            Ok(())
        })
    }
}
