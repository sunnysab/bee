use crate::*;

impl Node {
    /// Explicit isolated fallback policy: neither authentication nor DATA may use UDP.
    #[cfg(any(test, feature = "test-support"))]
    pub fn require_tcp(&mut self) {
        self.transports.tcp_only = true;
    }

    pub fn bind(identity: Identity, trust: Trust, addresses: &[SocketAddr]) -> Result<Self> {
        Self::bind_with_limits(identity, trust, addresses, Limits::default())
    }
    /// Binds a Node that needs no per-hop authentication, for local loopback labs only.
    ///
    /// Every address must be loopback: a Node that skips HopAuth has no authenticated ingress,
    /// so it may never be reachable from off-host. The gate is enforced here, at the one place
    /// that can turn the mode on, instead of being re-derived by each caller.
    #[cfg(any(test, feature = "test-support"))]
    pub fn bind_trusted_lab(
        identity: Identity,
        trust: Trust,
        addresses: &[SocketAddr],
    ) -> Result<Self> {
        Self::bind_policy(
            identity,
            trust,
            addresses,
            false,
            Limits::default(),
            Arc::new(DirectPolicy::default()),
            None,
        )
    }
    pub fn bind_with_limits(
        identity: Identity,
        trust: Trust,
        addresses: &[SocketAddr],
        limits: Limits,
    ) -> Result<Self> {
        Self::bind_policy(
            identity,
            trust,
            addresses,
            true,
            limits,
            Arc::new(DirectPolicy::default()),
            None,
        )
    }
    /// Binds under an explicit transport policy that owns no permit.
    ///
    /// [`DirectPolicy`] is the production default. A deployment that loads a protected permit
    /// uses [`Self::bind_with_permit`] instead, because the permit is both the policy and the
    /// handle every native socket is opened through.
    pub fn bind_with_policy(
        identity: Identity,
        trust: Trust,
        addresses: &[SocketAddr],
        limits: Limits,
        policy: Arc<dyn TransportPolicy>,
    ) -> Result<Self> {
        Self::bind_policy(identity, trust, addresses, true, limits, policy, None)
    }
    /// Binds under one verified host permit.
    ///
    /// The permit answers every transport question and is the only handle the native sockets are
    /// opened through, so the policy and the sockets can never come from different declarations.
    ///
    /// Android 没有 permit 这种内核声明（权限由 VpnService 与文件属主承担），因此该入口
    /// 只存在于 Linux；Android 走 [`Self::bind_with_policy`]，不存在「空 permit」的伪装。
    #[cfg(target_os = "linux")]
    pub fn bind_with_permit(
        identity: Identity,
        trust: Trust,
        addresses: &[SocketAddr],
        limits: Limits,
        permit: permit::HostPermit,
    ) -> Result<Self> {
        Self::bind_policy(
            identity,
            trust,
            addresses,
            true,
            limits,
            Arc::new(permit.clone()),
            Some(permit),
        )
    }
    /// 使用当前 Windows 有效令牌和指定传输策略绑定节点。
    #[cfg(target_os = "windows")]
    pub fn bind_with_permit(
        identity: Identity,
        trust: Trust,
        addresses: &[SocketAddr],
        limits: Limits,
        permit: permit::HostPermit,
    ) -> Result<Self> {
        permit.check()?;
        Self::bind_policy(
            identity,
            trust,
            addresses,
            true,
            limits,
            permit.policy(),
            Some(permit),
        )
    }
    pub(crate) fn bind_policy(
        identity: Identity,
        trust: Trust,
        addresses: &[SocketAddr],
        require_hop_auth: bool,
        limits: Limits,
        policy: Arc<dyn TransportPolicy>,
        permit: Option<HostPermit>,
    ) -> Result<Self> {
        Self::bind_policy_inner(
            identity,
            trust,
            addresses,
            require_hop_auth,
            limits,
            policy,
            permit,
            false,
        )
    }

    /// Service-only entry for a member whose declared listeners may currently resolve to none.
    /// Public and permit-backed bindings remain strict.
    pub(crate) fn bind_policy_dynamic(
        identity: Identity,
        trust: Trust,
        addresses: &[SocketAddr],
        require_hop_auth: bool,
        limits: Limits,
        policy: Arc<dyn TransportPolicy>,
        permit: Option<HostPermit>,
    ) -> Result<Self> {
        if permit.is_some() {
            return Err(Error::Invalid("DYNAMIC_BIND_UNAVAILABLE"));
        }
        Self::bind_policy_inner(
            identity,
            trust,
            addresses,
            require_hop_auth,
            limits,
            policy,
            permit,
            true,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn bind_policy_inner(
        identity: Identity,
        trust: Trust,
        addresses: &[SocketAddr],
        require_hop_auth: bool,
        limits: Limits,
        policy: Arc<dyn TransportPolicy>,
        permit: Option<HostPermit>,
        allow_empty: bool,
    ) -> Result<Self> {
        policy.check_alive()?;
        if (addresses.is_empty() && !allow_empty)
            || addresses.len() > MAX_BIND_ADDRESSES
            || addresses
                .iter()
                .enumerate()
                .any(|(index, address)| addresses[..index].contains(address))
        {
            return Err(Error::Invalid("BAD_BIND_ADDRESSES"));
        }
        #[cfg(not(any(test, feature = "test-support")))]
        assert!(
            require_hop_auth,
            "trusted ingress is only available in test-support builds"
        );
        // Trusted mode is loopback-only for the same reason it exists: without HopAuth there is
        // no authenticated ingress, so a non-loopback listener would be reachable unauthenticated.
        if !require_hop_auth && addresses.iter().any(|address| !address.ip().is_loopback()) {
            return Err(Error::Invalid("TRUSTED_LAB_REQUIRES_LOOPBACK"));
        }
        // A permit is a declaration about one network and one node. Binding it elsewhere would
        // let a permit issued for one identity answer for every later transport decision of
        // another, so the binding is checked on every entry point, not only the member loader.
        #[cfg(target_os = "linux")]
        if let Some(permit) = &permit
            && (permit.network_id() != trust.network || permit.local_node_id() != identity.id())
        {
            return Err(Error::Invalid("NATIVE_IDENTITY_CONTEXT"));
        }
        // The policy authorizes the bind on both paths: a permit answers with its own declared
        // listener set, and the default direct policy applies the unicast shape rule. Skipping
        // the call for one path would leave the documented policy unenforced on it.
        for address in addresses {
            policy.check_bind(bee_core::native::Protocol::Udp, *address)?;
        }
        let allow_relay = trust.member(&identity.id())?.relay;
        let paths = Installer::with_label_start(
            identity.id(),
            trust.network,
            u16::from_be_bytes(random()?),
        );
        limits.validate(trust.members.len())?;
        let rebind_config = RebindConfig {
            max_candidates: limits.rebind_candidates,
            max_per_peer: limits.rebind_per_peer,
            max_peers: limits.neighbors,
            max_probes: RebindConfig::default().max_probes,
            // Both bounds are the same local constant: a candidate must not outlive the challenge
            // it was created for, or an expired descriptor would keep being reused.
            candidate_ttl_ms: REBIND_CHALLENGE_TTL_MS,
            challenge_ttl_ms: REBIND_CHALLENGE_TTL_MS,
            cooldown_ms: RebindConfig::default().cooldown_ms,
        };
        // 只有 Linux 的 permit 能成为重绑定观察的内核凭据；Android 只有直接策略。
        #[cfg(target_os = "linux")]
        let rebindings = match &permit {
            Some(permit) => Rebindings::new_native(rebind_config, permit.core().clone())?,
            None => Rebindings::new(rebind_config)?,
        };
        #[cfg(not(target_os = "linux"))]
        let rebindings = Rebindings::new(rebind_config)?;
        let mut sockets = Vec::new();
        #[cfg(target_os = "windows")]
        let mut windows_interfaces = Vec::new();
        #[cfg(target_os = "windows")]
        let mut direct_windows_interfaces = Vec::new();
        #[cfg(target_os = "windows")]
        let mut direct_windows_pending = BTreeSet::new();
        let mut pmtu_socket_ready = Vec::new();
        for address in addresses {
            // Linux 的外层 socket 由 permit 声明并在创建后开启 PMTU 错误归属；
            // Android 没有 permit，也没有 `IP_RECVERR` 错误队列，直接建普通 UDP socket。
            #[cfg(target_os = "linux")]
            let socket = match &permit {
                Some(permit) => native::bind_udp(permit, *address)?,
                None => UdpSocket::bind(address)?,
            };
            #[cfg(target_os = "windows")]
            let (socket, windows_interface, windows_pending) = if let Some(permit) = &permit {
                let (socket, interface) = permit.bind_udp(*address)?;
                (socket, Some(interface), false)
            } else {
                let socket = UdpSocket::bind(address)?;
                let (interface, pending) =
                    permit::interface::Interface::try_bind_direct(&socket, &*policy)?;
                (socket, interface, pending)
            };
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            let socket = UdpSocket::bind(address)?;
            socket.set_nonblocking(true)?;
            #[cfg(target_os = "linux")]
            let pmtu_ready = {
                native::configure_mesh_buffers(&socket);
                let configured = bee_platform::udp::configure_pmtu(&socket).is_ok();
                // 无法确定 DirectPolicy 的出口时只停用主动测量，继续使用原 UDP socket。
                configured
                    && match &permit {
                        Some(_) => !socket.local_addr()?.ip().to_canonical().is_unspecified(),
                        None => native::bind_direct_pmtu_device(&socket),
                    }
            };
            #[cfg(target_os = "windows")]
            let pmtu_ready =
                neighbor_transports::configure_windows_udp(&socket)? && windows_interface.is_some();
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            let pmtu_ready = false;
            let socket: runtime::Io<UdpSocket> = socket.into();
            #[cfg(target_os = "windows")]
            if permit.is_some() {
                if let Some(interface) = windows_interface {
                    windows_interfaces.push((interface, socket.generation()));
                }
            } else {
                if windows_pending {
                    direct_windows_pending.insert(socket.generation());
                }
                direct_windows_interfaces.push((windows_interface, socket.generation()));
            }
            pmtu_socket_ready.push(pmtu_ready.then_some(socket.generation()));
            sockets.push(socket);
        }
        #[cfg(target_os = "windows")]
        let permit = permit.map(|permit| permit.with_interfaces(windows_interfaces));
        let native_io = NativeIo::new(permit, policy);
        #[cfg(target_os = "windows")]
        let native_io = {
            let mut native_io = native_io;
            native_io.set_direct_interfaces(direct_windows_interfaces, direct_windows_pending);
            native_io
        };
        Ok(Self {
            #[cfg(target_os = "linux")]
            kernel_endpoints: Vec::new(),
            #[cfg(target_os = "linux")]
            relay: None,
            #[cfg(target_os = "linux")]
            dataplane: None,
            #[cfg(any(target_os = "linux", windows))]
            alias: "bee".to_owned(),
            #[cfg(any(target_os = "linux", windows))]
            peer_names: BTreeMap::new(),
            #[cfg(all(
                target_os = "linux",
                any(feature = "connectivity-dht", feature = "connectivity-mapping")
            ))]
            native_member_anchor: std::sync::Mutex::new(native::member::MemberAnchor::default()),
            access_gate: AccessGate::new(),
            member_firewall: None,
            #[cfg(any(target_os = "linux", windows))]
            management_plane: None,
            #[cfg(any(target_os = "linux", windows))]
            enrollment: None,
            #[cfg(target_os = "linux")]
            service_plane: None,
            #[cfg(target_os = "linux")]
            routing: None,
            #[cfg(target_os = "linux")]
            routing_store: None,
            #[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
            port_mapping: None,
            #[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
            port_mapping_serial: 0,
            #[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
            port_mapping_polled_at: 0,
            #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
            discovery: None,
            #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
            discovery_cleanup: None,
            #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
            discovery_announcement_window: None,
            identity,
            trust,
            admission: Admission::new(&limits),
            limits,
            label_rates: BTreeMap::new(),
            transports: NeighborTransports::new(
                sockets,
                pmtu_socket_ready,
                require_hop_auth,
                rebindings,
            ),
            native_io,
            native_depth: 0,
            signer: ControlSender::default(),
            replay: ControlReplay::default(),
            pending: BTreeMap::new(),
            responses: BTreeMap::new(),
            session_engine: SessionEngine::new()?,
            crypto: Default::default(),
            peering: peering::Peering::default(),
            reassembler: Reassembler::default(),
            #[cfg(any(target_os = "linux", windows))]
            bench: bench::State::default(),
            challenges: BTreeMap::new(),
            stun: stun::Collector::new(),
            candidates: BTreeMap::new(),
            inbox: VecDeque::new(),
            next_probe_at: None,
            last_maintenance: None,
            clock_ms: 0,
            clock_wall: 0,
            packet_acl_epoch: 0,
            egress: Default::default(),
            #[cfg(target_os = "linux")]
            multicast: None,

            output: Bucket::new(NODE_CONTROL_OUTPUT_BYTES, NODE_CONTROL_OUTPUT_BYTES),
            path_runtime: PathPolicyRuntime::new(paths, allow_relay),
            #[cfg(any(target_os = "linux", windows))]
            transport_status: None,
            stats: Stats::default(),
            telemetry: std::sync::Arc::new(telemetry::Registry::new(true)),
            telemetry_at: 0,
            telemetry_pending_since: None,
        })
    }
}
