use super::*;
use bee_core::{
    firewall::FirewallRule,
    identity::Identity,
    management::{self as gov, Action, Effect, PERMANENT},
    membership::{Ticket, TicketClaims},
    peering::PeeringTrust,
    routing::CidrPrefix,
};

const WALL: u64 = 10_000;

struct Lab {
    gateways: [Node; 2],
    leaves: [Node; 2],
    bridges: [Bridge; 2],
    context: PeerContextId,
    _state: StateDir,
}

struct StateDir(std::path::PathBuf);
impl Drop for StateDir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

fn prefix(net: u8) -> CidrPrefix {
    CidrPrefix::new([10, net, 0, 0].into(), 24).unwrap()
}

fn seed_network(
    dir: &std::path::Path,
    net: u8,
    root: Identity,
    gateway: Identity,
    leaf: Identity,
    context: PeerContextId,
) -> (Node, Node, Identity) {
    let network = [net; 6];
    let realm = [1; 16].try_into().unwrap();
    let pool = [2; 16];
    let ids = [gateway.id(), leaf.id()];
    let mut state = gov::State::new(network, root.public(), 1).unwrap();
    let mut apply = |action| {
        let op = gov::Op::signed(
            &root,
            gov::OperationClaims {
                network,
                epoch: 1,
                author_seq: state.next_root_sequence().unwrap(),
                issued: WALL,
                expires: WALL + 3600,
                capability_proof: bee_core::management::OpId::NONE,
                parents: vec![],
            },
            action,
        )
        .unwrap();
        let commit = state.prepare(op, &root, WALL).unwrap();
        state.accept(commit).unwrap();
    };
    apply(Action::SetIpPool(gov::SetIpPool {
        pool: pool.try_into().unwrap(),
        realm,
        address: prefix(net).addr(),
        prefix_len: 24,
        kind: gov::PoolKind::Member,
        lease_secs: 3600,
    }));
    for (i, &node) in ids.iter().enumerate() {
        apply(Action::AddMember(gov::AddMember {
            group: None,
            node,
            expires: PERMANENT,
            relay: true,
            data: true,
        }));
        apply(Action::ReserveAddress(gov::ReserveAddress {
            claim: bee_core::management::AddressClaimId::new([i as u8 + 1; 32]).unwrap(),
            realm,
            pool: pool.try_into().unwrap(),
            node,
            address: [10, net, 0, if i == 0 { 1 } else { 5 }].into(),
            kind: gov::AddressClaimKind::Static,
            generation: 1,
            valid_until: PERMANENT,
        }));
        apply(Action::PutAclRule(gov::PutAclRule {
            rule: [i as u8 + 1; 16].try_into().unwrap(),
            subject: node,
            resource: gov::node_resource(&ids[1 - i]),
            effect: Effect::Allow,
            valid_until: PERMANENT,
        }));
    }
    apply(Action::PutFirewallRule(gov::PutFirewallRule {
        rule: FirewallRule {
            context: context.bytes(),
            rule: [8; 16].try_into().unwrap(),
            priority: 10,
            init_direction: if net == 1 {
                Direction::LocalToRemote
            } else {
                Direction::RemoteToLocal
            },
            src: prefix(1),
            dst: prefix(2),
            protocol: 17,
            src_ports: (0, 0),
            dst_ports: (8443, 8443),
            icmp_type: 0,
            icmp_code: 0,
            effect: Effect::Allow,
            valid_until: PERMANENT,
        },
        expected_op: bee_core::management::OpId::NONE,
    }));
    let bind = |identity: Identity, suffix| {
        let mut management = bee_local_config::management_store::Config {
            state_file: dir.join(format!("{net}-{suffix}.management")),
            governance_public: root.public(),
            realm,
            epoch: 1,
            initialize: true,
        };
        bee_local_config::management_store::initialize_rejoin(
            &management,
            network,
            identity.id(),
            state.clone(),
        )
        .unwrap();
        management.initialize = false;
        let ticket = Ticket::sign(
            TicketClaims {
                network,
                subject: identity.public(),
                revision: 1,
                not_before: WALL - 1,
                expires: PERMANENT,
                data: true,
                relay: true,
                revoked: false,
            },
            &root,
        )
        .unwrap();
        Node::bind_member(
            identity,
            crate::enrollment::Config {
                ticket,
                authorities: vec![root.public()],
                management,
                sequence_file: dir.join(format!("{net}-{suffix}.seq")),
            },
            &["127.0.0.1:0".parse().unwrap()],
            crate::Limits::default(),
            WALL,
            0,
        )
        .unwrap()
    };
    (bind(gateway, "g"), bind(leaf, "l"), root)
}

impl Lab {
    fn new() -> (Self, u64) {
        let nonce = u64::from_be_bytes(bee_core::random().unwrap());
        let dir = StateDir(std::env::temp_dir().join(format!("bee-forward-{nonce:x}")));
        std::fs::create_dir(&dir.0).unwrap();
        let [a_root, b_root, ga, gb, a, b] = std::array::from_fn(|_| Identity::generate().unwrap());
        let aid = ([1; 6], ga.id());
        let bid = ([2; 6], gb.id());
        let context = PeerContextId::derive(aid, bid).unwrap();
        let (mut ga, mut a, a_root) = seed_network(&dir.0, 1, a_root, ga, a, context);
        let (mut gb, mut b, b_root) = seed_network(&dir.0, 2, b_root, gb, b, context);
        ga.configure_peering(
            vec![crate::peering::GatewayConfig {
                trust: PeeringTrust::new(aid, bid, b_root.public()).unwrap(),
                endpoints: gb.addresses().unwrap(),
            }],
            ga.enrollment.as_ref().unwrap().own.clone(),
            &[a_root.public()],
            &dir.0,
            WALL,
            0,
        )
        .unwrap();
        gb.configure_peering(
            vec![crate::peering::GatewayConfig {
                trust: PeeringTrust::new(bid, aid, a_root.public()).unwrap(),
                endpoints: ga.addresses().unwrap(),
            }],
            gb.enrollment.as_ref().unwrap().own.clone(),
            &[b_root.public()],
            &dir.0,
            WALL,
            0,
        )
        .unwrap();
        for (gateway, leaf, net) in [(&mut ga, &mut a, 1), (&mut gb, &mut b, 2)] {
            let route = crate::peering::PeeringRoute {
                context,
                local_gateway: gateway.id(),
                export_prefixes: vec![prefix(net)],
                import_prefixes: vec![prefix(3 - net)],
            };
            gateway
                .configure_peering_routes(vec![route.clone()])
                .unwrap();
            leaf.configure_peering_routes(vec![route]).unwrap();
            leaf.add_bootstrap(
                gateway.enrollment.as_ref().unwrap().own.clone(),
                gateway.addresses().unwrap(),
                WALL,
                0,
            )
            .unwrap();
            leaf.connect_mesh(gateway.id()).unwrap();
            gateway.connect_mesh(leaf.id()).unwrap();
        }
        let mut lab = Self {
            gateways: [ga, gb],
            leaves: [a, b],
            bridges: std::array::from_fn(|_| Bridge::default()),
            context,
            _state: dir,
        };
        for now in (0..20_000).step_by(50) {
            lab.poll(now);
            if lab.gateways.iter().zip(&lab.leaves).all(|(gateway, leaf)| {
                gateway
                    .verified_gateway(context, WALL + now / 1000, now)
                    .is_some()
                    && !gateway.mesh_paths(leaf.id(), now).is_empty()
                    && !leaf.mesh_paths(gateway.id(), now).is_empty()
                    && [gateway, leaf].into_iter().all(|node| {
                        node.address_view()
                            .is_some_and(|view| view.entries.len() == 2)
                    })
            }) {
                return (lab, now);
            }
        }
        panic!("两个网关及成员会话未就绪");
    }

    fn poll(&mut self, now: u64) {
        let wall = WALL + now / 1000;
        for node in self.leaves.iter_mut().chain(&mut self.gateways) {
            node.poll(wall, now).unwrap();
        }
        for (bridge, gateway) in self.bridges.iter_mut().zip(&mut self.gateways) {
            bridge.pump(gateway, wall, now).unwrap();
        }
    }

    fn send(&mut self, side: usize, packet: &[u8], now: u64) -> Result<()> {
        self.leaves[side]
            .send_mesh(self.gateways[side].id(), ip_flow(packet)?, packet, 8, now)
            .map(|_| ())
    }

    fn receive(&mut self, side: usize, now: u64) -> Option<Received> {
        for i in 0..4 {
            self.poll(now + i);
            if let Some(received) = self.leaves[side].receive_ip() {
                return Some(received);
            }
        }
        None
    }
}

fn udp(from: u8, to: u8, ports: (u16, u16), ttl: u8, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    bytes[0] = 0x45;
    bytes[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    bytes[8] = ttl;
    bytes[9] = 17;
    bytes[12..20].copy_from_slice(&[10, from, 0, 5, 10, to, 0, 5]);
    bytes[20..22].copy_from_slice(&ports.0.to_be_bytes());
    bytes[22..24].copy_from_slice(&ports.1.to_be_bytes());
    bytes[24..26].copy_from_slice(&((len - 20) as u16).to_be_bytes());
    bytes
}

#[test]
fn peering_forwards_in_both_directions_without_a_tun() {
    let (mut lab, now) = Lab::new();
    // 两端成员的 IPv4 出口允许 1428 字节，过境网关使用较小的本机 MTU。
    let request = udp(1, 2, (30000, 8443), 8, 1428);
    assert!(
        lab.gateways
            .iter()
            .all(|gateway| gateway.transports.tun_mtu < request.len())
    );
    let reply = udp(2, 1, (8443, 30000), 8, 28);
    lab.send(1, &reply, now).unwrap();
    assert!(lab.receive(0, now).is_none());
    assert_eq!(lab.bridges[1].stats.dropped, 1);
    lab.send(0, &request, now + 10).unwrap();
    let remote = lab.receive(1, now + 10).unwrap();
    assert_eq!(remote.peer, lab.gateways[1].id());
    assert_eq!(remote.packet[8], 6);
    assert_eq!(&remote.packet[12..], &request[12..]);
    assert_eq!(tun_rs::checksum(&remote.packet[..20], 0), u16::MAX);
    lab.send(1, &reply, now + 20).unwrap();
    let local = lab.receive(0, now + 20).unwrap();
    assert_eq!(local.packet[8], 6);
    assert_eq!(&local.packet[12..], &reply[12..]);
    assert!(
        lab.bridges
            .iter()
            .all(|bridge| bridge.stats.writes == 0 && bridge.stats.sent == 2)
    );
}

#[test]
fn peering_rejects_unauthorized_shapes_and_sends_time_exceeded() {
    let (mut lab, now) = Lab::new();
    let mut outside = udp(1, 2, (30000, 8443), 8, 28);
    outside[13] = 3;
    lab.gateways[0]
        .send_peering_ip(lab.context, &outside, WALL + now / 1000, now)
        .unwrap();
    assert!(lab.receive(1, now).is_none());

    let mut forged = udp(1, 2, (30001, 8443), 8, 28);
    // 即使对端网关持合法会话，目的地址也必须有本网所有者。
    forged[19] = 99;
    lab.gateways[0]
        .send_peering_ip(lab.context, &forged, WALL + now / 1000, now + 4)
        .unwrap();
    assert!(lab.receive(1, now + 4).is_none());
    assert_eq!(lab.bridges[1].stats.dropped, 2);

    let unlisted = udp(1, 2, (30002, 8444), 8, 28);
    lab.send(0, &unlisted, now + 10).unwrap();
    assert!(lab.receive(1, now + 10).is_none());

    for (i, ttl) in [1, 2].into_iter().enumerate() {
        let tick = now + 20 + i as u64 * 10;
        let original = udp(1, 2, (30003 + i as u16, 8443), ttl, 28);
        lab.send(0, &original, tick).unwrap();
        let response = lab.receive(0, tick).expect("TTL 耗尽应沿原方向返回 ICMP");
        assert_eq!(response.packet[20], 11);
        assert_eq!(response.packet[15], 1);
        assert_eq!(response.packet[13], ttl, "ICMP 源地址是耗尽 TTL 的网关");
        assert_eq!(&response.packet[40..], &original[12..]);
        assert!(lab.leaves[1].receive_ip().is_none());
    }
    // B 网关没有投送第二个超时包，不能为其建立返回状态。
    let reply = udp(2, 1, (8443, 30004), 8, 28);
    lab.send(1, &reply, now + 40).unwrap();
    assert!(lab.receive(0, now + 40).is_none());
    assert!(lab.bridges.iter().all(|bridge| bridge.stats.writes == 0));

    let mut forged = udp(1, 2, (30000, 8443), 8, 28);
    forged[15] = 8;
    let forged = lab.send(0, &forged, now + 50);
    assert!(
        matches!(
            forged,
            Err(Error::Rpc(bee_core::RpcFailure::ManagementAddressDenied))
        ),
        "{forged:?}"
    );
}

#[test]
fn peering_mtu_requires_member_fragmentation_at_the_default_floor() {
    assert!(crate::peering::validate_forwarding_mtu(bee_platform::tun::MTU, true).is_ok());
    let mut lab = crate::autonomy::tests::Lab::new(2);
    let gateway = lab.nodes[1].id();
    let local = &mut lab.nodes[0];
    let context = PeerContextId::derive((local.trust.network, gateway), ([9; 6], [8; 32])).unwrap();
    local.session_engine.disable_fragmentation();
    assert!(matches!(
        local.configure_peering_routes(vec![crate::peering::PeeringRoute {
            context,
            local_gateway: gateway,
            export_prefixes: vec![prefix(1)],
            import_prefixes: vec![prefix(2)],
        }]),
        Err(Error::Transport(
            bee_core::TransportError::PeeringMtuUnsupported
        ))
    ));
}

#[test]
fn ipv6_hop_limit_updates_and_time_exceeded_quotes_the_original() {
    let src: std::net::Ipv6Addr = "fd01::5".parse().unwrap();
    let dst: std::net::Ipv6Addr = "fd02::5".parse().unwrap();
    let router: std::net::Ipv6Addr = "fd02::1".parse().unwrap();
    let mut packet = vec![0; bee_platform::tun::MTU];
    let len = ((packet.len() - 40) as u16).to_be_bytes();
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&len);
    packet[6..8].copy_from_slice(&[17, 2]);
    packet[8..24].copy_from_slice(&src.octets());
    packet[24..40].copy_from_slice(&dst.octets());
    packet[40..44].copy_from_slice(&[1, 2, 3, 4]);
    packet[44..46].copy_from_slice(&len);
    assert!(hop::decrement(&mut packet).unwrap());
    assert_eq!(packet[7], 1);
    assert!(!hop::decrement(&mut packet).unwrap());
    let mut error = hop::error_packet(
        hop::IcmpError::TimeExceeded,
        &packet,
        router.into(),
        src.into(),
        bee_platform::tun::MTU,
    )
    .unwrap();
    assert_eq!(error.len(), bee_platform::tun::MTU);
    assert_eq!(error[40..42], [3, 0]);
    let quote = hop::quoted_error(
        PacketView::parse(&error).unwrap(),
        &error,
        bee_platform::tun::MTU,
    )
    .unwrap();
    assert_eq!(quote, packet);
    packet.resize(1428, 0);
    packet[7] = 64;
    packet[4..6].copy_from_slice(&1388u16.to_be_bytes());
    packet[44..46].copy_from_slice(&1388u16.to_be_bytes());
    let feedback = hop::error_packet(
        hop::IcmpError::PacketTooBig,
        &packet,
        dst.into(),
        src.into(),
        bee_platform::tun::MTU,
    )
    .unwrap();
    assert_eq!(feedback[40..42], [2, 0]);
    assert_eq!(&feedback[44..48], &1280u32.to_be_bytes());
    assert_eq!(
        hop::quoted_error(
            PacketView::parse(&feedback).unwrap(),
            &feedback,
            bee_platform::tun::MTU
        )
        .unwrap(),
        packet
    );
    error[42] ^= 1;
    assert!(
        hop::quoted_error(
            PacketView::parse(&error).unwrap(),
            &error,
            bee_platform::tun::MTU,
        )
        .is_none()
    );
}

impl Bridge {
    // 测试 TUN 使用套接字对，只走实际收发逻辑，不操作宿主路由。
    pub(crate) fn test_tun_io(&mut self, node: &mut Node, clock: (u64, u64)) -> Result<()> {
        let mut local = Vec::new();
        let mut addresses = BTreeMap::new();
        for entry in node.address_view().unwrap().entries {
            if entry.node == node.id() {
                local.push(entry.address);
            }
            addresses.insert(entry.address, entry.node);
        }
        self.deliver_member(node, &local, &addresses, clock.0, clock.1);
        self.read_tun(node, &local, &addresses, clock)
    }

    pub(crate) fn test_peering_send(
        &mut self,
        node: &mut Node,
        packet: &[u8],
        clock: (u64, u64),
    ) -> Result<()> {
        self.local_peering(
            node,
            LocalIngress::Tun,
            ip_flow(packet)?,
            packet.to_vec(),
            clock,
        )
    }

    pub(crate) fn test_peering_receive(
        &mut self,
        node: &mut Node,
        clock: (u64, u64),
    ) -> Result<()> {
        let addresses = node
            .address_view()
            .unwrap()
            .entries
            .into_iter()
            .map(|e| (e.address, e.node))
            .collect();
        let received = node.receive_peering_ip(clock.0, clock.1).unwrap();
        self.remote_peering(node, received, &addresses, clock)
    }
}

#[test]
fn static_forwarding_epoch_change_invalidates_a_reply() {
    let (mut lab, now) = Lab::new();
    let node = &lab.gateways[0];
    let clock = (WALL + now / 1000, now);
    let mut session = node
        .peering_forwarding_session(lab.context, clock.0, now)
        .unwrap();
    assert_eq!(
        session.identity,
        ForwardingIdentity::Static(session.data_epoch)
    );
    let table = &mut lab.bridges[0].forwarding;
    let instant = Instant::now();
    let (ct, rules, auth) = table
        .policy(node, lab.context, session, instant, clock)
        .unwrap();
    assert!(auth.dynamic_lease.is_none());
    let request = udp(1, 2, (30000, 8443), 8, 28);
    let Verdict::Allow { change, .. } = ct.evaluate(
        lab.context.bytes(),
        PacketView::parse(&request).unwrap(),
        Direction::LocalToRemote,
        rules,
        (auth, instant),
        None,
    ) else {
        panic!("首包应允许")
    };
    change.commit();
    session.data_epoch[0] ^= 1;
    session.identity = ForwardingIdentity::Static(session.data_epoch);
    let (ct, rules, next) = table
        .policy(node, lab.context, session, instant, clock)
        .unwrap();
    assert_eq!(next.version, auth.version + 1);
    let reply = udp(2, 1, (8443, 30000), 8, 28);
    assert!(matches!(
        ct.evaluate(
            lab.context.bytes(),
            PacketView::parse(&reply).unwrap(),
            Direction::RemoteToLocal,
            rules,
            (next, instant),
            None
        ),
        Verdict::Deny(_)
    ));
}
