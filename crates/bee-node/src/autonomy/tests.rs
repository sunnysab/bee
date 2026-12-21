use super::*;
use crate::{Limits, enrollment::Config, telemetry::DropReason};
use bee_core::{identity::Identity, membership::TicketClaims};
use std::path::PathBuf;
const WALL: u64 = 1000;
#[test]
fn publishes_three_and_four_bound_endpoints_in_bind_order() {
    let binds =
        ["127.0.0.1:0", "127.0.0.2:0", "127.0.0.3:0", "[::1]:0"].map(|text| text.parse().unwrap());
    for count in 3..=4 {
        let mut lab = Lab::with_bindings(1, true, Limits::default(), |_| binds[..count].to_vec());
        let node = &mut lab.nodes[0];
        let addresses = node.addresses().unwrap();
        assert_eq!(addresses.len(), count);
        for (bound, requested) in addresses.iter().zip(binds) {
            assert_eq!(bound.ip(), requested.ip());
            assert_ne!(bound.port(), 0);
        }
        node.autonomy_tick(WALL, 0).unwrap();
        let record = node
            .enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .topology
            .node_record(&node.id(), WALL, 0)
            .expect("signed local record");
        let Body::Node { endpoints, .. } = &record.body else {
            unreachable!()
        };
        assert_eq!(
            *endpoints,
            addresses
                .into_iter()
                .map(|address| endpoint_hint(address, 1))
                .collect::<Vec<_>>()
        );
    }
}

#[test]
fn four_binds_leave_signed_slots_for_external_observations() {
    let bound = ["127.0.0.1:1", "127.0.0.2:2", "127.0.0.3:3", "[::1]:4"]
        .map(|address| address.parse().unwrap());
    let [stun, mapped, reflected, extra] = [
        "198.51.100.1:1",
        "198.51.100.2:2",
        "198.51.100.3:3",
        "198.51.100.4:4",
    ]
    .map(|address| address.parse().unwrap());
    let mut endpoints = bound_endpoint_hints(bound);
    append_observed_hints(
        &mut endpoints,
        [stun, extra].into_iter(),
        Some(mapped),
        [reflected].into_iter(),
    );
    assert_eq!(
        endpoints,
        vec![
            endpoint_hint(bound[3], 1),
            endpoint_hint(stun, 0),
            endpoint_hint(mapped, 0),
            endpoint_hint(reflected, 0),
        ]
    );
}

#[test]
fn bind_rejects_duplicate_socket_addresses_before_opening_any() {
    for text in ["127.0.0.1:0", "127.0.0.1:47817", "[::1]:47817"] {
        let address = text.parse().unwrap();
        let identity = Identity::generate().unwrap();
        let mut trust = bee_core::identity::Trust::new([1; 6]);
        trust.add(identity.public(), true, true);
        assert!(matches!(
            Node::bind(identity, trust, &[address; 2]),
            Err(Error::Invalid("BAD_BIND_ADDRESSES"))
        ));
    }
}

#[test]
fn publishes_distinct_live_stun_observations_from_both_bound_sockets() {
    use bee_wire::stun::binding_success;
    let mut lab = Lab::with_bindings(1, true, Limits::default(), |_| {
        ["127.0.0.1:0", "127.0.0.2:0"]
            .map(|a| a.parse().unwrap())
            .to_vec()
    });
    let node = &mut lab.nodes[0];
    let bound = node.addresses().unwrap();
    let mapped = ["192.0.2.1:40101", "192.0.2.2:40102"].map(|a| a.parse().unwrap());
    let mut servers = Vec::new();
    for (socket, external, now) in [(0, bound[0], 0), (0, mapped[0], 0), (1, mapped[1], 1)] {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = server.local_addr().unwrap();
        let tx = node.begin_stun(socket, address, now).unwrap();
        node.stun_at(socket, address, &binding_success(&tx, external), now)
            .unwrap()
            .unwrap();
        servers.push(server);
    }
    let expected: Vec<_> = bound
        .iter()
        .map(|&address| endpoint_hint(address, 1))
        .chain(mapped.map(|address| endpoint_hint(address, 0)))
        .collect();
    assert_eq!(node.local_node_endpoints(1).unwrap(), expected);
    let after_expiry = node.local_node_endpoints(30_000).unwrap();
    assert_eq!(after_expiry.len(), 3);
    assert_eq!(after_expiry[2].address, mapped[1]);
    assert_eq!(node.local_node_endpoints(30_001).unwrap().len(), 2);
    #[cfg(target_os = "linux")]
    {
        let server = servers[1].local_addr().unwrap();
        let tx = node.begin_stun(0, server, 30_002).unwrap();
        node.stun_at(0, server, &binding_success(&tx, mapped[0]), 30_002)
            .unwrap()
            .unwrap();
        assert_eq!(node.local_node_endpoints(30_002).unwrap(), expected[..3]);
        let binds = [mapped[0], bound[1]];
        assert!(
            node.transports
                .refresh_udp_links(&Vec::new(), &binds, &[None, None], 30_003)
        );
        assert_eq!(node.local_node_endpoints(30_003).unwrap(), expected[1..2]);
        assert!(
            node.transports
                .refresh_udp_links(&Vec::new(), &bound, &[None, None], 30_004)
        );
        assert!(node.transports.udp_available(0));
        assert!(node.transports.udp_recovering(0, 30_004));
        assert!(!node.transports.udp_recovering(1, 30_004));
        assert!(!node.transports.udp_recovering(0, 32_004));
        assert_eq!(node.local_node_endpoints(30_004).unwrap(), expected[..2]);
    }
}

#[test]
fn cross_link_receive_and_local_withdrawal() {
    let mut lab = Lab::new(1);
    let node = &mut lab.nodes[0];
    let remote = Identity::generate().unwrap();
    let session = CrossLinkSession {
        local: node.id(),
        peer: remote.id(),
        peer_network: [8; 6],
        local_boot: node.enrollment.as_ref().unwrap().autonomy.boot,
        peer_boot: [2; 16],
        peering: [3; 16],
        transport: TransportKind::Udp4,
        proof: [4; 32],
        expires: WALL + 30,
        deadline: 30_000,
    };
    let record = |identity: &Identity, network, peer_network, neighbor, boot, peer_boot| {
        Record::sign(
            Body::CrossLink {
                peer_network,
                neighbor,
                boot,
                peer_boot,
                proof: session.proof,
                up: true,
                transport: session.transport,
                cost: 105,
                peering: session.peering,
            },
            identity,
            network,
            1,
            WALL,
            WALL + 30,
        )
        .unwrap()
    };
    let local = record(
        &node.identity,
        [7; 6],
        session.peer_network,
        session.peer,
        session.local_boot,
        session.peer_boot,
    );
    let incoming = record(
        &remote,
        session.peer_network,
        [7; 6],
        session.local,
        session.peer_boot,
        session.local_boot,
    );
    assert!(
        node.receive_cross_link(&session, &local.encode().unwrap(), WALL, 0)
            .is_err()
    );
    let mut wrong_boot = session;
    wrong_boot.local_boot = [9; 16];
    assert!(
        node.receive_cross_link(&wrong_boot, &incoming.encode().unwrap(), WALL, 0)
            .is_err()
    );
    node.receive_cross_link(&session, &incoming.encode().unwrap(), WALL, 0)
        .unwrap();
    let topology = &mut node.enrollment.as_mut().unwrap().autonomy.topology;
    topology
        .insert_cross_link(local.clone(), &session, WALL, 0)
        .unwrap();
    assert_eq!(topology.cross_adjacency(WALL, 0).edges.len(), 1);
    assert!(matches!(
        node.publish_cross_link_down(&session, WALL, 0),
        Err(Error::Rpc(RpcFailure::PeeringNotReady))
    ));
    assert_eq!(
        node.enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .topology
            .cross_adjacency(WALL, 0)
            .edges
            .len(),
        1
    );
    node.withdraw_topology(session.local);
    let state = &mut node.enrollment.as_mut().unwrap().autonomy;
    assert!(state.cross_links.is_empty());
    assert!(state.topology.cross_adjacency(WALL, 0).edges.is_empty());
    assert!(
        !state
            .topology
            .insert_cross_link(local, &session, WALL, 0)
            .unwrap()
    );
}

#[test]
fn cross_link_flood_reaches_member_without_peering_session() {
    let mut lab = Lab::new(2);
    lab.pump(0, 5000);
    let remote = Identity::generate().unwrap();
    let gateway = &mut lab.nodes[0];
    let session = CrossLinkSession {
        local: gateway.id(),
        peer: remote.id(),
        peer_network: [8; 6],
        local_boot: gateway.enrollment.as_ref().unwrap().autonomy.boot,
        peer_boot: [2; 16],
        peering: [3; 16],
        transport: TransportKind::Udp4,
        proof: [4; 32],
        expires: WALL + 30,
        deadline: 30_000,
    };
    let incoming = Record::sign(
        Body::CrossLink {
            peer_network: [7; 6],
            neighbor: gateway.id(),
            boot: session.peer_boot,
            peer_boot: session.local_boot,
            proof: session.proof,
            up: true,
            transport: session.transport,
            cost: 105,
            peering: session.peering,
        },
        &remote,
        session.peer_network,
        1,
        WALL + 5,
        WALL + 25,
    )
    .unwrap();
    gateway
        .receive_cross_link(&session, &incoming.encode().unwrap(), WALL + 5, 5000)
        .unwrap();
    // 本测试没有真实 peering 会话，单播失败，但签名记录仍进入本网泛洪。
    assert!(
        gateway
            .publish_cross_link(&session, true, WALL + 5, 5000)
            .is_err()
    );
    assert_eq!(
        gateway
            .enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .queue
            .iter()
            .filter(|f| matches!(f.key, Key::CrossLink(..)))
            .count(),
        2
    );
    lab.pump(5025, 6000);
    let state = &lab.nodes[1].enrollment.as_ref().unwrap();
    assert_eq!(
        state
            .autonomy
            .topology
            .cross_adjacency(WALL + 6, 6000)
            .edges
            .len(),
        1
    );
    assert!(state.members.get(&remote.id(), WALL + 6, 6000).is_err());
    assert!(
        !state
            .autonomy
            .topology
            .snapshot(&state.members, WALL + 6, 6000)
            .nodes
            .contains_key(&remote.id())
    );
}

#[test]
fn link_cost_changes_publish_once_and_retry_after_failure() {
    let mut lab = Lab::new(2);
    lab.pump(0, 5000);
    let peer = lab.nodes[1].id();
    let node = &mut lab.nodes[0];
    let wall = WALL + 5;
    let now = 5000;
    let endpoint = node.ready_data_endpoint(peer, now, Some(false)).unwrap();
    let key = (peer, endpoint.kind());
    assert!(
        node.enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .links
            .contains_key(&key)
    );
    node.enrollment.as_mut().unwrap().autonomy.queue.clear();
    node.transports
        .neighbors
        .get_mut(&peer)
        .unwrap()
        .probes
        .entry(endpoint)
        .or_default()
        .rtt_us = Some(500_001);
    node.publish_links(false, wall, now).unwrap();
    let state = &node.enrollment.as_ref().unwrap().autonomy;
    assert_eq!(state.links[&key].2, 506);
    let record = Record::decode(
        &state
            .queue
            .iter()
            .find(|f| f.key == Key::Link(node.id(), peer, key.1))
            .unwrap()
            .bytes,
    )
    .unwrap();
    assert!(matches!(record.body, Body::Link { cost: 506, .. }));

    node.transports
        .neighbors
        .get_mut(&peer)
        .unwrap()
        .probes
        .get_mut(&endpoint)
        .unwrap()
        .rtt_us = Some(500_999);
    node.publish_links(false, wall, now).unwrap();
    let state = &node.enrollment.as_ref().unwrap().autonomy;
    let unchanged = Record::decode(
        &state
            .queue
            .iter()
            .find(|f| f.key == Key::Link(node.id(), peer, key.1))
            .unwrap()
            .bytes,
    )
    .unwrap();
    assert_eq!(unchanged.sequence, record.sequence);

    node.transports
        .neighbors
        .get_mut(&peer)
        .unwrap()
        .probes
        .get_mut(&endpoint)
        .unwrap()
        .rtt_us = Some(700_000);
    let expires = node.enrollment.as_ref().unwrap().own.claims.expires;
    node.enrollment.as_mut().unwrap().own.claims.expires = wall;
    assert!(node.publish_links(false, wall, now).is_err());
    assert_eq!(
        node.enrollment.as_ref().unwrap().autonomy.links[&key].2,
        506
    );
    node.enrollment.as_mut().unwrap().own.claims.expires = expires;
    node.publish_links(false, wall, now).unwrap();
    assert_eq!(
        node.enrollment.as_ref().unwrap().autonomy.links[&key].2,
        705
    );
}

#[test]
fn bound_hints_skip_wildcards_and_duplicates_and_keep_both_families() {
    let addresses = [
        "0.0.0.0:1",
        "127.0.0.1:1",
        "127.0.0.1:1",
        "127.0.0.1:2",
        "127.0.0.2:1",
        "127.0.0.3:1",
        "[::]:1",
        "[::1]:1",
    ]
    .map(|text| text.parse().unwrap());
    let hints = bound_endpoint_hints(addresses);
    assert_eq!(
        hints.iter().map(|hint| hint.address).collect::<Vec<_>>(),
        [addresses[1], addresses[3], addresses[4], addresses[7]]
    );
}

pub(crate) struct Lab {
    pub(crate) nodes: Vec<Node>,
    pub(crate) root: Identity,
    pub(crate) dir: PathBuf,
}
impl Drop for Lab {
    fn drop(&mut self) {
        self.nodes.clear();
        std::fs::remove_dir_all(&self.dir).unwrap();
    }
}
impl Lab {
    pub(crate) fn new(count: usize) -> Self {
        Self::with_relay_data(count, true)
    }
    pub(crate) fn with_relay_data(count: usize, relay_data: bool) -> Self {
        Self::with_families(count, relay_data, false)
    }
    pub(crate) fn dual(count: usize) -> Self {
        Self::with_families(count, true, true)
    }
    pub(crate) fn with_management(
        count: usize,
        seed: bool,
        limits: Limits,
        config: impl Fn(usize, &std::path::Path) -> bee_local_config::management_store::Config,
    ) -> Self {
        Self::with_prepared_management(count, seed, limits, |_, identities, dir| {
            (0..identities.len()).map(|i| config(i, dir)).collect()
        })
    }

    pub(crate) fn with_prepared_management(
        count: usize,
        seed: bool,
        limits: Limits,
        prepare: impl FnOnce(
            &Identity,
            &[Identity],
            &std::path::Path,
        ) -> Vec<bee_local_config::management_store::Config>,
    ) -> Self {
        Self::with_prepared_bindings(
            (0..count).map(|_| Identity::generate().unwrap()).collect(),
            seed,
            limits,
            |_| vec!["127.0.0.1:0".parse().unwrap()],
            prepare,
        )
    }

    pub(crate) fn with_limits(count: usize, relay_data: bool, limits: Limits) -> Self {
        Self::with_families_and_limits(count, relay_data, false, limits)
    }
    fn with_families(count: usize, relay_data: bool, dual: bool) -> Self {
        Self::with_families_and_limits(count, relay_data, dual, Limits::default())
    }
    fn with_families_and_limits(
        count: usize,
        relay_data: bool,
        dual: bool,
        limits: Limits,
    ) -> Self {
        let addresses = if dual {
            vec!["127.0.0.1:0".parse().unwrap(), "[::1]:0".parse().unwrap()]
        } else {
            vec!["127.0.0.1:0".parse().unwrap()]
        };
        Self::with_bindings(count, relay_data, limits, |_| addresses.clone())
    }

    pub(crate) fn with_bindings(
        count: usize,
        relay_data: bool,
        limits: Limits,
        addresses: impl Fn(usize) -> Vec<SocketAddr>,
    ) -> Self {
        Self::with_identities_and_bindings(
            (0..count).map(|_| Identity::generate().unwrap()),
            relay_data,
            limits,
            addresses,
        )
    }

    pub(super) fn with_identities_and_bindings(
        identities: impl IntoIterator<Item = Identity>,
        relay_data: bool,
        limits: Limits,
        addresses: impl Fn(usize) -> Vec<SocketAddr>,
    ) -> Self {
        Self::with_prepared_bindings(
            identities.into_iter().collect(),
            relay_data,
            limits,
            addresses,
            |root, identities, dir| {
                let state = Self::management_state(root, identities, relay_data, []);
                Self::management_configs(root, identities, dir, &state)
            },
        )
    }

    pub(crate) fn management_state(
        root: &Identity,
        identities: &[Identity],
        relay_data: bool,
        extra: impl IntoIterator<Item = bee_core::management::Action>,
    ) -> bee_core::management::State {
        use bee_core::management::{self as gov, Action, Op, OperationClaims, PERMANENT, State};
        let mut state = State::new([7; 6], root.public(), 1).unwrap();
        let mut apply = |action| {
            let op = Op::signed(
                root,
                OperationClaims {
                    network: [7; 6],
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
            let commit = state.prepare(op, root, WALL).unwrap();
            state.accept(commit).unwrap();
        };
        for (pool, address, prefix_len) in
            [([0xa1; 16], "10.0.0.0", 24), ([0xa2; 16], "fd00::", 64)]
        {
            apply(Action::SetIpPool(gov::SetIpPool {
                pool: pool.try_into().unwrap(),
                realm: [1; 16].try_into().unwrap(),
                address: address.parse().unwrap(),
                prefix_len,
                kind: gov::PoolKind::Member,
                lease_secs: 3600,
            }));
        }
        for (i, identity) in identities.iter().enumerate() {
            apply(Action::AddMember(gov::AddMember {
                group: None,
                node: identity.id(),
                expires: PERMANENT,
                relay: true,
                data: i != 0 || relay_data,
            }));
            apply(Action::SetConnectivityPolicy(gov::SetConnectivityPolicy {
                node: identity.id(),
                mapping_allow: true,
                dht_allow: gov::DhtMode::Announce,
            }));
            apply(Action::GrantCapability(gov::GrantCapability {
                subject: gov::principal_id(&identity.public()),
                mask: gov::PUBLISH_SERVICES | gov::MANAGE_ACL | gov::ALLOCATE_ADDRESSES,
                scope: gov::Scope::Network,
                not_before: WALL,
                expires: PERMANENT,
            }));
            for (j, peer) in identities.iter().enumerate() {
                let mut rule = [0; 16];
                rule[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
                rule[8..].copy_from_slice(&(j as u64 + 1).to_be_bytes());
                apply(Action::PutAclRule(gov::PutAclRule {
                    rule: rule.try_into().unwrap(),
                    subject: identity.id(),
                    resource: gov::node_resource(&peer.id()),
                    effect: gov::Effect::Allow,
                    valid_until: PERMANENT,
                }));
            }
            for (family, pool, address) in [
                (4, [0xa1; 16], format!("10.0.0.{}", i + 1)),
                (6, [0xa2; 16], format!("fd00::{:x}", i + 1)),
            ] {
                let mut claim = [family; 32];
                claim[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
                apply(Action::ReserveAddress(gov::ReserveAddress {
                    claim: gov::AddressClaimId::new(claim).unwrap(),
                    realm: [1; 16].try_into().unwrap(),
                    pool: pool.try_into().unwrap(),
                    node: identity.id(),
                    address: address.parse().unwrap(),
                    kind: gov::AddressClaimKind::Static,
                    generation: 1,
                    valid_until: PERMANENT,
                }));
            }
        }
        for action in extra {
            apply(action);
        }
        state
    }

    pub(crate) fn management_configs(
        root: &Identity,
        identities: &[Identity],
        dir: &std::path::Path,
        state: &bee_core::management::State,
    ) -> Vec<bee_local_config::management_store::Config> {
        identities
            .iter()
            .enumerate()
            .map(|(i, identity)| {
                let mut config = bee_local_config::management_store::Config {
                    state_file: dir.join(format!("{i}.management")),
                    governance_public: root.public(),
                    epoch: 1,
                    realm: [1; 16].try_into().unwrap(),
                    initialize: true,
                };
                bee_local_config::management_store::initialize_rejoin(
                    &config,
                    [7; 6],
                    identity.id(),
                    state.clone(),
                )
                .unwrap();
                config.initialize = false;
                config
            })
            .collect()
    }

    fn with_prepared_bindings(
        identities: Vec<Identity>,
        relay_data: bool,
        limits: Limits,
        addresses: impl Fn(usize) -> Vec<SocketAddr>,
        prepare: impl FnOnce(
            &Identity,
            &[Identity],
            &std::path::Path,
        ) -> Vec<bee_local_config::management_store::Config>,
    ) -> Self {
        let root = Identity::generate().unwrap();
        let n = u64::from_be_bytes(bee_core::random().unwrap());
        let dir = std::env::temp_dir().join(format!("bee-live-{}-{n:x}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let configs = prepare(&root, &identities, &dir);
        assert_eq!(configs.len(), identities.len());
        let mut nodes = Vec::new();
        for (i, (identity, management)) in identities.into_iter().zip(configs).enumerate() {
            let mut ticket = grant(&root, identity.public(), 1, false);
            if i == 0 && !relay_data {
                let mut claims = ticket.claims;
                claims.data = false;
                ticket = Ticket::sign(claims, &root).unwrap();
            }
            nodes.push(
                Node::bind_member(
                    identity,
                    Config {
                        ticket,
                        authorities: vec![root.public()],
                        sequence_file: dir.join(i.to_string()),
                        management,
                    },
                    &addresses(i),
                    limits.clone(),
                    WALL,
                    0,
                )
                .unwrap(),
            );
        }
        let rt = nodes[0].enrollment.as_ref().unwrap().own.clone();
        let addr = nodes[0].addresses().unwrap();
        for node in &mut nodes[1..] {
            let local = node.addresses().unwrap();
            let shared = addr
                .iter()
                .copied()
                .filter(|address| local.iter().any(|own| own.is_ipv6() == address.is_ipv6()))
                .collect();
            node.add_bootstrap(rt.clone(), shared, WALL, 0).unwrap();
        }
        Self { nodes, root, dir }
    }
    pub(crate) fn ipv4(source: usize, target: usize, payload: &[u8]) -> Vec<u8> {
        // These are the per-member static reservations signed by management_state.
        let mut packet = crate::experiment::ipv4(payload);
        packet[15] = u8::try_from(source + 1).unwrap();
        packet[19] = u8::try_from(target + 1).unwrap();
        packet[10..12].fill(0);
        let mut sum: u32 = packet[..20]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|word| u32::from(u16::from_be_bytes(*word)))
            .sum();
        while sum > u32::from(u16::MAX) {
            sum = (sum & u32::from(u16::MAX)) + (sum >> 16);
        }
        packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        packet
    }

    pub(crate) fn pump(&mut self, start: u64, end: u64) {
        fn socket_pending(node: &Node) -> bool {
            !node.transports.tcp_only
                && node.transports.sockets.iter().any(|socket| {
                    loop {
                        match socket.peek_from(&mut [0; 1]) {
                            Ok(_) => break true,
                            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                                break false;
                            }
                            // Peeking clears the ICMP error; data can still be queued behind it.
                            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                            }
                            Err(error) => panic!("lab socket peek: {error}"),
                        }
                    }
                })
        }

        let started = std::time::Instant::now();
        // This is a fixture wall-clock safeguard, not a protocol timing bound.
        let deadline = started + std::time::Duration::from_secs(30);
        let mut ticks = 0usize;
        let mut rounds = 0usize;
        for now in (start..=end).step_by(25) {
            ticks += 1;
            loop {
                rounds += 1;
                let mut worked = false;
                for index in 0..self.nodes.len() {
                    let n = &mut self.nodes[index];
                    let pending = socket_pending(n);
                    let before = (
                        n.stats.udp_sent_frames,
                        n.stats.tcp_sent_frames,
                        n.stats.tcp_received_frames,
                        n.stats.stun_requests,
                    );
                    n.poll(WALL + now / 1000, now).unwrap();
                    worked |= pending
                        || before
                            != (
                                n.stats.udp_sent_frames,
                                n.stats.tcp_sent_frames,
                                n.stats.tcp_received_frames,
                                n.stats.stun_requests,
                            );
                    if n.service_pending() {
                        worked = true;
                        let result = crate::runtime::handle().block_on(async {
                            tokio::time::timeout_at(
                                tokio::time::Instant::from_std(deadline),
                                n.flush_service(),
                            )
                            .await
                        });
                        if let Ok(result) = result {
                            result.unwrap();
                        }
                    }
                    // Drain signed management/IPAM publication just like service commits;
                    // otherwise the next simulated tick can race the real disk worker.
                    while self.nodes[index].management_pending()
                        && std::time::Instant::now() < deadline
                    {
                        worked = true;
                        std::thread::sleep(std::time::Duration::from_millis(1));
                        self.nodes[index]
                            .management_tick(WALL + now / 1000, now)
                            .unwrap();
                    }
                    if std::time::Instant::now() >= deadline {
                        break;
                    }
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "lab pump stalled at simulated {now}ms after {:?}; nodes \
                     (index, service_pending, management_pending, socket_pending, stats): {:?}",
                    started.elapsed(),
                    self.nodes
                        .iter()
                        .enumerate()
                        .map(|(index, node)| (
                            index,
                            node.service_pending(),
                            node.management_pending(),
                            socket_pending(node),
                            &node.stats,
                        ))
                        .collect::<Vec<_>>()
                );
                if !worked
                    && !self.nodes.iter().any(|node| {
                        node.service_pending() || node.management_pending() || socket_pending(node)
                    })
                {
                    break;
                }
            }
        }
        let elapsed = started.elapsed();
        if elapsed > std::time::Duration::from_secs(15) {
            eprintln!(
                "lab pump {start}..={end}: elapsed {elapsed:?}, ticks {ticks}, rounds {rounds}, wall limit 30s"
            );
        }
    }
}
fn grant(root: &Identity, subject: [u8; 32], revision: u64, revoked: bool) -> Ticket {
    Ticket::sign(
        TicketClaims {
            network: [7; 6],
            subject,
            revision,
            not_before: WALL,
            expires: WALL + 3600,
            relay: !revoked,
            data: !revoked,
            revoked,
        },
        root,
    )
    .unwrap()
}
#[test]
fn non_expiring_ticket_flood_keeps_a_bounded_queue_without_deadline_overflow() {
    let mut lab = Lab::new(2);
    lab.pump(0, 1000);
    let peer = lab.nodes[1].id();
    let node = &mut lab.nodes[0];
    node.enrollment.as_mut().unwrap().autonomy.queue.clear();
    node.flood(
        Key::Ticket(peer),
        vec![1],
        u64::MAX,
        FloodSource::Local,
        WALL + 1,
        1000,
    );
    let queue = &node.enrollment.as_ref().unwrap().autonomy.queue;
    assert_eq!(queue.len(), 1);
    assert_eq!(queue[0].deadline, u64::MAX);
    node.flood(
        Key::Ticket(peer),
        vec![2],
        u64::MAX,
        FloodSource::Local,
        WALL + 1,
        1000,
    );
    let queue = &node.enrollment.as_ref().unwrap().autonomy.queue;
    assert_eq!(queue.len(), 1);
    assert_eq!(queue[0].bytes, [2]);
    assert_eq!(queue[0].deadline, u64::MAX);
}

#[test]
fn new_signed_announcement_overtakes_cached_repairs_without_more_gossip_slots() {
    let mut lab = Lab::new(4);
    lab.pump(0, 5000);
    let tickets: Vec<_> = lab
        .nodes
        .iter()
        .map(|node| node.enrollment.as_ref().unwrap().own.clone())
        .collect();
    let mut nodes = lab.nodes.iter_mut();
    let relay = nodes.next().unwrap();
    let subject = nodes.next().unwrap();
    let recipients: Vec<_> = nodes.collect();
    let now = 5000;
    let wall = WALL + now / 1000;
    let id = subject.id();
    assert_eq!(relay.session_engine.hop_preferred.len(), 3);
    let state = &mut relay.enrollment.as_mut().unwrap().autonomy;
    state.next_publish = now + 10_000;
    state.next_entropy = now;
    state.ticket_cursor = 0;
    state.queue.clear();
    for ticket in tickets {
        state.restore_authority(ticket).unwrap();
    }
    state.output = Bucket::new(2, 2);
    assert!(state.output.take(2, now));
    for tick in [5000, 5100, 5200] {
        relay.autonomy_tick(wall, tick).unwrap();
    }
    let state = &mut relay.enrollment.as_mut().unwrap().autonomy;
    assert!(state.queue.len() >= 3);
    state.next_entropy = now + 10_000;
    let before = state.sent;
    let previous = state.topology.node_record(&id, wall, now).unwrap();
    let sequence = previous.sequence + 1;
    let bytes = Record::sign(
        previous.body.clone(),
        &subject.identity,
        subject.trust.network,
        sequence,
        wall,
        wall + 30,
    )
    .unwrap()
    .encode()
    .unwrap();
    relay.receive_autonomy(id, &bytes, wall, 5300).unwrap();
    for tick in [5500, 6000, 6500, 7000] {
        relay.autonomy_tick(WALL + tick / 1000, tick).unwrap();
    }
    let relay_state = &relay.enrollment.as_ref().unwrap().autonomy;
    assert_eq!(relay_state.sent - before, 4);
    for recipient in recipients {
        recipient.poll(WALL + 7, 7000).unwrap();
        let observed = recipient
            .enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .topology
            .node_record(&id, WALL + 7, 7000)
            .unwrap()
            .sequence;
        assert_eq!(
            observed, sequence,
            "latest signed announcement missed a recipient"
        );
        let sent = relay
            .node_gossip_events()
            .find(|event| {
                event.stage == "udp_sent"
                    && event.neighbor == recipient.id()
                    && event.origin == id
                    && event.sequence == sequence
            })
            .expect("sent signed Node announcement");
        let mut events = recipient.node_gossip_events();
        assert!(events.any(|event| {
            event.stage == "received"
                && event.neighbor == relay.id()
                && event.origin == id
                && event.sequence == sequence
                && event.message_id == sent.message_id
                && event.error.is_none()
        }));
        assert!(recipient.node_gossip_events().count() <= NODE_GOSSIP_HISTORY);
    }
}

#[test]
fn refreshing_local_announcement_does_not_starve_pending_neighbors() {
    let mut lab = Lab::new(4);
    lab.pump(0, 5000);
    let (relay, recipients) = lab.nodes.split_first_mut().unwrap();
    let own = relay.id();
    assert_eq!(relay.gossip_peers(5000).len(), 3);
    let state = &mut relay.enrollment.as_mut().unwrap().autonomy;
    state.queue.clear();
    state.next_publish = 10_000;
    state.next_entropy = 10_000;
    state.output = Bucket::new(64, 64);
    let before = state.sent;
    let advertised = state.topology.node_record(&own, WALL + 5, 5000).unwrap();
    let original = advertised.sequence;
    let body = advertised.body.clone();
    let first = recipients[0].id();
    let second = recipients[1].id();
    for peer in [first, first, second] {
        relay.announce_to_neighbor(peer, WALL + 5, 5000);
    }
    assert_eq!(
        relay
            .local_node_gossip_pending()
            .copied()
            .collect::<Vec<_>>(),
        [first, second]
    );
    for now in [5000, 6000, 7000] {
        let wall = WALL + now / 1000;
        relay.publish_record(body.clone(), wall, now).unwrap();
        relay.autonomy_tick(wall, now).unwrap();
    }
    // Repairs share the budget, so only the lower bound is deterministic here.
    assert!(relay.enrollment.as_ref().unwrap().autonomy.sent >= before + 3);
    for node in recipients {
        node.poll(WALL + 7, 7000).unwrap();
        assert!(
            node.node_gossip_events().any(|event| {
                event.stage == "received"
                    && event.origin == own
                    && event.sequence > original
                    && event.error.is_none()
            }),
            "neighbor {:?} missed every newly signed version",
            node.id()
        );
    }
}

#[test]
fn refreshing_a_signed_link_does_not_starve_pending_neighbors() {
    let mut lab = Lab::new(4);
    lab.pump(0, 5000);
    let (origin, recipients) = lab.nodes.split_first_mut().unwrap();
    let id = origin.id();
    let targets = origin.gossip_peers(5000);
    assert_eq!(targets.len(), 3);
    let state = &mut origin.enrollment.as_mut().unwrap().autonomy;
    let prior = state
        .topology
        .records(WALL + 5, 5000)
        .into_iter()
        .find(|record| record.id() == id && matches!(record.body, Body::Link { up: true, .. }))
        .expect("authenticated link");
    let key = record_key(&prior);
    state.queue.clear();
    state.next_publish = 10_000;
    state.next_entropy = 10_000;
    state.output = Bucket::new(1, 1);
    let before = state.sent;
    for (now, target) in [5000, 6000, 7000].into_iter().zip(targets) {
        let wall = WALL + now / 1000;
        origin
            .publish_record(prior.body.clone(), wall, now)
            .unwrap();
        let state = &origin.enrollment.as_ref().unwrap().autonomy;
        assert_eq!(state.queue.len(), 1);
        assert!(state.queue[0].key == key);
        assert_eq!(state.queue[0].targets.front(), Some(&target));
        origin.autonomy_tick(wall, now).unwrap();
    }
    assert_eq!(
        origin.enrollment.as_ref().unwrap().autonomy.sent,
        before + 3
    );
    for recipient in recipients {
        recipient.poll(WALL + 7, 7000).unwrap();
        assert!(
            recipient
                .enrollment
                .as_ref()
                .unwrap()
                .autonomy
                .topology
                .records(WALL + 7, 7000)
                .iter()
                .any(|record| record_key(record) == key && record.sequence > prior.sequence),
            "neighbor {:?} missed every refreshed link record",
            recipient.id()
        );
    }
}

#[test]
fn replacing_a_forwarded_announcement_keeps_pending_recipients_first() {
    let mut lab = Lab::new(4);
    lab.pump(0, 5000);
    let [relay, origin, first, second] = lab.nodes.as_mut_slice() else {
        unreachable!();
    };
    let peer = origin.id();
    assert_eq!(relay.gossip_peers(5000).len(), 3);
    let state = &mut relay.enrollment.as_mut().unwrap().autonomy;
    state.queue.clear();
    state.next_publish = 10_000;
    state.next_entropy = 10_000;
    state.output = Bucket::new(1, 1);
    let before = state.sent;
    let old = state.topology.node_record(&peer, WALL + 5, 5000).unwrap();
    let (sequence, body) = (old.sequence, old.body.clone());
    for (increment, now) in [(1, 5000), (2, 6000)] {
        let wall = WALL + now / 1000;
        let bytes = Record::sign(
            body.clone(),
            &origin.identity,
            origin.trust.network,
            sequence + increment,
            wall,
            wall + 30,
        )
        .unwrap()
        .encode()
        .unwrap();
        relay.receive_autonomy(peer, &bytes, wall, now).unwrap();
        relay.autonomy_tick(wall, now).unwrap();
    }
    assert_eq!(relay.enrollment.as_ref().unwrap().autonomy.sent, before + 2);
    for recipient in [first, second] {
        recipient.poll(WALL + 6, 6000).unwrap();
        assert!(
            recipient.node_gossip_events().any(|event| {
                event.stage == "received"
                    && event.origin == peer
                    && event.neighbor == relay.id()
                    && event.sequence > sequence
                    && event.error.is_none()
            }),
            "neighbor {:?} missed both forwarded versions",
            recipient.id()
        );
    }
}

#[test]
fn restarted_peer_uses_one_link_slot_for_its_authenticated_link() {
    let mut lab = Lab::new(3);
    lab.pump(0, 5000);
    let [home, peer, other] = lab.nodes.as_mut_slice() else {
        unreachable!();
    };
    let (wall, now) = (WALL + 5, 5000);
    let ticket = other.enrollment.as_ref().unwrap().own.clone();
    let (own, peer, other) = (home.id(), peer.id(), other.id());
    let epoch = home.neighbor_epoch(peer).unwrap();
    let direct = Key::Link(own, peer, TransportKind::Udp4);
    let repair = Key::Link(other, own, TransportKind::Udp4);
    let s = &mut home.enrollment.as_mut().unwrap().autonomy;
    let records = s.topology.records(wall, now);
    s.queue.clear();
    s.next_publish = 20_000;
    s.next_entropy = 20_000;
    s.output = Bucket::new(2, 2);
    assert!(s.output.take(2, now));
    s.prefer_repair = true;
    let before = s.sent;
    s.links.get_mut(&(peer, TransportKind::Udp4)).unwrap().0[0] ^= 1;
    let record = records.iter().find(|r| record_key(r) == repair).unwrap();
    home.flood(
        repair.clone(),
        record.encode().unwrap(),
        record.expires,
        FloodSource::Repair,
        wall,
        now,
    );
    home.publish_links(false, wall, now).unwrap();
    let state = &home.enrollment.as_ref().unwrap().autonomy;
    assert_eq!(
        state.first_links.get(&(peer, TransportKind::Udp4)),
        Some(&epoch)
    );
    home.flood(
        Key::Ticket(other),
        ticket.encode().unwrap(),
        ticket.claims.expires,
        FloodSource::Repair,
        wall,
        now,
    );
    assert!(
        home.first_link_slot(2, own, now).is_none(),
        "must not borrow a ticket slot"
    );
    home.autonomy_tick(wall, 5500).unwrap();
    let state = &home.enrollment.as_ref().unwrap().autonomy;
    assert_eq!(state.sent, before + 1);
    assert!(!state.prefer_first_link && !state.prefer_repair);
    assert!(state.first_links.is_empty());
    assert_eq!(
        state
            .queue
            .iter()
            .find(|f| f.key == direct)
            .unwrap()
            .targets,
        [other]
    );
    assert_eq!(
        state
            .queue
            .iter()
            .find(|f| f.key == repair)
            .unwrap()
            .targets,
        [peer]
    );
}

#[test]
fn topology_repair_sends_to_neighbors_other_than_the_author() {
    let mut lab = Lab::new(3);
    lab.pump(0, 5000);
    let [home, author, recipient] = lab.nodes.as_mut_slice() else {
        unreachable!();
    };
    let now = 5000;
    let wall = WALL + now / 1000;
    assert_eq!(home.gossip_peers(now).len(), 2);
    let state = &mut home.enrollment.as_mut().unwrap().autonomy;
    state.queue.clear();
    let records = state.topology.records(wall, now);
    let own_records = records.iter().filter(|record| record.id() == author.id());
    for node_record in [true, false] {
        let record = own_records
            .clone()
            .find(|record| matches!(record.body, Body::Node { .. }) == node_record)
            .expect("the fixture provides both Node and Link records");
        let key = record_key(record);
        home.flood(
            key.clone(),
            record.encode().unwrap(),
            record.expires,
            FloodSource::Repair,
            wall,
            now,
        );
        let state = &home.enrollment.as_ref().unwrap().autonomy;
        let flood = state.queue.iter().find(|flood| flood.key == key).unwrap();
        assert_eq!(flood.targets, [recipient.id()]);
    }
}

#[test]
fn own_node_and_forwarded_nodes_both_get_fresh_announcement_turns() {
    let mut lab = Lab::new(4);
    lab.pump(0, 5000);
    let [home, work, campus, workstation] = lab.nodes.as_mut_slice() else {
        unreachable!();
    };
    let now = 5000;
    let wall = WALL + now / 1000;
    let own = home.id();
    assert_eq!(home.gossip_peers(now).len(), 3);
    let state = &mut home.enrollment.as_mut().unwrap().autonomy;
    state.queue.clear();
    state.next_publish = 10_000;
    state.next_entropy = 10_000;
    state.output = Bucket::new(2, 2);
    assert!(state.output.take(2, now));
    state.prefer_repair = false;
    state.prefer_node = true;
    state.prefer_own_node = true;
    let before = state.sent;
    let body = state
        .topology
        .node_record(&own, wall, now)
        .unwrap()
        .body
        .clone();
    let link = state
        .topology
        .records(wall, now)
        .into_iter()
        .find(|r| r.id() == own && matches!(r.body, Body::Link { .. }))
        .unwrap();
    home.flood(
        record_key(&link),
        link.encode().unwrap(),
        link.expires,
        FloodSource::Local,
        wall,
        now,
    );
    for peer in [&*work, &*campus, &*workstation] {
        let ticket = &peer.enrollment.as_ref().unwrap().own;
        home.flood(
            Key::Ticket(peer.id()),
            ticket.encode().unwrap(),
            ticket.claims.expires,
            FloodSource::Repair,
            wall,
            now,
        );
        let prior = home
            .enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .topology
            .node_record(&peer.id(), wall, now)
            .unwrap();
        let signed = Record::sign(
            prior.body.clone(),
            &peer.identity,
            peer.trust.network,
            prior.sequence + 1,
            wall,
            wall + 30,
        )
        .unwrap();
        home.receive_autonomy(peer.id(), &signed.encode().unwrap(), wall, now)
            .unwrap();
    }
    home.publish_record(body, wall, now).unwrap();
    let sequence = home.current_local_publication(now).unwrap();
    let pending_repairs = |node: &Node| {
        node.enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .queue
            .iter()
            .filter(|flood| flood.repair)
            .map(|flood| flood.targets.len())
            .sum::<usize>()
    };
    let repairs_before = pending_repairs(home);
    for tick in (5500..=9000).step_by(500) {
        let wall = WALL + tick / 1000;
        home.autonomy_tick(wall, tick).unwrap();
        for peer in [&mut *work, &mut *campus, &mut *workstation] {
            peer.poll(wall, tick).unwrap();
        }
    }
    assert_eq!(home.enrollment.as_ref().unwrap().autonomy.sent - before, 8);
    assert_eq!(repairs_before - pending_repairs(home), 4);
    let refreshed = home
        .local_node_gossip_events(Some(sequence))
        .find(|event| event.stage == "udp_sent")
        .expect("the forwarded Node backlog consumed every fresh Node turn");
    assert!(
        home.node_gossip_events()
            .any(|event| event.stage == "udp_sent"
                && event.origin != own
                && event.at_ms > refreshed.at_ms)
    );
    let peer = [work, campus, workstation]
        .into_iter()
        .find(|peer| peer.id() == refreshed.neighbor)
        .unwrap();
    assert_eq!(
        peer.enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .topology
            .node_record(&own, WALL + 9, 9000)
            .map(|record| record.sequence),
        Some(sequence),
        "recipient did not apply the signed Home announcement; drops {:?}",
        peer.stats.drop_reasons,
    );
}

#[test]
fn own_announcement_status_distinguishes_a_pending_target_from_a_udp_send() {
    let mut lab = Lab::new(2);
    lab.pump(0, 5000);
    let [node, peer] = lab.nodes.as_mut_slice() else {
        unreachable!();
    };
    let own = node.id();
    let destination = peer.id();
    let now = 5000;
    let wall = WALL + now / 1000;
    let state = &mut node.enrollment.as_mut().unwrap().autonomy;
    state.queue.clear();
    state.manual_punch_peers.insert(destination);
    state.next_publish = 10_000;
    state.next_entropy = 10_000;
    let body = state
        .topology
        .node_record(&own, wall, now)
        .unwrap()
        .body
        .clone();
    node.publish_record(body.clone(), wall, now).unwrap();
    let sequence = node.current_local_publication(now).unwrap();
    assert!(node.local_node_gossip_pending().eq([&destination]));
    let mut peers = node.local_node_gossip_events(Some(sequence));
    let queued = peers.next().unwrap();
    assert_eq!(
        (queued.neighbor, queued.stage, queued.message_id),
        (destination, "queued", None)
    );
    assert_eq!(peers.count(), 0);

    node.autonomy_tick(wall, now).unwrap();
    assert_eq!(node.local_node_gossip_pending().count(), 0);
    let sent = node
        .local_node_gossip_events(Some(sequence))
        .next()
        .unwrap();
    assert_eq!((sent.neighbor, sent.stage), (destination, "udp_sent"));
    assert!(sent.message_id.is_some());
    peer.poll(wall, now).unwrap();
    assert!(peer.node_gossip_events().any(|event| {
        event.stage == "received" && event.message_id == sent.message_id && event.error.is_none()
    }));

    // The fixture marks a live address with no matching socket family. No packet is sent.
    let neighbor = node.transports.neighbors.get_mut(&destination).unwrap();
    let address = "[::1]:1".parse().unwrap();
    neighbor.validated = BTreeMap::from([((0, address), now + 1000)]);
    neighbor.endpoints = BTreeSet::from([address]);
    node.publish_record(body, wall, now).unwrap();
    let before = node.stats.udp_sent_frames;
    let fresh = node.current_local_publication(now).unwrap();
    assert_ne!(fresh, sequence);
    node.autonomy_tick(wall, now).unwrap();
    assert_eq!(node.stats.udp_sent_frames, before);
    assert_eq!(node.local_node_gossip_pending().count(), 0);
    let mut events = node.local_node_gossip_events(Some(fresh));
    let failed = events.next().unwrap();
    assert_eq!(failed.neighbor, destination);
    assert_eq!(failed.stage, "send_failed");
    assert_eq!(failed.error, Some("SOCKET_FAMILY_MISMATCH"));
    assert_eq!(failed.message_id, None);
    assert_eq!(events.count(), 0);
}

#[test]
fn native_dynamic_peer_does_not_consume_an_attempt_before_a_public_offer() {
    let mut lab = Lab::new(3);
    lab.pump(0, 5000);
    let [home, node, remote] = lab.nodes.as_mut_slice() else {
        unreachable!()
    };
    let (wall, now) = (WALL + 5, 5000);
    let peer = remote.id();
    let address = "11.0.0.4:49000".parse().unwrap();
    node.mark_down(peer, wall, now);
    node.path_runtime.routes.insert(peer, home.id());
    crate::permit::tests::with_synthetic_native_spec(
        node,
        &[home.identity.public(), remote.identity.public()],
        |spec| {
            spec.discovery_peers = true;
        },
        |node| {
            let permit = node.native_io.native.as_ref().unwrap().core().clone();
            let e = node.enrollment.as_mut().unwrap();
            e.autonomy.directory = Directory::new_native(permit).unwrap();
            e.autonomy
                .directory
                .update(
                    HintUpdate {
                        peer,
                        sequence: 2,
                        expires: wall + 30,
                        hints: vec![EndpointHint {
                            address,
                            priority: 0,
                            transport: TransportKind::Udp4,
                        }],
                    },
                    &e.members,
                    wall,
                    now,
                )
                .unwrap();
            let signed = node.signer.remaining();
            node.discover_peers(wall, now).unwrap();
            assert_eq!(
                node.signer.remaining(),
                signed,
                "no request signed before a viable offer"
            );
            let own = node.id();
            let e = node.enrollment.as_mut().unwrap();
            assert_eq!(
                e.autonomy.directory.next_attempt(now),
                Some((peer, address)),
                "the first attempt is still available"
            );
            let mut body = e
                .autonomy
                .topology
                .node_record(&own, wall, now)
                .unwrap()
                .body
                .clone();
            let Body::Node {
                ref mut endpoints, ..
            } = body
            else {
                unreachable!()
            };
            endpoints.push(EndpointHint {
                address: "11.0.0.5:49000".parse().unwrap(),
                priority: 0,
                transport: TransportKind::Udp4,
            });
            node.publish_record(body, wall, now).unwrap();
            assert!(!node.wait_for_native_punch_offer(wall, now));
        },
    );
}

#[test]
fn deferred_initiator_can_dial_at_deadline_without_spending_an_early_attempt() {
    let mut identities = [Identity::generate().unwrap(), Identity::generate().unwrap()];
    identities.sort_by_key(Identity::id);
    let mut lab = Lab::with_identities_and_bindings(identities, true, Limits::default(), |_| {
        vec!["127.0.0.1:0".parse().unwrap()]
    });
    let peer = lab.nodes[0].id();
    let node = &mut lab.nodes[1];
    assert!(node.id() > peer);
    let state = &mut node.enrollment.as_mut().unwrap().autonomy;
    assert!(state.bootstrap.remove(&peer));
    state.dial_after.insert(peer, 1_000);

    node.discover_peers(WALL, 999).unwrap();
    assert!(node.session_engine.handshakes.is_empty());
    node.discover_peers(WALL + 1, 1_000).unwrap();
    assert!(
        node.session_engine
            .handshakes
            .values()
            .any(|h| h.peer == peer && h.initiator)
    );
}

#[test]
fn native_dial_failure_stops_discovery_without_reinserting_work() {
    let mut lab = Lab::new(2);
    let peer = lab.nodes[0].id();
    let public = lab.nodes[0].identity.public();
    let node = &mut lab.nodes[1];
    let bound = node.addresses().unwrap()[0];
    let sent = (node.stats.udp_sent_frames, node.stats.tcp_sent_frames);
    crate::permit::tests::with_synthetic_native(node, &[public], |node| {
        let permit = node.native_io.native.as_ref().unwrap().core().clone();
        let state = &mut node.enrollment.as_mut().unwrap().autonomy;
        state.directory = Directory::new_native(permit).unwrap();
        state.bootstrap.insert(peer);
        let e = node.enrollment.as_mut().unwrap();
        e.autonomy
            .directory
            .update(
                HintUpdate {
                    peer,
                    sequence: 2,
                    expires: WALL + 30,
                    hints: vec![EndpointHint {
                        address: "192.0.2.3:49000".parse().unwrap(),
                        transport: TransportKind::Udp4,
                        priority: 0,
                    }],
                },
                &e.members,
                WALL,
                0,
            )
            .unwrap();
        assert_eq!(e.autonomy.directory.resources(), (1, 1));
        let dials = e.autonomy.dials;
        let remaining = node.signer.remaining();
        let pending: std::collections::BTreeSet<_> = node.pending.keys().copied().collect();
        let result = node.native_operation(|node| {
            // The real handshake signs a request, then rejects the non-native local FD.
            let result = node.discover_peers(WALL, 0);
            assert!(result.is_err());
            let e = node.enrollment.as_ref().expect("deferred metadata");
            assert_eq!(e.autonomy.dials, dials);
            assert_eq!(node.signer.remaining(), remaining - 1);
            assert_eq!(
                node.pending
                    .keys()
                    .copied()
                    .collect::<std::collections::BTreeSet<_>>(),
                pending
            );
            assert!(
                node.session_engine.handshakes.is_empty(),
                "failed dial must not become half-open"
            );
            result
        });
        assert!(result.is_err());
    });
    crate::permit::tests::assert_closed(node, bound, sent);
}

#[test]
fn native_flood_send_failure_stops_with_remaining_targets_owned_by_outer_operation() {
    let mut lab = Lab::new(2);
    lab.pump(0, 1000);
    let public = lab.nodes[1].identity.public();
    let peer = lab.nodes[1].id();
    let node = &mut lab.nodes[0];
    assert!(node.gossip_peers(1000).contains(&peer));
    let bound = node.addresses().unwrap()[0];
    let sent = (node.stats.udp_sent_frames, node.stats.tcp_sent_frames);
    let errors = node.stats.control_errors;
    let state = &mut node.enrollment.as_mut().unwrap().autonomy;
    state.next_publish = 10_000;
    state.next_entropy = 10_000;
    state.queue.clear();
    state.queue.push_back(Flood {
        key: Key::Ticket(peer),
        bytes: vec![1, 2, 3],
        targets: VecDeque::from([peer, peer]),
        expires: WALL + 30,
        deadline: 30_000,
        repair: false,
    });
    let before = state.sent;
    crate::permit::tests::with_synthetic_native(node, &[public], |node| {
        let result = node.native_operation(|node| {
            let result = node.autonomy_tick(WALL + 1, 1000);
            assert!(result.is_err());
            assert_eq!(
                node.stats.control_errors,
                errors + 1,
                "flood send error branch"
            );
            let state = &node
                .enrollment
                .as_ref()
                .expect("deferred metadata")
                .autonomy;
            assert_eq!(state.sent, before);
            assert_eq!(state.queue.len(), 1);
            assert_eq!(state.queue[0].targets.len(), 1, "only one send attempted");
            result
        });
        assert!(result.is_err());
    });
    crate::permit::tests::assert_closed(node, bound, sent);
}

#[test]
fn bootstrap_only_nodes_discover_peers_and_confirm_real_bilateral_links_without_paths() {
    let mut lab = Lab::new(3);
    lab.pump(0, 5000);
    for n in &lab.nodes {
        let g = n.mesh_topology(WALL + 5, 5000).unwrap();
        assert_eq!(
            g.nodes.len(),
            3,
            "node={:?} resources={:?} stats={:?}",
            n.id(),
            n.autonomy_resources(),
            n.stats
        );
        assert_eq!(g.links.len(), 3, "graph={g:?} stats={:?}", n.stats);
        assert_eq!(n.resources().paths, 0);
        assert_eq!(n.resources().labels, 0);
        assert_eq!(n.session_count(), 0);
        assert!(n.autonomy_resources().unwrap().sent > 0);
        assert!(
            n.resources().responses < 40,
            "Gossip never needs an ACK/response cache slot"
        );
    }
    let a = lab.nodes[1].id();
    let b = lab.nodes[2].id();
    let ae = lab.nodes[1].neighbor_epoch(b).unwrap();
    let be = lab.nodes[2].neighbor_epoch(a).unwrap();
    assert_eq!(
        lab.nodes[1].session_engine.hop_keys[&(b, ae)].hash,
        lab.nodes[2].session_engine.hop_keys[&(a, be)].hash
    );
}
#[test]
fn dualstack_bootstrap_dead_first_ipv4_pin_still_validates_the_live_ipv6_pin() {
    let mut lab = Lab::dual(2);
    let root = lab.nodes[0].id();
    let pinned = lab.nodes[1]
        .enrollment
        .as_ref()
        .expect("enabled")
        .autonomy
        .seeds[&root]
        .clone();
    assert!(
        pinned.iter().any(SocketAddr::is_ipv4) && pinned.iter().any(SocketAddr::is_ipv6),
        "fixture pins both families, actual {pinned:?}"
    );
    // Keep the real IPv4 descriptor and its port alive but out of the poll list, so every
    // IPv4 reply lands in a socket nothing ever reads.
    let index = lab.nodes[0]
        .transports
        .sockets
        .iter()
        .position(|socket| socket.local_addr().is_ok_and(|local| local.is_ipv4()))
        .expect("dual-stack lab binds one IPv4 socket per node");
    let dead_v4 = lab.nodes[0]
        .transports
        .sockets
        .remove(index)
        .expect("IPv4 socket");
    let end = 19_500;
    lab.pump(0, 0);
    assert!(lab.nodes[1].session_engine.handshakes.values().any(|h| {
        h.mode == Mode::NeighborAuth
            && h.peer == root
            && h.address.is_some_and(|address| address.is_ipv4())
    }));
    lab.pump(25, end);
    let leaf = &lab.nodes[1];
    let root_node = &lab.nodes[0];
    let leaf_v6 = leaf.transports.neighbors[&root]
        .validated
        .iter()
        .filter(|(_, until)| **until > end)
        .any(|((socket, address), _)| {
            address.is_ipv6()
                && leaf.transports.sockets[*socket]
                    .local_addr()
                    .is_ok_and(|local| local.is_ipv6())
        });
    let root_v6 = root_node.transports.neighbors[&leaf.id()]
        .validated
        .iter()
        .filter(|(_, until)| **until > end)
        .any(|((socket, address), _)| {
            address.is_ipv6()
                && root_node.transports.sockets[*socket]
                    .local_addr()
                    .is_ok_and(|local| local.is_ipv6())
        });
    assert!(
        leaf_v6 && root_v6,
        "the live IPv6 pin never authenticated: leaf={leaf_v6} root={root_v6} half_open={} dials={:?} stats={:?}",
        leaf.session_engine
            .handshakes
            .values()
            .filter(|h| h.peer == root)
            .count(),
        leaf.enrollment.as_ref().map(|e| e.autonomy.dials),
        leaf.stats
    );
    // The existing busy guard is untouched: one NeighborAuth attempt per peer, ever.
    assert!(
        leaf.session_engine
            .handshakes
            .values()
            .filter(|h| h.mode == Mode::NeighborAuth && h.peer == root)
            .count()
            <= 1
    );
    // An authenticated tuple, not merely a returned directory candidate.
    let epoch = leaf
        .neighbor_epoch(root)
        .expect("an authenticated IPv6 tuple installs its Hop epoch");
    assert!(leaf.session_engine.hop_keys.contains_key(&(root, epoch)));
    let mut buffer = [0u8; 1200];
    assert!(
        dead_v4.recv_from(&mut buffer).is_ok(),
        "the IPv4 pin has to be a real attempt first: stats={:?}",
        leaf.stats
    );
}
#[test]
fn failed_bootstrap_dial_records_the_error_without_granting_new_attempts() {
    let mut lab = Lab::dual(2);
    let root = lab.nodes[0].id();
    // Neither parked socket is polled: IPv4 times out, then IPv6 has no local socket.
    let _dead_v4 = lab.nodes[0].transports.sockets.remove(0);
    let _missing_v6 = lab.nodes[1].transports.sockets.remove(1);
    lab.pump(0, 10_500);
    let leaf = &lab.nodes[1];
    assert_eq!(leaf.stats.control_errors, 1);
    assert_eq!(leaf.stats.last_drop, Some(DropReason::Other));
    assert_eq!(leaf.stats.drop_reasons.get(&DropReason::Other), Some(&1));
    assert_eq!(leaf.enrollment.as_ref().unwrap().autonomy.dials, 1);
    assert!(
        !leaf
            .session_engine
            .handshakes
            .values()
            .any(|h| h.peer == root)
    );
}

#[test]
fn cached_records_repair_a_lost_initial_node_flood_without_a_new_signed_version() {
    let mut lab = Lab::new(3);
    let b = lab.nodes[2].id();
    let mut dropped = 0;
    for now in (0..=3000).step_by(25) {
        for _ in 0..4 {
            lab.nodes[0].poll(WALL + now / 1000, now).unwrap();
            lab.nodes[2].poll(WALL + now / 1000, now).unwrap();
            let a = &mut lab.nodes[1];
            a.enrollment_tick(WALL + now / 1000, now).unwrap();
            let mut buf = [0; 1200];
            while let Ok((len, src)) = a.transports.sockets[0].recv_from(&mut buf) {
                let discard = bee_wire::envelope::SignedFrame::decode(&buf[..len], 1200)
                    .ok()
                    .and_then(|f| Payload::decode(f.header.message_type, f.payload).ok())
                    .and_then(|p| {
                        if let Payload::Autonomy { record } = p {
                            Record::decode(&record).ok()
                        } else {
                            None
                        }
                    })
                    .is_some_and(|r| r.id() == b && matches!(r.body, Body::Node { .. }));
                if discard {
                    dropped += 1;
                } else if let Err(error) =
                    a.datagram(src, &mut buf[..len], WALL + now / 1000, now, true)
                {
                    a.record_drop(error);
                }
            }
            a.poll(WALL + now / 1000, now).unwrap();
        }
    }
    assert!(dropped > 0);
    assert!(
        !lab.nodes[1]
            .mesh_topology(WALL + 3, 3000)
            .unwrap()
            .nodes
            .contains_key(&b)
    );
    let sequence = lab.nodes[2]
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .topology
        .records(WALL + 3, 3000)
        .into_iter()
        .find(|r| r.id() == b && matches!(r.body, Body::Node { .. }))
        .unwrap()
        .sequence;
    lab.pump(3025, 9000);
    let e = lab.nodes[1].enrollment.as_ref().unwrap();
    assert!(
        e.autonomy
            .topology
            .snapshot(&e.members, WALL + 9, 9000)
            .nodes
            .contains_key(&b)
    );
    assert!(
        e.autonomy
            .topology
            .records(WALL + 9, 9000)
            .iter()
            .any(|r| r.id() == b && matches!(r.body, Body::Node { .. }) && r.sequence == sequence)
    );
}
#[test]
fn discovered_peers_continue_gossip_after_the_only_bootstrap_stops_polling() {
    let mut lab = Lab::new(3);
    lab.pump(0, 3000);
    for now in (3025..=35_000).step_by(25) {
        for _ in 0..4 {
            for n in &mut lab.nodes[1..] {
                n.poll(WALL + now / 1000, now).unwrap();
            }
        }
    }
    for n in &lab.nodes[1..] {
        let graph = n.mesh_topology(WALL + 35, 35_000).unwrap();
        assert_eq!(graph.nodes.len(), 2);
        assert_eq!(graph.links.len(), 1);
    }
}
#[test]
fn authority_revocation_is_relayed_and_old_records_cannot_restore_the_subject() {
    let mut lab = Lab::new(3);
    lab.pump(0, 3000);
    let b = lab.nodes[2].id();
    let old = lab.nodes[2].enrollment.as_ref().unwrap().own.clone();
    let revoke = grant(&lab.root, old.claims.subject, 2, true);
    lab.nodes[0]
        .publish_member_ticket(revoke, WALL + 3, 3000)
        .unwrap();
    lab.pump(3025, 6500);
    for n in &lab.nodes[..2] {
        assert!(n.trust.member(&b).is_err(), "stats={:?}", n.stats);
        assert!(
            !n.mesh_topology(WALL + 6, 6500)
                .unwrap()
                .nodes
                .contains_key(&b)
        );
        assert!(n.neighbor_epoch(b).is_none());
    }
    assert!(
        lab.nodes[1]
            .admit_member_ticket(old, WALL + 6, 6500)
            .is_err()
    );
    assert!(lab.nodes[2].session_engine.hop_preferred.is_empty());
}
#[test]
fn unpossessed_authority_grants_are_only_relay_material_not_membership() {
    let mut lab = Lab::new(2);
    lab.pump(0, 1500);
    let identity = Identity::generate().unwrap();
    let id = identity.id();
    let t = grant(&lab.root, identity.public(), 1, false);
    lab.nodes[0]
        .publish_member_ticket(t, WALL + 1, 1500)
        .unwrap();
    lab.pump(1525, 2500);
    for n in &lab.nodes {
        assert!(n.trust.member(&id).is_err());
        assert!(n.enrollment.as_ref().unwrap().members.ticket(&id).is_none());
        assert!(
            n.enrollment
                .as_ref()
                .unwrap()
                .autonomy
                .tickets
                .contains_key(&id)
        );
    }
}
#[test]
fn a_signed_rumor_and_a_valid_authority_ticket_still_need_the_subject_signature() {
    let mut lab = Lab::new(2);
    lab.pump(0, 1500);
    let peer = lab.nodes[0].id();
    let target = lab.nodes[1].id();
    let stranger = Identity::generate().unwrap();
    let t = grant(&lab.root, stranger.public(), 1, false);
    let mut r = Record::sign(
        Body::Node {
            noise_static: [1; 32],
            boot: [2; 16],
            features: 0,
            relay: true,
            ticket: t.encode().unwrap(),
            endpoints: vec![],
        },
        &stranger,
        [7; 6],
        1,
        WALL + 1,
        WALL + 21,
    )
    .unwrap();
    r.signature[0] ^= 1;
    let members = lab.nodes[1].member_count();
    lab.nodes[0]
        .send_new(
            target,
            target,
            &Payload::Autonomy {
                record: r.encode().unwrap(),
            },
            WALL + 1,
            1500,
        )
        .unwrap();
    lab.nodes[1].poll(WALL + 1, 1500).unwrap();
    assert_eq!(lab.nodes[1].member_count(), members);
    assert!(lab.nodes[1].trust.member(&stranger.id()).is_err());
    // A third-party wrapper may be verified, but it is not the direct carrier signer.
    let endpoint = lab.nodes[1]
        .udp_endpoint(peer, lab.nodes[0].addresses().unwrap()[0])
        .unwrap();
    let e = bee_core::control::Envelope {
        id: [1; 16],
        origin: stranger.id(),
        recipient: target,
        sequence: 1,
        issued: WALL,
        expires: WALL + 30,
        hop_limit: 8,
        payload: Payload::Autonomy {
            record: r.encode().unwrap(),
        },
    };
    assert!(matches!(
        lab.nodes[1].control_at(&e, peer, (endpoint, false), &[], WALL + 1, 1500),
        Err(Error::Rpc(bee_core::RpcFailure::NotAuthorized))
    ));
}
#[test]
fn cached_revision_five_prevents_intermediate_revision_three_from_rolling_back_authority() {
    let mut lab = Lab::new(3);
    lab.pump(0, 2000);
    let subject = lab.nodes[2].id();
    let old = lab.nodes[2].enrollment.as_ref().unwrap().own.clone();
    let mut claims = old.claims.clone();
    claims.revision = 5;
    claims.relay = false;
    let latest = Ticket::sign(claims.clone(), &lab.root).unwrap();
    lab.nodes[0]
        .publish_member_ticket(latest, WALL + 2, 2000)
        .unwrap();
    claims.revision = 3;
    claims.relay = true;
    let intermediate = Ticket::sign(claims, &lab.root).unwrap();
    assert!(matches!(
        lab.nodes[0].admit_member_ticket(intermediate.clone(), WALL + 2, 2000),
        Err(Error::Rpc(RpcFailure::StaleRevision))
    ));
    let record = Record::sign(
        Body::Node {
            noise_static: [3; 32],
            boot: [4; 16],
            features: 0,
            relay: true,
            ticket: intermediate.encode().unwrap(),
            endpoints: vec![],
        },
        &lab.nodes[2].identity,
        [7; 6],
        100_000,
        WALL + 2,
        WALL + 22,
    )
    .unwrap();
    let ingress = lab.nodes[1].id();
    assert!(matches!(
        lab.nodes[0].receive_autonomy(ingress, &record.encode().unwrap(), WALL + 2, 2000),
        Err(Error::Rpc(RpcFailure::StaleRevision))
    ));
    assert!(lab.nodes[0].trust.member(&subject).is_err());
    assert_eq!(
        lab.nodes[0]
            .enrollment
            .as_ref()
            .unwrap()
            .members
            .ticket(&subject)
            .unwrap()
            .claims
            .revision,
        1
    );
    assert_eq!(
        lab.nodes[0].enrollment.as_ref().unwrap().autonomy.tickets[&subject]
            .claims
            .revision,
        5
    );
}
#[test]
fn stale_signed_boot_record_cannot_retire_the_current_boot_before_replay_rejection() {
    let mut lab = Lab::new(3);
    lab.pump(0, 2000);
    let b = lab.nodes[2].id();
    let ingress = lab.nodes[1].id();
    let prior = lab.nodes[0]
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .topology
        .records(WALL + 2, 2000)
        .into_iter()
        .find(|r| r.id() == b && matches!(r.body, Body::Node { .. }))
        .unwrap();
    let mut body = prior.body.clone();
    if let Body::Node { boot, .. } = &mut body {
        *boot = [19; 16];
    }
    let fresh = Record::sign(
        body,
        &lab.nodes[2].identity,
        [7; 6],
        100_000,
        WALL + 2,
        WALL + 22,
    )
    .unwrap();
    lab.nodes[0]
        .receive_autonomy(ingress, &fresh.encode().unwrap(), WALL + 2, 2000)
        .unwrap();
    assert_eq!(
        lab.nodes[0].mesh_topology(WALL + 2, 2000).unwrap().nodes[&b].boot,
        [19; 16]
    );
    assert!(matches!(
        lab.nodes[0].receive_autonomy(ingress, &prior.encode().unwrap(), WALL + 2, 2000),
        Err(Error::Sequence(bee_core::SequenceError::StaleSequence))
    ));
    assert_eq!(
        lab.nodes[0].mesh_topology(WALL + 2, 2000).unwrap().nodes[&b].boot,
        [19; 16]
    );
}
#[test]
fn pending_authority_floor_survives_reopen_without_granting_until_subject_proof() {
    let mut lab = Lab::new(3);
    lab.pump(0, 1500);
    let peer = lab.nodes[2].id();
    let mut claims = lab.nodes[2].enrollment.as_ref().unwrap().own.claims.clone();
    claims.revision = 5;
    claims.relay = false;
    let latest = Ticket::sign(claims.clone(), &lab.root).unwrap();
    lab.nodes[0]
        .publish_member_ticket(latest.clone(), WALL + 1, 1500)
        .unwrap();
    let old = lab.nodes.remove(0);
    let own = old.enrollment.as_ref().unwrap().own.clone();
    let Node {
        identity,
        enrollment,
        management_plane,
        ..
    } = old;
    let management = enrollment.as_ref().unwrap().management_config.clone();
    drop((enrollment, management_plane));
    let mut reopened = Node::bind_member(
        identity,
        Config {
            ticket: own,
            authorities: vec![lab.root.public()],
            sequence_file: lab.dir.join("0"),
            management,
        },
        &["127.0.0.1:0".parse().unwrap()],
        Limits::default(),
        WALL + 1,
        0,
    )
    .unwrap();
    assert!(reopened.trust.member(&peer).is_err());
    assert!(
        reopened
            .enrollment
            .as_ref()
            .unwrap()
            .members
            .get(&peer, WALL + 1, 0)
            .is_err()
    );
    assert_eq!(
        reopened
            .enrollment
            .as_ref()
            .unwrap()
            .members
            .ticket(&peer)
            .unwrap()
            .claims
            .revision,
        5
    );
    reopened.poll(WALL + 1, 1).unwrap();
    claims.revision = 3;
    claims.relay = true;
    let stale = Ticket::sign(claims, &lab.root).unwrap();
    assert!(matches!(
        reopened.admit_member_ticket(stale, WALL + 1, 2),
        Err(Error::Rpc(RpcFailure::StaleRevision))
    ));
    assert!(reopened.admit_member_ticket(latest, WALL + 1, 2).unwrap());
    assert!(!reopened.trust.member(&peer).unwrap().relay);
    assert!(reopened.neighbor_epoch(peer).is_none());
}
#[test]
fn expired_pinned_bootstrap_waits_for_retained_attempt_history_before_reseeding() {
    let mut lab = Lab::new(2);
    let peer = lab.nodes[0].id();
    let address = lab.nodes[0].addresses().unwrap()[0];
    let node = &mut lab.nodes[1];
    let enrollment = node.enrollment.as_mut().unwrap();
    let state = &mut enrollment.autonomy;
    state
        .directory
        .update(
            HintUpdate {
                peer,
                sequence: 99,
                expires: WALL + 1,
                hints: vec![EndpointHint {
                    address,
                    transport: TransportKind::Udp4,
                    priority: 0,
                }],
            },
            &enrollment.members,
            WALL,
            0,
        )
        .unwrap();
    assert_eq!(state.directory.next_attempt(0), Some((peer, address)));
    state.directory.expire(1000);
    let before = (node.stats.udp_sent_frames, node.signer.remaining());
    node.reseed_bootstrap(WALL + 1, 1000);
    let state = &mut node.enrollment.as_mut().unwrap().autonomy;
    assert_eq!(state.directory.resources(), (1, 1));
    assert!(state.directory.current(&peer, 1000).is_none());
    state.directory.expire(26_000);
    assert_eq!(state.directory.resources(), (0, 0));
    node.reseed_bootstrap(WALL + 26, 26_000);
    let (sequence, hints) = node
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .directory
        .current(&peer, 26_000)
        .unwrap();
    assert_eq!(sequence, 1);
    assert_eq!(hints[0].address, address);
    assert_eq!(
        (node.stats.udp_sent_frames, node.signer.remaining()),
        before
    );
}

#[test]
fn colliding_private_tuple_is_not_identity_and_never_becomes_a_local_dial_target() {
    let stranger = Identity::generate().unwrap();
    let mut lab =
        Lab::with_prepared_management(2, true, Limits::default(), |root, identities, dir| {
            let state = Lab::management_state(
                root,
                identities,
                true,
                [bee_core::management::Action::AddMember(
                    bee_core::management::AddMember {
                        group: None,
                        node: stranger.id(),
                        expires: bee_core::management::PERMANENT,
                        relay: true,
                        data: true,
                    },
                )],
            );
            Lab::management_configs(root, identities, dir, &state)
        });
    lab.pump(0, 1000);
    let ingress = lab.nodes[1].id();
    let ticket = grant(&lab.root, stranger.public(), 1, false);
    let own = lab.nodes[0].addresses().unwrap()[0];
    let record = Record::sign(
        Body::Node {
            noise_static: [3; 32],
            boot: [4; 16],
            features: 0,
            relay: true,
            ticket: ticket.encode().unwrap(),
            endpoints: vec![EndpointHint {
                address: own,
                transport: TransportKind::Udp4,
                priority: 0,
            }],
        },
        &stranger,
        [7; 6],
        1,
        WALL + 1,
        WALL + 21,
    )
    .unwrap();
    lab.nodes[0]
        .receive_autonomy(ingress, &record.encode().unwrap(), WALL + 1, 1000)
        .unwrap();
    assert!(
        lab.nodes[0]
            .mesh_topology(WALL + 1, 1000)
            .unwrap()
            .nodes
            .contains_key(&stranger.id())
    );
    assert!(lab.nodes[0].neighbor_epoch(stranger.id()).is_none());
    let exclude = BTreeSet::from([lab.nodes[0].id(), ingress]);
    let next = lab.nodes[0]
        .enrollment
        .as_mut()
        .unwrap()
        .autonomy
        .directory
        .next_attempt_excluding(1000, &exclude);
    assert!(next.is_none());
}
