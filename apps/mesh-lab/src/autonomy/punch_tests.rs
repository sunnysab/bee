//! Owned UDP translation fixture, not physical NAT or a Native-permit acceptance test.
//! Only the fixture hides private addresses and gates cross-site UDP; all auth, Gossip,
//! Noise, READY and route selection below run through the ordinary Node polling path.
use super::tests::Lab;
use crate::runtime::Io;
use mesh_path::manager::FlowKey;
use std::net::{SocketAddr, UdpSocket};

const WALL: u64 = 1000;

pub(super) struct Sites {
    pub(super) lab: Lab,
    gateways: [UdpSocket; 2],
    internal: [SocketAddr; 2],
    outbound: [bool; 2],
    outbound_until: [u64; 2],
    drop_first: [bool; 2],
    dropped: usize,
    dependent: bool,
    direct_gateways: [UdpSocket; 2],
    direct: bool,
    rejected: usize,
}

impl Sites {
    pub(super) fn new() -> Self {
        let mut lab = Lab::with_relay_data(3, false);
        let home = lab.nodes[0].id();
        let ticket = lab.nodes[0].enrollment.as_ref().unwrap().own.clone();
        // No node may announce a loopback shortcut around the owned translators.
        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        lab.nodes[0].sockets[0] = Io::new(socket);
        let gateways = std::array::from_fn(|_| {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_nonblocking(true).unwrap();
            socket
        });
        let internal = std::array::from_fn(|index| {
            let node = &mut lab.nodes[index + 1];
            // Fixture-only wildcard sockets omit private tuples from signed announcements.
            let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
            socket.set_nonblocking(true).unwrap();
            let internal = SocketAddr::from(([127, 0, 0, 1], socket.local_addr().unwrap().port()));
            node.sockets[0] = Io::new(socket);
            node.neighbors.remove(&home);
            node.routes.remove(&home);
            node.enrollment
                .as_mut()
                .unwrap()
                .autonomy
                .directory
                .remove(&home);
            node.add_bootstrap(
                ticket.clone(),
                vec![gateways[index].local_addr().unwrap()],
                WALL,
                0,
            )
            .unwrap();
            internal
        });
        Self {
            lab,
            gateways,
            internal,
            outbound: [false; 2],
            outbound_until: [0; 2],
            drop_first: [true; 2],
            dropped: 0,
            dependent: false,
            direct_gateways: std::array::from_fn(|_| UdpSocket::bind("127.0.0.1:0").unwrap()),
            direct: false,
            rejected: 0,
        }
    }

    fn translate(&mut self, now: u64) {
        let mut home = self.lab.nodes[0].addresses().unwrap()[0];
        home.set_ip("127.0.0.1".parse().unwrap());
        let mut bytes = [0; 2048];
        for gateway in 0..2 {
            for _ in 0..128 {
                let (length, source) = match self.gateways[gateway].recv_from(&mut bytes) {
                    Ok(packet) => packet,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(error) => panic!("fixture receive: {error}"),
                };
                if source == home {
                    self.gateways[gateway]
                        .send_to(&bytes[..length], self.internal[gateway])
                        .unwrap();
                } else if source == self.internal[gateway] {
                    self.gateways[gateway]
                        .send_to(&bytes[..length], home)
                        .unwrap();
                } else if source == self.internal[1 - gateway] {
                    let sender = 1 - gateway;
                    self.outbound[sender] = true;
                    self.outbound_until[sender] = now + 3000;
                    // Each destination's outbound permission expires, independently of mapping.
                    if self.direct && now < self.outbound_until[gateway] {
                        if self.drop_first[gateway] {
                            self.drop_first[gateway] = false;
                            self.dropped += 1;
                            continue;
                        }
                        let source = if self.dependent {
                            &self.direct_gateways[sender]
                        } else {
                            &self.gateways[sender]
                        };
                        source
                            .send_to(&bytes[..length], self.internal[gateway])
                            .unwrap();
                    } else {
                        self.rejected += 1;
                    }
                } else {
                    panic!("unexpected fixture source {source}");
                }
            }
        }
    }

    pub(super) fn pump(&mut self, start: u64, end: u64) {
        for now in (start..=end).step_by(25) {
            for _ in 0..8 {
                self.translate(now);
                for (index, node) in self.lab.nodes.iter_mut().enumerate() {
                    // B starts later than A; the fixture does not synchronize their sends.
                    if index == 2 && now < 250 {
                        continue;
                    }
                    node.poll(WALL + now / 1000, now).unwrap();
                }
            }
        }
    }

    fn demand(&mut self, now: u64) {
        for (source, target) in [(1, 2), (2, 1)] {
            let peer = self.lab.nodes[target].id();
            let flow = FlowKey {
                source: "10.0.0.1".parse().unwrap(),
                destination: "10.0.0.2".parse().unwrap(),
                source_port: 0,
                destination_port: 0,
                protocol: 253,
            };
            assert!(matches!(
                self.lab.nodes[source].send_mesh(
                    peer,
                    flow,
                    &crate::experiment::ipv4(b"demand"),
                    8,
                    now
                ),
                Err(mesh_core::Error::Invalid("SESSION_NOT_READY"))
            ));
        }
    }

    fn business(&mut self, source: usize, target: usize, now: u64) -> crate::ReadyTransport {
        let peer = self.lab.nodes[target].id();
        let packet = crate::experiment::ipv4(b"bootstrap-only encrypted member DATA");
        let flow = FlowKey {
            source: "10.0.0.1".parse().unwrap(),
            destination: "10.0.0.2".parse().unwrap(),
            source_port: 0,
            destination_port: 0,
            protocol: 253,
        };
        let selected = self.lab.nodes[source]
            .send_mesh(peer, flow, &packet, 8, now)
            .unwrap_or_else(|error| {
                panic!(
                    "business at {now}: {error:?}; nodes={:?}",
                    self.lab
                        .nodes
                        .iter()
                        .map(|node| (
                            node.id(),
                            node.live(now),
                            node.hop_preferred.keys().copied().collect::<Vec<_>>(),
                            node.stats.drop_reasons.clone(),
                            node.punch_status(now)
                                .into_iter()
                                .map(|s| (s.state, s.reason, s.sent, s.received, s.deadline_ms))
                                .collect::<Vec<_>>()
                        ))
                        .collect::<Vec<_>>()
                )
            });
        let view = self.lab.nodes[source]
            .mesh_path_views(now)
            .into_iter()
            .find(|view| view.path == selected.path)
            .unwrap();
        self.pump(now, now + 500);
        let received = self.lab.nodes[target]
            .receive_ip()
            .expect("member DATA did not arrive");
        assert_eq!(received.packet, packet);
        assert!(self.lab.nodes[target].receive_ip().is_none());
        view
    }
}

#[test]
fn target_dependent_source_tuples_do_not_become_direct_and_relay_stays_usable() {
    let mut sites = Sites::new();
    sites.dependent = true;
    sites.direct = true;
    let home = sites.lab.nodes[0].id();
    sites.pump(0, 6500);
    sites.demand(6500);
    sites.pump(6500, 40_000);
    let before = sites.lab.nodes[0].stats.wire_sent_data;
    assert_eq!(sites.business(1, 2, 40_000).next_hop, home);
    assert_eq!(sites.business(2, 1, 40_500).next_hop, home);
    assert!(sites.lab.nodes[0].stats.wire_sent_data > before);
    for index in 1..=2 {
        let node = &sites.lab.nodes[index];
        assert!(
            !node
                .hop_preferred
                .contains_key(&sites.lab.nodes[3 - index].id())
        );
        assert!(
            node.punch_status(41_000)
                .iter()
                .all(|status| status.state != "direct")
        );
        assert!(node.autonomy_resources().unwrap().punch_peers <= 2);
    }
}

#[test]
fn forged_or_unannounced_probe_acks_cannot_enter_neighbor_authentication() {
    use mesh_core::control::{Candidate, ControlSender, Payload};
    let mut sites = Sites::new();
    sites.pump(0, 7500);
    let victim = if sites.lab.nodes[1].id() < sites.lab.nodes[2].id() {
        1
    } else {
        2
    };
    let sender = 3 - victim;
    let peer = sites.lab.nodes[sender].id();
    let recipient = sites.lab.nodes[victim].id();
    let status = sites.lab.nodes[victim]
        .punch_status(7500)
        .into_iter()
        .find(|s| s.peer == peer)
        .unwrap();
    let (announcement, _) = sites.lab.nodes[victim]
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .directory
        .current(&peer, 7500)
        .unwrap();
    let address = sites.gateways[sender - 1].local_addr().unwrap();
    let (family, port, ip) = crate::address_fields(address);
    let good = Payload::Punch {
        id: status.transaction,
        generation: 1,
        announcement,
        expires: WALL + 20,
        phase: 3,
        entries: vec![Candidate {
            id: 1,
            family,
            transport: 1,
            kind: 1,
            priority: 0,
            port,
            ip,
        }],
    };
    let stranger = mesh_core::identity::Identity::generate().unwrap();
    for fault in 0..8 {
        let mut payload = good.clone();
        if let Payload::Punch {
            id,
            expires,
            entries,
            ..
        } = &mut payload
        {
            match fault {
                0 => *id = [0xff; 16],
                1 => *expires = WALL + 7,
                2 => entries[0].port = if port == 65535 { 65534 } else { port + 1 },
                _ => {}
            }
        }
        let node = &sites.lab.nodes[sender];
        let mut bytes = ControlSender::default()
            .encode(
                if fault == 6 {
                    &stranger
                } else {
                    &node.identity
                },
                if fault == 3 {
                    [0xff; 32]
                } else {
                    node.trust.network
                },
                if fault == 4 {
                    sites.lab.nodes[0].id()
                } else {
                    recipient
                },
                &payload,
                WALL + 7,
            )
            .unwrap();
        if fault == 5 {
            *bytes.last_mut().unwrap() ^= 1;
            let node = &mut sites.lab.nodes[victim];
            let before = (
                node.neighbors[&peer].input.tokens,
                node.neighbors[&peer].signatures.tokens,
            );
            let checks = node.stats.signature_checks;
            assert!(
                node.punch_datagram(
                    crate::Endpoint { socket: 0, address },
                    &bytes,
                    WALL + 7,
                    7500
                )
                .unwrap()
                .is_err()
            );
            assert_eq!(node.stats.signature_checks, checks + 1);
            assert_eq!(
                (
                    node.neighbors[&peer].input.tokens,
                    node.neighbors[&peer].signatures.tokens
                ),
                before
            );
        }
        // An unknown source tuple is not admitted even with the right transaction and signer.
        let socket = if fault == 7 {
            &sites.direct_gateways[sender - 1]
        } else {
            &sites.gateways[sender - 1]
        };
        socket.send_to(&bytes, sites.internal[victim - 1]).unwrap();
        sites.pump(7500, 7525);
        let node = &sites.lab.nodes[victim];
        assert!(!node.hop_preferred.contains_key(&peer), "fault {fault}");
        assert!(
            !node
                .handshakes
                .values()
                .any(|h| h.peer == peer && h.mode == crate::Mode::NeighborAuth),
            "fault {fault}"
        );
        assert_eq!(
            node.punch_status(7525)
                .into_iter()
                .find(|s| s.peer == peer)
                .unwrap()
                .received,
            status.received
        );
    }
    // Revocation and replacement cancel the original transaction; a late valid signature cannot revive it.
    sites.lab.nodes[victim].revoke_member(peer, WALL + 7, 7525);
    assert!(
        sites.lab.nodes[victim]
            .punch_status(7525)
            .iter()
            .all(|s| s.peer != peer)
    );
    let bytes = ControlSender::default()
        .encode(
            &sites.lab.nodes[sender].identity,
            sites.lab.nodes[sender].trust.network,
            recipient,
            &good,
            WALL + 7,
        )
        .unwrap();
    sites.gateways[sender - 1]
        .send_to(&bytes, sites.internal[victim - 1])
        .unwrap();
    sites.pump(7525, 7550);
    assert!(
        sites.lab.nodes[victim]
            .punch_status(7550)
            .iter()
            .all(|s| s.peer != peer)
    );
    assert!(!sites.lab.nodes[victim].hop_preferred.contains_key(&peer));
}

#[test]
fn closed_native_permission_cancels_punches_without_new_io_or_sequences() {
    let mut sites = Sites::new();
    sites.pump(0, 7500);
    let public = sites.lab.nodes[2].identity.public();
    let node = &mut sites.lab.nodes[1];
    assert!(!node.punch_status(7500).is_empty());
    crate::permit::tests::with_synthetic_native(node, &[public], |node| {
        let before = (
            node.stats.udp_sent_frames,
            node.stats.tcp_sent_frames,
            node.signer.remaining(),
        );
        node.native.as_ref().unwrap().close();
        node.sync_punches(7500);
        assert!(node.punch_status(7500).is_empty());
        assert_eq!(
            (
                node.stats.udp_sent_frames,
                node.stats.tcp_sent_frames,
                node.signer.remaining()
            ),
            before
        );
    });
}

#[test]
fn replacing_the_socket_cancels_active_transactions_even_at_the_same_local_tuple() {
    let mut sites = Sites::new();
    sites.pump(0, 7500);
    let node = &mut sites.lab.nodes[1];
    let before = node.punch_status(7500);
    assert!(!before.is_empty());
    let detached = node.sockets.pop().unwrap();
    assert!(
        node.punch_status(7500)
            .iter()
            .all(|s| s.candidates.is_empty())
    );
    node.sockets.push(detached);
    let local = node.sockets[0].local_addr().unwrap();
    let old_generation = node.sockets[0].generation();
    let placeholder = UdpSocket::bind("127.0.0.1:0").unwrap();
    drop(std::mem::replace(
        &mut node.sockets[0],
        Io::new(placeholder),
    ));
    let socket = UdpSocket::bind(local).unwrap();
    socket.set_nonblocking(true).unwrap();
    node.sockets[0] = Io::new(socket);
    assert_ne!(node.sockets[0].generation(), old_generation);
    node.sync_punches(7500);
    assert!(node.punch_status(7500).is_empty());
    assert_eq!(node.autonomy_resources().unwrap().punch_peers, 0);
    assert!(node.bootstrap_observations(7500).is_empty());
}

#[test]
fn home_restart_reestablishes_relay_then_direct_without_old_punch_transactions() {
    let mut sites = Sites::new();
    sites.pump(0, 6500);
    sites.demand(6500);
    sites.pump(6500, 7500);
    let old: Vec<_> = sites.lab.nodes[1..]
        .iter()
        .map(|n| n.punch_status(7500))
        .collect();
    assert!(old.iter().all(|rows| !rows.is_empty()));
    let mut home = sites.lab.nodes.remove(0);
    let mut address = home.addresses().unwrap()[0];
    address.set_ip("127.0.0.1".parse().unwrap());
    let ticket = home.enrollment.as_ref().unwrap().own.clone();
    let identity = std::mem::replace(
        &mut home.identity,
        mesh_core::identity::Identity::generate().unwrap(),
    );
    let limits = home.limits.clone();
    drop(home);
    let mut home = crate::Node::bind_member(
        identity,
        crate::enrollment::Config {
            ticket,
            authorities: vec![sites.lab.root.public()],
            sequence_file: sites.lab.dir.join("0"),
            legacy_mode: None,
        },
        &[address],
        mesh_core::transport::NetScope::LoopbackLab,
        limits,
        WALL + 7,
        7500,
    )
    .unwrap();
    // Keep the public bootstrap translators; replace the private home backend.
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    home.sockets[0] = Io::new(socket);
    let home_id = home.id();
    assert!(home.punch_status(7500).is_empty());
    sites.lab.nodes.insert(0, home);
    sites.pump(7500, 40_000);
    assert_eq!(sites.business(1, 2, 40_000).next_hop, home_id);
    assert_eq!(sites.business(2, 1, 40_500).next_hop, home_id);
    sites.direct = true;
    sites.pump(41_000, 80_000);
    let before = sites.lab.nodes[0].stats.wire_sent_data;
    assert_eq!(
        sites.business(1, 2, 80_000).next_hop,
        sites.lab.nodes[2].id()
    );
    assert_eq!(
        sites.business(2, 1, 80_500).next_hop,
        sites.lab.nodes[1].id()
    );
    assert_eq!(sites.lab.nodes[0].stats.wire_sent_data, before);
    for (index, previous) in old.iter().enumerate() {
        assert!(
            sites.lab.nodes[index + 1]
                .punch_status(81_000)
                .iter()
                .all(|current| previous
                    .iter()
                    .all(|old| old.transaction != current.transaction))
        );
    }
}

#[test]
fn bootstrap_only_members_punch_and_upgrade_from_relay_without_manual_paths() {
    let mut sites = Sites::new();
    let home = sites.lab.nodes[0].id();
    let a = sites.lab.nodes[1].id();
    let b = sites.lab.nodes[2].id();
    sites.pump(0, 6500);
    for index in 0..2 {
        let external = sites.gateways[index].local_addr().unwrap();
        assert!(
            sites.lab.nodes[index + 1]
                .bootstrap_observations(6500)
                .iter()
                .any(|fact| fact.external_addr == external)
        );
    }
    // Only ordinary business traffic requests connectivity; no explicit connection API.
    sites.demand(6500);
    sites.pump(6500, 12_000);
    let before = sites.lab.nodes[0].stats.wire_sent_data;
    assert_eq!(sites.business(1, 2, 12_000).next_hop, home);
    assert!(sites.lab.nodes[0].stats.wire_sent_data > before);
    assert_eq!(sites.business(2, 1, 12_500).next_hop, home);
    assert!(sites.rejected > 0);

    sites.direct = true;
    // Three first-round attempts were lost. Recovery must wait for the local 24s round
    // plus 2s backoff; a fresh signed announcement is not extra attempt credit.
    sites.pump(13_000, 40_000);
    let before = sites.lab.nodes[0].stats.wire_sent_data;
    let forward = sites.business(1, 2, 40_000);
    let reverse = sites.business(2, 1, 40_500);
    assert_eq!(forward.next_hop, b);
    assert_eq!(reverse.next_hop, a);
    assert_eq!(forward.remote_addr, sites.gateways[1].local_addr().unwrap());
    assert_eq!(reverse.remote_addr, sites.gateways[0].local_addr().unwrap());
    assert_eq!(sites.lab.nodes[0].stats.wire_sent_data, before);
    assert!(sites.outbound.into_iter().all(|sent| sent));
    assert_eq!(sites.dropped, 2);
    assert_eq!(sites.lab.nodes[0].session_count(), 0);
    assert!(
        sites
            .lab
            .nodes
            .iter()
            .all(|node| node.resources().paths <= 8)
    );

    sites.direct = false;
    sites.outbound = [false; 2];
    sites.pump(41_000, 56_000);
    let before = sites.lab.nodes[0].stats.wire_sent_data;
    assert_eq!(sites.business(1, 2, 56_000).next_hop, home);
    assert_eq!(sites.business(2, 1, 56_500).next_hop, home);
    assert!(sites.lab.nodes[0].stats.wire_sent_data > before);

    sites.direct = true;
    sites.outbound = [false; 2];
    sites.pump(57_000, 80_000);
    let before = sites.lab.nodes[0].stats.wire_sent_data;
    assert_eq!(sites.business(1, 2, 80_000).next_hop, b);
    assert_eq!(sites.business(2, 1, 80_500).next_hop, a);
    assert_eq!(sites.lab.nodes[0].stats.wire_sent_data, before);
    assert!(sites.outbound.into_iter().all(|sent| sent));
}
