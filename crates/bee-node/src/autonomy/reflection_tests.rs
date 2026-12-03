use super::Body;
use super::tests::Lab;
use crate::address_fields;
use bee_core::control::Payload;
use std::net::SocketAddr;

const WALL: u64 = 1000;
const EXTERNAL: &str = "127.0.0.2:45000";

// The authenticated responder controls this observation, not the caller's identity or path.
fn reply(lab: &mut Lab, source: usize, target: usize, mismatch: bool) {
    let peer = lab.nodes[source].id();
    lab.nodes[target].probe_all(WALL + 1, 1000).unwrap();
    let (id, token) = lab.nodes[target]
        .challenges
        .iter()
        .find(|(_, c)| c.peer == peer)
        .map(|(id, c)| (*id, c.value))
        .unwrap();
    let mut challenge = token;
    if mismatch {
        challenge[0] ^= 1;
    }
    let (family, port, ip) = address_fields(EXTERNAL.parse().unwrap());
    let payload = Payload::ProbeAck {
        id,
        path: [0; 16],
        challenge,
        candidate: 0,
        family,
        port,
        ip,
    };
    let target_id = lab.nodes[target].id();
    let address = lab.nodes[target].addresses().unwrap()[0];
    let endpoint = lab.nodes[source].udp_endpoint(target_id, address).unwrap();
    let packet = lab.nodes[source]
        .sign_packet(
            target_id,
            target_id,
            &payload,
            WALL + 1,
            1000,
            Some(endpoint),
        )
        .unwrap();
    lab.nodes[source].transmit(&packet, 1000).unwrap();
    lab.nodes[target].poll(WALL + 1, 1100).unwrap();
}

fn advertised(lab: &mut Lab, node: usize, now: u64) -> bool {
    let external: SocketAddr = EXTERNAL.parse().unwrap();
    lab.nodes[node]
        .local_node_endpoints(now)
        .unwrap()
        .iter()
        .any(|hint| hint.address == external)
}

#[test]
fn a_translating_bootstrap_udp_path_publishes_the_actual_observed_socket() {
    let mut lab = Lab::with_relay_data(2, false);
    let home = lab.nodes[0].id();
    let client = lab.nodes[1].id();
    let home_addr = lab.nodes[0].addresses().unwrap()[0];
    let client_addr = lab.nodes[1].addresses().unwrap()[0];
    let proxy = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    proxy.set_nonblocking(true).unwrap();
    let external = proxy.local_addr().unwrap();
    // The owned test proxy translates one exact pair; it does not emulate a NAT policy.
    lab.nodes[1].transports.neighbors.remove(&home);
    lab.nodes[1].path_runtime.routes.remove(&home);
    lab.nodes[1]
        .enrollment
        .as_mut()
        .unwrap()
        .autonomy
        .directory
        .remove(&home);
    let ticket = lab.nodes[0].enrollment.as_ref().unwrap().own.clone();
    lab.nodes[1]
        .add_bootstrap(ticket, vec![external], WALL, 0)
        .unwrap();
    let mut buffer = [0; 1200];
    for now in (0..=6500).step_by(25) {
        for _ in 0..4 {
            for _ in 0..64 {
                match proxy.recv_from(&mut buffer) {
                    Ok((length, source)) if source == home_addr || source == client_addr => {
                        let target = if source == home_addr {
                            client_addr
                        } else {
                            home_addr
                        };
                        proxy.send_to(&buffer[..length], target).unwrap();
                    }
                    Ok(_) => panic!("unexpected proxy peer"),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(error) => panic!("proxy receive: {error}"),
                }
            }
            for node in &mut lab.nodes {
                node.poll(WALL + now / 1000, now).unwrap();
            }
        }
    }
    let facts = lab.nodes[1].bootstrap_observations(6500);
    assert!(
        facts
            .iter()
            .any(|fact| fact.external_addr == external && fact.local_addr == client_addr)
    );
    let records = lab.nodes[0]
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .topology
        .records(WALL + 6, 6500);
    assert!(records.iter().any(|record| record.id() == client
        && matches!(&record.body, Body::Node { endpoints, .. } if endpoints.iter().any(|hint| hint.address == external))));
    let endpoints = lab.nodes[1].local_node_endpoints(6500).unwrap();
    let reflected = endpoints
        .iter()
        .find(|hint| hint.address == external)
        .unwrap();
    let bound = endpoints
        .iter()
        .find(|hint| hint.address == client_addr)
        .unwrap();
    assert!(
        reflected.priority < bound.priority,
        "authenticated reflection must precede the bind candidate"
    );
    assert_eq!(lab.nodes[1].resources().paths, 0);
    assert_eq!(lab.nodes[1].session_count(), 0);
}

#[test]
fn authenticated_bootstrap_reflection_is_only_a_finite_signed_hint() {
    let mut lab = Lab::new(2);
    lab.pump(0, 1000);
    reply(&mut lab, 0, 1, false);
    assert!(advertised(&mut lab, 1, 1100));
    assert_eq!(lab.nodes[1].resources().paths, 0);
    assert_eq!(lab.nodes[1].session_count(), 0);
    assert!(!advertised(&mut lab, 1, 31_100));
}

#[test]
fn a_reflected_private_wan_is_kept_only_by_a_loopback_lab() {
    use crate::autonomy::reflected_observation_refused;
    let loopback = [SocketAddr::from(([127, 0, 0, 1], 47817u16))];
    let production = [SocketAddr::from(([192, 0, 2, 10], 47817u16))];
    // A loopback lab keeps the honest answer its own translator reported.
    assert!(!reflected_observation_refused(
        "127.0.0.2".parse().unwrap(),
        &loopback
    ));
    // A production host refuses every special-use block a hostile member could name ...
    for denied in [
        "127.0.0.2",
        "10.0.0.5",
        "192.168.1.9",
        "100.64.1.3",
        "169.254.1.1",
        "::1",
        "fd00::1",
    ] {
        assert!(
            reflected_observation_refused(denied.parse().unwrap(), &production),
            "{denied}"
        );
    }
    // ... and keeps the ordinary public WAN.
    assert!(!reflected_observation_refused(
        "8.8.8.8".parse().unwrap(),
        &production
    ));
}

#[test]
fn wrong_challenge_and_non_bootstrap_cannot_publish_a_reflection() {
    let mut lab = Lab::new(2);
    lab.pump(0, 1000);
    reply(&mut lab, 0, 1, true);
    assert!(!advertised(&mut lab, 1, 1100));
    reply(&mut lab, 1, 0, false);
    assert!(!advertised(&mut lab, 0, 1100));
}

#[test]
fn bootstrap_revocation_withdraws_its_reflected_hint_and_queued_publication() {
    let mut lab = Lab::new(2);
    lab.pump(0, 1000);
    reply(&mut lab, 0, 1, false);
    assert!(advertised(&mut lab, 1, 1100));
    assert!(lab.nodes[1].current_local_publication(1100).is_some());
    let mut claims = lab.nodes[0].enrollment.as_ref().unwrap().own.claims.clone();
    claims.revision += 1;
    claims.revoked = true;
    claims.data = false;
    claims.relay = false;
    let ticket = bee_core::membership::Ticket::sign(claims, &lab.root).unwrap();
    lab.nodes[1]
        .admit_member_ticket(ticket, WALL + 2, 2000)
        .unwrap();
    assert!(!advertised(&mut lab, 1, 2000));
    assert!(lab.nodes[1].current_local_publication(2000).is_none());
}

#[cfg(all(target_os = "linux", feature = "connectivity"))]
#[test]
fn native_dynamic_bootstrap_stays_metadata_until_authenticated_discovery() {
    use crate::permit::tests::with_synthetic_native_spec;
    use bee_core::{
        Error,
        discovery::Directory,
        native::{Endpoint, Host, Protocol},
    };
    // `declared` pins the remote in the declaration's own endpoint list, which is the only way a
    // permit-backed Node admits a tuple it never authorized as a dynamic peer. `known` decides
    // whether the declaration names the peer at all.
    for (discovery, known, own_ticket, declared, accepted) in [
        (true, true, false, false, true),
        (false, true, false, false, false),
        (true, false, false, false, false),
        (true, true, true, false, false),
        (false, true, false, true, true),
    ] {
        let mut lab = Lab::new(2);
        let public = lab.nodes[0].identity.public();
        let ticket = lab.nodes[usize::from(own_ticket)]
            .enrollment
            .as_ref()
            .unwrap()
            .own
            .clone();
        let peer = bee_core::identity::node_id(&ticket.claims.subject);
        let remote: SocketAddr = "183.162.100.65:52007".parse().unwrap();
        let node = &mut lab.nodes[1];
        node.transports.neighbors.clear();
        node.path_runtime.routes.clear();
        let peers: Vec<_> = if known { vec![public] } else { vec![] };
        with_synthetic_native_spec(
            node,
            &peers,
            |spec| {
                spec.discovery_peers = discovery;
                if declared {
                    spec.allowed_endpoints = vec![Endpoint {
                        host: Host::new("work").unwrap(),
                        protocol: Protocol::Udp,
                        address: remote,
                    }];
                }
            },
            |node| {
                let native = node.native_io.native.as_ref().unwrap().core().clone();
                let state = &mut node.enrollment.as_mut().unwrap().autonomy;
                state.directory = Directory::new_native(native).unwrap();
                state.bootstrap.clear();
                state.seeds.clear();
                let before = node.stats.udp_sent_frames;
                let result = node.add_bootstrap(ticket.clone(), vec![remote], WALL, 0);
                assert_eq!(
                    result.is_ok(),
                    accepted,
                    "{discovery}/{known}/{own_ticket}/{declared}: {result:?}"
                );
                assert_eq!(node.stats.udp_sent_frames, before);
                // A pinned tuple becomes a Neighbor directly. A dynamic role admits it only as a
                // candidate first, so no Neighbor exists until a handshake authenticates it.
                let direct = accepted && declared;
                assert_eq!(
                    node.transports.neighbors.contains_key(&peer),
                    direct,
                    "{discovery}/{known}/{own_ticket}/{declared}"
                );
                assert_eq!(node.path_runtime.routes.contains_key(&peer), direct);
                if accepted {
                    assert!(
                        node.enrollment
                            .as_ref()
                            .unwrap()
                            .autonomy
                            .bootstrap
                            .contains(&peer)
                    );
                    // A repeated pin is either the same configuration again or another candidate
                    // for a peer that is still only a candidate; neither may create a second
                    // Neighbor or spend a datagram.
                    let repeated = node.add_bootstrap(ticket, vec![remote], WALL, 0);
                    if direct {
                        assert!(matches!(
                            repeated,
                            Err(Error::Invalid("BOOTSTRAP_ALREADY_CONFIGURED"))
                        ));
                    } else {
                        // A dynamic candidate is not a Neighbor yet, so a repeated pin is either the
                        // same configuration again or one more candidate, and neither spends a
                        // datagram or creates routing state.
                        assert!(repeated.is_ok(), "{repeated:?}");
                        assert!(!node.transports.neighbors.contains_key(&peer));
                        assert_eq!(node.stats.udp_sent_frames, before);
                    }
                }
            },
        );
    }
}
