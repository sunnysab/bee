use super::*;
use crate::session_engine::HalfOpen;
use bee_core::label::Binding;
use serde_json::json;
use std::sync::{Arc, Mutex};

const WALL: u64 = 1_700_000_000;
fn fixture(limits: Limits) -> (Node, Identity, UdpSocket) {
    let server = Identity::generate().unwrap();
    let client = Identity::generate().unwrap();
    let mut trust = Trust::new([0x11; 32]);
    trust.add(server.public(), true, true);
    trust.add(client.public(), false, true);
    let node =
        Node::bind_with_limits(server, trust, &["127.0.0.1:0".parse().unwrap()], limits).unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    (node, client, socket)
}
fn signal(node: &Node, client: &Identity, id: PathId, cookie: [u8; 16], noise: Vec<u8>) -> Vec<u8> {
    ControlSender::default()
        .encode(
            client,
            node.trust.network,
            node.id(),
            &Payload::Signal {
                ticket: None,
                mode: Mode::NeighborAuth,
                id,
                step: 1,
                cookie,
                noise,
            },
            WALL,
        )
        .unwrap()
}
fn echo(node: &Node, client: &Identity, address: SocketAddr, id: PathId) -> Vec<u8> {
    let mut handshake =
        Handshake::new_neighbor(client, &node.trust, node.id(), true, id, WALL).unwrap();
    let cookie = node
        .session_engine
        .cookies()
        .retry(node.trust.network, address, id, WALL)
        .unwrap()
        .cookie;
    signal(node, client, id, cookie, handshake.write().unwrap())
}
fn empty(node: &Node) {
    let r = node.resources();
    assert_eq!(
        (
            r.neighbors,
            r.handshakes,
            r.sessions,
            r.hop_epochs,
            r.paths,
            r.labels,
            r.pending,
            r.responses,
            r.inbox
        ),
        (0, 0, 0, 0, 0, 0, 0, 0, 0)
    );
    assert_eq!(r.retained_packet_bytes, 0);
    assert!(node.path_runtime.routes.is_empty());
    assert!(node.transports.require_hop_auth && node.transports.trusted_sockets.is_empty());
}
fn no_reply(socket: &UdpSocket) {
    assert_eq!(
        socket.recv_from(&mut [0; 1201]).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
}

#[test]
fn retry_precedes_membership_signature_noise_and_state() {
    let (mut node, _, socket) = fixture(Limits::default());
    let outsider = Identity::generate().unwrap();
    let address = socket.local_addr().unwrap();
    let mut frame = signal(&node, &outsider, [1; 16], [0; 16], vec![1; 32]);
    // Even a bad signature may get only a bounded stateless reachability challenge.
    *frame.last_mut().unwrap() ^= 1;
    node.datagram(address, &mut frame, WALL, 0, true).unwrap();
    let mut buffer = [0; 1200];
    let (n, source) = socket.recv_from(&mut buffer).unwrap();
    assert_eq!(source, node.addresses().unwrap()[0]);
    assert_eq!(n, 42);
    let retry = bee_wire::cookie::Retry::decode(&buffer[..n]).unwrap();
    assert_eq!(retry.handshake, [1; 16]);
    assert_eq!(
        (node.stats.signature_checks, node.stats.noise_started),
        (0, 0)
    );
    empty(&node);
    let mut frame = signal(&node, &outsider, [1; 16], retry.cookie, vec![1; 32]);
    assert!(matches!(
        node.datagram(address, &mut frame, WALL, 0, true),
        Err(Error::Invalid("NOT_AUTHORIZED"))
    ));
    assert_eq!(node.stats.signature_checks, 1);
    assert_eq!(node.stats.noise_started, 0);
    empty(&node);
    no_reply(&socket);
}

#[test]
fn wrong_tuple_network_hid_and_expired_cookie_fail_before_signature() {
    let (mut node, client, socket) = fixture(Limits::default());
    let address = socket.local_addr().unwrap();
    let cookie = node
        .session_engine
        .cookies()
        .retry(node.trust.network, address, [1; 16], WALL)
        .unwrap()
        .cookie;
    let other = UdpSocket::bind("127.0.0.2:0").unwrap();
    let cases = [
        (other.local_addr().unwrap(), [1; 16], WALL),
        (address, [2; 16], WALL),
        (address, [1; 16], WALL + 20),
        (address, [1; 16], WALL - 10),
    ];
    for (source, id, wall) in cases {
        let mut frame = signal(&node, &client, id, cookie, vec![1; 32]);
        assert!(node.datagram(source, &mut frame, wall, 0, true).is_err());
    }
    let mut frame = signal(&node, &client, [1; 16], cookie, vec![1; 32]);
    frame[25] ^= 1;
    assert!(node.datagram(address, &mut frame, WALL, 0, true).is_err());
    assert_eq!(
        (node.stats.signature_checks, node.stats.noise_started),
        (0, 0)
    );
    empty(&node);
    no_reply(&socket);
}

#[test]
fn valid_cookie_does_not_excuse_bad_signature_or_invalid_noise() {
    let (mut node, client, socket) = fixture(Limits::default());
    let address = socket.local_addr().unwrap();
    let mut bad_signature = echo(&node, &client, address, [1; 16]);
    *bad_signature.last_mut().unwrap() ^= 1;
    assert!(matches!(
        node.datagram(address, &mut bad_signature, WALL, 0, true),
        Err(Error::Invalid("BAD_SIGNATURE"))
    ));
    empty(&node);
    let cookie = node
        .session_engine
        .cookies()
        .retry(node.trust.network, address, [2; 16], WALL)
        .unwrap()
        .cookie;
    let mut bad_noise = signal(&node, &client, [2; 16], cookie, vec![0; 32]);
    assert!(
        node.datagram(address, &mut bad_noise, WALL, 0, true)
            .is_err()
    );
    empty(&node);
    no_reply(&socket);
}

#[test]
fn spoofed_source_receives_only_retry_and_cannot_echo_it_from_another_tuple() {
    let (mut node, client, victim) = fixture(Limits::default());
    let victim_address = victim.local_addr().unwrap();
    let attacker = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut request = signal(&node, &client, [1; 16], [0; 16], vec![1; 32]);
    node.datagram(victim_address, &mut request, WALL, 0, true)
        .unwrap();
    let mut reply = [0; 42];
    assert_eq!(victim.recv_from(&mut reply).unwrap().0, 42);
    let cookie = bee_wire::cookie::Retry::decode(&reply).unwrap().cookie;
    let mut forged_echo = signal(&node, &client, [1; 16], cookie, vec![1; 32]);
    assert!(matches!(
        node.datagram(
            attacker.local_addr().unwrap(),
            &mut forged_echo,
            WALL,
            0,
            true
        ),
        Err(Error::Invalid("COOKIE_INVALID"))
    ));
    assert!(node.stats.unverified_response_bytes <= 3 * node.stats.unverified_input_bytes);
    empty(&node);
}

#[test]
fn malformed_data_unknown_label_short_and_oversized_frames_are_silent() {
    let (mut node, client, socket) = fixture(Limits::default());
    let address = socket.local_addr().unwrap();
    for mut bytes in [
        vec![0x11],
        vec![0x11; 44],
        vec![0; 1201],
        b"CTRL".to_vec(),
        b"COOK".to_vec(),
        vec![0; 12],
    ] {
        assert!(node.datagram(address, &mut bytes, WALL, 0, true).is_err());
    }
    assert_eq!(node.stats.unverified_response_bytes, 0);
    empty(&node);
    // A validated member's unknown label is also silent, and never creates label state.
    node.add_peer(client.id(), vec![address]).unwrap();
    node.validate_transport(
        client.id(),
        Endpoint {
            tcp: false,
            address,
            socket: 0,
        },
        60_000,
    )
    .unwrap();
    let mut bytes = bee_wire::DataHeader {
        ttl: 8,
        label: 7,
        counter: 0,
    }
    .encode_prefix()
    .unwrap()
    .to_vec();
    bytes.extend([0; 32]);
    assert!(node.datagram(address, &mut bytes, WALL, 0, true).is_err());
    assert_eq!(node.resources().labels, 0);
    assert_eq!(node.stats.unverified_response_bytes, 0);
    no_reply(&socket);
}

#[test]
fn cookie_rotation_uses_monotonic_schedule_and_drops_missed_generations() {
    let (mut node, _, socket) = fixture(Limits::default());
    let address = socket.local_addr().unwrap();
    let cookie = node
        .session_engine
        .cookies()
        .retry(node.trust.network, address, [1; 16], WALL)
        .unwrap()
        .cookie;
    node.rotate_cookies(60_000).unwrap();
    assert!(node.session_engine.cookies().verify(
        node.trust.network,
        address,
        [1; 16],
        &cookie,
        WALL
    ));
    node.rotate_cookies(120_000).unwrap();
    assert!(!node.session_engine.cookies().verify(
        node.trust.network,
        address,
        [1; 16],
        &cookie,
        WALL
    ));
    let current = node
        .session_engine
        .cookies()
        .retry(node.trust.network, address, [1; 16], WALL)
        .unwrap()
        .cookie;
    node.rotate_cookies(119_000).unwrap();
    assert!(node.session_engine.cookies().verify(
        node.trust.network,
        address,
        [1; 16],
        &current,
        WALL
    ));
    node.rotate_cookies(240_000).unwrap();
    assert!(!node.session_engine.cookies().verify(
        node.trust.network,
        address,
        [1; 16],
        &current,
        WALL
    ));
}

#[test]
fn real_udp_unknown_authorized_peer_completes_cookie_and_neighbor_only() {
    let (mut server, identity, socket) = fixture(Limits::default());
    drop(socket);
    let mut client = Node::bind(
        identity,
        server.trust.clone(),
        &["127.0.0.1:0".parse().unwrap()],
    )
    .unwrap();
    client
        .add_peer(server.id(), server.addresses().unwrap())
        .unwrap();
    let hid = client.begin_neighbor(server.id(), WALL, 0).unwrap();
    let initial = client.pending.values().next().unwrap().packet.bytes.clone();
    server.poll(WALL, 0).unwrap();
    empty(&server);
    assert_eq!(
        (server.stats.signature_checks, server.stats.noise_started),
        (0, 0)
    );
    client.poll(WALL, 0).unwrap();
    assert!(
        client.live(0).is_empty(),
        "unauthenticated Retry must not revive a link"
    );
    let retried = client
        .pending
        .values()
        .find(|p| p.packet.bytes[5] == 1)
        .unwrap()
        .packet
        .bytes
        .clone();
    let original = Envelope::decode(&initial, &server.trust, WALL).unwrap();
    let echoed = Envelope::decode(&retried, &server.trust, WALL).unwrap();
    assert_ne!(original.id, echoed.id);
    assert_ne!(
        &initial[initial.len() - 64..],
        &retried[retried.len() - 64..]
    );
    match (original.payload, echoed.payload) {
        (
            Payload::Signal {
                id: a,
                noise: a_noise,
                ..
            },
            Payload::Signal {
                id: b,
                noise: b_noise,
                cookie,
                ..
            },
        ) => {
            assert_eq!((a, b), (hid, hid));
            assert_eq!(a_noise, b_noise);
            assert_ne!(cookie, [0; 16]);
        }
        _ => panic!("expected SIGNAL"),
    }
    for _ in 0..30 {
        server.poll(WALL, 0).unwrap();
        client.poll(WALL, 0).unwrap();
    }
    assert_eq!(
        server.neighbor_epoch(client.id()),
        client.neighbor_epoch(server.id())
    );
    assert!(server.neighbor_epoch(client.id()).is_some());
    assert_eq!(
        (
            server.resources().sessions,
            server.resources().paths,
            server.resources().labels
        ),
        (0, 0, 0)
    );
    assert_eq!(server.stats.cookies_validated, 1);
    assert_eq!(server.transports.neighbors.len(), 1);
}

#[test]
fn concurrent_cookie_echo_retransmissions_have_one_half_open_owner() {
    let (node, client, socket) = fixture(Limits::default());
    let address = socket.local_addr().unwrap();
    let request = echo(&node, &client, address, [1; 16]);
    let shared = Arc::new(Mutex::new(node));
    let workers: Vec<_> = (0..32)
        .map(|_| {
            let shared = Arc::clone(&shared);
            let mut bytes = request.clone();
            std::thread::spawn(move || {
                shared
                    .lock()
                    .unwrap()
                    .datagram(address, &mut bytes, WALL, 0, true)
                    .is_ok()
            })
        })
        .collect();
    assert!(workers.into_iter().all(|w| w.join().unwrap()));
    let node = shared.lock().unwrap();
    assert_eq!(
        (
            node.session_engine.handshakes.len(),
            node.transports.neighbors.len(),
            node.pending.len(),
            node.responses.len()
        ),
        (1, 1, 1, 1)
    );
    assert_eq!(node.stats.noise_started, 1);
    assert!(node.path_runtime.routes.is_empty());
    assert_eq!(
        node.resources().retained_packet_bytes,
        node.pending
            .values()
            .map(|p| p.packet.bytes.capacity())
            .sum::<usize>()
            + node
                .responses
                .values()
                .flat_map(|c| &c.output)
                .map(|p| p.bytes.capacity())
                .sum::<usize>()
    );
    assert_eq!(
        (
            node.session_engine.sessions.len(),
            node.session_engine.hop_keys.len(),
            node.path_runtime.paths.path_count(),
            node.path_runtime.paths.labels.occupied()
        ),
        (0, 0, 0, 0)
    );
}

#[test]
fn queue_neighbor_and_handshake_exhaustion_rejects_before_noise_or_routes() {
    for resource in ["pending", "responses", "neighbor", "handshake"] {
        let limits = Limits {
            pending: 1,
            responses: 1,
            neighbors: 1,
            handshakes: 1,
            ..Limits::default()
        };
        let (mut node, client, socket) = fixture(limits);
        let address = socket.local_addr().unwrap();
        let mut request = echo(&node, &client, address, [1; 16]);
        match resource {
            "pending" => {
                node.pending.insert(
                    [9; 16],
                    Pending {
                        packet: Datagram {
                            tcp: false,
                            socket: 0,
                            next: client.id(),
                            address,
                            bytes: vec![0; 1200],
                        },
                        next_at: 200,
                        attempt: 0,
                        probe: false,
                    },
                );
            }
            "responses" => {
                node.responses.insert(
                    (client.id(), [9; 16]),
                    Cached {
                        expires: WALL + 60,
                        output: vec![],
                    },
                );
            }
            "neighbor" => {
                let other = Identity::generate().unwrap();
                node.trust.add(other.public(), false, true);
                node.add_peer(other.id(), vec!["127.0.0.2:9999".parse().unwrap()])
                    .unwrap();
            }
            "handshake" => {
                node.session_engine.handshakes.insert(
                    [9; 16],
                    HalfOpen {
                        tcp: false,
                        mode: Mode::EndToEnd,
                        neighbor: None,
                        peer: client.id(),
                        state: None,
                        expected_epoch: None,
                        initiator: false,
                        socket: 0,
                        address: None,
                        cookie_retries: 0,
                        expires: 10_000,
                    },
                );
            }
            _ => unreachable!(),
        }
        assert!(
            node.datagram(address, &mut request, WALL, 0, true).is_err(),
            "{resource}"
        );
        assert_eq!(node.stats.noise_started, 0, "{resource}");
        assert!(!node.transports.neighbors.contains_key(&client.id()));
        assert!(!node.path_runtime.routes.contains_key(&client.id()));
        assert_eq!(node.path_runtime.paths.active_count(), 0);
        no_reply(&socket);
    }
}

#[test]
fn label_and_path_budgets_preserve_existing_protocol_state() {
    let (mut node, client, socket) = fixture(Limits {
        labels: 1,
        paths: 1,
        ..Limits::default()
    });
    let address = socket.local_addr().unwrap();
    node.add_peer(client.id(), vec![address]).unwrap();
    node.validate_transport(
        client.id(),
        Endpoint {
            tcp: false,
            address,
            socket: 0,
        },
        60_000,
    )
    .unwrap();
    let label = node
        .path_runtime
        .paths
        .labels
        .allocate(Binding::pending(
            node.trust.network,
            [8; 16],
            1,
            client.id(),
            Action::Deliver {
                peer: client.id(),
                epoch: [3; 16],
            },
            IngressMode::HopAuth { epoch: [4; 16] },
            60,
        ))
        .unwrap();
    let request = Payload::Request(Request {
        path: [1; 16],
        generation: 1,
        epoch: [3; 16],
        source: client.id(),
        target: node.id(),
        hops: vec![client.id(), node.id()],
        lease: 60,
        policy_hint: 0,
        frame_budget: 1200,
    });
    let mut raw = ControlSender::default()
        .encode(&client, node.trust.network, node.id(), &request, WALL)
        .unwrap();
    assert!(matches!(
        node.datagram(address, &mut raw, WALL, 0, true),
        Err(Error::Invalid("LABEL_RESOURCE_LIMITED"))
    ));
    assert_eq!(
        node.path_runtime.paths.labels.get(label).unwrap().path,
        [8; 16]
    );
    assert_eq!(node.path_runtime.paths.path_count(), 0);
    assert_eq!(node.path_runtime.paths.labels.occupied(), 1);
    no_reply(&socket);
}

#[test]
fn invalid_resource_and_rate_configuration_is_rejected() {
    assert!(
        Limits {
            ip_entries: 0,
            ..Limits::default()
        }
        .validate(1)
        .is_err()
    );
    assert!(
        Limits {
            retries: Rate {
                burst: 0,
                per_second: 1
            },
            ..Limits::default()
        }
        .validate(1)
        .is_err()
    );
}

fn rss() -> Option<usize> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|line| {
            line.strip_prefix("VmRSS:")
                .and_then(|s| s.split_whitespace().next()?.parse::<usize>().ok())
                .map(|kb| kb * 1024)
        })
}
#[test]
fn admission_under_pressure() {
    let (mut node, client, socket) = fixture(Limits::default());
    let mut frame = signal(&node, &client, [1; 16], [0; 16], vec![1; 32]);
    let mut max_ips = 0;
    let mut max_prefixes = 0;
    let mut midpoint_rss = None;
    for i in 0u64..100_000 {
        let now = i * 10;
        if i % 1000 == 0 {
            node.poll(WALL + now / 1000, now).unwrap();
        }
        // A spoofed unsigned timestamp stays fresh without performing any signing work.
        frame[25 + 104..25 + 112].copy_from_slice(&(WALL + now / 1000).to_be_bytes());
        frame[25 + 112..25 + 120].copy_from_slice(&(WALL + now / 1000 + 60).to_be_bytes());
        let ip = if i < 60_000 {
            [127, 1, ((i / 250) % 8) as u8, (i % 250 + 1) as u8]
        } else {
            [127, ((i / 256) % 250 + 1) as u8, (i % 250) as u8, 1]
        };
        let address = SocketAddr::from((ip, socket.local_addr().unwrap().port()));
        let before = node.stats.unverified_response_bytes;
        let _ = node.datagram(address, &mut frame, WALL + now / 1000, now, true);
        assert!(node.stats.unverified_response_bytes - before <= 3 * frame.len() as u64);
        if i % 1000 == 999 {
            let r = node.resources();
            max_ips = max_ips.max(r.source_ips);
            max_prefixes = max_prefixes.max(r.prefixes);
            assert!(
                r.source_ips <= node.limits.ip_entries && r.prefixes <= node.limits.prefix_entries
            );
            assert_eq!(r.retained_packet_bytes, 0);
        }
        if i == 50_000 {
            midpoint_rss = rss();
        }
    }
    empty(&node);
    assert_eq!(
        (node.stats.signature_checks, node.stats.noise_started),
        (0, 0)
    );
    assert!(node.stats.unverified_response_bytes <= 3 * node.stats.unverified_input_bytes);
    println!(
        "ADMISSION_PRESSURE={}",
        json!({"packets":100000,"clock":"simulated_monotonic_ms","duration_ms":1000000,"cookie_key_rotations":node.stats.cookie_key_rotations,"source_injection":"in_process_loopback_only_not_raw_ip_spoofing","unverified_input_bytes":node.stats.unverified_input_bytes,"unverified_response_bytes":node.stats.unverified_response_bytes,"max_source_entries":max_ips,"max_prefix_entries":max_prefixes,"source_limit":node.limits.ip_entries,"prefix_limit":node.limits.prefix_entries,"signature_checks":node.stats.signature_checks,"noise_started":node.stats.noise_started,"persistent_neighbors":node.transports.neighbors.len(),"handshakes":node.session_engine.handshakes.len(),"queued_packet_bytes":node.resources().retained_packet_bytes,"midpoint_rss_bytes":midpoint_rss,"final_rss_bytes":rss()})
    );
}

#[test]
fn public_global_half_open_limit_and_timeout_do_not_publish_keys() {
    let (mut node, _, _) = fixture(Limits::default());
    let mut sockets = Vec::new();
    for i in 1..=33u8 {
        let client = Identity::generate().unwrap();
        node.trust.add(client.public(), false, true);
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let mut frame = echo(&node, &client, address, [i; 16]);
        let result = node.datagram(address, &mut frame, WALL, 0, true);
        if i <= 32 {
            result.unwrap();
        } else {
            assert!(matches!(
                result,
                Err(Error::Invalid("HANDSHAKE_RESOURCE_OR_ID_COLLISION"))
            ));
            assert!(!node.transports.neighbors.contains_key(&client.id()));
        }
        sockets.push(socket);
    }
    assert_eq!(
        (
            node.session_engine.handshakes.len(),
            node.transports.neighbors.len(),
            node.pending.len()
        ),
        (32, 32, 32)
    );
    assert_eq!(node.stats.noise_started, 32);
    assert!(
        node.path_runtime.routes.is_empty(),
        "incomplete Noise must not publish control routes"
    );
    assert_eq!(
        (
            node.session_engine.hop_keys.len(),
            node.session_engine.sessions.len(),
            node.path_runtime.paths.path_count(),
            node.path_runtime.paths.labels.occupied()
        ),
        (0, 0, 0, 0)
    );
    for now in [10_000, 11_000, 13_000, 17_000, 21_000, 25_000] {
        node.poll(WALL + now / 1000, now).unwrap();
    }
    assert!(
        node.session_engine.handshakes.is_empty()
            && node.transports.neighbors.is_empty()
            && node.path_runtime.routes.is_empty()
            && node.pending.is_empty()
    );
    assert_eq!(node.path_runtime.paths.active_count(), 0);
}

#[test]
fn unsolicited_wrong_source_and_repeated_retry_cannot_reactivate_a_link() {
    let (mut server, identity, socket) = fixture(Limits::default());
    drop(socket);
    let mut client = Node::bind(
        identity,
        server.trust.clone(),
        &["127.0.0.1:0".parse().unwrap()],
    )
    .unwrap();
    client
        .add_peer(server.id(), server.addresses().unwrap())
        .unwrap();
    let id = client.begin_neighbor(server.id(), WALL, 0).unwrap();
    let address = server.addresses().unwrap()[0];
    let mut retry = bee_wire::cookie::Retry {
        handshake: id,
        bucket: (WALL / 10) as u32,
        cookie: [1; 16],
    }
    .encode()
    .unwrap();
    let outsider = UdpSocket::bind("127.0.0.2:0").unwrap();
    assert!(
        client
            .datagram(outsider.local_addr().unwrap(), &mut retry, WALL, 0, true)
            .is_err()
    );
    assert_eq!(client.session_engine.handshakes[&id].cookie_retries, 0);
    // Matching a local transaction is still not identity or DATA/Relay authorization.
    for _ in 0..2 {
        client.datagram(address, &mut retry, WALL, 0, true).unwrap();
    }
    assert!(client.datagram(address, &mut retry, WALL, 0, true).is_err());
    assert_eq!(client.pending.len(), 1);
    assert!(client.live(0).is_empty());
    assert!(client.neighbor_epoch(server.id()).is_none());
    assert_eq!(
        (
            client.session_engine.sessions.len(),
            client.path_runtime.paths.path_count(),
            client.path_runtime.paths.labels.occupied()
        ),
        (0, 0, 0)
    );
    server.poll(WALL, 0).unwrap();
    assert!(server.transports.neighbors.is_empty());
}

#[test]
fn cookie_return_path_cannot_rebind_an_existing_neighbor() {
    let (mut node, client, socket) = fixture(Limits::default());
    let old = socket.local_addr().unwrap();
    node.add_peer(client.id(), vec![old]).unwrap();
    let new = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut frame = echo(&node, &client, new, [1; 16]);
    assert!(matches!(
        node.datagram(new, &mut frame, WALL, 0, true),
        Err(Error::Invalid("REBINDING_REQUIRES_CHALLENGE"))
    ));
    assert_eq!(
        node.transports.neighbors[&client.id()]
            .endpoints
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        vec![old]
    );
    assert!(node.session_engine.handshakes.is_empty() && node.session_engine.hop_keys.is_empty());
}

#[test]
fn previous_bucket_cookie_is_accepted_but_incomplete_neighbor_expires() {
    let (mut node, client, socket) = fixture(Limits::default());
    let address = socket.local_addr().unwrap();
    let mut request = echo(&node, &client, address, [1; 16]);
    node.datagram(address, &mut request, WALL + 10, 0, true)
        .unwrap();
    assert_eq!(
        (
            node.stats.cookies_validated,
            node.session_engine.handshakes.len()
        ),
        (1, 1)
    );
    assert_eq!(
        (
            node.session_engine.sessions.len(),
            node.session_engine.hop_keys.len(),
            node.path_runtime.paths.path_count()
        ),
        (0, 0, 0)
    );
    node.poll(WALL + 20, 10_000).unwrap();
    assert!(
        node.session_engine.handshakes.is_empty()
            && node.transports.neighbors.is_empty()
            && node.path_runtime.routes.is_empty()
    );
}

#[test]
fn path_and_inbox_caps_do_not_expand_or_replace_active_labels() {
    let (mut server, identity, socket) = fixture(Limits {
        paths: 1,
        inbox: 1,
        ..Limits::default()
    });
    drop(socket);
    let mut client = Node::bind_with_limits(
        identity,
        server.trust.clone(),
        &["127.0.0.1:0".parse().unwrap()],
        Limits {
            paths: 1,
            ..Limits::default()
        },
    )
    .unwrap();
    client
        .add_peer(server.id(), server.addresses().unwrap())
        .unwrap();
    client.begin_neighbor(server.id(), WALL, 0).unwrap();
    for _ in 0..30 {
        server.poll(WALL, 0).unwrap();
        client.poll(WALL, 0).unwrap();
    }
    client.begin_session(server.id(), WALL, 0).unwrap();
    for _ in 0..30 {
        server.poll(WALL, 0).unwrap();
        client.poll(WALL, 0).unwrap();
    }
    let route = client
        .install(vec![client.id(), server.id()], 60, WALL, 0)
        .unwrap();
    for _ in 0..30 {
        server.poll(WALL, 0).unwrap();
        client.poll(WALL, 0).unwrap();
    }
    assert!(client.is_active(route, 0));
    assert!(matches!(
        client.install(vec![client.id(), server.id()], 60, WALL, 0),
        Err(Error::Invalid("PATH_RESOURCE_LIMITED"))
    ));
    let remote = Payload::Request(Request {
        path: [99; 16],
        generation: 1,
        source: client.id(),
        target: server.id(),
        hops: vec![client.id(), server.id()],
        epoch: client.session_epoch(server.id()).unwrap(),
        lease: 60,
        policy_hint: 0,
        frame_budget: 1200,
    });
    let mut raw = ControlSender::default()
        .encode(
            &client.identity,
            server.trust.network,
            server.id(),
            &remote,
            WALL,
        )
        .unwrap();
    assert!(matches!(
        server.datagram(client.addresses().unwrap()[0], &mut raw, WALL, 0, true),
        Err(Error::Invalid("PATH_RESOURCE_LIMITED"))
    ));
    assert_eq!(
        (
            server.path_runtime.paths.path_count(),
            server.path_runtime.paths.labels.occupied()
        ),
        (1, 1)
    );
    for _ in 0..2 {
        client
            .send_ip(route, &experiment::ipv4(b"bounded inbox"), 1, None, 0)
            .unwrap();
    }
    server.poll(WALL, 0).unwrap();
    assert_eq!(server.inbox.len(), 1);
    assert_eq!(
        server.stats.drop_reasons.get("INBOX_RESOURCE_LIMITED"),
        Some(&1)
    );
    assert_eq!(
        server.resources().retained_packet_bytes,
        server
            .pending
            .values()
            .map(|p| p.packet.bytes.capacity())
            .sum::<usize>()
            + server
                .responses
                .values()
                .flat_map(|c| &c.output)
                .map(|p| p.bytes.capacity())
                .sum::<usize>()
            + server.inbox[0].packet.capacity()
    );
}

#[test]
fn valid_cookie_bad_signature_flood_has_bounded_work_and_no_state() {
    let (mut node, client, socket) = fixture(Limits::default());
    let address = socket.local_addr().unwrap();
    let mut frame = echo(&node, &client, address, [1; 16]);
    let signature = frame.len() - 64;
    frame[signature] ^= 1;
    let mut rejected = 0;
    for now in 0..10_000 {
        if node.datagram(address, &mut frame, WALL, now, true).is_err() {
            rejected += 1;
        }
    }
    assert_eq!(rejected, 10_000);
    assert!(node.stats.signature_checks > 0);
    assert!(
        node.stats.signature_checks
            <= node.limits.signatures.burst + 10 * node.limits.signatures.per_second
    );
    assert_eq!(
        (
            node.stats.noise_started,
            node.stats.unverified_response_bytes
        ),
        (0, 0)
    );
    assert_eq!(node.admission.entries(), (0, 0));
    empty(&node);
    no_reply(&socket);
}

#[test]
fn cookie_admission_and_timeout_do_not_replace_preset_control_routes() {
    let (mut node, client, socket) = fixture(Limits::default());
    let relay = Identity::generate().unwrap();
    node.trust.add(relay.public(), true, true);
    node.add_peer(relay.id(), vec!["127.0.0.3:9999".parse().unwrap()])
        .unwrap();
    node.set_route(client.id(), relay.id()).unwrap();
    let mut frame = echo(&node, &client, socket.local_addr().unwrap(), [1; 16]);
    node.datagram(socket.local_addr().unwrap(), &mut frame, WALL, 0, true)
        .unwrap();
    assert_eq!(node.path_runtime.routes[&client.id()], relay.id());
    node.poll(WALL + 10, 10_000).unwrap();
    assert!(!node.transports.neighbors.contains_key(&client.id()));
    assert_eq!(node.path_runtime.routes[&client.id()], relay.id());
}
