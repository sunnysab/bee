//! Rebinding integration over real loopback UDP.
//!
//! This is a *controlled source-port change* of a socket the test itself owns, not an
//! operator-observed NAT mapping: no NAT device, port-allocation policy or external address is
//! involved, so nothing here is NAT evidence.
use crate::experiment::{self, WALL};
use crate::telemetry::DropReason;
use bee_core::control::{Envelope, Payload};
use bee_wire::{DataHeader, FrameKind, classify};
use std::net::UdpSocket;

const PAYLOAD: &[u8] = b"mesh rebinding business frame";
const AT: u64 = 1_000;

fn drain(socket: &UdpSocket) -> usize {
    let mut buffer = [0u8; 2048];
    let mut count = 0;
    while socket.recv_from(&mut buffer).is_ok() {
        count += 1;
    }
    count
}

/// Only business DATA counts as a regression; stale control retransmissions to a retired tuple
/// are pre-existing behaviour and are not what this test forbids.
fn drain_data(socket: &UdpSocket) -> usize {
    let mut buffer = [0u8; 2048];
    let mut count = 0;
    while let Ok((n, _)) = socket.recv_from(&mut buffer) {
        if classify(&buffer[..n]) == FrameKind::Data {
            count += 1;
        }
    }
    count
}

#[test]
fn lost_probe_then_recover() {
    let mut nodes = experiment::setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
    experiment::session(&mut nodes, 0, 2, 0).unwrap();
    let forward = experiment::path(&mut nodes, &[0, 1, 2], 0).unwrap();
    experiment::path(&mut nodes, &[2, 1, 0], 0).unwrap();
    let source = nodes[0].id();
    let relay = nodes[1].id();
    let sink = nodes[2].id();
    let old_address = nodes[0].addresses().unwrap()[0];
    let label = nodes[0].path_runtime.paths.route(forward, 0).unwrap().label;
    let epoch_a = nodes[0].session_epoch(sink).unwrap();
    let epoch_b = nodes[2].session_epoch(source).unwrap();
    let noise_started = (nodes[0].stats.noise_started, nodes[2].stats.noise_started);
    experiment::pump(&mut nodes, 0).unwrap();

    // Controlled source-port change of a socket this test owns, not an operator NAT mapping.
    let replacement = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    replacement.set_nonblocking(true).unwrap();
    let new_address = replacement.local_addr().unwrap();
    nodes[0]
        .replace_direct_socket(0, replacement.into())
        .unwrap();
    let relay_address = nodes[1].addresses().unwrap()[0];
    let (family, port, ip) = crate::address_fields(new_address);

    // First challenge: the probe is produced but deliberately withheld (lost on the wire).
    let big = experiment::ipv4(&[0x44; 880]);
    nodes[0].send_ip(forward, &big, 8, None, AT).unwrap();
    nodes[1].poll(WALL + AT / 1000, AT).unwrap();
    assert_eq!(nodes[1].transports.rebindings.candidate_count(), 1);
    let lost = capture_probe(&nodes[0].transports.sockets[0], &nodes[1], AT);
    let (lost_id, lost_path, lost_token, lost_candidate) = match &lost {
        Payload::Probe {
            id,
            path,
            challenge,
            candidate,
            mtu_blocked: false,
        } => (*id, *path, *challenge, *candidate),
        other => panic!("expected a challenge PROBE, got {other:?}"),
    };
    assert_eq!(nodes[1].stats.rebind_commits, 0);
    assert_eq!(
        nodes[1].endpoint(source, AT, None).unwrap(),
        old_address,
        "the old transport stays Active while the challenge is unanswered"
    );

    // Past the 5s challenge deadline: the descriptor must be reaped inside the same poll that
    // observes the next fresh DATA, so a new token appears without waiting for the 30s TTL.
    let later = AT + 6_000;
    nodes[0]
        .send_ip(forward, &experiment::ipv4(&[0x55; 880]), 8, None, later)
        .unwrap();
    nodes[1].poll(WALL + later / 1000, later).unwrap();
    assert_eq!(
        nodes[1].transports.rebindings.candidate_count(),
        1,
        "exactly one fresh candidate, not a reused expired one"
    );
    assert_eq!(
        nodes[1].endpoint(source, later, None).unwrap(),
        old_address,
        "the expired challenge never moved the Active transport"
    );

    // Skip the retransmissions of the reaped challenge and read the fresh one.
    let mut buffer = [0u8; 1200];
    let mut fresh = None;
    while let Ok((n, _)) = nodes[0].transports.sockets[0].recv_from(&mut buffer) {
        let Ok(envelope) = Envelope::decode(&buffer[..n], &nodes[1].trust, WALL + later / 1000)
        else {
            continue;
        };
        if let Payload::Probe {
            id,
            path,
            challenge,
            candidate,
            mtu_blocked: false,
        } = envelope.payload
            && challenge != lost_token
        {
            fresh = Some((id, path, challenge, candidate));
        }
    }
    let (id, path, token, candidate) = fresh.expect("a fresh challenge after the deadline");
    assert_ne!(token, lost_token, "a new challenge needs a new token");

    // The old token is dead: it cannot commit even though its Identifier still existed.
    let stale = Payload::ProbeAck {
        id: lost_id,
        path: lost_path,
        challenge: lost_token,
        candidate: lost_candidate,
        family,
        port,
        ip,
    };
    let rejected = nodes[1].stats.rebind_rejected;
    let _ = send_ack(&mut nodes[0], relay, relay_address, &stale, later);
    nodes[1].poll(WALL + later / 1000, later).unwrap();
    assert_eq!(
        nodes[1].stats.rebind_commits, 0,
        "an expired challenge cannot switch"
    );
    assert!(
        nodes[1].stats.rebind_rejected > rejected,
        "the stale answer is rejected: {:?}",
        nodes[1].stats
    );
    assert_eq!(
        nodes[1].endpoint(source, later, None).unwrap(),
        old_address,
        "the old tuple still carries traffic after the stale answer"
    );

    // The fresh challenge completes normally.
    let good = Payload::ProbeAck {
        id,
        path,
        challenge: token,
        candidate,
        family,
        port,
        ip,
    };
    let _ = send_ack(&mut nodes[0], relay, relay_address, &good, later);
    nodes[1].poll(WALL + later / 1000, later).unwrap();
    assert_eq!(nodes[1].stats.rebind_commits, 1, "one commit");
    assert_eq!(
        nodes[1].endpoint(source, later, None).unwrap(),
        new_address,
        "the fresh challenge publishes the new pair"
    );

    // Business traffic and the encrypted context survived the whole recovery.
    let after = nodes[0]
        .send_ip(forward, &experiment::ipv4(PAYLOAD), 8, None, later)
        .unwrap();
    assert!(DataHeader::decode(&after).unwrap().counter > 0);
    experiment::pump(&mut nodes, later).unwrap();
    assert_eq!(
        nodes[2].receive_ip().unwrap().packet,
        experiment::ipv4(PAYLOAD)
    );
    assert_eq!(nodes[0].session_epoch(sink), Some(epoch_a));
    assert_eq!(nodes[2].session_epoch(source), Some(epoch_b));
    assert_eq!(nodes[0].session_count(), 1);
    assert_eq!(nodes[2].session_count(), 1);
    assert_eq!(
        nodes[0]
            .path_runtime
            .paths
            .route(forward, later / 1000)
            .unwrap()
            .label,
        label
    );
    assert_eq!(
        (nodes[0].stats.noise_started, nodes[2].stats.noise_started),
        noise_started,
        "recovery after a lost probe never re-handshakes"
    );
    let resources = nodes[1].resources();
    assert!(resources.rebind_candidates <= 1, "candidate table bounded");
    assert!(resources.rebind_probes <= 1, "probe cache bounded");
    assert!(
        resources.rebind_endpoints <= 8,
        "endpoint table stayed bounded: {}",
        resources.rebind_endpoints
    );
    println!(
        "RB_TESTS={}",
        serde_json::json!({
            "scenario_id": "lost_probe_then_recover",
            "status": "executed",
            "rejected": nodes[1].stats.rebind_rejected,
            "commits": nodes[1].stats.rebind_commits,
            "candidates": nodes[1].stats.rebind_candidates,
        })
    );
}

#[test]
fn rb01_source_port_migration() {
    // A-R-B with authenticated Neighbors, one E2E Session and both directed Paths installed.
    let mut nodes = experiment::setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
    experiment::session(&mut nodes, 0, 2, 0).unwrap();
    let forward = experiment::path(&mut nodes, &[0, 1, 2], 0).unwrap();
    let backward = experiment::path(&mut nodes, &[2, 1, 0], 0).unwrap();
    let source = nodes[0].id();
    let relay = nodes[1].id();
    let sink = nodes[2].id();
    let old_address = nodes[0].addresses().unwrap()[0];
    assert_eq!(
        nodes[1].endpoint(source, 0, None).unwrap(),
        old_address,
        "R must start on A's original tuple"
    );
    let label = nodes[0].path_runtime.paths.route(forward, 0).unwrap().label;
    let epoch_a = nodes[0].session_epoch(sink).unwrap();
    let epoch_b = nodes[2].session_epoch(source).unwrap();
    let hop = nodes[0].neighbor_epoch(relay).unwrap();
    let noise_started = (nodes[0].stats.noise_started, nodes[2].stats.noise_started);
    // One genuine frame first: it fixes the Counter baseline the switch must not reset.
    let baseline = experiment::ipv4(PAYLOAD);
    let first = nodes[0].send_ip(forward, &baseline, 8, None, 0).unwrap();
    let base_counter = DataHeader::decode(&first).unwrap().counter;
    experiment::pump(&mut nodes, 0).unwrap();
    assert_eq!(nodes[2].receive_ip().unwrap().packet, baseline);
    assert_eq!(nodes[1].stats.forwarded, 1);
    let forwarded = nodes[1].stats.forwarded;
    let delivered = nodes[2].stats.delivered;
    let unknown_before = nodes[1]
        .stats
        .drop_reasons
        .get(&DropReason::Other)
        .copied()
        .unwrap_or(0);

    // The test owns A's socket, so it can bind a second loopback port and move the *same* node
    // onto it: an external source-tuple change, not a second identity and not a new key.
    let old_socket = nodes[0].transports.sockets[0].try_clone().unwrap();
    drain(&old_socket);
    let replacement = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    replacement.set_nonblocking(true).unwrap();
    let new_address = replacement.local_addr().unwrap();
    assert_ne!(new_address, old_address);
    nodes[0]
        .replace_direct_socket(0, replacement.into())
        .unwrap();
    assert_eq!(nodes[0].addresses().unwrap()[0], new_address);

    // A larger IP payload pays for the ~265B signed Probe: one frame carries >= 3x that credit.
    let big = experiment::ipv4(&[0x5a; 880]);
    let trigger = nodes[0].send_ip(forward, &big, 8, None, AT).unwrap();
    let trigger_counter = DataHeader::decode(&trigger).unwrap().counter;
    assert_eq!(trigger_counter, base_counter + 1);

    // First observation: only R sees the new tuple. A bounded candidate and one charged Probe exist, but
    // nothing is committed and the triggering DATA was neither forwarded, delivered nor answered.
    nodes[1].poll(WALL + AT / 1000, AT).unwrap();
    assert_eq!(nodes[1].transports.rebindings.candidate_count(), 1);
    assert_eq!(nodes[1].stats.rebind_candidates, 1);
    assert_eq!(nodes[1].stats.rebind_commits, 0);
    assert_eq!(
        nodes[1].endpoint(source, AT, None).unwrap(),
        old_address,
        "the old tuple stays the only validated transport before the challenge"
    );
    assert_eq!(
        nodes[1].stats.forwarded, forwarded,
        "triggering DATA forwarded"
    );
    assert_eq!(
        nodes[2].stats.delivered, delivered,
        "triggering DATA delivered"
    );
    assert_eq!(nodes[1].resources().rebind_probes, 1, "one cached probe");
    assert!(
        nodes[1].stats.rebind_probe_bytes >= 265,
        "the probe is charged at its real signed length: {}",
        nodes[1].stats.rebind_probe_bytes
    );
    assert_eq!(
        nodes[1]
            .stats
            .drop_reasons
            .get(&DropReason::Other)
            .copied()
            .unwrap_or(0),
        unknown_before + 1,
        "the triggering frame drops once as an unknown tuple: {:?}",
        nodes[1].stats.drop_reasons
    );

    // The already-cached Probe/ProbeAck pair then completes over real UDP, in poll order.
    nodes[0].poll(WALL + AT / 1000, AT).unwrap();
    nodes[1].poll(WALL + AT / 1000, AT).unwrap();
    assert_eq!(nodes[1].stats.rebind_commits, 1, "exactly one commit");
    assert_eq!(nodes[1].stats.rebind_rejected, 0);
    assert!(
        nodes[1]
            .transports
            .rebindings
            .current(nodes[1].trust.network, source, 0)
            .is_some_and(|current| current.active),
        "the new pair is the Active selection of that local socket"
    );
    assert_eq!(
        nodes[1].endpoint(source, AT, None).unwrap(),
        new_address,
        "the validated pair is published for this local socket"
    );
    experiment::pump(&mut nodes, AT).unwrap();

    // Business traffic is reachable both ways, and only the transport moved.
    let next = experiment::ipv4(PAYLOAD);
    let after = nodes[0].send_ip(forward, &next, 8, None, AT).unwrap();
    assert_eq!(
        DataHeader::decode(&after).unwrap().counter,
        trigger_counter + 1,
        "Counter must continue, not restart"
    );
    experiment::pump(&mut nodes, AT).unwrap();
    assert_eq!(nodes[2].receive_ip().unwrap().packet, next);
    let reply = experiment::ipv4(b"mesh reply over the migrated tuple");
    nodes[2].send_ip(backward, &reply, 8, None, AT).unwrap();
    experiment::pump(&mut nodes, AT).unwrap();
    assert_eq!(nodes[0].receive_ip().unwrap().packet, reply);
    assert_eq!(nodes[1].stats.forwarded, forwarded + 2);

    // Session, Epoch, Label and Hop epoch are untouched: no handshake, no new path, no new label.
    assert_eq!(nodes[0].session_epoch(sink), Some(epoch_a));
    assert_eq!(nodes[2].session_epoch(source), Some(epoch_b));
    assert_eq!(nodes[0].session_count(), 1);
    assert_eq!(nodes[2].session_count(), 1);
    assert_eq!(nodes[0].neighbor_epoch(relay), Some(hop));
    assert_eq!(
        nodes[0]
            .path_runtime
            .paths
            .route(forward, AT / 1000)
            .unwrap()
            .label,
        label
    );
    assert_eq!(
        (nodes[0].stats.noise_started, nodes[2].stats.noise_started),
        noise_started,
        "a rebind must not re-handshake"
    );
    assert_eq!(nodes[1].stats.rebind_commits, 1, "still exactly one commit");
    // The retired source port is never used for business traffic again.
    assert_eq!(drain_data(&old_socket), 0, "the old tuple carried DATA");
}

/// Reads the signed PROBE the Relay addressed to this node's own socket. Nothing retransmits
/// before the first retry timer, so the socket holds exactly the challenge that was just charged.
fn capture_probe(socket: &UdpSocket, relay: &crate::Node, now: u64) -> Payload {
    let mut buffer = [0u8; 1200];
    loop {
        let (n, _) = socket
            .recv_from(&mut buffer)
            .expect("signed probe on the wire");
        let Ok(envelope) = Envelope::decode(&buffer[..n], &relay.trust, WALL + now / 1000) else {
            continue;
        };
        // Setup may leave unrelated signed control in the socket; only the Relay's PROBE counts.
        if envelope.origin != relay.id() {
            continue;
        }
        if let Payload::Probe { .. } = envelope.payload {
            return envelope.payload;
        }
    }
}

/// Signs a PROBE_ACK as this node and puts it on the wire from its own current source port.
/// The Relay is passed as plain ids so no two elements of the node slice are borrowed at once.
fn send_ack(
    node: &mut crate::Node,
    recipient: bee_core::NodeId,
    destination: std::net::SocketAddr,
    payload: &Payload,
    now: u64,
) -> Vec<u8> {
    let bytes = node
        .signer
        .encode(
            &node.identity,
            node.trust.network,
            recipient,
            payload,
            WALL + now / 1000,
        )
        .expect("signed probe ack");
    node.transports.sockets[0]
        .send_to(&bytes, destination)
        .expect("ack over real udp");
    bytes
}

#[test]
fn rb02_invalid_and_replayed_response() {
    let mut nodes = experiment::setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
    experiment::session(&mut nodes, 0, 2, 0).unwrap();
    let forward = experiment::path(&mut nodes, &[0, 1, 2], 0).unwrap();
    experiment::path(&mut nodes, &[2, 1, 0], 0).unwrap();
    let now = AT;
    let source = nodes[0].id();
    let relay = nodes[1].id();
    let sink = nodes[2].id();
    let old_address = nodes[0].addresses().unwrap()[0];
    assert_eq!(nodes[1].endpoint(source, 0, None).unwrap(), old_address);
    let label = nodes[0].path_runtime.paths.route(forward, 0).unwrap().label;
    let epoch_a = nodes[0].session_epoch(sink).unwrap();
    let epoch_b = nodes[2].session_epoch(source).unwrap();
    let hop = nodes[0].neighbor_epoch(relay).unwrap();
    let noise_started = (nodes[0].stats.noise_started, nodes[2].stats.noise_started);
    experiment::pump(&mut nodes, 0).unwrap();

    // Controlled source-port change of a socket this test owns: not an operator NAT mapping.
    let retired_socket = nodes[0].transports.sockets[0].try_clone().unwrap();
    drain(&retired_socket);
    let replacement = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    replacement.set_nonblocking(true).unwrap();
    let new_address = replacement.local_addr().unwrap();
    assert_ne!(new_address, old_address);
    nodes[0]
        .replace_direct_socket(0, replacement.into())
        .unwrap();

    // A large authenticated frame pays for the ~265B signed probe and creates the candidate.
    let big = experiment::ipv4(&[0x33; 880]);
    let trigger = nodes[0].send_ip(forward, &big, 8, None, now).unwrap();
    let trigger_counter = DataHeader::decode(&trigger).unwrap().counter;
    nodes[1].poll(WALL + now / 1000, now).unwrap();
    assert_eq!(nodes[1].transports.rebindings.candidate_count(), 1);
    assert_eq!(nodes[1].stats.rebind_commits, 0);
    assert_eq!(
        nodes[1].endpoint(source, now, None).unwrap(),
        old_address,
        "the challenge has not moved the Active transport"
    );

    // Capture the Relay's signed challenge instead of answering it, then corrupt only the token.
    let challenge = capture_probe(&nodes[0].transports.sockets[0], &nodes[1], now);
    let (id, path, token, candidate) = match &challenge {
        Payload::Probe {
            id,
            path,
            challenge,
            candidate,
            mtu_blocked: false,
        } => (*id, *path, *challenge, *candidate),
        other => panic!("expected a challenge PROBE, got {other:?}"),
    };
    let relay_address = nodes[1].addresses().unwrap()[0];
    let (family, port, ip) = crate::address_fields(new_address);
    let mut wrong_token = token;
    wrong_token[0] ^= 0x80;
    let wrong = Payload::ProbeAck {
        id,
        path,
        challenge: wrong_token,
        candidate,
        family,
        port,
        ip,
    };
    let rejected = nodes[1].stats.rebind_rejected;
    let _ = send_ack(&mut nodes[0], relay, relay_address, &wrong, now);
    nodes[1].poll(WALL + now / 1000, now).unwrap();
    assert_eq!(
        nodes[1].stats.rebind_commits, 0,
        "a bad token must not switch"
    );
    assert_eq!(
        nodes[1].stats.rebind_rejected,
        rejected + 1,
        "a bad token is counted"
    );
    assert_eq!(
        nodes[1].endpoint(source, now, None).unwrap(),
        old_address,
        "the old tuple stays Active after a rejected answer"
    );

    // The genuine token commits exactly once, and only then does the endpoint change.
    let good = Payload::ProbeAck {
        id,
        path,
        challenge: token,
        candidate,
        family,
        port,
        ip,
    };
    let good_bytes = send_ack(&mut nodes[0], relay, relay_address, &good, now);
    nodes[1].poll(WALL + now / 1000, now).unwrap();
    assert_eq!(nodes[1].stats.rebind_commits, 1, "one commit");
    assert_eq!(
        nodes[1].endpoint(source, now, None).unwrap(),
        new_address,
        "the validated pair is published"
    );

    // The identical bytes are a replay: MessageID de-duplication may no-op, never re-commit.
    nodes[0].transports.sockets[0]
        .send_to(&good_bytes, relay_address)
        .unwrap();
    nodes[1].poll(WALL + now / 1000, now).unwrap();
    assert_eq!(nodes[1].stats.rebind_commits, 1, "a replay adds no commit");
    assert_eq!(
        nodes[1].endpoint(source, now, None).unwrap(),
        new_address,
        "a replay cannot move the transport"
    );

    // The same old payload under a fresh MessageID is a new signed frame and must be refused by
    // the generation/token watermark, not silently accepted.
    let rejected = nodes[1].stats.rebind_rejected;
    // A fresh MessageID makes this a new signed frame rather than the byte replay above.
    let _ = send_ack(&mut nodes[0], relay, relay_address, &good, now);
    nodes[1].poll(WALL + now / 1000, now).unwrap();
    assert_eq!(nodes[1].stats.rebind_commits, 1, "still one commit");
    assert_eq!(
        nodes[1].stats.rebind_rejected,
        rejected + 1,
        "a re-signed stale ack is rejected and counted"
    );
    assert_eq!(
        nodes[1].endpoint(source, now, None).unwrap(),
        new_address,
        "a stale answer cannot move the transport back"
    );

    // Business data still flows, and Session/Epoch/Label/Counter were never rebuilt.
    let after = nodes[0]
        .send_ip(forward, &experiment::ipv4(PAYLOAD), 8, None, now)
        .unwrap();
    assert_eq!(
        DataHeader::decode(&after).unwrap().counter,
        trigger_counter + 1
    );
    experiment::pump(&mut nodes, now).unwrap();
    assert_eq!(
        nodes[2].receive_ip().unwrap().packet,
        experiment::ipv4(PAYLOAD)
    );
    assert_eq!(
        drain_data(&retired_socket),
        0,
        "the retired tuple never carried the answer"
    );
    assert_eq!(nodes[0].session_epoch(sink), Some(epoch_a));
    assert_eq!(nodes[2].session_epoch(source), Some(epoch_b));
    assert_eq!(nodes[0].neighbor_epoch(relay), Some(hop));
    assert_eq!(
        nodes[0]
            .path_runtime
            .paths
            .route(forward, now / 1000)
            .unwrap()
            .label,
        label
    );
    assert_eq!(nodes[0].session_count(), 1);
    assert_eq!(nodes[2].session_count(), 1);
    assert_eq!(
        (nodes[0].stats.noise_started, nodes[2].stats.noise_started),
        noise_started,
        "rebinding and its rejections never re-handshake"
    );
    println!(
        "RB_TESTS={}",
        serde_json::json!({
            "scenario_id": "rb02_invalid_and_replayed_response",
            "status": "executed",
            "candidates": nodes[1].stats.rebind_candidates,
            "probes": nodes[1].stats.rebind_probes,
            "probe_bytes": nodes[1].stats.rebind_probe_bytes,
            "rejected": nodes[1].stats.rebind_rejected,
            "commits": nodes[1].stats.rebind_commits,
        })
    );
}

#[test]
fn a_keyless_candidate_cannot_answer_with_another_member_or_a_forged_signature() {
    let mut nodes = experiment::setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
    experiment::session(&mut nodes, 0, 2, 0).unwrap();
    let forward = experiment::path(&mut nodes, &[0, 1, 2], 0).unwrap();
    experiment::path(&mut nodes, &[2, 1, 0], 0).unwrap();
    let source = nodes[0].id();
    let relay = nodes[1].id();
    let old = nodes[0].addresses().unwrap()[0];
    let target = nodes[1].addresses().unwrap()[0];
    let wire = nodes[0]
        .send_ip(forward, &experiment::ipv4(&[0x66; 880]), 8, None, AT)
        .unwrap();
    // Model a dropped original datagram before its receiver committed the Counter.
    drain(&nodes[1].transports.sockets[0]);
    let observer = UdpSocket::bind("127.0.0.1:0").unwrap();
    observer.set_nonblocking(true).unwrap();
    for extra in [1, 16] {
        let mut padded = wire.clone();
        padded.extend(vec![0x77; extra]);
        observer.send_to(&padded, target).unwrap();
        nodes[1].poll(WALL + AT / 1000, AT).unwrap();
        assert_eq!(nodes[1].transports.rebindings.candidate_count(), 0);
        assert_eq!(nodes[1].stats.rebind_credited_bytes, 0);
    }
    observer.send_to(&wire, target).unwrap();
    nodes[1].poll(WALL + AT / 1000, AT).unwrap();
    assert_eq!(nodes[1].transports.rebindings.candidate_count(), 1);
    assert_eq!(nodes[1].stats.rebind_credited_bytes, wire.len() as u64);
    let challenge = capture_probe(&observer, &nodes[1], AT);
    let Payload::Probe {
        id,
        path,
        challenge,
        candidate,
        mtu_blocked: false,
    } = challenge
    else {
        panic!("probe")
    };
    let (family, port, ip) = crate::address_fields(observer.local_addr().unwrap());
    let ack = Payload::ProbeAck {
        id,
        path,
        challenge,
        candidate,
        family,
        port,
        ip,
    };
    // The observer has its own authorized member key, but not the replayed source's key.
    let other_member = bee_core::control::ControlSender::default()
        .encode(
            &nodes[2].identity,
            nodes[2].trust.network,
            relay,
            &ack,
            WALL + AT / 1000,
        )
        .unwrap();
    observer.send_to(&other_member, target).unwrap();
    nodes[1].poll(WALL + AT / 1000, AT).unwrap();
    assert_eq!(nodes[1].stats.rebind_commits, 0);
    assert_eq!(nodes[1].endpoint(source, AT, None).unwrap(), old);
    let mut forged = other_member;
    let origin_offset = {
        let parsed = bee_wire::envelope::SignedFrame::decode(&forged, 1200).unwrap();
        parsed.origin_public.as_ptr() as usize - forged.as_ptr() as usize
    };
    forged[origin_offset..origin_offset + 32].copy_from_slice(&nodes[0].identity.public());
    let signature = forged.len() - 64;
    forged[signature..].fill(0);
    let checks = nodes[1].stats.signature_checks;
    observer.send_to(&forged, target).unwrap();
    nodes[1].poll(WALL + AT / 1000, AT).unwrap();
    assert_eq!(
        nodes[1].stats.signature_checks,
        checks + 1,
        "the claimed source still needs its Ed25519 signature"
    );
    assert_eq!(nodes[1].stats.rebind_commits, 0);
    assert_eq!(nodes[1].endpoint(source, AT, None).unwrap(), old);
}
