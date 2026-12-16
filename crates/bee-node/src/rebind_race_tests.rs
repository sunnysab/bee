//! Rebinding races and pending-context isolation over real loopback UDP.
//!
//! Every tuple change below is a *controlled source-port change of a socket the test itself
//! owns*: no NAT device, port-allocation policy or external address is involved, so nothing here
//! is NAT evidence. Both public gates stay closed and no Core config, budget, limit or validation
//! is relaxed to make these tests pass.
use crate::experiment::{self, WALL};
use bee_core::{
    EpochId, NetworkId, PathId,
    control::{Envelope, IngressMode, Payload},
};
use bee_wire::DataHeader;
use std::net::UdpSocket;

const AT: u64 = 1_000;
/// One 160B HOP_AUTH frame pays a single ~265B signed Probe at the 3x credit bound (`3 * 160`),
/// yet stays small enough that a full round of concurrent loopback datagrams cannot overflow a
/// receive buffer.
const FRAME_PAYLOAD: usize = 96;
/// Raced source tuples. Admission is bounded by `rebind_per_peer`, not by this count.
const RACERS: usize = 32;
/// Answers to send back, spread over however many candidates were actually challenged.
const REPLIES: usize = 32;

/// Signs one control frame as `node`. `network` is a parameter, so a negative case can claim a
/// foreign Network while still carrying a genuine signature of a real member.
fn sign_as(
    node: &mut crate::Node,
    network: NetworkId,
    recipient: bee_core::NodeId,
    payload: &Payload,
    now: u64,
) -> Vec<u8> {
    node.signer
        .encode(
            &node.identity,
            network,
            recipient,
            payload,
            WALL + now / 1000,
        )
        .expect("signed control frame")
}

/// Empties a socket the test owns so an exact-byte capture cannot read a leftover retransmission.
fn drain(socket: &UdpSocket) -> usize {
    let mut buffer = [0u8; 2048];
    let mut count = 0;
    while socket.recv_from(&mut buffer).is_ok() {
        count += 1;
    }
    count
}

fn drops(node: &crate::Node, reason: &str) -> u64 {
    node.stats.drop_reasons.get(reason).copied().unwrap_or(0)
}

/// Reads the signed rebinding challenge the Relay addressed to this socket. Nothing retransmits
/// before the first retry timer, so a prompt poll holds at most the copy that was just charged.
fn capture_challenge(socket: &UdpSocket, relay: &crate::Node, now: u64) -> Option<Payload> {
    let mut buffer = [0u8; 1200];
    let (n, _) = socket.recv_from(&mut buffer).ok()?;
    let envelope =
        Envelope::decode(&buffer[..n], &relay.trust, WALL + now / 1000).expect("signed PROBE");
    assert_eq!(
        envelope.origin,
        relay.id(),
        "the challenge comes from the Relay"
    );
    Some(envelope.payload)
}

fn challenge_parts(payload: &Payload) -> ([u8; 16], [u8; 16], [u8; 16], u32) {
    match payload {
        Payload::Probe {
            id,
            path,
            challenge,
            candidate,
            mtu_blocked: false,
        } => (*id, *path, *challenge, *candidate),
        other => panic!("expected a challenge PROBE, got {other:?}"),
    }
}

/// A signed answer that echoes every challenged field, so only the tuple it leaves from and the
/// Peer that signed it decide whether it may commit.
fn ack_payload(challenge: &Payload, echoed: std::net::SocketAddr) -> Payload {
    let (id, path, token, candidate) = challenge_parts(challenge);
    let (family, port, ip) = crate::address_fields(echoed);
    Payload::ProbeAck {
        id,
        path,
        challenge: token,
        candidate,
        family,
        port,
        ip,
    }
}

/// Hop epoch the local Installer actually bound one of this node's paths to.
fn hop_epoch_of(node: &crate::Node, path: PathId, now_secs: u64) -> EpochId {
    match node
        .path_runtime
        .paths
        .route(path, now_secs)
        .expect("active path")
        .mode
    {
        IngressMode::HopAuth { epoch } => epoch,
        IngressMode::TrustedLab => panic!("expected a hop-authenticated path"),
    }
}

#[test]
fn rb04_candidate_races() {
    // A-R-B with authenticated Neighbors, one E2E Session and both directed Paths installed.
    let mut nodes = experiment::setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
    experiment::session(&mut nodes, 0, 2, 0).unwrap();
    let forward = experiment::path(&mut nodes, &[0, 1, 2], 0).unwrap();
    experiment::path(&mut nodes, &[2, 1, 0], 0).unwrap();
    let source = nodes[0].id();
    let relay = nodes[1].id();
    let sink = nodes[2].id();
    let network = nodes[0].trust.network;
    let relay_address = nodes[1].addresses().unwrap()[0];
    let original = nodes[0].addresses().unwrap()[0];
    let label = nodes[0].path_runtime.paths.route(forward, 0).unwrap().label;
    let epoch_a = nodes[0].session_epoch(sink).unwrap();
    let epoch_b = nodes[2].session_epoch(source).unwrap();
    let hop = nodes[0].neighbor_epoch(relay).unwrap();
    let noise_started = (nodes[0].stats.noise_started, nodes[2].stats.noise_started);
    let relay_labels = nodes[1].resources().labels;
    let relay_sessions = nodes[1].session_count();
    assert_eq!(
        nodes[1].endpoint(source, AT, None).unwrap(),
        original,
        "R starts on A's original tuple"
    );

    // One genuine hop-authenticated frame. The test owns R's socket, so it removes the
    // automatically delivered copy and keeps only the exact wire bytes to race from new tuples.
    drain(&nodes[1].transports.sockets[0]);
    let packet = experiment::ipv4(&[0x44; FRAME_PAYLOAD]);
    let wire = nodes[0].send_ip(forward, &packet, 8, None, AT).unwrap();
    let counter = DataHeader::decode(&wire).unwrap().counter;
    assert!(
        (120..=200).contains(&wire.len()),
        "frame length {} must pay one 3x-credited probe without filling a socket buffer",
        wire.len()
    );
    assert_eq!(wire.len(), 44 + packet.len());
    let mut buffer = [0u8; 256];
    let (n, from) = nodes[1].transports.sockets[0]
        .recv_from(&mut buffer)
        .expect("the triggering frame reached R");
    assert_eq!(from, original);
    assert_eq!(&buffer[..n], wire.as_slice());

    // RACERS loopback sockets the test owns: each is a distinct source tuple R has never seen.
    let mut racers = Vec::with_capacity(RACERS);
    for _ in 0..RACERS {
        let socket = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        socket.set_nonblocking(true).unwrap();
        racers.push(socket);
    }
    let bytes: &[u8] = &wire;
    std::thread::scope(|scope| {
        for socket in &racers {
            scope.spawn(move || {
                socket
                    .send_to(bytes, relay_address)
                    .expect("concurrent candidate datagram");
            });
        }
    });
    // A worker only ever calls `send_to`; R still runs its own real poll over the bounded table.
    nodes[1].poll(WALL + AT / 1000, AT).unwrap();

    let attempted = racers.len();
    let admitted = usize::try_from(nodes[1].stats.rebind_candidates).unwrap();
    let capacity = drops(&nodes[1], "REBIND_PEER_CAPACITY");
    assert_eq!(
        admitted, nodes[1].limits.rebind_per_peer,
        "only the local per-peer bound may be tabled"
    );
    assert_eq!(
        admitted + usize::try_from(capacity).unwrap(),
        attempted,
        "every other tuple is refused instead of tabled: {:?}",
        nodes[1].stats.drop_reasons
    );
    assert_eq!(
        nodes[1].endpoint(source, AT, None).unwrap(),
        original,
        "a bounded candidate never moves the Active transport by itself"
    );

    let mut challenged = Vec::new();
    for (index, socket) in racers.iter().enumerate() {
        if let Some(payload) = capture_challenge(socket, &nodes[1], AT) {
            challenged.push((index, payload));
        }
    }
    assert!(!challenged.is_empty(), "at least one candidate is charged");
    assert!(
        challenged.len() <= admitted,
        "{} challenges for {admitted} tabled candidates",
        challenged.len()
    );
    assert_eq!(
        challenged.len() as u64,
        nodes[1].stats.rebind_probes,
        "every charged challenge is counted"
    );

    // Every challenger answers from its own real tuple with a fresh MessageID, so each datagram is
    // a new signed frame rather than a byte replay. Rivals of one seat share one generation.
    let rounds = REPLIES.div_ceil(challenged.len());
    let mut sends: Vec<(usize, Vec<u8>)> = Vec::new();
    for _ in 0..rounds {
        for (index, payload) in &challenged {
            let echoed = racers[*index].local_addr().unwrap();
            sends.push((
                *index,
                sign_as(
                    &mut nodes[0],
                    network,
                    relay,
                    &ack_payload(payload, echoed),
                    AT,
                ),
            ));
        }
    }
    let replies = sends.len();
    assert!(replies >= REPLIES);
    std::thread::scope(|scope| {
        for (sender, bytes) in &sends {
            let socket = &racers[*sender];
            scope.spawn(move || {
                socket
                    .send_to(bytes, relay_address)
                    .expect("concurrent probe answer");
            });
        }
    });
    nodes[1].poll(WALL + AT / 1000, AT).unwrap();

    assert_eq!(
        nodes[1].stats.rebind_commits, 1,
        "exactly one candidate wins this seat's generation"
    );
    // The split between commit-path refusals and control replay de-duplication depends on UDP
    // ordering, so only the fact that rivals were refused is asserted; the count is reported.
    assert!(
        nodes[1].stats.rebind_rejected >= 1 && nodes[1].stats.rebind_rejected < replies as u64,
        "losing rivals are refused: {:?}",
        nodes[1].stats.drop_reasons
    );
    let seat = nodes[1]
        .transports
        .rebindings
        .current(network, source, 0)
        .expect("a committed seat");
    assert!(seat.active);
    let published = nodes[1].endpoint(source, AT, None).unwrap();
    let winner = challenged
        .iter()
        .position(|(index, _)| racers[*index].local_addr().unwrap() == published)
        .expect("the published pair is one of the tuples that was actually challenged");
    let winner_index = challenged[winner].0;
    assert!(
        !nodes[1].transports.neighbors[&source]
            .validated
            .keys()
            .any(|(_, address)| *address == original),
        "the retired source tuple is no longer a verified transport"
    );

    // An answer signed by the real Peer but sent from the retired source tuple cannot claim the
    // seat that the race already committed to another tuple.
    let stale_from_old = sign_as(
        &mut nodes[0],
        network,
        relay,
        &ack_payload(&challenged[0].1, original),
        AT,
    );
    let refused = drops(&nodes[1], "COOKIE_REQUIRED");
    nodes[0].transports.sockets[0]
        .send_to(&stale_from_old, relay_address)
        .unwrap();
    nodes[1].poll(WALL + AT / 1000, AT).unwrap();
    assert_eq!(
        drops(&nodes[1], "COOKIE_REQUIRED"),
        refused + 1,
        "the retired tuple has no pending descriptor left to claim: {:?}",
        nodes[1].stats.drop_reasons
    );
    assert_eq!(
        nodes[1].stats.rebind_commits, 1,
        "the old source never overwrites the new selection"
    );
    assert_eq!(
        nodes[1].endpoint(source, AT, None).unwrap(),
        published,
        "the committed selection is stable across a stale answer"
    );

    // Nothing leaked: the candidate/probe/endpoint tables stay inside their local bounds and the
    // race created no Label, Session or Hop epoch.
    let resources = nodes[1].resources();
    assert_eq!(resources.rebind_candidates, nodes[1].limits.rebind_per_peer);
    // A cached challenge only ever exists for a pending candidate.
    assert!(resources.rebind_probes <= resources.rebind_candidates);
    assert_eq!(resources.neighbors, 2);
    assert_eq!(resources.sessions, relay_sessions, "no endpoint keys at R");
    assert_eq!(resources.labels, relay_labels);
    assert_eq!(
        nodes[1].transports.neighbors[&source].validated.len(),
        1,
        "one seat"
    );
    assert_eq!(nodes[1].transports.rebindings.seat_count(), 1, "one seat");
    assert_eq!(
        nodes[1].transports.neighbors[&source].endpoints.len(),
        admitted + 1,
        "the configured tuple plus exactly the tabled candidates, nothing per port"
    );
    assert_eq!(nodes[0].session_epoch(sink), Some(epoch_a));
    assert_eq!(nodes[2].session_epoch(source), Some(epoch_b));
    assert_eq!(nodes[0].session_count(), 1);
    assert_eq!(nodes[2].session_count(), 1);
    assert_eq!(nodes[0].neighbor_epoch(relay), Some(hop));
    assert_eq!(nodes[1].neighbor_epoch(source), Some(hop));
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
        "a race never re-handshakes"
    );

    // A now owns the tuple R committed to, so real business traffic must flow over it end to end
    // with an unchanged Session, Counter sequence and Label.
    nodes[0]
        .replace_direct_socket(0, racers[winner_index].try_clone().unwrap().into())
        .unwrap();
    assert_eq!(nodes[0].addresses().unwrap()[0], published);
    let after = nodes[0].send_ip(forward, &packet, 8, None, AT).unwrap();
    let header = DataHeader::decode(&after).unwrap();
    assert_eq!(header.counter, counter + 1, "the Counter is not reset");
    assert_eq!(header.label, label, "the Label is not replaced");
    let forwarded = nodes[1].stats.forwarded;
    experiment::pump(&mut nodes, AT).unwrap();
    assert_eq!(
        nodes[1].stats.forwarded,
        forwarded + 1,
        "the raced tuple carries business traffic: {:?}",
        nodes[1].stats.drop_reasons
    );
    assert_eq!(nodes[2].receive_ip().unwrap().packet, packet);
    assert_eq!(nodes[1].stats.rebind_commits, 1, "still exactly one commit");

    println!(
        "RB_TESTS={}",
        serde_json::json!({
            "scenario_id": "rb04_candidate_races",
            "status": "executed",
            "attempted": attempted,
            "admitted": admitted,
            "challenged": challenged.len(),
            "replies": replies,
            "commits": nodes[1].stats.rebind_commits,
            "rejections": nodes[1].stats.rebind_rejected,
            "capacity_rejections": capacity,
            "retired_tuple_rejections": refused + 1,
            "wire_bytes": wire.len(),
        })
    );
}

#[test]
fn rb06_context_isolation() {
    // Dual-stack A-R-B so the same node owns a real IPv4 and a real IPv6 socket.
    let mut nodes = experiment::setup_hop(3, &[(0, 1), (1, 2)], true).unwrap();
    experiment::session(&mut nodes, 0, 2, 0).unwrap();
    let forward = experiment::path(&mut nodes, &[0, 1, 2], 0).unwrap();
    experiment::path(&mut nodes, &[2, 1, 0], 0).unwrap();
    let now = AT;
    let source = nodes[0].id();
    let relay = nodes[1].id();
    let sink = nodes[2].id();
    let network = nodes[0].trust.network;
    let original = nodes[0].addresses().unwrap()[0];
    let relay_v4 = nodes[1].addresses().unwrap()[0];
    let relay_v6 = nodes[1].addresses().unwrap()[1];
    let label = nodes[0].path_runtime.paths.route(forward, 0).unwrap().label;
    let epoch_a = nodes[0].session_epoch(sink).unwrap();
    let epoch_b = nodes[2].session_epoch(source).unwrap();
    let noise_started = (nodes[0].stats.noise_started, nodes[2].stats.noise_started);
    let big = experiment::ipv4(&[0x33; 880]);

    // Controlled source-port change of the IPv4 socket the test owns: not an operator NAT mapping.
    let replacement = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    replacement.set_nonblocking(true).unwrap();
    let moved = replacement.local_addr().unwrap();
    assert_ne!(moved, original);
    nodes[0]
        .replace_direct_socket(0, replacement.into())
        .unwrap();

    // A large authenticated frame pays for the ~265B signed Probe and opens one bounded candidate.
    let first = nodes[0]
        .send_ip(forward, &big, 8, Some(false), now)
        .unwrap();
    let mut counter = DataHeader::decode(&first).unwrap().counter;
    nodes[1].poll(WALL + now / 1000, now).unwrap();
    assert_eq!(nodes[1].transports.rebindings.candidate_count(), 1);
    assert_eq!(nodes[1].stats.rebind_commits, 0);
    assert_eq!(
        nodes[1].endpoint(source, now, Some(false)).unwrap(),
        original,
        "the pending challenge has not moved the Active transport"
    );

    // Capture R's signed challenge instead of answering it, then attack its context.
    let challenge = capture_challenge(&nodes[0].transports.sockets[0], &nodes[1], now)
        .expect("signed challenge on the wire");
    let echo = ack_payload(&challenge, moved);

    // (1) A genuine signature from a member that is *not* the tuple's Peer. B is already trusted
    // and is an authenticated Neighbor of R, so only the tuple owner may complete this challenge.
    let wrong_origin = drops(&nodes[1], "BAD_PROBE_ACK");
    let wrong_peer = sign_as(&mut nodes[2], network, relay, &echo, now);
    nodes[0].transports.sockets[0]
        .send_to(&wrong_peer, relay_v4)
        .unwrap();
    nodes[1].poll(WALL + now / 1000, now).unwrap();
    assert_eq!(
        drops(&nodes[1], "BAD_PROBE_ACK"),
        wrong_origin + 1,
        "a wrong-Peer answer is refused on its origin: {:?}",
        nodes[1].stats.drop_reasons
    );
    assert_eq!(nodes[1].stats.rebind_commits, 0);
    assert_eq!(
        nodes[1].endpoint(source, now, Some(false)).unwrap(),
        original
    );

    // (2) A genuine signature under the wrong Network is refused before any Ed25519 work.
    let wrong_network = drops(&nodes[1], "UNVERIFIED_CONTROL_DENIED");
    let foreign = sign_as(&mut nodes[0], [0x5a; 6], relay, &echo, now);
    let decoded = bee_wire::envelope::SignedFrame::decode(&foreign, bee_core::control::UDP_MAX)
        .expect("framed control");
    assert!(
        *decoded.network != bee_core::SessionScope::Member(nodes[1].trust.network).bytes(),
        "the signed frame really claims another Network"
    );
    nodes[0].transports.sockets[0]
        .send_to(&foreign, relay_v4)
        .unwrap();
    nodes[1].poll(WALL + now / 1000, now).unwrap();
    assert_eq!(
        drops(&nodes[1], "UNVERIFIED_CONTROL_DENIED"),
        wrong_network + 1,
        "a foreign Network never reaches the pending descriptor"
    );
    assert_eq!(nodes[1].stats.rebind_commits, 0);
    assert_eq!(nodes[1].transports.rebindings.candidate_count(), 1);

    // (3) The original IPv4 challenge echoed from A's IPv6 socket to R's IPv6 address. That
    // arrival is a different local socket, so the IPv4 descriptor cannot be claimed at all.
    let wrong_seat = drops(&nodes[1], "UNSOLICITED_PROBE_ACK");
    let crossed = sign_as(&mut nodes[0], network, relay, &echo, now);
    nodes[0].transports.sockets[1]
        .send_to(&crossed, relay_v6)
        .unwrap();
    nodes[1].poll(WALL + now / 1000, now).unwrap();
    assert_eq!(
        drops(&nodes[1], "UNSOLICITED_PROBE_ACK"),
        wrong_seat + 1,
        "an answer on the other local socket is a different seat: {:?}",
        nodes[1].stats.drop_reasons
    );
    assert_eq!(nodes[1].stats.rebind_commits, 0);
    assert_eq!(
        nodes[1].endpoint(source, now, Some(false)).unwrap(),
        original,
        "no negative answer changes the Active transport"
    );
    assert_eq!(
        nodes[1].transports.rebindings.candidate_count(),
        1,
        "the pending descriptor survived all three negatives"
    );

    // Control group: the untouched descriptor still confirms before the Hop epoch changes.
    let good = sign_as(&mut nodes[0], network, relay, &echo, now);
    nodes[0].transports.sockets[0]
        .send_to(&good, relay_v4)
        .unwrap();
    nodes[1].poll(WALL + now / 1000, now).unwrap();
    assert_eq!(nodes[1].stats.rebind_commits, 1, "exactly one commit");
    assert_eq!(
        nodes[1].endpoint(source, now, Some(false)).unwrap(),
        moved,
        "the validated pair is published"
    );
    // Kept so the *committed* tuple can drive a real Neighbor rekey below.
    let moved_socket = nodes[0].transports.sockets[0].try_clone().unwrap();

    // A rival candidate on the current Hop epoch, left pending across that rekey. The cooldown
    // after the commit ends exactly at 4000ms, so this is a permitted fresh probe.
    let later = 4_000;
    let rival = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    rival.set_nonblocking(true).unwrap();
    let rival_tuple = rival.local_addr().unwrap();
    nodes[0]
        .replace_direct_socket(0, rival.try_clone().unwrap().into())
        .unwrap();
    let second = nodes[0]
        .send_ip(forward, &big, 8, Some(false), later)
        .unwrap();
    counter += 1;
    assert_eq!(DataHeader::decode(&second).unwrap().counter, counter);
    nodes[1].poll(WALL + later / 1000, later).unwrap();
    assert_eq!(
        nodes[1].transports.rebindings.candidate_count(),
        2,
        "the committed record plus one pending rival"
    );
    let pending = capture_challenge(&nodes[0].transports.sockets[0], &nodes[1], later)
        .expect("a challenge for the pending rival");
    let stale_ack = ack_payload(&pending, rival_tuple);

    // The explicit rekey is a real Neighbor event driven from the verified tuple.
    nodes[0]
        .replace_direct_socket(0, moved_socket.try_clone().unwrap().into())
        .unwrap();
    assert_eq!(nodes[0].addresses().unwrap()[0], moved);
    let old_hop = nodes[0].neighbor_epoch(relay).unwrap();
    assert_eq!(
        hop_epoch_of(&nodes[0], forward, 5),
        old_hop,
        "the installed Label still carries the pre-rekey Hop epoch"
    );
    nodes[0].begin_neighbor(relay, WALL + 5, 5_000).unwrap();
    experiment::pump(&mut nodes, 5_000).unwrap();
    let new_hop = nodes[0].neighbor_epoch(relay).unwrap();
    assert_ne!(new_hop, old_hop, "the rekey installs a fresh Hop epoch");
    assert_eq!(nodes[1].neighbor_epoch(source), Some(new_hop));
    assert_eq!(
        nodes[1].transports.rebindings.candidate_count(),
        0,
        "a retired epoch drops every pending candidate"
    );
    assert!(
        !nodes[1]
            .transports
            .rebindings
            .current(network, source, 0)
            .is_some_and(|seat| seat.active),
        "a retired epoch clears the Active selection"
    );

    let candidates_immediately_after_rekey = nodes[1].transports.rebindings.candidate_count();

    // Replaying the old answer from the rival tuple cannot reopen the retired transport.
    let dropped = nodes[1].stats.dropped;
    let replay = sign_as(&mut nodes[0], network, relay, &stale_ack, 5_000);
    rival.send_to(&replay, relay_v4).unwrap();
    nodes[1].poll(WALL + 5, 5_000).unwrap();
    assert_eq!(
        nodes[1].stats.rebind_commits, 1,
        "a retired epoch cannot re-commit a transport"
    );
    assert!(
        nodes[1].stats.dropped > dropped,
        "the retired answer is refused: {:?}",
        nodes[1].stats.drop_reasons
    );
    assert_eq!(
        nodes[1].endpoint(source, 5_000, Some(false)).unwrap(),
        moved,
        "the rekey reuses the existing transport instead of re-claiming a tuple"
    );

    // The pre-rekey Label belongs to the retired epoch, so it can no longer table a candidate.
    // A retains its own Hop key for as long as that Path is still installed, so the frame is sent;
    // if a future change collects the key first, the same invariant is asserted without a send.
    let third = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    third.set_nonblocking(true).unwrap();
    nodes[0].replace_direct_socket(0, third.into()).unwrap();
    let stale_drops = nodes[1].stats.dropped;
    let stale_frame = nodes[0].send_ip(forward, &big, 8, Some(false), 5_000);
    if let Ok(frame) = &stale_frame {
        counter += 1;
        let stale_header = DataHeader::decode(frame).unwrap();
        assert_eq!(stale_header.counter, counter);
        assert_eq!(stale_header.label, label, "still the pre-rekey Label");
        nodes[1].poll(WALL + 5, 5_000).unwrap();
        assert!(
            nodes[1].stats.dropped > stale_drops,
            "the retired-epoch frame is dropped: {:?}",
            nodes[1].stats.drop_reasons
        );
    }
    assert_eq!(
        nodes[1].transports.rebindings.candidate_count(),
        0,
        "a retired Hop epoch cannot open a candidate"
    );

    // Only a new Label on a new Path may open one after the rekey.
    nodes[0]
        .replace_direct_socket(0, moved_socket.into())
        .unwrap();
    let fresh = experiment::path(&mut nodes, &[0, 1, 2], 5_000).unwrap();
    assert_ne!(
        nodes[0].path_runtime.paths.route(fresh, 5).unwrap().label,
        label,
        "a rekey never reuses the old Label"
    );
    assert_eq!(
        hop_epoch_of(&nodes[0], fresh, 5),
        new_hop,
        "the new Path is bound to the new Hop epoch"
    );
    let fourth = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    fourth.set_nonblocking(true).unwrap();
    nodes[0].replace_direct_socket(0, fourth.into()).unwrap();
    let current = nodes[0]
        .send_ip(fresh, &big, 8, Some(false), 5_000)
        .unwrap();
    counter += 1;
    assert_eq!(
        DataHeader::decode(&current).unwrap().counter,
        counter,
        "the endpoint Counter of the shared Session never restarts"
    );
    nodes[1].poll(WALL + 5, 5_000).unwrap();
    assert_eq!(
        nodes[1].transports.rebindings.candidate_count(),
        1,
        "a fresh Label and Path can open a candidate after the rekey"
    );

    // Neither the negatives nor the rekey touched the endpoint Session, Counter or the old Label.
    assert_eq!(nodes[0].session_epoch(sink), Some(epoch_a));
    assert_eq!(nodes[2].session_epoch(source), Some(epoch_b));
    assert_eq!(nodes[0].session_count(), 1);
    assert_eq!(nodes[2].session_count(), 1);
    assert_eq!(
        (nodes[0].stats.noise_started, nodes[2].stats.noise_started),
        noise_started,
        "a rebind and a hop rekey never re-handshake the endpoint session"
    );
    assert_eq!(
        nodes[0].path_runtime.paths.route(forward, 5).unwrap().label,
        label,
        "the pre-rekey Label is still the one that path installed"
    );

    println!(
        "RB_TESTS={}",
        serde_json::json!({
            "scenario_id": "rb06_context_isolation",
            "status": "executed",
            "commits": nodes[1].stats.rebind_commits,
            "rejected": nodes[1].stats.rebind_rejected,
            "candidates": nodes[1].stats.rebind_candidates,
            "probes": nodes[1].stats.rebind_probes,
            "bad_probe_ack": drops(&nodes[1], "BAD_PROBE_ACK"),
            "unverified_control_denied": drops(&nodes[1], "UNVERIFIED_CONTROL_DENIED"),
            "wrong_seat": drops(&nodes[1], "UNSOLICITED_PROBE_ACK"),
            "hop_epoch_changed": new_hop != old_hop,
            "retired_epoch_framed": stale_frame.is_ok(),
            "candidates_immediately_after_rekey": candidates_immediately_after_rekey,
            "candidates_after_fresh_epoch_path": nodes[1].transports.rebindings.candidate_count(),
        })
    );
}
