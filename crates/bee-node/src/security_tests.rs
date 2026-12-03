//! B2 security regression: forged, replayed and post-revocation HOP_AUTH DATA.
//!
//! Every case drives the unmodified `Node` over real loopback UDP and then reads
//! its own counters: nothing here relaxes a runtime check or asserts a weaker
//! invariant than the runtime does. The single raw-IP case is `#[ignore]`d and
//! refuses to run without an explicit `BEE_LAB_RAW_INJECTION=1` opt-in inside an
//! isolated user/net namespace.
#[path = "abuse_tests.rs"]
mod abuse_tests;

use crate::{
    Node,
    experiment::{self, WALL},
};
use bee_core::{Error, NodeId, PathId, Result};
use bee_wire::DataHeader;
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr, UdpSocket},
    sync::{Arc, Mutex},
};

const PAYLOAD: &[u8] = b"mesh B2 HOP_AUTH business frame";
const REPORT_PREFIX: &str = "SECURITY_TESTS=";
const ROUNDS: u64 = 16;
const STEP_MS: u64 = 10;
const THREADS: usize = 32;
const FORGERY_KINDS: [&str; 8] = [
    "ttl_bit_flip",
    "label_bit_flip",
    "counter_bit_flip",
    "ciphertext_bit_flip",
    "aead_tag_bit_flip",
    "hop_tag_zeroed",
    "hop_tag_bit_flip",
    "hop_tag_truncated",
];

struct Lab {
    nodes: Vec<Node>,
    forward: PathId,
    label: u16,
    relay: NodeId,
    address: SocketAddr,
}

/// A-R-B with authenticated Neighbors, one E2E Session and one installed Path.
fn lab(now: u64) -> Result<Lab> {
    lab_with(now, false)
}

/// Same topology with a loopback IPv6 socket on every node; the raw-IP scenario
/// spoofs both families so each needs its own validated Neighbor tuple.
fn lab_dual(now: u64) -> Result<Lab> {
    lab_with(now, true)
}

fn lab_with(now: u64, dual: bool) -> Result<Lab> {
    let mut nodes = experiment::setup_hop(3, &[(0, 1), (1, 2)], dual)?;
    experiment::session(&mut nodes, 0, 2, now)?;
    let forward = experiment::path(&mut nodes, &[0, 1, 2], now)?;
    let label = nodes[0]
        .path_runtime
        .paths
        .route(forward, now / 1000)?
        .label;
    let address = nodes[1].addresses()?[0];
    let relay = nodes[1].id();
    Ok(Lab {
        nodes,
        forward,
        label,
        relay,
        address,
    })
}

/// Genuine HOP_AUTH bytes the relay has never authenticated: `send_ip` transmits
/// them, so the copy is pulled out of R's socket before R ever polls.
fn capture(lab: &mut Lab, now: u64) -> Result<Vec<u8>> {
    // Empty the socket first; nothing retransmits before the first retry timer, so
    // the next datagram read below must be exactly the frame we are about to send.
    drain_socket(&lab.nodes[1].transports.sockets[0]);
    let forward = lab.forward;
    let packet = experiment::ipv4(PAYLOAD);
    let frame = lab.nodes[0].send_ip(forward, &packet, 8, None, now)?;
    let (n, _) = lab.nodes[1].transports.sockets[0].recv_from(&mut [0; 1200])?;
    if n != frame.len() {
        return Err(Error::Invalid("CAPTURE_DATAGRAM_MISMATCH"));
    }
    Ok(frame)
}

fn family_index(node: &Node, ipv6: bool) -> usize {
    node.transports
        .sockets
        .iter()
        .position(|socket| socket.local_addr().is_ok_and(|a| a.is_ipv6() == ipv6))
        .unwrap_or_else(|| {
            panic!(
                "BLOCKED: no {} loopback socket on this node",
                if ipv6 { "IPv6" } else { "IPv4" }
            )
        })
}

/// Same as `capture`, but for the transport family the caller is about to spoof.
fn capture_family(lab: &mut Lab, ipv6: bool, now: u64) -> Result<Vec<u8>> {
    let relay_index = family_index(&lab.nodes[1], ipv6);
    drain_socket(&lab.nodes[1].transports.sockets[relay_index]);
    let forward = lab.forward;
    let packet = if ipv6 {
        experiment::ipv6(PAYLOAD)
    } else {
        experiment::ipv4(PAYLOAD)
    };
    let frame = lab.nodes[0].send_ip(forward, &packet, 8, Some(ipv6), now)?;
    let (n, _) = lab.nodes[1].transports.sockets[relay_index].recv_from(&mut [0; 1200])?;
    if n != frame.len() {
        return Err(Error::Invalid("CAPTURE_DATAGRAM_MISMATCH"));
    }
    Ok(frame)
}

fn family_address(node: &Node, ipv6: bool) -> SocketAddr {
    node.addresses()
        .expect("bound addresses")
        .into_iter()
        .find(|address| address.is_ipv6() == ipv6)
        .unwrap_or_else(|| {
            panic!(
                "BLOCKED: no {} loopback address on this node",
                if ipv6 { "IPv6" } else { "IPv4" }
            )
        })
}

/// `kind` selects one corrupted hop context; all of them keep the real Label.
fn forge(kind: usize, genuine: &[u8]) -> Vec<u8> {
    let mut bytes = genuine.to_vec();
    let len = bytes.len();
    match kind {
        // TTL, Label and Counter are the mutable hop fields.
        0 => bytes[1] ^= 0x01,
        1 => bytes[3] ^= 0x01,
        2 => bytes[8] ^= 0x01,
        3 => bytes[12] ^= 0x01,
        // A HOP_AUTH frame is 12B header + ciphertext + 16B E2E tag + 16B HopTag.
        4 => bytes[len - 32] ^= 0x01,
        5 => bytes[len - 16..].fill(0),
        6 => bytes[len - 1] ^= 0x80,
        _ => bytes.truncate(len - 16),
    }
    bytes
}

fn forgeries(genuine: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    FORGERY_KINDS
        .iter()
        .enumerate()
        .map(|(kind, name)| (*name, forge(kind, genuine)))
        .collect()
}

/// The real Label with synthetic ciphertext and no Neighbor key at all.
fn synthetic_frame(label: u16, counter: u64) -> Vec<u8> {
    let mut frame = DataHeader {
        ttl: 8,
        label,
        counter,
    }
    .encode_prefix()
    .expect("valid synthetic header")
    .to_vec();
    frame.extend([0x5a; 16]);
    frame.extend([0; 16]);
    frame
}

fn total_drops(node: &Node) -> u64 {
    node.stats.drop_reasons.values().sum()
}

fn drop_count(node: &Node, reason: &str) -> u64 {
    node.stats.drop_reasons.get(reason).copied().unwrap_or(0)
}

fn drain_inbox(node: &mut Node) {
    while node.receive_ip().is_some() {}
}

fn drain_socket(socket: &UdpSocket) -> usize {
    let mut buffer = [0u8; 1200];
    let mut count = 0;
    while socket.recv_from(&mut buffer).is_ok() {
        count += 1;
    }
    count
}

fn endpoint(address: SocketAddr) -> String {
    match address.ip() {
        IpAddr::V4(ip) => format!("{ip}:{}", address.port()),
        IpAddr::V6(ip) => format!("[{ip}]:{}", address.port()),
    }
}

struct Snapshot {
    forwarded: u64,
    wire_sent_data: u64,
    retries: u64,
    cookie_retries: u64,
    unverified_response_bytes: u64,
    delivered: u64,
    drops: u64,
    source_drops: u64,
}

impl Snapshot {
    fn of(lab: &Lab) -> Self {
        let relay = &lab.nodes[1];
        Self {
            forwarded: relay.stats.forwarded,
            wire_sent_data: relay.stats.wire_sent_data,
            retries: relay.stats.retries,
            cookie_retries: relay.stats.cookie_retries_sent,
            unverified_response_bytes: relay.stats.unverified_response_bytes,
            delivered: lab.nodes[2].stats.delivered,
            drops: total_drops(relay),
            source_drops: total_drops(&lab.nodes[0]),
        }
    }

    /// One forged datagram must be dropped by the relay and nothing else: no
    /// forward, no wire DATA (hence no DATA error reply), no business delivery.
    fn assert_dropped_only(&self, lab: &Lab, case: &str) {
        let relay = &lab.nodes[1];
        assert_eq!(relay.stats.forwarded, self.forwarded, "{case}: forwarded");
        assert_eq!(
            relay.stats.wire_sent_data, self.wire_sent_data,
            "{case}: wire_sent_data"
        );
        assert_eq!(relay.stats.retries, self.retries, "{case}: retries");
        assert_eq!(
            relay.stats.cookie_retries_sent, self.cookie_retries,
            "{case}: cookie retries"
        );
        assert_eq!(
            relay.stats.unverified_response_bytes, self.unverified_response_bytes,
            "{case}: unverified_response_bytes"
        );
        assert_eq!(
            lab.nodes[2].stats.delivered, self.delivered,
            "{case}: delivered"
        );
        assert_eq!(lab.nodes[2].resources().inbox, 0, "{case}: inbox");
        assert_eq!(total_drops(relay), self.drops + 1, "{case}: drops");
        // The attack is sent from the registered source tuple, so any reply would
        // arrive on this node and leave a drop mark here.
        assert_eq!(
            total_drops(&lab.nodes[0]),
            self.source_drops,
            "{case}: source received a reply"
        );
    }
}

/// Transmits one datagram from the registered A tuple onto the real socket.
fn inject(lab: &mut Lab, bytes: &[u8], now: u64) {
    let (relay, address) = (lab.relay, lab.address);
    lab.nodes[0]
        .transmit_bytes(relay, address, bytes, now)
        .expect("loopback transmit");
}

#[test]
fn forged_hop_frames_are_not_forwarded_delivered_or_answered() {
    let mut lab = lab(0).unwrap();
    let packet = experiment::ipv4(PAYLOAD);
    // Positive control: the same sockets carry a genuine frame end to end.
    let forward = lab.forward;
    lab.nodes[0].send_ip(forward, &packet, 8, None, 0).unwrap();
    experiment::pump(&mut lab.nodes, 0).unwrap();
    assert_eq!(
        lab.nodes[2].receive_ip().unwrap().packet,
        packet,
        "positive control"
    );
    assert_eq!(lab.nodes[1].stats.forwarded, 1, "positive control");

    let genuine = capture(&mut lab, 0).unwrap();
    let label = DataHeader::decode(&genuine).unwrap().label;
    assert_eq!(label, lab.label, "captured frame carries the wire label");
    // Anything already queued on the source socket predates the attack.
    let leftovers = drain_socket(&lab.nodes[0].transports.sockets[0]);
    for (case, bytes) in forgeries(&genuine) {
        let before = Snapshot::of(&lab);
        inject(&mut lab, &bytes, 0);
        experiment::pump(&mut lab.nodes, 0).unwrap();
        before.assert_dropped_only(&lab, case);
    }
    // Correct Label guessed from the wire, but no Neighbor key to authenticate it.
    let guess = synthetic_frame(label, 9);
    let before = Snapshot::of(&lab);
    inject(&mut lab, &guess, 0);
    experiment::pump(&mut lab.nodes, 0).unwrap();
    before.assert_dropped_only(&lab, "correct_label_without_hop_key");
    assert!(
        drop_count(&lab.nodes[1], "BAD_HOP_MAC") >= 2,
        "no BAD_HOP_MAC evidence: {:?}",
        lab.nodes[1].stats.drop_reasons
    );
    // A DATA error reply would arrive back on the registered source tuple.
    assert_eq!(
        drain_socket(&lab.nodes[0].transports.sockets[0]),
        leftovers,
        "the relay answered forged DATA"
    );
    // The genuine frame is still accepted after the whole attack sequence.
    inject(&mut lab, &genuine, 0);
    experiment::pump(&mut lab.nodes, 0).unwrap();
    assert_eq!(lab.nodes[1].stats.forwarded, 2);
    assert_eq!(lab.nodes[2].receive_ip().unwrap().packet, packet);
}

#[test]
fn forged_mac_with_max_counter_does_not_poison_the_next_valid_packet() {
    let mut lab = lab(0).unwrap();
    let genuine = capture(&mut lab, 0).unwrap();
    assert_eq!(DataHeader::decode(&genuine).unwrap().counter, 0);
    let mut poison = genuine.clone();
    poison[4..12].copy_from_slice(&u64::MAX.to_be_bytes());
    let last = poison.len() - 1;
    poison[last] ^= 0xff;
    // Nothing queued from setup may be polled away while the counter is observed.
    drain_socket(&lab.nodes[0].transports.sockets[0]);
    let bad_mac = drop_count(&lab.nodes[1], "BAD_HOP_MAC");
    let before = Snapshot::of(&lab);
    inject(&mut lab, &poison, 0);
    experiment::pump(&mut lab.nodes, 0).unwrap();
    before.assert_dropped_only(&lab, "max_counter_bad_mac");
    assert_eq!(
        drop_count(&lab.nodes[1], "BAD_HOP_MAC"),
        bad_mac + 1,
        "the poisoned frame must fail authentication, not replay"
    );
    // The unmodified Counter of the genuine frame still has its single owner.
    inject(&mut lab, &genuine, 0);
    experiment::pump(&mut lab.nodes, 0).unwrap();
    assert_eq!(lab.nodes[1].stats.forwarded, 1);
    assert_eq!(
        lab.nodes[2].receive_ip().unwrap().packet,
        experiment::ipv4(PAYLOAD)
    );
}

#[test]
fn one_counter_is_delivered_at_most_once_per_thread_and_datagram() {
    let mut nodes = experiment::setup_hop(2, &[(0, 1)], false).unwrap();
    experiment::session(&mut nodes, 0, 1, 0).unwrap();
    let route = experiment::path(&mut nodes, &[0, 1], 0).unwrap();
    let packet = experiment::ipv4(PAYLOAD);
    // Nothing from setup is in flight before the first retry timer fires.
    drain_socket(&nodes[1].transports.sockets[0]);
    let frame = nodes[0].send_ip(route, &packet, 8, None, 0).unwrap();
    // Pull the real datagram out: the first copy below is what B authenticates.
    let (n, _) = nodes[1].transports.sockets[0]
        .recv_from(&mut [0; 1200])
        .unwrap();
    assert_eq!(n, frame.len(), "captured datagram must be this frame");
    let source = nodes[0].id();
    let target = nodes[1].id();
    let address = nodes[1].addresses().unwrap()[0];
    // Ingress is the sender's tuple, not the destination we later transmit to.
    let source_address = nodes[0].addresses().unwrap()[0];
    assert!(
        nodes[1].transports.neighbors[&source].endpoints[&source_address] > 0,
        "the ingress tuple must be validated"
    );
    let shared = Arc::new(Mutex::new(nodes));
    let accepted = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let shared = Arc::clone(&shared);
                let mut bytes = frame.clone();
                scope.spawn(move || {
                    let mut nodes = shared.lock().unwrap();
                    nodes[1]
                        .datagram(source_address, &mut bytes, WALL, 0, true)
                        .is_ok()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .filter(|accepted| *accepted)
            .count()
    });
    assert_eq!(accepted, 1, "one Counter must have exactly one owner");
    let mut nodes = match Arc::try_unwrap(shared) {
        Ok(mutex) => mutex
            .into_inner()
            .unwrap_or_else(|error| error.into_inner()),
        Err(_) => panic!("worker threads still hold the node"),
    };
    assert_eq!(nodes[1].stats.delivered, 1);
    assert_eq!(nodes[1].resources().inbox, 1);
    // A second real datagram carrying the same Counter adds no delivery.
    nodes[0].transmit_bytes(target, address, &frame, 0).unwrap();
    experiment::pump(&mut nodes, 0).unwrap();
    assert_eq!(nodes[1].stats.delivered, 1);
    assert!(
        drop_count(&nodes[1], "REPLAY_OR_TOO_OLD") >= 1,
        "duplicates must fail the replay window: {:?}",
        nodes[1].stats.drop_reasons
    );
    assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);
}

#[test]
fn data_denials_do_not_consume_the_frame_or_hop_replay_window() {
    let mut lab = lab(0).unwrap();
    let mut frame = capture(&mut lab, 40).unwrap();
    let source = lab.nodes[0].id();
    let addresses: Vec<_> = lab
        .nodes
        .iter()
        .map(|node| node.addresses().unwrap()[0])
        .collect();
    for hop in 1..=2 {
        let node = &mut lab.nodes[hop];
        let from = addresses[hop - 1];
        let original = frame.clone();
        let (_, label) = bee_wire::hop_fields(&frame).unwrap();
        node.label_rates.remove(&label);
        let last_rx = node
            .path_runtime
            .path_metrics
            .get(&lab.forward)
            .and_then(|m| m.last_rx_ms);

        node.access_gate.management_failed = true;
        assert!(matches!(
            node.datagram(from, &mut frame, WALL, 40, true),
            Err(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"))
        ));
        node.access_gate.management_failed = false;
        assert_eq!(frame, original);
        let member = node.trust.members.remove(&source).unwrap();
        assert!(matches!(
            node.datagram(from, &mut frame, WALL, 40, true),
            Err(Error::Invalid("NOT_AUTHORIZED"))
        ));
        node.trust.members.insert(source, member);
        assert_eq!(frame, original);

        let mut bad_mac = forge(6, &frame);
        let forged = bad_mac.clone();
        assert!(matches!(
            node.datagram(from, &mut bad_mac, WALL, 40, true),
            Err(Error::Invalid("BAD_HOP_MAC"))
        ));
        assert_eq!(bad_mac, forged);
        assert!(!node.label_rates.contains_key(&label));
        assert_eq!(
            node.path_runtime
                .path_metrics
                .get(&lab.forward)
                .and_then(|m| m.last_rx_ms),
            last_rx
        );

        node.datagram(from, &mut frame, WALL, 40, true).unwrap();
        if hop == 1 {
            assert_ne!(frame[..4], original[..4]);
        } else {
            assert_eq!(node.receive_ip().unwrap().packet, experiment::ipv4(PAYLOAD));
        }
        node.label_rates.remove(&label);
        let mut replay = original.clone();
        assert!(matches!(
            node.datagram(from, &mut replay, WALL, 40, true),
            Err(Error::Invalid("REPLAY_OR_TOO_OLD"))
        ));
        assert_eq!(replay, original);
        assert!(!node.label_rates.contains_key(&label));
    }
}

#[test]
fn shared_outer_ip_does_not_limit_established_data() {
    let mut nodes = experiment::setup_hop(3, &[(0, 2), (1, 2)], false).unwrap();
    let mut paths = Vec::new();
    for source in 0..2 {
        experiment::session(&mut nodes, source, 2, 0).unwrap();
        paths.push(experiment::path(&mut nodes, &[source, 2], 0).unwrap());
    }
    let packet = experiment::ipv4(&[7; 1050]);
    let retry_entries = nodes[2].admission.entries();
    let sources = [
        nodes[0].addresses().unwrap()[0],
        nodes[1].addresses().unwrap()[0],
    ];
    assert_eq!(sources[0].ip(), sources[1].ip());
    for n in 0..4600 {
        let source = n % 2;
        nodes[source]
            .send_ip(paths[source], &packet, 8, None, 40)
            .unwrap();
        nodes[2].poll(WALL, 40).unwrap();
        assert_eq!(nodes[2].receive_ip().unwrap().packet, packet);
    }
    assert_eq!(nodes[2].admission.entries(), retry_entries);
}

#[test]
fn rebind_bad_macs_do_not_allocate_or_starve_a_valid_candidate() {
    let mut lab = lab(0).unwrap();
    let mut frame = capture(&mut lab, 40).unwrap();
    let moved = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = moved.local_addr().unwrap();
    let relay = &mut lab.nodes[1];
    let entries = relay.admission.entries();
    let mut bad = forge(6, &frame);
    for _ in 0..1500 {
        assert!(matches!(
            relay.datagram(address, &mut bad, WALL, 40, true),
            Err(Error::Invalid("BAD_HOP_MAC"))
        ));
    }
    assert_eq!(relay.admission.entries(), entries);
    assert!(relay.label_rates.is_empty());
    assert!(relay.transports.rebind_tuples.is_empty());
    assert!(matches!(
        relay.datagram(address, &mut frame, WALL, 40, true),
        Err(Error::Invalid("UNKNOWN_ENDPOINT"))
    ));
    assert_eq!(relay.transports.rebind_tuples.len(), 1);
    relay.rebind_gc(5040);
    assert!(relay.transports.rebind_tuples.is_empty());
    assert!(relay.transports.rebind_probes.is_empty());
}

#[test]
fn revoked_source_queued_data_is_not_forwarded() {
    let mut lab = lab(0).unwrap();
    drain_inbox(&mut lab.nodes[2]);
    let packet = experiment::ipv4(PAYLOAD);
    let forward = lab.forward;
    lab.nodes[0].send_ip(forward, &packet, 8, None, 0).unwrap();
    experiment::pump(&mut lab.nodes, 0).unwrap();
    assert_eq!(lab.nodes[1].stats.forwarded, 1);
    assert_eq!(lab.nodes[2].receive_ip().unwrap().packet, packet);

    // DATA is queued in R's socket, then the source is revoked before R polls.
    let queued = lab.nodes[0].send_ip(forward, &packet, 8, None, 40).unwrap();
    assert_eq!(DataHeader::decode(&queued).unwrap().label, lab.label);
    let source = lab.nodes[0].id();
    lab.nodes[1].revoke_member(source, WALL, 40);
    experiment::pump(&mut lab.nodes, 40).unwrap();
    assert_eq!(
        lab.nodes[1].stats.forwarded, 1,
        "queued DATA must not be forwarded after revocation"
    );
    assert_eq!(lab.nodes[1].stats.wire_sent_data, 1);
    assert!(lab.nodes[2].receive_ip().is_none());
    assert!(
        drop_count(&lab.nodes[1], "UNKNOWN_ENDPOINT") >= 1,
        "revoked tuple must be unverified again: {:?}",
        lab.nodes[1].stats.drop_reasons
    );
}

#[derive(Default)]
struct Tally {
    legit_sent: u64,
    legit_delivered: u64,
    attack_sent: u64,
    attack_forwarded: u64,
    attack_replied: u64,
    attack_delivered: u64,
    captured_baseline: u64,
    blocked_by_kind: BTreeMap<&'static str, u64>,
}

fn evidence(tally: &Tally, nodes: &[Node], outcome: &Result<()>) -> serde_json::Value {
    let mut drops = BTreeMap::<String, u64>::new();
    for node in nodes {
        for (&reason, &count) in &node.stats.drop_reasons {
            *drops.entry(reason.to_string()).or_default() += count;
        }
    }
    serde_json::json!({
        "scenario_id": "hopauth_mixed_baseline",
        "status": if outcome.is_ok() { "passed" } else { "failed" },
        "error_code": outcome.as_ref().err().map(ToString::to_string),
        "mode": "HOP_AUTH",
        "topology": ["A", "R", "B"],
        "transport": ["udp4"],
        "loopback_only": true,
        "simulated_clock": {
            "kind": "simulated_monotonic_ms",
            "wall_base": WALL,
            "step_ms": STEP_MS,
            "rounds": ROUNDS,
            "real_sleep_used": false,
        },
        // These scenarios send through real in-process sockets, never spoofed raw IP.
        "raw_ip_evidence": serde_json::Value::Null,
        "real_nat_evidence": serde_json::Value::Null,
        "sent_legit": tally.legit_sent,
        "delivered_legit": tally.legit_delivered,
        "legit_success_rate": (tally.legit_sent > 0)
            .then(|| tally.legit_delivered as f64 / tally.legit_sent as f64),
        "legit_false_reject": tally.legit_sent.saturating_sub(tally.legit_delivered),
        "zero_false_reject_claimed": false,
        "captured_baseline_frames": tally.captured_baseline,
        "attack_sent": tally.attack_sent,
        "attack_forwarded": tally.attack_forwarded,
        "attack_replied_with_data": tally.attack_replied,
        "attack_delivered": tally.attack_delivered,
        "blocked_by_kind": &tally.blocked_by_kind,
        "forwarded_by_relay": nodes[1].stats.forwarded,
        "drop_reason_counts": drops,
        "handshake_latency_ms": serde_json::Value::Null,
        "path_install_latency_ms": serde_json::Value::Null,
        "throughput_mbps": serde_json::Value::Null,
        "cpu_percent": serde_json::Value::Null,
        "rss_bytes": serde_json::Value::Null,
        "unmeasured": [
            "real_nat_topology",
            "raw_ip_spoofing_in_this_scenario",
            "performance"
        ],
    })
}

#[test]
fn mixed_legit_and_forged_traffic_is_bounded_and_reported() {
    let mut lab = lab(0).unwrap();
    drain_inbox(&mut lab.nodes[2]);
    let forward = lab.forward;
    let mut tally = Tally::default();
    let outcome = (|| -> Result<()> {
        for round in 0..ROUNDS {
            let now = round * STEP_MS;
            // Legitimate baseline traffic: one business frame per step.
            let packet = experiment::ipv4(PAYLOAD);
            lab.nodes[0].send_ip(forward, &packet, 8, None, now)?;
            experiment::pump(&mut lab.nodes, now)?;
            tally.legit_sent += 1;
            if lab.nodes[2]
                .receive_ip()
                .is_some_and(|r| r.packet == packet)
            {
                tally.legit_delivered += 1;
            }
            // Mixed attack traffic: a genuine ciphertext with corrupted hop context.
            let genuine = capture(&mut lab, now)?;
            tally.captured_baseline += 1;
            let cases = forgeries(&genuine);
            let (case, bytes) = &cases[(round as usize) % cases.len()];
            let case = *case;
            let before = Snapshot::of(&lab);
            inject(&mut lab, bytes, now);
            experiment::pump(&mut lab.nodes, now)?;
            tally.attack_sent += 1;
            if lab.nodes[1].stats.forwarded != before.forwarded {
                tally.attack_forwarded += 1;
            }
            if lab.nodes[1].stats.wire_sent_data != before.wire_sent_data {
                tally.attack_replied += 1;
            }
            if lab.nodes[2].stats.delivered != before.delivered
                || lab.nodes[2].resources().inbox != 0
            {
                tally.attack_delivered += 1;
            }
            if total_drops(&lab.nodes[1]) == before.drops + 1 {
                *tally.blocked_by_kind.entry(case).or_default() += 1;
            }
        }
        Ok(())
    })();
    let value = evidence(&tally, &lab.nodes, &outcome);
    let line = serde_json::to_string(&value).expect("serializable evidence");
    println!("{REPORT_PREFIX}{line}");

    outcome.unwrap();
    let payload_text = String::from_utf8_lossy(PAYLOAD).into_owned();
    assert!(
        !line.contains(&payload_text),
        "report leaked the business payload"
    );
    assert_eq!(tally.attack_sent, ROUNDS);
    assert_eq!(tally.attack_forwarded, 0, "{line}");
    assert_eq!(tally.attack_replied, 0, "{line}");
    assert_eq!(tally.attack_delivered, 0, "{line}");
    assert_eq!(value["zero_false_reject_claimed"], false);
    // Bounded, honest denominator: measured rates are reported, never promised.
    assert_eq!(tally.legit_sent, ROUNDS);
    assert_eq!(
        tally.legit_delivered, ROUNDS,
        "loopback baseline lost frames: {line}"
    );
    assert_eq!(value["legit_success_rate"], 1.0);
    for kind in FORGERY_KINDS {
        assert!(
            tally.blocked_by_kind.get(&kind).copied().unwrap_or(0) > 0,
            "{kind} was never blocked: {line}"
        );
    }
}

const RAW_SCRIPT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../scripts/harness/raw-injection.py"
);

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(out, "{byte:02x}").expect("writing into String");
    }
    out
}

/// Runs the bounded injector; a missing raw-socket privilege surfaces as
/// BLOCKED (exit 2) and fails the test instead of silently passing.
fn raw_inject(source: SocketAddr, destination: SocketAddr, frame: &[u8]) -> String {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let source = endpoint(source);
    let destination = endpoint(destination);
    let mut child = Command::new("python3")
        .arg(RAW_SCRIPT)
        .args(["--src", source.as_str(), "--dst", destination.as_str()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn python3 for the ignored raw-IP test");
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(to_hex(frame).as_bytes())
        .expect("write frame hex to the injector");
    let output = child.wait_with_output().expect("wait for the injector");
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    assert!(
        output.status.success(),
        "BLOCKED or failed raw injection (no PASS without a real SOCK_RAW send): \
         status={:?} stdout={stdout:?} stderr={stderr:?}",
        output.status
    );
    assert!(
        stdout.starts_with("RAW_INJECTION"),
        "unexpected tool output (no SOCK_RAW evidence): {stdout:?}"
    );
    assert!(
        !stdout.contains("BLOCKED"),
        "platform refused the raw socket: {stdout:?}"
    );
    stdout
}

#[test]
#[ignore = "requires isolated user/net namespace"]
fn raw_ip_spoofed_hop_data_is_dropped_without_forwarding() {
    assert_eq!(
        std::env::var("BEE_LAB_RAW_INJECTION").ok().as_deref(),
        Some("1"),
        "opt-in required: set BEE_LAB_RAW_INJECTION=1 and run inside \
         `unshare --user --map-root-user --net` after `ip link set lo up`"
    );
    assert!(
        std::path::Path::new(RAW_SCRIPT).is_file(),
        "missing harness {RAW_SCRIPT}"
    );
    let mut lab = lab_dual(0).unwrap_or_else(|error| {
        panic!("BLOCKED: dual-stack loopback lab unavailable ({error}); IPv6 raw injection needs a loopback IPv6 address")
    });
    // Positive control on both transports: real UDP accepts genuine frames.
    let forward = lab.forward;
    for ipv6 in [false, true] {
        let packet = if ipv6 {
            experiment::ipv6(PAYLOAD)
        } else {
            experiment::ipv4(PAYLOAD)
        };
        lab.nodes[0]
            .send_ip(forward, &packet, 8, Some(ipv6), 0)
            .unwrap();
        experiment::pump(&mut lab.nodes, 0).unwrap();
        assert_eq!(
            lab.nodes[2].receive_ip().unwrap().packet,
            packet,
            "positive control family={ipv6}"
        );
    }
    let mut records = Vec::new();
    for ipv6 in [false, true] {
        let source = family_address(&lab.nodes[0], ipv6);
        let target = family_address(&lab.nodes[1], ipv6);
        assert!(
            source.ip().is_loopback() && target.ip().is_loopback(),
            "the injector is loopback-only"
        );
        let genuine = capture_family(&mut lab, ipv6, 0).unwrap();
        let label = DataHeader::decode(&genuine).unwrap().label;
        let tag_offset = genuine.len() - 16;
        let mut zeroed_tag = genuine;
        zeroed_tag[tag_offset..].fill(0);
        let frames = [
            ("synthetic_ciphertext_no_key", synthetic_frame(label, 7)),
            ("genuine_ciphertext_wrong_tag", zeroed_tag),
        ];
        let source_index = family_index(&lab.nodes[0], ipv6);
        let relay_index = family_index(&lab.nodes[1], ipv6);
        let leftovers = drain_socket(&lab.nodes[0].transports.sockets[source_index]);
        let bad_mac = drop_count(&lab.nodes[1], "BAD_HOP_MAC");
        let before = Snapshot::of(&lab);
        for (case, frame) in &frames {
            let line = raw_inject(source, target, frame);
            println!("RAW_INJECTION_CASE={case} ipv6={ipv6} {line}");
        }
        experiment::pump(&mut lab.nodes, 0).unwrap();
        let after = Snapshot::of(&lab);
        let forwarded = after.forwarded - before.forwarded;
        let relayed_data = after.wire_sent_data - before.wire_sent_data;
        let retries = after.retries - before.retries;
        let delivered = lab.nodes[2].stats.delivered - before.delivered;
        let mac_drops = drop_count(&lab.nodes[1], "BAD_HOP_MAC") - bad_mac;
        let replies =
            drain_socket(&lab.nodes[0].transports.sockets[source_index]).saturating_sub(leftovers);
        assert_eq!(forwarded, 0, "forged DATA was forwarded family={ipv6}");
        assert_eq!(
            relayed_data, 0,
            "the relay emitted DATA in response to a forged frame family={ipv6}"
        );
        assert_eq!(retries, 0, "the relay retransmitted family={ipv6}");
        assert_eq!(
            delivered, 0,
            "forged DATA reached business delivery family={ipv6}"
        );
        assert_eq!(lab.nodes[2].resources().inbox, 0, "family={ipv6}");
        assert_eq!(
            mac_drops,
            frames.len() as u64,
            "each injected frame must be dropped by the hop MAC family={ipv6}: {:?}",
            lab.nodes[1].stats.drop_reasons
        );
        assert_eq!(replies, 0, "the relay answered forged DATA family={ipv6}");
        records.push(serde_json::json!({
            "family": if ipv6 { "udp6" } else { "udp4" },
            "source": endpoint(source),
            "destination": endpoint(target),
            "relay_socket_index": relay_index,
            "pre_injection_socket_leftovers": leftovers,
            "attack_sent": frames.len(),
            "attack_forwarded": forwarded,
            "attack_replied_with_data": replies,
            "attack_delivered": delivered,
            "relayed_data_increment": relayed_data,
            "retry_increment": retries,
            "bad_hop_mac_increment": mac_drops,
            "drop_increment": total_drops(&lab.nodes[1]) - before.drops,
        }));
    }
    println!(
        "{REPORT_PREFIX}{}",
        serde_json::json!({
            "scenario_id": "raw_ip_spoofed_hop_data",
            "status": "passed",
            "mode": "HOP_AUTH",
            "topology": ["A", "R", "B"],
            "loopback_only": true,
            "transport": ["udp4", "udp6"],
            "simulated_clock": {
                "kind": "simulated_monotonic_ms",
                "wall_base": WALL,
                "step_ms": STEP_MS,
                "rounds": 0,
                "real_sleep_used": false,
            },
            "raw_ip_evidence":
                "SOCK_RAW+IP_HDRINCL loopback datagram with spoofed registered source tuple",
            "attacker_source_tuple":
                "registered A tuple, spoofed at the IP layer and never bound by the injector",
            "real_nat_evidence": serde_json::Value::Null,
            "sent_legit": 2,
            "delivered_legit": 2,
            "legit_success_rate": 1.0,
            "legit_false_reject": 0,
            "zero_false_reject_claimed": false,
            "per_family": records,
            "unmeasured": [
                "real_nat_topology",
                "performance"
            ],
        })
    );
}
