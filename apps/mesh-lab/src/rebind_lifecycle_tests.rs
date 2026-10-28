//! B1 UDP lifecycle negatives: a replayed old tuple and a timed-out challenge.
//!
//! Both scenarios drive real loopback UDP through the production `Node` entry points. "Source
//! change" here always means a socket the test itself owns was moved or replayed from; no NAT
//! device, mapping policy or external address is involved, so nothing here is NAT evidence.
//!
//! Each scenario prints exactly one machine-readable `RB_TESTS=` line with real counters and no
//! key material or business payload, then fails the test if the scenario failed.
use crate::Node;
use crate::experiment::{self, WALL};
use mesh_core::{Error, Result};
use mesh_wire::DataHeader;
use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::net::UdpSocket;

const AT: u64 = 1_000;
/// Past the 5s challenge and the 30s candidate deadlines, still inside the untouched 60s
/// Path/Label lease and the 60s validation of the original control transport.
const AFTER: u64 = 32_000;

fn ensure(condition: bool, reason: &'static str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(Error::Invalid(reason))
    }
}

fn total(nodes: &[Node], f: impl Fn(&Node) -> u64) -> u64 {
    nodes.iter().map(f).sum()
}

/// Discards datagrams the test deliberately withholds or replaces.
fn drain(socket: &UdpSocket) -> usize {
    let mut buffer = [0u8; 2048];
    let mut count = 0;
    while socket.recv_from(&mut buffer).is_ok() {
        count += 1;
    }
    count
}

/// Takes A's own emitted copy of `wire` off R's queue so the test can re-send exactly one copy
/// from the retained old socket. A non-matching datagram is a settled retransmission, not the
/// frame under test, so it is dropped rather than mistaken for it.
///
/// shortcut: the runtime always emits from its current socket, so the test moves the bytes
/// instead of pinning A to the old socket; upgrade if per-socket injection exists.
fn steal(socket: &UdpSocket, wire: &[u8]) -> Result<()> {
    let mut buffer = [0u8; 2048];
    for _ in 0..16 {
        match socket.recv_from(&mut buffer) {
            Ok((n, _)) if &buffer[..n] == wire => return Ok(()),
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::WouldBlock => break,
            Err(error) => return Err(error.into()),
        }
    }
    Err(Error::Invalid("NOTHING_EMITTED_FOR_CAPTURE"))
}

fn report(id: &str, model: &str, nodes: &[Node], outcome: &Result<()>) {
    let mut drops = BTreeMap::<&str, u64>::new();
    for node in nodes {
        for (&reason, &count) in &node.stats.drop_reasons {
            *drops.entry(reason).or_default() += count;
        }
    }
    let replay_drops = drops.get("REPLAY_OR_TOO_OLD").copied().unwrap_or(0);
    let line = serde_json::json!({
        "scenario_id": id,
        "status": if outcome.is_ok() { "passed" } else { "failed" },
        "error_code": outcome.as_ref().err().map(ToString::to_string),
        "source_change_model": model,
        "simulated_clock": true,
        "loopback_only": true,
        "real_nat_evidence": false,
        "public_deployment_allowed": crate::PUBLIC_DEPLOYMENT_ALLOWED,
        "controlled_public_relay_test_allowed": crate::CONTROLLED_PUBLIC_RELAY_TEST_ALLOWED,
        "sent_packets": total(nodes, |n| n.stats.sent_data),
        "wire_sent_packets": total(nodes, |n| n.stats.wire_sent_data),
        "forwarded_packets": total(nodes, |n| n.stats.forwarded),
        "delivered_packets": total(nodes, |n| n.stats.delivered),
        "dropped_datagrams": total(nodes, |n| n.stats.dropped),
        "replay_drops": replay_drops,
        "drop_reason_scope": "all_received_datagrams",
        "drop_reason_counts": drops,
        "rebind_candidates": total(nodes, |n| n.stats.rebind_candidates),
        "rebind_probes": total(nodes, |n| n.stats.rebind_probes),
        "rebind_probe_bytes": total(nodes, |n| n.stats.rebind_probe_bytes),
        "rebind_commits": total(nodes, |n| n.stats.rebind_commits),
        "rebind_rejected": total(nodes, |n| n.stats.rebind_rejected),
        "live_rebind_candidates": nodes
            .iter()
            .map(|n| n.resources().rebind_candidates)
            .sum::<usize>(),
        "live_rebind_probes": nodes
            .iter()
            .map(|n| n.resources().rebind_probes)
            .sum::<usize>(),
        "throughput_mbps": null,
        "packets_per_second": null,
        "cpu_percent": null,
        "rss_bytes": null,
        "unmeasured": ["real_time_latency", "performance"],
    });
    println!("RB_TESTS={line}");
    assert!(outcome.is_ok(), "{id}: {line}");
}

/// The retransmitted wire of an already accepted DATA must die in the Label replay window even
/// when it arrives from the tuple it originally came from.
#[test]
fn rb03_old_source_replay() {
    let mut nodes = experiment::setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
    experiment::session(&mut nodes, 0, 2, 0).unwrap();
    let forward = experiment::path(&mut nodes, &[0, 1, 2], 0).unwrap();
    let source = nodes[0].id();
    let sink = nodes[2].id();
    let relay = nodes[1].id();
    let relay_address = nodes[1].addresses().unwrap()[0];
    let old_address = nodes[0].addresses().unwrap()[0];
    let epoch = nodes[0].session_epoch(sink).unwrap();
    let hop = nodes[0].neighbor_epoch(relay).unwrap();
    let label = nodes[0].paths.route(forward, 0).unwrap().label;
    let noise = (nodes[0].stats.noise_started, nodes[2].stats.noise_started);

    let outcome = (|| -> Result<()> {
        ensure(
            !crate::PUBLIC_DEPLOYMENT_ALLOWED && !crate::CONTROLLED_PUBLIC_RELAY_TEST_ALLOWED,
            "PUBLIC_GATE_OPEN",
        )?;
        // The replayed bytes must be one frame R and B really accepted on the original tuple.
        let accepted = experiment::ipv4(b"mesh RB03 accepted on the old tuple");
        let wire = nodes[0].send_ip(forward, &accepted, 8, None, 0)?;
        let counter = DataHeader::decode(&wire)?.counter;
        experiment::pump(&mut nodes, 0)?;
        ensure(
            nodes[2].receive_ip().is_some_and(|p| p.packet == accepted),
            "BASELINE_NOT_DELIVERED",
        )?;

        // The test owns A's socket: keep the old handle for the replay and move A onto a fresh
        // loopback port, which is a controlled source-tuple change of one node.
        let old_socket = nodes[0].sockets[0].try_clone()?;
        drain(&old_socket);
        let replacement = UdpSocket::bind(("127.0.0.1", 0))?;
        replacement.set_nonblocking(true)?;
        let new_address = replacement.local_addr()?;
        ensure(new_address != old_address, "NEW_TUPLE_REUSED_THE_OLD_PORT")?;
        nodes[0].sockets[0] = replacement.into();

        // Real PathChallenge/ProbeAck migration of that node, driven exactly as RB01 does.
        let trigger = nodes[0].send_ip(forward, &experiment::ipv4(&[0x5a; 880]), 8, None, AT)?;
        ensure(
            DataHeader::decode(&trigger)?.counter == counter + 1,
            "COUNTER_RESTARTED",
        )?;
        nodes[1].poll(WALL + AT / 1000, AT)?;
        ensure(
            nodes[1].stats.rebind_commits == 0,
            "COMMITTED_WITHOUT_CHALLENGE",
        )?;
        ensure(
            nodes[1].resources().rebind_probes == 1,
            "NO_CHALLENGE_QUEUED",
        )?;
        ensure(
            nodes[1].endpoint(source, AT, None)? == old_address,
            "OLD_TUPLE_LOST_BEFORE_COMMIT",
        )?;
        nodes[0].poll(WALL + AT / 1000, AT)?;
        nodes[1].poll(WALL + AT / 1000, AT)?;
        experiment::pump(&mut nodes, AT)?;
        ensure(
            nodes[1].stats.rebind_commits == 1,
            "MIGRATION_NOT_COMMITTED",
        )?;
        ensure(
            nodes[1].endpoint(source, AT, None)? == new_address,
            "NEW_TUPLE_NOT_PUBLISHED",
        )?;

        // Baselines of everything the replay must leave untouched.
        let forwarded = nodes[1].stats.forwarded;
        let delivered = nodes[2].stats.delivered;
        let candidates = nodes[1].resources().rebind_candidates;
        let probes = nodes[1].resources().rebind_probes;
        let created = nodes[1].stats.rebind_candidates;
        let challenged = nodes[1].stats.rebind_probes;
        let replays = nodes[1]
            .stats
            .drop_reasons
            .get("REPLAY_OR_TOO_OLD")
            .copied()
            .unwrap_or(0);

        // Replay the accepted frame from the retained old tuple. This is the owned old tuple
        // itself, not a raw-source injection into the new one.
        old_socket.send_to(&wire, relay_address)?;
        nodes[1].poll(WALL + AT / 1000, AT)?;
        // The MAC is genuine, so the excess copy is refused by the Label replay window instead:
        // the precheck never commits, hence the replay cannot move that window.
        ensure(
            nodes[1]
                .stats
                .drop_reasons
                .get("REPLAY_OR_TOO_OLD")
                .copied()
                .unwrap_or(0)
                == replays + 1,
            "REPLAY_NOT_REJECTED_AS_A_REPLAY",
        )?;
        experiment::pump(&mut nodes, AT)?;
        ensure(
            nodes[1].stats.forwarded == forwarded,
            "REPLAYED_OLD_TUPLE_FORWARDED",
        )?;
        ensure(
            nodes[2].stats.delivered == delivered,
            "REPLAYED_OLD_TUPLE_DELIVERED",
        )?;
        ensure(
            nodes[1].resources().rebind_candidates == candidates,
            "REPLAY_CREATED_A_CANDIDATE",
        )?;
        ensure(
            nodes[1].resources().rebind_probes == probes,
            "REPLAY_CREATED_A_CHALLENGE",
        )?;
        ensure(
            nodes[1].stats.rebind_candidates == created,
            "REPLAY_COUNTED_AS_A_CANDIDATE",
        )?;
        ensure(
            nodes[1].stats.rebind_probes == challenged,
            "REPLAY_TRIGGERED_A_CHALLENGE",
        )?;
        ensure(
            nodes[1].stats.rebind_commits == 1,
            "REPLAY_COMMITTED_A_TRANSPORT",
        )?;
        ensure(
            nodes[1].endpoint(source, AT, None)? == new_address,
            "OLD_TUPLE_BECAME_THE_ENDPOINT",
        )?;
        ensure(
            !nodes[1].neighbors[&source]
                .validated
                .contains_key(&(0, old_address)),
            "OLD_TUPLE_REVALIDATED",
        )?;
        ensure(
            nodes[1]
                .rebindings
                .current(nodes[1].trust.network, source, 0)
                .is_some_and(|current| current.active),
            "SELECTION_DROPPED_BY_THE_REPLAY",
        )?;

        // A fresh frame on the published tuple still crosses R, and the Counter continues.
        let next = experiment::ipv4(b"mesh RB03 fresh frame after the replay");
        let fresh = nodes[0].send_ip(forward, &next, 8, None, AT)?;
        ensure(
            DataHeader::decode(&fresh)?.counter == counter + 2,
            "COUNTER_RESET_AFTER_REPLAY",
        )?;
        experiment::pump(&mut nodes, AT)?;
        ensure(
            nodes[2].receive_ip().is_some_and(|p| p.packet == next),
            "FRESH_TUPLE_STOPPED_WORKING",
        )?;
        ensure(
            nodes[1].stats.forwarded == forwarded + 1,
            "FORWARD_COUNT_MISMATCH",
        )?;

        // Session, Epoch, Hop epoch and Label stay where they were: no handshake, no new path.
        ensure(
            nodes[0].session_epoch(sink) == Some(epoch)
                && nodes[2].session_epoch(source) == Some(epoch),
            "SESSION_EPOCH_CHANGED",
        )?;
        ensure(
            nodes[0].neighbor_epoch(relay) == Some(hop),
            "HOP_EPOCH_CHANGED",
        )?;
        ensure(
            nodes[0].paths.route(forward, AT / 1000)?.label == label,
            "LABEL_CHANGED",
        )?;
        ensure(
            (nodes[0].stats.noise_started, nodes[2].stats.noise_started) == noise,
            "REHANDSHAKE",
        )?;
        ensure(
            nodes[0].session_count() == 1 && nodes[2].session_count() == 1,
            "SESSION_COUNT_CHANGED",
        )?;
        Ok(())
    })();
    report("RB03", "owned_old_tuple_replay", &nodes, &outcome);
}

/// An unanswered challenge must expire without disturbing the still validated old tuple.
#[test]
fn rb05_timeout_preserves_old_path() {
    let mut nodes = experiment::setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
    experiment::session(&mut nodes, 0, 2, 0).unwrap();
    let forward = experiment::path(&mut nodes, &[0, 1, 2], 0).unwrap();
    let source = nodes[0].id();
    let sink = nodes[2].id();
    let relay = nodes[1].id();
    let relay_address = nodes[1].addresses().unwrap()[0];
    let old_address = nodes[0].addresses().unwrap()[0];
    let epoch = nodes[0].session_epoch(sink).unwrap();
    let hop = nodes[0].neighbor_epoch(relay).unwrap();
    let label = nodes[0].paths.route(forward, 0).unwrap().label;
    let noise = (nodes[0].stats.noise_started, nodes[2].stats.noise_started);

    let outcome = (|| -> Result<()> {
        ensure(
            !crate::PUBLIC_DEPLOYMENT_ALLOWED && !crate::CONTROLLED_PUBLIC_RELAY_TEST_ALLOWED,
            "PUBLIC_GATE_OPEN",
        )?;
        let baseline = experiment::ipv4(b"mesh RB05 accepted on the old tuple");
        nodes[0].send_ip(forward, &baseline, 8, None, 0)?;
        experiment::pump(&mut nodes, 0)?;
        ensure(
            nodes[2].receive_ip().is_some_and(|p| p.packet == baseline),
            "BASELINE_NOT_DELIVERED",
        )?;

        let old_socket = nodes[0].sockets[0].try_clone()?;
        drain(&old_socket);
        let replacement = UdpSocket::bind(("127.0.0.1", 0))?;
        replacement.set_nonblocking(true)?;
        let new_address = replacement.local_addr()?;
        ensure(new_address != old_address, "NEW_TUPLE_REUSED_THE_OLD_PORT")?;
        nodes[0].sockets[0] = replacement.into();

        // A bounded candidate from the new tuple; A's copy of the signed challenge is withheld
        // off its new socket instead of being answered, so no ACK can ever commit.
        nodes[0].send_ip(forward, &experiment::ipv4(&[0x5a; 880]), 8, None, AT)?;
        nodes[1].poll(WALL + AT / 1000, AT)?;
        ensure(nodes[1].stats.rebind_candidates == 1, "NO_CANDIDATE")?;
        ensure(
            nodes[1].resources().rebind_probes == 1,
            "NO_CHALLENGE_QUEUED",
        )?;
        ensure(
            nodes[1].stats.rebind_commits == 0,
            "UNANSWERED_CHALLENGE_COMMITTED",
        )?;
        ensure(
            nodes[1].endpoint(source, AT, None)? == old_address,
            "OLD_TUPLE_LOST_BEFORE_COMMIT",
        )?;
        ensure(drain(&nodes[0].sockets[0]) >= 1, "CHALLENGE_NOT_WITHHELD")?;

        // Before any commit the old tuple is still the validated transport. The runtime already
        // emits from the new socket, so its bytes are taken off R's queue and re-sent once from
        // the owned old socket: one copy, one Counter.
        let first = experiment::ipv4(b"mesh RB05 old tuple keeps forwarding");
        let wire = nodes[0].send_ip(forward, &first, 8, None, AT)?;
        let counter = DataHeader::decode(&wire)?.counter;
        steal(&nodes[1].sockets[0], &wire)?;
        old_socket.send_to(&wire, relay_address)?;
        experiment::pump(&mut nodes, AT)?;
        ensure(
            nodes[2].receive_ip().is_some_and(|p| p.packet == first),
            "OLD_TUPLE_STOPPED_FORWARDING",
        )?;

        // Bounded simulated time past both local deadlines. Only the nodes that own the state are
        // polled, so nothing can answer the withheld challenge.
        let forwarded = nodes[1].stats.forwarded;
        nodes[1].poll(WALL + AFTER / 1000, AFTER)?;
        ensure(
            nodes[1].resources().rebind_candidates == 0,
            "CANDIDATE_NOT_REAPED",
        )?;
        ensure(
            nodes[1].resources().rebind_probes == 0,
            "CHALLENGE_CACHE_NOT_REAPED",
        )?;
        ensure(
            nodes[1].stats.rebind_commits == 0,
            "EXPIRED_CHALLENGE_COMMITTED",
        )?;
        ensure(
            nodes[1].endpoint(source, AFTER, None)? == old_address,
            "OLD_TUPLE_NOT_SELECTED_AFTER_EXPIRY",
        )?;
        // The churned tuple leaves no zero-deadline entry behind, and the original tuple keeps a
        // live deadline, so the old endpoint is still a usable receive tuple.
        ensure(
            !nodes[1].neighbors[&source]
                .endpoints
                .contains_key(&new_address),
            "CHURNED_ENDPOINT_RETAINED",
        )?;
        ensure(
            nodes[1].neighbors[&source].endpoints[&old_address] > AFTER,
            "OLD_ENDPOINT_DEADLINE_ALREADY_PASSED",
        )?;

        // The old path still carries fresh business DATA after the challenge window closed.
        let late = experiment::ipv4(b"mesh RB05 old tuple still forwards after expiry");
        let wire = nodes[0].send_ip(forward, &late, 8, None, AFTER)?;
        ensure(
            DataHeader::decode(&wire)?.counter == counter + 1,
            "COUNTER_RESET",
        )?;
        steal(&nodes[1].sockets[0], &wire)?;
        old_socket.send_to(&wire, relay_address)?;
        nodes[1].poll(WALL + AFTER / 1000, AFTER)?;
        nodes[2].poll(WALL + AFTER / 1000, AFTER)?;
        ensure(
            nodes[2].receive_ip().is_some_and(|p| p.packet == late),
            "OLD_TUPLE_DEAD_AFTER_EXPIRY",
        )?;
        ensure(
            nodes[1].stats.forwarded == forwarded + 1,
            "FORWARD_COUNT_MISMATCH",
        )?;

        // No re-handshake, no Counter reset and no Label change on the surviving path.
        ensure(
            nodes[0].session_epoch(sink) == Some(epoch)
                && nodes[2].session_epoch(source) == Some(epoch),
            "SESSION_EPOCH_CHANGED",
        )?;
        ensure(
            nodes[0].neighbor_epoch(relay) == Some(hop),
            "HOP_EPOCH_CHANGED",
        )?;
        ensure(
            nodes[0].paths.route(forward, AFTER / 1000)?.label == label,
            "LABEL_CHANGED",
        )?;
        ensure(
            (nodes[0].stats.noise_started, nodes[2].stats.noise_started) == noise,
            "REHANDSHAKE",
        )?;
        Ok(())
    })();
    report("RB05", "owned_socket_source_port_change", &nodes, &outcome);
}
