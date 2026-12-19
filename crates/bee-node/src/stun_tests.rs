//! Same-socket STUN behaviour: real loopback UDP framing plus simulated clocks. These tests do
//! not claim a NAT or public-internet result.
use super::*;
use crate::telemetry::DropReason;
use bee_core::RpcFailure;
use bee_wire::stun as wire_stun;
use std::{thread, time::Duration};

const WALL: u64 = 1_800_000_000;
const PORT_MASK: u16 = u16::from_be_bytes([wire_stun::MAGIC[0], wire_stun::MAGIC[1]]);

fn fixture(binds: &[&str]) -> Node {
    let identity = Identity::generate().unwrap();
    let mut trust = Trust::new([0x11; 6]);
    trust.add(identity.public(), true, true);
    let binds: Vec<SocketAddr> = binds.iter().map(|bind| bind.parse().unwrap()).collect();
    Node::bind(identity, trust, &binds).unwrap()
}

/// A bound loopback socket that never answers, so "no response" is a real silence.
fn sink(bind: &str) -> (SocketAddr, UdpSocket) {
    let socket = UdpSocket::bind(bind).unwrap();
    socket.set_nonblocking(true).unwrap();
    (socket.local_addr().unwrap(), socket)
}

/// A real responder: it answers one request, and the test learns the observed source tuple.
fn responder(
    bind: &str,
    reply: impl FnOnce([u8; 12], SocketAddr) -> Vec<Vec<u8>> + Send + 'static,
) -> (SocketAddr, thread::JoinHandle<SocketAddr>) {
    let socket = UdpSocket::bind(bind).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let mut buffer = [0; 64];
        let (n, from) = socket.recv_from(&mut buffer).unwrap();
        assert_eq!(n, wire_stun::REQUEST_LEN);
        assert_eq!(buffer[..2], [0x00, 0x01]);
        assert_eq!(buffer[4..8], wire_stun::MAGIC);
        let transaction: [u8; 12] = buffer[8..20].try_into().unwrap();
        for frame in reply(transaction, from) {
            socket.send_to(&frame, from).unwrap();
        }
        from
    });
    (address, handle)
}

fn poll_until(node: &mut Node, seen: impl Fn(&Node) -> bool) -> bool {
    for _ in 0..400 {
        node.poll(WALL, 0).unwrap();
        if seen(node) {
            return true;
        }
        thread::sleep(Duration::from_millis(2));
    }
    false
}

/// Loopback delivery may trail the completed `send_to`, so wait for the real datagram instead of
/// assuming it is already queued.
fn recv_ready(socket: &UdpSocket, buffer: &mut [u8]) -> (usize, SocketAddr) {
    for _ in 0..400 {
        match socket.recv_from(buffer) {
            Ok(received) => return received,
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(2))
            }
            Err(error) => panic!("{error}"),
        }
    }
    panic!("no datagram arrived on the loopback sink")
}

/// Nothing about a STUN exchange may look like membership, a peer, a path or business traffic.
fn assert_observing_only(node: &Node) {
    assert!(node.transports.neighbors.is_empty() && node.path_runtime.routes.is_empty());
    assert!(node.candidates.is_empty() && node.challenges.is_empty());
    assert_eq!(
        (
            node.session_engine.sessions.len(),
            node.session_engine.hop_keys.len(),
            node.path_runtime.paths.path_count(),
            node.path_runtime.paths.labels.occupied()
        ),
        (0, 0, 0, 0)
    );
    assert_eq!(
        (
            node.stats.noise_started,
            node.stats.signature_checks,
            node.stats.cookies_validated,
            node.stats.cookie_retries_sent
        ),
        (0, 0, 0, 0)
    );
    assert_eq!(
        (
            node.stats.sent_data,
            node.stats.wire_sent_data,
            node.stats.forwarded,
            node.stats.delivered,
            node.stats.unverified_response_bytes
        ),
        (0, 0, 0, 0, 0)
    );
    assert!(node.live(0).is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn mapping_summary_compares_target_ips_and_discards_replaced_socket_generation() {
    let mut node = fixture(&["127.0.0.1:0", "127.0.0.2:0"]);
    let local = node.addresses().unwrap()[0];
    assert_eq!(
        node.mapping_summaries(0)[0].state,
        "insufficient_observations"
    );
    for (index, bind) in ["127.0.0.1:0", "127.0.0.1:0", "127.0.0.2:0", "127.0.0.3:0"]
        .into_iter()
        .enumerate()
    {
        let external = if index == 3 {
            "127.0.0.9:4567".parse().unwrap()
        } else {
            local
        };
        let (server, handle) = responder(bind, move |transaction, _| {
            vec![wire_stun::binding_success(&transaction, external)]
        });
        node.begin_stun(0, server, 0).unwrap();
        assert!(poll_until(&mut node, |node| node
            .resources()
            .stun_observations
            == index + 1));
        handle.join().unwrap();
        let summaries = node.mapping_summaries(0);
        let summary = &summaries[0];
        assert_eq!(summary.distinct_target_endpoints, index + 1);
        assert_eq!(
            summary.distinct_target_ips,
            if index < 2 { 1 } else { index }
        );
        assert_eq!(
            summary.state,
            match index {
                0 | 1 => "insufficient_observations",
                2 => "consistent_samples",
                _ => "target_dependent_samples",
            }
        );
        assert_eq!(summaries[1].state, "insufficient_observations");
        assert!(summaries[1].samples.is_empty());
    }
    assert_observing_only(&node);
    // Replacing the FD with the exact same local tuple is still a new generation.
    let old = node.transports.sockets[0].generation();
    let placeholder = UdpSocket::bind("127.0.0.1:0").unwrap();
    drop(
        node.replace_direct_socket(0, crate::runtime::Io::new(placeholder))
            .unwrap(),
    );
    let socket = UdpSocket::bind(local).unwrap();
    socket.set_nonblocking(true).unwrap();
    node.replace_direct_socket(0, crate::runtime::Io::new(socket))
        .unwrap();
    let summary = &node.mapping_summaries(1)[0];
    assert_ne!(summary.generation, old);
    assert_eq!(summary.local, local);
    assert!(summary.samples.is_empty());
    assert_eq!(summary.state, "insufficient_observations");
}

#[test]
fn ipv4_request_leaves_the_selected_socket_and_becomes_one_observation() {
    let mut node = fixture(&["127.0.0.1:0"]);
    let local = node.addresses().unwrap()[0];
    let (server, responder) = responder("127.0.0.1:0", |transaction, from| {
        vec![wire_stun::binding_success(&transaction, from)]
    });
    node.begin_stun(0, server, 0).unwrap();
    assert_eq!(node.stats.stun_requests, 1);
    assert_eq!(node.resources().stun_pending, 1);
    assert!(poll_until(&mut node, |node| {
        node.resources().stun_observations == 1
    }));
    assert_eq!(responder.join().unwrap(), local);
    assert_eq!(
        node.stun_observations(0),
        vec![StunObservation {
            socket: 0,
            generation: node.transports.sockets[0].generation(),
            local_addr: local,
            server,
            external_addr: local,
            observed_at: 0,
            expires_at: 30_000,
        }]
    );
    assert_eq!(
        (
            node.stats.stun_replies,
            node.stats.stun_rejected,
            node.resources().stun_pending
        ),
        (1, 0, 0)
    );
    assert_observing_only(&node);
    // The observation has its own 30s lifetime and is not renewed by reading it.
    assert_eq!(node.stun_observations(29_999).len(), 1);
    assert!(node.stun_observations(30_000).is_empty());
    assert_observing_only(&node);
}

#[test]
fn ipv6_request_uses_the_same_family_socket_and_rejects_the_other() {
    let mut node = fixture(&["127.0.0.1:0", "[::1]:0"]);
    let locals = node.addresses().unwrap();
    let (server, responder) = responder("[::1]:0", |transaction, from| {
        vec![wire_stun::binding_success(&transaction, from)]
    });
    // A v4 socket cannot reach a v6 server, an absent index is not a socket, and the v6 socket
    // must still be the one that carries the v6 exchange.
    assert!(matches!(
        node.begin_stun(0, server, 0),
        Err(Error::Path(bee_core::PathError::SocketFamilyMismatch))
    ));
    assert!(matches!(
        node.begin_stun(2, server, 0),
        Err(Error::Invalid("NO_SOCKET"))
    ));
    node.begin_stun(1, server, 0).unwrap();
    assert!(poll_until(&mut node, |node| {
        node.resources().stun_observations == 1
    }));
    assert_eq!(responder.join().unwrap(), locals[1]);
    let observations = node.stun_observations(0);
    assert_eq!(observations.len(), 1);
    assert_eq!(
        (
            observations[0].socket,
            observations[0].local_addr,
            observations[0].server,
            observations[0].external_addr.is_ipv6()
        ),
        (1, locals[1], server, true)
    );
    assert_observing_only(&node);
}

#[test]
fn a_transaction_belongs_to_its_socket_and_its_local_address() {
    let mut node = fixture(&["127.0.0.1:0", "127.0.0.2:0"]);
    let locals = node.addresses().unwrap();
    let (server, sink_socket) = sink("127.0.0.1:0");
    let transaction = node.begin_stun(1, server, 0).unwrap();
    let mut buffer = [0; 20];
    assert_eq!(recv_ready(&sink_socket, &mut buffer), (20, locals[1]));
    let mapped: SocketAddr = "127.0.0.1:42000".parse().unwrap();
    let mut response = wire_stun::binding_success(&transaction, mapped);
    // The identical frame on another local socket is not this transaction.
    assert!(
        node.datagram_at(0, server, &mut response, WALL, 0, true)
            .is_err()
    );
    assert_eq!(
        (node.resources().stun_pending, node.stats.stun_replies),
        (1, 0)
    );
    node.datagram_at(1, server, &mut response, WALL, 0, true)
        .unwrap();
    assert_eq!(
        node.stun_observations(0),
        vec![StunObservation {
            socket: 1,
            generation: node.transports.sockets[1].generation(),
            local_addr: locals[1],
            server,
            external_addr: mapped,
            observed_at: 0,
            expires_at: 30_000,
        }]
    );
}

#[test]
fn wrong_source_and_malformed_bodies_never_spend_the_good_pending() {
    let mut node = fixture(&["127.0.0.1:0"]);
    let local = node.addresses().unwrap()[0];
    let (server, sink_socket) = sink("127.0.0.1:0");
    let mapped: SocketAddr = "127.0.0.1:43000".parse().unwrap();
    let transaction = node.begin_stun(0, server, 0).unwrap();
    let mut buffer = [0; 20];
    assert_eq!(recv_ready(&sink_socket, &mut buffer), (20, local));
    let good = wire_stun::binding_success(&transaction, mapped);
    // A correct body from a real other loopback port is not this transaction: the wrong source
    // port travels over actual UDP instead of the in-process injection path.
    let attacker = UdpSocket::bind("127.0.0.2:0").unwrap();
    attacker.send_to(&good, local).unwrap();
    assert!(poll_until(&mut node, |node| {
        node.stats.drop_reasons.get(&DropReason::Other) == Some(&1)
    }));
    assert_eq!(
        (node.resources().stun_pending, node.stats.stun_replies),
        (1, 0)
    );
    // A correct body from the server tuple under another transaction ID is also rejected, and
    // it must not consume the pending it would otherwise have answered.
    let mut wrong_transaction = wire_stun::binding_success(&[9; 12], mapped);
    assert!(
        node.datagram_at(0, server, &mut wrong_transaction, WALL, 0, true)
            .is_err()
    );
    assert_eq!(
        (node.resources().stun_pending, node.stats.stun_rejected),
        (1, 0)
    );
    let mut absent = good.clone();
    absent[2..4].copy_from_slice(&0u16.to_be_bytes());
    absent.truncate(wire_stun::REQUEST_LEN);
    let mut family = good.clone();
    family[25] = 0x03;
    let mut zero_port = good.clone();
    zero_port[26..28].copy_from_slice(&PORT_MASK.to_be_bytes());
    let mut duplicated = good.clone();
    // One extra well-formed XOR-MAPPED-ADDRESS, so only the duplication itself is wrong.
    duplicated.extend_from_slice(&good[20..]);
    duplicated[2..4].copy_from_slice(&24u16.to_be_bytes());
    // The DATA demux recognises 0x1101 as a response; the Binding parser must not.
    let mut indirect = good.clone();
    indirect[..2].copy_from_slice(&0x1101u16.to_be_bytes());
    // A Binding request carrying this transaction is not a success either.
    let request = wire_stun::binding_request(&transaction).to_vec();
    let cases = [absent, family, zero_port, duplicated, indirect, request];
    for (index, mut frame) in cases.into_iter().enumerate() {
        assert!(
            node.datagram_at(0, server, &mut frame, WALL, 0, true)
                .is_err(),
            "case {index}"
        );
        assert_eq!(node.resources().stun_pending, 1, "case {index}");
        assert_eq!(node.resources().stun_observations, 0, "case {index}");
        assert_eq!(node.stats.stun_replies, 0, "case {index}");
    }
    // A frame too short to be STUN is not claimed at all and keeps its original rejection.
    let mut truncated = good[..12].to_vec();
    assert!(matches!(
        node.datagram_at(0, server, &mut truncated, WALL, 0, true),
        Err(Error::Path(bee_core::PathError::UnknownEndpoint))
    ));
    assert_eq!(node.resources().stun_pending, 1);
    assert_eq!(node.stats.stun_rejected, 6);
    let mut accepted = good.clone();
    node.datagram_at(0, server, &mut accepted, WALL, 0, true)
        .unwrap();
    assert_eq!(node.stats.stun_replies, 1);
    let observation = node.stun_observations(0).remove(0);
    assert_eq!(observation.external_addr, mapped);
    // A repeated success neither refreshes the observation nor answers the server.
    let mut repeated = good.clone();
    assert!(
        node.datagram_at(0, server, &mut repeated, WALL, 0, true)
            .is_err()
    );
    assert_eq!(node.stun_observations(0), vec![observation]);
    assert_eq!(
        (node.stats.stun_replies, node.resources().stun_pending),
        (1, 0)
    );
    assert_eq!(
        sink_socket.recv_from(&mut buffer).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert_observing_only(&node);
}

#[test]
fn a_bad_mapped_address_never_becomes_an_observation() {
    let mut node = fixture(&["127.0.0.1:0"]);
    let (server, _sink) = sink("127.0.0.1:0");
    let transaction = node.begin_stun(0, server, 0).unwrap();
    // A mapped address is an observation, not a destination: a unicast address of the wrong
    // family, a wildcard and a group are all refused, because none of them can describe an
    // external endpoint this host could be reached at.
    for external in ["[::1]:1234", "0.0.0.0:1234", "224.0.0.1:1234"] {
        let mut response = wire_stun::binding_success(&transaction, external.parse().unwrap());
        let result = node.datagram_at(0, server, &mut response, WALL, 0, true);
        assert!(
            matches!(
                result,
                Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                    field: "STUN mapped address",
                    ..
                }))
            ),
            "{external}: {result:?}"
        );
        assert_eq!(node.resources().stun_pending, 1, "{external}");
        assert_eq!(node.resources().stun_observations, 0, "{external}");
    }
    let mut response = wire_stun::binding_success(&transaction, "127.0.0.1:43001".parse().unwrap());
    node.datagram_at(0, server, &mut response, WALL, 0, true)
        .unwrap();
    assert_eq!(node.stun_observations(0).len(), 1);
}

#[test]
fn a_regressing_clock_never_shortens_a_live_deadline() {
    let mut node = fixture(&["127.0.0.1:0"]);
    let (server, _sink) = sink("127.0.0.1:0");
    let transaction = node.begin_stun(0, server, 10_000).unwrap();
    assert!(node.stun_observations(0).is_empty());
    assert_eq!(node.resources().stun_pending, 1);
    let mut response = wire_stun::binding_success(&transaction, "127.0.0.1:43002".parse().unwrap());
    node.datagram_at(0, server, &mut response, WALL, 0, true)
        .unwrap();
    let recorded = node.stun_observations(0);
    assert_eq!(
        (
            recorded.len(),
            recorded[0].observed_at,
            recorded[0].expires_at
        ),
        (1, 10_000, 40_000)
    );
}

#[test]
fn missing_reply_expires_the_transaction_without_inventing_an_observation() {
    let mut node = fixture(&["127.0.0.1:0"]);
    let (server, _sink) = sink("127.0.0.1:0");
    node.begin_stun(0, server, 0).unwrap();
    assert!(node.stun_observations(4_999).is_empty());
    assert_eq!(node.resources().stun_pending, 1);
    node.poll(WALL, 5_000).unwrap();
    assert_eq!(
        (node.resources().stun_pending, node.stats.stun_replies),
        (0, 0)
    );
    // A new request is not blocked by the expired transaction and has fresh credit.
    node.begin_stun(0, server, 5_000).unwrap();
    assert_eq!(node.resources().stun_pending, 1);
    assert_observing_only(&node);
}

#[test]
fn pending_observations_resource_and_request_rate_are_hard_caps() {
    let mut node = fixture(&["127.0.0.1:0"]);
    let sinks: Vec<(SocketAddr, UdpSocket)> = (0..9).map(|_| sink("127.0.0.1:0")).collect();
    let transactions: Vec<[u8; 12]> = sinks
        .iter()
        .take(8)
        .map(|(server, _)| node.begin_stun(0, *server, 0).unwrap())
        .collect();
    assert_eq!(node.resources().stun_pending, 8);
    assert!(matches!(
        node.begin_stun(0, sinks[8].0, 0),
        Err(Error::Transport(bee_core::TransportError::StunLimited))
    ));
    assert!(matches!(
        node.begin_stun(0, sinks[0].0, 0),
        Err(Error::Invalid("STUN_TRANSACTION_BUSY"))
    ));
    // Answering one frees a table slot but not request credit.
    let mapped: SocketAddr = "127.0.0.1:44000".parse().unwrap();
    let mut response = wire_stun::binding_success(&transactions[0], mapped);
    node.datagram_at(0, sinks[0].0, &mut response, WALL, 0, true)
        .unwrap();
    assert_eq!(node.resources().stun_pending, 7);
    assert!(matches!(
        node.begin_stun(0, sinks[8].0, 0),
        Err(Error::Rpc(RpcFailure::StunRateLimited))
    ));
    node.begin_stun(0, sinks[8].0, 1_000).unwrap();
    assert_eq!(node.resources().stun_pending, 8);
    // Expiry frees the transactions first; the observation keeps its own 30s deadline.
    let _ = node.stun_observations(5_000);
    assert_eq!(node.resources().stun_pending, 1);
    assert_eq!(node.stun_observations(6_000).len(), 1);
    assert_eq!(node.resources().stun_pending, 0);
    assert!(node.stun_observations(30_000).is_empty());
    assert_eq!(node.stats.stun_replies, 1);
    assert_observing_only(&node);
}

#[test]
fn full_observation_table_refuses_a_ninth_server_without_evicting_a_live_one() {
    let mut node = fixture(&["127.0.0.1:0"]);
    let sinks: Vec<(SocketAddr, UdpSocket)> = (0..9).map(|_| sink("127.0.0.1:0")).collect();
    // Eight complete exchanges at one request per second fill the bounded table.
    for (index, (server, _)) in sinks.iter().take(8).enumerate() {
        let now = index as u64 * 1_000;
        let transaction = node.begin_stun(0, *server, now).unwrap();
        let mapped = SocketAddr::from(([127, 0, 0, 1], 40_000 + index as u16));
        let mut response = wire_stun::binding_success(&transaction, mapped);
        node.datagram_at(0, *server, &mut response, WALL, now, true)
            .unwrap();
    }
    let full = node.stun_observations(7_000);
    assert_eq!(full.len(), 8);
    // The ninth server is refused before a probe is sent, because it could never be recorded.
    assert!(matches!(
        node.begin_stun(0, sinks[8].0, 7_000),
        Err(Error::Transport(bee_core::TransportError::StunLimited))
    ));
    assert_eq!(node.resources().stun_pending, 0);
    assert_eq!(
        sinks[8].1.recv_from(&mut [0; 20]).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert_eq!(node.stun_observations(7_000), full);
    // The same (socket, server) key may be refreshed in place, keeping the other seven entries.
    let transaction = node.begin_stun(0, sinks[0].0, 8_000).unwrap();
    let mut response = wire_stun::binding_success(&transaction, "127.0.0.1:40001".parse().unwrap());
    node.datagram_at(0, sinks[0].0, &mut response, WALL, 8_000, true)
        .unwrap();
    let refreshed = node.stun_observations(8_000);
    assert_eq!(refreshed.len(), 8);
    assert_eq!(
        refreshed.iter().find(|o| o.server == sinks[0].0).map(|o| (
            o.external_addr,
            o.observed_at,
            o.expires_at
        )),
        Some(("127.0.0.1:40001".parse().unwrap(), 8_000, 38_000))
    );
    for observation in full.iter().filter(|o| o.server != sinks[0].0) {
        assert!(refreshed.contains(observation), "{observation:?}");
    }
    // Expiry restores capacity: the oldest entries fall out at their own 30s deadline while the
    // refreshed one keeps its later one, and the refused ninth server fits once space is free.
    assert_eq!(node.stun_observations(30_000).len(), 8);
    assert_eq!(node.stun_observations(31_000).len(), 7);
    assert_eq!(node.stun_observations(37_000).len(), 1);
    assert_eq!(node.stun_observations(38_000).len(), 0);
    node.begin_stun(0, sinks[8].0, 38_000).unwrap();
    assert_eq!(node.resources().stun_pending, 1);
    assert_observing_only(&node);
}

#[test]
fn a_reply_that_cannot_be_recorded_leaves_its_pending_and_the_table_intact() {
    let mut node = fixture(&["127.0.0.1:0"]);
    let sinks: Vec<(SocketAddr, UdpSocket)> = (0..9).map(|_| sink("127.0.0.1:0")).collect();
    // Seven recorded mappings, then two outstanding transactions.
    for (index, (server, _)) in sinks.iter().take(7).enumerate() {
        let now = index as u64;
        let transaction = node.begin_stun(0, *server, now).unwrap();
        let mut response = wire_stun::binding_success(
            &transaction,
            SocketAddr::from(([127, 0, 0, 1], 41_000 + index as u16)),
        );
        node.datagram_at(0, *server, &mut response, WALL, now, true)
            .unwrap();
    }
    let seventh = node.begin_stun(0, sinks[7].0, 2_000).unwrap();
    let eighth = node.begin_stun(0, sinks[8].0, 2_000).unwrap();
    assert_eq!(node.resources().stun_pending, 2);
    // The eighth key fits; the seventh reply then finds a full table and is refused without
    // spending its pending or evicting a live observation.
    let mut response = wire_stun::binding_success(&eighth, "127.0.0.1:42000".parse().unwrap());
    node.datagram_at(0, sinks[8].0, &mut response, WALL, 2_000, true)
        .unwrap();
    assert_eq!(node.resources().stun_observations, 8);
    let mut response = wire_stun::binding_success(&seventh, "127.0.0.1:42001".parse().unwrap());
    assert!(matches!(
        node.datagram_at(0, sinks[7].0, &mut response, WALL, 2_000, true),
        Err(Error::Transport(bee_core::TransportError::StunLimited))
    ));
    assert_eq!(
        (
            node.resources().stun_pending,
            node.resources().stun_observations,
            node.stats.stun_replies
        ),
        (1, 8, 8)
    );
    assert_eq!(node.stun_observations(2_000).len(), 8);
    assert_observing_only(&node);
}

#[test]
fn refused_send_publishes_no_pending_and_keeps_the_previous_observation() {
    let mut node = fixture(&["127.0.0.1:0"]);
    let (server, sink_socket) = sink("127.0.0.1:0");
    node.output.tokens = 0;
    assert!(matches!(
        node.begin_stun(0, server, 0),
        Err(Error::Transport(bee_core::TransportError::OutputLimited))
    ));
    assert_eq!(
        (
            node.resources().stun_pending,
            node.stats.stun_requests,
            node.output.tokens
        ),
        (0, 0, 0)
    );
    assert_eq!(
        sink_socket.recv_from(&mut [0; 20]).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    node.output.tokens = 1 << 20;
    let transaction = node.begin_stun(0, server, 1_000).unwrap();
    let mut buffer = [0; 20];
    recv_ready(&sink_socket, &mut buffer);
    let mapped: SocketAddr = "127.0.0.1:45000".parse().unwrap();
    let mut response = wire_stun::binding_success(&transaction, mapped);
    node.datagram_at(0, server, &mut response, WALL, 1_000, true)
        .unwrap();
    let recorded = node.stun_observations(1_000);
    assert_eq!(recorded.len(), 1);
    // The transaction is published only after a complete 20-byte send, so an exhausted output
    // budget at that instant leaves both tables exactly as they were. The bucket is pinned to
    // this instant, otherwise the elapsed second would legitimately refill it.
    node.output.tokens = 0;
    node.output.remainder = 0;
    node.output.last = 2_000;
    assert!(matches!(
        node.begin_stun(0, server, 2_000),
        Err(Error::Transport(bee_core::TransportError::OutputLimited))
    ));
    assert_eq!(
        (
            node.resources().stun_pending,
            node.stun_observations(2_000),
            node.stats.stun_replies
        ),
        (0, recorded, 1)
    );
    // A real I/O failure: a v6 loopback socket cannot reach a v4-mapped destination, and the
    // failure must leave no transaction behind and no recorded observation disturbed.
    let mut scoped = fixture(&["[::1]:0"]);
    let (v6_server, v6_sink) = sink("[::1]:0");
    let transaction = scoped.begin_stun(0, v6_server, 0).unwrap();
    let mut buffer = [0; 20];
    assert_eq!(
        recv_ready(&v6_sink, &mut buffer),
        (20, scoped.addresses().unwrap()[0])
    );
    let mut response = wire_stun::binding_success(&transaction, "[::1]:40000".parse().unwrap());
    scoped
        .datagram_at(0, v6_server, &mut response, WALL, 0, true)
        .unwrap();
    let recorded = scoped.stun_observations(0);
    assert_eq!(recorded.len(), 1);
    let unreachable: SocketAddr = "[::ffff:127.0.0.1]:9".parse().unwrap();
    assert!(matches!(
        scoped.begin_stun(0, unreachable, 0),
        Err(Error::Io(_))
    ));
    assert_eq!(scoped.resources().stun_pending, 0);
    assert_eq!(scoped.stats.stun_requests, 1);
    assert_eq!(scoped.stun_observations(0), recorded);
    assert_observing_only(&scoped);
    assert_observing_only(&node);
}

#[test]
fn a_stun_server_needs_a_unicast_shape_and_its_own_family() {
    let mut node = fixture(&["127.0.0.1:0"]);
    // A wildcard, group or port-0 server is never a target; a concrete unicast address of the
    // other family is refused by the family rule, which is what keeps one socket from naming it.
    for server in ["0.0.0.0:3478", "224.0.0.1:3478", "127.0.0.1:0"] {
        assert!(
            matches!(
                node.begin_stun(0, server.parse().unwrap(), 0),
                Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                    field: "STUN server",
                    ..
                }))
            ),
            "{server}"
        );
    }
    assert!(matches!(
        node.begin_stun(0, "[::1]:3478".parse().unwrap(), 0),
        Err(Error::Path(bee_core::PathError::SocketFamilyMismatch))
    ));
    assert!(matches!(
        node.begin_stun(4, "127.0.0.1:3478".parse().unwrap(), 0),
        Err(Error::Invalid("NO_SOCKET"))
    ));
    assert_eq!(
        (node.resources().stun_pending, node.stats.stun_requests),
        (0, 0)
    );
    assert_observing_only(&node);
}

#[test]
fn a_replaced_local_address_invalidates_the_old_context() {
    let mut node = fixture(&["127.0.0.1:0", "127.0.0.2:0"]);
    let (other, _other) = sink("127.0.0.2:0");
    let (server, _sink) = sink("127.0.0.1:0");
    node.begin_stun(0, other, 0).unwrap();
    let first = node.begin_stun(1, server, 0).unwrap();
    let mut response = wire_stun::binding_success(&first, "127.0.0.1:46000".parse().unwrap());
    node.datagram_at(1, server, &mut response, WALL, 0, true)
        .unwrap();
    assert_eq!(node.stun_observations(0).len(), 1);
    // Socket 1 keeps its index but gets a new local address, exactly like a rebind.
    let socket = UdpSocket::bind("127.0.0.3:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    node.replace_direct_socket(1, socket.into()).unwrap();
    let rebound = node.addresses().unwrap()[1];
    assert!(node.stun_observations(0).is_empty());
    // Only socket 0's unrelated transaction survives; socket 1's became unusable above.
    assert_eq!(node.resources().stun_pending, 1);
    let second = node.begin_stun(1, server, 1).unwrap();
    assert_ne!(second, first);
    let mut response = wire_stun::binding_success(&second, "127.0.0.1:47000".parse().unwrap());
    node.datagram_at(1, server, &mut response, WALL, 1, true)
        .unwrap();
    let observations = node.stun_observations(1);
    assert_eq!(observations.len(), 1);
    assert_eq!(
        (observations[0].local_addr, observations[0].observed_at),
        (rebound, 1)
    );
    assert_observing_only(&node);
}

#[test]
fn observations_are_per_socket_and_server_and_never_a_peer() {
    let mut node = fixture(&["127.0.0.1:0"]);
    let (first, _first) = sink("127.0.0.1:0");
    let (second, _second) = sink("127.0.0.1:0");
    let mapped: SocketAddr = "127.0.0.1:48000".parse().unwrap();
    for (server, now) in [(first, 0u64), (second, 1_000)] {
        let transaction = node.begin_stun(0, server, now).unwrap();
        let mut response = wire_stun::binding_success(&transaction, mapped);
        node.datagram_at(0, server, &mut response, WALL, now, true)
            .unwrap();
    }
    let observations = node.stun_observations(1_000);
    assert_eq!(observations.len(), 2);
    let mut seen: Vec<_> = observations
        .iter()
        .map(|o| (o.server, o.observed_at, o.expires_at))
        .collect();
    let mut expected = vec![(first, 0, 30_000), (second, 1_000, 31_000)];
    seen.sort_by_key(|entry| entry.0);
    expected.sort_by_key(|entry| entry.0);
    assert_eq!(seen, expected);
    // The mapping is a local fact about one socket/server pair, not a member or a route.
    assert_observing_only(&node);
    assert_eq!(node.trust.members.len(), 1);
    node.revoke_member([9; 32], WALL, 1_000);
    assert_eq!(node.stun_observations(1_000), observations);
    assert_eq!(node.trust.members.len(), 1);
}

#[test]
fn unknown_tuples_keep_their_original_rejection_while_a_transaction_is_open() {
    let mut node = fixture(&["127.0.0.1:0"]);
    let (server, _sink) = sink("127.0.0.1:0");
    node.begin_stun(0, server, 0).unwrap();
    let outsider: SocketAddr = "127.0.0.2:50000".parse().unwrap();
    for mut frame in [
        vec![0x11; 44],
        b"CTRL".to_vec(),
        b"COOK".to_vec(),
        wire_stun::binding_request(&[7; 12]).to_vec(),
    ] {
        assert!(
            node.datagram_at(0, outsider, &mut frame, WALL, 0, true)
                .is_err()
        );
    }
    assert_eq!(
        (node.resources().stun_pending, node.stats.stun_replies),
        (1, 0)
    );
    assert_observing_only(&node);
}

#[test]
fn retransmissions_repeat_the_same_request_on_bounded_exponential_backoff() {
    let mut node = fixture(&["127.0.0.1:0"]);
    let local = node.addresses().unwrap()[0];
    let (server, sink_socket) = sink("127.0.0.1:0");
    let transaction = node.begin_stun(0, server, 0).unwrap();
    let request = wire_stun::binding_request(&transaction);
    let mut buffer = [0; wire_stun::REQUEST_LEN];
    assert_eq!(
        recv_ready(&sink_socket, &mut buffer),
        (wire_stun::REQUEST_LEN, local)
    );
    assert_eq!(buffer, request);
    assert_eq!(node.stats.stun_requests, 1);
    // The first RTO is at least 500ms; the exact same bytes and transaction id follow it.
    node.stun_tick(499).unwrap();
    assert_eq!(node.stats.stun_requests, 1);
    assert_eq!(
        sink_socket.recv_from(&mut buffer).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    for (now, expected) in [
        (500u64, 2u64),
        (1_499, 2),
        (1_500, 3),
        (3_499, 3),
        (3_500, 4),
    ] {
        let sent_before = node.stats.stun_requests;
        node.stun_tick(now).unwrap();
        assert_eq!(node.stats.stun_requests, expected, "{now}");
        if node.stats.stun_requests > sent_before {
            assert_eq!(
                recv_ready(&sink_socket, &mut buffer),
                (wire_stun::REQUEST_LEN, local),
                "{now}"
            );
            assert_eq!(buffer, request, "{now}");
        } else {
            assert_eq!(
                sink_socket.recv_from(&mut buffer).unwrap_err().kind(),
                ErrorKind::WouldBlock,
                "{now}"
            );
        }
    }
    // Four total attempts are the cap. The next RTO would be 8s, past the 5s TTL, so neither
    // another pre-expiry tick nor the expiry itself may send a fifth request.
    node.stun_tick(4_999).unwrap();
    assert_eq!(node.stats.stun_requests, 4);
    assert_eq!(node.resources().stun_pending, 1);
    assert_eq!(
        sink_socket.recv_from(&mut buffer).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    node.stun_tick(5_000).unwrap();
    assert_eq!(node.resources().stun_pending, 0);
    assert_eq!(node.stats.stun_requests, 4);
    assert_eq!(
        sink_socket.recv_from(&mut buffer).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert_observing_only(&node);
}

#[test]
fn retransmission_credit_is_charged_per_successful_attempt() {
    let mut node = fixture(&["127.0.0.1:0"]);
    let local = node.addresses().unwrap()[0];
    let (server, sink_socket) = sink("127.0.0.1:0");
    let transaction = node.begin_stun(0, server, 0).unwrap();
    let request = wire_stun::binding_request(&transaction);
    let mut buffer = [0; wire_stun::REQUEST_LEN];
    assert_eq!(
        recv_ready(&sink_socket, &mut buffer),
        (wire_stun::REQUEST_LEN, local)
    );
    // Pinning the output bucket to this instant stops it refilling before the due retry.
    node.output.tokens = 0;
    node.output.remainder = 0;
    node.output.last = 500;
    node.stun_tick(500).unwrap();
    assert_eq!(node.stats.stun_requests, 1);
    assert_eq!(node.resources().stun_pending, 1);
    assert_eq!(
        sink_socket.recv_from(&mut buffer).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    // The pending stayed due; exactly one 20-byte budget unit then buys one charged attempt.
    node.output.tokens = wire_stun::REQUEST_LEN as u64;
    node.output.remainder = 0;
    node.output.last = 1_000;
    node.stun_tick(1_000).unwrap();
    assert_eq!(node.stats.stun_requests, 2);
    assert_eq!(
        recv_ready(&sink_socket, &mut buffer),
        (wire_stun::REQUEST_LEN, local)
    );
    assert_eq!(buffer, request);
    assert_eq!(node.output.tokens, 0);
    let mapped: SocketAddr = "127.0.0.1:45500".parse().unwrap();
    let mut response = wire_stun::binding_success(&transaction, mapped);
    node.datagram_at(0, server, &mut response, WALL, 1_000, true)
        .unwrap();
    assert_eq!(
        (
            node.stats.stun_replies,
            node.stats.stun_requests,
            node.resources().stun_pending
        ),
        (1, 2, 0)
    );
    // A response removes the only pending, so later ticks cannot send even with fresh credit.
    node.output.tokens = wire_stun::REQUEST_LEN as u64;
    node.output.remainder = 0;
    node.output.last = 2_000;
    node.stun_tick(2_000).unwrap();
    assert_eq!(node.stats.stun_requests, 2);
    assert_eq!(
        sink_socket.recv_from(&mut buffer).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert_observing_only(&node);
}

#[test]
fn a_response_socket_replacement_or_cancel_stops_retransmission() {
    let mut node = fixture(&["127.0.0.1:0"]);
    let local = node.addresses().unwrap()[0];
    let (server, sink_socket) = sink("127.0.0.1:0");
    let transaction = node.begin_stun(0, server, 0).unwrap();
    let mut buffer = [0; wire_stun::REQUEST_LEN];
    assert_eq!(
        recv_ready(&sink_socket, &mut buffer),
        (wire_stun::REQUEST_LEN, local)
    );
    let mapped: SocketAddr = "127.0.0.1:45600".parse().unwrap();
    let mut response = wire_stun::binding_success(&transaction, mapped);
    node.datagram_at(0, server, &mut response, WALL, 0, true)
        .unwrap();
    assert_eq!((node.stats.stun_requests, node.stats.stun_replies), (1, 1));
    node.stun_tick(500).unwrap();
    assert_eq!(node.stats.stun_requests, 1);
    assert_eq!(
        sink_socket.recv_from(&mut buffer).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    // The same local tuple under a new generation invalidates an unanswered pending before any
    // retry, even though the replacement kept the exact old local address.
    let (third, third_sink) = sink("127.0.0.1:0");
    node.begin_stun(0, third, 500).unwrap();
    assert_eq!(
        recv_ready(&third_sink, &mut buffer),
        (wire_stun::REQUEST_LEN, local)
    );
    let placeholder = UdpSocket::bind("127.0.0.1:0").unwrap();
    drop(
        node.replace_direct_socket(0, crate::runtime::Io::new(placeholder))
            .unwrap(),
    );
    let socket = UdpSocket::bind(local).unwrap();
    socket.set_nonblocking(true).unwrap();
    node.replace_direct_socket(0, crate::runtime::Io::new(socket))
        .unwrap();
    node.stun_tick(1_000).unwrap();
    assert_eq!(node.stats.stun_requests, 2);
    assert_eq!(node.resources().stun_pending, 0);
    assert_eq!(
        third_sink.recv_from(&mut buffer).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    // An explicit cancel removes a fresh pending without touching request or reply accounting.
    let (second, second_sink) = sink("127.0.0.1:0");
    node.begin_stun(0, second, 2_000).unwrap();
    assert_eq!(
        recv_ready(&second_sink, &mut buffer),
        (wire_stun::REQUEST_LEN, local)
    );
    node.cancel_stun(0, second).unwrap();
    assert_eq!(node.resources().stun_pending, 0);
    node.stun_tick(2_500).unwrap();
    assert_eq!((node.stats.stun_requests, node.stats.stun_replies), (3, 1));
    assert_eq!(
        second_sink.recv_from(&mut buffer).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert_observing_only(&node);
}
