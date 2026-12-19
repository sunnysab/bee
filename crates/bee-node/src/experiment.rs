//! Reproducible loopback experiments; these do not prove a real NAT topology.
use crate::Node;
pub use crate::fixture_packet::{ipv4, ipv6};
use crate::telemetry::DropReason;
use bee_core::{
    Error, PathId, Result,
    identity::{Identity, Trust, network_id},
};
use std::{collections::VecDeque, net::SocketAddr};

pub(crate) const WALL: u64 = 1_800_000_000;
#[cfg(target_os = "linux")]
pub mod performance;
fn ensure(condition: bool, reason: &'static str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(Error::Invalid(reason))
    }
}
pub(crate) fn pump(nodes: &mut [Node], now: u64) -> Result<()> {
    for _ in 0..16 {
        for n in nodes.iter_mut() {
            n.poll(WALL + now / 1000, now)?;
        }
    }
    Ok(())
}
fn setup(count: usize, edges: &[(usize, usize)], dual: bool) -> Result<Vec<Node>> {
    setup_mode(count, edges, dual, false)
}
pub(crate) fn setup_hop(count: usize, edges: &[(usize, usize)], dual: bool) -> Result<Vec<Node>> {
    setup_mode(count, edges, dual, true)
}
fn setup_mode(
    count: usize,
    edges: &[(usize, usize)],
    dual: bool,
    hop_auth: bool,
) -> Result<Vec<Node>> {
    let mut identities = Vec::new();
    for _ in 0..count {
        identities.push(Identity::generate()?);
    }
    let mut trust = Trust::new(network_id(&identities[0].public()));
    for id in &identities {
        trust.add(id.public(), true, true);
    }
    let mut nodes = Vec::new();
    for id in identities {
        let mut binds = vec![SocketAddr::from(([127, 0, 0, 1], 0))];
        if dual {
            binds.push(SocketAddr::from(([0u16, 0, 0, 0, 0, 0, 0, 1], 0)));
        }
        let constructor = if hop_auth {
            Node::bind
        } else {
            Node::bind_trusted_lab
        };
        nodes.push(constructor(id, trust.clone(), &binds)?);
    }
    let addresses: Vec<_> = nodes.iter().map(Node::addresses).collect::<Result<_>>()?;
    let ids: Vec<_> = nodes.iter().map(Node::id).collect();
    let mut adjacency = vec![Vec::new(); count];
    for &(a, b) in edges {
        nodes[a].add_peer(ids[b], addresses[b].clone())?;
        nodes[b].add_peer(ids[a], addresses[a].clone())?;
        adjacency[a].push(b);
        adjacency[b].push(a);
    }
    for source in 0..count {
        for target in 0..count {
            if source == target {
                continue;
            }
            let mut queue = VecDeque::from([(source, source)]);
            let mut seen = vec![false; count];
            seen[source] = true;
            while let Some((at, first)) = queue.pop_front() {
                if at == target {
                    nodes[source].set_route(ids[target], ids[first])?;
                    break;
                }
                for &next in &adjacency[at] {
                    if !seen[next] {
                        seen[next] = true;
                        queue.push_back((next, if at == source { next } else { first }));
                    }
                }
            }
        }
    }
    for node in &mut nodes {
        node.probe_all(WALL, 0)?;
    }
    pump(&mut nodes, 0)?;
    if hop_auth {
        for &(a, b) in edges {
            let peer = nodes[b].id();
            nodes[a].begin_neighbor(peer, WALL, 0)?;
        }
        pump(&mut nodes, 0)?;
        // Each public tuple needs its own return-path proof; an IPv4 Cookie cannot validate IPv6.
        if dual {
            for &(a, b) in edges {
                let address = addresses[b]
                    .iter()
                    .copied()
                    .find(SocketAddr::is_ipv6)
                    .expect("dual bind");
                nodes[a].begin_neighbor_at(ids[b], address, WALL, 0)?;
            }
            pump(&mut nodes, 0)?;
        }
        for &(a, b) in edges {
            ensure(
                nodes[a].neighbor_epoch(nodes[b].id()).is_some()
                    && nodes[a].neighbor_epoch(nodes[b].id())
                        == nodes[b].neighbor_epoch(nodes[a].id()),
                "NEIGHBOR_SETUP_FAILED",
            )?;
        }
    }
    Ok(nodes)
}
pub(crate) fn session(nodes: &mut [Node], a: usize, b: usize, now: u64) -> Result<()> {
    let peer = nodes[b].id();
    nodes[a].begin_session(peer, WALL + now / 1000, now)?;
    pump(nodes, now)?;
    ensure(
        nodes[a].session_epoch(peer).is_some()
            && nodes[a].session_epoch(peer) == nodes[b].session_epoch(nodes[a].id()),
        "SESSION_EXPERIMENT_FAILED",
    )
}
pub(crate) fn path(nodes: &mut [Node], chain: &[usize], now: u64) -> Result<PathId> {
    let hops = chain.iter().map(|i| nodes[*i].id()).collect();
    let source = chain[0];
    let id = nodes[source].install(hops, 60, WALL + now / 1000, now)?;
    ensure(
        !nodes[source].is_active(id, now),
        "PATH_ACTIVE_BEFORE_READY",
    )?;
    pump(nodes, now)?;
    ensure(nodes[source].is_active(id, now), "PATH_INSTALL_FAILED")?;
    Ok(id)
}

pub const SCENARIOS: &[&str] = &[
    "direct",
    "relay",
    "multihop",
    "dualstack",
    "rekey",
    "failover",
    "faults",
    "hopauth",
    "hop_rekey",
];
pub struct Report {
    pub passed: bool,
    pub lines: Vec<String>,
    pub evidence: serde_json::Value,
}

/// 结构化场景报告独占 stdout；场景产生的正常观测事件仍通过有界输出送往 stderr。
#[cfg(feature = "test-harness")]
pub fn run_structured(name: &str) -> Report {
    #[cfg(target_os = "linux")]
    {
        crate::service::output::with_scenario_stderr(|| run(name))
    }
    #[cfg(not(target_os = "linux"))]
    run(name)
}

/// Keeps final counters even when an experiment assertion fails.
pub fn run(name: &str) -> Report {
    let mut nodes = Vec::new();
    let outcome = (|| -> Result<()> {
        nodes = match name {
            "direct" | "rekey" | "faults" => setup(2, &[(0, 1)], false)?,
            "hopauth" => setup_hop(3, &[(0, 1), (1, 2)], false)?,
            "hop_rekey" => setup_hop(2, &[(0, 1)], false)?,
            "relay" => setup(3, &[(0, 1), (1, 2)], false)?,
            "multihop" => setup(4, &[(0, 1), (1, 2), (2, 3)], false)?,
            "dualstack" => setup(2, &[(0, 1)], true)?,
            "failover" => setup(4, &[(0, 1), (1, 3), (0, 2), (2, 3)], false)?,
            _ => return Err(Error::Invalid("UNKNOWN_SCENARIO")),
        };
        let last = nodes.len() - 1;
        session(&mut nodes, 0, last, 0)?;
        let chain: Vec<usize> = if name == "failover" {
            vec![0, 1, 3]
        } else {
            (0..nodes.len()).collect()
        };
        let forward = path(&mut nodes, &chain, 0)?;
        let reverse: Vec<_> = chain.iter().rev().copied().collect();
        let backward = path(&mut nodes, &reverse, 0)?;
        let packet = ipv4(b"mesh test: complete encrypted IP packet");
        let first = nodes[0].send_ip(forward, &packet, 8, Some(false), 0)?;
        pump(&mut nodes, 0)?;
        ensure(
            nodes[last].receive_ip().is_some_and(|p| p.packet == packet),
            "FORWARD_DATA_FAILED",
        )?;
        let reply = ipv6(b"independent reverse labels and direction key");
        nodes[last].send_ip(backward, &reply, 8, Some(false), 0)?;
        pump(&mut nodes, 0)?;
        ensure(
            nodes[0].receive_ip().is_some_and(|p| p.packet == reply),
            "REVERSE_DATA_FAILED",
        )?;
        for node in nodes.iter().take(last).skip(1) {
            ensure(node.session_count() == 0, "RELAY_HAS_ENDPOINT_KEYS")?;
        }
        match name {
            "dualstack" => {
                let second = path(&mut nodes, &[0, 1], 0)?;
                let a = nodes[0].send_ip(forward, &packet, 1, Some(false), 0)?;
                let b = nodes[0].send_ip(second, &packet, 1, Some(true), 0)?;
                ensure(
                    bee_wire::DataHeader::decode(&a)?.counter + 1
                        == bee_wire::DataHeader::decode(&b)?.counter,
                    "PATH_COUNTERS_NOT_SHARED",
                )?;
                ensure(
                    bee_wire::DataHeader::decode(&a)?.label
                        != bee_wire::DataHeader::decode(&b)?.label,
                    "LOCAL_LABEL_COLLISION",
                )?;
                pump(&mut nodes, 0)?;
                ensure(
                    nodes[1].receive_ip().is_some() && nodes[1].receive_ip().is_some(),
                    "DUALSTACK_DATA_FAILED",
                )?;
            }
            "multihop" => {
                nodes[0].send_ip(forward, &packet, 2, None, 0)?;
                pump(&mut nodes, 0)?;
                ensure(nodes[last].receive_ip().is_none(), "TTL_LIMIT_NOT_ENFORCED")?;
                nodes[0].send_ip(forward, &packet, 3, None, 0)?;
                pump(&mut nodes, 0)?;
                ensure(nodes[last].receive_ip().is_some(), "TTL_MINIMUM_FAILED")?;
            }
            "hopauth" => {
                let relay = nodes[1].id();
                let target = nodes[1].addresses()?[0];
                let baseline = nodes[1].stats.forwarded;
                let wire_baseline = nodes[1].stats.wire_sent_data;
                let mut forged = first.clone();
                forged[4..12].copy_from_slice(&u64::MAX.to_be_bytes());
                nodes[0].transmit_bytes(relay, target, &forged, 0)?;
                nodes[0].transmit_bytes(relay, target, &first, 0)?;
                pump(&mut nodes, 0)?;
                ensure(
                    nodes[1].stats.forwarded == baseline,
                    "INVALID_HOP_DATA_FORWARDED",
                )?;
                ensure(
                    nodes[1].stats.wire_sent_data == wire_baseline,
                    "INVALID_HOP_DATA_TRANSMITTED",
                )?;
                ensure(
                    nodes[1]
                        .stats
                        .drop_reasons
                        .get(&DropReason::HopAuth)
                        .copied()
                        .unwrap_or(0)
                        > 0,
                    "NO_BAD_MAC_EVIDENCE",
                )?;
                ensure(
                    nodes[1]
                        .stats
                        .drop_reasons
                        .get(&DropReason::Replay)
                        .copied()
                        .unwrap_or(0)
                        > 0,
                    "NO_HOP_REPLAY_EVIDENCE",
                )?;
                nodes[0].send_ip(forward, &packet, 2, None, 0)?;
                pump(&mut nodes, 0)?;
                ensure(
                    nodes[last].receive_ip().is_some(),
                    "FORGED_HOP_COUNTER_POISONED_WINDOW",
                )?;
                nodes[0].send_ip(forward, &packet, 1, None, 0)?;
                pump(&mut nodes, 0)?;
                ensure(nodes[last].receive_ip().is_none(), "HOP_TTL_NOT_ENFORCED")?;
            }
            "hop_rekey" => {
                let peer = nodes[1].id();
                let own = nodes[0].id();
                let old = nodes[0]
                    .neighbor_epoch(peer)
                    .ok_or(Error::Invalid("NO_HOP_EPOCH"))?;
                let retired_send =
                    std::sync::Arc::downgrade(&nodes[0].session_engine.hop_keys[&(peer, old)].send);
                let retired_receive = std::sync::Arc::downgrade(
                    &nodes[1].session_engine.hop_keys[&(own, old)].receive,
                );
                let e2e = nodes[0].session_epoch(peer);
                nodes[0].begin_neighbor(peer, WALL + 1, 1000)?;
                pump(&mut nodes, 1000)?;
                ensure(
                    nodes[0].neighbor_epoch(peer) != Some(old),
                    "HOP_EPOCH_REUSED",
                )?;
                ensure(
                    nodes[0].session_epoch(peer) == e2e,
                    "HOP_REKEY_REPLACED_E2E",
                )?;
                let new = path(&mut nodes, &[0, 1], 1000)?;
                let before = nodes[0].send_ip(forward, &packet, 1, None, 1000)?;
                let after = nodes[0].send_ip(new, &packet, 1, None, 1000)?;
                ensure(
                    bee_wire::DataHeader::decode(&before)?.counter + 1
                        == bee_wire::DataHeader::decode(&after)?.counter,
                    "HOP_REKEY_RESET_COUNTER",
                )?;
                ensure(
                    bee_wire::DataHeader::decode(&before)?.label
                        != bee_wire::DataHeader::decode(&after)?.label,
                    "HOP_REKEY_REUSED_LABEL",
                )?;
                pump(&mut nodes, 1000)?;
                ensure(
                    nodes[1].receive_ip().is_some() && nodes[1].receive_ip().is_some(),
                    "HOP_OLD_NEW_PATH_FAILED",
                )?;
                nodes[0].release(forward, WALL + 1, 1000)?;
                nodes[1].release(backward, WALL + 1, 1000)?;
                pump(&mut nodes, 1000)?;
                for node in &mut nodes {
                    node.last_maintenance = None;
                }
                pump(&mut nodes, 242000)?;
                ensure(
                    !nodes[0].session_engine.hop_keys.contains_key(&(peer, old))
                        && !nodes[1].session_engine.hop_keys.contains_key(&(own, old)),
                    "OLD_HOP_KEYS_NOT_RELEASED",
                )?;
                ensure(
                    retired_send.upgrade().is_none() && retired_receive.upgrade().is_none(),
                    "OLD_HOP_HANDLES_STILL_REFERENCED",
                )?;
            }
            "rekey" => {
                let old = nodes[0].session_epoch(nodes[1].id());
                session(&mut nodes, 0, 1, 1_000)?;
                ensure(nodes[0].session_epoch(nodes[1].id()) != old, "EPOCH_REUSED")?;
                let new = path(&mut nodes, &[0, 1], 1_000)?;
                nodes[0].send_ip(new, &packet, 1, None, 1_000)?;
                nodes[0].send_ip(forward, &packet, 1, None, 1_000)?;
                pump(&mut nodes, 1_000)?;
                ensure(
                    nodes[1].receive_ip().is_some() && nodes[1].receive_ip().is_some(),
                    "OLD_NEW_EPOCH_DRAIN_FAILED",
                )?;
                nodes[0].release(forward, WALL + 1, 1_000)?;
                pump(&mut nodes, 1_000)?;
                ensure(
                    !nodes[0].is_active(forward, 1_000),
                    "RELEASED_SOURCE_STILL_ACTIVE",
                )?;
            }
            "failover" => {
                let backup = path(&mut nodes, &[0, 2, 3], 0)?;
                let dead = nodes[1].id();
                nodes[0].mark_down(dead, WALL + 1, 1000);
                nodes[0].last_maintenance = None;
                nodes[0].poll(WALL + 1, 1_000)?;
                ensure(
                    !nodes[0].is_active(forward, 1_000),
                    "DEAD_PATH_STILL_ACTIVE",
                )?;
                nodes[0].send_ip(backup, &packet, 2, None, 1_000)?;
                pump(&mut nodes, 1_000)?;
                ensure(nodes[3].receive_ip().is_some(), "BACKUP_SWITCH_FAILED")?;
            }
            "faults" => {
                let destination = nodes[1].addresses()?[0];
                let next = nodes[1].id();
                nodes[0].transmit_bytes(next, destination, &first, 0)?;
                pump(&mut nodes, 0)?;
                ensure(nodes[1].receive_ip().is_none(), "REPLAY_ACCEPTED")?;
                let mut forged = nodes[0].send_ip(forward, &packet, 1, None, 0)?;
                pump(&mut nodes, 0)?;
                let _ = nodes[1].receive_ip();
                forged[11] ^= 0x80;
                nodes[0].transmit_bytes(next, destination, &forged, 0)?;
                pump(&mut nodes, 0)?;
                nodes[0].send_ip(forward, &packet, 1, None, 0)?;
                pump(&mut nodes, 0)?;
                ensure(
                    nodes[1].receive_ip().is_some(),
                    "FORGED_COUNTER_POISONED_REPLAY",
                )?;
                // Drop a real UDP PATH_REQUEST, then let the sender retry the same signed bytes.
                let hops = vec![nodes[0].id(), nodes[1].id()];
                let retry_path = nodes[0].install(hops, 60, WALL, 0)?;
                let mut buffer = [0; 65536];
                let _ = nodes[1].transports.sockets[0].recv_from(&mut buffer)?;
                pump(&mut nodes, 200)?;
                ensure(nodes[0].is_active(retry_path, 200), "CONTROL_RETRY_FAILED")?;
                ensure(nodes[0].stats.retries > 0, "NO_RETRY_RECORDED")?;
                // A signed but unauthorized source cannot install a new path after member revocation.
                let source = nodes[0].id();
                nodes[1].revoke_member(source, WALL + 1, 1000);
                nodes[1].last_maintenance = None;
                pump(&mut nodes, 1_000)?;
                nodes[0].send_ip(forward, &packet, 1, None, 1_000)?;
                pump(&mut nodes, 1_000)?;
                ensure(nodes[1].receive_ip().is_none(), "REVOKED_SOURCE_DELIVERED")?;
            }
            _ => {}
        }
        Ok(())
    })();
    report(name, &nodes, outcome)
}

fn report(name: &str, nodes: &[Node], outcome: Result<()>) -> Report {
    let passed = outcome.is_ok();
    let error = outcome.err().map(|error| error.to_string());
    let mut lines = vec![format!(
        "{} {name}: loopback_only=true real_nat_evidence=false error={error:?}",
        if passed { "PASS" } else { "FAIL" },
    )];
    lines.extend(nodes.iter().map(Node::diagnose));
    let mut drops = std::collections::BTreeMap::<DropReason, u64>::new();
    for node in nodes {
        for (&reason, &count) in &node.stats.drop_reasons {
            *drops.entry(reason).or_default() += count;
        }
    }
    let mut paths = Vec::new();
    for (index, node) in nodes.iter().enumerate() {
        let role = if index == 0 {
            "A".to_string()
        } else if index + 1 == nodes.len() {
            "B".to_string()
        } else {
            format!("R{index}")
        };
        for (label, binding) in node.path_runtime.paths.labels.bindings() {
            let (action, egress, epoch) = match binding.action {
                bee_core::label::Action::Forward { label, .. } => ("forward", Some(label), None),
                bee_core::label::Action::Deliver { epoch, .. } => {
                    ("deliver", None, Some(hex(&epoch)))
                }
            };
            paths.push(serde_json::json!({
                "node": role,
                "path_id": hex(&binding.path),
                "generation": binding.generation,
                "ingress_label": label,
                "egress_label": egress,
                "session_epoch": epoch,
                "action": action,
                "state": format!("{:?}",binding.state),
                "lease_deadline_monotonic_secs": binding.lease_until,
                "ingress_mode": if matches!(binding.mode,bee_core::control::IngressMode::HopAuth {..}) {"HOP_AUTH"} else {"TRUSTED_LAB"},
                "hop_key_epoch": match binding.mode {bee_core::control::IngressMode::HopAuth {epoch}=>Some(hex(&epoch)),_=>None},
            }));
        }
    }
    let evidence = serde_json::json!({
        "scenario_id": name,
        "status": if passed { "passed" } else { "failed" },
        "error_code": error,
        "mode": if nodes.first().is_some_and(|node|node.transports.require_hop_auth) {"HOP_AUTH"} else {"TRUSTED_LAB"},
        "loopback_only": true,
        "real_nat_evidence": false,
        "simulated_clock": true,
        "connection_kind": if matches!(name, "relay" | "multihop" | "failover" | "hopauth") { "relayed" } else { "direct" },
        "network_id_fingerprint": nodes.first().map(|n| hex(&n.trust.network[..])),
        "transport": if name == "dualstack" { vec!["udp4", "udp6"] } else { vec!["udp4"] },
        "topology": nodes.iter().enumerate().map(|(index, _)| {
            if index == 0 { "A".to_string() }
            else if index + 1 == nodes.len() { "B".to_string() }
            else { format!("R{index}") }
        }).collect::<Vec<_>>(),
        "nat_mapping": null,
        "nat_filtering": null,
        "port_allocation": null,
        "preflight_status": "not_applicable_loopback",
        "sent_packets": nodes.iter().map(|n| n.stats.sent_data).sum::<u64>(),
        "sent_packets_scope": "originated_business_data",
        "wire_sent_packets": nodes.iter().map(|n|n.stats.wire_sent_data).sum::<u64>(),
        "injected_data_packets": nodes.iter().map(|n|n.stats.wire_sent_data.saturating_sub(n.stats.sent_data+n.stats.forwarded)).sum::<u64>(),
        "drop_reason_scope": "all_received_datagrams",
        "delivered_packets": nodes.iter().map(|n| n.stats.delivered).sum::<u64>(),
        "forwarded_packets": nodes.iter().map(|n| n.stats.forwarded).sum::<u64>(),
        "drop_reason_counts": drops,
        "session_epochs": nodes.iter().flat_map(|n| n.session_engine.sessions.keys().map(|(_, epoch)| hex(epoch))).collect::<std::collections::BTreeSet<_>>(),
        "handshake_latency_ms": null,
        "path_install_latency_ms": null,
        "failover_ms": null,
        "throughput_mbps": null,
        "packets_per_second": null,
        "cpu_percent": null,
        "rss_bytes": null,
        "path_records": paths,
        "unmeasured": ["real_time_latency", "performance"],
    });
    Report {
        passed,
        lines,
        evidence,
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(out, "{byte:02x}").expect("writing into String");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn looped_control_duplicates_do_not_restore_hop_budget() {
        let mut nodes = setup(4, &[(0, 1), (1, 2), (2, 0), (0, 3)], false).unwrap();
        let target = nodes[3].id();
        let nexts = [nodes[1].id(), nodes[2].id(), nodes[0].id()];
        for (node, next) in nodes.iter_mut().take(3).zip(nexts) {
            node.set_route(target, next).unwrap();
        }
        nodes[0].begin_session(target, WALL, 0).unwrap();
        pump(&mut nodes, 0).unwrap();
        assert!(
            nodes
                .iter()
                .any(|n| n.stats.last_drop == Some(DropReason::Expired))
        );
        assert!(nodes[0].session_epoch(target).is_none());
        assert!(nodes.iter().map(|n| n.stats.control_errors).sum::<u64>() < 10);
    }
    #[test]
    fn failed_ack_send_does_not_poison_control_retry() {
        let mut nodes = setup(2, &[(0, 1)], false).unwrap();
        let from = nodes[0].id();
        let to = nodes[1].id();
        let address = nodes[1].addresses().unwrap()[0];
        let candidate_id = (from, 7);
        let (family, port, ip) = crate::address_fields(nodes[0].addresses().unwrap()[0]);
        let p = bee_core::control::Payload::Candidate {
            batch: 1,
            entries: vec![bee_core::control::Candidate {
                id: 7,
                family,
                port,
                ip,
                transport: 1,
                kind: 1,
                priority: 1,
            }],
        };
        let network = nodes[0].trust.network;
        let bytes = {
            let node = &mut nodes[0];
            node.signer
                .encode(&node.identity, network, to, &p, WALL)
                .unwrap()
        };
        nodes[1]
            .transports
            .neighbors
            .get_mut(&from)
            .unwrap()
            .output
            .tokens = 0;
        nodes[0].transmit_bytes(to, address, &bytes, 0).unwrap();
        pump(&mut nodes, 0).unwrap();
        assert!(!nodes[1].candidates.contains_key(&candidate_id));
        nodes[1]
            .transports
            .neighbors
            .get_mut(&from)
            .unwrap()
            .output
            .tokens = 1 << 20;
        nodes[0].transmit_bytes(to, address, &bytes, 0).unwrap();
        pump(&mut nodes, 0).unwrap();
        assert!(nodes[1].candidates.contains_key(&candidate_id));
    }
    #[test]
    fn authenticated_neighbor_cannot_use_another_ingress_label() {
        let mut nodes = setup(4, &[(0, 1), (1, 2), (3, 1)], false).unwrap();
        session(&mut nodes, 0, 2, 0).unwrap();
        let p = path(&mut nodes, &[0, 1, 2], 0).unwrap();
        let frame = nodes[0].send_ip(p, &ipv4(b"private"), 8, None, 0).unwrap();
        pump(&mut nodes, 0).unwrap();
        nodes[2].receive_ip().unwrap();
        let relayed = nodes[1].stats.forwarded;
        let relay_id = nodes[1].id();
        let address = nodes[1].addresses().unwrap()[0];
        nodes[3]
            .transmit_bytes(relay_id, address, &frame, 0)
            .unwrap();
        pump(&mut nodes, 0).unwrap();
        assert_eq!(nodes[1].stats.forwarded, relayed);
        assert_eq!(nodes[1].stats.last_drop, Some(DropReason::Unauthorized));
        assert!(nodes[2].receive_ip().is_none());
    }
    #[test]
    fn unknown_endpoint_does_not_get_a_response() {
        let mut nodes = setup(2, &[(0, 1)], false).unwrap();
        let outsider = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        outsider.set_nonblocking(true).unwrap();
        outsider
            .send_to(&[0x11; 28], nodes[0].addresses().unwrap()[0])
            .unwrap();
        pump(&mut nodes, 0).unwrap();
        assert_eq!(nodes[0].stats.last_drop, Some(DropReason::Other));
        assert!(outsider.recv_from(&mut [0; 1200]).is_err());
    }
    #[test]
    fn handshake_limits_and_session_ready_gate() {
        let mut nodes = setup(2, &[(0, 1)], false).unwrap();
        let peer = nodes[1].id();
        nodes[0].begin_session(peer, WALL, 0).unwrap();
        nodes[1].poll(WALL, 0).unwrap();
        nodes[0].poll(WALL, 0).unwrap();
        assert_eq!(nodes[0].session_count(), 1);
        assert!(nodes[0].session_epoch(peer).is_none());
        let hops = vec![nodes[0].id(), peer];
        assert!(nodes[0].install(hops, 60, WALL, 0).is_err());
        pump(&mut nodes, 0).unwrap();
        assert!(nodes[0].session_epoch(peer).is_some());
        for _ in 0..nodes[0].limits.handshakes_per_peer {
            nodes[0].begin_session(peer, WALL, 0).unwrap();
        }
        assert!(nodes[0].begin_session(peer, WALL, 0).is_err());
    }
    #[test]
    fn direct() {
        let report = run("direct");
        assert!(report.passed, "{:?}", report.lines);
        let paths = report.evidence["path_records"].as_array().unwrap();
        assert_eq!(paths.len(), 2);
        assert!(paths.iter().all(|path| path["generation"] == 1
            && path["ingress_label"].as_u64().unwrap() != 0
            && path["session_epoch"].as_str().is_some()));
    }
    #[test]
    fn relay() {
        let report = run("relay");
        assert!(report.passed, "{:?}", report.lines);
    }
    #[test]
    fn multihop() {
        let report = run("multihop");
        assert!(report.passed, "{:?}", report.lines);
    }
    #[test]
    fn dualstack() {
        let report = run("dualstack");
        assert!(report.passed, "{:?}", report.lines);
    }
    #[test]
    fn rekey() {
        let report = run("rekey");
        assert!(report.passed, "{:?}", report.lines);
    }
    #[test]
    fn failover() {
        let report = run("failover");
        assert!(report.passed, "{:?}", report.lines);
    }
    #[test]
    fn faults() {
        let report = run("faults");
        assert!(report.passed, "{:?}", report.lines);
    }
}

#[cfg(test)]
mod evidence_tests {
    use super::*;

    #[test]
    fn failed_scenario_retains_packet_and_reason_counts() {
        let mut nodes = setup(2, &[(0, 1)], false).unwrap();
        nodes[0].stats.sent_data = 3;
        nodes[1].stats.delivered = 1;
        nodes[1].stats.drop_reasons.insert(DropReason::Malformed, 2);
        let report = report("direct", &nodes, Err(Error::Invalid("INJECTED_FAILURE")));
        assert!(!report.passed);
        assert_eq!(report.evidence["error_code"], "INJECTED_FAILURE");
        assert_eq!(report.evidence["sent_packets"], 3);
        assert_eq!(report.evidence["delivered_packets"], 1);
        assert_eq!(report.evidence["drop_reason_counts"]["malformed"], 2);
        assert!(report.evidence["failover_ms"].is_null());
        let encoded = serde_json::to_string(&report.evidence).unwrap();
        assert!(!encoded.contains("mesh test"));
        assert!(!encoded.contains("private"));
    }

    #[test]
    fn setup_failure_has_structured_evidence() {
        let report = run("not-a-scenario");
        assert!(!report.passed);
        assert_eq!(report.evidence["error_code"], "UNKNOWN_SCENARIO");
        assert_eq!(report.evidence["sent_packets"], 0);
        assert!(report.evidence["network_id_fingerprint"].is_null());
    }
}

#[cfg(test)]
mod control_v02_tests {
    use super::*;
    use bee_core::control::{Candidate, Envelope, Payload};

    #[test]
    fn bad_session_ready_hash_cannot_activate_a_session() {
        let mut nodes = setup(2, &[(0, 1)], false).unwrap();
        let peer = nodes[1].id();
        let id = nodes[0].begin_session(peer, WALL, 0).unwrap();
        nodes[1].poll(WALL, 0).unwrap();
        nodes[0].poll(WALL, 0).unwrap();
        nodes[1].poll(WALL, 0).unwrap();
        let epoch = nodes[0].session_engine.handshakes[&id]
            .expected_epoch
            .unwrap();
        assert!(nodes[0].session_epoch(peer).is_none());
        assert!(nodes[1].session_epoch(nodes[0].id()).is_none());
        let bad = Envelope {
            issued: 0,
            id: [8; 16],
            origin: peer,
            recipient: nodes[0].id(),
            sequence: 1,
            expires: WALL + 60,
            hop_limit: 8,
            payload: Payload::SessionReady {
                id,
                epoch,
                hash: [0; 32],
                data_version: 1,
                control_version: 1,
                fragmentation: false,
            },
        };
        assert!(nodes[0].signal(&bad, WALL, 0).is_err());
        assert!(nodes[0].session_epoch(peer).is_none());
        pump(&mut nodes, 0).unwrap();
        assert_eq!(nodes[0].session_epoch(peer), Some(epoch));
        assert_eq!(nodes[1].session_epoch(nodes[0].id()), Some(epoch));
        assert!(
            nodes[0].session_engine.handshakes.is_empty()
                && nodes[1].session_engine.handshakes.is_empty()
        );
    }

    #[test]
    fn failed_ready_confirmation_does_not_consume_half_open_state() {
        let mut nodes = setup(2, &[(0, 1)], false).unwrap();
        let peer = nodes[1].id();
        let id = nodes[0].begin_session(peer, WALL, 0).unwrap();
        nodes[1].poll(WALL, 0).unwrap();
        nodes[0].poll(WALL, 0).unwrap();
        let epoch = nodes[0].session_engine.handshakes[&id]
            .expected_epoch
            .unwrap();
        let hash = nodes[0].session_engine.sessions[&(peer, epoch)].hash;
        let packet = nodes[0].pending.values().next().unwrap().packet.clone();
        for n in 0..nodes[0].limits.pending {
            let mut key = [0xff; 16];
            key[..8].copy_from_slice(&(n as u64).to_be_bytes());
            nodes[0].pending.insert(
                key,
                crate::Pending {
                    packet: packet.clone(),
                    next_at: 200,
                    attempt: 0,
                    probe: false,
                    udp_generation: None,
                },
            );
        }
        let ready = Envelope {
            issued: 0,
            id: [8; 16],
            origin: peer,
            recipient: nodes[0].id(),
            sequence: 1,
            expires: WALL + 60,
            hop_limit: 8,
            payload: Payload::SessionReady {
                id,
                epoch,
                hash,
                data_version: 1,
                control_version: 1,
                fragmentation: false,
            },
        };
        assert!(nodes[0].signal(&ready, WALL, 0).is_err());
        assert!(nodes[0].session_epoch(peer).is_none());
        assert!(nodes[0].session_engine.handshakes.contains_key(&id));
        nodes[0].pending.clear();
        assert_eq!(nodes[0].signal(&ready, WALL, 0).unwrap().len(), 1);
        assert_eq!(nodes[0].session_epoch(peer), Some(epoch));
        assert!(!nodes[0].session_engine.handshakes.contains_key(&id));
    }

    #[test]
    fn candidate_batch_is_validated_before_any_insert() {
        let mut nodes = setup(2, &[(0, 1)], false).unwrap();
        let source = nodes[0].id();
        let target = nodes[1].id();
        let address = nodes[0].addresses().unwrap()[0];
        let (family, port, ip) = crate::address_fields(address);
        let first = Candidate {
            id: 1,
            family,
            port,
            ip,
            transport: 1,
            kind: 1,
            priority: 1,
        };
        let mut second = first.clone();
        second.id = 2;
        second.transport = 2;
        let envelope = Envelope {
            issued: 0,
            id: [8; 16],
            origin: source,
            recipient: target,
            sequence: 1,
            expires: WALL + 60,
            hop_limit: 8,
            payload: Payload::Candidate {
                batch: 1,
                entries: vec![first, second],
            },
        };
        assert!(
            nodes[1]
                .control(&envelope, source, address, &[], WALL, 0)
                .is_err()
        );
        assert!(nodes[1].candidates.is_empty());
    }

    #[test]
    fn probe_ack_reports_actual_received_source_tuple() {
        let mut nodes = setup(2, &[(0, 1)], false).unwrap();
        let source = nodes[0].id();
        let target = nodes[1].id();
        let address = nodes[0].addresses().unwrap()[0];
        let request = Envelope {
            issued: 0,
            id: [8; 16],
            origin: source,
            recipient: target,
            sequence: 1,
            expires: WALL + 60,
            hop_limit: 8,
            payload: Payload::Probe {
                id: [9; 16],
                path: [0; 16],
                challenge: [7; 16],
                candidate: 0,
                mtu_blocked: false,
            },
        };
        let responses = nodes[1]
            .control(&request, source, address, &[], WALL, 0)
            .unwrap();
        let response = Envelope::decode(&responses[0].bytes, &nodes[0].trust, WALL).unwrap();
        let (family, port, ip) = crate::address_fields(address);
        assert_eq!(
            response.payload,
            Payload::ProbeAck {
                id: [9; 16],
                path: [0; 16],
                challenge: [7; 16],
                candidate: 0,
                family,
                port,
                ip
            }
        );
    }
}

#[cfg(test)]
mod neighbor_tests {
    use super::*;
    use bee_core::{
        control::{Envelope, Payload},
        session::Mode,
    };

    #[test]
    fn neighbor_keys_require_ready_and_do_not_create_e2e_sessions() {
        let mut nodes = setup(2, &[(0, 1)], false).unwrap();
        let a = nodes[0].id();
        let b = nodes[1].id();
        let id = nodes[0].begin_neighbor(b, WALL, 0).unwrap();
        assert!(nodes[0].begin_neighbor(b, WALL, 0).is_err());
        nodes[1].poll(WALL, 0).unwrap();
        nodes[0].poll(WALL, 0).unwrap();
        assert!(nodes[0].neighbor_epoch(b).is_none() && nodes[1].neighbor_epoch(a).is_none());
        assert_eq!(nodes[0].session_count() + nodes[1].session_count(), 0);
        let wrong_mode = Envelope {
            issued: 0,
            id: [8; 16],
            origin: b,
            recipient: a,
            sequence: 1,
            expires: WALL + 60,
            hop_limit: 8,
            payload: Payload::Signal {
                ticket: None,
                mode: Mode::EndToEnd,
                id,
                step: 2,
                cookie: [0; 16],
                noise: vec![1; 32],
            },
        };
        assert!(nodes[0].signal(&wrong_mode, WALL, 0).is_err());
        assert!(nodes[0].session_engine.handshakes.contains_key(&id));
        pump(&mut nodes, 0).unwrap();
        let epoch = nodes[0].neighbor_epoch(b).unwrap();
        assert_eq!(nodes[1].neighbor_epoch(a), Some(epoch));
        let key_a = &nodes[0].session_engine.hop_keys[&(b, epoch)];
        let key_b = &nodes[1].session_engine.hop_keys[&(a, epoch)];
        let mut frame = bee_wire::DataHeader {
            ttl: 8,
            label: 100,
            counter: 0,
        }
        .encode_prefix()
        .unwrap()
        .to_vec();
        frame.extend([0; 16]);
        let tag = key_a.send.tag([9; 16], 1, &frame).unwrap();
        key_b.receive.verify([9; 16], 1, &frame, &tag).unwrap();
        assert!(key_a.receive.verify([9; 16], 1, &frame, &tag).is_err());
        assert_eq!(nodes[0].session_count() + nodes[1].session_count(), 0);
        session(&mut nodes, 0, 1, 0).unwrap();
        assert_eq!(nodes[0].neighbor_epoch(b), Some(epoch));
        assert_eq!(nodes[0].session_count(), 1);
    }

    #[test]
    fn neighbor_mode_cannot_be_routed_through_a_relay() {
        let mut nodes = setup(3, &[(0, 1), (1, 2)], false).unwrap();
        let a = nodes[0].id();
        let b = nodes[2].id();
        assert!(nodes[0].begin_neighbor(b, WALL, 0).is_err());
        let envelope = Envelope {
            issued: 0,
            id: [8; 16],
            origin: a,
            recipient: b,
            sequence: 1,
            expires: WALL + 60,
            hop_limit: 8,
            payload: Payload::Signal {
                ticket: None,
                mode: Mode::NeighborAuth,
                id: [7; 16],
                step: 1,
                cookie: [0; 16],
                noise: vec![1; 32],
            },
        };
        let address = nodes[0].addresses().unwrap()[0];
        assert!(matches!(
            nodes[1].control(&envelope, a, address, &[], WALL, 0),
            Err(Error::Invalid("NEIGHBOR_NOT_DIRECT"))
        ));
        assert!(
            nodes[1].session_engine.handshakes.is_empty()
                && nodes[1].session_engine.hop_keys.is_empty()
        );
    }

    #[test]
    fn neighbor_auth_does_not_grant_application_data_permission() {
        let mut nodes = setup(2, &[(0, 1)], false).unwrap();
        let a = nodes[0].id();
        let b = nodes[1].id();
        for node in &mut nodes {
            for member in node.trust.members.values_mut() {
                member.data = false;
            }
        }
        nodes[0].begin_neighbor(b, WALL, 0).unwrap();
        pump(&mut nodes, 0).unwrap();
        assert_eq!(nodes[0].neighbor_epoch(b), nodes[1].neighbor_epoch(a));
        assert!(nodes[0].neighbor_epoch(b).is_some());
        assert!(nodes[0].begin_session(b, WALL, 0).is_err());
        assert_eq!(nodes[0].session_count() + nodes[1].session_count(), 0);
    }
}

#[cfg(test)]
mod hop_runtime_tests {
    use super::*;

    #[test]
    fn authenticated_relay_and_neighbor_rekey_scenarios() {
        for scenario in ["hopauth", "hop_rekey"] {
            let report = run(scenario);
            assert!(report.passed, "{:?}", report.lines);
            assert_eq!(report.evidence["mode"], "HOP_AUTH");
        }
    }

    #[test]
    fn default_secure_listener_cannot_install_before_neighbor_ready() {
        let mut nodes = setup(2, &[(0, 1)], false).unwrap();
        session(&mut nodes, 0, 1, 0).unwrap();
        nodes[0].transports.require_hop_auth = true;
        nodes[0].transports.trusted_sockets.clear();
        let peers = vec![nodes[0].id(), nodes[1].id()];
        assert!(nodes[0].install(peers, 60, WALL, 0).is_err());
        assert_eq!(nodes[0].path_runtime.paths.active_count(), 0);
    }

    #[test]
    fn public_socket_rejects_trusted_label_and_changed_source_tuple_is_not_adopted() {
        let mut nodes = setup(2, &[(0, 1)], true).unwrap();
        session(&mut nodes, 0, 1, 0).unwrap();
        let trusted_path = path(&mut nodes, &[0, 1], 0).unwrap();
        nodes[1].transports.trusted_sockets.remove(&0);
        nodes[0]
            .send_ip(trusted_path, &ipv4(b"trusted"), 1, Some(false), 0)
            .unwrap();
        pump(&mut nodes, 0).unwrap();
        assert!(nodes[1].receive_ip().is_none());
        assert_eq!(
            nodes[1].stats.drop_reasons.get(&DropReason::Unauthorized),
            Some(&1)
        );
        nodes[0]
            .send_ip(trusted_path, &ipv4(b"trusted"), 1, Some(true), 0)
            .unwrap();
        pump(&mut nodes, 0).unwrap();
        assert!(nodes[1].receive_ip().is_some());
        let mut secure = setup_hop(2, &[(0, 1)], false).unwrap();
        session(&mut secure, 0, 1, 0).unwrap();
        let route = path(&mut secure, &[0, 1], 0).unwrap();
        let wire = secure[0]
            .send_ip(route, &ipv4(b"bound tuple"), 1, None, 0)
            .unwrap();
        // Remove the real datagram so the changed-tuple attempt is the first copy seen.
        secure[1].transports.sockets[0]
            .recv_from(&mut [0; 1200])
            .unwrap();
        let outsider = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        outsider.set_nonblocking(true).unwrap();
        outsider
            .send_to(&wire, secure[1].addresses().unwrap()[0])
            .unwrap();
        pump(&mut secure, 0).unwrap();
        assert!(secure[1].receive_ip().is_none());
        assert_eq!(secure[1].stats.last_drop, Some(DropReason::Other));
        assert!(outsider.recv_from(&mut [0; 1200]).is_err());
        let peer = secure[1].id();
        let address = secure[1].addresses().unwrap()[0];
        secure[0].transmit_bytes(peer, address, &wire, 0).unwrap();
        pump(&mut secure, 0).unwrap();
        assert!(secure[1].receive_ip().is_some());
    }
}

#[cfg(test)]
mod relay_revocation_tests {
    use super::*;
    #[test]
    fn remote_source_revocation_blocks_data_queued_at_a_nonadjacent_relay() {
        let mut nodes = setup_hop(4, &[(0, 1), (1, 2), (2, 3)], false).unwrap();
        session(&mut nodes, 0, 3, 0).unwrap();
        let route = path(&mut nodes, &[0, 1, 2, 3], 0).unwrap();
        nodes[0]
            .send_ip(route, &ipv4(b"queued before revocation"), 8, None, 0)
            .unwrap();
        nodes[1].poll(WALL, 0).unwrap();
        assert_eq!(nodes[1].stats.forwarded, 1);
        let source = nodes[0].id();
        nodes[2].revoke_member(source, WALL, 0);
        nodes[2].poll(WALL, 0).unwrap();
        nodes[3].poll(WALL, 0).unwrap();
        assert_eq!(nodes[2].stats.forwarded, 0);
        assert!(nodes[3].receive_ip().is_none());
    }
}

#[cfg(test)]
mod hop_transport_tests {
    use super::*;
    #[test]
    fn hop_overhead_respects_udp_limit_without_consuming_rejected_counter() {
        let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
        session(&mut nodes, 0, 1, 0).unwrap();
        let route = path(&mut nodes, &[0, 1], 0).unwrap();
        assert!(matches!(
            nodes[0].send_ip(route, &ipv4(&[0; 1137]), 1, None, 0),
            Err(Error::Transport(bee_core::TransportError::MtuTooSmall))
        ));
        let packet = ipv4(&[0; 1136]);
        let frame = nodes[0].send_ip(route, &packet, 1, None, 0).unwrap();
        assert_eq!(frame.len(), 1200);
        assert_eq!(bee_wire::DataHeader::decode(&frame).unwrap().counter, 0);
        pump(&mut nodes, 0).unwrap();
        assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);
    }

    #[test]
    fn authenticated_ipv4_and_ipv6_paths_share_one_e2e_session() {
        let mut nodes = setup_hop(2, &[(0, 1)], true).unwrap();
        session(&mut nodes, 0, 1, 0).unwrap();
        let v4 = path(&mut nodes, &[0, 1], 0).unwrap();
        let v6 = path(&mut nodes, &[0, 1], 0).unwrap();
        let packet = ipv6(b"one authenticated session, two transports");
        let a = nodes[0].send_ip(v4, &packet, 1, Some(false), 0).unwrap();
        let b = nodes[0].send_ip(v6, &packet, 1, Some(true), 0).unwrap();
        assert_eq!(
            bee_wire::DataHeader::decode(&a).unwrap().counter + 1,
            bee_wire::DataHeader::decode(&b).unwrap().counter
        );
        assert_ne!(
            bee_wire::DataHeader::decode(&a).unwrap().label,
            bee_wire::DataHeader::decode(&b).unwrap().label
        );
        pump(&mut nodes, 0).unwrap();
        assert_eq!(nodes[0].session_count(), 1);
        assert_eq!(nodes[1].session_count(), 1);
        assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);
        assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);
    }
}

#[cfg(test)]
mod trusted_scope_tests {
    use super::*;
    #[test]
    fn trusted_lab_cannot_bind_or_target_public_and_wildcard_addresses() {
        for address in ["0.0.0.0:0", "[::]:0", "192.0.2.1:0"] {
            let identity = Identity::generate().unwrap();
            let mut trust = Trust::new([1; 6]);
            trust.add(identity.public(), true, true);
            assert!(matches!(
                Node::bind_trusted_lab(identity, trust, &[address.parse().unwrap()]),
                Err(Error::Invalid("TRUSTED_LAB_REQUIRES_LOOPBACK"))
            ));
        }
        let mut nodes = setup(2, &[(0, 1)], false).unwrap();
        let peer = nodes[1].id();
        assert!(
            nodes[0]
                .add_peer(peer, vec!["192.0.2.1:40000".parse().unwrap()])
                .is_err()
        );
    }
}

#[cfg(test)]
mod retiring_epoch_tests {
    use super::*;
    use bee_core::control::Payload;
    #[test]
    fn retired_hop_epoch_cannot_extend_its_label_lease() {
        let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
        session(&mut nodes, 0, 1, 0).unwrap();
        let route = path(&mut nodes, &[0, 1], 0).unwrap();
        let label = nodes[0].path_runtime.paths.route(route, 0).unwrap().label;
        let deadline = nodes[1]
            .path_runtime
            .paths
            .labels
            .get(label)
            .unwrap()
            .lease_until;
        let peer = nodes[1].id();
        nodes[0].begin_neighbor(peer, WALL + 1, 1000).unwrap();
        pump(&mut nodes, 1000).unwrap();
        nodes[0]
            .send_new(
                peer,
                peer,
                &Payload::Refresh {
                    path: route,
                    generation: 1,
                    lease: 60,
                },
                WALL + 1,
                1000,
            )
            .unwrap();
        pump(&mut nodes, 1000).unwrap();
        assert_eq!(
            nodes[1]
                .path_runtime
                .paths
                .labels
                .get(label)
                .unwrap()
                .lease_until,
            deadline
        );
        assert!(
            nodes[1]
                .stats
                .drop_reasons
                .get(&DropReason::Expired)
                .copied()
                .unwrap_or(0)
                > 0
        );
        // A rejected refresh leaves the original lease in place; it neither renews
        // nor prematurely retires the established path.
        let expires = deadline * 1_000;
        assert!(nodes[0].is_active(route, expires - 1));
        pump(&mut nodes, expires).unwrap();
        assert!(!nodes[0].is_active(route, expires));
    }
}
