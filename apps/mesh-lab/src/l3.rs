//! Equivalent controlled three-node topology with real UDP, isolated business TUNs and real clocks.
//! Node objects own disjoint identities/registries; the Relay is never a DATA member.
use crate::{Node, tun::Tun};
use mesh_core::{
    Error, Result,
    identity::{Identity, Trust},
};
use serde_json::json;
use std::{
    fs::File,
    io::{BufRead, Read, Write},
    os::fd::AsRawFd,
    os::unix::fs::MetadataExt,
    sync::mpsc,
    time::{Duration, Instant},
};
const WALL: u64 = 1_800_000_000;

fn isolated_tun(side: &str) -> Result<Tun> {
    let uid_map = std::fs::read_to_string("/proc/self/uid_map")?;
    if uid_map.split_whitespace().collect::<Vec<_>>() == ["0", "0", "4294967295"] {
        return Err(Error::Invalid("OWNED_USER_NAMESPACE_REQUIRED"));
    }
    let pid: u32 = std::env::var(format!("MESH_L3_{side}_PID"))
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or(Error::Invalid("TUN_NAMESPACE_REQUIRED"))?;
    let inode: u64 = std::env::var(format!("MESH_L3_{side}_INODE"))
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or(Error::Invalid("TUN_NAMESPACE_REQUIRED"))?;
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
    // SAFETY: getppid has no arguments or memory safety requirements.
    let parent = unsafe { libc::getppid() }.to_string();
    if !status
        .lines()
        .any(|l| l.split_whitespace().collect::<Vec<_>>() == ["PPid:", &parent])
        || std::fs::read_to_string(format!("/proc/{pid}/uid_map"))? != uid_map
    {
        return Err(Error::Invalid("TUN_NAMESPACE_NOT_HARNESS_CHILD"));
    }
    let ns = File::open(format!("/proc/{pid}/ns/net"))?;
    if ns.metadata()?.ino() != inode || inode == File::open("/proc/self/ns/net")?.metadata()?.ino()
    {
        return Err(Error::Invalid("TUN_NAMESPACE_INODE_MISMATCH"));
    }
    std::thread::spawn(move || {
        // SAFETY: ns owns a verified netns descriptor. Only this new thread changes namespace;
        // it exits after creating the nonpersistent TUN and returns its owned fd to the parent.
        if unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(Tun::open("mesh0")?)
    })
    .join()
    .map_err(|_| Error::Invalid("TUN_THREAD_FAILED"))?
}

fn pump(nodes: &mut [Node], start: Instant) -> Result<()> {
    let now = start.elapsed().as_millis() as u64;
    for node in nodes {
        node.poll(WALL + now / 1000, now)?;
    }
    Ok(())
}

pub fn run() -> Result<()> {
    let mut tun_a = isolated_tun("A")?;
    let mut tun_b = isolated_tun("B")?;
    let start = Instant::now();
    let identities = (0..3)
        .map(|_| Identity::generate())
        .collect::<Result<Vec<_>>>()?;
    let mut trust = Trust::new([0x4d; 32]);
    for (index, id) in identities.iter().enumerate() {
        trust.add(id.public(), index == 1, index != 1);
    }
    let mut nodes = identities
        .into_iter()
        .map(|id| Node::bind(id, trust.clone(), &["[::1]:0".parse().expect("literal")]))
        .collect::<Result<Vec<_>>>()?;
    let ids = nodes.iter().map(Node::id).collect::<Vec<_>>();
    let addresses = nodes
        .iter()
        .map(Node::addresses)
        .collect::<Result<Vec<_>>>()?;
    let mtu = match std::env::var("MESH_L3_MTU").as_deref() {
        Ok("1500") => 1500,
        _ => 1280,
    };
    for (a, b) in [(0, 1), (1, 0), (1, 2), (2, 1)] {
        nodes[a].add_peer(ids[b], addresses[b].clone())?;
        nodes[a].set_transport_mtu(ids[b], 0, addresses[b][0], mtu)?;
    }
    nodes[0].set_route(ids[2], ids[1])?;
    nodes[2].set_route(ids[0], ids[1])?;
    let tls_only = std::env::var("MESH_L3_TLS").as_deref() == Ok("1");
    if tls_only {
        for node in &mut nodes {
            node.require_tls();
        }
        for (a, b) in [(0, 1), (1, 2)] {
            let (client, server) = crate::stream::lab_pair(0)?;
            nodes[a].attach_tls(ids[b], 0, addresses[b][0], client, WALL, 0)?;
            nodes[b].attach_tls(ids[a], 0, addresses[a][0], server, WALL, 0)?;
        }
    }
    nodes[0].begin_neighbor(ids[1], WALL, 0)?;
    nodes[1].begin_neighbor(ids[2], WALL, 0)?;
    while nodes[0].neighbor_epoch(ids[1]).is_none() || nodes[2].neighbor_epoch(ids[1]).is_none() {
        if start.elapsed() > Duration::from_secs(5) {
            return Err(Error::Invalid("NEIGHBOR_DEADLINE"));
        }
        pump(&mut nodes, start)?;
        std::thread::sleep(Duration::from_millis(1));
    }
    let now = start.elapsed().as_millis() as u64;
    nodes[0].begin_session(ids[2], WALL, now)?;
    while nodes[0].session_epoch(ids[2]).is_none() || nodes[2].session_epoch(ids[0]).is_none() {
        if start.elapsed() > Duration::from_secs(7) {
            return Err(Error::Invalid("SESSION_DEADLINE"));
        }
        pump(&mut nodes, start)?;
    }
    let budget = if mtu == 1500 { 1452 } else { 1200 };
    let now = start.elapsed().as_millis() as u64;
    let ab = nodes[0].install_with_budget(ids.clone(), 60, budget, WALL, now)?;
    let ba =
        nodes[2].install_with_budget(ids.iter().rev().copied().collect(), 60, budget, WALL, now)?;
    while !nodes[0].is_active(ab, start.elapsed().as_millis() as u64)
        || !nodes[2].is_active(ba, start.elapsed().as_millis() as u64)
    {
        if start.elapsed() > Duration::from_secs(10) {
            return Err(Error::Invalid("PATH_DEADLINE"));
        }
        pump(&mut nodes, start)?;
    }
    println!(
        "{}",
        json!({"event":"ready","mtu":mtu,"budget":budget,"tun_mtu":1280,
        "tls_only":tls_only,"relay_sessions":nodes[1].session_count(),"topology":"A-R-B_disjoint_Node_objects_real_IPv6_UDP"})
    );
    std::io::stdout().flush()?;
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = std::io::stdin().lock().take(16).read_line(&mut line);
        let _ = tx.send(());
    });
    let mut invalid = 0u64;
    let mut writes = [0u64; 2];
    while start.elapsed() < Duration::from_secs(60) && rx.try_recv().is_err() {
        let now = start.elapsed().as_millis() as u64;
        for (index, tun, path) in [(0, &mut tun_a, ab), (2, &mut tun_b, ba)] {
            for _ in 0..16 {
                match tun.read_packet() {
                    Ok(Some(packet)) => {
                        if nodes[index]
                            .send_packet(path, &packet, 8, Some(true), now)
                            .is_err()
                        {
                            invalid += 1;
                        }
                    }
                    Ok(None) => break,
                    Err(_) => {
                        invalid += 1;
                        break;
                    }
                }
            }
        }
        pump(&mut nodes, start)?;
        for (slot, index, tun) in [(0, 0, &mut tun_a), (1, 2, &mut tun_b)] {
            while let Some(packet) = nodes[index].receive_ip() {
                if tun.write_packet(&packet.packet).is_ok() {
                    writes[slot] += 1;
                } else {
                    invalid += 1;
                }
            }
        }
        std::thread::sleep(Duration::from_micros(250));
    }
    // Stop new TUN reads, then let incomplete authenticated groups expire on the real clock.
    let drain = Instant::now();
    let reserved_before_drain = [
        nodes[0].resources().reassembly_reserved_bytes,
        nodes[2].resources().reassembly_reserved_bytes,
    ];
    while nodes
        .iter()
        .any(|node| node.resources().reassembly_groups != 0)
    {
        if drain.elapsed() > Duration::from_millis(5200) {
            return Err(Error::Invalid("REASSEMBLY_DRAIN_DEADLINE"));
        }
        pump(&mut nodes, start)?;
        for node in &mut nodes {
            while node.receive_ip().is_some() {}
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    if nodes[1].session_count() != 0
        || nodes[1].resources().reassembly_groups != 0
        || nodes[1].stats.delivered != 0
    {
        return Err(Error::Invalid("RELAY_BUSINESS_STATE"));
    }
    println!(
        "{}",
        json!({"event":"result","status":"PASS","mtu":mtu,"budget":budget,
        "relay_sessions":nodes[1].session_count(),"relay_forwarded":nodes[1].stats.forwarded,
        "relay_reassembly":nodes[1].resources().reassembly_groups,"tun_writes":writes,"invalid_packets":invalid,
        "sent_frames":[nodes[0].stats.sent_data,nodes[2].stats.sent_data],
        "tls_only":tls_only,"udp_sent_frames":nodes.iter().map(|n|n.stats.udp_sent_frames).sum::<u64>(),
        "tls_sent_frames":nodes.iter().map(|n|n.stats.tls_sent_frames).sum::<u64>(),
        "tls_received_frames":nodes.iter().map(|n|n.stats.tls_received_frames).sum::<u64>(),
        "delivered_packets":[nodes[0].stats.delivered,nodes[2].stats.delivered],
        "reserved_before_drain":reserved_before_drain,"drain_ms":drain.elapsed().as_millis(),
        "reassembly_reserved":[nodes[0].resources().reassembly_reserved_bytes,nodes[2].resources().reassembly_reserved_bytes],
        "controlled_public_relay_test_allowed":false,"public_deployment_allowed":false})
    );
    Ok(())
}
