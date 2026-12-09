//! Equivalent controlled three-node topology with real UDP, isolated business TUNs and real clocks.
//! Node objects own disjoint identities/registries; the Relay is never a DATA member.
use bee_core::{
    Error, Result,
    identity::{Identity, Trust},
};
use bee_node::{
    Node,
    tun::{Tun, in_owned_namespace},
};
use serde_json::json;
use std::{
    io::{BufRead, Read, Write},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    sync::mpsc,
    time::{Duration, Instant},
};
const WALL: u64 = 1_800_000_000;
const TUN_NAME: &str = "mesh0";

fn namespace(pid: &str, inode: &str) -> Result<(u32, u64)> {
    match (pid.parse(), inode.parse()) {
        (Ok(pid), Ok(inode)) if pid != 0 && inode != 0 => Ok((pid, inode)),
        _ => Err(Error::Invalid("TUN_NAMESPACE_REQUIRED")),
    }
}

fn open_tun(pid: u32, inode: u64) -> Result<(Tun, OwnedFd)> {
    in_owned_namespace(pid, inode, || {
        let tun = Tun::open(TUN_NAME)?;
        // SAFETY: socket 只创建未绑定的描述符，不引用任何外部内存。
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: 成功的 socket 调用返回由当前线程独占的描述符。
        Ok((tun, unsafe { OwnedFd::from_raw_fd(fd) }))
    })
}

fn tun_is_up(socket: &OwnedFd) -> Result<bool> {
    // SAFETY: ifreq 由字符数组和 C union 组成；全零是合法的初始值。
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, byte) in request.ifr_name.iter_mut().zip(TUN_NAME.bytes()) {
        *dst = byte as libc::c_char;
    }
    // SAFETY: socket 和可写的 ifreq 在 ioctl 调用期间都有效。
    if unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFFLAGS, &mut request) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: SIOCGIFFLAGS 成功时写入 ifru_flags。
    let flags = unsafe { request.ifr_ifru.ifru_flags };
    Ok(i32::from(flags) & libc::IFF_UP != 0)
}

fn pump(nodes: &mut [Node], start: Instant) -> Result<()> {
    let now = start.elapsed().as_millis() as u64;
    for node in nodes {
        node.poll(WALL + now / 1000, now)?;
    }
    Ok(())
}

/// A result is only a pass when both directions moved traffic and delivered TUN packets,
/// and no packet or write failed along the way.
fn verified(invalid: u64, writes: [u64; 2], sent: [u64; 2], delivered: [u64; 2]) -> bool {
    invalid == 0
        && writes.into_iter().all(|count| count > 0)
        && sent.into_iter().all(|count| count > 0)
        && delivered.into_iter().all(|count| count > 0)
}

pub fn run(args: &[String]) -> Result<()> {
    let [pid_a, inode_a, pid_b, inode_b, options @ ..] = args else {
        return Err(Error::Invalid("TUN_FORWARDING_ARGUMENTS"));
    };
    let (tcp_only, mtu) = match options
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] | ["udp"] | ["udp", "1280"] => (false, 1280),
        ["tcp"] | ["tcp", "1280"] => (true, 1280),
        ["udp", "1500"] => (false, 1500),
        ["tcp", "1500"] => (true, 1500),
        _ => return Err(Error::Invalid("TUN_FORWARDING_ARGUMENTS")),
    };
    let (pid_a, inode_a) = namespace(pid_a, inode_a)?;
    let (pid_b, inode_b) = namespace(pid_b, inode_b)?;
    // 查询沿用 socket 所属的 namespace；两个 mesh0 可以同名。
    let (mut tun_a, control_a) = open_tun(pid_a, inode_a)?;
    let (mut tun_b, control_b) = open_tun(pid_b, inode_b)?;
    let start = Instant::now();
    let deadline = start + Duration::from_secs(60);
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
    for (a, b) in [(0, 1), (1, 0), (1, 2), (2, 1)] {
        nodes[a].add_peer(ids[b], addresses[b].clone())?;
        nodes[a].set_transport_mtu(ids[b], 0, addresses[b][0], mtu)?;
    }
    nodes[0].set_route(ids[2], ids[1])?;
    nodes[2].set_route(ids[0], ids[1])?;
    if tcp_only {
        for node in &mut nodes {
            node.require_tcp();
        }
        for (a, b) in [(0, 1), (1, 2)] {
            let (client, server) = bee_node::stream::lab_pair(0)?;
            nodes[a].attach_tcp(ids[b], 0, addresses[b][0], client, WALL, 0)?;
            nodes[b].attach_tcp(ids[a], 0, addresses[a][0], server, WALL, 0)?;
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
    // ready 通知协调器开始配置两端的 TUN；内核确认接口启用后才开始转发。
    println!(
        "{}",
        json!({"event":"ready","mtu":mtu,"budget":budget,"tun_mtu":1280,
        "tcp_only":tcp_only,"relay_sessions":nodes[1].session_count(),"topology":"A-R-B_disjoint_Node_objects_real_IPv6_UDP"})
    );
    std::io::stdout().flush()?;
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = std::io::stdin().lock().take(16).read_line(&mut line);
        let _ = tx.send(());
    });
    while !tun_is_up(&control_a)? || !tun_is_up(&control_b)? {
        if rx.try_recv().is_ok() {
            return Err(Error::Invalid("TUN_FORWARDING_STOPPED_BEFORE_READY"));
        }
        if Instant::now() >= deadline {
            return Err(Error::Invalid("TUN_READY_DEADLINE"));
        }
        pump(&mut nodes, start)?;
        std::thread::sleep(Duration::from_millis(1));
    }
    drop((control_a, control_b));
    let mut invalid = 0u64;
    let mut writes = [0u64; 2];
    while Instant::now() < deadline && rx.try_recv().is_err() {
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
    let sent = [nodes[0].stats.sent_data, nodes[2].stats.sent_data];
    let delivered = [nodes[0].stats.delivered, nodes[2].stats.delivered];
    let passed = verified(invalid, writes, sent, delivered);
    let status = if passed { "PASS" } else { "FAIL" };
    println!(
        "{}",
        json!({"event":"result","status":status,"mtu":mtu,"budget":budget,
        "relay_sessions":nodes[1].session_count(),"relay_forwarded":nodes[1].stats.forwarded,
        "relay_reassembly":nodes[1].resources().reassembly_groups,"tun_writes":writes,"invalid_packets":invalid,
        "sent_frames":sent,
        "tcp_only":tcp_only,"udp_sent_frames":nodes.iter().map(|n|n.stats.udp_sent_frames).sum::<u64>(),
        "tcp_sent_frames":nodes.iter().map(|n|n.stats.tcp_sent_frames).sum::<u64>(),
        "tcp_received_frames":nodes.iter().map(|n|n.stats.tcp_received_frames).sum::<u64>(),
        "delivered_packets":delivered,
        "reserved_before_drain":reserved_before_drain,"drain_ms":drain.elapsed().as_millis(),
        "reassembly_reserved":[nodes[0].resources().reassembly_reserved_bytes,nodes[2].resources().reassembly_reserved_bytes],
        })
    );
    if passed {
        Ok(())
    } else {
        Err(Error::Invalid("TUN_FORWARDING_UNVERIFIED"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pass_requires_verified_traffic_and_no_invalid_packets() {
        assert!(verified(0, [1, 1], [1, 1], [1, 1]));
        for (invalid, writes, sent, delivered) in [
            (1, [1, 1], [1, 1], [1, 1]),
            (0, [0, 1], [1, 1], [1, 1]),
            (0, [1, 0], [1, 1], [1, 1]),
            (0, [1, 1], [0, 1], [1, 1]),
            (0, [1, 1], [1, 0], [1, 1]),
            (0, [1, 1], [1, 1], [0, 1]),
            (0, [1, 1], [1, 1], [1, 0]),
        ] {
            assert!(!verified(invalid, writes, sent, delivered));
        }
    }

    #[test]
    fn invalid_arguments_are_rejected_before_opening_tun() {
        for (input, expected) in [
            ("1 1 2", "TUN_FORWARDING_ARGUMENTS"),
            ("1 1 2 2 other", "TUN_FORWARDING_ARGUMENTS"),
            ("1 1 2 2 udp 1400", "TUN_FORWARDING_ARGUMENTS"),
            ("1 1 2 2 tcp 1500 extra", "TUN_FORWARDING_ARGUMENTS"),
            ("1 1 0 2", "TUN_NAMESPACE_REQUIRED"),
            ("1 1 2 not-an-inode tcp 1500", "TUN_NAMESPACE_REQUIRED"),
        ] {
            let args = input
                .split_ascii_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>();
            assert!(
                matches!(run(&args), Err(Error::Invalid(code)) if code == expected),
                "{input}"
            );
        }
    }
}
