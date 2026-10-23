//! Complete TCP IP packets between an owned business TUN and existing M5 E2E paths.
use crate::{Node, tun::Tun};
use mesh_core::{Error, NodeId, Result};
use mesh_path::manager::FlowKey;
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

pub fn node_ips(id: NodeId) -> (IpAddr, IpAddr) {
    let v4 = Ipv4Addr::new(172, 29, id[30], id[31]);
    let mut v6 = [0; 16];
    v6[..4].copy_from_slice(&[0xfd, 0x42, 0, 6]);
    v6[8..].copy_from_slice(&id[24..]);
    (v4.into(), Ipv6Addr::from(v6).into())
}
pub fn tcp_flow(packet: &[u8]) -> Result<FlowKey> {
    mesh_core::session::validate_ip(packet)?;
    let (source, destination, offset) = if packet[0] >> 4 == 4 {
        if packet[0] & 15 != 5
            || packet[9] != 6
            || u16::from_be_bytes([packet[6], packet[7]]) & 0xbfff != 0
        {
            return Err(Error::Invalid("M6_INNER_TCP_ONLY"));
        }
        (
            IpAddr::V4(Ipv4Addr::new(
                packet[12], packet[13], packet[14], packet[15],
            )),
            IpAddr::V4(Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            )),
            20,
        )
    } else {
        if packet[6] != 6 {
            return Err(Error::Invalid("M6_INNER_TCP_ONLY"));
        }
        (
            IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[8..24]).expect("validated header"),
            )),
            IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[24..40]).expect("validated header"),
            )),
            40,
        )
    };
    if packet.len() < offset + 20 {
        return Err(Error::Invalid("M6_TCP_TRUNCATED"));
    }
    let header = usize::from(packet[offset + 12] >> 4) * 4;
    if header < 20 || offset + header > packet.len() {
        return Err(Error::Invalid("M6_TCP_HEADER"));
    }
    let source_port = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    let destination_port = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
    if source_port == 0 || destination_port == 0 {
        return Err(Error::Invalid("M6_TCP_PORT"));
    }
    Ok(FlowKey {
        source,
        destination,
        source_port,
        destination_port,
        protocol: 6,
    })
}
#[derive(Default, Debug, Clone)]
pub struct Stats {
    pub reads: u64,
    pub writes: u64,
    pub dropped: u64,
    pub sent: u64,
}
pub struct Bridge {
    tun: Tun,
    pub stats: Stats,
}
impl Bridge {
    pub fn new(tun: Tun) -> Self {
        Self {
            tun,
            stats: Stats::default(),
        }
    }
    /// Configuration/addresses/routes stay with the owned namespace harness, not this bridge.
    pub fn pump(&mut self, node: &mut Node, wall: u64, now: u64) -> Result<()> {
        let local = node_ips(node.id());
        let mut addresses = BTreeMap::from([(local.0, node.id()), (local.1, node.id())]);
        for (id, member) in &node.trust.members {
            if !member.data || node.check_member_lease(*id, now, true).is_err() {
                continue;
            }
            let pair = node_ips(*id);
            for ip in [pair.0, pair.1] {
                if addresses.insert(ip, *id).is_some_and(|old| old != *id) {
                    return Err(Error::Invalid("M6_NODE_IP_CONFLICT"));
                }
            }
        }
        node.check_member_lease(node.id(), now, true)?;
        for _ in 0..16 {
            let Some(packet) = self.tun.read_packet()? else {
                break;
            };
            self.stats.reads += 1;
            let flow = match tcp_flow(&packet) {
                Ok(flow) => flow,
                Err(_) => {
                    self.stats.dropped += 1;
                    continue;
                }
            };
            if flow.source != local.0 && flow.source != local.1 {
                self.stats.dropped += 1;
                continue;
            }
            let Some(peer) = addresses.get(&flow.destination).copied() else {
                self.stats.dropped += 1;
                continue;
            };
            if peer == node.id() {
                self.stats.dropped += 1;
                continue;
            }
            node.connect_mesh(peer)?;
            match node.send_mesh(peer, flow, &packet, 8, now) {
                Ok(_) => self.stats.sent += 1,
                Err(error) => {
                    self.stats.dropped += 1;
                    node.record_drop(error);
                }
            }
        }
        for _ in 0..32 {
            let Some(received) = node.receive_ip() else {
                break;
            };
            let flow = match tcp_flow(&received.packet) {
                Ok(flow) => flow,
                Err(_) => {
                    self.stats.dropped += 1;
                    continue;
                }
            };
            let peer = node_ips(received.peer);
            if node.check_member_lease(received.peer, now, true).is_err()
                || (flow.source != peer.0 && flow.source != peer.1)
                || (flow.destination != local.0 && flow.destination != local.1)
            {
                self.stats.dropped += 1;
                continue;
            }
            if !node
                .service_tcp_allowed(received.peer, flow.destination_port, wall, now)
                .unwrap_or(false)
            {
                self.stats.dropped += 1;
                continue;
            }
            if self.tun.write_packet(&received.packet).is_ok() {
                self.stats.writes += 1;
            } else {
                self.stats.dropped += 1;
            }
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn packet() -> Vec<u8> {
        let mut p = vec![0; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[9] = 6;
        p[12..16].copy_from_slice(&[172, 29, 1, 1]);
        p[16..20].copy_from_slice(&[172, 29, 1, 2]);
        p[20..22].copy_from_slice(&1234u16.to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        p[32] = 0x50;
        p
    }
    #[test]
    fn tcp_tuple_is_complete_and_rejects_fragment_options_extensions_and_bad_ports() {
        let p = packet();
        let f = tcp_flow(&p).unwrap();
        assert_eq!(f.source_port, 1234);
        assert_eq!(f.destination_port, 443);
        for (index, value) in [
            (0, 0x46),
            (6, 0x20),
            (7, 1),
            (9, 17),
            (32, 0x40),
            (32, 0xf0),
        ] {
            let mut bad = p.clone();
            bad[index] = value;
            assert!(tcp_flow(&bad).is_err());
        }
        let mut bad = p.clone();
        bad[22..24].fill(0);
        assert!(tcp_flow(&bad).is_err());
        for n in 0..p.len() {
            assert!(tcp_flow(&p[..n]).is_err());
        }
        let mut v6 = vec![0; 60];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&20u16.to_be_bytes());
        v6[6] = 6;
        v6[40..44].copy_from_slice(&p[20..24]);
        v6[52] = 0x50;
        assert!(tcp_flow(&v6).is_ok());
        v6[6] = 44;
        assert!(tcp_flow(&v6).is_err());
    }
    #[test]
    fn node_and_service_prefixes_are_distinct_and_deterministic() {
        let (a, b) = node_ips([1; 32]);
        assert_eq!(a.to_string(), "172.29.1.1");
        assert!(b.to_string().starts_with("fd42:6:"));
        assert_ne!(a, IpAddr::V4(mesh_core::service::registry::vip4(&[1; 16])));
    }
}
