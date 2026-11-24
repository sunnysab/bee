//! Test-only two-endpoint IP bridge; packets are never logged or invisibly replayed.
use mesh_core::{Error, NodeId, Result};
use mesh_lab::{Node, tun::Tun};
use mesh_path::manager::FlowKey;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

pub fn addresses(role: &str) -> (IpAddr, IpAddr) {
    let end = if role == "a" { 1 } else { 2 };
    (
        Ipv4Addr::new(172, 30, 5, end).into(),
        Ipv6Addr::new(0xfd42, 5, 0, 0, 0, 0, 0, u16::from(end)).into(),
    )
}

pub fn flow(packet: &[u8], role: &str) -> Result<FlowKey> {
    mesh_core::session::validate_ip(packet)?;
    let (source, destination, protocol, offset) = if packet[0] >> 4 == 4 {
        if u16::from_be_bytes([packet[6], packet[7]]) & 0xbfff != 0 {
            return Err(Error::Invalid("INNER_FRAGMENT_UNSUPPORTED"));
        }
        (
            IpAddr::from(Ipv4Addr::new(
                packet[12], packet[13], packet[14], packet[15],
            )),
            IpAddr::from(Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            )),
            packet[9],
            usize::from(packet[0] & 15) * 4,
        )
    } else {
        (
            IpAddr::from(Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[8..24]).expect("validated IPv6"),
            )),
            IpAddr::from(Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[24..40]).expect("validated IPv6"),
            )),
            packet[6],
            40,
        )
    };
    if role != "a" && role != "b" {
        return Err(Error::Invalid("BUSINESS_ROLE"));
    }
    let (local4, local6) = addresses(role);
    let (peer4, peer6) = addresses(if role == "a" { "b" } else { "a" });
    if !((source == local4 && destination == peer4) || (source == local6 && destination == peer6)) {
        return Err(Error::Invalid("BUSINESS_IP_PAIR"));
    }
    let required = match protocol {
        6 => 20,
        17 => 8,
        1 if source.is_ipv4() => 8,
        58 if source.is_ipv6() => 8,
        _ => return Err(Error::Invalid("INNER_PROTOCOL_UNSUPPORTED")),
    };
    if packet.len() < offset + required {
        return Err(Error::Invalid("INNER_TRANSPORT_TRUNCATED"));
    }
    if protocol == 6 {
        let header = usize::from(packet[offset + 12] >> 4) * 4;
        if header < 20 || offset + header > packet.len() {
            return Err(Error::Invalid("INNER_TCP_HEADER"));
        }
    }
    if protocol == 17
        && usize::from(u16::from_be_bytes([packet[offset + 4], packet[offset + 5]]))
            != packet.len() - offset
    {
        return Err(Error::Invalid("INNER_UDP_LENGTH"));
    }
    let (source_port, destination_port) = if protocol == 6 || protocol == 17 {
        (
            u16::from_be_bytes([packet[offset], packet[offset + 1]]),
            u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]),
        )
    } else {
        (0, 0)
    };
    Ok(FlowKey {
        source,
        destination,
        source_port,
        destination_port,
        protocol,
    })
}

pub struct Bridge {
    tun: Tun,
    role: String,
    reads: u64,
    writes: u64,
    sent: u64,
    dropped: u64,
    last_hop: Option<NodeId>,
    delivered_by_ingress: BTreeMap<NodeId, u64>,
}
impl Bridge {
    pub fn open(role: &str) -> Result<Self> {
        if role != "a" && role != "b" {
            return Err(Error::Invalid("BUSINESS_ROLE"));
        }
        let pid = std::env::var("MESH_TEST_BUSINESS_PID")
            .ok()
            .and_then(|v| v.parse().ok())
            .ok_or(Error::Invalid("BUSINESS_PID_REQUIRED"))?;
        let inode = std::env::var("MESH_TEST_BUSINESS_INODE")
            .ok()
            .and_then(|v| v.parse().ok())
            .ok_or(Error::Invalid("BUSINESS_INODE_REQUIRED"))?;
        Ok(Self {
            tun: Tun::open_in_owned_namespace(pid, inode, "m5tun0")?,
            role: role.into(),
            reads: 0,
            writes: 0,
            sent: 0,
            dropped: 0,
            last_hop: None,
            delivered_by_ingress: BTreeMap::new(),
        })
    }
    pub fn ingress(&mut self, node: &mut Node, peer: NodeId, now: u64) -> Result<()> {
        for _ in 0..16 {
            let Some(packet) = self.tun.read_packet()? else {
                break;
            };
            self.reads += 1;
            let Ok(flow) = flow(&packet, &self.role) else {
                self.dropped += 1;
                continue;
            };
            match node.send_mesh(peer, flow, &packet, 8, now) {
                Ok(selected) => {
                    self.sent += 1;
                    self.last_hop = Some(selected.next_hop);
                }
                Err(Error::Invalid("NO_VALIDATED_PATH" | "SESSION_NOT_READY")) => self.dropped += 1,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
    pub fn deliver(&mut self, ingress: NodeId, packet: &[u8]) -> Result<()> {
        flow(packet, if self.role == "a" { "b" } else { "a" })?;
        if !self.delivered_by_ingress.contains_key(&ingress) && self.delivered_by_ingress.len() >= 2
        {
            return Err(Error::Invalid("BUSINESS_INGRESS_BOUND"));
        }
        self.tun.write_packet(packet)?;
        self.writes += 1;
        *self.delivered_by_ingress.entry(ingress).or_default() += 1;
        Ok(())
    }
    pub fn status(&self) -> Value {
        json!({"device":self.tun.name(),"reads":self.reads,"writes":self.writes,"sent":self.sent,"dropped":self.dropped,"last_hop":self.last_hop,"delivered_by_ingress":self.delivered_by_ingress.iter().map(|(id,packets)|json!({"id":id,"packets":packets})).collect::<Vec<_>>()})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ipv4(protocol: u8) -> Vec<u8> {
        let mut p = vec![0; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[9] = protocol;
        p[12..16].copy_from_slice(&[172, 30, 5, 1]);
        p[16..20].copy_from_slice(&[172, 30, 5, 2]);
        p[20..24].copy_from_slice(&[0x9c, 0x40, 0x09, 0x8c]);
        p[32] = 0x50;
        p
    }
    #[test]
    fn real_ipv4_flow_uses_actual_addresses_protocol_ports() {
        let f = flow(&ipv4(6), "a").unwrap();
        assert_eq!(f.protocol, 6);
        assert_eq!(f.source_port, 40000);
        assert_eq!(f.destination_port, 2444);
        assert_eq!(f.source, addresses("a").0);
        assert!(flow(&ipv4(6), "b").is_err());
    }
    #[test]
    fn ipv6_echo_flow_has_zero_ports_and_rejects_other_address() {
        let mut p = vec![0; 48];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&8u16.to_be_bytes());
        p[6] = 58;
        if let (IpAddr::V6(a), IpAddr::V6(b)) = (addresses("a").1, addresses("b").1) {
            p[8..24].copy_from_slice(&a.octets());
            p[24..40].copy_from_slice(&b.octets());
        }
        let f = flow(&p, "a").unwrap();
        assert_eq!((f.source_port, f.destination_port, f.protocol), (0, 0, 58));
        p[8] = 0;
        assert!(flow(&p, "a").is_err());
    }
    #[test]
    fn fragment_transport_lengths_and_tcp_offset_fail_closed() {
        let p = ipv4(6);
        for len in 0..p.len() {
            assert!(flow(&p[..len], "a").is_err());
        }
        let mut bad = p.clone();
        bad[6] = 0x20;
        assert!(flow(&bad, "a").is_err());
        bad = p.clone();
        bad[32] = 0xf0;
        assert!(flow(&bad, "a").is_err());
        bad = ipv4(17);
        assert!(flow(&bad, "a").is_err());
        bad[24..26].copy_from_slice(&20u16.to_be_bytes());
        assert!(flow(&bad, "a").is_ok());
    }
}
