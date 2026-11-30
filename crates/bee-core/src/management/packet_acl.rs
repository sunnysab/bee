//! Stateless inspection and matching of inner IP packets.
use super::{Access, Effect, NodeId, RuleId};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketAddrMatch {
    Any,
    Node(NodeId),
    Cidr(IpAddr, u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketProto {
    Any,
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
    Other(u8),
}

/// A rule for an inner IP packet. Callers select unexpired rules before evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacketFilterRule {
    pub rule: RuleId,
    pub priority: u16,
    pub src: PacketAddrMatch,
    pub dst: PacketAddrMatch,
    pub proto: PacketProto,
    pub src_port_start: u16,
    pub src_port_end: u16,
    pub dst_port_start: u16,
    pub dst_port_end: u16,
    pub effect: Effect,
    pub valid_until: u64,
}

impl PacketFilterRule {
    /// Reject invalid configuration rather than silently weakening a local policy.
    pub fn is_valid(&self) -> bool {
        fn addr_valid(addr: PacketAddrMatch) -> bool {
            match addr {
                PacketAddrMatch::Any => true,
                PacketAddrMatch::Node(node) => node != [0; 32],
                PacketAddrMatch::Cidr(IpAddr::V4(ip), bits) if bits <= 32 => {
                    let mask = u32::MAX.checked_shl(u32::from(32 - bits)).unwrap_or(0);
                    u32::from(ip) & mask == u32::from(ip)
                }
                PacketAddrMatch::Cidr(IpAddr::V6(ip), bits) if bits <= 128 => {
                    let mask = u128::MAX.checked_shl(u32::from(128 - bits)).unwrap_or(0);
                    u128::from(ip) & mask == u128::from(ip)
                }
                PacketAddrMatch::Cidr(_, _) => false,
            }
        }
        fn range_valid(start: u16, end: u16) -> bool {
            (start == 0 && end == 0) || (start != 0 && start <= end)
        }
        self.rule != [0; 16]
            && self.valid_until != 0
            && addr_valid(self.src)
            && addr_valid(self.dst)
            && range_valid(self.src_port_start, self.src_port_end)
            && range_valid(self.dst_port_start, self.dst_port_end)
            && (matches!(self.proto, PacketProto::Tcp | PacketProto::Udp)
                || (self.src_port_start == 0 && self.dst_port_start == 0))
    }
}

struct Packet {
    src: IpAddr,
    dst: IpAddr,
    proto: u8,
    ports: Option<(u16, u16)>,
}

fn inspect(bytes: &[u8]) -> Option<Packet> {
    let (src, dst, mut proto, mut payload) = match bytes.first()? >> 4 {
        4 => {
            if bytes.len() < 20 {
                return None;
            }
            let header = usize::from(bytes[0] & 15) * 4;
            let total = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
            // Fragments cannot safely be matched against transport ports.
            if header < 20
                || total < header
                || total != bytes.len()
                || u16::from_be_bytes([bytes[6], bytes[7]]) & 0xbfff != 0
            {
                return None;
            }
            (
                IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[12..16]).ok()?)),
                IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[16..20]).ok()?)),
                bytes[9],
                &bytes[header..],
            )
        }
        6 => {
            if bytes.len() < 40
                || usize::from(u16::from_be_bytes([bytes[4], bytes[5]])) != bytes.len() - 40
            {
                return None;
            }
            (
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[8..24]).ok()?)),
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[24..40]).ok()?)),
                bytes[6],
                &bytes[40..],
            )
        }
        _ => return None,
    };
    if src.is_ipv6() {
        // Each extension consumes at least eight bytes; the loop is bounded by packet size.
        loop {
            let len = match proto {
                0 | 43 | 60 => (usize::from(*payload.get(1)?) + 1) * 8,
                51 => {
                    let len = (usize::from(*payload.get(1)?) + 2) * 4;
                    if len < 12 {
                        return None;
                    }
                    len
                }
                44 => return None,
                _ => break,
            };
            if len < 8 || payload.len() < len {
                return None;
            }
            proto = payload[0];
            payload = &payload[len..];
        }
    }
    let ports = match proto {
        6 => {
            if payload.len() < 20 {
                return None;
            }
            let header = usize::from(payload[12] >> 4) * 4;
            if header < 20 || header > payload.len() {
                return None;
            }
            Some((
                u16::from_be_bytes([payload[0], payload[1]]),
                u16::from_be_bytes([payload[2], payload[3]]),
            ))
        }
        17 => {
            if payload.len() < 8
                || usize::from(u16::from_be_bytes([payload[4], payload[5]])) != payload.len()
            {
                return None;
            }
            Some((
                u16::from_be_bytes([payload[0], payload[1]]),
                u16::from_be_bytes([payload[2], payload[3]]),
            ))
        }
        1 | 58 => {
            if payload.len() < 4 {
                return None;
            }
            None
        }
        _ => None,
    };
    Some(Packet {
        src,
        dst,
        proto,
        ports,
    })
}

fn addr_matches(rule: PacketAddrMatch, node: NodeId, ip: IpAddr) -> bool {
    match rule {
        PacketAddrMatch::Any => true,
        PacketAddrMatch::Node(expected) => expected == node,
        PacketAddrMatch::Cidr(prefix, bits) => super::codec::contains(prefix, bits, ip),
    }
}

/// First matching priority wins, with deny overriding allow at equal priority.
/// Invalid rules, malformed packets and IP fragments return `Deny`.
pub fn evaluate_packet_rules(
    rules: &[PacketFilterRule],
    src_node: NodeId,
    dst_node: NodeId,
    packet: &[u8],
) -> Access {
    if rules.iter().any(|rule| !rule.is_valid()) {
        return Access::Deny;
    }
    let Some(packet) = inspect(packet) else {
        return Access::Deny;
    };
    let mut result: Option<(u16, Effect)> = None;
    for rule in rules {
        let proto_matches = match rule.proto {
            PacketProto::Any => true,
            PacketProto::Tcp => packet.proto == 6,
            PacketProto::Udp => packet.proto == 17,
            PacketProto::Icmp => packet.proto == 1,
            PacketProto::Icmpv6 => packet.proto == 58,
            PacketProto::Other(proto) => packet.proto == proto,
        };
        let port_matches =
            |start, end, port| (start == 0 && end == 0) || (start..=end).contains(&port);
        let ports_match = match packet.ports {
            Some((src, dst)) => {
                port_matches(rule.src_port_start, rule.src_port_end, src)
                    && port_matches(rule.dst_port_start, rule.dst_port_end, dst)
            }
            None => rule.src_port_start == 0 && rule.dst_port_start == 0,
        };
        if proto_matches
            && ports_match
            && addr_matches(rule.src, src_node, packet.src)
            && addr_matches(rule.dst, dst_node, packet.dst)
            && result.is_none_or(|(priority, effect)| {
                rule.priority < priority
                    || (rule.priority == priority
                        && effect == Effect::Allow
                        && rule.effect == Effect::Deny)
            })
        {
            result = Some((rule.priority, rule.effect));
        }
    }
    match result {
        Some((_, Effect::Allow)) => Access::Allow,
        Some((_, Effect::Deny)) => Access::Deny,
        None => Access::Absent,
    }
}
