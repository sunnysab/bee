//! Stateless inspection and matching of inner IP packets.
use super::{Access, Effect, NodeId, RuleId};
use crate::packet::PacketView;
use std::net::IpAddr;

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
        self.valid_until != 0
            && addr_valid(self.src)
            && addr_valid(self.dst)
            && range_valid(self.src_port_start, self.src_port_end)
            && range_valid(self.dst_port_start, self.dst_port_end)
            && (matches!(self.proto, PacketProto::Tcp | PacketProto::Udp)
                || (self.src_port_start == 0 && self.dst_port_start == 0))
    }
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
    evaluate_validated(rules, src_node, dst_node, packet)
}

/// 已经通过配置校验的规则可直接逐条匹配，无需为每个报文复制规则。
pub(super) fn evaluate_validated<'a>(
    rules: impl IntoIterator<Item = &'a PacketFilterRule>,
    src_node: NodeId,
    dst_node: NodeId,
    packet: &[u8],
) -> Access {
    let Ok(packet) = PacketView::parse(packet) else {
        return Access::Deny;
    };
    let Some(transport) = packet.acl_transport() else {
        return Access::Deny;
    };
    let protocol = transport.protocol();
    let ports = transport.ports();
    let mut result: Option<(u16, Effect)> = None;
    for rule in rules {
        let proto_matches = match rule.proto {
            PacketProto::Any => true,
            PacketProto::Tcp => protocol == 6,
            PacketProto::Udp => protocol == 17,
            PacketProto::Icmp => protocol == 1,
            PacketProto::Icmpv6 => protocol == 58,
            PacketProto::Other(proto) => protocol == proto,
        };
        let port_matches =
            |start, end, port| (start == 0 && end == 0) || (start..=end).contains(&port);
        let ports_match = match ports {
            Some((src, dst)) => {
                port_matches(rule.src_port_start, rule.src_port_end, src)
                    && port_matches(rule.dst_port_start, rule.dst_port_end, dst)
            }
            None => rule.src_port_start == 0 && rule.dst_port_start == 0,
        };
        if proto_matches
            && ports_match
            && addr_matches(rule.src, src_node, packet.source())
            && addr_matches(rule.dst, dst_node, packet.destination())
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
