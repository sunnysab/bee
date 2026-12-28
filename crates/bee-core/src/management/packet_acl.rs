//! Stateless inspection and matching of inner IP packets.
use super::{Access, Effect, NodeId, RuleId};
use crate::packet::PacketView;
use std::collections::{BTreeMap, BTreeSet};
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
pub fn evaluate_packet_rules(rules: &[PacketFilterRule], src_node: NodeId, dst_node: NodeId, packet: &[u8]) -> Access {
    if rules.iter().any(|rule| !rule.is_valid()) {
        return Access::Deny;
    }
    let Some(packet) = Packet::parse(src_node, dst_node, packet) else {
        return Access::Deny;
    };
    decision(
        rules
            .iter()
            .filter(|rule| packet.matches(rule))
            .min_by_key(|rule| order(rule)),
    )
}

/// 诊断本机新流：只有所有非零源端口的结果一致才给出结论。调用者筛选有效规则。
pub fn packet_service_allowed<'a>(
    rules: impl Iterator<Item = &'a PacketFilterRule>,
    src: (NodeId, IpAddr),
    dst: (NodeId, IpAddr),
    protocol_number: u8,
    destination_port: u16,
) -> Option<bool> {
    // 仅在源端口区间边界更新当前规则集，首项与逐包匹配的最优规则一致。
    let mut events = BTreeMap::<u16, Vec<(Order, bool)>>::new();
    events.entry(1).or_default();
    for rule in rules {
        if !rule.is_valid() {
            return Some(false);
        }
        if !addr_matches(rule.src, src.0, src.1)
            || !addr_matches(rule.dst, dst.0, dst.1)
            || protocol(rule.proto).is_some_and(|p| p != protocol_number)
            || (rule.dst_port_start != 0 && !(rule.dst_port_start..=rule.dst_port_end).contains(&destination_port))
        {
            continue;
        }
        events
            .entry(rule.src_port_start.max(1))
            .or_default()
            .push((order(rule), true));
        if rule.src_port_end != 0 && rule.src_port_end < u16::MAX {
            events
                .entry(rule.src_port_end + 1)
                .or_default()
                .push((order(rule), false));
        }
    }
    let mut active = BTreeSet::new();
    let mut result = None;
    for changes in events.into_values() {
        for (key, add) in changes {
            if add {
                active.insert(key);
            } else {
                active.remove(&key);
            }
        }
        let allowed = active.first().is_none_or(|(_, allow, _)| *allow);
        if result.replace(allowed).is_some_and(|previous| previous != allowed) {
            return None;
        }
    }
    result
}

fn protocol(proto: PacketProto) -> Option<u8> {
    match proto {
        PacketProto::Any => None,
        PacketProto::Tcp => Some(6),
        PacketProto::Udp => Some(17),
        PacketProto::Icmp => Some(1),
        PacketProto::Icmpv6 => Some(58),
        PacketProto::Other(number) => Some(number),
    }
}

struct Packet {
    src: NodeId,
    dst: NodeId,
    source: IpAddr,
    destination: IpAddr,
    protocol: u8,
    ports: Option<(u16, u16)>,
}

impl Packet {
    fn parse(src: NodeId, dst: NodeId, bytes: &[u8]) -> Option<Self> {
        let packet = PacketView::parse(bytes).ok()?;
        let transport = packet.acl_transport()?;
        Some(Self {
            src,
            dst,
            source: packet.source(),
            destination: packet.destination(),
            protocol: transport.protocol(),
            ports: transport.ports(),
        })
    }

    fn matches(&self, rule: &PacketFilterRule) -> bool {
        let port_matches = |start, end, port| (start == 0 && end == 0) || (start..=end).contains(&port);
        let ports_match = match self.ports {
            Some((src, dst)) => {
                port_matches(rule.src_port_start, rule.src_port_end, src)
                    && port_matches(rule.dst_port_start, rule.dst_port_end, dst)
            }
            None => rule.src_port_start == 0 && rule.dst_port_start == 0,
        };
        ports_match
            && protocol(rule.proto).is_none_or(|proto| proto == self.protocol)
            && addr_matches(rule.src, self.src, self.source)
            && addr_matches(rule.dst, self.dst, self.destination)
    }
}

fn decision(rule: Option<&PacketFilterRule>) -> Access {
    match rule.map(|rule| rule.effect) {
        Some(Effect::Allow) => Access::Allow,
        Some(Effect::Deny) => Access::Deny,
        None => Access::Absent,
    }
}

type Group = (Option<NodeId>, Option<NodeId>, Option<u8>);
type Order = (u16, bool, RuleId);

fn group(rule: &PacketFilterRule) -> Group {
    let node = |addr| match addr {
        PacketAddrMatch::Node(id) => Some(id),
        PacketAddrMatch::Any | PacketAddrMatch::Cidr(..) => None,
    };
    (node(rule.src), node(rule.dst), protocol(rule.proto))
}

/// 优先级数值越小越靠前，同级拒绝在允许之前。规则 ID 区分同级同效果的条目。
fn order(rule: &PacketFilterRule) -> Order {
    (rule.priority, rule.effect == Effect::Allow, rule.rule)
}

/// 仅索引未删除的规则。CIDR 放在对应方向的通配组，匹配时再核对地址和端口。
#[derive(Clone, Default)]
pub(super) struct Index {
    groups: BTreeMap<Group, BTreeMap<Order, PacketFilterRule>>,
    expiry: BTreeSet<(u64, RuleId)>,
}

impl Index {
    pub(super) fn insert(&mut self, rule: &PacketFilterRule) {
        self.groups
            .entry(group(rule))
            .or_default()
            .insert(order(rule), rule.clone());
        self.expiry.insert((rule.valid_until, rule.rule));
    }

    pub(super) fn remove(&mut self, rule: &PacketFilterRule) {
        let key = group(rule);
        if let Some(rules) = self.groups.get_mut(&key) {
            rules.remove(&order(rule));
            if rules.is_empty() {
                self.groups.remove(&key);
            }
        }
        self.expiry.remove(&(rule.valid_until, rule.rule));
    }

    pub(super) fn active(&self, at: u64) -> bool {
        self.expiry.last().is_some_and(|(until, _)| at < *until)
    }

    pub(super) fn evaluate(&self, src: NodeId, dst: NodeId, bytes: &[u8], at: u64) -> Access {
        let Some(packet) = Packet::parse(src, dst, bytes) else {
            return Access::Deny;
        };
        // 每个维度只可能命中精确值或通配。各组有序，只需比较每组首个命中项。
        let mut best = None;
        for source in [Some(src), None] {
            for destination in [Some(dst), None] {
                for proto in [Some(packet.protocol), None] {
                    let Some(rules) = self.groups.get(&(source, destination, proto)) else {
                        continue;
                    };
                    for (key, rule) in rules {
                        if best.is_some_and(|current| *key >= order(current)) {
                            break;
                        }
                        if at < rule.valid_until && packet.matches(rule) {
                            best = Some(rule);
                            break;
                        }
                    }
                }
            }
        }
        decision(best)
    }
}
