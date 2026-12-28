//! 预览只描述本侧治理动作，不把可见性或路由可达当成授权。
use super::*;
fn protocol(p: u8) -> &'static str {
    match p {
        6 => "TCP",
        17 => "UDP",
        1 => "ICMP",
        58 => "ICMPv6",
        _ => "任意协议",
    }
}
fn selector(s: PeeringMemberSelector) -> String {
    match s {
        PeeringMemberSelector::Fixed(n) => format!("成员 {}（不含未来成员）", hex(&n)),
        PeeringMemberSelector::Guest(n) => format!("Guest {}", hex(&n)),
        PeeringMemberSelector::GuestAny => "全部 Guest（含未来 Guest）".into(),
        PeeringMemberSelector::Dynamic { group, include_future } => format!(
            "成员集合 {}（未来成员：{}）",
            group.map_or_else(|| "全部".into(), |g| g.to_string()),
            if include_future { "包括" } else { "不包括" }
        ),
    }
}
fn node(n: &crate::NodeId, c: &NetworkConfig) -> String {
    let id = hex(n);
    c.node_names
        .get(n)
        .map_or_else(|| id.clone(), |name| format!("{name} ({id})"))
}
fn describe_rule(a: &Action, c: &NetworkConfig) -> String {
    match a {
        Action::PutAclRule(p) => {
            let target = c
                .members
                .keys()
                .find(|n| node_resource(n) == p.resource)
                .map_or_else(|| format!("资源 {}", p.resource), |n| node(n, c));
            format!(
                "ACL {} {:?} {} → {}；固定身份，不含未来成员，不自动放行回复",
                p.rule,
                p.effect,
                node(&p.subject, c),
                target
            )
        }
        Action::PutPacketAclRule(r) => {
            let p = PacketAclSpec::from(r);
            let ports = |range: Option<PacketPorts>| match range {
                Some(v) if v.first() == v.last() => format!(" 端口 {}", v.first()),
                Some(v) => format!(" 端口 {}-{}", v.first(), v.last()),
                None => String::new(),
            };
            let effect = match p.effect {
                Effect::Allow => "允许",
                Effect::Deny => "拒绝",
            };
            let proto = match p.proto {
                PacketProtocol::Named(name) => match name {
                    PacketProtocolName::Any => "任意协议",
                    PacketProtocolName::Tcp => "TCP",
                    PacketProtocolName::Udp => "UDP",
                    PacketProtocolName::Icmp => "ICMP",
                    PacketProtocolName::Icmpv6 => "ICMPv6",
                }
                .to_owned(),
                PacketProtocol::Other(n) => format!("协议号 {n}"),
            };
            format!(
                "逐包 {} {effect} {}{} → {}{} {proto}；反向报文独立判定",
                p.rule,
                p.src,
                ports(p.src_ports),
                p.dst,
                ports(p.dst_ports)
            )
        }
        Action::PutFirewallRule(p) => {
            let r = &p.rule;
            format!(
                "防火墙 {} / {} {:?} {:?} {} {:?} → {} {:?} {}；仅已允许连接的匹配回复由连接跟踪放行，不允许据此反向新建",
                hex(&r.context),
                r.rule,
                r.effect,
                r.init_direction,
                r.src,
                r.src_ports,
                r.dst,
                r.dst_ports,
                protocol(r.protocol)
            )
        }
        Action::PutPeeringAccessRule(p) => format!(
            "本侧跨网 {} / {} {:?} {:?} {} {} {}-{} → {} {} {}-{} {}；不替代对端授权，已建立连接的回复不等于反向新建",
            hex(&p.relation.bytes()),
            p.rule,
            p.effect,
            p.direction,
            selector(p.subject),
            p.source.map_or_else(|| "双栈".into(), |v| v.to_string()),
            p.source_ports.start,
            p.source_ports.end,
            selector(p.target),
            p.destination.map_or_else(|| "双栈".into(), |v| v.to_string()),
            p.destination_ports.start,
            p.destination_ports.end,
            protocol(p.protocol)
        ),
        Action::PutPeeringRelation(p) => format!(
            "本侧关系 {} 根 {} 启用={}；禁用影响全部用途",
            hex(&p.remote_network),
            hex(&p.remote_root),
            p.enabled
        ),
        Action::PutPeeringDiscovery(p) => format!(
            "发现 {} {} → {} 启用={}，不授予业务访问",
            hex(&p.relation.bytes()),
            selector(p.audience),
            selector(p.targets),
            p.enabled
        ),
        Action::PutPeeringRelayPolicy(p) => format!(
            "中继 {} {:?} {} → {} 启用={}",
            hex(&p.relation.bytes()),
            p.role,
            selector(p.members),
            selector(p.providers),
            p.enabled
        ),
        Action::PutPeeringResources(p) => format!(
            "连通性 {} 启用={} 访问转发={} 中继转发={}",
            hex(&p.relation.bytes()),
            p.enabled,
            p.access_forward,
            p.relay_forward
        ),
        Action::PutPathPolicy(p) => format!("路径 {} → {} {:?} {:?}", hex(&p.node), hex(&p.peer), p.family, p.route),
        Action::RemovePathPolicy(p) => format!("撤销路径限制 {} → {}", hex(&p.node), hex(&p.peer)),
        Action::ReleaseAddress(p) => format!("释放地址声明 {}", p.claim),
        Action::RemoveMember(p) => format!("移除成员 {}，撤销成员资格", node(&p.node, c)),
        Action::SetGuestPolicy(p) => format!("Guest → 资源 {} 启用={}", p.resource, p.enabled),
        Action::SetConnectivityPolicy(p) => format!(
            "成员 {} 映射={} DHT={:?}",
            node(&p.node, c),
            p.mapping_allow,
            p.dht_allow
        ),
        Action::SetNodeDefault(effect) => format!("节点间默认 {:?}，包括未来成员；显式 ACL 优先", effect),
        Action::AddMember(p) => format!("成员 {} 数据={} 中继={}", node(&p.node, c), p.data, p.relay),
        Action::SetNodeName { node: n, name } => format!("节点 {} 名称 {}", hex(n), name.as_deref().unwrap_or("移除")),
        Action::SetServiceName { service, name } => {
            format!("服务 {} 名称 {}", hex(service), name.as_deref().unwrap_or("移除"))
        }
        Action::SetDnsAlias { name, target } => format!("DNS {name} → {}", target.as_deref().unwrap_or("移除")),
        Action::SetDnsDomain(d) => format!("DNS 域 {d}"),
        Action::SetIpPool(p) => format!("地址池 {} {}/{}", p.pool, p.address, p.prefix_len),
        Action::ReserveAddress(p) => format!("地址预留 {} → {}", node(&p.node, c), p.address),
        Action::SetGuestAddress(p) => format!("Guest 地址 {} → {:?}", p.claim, p.guest_address),
        _ => "撤销原规则，按剩余策略重新判定".into(),
    }
}

pub(super) fn describe(actions: &[Action], desired: &NetworkConfig, current: &NetworkConfig) -> Vec<String> {
    let packets: BTreeMap<_, _> = current.packet_acl.iter().map(|p| (p.rule, p)).collect();
    let mut firewall = BTreeMap::new();
    let mut access = BTreeMap::new();
    for a in current.policies.actions() {
        match a {
            Action::PutFirewallRule(p) => {
                firewall.insert((p.rule.context, p.rule.rule), a);
            }
            Action::PutPeeringAccessRule(p) => {
                access.insert(p.rule, a);
            }
            _ => {}
        }
    }
    actions
        .iter()
        .map(|a| {
            let old = match a {
                Action::RemoveAclRule(r) => current.acl.get(&r.rule).cloned().map(Action::PutAclRule),
                Action::RemovePacketAclRule(r) => packets
                    .get(&r.rule)
                    .map(|p| Action::PutPacketAclRule(PacketFilterRule::from(*p))),
                Action::RemoveFirewallRule(r) => firewall.get(&(r.context, r.rule)).copied().cloned(),
                Action::RemovePeeringAccessRule(r) => access.get(&r.rule).copied().cloned(),
                _ => None,
            };
            if let Some(before) = old {
                format!("移除：{}；按剩余策略重新判定", describe_rule(&before, current))
            } else {
                describe_rule(a, desired)
            }
        })
        .collect()
}
