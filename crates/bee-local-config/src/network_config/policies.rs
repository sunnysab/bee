//! 有版本的路径、防火墙和跨网声明。只编解码管理员可编辑的治理字段。
use super::*;
use bee_core::{
    firewall::Direction,
    network_config::PolicySet,
    path_policy::{Enforcement, PathFamily, RoutePolicy},
    routing::CidrPrefix,
};
fn prefix(c: Cidr) -> Result<CidrPrefix> {
    CidrPrefix::new(c.address(), c.prefix_len())
}
fn interval(first: u16, last: u16) -> Item {
    let mut a = toml_edit::Array::new();
    a.push(i64::from(first));
    a.push(i64::from(last));
    value(a)
}
fn protocol(s: &str) -> Result<u8> {
    use bee_core::network_config::PacketProtocolName;
    PacketProtocolName::parse_name(s)
        .map(PacketProtocolName::number)
        .ok_or(BAD)
}
fn protocol_name(p: u8) -> Result<&'static str> {
    Ok(match p {
        0 => "any",
        6 => "tcp",
        17 => "udp",
        1 => "icmp",
        58 => "icmpv6",
        _ => return Err(BAD),
    })
}
fn selector(s: &str) -> Result<PeeringMemberSelector> {
    use PeeringMemberSelector::*;
    let parsed = match s.split_once(':') {
        Some(("member", id)) => Fixed(bee_core::encoding::decode_mixed(id).ok_or(BAD)?),
        Some(("guest", "any")) => GuestAny,
        Some(("guest", id)) => Guest(bee_core::encoding::decode_mixed(id).ok_or(BAD)?),
        Some((scope @ ("current" | "future"), group)) => Dynamic {
            group: if group == "all" {
                None
            } else {
                Some(decimal(group).ok_or(BAD)?)
            },
            include_future: scope == "future",
        },
        _ => return Err(BAD),
    };
    parsed.validate()?;
    Ok(parsed)
}
fn selector_name(s: PeeringMemberSelector) -> String {
    use PeeringMemberSelector::*;
    match s {
        Fixed(n) => format!("member:{}", hex(&n)),
        Guest(n) => format!("guest:{}", hex(&n)),
        GuestAny => "guest:any".into(),
        Dynamic { group, include_future } => format!(
            "{}:{}",
            if include_future { "future" } else { "current" },
            group.map_or_else(|| "all".to_owned(), |g| g.to_string())
        ),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawPutPathPolicy {
    node: Hex<32>,
    peer: Hex<32>,
    enforcement: String,
    route: String,
    family: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawFirewallRule {
    context: Hex<32>,
    rule: Identifier<RuleId>,
    priority: u16,
    init_direction: String,
    src: Cidr,
    dst: Cidr,
    protocol: String,
    src_ports: [u16; 2],
    dst_ports: [u16; 2],
    icmp_type: u8,
    icmp_code: u8,
    effect: String,
    valid_until: Term,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawPeeringRelation {
    remote_network: Hex<6>,
    remote_root: Hex<32>,
    generation: Unsigned,
    not_before: Unsigned,
    expires: Term,
    enabled: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawPeeringDiscoveryPolicy {
    relation: Hex<32>,
    version: Unsigned,
    visibility: String,
    audience: String,
    targets: String,
    fields: u8,
    valid_until: Term,
    enabled: bool,
    dht: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawPeeringAccessRule {
    rule: Identifier<RuleId>,
    relation: Hex<32>,
    direction: String,
    effect: String,
    subject: String,
    target: String,
    source: Option<Cidr>,
    destination: Option<Cidr>,
    protocol: String,
    source_ports: [u16; 2],
    destination_ports: [u16; 2],
    version: Unsigned,
    valid_until: Term,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawPeeringRelayPolicy {
    relation: Hex<32>,
    role: String,
    version: Unsigned,
    members: String,
    providers: String,
    max_circuits: u16,
    max_pending: u16,
    max_queued_bytes: u32,
    max_bytes_per_sec: u32,
    valid_until: Term,
    enabled: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawPeeringResourcesPolicy {
    relation: Hex<32>,
    version: Unsigned,
    access_forward: bool,
    relay_forward: bool,
    max_sessions: u16,
    max_circuits: u16,
    max_pending: u16,
    max_queued_bytes: u32,
    max_bytes_per_sec: u32,
    valid_until: Term,
    enabled: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RemovedAccess {
    rule: Identifier<RuleId>,
    relation: Hex<32>,
    version: Unsigned,
}
pub(super) fn decode(raw: &mut RawNetwork) -> Result<PolicySet> {
    let mut set = PolicySet::default();
    set.root = raw.governance_root.take().map(|v| v.0);
    for (name, op) in std::mem::take(&mut raw.policy_versions) {
        set.versions.insert(name, OpId::from_bytes(op.0));
    }
    for r in std::mem::take(&mut raw.removed_access) {
        let relation = PeeringRelationId::from_bytes(r.relation.0)?;
        if r.version.0 == 0
            || set.access_operation(r.rule.0).is_none()
            || set.removed_access.insert(r.rule.0, (relation, r.version.0)).is_some()
        {
            return Err(BAD);
        }
    }
    for r in std::mem::take(&mut raw.path_policies) {
        set.insert(Action::PutPathPolicy(PutPathPolicy {
            expected_op: OpId::NONE,
            node: r.node.0,
            peer: r.peer.0,
            enforcement: match r.enforcement.as_str() {
                "advisory" => Enforcement::Advisory,
                "guarded" => Enforcement::Guarded,
                _ => return Err(BAD),
            },
            route: match r.route.as_str() {
                "prefer_direct" => RoutePolicy::PreferDirect,
                "prefer_relay" => RoutePolicy::PreferRelay,
                "direct_only" => RoutePolicy::DirectOnly,
                "relay_only" => RoutePolicy::RelayOnly,
                _ => return Err(BAD),
            },
            family: match r.family.as_str() {
                "any" => PathFamily::Any,
                "ipv4only" => PathFamily::Ipv4Only,
                "ipv6only" => PathFamily::Ipv6Only,
                _ => return Err(BAD),
            },
        }))?;
    }
    for r in std::mem::take(&mut raw.firewall) {
        set.insert(Action::PutFirewallRule(PutFirewallRule {
            expected_op: OpId::NONE,
            rule: FirewallRule {
                context: r.context.0,
                rule: r.rule.0,
                priority: r.priority,
                init_direction: match r.init_direction.as_str() {
                    "local_to_remote" => Direction::LocalToRemote,
                    "remote_to_local" => Direction::RemoteToLocal,
                    _ => return Err(BAD),
                },
                src: prefix(r.src)?,
                dst: prefix(r.dst)?,
                protocol: protocol(&r.protocol)?,
                src_ports: r.src_ports.into(),
                dst_ports: r.dst_ports.into(),
                icmp_type: r.icmp_type,
                icmp_code: r.icmp_code,
                effect: match r.effect.as_str() {
                    "allow" => Effect::Allow,
                    "deny" => Effect::Deny,
                    _ => return Err(BAD),
                },
                valid_until: r.valid_until.0,
            },
        }))?;
    }
    for r in std::mem::take(&mut raw.peering_relations) {
        set.insert(Action::PutPeeringRelation(PeeringRelation {
            expected_op: OpId::NONE,
            remote_network: r.remote_network.0,
            remote_root: r.remote_root.0,
            generation: r.generation.0,
            not_before: r.not_before.0,
            expires: r.expires.0,
            enabled: r.enabled,
        }))?;
    }
    for r in std::mem::take(&mut raw.peering_discovery) {
        set.insert(Action::PutPeeringDiscovery(PeeringDiscoveryPolicy {
            expected_op: OpId::NONE,
            relation: PeeringRelationId::from_bytes(r.relation.0)?,
            version: r.version.0,
            visibility: match r.visibility.as_str() {
                "on_demand" => DiscoveryVisibility::OnDemand,
                "list_allowed" => DiscoveryVisibility::ListAllowed,
                "shared_directory" => DiscoveryVisibility::SharedDirectory,
                _ => return Err(BAD),
            },
            audience: selector(&r.audience)?,
            targets: selector(&r.targets)?,
            fields: r.fields,
            valid_until: r.valid_until.0,
            enabled: r.enabled,
            dht: match r.dht.as_str() {
                "off" => DhtMode::Off,
                "lookup" => DhtMode::Lookup,
                "announce" => DhtMode::Announce,
                _ => return Err(BAD),
            },
        }))?;
    }
    for r in std::mem::take(&mut raw.peering_access) {
        set.insert(Action::PutPeeringAccessRule(PeeringAccessRule {
            expected_op: OpId::NONE,
            rule: r.rule.0,
            relation: PeeringRelationId::from_bytes(r.relation.0)?,
            direction: match r.direction.as_str() {
                "local_to_remote" => AccessDirection::LocalToRemote,
                "remote_to_local" => AccessDirection::RemoteToLocal,
                _ => return Err(BAD),
            },
            effect: match r.effect.as_str() {
                "allow" => Effect::Allow,
                "deny" => Effect::Deny,
                _ => return Err(BAD),
            },
            subject: selector(&r.subject)?,
            target: selector(&r.target)?,
            source: r.source.map(prefix).transpose()?,
            destination: r.destination.map(prefix).transpose()?,
            protocol: protocol(&r.protocol)?,
            source_ports: PortRange::new(r.source_ports[0], r.source_ports[1])?,
            destination_ports: PortRange::new(r.destination_ports[0], r.destination_ports[1])?,
            version: r.version.0,
            valid_until: r.valid_until.0,
        }))?;
    }
    for r in std::mem::take(&mut raw.peering_relay) {
        set.insert(Action::PutPeeringRelayPolicy(PeeringRelayPolicy {
            expected_op: OpId::NONE,
            relation: PeeringRelationId::from_bytes(r.relation.0)?,
            role: match r.role.as_str() {
                "borrow" => RelayPolicyRole::Borrow,
                "provide" => RelayPolicyRole::Provide,
                _ => return Err(BAD),
            },
            version: r.version.0,
            members: selector(&r.members)?,
            providers: selector(&r.providers)?,
            max_circuits: r.max_circuits,
            max_pending: r.max_pending,
            max_queued_bytes: r.max_queued_bytes,
            max_bytes_per_sec: r.max_bytes_per_sec,
            valid_until: r.valid_until.0,
            enabled: r.enabled,
        }))?;
    }
    for r in std::mem::take(&mut raw.peering_resources) {
        set.insert(Action::PutPeeringResources(PeeringResourcesPolicy {
            expected_op: OpId::NONE,
            relation: PeeringRelationId::from_bytes(r.relation.0)?,
            version: r.version.0,
            access_forward: r.access_forward,
            relay_forward: r.relay_forward,
            max_sessions: r.max_sessions,
            max_circuits: r.max_circuits,
            max_pending: r.max_pending,
            max_queued_bytes: r.max_queued_bytes,
            max_bytes_per_sec: r.max_bytes_per_sec,
            valid_until: r.valid_until.0,
            enabled: r.enabled,
        }))?;
    }
    Ok(set)
}
pub(super) fn export(doc: &mut DocumentMut, set: &PolicySet) -> Result<()> {
    if let Some(root) = set.root {
        doc["governance_root"] = value(hex(&root));
    }
    if !set.versions.is_empty() {
        let mut versions = Table::new();
        for (k, v) in &set.versions {
            versions.insert(k, value(v.to_string()));
        }
        doc["policy_versions"] = Item::Table(versions);
    }
    if !set.removed_access.is_empty() {
        let mut removed = ArrayOfTables::new();
        for (rule, (relation, version)) in &set.removed_access {
            let mut t = Table::new();
            t.insert("rule", value(rule.to_string()));
            t.insert("relation", value(hex(&relation.bytes())));
            t.insert("version", value(version.to_string()));
            removed.push(t);
        }
        doc["removed_access"] = Item::ArrayOfTables(removed);
    }
    let mut sections = BTreeMap::<_, Vec<Table>>::new();
    for action in set.actions() {
        let mut table = Table::new();
        let name = match action {
            Action::PutPathPolicy(p) => {
                table.insert("node", value(hex(&p.node)));
                table.insert("peer", value(hex(&p.peer)));
                table.insert(
                    "enforcement",
                    value(match p.enforcement {
                        Enforcement::Advisory => "advisory",
                        Enforcement::Guarded => "guarded",
                    }),
                );
                table.insert(
                    "route",
                    value(match p.route {
                        RoutePolicy::PreferDirect => "prefer_direct",
                        RoutePolicy::PreferRelay => "prefer_relay",
                        RoutePolicy::DirectOnly => "direct_only",
                        RoutePolicy::RelayOnly => "relay_only",
                    }),
                );
                table.insert(
                    "family",
                    value(match p.family {
                        PathFamily::Any => "any",
                        PathFamily::Ipv4Only => "ipv4only",
                        PathFamily::Ipv6Only => "ipv6only",
                    }),
                );
                "path_policies"
            }
            Action::PutFirewallRule(p) => {
                let p = &p.rule;
                table.insert("context", value(hex(&p.context)));
                table.insert("rule", value(p.rule.to_string()));
                table.insert("priority", value(i64::from(p.priority)));
                table.insert(
                    "init_direction",
                    value(match p.init_direction {
                        Direction::LocalToRemote => "local_to_remote",
                        Direction::RemoteToLocal => "remote_to_local",
                    }),
                );
                table.insert("src", value(p.src.to_string()));
                table.insert("dst", value(p.dst.to_string()));
                table.insert("protocol", value(protocol_name(p.protocol)?));
                table.insert("src_ports", interval(p.src_ports.0, p.src_ports.1));
                table.insert("dst_ports", interval(p.dst_ports.0, p.dst_ports.1));
                table.insert("icmp_type", value(i64::from(p.icmp_type)));
                table.insert("icmp_code", value(i64::from(p.icmp_code)));
                table.insert(
                    "effect",
                    value(match p.effect {
                        Effect::Allow => "allow",
                        Effect::Deny => "deny",
                    }),
                );
                table.insert("valid_until", term(p.valid_until));
                "firewall"
            }
            Action::PutPeeringRelation(p) => {
                table.insert("remote_network", value(hex(&p.remote_network)));
                table.insert("remote_root", value(hex(&p.remote_root)));
                table.insert("generation", unsigned(p.generation));
                table.insert("not_before", unsigned(p.not_before));
                table.insert("expires", term(p.expires));
                table.insert("enabled", value(p.enabled));
                "peering_relations"
            }
            Action::PutPeeringDiscovery(p) => {
                table.insert("relation", value(hex(&p.relation.bytes())));
                table.insert("version", unsigned(p.version));
                table.insert(
                    "visibility",
                    value(match p.visibility {
                        DiscoveryVisibility::OnDemand => "on_demand",
                        DiscoveryVisibility::ListAllowed => "list_allowed",
                        DiscoveryVisibility::SharedDirectory => "shared_directory",
                    }),
                );
                table.insert("audience", value(selector_name(p.audience)));
                table.insert("targets", value(selector_name(p.targets)));
                table.insert("fields", value(i64::from(p.fields)));
                table.insert("valid_until", term(p.valid_until));
                table.insert("enabled", value(p.enabled));
                table.insert(
                    "dht",
                    value(match p.dht {
                        DhtMode::Off => "off",
                        DhtMode::Lookup => "lookup",
                        DhtMode::Announce => "announce",
                    }),
                );
                "peering_discovery"
            }
            Action::PutPeeringAccessRule(p) => {
                table.insert("rule", value(p.rule.to_string()));
                table.insert("relation", value(hex(&p.relation.bytes())));
                table.insert(
                    "direction",
                    value(match p.direction {
                        AccessDirection::LocalToRemote => "local_to_remote",
                        AccessDirection::RemoteToLocal => "remote_to_local",
                    }),
                );
                table.insert(
                    "effect",
                    value(match p.effect {
                        Effect::Allow => "allow",
                        Effect::Deny => "deny",
                    }),
                );
                table.insert("subject", value(selector_name(p.subject)));
                table.insert("target", value(selector_name(p.target)));
                if let Some(v) = p.source {
                    table.insert("source", value(v.to_string()));
                }
                if let Some(v) = p.destination {
                    table.insert("destination", value(v.to_string()));
                }
                table.insert("protocol", value(protocol_name(p.protocol)?));
                table.insert("source_ports", interval(p.source_ports.start, p.source_ports.end));
                table.insert(
                    "destination_ports",
                    interval(p.destination_ports.start, p.destination_ports.end),
                );
                table.insert("version", unsigned(p.version));
                table.insert("valid_until", term(p.valid_until));
                "peering_access"
            }
            Action::PutPeeringRelayPolicy(p) => {
                table.insert("relation", value(hex(&p.relation.bytes())));
                table.insert(
                    "role",
                    value(match p.role {
                        RelayPolicyRole::Borrow => "borrow",
                        RelayPolicyRole::Provide => "provide",
                    }),
                );
                table.insert("version", unsigned(p.version));
                table.insert("members", value(selector_name(p.members)));
                table.insert("providers", value(selector_name(p.providers)));
                table.insert("max_circuits", value(i64::from(p.max_circuits)));
                table.insert("max_pending", value(i64::from(p.max_pending)));
                table.insert("max_queued_bytes", value(i64::from(p.max_queued_bytes)));
                table.insert("max_bytes_per_sec", value(i64::from(p.max_bytes_per_sec)));
                table.insert("valid_until", term(p.valid_until));
                table.insert("enabled", value(p.enabled));
                "peering_relay"
            }
            Action::PutPeeringResources(p) => {
                table.insert("relation", value(hex(&p.relation.bytes())));
                table.insert("version", unsigned(p.version));
                table.insert("access_forward", value(p.access_forward));
                table.insert("relay_forward", value(p.relay_forward));
                table.insert("max_sessions", value(i64::from(p.max_sessions)));
                table.insert("max_circuits", value(i64::from(p.max_circuits)));
                table.insert("max_pending", value(i64::from(p.max_pending)));
                table.insert("max_queued_bytes", value(i64::from(p.max_queued_bytes)));
                table.insert("max_bytes_per_sec", value(i64::from(p.max_bytes_per_sec)));
                table.insert("valid_until", term(p.valid_until));
                table.insert("enabled", value(p.enabled));
                "peering_resources"
            }
            _ => return Err(BAD),
        };
        sections.entry(name).or_default().push(table);
    }
    for (key, rows) in sections {
        section(doc, key, "仅本侧治理声明，不替代对端授权。", rows)?;
    }
    Ok(())
}
