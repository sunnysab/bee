//! 有版本的路径、防火墙和跨网声明。只编解码管理员可编辑的治理字段。
use super::*;
use bee_core::{
    firewall::Direction,
    network_config::{PolicyScope, PolicySet},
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
#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum RawScope {
    Mode(String),
    Selected(Vec<Hex<32>>),
}

fn scopes<'a>(
    raw: &mut RawNetwork,
    set: &mut PolicySet,
    clear: &mut std::collections::BTreeSet<&'static str>,
    source: &impl Fn(&str) -> &'a Source,
) -> Checked<()> {
    // 转成按规则键排序的策略集之前，检查显式范围并保留源文件的行序。
    fn section<T>(rows: &[T], id: impl Fn(&T) -> [u8; 32]) -> Vec<[u8; 32]> {
        rows.iter().map(id).collect()
    }
    for (name, scope, ids) in [
        (
            "firewall",
            raw.firewall_scope.take(),
            section(&raw.firewall, |r| r.context.0),
        ),
        (
            "peering_access",
            raw.peering_access_scope.take(),
            section(&raw.peering_access, |r| r.relation.0),
        ),
        (
            "peering_discovery",
            raw.peering_discovery_scope.take(),
            section(&raw.peering_discovery, |r| r.relation.0),
        ),
        (
            "peering_resources",
            raw.peering_resources_scope.take(),
            section(&raw.peering_resources, |r| r.relation.0),
        ),
        (
            "peering_relay",
            raw.peering_relay_scope.take(),
            section(&raw.peering_relay, |r| r.relation.0),
        ),
        ("peering_relations", raw.peering_relations_scope.take(), Vec::new()),
    ] {
        let doc = source(name);
        let invalid = |reason| {
            let key = format!("{name}_scope");
            doc.error(
                if doc.doc.contains_key(&key) { &key } else { name },
                reason,
                Error::Invalid("NETWORK_CONFIG_POLICY_SCOPE"),
            )
        };
        let empty = clear.remove(name);
        let present = if name == "peering_relations" {
            !raw.peering_relations.is_empty()
        } else {
            !ids.is_empty()
        };
        if !empty && !present {
            if scope.is_some() {
                return Err(invalid("scope requires the corresponding policy section"));
            }
            continue;
        }
        let complete = match scope {
            Some(RawScope::Mode(mode)) if mode == "all" => PolicyScope::All,
            Some(RawScope::Mode(mode)) if mode == "incremental" && !empty => continue,
            Some(RawScope::Selected(selected)) => {
                if name == "peering_relations" {
                    return Err(invalid("expected all or incremental for nonempty relations"));
                }
                let count = selected.len();
                let selected: std::collections::BTreeSet<_> = selected.into_iter().map(|id| id.0).collect();
                if selected.is_empty() || selected.len() != count {
                    return Err(invalid("expected a nonempty list of unique scope identifiers"));
                }
                if let Some(i) = ids.iter().position(|id| !selected.contains(id)) {
                    let field = if name == "firewall" { "context" } else { "relation" };
                    return Err(doc.row(
                        name,
                        i,
                        field,
                        "policy entry is outside the declared scope",
                        Error::Invalid("NETWORK_CONFIG_POLICY_SCOPE"),
                    ));
                }
                PolicyScope::Selected(selected)
            }
            None if !empty => match name {
                "firewall" | "peering_access" => PolicyScope::Selected(ids.into_iter().collect()),
                _ => continue,
            },
            _ => {
                return Err(invalid(
                    "expected all, a nonempty scope list, or incremental for nonempty entries",
                ));
            }
        };
        set.complete.insert(name, complete);
    }
    Ok(())
}

fn policy_reason(e: &Error) -> &'static str {
    match e {
        Error::Invalid("NETWORK_CONFIG_DUPLICATE_POLICY") => "duplicate policy",
        _ => "invalid policy combination",
    }
}

pub(super) fn decode<'a>(
    raw: &mut RawNetwork,
    source: &impl Fn(&str) -> &'a Source,
    clear: &mut std::collections::BTreeSet<&'static str>,
) -> Checked<PolicySet> {
    let mut set = PolicySet::default();
    scopes(raw, &mut set, clear, source)?;
    set.root = raw.governance_root.take().map(|v| v.0);
    set.declaration_versions = raw.declaration_versions;
    for (name, op) in std::mem::take(&mut raw.policy_versions) {
        set.versions.insert(name, OpId::from_bytes(op.0));
    }
    for (i, r) in std::mem::take(&mut raw.removed_access).into_iter().enumerate() {
        let fail = |field: &str, reason, cause| source("removed_access").row("removed_access", i, field, reason, cause);
        let relation =
            PeeringRelationId::from_bytes(r.relation.0).map_err(|e| fail("relation", "invalid relation", e))?;
        if r.version.0 == 0
            || set.access_operation(r.rule.0).is_none()
            || set.removed_access.insert(r.rule.0, (relation, r.version.0)).is_some()
        {
            return Err(fail(
                "rule",
                "expected a unique removal with nonzero version and known operation",
                BAD,
            ));
        }
    }
    for (i, r) in std::mem::take(&mut raw.path_policies).into_iter().enumerate() {
        let fail = |field: &str, reason, cause| source("path_policies").row("path_policies", i, field, reason, cause);
        set.insert(Action::PutPathPolicy(PutPathPolicy {
            expected_op: OpId::NONE,
            node: r.node.0,
            peer: r.peer.0,
            enforcement: match r.enforcement.as_str() {
                "advisory" => Enforcement::Advisory,
                "guarded" => Enforcement::Guarded,
                _ => return Err(fail("enforcement", "expected advisory or guarded", BAD)),
            },
            route: match r.route.as_str() {
                "prefer_direct" => RoutePolicy::PreferDirect,
                "prefer_relay" => RoutePolicy::PreferRelay,
                "direct_only" => RoutePolicy::DirectOnly,
                "relay_only" => RoutePolicy::RelayOnly,
                _ => {
                    return Err(fail(
                        "route",
                        "expected prefer_direct or prefer_relay or direct_only or relay_only",
                        BAD,
                    ));
                }
            },
            family: match r.family.as_str() {
                "any" => PathFamily::Any,
                "ipv4only" => PathFamily::Ipv4Only,
                "ipv6only" => PathFamily::Ipv6Only,
                _ => return Err(fail("family", "expected any or ipv4only or ipv6only", BAD)),
            },
        }))
        .map_err(|e| fail("", policy_reason(&e), e))?;
    }
    for (i, r) in std::mem::take(&mut raw.firewall).into_iter().enumerate() {
        let fail = |field: &str, reason, cause| source("firewall").row("firewall", i, field, reason, cause);
        set.insert(Action::PutFirewallRule(PutFirewallRule {
            expected_op: OpId::NONE,
            rule: FirewallRule {
                context: r.context.0,
                rule: r.rule.0,
                priority: r.priority,
                init_direction: match r.init_direction.as_str() {
                    "local_to_remote" => Direction::LocalToRemote,
                    "remote_to_local" => Direction::RemoteToLocal,
                    _ => {
                        return Err(fail(
                            "init_direction",
                            "expected local_to_remote or remote_to_local",
                            BAD,
                        ));
                    }
                },
                src: prefix(r.src).map_err(|e| fail("src", "invalid prefix", e))?,
                dst: prefix(r.dst).map_err(|e| fail("dst", "invalid prefix", e))?,
                protocol: protocol(&r.protocol).map_err(|e| fail("protocol", "invalid protocol", e))?,
                src_ports: r.src_ports.into(),
                dst_ports: r.dst_ports.into(),
                icmp_type: r.icmp_type,
                icmp_code: r.icmp_code,
                effect: match r.effect.as_str() {
                    "allow" => Effect::Allow,
                    "deny" => Effect::Deny,
                    _ => return Err(fail("effect", "expected allow or deny", BAD)),
                },
                valid_until: r.valid_until.0,
            },
        }))
        .map_err(|e| fail("", policy_reason(&e), e))?;
    }
    for (i, r) in std::mem::take(&mut raw.peering_relations).into_iter().enumerate() {
        let fail =
            |field: &str, reason, cause| source("peering_relations").row("peering_relations", i, field, reason, cause);
        set.insert(Action::PutPeeringRelation(PeeringRelation {
            expected_op: OpId::NONE,
            remote_network: r.remote_network.0,
            remote_root: r.remote_root.0,
            generation: r.generation.0,
            not_before: r.not_before.0,
            expires: r.expires.0,
            enabled: r.enabled,
        }))
        .map_err(|e| fail("", policy_reason(&e), e))?;
    }
    for (i, r) in std::mem::take(&mut raw.peering_discovery).into_iter().enumerate() {
        let fail =
            |field: &str, reason, cause| source("peering_discovery").row("peering_discovery", i, field, reason, cause);
        set.insert(Action::PutPeeringDiscovery(PeeringDiscoveryPolicy {
            expected_op: OpId::NONE,
            relation: PeeringRelationId::from_bytes(r.relation.0)
                .map_err(|e| fail("relation", "invalid relation", e))?,
            version: r.version.0,
            visibility: match r.visibility.as_str() {
                "on_demand" => DiscoveryVisibility::OnDemand,
                "list_allowed" => DiscoveryVisibility::ListAllowed,
                "shared_directory" => DiscoveryVisibility::SharedDirectory,
                _ => {
                    return Err(fail(
                        "visibility",
                        "expected on_demand or list_allowed or shared_directory",
                        BAD,
                    ));
                }
            },
            audience: selector(&r.audience).map_err(|e| fail("audience", "invalid selector", e))?,
            targets: selector(&r.targets).map_err(|e| fail("targets", "invalid selector", e))?,
            fields: r.fields,
            valid_until: r.valid_until.0,
            enabled: r.enabled,
            dht: match r.dht.as_str() {
                "off" => DhtMode::Off,
                "lookup" => DhtMode::Lookup,
                "announce" => DhtMode::Announce,
                _ => return Err(fail("dht", "expected off or lookup or announce", BAD)),
            },
        }))
        .map_err(|e| fail("", policy_reason(&e), e))?;
    }
    for (i, r) in std::mem::take(&mut raw.peering_access).into_iter().enumerate() {
        let fail = |field: &str, reason, cause| source("peering_access").row("peering_access", i, field, reason, cause);
        set.insert(Action::PutPeeringAccessRule(PeeringAccessRule {
            expected_op: OpId::NONE,
            rule: r.rule.0,
            relation: PeeringRelationId::from_bytes(r.relation.0)
                .map_err(|e| fail("relation", "invalid relation", e))?,
            direction: match r.direction.as_str() {
                "local_to_remote" => AccessDirection::LocalToRemote,
                "remote_to_local" => AccessDirection::RemoteToLocal,
                _ => return Err(fail("direction", "expected local_to_remote or remote_to_local", BAD)),
            },
            effect: match r.effect.as_str() {
                "allow" => Effect::Allow,
                "deny" => Effect::Deny,
                _ => return Err(fail("effect", "expected allow or deny", BAD)),
            },
            subject: selector(&r.subject).map_err(|e| fail("subject", "invalid selector", e))?,
            target: selector(&r.target).map_err(|e| fail("target", "invalid selector", e))?,
            source: r
                .source
                .map(prefix)
                .transpose()
                .map_err(|e| fail("", "invalid prefix", e))?,
            destination: r
                .destination
                .map(prefix)
                .transpose()
                .map_err(|e| fail("", "invalid prefix", e))?,
            protocol: protocol(&r.protocol).map_err(|e| fail("protocol", "invalid protocol", e))?,
            source_ports: PortRange::new(r.source_ports[0], r.source_ports[1])
                .map_err(|e| fail("source_ports", "invalid port interval", e))?,
            destination_ports: PortRange::new(r.destination_ports[0], r.destination_ports[1])
                .map_err(|e| fail("destination_ports", "invalid port interval", e))?,
            version: r.version.0,
            valid_until: r.valid_until.0,
        }))
        .map_err(|e| fail("", policy_reason(&e), e))?;
    }
    for (i, r) in std::mem::take(&mut raw.peering_relay).into_iter().enumerate() {
        let fail = |field: &str, reason, cause| source("peering_relay").row("peering_relay", i, field, reason, cause);
        set.insert(Action::PutPeeringRelayPolicy(PeeringRelayPolicy {
            expected_op: OpId::NONE,
            relation: PeeringRelationId::from_bytes(r.relation.0)
                .map_err(|e| fail("relation", "invalid relation", e))?,
            role: match r.role.as_str() {
                "borrow" => RelayPolicyRole::Borrow,
                "provide" => RelayPolicyRole::Provide,
                _ => return Err(fail("role", "expected borrow or provide", BAD)),
            },
            version: r.version.0,
            members: selector(&r.members).map_err(|e| fail("members", "invalid selector", e))?,
            providers: selector(&r.providers).map_err(|e| fail("providers", "invalid selector", e))?,
            max_circuits: r.max_circuits,
            max_pending: r.max_pending,
            max_queued_bytes: r.max_queued_bytes,
            max_bytes_per_sec: r.max_bytes_per_sec,
            valid_until: r.valid_until.0,
            enabled: r.enabled,
        }))
        .map_err(|e| fail("", policy_reason(&e), e))?;
    }
    for (i, r) in std::mem::take(&mut raw.peering_resources).into_iter().enumerate() {
        let fail =
            |field: &str, reason, cause| source("peering_resources").row("peering_resources", i, field, reason, cause);
        set.insert(Action::PutPeeringResources(PeeringResourcesPolicy {
            expected_op: OpId::NONE,
            relation: PeeringRelationId::from_bytes(r.relation.0)
                .map_err(|e| fail("relation", "invalid relation", e))?,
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
        }))
        .map_err(|e| fail("", policy_reason(&e), e))?;
    }
    Ok(set)
}
pub(super) fn export(doc: &mut DocumentMut, set: &PolicySet) -> Result<()> {
    if let Some(root) = set.root {
        doc["governance_root"] = value(hex(&root));
    }
    if set.declaration_versions {
        doc["declaration_versions"] = value(true);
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
    sections.insert("path_policies", Vec::new());
    for name in [
        "firewall",
        "peering_access",
        "peering_discovery",
        "peering_resources",
        "peering_relay",
        "peering_relations",
    ] {
        sections.insert(name, Vec::new());
        doc[&format!("{name}_scope")] = value("all");
    }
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
