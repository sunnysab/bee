//! Generate declaration pages from the confirmed governance view.
use super::{BAD, wire};
use crate::management_rpc::{
    AclRuleRecord, AddressClaimRecord, CommitDto, ConnectivityPolicyRecord, EXPORT_CHUNK_BYTES, FirewallRuleRecord,
    MemberRecord, Method, NetworkExportChunk, NodeAclRuleRecord, PacketAclRuleRecord, PoolRecord,
};
use bee_control_protocol::proto as p;
use bee_core::{
    Result,
    management::{OpId, PacketFilterRule, RealmId, RuleView, State},
};
use bee_local_config::network_config;

pub(super) enum Items {
    Commits(Vec<p::CommitDto>),
    Members(Vec<p::MemberRecord>),
    Rules(Vec<p::AclRuleRecord>),
    Pools(Vec<p::PoolRecord>),
    Claims(Vec<p::AddressClaimRecord>),
    ConnectivityPolicies(Vec<p::ConnectivityPolicyRecord>),
    Dns(Vec<p::DnsRecord>),
    FirewallRules(Vec<p::FirewallRuleRecord>),
    NetworkExport(Vec<p::NetworkExportChunk>),
}

struct Window {
    start: usize,
    limit: usize,
}
impl Window {
    fn encode<T, U>(
        &self,
        rows: impl IntoIterator<Item = T>,
        render: impl FnMut(T) -> Result<U>,
    ) -> Result<(Vec<U>, bool)> {
        let mut rows = rows.into_iter().skip(self.start);
        let items = rows.by_ref().take(self.limit).map(render).collect::<Result<Vec<_>>>()?;
        Ok((items, rows.next().is_some()))
    }
}

enum Rule<'a> {
    Node(RuleView),
    Packet(&'a PacketFilterRule, OpId),
}
fn rule_value(entry: Rule<'_>) -> Result<p::AclRuleRecord> {
    wire(match entry {
        Rule::Node(rule) => AclRuleRecord::Node(NodeAclRuleRecord {
            rule: rule.rule,
            subject: rule.subject,
            resource: rule.resource,
            effect: rule.effect,
            valid_until: rule.valid_until,
            op: rule.op,
        }),
        Rule::Packet(rule, op) => AclRuleRecord::Packet(PacketAclRuleRecord { rule: rule.clone(), op }),
    })
}

/// Skip earlier rows before converting and read one extra row to detect continuation.
pub(super) fn page(
    method: Method,
    state: &State,
    realm: Option<RealmId>,
    start: usize,
    limit: usize,
) -> Result<(Items, bool)> {
    let page = Window { start, limit };
    macro_rules! rows {
        ($variant:ident, $rows:expr, $render:expr) => {{
            let (items, more) = page.encode($rows, $render)?;
            Ok((Items::$variant(items), more))
        }};
    }
    match method {
        Method::ManagementCommits => rows!(Commits, state.retained_commits(), |commit| wire(CommitDto::try_from(
            commit.clone()
        )?)),
        Method::MembersList => rows!(Members, state.configured_members(), |member| wire(MemberRecord::from(
            member
        ))),
        Method::AclRules => {
            let nodes = state.iter_rules().map(Rule::Node);
            let packets = state.configured_packet_acls().map(|(rule, op)| Rule::Packet(rule, op));
            rows!(Rules, nodes.chain(packets), rule_value)
        }
        Method::IpamPools => rows!(Pools, state.iter_pools(), |pool| wire(PoolRecord::from(pool))),
        Method::IpamClaims => rows!(Claims, state.iter_claims(), |claim| wire(AddressClaimRecord::from(
            claim
        ))),
        Method::ManagementConnectivityPolicies => rows!(
            ConnectivityPolicies,
            state.configured_connectivity_policies(),
            |policy| wire(ConnectivityPolicyRecord::from(policy))
        ),
        Method::ManagementDns => {
            use p::dns_record::Kind;
            let domain = state.dns_domain().map(|name| {
                Kind::Domain(p::DnsDomainRecord {
                    name: Some(name.to_owned()),
                })
            });
            let nodes = state.node_names().iter().map(|(&node, name)| {
                Kind::Node(p::DnsNodeRecord {
                    node: Some(node.to_vec()),
                    name: Some(name.to_owned()),
                })
            });
            let services = state.service_names().iter().map(|(&service, name)| {
                Kind::Service(p::DnsServiceRecord {
                    service: Some(service.to_vec()),
                    name: Some(name.to_owned()),
                })
            });
            let aliases = state.dns_alias_records().map(|(name, target)| {
                Kind::Alias(p::DnsAliasRecord {
                    name: Some(name.to_owned()),
                    target: target.map(str::to_owned),
                })
            });
            rows!(
                Dns,
                domain.into_iter().chain(nodes).chain(services).chain(aliases),
                |kind| Ok(p::DnsRecord { kind: Some(kind) })
            )
        }
        Method::ManagementFirewallRules => {
            rows!(FirewallRules, state.configured_all_firewall_rules(), |(rule, op)| wire(
                FirewallRuleRecord { rule: rule.clone(), op }
            ))
        }
        Method::NetworkExport => {
            let text = network_config::export_network_toml(state, state.network(), state.epoch(), realm)?;
            let mut remaining = text.as_str();
            let chunks = std::iter::from_fn(|| {
                if remaining.is_empty() {
                    return None;
                }
                let end = remaining.floor_char_boundary(EXPORT_CHUNK_BYTES);
                let (chunk, rest) = remaining.split_at(end);
                remaining = rest;
                Some(chunk)
            });
            rows!(NetworkExport, chunks, |chunk: &str| wire(NetworkExportChunk {
                toml: chunk.to_owned()
            }))
        }
        _ => Err(BAD),
    }
}
