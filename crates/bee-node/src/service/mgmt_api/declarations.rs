//! 根据已确认治理视图生成管理响应。游标与响应大小由分派器统一处理。
use super::{BAD, encode, member_value};
use crate::management_rpc::{
    AclRuleRecord, AddressClaimRecord, CommitDto, ConnectivityPolicyRecord, EXPORT_CHUNK_BYTES,
    FirewallRuleRecord, Method, NetworkExportChunk, NodeAclRuleRecord, PacketAclRuleRecord,
    PoolRecord,
};
use bee_core::{
    Result,
    management::{OpId, PacketFilterRule, RealmId, RuleView, State},
};
use bee_local_config::network_config;
use serde_json::Value;

struct Window {
    start: usize,
    limit: usize,
}
impl Window {
    fn encode<T>(
        &self,
        rows: impl IntoIterator<Item = T>,
        render: impl FnMut(T) -> Result<Value>,
    ) -> Result<(Vec<Value>, bool)> {
        let mut rows = rows.into_iter().skip(self.start);
        let items = rows
            .by_ref()
            .take(self.limit)
            .map(render)
            .collect::<Result<Vec<_>>>()?;
        Ok((items, rows.next().is_some()))
    }
}
#[derive(serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum DnsRecord<'a> {
    Domain {
        name: &'a str,
    },
    Node {
        node: crate::management_rpc::Hex<32>,
        name: &'a str,
    },
    Service {
        service: crate::management_rpc::Hex<16>,
        name: &'a str,
    },
    Alias {
        name: &'a str,
        target: Option<&'a str>,
    },
}

enum Rule<'a> {
    Node(RuleView),
    Packet(&'a PacketFilterRule, OpId),
}

fn rule_value(entry: Rule<'_>) -> Result<Value> {
    match entry {
        Rule::Node(rule) => encode(AclRuleRecord::Node(NodeAclRuleRecord {
            rule: rule.rule,
            subject: rule.subject,
            resource: rule.resource,
            effect: rule.effect,
            valid_until: rule.valid_until,
            op: rule.op,
        })),
        Rule::Packet(rule, op) => encode(AclRuleRecord::Packet(PacketAclRuleRecord {
            rule: rule.clone(),
            op,
        })),
    }
}

/// 先跳过前页，再编码当前页。多读一行判断后续是否还有数据，不为它构造 JSON。
pub(super) fn page(
    method: Method,
    state: &State,
    realm: Option<RealmId>,
    start: usize,
    limit: usize,
) -> Result<(Vec<Value>, bool)> {
    let page = Window { start, limit };
    match method {
        Method::ManagementCommits => page.encode(state.retained_commits(), |commit| {
            encode(CommitDto::try_from(commit.clone())?)
        }),
        Method::MembersList => page.encode(state.configured_members(), member_value),
        Method::AclRules => {
            let nodes = state.iter_rules().map(Rule::Node);
            let packets = state
                .configured_packet_acls()
                .map(|(rule, op)| Rule::Packet(rule, op));
            page.encode(nodes.chain(packets), rule_value)
        }
        Method::IpamPools => page.encode(state.iter_pools(), |pool| encode(PoolRecord::from(pool))),
        Method::IpamClaims => page.encode(state.iter_claims(), |claim| {
            encode(AddressClaimRecord::from(claim))
        }),
        Method::ManagementConnectivityPolicies => page
            .encode(state.configured_connectivity_policies(), |policy| {
                encode(ConnectivityPolicyRecord::from(policy))
            }),
        Method::ManagementDns => {
            let domain = state.dns_domain().map(|name| DnsRecord::Domain { name });
            let nodes = state
                .node_names()
                .iter()
                .map(|(&node, name)| DnsRecord::Node {
                    node: node.into(),
                    name,
                });
            let services =
                state
                    .service_names()
                    .iter()
                    .map(|(&service, name)| DnsRecord::Service {
                        service: service.into(),
                        name,
                    });
            let aliases = state
                .dns_alias_records()
                .map(|(name, target)| DnsRecord::Alias { name, target });
            page.encode(
                domain
                    .into_iter()
                    .chain(nodes)
                    .chain(services)
                    .chain(aliases),
                encode,
            )
        }
        Method::ManagementFirewallRules => {
            page.encode(state.configured_all_firewall_rules(), |(rule, op)| {
                encode(FirewallRuleRecord {
                    rule: rule.clone(),
                    op,
                })
            })
        }
        Method::NetworkExport => {
            let text =
                network_config::export_network_toml(state, state.network(), state.epoch(), realm)?;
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
            page.encode(chunks, |chunk| {
                encode(NetworkExportChunk {
                    toml: chunk.to_owned(),
                })
            })
        }
        _ => Err(BAD),
    }
}
