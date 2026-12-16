//! 根据已确认治理视图生成管理响应。游标与响应大小由分派器统一处理。
use super::{BAD, INTERNAL, encode, member_value};
use crate::{
    management_rpc::{
        ActionDto, AddressClaimKindName, CommitDto, DhtModeName, EXPORT_CHUNK_BYTES, EffectName,
        FirewallRuleRecord, Method, PoolKindName, hex,
    },
};
use bee_core::{
    Result,
    management::{Action, OpId, PacketFilterRule, RealmId, RuleView, State},
};
use bee_local_config::network_config;
use serde_json::{Value, json};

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
enum Rule<'a> {
    Node(RuleView),
    Packet(&'a PacketFilterRule, OpId),
}

fn rule_value(entry: Rule<'_>) -> Result<Value> {
    match entry {
        Rule::Node(rule) => Ok(json!({
            "kind": "node",
            "rule": rule.rule.to_string(),
            "subject": hex(&rule.subject),
            "resource": rule.resource.to_string(),
            "effect": EffectName::from(rule.effect),
            "valid_until": rule.valid_until.to_string(),
            "op": rule.op.to_string(),
        })),
        Rule::Packet(rule, op) => {
            let mut row = encode(ActionDto::from(Action::PutPacketAclRule(rule.clone())))?;
            row.as_object_mut().ok_or(INTERNAL)?.remove("type");
            row["kind"] = json!("packet");
            row["op"] = json!(op.to_string());
            Ok(row)
        }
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
        Method::MembersList => page.encode(state.configured_members(), |member| {
            member_value(member)
        }),
        Method::AclRules => {
            let nodes = state.iter_rules().map(Rule::Node);
            let packets = state
                .configured_packet_acls()
                .map(|(rule, op)| Rule::Packet(rule, op));
            page.encode(nodes.chain(packets), rule_value)
        }
        Method::IpamPools => page.encode(state.iter_pools(), |p| {
            Ok(json!({
                "pool": p.pool.to_string(),
                "realm": p.realm.to_string(),
                "address": p.address,
                "prefix_len": p.prefix_len,
                "kind": PoolKindName::from(p.kind),
                "lease_secs": p.lease_secs,
                "op": p.op.to_string(),
            }))
        }),
        Method::IpamClaims => page.encode(state.iter_claims(), |c| {
            Ok(json!({
                "claim": c.claim.to_string(),
                "realm": c.realm.to_string(),
                "pool": c.pool.to_string(),
                "node": hex(&c.node),
                "address": c.address,
                "kind": AddressClaimKindName::from(c.kind),
                "generation": c.generation.to_string(),
                "valid_until": c.valid_until.to_string(),
                "op": c.op.to_string(),
            }))
        }),
        Method::ManagementConnectivityPolicies => {
            page.encode(state.configured_connectivity_policies(), |p| {
                Ok(json!({
                    "node": hex(&p.node),
                    "mapping_allow": p.mapping_allow,
                    "dht_allow": DhtModeName::from(p.dht_allow),
                    "op": p.op.to_string(),
                }))
            })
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
            page.encode(chunks, |chunk| Ok(json!({"toml":chunk})))
        }
        _ => Err(BAD),
    }
}
