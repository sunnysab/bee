//! 按发起方向、地址族、协议和目标端口整理规则。回包沿用连接的发起方向。
use super::{Conntrack, Direction, Effect, FirewallRule, Flow};
use std::{collections::HashSet, sync::Arc, time::Instant};

type Group = ([u8; 32], Direction, bool, u8, Option<u16>);

fn group(rule: &FirewallRule) -> Group {
    let (start, end) = rule.dst_ports;
    let port = (start != 0 && start == end).then_some(start);
    (
        rule.context,
        rule.init_direction,
        rule.src.addr().is_ipv4(),
        rule.protocol,
        port,
    )
}

fn order(rule: &FirewallRule) -> (u16, bool, crate::management::RuleId) {
    (rule.priority, rule.effect == Effect::Allow, rule.rule)
}

/// 视图更新时构造一次。任一规则无效时拒绝整个对应上下文。
pub struct RuleSet {
    pub(crate) entries: Arc<[FirewallRule]>,
    invalid: HashSet<[u8; 32]>,
}

impl FromIterator<FirewallRule> for RuleSet {
    fn from_iter<T: IntoIterator<Item = FirewallRule>>(iter: T) -> Self {
        let mut entries: Vec<_> = iter.into_iter().collect();
        let invalid = entries
            .iter()
            .filter(|r| !r.is_valid())
            .map(|r| r.context)
            .collect();
        entries.sort_by_key(|r| (group(r), order(r)));
        Self {
            entries: entries.into(),
            invalid,
        }
    }
}

impl RuleSet {
    pub(super) fn valid(&self, scope: [u8; 32]) -> bool {
        !self.invalid.contains(&scope)
    }

    pub(super) fn select_member(
        &self,
        table: &Conntrack,
        mut flow: Flow,
        now: Instant,
    ) -> Option<(&FirewallRule, Option<Instant>)> {
        flow.direction = Direction::LocalToRemote;
        self.select(table, flow, now)
    }

    pub(super) fn valid_member(&self, scope: [u8; 32]) -> bool {
        // 构造时按 (context, direction, …) 排序，只需检查该上下文的最后一个方向。
        let end = self.entries.partition_point(|rule| rule.context <= scope);
        self.valid(scope)
            && self.entries[..end].last().is_none_or(|rule| {
                rule.context != scope || rule.init_direction == Direction::LocalToRemote
            })
    }

    pub(super) fn select(
        &self,
        table: &Conntrack,
        flow: Flow,
        now: Instant,
    ) -> Option<(&FirewallRule, Option<Instant>)> {
        let first = |port| {
            let key = (
                flow.context,
                flow.direction,
                flow.source.is_ipv4(),
                flow.protocol,
                port,
            );
            let start = self.entries.partition_point(|r| group(r) < key);
            self.entries[start..]
                .iter()
                .take_while(|r| group(r) == key)
                .filter(|r| r.matches(flow))
                .find_map(|rule| {
                    let cutoff = table.rule_cutoff(rule);
                    cutoff.is_none_or(|end| now < end).then_some((rule, cutoff))
                })
        };
        // 端口范围和任意端口同组。精确端口与范围之间仍按优先级和拒绝优先判定。
        let exact = flow.ports().and_then(|(_, dst)| first(Some(dst)));
        exact
            .into_iter()
            .chain(first(None))
            .min_by_key(|(r, _)| order(r))
    }
}
