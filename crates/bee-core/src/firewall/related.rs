//! 差错引用只验证已投送流，不创建或刷新状态。
use super::*;

/// `packet` 是调用方已核对来源和方向的原始包引用。
pub fn allows_related(
    table: &mut Conntrack,
    scope: [u8; 32],
    packet: PacketView<'_>,
    direction: Direction,
    rules: &[FirewallRule],
    authorization: Authorization,
    now: Instant,
) -> bool {
    if scope == [0; 32]
        || rules
            .iter()
            .any(|rule| rule.context == scope && !rule.is_valid())
        || table
            .observe_policy(scope, authorization, rules, now)
            .is_err()
    {
        return false;
    }
    let Some(transport) = packet.firewall_transport() else {
        return false;
    };
    let (flow, segment) = Flow::from_packet(scope, direction, packet, transport);
    let (key, entry, _) = table.classify(flow, segment, authorization, now);
    entry.is_some()
        && rules
            .iter()
            .filter(|rule| {
                rule.matches(key) && table.rule_cutoff(rule).is_none_or(|cutoff| now < cutoff)
            })
            .min_by_key(|rule| (rule.priority, rule.effect == Effect::Allow, rule.rule))
            .is_some_and(|rule| rule.effect == Effect::Allow)
}
