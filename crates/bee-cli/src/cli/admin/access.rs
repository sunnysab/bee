//! 跨网访问只描述本地授权；对端管理员独立批准另一侧。
use super::peering_policy::{Target, Version, ports, prefix, selector};
use bee_core::{management as g, routing::CidrPrefix};
use clap::Args;

fn protocol(text: &str) -> Result<u8, &'static str> {
    use bee_core::network_config::PacketProtocolName;
    PacketProtocolName::parse_name(text)
        .or_else(|| PacketProtocolName::from_number(text.parse().ok()?))
        .map(PacketProtocolName::number)
        .ok_or("协议须为 any、icmp、tcp、udp 或 icmpv6")
}
fn direction(text: &str) -> Result<g::AccessDirection, &'static str> {
    match text {
        "local-to-remote" => Ok(g::AccessDirection::LocalToRemote),
        "remote-to-local" => Ok(g::AccessDirection::RemoteToLocal),
        _ => Err("须为 local-to-remote 或 remote-to-local"),
    }
}
fn effect(text: &str) -> Result<g::Effect, &'static str> {
    match text {
        "allow" => Ok(g::Effect::Allow),
        "deny" => Ok(g::Effect::Deny),
        _ => Err("须为 allow 或 deny"),
    }
}
#[derive(Args)]
pub(super) struct Remove {
    #[command(flatten)]
    pub target: Target,
    #[arg(long)]
    pub rule: g::RuleId,
}

#[derive(Args)]
pub(super) struct Put {
    #[command(flatten)]
    pub policy: Version,
    #[arg(long)]
    pub rule: g::RuleId,
    /// local-to-remote 由本网发起，remote-to-local 由对端发起。
    #[arg(long,value_parser=direction,value_name="local-to-remote|remote-to-local")]
    direction: g::AccessDirection,
    #[arg(long,value_parser=effect,value_name="allow|deny")]
    effect: g::Effect,
    /// 连接发起方；all 和 group 默认仅当前成员，附加 :future 包括未来成员。
    #[arg(long,value_parser=selector,value_name="node:HEX|group:N[:future]|all[:future]|guest:HEX|guest:*")]
    subject: g::PeeringMemberSelector,
    /// 连接接收方；选择器语法同 --subject。
    #[arg(long,value_parser=selector,value_name="SELECTOR")]
    target: g::PeeringMemberSelector,
    #[arg(long,value_parser=prefix,value_name="CIDR")]
    source: Option<CidrPrefix>,
    #[arg(long,value_parser=prefix,value_name="CIDR")]
    destination: Option<CidrPrefix>,
    #[arg(long,value_parser=protocol,value_name="any|icmp|tcp|udp|icmpv6")]
    protocol: u8,
    #[arg(long,value_parser=ports,value_name="PORT|START-END")]
    source_ports: Option<g::PortRange>,
    #[arg(long,value_parser=ports,value_name="PORT|START-END")]
    destination_ports: Option<g::PortRange>,
}
impl Put {
    pub(super) fn validate(&self) -> super::Result<()> {
        if !matches!(self.protocol, 6 | 17) && (self.source_ports.is_some() || self.destination_ports.is_some()) {
            return Err(super::CliError::bad_arguments("PEERING_PORTS_REQUIRE_TCP_OR_UDP"));
        }
        if let (Some(src), Some(dst)) = (self.source, self.destination)
            && src.addr().is_ipv4() != dst.addr().is_ipv4()
        {
            return Err(super::CliError::bad_arguments("PEERING_ADDRESS_FAMILY_MISMATCH"));
        }
        Ok(())
    }
    pub(super) fn action(
        &self,
        relation: g::PeeringRelationId,
        expected_op: g::OpId,
        version: u64,
    ) -> super::Result<g::Action> {
        let rule = g::PeeringAccessRule {
            relation,
            expected_op,
            version,
            rule: self.rule,
            direction: self.direction,
            effect: self.effect,
            subject: self.subject,
            target: self.target,
            source: self.source,
            destination: self.destination,
            protocol: self.protocol,
            source_ports: self.source_ports.unwrap_or(g::PortRange::ANY),
            destination_ports: self.destination_ports.unwrap_or(g::PortRange::ANY),
            valid_until: self.policy.expires,
        };
        rule.validate()
            .map_err(|_| super::CliError::bad_arguments("INVALID_PEERING_ACCESS_RULE"))?;
        Ok(g::Action::PutPeeringAccessRule(rule))
    }
}
