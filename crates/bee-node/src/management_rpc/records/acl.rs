use super::*;

/// One configured peering firewall rule and the operation that wrote it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallRuleRecord {
    pub rule: FirewallRule,
    pub op: OpId,
}

#[derive(Serialize, Deserialize)]
struct FirewallRuleRecordWire {
    rule: FirewallRuleDto,
    #[serde(with = "identifier_text")]
    op: OpId,
}

impl Serialize for FirewallRuleRecord {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        FirewallRuleRecordWire {
            rule: self.rule.clone().into(),
            op: self.op,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for FirewallRuleRecord {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let record = FirewallRuleRecordWire::deserialize(deserializer)?;
        Ok(Self {
            rule: record.rule.into(),
            op: record.op,
        })
    }
}

/// One configured node ACL rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeAclRuleRecord {
    #[serde(with = "identifier_text")]
    pub rule: RuleId,
    #[serde(with = "hex_bytes")]
    pub subject: NodeId,
    #[serde(with = "identifier_text")]
    pub resource: ResourceId,
    #[serde(with = "effect_text")]
    pub effect: Effect,
    #[serde(with = "decimal_text")]
    pub valid_until: u64,
    #[serde(with = "identifier_text")]
    pub op: OpId,
}

/// One configured packet ACL rule and the operation that wrote it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacketAclRuleRecord {
    pub rule: PacketFilterRule,
    pub op: OpId,
}

#[derive(Serialize, Deserialize)]
struct PacketAclRuleWire {
    #[serde(with = "identifier_text")]
    rule: RuleId,
    priority: u16,
    src: Selector,
    dst: Selector,
    proto: PacketProtocol,
    src_port_start: u16,
    src_port_end: u16,
    dst_port_start: u16,
    dst_port_end: u16,
    #[serde(with = "effect_text")]
    effect: Effect,
    #[serde(with = "decimal_text")]
    valid_until: u64,
    #[serde(with = "identifier_text")]
    op: OpId,
}

impl Serialize for PacketAclRuleRecord {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        PacketAclRuleWire {
            rule: self.rule.rule,
            priority: self.rule.priority,
            src: Selector(self.rule.src.into()),
            dst: Selector(self.rule.dst.into()),
            proto: self.rule.proto.into(),
            src_port_start: self.rule.src_port_start,
            src_port_end: self.rule.src_port_end,
            dst_port_start: self.rule.dst_port_start,
            dst_port_end: self.rule.dst_port_end,
            effect: self.rule.effect,
            valid_until: self.rule.valid_until,
            op: self.op,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PacketAclRuleRecord {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let wire = PacketAclRuleWire::deserialize(deserializer)?;
        Ok(Self {
            rule: PacketFilterRule {
                rule: wire.rule,
                priority: wire.priority,
                src: wire.src.0.into(),
                dst: wire.dst.0.into(),
                proto: wire.proto.into(),
                src_port_start: wire.src_port_start,
                src_port_end: wire.src_port_end,
                dst_port_start: wire.dst_port_start,
                dst_port_end: wire.dst_port_end,
                effect: wire.effect,
                valid_until: wire.valid_until,
            },
            op: wire.op,
        })
    }
}

/// One row of `acl.rules`; the table mixes node ACL and packet ACL entries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AclRuleRecord {
    Node(NodeAclRuleRecord),
    Packet(PacketAclRuleRecord),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AclVerdict {
    Allow,
    Deny,
    Absent,
}

/// Result of `acl.evaluate`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclEvaluation {
    pub head: HeadRef,
    pub verdict: AclVerdict,
}
