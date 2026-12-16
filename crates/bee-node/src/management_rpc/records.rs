//! 管理 RPC 的强类型记录。服务端编码与公共客户端解码共用同一份定义。
use super::*;
use crate::status::HeadRef;
use bee_core::firewall::FirewallRule;
use std::num::NonZeroU32;

mod hex_bytes {
    use super::*;

    pub fn serialize<S: serde::Serializer, const N: usize>(
        value: &[u8; N],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        Hex(*value).serialize(serializer)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>, const N: usize>(
        deserializer: D,
    ) -> std::result::Result<[u8; N], D::Error> {
        Ok(Hex::<N>::deserialize(deserializer)?.0)
    }
}

mod optional_hex_bytes {
    use super::*;

    pub fn serialize<S: serde::Serializer, const N: usize>(
        value: &Option<[u8; N]>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        value.map(Hex).serialize(serializer)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>, const N: usize>(
        deserializer: D,
    ) -> std::result::Result<Option<[u8; N]>, D::Error> {
        Ok(Option::<Hex<N>>::deserialize(deserializer)?.map(|value| value.0))
    }
}

mod decimal_text {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        value: &u64,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(value)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<u64, D::Error> {
        Ok(Decimal::deserialize(deserializer)?.0)
    }
}

mod optional_decimal_text {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        value: &Option<u64>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        value.map(Decimal).serialize(serializer)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Option<u64>, D::Error> {
        Ok(Option::<Decimal>::deserialize(deserializer)?.map(|value| value.0))
    }
}

mod identifier_text {
    use super::*;

    pub fn serialize<T: std::fmt::Display, S: serde::Serializer>(
        value: &T,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(value)
    }

    pub fn deserialize<'de, T, D>(deserializer: D) -> std::result::Result<T, D::Error>
    where
        T: std::str::FromStr<Err = Error>,
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(de::Error::custom)
    }
}

/// One configured member as returned by `members.list` and `members.get`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberRecord {
    #[serde(with = "hex_bytes")]
    pub node: NodeId,
    #[serde(with = "identifier_text")]
    pub resource: ResourceId,
    #[serde(with = "optional_hex_bytes")]
    pub principal: Option<[u8; 32]>,
    #[serde(with = "decimal_text")]
    pub expires: u64,
    pub relay: bool,
    pub data: bool,
    pub group: Option<NonZeroU32>,
    #[serde(with = "identifier_text")]
    pub op: OpId,
}

impl From<MemberView> for MemberRecord {
    fn from(member: MemberView) -> Self {
        Self {
            node: member.node,
            resource: bee_core::management::node_resource(&member.node),
            principal: None,
            expires: member.expires,
            relay: member.relay,
            data: member.data,
            group: member.group,
            op: member.op,
        }
    }
}

/// `members.get` result, including the governance head it was read at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberDetail {
    pub head: HeadRef,
    pub member: MemberRecord,
}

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

/// Governance view shared by committed tables and exports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceView {
    #[serde(with = "hex_bytes")]
    pub network: NetworkId,
    #[serde(with = "decimal_text")]
    pub epoch: u64,
    #[serde(with = "decimal_text")]
    pub head_seq: u64,
    #[serde(with = "identifier_text")]
    pub head_id: CommitId,
    #[serde(with = "hex_bytes")]
    pub digest: [u8; 32],
    #[serde(default, with = "optional_decimal_text")]
    pub retained_from: Option<u64>,
}
