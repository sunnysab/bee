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

mod optional_identifier_text {
    use super::*;

    pub fn serialize<T: std::fmt::Display, S: serde::Serializer>(
        value: &Option<T>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        match value {
            Some(value) => serializer.collect_str(value),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, T, D>(deserializer: D) -> std::result::Result<Option<T>, D::Error>
    where
        T: std::str::FromStr<Err = Error>,
        D: serde::Deserializer<'de>,
    {
        Option::<String>::deserialize(deserializer)?
            .map(|value| value.parse().map_err(de::Error::custom))
            .transpose()
    }
}

mod scope_text {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        value: &Scope,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        ScopeDto::from(*value).serialize(serializer)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Scope, D::Error> {
        Ok(ScopeDto::deserialize(deserializer)?.into())
    }
}

mod effect_text {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        value: &Effect,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        EffectName::from(*value).serialize(serializer)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Effect, D::Error> {
        Ok(EffectName::deserialize(deserializer)?.into())
    }
}

mod principal_text {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        value: &PrincipalId,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        Hex(value.0).serialize(serializer)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<PrincipalId, D::Error> {
        Ok(PrincipalId(Hex::deserialize(deserializer)?.0))
    }
}

mod pool_kind_text {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        value: &PoolKind,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        PoolKindName::from(*value).serialize(serializer)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<PoolKind, D::Error> {
        Ok(PoolKindName::deserialize(deserializer)?.into())
    }
}

mod claim_kind_text {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        value: &AddressClaimKind,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        AddressClaimKindName::from(*value).serialize(serializer)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<AddressClaimKind, D::Error> {
        Ok(AddressClaimKindName::deserialize(deserializer)?.into())
    }
}

mod dht_mode_text {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        value: &DhtMode,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        DhtModeName::from(*value).serialize(serializer)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<DhtMode, D::Error> {
        Ok(DhtModeName::deserialize(deserializer)?.into())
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

/// One committed operation row as returned by `management.commits`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitRecord {
    pub commit: Commit,
}

impl Serialize for CommitRecord {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        CommitDto::try_from(self.commit.clone())
            .map_err(<S::Error as serde::ser::Error>::custom)?
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CommitRecord {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        Commit::try_from(CommitDto::deserialize(deserializer)?)
            .map(|commit| Self { commit })
            .map_err(de::Error::custom)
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

/// Complete `management.head` payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceHead {
    #[serde(with = "decimal_text")]
    pub seq: u64,
    #[serde(with = "identifier_text")]
    pub commit_id: CommitId,
    #[serde(with = "hex_bytes")]
    pub network: NetworkId,
    #[serde(with = "decimal_text")]
    pub epoch: u64,
    #[serde(with = "hex_bytes")]
    pub governance_public: [u8; 32],
    #[serde(with = "optional_identifier_text")]
    pub realm: Option<RealmId>,
    #[serde(with = "hex_bytes")]
    pub digest: [u8; 32],
    pub ready: bool,
    pub local_root: bool,
    #[serde(default, with = "optional_decimal_text")]
    pub next_author_seq: Option<u64>,
}

/// One capability grant visible to the authenticated administrator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityGrant {
    #[serde(with = "identifier_text")]
    pub grant: OpId,
    pub mask: u16,
    #[serde(with = "scope_text")]
    pub scope: Scope,
    #[serde(with = "decimal_text")]
    pub not_before: u64,
    #[serde(with = "decimal_text")]
    pub expires: u64,
    #[serde(with = "optional_identifier_text")]
    pub revoked_by: Option<OpId>,
    pub active: bool,
}

/// Complete `management.self` payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementSelf {
    #[serde(with = "hex_bytes")]
    pub public: [u8; 32],
    #[serde(with = "principal_text")]
    pub principal: PrincipalId,
    pub root: bool,
    pub local_root: bool,
    #[serde(with = "decimal_text")]
    pub next_author_seq: u64,
    pub grants: Vec<CapabilityGrant>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    Committed,
    Queued,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationCommit {
    #[serde(with = "decimal_text")]
    pub seq: u64,
    #[serde(with = "identifier_text")]
    pub commit_id: CommitId,
}

/// Result of `management.op_status` and `management.wait_commit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationStatus {
    #[serde(with = "identifier_text")]
    pub op_id: OpId,
    pub state: OperationState,
    pub committed: bool,
    pub commit: Option<OperationCommit>,
    pub materialized: bool,
    pub business_materialized: bool,
    pub head: GovernanceHead,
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

/// One configured IP address pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolRecord {
    #[serde(with = "identifier_text")]
    pub pool: PoolId,
    #[serde(with = "identifier_text")]
    pub realm: RealmId,
    pub address: IpAddr,
    pub prefix_len: u8,
    #[serde(with = "pool_kind_text")]
    pub kind: PoolKind,
    pub lease_secs: u32,
    #[serde(with = "identifier_text")]
    pub op: OpId,
}

impl From<PoolView> for PoolRecord {
    fn from(view: PoolView) -> Self {
        Self {
            pool: view.pool,
            realm: view.realm,
            address: view.address,
            prefix_len: view.prefix_len,
            kind: view.kind,
            lease_secs: view.lease_secs,
            op: view.op,
        }
    }
}

/// One committed address claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressClaimRecord {
    #[serde(with = "identifier_text")]
    pub claim: AddressClaimId,
    #[serde(with = "identifier_text")]
    pub realm: RealmId,
    #[serde(with = "identifier_text")]
    pub pool: PoolId,
    #[serde(with = "hex_bytes")]
    pub node: NodeId,
    pub address: IpAddr,
    #[serde(with = "claim_kind_text")]
    pub kind: AddressClaimKind,
    #[serde(with = "decimal_text")]
    pub generation: u64,
    #[serde(with = "decimal_text")]
    pub valid_until: u64,
    #[serde(with = "identifier_text")]
    pub op: OpId,
}

impl From<AddressClaimView> for AddressClaimRecord {
    fn from(view: AddressClaimView) -> Self {
        Self {
            claim: view.claim,
            realm: view.realm,
            pool: view.pool,
            node: view.node,
            address: view.address,
            kind: view.kind,
            generation: view.generation,
            valid_until: view.valid_until,
            op: view.op,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressPhase {
    Unassigned,
    Proposed,
    Tentative,
    Active,
    Conflict,
    Renumbering,
    Released,
    Expired,
}

impl From<bee_core::ipam::Phase> for AddressPhase {
    fn from(phase: bee_core::ipam::Phase) -> Self {
        match phase {
            bee_core::ipam::Phase::Unassigned => Self::Unassigned,
            bee_core::ipam::Phase::Proposed => Self::Proposed,
            bee_core::ipam::Phase::Tentative => Self::Tentative,
            bee_core::ipam::Phase::Active => Self::Active,
            bee_core::ipam::Phase::Conflict => Self::Conflict,
            bee_core::ipam::Phase::Renumbering => Self::Renumbering,
            bee_core::ipam::Phase::Released => Self::Released,
            bee_core::ipam::Phase::Expired => Self::Expired,
        }
    }
}

/// One current IPAM address entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressRecord {
    #[serde(with = "identifier_text")]
    pub claim: AddressClaimId,
    #[serde(with = "hex_bytes")]
    pub node: NodeId,
    #[serde(with = "identifier_text")]
    pub pool: PoolId,
    pub address: IpAddr,
    #[serde(with = "claim_kind_text")]
    pub kind: AddressClaimKind,
    pub phase: AddressPhase,
    #[serde(with = "decimal_text")]
    pub valid_until: u64,
    #[serde(with = "hex_bytes")]
    pub proof: [u8; 32],
}

impl From<bee_core::ipam::Entry> for AddressRecord {
    fn from(entry: bee_core::ipam::Entry) -> Self {
        Self {
            claim: entry.id,
            node: entry.node,
            pool: entry.pool,
            address: entry.address,
            kind: entry.kind,
            phase: entry.phase.into(),
            valid_until: entry.valid_until,
            proof: *entry.authority_proof.as_bytes(),
        }
    }
}

/// One committed connectivity policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectivityPolicyRecord {
    #[serde(with = "hex_bytes")]
    pub node: NodeId,
    pub mapping_allow: bool,
    #[serde(with = "dht_mode_text")]
    pub dht_allow: DhtMode,
    #[serde(with = "identifier_text")]
    pub op: OpId,
}

impl From<ConnectivityPolicyView> for ConnectivityPolicyRecord {
    fn from(view: ConnectivityPolicyView) -> Self {
        Self {
            node: view.node,
            mapping_allow: view.mapping_allow,
            dht_allow: view.dht_allow,
            op: view.op,
        }
    }
}

/// One network-wide capability grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityRecord {
    #[serde(with = "identifier_text")]
    pub grant: OpId,
    #[serde(with = "principal_text")]
    pub subject: PrincipalId,
    pub mask: u16,
    #[serde(with = "scope_text")]
    pub scope: Scope,
    #[serde(with = "decimal_text")]
    pub not_before: u64,
    #[serde(with = "decimal_text")]
    pub expires: u64,
    #[serde(with = "optional_identifier_text")]
    pub revoked_by: Option<OpId>,
    pub active: bool,
}

/// One chunk of the network export TOML document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkExportChunk {
    pub toml: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StunStartState {
    Started,
}

/// Result of `connectivity.stun`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StunStarted {
    pub state: StunStartState,
    pub socket: usize,
    pub server: SocketAddr,
}

/// Result of `services.definition_template`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceDefinitionTemplate {
    #[serde(with = "hex_bytes")]
    pub network: NetworkId,
    #[serde(with = "hex_bytes")]
    pub member_public: [u8; 32],
    pub usage: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceDelegateRecord {
    #[serde(with = "hex_bytes")]
    pub node: NodeId,
    pub port: u16,
}

/// One current service definition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceDefinitionRecord {
    #[serde(with = "hex_bytes")]
    pub object_id: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub service: [u8; 16],
    #[serde(with = "hex_bytes")]
    pub namespace: [u8; 16],
    pub virtual_port: u16,
    pub delegates: Vec<ServiceDelegateRecord>,
}

/// One candidate target for a service.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceCandidateRecord {
    #[serde(with = "hex_bytes")]
    pub node: NodeId,
    pub port: u16,
    #[serde(with = "hex_bytes")]
    pub definition: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub instance: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceLifecycle {
    Started,
    Stopped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyBackendStatus {
    pub addr: SocketAddr,
    pub healthy: bool,
    pub selected: u64,
}

/// Current local proxy status. Runtime counters are present only while running.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyStatus {
    #[serde(with = "hex_bytes")]
    pub service: [u8; 16],
    pub running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejected: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selections: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub healthy: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backends: Option<Vec<ProxyBackendStatus>>,
}

/// Result of `proxy.start` and `proxy.stop`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyStateChange {
    #[serde(with = "hex_bytes")]
    pub service: [u8; 16],
    pub state: ServiceLifecycle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<SocketAddr>,
}

/// Current local exposure status. Runtime counters are present only while running.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExposureStatus {
    #[serde(with = "hex_bytes")]
    pub exposure: [u8; 16],
    #[serde(with = "hex_bytes")]
    pub service: [u8; 16],
    pub running: bool,
    pub listening: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejected: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selections: Option<u64>,
}

/// Result of `exposure.start` and `exposure.stop`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExposureStateChange {
    #[serde(with = "hex_bytes")]
    pub exposure: [u8; 16],
    pub state: ServiceLifecycle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestBindingStatus {
    #[serde(with = "hex_bytes")]
    pub object_id: [u8; 32],
    pub index: usize,
}

/// Current local guest bindings for one service resource.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestStatus {
    #[serde(with = "hex_bytes")]
    pub resource: [u8; 16],
    pub bindings: Vec<GuestBindingStatus>,
}

/// Result of `guest.resource`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestResourceStatus {
    #[serde(with = "hex_bytes")]
    pub resource_id: [u8; 16],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestRevocationTarget {
    Grant,
    Guest,
}

/// One guest grant affecting an exact service resource.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestGrantStatusRecord {
    #[serde(with = "hex_bytes")]
    pub object_id: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub resource: [u8; 16],
    #[serde(with = "decimal_text")]
    pub expires: u64,
    pub expired: bool,
    pub revocation: Option<GuestRevocationTarget>,
    #[serde(with = "optional_hex_bytes")]
    pub revoked_by: Option<[u8; 32]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreparationState {
    Active,
    Pending,
}

/// Result of `guest.prepare_addresses`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestAddressPreparation {
    pub state: PreparationState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigSourceFormat {
    Toml,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigEffectiveState {
    Active,
    Degraded,
    Applying,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigEffective {
    pub durable: bool,
    pub source_changed: bool,
    pub state: ConfigEffectiveState,
}

/// Result of `config.get`. Secret paths are redacted in `config`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSnapshot {
    #[serde(with = "decimal_text")]
    pub generation: u64,
    pub source_format: ConfigSourceFormat,
    pub config: serde_json::Value,
    pub effective: ConfigEffective,
    #[serde(default)]
    pub head: Option<HeadRef>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigChangeClassification {
    Live,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigChange {
    pub field: String,
    pub classification: ConfigChangeClassification,
}

/// Result of `config.validate`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigValidation {
    pub valid: bool,
    pub changes: Vec<ConfigChange>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigReloadState {
    Active,
    Degraded,
    Blocked,
}

/// Result of `config.reload` and `config.reload_status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigReloadStatus {
    pub reload_id: String,
    #[serde(with = "decimal_text")]
    pub generation: u64,
    pub changes: Vec<ConfigChange>,
    pub durable: bool,
    pub state: ConfigReloadState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub effective: ConfigEffective,
}

/// Result of `management.prepare_op`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedOperation {
    pub signing_input_base64: String,
    pub prepare_token: String,
    #[serde(with = "decimal_text")]
    pub expires_at: u64,
}

/// Accepted governance operation that has not committed yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedSubmission {
    #[serde(with = "identifier_text")]
    pub op_id: OpId,
    pub state: OperationState,
    pub committed: bool,
}

/// Result of submitting a governance operation. Duplicate submissions may resolve to the
/// full current operation status while new submissions are only accepted into the queue.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Submission {
    Status(OperationStatus),
    Queued(QueuedSubmission),
}

/// Result of a committed service, guest, or exposure object write.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectCommit {
    #[serde(with = "hex_bytes")]
    pub object_id: [u8; 32],
    pub state: OperationState,
}

/// Result of `connectivity.dht_secret_rotate`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRotation {
    pub state: OperationState,
    pub overlap_ms: u64,
}

pub const AUDIT_WINDOW_LIMIT: usize = 4096;

macro_rules! define_audit_methods {
    ($($variant:ident => $name:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum AuditMethod { $($variant),+ }

        impl AuditMethod {
            pub fn parse(name: &str) -> Option<Self> {
                match name {
                    $($name => Some(Self::$variant),)+
                    _ => None,
                }
            }

            pub fn name(self) -> &'static str {
                match self { $(Self::$variant => $name),+ }
            }

            pub(crate) fn from_rpc(method: Method) -> Option<Self> {
                Self::parse(method.as_str())
            }
        }
    };
}

define_audit_methods! {
    NodeDisconnect => "node.disconnect",
    NodeStop => "node.stop",
    ConnectivityStun => "connectivity.stun",
    ConnectivityDhtSecretRotate => "connectivity.dht_secret_rotate",
    ConnectivityMappingSet => "connectivity.mapping_set",
    ConnectivityDhtSet => "connectivity.dht_set",
    ConnectivitySeedsReplace => "connectivity.seeds_replace",
    NodeBenchStart => "node.bench_start",
    TicketsAdmit => "tickets.admit",
    PeeringTransitIssue => "peering.transit_issue",
    TicketsIssue => "tickets.issue",
    TicketsRevoke => "tickets.revoke",
    RejoinPrepare => "rejoin.prepare",
    RejoinImport => "rejoin.import",
    ManagementSubmitOp => "management.submit_op",
    MembersAdd => "members.add",
    MembersRemove => "members.remove",
    ConfigReload => "config.reload",
    ServicesDefinitionPut => "services.definition_put",
    ServicesInstancePut => "services.instance_put",
    ServicesPolicyPut => "services.policy_put",
    ServicesWithdraw => "services.withdraw",
    GuestGrant => "guest.grant",
    GuestRevoke => "guest.revoke",
    ExposureStart => "exposure.start",
    ExposureStop => "exposure.stop",
    ExposureLease => "exposure.lease",
    ProxyStart => "proxy.start",
    ProxyStop => "proxy.stop",
}

impl Serialize for AuditMethod {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for AuditMethod {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        Self::parse(&name).ok_or_else(|| de::Error::custom("unknown audit method"))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Attempt,
    Succeeded,
    Failed,
    Cancelled,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuditReason {
    InvalidArgument,
    PermissionDenied,
    NotFound,
    Conflict,
    IdempotencyConflict,
    RateLimited,
    ResourceExhausted,
    RequestTooLarge,
    RestartRequired,
    SignerUnavailable,
    ManagementUnavailable,
    MissingDependency,
    StaleVersion,
    ResultUnknown,
    Cancelled,
    Unsupported,
    Internal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditWindow {
    #[serde(default, with = "optional_decimal_text")]
    pub oldest_seq: Option<u64>,
    #[serde(default, with = "optional_decimal_text")]
    pub latest_seq: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    #[serde(with = "decimal_text")]
    pub seq: u64,
    #[serde(with = "decimal_text")]
    pub wall: u64,
    #[serde(with = "principal_text")]
    pub principal: PrincipalId,
    pub method: AuditMethod,
    pub outcome: AuditOutcome,
    #[serde(default, with = "optional_decimal_text")]
    pub attempt: Option<u64>,
    #[serde(default)]
    pub reason: Option<AuditReason>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeStopState {
    Stopped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeStopped {
    pub state: NodeStopState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeDisconnectState {
    Requested,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeDisconnectResponse {
    #[serde(with = "hex_bytes")]
    pub peer: NodeId,
    pub state: NodeDisconnectState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketInspection {
    #[serde(with = "hex_bytes")]
    pub subject: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub network: NetworkId,
    #[serde(with = "decimal_text")]
    pub revision: u64,
    #[serde(with = "decimal_text")]
    pub valid_from: u64,
    #[serde(with = "decimal_text")]
    pub expires: u64,
    pub revoked: bool,
    pub verified: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketAdmissionState {
    AdmittedLocal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketAdmission {
    #[serde(with = "hex_bytes")]
    pub node: NodeId,
    #[serde(with = "decimal_text")]
    pub revision: u64,
    pub state: TicketAdmissionState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketIssueState {
    Issued,
    Revoked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketIssuance {
    pub ticket: String,
    #[serde(with = "hex_bytes")]
    pub ticket_sha256: [u8; 32],
    #[serde(with = "decimal_text")]
    pub revision: u64,
    pub state: TicketIssueState,
}
