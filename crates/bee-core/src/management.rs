//! governance objects: signed proposals, root-sealed commits and the single
//! root-confirmed chain per (Network, Epoch).
//!
//! Nothing here writes a file, sends a message or installs a route. A decoded [`Op`] is
//! only a proposal; a [`Commit`] is `COMMITTED` once [`State::accept`] verified and kept
//! it. Configuration, administrators and full members are long lived by default
//! (`expires == u64::MAX`); there is no freshness heartbeat and an offline root only
//! stops new governance writes.

mod codec;
mod error;
pub use error::GovernanceError;
mod id;
pub use id::{
    AddressClaimId, CommitId, IdentifierError, OpId, PoolId, RealmId, ResourceId, RuleId,
};
mod packet_acl;
mod peering;
mod peering_observations;
pub use peering::{
    MAX_PEERING_CONTENT, MAX_PEERING_CONTENT_BYTES, PeeringContentStore, peering_content_digest,
};
pub use peering_observations::{
    MAX_PEERING_OBSERVATIONS, MAX_PEERING_OBSERVATIONS_BYTES, PeeringObservationKey,
    PeeringObservationStore, PeeringVersion,
};
#[cfg(test)]
mod packet_acl_governance_tests;
pub use packet_acl::{PacketAddrMatch, PacketFilterRule, PacketProto, evaluate_packet_rules};
#[cfg(test)]
mod connectivity_tests;
mod state;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;

pub use crate::firewall::FirewallRule;
use crate::path_policy::{Enforcement, PathFamily, RoutePolicy};
use crate::{Error, NetworkId, NodeId};
use serde::{Deserialize, Serialize, de};
use std::{fmt, net::IpAddr};

pub use state::{Declarations, State};

/// `u64::MAX` validity: the default for configuration, administrators and members.
pub const PERMANENT: u64 = u64::MAX;
/// Full ConfigOp is 201 fixed bytes plus parents and action; 800 is the frozen hard cap.
pub const MAX_OP: usize = 800;
/// Seal is 118 bytes over the op; 918 is the frozen hard cap.
pub const MAX_COMMIT: usize = 918;
/// Root-signed snapshot: at most 4 MiB of material and a 128-byte signed envelope.
pub const MAX_SNAPSHOT: usize = 4 * 1024 * 1024 + 128;
pub const MAX_PARENTS: usize = 4;
pub const MAX_ACTION: usize = 256;

/// 每次提交永久占用提交指纹、操作序号和作者序号三行。压缩后仍需解码全部历史。
pub const MAX_COMMITS: usize = state::MAX_HISTORY_ROWS;
pub use crate::membership::{MAX_MEMBER_SLOTS, MAX_MEMBERS};
/// 同一纪元内使用过的不同别名数，包括撤销记录。
pub const MAX_DNS_ALIASES: usize = 256;
pub const MAX_DIAGNOSTICS: usize = 64;
pub const MAX_PROOF_DEPTH: usize = 4;

/// Stable permission bits; every other mask bit is rejected.
pub const MANAGE_MEMBERS: u16 = 1;
pub const MANAGE_ACL: u16 = 2;
pub const ALLOCATE_ADDRESSES: u16 = 4;
pub const MANAGE_IP_POOLS: u16 = 8;
pub const PUBLISH_SERVICES: u16 = 16;
pub const MANAGE_PEERING: u16 = 32;
pub const DELEGATE_ADMIN: u16 = 64;
/// 仅允许成员为自己申请动态成员地址，不授予静态预留、释放或访客地址管理能力。
pub const ALLOCATE_OWN_ADDRESS: u16 = 128;
/// The only permission bits that exist; a mask must be a non-empty subset of this.
pub const PERMISSIONS: u16 = 0xff;

/// RPC 与 TOML 共用领域类型的文本表示。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Identifier<T>(pub T);

impl<T: fmt::Display> Serialize for Identifier<T> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

impl<'de, T: std::str::FromStr<Err = Error>> Deserialize<'de> for Identifier<T> {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map(Self)
            .map_err(de::Error::custom)
    }
}

impl<T> From<T> for Identifier<T> {
    fn from(id: T) -> Self {
        Self(id)
    }
}

macro_rules! identifier_conversions {
    ($($id:ty),+) => {$(
        impl From<Identifier<$id>> for $id {
            fn from(id: Identifier<$id>) -> Self { id.0 }
        }
    )+};
}
identifier_conversions!(OpId, AddressClaimId, PoolId, RealmId, ResourceId, RuleId);

/// BLAKE3(`mesh-principal-v1\0` || Ed25519 public key). Never a `NodeId`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrincipalId(pub [u8; 32]);

/// ACL resource for an authenticated destination node, never derived from an IP address.
pub fn node_resource(node: &NodeId) -> ResourceId {
    let mut hash = blake3::Hasher::new();
    hash.update(b"mesh-node-resource-v1\0");
    hash.update(node);
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&hash.finalize().as_bytes()[..16]);
    ResourceId::new(bytes).expect("nonzero node resource digest")
}

pub fn snapshot_id(bytes: &[u8]) -> [u8; 32] {
    let mut hash = blake3::Hasher::new();
    hash.update(b"mesh-config-snapshot-id-v1\0");
    hash.update(bytes);
    *hash.finalize().as_bytes()
}

pub fn principal_id(public: &[u8; 32]) -> PrincipalId {
    let mut hash = blake3::Hasher::new();
    hash.update(b"mesh-principal-v1\0");
    hash.update(public);
    PrincipalId(*hash.finalize().as_bytes())
}

/// Network-wide or one exact 16-byte resource; no wildcard strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Network,
    Resource(ResourceId),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum Effect {
    Allow = 1,
    Deny = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PoolKind {
    Member = 1,
    Guest = 2,
}

/// DHT participation of one policy node; `Off` is the managed default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DhtMode {
    Off = 0,
    Lookup = 1,
    Announce = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AddressClaimKind {
    Static = 1,
    Dynamic = 2,
    Guest = 3,
    Vip = 4,
    Pinned = 5,
}

impl AddressClaimKind {
    /// 根确认的持久地址声明：手工静态预留或运行期自动固定。
    pub fn is_static(self) -> bool {
        matches!(self, Self::Static | Self::Pinned)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantCapability {
    pub subject: PrincipalId,
    pub mask: u16,
    pub scope: Scope,
    pub not_before: u64,
    pub expires: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokeCapability {
    pub grant: OpId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddMember {
    /// 历史签名格式中的组；新的成员声明不得设置。
    pub group: Option<std::num::NonZeroU32>,
    pub node: NodeId,
    pub expires: u64,
    pub relay: bool,
    pub data: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoveMember {
    pub node: NodeId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutAclRule {
    pub rule: RuleId,
    pub subject: NodeId,
    pub resource: ResourceId,
    pub effect: Effect,
    pub valid_until: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoveAclRule {
    pub rule: RuleId,
    /// The exact current version of `rule`; never a fallback to an older version.
    pub expected: OpId,
}

/// A packet-filter rule has the same fields in a proposal and in local policy.
pub type PutPacketAclRule = PacketFilterRule;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovePacketAclRule {
    pub rule: RuleId,
    pub expected: OpId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutFirewallRule {
    pub rule: FirewallRule,
    /// 新键填零；更新或恢复已删除的键填当前版本。
    pub expected_op: OpId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoveFirewallRule {
    pub context: [u8; 32],
    pub rule: RuleId,
    pub expected_op: OpId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetIpPool {
    pub pool: PoolId,
    pub realm: RealmId,
    pub address: IpAddr,
    pub prefix_len: u8,
    pub kind: PoolKind,
    pub lease_secs: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReserveAddress {
    pub claim: AddressClaimId,
    pub realm: RealmId,
    pub pool: PoolId,
    pub node: NodeId,
    pub address: IpAddr,
    pub kind: AddressClaimKind,
    pub generation: u64,
    pub valid_until: u64,
}

/// 各地址域独立物化静态声明。动态声明和旧代记录的实际开销由节点另行核算。
pub fn reservations_fit<'a>(claims: impl IntoIterator<Item = &'a ReserveAddress>) -> bool {
    let mut counts = std::collections::BTreeMap::new();
    for claim in claims {
        if claim.kind.is_static() {
            let count = counts.entry(claim.realm).or_insert(0usize);
            *count += 1;
            if *count > crate::ipam::MAX_STATIC_RESERVATIONS_PER_REALM {
                return false;
            }
        }
    }
    true
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseAddress {
    pub claim: AddressClaimId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetGuestPolicy {
    pub resource: ResourceId,
    pub enabled: bool,
    pub max_lease_secs: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetConnectivityPolicy {
    pub node: NodeId,
    pub mapping_allow: bool,
    pub dht_allow: DhtMode,
}

/// Create or replace one directed path policy using its current operation ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutPathPolicy {
    pub node: NodeId,
    pub peer: NodeId,
    /// Zero only for a previously unseen key; otherwise the latest put or remove.
    pub expected_op: OpId,
    pub enforcement: Enforcement,
    pub route: RoutePolicy,
    pub family: PathFamily,
}

/// Remove the exact current version of a directed path policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovePathPolicy {
    pub node: NodeId,
    pub peer: NodeId,
    pub expected_op: OpId,
}

/// Committed policy for one directed node/peer pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathPolicyEntry {
    pub node: NodeId,
    pub peer: NodeId,
    pub enforcement: Enforcement,
    pub route: RoutePolicy,
    pub family: PathFamily,
    pub op: OpId,
    expected_op: OpId,
    deleted: Option<OpId>,
}

/// 跨网声明的治理批准引用；正文和范围内容由调用方另行保存、验证。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeeringApproval {
    /// 待接入协议层 ImportKey 的规范摘要，包含发布和接收方向。
    pub import_key: [u8; 32],
    pub generation: u64,
    pub version: u64,
    pub digest: [u8; 32],
    pub limits: [u8; 32],
    pub expected_op: OpId,
    /// false 保留撤销事实；重新批准须使用更高版本。
    pub enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeeringApprovalEntry {
    pub approval: PeeringApproval,
    pub op: OpId,
}

/// 允许同一网络的成员借异网指定节点进行加密中继的显式治理授权。
///
/// `relay` 是异网（本侧视角的远端网络）中的中继节点；`nodes` 是获准互相通信并
/// 使用该中继的本网成员集合（在两侧批准中必须一致）。该对象独立于跨网声明、
/// peering 许可、成员中继资格和过境许可，不能被任何一项推导。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeeringRelay {
    pub remote_network: NetworkId,
    pub remote_root: [u8; 32],
    pub relay: NodeId,
    pub nodes: Vec<NodeId>,
    pub valid_until: u64,
    pub expected_op: OpId,
    pub enabled: bool,
}

pub const PEERING_RELAY_MAX_NODES: usize = 4;

impl PeeringRelay {
    /// 两侧分别以本侧网络编号派生同一规范的治理键。
    pub fn key(&self, local_network: NetworkId) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"bee-peering-relay-v1\0");
        h.update(&local_network);
        h.update(&self.remote_network);
        h.update(&self.remote_root);
        h.update(&self.relay);
        *h.finalize().as_bytes()
    }

    pub fn active_at(&self, wall: u64) -> bool {
        self.enabled && (self.valid_until == PERMANENT || wall < self.valid_until)
    }

    pub fn allows(&self, node: &NodeId) -> bool {
        self.nodes.binary_search(node).is_ok()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeeringRelayEntry {
    pub relay: PeeringRelay,
    pub op: OpId,
}

/// 固定长度的治理操作编码。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    GrantCapability(GrantCapability),
    RevokeCapability(RevokeCapability),
    AddMember(AddMember),
    RemoveMember(RemoveMember),
    PutAclRule(PutAclRule),
    RemoveAclRule(RemoveAclRule),
    SetNodeDefault(Effect),
    SetDnsDomain(String),
    SetNodeName {
        node: NodeId,
        name: Option<String>,
    },
    SetServiceName {
        service: [u8; 16],
        name: Option<String>,
    },
    /// 区内短名的 CNAME；空目标表示撤销。
    SetDnsAlias {
        name: String,
        target: Option<String>,
    },
    SetIpPool(SetIpPool),
    ReserveAddress(ReserveAddress),
    ReleaseAddress(ReleaseAddress),
    SetGuestPolicy(SetGuestPolicy),
    SetConnectivityPolicy(SetConnectivityPolicy),
    PutPacketAclRule(PutPacketAclRule),
    RemovePacketAclRule(RemovePacketAclRule),
    PutPathPolicy(PutPathPolicy),
    RemovePathPolicy(RemovePathPolicy),
    PutFirewallRule(PutFirewallRule),
    RemoveFirewallRule(RemoveFirewallRule),
    PeeringApproval(PeeringApproval),
    PeeringRelay(PeeringRelay),
}

/// 治理操作的签名字段，包括网络、纪元、作者序号、有效期、授权证明和父操作。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationClaims {
    pub network: NetworkId,
    pub epoch: u64,
    /// Per-author anti-replay sequence; non-zero. Reuse with another op isolates the author.
    pub author_seq: u64,
    pub issued: u64,
    pub expires: u64,
    /// Root-confirmed GrantCapability that authorizes this op; zero only for the root.
    pub capability_proof: OpId,
    /// Already committed OpIds this op causally depends on; strictly ascending, non-zero.
    pub parents: Vec<OpId>,
}

/// A complete signed proposal. Valid bytes and a valid author signature are not authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Op {
    pub claims: OperationClaims,
    pub author_public: [u8; 32],
    pub action: Action,
    pub signature: [u8; 64],
}

/// A root-sealed commit. Only a contiguous chain of these is `COMMITTED`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Commit {
    pub op: Op,
    pub seq: u64,
    pub previous: CommitId,
    pub committed_at: u64,
    pub signature: [u8; 64],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberView {
    /// 历史组信息；迁移后不参与节点授权。
    pub group: Option<std::num::NonZeroU32>,
    pub node: NodeId,
    pub expires: u64,
    pub relay: bool,
    pub data: bool,
    pub op: OpId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleView {
    pub rule: RuleId,
    pub subject: NodeId,
    pub resource: ResourceId,
    pub effect: Effect,
    pub valid_until: u64,
    pub op: OpId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolView {
    pub pool: PoolId,
    pub realm: RealmId,
    pub address: IpAddr,
    pub prefix_len: u8,
    pub kind: PoolKind,
    pub lease_secs: u32,
    pub op: OpId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressClaimView {
    pub claim: AddressClaimId,
    pub realm: RealmId,
    pub pool: PoolId,
    pub node: NodeId,
    pub address: IpAddr,
    pub kind: AddressClaimKind,
    pub generation: u64,
    pub valid_until: u64,
    pub op: OpId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestPolicyView {
    pub resource: ResourceId,
    pub enabled: bool,
    pub max_lease_secs: u32,
    pub op: OpId,
}

/// Committed connectivity policy of one node; a host intersects it with local opt-in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectivityPolicyView {
    pub node: NodeId,
    pub mapping_allow: bool,
    pub dht_allow: DhtMode,
    pub op: OpId,
}

/// ACL verdict for one exact (subject, resource) pair; Deny always wins over Allow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Absent,
    Allow,
    Deny,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Apply {
    Inserted,
    Duplicate,
}

/// GOVL 镜像中的诊断编号。更细的容量原因只保留在运行时。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DiagnosticKind {
    RootEquivocation = 1,
    AuthorEquivocation = 2,
    Capacity = 3,
}

/// 仅保存诊断类型和公开摘要。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    pub kind: DiagnosticKind,
    pub subject: [u8; 32],
}

/// 写入判定使用的字节数。镜像精确计量，材料从最近的检查点起按新增操作保守估算。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage {
    pub ops: usize,
    pub material_used: usize,
    pub material_limit: usize,
    pub image_used: usize,
    pub image_limit: usize,
}

/// Why a state latched into the unavailable view. `unavailable` alone conflates a root fork,
/// a refused record that could not be retained, and a host that withdrew the plane.
///
/// The `GOVL` image has no version field and no reserved bytes: its flag byte must be `0` or
/// `1`, every count is exact and trailing bytes are rejected. Recording a new reason on disk
/// would therefore make older binaries reject an image they can read today, so only
/// [`Termination`] lives in memory and a restored image is classified from what it does
/// carry (a persisted equivocation diagnostic means a fork; anything else means capacity).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Termination {
    /// Two root-signed records or checkpoints disagree with the committed history.
    Fork,
    /// A valid, authorized record did not fit the encoded budgets or a bounded table.
    Capacity(CapacityKind),
    /// The host withdrew the plane (worker loss or a refused persist) and latched it.
    Disabled,
}

/// What a capacity latch refused. `GOVL` carries only the short diagnostic code, so a
/// restored image reports [`CapacityKind::Unknown`] rather than guessing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapacityKind {
    /// The compacted material payload budget.
    Material,
    /// The encoded image budget.
    Image,
    /// 需要单独限制当前生效规模的表。
    Table(CapacityTable),
    /// Restored from disk; the short diagnostic cannot recover the finer cause.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapacityTable {
    Members,
    Claims,
}

impl CapacityTable {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Members => "members",
            Self::Claims => "claims",
        }
    }
}
