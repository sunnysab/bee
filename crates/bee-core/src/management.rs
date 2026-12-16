//! governance objects: signed proposals, root-sealed commits and the single
//! root-confirmed chain per (Network, Epoch).
//!
//! Nothing here writes a file, sends a message or installs a route. A decoded [`Op`] is
//! only a proposal; a [`Commit`] is `COMMITTED` once [`State::accept`] verified and kept
//! it. Configuration, administrators and full members are long lived by default
//! (`expires == u64::MAX`); there is no freshness heartbeat and an offline root only
//! stops new governance writes.

mod codec;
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
use crate::{NetworkId, NodeId};
use std::net::IpAddr;

pub use state::{Salvage, State};

pub type OpId = [u8; 32];
pub type CommitId = [u8; 32];
/// 地址声明的标识符。动态声明由签名内容派生，静态预留由治理操作指定。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct AddressClaimId([u8; 32]);

impl AddressClaimId {
    /// 全零值不标识任何地址声明。
    pub const fn new(bytes: [u8; 32]) -> Option<Self> {
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] != 0 {
                return Some(Self(bytes));
            }
            index += 1;
        }
        None
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl AsRef<[u8]> for AddressClaimId {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Display for AddressClaimId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl std::str::FromStr for AddressClaimId {
    type Err = crate::Error;
    fn from_str(value: &str) -> crate::Result<Self> {
        let bad = || crate::Error::Invalid("MANAGEMENT_BAD_CLAIM_ID");
        if value.len() != 64
            || !value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(bad());
        }
        let mut bytes = [0; 32];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).map_err(|_| bad())?;
        }
        Self::new(bytes).ok_or(crate::Error::Invalid("MANAGEMENT_ZERO_CLAIM"))
    }
}

/// 访问控制中的授权对象标识符，用于成员资源、服务和访客策略。
pub type ResourceId = [u8; 16];
pub type RealmId = [u8; 16];
pub type PoolId = [u8; 16];
pub type RuleId = [u8; 16];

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

/// Decode ceiling for one `GOVL` image. It is deliberately *not* the write gate: a write is
/// refused by encoded size (`State::capacity`). This bound only has to sit above every image
/// the gate can produce, so it can never fire first.
///
/// The smallest legal commit is `2 + 118 + 175 + 1 = 296` bytes, so an 8 MiB image holds at
/// most `(8 MiB - 61) / 296 = 28_339` of them. The material budget cannot bind tighter than
/// that: its per-op rows are `40 (commit id) + 40 (op) + 40 (author seq) = 120` bytes, and a
/// fact row is at least `98 + 1 = 99`, so the heaviest legal op costs `219` material bytes
/// against 4 MiB, which still fits `> 19_000`. A measured chain of 74-byte ops closes on the
/// material budget at 14_363 ops, well under this ceiling.
pub const MAX_COMMITS: usize = 28_339;
pub const MAX_AUTHORS: usize = 128;
pub const MAX_CAPABILITIES: usize = 512;
pub use crate::membership::{MAX_MEMBER_SLOTS, MAX_MEMBERS};
pub const MAX_RULES: usize = 1024;
pub const MAX_PACKET_RULES: usize = 256;
pub const MAX_FIREWALL_RULES: usize = 256;
pub const MAX_POOLS: usize = 16;
pub const MAX_CLAIMS: usize = 1024;
pub const MAX_GUEST_POLICIES: usize = 64;
/// One connectivity policy per node, never more nodes than members.
pub const MAX_CONNECTIVITY_POLICIES: usize = MAX_MEMBERS;
/// Directed path-policy keys, including deletion history retained for CAS.
pub const MAX_PATH_POLICIES: usize = 1024;
pub const MAX_REVOCATIONS: usize = 512;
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
/// The only permission bits that exist; a mask must be a non-empty subset of this.
pub const PERMISSIONS: u16 = 0x7f;

/// BLAKE3(`mesh-principal-v1\0` || Ed25519 public key). Never a `NodeId`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrincipalId(pub [u8; 32]);

/// ACL resource for an authenticated destination node, never derived from an IP address.
pub fn node_resource(node: &NodeId) -> ResourceId {
    let mut hash = blake3::Hasher::new();
    hash.update(b"mesh-node-resource-v1\0");
    hash.update(node);
    hash.finalize().as_bytes()[..16]
        .try_into()
        .expect("fixed resource size")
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

/// 固定长度的治理操作编码。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    GrantCapability(GrantCapability),
    RevokeCapability(RevokeCapability),
    AddMember(AddMember),
    RemoveMember(RemoveMember),
    PutAclRule(PutAclRule),
    RemoveAclRule(RemoveAclRule),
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

/// Bounded public diagnostic: an error code and a public hash, never secret material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: &'static str,
    pub subject: [u8; 32],
}

/// Byte-budget consumption of one state, from the counters the write gate decides on.
///
/// `material_used` is the gate's estimate: it counts one fact row per op ever committed, so
/// it can over-state (never under-state) after an upsert replaced a subject. `image_used` is
/// exact. The limits are the encoded budgets, not a derived op count.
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
    /// A bounded table, named for operators (`members`, `pools`, `path_policies`, ...).
    Table(&'static str),
    /// Restored from disk; the short diagnostic cannot recover the finer cause.
    Unknown,
}
