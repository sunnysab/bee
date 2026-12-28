//! The single root-confirmed governance chain and its materialized view.
//!
//! One chain per (Network, Epoch): commit `seq` 1 has a zero predecessor, later commits
//! reference the previous `CommitID`, sequence numbers are contiguous and commit time
//! never goes backwards. Every op is validated against *pre-commit* state at its own
//! `committed_at`, so a restored history is never invalidated by the current clock.
//! Nothing here touches files or the network; a caller persists a candidate and only
//! then publishes it.

use super::*;
use crate::identity::Identity;
use crate::{Error, NetworkId, NodeId, Result};
use std::collections::{BTreeMap, BTreeSet};

mod checkpoint;
mod dns;
pub(super) use checkpoint::MAX_HISTORY_ROWS;
use dns::{Dns, NameOwner};
#[cfg(test)]
mod path_policy_tests;

#[derive(Clone)]
struct Capability {
    grant: GrantCapability,
    proof: OpId,
    author: PrincipalId,
    revoked: Option<OpId>,
}

#[derive(Clone)]
struct MemberEntry {
    member: AddMember,
    op: OpId,
    removed: Option<OpId>,
}

impl MemberEntry {
    fn view(&self) -> MemberView {
        MemberView {
            node: self.member.node,
            expires: self.member.expires,
            relay: self.member.relay,
            data: self.member.data,
            group: self.member.group,
            op: self.op,
        }
    }
}

#[derive(Clone)]
struct RuleEntry {
    rule: PutAclRule,
    op: OpId,
    deleted: Option<OpId>,
}

impl RuleEntry {
    fn view(&self) -> RuleView {
        RuleView {
            rule: self.rule.rule,
            subject: self.rule.subject,
            resource: self.rule.resource,
            effect: self.rule.effect,
            valid_until: self.rule.valid_until,
            op: self.op,
        }
    }
}

#[derive(Clone)]
struct PacketRuleEntry {
    rule: PutPacketAclRule,
    op: OpId,
    deleted: Option<OpId>,
}

#[derive(Clone)]
struct FirewallRuleEntry {
    put: PutFirewallRule,
    op: OpId,
    deleted: Option<OpId>,
}

#[derive(Clone)]
struct PoolEntry {
    pool: SetIpPool,
    op: OpId,
}

impl PoolEntry {
    fn view(&self) -> PoolView {
        PoolView {
            pool: self.pool.pool,
            realm: self.pool.realm,
            address: self.pool.address,
            prefix_len: self.pool.prefix_len,
            kind: self.pool.kind,
            lease_secs: self.pool.lease_secs,
            op: self.op,
        }
    }
}

#[derive(Clone)]
struct AddressClaimEntry {
    claim: ReserveAddress,
    op: OpId,
    released: Option<OpId>,
}

impl AddressClaimEntry {
    fn view(&self) -> AddressClaimView {
        AddressClaimView {
            claim: self.claim.claim,
            realm: self.claim.realm,
            pool: self.claim.pool,
            node: self.claim.node,
            address: self.claim.address,
            kind: self.claim.kind,
            generation: self.claim.generation,
            valid_until: self.claim.valid_until,
            op: self.op,
        }
    }
}

#[derive(Clone)]
struct GuestAddressEntry {
    address: SetGuestAddress,
    op: OpId,
    released: Option<OpId>,
}

impl GuestAddressEntry {
    fn view(&self) -> GuestAddressView {
        GuestAddressView {
            claim: self.address.claim,
            realm: self.address.realm,
            pool: self.address.pool,
            guest_public: self.address.guest_public,
            guest_address: self.address.guest_address,
            generation: self.address.generation,
            valid_until: self.address.valid_until,
            op: self.op,
        }
    }
}

#[derive(Clone)]
struct GuestEntry {
    policy: SetGuestPolicy,
    op: OpId,
}

impl GuestEntry {
    fn view(&self) -> GuestPolicyView {
        GuestPolicyView {
            resource: self.policy.resource,
            enabled: self.policy.enabled,
            max_lease_secs: self.policy.max_lease_secs,
            op: self.op,
        }
    }
}

#[derive(Clone)]
struct ConnectivityEntry {
    policy: SetConnectivityPolicy,
    op: OpId,
}

impl ConnectivityEntry {
    fn view(&self) -> ConnectivityPolicyView {
        ConnectivityPolicyView {
            node: self.policy.node,
            mapping_allow: self.policy.mapping_allow,
            dht_allow: self.policy.dht_allow,
            op: self.op,
        }
    }
}

/// In-memory governance state. Fields stay private; callers only read materialized views
/// and submit commits through [`State::prepare`] / [`State::accept`].
#[derive(Clone)]
pub struct State {
    network: NetworkId,
    root: [u8; 32],
    epoch: u64,
    unavailable: bool,
    /// Why `unavailable` latched, in memory only: the `GOVL` image has no version or
    /// reserved byte, so a restored image is classified by [`State::classify`].
    termination: Option<Termination>,
    head: (u64, CommitId),
    head_at: u64,
    commits: BTreeMap<u64, Commit>,
    /// Encoded bytes of `commits` including each `u16` length prefix. Kept incrementally so
    /// the capacity gate never walks the log, and reset by `compact`.
    commit_bytes: usize,
    /// 检查点事实行的实际大小，加上后续每个操作的事实行预算。
    fact_bytes: usize,
    commit_ids: BTreeMap<u64, CommitId>,
    checkpoint: Option<Vec<u8>>,
    ops: BTreeMap<OpId, u64>,
    authors: BTreeMap<PrincipalId, BTreeMap<u64, OpId>>,
    isolated: BTreeSet<PrincipalId>,
    capabilities: BTreeMap<OpId, Capability>,
    grants_by_subject: BTreeMap<PrincipalId, BTreeSet<OpId>>,
    revocations: BTreeMap<OpId, OpId>,
    members: BTreeMap<NodeId, MemberEntry>,
    /// 首次迁移与当前默认值均保留操作 ID，供快照验证和后继检查。
    node_default_first: Option<(Effect, OpId)>,
    node_default: Option<(Effect, OpId)>,
    dns: Dns,
    rules: BTreeMap<RuleId, RuleEntry>,
    /// 仅索引未删除的规则。恢复检查点和重放提交均通过 materialize 重建。
    acl_index: BTreeMap<(NodeId, ResourceId), BTreeSet<RuleId>>,
    packet_rules: BTreeMap<RuleId, PacketRuleEntry>,
    /// 逐包匹配只遍历未删除的规则，保留过期时间供查询时判断。
    packet_filters: packet_acl::Index,
    firewall_rules: BTreeMap<([u8; 32], RuleId), FirewallRuleEntry>,
    firewall_by_context: BTreeMap<[u8; 32], BTreeSet<RuleId>>,
    pools: BTreeMap<PoolId, PoolEntry>,
    claims: BTreeMap<AddressClaimId, AddressClaimEntry>,
    guest_addresses: BTreeMap<AddressClaimId, GuestAddressEntry>,
    guests: BTreeMap<ResourceId, GuestEntry>,
    connectivity: BTreeMap<NodeId, ConnectivityEntry>,
    path_policies: BTreeMap<(NodeId, NodeId), PathPolicyEntry>,
    peering_relations: BTreeMap<[u8; 32], PeeringRelationEntry>,
    peering_discoveries: BTreeMap<[u8; 32], PeeringDiscoveryEntry>,
    peering_access_rules: BTreeMap<RuleId, PeeringAccessRuleEntry>,
    peering_access_index: BTreeMap<[u8; 32], BTreeSet<RuleId>>,
    peering_relay_policies: BTreeMap<([u8; 32], u8), PeeringRelayPolicyEntry>,
    peering_resources: BTreeMap<[u8; 32], PeeringResourcesEntry>,
    diagnostics: Vec<Diagnostic>,
}

impl State {
    pub fn new(network: NetworkId, root: [u8; 32], epoch: u64) -> Result<Self> {
        if network == [0; 6] {
            return Err(Error::Decode(crate::DecodeError::ZeroField { field: "network" }));
        }
        if root == [0; 32] {
            return Err(Error::Decode(crate::DecodeError::ZeroField { field: "root" }));
        }
        if epoch == 0 {
            return Err(Error::Decode(crate::DecodeError::ZeroField { field: "epoch" }));
        }
        Ok(Self {
            network,
            root,
            epoch,
            unavailable: false,
            termination: None,
            head: (0, CommitId::EMPTY),
            head_at: 0,
            commits: BTreeMap::new(),
            commit_bytes: 0,
            fact_bytes: 0,
            commit_ids: BTreeMap::new(),
            checkpoint: None,
            ops: BTreeMap::new(),
            authors: BTreeMap::new(),
            isolated: BTreeSet::new(),
            capabilities: BTreeMap::new(),
            grants_by_subject: BTreeMap::new(),
            revocations: BTreeMap::new(),
            members: BTreeMap::new(),
            node_default_first: None,
            node_default: None,
            dns: Dns::default(),
            rules: BTreeMap::new(),
            acl_index: BTreeMap::new(),
            packet_rules: BTreeMap::new(),
            packet_filters: packet_acl::Index::default(),
            firewall_rules: BTreeMap::new(),
            firewall_by_context: BTreeMap::new(),
            pools: BTreeMap::new(),
            claims: BTreeMap::new(),
            guest_addresses: BTreeMap::new(),
            guests: BTreeMap::new(),
            connectivity: BTreeMap::new(),
            path_policies: BTreeMap::new(),
            peering_relations: BTreeMap::new(),
            peering_discoveries: BTreeMap::new(),
            peering_access_rules: BTreeMap::new(),
            peering_access_index: BTreeMap::new(),
            peering_relay_policies: BTreeMap::new(),
            peering_resources: BTreeMap::new(),
            diagnostics: Vec::new(),
        })
    }

    /// 尚未迁移的历史网络返回 None。
    pub fn node_default(&self) -> Option<Effect> {
        self.node_default.map(|(effect, _)| effect)
    }

    pub fn network(&self) -> NetworkId {
        self.network
    }
    pub fn root(&self) -> [u8; 32] {
        self.root
    }
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    /// `(sequence, CommitID)` of the last root-confirmed commit; `(0, zero)` when empty.
    pub fn head(&self) -> (u64, CommitId) {
        self.head
    }
    pub fn op_sequence(&self, id: &OpId) -> Option<u64> {
        self.ops.get(id).copied()
    }

    /// 返回已提交的引用；调用方仍须验证正文、签发者和撤销状态。
    pub fn peering_relation(&self, key: &[u8; 32]) -> Option<&PeeringRelationEntry> {
        (!self.unavailable).then(|| self.peering_relations.get(key)).flatten()
    }

    pub fn peering_relations(&self) -> impl Iterator<Item = &PeeringRelationEntry> {
        self.peering_relations.values().filter(|_| !self.unavailable)
    }

    pub fn peering_discovery(&self, relation: &[u8; 32]) -> Option<&PeeringDiscoveryEntry> {
        (!self.unavailable)
            .then(|| self.peering_discoveries.get(relation))
            .flatten()
    }

    /// 规则的已删除键仍返回删除操作 ID，供 CAS 使用。
    pub fn peering_access_rule_version(&self, rule: &RuleId) -> Option<OpId> {
        if self.unavailable {
            return None;
        }
        let entry = self.peering_access_rules.get(rule)?;
        Some(entry.deleted.unwrap_or(entry.op))
    }

    pub fn peering_access_rule(&self, rule: &RuleId) -> Option<&PeeringAccessRuleEntry> {
        (!self.unavailable)
            .then(|| self.peering_access_rules.get(rule))
            .flatten()
            .filter(|entry| entry.deleted.is_none())
    }

    pub fn peering_access_rules(&self, relation: &[u8; 32]) -> impl Iterator<Item = &PeeringAccessRuleEntry> {
        self.peering_access_index
            .get(relation)
            .into_iter()
            .flatten()
            .filter_map(|id| self.peering_access_rules.get(id))
            .filter(|entry| !self.unavailable && entry.deleted.is_none())
    }

    pub fn peering_relay_policy(&self, relation: &[u8; 32], role: RelayPolicyRole) -> Option<&PeeringRelayPolicyEntry> {
        (!self.unavailable)
            .then(|| self.peering_relay_policies.get(&(*relation, role as u8)))
            .flatten()
    }

    pub fn peering_relay_policies(&self) -> impl Iterator<Item = &PeeringRelayPolicyEntry> {
        self.peering_relay_policies.values().filter(|_| !self.unavailable)
    }

    pub fn peering_resources(&self, relation: &[u8; 32]) -> Option<&PeeringResourcesEntry> {
        (!self.unavailable)
            .then(|| self.peering_resources.get(relation))
            .flatten()
    }

    pub fn peering_resources_policies(&self) -> impl Iterator<Item = &PeeringResourcesEntry> {
        self.peering_resources.values().filter(|_| !self.unavailable)
    }

    /// Current directed policy; removed entries are retained internally for CAS only.
    pub fn path_policy(&self, node: &NodeId, peer: &NodeId) -> Option<&PathPolicyEntry> {
        if self.unavailable {
            return None;
        }
        self.path_policies
            .get(&(*node, *peer))
            .filter(|entry| entry.deleted.is_none())
    }

    /// Includes expired and removed members retained by signed snapshots.
    pub fn has_member_history(&self, node: &NodeId) -> bool {
        self.members.contains_key(node)
    }

    /// Continue the root's durable author floor, which may exceed the commit sequence.
    pub fn next_root_sequence(&self) -> Result<u64> {
        self.next_author_sequence(principal_id(&self.root))
    }

    /// Floor for an author based on committed proposals only, not a reservation.
    pub fn next_author_sequence(&self, author: PrincipalId) -> Result<u64> {
        self.authors
            .get(&author)
            .and_then(|sequences| sequences.last_key_value().map(|(sequence, _)| *sequence))
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(Error::ManagementState(
                crate::ManagementStateError::AuthorSequenceExhausted,
            ))
    }

    fn matching_grants(
        &self,
        principal: PrincipalId,
        permission: u16,
        scope: Scope,
        at: u64,
    ) -> impl Iterator<Item = (OpId, &GrantCapability)> {
        self.grants_by_subject
            .get(&principal)
            .into_iter()
            .flatten()
            .filter_map(move |id| {
                let grant = &self.capabilities[id].grant;
                (grant.mask & permission == permission
                    && covers(grant.scope, scope)
                    && self.active_capability(id, at).is_ok())
                .then_some((*id, grant))
            })
    }

    pub fn permits(&self, principal: PrincipalId, permission: u16, scope: Scope, at: u64) -> bool {
        self.can_request(principal, permission)
            && (principal == principal_id(&self.root)
                || self.matching_grants(principal, permission, scope, at).next().is_some())
    }

    fn can_request(&self, principal: PrincipalId, permission: u16) -> bool {
        !self.unavailable && !self.isolated.contains(&principal) && permission != 0 && permission & !PERMISSIONS == 0
    }

    pub fn permission_expiry(&self, principal: PrincipalId, permission: u16, scope: Scope, at: u64) -> Option<u64> {
        if !self.can_request(principal, permission) {
            return None;
        }
        if principal == principal_id(&self.root) {
            return Some(PERMANENT);
        }
        self.matching_grants(principal, permission, scope, at)
            .map(|(_, grant)| grant.expires)
            .max()
    }

    pub fn capability_for(&self, principal: PrincipalId, permission: u16, scope: Scope, at: u64) -> Option<OpId> {
        if self.unavailable || self.isolated.contains(&principal) {
            return None;
        }
        self.matching_grants(principal, permission, scope, at)
            .next()
            .map(|(id, _)| id)
    }

    pub fn guest_policy(&self, resource: &ResourceId) -> Option<GuestPolicyView> {
        if self.unavailable {
            return None;
        }
        self.guests.get(resource).map(GuestEntry::view)
    }

    /// One node's connectivity policy, only while that node is a currently valid member.
    /// Managed networks deny by default; a policy grants no membership, data, relay or admin.
    pub fn connectivity_policy(&self, node: &NodeId, at: u64) -> Option<ConnectivityPolicyView> {
        if !self.member_active(node, at) {
            return None;
        }
        self.configured_connectivity_policy(node)
    }

    /// Committed policies, including those for nodes that are not currently members.
    /// Use [`Self::connectivity_policy`] for authorization.
    pub fn configured_connectivity_policies(&self) -> impl Iterator<Item = ConnectivityPolicyView> + '_ {
        self.connectivity
            .values()
            .filter(|_| !self.unavailable)
            .map(ConnectivityEntry::view)
    }

    fn configured_connectivity_policy(&self, node: &NodeId) -> Option<ConnectivityPolicyView> {
        if self.unavailable {
            return None;
        }
        let entry = self.connectivity.get(node)?;
        Some(entry.view())
    }

    pub fn has_op(&self, id: &OpId) -> bool {
        self.ops.contains_key(id)
    }

    pub fn commit_id(&self, seq: u64) -> Option<CommitId> {
        self.commit_ids.get(&seq).copied()
    }

    pub fn commits_from(&self, start: u64, count: usize) -> Vec<Commit> {
        self.commits
            .range(start..)
            .take(count.min(8))
            .map(|(_, commit)| commit.clone())
            .collect()
    }

    /// 仅遍历压缩后保留的提交，不复制提交内容。
    pub fn retained_commits(&self) -> impl ExactSizeIterator<Item = &Commit> {
        self.commits.values()
    }

    pub fn retained_commit_count(&self) -> usize {
        self.commits.len()
    }

    pub fn commits(&self) -> Vec<Commit> {
        self.commits.values().cloned().collect()
    }
    /// Restores a complete signed history without discarding locally committed floors.
    /// Checkpoint decoding/persistence belongs to the host; this verifies the history itself.
    pub fn merge_history(&mut self, history: &[Commit]) -> Result<()> {
        if self.unavailable {
            return Err(Error::Governance(GovernanceError::Unavailable));
        }
        if history.len() > MAX_COMMITS {
            return Err(Error::Capacity(crate::CapacityError::Governance(
                CapacityKind::Material,
            )));
        }
        if history.len() < self.head.0 as usize {
            return Err(Error::Governance(GovernanceError::StaleSnapshot));
        }
        for (index, commit) in history.iter().enumerate() {
            if commit.seq != index as u64 + 1 {
                return Err(Error::ManagementState(crate::ManagementStateError::HistoryOrder));
            }
            if commit.seq <= self.head.0 && self.commit_ids.get(&commit.seq) != Some(&commit.id()?) {
                return Err(Error::Governance(GovernanceError::SnapshotConflict));
            }
        }
        let mut candidate = self.clone();
        for commit in &history[self.head.0 as usize..] {
            candidate.accept(commit.clone())?;
        }
        *self = candidate;
        Ok(())
    }

    /// Host-side verified safety failures may only withdraw authorization, never grant it.
    /// A cause already recorded (a fork or an overflow the host is now withdrawing over) is
    /// kept: the more specific reason is the true one.
    pub fn disable(&mut self) {
        self.unavailable = true;
        self.termination.get_or_insert(Termination::Disabled);
    }

    /// Latch a root fork observed outside [`State::accept`]: a signed checkpoint whose
    /// digest contradicts the local head, or two distinct seals queued for one sequence.
    /// `subject` is the conflicting public hash, so the reason survives a restart.
    pub fn disable_fork(&mut self, subject: [u8; 32]) {
        self.terminate(Termination::Fork);
        self.diagnose(DiagnosticKind::RootEquivocation, subject);
    }

    /// Carry a latched reason and its diagnostics from a view that cannot replace this
    /// one. The host may observe a fork or a refused record while a newer candidate is
    /// still being persisted; that successor must keep the evidence instead of degrading
    /// to a generic host withdrawal.
    pub fn carry_latch_from(&mut self, source: &State) {
        if !source.unavailable {
            return;
        }
        self.unavailable = true;
        if source.termination.is_some() {
            self.termination = source.termination;
        }
        for row in &source.diagnostics {
            if !self.diagnostics.contains(row) {
                self.diagnose(row.kind, row.subject);
            }
        }
    }

    /// Latches an unretainable record and leaves a diagnostic naming what overflowed.
    fn terminate(&mut self, termination: Termination) {
        self.unavailable = true;
        self.termination = Some(termination);
    }

    pub fn is_unavailable(&self) -> bool {
        self.unavailable
    }
    /// Why this state latched, if it has. `None` on a healthy state or one restored from an
    /// image whose reason must be derived from its persisted diagnostics.
    pub fn termination(&self) -> Option<Termination> {
        self.termination.or_else(|| self.unavailable.then(|| self.classify()))
    }
    /// Byte-budget usage from the same counters [`State::exhausted`] decides on.
    pub fn usage(&self) -> Usage {
        Usage {
            ops: self.ops.len(),
            material_used: self.material_size(),
            material_limit: checkpoint::MATERIAL_BUDGET,
            image_used: self.image_size(),
            image_limit: checkpoint::IMAGE_BUDGET,
        }
    }
    /// 仅允许从可用的治理状态导出或规划配置。
    pub fn declarations(&self) -> Result<Declarations<'_>> {
        if self.unavailable {
            return Err(Error::Governance(GovernanceError::Unavailable));
        }
        Ok(Declarations { state: self })
    }

    /// 离线重建时读取停写前最后一次成功提交的声明。此入口不能用于授权。
    pub fn salvage(&self) -> Declarations<'_> {
        Declarations { state: self }
    }

    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }

    /// Verifies a proposal against pre-commit state and returns the next seal without
    /// publishing it or advancing this state. Persist the returned commit elsewhere.
    pub fn prepare(&self, op: Op, root: &Identity, at: u64) -> Result<Commit> {
        if self.unavailable {
            return Err(Error::Governance(GovernanceError::Unavailable));
        }
        if root.public() != self.root {
            return Err(Error::ManagementState(crate::ManagementStateError::NotRootWriter));
        }
        self.validate_proposal(&op, at)?;
        Commit::signed(root, op, self.head.0 + 1, self.head.1, at)
    }

    /// 检查新提案当前的权限与对象条件；签名和提交校验仍由原有入口执行。
    /// 缺少 proof 时拒绝授权，不将其作为可等待的父依赖。
    pub fn check_unsigned_authorization(&self, op: &Op, at: u64) -> Result<()> {
        self.check_header(op, at)?;
        self.check_new_member_declaration(&op.action)?;
        let (mask, scope) = self.current_authority(op, at)?;
        // 目标操作尚未到达时，只对无需依赖目标内容即可确定权限的动作报告缺失。
        let missing_target = match &op.action {
            Action::RevokeCapability(revoke)
                if op.principal() == principal_id(&self.root)
                    && !self.ops.contains_key(&revoke.grant)
                    && op.claims.parents.contains(&revoke.grant) =>
            {
                true
            }
            Action::RemoveAclRule(remove) if mask & MANAGE_ACL == MANAGE_ACL && scope == Scope::Network => {
                !self.ops.contains_key(&remove.expected) && op.claims.parents.contains(&remove.expected)
            }
            Action::RemovePacketAclRule(remove) if mask & MANAGE_ACL == MANAGE_ACL && scope == Scope::Network => {
                !self.ops.contains_key(&remove.expected) && op.claims.parents.contains(&remove.expected)
            }
            Action::PutFirewallRule(put) if mask & MANAGE_ACL == MANAGE_ACL && scope == Scope::Network => {
                self.missing_firewall_parent(op, put.expected_op)
            }
            Action::RemoveFirewallRule(remove) if mask & MANAGE_ACL == MANAGE_ACL && scope == Scope::Network => {
                self.missing_firewall_parent(op, remove.expected_op)
            }
            Action::PutPeeringRelation(relation)
                if mask & MANAGE_PEERING == MANAGE_PEERING && scope == Scope::Network =>
            {
                self.missing_peering_parent(op, relation.expected_op)
            }
            Action::PutPeeringDiscovery(policy)
                if mask & MANAGE_PEERING == MANAGE_PEERING && scope == Scope::Network =>
            {
                self.missing_peering_parent(op, policy.expected_op)
            }
            Action::PutPeeringAccessRule(rule)
                if mask & MANAGE_PEERING == MANAGE_PEERING && scope == Scope::Network =>
            {
                self.missing_peering_parent(op, rule.expected_op)
            }
            Action::RemovePeeringAccessRule(remove)
                if mask & MANAGE_PEERING == MANAGE_PEERING && scope == Scope::Network =>
            {
                self.missing_peering_parent(op, remove.expected_op)
            }
            Action::PutPeeringRelayPolicy(policy)
                if mask & MANAGE_PEERING == MANAGE_PEERING && scope == Scope::Network =>
            {
                self.missing_peering_parent(op, policy.expected_op)
            }
            Action::PutPeeringResources(policy)
                if mask & MANAGE_PEERING == MANAGE_PEERING && scope == Scope::Network =>
            {
                self.missing_peering_parent(op, policy.expected_op)
            }
            _ => false,
        };
        if missing_target {
            return Err(Error::Governance(GovernanceError::MissingDependency));
        }
        self.check_action(op, at, mask, scope)?;
        self.check_parents(op)?;
        // The preflight also reports a full budget or table, so a caller does not sign a
        // proposal that `accept` must refuse. It never latches: this state is not advanced.
        op.encode()?;
        self.capacity(op, op.action.encode()?.len())
    }

    /// 重新检查已记录提案的原 proof 当前是否仍有效且属于原作者。
    /// 调用者必须证明签名和完整提案与先前授权的记录相同，例如使用相同的
    /// 已授权缓存摘要，或使用不可变的已提交 OpId。此接口不可用于新提案；
    /// 它不检查父依赖，也不检查动作当前是否仍可执行。
    pub fn recheck_recorded_proposal_authority(&self, op: &Op, at: u64) -> Result<()> {
        self.check_header(op, at)?;
        self.current_authority(op, at)?;
        Ok(())
    }

    fn check_header(&self, op: &Op, at: u64) -> Result<()> {
        if self.unavailable {
            return Err(Error::Governance(GovernanceError::Unavailable));
        }
        if op.claims.network != self.network || op.claims.epoch != self.epoch {
            return Err(Error::Governance(GovernanceError::Denied));
        }
        self.check_origin(op, at)
    }

    fn current_authority(&self, op: &Op, at: u64) -> Result<(u16, Scope)> {
        match self.authority(op, at) {
            Err(Error::Governance(GovernanceError::MissingDependency)) => {
                Err(Error::Governance(GovernanceError::InvalidProof))
            }
            result => result,
        }
    }

    /// Nodes may check a proposal before relaying it; this does not confirm or apply it.
    pub fn validate_proposal(&self, op: &Op, at: u64) -> Result<()> {
        if self.unavailable {
            return Err(Error::Governance(GovernanceError::Unavailable));
        }
        op.verify(self.network, self.epoch, at)?;
        self.check_new_member_declaration(&op.action)?;
        let id = op.id()?;
        if self.ops.contains_key(&id) {
            return Err(Error::Governance(GovernanceError::AlreadySubmitted));
        }
        self.check_author(op, &id)?;
        self.check(op, at)?;
        self.capacity(op, op.action.encode()?.len())
    }

    /// Valid equivocation and capacity failures retain fail-closed diagnostics;
    /// ordinary invalid input changes nothing and no partial view is published.
    /// A missing dependency returns `MANAGEMENT_MISSING_DEPS` for the caller's bounded retry wait.
    pub fn accept(&mut self, commit: Commit) -> Result<Apply> {
        if self.unavailable {
            return Err(Error::Governance(GovernanceError::Unavailable));
        }
        commit.verify(&self.root, self.network, self.epoch)?;
        let id = commit.op.id()?;
        let commit_id = commit.id()?;
        if commit.seq <= self.head.0 {
            if self.commit_ids.get(&commit.seq) == Some(&commit_id) {
                return Ok(Apply::Duplicate);
            }
            self.terminate(Termination::Fork);
            self.diagnose(DiagnosticKind::RootEquivocation, *commit_id.as_bytes());
            return Err(Error::Governance(GovernanceError::RootEquivocation));
        }
        if self.ops.contains_key(&id) {
            return Err(Error::Governance(GovernanceError::AlreadySubmitted));
        }
        if commit.seq > self.head.0 + 1 {
            return Err(Error::Governance(GovernanceError::MissingDependency));
        }
        if commit.previous != self.head.1 {
            return Err(Error::Governance(GovernanceError::PreviousMismatch));
        }
        if let Err(error) = self.check_author(&commit.op, &id) {
            self.isolated.insert(commit.op.principal());
            self.diagnose(DiagnosticKind::AuthorEquivocation, *id.as_bytes());
            return Err(error);
        }
        self.check(&commit.op, commit.committed_at)?;
        let action = commit.op.action.encode()?.len();
        if let Some(kind) = self.capacity_refusal(&commit.op, action) {
            // A valid, authorized record that cannot be retained is persisting-unavailable.
            // The diagnostic names the seal that overflowed so `node.status` can explain it
            // after the fact; it costs one bounded row and never blocks the latch.
            self.terminate(Termination::Capacity(kind));
            let error = crate::CapacityError::Governance(kind);
            self.diagnose(DiagnosticKind::Capacity, *commit_id.as_bytes());
            return Err(error.into());
        }
        let bytes = 2 + super::codec::commit_len(&commit.op, action);
        Ok(self.apply(commit, id, commit_id, bytes, checkpoint::FACT_FIXED + action))
    }

    /// A grant that is currently valid, including every ancestor in its proof chain.
    /// Committed grants and any direct revocation. Effective permissions still use `permits`.
    pub fn configured_capabilities(&self) -> impl Iterator<Item = (OpId, &GrantCapability, Option<OpId>)> {
        self.capabilities
            .iter()
            .map(|(id, entry)| (*id, &entry.grant, self.revocations.get(id).copied()))
    }

    pub fn capability(&self, grant: &OpId, at: u64) -> Option<&GrantCapability> {
        if self.unavailable {
            return None;
        }
        self.active_capability(grant, at)
            .ok()
            .filter(|entry| !self.isolated.contains(&entry.grant.subject))
            .map(|entry| &entry.grant)
    }

    pub fn member(&self, node: &NodeId, at: u64) -> Option<MemberView> {
        self.configured_member(node).filter(|member| at < member.expires)
    }

    // 删除记录仍用于拒绝旧快照和身份复用，但不占当前成员名额。
    fn configured_member_count(&self) -> usize {
        self.members.values().filter(|entry| entry.removed.is_none()).count()
    }

    /// Committed, non-removed membership declarations, including expired entries.
    /// Use [`Self::member`] for authorization.
    pub fn configured_members(&self) -> Vec<MemberView> {
        self.members
            .values()
            .filter(|entry| !self.unavailable && entry.removed.is_none())
            .map(MemberEntry::view)
            .collect()
    }

    /// 查询尚未移除的成员声明，包括已过期声明。授权时使用 member。
    pub fn configured_member(&self, node: &NodeId) -> Option<MemberView> {
        if self.unavailable {
            return None;
        }
        let entry = self.members.get(node)?;
        if entry.removed.is_some() {
            return None;
        }
        Some(entry.view())
    }

    /// 显式节点 ACL 优先；未迁移的历史网络继续使用原组授权。
    pub fn node_acl(&self, subject: &NodeId, destination: &NodeId, at: u64) -> Result<Access> {
        let data_member = |id: &NodeId| {
            self.member(id, at)
                .filter(|member| member.data)
                .ok_or(Error::Governance(GovernanceError::MemberDataDenied))
        };
        let source = data_member(subject)?;
        let target = data_member(destination)?;
        let access = self.acl(subject, &node_resource(destination), at);
        if access != Access::Absent || subject == destination {
            return Ok(access);
        }
        if let Some(default) = self.node_default() {
            return Ok(match default {
                Effect::Allow => Access::Allow,
                Effect::Deny => Access::Deny,
            });
        }
        if source.group.is_some() && source.group == target.group {
            return Ok(Access::Allow);
        }
        Ok(access)
    }

    /// Exact (subject, resource) lookup: any valid Deny wins, and absence denies.
    pub fn acl(&self, subject: &NodeId, resource: &ResourceId, at: u64) -> Access {
        if self.unavailable {
            return Access::Deny;
        }
        let Some(ids) = self.acl_index.get(&(*subject, *resource)) else {
            return Access::Absent;
        };
        let mut allowed = false;
        for id in ids {
            let entry = &self.rules[id];
            if at >= entry.rule.valid_until {
                continue;
            }
            match entry.rule.effect {
                Effect::Deny => return Access::Deny,
                Effect::Allow => allowed = true,
            }
        }
        if allowed { Access::Allow } else { Access::Absent }
    }

    /// Current version of one rule; a deleted rule never falls back to an older version.
    pub fn rule(&self, rule: &RuleId) -> Option<RuleView> {
        if self.unavailable {
            return None;
        }
        let entry = self.rules.get(rule)?;
        if entry.deleted.is_some() {
            return None;
        }
        Some(entry.view())
    }

    pub fn rules(&self) -> Vec<RuleView> {
        self.iter_rules().collect()
    }

    pub fn iter_rules(&self) -> impl Iterator<Item = RuleView> + '_ {
        self.rules
            .values()
            .filter(|entry| !self.unavailable && entry.deleted.is_none())
            .map(RuleEntry::view)
    }

    pub fn has_active_packet_rules(&self, at: u64) -> bool {
        self.packet_filters.active(at)
    }

    /// 治理不可用时拒绝报文，已删除的历史规则不参与匹配。
    pub fn packet_acl(&self, src: NodeId, dst: NodeId, packet: &[u8], at: u64) -> Access {
        if self.unavailable {
            return Access::Deny;
        }
        self.packet_filters.evaluate(src, dst, packet, at)
    }

    /// 按规则 ID 遍历未删除的已提交规则，包含已过期的规则。
    pub fn configured_packet_acls(&self) -> impl Iterator<Item = (&PacketFilterRule, OpId)> {
        self.packet_rules
            .values()
            .filter(|entry| !self.unavailable && entry.deleted.is_none())
            .map(|entry| (&entry.rule, entry.op))
    }

    pub fn packet_rule(&self, id: &RuleId) -> Option<(PacketFilterRule, OpId)> {
        if self.unavailable {
            return None;
        }
        let entry = self.packet_rules.get(id)?;
        entry.deleted.is_none().then(|| (entry.rule.clone(), entry.op))
    }

    /// 当前所有已提交的防火墙规则及操作 ID，包括过期规则，不含已删除规则。
    pub fn configured_all_firewall_rules(&self) -> impl Iterator<Item = (&FirewallRule, OpId)> {
        self.firewall_rules
            .values()
            .filter(|entry| !self.unavailable && entry.deleted.is_none())
            .map(|entry| (&entry.put.rule, entry.op))
    }

    /// 即使所有规则都已到期，仍保留该上下文的默认拒绝策略。
    pub fn has_firewall_rules(&self, context: &[u8; 32]) -> bool {
        self.firewall_by_context
            .get(context)
            .is_some_and(|rules| !rules.is_empty())
    }
    /// 当前可查询的已提交规则及操作 ID，包括过期规则，不含已删除规则。
    pub fn configured_firewall_rules(&self, context: &[u8; 32]) -> Vec<(FirewallRule, OpId)> {
        if self.unavailable {
            return Vec::new();
        }
        self.firewall_by_context
            .get(context)
            .into_iter()
            .flatten()
            .map(|id| {
                let entry = &self.firewall_rules[&(*context, *id)];
                (entry.put.rule.clone(), entry.op)
            })
            .collect()
    }

    /// 写入规则时用作 CAS；已删除的键返回删除操作 ID。
    pub fn firewall_rule_version(&self, context: &[u8; 32], rule: &RuleId) -> Option<OpId> {
        if self.unavailable {
            return None;
        }
        let entry = self.firewall_rules.get(&(*context, *rule))?;
        Some(entry.deleted.unwrap_or(entry.op))
    }

    pub fn pool(&self, pool: &PoolId) -> Option<PoolView> {
        if self.unavailable {
            return None;
        }
        let entry = self.pools.get(pool)?;
        Some(entry.view())
    }

    pub fn pools(&self) -> Vec<PoolView> {
        self.iter_pools().collect()
    }

    pub fn iter_pools(&self) -> impl Iterator<Item = PoolView> + '_ {
        self.pools.values().filter(|_| !self.unavailable).map(PoolEntry::view)
    }

    /// Reserved claims; two static claims for one address are both kept for IPAM to judge.
    pub fn claims(&self) -> Vec<AddressClaimView> {
        self.iter_claims().collect()
    }

    /// 已被管理员显式释放的静态预留或自动固定记录；运行期自动固定不得重新创建同一地址。
    pub fn released_static_reservation(&self, realm: RealmId, pool: PoolId, node: NodeId, address: IpAddr) -> bool {
        self.claims.values().any(|entry| {
            entry.released.is_some()
                && entry.claim.kind.is_static()
                && entry.claim.realm == realm
                && entry.claim.pool == pool
                && entry.claim.node == node
                && entry.claim.address == address
        })
    }

    pub fn iter_claims(&self) -> impl Iterator<Item = AddressClaimView> + '_ {
        self.claims
            .values()
            .filter(|entry| !self.unavailable && entry.released.is_none())
            .map(AddressClaimEntry::view)
    }

    /// 节点级 Guest 地址声明；不含已释放项。调用方仍须检查 valid_until 与池授权。
    pub fn guest_addresses(&self) -> Vec<GuestAddressView> {
        if self.unavailable {
            return Vec::new();
        }
        self.guest_addresses
            .values()
            .filter(|entry| entry.released.is_none())
            .map(GuestAddressEntry::view)
            .collect()
    }

    pub fn guest_address(&self, claim: &AddressClaimId) -> Option<GuestAddressView> {
        if self.unavailable {
            return None;
        }
        self.guest_addresses
            .get(claim)
            .filter(|entry| entry.released.is_none())
            .map(GuestAddressEntry::view)
    }

    /// 曾声明为 Guest 公钥对应的节点身份；用于与成员添加互斥，防止身份复用。
    pub fn has_guest_history(&self, node: &NodeId) -> bool {
        self.guest_addresses
            .values()
            .any(|entry| crate::identity::node_id(&entry.address.guest_public) == *node)
    }

    pub fn guest_policies(&self) -> Vec<GuestPolicyView> {
        if self.unavailable {
            return Vec::new();
        }
        self.guests.values().map(GuestEntry::view).collect()
    }

    /// Records a bounded latch reason. The row is part of the encoded image, which is why
    /// [`State::exhausted`] always reserves one: a latch can then never leave a state the
    /// encoder refuses to write, and the reason survives a restart.
    fn diagnose(&mut self, kind: DiagnosticKind, subject: [u8; 32]) {
        if self.diagnostics.len() >= MAX_DIAGNOSTICS {
            self.diagnostics.remove(0);
        }
        self.diagnostics.push(Diagnostic { kind, subject });
    }

    /// Authority of the author at `at`: the proof grant's mask and scope, or the root.
    fn authority(&self, op: &Op, at: u64) -> Result<(u16, Scope)> {
        let author = op.principal();
        let proof = op.claims.capability_proof;
        if proof == OpId::NONE {
            if author != principal_id(&self.root) {
                return Err(Error::Governance(GovernanceError::ProofRequired));
            }
            return Ok((PERMISSIONS, Scope::Network));
        }
        let grant = self.active_capability(&proof, at)?;
        if grant.grant.subject != author {
            return Err(Error::Governance(GovernanceError::ProofSubjectMismatch));
        }
        Ok((grant.grant.mask, grant.grant.scope))
    }

    fn active_capability(&self, grant: &OpId, at: u64) -> Result<&Capability> {
        let target = match self.capabilities.get(grant) {
            Some(entry) => entry,
            None if self.ops.contains_key(grant) => {
                return Err(Error::Governance(GovernanceError::InvalidProof));
            }
            None => return Err(Error::Governance(GovernanceError::MissingDependency)),
        };
        let mut cursor = *grant;
        for _ in 0..MAX_PROOF_DEPTH {
            let entry = self
                .capabilities
                .get(&cursor)
                .ok_or(Error::Governance(GovernanceError::ProofDepthExceeded))?;
            if entry.revoked.is_some() {
                return Err(Error::Governance(GovernanceError::RevokedCapability));
            }
            if at < entry.grant.not_before || at >= entry.grant.expires {
                return Err(Error::Governance(GovernanceError::ExpiredCapability));
            }
            if entry.proof == OpId::NONE {
                return Ok(target);
            }
            cursor = entry.proof;
        }
        Err(Error::Governance(GovernanceError::ProofDepthExceeded))
    }

    fn chain_len(&self, grant: &OpId) -> usize {
        let mut cursor = *grant;
        let mut len = 0;
        for _ in 0..MAX_PROOF_DEPTH {
            let Some(entry) = self.capabilities.get(&cursor) else {
                break;
            };
            len += 1;
            if entry.proof == OpId::NONE {
                break;
            }
            cursor = entry.proof;
        }
        len
    }

    fn ancestor_issuer(&self, grant: OpId, author: PrincipalId) -> Result<bool> {
        let mut cursor = grant;
        for _ in 0..MAX_PROOF_DEPTH {
            let entry = self
                .capabilities
                .get(&cursor)
                .ok_or(Error::ManagementState(crate::ManagementStateError::UnknownCapability))?;
            if entry.author == author {
                return Ok(true);
            }
            if entry.proof == OpId::NONE {
                break;
            }
            cursor = entry.proof;
        }
        Ok(false)
    }

    fn member_active(&self, node: &NodeId, at: u64) -> bool {
        self.members
            .get(node)
            .is_some_and(|entry| entry.removed.is_none() && at < entry.member.expires)
    }

    fn check_author(&self, op: &Op, id: &OpId) -> Result<()> {
        if self
            .authors
            .get(&op.principal())
            .and_then(|sequences| sequences.get(&op.claims.author_seq))
            .is_some_and(|known| known != id)
        {
            return Err(Error::Governance(GovernanceError::AuthorEquivocation));
        }
        Ok(())
    }

    /// Permission, dependency and causality checks against pre-commit state at `at`.
    fn check(&self, op: &Op, at: u64) -> Result<()> {
        self.check_origin(op, at)?;
        self.check_parents(op)?;
        let (mask, scope) = self.authority(op, at)?;
        self.check_action(op, at, mask, scope)
    }

    fn check_origin(&self, op: &Op, at: u64) -> Result<()> {
        if at < self.head_at {
            return Err(Error::ManagementState(crate::ManagementStateError::TimeRegression));
        }
        if self.isolated.contains(&op.principal()) {
            return Err(Error::Governance(GovernanceError::AuthorIsolated));
        }
        Ok(())
    }

    fn check_parents(&self, op: &Op) -> Result<()> {
        for parent in &op.claims.parents {
            if !self.ops.contains_key(parent) {
                return Err(Error::Governance(GovernanceError::MissingDependency));
            }
        }
        Ok(())
    }

    fn missing_firewall_parent(&self, op: &Op, expected: OpId) -> bool {
        expected != OpId::NONE && !self.ops.contains_key(&expected) && op.claims.parents.contains(&expected)
    }

    fn missing_peering_parent(&self, op: &Op, expected: OpId) -> bool {
        expected != OpId::NONE && !self.ops.contains_key(&expected) && op.claims.parents.contains(&expected)
    }

    fn check_new_member_declaration(&self, action: &Action) -> Result<()> {
        if let Action::AddMember(member) = action {
            if member.group.is_some() {
                return Err(GovernanceError::LegacyGroupForbidden.into());
            }
            if self.node_default.is_none()
                && self
                    .configured_member(&member.node)
                    .is_some_and(|current| current.group.is_some())
            {
                return Err(GovernanceError::LegacyGroupsRequireMigration.into());
            }
        }
        Ok(())
    }

    fn check_action(&self, op: &Op, at: u64, mask: u16, scope: Scope) -> Result<()> {
        match &op.action {
            Action::GrantCapability(grant) => {
                require(mask, DELEGATE_ADMIN)?;
                if !covers(scope, grant.scope) {
                    return Err(Error::Governance(GovernanceError::ScopeEscalation));
                }
                let proof = op.claims.capability_proof;
                if proof != OpId::NONE {
                    let parent = self
                        .capabilities
                        .get(&proof)
                        .ok_or(Error::Governance(GovernanceError::InvalidProof))?;
                    if grant.mask & !parent.grant.mask != 0 {
                        return Err(Error::Governance(GovernanceError::MaskEscalation));
                    }
                    if grant.not_before < parent.grant.not_before || grant.expires > parent.grant.expires {
                        return Err(Error::Governance(GovernanceError::TermEscalation));
                    }
                    if self.chain_len(&proof) + 1 > MAX_PROOF_DEPTH {
                        return Err(Error::Governance(GovernanceError::ProofDepthExceeded));
                    }
                }
            }
            Action::RevokeCapability(revoke) => {
                let target = self
                    .capabilities
                    .get(&revoke.grant)
                    .ok_or(Error::ManagementState(crate::ManagementStateError::UnknownCapability))?;
                if target.revoked.is_some() {
                    return Err(Error::Governance(GovernanceError::AlreadyRevoked));
                }
                if op.principal() != principal_id(&self.root) {
                    require(mask, DELEGATE_ADMIN)?;
                    if !covers(scope, target.grant.scope) {
                        return Err(Error::Governance(GovernanceError::ScopeEscalation));
                    }
                    if !self.ancestor_issuer(revoke.grant, op.principal())? {
                        return Err(Error::Governance(GovernanceError::NotAncestor));
                    }
                }
            }
            Action::AddMember(member) => {
                require(mask, MANAGE_MEMBERS)?;
                if self.has_guest_history(&member.node) {
                    return Err(Error::Governance(GovernanceError::GuestIdentityConflict));
                }
                if member.group.is_some() && self.node_default.is_some() {
                    return Err(GovernanceError::LegacyGroupForbidden.into());
                }
                if self.node_default.is_none()
                    && (member.group.is_some()
                        || self.configured_member(&member.node).is_some_and(|m| m.group.is_some()))
                {
                    require(mask, MANAGE_ACL)?;
                }
                if !matches!(scope, Scope::Network) {
                    return Err(Error::Governance(GovernanceError::ScopeForbidden));
                }
                if member.expires != PERMANENT && member.expires <= at {
                    return Err(Error::ManagementState(crate::ManagementStateError::Expired));
                }
            }
            Action::RemoveMember(member) => {
                require(mask, MANAGE_MEMBERS)?;
                if !matches!(scope, Scope::Network) {
                    return Err(Error::Governance(GovernanceError::ScopeForbidden));
                }
                match self.members.get(&member.node) {
                    None => return Err(Error::Governance(GovernanceError::UnknownMember)),
                    Some(entry) if entry.removed.is_some() => {
                        return Err(Error::Governance(GovernanceError::MemberRemoved));
                    }
                    Some(_) => {}
                }
            }
            Action::SetDnsDomain(_)
            | Action::SetNodeName { .. }
            | Action::SetServiceName { .. }
            | Action::SetDnsAlias { .. } => {
                self.check_dns(op, at)?;
            }
            Action::SetNodeDefault(_) => {
                require(mask, MANAGE_ACL)?;
                if scope != Scope::Network {
                    return Err(GovernanceError::ScopeForbidden.into());
                }
            }
            Action::PutAclRule(rule) => {
                require(mask, MANAGE_ACL)?;
                if let Some(current) = self.rules.get(&rule.rule)
                    && !covers(scope, Scope::Resource(current.rule.resource))
                {
                    return Err(Error::Governance(GovernanceError::ScopeForbidden));
                }
                if !covers(scope, Scope::Resource(rule.resource)) {
                    return Err(Error::Governance(GovernanceError::ScopeForbidden));
                }
                if rule.valid_until != PERMANENT && rule.valid_until <= at {
                    return Err(Error::ManagementState(crate::ManagementStateError::Expired));
                }
            }
            Action::RemoveAclRule(remove) => {
                require(mask, MANAGE_ACL)?;
                let current = self
                    .rules
                    .get(&remove.rule)
                    .ok_or(Error::Governance(GovernanceError::UnknownRule))?;
                if !covers(scope, Scope::Resource(current.rule.resource)) {
                    return Err(Error::Governance(GovernanceError::ScopeForbidden));
                }
                check_rule_removal(op, remove.expected, current.op, current.deleted)?;
            }
            Action::PutPacketAclRule(rule) => {
                require(mask, MANAGE_ACL)?;
                if scope != Scope::Network {
                    return Err(Error::Governance(GovernanceError::ScopeForbidden));
                }
                if rule.valid_until != PERMANENT && rule.valid_until <= at {
                    return Err(Error::ManagementState(crate::ManagementStateError::Expired));
                }
            }
            Action::RemovePacketAclRule(remove) => {
                require(mask, MANAGE_ACL)?;
                let current = self
                    .packet_rules
                    .get(&remove.rule)
                    .ok_or(Error::Governance(GovernanceError::UnknownRule))?;
                if scope != Scope::Network {
                    return Err(Error::Governance(GovernanceError::ScopeForbidden));
                }
                check_rule_removal(op, remove.expected, current.op, current.deleted)?;
            }
            Action::PutFirewallRule(put) => {
                require(mask, MANAGE_ACL)?;
                if scope != Scope::Network {
                    return Err(Error::Governance(GovernanceError::ScopeForbidden));
                }
                // 本网只有一份策略，源、目的按连接发起方向填写，与执行检查的端点无关。
                if put.rule.context == crate::SessionScope::Member(self.network).bytes()
                    && put.rule.init_direction != crate::firewall::Direction::LocalToRemote
                {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "firewall direction",
                        reason: "direction is incompatible with context",
                    }));
                }
                if put.rule.valid_until != PERMANENT && put.rule.valid_until <= at {
                    return Err(Error::ManagementState(crate::ManagementStateError::Expired));
                }
                let current = self
                    .firewall_rule_version(&put.rule.context, &put.rule.rule)
                    .unwrap_or(OpId::NONE);
                check_firewall_version(op, put.expected_op, current)?;
            }
            Action::RemoveFirewallRule(remove) => {
                require(mask, MANAGE_ACL)?;
                if scope != Scope::Network {
                    return Err(Error::Governance(GovernanceError::ScopeForbidden));
                }
                let current = self
                    .firewall_rules
                    .get(&(remove.context, remove.rule))
                    .filter(|entry| entry.deleted.is_none())
                    .ok_or(Error::Governance(GovernanceError::FirewallVersionConflict))?;
                check_firewall_version(op, remove.expected_op, current.op)?;
            }
            Action::SetIpPool(pool) => {
                require(mask, MANAGE_IP_POOLS)?;
                if !covers(scope, Scope::Resource(pool.pool.resource())) {
                    return Err(Error::Governance(GovernanceError::ScopeForbidden));
                }
            }
            Action::ReserveAddress(claim) => {
                require(mask, ALLOCATE_ADDRESSES)?;
                if self.guest_addresses.contains_key(&claim.claim) {
                    return Err(Error::Governance(GovernanceError::GuestIdentityConflict));
                }
                if let Some(current) = self.claims.get(&claim.claim)
                    && !covers(scope, Scope::Resource(current.claim.pool.resource()))
                {
                    return Err(Error::Governance(GovernanceError::ScopeForbidden));
                }
                if !covers(scope, Scope::Resource(claim.pool.resource())) {
                    return Err(Error::Governance(GovernanceError::ScopeForbidden));
                }
                let pool = self
                    .pools
                    .get(&claim.pool)
                    .ok_or(Error::ManagementState(crate::ManagementStateError::UnknownPool))?;
                if claim.realm != pool.pool.realm {
                    return Err(Error::ManagementState(crate::ManagementStateError::RealmMismatch));
                }
                if !super::codec::contains(pool.pool.address, pool.pool.prefix_len, claim.address) {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "address claim",
                        reason: "address is outside the pool",
                    }));
                }
                if claim.valid_until != PERMANENT && claim.valid_until <= at {
                    return Err(Error::ManagementState(crate::ManagementStateError::Expired));
                }
                if !self.member_active(&claim.node, at) {
                    return Err(Error::ManagementState(crate::ManagementStateError::NotAMember));
                }
            }
            Action::SetGuestAddress(guest) => {
                require(mask, ALLOCATE_ADDRESSES)?;
                if let Some(current) = self.guest_addresses.get(&guest.claim) {
                    if !covers(scope, Scope::Resource(current.address.pool.resource())) {
                        return Err(Error::Governance(GovernanceError::ScopeForbidden));
                    }
                    if current.address.guest_public != guest.guest_public {
                        return Err(Error::Governance(GovernanceError::GuestIdentityConflict));
                    }
                    if guest.generation <= current.address.generation {
                        return Err(Error::Decode(crate::DecodeError::InvalidValue {
                            field: "guest address generation",
                            reason: "must advance the declaration generation",
                        }));
                    }
                }
                if self.claims.contains_key(&guest.claim)
                    || self.guest_addresses.iter().any(|(id, entry)| {
                        *id != guest.claim
                            && entry.released.is_none()
                            && entry.address.pool == guest.pool
                            && entry.address.guest_public == guest.guest_public
                    })
                {
                    return Err(Error::Governance(GovernanceError::GuestIdentityConflict));
                }
                if !covers(scope, Scope::Resource(guest.pool.resource())) {
                    return Err(Error::Governance(GovernanceError::ScopeForbidden));
                }
                let pool = self
                    .pools
                    .get(&guest.pool)
                    .ok_or(Error::ManagementState(crate::ManagementStateError::UnknownPool))?;
                if pool.pool.kind != PoolKind::Guest {
                    return Err(Error::Governance(GovernanceError::ScopeForbidden));
                }
                if guest.realm != pool.pool.realm {
                    return Err(Error::ManagementState(crate::ManagementStateError::RealmMismatch));
                }
                crate::authorization::SubjectIdentity::guest(self.network, guest.guest_public)?;
                if self.has_member_history(&crate::identity::node_id(&guest.guest_public)) {
                    return Err(Error::Governance(GovernanceError::GuestIdentityConflict));
                }
                if guest.generation == 0 {
                    return Err(Error::Decode(crate::DecodeError::ZeroField {
                        field: "guest address generation",
                    }));
                }
                if guest.valid_until == 0 || (guest.valid_until != PERMANENT && guest.valid_until <= at) {
                    return Err(Error::ManagementState(crate::ManagementStateError::Expired));
                }
                if let Some(address) = guest.guest_address {
                    crate::ipam::validate_address(address)?;
                    let cidr = crate::ipam::validate_pool(pool.pool.address, pool.pool.prefix_len)?;
                    if !cidr.contains(address) || !cidr.usable(address) {
                        return Err(Error::Decode(crate::DecodeError::InvalidValue {
                            field: "guest address",
                            reason: "address is outside the usable pool",
                        }));
                    }
                }
            }
            Action::ReleaseAddress(release) => {
                let (released, pool) = if let Some(entry) = self.claims.get(&release.claim) {
                    (entry.released, entry.claim.pool)
                } else if let Some(entry) = self.guest_addresses.get(&release.claim) {
                    (entry.released, entry.address.pool)
                } else {
                    return Err(Error::ManagementState(crate::ManagementStateError::UnknownClaim));
                };
                if released.is_some() {
                    return Err(Error::Governance(GovernanceError::ClaimReleased));
                }
                require(mask, ALLOCATE_ADDRESSES)?;
                // The scope comes from the committed claim, never from the caller's guess.
                if !covers(scope, Scope::Resource(pool.resource())) {
                    return Err(Error::Governance(GovernanceError::ScopeForbidden));
                }
            }
            Action::SetGuestPolicy(policy) => {
                require(mask, MANAGE_ACL)?;
                if !covers(scope, Scope::Resource(policy.resource)) {
                    return Err(Error::Governance(GovernanceError::ScopeForbidden));
                }
            }
            Action::SetConnectivityPolicy(policy) => {
                require(mask, MANAGE_PEERING)?;
                if !covers(scope, Scope::Resource(node_resource(&policy.node))) {
                    return Err(Error::Governance(GovernanceError::ScopeForbidden));
                }
            }
            Action::PutPeeringRelation(relation) => {
                require(mask, MANAGE_PEERING)?;
                if scope != Scope::Network {
                    return Err(Error::Governance(GovernanceError::ScopeForbidden));
                }
                if relation.remote_network == self.network
                    || relation.remote_network == [0; 6]
                    || relation.remote_root == [0; 32]
                    || relation.remote_root == self.root
                    || relation.generation == 0
                    || relation.expires == 0
                    || relation.not_before == PERMANENT
                    || (relation.expires != PERMANENT && relation.not_before >= relation.expires)
                    || (relation.enabled && relation.expires != PERMANENT && relation.expires <= at)
                {
                    return Err(Error::Governance(GovernanceError::InvalidPeeringPolicy));
                }
                let key = relation.id(self.network, self.root)?.bytes();
                let current = self.peering_relations.get(&key);
                if relation.expected_op != current.map_or(OpId::NONE, |entry| entry.op) {
                    return Err(Error::Governance(GovernanceError::PeeringVersionConflict));
                }
                if let Some(entry) = current {
                    let old = &entry.relation;
                    if relation.generation < old.generation {
                        return Err(Error::Governance(GovernanceError::PeeringVersionConflict));
                    }
                    if relation.generation == old.generation {
                        if !old.enabled && relation.enabled {
                            return Err(Error::Governance(GovernanceError::PeeringVersionConflict));
                        }
                        if old.enabled && !relation.enabled {
                            // 同一代次允许整关系撤销。
                        } else if old.not_before != relation.not_before
                            || old.expires != relation.expires
                            || old.enabled != relation.enabled
                        {
                            return Err(Error::Governance(GovernanceError::PeeringVersionConflict));
                        }
                    }
                }
                check_rule_parent(op, relation.expected_op)?;
            }
            Action::PutPeeringDiscovery(policy) => {
                require(mask, MANAGE_PEERING)?;
                if scope != Scope::Network {
                    return Err(Error::Governance(GovernanceError::ScopeForbidden));
                }
                policy.audience.validate()?;
                policy.targets.validate()?;
                if policy.version == 0
                    || policy.valid_until == 0
                    || policy.fields & !DISCOVERY_FIELDS_ALL != 0
                    || (policy.enabled && policy.valid_until != PERMANENT && policy.valid_until <= at)
                {
                    return Err(Error::Governance(GovernanceError::InvalidPeeringPolicy));
                }
                if !self.peering_relations.contains_key(&policy.relation.bytes()) {
                    return Err(Error::Governance(GovernanceError::UnknownPeeringRelation));
                }
                let current = self.peering_discoveries.get(&policy.relation.bytes());
                if policy.expected_op != current.map_or(OpId::NONE, |entry| entry.op) {
                    return Err(Error::Governance(GovernanceError::PeeringVersionConflict));
                }
                if let Some(entry) = current {
                    let old = &entry.policy;
                    if policy.version < old.version
                        || (policy.version == old.version
                            && (!old.enabled && policy.enabled
                                || old.visibility != policy.visibility
                                || old.audience != policy.audience
                                || old.targets != policy.targets
                                || old.fields != policy.fields
                                || old.dht != policy.dht
                                || old.valid_until != policy.valid_until
                                || (old.enabled && policy.enabled)))
                    {
                        return Err(Error::Governance(GovernanceError::PeeringVersionConflict));
                    }
                }
                check_rule_parent(op, policy.expected_op)?;
            }
            Action::PutPeeringAccessRule(rule) => {
                require(mask, MANAGE_PEERING)?;
                if scope != Scope::Network {
                    return Err(Error::Governance(GovernanceError::ScopeForbidden));
                }
                rule.validate()?;
                if rule.valid_until != PERMANENT && rule.valid_until <= at {
                    return Err(Error::ManagementState(crate::ManagementStateError::Expired));
                }
                if !self.peering_relations.contains_key(&rule.relation.bytes()) {
                    return Err(Error::Governance(GovernanceError::UnknownPeeringRelation));
                }
                let current = self.peering_access_rules.get(&rule.rule);
                if rule.expected_op != current.map_or(OpId::NONE, |entry| entry.deleted.unwrap_or(entry.op)) {
                    return Err(Error::Governance(GovernanceError::PeeringVersionConflict));
                }
                if let Some(entry) = current {
                    let old = &entry.rule;
                    if old.relation != rule.relation || rule.version < old.version {
                        return Err(Error::Governance(GovernanceError::PeeringVersionConflict));
                    }
                    if rule.version == old.version
                        && (old.direction != rule.direction
                            || old.effect != rule.effect
                            || old.subject != rule.subject
                            || old.target != rule.target
                            || old.source != rule.source
                            || old.destination != rule.destination
                            || old.protocol != rule.protocol
                            || old.source_ports != rule.source_ports
                            || old.destination_ports != rule.destination_ports
                            || old.valid_until != rule.valid_until)
                    {
                        return Err(Error::Governance(GovernanceError::PeeringVersionConflict));
                    }
                }
                check_rule_parent(op, rule.expected_op)?;
            }
            Action::RemovePeeringAccessRule(remove) => {
                require(mask, MANAGE_PEERING)?;
                if scope != Scope::Network {
                    return Err(Error::Governance(GovernanceError::ScopeForbidden));
                }
                let current = self
                    .peering_access_rules
                    .get(&remove.rule)
                    .ok_or(Error::Governance(GovernanceError::UnknownRule))?;
                if current.rule.relation != remove.relation {
                    return Err(Error::Governance(GovernanceError::PeeringVersionConflict));
                }
                check_rule_removal(op, remove.expected_op, current.op, current.deleted)?;
            }
            Action::PutPeeringRelayPolicy(policy) => {
                require(mask, MANAGE_PEERING)?;
                if scope != Scope::Network {
                    return Err(Error::Governance(GovernanceError::ScopeForbidden));
                }
                policy.members.validate()?;
                policy.providers.validate()?;
                if policy.version == 0
                    || policy.max_circuits == 0
                    || policy.max_queued_bytes == 0
                    || policy.max_bytes_per_sec == 0
                    || policy.valid_until == 0
                    || (policy.enabled && policy.valid_until != PERMANENT && policy.valid_until <= at)
                {
                    return Err(Error::Governance(GovernanceError::InvalidPeeringPolicy));
                }
                if policy.role == RelayPolicyRole::Provide
                    && !matches!(
                        policy.members,
                        PeeringMemberSelector::Dynamic {
                            group: None,
                            include_future: true
                        }
                    )
                {
                    return Err(Error::Governance(GovernanceError::InvalidPeeringPolicy));
                }
                if !self.peering_relations.contains_key(&policy.relation.bytes()) {
                    return Err(Error::Governance(GovernanceError::UnknownPeeringRelation));
                }
                let current = self
                    .peering_relay_policies
                    .get(&(policy.relation.bytes(), policy.role as u8));
                if policy.expected_op != current.map_or(OpId::NONE, |entry| entry.op) {
                    return Err(Error::Governance(GovernanceError::PeeringVersionConflict));
                }
                if let Some(entry) = current {
                    let old = &entry.policy;
                    if policy.version < old.version
                        || (policy.version == old.version
                            && (!old.enabled && policy.enabled
                                || old.members != policy.members
                                || old.providers != policy.providers
                                || old.max_circuits != policy.max_circuits
                                || old.max_pending != policy.max_pending
                                || old.max_queued_bytes != policy.max_queued_bytes
                                || old.max_bytes_per_sec != policy.max_bytes_per_sec
                                || old.valid_until != policy.valid_until
                                || (old.enabled && policy.enabled)))
                    {
                        return Err(Error::Governance(GovernanceError::PeeringVersionConflict));
                    }
                }
                check_rule_parent(op, policy.expected_op)?;
            }
            Action::PutPeeringResources(policy) => {
                require(mask, MANAGE_PEERING)?;
                if scope != Scope::Network {
                    return Err(Error::Governance(GovernanceError::ScopeForbidden));
                }
                if policy.version == 0
                    || policy.max_sessions == 0
                    || policy.max_circuits == 0
                    || policy.max_queued_bytes == 0
                    || policy.max_bytes_per_sec == 0
                    || policy.valid_until == 0
                    || (policy.enabled && policy.valid_until != PERMANENT && policy.valid_until <= at)
                {
                    return Err(Error::Governance(GovernanceError::InvalidPeeringPolicy));
                }
                if !self.peering_relations.contains_key(&policy.relation.bytes()) {
                    return Err(Error::Governance(GovernanceError::UnknownPeeringRelation));
                }
                let current = self.peering_resources.get(&policy.relation.bytes());
                if policy.expected_op != current.map_or(OpId::NONE, |entry| entry.op) {
                    return Err(Error::Governance(GovernanceError::PeeringVersionConflict));
                }
                if let Some(entry) = current {
                    let old = &entry.policy;
                    if policy.version < old.version
                        || (policy.version == old.version
                            && (!old.enabled && policy.enabled
                                || old.access_forward != policy.access_forward
                                || old.relay_forward != policy.relay_forward
                                || old.max_sessions != policy.max_sessions
                                || old.max_circuits != policy.max_circuits
                                || old.max_pending != policy.max_pending
                                || old.max_queued_bytes != policy.max_queued_bytes
                                || old.max_bytes_per_sec != policy.max_bytes_per_sec
                                || old.valid_until != policy.valid_until
                                || (old.enabled && policy.enabled)))
                    {
                        return Err(Error::Governance(GovernanceError::PeeringVersionConflict));
                    }
                }
                check_rule_parent(op, policy.expected_op)?;
            }
            Action::PutPathPolicy(policy) => {
                require(mask, MANAGE_PEERING)?;
                if scope != Scope::Network {
                    return Err(Error::Governance(GovernanceError::ScopeForbidden));
                }
                super::codec::validate_path_pair(&policy.node, &policy.peer)?;
                let current = self.path_policies.get(&(policy.node, policy.peer));
                let expected = current.map_or(OpId::NONE, |entry| entry.deleted.unwrap_or(entry.op));
                if policy.expected_op != expected {
                    return Err(Error::Governance(GovernanceError::PathVersionConflict));
                }
            }
            Action::RemovePathPolicy(remove) => {
                require(mask, MANAGE_PEERING)?;
                if scope != Scope::Network {
                    return Err(Error::Governance(GovernanceError::ScopeForbidden));
                }
                super::codec::validate_path_pair(&remove.node, &remove.peer)?;
                if !self
                    .path_policy(&remove.node, &remove.peer)
                    .is_some_and(|entry| entry.op == remove.expected_op)
                {
                    return Err(Error::Governance(GovernanceError::PathVersionConflict));
                }
            }
        }
        Ok(())
    }

    /// 提案和封签提交使用同一套容量判定，只有收到合法封签后的拒绝会冻结状态。
    fn capacity(&self, op: &Op, action_len: usize) -> Result<()> {
        if let Some(kind) = self.capacity_refusal(op, action_len) {
            return Err(crate::CapacityError::Governance(kind).into());
        }
        Ok(())
    }

    fn capacity_refusal(&self, op: &Op, action_len: usize) -> Option<CapacityKind> {
        self.exhausted(op.principal(), op.claims.parents.len(), action_len)
            .or_else(|| self.table_refusal(&op.action))
    }

    fn table_refusal(&self, action: &Action) -> Option<CapacityKind> {
        match action {
            Action::AddMember(member) => {
                let present = self
                    .members
                    .get(&member.node)
                    .is_some_and(|entry| entry.removed.is_none());
                (!present && self.configured_member_count() >= MAX_MEMBERS)
                    .then_some(CapacityKind::Table(CapacityTable::Members))
            }
            Action::ReserveAddress(claim) if claim.kind.is_static() => {
                let existing = self
                    .claims
                    .iter()
                    .filter(|(id, entry)| {
                        **id != claim.claim
                            && entry.released.is_none()
                            && entry.claim.kind.is_static()
                            && entry.claim.realm == claim.realm
                    })
                    .count();
                (existing >= crate::ipam::MAX_STATIC_RESERVATIONS_PER_REALM)
                    .then_some(CapacityKind::Table(CapacityTable::Claims))
            }
            Action::SetGuestAddress(guest) => {
                let existing = self
                    .guest_addresses
                    .iter()
                    .filter(|(id, entry)| **id != guest.claim && entry.released.is_none())
                    .count();
                (existing >= MAX_GUEST_ADDRESSES).then_some(CapacityKind::Table(CapacityTable::GuestAddresses))
            }
            // 其余操作只占用治理材料和镜像的字节预算。
            _ => None,
        }
    }

    fn unindex_rule(&mut self, id: &RuleId) {
        let Some(entry) = self.rules.get(id) else {
            return;
        };
        let key = (entry.rule.subject, entry.rule.resource);
        if let Some(ids) = self.acl_index.get_mut(&key) {
            ids.remove(id);
            if ids.is_empty() {
                self.acl_index.remove(&key);
            }
        }
    }

    fn materialize(&mut self, action: &Action, id: OpId, author: PrincipalId, proof: OpId) {
        match action {
            Action::GrantCapability(grant) => {
                self.grants_by_subject.entry(grant.subject).or_default().insert(id);
                self.capabilities.insert(
                    id,
                    Capability {
                        grant: grant.clone(),
                        proof,
                        author,
                        revoked: None,
                    },
                );
            }
            Action::RevokeCapability(revoke) => {
                self.revocations.insert(revoke.grant, id);
                if let Some(entry) = self.capabilities.get_mut(&revoke.grant) {
                    entry.revoked = Some(id);
                }
            }
            Action::AddMember(member) => {
                self.members.insert(
                    member.node,
                    MemberEntry {
                        member: member.clone(),
                        op: id,
                        removed: None,
                    },
                );
            }
            Action::SetDnsDomain(domain) => self.dns.domain = Some((domain.clone(), id)),
            Action::SetNodeName { node, name } => self.dns.set(NameOwner::Node(*node), name, id),
            Action::SetServiceName { service, name } => self.dns.set(NameOwner::Service(*service), name, id),
            Action::SetDnsAlias { name, target } => self.dns.set_alias(name, target, id),
            Action::RemoveMember(member) => {
                self.dns.nodes.remove(&member.node);
                self.dns.versions.remove(&NameOwner::Node(member.node));
                if let Some(entry) = self.members.get_mut(&member.node) {
                    entry.removed = Some(id);
                }
            }
            Action::SetNodeDefault(effect) => {
                self.node_default_first.get_or_insert((*effect, id));
                self.node_default = Some((*effect, id));
            }
            Action::PutAclRule(rule) => {
                self.unindex_rule(&rule.rule);
                self.acl_index
                    .entry((rule.subject, rule.resource))
                    .or_default()
                    .insert(rule.rule);
                self.rules.insert(
                    rule.rule,
                    RuleEntry {
                        rule: rule.clone(),
                        op: id,
                        deleted: None,
                    },
                );
            }
            Action::RemoveAclRule(remove) => {
                self.unindex_rule(&remove.rule);
                if let Some(entry) = self.rules.get_mut(&remove.rule) {
                    entry.deleted = Some(id);
                }
            }
            Action::PutPacketAclRule(rule) => {
                if let Some(previous) = self.packet_rules.get(&rule.rule) {
                    self.packet_filters.remove(&previous.rule);
                }
                self.packet_filters.insert(rule);
                self.packet_rules.insert(
                    rule.rule,
                    PacketRuleEntry {
                        rule: rule.clone(),
                        op: id,
                        deleted: None,
                    },
                );
            }
            Action::RemovePacketAclRule(remove) => {
                if let Some(entry) = self.packet_rules.get_mut(&remove.rule) {
                    self.packet_filters.remove(&entry.rule);
                    entry.deleted = Some(id);
                }
            }
            Action::PutFirewallRule(put) => {
                self.firewall_by_context
                    .entry(put.rule.context)
                    .or_default()
                    .insert(put.rule.rule);
                self.firewall_rules.insert(
                    (put.rule.context, put.rule.rule),
                    FirewallRuleEntry {
                        put: put.clone(),
                        op: id,
                        deleted: None,
                    },
                );
            }
            Action::RemoveFirewallRule(remove) => {
                if let Some(rules) = self.firewall_by_context.get_mut(&remove.context) {
                    rules.remove(&remove.rule);
                    if rules.is_empty() {
                        self.firewall_by_context.remove(&remove.context);
                    }
                }
                if let Some(entry) = self.firewall_rules.get_mut(&(remove.context, remove.rule)) {
                    entry.deleted = Some(id);
                }
            }
            Action::SetIpPool(pool) => {
                self.pools.insert(
                    pool.pool,
                    PoolEntry {
                        pool: pool.clone(),
                        op: id,
                    },
                );
            }
            Action::ReserveAddress(claim) => {
                self.claims.insert(
                    claim.claim,
                    AddressClaimEntry {
                        claim: claim.clone(),
                        op: id,
                        released: None,
                    },
                );
            }
            Action::SetGuestAddress(guest) => {
                self.guest_addresses.insert(
                    guest.claim,
                    GuestAddressEntry {
                        address: guest.clone(),
                        op: id,
                        released: None,
                    },
                );
            }
            Action::ReleaseAddress(release) => {
                if let Some(entry) = self.claims.get_mut(&release.claim) {
                    entry.released = Some(id);
                } else if let Some(entry) = self.guest_addresses.get_mut(&release.claim) {
                    entry.released = Some(id);
                }
            }
            Action::SetGuestPolicy(policy) => {
                self.guests.insert(
                    policy.resource,
                    GuestEntry {
                        policy: policy.clone(),
                        op: id,
                    },
                );
            }
            Action::SetConnectivityPolicy(policy) => {
                self.connectivity.insert(
                    policy.node,
                    ConnectivityEntry {
                        policy: policy.clone(),
                        op: id,
                    },
                );
            }
            Action::PutPeeringRelation(relation) => {
                if let Ok(key) = relation.id(self.network, self.root) {
                    self.peering_relations.insert(
                        key.bytes(),
                        PeeringRelationEntry {
                            relation: relation.clone(),
                            op: id,
                        },
                    );
                }
            }
            Action::PutPeeringDiscovery(policy) => {
                self.peering_discoveries.insert(
                    policy.relation.bytes(),
                    PeeringDiscoveryEntry {
                        policy: policy.clone(),
                        op: id,
                    },
                );
            }
            Action::PutPeeringAccessRule(rule) => {
                if let Some(old) = self.peering_access_rules.get(&rule.rule)
                    && let Some(ids) = self.peering_access_index.get_mut(&old.rule.relation.bytes())
                {
                    ids.remove(&rule.rule);
                    if ids.is_empty() {
                        self.peering_access_index.remove(&old.rule.relation.bytes());
                    }
                }
                self.peering_access_index
                    .entry(rule.relation.bytes())
                    .or_default()
                    .insert(rule.rule);
                self.peering_access_rules.insert(
                    rule.rule,
                    PeeringAccessRuleEntry {
                        rule: rule.clone(),
                        op: id,
                        deleted: None,
                    },
                );
            }
            Action::RemovePeeringAccessRule(remove) => {
                if let Some(ids) = self.peering_access_index.get_mut(&remove.relation.bytes()) {
                    ids.remove(&remove.rule);
                    if ids.is_empty() {
                        self.peering_access_index.remove(&remove.relation.bytes());
                    }
                }
                if let Some(entry) = self.peering_access_rules.get_mut(&remove.rule) {
                    entry.deleted = Some(id);
                }
            }
            Action::PutPeeringRelayPolicy(policy) => {
                self.peering_relay_policies.insert(
                    (policy.relation.bytes(), policy.role as u8),
                    PeeringRelayPolicyEntry {
                        policy: policy.clone(),
                        op: id,
                    },
                );
            }
            Action::PutPeeringResources(policy) => {
                self.peering_resources.insert(
                    policy.relation.bytes(),
                    PeeringResourcesEntry {
                        policy: policy.clone(),
                        op: id,
                    },
                );
            }
            Action::PutPathPolicy(policy) => {
                self.path_policies.insert(
                    (policy.node, policy.peer),
                    PathPolicyEntry {
                        node: policy.node,
                        peer: policy.peer,
                        enforcement: policy.enforcement,
                        route: policy.route,
                        family: policy.family,
                        op: id,
                        expected_op: policy.expected_op,
                        deleted: None,
                    },
                );
            }
            Action::RemovePathPolicy(remove) => {
                if let Some(entry) = self.path_policies.get_mut(&(remove.node, remove.peer)) {
                    entry.deleted = Some(id);
                }
            }
        }
    }

    fn apply(&mut self, commit: Commit, id: OpId, commit_id: CommitId, bytes: usize, fact: usize) -> Apply {
        let at = commit.committed_at;
        let author = commit.op.principal();
        self.materialize(&commit.op.action, id, author, commit.op.claims.capability_proof);
        self.authors
            .entry(author)
            .or_default()
            .insert(commit.op.claims.author_seq, id);
        self.ops.insert(id, commit.seq);
        self.head = (commit.seq, commit_id);
        self.commit_ids.insert(commit.seq, commit_id);
        self.head_at = at;
        // Both sizes were proved by the capacity gate; nothing mutates before it passes.
        self.commit_bytes += bytes;
        // 两次压缩之间按每个操作一行保守计费，压缩时按实际保留的行重新计算。
        self.fact_bytes += fact;
        self.commits.insert(commit.seq, commit);
        Apply::Inserted
    }
}

fn check_rule_removal(op: &Op, expected: OpId, current: OpId, deleted: Option<OpId>) -> Result<()> {
    if deleted.is_some() {
        return Err(GovernanceError::RuleRemoved.into());
    }
    if current != expected {
        return Err(GovernanceError::StaleRule.into());
    }
    check_rule_parent(op, expected)
}

fn check_firewall_version(op: &Op, expected: OpId, current: OpId) -> Result<()> {
    if expected != current {
        return Err(Error::Governance(GovernanceError::FirewallVersionConflict));
    }
    check_rule_parent(op, expected)
}

fn check_rule_parent(op: &Op, expected: OpId) -> Result<()> {
    if expected != OpId::NONE && !op.claims.parents.contains(&expected) {
        return Err(Error::Governance(GovernanceError::MissingRuleParent));
    }
    Ok(())
}

fn require(mask: u16, bits: u16) -> Result<()> {
    if mask & bits != bits {
        Err(Error::Governance(GovernanceError::MissingPermission))
    } else {
        Ok(())
    }
}

/// `Scope::Network` covers everything; a resource scope covers only that exact resource.
fn covers(outer: Scope, inner: Scope) -> bool {
    match (outer, inner) {
        (Scope::Network, _) => true,
        (Scope::Resource(outer), Scope::Resource(inner)) => outer == inner,
        (Scope::Resource(_), Scope::Network) => false,
    }
}

/// 已提交的声明原文，保留过期项，跳过已移除项。仅供配置导出和差异计算。
pub struct Declarations<'a> {
    state: &'a State,
}

impl Declarations<'_> {
    pub fn network(&self) -> NetworkId {
        self.state.network()
    }

    pub fn node_default(&self) -> Option<Effect> {
        self.state.node_default()
    }

    pub fn epoch(&self) -> u64 {
        self.state.epoch()
    }

    /// 声明的并发条件只覆盖当前可导出的记录，不包含运行租约和自动固定地址。
    pub(crate) fn declaration_versions(&self) -> BTreeMap<String, OpId> {
        use crate::encoding::hex;
        let state = self.state;
        let mut versions = BTreeMap::new();
        if let Some((_, op)) = state.node_default {
            versions.insert("node_default".into(), op);
        }
        if let Some((_, op)) = &state.dns.domain {
            versions.insert("dns_domain".into(), *op);
        }
        for (owner, op) in &state.dns.versions {
            if state.dns.name(*owner).is_some() {
                let key = match owner {
                    NameOwner::Node(id) => format!("node_names:{}", hex(id)),
                    NameOwner::Service(id) => format!("service_names:{}", hex(id)),
                };
                versions.insert(key, *op);
            }
        }
        for name in state.dns.aliases.keys() {
            versions.insert(format!("dns_aliases:{name}"), state.dns.alias_versions[name]);
        }
        for member in self.members() {
            versions.insert(format!("members:{}", hex(&member.node)), state.members[&member.node].op);
        }
        for (id, entry) in &state.pools {
            versions.insert(format!("ip_pools:{id}"), entry.op);
        }
        for claim in self.claims().filter(|claim| claim.kind == AddressClaimKind::Static) {
            versions.insert(
                format!("ip_reservations:{}", claim.claim),
                state.claims[&claim.claim].op,
            );
        }
        for guest in self.guest_addresses() {
            versions.insert(
                format!("guest_addresses:{}", guest.claim),
                state.guest_addresses[&guest.claim].op,
            );
        }
        for (id, entry) in &state.guests {
            versions.insert(format!("guest_policies:{id}"), entry.op);
        }
        for (node, entry) in &state.connectivity {
            versions.insert(format!("connectivity_policies:{}", hex(node)), entry.op);
        }
        versions
    }

    pub fn members(&self) -> impl Iterator<Item = &AddMember> {
        self.state
            .members
            .values()
            .filter(|entry| entry.removed.is_none())
            .map(|entry| &entry.member)
    }

    pub fn rules(&self) -> impl Iterator<Item = (&PutAclRule, OpId)> {
        self.state
            .rules
            .values()
            .filter(|entry| entry.deleted.is_none())
            .map(|entry| (&entry.rule, entry.op))
    }

    pub fn packet_rules(&self) -> impl Iterator<Item = (&PacketFilterRule, OpId)> {
        self.state
            .packet_rules
            .values()
            .filter(|entry| entry.deleted.is_none())
            .map(|entry| (&entry.rule, entry.op))
    }

    /// 只读声明及其当前版本。已删除的键只保留恢复所需的并发条件。
    pub fn policy_versions(&self) -> Vec<(Action, OpId, bool)> {
        let mut rows = Vec::new();
        for entry in self.state.firewall_rules.values() {
            rows.push((
                Action::PutFirewallRule(entry.put.clone()),
                entry.deleted.unwrap_or(entry.op),
                entry.deleted.is_some(),
            ));
        }
        for e in self.state.path_policies.values() {
            rows.push((
                Action::PutPathPolicy(PutPathPolicy {
                    node: e.node,
                    peer: e.peer,
                    enforcement: e.enforcement,
                    route: e.route,
                    family: e.family,
                    expected_op: e.expected_op,
                }),
                e.deleted.unwrap_or(e.op),
                e.deleted.is_some(),
            ));
        }
        for e in self.state.peering_relations.values() {
            rows.push((Action::PutPeeringRelation(e.relation.clone()), e.op, false));
        }
        for e in self.state.peering_discoveries.values() {
            rows.push((Action::PutPeeringDiscovery(e.policy.clone()), e.op, false));
        }
        for e in self.state.peering_access_rules.values() {
            rows.push((
                Action::PutPeeringAccessRule(e.rule.clone()),
                e.deleted.unwrap_or(e.op),
                e.deleted.is_some(),
            ));
        }
        for e in self.state.peering_relay_policies.values() {
            rows.push((Action::PutPeeringRelayPolicy(e.policy.clone()), e.op, false));
        }
        for e in self.state.peering_resources.values() {
            rows.push((Action::PutPeeringResources(e.policy.clone()), e.op, false));
        }
        rows
    }

    pub fn governance_root(&self) -> [u8; 32] {
        self.state.root
    }

    /// 重建治理代时可导出的防火墙规则，不含已删除规则。
    pub fn firewall_rules(&self) -> impl Iterator<Item = &FirewallRule> {
        self.state
            .firewall_rules
            .values()
            .filter(|entry| entry.deleted.is_none())
            .map(|entry| &entry.put.rule)
    }

    pub fn pools(&self) -> impl Iterator<Item = &SetIpPool> {
        self.state.pools.values().map(|entry| &entry.pool)
    }

    pub fn claims(&self) -> impl Iterator<Item = &ReserveAddress> {
        self.state
            .claims
            .values()
            .filter(|entry| entry.released.is_none())
            .map(|entry| &entry.claim)
    }

    pub fn guest_addresses(&self) -> impl Iterator<Item = &SetGuestAddress> {
        self.state
            .guest_addresses
            .values()
            .filter(|entry| entry.released.is_none())
            .map(|entry| &entry.address)
    }

    pub fn guest_policies(&self) -> impl Iterator<Item = &SetGuestPolicy> {
        self.state.guests.values().map(|entry| &entry.policy)
    }

    pub fn connectivity_policies(&self) -> impl Iterator<Item = &SetConnectivityPolicy> {
        self.state.connectivity.values().map(|entry| &entry.policy)
    }

    /// Live directed path policies; removed keys carry no declaration to restore.
    pub fn path_policies(&self) -> Vec<&PathPolicyEntry> {
        self.state
            .path_policies
            .values()
            .filter(|entry| entry.deleted.is_none())
            .collect()
    }

    /// Grants the chain has seen, with the op that revoked each (`None` when still live).
    /// Revocation is a governance fact of the old epoch; the new one starts without it.
    pub fn capabilities(&self) -> Vec<(OpId, &GrantCapability, Option<OpId>)> {
        self.state
            .capabilities
            .iter()
            .map(|(id, entry)| (*id, &entry.grant, self.state.revocations.get(id).copied()))
            .collect()
    }
}
