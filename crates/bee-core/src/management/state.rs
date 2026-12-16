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
pub(super) use checkpoint::MAX_HISTORY_ROWS;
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

#[derive(Clone)]
struct RuleEntry {
    rule: PutAclRule,
    op: OpId,
    deleted: Option<OpId>,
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

#[derive(Clone)]
struct AddressClaimEntry {
    claim: ReserveAddress,
    op: OpId,
    released: Option<OpId>,
}

#[derive(Clone)]
struct GuestEntry {
    policy: SetGuestPolicy,
    op: OpId,
}

#[derive(Clone)]
struct ConnectivityEntry {
    policy: SetConnectivityPolicy,
    op: OpId,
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
    rules: BTreeMap<RuleId, RuleEntry>,
    /// 仅索引未删除的规则。恢复检查点和重放提交均通过 materialize 重建。
    acl_index: BTreeMap<(NodeId, ResourceId), BTreeSet<RuleId>>,
    packet_rules: BTreeMap<RuleId, PacketRuleEntry>,
    /// 逐包匹配只遍历未删除的规则，保留过期时间供查询时判断。
    packet_filters: Vec<PacketFilterRule>,
    firewall_rules: BTreeMap<([u8; 32], RuleId), FirewallRuleEntry>,
    firewall_by_context: BTreeMap<[u8; 32], BTreeSet<RuleId>>,
    pools: BTreeMap<PoolId, PoolEntry>,
    claims: BTreeMap<AddressClaimId, AddressClaimEntry>,
    guests: BTreeMap<ResourceId, GuestEntry>,
    connectivity: BTreeMap<NodeId, ConnectivityEntry>,
    path_policies: BTreeMap<(NodeId, NodeId), PathPolicyEntry>,
    peering_approvals: BTreeMap<[u8; 32], PeeringApprovalEntry>,
    diagnostics: Vec<Diagnostic>,
}

impl State {
    pub fn new(network: NetworkId, root: [u8; 32], epoch: u64) -> Result<Self> {
        if network == [0; 6] {
            return Err(Error::Invalid("MANAGEMENT_ZERO_NETWORK"));
        }
        if root == [0; 32] {
            return Err(Error::Invalid("MANAGEMENT_ZERO_ROOT"));
        }
        if epoch == 0 {
            return Err(Error::Invalid("MANAGEMENT_ZERO_EPOCH"));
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
            rules: BTreeMap::new(),
            acl_index: BTreeMap::new(),
            packet_rules: BTreeMap::new(),
            packet_filters: Vec::new(),
            firewall_rules: BTreeMap::new(),
            firewall_by_context: BTreeMap::new(),
            pools: BTreeMap::new(),
            claims: BTreeMap::new(),
            guests: BTreeMap::new(),
            connectivity: BTreeMap::new(),
            path_policies: BTreeMap::new(),
            peering_approvals: BTreeMap::new(),
            diagnostics: Vec::new(),
        })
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
    pub fn peering_approval(&self, key: &[u8; 32]) -> Option<&PeeringApprovalEntry> {
        if self.unavailable {
            return None;
        }
        self.peering_approvals.get(key)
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
            .ok_or(Error::Invalid("MANAGEMENT_AUTHOR_SEQUENCE_EXHAUSTED"))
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
                || self
                    .matching_grants(principal, permission, scope, at)
                    .next()
                    .is_some())
    }

    fn can_request(&self, principal: PrincipalId, permission: u16) -> bool {
        !self.unavailable
            && !self.isolated.contains(&principal)
            && permission != 0
            && permission & !PERMISSIONS == 0
    }

    pub fn permission_expiry(
        &self,
        principal: PrincipalId,
        permission: u16,
        scope: Scope,
        at: u64,
    ) -> Option<u64> {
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

    pub fn capability_for(
        &self,
        principal: PrincipalId,
        permission: u16,
        scope: Scope,
        at: u64,
    ) -> Option<OpId> {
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
        self.guests.get(resource).map(|entry| GuestPolicyView {
            resource: *resource,
            enabled: entry.policy.enabled,
            max_lease_secs: entry.policy.max_lease_secs,
            op: entry.op,
        })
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
    pub fn configured_connectivity_policies(&self) -> Vec<ConnectivityPolicyView> {
        self.connectivity
            .keys()
            .filter_map(|node| self.configured_connectivity_policy(node))
            .collect()
    }

    fn configured_connectivity_policy(&self, node: &NodeId) -> Option<ConnectivityPolicyView> {
        if self.unavailable {
            return None;
        }
        let entry = self.connectivity.get(node)?;
        Some(ConnectivityPolicyView {
            node: *node,
            mapping_allow: entry.policy.mapping_allow,
            dht_allow: entry.policy.dht_allow,
            op: entry.op,
        })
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

    /// Page through retained commits without cloning the entire history.
    pub fn retained_commits(&self, offset: usize, limit: usize) -> Vec<&Commit> {
        self.commits
            .values()
            .skip(offset)
            .take(limit.min(100))
            .collect()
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
            return Err(Error::Invalid("MANAGEMENT_UNAVAILABLE"));
        }
        if history.len() > MAX_COMMITS {
            return Err(Error::Invalid("MANAGEMENT_CAPACITY"));
        }
        if history.len() < self.head.0 as usize {
            return Err(Error::Invalid("MANAGEMENT_STALE_SNAPSHOT"));
        }
        for (index, commit) in history.iter().enumerate() {
            if commit.seq != index as u64 + 1 {
                return Err(Error::Invalid("MANAGEMENT_BAD_HISTORY_ORDER"));
            }
            if commit.seq <= self.head.0 && self.commit_ids.get(&commit.seq) != Some(&commit.id()?)
            {
                return Err(Error::Invalid("MANAGEMENT_SNAPSHOT_CONFLICT"));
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
        self.diagnose("MANAGEMENT_ROOT_EQUIVOCATION", subject);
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
        self.termination
            .or_else(|| self.unavailable.then(|| self.classify()))
    }
    /// Byte-budget usage from the same counters [`State::admits`] decides on.
    pub fn usage(&self) -> Usage {
        Usage {
            ops: self.ops.len(),
            material_used: self.material_size(),
            material_limit: checkpoint::MATERIAL_BUDGET,
            image_used: self.image_size(),
            image_limit: checkpoint::IMAGE_BUDGET,
        }
    }
    /// A latched state's committed declarations, read straight from the tables.
    ///
    /// Every normal accessor returns empty or `Deny` once [`State::is_unavailable`] latches,
    /// deliberately: a latched chain must not authorize anything. That same guard also hides
    /// the facts from the one offline operation that needs them, rebuilding governance under
    /// a new epoch. This view skips only that guard. It never authorizes on its own — callers
    /// must treat it as a starting point for a new root-signed chain, not as a decision.
    ///
    /// The tables are consistent because `accept` returns before `apply` when it latches, so a
    /// latched state holds exactly the last commit it successfully applied.
    pub fn salvage(&self) -> Salvage<'_> {
        Salvage { state: self }
    }

    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }

    /// Verifies a proposal against pre-commit state and returns the next seal without
    /// publishing it or advancing this state. Persist the returned commit elsewhere.
    pub fn prepare(&self, op: Op, root: &Identity, at: u64) -> Result<Commit> {
        if self.unavailable {
            return Err(Error::Invalid("MANAGEMENT_UNAVAILABLE"));
        }
        if root.public() != self.root {
            return Err(Error::Invalid("MANAGEMENT_BAD_ROOT"));
        }
        self.validate_proposal(&op, at)?;
        Commit::signed(root, op, self.head.0 + 1, self.head.1, at)
    }

    /// 检查新提案当前的权限与对象条件；签名和提交校验仍由原有入口执行。
    /// 缺少 proof 时拒绝授权，不将其作为可等待的父依赖。
    pub fn check_unsigned_authorization(&self, op: &Op, at: u64) -> Result<()> {
        self.check_header(op, at)?;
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
            Action::RemoveAclRule(remove)
                if mask & MANAGE_ACL == MANAGE_ACL && scope == Scope::Network =>
            {
                !self.ops.contains_key(&remove.expected)
                    && op.claims.parents.contains(&remove.expected)
            }
            Action::RemovePacketAclRule(remove)
                if mask & MANAGE_ACL == MANAGE_ACL && scope == Scope::Network =>
            {
                !self.ops.contains_key(&remove.expected)
                    && op.claims.parents.contains(&remove.expected)
            }
            Action::PutFirewallRule(put)
                if mask & MANAGE_ACL == MANAGE_ACL && scope == Scope::Network =>
            {
                self.missing_firewall_parent(op, put.expected_op)
            }
            Action::RemoveFirewallRule(remove)
                if mask & MANAGE_ACL == MANAGE_ACL && scope == Scope::Network =>
            {
                self.missing_firewall_parent(op, remove.expected_op)
            }
            _ => false,
        };
        if missing_target {
            return Err(Error::Invalid("MANAGEMENT_MISSING_DEPS"));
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
            return Err(Error::Invalid("MANAGEMENT_UNAVAILABLE"));
        }
        if op.claims.network != self.network || op.claims.epoch != self.epoch {
            return Err(Error::Invalid("MANAGEMENT_DENIED"));
        }
        self.check_origin(op, at)
    }

    fn current_authority(&self, op: &Op, at: u64) -> Result<(u16, Scope)> {
        match self.authority(op, at) {
            Err(Error::Invalid("MANAGEMENT_MISSING_DEPS")) => {
                Err(Error::Invalid("MANAGEMENT_BAD_PROOF"))
            }
            result => result,
        }
    }

    /// Nodes may check a proposal before relaying it; this does not confirm or apply it.
    pub fn validate_proposal(&self, op: &Op, at: u64) -> Result<()> {
        if self.unavailable {
            return Err(Error::Invalid("MANAGEMENT_UNAVAILABLE"));
        }
        op.verify(self.network, self.epoch, at)?;
        let id = op.id()?;
        if self.ops.contains_key(&id) {
            return Err(Error::Invalid("MANAGEMENT_OP_RESUBMITTED"));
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
            return Err(Error::Invalid("MANAGEMENT_UNAVAILABLE"));
        }
        commit.verify(&self.root, self.network, self.epoch)?;
        let id = commit.op.id()?;
        let commit_id = commit.id()?;
        if commit.seq <= self.head.0 {
            if self.commit_ids.get(&commit.seq) == Some(&commit_id) {
                return Ok(Apply::Duplicate);
            }
            self.terminate(Termination::Fork);
            self.diagnose("MANAGEMENT_ROOT_EQUIVOCATION", *commit_id.as_bytes());
            return Err(Error::Invalid("MANAGEMENT_ROOT_EQUIVOCATION"));
        }
        if self.ops.contains_key(&id) {
            return Err(Error::Invalid("MANAGEMENT_OP_RESUBMITTED"));
        }
        if commit.seq > self.head.0 + 1 {
            return Err(Error::Invalid("MANAGEMENT_MISSING_DEPS"));
        }
        if commit.previous != self.head.1 {
            return Err(Error::Invalid("MANAGEMENT_PREVIOUS_MISMATCH"));
        }
        if let Err(error) = self.check_author(&commit.op, &id) {
            self.isolated.insert(commit.op.principal());
            self.diagnose("MANAGEMENT_AUTHOR_EQUIVOCATION", *id.as_bytes());
            return Err(error);
        }
        self.check(&commit.op, commit.committed_at)?;
        let action = commit.op.action.encode()?.len();
        if let Some(kind) = self.capacity_refusal(&commit.op, action) {
            // A valid, authorized record that cannot be retained is persisting-unavailable.
            // The diagnostic names the seal that overflowed so `node.status` can explain it
            // after the fact; it costs one bounded row and never blocks the latch.
            self.terminate(Termination::Capacity(kind));
            self.diagnose("MANAGEMENT_CAPACITY", *commit_id.as_bytes());
            return Err(Error::Invalid("MANAGEMENT_CAPACITY"));
        }
        let bytes = 2 + super::codec::commit_len(&commit.op, action);
        Ok(self.apply(
            commit,
            id,
            commit_id,
            bytes,
            checkpoint::FACT_FIXED + action,
        ))
    }

    /// A grant that is currently valid, including every ancestor in its proof chain.
    /// Committed grants and any direct revocation. Effective permissions still use `permits`.
    pub fn configured_capabilities(
        &self,
    ) -> impl Iterator<Item = (OpId, &GrantCapability, Option<OpId>)> {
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
        self.configured_member(node)
            .filter(|member| at < member.expires)
    }

    // 删除记录仍用于拒绝旧快照和身份复用，但不占当前成员名额。
    fn configured_member_count(&self) -> usize {
        self.members
            .values()
            .filter(|entry| entry.removed.is_none())
            .count()
    }

    /// Committed, non-removed membership declarations, including expired entries.
    /// Use [`Self::member`] for authorization.
    pub fn configured_members(&self) -> Vec<MemberView> {
        self.members
            .keys()
            .filter_map(|node| self.configured_member(node))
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
        Some(MemberView {
            node: *node,
            expires: entry.member.expires,
            relay: entry.member.relay,
            data: entry.member.data,
            group: entry.member.group,
            op: entry.op,
        })
    }

    /// 组授权仅用于节点间数据流量，不能授予服务资源。显式规则优先。
    pub fn node_acl(&self, subject: &NodeId, destination: &NodeId, at: u64) -> Result<Access> {
        let data_member = |id: &NodeId| {
            self.member(id, at)
                .filter(|member| member.data)
                .ok_or(Error::Invalid("MANAGEMENT_MEMBER_DATA_DENIED"))
        };
        let source = data_member(subject)?;
        let target = data_member(destination)?;
        let access = self.acl(subject, &node_resource(destination), at);
        if access == Access::Absent
            && subject != destination
            && source.group.is_some()
            && source.group == target.group
        {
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
        if allowed {
            Access::Allow
        } else {
            Access::Absent
        }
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
        Some(RuleView {
            rule: *rule,
            subject: entry.rule.subject,
            resource: entry.rule.resource,
            effect: entry.rule.effect,
            valid_until: entry.rule.valid_until,
            op: entry.op,
        })
    }

    pub fn rules(&self) -> Vec<RuleView> {
        self.rules
            .keys()
            .filter_map(|rule| self.rule(rule))
            .collect()
    }

    pub fn has_active_packet_rules(&self, at: u64) -> bool {
        self.packet_filters.iter().any(|rule| at < rule.valid_until)
    }

    /// 治理不可用时拒绝报文，已删除的历史规则不参与匹配。
    pub fn packet_acl(&self, src: NodeId, dst: NodeId, packet: &[u8], at: u64) -> Access {
        if self.unavailable {
            return Access::Deny;
        }
        let rules = self
            .packet_filters
            .iter()
            .filter(|rule| at < rule.valid_until);
        packet_acl::evaluate_validated(rules, src, dst, packet)
    }

    /// All committed packet rules and their versions, including expired rules.
    pub fn configured_packet_acls(&self) -> Vec<(PacketFilterRule, OpId)> {
        self.packet_rules
            .keys()
            .filter_map(|id| self.packet_rule(id))
            .collect()
    }

    pub fn packet_rule(&self, id: &RuleId) -> Option<(PacketFilterRule, OpId)> {
        if self.unavailable {
            return None;
        }
        let entry = self.packet_rules.get(id)?;
        entry
            .deleted
            .is_none()
            .then(|| (entry.rule.clone(), entry.op))
    }

    /// 当前所有已提交的防火墙规则及操作 ID，包括过期规则，不含已删除规则。
    pub fn configured_all_firewall_rules(&self) -> Vec<(FirewallRule, OpId)> {
        if self.unavailable {
            return Vec::new();
        }
        self.firewall_rules
            .values()
            .filter(|entry| entry.deleted.is_none())
            .map(|entry| (entry.put.rule.clone(), entry.op))
            .collect()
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
        Some(PoolView {
            pool: *pool,
            realm: entry.pool.realm,
            address: entry.pool.address,
            prefix_len: entry.pool.prefix_len,
            kind: entry.pool.kind,
            lease_secs: entry.pool.lease_secs,
            op: entry.op,
        })
    }

    pub fn pools(&self) -> Vec<PoolView> {
        self.pools
            .keys()
            .filter_map(|pool| self.pool(pool))
            .collect()
    }

    /// Reserved claims; two static claims for one address are both kept for IPAM to judge.
    pub fn claims(&self) -> Vec<AddressClaimView> {
        if self.unavailable {
            return Vec::new();
        }
        self.claims
            .iter()
            .filter(|(_, entry)| entry.released.is_none())
            .map(|(claim, entry)| AddressClaimView {
                claim: *claim,
                realm: entry.claim.realm,
                pool: entry.claim.pool,
                node: entry.claim.node,
                address: entry.claim.address,
                kind: entry.claim.kind,
                generation: entry.claim.generation,
                valid_until: entry.claim.valid_until,
                op: entry.op,
            })
            .collect()
    }

    pub fn guest_policies(&self) -> Vec<GuestPolicyView> {
        if self.unavailable {
            return Vec::new();
        }
        self.guests
            .iter()
            .map(|(resource, entry)| GuestPolicyView {
                resource: *resource,
                enabled: entry.policy.enabled,
                max_lease_secs: entry.policy.max_lease_secs,
                op: entry.op,
            })
            .collect()
    }

    /// Records a bounded latch reason. The row is part of the encoded image, which is why
    /// [`State::admits`] always reserves one: a latch can then never leave a state the
    /// encoder refuses to write, and the reason survives a restart.
    fn diagnose(&mut self, code: &'static str, subject: [u8; 32]) {
        if self.diagnostics.len() >= MAX_DIAGNOSTICS {
            self.diagnostics.remove(0);
        }
        self.diagnostics.push(Diagnostic { code, subject });
    }

    /// Authority of the author at `at`: the proof grant's mask and scope, or the root.
    fn authority(&self, op: &Op, at: u64) -> Result<(u16, Scope)> {
        let author = op.principal();
        let proof = op.claims.capability_proof;
        if proof == OpId::NONE {
            if author != principal_id(&self.root) {
                return Err(Error::Invalid("MANAGEMENT_PROOF_REQUIRED"));
            }
            return Ok((PERMISSIONS, Scope::Network));
        }
        let grant = self.active_capability(&proof, at)?;
        if grant.grant.subject != author {
            return Err(Error::Invalid("MANAGEMENT_PROOF_SUBJECT"));
        }
        Ok((grant.grant.mask, grant.grant.scope))
    }

    fn active_capability(&self, grant: &OpId, at: u64) -> Result<&Capability> {
        let target = match self.capabilities.get(grant) {
            Some(entry) => entry,
            None if self.ops.contains_key(grant) => {
                return Err(Error::Invalid("MANAGEMENT_BAD_PROOF"));
            }
            None => return Err(Error::Invalid("MANAGEMENT_MISSING_DEPS")),
        };
        let mut cursor = *grant;
        for _ in 0..MAX_PROOF_DEPTH {
            let entry = self
                .capabilities
                .get(&cursor)
                .ok_or(Error::Invalid("MANAGEMENT_PROOF_DEPTH"))?;
            if entry.revoked.is_some() {
                return Err(Error::Invalid("MANAGEMENT_REVOKED_CAPABILITY"));
            }
            if at < entry.grant.not_before || at >= entry.grant.expires {
                return Err(Error::Invalid("MANAGEMENT_EXPIRED_CAPABILITY"));
            }
            if entry.proof == OpId::NONE {
                return Ok(target);
            }
            cursor = entry.proof;
        }
        Err(Error::Invalid("MANAGEMENT_PROOF_DEPTH"))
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
                .ok_or(Error::Invalid("MANAGEMENT_UNKNOWN_CAPABILITY"))?;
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
            return Err(Error::Invalid("MANAGEMENT_AUTHOR_EQUIVOCATION"));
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
            return Err(Error::Invalid("MANAGEMENT_TIME_REGRESSION"));
        }
        if self.isolated.contains(&op.principal()) {
            return Err(Error::Invalid("MANAGEMENT_AUTHOR_ISOLATED"));
        }
        Ok(())
    }

    fn check_parents(&self, op: &Op) -> Result<()> {
        for parent in &op.claims.parents {
            if !self.ops.contains_key(parent) {
                return Err(Error::Invalid("MANAGEMENT_MISSING_DEPS"));
            }
        }
        Ok(())
    }

    fn missing_firewall_parent(&self, op: &Op, expected: OpId) -> bool {
        expected != OpId::NONE
            && !self.ops.contains_key(&expected)
            && op.claims.parents.contains(&expected)
    }

    fn check_action(&self, op: &Op, at: u64, mask: u16, scope: Scope) -> Result<()> {
        match &op.action {
            Action::GrantCapability(grant) => {
                require(mask, DELEGATE_ADMIN)?;
                if !covers(scope, grant.scope) {
                    return Err(Error::Invalid("MANAGEMENT_SCOPE_ESCALATION"));
                }
                let proof = op.claims.capability_proof;
                if proof != OpId::NONE {
                    let parent = self
                        .capabilities
                        .get(&proof)
                        .ok_or(Error::Invalid("MANAGEMENT_BAD_PROOF"))?;
                    if grant.mask & !parent.grant.mask != 0 {
                        return Err(Error::Invalid("MANAGEMENT_MASK_ESCALATION"));
                    }
                    if grant.not_before < parent.grant.not_before
                        || grant.expires > parent.grant.expires
                    {
                        return Err(Error::Invalid("MANAGEMENT_TERM_ESCALATION"));
                    }
                    if self.chain_len(&proof) + 1 > MAX_PROOF_DEPTH {
                        return Err(Error::Invalid("MANAGEMENT_PROOF_DEPTH"));
                    }
                }
            }
            Action::RevokeCapability(revoke) => {
                let target = self
                    .capabilities
                    .get(&revoke.grant)
                    .ok_or(Error::Invalid("MANAGEMENT_UNKNOWN_CAPABILITY"))?;
                if target.revoked.is_some() {
                    return Err(Error::Invalid("MANAGEMENT_CAPABILITY_REVOKED"));
                }
                if op.principal() != principal_id(&self.root) {
                    require(mask, DELEGATE_ADMIN)?;
                    if !covers(scope, target.grant.scope) {
                        return Err(Error::Invalid("MANAGEMENT_SCOPE_ESCALATION"));
                    }
                    if !self.ancestor_issuer(revoke.grant, op.principal())? {
                        return Err(Error::Invalid("MANAGEMENT_NOT_ANCESTOR"));
                    }
                }
            }
            Action::AddMember(member) => {
                require(mask, MANAGE_MEMBERS)?;
                if member.group.is_some()
                    || self
                        .configured_member(&member.node)
                        .is_some_and(|m| m.group.is_some())
                {
                    require(mask, MANAGE_ACL)?;
                }
                if !matches!(scope, Scope::Network) {
                    return Err(Error::Invalid("MANAGEMENT_SCOPE_FORBIDDEN"));
                }
                if member.expires != PERMANENT && member.expires <= at {
                    return Err(Error::Invalid("MANAGEMENT_BAD_MEMBER_TERM"));
                }
            }
            Action::RemoveMember(member) => {
                require(mask, MANAGE_MEMBERS)?;
                if !matches!(scope, Scope::Network) {
                    return Err(Error::Invalid("MANAGEMENT_SCOPE_FORBIDDEN"));
                }
                match self.members.get(&member.node) {
                    None => return Err(Error::Invalid("MANAGEMENT_UNKNOWN_MEMBER")),
                    Some(entry) if entry.removed.is_some() => {
                        return Err(Error::Invalid("MANAGEMENT_MEMBER_REMOVED"));
                    }
                    Some(_) => {}
                }
            }
            Action::PutAclRule(rule) => {
                require(mask, MANAGE_ACL)?;
                if let Some(current) = self.rules.get(&rule.rule)
                    && !covers(scope, Scope::Resource(current.rule.resource))
                {
                    return Err(Error::Invalid("MANAGEMENT_SCOPE_FORBIDDEN"));
                }
                if !covers(scope, Scope::Resource(rule.resource)) {
                    return Err(Error::Invalid("MANAGEMENT_SCOPE_FORBIDDEN"));
                }
                if rule.valid_until != PERMANENT && rule.valid_until <= at {
                    return Err(Error::Invalid("MANAGEMENT_BAD_RULE_TERM"));
                }
            }
            Action::RemoveAclRule(remove) => {
                let current = self
                    .rules
                    .get(&remove.rule)
                    .ok_or(Error::Invalid("MANAGEMENT_UNKNOWN_RULE"))?;
                if current.deleted.is_some() {
                    return Err(Error::Invalid("MANAGEMENT_RULE_REMOVED"));
                }
                if current.op != remove.expected {
                    return Err(Error::Invalid("MANAGEMENT_STALE_RULE_EXPECTED"));
                }
                if !op.claims.parents.contains(&remove.expected) {
                    return Err(Error::Invalid("MANAGEMENT_RULE_EXPECTED_NOT_PARENT"));
                }
                require(mask, MANAGE_ACL)?;
                if !covers(scope, Scope::Resource(current.rule.resource)) {
                    return Err(Error::Invalid("MANAGEMENT_SCOPE_FORBIDDEN"));
                }
            }
            Action::PutPacketAclRule(rule) => {
                require(mask, MANAGE_ACL)?;
                if scope != Scope::Network {
                    return Err(Error::Invalid("MANAGEMENT_SCOPE_FORBIDDEN"));
                }
                if rule.valid_until != PERMANENT && rule.valid_until <= at {
                    return Err(Error::Invalid("MANAGEMENT_BAD_RULE_TERM"));
                }
            }
            Action::RemovePacketAclRule(remove) => {
                let current = self
                    .packet_rules
                    .get(&remove.rule)
                    .ok_or(Error::Invalid("MANAGEMENT_UNKNOWN_RULE"))?;
                if current.deleted.is_some() {
                    return Err(Error::Invalid("MANAGEMENT_RULE_REMOVED"));
                }
                if current.op != remove.expected {
                    return Err(Error::Invalid("MANAGEMENT_STALE_RULE_EXPECTED"));
                }
                if !op.claims.parents.contains(&remove.expected) {
                    return Err(Error::Invalid("MANAGEMENT_RULE_EXPECTED_NOT_PARENT"));
                }
                require(mask, MANAGE_ACL)?;
                if scope != Scope::Network {
                    return Err(Error::Invalid("MANAGEMENT_SCOPE_FORBIDDEN"));
                }
            }
            Action::PutFirewallRule(put) => {
                require(mask, MANAGE_ACL)?;
                if scope != Scope::Network {
                    return Err(Error::Invalid("MANAGEMENT_SCOPE_FORBIDDEN"));
                }
                if put.rule.valid_until != PERMANENT && put.rule.valid_until <= at {
                    return Err(Error::Invalid("MANAGEMENT_BAD_RULE_TERM"));
                }
                let current = self
                    .firewall_rule_version(&put.rule.context, &put.rule.rule)
                    .unwrap_or(OpId::NONE);
                check_firewall_version(op, put.expected_op, current)?;
            }
            Action::RemoveFirewallRule(remove) => {
                require(mask, MANAGE_ACL)?;
                if scope != Scope::Network {
                    return Err(Error::Invalid("MANAGEMENT_SCOPE_FORBIDDEN"));
                }
                let current = self
                    .firewall_rules
                    .get(&(remove.context, remove.rule))
                    .filter(|entry| entry.deleted.is_none())
                    .ok_or(Error::Invalid("FIREWALL_RULE_VERSION_CONFLICT"))?;
                check_firewall_version(op, remove.expected_op, current.op)?;
            }
            Action::SetIpPool(pool) => {
                require(mask, MANAGE_IP_POOLS)?;
                if !covers(scope, Scope::Resource(pool.pool.resource())) {
                    return Err(Error::Invalid("MANAGEMENT_SCOPE_FORBIDDEN"));
                }
            }
            Action::ReserveAddress(claim) => {
                require(mask, ALLOCATE_ADDRESSES)?;
                if let Some(current) = self.claims.get(&claim.claim)
                    && !covers(scope, Scope::Resource(current.claim.pool.resource()))
                {
                    return Err(Error::Invalid("MANAGEMENT_SCOPE_FORBIDDEN"));
                }
                if !covers(scope, Scope::Resource(claim.pool.resource())) {
                    return Err(Error::Invalid("MANAGEMENT_SCOPE_FORBIDDEN"));
                }
                let pool = self
                    .pools
                    .get(&claim.pool)
                    .ok_or(Error::Invalid("MANAGEMENT_UNKNOWN_POOL"))?;
                if claim.realm != pool.pool.realm {
                    return Err(Error::Invalid("MANAGEMENT_REALM_MISMATCH"));
                }
                if !super::codec::contains(pool.pool.address, pool.pool.prefix_len, claim.address) {
                    return Err(Error::Invalid("MANAGEMENT_OUT_OF_POOL"));
                }
                if claim.valid_until != PERMANENT && claim.valid_until <= at {
                    return Err(Error::Invalid("MANAGEMENT_BAD_CLAIM_TERM"));
                }
                if !self.member_active(&claim.node, at) {
                    return Err(Error::Invalid("MANAGEMENT_NOT_A_MEMBER"));
                }
            }
            Action::ReleaseAddress(release) => {
                let entry = self
                    .claims
                    .get(&release.claim)
                    .ok_or(Error::Invalid("MANAGEMENT_UNKNOWN_CLAIM"))?;
                if entry.released.is_some() {
                    return Err(Error::Invalid("MANAGEMENT_CLAIM_RELEASED"));
                }
                require(mask, ALLOCATE_ADDRESSES)?;
                // The scope comes from the committed claim, never from the caller's guess.
                if !covers(scope, Scope::Resource(entry.claim.pool.resource())) {
                    return Err(Error::Invalid("MANAGEMENT_SCOPE_FORBIDDEN"));
                }
            }
            Action::SetGuestPolicy(policy) => {
                require(mask, MANAGE_ACL)?;
                if !covers(scope, Scope::Resource(policy.resource)) {
                    return Err(Error::Invalid("MANAGEMENT_SCOPE_FORBIDDEN"));
                }
            }
            Action::SetConnectivityPolicy(policy) => {
                require(mask, MANAGE_PEERING)?;
                if !covers(scope, Scope::Resource(node_resource(&policy.node))) {
                    return Err(Error::Invalid("MANAGEMENT_SCOPE_FORBIDDEN"));
                }
            }
            Action::PeeringApproval(approval) => {
                require(mask, MANAGE_PEERING)?;
                if scope != Scope::Network {
                    return Err(Error::Invalid("MANAGEMENT_SCOPE_FORBIDDEN"));
                }
                let current = self.peering_approvals.get(&approval.import_key);
                if approval.expected_op != current.map_or(OpId::NONE, |entry| entry.op) {
                    return Err(Error::Invalid("PEERING_VERSION_CONFLICT"));
                }
                if let Some(entry) = current {
                    let old = &entry.approval;
                    let new_version = (approval.generation, approval.version);
                    let old_version = (old.generation, old.version);
                    if new_version < old_version
                        || (new_version == old_version && approval.digest != old.digest)
                    {
                        return Err(Error::Invalid("PEERING_VERSION_CONFLICT"));
                    }
                    if !old.enabled && approval.enabled && new_version <= old_version {
                        return Err(Error::Invalid("PEERING_VERSION_CONFLICT"));
                    }
                }
            }
            Action::PutPathPolicy(policy) => {
                require(mask, MANAGE_PEERING)?;
                if scope != Scope::Network {
                    return Err(Error::Invalid("MANAGEMENT_SCOPE_FORBIDDEN"));
                }
                super::codec::validate_path_pair(&policy.node, &policy.peer)?;
                let current = self.path_policies.get(&(policy.node, policy.peer));
                let expected =
                    current.map_or(OpId::NONE, |entry| entry.deleted.unwrap_or(entry.op));
                if policy.expected_op != expected {
                    return Err(Error::Invalid("PATH_POLICY_VERSION_CONFLICT"));
                }
            }
            Action::RemovePathPolicy(remove) => {
                require(mask, MANAGE_PEERING)?;
                if scope != Scope::Network {
                    return Err(Error::Invalid("MANAGEMENT_SCOPE_FORBIDDEN"));
                }
                super::codec::validate_path_pair(&remove.node, &remove.peer)?;
                if !self
                    .path_policy(&remove.node, &remove.peer)
                    .is_some_and(|entry| entry.op == remove.expected_op)
                {
                    return Err(Error::Invalid("PATH_POLICY_VERSION_CONFLICT"));
                }
            }
        }
        Ok(())
    }

    /// Bounded tables are checked before any insertion; no index may exceed its limit.
    /// The log itself is bounded by the encoded image size, not by an op count: the decode
    /// ceilings are sized so they cannot fire before this gate does.
    fn capacity(&self, op: &Op, action_len: usize) -> Result<()> {
        if !self.admits(op.principal(), op.claims.parents.len(), action_len)
            || self.table_refusal(&op.action).is_some()
        {
            return Err(Error::Invalid("MANAGEMENT_CAPACITY"));
        }
        Ok(())
    }

    /// The same refusal as [`Self::capacity`], with the exhausted budget or table named for
    /// the latch. Structural rejects are not capacity and return `None`; `accept` verifies
    /// the seal before this gate, so they cannot reach here.
    fn capacity_refusal(&self, op: &Op, action_len: usize) -> Option<CapacityKind> {
        self.exhausted(op.principal(), op.claims.parents.len(), action_len)
            .or_else(|| self.table_refusal(&op.action))
    }

    fn table_refusal(&self, action: &Action) -> Option<CapacityKind> {
        let (len, limit, present, table) = match action {
            Action::AddMember(member) => (
                self.configured_member_count(),
                MAX_MEMBERS,
                self.members
                    .get(&member.node)
                    .is_some_and(|entry| entry.removed.is_none()),
                "members",
            ),
            Action::PutPacketAclRule(rule) => (
                self.packet_filters.len(),
                MAX_PACKET_RULES,
                self.packet_rules
                    .get(&rule.rule)
                    .is_some_and(|entry| entry.deleted.is_none()),
                "packet_rules",
            ),
            Action::ReserveAddress(claim) => {
                if claim.kind != AddressClaimKind::Static {
                    return None;
                }
                let existing = self
                    .claims
                    .iter()
                    .filter(|(id, entry)| {
                        **id != claim.claim
                            && entry.released.is_none()
                            && entry.claim.kind == AddressClaimKind::Static
                            && entry.claim.realm == claim.realm
                    })
                    .count();
                return (existing >= crate::ipam::MAX_STATIC_RESERVATIONS_PER_REALM)
                    .then_some(CapacityKind::Table("claims"));
            }
            Action::PutFirewallRule(put) => {
                let rules = self.firewall_by_context.get(&put.rule.context)?;
                (
                    rules.len(),
                    MAX_FIREWALL_RULES_PER_CONTEXT,
                    rules.contains(&put.rule.rule),
                    "firewall_rules",
                )
            }
            Action::GrantCapability(_)
            | Action::RevokeCapability(_)
            | Action::PutAclRule(_)
            | Action::SetGuestPolicy(_)
            | Action::SetConnectivityPolicy(_)
            | Action::SetIpPool(_)
            | Action::PutPathPolicy(_)
            | Action::PeeringApproval(_)
            | Action::RemoveMember(_)
            | Action::RemoveAclRule(_)
            | Action::RemoveFirewallRule(_)
            | Action::RemovePacketAclRule(_)
            | Action::RemovePathPolicy(_)
            | Action::ReleaseAddress(_) => return None,
        };
        (!present && len >= limit).then_some(CapacityKind::Table(table))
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
                self.grants_by_subject
                    .entry(grant.subject)
                    .or_default()
                    .insert(id);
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
            Action::RemoveMember(member) => {
                if let Some(entry) = self.members.get_mut(&member.node) {
                    entry.removed = Some(id);
                }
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
                if let Some(current) = self.packet_filters.iter_mut().find(|r| r.rule == rule.rule)
                {
                    current.clone_from(rule);
                } else {
                    self.packet_filters.push(rule.clone());
                }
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
                self.packet_filters.retain(|rule| rule.rule != remove.rule);
                if let Some(entry) = self.packet_rules.get_mut(&remove.rule) {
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
            Action::ReleaseAddress(release) => {
                if let Some(entry) = self.claims.get_mut(&release.claim) {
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
            Action::PeeringApproval(approval) => {
                self.peering_approvals.insert(
                    approval.import_key,
                    PeeringApprovalEntry {
                        approval: approval.clone(),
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

    fn apply(
        &mut self,
        commit: Commit,
        id: OpId,
        commit_id: CommitId,
        bytes: usize,
        fact: usize,
    ) -> Apply {
        let at = commit.committed_at;
        let author = commit.op.principal();
        self.materialize(
            &commit.op.action,
            id,
            author,
            commit.op.claims.capability_proof,
        );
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

fn check_firewall_version(op: &Op, expected: OpId, current: OpId) -> Result<()> {
    if expected != current {
        return Err(Error::Invalid("FIREWALL_RULE_VERSION_CONFLICT"));
    }
    if expected != OpId::NONE && !op.claims.parents.contains(&expected) {
        return Err(Error::Invalid("MANAGEMENT_RULE_EXPECTED_NOT_PARENT"));
    }
    Ok(())
}

fn require(mask: u16, bits: u16) -> Result<()> {
    if mask & bits != bits {
        Err(Error::Invalid("MANAGEMENT_MISSING_PERMISSION"))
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

/// Read-only view of a latched state's committed declarations, for rebuilding governance
/// under a new epoch. See [`State::salvage`] for why the normal accessors cannot serve this.
///
/// It borrows the state and allocates only the rows it returns, so it never copies a table it
/// does not need. Empty results are ambiguous between "never set" and "all removed", exactly
/// as the live accessors are: a removed row has no declaration to carry into the new epoch.
pub struct Salvage<'a> {
    state: &'a State,
}

impl Salvage<'_> {
    /// The state that was read, latched or not.
    pub fn state(&self) -> &State {
        self.state
    }

    /// Committed, non-removed members, including expired entries.
    pub fn members(&self) -> Vec<MemberView> {
        self.state
            .members
            .iter()
            .filter(|(_, entry)| entry.removed.is_none())
            .map(|(node, entry)| MemberView {
                node: *node,
                expires: entry.member.expires,
                relay: entry.member.relay,
                data: entry.member.data,
                group: entry.member.group,
                op: entry.op,
            })
            .collect()
    }

    /// Committed, non-deleted node ACL rules, including expired terms.
    pub fn rules(&self) -> Vec<RuleView> {
        self.state
            .rules
            .iter()
            .filter(|(_, entry)| entry.deleted.is_none())
            .map(|(rule, entry)| RuleView {
                rule: *rule,
                subject: entry.rule.subject,
                resource: entry.rule.resource,
                effect: entry.rule.effect,
                valid_until: entry.rule.valid_until,
                op: entry.op,
            })
            .collect()
    }

    /// Committed, non-deleted packet ACL rules, including expired terms.
    pub fn packet_rules(&self) -> Vec<&PacketFilterRule> {
        self.state
            .packet_rules
            .values()
            .filter(|entry| entry.deleted.is_none())
            .map(|entry| &entry.rule)
            .collect()
    }

    /// 重建治理代时可导出的防火墙规则，不含已删除规则。
    pub fn firewall_rules(&self) -> impl Iterator<Item = &FirewallRule> {
        self.state
            .firewall_rules
            .values()
            .filter(|entry| entry.deleted.is_none())
            .map(|entry| &entry.put.rule)
    }

    /// Declared address pools. There is no governance action to delete one.
    pub fn pools(&self) -> Vec<PoolView> {
        self.state
            .pools
            .iter()
            .map(|(pool, entry)| PoolView {
                pool: *pool,
                realm: entry.pool.realm,
                address: entry.pool.address,
                prefix_len: entry.pool.prefix_len,
                kind: entry.pool.kind,
                lease_secs: entry.pool.lease_secs,
                op: entry.op,
            })
            .collect()
    }

    /// Non-released address reservations.
    pub fn claims(&self) -> Vec<AddressClaimView> {
        self.state
            .claims
            .iter()
            .filter(|(_, entry)| entry.released.is_none())
            .map(|(claim, entry)| AddressClaimView {
                claim: *claim,
                realm: entry.claim.realm,
                pool: entry.claim.pool,
                node: entry.claim.node,
                address: entry.claim.address,
                kind: entry.claim.kind,
                generation: entry.claim.generation,
                valid_until: entry.claim.valid_until,
                op: entry.op,
            })
            .collect()
    }

    pub fn guest_policies(&self) -> Vec<GuestPolicyView> {
        self.state
            .guests
            .iter()
            .map(|(resource, entry)| GuestPolicyView {
                resource: *resource,
                enabled: entry.policy.enabled,
                max_lease_secs: entry.policy.max_lease_secs,
                op: entry.op,
            })
            .collect()
    }

    pub fn connectivity_policies(&self) -> Vec<ConnectivityPolicyView> {
        self.state
            .connectivity
            .iter()
            .map(|(node, entry)| ConnectivityPolicyView {
                node: *node,
                mapping_allow: entry.policy.mapping_allow,
                dht_allow: entry.policy.dht_allow,
                op: entry.op,
            })
            .collect()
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
