//! Root-signed compact checkpoints and local recovery images; no secret material.
use super::*;
use crate::RpcFailure;
use crate::identity::Identity;
use ed25519_dalek::{Signature, VerifyingKey};

const MAX_MATERIAL: usize = MAX_SNAPSHOT - 128;
const MAX_IMAGE: usize = 8 * 1024 * 1024 - 44;
/// The two write budgets as reported by [`State::usage`]; the gate in [`State::exhausted`] and
/// the reported limit must be the same numbers or a client would draw a false meter.
pub(super) const MATERIAL_BUDGET: usize = MAX_MATERIAL;
pub(super) const IMAGE_BUDGET: usize = MAX_IMAGE;
const SNAPSHOT_DOMAIN: &[u8] = b"mesh-config-snapshot-v1\0";
const CHECKPOINT_DOMAIN: &[u8] = b"mesh-config-checkpoint-v1\0";
const SNAPSHOT_SCHEMA: u16 = 2;

/// `GOVL` bytes outside the optional snapshot and the commit log: magic, network, root,
/// epoch, the snapshot length, the commit count, the unavailable flag and the two tail
/// counts written by [`State::encode_store`].
const IMAGE_FIXED: usize = 4 + 6 + 32 + 8 + 4 + 2 + 1 + 2 + 2;
/// One isolated principal.
const ISOLATED_ROW: usize = 32;
/// One diagnostic: a one-byte code and a 32-byte subject.
pub(super) const DIAGNOSTIC_ROW: usize = 33;

/// `material_data` bytes outside the tables: the head clock and the four counts.
const MATERIAL_FIXED: usize = 8 + 2 + 2 + 2 + 2;
/// One `ops` fingerprint (`op_id` and `seq`) or one per-author sequence row, both `32 + 8`.
const OPS_ROW: usize = 40;
const HISTORY_BYTES: usize = 3 * OPS_ROW;
pub(in crate::management) const MAX_HISTORY_ROWS: usize = (MAX_MATERIAL - MATERIAL_FIXED) / HISTORY_BYTES;
const _: () = assert!(MAX_HISTORY_ROWS <= u16::MAX as usize);
/// One materialized fact before its action body: `op_id`, author, proof and `u16` length.
pub(super) const FACT_FIXED: usize = 32 + 32 + 32 + 2;
/// One author table row before its sequence rows: the principal and their count.
const AUTHOR_FIXED: usize = 32 + 2;
/// One sealed commit before its action body: `COMMIT_OVERHEAD + OP_FIXED` from the codec.
const COMMIT_FIXED: usize = 118 + 201;

fn ensure(condition: bool) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(Error::Invalid("MANAGEMENT_BAD_CHECKPOINT_STATE"))
    }
}
fn count(out: &mut Vec<u8>, value: usize) -> Result<()> {
    out.extend(
        u16::try_from(value)
            .map_err(|_| Error::Capacity(crate::CapacityError::Governance(CapacityKind::Unknown)))?
            .to_be_bytes(),
    );
    Ok(())
}
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.0.len() {
            return Err(crate::DecodeError::UnexpectedEof {
                needed: n - self.0.len(),
            }
            .into());
        }
        let (value, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(value)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("checked length"))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    fn count(&mut self, max: usize) -> Result<usize> {
        let n = usize::from(u16::from_be_bytes(self.array()?));
        if n > max {
            return Err(Error::Capacity(crate::CapacityError::Governance(CapacityKind::Unknown)));
        }
        Ok(n)
    }
    fn blob(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = u32::from_be_bytes(self.array()?) as usize;
        if n > max {
            return Err(Error::Capacity(crate::CapacityError::Governance(CapacityKind::Unknown)));
        }
        self.take(n)
    }
    fn done(&self) -> Result<()> {
        ensure(self.0.is_empty())
    }
}
fn verify_signature(root: &[u8; 32], domain: &[u8], bytes: &[u8]) -> Result<()> {
    ensure(bytes.len() >= 64)?;
    let end = bytes.len() - 64;
    let mut input = domain.to_vec();
    input.extend(&bytes[..end]);
    let key = VerifyingKey::from_bytes(root).map_err(|_| Error::Rpc(RpcFailure::BadPublicKey))?;
    let signature = Signature::from_slice(&bytes[end..]).map_err(|_| Error::Rpc(RpcFailure::ManagementBadSignature))?;
    key.verify_strict(&input, &signature)
        .map_err(|_| Error::Rpc(RpcFailure::ManagementBadSignature))
}
fn sign(root: &Identity, domain: &[u8], out: &mut Vec<u8>) {
    let mut input = domain.to_vec();
    input.extend_from_slice(out);
    out.extend(root.sign(&input));
}

impl State {
    /// Stable digest of committed facts, independent of local clocks, queues and diagnostics.
    pub fn digest(&self) -> Result<[u8; 32]> {
        let mut hash = blake3::Hasher::new();
        hash.update(b"mesh-config-state-v1\0");
        hash.update(&self.material_data()?);
        Ok(*hash.finalize().as_bytes())
    }
    pub fn base(&self) -> (u64, CommitId) {
        self.checkpoint.as_ref().map_or((0, CommitId::EMPTY), |bytes| {
            (
                u64::from_be_bytes(bytes[20..28].try_into().expect("validated checkpoint")),
                CommitId::from_bytes(bytes[28..60].try_into().expect("validated checkpoint")),
            )
        })
    }
    /// First seq whose raw commit record is still retained locally.
    ///
    /// After [`State::compact`] the log is empty but the checkpoint still names the
    /// compacted head, so the window restarts above it. A read-only client can therefore
    /// tell "compacted to seq N" (`retained_from > 1`, no items) from "nothing was ever
    /// committed" (`retained_from == 1`).
    pub fn retained_from(&self) -> u64 {
        self.commits
            .keys()
            .next()
            .copied()
            .unwrap_or_else(|| self.base().0.saturating_add(1))
    }
    pub fn checkpoint_bytes(&self) -> Option<&[u8]> {
        self.checkpoint.as_deref()
    }

    /// Checkpoints do not expire and are not an online authorization heartbeat.
    pub fn signed_checkpoint(&self, root: &Identity) -> Result<Vec<u8>> {
        ensure(!self.unavailable && root.public() == self.root)?;
        let mut out = b"CKPT".to_vec();
        out.extend(SNAPSHOT_SCHEMA.to_be_bytes());
        out.extend(self.network);
        out.extend(self.epoch.to_be_bytes());
        out.extend(self.head.0.to_be_bytes());
        out.extend_from_slice(self.head.1.as_bytes());
        out.extend(self.digest()?);
        sign(root, CHECKPOINT_DOMAIN, &mut out);
        Ok(out)
    }
    pub fn verify_checkpoint(&self, bytes: &[u8]) -> Result<(u64, CommitId, [u8; 32])> {
        ensure(bytes.len() == 156 && &bytes[..4] == b"CKPT")?;
        if bytes[4..6] != SNAPSHOT_SCHEMA.to_be_bytes() {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "checkpoint schema",
                reason: "unsupported schema",
            }));
        }
        verify_signature(&self.root, CHECKPOINT_DOMAIN, bytes)?;
        // The schema was validated above; start after its two bytes.
        let mut r = Reader(&bytes[6..92]);
        ensure(r.array::<6>()? == self.network && r.u64()? == self.epoch)?;
        let result = (r.u64()?, CommitId::from_bytes(r.array()?), r.array()?);
        ensure(result.1.valid_at(result.0))?;
        r.done()?;
        Ok(result)
    }

    /// Retains signed checkpoint facts and anti-replay fingerprints, pruning raw old seals.
    pub fn compact(&mut self, root: &Identity) -> Result<Vec<u8>> {
        ensure(!self.unavailable && root.public() == self.root)?;
        let data = self.material_data()?;
        let fact_bytes = data
            .len()
            .checked_sub(self.history_size())
            .ok_or(Error::Invalid("MANAGEMENT_BAD_STATE"))?;
        let mut out = b"SNAP".to_vec();
        out.extend(SNAPSHOT_SCHEMA.to_be_bytes());
        out.extend(self.network);
        out.extend(self.epoch.to_be_bytes());
        out.extend(self.head.0.to_be_bytes());
        out.extend_from_slice(self.head.1.as_bytes());
        out.extend((data.len() as u32).to_be_bytes());
        out.extend(data);
        sign(root, SNAPSHOT_DOMAIN, &mut out);
        self.fact_bytes = fact_bytes;
        self.checkpoint = Some(out.clone());
        self.commits.clear();
        self.commit_bytes = 0;
        Ok(out)
    }
    pub fn install_snapshot(&mut self, bytes: &[u8]) -> Result<()> {
        if self.unavailable {
            return Err(Error::Governance(GovernanceError::Unavailable));
        }
        let mut incoming = Self::decode_snapshot(bytes, self.network, self.root, self.epoch)?;
        incoming.isolated.extend(self.isolated.iter().copied());
        incoming.diagnostics = self.diagnostics.clone();
        incoming.ensure_successor(self)?;
        *self = incoming;
        Ok(())
    }
    fn decode_snapshot(bytes: &[u8], network: NetworkId, root: [u8; 32], epoch: u64) -> Result<Self> {
        ensure((128..=MAX_SNAPSHOT).contains(&bytes.len()) && &bytes[..4] == b"SNAP")?;
        if bytes[4..6] != SNAPSHOT_SCHEMA.to_be_bytes() {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "snapshot schema",
                reason: "unsupported schema",
            }));
        }
        verify_signature(&root, SNAPSHOT_DOMAIN, bytes)?;
        // The schema was validated above; start after its two bytes.
        let mut r = Reader(&bytes[6..bytes.len() - 64]);
        ensure(r.array::<6>()? == network && r.u64()? == epoch)?;
        let head = (r.u64()?, CommitId::from_bytes(r.array()?));
        ensure(head.1.valid_at(head.0))?;
        let material = r.blob(MAX_MATERIAL)?;
        r.done()?;
        let mut state = Self::from_material(material, network, root, epoch, head)?;
        state.checkpoint = Some(bytes.to_vec());
        Ok(state)
    }

    /// A host can persist only a successor: no old checkpoint may erase known facts.
    pub fn ensure_successor(&self, previous: &Self) -> Result<()> {
        ensure(self.network == previous.network && self.root == previous.root && self.epoch == previous.epoch)?;
        if self.head.0 < previous.head.0 {
            return Err(Error::Governance(GovernanceError::StaleSnapshot));
        }
        ensure(self.head_at >= previous.head_at)?;
        ensure(!previous.unavailable || self.unavailable)?;
        ensure(previous.isolated.is_subset(&self.isolated))?;
        for (seq, id) in &previous.commit_ids {
            ensure(self.commit_ids.get(seq) == Some(id))?;
        }
        for (id, seq) in &previous.ops {
            ensure(self.ops.get(id) == Some(seq))?;
        }
        for (author, sequences) in &previous.authors {
            let known = self
                .authors
                .get(author)
                .ok_or(Error::Store(crate::StoreError::FloorRegression))?;
            for (seq, id) in sequences {
                ensure(known.get(seq) == Some(id))?;
            }
        }
        for (id, revocation) in &previous.revocations {
            ensure(self.revocations.get(id) == Some(revocation))?;
        }
        for (id, old) in &previous.capabilities {
            let new = self
                .capabilities
                .get(id)
                .ok_or(Error::Store(crate::StoreError::FloorRegression))?;
            ensure(new.grant == old.grant && new.proof == old.proof && new.author == old.author)?;
            ensure(old.revoked.is_none() || old.revoked == new.revoked)?;
        }
        if let Some((old_effect, old_id)) = previous.node_default_first
            && self.node_default_first != Some((old_effect, old_id))
        {
            return Err(GovernanceError::SnapshotConflict.into());
        }
        if let Some((old_effect, old_id)) = previous.node_default {
            let (new_effect, new_id) = self.node_default.ok_or(GovernanceError::SnapshotConflict)?;
            self.latest(old_id, None, new_id, None, old_effect == new_effect)?;
        }
        if let Some((name, old)) = &previous.dns.domain {
            let (current, new) = self.dns.domain.as_ref().ok_or(GovernanceError::SnapshotConflict)?;
            self.latest(*old, None, *new, None, current == name)?;
        }
        for (&owner, &old) in &previous.dns.versions {
            if let Some(&new) = self.dns.versions.get(&owner) {
                self.latest(old, None, new, None, self.dns.name(owner) == previous.dns.name(owner))?;
            } else {
                // 移除成员会同时撤回其名称。重新加入时不能继承先前的名称。
                let NameOwner::Node(node) = owner else {
                    return Err(GovernanceError::SnapshotConflict.into());
                };
                let entry = self.members.get(&node).ok_or(GovernanceError::SnapshotConflict)?;
                ensure(
                    self.ops
                        .get(&entry.removed.unwrap_or(entry.op))
                        .is_some_and(|seq| *seq > previous.head.0),
                )?;
            }
        }
        for (name, &old) in &previous.dns.alias_versions {
            let &new = self
                .dns
                .alias_versions
                .get(name)
                .ok_or(GovernanceError::SnapshotConflict)?;
            self.latest(
                old,
                None,
                new,
                None,
                self.dns.aliases.get(name) == previous.dns.aliases.get(name),
            )?;
        }
        for (id, old) in &previous.members {
            let new = self
                .members
                .get(id)
                .ok_or(Error::Store(crate::StoreError::FloorRegression))?;
            self.latest(old.op, old.removed, new.op, new.removed, old.member == new.member)?;
        }
        for (id, old) in &previous.rules {
            let new = self
                .rules
                .get(id)
                .ok_or(Error::Store(crate::StoreError::FloorRegression))?;
            self.latest(old.op, old.deleted, new.op, new.deleted, old.rule == new.rule)?;
        }
        for (id, old) in &previous.packet_rules {
            let new = self
                .packet_rules
                .get(id)
                .ok_or(Error::Store(crate::StoreError::FloorRegression))?;
            self.latest(old.op, old.deleted, new.op, new.deleted, old.rule == new.rule)?;
        }
        for (key, old) in &previous.firewall_rules {
            let new = self
                .firewall_rules
                .get(key)
                .ok_or(Error::Store(crate::StoreError::FloorRegression))?;
            self.latest(old.op, old.deleted, new.op, new.deleted, old.put == new.put)?;
        }
        for (id, old) in &previous.claims {
            let new = self
                .claims
                .get(id)
                .ok_or(Error::Store(crate::StoreError::FloorRegression))?;
            self.latest(old.op, old.released, new.op, new.released, old.claim == new.claim)?;
        }
        for (id, old) in &previous.pools {
            let new = self
                .pools
                .get(id)
                .ok_or(Error::Store(crate::StoreError::FloorRegression))?;
            self.latest(old.op, None, new.op, None, old.pool == new.pool)?;
        }
        for (id, old) in &previous.guests {
            let new = self
                .guests
                .get(id)
                .ok_or(Error::Store(crate::StoreError::FloorRegression))?;
            self.latest(old.op, None, new.op, None, old.policy == new.policy)?;
        }
        for (id, old) in &previous.connectivity {
            let new = self
                .connectivity
                .get(id)
                .ok_or(Error::Store(crate::StoreError::FloorRegression))?;
            self.latest(old.op, None, new.op, None, old.policy == new.policy)?;
        }
        for (key, old) in &previous.peering_relations {
            let new = self
                .peering_relations
                .get(key)
                .ok_or(Error::Store(crate::StoreError::FloorRegression))?;
            self.latest(old.op, None, new.op, None, old.relation == new.relation)?;
        }
        for (key, old) in &previous.peering_discoveries {
            let new = self
                .peering_discoveries
                .get(key)
                .ok_or(Error::Store(crate::StoreError::FloorRegression))?;
            self.latest(old.op, None, new.op, None, old.policy == new.policy)?;
        }
        for (key, old) in &previous.peering_access_rules {
            let new = self
                .peering_access_rules
                .get(key)
                .ok_or(Error::Store(crate::StoreError::FloorRegression))?;
            self.latest(old.op, old.deleted, new.op, new.deleted, old.rule == new.rule)?;
        }
        for (key, old) in &previous.peering_relay_policies {
            let new = self
                .peering_relay_policies
                .get(key)
                .ok_or(Error::Store(crate::StoreError::FloorRegression))?;
            self.latest(old.op, None, new.op, None, old.policy == new.policy)?;
        }
        for (key, old) in &previous.peering_resources {
            let new = self
                .peering_resources
                .get(key)
                .ok_or(Error::Store(crate::StoreError::FloorRegression))?;
            self.latest(old.op, None, new.op, None, old.policy == new.policy)?;
        }
        for (key, old) in &previous.path_policies {
            let new = self
                .path_policies
                .get(key)
                .ok_or(Error::Store(crate::StoreError::FloorRegression))?;
            self.latest(
                old.op,
                old.deleted,
                new.op,
                new.deleted,
                old.node == new.node
                    && old.peer == new.peer
                    && old.enforcement == new.enforcement
                    && old.route == new.route
                    && old.family == new.family
                    && old.expected_op == new.expected_op,
            )?;
        }
        if self.head.0 == previous.head.0 {
            ensure(self.material_data()? == previous.material_data()?)?;
        }
        Ok(())
    }
    fn latest(&self, old: OpId, removed: Option<OpId>, new: OpId, new_removed: Option<OpId>, same: bool) -> Result<()> {
        if old == new {
            ensure(same && (removed.is_none() || removed == new_removed))
        } else {
            ensure(self.ops.get(&new) > self.ops.get(&removed.unwrap_or(old)))
        }
    }

    /// Exact `GOVL` image length this state would encode to, computed from the
    /// incrementally maintained counters so the capacity gate never walks the log.
    pub(super) fn image_size(&self) -> usize {
        let snapshot = self.checkpoint.as_deref().map_or(0, <[u8]>::len);
        IMAGE_FIXED
            + snapshot
            + self.commit_bytes
            + ISOLATED_ROW * self.isolated.len()
            + DIAGNOSTIC_ROW * self.diagnostics.len()
    }

    /// 检查点的固定字段、作者表头和不可裁剪的操作历史。
    fn history_size(&self) -> usize {
        MATERIAL_FIXED + HISTORY_BYTES * self.ops.len() + AUTHOR_FIXED * self.authors.len()
    }

    pub(super) fn material_size(&self) -> usize {
        self.history_size() + self.fact_bytes
    }

    /// 先检查镜像，再检查材料。调用前已验证操作和父项长度。
    pub(super) fn exhausted(&self, author: PrincipalId, parents: usize, action_len: usize) -> Option<CapacityKind> {
        // One diagnostic row is always kept in reserve: a fork or an overflow latches the
        // plane and writes its reason, and that row must fit the image the encoder then
        // writes. Without the reserve a latch at the boundary would leave an image that
        // `encode_store` refuses, taking the reason (and recovery) with it.
        if self.image_size() + 2 + COMMIT_FIXED + 32 * parents + action_len + DIAGNOSTIC_ROW > MAX_IMAGE {
            return Some(CapacityKind::Image);
        }
        let author_row = if self.authors.contains_key(&author) {
            0
        } else {
            AUTHOR_FIXED
        };
        let extra = HISTORY_BYTES + FACT_FIXED + action_len + author_row;
        (self.material_size() + extra > MAX_MATERIAL).then_some(CapacityKind::Material)
    }

    /// 作者签名冲突只隔离该作者。无停写诊断时按宿主停用处理。
    pub(super) fn classify(&self) -> Termination {
        match self.diagnostics.last().map(|row| row.kind) {
            Some(DiagnosticKind::RootEquivocation) => Termination::Fork,
            Some(DiagnosticKind::Capacity) => Termination::Capacity(CapacityKind::Unknown),
            Some(DiagnosticKind::AuthorEquivocation) | None => Termination::Disabled,
        }
    }

    /// Local image has no authority of its own: positive facts come from signed records.
    pub fn encode_store(&self) -> Result<Vec<u8>> {
        let mut out = b"GOVL".to_vec();
        out.extend(self.network);
        out.extend(self.root);
        out.extend(self.epoch.to_be_bytes());
        let checkpoint = self.checkpoint.as_deref().unwrap_or_default();
        out.extend((checkpoint.len() as u32).to_be_bytes());
        out.extend(checkpoint);
        count(&mut out, self.commits.len())?;
        for commit in self.commits.values() {
            let bytes = commit.encode()?;
            count(&mut out, bytes.len())?;
            out.extend(bytes);
        }
        out.push(u8::from(self.unavailable));
        count(&mut out, self.isolated.len())?;
        for id in &self.isolated {
            out.extend(id.0);
        }
        count(&mut out, self.diagnostics.len())?;
        for diagnostic in &self.diagnostics {
            out.push(diagnostic.kind as u8);
            out.extend(diagnostic.subject);
        }
        if out.len() > MAX_IMAGE {
            return Err(Error::Capacity(crate::CapacityError::Governance(CapacityKind::Image)));
        }
        Ok(out)
    }
    pub fn decode_store(bytes: &[u8], network: NetworkId, root: [u8; 32], epoch: u64) -> Result<Self> {
        ensure(bytes.len() <= MAX_IMAGE)?;
        let mut r = Reader(bytes);
        ensure(r.take(4)? == b"GOVL")?;
        ensure(r.array::<6>()? == network && r.array::<32>()? == root && r.u64()? == epoch)?;
        let checkpoint = r.blob(MAX_SNAPSHOT)?;
        let mut state = if checkpoint.is_empty() {
            Self::new(network, root, epoch)?
        } else {
            Self::decode_snapshot(checkpoint, network, root, epoch)?
        };
        for _ in 0..r.count(MAX_COMMITS)? {
            let n = r.count(MAX_COMMIT)?;
            state.accept(Commit::decode(r.take(n)?)?)?;
        }
        let flags = r.array::<1>()?[0];
        ensure(flags <= 1)?;
        state.unavailable = flags == 1;
        for _ in 0..r.count(state.authors.len())? {
            let id = PrincipalId(r.array()?);
            ensure(state.authors.contains_key(&id) && state.isolated.insert(id))?;
        }
        for _ in 0..r.count(MAX_DIAGNOSTICS)? {
            let kind = match r.array::<1>()?[0] {
                1 => DiagnosticKind::RootEquivocation,
                2 => DiagnosticKind::AuthorEquivocation,
                3 => DiagnosticKind::Capacity,
                _ => {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "checkpoint diagnostic",
                        reason: "unknown diagnostic kind",
                    }));
                }
            };
            state.diagnostics.push(Diagnostic {
                kind,
                subject: r.array()?,
            });
        }
        r.done()?;
        ensure(state.encode_store()? == bytes)?;
        Ok(state)
    }

    fn material_data(&self) -> Result<Vec<u8>> {
        let mut out = self.head_at.to_be_bytes().to_vec();
        count(&mut out, self.commit_ids.len())?;
        for (seq, id) in &self.commit_ids {
            out.extend(seq.to_be_bytes());
            out.extend_from_slice(id.as_bytes());
        }
        count(&mut out, self.ops.len())?;
        for (id, seq) in &self.ops {
            out.extend_from_slice(id.as_bytes());
            out.extend(seq.to_be_bytes());
        }
        count(&mut out, self.authors.len())?;
        for (author, sequences) in &self.authors {
            out.extend(author.0);
            count(&mut out, sequences.len())?;
            for (seq, id) in sequences {
                out.extend(seq.to_be_bytes());
                out.extend_from_slice(id.as_bytes());
            }
        }
        let mut facts = BTreeMap::new();
        let mut add = |id: OpId, action: Action, author: PrincipalId, proof: OpId| -> Result<()> {
            let seq = *self.ops.get(&id).ok_or(Error::Invalid("MANAGEMENT_BAD_STATE"))?;
            ensure(facts.insert(seq, (id, action, author, proof)).is_none())
        };
        let zero = PrincipalId([0; 32]);
        for (id, cap) in &self.capabilities {
            add(*id, Action::GrantCapability(cap.grant.clone()), cap.author, cap.proof)?;
        }
        for (id, revoke) in &self.revocations {
            add(
                *revoke,
                Action::RevokeCapability(RevokeCapability { grant: *id }),
                zero,
                OpId::NONE,
            )?;
        }
        for (id, action) in self.dns.facts() {
            add(id, action, zero, OpId::NONE)?;
        }
        if let Some((effect, id)) = self.node_default_first {
            add(id, Action::SetNodeDefault(effect), zero, OpId::NONE)?;
        }
        if let Some((effect, id)) = self.node_default
            && self.node_default_first.map(|(_, first)| first) != Some(id)
        {
            add(id, Action::SetNodeDefault(effect), zero, OpId::NONE)?;
        }
        for entry in self.members.values() {
            add(entry.op, Action::AddMember(entry.member.clone()), zero, OpId::NONE)?;
            if let Some(id) = entry.removed {
                add(
                    id,
                    Action::RemoveMember(RemoveMember {
                        node: entry.member.node,
                    }),
                    zero,
                    OpId::NONE,
                )?;
            }
        }
        for entry in self.rules.values() {
            add(entry.op, Action::PutAclRule(entry.rule.clone()), zero, OpId::NONE)?;
            if let Some(id) = entry.deleted {
                add(
                    id,
                    Action::RemoveAclRule(RemoveAclRule {
                        rule: entry.rule.rule,
                        expected: entry.op,
                    }),
                    zero,
                    OpId::NONE,
                )?;
            }
        }
        for entry in self.packet_rules.values() {
            add(entry.op, Action::PutPacketAclRule(entry.rule.clone()), zero, OpId::NONE)?;
            if let Some(id) = entry.deleted {
                add(
                    id,
                    Action::RemovePacketAclRule(RemovePacketAclRule {
                        rule: entry.rule.rule,
                        expected: entry.op,
                    }),
                    zero,
                    OpId::NONE,
                )?;
            }
        }
        for entry in self.firewall_rules.values() {
            add(entry.op, Action::PutFirewallRule(entry.put.clone()), zero, OpId::NONE)?;
            if let Some(id) = entry.deleted {
                add(
                    id,
                    Action::RemoveFirewallRule(RemoveFirewallRule {
                        context: entry.put.rule.context,
                        rule: entry.put.rule.rule,
                        expected_op: entry.op,
                    }),
                    zero,
                    OpId::NONE,
                )?;
            }
        }
        for entry in self.pools.values() {
            add(entry.op, Action::SetIpPool(entry.pool.clone()), zero, OpId::NONE)?;
        }
        for entry in self.claims.values() {
            add(entry.op, Action::ReserveAddress(entry.claim.clone()), zero, OpId::NONE)?;
            if let Some(id) = entry.released {
                add(
                    id,
                    Action::ReleaseAddress(ReleaseAddress {
                        claim: entry.claim.claim,
                    }),
                    zero,
                    OpId::NONE,
                )?;
            }
        }
        for entry in self.guest_addresses.values() {
            add(
                entry.op,
                Action::SetGuestAddress(entry.address.clone()),
                zero,
                OpId::NONE,
            )?;
            if let Some(id) = entry.released {
                add(
                    id,
                    Action::ReleaseAddress(ReleaseAddress {
                        claim: entry.address.claim,
                    }),
                    zero,
                    OpId::NONE,
                )?;
            }
        }
        for entry in self.guests.values() {
            add(entry.op, Action::SetGuestPolicy(entry.policy.clone()), zero, OpId::NONE)?;
        }
        for entry in self.connectivity.values() {
            add(
                entry.op,
                Action::SetConnectivityPolicy(entry.policy.clone()),
                zero,
                OpId::NONE,
            )?;
        }
        for entry in self.peering_relations.values() {
            add(
                entry.op,
                Action::PutPeeringRelation(entry.relation.clone()),
                zero,
                OpId::NONE,
            )?;
        }
        for entry in self.peering_discoveries.values() {
            add(
                entry.op,
                Action::PutPeeringDiscovery(entry.policy.clone()),
                zero,
                OpId::NONE,
            )?;
        }
        for entry in self.peering_access_rules.values() {
            add(
                entry.op,
                Action::PutPeeringAccessRule(entry.rule.clone()),
                zero,
                OpId::NONE,
            )?;
            if let Some(id) = entry.deleted {
                add(
                    id,
                    Action::RemovePeeringAccessRule(RemovePeeringAccessRule {
                        relation: entry.rule.relation,
                        rule: entry.rule.rule,
                        expected_op: entry.op,
                    }),
                    zero,
                    OpId::NONE,
                )?;
            }
        }
        for entry in self.peering_relay_policies.values() {
            add(
                entry.op,
                Action::PutPeeringRelayPolicy(entry.policy.clone()),
                zero,
                OpId::NONE,
            )?;
        }
        for entry in self.peering_resources.values() {
            add(
                entry.op,
                Action::PutPeeringResources(entry.policy.clone()),
                zero,
                OpId::NONE,
            )?;
        }
        for entry in self.path_policies.values() {
            add(
                entry.op,
                Action::PutPathPolicy(PutPathPolicy {
                    node: entry.node,
                    peer: entry.peer,
                    expected_op: entry.expected_op,
                    enforcement: entry.enforcement,
                    route: entry.route,
                    family: entry.family,
                }),
                zero,
                OpId::NONE,
            )?;
            if let Some(id) = entry.deleted {
                add(
                    id,
                    Action::RemovePathPolicy(RemovePathPolicy {
                        node: entry.node,
                        peer: entry.peer,
                        expected_op: entry.op,
                    }),
                    zero,
                    OpId::NONE,
                )?;
            }
        }
        count(&mut out, facts.len())?;
        for (_, (id, action, author, proof)) in facts {
            out.extend_from_slice(id.as_bytes());
            out.extend(author.0);
            out.extend_from_slice(proof.as_bytes());
            let bytes = action.encode()?;
            count(&mut out, bytes.len())?;
            out.extend(bytes);
        }
        if out.len() > MAX_MATERIAL {
            return Err(Error::Capacity(crate::CapacityError::Governance(
                CapacityKind::Material,
            )));
        }
        Ok(out)
    }
    fn from_material(
        data: &[u8],
        network: NetworkId,
        root: [u8; 32],
        epoch: u64,
        head: (u64, CommitId),
    ) -> Result<Self> {
        let mut r = Reader(data);
        let mut state = Self::new(network, root, epoch)?;
        state.head = head;
        state.head_at = r.u64()?;
        for _ in 0..r.count(MAX_COMMITS)? {
            let seq = r.u64()?;
            let id = CommitId::from_bytes(r.array()?);
            ensure(state.commit_ids.insert(seq, id).is_none())?;
        }
        for _ in 0..r.count(MAX_COMMITS)? {
            let id = OpId::from_bytes(r.array()?);
            let seq = r.u64()?;
            ensure(state.ops.insert(id, seq).is_none())?;
        }
        let mut author_entries = 0;
        for _ in 0..r.count(state.ops.len())? {
            let id = PrincipalId(r.array()?);
            ensure(id.0 != [0; 32])?;
            let mut entries = BTreeMap::new();
            let length = r.count(MAX_COMMITS)?;
            author_entries += length;
            if author_entries > MAX_COMMITS {
                return Err(Error::Capacity(crate::CapacityError::Governance(
                    CapacityKind::Material,
                )));
            }
            for _ in 0..length {
                let seq = r.u64()?;
                ensure(seq != 0 && entries.insert(seq, OpId::from_bytes(r.array()?)).is_none())?;
            }
            ensure(!entries.is_empty() && state.authors.insert(id, entries).is_none())?;
        }
        let mut last = 0;
        for _ in 0..r.count(MAX_COMMITS)? {
            let id = OpId::from_bytes(r.array()?);
            let author = PrincipalId(r.array()?);
            let proof = OpId::from_bytes(r.array()?);
            let length = r.count(MAX_ACTION)?;
            let action = Action::decode(r.take(length)?)?;
            let seq = *state.ops.get(&id).ok_or(Error::Invalid("MANAGEMENT_BAD_STATE"))?;
            ensure(seq > last)?;
            last = seq;
            if matches!(&action, Action::GrantCapability(_)) {
                ensure(author.0 != [0; 32])?;
            } else {
                ensure(author.0 == [0; 32] && proof == OpId::NONE)?;
            }
            state.materialize(&action, id, author, proof);
            // `materialize` does not touch the budget counters, which `apply` owns. A
            // restored snapshot must account for the fact rows it just loaded, or the
            // material budget would be silently reborn and the next op would overflow
            // `material_data` — the digest of which peers poll every second.
            state.fact_bytes += FACT_FIXED + length;
        }
        // A snapshot carries no commit log, so the log budget is genuinely free.
        state.commit_bytes = 0;
        r.done()?;
        state.validate_material()?;
        ensure(state.material_data()? == data)?;
        ensure(state.material_size() == data.len())?;
        Ok(state)
    }
    fn validate_material(&self) -> Result<()> {
        ensure(self.head.0 as usize == self.commit_ids.len() && self.ops.len() == self.commit_ids.len())?;
        ensure(
            self.commit_ids
                .iter()
                .enumerate()
                .all(|(i, (seq, id))| *seq == i as u64 + 1 && id.valid_at(*seq)),
        )?;
        ensure(
            self.commit_ids
                .last_key_value()
                .map(|(n, id)| (*n, *id))
                .unwrap_or((0, CommitId::EMPTY))
                == self.head,
        )?;
        ensure((self.head.0 == 0) == (self.head_at == 0))?;
        let mut covered = BTreeSet::new();
        for seq in self.ops.values() {
            ensure(*seq > 0 && *seq <= self.head.0 && covered.insert(*seq))?;
        }
        let mut authored = BTreeSet::new();
        for entries in self.authors.values() {
            for id in entries.values() {
                ensure(self.ops.contains_key(id) && authored.insert(*id))?;
            }
        }
        ensure(authored.len() == self.ops.len())?;
        self.validate_dns()?;
        ensure(
            self.configured_member_count() <= MAX_MEMBERS
                && reservations_fit(
                    self.claims
                        .values()
                        .filter(|entry| entry.released.is_none())
                        .map(|entry| &entry.claim),
                ),
        )?;
        ensure(
            self.guest_addresses
                .values()
                .filter(|entry| entry.released.is_none())
                .count()
                <= MAX_GUEST_ADDRESSES
                && self
                    .guest_addresses
                    .values()
                    .all(|entry| crate::l3::SubjectIdentity::guest(self.network, entry.address.guest_public).is_ok())
                && self.claims.keys().all(|id| !self.guest_addresses.contains_key(id)),
        )?;
        if let Some((_, first)) = self.node_default_first {
            let first_seq = self.ops.get(&first).ok_or(GovernanceError::SnapshotConflict)?;
            for member in self.members.values().filter(|entry| entry.member.group.is_some()) {
                ensure(self.ops.get(&member.op).is_some_and(|seq| seq < first_seq))?;
            }
        }
        for (id, cap) in &self.capabilities {
            ensure(cap.revoked == self.revocations.get(id).copied())?;
            ensure(
                self.authors
                    .get(&cap.author)
                    .is_some_and(|sequences| sequences.values().any(|known| known == id)),
            )?;
            let mut cursor = *id;
            let mut complete = false;
            for _ in 0..MAX_PROOF_DEPTH {
                let entry = self
                    .capabilities
                    .get(&cursor)
                    .ok_or(Error::Governance(GovernanceError::InvalidProof))?;
                if entry.proof == OpId::NONE {
                    complete = true;
                    break;
                }
                cursor = entry.proof;
            }
            // This bounded traversal already enforces the maximum proof depth.
            ensure(complete)?;
            if cap.proof == OpId::NONE {
                ensure(cap.author == principal_id(&self.root))?;
            } else {
                let parent = self
                    .capabilities
                    .get(&cap.proof)
                    .ok_or(Error::Governance(GovernanceError::InvalidProof))?;
                ensure(
                    self.ops[&cap.proof] < self.ops[id]
                        && parent.grant.subject == cap.author
                        && parent.grant.mask & DELEGATE_ADMIN != 0
                        && cap.grant.mask & !parent.grant.mask == 0
                        && covers(parent.grant.scope, cap.grant.scope)
                        && cap.grant.not_before >= parent.grant.not_before
                        && cap.grant.expires <= parent.grant.expires,
                )?;
            }
        }
        for (grant, revoked) in &self.revocations {
            ensure(self.capabilities.contains_key(grant) && self.ops.get(revoked) > self.ops.get(grant))?;
        }
        for entry in self.firewall_rules.values() {
            if entry.put.expected_op != OpId::NONE {
                ensure(
                    self.ops.contains_key(&entry.put.expected_op)
                        && self.ops.get(&entry.put.expected_op) < self.ops.get(&entry.op),
                )?;
            }
            if let Some(deleted) = entry.deleted {
                ensure(self.ops.get(&deleted) > self.ops.get(&entry.op))?;
            }
        }
        for (key, entry) in &self.peering_relations {
            let derived = entry.relation.id(self.network, self.root)?.bytes();
            ensure(&derived == key)?;
            if entry.relation.expected_op != OpId::NONE {
                ensure(
                    self.ops.contains_key(&entry.relation.expected_op)
                        && self.ops.get(&entry.relation.expected_op) < self.ops.get(&entry.op),
                )?;
            }
        }
        for (key, entry) in &self.peering_discoveries {
            ensure(self.peering_relations.contains_key(key))?;
            if entry.policy.expected_op != OpId::NONE {
                ensure(
                    self.ops.contains_key(&entry.policy.expected_op)
                        && self.ops.get(&entry.policy.expected_op) < self.ops.get(&entry.op),
                )?;
            }
        }
        for (rule, entry) in &self.peering_access_rules {
            ensure(self.peering_relations.contains_key(&entry.rule.relation.bytes()))?;
            if entry.rule.expected_op != OpId::NONE {
                ensure(
                    self.ops.contains_key(&entry.rule.expected_op)
                        && self.ops.get(&entry.rule.expected_op) < self.ops.get(&entry.op),
                )?;
            }
            if let Some(deleted) = entry.deleted {
                ensure(self.ops.get(&deleted) > self.ops.get(&entry.op))?;
            }
            if entry.deleted.is_none() {
                ensure(
                    self.peering_access_index
                        .get(&entry.rule.relation.bytes())
                        .is_some_and(|ids| ids.contains(rule)),
                )?;
            }
        }
        for ((key, role), entry) in &self.peering_relay_policies {
            ensure(self.peering_relations.contains_key(key) && entry.policy.relation.bytes() == *key)?;
            ensure(*role == entry.policy.role as u8)?;
            if entry.policy.expected_op != OpId::NONE {
                ensure(
                    self.ops.contains_key(&entry.policy.expected_op)
                        && self.ops.get(&entry.policy.expected_op) < self.ops.get(&entry.op),
                )?;
            }
        }
        for (key, entry) in &self.peering_resources {
            ensure(self.peering_relations.contains_key(key) && entry.policy.relation.bytes() == *key)?;
            if entry.policy.expected_op != OpId::NONE {
                ensure(
                    self.ops.contains_key(&entry.policy.expected_op)
                        && self.ops.get(&entry.policy.expected_op) < self.ops.get(&entry.op),
                )?;
            }
        }
        for entry in self.path_policies.values() {
            if entry.expected_op != OpId::NONE {
                ensure(
                    self.ops.contains_key(&entry.expected_op)
                        && self.ops.get(&entry.expected_op) < self.ops.get(&entry.op),
                )?;
            }
            if let Some(deleted) = entry.deleted {
                ensure(self.ops.get(&deleted) > self.ops.get(&entry.op))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
