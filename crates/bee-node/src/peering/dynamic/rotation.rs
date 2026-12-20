//! 只轮换同一代、相同权限的签名声明。观察记录仍须由运维显式解除拒绝。
use super::*;
use crate::status::PeeringDeclarationStatus;
use bee_core::RpcFailure;
use bee_core::{
    management::{MAX_PEERING_OBSERVATIONS_BYTES, PeeringApprovalEntry, State},
    peering::{EXPORT_DECLARATION_MAX_BYTES, MEMBER_GRANT_MAX_TTL_SECS},
};
use std::path::{Path, PathBuf};

const WINDOW_SECS: u64 = MEMBER_GRANT_MAX_TTL_SECS + 60;
const DENIED: Error = Error::Rpc(RpcFailure::PeeringApprovalRequired);

#[derive(Default)]
pub(super) struct Rotation {
    files: Option<ImportFiles>,
    window: Option<Window>,
    local_change: Option<([u8; 32], [u8; 32])>,
}

struct ImportFiles {
    declaration: PathBuf,
    observations: PathBuf,
    expectation: PathBuf,
}

struct Window {
    previous: DynamicPeeringTrust,
    next_op: bee_core::management::OpId,
    until: u64,
    deadline_ms: u64,
}

impl Window {
    fn open(&self, wall: u64, now: u64) -> bool {
        wall < self.until && now < self.deadline_ms
    }
}

pub(crate) fn successor(
    file: &Path,
    previous: &ExportDeclaration,
    approval: &PeeringApprovalEntry,
    wall: u64,
) -> Result<ExportDeclaration> {
    let a = &approval.approval;
    if !a.enabled
        || a.generation != previous.generation
        || a.version <= previous.version
        || a.limits != a.digest
    {
        return Err(DENIED);
    }
    let bytes = crate::fs::read_protected(file, EXPORT_DECLARATION_MAX_BYTES)?;
    if peering_content_digest(&bytes) != a.digest {
        return Err(Error::Invalid("PEERING_DECLARATION_MISMATCH"));
    }
    let next = ExportDeclaration::decode(&bytes)?;
    next.verify_for_network(previous.publisher, previous.recipient, wall)?;
    if next.issuer != previous.issuer
        || next.publisher_root != previous.publisher_root
        || next.recipient_root != previous.recipient_root
        || next.direction != previous.direction
        || next.generation != a.generation
        || next.version != a.version
        || next.scope != previous.scope
        || next.gateways != previous.gateways
        || next.credential_issuers != previous.credential_issuers
        || next.expires <= previous.expires
    {
        return Err(Error::Invalid("PEERING_DELEGATION_CHANGED"));
    }
    Ok(next)
}

impl ImportFiles {
    fn observations(&self) -> Result<PeeringObservationStore> {
        PeeringObservationStore::decode(&crate::fs::read_protected(
            &self.observations,
            MAX_PEERING_OBSERVATIONS_BYTES,
        )?)
    }
}

impl Peering {
    // 先绑定精确的后继操作，再发布治理视图。无候选、跨代、撤销、缩权都沿用立即拒绝。
    pub(crate) fn begin_rotations(&mut self, old: &State, next: &State, wall: u64, now: u64) {
        for link in self.dynamic_links.values_mut() {
            let trust = &link.trust;
            let key = trust.approval_key;
            if old.peering_approval(&key) == next.peering_approval(&key) {
                continue;
            }
            link.governance.rotation.window = None;
            let Some(files) = &link.governance.rotation.files else {
                continue;
            };
            let Some(approval) = next.peering_approval(&key) else {
                continue;
            };
            let expected = trust.expected;
            let observation = PeeringObservationKey {
                publisher: expected.publisher,
                recipient: expected.recipient,
                scope: expected.audience,
                direction: expected.purpose,
            };
            if approval.approval.expected_op != trust.approval_op
                || !old.peering_approval(&key).is_some_and(|a| {
                    a.op == trust.approval_op && a.approval.limits == expected.declaration
                })
                || !files
                    .observations()
                    .is_ok_and(|store| store.permits(observation, old))
                || successor(&files.declaration, &trust.declaration, approval, wall).is_err()
            {
                continue;
            }
            let Some(seq) = next.op_sequence(&approval.op) else {
                continue;
            };
            let Some(commit) = next.commits_from(seq, 1).pop().filter(|c| c.seq == seq) else {
                continue;
            };
            let until = commit
                .committed_at
                .min(wall)
                .saturating_add(WINDOW_SECS)
                .min(trust.declaration.expires);
            link.governance.rotation.window = Some(Window {
                previous: trust.clone(),
                next_op: approval.op,
                until,
                deadline_ms: now.saturating_add(until.saturating_sub(wall).saturating_mul(1000)),
            });
        }
    }
}

impl DynamicPeeringTrust {
    pub(super) fn in_rotation(&self, node: &Node, wall: u64, now: u64) -> bool {
        let expected = self.expected;
        let Ok(context) = PeerContextId::derive(
            (node.trust.network, node.id()),
            (
                expected.publisher,
                bee_core::identity::node_id(&expected.subject),
            ),
        ) else {
            return false;
        };
        let Some(window) = node
            .peering
            .dynamic_links
            .get(&context.bytes())
            .and_then(|link| link.governance.rotation.window.as_ref())
        else {
            return false;
        };
        window.open(wall, now)
            && window.previous.approval_op == self.approval_op
            && window.previous.expected == expected
            && node
                .authorized_config()
                .ok()
                .and_then(|s| s.peering_approval(&self.approval_key))
                .is_some_and(|entry| entry.op == window.next_op && entry.approval.enabled)
    }
}

impl DynamicLink {
    pub(crate) fn watch_import(
        &mut self,
        declaration: PathBuf,
        observations: PathBuf,
        expectation: PathBuf,
    ) {
        self.governance.rotation.files = Some(ImportFiles {
            declaration,
            observations,
            expectation,
        });
    }

    pub(crate) fn rotating_local(&mut self, previous: [u8; 32], next: [u8; 32]) {
        self.governance.rotation.local_change = Some((previous, next));
    }

    pub(super) fn handshake_trust(
        &self,
        grant: &MemberGrant,
        wall: u64,
        now: u64,
    ) -> Result<&DynamicPeeringTrust> {
        if grant.declaration == self.trust.expected.declaration {
            return Ok(&self.trust);
        }
        // 已经完成新版 READY 的链路只为在途 DATA 保留旧接收通道，禁止重新降级握手。
        let Some(window) = self.governance.rotation.window.as_ref() else {
            return Ok(&self.trust);
        };
        if window.open(wall, now)
            && grant.declaration == window.previous.expected.declaration
            && self
                .active
                .as_ref()
                .is_none_or(|active| active.trust.approval_op != window.next_op)
        {
            return Ok(&window.previous);
        }
        Err(DENIED)
    }

    pub(super) fn retire_rotation(&mut self, wall: u64, now: u64) {
        if let Some((_, next)) = self.governance.rotation.local_change
            && self
                .active
                .as_ref()
                .is_some_and(|entry| entry.local_grant.declaration == next)
        {
            self.governance.rotation.local_change = None;
        }
        if let Some(window) = self.governance.rotation.window.as_mut()
            && !window.open(wall, now)
        {
            // 待观察文件更新时也锁定截止时间，墙钟回拨不恢复旧权限。
            window.deadline_ms = 0;
        }
        if self
            .governance
            .rotation
            .window
            .as_ref()
            .is_some_and(|window| {
                self.trust.approval_op == window.next_op
                    && (!window.open(wall, now)
                        || (self
                            .active
                            .as_ref()
                            .is_some_and(|entry| entry.trust.approval_op == window.next_op)
                            && self.retiring.is_none()))
            })
        {
            self.governance.rotation.window = None;
        }
    }

    pub(super) fn rotated_grants(
        &self,
        old: &DynamicPeeringEntry,
        new: &DynamicPeeringEntry,
    ) -> (bool, bool) {
        let local = self.governance.rotation.local_change
            == Some((old.local_grant.declaration, new.local_grant.declaration));
        let remote = self
            .governance
            .rotation
            .window
            .as_ref()
            .is_some_and(|window| {
                window.previous.approval_op == old.trust.approval_op
                    && window.next_op == new.trust.approval_op
            });
        (local, remote)
    }

    pub(crate) fn rotation_status(&self, wall: u64, now: u64) -> PeeringDeclarationStatus {
        let window = self
            .governance
            .rotation
            .window
            .as_ref()
            .filter(|w| w.open(wall, now));
        let phase = match window {
            Some(w) if self.trust.approval_op == w.previous.approval_op => "pending",
            Some(_) => "dual_open",
            None if self.governance.rotation.window.is_some() => "expired",
            None => "active",
        };
        let session = self.active.as_ref();
        PeeringDeclarationStatus {
            phase: phase.into(),
            previous_until: window.map(|w| w.until),
            remote_version: self.trust.expected.version,
            remote_expires: self.trust.declaration.expires,
            auto_renew: self.governance.renewal.is_some(),
            local_version: self.local_grant.version,
            local_declaration_expires: self
                .governance
                .renewal
                .as_ref()
                .map(|r| r.declaration_expires()),
            local_sequence: self.local_grant.sequence,
            local_expires: self.local_grant.expires,
            session_local_version: session.map(|s| s.local_grant.version),
            session_remote_version: session.map(|s| s.session.grant.version),
        }
    }
}

impl Node {
    pub(crate) fn refresh_import(&mut self, context: PeerContextId, wall: u64) -> Result<()> {
        let key = context.bytes();
        let Some(link) = self.peering.dynamic_links.get(&key) else {
            return Ok(());
        };
        let Some(window) = &link.governance.rotation.window else {
            return Ok(());
        };
        if link.trust.approval_op == window.next_op {
            return Ok(());
        }
        let files = link.governance.rotation.files.as_ref().ok_or(DENIED)?;
        let approval = self
            .authorized_config()?
            .peering_approval(&link.trust.approval_key)
            .ok_or(DENIED)?;
        if approval.op != window.next_op {
            return Err(DENIED);
        }
        let observations = files.observations()?;
        let expected =
            GrantExpectation::decode(&crate::fs::read_protected(&files.expectation, 1024)?)?;
        if expected
            != (GrantExpectation {
                version: approval.approval.version,
                declaration: approval.approval.digest,
                ..link.trust.expected
            })
        {
            return Err(Error::Invalid("PEERING_BAD_EXPECTATION"));
        }
        let declaration = successor(&files.declaration, &link.trust.declaration, approval, wall)?;
        let trust = self.authorize_dynamic_peering(
            expected,
            link.trust.declaration.issuer,
            declaration,
            &observations,
            wall,
        )?;
        self.peering
            .dynamic_links
            .get_mut(&key)
            .expect("registered link")
            .trust = trust;
        Ok(())
    }
}
