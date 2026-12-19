//! Member-issued Guest metadata and explicitly isolated runtime components.
use bee_core::RpcFailure;
pub(super) mod budget;
pub(super) mod bundle;
pub(super) mod host;
#[cfg(test)]
mod ipam_tests;
mod mapping;
pub(super) mod member;
pub(super) mod runtime;
use super::*;
use bee_core::service::grant::{Capability, Grant, Revocation};
impl Plane {
    pub(crate) fn address_lease(
        &mut self,
        grant: [u8; 32],
        index: usize,
        members: &Members,
        wall: u64,
        now: u64,
    ) -> Result<bee_core::ipam::GuestLease> {
        self.store.ensure_healthy()?;
        self.guests
            .allocation_lease(grant, index, members, &mut self.policy, wall, now)
    }
    pub(crate) fn address_revision(&self) -> Result<u64> {
        self.store.generation()
    }
    pub(crate) fn address_leases(
        &mut self,
        needed: &std::collections::BTreeSet<bee_core::ipam::AuthorityProof>,
        members: &Members,
        wall: u64,
        now: u64,
    ) -> Result<Vec<bee_core::ipam::GuestLease>> {
        let mut leases = std::collections::BTreeMap::new();
        for row in self.guests.snapshot() {
            if row.record.claims.kind != Kind::GuestGrant {
                continue;
            }
            let grant = Grant::decode_body(&row.record.body, row.record.claims.network)?;
            for index in 0..grant.capabilities.len() {
                if !needed.contains(&bee_core::ipam::guest_proof(
                    row.record.claims.network,
                    row.record.id()?,
                    index,
                )?) {
                    continue;
                }
                if let Ok(lease) = self.address_lease(row.record.id()?, index, members, wall, now) {
                    leases.insert(lease.proof(), lease);
                    if leases.len() > 128 {
                        return Err(Error::Capacity(bee_core::CapacityError::GuestLeases));
                    }
                }
            }
        }
        Ok(leases.into_values().collect())
    }
    pub(super) fn accept_guest(
        &mut self,
        r: Record,
        m: &Members,
        wall: u64,
        now: u64,
    ) -> Result<Apply> {
        let mut guests = self.guests.clone();
        let result = guests.accept(r, m, wall, now)?;
        if result != Apply::Duplicate {
            self.persist_all(self.policy.clone(), guests)?;
        }
        if result == Apply::CapacityDenied {
            return Err(Error::Rpc(RpcFailure::GuestStateUnavailable));
        }
        Ok(result)
    }
    /// Narrows the caller's expiry to every capability ceiling. Missing management authorization is
    /// an error and never a clamp: a clamp must not create eligibility.
    fn guest_lease(
        &self,
        identity: &Identity,
        grant: &Grant,
        expires: u64,
        wall: u64,
    ) -> Result<u64> {
        let Some(management) = &self.management else {
            return Ok(expires);
        };
        let state = management.active()?;
        let principal = principal_id(&identity.public());
        let mut ceiling = expires;
        for cap in &grant.capabilities {
            let resource = cap.resource.try_into()?;
            let scope = Scope::Resource(resource);
            let issuer = state
                .permission_expiry(principal, MANAGE_ACL, scope, wall)
                .ok_or(Error::Rpc(RpcFailure::ManagementServiceUnauthorized))?;
            let policy = state
                .guest_policy(&resource)
                .filter(|policy| policy.enabled)
                .ok_or(Error::Rpc(RpcFailure::ManagementServiceUnauthorized))?;
            ceiling = ceiling
                .min(issuer)
                .min(wall.saturating_add(u64::from(policy.max_lease_secs)));
        }
        Ok(ceiling)
    }
    fn issue_guest(
        &mut self,
        identity: &Identity,
        m: &Members,
        grant: Grant,
        expires: u64,
        wall: u64,
        now: u64,
    ) -> Result<Record> {
        self.advance(wall, now)?;
        let expires = self.guest_lease(identity, &grant, expires, wall)?;
        let r = self.make_record(
            identity,
            m,
            (
                Kind::GuestGrant,
                grant.encode_body(m.get(&identity.id(), wall, now)?.network)?,
            ),
            expires,
            wall,
            now,
        )?;
        let mut guests = self.guests.clone();
        let accepted = guests.accept(r.clone(), m, wall, now)?;
        if accepted == Apply::CapacityDenied {
            self.persist_all(self.policy.clone(), guests)?;
            return Err(Error::Rpc(RpcFailure::GuestStateUnavailable));
        }
        let mut policy = self.policy.clone();
        for index in 0..grant.capabilities.len() {
            guests.capability(r.id()?, index, m, &mut policy, wall, now)?;
        }
        self.persist_all(policy, guests)?;
        Ok(r)
    }
}
/// 一条访客授权声明在一个精确服务资源上的只读事实。
///
/// 只来自健康的已发布本机服务存储：记录声明的期限上限，以及已存在的签名撤销记录。缺失的记录
/// 不能区分从未写入、容量拒绝和存储丢失，因此不产生条目，也不推断原因。
pub(crate) struct GrantStatus {
    pub object_id: [u8; 32],
    /// 记录声明的有效期上限；不是会话期限。
    pub expires: u64,
    /// 声明的有效期已经结束：`State` 已保存的过期标记，或本次请求的墙钟已越过 `expires`。
    pub expired: bool,
    /// 能证明的撤销目标类别：`grant` 为这条声明本身，`guest` 为它声明的访客身份。
    pub revocation: Option<crate::management_rpc::GuestRevocationTarget>,
    /// 证明这条撤销的撤销记录对象 ID。
    pub revoked_by: Option<[u8; 32]>,
}

impl Node {
    /// 按精确服务资源读取本机健康存储中的访客授权声明。
    ///
    /// 只读：不推进时钟、不写入、不预留或分配地址、不导出凭证材料，也不判定会话、可用性、
    /// 当前成员或策略条件。撤销只取已存在的签名撤销记录，过期只取声明期限和已保存的过期标记。
    pub(crate) fn guest_grant_status(
        &self,
        resource: [u8; 16],
        wall: u64,
    ) -> Result<Vec<GrantStatus>> {
        self.service_store_healthy()?;
        let plane = self
            .service_plane
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
        if plane.guests.unavailable() {
            return Err(Error::Rpc(RpcFailure::ServiceStateUnavailable));
        }
        // 读取存储事实时的解码与对象 ID 异常只收敛在这一边界：不伪装成“没有声明”或“未撤销”。
        // 解码失败一律视为服务状态不可用，不伪装成“没有声明”或“未撤销”。
        let unreadable = |_: bee_core::GrantError| Error::Rpc(RpcFailure::ServiceStateUnavailable);
        let unreadable_id = |_: Error| Error::Rpc(RpcFailure::ServiceStateUnavailable);
        let rows = plane.guests.snapshot();
        let mut revoked_grants = std::collections::BTreeMap::new();
        let mut revoked_guests = std::collections::BTreeMap::new();
        for row in &rows {
            if row.record.claims.kind != Kind::Revocation {
                continue;
            }
            let revoke = Revocation::decode_body(&row.record.body).map_err(unreadable)?;
            let by = row.record.id().map_err(unreadable_id)?;
            if revoke.target_kind == 1 {
                revoked_grants.insert(revoke.target, by);
            } else if revoke.target_kind == 2 {
                revoked_guests.insert(revoke.target, by);
            }
        }
        let mut result = Vec::new();
        for row in &rows {
            if row.record.claims.kind != Kind::GuestGrant {
                continue;
            }
            let grant = Grant::decode_body(&row.record.body, row.record.claims.network)
                .map_err(unreadable)?;
            // 只取该资源的服务资源能力项；其他资源、凭证和计数都不出现在结果里。
            if !grant
                .capabilities
                .iter()
                .any(|cap| cap.resource_kind == 1 && cap.resource == resource)
            {
                continue;
            }
            let object_id = row.record.id().map_err(unreadable_id)?;
            let (revocation, revoked_by) = if let Some(by) = revoked_grants.get(&object_id) {
                (
                    Some(crate::management_rpc::GuestRevocationTarget::Grant),
                    Some(*by),
                )
            } else if let Some(by) = revoked_guests.get(&grant.guest_id) {
                (
                    Some(crate::management_rpc::GuestRevocationTarget::Guest),
                    Some(*by),
                )
            } else {
                (None, None)
            };
            result.push(GrantStatus {
                object_id,
                expires: row.record.claims.expires,
                expired: row.expired || wall >= row.record.claims.expires,
                revocation,
                revoked_by,
            });
        }
        Ok(result)
    }

    /// Issues a bounded Guest descriptor after current ACL/epoch validation; no session is admitted.
    pub async fn publish_guest_grant(
        &mut self,
        grant: Grant,
        expires: u64,
        wall: u64,
        now: u64,
    ) -> Result<[u8; 32]> {
        self.service_write(wall, now, |node| {
            node.submit_guest_grant(grant, expires, wall, now)
        })
        .await
    }

    pub(crate) fn submit_guest_grant(
        &mut self,
        grant: Grant,
        expires: u64,
        wall: u64,
        now: u64,
    ) -> Result<[u8; 32]> {
        self.check_member_lease(self.id(), now, false)?;
        let peers = self.service_peers(wall, now);
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceRequiresEnrollment))?;
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
        let r = p.issue_guest(&self.identity, &e.members, grant, expires, wall, now)?;
        let id = r.id()?;
        p.enqueue(id, &peers, None)?;
        Ok(id)
    }
    /// Retiring a Grant, Guest identity or Exposure identity needs the matching management scope;
    /// without a management limit any current FullMember keeps the legacy behaviour.
    pub async fn publish_guest_revocation(
        &mut self,
        revoke: Revocation,
        wall: u64,
        now: u64,
    ) -> Result<[u8; 32]> {
        self.service_write(wall, now, |node| {
            node.submit_guest_revocation(revoke, wall, now)
        })
        .await
    }

    pub(crate) fn submit_guest_revocation(
        &mut self,
        revoke: Revocation,
        wall: u64,
        now: u64,
    ) -> Result<[u8; 32]> {
        if !matches!(revoke.target_kind, 1..=3) {
            return Err(Error::Guest(bee_core::GuestError::NotGuestRevocation));
        }
        self.check_member_lease(self.id(), now, false)?;
        let peers = self.service_peers(wall, now);
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceRequiresEnrollment))?;
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
        let r = p.make_record(
            &self.identity,
            &e.members,
            (Kind::Revocation, revoke.encode_body()?),
            u64::MAX,
            wall,
            now,
        )?;
        p.accept(r.clone(), None, &e.members, wall, now)?;
        let id = r.id()?;
        p.enqueue(id, &peers, None)?;
        Ok(id)
    }
    /// 已知授权按所有资源校验；访客身份和未知授权需要全网权限。
    pub(super) fn guest_revocation_scopes(&self, revoke: &Revocation) -> Result<Vec<(u16, Scope)>> {
        if !matches!(revoke.target_kind, 1 | 2) {
            return Err(Error::Guest(bee_core::GuestError::NotGuestRevocation));
        }
        self.service_store_healthy()?;
        let plane = self
            .service_plane
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
        if plane.guests.unavailable() {
            return Err(Error::Rpc(RpcFailure::ServiceStateUnavailable));
        }
        if revoke.target_kind == 2 {
            return Ok(vec![(MANAGE_ACL, Scope::Network)]);
        }
        let resources = plane.revoked_resources(revoke);
        if resources.is_empty() {
            return Ok(vec![(MANAGE_ACL, Scope::Network)]);
        }
        resources
            .into_iter()
            .map(|(resource, mask)| Ok((mask, Scope::Resource(resource.try_into()?))))
            .collect()
    }
    /// Public capability metadata check; transport PoP, actual tuple and local mapping still required.
    pub fn guest_capability(
        &mut self,
        id: [u8; 32],
        index: usize,
        wall: u64,
        now: u64,
    ) -> Result<Capability> {
        self.check_member_lease(self.id(), now, false)?;
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceRequiresEnrollment))?;
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
        p.advance(wall, now)?;
        p.guests
            .capability(id, index, &e.members, &mut p.policy, wall, now)
    }
}
