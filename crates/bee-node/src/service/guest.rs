//! Member-issued Guest metadata and explicitly isolated runtime components.
mod budget;
pub(super) mod bundle;
pub(super) mod host;
#[cfg(test)]
mod ipam_tests;
mod mapping;
pub(super) mod member;
mod network;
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
        needed: &std::collections::BTreeSet<[u8; 32]>,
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
                        return Err(Error::Invalid("MANAGEMENT_GUEST_CAPACITY"));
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
            return Err(Error::Invalid("GUEST_STATE_UNAVAILABLE"));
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
            let scope = Scope::Resource(cap.resource);
            let issuer = state
                .permission_expiry(principal, MANAGE_ACL, scope, wall)
                .ok_or(Error::Invalid("MANAGEMENT_SERVICE_UNAUTHORIZED"))?;
            let policy = state
                .guest_policy(&cap.resource)
                .filter(|policy| policy.enabled)
                .ok_or(Error::Invalid("MANAGEMENT_SERVICE_UNAUTHORIZED"))?;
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
            return Err(Error::Invalid("GUEST_STATE_UNAVAILABLE"));
        }
        let mut policy = self.policy.clone();
        for index in 0..grant.capabilities.len() {
            guests.capability(r.id()?, index, m, &mut policy, wall, now)?;
        }
        self.persist_all(policy, guests)?;
        Ok(r)
    }
}
impl Node {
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
            .ok_or(Error::Invalid("SERVICE_REQUIRES_ENROLLMENT"))?;
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Invalid("SERVICE_NOT_ENABLED"))?;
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
            return Err(Error::Invalid("NOT_GUEST_REVOCATION"));
        }
        self.check_member_lease(self.id(), now, false)?;
        let peers = self.service_peers(wall, now);
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Invalid("SERVICE_REQUIRES_ENROLLMENT"))?;
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Invalid("SERVICE_NOT_ENABLED"))?;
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
            return Err(Error::Invalid("NOT_GUEST_REVOCATION"));
        }
        self.service_store_healthy()?;
        let plane = self
            .service_plane
            .as_ref()
            .ok_or(Error::Invalid("SERVICE_NOT_ENABLED"))?;
        if plane.guests.unavailable() {
            return Err(Error::Invalid("SERVICE_STATE_UNAVAILABLE"));
        }
        if revoke.target_kind == 2 {
            return Ok(vec![(MANAGE_ACL, Scope::Network)]);
        }
        let resources = plane.revoked_resources(revoke);
        if resources.is_empty() {
            return Ok(vec![(MANAGE_ACL, Scope::Network)]);
        }
        Ok(resources
            .into_iter()
            .map(|(resource, mask)| (mask, Scope::Resource(resource)))
            .collect())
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
            .ok_or(Error::Invalid("SERVICE_REQUIRES_ENROLLMENT"))?;
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Invalid("SERVICE_NOT_ENABLED"))?;
        p.advance(wall, now)?;
        p.guests
            .capability(id, index, &e.members, &mut p.policy, wall, now)
    }
}
