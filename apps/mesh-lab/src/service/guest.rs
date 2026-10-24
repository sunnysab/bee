//! Member-issued Guest metadata and explicitly isolated runtime components.
mod budget;
pub(super) mod bundle;
pub(super) mod host;
mod mapping;
pub(super) mod member;
mod network;
pub(super) mod runtime;
use super::*;
use mesh_core::service::grant::{Capability, Grant, Revocation};
impl Plane {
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
    pub fn publish_guest_grant(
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
            .ok_or(Error::Invalid("M6_REQUIRES_ENROLLMENT"))?;
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Invalid("M6_SERVICE_NOT_ENABLED"))?;
        let r = p.issue_guest(&self.identity, &e.members, grant, expires, wall, now)?;
        let id = r.id()?;
        p.enqueue(id, &peers, None)?;
        Ok(id)
    }
    /// Any current FullMember can retire a Grant, Guest identity or Exposure identity.
    pub fn publish_guest_revocation(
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
            .ok_or(Error::Invalid("M6_REQUIRES_ENROLLMENT"))?;
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Invalid("M6_SERVICE_NOT_ENABLED"))?;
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
            .ok_or(Error::Invalid("M6_REQUIRES_ENROLLMENT"))?;
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Invalid("M6_SERVICE_NOT_ENABLED"))?;
        p.advance(wall, now)?;
        p.guests
            .capability(id, index, &e.members, &mut p.policy, wall, now)
    }
}
