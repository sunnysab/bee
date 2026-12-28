//! Guest network module tree and historical exposure revocation seam.
pub(super) mod commands;
#[cfg(target_os = "linux")]
pub(crate) mod gateway;
#[cfg(target_os = "linux")]
pub(super) mod member;
mod network;
#[cfg(target_os = "linux")]
#[path = "guest/linux.rs"]
mod platform;
#[cfg(windows)]
#[path = "guest/windows.rs"]
mod platform;
pub(super) mod runtime;
#[cfg(target_os = "linux")]
use super::*;
#[cfg(target_os = "linux")]
use bee_core::service::grant::Revocation;

#[cfg(target_os = "linux")]
impl Plane {
    pub(super) fn accept_guest(&mut self, r: Record, m: &Members, wall: u64, now: u64) -> Result<Apply> {
        if r.claims.kind != Kind::Revocation {
            return Err(Error::Invalid("SERVICE_KIND_RETIRED"));
        }
        let revoke = Revocation::decode_body(&r.body)?;
        if revoke.target_kind != 3 {
            return Err(Error::Invalid("SERVICE_REVOCATION_RETIRED"));
        }
        let mut guests = self.guests.clone();
        let result = guests.accept(r, m, wall, now)?;
        if result != Apply::Duplicate {
            self.persist_all(self.policy.clone(), guests)?;
        }
        if result == Apply::CapacityDenied {
            return Err(Error::Rpc(RpcFailure::ServiceStateUnavailable));
        }
        Ok(result)
    }
}

#[cfg(target_os = "linux")]
impl Node {
    /// Retire an Exposure lease through the retained history-kind=3 revocation path.
    pub async fn publish_guest_revocation(&mut self, revoke: Revocation, wall: u64, now: u64) -> Result<[u8; 32]> {
        self.service_write(wall, now, |node| node.submit_guest_revocation(revoke, wall, now))
            .await
    }

    pub(crate) fn submit_guest_revocation(&mut self, revoke: Revocation, wall: u64, now: u64) -> Result<[u8; 32]> {
        if revoke.target_kind != 3 {
            return Err(Error::Invalid("SERVICE_REVOCATION_RETIRED"));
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
}
