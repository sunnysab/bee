//! Dedicated Guest initial admission; no ordinary Trust, membership or Gossip projection.
use super::*;
use mesh_core::control::Payload;
use mesh_core::service::{
    channel::{GuestVerifier, VerifiedGuestContext},
    grant::{Consent, Grant},
    guest_control,
};
use std::net::SocketAddr;

pub enum Initial {
    Retry(Vec<u8>),
    Accepted(Box<Accepted>),
}
pub struct Accepted {
    pub context: VerifiedGuestContext,
    pub admission: mesh_wire::guest::Admission,
    pub envelope: mesh_core::control::Envelope,
    pub local_service: Option<[u8; 16]>,
}

fn scope(
    plane: &mut Plane,
    members: &Members,
    own: NodeId,
    context: &VerifiedGuestContext,
    wall: u64,
    now: u64,
) -> Result<()> {
    let cap = context.capability();
    if context.member_id() != own {
        return Err(Error::Invalid("GUEST_WRONG_MEMBER_ENDPOINT"));
    }
    if cap.direction == 2
        && !plane
            .registry
            .candidates(&cap.resource, members, wall, now)
            .iter()
            .any(|candidate| candidate.target == own && candidate.port == cap.port)
    {
        return Err(Error::Invalid("GUEST_SERVICE_NOT_PUBLISHED"));
    }
    let receive = Key {
        resource_kind: cap.resource_kind,
        resource: cap.resource,
        subject_kind: if cap.direction == 2 { 1 } else { 2 },
        subject: if cap.direction == 2 {
            own
        } else {
            context.guest_id()
        },
        action: 3,
        direction: cap.direction,
    };
    if !matches!(
        plane.policy.authorize(receive, members, wall, now),
        Decision::Absent | Decision::Allow(_)
    ) {
        return Err(Error::Invalid("GUEST_RECEIVE_DENIED"));
    }
    Ok(())
}
impl Node {
    /// Refreshes actual endpoint permission, never creating Guest membership or a socket.
    pub fn guest_context(
        &mut self,
        grant: [u8; 32],
        index: usize,
        local_service: Option<[u8; 16]>,
        wall: u64,
        now: u64,
    ) -> Result<VerifiedGuestContext> {
        self.check_member_lease(self.id(), now, true)?;
        let own = self.id();
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Invalid("SERVICE_REQUIRES_ENROLLMENT"))?;
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Invalid("SERVICE_NOT_ENABLED"))?;
        p.advance(wall, now)?;
        let mut context = GuestVerifier::new(&mut p.guests, &e.members, &mut p.policy).authorize(
            grant,
            index,
            local_service,
            wall,
            now,
        )?;
        scope(p, &e.members, own, &context, wall, now)?;
        // A managed Member binds the verified IPAM pair here; an unmanaged Node is a no-op.
        self.bind_guest_address_context(&mut context, wall, now)?;
        Ok(context)
    }
    /// The caller supplies the observed reliable socket tuple, not a signed endpoint hint.
    /// Cookie and hierarchical work budgets precede crypto allocation and persistent publication.
    pub fn guest_initial(
        &mut self,
        peer: SocketAddr,
        frame: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<Initial> {
        self.check_member_lease(self.id(), now, true)?;
        if self.service_plane.is_none() {
            return Err(Error::Invalid("SERVICE_NOT_ENABLED"));
        }
        self.admission.packet(peer.ip(), now, &self.limits)?;
        self.stats.unverified_input_bytes = self
            .stats
            .unverified_input_bytes
            .saturating_add(frame.len() as u64);
        let parsed = mesh_wire::envelope::SignedFrame::decode(frame, guest_control::FRAME_MAX)?;
        if parsed.header.message_type != 1
            || *parsed.network != self.trust.network
            || *parsed.recipient != self.id()
        {
            return Err(Error::Invalid("GUEST_INITIAL_CONTEXT"));
        }
        let (payload, admission) =
            mesh_wire::guest::decode_signal_with_limit(parsed.payload, guest_control::FRAME_MAX)?;
        let Payload::Signal {
            id,
            cookie,
            mode: mesh_core::control::SessionMode::NeighborAuth,
            ..
        } = payload
        else {
            return Err(Error::Invalid("GUEST_INITIAL_MODE"));
        };
        if !self
            .cookies
            .verify(self.trust.network, peer, id, &cookie, wall)
        {
            self.admission.retry(peer.ip(), now)?;
            let retry = self
                .cookies
                .retry(self.trust.network, peer, id, wall)?
                .encode()?
                .to_vec();
            if retry.len() > frame.len().saturating_mul(3) {
                return Err(Error::Invalid("AMPLIFICATION_RESOURCE_LIMITED"));
            }
            self.stats.cookie_retries_sent += 1;
            self.stats.unverified_response_bytes += retry.len() as u64;
            return Ok(Initial::Retry(retry));
        }
        self.admission.handshake(now)?;
        // Covers the outer/Grant/Consent/FSM checks and at most the newly verified store rows.
        for _ in 0..12 {
            self.admission.signature(now)?;
        }
        let record = Record::decode(&admission.grant)?;
        if record.claims.kind != Kind::GuestGrant || record.id()? != admission.grant_id {
            return Err(Error::Invalid("GUEST_GRANT_BINDING"));
        }
        let descriptor = Grant::decode_body(&record.body, self.trust.network)?;
        let (envelope, decoded) = guest_control::decode(
            frame,
            self.trust.network,
            descriptor.guest_public,
            self.id(),
            wall,
        )?;
        if decoded.as_ref() != Some(&admission) {
            return Err(Error::Invalid("GUEST_ADMISSION_BINDING"));
        }
        let own = self.id();
        let e = self.enrollment.as_ref().expect("checked enrollment");
        let p = self.service_plane.as_mut().expect("checked service");
        p.advance(wall, now)?;
        let mut guests = p.guests.clone();
        if guests.accept(record, &e.members, wall, now)? == Apply::CapacityDenied {
            p.persist_all(p.policy.clone(), guests)?;
            return Err(Error::Invalid("GUEST_STATE_UNAVAILABLE"));
        }
        let cap = guests.capability(
            admission.grant_id,
            usize::from(admission.cap_index),
            &e.members,
            &mut p.policy,
            wall,
            now,
        )?;
        let local = match (cap.direction, admission.consent.as_ref()) {
            (2, None) => None,
            (3, Some(bytes)) => {
                let record = Record::decode(bytes)?;
                if record.claims.kind != Kind::GuestConsent {
                    return Err(Error::Invalid("NOT_GUEST_CONSENT"));
                }
                let consent = Consent::decode_body(&record.body)?;
                if guests.accept(record, &e.members, wall, now)? == Apply::CapacityDenied {
                    p.persist_all(p.policy.clone(), guests)?;
                    return Err(Error::Invalid("GUEST_STATE_UNAVAILABLE"));
                }
                Some(consent.local_service)
            }
            _ => return Err(Error::Invalid("GUEST_CONSENT_PLACEMENT")),
        };
        let mut policy = p.policy.clone();
        let mut context = GuestVerifier::new(&mut guests, &e.members, &mut policy).authorize(
            admission.grant_id,
            usize::from(admission.cap_index),
            local,
            wall,
            now,
        )?;
        scope(p, &e.members, own, &context, wall, now)?;
        if policy.snapshot() != p.policy.snapshot() || guests.snapshot() != p.guests.snapshot() {
            p.persist_all(policy, guests)?;
        }
        p.store.ensure_healthy()?;
        // This direct admission path must bind the same addresses as the public helper, before
        // any accepted context can reach a leaf mapping.
        self.bind_guest_address_context(&mut context, wall, now)?;

        self.stats.cookies_validated += 1;
        Ok(Initial::Accepted(Box::new(Accepted {
            context,
            admission,
            envelope,
            local_service: local,
        })))
    }
}
