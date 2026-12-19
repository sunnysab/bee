//! Dedicated Guest initial admission; no ordinary Trust, membership or Gossip projection.
use super::*;
use bee_core::RpcFailure;
use bee_core::control::SessionMode;
use bee_core::service::{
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
    pub(super) initial: guest_control::VerifiedInitial,
}

fn scope(
    registry: &mut bee_core::service::registry::Registry,
    policy: &mut policy::State,
    members: &Members,
    own: NodeId,
    context: &VerifiedGuestContext,
    wall: u64,
    now: u64,
) -> Result<()> {
    let cap = context.capability();
    if context.member_id() != own {
        return Err(Error::Rpc(RpcFailure::GuestWrongMemberEndpoint));
    }
    if cap.direction == 2
        && !registry
            .candidates(&cap.resource, members, wall, now)
            .iter()
            .any(|candidate| candidate.target == own && candidate.port == cap.port)
    {
        return Err(Error::Rpc(RpcFailure::GuestServiceNotPublished));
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
        policy.authorize(receive, members, wall, now),
        Decision::Absent | Decision::Allow(_)
    ) {
        return Err(Error::Rpc(RpcFailure::GuestReceiveDenied));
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
            .ok_or(Error::Rpc(RpcFailure::ServiceRequiresEnrollment))?;
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
        p.advance(wall, now)?;
        let mut context = GuestVerifier::new(&mut p.guests, &e.members, &mut p.policy).authorize(
            grant,
            index,
            local_service,
            wall,
            now,
        )?;
        scope(
            &mut p.registry,
            &mut p.policy,
            &e.members,
            own,
            &context,
            wall,
            now,
        )?;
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
            return Err(Error::Rpc(RpcFailure::ServiceNotEnabled));
        }
        self.stats.unverified_input_bytes = self
            .stats
            .unverified_input_bytes
            .saturating_add(frame.len() as u64);
        let parsed = bee_wire::envelope::SignedFrame::decode(frame, guest_control::FRAME_MAX)?;
        if parsed.header.message_type != 1
            || *parsed.network != bee_core::SessionScope::Member(self.trust.network).bytes()
            || *parsed.recipient != self.id()
        {
            return Err(Error::Service(bee_core::ServiceError::GuestInitialContext));
        }
        let bee_wire::guest::Initial {
            id,
            cookie,
            mode,
            grant,
            ..
        } = bee_wire::guest::peek_initial(parsed.payload, guest_control::FRAME_MAX)?;
        if id == [0; 16] || mode != SessionMode::NeighborAuth {
            return Err(Error::Invalid("GUEST_INITIAL_MODE"));
        }
        if !self.session_engine.cookies().verify(
            bee_core::SessionScope::Member(self.trust.network).bytes(),
            peer,
            id,
            &cookie,
            wall,
        ) {
            self.admission.retry(peer.ip(), now, &self.limits)?;
            let retry = self
                .session_engine
                .cookies()
                .retry(
                    bee_core::SessionScope::Member(self.trust.network).bytes(),
                    peer,
                    id,
                    wall,
                )?
                .encode()?
                .to_vec();
            if retry.len() > frame.len().saturating_mul(3) {
                return Err(Error::Transport(
                    bee_core::TransportError::AmplificationLimited,
                ));
            }
            self.stats.cookie_retries_sent += 1;
            self.stats.unverified_response_bytes += retry.len() as u64;
            return Ok(Initial::Retry(retry));
        }
        let record = Record::decode(grant)?;
        if record.claims.kind != Kind::GuestGrant {
            return Err(Error::Service(bee_core::ServiceError::GuestGrantBinding));
        }
        let descriptor = Grant::decode_body(&record.body, self.trust.network)?;
        let initial = guest_control::verify_initial(
            frame,
            self.trust.network,
            descriptor.guest_public,
            self.id(),
            wall,
            || self.guest_signature(now),
        )?;
        let (context, _) = self.authorize_guest_initial(initial.admission(), wall, now, false)?;
        self.admission.handshake(now)?;
        self.stats.cookies_validated += 1;
        Ok(Initial::Accepted(Box::new(Accepted { context, initial })))
    }

    pub(super) fn guest_signature(&mut self, now: u64) -> Result<()> {
        self.admission.signature(now)?;
        self.stats.signature_checks += 1;
        Ok(())
    }

    // Re-apply the staged records against the *current* policy before publication.
    // The host calls this with publish=true only after the Noise static-key proof.
    pub(super) fn authorize_guest_initial(
        &mut self,
        admission: &bee_wire::guest::Admission,
        wall: u64,
        now: u64,
        publish: bool,
    ) -> Result<(VerifiedGuestContext, Option<[u8; 16]>)> {
        self.check_member_lease(self.id(), now, true)?;
        let own = self.id();
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceRequiresEnrollment))?;
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
        p.advance(wall, now)?;
        let mut charge = || {
            self.admission.signature(now)?;
            self.stats.signature_checks += 1;
            Ok(())
        };
        let mut guests = p.guests.clone();
        let mut policy = p.policy.clone();
        let record = Record::decode(&admission.grant)?;
        if record.claims.kind != Kind::GuestGrant || record.id()? != admission.grant_id {
            return Err(Error::Service(bee_core::ServiceError::GuestGrantBinding));
        }
        if guests.accept_if(record, &e.members, wall, now, &mut charge)? == Apply::CapacityDenied {
            return Err(Error::Rpc(RpcFailure::GuestStateUnavailable));
        }
        let index = usize::from(admission.cap_index);
        let cap = guests.capability(
            admission.grant_id,
            index,
            &e.members,
            &mut policy,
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
                if guests.accept_if(record, &e.members, wall, now, charge)? == Apply::CapacityDenied
                {
                    return Err(Error::Rpc(RpcFailure::GuestStateUnavailable));
                }
                Some(consent.local_service)
            }
            _ => {
                return Err(Error::Service(
                    bee_core::ServiceError::GuestConsentPlacement,
                ));
            }
        };
        let mut context = GuestVerifier::new(&mut guests, &e.members, &mut policy).authorize(
            admission.grant_id,
            index,
            local,
            wall,
            now,
        )?;
        scope(
            &mut p.registry,
            &mut policy,
            &e.members,
            own,
            &context,
            wall,
            now,
        )?;
        if publish {
            if policy.snapshot() != p.policy.snapshot() || guests.snapshot() != p.guests.snapshot()
            {
                p.persist_all(policy, guests)?;
            }
            p.store.ensure_healthy()?;
            self.bind_guest_address_context(&mut context, wall, now)?;
        } else {
            // The staged context reaches a Guard before publication, so it still carries the
            // pair, read-only: no lease, request, commit or record is created here.
            self.bind_staged_guest_context(&mut context, wall, now)?;
        }
        Ok((context, local))
    }
}
