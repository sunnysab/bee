//! Actorless regression tests for the shared Native participation decision.
use super::{
    MemberFence, batch_valid, lock, managed_policy_allows, member_fence_current,
    native_participation_allows, wait_tests::diagnostic_fixture,
};
use mesh_core::{
    Error, Result,
    identity::Identity,
    management::DhtMode,
    membership::{Members, Ticket, TicketClaims},
};
use std::{
    sync::{Arc, Mutex, atomic::Ordering},
    time::{Duration, Instant},
};

fn member() -> Result<(Identity, Identity, Members, Ticket)> {
    let authority = Identity::generate()?;
    let subject = Identity::generate()?;
    let ticket = Ticket::sign(
        TicketClaims {
            network: [7; 32],
            subject: subject.public(),
            revision: 1,
            not_before: 1000,
            expires: 1020,
            relay: true,
            data: true,
            revoked: false,
        },
        &authority,
    )?;
    let mut members = Members::new([7; 32], vec![authority.public()])?;
    members.apply(ticket.clone(), 1000, 0)?;
    Ok((authority, subject, members, ticket))
}

#[test]
fn native_participation_refuses_expired_ticket_despite_live_m8_policy() -> Result<()> {
    let (_, subject, members, _) = member()?;
    for mode in [DhtMode::Lookup, DhtMode::Announce] {
        let gate = Some((true, Some(mode)));
        assert!(native_participation_allows(
            gate,
            members.get(&subject.id(), 1000, 19_999).map(|_| ())
        ));
        assert!(!native_participation_allows(
            gate,
            members.get(&subject.id(), 1000, 20_000).map(|_| ())
        ));
    }
    Ok(())
}

#[test]
fn native_participation_refuses_signed_revocation_despite_live_m8_policy() -> Result<()> {
    let (authority, subject, mut members, ticket) = member()?;
    let mut claims = ticket.claims;
    claims.revision += 1;
    claims.revoked = true;
    claims.relay = false;
    claims.data = false;
    members.apply(Ticket::sign(claims, &authority)?, 1000, 1)?;
    assert!(!native_participation_allows(
        Some((true, Some(DhtMode::Announce))),
        members.get(&subject.id(), 1000, 1).map(|_| ())
    ));
    Ok(())
}

#[test]
fn native_participation_fails_closed_on_authorization_store_error() {
    let unhealthy = Err(Error::Invalid("AUTHORIZATION_STORE_POISONED"));
    assert!(!native_participation_allows(
        Some((true, Some(DhtMode::Lookup))),
        unhealthy
    ));
    assert!(!native_participation_allows(None, Ok(())));
    assert!(!native_participation_allows(
        Some((true, Some(DhtMode::Off))),
        Ok(())
    ));
    assert!(!native_participation_allows(
        Some((false, Some(DhtMode::Lookup))),
        Ok(())
    ));
    assert!(managed_policy_allows(None));
}

#[test]
fn member_fence_has_exclusive_monotonic_deadline() {
    let now = Instant::now();
    let fence = MemberFence {
        revision: 1,
        deadline: now + Duration::from_secs(1),
        wall: 1000,
        sampled: now,
    };
    assert!(fence.current_at(now));
    assert!(fence.current_at(fence.deadline - Duration::from_nanos(1)));
    assert!(!fence.current_at(fence.deadline));
    assert_eq!(fence.wall_at(now + Duration::from_secs(2)), 1002);
    assert_eq!(fence.wall_at(now - Duration::from_secs(1)), 1000);
}

#[test]
fn member_fence_renewal_withdraws_expired_generation_and_never_revives_hints() {
    let (mut discovery, _worker) = diagnostic_fixture();
    let now = Instant::now();
    let member = Arc::new(Mutex::new(MemberFence {
        revision: 1,
        deadline: now - Duration::from_secs(1),
        wall: 1000,
        sampled: now,
    }));
    discovery.member = Some(Arc::clone(&member));
    discovery.approved = Some((1, "127.0.0.1:1234".parse().unwrap(), 100));
    let generation = discovery.generation.load(Ordering::Acquire);
    let epoch = discovery.permit_epoch.load(Ordering::Acquire);
    assert!(!member_fence_current(&discovery.member));
    let same = MemberFence {
        revision: 1,
        deadline: now + Duration::from_secs(30),
        wall: 1000,
        sampled: now,
    };
    assert!(!discovery.refresh_member(same));
    assert!(!discovery.allowed.load(Ordering::Acquire));
    assert_eq!(discovery.generation.load(Ordering::Acquire), generation + 1);
    assert_eq!(discovery.permit_epoch.load(Ordering::Acquire), epoch + 1);
    assert!(discovery.approved.is_none());
    assert!(!member_fence_current(&discovery.member));
    let renewed = MemberFence {
        revision: 2,
        ..same
    };
    assert!(discovery.refresh_member(renewed));
    discovery.allow();
    assert!(member_fence_current(&discovery.member));
    assert!(!batch_valid(
        generation,
        discovery.generation.load(Ordering::Acquire)
    ));
}

#[test]
fn member_fence_same_ticket_never_extends_original_ceiling() {
    let (mut discovery, _worker) = diagnostic_fixture();
    let now = Instant::now();
    let original = MemberFence {
        revision: 1,
        deadline: now + Duration::from_secs(10),
        wall: 1000,
        sampled: now,
    };
    let member = Arc::new(Mutex::new(original));
    discovery.member = Some(Arc::clone(&member));
    assert!(discovery.refresh_member(MemberFence {
        deadline: now + Duration::from_secs(20),
        ..original
    }));
    assert_eq!(lock(&member).deadline, original.deadline);
}
