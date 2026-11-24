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

#[cfg(unix)]
#[test]
fn native_member_fence_expires_with_management_member_before_enrollment_ticket() -> Result<()> {
    use crate::{Node, enrollment, management};
    use mesh_core::{
        management::{Action, AddMember, Claims, Op, PERMANENT, SetConnectivityPolicy},
        transport::NetScope,
    };
    use std::{os::unix::fs::DirBuilderExt, path::PathBuf};

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let path = std::env::temp_dir().join(format!(
        "bee-member-fence-{}-{:032x}",
        std::process::id(),
        u128::from_be_bytes(mesh_core::random::<16>()?)
    ));
    std::fs::DirBuilder::new().mode(0o700).create(&path)?;
    let scratch = Scratch(path);
    const WALL: u64 = 1000;
    let authority = Identity::generate()?;
    let subject = Identity::generate()?;
    let id = subject.id();
    let ticket = Ticket::sign(
        TicketClaims {
            network: [7; 32],
            subject: subject.public(),
            revision: 1,
            not_before: WALL,
            expires: WALL + 120,
            relay: true,
            data: true,
            revoked: false,
        },
        &authority,
    )?;
    let limits = crate::Limits {
        memory_bytes: crate::Limits::default().memory_bytes + management::MEMORY_BOUND,
        ..Default::default()
    };
    let mut node = Node::bind_member(
        subject,
        enrollment::Config {
            ticket,
            authorities: vec![authority.public()],
            sequence_file: scratch.0.join("sequence"),
            legacy_mode: None,
        },
        &["127.0.0.1:0".parse().unwrap()],
        NetScope::LoopbackLab,
        limits,
        WALL,
        0,
    )?;
    assert!(node.native_member_fence(0, 0).is_err());
    assert!(node.native_member_anchor.lock().unwrap().fence.is_none());
    let root = Identity::generate()?;
    let operations = [
        Action::AddMember(AddMember {
            node: id,
            expires: WALL + 2,
            relay: true,
            data: true,
        }),
        Action::SetConnectivityPolicy(SetConnectivityPolicy {
            node: id,
            mapping_allow: false,
            dht_allow: DhtMode::Lookup,
        }),
        Action::AddMember(AddMember {
            node: id,
            expires: WALL + 60,
            relay: true,
            data: true,
        }),
    ]
    .into_iter()
    .enumerate()
    .map(|(index, action)| {
        Op::signed(
            &root,
            Claims {
                network: [7; 32],
                epoch: 1,
                author_seq: index as u64 + 1,
                issued: WALL,
                expires: PERMANENT,
                capability_proof: [0; 32],
                parents: vec![],
            },
            action,
        )
    })
    .collect::<Result<Vec<_>>>()?;
    node.enable_management(
        management::Config {
            state_file: scratch.0.join("management"),
            governance_public: root.public(),
            epoch: 1,
            realm: [1; 16],
            initialize: true,
        },
        Some(root),
        WALL,
        0,
    )?;
    let mut operations = operations.into_iter();
    for (index, op) in operations.by_ref().take(2).enumerate() {
        node.submit_config(op, WALL, 0)?;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            node.poll(WALL, 0)?;
            if node.management_ready()
                && node
                    .management_state()
                    .is_some_and(|state| state.head().0 == index as u64 + 1)
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "management commit was not published"
            );
            std::thread::yield_now();
        }
    }
    let view = node.management_view.as_ref().unwrap();
    assert!(view.active());
    assert!(view.state.member(&id, WALL).is_some());
    assert!(view.state.member(&id, WALL + 3).is_none());
    assert_eq!(node.discovery_gate(0), Some((true, Some(DhtMode::Lookup))));
    assert!(
        node.enrollment
            .as_ref()
            .unwrap()
            .members
            .get(&id, WALL + 3, 3000)
            .is_ok()
    );

    assert!(node.native.is_none());
    assert!(node.native_member_anchor.lock().unwrap().fence.is_none());
    let snapshot = node.native_member_fence(0, WALL)?;
    assert!(snapshot.current_at(snapshot.sampled));
    assert!(
        !snapshot.current_at(snapshot.sampled + Duration::from_secs(3)),
        "the production fence must not outlive the confirmed managed member"
    );

    assert!(node.discovery.is_none());
    node.poll(WALL, 0)?;
    assert!(node.discovery.is_none());
    let resampled = node.native_member_fence(0, WALL)?;
    assert_eq!(resampled.revision, snapshot.revision);
    assert_eq!(resampled.management_head, snapshot.management_head);
    assert!(
        resampled.deadline <= snapshot.deadline,
        "same-ticket ceiling must survive workerless resampling"
    );
    assert!(
        resampled.management_deadline.unwrap() <= snapshot.management_deadline.unwrap(),
        "same-head management limit must survive workerless resampling"
    );
    let _cleanup = node.stop_discovery();
    let after_stop = node.native_member_fence(0, WALL)?;
    assert!(after_stop.deadline <= snapshot.deadline);
    assert!(after_stop.management_deadline.unwrap() <= snapshot.management_deadline.unwrap());

    assert!(
        after_stop.current_at(Instant::now()),
        "fixture deadline elapsed before the forward wall observation"
    );
    assert!(node.native_member_fence(0, WALL + 3).is_err());
    assert!(
        after_stop.current_at(Instant::now()),
        "fixture deadline elapsed before the wall rollback"
    );
    assert!(
        node.native_member_fence(0, WALL).is_err(),
        "expired management observation must not be revived by wall rollback"
    );

    node.submit_config(operations.next().unwrap(), WALL + 3, 3000)?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        node.poll(WALL + 3, 3000)?;
        if node.management_ready()
            && node
                .management_state()
                .is_some_and(|state| state.head().0 == 3)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "renewed management commit was not published"
        );
        std::thread::yield_now();
    }
    let view = node.management_view.as_ref().unwrap();
    assert!(view.active());
    assert_eq!(view.state.member(&id, WALL + 3).unwrap().expires, WALL + 60);
    assert_eq!(
        node.discovery_gate(3000),
        Some((true, Some(DhtMode::Lookup)))
    );
    let renewed = node.native_member_fence(3000, WALL + 3)?;
    assert_eq!(snapshot.revision, 1);
    assert_eq!(renewed.revision, snapshot.revision);
    assert!(renewed.deadline <= snapshot.deadline);
    assert!(renewed.management_head.0 > snapshot.management_head.0);
    assert!(renewed.current_at(renewed.sampled));
    assert!(renewed.management_deadline.unwrap() > snapshot.management_deadline.unwrap());
    assert!(renewed.current_at(renewed.sampled + Duration::from_secs(3)));

    // A signed ticket renewal can extend its own ceiling, never the unchanged management head's ceiling.
    let old_ticket = node.enrollment.as_ref().unwrap().own.clone();
    let mut claims = old_ticket.claims.clone();
    claims.revision += 1;
    claims.expires += 60;
    let ticket = Ticket::sign(claims, &authority)?;
    assert!(node.admit_member_ticket(ticket.clone(), WALL + 3, 3000)?);
    let ticket_renewed = node.native_member_fence(3000, WALL + 3)?;
    assert_eq!(ticket_renewed.revision, 2);
    assert!(ticket_renewed.deadline > renewed.deadline);
    assert_eq!(ticket_renewed.management_head, renewed.management_head);
    assert!(ticket_renewed.management_deadline.unwrap() <= renewed.management_deadline.unwrap());
    assert!(!ticket_renewed.current_at(renewed.management_deadline.unwrap()));
    assert!(matches!(
        node.admit_member_ticket(old_ticket, WALL + 3, 3000),
        Err(Error::Invalid("STALE_REVISION"))
    ));
    let state = node.enrollment.as_ref().unwrap();
    assert_eq!(state.own, ticket);
    assert_eq!(state.members.ticket(&node.id()), Some(&ticket));
    let retained = node.native_member_anchor.lock().unwrap().fence.unwrap();
    assert_eq!(retained.revision, ticket_renewed.revision);
    assert_eq!(retained.deadline, ticket_renewed.deadline);
    assert_eq!(retained.management_head, ticket_renewed.management_head);
    assert_eq!(
        retained.management_deadline,
        ticket_renewed.management_deadline
    );
    let after_stale = node.native_member_fence(3000, WALL + 3)?;
    assert_eq!(after_stale.revision, ticket_renewed.revision);
    assert!(after_stale.deadline <= ticket_renewed.deadline);
    assert!(
        after_stale.management_deadline.unwrap() <= ticket_renewed.management_deadline.unwrap()
    );

    let guard = node.native_member_anchor.lock().unwrap();
    assert!(node.native_member_fence(3000, WALL + 3).is_err());
    drop(guard);
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = node.native_member_anchor.lock().unwrap();
        panic!("synthetic anchor poison");
    }));
    assert!(node.native_member_fence(3000, WALL + 3).is_err());
    Ok(())
}

#[cfg(all(unix, feature = "connectivity-mapping"))]
#[test]
fn ipam_materialization_stales_unapproved_cycle_at_same_management_head() -> Result<()> {
    use super::{TestAnnounceOutcome, TestApproval, Woke};
    use crate::{Node, enrollment, management};
    use mesh_core::{
        ipam,
        management::{
            Action, AddMember, ClaimKind, Claims, Op, PERMANENT, PoolKind, ReserveAddress,
            SetConnectivityPolicy, SetIpPool,
        },
        transport::NetScope,
    };
    use std::{
        os::unix::fs::DirBuilderExt,
        panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
        path::PathBuf,
    };

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let path = std::env::temp_dir().join(format!(
        "bee-ipam-unapproved-cycle-{}-{:032x}",
        std::process::id(),
        u128::from_be_bytes(mesh_core::random::<16>()?)
    ));
    std::fs::DirBuilder::new().mode(0o700).create(&path)?;
    let scratch = Scratch(path);
    const WALL: u64 = 1000;
    let authority = Identity::generate()?;
    let subject = Identity::generate()?;
    let id = subject.id();
    let ticket = Ticket::sign(
        TicketClaims {
            network: [7; 32],
            subject: subject.public(),
            revision: 1,
            not_before: WALL,
            expires: WALL + 120,
            relay: true,
            data: true,
            revoked: false,
        },
        &authority,
    )?;
    let mut node = Node::bind_member(
        subject,
        enrollment::Config {
            ticket,
            authorities: vec![authority.public()],
            sequence_file: scratch.0.join("sequence"),
            legacy_mode: None,
        },
        &["127.0.0.1:0".parse().unwrap()],
        NetScope::LoopbackLab,
        crate::Limits {
            memory_bytes: crate::Limits::default().memory_bytes + management::MEMORY_BOUND,
            ..Default::default()
        },
        WALL,
        0,
    )?;
    let root = Identity::generate()?;
    let operations = [
        Action::AddMember(AddMember {
            node: id,
            expires: WALL + 60,
            relay: true,
            data: true,
        }),
        Action::SetConnectivityPolicy(SetConnectivityPolicy {
            node: id,
            mapping_allow: false,
            dht_allow: DhtMode::Lookup,
        }),
        Action::SetIpPool(SetIpPool {
            pool: [41; 16],
            realm: [1; 16],
            address: "10.0.0.0".parse().unwrap(),
            prefix_len: 24,
            kind: PoolKind::Member,
            lease_secs: 3600,
        }),
        Action::ReserveAddress(ReserveAddress {
            claim: [1; 32],
            realm: [1; 16],
            pool: [41; 16],
            node: id,
            address: "10.0.0.2".parse().unwrap(),
            kind: ClaimKind::Static,
            generation: 1,
            valid_until: WALL + 3600,
        }),
    ]
    .into_iter()
    .enumerate()
    .map(|(index, action)| {
        Op::signed(
            &root,
            Claims {
                network: [7; 32],
                epoch: 1,
                author_seq: index as u64 + 1,
                issued: WALL,
                expires: PERMANENT,
                capability_proof: [0; 32],
                parents: vec![],
            },
            action,
        )
    })
    .collect::<Result<Vec<_>>>()?;
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<()> {
        node.enable_management(
            management::Config {
                state_file: scratch.0.join("management"),
                governance_public: root.public(),
                epoch: 1,
                realm: [1; 16],
                initialize: true,
            },
            Some(root),
            WALL,
            0,
        )?;
        for (index, op) in operations.into_iter().enumerate() {
            node.submit_config(op, WALL, 0)?;
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                node.management_tick(WALL, 0)?;
                if node.management_ready()
                    && node
                        .management_state()
                        .is_some_and(|state| state.head().0 == index as u64 + 1)
                {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "management commit was not published"
                );
                std::thread::yield_now();
            }
        }
        let view = node.management_view.as_ref().unwrap();
        assert!(view.active());
        assert!(view.state.member(&id, WALL + 2).is_some());
        assert_eq!(view.now, 0);
        assert_eq!(view.addresses.entries().len(), 1);
        assert_eq!(view.addresses.entries()[0].phase, ipam::Phase::Tentative);
        let head = view.state.head();
        let revision = view.addresses.revision();
        assert_eq!(head.0, 4);
        assert_eq!(node.discovery_gate(0), Some((true, Some(DhtMode::Lookup))));

        let (discovery, mut worker) = diagnostic_fixture();
        assert!(node.native.is_none());
        node.discovery = Some(discovery);
        let discovery = node.discovery.as_mut().unwrap();
        let handle = discovery.test_tracked_cycle()?;
        assert!(handle.approval.is_none());
        assert!(discovery.test_approval().is_none());
        // The consume API requires this argument but does not use it for an unapproved cycle.
        let unused_approval = TestApproval {
            generation: handle.generation,
            epoch: handle.epoch,
            external: "127.0.0.1:4000".parse().unwrap(),
        };
        assert!(matches!(worker.wait(1), Woke::Timeout));
        assert_eq!(worker.test_cycle_id, Some(handle.id));
        worker.finish_test_cycle();
        let original = lock(&discovery.test_announce)
            .as_ref()
            .expect("completed tracked cycle")
            .clone();
        assert_eq!(original.id, handle.id);
        assert_eq!(original.outcome, TestAnnounceOutcome::NotAttempted);
        assert!(original.approval.is_none());
        assert_eq!(
            discovery.test_announce_stale_reason(&handle, &original, unused_approval),
            None
        );
        assert_eq!(discovery.test_pending, Some(handle.id));

        let now = ipam::OBSERVE_MS;
        let wall = WALL + 2;
        assert_eq!(now, 2000);
        // Completions precede resources, so this tick cannot accept the write it enqueues.
        node.management_tick(wall, now)?;
        let view = node.management_view.as_ref().unwrap();
        assert!(
            view.state.head() == head,
            "IPAM must not change the management head"
        );
        assert!(!view.active());
        assert!(!view.ready.load(Ordering::Acquire));
        assert!(!node.management_ready());
        assert_eq!(view.addresses.revision(), revision);
        assert_eq!(
            node.discovery_gate(now),
            Some((false, Some(DhtMode::Lookup)))
        );
        let discovery = node.discovery.as_ref().unwrap();
        assert_eq!(
            discovery.generation.load(Ordering::Acquire),
            handle.generation
        );
        assert_eq!(
            discovery.test_announce_stale_reason(&handle, &original, unused_approval),
            None
        );

        node.discovery_tick(wall, now)?;
        let discovery = node.discovery.as_mut().unwrap();
        assert_eq!(
            discovery.generation.load(Ordering::Acquire),
            handle.generation + 1
        );
        assert!(!discovery.allowed.load(Ordering::Acquire));
        assert_eq!(discovery.permit_epoch.load(Ordering::Acquire), handle.epoch);
        let raw = lock(&discovery.test_announce)
            .as_ref()
            .expect("retained tracked cycle")
            .clone();
        assert_eq!(raw.id, original.id);
        assert_eq!(raw.outcome, original.outcome);
        assert!(raw.approval.is_none());
        assert!(discovery.test_approval().is_none());
        assert_eq!(
            discovery.test_announce_stale_reason(&handle, &raw, unused_approval),
            Some("generation_changed")
        );
        assert_eq!(
            discovery.test_announce_result(handle, unused_approval),
            Some(TestAnnounceOutcome::Stale)
        );
        assert_eq!(discovery.test_pending, None);

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            node.management_tick(wall, now)?;
            if node.management_ready() {
                break;
            }
            assert!(Instant::now() < deadline, "IPAM commit was not published");
            std::thread::yield_now();
        }
        let view = node.management_view.as_ref().unwrap();
        assert!(view.active());
        assert!(
            view.state.head() == head,
            "IPAM must not change the management head"
        );
        assert_eq!(view.now, now);
        assert!(view.addresses.revision() > revision);
        assert_eq!(view.addresses.entries().len(), 1);
        assert_eq!(view.addresses.entries()[0].phase, ipam::Phase::Active);
        assert_eq!(
            view.address_for(id, false, wall),
            Some("10.0.0.2".parse().unwrap())
        );
        assert_eq!(
            node.discovery_gate(now),
            Some((true, Some(DhtMode::Lookup)))
        );
        Ok(())
    }));
    let _cleanup = node.stop_discovery();
    let shutdown = crate::runtime::handle().block_on(node.shutdown_management());
    match result {
        Ok(result) => {
            result?;
            shutdown?;
            Ok(())
        }
        Err(payload) => {
            let _ = shutdown;
            resume_unwind(payload)
        }
    }
}

#[test]
fn native_participation_refuses_expired_ticket_despite_live_management_policy() -> Result<()> {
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
fn native_participation_refuses_signed_revocation_despite_live_management_policy() -> Result<()> {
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
        management_head: (1, [1; 32]),
        management_deadline: None,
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
        management_head: (1, [1; 32]),
        management_deadline: None,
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
        management_head: (1, [1; 32]),
        management_deadline: None,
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
fn refresh_crossing_old_deadline_must_retire_old_generation_and_guard() {
    use std::sync::mpsc;

    for management_renewal in [true, false] {
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let (mut discovery, _worker) = diagnostic_fixture();
            let now = Instant::now();
            let old_deadline = now + Duration::from_millis(1500);
            let original = MemberFence {
                revision: 1,
                deadline: if management_renewal {
                    now + Duration::from_secs(30)
                } else {
                    old_deadline
                },
                management_head: (2, [2; 32]),
                management_deadline: management_renewal.then_some(old_deadline),
                wall: 1000,
                sampled: now,
            };
            let next = MemberFence {
                revision: if management_renewal { 1 } else { 2 },
                deadline: now + Duration::from_secs(30),
                management_head: if management_renewal {
                    (3, [3; 32])
                } else {
                    original.management_head
                },
                management_deadline: management_renewal.then_some(now + Duration::from_secs(30)),
                ..original
            };
            let member = Arc::new(Mutex::new(original));
            discovery.member = Some(Arc::clone(&member));
            let seed = [7; 32];
            let hint = "127.0.0.9:4000".parse().unwrap();
            discovery.seeds.push(seed);
            let generation = discovery.generation.load(Ordering::Acquire);
            *lock(&discovery.results) = Some(super::Snapshot {
                generation,
                sequence: 1,
                hints: vec![hint],
                ..Default::default()
            });
            discovery.approved = Some((generation, "127.0.0.1:1234".parse().unwrap(), 100));
            let epoch = discovery.permit_epoch.load(Ordering::Acquire);
            super::REFRESH_PAUSE.with(|slot| *slot.borrow_mut() = Some((entered_tx, release_rx)));
            let refreshed = discovery.refresh_member(next);
            let withdrawn = !discovery.allowed.load(Ordering::Acquire);
            let new_generation = discovery.generation.load(Ordering::Acquire);
            let new_epoch = discovery.permit_epoch.load(Ordering::Acquire);
            let approval_gone = discovery.approved.is_none();
            // A later allow is legitimate; it must not make the old actor's guard current.
            discovery.allow();
            let old_guard = super::member_generation_current(
                &discovery.member,
                &discovery.generation,
                generation,
                &discovery.allowed,
                &discovery.stopping,
            );
            let old_hints = discovery.take(0);
            let _ = done_tx.send((
                refreshed,
                withdrawn,
                generation,
                new_generation,
                epoch,
                new_epoch,
                approval_gone,
                old_guard,
                old_hints,
            ));
        });
        let entered = entered_rx.recv_timeout(Duration::from_secs(5));
        let crossed = if let Ok((_, deadline)) = &entered {
            let timeout = Instant::now() + Duration::from_secs(5);
            while Instant::now() < *deadline && Instant::now() < timeout {
                std::thread::yield_now();
            }
            Instant::now() >= *deadline
        } else {
            false
        };
        let _ = release_tx.send(());
        let result = done_rx.recv_timeout(Duration::from_secs(10));
        if result.is_ok() {
            worker.join().expect("refresh worker panicked");
        }
        let (expired, _) = entered.expect("refresh did not reach the pause");
        assert!(
            !expired && crossed,
            "the old deadline must pass after the current check"
        );
        let (
            refreshed,
            withdrawn,
            generation,
            new_generation,
            epoch,
            new_epoch,
            approval_gone,
            old_guard,
            old_hints,
        ) = result.expect("refresh did not finish");
        assert!(refreshed);
        assert!(
            withdrawn,
            "renewal crossed the old deadline without withdrawal"
        );
        assert_eq!(new_generation, generation + 1);
        assert_eq!(new_epoch, epoch + 1);
        assert!(approval_gone);
        assert!(!old_guard, "the old actor guard must not revive");
        assert!(old_hints.is_none(), "old generation hints must not revive");
    }
}

#[test]
fn guard_rechecks_generation_after_member_sample() {
    use std::sync::mpsc;
    let (discovery, _worker) = diagnostic_fixture();
    let now = Instant::now();
    let member = Some(Arc::new(Mutex::new(MemberFence {
        revision: 1,
        deadline: now + Duration::from_secs(30),
        management_head: (1, [1; 32]),
        management_deadline: None,
        wall: 1000,
        sampled: now,
    })));
    let expected = discovery.generation.load(Ordering::Acquire);
    let generation = Arc::clone(&discovery.generation);
    let allowed = Arc::clone(&discovery.allowed);
    let stopping = Arc::clone(&discovery.stopping);
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        super::GUARD_PAUSE.with(|slot| *slot.borrow_mut() = Some((entered_tx, release_rx)));
        let result =
            super::member_generation_current(&member, &generation, expected, &allowed, &stopping);
        let _ = done_tx.send(result);
    });
    let entered = entered_rx.recv_timeout(Duration::from_secs(5));
    discovery.generation.fetch_add(1, Ordering::AcqRel);
    let _ = release_tx.send(());
    let result = done_rx.recv_timeout(Duration::from_secs(10));
    if result.is_ok() {
        worker.join().expect("guard worker panicked");
    }
    entered.expect("guard did not reach the pause");
    assert!(!result.expect("guard did not finish"));
}

#[test]
fn refresh_withdraws_for_infinite_management_extension_but_not_narrowing() {
    let now = Instant::now();
    for (next_deadline, withdraw) in [(None, true), (Some(now + Duration::from_secs(5)), false)] {
        let (mut discovery, _worker) = diagnostic_fixture();
        let original = MemberFence {
            revision: 1,
            deadline: now + Duration::from_secs(30),
            management_head: (1, [1; 32]),
            management_deadline: Some(now + Duration::from_secs(10)),
            wall: 1000,
            sampled: now,
        };
        discovery.member = Some(Arc::new(Mutex::new(original)));
        let generation = discovery.generation.load(Ordering::Acquire);
        assert!(discovery.refresh_member(MemberFence {
            management_head: (2, [2; 32]),
            management_deadline: next_deadline,
            ..original
        }));
        assert_eq!(discovery.allowed.load(Ordering::Acquire), !withdraw);
        assert_eq!(
            discovery.generation.load(Ordering::Acquire),
            generation + u64::from(withdraw)
        );
    }
}

#[test]
fn refresh_management_renewal_with_same_ticket_withdraws_before_recovery() {
    let (mut discovery, _worker) = diagnostic_fixture();
    let now = Instant::now();
    let original = MemberFence {
        revision: 1,
        deadline: now + Duration::from_secs(20),
        management_head: (2, [2; 32]),
        management_deadline: Some(now - Duration::from_secs(1)),
        wall: 1000,
        sampled: now,
    };
    let member = Arc::new(Mutex::new(original));
    discovery.member = Some(Arc::clone(&member));
    discovery.approved = Some((1, "127.0.0.1:1234".parse().unwrap(), 100));
    let generation = discovery.generation.load(Ordering::Acquire);
    let epoch = discovery.permit_epoch.load(Ordering::Acquire);
    let renewed = MemberFence {
        deadline: now + Duration::from_secs(40),
        management_head: (3, [3; 32]),
        management_deadline: Some(now + Duration::from_secs(30)),
        ..original
    };
    assert!(discovery.refresh_member(renewed));
    assert!(!discovery.allowed.load(Ordering::Acquire));
    assert_eq!(discovery.generation.load(Ordering::Acquire), generation + 1);
    assert_eq!(discovery.permit_epoch.load(Ordering::Acquire), epoch + 1);
    assert!(discovery.approved.is_none());
    assert!(!batch_valid(
        generation,
        discovery.generation.load(Ordering::Acquire)
    ));
    assert_eq!(lock(&member).deadline, original.deadline);
    assert_eq!(
        lock(&member).management_deadline,
        renewed.management_deadline
    );
    discovery.allow();
    assert!(member_fence_current(&discovery.member));
}

#[test]
fn new_management_head_cannot_revive_expired_same_ticket() {
    let (mut discovery, _worker) = diagnostic_fixture();
    let now = Instant::now();
    let original = MemberFence {
        revision: 1,
        deadline: now - Duration::from_secs(1),
        management_head: (2, [2; 32]),
        management_deadline: None,
        wall: 1000,
        sampled: now,
    };
    let member = Arc::new(Mutex::new(original));
    discovery.member = Some(Arc::clone(&member));
    assert!(!discovery.refresh_member(MemberFence {
        deadline: now + Duration::from_secs(30),
        management_head: (3, [3; 32]),
        ..original
    }));
    assert_eq!(lock(&member).deadline, original.deadline);
    assert!(!discovery.allowed.load(Ordering::Acquire));
}

#[test]
fn same_management_head_never_extends_its_ceiling_even_with_new_ticket() {
    let (mut discovery, _worker) = diagnostic_fixture();
    let now = Instant::now();
    let original = MemberFence {
        revision: 1,
        deadline: now + Duration::from_secs(20),
        management_head: (2, [2; 32]),
        management_deadline: Some(now + Duration::from_secs(5)),
        wall: 1000,
        sampled: now,
    };
    let member = Arc::new(Mutex::new(original));
    discovery.member = Some(Arc::clone(&member));
    assert!(discovery.refresh_member(MemberFence {
        revision: 2,
        deadline: now + Duration::from_secs(40),
        management_deadline: None,
        ..original
    }));
    let current = *lock(&member);
    assert_eq!(current.management_deadline, original.management_deadline);
    assert_eq!(current.deadline, now + Duration::from_secs(40));
    assert!(!current.current_at(now + Duration::from_secs(5)));
}

#[test]
fn management_head_rollback_and_same_sequence_fork_fail_closed() {
    let now = Instant::now();
    let original = MemberFence {
        revision: 2,
        deadline: now + Duration::from_secs(20),
        management_head: (2, [2; 32]),
        management_deadline: None,
        wall: 1000,
        sampled: now,
    };
    for head in [(1, [1; 32]), (2, [3; 32])] {
        let (mut discovery, _worker) = diagnostic_fixture();
        let member = Arc::new(Mutex::new(original));
        discovery.member = Some(Arc::clone(&member));
        let generation = discovery.generation.load(Ordering::Acquire);
        assert!(!discovery.refresh_member(MemberFence {
            management_head: head,
            ..original
        }));
        assert!(!discovery.allowed.load(Ordering::Acquire));
        assert_eq!(discovery.generation.load(Ordering::Acquire), generation + 1);
        assert_eq!(lock(&member).management_head, original.management_head);
    }
}

#[test]
fn worker_member_lock_poison_and_contention_withdraw() {
    let now = Instant::now();
    for poison in [false, true] {
        let (mut discovery, _worker) = diagnostic_fixture();
        let original = MemberFence {
            revision: 1,
            deadline: now + Duration::from_secs(30),
            management_head: (1, [1; 32]),
            management_deadline: None,
            wall: 1000,
            sampled: now,
        };
        let member = Arc::new(Mutex::new(original));
        discovery.member = Some(Arc::clone(&member));
        let generation = discovery.generation.load(Ordering::Acquire);
        if poison {
            let copy = Arc::clone(&member);
            let _ = std::thread::spawn(move || {
                let _guard = copy.lock().unwrap();
                panic!("synthetic member poison");
            })
            .join();
            assert!(!discovery.refresh_member(original));
            assert!(!member_fence_current(&discovery.member));
        } else {
            let _guard = member.lock().unwrap();
            assert!(!discovery.refresh_member(original));
            assert!(!member_fence_current(&discovery.member));
        }
        assert!(!discovery.allowed.load(Ordering::Acquire));
        assert_eq!(discovery.generation.load(Ordering::Acquire), generation + 1);
    }
}

#[test]
fn member_fence_same_ticket_never_extends_original_ceiling() {
    let (mut discovery, _worker) = diagnostic_fixture();
    let now = Instant::now();
    let original = MemberFence {
        revision: 1,
        deadline: now + Duration::from_secs(10),
        management_head: (1, [1; 32]),
        management_deadline: None,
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
