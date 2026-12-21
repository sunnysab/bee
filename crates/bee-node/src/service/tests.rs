//! Opt-in Node integration checks. These are real loopback CONTROL/Noise, not physical evidence.
use super::*;
use crate::autonomy::tests::Lab;
use crate::telemetry::DropReason;
use bee_core::RpcFailure;
use bee_core::service::policy::Effect;
const WALL: u64 = 1000;
fn key() -> Key {
    Key {
        resource_kind: 1,
        resource: [0x41; 16],
        subject_kind: 3, // AllMembers; requests below use a concrete Member.
        subject: [0; 32],
        action: 1,
        direction: 1,
    }
}
fn configured(count: usize) -> Lab {
    configured_with_data(count, count == 1)
}

fn configured_with_data(count: usize, seed_data: bool) -> Lab {
    Lab::with_prepared_management(
        count,
        seed_data,
        crate::Limits::default(),
        |root, identities, dir| {
            let state = service_management_state(root, identities, seed_data, []);
            Lab::management_configs(root, identities, dir, &state)
        },
    )
}

fn service_management_state(
    root: &Identity,
    identities: &[Identity],
    seed_data: bool,
    extra: impl IntoIterator<Item = bee_core::management::Action>,
) -> bee_core::management::State {
    use bee_core::management::{Action, Effect, PERMANENT, PutAclRule};
    let resources = [
        key().resource,
        bee_core::service::registry::service_id([7; 6], &identities[0].public(), &[0x68; 16]),
        bee_core::service::registry::service_id([7; 6], &identities[0].public(), &[0x7b; 16]),
    ];
    let acl = identities.iter().enumerate().flat_map(|(i, identity)| {
        resources.into_iter().enumerate().map(move |(j, resource)| {
            let mut rule = [0x53; 16];
            rule[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
            rule[8..12].copy_from_slice(&(j as u32 + 1).to_be_bytes());
            Action::PutAclRule(PutAclRule {
                rule: rule.try_into().unwrap(),
                subject: identity.id(),
                resource: resource.try_into().unwrap(),
                effect: Effect::Allow,
                valid_until: PERMANENT,
            })
        })
    });
    Lab::management_state(root, identities, seed_data, acl.chain(extra))
}

fn member_policy(node: &mut Node, wall: u64, now: u64) -> Result<Decision> {
    let subject = *node
        .trust
        .members
        .iter()
        .find(|(_, member)| member.data)
        .expect("fixture has a data member")
        .0;
    node.service_policy(
        Key {
            subject_kind: 1,
            subject,
            ..key()
        },
        wall,
        now,
    )
}
pub(super) fn enabled() -> Lab {
    enable(configured(2))
}

fn enable(mut lab: Lab) -> Lab {
    lab.pump(0, 1000);
    for i in 0..lab.nodes.len() {
        lab.nodes[i]
            .enable_service_plane(&lab.dir.join(format!("service-{i}")), true, WALL + 1, 1000)
            .unwrap();
    }
    lab.pump(1000, 2000);
    lab
}
fn saturation_record(
    node: &Node,
    kind: Kind,
    sequence: u64,
    expires: u64,
    body: Vec<u8>,
) -> Record {
    let ticket = &node.enrollment.as_ref().unwrap().own;
    Record::signed(
        &node.identity,
        RecordClaims {
            kind,
            network: ticket.claims.network,
            issuer_revision: ticket.claims.revision,
            sequence,
            issued: WALL + 2,
            not_before: WALL + 2,
            expires,
        },
        body,
    )
    .unwrap()
}

#[track_caller]
fn pump_until(
    lab: &mut Lab,
    start: u64,
    end: u64,
    waiting_for: &str,
    mut observed: impl FnMut(&mut Lab, u64, u64) -> bool,
) -> u64 {
    // Use the lab's normal socket polling and disk completions at each simulated tick.
    for now in (start..=end).step_by(25) {
        lab.pump(now, now);
        if observed(lab, WALL + now / 1000, now) {
            return now;
        }
    }
    panic!(
        "timed out at {end}ms waiting for {waiting_for}; service resources: {:?}",
        lab.nodes
            .iter()
            .map(Node::service_resources)
            .collect::<Vec<_>>()
    );
}

#[track_caller]
fn publish_definition_and_wait(
    lab: &mut Lab,
    definition: bee_core::service::registry::Definition,
) -> ([u8; 32], u64) {
    let service = definition.service;
    let id = crate::runtime::handle()
        .block_on(lab.nodes[0].publish_service_definition(definition, WALL + 600, WALL + 2, 2000))
        .unwrap();
    let now = pump_until(
        lab,
        2000,
        2500,
        "service definition on every member",
        |lab, wall, now| {
            lab.nodes.iter_mut().all(|node| {
                let plane = node.service_plane.as_mut().unwrap();
                let members = &node.enrollment.as_ref().unwrap().members;
                plane
                    .registry
                    .definition(&service, members, wall, now)
                    .is_some_and(|(head, _)| head == id)
            })
        },
    );
    (id, now)
}

fn reopen_service(node: &mut Node, dir: &Path, wall: u64, now: u64) {
    crate::runtime::handle()
        .block_on(node.shutdown_service())
        .unwrap();
    drop(node.service_plane.take());
    node.enable_service_plane(dir, false, wall, now).unwrap();
}

#[test]
fn paused_service_commit_never_blocks_packet_poll_or_publishes_permission() {
    let mut lab = enabled();
    let node = &mut lab.nodes[0];
    node.service_plane.as_ref().unwrap().store.pause_for_test();
    let before = node.service_plane.as_ref().unwrap().policy.len();
    let id = node
        .submit_policy(
            Event {
                key: key(),
                effect: Effect::Allow,
                parents: vec![],
            },
            u64::MAX,
            WALL + 2,
            2000,
        )
        .unwrap();
    assert!(node.service_pending());
    assert!(matches!(
        member_policy(node, WALL + 2, 2000),
        Err(Error::Rpc(RpcFailure::ServiceCommitBusy))
    ));
    let address = node.addresses().unwrap()[0];
    let sender = std::net::UdpSocket::bind(if address.is_ipv6() {
        "[::1]:0"
    } else {
        "127.0.0.1:0"
    })
    .unwrap();
    let dropped = node.stats.dropped;
    sender
        .send_to(b"invalid packet while disk is paused", address)
        .unwrap();
    // The latch is still held: a synchronous disk wait here would never return.
    node.poll(WALL + 2, 2000).unwrap();
    assert!(node.stats.dropped > dropped);
    assert_eq!(node.service_plane.as_ref().unwrap().policy.len(), before);
    assert!(node.service_plane.as_ref().unwrap().queue.is_empty());
    node.service_plane
        .as_ref()
        .unwrap()
        .store
        .release_for_test();
    crate::runtime::handle()
        .block_on(node.flush_service())
        .unwrap();
    assert_eq!(
        member_policy(node, WALL + 2, 2000).unwrap(),
        Decision::Allow(id)
    );
}

#[test]
fn expiry_lookahead_keeps_steady_ticks_cheap_without_delaying_durable_expiry() {
    let mut lab = enabled();
    let node = &mut lab.nodes[0];
    let wall = WALL + 2;
    let id = crate::runtime::handle()
        .block_on(node.publish_policy(
            Event {
                key: key(),
                effect: Effect::Allow,
                parents: vec![],
            },
            wall + 1,
            wall,
            2000,
        ))
        .unwrap();

    assert_eq!(
        member_policy(node, wall, 2100).unwrap(),
        Decision::Allow(id)
    );
    let through = node.service_plane.as_ref().unwrap().checked_expiry_through;
    assert!(through.is_some_and(|(_, deadline)| deadline >= 2200));
    assert_eq!(
        member_policy(node, wall, 2200).unwrap(),
        Decision::Allow(id)
    );
    assert_eq!(
        node.service_plane.as_ref().unwrap().checked_expiry_through,
        through
    );
    // Lookahead crosses expiry here, but no speculative expiry is published.
    assert_eq!(
        member_policy(node, wall, 2900).unwrap(),
        Decision::Allow(id)
    );

    node.service_plane.as_ref().unwrap().store.pause_for_test();
    // The monotonic deadline is observed despite the unchanged wall clock.
    let result = member_policy(node, wall, 3000);
    node.service_plane
        .as_ref()
        .unwrap()
        .store
        .release_for_test();
    assert!(matches!(
        result,
        Err(Error::Rpc(RpcFailure::ServiceCommitBusy))
    ));
    crate::runtime::handle()
        .block_on(node.flush_service())
        .unwrap();
    assert_eq!(member_policy(node, wall, 2200).unwrap(), Decision::Expired);
    assert!(node.service_plane.as_ref().unwrap().store.rows().unwrap()[0].expired);
}

#[test]
fn records_received_during_commit_are_bounded_and_revalidated_before_publication() {
    let mut lab = enabled();
    let ingress = lab.nodes[0].id();
    let first = crate::runtime::handle()
        .block_on(lab.nodes[0].publish_policy(
            Event {
                key: key(),
                effect: Effect::Allow,
                parents: vec![],
            },
            u64::MAX,
            WALL + 2,
            2000,
        ))
        .unwrap();
    let second = crate::runtime::handle()
        .block_on(lab.nodes[0].publish_policy(
            Event {
                key: key(),
                effect: Effect::Revoke,
                parents: vec![first],
            },
            u64::MAX,
            WALL + 2,
            2000,
        ))
        .unwrap();
    let records: Vec<_> = lab.nodes[0]
        .service_plane
        .as_ref()
        .unwrap()
        .store
        .rows()
        .unwrap()
        .iter()
        .filter(|row| [first, second].contains(&row.record.id().unwrap()))
        .map(|row| row.record.clone())
        .collect();
    let node = &mut lab.nodes[1];
    node.service_plane.as_ref().unwrap().store.pause_for_test();
    for record in &records {
        node.receive_service_record(ingress, &record.encode().unwrap(), None, WALL + 2, 2000)
            .unwrap();
    }
    assert_eq!(node.service_plane.as_ref().unwrap().incoming.len(), 1);
    assert!(node.service_plane.as_ref().unwrap().queue.is_empty());
    assert!(matches!(
        member_policy(node, WALL + 2, 2000),
        Err(Error::Rpc(RpcFailure::ServiceCommitBusy))
    ));
    node.service_plane
        .as_ref()
        .unwrap()
        .store
        .release_for_test();
    lab.pump(2000, 2500);
    assert_eq!(
        member_policy(&mut lab.nodes[1], WALL + 2, 2500).unwrap(),
        Decision::Denied
    );
    assert_eq!(
        lab.nodes[1].policy_frontier(key(), WALL + 2, 2500).unwrap(),
        vec![second]
    );
    assert!(lab.nodes[1].service_resources().unwrap().queued <= QUEUE * 2);
}

#[test]
fn independent_members_administer_and_converge_over_authenticated_udp() {
    let mut lab = enabled();
    assert!(!lab.nodes[0].trust.member(&lab.nodes[0].id()).unwrap().data);
    let allow = crate::runtime::handle()
        .block_on(lab.nodes[0].publish_policy(
            Event {
                key: key(),
                effect: Effect::Allow,
                parents: vec![],
            },
            u64::MAX,
            WALL + 2,
            2000,
        ))
        .unwrap();
    let now = pump_until(
        &mut lab,
        2000,
        3000,
        "remote policy allow",
        |lab, wall, now| {
            member_policy(&mut lab.nodes[1], wall, now)
                .is_ok_and(|decision| decision == Decision::Allow(allow))
        },
    );
    let deny = crate::runtime::handle()
        .block_on(lab.nodes[1].publish_policy(
            Event {
                key: key(),
                effect: Effect::Revoke,
                parents: vec![allow],
            },
            u64::MAX,
            WALL + now / 1000,
            now,
        ))
        .unwrap();
    let now = pump_until(
        &mut lab,
        now,
        4000,
        "revocation frontier on both members",
        |lab, wall, now| {
            lab.nodes.iter_mut().all(|node| {
                node.policy_frontier(key(), wall, now)
                    .is_ok_and(|frontier| frontier == [deny])
            })
        },
    );
    for n in &mut lab.nodes {
        assert_eq!(
            member_policy(n, WALL + now / 1000, now).unwrap(),
            Decision::Denied
        );
        assert!(n.service_resources().unwrap().sent > 0);
    }
}
#[test]
fn guest_signed_identical_policy_is_rejected_without_admission_or_saved_rows() {
    let mut lab = enabled();
    let guest = Identity::generate().unwrap();
    let net = lab.nodes[0].trust.network;
    let raw = Record::signed(
        &guest,
        RecordClaims {
            kind: Kind::Policy,
            network: net,
            issuer_revision: 1,
            sequence: 1,
            issued: WALL + 2,
            not_before: WALL + 2,
            expires: u64::MAX,
        },
        Event {
            key: key(),
            effect: Effect::Allow,
            parents: vec![],
        }
        .encode_body()
        .unwrap(),
    )
    .unwrap()
    .encode()
    .unwrap();
    let ingress = lab.nodes[0].id();
    let before = lab.nodes[1].service_resources().unwrap().policy_events;
    let member_count = lab.nodes[1].trust.members.len();
    assert!(matches!(
        lab.nodes[1].receive_service_record(ingress, &raw, None, WALL + 2, 2000),
        Err(Error::Rpc(RpcFailure::ManagementServiceUnauthorized))
    ));
    assert_eq!(
        lab.nodes[1].service_resources().unwrap().policy_events,
        before
    );
    assert_eq!(lab.nodes[1].trust.members.len(), member_count);
    assert!(!lab.nodes[1].trust.members.contains_key(&guest.id()));
}
#[test]
fn filesystem_reopen_preserves_deny_and_burns_unused_sequence_lease() {
    let mut lab = enabled();
    let a = crate::runtime::handle()
        .block_on(lab.nodes[0].publish_policy(
            Event {
                key: key(),
                effect: Effect::Deny,
                parents: vec![],
            },
            u64::MAX,
            WALL + 2,
            2000,
        ))
        .unwrap();
    let before = lab.nodes[0]
        .service_plane
        .as_ref()
        .unwrap()
        .store
        .rows()
        .unwrap()
        .iter()
        .find(|r| r.record.id().unwrap() == a)
        .unwrap()
        .record
        .claims
        .sequence;
    reopen_service(
        &mut lab.nodes[0],
        &lab.dir.join("service-0"),
        WALL + 2,
        2000,
    );
    assert_eq!(
        member_policy(&mut lab.nodes[0], WALL + 2, 2000).unwrap(),
        Decision::Denied
    );
    let next = crate::runtime::handle()
        .block_on(lab.nodes[0].publish_policy(
            Event {
                key: key(),
                effect: Effect::Allow,
                parents: vec![a],
            },
            u64::MAX,
            WALL + 2,
            2000,
        ))
        .unwrap();
    let after = lab.nodes[0]
        .service_plane
        .as_ref()
        .unwrap()
        .store
        .rows()
        .unwrap()
        .iter()
        .find(|r| r.record.id().unwrap() == next)
        .unwrap()
        .record
        .claims
        .sequence;
    assert!(after > before + 1);
    assert_eq!(
        member_policy(&mut lab.nodes[0], WALL + 2, 2000).unwrap(),
        Decision::Allow(next)
    );
}
#[test]
fn saturated_policy_persists_a_signed_negative_without_falling_back_to_group_allow() {
    use bee_core::service::policy::{MAX_EVENTS, MAX_KEY_EVENTS};

    let mut lab = configured_with_data(2, true);
    lab.pump(0, 2000);
    let dir = lab.dir.join("service-policy-saturation");
    let node = &mut lab.nodes[0];
    let (wall, now) = (WALL + 2, 2000);
    node.enable_service_plane(&dir, true, wall, now).unwrap();
    let specific = Key {
        subject_kind: 1,
        subject: *node.trust.members.keys().next_back().unwrap(),
        ..key()
    };
    let event = |key, sequence, effect, parents, expires| {
        saturation_record(
            node,
            Kind::Policy,
            sequence,
            expires,
            Event {
                key,
                effect,
                parents,
            }
            .encode_body()
            .unwrap(),
        )
    };
    let allow = event(specific, 1, Effect::Allow, vec![], u64::MAX);
    let allow_id = allow.id().unwrap();
    let group = event(key(), 2, Effect::Allow, vec![], u64::MAX);
    let group_id = group.id().unwrap();
    let members = &node.enrollment.as_ref().unwrap().members;
    let mut policy = policy::State::new(node.trust.network).unwrap();
    for r in [allow.clone(), group] {
        assert_eq!(
            policy.accept(r, members, wall, now).unwrap(),
            Apply::Inserted
        );
    }
    // Seed the global limit through typed admission in one disk generation to keep this
    // test bounded. The overflow follows the normal service admission and commit path.
    for i in 0..MAX_EVENTS - 2 {
        let filler = Key {
            resource: [1 + (i / MAX_KEY_EVENTS) as u8; 16],
            ..key()
        };
        let r = event(filler, i as u64 + 3, Effect::Deny, vec![], u64::MAX);
        assert_eq!(
            policy.accept(r, members, wall, now).unwrap(),
            Apply::Inserted
        );
    }
    let revoke = event(
        specific,
        MAX_EVENTS as u64 + 1,
        Effect::Revoke,
        vec![allow_id],
        wall + 1,
    );
    let revoke_id = revoke.id().unwrap();
    node.service_plane
        .as_mut()
        .unwrap()
        .persist(policy)
        .unwrap();
    let rt = crate::runtime::handle();
    rt.block_on(node.flush_service()).unwrap();
    assert_eq!(
        node.service_policy(specific, wall, now).unwrap(),
        Decision::Allow(allow_id)
    );

    assert!(matches!(
        node.receive_service_record(node.id(), &revoke.encode().unwrap(), None, wall, now),
        Err(Error::Rpc(RpcFailure::PolicyUnavailable))
    ));
    rt.block_on(node.flush_service()).unwrap();
    assert_eq!(
        node.service_policy(specific, wall, now).unwrap(),
        Decision::Denied
    );
    reopen_service(node, &dir, wall, now);
    let plane = node.service_plane.as_ref().unwrap();
    let rows = plane.store.rows().unwrap();
    assert_eq!(rows.len(), MAX_EVENTS);
    assert!(!rows.iter().any(|row| row.record == allow));
    assert!(rows.iter().any(|row| row.record == revoke));
    assert_eq!(
        node.policy_frontier(specific, wall, now).unwrap(),
        vec![revoke_id]
    );
    assert_eq!(
        node.service_policy(specific, wall, now).unwrap(),
        Decision::Denied
    );
    assert_eq!(
        member_policy(node, wall, now).unwrap(),
        Decision::Allow(group_id)
    );

    // Persist observed expiry, then restart with a rolled-back clock. A negative still
    // denies and the discarded Allow cannot regain a slot at saturation.
    rt.block_on(node.service_write(wall + 1, now + 1000, |_| Ok(())))
        .unwrap();
    reopen_service(node, &dir, wall, now);
    assert!(
        node.service_plane
            .as_ref()
            .unwrap()
            .store
            .rows()
            .unwrap()
            .iter()
            .any(|row| row.record == revoke && row.expired)
    );
    assert!(matches!(
        node.receive_service_record(node.id(), &allow.encode().unwrap(), None, wall, now),
        Err(Error::Rpc(RpcFailure::PolicyUnavailable))
    ));
    rt.block_on(node.flush_service()).unwrap();
    assert_eq!(
        node.service_policy(specific, wall, now).unwrap(),
        Decision::Denied
    );
    assert_eq!(
        member_policy(node, wall, now).unwrap(),
        Decision::Allow(group_id)
    );
    assert!(!node.service_resources().unwrap().unavailable);
}

#[test]
fn state_pairing_requires_explicit_initialization_without_reset() {
    let mut lab = configured(1);
    let dir = lab.dir.join("service");
    assert!(
        lab.nodes[0]
            .enable_service_plane(&dir, false, WALL, 0)
            .is_err()
    );
    lab.nodes[0]
        .enable_service_plane(&dir, true, WALL, 0)
        .unwrap();
    crate::runtime::handle()
        .block_on(lab.nodes[0].shutdown_service())
        .unwrap();
    drop(lab.nodes[0].service_plane.take());
    std::fs::remove_file(dir.join("service.state")).unwrap();
    let enrollment = lab.nodes[0].enrollment.as_ref().unwrap();
    assert!(matches!(
        Plane::open(
            &dir,
            &enrollment.members,
            lab.nodes[0].id(),
            enrollment.roots.clone(),
            false,
            WALL,
            0
        ),
        Err(Error::Invalid("SERVICE_STATE_REQUIRED"))
    ));
}

#[test]
fn node_recovery_rejects_every_missing_state_pair_without_recreating_files() {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};

    let mut lab = configured(1);
    let dir = lab.dir.join("service-missing-pair");
    let node = &mut lab.nodes[0];
    node.enable_service_plane(&dir, true, WALL, 0).unwrap();
    let original_lease_end = node.service_plane.as_ref().unwrap().sequence.end;
    let identity_file = lab.dir.join("service-pair-member.key");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&identity_file)
        .unwrap();
    node.identity.write_private(&mut file).unwrap();
    drop(file);
    let ticket = node.enrollment.as_ref().unwrap().own.clone();
    let management = node.enrollment.as_ref().unwrap().management_config.clone();
    crate::runtime::handle()
        .block_on(node.shutdown_service())
        .unwrap();
    drop(node.service_plane.take());
    // Rebind the same member without reusing the old Node's service memory reservation.
    lab.nodes.clear();
    lab.nodes.push(
        Node::bind_member(
            bee_local_config::identity::load(&identity_file).unwrap(),
            crate::enrollment::Config {
                ticket,
                authorities: vec![lab.root.public()],
                sequence_file: lab.dir.join("0"),
                management,
            },
            &["127.0.0.1:0".parse().unwrap()],
            crate::Limits::default(),
            WALL,
            0,
        )
        .unwrap(),
    );
    let node = &mut lab.nodes[0];

    let snapshots = [
        (
            "service.state",
            std::fs::read(dir.join("service.state")).unwrap(),
        ),
        (
            "service.sequence",
            std::fs::read(dir.join("service.sequence")).unwrap(),
        ),
    ];
    assert_eq!(snapshots[1].1.len(), 140);
    for (case, missing) in [
        ("both", [true, true]),
        ("sequence_only", [false, true]),
        ("state_only", [true, false]),
    ] {
        for ((name, _), removed) in snapshots.iter().zip(missing) {
            if removed {
                std::fs::remove_file(dir.join(name)).unwrap();
            }
        }
        assert!(
            matches!(
                node.enable_service_plane(&dir, false, WALL, 0),
                Err(Error::Invalid("SERVICE_STATE_REQUIRED"))
            ),
            "{case}"
        );
        assert!(node.service_plane.is_none(), "{case}");
        for ((name, bytes), removed) in snapshots.iter().zip(missing) {
            let path = dir.join(name);
            if removed {
                assert!(!path.try_exists().unwrap(), "{case}: {name}");
            } else {
                assert!(std::fs::read(&path).unwrap() == *bytes, "{case}: {name}");
            }
        }
        // Restore only this fixture's snapshots, with the original private file mode.
        for ((name, bytes), removed) in snapshots.iter().zip(missing) {
            if removed {
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(dir.join(name))
                    .unwrap();
                file.write_all(bytes).unwrap();
                file.sync_all().unwrap();
            }
        }
    }

    node.enable_service_plane(&dir, false, WALL, 0).unwrap();
    let id = crate::runtime::handle()
        .block_on(node.publish_policy(
            Event {
                key: key(),
                effect: Effect::Deny,
                parents: vec![],
            },
            u64::MAX,
            WALL,
            0,
        ))
        .unwrap();
    let sequence = node
        .service_plane
        .as_ref()
        .unwrap()
        .store
        .rows()
        .unwrap()
        .iter()
        .find(|row| row.record.id().unwrap() == id)
        .unwrap()
        .record
        .claims
        .sequence;
    assert!(sequence >= original_lease_end);
    assert_eq!(member_policy(node, WALL, 0).unwrap(), Decision::Denied);
    assert!(node.service_resources().unwrap().healthy);
    crate::runtime::handle()
        .block_on(node.shutdown_service())
        .unwrap();
    drop(node.service_plane.take());
}

#[test]
fn poisoned_service_state_preserves_member_traffic() {
    let mut lab = configured_with_data(2, true);
    let peer = lab.nodes[1].id();
    lab.nodes[0].connect_mesh(peer).unwrap();
    lab.pump(0, 1000);
    let dir = lab.dir.join("service-poison");
    lab.nodes[0]
        .enable_service_plane(&dir, true, WALL + 1, 1000)
        .unwrap();
    lab.pump(1000, 6000);
    assert!(!lab.nodes[0].mesh_paths(peer, 6000).is_empty());
    lab.nodes[0]
        .service_plane
        .as_mut()
        .unwrap()
        .store
        .fail_writes_for_test(&dir.join("service.state"))
        .unwrap();
    assert!(
        crate::runtime::handle()
            .block_on(lab.nodes[0].publish_policy(
                Event {
                    key: key(),
                    effect: Effect::Allow,
                    parents: vec![]
                },
                u64::MAX,
                WALL + 6,
                6000
            ))
            .is_err()
    );
    assert!(member_policy(&mut lab.nodes[0], WALL + 6, 6000).is_err());
    assert!(lab.nodes[0].policy_frontier(key(), WALL + 6, 6000).is_err());
    // This is the regression: service-store poison must not abort the ordinary Node loop.
    lab.nodes[0].poll(WALL + 6, 6000).unwrap();
    let packet = crate::experiment::ipv4(b"member-data-survives-service-store-failure");
    let flow = bee_path::manager::FlowKey {
        source: "10.0.0.1".parse().unwrap(),
        destination: "10.0.0.2".parse().unwrap(),
        source_port: 42,
        destination_port: 80,
        protocol: 17,
    };
    lab.nodes[0]
        .send_mesh(peer, flow, &packet, 8, 6000)
        .unwrap();
    lab.pump(6000, 6200);
    let received = lab.nodes[1].receive_ip().unwrap();
    assert_eq!(received.packet, packet);
    assert!(member_policy(&mut lab.nodes[0], WALL + 6, 6200).is_err());
    assert!(!lab.nodes[0].service_resources().unwrap().healthy);
}

fn guest_policies(
    resources: impl IntoIterator<Item = [u8; 16]>,
) -> impl Iterator<Item = bee_core::management::Action> {
    resources.into_iter().map(|resource| {
        bee_core::management::Action::SetGuestPolicy(bee_core::management::SetGuestPolicy {
            resource: resource.try_into().unwrap(),
            enabled: true,
            max_lease_secs: 3600,
        })
    })
}

#[test]
fn member_grants_and_revocations_converge_and_survive_disk_reopen() {
    use bee_core::service::grant::{Capability, Grant, Revocation, guest_id, guest_service_id};
    let guest = Identity::generate().unwrap();
    let net = [7; 6];
    let gid = guest_id(net, &guest.public());
    let mut lab = enable(Lab::with_prepared_management(
        2,
        false,
        crate::Limits::default(),
        |root, identities, dir| {
            let resources = [[0x69; 16], guest_service_id(net, &gid, &[0x73; 16])];
            let state = Lab::management_state(root, identities, false, guest_policies(resources));
            Lab::management_configs(root, identities, dir, &state)
        },
    ));
    let member = lab.nodes[1].id();
    let service = [0x69; 16];
    let local = [0x73; 16];
    let epoch = crate::runtime::handle()
        .block_on(lab.nodes[0].publish_policy(
            Event {
                key: Key::guest_epoch(),
                effect: Effect::Allow,
                parents: vec![],
            },
            u64::MAX,
            WALL + 2,
            2000,
        ))
        .unwrap();
    let forward_key = Key {
        resource_kind: 1,
        resource: service,
        subject_kind: 2,
        subject: gid,
        action: 1,
        direction: 2,
    };
    let reverse_key = Key {
        resource_kind: 2,
        resource: guest_service_id(net, &gid, &local),
        subject_kind: 1,
        subject: member,
        action: 1,
        direction: 3,
    };
    let forward = crate::runtime::handle()
        .block_on(lab.nodes[0].publish_policy(
            Event {
                key: forward_key,
                effect: Effect::Allow,
                parents: vec![],
            },
            u64::MAX,
            WALL + 2,
            2000,
        ))
        .unwrap();
    let reverse = crate::runtime::handle()
        .block_on(lab.nodes[0].publish_policy(
            Event {
                key: reverse_key,
                effect: Effect::Allow,
                parents: vec![],
            },
            u64::MAX,
            WALL + 2,
            2000,
        ))
        .unwrap();
    let mut capabilities = vec![
        Capability {
            resource_kind: 1,
            resource: service,
            member,
            port: 8080,
            action: 1,
            direction: 2,
            policy_head: forward,
        },
        Capability {
            resource_kind: 2,
            resource: reverse_key.resource,
            member,
            port: 2222,
            action: 1,
            direction: 3,
            policy_head: reverse,
        },
    ];
    capabilities.sort();
    let grant = Grant {
        guest_public: guest.public(),
        guest_id: gid,
        nonce: [0x77; 16],
        guest_epoch: epoch,
        connection_limit: 4,
        rate: 1_048_576,
        byte_budget: 67_108_864,
        capabilities,
    };
    let id = crate::runtime::handle()
        .block_on(lab.nodes[0].publish_guest_grant(grant.clone(), WALL + 900, WALL + 2, 2000))
        .unwrap();
    lab.pump(2000, 3500);
    for node in &mut lab.nodes {
        assert!(node.guest_capability(id, 0, WALL + 3, 3500).is_ok());
        assert!(node.guest_capability(id, 1, WALL + 3, 3500).is_ok());
        assert!(!node.trust.members.contains_key(&guest.id()));
    }
    // A different FullMember, not the Grant issuer, may revoke it.
    crate::runtime::handle()
        .block_on(lab.nodes[1].publish_guest_revocation(
            Revocation {
                target_kind: 1,
                target: id,
            },
            WALL + 3,
            3500,
        ))
        .unwrap();
    lab.pump(3500, 4500);
    for node in &mut lab.nodes {
        assert!(node.guest_capability(id, 0, WALL + 4, 4500).is_err());
    }
    reopen_service(
        &mut lab.nodes[1],
        &lab.dir.join("service-1"),
        WALL + 4,
        4500,
    );
    assert!(
        lab.nodes[1]
            .guest_capability(id, 0, WALL + 4, 4500)
            .is_err()
    );
    let mut renewed = grant;
    renewed.nonce = [0x78; 16];
    let id2 = crate::runtime::handle()
        .block_on(lab.nodes[0].publish_guest_grant(renewed, WALL + 900, WALL + 4, 4500))
        .unwrap();
    lab.pump(4500, 5500);
    crate::runtime::handle()
        .block_on(lab.nodes[1].publish_policy(
            Event {
                key: forward_key,
                effect: Effect::Revoke,
                parents: vec![forward],
            },
            u64::MAX,
            WALL + 5,
            5500,
        ))
        .unwrap();
    lab.pump(5500, 6500);
    for node in &mut lab.nodes {
        assert!(node.guest_capability(id2, 0, WALL + 6, 6500).is_err());
        assert!(node.guest_capability(id2, 1, WALL + 6, 6500).is_ok());
    }
}

#[test]
fn a_current_witness_republishes_revocation_after_original_issuer_retires() {
    use bee_core::{membership::Ticket, service::grant::Revocation};
    let mut lab = configured(3);
    lab.pump(0, 1000);
    for i in 0..2 {
        lab.nodes[i]
            .enable_service_plane(&lab.dir.join(format!("service-{i}")), true, WALL + 1, 1000)
            .unwrap();
    }
    lab.pump(1000, 2000);
    let target = [0x81; 32];
    crate::runtime::handle()
        .block_on(lab.nodes[1].publish_guest_revocation(
            Revocation {
                target_kind: 1,
                target,
            },
            WALL + 2,
            2000,
        ))
        .unwrap();
    lab.pump(2000, 3000);
    let original_issuer = lab.nodes[1].id();
    assert!(
        lab.nodes[0]
            .service_plane
            .as_ref()
            .unwrap()
            .guests
            .snapshot()
            .iter()
            .any(|r| r.record.claims.kind == Kind::Revocation)
    );
    let mut claims = lab.nodes[1].enrollment.as_ref().unwrap().own.claims.clone();
    claims.revision += 1;
    claims.revoked = true;
    claims.relay = false;
    claims.data = false;
    let revoked = Ticket::sign(claims, &lab.root).unwrap();
    lab.nodes[0]
        .publish_member_ticket(revoked, WALL + 3, 3000)
        .unwrap();
    drop(lab.nodes.remove(1));
    lab.pump(3000, 4500);
    lab.nodes[1]
        .enable_service_plane(&lab.dir.join("service-late"), true, WALL + 4, 4500)
        .unwrap();
    lab.pump(4500, 7500);
    let witness = lab.nodes[0].identity.public();
    let late = &lab.nodes[1];
    assert!(
        late.enrollment
            .as_ref()
            .unwrap()
            .members
            .get(&original_issuer, WALL + 7, 7500)
            .is_err()
    );
    assert!(
        late.service_plane
            .as_ref()
            .unwrap()
            .guests
            .snapshot()
            .iter()
            .any(|r| r.record.origin == witness
                && r.record.claims.kind == Kind::Revocation
                && Revocation::decode_body(&r.record.body)
                    .is_ok_and(|v| v.target_kind == 1 && v.target == target))
    );
}

#[test]
fn empty_grant_is_rejected_before_persist_or_conflicting_with_a_valid_grant() {
    use bee_core::service::grant::{Grant, guest_id};
    let mut lab = enabled();
    let guest = Identity::generate().unwrap();
    let net = lab.nodes[0].trust.network;
    let empty = Grant {
        guest_public: guest.public(),
        guest_id: guest_id(net, &guest.public()),
        nonce: [1; 16],
        guest_epoch: [1; 32],
        connection_limit: 1,
        rate: 1,
        byte_budget: 1,
        capabilities: vec![],
    };
    let before = lab.nodes[0]
        .service_plane
        .as_ref()
        .unwrap()
        .store
        .rows()
        .unwrap()
        .len();
    assert!(matches!(
        crate::runtime::handle().block_on(lab.nodes[0].publish_guest_grant(
            empty,
            WALL + 60,
            WALL + 2,
            2000
        )),
        Err(Error::Grant(bee_core::GrantError::Decode(
            bee_core::DecodeError::OutOfRange {
                field: "capability count",
                actual: 0
            }
        )))
    ));
    assert_eq!(
        lab.nodes[0]
            .service_plane
            .as_ref()
            .unwrap()
            .store
            .rows()
            .unwrap()
            .len(),
        before
    );
}
#[test]
fn global_unavailable_closes_frontier_queries_and_is_reported_even_without_policy_overflow() {
    let mut lab = enabled();
    let p = lab.nodes[0].service_plane.as_mut().unwrap();
    let rows = p.store.rows().unwrap().to_vec();
    p.store.submit(rows, true).unwrap();
    crate::runtime::handle().block_on(async {
        std::future::poll_fn(|cx| p.store.poll_ready(cx))
            .await
            .unwrap();
        p.store.poll().unwrap();
    });
    assert!(lab.nodes[0].service_resources().unwrap().unavailable);
    assert!(matches!(
        lab.nodes[0].policy_frontier(key(), WALL + 2, 2000),
        Err(Error::Rpc(RpcFailure::ServiceStateUnavailable))
    ));
    assert!(member_policy(&mut lab.nodes[0], WALL + 2, 2000).is_err());
}
#[test]
fn an_expired_negative_remains_denied_and_the_witness_preserves_its_effect() {
    let mut lab = enabled();
    crate::runtime::handle()
        .block_on(lab.nodes[0].publish_policy(
            Event {
                key: key(),
                effect: Effect::Deny,
                parents: vec![],
            },
            WALL + 3,
            WALL + 2,
            2000,
        ))
        .unwrap();
    lab.pump(2000, 4500);
    for node in &mut lab.nodes {
        assert_eq!(
            member_policy(node, WALL + 4, 4500).unwrap(),
            Decision::Denied
        );
    }
    let p = lab.nodes[0].service_plane.as_ref().unwrap();
    let heads = p.policy.frontier(
        key(),
        &lab.nodes[0].enrollment.as_ref().unwrap().members,
        WALL + 4,
        4500,
    );
    assert!(
        p.store
            .rows()
            .unwrap()
            .iter()
            .any(|r| heads.contains(&r.record.id().unwrap())
                && Event::decode_body(&r.record.body).is_ok_and(|e| e.effect == Effect::Deny)
                && r.record.claims.expires == u64::MAX)
    );
}

#[test]
fn concurrent_member_branches_and_actual_udp_replay_stay_denied_until_explicit_merge() {
    let mut lab = enabled();
    let a = crate::runtime::handle()
        .block_on(lab.nodes[0].publish_policy(
            Event {
                key: key(),
                effect: Effect::Allow,
                parents: vec![],
            },
            u64::MAX,
            WALL + 2,
            2000,
        ))
        .unwrap();
    crate::runtime::handle()
        .block_on(lab.nodes[1].publish_policy(
            Event {
                key: key(),
                effect: Effect::Revoke,
                parents: vec![],
            },
            u64::MAX,
            WALL + 2,
            2000,
        ))
        .unwrap();
    lab.pump(2000, 3500);
    for n in &mut lab.nodes {
        assert_eq!(member_policy(n, WALL + 3, 3500).unwrap(), Decision::Denied);
        assert_eq!(n.policy_frontier(key(), WALL + 3, 3500).unwrap().len(), 2);
    }
    let old = lab.nodes[0]
        .service_plane
        .as_ref()
        .unwrap()
        .store
        .rows()
        .unwrap()
        .iter()
        .find(|r| r.record.id().unwrap() == a)
        .unwrap()
        .record
        .encode()
        .unwrap();
    let peer = lab.nodes[1].id();
    lab.nodes[0]
        .send_new(
            peer,
            peer,
            &bee_core::control::Payload::ServiceObject {
                record: old,
                historical_ticket: None,
            },
            WALL + 3,
            3500,
        )
        .unwrap();
    lab.pump(3500, 3750);
    assert_eq!(
        member_policy(&mut lab.nodes[1], WALL + 3, 3750).unwrap(),
        Decision::Denied
    );
    let parents = lab.nodes[0].policy_frontier(key(), WALL + 3, 3750).unwrap();
    let merged = crate::runtime::handle()
        .block_on(lab.nodes[0].publish_policy(
            Event {
                key: key(),
                effect: Effect::Allow,
                parents,
            },
            u64::MAX,
            WALL + 3,
            3750,
        ))
        .unwrap();
    lab.pump(3750, 4750);
    for n in &mut lab.nodes {
        assert_eq!(
            member_policy(n, WALL + 4, 4750).unwrap(),
            Decision::Allow(merged)
        );
    }
}

#[test]
fn saturated_registry_persists_anchored_revocation_and_endpoint_floor_across_restart() {
    use bee_core::service::registry::{
        self, Definition, Delegate, Instance, MAX_TOMBSTONES, service_id,
    };

    let mut lab = enabled();
    let dir = lab.dir.join("service-1");
    let node = &mut lab.nodes[1];
    let (wall, now) = (WALL + 2, 2000);
    let (network, target) = (node.trust.network, node.id());
    let mut registry = registry::Registry::new(network).unwrap();
    let members = &node.enrollment.as_ref().unwrap().members;
    let definition = |namespace| Definition {
        service: service_id(network, &node.identity.public(), &namespace),
        namespace,
        virtual_port: 443,
        delegates: vec![
            Delegate {
                node: target,
                port: 8080,
            },
            Delegate {
                node: target,
                port: 8081,
            },
        ],
    };
    let filler = definition([0x41; 16]).encode_body().unwrap();
    let sign_revoke = |sequence, target_kind, target| {
        saturation_record(
            node,
            Kind::Revocation,
            sequence,
            u64::MAX,
            Revocation {
                target_kind,
                target,
            }
            .encode_body()
            .unwrap(),
        )
    };
    // Admit signed, sequentially superseded definitions so there are enough historical
    // tombstones to hit the real limit without thousands of individual disk commits.
    for i in 0..MAX_TOMBSTONES {
        let seq = 2 * i as u64 + 1;
        let r = saturation_record(
            node,
            Kind::ServiceDefinition,
            seq,
            wall + 600,
            filler.clone(),
        );
        let id = r.id().unwrap();
        assert_eq!(
            registry.accept(r, members, wall, now).unwrap(),
            registry::Apply::Inserted
        );
        assert_eq!(
            registry
                .accept(sign_revoke(seq + 1, 6, id), members, wall, now)
                .unwrap(),
            registry::Apply::Revocation
        );
    }
    assert_eq!(registry.tombstone_count(), MAX_TOMBSTONES);
    let sequence = 2 * MAX_TOMBSTONES as u64 + 1;
    let d = definition([0x42; 16]);
    let service = d.service;
    let record = saturation_record(
        node,
        Kind::ServiceDefinition,
        sequence,
        wall + 600,
        d.encode_body().unwrap(),
    );
    let definition = record.id().unwrap();
    assert_eq!(
        registry.accept(record, members, wall, now).unwrap(),
        registry::Apply::Inserted
    );
    let instance = |id, target_port, seq| {
        saturation_record(
            node,
            Kind::ServiceInstance,
            seq,
            wall + 30,
            Instance {
                service,
                id: [id; 16],
                definition,
                target,
                target_port,
                weight: 1,
            }
            .encode_body()
            .unwrap(),
        )
    };
    let stale = instance(1, 8080, sequence + 1);
    let revoked = instance(1, 8080, sequence + 2);
    let revoked_id = revoked.id().unwrap();
    let sibling = instance(2, 8081, sequence + 3);
    for r in [revoked.clone(), sibling] {
        assert_eq!(
            registry.accept(r, members, wall, now).unwrap(),
            registry::Apply::Inserted
        );
    }
    let revoke = sign_revoke(sequence + 4, 5, revoked_id);
    let plane = node.service_plane.as_mut().unwrap();
    plane
        .persist_components(
            plane.policy.clone(),
            plane.guests.clone(),
            registry,
            plane.exposures.clone(),
        )
        .unwrap();
    let rt = crate::runtime::handle();
    rt.block_on(node.flush_service()).unwrap();
    assert_eq!(
        node.service_candidates(service, wall, now).unwrap().len(),
        2
    );

    assert!(matches!(
        node.receive_service_record(target, &revoke.encode().unwrap(), None, wall, now),
        Err(Error::Rpc(RpcFailure::RegistryUnavailable))
    ));
    rt.block_on(node.flush_service()).unwrap();
    reopen_service(node, &dir, wall, now);
    let plane = node.service_plane.as_ref().unwrap();
    assert!(
        plane
            .store
            .rows()
            .unwrap()
            .iter()
            .any(|row| row.record == revoke)
    );
    assert_eq!(plane.registry.tombstone_count(), MAX_TOMBSTONES);
    assert!(plane.registry.is_revoked(5, &revoked_id));
    assert_eq!(
        plane.registry.endpoint_services(target, 8080),
        vec![service]
    );
    let candidates = node.service_candidates(service, wall, now).unwrap();
    assert_eq!(
        candidates.iter().map(|c| c.port).collect::<Vec<_>>(),
        vec![8081]
    );
    assert!(matches!(
        node.receive_service_record(target, &revoked.encode().unwrap(), None, wall, now),
        Err(Error::Service(bee_core::ServiceError::Revoked))
    ));

    rt.block_on(node.service_write(wall + 30, now + 30_000, |_| Ok(())))
        .unwrap();
    reopen_service(node, &dir, wall, now);
    let registry = &node.service_plane.as_ref().unwrap().registry;
    assert!(registry.is_revoked(5, &revoked_id));
    assert!(registry.instance_frontier_contains(revoked_id));
    assert!(registry.endpoint_services(target, 8080).is_empty());
    assert_eq!(registry.endpoint_restrictions(target, 8080), vec![service]);
    assert!(matches!(
        node.receive_service_record(target, &stale.encode().unwrap(), None, wall, now),
        Err(Error::Service(bee_core::ServiceError::StaleSequence))
    ));
    assert!(
        node.service_candidates(service, wall, now)
            .unwrap()
            .is_empty()
    );
    assert!(!node.service_resources().unwrap().unavailable);
}

#[test]
fn signed_registry_two_backends_expire_renew_reopen_and_outlive_bootstrap() {
    use bee_core::service::registry::{Definition, Delegate, Instance, service_id};
    let mut lab = configured(3);
    lab.pump(0, 1000);
    for i in 0..3 {
        lab.nodes[i]
            .enable_service_plane(&lab.dir.join(format!("service-{i}")), true, WALL + 1, 1000)
            .unwrap();
    }
    lab.pump(1000, 2000);
    let net = lab.nodes[0].trust.network;
    let namespace = [0x79; 16];
    let service = service_id(net, &lab.nodes[0].identity.public(), &namespace);
    let mut delegates = vec![
        Delegate {
            node: lab.nodes[1].id(),
            port: 8080,
        },
        Delegate {
            node: lab.nodes[2].id(),
            port: 8080,
        },
    ];
    delegates.sort();
    let (definition, now) = publish_definition_and_wait(
        &mut lab,
        Definition {
            service,
            namespace,
            virtual_port: 443,
            delegates,
        },
    );
    for (i, node) in lab.nodes.iter_mut().enumerate().skip(1) {
        let target = node.id();
        crate::runtime::handle()
            .block_on(node.publish_service_instance(
                Instance {
                    service,
                    id: [i as u8; 16],
                    definition,
                    target,
                    target_port: 8080,
                    weight: 1,
                },
                WALL + 2,
                now,
            ))
            .unwrap();
    }
    lab.pump(now, 5000);
    for node in &mut lab.nodes {
        assert_eq!(
            node.service_candidates(service, WALL + 5, 5000)
                .unwrap()
                .len(),
            2
        );
    }
    // Stop one explicit publication intent: leases expire, not an inferred global health verdict.
    lab.nodes[1]
        .stop_service_publication(service, [1; 16])
        .unwrap();
    lab.pump(5000, 40_000);
    let survivor = lab.nodes[2].id();
    for node in &mut lab.nodes {
        let c = node.service_candidates(service, WALL + 40, 40_000).unwrap();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].target, survivor);
    }
    drop(lab.nodes.remove(0));
    let target = lab.nodes[0].id();
    crate::runtime::handle()
        .block_on(lab.nodes[0].publish_service_instance(
            Instance {
                service,
                id: [1; 16],
                definition,
                target,
                target_port: 8080,
                weight: 1,
            },
            WALL + 40,
            40_000,
        ))
        .unwrap();
    lab.pump(40_000, 45_000);
    for node in &mut lab.nodes {
        assert_eq!(
            node.service_candidates(service, WALL + 45, 45_000)
                .unwrap()
                .len(),
            2
        );
    }
    reopen_service(
        &mut lab.nodes[0],
        &lab.dir.join("service-1"),
        WALL + 45,
        45_000,
    );
    assert_eq!(
        lab.nodes[0]
            .service_candidates(service, WALL + 45, 45_000)
            .unwrap()
            .len(),
        2
    );
    assert!(
        lab.nodes[0]
            .service_plane
            .as_ref()
            .unwrap()
            .local_instances
            .is_empty()
    );
}

#[test]
fn owner_withdrawal_stops_backend_auto_renew_instead_of_resurrecting_it() {
    use bee_core::service::registry::{Definition, Delegate, Instance, service_id};
    let mut lab = enabled();
    let network = lab.nodes[0].trust.network;
    let namespace = [0x63; 16];
    let service = service_id(network, &lab.nodes[0].identity.public(), &namespace);
    let target = lab.nodes[1].id();
    let (definition, now) = publish_definition_and_wait(
        &mut lab,
        Definition {
            service,
            namespace,
            virtual_port: 443,
            delegates: vec![Delegate {
                node: target,
                port: 8080,
            }],
        },
    );
    let instance = crate::runtime::handle()
        .block_on(lab.nodes[1].publish_service_instance(
            Instance {
                service,
                id: [1; 16],
                definition,
                target,
                target_port: 8080,
                weight: 1,
            },
            WALL + 2,
            now,
        ))
        .unwrap();
    lab.pump(now, 3500);
    crate::runtime::handle()
        .block_on(lab.nodes[0].withdraw_service_object(5, instance, WALL + 3, 3500))
        .unwrap();
    lab.pump(3500, 25_000);
    for node in &mut lab.nodes {
        assert!(
            node.service_candidates(service, WALL + 25, 25_000)
                .unwrap()
                .is_empty()
        );
    }
    assert!(
        lab.nodes[1]
            .service_plane
            .as_ref()
            .unwrap()
            .local_instances
            .is_empty()
    );
}

#[test]
fn removing_a_delegate_cancels_only_its_intent_without_blocking_control_propagation() {
    use bee_core::service::registry::{Definition, Delegate, Instance, service_id};
    let mut lab = enabled();
    let namespace = [0x64; 16];
    let service = service_id(
        lab.nodes[0].trust.network,
        &lab.nodes[0].identity.public(),
        &namespace,
    );
    let target = lab.nodes[1].id();
    let (definition, now) = publish_definition_and_wait(
        &mut lab,
        Definition {
            service,
            namespace,
            virtual_port: 443,
            delegates: vec![Delegate {
                node: target,
                port: 8080,
            }],
        },
    );
    crate::runtime::handle()
        .block_on(lab.nodes[1].publish_service_instance(
            Instance {
                service,
                id: [1; 16],
                definition,
                target,
                target_port: 8080,
                weight: 1,
            },
            WALL + 2,
            now,
        ))
        .unwrap();
    lab.pump(now, 3500);
    let owner = lab.nodes[0].id();
    crate::runtime::handle()
        .block_on(lab.nodes[0].publish_service_definition(
            Definition {
                service,
                namespace,
                virtual_port: 443,
                delegates: vec![Delegate {
                    node: owner,
                    port: 8080,
                }],
            },
            WALL + 600,
            WALL + 3,
            3500,
        ))
        .unwrap();
    lab.pump(3500, 15_000);
    assert!(
        lab.nodes[1]
            .service_plane
            .as_ref()
            .unwrap()
            .local_instances
            .is_empty()
    );
    for node in &mut lab.nodes {
        assert!(
            node.service_candidates(service, WALL + 15, 15_000)
                .unwrap()
                .is_empty()
        );
    }
    assert_eq!(
        lab.nodes[1]
            .stats
            .drop_reasons
            .get(&DropReason::Unauthorized)
            .copied()
            .unwrap_or(0),
        0
    );
}

#[test]
fn authenticated_member_leaf_enforces_connect_receive_and_expired_service_ports() {
    use bee_core::service::registry::{Definition, Delegate, Instance, service_id};
    let mut lab = configured(3);
    lab.pump(0, 1000);
    for i in 0..3 {
        lab.nodes[i]
            .enable_service_plane(
                &lab.dir.join(format!("service-rx-{i}")),
                true,
                WALL + 1,
                1000,
            )
            .unwrap();
    }
    lab.pump(1000, 2000);
    let (source, target) = (lab.nodes[1].id(), lab.nodes[2].id());
    let namespace = [0x7b; 16];
    let service = service_id(
        lab.nodes[0].trust.network,
        &lab.nodes[0].identity.public(),
        &namespace,
    );
    let (definition, now) = publish_definition_and_wait(
        &mut lab,
        Definition {
            service,
            namespace,
            virtual_port: 8443,
            delegates: vec![
                Delegate {
                    node: target,
                    port: 8080,
                },
                Delegate {
                    node: target,
                    port: 8081,
                },
            ],
        },
    );
    crate::runtime::handle()
        .block_on(lab.nodes[2].publish_service_instance(
            Instance {
                service,
                id: [2; 16],
                definition,
                target,
                target_port: 8080,
                weight: 1,
            },
            WALL + 2,
            now,
        ))
        .unwrap();
    lab.pump(now, 3000);
    assert!(
        lab.nodes[2]
            .service_tcp_allowed(source, 8080, WALL + 3, 3000)
            .unwrap()
    );
    assert!(
        lab.nodes[2]
            .service_tcp_allowed(source, 22, WALL + 3, 3000)
            .unwrap()
    );
    assert_eq!(
        lab.nodes[1]
            .service_proxy_plan(service, false, WALL + 3, 3000)
            .unwrap()
            .backends
            .len(),
        1
    );
    let receive = Key {
        resource_kind: 1,
        resource: service,
        subject_kind: 1,
        subject: target,
        action: 3,
        direction: 1,
    };
    let deny = crate::runtime::handle()
        .block_on(lab.nodes[0].publish_policy(
            Event {
                key: receive,
                effect: Effect::Deny,
                parents: vec![],
            },
            u64::MAX,
            WALL + 3,
            3000,
        ))
        .unwrap();
    lab.pump(3000, 3500);
    assert!(
        !lab.nodes[2]
            .service_tcp_allowed(source, 8080, WALL + 3, 3500)
            .unwrap()
    );
    assert!(
        lab.nodes[1]
            .service_proxy_plan(service, false, WALL + 3, 3500)
            .unwrap()
            .backends
            .is_empty()
    );
    assert!(
        lab.nodes[2]
            .service_tcp_allowed(source, 22, WALL + 3, 3500)
            .unwrap()
    );
    crate::runtime::handle()
        .block_on(lab.nodes[0].publish_policy(
            Event {
                key: receive,
                effect: Effect::Allow,
                parents: vec![deny],
            },
            u64::MAX,
            WALL + 3,
            3500,
        ))
        .unwrap();
    lab.pump(3500, 4000);
    let connect = Key {
        subject: source,
        action: 1,
        ..receive
    };
    let deny = crate::runtime::handle()
        .block_on(lab.nodes[0].publish_policy(
            Event {
                key: connect,
                effect: Effect::Deny,
                parents: vec![],
            },
            u64::MAX,
            WALL + 4,
            4000,
        ))
        .unwrap();
    lab.pump(4000, 4500);
    assert!(
        !lab.nodes[2]
            .service_tcp_allowed(source, 8080, WALL + 4, 4500)
            .unwrap()
    );
    crate::runtime::handle()
        .block_on(lab.nodes[0].publish_policy(
            Event {
                key: connect,
                effect: Effect::Allow,
                parents: vec![deny],
            },
            u64::MAX,
            WALL + 4,
            4500,
        ))
        .unwrap();
    lab.pump(4500, 5000);
    assert!(
        lab.nodes[2]
            .service_tcp_allowed(source, 8080, WALL + 5, 5000)
            .unwrap()
    );
    lab.nodes[2]
        .stop_service_publication(service, [2; 16])
        .unwrap();
    lab.pump(5000, 40_000);
    assert!(
        !lab.nodes[2]
            .service_tcp_allowed(source, 8080, WALL + 40, 40_000)
            .unwrap()
    );
    assert!(
        lab.nodes[2]
            .service_tcp_allowed(source, 22, WALL + 40, 40_000)
            .unwrap()
    );
    crate::runtime::handle()
        .block_on(lab.nodes[2].publish_service_instance(
            Instance {
                service,
                id: [2; 16],
                definition,
                target,
                target_port: 8081,
                weight: 1,
            },
            WALL + 40,
            40_000,
        ))
        .unwrap();
    lab.pump(40_000, 41_000);
    assert!(
        !lab.nodes[2]
            .service_tcp_allowed(source, 8080, WALL + 41, 41_000)
            .unwrap()
    );
    assert!(
        lab.nodes[2]
            .service_tcp_allowed(source, 8081, WALL + 41, 41_000)
            .unwrap()
    );
    let node = &mut lab.nodes[2];
    reopen_service(node, &lab.dir.join("service-rx-2"), WALL + 41, 41_000);
    assert!(
        !node
            .service_tcp_allowed(source, 8080, WALL + 41, 41_000)
            .unwrap()
    );
    assert!(
        node.service_tcp_allowed(source, 8081, WALL + 41, 41_000)
            .unwrap()
    );
}

#[test]
fn exposure_requires_exact_external_policy_and_any_member_can_revoke_after_restart() {
    use bee_core::service::{
        exposure::Lease,
        grant::Revocation,
        registry::{Definition, Delegate, Instance, service_id},
    };
    let mut lab = configured(3);
    lab.pump(0, 1000);
    for i in 0..3 {
        lab.nodes[i]
            .enable_service_plane(
                &lab.dir.join(format!("service-exposure-{i}")),
                true,
                WALL + 1,
                1000,
            )
            .unwrap();
    }
    lab.pump(1000, 2000);
    let target = lab.nodes[2].id();
    let issuer = lab.nodes[0].id();
    let namespace = [0x68; 16];
    let service = service_id(
        lab.nodes[0].trust.network,
        &lab.nodes[0].identity.public(),
        &namespace,
    );
    let definition = crate::runtime::handle()
        .block_on(lab.nodes[0].publish_service_definition(
            Definition {
                service,
                namespace,
                virtual_port: 8443,
                delegates: vec![Delegate {
                    node: target,
                    port: 8080,
                }],
            },
            WALL + 600,
            WALL + 2,
            2000,
        ))
        .unwrap();
    lab.pump(2000, 2500);
    crate::runtime::handle()
        .block_on(lab.nodes[2].publish_service_instance(
            Instance {
                service,
                id: [2; 16],
                definition,
                target,
                target_port: 8080,
                weight: 1,
            },
            WALL + 2,
            2500,
        ))
        .unwrap();
    lab.pump(2500, 3000);
    let mut lease = Lease {
        id: [0x61; 16],
        service,
        listen: "127.0.0.1:47822".parse().unwrap(),
        sources: vec![],
        connection_limit: 2,
        rate: 65536,
        policy_head: [9; 32],
        public_bind: false,
    };
    crate::runtime::handle()
        .block_on(lab.nodes[0].publish_exposure_lease(lease.clone(), WALL + 30, WALL + 3, 3000))
        .unwrap();
    lab.pump(3000, 3500);
    assert!(
        lab.nodes[1]
            .exposure_plan(lease.id, WALL + 3, 3500)
            .is_err()
    );
    let external = Key {
        resource_kind: 1,
        resource: service,
        subject_kind: 5,
        subject: [0; 32],
        action: 1,
        direction: 4,
    };
    let head = crate::runtime::handle()
        .block_on(lab.nodes[0].publish_policy(
            Event {
                key: external,
                effect: Effect::Allow,
                parents: vec![],
            },
            u64::MAX,
            WALL + 3,
            3500,
        ))
        .unwrap();
    lab.pump(3500, 4000);
    lease.policy_head = head;
    let object = crate::runtime::handle()
        .block_on(lab.nodes[0].publish_exposure_lease(lease.clone(), WALL + 30, WALL + 4, 4000))
        .unwrap();
    lab.pump(4000, 4500);
    let plan = lab.nodes[1]
        .exposure_plan(lease.id, WALL + 4, 4500)
        .unwrap();
    assert_eq!(plan.object, object);
    assert_eq!(plan.backends.len(), 1);
    // Local backends use the business namespace directly, never a self Mesh path.
    for ipv6 in [false, true] {
        let plan = lab.nodes[2]
            .service_proxy_plan(service, ipv6, WALL + 4, 4500)
            .unwrap();
        let address = lab.nodes[2].business_ip(target, ipv6, WALL + 4).unwrap();
        assert_eq!(
            plan.backends,
            vec![std::net::SocketAddr::new(address, 8080)]
        );
    }
    let local = lab.nodes[2]
        .exposure_plan(lease.id, WALL + 4, 4500)
        .unwrap();
    assert_eq!(local.backends, plan.backends);
    assert!(matches!(
        lab.nodes[2].connect_mesh(target),
        Err(Error::Invalid("BAD_ENDPOINT"))
    ));
    let mut revoked = [0; 32];
    revoked[..16].copy_from_slice(&lease.id);
    crate::runtime::handle()
        .block_on(lab.nodes[2].publish_guest_revocation(
            Revocation {
                target_kind: 3,
                target: revoked,
            },
            WALL + 4,
            4500,
        ))
        .unwrap();
    lab.pump(4500, 5000);
    assert!(
        lab.nodes[1]
            .exposure_plan(lease.id, WALL + 5, 5000)
            .is_err()
    );
    let node = &mut lab.nodes[1];
    reopen_service(node, &lab.dir.join("service-exposure-1"), WALL + 5, 5000);
    assert!(node.exposure_plan(lease.id, WALL + 5, 5000).is_err());
    lease.id = [0x62; 16];
    crate::runtime::handle()
        .block_on(lab.nodes[0].publish_exposure_lease(lease.clone(), WALL + 30, WALL + 5, 5000))
        .unwrap();
    lab.pump(5000, 5500);
    assert!(lab.nodes[1].exposure_plan(lease.id, WALL + 5, 5500).is_ok());
    let management = Key {
        resource_kind: 3,
        resource: lease.id,
        subject_kind: 1,
        subject: issuer,
        action: 2,
        direction: 4,
    };
    let denied = crate::runtime::handle()
        .block_on(lab.nodes[2].publish_policy(
            Event {
                key: management,
                effect: Effect::Deny,
                parents: vec![],
            },
            u64::MAX,
            WALL + 5,
            5500,
        ))
        .unwrap();
    lab.pump(5500, 6000);
    assert!(
        lab.nodes[1]
            .exposure_plan(lease.id, WALL + 6, 6000)
            .is_err()
    );
    crate::runtime::handle()
        .block_on(lab.nodes[0].publish_policy(
            Event {
                key: management,
                effect: Effect::Allow,
                parents: vec![denied],
            },
            u64::MAX,
            WALL + 6,
            6000,
        ))
        .unwrap();
    lab.pump(6000, 6500);
    assert!(lab.nodes[1].exposure_plan(lease.id, WALL + 6, 6500).is_ok());
    let receive = Key {
        resource_kind: 1,
        resource: service,
        subject_kind: 1,
        subject: target,
        action: 3,
        direction: 4,
    };
    crate::runtime::handle()
        .block_on(lab.nodes[2].publish_policy(
            Event {
                key: receive,
                effect: Effect::Deny,
                parents: vec![],
            },
            u64::MAX,
            WALL + 6,
            6500,
        ))
        .unwrap();
    lab.pump(6500, 7000);
    assert!(
        lab.nodes[1]
            .exposure_plan(lease.id, WALL + 7, 7000)
            .is_err()
    );
}

#[test]
fn guest_consent_is_never_accepted_from_ordinary_member_gossip() {
    let mut lab = enabled();
    let guest = Identity::generate().unwrap();
    let member = lab.nodes[1].id();
    let ingress = lab.nodes[0].id();
    let consent = bee_core::service::grant::Consent {
        grant: [1; 32],
        local_service: [2; 16],
        member,
        port: 2222,
        revision: 1,
        mapping_nonce: [3; 16],
    };
    let r = Record::signed(
        &guest,
        RecordClaims {
            kind: Kind::GuestConsent,
            network: lab.nodes[1].trust.network,
            issuer_revision: 0,
            sequence: 1,
            issued: WALL + 2,
            not_before: WALL + 2,
            expires: WALL + 30,
        },
        consent.encode_body().unwrap(),
    )
    .unwrap();
    assert!(matches!(
        lab.nodes[1].receive_service_record(ingress, &r.encode().unwrap(), None, WALL + 2, 2000),
        Err(Error::Invalid("GUEST_CONSENT_NOT_GOSSIP"))
    ));
}

#[test]
fn dedicated_guest_cookie_precedes_records_crypto_and_membership_changes() {
    use bee_core::control::{Payload, SessionMode};
    let mut lab = configured(3);
    lab.pump(0, 1000);
    lab.nodes[1]
        .enable_service_plane(&lab.dir.join("guest-cookie"), true, WALL + 1, 1000)
        .unwrap();
    let guest = Identity::generate().unwrap();
    let target = lab.nodes[1].id();
    let network = lab.nodes[1].trust.network;
    let peer = "127.0.0.1:47823".parse().unwrap();
    let mut opaque = vec![0; bee_wire::control::SERVICE_OBJECT_MIN];
    opaque[..4].copy_from_slice(b"SERV");
    let admission = bee_wire::guest::Admission {
        grant: opaque,
        grant_id: [7; 32],
        cap_index: 0,
        consent: None,
    };
    let initial = Payload::Signal {
        mode: SessionMode::NeighborAuth,
        id: [4; 16],
        step: 1,
        cookie: [0; 16],
        noise: vec![9; 32],
        ticket: None,
    };
    let frame = bee_core::service::guest_control::encode(
        &guest,
        network,
        target,
        &initial,
        Some(&admission),
        WALL + 1,
        ([5; 16], 1),
    )
    .unwrap();
    let members = lab.nodes[1].member_count();
    let noise = lab.nodes[1].stats.noise_started;
    let retry = match lab.nodes[1]
        .guest_initial(peer, &frame, WALL + 1, 1000)
        .unwrap()
    {
        super::guest_admission::Initial::Retry(bytes) => {
            bee_wire::cookie::Retry::decode(&bytes).unwrap()
        }
        _ => panic!("unverified initial admitted"),
    };
    assert!(
        lab.nodes[1]
            .service_plane
            .as_ref()
            .unwrap()
            .guests
            .snapshot()
            .is_empty()
    );
    assert_eq!(lab.nodes[1].member_count(), members);
    assert_eq!(lab.nodes[1].stats.noise_started, noise);
    let mut second = initial;
    if let Payload::Signal { cookie, .. } = &mut second {
        *cookie = retry.cookie;
    }
    let frame = bee_core::service::guest_control::encode(
        &guest,
        network,
        target,
        &second,
        Some(&admission),
        WALL + 1,
        ([6; 16], 2),
    )
    .unwrap();
    assert!(
        lab.nodes[1]
            .guest_initial(peer, &frame, WALL + 1, 1000)
            .is_err()
    );
    assert!(
        lab.nodes[1]
            .service_plane
            .as_ref()
            .unwrap()
            .guests
            .snapshot()
            .is_empty()
    );
    assert_eq!(lab.nodes[1].member_count(), members);
    assert_eq!(lab.nodes[1].stats.noise_started, noise);
}

pub(super) fn guest_carrier_fixture() -> (Lab, Identity, [u8; 32], Key) {
    guest_carrier_fixture_with_guest(Identity::generate().unwrap(), &[], true)
}

pub(super) fn guest_carrier_fixture_unallocated() -> (Lab, Identity, [u8; 32], Key) {
    guest_carrier_fixture_with_guest(Identity::generate().unwrap(), &[], false)
}

fn guest_carrier_fixture_with_guest(
    guest: Identity,
    extra_resources: &[[u8; 16]],
    prepare_addresses: bool,
) -> (Lab, Identity, [u8; 32], Key) {
    use bee_core::management::{Action, PoolKind, SetIpPool};
    let lab = Lab::with_prepared_management(
        3,
        false,
        crate::Limits::default(),
        |root, identities, dir| {
            let resource = bee_core::service::registry::service_id(
                [7; 6],
                &identities[0].public(),
                &[0x91; 16],
            );
            let pools = [([0xa3; 16], "10.0.1.0", 24), ([0xa4; 16], "fd00:1::", 64)]
                .into_iter()
                .map(|(pool, address, prefix_len)| {
                    Action::SetIpPool(SetIpPool {
                        pool: pool.try_into().unwrap(),
                        realm: [1; 16].try_into().unwrap(),
                        address: address.parse().unwrap(),
                        prefix_len,
                        kind: PoolKind::Guest,
                        lease_secs: 3600,
                    })
                });
            let resources = std::iter::once(resource).chain(extra_resources.iter().copied());
            let state = service_management_state(
                root,
                identities,
                false,
                guest_policies(resources).chain(pools),
            );
            Lab::management_configs(root, identities, dir, &state)
        },
    );
    guest_carrier_from_lab(lab, guest, prepare_addresses)
}

fn guest_carrier_from_lab(
    mut lab: Lab,
    guest: Identity,
    prepare_addresses: bool,
) -> (Lab, Identity, [u8; 32], Key) {
    use bee_core::service::{
        grant::{Capability, Grant, guest_id},
        registry::{Definition, Delegate, Instance, service_id},
    };
    for i in 0..3 {
        lab.nodes[i]
            .enable_service_plane(&lab.dir.join(format!("service-{i}")), true, WALL, 0)
            .unwrap();
    }
    lab.pump(0, 1000);
    let net = lab.nodes[0].trust.network;
    let target = lab.nodes[1].id();
    let namespace = [0x91; 16];
    let service = service_id(net, &lab.nodes[0].identity.public(), &namespace);
    let definition = crate::runtime::handle()
        .block_on(lab.nodes[0].publish_service_definition(
            Definition {
                service,
                namespace,
                virtual_port: 8443,
                delegates: vec![Delegate {
                    node: target,
                    port: 8080,
                }],
            },
            WALL + 600,
            WALL + 1,
            1000,
        ))
        .unwrap();
    lab.pump(1000, 1100);
    crate::runtime::handle()
        .block_on(lab.nodes[1].publish_service_instance(
            Instance {
                service,
                id: [0x92; 16],
                definition,
                target,
                target_port: 8080,
                weight: 1,
            },
            WALL + 1,
            1100,
        ))
        .unwrap();
    let epoch = crate::runtime::handle()
        .block_on(lab.nodes[0].publish_policy(
            Event {
                key: Key::guest_epoch(),
                effect: Effect::Allow,
                parents: vec![],
            },
            u64::MAX,
            WALL + 1,
            1100,
        ))
        .unwrap();
    let key = Key {
        resource_kind: 1,
        resource: service,
        subject_kind: 2,
        subject: guest_id(net, &guest.public()),
        action: 1,
        direction: 2,
    };
    let head = crate::runtime::handle()
        .block_on(lab.nodes[0].publish_policy(
            Event {
                key,
                effect: Effect::Allow,
                parents: vec![],
            },
            u64::MAX,
            WALL + 1,
            1100,
        ))
        .unwrap();
    let unrelated = Key {
        resource: [0x93; 16],
        ..key
    };
    crate::runtime::handle()
        .block_on(lab.nodes[0].publish_policy(
            Event {
                key: unrelated,
                effect: Effect::Allow,
                parents: vec![],
            },
            u64::MAX,
            WALL + 1,
            1100,
        ))
        .unwrap();
    let grant = Grant {
        guest_public: guest.public(),
        guest_id: guest_id(net, &guest.public()),
        nonce: [0x94; 16],
        guest_epoch: epoch,
        connection_limit: 4,
        rate: 1024 * 1024,
        byte_budget: 1024 * 1024,
        capabilities: vec![Capability {
            resource_kind: 1,
            resource: service,
            member: target,
            port: 8080,
            action: 1,
            direction: 2,
            policy_head: head,
        }],
    };
    let id = crate::runtime::handle()
        .block_on(lab.nodes[0].publish_guest_grant(grant, WALL + 60, WALL + 1, 1100))
        .unwrap();
    lab.pump(1100, 1250);
    let now = if prepare_addresses {
        pump_until(
            &mut lab,
            1250,
            3500,
            "active guest address pair",
            |lab, wall, now| {
                lab.nodes[1]
                    .prepare_guest_addresses(id, 0, wall, now)
                    .unwrap()
            },
        )
    } else {
        1250
    };
    lab.pump(now, 3500);
    (lab, guest, id, key)
}
#[test]
fn data_member_outside_the_grant_cannot_be_guest_endpoint() {
    let (mut lab, _, grant, _) = guest_carrier_fixture();
    assert!(
        lab.nodes[1]
            .guest_context(grant, 0, None, WALL + 3, 3500)
            .is_ok()
    );
    let node = &mut lab.nodes[2];
    assert!(node.trust.member(&node.id()).unwrap().data);
    assert!(node.guest_capability(grant, 0, WALL + 3, 3500).is_ok());
    let sessions = node.session_count();
    let labels = node.path_runtime.paths.labels.occupied();
    assert!(matches!(
        node.guest_context(grant, 0, None, WALL + 3, 3500),
        Err(Error::Rpc(RpcFailure::GuestWrongMemberEndpoint))
    ));
    assert_eq!(node.session_count(), sessions);
    assert_eq!(node.path_runtime.paths.labels.occupied(), labels);
}

#[test]
fn guest_bundle_is_pinned_minimal_and_excludes_unrelated_directory_facts() {
    use super::guest::bundle::Proof;
    let (mut lab, guest, grant, _) = guest_carrier_fixture();
    let net = lab.nodes[1].trust.network;
    let roots = lab.nodes[1].enrollment.as_ref().unwrap().roots.clone();
    let bundle =
        serde_json::to_value(lab.nodes[1].guest_bundle(grant, 0, WALL + 3, 3500).unwrap()).unwrap();
    assert_eq!(bundle["policies"].as_array().unwrap().len(), 2);
    assert_eq!(bundle["tickets"].as_array().unwrap().len(), 2);
    let config = super::member_config::fixture_value(bundle.clone());
    let mut proof =
        Proof::read(&config, net, roots.clone(), guest.public(), WALL + 3, 3500).unwrap();
    assert!(proof.context(WALL + 3, 3500).is_ok());
    assert!(
        Proof::read(
            &config,
            net,
            vec![Identity::generate().unwrap().public()],
            guest.public(),
            WALL + 3,
            3500
        )
        .is_err()
    );
    let mut wrong = bundle.clone();
    wrong["network"] = serde_json::json!("fe".repeat(6));
    assert!(
        Proof::read(
            &super::member_config::fixture_value(wrong),
            net,
            roots.clone(),
            guest.public(),
            WALL + 3,
            3500
        )
        .is_err()
    );
    let mut leaking = bundle.clone();
    let known: Vec<_> = leaking["policies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["record"].as_str().unwrap().to_owned())
        .collect();
    let extra = lab.nodes[1]
        .service_plane
        .as_ref()
        .unwrap()
        .policy
        .snapshot()
        .into_iter()
        .find(|row| !known.contains(&super::runtime::hex(&row.record.encode().unwrap())))
        .unwrap();
    leaking["policies"].as_array_mut().unwrap().push(serde_json::json!({"record":super::runtime::hex(&extra.record.encode().unwrap()),"ticket":super::runtime::hex(&extra.ticket.encode().unwrap()),"expired":extra.expired,"historical":extra.historical}));
    assert!(matches!(
        Proof::read(
            &super::member_config::fixture_value(leaking),
            net,
            roots,
            guest.public(),
            WALL + 3,
            3500
        ),
        Err(Error::Guest(
            bee_core::GuestError::UnrelatedPolicyDisclosure
        ))
    ));
}
#[test]
fn actual_guest_tcp_carrier_cookie_noise_ready_data_budget_and_independent_revoke() {
    use super::guest::{bundle::Proof, host::Host};
    use bee_core::{
        control::ControlSender,
        label::Labels,
        service::{
            grant::Revocation,
            leaf::Mapping,
            link::{Env, Link},
        },
    };
    use std::{net::TcpStream, time::Duration};
    let (mut lab, guest, grant, _) = guest_carrier_fixture();
    let net = lab.nodes[1].trust.network;
    let owner = lab.nodes[1].id();
    let roots = lab.nodes[1].enrollment.as_ref().unwrap().roots.clone();
    let original_members = lab.nodes[1].trust.members.len();
    let original_sessions = lab.nodes[1].session_count();
    let bundle =
        serde_json::to_value(lab.nodes[1].guest_bundle(grant, 0, WALL + 3, 3500).unwrap()).unwrap();
    let bundle = super::member_config::fixture_value(bundle);
    let mut proof = Proof::read(&bundle, net, roots, guest.public(), WALL + 3, 3500).unwrap();
    let ctx = proof.context(WALL + 3, 3500).unwrap();
    let mapping = Mapping::new(&ctx).unwrap();
    let budget = lab.dir.join("guest-carrier.bytes");
    let mut host = Host::bind("127.0.0.1:0".parse().unwrap(), &budget, net, owner, true).unwrap();
    let socket =
        TcpStream::connect_timeout(&host.address().unwrap(), Duration::from_secs(2)).unwrap();
    let mut io = crate::stream::Framed::guest(socket, 3500).unwrap();
    let mut sender = ControlSender::default();
    let mut labels = Labels::default();
    let mut env = Env {
        identity: &guest,
        sender: &mut sender,
        labels: &mut labels,
    };
    let mut link =
        Link::initiate(&mut env, &ctx, proof.admission().unwrap(), WALL + 3, 3500).unwrap();
    let mut now = 3500;
    let mut saw_retry = false;
    for _ in 0..300 {
        let wall = WALL + now / 1000;
        let ctx = proof.context(wall, now).unwrap();
        host.poll(&mut lab.nodes[1], wall, now).unwrap();
        for frame in link.drain_outgoing(&mut env, &ctx, wall, now).unwrap() {
            io.enqueue(&frame).unwrap();
        }
        for frame in io.poll(now).unwrap() {
            match bee_wire::classify(&frame) {
                bee_wire::FrameKind::Cookie => {
                    saw_retry = true;
                    let retry = bee_wire::cookie::Retry::decode(&frame).unwrap();
                    link.apply_retry(&mut env, &ctx, retry.cookie, wall, now)
                        .unwrap();
                }
                bee_wire::FrameKind::Control => link
                    .handle_control(&mut env, &ctx, &frame, wall, now)
                    .unwrap(),
                _ => panic!("unexpected initial frame"),
            }
        }
        if link.ready(&mut env, &ctx, wall, now).unwrap() && host.bindings().len() == 1 {
            break;
        }
        now += 2;
    }
    let wall = WALL + now / 1000;
    let ctx = proof.context(wall, now).unwrap();
    assert!(saw_retry);
    assert!(link.ready(&mut env, &ctx, wall, now).unwrap());
    assert_eq!(host.bindings().len(), 1);
    assert_eq!(lab.nodes[1].trust.members.len(), original_members);
    assert_eq!(lab.nodes[1].session_count(), original_sessions);
    assert!(!lab.nodes[1].trust.members.contains_key(&guest.id()));
    // Inject the typed rejection at the accept boundary; this is not native-I/O evidence.
    let listen = host.address().unwrap();
    let before_labels: Vec<_> = lab.nodes[1]
        .path_runtime
        .paths
        .labels
        .bindings()
        .map(|(id, binding)| (id, binding.path, binding.state))
        .collect();
    assert!(!before_labels.is_empty());
    let mut rejected = 0;
    host.accept_clients(&mut lab.nodes[1], wall, now, |_, _| {
        rejected += 1;
        Err(std::io::Error::from(std::io::ErrorKind::ConnectionAborted).into())
    })
    .unwrap();
    assert_eq!(
        rejected, 4,
        "refused sockets cannot cause an unbounded accept loop"
    );
    assert_eq!(host.address().unwrap(), listen);
    assert_eq!(host.bindings().len(), 1);
    let after_labels: Vec<_> = lab.nodes[1]
        .path_runtime
        .paths
        .labels
        .bindings()
        .map(|(id, binding)| (id, binding.path, binding.state))
        .collect();
    assert_eq!(before_labels, after_labels);
    // Following authenticated business DATA must still traverse the original client.
    let mut syn = vec![0; 40];
    syn[0] = 0x45;
    syn[2..4].copy_from_slice(&40u16.to_be_bytes());
    syn[9] = 6;
    syn[12..16].copy_from_slice(&mapping.guest4().octets());
    syn[16..20].copy_from_slice(&mapping.member4().octets());
    syn[20..22].copy_from_slice(&50000u16.to_be_bytes());
    syn[22..24].copy_from_slice(&8080u16.to_be_bytes());
    syn[32] = 0x50;
    syn[33] = 2;
    link.send_ip(&mut env, &ctx, &syn, wall, now).unwrap();
    for frame in link.drain_outgoing(&mut env, &ctx, wall, now).unwrap() {
        io.enqueue(&frame).unwrap();
    }
    io.poll(now).unwrap();
    host.poll(&mut lab.nodes[1], wall, now).unwrap();
    assert_eq!(host.take_received(), Some(syn.clone()));
    let mut reply = syn.clone();
    reply[12..16].copy_from_slice(&mapping.member4().octets());
    reply[16..20].copy_from_slice(&mapping.guest4().octets());
    reply[20..22].copy_from_slice(&8080u16.to_be_bytes());
    reply[22..24].copy_from_slice(&50000u16.to_be_bytes());
    reply[33] = 0x12;
    host.send_ip(&mut lab.nodes[1], &reply, wall, now).unwrap();
    host.poll(&mut lab.nodes[1], wall, now).unwrap();
    for frame in io.poll(now).unwrap() {
        if bee_wire::classify(&frame) == bee_wire::FrameKind::Data {
            link.handle_data(&mut env, &ctx, &frame, wall, now).unwrap();
        }
    }
    assert_eq!(
        link.take_received(&mut env, &ctx, wall, now).unwrap(),
        Some(reply.clone())
    );
    let ledger = std::fs::read(&budget).unwrap();
    assert!(ledger.starts_with(b"BDGT\0\x02"));
    assert!(ledger[70..].iter().any(|byte| *byte != 0));
    // Established DATA does not consume cookie response credits.
    for _ in 0..300 {
        link.send_ip(&mut env, &ctx, &syn, wall, now).unwrap();
        for frame in link.drain_outgoing(&mut env, &ctx, wall, now).unwrap() {
            io.enqueue(&frame).unwrap();
        }
        io.poll(now).unwrap();
        host.poll(&mut lab.nodes[1], wall, now).unwrap();
        assert_eq!(host.take_received(), Some(syn.clone()));
    }
    assert_eq!(host.bindings().len(), 1);
    let limits = lab.nodes[1].limits.clone();
    lab.nodes[1]
        .admission
        .retry("127.0.0.1".parse().unwrap(), now, &limits)
        .unwrap();
    // A blocked rate/queue/TUN cannot commit an incoming FIN or lose its retransmission.
    let mut member_fin = syn.clone();
    member_fin[12..16].copy_from_slice(&mapping.member4().octets());
    member_fin[16..20].copy_from_slice(&mapping.guest4().octets());
    member_fin[20..22].copy_from_slice(&8080u16.to_be_bytes());
    member_fin[22..24].copy_from_slice(&50000u16.to_be_bytes());
    member_fin[33] = 0x11;
    host.send_ip(&mut lab.nodes[1], &member_fin, wall, now)
        .unwrap();
    host.poll(&mut lab.nodes[1], wall, now).unwrap();
    for frame in io.poll(now).unwrap() {
        if bee_wire::classify(&frame) == bee_wire::FrameKind::Data {
            link.handle_data(&mut env, &ctx, &frame, wall, now).unwrap();
        }
    }
    assert_eq!(
        link.take_received(&mut env, &ctx, wall, now).unwrap(),
        Some(member_fin)
    );
    let mut data_fin = syn.clone();
    data_fin.extend([7; 20]);
    data_fin[2..4].copy_from_slice(&60u16.to_be_bytes());
    data_fin[24..28].copy_from_slice(&100u32.to_be_bytes());
    data_fin[28..32].copy_from_slice(&1u32.to_be_bytes());
    data_fin[33] = 0x11;
    let billing = lab.nodes[1]
        .service_plane
        .as_ref()
        .unwrap()
        .guests
        .billing_scope(grant)
        .unwrap()
        .0;
    let saved = std::mem::replace(host.test_rate(billing, 0), crate::Bucket::new(0, 0));
    assert!(link.send_ip(&mut env, &ctx, &data_fin, wall, now).unwrap());
    for frame in link.drain_outgoing(&mut env, &ctx, wall, now).unwrap() {
        io.enqueue(&frame).unwrap();
    }
    io.poll(now).unwrap();
    host.poll(&mut lab.nodes[1], wall, now).unwrap();
    assert_eq!(host.take_received(), None);
    assert_eq!(host.total_flows(), 1);
    assert_eq!(host.bindings().len(), 1);
    *host.test_rate(billing, 0) = saved;
    assert!(link.send_ip(&mut env, &ctx, &data_fin, wall, now).unwrap());
    for frame in link.drain_outgoing(&mut env, &ctx, wall, now).unwrap() {
        io.enqueue(&frame).unwrap();
    }
    io.poll(now).unwrap();
    host.poll(&mut lab.nodes[1], wall, now).unwrap();
    let mut queued_ack = syn.clone();
    queued_ack[24..28].copy_from_slice(&121u32.to_be_bytes());
    queued_ack[28..32].copy_from_slice(&1u32.to_be_bytes());
    queued_ack[33] = 0x10;
    for _ in 0..31 {
        assert!(
            link.send_ip(&mut env, &ctx, &queued_ack, wall, now)
                .unwrap()
        );
        for frame in link.drain_outgoing(&mut env, &ctx, wall, now).unwrap() {
            io.enqueue(&frame).unwrap();
        }
        io.poll(now).unwrap();
        host.poll(&mut lab.nodes[1], wall, now).unwrap();
    }
    let mut another = syn.clone();
    another[20..22].copy_from_slice(&50001u16.to_be_bytes());
    assert!(link.send_ip(&mut env, &ctx, &another, wall, now).unwrap());
    for frame in link.drain_outgoing(&mut env, &ctx, wall, now).unwrap() {
        io.enqueue(&frame).unwrap();
    }
    io.poll(now).unwrap();
    host.poll(&mut lab.nodes[1], wall, now).unwrap();
    assert_eq!(
        host.total_flows(),
        1,
        "Full delivery queue cannot commit a new tuple"
    );
    host.deliver(|_| Err(std::io::Error::from(std::io::ErrorKind::WouldBlock).into()))
        .unwrap();
    let mut delivered = Vec::new();
    host.deliver(|packet| {
        delivered.push(packet.to_vec());
        Ok(())
    })
    .unwrap();
    assert_eq!(delivered.len(), 32);
    assert_eq!(delivered[0], data_fin);
    assert!(delivered[1..].iter().all(|p| *p == queued_ack));
    assert_eq!(host.total_flows(), 1);
    assert!(link.send_ip(&mut env, &ctx, &another, wall, now).unwrap());
    for frame in link.drain_outgoing(&mut env, &ctx, wall, now).unwrap() {
        io.enqueue(&frame).unwrap();
    }
    io.poll(now).unwrap();
    host.poll(&mut lab.nodes[1], wall, now).unwrap();
    assert_eq!(host.take_received(), Some(another));
    assert_eq!(host.total_flows(), 2);
    let mut ack = reply;
    ack[33] = 0x10;
    ack[24..28].copy_from_slice(&1u32.to_be_bytes());
    ack[28..32].copy_from_slice(&121u32.to_be_bytes());
    host.send_ip(&mut lab.nodes[1], &ack, wall, now).unwrap();
    host.poll(&mut lab.nodes[1], wall, now).unwrap();
    for frame in io.poll(now).unwrap() {
        if bee_wire::classify(&frame) == bee_wire::FrameKind::Data {
            link.handle_data(&mut env, &ctx, &frame, wall, now).unwrap();
        }
    }
    assert_eq!(
        link.take_received(&mut env, &ctx, wall, now).unwrap(),
        Some(ack)
    );
    assert_eq!(host.total_flows(), 1);
    assert_eq!(host.bindings().len(), 1);
    crate::runtime::handle()
        .block_on(lab.nodes[0].publish_guest_revocation(
            Revocation {
                target_kind: 1,
                target: grant,
            },
            wall,
            now,
        ))
        .unwrap();
    lab.pump(now, now + 500);
    now += 500;
    let wall = WALL + now / 1000;
    host.poll(&mut lab.nodes[1], wall, now).unwrap();
    assert!(host.bindings().is_empty());
    assert_eq!(lab.nodes[1].trust.members.len(), original_members);
    assert!(
        lab.nodes[1]
            .path_runtime
            .paths
            .labels
            .bindings()
            .filter(|(_, b)| b.ingress == guest.id())
            .all(|(_, b)| b.lease_until_ms() <= now)
    );
    host.close(&mut lab.nodes[1], wall, now);
    link.close(&mut env, &ctx, wall, now).ok();
}

#[test]
fn granted_guest_signed_ordinary_udp_admin_gossip_route_and_path_controls_never_admit() {
    use bee_core::control::{ControlSender, Payload, Request};
    let (mut lab, guest, grant, _) = guest_carrier_fixture();
    let net = lab.nodes[1].trust.network;
    let target = lab.nodes[1].id();
    let before = lab.nodes[1].resources();
    let peers = lab.nodes[1].trust.members.len();
    assert!(
        lab.nodes[1]
            .guest_capability(grant, 0, WALL + 3, 3500)
            .is_ok()
    );
    let event = Record::signed(
        &guest,
        RecordClaims {
            kind: Kind::Policy,
            network: net,
            issuer_revision: 1,
            sequence: 1,
            issued: WALL + 3,
            not_before: WALL + 3,
            expires: WALL + 30,
        },
        Event {
            key: key(),
            effect: Effect::Allow,
            parents: vec![],
        }
        .encode_body()
        .unwrap(),
    )
    .unwrap();
    let frames = [
        Payload::ServiceObject {
            record: event.encode().unwrap(),
            historical_ticket: None,
        },
        Payload::Request(Request {
            path: [0xe1; 16],
            generation: 1,
            epoch: [0xe2; 16],
            source: guest.id(),
            target,
            hops: vec![guest.id(), target],
            lease: 5,
            policy_hint: 0,
            frame_budget: 1200,
            family: 0,
        }),
        Payload::NodeAnnounce {
            noise_static: [0xe3; 32],
            features: FEATURE,
            relay: true,
            ttl: 30,
        },
        Payload::LinkAnnounce {
            neighbor: target,
            link: [0xe4; 16],
            status: 1,
            transport: 1,
            rtt: 1,
            loss: 0,
            cost: 1,
            ttl: 30,
        },
        Payload::ServiceAnnounce {
            service: [0xe5; 16],
            instance: [0xe6; 16],
            protocol: 1,
            port: 8080,
            flags: 0,
            ttl: 30,
        },
    ];
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let endpoint = lab.nodes[1].addresses().unwrap()[0];
    let mut sender = ControlSender::default();
    let dropped = lab.nodes[1].stats.dropped;
    for payload in frames {
        let recipient = if matches!(
            payload,
            Payload::NodeAnnounce { .. }
                | Payload::LinkAnnounce { .. }
                | Payload::ServiceAnnounce { .. }
        ) {
            [0; 32]
        } else {
            target
        };
        let frame = sender
            .encode(&guest, net, recipient, &payload, WALL + 3)
            .unwrap();
        socket.send_to(&frame, endpoint).unwrap();
    }
    lab.nodes[1].poll(WALL + 3, 3500).unwrap();
    let after = lab.nodes[1].resources();
    assert!(lab.nodes[1].stats.dropped >= dropped + 5);
    assert_eq!(lab.nodes[1].trust.members.len(), peers);
    assert!(!lab.nodes[1].trust.members.contains_key(&guest.id()));
    assert_eq!(after.handshakes, before.handshakes);
    assert_eq!(after.sessions, before.sessions);
    assert_eq!(after.paths, before.paths);
    assert_eq!(after.labels, before.labels);
    assert_eq!(after.routes, before.routes);
    assert_eq!(after.neighbors, before.neighbors);
    assert_eq!(
        member_policy(&mut lab.nodes[1], WALL + 3, 3500).unwrap(),
        Decision::Absent
    );
}

#[test]
fn signed_foreign_network_ticket_service_and_guest_grant_stay_domain_isolated() {
    use bee_core::control::Payload;
    use bee_core::service::{
        grant::{Capability, Grant, guest_id},
        registry::{Definition, Delegate, service_id},
    };
    let (mut lab, guest, grant, _) = guest_carrier_fixture();
    let net = lab.nodes[1].trust.network;
    let foreign = [0xee; 6];
    assert_ne!(net, foreign);
    let peer = lab.nodes[1].id();
    let ticket = lab.nodes[0].enrollment.as_ref().unwrap().own.clone();
    let roots = lab.nodes[0].enrollment.as_ref().unwrap().roots.clone();
    assert!(ticket.verify(net, &roots, WALL + 3).is_ok());
    assert!(ticket.verify(foreign, &roots, WALL + 3).is_err());
    let before_registry = lab.nodes[1]
        .service_plane
        .as_ref()
        .unwrap()
        .registry
        .snapshot();
    let before_guests = lab.nodes[1]
        .service_plane
        .as_ref()
        .unwrap()
        .guests
        .snapshot();
    let before_policy = lab.nodes[1]
        .service_plane
        .as_ref()
        .unwrap()
        .policy
        .snapshot();
    let namespace = [0xef; 16];
    let service = service_id(foreign, &lab.nodes[0].identity.public(), &namespace);
    let definition = Definition {
        service,
        namespace,
        virtual_port: 8443,
        delegates: vec![Delegate {
            node: peer,
            port: 8080,
        }],
    };
    let descriptor = Grant {
        guest_public: guest.public(),
        guest_id: guest_id(foreign, &guest.public()),
        nonce: [0xf1; 16],
        guest_epoch: [0xf2; 32],
        connection_limit: 1,
        rate: 1024,
        byte_budget: 4096,
        capabilities: vec![Capability {
            resource_kind: 1,
            resource: service,
            member: peer,
            port: 8080,
            action: 1,
            direction: 2,
            policy_head: [0xf3; 32],
        }],
    };
    for (sequence, kind, body) in [
        (
            700,
            Kind::ServiceDefinition,
            definition.encode_body().unwrap(),
        ),
        (
            701,
            Kind::GuestGrant,
            descriptor.encode_body(foreign).unwrap(),
        ),
    ] {
        let record = Record::signed(
            &lab.nodes[0].identity,
            RecordClaims {
                kind,
                network: foreign,
                issuer_revision: 1,
                sequence,
                issued: WALL + 3,
                not_before: WALL + 3,
                expires: WALL + 30,
            },
            body,
        )
        .unwrap();
        assert!(record.verify_signature(foreign).is_ok());
        assert!(record.verify_signature(net).is_err());
        lab.nodes[0]
            .send_new(
                peer,
                peer,
                &Payload::ServiceObject {
                    record: record.encode().unwrap(),
                    historical_ticket: None,
                },
                WALL + 3,
                3500,
            )
            .unwrap();
    }
    lab.pump(3500, 4000);
    let plane = lab.nodes[1].service_plane.as_ref().unwrap();
    assert_eq!(plane.registry.snapshot(), before_registry);
    assert_eq!(plane.guests.snapshot(), before_guests);
    assert_eq!(plane.policy.snapshot(), before_policy);
    assert!(
        lab.nodes[1]
            .guest_capability(grant, 0, WALL + 4, 4000)
            .is_ok()
    );
    assert_eq!(lab.nodes[1].trust.members.len(), 3);
}

#[test]
fn guest_cookie_admission_retains_consent_nonce_floor_across_service_store_reopen() {
    use super::guest_admission::Initial;
    use bee_core::control::{ControlSender, Payload, SessionMode};
    use bee_core::service::grant::{
        Capability, Consent, Grant, Revocation, guest_id, guest_service_id,
    };
    let guest = Identity::generate().unwrap();
    let net = [7; 6];
    let local = [0x73; 16];
    let resource = guest_service_id(net, &guest_id(net, &guest.public()), &local);
    let (mut lab, guest, old_grant, _) = guest_carrier_fixture_with_guest(guest, &[resource], true);
    let member = lab.nodes[1].id();
    let old = lab.nodes[0]
        .service_plane
        .as_ref()
        .unwrap()
        .guests
        .snapshot()
        .into_iter()
        .find(|row| row.record.id().is_ok_and(|id| id == old_grant))
        .unwrap()
        .record;
    let mut descriptor = Grant::decode_body(&old.body, net).unwrap();
    let reverse = crate::runtime::handle()
        .block_on(lab.nodes[0].publish_policy(
            Event {
                key: Key {
                    resource_kind: 2,
                    resource,
                    subject_kind: 1,
                    subject: member,
                    action: 1,
                    direction: 3,
                },
                effect: Effect::Allow,
                parents: vec![],
            },
            WALL + 60,
            WALL + 3,
            3500,
        ))
        .unwrap();
    crate::runtime::handle()
        .block_on(lab.nodes[0].publish_guest_revocation(
            Revocation {
                target_kind: 1,
                target: old_grant,
            },
            WALL + 3,
            3500,
        ))
        .unwrap();
    descriptor.nonce = [0xa1; 16];
    descriptor.capabilities.push(Capability {
        resource_kind: 2,
        resource,
        member,
        port: 8443,
        action: 1,
        direction: 3,
        policy_head: reverse,
    });
    descriptor.capabilities.sort();
    let grant = crate::runtime::handle()
        .block_on(lab.nodes[0].publish_guest_grant(descriptor, WALL + 60, WALL + 3, 3500))
        .unwrap();
    lab.pump(3500, 3750);
    let now = pump_until(
        &mut lab,
        3750,
        6500,
        "active reverse guest address pair",
        |lab, wall, now| {
            lab.nodes[1]
                .prepare_guest_addresses(grant, 1, wall, now)
                .unwrap()
        },
    );
    let wall = WALL + now / 1000;
    let grant_bytes = lab.nodes[1]
        .service_plane
        .as_ref()
        .unwrap()
        .guests
        .snapshot()
        .into_iter()
        .find(|row| row.record.id().is_ok_and(|id| id == grant))
        .unwrap()
        .record
        .encode()
        .unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let _client = std::net::TcpStream::connect_timeout(
        &listener.local_addr().unwrap(),
        std::time::Duration::from_secs(1),
    )
    .unwrap();
    let (_server, peer) = listener.accept().unwrap();
    let consent = |sequence, revision, nonce| {
        Record::signed(
            &guest,
            RecordClaims {
                kind: Kind::GuestConsent,
                network: net,
                issuer_revision: 0,
                sequence,
                issued: wall,
                not_before: wall,
                expires: WALL + 30,
            },
            Consent {
                grant,
                local_service: local,
                member,
                port: 8443,
                revision,
                mapping_nonce: [nonce; 16],
            }
            .encode_body()
            .unwrap(),
        )
        .unwrap()
    };
    let first = consent(1000, 1, 1);
    let second = consent(1001, 2, 2);
    let mut sender = ControlSender::default();
    let mut frame = |record: &Record, cookie| {
        let admission = bee_wire::guest::Admission {
            grant: grant_bytes.clone(),
            grant_id: grant,
            cap_index: 1,
            consent: Some(record.encode().unwrap()),
        };
        sender
            .encode_guest(
                &guest,
                net,
                member,
                &Payload::Signal {
                    mode: SessionMode::NeighborAuth,
                    id: [0xa2; 16],
                    step: 1,
                    cookie,
                    noise: vec![7; 32],
                    ticket: None,
                },
                Some(&admission),
                wall,
            )
            .unwrap()
    };
    let retry = match lab.nodes[1]
        .guest_initial(peer, &frame(&first, [0; 16]), wall, now)
        .unwrap()
    {
        Initial::Retry(bytes) => bee_wire::cookie::Retry::decode(&bytes).unwrap(),
        Initial::Accepted(_) => panic!("Cookie must precede Consent admission"),
    };
    for record in [&first, &second] {
        let bytes = frame(record, retry.cookie);
        let before = lab.nodes[1]
            .service_plane
            .as_ref()
            .unwrap()
            .guests
            .snapshot();
        let signatures = lab.nodes[1].stats.signature_checks;
        let Initial::Accepted(accepted) =
            lab.nodes[1].guest_initial(peer, &bytes, wall, now).unwrap()
        else {
            panic!("validated Cookie should stage metadata")
        };
        assert_eq!(accepted.context.consent_id(), Some(record.id().unwrap()));
        assert_eq!(lab.nodes[1].stats.signature_checks - signatures, 3);
        assert_eq!(
            lab.nodes[1]
                .service_plane
                .as_ref()
                .unwrap()
                .guests
                .snapshot(),
            before
        );
        // A correctly signed S3 with a broken Noise transcript cannot publish this staged
        // Consent. Only the successful carrier path passes the Noise proof to activation.
        let admission = accepted.initial.admission().clone();
        let member_node = &mut lab.nodes[1];
        let mut env = bee_core::service::link::Env {
            identity: &member_node.identity,
            sender: &mut member_node.signer,
            labels: &mut member_node.path_runtime.paths.labels,
        };
        let mut link = bee_core::service::link::Link::accept_verified(
            &mut env,
            &accepted.context,
            accepted.initial,
            wall,
            now,
        )
        .unwrap();
        let failure = bee_core::service::guest_control::encode(
            &guest,
            net,
            member,
            &Payload::Signal {
                mode: SessionMode::NeighborAuth,
                id: [0xa2; 16],
                step: 3,
                cookie: [0; 16],
                noise: vec![7; 96],
                ticket: None,
            },
            None,
            wall,
            ([0x88; 16], 500),
        )
        .unwrap();
        assert!(
            link.handle_control(&mut env, &accepted.context, &failure, wall, now)
                .is_err()
        );
        assert!(!link.neighbor_authenticated());
        assert_eq!(
            member_node
                .service_plane
                .as_ref()
                .unwrap()
                .guests
                .snapshot(),
            before
        );
        // Independently exercise the commit/restart boundary. The real TCP carrier test
        // drives activation after the successful Noise exchange.
        let _ = member_node.authorize_guest_initial(&admission, wall, now, true);
        crate::runtime::handle()
            .block_on(lab.nodes[1].flush_service())
            .unwrap();
    }
    assert!(matches!(
        lab.nodes[1].guest_initial(peer, &frame(&first, retry.cookie), wall, now),
        Err(Error::Guest(
            bee_core::GuestError::ConsentRevisionConflictOrStale
        ))
    ));
    reopen_service(&mut lab.nodes[1], &lab.dir.join("service-1"), wall, now);
    assert!(matches!(
        lab.nodes[1].guest_initial(peer, &frame(&first, retry.cookie), wall, now),
        Err(Error::Guest(
            bee_core::GuestError::ConsentRevisionConflictOrStale
        ))
    ));
    assert_eq!(
        lab.nodes[1]
            .guest_context(grant, 1, Some(local), wall, now)
            .unwrap()
            .consent_id(),
        Some(second.id().unwrap())
    );
    assert_eq!(lab.nodes[1].trust.members.len(), 3);
    assert!(!lab.nodes[1].trust.members.contains_key(&guest.id()));
}
