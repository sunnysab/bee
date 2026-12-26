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
    Lab::with_prepared_management(count, seed_data, crate::Limits::default(), |root, identities, dir| {
        let state = service_management_state(root, identities, seed_data, []);
        Lab::management_configs(root, identities, dir, &state)
    })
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
fn saturation_record(node: &Node, kind: Kind, sequence: u64, expires: u64, body: Vec<u8>) -> Record {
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
        lab.nodes.iter().map(Node::service_resources).collect::<Vec<_>>()
    );
}

#[track_caller]
fn publish_definition_and_wait(lab: &mut Lab, definition: bee_core::service::registry::Definition) -> ([u8; 32], u64) {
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
    crate::runtime::handle().block_on(node.shutdown_service()).unwrap();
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
    let sender = std::net::UdpSocket::bind(if address.is_ipv6() { "[::1]:0" } else { "127.0.0.1:0" }).unwrap();
    let dropped = node.stats.dropped;
    sender.send_to(b"invalid packet while disk is paused", address).unwrap();
    // The latch is still held: a synchronous disk wait here would never return.
    node.poll(WALL + 2, 2000).unwrap();
    assert!(node.stats.dropped > dropped);
    assert_eq!(node.service_plane.as_ref().unwrap().policy.len(), before);
    assert!(node.service_plane.as_ref().unwrap().queue.is_empty());
    node.service_plane.as_ref().unwrap().store.release_for_test();
    crate::runtime::handle().block_on(node.flush_service()).unwrap();
    assert_eq!(member_policy(node, WALL + 2, 2000).unwrap(), Decision::Allow(id));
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

    assert_eq!(member_policy(node, wall, 2100).unwrap(), Decision::Allow(id));
    let through = node.service_plane.as_ref().unwrap().checked_expiry_through;
    assert!(through.is_some_and(|(_, deadline)| deadline >= 2200));
    assert_eq!(member_policy(node, wall, 2200).unwrap(), Decision::Allow(id));
    assert_eq!(node.service_plane.as_ref().unwrap().checked_expiry_through, through);
    // Lookahead crosses expiry here, but no speculative expiry is published.
    assert_eq!(member_policy(node, wall, 2900).unwrap(), Decision::Allow(id));

    node.service_plane.as_ref().unwrap().store.pause_for_test();
    // The monotonic deadline is observed despite the unchanged wall clock.
    let result = member_policy(node, wall, 3000);
    node.service_plane.as_ref().unwrap().store.release_for_test();
    assert!(matches!(result, Err(Error::Rpc(RpcFailure::ServiceCommitBusy))));
    crate::runtime::handle().block_on(node.flush_service()).unwrap();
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
    node.service_plane.as_ref().unwrap().store.release_for_test();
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
    let now = pump_until(&mut lab, 2000, 3000, "remote policy allow", |lab, wall, now| {
        member_policy(&mut lab.nodes[1], wall, now).is_ok_and(|decision| decision == Decision::Allow(allow))
    });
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
        assert_eq!(member_policy(n, WALL + now / 1000, now).unwrap(), Decision::Denied);
        assert!(n.service_resources().unwrap().sent > 0);
    }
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
    reopen_service(&mut lab.nodes[0], &lab.dir.join("service-0"), WALL + 2, 2000);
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
            Event { key, effect, parents }.encode_body().unwrap(),
        )
    };
    let allow = event(specific, 1, Effect::Allow, vec![], u64::MAX);
    let allow_id = allow.id().unwrap();
    let group = event(key(), 2, Effect::Allow, vec![], u64::MAX);
    let group_id = group.id().unwrap();
    let members = &node.enrollment.as_ref().unwrap().members;
    let mut policy = policy::State::new(node.trust.network).unwrap();
    for r in [allow.clone(), group] {
        assert_eq!(policy.accept(r, members, wall, now).unwrap(), Apply::Inserted);
    }
    // Seed the global limit through typed admission in one disk generation to keep this
    // test bounded. The overflow follows the normal service admission and commit path.
    for i in 0..MAX_EVENTS - 2 {
        let filler = Key {
            resource: [1 + (i / MAX_KEY_EVENTS) as u8; 16],
            ..key()
        };
        let r = event(filler, i as u64 + 3, Effect::Deny, vec![], u64::MAX);
        assert_eq!(policy.accept(r, members, wall, now).unwrap(), Apply::Inserted);
    }
    let revoke = event(
        specific,
        MAX_EVENTS as u64 + 1,
        Effect::Revoke,
        vec![allow_id],
        wall + 1,
    );
    let revoke_id = revoke.id().unwrap();
    node.service_plane.as_mut().unwrap().persist(policy).unwrap();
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
    assert_eq!(node.service_policy(specific, wall, now).unwrap(), Decision::Denied);
    reopen_service(node, &dir, wall, now);
    let plane = node.service_plane.as_ref().unwrap();
    let rows = plane.store.rows().unwrap();
    assert_eq!(rows.len(), MAX_EVENTS);
    assert!(!rows.iter().any(|row| row.record == allow));
    assert!(rows.iter().any(|row| row.record == revoke));
    assert_eq!(node.policy_frontier(specific, wall, now).unwrap(), vec![revoke_id]);
    assert_eq!(node.service_policy(specific, wall, now).unwrap(), Decision::Denied);
    assert_eq!(member_policy(node, wall, now).unwrap(), Decision::Allow(group_id));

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
    assert_eq!(node.service_policy(specific, wall, now).unwrap(), Decision::Denied);
    assert_eq!(member_policy(node, wall, now).unwrap(), Decision::Allow(group_id));
    assert!(!node.service_resources().unwrap().unavailable);
}

#[test]
fn state_pairing_requires_explicit_initialization_without_reset() {
    let mut lab = configured(1);
    let dir = lab.dir.join("service");
    assert!(lab.nodes[0].enable_service_plane(&dir, false, WALL, 0).is_err());
    lab.nodes[0].enable_service_plane(&dir, true, WALL, 0).unwrap();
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
    crate::runtime::handle().block_on(node.shutdown_service()).unwrap();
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
        ("service.state", std::fs::read(dir.join("service.state")).unwrap()),
        ("service.sequence", std::fs::read(dir.join("service.sequence")).unwrap()),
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
    crate::runtime::handle().block_on(node.shutdown_service()).unwrap();
    drop(node.service_plane.take());
}

#[test]
fn poisoned_service_state_preserves_member_traffic() {
    let mut lab = configured_with_data(2, true);
    let peer = lab.nodes[1].id();
    lab.nodes[0].connect_mesh(peer).unwrap();
    lab.pump(0, 1000);
    let dir = lab.dir.join("service-poison");
    lab.nodes[0].enable_service_plane(&dir, true, WALL + 1, 1000).unwrap();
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
    lab.nodes[0].send_mesh(peer, flow, &packet, 8, 6000).unwrap();
    lab.pump(6000, 6200);
    let received = lab.nodes[1].receive_ip().unwrap();
    assert_eq!(received.packet, packet);
    assert!(member_policy(&mut lab.nodes[0], WALL + 6, 6200).is_err());
    assert!(!lab.nodes[0].service_resources().unwrap().healthy);
}

#[test]
fn global_unavailable_closes_frontier_queries_and_is_reported_even_without_policy_overflow() {
    let mut lab = enabled();
    let p = lab.nodes[0].service_plane.as_mut().unwrap();
    let rows = p.store.rows().unwrap().to_vec();
    p.store.submit(rows, true).unwrap();
    crate::runtime::handle().block_on(async {
        std::future::poll_fn(|cx| p.store.poll_ready(cx)).await.unwrap();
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
        assert_eq!(member_policy(node, WALL + 4, 4500).unwrap(), Decision::Denied);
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
        assert_eq!(member_policy(n, WALL + 4, 4750).unwrap(), Decision::Allow(merged));
    }
}

#[test]
fn saturated_registry_persists_anchored_revocation_and_endpoint_floor_across_restart() {
    use bee_core::service::registry::{self, Definition, Delegate, Instance, MAX_TOMBSTONES, service_id};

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
            Revocation { target_kind, target }.encode_body().unwrap(),
        )
    };
    // Admit signed, sequentially superseded definitions so there are enough historical
    // tombstones to hit the real limit without thousands of individual disk commits.
    for i in 0..MAX_TOMBSTONES {
        let seq = 2 * i as u64 + 1;
        let r = saturation_record(node, Kind::ServiceDefinition, seq, wall + 600, filler.clone());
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
    assert_eq!(node.service_candidates(service, wall, now).unwrap().len(), 2);

    assert!(matches!(
        node.receive_service_record(target, &revoke.encode().unwrap(), None, wall, now),
        Err(Error::Rpc(RpcFailure::RegistryUnavailable))
    ));
    rt.block_on(node.flush_service()).unwrap();
    reopen_service(node, &dir, wall, now);
    let plane = node.service_plane.as_ref().unwrap();
    assert!(plane.store.rows().unwrap().iter().any(|row| row.record == revoke));
    assert_eq!(plane.registry.tombstone_count(), MAX_TOMBSTONES);
    assert!(plane.registry.is_revoked(5, &revoked_id));
    assert_eq!(plane.registry.endpoint_services(target, 8080), vec![service]);
    let candidates = node.service_candidates(service, wall, now).unwrap();
    assert_eq!(candidates.iter().map(|c| c.port).collect::<Vec<_>>(), vec![8081]);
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
    assert!(node.service_candidates(service, wall, now).unwrap().is_empty());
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
        assert_eq!(node.service_candidates(service, WALL + 5, 5000).unwrap().len(), 2);
    }
    // Stop one explicit publication intent: leases expire, not an inferred global health verdict.
    lab.nodes[1].stop_service_publication(service, [1; 16]).unwrap();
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
        assert_eq!(node.service_candidates(service, WALL + 45, 45_000).unwrap().len(), 2);
    }
    reopen_service(&mut lab.nodes[0], &lab.dir.join("service-1"), WALL + 45, 45_000);
    assert_eq!(
        lab.nodes[0]
            .service_candidates(service, WALL + 45, 45_000)
            .unwrap()
            .len(),
        2
    );
    assert!(lab.nodes[0].service_plane.as_ref().unwrap().local_instances.is_empty());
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
        assert!(node.service_candidates(service, WALL + 25, 25_000).unwrap().is_empty());
    }
    assert!(lab.nodes[1].service_plane.as_ref().unwrap().local_instances.is_empty());
}

#[test]
fn removing_a_delegate_cancels_only_its_intent_without_blocking_control_propagation() {
    use bee_core::service::registry::{Definition, Delegate, Instance, service_id};
    let mut lab = enabled();
    let namespace = [0x64; 16];
    let service = service_id(lab.nodes[0].trust.network, &lab.nodes[0].identity.public(), &namespace);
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
    assert!(lab.nodes[1].service_plane.as_ref().unwrap().local_instances.is_empty());
    for node in &mut lab.nodes {
        assert!(node.service_candidates(service, WALL + 15, 15_000).unwrap().is_empty());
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
            .enable_service_plane(&lab.dir.join(format!("service-rx-{i}")), true, WALL + 1, 1000)
            .unwrap();
    }
    lab.pump(1000, 2000);
    let (source, target) = (lab.nodes[1].id(), lab.nodes[2].id());
    let namespace = [0x7b; 16];
    let service = service_id(lab.nodes[0].trust.network, &lab.nodes[0].identity.public(), &namespace);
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
    assert!(lab.nodes[2].service_tcp_allowed(source, 8080, WALL + 3, 3000).unwrap());
    assert!(lab.nodes[2].service_tcp_allowed(source, 22, WALL + 3, 3000).unwrap());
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
    assert!(!lab.nodes[2].service_tcp_allowed(source, 8080, WALL + 3, 3500).unwrap());
    assert!(
        lab.nodes[1]
            .service_proxy_plan(service, false, WALL + 3, 3500)
            .unwrap()
            .backends
            .is_empty()
    );
    assert!(lab.nodes[2].service_tcp_allowed(source, 22, WALL + 3, 3500).unwrap());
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
    assert!(!lab.nodes[2].service_tcp_allowed(source, 8080, WALL + 4, 4500).unwrap());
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
    assert!(lab.nodes[2].service_tcp_allowed(source, 8080, WALL + 5, 5000).unwrap());
    lab.nodes[2].stop_service_publication(service, [2; 16]).unwrap();
    lab.pump(5000, 40_000);
    assert!(
        !lab.nodes[2]
            .service_tcp_allowed(source, 8080, WALL + 40, 40_000)
            .unwrap()
    );
    assert!(lab.nodes[2].service_tcp_allowed(source, 22, WALL + 40, 40_000).unwrap());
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
    assert!(!node.service_tcp_allowed(source, 8080, WALL + 41, 41_000).unwrap());
    assert!(node.service_tcp_allowed(source, 8081, WALL + 41, 41_000).unwrap());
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
            .enable_service_plane(&lab.dir.join(format!("service-exposure-{i}")), true, WALL + 1, 1000)
            .unwrap();
    }
    lab.pump(1000, 2000);
    let target = lab.nodes[2].id();
    let issuer = lab.nodes[0].id();
    let namespace = [0x68; 16];
    let service = service_id(lab.nodes[0].trust.network, &lab.nodes[0].identity.public(), &namespace);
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
    assert!(lab.nodes[1].exposure_plan(lease.id, WALL + 3, 3500).is_err());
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
    let plan = lab.nodes[1].exposure_plan(lease.id, WALL + 4, 4500).unwrap();
    assert_eq!(plan.object, object);
    assert_eq!(plan.backends.len(), 1);
    // Local backends use the business namespace directly, never a self Mesh path.
    for ipv6 in [false, true] {
        let plan = lab.nodes[2].service_proxy_plan(service, ipv6, WALL + 4, 4500).unwrap();
        let address = lab.nodes[2].business_ip(target, ipv6, WALL + 4).unwrap();
        assert_eq!(plan.backends, vec![std::net::SocketAddr::new(address, 8080)]);
    }
    let local = lab.nodes[2].exposure_plan(lease.id, WALL + 4, 4500).unwrap();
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
    assert!(lab.nodes[1].exposure_plan(lease.id, WALL + 5, 5000).is_err());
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
    assert!(lab.nodes[1].exposure_plan(lease.id, WALL + 6, 6000).is_err());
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
    assert!(lab.nodes[1].exposure_plan(lease.id, WALL + 7, 7000).is_err());
}
