//! Opt-in Node integration checks. These are real loopback CONTROL/Noise, not physical evidence.
use super::*;
use crate::autonomy::tests::Lab;
use mesh_core::service::policy::Effect;
const WALL: u64 = 1000;
fn key() -> Key {
    Key {
        resource_kind: 1,
        resource: [0x41; 16],
        subject_kind: 4,
        subject: [0; 32],
        action: 1,
        direction: 2,
    }
}
fn configured(count: usize) -> Lab {
    let defaults = crate::Limits::default();
    Lab::with_limits(
        count,
        false,
        crate::Limits {
            memory_bytes: defaults.memory_bytes + MEMORY_BOUND,
            ..defaults
        },
    )
}
fn enabled() -> Lab {
    let mut lab = configured(2);
    lab.pump(0, 1000);
    for i in 0..lab.nodes.len() {
        lab.nodes[i]
            .enable_service_plane(&lab.dir.join(format!("m6-{i}")), true, WALL + 1, 1000)
            .unwrap();
    }
    lab.pump(1000, 2000);
    lab
}
#[test]
fn independent_members_administer_and_converge_over_authenticated_udp() {
    let mut lab = enabled();
    assert!(!lab.nodes[0].trust.member(&lab.nodes[0].id()).unwrap().data);
    let allow = lab.nodes[0]
        .publish_policy(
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
    lab.pump(2000, 3000);
    assert_eq!(
        lab.nodes[1].service_policy(key(), WALL + 3, 3000).unwrap(),
        Decision::Allow(allow)
    );
    let deny = lab.nodes[1]
        .publish_policy(
            Event {
                key: key(),
                effect: Effect::Revoke,
                parents: vec![allow],
            },
            u64::MAX,
            WALL + 3,
            3000,
        )
        .unwrap();
    lab.pump(3000, 4000);
    for n in &mut lab.nodes {
        assert_eq!(
            n.service_policy(key(), WALL + 4, 4000).unwrap(),
            Decision::Denied
        );
        assert_eq!(
            n.policy_frontier(key(), WALL + 4, 4000).unwrap(),
            vec![deny]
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
        Claims {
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
        Err(Error::Invalid("POLICY_ISSUER_NOT_CURRENT_MEMBER"))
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
    let a = lab.nodes[0]
        .publish_policy(
            Event {
                key: key(),
                effect: Effect::Deny,
                parents: vec![],
            },
            u64::MAX,
            WALL + 2,
            2000,
        )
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
    drop(lab.nodes[0].service_plane.take());
    let e = lab.nodes[0].enrollment.as_ref().unwrap();
    let reopened = Plane::open(
        &lab.dir.join("m6-0"),
        &e.members,
        lab.nodes[0].id(),
        e.roots.clone(),
        false,
        WALL + 2,
        2000,
    )
    .unwrap();
    lab.nodes[0].service_plane = Some(reopened);
    assert_eq!(
        lab.nodes[0].service_policy(key(), WALL + 2, 2000).unwrap(),
        Decision::Denied
    );
    let next = lab.nodes[0]
        .publish_policy(
            Event {
                key: key(),
                effect: Effect::Allow,
                parents: vec![a],
            },
            u64::MAX,
            WALL + 2,
            2000,
        )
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
        lab.nodes[0].service_policy(key(), WALL + 2, 2000).unwrap(),
        Decision::Allow(next)
    );
}
#[test]
fn state_pairing_requires_explicit_initialization_without_reset() {
    let mut lab = configured(1);
    let dir = lab.dir.join("m6");
    assert!(
        lab.nodes[0]
            .enable_service_plane(&dir, false, WALL, 0)
            .is_err()
    );
    lab.nodes[0]
        .enable_service_plane(&dir, true, WALL, 0)
        .unwrap();
    drop(lab.nodes[0].service_plane.take());
    std::fs::remove_file(dir.join("m6.state")).unwrap();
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
        Err(Error::Invalid("M6_STATE_REQUIRED"))
    ));
}

#[test]
fn explicit_m6_reservation_does_not_raise_an_operators_memory_limit() {
    let mut lab = Lab::new(1);
    let path = lab.dir.join("over-budget");
    assert!(matches!(
        lab.nodes[0].enable_service_plane(&path, true, WALL, 0),
        Err(Error::Invalid("MEMORY_RESOURCE_LIMITED"))
    ));
    assert!(lab.nodes[0].service_plane.is_none());
    assert!(!path.exists());
}

#[test]
fn poisoned_m6_denies_its_apis_but_m5_business_continues() {
    let defaults = crate::Limits::default();
    let mut lab = Lab::with_limits(
        2,
        true,
        crate::Limits {
            memory_bytes: defaults.memory_bytes + MEMORY_BOUND,
            ..defaults
        },
    );
    let peer = lab.nodes[1].id();
    lab.nodes[0].connect_mesh(peer).unwrap();
    lab.pump(0, 1000);
    let dir = lab.dir.join("m6-poison");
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
        .fail_writes_for_test(&dir.join("m6.state"))
        .unwrap();
    assert!(
        lab.nodes[0]
            .publish_policy(
                Event {
                    key: key(),
                    effect: Effect::Allow,
                    parents: vec![]
                },
                u64::MAX,
                WALL + 6,
                6000
            )
            .is_err()
    );
    assert!(lab.nodes[0].service_policy(key(), WALL + 6, 6000).is_err());
    assert!(lab.nodes[0].policy_frontier(key(), WALL + 6, 6000).is_err());
    // This is the regression: M6 poison must not abort the ordinary Node loop.
    lab.nodes[0].poll(WALL + 6, 6000).unwrap();
    let packet = crate::experiment::ipv4(b"m5-survives-m6-store-failure");
    let flow = mesh_path::manager::FlowKey {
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
    assert!(lab.nodes[0].service_policy(key(), WALL + 6, 6200).is_err());
    assert!(!lab.nodes[0].service_resources().unwrap().healthy);
}

#[test]
fn member_grants_and_revocations_converge_and_survive_disk_reopen() {
    use mesh_core::service::grant::{Capability, Grant, Revocation, guest_id, guest_service_id};
    let mut lab = enabled();
    let guest = Identity::generate().unwrap();
    let net = lab.nodes[0].trust.network;
    let gid = guest_id(net, &guest.public());
    let member = lab.nodes[1].id();
    let service = [0x69; 16];
    let local = [0x73; 16];
    let epoch = lab.nodes[0]
        .publish_policy(
            Event {
                key: Key::guest_epoch(),
                effect: Effect::Allow,
                parents: vec![],
            },
            u64::MAX,
            WALL + 2,
            2000,
        )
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
    let forward = lab.nodes[0]
        .publish_policy(
            Event {
                key: forward_key,
                effect: Effect::Allow,
                parents: vec![],
            },
            u64::MAX,
            WALL + 2,
            2000,
        )
        .unwrap();
    let reverse = lab.nodes[0]
        .publish_policy(
            Event {
                key: reverse_key,
                effect: Effect::Allow,
                parents: vec![],
            },
            u64::MAX,
            WALL + 2,
            2000,
        )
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
    let id = lab.nodes[0]
        .publish_guest_grant(grant.clone(), WALL + 900, WALL + 2, 2000)
        .unwrap();
    lab.pump(2000, 3500);
    for node in &mut lab.nodes {
        assert!(node.guest_capability(id, 0, WALL + 3, 3500).is_ok());
        assert!(node.guest_capability(id, 1, WALL + 3, 3500).is_ok());
        assert!(!node.trust.members.contains_key(&guest.id()));
    }
    // A different FullMember, not the Grant issuer, may revoke it.
    lab.nodes[1]
        .publish_guest_revocation(
            Revocation {
                target_kind: 1,
                target: id,
            },
            WALL + 3,
            3500,
        )
        .unwrap();
    lab.pump(3500, 4500);
    for node in &mut lab.nodes {
        assert!(node.guest_capability(id, 0, WALL + 4, 4500).is_err());
    }
    drop(lab.nodes[1].service_plane.take());
    let e = lab.nodes[1].enrollment.as_ref().unwrap();
    let fresh = Plane::open(
        &lab.dir.join("m6-1"),
        &e.members,
        lab.nodes[1].id(),
        e.roots.clone(),
        false,
        WALL + 4,
        4500,
    )
    .unwrap();
    lab.nodes[1].service_plane = Some(fresh);
    assert!(
        lab.nodes[1]
            .guest_capability(id, 0, WALL + 4, 4500)
            .is_err()
    );
    let mut renewed = grant;
    renewed.nonce = [0x78; 16];
    let id2 = lab.nodes[0]
        .publish_guest_grant(renewed, WALL + 900, WALL + 4, 4500)
        .unwrap();
    lab.pump(4500, 5500);
    lab.nodes[1]
        .publish_policy(
            Event {
                key: forward_key,
                effect: Effect::Revoke,
                parents: vec![forward],
            },
            u64::MAX,
            WALL + 5,
            5500,
        )
        .unwrap();
    lab.pump(5500, 6500);
    for node in &mut lab.nodes {
        assert!(node.guest_capability(id2, 0, WALL + 6, 6500).is_err());
        assert!(node.guest_capability(id2, 1, WALL + 6, 6500).is_ok());
    }
}

#[test]
fn a_current_witness_republishes_revocation_after_original_issuer_retires() {
    use mesh_core::{membership::Ticket, service::grant::Revocation};
    let mut lab = configured(3);
    lab.pump(0, 1000);
    for i in 0..2 {
        lab.nodes[i]
            .enable_service_plane(&lab.dir.join(format!("m6-{i}")), true, WALL + 1, 1000)
            .unwrap();
    }
    lab.pump(1000, 2000);
    let target = [0x81; 32];
    lab.nodes[1]
        .publish_guest_revocation(
            Revocation {
                target_kind: 1,
                target,
            },
            WALL + 2,
            2000,
        )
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
        .enable_service_plane(&lab.dir.join("m6-late"), true, WALL + 4, 4500)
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
    use mesh_core::service::grant::{Grant, guest_id};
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
        lab.nodes[0].publish_guest_grant(empty, WALL + 60, WALL + 2, 2000),
        Err(Error::Invalid("BAD_GRANT_COUNT"))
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
    p.store.commit(&rows, true).unwrap();
    assert!(lab.nodes[0].service_resources().unwrap().unavailable);
    assert!(matches!(
        lab.nodes[0].policy_frontier(key(), WALL + 2, 2000),
        Err(Error::Invalid("M6_STATE_UNAVAILABLE"))
    ));
    assert!(lab.nodes[0].service_policy(key(), WALL + 2, 2000).is_err());
}
#[test]
fn an_expired_negative_remains_denied_and_the_witness_preserves_its_effect() {
    let mut lab = enabled();
    lab.nodes[0]
        .publish_policy(
            Event {
                key: key(),
                effect: Effect::Deny,
                parents: vec![],
            },
            WALL + 3,
            WALL + 2,
            2000,
        )
        .unwrap();
    lab.pump(2000, 4500);
    for node in &mut lab.nodes {
        assert_eq!(
            node.service_policy(key(), WALL + 4, 4500).unwrap(),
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
    let a = lab.nodes[0]
        .publish_policy(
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
    lab.nodes[1]
        .publish_policy(
            Event {
                key: key(),
                effect: Effect::Revoke,
                parents: vec![],
            },
            u64::MAX,
            WALL + 2,
            2000,
        )
        .unwrap();
    lab.pump(2000, 3500);
    for n in &mut lab.nodes {
        assert_eq!(
            n.service_policy(key(), WALL + 3, 3500).unwrap(),
            Decision::Denied
        );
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
            &mesh_core::control::Payload::ServiceObject {
                record: old,
                historical_ticket: None,
            },
            WALL + 3,
            3500,
        )
        .unwrap();
    lab.pump(3500, 3750);
    assert_eq!(
        lab.nodes[1].service_policy(key(), WALL + 3, 3750).unwrap(),
        Decision::Denied
    );
    let parents = lab.nodes[0].policy_frontier(key(), WALL + 3, 3750).unwrap();
    let merged = lab.nodes[0]
        .publish_policy(
            Event {
                key: key(),
                effect: Effect::Allow,
                parents,
            },
            u64::MAX,
            WALL + 3,
            3750,
        )
        .unwrap();
    lab.pump(3750, 4750);
    for n in &mut lab.nodes {
        assert_eq!(
            n.service_policy(key(), WALL + 4, 4750).unwrap(),
            Decision::Allow(merged)
        );
    }
}

#[test]
fn signed_registry_two_backends_expire_renew_reopen_and_outlive_bootstrap() {
    use mesh_core::service::registry::{Definition, Delegate, Instance, service_id};
    let mut lab = configured(3);
    lab.pump(0, 1000);
    for i in 0..3 {
        lab.nodes[i]
            .enable_service_plane(&lab.dir.join(format!("m6-{i}")), true, WALL + 1, 1000)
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
    let definition = lab.nodes[0]
        .publish_service_definition(
            Definition {
                service,
                namespace,
                virtual_port: 443,
                delegates,
            },
            WALL + 600,
            WALL + 2,
            2000,
        )
        .unwrap();
    lab.pump(2000, 2500);
    for i in 1..3 {
        let target = lab.nodes[i].id();
        lab.nodes[i]
            .publish_service_instance(
                Instance {
                    service,
                    id: [i as u8; 16],
                    definition,
                    target,
                    target_port: 8080,
                    weight: 1,
                },
                WALL + 2,
                2500,
            )
            .unwrap();
    }
    lab.pump(2500, 5000);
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
    lab.nodes[0]
        .publish_service_instance(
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
        )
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
    drop(lab.nodes[0].service_plane.take());
    let e = lab.nodes[0].enrollment.as_ref().unwrap();
    let plane = Plane::open(
        &lab.dir.join("m6-1"),
        &e.members,
        lab.nodes[0].id(),
        e.roots.clone(),
        false,
        WALL + 45,
        45_000,
    )
    .unwrap();
    lab.nodes[0].service_plane = Some(plane);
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
    use mesh_core::service::registry::{Definition, Delegate, Instance, service_id};
    let mut lab = enabled();
    let network = lab.nodes[0].trust.network;
    let namespace = [0x63; 16];
    let service = service_id(network, &lab.nodes[0].identity.public(), &namespace);
    let target = lab.nodes[1].id();
    let definition = lab.nodes[0]
        .publish_service_definition(
            Definition {
                service,
                namespace,
                virtual_port: 443,
                delegates: vec![Delegate {
                    node: target,
                    port: 8080,
                }],
            },
            WALL + 600,
            WALL + 2,
            2000,
        )
        .unwrap();
    lab.pump(2000, 2500);
    let instance = lab.nodes[1]
        .publish_service_instance(
            Instance {
                service,
                id: [1; 16],
                definition,
                target,
                target_port: 8080,
                weight: 1,
            },
            WALL + 2,
            2500,
        )
        .unwrap();
    lab.pump(2500, 3500);
    lab.nodes[0]
        .withdraw_service_object(5, instance, WALL + 3, 3500)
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
    use mesh_core::service::registry::{Definition, Delegate, Instance, service_id};
    let mut lab = enabled();
    let namespace = [0x64; 16];
    let service = service_id(
        lab.nodes[0].trust.network,
        &lab.nodes[0].identity.public(),
        &namespace,
    );
    let target = lab.nodes[1].id();
    let definition = lab.nodes[0]
        .publish_service_definition(
            Definition {
                service,
                namespace,
                virtual_port: 443,
                delegates: vec![Delegate {
                    node: target,
                    port: 8080,
                }],
            },
            WALL + 600,
            WALL + 2,
            2000,
        )
        .unwrap();
    lab.pump(2000, 2500);
    lab.nodes[1]
        .publish_service_instance(
            Instance {
                service,
                id: [1; 16],
                definition,
                target,
                target_port: 8080,
                weight: 1,
            },
            WALL + 2,
            2500,
        )
        .unwrap();
    lab.pump(2500, 3500);
    let owner = lab.nodes[0].id();
    lab.nodes[0]
        .publish_service_definition(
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
        )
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
            .get("INSTANCE_NOT_DELEGATED")
            .copied()
            .unwrap_or(0),
        0
    );
}

#[test]
fn authenticated_member_leaf_enforces_connect_receive_and_expired_service_ports() {
    use mesh_core::service::registry::{Definition, Delegate, Instance, service_id};
    let mut lab = configured(3);
    lab.pump(0, 1000);
    for i in 0..3 {
        lab.nodes[i]
            .enable_service_plane(&lab.dir.join(format!("m6-rx-{i}")), true, WALL + 1, 1000)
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
    let definition = lab.nodes[0]
        .publish_service_definition(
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
            WALL + 600,
            WALL + 2,
            2000,
        )
        .unwrap();
    lab.pump(2000, 2500);
    lab.nodes[2]
        .publish_service_instance(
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
        )
        .unwrap();
    lab.pump(2500, 3000);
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
    let deny = lab.nodes[0]
        .publish_policy(
            Event {
                key: receive,
                effect: Effect::Deny,
                parents: vec![],
            },
            u64::MAX,
            WALL + 3,
            3000,
        )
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
    lab.nodes[0]
        .publish_policy(
            Event {
                key: receive,
                effect: Effect::Allow,
                parents: vec![deny],
            },
            u64::MAX,
            WALL + 3,
            3500,
        )
        .unwrap();
    lab.pump(3500, 4000);
    let connect = Key {
        subject: source,
        action: 1,
        ..receive
    };
    let deny = lab.nodes[0]
        .publish_policy(
            Event {
                key: connect,
                effect: Effect::Deny,
                parents: vec![],
            },
            u64::MAX,
            WALL + 4,
            4000,
        )
        .unwrap();
    lab.pump(4000, 4500);
    assert!(
        !lab.nodes[2]
            .service_tcp_allowed(source, 8080, WALL + 4, 4500)
            .unwrap()
    );
    lab.nodes[0]
        .publish_policy(
            Event {
                key: connect,
                effect: Effect::Allow,
                parents: vec![deny],
            },
            u64::MAX,
            WALL + 4,
            4500,
        )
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
    lab.nodes[2]
        .publish_service_instance(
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
        )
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
    drop(node.service_plane.take());
    let enrollment = node.enrollment.as_ref().unwrap();
    node.service_plane = Some(
        Plane::open(
            &lab.dir.join("m6-rx-2"),
            &enrollment.members,
            node.id(),
            enrollment.roots.clone(),
            false,
            WALL + 41,
            41_000,
        )
        .unwrap(),
    );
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
    use mesh_core::service::{
        exposure::Lease,
        grant::Revocation,
        registry::{Definition, Delegate, Instance, service_id},
    };
    let mut lab = configured(3);
    lab.pump(0, 1000);
    for i in 0..3 {
        lab.nodes[i]
            .enable_service_plane(
                &lab.dir.join(format!("m6-exposure-{i}")),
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
    let definition = lab.nodes[0]
        .publish_service_definition(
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
        )
        .unwrap();
    lab.pump(2000, 2500);
    lab.nodes[2]
        .publish_service_instance(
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
        )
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
    lab.nodes[0]
        .publish_exposure_lease(lease.clone(), WALL + 30, WALL + 3, 3000)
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
    let head = lab.nodes[0]
        .publish_policy(
            Event {
                key: external,
                effect: Effect::Allow,
                parents: vec![],
            },
            u64::MAX,
            WALL + 3,
            3500,
        )
        .unwrap();
    lab.pump(3500, 4000);
    lease.policy_head = head;
    let object = lab.nodes[0]
        .publish_exposure_lease(lease.clone(), WALL + 30, WALL + 4, 4000)
        .unwrap();
    lab.pump(4000, 4500);
    let plan = lab.nodes[1]
        .exposure_plan(lease.id, WALL + 4, 4500)
        .unwrap();
    assert_eq!(plan.object, object);
    assert_eq!(plan.backends.len(), 1);
    let mut revoked = [0; 32];
    revoked[..16].copy_from_slice(&lease.id);
    lab.nodes[2]
        .publish_guest_revocation(
            Revocation {
                target_kind: 3,
                target: revoked,
            },
            WALL + 4,
            4500,
        )
        .unwrap();
    lab.pump(4500, 5000);
    assert!(
        lab.nodes[1]
            .exposure_plan(lease.id, WALL + 5, 5000)
            .is_err()
    );
    let node = &mut lab.nodes[1];
    drop(node.service_plane.take());
    let e = node.enrollment.as_ref().unwrap();
    node.service_plane = Some(
        Plane::open(
            &lab.dir.join("m6-exposure-1"),
            &e.members,
            node.id(),
            e.roots.clone(),
            false,
            WALL + 5,
            5000,
        )
        .unwrap(),
    );
    assert!(node.exposure_plan(lease.id, WALL + 5, 5000).is_err());
    lease.id = [0x62; 16];
    lab.nodes[0]
        .publish_exposure_lease(lease.clone(), WALL + 30, WALL + 5, 5000)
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
    let denied = lab.nodes[2]
        .publish_policy(
            Event {
                key: management,
                effect: Effect::Deny,
                parents: vec![],
            },
            u64::MAX,
            WALL + 5,
            5500,
        )
        .unwrap();
    lab.pump(5500, 6000);
    assert!(
        lab.nodes[1]
            .exposure_plan(lease.id, WALL + 6, 6000)
            .is_err()
    );
    lab.nodes[0]
        .publish_policy(
            Event {
                key: management,
                effect: Effect::Allow,
                parents: vec![denied],
            },
            u64::MAX,
            WALL + 6,
            6000,
        )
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
    lab.nodes[2]
        .publish_policy(
            Event {
                key: receive,
                effect: Effect::Deny,
                parents: vec![],
            },
            u64::MAX,
            WALL + 6,
            6500,
        )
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
    let consent = mesh_core::service::grant::Consent {
        grant: [1; 32],
        local_service: [2; 16],
        member,
        port: 2222,
        revision: 1,
        mapping_nonce: [3; 16],
    };
    let r = Record::signed(
        &guest,
        Claims {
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
    use mesh_core::control::{Payload, SessionMode};
    let mut lab = configured(3);
    lab.pump(0, 1000);
    lab.nodes[1]
        .enable_service_plane(&lab.dir.join("guest-cookie"), true, WALL + 1, 1000)
        .unwrap();
    let guest = Identity::generate().unwrap();
    let target = lab.nodes[1].id();
    let network = lab.nodes[1].trust.network;
    let peer = "127.0.0.1:47823".parse().unwrap();
    let mut opaque = vec![0; 176];
    opaque[..4].copy_from_slice(b"M6R1");
    let admission = mesh_wire::guest::Admission {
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
    let frame = mesh_core::service::guest_control::encode(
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
            mesh_wire::cookie::Retry::decode(&bytes).unwrap()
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
    let frame = mesh_core::service::guest_control::encode(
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
