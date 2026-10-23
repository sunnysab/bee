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
