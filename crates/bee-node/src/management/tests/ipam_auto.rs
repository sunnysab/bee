//! Simulated claim delivery with real management persistence and address views.

use super::*;
use bee_core::management::{
    ALLOCATE_ADDRESSES, GrantCapability, PoolKind, Scope, SetIpPool, principal_id,
};
use ipam::{OBSERVE_MS, Phase};

const FAVORITE: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 42);
const FAVORITE6: Ipv6Addr = Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 0, 42);

fn setup(count: usize, dual_stack: bool) -> Lab {
    let mut lab = managed_lab(count);
    let root = Identity::generate().unwrap();
    let mut state = State::new([7; 32], root.public(), 1).unwrap();
    let mut actions = address_actions(&[]);
    if dual_stack {
        actions.push(Action::SetIpPool(SetIpPool {
            pool: [42; 16],
            realm: [1; 16],
            address: "fd01::".parse().unwrap(),
            prefix_len: 64,
            kind: PoolKind::Member,
            lease_secs: 3600,
        }));
    }
    for node in &lab.nodes {
        actions.extend([
            member(node.id()),
            Action::GrantCapability(GrantCapability {
                subject: principal_id(&node.identity.public()),
                mask: ALLOCATE_ADDRESSES,
                scope: Scope::Network,
                not_before: WALL,
                expires: PERMANENT,
            }),
        ]);
    }
    for (index, action) in actions.into_iter().enumerate() {
        let op = op(&root, index as u64 + 1, action, vec![]);
        state
            .accept(state.prepare(op, &root, WALL).unwrap())
            .unwrap();
    }
    for (index, node) in lab.nodes.iter_mut().enumerate() {
        node.enable_management(
            Config {
                state_file: lab.dir.join(format!("auto-ipam-{index}.state")),
                governance_public: root.public(),
                epoch: 1,
                realm: [1; 16],
                initialize: true,
            },
            None,
            WALL,
            0,
        )
        .unwrap();
        node.management_plane
            .as_mut()
            .unwrap()
            .persist(state.clone())
            .unwrap();
        flush(node, &[], 0);
    }
    lab
}

fn with_plane<T>(node: &mut Node, now: u64, f: impl FnOnce(&mut Plane, &Identity) -> T) -> T {
    let mut plane = node.management_plane.take().unwrap();
    let result = f(&mut plane, &node.identity);
    node.publish_management_view(&plane, WALL, now);
    node.management_plane = Some(plane);
    result
}

fn flush(node: &mut Node, peers: &[NodeId], now: u64) {
    let deadline = Instant::now() + Duration::from_secs(5);
    with_plane(node, now, |plane, _| {
        while plane.busy {
            plane.tick(peers, WALL, now).unwrap();
            assert!(
                Instant::now() < deadline,
                "IPAM persistence did not complete"
            );
            std::thread::yield_now();
        }
    });
}

fn auto(node: &mut Node, now: u64) -> Result<Vec<Claim>> {
    with_plane(node, now, |plane, identity| {
        let policy = plane.auto_claim_policy;
        plane.auto_claim_addresses(identity, &policy, WALL, now)
    })
}

fn view(node: &Node) -> Vec<(IpAddr, NodeId)> {
    node.address_view()
        .expect("durable address view")
        .entries
        .into_iter()
        .map(|entry| (entry.address, entry.node))
        .collect()
}

fn claim_on_wire(node: &mut Node, peer: NodeId, expected: Claim) -> Vec<u8> {
    let plane = node.management_plane.as_mut().unwrap();
    let index = plane
        .outgoing
        .iter()
        .position(|(target, bytes)| {
            *target == peer
                && matches!(
                    Packet::decode(bytes).unwrap().message,
                    Message::Claim(bytes) if Claim::decode(&bytes).unwrap() == expected
                )
        })
        .expect("durable addressed claim must be queued for the peer");
    plane.outgoing.remove(index).unwrap().1
}

#[test]
fn automatic_dual_stack_uses_authorized_pools_and_preferences() {
    let mut lab = setup(1, true);
    let node = &mut lab.nodes[0];
    let id = node.id();
    node.set_auto_claim_policy(AutoClaimPolicy {
        enabled: false,
        ..AutoClaimPolicy::default()
    })
    .unwrap();
    assert!(auto(node, 0).unwrap().is_empty());
    assert!(view(node).is_empty());
    node.set_auto_claim_policy(AutoClaimPolicy {
        prefer_v4: Some(Ipv4Addr::new(10, 0, 1, 42)),
        prefer_v6: Some("fd01::".parse().unwrap()),
        ..AutoClaimPolicy::default()
    })
    .unwrap();
    assert!(matches!(
        auto(node, 0),
        Err(Error::Invalid("MANAGEMENT_OUT_OF_POOL"))
    ));
    assert!(
        node.management_plane
            .as_ref()
            .unwrap()
            .addresses
            .entries()
            .is_empty()
    );

    node.set_auto_claim_policy(AutoClaimPolicy {
        prefer_v4: Some(FAVORITE),
        prefer_v6: Some(FAVORITE6),
        ..AutoClaimPolicy::default()
    })
    .unwrap();
    node.management_tick(WALL, 0).unwrap();
    assert!(node.address_view().is_none());
    flush(node, &[], 0);
    assert!(view(node).is_empty());
    assert_eq!(
        node.management_plane
            .as_ref()
            .unwrap()
            .addresses
            .entries()
            .iter()
            .map(|entry| entry.phase)
            .collect::<Vec<_>>(),
        [Phase::Tentative; 2]
    );
    node.management_tick(WALL, OBSERVE_MS).unwrap();
    flush(node, &[], OBSERVE_MS);
    assert_eq!(
        view(node),
        [(IpAddr::V4(FAVORITE), id), (IpAddr::V6(FAVORITE6), id)]
    );

    node.set_auto_claim_policy(AutoClaimPolicy {
        enabled: false,
        ..AutoClaimPolicy::default()
    })
    .unwrap();
    node.management_tick(WALL + 3600, OBSERVE_MS + 100).unwrap();
    flush(node, &[], OBSERVE_MS + 100);
    assert!(view(node).is_empty());
}

fn preferred_partition(strict_loser: bool) {
    let mut lab = setup(2, false);
    lab.nodes.sort_by_key(Node::id);
    let [winner, loser] = lab.nodes.as_mut_slice() else {
        unreachable!()
    };
    let (winner_id, loser_id) = (winner.id(), loser.id());
    let favorite = IpAddr::V4(FAVORITE);
    let mut wires = Vec::new();
    for (node, peer, strict_preferred) in [
        (&mut *winner, loser_id, true),
        (&mut *loser, winner_id, strict_loser),
    ] {
        let id = node.id();
        node.set_auto_claim_policy(AutoClaimPolicy {
            prefer_v4: Some(FAVORITE),
            strict_preferred,
            ..AutoClaimPolicy::default()
        })
        .unwrap();
        let claims = auto(node, 0).unwrap();
        assert_eq!(claims.len(), 1);
        let claim = claims[0];
        assert_eq!(claim.address, favorite);
        assert!(node.management_plane.as_ref().unwrap().outgoing.is_empty());
        flush(node, &[peer], 0);
        wires.push(claim_on_wire(node, peer, claim));
        assert!(view(node).is_empty());
        assert!(auto(node, OBSERVE_MS).unwrap().is_empty());
        flush(node, &[peer], OBSERVE_MS);
        assert_eq!(view(node), [(favorite, id)]);
    }

    let merged = OBSERVE_MS + 100;
    // The winner receives the rival while its writer is busy and the usual resource
    // interval has not elapsed. Neither of these may expose the old ACTIVE route.
    with_plane(winner, merged, |plane, _| {
        plane.resource_at = merged + 100;
        plane
            .enqueue_candidate(Candidate {
                configuration: None,
                addresses: (*plane.addresses).clone(),
            })
            .unwrap();
    });
    winner
        .receive_management(loser_id, &wires[1], WALL, merged)
        .unwrap();
    loser
        .receive_management(winner_id, &wires[0], WALL, merged)
        .unwrap();
    assert!(winner.address_view().is_none());
    assert!(loser.address_view().is_none());
    flush(winner, &[loser_id], merged);
    assert!(winner.address_view().is_none());
    with_plane(winner, merged, |plane, identity| {
        plane.resources(identity, &[loser_id], WALL, merged)
    })
    .unwrap();
    assert!(winner.address_view().is_none());
    flush(winner, &[loser_id], merged);
    flush(loser, &[winner_id], merged);
    for node in [&*winner, &*loser] {
        assert!(view(node).is_empty());
        let entries = node.management_plane.as_ref().unwrap().addresses.entries();
        assert!(
            entries
                .iter()
                .any(|entry| entry.node == winner_id && entry.phase == Phase::Tentative)
        );
        assert!(
            entries
                .iter()
                .any(|entry| entry.node == loser_id && entry.phase == Phase::Renumbering)
        );
    }
    let fallback = if strict_loser {
        assert!(matches!(
            auto(loser, merged),
            Err(Error::Invalid("MANAGEMENT_PREFERRED_IP_CONFLICT"))
        ));
        assert!(!loser.management_plane.as_ref().unwrap().busy);
        None
    } else {
        let claims = auto(loser, merged).unwrap();
        assert_eq!(claims.len(), 1);
        let claim = claims[0];
        assert_ne!(claim.address, favorite);
        assert_eq!(claim.generation, 2);
        flush(loser, &[winner_id], merged);
        let frame = claim_on_wire(loser, winner_id, claim);
        winner
            .receive_management(loser_id, &frame, WALL, merged)
            .unwrap();
        flush(winner, &[loser_id], merged);
        Some(claim.address)
    };

    for node in [winner, loser] {
        let id = node.id();
        let before = auto(node, merged + OBSERVE_MS - 1);
        assert_eq!(before.is_err(), strict_loser && id == loser_id);
        assert!(view(node).is_empty());
        let after = auto(node, merged + OBSERVE_MS);
        assert_eq!(after.is_err(), strict_loser && id == loser_id);
        flush(node, &[], merged + OBSERVE_MS);
        let mut expected = vec![(favorite, winner_id)];
        expected.extend(fallback.map(|ip| (ip, loser_id)));
        expected.sort();
        assert_eq!(view(node), expected);
    }
}

#[test]
fn automatic_preferred_partition_merge_renumbers_soft_loser() {
    preferred_partition(false);
}

#[test]
fn automatic_preferred_partition_merge_refuses_strict_loser() {
    preferred_partition(true);
}
