//! Bounded core cases for the pure IPAM: no network, no files, no kernel claims.

use super::*;
use crate::identity::Identity;
use crate::management::{
    self, ALLOCATE_ADDRESSES, Action, AddMember, ClaimId, ClaimKind, Claims, GrantCapability, OpId,
    PERMANENT, PoolId, PoolKind, RealmId, ReleaseAddress, ReserveAddress, RevokeCapability, Scope,
    SetGuestPolicy, SetIpPool,
};
use crate::{Error, NetworkId, NodeId};
use std::net::IpAddr;

const NET: NetworkId = [0x5a; 32];
const REALM: RealmId = [0x11; 16];
const NOW: u64 = 1_800_000_000;
const POOL4: PoolId = [0x21; 16];
const POOL6: PoolId = [0x22; 16];
const POOL_GUEST: PoolId = [0x23; 16];
const POOL_SMALL: PoolId = [0x24; 16];
const GUEST_RESOURCE: management::ResourceId = [0x31; 16];
const STATIC_A: ClaimId = [0x41; 32];
const STATIC_B: ClaimId = [0x42; 32];
const STATIC_IP: &str = "10.0.0.200";
const EPOCH: u64 = 1;

fn root() -> Identity {
    Identity::fixture([1; 32], [2; 32], [3; 32])
}
fn host() -> Identity {
    Identity::fixture([4; 32], [5; 32], [6; 32])
}
fn peer() -> Identity {
    Identity::fixture([7; 32], [8; 32], [9; 32])
}
fn third() -> Identity {
    Identity::fixture([10; 32], [11; 32], [12; 32])
}
fn guest() -> Identity {
    Identity::fixture([13; 32], [14; 32], [15; 32])
}
fn admin() -> Identity {
    Identity::fixture([16; 32], [17; 32], [18; 32])
}

fn op_claims(seq: u64) -> Claims {
    Claims {
        network: NET,
        epoch: EPOCH,
        author_seq: seq,
        issued: NOW,
        expires: PERMANENT,
        capability_proof: [0; 32],
        parents: vec![],
    }
}

/// The root seals only what `prepare` accepted against pre-commit state.
fn seal(gov: &mut management::State, seq: &mut u64, action: Action) -> OpId {
    *seq += 1;
    let op = management::Op::signed(&root(), op_claims(*seq), action).unwrap();
    let commit = gov.prepare(op, &root(), NOW).unwrap();
    gov.accept(commit.clone()).unwrap();
    commit.op.id().unwrap()
}

struct Lab {
    gov: management::State,
    host_cap: OpId,
    peer_cap: OpId,
    third_cap: OpId,
}

fn lab() -> Lab {
    let mut gov = management::State::new(NET, root().public(), EPOCH).unwrap();
    let mut seq = 0;
    for member in [host(), peer(), third()] {
        seal(
            &mut gov,
            &mut seq,
            Action::AddMember(AddMember {
                node: member.id(),
                expires: PERMANENT,
                relay: true,
                data: true,
            }),
        );
    }
    let pool = |pool: PoolId, address: &str, prefix_len: u8, kind: PoolKind, lease_secs: u32| {
        Action::SetIpPool(SetIpPool {
            pool,
            realm: REALM,
            address: address.parse().unwrap(),
            prefix_len,
            kind,
            lease_secs,
        })
    };
    seal(
        &mut gov,
        &mut seq,
        pool(POOL4, "10.0.0.0", 24, PoolKind::Member, 3600),
    );
    seal(
        &mut gov,
        &mut seq,
        pool(POOL6, "fd00:1::", 64, PoolKind::Member, 3600),
    );
    seal(
        &mut gov,
        &mut seq,
        pool(POOL_SMALL, "10.1.0.0", 30, PoolKind::Member, 3600),
    );
    seal(
        &mut gov,
        &mut seq,
        pool(POOL_GUEST, "10.9.0.0", 24, PoolKind::Guest, 300),
    );
    seal(
        &mut gov,
        &mut seq,
        Action::SetGuestPolicy(SetGuestPolicy {
            resource: GUEST_RESOURCE,
            enabled: true,
            max_lease_secs: 120,
        }),
    );
    let grant = |member: &Identity| {
        Action::GrantCapability(GrantCapability {
            subject: management::principal_id(&member.public()),
            mask: ALLOCATE_ADDRESSES,
            scope: Scope::Network,
            not_before: NOW,
            expires: PERMANENT,
        })
    };
    let host_cap = seal(&mut gov, &mut seq, grant(&host()));
    let peer_cap = seal(&mut gov, &mut seq, grant(&peer()));
    let third_cap = seal(&mut gov, &mut seq, grant(&third()));
    Lab {
        gov,
        host_cap,
        peer_cap,
        third_cap,
    }
}

fn epoch(gov: &management::State, pool: PoolId) -> u64 {
    gov.op_sequence(&gov.pool(&pool).unwrap().op).unwrap()
}

fn allocation(pool: PoolId, authority_proof: OpId) -> Allocation {
    Allocation {
        pool,
        authority_proof,
    }
}

fn fields(gov: &management::State, pool: PoolId, node: NodeId, address: &str) -> ClaimFields {
    ClaimFields {
        network: NET,
        realm: REALM,
        pool,
        node,
        address: address.parse().unwrap(),
        kind: ClaimKind::Dynamic,
        policy_epoch: epoch(gov, pool),
        generation: 1,
        valid_until: NOW + 600,
        authority_proof: [0; 32],
    }
}

#[test]
fn claim_codec_is_exact_and_rejects_structural_violations() {
    let lab = lab();
    let mut state = State::new(NET, host().id(), REALM).unwrap();
    let claim = state
        .propose(
            &host(),
            &lab.gov,
            allocation(POOL4, lab.host_cap),
            None,
            NOW,
            0,
        )
        .unwrap();
    let bytes = claim.encode().unwrap();
    assert_eq!(CLAIM_LEN, 272);
    assert_eq!(bytes.len(), CLAIM_LEN);
    assert_eq!(Claim::decode(&bytes).unwrap(), claim);
    claim.verify().unwrap();

    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(matches!(
        Claim::decode(&trailing),
        Err(Error::Invalid("M8_BAD_CLAIM_LENGTH"))
    ));
    assert!(Claim::decode(&bytes[..CLAIM_LEN - 1]).is_err());
    let mut schema = bytes.clone();
    schema[5] ^= 2;
    assert!(matches!(
        Claim::decode(&schema),
        Err(Error::Invalid("M8_BAD_CLAIM_SCHEMA"))
    ));
    let mut tampered = bytes.clone();
    tampered[120] ^= 1;
    assert!(Claim::decode(&tampered).unwrap().verify().is_err());
    let mut family = bytes.clone();
    family[102] = 5;
    assert!(matches!(
        Claim::decode(&family),
        Err(Error::Invalid("M8_BAD_FAMILY"))
    ));
    let mut static_kind = bytes.clone();
    static_kind[119] = ClaimKind::Static as u8;
    assert!(matches!(
        Claim::decode(&static_kind),
        Err(Error::Invalid("M8_BAD_CLAIM_KIND"))
    ));

    let mut bad = claim.fields();
    bad.kind = ClaimKind::Vip;
    assert!(Claim::signed(&host(), bad).is_err());
    let mut bad = claim.fields();
    bad.generation = 0;
    assert!(Claim::signed(&host(), bad).is_err());
    let mut bad = claim.fields();
    bad.node = [0; 32];
    assert!(Claim::signed(&host(), bad).is_err());
    let mut bad = claim.fields();
    bad.address = "127.0.0.1".parse().unwrap();
    assert!(Claim::signed(&host(), bad).is_err());
    let mut bad = claim.fields();
    bad.address = "2001:db8::1".parse().unwrap();
    assert!(Claim::signed(&host(), bad).is_err());
}

#[test]
fn authority_requires_pool_kind_capability_node_and_realm() {
    let lab = lab();
    let mut state = State::new(NET, host().id(), REALM).unwrap();
    let good = state
        .propose(
            &host(),
            &lab.gov,
            allocation(POOL4, lab.host_cap),
            None,
            NOW,
            0,
        )
        .unwrap();
    let base = fields(&lab.gov, POOL4, peer().id(), "10.0.0.7");

    // A valid signature from a node that does not own the claim.
    let mut claimed = base;
    claimed.authority_proof = lab.host_cap;
    let stolen = Claim::signed(&host(), claimed).unwrap();
    assert!(matches!(
        state.accept(stolen, &lab.gov, NOW, 0),
        Err(Error::Invalid("M8_CLAIM_AUTHOR"))
    ));
    // The proof must be the author's own grant of allocate_addresses on this pool.
    let mut claimed = base;
    claimed.node = host().id();
    claimed.authority_proof = lab.peer_cap;
    let foreign = Claim::signed(&host(), claimed).unwrap();
    assert!(matches!(
        state.accept(foreign, &lab.gov, NOW, 0),
        Err(Error::Invalid("M8_PROOF_SUBJECT"))
    ));
    // Unknown pool, wrong pool kind, stale policy epoch, address outside the pool.
    let mut claimed = base;
    claimed.pool = [0x2f; 16];
    claimed.node = host().id();
    claimed.authority_proof = lab.host_cap;
    assert!(matches!(
        state.accept(Claim::signed(&host(), claimed).unwrap(), &lab.gov, NOW, 0),
        Err(Error::Invalid("M8_UNKNOWN_POOL"))
    ));
    let mut claimed = base;
    claimed.pool = POOL_GUEST;
    claimed.address = "10.9.0.7".parse().unwrap();
    claimed.node = host().id();
    claimed.authority_proof = lab.host_cap;
    assert!(matches!(
        state.accept(Claim::signed(&host(), claimed).unwrap(), &lab.gov, NOW, 0),
        Err(Error::Invalid("M8_POOL_KIND"))
    ));
    let mut claimed = base;
    claimed.policy_epoch = EPOCH;
    claimed.node = host().id();
    claimed.authority_proof = lab.host_cap;
    assert!(matches!(
        state.accept(Claim::signed(&host(), claimed).unwrap(), &lab.gov, NOW, 0),
        Err(Error::Invalid("M8_STALE_POLICY_EPOCH"))
    ));
    let mut claimed = base;
    claimed.address = "10.0.5.7".parse().unwrap();
    claimed.node = host().id();
    claimed.authority_proof = lab.host_cap;
    assert!(matches!(
        state.accept(Claim::signed(&host(), claimed).unwrap(), &lab.gov, NOW, 0),
        Err(Error::Invalid("M8_OUT_OF_POOL"))
    ));
    // A claim of one realm never enters another realm's view.
    let mut other = State::new(NET, host().id(), [0x13; 16]).unwrap();
    assert!(matches!(
        other.accept(good, &lab.gov, NOW, 0),
        Err(Error::Invalid("M8_BAD_REALM"))
    ));
}

#[test]
fn dual_stack_candidates_observe_before_active() {
    let lab = lab();
    let mut state = State::new(NET, host().id(), REALM).unwrap();
    let v4 = state
        .propose(
            &host(),
            &lab.gov,
            allocation(POOL4, lab.host_cap),
            None,
            NOW,
            0,
        )
        .unwrap();
    let v6 = state
        .propose(
            &host(),
            &lab.gov,
            allocation(POOL6, lab.host_cap),
            None,
            NOW,
            0,
        )
        .unwrap();
    assert!(v4.address.is_ipv4() && v6.address.is_ipv6());
    let pool4 = validate_pool(REALM, "10.0.0.0".parse().unwrap(), 24).unwrap();
    let pool6 = validate_pool(REALM, "fd00:1::".parse().unwrap(), 64).unwrap();
    assert!(pool4.contains(v4.address) && pool4.usable(v4.address));
    assert!(pool6.contains(v6.address) && pool6.usable(v6.address));
    assert!(state.active().is_empty());
    assert!(
        state
            .entries()
            .iter()
            .all(|entry| entry.phase == Phase::Tentative)
    );

    let revision = state.revision();
    state.tick(&lab.gov, NOW, 1000).unwrap();
    assert_eq!(state.revision(), revision);
    assert!(state.active().is_empty());
    state.tick(&lab.gov, NOW, OBSERVE_MS).unwrap();
    assert_eq!(state.active().len(), 2);
    assert_eq!(state.owner(v4.address), Some(host().id()));
    assert_eq!(state.owner(v6.address), Some(host().id()));
    assert_ne!(state.revision(), revision);
}

fn static_lab() -> (Lab, u64) {
    let mut lab = lab();
    let mut seq = 100;
    for claim in [STATIC_A, STATIC_B] {
        seal(
            &mut lab.gov,
            &mut seq,
            Action::ReserveAddress(ReserveAddress {
                claim,
                realm: REALM,
                pool: POOL4,
                node: host().id(),
                address: STATIC_IP.parse().unwrap(),
                kind: ClaimKind::Static,
                generation: 1,
                valid_until: PERMANENT,
            }),
        );
    }
    (lab, seq)
}

#[test]
fn two_static_reservations_freeze_until_governance_releases_one() {
    let (mut lab, mut seq) = static_lab();
    let mut state = State::new(NET, host().id(), REALM).unwrap();
    state.tick(&lab.gov, NOW, 0).unwrap();
    state.tick(&lab.gov, NOW, OBSERVE_MS).unwrap();
    assert!(state.active().is_empty());
    assert_eq!(
        state
            .entries()
            .iter()
            .map(|entry| entry.phase)
            .collect::<Vec<_>>(),
        vec![Phase::Conflict, Phase::Conflict]
    );
    assert_eq!(state.owner(STATIC_IP.parse().unwrap()), None);

    // Only governance may resolve a static conflict; the survivor observes again.
    seal(
        &mut lab.gov,
        &mut seq,
        Action::ReleaseAddress(ReleaseAddress { claim: STATIC_A }),
    );
    state.tick(&lab.gov, NOW, OBSERVE_MS + 1).unwrap();
    assert!(state.active().is_empty());
    state.tick(&lab.gov, NOW, OBSERVE_MS * 2 + 10).unwrap();
    assert_eq!(state.active().len(), 1);
    assert_eq!(state.owner(STATIC_IP.parse().unwrap()), Some(host().id()));
}

#[test]
fn a_confirmed_static_pins_its_owner_and_replay_cannot_restore_dynamic() {
    let mut lab = lab();
    let mut sequence = 100;
    let mut state = State::new(NET, host().id(), REALM).unwrap();
    let mut input = fields(&lab.gov, POOL4, host().id(), "10.0.0.61");
    input.authority_proof = lab.host_cap;
    let dynamic = Claim::signed(&host(), input).unwrap();
    let id = dynamic.id().unwrap();
    state.accept(dynamic, &lab.gov, NOW, 0).unwrap();
    state.tick(&lab.gov, NOW, OBSERVE_MS).unwrap();
    seal(
        &mut lab.gov,
        &mut sequence,
        Action::ReserveAddress(ReserveAddress {
            claim: STATIC_A,
            realm: REALM,
            pool: POOL4,
            node: host().id(),
            address: "10.0.0.62".parse().unwrap(),
            kind: ClaimKind::Static,
            generation: 1,
            valid_until: PERMANENT,
        }),
    );
    state.tick(&lab.gov, NOW, OBSERVE_MS + 1).unwrap();
    assert_eq!(state.owner(input.address), None);
    assert_eq!(
        state
            .entries()
            .iter()
            .find(|entry| entry.id == id)
            .unwrap()
            .phase,
        Phase::Released
    );
    state
        .accept(dynamic, &lab.gov, NOW, OBSERVE_MS + 1)
        .unwrap();
    input.generation = 2;
    assert!(matches!(
        state.accept(
            Claim::signed(&host(), input).unwrap(),
            &lab.gov,
            NOW,
            OBSERVE_MS + 1
        ),
        Err(Error::Invalid("M8_STATIC_PINNED"))
    ));
    state.tick(&lab.gov, NOW, 2 * OBSERVE_MS + 1).unwrap();
    assert_eq!(state.owner("10.0.0.62".parse().unwrap()), Some(host().id()));
}

#[test]
fn static_versions_replace_routes_without_colliding_with_signed_claim_ids() {
    let mut lab = lab();
    let mut sequence = 100;
    let mut state = State::new(NET, host().id(), REALM).unwrap();
    let mut input = fields(&lab.gov, POOL4, peer().id(), "10.0.0.51");
    input.authority_proof = lab.peer_cap;
    let dynamic = Claim::signed(&peer(), input).unwrap();
    let reservation = dynamic.id().unwrap();
    state.accept(dynamic, &lab.gov, NOW, 0).unwrap();
    state.tick(&lab.gov, NOW, OBSERVE_MS).unwrap();
    let root_reservation = |address: &str, generation| {
        Action::ReserveAddress(ReserveAddress {
            claim: reservation,
            realm: REALM,
            pool: POOL4,
            node: host().id(),
            address: address.parse().unwrap(),
            kind: ClaimKind::Static,
            generation,
            valid_until: PERMANENT,
        })
    };
    seal(
        &mut lab.gov,
        &mut sequence,
        root_reservation("10.0.0.52", 1),
    );
    state.tick(&lab.gov, NOW, OBSERVE_MS).unwrap();
    state.tick(&lab.gov, NOW, 2 * OBSERVE_MS).unwrap();
    assert_eq!(state.owner("10.0.0.51".parse().unwrap()), Some(peer().id()));
    assert_eq!(state.owner("10.0.0.52".parse().unwrap()), Some(host().id()));
    seal(
        &mut lab.gov,
        &mut sequence,
        root_reservation("10.0.0.53", 2),
    );
    state.tick(&lab.gov, NOW, 2 * OBSERVE_MS + 1).unwrap();
    assert_eq!(state.owner("10.0.0.52".parse().unwrap()), None);
    state.tick(&lab.gov, NOW, 3 * OBSERVE_MS + 1).unwrap();
    assert_eq!(state.owner("10.0.0.53".parse().unwrap()), Some(host().id()));
    assert_eq!(state.owner("10.0.0.51".parse().unwrap()), Some(peer().id()));
}

#[test]
fn merged_partition_withdraws_routes_and_renumbers_the_loser() {
    let lab = lab();
    let (local, local_cap, rival_identity, rival_cap) = if host().id() < peer().id() {
        (peer(), lab.peer_cap, host(), lab.host_cap)
    } else {
        (host(), lab.host_cap, peer(), lab.peer_cap)
    };
    let mut state = State::new(NET, local.id(), REALM).unwrap();
    let mine = state
        .propose(&local, &lab.gov, allocation(POOL4, local_cap), None, NOW, 0)
        .unwrap();
    state.tick(&lab.gov, NOW, OBSERVE_MS).unwrap();
    assert_eq!(state.owner(mine.address), Some(local.id()));

    let mut rival_fields = fields(&lab.gov, POOL4, rival_identity.id(), "10.0.0.42");
    rival_fields.address = mine.address;
    rival_fields.authority_proof = rival_cap;
    let rival = Claim::signed(&rival_identity, rival_fields).unwrap();
    state.accept(rival, &lab.gov, NOW, OBSERVE_MS).unwrap();

    // Every conflicting route leaves the view; the smaller node keeps the address but
    // has to observe again, so nothing is ACTIVE in the merge round.
    assert!(state.active().is_empty());
    let mine_id = mine.id().unwrap();
    assert_eq!(
        state
            .entries()
            .iter()
            .find(|entry| entry.id == mine_id)
            .unwrap()
            .phase,
        Phase::Renumbering
    );
    assert_eq!(state.owner(mine.address), None);

    state.tick(&lab.gov, NOW, OBSERVE_MS * 2).unwrap();
    assert_eq!(state.active().len(), 1);
    assert_eq!(state.owner(mine.address), Some(rival_identity.id()));

    // The loser renumbers with its own key, avoids the taken address and is bounded.
    let renumbered = state
        .propose(
            &local,
            &lab.gov,
            allocation(POOL4, local_cap),
            None,
            NOW,
            OBSERVE_MS * 2,
        )
        .unwrap();
    assert_ne!(renumbered.address, mine.address);
    assert_eq!(renumbered.generation, mine.generation + 1);
    state.tick(&lab.gov, NOW, OBSERVE_MS * 3).unwrap();
    assert_eq!(state.owner(renumbered.address), Some(local.id()));
    assert_eq!(state.owner(mine.address), Some(rival_identity.id()));
}

#[test]
fn expiry_and_generation_floors_never_revive() {
    let lab = lab();
    let mut state = State::new(NET, host().id(), REALM).unwrap();
    let mut short = fields(&lab.gov, POOL4, host().id(), "10.0.0.33");
    short.authority_proof = lab.host_cap;
    short.valid_until = NOW + 10;
    let claim = Claim::signed(&host(), short).unwrap();
    state.accept(claim, &lab.gov, NOW, 0).unwrap();
    state.tick(&lab.gov, NOW, OBSERVE_MS).unwrap();
    assert_eq!(state.owner(claim.address), Some(host().id()));

    state.tick(&lab.gov, NOW + 10, OBSERVE_MS + 1).unwrap();
    assert_eq!(state.entries()[0].phase, Phase::Expired);
    assert!(state.active().is_empty());
    // An observed expiry survives a wall-clock rollback.
    state.tick(&lab.gov, NOW, 0).unwrap();
    assert_eq!(state.entries()[0].phase, Phase::Expired);

    // The same generation may not be rewritten with another claim id.
    let mut rewrite = short;
    rewrite.address = "10.0.0.34".parse().unwrap();
    rewrite.valid_until = NOW + 600;
    assert!(matches!(
        state.accept(Claim::signed(&host(), rewrite).unwrap(), &lab.gov, NOW, 0),
        Err(Error::Invalid("M8_GENERATION_EQUIVOCATION"))
    ));
    // A higher generation replaces the lineage; the old generation is stale forever.
    let mut renew = short;
    renew.generation = 2;
    renew.valid_until = NOW + 600;
    state
        .accept(Claim::signed(&host(), renew).unwrap(), &lab.gov, NOW, 0)
        .unwrap();
    let mut stale = short;
    stale.address = "10.0.0.35".parse().unwrap();
    stale.valid_until = NOW + 600;
    assert!(matches!(
        state.accept(Claim::signed(&host(), stale).unwrap(), &lab.gov, NOW, 0),
        Err(Error::Invalid("M8_STALE_GENERATION"))
    ));
}

#[test]
fn local_image_restores_floors_and_restarts_observation() {
    let lab = lab();
    let mut state = State::new(NET, host().id(), REALM).unwrap();
    state
        .propose(
            &host(),
            &lab.gov,
            allocation(POOL4, lab.host_cap),
            None,
            NOW,
            0,
        )
        .unwrap();
    let image = state.encode_store().unwrap();
    assert!(State::decode_store(&image, &lab.gov, peer().id(), REALM, NOW, 0).is_err());
    assert!(State::decode_store(&image, &lab.gov, host().id(), [0x13; 16], NOW, 0).is_err());
    let mut restored = State::decode_store(&image, &lab.gov, host().id(), REALM, NOW, 500).unwrap();
    assert_eq!(restored.entries()[0].phase, Phase::Tentative);
    restored.tick(&lab.gov, NOW, 500 + OBSERVE_MS - 1).unwrap();
    assert!(restored.active().is_empty());
    restored.tick(&lab.gov, NOW, 500 + OBSERVE_MS).unwrap();
    assert_eq!(restored.active().len(), 1);

    let mut expired = restored.clone();
    expired
        .tick(&lab.gov, NOW + 3600, 500 + OBSERVE_MS)
        .unwrap();
    assert_eq!(expired.entries()[0].phase, Phase::Expired);
    assert!(expired.ensure_successor(&restored).is_ok());
    assert!(matches!(
        restored.ensure_successor(&expired),
        Err(Error::Invalid("M8_FLOOR_REGRESSION"))
    ));
}

#[test]
fn restored_observation_uses_the_new_process_clock_origin() {
    let lab = lab();
    let mut state = State::new(NET, host().id(), REALM).unwrap();
    state
        .propose(
            &host(),
            &lab.gov,
            allocation(POOL4, lab.host_cap),
            None,
            NOW,
            86_400_000,
        )
        .unwrap();
    let image = state.encode_store().unwrap();
    let mut restored = State::decode_store(&image, &lab.gov, host().id(), REALM, NOW, 0).unwrap();
    restored
        .propose(
            &host(),
            &lab.gov,
            allocation(POOL6, lab.host_cap),
            None,
            NOW,
            1,
        )
        .unwrap();
    assert!(restored.active().is_empty());
    assert_eq!(restored.clock, 86_400_001);
    restored.tick(&lab.gov, NOW, OBSERVE_MS - 1).unwrap();
    assert!(restored.active().is_empty());
    restored.tick(&lab.gov, NOW, OBSERVE_MS).unwrap();
    assert_eq!(restored.active().len(), 1);
    restored.ensure_successor(&state).unwrap();
}

#[test]
fn guest_lease_is_minted_locally_and_bounded() {
    let lab = lab();
    let mut state = State::new(NET, host().id(), REALM).unwrap();
    // A peer-supplied Guest claim never counts without a locally verified lease.
    let mut claimed = fields(&lab.gov, POOL_GUEST, guest().id(), "10.9.0.5");
    claimed.kind = ClaimKind::Guest;
    claimed.valid_until = NOW + 120;
    claimed.authority_proof = lab.host_cap;
    assert!(matches!(
        state.accept(Claim::signed(&host(), claimed).unwrap(), &lab.gov, NOW, 0),
        Err(Error::Invalid("M8_GUEST_LEASE_MISSING"))
    ));
    assert!(matches!(
        state.propose(
            &host(),
            &lab.gov,
            allocation(POOL_GUEST, lab.host_cap),
            Some(guest().id()),
            NOW,
            0
        ),
        Err(Error::Invalid("M8_GUEST_LEASE_MISSING"))
    ));
    let lease = GuestLease {
        network: NET,
        node: guest().id(),
        principal: management::principal_id(&host().public()),
        resource: GUEST_RESOURCE,
        expires: NOW + 200,
    };
    let mut foreign = State::new([0x5b; 32], host().id(), REALM).unwrap();
    assert!(matches!(
        foreign.set_guest_leases(vec![lease]),
        Err(Error::Invalid("M8_BAD_GUEST_LEASE"))
    ));

    state.set_guest_leases(vec![lease]).unwrap();
    let claim = state
        .propose(
            &host(),
            &lab.gov,
            allocation(POOL_GUEST, lab.host_cap),
            Some(guest().id()),
            NOW,
            0,
        )
        .unwrap();
    assert_eq!(claim.node, guest().id());
    assert_eq!(claim.kind, ClaimKind::Guest);
    // min(pool 300s, GuestPolicy 120s, lease 200s)
    assert_eq!(claim.valid_until, NOW + 120);
    state.tick(&lab.gov, NOW, OBSERVE_MS).unwrap();
    assert_eq!(state.owner(claim.address), Some(guest().id()));

    let mut longer = claimed;
    longer.valid_until = NOW + 201;
    longer.generation = 2;
    assert!(matches!(
        state.accept(
            Claim::signed(&host(), longer).unwrap(),
            &lab.gov,
            NOW,
            OBSERVE_MS
        ),
        Err(Error::Invalid("M8_GUEST_LEASE_EXCEEDED"))
    ));
    // A Guest is never a formal member, and a member never becomes one by claiming.
    state
        .set_guest_leases(vec![
            lease,
            GuestLease {
                node: host().id(),
                ..lease
            },
        ])
        .unwrap();
    let mut member_guest = fields(&lab.gov, POOL_GUEST, host().id(), "10.9.0.6");
    member_guest.kind = ClaimKind::Guest;
    member_guest.valid_until = NOW + 60;
    member_guest.authority_proof = lab.host_cap;
    assert!(matches!(
        state.accept(
            Claim::signed(&host(), member_guest).unwrap(),
            &lab.gov,
            NOW,
            OBSERVE_MS
        ),
        Err(Error::Invalid("M8_GUEST_IS_MEMBER"))
    ));
}

#[test]
fn renumbering_attempts_are_bounded_and_fail_closed() {
    let lab = lab();
    let mut state = State::new(NET, host().id(), REALM).unwrap();
    let first = state
        .propose(
            &host(),
            &lab.gov,
            allocation(POOL_SMALL, lab.host_cap),
            None,
            NOW,
            0,
        )
        .unwrap();
    state.tick(&lab.gov, NOW, OBSERVE_MS).unwrap();
    let second = state
        .propose(
            &peer(),
            &lab.gov,
            allocation(POOL_SMALL, lab.peer_cap),
            None,
            NOW,
            OBSERVE_MS,
        )
        .unwrap();
    assert_ne!(first.address, second.address);
    state.tick(&lab.gov, NOW, OBSERVE_MS * 2).unwrap();
    assert_eq!(state.active().len(), 2);
    // A /30 has two usable addresses; the third node stops after its bounded attempts.
    assert!(matches!(
        state.propose(
            &third(),
            &lab.gov,
            allocation(POOL_SMALL, lab.third_cap),
            None,
            NOW,
            OBSERVE_MS * 2
        ),
        Err(Error::Invalid("M8_ATTEMPTS"))
    ));
    state.tick(&lab.gov, NOW, OBSERVE_MS * 3).unwrap();
    assert_eq!(state.active().len(), 2);
}

#[test]
fn root_offline_and_admin_revocation_keep_a_confirmed_static() {
    let mut lab = lab();
    let mut seq = 100;
    seal(
        &mut lab.gov,
        &mut seq,
        Action::ReserveAddress(ReserveAddress {
            claim: STATIC_A,
            realm: REALM,
            pool: POOL4,
            node: host().id(),
            address: STATIC_IP.parse().unwrap(),
            kind: ClaimKind::Static,
            generation: 1,
            valid_until: PERMANENT,
        }),
    );
    // Revoking an unrelated administrator capability withdraws no confirmed static.
    let grant = seal(
        &mut lab.gov,
        &mut seq,
        Action::GrantCapability(GrantCapability {
            subject: management::principal_id(&admin().public()),
            mask: ALLOCATE_ADDRESSES,
            scope: Scope::Network,
            not_before: NOW,
            expires: PERMANENT,
        }),
    );
    seal(
        &mut lab.gov,
        &mut seq,
        Action::RevokeCapability(RevokeCapability { grant }),
    );
    let mut state = State::new(NET, host().id(), REALM).unwrap();
    state.tick(&lab.gov, NOW, 0).unwrap();
    state.tick(&lab.gov, NOW, OBSERVE_MS).unwrap();
    assert_eq!(state.owner(STATIC_IP.parse().unwrap()), Some(host().id()));
}

#[test]
fn pool_validation_rejects_vip_non_ula_and_overlaps() {
    assert!(matches!(
        validate_pool(REALM, "198.18.0.0".parse().unwrap(), 16),
        Err(Error::Invalid("M8_VIP_OVERLAP"))
    ));
    assert!(matches!(
        validate_pool(REALM, "2001:db8::".parse().unwrap(), 64),
        Err(Error::Invalid("M8_BAD_ADDRESS"))
    ));
    assert!(matches!(
        validate_pool(REALM, "fd6e:6d36::".parse().unwrap(), 64),
        Err(Error::Invalid("M8_VIP_OVERLAP"))
    ));
    assert!(matches!(
        validate_pool(REALM, "10.0.0.1".parse().unwrap(), 24),
        Err(Error::Invalid("M8_BAD_PREFIX"))
    ));
    assert!(matches!(
        validate_pool([0; 16], "10.0.0.0".parse().unwrap(), 24),
        Err(Error::Invalid("M8_ZERO_REALM"))
    ));
    assert!(matches!(
        validate_pool(REALM, "fd00:1::".parse().unwrap(), 40),
        Err(Error::Invalid("M8_BAD_PREFIX"))
    ));
    assert!(validate_pool(REALM, "fd00:1::".parse().unwrap(), 64).is_ok());
    assert!(validate_pool(REALM, "10.0.0.0".parse().unwrap(), 31).is_ok());
    assert!(validate_pool(REALM, "10.0.0.0".parse().unwrap(), 32).is_ok());
    let single = validate_pool(REALM, "10.0.0.0".parse().unwrap(), 32).unwrap();
    assert!(single.usable("10.0.0.0".parse().unwrap()));
    let pair = validate_pool(REALM, "10.0.0.0".parse().unwrap(), 31).unwrap();
    assert!(pair.usable("10.0.0.0".parse().unwrap()));
    assert!(pair.usable("10.0.0.1".parse().unwrap()));

    let (prefix, length) = random_ula48().unwrap();
    assert_eq!(length, 48);
    assert_eq!(prefix.octets()[0], 0xfd);
    assert!(validate_pool(REALM, IpAddr::V6(prefix), 48).is_ok());

    let lab = lab();
    let mut pools = vec![
        lab.gov.pool(&POOL4).unwrap(),
        lab.gov.pool(&POOL_SMALL).unwrap(),
        lab.gov.pool(&POOL6).unwrap(),
        lab.gov.pool(&POOL_GUEST).unwrap(),
    ];
    assert!(validate_pools(&pools).is_ok());
    let mut overlapping = lab.gov.pool(&POOL4).unwrap();
    overlapping.pool = [0x2e; 16];
    overlapping.address = "10.0.0.128".parse().unwrap();
    overlapping.prefix_len = 25;
    pools.push(overlapping);
    assert!(matches!(
        validate_pools(&pools),
        Err(Error::Invalid("M8_POOL_OVERLAP"))
    ));
}
