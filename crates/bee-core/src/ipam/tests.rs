//! Bounded core cases for the pure IPAM: no network, no files, no kernel claims.

use super::*;
use crate::identity::Identity;
use crate::management::{
    self, ALLOCATE_ADDRESSES, Action, AddMember, AddressClaimId, AddressClaimKind, GrantCapability,
    OpId, OperationClaims, PERMANENT, PoolId, PoolKind, RealmId, ReleaseAddress, ReserveAddress,
    RevokeCapability, Scope, SetGuestPolicy, SetIpPool,
};
use crate::{Error, IpamError, ManagementStateError, NetworkId, NodeId, StoreError};
use std::net::IpAddr;

const NET: NetworkId = [0x5a; 6];
const REALM: RealmId = RealmId::new([0x11; 16]).unwrap();
const NOW: u64 = 1_800_000_000;
const POOL4: PoolId = PoolId::new([0x21; 16]).unwrap();
const POOL6: PoolId = PoolId::new([0x22; 16]).unwrap();
const POOL_GUEST: PoolId = PoolId::new([0x23; 16]).unwrap();
const POOL_SMALL: PoolId = PoolId::new([0x24; 16]).unwrap();
const POOL_GUEST6: PoolId = PoolId::new([0x25; 16]).unwrap();
const GUEST_RESOURCE: management::ResourceId = management::ResourceId::new([0x31; 16]).unwrap();
const GUEST_GRANT: [u8; 32] = [0x32; 32];
const STATIC_A: AddressClaimId = AddressClaimId::new([0x41; 32]).unwrap();
const STATIC_B: AddressClaimId = AddressClaimId::new([0x42; 32]).unwrap();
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

fn op_claims(seq: u64) -> OperationClaims {
    OperationClaims {
        network: NET,
        epoch: EPOCH,
        author_seq: seq,
        issued: NOW,
        expires: PERMANENT,
        capability_proof: crate::management::OpId::NONE,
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
                group: None,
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
        pool(POOL_GUEST6, "fd00:9::", 64, PoolKind::Guest, 300),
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

fn allocation(pool: PoolId, authority_proof: impl Into<AuthorityProof>) -> Allocation {
    Allocation {
        pool,
        authority_proof: authority_proof.into(),
    }
}

fn fields(
    gov: &management::State,
    pool: PoolId,
    node: NodeId,
    address: &str,
) -> AddressClaimFields {
    AddressClaimFields {
        network: NET,
        realm: REALM,
        pool,
        node,
        address: address.parse().unwrap(),
        kind: AddressClaimKind::Dynamic,
        policy_epoch: epoch(gov, pool),
        generation: 1,
        valid_until: NOW + 600,
        authority_proof: AuthorityProof::EMPTY,
    }
}

/// The host principal that signs for a Guest, plus its local lease facts.
fn allocator() -> management::PrincipalId {
    management::principal_id(&host().public())
}

fn cap(index: usize) -> AuthorityProof {
    guest_proof(NET, GUEST_GRANT, index).unwrap()
}

/// The lease fact the Core Guest state mints after the full service and management checks.
fn guest_lease(index: usize, node: NodeId, expires: u64) -> GuestLease {
    bounded_lease(index, node, expires, expires)
}

/// A lease whose narrowed local fact retires before its immutable signed Grant expiry.
fn bounded_lease(index: usize, node: NodeId, expires: u64, grant_expires: u64) -> GuestLease {
    GuestLease::from_verified(
        NET,
        node,
        allocator(),
        GUEST_RESOURCE,
        (expires, grant_expires),
        cap(index),
    )
    .unwrap()
}

fn floor_proofs(state: &State) -> Vec<(AuthorityProof, u64)> {
    let mut floors: Vec<(AuthorityProof, u64)> = state
        .floors
        .iter()
        .map(|(key, floor)| (key.proof, floor.generation))
        .collect();
    floors.sort();
    floors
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
    assert_eq!(CLAIM_LEN, 246);
    assert_eq!(bytes.len(), CLAIM_LEN);
    assert_eq!(AddressClaim::decode(&bytes).unwrap(), claim);
    claim.verify().unwrap();

    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(matches!(
        AddressClaim::decode(&trailing),
        Err(Error::Decode(DecodeError::InvalidLength {
            field: "address claim",
            ..
        }))
    ));
    assert!(AddressClaim::decode(&bytes[..CLAIM_LEN - 1]).is_err());
    let mut schema = bytes.clone();
    schema[5] ^= 2;
    assert!(matches!(
        AddressClaim::decode(&schema),
        Err(Error::Decode(DecodeError::OutOfRange {
            field: "address claim schema",
            ..
        }))
    ));
    let mut tampered = bytes.clone();
    tampered[94] ^= 1;
    assert!(AddressClaim::decode(&tampered).unwrap().verify().is_err());
    let mut family = bytes.clone();
    family[76] = 5;
    assert!(matches!(
        AddressClaim::decode(&family),
        Err(Error::Decode(DecodeError::OutOfRange {
            field: "claim address family",
            ..
        }))
    ));
    let mut static_kind = bytes.clone();
    static_kind[93] = AddressClaimKind::Static as u8;
    assert!(matches!(
        AddressClaim::decode(&static_kind),
        Err(Error::Decode(DecodeError::InvalidValue {
            field: "address claim kind",
            ..
        }))
    ));

    let mut bad = claim.fields();
    bad.kind = AddressClaimKind::Vip;
    assert!(AddressClaim::signed(&host(), bad).is_err());
    let mut bad = claim.fields();
    bad.generation = 0;
    assert!(AddressClaim::signed(&host(), bad).is_err());
    let mut bad = claim.fields();
    bad.node = [0; 32];
    assert!(AddressClaim::signed(&host(), bad).is_err());
    let mut bad = claim.fields();
    bad.address = "127.0.0.1".parse().unwrap();
    assert!(AddressClaim::signed(&host(), bad).is_err());
    let mut bad = claim.fields();
    bad.address = "2001:db8::1".parse().unwrap();
    assert!(AddressClaim::signed(&host(), bad).is_err());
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
    claimed.authority_proof = lab.host_cap.into();
    let stolen = AddressClaim::signed(&host(), claimed).unwrap();
    assert!(matches!(
        state.accept(stolen, &lab.gov, NOW, 0),
        Err(Error::Governance(GovernanceError::ProofSubjectMismatch))
    ));
    // The proof must be the author's own grant of allocate_addresses on this pool.
    let mut claimed = base;
    claimed.node = host().id();
    claimed.authority_proof = lab.peer_cap.into();
    let foreign = AddressClaim::signed(&host(), claimed).unwrap();
    assert!(matches!(
        state.accept(foreign, &lab.gov, NOW, 0),
        Err(Error::Governance(GovernanceError::ProofSubjectMismatch))
    ));
    // Unknown pool, wrong pool kind, stale policy epoch, address outside the pool.
    let mut claimed = base;
    claimed.pool = [0x2f; 16].try_into().unwrap();
    claimed.node = host().id();
    claimed.authority_proof = lab.host_cap.into();
    assert!(matches!(
        state.accept(
            AddressClaim::signed(&host(), claimed).unwrap(),
            &lab.gov,
            NOW,
            0
        ),
        Err(Error::ManagementState(ManagementStateError::UnknownPool))
    ));
    let mut claimed = base;
    claimed.pool = POOL_GUEST;
    claimed.address = "10.9.0.7".parse().unwrap();
    claimed.node = host().id();
    claimed.authority_proof = lab.host_cap.into();
    assert!(matches!(
        state.accept(
            AddressClaim::signed(&host(), claimed).unwrap(),
            &lab.gov,
            NOW,
            0
        ),
        Err(Error::Governance(GovernanceError::ScopeForbidden))
    ));
    let mut claimed = base;
    claimed.policy_epoch = EPOCH;
    claimed.node = host().id();
    claimed.authority_proof = lab.host_cap.into();
    assert!(matches!(
        state.accept(
            AddressClaim::signed(&host(), claimed).unwrap(),
            &lab.gov,
            NOW,
            0
        ),
        Err(Error::ManagementState(ManagementStateError::EpochMismatch))
    ));
    let mut claimed = base;
    claimed.address = "10.0.5.7".parse().unwrap();
    claimed.node = host().id();
    claimed.authority_proof = lab.host_cap.into();
    assert!(matches!(
        state.accept(
            AddressClaim::signed(&host(), claimed).unwrap(),
            &lab.gov,
            NOW,
            0
        ),
        Err(Error::Decode(DecodeError::InvalidValue {
            field: "allocated address",
            ..
        }))
    ));
    // A claim of one realm never enters another realm's view.
    let mut other = State::new(NET, host().id(), [0x13; 16].try_into().unwrap()).unwrap();
    assert!(matches!(
        other.accept(good, &lab.gov, NOW, 0),
        Err(Error::ManagementState(ManagementStateError::RealmMismatch))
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
    let pool4 = validate_pool("10.0.0.0".parse().unwrap(), 24).unwrap();
    let pool6 = validate_pool("fd00:1::".parse().unwrap(), 64).unwrap();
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

#[test]
fn member_allocation_discovery_filters_authority_realm_kind_and_time() {
    let mut lab = lab();
    let mut seq = 100;
    seal(
        &mut lab.gov,
        &mut seq,
        Action::SetIpPool(SetIpPool {
            pool: [0x10; 16].try_into().unwrap(),
            realm: [0x12; 16].try_into().unwrap(),
            address: "10.8.0.0".parse().unwrap(),
            prefix_len: 24,
            kind: PoolKind::Member,
            lease_secs: 300,
        }),
    );
    let state = State::new(NET, host().id(), REALM).unwrap();
    let expected = [POOL4, POOL6, POOL_SMALL].map(|pool| allocation(pool, lab.host_cap));
    assert_eq!(
        state.eligible_member_allocations(&host(), &lab.gov, NOW),
        expected
    );

    let grant = seal(
        &mut lab.gov,
        &mut seq,
        Action::GrantCapability(GrantCapability {
            subject: management::principal_id(&admin().public()),
            mask: ALLOCATE_ADDRESSES,
            scope: Scope::Resource(POOL6.resource()),
            not_before: NOW + 1,
            expires: NOW + 100,
        }),
    );
    let add_admin = |data, expires| {
        Action::AddMember(AddMember {
            group: None,
            node: admin().id(),
            expires,
            relay: true,
            data,
        })
    };
    let mut relay_only = lab.gov.clone();
    seal(&mut relay_only, &mut seq, add_admin(false, PERMANENT));
    assert!(
        state
            .eligible_member_allocations(&admin(), &relay_only, NOW + 1)
            .is_empty()
    );
    let mut expiring_member = lab.gov.clone();
    seal(&mut expiring_member, &mut seq, add_admin(true, NOW + 2));
    assert_eq!(
        state.eligible_member_allocations(&admin(), &expiring_member, NOW + 1),
        [allocation(POOL6, grant)]
    );
    assert!(
        state
            .eligible_member_allocations(&admin(), &expiring_member, NOW + 2)
            .is_empty()
    );
    seal(&mut lab.gov, &mut seq, add_admin(true, PERMANENT));
    assert!(
        state
            .eligible_member_allocations(&admin(), &lab.gov, NOW)
            .is_empty()
    );
    assert_eq!(
        state.eligible_member_allocations(&admin(), &lab.gov, NOW + 1),
        [allocation(POOL6, grant)]
    );
    assert!(
        state
            .eligible_member_allocations(&admin(), &lab.gov, NOW + 100)
            .is_empty()
    );
    assert!(
        state
            .eligible_member_allocations(&guest(), &lab.gov, NOW + 1)
            .is_empty()
    );
    let mut advanced = state.clone();
    advanced.tick(&lab.gov, NOW + 100, 0).unwrap();
    assert!(
        advanced
            .eligible_member_allocations(&admin(), &lab.gov, NOW + 1)
            .is_empty()
    );
}

fn favorite(address: &str, strict: bool) -> DynamicPreference {
    DynamicPreference {
        preferred: Some(address.parse().unwrap()),
        strict,
    }
}

#[test]
fn preferred_ip_validates_before_signing_and_observes_on_clean_changes() {
    let lab = lab();
    let identity = host();
    let mut state = State::new(NET, identity.id(), REALM).unwrap();
    let image = state.encode_store().unwrap();
    for (pool, invalid) in [
        (POOL4, "10.1.0.1"),
        (POOL4, "10.0.0.0"),
        (POOL4, "10.0.0.255"),
        (POOL4, "fd00:1::1"),
        (POOL6, "fd00:1::"),
        (POOL6, "10.0.0.1"),
    ] {
        assert!(matches!(
            state.propose_with_preference(
                &identity,
                &lab.gov,
                allocation(pool, lab.host_cap),
                favorite(invalid, false),
                PERMANENT,
                NOW,
                0
            ),
            Err(Error::Decode(DecodeError::InvalidValue {
                field: "allocated address",
                ..
            }))
        ));
    }
    assert_eq!(state.encode_store().unwrap(), image);
    let allocation = allocation(POOL4, lab.host_cap);
    let preferred = favorite("10.0.0.42", true);
    let claim = state
        .propose_with_preference(&identity, &lab.gov, allocation, preferred, NOW + 10, NOW, 0)
        .unwrap();
    assert_eq!(Some(claim.address), preferred.preferred);
    assert_eq!(claim.valid_until, NOW + 10);
    assert_eq!(state.entries()[0].phase, Phase::Tentative);
    state.tick(&lab.gov, NOW, OBSERVE_MS).unwrap();
    assert_eq!(state.owner(claim.address), Some(identity.id()));
    let renew = state
        .propose_with_preference(
            &identity,
            &lab.gov,
            allocation,
            preferred,
            PERMANENT,
            NOW + 1,
            OBSERVE_MS + 1,
        )
        .unwrap();
    assert_eq!(renew.address, claim.address);
    assert_eq!(renew.valid_until, NOW + 1 + 3600);
    assert_eq!(state.owner(claim.address), Some(identity.id()));

    let next = favorite("10.0.0.43", true);
    let changed = state
        .propose_with_preference(
            &identity,
            &lab.gov,
            allocation,
            next,
            PERMANENT,
            NOW + 1,
            OBSERVE_MS + 2,
        )
        .unwrap();
    assert_eq!(Some(changed.address), next.preferred);
    assert!(state.active().is_empty());
    state.tick(&lab.gov, NOW + 2, 2 * OBSERVE_MS + 2).unwrap();
    assert_eq!(state.active().len(), 1);
    assert_eq!(state.owner(changed.address), Some(identity.id()));
}

#[test]
fn observed_preferred_ip_refuses_or_allocates_an_unoccupied_fallback() {
    let lab = lab();
    let mut origin = State::new(NET, host().id(), REALM).unwrap();
    let strict = favorite("10.0.0.42", true);
    let first = origin
        .propose_with_preference(
            &host(),
            &lab.gov,
            allocation(POOL4, lab.host_cap),
            strict,
            PERMANENT,
            NOW,
            0,
        )
        .unwrap();
    let mut state = State::new(NET, peer().id(), REALM).unwrap();
    state.accept(first, &lab.gov, NOW, 0).unwrap();
    let image = state.encode_store().unwrap();
    let allocation = allocation(POOL4, lab.peer_cap);
    assert!(matches!(
        state.propose_with_preference(&peer(), &lab.gov, allocation, strict, PERMANENT, NOW, 1),
        Err(Error::Ipam(IpamError::PreferredIpConflict))
    ));
    assert_eq!(state.encode_store().unwrap(), image);
    let soft = DynamicPreference {
        strict: false,
        ..strict
    };
    let fallback = state
        .propose_with_preference(&peer(), &lab.gov, allocation, soft, PERMANENT, NOW, 1)
        .unwrap();
    assert_ne!(first.address, fallback.address);
    state.tick(&lab.gov, NOW, OBSERVE_MS + 1).unwrap();
    assert_eq!(state.owner(first.address), Some(host().id()));
    assert_eq!(state.owner(fallback.address), Some(peer().id()));
    let renew = state
        .propose_with_preference(
            &peer(),
            &lab.gov,
            allocation,
            soft,
            PERMANENT,
            NOW + 1,
            OBSERVE_MS + 2,
        )
        .unwrap();
    assert_eq!(renew.address, fallback.address);
}

#[test]
fn preferred_ip_respects_a_confirmed_reservation_before_the_first_tick() {
    let mut lab = lab();
    let preferred = favorite(STATIC_IP, true);
    let address = preferred.preferred.unwrap();
    let mut seq = 100;
    seal(
        &mut lab.gov,
        &mut seq,
        Action::ReserveAddress(ReserveAddress {
            claim: STATIC_A,
            realm: REALM,
            pool: POOL4,
            node: host().id(),
            address,
            kind: AddressClaimKind::Static,
            generation: 1,
            valid_until: PERMANENT,
        }),
    );
    let identity = peer();
    let mut state = State::new(NET, identity.id(), REALM).unwrap();
    let allocation = allocation(POOL4, lab.peer_cap);
    assert!(matches!(
        state.propose_with_preference(
            &identity, &lab.gov, allocation, preferred, PERMANENT, NOW, 0
        ),
        Err(Error::Ipam(IpamError::PreferredIpConflict))
    ));
    assert!(state.entries().is_empty());
    let fallback = state
        .propose_with_preference(
            &identity,
            &lab.gov,
            allocation,
            DynamicPreference {
                strict: false,
                ..preferred
            },
            PERMANENT,
            NOW,
            0,
        )
        .unwrap();
    assert_ne!(fallback.address, address);
    state.tick(&lab.gov, NOW, OBSERVE_MS).unwrap();
    assert_eq!(state.owner(address), Some(host().id()));
    assert_eq!(state.owner(fallback.address), Some(identity.id()));
}

#[test]
fn preferred_renewal_cannot_use_its_old_deadline_after_a_merge() {
    let lab = lab();
    let (winner, win_proof, loser, lose_proof) = if host().id() < peer().id() {
        (host(), lab.host_cap, peer(), lab.peer_cap)
    } else {
        (peer(), lab.peer_cap, host(), lab.host_cap)
    };
    let mut state = State::new(NET, winner.id(), REALM).unwrap();
    let preferred = favorite("10.0.0.42", true);
    let allocation = allocation(POOL4, win_proof);
    let first = state
        .propose_with_preference(&winner, &lab.gov, allocation, preferred, PERMANENT, NOW, 0)
        .unwrap();
    state.tick(&lab.gov, NOW, OBSERVE_MS).unwrap();
    let renewal = state
        .propose_with_preference(
            &winner,
            &lab.gov,
            allocation,
            preferred,
            PERMANENT,
            NOW + 1,
            OBSERVE_MS,
        )
        .unwrap();
    assert_eq!(state.owner(first.address), Some(winner.id()));
    let mut rival = fields(&lab.gov, POOL4, loser.id(), "10.0.0.42");
    rival.authority_proof = lose_proof.into();
    let merged = OBSERVE_MS * 2;
    state
        .accept(
            AddressClaim::signed(&loser, rival).unwrap(),
            &lab.gov,
            NOW + 1,
            merged,
        )
        .unwrap();
    assert!(state.active().is_empty());
    state
        .tick(&lab.gov, NOW + 1, merged + OBSERVE_MS - 1)
        .unwrap();
    assert!(state.active().is_empty());
    state.tick(&lab.gov, NOW + 1, merged + OBSERVE_MS).unwrap();
    assert_eq!(state.active().len(), 1);
    assert_eq!(state.active()[0].id, renewal.id().unwrap());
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
                kind: AddressClaimKind::Static,
                generation: 1,
                valid_until: PERMANENT,
            }),
        );
    }
    (lab, seq)
}

#[test]
fn confirmed_static_capacity_failure_withdraws_the_old_active_view() {
    let mut lab = lab();
    let mut state = State::new(NET, host().id(), REALM).unwrap();
    let dynamic = state
        .propose(
            &host(),
            &lab.gov,
            allocation(POOL4, lab.host_cap),
            None,
            NOW,
            0,
        )
        .unwrap();
    state.tick(&lab.gov, NOW, OBSERVE_MS).unwrap();
    assert_eq!(state.active().len(), 1);
    let mut index = 0u64;
    while store_size(state.floors.len() + 1, state.claims.len()) <= MAX_STORE {
        let mut node = [0x90; 32];
        node[..8].copy_from_slice(&index.to_be_bytes());
        index += 1;
        state.floors.insert(
            Key {
                node,
                pool: POOL4,
                family: 4,
                proof: AuthorityProof::EMPTY,
            },
            Floor {
                generation: 1,
                id: AddressClaimId::new(node).unwrap(),
                attempt: 0,
                bound: 0,
            },
        );
    }
    let floors = state.floors.len();
    let mut sequence = 100;
    seal(
        &mut lab.gov,
        &mut sequence,
        Action::ReserveAddress(ReserveAddress {
            claim: STATIC_A,
            realm: REALM,
            pool: POOL4,
            node: host().id(),
            address: STATIC_IP.parse().unwrap(),
            kind: AddressClaimKind::Static,
            generation: 1,
            valid_until: PERMANENT,
        }),
    );
    assert!(matches!(
        state.tick(&lab.gov, NOW, OBSERVE_MS + 1),
        Err(Error::Capacity(crate::CapacityError::AddressState))
    ));
    assert!(state.active().is_empty());
    assert_eq!(state.floors.len(), floors);
    assert_eq!(
        state.floors[&Key::of(&dynamic)].generation,
        dynamic.generation
    );
    let image = state.encode_store().unwrap();
    assert!(matches!(
        State::decode_store(&image, &lab.gov, host().id(), REALM, NOW, 0),
        Err(Error::Capacity(crate::CapacityError::AddressState))
    ));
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
    input.authority_proof = lab.host_cap.into();
    let dynamic = AddressClaim::signed(&host(), input).unwrap();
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
            kind: AddressClaimKind::Static,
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
            AddressClaim::signed(&host(), input).unwrap(),
            &lab.gov,
            NOW,
            OBSERVE_MS + 1
        ),
        Err(Error::Ipam(IpamError::StaticPinned))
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
    input.authority_proof = lab.peer_cap.into();
    let dynamic = AddressClaim::signed(&peer(), input).unwrap();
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
            kind: AddressClaimKind::Static,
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
    rival_fields.authority_proof = rival_cap.into();
    let rival = AddressClaim::signed(&rival_identity, rival_fields).unwrap();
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
fn address_view_rejects_multiple_active_claims_at_one_address() {
    let lab = lab();
    let mut state = State::new(NET, host().id(), REALM).unwrap();
    let address = "10.0.0.42";
    let mut input = fields(&lab.gov, POOL4, host().id(), address);
    input.authority_proof = lab.host_cap.into();
    let claim = AddressClaim::signed(&host(), input).unwrap();
    state.accept(claim, &lab.gov, NOW, 0).unwrap();
    state.tick(&lab.gov, NOW, OBSERVE_MS).unwrap();
    let first = state.claims[&claim.id().unwrap()];
    assert_eq!(
        state.validated_member_entries_at(&lab.gov, NOW),
        Some(vec![first.entry()])
    );

    // 直接构造查询快照，保留同址项的 Active 阶段，避免接收时的仲裁改变输入。
    let active_slot = |claim: AddressClaim| Slot {
        id: claim.id().unwrap(),
        claim,
        ..first
    };
    for (node, proof) in [(peer(), lab.peer_cap), (third(), lab.third_cap)] {
        let mut rival = fields(&lab.gov, POOL4, node.id(), address);
        rival.authority_proof = proof.into();
        let slot = active_slot(AddressClaim::signed(&node, rival).unwrap());
        state.claims.insert(slot.id, slot);
        assert_eq!(
            state.validated_member_entries_at(&lab.gov, NOW),
            None,
            "{} 条同址活动声明",
            state.claims.len()
        );
    }

    // 同一成员的两代声明同时活动时，按节点去重也会漏掉冲突。
    state.claims.retain(|id, _| *id == first.id);
    input.generation += 1;
    let renewal = active_slot(AddressClaim::signed(&host(), input).unwrap());
    state.claims.insert(renewal.id, renewal);
    assert_eq!(state.validated_member_entries_at(&lab.gov, NOW), None);
}

#[test]
fn address_view_counts_authorized_guest_without_publishing_it() {
    let mut lab = lab();
    let mut state = State::new(NET, host().id(), REALM).unwrap();
    state
        .set_guest_leases(vec![guest_lease(0, guest().id(), NOW + 200)])
        .unwrap();
    let claim = state
        .propose(
            &host(),
            &lab.gov,
            allocation(POOL_GUEST, cap(0)),
            Some(guest().id()),
            NOW,
            0,
        )
        .unwrap();
    state.tick(&lab.gov, NOW, OBSERVE_MS).unwrap();
    let address = claim.address;
    assert_eq!(state.owner_at(address, &lab.gov, NOW), Some(guest().id()));
    assert_eq!(
        state.validated_member_entries_at(&lab.gov, NOW),
        Some(vec![])
    );

    let mut seq = 100;
    seal(
        &mut lab.gov,
        &mut seq,
        Action::ReserveAddress(ReserveAddress {
            claim: STATIC_A,
            realm: REALM,
            pool: POOL_GUEST,
            node: peer().id(),
            address,
            kind: AddressClaimKind::Static,
            generation: 1,
            valid_until: PERMANENT,
        }),
    );
    let mut member = State::new(NET, host().id(), REALM).unwrap();
    member.tick(&lab.gov, NOW, 0).unwrap();
    member.tick(&lab.gov, NOW, OBSERVE_MS).unwrap();
    assert_eq!(member.owner_at(address, &lab.gov, NOW), Some(peer().id()));
    let member_entries = member.active();

    // 合并分别活动的同址项，直接检查仲裁前的查询快照。
    state.claims.extend(member.claims);
    assert_eq!(state.owner_at(address, &lab.gov, NOW), None);
    assert_eq!(state.validated_member_entries_at(&lab.gov, NOW), None);
    assert_eq!(
        state.validated_member_entries_at(&lab.gov, claim.valid_until),
        Some(member_entries)
    );
}

#[test]
fn address_view_rejects_expired_or_revoked_signed_claims_before_tick() {
    let lab = lab();
    let mut state = State::new(NET, host().id(), REALM).unwrap();
    let mut input = fields(&lab.gov, POOL4, host().id(), "10.0.0.33");
    input.authority_proof = lab.host_cap.into();
    input.valid_until = NOW + 10;
    let claim = AddressClaim::signed(&host(), input).unwrap();
    state.accept(claim, &lab.gov, NOW, 0).unwrap();
    let mut other = fields(&lab.gov, POOL4, peer().id(), "10.0.0.34");
    other.authority_proof = lab.peer_cap.into();
    state
        .accept(
            AddressClaim::signed(&peer(), other).unwrap(),
            &lab.gov,
            NOW,
            0,
        )
        .unwrap();
    state.tick(&lab.gov, NOW, OBSERVE_MS).unwrap();
    let active = state.active();
    assert_eq!(active.len(), 2);
    let before_expiry = claim.valid_until - 1;
    assert_eq!(
        state.validated_member_entries_at(&lab.gov, before_expiry),
        Some(active)
    );

    let mut revoked = lab.gov.clone();
    let mut seq = 100;
    seal(
        &mut revoked,
        &mut seq,
        Action::RevokeCapability(RevokeCapability {
            grant: lab.host_cap,
        }),
    );
    for (reason, governance, wall) in [
        ("恰好到期", &lab.gov, claim.valid_until),
        ("到期前撤销分配授权", &revoked, before_expiry),
    ] {
        assert_eq!(state.owner(claim.address), Some(host().id()));
        assert_eq!(
            state.validated_member_entries_at(governance, wall),
            None,
            "{reason}"
        );
        assert_eq!(
            state.owner_at(claim.address, governance, wall),
            None,
            "{reason}"
        );
        assert_eq!(
            state.owner_at(other.address, governance, wall),
            Some(peer().id())
        );
    }
}

#[test]
fn expiry_and_generation_floors_never_revive() {
    let lab = lab();
    let mut state = State::new(NET, host().id(), REALM).unwrap();
    let mut short = fields(&lab.gov, POOL4, host().id(), "10.0.0.33");
    short.authority_proof = lab.host_cap.into();
    short.valid_until = NOW + 10;
    let claim = AddressClaim::signed(&host(), short).unwrap();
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
        state.accept(
            AddressClaim::signed(&host(), rewrite).unwrap(),
            &lab.gov,
            NOW,
            0
        ),
        Err(Error::Ipam(IpamError::GenerationEquivocation))
    ));
    // A higher generation replaces the lineage; the old generation is stale forever.
    let mut renew = short;
    renew.generation = 2;
    renew.valid_until = NOW + 600;
    state
        .accept(
            AddressClaim::signed(&host(), renew).unwrap(),
            &lab.gov,
            NOW,
            0,
        )
        .unwrap();
    let mut stale = short;
    stale.address = "10.0.0.35".parse().unwrap();
    stale.valid_until = NOW + 600;
    assert!(matches!(
        state.accept(
            AddressClaim::signed(&host(), stale).unwrap(),
            &lab.gov,
            NOW,
            0
        ),
        Err(Error::Ipam(IpamError::StaleGeneration))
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
    assert!(
        State::decode_store(
            &image,
            &lab.gov,
            host().id(),
            [0x13; 16].try_into().unwrap(),
            NOW,
            0
        )
        .is_err()
    );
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
        Err(Error::Store(StoreError::FloorRegression))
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
    claimed.kind = AddressClaimKind::Guest;
    claimed.valid_until = NOW + 120;
    claimed.authority_proof = cap(0);
    assert!(matches!(
        state.accept(
            AddressClaim::signed(&host(), claimed).unwrap(),
            &lab.gov,
            NOW,
            0
        ),
        Err(Error::Ipam(IpamError::GuestLeaseMissing))
    ));
    assert!(matches!(
        state.propose(
            &host(),
            &lab.gov,
            allocation(POOL_GUEST, cap(0)),
            Some(guest().id()),
            NOW,
            0
        ),
        Err(Error::Ipam(IpamError::GuestLeaseMissing))
    ));
    let lease = guest_lease(0, guest().id(), NOW + 200);
    assert_eq!((lease.node(), lease.proof()), (guest().id(), cap(0)));
    assert_eq!(
        (
            lease.allocator(),
            lease.resource(),
            lease.expires(),
            lease.grant_expires()
        ),
        (allocator(), GUEST_RESOURCE, NOW + 200, NOW + 200)
    );
    // The narrowed local lease can never outlive its signed Grant.
    assert!(matches!(
        GuestLease::from_verified(
            NET,
            guest().id(),
            allocator(),
            GUEST_RESOURCE,
            (NOW + 300, NOW + 200),
            cap(0)
        ),
        Err(Error::Decode(DecodeError::InvalidValue {
            field: "guest lease",
            ..
        }))
    ));
    let mut foreign = State::new([0x5b; 6], host().id(), REALM).unwrap();
    assert!(matches!(
        foreign.set_guest_leases(vec![lease]),
        Err(Error::Decode(DecodeError::InvalidValue {
            field: "guest lease",
            ..
        }))
    ));
    // One Guest never keeps two leases under the same cap reference.
    assert!(matches!(
        state.set_guest_leases(vec![lease, guest_lease(0, guest().id(), NOW + 300)]),
        Err(Error::Decode(DecodeError::InvalidValue {
            field: "guest lease",
            ..
        }))
    ));

    state.set_guest_leases(vec![lease]).unwrap();
    let claim = state
        .propose(
            &host(),
            &lab.gov,
            allocation(POOL_GUEST, cap(0)),
            Some(guest().id()),
            NOW,
            0,
        )
        .unwrap();
    assert_eq!(claim.node, guest().id());
    assert_eq!(claim.kind, AddressClaimKind::Guest);
    assert_eq!(claim.authority_proof, cap(0));
    // min(pool 300s, GuestPolicy 120s, lease 200s)
    assert_eq!(claim.valid_until, NOW + 120);
    state.tick(&lab.gov, NOW, OBSERVE_MS).unwrap();
    assert_eq!(state.owner(claim.address), Some(guest().id()));
    // One family alone is no dual-stack pair yet.
    assert!(matches!(
        state.guest_addresses(cap(0), guest().id(), allocator(), &lab.gov, NOW),
        Err(Error::Rpc(crate::RpcFailure::ManagementGuestAddressPending))
    ));

    let mut longer = claimed;
    longer.valid_until = NOW + 201;
    longer.generation = 2;
    assert!(matches!(
        state.accept(
            AddressClaim::signed(&host(), longer).unwrap(),
            &lab.gov,
            NOW,
            OBSERVE_MS
        ),
        Err(Error::Ipam(IpamError::GuestLeaseExceeded))
    ));
    // A Guest is never a formal member, and a member never becomes one by claiming.
    state
        .set_guest_leases(vec![lease, guest_lease(1, host().id(), NOW + 200)])
        .unwrap();
    let mut member_guest = fields(&lab.gov, POOL_GUEST, host().id(), "10.9.0.6");
    member_guest.kind = AddressClaimKind::Guest;
    member_guest.valid_until = NOW + 60;
    member_guest.authority_proof = cap(1);
    assert!(matches!(
        state.accept(
            AddressClaim::signed(&host(), member_guest).unwrap(),
            &lab.gov,
            NOW,
            OBSERVE_MS
        ),
        Err(Error::Ipam(IpamError::GuestIsMember))
    ));
}

#[test]
fn one_guest_keeps_an_independent_dual_stack_pair_per_cap() {
    let lab = lab();
    let mut state = State::new(NET, host().id(), REALM).unwrap();
    // The cap reference is bounded and domain separated from every grant OpId.
    assert!(matches!(
        guest_proof(NET, GUEST_GRANT, MAX_CAP_INDEX),
        Err(Error::Decode(DecodeError::InvalidValue {
            field: "guest proof",
            ..
        }))
    ));
    assert!(matches!(
        guest_proof([0; 6], GUEST_GRANT, 0),
        Err(Error::Decode(DecodeError::InvalidValue {
            field: "guest proof",
            ..
        }))
    ));
    assert!(matches!(
        guest_proof(NET, [0; 32], 0),
        Err(Error::Decode(DecodeError::InvalidValue {
            field: "guest proof",
            ..
        }))
    ));
    assert_ne!(cap(0), cap(1));
    state
        .set_guest_leases(vec![
            guest_lease(0, guest().id(), NOW + 200),
            guest_lease(1, guest().id(), NOW + 200),
        ])
        .unwrap();
    let mut addresses = vec![];
    for (index, pool) in [
        (0, POOL_GUEST),
        (0, POOL_GUEST6),
        (1, POOL_GUEST),
        (1, POOL_GUEST6),
    ] {
        let claim = state
            .propose(
                &host(),
                &lab.gov,
                allocation(pool, cap(index)),
                Some(guest().id()),
                NOW,
                0,
            )
            .unwrap();
        assert_eq!(claim.authority_proof, cap(index));
        addresses.push(claim.address);
    }
    addresses.sort();
    addresses.dedup();
    assert_eq!(addresses.len(), 4);
    state.tick(&lab.gov, NOW, OBSERVE_MS).unwrap();
    assert_eq!(state.active().len(), 4);

    let (v4, v6) = state
        .guest_addresses(cap(0), guest().id(), allocator(), &lab.gov, NOW)
        .unwrap();
    let (other4, other6) = state
        .guest_addresses(cap(1), guest().id(), allocator(), &lab.gov, NOW)
        .unwrap();
    assert!(!v4.is_unspecified() && !v6.is_unspecified());
    assert_ne!((v4, v6), (other4, other6));
    let entries = state.active();
    assert!(entries.iter().any(|entry| entry.address == IpAddr::V4(v4)
        && entry.node == guest().id()
        && entry.authority_proof == cap(0)));
    assert!(
        entries
            .iter()
            .any(|entry| entry.address == IpAddr::V6(v6) && entry.authority_proof == cap(0))
    );

    // Another cap reference, allocator or node never borrows this pair.
    for (proof, node, signer) in [
        (cap(2), guest().id(), allocator()),
        (cap(0), peer().id(), allocator()),
        (
            cap(0),
            guest().id(),
            management::principal_id(&peer().public()),
        ),
    ] {
        assert!(matches!(
            state.guest_addresses(proof, node, signer, &lab.gov, NOW),
            Err(Error::Rpc(crate::RpcFailure::ManagementGuestAddressPending))
        ));
    }
}

#[test]
fn withdrawing_one_cap_lease_keeps_the_other_cap() {
    let lab = lab();
    let mut state = State::new(NET, host().id(), REALM).unwrap();
    let leases = [
        guest_lease(0, guest().id(), NOW + 200),
        guest_lease(1, guest().id(), NOW + 200),
    ];
    state.set_guest_leases(leases.to_vec()).unwrap();
    for (index, pool) in [
        (0, POOL_GUEST),
        (0, POOL_GUEST6),
        (1, POOL_GUEST),
        (1, POOL_GUEST6),
    ] {
        state
            .propose(
                &host(),
                &lab.gov,
                allocation(pool, cap(index)),
                Some(guest().id()),
                NOW,
                0,
            )
            .unwrap();
    }
    state.tick(&lab.gov, NOW, OBSERVE_MS).unwrap();
    assert_eq!(state.active().len(), 4);

    state.set_guest_leases(vec![leases[0]]).unwrap();
    state.tick(&lab.gov, NOW, OBSERVE_MS + 1).unwrap();
    assert!(
        state
            .guest_addresses(cap(0), guest().id(), allocator(), &lab.gov, NOW)
            .is_ok()
    );
    assert!(matches!(
        state.guest_addresses(cap(1), guest().id(), allocator(), &lab.gov, NOW),
        Err(Error::Rpc(crate::RpcFailure::ManagementGuestAddressPending))
    ));
    let withdrawn: Vec<Phase> = state
        .entries()
        .iter()
        .filter(|entry| entry.authority_proof == cap(1))
        .map(|entry| entry.phase)
        .collect();
    assert_eq!(withdrawn, vec![Phase::Released, Phase::Released]);
    assert_eq!(state.active().len(), 2);
}

#[test]
fn guest_address_authority_needs_the_verified_cap_reference() {
    let mut lab = lab();
    let mut sequence = 200;
    let mut state = State::new(NET, host().id(), REALM).unwrap();
    state
        .set_guest_leases(vec![guest_lease(0, guest().id(), NOW + 200)])
        .unwrap();
    let mut base = fields(&lab.gov, POOL_GUEST, guest().id(), "10.9.0.9");
    base.kind = AddressClaimKind::Guest;
    base.valid_until = NOW + 60;
    base.authority_proof = cap(0);
    // Only the lease's allocator may sign for this cap reference.
    assert!(matches!(
        state.accept(
            AddressClaim::signed(&peer(), base).unwrap(),
            &lab.gov,
            NOW,
            0
        ),
        Err(Error::Ipam(IpamError::GuestAllocator))
    ));
    assert!(matches!(
        state.propose(
            &peer(),
            &lab.gov,
            allocation(POOL_GUEST, cap(0)),
            Some(guest().id()),
            NOW,
            0
        ),
        Err(Error::Ipam(IpamError::GuestAllocator))
    ));
    // An unknown cap reference is no authority even for the real allocator.
    let mut unknown = base;
    unknown.authority_proof = cap(2);
    assert!(matches!(
        state.accept(
            AddressClaim::signed(&host(), unknown).unwrap(),
            &lab.gov,
            NOW,
            0
        ),
        Err(Error::Ipam(IpamError::GuestLeaseMissing))
    ));
    // A signer outside the current managed member set never gets Guest authority.
    assert!(matches!(
        state.accept(
            AddressClaim::signed(&admin(), base).unwrap(),
            &lab.gov,
            NOW,
            0
        ),
        Err(Error::ManagementState(ManagementStateError::NotAMember))
    ));
    // A data member without allocate_addresses on this pool is refused as well.
    seal(
        &mut lab.gov,
        &mut sequence,
        Action::RevokeCapability(RevokeCapability {
            grant: lab.third_cap,
        }),
    );
    assert!(matches!(
        state.accept(
            AddressClaim::signed(&third(), base).unwrap(),
            &lab.gov,
            NOW,
            0
        ),
        Err(Error::Governance(GovernanceError::MissingPermission))
    ));
    assert!(matches!(
        state.propose(
            &third(),
            &lab.gov,
            allocation(POOL_GUEST, cap(0)),
            Some(guest().id()),
            NOW,
            0
        ),
        Err(Error::Governance(GovernanceError::MissingPermission))
    ));
    // The ordinary Dynamic path still needs its own exact Root grant.
    let mut dynamic = fields(&lab.gov, POOL4, peer().id(), "10.0.0.9");
    dynamic.authority_proof = cap(0);
    assert!(matches!(
        state.accept(
            AddressClaim::signed(&peer(), dynamic).unwrap(),
            &lab.gov,
            NOW,
            0
        ),
        Err(Error::Governance(GovernanceError::InvalidProof))
    ));
}

#[test]
fn image_rejects_unknown_format_and_restores_proof_scoped_floors() {
    let lab = lab();
    let mut state = State::new(NET, host().id(), REALM).unwrap();
    let leases = || {
        vec![
            guest_lease(0, guest().id(), NOW + 200),
            guest_lease(1, guest().id(), NOW + 200),
        ]
    };
    state.set_guest_leases(leases()).unwrap();
    for index in [0, 1] {
        state
            .propose(
                &host(),
                &lab.gov,
                allocation(POOL_GUEST, cap(index)),
                Some(guest().id()),
                NOW,
                0,
            )
            .unwrap();
    }
    let mut expected = vec![(cap(0), 1), (cap(1), 1)];
    expected.sort();
    assert_eq!(floor_proofs(&state), expected);

    let image = state.encode_store().unwrap();
    assert_eq!(&image[..4], &b"IPAM"[..]);
    assert_eq!(u16::from_be_bytes([image[4], image[5]]), STORE_SCHEMA);
    for schema in [2, 9] {
        let mut unknown = image.clone();
        unknown[5] = schema;
        assert!(matches!(
            State::decode_store(&unknown, &lab.gov, host().id(), REALM, NOW, 0),
            Err(Error::Store(StoreError::BadStoreSchema))
        ));
    }
    let mut wrong_magic = image.clone();
    wrong_magic[..4].copy_from_slice(b"BAD!");
    assert!(matches!(
        State::decode_store(&wrong_magic, &lab.gov, host().id(), REALM, NOW, 0),
        Err(Error::Store(StoreError::BadStoreMagic))
    ));
    let mut restored = State::decode_store(&image, &lab.gov, host().id(), REALM, NOW, 0).unwrap();
    assert_eq!(floor_proofs(&restored), expected);
    // A restored row keeps its floor but not an unverified lease, so it is terminal.
    assert!(
        restored
            .entries()
            .iter()
            .all(|entry| entry.phase == Phase::Released)
    );
    assert!(matches!(
        restored.guest_addresses(cap(0), guest().id(), allocator(), &lab.gov, NOW),
        Err(Error::Rpc(crate::RpcFailure::ManagementGuestAddressPending))
    ));

    restored.set_guest_leases(leases()).unwrap();
    // A new generation supersedes only its own cap reference.
    let next = restored
        .propose(
            &host(),
            &lab.gov,
            allocation(POOL_GUEST, cap(0)),
            Some(guest().id()),
            NOW,
            OBSERVE_MS,
        )
        .unwrap();
    assert_eq!((next.authority_proof, next.generation), (cap(0), 2));
    let mut expected = vec![(cap(0), 2), (cap(1), 1)];
    expected.sort();
    assert_eq!(floor_proofs(&restored), expected);
    let other = restored
        .propose(
            &host(),
            &lab.gov,
            allocation(POOL_GUEST, cap(1)),
            Some(guest().id()),
            NOW,
            OBSERVE_MS,
        )
        .unwrap();
    assert_eq!((other.authority_proof, other.generation), (cap(1), 2));
    restored.ensure_successor(&state).unwrap();
}

#[test]
fn a_failed_proposal_publishes_no_placeholder_floor() {
    let lab = lab();
    let mut state = State::new(NET, host().id(), REALM).unwrap();
    // A /30 has exactly two usable addresses; two ACTIVE claims fill it.
    for (identity, proof) in [(&host(), lab.host_cap), (&peer(), lab.peer_cap)] {
        state
            .propose(
                identity,
                &lab.gov,
                allocation(POOL_SMALL, proof),
                None,
                NOW,
                0,
            )
            .unwrap();
    }
    state.tick(&lab.gov, NOW, OBSERVE_MS).unwrap();
    assert_eq!(state.active().len(), 2);
    let floors = state.floors.clone();
    // Exhaustion of a key that never had a claim must not write generation 0 / id 0.
    assert!(matches!(
        state.propose(
            &third(),
            &lab.gov,
            allocation(POOL_SMALL, lab.third_cap),
            None,
            NOW,
            OBSERVE_MS
        ),
        Err(Error::Ipam(IpamError::Attempts))
    ));
    assert_eq!(state.floors, floors);
    assert!(
        state
            .floors
            .values()
            .all(|floor| floor.generation != 0 && floor.id.as_bytes() != &[0; 32])
    );
    // The image stays decodable; a zero-generation placeholder made this impossible.
    let image = state.encode_store().unwrap();
    let restored =
        State::decode_store(&image, &lab.gov, host().id(), REALM, NOW, OBSERVE_MS).unwrap();
    assert_eq!(restored.floors, floors);
    assert_eq!(restored.active().len(), 2);
}

#[test]
fn expired_guest_lease_reclaims_only_its_own_terminal_rows_and_floor() {
    let lab = lab();
    let mut state = State::new(NET, host().id(), REALM).unwrap();
    // Both local leases expire now; only cap 1's signed Grant outlives them.
    let leases = [
        bounded_lease(0, guest().id(), NOW + 200, NOW + 200),
        bounded_lease(1, guest().id(), NOW + 200, NOW + 400),
    ];
    state.set_guest_leases(leases.to_vec()).unwrap();
    for (index, pool) in [
        (0, POOL_GUEST),
        (0, POOL_GUEST6),
        (1, POOL_GUEST),
        (1, POOL_GUEST6),
    ] {
        state
            .propose(
                &host(),
                &lab.gov,
                allocation(pool, cap(index)),
                Some(guest().id()),
                NOW,
                0,
            )
            .unwrap();
    }
    state.tick(&lab.gov, NOW, OBSERVE_MS).unwrap();
    assert_eq!(state.active().len(), 4);

    // At cap 0's Grant bound only that cap is reclaimed; cap 1 keeps its floor because
    // its signed Grant is still live even though its local lease is gone.
    state.tick(&lab.gov, NOW + 200, OBSERVE_MS + 1).unwrap();
    assert!(
        state
            .claims
            .values()
            .all(|slot| slot.claim.authority_proof == cap(1))
    );
    assert_eq!(state.floors.len(), 2);
    let mut proofs = floor_proofs(&state);
    proofs.dedup();
    assert_eq!(proofs, vec![(cap(1), 1)]);
    assert!(state.leases.is_empty());
    assert!(matches!(
        state.propose(
            &host(),
            &lab.gov,
            allocation(POOL_GUEST, cap(0)),
            Some(guest().id()),
            NOW + 200,
            OBSERVE_MS + 1
        ),
        Err(Error::Ipam(IpamError::GuestLeaseMissing))
    ));

    // The image round-trips without the reclaimed cap and keeps the surviving floor.
    let image = state.encode_store().unwrap();
    let restored = State::decode_store(
        &image,
        &lab.gov,
        host().id(),
        REALM,
        NOW + 200,
        OBSERVE_MS + 1,
    )
    .unwrap();
    assert_eq!(restored.claims.len(), 2);
    let mut proofs = floor_proofs(&restored);
    proofs.dedup();
    assert_eq!(proofs, vec![(cap(1), 1)]);

    // A re-minted local lease under the same live Grant continues the same generation
    // lineage: the floor was retained for exactly this reason.
    state
        .set_guest_leases(vec![bounded_lease(1, guest().id(), NOW + 350, NOW + 400)])
        .unwrap();
    let next = state
        .propose(
            &host(),
            &lab.gov,
            allocation(POOL_GUEST, cap(1)),
            Some(guest().id()),
            NOW + 200,
            OBSERVE_MS + 1,
        )
        .unwrap();
    assert_eq!((next.authority_proof, next.generation), (cap(1), 2));

    // Only cap 1's immutable Grant bound reclaims the rest, including its lease fact.
    state.tick(&lab.gov, NOW + 400, OBSERVE_MS + 2).unwrap();
    assert!(state.claims.is_empty());
    assert!(state.floors.is_empty());
    assert!(state.leases.is_empty());
    // An already expired lease is never installed again.
    state
        .set_guest_leases(vec![guest_lease(0, guest().id(), NOW + 200)])
        .unwrap();
    assert!(state.leases.is_empty());
}

#[test]
fn only_an_expired_bounded_floor_may_disappear_from_a_successor() {
    let lab = lab();
    let mut state = State::new(NET, host().id(), REALM).unwrap();
    state
        .set_guest_leases(vec![guest_lease(0, guest().id(), NOW + 200)])
        .unwrap();
    state
        .propose(
            &host(),
            &lab.gov,
            allocation(POOL_GUEST, cap(0)),
            Some(guest().id()),
            NOW,
            0,
        )
        .unwrap();
    let before = state.clone();

    // Ahead of the signed-Grant bound, dropping the floor is still a regression.
    let mut early = before.clone();
    early.floors.clear();
    assert!(matches!(
        early.ensure_successor(&before),
        Err(Error::Store(StoreError::FloorRegression))
    ));

    // Past it, the reclaim is a legal successor.
    state.tick(&lab.gov, NOW + 200, OBSERVE_MS).unwrap();
    assert!(state.floors.is_empty());
    state.ensure_successor(&before).unwrap();

    // A legacy unbounded floor may never disappear, whatever the clock says.
    let mut legacy = before.clone();
    for floor in legacy.floors.values_mut() {
        floor.bound = 0;
    }
    legacy.wall = NOW + 100_000;
    let mut dropped = legacy.clone();
    dropped.floors.clear();
    assert!(matches!(
        dropped.ensure_successor(&legacy),
        Err(Error::Store(StoreError::FloorRegression))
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
        Err(Error::Ipam(IpamError::Attempts))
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
            kind: AddressClaimKind::Static,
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
        validate_pool("198.18.0.0".parse().unwrap(), 16),
        Err(Error::Rpc(RpcFailure::VipConflict))
    ));
    assert!(matches!(
        validate_pool("2001:db8::".parse().unwrap(), 64),
        Err(Error::Decode(DecodeError::InvalidValue {
            field: "IPAM address",
            ..
        }))
    ));
    assert!(matches!(
        validate_pool("fd6e:6d36::".parse().unwrap(), 64),
        Err(Error::Rpc(RpcFailure::VipConflict))
    ));
    assert!(matches!(
        validate_pool("10.0.0.1".parse().unwrap(), 24),
        Err(Error::Decode(DecodeError::InvalidValue {
            field: "address pool prefix",
            ..
        }))
    ));
    assert!(matches!(
        RealmId::try_from([0; 16]),
        Err(Error::Identifier(management::IdentifierError::ZeroRealm))
    ));
    assert!(matches!(
        validate_pool("fd00:1::".parse().unwrap(), 40),
        Err(Error::Decode(DecodeError::InvalidValue {
            field: "address pool prefix",
            ..
        }))
    ));
    assert!(validate_pool("fd00:1::".parse().unwrap(), 64).is_ok());
    assert!(validate_pool("10.0.0.0".parse().unwrap(), 31).is_ok());
    assert!(validate_pool("10.0.0.0".parse().unwrap(), 32).is_ok());
    let single = validate_pool("10.0.0.0".parse().unwrap(), 32).unwrap();
    assert!(single.usable("10.0.0.0".parse().unwrap()));
    let pair = validate_pool("10.0.0.0".parse().unwrap(), 31).unwrap();
    assert!(pair.usable("10.0.0.0".parse().unwrap()));
    assert!(pair.usable("10.0.0.1".parse().unwrap()));

    let (prefix, length) = random_ula48().unwrap();
    assert_eq!(length, 48);
    assert_eq!(prefix.octets()[0], 0xfd);
    assert!(validate_pool(IpAddr::V6(prefix), 48).is_ok());

    let lab = lab();
    let mut pools = vec![
        lab.gov.pool(&POOL4).unwrap(),
        lab.gov.pool(&POOL_SMALL).unwrap(),
        lab.gov.pool(&POOL6).unwrap(),
        lab.gov.pool(&POOL_GUEST).unwrap(),
    ];
    assert!(validate_pools(&pools).is_ok());
    let mut overlapping = lab.gov.pool(&POOL4).unwrap();
    overlapping.pool = [0x2e; 16].try_into().unwrap();
    overlapping.address = "10.0.0.128".parse().unwrap();
    overlapping.prefix_len = 25;
    pools.push(overlapping);
    assert!(matches!(
        validate_pools(&pools),
        Err(Error::Rpc(RpcFailure::Conflict))
    ));
}

fn peering_reserved_fixture() -> (Lab, State, IpAddr) {
    let mut lab = lab();
    let address = STATIC_IP.parse().unwrap();
    let mut seq = 100;
    seal(
        &mut lab.gov,
        &mut seq,
        Action::ReserveAddress(ReserveAddress {
            claim: STATIC_A,
            realm: REALM,
            pool: POOL4,
            node: host().id(),
            address,
            kind: AddressClaimKind::Static,
            generation: 1,
            valid_until: NOW + 600,
        }),
    );
    let mut state = State::new(NET, host().id(), REALM).unwrap();
    state.tick(&lab.gov, NOW, 0).unwrap();
    state.tick(&lab.gov, NOW, OBSERVE_MS).unwrap();
    (lab, state, address)
}

#[test]
fn peering_grant_persistence_duplicate_and_expiry() {
    let (lab, state, address) = peering_reserved_fixture();
    let mut index = grant::Occupancy::new(NET).unwrap();
    let mut stored = Vec::new();
    index
        .reserve(
            &state,
            &lab.gov,
            host().id(),
            address,
            [1; 32],
            NOW,
            NOW + 300,
            |image| {
                stored = image.to_vec();
                Ok(())
            },
        )
        .unwrap();
    assert!(
        index
            .reserve(
                &state,
                &lab.gov,
                host().id(),
                address,
                [1; 32],
                NOW,
                NOW + 300,
                |_| Ok(())
            )
            .is_err()
    );
    let restored = grant::Occupancy::decode(&stored, NET).unwrap();
    assert!(
        restored
            .check_assignment(REALM, address, peer().id(), NOW + 299)
            .is_err()
    );
    assert!(
        restored
            .check_assignment(REALM, address, peer().id(), NOW + 300)
            .is_ok()
    );
    assert!(
        restored
            .check_assignment(REALM, address, peer().id(), NOW - 1)
            .is_err()
    );
    assert!(grant::Occupancy::decode(&stored[..stored.len() - 1], NET).is_err());
}

#[test]
fn peering_grant_release_and_multiple_expiries() {
    let (lab, state, address) = peering_reserved_fixture();
    let mut index = grant::Occupancy::new(NET).unwrap();
    for (id, expires) in [(1, NOW + 100), (2, NOW + 300)] {
        index
            .reserve(
                &state,
                &lab.gov,
                host().id(),
                address,
                [id; 32],
                NOW,
                expires,
                |_| Ok(()),
            )
            .unwrap();
    }
    assert!(index.check_release(REALM, address, NOW + 100).is_err());
    assert!(
        index
            .check_assignment(REALM, address, peer().id(), NOW + 100)
            .is_err()
    );
    assert!(index.check_release(REALM, address, NOW + 300).is_ok());
    assert!(
        index
            .check_assignment(REALM, address, peer().id(), NOW + 300)
            .is_ok()
    );
}

#[test]
fn peering_grant_requires_reserved_address_and_successful_persistence() {
    let (lab, state, address) = peering_reserved_fixture();
    let mut index = grant::Occupancy::new(NET).unwrap();
    assert!(
        index
            .reserve(
                &state,
                &lab.gov,
                peer().id(),
                address,
                [1; 32],
                NOW,
                NOW + 300,
                |_| Ok(())
            )
            .is_err()
    );
    assert!(
        index
            .reserve(
                &state,
                &lab.gov,
                host().id(),
                address,
                [1; 32],
                NOW,
                NOW + 601,
                |_| Ok(())
            )
            .is_err()
    );
    assert!(
        index
            .reserve(
                &state,
                &lab.gov,
                host().id(),
                "10.0.0.199".parse().unwrap(),
                [1; 32],
                NOW,
                NOW + 300,
                |_| Ok(())
            )
            .is_err()
    );
    assert!(
        index
            .reserve(
                &state,
                &lab.gov,
                host().id(),
                address,
                [2; 32],
                NOW,
                NOW + 300,
                |_| Err(Error::Invalid("STORE_FAILED"))
            )
            .is_err()
    );
    assert!(index.check_release(REALM, address, NOW).is_err());
}

#[test]
fn peering_grant_guarded_governance_release_and_reassignment() {
    let (mut lab, mut state, address) = peering_reserved_fixture();
    let mut index = grant::Occupancy::new(NET).unwrap();
    index
        .reserve(
            &state,
            &lab.gov,
            host().id(),
            address,
            [1; 32],
            NOW,
            NOW + 300,
            |_| Ok(()),
        )
        .unwrap();

    // 调用方在同一锁内检查后才提交；跨网签发集成也会在治理路径中执行这些检查。
    assert!(index.check_release(REALM, address, NOW + 299).is_err());
    assert!(
        index
            .check_assignment(REALM, address, peer().id(), NOW + 299)
            .is_err()
    );
    assert!(index.check_release(REALM, address, NOW + 300).is_ok());
    let mut seq = 101;
    seal(
        &mut lab.gov,
        &mut seq,
        Action::ReleaseAddress(ReleaseAddress { claim: STATIC_A }),
    );
    assert!(
        index
            .check_assignment(REALM, address, peer().id(), NOW + 300)
            .is_ok()
    );
    seal(
        &mut lab.gov,
        &mut seq,
        Action::ReserveAddress(ReserveAddress {
            claim: STATIC_B,
            realm: REALM,
            pool: POOL4,
            node: peer().id(),
            address,
            kind: AddressClaimKind::Static,
            generation: 1,
            valid_until: NOW + 600,
        }),
    );
    state.tick(&lab.gov, NOW + 300, OBSERVE_MS + 1).unwrap();
    state.tick(&lab.gov, NOW + 300, OBSERVE_MS * 2 + 1).unwrap();
    assert_eq!(
        state.member_owner_at(address, &lab.gov, NOW + 300),
        Some(peer().id())
    );
}

#[test]
fn peering_grant_rejects_active_dynamic_address() {
    let lab = lab();
    let mut state = State::new(NET, host().id(), REALM).unwrap();
    let mut input = fields(&lab.gov, POOL4, host().id(), "10.0.0.61");
    input.authority_proof = lab.host_cap.into();
    state
        .accept(
            AddressClaim::signed(&host(), input).unwrap(),
            &lab.gov,
            NOW,
            0,
        )
        .unwrap();
    state.tick(&lab.gov, NOW, OBSERVE_MS).unwrap();
    assert_eq!(
        state.member_owner_at(input.address, &lab.gov, NOW),
        Some(host().id())
    );
    let mut index = grant::Occupancy::new(NET).unwrap();
    assert!(
        index
            .reserve(
                &state,
                &lab.gov,
                host().id(),
                input.address,
                [1; 32],
                NOW,
                NOW + 300,
                |_| Ok(())
            )
            .is_err()
    );
}

#[path = "issuer_tests.rs"]
mod issuer_tests;
