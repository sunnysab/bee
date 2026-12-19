//! Core positive and negative cases for the governance chain; no network, no files.

use super::{
    test_support::{EPOCH, NET, add_member, claims, root, seal},
    *,
};
use crate::Error;
use crate::RpcFailure;
use crate::identity::{Identity, node_id};
use std::net::{IpAddr, Ipv4Addr};

const NOW: u64 = 1_800_000_000;

fn admin() -> Identity {
    Identity::fixture([0x44; 32], [0x55; 32], [0x66; 32])
}
fn other() -> Identity {
    Identity::fixture([0x77; 32], [0x88; 32], [0x99; 32])
}
fn third() -> Identity {
    Identity::fixture([0xaa; 32], [0xbb; 32], [0xcc; 32])
}
fn fourth() -> Identity {
    Identity::fixture([0xd1; 32], [0xd2; 32], [0xd3; 32])
}

fn fresh() -> State {
    State::new(NET, root().public(), EPOCH).unwrap()
}

#[test]
fn member_history_and_root_author_floor_survive_signed_compaction() {
    let mut state = fresh();
    let node = other().id();
    assert!(!state.has_member_history(&node));
    seal(
        &mut state,
        &root(),
        claims(900, NOW, OpId::NONE, vec![]),
        add_member(node, NOW + 10),
        NOW,
    )
    .unwrap();
    seal(
        &mut state,
        &root(),
        claims(901, NOW, OpId::NONE, vec![]),
        Action::RemoveMember(RemoveMember { node }),
        NOW,
    )
    .unwrap();
    assert!(state.member(&node, NOW).is_none());
    let snapshot = state.compact(&root()).unwrap();
    let mut restored = fresh();
    restored.install_snapshot(&snapshot).unwrap();
    assert!(restored.has_member_history(&node));
    assert_eq!(restored.next_root_sequence().unwrap(), 902);
    assert_eq!(restored.head().0, 2);
}

fn grant_principal(subject: PrincipalId, mask: u16, scope: Scope, expires: u64) -> Action {
    Action::GrantCapability(GrantCapability {
        subject,
        mask,
        scope,
        not_before: NOW,
        expires,
    })
}

fn grant_to(subject: &Identity, mask: u16, scope: Scope, expires: u64) -> Action {
    grant_principal(principal_id(&subject.public()), mask, scope, expires)
}

/// Root-sealed bytes that skipped `prepare`, to prove `accept` re-checks permissions.
fn forge(
    state: &State,
    author: &Identity,
    claims: OperationClaims,
    action: Action,
    at: u64,
) -> Commit {
    let op = Op::signed(author, claims, action).unwrap();
    Commit::signed(&root(), op, state.head().0 + 1, state.head().1, at).unwrap()
}

fn scoped_regression_fixture() -> (State, OpId) {
    let mut state = fresh();
    let a = [10; 16];
    let b = [11; 16];
    let actions = [
        add_member([3; 32], PERMANENT),
        Action::SetIpPool(SetIpPool {
            pool: a.try_into().unwrap(),
            realm: [1; 16].try_into().unwrap(),
            address: "10.0.0.0".parse().unwrap(),
            prefix_len: 24,
            kind: PoolKind::Member,
            lease_secs: 3600,
        }),
        Action::SetIpPool(SetIpPool {
            pool: b.try_into().unwrap(),
            realm: [1; 16].try_into().unwrap(),
            address: "10.1.0.0".parse().unwrap(),
            prefix_len: 24,
            kind: PoolKind::Member,
            lease_secs: 3600,
        }),
        Action::PutAclRule(PutAclRule {
            rule: [20; 16].try_into().unwrap(),
            subject: [3; 32],
            resource: a.try_into().unwrap(),
            effect: Effect::Allow,
            valid_until: PERMANENT,
        }),
        Action::PutAclRule(PutAclRule {
            rule: [21; 16].try_into().unwrap(),
            subject: [3; 32],
            resource: a.try_into().unwrap(),
            effect: Effect::Deny,
            valid_until: PERMANENT,
        }),
        Action::ReserveAddress(ReserveAddress {
            claim: crate::management::AddressClaimId::new([30; 32]).unwrap(),
            realm: [1; 16].try_into().unwrap(),
            pool: a.try_into().unwrap(),
            node: [3; 32],
            address: "10.0.0.5".parse().unwrap(),
            kind: AddressClaimKind::Static,
            generation: 1,
            valid_until: PERMANENT,
        }),
        grant_to(
            &admin(),
            MANAGE_ACL | ALLOCATE_ADDRESSES,
            Scope::Resource(b.try_into().unwrap()),
            PERMANENT,
        ),
        Action::SetGuestPolicy(SetGuestPolicy {
            resource: a.try_into().unwrap(),
            enabled: true,
            max_lease_secs: 60,
        }),
    ];
    let mut proof = OpId::NONE;
    for (index, action) in actions.into_iter().enumerate() {
        let commit = seal(
            &mut state,
            &root(),
            claims(index as u64 + 1, NOW, OpId::NONE, vec![]),
            action,
            NOW,
        )
        .unwrap();
        if index == 6 {
            proof = commit.op.id().unwrap();
        }
    }
    (state, proof)
}

#[test]
fn regression_scope_cannot_be_laundered_by_overwriting_an_existing_rule_id() {
    let (mut state, proof) = scoped_regression_fixture();
    let action = Action::PutAclRule(PutAclRule {
        rule: [21; 16].try_into().unwrap(),
        subject: [3; 32],
        resource: [11; 16].try_into().unwrap(),
        effect: Effect::Allow,
        valid_until: PERMANENT,
    });
    let op = Op::signed(&admin(), claims(1, NOW, proof, vec![proof]), action).unwrap();
    let head = state.head();
    assert!(matches!(
        state.prepare(op.clone(), &root(), NOW),
        Err(Error::Governance(GovernanceError::ScopeForbidden))
    ));
    let commit = Commit::signed(&root(), op, head.0 + 1, head.1, NOW).unwrap();
    assert!(matches!(
        state.accept(commit),
        Err(Error::Governance(GovernanceError::ScopeForbidden))
    ));
    assert_eq!(state.head(), head);
    assert_eq!(
        state.acl(&[3; 32], &[10; 16].try_into().unwrap(), NOW),
        Access::Deny
    );
    assert!(!state.is_unavailable());
}

#[test]
fn regression_scope_cannot_be_laundered_by_overwriting_an_existing_claim_id() {
    let (mut state, proof) = scoped_regression_fixture();
    let action = Action::ReserveAddress(ReserveAddress {
        claim: crate::management::AddressClaimId::new([30; 32]).unwrap(),
        realm: [1; 16].try_into().unwrap(),
        pool: [11; 16].try_into().unwrap(),
        node: [3; 32],
        address: "10.1.0.5".parse().unwrap(),
        kind: AddressClaimKind::Static,
        generation: 2,
        valid_until: PERMANENT,
    });
    let op = Op::signed(&admin(), claims(1, NOW, proof, vec![proof]), action).unwrap();
    let head = state.head();
    assert!(matches!(
        state.prepare(op.clone(), &root(), NOW),
        Err(Error::Governance(GovernanceError::ScopeForbidden))
    ));
    let commit = Commit::signed(&root(), op, head.0 + 1, head.1, NOW).unwrap();
    assert!(matches!(
        state.accept(commit),
        Err(Error::Governance(GovernanceError::ScopeForbidden))
    ));
    assert_eq!(state.head(), head);
    assert_eq!(state.claims()[0].pool.as_bytes(), &[10; 16]);
}

#[test]
fn regression_prepare_rejects_author_sequence_conflicts_without_signing() {
    let mut state = fresh();
    seal(
        &mut state,
        &root(),
        claims(1, NOW, OpId::NONE, vec![]),
        add_member([3; 32], PERMANENT),
        NOW,
    )
    .unwrap();
    let op = Op::signed(
        &root(),
        claims(1, NOW, OpId::NONE, vec![]),
        add_member([4; 32], PERMANENT),
    )
    .unwrap();
    let head = state.head();
    assert!(matches!(
        state.prepare(op, &root(), NOW),
        Err(Error::Governance(GovernanceError::AuthorEquivocation))
    ));
    assert_eq!(state.head(), head);
    assert!(!state.is_unavailable());
    seal(
        &mut state,
        &root(),
        claims(2, NOW, OpId::NONE, vec![]),
        add_member([4; 32], PERMANENT),
        NOW,
    )
    .unwrap();
}

#[test]
fn regression_same_op_with_a_different_seal_is_a_root_fork() {
    let mut state = fresh();
    let first = seal(
        &mut state,
        &root(),
        claims(1, NOW, OpId::NONE, vec![]),
        add_member([3; 32], PERMANENT),
        NOW,
    )
    .unwrap();
    let fork = Commit::signed(&root(), first.op, 1, CommitId::EMPTY, NOW + 1).unwrap();
    assert!(matches!(
        state.accept(fork),
        Err(Error::Governance(GovernanceError::RootEquivocation))
    ));
    assert!(state.is_unavailable());
}

#[test]
fn regression_unavailable_state_has_no_positive_authorization_views() {
    let (mut state, proof) = scoped_regression_fixture();
    let fork_op = Op::signed(
        &root(),
        claims(90, NOW, OpId::NONE, vec![]),
        add_member([42; 32], PERMANENT),
    )
    .unwrap();
    let fork = Commit::signed(&root(), fork_op, 1, CommitId::EMPTY, NOW).unwrap();
    assert!(state.accept(fork).is_err());
    assert!(state.is_unavailable());
    assert!(state.member(&[3; 32], NOW).is_none());
    assert_eq!(
        state.acl(&[3; 32], &[10; 16].try_into().unwrap(), NOW),
        Access::Deny
    );
    assert!(state.capability(&proof, NOW).is_none());
    assert!(state.rule(&[20; 16].try_into().unwrap()).is_none());
    assert!(state.pool(&[10; 16].try_into().unwrap()).is_none());
    assert!(state.rules().is_empty());
    assert!(state.pools().is_empty());
    assert!(state.claims().is_empty());
    assert!(state.guest_policies().is_empty());
    assert_eq!(state.commits().len(), 8);
}

#[test]
fn regression_capacity_rejects_signing_and_fail_closes_valid_received_overflow() {
    let mut state = fresh();
    let member = |index: u64| {
        let mut node = [0; 32];
        node[..8].copy_from_slice(&index.to_be_bytes());
        add_member(node, PERMANENT)
    };
    for index in 1..=MAX_MEMBERS as u64 {
        seal(
            &mut state,
            &root(),
            claims(index, NOW, OpId::NONE, vec![]),
            member(index),
            NOW,
        )
        .unwrap();
    }
    let next = MAX_MEMBERS as u64 + 1;
    let Action::AddMember(first) = member(1) else {
        unreachable!()
    };
    seal(
        &mut state,
        &root(),
        claims(next, NOW, OpId::NONE, vec![]),
        Action::RemoveMember(RemoveMember { node: first.node }),
        NOW,
    )
    .unwrap();
    seal(
        &mut state,
        &root(),
        claims(next + 1, NOW, OpId::NONE, vec![]),
        member(next),
        NOW,
    )
    .unwrap();
    let snapshot = state.compact(&root()).unwrap();
    state = fresh();
    state.install_snapshot(&snapshot).unwrap();
    assert!(state.has_member_history(&first.node));
    assert!(state.member(&first.node, NOW).is_none());
    assert_eq!(state.configured_members().len(), MAX_MEMBERS);
    let next = next + 2;
    let op = Op::signed(&root(), claims(next, NOW, OpId::NONE, vec![]), member(next)).unwrap();
    assert!(matches!(
        state.prepare(op.clone(), &root(), NOW),
        Err(Error::Capacity(crate::CapacityError::Governance(
            CapacityKind::Table(CapacityTable::Members)
        )))
    ));
    assert!(!state.is_unavailable());
    let head = state.head();
    let commit = Commit::signed(&root(), op, head.0 + 1, head.1, NOW).unwrap();
    assert!(matches!(
        state.accept(commit),
        Err(Error::Capacity(crate::CapacityError::Governance(
            CapacityKind::Table(CapacityTable::Members)
        )))
    ));
    assert!(state.is_unavailable());
    assert_eq!(state.head(), head);
}

#[test]
fn path_policies_beyond_1024_survive_compaction() {
    const COUNT: usize = 1025;
    fn path_node(index: u64, side: u64) -> NodeId {
        let mut id = [0; 32];
        id[..8].copy_from_slice(&(index + 1).to_be_bytes());
        id[8..16].copy_from_slice(&side.to_be_bytes());
        id
    }
    let mut state = fresh();
    for index in 0..COUNT as u64 {
        seal(
            &mut state,
            &root(),
            claims(index + 1, NOW, OpId::NONE, vec![]),
            Action::PutPathPolicy(PutPathPolicy {
                node: path_node(index, 0),
                peer: path_node(index, 1),
                expected_op: OpId::NONE,
                enforcement: Enforcement::Advisory,
                route: RoutePolicy::PreferDirect,
                family: PathFamily::Any,
            }),
            NOW,
        )
        .unwrap();
    }
    assert_eq!(state.salvage().path_policies().len(), COUNT);
    state.compact(&root()).unwrap();
    let image = state.encode_store().unwrap();
    let restored = State::decode_store(&image, NET, root().public(), EPOCH).unwrap();
    assert_eq!(restored.salvage().path_policies().len(), COUNT);
    assert_eq!(restored.digest().unwrap(), state.digest().unwrap());
}

#[test]
fn revoked_capabilities_survive_history_restore_and_reject_older_snapshots() {
    let mut state = fresh();
    let grant = seal(
        &mut state,
        &root(),
        claims(1, NOW, OpId::NONE, vec![]),
        grant_to(&admin(), MANAGE_MEMBERS, Scope::Network, PERMANENT),
        NOW,
    )
    .unwrap();
    let proof = grant.op.id().unwrap();
    let old = state.commits();
    seal(
        &mut state,
        &root(),
        claims(2, NOW, OpId::NONE, vec![proof]),
        Action::RevokeCapability(RevokeCapability { grant: proof }),
        NOW,
    )
    .unwrap();
    assert!(matches!(
        state.merge_history(&old),
        Err(Error::Governance(GovernanceError::StaleSnapshot))
    ));
    assert!(state.capability(&proof, NOW).is_none());
    let history = state.commits();
    let mut restarted = fresh();
    restarted.merge_history(&history).unwrap();
    assert_eq!(restarted.head(), state.head());
    assert!(restarted.capability(&proof, NOW).is_none());
    assert!(matches!(
        restarted.merge_history(&old),
        Err(Error::Governance(GovernanceError::StaleSnapshot))
    ));
    let mut changed = history;
    changed[0].signature[0] ^= 1;
    assert!(matches!(
        restarted.merge_history(&changed),
        Err(Error::Governance(GovernanceError::SnapshotConflict))
    ));
    assert!(restarted.capability(&proof, NOW).is_none());
}

#[test]
fn codec_round_trips_every_action_and_freezes_the_layout() {
    let author = admin();
    let actions = vec![
        grant_to(
            &other(),
            MANAGE_ACL,
            Scope::Resource([0x31; 16].try_into().unwrap()),
            PERMANENT,
        ),
        Action::RevokeCapability(RevokeCapability {
            grant: OpId::from_bytes([0x41; 32]),
        }),
        add_member([0x21; 32], PERMANENT),
        Action::RemoveMember(RemoveMember { node: [0x21; 32] }),
        Action::PutAclRule(PutAclRule {
            rule: [0x51; 16].try_into().unwrap(),
            subject: [0x22; 32],
            resource: [0x52; 16].try_into().unwrap(),
            effect: Effect::Deny,
            valid_until: PERMANENT,
        }),
        Action::RemoveAclRule(RemoveAclRule {
            rule: [0x51; 16].try_into().unwrap(),
            expected: OpId::from_bytes([0x42; 32]),
        }),
        Action::SetIpPool(SetIpPool {
            pool: [0x61; 16].try_into().unwrap(),
            realm: [0x71; 16].try_into().unwrap(),
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
            prefix_len: 24,
            kind: PoolKind::Member,
            lease_secs: 3600,
        }),
        Action::ReserveAddress(ReserveAddress {
            claim: crate::management::AddressClaimId::new([0x81; 32]).unwrap(),
            realm: [0x71; 16].try_into().unwrap(),
            pool: [0x61; 16].try_into().unwrap(),
            node: [0x21; 32],
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            kind: AddressClaimKind::Static,
            generation: 1,
            valid_until: PERMANENT,
        }),
        Action::ReleaseAddress(ReleaseAddress {
            claim: crate::management::AddressClaimId::new([0x81; 32]).unwrap(),
        }),
        Action::SetGuestPolicy(SetGuestPolicy {
            resource: [0x52; 16].try_into().unwrap(),
            enabled: true,
            max_lease_secs: 60,
        }),
        Action::SetConnectivityPolicy(SetConnectivityPolicy {
            node: [0x21; 32],
            mapping_allow: true,
            dht_allow: DhtMode::Lookup,
        }),
    ];
    let lengths = [68, 33, 43, 33, 74, 49, 56, 131, 33, 22, 35];
    for (index, action) in actions.iter().enumerate() {
        let encoded = action.encode().unwrap();
        assert_eq!(encoded[0], index as u8 + 1);
        assert_eq!(encoded.len(), lengths[index]);
        let op = Op::signed(&author, claims(1, NOW, OpId::NONE, vec![]), action.clone()).unwrap();
        let bytes = op.encode().unwrap();
        assert_eq!(Op::decode(&bytes).unwrap(), op);
        assert_eq!(op.id().unwrap(), Op::decode(&bytes).unwrap().id().unwrap());
        assert_eq!(bytes.len(), 175 + action.encode().unwrap().len());
    }

    // Frozen offsets for one zero-parent op: 175 fixed + 22-byte guest policy.
    let policy = actions[9].clone();
    let op = Op::signed(&author, claims(3, NOW, OpId::NONE, vec![]), policy).unwrap();
    let bytes = op.encode().unwrap();
    assert_eq!(bytes.len(), 197);
    assert_eq!(&bytes[..4], b"OPER");
    assert_eq!(&bytes[4..6], &1u16.to_be_bytes());
    assert_eq!(&bytes[6..12], &NET);
    assert_eq!(&bytes[12..20], &EPOCH.to_be_bytes());
    assert_eq!(&bytes[52..60], &3u64.to_be_bytes());
    assert_eq!(bytes[108], 0);
    assert_eq!(&bytes[109..111], &22u16.to_be_bytes());
    assert_eq!(bytes[111], 10);
    assert_eq!(&bytes[111..133], &actions[9].encode().unwrap()[..]);

    // Config ABI figures: 175 fixed, 559 current maximum op, 118 seal overhead, 677/892.
    assert_eq!(175 + 4 * 32 + 256, 559);
    assert_eq!(MAX_OP, 800);
    assert_eq!(118 + 559, 677);
    assert_eq!(MAX_COMMIT, 918);
    assert_eq!(MAX_ACTION, 256);
    assert_eq!(MAX_PARENTS, 4);

    let mut state = fresh();
    let commit = seal(
        &mut state,
        &root(),
        claims(1, NOW, OpId::NONE, vec![]),
        add_member([0x21; 32], PERMANENT),
        NOW,
    )
    .unwrap();
    let seal_bytes = commit.encode().unwrap();
    assert_eq!(seal_bytes.len(), 118 + commit.op.encode().unwrap().len());
    assert_eq!(&seal_bytes[..4], b"CMIT");
    assert_eq!(Commit::decode(&seal_bytes).unwrap(), commit);
    assert_eq!(
        commit.id().unwrap(),
        Commit::decode(&seal_bytes).unwrap().id().unwrap()
    );
    // The first seal has no predecessor; later ones must reference exactly one.
    let op = Op::signed(
        &root(),
        claims(2, NOW, OpId::NONE, vec![]),
        add_member([0x22; 32], PERMANENT),
    )
    .unwrap();
    assert!(Commit::signed(&root(), op.clone(), 0, CommitId::EMPTY, NOW).is_err());
    assert!(Commit::signed(&root(), op.clone(), 1, CommitId::from_bytes([1; 32]), NOW).is_err());
    assert!(Commit::signed(&root(), op, 2, CommitId::EMPTY, NOW).is_err());
}

#[test]
fn signature_domains_are_separated_and_ids_cover_the_signature() {
    let author = admin();
    let op = Op::signed(
        &author,
        claims(1, NOW, OpId::NONE, vec![]),
        add_member([0x21; 32], PERMANENT),
    )
    .unwrap();
    op.verify(NET, EPOCH, NOW).unwrap();
    // A signature over the same bytes without the op domain prefix must not verify.
    let mut bare = op.clone();
    let mut unsigned = op.encode().unwrap();
    unsigned.truncate(unsigned.len() - 64);
    bare.signature = author.sign(&unsigned);
    assert!(matches!(
        bare.verify(NET, EPOCH, NOW),
        Err(Error::Rpc(RpcFailure::ManagementBadSignature))
    ));

    let mut state = fresh();
    let commit = seal(
        &mut state,
        &root(),
        claims(1, NOW, OpId::NONE, vec![]),
        add_member([0x21; 32], PERMANENT),
        NOW,
    )
    .unwrap();
    commit.verify(&root().public(), NET, EPOCH).unwrap();
    let mut bare_commit = commit.clone();
    let mut body = commit.encode().unwrap();
    body.truncate(body.len() - 64);
    bare_commit.signature = root().sign(&body);
    assert!(matches!(
        bare_commit.verify(&root().public(), NET, EPOCH),
        Err(Error::Rpc(RpcFailure::ManagementBadSignature))
    ));

    // Ops and seals both hash their signatures.
    let mut edited = op.clone();
    edited.signature[0] ^= 1;
    assert_ne!(op.id().unwrap(), edited.id().unwrap());
    let mut edited_seal = commit.clone();
    edited_seal.signature[0] ^= 1;
    assert_ne!(commit.id().unwrap(), edited_seal.id().unwrap());
}

#[test]
fn principal_identity_is_domain_separated_from_node_identity() {
    let identity = admin();
    assert_ne!(
        principal_id(&identity.public()).0,
        node_id(&identity.public())
    );
    let op = Op::signed(
        &identity,
        claims(1, NOW, OpId::NONE, vec![]),
        add_member([0x21; 32], PERMANENT),
    )
    .unwrap();
    assert_eq!(op.principal(), principal_id(&identity.public()));
}

#[test]
fn codec_rejects_hostile_lengths_tags_and_values() {
    let author = admin();
    let op = Op::signed(
        &author,
        claims(
            1,
            NOW,
            OpId::NONE,
            vec![OpId::from_bytes([1; 32]), OpId::from_bytes([2; 32])],
        ),
        add_member([0x21; 32], PERMANENT),
    )
    .unwrap();
    let bytes = op.encode().unwrap();
    assert_eq!(bytes.len(), 175 + 64 + 43);
    for cut in 0..bytes.len() {
        assert!(Op::decode(&bytes[..cut]).is_err(), "truncated at {cut}");
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(Op::decode(&trailing).is_err());
    let action_at = 109 + 64 + 2;
    // Each mutation starts from the same valid encoding. Some cases only require rejection.
    for (offset, replacement, expected) in [
        (
            3,
            b"2".as_slice(),
            Some(crate::DecodeError::InvalidMagic {
                field: "management operation",
            }),
        ),
        (
            5,
            &[2],
            Some(crate::DecodeError::InvalidValue {
                field: "management operation schema",
                reason: "unsupported schema",
            }),
        ),
        (108, &[5], None),
        (
            109,
            &[9; 32],
            Some(crate::DecodeError::InvalidValue {
                field: "operation parents",
                reason: "too many, zero or not strictly ordered",
            }),
        ),
        (109, &[2; 32], None),
        (109, &[0; 32], None),
        (
            12,
            &[0; 8],
            Some(crate::DecodeError::ZeroField { field: "epoch" }),
        ),
        // Author sequences start at one.
        (
            52,
            &[0; 8],
            Some(crate::DecodeError::ZeroField {
                field: "author sequence",
            }),
        ),
        (
            action_at,
            &[u8::MAX],
            Some(crate::DecodeError::InvalidValue {
                field: "management action tag",
                reason: "unknown action",
            }),
        ),
        (
            action_at - 1,
            &[0],
            Some(crate::DecodeError::InvalidValue {
                field: "management action length",
                reason: "outside permitted bounds",
            }),
        ),
    ] {
        let mut malformed = bytes.clone();
        malformed[offset..offset + replacement.len()].copy_from_slice(replacement);
        let result = Op::decode(&malformed);
        if let Some(expected) = expected {
            assert!(
                matches!(&result, Err(Error::Decode(error)) if *error == expected),
                "patch {replacement:?} at {offset}: expected {expected:?}, got {result:?}"
            );
        } else {
            assert!(result.is_err(), "patch {replacement:?} at {offset}");
        }
    }

    // Booleans are only 0 or 1.
    let member = Action::AddMember(AddMember {
        group: None,
        node: [0x21; 32],
        expires: PERMANENT,
        relay: true,
        data: false,
    })
    .encode()
    .unwrap();
    assert_eq!(member.len(), 43);
    // IPv4 lives in the low four bytes of the 16-byte address, family is 4 or 6.
    let pool = Action::SetIpPool(SetIpPool {
        pool: [0x61; 16].try_into().unwrap(),
        realm: [0x71; 16].try_into().unwrap(),
        address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
        prefix_len: 24,
        kind: PoolKind::Member,
        lease_secs: 3600,
    })
    .encode()
    .unwrap();
    assert_eq!(pool.len(), 56);
    for (base, offset, value, expected) in [
        (member, 41, 2, "management flag"),
        (pool.clone(), 33, 5, "address family"),
        (pool, 34, 1, "IPv4 address padding"),
    ] {
        let mut malformed = base;
        malformed[offset] = value;
        let result = Action::decode(&malformed);
        assert!(
            matches!(&result, Err(Error::Decode(crate::DecodeError::InvalidValue { field, .. })) if *field == expected),
            "byte {value} at {offset}: expected {expected}, got {result:?}"
        );
    }
    // A pool prefix holds no host bits; the same validation covers Rust values.
    let host_bits = Action::SetIpPool(SetIpPool {
        pool: [0x61; 16].try_into().unwrap(),
        realm: [0x71; 16].try_into().unwrap(),
        address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        prefix_len: 24,
        kind: PoolKind::Member,
        lease_secs: 3600,
    });
    assert!(matches!(
        host_bits.encode(),
        Err(Error::Decode(crate::DecodeError::InvalidValue {
            field: "pool prefix",
            ..
        }))
    ));
    // Empty or unknown permission bits, zero identifiers, empty roles.
    for mask in [0u16, 0x100] {
        assert!(matches!(
            grant_principal(PrincipalId([1; 32]), mask, Scope::Network, PERMANENT).encode(),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "permission mask",
                ..
            }))
        ));
    }
    assert!(
        Action::RemoveMember(RemoveMember { node: [0; 32] })
            .encode()
            .is_err()
    );
    assert!(matches!(
        Action::SetGuestPolicy(SetGuestPolicy {
            resource: [1; 16].try_into().unwrap(),
            enabled: true,
            max_lease_secs: 0,
        })
        .encode(),
        Err(Error::Decode(crate::DecodeError::InvalidValue {
            field: "guest lease",
            ..
        }))
    ));
    assert!(
        Action::SetGuestPolicy(SetGuestPolicy {
            resource: [1; 16].try_into().unwrap(),
            enabled: false,
            max_lease_secs: 60,
        })
        .encode()
        .is_err()
    );
    // The capability proof must be one of the declared parents.
    assert!(
        Op::signed(
            &author,
            claims(1, NOW, OpId::from_bytes([0x99; 32]), vec![]),
            add_member([0x21; 32], PERMANENT)
        )
        .is_err()
    );
}

#[test]
fn wrong_network_epoch_and_signature_never_commit() {
    let mut state = fresh();
    let author = admin();
    let mut crossed = claims(1, NOW, OpId::NONE, vec![]);
    crossed.network = [9; 6];
    let op = Op::signed(&author, crossed, add_member([0x21; 32], PERMANENT)).unwrap();
    assert!(matches!(
        op.verify(NET, EPOCH, NOW),
        Err(Error::ManagementState(
            crate::ManagementStateError::NetworkMismatch
        ))
    ));
    assert!(matches!(
        state.prepare(op, &root(), NOW),
        Err(Error::ManagementState(
            crate::ManagementStateError::NetworkMismatch
        ))
    ));
    let mut crossed = claims(1, NOW, OpId::NONE, vec![]);
    crossed.epoch = 2;
    let op = Op::signed(&author, crossed, add_member([0x21; 32], PERMANENT)).unwrap();
    assert!(matches!(
        state.prepare(op, &root(), NOW),
        Err(Error::ManagementState(
            crate::ManagementStateError::EpochMismatch
        ))
    ));

    let mut tampered = Op::signed(
        &author,
        claims(1, NOW, OpId::NONE, vec![]),
        add_member([0x21; 32], PERMANENT),
    )
    .unwrap();
    tampered.signature[0] ^= 1;
    let sealed = Commit::signed(&root(), tampered, 1, CommitId::EMPTY, NOW).unwrap();
    assert!(matches!(
        state.accept(sealed),
        Err(Error::Rpc(RpcFailure::ManagementBadSignature))
    ));

    // A root seal never substitutes for the op's own authorization.
    let unauthorized = Commit::signed(
        &root(),
        Op::signed(
            &author,
            claims(1, NOW, OpId::NONE, vec![]),
            add_member([0x21; 32], PERMANENT),
        )
        .unwrap(),
        1,
        CommitId::EMPTY,
        NOW,
    )
    .unwrap();
    assert!(matches!(
        state.accept(unauthorized),
        Err(Error::Governance(GovernanceError::ProofRequired))
    ));
    assert_eq!(state.head(), (0, CommitId::EMPTY));
    assert!(state.member(&[0x21; 32], NOW).is_none());
}

#[test]
fn prepare_validates_without_publishing() {
    let mut state = fresh();
    let op = Op::signed(
        &root(),
        claims(1, NOW, OpId::NONE, vec![]),
        add_member([0x21; 32], PERMANENT),
    )
    .unwrap();
    let commit = state.prepare(op, &root(), NOW).unwrap();
    assert_eq!(state.head(), (0, CommitId::EMPTY));
    assert!(state.commits().is_empty());
    assert_eq!(commit.seq, 1);
    assert_eq!(commit.previous, CommitId::EMPTY);
    assert_eq!(state.accept(commit).unwrap(), Apply::Inserted);
    assert_eq!(state.head().0, 1);
    // Commit time never goes backwards.
    let late = Op::signed(
        &root(),
        claims(2, NOW - 20, OpId::NONE, vec![]),
        add_member([0x22; 32], PERMANENT),
    )
    .unwrap();
    assert!(matches!(
        state.prepare(late, &root(), NOW - 10),
        Err(Error::ManagementState(
            crate::ManagementStateError::TimeRegression
        ))
    ));
    // Only the configured root may append.
    let next = Op::signed(
        &root(),
        claims(2, NOW + 1, OpId::NONE, vec![]),
        add_member([0x22; 32], PERMANENT),
    )
    .unwrap();
    assert!(matches!(
        state.prepare(next, &admin(), NOW + 1),
        Err(Error::ManagementState(
            crate::ManagementStateError::NotRootWriter
        ))
    ));
}

#[test]
fn an_administrator_commits_without_being_a_mesh_member() {
    let mut state = fresh();
    let admin = admin();
    let node = [0x21; 32];
    let grant = seal(
        &mut state,
        &root(),
        claims(1, NOW, OpId::NONE, vec![]),
        grant_to(
            &admin,
            MANAGE_MEMBERS | DELEGATE_ADMIN,
            Scope::Network,
            PERMANENT,
        ),
        NOW,
    )
    .unwrap();
    let proof = grant.op.id().unwrap();
    seal(
        &mut state,
        &admin,
        claims(1, NOW + 10, proof, vec![proof]),
        add_member(node, PERMANENT),
        NOW + 10,
    )
    .unwrap();
    assert!(state.member(&node, NOW + 10).is_some());
    assert!(state.member(&node_id(&admin.public()), NOW + 10).is_none());
    assert!(state.capability(&proof, NOW + 10).is_some());
    assert_eq!(state.head().0, 2);

    // A permission mask without manage_members cannot add members.
    let weak = other();
    let weak_grant = seal(
        &mut state,
        &root(),
        claims(2, NOW + 11, OpId::NONE, vec![]),
        grant_to(&weak, MANAGE_ACL, Scope::Network, PERMANENT),
        NOW + 11,
    )
    .unwrap();
    let weak_proof = weak_grant.op.id().unwrap();
    let denied = forge(
        &state,
        &weak,
        claims(1, NOW + 12, weak_proof, vec![weak_proof]),
        add_member([0x23; 32], PERMANENT),
        NOW + 12,
    );
    assert!(matches!(
        state.accept(denied),
        Err(Error::Governance(GovernanceError::MissingPermission))
    ));
}

#[test]
fn grants_cannot_widen_mask_scope_or_term() {
    let mut state = fresh();
    let a = admin();
    let b = other();
    let mine = [0x51; 16].try_into().unwrap();
    let grant = seal(
        &mut state,
        &root(),
        claims(1, NOW, OpId::NONE, vec![]),
        grant_to(
            &a,
            MANAGE_ACL | DELEGATE_ADMIN,
            Scope::Resource(mine),
            PERMANENT,
        ),
        NOW,
    )
    .unwrap();
    let proof = grant.op.id().unwrap();
    let wider_mask = forge(
        &state,
        &a,
        claims(1, NOW + 1, proof, vec![proof]),
        grant_to(
            &b,
            MANAGE_ACL | MANAGE_MEMBERS,
            Scope::Resource(mine),
            PERMANENT,
        ),
        NOW + 1,
    );
    assert!(matches!(
        state.accept(wider_mask),
        Err(Error::Governance(GovernanceError::MaskEscalation))
    ));
    let wider_scope = forge(
        &state,
        &a,
        claims(2, NOW + 2, proof, vec![proof]),
        grant_to(&b, MANAGE_ACL, Scope::Network, PERMANENT),
        NOW + 2,
    );
    assert!(matches!(
        state.accept(wider_scope),
        Err(Error::Governance(GovernanceError::ScopeEscalation))
    ));
    // A one-hour grant cannot be delegated for two hours.
    let limited = seal(
        &mut state,
        &root(),
        claims(2, NOW + 3, OpId::NONE, vec![]),
        grant_to(&a, DELEGATE_ADMIN, Scope::Network, NOW + 3600),
        NOW + 3,
    )
    .unwrap();
    let limited_proof = limited.op.id().unwrap();
    let longer = forge(
        &state,
        &a,
        claims(3, NOW + 4, limited_proof, vec![limited_proof]),
        grant_principal(
            principal_id(&b.public()),
            DELEGATE_ADMIN,
            Scope::Network,
            NOW + 7200,
        ),
        NOW + 4,
    );
    assert!(matches!(
        state.accept(longer),
        Err(Error::Governance(GovernanceError::TermEscalation))
    ));
    // An explicit short authorization really expires; nothing renews it implicitly.
    assert!(state.capability(&limited_proof, NOW + 3601).is_none());
}

#[test]
fn proof_chain_depth_is_bounded() {
    let mut state = fresh();
    let a = admin();
    let b = other();
    let c = third();
    let d = fourth();
    let first = seal(
        &mut state,
        &root(),
        claims(1, NOW, OpId::NONE, vec![]),
        grant_to(&a, DELEGATE_ADMIN, Scope::Network, PERMANENT),
        NOW,
    )
    .unwrap();
    let p1 = first.op.id().unwrap();
    let second = seal(
        &mut state,
        &a,
        claims(1, NOW + 1, p1, vec![p1]),
        grant_to(&b, DELEGATE_ADMIN, Scope::Network, PERMANENT),
        NOW + 1,
    )
    .unwrap();
    let p2 = second.op.id().unwrap();
    let third_grant = seal(
        &mut state,
        &b,
        claims(1, NOW + 2, p2, vec![p2]),
        grant_to(&c, DELEGATE_ADMIN, Scope::Network, PERMANENT),
        NOW + 2,
    )
    .unwrap();
    let p3 = third_grant.op.id().unwrap();
    let deepest = seal(
        &mut state,
        &c,
        claims(1, NOW + 3, p3, vec![p3]),
        grant_to(&d, DELEGATE_ADMIN, Scope::Network, PERMANENT),
        NOW + 3,
    )
    .unwrap();
    let p4 = deepest.op.id().unwrap();
    let fifth = forge(
        &state,
        &d,
        claims(1, NOW + 4, p4, vec![p4]),
        grant_principal(
            PrincipalId([0xee; 32]),
            DELEGATE_ADMIN,
            Scope::Network,
            PERMANENT,
        ),
        NOW + 4,
    );
    assert!(matches!(
        state.accept(fifth),
        Err(Error::Governance(GovernanceError::ProofDepthExceeded))
    ));
}

#[test]
fn revocation_tombstones_the_chain_but_keeps_committed_configuration() {
    let mut state = fresh();
    let a = admin();
    let b = other();
    let c = third();
    let node = [0x31; 32];
    let grant_a = seal(
        &mut state,
        &root(),
        claims(1, NOW, OpId::NONE, vec![]),
        grant_to(
            &a,
            MANAGE_MEMBERS | DELEGATE_ADMIN,
            Scope::Network,
            PERMANENT,
        ),
        NOW,
    )
    .unwrap();
    let a_proof = grant_a.op.id().unwrap();
    let grant_b = seal(
        &mut state,
        &a,
        claims(1, NOW + 1, a_proof, vec![a_proof]),
        grant_to(&b, MANAGE_MEMBERS, Scope::Network, PERMANENT),
        NOW + 1,
    )
    .unwrap();
    let b_proof = grant_b.op.id().unwrap();
    seal(
        &mut state,
        &b,
        claims(1, NOW + 2, b_proof, vec![b_proof]),
        add_member(node, PERMANENT),
        NOW + 2,
    )
    .unwrap();

    // A stranger with delegate_admin is not an ancestor issuer of b's grant.
    let grant_c = seal(
        &mut state,
        &root(),
        claims(2, NOW + 3, OpId::NONE, vec![]),
        grant_to(&c, DELEGATE_ADMIN, Scope::Network, PERMANENT),
        NOW + 3,
    )
    .unwrap();
    let c_proof = grant_c.op.id().unwrap();
    let foreign = forge(
        &state,
        &c,
        claims(1, NOW + 4, c_proof, vec![c_proof]),
        Action::RevokeCapability(RevokeCapability { grant: b_proof }),
        NOW + 4,
    );
    assert!(matches!(
        state.accept(foreign),
        Err(Error::Governance(GovernanceError::NotAncestor))
    ));

    // Root revocation kills new writes on the chain and keeps the committed member.
    seal(
        &mut state,
        &root(),
        claims(3, NOW + 5, OpId::NONE, vec![]),
        Action::RevokeCapability(RevokeCapability { grant: a_proof }),
        NOW + 5,
    )
    .unwrap();
    assert!(state.capability(&a_proof, NOW + 5).is_none());
    assert!(state.capability(&b_proof, NOW + 5).is_none());
    assert!(state.member(&node, NOW + 3600).is_some());
    let after = forge(
        &state,
        &b,
        claims(2, NOW + 6, b_proof, vec![b_proof]),
        add_member([0x32; 32], PERMANENT),
        NOW + 6,
    );
    assert!(matches!(
        state.accept(after),
        Err(Error::Governance(GovernanceError::RevokedCapability))
    ));
    // The tombstone is permanent and cannot be revoked twice.
    let again = forge(
        &state,
        &root(),
        claims(4, NOW + 7, OpId::NONE, vec![]),
        Action::RevokeCapability(RevokeCapability { grant: a_proof }),
        NOW + 7,
    );
    assert!(matches!(
        state.accept(again),
        Err(Error::Governance(GovernanceError::AlreadyRevoked))
    ));
    assert_eq!(state.head().0, 5);
}

#[test]
fn missing_dependencies_wait_without_effect() {
    let mut state = fresh();
    let unknown = OpId::from_bytes([0x5a; 32]);
    let op = Op::signed(
        &root(),
        claims(1, NOW, OpId::NONE, vec![unknown]),
        add_member([0x21; 32], PERMANENT),
    )
    .unwrap();
    assert!(matches!(
        state.prepare(op, &root(), NOW),
        Err(Error::Governance(GovernanceError::MissingDependency))
    ));
    let sealed = Commit::signed(
        &root(),
        Op::signed(
            &root(),
            claims(1, NOW, OpId::NONE, vec![unknown]),
            add_member([0x21; 32], PERMANENT),
        )
        .unwrap(),
        1,
        CommitId::EMPTY,
        NOW,
    )
    .unwrap();
    assert!(matches!(
        state.accept(sealed),
        Err(Error::Governance(GovernanceError::MissingDependency))
    ));
    // A gap in the root chain is a missing predecessor, not a new sequence.
    let first = seal(
        &mut state,
        &root(),
        claims(2, NOW, OpId::NONE, vec![]),
        add_member([0x22; 32], PERMANENT),
        NOW,
    )
    .unwrap();
    let jump = Commit::signed(
        &root(),
        Op::signed(
            &root(),
            claims(3, NOW + 1, OpId::NONE, vec![]),
            add_member([0x23; 32], PERMANENT),
        )
        .unwrap(),
        3,
        first.id().unwrap(),
        NOW + 1,
    )
    .unwrap();
    assert!(matches!(
        state.accept(jump),
        Err(Error::Governance(GovernanceError::MissingDependency))
    ));
    assert_eq!(state.head().0, 1);
}

#[test]
fn one_hundred_replays_apply_once() {
    let mut state = fresh();
    let commit = seal(
        &mut state,
        &root(),
        claims(1, NOW, OpId::NONE, vec![]),
        add_member([0x21; 32], PERMANENT),
        NOW,
    )
    .unwrap();
    for _ in 0..100 {
        assert_eq!(state.accept(commit.clone()).unwrap(), Apply::Duplicate);
    }
    assert_eq!(state.commits().len(), 1);
    assert_eq!(state.head().0, 1);
    // The same op may never be applied at a second sequence.
    let resubmitted =
        Commit::signed(&root(), commit.op.clone(), 2, commit.id().unwrap(), NOW + 1).unwrap();
    assert!(matches!(
        state.accept(resubmitted),
        Err(Error::Governance(GovernanceError::AlreadySubmitted))
    ));
    assert_eq!(state.commits().len(), 1);
}

#[test]
fn author_equivocation_isolates_only_that_author() {
    let mut state = fresh();
    let a = admin();
    let node = [0x21; 32];
    let grant = seal(
        &mut state,
        &root(),
        claims(1, NOW, OpId::NONE, vec![]),
        grant_to(&a, MANAGE_MEMBERS, Scope::Network, PERMANENT),
        NOW,
    )
    .unwrap();
    let proof = grant.op.id().unwrap();
    seal(
        &mut state,
        &a,
        claims(1, NOW + 1, proof, vec![proof]),
        add_member(node, PERMANENT),
        NOW + 1,
    )
    .unwrap();
    let fork = forge(
        &state,
        &a,
        claims(1, NOW + 2, proof, vec![proof]),
        add_member([0x22; 32], PERMANENT),
        NOW + 2,
    );
    assert!(matches!(
        state.accept(fork),
        Err(Error::Governance(GovernanceError::AuthorEquivocation))
    ));
    assert_eq!(state.diagnostics().len(), 1);
    assert_eq!(
        state.diagnostics()[0].kind,
        DiagnosticKind::AuthorEquivocation
    );
    assert_eq!(state.head().0, 2);
    let later = forge(
        &state,
        &a,
        claims(2, NOW + 3, proof, vec![proof]),
        add_member([0x23; 32], PERMANENT),
        NOW + 3,
    );
    assert!(matches!(
        state.accept(later),
        Err(Error::Governance(GovernanceError::AuthorIsolated))
    ));
    // An independent administrator is unaffected.
    let peer = other();
    let peer_grant = seal(
        &mut state,
        &root(),
        claims(2, NOW + 4, OpId::NONE, vec![]),
        grant_to(&peer, MANAGE_MEMBERS, Scope::Network, PERMANENT),
        NOW + 4,
    )
    .unwrap();
    let peer_proof = peer_grant.op.id().unwrap();
    seal(
        &mut state,
        &peer,
        claims(1, NOW + 5, peer_proof, vec![peer_proof]),
        add_member([0x24; 32], PERMANENT),
        NOW + 5,
    )
    .unwrap();
    assert!(state.member(&[0x24; 32], NOW + 5).is_some());
}

#[test]
fn root_equivocation_fails_closed() {
    let mut state = fresh();
    let first = seal(
        &mut state,
        &root(),
        claims(1, NOW, OpId::NONE, vec![]),
        add_member([0x21; 32], PERMANENT),
        NOW,
    )
    .unwrap();
    let second = seal(
        &mut state,
        &root(),
        claims(2, NOW + 1, OpId::NONE, vec![]),
        add_member([0x22; 32], PERMANENT),
        NOW + 1,
    )
    .unwrap();
    let fork = Commit::signed(
        &root(),
        Op::signed(
            &root(),
            claims(3, NOW + 2, OpId::NONE, vec![]),
            add_member([0x23; 32], PERMANENT),
        )
        .unwrap(),
        2,
        first.id().unwrap(),
        NOW + 2,
    )
    .unwrap();
    assert!(matches!(
        state.accept(fork),
        Err(Error::Governance(GovernanceError::RootEquivocation))
    ));
    assert!(state.is_unavailable());
    assert_eq!(
        state.diagnostics()[0].kind,
        DiagnosticKind::RootEquivocation
    );
    assert_eq!(state.head().0, 2);
    // Once unavailable, not even the genuine next commit is applied.
    assert!(state.accept(second).is_err());
    let next = Commit::signed(
        &root(),
        Op::signed(
            &root(),
            claims(4, NOW + 3, OpId::NONE, vec![]),
            add_member([0x25; 32], PERMANENT),
        )
        .unwrap(),
        3,
        state.head().1,
        NOW + 3,
    )
    .unwrap();
    assert!(matches!(
        state.accept(next),
        Err(Error::Governance(GovernanceError::Unavailable))
    ));
}

#[test]
fn deny_wins_and_rule_removal_needs_the_current_version() {
    let mut state = fresh();
    let a = admin();
    let subject = [0x41; 32];
    let resource = [0x51; 16].try_into().unwrap();
    let grant = seal(
        &mut state,
        &root(),
        claims(1, NOW, OpId::NONE, vec![]),
        grant_to(&a, MANAGE_ACL, Scope::Network, PERMANENT),
        NOW,
    )
    .unwrap();
    let proof = grant.op.id().unwrap();
    let allow = seal(
        &mut state,
        &a,
        claims(1, NOW + 1, proof, vec![proof]),
        Action::PutAclRule(PutAclRule {
            rule: [1; 16].try_into().unwrap(),
            subject,
            resource,
            effect: Effect::Allow,
            valid_until: PERMANENT,
        }),
        NOW + 1,
    )
    .unwrap();
    let allow_id = allow.op.id().unwrap();
    let deny = seal(
        &mut state,
        &a,
        claims(2, NOW + 2, proof, vec![proof, allow_id]),
        Action::PutAclRule(PutAclRule {
            rule: [2; 16].try_into().unwrap(),
            subject,
            resource,
            effect: Effect::Deny,
            valid_until: PERMANENT,
        }),
        NOW + 2,
    )
    .unwrap();
    let deny_id = deny.op.id().unwrap();
    assert_eq!(state.acl(&subject, &resource, NOW + 2), Access::Deny);
    assert_eq!(state.rules().len(), 2);

    let stale = forge(
        &state,
        &a,
        claims(3, NOW + 3, proof, vec![proof, allow_id]),
        Action::RemoveAclRule(RemoveAclRule {
            rule: [1; 16].try_into().unwrap(),
            expected: deny_id,
        }),
        NOW + 3,
    );
    assert!(matches!(
        state.accept(stale),
        Err(Error::Governance(GovernanceError::StaleRule))
    ));
    let unmotivated = forge(
        &state,
        &a,
        claims(4, NOW + 4, proof, vec![proof]),
        Action::RemoveAclRule(RemoveAclRule {
            rule: [1; 16].try_into().unwrap(),
            expected: allow_id,
        }),
        NOW + 4,
    );
    assert!(matches!(
        state.accept(unmotivated),
        Err(Error::Governance(GovernanceError::MissingRuleParent))
    ));
    seal(
        &mut state,
        &a,
        claims(5, NOW + 5, proof, vec![proof, allow_id]),
        Action::RemoveAclRule(RemoveAclRule {
            rule: [1; 16].try_into().unwrap(),
            expected: allow_id,
        }),
        NOW + 5,
    )
    .unwrap();
    // Removing an Allow never resurrects it; the other rule's Deny still wins.
    assert_eq!(state.acl(&subject, &resource, NOW + 5), Access::Deny);
    seal(
        &mut state,
        &a,
        claims(6, NOW + 6, proof, vec![proof, deny_id]),
        Action::RemoveAclRule(RemoveAclRule {
            rule: [2; 16].try_into().unwrap(),
            expected: deny_id,
        }),
        NOW + 6,
    )
    .unwrap();
    // Deleting the Deny leaves absence, never an older Allow version.
    assert_eq!(state.acl(&subject, &resource, NOW + 6), Access::Absent);
    assert!(state.rule(&[1; 16].try_into().unwrap()).is_none());
    let twice = forge(
        &state,
        &a,
        claims(7, NOW + 7, proof, vec![proof, deny_id]),
        Action::RemoveAclRule(RemoveAclRule {
            rule: [2; 16].try_into().unwrap(),
            expected: deny_id,
        }),
        NOW + 7,
    );
    assert!(matches!(
        state.accept(twice),
        Err(Error::Governance(GovernanceError::RuleRemoved))
    ));
}

#[test]
fn resource_scoped_permission_cannot_touch_another_resource() {
    let mut state = fresh();
    let a = admin();
    let subject = [0x41; 32];
    let mine = [0x51; 16].try_into().unwrap();
    let theirs = [0x52; 16].try_into().unwrap();
    let grant = seal(
        &mut state,
        &root(),
        claims(1, NOW, OpId::NONE, vec![]),
        grant_to(&a, MANAGE_ACL, Scope::Resource(mine), PERMANENT),
        NOW,
    )
    .unwrap();
    let proof = grant.op.id().unwrap();
    let foreign = forge(
        &state,
        &a,
        claims(1, NOW + 1, proof, vec![proof]),
        Action::PutAclRule(PutAclRule {
            rule: [1; 16].try_into().unwrap(),
            subject,
            resource: theirs,
            effect: Effect::Allow,
            valid_until: PERMANENT,
        }),
        NOW + 1,
    );
    assert!(matches!(
        state.accept(foreign),
        Err(Error::Governance(GovernanceError::ScopeForbidden))
    ));
    seal(
        &mut state,
        &a,
        claims(2, NOW + 2, proof, vec![proof]),
        Action::PutAclRule(PutAclRule {
            rule: [2; 16].try_into().unwrap(),
            subject,
            resource: mine,
            effect: Effect::Allow,
            valid_until: PERMANENT,
        }),
        NOW + 2,
    )
    .unwrap();
    assert_eq!(state.acl(&subject, &mine, NOW + 2), Access::Allow);
    assert_eq!(state.acl(&subject, &theirs, NOW + 2), Access::Absent);
}

#[test]
fn long_lived_configuration_outlives_the_signer_and_only_explicit_terms_expire() {
    let mut state = fresh();
    let a = admin();
    let node = [0x21; 32];
    let guest_node = [0x22; 32];
    let grant = seal(
        &mut state,
        &root(),
        claims(1, NOW, OpId::NONE, vec![]),
        grant_to(
            &a,
            MANAGE_MEMBERS | DELEGATE_ADMIN,
            Scope::Network,
            PERMANENT,
        ),
        NOW,
    )
    .unwrap();
    let proof = grant.op.id().unwrap();
    seal(
        &mut state,
        &a,
        claims(1, NOW + 1, proof, vec![proof]),
        add_member(node, PERMANENT),
        NOW + 1,
    )
    .unwrap();
    seal(
        &mut state,
        &a,
        claims(2, NOW + 2, proof, vec![proof]),
        add_member(guest_node, NOW + 100),
        NOW + 2,
    )
    .unwrap();
    // The root later revokes that administrator: no confirmed configuration disappears.
    seal(
        &mut state,
        &root(),
        claims(2, NOW + 3, OpId::NONE, vec![]),
        Action::RevokeCapability(RevokeCapability { grant: proof }),
        NOW + 3,
    )
    .unwrap();
    assert!(state.member(&node, NOW + 3600).is_some());
    assert!(state.member(&guest_node, NOW + 50).is_some());
    assert!(state.member(&guest_node, NOW + 100).is_none());
    // Removal is an explicit governance op, not an expiry side effect.
    seal(
        &mut state,
        &root(),
        claims(3, NOW + 4, OpId::NONE, vec![]),
        Action::RemoveMember(RemoveMember { node }),
        NOW + 4,
    )
    .unwrap();
    assert!(state.member(&node, NOW + 5).is_none());
    let twice = forge(
        &state,
        &root(),
        claims(4, NOW + 5, OpId::NONE, vec![]),
        Action::RemoveMember(RemoveMember { node }),
        NOW + 5,
    );
    assert!(matches!(
        state.accept(twice),
        Err(Error::Governance(GovernanceError::MemberRemoved))
    ));
}

#[test]
fn two_static_claims_for_one_address_are_both_kept_for_ipam() {
    let mut state = fresh();
    let realm = [0x71; 16].try_into().unwrap();
    let pool = PoolId::new([0x61; 16]).unwrap();
    let node = [0x21; 32];
    let address = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
    seal(
        &mut state,
        &root(),
        claims(1, NOW, OpId::NONE, vec![]),
        Action::SetIpPool(SetIpPool {
            pool,
            realm,
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
            prefix_len: 24,
            kind: PoolKind::Member,
            lease_secs: 3600,
        }),
        NOW,
    )
    .unwrap();
    seal(
        &mut state,
        &root(),
        claims(2, NOW + 1, OpId::NONE, vec![]),
        add_member(node, PERMANENT),
        NOW + 1,
    )
    .unwrap();
    for (seq, claim) in [(3u64, [0x81u8; 32]), (4, [0x82; 32])] {
        seal(
            &mut state,
            &root(),
            claims(seq, NOW + seq, OpId::NONE, vec![]),
            Action::ReserveAddress(ReserveAddress {
                claim: AddressClaimId::new(claim).unwrap(),
                realm,
                pool,
                node,
                address,
                kind: AddressClaimKind::Static,
                generation: 1,
                valid_until: PERMANENT,
            }),
            NOW + seq,
        )
        .unwrap();
    }
    // Two static claims for one address stay ambiguous; IPAM decides, not governance.
    assert_eq!(state.claims().len(), 2);
    assert!(state.claims().iter().all(|claim| claim.address == address));
    assert_eq!(state.pools().len(), 1);

    let outside = forge(
        &state,
        &root(),
        claims(5, NOW + 5, OpId::NONE, vec![]),
        Action::ReserveAddress(ReserveAddress {
            claim: crate::management::AddressClaimId::new([0x83; 32]).unwrap(),
            realm,
            pool,
            node,
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5)),
            kind: AddressClaimKind::Static,
            generation: 1,
            valid_until: PERMANENT,
        }),
        NOW + 5,
    );
    assert!(matches!(
        state.accept(outside),
        Err(Error::Decode(crate::DecodeError::InvalidValue {
            field: "address claim",
            ..
        }))
    ));
    let stranger = forge(
        &state,
        &root(),
        claims(6, NOW + 6, OpId::NONE, vec![]),
        Action::ReserveAddress(ReserveAddress {
            claim: crate::management::AddressClaimId::new([0x84; 32]).unwrap(),
            realm,
            pool,
            node: [0x99; 32],
            address,
            kind: AddressClaimKind::Static,
            generation: 1,
            valid_until: PERMANENT,
        }),
        NOW + 6,
    );
    assert!(matches!(
        state.accept(stranger),
        Err(Error::ManagementState(
            crate::ManagementStateError::NotAMember
        ))
    ));
    // Releasing an unknown claim cannot borrow any pool scope.
    let unknown = forge(
        &state,
        &root(),
        claims(7, NOW + 7, OpId::NONE, vec![]),
        Action::ReleaseAddress(ReleaseAddress {
            claim: crate::management::AddressClaimId::new([0x85; 32]).unwrap(),
        }),
        NOW + 7,
    );
    assert!(matches!(
        state.accept(unknown),
        Err(Error::ManagementState(
            crate::ManagementStateError::UnknownClaim
        ))
    ));
    let released = seal(
        &mut state,
        &root(),
        claims(8, NOW + 8, OpId::NONE, vec![]),
        Action::ReleaseAddress(ReleaseAddress {
            claim: crate::management::AddressClaimId::new([0x81; 32]).unwrap(),
        }),
        NOW + 8,
    )
    .unwrap();
    assert!(released.seq > 0);
    assert_eq!(state.claims().len(), 1);
}
