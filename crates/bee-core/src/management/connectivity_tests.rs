//! Frozen action tag 11: one connectivity policy per node, authorized by `MANAGE_PEERING`.

use super::*;
use crate::identity::Identity;
use crate::{Error, NetworkId, NodeId, Result};

const NET: NetworkId = [0x7a; 32];
const EPOCH: u64 = 1;
const NOW: u64 = 1_800_000_000;
const NODE: NodeId = [0x21; 32];

fn root() -> Identity {
    Identity::fixture([0x11; 32], [0x22; 32], [0x33; 32])
}
fn admin() -> Identity {
    Identity::fixture([0x44; 32], [0x55; 32], [0x66; 32])
}
fn other() -> Identity {
    Identity::fixture([0x77; 32], [0x88; 32], [0x99; 32])
}

fn fresh() -> State {
    State::new(NET, root().public(), EPOCH).unwrap()
}

fn claims(seq: u64, at: u64, proof: OpId, mut parents: Vec<OpId>) -> Claims {
    parents.sort_unstable();
    Claims {
        network: NET,
        epoch: EPOCH,
        author_seq: seq,
        issued: at,
        expires: PERMANENT,
        capability_proof: proof,
        parents,
    }
}

fn add_member(node: NodeId, expires: u64) -> Action {
    Action::AddMember(AddMember {
        node,
        expires,
        relay: true,
        data: true,
    })
}

fn policy_for(node: NodeId, mapping_allow: bool, dht_allow: DhtMode) -> Action {
    Action::SetConnectivityPolicy(SetConnectivityPolicy {
        node,
        mapping_allow,
        dht_allow,
    })
}

fn policy(node: NodeId) -> Action {
    policy_for(node, true, DhtMode::Announce)
}

fn grant_to(subject: &Identity, mask: u16, scope: Scope) -> Action {
    Action::GrantCapability(GrantCapability {
        subject: principal_id(&subject.public()),
        mask,
        scope,
        not_before: NOW,
        expires: PERMANENT,
    })
}

fn seal(
    state: &mut State,
    author: &Identity,
    claims: Claims,
    action: Action,
    at: u64,
) -> Result<Commit> {
    let op = Op::signed(author, claims, action)?;
    let commit = state.prepare(op, &root(), at)?;
    state.accept(commit.clone())?;
    Ok(commit)
}

/// Root-sealed bytes that skipped `prepare`, to prove `accept` re-checks authority.
fn forge(state: &State, author: &Identity, claims: Claims, action: Action, at: u64) -> Commit {
    let op = Op::signed(author, claims, action).unwrap();
    Commit::signed(&root(), op, state.head().0 + 1, state.head().1, at).unwrap()
}

#[test]
fn connectivity_policy_body_is_strictly_34_bytes_after_tag_11() {
    for (mode, wire) in [
        (DhtMode::Off, 0u8),
        (DhtMode::Lookup, 1),
        (DhtMode::Announce, 2),
    ] {
        let action = policy_for(NODE, false, mode);
        let bytes = action.encode().unwrap();
        assert_eq!(bytes.len(), 35);
        assert_eq!(bytes[0], 11);
        assert_eq!(&bytes[1..33], &NODE);
        assert_eq!(bytes[33], 0);
        assert_eq!(bytes[34], wire);
        assert_eq!(Action::decode(&bytes).unwrap(), action);
    }
    let action = policy(NODE);
    let bytes = action.encode().unwrap();
    assert_eq!(bytes[33], 1);

    // 201 fixed bytes plus 35 action bytes; the seal adds its own 118.
    let author = admin();
    let op = Op::signed(&author, claims(1, NOW, [0; 32], vec![]), action).unwrap();
    let op_bytes = op.encode().unwrap();
    assert_eq!(op_bytes.len(), 236);
    assert_eq!(Op::decode(&op_bytes).unwrap(), op);
    assert_eq!(&op_bytes[135..137], &35u16.to_be_bytes());
    assert_eq!(op_bytes[137], 11);

    assert!(matches!(
        Action::decode(&bytes[..34]),
        Err(Error::Invalid("MANAGEMENT_BAD_ACTION_LENGTH"))
    ));
    let mut long = bytes.clone();
    long.push(0);
    assert!(matches!(
        Action::decode(&long),
        Err(Error::Invalid("MANAGEMENT_BAD_ACTION_LENGTH"))
    ));
    let mut zero = bytes.clone();
    zero[1..33].fill(0);
    assert!(matches!(
        Action::decode(&zero),
        Err(Error::Invalid("MANAGEMENT_ZERO_NODE"))
    ));
    let mut flag = bytes.clone();
    flag[33] = 2;
    assert!(matches!(
        Action::decode(&flag),
        Err(Error::Invalid("MANAGEMENT_BAD_FLAG"))
    ));
    let mut mode = bytes.clone();
    mode[34] = 3;
    assert!(matches!(
        Action::decode(&mode),
        Err(Error::Invalid("MANAGEMENT_BAD_DHT_MODE"))
    ));
    let mut tag = bytes.clone();
    tag[0] = 16;
    assert!(matches!(
        Action::decode(&tag),
        Err(Error::Invalid("MANAGEMENT_BAD_ACTION_TAG"))
    ));
    // A Rust value is checked by the same decoder, so the local signer cannot seal it.
    assert!(matches!(
        policy_for([0; 32], true, DhtMode::Off).encode(),
        Err(Error::Invalid("MANAGEMENT_ZERO_NODE"))
    ));
}

#[test]
fn connectivity_policy_requires_manage_peering_scoped_to_that_node() {
    let mut state = fresh();
    let a = admin();
    let grant = seal(
        &mut state,
        &root(),
        claims(1, NOW, [0; 32], vec![]),
        grant_to(&a, MANAGE_PEERING, Scope::Resource(node_resource(&NODE))),
        NOW,
    )
    .unwrap();
    let proof = grant.op.id().unwrap();

    // Another node's resource is a different scope; prepare and accept both refuse.
    let foreign = [0x22; 32];
    assert!(matches!(
        state.prepare(
            Op::signed(&a, claims(1, NOW + 1, proof, vec![proof]), policy(foreign)).unwrap(),
            &root(),
            NOW + 1
        ),
        Err(Error::Invalid("MANAGEMENT_SCOPE_FORBIDDEN"))
    ));
    let foreign_seal = forge(
        &state,
        &a,
        claims(1, NOW + 2, proof, vec![proof]),
        policy(foreign),
        NOW + 2,
    );
    assert!(matches!(
        state.accept(foreign_seal),
        Err(Error::Invalid("MANAGEMENT_SCOPE_FORBIDDEN"))
    ));
    seal(
        &mut state,
        &a,
        claims(1, NOW + 3, proof, vec![proof]),
        policy(NODE),
        NOW + 3,
    )
    .unwrap();
    assert!(!state.is_unavailable());

    // `MANAGE_ACL` is not a connectivity permission.
    let weak = other();
    let acl = seal(
        &mut state,
        &root(),
        claims(2, NOW + 4, [0; 32], vec![]),
        grant_to(&weak, MANAGE_ACL, Scope::Network),
        NOW + 4,
    )
    .unwrap();
    let acl_proof = acl.op.id().unwrap();
    let unaudited = forge(
        &state,
        &weak,
        claims(1, NOW + 5, acl_proof, vec![acl_proof]),
        policy([0x23; 32]),
        NOW + 5,
    );
    assert!(matches!(
        state.accept(unaudited),
        Err(Error::Invalid("MANAGEMENT_MISSING_PERMISSION"))
    ));

    // A network-scoped `MANAGE_PEERING` grant covers any node.
    let peer = seal(
        &mut state,
        &root(),
        claims(3, NOW + 6, [0; 32], vec![]),
        grant_to(&weak, MANAGE_PEERING, Scope::Network),
        NOW + 6,
    )
    .unwrap();
    let peer_proof = peer.op.id().unwrap();
    seal(
        &mut state,
        &weak,
        claims(1, NOW + 7, peer_proof, vec![peer_proof]),
        policy([0x23; 32]),
        NOW + 7,
    )
    .unwrap();
}

#[test]
fn connectivity_policy_denies_without_a_valid_member_and_when_unavailable() {
    let mut state = fresh();
    let committed = seal(
        &mut state,
        &root(),
        claims(1, NOW, [0; 32], vec![]),
        policy(NODE),
        NOW,
    )
    .unwrap();
    // A committed policy neither grants nor implies membership.
    assert!(state.member(&NODE, NOW).is_none());
    assert!(state.connectivity_policy(&NODE, NOW).is_none());
    seal(
        &mut state,
        &root(),
        claims(2, NOW + 1, [0; 32], vec![]),
        add_member(NODE, NOW + 100),
        NOW + 1,
    )
    .unwrap();
    assert_eq!(
        state.connectivity_policy(&NODE, NOW + 1),
        Some(ConnectivityPolicyView {
            node: NODE,
            mapping_allow: true,
            dht_allow: DhtMode::Announce,
            op: committed.op.id().unwrap(),
        })
    );
    // Expiry and explicit removal both deny, while the policy row stays committed.
    assert!(state.connectivity_policy(&NODE, NOW + 100).is_none());
    seal(
        &mut state,
        &root(),
        claims(3, NOW + 2, [0; 32], vec![]),
        Action::RemoveMember(RemoveMember { node: NODE }),
        NOW + 2,
    )
    .unwrap();
    assert!(state.connectivity_policy(&NODE, NOW + 3).is_none());

    // An unavailable state exposes no policy at all.
    let mut forked = fresh();
    let first = seal(
        &mut forked,
        &root(),
        claims(1, NOW, [0; 32], vec![]),
        add_member(NODE, PERMANENT),
        NOW,
    )
    .unwrap();
    seal(
        &mut forked,
        &root(),
        claims(2, NOW + 1, [0; 32], vec![]),
        policy(NODE),
        NOW + 1,
    )
    .unwrap();
    assert!(forked.connectivity_policy(&NODE, NOW + 1).is_some());
    let fork = Commit::signed(&root(), first.op, 1, [0; 32], NOW + 9).unwrap();
    assert!(matches!(
        forked.accept(fork),
        Err(Error::Invalid("MANAGEMENT_ROOT_EQUIVOCATION"))
    ));
    assert!(forked.is_unavailable());
    assert!(forked.connectivity_policy(&NODE, NOW + 1).is_none());
}

#[test]
fn connectivity_policy_updates_in_place_and_capacity_counts_nodes() {
    let mut state = fresh();
    seal(
        &mut state,
        &root(),
        claims(1, NOW, [0; 32], vec![]),
        add_member(NODE, PERMANENT),
        NOW,
    )
    .unwrap();
    seal(
        &mut state,
        &root(),
        claims(2, NOW + 1, [0; 32], vec![]),
        policy(NODE),
        NOW + 1,
    )
    .unwrap();
    let updated = seal(
        &mut state,
        &root(),
        claims(3, NOW + 2, [0; 32], vec![]),
        policy_for(NODE, false, DhtMode::Off),
        NOW + 2,
    )
    .unwrap();
    // Re-committing one node overwrites its row instead of consuming a second slot.
    let view = state.connectivity_policy(&NODE, NOW + 2).unwrap();
    assert_eq!(view.op, updated.op.id().unwrap());
    assert!(!view.mapping_allow);
    assert_eq!(view.dht_allow, DhtMode::Off);

    let mut seq = 3;
    for index in 0..MAX_CONNECTIVITY_POLICIES - 1 {
        let mut node = [0x5a; 32];
        node[0] = index as u8;
        seq += 1;
        seal(
            &mut state,
            &root(),
            claims(seq, NOW + seq, [0; 32], vec![]),
            policy(node),
            NOW + seq,
        )
        .unwrap();
    }
    // The table is full, but an existing node may still be updated.
    seq += 1;
    seal(
        &mut state,
        &root(),
        claims(seq, NOW + seq, [0; 32], vec![]),
        policy(NODE),
        NOW + seq,
    )
    .unwrap();
    seq += 1;
    let overflow = [0x77; 32];
    assert!(matches!(
        state.prepare(
            Op::signed(
                &root(),
                claims(seq, NOW + seq, [0; 32], vec![]),
                policy(overflow)
            )
            .unwrap(),
            &root(),
            NOW + seq
        ),
        Err(Error::Invalid("MANAGEMENT_CAPACITY"))
    ));
    assert!(!state.is_unavailable());
    let head = state.head();
    let overflow_seal = forge(
        &state,
        &root(),
        claims(seq, NOW + seq, [0; 32], vec![]),
        policy(overflow),
        NOW + seq,
    );
    assert!(matches!(
        state.accept(overflow_seal),
        Err(Error::Invalid("MANAGEMENT_CAPACITY"))
    ));
    assert!(state.is_unavailable());
    assert_eq!(state.head(), head);
}
