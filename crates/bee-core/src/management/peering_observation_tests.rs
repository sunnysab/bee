use super::*;
use crate::identity::Identity;
use crate::management::{Action, Op, OperationClaims, PERMANENT, PeeringApproval};

fn root() -> Identity {
    Identity::fixture([1; 32], [2; 32], [3; 32])
}
fn state() -> State {
    State::new([9; 6], root().public(), 1).unwrap()
}
fn key(direction: GrantPurpose) -> PeeringObservationKey {
    PeeringObservationKey {
        publisher: [1; 6],
        recipient: [2; 6],
        direction,
        scope: [3; 32],
    }
}
fn forward() -> PeeringObservationKey {
    key(GrantPurpose::PublisherToRecipient)
}
fn version(n: u64) -> PeeringVersion {
    PeeringVersion {
        generation: 1,
        version: n,
    }
}
fn approve(
    state: &mut State,
    key: PeeringObservationKey,
    n: u64,
    digest: u8,
    expected_op: OpId,
    enabled: bool,
) -> OpId {
    let action = Action::PeeringApproval(PeeringApproval {
        import_key: key.digest().unwrap(),
        generation: 1,
        version: n,
        digest: [digest; 32],
        limits: [4; 32],
        expected_op,
        enabled,
    });
    assert!(action.encode().unwrap().len() <= 256);
    let op = Op::signed(
        &root(),
        OperationClaims {
            network: [9; 6],
            epoch: 1,
            author_seq: state.next_root_sequence().unwrap(),
            issued: 1,
            expires: PERMANENT,
            capability_proof: OpId::NONE,
            parents: vec![],
        },
        action,
    )
    .unwrap();
    let id = op.id().unwrap();
    let commit = state.prepare(op, &root(), 1).unwrap();
    state.accept(commit).unwrap();
    id
}
fn observed(n: u64, digest: u8, state: &State) -> PeeringObservationStore {
    let mut store = PeeringObservationStore::new();
    store
        .observe(forward(), version(n), [digest; 32], state)
        .unwrap();
    store
}

#[test]
fn peering_highest_version_survives_restart() {
    let s = state();
    let store = observed(7, 7, &s);
    let path = std::env::temp_dir().join(format!(
        "bee-peering-test-{:032x}",
        u128::from_be_bytes(crate::random().unwrap())
    ));
    store.save(&path).unwrap();
    let restored = PeeringObservationStore::load(&path).unwrap();
    assert_eq!(
        restored.highest_seen(forward()),
        Some((version(7), [7; 32], false))
    );
    let mut updated = restored;
    updated.observe(forward(), version(8), [8; 32], &s).unwrap();
    updated.save(&path).unwrap();
    let reopened = PeeringObservationStore::load(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    assert_eq!(
        reopened.highest_seen(forward()),
        Some((version(8), [8; 32], false))
    );
}
#[test]
fn peering_lower_version_does_not_overwrite() {
    let s = state();
    let mut store = observed(7, 7, &s);
    assert!(store.observe(forward(), version(6), [6; 32], &s).is_err());
    assert_eq!(
        store.highest_seen(forward()),
        Some((version(7), [7; 32], false))
    );
}
#[test]
fn peering_directions_count_independently() {
    let s = state();
    let mut store = observed(7, 7, &s);
    let reverse = key(GrantPurpose::RecipientToPublisher);
    store.observe(reverse, version(1), [1; 32], &s).unwrap();
    assert_eq!(store.highest_seen(forward()).unwrap().0, version(7));
    assert_eq!(store.highest_seen(reverse).unwrap().0, version(1));
}
#[test]
fn peering_equivocation_pauses_and_survives_restart() {
    let mut s = state();
    let mut store = observed(1, 1, &s);
    approve(&mut s, forward(), 1, 1, OpId::NONE, true);
    assert!(store.permits(forward(), &s));
    assert!(store.observe(forward(), version(1), [2; 32], &s).unwrap());
    assert!(!store.permits(forward(), &s));
    let restored = PeeringObservationStore::decode(&store.encode()).unwrap();
    assert!(restored.highest_seen(forward()).unwrap().2);
    assert!(!restored.permits(forward(), &s));
}
#[test]
fn peering_higher_version_clears_pause_only() {
    let s = state();
    let mut store = observed(1, 1, &s);
    store.observe(forward(), version(1), [2; 32], &s).unwrap();
    store.observe(forward(), version(2), [3; 32], &s).unwrap();
    assert_eq!(
        store.highest_seen(forward()),
        Some((version(2), [3; 32], false))
    );
    assert!(!store.permits(forward(), &s));
}
#[test]
fn peering_revocation_rejects_replayed_approval() {
    let mut s = state();
    let mut store = observed(1, 1, &s);
    approve(&mut s, forward(), 1, 1, OpId::NONE, true);
    store.deny(forward(), &s).unwrap();
    let mut store = PeeringObservationStore::decode(&store.encode()).unwrap();
    assert!(!store.permits(forward(), &s));
    assert!(store.clear_denial(forward(), &s).is_err());
}
#[test]
fn peering_new_unapproved_declaration_does_not_restore_revocation() {
    let mut s = state();
    let mut store = observed(1, 1, &s);
    approve(&mut s, forward(), 1, 1, OpId::NONE, true);
    store.deny(forward(), &s).unwrap();
    store.observe(forward(), version(2), [2; 32], &s).unwrap();
    assert!(!store.permits(forward(), &s));
    assert!(store.clear_denial(forward(), &s).is_err());
}
#[test]
fn peering_regrant_needs_explicit_clear_and_new_approval() {
    let mut s = state();
    let mut store = observed(1, 1, &s);
    let old = approve(&mut s, forward(), 1, 1, OpId::NONE, true);
    store.deny(forward(), &s).unwrap();
    store.observe(forward(), version(2), [2; 32], &s).unwrap();
    approve(&mut s, forward(), 2, 2, old, true);
    assert!(!store.permits(forward(), &s));
    store.clear_denial(forward(), &s).unwrap();
    assert!(store.permits(forward(), &s));
    assert!(
        PeeringObservationStore::decode(&store.encode())
            .unwrap()
            .permits(forward(), &s)
    );
}
#[test]
fn peering_corrupted_state_is_rejected() {
    let s = state();
    let mut bytes = observed(1, 1, &s).encode();
    bytes[30] ^= 1;
    assert!(PeeringObservationStore::decode(&bytes).is_err());
}

#[test]
fn peering_observation_capacity_is_bounded() {
    let s = state();
    let mut store = PeeringObservationStore::new();
    for n in 1..=MAX_PEERING_OBSERVATIONS {
        let mut k = forward();
        k.scope = [0; 32];
        k.scope[..8].copy_from_slice(&(n as u64).to_be_bytes());
        store.observe(k, version(1), [1; 32], &s).unwrap();
    }
    let mut extra = forward();
    extra.scope = [255; 32];
    assert!(store.observe(extra, version(1), [1; 32], &s).is_err());
    let image = store.encode();
    assert_eq!(image.len(), MAX_PEERING_OBSERVATIONS_BYTES);
    assert!(PeeringObservationStore::decode(&image).is_ok());
}

#[test]
fn peering_new_version_requires_explicit_clear_even_without_withdrawal() {
    let mut s = state();
    let mut store = observed(1, 1, &s);
    let old = approve(&mut s, forward(), 1, 1, OpId::NONE, true);
    store.observe(forward(), version(2), [2; 32], &s).unwrap();
    approve(&mut s, forward(), 2, 2, old, true);
    assert!(!store.permits(forward(), &s));
    store.clear_denial(forward(), &s).unwrap();
    assert!(store.permits(forward(), &s));
}
