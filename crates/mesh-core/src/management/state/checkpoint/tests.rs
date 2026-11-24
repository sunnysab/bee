use super::*;

const NET: NetworkId = [9; 32];
const NOW: u64 = 1_800_000_000;
fn root() -> Identity {
    Identity::fixture([1; 32], [2; 32], [3; 32])
}
fn append(state: &mut State, action: Action) -> Commit {
    let seq = state.head().0 + 1;
    let at = NOW + seq;
    let op = Op::signed(
        &root(),
        Claims {
            network: NET,
            epoch: 1,
            author_seq: seq,
            issued: at,
            expires: PERMANENT,
            capability_proof: [0; 32],
            parents: vec![],
        },
        action,
    )
    .unwrap();
    let commit = state.prepare(op, &root(), at).unwrap();
    state.accept(commit.clone()).unwrap();
    commit
}
fn fresh() -> State {
    State::new(NET, root().public(), 1).unwrap()
}
fn policy(value: u32) -> Action {
    Action::SetGuestPolicy(SetGuestPolicy {
        resource: [4; 16],
        enabled: true,
        max_lease_secs: value,
    })
}
fn connectivity(node: [u8; 32]) -> Action {
    Action::SetConnectivityPolicy(SetConnectivityPolicy {
        node,
        mapping_allow: true,
        dht_allow: DhtMode::Announce,
    })
}

#[test]
fn compaction_keeps_connectivity_policy_and_a_missing_row_stays_denied() {
    let member = Action::AddMember(AddMember {
        node: [5; 32],
        expires: PERMANENT,
        relay: true,
        data: true,
    });
    let mut state = fresh();
    append(&mut state, member.clone());
    let committed = append(&mut state, connectivity([5; 32]));
    let op = committed.op.id().unwrap();
    let digest = state.digest().unwrap();
    let snapshot = state.compact(&root()).unwrap();
    assert_eq!(state.digest().unwrap(), digest);
    // The policy survives as an ordinary action fact, not a side table.
    let action = connectivity([5; 32]).encode().unwrap();
    let at = snapshot
        .windows(action.len())
        .position(|window| window == action)
        .expect("policy fact in snapshot");
    let restored =
        State::decode_store(&state.encode_store().unwrap(), NET, root().public(), 1).unwrap();
    assert_eq!(restored.digest().unwrap(), digest);
    let view = restored.connectivity_policy(&[5; 32], NOW + 500).unwrap();
    assert!(view.mapping_allow);
    assert_eq!(view.dht_allow, DhtMode::Announce);
    assert_eq!(view.op, op);

    // A member without a policy row is denied; nothing may default to allow.
    let mut plain = fresh();
    append(&mut plain, member);
    let image = plain.encode_store().unwrap();
    let plain = State::decode_store(&image, NET, root().public(), 1).unwrap();
    assert!(plain.member(&[5; 32], NOW + 500).is_some());
    assert!(plain.connectivity_policy(&[5; 32], NOW + 500).is_none());

    // The same facts restore through the signed snapshot path.
    let mut peer = fresh();
    peer.install_snapshot(&snapshot).unwrap();
    assert_eq!(
        peer.connectivity_policy(&[5; 32], NOW + 500).unwrap().op,
        op
    );

    // An edited policy fact breaks the root signature instead of restoring a wider policy.
    let mut tampered = snapshot.clone();
    tampered[at + action.len() - 1] = 0;
    let mut other = fresh();
    assert!(other.install_snapshot(&tampered).is_err());
    assert_eq!(other.head(), (0, [0; 32]));
}

#[test]
fn compaction_is_signed_smaller_and_keeps_facts_fingerprints_and_continuity() {
    let mut state = fresh();
    let first = append(&mut state, policy(60));
    for value in 61..92 {
        append(&mut state, policy(value));
    }
    let head = state.head();
    let digest = state.digest().unwrap();
    let checkpoint = state.signed_checkpoint(&root()).unwrap();
    assert_eq!(
        state.verify_checkpoint(&checkpoint).unwrap(),
        (head.0, head.1, digest)
    );
    let before = state.encode_store().unwrap().len();
    let snapshot = state.compact(&root()).unwrap();
    assert!(state.commits().is_empty());
    assert_eq!(state.base(), head);
    assert_eq!(state.digest().unwrap(), digest);
    let image = state.encode_store().unwrap();
    assert!(
        image.len() < before,
        "checkpoint must remove superseded signed payloads"
    );
    let mut restored = State::decode_store(&image, NET, root().public(), 1).unwrap();
    assert_eq!(restored.head(), head);
    assert_eq!(restored.digest().unwrap(), digest);
    assert_eq!(restored.accept(first).unwrap(), Apply::Duplicate);
    let next = append(&mut restored, policy(120));
    assert_eq!(next.seq, head.0 + 1);
    assert_eq!(next.previous, head.1);
    let mut peer = fresh();
    peer.install_snapshot(&snapshot).unwrap();
    peer.accept(next).unwrap();
    assert_eq!(peer.digest().unwrap(), restored.digest().unwrap());
}

#[test]
fn old_or_tampered_signed_snapshots_cannot_restore_revoked_capabilities() {
    let admin = Identity::fixture([4; 32], [5; 32], [6; 32]);
    let mut state = fresh();
    let grant = append(
        &mut state,
        Action::GrantCapability(GrantCapability {
            subject: principal_id(&admin.public()),
            mask: MANAGE_MEMBERS,
            scope: Scope::Network,
            not_before: NOW,
            expires: PERMANENT,
        }),
    );
    let proof = grant.op.id().unwrap();
    let old = state.compact(&root()).unwrap();
    append(
        &mut state,
        Action::RevokeCapability(RevokeCapability { grant: proof }),
    );
    let current = state.compact(&root()).unwrap();
    assert!(matches!(
        state.install_snapshot(&old),
        Err(Error::Invalid("MANAGEMENT_STALE_SNAPSHOT"))
    ));
    let mut peer = fresh();
    peer.install_snapshot(&current).unwrap();
    assert!(peer.capability(&proof, NOW + 100).is_none());
    assert!(peer.install_snapshot(&old).is_err());
    let image = peer.encode_store().unwrap();
    let peer = State::decode_store(&image, NET, root().public(), 1).unwrap();
    let op = Op::signed(
        &admin,
        Claims {
            network: NET,
            epoch: 1,
            author_seq: 1,
            issued: NOW + 100,
            expires: PERMANENT,
            capability_proof: proof,
            parents: vec![proof],
        },
        Action::AddMember(AddMember {
            node: [5; 32],
            expires: PERMANENT,
            relay: true,
            data: true,
        }),
    )
    .unwrap();
    assert!(matches!(
        peer.prepare(op, &root(), NOW + 100),
        Err(Error::Invalid("MANAGEMENT_REVOKED_CAPABILITY"))
    ));
    let mut bad = current;
    let end = bad.len() - 1;
    bad[end] ^= 1;
    assert!(state.install_snapshot(&bad).is_err());
    assert!(state.capability(&proof, NOW + 100).is_none());
}

#[test]
fn signed_snapshot_context_lengths_and_store_images_are_strict() {
    let mut state = fresh();
    append(&mut state, policy(60));
    let snapshot = state.compact(&root()).unwrap();
    let mut wrong_network = State::new([8; 32], root().public(), 1).unwrap();
    assert!(wrong_network.install_snapshot(&snapshot).is_err());
    let mut wrong_epoch = State::new(NET, root().public(), 2).unwrap();
    assert!(wrong_epoch.install_snapshot(&snapshot).is_err());
    let other = Identity::fixture([7; 32], [8; 32], [9; 32]);
    let mut wrong_root = State::new(NET, other.public(), 1).unwrap();
    assert!(wrong_root.install_snapshot(&snapshot).is_err());
    assert!(state.compact(&other).is_err());
    let mut malformed = snapshot[..snapshot.len() - 64].to_vec();
    malformed[86..90].copy_from_slice(&u32::MAX.to_be_bytes());
    sign(&root(), SNAPSHOT_DOMAIN, &mut malformed);
    assert!(state.install_snapshot(&malformed).is_err());
    let image = state.encode_store().unwrap();
    for length in [0, 3, 75, image.len() - 1] {
        assert!(State::decode_store(&image[..length], NET, root().public(), 1).is_err());
    }
    let mut trailing = image.clone();
    trailing.push(0);
    assert!(State::decode_store(&trailing, NET, root().public(), 1).is_err());
    assert!(State::decode_store(&image, NET, root().public(), 2).is_err());
}

#[test]
fn local_recovery_keeps_fail_closed_flags_and_compacted_root_fork_detection() {
    let mut state = fresh();
    let first = append(
        &mut state,
        Action::AddMember(AddMember {
            node: [5; 32],
            expires: PERMANENT,
            relay: true,
            data: true,
        }),
    );
    state.compact(&root()).unwrap();
    let fork = Commit::signed(&root(), first.op, 1, [0; 32], NOW + 20).unwrap();
    assert!(matches!(
        state.accept(fork),
        Err(Error::Invalid("MANAGEMENT_ROOT_EQUIVOCATION"))
    ));
    assert!(state.is_unavailable());
    let image = state.encode_store().unwrap();
    let restored = State::decode_store(&image, NET, root().public(), 1).unwrap();
    assert!(restored.is_unavailable());
    assert!(restored.member(&[5; 32], NOW + 100).is_none());
    assert_eq!(
        restored.diagnostics()[0].code,
        "MANAGEMENT_ROOT_EQUIVOCATION"
    );
}
