use super::*;

const NET: NetworkId = [9; 6];
const NOW: u64 = 1_800_000_000;
fn root() -> Identity {
    Identity::fixture([1; 32], [2; 32], [3; 32])
}
fn append(state: &mut State, action: Action) -> Commit {
    let seq = state.head().0 + 1;
    let at = NOW + seq;
    let op = Op::signed(
        &root(),
        OperationClaims {
            network: NET,
            epoch: 1,
            author_seq: seq,
            issued: at,
            expires: PERMANENT,
            capability_proof: OpId::NONE,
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
        resource: [4; 16].try_into().unwrap(),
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
        group: None,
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
    assert_eq!(other.head(), (0, CommitId::EMPTY));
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
        Err(Error::Governance(GovernanceError::StaleSnapshot))
    ));
    let mut peer = fresh();
    peer.install_snapshot(&current).unwrap();
    assert!(peer.capability(&proof, NOW + 100).is_none());
    assert!(peer.install_snapshot(&old).is_err());
    let image = peer.encode_store().unwrap();
    let peer = State::decode_store(&image, NET, root().public(), 1).unwrap();
    let op = Op::signed(
        &admin,
        OperationClaims {
            network: NET,
            epoch: 1,
            author_seq: 1,
            issued: NOW + 100,
            expires: PERMANENT,
            capability_proof: proof,
            parents: vec![proof],
        },
        Action::AddMember(AddMember {
            group: None,
            node: [5; 32],
            expires: PERMANENT,
            relay: true,
            data: true,
        }),
    )
    .unwrap();
    assert!(matches!(
        peer.prepare(op, &root(), NOW + 100),
        Err(Error::Governance(GovernanceError::RevokedCapability))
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
    let mut wrong_network = State::new([8; 6], root().public(), 1).unwrap();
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
            group: None,
            node: [5; 32],
            expires: PERMANENT,
            relay: true,
            data: true,
        }),
    );
    state.compact(&root()).unwrap();
    let fork = Commit::signed(&root(), first.op, 1, CommitId::EMPTY, NOW + 20).unwrap();
    assert!(matches!(
        state.accept(fork),
        Err(Error::Governance(GovernanceError::RootEquivocation))
    ));
    assert!(state.is_unavailable());
    let image = state.encode_store().unwrap();
    let restored = State::decode_store(&image, NET, root().public(), 1).unwrap();
    assert!(restored.is_unavailable());
    assert!(restored.member(&[5; 32], NOW + 100).is_none());
    assert_eq!(
        restored.diagnostics()[0].kind,
        super::DiagnosticKind::RootEquivocation
    );
}

/// Encoded commit payload length, measured from a real signed commit.
fn commit_len(action: Action) -> usize {
    let op = Op::signed(
        &root(),
        OperationClaims {
            network: NET,
            epoch: 1,
            author_seq: 1,
            issued: NOW,
            expires: PERMANENT,
            capability_proof: OpId::NONE,
            parents: vec![],
        },
        action,
    )
    .unwrap();
    Commit::signed(&root(), op, 1, CommitId::EMPTY, NOW)
        .unwrap()
        .encode()
        .unwrap()
        .len()
}

fn rule(id: u8) -> Action {
    Action::PutAclRule(PutAclRule {
        rule: [id; 16].try_into().unwrap(),
        subject: [7; 32],
        resource: [8; 16].try_into().unwrap(),
        effect: Effect::Allow,
        valid_until: PERMANENT,
    })
}

fn signed(seq: u64, action: Action) -> Op {
    let at = NOW + seq;
    Op::signed(
        &root(),
        OperationClaims {
            network: NET,
            epoch: 1,
            author_seq: seq,
            issued: at,
            expires: PERMANENT,
            capability_proof: OpId::NONE,
            parents: vec![],
        },
        action,
    )
    .unwrap()
}

/// Fill the counters as if `rows` ops had been committed, without signing each one.
fn preload(state: &mut State, rows: usize, action_len: usize) {
    let row = 2 + COMMIT_FIXED + action_len;
    state.commit_bytes = rows * row;
    // Unique ids, otherwise the maps collapse and the counters disagree with the tables.
    let id = |i: usize| {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
        id
    };
    state.ops = (0..rows)
        .map(|i| (OpId::from_bytes(id(i)), i as u64 + 1))
        .collect();
    state.commit_ids = (0..rows)
        .map(|i| (i as u64 + 1, CommitId::from_bytes(id(i))))
        .collect();
    state.authors.insert(
        super::PrincipalId([9; 32]),
        (0..rows)
            .map(|i| (i as u64 + 1, OpId::from_bytes(id(i))))
            .collect(),
    );
}

/// The gate's arithmetic must never run short, or it would admit an op the encoder then
/// overflows. Check both budgets against the real encoded sizes after every accept, for a
/// brand-new author (the only case where the author row is extra) and an existing one.
#[test]
fn size_gate_never_underestimates_the_encoded_image() {
    let action = rule(1);
    let mut state = fresh();
    for seq in 1..=64u64 {
        let at = NOW + seq;
        let op = signed(seq, action.clone());
        let action_len = action.encode().unwrap().len();
        let author = op.principal();
        let commit = state.prepare(op, &root(), at).unwrap();
        assert!(
            state.exhausted(author, 0, action_len).is_none(),
            "the gate admitted the op"
        );
        state.accept(commit).unwrap();
        // The image counter is exact; the material counter may only ever over-state, so it
        // can close the gate early but never admit an op whose payload overflows.
        assert_eq!(
            state.image_size(),
            state.encode_store().unwrap().len(),
            "image accounting drifted at {seq}"
        );
        assert!(
            state.material_size() >= state.material_data().unwrap().len(),
            "material accounting ran short at {seq}"
        );
    }
}

/// The gate is the encoded size, so at the exact fill level the next row that fits must be
/// admitted and the one after it refused, leaving the refused state fail-closed.
#[test]
fn size_gate_admits_exactly_what_fits_and_then_fails_closed() {
    let action = rule(1);
    let action_len = action.encode().unwrap().len();
    let mut state = fresh();
    // Largest row count the gate still accepts; `preload` is monotone in `rows`.
    let (mut lo, mut hi) = (0usize, MAX_COMMITS);
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        preload(&mut state, mid, action_len);
        if state
            .exhausted(super::PrincipalId([9; 32]), 0, action_len)
            .is_none()
        {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    let fits = lo;
    preload(&mut state, fits, action_len);
    assert!(
        state
            .exhausted(super::PrincipalId([9; 32]), 0, action_len)
            .is_none(),
        "the recovering row is admitted"
    );
    preload(&mut state, fits + 1, action_len);
    assert!(
        state
            .exhausted(super::PrincipalId([9; 32]), 0, action_len)
            .is_some(),
        "one more row is refused"
    );
    eprintln!("size gate admits {fits} rows of a {action_len}-byte action");

    // The same filled state rejects a real op through `accept`, and never publishes it.
    preload(&mut state, fits + 1, action_len);
    let head = state.head();
    let op = signed(head.0 + 1, action);
    let commit = Commit::signed(&root(), op, head.0 + 1, head.1, NOW).unwrap();
    assert!(matches!(
        state.accept(commit),
        Err(Error::Capacity(crate::CapacityError::Governance(
            CapacityKind::Image
        )))
    ));
    assert!(
        state.is_unavailable(),
        "an unretainable record is fail-closed"
    );
    assert_eq!(state.head(), head, "nothing was published");
}

/// The incrementally maintained total must equal a full re-encode of every row, and the
/// predicted image length must equal the real one: a counter that runs short would let
/// `accept` publish a state `encode_store` then refuses to write.
#[test]
fn incremental_commit_bytes_match_the_encoded_image() {
    let mut state = fresh();
    for (seq, id) in (1..=6u64).zip([1u8, 2, 3, 4, 5, 6]) {
        let at = NOW + seq;
        let op = Op::signed(
            &root(),
            OperationClaims {
                network: NET,
                epoch: 1,
                author_seq: seq,
                issued: at,
                expires: PERMANENT,
                capability_proof: OpId::NONE,
                parents: vec![],
            },
            if id == 6 {
                Action::AddMember(AddMember {
                    group: None,
                    node: [5; 32],
                    expires: PERMANENT,
                    relay: true,
                    data: true,
                })
            } else {
                rule(id)
            },
        )
        .unwrap();
        let commit = state.prepare(op, &root(), at).unwrap();
        state.accept(commit).unwrap();
        assert_eq!(
            state.commit_bytes,
            state
                .commits
                .values()
                .map(|c| 2 + c.encode().unwrap().len())
                .sum::<usize>()
        );
        assert_eq!(state.image_size(), state.encode_store().unwrap().len());
    }
}

/// The retained window must let a read-only client distinguish "compacted to N" from
/// "nothing was ever committed"; both have an empty log.
#[test]
fn retained_from_reports_the_compacted_floor() {
    let mut state = fresh();
    assert_eq!(state.retained_from(), 1, "a fresh log retains from seq 1");
    for value in 1..=3u32 {
        append(&mut state, policy(value));
    }
    assert_eq!(state.retained_from(), 1);
    state.compact(&root()).unwrap();
    assert_eq!(state.retained_commit_count(), 0);
    assert_eq!(
        state.retained_from(),
        4,
        "window restarts above the checkpoint"
    );
    append(&mut state, policy(9));
    assert_eq!(state.retained_from(), 4, "the next commit resumes at seq 4");
}

/// Compaction empties the log, so the gate must see that budget return.
#[test]
fn compaction_returns_the_whole_commit_budget() {
    let len = commit_len(rule(1));
    let mut state = fresh();
    for seq in 1..=8u64 {
        let at = NOW + seq;
        let op = Op::signed(
            &root(),
            OperationClaims {
                network: NET,
                epoch: 1,
                author_seq: seq,
                issued: at,
                expires: PERMANENT,
                capability_proof: OpId::NONE,
                parents: vec![],
            },
            rule(1),
        )
        .unwrap();
        let commit = state.prepare(op, &root(), at).unwrap();
        state.accept(commit).unwrap();
    }
    assert_eq!(state.commit_bytes, 8 * (2 + len));
    let before = state.image_size();
    let material_before = state.usage().material_used;
    state.compact(&root()).unwrap();
    assert_eq!(state.commit_bytes, 0, "compaction clears the log budget");
    assert!(state.image_size() < before);
    // 同一条规则覆盖了七次，保留全部操作历史和一行当前规则。
    let released = 7 * (FACT_FIXED + rule(1).encode().unwrap().len());
    assert_eq!(state.usage().material_used, material_before - released);
    assert_eq!(state.material_size(), state.material_data().unwrap().len());
    assert_eq!(state.usage().ops, 8);
    eprintln!(
        "compact: material {material_before} -> {} (limit {}), image {} -> {} (limit {})",
        state.usage().material_used,
        state.usage().material_limit,
        before,
        state.usage().image_used,
        state.usage().image_limit
    );
}

/// A restored image must carry the same counter, or the gate would miscount after recovery.
#[test]
fn restored_images_rebuild_the_commit_byte_counter() {
    let mut state = fresh();
    for (seq, id) in (1..=5u64).zip([1u8, 2, 3, 4, 5]) {
        let at = NOW + seq;
        let op = Op::signed(
            &root(),
            OperationClaims {
                network: NET,
                epoch: 1,
                author_seq: seq,
                issued: at,
                expires: PERMANENT,
                capability_proof: OpId::NONE,
                parents: vec![],
            },
            rule(id),
        )
        .unwrap();
        let commit = state.prepare(op, &root(), at).unwrap();
        state.accept(commit).unwrap();
    }
    let image = state.encode_store().unwrap();
    assert_eq!(image.len(), state.image_size());
    let restored = State::decode_store(&image, NET, root().public(), 1).unwrap();
    assert_eq!(restored.commit_bytes, state.commit_bytes);
    assert_eq!(restored.image_size(), image.len());
    let compacted = {
        let mut copy = state.clone();
        copy.compact(&root()).unwrap();
        State::decode_store(&copy.encode_store().unwrap(), NET, root().public(), 1).unwrap()
    };
    assert_eq!(compacted.commit_bytes, 0);
}

/// The decode ceiling exists only so a legal image can always be read back; it must sit above
/// anything the size gate can admit, or a peer could publish an image we cannot decode.
#[test]
fn decode_ceiling_is_above_anything_the_size_gate_admits() {
    let smallest = commit_len(Action::SetGuestPolicy(SetGuestPolicy {
        resource: [4; 16].try_into().unwrap(),
        enabled: true,
        max_lease_secs: 60,
    }));
    let mut smallest = smallest;
    for action in [
        rule(1),
        Action::AddMember(AddMember {
            group: None,
            node: [5; 32],
            expires: PERMANENT,
            relay: true,
            data: true,
        }),
        connectivity([5; 32]),
    ] {
        smallest = smallest.min(commit_len(action));
    }
    let mut state = fresh();
    state.commit_bytes = 0;
    let room = MAX_IMAGE - state.image_size() - 40 - 88;
    let per_op = 2 + smallest + 40 + 40;
    let rows = room / per_op;
    assert!(
        rows < MAX_COMMITS,
        "size gate ({rows}) must bind before the decode ceiling ({MAX_COMMITS})"
    );
    eprintln!("size gate admits at most {rows} rows of the smallest legal action");
}

/// The gate must let a real chain grow far past the old fixed count before it closes, and
/// close exactly at the byte budget, not earlier. This drives real signed ops through
/// `prepare`/`accept` rather than preloading counters, so it measures the actual limit.
#[test]
fn real_chain_grows_past_the_old_count_and_closes_on_bytes() {
    let action = rule(1);
    let action_len = action.encode().unwrap().len();
    let mut state = fresh();
    let mut ops = 0u64;
    loop {
        let seq = state.head().0 + 1;
        let at = NOW + seq;
        let op = signed(seq, action.clone());
        let Ok(commit) = state.prepare(op, &root(), at) else {
            break;
        };
        if state.accept(commit).is_err() {
            break;
        }
        ops += 1;
    }
    eprintln!(
        "committed {ops} ops of {action_len} bytes; image {} / {MAX_IMAGE}",
        state.image_size()
    );
    // The old fixed count was 4096; the byte budget must allow far more than that.
    assert!(ops > 4096 * 2, "the byte budget must exceed the old count");
    // And it must stop because a byte budget is spent, not an unrelated table limit.
    let over_image = state.image_size() + 2 + COMMIT_FIXED + action_len > MAX_IMAGE;
    let over_material =
        state.material_size() + 3 * OPS_ROW + FACT_FIXED + action_len > MAX_MATERIAL;
    assert!(over_image || over_material, "a byte budget closed the gate");
    // A proposal is refused at `prepare`, before any seal exists, so the committed state is
    // untouched and still readable. `unavailable` only latches once a *sealed* commit is
    // refused, which this loop cannot reach.
    assert!(!state.is_unavailable(), "no sealed commit was refused");
    let image = state.encode_store().unwrap();
    assert_eq!(
        image.len(),
        state.image_size(),
        "the image still round-trips"
    );
    let restored = State::decode_store(&image, NET, root().public(), 1).unwrap();
    assert_eq!(restored.commit_bytes, state.commit_bytes);
}

/// A commit's sealed image carries 32 bytes per proof parent. The gate forgot them, so an
/// op that fit only because its parents were miscounted was accepted and then refused by
/// `encode_store`, which permanently disables the plane.
#[test]
fn size_gate_counts_every_parent_of_a_sealed_commit() {
    let action = rule(1);
    let action_len = action.encode().unwrap().len();
    let mut state = fresh();
    // Leave room for the commit body plus one spare byte, next to the reserved latch row:
    // unparented it fits, with a full parent list it does not. `commit_bytes` feeds
    // `image_size` one-to-one.
    let plain = 2 + COMMIT_FIXED + action_len + DIAGNOSTIC_ROW;
    state.commit_bytes = MAX_IMAGE - state.image_size() - plain - 1;
    assert!(
        state
            .exhausted(super::PrincipalId([9; 32]), 0, action_len)
            .is_none(),
        "without parents the commit still fits"
    );
    assert!(
        state
            .exhausted(super::PrincipalId([9; 32]), MAX_PARENTS, action_len)
            .is_some(),
        "a full parent list overflows the image and must be refused"
    );
}

/// A latch at the image boundary must still be persistable: the row that records the reason
/// is part of the image, and an image `encode_store` refuses would lose the reason *and*
/// leave the plane unable to reopen. The gate therefore reserves one diagnostic row.
#[test]
fn a_latch_at_the_image_boundary_still_encodes_its_reason() {
    let action = rule(1);
    let action_len = action.encode().unwrap().len();
    let mut state = fresh();
    // Fill to exactly the last admitted commit, so only the reserved row is left.
    let plain = 2 + COMMIT_FIXED + action_len + DIAGNOSTIC_ROW;
    state.commit_bytes = MAX_IMAGE - state.image_size() - plain + 1;
    assert!(
        state
            .exhausted(super::PrincipalId([9; 32]), 0, action_len)
            .is_some(),
        "no further commit fits beside the reserve"
    );
    state.disable_fork([7; 32]);
    let image = state.encode_store().unwrap();
    assert!(
        image.len() <= MAX_IMAGE,
        "the latch row kept the image encodable"
    );
    let restored = State::decode_store(&image, NET, root().public(), 1).unwrap();
    assert_eq!(restored.termination(), Some(super::Termination::Fork));
    assert_eq!(
        restored.diagnostics().last().unwrap().kind,
        super::DiagnosticKind::RootEquivocation
    );
}

/// A restored snapshot must carry the fact accounting it was encoded from. `from_material`
/// skipped the counter, so a snapshot at the material limit restarted with a free budget and
/// the next op overflowed `material_data` — which every peer's Hello digests once a second.
#[test]
fn restored_snapshot_accounts_the_facts_it_was_encoded_from() {
    let mut state = fresh();
    for id in 1..=6u8 {
        append(&mut state, rule(id));
    }
    // Upsert the same subjects so the writer's estimate over-states and the restored value
    // is exact; the two must not be confused, and neither may under-count.
    for _ in 0..3 {
        for id in 1..=6u8 {
            append(&mut state, rule(id));
        }
    }
    let writer = state.material_size();
    let snapshot = state.compact(&root()).unwrap();
    let restored = State::decode_snapshot(&snapshot, NET, root().public(), 1).unwrap();
    let exact = restored.material_data().unwrap().len();
    assert_eq!(state.material_size(), exact);
    assert_eq!(
        restored.material_size(),
        exact,
        "a decoded snapshot must carry exact fact accounting, not a revived budget"
    );
    assert!(
        restored.material_size() <= writer,
        "restoring must never report more material than the writer did"
    );
    assert_eq!(restored.commit_bytes, 0, "a snapshot carries no commit log");

    // And through the store image, which is the path a restart actually takes.
    let image = restored.encode_store().unwrap();
    let reloaded = State::decode_store(&image, NET, root().public(), 1).unwrap();
    assert_eq!(reloaded.material_size(), exact);
    assert_eq!(reloaded.commit_bytes, 0);
    // The gate must see the restored budget, not a revived one.
    assert!(
        reloaded
            .exhausted(
                super::PrincipalId([9; 32]),
                0,
                MAX_MATERIAL - reloaded.material_size() + 1
            )
            .is_some(),
        "a restored node must refuse an op that exceeds its remaining material budget"
    );
}

/// End to end: a parent-bearing op at the exact boundary must be rejected by `prepare`, not
/// by the encoder afterwards.
#[test]
fn parent_bearing_op_at_the_boundary_fails_closed_in_accept() {
    let mut state = fresh();
    let first = append(&mut state, rule(1));
    let parent = first.op.id().unwrap();
    let action = rule(2);
    let action_len = action.encode().unwrap().len();
    let at = NOW + 2;
    let op = Op::signed(
        &root(),
        OperationClaims {
            network: NET,
            epoch: 1,
            author_seq: 2,
            issued: at,
            expires: PERMANENT,
            capability_proof: OpId::NONE,
            parents: vec![parent],
        },
        action,
    )
    .unwrap();
    // Same straddle: the body fits, the body plus its one parent row does not.
    let plain = 2 + COMMIT_FIXED + action_len;
    state.commit_bytes += MAX_IMAGE - state.image_size() - plain - 1;
    assert!(matches!(
        state.prepare(op, &root(), at),
        Err(Error::Capacity(crate::CapacityError::Governance(
            CapacityKind::Image
        )))
    ));
}

/// `usage` must report the exact counters the gate decides on, so a client meter cannot
/// drift from the write gate when the budget math changes.
#[test]
fn usage_reports_the_counters_the_gate_decides_on() {
    let mut state = fresh();
    assert_eq!(
        state.usage(),
        super::Usage {
            ops: 0,
            material_used: state.material_size(),
            material_limit: MAX_MATERIAL,
            image_used: state.image_size(),
            image_limit: MAX_IMAGE,
        }
    );
    append(&mut state, rule(1));
    append(&mut state, rule(2));
    let usage = state.usage();
    assert_eq!(usage.ops, 2);
    assert_eq!(usage.material_used, state.material_size());
    assert_eq!(usage.image_used, state.encode_store().unwrap().len());
    assert!(usage.image_used < usage.image_limit && usage.material_used < usage.material_limit);

    // The reported numbers must be the gate's own arithmetic: a client that draws
    // `material_used / material_limit` must see the same admit/refuse boundary.
    let action_len = rule(3).encode().unwrap().len();
    let author = super::PrincipalId([1; 32]);
    let author_row = if state.authors.contains_key(&author) {
        0
    } else {
        AUTHOR_FIXED
    };
    let material_extra = 3 * OPS_ROW + FACT_FIXED + action_len + author_row;
    let image_extra = 2 + COMMIT_FIXED + action_len;
    let fits = usage.material_used + material_extra <= usage.material_limit
        && usage.image_used + image_extra <= usage.image_limit;
    assert_eq!(fits, state.exhausted(author, 0, action_len).is_none());
}

/// A capacity refusal must leave a diagnostic and name its reason, and both must survive a
/// restart even though `GOVL` gained no byte for it.
#[test]
fn capacity_latch_leaves_a_reason_and_a_diagnostic_across_restart() {
    let mut state = fresh();
    let first = append(&mut state, rule(1));
    let parent = first.op.id().unwrap();
    let action = rule(2);
    let action_len = action.encode().unwrap().len();
    let at = NOW + 2;
    let op = Op::signed(
        &root(),
        OperationClaims {
            network: NET,
            epoch: 1,
            author_seq: 2,
            issued: at,
            expires: PERMANENT,
            capability_proof: OpId::NONE,
            parents: vec![parent],
        },
        action,
    )
    .unwrap();
    let commit = state.prepare(op, &root(), at).unwrap();
    let commit_id = commit.id().unwrap();
    // Fill the image budget so the sealed commit cannot be retained.
    state.commit_bytes += MAX_IMAGE - state.image_size() - 2 - COMMIT_FIXED - action_len + 1;
    assert!(matches!(
        state.accept(commit),
        Err(Error::Capacity(crate::CapacityError::Governance(
            CapacityKind::Image
        )))
    ));
    assert!(state.is_unavailable());
    assert_eq!(
        state.termination(),
        Some(super::Termination::Capacity(super::CapacityKind::Image))
    );
    assert_eq!(
        state.diagnostics().last().unwrap(),
        &Diagnostic {
            kind: DiagnosticKind::Capacity,
            subject: *commit_id.as_bytes(),
        }
    );
    // The image is still encodable, and the derived reason survives the round trip with no
    // new `GOVL` byte standing for it.
    let image = state.encode_store().unwrap();
    let restored = State::decode_store(&image, NET, root().public(), 1).unwrap();
    assert!(restored.is_unavailable());
    assert_eq!(
        restored.termination(),
        Some(super::Termination::Capacity(super::CapacityKind::Unknown))
    );
    assert_eq!(
        restored.diagnostics().last().unwrap().kind,
        super::DiagnosticKind::Capacity
    );
}

/// A host withdrawal and a fork must not be reported as a capacity overflow.
#[test]
fn disable_reports_disabled_and_fork_reports_fork() {
    let mut withdrawn = fresh();
    withdrawn.disable();
    assert_eq!(withdrawn.termination(), Some(super::Termination::Disabled));
    let restored =
        State::decode_store(&withdrawn.encode_store().unwrap(), NET, root().public(), 1).unwrap();
    assert_eq!(restored.termination(), Some(super::Termination::Disabled));

    let mut forked = fresh();
    append(&mut forked, rule(1));
    forked.disable_fork([4; 32]);
    assert_eq!(forked.termination(), Some(super::Termination::Fork));
    let restored =
        State::decode_store(&forked.encode_store().unwrap(), NET, root().public(), 1).unwrap();
    assert_eq!(restored.termination(), Some(super::Termination::Fork));
}
