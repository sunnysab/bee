use super::*;

const NET: NetworkId = [0x91; 6];
const NODE: NodeId = [0x21; 32];
const PEER: NodeId = [0x22; 32];
const NOW: u64 = 1_800_000_000;

fn root() -> Identity {
    Identity::fixture([1; 32], [2; 32], [3; 32])
}

fn fresh() -> State {
    State::new(NET, root().public(), 1).unwrap()
}

fn put(expected_op: OpId) -> Action {
    Action::PutPathPolicy(PutPathPolicy {
        node: NODE,
        peer: PEER,
        expected_op,
        enforcement: Enforcement::Guarded,
        route: RoutePolicy::DirectOnly,
        family: PathFamily::Ipv6Only,
    })
}

fn remove(expected_op: OpId) -> Action {
    Action::RemovePathPolicy(RemovePathPolicy {
        node: NODE,
        peer: PEER,
        expected_op,
    })
}

fn proposal(state: &State, author: &Identity, proof: OpId, action: Action) -> Op {
    Op::signed(
        author,
        OperationClaims {
            network: NET,
            epoch: 1,
            author_seq: state
                .next_author_sequence(principal_id(&author.public()))
                .unwrap(),
            issued: NOW,
            expires: PERMANENT,
            capability_proof: proof,
            parents: if proof == OpId::NONE {
                vec![]
            } else {
                vec![proof]
            },
        },
        action,
    )
    .unwrap()
}

fn append_as(state: &mut State, author: &Identity, proof: OpId, action: Action) -> OpId {
    let op = proposal(state, author, proof, action);
    let id = op.id().unwrap();
    let commit = state.prepare(op, &root(), NOW).unwrap();
    state.accept(commit).unwrap();
    id
}

fn append(state: &mut State, action: Action) -> OpId {
    append_as(state, &root(), OpId::NONE, action)
}

fn rejected(state: &State, action: Action, code: GovernanceError) {
    let op = proposal(state, &root(), OpId::NONE, action);
    assert!(
        matches!(state.prepare(op, &root(), NOW), Err(Error::Governance(actual)) if actual == code)
    );
}

#[test]
fn path_action_tags_lengths_offsets_and_enums_are_frozen() {
    for (action, tag, length) in [
        (put(OpId::from_bytes([7; 32])), 14, 100),
        (remove(OpId::from_bytes([7; 32])), 15, 97),
    ] {
        let bytes = action.encode().unwrap();
        assert_eq!(bytes.len(), length);
        assert_eq!(bytes[0], tag);
        assert_eq!(&bytes[1..33], &NODE);
        assert_eq!(&bytes[33..65], &PEER);
        assert_eq!(&bytes[65..97], &[7; 32]);
        assert_eq!(Action::decode(&bytes).unwrap(), action);
        for length in 1..bytes.len() {
            assert!(matches!(
                Action::decode(&bytes[..length]),
                Err(Error::Decode(crate::DecodeError::InvalidLength {
                    field: "management action",
                    ..
                }))
            ));
        }
        let mut trailing = bytes;
        trailing.push(0);
        assert!(matches!(
            Action::decode(&trailing),
            Err(Error::Decode(crate::DecodeError::InvalidLength {
                field: "management action",
                ..
            }))
        ));
    }
    let bytes = put(OpId::NONE).encode().unwrap();
    assert_eq!(&bytes[97..], &[1, 2, 2]);
    for (offset, count) in [(97, 2), (98, 4), (99, 3)] {
        for value in 0..=u8::MAX {
            let mut changed = bytes.clone();
            changed[offset] = value;
            if value < count {
                let action = Action::decode(&changed).unwrap();
                assert_eq!(action.encode().unwrap(), changed);
            } else {
                assert!(matches!(
                    Action::decode(&changed),
                    Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "path policy",
                        ..
                    }))
                ));
            }
        }
    }
}

#[test]
fn path_actions_reject_zero_and_self_pairs_before_signing_or_authorizing() {
    let state = fresh();
    for action in [put(OpId::NONE), remove(OpId::from_bytes([7; 32]))] {
        for (node, peer) in [([0; 32], PEER), (NODE, [0; 32]), (NODE, NODE)] {
            let mut invalid = action.clone();
            match &mut invalid {
                Action::PutPathPolicy(policy) => {
                    policy.node = node;
                    policy.peer = peer;
                }
                Action::RemovePathPolicy(policy) => {
                    policy.node = node;
                    policy.peer = peer;
                }
                _ => unreachable!(),
            }
            assert!(matches!(
                invalid.encode(),
                Err(Error::Decode(crate::DecodeError::InvalidValue {
                    field: "path policy",
                    ..
                }))
            ));
            let mut op = proposal(&state, &root(), OpId::NONE, action.clone());
            op.action = invalid;
            assert!(matches!(
                state.check_unsigned_authorization(&op, NOW),
                Err(Error::Decode(crate::DecodeError::InvalidValue {
                    field: "path policy",
                    ..
                }))
            ));
        }
    }
}

#[test]
fn path_policy_cas_is_directed_and_preserves_removal_versions() {
    let mut state = fresh();
    rejected(
        &state,
        put(OpId::from_bytes([1; 32])),
        GovernanceError::PathVersionConflict,
    );
    rejected(
        &state,
        remove(OpId::NONE),
        GovernanceError::PathVersionConflict,
    );
    // No membership or topology is required for a static governance policy.
    let first = append(&mut state, put(OpId::NONE));
    assert_eq!(state.path_policy(&NODE, &PEER).unwrap().op, first);
    assert!(state.path_policy(&PEER, &NODE).is_none());
    rejected(
        &state,
        put(OpId::NONE),
        GovernanceError::PathVersionConflict,
    );
    rejected(
        &state,
        remove(OpId::NONE),
        GovernanceError::PathVersionConflict,
    );
    let updated = append(&mut state, put(first));
    rejected(&state, put(first), GovernanceError::PathVersionConflict);
    rejected(&state, remove(first), GovernanceError::PathVersionConflict);
    let deleted = append(&mut state, remove(updated));
    assert!(state.path_policy(&NODE, &PEER).is_none());
    rejected(
        &state,
        put(OpId::NONE),
        GovernanceError::PathVersionConflict,
    );
    rejected(&state, put(first), GovernanceError::PathVersionConflict);
    rejected(&state, put(updated), GovernanceError::PathVersionConflict);
    rejected(
        &state,
        remove(deleted),
        GovernanceError::PathVersionConflict,
    );
    let recreated = append(&mut state, put(deleted));
    rejected(&state, put(deleted), GovernanceError::PathVersionConflict);
    let latest_delete = append(&mut state, remove(recreated));
    rejected(&state, put(deleted), GovernanceError::PathVersionConflict);
    append(&mut state, put(latest_delete));
    let mut reverse = put(OpId::NONE);
    if let Action::PutPathPolicy(policy) = &mut reverse {
        std::mem::swap(&mut policy.node, &mut policy.peer);
    }
    let reverse_id = append(&mut state, reverse);
    assert_eq!(state.path_policy(&PEER, &NODE).unwrap().op, reverse_id);
    state.disable();
    assert!(state.path_policy(&NODE, &PEER).is_none());
}

#[test]
fn path_policy_requires_network_scoped_manage_peering_on_prepare_and_accept() {
    let admin = Identity::fixture([4; 32], [5; 32], [6; 32]);
    for (mask, scope, expected) in [
        (
            MANAGE_PEERING,
            Scope::Resource(node_resource(&NODE)),
            Some(GovernanceError::ScopeForbidden),
        ),
        (
            MANAGE_ACL,
            Scope::Network,
            Some(GovernanceError::MissingPermission),
        ),
        (MANAGE_PEERING, Scope::Network, None),
    ] {
        let mut state = fresh();
        let first = append(&mut state, put(OpId::NONE));
        let proof = append(
            &mut state,
            Action::GrantCapability(GrantCapability {
                subject: principal_id(&admin.public()),
                mask,
                scope,
                not_before: NOW,
                expires: PERMANENT,
            }),
        );
        for action in [put(first), remove(first)] {
            let op = proposal(&state, &admin, proof, action);
            if let Some(code) = expected {
                assert!(matches!(
                    state.prepare(op.clone(), &root(), NOW),
                    Err(Error::Governance(actual)) if actual == code
                ));
                let forged =
                    Commit::signed(&root(), op, state.head().0 + 1, state.head().1, NOW).unwrap();
                assert!(
                    matches!(state.clone().accept(forged), Err(Error::Governance(actual)) if actual == code)
                );
            } else {
                let mut candidate = state.clone();
                let commit = candidate.prepare(op, &root(), NOW).unwrap();
                candidate.accept(commit).unwrap();
            }
        }
    }
}

#[test]
fn path_policy_tombstones_preserve_versions_and_writes_obey_material_budget() {
    let mut state = fresh();
    let original = append(&mut state, put(OpId::NONE));
    let updated = append(&mut state, put(original));
    let deleted = append(&mut state, remove(updated));
    rejected(&state, put(updated), GovernanceError::PathVersionConflict);
    let current = append(&mut state, put(deleted));
    assert!(state.path_policy(&NODE, &PEER).is_some());
    assert_eq!(state.path_policies.len(), 1);

    // 模拟材料预算耗尽，分别检查本地签发和收到有效封签后的处理。
    state.fact_bytes += checkpoint::MATERIAL_BUDGET - state.material_size();
    let overflow = proposal(&state, &root(), OpId::NONE, put(current));
    assert!(matches!(
        state.check_unsigned_authorization(&overflow, NOW),
        Err(Error::Capacity(crate::CapacityError::Governance(
            CapacityKind::Material
        )))
    ));
    assert!(matches!(
        state.prepare(overflow.clone(), &root(), NOW),
        Err(Error::Capacity(crate::CapacityError::Governance(
            CapacityKind::Material
        )))
    ));
    let (seq, id) = state.head();
    let commit = Commit::signed(&root(), overflow, seq + 1, id, NOW).unwrap();
    assert!(matches!(
        state.accept(commit),
        Err(Error::Capacity(crate::CapacityError::Governance(
            CapacityKind::Material
        )))
    ));
    assert!(state.is_unavailable());
    assert_eq!(
        state.termination(),
        Some(Termination::Capacity(CapacityKind::Material))
    );
}

#[test]
fn path_policy_snapshots_and_store_images_preserve_live_and_deleted_versions() {
    let mut state = fresh();
    let first = append(&mut state, put(OpId::NONE));
    let updated = append(&mut state, put(first));
    let before_delete = state.clone();
    let deleted = append(&mut state, remove(updated));
    let mut reverse = put(OpId::NONE);
    if let Action::PutPathPolicy(policy) = &mut reverse {
        policy.node = PEER;
        policy.peer = NODE;
    }
    append(&mut state, reverse);
    // Recovery without compaction replays the exact action CAS chain.
    let image = state.encode_store().unwrap();
    let replayed = State::decode_store(&image, NET, root().public(), 1).unwrap();
    assert_eq!(replayed.digest().unwrap(), state.digest().unwrap());
    let snapshot = state.compact(&root()).unwrap();
    assert_eq!(&snapshot[4..6], &2u16.to_be_bytes());
    let mut restored = fresh();
    restored.install_snapshot(&snapshot).unwrap();
    restored.ensure_successor(&before_delete).unwrap();
    assert_eq!(restored.digest().unwrap(), state.digest().unwrap());
    assert!(restored.path_policy(&NODE, &PEER).is_none());
    assert_eq!(
        restored.path_policy(&PEER, &NODE),
        state.path_policy(&PEER, &NODE)
    );
    rejected(
        &restored,
        put(OpId::NONE),
        GovernanceError::PathVersionConflict,
    );
    rejected(
        &restored,
        put(updated),
        GovernanceError::PathVersionConflict,
    );
    let recreated = append(&mut restored, put(deleted));
    let image = restored.encode_store().unwrap();
    let recovered = State::decode_store(&image, NET, root().public(), 1).unwrap();
    assert_eq!(recovered.path_policy(&NODE, &PEER).unwrap().op, recreated);
    let snapshot = restored.compact(&root()).unwrap();
    state.install_snapshot(&snapshot).unwrap();
    assert_eq!(state.digest().unwrap(), recovered.digest().unwrap());
    let checkpoint = state.signed_checkpoint(&root()).unwrap();
    assert_eq!(
        state.verify_checkpoint(&checkpoint).unwrap().2,
        state.digest().unwrap()
    );
}

#[test]
fn legacy_snapshot_schema_is_rejected_by_snapshot_store_and_checkpoint_readers() {
    let mut state = fresh();
    append(&mut state, put(OpId::NONE));
    let mut snapshot = state.compact(&root()).unwrap();
    snapshot[4..6].copy_from_slice(&1u16.to_be_bytes());
    let end = snapshot.len() - 64;
    let mut signed = b"mesh-config-snapshot-v1\0".to_vec();
    signed.extend_from_slice(&snapshot[..end]);
    snapshot[end..].copy_from_slice(&root().sign(&signed));
    assert!(matches!(
        fresh().install_snapshot(&snapshot),
        Err(Error::Decode(crate::DecodeError::InvalidValue {
            field: "snapshot schema",
            ..
        }))
    ));
    // A persisted local image must not bypass the signed-snapshot version gate.
    state.checkpoint = Some(snapshot);
    let image = state.encode_store().unwrap();
    assert!(matches!(
        State::decode_store(&image, NET, root().public(), 1),
        Err(Error::Decode(crate::DecodeError::InvalidValue {
            field: "snapshot schema",
            ..
        }))
    ));
    let mut checkpoint = fresh().signed_checkpoint(&root()).unwrap();
    checkpoint[4..6].copy_from_slice(&1u16.to_be_bytes());
    assert!(matches!(
        fresh().verify_checkpoint(&checkpoint),
        Err(Error::Decode(crate::DecodeError::InvalidValue {
            field: "checkpoint schema",
            ..
        }))
    ));
}

fn peering_action(key: u8, version: u64, digest: u8, expected_op: OpId, enabled: bool) -> Action {
    Action::PeeringApproval(PeeringApproval {
        import_key: [key; 32],
        generation: 1,
        version,
        digest: [digest; 32],
        limits: [9; 32],
        expected_op,
        enabled,
    })
}

#[test]
fn peering_approval_reference_encoding() {
    let action = peering_action(1, 1, 2, OpId::NONE, true);
    let bytes = action.encode().unwrap();
    assert_eq!(bytes.len(), 146);
    assert_eq!(bytes[0], 18);
    assert_eq!(Action::decode(&bytes).unwrap(), action);
    assert!(Action::decode(&bytes[..145]).is_err());
    let mut invalid = bytes;
    invalid[145] = 2;
    assert!(Action::decode(&invalid).is_err());
}

#[test]
fn peering_versions_and_removal_are_checked() {
    let mut state = fresh();
    let first = append(&mut state, peering_action(1, 1, 2, OpId::NONE, true));
    rejected(
        &state,
        peering_action(1, 1, 3, first, true),
        GovernanceError::PeeringVersionConflict,
    );
    let second = append(&mut state, peering_action(1, 2, 3, first, true));
    rejected(
        &state,
        peering_action(1, 1, 2, second, true),
        GovernanceError::PeeringVersionConflict,
    );
    let removed = append(&mut state, peering_action(1, 2, 3, second, false));
    rejected(
        &state,
        peering_action(1, 2, 3, removed, true),
        GovernanceError::PeeringVersionConflict,
    );
    let restored = append(&mut state, peering_action(1, 3, 4, removed, true));
    assert_eq!(state.peering_approval(&[1; 32]).unwrap().op, restored);
}

#[test]
fn peering_directions_and_versions_survive_restart() {
    let mut state = fresh();
    let a = append(&mut state, peering_action(1, 3, 2, OpId::NONE, true));
    let b = append(&mut state, peering_action(2, 1, 3, OpId::NONE, true));
    let removed = append(&mut state, peering_action(1, 3, 2, a, false));
    let image = state.encode_store().unwrap();
    let replayed = State::decode_store(&image, NET, root().public(), 1).unwrap();
    assert_eq!(replayed.peering_approval(&[1; 32]).unwrap().op, removed);
    assert_eq!(replayed.peering_approval(&[2; 32]).unwrap().op, b);
    let snapshot = state.compact(&root()).unwrap();
    let mut restored = fresh();
    restored.install_snapshot(&snapshot).unwrap();
    assert_eq!(restored.digest().unwrap(), state.digest().unwrap());
    rejected(
        &restored,
        peering_action(1, 3, 2, removed, true),
        GovernanceError::PeeringVersionConflict,
    );
    append(&mut restored, peering_action(2, 2, 4, b, true));
    assert!(
        !restored
            .peering_approval(&[1; 32])
            .unwrap()
            .approval
            .enabled
    );
}
