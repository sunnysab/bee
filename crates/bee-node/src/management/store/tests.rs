use super::*;
use bee_core::{
    Error,
    identity::Identity,
    management::{
        Action, AddMember, Claims, GrantCapability, MANAGE_MEMBERS, Op, OpId, PERMANENT,
        RevokeCapability, Scope, principal_id,
    },
};

const NET: NetworkId = [7; 32];
const OWNER: NodeId = [3; 32];
const EPOCH: u64 = 1;
const WALL: u64 = 1_000;

struct Temp(std::path::PathBuf);
impl Temp {
    fn new() -> Self {
        let id = u64::from_be_bytes(bee_core::random().unwrap());
        let path = std::env::temp_dir().join(format!("bee-state-{}-{id:x}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn path(&self) -> std::path::PathBuf {
        self.0.join("management.state")
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

fn open(temp: &Temp, root: &Identity, initialize: bool) -> Result<Store> {
    Store::open(&temp.path(), NET, OWNER, root.public(), EPOCH, initialize)
}

fn add_member(node: NodeId) -> Action {
    Action::AddMember(AddMember {
        node,
        expires: PERMANENT,
        relay: true,
        data: true,
    })
}

/// Signs one proposal as `signer`, has the root seal it and accepts the seal.
fn propose(
    state: &State,
    root: &Identity,
    signer: &Identity,
    author_seq: u64,
    capability_proof: OpId,
    parents: Vec<OpId>,
    action: Action,
) -> Result<State> {
    let op = Op::signed(
        signer,
        Claims {
            network: NET,
            epoch: EPOCH,
            author_seq,
            issued: WALL,
            expires: PERMANENT,
            capability_proof,
            parents,
        },
        action,
    )?;
    let commit = state.prepare(op, root, WALL)?;
    let mut next = state.clone();
    next.accept(commit)?;
    Ok(next)
}

fn last_op(state: &State) -> OpId {
    state.commits().last().unwrap().op.id().unwrap()
}

fn reseal(bytes: &mut [u8], slot: usize) {
    let start = PREFIX + slot * SLOT;
    let mut prefix = [0; PREFIX];
    prefix.copy_from_slice(&bytes[..PREFIX]);
    let hash = checksum(&prefix, &bytes[start..start + SLOT - HASH]);
    bytes[start + SLOT - HASH..start + SLOT].copy_from_slice(&hash);
}

#[test]
fn signed_configuration_and_permanent_member_survive_reopen() {
    let temp = Temp::new();
    let root = Identity::generate().unwrap();
    let member = [9; 32];
    let store = open(&temp, &root, true).unwrap();
    assert!(store.state().unwrap().commits().is_empty());
    assert_eq!(store.generation(), 1);
    let initial = store.state().unwrap().encode_store().unwrap();
    let mut file = File::open(temp.path()).unwrap();
    let mut buffer = vec![0; SLOT];
    for (index, expected_generation) in [(0, 1), (1, 0)] {
        let (generation, state) = read_slot(
            &mut file,
            &store.prefix,
            NET,
            root.public(),
            EPOCH,
            index,
            &mut buffer,
        )
        .unwrap();
        assert_eq!(generation, expected_generation);
        assert_eq!(state.encode_store().unwrap(), initial);
    }
    drop(file);
    drop(store);

    // Recover the fresh pair before any commit can replace either seed slot.
    let mut store = open(&temp, &root, false).unwrap();
    assert_eq!(store.generation(), 1);
    assert_eq!(store.state().unwrap().encode_store().unwrap(), initial);
    let next = propose(
        store.state().unwrap(),
        &root,
        &root,
        1,
        [0; 32],
        vec![],
        add_member(member),
    )
    .unwrap();
    store.commit(next).unwrap();
    let head = store.state().unwrap().head();
    assert_eq!(head.0, 1);
    assert_eq!(
        store
            .state()
            .unwrap()
            .member(&member, WALL + 10)
            .unwrap()
            .expires,
        PERMANENT
    );
    drop(store);

    let store = open(&temp, &root, false).unwrap();
    assert_eq!(store.state().unwrap().head(), head);
    let view = store.state().unwrap().member(&member, WALL + 10).unwrap();
    assert_eq!(view.expires, PERMANENT);
    assert!(view.relay && view.data);
}

#[test]
fn revocation_floor_survives_reopen_and_stale_candidate_is_rejected() {
    let temp = Temp::new();
    let root = Identity::generate().unwrap();
    let admin = Identity::generate().unwrap();
    let mut store = open(&temp, &root, true).unwrap();
    let base = store.state().unwrap().clone();
    let granted = propose(
        &base,
        &root,
        &root,
        1,
        [0; 32],
        vec![],
        Action::GrantCapability(GrantCapability {
            subject: principal_id(&admin.public()),
            mask: MANAGE_MEMBERS,
            scope: Scope::Network,
            not_before: WALL,
            expires: PERMANENT,
        }),
    )
    .unwrap();
    let grant = last_op(&granted);
    store.commit(granted.clone()).unwrap();
    let revoked = propose(
        &granted,
        &root,
        &root,
        2,
        [0; 32],
        vec![grant],
        Action::RevokeCapability(RevokeCapability { grant }),
    )
    .unwrap();
    store.commit(revoked).unwrap();
    let head = store.state().unwrap().head();
    drop(store);

    let mut store = open(&temp, &root, false).unwrap();
    assert_eq!(store.state().unwrap().head(), head);
    // The revoked capability never comes back as authority after the restart.
    assert!(matches!(
        propose(
            store.state().unwrap(),
            &root,
            &admin,
            1,
            grant,
            vec![grant],
            add_member([5; 32])
        ),
        Err(Error::Invalid("MANAGEMENT_REVOKED_CAPABILITY"))
    ));
    // A candidate from before the revocation cannot drop the local floor.
    let generation = store.generation();
    assert!(store.commit(granted).is_err());
    assert!(store.is_healthy());
    assert_eq!(store.generation(), generation);
    assert_eq!(store.state().unwrap().head(), head);
}

#[test]
fn compacted_checkpoint_is_persisted_and_reopens() {
    let temp = Temp::new();
    let root = Identity::generate().unwrap();
    let first = [9; 32];
    let second = [10; 32];
    let mut store = open(&temp, &root, true).unwrap();
    let one = propose(
        store.state().unwrap(),
        &root,
        &root,
        1,
        [0; 32],
        vec![],
        add_member(first),
    )
    .unwrap();
    store.commit(one).unwrap();
    let two = propose(
        store.state().unwrap(),
        &root,
        &root,
        2,
        [0; 32],
        vec![],
        add_member(second),
    )
    .unwrap();
    store.commit(two).unwrap();
    let head = store.state().unwrap().head();
    let mut compacted = store.state().unwrap().clone();
    assert!(!compacted.compact(&root).unwrap().is_empty());
    assert_eq!(compacted.head(), head);
    store.commit(compacted).unwrap();
    drop(store);

    let store = open(&temp, &root, false).unwrap();
    assert_eq!(store.state().unwrap().head(), head);
    for member in [first, second] {
        assert_eq!(
            store
                .state()
                .unwrap()
                .member(&member, WALL + 10)
                .unwrap()
                .expires,
            PERMANENT
        );
    }
}

#[test]
fn one_lost_slot_requires_recovery_and_two_lost_slots_are_corrupt() {
    let temp = Temp::new();
    let root = Identity::generate().unwrap();
    drop(open(&temp, &root, true).unwrap());
    let original = std::fs::read(temp.path()).unwrap();
    assert_eq!(original.len(), LENGTH);
    // One byte in the older slot, the newer slot image and the newer digest. A single
    // rejected slot may be the torn target of an interrupted commit, so no complete
    // pair means recovery is required instead of an older-state fallback.
    for index in [PREFIX, PREFIX + SLOT + HEADER, LENGTH - 1] {
        let mut bad = original.clone();
        bad[index] ^= 1;
        std::fs::write(temp.path(), bad).unwrap();
        assert!(
            matches!(
                open(&temp, &root, false),
                Err(Error::Invalid("MANAGEMENT_STATE_RECOVERY_REQUIRED"))
            ),
            "damage at {index} must require recovery, not fall back to a slot"
        );
    }
    let mut both = original.clone();
    both[PREFIX + SLOT - 1] ^= 1;
    both[LENGTH - 1] ^= 1;
    std::fs::write(temp.path(), both).unwrap();
    assert!(matches!(
        open(&temp, &root, false),
        Err(Error::Invalid("MANAGEMENT_STATE_CORRUPT"))
    ));
    let start = PREFIX + SLOT;
    let image_len = u32::from_be_bytes(original[start + 8..start + HEADER].try_into().unwrap());
    assert!(
        HEADER + (image_len as usize) < SLOT - HASH,
        "slot must have padding"
    );
    // Resealed non-zero padding is still corruption in that slot, not spare space.
    let mut bad = original.clone();
    bad[start + HEADER + image_len as usize] = 1;
    reseal(&mut bad, 1);
    std::fs::write(temp.path(), bad).unwrap();
    assert!(matches!(
        open(&temp, &root, false),
        Err(Error::Invalid("MANAGEMENT_STATE_RECOVERY_REQUIRED"))
    ));
    // Resealed but non-adjacent generations are rejected, never treated as fresh.
    let mut bad = original.clone();
    bad[PREFIX..PREFIX + 8].copy_from_slice(&2u64.to_be_bytes());
    reseal(&mut bad, 0);
    std::fs::write(temp.path(), bad).unwrap();
    assert!(matches!(
        open(&temp, &root, false),
        Err(Error::Invalid("MANAGEMENT_STATE_CORRUPT"))
    ));
    for length in [0, LENGTH - 1, LENGTH + 1] {
        let mut bad = original.clone();
        bad.resize(length, 0);
        std::fs::write(temp.path(), bad).unwrap();
        assert!(
            matches!(
                open(&temp, &root, false),
                Err(Error::Invalid("MANAGEMENT_STATE_CORRUPT"))
            ),
            "file length {length} must be rejected"
        );
    }
}

#[test]
fn adjacent_generations_cannot_restore_an_older_signed_state() {
    let temp = Temp::new();
    let root = Identity::generate().unwrap();
    let mut store = open(&temp, &root, true).unwrap();
    let next = propose(
        store.state().unwrap(),
        &root,
        &root,
        1,
        [0; 32],
        vec![],
        add_member([9; 32]),
    )
    .unwrap();
    store.commit(next).unwrap();
    let prefix = store.prefix;
    drop(store);
    let empty = State::new(NET, root.public(), EPOCH)
        .unwrap()
        .encode_store()
        .unwrap();
    let newer_but_stale = encode_slot(&prefix, 3, &empty).unwrap();
    let mut file = std::fs::read(temp.path()).unwrap();
    file[PREFIX..PREFIX + SLOT].copy_from_slice(&newer_but_stale);
    std::fs::write(temp.path(), file).unwrap();
    assert!(matches!(
        open(&temp, &root, false),
        Err(Error::Invalid("MANAGEMENT_STATE_CORRUPT"))
    ));
}

#[test]
fn context_binding_initialization_lock_and_permission_policy() {
    let temp = Temp::new();
    let root = Identity::generate().unwrap();
    assert!(matches!(
        open(&temp, &root, false),
        Err(Error::Invalid("MANAGEMENT_STATE_REQUIRED"))
    ));
    assert!(matches!(
        Store::open(&temp.path(), NET, [0; 32], root.public(), EPOCH, true),
        Err(Error::Invalid("BAD_MANAGEMENT_STATE_CONTEXT"))
    ));
    assert!(matches!(
        Store::open(&temp.path(), NET, OWNER, [0; 32], EPOCH, true),
        Err(Error::Invalid("BAD_MANAGEMENT_STATE_CONTEXT"))
    ));
    assert!(matches!(
        Store::open(&temp.path(), NET, OWNER, root.public(), 0, true),
        Err(Error::Invalid("BAD_MANAGEMENT_STATE_CONTEXT"))
    ));
    let store = open(&temp, &root, true).unwrap();
    let metadata = std::fs::metadata(temp.path()).unwrap();
    assert_eq!(metadata.len(), LENGTH as u64);
    assert_eq!(metadata.permissions().mode() & 0o077, 0);
    assert!(matches!(
        open(&temp, &root, true),
        Err(Error::Invalid("MANAGEMENT_STATE_EXISTS"))
    ));
    assert!(matches!(
        open(&temp, &root, false),
        Err(Error::Invalid("MANAGEMENT_STATE_LOCKED"))
    ));
    drop(store);
    for (network, owner, governance, epoch) in [
        ([8; 32], OWNER, root.public(), EPOCH),
        (NET, [8; 32], root.public(), EPOCH),
        (NET, OWNER, [8; 32], EPOCH),
        (NET, OWNER, root.public(), EPOCH + 1),
    ] {
        assert!(matches!(
            Store::open(&temp.path(), network, owner, governance, epoch, false),
            Err(Error::Invalid("MANAGEMENT_STATE_CONTEXT"))
        ));
    }
    let link = temp.0.join("link");
    std::os::unix::fs::symlink(temp.path(), &link).unwrap();
    assert!(Store::open(&link, NET, OWNER, root.public(), EPOCH, false).is_err());
    std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        open(&temp, &root, false),
        Err(Error::Invalid("UNSAFE_MANAGEMENT_STATE"))
    ));
}

#[test]
fn generation_exhaustion_is_distinct_without_publishing() {
    let temp = Temp::new();
    let root = Identity::generate().unwrap();
    let mut store = open(&temp, &root, true).unwrap();
    let candidate = propose(
        store.state().unwrap(),
        &root,
        &root,
        1,
        [0; 32],
        vec![],
        add_member([9; 32]),
    )
    .unwrap();
    store.generation = u64::MAX;
    assert!(matches!(
        store.commit(candidate),
        Err(Error::Invalid("MANAGEMENT_STATE_GENERATION_EXHAUSTED"))
    ));
    assert!(!store.is_healthy());
    assert!(matches!(
        store.state(),
        Err(Error::Invalid("MANAGEMENT_STATE_GENERATION_EXHAUSTED"))
    ));
    assert!(matches!(
        store.ensure_healthy(),
        Err(Error::Invalid("MANAGEMENT_STATE_GENERATION_EXHAUSTED"))
    ));
    drop(store);
    let store = open(&temp, &root, false).unwrap();
    assert_eq!(store.state().unwrap().head().0, 0);
}

fn second_candidate(store: &Store, root: &Identity) -> State {
    propose(
        store.state().unwrap(),
        root,
        root,
        2,
        [0; 32],
        vec![],
        add_member([10; 32]),
    )
    .unwrap()
}

#[test]
fn pre_write_failure_is_retryable_and_never_publishes() {
    let temp = Temp::new();
    let root = Identity::generate().unwrap();
    let mut store = open(&temp, &root, true).unwrap();
    let first = propose(
        store.state().unwrap(),
        &root,
        &root,
        1,
        [0; 32],
        vec![],
        add_member([9; 32]),
    )
    .unwrap();
    store.commit(first).unwrap();
    let head = store.state().unwrap().head();
    let generation = store.generation();
    let candidate = second_candidate(&store, &root);
    let next_head = candidate.head();
    for fault in [Fault::Seek, Fault::WriteBefore, Fault::WritePartial(0)] {
        store.fault = Some(fault);
        assert!(matches!(store.commit(candidate.clone()), Err(Error::Io(_))));
        assert!(store.is_healthy());
        assert_eq!(store.generation(), generation);
        assert_eq!(store.state().unwrap().head(), head);
    }
    // The same candidate can be retried after the non-mutating failure is cleared.
    store.commit(candidate).unwrap();
    assert_eq!(store.generation(), generation + 1);
    assert_eq!(store.state().unwrap().head(), next_head);
    drop(store);
    let store = open(&temp, &root, false).unwrap();
    assert_eq!(store.state().unwrap().head(), next_head);
}

#[test]
fn partial_write_requires_recovery_and_never_revives_old_authority() {
    let temp = Temp::new();
    let root = Identity::generate().unwrap();
    let mut store = open(&temp, &root, true).unwrap();
    let granted = propose(
        store.state().unwrap(),
        &root,
        &root,
        1,
        [0; 32],
        vec![],
        Action::GrantCapability(GrantCapability {
            subject: principal_id(&root.public()),
            mask: MANAGE_MEMBERS,
            scope: Scope::Network,
            not_before: WALL,
            expires: PERMANENT,
        }),
    )
    .unwrap();
    let grant = last_op(&granted);
    store.commit(granted.clone()).unwrap();
    let revoked = propose(
        &granted,
        &root,
        &root,
        2,
        [0; 32],
        vec![grant],
        Action::RevokeCapability(RevokeCapability { grant }),
    )
    .unwrap();
    // A short write leaves a torn target slot. The older slot is still complete, but
    // resuming it would resurrect the capability that this candidate revoked.
    store.fault = Some(Fault::WritePartial(HEADER + 16));
    assert!(matches!(
        store.commit(revoked),
        Err(Error::Invalid("MANAGEMENT_STATE_RECOVERY_REQUIRED"))
    ));
    assert!(!store.is_healthy());
    assert!(matches!(
        store.state(),
        Err(Error::Invalid("MANAGEMENT_STATE_RECOVERY_REQUIRED"))
    ));
    drop(store);
    assert!(matches!(
        open(&temp, &root, false),
        Err(Error::Invalid("MANAGEMENT_STATE_RECOVERY_REQUIRED"))
    ));
}

#[test]
fn failed_sync_after_a_complete_slot_reopens_the_durable_newest_state() {
    let temp = Temp::new();
    let root = Identity::generate().unwrap();
    let mut store = open(&temp, &root, true).unwrap();
    let first = propose(
        store.state().unwrap(),
        &root,
        &root,
        1,
        [0; 32],
        vec![],
        add_member([9; 32]),
    )
    .unwrap();
    store.commit(first).unwrap();
    let candidate = second_candidate(&store, &root);
    let head = candidate.head();
    store.fault = Some(Fault::Sync);
    assert!(matches!(
        store.commit(candidate),
        Err(Error::Invalid("MANAGEMENT_STATE_RECOVERY_REQUIRED"))
    ));
    assert!(matches!(
        store.ensure_healthy(),
        Err(Error::Invalid("MANAGEMENT_STATE_RECOVERY_REQUIRED"))
    ));
    drop(store);
    // The complete pair is unambiguous, so a locked reopen resumes the newer state.
    let store = open(&temp, &root, false).unwrap();
    assert_eq!(store.state().unwrap().head(), head);
}

#[test]
fn read_only_descriptor_failure_is_retryable_and_never_publishes() {
    let temp = Temp::new();
    let root = Identity::generate().unwrap();
    let member = [9; 32];
    let mut store = open(&temp, &root, true).unwrap();
    let first = propose(
        store.state().unwrap(),
        &root,
        &root,
        1,
        [0; 32],
        vec![],
        add_member(member),
    )
    .unwrap();
    store.commit(first).unwrap();
    let head = store.state().unwrap().head();
    let generation = store.generation();
    // Replace only this owned test descriptor with a read-only one: the first write
    // fails before any byte reaches the inactive slot.
    store.file = File::open(temp.path()).unwrap();
    let second = second_candidate(&store, &root);
    assert!(store.commit(second).is_err());
    assert!(store.is_healthy());
    assert_eq!(store.generation(), generation);
    assert_eq!(store.state().unwrap().head(), head);
    drop(store);
    let store = open(&temp, &root, false).unwrap();
    assert_eq!(store.state().unwrap().head(), head);
    assert!(store.state().unwrap().member(&member, WALL + 10).is_some());
}

#[test]
fn invalid_candidate_neither_changes_health_nor_advances_generation() {
    let temp = Temp::new();
    let root = Identity::generate().unwrap();
    let mut store = open(&temp, &root, true).unwrap();
    let next = propose(
        store.state().unwrap(),
        &root,
        &root,
        1,
        [0; 32],
        vec![],
        add_member([9; 32]),
    )
    .unwrap();
    store.commit(next).unwrap();
    let head = store.state().unwrap().head();
    let generation = store.generation();
    // Both an empty state and a foreign-network state are behind or unrelated.
    let empty = State::new(NET, root.public(), EPOCH).unwrap();
    assert!(store.commit(empty).is_err());
    let foreign = State::new([6; 32], root.public(), EPOCH).unwrap();
    assert!(store.commit(foreign).is_err());
    assert!(store.is_healthy());
    assert_eq!(store.generation(), generation);
    assert_eq!(store.state().unwrap().head(), head);
}
