//! End-to-end checks against real store files. Each test builds a two-slot `management.state`
//! through the public store API, latches it, and exercises the offline path on the bytes.
use super::*;
use std::os::unix::fs::PermissionsExt;

use bee_core::{
    identity::Identity,
    management::{Action, AddMember, Op, OperationClaims, PERMANENT, State},
};

const NET: NetworkId = [7; 6];
const OWNER: NodeId = [3; 32];
const EPOCH: u64 = 1;
const WALL: u64 = 1_000;

struct Temp(PathBuf);
impl Temp {
    fn new(label: &str) -> Self {
        let id = u64::from_be_bytes(bee_core::random().unwrap());
        let path =
            std::env::temp_dir().join(format!("bee-epoch-{label}-{}-{id:x}", std::process::id()));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
    fn state(&self) -> PathBuf {
        self.0.join("management.state")
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&mut self.0);
    }
}

/// Builds a state with `members` commits and writes it into the two-slot store.
fn seeded(temp: &Temp, root: &Identity, members: u8) -> State {
    let mut state = State::new(NET, root.public(), EPOCH).unwrap();
    for index in 0..members {
        let op = Op::signed(
            root,
            OperationClaims {
                network: NET,
                epoch: EPOCH,
                author_seq: u64::from(index) + 1,
                issued: WALL,
                expires: PERMANENT,
                capability_proof: bee_core::management::OpId::NONE,
                parents: Vec::new(),
            },
            Action::AddMember(AddMember {
                group: None,
                node: [index + 1; 32],
                expires: PERMANENT,
                relay: true,
                data: true,
            }),
        )
        .unwrap();
        let commit = state.prepare(op, root, WALL).unwrap();
        state.accept(commit).unwrap();
    }
    let mut store = Store::open(&temp.state(), NET, OWNER, root.public(), EPOCH, true).unwrap();
    store.commit(state.clone()).unwrap();
    state
}

#[test]
fn inspect_reads_a_healthy_store_without_writing_it() {
    let temp = Temp::new("inspect");
    let root = Identity::generate().unwrap();
    let state = seeded(&temp, &root, 3);
    let before = fs::read(temp.state()).unwrap();
    let inspection = inspect(&temp.state()).unwrap();
    assert_eq!(
        fs::read(temp.state()).unwrap(),
        before,
        "inspect must not write"
    );
    assert_eq!(inspection.context.network, NET);
    assert_eq!(inspection.context.owner, OWNER);
    assert_eq!(inspection.context.root, root.public());
    assert_eq!(inspection.context.epoch, EPOCH);
    assert_eq!(inspection.head, state.head());
    assert!(!inspection.unavailable);
    assert_eq!(inspection.rotation_reason(), None);
    assert_eq!(inspection.usage.ops, 3);
}

#[test]
fn inspect_reports_capacity_after_the_store_latches() {
    let temp = Temp::new("capacity");
    let root = Identity::generate().unwrap();
    let mut state = seeded(&temp, &root, 2);
    state.disable();
    let mut store = Store::open(&temp.state(), NET, OWNER, root.public(), EPOCH, false).unwrap();
    store.commit(state).unwrap();
    let inspection = inspect(&temp.state()).unwrap();
    assert!(inspection.unavailable);
    assert_eq!(inspection.rotation_reason(), Some("disabled"));
}

#[test]
fn salvage_toml_recovers_declarations_the_live_export_refuses() {
    let temp = Temp::new("salvage");
    let root = Identity::generate().unwrap();
    let mut state = seeded(&temp, &root, 2);
    let live = bee_local_config::network_config::export_network_toml(
        &state,
        NET,
        EPOCH,
        Some([9; 16].try_into().unwrap()),
    )
    .unwrap();
    state.disable();
    assert!(
        bee_local_config::network_config::export_network_toml(
            &state,
            NET,
            EPOCH,
            Some([9; 16].try_into().unwrap())
        )
        .is_err(),
        "a latched state refuses the live export"
    );
    let mut store = Store::open(&temp.state(), NET, OWNER, root.public(), EPOCH, false).unwrap();
    store.commit(state).unwrap();
    let text = salvage_toml(&temp.state(), Some([9; 16].try_into().unwrap())).unwrap();
    assert_eq!(
        text, live,
        "salvage must reproduce the live export byte for byte"
    );
    assert!(text.contains("[[members]]"));
    let parsed = bee_local_config::network_config::parse(text.as_bytes()).unwrap();
    assert_eq!(parsed.members.len(), 2);
    assert_eq!(parsed.network, NET);
    assert_eq!(parsed.epoch, EPOCH);
}

#[test]
fn plan_and_reset_require_a_verified_backup_and_an_unlatched_store_is_refused() {
    let temp = Temp::new("reset");
    let root = Identity::generate().unwrap();
    let backup = temp.0.join("backup");
    fs::create_dir(&backup).unwrap();
    seeded(&temp, &root, 2);
    // A healthy store must not be rotated by deleting files.
    assert!(matches!(
        plan(&temp.state(), &backup, EPOCH + 1),
        Err(Error::Invalid("MANAGEMENT_STORE_HEALTHY"))
    ));
    // The epoch must actually advance.
    let state = temp.state();
    let mut latched =
        bee_local_config::management_store::Store::open(
            &state,
            NET,
            OWNER,
            root.public(),
            EPOCH,
            false,
        )
            .unwrap();
    let mut next = latched.state().unwrap().clone();
    next.disable();
    latched.commit(next).unwrap();
    drop(latched);
    assert!(matches!(
        plan(&temp.state(), &backup, EPOCH),
        Err(Error::Invalid("MANAGEMENT_EPOCH_NOT_ADVANCED"))
    ));
    let plan = plan(&temp.state(), &backup, EPOCH + 1).unwrap();
    // A disabled latch may have a cheaper recovery path (a restart), so deleting the whole
    // history needs the operator to name that reason explicitly.
    assert!(matches!(
        reset(&plan, CONFIRM, None),
        Err(Error::Invalid("MANAGEMENT_ROTATION_NOT_CAPACITY"))
    ));
    assert!(matches!(
        reset(&plan, CONFIRM, Some("fork")),
        Err(Error::Invalid("MANAGEMENT_ROTATION_NOT_CAPACITY"))
    ));
    assert!(
        temp.state().exists(),
        "nothing may be removed without a backup"
    );
    // No backup was written, so a forced reset still refuses before unlinking anything.
    assert!(matches!(
        reset(&plan, CONFIRM, Some("disabled")),
        Err(Error::Invalid("BACKUP_MISSING"))
    ));
    assert!(
        temp.state().exists(),
        "nothing may be removed without a backup"
    );
    // An unconfirmed reset never removes anything either.
    assert!(matches!(
        reset(&plan, "yes", Some("disabled")),
        Err(Error::Invalid("MANAGEMENT_RESET_NOT_CONFIRMED"))
    ));
    assert!(temp.state().exists());
}

#[test]
fn a_complete_backup_lets_the_reset_remove_exactly_the_bound_files() {
    let temp = Temp::new("apply");
    let root = Identity::generate().unwrap();
    let backup = temp.0.join("backup");
    fs::create_dir(&backup).unwrap();
    seeded(&temp, &root, 2);
    let mut latched = Store::open(&temp.state(), NET, OWNER, root.public(), EPOCH, false).unwrap();
    let mut next = latched.state().unwrap().clone();
    next.disable();
    latched.commit(next).unwrap();
    drop(latched);
    // Give the plan a second drop candidate, as a real state directory would have.
    let auth = temp.0.join("member.sequence.auth");
    fs::write(&auth, b"placeholder").unwrap();
    fs::set_permissions(&auth, fs::Permissions::from_mode(0o600)).unwrap();

    let plan = plan(&temp.state(), &backup, EPOCH + 1).unwrap();
    assert_eq!(
        plan.inspection.epoch_bound().count(),
        2,
        "{:?}",
        plan.inspection.files
    );
    for file in plan.inspection.epoch_bound() {
        backup_file(&temp.state(), &backup, &file.path).unwrap();
    }
    assert!(matches!(
        reset(&plan, CONFIRM, None),
        Err(Error::Invalid("MANAGEMENT_ROTATION_NOT_CAPACITY"))
    ));
    let removed = reset(&plan, CONFIRM, Some("disabled")).unwrap();
    assert_eq!(removed.len(), 2);
    assert!(!temp.state().exists());
    assert!(!auth.exists());
    // The backups survive and match what was removed.
    assert!(backup.join("management.state").exists());
    assert!(backup.join("member.sequence.auth").exists());
}

#[test]
fn verify_backup_detects_a_truncated_copy() {
    let temp = Temp::new("digest");
    let root = Identity::generate().unwrap();
    seeded(&temp, &root, 1);
    let copy = temp.0.join("copy");
    fs::copy(temp.state(), &copy).unwrap();
    let digest = verify_backup(&temp.state(), &copy).unwrap();
    assert_eq!(digest.len(), 32);
    fs::write(&copy, b"short").unwrap();
    assert!(matches!(
        verify_backup(&temp.state(), &copy),
        Err(Error::Invalid("BACKUP_DIGEST_MISMATCH"))
    ));
}

#[test]
fn rotated_config_advances_the_epoch_and_keeps_everything_else() {
    let temp = Temp::new("config");
    let root = Identity::generate().unwrap();
    seeded(&temp, &root, 1);
    let rotation = rotated_config(&temp.state(), EPOCH + 1).unwrap();
    assert_eq!(rotation.epoch, EPOCH + 1);
    assert_eq!(rotation.previous_epoch, EPOCH);
    assert_eq!(rotation.governance_public, root.public());
    assert_eq!(rotation.state_file, temp.state());
    assert!(matches!(
        rotated_config(&temp.state(), EPOCH),
        Err(Error::Invalid("MANAGEMENT_EPOCH_NOT_ADVANCED"))
    ));
}

#[test]
fn the_ipam_file_is_epoch_bound_so_a_rotation_drops_it_too() {
    use bee_local_config::ipam_store;
    let temp = Temp::new("ipam");
    let root = Identity::generate().unwrap();
    seeded(&temp, &root, 1);
    let ipam = temp.0.join("management.state.ipam");
    let seed = bee_core::ipam::State::new(NET, OWNER, [9; 16].try_into().unwrap())
        .unwrap()
        .encode_store()
        .unwrap();
    let context = |epoch: u64| ipam_store::Context {
        network: NET,
        owner: OWNER,
        root: root.public(),
        epoch,
        realm: [9; 16].try_into().unwrap(),
    };
    let store = ipam_store::Store::open(&ipam, context(EPOCH), true, &seed).unwrap();
    drop(store);
    // Same bytes, next epoch: the prefix no longer matches, so the file cannot be reused.
    assert!(matches!(
        ipam_store::Store::open(&ipam, context(EPOCH + 1), false, &seed),
        Err(Error::Invalid("IPAM_CONTEXT"))
    ));
    // The plan must therefore list it among what a rotation drops.
    let mut latched = Store::open(&temp.state(), NET, OWNER, root.public(), EPOCH, false).unwrap();
    let mut next = latched.state().unwrap().clone();
    next.disable();
    latched.commit(next).unwrap();
    drop(latched);
    let inspection = inspect(&temp.state()).unwrap();
    let names: Vec<_> = inspection
        .epoch_bound()
        .map(|file| {
            file.path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert!(
        names.contains(&("management.state.ipam".to_owned())),
        "{names:?}"
    );
}

#[test]
fn export_of_a_healthy_store_matches_the_live_path() {
    let temp = Temp::new("healthy-export");
    let root = Identity::generate().unwrap();
    let state = seeded(&temp, &root, 4);
    assert_eq!(
        salvage_toml(&temp.state(), Some([9; 16].try_into().unwrap())).unwrap(),
        bee_local_config::network_config::export_network_toml(
            &state,
            NET,
            EPOCH,
            Some([9; 16].try_into().unwrap())
        )
        .unwrap()
    );
}
