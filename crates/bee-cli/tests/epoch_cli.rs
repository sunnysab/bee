//! Offline epoch tools: the read-only commands must work with no socket, and the destructive
//! one must refuse until a verified backup exists.
#![cfg(target_os = "linux")]

use bee_core::{
    identity::Identity,
    management::{
        Action, Commit, MAX_POOLS, Op, OperationClaims, PERMANENT, PoolKind, SetIpPool, State,
    },
};
use bee_node::management::store::Store;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_bee"))
        .args(args)
        .output()
        .unwrap()
}

struct Lab(PathBuf);
impl Lab {
    fn new(label: &str) -> Self {
        let id = u64::from_be_bytes(bee_core::random().unwrap());
        let path = std::env::temp_dir().join(format!(
            "bee-epoch-cli-{label}-{}-{id:x}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
    fn state(&self) -> PathBuf {
        self.0.join("management.state")
    }
    /// A real capacity latch: fill the pool table, then force a valid seal it cannot retain.
    fn latch(&self) -> Identity {
        let root = Identity::generate().unwrap();
        let (network, owner, epoch, wall) = ([7u8; 6], [3u8; 32], 1u64, 1_000u64);
        let mut state = State::new(network, root.public(), epoch).unwrap();
        for index in 1..=MAX_POOLS {
            let op = Op::signed(
                &root,
                OperationClaims {
                    network,
                    epoch,
                    author_seq: index as u64,
                    issued: wall,
                    expires: PERMANENT,
                    capability_proof: bee_core::management::OpId::NONE,
                    parents: Vec::new(),
                },
                Action::SetIpPool(SetIpPool {
                    pool: [index as u8; 16].try_into().unwrap(),
                    realm: [1; 16].try_into().unwrap(),
                    address: "10.0.0.0".parse().unwrap(),
                    prefix_len: 24,
                    kind: PoolKind::Member,
                    lease_secs: 3600,
                }),
            )
            .unwrap();
            let commit = state.prepare(op, &root, wall).unwrap();
            state.accept(commit).unwrap();
        }
        let overflow = Op::signed(
            &root,
            OperationClaims {
                network,
                epoch,
                author_seq: MAX_POOLS as u64 + 1,
                issued: wall,
                expires: PERMANENT,
                capability_proof: bee_core::management::OpId::NONE,
                parents: Vec::new(),
            },
            Action::SetIpPool(SetIpPool {
                pool: [99; 16].try_into().unwrap(),
                realm: [1; 16].try_into().unwrap(),
                address: "10.0.0.0".parse().unwrap(),
                prefix_len: 24,
                kind: PoolKind::Member,
                lease_secs: 3600,
            }),
        )
        .unwrap();
        let (seq, id) = state.head();
        state
            .accept(Commit::signed(&root, overflow, seq + 1, id, wall).unwrap())
            .unwrap_err();
        assert!(state.is_unavailable());
        let mut store =
            Store::open(&self.state(), network, owner, root.public(), epoch, true).unwrap();
        store.commit(state).unwrap();
        root
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).trim().to_owned()
}

#[test]
fn epoch_inspect_and_export_work_offline_on_a_latched_store() {
    let lab = Lab::new("inspect");
    lab.latch();
    let state = lab.state();
    let state = state.to_str().unwrap();

    let inspect = run(&["admin", "governance", "epoch-inspect", state, "--json"]);
    assert!(inspect.status.success(), "{}", stderr(&inspect));
    let value: serde_json::Value = serde_json::from_slice(&inspect.stdout).unwrap();
    assert_eq!(value["unavailable"], true);
    assert_eq!(value["unavailable_reason"], "capacity");
    assert_eq!(value["epoch"], "1");

    // A latched store still exports its declarations; that is the whole point of the tool.
    let export = run(&["admin", "governance", "epoch-export", state]);
    assert!(export.status.success(), "{}", stderr(&export));
    let text = String::from_utf8(export.stdout).unwrap();
    assert_eq!(text.matches("[[ip_pools]]").count(), MAX_POOLS, "{text}");
    assert!(text.contains("epoch = 1"), "{text}");
}

#[test]
fn a_reset_refuses_until_a_verified_backup_exists_and_never_writes_a_plan() {
    let lab = Lab::new("safety");
    lab.latch();
    let state = lab.state();
    let state = state.to_str().unwrap();
    let backup = lab.0.join("backup");
    let backup = backup.to_str().unwrap();

    // Planning writes nothing at all.
    let plan = run(&[
        "admin",
        "governance",
        "epoch-plan",
        state,
        "--backup-dir",
        backup,
        "--epoch",
        "2",
    ]);
    assert!(plan.status.success(), "{}", stderr(&plan));
    assert!(Path::new(state).exists());
    assert!(
        !Path::new(backup).exists(),
        "a plan must not create the backup tree"
    );

    // A wrong confirmation is refused.
    let wrong = run(&[
        "admin",
        "governance",
        "epoch-apply",
        state,
        "--backup-dir",
        backup,
        "--epoch",
        "2",
        "--confirm",
        "yes",
    ]);
    assert_eq!(wrong.status.code(), Some(1));
    assert!(
        stderr(&wrong).contains("MANAGEMENT_RESET_NOT_CONFIRMED"),
        "{}",
        stderr(&wrong)
    );
    assert!(Path::new(state).exists());

    // The right phrase without a backup is refused for a different, explicit reason.
    let unbacked = run(&[
        "admin",
        "governance",
        "epoch-apply",
        state,
        "--backup-dir",
        backup,
        "--epoch",
        "2",
        "--confirm",
        "rotate-epoch",
    ]);
    assert_eq!(unbacked.status.code(), Some(1));
    assert!(
        stderr(&unbacked).contains("BACKUP_MISSING"),
        "{}",
        stderr(&unbacked)
    );
    assert!(
        Path::new(state).exists(),
        "no byte may be removed without a backup"
    );

    // With the backup written and verified, the same command removes the file.
    let backup_run = run(&[
        "admin",
        "governance",
        "epoch-backup",
        state,
        "--backup-dir",
        backup,
    ]);
    assert!(backup_run.status.success(), "{}", stderr(&backup_run));
    let applied = run(&[
        "admin",
        "governance",
        "epoch-apply",
        state,
        "--backup-dir",
        backup,
        "--epoch",
        "2",
        "--confirm",
        "rotate-epoch",
    ]);
    assert!(applied.status.success(), "{}", stderr(&applied));
    assert!(!Path::new(state).exists());
    assert!(lab.0.join("backup").join("management.state").exists());
}

#[test]
fn a_non_capacity_latch_requires_the_matching_force_reason() {
    let lab = Lab::new("force");
    // A disabled latch may recover by restart, so the destructive tool must not treat it
    // like a capacity exhaustion that has no other path.
    let root = Identity::generate().unwrap();
    let mut state = State::new([7; 6], root.public(), 1).unwrap();
    state.disable();
    let mut store = Store::open(&lab.state(), [7; 6], [3; 32], root.public(), 1, true).unwrap();
    store.commit(state).unwrap();
    drop(store);
    let state = lab.state();
    let state = state.to_str().unwrap();
    let backup = lab.0.join("backup");
    let backup = backup.to_str().unwrap();

    let plan = run(&[
        "admin",
        "governance",
        "epoch-plan",
        state,
        "--backup-dir",
        backup,
        "--epoch",
        "2",
    ]);
    assert!(plan.status.success(), "{}", stderr(&plan));
    assert!(
        String::from_utf8_lossy(&plan.stdout).contains("--force-reason disabled"),
        "{}",
        String::from_utf8_lossy(&plan.stdout)
    );
    let backup_run = run(&[
        "admin",
        "governance",
        "epoch-backup",
        state,
        "--backup-dir",
        backup,
    ]);
    assert!(backup_run.status.success(), "{}", stderr(&backup_run));

    let unforced = run(&[
        "admin",
        "governance",
        "epoch-apply",
        state,
        "--backup-dir",
        backup,
        "--epoch",
        "2",
        "--confirm",
        "rotate-epoch",
    ]);
    assert_eq!(unforced.status.code(), Some(1));
    assert!(
        stderr(&unforced).contains("MANAGEMENT_ROTATION_NOT_CAPACITY"),
        "{}",
        stderr(&unforced)
    );
    assert!(
        Path::new(state).exists(),
        "an unforced reset must not delete"
    );

    let wrong = run(&[
        "admin",
        "governance",
        "epoch-apply",
        state,
        "--backup-dir",
        backup,
        "--epoch",
        "2",
        "--confirm",
        "rotate-epoch",
        "--force-reason",
        "fork",
    ]);
    assert_eq!(wrong.status.code(), Some(1));
    assert!(
        stderr(&wrong).contains("MANAGEMENT_ROTATION_NOT_CAPACITY"),
        "{}",
        stderr(&wrong)
    );
    assert!(Path::new(state).exists());

    let forced = run(&[
        "admin",
        "governance",
        "epoch-apply",
        state,
        "--backup-dir",
        backup,
        "--epoch",
        "2",
        "--confirm",
        "rotate-epoch",
        "--force-reason",
        "disabled",
    ]);
    assert!(forced.status.success(), "{}", stderr(&forced));
    assert!(!Path::new(state).exists());
}

#[test]
fn a_healthy_store_is_not_rotated_by_deleting_its_log() {
    let lab = Lab::new("healthy");
    // Build a store that never latched.
    let root = Identity::generate().unwrap();
    let state = State::new([7; 6], root.public(), 1).unwrap();
    let mut store = Store::open(&lab.state(), [7; 6], [3; 32], root.public(), 1, true).unwrap();
    store.commit(state).unwrap();
    drop(store);
    let path = lab.state();
    let backup = lab.0.join("backup");
    let output = run(&[
        "admin",
        "governance",
        "epoch-plan",
        path.to_str().unwrap(),
        "--backup-dir",
        backup.to_str().unwrap(),
        "--epoch",
        "2",
    ]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("MANAGEMENT_STORE_HEALTHY"),
        "{}",
        stderr(&output)
    );
    assert!(path.exists());
}
