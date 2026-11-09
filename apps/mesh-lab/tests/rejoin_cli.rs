//! Exercise both one-shot entries through their real bounded public-byte exchange.
#![cfg(target_os = "linux")]
use mesh_core::{
    identity::Identity,
    management::{Action, AddMember, Claims, Op, State},
    membership::{Ticket, TicketClaims},
};
use serde_json::json;
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
struct Owned {
    dir: PathBuf,
    child: Option<Child>,
}
impl Drop for Owned {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
        fs::remove_dir_all(&self.dir).unwrap();
    }
}
fn write(path: &Path, bytes: &[u8]) {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(bytes).unwrap();
}
#[test]
fn live_cli_request_and_administrator_issue_publish_an_existing_only_identity() {
    let dir = std::env::temp_dir().join(format!(
        "bee-cli-rejoin-{}-{:x}",
        std::process::id(),
        u64::from_be_bytes(mesh_core::random().unwrap())
    ));
    fs::DirBuilder::new().create(&dir).unwrap();
    let mut owned = Owned {
        dir: dir.clone(),
        child: None,
    };
    let root = mesh_lab::identity::create(&dir.join("root.identity")).unwrap();
    let old = Identity::generate().unwrap().id();
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut state = State::new([7; 32], root.public(), 1).unwrap();
    let op = Op::signed(
        &root,
        Claims {
            network: [7; 32],
            epoch: 1,
            author_seq: 1,
            issued: wall,
            expires: u64::MAX,
            capability_proof: [0; 32],
            parents: vec![],
        },
        Action::AddMember(AddMember {
            node: old,
            expires: u64::MAX,
            relay: true,
            data: true,
        }),
    )
    .unwrap();
    state
        .accept(state.prepare(op, &root, wall).unwrap())
        .unwrap();
    let mut store = mesh_lab::management::store::Store::open(
        &dir.join("root.state"),
        [7; 32],
        root.id(),
        root.public(),
        1,
        true,
    )
    .unwrap();
    store.commit(state).unwrap();
    drop(store);
    let anchors = json!({"network":(vec![7;32]),"governance_public":root.public().to_vec(),"epoch":1,
        "realm":(vec![1;16]),"old_node":old.to_vec(),"authorities":[root.public().to_vec()]});
    write(
        &dir.join("begin.json"),
        &serde_json::to_vec(&json!({"anchors":anchors,"target":dir.join("new")})).unwrap(),
    );
    let child = Command::new(env!("CARGO_BIN_EXE_mesh-lab"))
        .arg("member-rejoin")
        .arg(dir.join("begin.json"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    owned.child = Some(child);
    let stdout = owned.child.as_mut().unwrap().stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let reader = std::thread::spawn(move || {
        let mut line = String::new();
        let result = BufReader::new(stdout).read_line(&mut line);
        let _ = tx.send((result, line));
    });
    let (count, line) = rx.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(count.unwrap(), 445);
    reader.join().unwrap();
    write(&dir.join("request.hex"), line.as_bytes());
    let request = (0..444)
        .step_by(2)
        .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
        .collect::<Vec<_>>();
    let subject = request[94..126].try_into().unwrap();
    let ticket = Ticket::sign(
        TicketClaims {
            network: [7; 32],
            subject,
            revision: 1,
            not_before: wall,
            expires: wall + 3600,
            relay: true,
            data: true,
            revoked: false,
        },
        &root,
    )
    .unwrap();
    write(&dir.join("ticket"), &ticket.encode().unwrap());
    write(&dir.join("issue.json"),&serde_json::to_vec(&json!({"anchors":anchors,"state_file":dir.join("root.state"),"owner":root.id().to_vec(),
        "governance_identity_file":dir.join("root.identity"),"ticket_file":dir.join("ticket"),"request_file":dir.join("request.hex")})).unwrap());
    let output = Command::new("timeout")
        .arg("20s")
        .arg(env!("CARGO_BIN_EXE_mesh-lab"))
        .arg("member-rejoin-issue")
        .arg(dir.join("issue.json"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let child = owned.child.as_mut().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&output.stdout)
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "rejoin CLI did not finish");
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(status.success());
    assert_eq!(
        mesh_lab::identity::load(&dir.join("new/identity"))
            .unwrap()
            .public(),
        subject
    );
    let store = mesh_lab::management::store::Store::open(
        &dir.join("new/m8.state"),
        [7; 32],
        mesh_core::identity::node_id(&subject),
        root.public(),
        1,
        false,
    )
    .unwrap();
    assert!(store.state().unwrap().member(&old, wall).is_none());
    assert!(
        store
            .state()
            .unwrap()
            .member(&mesh_core::identity::node_id(&subject), wall)
            .is_some()
    );
    assert!(!dir.join("new/.identity.pending").exists());
}
