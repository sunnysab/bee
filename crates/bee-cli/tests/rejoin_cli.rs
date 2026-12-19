//! Exercise both one-shot entries through their real bounded public-byte exchange.
#![cfg(target_os = "linux")]

mod common;

use bee_core::{
    identity::{Identity, node_id},
    management::{Action, AddMember, Op, OperationClaims, State},
    membership::{Ticket, TicketClaims},
};
use bee_provision::rejoin::REQUEST_LEN;
use common::{OwnedDir, bounded_bee, hex, wall, write};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

struct RejoinChild(Child);

impl Drop for RejoinChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn initialize(dir: &Path) -> (Identity, [u8; 32], u64, Value) {
    let root = bee_local_config::identity::create(&dir.join("root.identity")).unwrap();
    let old = Identity::generate().unwrap().id();
    let wall = wall();
    let mut state = State::new([7; 6], root.public(), 1).unwrap();
    let op = Op::signed(
        &root,
        OperationClaims {
            network: [7; 6],
            epoch: 1,
            author_seq: 1,
            issued: wall,
            expires: u64::MAX,
            capability_proof: bee_core::management::OpId::NONE,
            parents: vec![],
        },
        Action::AddMember(AddMember {
            group: None,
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
    let mut store = bee_local_config::management_store::Store::open(
        &dir.join("root.state"),
        [7; 6],
        root.id(),
        root.public(),
        1,
        true,
    )
    .unwrap();
    store.commit(state).unwrap();
    drop(store);
    let anchors = json!({"network":(vec![7;6]),"governance_public":root.public().to_vec(),"epoch":1,
        "realm":(vec![1;16]),"old_node":old.to_vec(),"authorities":[root.public().to_vec()]});
    (root, old, wall, anchors)
}

/// Read the ticket subject from the public RJNQ request. The production decoder is
/// crate-private; the issuer still verifies the entire signed request in the child.
fn request_subject(line: &str) -> [u8; 32] {
    let hex = line.strip_suffix('\n').expect("newline-terminated request");
    assert_eq!(hex.len(), 2 * REQUEST_LEN);
    assert!(hex.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let (pairs, _) = hex.as_bytes().as_chunks::<2>();
    let request: Vec<_> = pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    let fields = request.strip_prefix(b"RJNQ").expect("RJNQ request");
    let (version, fields) = fields.split_first_chunk::<2>().unwrap();
    assert_eq!(u16::from_be_bytes(*version), 1);
    let (_network, fields) = fields.split_first_chunk::<6>().unwrap();
    let (_epoch, fields) = fields.split_first_chunk::<8>().unwrap();
    let (_realm, fields) = fields.split_first_chunk::<16>().unwrap();
    let (_old_node, fields) = fields.split_first_chunk::<32>().unwrap();
    let (subject, _) = fields.split_first_chunk::<32>().unwrap();
    *subject
}

fn prepare_issue(
    dir: &Path,
    anchors: &Value,
    request: &str,
    root: &Identity,
    wall: u64,
) -> [u8; 32] {
    let subject = request_subject(request);
    write(&dir.join("request.hex"), request.as_bytes());
    let ticket = Ticket::sign(
        TicketClaims {
            network: [7; 6],
            subject,
            revision: 1,
            not_before: wall,
            expires: wall + 3600,
            relay: true,
            data: true,
            revoked: false,
        },
        root,
    )
    .unwrap();
    write(&dir.join("ticket"), &ticket.encode().unwrap());
    write(
        &dir.join("issue.toml"),
        toml_edit::ser::to_string(&json!({
            "anchors": anchors,
            "state_file": dir.join("root.state"),
            "owner": root.id().to_vec(),
            "governance_identity_file": dir.join("root.identity"),
            "ticket_file": dir.join("ticket"),
            "request_file": dir.join("request.hex")
        }))
        .unwrap()
        .as_bytes(),
    );
    subject
}

fn issuer(dir: &Path) -> Command {
    let mut command = bounded_bee("20s");
    command
        .args(["member", "rejoin", "issue"])
        .arg(dir.join("issue.toml"));
    command
}

#[test]
fn rejoin_config_rejects_json_and_invalid_toml_before_any_exchange() {
    let owned = OwnedDir::new("bee-cli-rejoin-invalid");
    let dir = owned.path();
    let cases: &[&[u8]] = &[
        br#"{"anchors":{},"target":"/tmp/new"}"#,
        b"target = \"/tmp/new\"\ntarget = \"/tmp/other\"\n",
        b"target = 1\n[anchors]\nunknown = true\n",
        &[0xff],
    ];
    for command in ["begin", "issue"] {
        for (index, bytes) in cases.iter().enumerate() {
            let path = dir.join(format!("{command}-{index}.toml"));
            write(&path, bytes);
            let output = bounded_bee("10s")
                .args(["member", "rejoin", command])
                .arg(path)
                .output()
                .unwrap();
            assert!(!output.status.success());
            assert!(output.stdout.is_empty());
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("The rejoin proof is invalid")
            );
        }
    }
}

#[test]
fn live_cli_request_and_administrator_issue_publish_an_existing_only_identity() {
    let owned = OwnedDir::new("bee-cli-rejoin");
    let dir = owned.path();
    let (root, old, wall, anchors) = initialize(dir);
    write(
        &dir.join("begin.toml"),
        toml_edit::ser::to_string(&json!({"anchors":anchors,"target":dir.join("new")}))
            .unwrap()
            .as_bytes(),
    );
    let mut child = RejoinChild(
        Command::new(env!("CARGO_BIN_EXE_bee"))
            .args(["member", "rejoin", "begin"])
            .arg(dir.join("begin.toml"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let stdout = child.0.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let reader = std::thread::spawn(move || {
        let mut line = String::new();
        let result = BufReader::new(stdout.take((2 * REQUEST_LEN + 1) as u64)).read_line(&mut line);
        let _ = tx.send(result.map(|_| line));
    });
    let line = rx.recv_timeout(Duration::from_secs(10)).unwrap().unwrap();
    reader.join().unwrap();
    let subject = prepare_issue(dir, &anchors, &line, &root, wall);
    let output = issuer(dir).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let child = &mut child.0;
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
        bee_local_config::identity::load(&dir.join("new/identity"))
            .unwrap()
            .public(),
        subject
    );
    let new_node = node_id(&subject);
    let store = bee_local_config::management_store::Store::open(
        &dir.join("new/management.state"),
        [7; 6],
        new_node,
        root.public(),
        1,
        false,
    )
    .unwrap();
    let state = store.state().unwrap();
    assert!(state.member(&old, wall).is_none());
    assert!(state.member(&new_node, wall).is_some());
    assert!(!dir.join("new/.identity.pending").exists());
}

#[test]
fn issuer_output_enospc_keeps_the_commit_and_consumes_the_new_identity() {
    let owned = OwnedDir::new("bee-cli-rejoin");
    let dir = owned.path();
    let (root, old, wall, anchors) = initialize(dir);
    let session = bee_provision::rejoin::Session::begin(bee_provision::rejoin::Context {
        network: [7; 6],
        governance_public: root.public(),
        epoch: 1,
        realm: [1; 16].try_into().unwrap(),
        old_node: old,
        authorities: vec![root.public()],
    })
    .unwrap();
    let request = format!("{}\n", hex(session.request()));
    let subject = prepare_issue(dir, &anchors, &request, &root, wall);
    let new_node = node_id(&subject);
    let before_head = {
        let store = bee_local_config::management_store::Store::open(
            &dir.join("root.state"),
            [7; 6],
            root.id(),
            root.public(),
            1,
            false,
        )
        .unwrap();
        let state = store.state().unwrap();
        assert!(state.member(&old, wall).is_some());
        assert!(!state.has_member_history(&new_node));
        state.head()
    };

    // The child owns a newly opened sink whose writes fail, not a discarded SDK result.
    let full = fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let failed = issuer(dir).stdout(Stdio::from(full)).output().unwrap();
    assert!(!failed.status.success());
    assert!(
        failed.status.code().is_some(),
        "issuer terminated by signal"
    );
    assert_ne!(failed.status.code(), Some(124), "issuer timed out");
    assert_ne!(failed.status.code(), Some(137), "issuer was killed");
    let enospc = format!(
        "REJOIN_FAILED: {}",
        bee_core::Error::from(std::io::Error::from_raw_os_error(libc::ENOSPC))
    );
    assert!(
        std::str::from_utf8(&failed.stderr)
            .unwrap()
            .lines()
            .any(|line| line == enospc),
        "issuer did not report the exact output ENOSPC error"
    );
    assert!(failed.stdout.is_empty());

    // Reopening after child exit proves the changed membership and head are durable.
    let committed_head = {
        let store = bee_local_config::management_store::Store::open(
            &dir.join("root.state"),
            [7; 6],
            root.id(),
            root.public(),
            1,
            false,
        )
        .unwrap();
        let state = store.state().unwrap();
        assert!(state.member(&old, wall).is_none());
        assert!(state.member(&new_node, wall).is_some());
        assert!(state.has_member_history(&new_node));
        assert_ne!(state.head(), before_head);
        state.head()
    };

    // A separate issuer process receives the same files with an ordinary captured stdout.
    let retry = issuer(dir).output().unwrap();
    assert!(!retry.status.success());
    assert!(retry.status.code().is_some(), "retry terminated by signal");
    assert_ne!(retry.status.code(), Some(124), "retry timed out");
    assert_ne!(retry.status.code(), Some(137), "retry was killed");
    let reused = format!(
        "REJOIN_FAILED: {}",
        bee_core::Error::Rpc(bee_core::RpcFailure::RejoinIdentityReused)
    );
    assert!(
        std::str::from_utf8(&retry.stderr)
            .unwrap()
            .lines()
            .any(|line| line == reused),
        "retry did not report exact REJOIN_IDENTITY_REUSED"
    );
    assert!(retry.stdout.is_empty());
    let store = bee_local_config::management_store::Store::open(
        &dir.join("root.state"),
        [7; 6],
        root.id(),
        root.public(),
        1,
        false,
    )
    .unwrap();
    assert_eq!(store.state().unwrap().head(), committed_head);
}
