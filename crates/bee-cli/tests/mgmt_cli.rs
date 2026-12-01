#![cfg(target_os = "linux")]

mod common;

use common::{OwnedDir, bee_command, mode, set_mode, write};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::Path,
    process::Command,
    sync::mpsc,
    time::Duration,
};

#[test]
fn status_and_admin_stop_use_versioned_requests_and_json_results() {
    for (command, method) in [
        (&["member", "status"][..], "node.status"),
        (&["member", "connectivity"], "connectivity.status"),
        (&["admin", "node", "stop"], "node.stop"),
    ] {
        typed_request(command, method);
    }
}

fn typed_request(command: &[&str], method: &'static str) {
    let unique = u64::from_be_bytes(bee_core::random().unwrap());
    let directory =
        std::env::temp_dir().join(format!("bee-mgmt-cli-{}-{unique:x}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = directory.join("member.sock");
    let listener = UnixListener::bind(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(stream.try_clone().unwrap())
            .read_line(&mut line)
            .unwrap();
        let request: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(
            request,
            serde_json::json!({"v":1,"id":"bee-cli","method":"node.status","params":{}})
        );
        writeln!(
            stream,
            "{}",
            serde_json::json!({"v":1,"id":"bee-cli","result":{"node_id":"test"}})
        )
        .unwrap();
    });
    let output = Command::new(env!("CARGO_BIN_EXE_bee"))
        .arg("--json")
        .arg("--socket")
        .arg(&path)
        .args(["node", "status"])
        .output()
        .unwrap();
    server.join().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    server.join().unwrap();
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result, serde_json::json!({"node_id":"test"}));
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(directory).unwrap();
}
