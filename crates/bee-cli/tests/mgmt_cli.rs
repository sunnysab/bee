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
        let mut request: serde_json::Value = serde_json::from_str(&line).unwrap();
        if method == "node.stop" {
            let key = request
                .as_object_mut()
                .unwrap()
                .remove("idempotency_key")
                .unwrap();
            assert_eq!(key.as_str().unwrap().len(), 32);
        }
        assert_eq!(
            request,
            serde_json::json!({"v":1,"id":"bee-cli","method":method,"params":{}})
        );
        writeln!(
            stream,
            "{}",
            serde_json::json!({"v":1,"id":"bee-cli","result":{"node_id":"test"}})
        )
        .unwrap();
    });
    let mut bee = Command::new(env!("CARGO_BIN_EXE_bee"));
    let output = if command[0] == "admin" {
        bee.arg("admin")
            .arg("--socket")
            .arg(&path)
            .arg("--json")
            .args(&command[1..])
    } else {
        bee.args(command).arg("--socket").arg(&path).arg("--json")
    }
    .output()
    .unwrap();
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

#[test]
fn request_lookup_preserves_nested_params_and_rejects_duplicates() {
    let dir = OwnedDir::new("bee-mgmt-lookup");
    let params = dir.path().join("params.json");
    let key = "explicit replay key 01";
    let args = [
        "requests",
        "get",
        "--method",
        "config.reload",
        "--key",
        key,
        "--params",
        params.to_str().unwrap(),
    ];
    let duplicate = br#"{"patch":{"entries":[{"durable":true,"durable":false}]}}"#;
    write(&params, duplicate);
    let output = bee_command()
        .args(["admin", "--socket"])
        .arg(dir.path().join("not-listening.sock"))
        .args(args)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());

    let original = json!({"base_generation":"1234","patch":{"packet_acl":[{"priority":12}]}});
    common::rewrite(&params, original.to_string().as_bytes());
    let recovered = json!({"state":"succeeded","result":{"generation":"1235"}});
    let (output, request) = rpc(dir.path(), &args, recovered.clone());
    assert!(output.status.success());
    assert_eq!(
        request,
        json!({"v":1,"id":"bee-cli","method":"requests.get",
            "params":{"method":"config.reload","idempotency_key":key,"params":original}})
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        recovered
    );
}

#[test]
fn rejoin_import_forwards_the_original_session_and_exact_package() {
    let dir = OwnedDir::new("bee-mgmt-rejoin");
    let file = dir.path().join("package.hex");
    let id = "00112233445566778899aabbccddeeff";
    let key = "manual rejoin retry key";
    let package = b"RJNB\0\x01\0\xfe\xab";
    write(&file, format!("{}\n", common::hex(package)).as_bytes());
    let result = json!({"state":"published","directory":format!("rejoin-{id}")});
    let (output, request) = rpc(
        dir.path(),
        &[
            "rejoin",
            "import",
            file.to_str().unwrap(),
            "--rejoin-id",
            id,
            "--key",
            key,
        ],
        result.clone(),
    );
    assert!(output.status.success());
    assert_eq!(request["method"], "rejoin.import");
    assert_eq!(request["idempotency_key"], key);
    assert_eq!(
        request["params"],
        json!({"rejoin_id":id,"package":bee_node::management_rpc::signing_input_base64(package)})
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        result
    );
}

#[test]
fn guest_bundle_output_is_private_unwrapped_and_not_overwritten() {
    let dir = OwnedDir::new("bee-mgmt-guest");
    let output_path = dir.path().join("proof.json");
    let grant = "12".repeat(32);
    let args = [
        "guest",
        "bundle",
        "--grant",
        &grant,
        "--index",
        "2",
        "--output",
        output_path.to_str().unwrap(),
    ];
    let bundle = json!({"format":"bee-guest-bundle-v1","cap_index":2,"tickets":["ticket"]});
    let result = json!({"bundle":bundle});
    let (output, request) = rpc(dir.path(), &args, result.clone());
    assert!(output.status.success());
    assert_eq!(
        request,
        json!({"v":1,"id":"bee-cli","method":"guest.bundle","params":{"grant":grant,"index":2}})
    );
    assert_eq!(mode(&output_path), 0o600);
    assert_eq!(
        serde_json::from_slice::<Value>(&std::fs::read(&output_path).unwrap()).unwrap(),
        bundle
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        json!({"output":output_path})
    );

    let (output, _) = rpc(dir.path(), &args, json!({"bundle":{"different":true}}));
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&std::fs::read(&output_path).unwrap()).unwrap(),
        bundle
    );
}

#[test]
fn completed_bench_with_missing_metrics_keeps_json_and_exits_incomplete() {
    let dir = OwnedDir::new("bee-mgmt-bench");
    let run = "deadbeef";
    let result = json!({"run_id":run,"state":"completed","measurements":[{
        "status":"ok","rtt_ms":{"p50":1,"p95":2},"sent":{"chunks":5,"bytes":20}
    }]});
    let (output, _) = rpc(dir.path(), &["bench", "status", run], result.clone());
    assert_eq!(output.status.code(), Some(5));
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        result
    );
}

fn rpc(dir: &Path, args: &[&str], result: Value) -> (std::process::Output, Value) {
    let socket = dir.join("admin.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    set_mode(&socket, 0o600);
    let (sent, received) = mpsc::sync_channel(1);
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(stream.try_clone().unwrap())
            .read_line(&mut line)
            .unwrap();
        let request = serde_json::from_str(&line).unwrap();
        writeln!(stream, "{}", json!({"v":1,"id":"bee-cli","result":result})).unwrap();
        sent.send(request).unwrap();
    });
    let output = bee_command()
        .args(["admin", "--json", "--socket"])
        .arg(&socket)
        .args(args)
        .output()
        .unwrap();
    let request = received
        .recv_timeout(Duration::from_secs(2))
        .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&output.stderr)));
    server.join().unwrap();
    std::fs::remove_file(socket).unwrap();
    (output, request)
}
