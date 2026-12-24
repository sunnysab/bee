#![cfg(target_os = "linux")]

mod common;

use common::{OwnedDir, bee_command, mode, set_mode, write};
use serde_json::{Value, json};
use std::{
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
    let directory = std::env::temp_dir().join(format!("bee-mgmt-cli-{}-{unique:x}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = directory.join("member.sock");
    let listener = UnixListener::bind(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let request = common::control::read_request(&mut stream).unwrap();
        let mut value = common::control::request_value(&request);
        if method == "node.stop" {
            let key = value.as_object_mut().unwrap().remove("idempotency_key").unwrap();
            assert_eq!(key.as_str().unwrap().len(), 32);
        }
        assert_eq!(
            value,
            serde_json::json!({"v":1,"id":"bee-cli","method":method,"params":{}})
        );
        let result = match method {
            "node.stop" => json!({"state":"stopped"}),
            "node.status" => status_response(),
            "connectivity.status" => connectivity_response(),
            _ => unreachable!(),
        };
        common::control::write_response(
            &mut stream,
            &request.method,
            &serde_json::json!({"v":1,"id":"bee-cli","result":result}),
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
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    server.join().unwrap();
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let expected = match method {
        "node.stop" => serde_json::json!({"state":"stopped"}),
        "node.status" => status_response(),
        "connectivity.status" => connectivity_response(),
        _ => unreachable!(),
    };
    assert_eq!(result, expected);
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(directory).unwrap();
}

#[test]
fn peering_material_and_bootstrap_commands_send_typed_requests() {
    let dir = OwnedDir::new("bee-peering-rpc");
    let file = dir.path().join("delegation");
    write(&file, b"PID1");
    let rendezvous_file = dir.path().join("rendezvous");
    write(&rendezvous_file, &[7; 32]);
    let socket = dir.path().join("member.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    set_mode(&socket, 0o600);
    let relation = "01".repeat(32);
    let expected_relation = relation.clone();
    let server = std::thread::spawn(move || {
        for (method, params) in [
            ("peering.install_issuer_delegation", json!({"delegation": "UElEMQ=="})),
            (
                "peering.set_bootstrap_endpoint",
                json!({
                    "relation": expected_relation, "socket": "2", "endpoint": "[::1]:1234"
                }),
            ),
            (
                "peering.set_rendezvous_endpoint",
                json!({
                    "relation": expected_relation,
                    "socket": "2",
                    "endpoint": "[::1]:1234",
                    "key": "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=",
                }),
            ),
            (
                "peering.remove_bootstrap_endpoint",
                json!({
                    "relation": expected_relation, "socket": "2", "endpoint": "[::1]:1234"
                }),
            ),
            (
                "peering.set_dht",
                json!({
                    "relation": expected_relation,
                    "socket": "2",
                    "mode": "lookup",
                    "key_file": "/secure/relation-discovery.key",
                    "key_generation": "3",
                    "bootstrap": ["127.0.0.1:5353", "127.0.0.1:5354"],
                }),
            ),
        ] {
            let (mut stream, _) = listener.accept().unwrap();
            let request = common::control::read_request(&mut stream).unwrap();
            let value = common::control::request_value(&request);
            assert_eq!(value["method"], method);
            assert_eq!(value["idempotency_key"], "explicit-request-key");
            assert_eq!(value["params"], params);
            let result = if matches!(method, "peering.remove_bootstrap_endpoint" | "peering.set_dht") {
                json!({"accepted":true,"changed":true})
            } else {
                json!({"accepted":true})
            };
            common::control::write_response(&mut stream, method, &json!({"v":1,"id":"bee-cli","result":result}))
                .unwrap();
        }
    });
    let commands: Vec<(Vec<&str>, Value)> = vec![
        (
            vec![
                "install-issuer-delegation",
                file.to_str().unwrap(),
                "--key",
                "explicit-request-key",
            ],
            json!({"accepted":true}),
        ),
        (
            vec![
                "set-bootstrap-endpoint",
                "--relation",
                &relation,
                "--bind-socket",
                "2",
                "--endpoint",
                "[::1]:1234",
                "--key",
                "explicit-request-key",
            ],
            json!({"accepted":true}),
        ),
        (
            vec![
                "set-rendezvous-endpoint",
                "--relation",
                &relation,
                "--bind-socket",
                "2",
                "--endpoint",
                "[::1]:1234",
                "--key-file",
                rendezvous_file.to_str().unwrap(),
                "--key",
                "explicit-request-key",
            ],
            json!({"accepted":true}),
        ),
        (
            vec![
                "remove-bootstrap-endpoint",
                "--relation",
                &relation,
                "--bind-socket",
                "2",
                "--endpoint",
                "[::1]:1234",
                "--key",
                "explicit-request-key",
            ],
            json!({"accepted":true,"changed":true}),
        ),
        (
            vec![
                "set-dht",
                "--relation",
                &relation,
                "--bind-socket",
                "2",
                "--mode",
                "lookup",
                "--key-file",
                "/secure/relation-discovery.key",
                "--key-generation",
                "3",
                "--bootstrap",
                "127.0.0.1:5353",
                "--bootstrap",
                "127.0.0.1:5354",
                "--key",
                "explicit-request-key",
            ],
            json!({"accepted":true,"changed":true}),
        ),
    ];
    for (args, expected) in commands {
        let output = bee_command()
            .arg("peering")
            .args(args)
            .arg("--socket")
            .arg(&socket)
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(serde_json::from_slice::<Value>(&output.stdout).unwrap(), expected);
    }
    server.join().unwrap();
    let output = bee_command()
        .args([
            "peering",
            "set-bootstrap-endpoint",
            "--relation",
            "bad",
            "--bind-socket",
            "0",
            "--endpoint",
            "127.0.0.1:1",
            "--socket",
        ])
        .arg(&socket)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
}

fn status_response() -> Value {
    json!({
        "node_id": "00".repeat(32),
        "network_id": "01".repeat(6),
        "management_ready": true,
        "address_forwarding_ready": false,
        "node_ipv4": null,
        "node_ipv6": null,
        "kernel_endpoint": null,
        "kernel_relay": null,
        "kernel_dataplane": null,
        "kernel_route_version": null,
        "business_materialized": null,
        "resources": {
            "handshakes": 0,
            "sessions": 0,
            "hop_epochs": 0,
            "paths": 0,
            "labels": 0,
            "pending": 0,
            "reassembly_groups": 0,
            "reassembly_reserved_bytes": 0,
            "retained_packet_bytes": 0,
            "path_metrics": 0,
        },
    })
}

fn connectivity_response() -> Value {
    json!({
        "dht": {"enabled": false, "feature_available": false},
        "mapping": null,
        "mapping_samples": [],
        "punch": [],
        "punch_announcement_rejections": [],
        "direct_probe_events": [],
        "stun": [],
    })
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

    let original = json!({"base_generation":"1234","durable":false,"patch":{"packet_acl":[{"priority":12}]}});
    common::rewrite(&params, original.to_string().as_bytes());
    let recovered = json!({"state":"succeeded","result":{"state":"stopped"}});
    let (output, request) = rpc(dir.path(), &args, recovered.clone());
    assert!(output.status.success());
    assert_eq!(
        request,
        json!({"v":1,"id":"bee-cli","method":"requests.get",
            "params":{"method":"config.reload","idempotency_key":key,"params":original}})
    );
    assert_eq!(serde_json::from_slice::<Value>(&output.stdout).unwrap(), recovered);
}

#[test]
fn rejoin_import_forwards_the_original_session_and_exact_package() {
    let dir = OwnedDir::new("bee-mgmt-rejoin");
    let file = dir.path().join("package.hex");
    let id = "00112233445566778899aabbccddeeff";
    let key = "manual rejoin retry key";
    let package = b"RJNB\0\x01\0\xfe\xab";
    write(&file, format!("{}\n", common::hex(package)).as_bytes());
    let result = json!({
        "state":"published",
        "owner":"00".repeat(32),
        "head":{"seq":"1","commit_id":"00".repeat(32)},
        "directory":format!("rejoin-{id}"),
    });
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
    assert_eq!(serde_json::from_slice::<Value>(&output.stdout).unwrap(), result);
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
    let bundle = json!({
        "format":"bee-guest-bundle-v1",
        "network":"01".repeat(6),
        "grant":"02".repeat(32),
        "cap_index":2,
        "tickets":["03"],
        "policies":[],
    });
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

    let (output, _) = rpc(dir.path(), &args, json!({"bundle": bundle.clone()}));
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
        "path":"11".repeat(16),
        "transport":"udp4",
        "next_hop":"22".repeat(32),
        "route":"direct",
        "status":"ok",
        "sent":{"chunks":5,"bytes":20},
        "rtt_ms":{"p50":1.0,"p95":2.0,"sent":1,"received":1},
    }]});
    let (output, _) = rpc(dir.path(), &["bench", "status", run], result.clone());
    assert_eq!(output.status.code(), Some(5));
    assert_eq!(serde_json::from_slice::<Value>(&output.stdout).unwrap(), result);
}

#[test]
fn ticket_revoke_waits_for_committed_removal_before_flood() {
    for (commit, ticket_ok) in [(true, true), (false, false), (true, false)] {
        let dir = OwnedDir::new("bee-revoke-governance");
        let signer = dir.path().join("signer");
        let root = bee_local_config::identity::create(&signer).unwrap();
        let subject = bee_core::identity::Identity::generate().unwrap();
        let subject_public = subject.public();
        let network = [7u8; 6];
        let socket = dir.path().join("admin.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        set_mode(&socket, 0o600);
        let server = std::thread::spawn(move || {
            let head = json!({
                "seq":"0",
                "commit_id":"00".repeat(32),
                "network":common::hex(&network),
                "epoch":"1",
                "governance_public":common::hex(&root.public()),
                "realm":null,
                "digest":"00".repeat(32),
                "ready":true,
                "local_root":true,
                "next_author_seq":"1",
            });
            let mut op_id = String::new();
            for method in ["management.head", "members.remove", "management.wait_commit"]
                .into_iter()
                .chain(commit.then_some("tickets.revoke"))
            {
                let (mut stream, _) = listener.accept().unwrap();
                let request = common::control::read_request(&mut stream).unwrap();
                let value = common::control::request_value(&request);
                assert_eq!(request.method, method);
                let response = match method {
                    "management.head" => {
                        json!({"result":head.clone()})
                    }
                    "members.remove" => {
                        let dto: bee_node::management_rpc::OpDto =
                            serde_json::from_value(value["params"]["signed_op"].clone()).unwrap();
                        let op: bee_core::management::Op = dto.into();
                        assert!(
                            matches!(&op.action, bee_core::management::Action::RemoveMember(remove) if remove.node == bee_core::identity::node_id(&subject_public))
                        );
                        op_id = op.id().unwrap().to_string();
                        json!({"result":{"op_id":op_id,"committed":false,"state":"queued"}})
                    }
                    "management.wait_commit" if commit => {
                        json!({"result":{
                            "op_id":op_id,
                            "state":"committed",
                            "committed":true,
                            "commit":{"seq":"1","commit_id":"00".repeat(32)},
                            "materialized":true,
                            "business_materialized":true,
                            "head":head.clone(),
                        }})
                    }
                    "management.wait_commit" => {
                        json!({"error":{
                            "code":"WAIT_TIMEOUT",
                            "reason":"WAIT_TIMEOUT",
                            "message":"timeout",
                            "retryable":false,
                        }})
                    }
                    "tickets.revoke" => {
                        assert_eq!(value["params"]["claims"]["subject"], common::hex(&subject_public));
                        if ticket_ok {
                            json!({"result":{
                                "ticket":"ZW5jb2RlZA==",
                                "ticket_sha256":"00".repeat(32),
                                "revision":"2",
                                "state":"revoked",
                            }})
                        } else {
                            json!({"error":{
                                "code":"SIGNER_UNAVAILABLE",
                                "reason":"SIGNER_UNAVAILABLE",
                                "message":"missing",
                                "retryable":false,
                            }})
                        }
                    }
                    _ => unreachable!(),
                };
                let envelope = if let Some(error) = response.get("error") {
                    json!({"v": 1, "id": "bee-cli", "error": error})
                } else {
                    json!({"v": 1, "id": "bee-cli", "result": response["result"]})
                };
                common::control::write_response(&mut stream, method, &envelope).unwrap();
            }
        });
        let output = bee_command()
            .args(["admin", "--json", "--socket"])
            .arg(&socket)
            .args(["tickets", "revoke", "--signer"])
            .arg(&signer)
            .args([
                "--authority-ref",
                &"11".repeat(32),
                "--network",
                &common::hex(&network),
                "--subject",
                &common::hex(&subject_public),
                "--revision",
                "2",
                "--valid-from",
                "1000",
                "--expires",
                "1600",
            ])
            .output()
            .unwrap();
        server.join().unwrap();
        assert_eq!(
            output.status.success(),
            commit && ticket_ok,
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        if commit {
            assert_eq!(value["governance"]["committed"], true);
            assert_eq!(value["ticket"]["state"], if ticket_ok { "revoked" } else { "failed" });
        } else {
            assert_eq!(value["governance"]["state"], "not_confirmed");
            assert_eq!(value["ticket"]["state"], "not_attempted");
        }
    }
}

fn rpc(dir: &Path, args: &[&str], result: Value) -> (std::process::Output, Value) {
    let socket = dir.join("admin.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    set_mode(&socket, 0o600);
    let (sent, received) = mpsc::sync_channel(1);
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let request = common::control::read_request(&mut stream).unwrap();
        common::control::write_response(
            &mut stream,
            &request.method,
            &json!({"v":1,"id":"bee-cli","result":result}),
        )
        .unwrap();
        sent.send(common::control::request_value(&request)).unwrap();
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
