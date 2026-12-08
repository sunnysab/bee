//! Registry-only bridge contract, transport framing and signer tests.
use bee_apiary_bridge::{
    Bridge, BridgeConfig,
    key::{self, KeyState, Signer},
    policy::{self, Route},
};
use bee_apiary_core::{
    auth::Challenge,
    rpc::{Id, Method, Request, Response},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "bee-bridge-tests-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn write(&self, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn request(id: &str, method: &str) -> Vec<u8> {
    Request::new(
        Id::new(id).unwrap(),
        Method::new(method).unwrap(),
        json!({}),
    )
    .unwrap()
    .encode()
    .unwrap()
}
fn result(response: &Response) -> &Value {
    response.result_value().unwrap()
}
fn code(response: &Response) -> &str {
    response.error_body().unwrap().code.as_str()
}

#[test]
fn policy_only_exposes_explicit_read_and_write_methods() {
    for name in [
        "node.status",
        "connectivity.status",
        "management.head",
        "management.op_status",
        "members.get",
        "acl.evaluate",
    ] {
        assert_eq!(policy::route(name), Route::Member, "{name}");
    }
    for name in [
        "management.commits",
        "management.capabilities",
        "members.list",
        "acl.rules",
        "ipam.pools",
        "observability.topology",
        "services.definition_template",
        "config.get",
    ] {
        assert_eq!(policy::route(name), Route::AdminRead, "{name}");
    }
    for name in [
        "node.stop",
        "config.reload",
        "management.prepare_op",
        "management.submit_op",
        "members.add",
        "tickets.issue",
        "tickets.revoke",
    ] {
        assert_eq!(policy::route(name), Route::AdminWrite, "{name}");
    }
    for name in [
        "frobnicate",
        "events.subscribe",
        "guest.grant",
        "tickets.admit",
        "management.submit_op.extra",
    ] {
        assert_eq!(policy::route(name), Route::Unsupported, "{name}");
    }
    assert!(policy::member_param_error("management.head", &json!({"author_public":"a"})).is_some());
    assert!(policy::member_param_error("management.head", &json!({})).is_none());
}

#[test]
fn signing_and_key_permissions_preserve_the_existing_contract() {
    let dir = TempDir::new();
    let seed: Vec<u8> = (0..32).collect();
    let path = dir.write("key", &seed, 0o600);
    let key = match key::load(&path) {
        KeyState::Ready(key) => key,
        state => panic!("{}", state.state()),
    };
    let public: String = key
        .public()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(
        public,
        "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"
    );
    let frame = key
        .sign(
            &Challenge::new([0x11; 32], [0x22; 32]),
            br#"{"v":1,"id":"check-1","method":"node.status","params":{}}"#,
        )
        .unwrap();
    assert!(frame.starts_with(b"b2b4d5c4dc2808a1b57e7d499459ba4fbd496788c9a8e4ad61307947c8b915dd9967411b126c13455c19b94eba4875bb888986afd56f43b885e09495a53f2507 "));
    assert!(matches!(
        key::load(&dir.0.join("missing")),
        KeyState::Missing
    ));
    let loose = dir.write("loose", &seed, 0o644);
    assert_eq!(key::load(&loose).state(), "permissions");
    let short = dir.write("short", &[1; 16], 0o600);
    assert_eq!(key::load(&short).state(), "length");
    let mut identity = vec![0u8; 132];
    identity[..4].copy_from_slice(b"KEYS");
    identity[4..36].copy_from_slice(&seed);
    let mut digest = Sha256::new();
    digest.update(b"mesh-private-identity-v1\0");
    digest.update(&identity[..100]);
    identity[100..].copy_from_slice(&digest.finalize());
    identity[50] ^= 1;
    let corrupt = dir.write("corrupt", &identity, 0o600);
    assert_eq!(key::load(&corrupt).state(), "checksum");
}

#[test]
fn fifo_and_directory_signers_are_rejected_without_blocking() {
    use std::os::unix::ffi::OsStrExt;
    let dir = TempDir::new();
    let fifo = dir.0.join("signer.fifo");
    let path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: path is NUL terminated and points into the test-owned temporary directory.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    let (send, receive) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        send.send(key::load(&fifo).state()).unwrap();
    });
    assert_eq!(
        receive
            .recv_timeout(Duration::from_secs(2))
            .expect("FIFO signer must not block"),
        "type"
    );
    worker.join().unwrap();
    assert_eq!(key::load(&dir.0).state(), "type");
}

#[tokio::test]
async fn missing_registry_is_empty_and_all_routed_methods_return_no_upstream() {
    let dir = TempDir::new();
    let bridge = Bridge::new(BridgeConfig::default(), dir.0.join("missing"));
    let listing = bridge.handle(&request("u", "apiary.upstreams")).await;
    assert_eq!(result(&listing)["upstreams"], json!([]));
    assert_eq!(result(&listing)["errors"], json!([]));
    assert_eq!(
        result(&listing)["bridge"]["version"],
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(
        result(&listing)["bridge"]["socket"],
        "/run/apiary/apiary.sock"
    );
    for method in [
        "apiary.health",
        "node.status",
        "node.stop",
        "apiary.sign_op",
    ] {
        let response = bridge.handle(&request("x", method)).await;
        assert_eq!(code(&response), "NO_UPSTREAM", "{method}");
    }
    let explicit = br#"{"v":1,"id":"x","method":"node.status","params":{},"upstreamId":"default"}"#;
    assert_eq!(code(&bridge.handle(explicit).await), "NO_UPSTREAM");
}

#[tokio::test]
async fn connection_serves_multiple_requests_and_exits_after_idle() {
    let dir = TempDir::new();
    let bridge = Bridge::new(
        BridgeConfig {
            idle: Duration::from_millis(100),
            ..BridgeConfig::default()
        },
        dir.0.join("missing"),
    );
    let (client, server) = tokio::io::duplex(4096);
    let task = tokio::spawn(async move { bridge.serve(server).await });
    let (read, mut write) = tokio::io::split(client);
    let mut read = BufReader::new(read);
    for method in ["apiary.upstreams", "node.status"] {
        write.write_all(&request("x", method)).await.unwrap();
        write.write_all(b"\n").await.unwrap();
        let mut line = Vec::new();
        read.read_until(b'\n', &mut line).await.unwrap();
        let response = Response::decode(line.strip_suffix(b"\n").unwrap()).unwrap();
        if method == "apiary.upstreams" {
            assert_eq!(result(&response)["upstreams"], json!([]));
        } else {
            assert_eq!(code(&response), "NO_UPSTREAM");
        }
    }
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
