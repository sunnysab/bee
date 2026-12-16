//! Real two-member routing. Run in a fresh user namespace with a built `bee` binary:
//! `BEE_TEST_CLI=/absolute/path/to/bee unshare --user --map-root-user -- cargo test -p bee-apiary-bridge --test multi_network_process -- --ignored`
#![cfg(target_os = "linux")]

use bee_apiary_bridge::{Bridge, BridgeConfig};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

struct Lab {
    root: PathBuf,
    children: Vec<Child>,
}

impl Lab {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("bee-multi-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        Self {
            root,
            children: Vec::new(),
        }
    }

    fn start(&mut self, command: &mut Command) -> u32 {
        let child = command.spawn().unwrap();
        let pid = child.id();
        self.children.push(child);
        pid
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        for child in self.children.iter_mut().rev() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn run(bee: &Path, arguments: &[&str]) -> String {
    let output = Command::new(bee).args(arguments).output().unwrap();
    assert!(
        output.status.success(),
        "bee {arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn string(path: &Path) -> &str {
    path.to_str().unwrap()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn wait_for(label: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {label}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

async fn ask(bridge: &Bridge, method: &str, upstream: Option<&str>, key: Option<&str>) -> Value {
    let mut body = json!({"v":1,"id":"test","method":method,"params":{}});
    if let Some(upstream) = upstream {
        body["upstreamId"] = json!(upstream);
    }
    if let Some(key) = key {
        body["idempotencyKey"] = json!(key);
    }
    let response = bridge.handle(&serde_json::to_vec(&body).unwrap()).await;
    serde_json::from_slice(&response.encode().unwrap()).unwrap()
}

#[tokio::test]
#[ignore = "requires an isolated user namespace with network-namespace support and BEE_TEST_CLI"]
async fn two_real_members_route_and_keep_idempotency_separate() {
    // SAFETY: geteuid has no arguments and does not access memory.
    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "run in the documented user namespace"
    );
    let bee = PathBuf::from(std::env::var_os("BEE_TEST_CLI").expect("set BEE_TEST_CLI"));
    let mut lab = Lab::new();
    let registry = lab.root.join("registry");
    fs::DirBuilder::new().mode(0o755).create(&registry).unwrap();
    fs::set_permissions(&registry, fs::Permissions::from_mode(0o755)).unwrap();
    let mut nodes = Vec::new();
    let mut networks = Vec::new();
    let mut sockets = Vec::new();
    for (index, name) in ["a", "b"].into_iter().enumerate() {
        let member = lab.root.join(name);
        let network = lab.root.join(format!("net-{name}"));
        let package = lab.root.join(format!("pkg-{name}"));
        fs::DirBuilder::new().mode(0o700).create(&member).unwrap();
        run(
            &bee,
            &[
                "network",
                "create",
                "--name",
                name,
                "--cidr",
                if index == 0 {
                    "10.95.0.0/24"
                } else {
                    "10.96.0.0/24"
                },
                string(&network),
            ],
        );
        let identity = member.join("identity");
        run(&bee, &["identity", "create", string(&identity)]);
        let info: Value = serde_json::from_str(&run(
            &bee,
            &["identity", "show", "--json", string(&identity)],
        ))
        .unwrap();
        run(
            &bee,
            &[
                "network",
                "member",
                "add",
                "--network",
                string(&network),
                "--public",
                info["public"].as_str().unwrap(),
                "--out",
                string(&package),
            ],
        );
        run(
            &bee,
            &[
                "member",
                "join",
                "--package",
                string(&package),
                string(&member),
            ],
        );
        let authority = network.join("authority.identity");
        let admin: Value = serde_json::from_str(&run(
            &bee,
            &["identity", "show", "--json", string(&authority)],
        ))
        .unwrap();
        let pid = lab.start(
            Command::new("unshare")
                .args(["--net", "sleep", "120"])
                .stdout(Stdio::null())
                .stderr(Stdio::null()),
        );
        let ns = PathBuf::from(format!("/proc/{pid}/ns/net"));
        let current = fs::metadata("/proc/self/ns/net").unwrap().ino();
        wait_for("isolated business network namespace", || {
            fs::metadata(&ns).is_ok_and(|metadata| metadata.ino() != current)
        });
        let output = Command::new("nsenter")
            .args([
                "--target",
                &pid.to_string(),
                "--net",
                "ip",
                "link",
                "set",
                "lo",
                "up",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let config = member.join("member.toml");
        let socket = member.join("member.sock");
        let admin_socket = member.join("admin.sock");
        let text = fs::read_to_string(&config).unwrap();
        let mut lines = Vec::new();
        for line in text.lines() {
            if line.starts_with("bind =") {
                lines.push(format!("bind = [\"127.0.0.1:{}\"]", 51820 + index));
            } else if line.starts_with("control_socket =") {
                lines.push(format!("control_socket = \"{}\"\nadmin_socket = \"{}\"\nadmin_public_key = \"{}\"\nadmin_local_operator = true", socket.display(), admin_socket.display(), admin["public"].as_str().unwrap()));
            } else {
                lines.push(line.to_owned());
            }
        }
        fs::write(&config, format!("{}\n", lines.join("\n"))).unwrap();
        let ticket = fs::read(member.join("member.tckt")).unwrap();
        let network_id = hex(&ticket[4..36]);
        let entry = registry.join(format!("{name}.toml"));
        fs::write(&entry, format!("instance = \"{name}\"\nname = \"Network {name}\"\nnetwork = \"{network_id}\"\nmember_config = \"{}\"\nsigner_file = \"{}\"\n", config.display(), authority.display())).unwrap();
        fs::set_permissions(entry, fs::Permissions::from_mode(0o644)).unwrap();
        let log = fs::File::create(member.join("daemon.log")).unwrap();
        let stderr = log.try_clone().unwrap();
        lab.start(
            Command::new("nsenter")
                .args(["--target", &pid.to_string(), "--net"])
                .arg(&bee)
                .args([
                    "member",
                    "run",
                    "--json",
                    "--mode",
                    "userspace",
                    string(&config),
                ])
                .stdout(Stdio::from(log))
                .stderr(Stdio::from(stderr)),
        );
        nodes.push(info["node"].as_str().unwrap().to_owned());
        networks.push(network_id);
        sockets.push(socket);
    }
    for socket in &sockets {
        wait_for("member socket", || socket.exists());
    }
    let bridge = Bridge::new(BridgeConfig::default(), registry.clone());
    for (index, name) in ["a", "b"].into_iter().enumerate() {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut last_response = None;
        let ready = loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(remaining, ask(&bridge, "node.status", Some(name), None))
                .await
            {
                Ok(status) if status["result"]["network_id"] == networks[index] => break true,
                Ok(status) => last_response = Some(status),
                Err(_) => break false,
            }
            if tokio::time::Instant::now() >= deadline {
                break false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        if !ready {
            panic!(
                "member {name} was not ready; last response: {last_response:?}; daemon log: {}",
                fs::read_to_string(lab.root.join(name).join("daemon.log")).unwrap_or_default()
            );
        }
    }
    let listing = ask(&bridge, "apiary.upstreams", None, None).await;
    println!("UPSTREAMS {listing}");
    let upstreams = listing["result"]["upstreams"].as_array().unwrap();
    assert_eq!(upstreams.len(), 2, "{listing}");
    for (index, name) in ["a", "b"].into_iter().enumerate() {
        let item = upstreams.iter().find(|entry| entry["id"] == name).unwrap();
        assert_eq!(item["networkId"], networks[index]);
        assert_eq!(item["status"]["member"], "reachable");
        let status = ask(&bridge, "node.status", Some(name), None).await;
        println!("STATUS {name} {status}");
        assert!(
            status.to_string().contains(&nodes[index]),
            "wrong member: {status}"
        );
        assert_eq!(status["result"]["network_id"], networks[index]);
    }
    assert_ne!(sockets[0], sockets[1]);
    println!("SOCKETS {} {}", sockets[0].display(), sockets[1].display());
    let missing = ask(&bridge, "node.status", Some("missing"), None).await;
    println!("UNKNOWN {missing}");
    assert_eq!(missing["error"]["code"], "NOT_FOUND");
    assert_eq!(
        ask(&bridge, "node.status", None, None).await["error"]["code"],
        "INVALID_ARGUMENT"
    );
    let entry_a = registry.join("a.toml");
    let entry_b = registry.join("b.toml");
    let original_a = fs::read_to_string(&entry_a).unwrap();
    let original_b = fs::read_to_string(&entry_b).unwrap();
    fs::write(&entry_a, format!("{original_a}enabled = false\n")).unwrap();
    fs::write(&entry_b, format!("{original_b}enabled = false\n")).unwrap();
    let disabled = ask(&bridge, "apiary.upstreams", None, None).await;
    let entries = disabled["result"]["upstreams"].as_array().unwrap();
    assert_eq!(entries.len(), 2, "{disabled}");
    assert!(
        entries.iter().all(|entry| entry["enabled"] == false),
        "{disabled}"
    );
    println!("ALL_DISABLED {disabled}");
    fs::write(&entry_a, &original_a).unwrap();
    fs::write(&entry_b, &original_b).unwrap();
    let invalid = registry.join("bad.toml");
    fs::write(&invalid, "invalid = [").unwrap();
    fs::set_permissions(&invalid, fs::Permissions::from_mode(0o644)).unwrap();
    let mixed = ask(&bridge, "apiary.upstreams", None, None).await;
    assert_eq!(
        mixed["result"]["upstreams"].as_array().unwrap().len(),
        2,
        "{mixed}"
    );
    assert_eq!(mixed["result"]["errors"][0]["instance"], "bad", "{mixed}");
    println!("MIXED_REGISTRY {mixed}");
    fs::remove_file(invalid).unwrap();
    let fifo = lab.root.join("signer.fifo");
    let c_fifo = std::ffi::CString::new(string(&fifo)).unwrap();
    // SAFETY: the NUL-terminated path is inside the test-owned directory.
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
    let authority = lab.root.join("net-a/authority.identity");
    fs::write(
        &entry_a,
        original_a.replace(string(&authority), string(&fifo)),
    )
    .unwrap();
    let (send, receive) = std::sync::mpsc::channel();
    let registry_copy = registry.clone();
    let worker = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let bridge = Bridge::new(BridgeConfig::default(), registry_copy);
        let result = runtime.block_on(ask(&bridge, "apiary.upstreams", None, None));
        send.send(result).unwrap();
    });
    let fifo_result = receive
        .recv_timeout(Duration::from_secs(4))
        .expect("FIFO signer must not block enumeration");
    worker.join().unwrap();
    let entry = fifo_result["result"]["upstreams"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == "a")
        .unwrap();
    assert_eq!(entry["signerError"], "type", "{fifo_result}");
    println!("FIFO_SIGNER {fifo_result}");
    fs::write(&entry_a, original_a).unwrap();
    // Keep A's ticket and registry identity but point its config at B's live socket.
    let config = lab.root.join("a/member.toml");
    let original = fs::read_to_string(&config).unwrap();
    let misrouted = original.replace(string(&sockets[0]), string(&sockets[1]));
    assert_ne!(original, misrouted);
    fs::write(&config, misrouted).unwrap();
    let refused = ask(&bridge, "node.status", Some("a"), None).await;
    println!("MISMATCH {refused}");
    assert_eq!(refused["error"]["code"], "UNAUTHENTICATED", "{refused}");
    let health = ask(&bridge, "apiary.health", Some("a"), None).await;
    println!("MISMATCH_HEALTH {health}");
    assert_eq!(
        health["result"]["bee"]["member_reachable"], false,
        "{health}"
    );
    assert!(
        health["result"]["bee"]["member_error"]
            .as_str()
            .unwrap()
            .contains("does not match")
    );
    let listing = ask(&bridge, "apiary.upstreams", None, None).await;
    let item = listing["result"]["upstreams"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == "a")
        .unwrap();
    assert_eq!(item["status"]["member"], "unreachable", "{listing}");
    assert!(
        item["memberError"]
            .as_str()
            .unwrap()
            .contains("does not match")
    );
    fs::write(&config, original).unwrap();
    let key = "0123456789abcdef0123456789abcdef";
    for name in ["a", "b"] {
        let stopped = ask(&bridge, "node.stop", Some(name), Some(key)).await;
        println!("SAME_KEY {name} {stopped}");
        assert!(
            stopped.get("result").is_some(),
            "same idempotency key must work for {name}: {stopped}"
        );
    }
}
