//! Independently running processes, real clocks/UDP and durable identity recovery.
#![cfg(target_os = "linux")]
use bee_core::{
    identity::Identity,
    membership::{Ticket, TicketClaims},
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};
#[path = "support/actor.rs"]
mod actor;
use actor::{actor_probe, command_line, ticket, wall};
#[test]
fn durable_process_actor() {
    actor::run()
}

struct Actor {
    child: Child,
    lines: mpsc::Receiver<Value>,
}
impl Actor {
    fn spawn(dir: &Path, role: &str, bootstrap: Option<&str>) -> Self {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "--exact",
            "durable_process_actor",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("BEE_TEST_DURABLE_CHILD", role)
        .env("BEE_TEST_DURABLE_DIR", dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
        if let Some(addr) = bootstrap {
            cmd.env("BEE_TEST_DURABLE_BOOTSTRAP", addr);
        }
        if role == "a"
            && let Ok(addr) = fs::read_to_string(dir.join("a.bind"))
        {
            cmd.env("BEE_TEST_DURABLE_BIND", addr.trim());
        }
        Self::launch(cmd)
    }
    fn launch(mut cmd: Command) -> Self {
        let mut child = cmd.spawn().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::sync_channel(16);
        std::thread::spawn(move || Self::relay(BufReader::new(stdout), tx));
        Self { child, lines: rx }
    }
    // One reader per child: events go to the bounded channel, test-only traces bypass it.
    fn relay(mut reader: impl BufRead, tx: mpsc::SyncSender<Value>) {
        while let Some(line) = command_line(&mut reader) {
            if let Some((_, text)) = line.split_once("DURABLE_ACTOR ") {
                let value = serde_json::from_str(text).unwrap();
                if tx.send(value).is_err() {
                    break;
                }
            } else if let Some((_, text)) = line.split_once(actor::TRACE_PREFIX) {
                // Trace output must not fill a Relay's unread event channel.
                eprint!("{}{text}", actor::TRACE_PREFIX);
            }
        }
    }
    fn spawn_nat(
        dir: &Path,
        role: &str,
        bind: &str,
        seeds: &[(String, String)],
        namespace: Option<&Path>,
    ) -> Self {
        let mut cmd = if let Some(ns) = namespace {
            let mut c = Command::new("nsenter");
            c.arg(format!("--net={}", ns.display()));
            c.arg("--");
            c
        } else {
            let mut c = Command::new("unshare");
            c.args(["--net", "--"]);
            c
        };
        cmd.arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "durable_process_actor",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("BEE_TEST_DURABLE_CHILD", role)
            .env("BEE_TEST_DURABLE_DIR", dir)
            .env("BEE_TEST_DURABLE_BIND", bind)
            .env("BEE_TEST_PRIVATE_CELL", "1")
            .env(
                "BEE_TEST_BOOTSTRAPS",
                serde_json::to_string(seeds).unwrap(),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        #[cfg(debug_assertions)]
        cmd.env("BEE_TEST_NAT_DIAGNOSTICS", "1");
        if namespace.is_none() {
            cmd.env("BEE_TEST_NETNS_PENDING", "1");
        }
        Self::launch(cmd)
    }
    fn next(&mut self, event: &str) -> Value {
        let end = Instant::now() + Duration::from_secs(18);
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let value = match self.lines.recv_timeout(left) {
                Ok(value) => value,
                Err(error) => {
                    self.send("status");
                    let diagnostic = self.lines.recv_timeout(Duration::from_secs(2));
                    panic!(
                        "actor {} waiting for {event}: {error}; diagnostic={diagnostic:?}",
                        self.child.id()
                    );
                }
            };
            if value["event"] == event {
                return value;
            }
        }
    }
    fn send(&mut self, command: &str) {
        writeln!(self.child.stdin.as_mut().unwrap(), "{command}").unwrap();
    }
    fn crash(&mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }
}
impl Drop for Actor {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn fixture() -> (Temp, Identity) {
    use std::os::unix::fs::DirBuilderExt;
    let dir = std::env::temp_dir().join(format!(
        "bee-process-{}-{:x}",
        std::process::id(),
        u64::from_be_bytes(bee_core::random().unwrap())
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let temp = Temp(dir);
    let dir = &temp.0;
    let root = Identity::generate().unwrap();
    fs::write(dir.join("root.pub"), root.public()).unwrap();
    let now = wall();
    for role in ["a", "b"] {
        let identity = bee_node::identity::create(&dir.join(format!("{role}.id"))).unwrap();
        let t = Ticket::sign(
            TicketClaims {
                network: [7; 32],
                subject: identity.public(),
                revision: 1,
                not_before: now,
                expires: now + 120,
                relay: true,
                data: true,
                revoked: false,
            },
            &root,
        )
        .unwrap();
        fs::write(dir.join(format!("{role}.ticket")), t.encode().unwrap()).unwrap();
    }
    (temp, root)
}

#[test]
fn nat_diagnostics_require_opt_in_and_debug_assertions() {
    let (temp, _) = fixture();
    for opt_in in [false, true] {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "durable_process_actor", "--nocapture"])
            .env_clear()
            .env("BEE_TEST_DURABLE_CHILD", "a")
            .env("BEE_TEST_DURABLE_DIR", &temp.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        if opt_in {
            command.env("BEE_TEST_NAT_DIAGNOSTICS", "1");
        }
        let mut child = command.spawn().unwrap();
        writeln!(child.stdin.take().unwrap(), "stop").unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.contains("\"event\":\"ready\""), "{stdout}");
        assert_eq!(
            stdout.contains(actor::TRACE_PREFIX),
            opt_in && cfg!(debug_assertions),
            "{stdout}"
        );
    }
}
#[test]
fn actual_process_restart_preserves_identity_sequences_and_receiver_revocation_floors() {
    let (temp, root) = fixture();
    let dir = &temp.0;
    let mut receiver = Actor::spawn(dir, "a", None);
    let receiver_ready = receiver.next("ready");
    let addr = receiver_ready["address"].as_str().unwrap();
    let mut sender = Actor::spawn(dir, "b", Some(addr));
    let first = sender.next("ready");
    sender.send("send");
    let initial = sender.next("sent");
    let delivered = receiver.next("received");
    assert_eq!(initial["epoch"], delivered["epoch"]);
    let mut rounds = Vec::new();
    let mut previous = first;
    let mut previous_epoch = initial["epoch"].clone();
    for round in 0..10 {
        let recovery = Instant::now();
        sender.crash();
        let mut restarted = Actor::spawn(dir, "b", Some(addr));
        let current_ready = restarted.next("ready");
        assert_eq!(previous["id"], current_ready["id"]);
        assert_ne!(previous["pid"], current_ready["pid"]);
        assert!(current_ready["sequence"].as_u64() > previous["sequence"].as_u64());
        restarted.send("send");
        let current = restarted.next("sent");
        let delivered = receiver.next("received");
        assert_ne!(previous_epoch, current["epoch"]);
        assert_eq!(current["epoch"], delivered["epoch"]);
        rounds.push(json!({"round":round,"old_pid":previous["pid"],"new_pid":current_ready["pid"],
            "old_sequence":previous["sequence"],"new_sequence":current_ready["sequence"],
            "epoch_changed":previous_epoch!=current["epoch"],"delivered":true,"recovery_ms":recovery.elapsed().as_millis()}));
        previous = current_ready;
        previous_epoch = current["epoch"].clone();
        sender = restarted;
    }
    sender.crash();
    let mut revoked = ticket(dir, "b").claims;
    revoked.revision = 2;
    revoked.revoked = true;
    revoked.relay = false;
    revoked.data = false;
    fs::write(
        dir.join("revocation.ticket"),
        Ticket::sign(revoked, &root).unwrap().encode().unwrap(),
    )
    .unwrap();
    receiver.send("revoke");
    receiver.next("revoked");
    receiver.crash();
    let mut receiver2 = Actor::spawn(dir, "a", None);
    let ready = receiver2.next("ready");
    receiver2.send("floor");
    let floor = receiver2.next("floor");
    assert_eq!(floor["stale_rejected"], true);
    assert_eq!(floor["sessions"], 0);
    assert_eq!(floor["hops"], 0);
    let mut stale = Actor::spawn(dir, "b", Some(ready["address"].as_str().unwrap()));
    stale.next("ready");
    stale.send("attempt");
    let denied = stale.next("attempt");
    assert_eq!(denied["sessions"], 0);
    assert_eq!(denied["hops"], 0);
    receiver2.send("floor");
    assert_eq!(receiver2.next("floor")["stale_rejected"], true);
    assert_eq!(rounds.len(), 10);
    println!(
        "DURABLE_EVIDENCE {}",
        json!({"status":"PASS","scope":"two real processes over loopback UDP; not NAT/relay/physical-host acceptance",
        "fault":"SIGKILL_sender_then_reexec_same_identity_and_journal","rounds":rounds,"real_clock":true,
        "receiver_pid_before":receiver_ready["pid"],"receiver_pid_after":ready["pid"],"revocation_survived_receiver_restart":true,
        "old_ticket_network_join_rejected":true,"public_deployment_allowed":false,"controlled_public_relay_test_allowed":false})
    );
    // Every owned child is killed/reaped before Temp removes any identity/journal files.
}

#[test]
fn surviving_sender_recovers_automatically_when_the_receiver_reexecutes_on_its_known_endpoint() {
    let (temp, _root) = fixture();
    let dir = &temp.0;
    let mut receiver = Actor::spawn(dir, "a", None);
    let ready = receiver.next("ready");
    let address = ready["address"].as_str().unwrap();
    fs::write(dir.join("a.bind"), address).unwrap();
    let mut sender = Actor::spawn(dir, "b", Some(address));
    sender.next("ready");
    sender.send("send");
    let prior = sender.next("sent");
    receiver.next("received");
    let recovery = Instant::now();
    receiver.crash();
    let mut receiver2 = Actor::spawn(dir, "a", None);
    let restarted = receiver2.next("ready");
    assert_eq!(ready["address"], restarted["address"]);
    sender.send("recover");
    let current = sender.next("sent");
    let received = receiver2.next("received");
    assert_ne!(prior["epoch"], current["epoch"]);
    assert_eq!(current["epoch"], received["epoch"]);
    println!(
        "RECEIVER_RECOVERY {}",
        json!({"status":"PASS","fault":"SIGKILL_receiver_then_reexec_same_known_endpoint",
        "surviving_sender":true,"manual_mark_down":false,"manual_neighbor_or_path_calls":false,"recovery_ms":recovery.elapsed().as_millis(),
        "old_pid":ready["pid"],"new_pid":restarted["pid"],"epoch_changed":true,"scope":"loopback UDP processes, not NAT/relay/physical Gate"})
    );
}

#[test]
fn diagnostic_trace_lines_never_occupy_the_bounded_event_channel() {
    let mut input = String::new();
    for index in 0..20 {
        // The first line may follow libtest's unterminated test-name prefix.
        input.push_str(&format!("test actor ... NAT_TRACE {{\"index\":{index}}}\n"));
    }
    input.push_str("DURABLE_ACTOR {\"event\":\"sent\"}\n");
    let (tx, rx) = mpsc::sync_channel(16);
    let relay = std::thread::spawn(move || Actor::relay(std::io::Cursor::new(input), tx));
    let received = rx.recv_timeout(Duration::from_secs(2));
    drop(rx);
    relay.join().unwrap();
    let value = received.expect("trace lines must not fill the 16-slot event channel");
    assert_eq!(value["event"], "sent");
}

fn tool(program: &str, args: &[&str]) -> String {
    let output = Command::new(program).args(args).output().unwrap();
    assert!(
        output.status.success(),
        "owned network command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}
struct NatPeer {
    actor: Actor,
    namespace: fs::File,
    role: String,
    bind: String,
    seeds: Vec<(String, String)>,
}
impl NatPeer {
    fn path(&self) -> PathBuf {
        use std::os::fd::AsRawFd;
        PathBuf::from(format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            self.namespace.as_raw_fd()
        ))
    }
    fn create(
        dir: &Path,
        role: &str,
        address: &str,
        gateway: &str,
        seeds: Vec<(String, String)>,
    ) -> Self {
        let bind = format!("{address}:47777");
        let mut actor = Actor::spawn_nat(dir, role, &bind, &seeds, None);
        let event = actor.next("namespace");
        assert_eq!(event["pid"], actor.child.id());
        let namespace = fs::File::open(format!("/proc/{}/ns/net", actor.child.id())).unwrap();
        let mut peer = Self {
            actor,
            namespace,
            role: role.into(),
            bind,
            seeds,
        };
        let ns = peer.path();
        let ns = ns.to_str().unwrap();
        let parent = format!("p_{role}");
        let child = format!("v_{role}");
        let pid = peer.actor.child.id().to_string();
        tool(
            "ip",
            &[
                "link", "add", &parent, "type", "veth", "peer", "name", &child,
            ],
        );
        tool(
            "ip",
            &["addr", "add", &format!("{gateway}/24"), "dev", &parent],
        );
        tool("ip", &["link", "set", &parent, "up"]);
        tool("ip", &["link", "set", &child, "netns", &pid]);
        for args in [
            vec!["link", "set", "lo", "up"],
            vec!["link", "set", &child, "name", "eth0"],
            vec!["link", "set", "eth0", "up"],
            vec!["addr", "add", &format!("{address}/24"), "dev", "eth0"],
            vec!["route", "add", "default", "via", gateway],
        ] {
            let mut command = Command::new("nsenter");
            let output = command
                .arg(format!("--net={ns}"))
                .args(["--", "ip"])
                .args(args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "owned peer setup: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        peer.actor.send("network_ready");
        peer.actor.next("ready");
        peer
    }
    fn restart(&mut self, dir: &Path) -> Value {
        self.actor = Actor::spawn_nat(dir, &self.role, &self.bind, &self.seeds, Some(&self.path()));
        self.actor.next("ready")
    }
}
fn nft_counter(value: &Value, name: &str) -> u64 {
    value["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.get("rule"))
        .filter(|r| r["comment"] == name)
        .flat_map(|r| r["expr"].as_array().unwrap())
        .filter_map(|e| e.get("counter"))
        .map(|c| c["packets"].as_u64().unwrap())
        .sum()
}
#[test]
#[ignore = "requires an explicitly owned user/network namespace with ip/nft/nsenter"]
fn owned_nat_relays_recover_ten_real_process_faults_without_manual_overlay_routes() {
    assert_eq!(
        std::env::var("BEE_TEST_NAT_CELL").as_deref(),
        Ok("1"),
        "run only in the owned namespace wrapper"
    );
    let map = fs::read_to_string("/proc/self/uid_map").unwrap();
    let mapping: Vec<_> = map.split_whitespace().collect();
    assert_eq!(mapping.len(), 3);
    assert_eq!(mapping[0], "0");
    assert_eq!(mapping[2], "1", "host user namespace is forbidden");
    tool("ip", &["link", "set", "lo", "up"]);
    fs::write("/proc/sys/net/ipv4/ip_forward", "1").unwrap();
    let (temp, root) = fixture();
    let dir = &temp.0;
    let now = wall();
    for role in ["r1", "r2"] {
        let identity = bee_node::identity::create(&dir.join(format!("{role}.id"))).unwrap();
        let grant = Ticket::sign(
            TicketClaims {
                network: [7; 32],
                subject: identity.public(),
                revision: 1,
                not_before: now,
                expires: now + 3600,
                relay: true,
                data: false,
                revoked: false,
            },
            &root,
        )
        .unwrap();
        fs::write(dir.join(format!("{role}.ticket")), grant.encode().unwrap()).unwrap();
    }
    // This long, owned cell needs fresh valid endpoint grants, not the short two-process window.
    for role in ["a", "b"] {
        let mut claims = ticket(dir, role).claims;
        claims.expires = now + 3600;
        fs::write(
            dir.join(format!("{role}.ticket")),
            Ticket::sign(claims, &root).unwrap().encode().unwrap(),
        )
        .unwrap();
    }
    let mut r1 = NatPeer::create(dir, "r1", "10.200.1.2", "10.200.1.1", vec![]);
    let mut r2 = NatPeer::create(dir, "r2", "10.200.2.2", "10.200.2.1", vec![]);
    let seeds = vec![
        ("r1".to_string(), "10.200.1.2:47777".to_string()),
        ("r2".to_string(), "10.200.2.2:47777".to_string()),
    ];
    let mut nft = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    nft.stdin
        .take()
        .unwrap()
        .write_all(
            br#"table ip owned_nat {
 chain forward { type filter hook forward priority filter; policy accept;
  iifname "p_a" oifname "p_b" counter drop comment "direct_a_b"
  iifname "p_b" oifname "p_a" counter drop comment "direct_b_a"
 }
 chain srcnat { type nat hook postrouting priority srcnat; policy accept;
  ip saddr 10.210.1.2 oifname { "p_r1", "p_r2" } counter masquerade comment "nat_a"
  ip saddr 10.210.2.2 oifname { "p_r1", "p_r2" } counter masquerade comment "nat_b"
 }
}
"#,
        )
        .unwrap();
    let output = nft.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "owned nft setup: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut receiver = NatPeer::create(dir, "a", "10.210.1.2", "10.210.1.1", seeds.clone());
    let mut sender = NatPeer::create(dir, "b", "10.210.2.2", "10.210.2.1", seeds);
    eprintln!("NAT_PHASE initial_two_paths");
    sender.actor.send("send_two");
    let mut sent = sender.actor.next("sent");
    let received = receiver.actor.next("received");
    assert_eq!(sent["epoch"], received["epoch"]);
    let epoch = sent["epoch"].clone();
    let r1_id = bee_core::identity::node_id(&ticket(dir, "r1").claims.subject);
    let r2_id = bee_core::identity::node_id(&ticket(dir, "r2").claims.subject);
    let mut rounds = Vec::new();
    for round in 0..10 {
        eprintln!("NAT_PHASE round={round} fault");
        assert_eq!(sent["paths"], 2);
        let first = sent["next_hop"].clone();
        let failed = if first == json!(r1_id) {
            &mut r1
        } else {
            assert_eq!(first, json!(r2_id));
            &mut r2
        };
        let old_pid = failed.actor.child.id();
        let fault = Instant::now();
        failed.actor.crash();
        sender.actor.send("send_after_loss");
        let backup = sender.actor.next("sent");
        let received = receiver.actor.next("received");
        assert_ne!(backup["next_hop"], first);
        assert_eq!(backup["epoch"], epoch);
        assert_eq!(received["epoch"], epoch);
        let failover_ms = fault.elapsed().as_millis();
        let restore = Instant::now();
        eprintln!("NAT_PHASE round={round} restore");
        let restarted = failed.restart(dir);
        assert_ne!(restarted["pid"], old_pid);
        sender.actor.send("send_two");
        sent = sender.actor.next("sent");
        assert_eq!(receiver.actor.next("received")["epoch"], epoch);
        assert_eq!(sent["epoch"], epoch);
        r1.actor.send("status");
        r2.actor.send("status");
        let status1 = r1.actor.next("status");
        let status2 = r2.actor.next("status");
        assert_eq!(status1["sessions"], 0);
        assert_eq!(status2["sessions"], 0);
        eprintln!("NAT_PHASE round={round} complete");
        rounds.push(json!({"round":round,"failed_role":failed_role(&first,&r1_id),"old_pid":old_pid,"new_pid":restarted["pid"],
            "failover_ms":failover_ms,"restore_spare_ms":restore.elapsed().as_millis(),"standby_ready_before_fault":true,"epoch_unchanged":true,"delivered":true,"relay_business_sessions":[0,0]}));
    }
    let rules: Value =
        serde_json::from_str(&tool("nft", &["-j", "list", "table", "ip", "owned_nat"])).unwrap();
    let nat_a = nft_counter(&rules, "nat_a");
    let nat_b = nft_counter(&rules, "nat_b");
    let direct = nft_counter(&rules, "direct_a_b") + nft_counter(&rules, "direct_b_a");
    assert!(nat_a > 0 && nat_b > 0, "kernel SNAT must actually execute");
    assert!(
        direct > 0,
        "the disallowed direct candidates must reach the owned firewall"
    );
    println!(
        "NAT_RELAY_EVIDENCE {}",
        json!({"status":"PASS","real_clock":true,"real_processes":4,"separate_network_namespaces":4,
        "kernel_nat":true,"nat_packets":{"a":nat_a,"b":nat_b},"direct_blocked_packets":direct,"rounds":rounds,
        "manual_overlay_trust_routes_paths_labels":false,"physical_hosts_tested":false,"address_family":"ipv4",
        "public_deployment_allowed":false,"controlled_public_relay_test_allowed":false})
    );
}
fn failed_role(first: &Value, r1: &[u8; 32]) -> &'static str {
    if first == &json!(r1) { "r1" } else { "r2" }
}

#[test]
fn public_probe_numbers_correlate_actual_actor_delivery_without_logging_payload() {
    let (temp, _root) = fixture();
    let mut receiver = Actor::spawn(&temp.0, "a", None);
    let ready = receiver.next("ready");
    let mut sender = Actor::spawn(&temp.0, "b", Some(ready["address"].as_str().unwrap()));
    sender.next("ready");
    let mut epoch = None;
    for probe in 1..=2 {
        sender.send("send");
        let sent = sender.next("sent");
        let got = receiver.next("received");
        assert_eq!(sent["probe"], probe);
        assert_eq!(got["probe"], probe);
        assert_eq!(
            got["ingress"],
            json!(bee_core::identity::node_id(
                &ticket(&temp.0, "b").claims.subject
            ))
        );

        assert_eq!(sent["epoch"], got["epoch"]);
        if let Some(prior) = epoch {
            assert_eq!(sent["epoch"], prior);
        }
        epoch = Some(sent["epoch"].clone());
    }
    assert!(actor_probe(&[0; 24]).is_none());
}
