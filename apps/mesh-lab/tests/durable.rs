//! Two independently running processes, real clocks/UDP, and actual SIGKILL/re-exec.
#![cfg(target_os = "linux")]
use mesh_core::{
    identity::Identity,
    membership::{Ticket, TicketClaims},
};
use mesh_lab::{Limits, NetScope, Node, enrollment::Config};
use mesh_path::manager::FlowKey;
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
fn wall() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn emit(value: Value) {
    println!("M5_ACTOR {value}");
    std::io::stdout().flush().unwrap();
}
fn ticket(dir: &Path, role: &str) -> Ticket {
    Ticket::decode(&fs::read(dir.join(format!("{role}.ticket"))).unwrap()).unwrap()
}
fn command_line(reader: &mut impl BufRead) -> Option<String> {
    let mut line = String::new();
    let read = std::io::Read::take(reader, 4097)
        .read_line(&mut line)
        .unwrap();
    if read == 0 {
        return None;
    }
    assert!(
        read <= 4096 && line.ends_with('\n'),
        "bounded actor command/output required"
    );
    Some(line)
}
// An entry point for owned subprocesses; its ordinary invocation only checks the public gates.
#[test]
fn durable_process_actor() {
    let Ok(role) = std::env::var("MESH_DURABLE_CHILD") else {
        const {
            assert!(
                !mesh_lab::PUBLIC_DEPLOYMENT_ALLOWED
                    && !mesh_lab::CONTROLLED_PUBLIC_RELAY_TEST_ALLOWED
            )
        };
        return;
    };
    let dir = PathBuf::from(std::env::var_os("MESH_DURABLE_DIR").unwrap());
    let start = Instant::now();
    let peer_role = if role == "a" { "b" } else { "a" };
    let own = ticket(&dir, &role);
    let other = ticket(&dir, peer_role);
    let peer = mesh_core::identity::node_id(&other.claims.subject);
    let root: [u8; 32] = fs::read(dir.join("root.pub")).unwrap().try_into().unwrap();
    let identity = mesh_lab::identity::load(&dir.join(format!("{role}.id"))).unwrap();
    let mut n = Node::bind_member(
        identity,
        Config {
            ticket: own,
            authorities: vec![root],
            sequence_file: dir.join(format!("{role}.sequence")),
        },
        &[std::env::var("MESH_DURABLE_BIND")
            .unwrap_or_else(|_| "127.0.0.1:0".into())
            .parse()
            .unwrap()],
        NetScope::LoopbackLab,
        Limits::default(),
        wall(),
        0,
    )
    .unwrap();
    if role == "b" {
        n.add_bootstrap(
            other,
            vec![
                std::env::var("MESH_DURABLE_BOOTSTRAP")
                    .unwrap()
                    .parse()
                    .unwrap(),
            ],
            wall(),
            0,
        )
        .unwrap();
        n.connect_mesh(peer).unwrap();
    }
    n.poll(wall(), 0).unwrap();
    let sequence = n.next_record_sequence().unwrap();
    emit(
        json!({"event":"ready","pid":std::process::id(),"id":n.id(),"address":n.addresses().unwrap()[0].to_string(),"sequence":sequence}),
    );
    let (tx, rx) = mpsc::sync_channel(8);
    std::thread::spawn(move || {
        let mut reader = BufReader::new(std::io::stdin());
        while let Some(line) = command_line(&mut reader) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut send = false;
    let mut await_epoch = None;
    let mut attempt = None;
    while start.elapsed() < Duration::from_secs(90) {
        let now = start.elapsed().as_millis() as u64;
        n.poll(wall(), now).unwrap();
        while let Ok(cmd) = rx.try_recv() {
            match cmd.trim() {
                "send" => send = true,
                "recover" => {
                    await_epoch = n.session_epoch(peer);
                    send = true;
                }
                "revoke" => {
                    n.publish_member_ticket(ticket(&dir, "revocation"), wall(), now)
                        .unwrap();
                    emit(json!({"event":"revoked"}));
                }
                "floor" => {
                    let rejected = matches!(
                        n.admit_member_ticket(ticket(&dir, "b"), wall(), now),
                        Err(mesh_core::Error::Invalid("STALE_REVISION"))
                    );
                    emit(
                        json!({"event":"floor","stale_rejected":rejected,"sessions":n.session_count(),"hops":n.resources().hop_epochs}),
                    );
                }
                "attempt" => attempt = Some(now + 1500),
                "stop" => return,
                _ => panic!("unknown owned actor command"),
            }
        }
        if send
            && !n.mesh_paths(peer, now).is_empty()
            && await_epoch.is_none_or(|old| n.session_epoch(peer) != Some(old))
        {
            let mut packet = vec![0; 24];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&24u16.to_be_bytes());
            let flow = FlowKey {
                source: "10.0.0.1".parse().unwrap(),
                destination: "10.0.0.2".parse().unwrap(),
                source_port: 42,
                destination_port: 80,
                protocol: 17,
            };
            match n.send_mesh(peer, flow, &packet, 8, now) {
                Ok(selected) => {
                    emit(json!({"event":"sent","epoch":selected.epoch}));
                    send = false;
                }
                // These readiness errors precede encryption; this is the application's next attempt.
                Err(mesh_core::Error::Invalid("NO_VALIDATED_PATH" | "SESSION_NOT_READY")) => {}
                Err(error) => panic!("business send failed: {error}"),
            }
        }
        while let Some(received) = n.receive_ip() {
            emit(json!({"event":"received","epoch":received.epoch,"peer":received.peer}));
        }
        if attempt.is_some_and(|until| now >= until) {
            emit(
                json!({"event":"attempt","sessions":n.session_count(),"hops":n.resources().hop_epochs}),
            );
            attempt = None;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    panic!("owned process deadline exceeded");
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
        .env("MESH_DURABLE_CHILD", role)
        .env("MESH_DURABLE_DIR", dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
        if let Some(addr) = bootstrap {
            cmd.env("MESH_DURABLE_BOOTSTRAP", addr);
        }
        if role == "a"
            && let Ok(addr) = fs::read_to_string(dir.join("a.bind"))
        {
            cmd.env("MESH_DURABLE_BIND", addr.trim());
        }
        let mut child = cmd.spawn().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::sync_channel(16);
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            while let Some(line) = command_line(&mut reader) {
                if let Some((_, text)) = line.split_once("M5_ACTOR ") {
                    let value = serde_json::from_str(text).unwrap();
                    if tx.send(value).is_err() {
                        break;
                    }
                }
            }
        });
        Self { child, lines: rx }
    }
    fn next(&mut self, event: &str) -> Value {
        let end = Instant::now() + Duration::from_secs(18);
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let value = self
                .lines
                .recv_timeout(left)
                .expect("bounded actor event deadline");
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
        "bee-m5-process-{}-{:x}",
        std::process::id(),
        u64::from_be_bytes(mesh_core::random().unwrap())
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let temp = Temp(dir);
    let dir = &temp.0;
    let root = Identity::generate().unwrap();
    fs::write(dir.join("root.pub"), root.public()).unwrap();
    let now = wall();
    for role in ["a", "b"] {
        let identity = mesh_lab::identity::create(&dir.join(format!("{role}.id"))).unwrap();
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
        "M5_DURABLE_EVIDENCE {}",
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
        "M5_RECEIVER_RECOVERY {}",
        json!({"status":"PASS","fault":"SIGKILL_receiver_then_reexec_same_known_endpoint",
        "surviving_sender":true,"manual_mark_down":false,"manual_neighbor_or_path_calls":false,"recovery_ms":recovery.elapsed().as_millis(),
        "old_pid":ready["pid"],"new_pid":restarted["pid"],"epoch_changed":true,"scope":"loopback UDP processes, not NAT/relay/physical Gate"})
    );
}
