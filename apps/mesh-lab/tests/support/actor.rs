//! Shared test-only real-process Actor; the library's cfg(test) callback may emit adversarial public CONTROL objects.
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
    sync::mpsc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
#[path = "business.rs"]
mod business;

pub(super) fn wall() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
pub(super) fn emit(value: Value) {
    println!("M5_ACTOR {value}");
    std::io::stdout().flush().unwrap();
}
pub(super) fn ticket(dir: &Path, role: &str) -> Ticket {
    Ticket::decode(&fs::read(dir.join(format!("{role}.ticket"))).unwrap()).unwrap()
}
pub(super) fn actor_probe(packet: &[u8]) -> Option<u32> {
    if packet.len() != 24
        || packet[0] != 0x45
        || packet[1] != 0
        || packet[2..4] != 24u16.to_be_bytes()
        || packet[4..20].iter().any(|byte| *byte != 0)
    {
        return None;
    }
    let value = u32::from_be_bytes(packet[20..24].try_into().ok()?);
    (value > 0).then_some(value)
}
pub(super) fn command_line(reader: &mut impl BufRead) -> Option<String> {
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
pub(super) fn create_cross_host_fixture(dir: &Path) -> Identity {
    use std::os::unix::fs::DirBuilderExt;
    // Explicit local setup only: never replace existing identity or state directories.
    fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    let authority = Identity::generate().unwrap();
    let network = mesh_core::identity::network_id(&authority.public());
    fs::write(dir.join("root.pub"), authority.public()).unwrap();
    let now = wall();
    let mut roles = serde_json::Map::new();
    for role in ["a", "r1", "b"] {
        let identity = mesh_lab::identity::create(&dir.join(format!("{role}.id"))).unwrap();
        let claims = TicketClaims {
            network,
            subject: identity.public(),
            revision: 1,
            not_before: now,
            expires: now + 3600,
            relay: role == "r1",
            data: role != "r1",
            revoked: false,
        };
        fs::write(
            dir.join(format!("{role}.ticket")),
            Ticket::sign(claims.clone(), &authority)
                .unwrap()
                .encode()
                .unwrap(),
        )
        .unwrap();
        roles.insert(role.into(), json!(identity.id()));
        if role == "r1" {
            let mut revoked = claims.clone();
            revoked.revision = 2;
            revoked.revoked = true;
            revoked.relay = false;
            revoked.data = false;
            fs::write(
                dir.join("r1.revoked.ticket"),
                Ticket::sign(revoked, &authority).unwrap().encode().unwrap(),
            )
            .unwrap();
        }
        if role == "b" {
            let mut revoked = claims;
            revoked.revision = 2;
            revoked.revoked = true;
            revoked.relay = false;
            revoked.data = false;
            fs::write(
                dir.join("revocation.ticket"),
                Ticket::sign(revoked, &authority).unwrap().encode().unwrap(),
            )
            .unwrap();
        }
    }
    emit(
        json!({"event":"fixture_ready","network":network,"roles":roles,
        "public_deployment_allowed":false,"controlled_public_relay_test_allowed":false}),
    );
    authority
}

// An entry point for owned subprocesses; its ordinary invocation only checks the public gates.
pub(super) fn run(hook: fn(&mut Node, &Path, &str, &str, u64, u64) -> bool) {
    if let Some(dir) = std::env::var_os("MESH_M5_FIXTURE_DIR") {
        create_cross_host_fixture(Path::new(&dir));
        return;
    }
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
    if std::env::var_os("MESH_M5_NETNS_PENDING").is_some() {
        emit(json!({"event":"namespace","pid":std::process::id()}));
        let mut input = BufReader::new(std::io::stdin());
        assert_eq!(command_line(&mut input).unwrap().trim(), "network_ready");
    }
    let start = Instant::now();
    let physical = std::env::var("MESH_M5_PHYSICAL_TEST").as_deref() == Ok("1");
    let mut bridge = if physical && role != "r1" {
        Some(business::Bridge::open(&role).unwrap())
    } else {
        None
    };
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
        if std::env::var_os("MESH_M5_PRIVATE_CELL").is_some() {
            NetScope::IsolatedLab
        } else {
            NetScope::LoopbackLab
        },
        Limits::default(),
        wall(),
        0,
    )
    .unwrap();
    if let Ok(config) = std::env::var("MESH_M5_BOOTSTRAPS") {
        let seeds: Vec<(String, String)> = serde_json::from_str(&config).unwrap();
        for (seed, address) in seeds {
            match n.add_bootstrap(
                ticket(&dir, &seed),
                vec![address.parse().unwrap()],
                wall(),
                0,
            ) {
                Ok(_) => {}
                Err(mesh_core::Error::Invalid(
                    code @ ("STALE_REVISION" | "LOCAL_MEMBER_REVOKED"),
                )) if physical => {
                    emit(json!({"event":"bootstrap_rejected","role":seed,"code":code}));
                }
                Err(error) => panic!("bootstrap failed: {error}"),
            }
        }
    } else if role == "b" {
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
    }
    if role == "b" || (physical && role == "a") {
        n.connect_mesh(peer).unwrap();
    }
    n.poll(wall(), 0).unwrap();
    let sequence = n.next_record_sequence().unwrap();
    emit(
        json!({"event":"ready","pid":std::process::id(),"id":n.id(),"address":n.addresses().unwrap()[0].to_string(),"sequence":sequence,"boot":n.mesh_topology(wall(),0).and_then(|g|g.nodes.get(&n.id()).map(|v|v.boot)),"physical":physical,"tun":bridge.as_ref().map(business::Bridge::status)}),
    );
    let (tx, rx) = mpsc::sync_channel(8);
    std::thread::spawn(move || {
        let mut reader = BufReader::new(std::io::stdin());
        while let Some(line) = command_line(&mut reader) {
            if tx.send(line).is_err() {
                return;
            }
        }
        if physical {
            let _ = tx.send("stop\n".into());
        }
    });
    let mut send = false;
    let mut await_epoch = None;
    let mut attempt = None;
    let mut minimum_paths = 1;
    let mut await_path = None;
    let mut last_path = None;
    let mut completed_probes = 0u32;
    while start.elapsed() < Duration::from_secs(if physical { 1200 } else { 240 }) {
        let now = start.elapsed().as_millis() as u64;
        n.poll(wall(), now).unwrap();
        while let Ok(cmd) = rx.try_recv() {
            match cmd.trim() {
                "send" => send = true,
                "send_two" => {
                    send = true;
                    minimum_paths = 2;
                    await_path = None;
                }
                "send_after_loss" => {
                    send = true;
                    minimum_paths = 1;
                    await_path = last_path;
                }
                "status" => {
                    let graph = n.mesh_topology(wall(), now).unwrap();
                    emit(json!({"event":"status","sessions":n.session_count(),
                    "paths":n.mesh_paths(peer,now).len(),"ready_paths":n.mesh_controller_resources().map(|r|r.ready_paths),"forwarded":n.stats.forwarded,"neighbors":n.resources().neighbors,"hops":n.resources().hop_epochs,
                    "members":n.member_count(),"nodes":graph.nodes.len(),"links":graph.links.len(),"last_drop":n.stats.last_drop,"control_errors":n.stats.control_errors,"epoch":n.session_epoch(peer),"tun":bridge.as_ref().map(business::Bridge::status),"direct_link":graph.links.iter().any(|l|(l.a==n.id() && l.b==peer)||(l.b==n.id() && l.a==peer)),"handshakes":n.resources().handshakes,"pending":n.resources().pending,"responses":n.resources().responses,"diagnose":n.diagnose(),"peer_boot":graph.nodes.get(&peer).map(|v|v.boot),"direct_hop":n.neighbor_epoch(peer),"node_facts_sample":graph.nodes.values().take(3).map(|v|json!({"id":v.id,"boot":v.boot})).collect::<Vec<_>>()}));
                }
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
                command if hook(&mut n, &dir, &role, command, wall(), now) => {}
                _ => panic!("unknown owned actor command"),
            }
        }
        if send
            && n.mesh_paths(peer, now).len() >= minimum_paths
            && n.mesh_controller_resources()
                .is_some_and(|resources| resources.ready_paths >= minimum_paths)
            && await_path.is_none_or(|old| !n.mesh_paths(peer, now).contains(&old))
            && await_epoch.is_none_or(|old| n.session_epoch(peer) != Some(old))
        {
            let mut packet = vec![0; 24];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&24u16.to_be_bytes());
            let probe = completed_probes
                .checked_add(1)
                .expect("bounded actor probe count");
            packet[20..24].copy_from_slice(&probe.to_be_bytes());
            let flow = FlowKey {
                source: "10.0.0.1".parse().unwrap(),
                destination: "10.0.0.2".parse().unwrap(),
                source_port: 42,
                destination_port: 80,
                protocol: 17,
            };
            match n.send_mesh(peer, flow, &packet, 8, now) {
                Ok(selected) => {
                    last_path = Some(selected.path);
                    completed_probes = probe;
                    emit(
                        json!({"event":"sent","epoch":selected.epoch,"path":selected.path,"next_hop":selected.next_hop,"paths":n.mesh_paths(peer,now).len(),"probe":probe}),
                    );
                    send = false;
                }
                // These readiness errors precede encryption; this is the application's next attempt.
                Err(mesh_core::Error::Invalid("NO_VALIDATED_PATH" | "SESSION_NOT_READY")) => {}
                Err(error) => panic!("business send failed: {error}"),
            }
        }
        if let Some(tun) = bridge.as_mut() {
            tun.ingress(&mut n, peer, now).unwrap();
        }
        while let Some(received) = n.receive_ip() {
            if physical && actor_probe(&received.packet).is_none() {
                assert_eq!(
                    received.peer, peer,
                    "only the configured business identity may enter TUN"
                );
                bridge
                    .as_mut()
                    .expect("Relay never delivers business IP")
                    .deliver(received.ingress, &received.packet)
                    .unwrap();
            } else {
                emit(
                    json!({"event":"received","epoch":received.epoch,"peer":received.peer,"ingress":received.ingress,"probe":actor_probe(&received.packet)}),
                );
            }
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
