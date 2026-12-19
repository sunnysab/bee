//! Receiver and sender actors for durable, real-process member tests.
#![cfg(target_os = "linux")]
use bee_core::{
    NodeId,
    identity::Identity,
    membership::{Ticket, TicketClaims},
};
use bee_node::{Limits, Node, enrollment::Config};
use bee_path::manager::FlowKey;
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    sync::mpsc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub(super) fn wall() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
pub(super) fn emit(value: Value) {
    println!("DURABLE_ACTOR {value}");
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
        || packet[4..12].iter().any(|byte| *byte != 0)
        || packet[12..16] != [10, 0, 0, 2]
        || packet[16..20] != [10, 0, 0, 1]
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
pub(super) const TRACE_PREFIX: &str = "NAT_TRACE ";
// Leave room for libtest's test-name prefix inside the 4096-byte command-line limit.
const TRACE_LINE_LIMIT: usize = 4000;
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn trace_line(snapshot: &Value) -> String {
    let body = snapshot.to_string();
    let body = if TRACE_PREFIX.len() + body.len() < TRACE_LINE_LIMIT {
        body
    } else {
        json!({"role": snapshot["role"], "pid": snapshot["pid"],
            "now_ms": snapshot["now_ms"], "wall_ms": snapshot["wall_ms"],
            "error": "snapshot_over_budget", "truncated": true,
            "totals": snapshot["totals"]})
        .to_string()
    };
    format!("{TRACE_PREFIX}{body}")
}
fn snapshot(n: &Node, role: &str, peer: NodeId, wall: u64, now: u64) -> Value {
    let resources = n.resources();
    let graph = n
        .mesh_topology(wall, now)
        .expect("membership enrollment enabled");
    let nodes: Vec<_> = graph
        .nodes
        .values()
        .map(|view| {
            json!({"id": hex(&view.id), "boot": hex(&view.boot),
            "relay": view.relay, "data": view.data,
            "neighbor_epoch": n.neighbor_epoch(view.id).map(|epoch| hex(&epoch))})
        })
        .collect();
    let links: Vec<_> = graph
        .links
        .iter()
        .map(|link| {
            json!({"a": hex(&link.a), "b": hex(&link.b),
            "transport": format!("{:?}", link.transport), "cost": link.cost})
        })
        .collect();
    let paths: Vec<_> = n
        .mesh_path_views(now)
        .iter()
        .map(|path| {
            json!({"path": hex(&path.path), "peer": hex(&path.peer),
            "next_hop": hex(&path.next_hop), "hop_epoch": hex(&path.hop_epoch),
            "generation": path.generation, "expires_at": path.expires_at})
        })
        .collect();
    json!({
        "role": role, "pid": std::process::id(), "node_id": hex(&n.id()),
        "now_ms": now,
        "wall_ms": SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64,
        "session_epoch": n.session_epoch(peer).map(|epoch| hex(&epoch)),
        "controller": n.mesh_controller_resources().map(|c| json!({
            "targets": c.targets, "managed_paths": c.managed_paths,
            "ready_paths": c.ready_paths, "flows": c.flows})),
        "resources": {"handshakes": resources.handshakes, "pending": resources.pending,
            "paths": resources.paths, "labels": resources.labels,
            "hop_epochs": resources.hop_epochs, "neighbors": resources.neighbors,
            "responses": resources.responses, "sessions": resources.sessions},
        "stats": {"control_errors": n.stats.control_errors, "retries": n.stats.retries,
            "drop_reasons": n.stats.drop_reasons, "cookies_validated": n.stats.cookies_validated,
            "cookie_retries_sent": n.stats.cookie_retries_sent},
        "truncated": false,
        "totals": {"nodes": nodes.len(), "links": links.len(), "paths": paths.len()},
        "nodes": nodes, "links": links, "paths": paths,
    })
}

fn management(
    dir: &std::path::Path,
    name: &str,
    root: [u8; 32],
) -> bee_local_config::management_store::Config {
    let state_file = dir.join(format!("{name}.management"));
    // A restart binds the same governance store the first process created, so
    // creation is only requested while the file is still absent.
    let initialize = !state_file.exists();
    bee_local_config::management_store::Config {
        state_file,
        governance_public: root,
        epoch: 1,
        realm: [1; 16].try_into().unwrap(),
        initialize,
    }
}

pub(super) fn prepare_management(
    dir: &Path,
    root: &Identity,
    identities: [Identity; 2],
    wall: u64,
) {
    use bee_core::management::{self as gov, Action, Op, OperationClaims, PERMANENT, State};

    // Minimal durable counterpart of autonomy::tests::Lab::management_state:
    // keep its network, realm, pools and per-index addresses, without service capabilities.
    let mut state = State::new([7; 6], root.public(), 1).unwrap();
    let mut apply = |action| {
        let op = Op::signed(
            root,
            OperationClaims {
                network: [7; 6],
                epoch: 1,
                author_seq: state.next_root_sequence().unwrap(),
                issued: wall,
                expires: wall + 3600,
                capability_proof: bee_core::management::OpId::NONE,
                parents: vec![],
            },
            action,
        )
        .unwrap();
        let commit = state.prepare(op, root, wall).unwrap();
        state.accept(commit).unwrap();
    };
    for (pool, address, prefix_len) in [([0xa1; 16], "10.0.0.0", 24), ([0xa2; 16], "fd00::", 64)] {
        apply(Action::SetIpPool(gov::SetIpPool {
            pool: pool.try_into().unwrap(),
            realm: [1; 16].try_into().unwrap(),
            address: address.parse().unwrap(),
            prefix_len,
            kind: gov::PoolKind::Member,
            lease_secs: 3600,
        }));
    }
    for (i, identity) in identities.iter().enumerate() {
        apply(Action::AddMember(gov::AddMember {
            group: None,
            node: identity.id(),
            expires: PERMANENT,
            relay: true,
            data: true,
        }));
        let peer = &identities[1 - i];
        apply(Action::PutAclRule(gov::PutAclRule {
            rule: [i as u8 + 1; 16].try_into().unwrap(),
            subject: identity.id(),
            resource: gov::node_resource(&peer.id()),
            effect: gov::Effect::Allow,
            valid_until: PERMANENT,
        }));
        for (family, pool, address) in [
            (4, [0xa1; 16], format!("10.0.0.{}", i + 1)),
            (6, [0xa2; 16], format!("fd00::{:x}", i + 1)),
        ] {
            let mut claim = [family; 32];
            claim[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
            apply(Action::ReserveAddress(gov::ReserveAddress {
                claim: gov::AddressClaimId::new(claim).unwrap(),
                realm: [1; 16].try_into().unwrap(),
                pool: pool.try_into().unwrap(),
                node: identity.id(),
                address: address.parse().unwrap(),
                kind: gov::AddressClaimKind::Static,
                generation: 1,
                valid_until: PERMANENT,
            }));
        }
    }
    for ((role, identity), state) in ["a", "b"]
        .into_iter()
        .zip(identities)
        .zip([state.clone(), state])
    {
        let owner = identity.id();
        // Production SDK first startup also accepts empty governance with a valid ticket.
        // Successful binding does not authorize communication: governance still fails closed
        // on business handshakes and packets until membership, ACL and claims are present.
        // Bind only to initialize the real governance/IPAM stores, without polling or peers;
        // close their locks before committing the signed state for the child to reopen.
        drop(
            Node::bind_member(
                identity,
                Config {
                    ticket: ticket(dir, role),
                    authorities: vec![root.public()],
                    sequence_file: dir.join(format!("{role}.sequence")),
                    management: management(dir, role, root.public()),
                },
                &["127.0.0.1:0".parse().unwrap()],
                Limits::default(),
                wall,
                0,
            )
            .unwrap(),
        );
        bee_local_config::management_store::Store::open(
            &dir.join(format!("{role}.management")),
            [7; 6],
            owner,
            root.public(),
            1,
            false,
        )
        .unwrap()
        .commit(state)
        .unwrap();
    }
}

// An entry point for owned subprocesses; its ordinary invocation only checks the public gates.
pub(super) fn run() {
    let Ok(role) = std::env::var("BEE_TEST_DURABLE_CHILD") else {
        // An ordinary invocation is a no-op: the owner of this binary never starts a Node here.
        return;
    };
    let dir = PathBuf::from(std::env::var_os("BEE_TEST_DURABLE_DIR").unwrap());
    if std::env::var_os("BEE_TEST_NETNS_PENDING").is_some() {
        emit(json!({"event":"namespace","pid":std::process::id()}));
        let mut input = BufReader::new(std::io::stdin());
        assert_eq!(command_line(&mut input).unwrap().trim(), "network_ready");
    }
    let start = Instant::now();
    let peer_role = if role == "a" { "b" } else { "a" };
    let own = ticket(&dir, &role);
    let other = ticket(&dir, peer_role);
    let peer = bee_core::identity::node_id(&other.claims.subject);
    let root: [u8; 32] = fs::read(dir.join("root.pub")).unwrap().try_into().unwrap();
    let identity = bee_local_config::identity::load(&dir.join(format!("{role}.id"))).unwrap();
    let mut n = Node::bind_member(
        identity,
        Config {
            ticket: own,
            authorities: vec![root],
            sequence_file: dir.join(format!("{role}.sequence")),
            management: management(&dir, &role, root),
        },
        &[std::env::var("BEE_TEST_DURABLE_BIND")
            .unwrap_or_else(|_| "127.0.0.1:0".into())
            .parse()
            .unwrap()],
        Limits::default(),
        wall(),
        0,
    )
    .unwrap();
    if let Ok(config) = std::env::var("BEE_TEST_BOOTSTRAPS") {
        let seeds: Vec<(String, String)> = serde_json::from_str(&config).unwrap();
        for (seed, address) in seeds {
            n.add_bootstrap(
                ticket(&dir, &seed),
                vec![address.parse().unwrap()],
                wall(),
                0,
            )
            .expect("bootstrap failed");
        }
    } else if role == "b" {
        n.add_bootstrap(
            other,
            vec![
                std::env::var("BEE_TEST_DURABLE_BOOTSTRAP")
                    .unwrap()
                    .parse()
                    .unwrap(),
            ],
            wall(),
            0,
        )
        .unwrap();
    }
    if role == "b" {
        n.connect_mesh(peer).unwrap();
    }
    n.poll(wall(), 0).unwrap();
    // For data actors, `ready` also promises ACTIVE local and peer IPv4 claims, not
    // just a successful bind: restored static reservations must observe conflicts first.
    if matches!(role.as_str(), "a" | "b") {
        loop {
            let now = start.elapsed().as_millis() as u64;
            n.poll(wall(), now).unwrap();
            let view = n.address_view();
            if view.as_ref().is_some_and(|view| {
                [n.id(), peer].into_iter().all(|node| {
                    view.entries
                        .iter()
                        .any(|entry| entry.node == node && entry.address.is_ipv4())
                })
            }) {
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "ADDRESS_NOT_ACTIVE: role={role}, own={}, peer={}, active_view={view:?}, \
                 signed_reservations={:?} (unpublished claim phases are not exposed by address_view)",
                hex(&n.id()),
                hex(&peer),
                n.management_state().map(|state| state.claims()),
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let ready_now = start.elapsed().as_millis() as u64;
    let sequence = n.next_record_sequence().unwrap();
    emit(
        json!({"event":"ready","pid":std::process::id(),"id":n.id(),"address":n.addresses().unwrap()[0].to_string(),"sequence":sequence,"boot":n.mesh_topology(wall(),ready_now).and_then(|g|g.nodes.get(&n.id()).map(|v|v.boot))}),
    );
    let (tx, rx) = mpsc::sync_channel(8);
    std::thread::spawn(move || {
        let mut reader = BufReader::new(std::io::stdin());
        while let Some(line) = command_line(&mut reader) {
            if tx.send(line).is_err() {
                return;
            }
        }
    });
    #[cfg(debug_assertions)]
    let diagnostics = std::env::var("BEE_TEST_NAT_DIAGNOSTICS").as_deref() == Ok("1");
    #[cfg(debug_assertions)]
    let mut next_trace = 0u64;
    let mut send = false;
    let mut await_epoch = None;
    let mut attempt = None;
    let mut minimum_paths = 1;
    let mut await_path = None;
    let mut last_path = None;
    let mut completed_probes = 0u32;
    while start.elapsed() < Duration::from_secs(240) {
        let now = start.elapsed().as_millis() as u64;
        n.poll(wall(), now).unwrap();
        #[cfg(debug_assertions)]
        if diagnostics && now >= next_trace {
            next_trace = now + 500;
            println!("{}", trace_line(&snapshot(&n, &role, peer, wall(), now)));
            std::io::stdout().flush().unwrap();
        }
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
                    "members":n.member_count(),"nodes":graph.nodes.len(),"links":graph.links.len(),"last_drop":n.stats.last_drop,"control_errors":n.stats.control_errors,"epoch":n.session_epoch(peer),"direct_link":graph.links.iter().any(|l|(l.a==n.id() && l.b==peer)||(l.b==n.id() && l.a==peer)),"handshakes":n.resources().handshakes,"pending":n.resources().pending,"responses":n.resources().responses,"diagnose":n.diagnose(),"peer_boot":graph.nodes.get(&peer).map(|v|v.boot),"direct_hop":n.neighbor_epoch(peer),"node_facts_sample":graph.nodes.values().take(3).map(|v|json!({"id":v.id,"boot":v.boot})).collect::<Vec<_>>()}));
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
                        Err(bee_core::Error::Rpc(bee_core::RpcFailure::StaleRevision))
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
            && n.mesh_paths(peer, now).len() >= minimum_paths
            && n.mesh_controller_resources()
                .is_some_and(|resources| resources.ready_paths >= minimum_paths)
            && await_path.is_none_or(|old| !n.mesh_paths(peer, now).contains(&old))
            && await_epoch.is_none_or(|old| n.session_epoch(peer) != Some(old))
        {
            let mut packet = [0; 24];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&24u16.to_be_bytes());
            packet[12..16].copy_from_slice(&[10, 0, 0, 2]);
            packet[16..20].copy_from_slice(&[10, 0, 0, 1]);
            let probe = completed_probes
                .checked_add(1)
                .expect("bounded actor probe count");
            packet[20..24].copy_from_slice(&probe.to_be_bytes());
            let flow = FlowKey {
                source: "10.0.0.2".parse().unwrap(),
                destination: "10.0.0.1".parse().unwrap(),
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
                Err(bee_core::Error::Path(
                    bee_core::PathError::NoValidatedPath | bee_core::PathError::NoSession,
                )) => {}
                Err(error) => panic!("business send failed: {error}"),
            }
        }
        while let Some(received) = n.receive_ip() {
            emit(
                json!({"event":"received","epoch":received.epoch,"peer":received.peer,"ingress":received.ingress,"probe":actor_probe(&received.packet)}),
            );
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

#[test]
fn diagnostics_snapshot_is_bounded_and_contains_only_public_state() {
    use std::os::unix::fs::DirBuilderExt;
    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    let directory = std::env::temp_dir().join(format!(
        "bee-snapshot-{}-{}",
        std::process::id(),
        hex(&bee_core::random::<8>().unwrap())
    ));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
    let directory = Temp(directory);
    let authority = Identity::generate().unwrap();
    let identity = Identity::generate().unwrap();
    let now = wall();
    let ticket = Ticket::sign(
        TicketClaims {
            network: bee_core::identity::network_id(&authority.public()),
            subject: identity.public(),
            revision: 1,
            not_before: now,
            expires: now + 3600,
            relay: true,
            data: true,
            revoked: false,
        },
        &authority,
    )
    .unwrap();
    let mut node = Node::bind_member(
        identity,
        Config {
            ticket,
            authorities: vec![authority.public()],
            sequence_file: directory.0.join("self.sequence"),
            management: management(&directory.0, "self", authority.public()),
        },
        &["127.0.0.1:0".parse().unwrap()],
        Limits::default(),
        now,
        0,
    )
    .unwrap();
    node.poll(now, 0).unwrap();
    let mut value = snapshot(&node, "b", node.id(), now, 0);
    let keys: std::collections::BTreeSet<_> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        [
            "role",
            "pid",
            "node_id",
            "now_ms",
            "wall_ms",
            "session_epoch",
            "controller",
            "resources",
            "stats",
            "nodes",
            "links",
            "paths",
            "truncated",
            "totals"
        ]
        .into_iter()
        .collect()
    );
    assert_eq!(value["stats"].as_object().unwrap().len(), 5);
    assert_eq!(value["resources"].as_object().unwrap().len(), 8);
    assert_eq!(value["resources"]["paths"], node.resources().paths);
    assert_eq!(value["resources"]["labels"], node.resources().labels);
    assert!(value["wall_ms"].as_u64().unwrap() >= now * 1000);
    assert_eq!(value["node_id"], hex(&node.id()));
    // The real fixture has four nodes, four links, and two active paths.
    value["nodes"] = json!(vec![value["nodes"][0].clone(); 4]);
    value["links"] = json!(vec![
        json!({"a": "aa".repeat(32), "b": "bb".repeat(32),
        "transport": "Udp4", "cost": 1});
        4
    ]);
    value["paths"] = json!(vec![
        json!({"path": "ab".repeat(16), "peer": "aa".repeat(32),
        "next_hop": "bb".repeat(32), "hop_epoch": "cd".repeat(16),
        "generation": 1, "expires_at": 240_000});
        2
    ]);
    value["resources"]["paths"] = json!(4);
    value["resources"]["labels"] = json!(8);
    value["totals"]["paths"] = json!(2);
    let line = trace_line(&value);
    assert!(line.len() < TRACE_LINE_LIMIT);
    let decoded: Value = serde_json::from_str(line.strip_prefix(TRACE_PREFIX).unwrap()).unwrap();
    assert_eq!(decoded["truncated"], false);
    assert_eq!(decoded["nodes"].as_array().unwrap().len(), 4);
    assert_eq!(decoded["paths"].as_array().unwrap().len(), 2);
    assert_eq!(decoded["totals"]["paths"], 2);
    assert_eq!(decoded["resources"]["paths"], 4);
    assert_eq!(decoded["resources"]["labels"], 8);
}

#[test]
fn diagnostics_snapshot_overflow_is_explicit_and_bounded() {
    let line = trace_line(&json!({"role": "b", "pid": 1, "now_ms": 0, "wall_ms": 0,
        "nodes": vec!["ab".repeat(32); 200], "totals": {"nodes": 200, "links": 0, "paths": 0}}));
    assert!(line.len() < TRACE_LINE_LIMIT);
    let value: Value = serde_json::from_str(line.strip_prefix(TRACE_PREFIX).unwrap()).unwrap();
    assert_eq!(value["error"], "snapshot_over_budget");
    assert_eq!(value["truncated"], true);
    assert_eq!(value["totals"]["nodes"], 200);
}
