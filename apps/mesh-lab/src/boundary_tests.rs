//! Test-only physical boundary actor extension. Never compiled into the production library.
use crate::{
    Node,
    durable_actor::{command_line, emit, ticket, wall},
};
use mesh_core::{
    Error, NodeId, Result,
    control::Payload,
    identity::network_id,
    topology::{Body, Record},
    transport::TransportKind,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    cell::RefCell,
    fs,
    io::BufReader,
    path::Path,
    sync::mpsc,
    time::{Duration, Instant},
};
#[path = "../tests/support/catalog.rs"]
mod catalog;

#[derive(Default)]
struct RecordWatch {
    digest: Option<[u8; 32]>,
    outcome: Option<String>,
}
thread_local! {
    static RECORD_WATCH: RefCell<RecordWatch> = RefCell::default();
}

// Observe only after the original receiver returns; never influence its decision.
pub(crate) fn observe_record(bytes: &[u8], result: &Result<()>) {
    RECORD_WATCH.with_borrow_mut(|watch| {
        if watch.digest.is_some()
            && watch.outcome.is_none()
            && watch.digest == Some(Sha256::digest(bytes).into())
        {
            watch.outcome = Some(match result {
                Ok(()) => "OK".into(),
                Err(error) => error.to_string(),
            });
        }
    });
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn unhex(value: &str, maximum: usize) -> Result<Vec<u8>> {
    if !value.len().is_multiple_of(2)
        || value.len() > maximum * 2
        || !value.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(Error::Invalid("BAD_TEST_HEX"));
    }
    (0..value.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&value[i..i + 2], 16).map_err(|_| Error::Invalid("BAD_TEST_HEX"))
        })
        .collect()
}
fn id(value: &str) -> NodeId {
    unhex(value, 32).unwrap().try_into().expect("exact NodeID")
}
fn bundle(dir: &Path, name: &str) -> Vec<String> {
    assert!(
        name.starts_with("public-")
            && name.ends_with(".json")
            && name.len() == 28
            && name[7..23].bytes().all(|b| b.is_ascii_hexdigit()),
        "bounded public bundle name"
    );
    let path = dir.join(name);
    let metadata = fs::symlink_metadata(&path).unwrap();
    assert!(metadata.is_file() && !metadata.file_type().is_symlink() && metadata.len() <= 65536);
    let rows: Vec<String> = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert!(!rows.is_empty() && rows.len() <= 16);
    rows
}

pub(crate) fn command(
    n: &mut Node,
    dir: &Path,
    role: &str,
    command: &str,
    wall: u64,
    now: u64,
) -> bool {
    let words: Vec<_> = command.split_whitespace().collect();
    match words.as_slice() {
        ["watch_record", digest] => {
            let digest: [u8; 32] = unhex(digest, 32).unwrap().try_into().unwrap();
            RECORD_WATCH.with_borrow_mut(|watch| {
                *watch = RecordWatch {
                    digest: Some(digest),
                    outcome: None,
                };
            });
            emit(json!({"event":"record_watch","digest":hex(&digest)}));
        }
        ["record_receipt"] => {
            RECORD_WATCH.with_borrow(|watch| {
                emit(
                    json!({"event":"record_receipt","digest":watch.digest.as_ref().map(|d|hex(d)),
                    "received":watch.outcome.is_some(),"outcome":watch.outcome}),
                );
            });
        }
        ["boundary_status"] => {
            let e = n.enrollment.as_ref().unwrap();
            let resources = n.autonomy_resources().unwrap();
            let peer = mesh_core::identity::node_id(
                &ticket(dir, if role == "a" { "b" } else { "a" })
                    .claims
                    .subject,
            );
            emit(
                json!({"event":"boundary_status","node_slots":resources.node_slots,"link_slots":resources.link_slots,"members":resources.members,"accepted":resources.accepted,
                "neighbors":n.neighbors.len(),"sessions":n.session_count(),"paths":n.mesh_paths(peer,now).len(),"drop_reasons":n.stats.drop_reasons,"own_boot":e.autonomy.boot}),
            );
        }
        ["record", subject] => {
            let subject = id(subject);
            let graph = n.mesh_topology(wall, now).unwrap();
            let e = n.enrollment.as_ref().unwrap();
            let record = e
                .autonomy
                .topology
                .records(wall, now)
                .into_iter()
                .find(|r| r.id() == subject && matches!(r.body, Body::Node { .. }));
            emit(
                json!({"event":"record","id":subject,"active":record.is_some(),"graph_node":graph.nodes.contains_key(&subject),
                "sequence":record.as_ref().map(|r|r.sequence),"expires":record.as_ref().map(|r|r.expires),"bytes":record.map(|r|hex(&r.encode().unwrap()))}),
            );
        }
        ["edge", a, b] => {
            let (a, b) = (id(a), id(b));
            let graph = n.mesh_topology(wall, now).unwrap();
            let edge = graph
                .links
                .iter()
                .any(|l| (l.a == a && l.b == b) || (l.a == b && l.b == a));
            emit(
                json!({"event":"edge","a":a,"b":b,"present":edge,"a_node":graph.nodes.contains_key(&a),"b_node":graph.nodes.contains_key(&b)}),
            );
        }
        ["inject", recipient, bytes] => {
            let recipient = id(recipient);
            let bytes = unhex(bytes, 800).unwrap();
            n.send_new(
                recipient,
                recipient,
                &Payload::Autonomy { record: bytes },
                wall,
                now,
            )
            .unwrap();
            emit(json!({"event":"injected","recipient":recipient,"count":1}));
        }
        ["inject_batch", recipient, name] => {
            let recipient = id(recipient);
            let rows = bundle(dir, name);
            for row in &rows {
                let record = unhex(row, 800).unwrap();
                n.send_new(
                    recipient,
                    recipient,
                    &Payload::Autonomy { record },
                    wall,
                    now,
                )
                .unwrap();
            }
            emit(json!({"event":"injected","recipient":recipient,"count":rows.len()}));
        }
        ["self_links", recipient, name] => {
            let recipient = id(recipient);
            let rows = bundle(dir, name);
            let graph = n.mesh_topology(wall, now).unwrap();
            let boot = n.enrollment.as_ref().unwrap().autonomy.boot;
            for row in &rows {
                let record = Record::decode(&unhex(row, 800).unwrap()).unwrap();
                let Body::Node {
                    boot: peer_boot, ..
                } = record.body
                else {
                    panic!("expected public Node template")
                };
                let body = Body::Link {
                    neighbor: record.id(),
                    boot,
                    peer_boot,
                    proof: [0x99; 32],
                    up: true,
                    transport: TransportKind::Udp6,
                    cost: 1,
                };
                if recipient == n.id() {
                    n.publish_record(body, wall, now).unwrap();
                } else {
                    assert!(graph.nodes.contains_key(&recipient));
                    let sequence = n.next_record_sequence().unwrap();
                    let record = Record::sign(
                        body,
                        &n.identity,
                        n.trust.network,
                        sequence,
                        wall,
                        wall + 30,
                    )
                    .unwrap()
                    .encode()
                    .unwrap();
                    n.send_new(
                        recipient,
                        recipient,
                        &Payload::Autonomy { record },
                        wall,
                        now,
                    )
                    .unwrap();
                }
            }
            emit(json!({"event":"injected","recipient":recipient,"count":rows.len()}));
        }
        ["quiet"] => {
            let e = n.enrollment.as_mut().unwrap();
            e.autonomy.next_publish = u64::MAX;
            e.autonomy.next_entropy = u64::MAX;
            emit(json!({"event":"quiet"}));
        }
        ["loud"] => {
            let e = n.enrollment.as_mut().unwrap();
            e.autonomy.next_publish = 0;
            e.autonomy.next_entropy = 0;
            emit(json!({"event":"loud"}));
        }
        ["revoke_relay"] => {
            n.publish_member_ticket(ticket(dir, "r1.revoked"), wall, now)
                .unwrap();
            emit(json!({"event":"relay_revoked"}));
        }
        ["floor_relay"] => {
            let result = n.admit_member_ticket(ticket(dir, "r1"), wall, now);
            let error = result.as_ref().err().map(ToString::to_string);
            emit(
                json!({"event":"relay_floor","rejected":matches!(result,Err(Error::Invalid("STALE_REVISION"|"LOCAL_MEMBER_REVOKED"))),"error":error}),
            );
        }
        ["try_send"] => {
            let peer = mesh_core::identity::node_id(
                &ticket(dir, if role == "a" { "b" } else { "a" })
                    .claims
                    .subject,
            );
            let mut packet = vec![0u8; 24];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&24u16.to_be_bytes());
            packet[20..24].copy_from_slice(&0xffff0001u32.to_be_bytes());
            let flow = mesh_path::manager::FlowKey {
                source: "10.0.0.1".parse().unwrap(),
                destination: "10.0.0.2".parse().unwrap(),
                source_port: 42,
                destination_port: 80,
                protocol: 17,
            };
            let sent = n.send_mesh(peer, flow, &packet, 8, now);
            emit(
                json!({"event":"try_send","allowed":sent.is_ok(),"error":sent.err().map(|e|e.to_string())}),
            );
        }
        _ => return false,
    }
    true
}

pub(crate) fn factory(dir: &Path) {
    let authority = crate::durable_actor::create_cross_host_fixture(dir);
    let network = network_id(&authority.public());
    let catalogue = catalog::Catalog::new(&authority, network, wall()).unwrap();
    emit(json!({"event":"factory_ready","subjects":129}));
    let start = Instant::now();
    let (tx, rx) = mpsc::sync_channel(8);
    std::thread::spawn(move || {
        let mut reader = BufReader::new(std::io::stdin());
        while let Some(line) = command_line(&mut reader) {
            if tx.send(line).is_err() {
                return;
            }
        }
    });
    let mut next_bundle = 0u64;
    while start.elapsed() < Duration::from_secs(1100) {
        let line = match rx.recv_timeout(Duration::from_secs(1100).saturating_sub(start.elapsed()))
        {
            Ok(line) => line,
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                panic!("local test authority deadline exceeded")
            }
        };
        let request: Value = serde_json::from_str(&line).unwrap();
        let kind = request["kind"].as_str().unwrap();
        if kind == "stop" {
            return;
        }
        let index = request["index"].as_u64().unwrap_or(0) as usize;
        if kind == "id" {
            emit(json!({"event":"subject","index":index,"id":catalogue.id(index).unwrap()}));
            continue;
        }
        let sequence = request["sequence"].as_u64().unwrap_or(1);
        let issued = request["issued"].as_u64().unwrap_or_else(wall);
        let ttl = request["ttl"].as_u64().unwrap_or(30);
        let features = request["features"].as_u64().unwrap_or(0);
        if kind == "node" {
            emit(
                json!({"event":"signed","bytes":hex(&catalogue.node(index,sequence,issued,ttl,features).unwrap())}),
            );
            continue;
        }
        if kind == "link" {
            let peer = request["peer"].as_u64().unwrap() as usize;
            emit(
                json!({"event":"signed","bytes":hex(&catalogue.link(index,peer,sequence,issued).unwrap())}),
            );
            continue;
        }
        assert!(kind == "batch_nodes" || kind == "batch_links");
        let count = request["count"].as_u64().unwrap() as usize;
        assert!((1..=16).contains(&count));
        let mut records = Vec::with_capacity(count);
        for offset in 0..count {
            let raw = if kind == "batch_nodes" {
                catalogue
                    .node(index + offset, sequence, issued, ttl, features)
                    .unwrap()
            } else {
                let peer = (index + offset + 1) % 125;
                catalogue.link(index, peer, sequence, issued).unwrap()
            };
            records.push(hex(&raw));
        }
        next_bundle += 1;
        let path = dir.join(format!("public-{next_bundle:016x}.json"));
        fs::write(&path, serde_json::to_vec(&records).unwrap()).unwrap();
        emit(json!({"event":"signed_batch","path":path,"count":count}));
    }
    panic!("local test authority deadline exceeded");
}

#[test]
fn observation_is_exact_bounded_and_reset_before_each_object() {
    let digest = Sha256::digest(b"watched").into();
    RECORD_WATCH.with_borrow_mut(|watch| {
        *watch = RecordWatch {
            digest: Some(digest),
            outcome: None,
        };
    });
    observe_record(b"other", &Ok(()));
    RECORD_WATCH.with_borrow(|watch| assert!(watch.outcome.is_none()));
    observe_record(b"watched", &Err(Error::Invalid("SEQUENCE_CONFLICT")));
    observe_record(b"watched", &Ok(()));
    RECORD_WATCH
        .with_borrow(|watch| assert_eq!(watch.outcome.as_deref(), Some("SEQUENCE_CONFLICT")));
    RECORD_WATCH.with_borrow_mut(|watch| {
        *watch = RecordWatch {
            digest: Some(digest),
            outcome: None,
        };
    });
    RECORD_WATCH.with_borrow(|watch| assert!(watch.outcome.is_none()));
    observe_record(b"watched", &Ok(()));
    RECORD_WATCH.with_borrow(|watch| assert_eq!(watch.outcome.as_deref(), Some("OK")));
    RECORD_WATCH.with_borrow_mut(|watch| *watch = RecordWatch::default());
}
