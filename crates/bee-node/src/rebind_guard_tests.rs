use super::*;
use crate::experiment::{self, WALL};
use crate::telemetry::DropReason;

#[test]
fn a_candidate_cannot_promote_itself_with_cookie_and_noise_one() {
    let mut nodes = experiment::setup_hop(2, &[(0, 1)], false).unwrap();
    experiment::session(&mut nodes, 0, 1, 0).unwrap();
    let route = experiment::path(&mut nodes, &[0, 1], 0).unwrap();
    let replacement = UdpSocket::bind("127.0.0.1:0").unwrap();
    replacement.set_nonblocking(true).unwrap();
    let _old = nodes[0]
        .replace_direct_socket(0, replacement.into())
        .unwrap();
    let address = nodes[0].addresses().unwrap()[0];
    nodes[0]
        .send_ip(route, &experiment::ipv4(&[1; 880]), 8, None, 1000)
        .unwrap();
    nodes[1].poll(WALL + 1, 1000).unwrap();
    let source = nodes[0].id();
    let target = nodes[1].id();
    assert_eq!(nodes[1].stats.rebind_commits, 0);
    assert!(
        !nodes[1].transports.neighbors[&source]
            .validated
            .contains_key(&(0, address))
    );
    let hid = [0x91; 16];
    let cookie = nodes[1]
        .session_engine
        .cookies()
        .retry(
            bee_core::SessionScope::Member(nodes[1].trust.network).bytes(),
            address,
            hid,
            WALL + 1,
        )
        .unwrap()
        .cookie;
    let mut handshake = Handshake::new_neighbor(
        &nodes[0].identity,
        &nodes[0].trust,
        target,
        true,
        hid,
        WALL + 1,
    )
    .unwrap();
    let signal = Payload::Signal {
        ticket: None,
        mode: Mode::NeighborAuth,
        id: hid,
        step: 1,
        cookie,
        noise: handshake.write().unwrap(),
    };
    let bytes = ControlSender::default()
        .encode(
            &nodes[0].identity,
            nodes[0].trust.network,
            target,
            &signal,
            WALL + 1,
        )
        .unwrap();
    let before = nodes[1].stats.noise_started;
    nodes[0].transports.sockets[0]
        .send_to(&bytes, nodes[1].addresses().unwrap()[0])
        .unwrap();
    nodes[1].poll(WALL + 1, 1000).unwrap();
    assert_eq!(nodes[1].stats.noise_started, before);
    assert!(
        nodes[1]
            .stats
            .drop_reasons
            .get(&DropReason::Other)
            .is_some_and(|count| *count >= 1),
        "the forged candidate is refused: {:?}",
        nodes[1].stats.drop_reasons
    );
    assert!(
        !nodes[1].transports.neighbors[&source]
            .validated
            .contains_key(&(0, address))
    );
}

#[test]
fn uninstalled_labels_cannot_allocate_active_label_rate_state() {
    let mut nodes = experiment::setup_hop(2, &[(0, 1)], false).unwrap();
    let unknown = (1..=u16::MAX)
        .find(|id| nodes[1].path_runtime.paths.labels.get(*id).is_err())
        .unwrap();
    let mut bytes = bee_wire::DataHeader {
        ttl: 8,
        label: unknown,
        counter: u64::MAX,
    }
    .encode_prefix()
    .unwrap()
    .to_vec();
    bytes.extend([0; 32]);
    let attacker = UdpSocket::bind("127.0.0.1:0").unwrap();
    let baseline = nodes[1].label_rates.len();
    for _ in 0..16 {
        attacker
            .send_to(&bytes, nodes[1].addresses().unwrap()[0])
            .unwrap();
    }
    nodes[1].poll(WALL + 1, 1000).unwrap();
    assert_eq!(nodes[1].label_rates.len(), baseline);
    assert_eq!(nodes[1].transports.rebindings.candidate_count(), 0);
    assert_eq!(nodes[1].stats.rebind_probes, 0);
}
