use super::*;
use crate::experiment::{WALL, pump, session, setup_hop};

#[test]
fn unconfirmed_session_epoch_cannot_prepare_a_receive_label() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    let a = nodes[0].id();
    let b = nodes[1].id();
    nodes[0].begin_session(b, WALL, 0).unwrap();
    nodes[1].poll(WALL, 0).unwrap();
    nodes[0].poll(WALL, 0).unwrap();
    nodes[1].poll(WALL, 0).unwrap();
    let epoch = nodes[1]
        .sessions
        .keys()
        .find(|(peer, _)| *peer == a)
        .unwrap()
        .1;
    assert!(!nodes[1].preferred.contains_key(&a));
    assert!(
        nodes[1]
            .handshakes
            .values()
            .any(|h| h.expected_epoch == Some(epoch))
    );
    let request = Payload::Request(Request {
        path: [0xa1; 16],
        generation: 1,
        epoch,
        source: a,
        target: b,
        hops: vec![a, b],
        lease: 60,
        policy_hint: 0,
    });
    let mut frame = ControlSender::default()
        .encode(
            &nodes[0].identity,
            nodes[0].trust.network,
            b,
            &request,
            WALL,
        )
        .unwrap();
    let source = nodes[0].addresses().unwrap()[0];
    assert!(matches!(
        nodes[1].datagram(source, &mut frame, WALL, 0, true),
        Err(Error::Invalid("NO_SESSION_EPOCH"))
    ));
    assert_eq!(
        (
            nodes[1].paths.path_count(),
            nodes[1].paths.labels.occupied()
        ),
        (0, 0)
    );
    pump(&mut nodes, 0).unwrap();
    assert_eq!(nodes[1].session_epoch(a), Some(epoch));
}

#[test]
fn confirmed_retired_epochs_remain_authorized_while_paths_reference_them() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    session(&mut nodes, 0, 1, 0).unwrap();
    let peer = nodes[1].id();
    let old = nodes[0].session_epoch(peer).unwrap();
    // A new unfinished handshake must not revoke the already confirmed old epoch.
    nodes[0].begin_session(peer, WALL, 0).unwrap();
    assert!(nodes[0].epochs().contains(&(peer, old)));
}
