//! Getter validation uses real loopback sockets with explicitly simulated lease clocks.
use crate::Node;
use crate::experiment::{WALL, ipv4, path, pump, session, setup_hop};
use bee_core::{Error, NodeId, PathId, Result, transport::TransportKind};
use bee_wire::DataHeader;

fn lab() -> (Vec<Node>, NodeId, PathId, PathId) {
    let mut nodes = setup_hop(2, &[(0, 1)], true).unwrap();
    session(&mut nodes, 0, 1, 0).unwrap();
    let v4 = path(&mut nodes, &[0, 1], 0).unwrap();
    let v6 = path(&mut nodes, &[0, 1], 0).unwrap();
    let peer = nodes[1].id();
    (nodes, peer, v4, v6)
}

#[test]
fn current_ready_views_match_actual_both_family_sends_and_do_not_own_counters() {
    let (mut nodes, peer, v4, v6) = lab();
    let epoch = nodes[0].session_epoch(peer).unwrap();
    let before = nodes[0].resources();
    let stats = (nodes[0].stats.sent_data, nodes[0].stats.signature_checks);
    for _ in 0..8 {
        for (id, ipv6, kind) in [
            (v4, false, TransportKind::Udp4),
            (v6, true, TransportKind::Udp6),
        ] {
            let view = nodes[0].path_transport(id, ipv6, 0).unwrap();
            assert_eq!((view.peer, view.epoch, view.kind), (peer, epoch, kind));
            assert_eq!(view.hop_epoch, nodes[0].neighbor_epoch(peer).unwrap());
            assert_eq!(view.local_addr, nodes[0].addresses().unwrap()[view.socket]);
            assert_eq!(view.local_addr.is_ipv6(), ipv6);
            assert_eq!(view.remote_addr.is_ipv6(), ipv6);
            assert_eq!(view.expires_at, 60_000);
        }
    }
    let after = nodes[0].resources();
    assert_eq!(
        (
            before.paths,
            before.labels,
            before.sessions,
            before.hop_epochs,
            before.pending
        ),
        (
            after.paths,
            after.labels,
            after.sessions,
            after.hop_epochs,
            after.pending
        )
    );
    assert_eq!(
        stats,
        (nodes[0].stats.sent_data, nodes[0].stats.signature_checks)
    );
    for (counter, (id, ipv6)) in [(v4, false), (v6, true)].into_iter().enumerate() {
        let view = nodes[0].path_transport(id, ipv6, 0).unwrap();
        let packet = ipv4(b"actual transport differs from inner IP");
        let wire = nodes[0].send_ip(id, &packet, 8, Some(ipv6), 0).unwrap();
        let header = DataHeader::decode(&wire).unwrap();
        assert_eq!((header.counter, header.label), (counter as u64, view.label));
        pump(&mut nodes, 0).unwrap();
        let received = nodes[1].receive_ip().unwrap();
        assert_eq!(
            nodes[1].addresses().unwrap()[received.socket].is_ipv6(),
            ipv6
        );
        assert_eq!(received.packet, packet);
        assert_eq!(received.epoch, epoch);
    }
}

#[test]
fn view_expires_at_the_actual_tuple_not_a_configured_address_hint() {
    let (mut nodes, peer, id, _) = lab();
    let view = nodes[0].path_transport(id, false, 0).unwrap();
    nodes[0]
        .transports
        .neighbors
        .get_mut(&peer)
        .unwrap()
        .validated
        .insert((view.socket, view.remote_addr), 1000);
    assert_eq!(
        nodes[0].path_transport(id, false, 0).unwrap().expires_at,
        1000
    );
    assert!(nodes[0].path_transport(id, false, 1000).is_err());
    assert!(nodes[0].path_transport(id, true, 1000).is_ok());
}

#[test]
fn pending_expired_released_and_revoked_paths_have_no_ready_management_view() -> Result<()> {
    let mut nodes = setup_hop(2, &[(0, 1)], false)?;
    session(&mut nodes, 0, 1, 0)?;
    let a = nodes[0].id();
    let b = nodes[1].id();
    let pending = nodes[0].install(vec![a, b], 60, WALL, 0)?;
    assert!(nodes[0].path_transport(pending, false, 0).is_err());
    pump(&mut nodes, 0)?;
    assert!(nodes[0].path_transport(pending, false, 0).is_ok());
    assert!(nodes[0].path_transport(pending, false, 60_000).is_err());
    nodes[0].release(pending, WALL, 0)?;
    assert!(nodes[0].path_transport(pending, false, 0).is_err());
    let active = path(&mut nodes, &[0, 1], 0)?;
    nodes[0].revoke_member(b, WALL, 0);
    assert!(nodes[0].path_transport(active, false, 0).is_err());
    Ok(())
}

#[test]
fn rekey_rejects_stale_epoch_views_and_new_paths_use_current_epoch_on_both_families() {
    let (mut nodes, peer, old, _) = lab();
    let epoch = nodes[0].session_epoch(peer).unwrap();
    let old_hop = nodes[0].path_transport(old, false, 0).unwrap().hop_epoch;
    let address = nodes[1].addresses().unwrap()[1];
    nodes[0]
        .begin_neighbor_on(peer, 1, address, WALL, 0)
        .unwrap();
    pump(&mut nodes, 0).unwrap();
    assert_ne!(nodes[0].neighbor_epoch(peer), Some(old_hop));
    assert!(matches!(
        nodes[0].path_transport(old, false, 0),
        Err(Error::Path(bee_core::PathError::StaleHopEpoch))
    ));
    let current4 = path(&mut nodes, &[0, 1], 0).unwrap();
    let current6 = path(&mut nodes, &[0, 1], 0).unwrap();
    for (id, ipv6) in [(current4, false), (current6, true)] {
        let view = nodes[0].path_transport(id, ipv6, 0).unwrap();
        assert_eq!(view.hop_epoch, nodes[0].neighbor_epoch(peer).unwrap());
        assert_eq!(view.epoch, epoch);
    }
    assert_eq!(nodes[0].session_count(), 1);
}

#[test]
fn management_views_do_not_upgrade_explicit_trusted_lab_paths() {
    use bee_core::identity::{Identity, Trust};
    let identities = [Identity::generate().unwrap(), Identity::generate().unwrap()];
    let mut trust = Trust::new([7; 6]);
    for identity in &identities {
        trust.add(identity.public(), true, true);
    }
    let mut nodes: Vec<_> = identities
        .into_iter()
        .map(|identity| {
            Node::bind_trusted_lab(identity, trust.clone(), &[([127, 0, 0, 1], 0).into()]).unwrap()
        })
        .collect();
    let addresses = [nodes[0].addresses().unwrap(), nodes[1].addresses().unwrap()];
    let ids = [nodes[0].id(), nodes[1].id()];
    nodes[0].add_peer(ids[1], addresses[1].clone()).unwrap();
    nodes[1].add_peer(ids[0], addresses[0].clone()).unwrap();
    nodes[0].probe_all(WALL, 0).unwrap();
    nodes[1].probe_all(WALL, 0).unwrap();
    pump(&mut nodes, 0).unwrap();
    session(&mut nodes, 0, 1, 0).unwrap();
    let id = path(&mut nodes, &[0, 1], 0).unwrap();
    assert!(matches!(
        nodes[0].path_transport(id, false, 0),
        Err(Error::Label(bee_core::LabelError::HopAuthNotInstalled))
    ));
}

#[test]
fn the_view_uses_absolute_lease_time_at_a_nonzero_uptime() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    session(&mut nodes, 0, 1, 10_000).unwrap();
    let a = nodes[0].id();
    let b = nodes[1].id();
    let path = nodes[0].install(vec![a, b], 10, WALL + 10, 10_000).unwrap();
    pump(&mut nodes, 10_000).unwrap();
    assert_eq!(
        nodes[0]
            .path_runtime
            .paths
            .route(path, 10)
            .unwrap()
            .lease_deadline_secs,
        20
    );
    assert_eq!(
        nodes[0]
            .path_transport(path, false, 10_000)
            .unwrap()
            .expires_at,
        20_000
    );
    assert!(nodes[0].path_transport(path, false, 19_999).is_ok());
    assert!(nodes[0].path_transport(path, false, 20_000).is_err());
}
