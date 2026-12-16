use bee_core::RpcFailure;

#[test]
fn runtime_persistence_failure_blocks_next_poll_and_member_send_boundary() {
    let mut lab = crate::autonomy::tests::Lab::new(2);
    let destination = lab.nodes[0].id();
    lab.nodes[1].connect_mesh(destination).unwrap();
    lab.pump(0, 5000);
    let peer = lab.nodes[1].id();
    assert!(lab.nodes[1].session_epoch(destination).is_some());
    assert!(!lab.nodes[1].mesh_paths(destination, 5000).is_empty());
    let path = lab.nodes[1]
        .install(vec![peer, destination], 30, 1005, 5000)
        .unwrap();
    lab.pump(5000, 5000);
    assert!(lab.nodes[1].is_active(path, 5000));
    let first = crate::autonomy::tests::Lab::ipv4(1, 0, b"positive control");
    let second = crate::autonomy::tests::Lab::ipv4(1, 0, b"queued before persistence failure");
    lab.nodes[1]
        .send_packet(path, &first, 8, None, 5000)
        .unwrap();
    lab.nodes[1]
        .send_packet(path, &second, 8, None, 5000)
        .unwrap();
    lab.pump(5000, 5000);
    assert_eq!(lab.nodes[0].resources().inbox, 2);
    let received = lab.nodes[0].receive_ip().unwrap();
    assert_eq!(received.peer, peer);
    assert_eq!(received.packet, first);
    assert_eq!(lab.nodes[0].resources().inbox, 1);
    assert_eq!(lab.nodes[0].inbox.front().unwrap().packet, second);
    let receiver = &mut lab.nodes[0];
    let e = receiver.enrollment.as_mut().unwrap();
    e.authorization
        .use_read_only_file_for_test(&lab.dir.join("0.auth"))
        .unwrap();
    assert!(e.authorization.deny(peer).is_err());
    assert!(receiver.receive_ip().is_none());
    assert_eq!(receiver.resources().inbox, 0);
    let resources = receiver.autonomy_resources().unwrap();
    assert!(!resources.authorization_healthy);
    assert!(resources.durable_floors > 0);
    assert!(matches!(
        receiver.check_member_lease(peer, 1000, false),
        Err(bee_core::Error::Rpc(RpcFailure::AuthorizationStorePoisoned))
    ));
    assert!(matches!(
        receiver.poll(1001, 1000),
        Err(bee_core::Error::Rpc(RpcFailure::AuthorizationStorePoisoned))
    ));
}
