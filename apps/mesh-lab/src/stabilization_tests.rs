//! Frozen-baseline reproductions; the assertions describe the required stable behavior.
use crate::{
    Node,
    experiment::{WALL, pump, session, setup_hop},
    stream,
};
use mesh_core::{Error, control::Envelope};
use mesh_wire::{DataHeader, envelope::SignedFrame};

#[test]
fn missing_neighbor_keeps_existing_error_semantics() {
    let mut nodes = setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
    session(&mut nodes, 0, 2, 0).unwrap();
    let hops = vec![nodes[0].id(), nodes[2].id()];
    let result = nodes[0].install(hops, 60, WALL, 0);
    assert!(
        matches!(result, Err(Error::Invalid("NO_NEIGHBOR"))),
        "actual: {result:?}"
    );
    assert_eq!(nodes[0].resources().paths, 0);
}

#[test]
fn ipv4_profile_cannot_authorize_an_ipv6_oversized_egress() {
    let mut nodes = setup_hop(2, &[(0, 1)], true).unwrap();
    let ids: Vec<_> = nodes.iter().map(Node::id).collect();
    let remote = nodes[1].addresses().unwrap()[0];
    nodes[0].set_transport_mtu(ids[1], 0, remote, 1500).unwrap();
    let remote = nodes[0].addresses().unwrap()[0];
    nodes[1].set_transport_mtu(ids[0], 0, remote, 1500).unwrap();
    session(&mut nodes, 0, 1, 0).unwrap();
    let result = nodes[0].install_with_budget(ids, 60, 1472, WALL, 0);
    if let Ok(path) = result {
        pump(&mut nodes, 0).unwrap();
        let mut packet = vec![0; 1428];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&1388u16.to_be_bytes());
        let frames = nodes[0]
            .send_packet(path, &packet, 8, Some(true), 0)
            .unwrap();
        println!(
            "MTU_REPRO ipv6_udp_payload={} ipv6_wire={} counter={}",
            frames[0].len(),
            frames[0].len() + 48,
            DataHeader::decode(&frames[0]).unwrap().counter
        );
    }
    assert!(
        matches!(result, Err(Error::Invalid("PATH_MTU_EXCEEDED"))),
        "actual: {result:?}"
    );
}

#[test]
fn tcp_replacement_abort_uses_protocol_wall_clock() {
    let mut nodes = setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
    session(&mut nodes, 0, 2, 0).unwrap();
    let hops = nodes.iter().map(Node::id).collect();
    let path = nodes[0].install(hops, 60, WALL, 0).unwrap();
    pump(&mut nodes, 0).unwrap();
    assert!(nodes[0].is_active(path, 0));
    let a = nodes[0].id();
    let address = nodes[0].addresses().unwrap()[0];
    let (tcp, _other) = stream::lab_pair(1000).unwrap();
    nodes[1]
        .attach_tcp(a, 0, address, tcp, WALL + 1, 1000)
        .unwrap();
    let mut buffer = [0; 1472];
    let mut abort = None;
    for _ in 0..64 {
        let Ok((n, _)) = nodes[2].sockets[0].recv_from(&mut buffer) else {
            break;
        };
        if let Ok(frame) = SignedFrame::decode(&buffer[..n], 1200)
            && frame.header.message_type == 10
        {
            println!(
                "TCP_CLOCK_REPRO issued={} expires={} wall={WALL}",
                frame.issued, frame.expires
            );
            abort = Some(buffer[..n].to_vec());
            break;
        }
    }
    let frame = abort.expect("replacement must notify the surviving path leg");
    let verified = Envelope::decode(&frame, &nodes[2].trust, WALL + 1);
    assert!(verified.is_ok(), "actual: {verified:?}");
}
