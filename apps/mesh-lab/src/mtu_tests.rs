//! Kernel error accounting is checked only inside an explicitly owned network namespace.
use crate::{
    Node,
    experiment::{WALL, pump, session, setup_hop},
};
use mesh_core::Error;
use std::os::fd::AsRawFd;

#[test]
#[ignore = "requires owned user/net namespace with loopback MTU 1280"]
fn kernel_emsgsize_is_propagated_without_success_accounting() {
    assert!(std::env::var_os("MESH_LAB_OWNED_NETNS_OPT_IN").is_some());
    let map = std::fs::read_to_string("/proc/self/uid_map").unwrap();
    assert_ne!(
        map.split_whitespace().collect::<Vec<_>>(),
        ["0", "0", "4294967295"]
    );
    let mut nodes = setup_hop(2, &[(0, 1)], true).unwrap();
    let ids: Vec<_> = nodes.iter().map(Node::id).collect();
    let addresses: Vec<_> = nodes.iter().map(|node| node.addresses().unwrap()).collect();
    // The effective route shrank after the operator's last 1500-byte declaration.
    // An OS error must remain an error even if the static PMTU profile is now stale.
    for (a, b) in [(0, 1), (1, 0)] {
        for (socket, &remote) in addresses[b].iter().enumerate() {
            nodes[a]
                .set_transport_mtu(ids[b], socket, remote, 1500)
                .unwrap();
        }
    }
    session(&mut nodes, 0, 1, 0).unwrap();
    let path = nodes[0]
        .install_with_budget(ids, 60, 1452, WALL, 0)
        .unwrap();
    pump(&mut nodes, 0).unwrap();
    assert!(nodes[0].is_active(path, 0));
    let enabled: libc::c_int = 1;
    // SAFETY: the socket owns a live IPv6 UDP fd; the pointer and size describe one c_int.
    let configured = unsafe {
        libc::setsockopt(
            nodes[0].sockets[1].as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_DONTFRAG,
            &enabled as *const _ as *const libc::c_void,
            std::mem::size_of_val(&enabled) as libc::socklen_t,
        )
    };
    assert_eq!(configured, 0, "{}", std::io::Error::last_os_error());
    let mut packet = vec![0; 1280];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&1240u16.to_be_bytes());
    let before = (
        nodes[0].stats.sent_data,
        nodes[0].stats.wire_sent_data,
        nodes[0].stats.udp_sent_frames,
    );
    let result = nodes[0].send_packet(path, &packet, 8, Some(true), 0);
    assert!(
        matches!(&result,Err(Error::Io(error)) if error.raw_os_error()==Some(libc::EMSGSIZE)),
        "{result:?}"
    );
    assert_eq!(
        (
            nodes[0].stats.sent_data,
            nodes[0].stats.wire_sent_data,
            nodes[0].stats.udp_sent_frames
        ),
        before
    );
    pump(&mut nodes, 0).unwrap();
    assert!(nodes[1].receive_ip().is_none());
    // A failed send burns its Counter; the next smaller packet must never reuse nonce zero.
    let mut smaller = vec![0; 40];
    smaller[0] = 0x60;
    let frames = nodes[0]
        .send_packet(path, &smaller, 8, Some(true), 1)
        .unwrap();
    assert_eq!(
        mesh_wire::DataHeader::decode(&frames[0]).unwrap().counter,
        1
    );
    pump(&mut nodes, 1).unwrap();
    assert_eq!(nodes[1].receive_ip().unwrap().packet, smaller);
}
