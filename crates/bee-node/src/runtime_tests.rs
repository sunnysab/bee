use crate::{experiment::setup_hop, runtime::handle};
use std::{
    net::UdpSocket,
    time::{Duration, Instant},
};

#[test]
fn async_hosts_keep_their_own_executor_instead_of_creating_a_second_runtime() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async {
        let owner = std::thread::current().id();
        let executed = handle()
            .spawn(async { std::thread::current().id() })
            .await
            .unwrap();
        assert_eq!(owner, executed);
        let mut nodes = setup_hop(1, &[], false).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(10), nodes[0].ready())
                .await
                .is_err()
        );
    });
}

#[test]
fn cancelled_udp_readiness_rearms_after_the_socket_is_drained() {
    handle().block_on(async {
        let mut nodes = setup_hop(1, &[], false).unwrap();
        let node = &mut nodes[0];
        let remote = node.addresses().unwrap()[0];
        assert!(
            tokio::time::timeout(Duration::from_millis(10), node.ready())
                .await
                .is_err()
        );
        let sender = UdpSocket::bind(if remote.is_ipv6() {
            "[::1]:0"
        } else {
            "127.0.0.1:0"
        })
        .unwrap();
        sender.send_to(b"invalid packet", remote).unwrap();
        tokio::time::timeout(Duration::from_secs(1), node.ready())
            .await
            .unwrap()
            .unwrap();
        node.poll(crate::experiment::WALL, 0).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(10), node.ready())
                .await
                .is_err()
        );
        sender.send_to(b"another packet", remote).unwrap();
        tokio::time::timeout(Duration::from_secs(1), node.ready())
            .await
            .unwrap()
            .unwrap();
    });
}

#[test]
fn authenticated_neighbors_progress_from_io_readiness_without_thread_sleeps() {
    handle().block_on(async {
        let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
        let ids = [nodes[0].id(), nodes[1].id()];
        nodes[0]
            .begin_neighbor(ids[1], crate::experiment::WALL, 0)
            .unwrap();
        let start = Instant::now();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let now = start.elapsed().as_millis() as u64;
                for node in &mut nodes {
                    node.poll(crate::experiment::WALL + now / 1000, now)
                        .unwrap();
                }
                if nodes[0].neighbor_epoch(ids[1]).is_some()
                    && nodes[1].neighbor_epoch(ids[0]).is_some()
                {
                    break;
                }
                let (left, right) = nodes.split_at_mut(1);
                tokio::select! {
                    result = left[0].ready() => result.unwrap(),
                    result = right[0].ready() => result.unwrap(),
                    _ = tokio::time::sleep(Duration::from_millis(20)) => {},
                }
            }
        })
        .await
        .unwrap();
    });
}

#[test]
fn replacing_a_registered_udp_socket_retires_its_readiness() {
    handle().block_on(async {
        let mut nodes = setup_hop(1, &[], false).unwrap();
        let node = &mut nodes[0];
        assert!(
            tokio::time::timeout(Duration::from_millis(10), node.ready())
                .await
                .is_err()
        );
        let old = node.addresses().unwrap()[0];
        let socket = UdpSocket::bind(if old.is_ipv6() {
            "[::1]:0"
        } else {
            "127.0.0.1:0"
        })
        .unwrap();
        socket.set_nonblocking(true).unwrap();
        node.replace_direct_socket(0, socket.into()).unwrap();
        let current = node.addresses().unwrap()[0];
        let sender = UdpSocket::bind(if current.is_ipv6() {
            "[::1]:0"
        } else {
            "127.0.0.1:0"
        })
        .unwrap();
        sender.send_to(b"new descriptor", current).unwrap();
        tokio::time::timeout(Duration::from_secs(1), node.ready())
            .await
            .unwrap()
            .unwrap();
        node.poll(crate::experiment::WALL, 0).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(10), node.ready())
                .await
                .is_err()
        );
    });
}
