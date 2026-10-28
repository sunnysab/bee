//! Passive loopback packet checks; no responder and no public bootstrap.
use super::*;
use crate::{common::AnnouncePeerRequestArguments, rpc::config::Config};
use std::{
    io::ErrorKind,
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

fn socket() -> KrpcSocket {
    KrpcSocket::new(&Config {
        client_only: true,
        bootstrap: Some(Vec::new()),
        bind_address: Some(Ipv4Addr::LOCALHOST),
        port: Some(0),
        ..Default::default()
    })
    .expect("loopback socket")
}

fn receiver() -> (UdpSocket, Node) {
    let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("passive receiver");
    receiver
        .set_read_timeout(Some(Duration::from_millis(100)))
        .expect("bounded read");
    let SocketAddr::V4(address) = receiver.local_addr().expect("bound socket") else {
        unreachable!()
    };
    let node = Node::new_with_token(Id::random(), address, b"token".as_ref().into());
    (receiver, node)
}

fn query() -> PutQuery {
    let target = Id::random();
    PutQuery::new(
        target,
        PutRequestSpecific::AnnouncePeer(AnnouncePeerRequestArguments {
            info_hash: target,
            port: 41000,
            implied_port: None,
        }),
        None,
        true,
    )
}

fn packets(receiver: &UdpSocket) -> usize {
    let mut count = 0;
    let mut bytes = [0; 2048];
    loop {
        match receiver.recv_from(&mut bytes) {
            Ok((len, _)) => {
                let message = crate::common::Message::from_bytes(&bytes[..len]).expect("real KRPC");
                assert!(matches!(
                    message.message_type,
                    crate::common::MessageType::Request(RequestSpecific {
                        request_type: RequestTypeSpecific::Put(_),
                        ..
                    })
                ));
                count += 1;
            }
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return count
            }
            Err(error) => panic!("passive receive failed: {error}"),
        }
    }
}

#[test]
fn none_and_live_guards_keep_the_normal_put_dispatch() {
    for guarded in [false, true] {
        let (receiver, node) = receiver();
        let mut socket = socket();
        let mut query = query();
        if guarded {
            query.set_guard(Some(Arc::new(|| true)));
        }
        query
            .start(&mut socket, &[node.clone(), node])
            .expect("permitted PUT");
        assert_eq!(packets(&receiver), 2);
        assert_eq!(query.inflight_requests.len(), 2);
    }
}

#[test]
fn a_revoked_guard_sends_nothing_before_start_or_after_budget_refill() {
    for before_start in [true, false] {
        let (receiver, node) = receiver();
        let mut socket = socket();
        let mut query = query();
        let allowed = Arc::new(AtomicBool::new(!before_start));
        query.set_guard(Some({
            let allowed = Arc::clone(&allowed);
            Arc::new(move || allowed.load(Ordering::Acquire))
        }));
        if before_start {
            assert!(matches!(
                query.start(&mut socket, &[node]),
                Err(PutError::Query(PutQueryError::Cancelled))
            ));
        } else {
            socket.drain_request_budget();
            query
                .start(&mut socket, &[node])
                .expect("registered pending PUT");
            assert_eq!(query.pending.len(), 1);
            allowed.store(false, Ordering::Release);
            socket.grant_request_credit(8);
            assert!(matches!(
                query.poll_completion(&mut socket),
                Err(PutError::Query(PutQueryError::Cancelled))
            ));
            assert!(query.pending.is_empty());
            assert!(query.inflight_requests.is_empty());
            allowed.store(true, Ordering::Release);
            assert!(
                matches!(
                    query.poll_completion(&mut socket),
                    Err(PutError::Query(PutQueryError::Cancelled))
                ),
                "a cancelled query must not revive when its callback becomes true again"
            );
        }
        assert_eq!(packets(&receiver), 0);
    }
}

#[test]
fn every_candidate_rechecks_and_cancellation_releases_committed_transactions() {
    let (receiver, node) = receiver();
    let mut socket = socket();
    let mut query = query();
    let checks = Arc::new(AtomicUsize::new(0));
    query.set_guard(Some({
        let checks = Arc::clone(&checks);
        // Permit start and one dispatch; the second candidate loses permission.
        Arc::new(move || checks.fetch_add(1, Ordering::AcqRel) < 2)
    }));
    query
        .start(&mut socket, &[node.clone(), node.clone(), node])
        .expect("start");
    assert_eq!(packets(&receiver), 1);
    let tids = query.inflight_requests.clone();
    assert_eq!(tids.len(), 1);
    assert!(socket.inflight(tids[0]));
    assert!(matches!(
        query.poll_completion(&mut socket),
        Err(PutError::Query(PutQueryError::Cancelled))
    ));
    assert!(!socket.inflight(tids[0]));
    assert!(query.pending.is_empty());
    assert!(query.inflight_requests.is_empty());
    socket.grant_request_credit(8);
    assert!(query.poll_completion(&mut socket).is_err());
    assert_eq!(packets(&receiver), 0);
}
