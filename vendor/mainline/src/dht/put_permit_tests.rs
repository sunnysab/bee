//! Guard registration, dependent-token cancellation and close use the real actor.
use super::*;
use std::{
    io::ErrorKind,
    net::{SocketAddr, UdpSocket},
    sync::atomic::AtomicBool,
    time::Instant,
};

fn until(mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while !predicate() {
        assert!(
            Instant::now() < deadline,
            "actor did not reach the expected state"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

fn passive_client() -> (Dht, UdpSocket) {
    let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("passive loopback socket");
    receiver
        .set_nonblocking(true)
        .expect("nonblocking observation");
    let SocketAddr::V4(address) = receiver.local_addr().expect("bound socket") else {
        unreachable!()
    };
    let dht = Dht::builder()
        .client_only()
        .bind_address(Ipv4Addr::LOCALHOST)
        .port(0)
        .bootstrap(&[address])
        .request_timeout(Duration::from_secs(10))
        .build()
        .expect("client actor");
    (dht, receiver)
}

fn put_count(receiver: &UdpSocket) -> usize {
    let mut count = 0;
    let mut bytes = [0; 2048];
    loop {
        match receiver.recv_from(&mut bytes) {
            Ok((len, _)) => {
                let message =
                    crate::common::Message::from_bytes(&bytes[..len]).expect("KRPC packet");
                if matches!(
                    message.message_type,
                    crate::common::MessageType::Request(crate::common::RequestSpecific {
                        request_type: crate::common::RequestTypeSpecific::Put(_),
                        ..
                    })
                ) {
                    count += 1;
                }
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => return count,
            Err(error) => panic!("passive observation failed: {error}"),
        }
    }
}

fn stall(dht: &Dht, enabled: bool) {
    let (ack, observed) = flume::bounded(1);
    dht.send_control(ControlMessage::Stall(enabled, ack))
        .expect("control queue");
    observed
        .recv_timeout(Duration::from_secs(2))
        .expect("stall acknowledgement");
}

#[test]
fn a_guard_revoked_before_actor_registration_never_creates_a_put() {
    let (dht, receiver) = passive_client();
    stall(&dht, true);
    let allowed = Arc::new(AtomicBool::new(true));
    let caller = thread::spawn({
        let client = dht.clone();
        let allowed = Arc::clone(&allowed);
        move || {
            client.try_announce_peer_guarded(
                Id::random(),
                Some(41000),
                Some(Arc::new(move || allowed.load(Ordering::Acquire))),
            )
        }
    });
    until(|| dht.work.len() == 1);
    allowed.store(false, Ordering::Release);
    stall(&dht, false);
    assert!(matches!(
        caller.join().expect("caller"),
        Err(RequestError::Cancelled)
    ));
    until(|| dht.counters().waiters() == 0 && dht.counters().active_queries() <= 1);
    assert_eq!(put_count(&receiver), 0);
    dht.shutdown_timeout(Duration::from_secs(2))
        .expect("confirmed shutdown");
}

#[test]
fn revocation_during_token_wait_cancels_the_query_and_releases_its_dependency() {
    let (dht, receiver) = passive_client();
    let allowed = Arc::new(AtomicBool::new(true));
    let caller = thread::spawn({
        let client = dht.clone();
        let allowed = Arc::clone(&allowed);
        move || {
            client.try_announce_peer_guarded(
                Id::random(),
                Some(41000),
                Some(Arc::new(move || allowed.load(Ordering::Acquire))),
            )
        }
    });
    until(|| dht.counters().waiters() == 1 && dht.counters().active_queries() >= 2);
    let cancelled = dht.counters().cancelled();
    allowed.store(false, Ordering::Release);
    assert!(matches!(
        caller.join().expect("caller"),
        Err(RequestError::Cancelled)
    ));
    until(|| dht.counters().waiters() == 0 && dht.counters().active_queries() <= 1);
    assert!(dht.counters().cancelled() > cancelled);
    assert_eq!(put_count(&receiver), 0);
    // A new registration fits after cancellation, rather than leaking the query budget.
    allowed.store(true, Ordering::Release);
    let retry = thread::spawn({
        let client = dht.clone();
        let allowed = Arc::clone(&allowed);
        move || {
            client.try_announce_peer_guarded(
                Id::random(),
                Some(41001),
                Some(Arc::new(move || allowed.load(Ordering::Acquire))),
            )
        }
    });
    until(|| dht.counters().waiters() == 1);
    allowed.store(false, Ordering::Release);
    assert!(matches!(
        retry.join().expect("retry caller"),
        Err(RequestError::Cancelled)
    ));
    until(|| dht.counters().waiters() == 0 && dht.counters().active_queries() <= 1);
    assert_eq!(put_count(&receiver), 0);
    dht.shutdown_timeout(Duration::from_secs(2))
        .expect("confirmed shutdown");
}

#[test]
fn revoking_a_put_keeps_an_independently_waited_lookup_alive() {
    let (dht, receiver) = passive_client();
    let target = Id::random();
    #[allow(deprecated)]
    let (peers, status) = dht.try_get_peers(target).expect("independent lookup");
    until(|| dht.counters().waiters() == 1);
    let allowed = Arc::new(AtomicBool::new(true));
    let caller = thread::spawn({
        let client = dht.clone();
        let allowed = Arc::clone(&allowed);
        move || {
            client.try_announce_peer_guarded(
                target,
                Some(41000),
                Some(Arc::new(move || allowed.load(Ordering::Acquire))),
            )
        }
    });
    until(|| dht.counters().waiters() == 2);
    allowed.store(false, Ordering::Release);
    assert!(matches!(
        caller.join().expect("caller"),
        Err(RequestError::Cancelled)
    ));
    until(|| dht.counters().waiters() == 1);
    assert!(
        dht.counters().active_queries() >= 1,
        "the independent GET was cancelled"
    );
    dht.cancel(target)
        .expect("explicitly end the remaining lookup");
    assert!(matches!(status.recv(), Err(RequestError::Cancelled)));
    drop(peers);
    assert_eq!(put_count(&receiver), 0);
    dht.shutdown_timeout(Duration::from_secs(2))
        .expect("confirmed shutdown");
}

#[test]
fn shutdown_ends_a_guarded_token_wait_and_releases_the_socket() {
    let (dht, receiver) = passive_client();
    let address = dht.try_info().expect("actor info").local_addr();
    let caller = thread::spawn({
        let client = dht.clone();
        move || client.try_announce_peer_guarded(Id::random(), Some(41000), Some(Arc::new(|| true)))
    });
    until(|| dht.counters().waiters() == 1);
    dht.request_shutdown();
    assert!(matches!(
        caller.join().expect("caller"),
        Err(RequestError::Cancelled)
    ));
    dht.shutdown_timeout(Duration::from_secs(2))
        .expect("confirmed shutdown");
    assert!(dht.counters().closed());
    assert!(UdpSocket::bind(address).is_ok());
    assert_eq!(put_count(&receiver), 0);
}
