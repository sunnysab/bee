//! Actor, cancellation and shutdown regressions.
//!
//! Every case binds `127.0.0.1:0`, uses an explicit (empty or private) bootstrap list and waits
//! for bounded conditions only. No DNS is resolved and no public node is contacted.

#![allow(deprecated)]

use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs, UdpSocket},
    sync::{Arc, Mutex, Once, OnceLock},
    thread,
    time::{Duration, Instant},
};

use crate::{
    common::{AnnouncePeerRequestArguments, Id, PutRequestSpecific},
    rpc::client_limits,
    Dht, PeersStatus, RequestError, Testnet,
};

use super::ControlMessage;

/// A strict client with the given explicit bootstrap addresses.
fn strict_client<T: ToSocketAddrs>(bootstrap: &[T]) -> Dht {
    Dht::builder()
        .bootstrap(bootstrap)
        .client_only()
        .port(0)
        .bind_address(Ipv4Addr::LOCALHOST)
        .build()
        .expect("a strict client must build on loopback")
}

/// A strict client with an explicit empty bootstrap list.
fn strict_isolated_client() -> Dht {
    Dht::builder()
        .no_bootstrap()
        .client_only()
        .port(0)
        .bind_address(Ipv4Addr::LOCALHOST)
        .build()
        .expect("a strict client must build on loopback")
}

/// A default (Adaptive) client with the given explicit bootstrap addresses.
fn default_client<T: ToSocketAddrs>(bootstrap: &[T]) -> Dht {
    Dht::builder()
        .bootstrap(bootstrap)
        .port(0)
        .bind_address(Ipv4Addr::LOCALHOST)
        .build()
        .expect("a default client must build on loopback")
}

/// A default (Adaptive) client with an explicit empty bootstrap list.
fn default_isolated_client() -> Dht {
    Dht::builder()
        .no_bootstrap()
        .port(0)
        .bind_address(Ipv4Addr::LOCALHOST)
        .build()
        .expect("a default client must build on loopback")
}

/// A bound socket that is never read, so every request to it stays unanswered.
fn blackhole() -> (UdpSocket, SocketAddrV4) {
    let socket = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("loopback bind");
    let address = match socket.local_addr().expect("local address") {
        SocketAddr::V4(address) => address,
        SocketAddr::V6(_) => unreachable!("loopback is ipv4"),
    };

    (socket, address)
}

/// Poll a condition with a bounded deadline.
fn wait_until(condition: impl FnMut() -> bool) -> bool {
    wait_until_for(Duration::from_secs(2), condition)
}

/// Poll a condition with an explicit, bounded deadline.
fn wait_until_for(timeout: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;

    while Instant::now() < deadline {
        if condition() {
            return true;
        }

        thread::sleep(Duration::from_millis(5));
    }

    false
}

/// Read a terminal status with a bounded wait, so a missing answer fails instead of hanging.
fn status_within(status: PeersStatus, timeout: Duration) -> Option<Result<(), RequestError>> {
    let (sender, receiver) = flume::bounded(1);

    thread::spawn(move || {
        let _ = sender.send(status.recv());
    });

    receiver.recv_timeout(timeout).ok()
}

/// Stop the actor's work intake so a bounded queue can be filled deterministically.
fn stall(dht: &Dht) {
    let (ack, receiver) = flume::bounded(1);
    dht.send_control(ControlMessage::Stall(true, ack))
        .expect("control channel must accept the stall request");

    receiver
        .recv_timeout(Duration::from_secs(2))
        .expect("the actor must acknowledge the stall request");
}

fn announce(info_hash: Id, port: u16) -> PutRequestSpecific {
    PutRequestSpecific::AnnouncePeer(AnnouncePeerRequestArguments {
        info_hash,
        port,
        implied_port: None,
    })
}

/// Counts the events that reach the *global* dispatcher, per emitting thread.
#[derive(Clone, Default)]
struct EventCounter(Arc<Mutex<HashMap<thread::ThreadId, usize>>>);

impl EventCounter {
    fn events_from(&self, thread: thread::ThreadId) -> usize {
        self.0
            .lock()
            .expect("event counter lock")
            .get(&thread)
            .copied()
            .unwrap_or(0)
    }
}

impl tracing::Subscriber for EventCounter {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, _: &tracing::Event<'_>) {
        let thread = thread::current().id();

        *self
            .0
            .lock()
            .expect("event counter lock")
            .entry(thread)
            .or_default() += 1;
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// The process-wide event counter, installed as the global dispatcher exactly once.
fn event_counter() -> EventCounter {
    static ONCE: Once = Once::new();
    static COUNTER: OnceLock<EventCounter> = OnceLock::new();

    ONCE.call_once(|| {
        let counter = EventCounter::default();

        tracing::subscriber::set_global_default(counter.clone())
            .expect("no other code in this test binary may install a global tracing subscriber");
        let _ = COUNTER.set(counter);
    });

    COUNTER.get().expect("event counter is installed").clone()
}

#[test]
fn actor_bound_strict_build_requires_explicit_bootstrap() {
    let error = Dht::builder()
        .client_only()
        .port(0)
        .bind_address(Ipv4Addr::LOCALHOST)
        .build()
        .expect_err("a strict node must not fall back to the default DNS bootstrap list");

    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);

    // `Some(vec![])` is an explicit list and stays usable as an isolated fixture.
    let isolated = strict_isolated_client();
    isolated
        .shutdown_timeout(Duration::from_secs(2))
        .expect("an isolated strict node must shut down");
}

#[test]
fn actor_bound_full_work_queue_still_cancels_and_shuts_down() {
    let dht = strict_isolated_client();
    let target = Id::random();

    stall(&dht);

    let mut streams = Vec::new();
    for _ in 0..client_limits::ACTOR_WORK_QUEUE {
        streams.push(dht.try_get_peers(Id::random()).expect("the queue has room"));
    }

    // The queue is full: the caller gets an explicit refusal instead of blocking the actor.
    assert!(
        matches!(dht.try_get_peers(Id::random()), Err(RequestError::Busy)),
        "a full work queue must refuse new work"
    );

    // Both go through the priority channel and the independent stop flag.
    dht.cancel(target)
        .expect("cancel must not need the work queue");
    dht.shutdown_timeout(Duration::from_secs(2))
        .expect("shutdown must not need the work queue");

    assert!(dht.counters().closed());
}

#[test]
fn actor_bound_active_entries_are_capped() {
    let (_sink, blackhole) = blackhole();
    let dht = strict_client(&[blackhole]);

    // Every query stays inflight on the silent bootstrap, so entries stay active.
    let mut streams = Vec::new();
    for _ in 0..(client_limits::MAX_ACTIVE_QUERIES + 3) {
        streams.push(dht.try_get_peers(Id::random()));
    }

    assert!(wait_until(|| {
        dht.counters().active_queries() as usize >= client_limits::MAX_ACTIVE_QUERIES
    }));

    assert_eq!(
        dht.counters().active_queries() as usize,
        client_limits::MAX_ACTIVE_QUERIES,
        "the combined GET + PUT budget must not grow past its fixed size"
    );
    assert!(
        dht.counters().rejected() > 0,
        "refused queries must be counted"
    );
}

#[test]
fn actor_bound_waiters_per_target_are_capped() {
    let (_sink, blackhole) = blackhole();
    let dht = strict_client(&[blackhole]);
    let target = Id::random();

    let mut streams = Vec::new();
    for _ in 0..(client_limits::MAX_WAITERS + 2) {
        streams.push(dht.try_get_peers(target));
    }

    assert!(wait_until(|| {
        dht.counters().waiters() as usize == client_limits::MAX_WAITERS
    }));
    assert!(dht.counters().rejected() > 0);
}

#[test]
fn actor_bound_slow_consumer_does_not_stall_the_actor() {
    let (_sink, blackhole) = blackhole();
    let dht = strict_client(&[blackhole]);

    // A consumer that never reads its stream.
    let unread = dht.try_get_peers(Id::random()).expect("the queue has room");

    assert!(wait_until(|| dht.counters().active_queries() > 0));

    // Results are pushed without blocking, so the priority channel still answers.
    let info = dht
        .try_info()
        .expect("a slow consumer must not stall the actor");
    assert!(!info.server_mode(), "a strict node never serves requests");

    drop(unread);
}

#[test]
fn actor_bound_dropped_result_stream_stops_its_query() {
    let (_sink, blackhole) = blackhole();
    let dht = strict_client(&[blackhole]);

    let (stream, status) = dht.try_get_peers(Id::random()).expect("the queue has room");

    assert!(wait_until(|| dht.counters().active_queries() > 0));

    // Both receivers are gone: nobody can observe this query any more.
    drop(stream);
    drop(status);

    assert!(
        wait_until(|| dht.counters().cancelled() > 0),
        "the last dropped receiver must cancel its query"
    );
}

#[test]
fn actor_bound_default_profile_keeps_a_dropped_query_running() {
    let (_sink, blackhole) = blackhole();
    let dht = default_client(&[blackhole]);

    let (stream, status) = dht.try_get_peers(Id::random()).expect("the queue has room");

    assert!(wait_until(|| dht.counters().active_queries() > 0));
    let cancelled = dht.counters().cancelled();

    drop(stream);
    drop(status);

    // The default profile keeps upstream behaviour: a dropped receiver never shortens a query,
    // so its results still feed the cache and the size estimates.
    thread::sleep(Duration::from_millis(150));

    assert_eq!(
        dht.counters().cancelled(),
        cancelled,
        "the default profile must not cancel a dropped query"
    );
    assert!(
        dht.counters().active_queries() > 0,
        "the default profile must let the query finish on its own"
    );
}

#[test]
fn actor_bound_dropped_put_waiter_drops_its_token_lookup() {
    let (_sink, blackhole) = blackhole();
    let dht = strict_client(&[blackhole]);

    // The PUT has no cached closest nodes, so it registers a token lookup of its own, and the
    // node adds its internal bootstrap lookup: three entries, all kept alive by the silence.
    let waiter = dht.put_inner(announce(Id::random(), 45_557), None);
    assert!(
        wait_until(|| dht.counters().active_queries() == 3),
        "token lookup, PUT and bootstrap lookup must all be active"
    );

    let cancelled = dht.counters().cancelled();
    drop(waiter);

    // The PUT and the token lookup it owned are both gone; only the internal bootstrap lookup,
    // which has no waiter and must survive, is left.
    assert!(
        wait_until_for(Duration::from_secs(1), || {
            dht.counters().active_queries() == 1
        }),
        "an orphaned token lookup must be released with its PUT"
    );
    assert!(
        dht.counters().cancelled() > cancelled,
        "releasing them must be counted as a cancellation"
    );
}

#[test]
fn actor_bound_put_reuses_an_existing_token_lookup() {
    let (_sink, blackhole) = blackhole();
    let dht = strict_client(&[blackhole]);
    let target = Id::random();

    // Three of four slots are taken, one of them by a lookup for the PUT's own target.
    let lookup = dht.try_get_peers(target).expect("the queue has room");
    let other = dht.try_get_peers(Id::random()).expect("the queue has room");
    assert!(wait_until(|| dht.counters().active_queries() == 3));

    let put = dht.put_inner(announce(target, 45_557), None);

    assert!(
        wait_until_for(Duration::from_secs(1), || {
            dht.counters().active_queries() == 4
        }),
        "an existing lookup for the same target must not cost a second slot"
    );
    assert!(
        matches!(put.try_recv(), Err(flume::TryRecvError::Empty)),
        "the PUT must be pending, not refused"
    );

    drop((lookup, other, put));
}

#[test]
fn actor_bound_put_does_not_replace_an_inflight_query() {
    let (_sink, blackhole) = blackhole();
    let dht = strict_client(&[blackhole]);
    let target = Id::random();

    let first = dht.put_inner(announce(target, 45_557), None);
    assert!(wait_until(|| dht.counters().active_queries() == 3));

    // The identical request is served by the running PUT: no new entry, no new deadline.
    let same = dht.put_inner(announce(target, 45_557), None);
    // A different request for the same target is refused instead of replacing it, which would
    // orphan the transaction ids the running query still holds.
    let different = dht.put_inner(announce(target, 45_558), None);

    let deadline = Instant::now() + Duration::from_secs(2);
    let mut refusal = None;

    while Instant::now() < deadline {
        if let Ok(result) = different.try_recv() {
            refusal = Some(result);
            break;
        }

        thread::sleep(Duration::from_millis(5));
    }

    assert!(
        matches!(refusal, Some(Err(_))),
        "a different request must be refused, got {refusal:?}"
    );
    assert!(
        matches!(same.try_recv(), Err(flume::TryRecvError::Empty)),
        "the identical request must be reused instead of restarting"
    );
    assert_eq!(
        dht.counters().active_queries(),
        3,
        "no running query may be replaced"
    );

    drop((first, same));
}

#[test]
fn actor_bound_try_get_peers_reports_terminal_status() {
    let (_sink, blackhole) = blackhole();

    // Refused for the fixed query budget: an empty stream is never mistaken for "no peers".
    let full = strict_client(&[blackhole]);
    let mut keep = Vec::new();
    for _ in 0..(client_limits::MAX_ACTIVE_QUERIES + 2) {
        keep.push(full.try_get_peers(Id::random()));
    }
    assert!(wait_until(|| full.counters().rejected() > 0));

    let (stream, status) = full
        .try_get_peers(Id::random())
        .expect("the work queue has room");
    let end = status_within(status, Duration::from_secs(2));
    assert!(
        matches!(end, Some(Err(RequestError::Busy))),
        "a budget refusal must be reported, got {end:?}"
    );

    drop(stream);
    drop(keep);

    // Cancelled explicitly while the query is still running.
    let live = strict_client(&[blackhole]);
    let target = Id::random();
    let (stream, status) = live.try_get_peers(target).expect("the work queue has room");
    assert!(wait_until(|| live.counters().active_queries() > 0));

    live.cancel(target)
        .expect("cancel must not need the work queue");

    let end = status_within(status, Duration::from_secs(2));
    assert!(
        matches!(end, Some(Err(RequestError::Cancelled))),
        "a cancellation must be reported, got {end:?}"
    );

    drop(stream);

    // Normal end: the query finishes on its own, with no peers and no error.
    let isolated = strict_isolated_client();
    let (stream, status) = isolated
        .try_get_peers(Id::random())
        .expect("the work queue has room");

    let end = status_within(status, Duration::from_secs(2));
    assert!(
        matches!(end, Some(Ok(()))),
        "a query that ends on its own must report success, got {end:?}"
    );
    assert_eq!(stream.count(), 0, "there is no peer in an isolated network");
}

#[test]
fn actor_bound_multi_clone_close_stops_the_actor() {
    let dht = strict_isolated_client();
    let counters = std::sync::Arc::clone(&dht.counters);

    let clones = (0..3).map(|_| dht.clone()).collect::<Vec<_>>();
    drop(clones);

    assert!(
        !counters.snapshot().closed(),
        "dropping clones must not stop a node that is still in use"
    );

    drop(dht);

    assert!(
        counters.snapshot().closed(),
        "the last drop must stop and reap the actor thread"
    );
}

#[test]
fn actor_bound_repeated_start_and_shutdown() {
    for round in 0..10 {
        let dht = strict_isolated_client();

        dht.shutdown_timeout(Duration::from_secs(2))
            .unwrap_or_else(|error| panic!("shutdown of round {round} failed: {error:?}"));

        assert!(dht.counters().closed(), "round {round} left its actor open");
    }
}

#[test]
fn actor_bound_safe_api_after_shutdown_reports_errors() {
    let dht = strict_isolated_client();

    dht.shutdown_timeout(Duration::from_secs(2))
        .expect("shutdown must finish in time");

    assert!(dht.try_info().is_err());
    assert!(dht.cancel(Id::random()).is_err());
    assert!(dht.try_announce_peer(Id::random(), Some(1)).is_err());
    assert!(dht.try_get_peers(Id::random()).is_err());
}

#[test]
fn actor_bound_stop_refuses_later_work_and_drains_what_was_queued() {
    let dht = strict_isolated_client();

    // Keep the work intake closed, so the request below is accepted and then never handled: the
    // queue of a stopped actor keeps its messages alive instead of dropping them.
    stall(&dht);

    let (peers, status) = dht
        .try_get_peers(Id::random())
        .expect("a running actor must accept the request");

    dht.shutdown.request_stop();

    // Stop already requested: queueing would hand out a response channel nobody can answer.
    assert!(
        matches!(dht.try_get_peers(Id::random()), Err(RequestError::Closed)),
        "work accepted after the stop must be refused, not queued"
    );

    // The request queued before the stop is rejected, so its caller cannot block for good.
    assert!(
        matches!(
            status_within(status, Duration::from_secs(2)),
            Some(Err(RequestError::Closed))
        ),
        "a request queued before the stop must be rejected"
    );

    let (sender, receiver) = flume::bounded(1);

    thread::spawn(move || {
        let _ = sender.send(peers.count());
    });

    assert_eq!(
        receiver.recv_timeout(Duration::from_secs(2)),
        Ok(0),
        "the peer stream of a rejected request must end instead of blocking"
    );
}

#[test]
fn actor_bound_shutdown_releases_the_socket() {
    let dht = strict_isolated_client();
    let port = dht.try_info().expect("running actor").local_addr().port();

    dht.shutdown_timeout(Duration::from_secs(2))
        .expect("shutdown must finish in time");

    let rebound = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    assert!(
        rebound.is_ok(),
        "the actor socket must be closed once shutdown_timeout returned Ok"
    );
}

#[test]
fn actor_bound_strict_actor_stays_out_of_the_global_collector() {
    let counter = event_counter();

    let strict = strict_isolated_client();
    let strict_thread = strict.actor_thread_id();

    // `Dht::new` only returns after the actor answered its probe, which is after it logged.
    assert_eq!(
        counter.events_from(strict_thread),
        0,
        "a strict actor must not hand its KRPC messages or targets to the global collector"
    );

    // Positive control: the default profile keeps the upstream logging.
    let default = default_isolated_client();
    let default_thread = default.actor_thread_id();

    assert!(
        counter.events_from(default_thread) > 0,
        "a default node must keep logging through the global collector"
    );
}

#[test]
fn actor_bound_strict_client_reads_and_announces_on_testnet() {
    let testnet = Testnet::builder(3).build().expect("local testnet");
    let dht = strict_client(&testnet.bootstrap);
    let info_hash = Id::random();
    let peer_port = 45_555;

    // A strict PUT starts by looking up the tokens it needs; the announce only succeeds when
    // that dependent lookup was kept alive instead of pruned as an orphan.
    let mut announced = None;
    let deadline = Instant::now() + Duration::from_secs(10);

    while Instant::now() < deadline {
        match dht.try_announce_peer(info_hash, Some(peer_port)) {
            Ok(target) => {
                announced = Some(target);
                break;
            }
            Err(RequestError::Busy) => thread::sleep(Duration::from_millis(20)),
            Err(error) => panic!("strict announce failed: {error:?}"),
        }
    }

    assert_eq!(
        announced,
        Some(info_hash),
        "a strict announce with an explicit port must succeed on a local testnet"
    );

    let mut found = false;
    let deadline = Instant::now() + Duration::from_secs(10);

    while Instant::now() < deadline && !found {
        match dht.try_get_peers(info_hash) {
            Ok((stream, _status)) => found = stream.flatten().any(|peer| peer.port() == peer_port),
            Err(RequestError::Busy) => thread::sleep(Duration::from_millis(20)),
            Err(error) => panic!("strict get_peers failed: {error:?}"),
        }
    }

    assert!(
        found,
        "the announced peer must be readable through the strict client"
    );
}
