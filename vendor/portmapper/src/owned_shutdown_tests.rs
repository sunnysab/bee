//! Deterministic owned-shutdown tests. All transports and listener futures are in memory.

use super::*;
use crate::binding_tests::{bound_lo, pmp_address_response, pmp_map_response};
use igd_next::aio::controlled::{Datagram, Factory, IoFuture, Protocol as IoProtocol, Purpose};
use std::{
    future::{Future, pending, poll_fn},
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Condvar, Mutex as StdMutex,
        atomic::{AtomicBool, AtomicUsize},
    },
    task::{Context, Poll},
};
use tokio::runtime::{Builder, Runtime};
use tokio_util::task::TaskTracker;

fn disabled() -> Config {
    Config {
        enable_upnp: false,
        enable_pcp: false,
        enable_nat_pmp: false,
        protocol: Protocol::Udp,
    }
}

fn test_binding() -> GatewayBinding {
    bound_lo(Ipv4Addr::new(192, 0, 2, 2), Ipv4Addr::new(192, 0, 2, 1))
}

/// Deliberately bypass new_bound: it would open a real kernel event subscription.
fn bound_client<F, Fut>(main: F) -> Client
where
    F: FnOnce(Service) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let (service_tx, service_rx) = mpsc::channel(BOUND_CHANNEL_CAPACITY);
    let (control, control_rx) = watch::channel(Control::Run);
    let (stop, stop_rx) = watch::channel(false);
    let metrics = Arc::new(Metrics::default());
    let (service, port_mapping, mapping_info) = Service::new(
        disabled(),
        Some(Arc::new(test_binding())),
        service_rx,
        Some(control_rx),
        Some(stop_rx),
        metrics.clone(),
    );
    let binding_state = service.binding_tx.subscribe();
    let mapping_snapshot = service.snapshot_tx.subscribe();
    let active = service.active.clone();
    let tasks = service.tasks.clone();
    let release_failed = service.release_failed.clone();
    let handle = tokio::spawn(main(service));
    Client {
        port_mapping,
        mapping_info,
        binding_state,
        mapping_snapshot,
        service_tx,
        metrics,
        service: Arc::new(ServiceHandle {
            _abort_on_drop: None,
            join: Mutex::new(Some(handle)),
            tasks,
            shutdown_failed: Default::default(),
            release_failed,
            stop: Some(stop),
            control: Some(control),
            active,
        }),
    }
}

async fn assert_pending<F: Future + ?Sized>(mut future: Pin<&mut F>) {
    poll_fn(|cx| {
        assert!(future.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
}

fn workers() -> Runtime {
    Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

#[derive(Default)]
struct DropGate {
    released: StdMutex<bool>,
    wake: Condvar,
    finished: AtomicBool,
}

impl DropGate {
    fn release(&self) {
        *self.released.lock().unwrap() = true;
        self.wake.notify_all();
    }
}

struct BlockingDrop {
    gate: Arc<DropGate>,
    entered: Option<oneshot::Sender<()>>,
}

impl Drop for BlockingDrop {
    fn drop(&mut self) {
        let _ = self.entered.take().unwrap().send(());
        let mut released = self.gate.released.lock().unwrap();
        while !*released {
            released = self.gate.wake.wait(released).unwrap();
        }
        self.gate.finished.store(true, Ordering::Release);
    }
}

/// Declare this after the resource/task, so assertion unwind releases before dropping it.
struct ReleaseOnDrop(Arc<DropGate>);
impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.release();
    }
}

fn blocking_drop() -> (BlockingDrop, oneshot::Receiver<()>, Arc<DropGate>) {
    let gate = Arc::new(DropGate::default());
    let (entered, receiver) = oneshot::channel();
    (
        BlockingDrop {
            gate: gate.clone(),
            entered: Some(entered),
        },
        receiver,
        gate,
    )
}

#[tokio::test]
async fn unbound_shutdown_and_wait_is_not_bound() {
    let client = Client::new(Config {
        enable_upnp: false,
        enable_pcp: false,
        enable_nat_pmp: false,
        protocol: Protocol::Udp,
    });

    assert!(matches!(
        client.shutdown_and_wait().await,
        Err(BindingError::NotBound { .. })
    ));
    drop(client);
}

#[tokio::test]
async fn normal_stop_and_clones_share_the_same_main_join() {
    let (release, held) = oneshot::channel();
    let client = bound_client(|service| async move {
        held.await.unwrap();
        service.run().await;
    });
    let clone = client.clone();
    let mut first = Box::pin(client.shutdown_and_wait());
    let mut second = Box::pin(clone.shutdown_and_wait());
    assert_pending(first.as_mut()).await;
    assert_pending(second.as_mut()).await;
    assert_eq!(client.service.active.load(Ordering::Acquire), STOPPED);
    assert!(*client.service.stop.as_ref().unwrap().borrow());
    release.send(()).unwrap();
    let (first, second) = tokio::join!(first, second);
    first.unwrap();
    second.unwrap();
    assert!(client.service.join.lock().await.is_none());
    let tasks = client.service.tasks.as_ref().unwrap();
    assert!(tasks.is_closed() && tasks.is_empty());
    client.shutdown_and_wait().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn owned_wait_has_no_old_shutdown_deadline_or_main_abort() {
    let (release, held) = oneshot::channel();
    let client = bound_client(|service| async move {
        held.await.unwrap();
        service.run().await;
    });
    let mut wait = Box::pin(client.shutdown_and_wait());
    assert_pending(wait.as_mut()).await;
    tokio::time::advance(SHUTDOWN_TIMEOUT * 2).await;
    assert_pending(wait.as_mut()).await;
    assert!(!client.service.shutdown_failed.load(Ordering::Relaxed));
    release.send(()).unwrap();
    wait.await.unwrap();
}

#[tokio::test]
async fn cancelling_owned_wait_preserves_the_occupied_main_slot() {
    let (release, held) = oneshot::channel();
    let client = bound_client(|service| async move {
        held.await.unwrap();
        service.run().await;
    });
    let mut wait = Box::pin(client.shutdown_and_wait());
    assert_pending(wait.as_mut()).await;
    drop(wait);
    assert!(client.service.join.lock().await.is_some());
    let mut retry = Box::pin(client.shutdown_and_wait());
    assert_pending(retry.as_mut()).await;
    release.send(()).unwrap();
    retry.await.unwrap();
}

#[tokio::test]
async fn empty_main_slot_still_waits_for_children_after_cancellation() {
    let (main_done, main_done_rx) = oneshot::channel();
    let client = bound_client(|service| async move {
        drop(service);
        main_done.send(()).unwrap();
    });
    let tasks = client.service.tasks.as_ref().unwrap();
    let (release, held) = oneshot::channel();
    let child = crate::task::spawn(async move { held.await.unwrap() }, Some(tasks));
    // On this current-thread runtime the main poll has returned before this receiver resumes.
    main_done_rx.await.unwrap();
    let mut wait = Box::pin(client.shutdown_and_wait());
    assert_pending(wait.as_mut()).await;
    assert!(tasks.is_closed() && !tasks.is_empty());
    drop(wait);
    assert!(client.service.join.lock().await.is_none());
    let mut retry = Box::pin(client.shutdown_and_wait());
    assert_pending(retry.as_mut()).await;
    release.send(()).unwrap();
    child.await.unwrap();
    retry.await.unwrap();
}

#[tokio::test]
async fn owned_wait_records_a_main_panic_and_preserves_the_error_on_reentry() {
    let client = bound_client(|service| async move {
        drop(service);
        panic!("injected main panic");
    });
    assert!(matches!(
        client.shutdown_and_wait().await,
        Err(BindingError::ShutdownTimeout { .. })
    ));
    assert!(client.service.join.lock().await.is_none());
    assert!(client.service.shutdown_failed.load(Ordering::Relaxed));
    assert!(matches!(
        client.shutdown_and_wait().await,
        Err(BindingError::ShutdownTimeout { .. })
    ));
}

#[test]
fn main_panic_does_not_return_sticky_error_before_child_drop_finishes() {
    let runtime = workers();
    runtime.block_on(async {
        let client = bound_client(|service| async move {
            drop(service);
            panic!("injected main panic");
        });
        let (resource, entered, gate) = blocking_drop();
        let (started, started_rx) = oneshot::channel();
        let child = crate::task::spawn(
            async move {
                let _resource = resource;
                started.send(()).unwrap();
                pending::<()>().await;
            },
            client.service.tasks.as_ref(),
        );
        let _release = ReleaseOnDrop(gate.clone());
        started_rx.await.unwrap();
        child.abort_handle().abort();
        entered.await.unwrap();
        assert!(matches!(
            client.shutdown().await,
            Err(BindingError::ShutdownTimeout { .. })
        ));
        assert!(client.service.join.lock().await.is_none());
        let mut wait = Box::pin(client.shutdown_and_wait());
        assert_pending(wait.as_mut()).await;
        assert!(!gate.finished.load(Ordering::Acquire));
        gate.release();
        assert!(child.await.unwrap_err().is_cancelled());
        assert!(matches!(
            wait.await,
            Err(BindingError::ShutdownTimeout { .. })
        ));
        assert!(gate.finished.load(Ordering::Acquire));
        assert!(matches!(
            client.shutdown_and_wait().await,
            Err(BindingError::ShutdownTimeout { .. })
        ));
    });
}

#[test]
fn old_bounded_abort_is_sticky_but_owned_wait_finishes_child_destruction() {
    let runtime = workers();
    let clock = Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    clock.block_on(async {
        let client = bound_client(|service| async move {
            let _service = service;
            pending::<()>().await;
        });
        let (resource, entered, gate) = blocking_drop();
        let (started, started_rx) = oneshot::channel();
        let child = {
            let _runtime = runtime.enter();
            crate::task::spawn(
                async move {
                    let _resource = resource;
                    started.send(()).unwrap();
                    pending::<()>().await;
                },
                client.service.tasks.as_ref(),
            )
        };
        let _release = ReleaseOnDrop(gate.clone());
        started_rx.await.unwrap();
        let mut bounded = Box::pin(client.shutdown());
        assert_pending(bounded.as_mut()).await;
        tokio::time::advance(SHUTDOWN_TIMEOUT).await;
        assert!(matches!(
            bounded.await,
            Err(BindingError::ShutdownTimeout { .. })
        ));
        assert!(client.service.join.lock().await.is_some());
        assert_eq!(client.service.active.load(Ordering::Acquire), STOPPED);
        client.update_local_port(NonZeroU16::new(45000).unwrap());
        assert_eq!(client.service.active.load(Ordering::Acquire), STOPPED);
        child.abort_handle().abort();
        entered.await.unwrap();
        let mut wait = Box::pin(client.shutdown_and_wait());
        assert_pending(wait.as_mut()).await;
        assert!(!gate.finished.load(Ordering::Acquire));
        gate.release();
        assert!(child.await.unwrap_err().is_cancelled());
        assert!(matches!(
            wait.await,
            Err(BindingError::ShutdownTimeout { .. })
        ));
        assert!(gate.finished.load(Ordering::Acquire));
        assert!(matches!(
            client.shutdown().await,
            Err(BindingError::ShutdownTimeout { .. })
        ));
    });
}

#[tokio::test(start_paused = true)]
async fn old_lock_wait_timeout_does_not_become_a_sticky_main_failure() {
    let (release, held) = oneshot::channel();
    let client = bound_client(|service| async move {
        held.await.unwrap();
        service.run().await;
    });
    let lock = client.service.join.lock().await;
    let mut bounded = Box::pin(client.shutdown());
    assert_pending(bounded.as_mut()).await;
    tokio::time::advance(SHUTDOWN_TIMEOUT).await;
    assert!(matches!(
        bounded.await,
        Err(BindingError::ShutdownTimeout { .. })
    ));
    assert!(!client.service.shutdown_failed.load(Ordering::Relaxed));
    let clone = client.clone();
    let mut owned = Box::pin(clone.shutdown_and_wait());
    assert_pending(owned.as_mut()).await;
    drop(lock);
    assert_pending(owned.as_mut()).await;
    release.send(()).unwrap();
    owned.await.unwrap();
    client.shutdown().await.unwrap();
}

struct NeverPolled {
    _resource: BlockingDrop,
}
impl Future for NeverPolled {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        panic!("a child aborted before its first poll must not be polled");
    }
}

#[test]
fn child_registration_precedes_its_first_poll_and_survives_abort_drop() {
    let runtime = workers();
    let unpolled_runtime = Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let client = bound_client(|service| async move { drop(service) });
        let (resource, entered, gate) = blocking_drop();
        let child = {
            let _runtime = unpolled_runtime.enter();
            crate::task::spawn(
                NeverPolled {
                    _resource: resource,
                },
                client.service.tasks.as_ref(),
            )
        };
        let _release = ReleaseOnDrop(gate.clone());
        assert!(!client.service.tasks.as_ref().unwrap().is_empty());
        child.abort_handle().abort();
        let driver = tokio::task::spawn_blocking(move || unpolled_runtime.block_on(child));
        entered.await.unwrap();
        let mut wait = Box::pin(client.shutdown_and_wait());
        assert_pending(wait.as_mut()).await;
        gate.release();
        assert!(driver.await.unwrap().unwrap_err().is_cancelled());
        wait.await.unwrap();
        assert!(gate.finished.load(Ordering::Acquire));
    });
}

#[test]
fn completed_unclaimed_output_is_dropped_before_its_tracking_token() {
    let runtime = workers();
    let producer = Builder::new_current_thread().enable_all().build().unwrap();
    let client = {
        let _runtime = runtime.enter();
        bound_client(|service| async move { drop(service) })
    };
    let tasks = client.service.tasks.clone().unwrap();
    let (resource, entered, gate) = blocking_drop();
    let (returned, returned_rx) = oneshot::channel();
    let child = {
        let _runtime = producer.enter();
        crate::task::spawn(
            async move {
                returned.send(()).unwrap();
                resource
            },
            Some(&tasks),
        )
    };
    let _release = ReleaseOnDrop(gate.clone());
    producer.block_on(async {
        // A current-thread producer cannot resume this receiver until the task's poll has returned.
        returned_rx.await.unwrap();
        assert!(child.abort_handle().is_finished());
    });
    assert_eq!(tasks.len(), 1, "only the unclaimed output token remains");
    runtime.block_on(async {
        let dropper = tokio::task::spawn_blocking(move || drop(child));
        entered.await.unwrap();
        let mut wait = Box::pin(client.shutdown_and_wait());
        assert_pending(wait.as_mut()).await;
        assert_eq!(
            tasks.len(),
            1,
            "value destruction must still retain the token"
        );
        gate.release();
        dropper.await.unwrap();
        wait.await.unwrap();
        assert!(gate.finished.load(Ordering::Acquire));
        assert!(tasks.is_empty());
    });
}

#[tokio::test]
async fn listener_initial_and_replacement_helpers_use_the_same_tracker() {
    let tasks = TaskTracker::new();
    for _ in 0..2 {
        let (started, started_rx) = oneshot::channel();
        let listener = network::Listener::spawn(
            async move {
                started.send(()).unwrap();
                pending::<()>().await;
            },
            Some(&tasks),
        );
        assert_eq!(tasks.len(), 1, "listener registration is synchronous");
        started_rx.await.unwrap();
        listener.stop().await;
        assert!(tasks.is_empty());
    }
    tasks.close();
    tasks.wait().await;
}

#[derive(Debug)]
struct MemoryFactory {
    binding: GatewayBinding,
    permits: tokio::sync::Semaphore,
    sent: mpsc::UnboundedSender<Vec<u8>>,
    opened: AtomicUsize,
    dropped: AtomicUsize,
    fail_cleanup: AtomicBool,
    cleanup_attempts: AtomicUsize,
    cleanup_attempted: tokio::sync::Notify,
}

#[derive(Debug)]
struct MemoryDatagram {
    factory: Arc<MemoryFactory>,
    reply: StdMutex<Option<Vec<u8>>>,
}

// The Arc wrapper lets each in-memory datagram report its own destruction to the test.
#[derive(Debug)]
struct MemoryTransport(Arc<MemoryFactory>);

impl Factory for MemoryTransport {
    fn datagram(
        &self,
        binding: &GatewayBinding,
        protocol: IoProtocol,
        _: Purpose,
    ) -> io::Result<Box<dyn Datagram>> {
        assert_eq!(binding, &self.0.binding);
        assert_eq!(protocol, IoProtocol::NatPmp);
        self.0.opened.fetch_add(1, Ordering::AcqRel);
        Ok(Box::new(MemoryDatagram {
            factory: self.0.clone(),
            reply: StdMutex::new(None),
        }))
    }
}

impl Drop for MemoryDatagram {
    fn drop(&mut self) {
        self.factory.dropped.fetch_add(1, Ordering::AcqRel);
    }
}

impl Datagram for MemoryDatagram {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok((self.factory.binding.local_addr, 46000).into())
    }
    fn connect(&self, target: SocketAddr) -> io::Result<()> {
        assert_eq!(target, (self.factory.binding.gateway_addr, 5351).into());
        Ok(())
    }
    fn send<'a>(&'a self, bytes: &'a [u8]) -> IoFuture<'a, usize> {
        Box::pin(async move {
            if self.factory.fail_cleanup.load(Ordering::Acquire)
                && bytes.len() == 12
                && bytes[8..12] == [0; 4]
            {
                assert_eq!(bytes, &[0, 1, 0, 0, 0xaf, 0xc8, 0, 0, 0, 0, 0, 0]);
                self.factory.cleanup_attempts.fetch_add(1, Ordering::AcqRel);
                self.factory.cleanup_attempted.notify_one();
                return Err(io::Error::other("injected NAT-PMP cleanup send failure"));
            }
            let response = match bytes {
                [0, 0] => pmp_address_response(Ipv4Addr::new(203, 0, 113, 7)),
                [0, 1, ..] if bytes.len() == 12 => pmp_map_response(
                    u16::from_be_bytes([bytes[4], bytes[5]]),
                    42424,
                    u32::from_be_bytes(bytes[8..12].try_into().unwrap()).min(60),
                ),
                _ => panic!("unexpected in-memory NAT-PMP request"),
            };
            *self.reply.lock().unwrap() = Some(response);
            let _ = self.factory.sent.send(bytes.to_vec());
            Ok(bytes.len())
        })
    }
    fn recv<'a>(&'a self, bytes: &'a mut [u8]) -> IoFuture<'a, usize> {
        Box::pin(async move {
            self.factory.permits.acquire().await.unwrap().forget();
            let reply = self.reply.lock().unwrap().take().unwrap();
            assert!(reply.len() <= bytes.len());
            bytes[..reply.len()].copy_from_slice(&reply);
            Ok(reply.len())
        })
    }
}

fn memory_factory() -> (Arc<MemoryFactory>, mpsc::UnboundedReceiver<Vec<u8>>) {
    let (sent, receiver) = mpsc::unbounded_channel();
    (
        Arc::new(MemoryFactory {
            binding: test_binding(),
            permits: tokio::sync::Semaphore::new(0),
            sent,
            opened: AtomicUsize::new(0),
            dropped: AtomicUsize::new(0),
            fail_cleanup: AtomicBool::new(false),
            cleanup_attempts: AtomicUsize::new(0),
            cleanup_attempted: tokio::sync::Notify::new(),
        }),
        receiver,
    )
}

fn configure_mapping_service(service: &mut Service, factory: Arc<MemoryFactory>) {
    service.config.enable_nat_pmp = true;
    service.io_factory = Some(Arc::new(MemoryTransport(factory)));
    service.local_port = NonZeroU16::new(45000);
    service.binding_revision = 7;
    service.binding_tx.send_replace(BindingState {
        revision: 7,
        valid: true,
    });
    service.full_probe.last_nat_pmp = Some(Instant::now());
}

#[tokio::test]
async fn real_create_renew_and_probe_spawns_register_before_pending_memory_io() {
    let (_sender, receiver) = mpsc::channel(1);
    let (mut service, _, _) = Service::new(
        disabled(),
        Some(Arc::new(test_binding())),
        receiver,
        None,
        None,
        Default::default(),
    );
    let (factory, mut sent) = memory_factory();
    configure_mapping_service(&mut service, factory.clone());
    let tasks = service.tasks.clone().unwrap();
    for renewal in [false, true] {
        if renewal {
            let (ip, port) = service.current_mapping.external().unwrap();
            service.renew_mapping(ip, port);
        } else {
            service.get_mapping(None);
        }
        assert_eq!(
            tasks.len(),
            2,
            "future and unclaimed-output lifetimes registered"
        );
        let request = sent.recv().await.unwrap();
        assert_eq!(request.len(), 12);
        assert!(service.mapping_task.is_some());
        assert_eq!(
            factory.dropped.load(Ordering::Acquire),
            usize::from(renewal)
        );
        factory.permits.add_permits(2);
        let task = service.mapping_task.take().unwrap();
        service.on_mapping_result(task.await).await;
        assert_eq!(sent.recv().await.unwrap(), [0, 0]);
        assert!(
            tasks.is_empty(),
            "consumed output transfers ownership to Service"
        );
        assert!(service.current_mapping.current().is_some());
        assert_eq!(
            factory.dropped.load(Ordering::Acquire),
            1 + usize::from(renewal)
        );
    }
    service.full_probe.last_nat_pmp = None;
    let (result, result_rx) = oneshot::channel();
    service.probe_request(result);
    assert_eq!(tasks.len(), 2);
    assert_eq!(sent.recv().await.unwrap(), [0, 0]);
    assert!(service.probing_task.is_some());
    assert_eq!(factory.dropped.load(Ordering::Acquire), 2);
    factory.permits.add_permits(1);
    let (task, waiters) = service.probing_task.take().unwrap();
    service.on_probe_result(Ok(task.await.unwrap()), waiters);
    assert!(result_rx.await.unwrap().unwrap().nat_pmp);
    assert!(tasks.is_empty());
    assert_eq!(factory.dropped.load(Ordering::Acquire), 3);
    service.shutdown().await;
    assert_eq!(factory.opened.load(Ordering::Acquire), 4);
    assert_eq!(factory.dropped.load(Ordering::Acquire), 4);
}

#[tokio::test]
async fn deactivate_cleanup_send_failure_must_make_bounded_shutdown_fail() {
    let (factory, mut sent) = memory_factory();
    factory.permits.add_permits(2);
    factory.fail_cleanup.store(true, Ordering::Release);
    let (installed, installed_rx) = oneshot::channel();
    let client = bound_client({
        let factory = factory.clone();
        move |mut service| async move {
            configure_mapping_service(&mut service, factory);
            service.get_mapping(None);
            let task = service.mapping_task.take().unwrap();
            service.on_mapping_result(task.await).await;
            assert!(service.current_mapping.current().is_some());
            installed.send(()).unwrap();
            service.run().await;
        }
    });
    installed_rx.await.unwrap();
    assert_eq!(sent.recv().await.unwrap().len(), 12);
    assert_eq!(sent.recv().await.unwrap(), [0, 0]);
    assert!(client.watch_mapping_info().borrow().is_some());

    client.deactivate();
    factory.cleanup_attempted.notified().await;
    let clone = client.clone();
    let result = client.shutdown().await;
    assert_eq!(factory.cleanup_attempts.load(Ordering::Acquire), 1);
    assert!(
        sent.try_recv().is_err(),
        "no deletion was accepted by the transport"
    );
    assert_eq!(factory.opened.load(Ordering::Acquire), 2);
    assert_eq!(factory.dropped.load(Ordering::Acquire), 2);
    assert!(client.service.tasks.as_ref().unwrap().is_empty());
    assert!(
        matches!(&result, Err(BindingError::ReleaseFailed { .. })),
        "an attempted release failure must be reported, got {result:?}"
    );
    assert!(client.service.release_failed.load(Ordering::Acquire));
    assert!(
        !client.service.shutdown_failed.load(Ordering::Relaxed),
        "the service itself stopped and joined normally"
    );
    // The definite release failure is sticky: the join is gone, so both waits only report it.
    assert!(
        matches!(
            clone.shutdown_and_wait().await,
            Err(BindingError::ReleaseFailed { .. })
        ),
        "the owned wait reports the same release failure"
    );
    assert!(
        matches!(
            client.shutdown().await,
            Err(BindingError::ReleaseFailed { .. })
        ),
        "a later bounded stop cannot hide the release failure"
    );
    assert_eq!(
        factory.cleanup_attempts.load(Ordering::Acquire),
        1,
        "the sticky error adds no retry"
    );
}

#[tokio::test]
async fn consumed_mapping_releases_token_but_main_service_still_owns_it() {
    let (factory, mut sent) = memory_factory();
    factory.permits.add_permits(2);
    let (consumed, consumed_rx) = oneshot::channel();
    let (release, held) = oneshot::channel();
    let client = bound_client({
        let factory = factory.clone();
        move |mut service| async move {
            configure_mapping_service(&mut service, factory);
            service.get_mapping(None);
            let task = service.mapping_task.take().unwrap();
            service.on_mapping_result(task.await).await;
            assert!(service.tasks.as_ref().unwrap().is_empty());
            assert!(service.current_mapping.current().is_some());
            consumed.send(()).unwrap();
            held.await.unwrap();
            service.shutdown().await;
        }
    });
    consumed_rx.await.unwrap();
    assert_eq!(sent.recv().await.unwrap().len(), 12);
    assert_eq!(sent.recv().await.unwrap(), [0, 0]);
    let mut wait = Box::pin(client.shutdown_and_wait());
    assert_pending(wait.as_mut()).await;
    assert!(client.service.tasks.as_ref().unwrap().is_empty());
    assert_eq!(factory.opened.load(Ordering::Acquire), 1);
    release.send(()).unwrap();
    wait.await.unwrap();
    let cleanup = sent.recv().await.unwrap();
    assert_eq!(&cleanup[8..12], &[0; 4]);
    assert_eq!(factory.opened.load(Ordering::Acquire), 2);
    assert_eq!(factory.dropped.load(Ordering::Acquire), 2);
}
