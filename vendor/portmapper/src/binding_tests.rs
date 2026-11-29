//! Tests for bound port mapping clients.
//!
//! They use only the `lo` device: the client and the stub server are plain loopback addresses in
//! `127.0.0.0/8`, on the fixed port mapping port 5351. Each test that needs that port uses its own
//! loopback address, so the tests can run in parallel. No real router, gateway or public address is
//! involved, and nothing here is skipped depending on the environment.

use std::{
    net::{Ipv4Addr, SocketAddrV4},
    num::NonZeroU16,
    time::Duration,
};

use tokio::net::UdpSocket;

use super::*;

/// Port both PCP and NAT-PMP servers listen on.
const SERVER_PORT: u16 = 5351;

pub(super) fn bound_lo(local: Ipv4Addr, gateway: Ipv4Addr) -> GatewayBinding {
    GatewayBinding {
        local_addr: local,
        gateway_addr: gateway,
        interface: "lo".to_string(),
    }
}

pub(super) fn request_guard() -> RequestGuard {
    let (tx, _) = watch::channel(BindingState {
        revision: 0,
        valid: true,
    });
    RequestGuard::new(move || {
        let state = *tx.borrow();
        assert!(state.valid && state.revision == 0);
        Ok(())
    })
}

/// Stub server that plays the router on its loopback address.
pub(super) async fn stub(gateway: Ipv4Addr) -> UdpSocket {
    UdpSocket::bind((gateway, SERVER_PORT))
        .await
        .expect("the stub server can bind the port mapping port")
}

pub(super) async fn next_request(
    server: &UdpSocket,
    buf: &mut [u8],
) -> (usize, std::net::SocketAddr) {
    tokio::time::timeout(Duration::from_secs(2), server.recv_from(buf))
        .await
        .expect("the stub receives a request in time")
        .expect("the stub can receive")
}

/// NAT-PMP map response, 16 bytes.
pub(super) fn pmp_map_response(
    private_port: u16,
    external_port: u16,
    lifetime_seconds: u32,
) -> Vec<u8> {
    let mut buf = vec![0u8, 0x80 | 1, 0, 0];
    buf.extend_from_slice(&0u32.to_be_bytes());
    buf.extend_from_slice(&private_port.to_be_bytes());
    buf.extend_from_slice(&external_port.to_be_bytes());
    buf.extend_from_slice(&lifetime_seconds.to_be_bytes());
    buf
}

/// NAT-PMP external address response, 12 bytes.
pub(super) fn pmp_address_response(public_ip: Ipv4Addr) -> Vec<u8> {
    let mut buf = vec![0u8, 0x80, 0, 0];
    buf.extend_from_slice(&0u32.to_be_bytes());
    buf.extend_from_slice(&public_ip.octets());
    buf
}

#[tokio::test]
async fn closing_the_binding_state_reader_revokes_the_last_valid_value() {
    let mut client = Client::new(Config {
        enable_upnp: false,
        enable_pcp: false,
        enable_nat_pmp: false,
        protocol: Protocol::Udp,
    });
    let (sender, reader) = watch::channel(BindingState {
        revision: 8,
        valid: true,
    });
    client.binding_state = reader;
    let live = client.watch_binding_state();
    assert!(client.binding_state().valid);
    sender.send_replace(BindingState {
        revision: 9,
        valid: true,
    });
    drop(sender);
    assert!(
        !client.binding_state().valid,
        "closure revokes before any Node tick"
    );
    assert_eq!(client.binding_state().revision, 9);
    assert!(
        !read_binding(&live).valid,
        "an unseen last valid update is not authority after closure"
    );
}

#[tokio::test]
async fn bound_socket_uses_the_bound_source_and_device() {
    let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a loopback server binds");
    let server_addr = server.local_addr().expect("has a local address");
    let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 5), Ipv4Addr::LOCALHOST);

    let client = binding::udp(Some(&bound), bound.local_addr).expect("a bound socket binds on lo");
    client.connect(server_addr).expect("the socket connects");
    client.send(b"ping").await.expect("the request is sent");

    let mut buf = [0u8; 8];
    let (read, from) = next_request(&server, &mut buf).await;
    assert_eq!(&buf[..read], b"ping");
    assert_eq!(
        from.ip(),
        bound.local_addr,
        "the request leaves from the bound address, not the default route"
    );
}

#[test]
fn unknown_interface_fails_instead_of_falling_back() {
    let bound = GatewayBinding {
        local_addr: Ipv4Addr::new(127, 0, 0, 6),
        gateway_addr: Ipv4Addr::LOCALHOST,
        interface: "no-such-device".to_string(),
    };
    assert!(
        bound.validate().is_ok(),
        "the name is well formed, so the kernel is what rejects it"
    );
    assert!(
        binding::udp(Some(&bound), bound.local_addr).is_err(),
        "a socket that cannot be pinned to its device must not be created"
    );
}

#[test]
fn mismatched_egress_is_rejected_before_io() {
    let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 7), Ipv4Addr::new(127, 0, 0, 8));
    let other = Ipv4Addr::new(127, 0, 0, 9);

    assert!(binding::check(Some(&bound), bound.local_addr, bound.gateway_addr).is_ok());
    assert!(binding::check(Some(&bound), other, bound.gateway_addr).is_err());
    assert!(binding::check(Some(&bound), bound.local_addr, other).is_err());
    // without a binding there is nothing to enforce
    assert!(binding::check(None, other, other).is_ok());
    assert!(
        check_request(None, None).is_ok(),
        "ordinary requests keep the default path"
    );
    assert!(
        check_request(Some(&bound), None).is_err(),
        "bound requests cannot omit the live guard"
    );
}

#[tokio::test]
async fn new_bound_rejects_unsupported_configuration() {
    let tcp = Config {
        protocol: Protocol::Tcp,
        ..Config::default()
    };
    let err = Client::new_bound(
        tcp,
        bound_lo(Ipv4Addr::new(127, 0, 0, 10), Ipv4Addr::LOCALHOST),
    )
    .expect_err("bound clients are UDP only");
    assert!(matches!(err, BindingError::UnsupportedTransport { .. }));

    let invalid = GatewayBinding {
        local_addr: Ipv4Addr::UNSPECIFIED,
        gateway_addr: Ipv4Addr::LOCALHOST,
        interface: "lo".to_string(),
    };
    let err = Client::new_bound(Config::default(), invalid)
        .expect_err("an unspecified local address is not a binding");
    assert!(matches!(err, BindingError::InvalidBinding { .. }));
}

#[test]
fn new_bound_outside_a_runtime_returns_an_error() {
    let err = Client::new_bound(
        Config::default(),
        bound_lo(Ipv4Addr::new(127, 0, 0, 11), Ipv4Addr::LOCALHOST),
    )
    .expect_err("a bound client needs a runtime");
    assert!(matches!(err, BindingError::NoRuntime { .. }));
}

#[test]
fn ownership_tag_is_random_and_bounded() {
    let first = upnp::ownership_tag();
    let second = upnp::ownership_tag();
    assert_ne!(first, second, "each client gets its own tag");
    assert!(first.is_ascii(), "a description stays ASCII");
    assert!(first.len() <= 64, "a description fits what gateways accept");
}

#[tokio::test]
async fn pmp_maps_through_the_bound_egress() {
    let gateway = Ipv4Addr::new(127, 0, 0, 1);
    let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 2), gateway);
    let server = stub(gateway).await;
    let local_port = NonZeroU16::new(45_000).expect("not zero");

    let stub_bound = bound.clone();
    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 32];
        let (read, from) = next_request(&server, &mut buf).await;
        assert_eq!(buf[1], 1, "a UDP map request");
        assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 45_000);
        assert_eq!(
            from.ip(),
            stub_bound.local_addr,
            "sent from the bound address"
        );
        assert_eq!(read, 12, "a NAT-PMP map request has no extra payload");
        server
            .send_to(&pmp_map_response(45_000, 42_424, 7_200), from)
            .await
            .expect("the stub answers");

        let (_read, from) = next_request(&server, &mut buf).await;
        server
            .send_to(&pmp_address_response(Ipv4Addr::new(203, 0, 113, 7)), from)
            .await
            .expect("the stub answers");
    });

    let mapping = nat_pmp::Mapping::new(
        Protocol::Udp,
        bound.local_addr,
        local_port,
        gateway,
        None,
        Some(&bound),
        Some(&request_guard()),
    )
    .await
    .expect("the stub grants a mapping");
    server_task.await.expect("the stub task ends");

    let info = mapping.info();
    assert_eq!(info.protocol, MappingProtocol::NatPmp);
    assert_eq!(info.transport, Protocol::Udp);
    assert_eq!(info.local, SocketAddrV4::new(bound.local_addr, 45_000));
    assert_eq!(
        info.external,
        SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 7), 42_424),
        "the external port the server granted is kept, not replaced by the local one"
    );
    assert_eq!(info.lease, Some(Duration::from_secs(7_200)));
    assert_eq!(info.gateway_binding.as_ref(), Some(&bound));
}

#[tokio::test]
async fn pmp_rejects_a_zero_lifetime_lease() {
    let gateway = Ipv4Addr::new(127, 0, 0, 3);
    let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 4), gateway);
    let server = stub(gateway).await;
    let local_port = NonZeroU16::new(45_001).expect("not zero");

    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 32];
        let (_read, from) = next_request(&server, &mut buf).await;
        server
            .send_to(&pmp_map_response(45_001, 42_425, 0), from)
            .await
            .expect("the stub answers");
    });

    let err = nat_pmp::Mapping::new(
        Protocol::Udp,
        bound.local_addr,
        local_port,
        gateway,
        None,
        Some(&bound),
        Some(&request_guard()),
    )
    .await
    .expect_err("a lease of zero seconds would make every renewal a no-op");
    assert!(matches!(err, nat_pmp::Error::ZeroLifetime { .. }));
    server_task.await.expect("the stub task ends");
}

#[tokio::test]
async fn pmp_release_keeps_the_transport_and_uses_the_bound_egress() {
    let gateway = Ipv4Addr::new(127, 0, 0, 5);
    let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 6), gateway);
    let server = stub(gateway).await;
    let local_port = NonZeroU16::new(45_002).expect("not zero");

    let stub_bound = bound.clone();
    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 32];
        let (_read, from) = next_request(&server, &mut buf).await;
        assert_eq!(buf[1], 2, "a TCP map request, as asked for");
        assert_eq!(from.ip(), stub_bound.local_addr);
        let mut response = pmp_map_response(45_002, 42_426, 7_200);
        response[1] = 0x80 | 2;
        server
            .send_to(&response, from)
            .await
            .expect("the stub answers");

        let (_read, from) = next_request(&server, &mut buf).await;
        server
            .send_to(&pmp_address_response(Ipv4Addr::new(203, 0, 113, 7)), from)
            .await
            .expect("the stub answers");

        let (_read, from) = next_request(&server, &mut buf).await;
        assert_eq!(buf[1], 2, "the release keeps the TCP opcode of the mapping");
        assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 45_002);
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 0, "no suggested port");
        assert_eq!(
            u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]),
            0,
            "a zero lifetime deletes the mapping"
        );
        assert_eq!(from.ip(), stub_bound.local_addr);
    });

    // a mapping only ever uses the transport it was created with, so a bound client that was
    // asked for TCP must release with the TCP opcode
    let mapping = nat_pmp::Mapping::new(
        Protocol::Tcp,
        bound.local_addr,
        local_port,
        gateway,
        None,
        Some(&bound),
        Some(&request_guard()),
    )
    .await
    .expect("the stub grants a mapping");
    mapping
        .release(Some(&bound))
        .await
        .expect("the release is sent");
    server_task.await.expect("the stub task ends");
}

#[tokio::test]
async fn pcp_renew_and_release_reuse_the_nonce() {
    let gateway = Ipv4Addr::new(127, 0, 0, 7);
    let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 8), gateway);
    let server = stub(gateway).await;
    let local_port = NonZeroU16::new(45_003).expect("not zero");
    let nonce = [7u8; 12];

    let mapping = pcp::test_support::mapping(
        Protocol::Udp,
        bound.local_addr,
        local_port,
        gateway,
        nonce,
        Some(bound.clone()),
    );

    let stub_bound = bound.clone();
    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        let (read, from) = next_request(&server, &mut buf).await;
        assert_eq!(buf[0], 2, "PCP version");
        assert_eq!(buf[1], 1, "a MAP request");
        assert_ne!(
            u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            0,
            "a renewal asks for a lifetime"
        );
        assert_eq!(
            &buf[24..36],
            nonce.as_slice(),
            "the renewal keeps the nonce, so it modifies the same mapping"
        );
        assert!(read > 36, "the map request carries its payload");
        assert_eq!(
            from.ip(),
            stub_bound.local_addr,
            "sent from the bound address"
        );
        // an announce response is not a mapping, which is enough to end the renewal attempt
        server
            .send_to(
                &[
                    2u8, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                ],
                from,
            )
            .await
            .expect("the stub answers");

        let (read, from) = next_request(&server, &mut buf).await;
        assert_eq!(buf[1], 1, "a MAP request");
        assert_eq!(
            u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            0,
            "a release deletes the mapping"
        );
        assert_eq!(
            &buf[24..36],
            nonce.as_slice(),
            "the release uses the nonce of the mapping"
        );
        assert!(read > 36);
        assert_eq!(from.ip(), stub_bound.local_addr);
    });

    assert!(
        mapping
            .renew(Some(&bound), Some(&request_guard()))
            .await
            .is_err(),
        "an announce response is not a mapping"
    );
    mapping
        .release(Some(&bound))
        .await
        .expect("the release is sent");
    server_task.await.expect("the stub task ends");
}

#[tokio::test]
async fn a_coalesced_deactivate_and_run_revalidates_before_resuming() {
    let client = Client::new_bound(
        Config {
            enable_upnp: false,
            enable_pcp: false,
            enable_nat_pmp: false,
            protocol: Protocol::Udp,
        },
        bound_lo(Ipv4Addr::new(127, 0, 0, 130), Ipv4Addr::new(127, 0, 0, 131)),
    )
    .unwrap();
    let revision = client.binding_state().revision;
    client.deactivate();
    client.update_local_port(NonZeroU16::new(45_130).unwrap());
    assert!(
        !client.binding_state().valid,
        "Run cannot reuse the old active epoch"
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let state = client.binding_state();
            if state.valid && state.revision > revision {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("coalesced control resumes only after a new kernel validation");
    client.shutdown().await.unwrap();
}

#[tokio::test]
async fn cancelled_shutdown_keeps_the_join_handle() {
    let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 41), Ipv4Addr::new(127, 0, 0, 42));
    let client = Client::new_bound(Config::default(), bound).expect("valid binding");
    client.shutdown().await.expect("the real service stops");
    let gate = std::sync::Arc::new(tokio::sync::Notify::new());
    let task_gate = gate.clone();
    *client.service.join.lock().await = Some(tokio::spawn(async move {
        task_gate.notified().await;
    }));
    assert!(
        tokio::time::timeout(Duration::from_millis(20), client.shutdown())
            .await
            .is_err()
    );
    assert!(
        client.service.join.lock().await.is_some(),
        "cancelling the waiter must not detach the service"
    );
    gate.notify_one();
    client
        .shutdown()
        .await
        .expect("a later caller still joins the task");
}

#[tokio::test]
async fn concurrent_shutdowns_join_the_same_teardown() {
    let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 31), Ipv4Addr::new(127, 0, 0, 32));
    let client = Client::new_bound(Config::default(), bound).expect("the binding is usable");
    let clone = client.clone();

    // hold the join guard, so neither shutdown can return before the teardown is confirmed
    let held = client.service.join.lock().await;
    let first = tokio::spawn({
        let client = client.clone();
        async move { client.shutdown().await }
    });
    let second = tokio::spawn(async move { clone.shutdown().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert!(
        !first.is_finished(),
        "a shutdown waits for the teardown it started"
    );
    assert!(
        !second.is_finished(),
        "a second shutdown cannot report a service that is still running as stopped"
    );
    drop(held);

    first
        .await
        .expect("the task ends")
        .expect("the service stops");
    second
        .await
        .expect("the task ends")
        .expect("the shared service is stopped");

    // both returned only once the service task had ended, which is when the info sender goes away
    let mut info = client.watch_mapping_info();
    let ended = tokio::time::timeout(Duration::from_secs(1), async {
        while info.changed().await.is_ok() {}
    })
    .await;
    assert!(
        ended.is_ok(),
        "shutdown returns only after the service ended"
    );

    // a stopped service stays stopped
    client.deactivate();
    client.procure_mapping();
}

#[tokio::test]
async fn a_stop_is_not_overridden_by_later_control() {
    let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 33), Ipv4Addr::new(127, 0, 0, 34));
    let client = Client::new_bound(Config::default(), bound).expect("the binding is usable");

    // the service has not been polled yet, so these writes are all it sees on its first tick
    client
        .service
        .stop
        .as_ref()
        .expect("a bound client has a stop channel")
        .send_replace(true);
    client.update_local_port(NonZeroU16::new(45_030).expect("not zero"));
    client.deactivate();

    let handle = client
        .service
        .join
        .lock()
        .await
        .take()
        .expect("the service task is owned by the client");
    tokio::time::timeout(Duration::from_secs(1), handle)
        .await
        .expect("a stop is final, so later Run/Deactivate cannot keep the service alive")
        .expect("the service task ends without a panic");
}

#[tokio::test]
async fn full_work_queue_preserves_deactivation_until_a_port_update_is_delivered() {
    // Drive the service by hand so the work queue cannot drain before the failed update.
    let binding = bound_lo(Ipv4Addr::LOCALHOST, Ipv4Addr::new(127, 0, 0, 2));
    let (service_tx, service_rx) = mpsc::channel(BOUND_CHANNEL_CAPACITY);
    let (control, control_rx) = watch::channel(Control::Run);
    let (mut service, port_mapping, mapping_info) = Service::new(
        Config::default(),
        Some(Arc::new(binding)),
        service_rx,
        Some(control_rx),
        None,
        Default::default(),
    );
    service.network_managed = true;
    let client = Client {
        port_mapping,
        mapping_info,
        binding_state: service.binding_tx.subscribe(),
        mapping_snapshot: service.snapshot_tx.subscribe(),
        service_tx,
        metrics: service.metrics.clone(),
        service: Arc::new(ServiceHandle {
            _abort_on_drop: None,
            join: Mutex::new(None),
            tasks: service.tasks.clone(),
            shutdown_failed: Default::default(),
            release_failed: service.release_failed.clone(),
            stop: None,
            control: Some(control),
            active: service.active.clone(),
        }),
    };

    let old_port = NonZeroU16::new(45_010).unwrap();
    client.update_local_port(old_port);
    let msg = service.rx.try_recv().unwrap();
    service.handle_msg(msg).await;
    assert_eq!(service.local_port, Some(old_port));

    for _ in 0..BOUND_CHANNEL_CAPACITY {
        client.update_local_port(old_port);
    }
    assert_eq!(service.rx.len(), BOUND_CHANNEL_CAPACITY);
    client.deactivate();
    let new_port = NonZeroU16::new(45_011).unwrap();
    client.update_local_port(new_port);
    assert_eq!(
        wait_control(&mut service.control).await,
        Some(Control::Deactivate),
        "a rejected update must not overwrite the pending deactivation"
    );
    service.update_local_port(None).await;

    for _ in 0..BOUND_CHANNEL_CAPACITY {
        let msg = service.rx.try_recv().unwrap();
        service.handle_msg(msg).await;
    }
    assert_eq!(service.local_port, None, "old queued work stays fenced");
    assert_eq!(service.active.load(Ordering::Acquire), INACTIVE);
    assert!(service.listener.is_none());

    client.update_local_port(new_port);
    let msg = service.rx.try_recv().unwrap();
    assert_eq!(
        *service.control.as_mut().unwrap().borrow_and_update(),
        Control::Run
    );
    assert_eq!(service.active.load(Ordering::Acquire), INACTIVE);
    service.handle_msg(msg).await;
    assert_eq!(service.local_port, Some(new_port));
    assert_eq!(service.active.load(Ordering::Acquire), ACTIVE);
    assert!(service.listener.is_some());
    service.shutdown().await;
}

#[tokio::test]
async fn shutdown_survives_a_full_work_queue_and_is_shared() {
    let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 9), Ipv4Addr::new(127, 0, 0, 10));
    let client = Client::new_bound(Config::default(), bound).expect("the binding is usable");
    let clone = client.clone();

    // keep the service busy and its work queue full
    for port in 45_010..45_040u16 {
        let port = NonZeroU16::new(port).expect("not zero");
        client.update_local_port(port);
        clone.update_local_port(port);
    }

    let started = std::time::Instant::now();
    client.shutdown().await.expect("the service stops");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "stopping is not delayed by the work queue"
    );

    // the clone shares the service, which is already stopped
    clone
        .shutdown()
        .await
        .expect("a stopped service is not an error");
    // and it can still be used without panicking
    clone.deactivate();
    clone.procure_mapping();
}

#[tokio::test]
async fn a_mapping_of_an_older_generation_is_released() {
    let gateway = Ipv4Addr::new(127, 0, 0, 36);
    let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 35), gateway);
    let server = stub(gateway).await;
    let local_port = NonZeroU16::new(45_040).expect("not zero");

    let stub_bound = bound.clone();
    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 32];
        let (_read, from) = next_request(&server, &mut buf).await;
        server
            .send_to(&pmp_map_response(45_040, 42_440, 7_200), from)
            .await
            .expect("the stub answers");
        let (_read, from) = next_request(&server, &mut buf).await;
        server
            .send_to(&pmp_address_response(Ipv4Addr::new(203, 0, 113, 7)), from)
            .await
            .expect("the stub answers");

        // the finished mapping of the older generation must not stay on the gateway
        let (_read, from) = next_request(&server, &mut buf).await;
        assert_eq!(buf[1], 1, "the release keeps the UDP opcode");
        assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 45_040);
        assert_eq!(
            u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]),
            0,
            "a discarded mapping is released with a zero lifetime"
        );
        assert_eq!(
            from.ip(),
            stub_bound.local_addr,
            "sent from the bound address"
        );
    });

    let mapping = nat_pmp::Mapping::new(
        Protocol::Udp,
        bound.local_addr,
        local_port,
        gateway,
        None,
        Some(&bound),
        Some(&request_guard()),
    )
    .await
    .expect("the stub grants a mapping");

    let (_tx, rx) = tokio::sync::mpsc::channel(1);
    let (mut service, _addr, _info) = Service::new(
        Config::default(),
        Some(std::sync::Arc::new(bound.clone())),
        rx,
        None,
        None,
        Default::default(),
    );
    // the service already works for a newer local port than the finished mapping
    service.local_port = NonZeroU16::new(45_041);
    service.mapping_task_port = Some(local_port);
    service
        .on_mapping_result(Ok(Ok(mapping::Mapping::NatPmp(mapping))))
        .await;

    server_task.await.expect("the stub task ends");
}

#[test]
fn upnp_renew_takes_no_new_port_when_ownership_is_unknown() {
    assert!(
        upnp::Ownership::Ours.allowed().is_ok(),
        "an entry that matches ours may be reused"
    );
    assert!(
        upnp::Ownership::Free.allowed().is_ok(),
        "an entry the scan did not see may be reused"
    );
    assert!(
        matches!(
            upnp::Ownership::Foreign.allowed(),
            Err(upnp::Error::NotOwned { .. })
        ),
        "another client's entry is not ours to take"
    );
    assert!(
        matches!(
            upnp::Ownership::Unknown.allowed(),
            Err(upnp::Error::OwnershipUnknown { .. })
        ),
        "an unknown renewal fails instead of asking for a second external port"
    );
}

/// A request task the teardown cannot end must never be reported as a clean stop.
///
/// Aborting a task cannot interrupt a synchronous blocking poll, which models a request task that
/// outlives the service's teardown budget and holds its socket until it really ends. Reporting
/// success while such a task is still alive breaks the contract that `Ok` means every request
/// socket was dropped.
///
/// Every blocking wait below is bounded and the request task is released on drop, so a failed
/// assertion fails the test instead of hanging it in the runtime drop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_does_not_report_success_while_a_request_task_is_unjoined() {
    /// Signals that the request task, and with it its socket, is gone.
    struct DropSignal(std::sync::mpsc::Sender<()>);
    impl Drop for DropSignal {
        fn drop(&mut self) {
            let _ = self.0.send(());
        }
    }

    /// Unblocks the request task even when an assertion above panics.
    ///
    /// Drop only proxies the socket the request task holds; a real request owns its own socket.
    struct ReleaseOnDrop(std::sync::mpsc::Sender<()>);
    impl ReleaseOnDrop {
        fn release(&self) {
            // A second send is harmless: the channel is unbounded.
            let _ = self.0.send(());
        }
    }
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            let _ = self.0.send(());
        }
    }

    let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 44), Ipv4Addr::new(127, 0, 0, 43));
    let (service_tx, rx) = mpsc::channel(1);
    let (control, control_rx) = watch::channel(Control::Run);
    let (stop, stop_rx) = watch::channel(false);
    let (mut service, watcher, info) = Service::new(
        Config {
            enable_upnp: false,
            enable_pcp: false,
            enable_nat_pmp: false,
            protocol: Protocol::Udp,
        },
        Some(std::sync::Arc::new(bound)),
        rx,
        Some(control_rx),
        Some(stop_rx),
        Default::default(),
    );
    let state = service.binding_tx.clone();
    let snapshot = service.snapshot_tx.clone();
    let metrics = service.metrics.clone();
    let active = service.active.clone();
    let tasks = service.tasks.clone();

    let (entered, entering) = tokio::sync::oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    let (dropped, is_dropped) = std::sync::mpsc::channel();
    let guard = DropSignal(dropped);
    // Held for the whole test, so a panicking assertion still lets the blocking task end.
    let release = ReleaseOnDrop(release);
    service.probing_task = Some((
        task::spawn(
            async move {
                // A non-yielding poll remains alive after abort, just like the old blocking task.
                let _guard = guard;
                entered.send(()).expect("the test waits for the task");
                blocked
                    .recv_timeout(Duration::from_secs(30))
                    .expect("the test releases the task");
                Probe::empty()
            },
            service.tasks.as_ref(),
        ),
        Vec::new(),
    ));

    let join = tokio::spawn(service.run());
    let client = Client {
        port_mapping: watcher,
        mapping_info: info,
        binding_state: state.subscribe(),
        mapping_snapshot: snapshot.subscribe(),
        service_tx,
        metrics,
        service: std::sync::Arc::new(ServiceHandle {
            _abort_on_drop: None,
            join: tokio::sync::Mutex::new(Some(join)),
            tasks,
            shutdown_failed: Default::default(),
            release_failed: Default::default(),
            stop: Some(stop),
            control: Some(control),
            active,
        }),
    };
    entering.await.expect("the request task is running");

    let result = tokio::time::timeout(Duration::from_secs(10), client.shutdown())
        .await
        .expect("the public shutdown timeout bounds the teardown");
    assert!(
        matches!(result, Err(BindingError::ShutdownTimeout { .. })),
        "an unjoined request task is a timeout, not a clean stop"
    );
    assert!(
        is_dropped.try_recv().is_err(),
        "the request task is still alive, so its socket guard was not dropped"
    );

    release.release();
    is_dropped
        .recv_timeout(Duration::from_secs(30))
        .expect("the task ends with the test, not after it");
}

#[tokio::test]
async fn shutdown_is_rejected_for_unbound_clients() {
    let client = Client::new(Config::default());
    assert!(matches!(
        client.shutdown().await,
        Err(BindingError::NotBound { .. })
    ));
}
