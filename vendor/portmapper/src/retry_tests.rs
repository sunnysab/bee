//! Deterministic service recovery using the existing NAT-PMP loopback stub.
use super::*;
use crate::binding_tests::{bound_lo, next_request, pmp_address_response, pmp_map_response, stub};
use tokio::net::UdpSocket;

const PORT: u16 = 45_100;
const EXTERNAL_PORT: u16 = 42_500;

fn service(binding: Option<GatewayBinding>) -> Service {
    let (_tx, rx) = mpsc::channel(1);
    let (mut service, _, _) = Service::new(
        Config {
            enable_pcp: false,
            enable_upnp: false,
            enable_nat_pmp: true,
            protocol: Protocol::Udp,
        },
        binding.map(Arc::new),
        rx,
        None,
        None,
        Default::default(),
    );
    // Direct service tests supply a checked epoch; the live Client test uses the real listener.
    service.binding_tx.send_modify(|state| state.valid = true);
    service.local_port = NonZeroU16::new(PORT);
    service
}

async fn probe_done(service: &mut Service) {
    let (task, waiters) = service.probing_task.take().expect("one discovery task");
    let probe = task.await.expect("discovery ends");
    service.on_probe_result(Ok(probe), waiters);
}

async fn mapping_done(service: &mut Service) {
    let task = service.mapping_task.take().expect("one mapping task");
    service.on_mapping_result(task.await).await;
}

async fn address(server: &UdpSocket) {
    let mut buf = [0; 32];
    let (len, peer) = next_request(server, &mut buf).await;
    assert_eq!(&buf[..len], &[0, 0], "discovery/address lookup");
    server
        .send_to(&pmp_address_response(Ipv4Addr::new(203, 0, 113, 7)), peer)
        .await
        .expect("address response");
}

async fn map(server: &UdpSocket, lifetime: u32) {
    let mut buf = [0; 32];
    let (len, peer) = next_request(server, &mut buf).await;
    assert_eq!(len, 12);
    assert_eq!(buf[1], 1);
    assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), PORT);
    assert_ne!(u32::from_be_bytes(buf[8..12].try_into().unwrap()), 0);
    server
        .send_to(&pmp_map_response(PORT, EXTERNAL_PORT, lifetime), peer)
        .await
        .expect("map response");
    if lifetime != 0 {
        address(server).await;
    }
}

async fn granted(service: &mut Service, server: &UdpSocket) {
    service.get_mapping(None);
    tokio::join!(probe_done(service), address(server));
    tokio::join!(mapping_done(service), map(server, 6));
    let info = service.info_tx.borrow().clone().expect("published mapping");
    assert_eq!(info.external.port(), EXTERNAL_PORT);
    assert_eq!(info.lease, Some(Duration::from_secs(6)));
}

#[tokio::test]
async fn the_live_service_timer_recovers_after_gateway_refusal() {
    let gateway = Ipv4Addr::new(127, 0, 0, 110);
    let server = stub(gateway).await;
    let client = Client::new_bound(
        Config {
            enable_pcp: false,
            enable_upnp: false,
            enable_nat_pmp: true,
            protocol: Protocol::Udp,
        },
        bound_lo(Ipv4Addr::new(127, 0, 0, 111), gateway),
    )
    .expect("bound client");
    let mut info = client.watch_mapping_info();
    let router = tokio::spawn(async move {
        address(&server).await;
        map(&server, 0).await;
        address(&server).await;
        map(&server, 6).await;
        let mut buf = [0; 32];
        next_request(&server, &mut buf).await;
        assert_eq!(
            u32::from_be_bytes(buf[8..12].try_into().unwrap()),
            0,
            "shutdown only releases"
        );
    });
    client.update_local_port(NonZeroU16::new(PORT).unwrap());
    tokio::time::timeout(Duration::from_secs(2), async {
        while info.borrow_and_update().is_none() {
            info.changed().await.expect("service alive");
        }
    })
    .await
    .expect("the service's real retry timer recovers without another update");
    assert_eq!(
        info.borrow().as_ref().unwrap().external.port(),
        EXTERNAL_PORT
    );
    client.shutdown().await.expect("owned teardown");
    assert!(info.borrow().is_none());
    router.await.expect("one serial retry followed by release");
}

#[tokio::test]
async fn an_initially_absent_gateway_can_return() {
    let gateway = Ipv4Addr::new(127, 0, 0, 112);
    let mut service = service(Some(bound_lo(Ipv4Addr::new(127, 0, 0, 113), gateway)));
    service.get_mapping(None);
    probe_done(&mut service).await;
    assert!(service.mapping_task.is_none());
    assert!(service.retry_at.is_some());
    let server = stub(gateway).await;
    service.retry_mapping();
    tokio::join!(probe_done(&mut service), address(&server));
    tokio::join!(mapping_done(&mut service), map(&server, 6));
    assert!(service.info_tx.borrow().is_some());
    service.shutdown().await;
}

#[tokio::test]
async fn first_failure_recovers_without_another_port_update() {
    let gateway = Ipv4Addr::new(127, 0, 0, 101);
    let server = stub(gateway).await;
    let mut service = service(Some(bound_lo(Ipv4Addr::new(127, 0, 0, 102), gateway)));
    service.get_mapping(None);
    tokio::join!(probe_done(&mut service), address(&server));
    tokio::join!(mapping_done(&mut service), map(&server, 0));
    assert!(service.info_tx.borrow().is_none());
    let deadline = service
        .retry_at
        .expect("failed first request schedules recovery");
    service.schedule_retry();
    assert_eq!(service.retry_at, Some(deadline), "only one pending retry");
    for _ in 0..20 {
        service.get_mapping(None);
    }
    let mut buf = [0; 32];
    assert!(
        server.try_recv_from(&mut buf).is_err(),
        "procure cannot bypass backoff"
    );

    // Fire the service's existing deadline without a long sleep or another client request.
    service.retry_mapping();
    tokio::join!(probe_done(&mut service), address(&server));
    tokio::join!(mapping_done(&mut service), map(&server, 6));
    assert_eq!(
        service.info_tx.borrow().as_ref().unwrap().external.port(),
        EXTERNAL_PORT
    );
    assert!(service.retry_at.is_none());
    assert_eq!(service.retry_delay, RETRY_MIN);
    service.shutdown().await;
}

#[tokio::test]
async fn failed_renewal_and_failed_expiry_rebuild_both_recover() {
    let gateway = Ipv4Addr::new(127, 0, 0, 103);
    let server = stub(gateway).await;
    let mut service = service(Some(bound_lo(Ipv4Addr::new(127, 0, 0, 104), gateway)));
    granted(&mut service, &server).await;
    let (ip, port) = service.current_mapping.external().unwrap();
    service.current_mapping.ready_deadline(false);
    assert!(matches!(
        service.current_mapping.next().await,
        Some(current_mapping::Event::Renew { .. })
    ));
    service.renew_mapping(ip, port);
    tokio::join!(mapping_done(&mut service), map(&server, 0));
    assert!(service.retry_at.is_some());
    assert!(
        service.info_tx.borrow().is_some(),
        "a failed renewal does not revoke a live grant"
    );
    service.retry_mapping();
    tokio::join!(mapping_done(&mut service), map(&server, 6));
    assert!(
        service.retry_at.is_none(),
        "renewal recovery clears backoff"
    );

    service.current_mapping.ready_deadline(true);
    assert!(matches!(
        service.current_mapping.next().await,
        Some(current_mapping::Event::Expired { .. })
    ));
    service.info_tx.send_replace(None);
    service.get_mapping(Some((ip, port)));
    tokio::join!(mapping_done(&mut service), map(&server, 0));
    assert!(
        service.retry_at.is_some(),
        "expiry rebuild failure is not terminal"
    );
    service.retry_mapping();
    tokio::join!(probe_done(&mut service), address(&server));
    tokio::join!(mapping_done(&mut service), map(&server, 6));
    assert!(service.info_tx.borrow().is_some());
    service.shutdown().await;
}

#[tokio::test]
async fn deactivate_cancels_pending_and_inflight_work_without_a_second_mapping() {
    let gateway = Ipv4Addr::new(127, 0, 0, 105);
    let server = stub(gateway).await;
    let mut service = service(Some(bound_lo(Ipv4Addr::new(127, 0, 0, 106), gateway)));
    service.get_mapping(None);
    tokio::join!(probe_done(&mut service), address(&server));
    let mut buf = [0; 32];
    next_request(&server, &mut buf).await; // Hold the first map answer.
    for _ in 0..20 {
        service.get_mapping(None);
    }
    assert!(
        server.try_recv_from(&mut buf).is_err(),
        "one map attempt in flight"
    );
    service.update_local_port(None).await;
    assert!(service.mapping_task.is_none());
    assert!(service.probing_task.is_none());
    assert!(service.retry_at.is_none());
    service.local_port = NonZeroU16::new(PORT);
    for _ in 0..20 {
        service.retry_at = None;
        service.schedule_retry();
        assert!(service.retry_delay <= RETRY_MAX);
    }
    service.update_local_port(None).await;
    service.retry_mapping();
    assert!(service.retry_at.is_none());
    assert!(service.probing_task.is_none());
    assert!(service.mapping_task.is_none());
    service.shutdown().await;
    assert!(
        server.try_recv_from(&mut buf).is_err(),
        "no request after cancel/shutdown"
    );
}

#[tokio::test]
async fn retry_shutdown_and_wrong_binding_never_use_another_wan() {
    let other_wan = stub(Ipv4Addr::new(127, 0, 0, 108)).await;
    let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 109), Ipv4Addr::new(127, 0, 0, 107));
    let mut service = service(Some(bound.clone()));
    service.retry_mapping();
    probe_done(&mut service).await;
    assert!(
        service.retry_at.is_some(),
        "missing bound gateway remains retryable"
    );
    assert!(service.mapping_task.is_none());
    let mut buf = [0; 32];
    assert!(
        other_wan.try_recv_from(&mut buf).is_err(),
        "no cross-WAN fallback"
    );
    let (stop, stop_rx) = watch::channel(false);
    service.stop = Some(stop_rx);
    // An already due retry must lose to the monotonic stop, even with queued work.
    service.retry_at = Some(tokio::time::Instant::now());
    stop.send_replace(true);
    service.run().await;
    assert!(other_wan.try_recv_from(&mut buf).is_err());

    let mut invalid = bound;
    invalid.interface = "no-such-device".to_string();
    let mut service = self::service(Some(invalid));
    service.retry_mapping();
    probe_done(&mut service).await;
    assert!(
        service.mapping_task.is_none(),
        "binding failure cannot start an unbound map"
    );
    service.shutdown().await;
    assert!(other_wan.try_recv_from(&mut buf).is_err());
}

#[tokio::test]
async fn queued_work_cannot_revive_a_deactivated_bound_client() {
    let mut service = service(Some(bound_lo(
        Ipv4Addr::new(127, 0, 0, 114),
        Ipv4Addr::new(127, 0, 0, 115),
    )));
    let (control, control_rx) = watch::channel(Control::Deactivate);
    service.control = Some(control_rx);
    service.schedule_retry();
    service.update_local_port(None).await;
    service
        .handle_msg(Message::UpdateLocalPort {
            local_port: NonZeroU16::new(PORT),
        })
        .await;
    service.handle_msg(Message::ProcureMapping).await;
    assert!(service.local_port.is_none());
    assert!(service.retry_at.is_none());
    assert!(service.probing_task.is_none());
    assert!(service.mapping_task.is_none());
    control.send_replace(Control::Run);
    service
        .handle_msg(Message::UpdateLocalPort {
            local_port: NonZeroU16::new(PORT),
        })
        .await;
    assert!(
        service.probing_task.is_some(),
        "only an explicit reactivation resumes work"
    );
    service.shutdown().await;
}

async fn rejected_map(server: &UdpSocket, code: u16) {
    let mut buf = [0; 32];
    let (len, peer) = next_request(server, &mut buf).await;
    assert_eq!(len, 12);
    assert_eq!(buf[1], 1);
    let mut response = [0u8; 12];
    response[1] = 0x81;
    response[2..4].copy_from_slice(&code.to_be_bytes());
    server.send_to(&response, peer).await.unwrap();
}

#[tokio::test]
async fn wire_failures_coalesce_and_renewal_success_keeps_counts() {
    let gateway = Ipv4Addr::new(127, 0, 0, 116);
    let server = stub(gateway).await;
    let mut service = service(Some(bound_lo(Ipv4Addr::new(127, 0, 0, 117), gateway)));
    granted(&mut service, &server).await;
    let mut snapshots = service.snapshot_tx.subscribe();
    let mut legacy = service.info_tx.subscribe();
    let original = snapshots.borrow_and_update().clone();
    legacy.borrow_and_update();
    let (ip, port) = service.current_mapping.external().unwrap();

    service.renew_mapping(ip, port);
    tokio::join!(mapping_done(&mut service), rejected_map(&server, 2));
    let refused = service.snapshot_tx.borrow().clone();
    assert_eq!(refused.failure, Some(MappingFailureKind::Refused));
    assert_eq!(refused.info_sequence, original.info_sequence);
    assert_eq!(refused.info, original.info);
    assert!(!legacy.has_changed().unwrap());
    service.retry_at = None;
    service.renew_mapping(ip, port);
    tokio::join!(mapping_done(&mut service), rejected_map(&server, 5));
    let unsupported = service.snapshot_tx.borrow().clone();
    assert_eq!(unsupported.failure, Some(MappingFailureKind::Unsupported));
    assert_eq!(unsupported.info_sequence, original.info_sequence);
    service.retry_at = None;
    service.renew_mapping(ip, port);
    tokio::join!(mapping_done(&mut service), map(&server, 6));
    let latest = snapshots.borrow_and_update().clone();
    assert_eq!(latest.info_sequence, original.info_sequence + 1);
    assert_eq!(latest.failure, None);
    assert_eq!(latest.failure_counts.refused, 1);
    assert_eq!(latest.failure_counts.unsupported, 1);
    assert!(!snapshots.has_changed().unwrap());
    service.shutdown().await;
}

#[tokio::test]
async fn silent_probe_reports_timeout_once() {
    let gateway = Ipv4Addr::new(127, 0, 0, 118);
    let server = stub(gateway).await;
    let mut service = service(Some(bound_lo(Ipv4Addr::new(127, 0, 0, 119), gateway)));
    service.get_mapping(None);
    let receive = async {
        let mut buf = [0; 32];
        let (len, _) = next_request(&server, &mut buf).await;
        assert_eq!(&buf[..len], &[0, 0]);
    };
    tokio::join!(probe_done(&mut service), receive);
    let snapshot = service.snapshot_tx.borrow().clone();
    assert_eq!(snapshot.failure, Some(MappingFailureKind::Timeout));
    assert_eq!(snapshot.failure_counts.timeout, 1);
    service.get_mapping(None);
    assert_eq!(service.snapshot_tx.borrow().failure_counts.timeout, 1);
    service.shutdown().await;
}

#[tokio::test]
async fn stale_or_cancelled_results_do_not_publish_failures() {
    let mut service = service(Some(bound_lo(
        Ipv4Addr::new(127, 0, 0, 120),
        Ipv4Addr::new(127, 0, 0, 121),
    )));
    service.mapping_task_port = NonZeroU16::new(PORT + 1);
    service
        .on_mapping_result(Ok(Err(e!(mapping::Error::Timeout))))
        .await;
    service.mapping_task_port = service.local_port;
    service.mapping_task_revision = 1;
    service
        .on_mapping_result(Ok(Err(e!(mapping::Error::Timeout))))
        .await;
    service.mapping_task_revision = 0;
    service.mapping_task_port = service.local_port;
    service.active.store(INACTIVE, Ordering::Release);
    service
        .on_mapping_result(Ok(Err(e!(mapping::Error::Timeout))))
        .await;
    service.active.store(ACTIVE, Ordering::Release);
    let task = tokio::spawn(std::future::pending::<
        Result<mapping::Mapping, mapping::Error>,
    >());
    task.abort();
    service.mapping_task_port = service.local_port;
    service.on_mapping_result(task.await).await;
    let snapshot = service.snapshot_tx.borrow().clone();
    assert_eq!(snapshot.failure, None);
    assert_eq!(snapshot.failure_counts, MappingFailureCounts::default());
    service.shutdown().await;
}

#[tokio::test]
async fn probe_failures_are_fenced_by_port_and_epoch() {
    let mut service = service(Some(bound_lo(
        Ipv4Addr::new(127, 0, 0, 124),
        Ipv4Addr::new(127, 0, 0, 125),
    )));
    let failure = || {
        let mut probe = Probe::empty();
        probe.failure = Some(MappingFailureKind::Timeout);
        probe
    };
    service.probe_task_port = None;
    service.on_probe_result(Ok(failure()), Vec::new());
    service.probe_task_port = NonZeroU16::new(PORT + 1);
    service.on_probe_result(Ok(failure()), Vec::new());
    service.probe_task_port = service.local_port;
    service.probe_task_revision = 1;
    service.on_probe_result(Ok(failure()), Vec::new());
    assert_eq!(service.snapshot_tx.borrow().failure_counts.timeout, 0);
    service.shutdown().await;
}

async fn probe_join_error(cancelled: bool) -> ProbeError {
    let task = tokio::spawn(async move {
        if cancelled {
            std::future::pending::<()>().await;
        }
        panic!("probe task panic");
        #[allow(unreachable_code)]
        Probe::empty()
    });
    if cancelled {
        task.abort();
    }
    let error = task.await.expect_err("probe task must fail");
    assert_eq!(error.is_cancelled(), cancelled);
    e!(ProbeError::Join {
        is_panic: error.is_panic(),
        is_cancelled: error.is_cancelled(),
    })
}

#[tokio::test]
async fn probe_join_failures_publish_once_only_for_current_authority() {
    let mut service = service(Some(bound_lo(
        Ipv4Addr::new(127, 0, 0, 124),
        Ipv4Addr::new(127, 0, 0, 125),
    )));
    let mut legacy = service.info_tx.subscribe();
    legacy.borrow_and_update();
    service.probe_task_port = service.local_port;
    let panic = probe_join_error(false).await;
    service.on_probe_result(Err(panic.clone()), Vec::new());
    assert_eq!(
        service.snapshot_tx.borrow().failure,
        Some(MappingFailureKind::Other)
    );
    assert_eq!(service.snapshot_tx.borrow().failure_counts.other, 1);
    assert!(!legacy.has_changed().unwrap());
    service.on_probe_result(Err(panic), Vec::new());
    assert_eq!(service.snapshot_tx.borrow().failure_counts.other, 1);

    service.probe_task_port = service.local_port;
    service.on_probe_result(Err(probe_join_error(true).await), Vec::new());
    service.probe_task_port = NonZeroU16::new(PORT + 1);
    service.on_probe_result(Err(probe_join_error(false).await), Vec::new());
    service.probe_task_port = service.local_port;
    service.probe_task_revision = 1;
    service.on_probe_result(Err(probe_join_error(false).await), Vec::new());
    service.probe_task_revision = 0;
    service.probe_task_port = service.local_port;
    service.active.store(INACTIVE, Ordering::Release);
    service.on_probe_result(Err(probe_join_error(false).await), Vec::new());
    service.active.store(ACTIVE, Ordering::Release);
    service.probe_task_port = service.local_port;
    service.on_probe_result(Err(e!(ProbeError::NoGateway)), Vec::new());
    assert_eq!(service.snapshot_tx.borrow().failure_counts.other, 1);
    assert!(!legacy.has_changed().unwrap());
    service.shutdown().await;
}

#[tokio::test]
async fn sequence_exhaustion_blocks_new_attempts() {
    let mut service = service(Some(bound_lo(
        Ipv4Addr::new(127, 0, 0, 126),
        Ipv4Addr::new(127, 0, 0, 127),
    )));
    service
        .snapshot_tx
        .send_modify(|snapshot| snapshot.info_sequence = u64::MAX);
    service.get_mapping(None);
    assert!(service.probing_task.is_none());
    assert!(service.mapping_task.is_none());
    service.shutdown().await;
}

async fn answer_recovery_probe(server: &UdpSocket, pcp_enabled: bool) {
    let mut buf = [0u8; 64];
    let (mut pmp_seen, mut pcp_seen) = (false, !pcp_enabled);
    while !pmp_seen || !pcp_seen {
        let (len, peer) = next_request(server, &mut buf).await;
        match &buf[..len] {
            [0, 0] => {
                assert!(!pmp_seen);
                pmp_seen = true;
                server
                    .send_to(&pmp_address_response(Ipv4Addr::new(203, 0, 113, 7)), peer)
                    .await
                    .unwrap();
            }
            packet if packet.len() >= 2 && packet[0] == 2 && packet[1] == 0 => {
                assert!(!pcp_seen);
                pcp_seen = true;
                let mut unsupported = [0u8; 24];
                unsupported[0] = 2;
                unsupported[1] = 0x80;
                unsupported[3] = 1;
                server.send_to(&unsupported, peer).await.unwrap();
            }
            _ => panic!("unexpected gateway probe"),
        }
    }
}

/// Requires an isolated namespace with a dummy default gateway; never run on a real network.
#[tokio::test]
#[ignore = "requires owned netns with 192.0.2.2/24 and default gateway 192.0.2.1 on a dummy interface"]
async fn unbound_uncertain_renewal_withdraws_and_recovers_on_retry_timer() {
    let (local, gateway) = home_router().expect("the owned namespace has a default route");
    assert_eq!(local, Ipv4Addr::new(192, 0, 2, 2));
    assert_eq!(gateway, Ipv4Addr::new(192, 0, 2, 1));
    for config in [
        Config {
            enable_pcp: false,
            enable_upnp: false,
            enable_nat_pmp: true,
            protocol: Protocol::Udp,
        },
        Config::default(),
        Config {
            enable_pcp: true,
            enable_upnp: false,
            enable_nat_pmp: true,
            protocol: Protocol::Udp,
        },
    ] {
        let pcp_enabled = config.enable_pcp;
        let server = stub(gateway).await;
        let (tx, rx) = mpsc::channel(1);
        let (mut service, mut external, mut info) =
            Service::new(config, None, rx, None, None, Default::default());
        service.local_port = NonZeroU16::new(PORT);
        assert!(service.bound.is_none() && service.io_factory.is_none());
        let (probe_tx, _probe_rx) = oneshot::channel();
        service.probe_request(probe_tx);
        tokio::join!(
            probe_done(&mut service),
            answer_recovery_probe(&server, pcp_enabled)
        );
        assert!(service.full_probe.output().nat_pmp);
        assert!(!service.full_probe.output().pcp);
        service.get_mapping(None);
        tokio::join!(mapping_done(&mut service), map(&server, 60));
        assert!(external.borrow_and_update().is_some());
        assert!(info.borrow_and_update().is_some());
        let (ip, port) = service.current_mapping.external().unwrap();
        service.renew_mapping(ip, port);
        let bad_address = async {
            let mut buf = [0u8; 32];
            let (len, peer) = next_request(&server, &mut buf).await;
            assert_eq!(len, 12);
            assert_eq!(peer.ip(), local);
            assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), PORT);
            assert_ne!(u32::from_be_bytes(buf[8..12].try_into().unwrap()), 0);
            server
                .send_to(&pmp_map_response(PORT, EXTERNAL_PORT, 60), peer)
                .await
                .unwrap();
            let (len, peer) = next_request(&server, &mut buf).await;
            assert_eq!(&buf[..len], &[0, 0]);
            server.send_to(&[0], peer).await.unwrap();
            let (len, peer) = next_request(&server, &mut buf).await;
            assert_eq!(peer.ip(), local);
            assert_eq!(len, 12);
            assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), PORT);
            assert_eq!(&buf[6..12], &[0; 6]);
        };
        tokio::join!(mapping_done(&mut service), bad_address);
        assert!(external.has_changed().unwrap());
        assert!(external.borrow_and_update().is_none());
        assert!(info.has_changed().unwrap());
        assert!(info.borrow_and_update().is_none());
        assert!(service.current_mapping.current().is_none());
        assert!(
            service.retry_at.is_some(),
            "a withdrawn default mapping needs a bounded retry"
        );
        assert_eq!(service.retry_delay, RETRY_MIN * 2);

        let running = tokio::spawn(service.run());
        let router = tokio::spawn(async move {
            // Each bounded retry rediscovers all enabled protocols before selecting NAT-PMP.
            answer_recovery_probe(&server, pcp_enabled).await;
            rejected_map(&server, 2).await;
            answer_recovery_probe(&server, pcp_enabled).await;
            map(&server, 60).await;
            let mut buf = [0u8; 32];
            let (len, peer) = next_request(&server, &mut buf).await;
            assert_eq!(peer.ip(), local);
            assert_eq!(len, 12);
            assert_eq!(&buf[6..12], &[0; 6]);
        });
        tokio::time::timeout(Duration::from_secs(10), async {
            while info.borrow_and_update().is_none() {
                info.changed().await.expect("service remains live");
            }
        })
        .await
        .expect("the retry timer rebuilds the mapping after the gateway recovers");
        assert_eq!(
            info.borrow().as_ref().unwrap().external.port(),
            EXTERNAL_PORT
        );
        assert_eq!(external.borrow().unwrap().port(), EXTERNAL_PORT);
        drop(tx);
        tokio::time::timeout(Duration::from_secs(3), running)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), router)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn unbound_recovery_backoff_stays_bounded_and_stops_on_deactivation() {
    let mut service = service(None);
    service.retry_external = Some((
        Ipv4Addr::new(203, 0, 113, 7),
        NonZeroU16::new(EXTERNAL_PORT).unwrap(),
    ));
    for _ in 0..20 {
        service.retry_at = None;
        service.schedule_retry();
        assert!(service.retry_at.is_some());
        assert!(service.retry_delay <= RETRY_MAX);
    }
    let first = service.retry_at;
    service.schedule_retry();
    assert_eq!(service.retry_at, first, "only one retry timer is owned");
    service.update_local_port(None).await;
    assert!(service.retry_at.is_none());
    assert!(service.retry_external.is_none());
    assert_eq!(service.retry_delay, RETRY_MIN);
    service.schedule_retry();
    assert!(service.retry_at.is_none());
    service.shutdown().await;
}

#[tokio::test]
async fn unbound_recovery_empty_probe_schedules_backoff_and_port_change_cancels_probe() {
    let mut service = service(None);
    service.retry_external = Some((
        Ipv4Addr::new(203, 0, 113, 7),
        NonZeroU16::new(EXTERNAL_PORT).unwrap(),
    ));
    service.probe_task_port = service.local_port;
    service.on_probe_result(Ok(Probe::empty()), Vec::new());
    assert!(service.retry_at.is_some());
    assert!(
        service.mapping_task.is_none(),
        "an empty probe must not select a blind fallback"
    );
    assert_eq!(service.retry_delay, RETRY_MIN * 2);

    let (tx, rx) = oneshot::channel();
    service.probing_task = Some((
        AbortOnDropHandle::new(tokio::spawn(std::future::pending::<Probe>())),
        vec![tx],
    ));
    service.update_local_port(None).await;
    assert!(service.probing_task.is_none());
    assert!(service.retry_at.is_none());
    assert!(service.retry_external.is_none());
    assert!(matches!(
        rx.await.unwrap(),
        Err(ProbeError::ChannelClosed { .. })
    ));
    service.shutdown().await;
}

#[tokio::test]
async fn ordinary_client_keeps_its_existing_retry_semantics() {
    let mut service = service(None);
    service.mapping_task_port = service.local_port;
    service
        .on_mapping_result(Ok(Err(e!(mapping::Error::Timeout))))
        .await;
    assert!(
        service.retry_at.is_none(),
        "automatic retries are opt-in through new_bound"
    );
    assert!(service.mapping_task.is_none());
    assert_eq!(
        service.snapshot_tx.borrow().failure,
        Some(MappingFailureKind::Timeout)
    );
    assert_eq!(service.snapshot_tx.borrow().failure_counts.timeout, 1);
    service.shutdown().await;
}

/// The only error that ends a UPnP generation, as the vendor reports it.
fn anchor_lost() -> mapping::Error {
    mapping::Error::from(e!(upnp::Error::NoConfirmedAnchor))
}

#[tokio::test]
async fn a_lost_upnp_anchor_withdraws_a_current_mapping_and_rebuilds_unanchored() {
    let gateway = Ipv4Addr::new(127, 0, 0, 130);
    let server = stub(gateway).await;
    let mut service = service(Some(bound_lo(Ipv4Addr::new(127, 0, 0, 131), gateway)));
    granted(&mut service, &server).await;
    assert!(service.current_mapping.current().is_some());
    assert!(
        service.retry_external.is_some(),
        "a published grant records its external port"
    );
    service.mapping_task_port = service.local_port;
    service.mapping_task_kind = Some(MappingTaskKind::Renew);
    service.on_mapping_result(Ok(Err(anchor_lost()))).await;
    assert!(
        service.current_mapping.current().is_none(),
        "the old generation is withdrawn, not renewed"
    );
    assert!(service.info_tx.borrow().is_none());
    assert!(
        service.retry_external.is_none(),
        "the next attempt no longer prefers the old external port"
    );
    assert!(
        service.retry_at.is_some(),
        "recovery stays on the existing bounded backoff"
    );
    let snapshot = service.snapshot_tx.borrow().clone();
    assert_eq!(snapshot.failure, Some(MappingFailureKind::Other));
    assert_eq!(snapshot.failure_counts.other, 1);
    // The retry selects a creation with no preferred port, never a renewal of the old object.
    service.retry_mapping();
    assert!(service.mapping_task.is_none());
    assert!(
        service.probing_task.is_some(),
        "a first creation rediscovers before mapping"
    );
    service.shutdown().await;
}

#[tokio::test]
async fn a_lost_upnp_anchor_without_a_current_mapping_clears_the_preferred_port() {
    let mut service = service(Some(bound_lo(
        Ipv4Addr::new(127, 0, 0, 132),
        Ipv4Addr::new(127, 0, 0, 133),
    )));
    service.retry_external = Some((
        Ipv4Addr::new(203, 0, 113, 7),
        NonZeroU16::new(EXTERNAL_PORT).unwrap(),
    ));
    service.mapping_task_port = service.local_port;
    service.mapping_task_kind = Some(MappingTaskKind::Create);
    service.on_mapping_result(Ok(Err(anchor_lost()))).await;
    assert!(service.current_mapping.current().is_none());
    assert!(
        service.retry_external.is_none(),
        "a rebuild without an anchor is not tied to the old port"
    );
    assert!(service.retry_at.is_some());
    service.shutdown().await;
}

#[tokio::test]
async fn ordinary_upnp_errors_never_end_the_generation() {
    let gateway = Ipv4Addr::new(127, 0, 0, 134);
    let server = stub(gateway).await;
    let mut service = service(Some(bound_lo(Ipv4Addr::new(127, 0, 0, 135), gateway)));
    granted(&mut service, &server).await;
    let external = service.retry_external;
    assert!(external.is_some());
    for error in [
        mapping::Error::from(e!(upnp::Error::NotOwned)),
        mapping::Error::from(e!(upnp::Error::OwnershipUnknown)),
        mapping::Error::from(e!(upnp::Error::MissingHttpScope)),
        // The host refusing to mint a scope is an `Err`, never a lost anchor.
        mapping::Error::from(e!(upnp::Error::Io {
            source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        })),
        e!(mapping::Error::Timeout),
    ] {
        service.mapping_task_port = service.local_port;
        service.mapping_task_kind = Some(MappingTaskKind::Renew);
        service.retry_at = None;
        service.on_mapping_result(Ok(Err(error))).await;
        assert!(
            service.current_mapping.current().is_some(),
            "only a lost anchor ends a generation"
        );
        assert_eq!(service.retry_external, external);
    }
    service.shutdown().await;
}
