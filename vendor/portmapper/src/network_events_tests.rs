//! Pure kernel-boundary fixtures and the same service result fence used in production.
use super::*;
use crate::{Config, MappingSnapshot, Protocol, Service, binding_tests::*};
use std::{net::Ipv4Addr, num::NonZeroU16, sync::atomic::Ordering};
use tokio::sync::mpsc;

const ROUTES: &str = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\nwifi0 00000000 010000C0 0003 0 0 0 00000000 0 0 0\n";

fn matches_default(binding: &GatewayBinding, state: &State, routes: &str) -> bool {
    matches(binding, state, routes, GatewayRoute::Default)
}

#[test]
fn address_interface_and_gateway_must_all_match_and_recovery_is_exact() {
    let binding = GatewayBinding {
        interface: "wifi0".into(),
        local_addr: Ipv4Addr::new(192, 168, 0, 189),
        gateway_addr: Ipv4Addr::new(192, 0, 0, 1),
    };
    let state = State::fake();
    assert!(matches_default(&binding, &state, ROUTES));
    let mut missing = state.clone();
    missing.interfaces.clear();
    assert!(
        !matches_default(&binding, &missing, ROUTES),
        "removed/down interface cannot authorize traffic"
    );
    let mut deleted = binding.clone();
    deleted.local_addr = Ipv4Addr::new(192, 168, 0, 190);
    assert!(
        !matches_default(&deleted, &state, ROUTES),
        "LAN prefix membership is not an assigned address"
    );
    assert!(!matches_default(
        &binding,
        &state,
        &ROUTES.replace("010000C0", "020000C0")
    ));
    assert!(!matches_default(
        &binding,
        &state,
        &format!("{ROUTES}wifi0 00000000 010000C0 0003 0 0 1 00000000 0 0 0\n")
    ));
    assert!(!matches_default(
        &binding,
        &state,
        "unreadable route snapshot"
    ));
    assert!(
        matches_default(&binding, &state, ROUTES),
        "only the same binding recovers"
    );
}

#[test]
fn explicit_gateway_can_use_a_non_default_interface() {
    let state = State::fake();
    let binding = GatewayBinding {
        interface: "wifi0".into(),
        local_addr: Ipv4Addr::new(192, 168, 0, 189),
        gateway_addr: Ipv4Addr::new(192, 168, 0, 1),
    };
    let defaults = ROUTES.replace("wifi0", "eth0");
    let connected = "wifi0 0000A8C0 00000000 0001 0 0 0 00FFFFFF 0 0 0\n";
    let routes = format!("{defaults}{connected}");
    assert!(!matches_default(&binding, &state, &routes));
    assert!(matches(&binding, &state, &routes, GatewayRoute::Pinned));
    assert!(!matches(&binding, &state, &defaults, GatewayRoute::Pinned));
    let rejected = format!("{routes}wifi0 0100A8C0 00000000 0201 0 0 0 FFFFFFFF 0 0 0\n");
    assert!(!matches(&binding, &state, &rejected, GatewayRoute::Pinned));
}

#[test]
fn loopback_addresses_require_exact_aliases_but_preserve_127_prefix() {
    use netwatch::interfaces::IpNet;
    let mut binding = GatewayBinding {
        interface: "lo".into(),
        local_addr: Ipv4Addr::new(11, 0, 0, 1),
        gateway_addr: Ipv4Addr::new(11, 0, 0, 3),
    };
    let addresses = |items: &[&str]| {
        items
            .iter()
            .map(|value| IpNet::V4(value.parse().unwrap()))
            .collect::<Vec<_>>()
    };
    assert!(loopback_addresses(
        &binding,
        addresses(&["11.0.0.1/32", "11.0.0.3/32"]).into_iter()
    ));
    assert!(!loopback_addresses(
        &binding,
        addresses(&["11.0.0.1/8"]).into_iter()
    ));
    assert!(!loopback_addresses(
        &binding,
        addresses(&["11.0.0.3/32"]).into_iter()
    ));
    binding.local_addr = Ipv4Addr::new(127, 0, 0, 1);
    assert!(!loopback_addresses(
        &binding,
        addresses(&["127.0.0.1/8", "11.0.0.3/32"]).into_iter()
    ));
    binding.gateway_addr = Ipv4Addr::new(127, 0, 0, 2);
    assert!(loopback_addresses(
        &binding,
        addresses(&["127.0.0.1/8"]).into_iter()
    ));
    assert!(!loopback_addresses(
        &binding,
        addresses(&["127.0.0.1/32"]).into_iter()
    ));
}

#[test]
fn coalesced_events_keep_a_cumulative_revision_and_overflow_is_terminal() {
    let (tx, rx) = watch::channel(BindingState {
        revision: 7,
        valid: true,
    });
    assert!(record_event(&tx, Ok(1)));
    assert!(record_event(&tx, Ok(1)));
    tx.send_modify(|state| state.valid = true);
    assert_eq!(
        *rx.borrow(),
        BindingState {
            revision: 9,
            valid: true
        }
    );
    let (facts, latest) = watch::channel(MappingSnapshot {
        revision: 7,
        mapping_scope: None,
        info: None,
        info_sequence: 0,
        failure: None,
        failure_counts: Default::default(),
    });
    facts.send_replace(MappingSnapshot {
        revision: 8,
        mapping_scope: None,
        info: None,
        info_sequence: 0,
        failure: None,
        failure_counts: Default::default(),
    });
    facts.send_replace(MappingSnapshot {
        revision: 9,
        mapping_scope: None,
        info: None,
        info_sequence: 0,
        failure: None,
        failure_counts: Default::default(),
    });
    let info = crate::MappingInfo {
        protocol: crate::MappingProtocol::Pcp,
        transport: Protocol::Udp,
        local: "192.0.2.1:1234".parse().unwrap(),
        external: "198.51.100.1:4321".parse().unwrap(),
        lease: None,
        gateway_binding: None,
    };
    facts.send_replace(MappingSnapshot {
        revision: 9,
        mapping_scope: None,
        info: Some(info),
        info_sequence: 1,
        failure: None,
        failure_counts: Default::default(),
    });
    assert!(
        latest.borrow().info.is_some(),
        "None and Some can coalesce but their epoch cannot"
    );
    assert_eq!(latest.borrow().revision, rx.borrow().revision);
    let mut overflow = BindingState {
        revision: u64::MAX - 1,
        valid: true,
    };
    overflow.invalidate();
    overflow.invalidate();
    assert_eq!(
        overflow,
        BindingState {
            revision: u64::MAX,
            valid: false
        }
    );
    tx.send_replace(BindingState {
        revision: u64::MAX - 1,
        valid: true,
    });
    assert!(!record_event(&tx, Ok(3)));
    assert_eq!(tx.borrow().revision, u64::MAX);
    assert!(!tx.borrow().valid);
    for error in [
        std::io::Error::from_raw_os_error(libc::ENOBUFS),
        std::io::Error::new(std::io::ErrorKind::InvalidData, "truncated event"),
    ] {
        tx.send_replace(BindingState {
            revision: 3,
            valid: true,
        });
        assert!(!record_event(&tx, Err(error)));
        assert_eq!(
            *tx.borrow(),
            BindingState {
                revision: u64::MAX,
                valid: false
            }
        );
    }
}

#[test]
fn a_cloned_live_fence_revokes_background_approval_without_a_node_tick() {
    let (tx, rx) = watch::channel(BindingState {
        revision: 7,
        valid: true,
    });
    // Same read-only channel returned by Client::watch_binding_state; no Node sample is refreshed.
    let live = rx.clone();
    let approved_revision = 7;
    let permits_put = || {
        let state = crate::read_binding(&live);
        state.valid && state.revision == approved_revision && state.revision != u64::MAX
    };
    assert!(permits_put());
    assert!(
        record_event(&tx, Ok(1)),
        "use the production callback fence"
    );
    assert!(
        !permits_put(),
        "a background PUT must stop even while Node polling is frozen"
    );
    tx.send_modify(|state| state.valid = true);
    assert!(!permits_put(), "restoration cannot revive an old approval");
    drop(tx);
    assert!(
        !permits_put(),
        "a closed live fence must also refuse publication"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn raw_link_address_and_route_events_are_counted_before_any_snapshot_debounce() {
    use netlink_packet_core::NetlinkMessage;
    use netlink_packet_route::{
        RouteNetlinkMessage, address::AddressMessage, link::LinkMessage, route::RouteMessage,
    };
    let mut bytes = Vec::new();
    for event in [
        RouteNetlinkMessage::NewLink(LinkMessage::default()),
        RouteNetlinkMessage::DelAddress(AddressMessage::default()),
        RouteNetlinkMessage::NewRoute(RouteMessage::default()),
    ] {
        let mut message = NetlinkMessage::from(event);
        message.header.sequence_number = 42; // multicast events may retain their originator's sequence
        message.finalize();
        let mut buffer = vec![0; message.header.length as usize];
        message.serialize(&mut buffer);
        bytes.extend(buffer);
        while bytes.len() % 4 != 0 {
            bytes.push(0);
        }
    }
    assert_eq!(linux::event_count(&bytes, 0).unwrap(), 3);
    assert!(
        linux::event_count(&bytes, 42).is_err(),
        "userspace is not the kernel"
    );
    assert!(linux::event_count(&bytes[..15], 0).is_err());
    let mut broken = bytes.clone();
    broken[..4].copy_from_slice(&u32::MAX.to_ne_bytes());
    assert!(linux::event_count(&broken, 0).is_err());
    broken[..4].copy_from_slice(&0u32.to_ne_bytes());
    assert!(linux::event_count(&broken, 0).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn non_default_policy_rules_are_detected_not_guessed_from_the_main_table() {
    use netlink_packet_route::{
        AddressFamily,
        rule::{RuleAction, RuleAttribute, RuleMessage},
    };
    for (table, priority, bit) in [(255, 0, 1), (254, 32_766, 2), (253, 32_767, 4)] {
        let mut rule = RuleMessage::default();
        rule.header.family = AddressFamily::Inet;
        rule.header.action = RuleAction::ToTable;
        rule.header.table = table;
        rule.attributes = vec![
            RuleAttribute::Table(u32::from(table)),
            RuleAttribute::Priority(priority),
        ];
        assert_eq!(linux::default_rule(&rule).unwrap(), bit);
        rule.attributes
            .push(RuleAttribute::SuppressPrefixLen(u32::MAX));
        assert_eq!(linux::default_rule(&rule).unwrap(), bit);
        rule.attributes.pop();
        for prefix in [0, 32, u32::MAX - 1] {
            rule.attributes
                .push(RuleAttribute::SuppressPrefixLen(prefix));
            assert!(
                linux::default_rule(&rule).is_err(),
                "actual prefix suppression remains unsupported"
            );
            rule.attributes.pop();
        }
        rule.attributes.push(RuleAttribute::FwMark(0));
        assert!(
            linux::default_rule(&rule).is_err(),
            "even a policy selector with zero value is unsupported"
        );
        rule.attributes.pop();
        rule.header.src_len = 24;
        assert!(linux::default_rule(&rule).is_err());
    }
}

#[tokio::test]
async fn queued_probe_and_a_second_pmp_rpc_are_fenced_without_service_polling() {
    let gateway = Ipv4Addr::new(127, 0, 0, 126);
    let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 125), gateway);
    let server = stub(gateway).await;
    let (_tx, rx) = mpsc::channel(1);
    let (service, _, _) = Service::new(
        Config::default(),
        Some(Arc::new(bound.clone())),
        rx,
        None,
        None,
        Default::default(),
    );
    service.binding_tx.send_modify(|state| state.valid = true);
    let guard = service.request_guard().unwrap();
    service.active.store(crate::INACTIVE, Ordering::Release);
    assert!(
        guard.check().is_err(),
        "inactive work cannot use an otherwise valid epoch"
    );
    service.active.store(ACTIVE, Ordering::Release);
    let (resume, waiting) = tokio::sync::oneshot::channel();
    let queued_bound = bound.clone();
    let queued = tokio::spawn(async move {
        waiting.await.unwrap();
        crate::nat_pmp::probe_available(
            queued_bound.local_addr,
            gateway,
            Some(&queued_bound),
            Some(&guard),
        )
        .await
    });
    service.binding_tx.send_modify(BindingState::invalidate);
    resume.send(()).unwrap();
    assert!(queued.await.unwrap().is_err());
    let mut bytes = [0; 32];
    assert!(
        server.try_recv_from(&mut bytes).is_err(),
        "queued invalid work never sends"
    );

    service.binding_tx.send_replace(BindingState {
        revision: 0,
        valid: true,
    });
    let guard = service.request_guard().unwrap();
    let state = service.binding_tx.clone();
    let router = tokio::spawn(async move {
        let mut bytes = [0; 32];
        let (_, peer) = next_request(&server, &mut bytes).await;
        assert_ne!(&bytes[8..12], &[0; 4]);
        state.send_modify(BindingState::invalidate);
        server
            .send_to(&pmp_map_response(45_126, 42_126, 30), peer)
            .await
            .unwrap();
        let (length, _) = next_request(&server, &mut bytes).await;
        assert_eq!(
            length, 12,
            "only owned cleanup, never the two-byte address RPC"
        );
        assert_eq!(&bytes[8..12], &[0; 4]);
        assert!(server.try_recv_from(&mut bytes).is_err());
    });
    assert!(
        crate::nat_pmp::Mapping::new(
            Protocol::Udp,
            bound.local_addr,
            NonZeroU16::new(45_126).unwrap(),
            gateway,
            None,
            Some(&bound),
            Some(&guard)
        )
        .await
        .is_err()
    );
    router.await.unwrap();
    service.shutdown().await;
}

#[tokio::test]
async fn an_invalid_binding_pauses_probe_mapping_and_retry_until_the_same_epoch_recovers() {
    let (_tx, rx) = mpsc::channel(1);
    let (mut service, _, _) = Service::new(
        Config::default(),
        Some(Arc::new(bound_lo(
            Ipv4Addr::new(127, 0, 0, 124),
            Ipv4Addr::LOCALHOST,
        ))),
        rx,
        None,
        None,
        Default::default(),
    );
    service.local_port = NonZeroU16::new(45_124);
    service.binding_tx.send_replace(BindingState {
        revision: 1,
        valid: false,
    });
    service.binding_changed().await;
    service.get_mapping(None);
    service.schedule_retry();
    let (reply, result) = tokio::sync::oneshot::channel();
    service.probe_request(reply);
    assert!(result.await.unwrap().is_err());
    assert!(
        service.mapping_task.is_none()
            && service.probing_task.is_none()
            && service.retry_at.is_none()
    );
    service.binding_tx.send_modify(|state| state.valid = true);
    service.binding_changed().await;
    assert!(
        service.retry_at.is_some(),
        "restoration uses the existing single bounded retry timer"
    );
    assert!(service.mapping_task.is_none());
    service.shutdown().await;
}

#[tokio::test]
async fn an_old_rpc_success_cannot_publish_in_a_restored_epoch() {
    let gateway = Ipv4Addr::new(127, 0, 0, 122);
    let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 121), gateway);
    let server = stub(gateway).await;
    let router = tokio::spawn(async move {
        let mut bytes = [0; 32];
        let (_, peer) = next_request(&server, &mut bytes).await;
        server
            .send_to(&pmp_map_response(45_122, 42_122, 30), peer)
            .await
            .unwrap();
        let (_, peer) = next_request(&server, &mut bytes).await;
        server
            .send_to(&pmp_address_response(Ipv4Addr::new(203, 0, 113, 1)), peer)
            .await
            .unwrap();
        let (_, _) = next_request(&server, &mut bytes).await;
        assert_eq!(
            &bytes[8..12],
            &[0; 4],
            "old success is released, not published"
        );
    });
    let mapping = crate::nat_pmp::Mapping::new(
        Protocol::Udp,
        bound.local_addr,
        NonZeroU16::new(45_122).unwrap(),
        gateway,
        None,
        Some(&bound),
        Some(&request_guard()),
    )
    .await
    .unwrap();
    let (_tx, rx) = mpsc::channel(1);
    let (mut service, _, info) = Service::new(
        Config::default(),
        Some(Arc::new(bound)),
        rx,
        None,
        None,
        Default::default(),
    );
    service.local_port = NonZeroU16::new(45_122);
    service.mapping_task_port = service.local_port;
    service.mapping_task_revision = 0;
    service.binding_revision = 2;
    service.binding_tx.send_replace(BindingState {
        revision: 2,
        valid: true,
    });
    service
        .on_mapping_result(Ok(Ok(crate::mapping::Mapping::NatPmp(mapping))))
        .await;
    assert!(info.borrow().is_none());
    assert!(service.snapshot_tx.borrow().info.is_none());
    assert!(service.current_mapping.current().is_none());
    router.await.unwrap();
    service.shutdown().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires an owned network namespace with lo /32 aliases and no default route"]
async fn owned_loopback_alias_binding_validates_without_default_route() {
    use igd_next::aio::controlled::{Datagram, Factory, Protocol as IoProtocol, Purpose};
    use std::{io, sync::atomic::AtomicUsize, time::Duration};

    #[derive(Debug, Default)]
    struct NoDatagrams(AtomicUsize);
    impl Factory for NoDatagrams {
        fn datagram(
            &self,
            _binding: &GatewayBinding,
            _protocol: IoProtocol,
            _purpose: Purpose,
        ) -> io::Result<Box<dyn Datagram>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unexpected datagram",
            ))
        }
    }

    let binding = GatewayBinding {
        interface: "lo".into(),
        local_addr: Ipv4Addr::new(11, 0, 0, 1),
        gateway_addr: Ipv4Addr::new(11, 0, 0, 3),
    };
    let state = tokio::time::timeout(Duration::from_secs(3), State::new())
        .await
        .expect("fixture precondition: interface snapshot timed out");
    let lo = state
        .interfaces
        .get("lo")
        .expect("fixture precondition: missing lo");
    assert!(lo.is_up(), "fixture precondition: lo is down");
    for ip in [binding.local_addr, binding.gateway_addr] {
        assert!(
            lo.addrs().any(|addr| match addr {
                netwatch::interfaces::IpNet::V4(net) => {
                    net.addr() == ip && net.prefix_len() == 32
                }
                _ => false,
            }),
            "fixture precondition: lo must own exact /32 alias {ip}"
        );
    }
    let flags = std::fs::read_to_string("/sys/class/net/lo/flags")
        .expect("fixture precondition: cannot read lo flags");
    let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16)
        .expect("fixture precondition: invalid lo flags");
    assert_ne!(
        flags & libc::IFF_LOOPBACK as u32,
        0,
        "fixture precondition: lo is not loopback"
    );
    let routes = std::fs::read_to_string("/proc/net/route")
        .expect("fixture precondition: cannot read routes");
    assert!(
        routes.lines().next().is_some(),
        "fixture precondition: missing route header"
    );
    for line in routes.lines().skip(1) {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        assert!(
            fields.len() >= 11,
            "fixture precondition: malformed route table"
        );
        assert!(
            fields[1] != "00000000" || fields[7] != "00000000",
            "fixture precondition: unexpected default route"
        );
    }
    let factory = Arc::new(NoDatagrams::default());
    let client = crate::Client::new_bound_controlled(
        Config {
            enable_upnp: false,
            enable_pcp: true,
            enable_nat_pmp: true,
            protocol: Protocol::Udp,
        },
        binding,
        factory.clone(),
    )
    .expect("fixture precondition: controlled client construction failed");
    let mut watch = client.watch_binding_state();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let observed = tokio::time::timeout_at(deadline, async {
        loop {
            let state = *watch.borrow_and_update();
            if state.valid && client.binding_state().valid {
                return Ok(());
            }
            if state.revision == u64::MAX {
                return Err("binding monitor failed closed");
            }
            watch.changed().await.map_err(|_| "binding watch closed")?;
        }
    })
    .await;
    let shutdown = tokio::time::timeout(Duration::from_secs(6), client.shutdown()).await;
    shutdown
        .expect("fixture precondition: client shutdown timed out")
        .expect("fixture precondition: client shutdown failed");
    assert_eq!(
        factory.0.load(Ordering::SeqCst),
        0,
        "no mapping datagram is expected"
    );
    if let Ok(result) = &observed {
        result
            .as_ref()
            .expect("fixture precondition: binding watch closed");
    }
    assert!(
        observed.is_ok(),
        "lo alias binding must validate exact local routes without a default route"
    );
}

#[tokio::test]
async fn a_real_loopback_subscription_is_joined_on_stop() {
    let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 123), Ipv4Addr::LOCALHOST);
    let (tx, rx) = watch::channel(BindingState {
        revision: 0,
        valid: false,
    });
    let listener = start(
        Arc::new(bound),
        GatewayRoute::Default,
        tx,
        Arc::new(AtomicU8::new(ACTIVE)),
        None,
        true,
    )
    .expect("kernel event fd");
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while !rx.borrow().valid {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("real loopback state is accepted");
    listener.stop().await;
    assert!(!rx.borrow().valid, "stopping revokes before returning");
    let stopped = *rx.borrow();
    tokio::task::yield_now().await;
    assert_eq!(*rx.borrow(), stopped, "no callback remains after stop");
}
