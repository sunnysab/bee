//! Bounded checks: the mapped port is the socket's own, and every gate refuses before any client.
//!
//! Each test binds real loopback UDP sockets. Enabled clients are stopped inside the same runtime
//! before the test ends, so nothing is left for the process to reap. The managed tests build the
//! same `ManagementView` production code builds, from a root-signed state, and never widen a gate.
//! The expiry tests drive their own watch channel, so a backend answer and its timing are injected
//! instead of awaited, and no test sleeps.
use super::*;
use crate::{
    ManagementView, Node,
    experiment::{WALL, ipv4, path, pump, session, setup_hop},
    telemetry::{Counter, DropReason, Gauge, MappingFailure},
};
use bee_core::RpcFailure;
use bee_core::{
    identity::{Identity, Trust, network_id},
    management::{
        Action, AddMember, DhtMode, Op, OperationClaims, PERMANENT, SetConnectivityPolicy, State,
    },
};
use portmapper::MappingInfo;
use std::{
    future::Future,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::sync::watch;

pub(crate) fn test_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a test runtime")
}

/// A HopAuth lab Node with `binds` already bound, as every other fixture does.
pub(crate) fn lab(binds: &[SocketAddr]) -> Node {
    let identity = Identity::generate().expect("identity");
    let mut trust = Trust::new(network_id(&identity.public()));
    trust.add(identity.public(), false, true);
    Node::bind(identity, trust, binds).expect("bound")
}

pub(crate) fn binding(local: Ipv4Addr) -> GatewayBinding {
    GatewayBinding {
        local_addr: local,
        gateway_addr: Ipv4Addr::LOCALHOST,
        interface: "lo".to_string(),
    }
}

/// The view `enable_management` publishes, built from a root-signed state.
fn view(node: &Node, state: State, ready: bool, wall: u64) -> ManagementView {
    let mut addresses =
        bee_core::ipam::State::new(node.trust.network, node.id(), [1; 16].try_into().unwrap())
            .expect("ipam state");
    // The mapping gate never reads the address projection; only the view needs one.
    let _ = addresses.tick(&state, wall, 0);
    ManagementView {
        state: Arc::new(state),
        ready: Arc::new(AtomicBool::new(ready)),
        version: Arc::new(AtomicU64::new(1)),
        addresses: Arc::new(addresses),
        routes_required: false,
        routes_version: 0,
        transport_version: 1,
        wall,
        now: 0,
        observed: std::time::Instant::now(),
        simulated_clock: false,
    }
}

/// A committed member of `node`, and its connectivity policy when `with_policy` is set.
fn policy_state(node: &Node, mapping_allow: bool, member_expires: u64, with_policy: bool) -> State {
    let root = Identity::generate().expect("root");
    let mut state = State::new(node.trust.network, root.public(), 1).expect("state");
    let mut actions = vec![Action::AddMember(AddMember {
        group: None,
        node: node.id(),
        expires: member_expires,
        relay: true,
        data: true,
    })];
    if with_policy {
        actions.push(Action::SetConnectivityPolicy(SetConnectivityPolicy {
            node: node.id(),
            mapping_allow,
            dht_allow: DhtMode::Off,
        }));
    }
    for (index, action) in actions.into_iter().enumerate() {
        let operation = Op::signed(
            &root,
            OperationClaims {
                network: node.trust.network,
                epoch: 1,
                author_seq: index as u64 + 1,
                issued: WALL,
                expires: PERMANENT,
                capability_proof: bee_core::management::OpId::NONE,
                parents: vec![],
            },
            action,
        )
        .expect("signed op");
        let commit = state.prepare(operation, &root, WALL).expect("prepared");
        state.accept(commit).expect("accepted");
    }
    state
}

fn managed(
    binds: &[SocketAddr],
    mapping_allow: bool,
    member_expires: u64,
    with_policy: bool,
) -> Node {
    let mut node = lab(binds);
    authorize(&mut node, mapping_allow, member_expires, with_policy, WALL);
    node
}

/// Publishes the state `enable_management` would publish for this Node.
pub(crate) fn authorize(
    node: &mut Node,
    mapping_allow: bool,
    member_expires: u64,
    with_policy: bool,
    wall: u64,
) {
    let state = policy_state(node, mapping_allow, member_expires, with_policy);
    let view = view(node, state, true, wall);
    node.access_gate.management_view = Some(view);
}

fn poll_once<F: Future>(future: &mut Pin<Box<F>>) -> Poll<F::Output> {
    future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
}

#[test]
fn only_the_actual_socket_port_is_mapped_and_lost_authority_withdraws_it() {
    let runtime = test_runtime();
    let handle = runtime.handle().clone();
    let mut node = lab(&[SocketAddr::from((Ipv4Addr::LOCALHOST, 0))]);
    let SocketAddr::V4(local) = node.addresses().expect("addresses")[0] else {
        panic!("an IPv4 socket was bound");
    };

    node.enable_port_mapping(binding(*local.ip()), &handle)
        .expect("enabled");
    let state = node.port_mapping.as_ref().expect("state");
    assert_eq!(
        (state.socket, state.local),
        (0, local),
        "the backend is asked for this socket's own port, never another"
    );
    assert!(state.published && !state.disabled);
    assert_eq!(state.generation, 1);
    assert!(
        node.port_mapping_observation().is_none(),
        "no mapping answer is no observation, not a guessed one"
    );
    assert!(matches!(
        node.enable_port_mapping(binding(*local.ip()), &handle),
        Err(Error::PortMapping(
            bee_core::PortMappingError::AlreadyActive
        ))
    ));

    // An authorized poll keeps the slot and still publishes nothing.
    node.poll(WALL, 0).expect("poll");
    assert!(node.port_mapping_observation().is_none());

    // A revoked self member withdraws publication on the next tick, before the backend is told.
    let id = node.id();
    node.revoke_member(id, WALL, 0);
    node.poll(WALL, 1_000).expect("poll");
    let state = node.port_mapping.as_ref().expect("state");
    assert!(
        !state.published && state.disabled,
        "no authority, no publication"
    );
    assert!(
        state.generation > 1,
        "the withdrawn generation cannot be read as current"
    );
    assert!(node.port_mapping_observation().is_none());

    runtime
        .block_on(node.disable_port_mapping())
        .expect("the service stops");
    assert!(
        node.port_mapping.is_some(),
        "a confirmed stop keeps the owner until the next tick reaps it"
    );
    node.poll(WALL, 2_000).expect("poll");
    assert!(
        node.port_mapping.is_none(),
        "a confirmed stop is reaped, and only then is the client gone"
    );
    runtime
        .block_on(node.disable_port_mapping())
        .expect("closing again is a no-op");
}

#[test]
fn the_binding_must_be_the_actual_egress_of_one_ipv4_socket() {
    let runtime = test_runtime();
    let handle = runtime.handle().clone();
    let mut node = lab(&[SocketAddr::from((Ipv4Addr::LOCALHOST, 0))]);

    assert!(matches!(
        node.enable_port_mapping(binding(Ipv4Addr::new(127, 0, 0, 9)), &handle),
        Err(Error::PortMapping(
            bee_core::PortMappingError::BindingMismatch
        ))
    ));
    assert!(matches!(
        node.enable_port_mapping(binding(Ipv4Addr::UNSPECIFIED), &handle),
        Err(Error::PortMapping(
            bee_core::PortMappingError::BindingMismatch
        ))
    ));
    assert!(
        node.port_mapping.is_none(),
        "a refused binding leaves no client"
    );

    // Two IPv4 sockets are ambiguous: the port is refused, never guessed.
    let mut dual = lab(&[
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), 0)),
    ]);
    assert!(matches!(
        dual.enable_port_mapping(binding(Ipv4Addr::LOCALHOST), &handle),
        Err(Error::PortMapping(
            bee_core::PortMappingError::SocketAmbiguous
        ))
    ));
    assert!(dual.port_mapping.is_none());
    // A refused enable is one API attempt and no backend task or accepted enable.
    let refused = dual.statistics_snapshot(WALL, 0);
    assert_eq!(
        refused.counters[Counter::PortMappingEnableAttempts as usize],
        1
    );
    assert_eq!(
        refused.counters[Counter::PortMappingEnableAccepted as usize],
        0
    );
    assert_eq!(refused.counters[Counter::PortMappingAttempts as usize], 0);
    assert_eq!(refused.counters[Counter::PortMappingSuccess as usize], 0);
    assert_eq!(
        refused.mapping_failures[MappingFailure::Binding as usize],
        1
    );
}

#[test]
fn mapping_selects_the_named_ipv4_socket_from_two_binds() {
    let runtime = test_runtime();
    let mut node = lab(&[
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.2:0".parse().unwrap(),
    ]);
    let SocketAddr::V4(selected) = node.addresses().unwrap()[1] else {
        unreachable!()
    };
    let handle = runtime.handle();
    assert!(matches!(
        node.enable_port_mapping_with_source(binding(*selected.ip()), Some(0), handle),
        Err(Error::PortMapping(
            bee_core::PortMappingError::BindingMismatch
        ))
    ));
    node.enable_port_mapping_with_source(binding(*selected.ip()), Some(1), handle)
        .unwrap();
    let mapping = node.port_mapping.as_ref().unwrap();
    assert_eq!((mapping.socket, mapping.local), (1, selected));
    runtime.block_on(node.disable_port_mapping()).unwrap();
}

#[test]
fn mapping_skips_port_zero_and_unspecified_unless_selected() {
    use std::os::fd::{FromRawFd, OwnedFd};
    let mut node = lab(&["127.0.0.1:0".parse().unwrap(), "[::1]:0".parse().unwrap()]);
    let wildcard = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    // SAFETY: the returned fd is checked and immediately given one owner.
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    assert!(fd >= 0);
    // SAFETY: the fresh fd is live and exclusively owned here.
    let unbound = std::net::UdpSocket::from(unsafe { OwnedFd::from_raw_fd(fd) });
    assert_eq!(unbound.local_addr().unwrap().port(), 0);
    node.transports.sockets.insert(0, unbound.into());
    node.transports.sockets.push(wildcard.into());
    let (index, local) = node.port_mapping_candidate(None).unwrap();
    assert_eq!(index, 1);
    assert_eq!(
        SocketAddr::V4(local),
        node.transports.sockets[index].local_addr().unwrap()
    );
    for selected in [0, 3] {
        assert!(matches!(
            node.port_mapping_candidate(Some(selected)),
            Err(Error::Invalid("PORT_MAPPING_BAD_PORT"))
        ));
    }
    for selected in [2, 4] {
        assert!(matches!(
            node.port_mapping_candidate(Some(selected)),
            Err(Error::Invalid("PORT_MAPPING_SOURCE_SOCKET"))
        ));
    }
    node.transports.sockets.remove(1);
    assert!(matches!(
        node.port_mapping_candidate(None),
        Err(Error::Invalid("PORT_MAPPING_BAD_PORT"))
    ));
}

#[test]
fn a_mapping_needs_its_own_hop_auth_and_udp_carrier() {
    // Without a permit the request leaves over an ordinary OS socket, so the only local
    // preconditions are the ones that make the answer meaningful.
    let mut node = lab(&[SocketAddr::from((Ipv4Addr::LOCALHOST, 0))]);
    assert!(node.port_mapping_scope(None).is_ok());
    node.transports.require_hop_auth = false;
    assert!(matches!(
        node.port_mapping_scope(None),
        Err(Error::PortMapping(
            bee_core::PortMappingError::RequiresHopAuth
        ))
    ));
    node.transports.require_hop_auth = true;
    node.transports.tcp_only = true;
    assert!(matches!(
        node.port_mapping_scope(None),
        Err(Error::PortMapping(
            bee_core::PortMappingError::TcpOnlyUnsupported
        ))
    ));
}

#[test]
fn a_node_without_a_permit_still_requests_the_mapping_directly() {
    let runtime = test_runtime();
    let mut node = managed(
        &[SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
        true,
        PERMANENT,
        true,
    );
    assert!(
        node.access_gate
            .management_view
            .as_ref()
            .expect("managed")
            .active()
    );
    assert!(matches!(
        node.port_mapping_policy(WALL),
        Ok(Policy::Allow { .. })
    ));
    // The declared durable policy is what decides; the client itself is created here and the
    // backend answers (or does not) on its own schedule.
    node.enable_port_mapping(binding(Ipv4Addr::LOCALHOST), runtime.handle())
        .expect("an allowed policy creates the slot");
    assert!(node.port_mapping.is_some());
    let snapshot = node.statistics_snapshot(WALL, 0);
    assert_eq!(
        snapshot.counters[Counter::PortMappingEnableAttempts as usize],
        1
    );
    // The enable itself is accepted, because the only authority it needed was the declared
    // durable policy; whether the gateway answers is a separate, later question.
    assert_eq!(
        snapshot.counters[Counter::PortMappingEnableAccepted as usize],
        1
    );
    assert_eq!(snapshot.counters[Counter::PortMappingAttempts as usize], 0);
}

#[test]
fn a_tcp_only_or_non_member_node_is_refused() {
    let runtime = test_runtime();
    let handle = runtime.handle().clone();
    let mut node = lab(&[SocketAddr::from((Ipv4Addr::LOCALHOST, 0))]);
    node.require_tcp();
    assert!(matches!(
        node.enable_port_mapping(binding(Ipv4Addr::LOCALHOST), &handle),
        Err(Error::PortMapping(
            bee_core::PortMappingError::TcpOnlyUnsupported
        ))
    ));
    assert!(node.port_mapping.is_none());

    // An unmanaged Node still needs its own current Trust membership.
    let mut node = lab(&[SocketAddr::from((Ipv4Addr::LOCALHOST, 0))]);
    let id = node.id();
    node.revoke_member(id, WALL, 0);
    assert!(
        node.enable_port_mapping(binding(Ipv4Addr::LOCALHOST), &handle)
            .is_err(),
        "a Node that is not a current Trust member is refused"
    );
    assert!(node.port_mapping.is_none());
}

#[test]
fn a_new_enable_never_reuses_the_previous_generation() {
    let runtime = test_runtime();
    let handle = runtime.handle().clone();
    let mut node = lab(&[SocketAddr::from((Ipv4Addr::LOCALHOST, 0))]);
    node.enable_port_mapping(binding(Ipv4Addr::LOCALHOST), &handle)
        .expect("enabled");
    let first = node.port_mapping.as_ref().expect("state").generation;
    runtime
        .block_on(node.disable_port_mapping())
        .expect("stopped");
    // A confirmed stop is only freed by the next tick, so the slot still owns the client here.
    assert!(node.port_mapping.is_some());
    node.poll(WALL, 0).expect("poll");
    assert!(node.port_mapping.is_none());

    node.enable_port_mapping(binding(Ipv4Addr::LOCALHOST), &handle)
        .expect("enabled again");
    let second = node.port_mapping.as_ref().expect("state").generation;
    assert!(
        second > first,
        "a reused generation would let an old observation pass as current"
    );
    runtime
        .block_on(node.disable_port_mapping())
        .expect("stopped");
}

#[test]
fn disable_without_a_runtime_reports_an_error_instead_of_panicking() {
    let runtime = test_runtime();
    let mut node = lab(&[SocketAddr::from((Ipv4Addr::LOCALHOST, 0))]);
    node.enable_port_mapping(binding(Ipv4Addr::LOCALHOST), runtime.handle())
        .expect("enabled");

    // This thread holds no Tokio context, so the backend's stop deadline is unavailable.
    let mut closing = Box::pin(node.disable_port_mapping());
    assert!(matches!(
        poll_once(&mut closing),
        Poll::Ready(Err(Error::PortMapping(
            bee_core::PortMappingError::NoRuntime
        )))
    ));
    drop(closing);
    let state = node.port_mapping.as_ref().expect("the owner stays");
    assert!(
        state.disabled && !state.published,
        "an explicit request already withdrew publication"
    );
    assert!(
        !state.done.load(Ordering::Acquire),
        "an unconfirmed stop must not be reaped"
    );
    node.poll(WALL, 0).expect("poll");
    assert!(
        node.port_mapping.is_some(),
        "an unconfirmed stop keeps the owner"
    );
    runtime
        .block_on(node.disable_port_mapping())
        .expect("stopped");
    node.poll(WALL, 1_000).expect("poll");
    assert!(node.port_mapping.is_none(), "the confirmed stop is reaped");
}

#[test]
fn a_suspended_publication_resumes_while_a_confirmed_deny_is_final() {
    let runtime = test_runtime();
    let handle = runtime.handle().clone();
    let binds = [SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
    let mut node = managed(&binds, true, PERMANENT, true);
    node.enable_port_mapping(binding(Ipv4Addr::LOCALHOST), &handle)
        .expect("a confirmed allow enables the mapping");
    assert!(node.port_mapping.as_ref().expect("state").published);

    // The authorization is still confirmed, but its projection is not: publication and the
    // generation go, while the lease a confirmed policy already owns stays. Nothing here is
    // authorized by the unconfirmed projection itself.
    {
        let view = node.access_gate.management_view.as_mut().expect("view");
        view.routes_required = true;
        view.routes_version = 0;
    }
    assert!(
        node.management_ready(),
        "the configuration is still confirmed"
    );
    node.poll(WALL, 0).expect("poll");
    {
        let state = node.port_mapping.as_ref().expect("state");
        assert!(!state.published, "nothing unconfirmed is published");
        assert!(!state.disabled, "a pending window is not a permanent stop");
        assert_eq!(
            state.generation, 2,
            "the withdrawn generation cannot be reused"
        );
    }
    assert!(node.port_mapping_observation().is_none());
    assert!(
        matches!(
            node.enable_port_mapping(binding(Ipv4Addr::LOCALHOST), &handle),
            Err(Error::PortMapping(
                bee_core::PortMappingError::AlreadyActive
            ))
        ),
        "a suspended slot is active, not a cleanup candidate"
    );

    // The same confirmed allow is projected again: publication resumes without touching the lease.
    node.access_gate
        .management_view
        .as_mut()
        .expect("view")
        .routes_version = 1;
    node.poll(WALL, 1_000).expect("poll");
    {
        let state = node.port_mapping.as_ref().expect("state");
        assert!(state.published && !state.disabled);
        assert_eq!(state.generation, 2, "resuming keeps the newer generation");
    }

    // A stale route projection cannot conceal a deny in the confirmed configuration.
    let deny = policy_state(&node, false, PERMANENT, true);
    {
        let view = node.access_gate.management_view.as_mut().expect("view");
        view.state = Arc::new(deny);
        view.routes_version = 0;
    }
    node.poll(WALL, 2_000).expect("poll");
    {
        let state = node.port_mapping.as_ref().expect("state");
        assert!(state.disabled, "a confirmed deny stops the mapping");
        assert_eq!(state.generation, 3);
    }
    assert!(node.port_mapping_observation().is_none());
    assert!(
        matches!(
            node.enable_port_mapping(binding(Ipv4Addr::LOCALHOST), &handle),
            Err(Error::PortMapping(
                bee_core::PortMappingError::CleanupPending
            ))
        ),
        "a stopped client is never revived"
    );

    // Nor is it revived by a later allow.
    let allow = policy_state(&node, true, PERMANENT, true);
    {
        let view = node.access_gate.management_view.as_mut().expect("view");
        view.state = Arc::new(allow);
        view.routes_version = 1;
    }
    node.poll(WALL, 3_000).expect("poll");
    assert!(!node.port_mapping.as_ref().expect("state").published);
    assert!(node.port_mapping_observation().is_none());

    let withdrawn = node.port_mapping.as_ref().expect("state").generation;
    runtime
        .block_on(node.disable_port_mapping())
        .expect("stopped");
    node.enable_port_mapping(binding(Ipv4Addr::LOCALHOST), &handle)
        .expect("an explicit new start after cleanup");
    assert!(node.port_mapping.as_ref().expect("state").generation > withdrawn);
    runtime
        .block_on(node.disable_port_mapping())
        .expect("stopped again");
}

#[test]
fn a_confirmed_mapping_stop_does_not_hide_the_policy_denial() {
    let runtime = test_runtime();
    let handle = runtime.handle();
    let mut node = managed(
        &[SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
        true,
        PERMANENT,
        true,
    );
    node.enable_port_mapping(binding(Ipv4Addr::LOCALHOST), handle)
        .expect("confirmed allow starts the real client");
    authorize(&mut node, false, PERMANENT, true, WALL);
    node.poll(WALL, 0).expect("deny withdraws the mapping");
    assert!(matches!(
        node.enable_port_mapping(binding(Ipv4Addr::LOCALHOST), handle),
        Err(Error::PortMapping(
            bee_core::PortMappingError::CleanupPending
        ))
    ));

    runtime
        .block_on(node.disable_port_mapping())
        .expect("confirmed stop");
    node.poll(WALL, 1).expect("reap the confirmed stop");
    assert!(node.port_mapping.is_none());
    assert!(matches!(
        node.enable_port_mapping(binding(Ipv4Addr::LOCALHOST), handle),
        Err(Error::Rpc(RpcFailure::PortMappingPolicyDenied))
    ));
    assert!(
        node.port_mapping.is_none(),
        "a denied restart creates no client"
    );
}

#[test]
fn an_absent_or_expired_policy_is_refused() {
    let runtime = test_runtime();
    let handle = runtime.handle().clone();
    let binds = [SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];

    // A current member without any connectivity policy is denied by default.
    let mut node = managed(&binds, true, PERMANENT, false);
    assert!(matches!(
        node.enable_port_mapping(binding(Ipv4Addr::LOCALHOST), &handle),
        Err(Error::PortMapping(
            bee_core::PortMappingError::PolicyUnknown
        ))
    ));
    assert!(node.port_mapping.is_none());

    // A member whose term already ended cannot carry a policy, whatever its policy said.
    let mut node = lab(&binds);
    let state = policy_state(&node, true, WALL + 1, true);
    let view = view(&node, state, true, WALL + 5);
    node.access_gate.management_view = Some(view);
    assert!(matches!(
        node.enable_port_mapping(binding(Ipv4Addr::LOCALHOST), &handle),
        Err(Error::PortMapping(
            bee_core::PortMappingError::PolicyUnknown
        ))
    ));
    assert!(node.port_mapping.is_none());
}

#[test]
fn a_pending_stop_never_owns_the_node_out_of_its_business_path() {
    let runtime = test_runtime();
    let handle = runtime.handle().clone();
    let mut nodes = setup_hop(2, &[(0, 1)], true).expect("hop auth");
    session(&mut nodes, 0, 1, 0).expect("session");
    let link = path(&mut nodes, &[0, 1], 0).expect("path");
    let peer = nodes[1].id();
    let epoch = nodes[0].session_epoch(peer);
    let SocketAddr::V4(local) = nodes[0].addresses().expect("addresses")[0] else {
        panic!("an IPv4 socket was bound");
    };
    nodes[0]
        .enable_port_mapping(binding(*local.ip()), &handle)
        .expect("enabled");

    // Taking the cleanup handle borrows nothing: this Node still polls, sends and is received.
    let closing = nodes[0].disable_port_mapping();
    let packet = ipv4(b"business during cleanup");
    let frames = nodes[0]
        .send_ip(link, &packet, 8, Some(false), 0)
        .expect("still sends while the backend stops");
    assert!(!frames.is_empty());
    pump(&mut nodes, 0).expect("pump");
    let received = nodes[1].receive_ip().expect("the peer receives real data");
    assert_eq!(received.packet, packet);
    assert_eq!(
        nodes[0].session_epoch(peer),
        epoch,
        "the Session and its epoch are untouched"
    );
    assert_eq!(nodes[0].session_count(), 1);

    // The backend stops on its own; the confirmed stop is freed by the next tick.
    runtime.block_on(closing).expect("the service stops");
    nodes[0].poll(WALL, 1_000).expect("poll");
    assert!(
        nodes[0].port_mapping.is_none(),
        "the confirmed stop is reaped"
    );
    let frames = nodes[0]
        .send_ip(link, &packet, 8, Some(false), 1_000)
        .expect("business continues after the cleanup");
    assert!(!frames.is_empty());
    pump(&mut nodes, 1_000).expect("pump");
    assert_eq!(
        nodes[1]
            .receive_ip()
            .expect("the peer receives data after cleanup")
            .packet,
        packet
    );
    assert_eq!(nodes[0].session_epoch(peer), epoch);

    // A cancelled stop keeps the owner and stays retryable; the Node keeps working meanwhile.
    nodes[0]
        .enable_port_mapping(binding(*local.ip()), &handle)
        .expect("enabled again");
    let cancelled = nodes[0].disable_port_mapping();
    drop(cancelled);
    nodes[0]
        .poll(WALL, 2_000)
        .expect("poll after a cancelled stop");
    assert!(
        nodes[0].port_mapping.is_some(),
        "an unconfirmed stop keeps the owner"
    );
    runtime
        .block_on(nodes[0].disable_port_mapping())
        .expect("the retry stops the service");
    nodes[0].poll(WALL, 3_000).expect("poll");
    assert!(nodes[0].port_mapping.is_none());
}

/// Replaces the slot's backend watcher with one this test drives, so an answer and its timing are
/// injected instead of awaited from a real gateway.
pub(crate) fn injected_watch(
    node: &mut Node,
    runtime: &tokio::runtime::Runtime,
) -> watch::Sender<MappingSnapshot> {
    let reader = node
        .port_mapping
        .as_ref()
        .expect("state")
        .client
        .as_ref()
        .expect("real client")
        .watch_binding_state();
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let state = *reader.borrow();
                assert!(reader.has_changed().is_ok(), "real binding monitor closed");
                if state.valid && state.revision != u64::MAX {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|error| {
            panic!(
                "the real loopback kernel binding validates: {error}; state={:?}",
                *reader.borrow()
            )
        });
    });
    let revision = reader.borrow().revision;
    replace_mapping_watch(node, revision)
}

/// Inject only the backend inputs; the loopback slot, its client and peer sockets are real.
pub(crate) fn injected_lab_watch(node: &mut Node) -> watch::Sender<MappingSnapshot> {
    assert!(node.native_io.native.is_none());
    let state = node.port_mapping.as_mut().expect("enabled slot");
    assert!(state.client.is_some());
    let revision = 1;
    state.test_binding_state = Some(portmapper::BindingState {
        revision,
        valid: true,
    });
    replace_mapping_watch(node, revision)
}

fn replace_mapping_watch(node: &mut Node, revision: u64) -> watch::Sender<MappingSnapshot> {
    let (answer, watch) = watch::channel(MappingSnapshot {
        revision,
        mapping_scope: None,
        info: None,
        info_sequence: 0,
        failure: None,
        failure_counts: Default::default(),
    });
    let state = node.port_mapping.as_mut().expect("state");
    state.binding_revision = revision;
    state.info = watch;
    state.observation = None;
    state.rebaseline_sdk_metrics();
    answer
}

/// Synthetic SDK task counts; watch notifications alone never imply a task outcome.
pub(crate) fn bump_mapping_metrics(node: &Node, attempts: usize, creates: usize, renewals: usize) {
    let metrics = node
        .port_mapping
        .as_ref()
        .expect("state")
        .client
        .as_ref()
        .expect("client")
        .metrics();
    for _ in 0..attempts {
        metrics.mapping_attempts.inc();
    }
    for _ in 0..creates {
        metrics.map_successes.inc();
    }
    for _ in 0..renewals {
        metrics.renew_successes.inc();
    }
}

/// One answer for the slot's own tuple, exactly as the backend would publish it.
pub(crate) fn announced(
    answer: &watch::Sender<MappingSnapshot>,
    local: SocketAddrV4,
    external: SocketAddrV4,
    lease: Option<Duration>,
) {
    answer.send_modify(|snapshot| {
        snapshot.info_sequence = snapshot
            .info_sequence
            .checked_add(1)
            .expect("fixture sequence");
        snapshot.failure = None;
        snapshot.info = Some(MappingInfo {
            protocol: MappingProtocol::Pcp,
            transport: portmapper::Protocol::Udp,
            local,
            external,
            lease,
            gateway_binding: None,
        });
    });
}

/// One enabled slot on the Node's only IPv4 socket, with a watcher this test drives.
fn mapped(
    runtime: &tokio::runtime::Runtime,
) -> (Node, SocketAddrV4, watch::Sender<MappingSnapshot>) {
    let mut node = lab(&[SocketAddr::from((Ipv4Addr::LOCALHOST, 0))]);
    let SocketAddr::V4(local) = node.addresses().expect("addresses")[0] else {
        panic!("an IPv4 socket was bound");
    };
    node.enable_port_mapping(binding(*local.ip()), runtime.handle())
        .expect("enabled");
    let answer = injected_watch(&mut node, runtime);
    (node, local, answer)
}

#[cfg(target_os = "linux")]
#[test]
fn resume_wake_mechanism_discards_only_the_suspended_watch() {
    // This exercises the private control mechanism on a Lab client, not Native authority or FD IO.
    let runtime = test_runtime();
    let (mut node, local, answer) = mapped(&runtime);
    let external = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40_000);
    let state = node.port_mapping.as_mut().unwrap();
    state.suspend();
    let generation = state.generation;
    state.suspend();
    assert_eq!(
        state.generation, generation,
        "repeat suspension is not a new transition"
    );
    announced(&answer, local, external, Some(Duration::from_secs(10)));
    assert!(state.info.has_changed().unwrap());
    state.wake_native_client();
    assert!(state.published);
    assert!(
        !state.info.has_changed().unwrap(),
        "old watch was discarded before wake"
    );
    announced(&answer, local, external, Some(Duration::from_secs(10)));
    state.wake_native_client();
    assert!(
        state.info.has_changed().unwrap(),
        "a later watch must remain unread"
    );
    runtime.block_on(node.disable_port_mapping()).unwrap();
}

#[test]
fn mapping_inbound_proof_requires_real_udp_neighbor_auth() {
    let runtime = test_runtime();
    for tcp in [true, false] {
        let mut nodes = setup_hop(2, &[(0, 1)], false).expect("authorized neighbors");
        let ids = [nodes[0].id(), nodes[1].id()];
        let addresses = [
            nodes[0].addresses().unwrap()[0],
            nodes[1].addresses().unwrap()[0],
        ];
        let SocketAddr::V4(local) = addresses[0] else {
            panic!("an IPv4 socket was bound");
        };
        nodes[0]
            .enable_port_mapping(binding(*local.ip()), runtime.handle())
            .unwrap();
        let answer = injected_lab_watch(&mut nodes[0]);
        // The backend inputs are injected; the peer-to-Node transport below is real.
        announced(
            &answer,
            local,
            SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40_000),
            Some(Duration::from_secs(60)),
        );
        nodes[0].poll(WALL, 0).unwrap();
        let before = nodes[0]
            .port_mapping_observation()
            .expect("current mapping");
        assert_eq!(before.socket, 0);
        assert_eq!(before.reachable, Reachability::Unknown);
        assert_eq!(
            nodes[0].statistics_snapshot(WALL, 0).gauges[Gauge::PortMappingActive as usize],
            1
        );
        assert_eq!(
            nodes[0].statistics_snapshot(WALL, 0).gauges[Gauge::PortMappingVerified as usize],
            0
        );

        if tcp {
            let (client, server) = crate::stream::lab_pair(0).unwrap();
            nodes[0]
                .attach_tcp(ids[1], 0, addresses[1], client, WALL, 0)
                .unwrap();
            nodes[1]
                .attach_tcp(ids[0], 0, addresses[0], server, WALL, 0)
                .unwrap();
            let udp_epochs = [
                nodes[0].neighbor_epoch(ids[1]),
                nodes[1].neighbor_epoch(ids[0]),
            ];
            let tcp_before = nodes[0].stats.tcp_received_frames;
            let tcp_ready = |nodes: &[Node]| {
                (0..2).all(|i| {
                    nodes[i]
                        .transports
                        .tcp
                        .get(&(0, addresses[1 - i]))
                        .is_some_and(|edge| edge.peer == ids[1 - i] && edge.ready && edge.until > 0)
                })
            };
            nodes[1]
                .begin_tcp_neighbor(ids[0], 0, addresses[0], WALL, 0)
                .unwrap();
            for _ in 0..100 {
                pump(&mut nodes, 0).unwrap();
                // Authenticating a second carrier must not rotate the live UDP epochs.
                assert_eq!(nodes[0].neighbor_epoch(ids[1]), udp_epochs[0]);
                assert_eq!(nodes[1].neighbor_epoch(ids[0]), udp_epochs[1]);
                assert_eq!(
                    nodes[0].port_mapping_observation().unwrap().reachable,
                    Reachability::Unknown,
                    "TCP authentication is not UDP mapping proof"
                );
                if tcp_ready(&nodes) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(tcp_ready(&nodes), "both TCP edges authenticated");
            assert!(nodes[0].stats.tcp_received_frames > tcp_before);
        } else {
            let old_epoch = nodes[0].neighbor_epoch(ids[1]);
            nodes[1].begin_neighbor(ids[0], WALL, 0).unwrap();
            for _ in 0..100 {
                pump(&mut nodes, 0).unwrap();
                let epoch = nodes[0].neighbor_epoch(ids[1]);
                if epoch.is_some() && epoch != old_epoch && epoch == nodes[1].neighbor_epoch(ids[0])
                {
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            let epoch = nodes[0].neighbor_epoch(ids[1]);
            assert!(epoch.is_some() && epoch != old_epoch);
            assert_eq!(epoch, nodes[1].neighbor_epoch(ids[0]));
        }
        let after = nodes[0]
            .port_mapping_observation()
            .expect("mapping remains current");
        assert_eq!(
            after.reachable,
            if tcp {
                Reachability::Unknown
            } else {
                Reachability::Verified
            }
        );
        assert_eq!(
            (
                after.generation,
                after.socket,
                after.local,
                after.external,
                after.lease,
                after.validation_deadline_ms
            ),
            (
                before.generation,
                before.socket,
                before.local,
                before.external,
                before.lease,
                before.validation_deadline_ms
            )
        );
        assert_eq!(
            (
                after.binding.local_addr,
                after.binding.gateway_addr,
                &after.binding.interface
            ),
            (
                before.binding.local_addr,
                before.binding.gateway_addr,
                &before.binding.interface
            )
        );
        assert_eq!(
            nodes[0].statistics_snapshot(WALL, 0).gauges[Gauge::PortMappingActive as usize],
            1
        );
        assert_eq!(
            nodes[0].statistics_snapshot(WALL, 0).gauges[Gauge::PortMappingVerified as usize],
            if tcp { 0 } else { 1 }
        );
        runtime.block_on(nodes[0].disable_port_mapping()).unwrap();
    }
}

#[test]
fn mapping_binding_revision_clears_inbound_proof() {
    let runtime = test_runtime();
    let mut node = lab(&[SocketAddr::from((Ipv4Addr::LOCALHOST, 0))]);
    let SocketAddr::V4(local) = node.addresses().unwrap()[0] else {
        panic!("an IPv4 socket was bound");
    };
    node.enable_port_mapping(binding(*local.ip()), runtime.handle())
        .unwrap();
    let answer = injected_lab_watch(&mut node);
    let external = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40_000);
    let lease = Some(Duration::from_secs(60));
    announced(&answer, local, external, lease);
    node.poll(WALL, 0).unwrap();

    let state = node.port_mapping.as_ref().unwrap();
    let generation = state.generation;
    assert!(state.mark_inbound_verified(generation));
    assert_eq!(
        node.port_mapping_observation().unwrap().reachable,
        Reachability::Verified
    );

    let state = node.port_mapping.as_mut().unwrap();
    let binding = state.test_binding_state.as_mut().unwrap();
    binding.revision += 1;
    answer.send_modify(|snapshot| snapshot.revision = binding.revision);
    announced(&answer, local, external, lease);
    assert!(node.port_mapping_observation().is_none());
    node.poll(WALL, 100).unwrap();
    assert!(node.port_mapping_observation().is_none());
    node.poll(WALL, 200).unwrap();
    let current = node.port_mapping_observation().expect("new generation");
    assert_eq!(current.generation, generation + 1);
    assert_eq!(current.external, external);
    assert_eq!(current.reachable, Reachability::Unknown);
    runtime.block_on(node.disable_port_mapping()).unwrap();
}

#[test]
fn sdk_mapping_deltas_do_not_depend_on_watch_notifications() {
    let runtime = test_runtime();
    let (mut node, local, answer) = mapped(&runtime);
    let before = node.statistics_snapshot(WALL, 0);
    assert_eq!(
        before.counters[Counter::PortMappingEnableAttempts as usize],
        1
    );
    assert_eq!(
        before.counters[Counter::PortMappingEnableAccepted as usize],
        1
    );
    assert_eq!(before.counters[Counter::PortMappingAttempts as usize], 0);
    assert_eq!(before.counters[Counter::PortMappingSuccess as usize], 0);
    bump_mapping_metrics(&node, 3, 1, 2);
    node.poll(WALL, 0).unwrap();
    let first = node.statistics_snapshot(WALL, 0);
    assert_eq!(first.counters[Counter::PortMappingAttempts as usize], 3);
    assert_eq!(first.counters[Counter::PortMappingSuccess as usize], 1);
    assert_eq!(first.counters[Counter::PortMappingRenewSuccess as usize], 2);
    let external = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40_000);
    announced(&answer, local, external, Some(Duration::from_secs(10)));
    announced(&answer, local, external, Some(Duration::from_secs(10)));
    bump_mapping_metrics(&node, 2, 0, 2);
    node.poll(WALL, 1).unwrap();
    node.poll(WALL, 2).unwrap();
    let after = node.statistics_snapshot(WALL, 2);
    assert_eq!(after.counters[Counter::PortMappingAttempts as usize], 5);
    assert_eq!(after.counters[Counter::PortMappingSuccess as usize], 1);
    assert_eq!(after.counters[Counter::PortMappingRenewSuccess as usize], 4);
    assert!(node.port_mapping_observation().is_some());
    announced(&answer, local, external, Some(Duration::from_secs(10)));
    announced(&answer, local, external, Some(Duration::from_secs(10)));
    node.poll(WALL, 3).unwrap();
    let watch_only = node.statistics_snapshot(WALL, 3);
    assert_eq!(
        watch_only.counters[Counter::PortMappingAttempts as usize],
        5
    );
    assert_eq!(watch_only.counters[Counter::PortMappingSuccess as usize], 1);
    assert_eq!(
        watch_only.counters[Counter::PortMappingRenewSuccess as usize],
        4
    );
    runtime.block_on(node.disable_port_mapping()).unwrap();
}

#[test]
fn sdk_mapping_deltas_discard_suspended_and_resume_windows() {
    let runtime = test_runtime();
    let mut node = managed(
        &[SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
        true,
        PERMANENT,
        true,
    );
    node.enable_port_mapping(binding(Ipv4Addr::LOCALHOST), runtime.handle())
        .unwrap();
    let _answer = injected_watch(&mut node, &runtime);
    bump_mapping_metrics(&node, 1, 1, 0);
    node.poll(WALL, 0).unwrap();
    {
        let view = node.access_gate.management_view.as_mut().unwrap();
        view.routes_required = true;
        view.routes_version = 0;
    }
    node.poll(WALL, 100).unwrap();
    bump_mapping_metrics(&node, 2, 1, 1);
    node.poll(WALL, 200).unwrap();
    bump_mapping_metrics(&node, 2, 1, 1);
    node.access_gate
        .management_view
        .as_mut()
        .unwrap()
        .routes_version = 1;
    node.poll(WALL, 300).unwrap();
    let resumed = node.statistics_snapshot(WALL, 300);
    assert_eq!(resumed.counters[Counter::PortMappingAttempts as usize], 1);
    assert_eq!(resumed.counters[Counter::PortMappingSuccess as usize], 1);
    assert_eq!(
        resumed.counters[Counter::PortMappingRenewSuccess as usize],
        0
    );
    bump_mapping_metrics(&node, 1, 0, 1);
    node.poll(WALL, 400).unwrap();
    let after = node.statistics_snapshot(WALL, 400);
    assert_eq!(after.counters[Counter::PortMappingAttempts as usize], 2);
    assert_eq!(after.counters[Counter::PortMappingSuccess as usize], 1);
    assert_eq!(after.counters[Counter::PortMappingRenewSuccess as usize], 1);
    runtime.block_on(node.disable_port_mapping()).unwrap();
}

#[test]
fn sdk_mapping_deltas_rebase_on_actual_statistics_switches() {
    let runtime = test_runtime();
    let (mut node, _, _answer) = mapped(&runtime);
    bump_mapping_metrics(&node, 1, 1, 0);
    node.poll(WALL, 0).unwrap();
    node.set_statistics_enabled(false);
    bump_mapping_metrics(&node, 4, 2, 2);
    // No poll is needed to discard the disabled window.
    node.set_statistics_enabled(true);
    bump_mapping_metrics(&node, 1, 0, 1);
    node.set_statistics_enabled(true); // A no-op must not discard an authorized window.
    node.poll(WALL, 1).unwrap();
    let sample = node.statistics_snapshot(WALL, 1);
    assert_eq!(sample.counters[Counter::PortMappingAttempts as usize], 2);
    assert_eq!(sample.counters[Counter::PortMappingSuccess as usize], 1);
    assert_eq!(
        sample.counters[Counter::PortMappingRenewSuccess as usize],
        1
    );
    node.set_statistics_enabled(false);
    bump_mapping_metrics(&node, 2, 1, 1);
    node.poll(WALL, 2).unwrap();
    node.set_statistics_enabled(true);
    node.poll(WALL, 3).unwrap();
    let after = node.statistics_snapshot(WALL, 3);
    assert_eq!(after.counters[Counter::PortMappingAttempts as usize], 2);
    assert_eq!(after.counters[Counter::PortMappingSuccess as usize], 1);
    assert_eq!(after.counters[Counter::PortMappingRenewSuccess as usize], 1);
    runtime.block_on(node.disable_port_mapping()).unwrap();
}

#[test]
fn registry_switch_without_node_poll_does_not_replay_mapping_deltas() {
    let runtime = test_runtime();
    let (mut node, _, _answer) = mapped(&runtime);
    bump_mapping_metrics(&node, 1, 1, 0);
    node.poll(WALL, 0).unwrap();
    let registry = node.statistics_registry();
    registry.set_enabled(false);
    bump_mapping_metrics(&node, 4, 2, 2);
    registry.set_enabled(true);
    // No Node poll occurred while collection was disabled: the fingerprint forces a rebase.
    node.poll(WALL, 1).unwrap();
    let resumed = node.statistics_snapshot(WALL, 1);
    assert_eq!(resumed.counters[Counter::PortMappingAttempts as usize], 1);
    assert_eq!(resumed.counters[Counter::PortMappingSuccess as usize], 1);
    assert_eq!(
        resumed.counters[Counter::PortMappingRenewSuccess as usize],
        0
    );
    bump_mapping_metrics(&node, 1, 0, 1);
    registry.set_enabled(true); // A no-op cannot erase this authorized window.
    node.poll(WALL, 2).unwrap();
    let after = node.statistics_snapshot(WALL, 2);
    assert_eq!(after.counters[Counter::PortMappingAttempts as usize], 2);
    assert_eq!(after.counters[Counter::PortMappingSuccess as usize], 1);
    assert_eq!(after.counters[Counter::PortMappingRenewSuccess as usize], 1);
    runtime.block_on(node.disable_port_mapping()).unwrap();
}

#[test]
fn sdk_mapping_deltas_are_discarded_when_the_slot_stops() {
    let runtime = test_runtime();
    let (mut node, _, _answer) = mapped(&runtime);
    bump_mapping_metrics(&node, 1, 1, 0);
    let closing = node.disable_port_mapping();
    bump_mapping_metrics(&node, 1, 0, 1);
    node.poll(WALL, 0).unwrap();
    let stats = node.statistics_snapshot(WALL, 0);
    assert_eq!(stats.counters[Counter::PortMappingAttempts as usize], 0);
    assert_eq!(stats.counters[Counter::PortMappingSuccess as usize], 0);
    assert_eq!(stats.counters[Counter::PortMappingRenewSuccess as usize], 0);
    runtime.block_on(closing).unwrap();
    node.poll(WALL, 1).unwrap();
    assert!(node.port_mapping.is_none());
}

#[cfg(target_os = "linux")]
#[test]
fn native_stop_leaves_lab_mapping_unchanged() {
    let runtime = test_runtime();
    let (mut node, local, answer) = mapped(&runtime);
    let external = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40_000);
    announced(&answer, local, external, Some(Duration::from_secs(10)));
    node.poll(WALL, 0).expect("poll");
    let before = node.port_mapping_observation().expect("published");

    node.port_mapping_stop_native();

    let state = node.port_mapping.as_ref().expect("still owned");
    assert!(state.published && !state.disabled);
    assert_eq!(state.generation, before.generation);
    let after = node.port_mapping_observation().expect("still published");
    assert_eq!(after.generation, before.generation);
    assert_eq!(after.external, before.external);
    assert_eq!(after.validation_deadline_ms, before.validation_deadline_ms);
    runtime
        .block_on(node.disable_port_mapping())
        .expect("stopped");
}

#[test]
fn an_unknown_lease_expires_at_its_bound_and_a_poll_never_revives_it() {
    let runtime = test_runtime();
    let handle = runtime.handle().clone();
    let (mut node, local, answer) = mapped(&runtime);
    let external = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40_000);

    // A lease the backend never confirmed is kept for one conservative, finite window only.
    announced(&answer, local, external, None);
    node.poll(WALL, 0).expect("poll");
    let first = node.port_mapping_observation().expect("published");
    assert_eq!(first.observed_ms, 0);
    assert_eq!(first.validation_deadline_ms, UNKNOWN_LEASE_TTL_MS);

    // Re-reading the same answer neither republishes it nor moves its deadline.
    node.poll(WALL, UNKNOWN_LEASE_TTL_MS - 1).expect("poll");
    let kept = node.port_mapping_observation().expect("kept");
    assert_eq!(kept.validation_deadline_ms, first.validation_deadline_ms);
    assert_eq!(kept.generation, first.generation);

    // At the bound the answer and its generation go, while the slot keeps its client: an expired
    // observation is not a revoked gateway lease.
    node.poll(WALL, UNKNOWN_LEASE_TTL_MS).expect("poll");
    assert!(node.port_mapping_observation().is_none());
    let state = node.port_mapping.as_ref().expect("still owned");
    assert!(state.published && !state.disabled);
    assert_eq!(state.generation, first.generation + 1);

    // Not even a later poll revives the same old value.
    node.poll(WALL, UNKNOWN_LEASE_TTL_MS + 1).expect("poll");
    node.poll(WALL, UNKNOWN_LEASE_TTL_MS * 2).expect("poll");
    assert!(node.port_mapping_observation().is_none());
    let after = node.port_mapping.as_ref().expect("still owned");
    assert_eq!(after.generation, first.generation + 1);
    assert!(matches!(
        node.enable_port_mapping(binding(*local.ip()), &handle),
        Err(Error::PortMapping(
            bee_core::PortMappingError::AlreadyActive
        ))
    ));
    runtime
        .block_on(node.disable_port_mapping())
        .expect("stopped");
}

#[test]
fn a_new_watch_value_renews_a_known_lease_and_a_poll_does_not() {
    let runtime = test_runtime();
    let (mut node, local, answer) = mapped(&runtime);
    let external = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40_000);
    let lease = Some(Duration::from_millis(2_000));

    bump_mapping_metrics(&node, 1, 1, 0);
    announced(&answer, local, external, lease);
    node.poll(WALL, 0).expect("poll");
    let first = node.port_mapping_observation().expect("published");
    assert_eq!(first.observed_ms, 0, "a reported lease bounds the answer");
    assert_eq!(first.validation_deadline_ms, 2_000);
    // The separately injected SDK create, not the accepted enable or watch value, is counted.
    let counters = node.statistics_snapshot(WALL, 0);
    assert_eq!(counters.counters[Counter::PortMappingAttempts as usize], 1);
    assert_eq!(counters.counters[Counter::PortMappingSuccess as usize], 1);
    assert_eq!(
        counters.counters[Counter::PortMappingRenewSuccess as usize],
        0
    );
    assert_eq!(counters.gauges[Gauge::PortMappingActive as usize], 1);
    assert_eq!(
        counters.gauges[Gauge::PortMappingVerified as usize],
        0,
        "an answer is never a reachability proof"
    );

    // A poll inside the window re-reads the same value: neither the answer nor its deadline moves.
    node.poll(WALL, 1_500).expect("poll");
    let kept = node.port_mapping_observation().expect("still current");
    assert_eq!(kept.observed_ms, 0, "polling cannot extend a deadline");
    assert_eq!(kept.validation_deadline_ms, 2_000);

    // A renewal that keeps the external port is still a new backend fact, so it does renew it. The
    // window starts at the previous read, never later, so it never outlives the gateway's lease.
    bump_mapping_metrics(&node, 1, 0, 1);
    announced(&answer, local, external, lease);
    node.poll(WALL, 1_600).expect("poll");
    let renewed = node.port_mapping_observation().expect("renewed");
    assert_eq!(renewed.observed_ms, 1_600);
    assert_eq!(renewed.validation_deadline_ms, 3_500);
    // The simulated SDK renewal is counted; re-reading or replacing a watch alone is not.
    assert_eq!(
        node.statistics_snapshot(WALL, 1_600).counters[Counter::PortMappingRenewSuccess as usize],
        1
    );

    // Past the lease the answer is withdrawn and the value is never republished.
    node.poll(WALL, 3_499).expect("poll");
    assert!(node.port_mapping_observation().is_some());
    node.poll(WALL, 3_500).expect("poll");
    assert!(node.port_mapping_observation().is_none());
    node.poll(WALL, 3_600).expect("poll");
    assert!(node.port_mapping_observation().is_none());
    let state = node.port_mapping.as_ref().expect("still owned");
    assert!(state.published);
    runtime
        .block_on(node.disable_port_mapping())
        .expect("stopped");
}

#[test]
fn failure_notifications_do_not_renew_and_coalesced_failures_are_counted() {
    use portmapper::MappingFailureKind;

    let runtime = test_runtime();
    let (mut node, local, answer) = mapped(&runtime);
    let external = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40_000);
    let lease = Some(Duration::from_millis(2_000));
    announced(&answer, local, external, lease);
    node.poll(WALL, 0).unwrap();
    let first = node.port_mapping_observation().unwrap();
    let errors = node.stats.control_errors;

    answer.send_modify(|snapshot| {
        snapshot.failure = Some(MappingFailureKind::Timeout);
        snapshot.failure_counts.timeout += 2;
    });
    node.poll(WALL, 500).unwrap();
    let after_failure = node.port_mapping_observation().unwrap();
    assert_eq!(
        after_failure.validation_deadline_ms,
        first.validation_deadline_ms
    );
    assert_eq!(after_failure.observed_ms, first.observed_ms);
    assert_eq!(after_failure.generation, first.generation);
    assert_eq!(node.stats.control_errors, errors + 2);
    assert_eq!(node.stats.drop_reasons.get(&DropReason::Expired), Some(&2));
    assert_eq!(
        node.statistics_snapshot(WALL, 500).counters[Counter::PortMappingRenewSuccess as usize],
        0
    );

    answer.send_modify(|snapshot| {
        snapshot.failure = Some(MappingFailureKind::Refused);
        snapshot.failure_counts.refused += 2;
    });
    answer.send_modify(|snapshot| {
        snapshot.failure = Some(MappingFailureKind::Unsupported);
        snapshot.failure_counts.unsupported += 1;
    });
    bump_mapping_metrics(&node, 1, 0, 1);
    announced(&answer, local, external, lease);
    assert!(answer.borrow().failure.is_none());
    node.poll(WALL, 600).unwrap();
    let renewed = node.port_mapping_observation().unwrap();
    assert_eq!(renewed.observed_ms, 600);
    assert_eq!(renewed.validation_deadline_ms, 2_500);
    assert_eq!(renewed.generation, first.generation);
    assert_eq!(renewed.external, first.external);
    assert_eq!(node.stats.control_errors, errors + 5);
    // 拒绝与不支持都归并进 Other：两次拒绝加一次不支持共三次丢弃。
    assert_eq!(node.stats.drop_reasons.get(&DropReason::Other), Some(&3));
    let stats = node.statistics_snapshot(WALL, 600);
    assert_eq!(stats.counters[Counter::PortMappingRenewSuccess as usize], 1);
    assert_eq!(stats.mapping_failures[MappingFailure::Timeout as usize], 2);
    assert_eq!(stats.mapping_failures[MappingFailure::Refused as usize], 2);
    assert_eq!(
        stats.mapping_failures[MappingFailure::Unsupported as usize],
        1
    );
    node.poll(WALL, 700).unwrap();
    assert_eq!(node.stats.control_errors, errors + 5);
    assert_eq!(node.stats.drop_reasons.get(&DropReason::Other), Some(&3));
    assert_eq!(
        node.statistics_snapshot(WALL, 700).counters[Counter::PortMappingRenewSuccess as usize],
        1
    );
    answer.send_modify(|snapshot| {
        snapshot.info = None;
        snapshot.failure = None;
    });
    node.poll(WALL, 800).unwrap();
    assert!(
        node.port_mapping_observation().is_none(),
        "withdrawal keeps the success sequence"
    );
    assert_eq!(node.stats.control_errors, errors + 5);
    runtime.block_on(node.disable_port_mapping()).unwrap();
}

#[test]
fn suspended_success_is_not_revived_by_a_later_failure_notification() {
    use portmapper::MappingFailureKind;

    let runtime = test_runtime();
    let mut node = managed(
        &[SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
        true,
        PERMANENT,
        true,
    );
    node.enable_port_mapping(binding(Ipv4Addr::LOCALHOST), runtime.handle())
        .unwrap();
    let local = node.port_mapping.as_ref().unwrap().local;
    let answer = injected_watch(&mut node, &runtime);
    let external = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40_000);
    announced(&answer, local, external, Some(Duration::from_secs(10)));
    node.poll(WALL, 0).unwrap();
    let view = node.access_gate.management_view.as_mut().unwrap();
    view.routes_required = true;
    view.routes_version = 0;
    node.poll(WALL, 100).unwrap();
    announced(&answer, local, external, Some(Duration::from_secs(10)));
    answer.send_modify(|snapshot| {
        snapshot.failure = Some(MappingFailureKind::Timeout);
        snapshot.failure_counts.timeout += 1;
    });
    node.poll(WALL, 200).unwrap();
    assert!(node.port_mapping_observation().is_none());
    node.access_gate
        .management_view
        .as_mut()
        .unwrap()
        .routes_version = 1;
    node.poll(WALL, 300).unwrap();
    let errors = node.stats.control_errors;
    answer.send_modify(|snapshot| {
        snapshot.failure = Some(MappingFailureKind::Refused);
        snapshot.failure_counts.refused += 1;
    });
    node.poll(WALL, 400).unwrap();
    assert!(node.port_mapping_observation().is_none());
    assert_eq!(node.stats.control_errors, errors + 1);
    assert_eq!(
        node.stats
            .drop_reasons
            .get(&DropReason::Expired)
            .copied()
            .unwrap_or(0),
        0,
        "拒绝不得被记为超时: {:?}",
        node.stats.drop_reasons
    );
    assert_eq!(node.stats.drop_reasons.get(&DropReason::Other), Some(&1));
    runtime.block_on(node.disable_port_mapping()).unwrap();
}

#[test]
fn resume_discards_a_success_and_failure_arriving_after_the_last_pending_tick() {
    use portmapper::MappingFailureKind;

    let runtime = test_runtime();
    let mut node = managed(
        &[SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
        true,
        PERMANENT,
        true,
    );
    node.enable_port_mapping(binding(Ipv4Addr::LOCALHOST), runtime.handle())
        .unwrap();
    let local = node.port_mapping.as_ref().unwrap().local;
    let answer = injected_watch(&mut node, &runtime);
    let external = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40_000);
    let lease = Some(Duration::from_secs(10));
    announced(&answer, local, external, lease);
    node.poll(WALL, 0).unwrap();
    assert!(node.port_mapping_observation().is_some());

    let view = node.access_gate.management_view.as_mut().unwrap();
    view.routes_required = true;
    view.routes_version = 0;
    node.poll(WALL, 100).unwrap();
    assert!(!node.port_mapping.as_ref().unwrap().published);
    let errors = node.stats.control_errors;

    // No pending poll occurs between this success/failure pair and the allow tick.
    announced(&answer, local, external, lease);
    answer.send_modify(|snapshot| {
        snapshot.failure = Some(MappingFailureKind::Timeout);
        snapshot.failure_counts.timeout += 1;
    });
    node.access_gate
        .management_view
        .as_mut()
        .unwrap()
        .routes_version = 1;
    node.poll(WALL, 200).unwrap();
    assert!(node.port_mapping.as_ref().unwrap().published);
    assert!(node.port_mapping_observation().is_none());
    assert_eq!(node.stats.control_errors, errors);
    assert_eq!(
        node.stats
            .drop_reasons
            .get(&DropReason::Expired)
            .copied()
            .unwrap_or(0),
        0,
        "未发布的超时不得被记为丢弃: {:?}",
        node.stats.drop_reasons
    );
    assert_eq!(
        node.statistics_snapshot(WALL, 200).mapping_failures[MappingFailure::Timeout as usize],
        0
    );

    announced(&answer, local, external, lease);
    node.poll(WALL, 300).unwrap();
    let observed = node.port_mapping_observation().expect("post-resume grant");
    assert_eq!(observed.observed_ms, 300);
    assert_eq!(observed.validation_deadline_ms, 10_200);
    assert_eq!(node.stats.control_errors, errors);
    runtime.block_on(node.disable_port_mapping()).unwrap();
}

/// Drive a real bound portmapper against one isolated loopback gateway while relay DATA stays live.
fn real_gateway_failure_preserves_relay_data(
    gateway: Ipv4Addr,
    result_code: Option<u16>,
    reason: DropReason,
) {
    use bee_wire::DataHeader;
    use std::time::Instant;
    use tokio::net::UdpSocket;

    let runtime = test_runtime();
    let mut nodes = setup_hop(3, &[(0, 1), (1, 2)], true).expect("hop auth");
    session(&mut nodes, 0, 2, 0).expect("end-to-end session");
    let link = path(&mut nodes, &[0, 1, 2], 0).expect("relay path");
    let target = nodes[2].id();
    let relay = nodes[1].id();
    let session_epoch = nodes[0].session_epoch(target).expect("session epoch");
    let hop_epoch = nodes[0].neighbor_epoch(relay).expect("relay hop epoch");
    assert!(nodes[0].is_active(link, 0));
    let first_packet = ipv4(b"before gateway failure");
    let forwarded_before = nodes[1].stats.forwarded;
    let first_frame = nodes[0]
        .send_ip(link, &first_packet, 8, Some(false), 0)
        .unwrap();
    pump(&mut nodes, 0).unwrap();
    assert_eq!(nodes[2].receive_ip().unwrap().packet, first_packet);
    assert!(
        nodes[1].stats.forwarded > forwarded_before,
        "real relay forwarded DATA"
    );
    let forwarded = nodes[1].stats.forwarded;
    let SocketAddr::V4(local) = nodes[0].addresses().unwrap()[0] else {
        panic!("an IPv4 socket was bound");
    };
    let socket = runtime
        .block_on(UdpSocket::bind((gateway, 5351)))
        .expect("owned gateway stub");
    let pcp_requests = Arc::new(AtomicU64::new(0));
    let address_requests = Arc::new(AtomicU64::new(0));
    let map_requests = Arc::new(AtomicU64::new(0));
    let pcp_seen = pcp_requests.clone();
    let address_seen = address_requests.clone();
    let map_seen = map_requests.clone();
    let router = runtime.spawn(async move {
        let mut buffer = [0u8; 1100];
        loop {
            let (length, peer) = socket
                .recv_from(&mut buffer)
                .await
                .expect("gateway receives");
            assert_eq!(peer.ip(), std::net::IpAddr::V4(*local.ip()));
            match &buffer[..length] {
                [2, 0, ..] => {
                    pcp_seen.fetch_add(1, Ordering::Relaxed);
                    if result_code.is_some() {
                        let mut response = [0u8; 24];
                        response[0] = 2;
                        response[1] = 0x80;
                        response[3] = 1; // UNSUPP_VERSION
                        socket.send_to(&response, peer).await.expect("PCP response");
                    }
                }
                [0, 0] => {
                    address_seen.fetch_add(1, Ordering::Relaxed);
                    if result_code.is_some() {
                        let mut response = [0u8; 12];
                        response[1] = 0x80;
                        response[8..12].copy_from_slice(&[203, 0, 113, 7]);
                        socket
                            .send_to(&response, peer)
                            .await
                            .expect("address response");
                    }
                }
                [0, 1, ..] if length == 12 => {
                    assert_eq!(u16::from_be_bytes([buffer[4], buffer[5]]), local.port());
                    assert_ne!(&buffer[8..12], &[0; 4], "MAP must request a lease");
                    map_seen.fetch_add(1, Ordering::Relaxed);
                    if let Some(code) = result_code {
                        let mut response = [0u8; 12];
                        response[1] = 0x81;
                        response[2..4].copy_from_slice(&code.to_be_bytes());
                        socket.send_to(&response, peer).await.expect("MAP response");
                    }
                }
                _ => panic!("unexpected gateway request"),
            }
        }
    });
    let mut selected_binding = binding(*local.ip());
    selected_binding.gateway_addr = gateway;
    nodes[0]
        .enable_port_mapping(selected_binding, runtime.handle())
        .expect("real bound client");
    let deadline = Instant::now() + Duration::from_secs(8);
    while nodes[0]
        .stats
        .drop_reasons
        .get(&reason)
        .copied()
        .unwrap_or(0)
        == 0
    {
        assert!(
            Instant::now() < deadline,
            "{gateway}: expected {}, last drop: {:?}",
            reason.name(),
            nodes[0].stats.last_drop
        );
        assert!(!router.is_finished(), "gateway task ended before diagnosis");
        runtime.block_on(async { tokio::time::sleep(Duration::from_millis(10)).await });
        nodes[0]
            .poll(WALL, 0)
            .expect("mapping failure does not fail poll");
    }
    assert!(
        pcp_requests.load(Ordering::Relaxed) > 0,
        "real PCP probe reached stub"
    );
    assert!(
        address_requests.load(Ordering::Relaxed) > 0,
        "real NAT-PMP probe reached stub"
    );
    if result_code.is_some() {
        assert!(
            map_requests.load(Ordering::Relaxed) > 0,
            "real NAT-PMP MAP reached stub"
        );
    } else {
        assert_eq!(map_requests.load(Ordering::Relaxed), 0);
        assert_eq!(
            nodes[0]
                .stats
                .drop_reasons
                .get(&DropReason::Other)
                .copied()
                .unwrap_or(0),
            0,
            "无 MAP 往返时不得报出不支持或其他 Other 类失败: {:?}",
            nodes[0].stats.drop_reasons
        );
    }
    assert!(nodes[0].port_mapping_observation().is_none());
    assert!(
        nodes[0]
            .port_mapping
            .as_ref()
            .unwrap()
            .observation
            .is_none()
    );
    let failures = nodes[0].stats.drop_reasons[&reason];
    runtime
        .block_on(nodes[0].disable_port_mapping())
        .expect("real client shutdown");
    nodes[0].poll(WALL, 0).expect("poll after shutdown");
    nodes[0].poll(WALL, 0).expect("repeat poll after shutdown");
    assert_eq!(
        nodes[0].stats.drop_reasons[&reason], failures,
        "no repeated report after shutdown"
    );
    assert!(nodes[0].port_mapping.is_none());
    assert!(nodes[0].port_mapping_observation().is_none());
    let second_packet = ipv4(b"after gateway failure");
    let second_frame = nodes[0]
        .send_ip(link, &second_packet, 8, Some(false), 0)
        .unwrap();
    pump(&mut nodes, 0).unwrap();
    assert_eq!(nodes[2].receive_ip().unwrap().packet, second_packet);
    let first = DataHeader::decode(&first_frame).unwrap();
    let second = DataHeader::decode(&second_frame).unwrap();
    assert_eq!(second.counter, first.counter + 1);
    assert_eq!(second.label, first.label);
    assert_eq!(nodes[0].session_epoch(target), Some(session_epoch));
    assert_eq!(nodes[0].neighbor_epoch(relay), Some(hop_epoch));
    assert!(nodes[0].is_active(link, 0));
    assert!(
        nodes[1].stats.forwarded > forwarded,
        "relay forwarded the second DATA"
    );
    println!(
        r#"{{"reason":"{}","gateway":"{}","local_port":{},"count":{},"relay_forwarded":{}}}"#,
        reason.name(),
        gateway,
        local.port(),
        failures,
        nodes[1].stats.forwarded
    );
    router.abort();
    assert!(runtime.block_on(router).unwrap_err().is_cancelled());
}

#[test]
fn real_gateway_failures_preserve_relay_data() {
    // Use a distinct loopback gateway per case; the silent stub still observes probes.
    let cases = [
        (211, Some(2), DropReason::Other),
        (212, Some(5), DropReason::Other),
        (213, None, DropReason::Expired),
    ];
    for (host, result_code, reason) in cases {
        real_gateway_failure_preserves_relay_data(
            Ipv4Addr::new(127, 0, 0, host),
            result_code,
            reason,
        );
    }
}

#[test]
fn an_expired_observation_does_not_touch_a_healthy_session() {
    let runtime = test_runtime();
    let handle = runtime.handle().clone();
    let mut nodes = setup_hop(2, &[(0, 1)], true).expect("hop auth");
    session(&mut nodes, 0, 1, 0).expect("session");
    let link = path(&mut nodes, &[0, 1], 0).expect("path");
    let peer = nodes[1].id();
    let epoch = nodes[0].session_epoch(peer);
    let SocketAddr::V4(local) = nodes[0].addresses().expect("addresses")[0] else {
        panic!("an IPv4 socket was bound");
    };
    nodes[0]
        .enable_port_mapping(binding(*local.ip()), &handle)
        .expect("enabled");
    let answer = injected_watch(&mut nodes[0], &runtime);
    announced(
        &answer,
        local,
        SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40_000),
        Some(Duration::from_millis(500)),
    );
    nodes[0].poll(WALL, 0).expect("poll");
    let published = nodes[0].port_mapping_observation().expect("published");
    let generation = published.generation;

    // Only the answer expires: the slot, its client, the Session and its Counter stay untouched.
    nodes[0].poll(WALL, 1_000).expect("poll");
    assert!(nodes[0].port_mapping_observation().is_none());
    let state = nodes[0]
        .port_mapping
        .as_ref()
        .expect("the client stays owned");
    assert!(state.published && !state.disabled);
    assert_eq!(state.generation, generation + 1);
    let packet = ipv4(b"business after an expired observation");
    let frames = nodes[0]
        .send_ip(link, &packet, 8, Some(false), 1_000)
        .expect("still sends");
    assert!(!frames.is_empty());
    pump(&mut nodes, 1_000).expect("pump");
    assert_eq!(
        nodes[1]
            .receive_ip()
            .expect("the peer receives data")
            .packet,
        packet
    );
    assert_eq!(
        nodes[0].session_epoch(peer),
        epoch,
        "the Session is untouched"
    );
    assert_eq!(nodes[0].session_count(), 1);
    runtime
        .block_on(nodes[0].disable_port_mapping())
        .expect("stopped");
}

#[test]
fn a_value_that_waited_out_a_suspension_is_never_published_on_resume() {
    let runtime = test_runtime();
    let handle = runtime.handle().clone();
    let binds = [SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
    let mut node = managed(&binds, true, PERMANENT, true);
    node.enable_port_mapping(binding(Ipv4Addr::LOCALHOST), &handle)
        .expect("a confirmed allow enables the mapping");
    let SocketAddr::V4(local) = node.addresses().expect("addresses")[0] else {
        panic!("an IPv4 socket was bound");
    };
    let answer = injected_watch(&mut node, &runtime);
    let external = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40_000);

    // An ordinary durable commit in flight only suspends publication; the slot stays owned.
    {
        let view = node.access_gate.management_view.as_mut().expect("view");
        view.routes_required = true;
        view.routes_version = 0;
    }
    node.poll(WALL, 0).expect("poll");
    assert!(!node.port_mapping.as_ref().expect("state").published);

    // The backend answer arrives while nothing may be published, and the pending ticks outlive the
    // lease it reported: by the resume it can only be a stale fact.
    announced(&answer, local, external, Some(Duration::from_millis(1_000)));
    node.poll(WALL, 1_000).expect("poll");
    node.poll(WALL, 1_500).expect("poll");
    assert!(node.port_mapping_observation().is_none());

    // Resuming publishes nothing of its own: the value that waited is not a fresh lease.
    node.access_gate
        .management_view
        .as_mut()
        .expect("view")
        .routes_version = 1;
    node.poll(WALL, 2_100).expect("poll");
    assert!(node.port_mapping.as_ref().expect("state").published);
    assert!(
        node.port_mapping_observation().is_none(),
        "a value that waited out a suspension is never published on resume"
    );

    // Only a notification after the resume publishes, bounded by the previous read plus its lease.
    announced(&answer, local, external, Some(Duration::from_millis(2_000)));
    node.poll(WALL, 2_600).expect("poll");
    let resumed = node
        .port_mapping_observation()
        .expect("a new answer publishes");
    assert_eq!(resumed.observed_ms, 2_600);
    assert_eq!(resumed.validation_deadline_ms, 4_100);
    assert!(resumed.validation_deadline_ms <= 2_600 + 2_000);
    let slot = node.port_mapping.as_ref().expect("state").generation;
    assert_eq!(resumed.generation, slot);
    runtime
        .block_on(node.disable_port_mapping())
        .expect("stopped");
}

#[test]
fn an_expiry_and_a_new_value_in_one_tick_keep_the_new_generation() {
    let runtime = test_runtime();
    let (mut node, local, answer) = mapped(&runtime);
    let external = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40_000);
    let lease = Some(Duration::from_millis(2_000));

    announced(&answer, local, external, lease);
    node.poll(WALL, 0).expect("poll");
    let first = node.port_mapping_observation().expect("published");
    assert_eq!(first.validation_deadline_ms, 2_000);

    // The expired answer goes and the new value of the same tick is published under its own
    // generation, never as a continuation of the withdrawn one.
    node.poll(WALL, 1_500).expect("poll");
    announced(&answer, local, external, lease);
    node.poll(WALL, 2_000).expect("poll");
    let next = node.port_mapping_observation().expect("the new value");
    assert_eq!(next.generation, first.generation + 1);
    assert_eq!(next.observed_ms, 2_000);
    assert_eq!(next.validation_deadline_ms, 3_500);
    runtime
        .block_on(node.disable_port_mapping())
        .expect("stopped");
}

#[test]
fn a_closed_backend_watch_never_revives_the_last_answer() {
    let runtime = test_runtime();
    let (mut node, local, answer) = mapped(&runtime);
    let external = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40_000);

    announced(&answer, local, external, Some(Duration::from_millis(2_000)));
    node.poll(WALL, 0).expect("poll");
    let first = node.port_mapping_observation().expect("published");

    // The backend stops publishing: a poll neither panics nor invents a new fact.
    drop(answer);
    node.poll(WALL, 1_000).expect("poll");
    let kept = node.port_mapping_observation().expect("still current");
    assert_eq!(kept.validation_deadline_ms, first.validation_deadline_ms);

    node.poll(WALL, 2_000).expect("poll");
    assert!(node.port_mapping_observation().is_none());
    node.poll(WALL, 3_000).expect("poll");
    assert!(node.port_mapping_observation().is_none());
    let state = node.port_mapping.as_ref().expect("still owned");
    assert!(state.published && !state.disabled);
    runtime
        .block_on(node.disable_port_mapping())
        .expect("stopped");
}

#[test]
fn a_known_lease_that_waited_past_its_bound_before_the_first_tick_is_refused() {
    let runtime = test_runtime();
    let (mut node, local, answer) = mapped(&runtime);
    let external = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40_000);

    // `mapped` enables before any poll, so the slot inherits the start of this Node's time domain.
    // The value then waited five of its own one-second leases before the first tick read it.
    announced(&answer, local, external, Some(Duration::from_millis(1_000)));
    node.poll(WALL, 5_000).expect("poll");
    assert!(
        node.port_mapping_observation().is_none(),
        "a value that waited past its lease is not dated by the tick that read it"
    );
    let state = node.port_mapping.as_ref().expect("still owned");
    assert!(state.published && !state.disabled);

    // A genuine notification after that tick still publishes, so the slot is not wedged.
    announced(&answer, local, external, Some(Duration::from_millis(2_000)));
    node.poll(WALL, 5_500).expect("poll");
    let observed = node.port_mapping_observation().expect("a new answer");
    assert_eq!(observed.observed_ms, 5_500);
    assert_eq!(observed.validation_deadline_ms, 7_000);
    runtime
        .block_on(node.disable_port_mapping())
        .expect("stopped");
}

#[test]
fn an_unknown_lease_that_waited_past_the_conservative_window_is_refused() {
    let runtime = test_runtime();
    let (mut node, local, answer) = mapped(&runtime);
    let external = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40_000);

    announced(&answer, local, external, None);
    node.poll(WALL, UNKNOWN_LEASE_TTL_MS + 1).expect("poll");
    assert!(
        node.port_mapping_observation().is_none(),
        "an unknown lease is not granted a window it already outlived"
    );
    let state = node.port_mapping.as_ref().expect("still owned");
    assert!(state.published && !state.disabled);
    runtime
        .block_on(node.disable_port_mapping())
        .expect("stopped");
}

#[test]
fn an_enable_on_a_long_polled_node_still_publishes_a_new_answer() {
    let runtime = test_runtime();
    let handle = runtime.handle().clone();
    let mut node = lab(&[SocketAddr::from((Ipv4Addr::LOCALHOST, 0))]);

    // An unmanaged Node that already polled far into its own domain keeps that time as the bound: a
    // fallback to zero would date every first answer of such a Node in the past.
    node.poll(WALL, 60_000).expect("poll");
    let SocketAddr::V4(local) = node.addresses().expect("addresses")[0] else {
        panic!("an IPv4 socket was bound");
    };
    node.enable_port_mapping(binding(*local.ip()), &handle)
        .expect("enabled");
    let answer = injected_watch(&mut node, &runtime);
    announced(
        &answer,
        local,
        SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40_000),
        Some(Duration::from_millis(2_000)),
    );
    node.poll(WALL, 60_500).expect("poll");
    let observed = node.port_mapping_observation().expect("a new answer");
    assert_eq!(observed.observed_ms, 60_500);
    assert_eq!(observed.validation_deadline_ms, 62_000);
    runtime
        .block_on(node.disable_port_mapping())
        .expect("stopped");
}

/// Exercise the real Client lifecycle fence without pretending this is an OS event injection.
fn recheck_real_binding(runtime: &tokio::runtime::Runtime, node: &Node) -> u64 {
    let state = node.port_mapping.as_ref().expect("state");
    let client = state.client.as_ref().expect("real client").clone();
    let old = client.binding_state().revision;
    client.deactivate();
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(2), async {
            while client.binding_state().revision == old {
                tokio::task::yield_now().await;
            }
            client.update_local_port(NonZeroU16::new(state.local.port()).unwrap());
            while !client.binding_state().valid {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the real listener is stopped and the same kernel binding is rechecked");
    });
    client.binding_state().revision
}

#[test]
fn sdk_mapping_deltas_discard_a_binding_revision_window() {
    let runtime = test_runtime();
    let (mut node, _, _answer) = mapped(&runtime);
    bump_mapping_metrics(&node, 1, 1, 0);
    node.poll(WALL, 0).unwrap();
    let first = node.statistics_snapshot(WALL, 0);
    let attempts = first.counters[Counter::PortMappingAttempts as usize];
    let creates = first.counters[Counter::PortMappingSuccess as usize];
    let renewals = first.counters[Counter::PortMappingRenewSuccess as usize];
    recheck_real_binding(&runtime, &node);
    bump_mapping_metrics(&node, 3, 1, 2);
    node.poll(WALL, 100).unwrap(); // The new revision withdraws and rebases before returning.
    let boundary = node.statistics_snapshot(WALL, 100);
    assert_eq!(
        boundary.counters[Counter::PortMappingAttempts as usize],
        attempts
    );
    assert_eq!(
        boundary.counters[Counter::PortMappingSuccess as usize],
        creates
    );
    assert_eq!(
        boundary.counters[Counter::PortMappingRenewSuccess as usize],
        renewals
    );
    bump_mapping_metrics(&node, 1, 0, 1);
    node.poll(WALL, 200).unwrap();
    let after = node.statistics_snapshot(WALL, 200);
    assert_eq!(
        after.counters[Counter::PortMappingAttempts as usize],
        attempts + 1
    );
    assert_eq!(
        after.counters[Counter::PortMappingSuccess as usize],
        creates
    );
    assert_eq!(
        after.counters[Counter::PortMappingRenewSuccess as usize],
        renewals + 1
    );
    runtime.block_on(node.disable_port_mapping()).unwrap();
}

#[test]
fn coalesced_none_and_some_withdraw_first_and_getter_rejects_before_tick() {
    let runtime = test_runtime();
    let (mut node, local, answer) = mapped(&runtime);
    let external = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40_000);
    announced(&answer, local, external, Some(Duration::from_millis(2_000)));
    node.poll(WALL, 0).unwrap();
    let old = node.port_mapping_observation().unwrap();
    let revision = recheck_real_binding(&runtime, &node);
    assert!(
        node.port_mapping_observation().is_none(),
        "known epoch changes fence the getter before poll"
    );
    answer.send_modify(|snapshot| {
        snapshot.revision = revision;
        snapshot.info = None;
        snapshot.failure = None;
    });
    announced(&answer, local, external, Some(Duration::from_millis(2_000)));
    node.poll(WALL, 500).unwrap();
    assert!(
        node.port_mapping_observation().is_none(),
        "the withdrawal is visible for one tick"
    );
    node.poll(WALL, 600).unwrap();
    let new = node.port_mapping_observation().unwrap();
    assert!(new.generation > old.generation);
    assert_eq!(
        new.validation_deadline_ms, 2_000,
        "the withdrawal tick cannot extend a queued lease"
    );
    runtime.block_on(node.disable_port_mapping()).unwrap();
}

#[test]
fn an_old_epoch_some_cannot_be_dated_as_a_new_lease() {
    let runtime = test_runtime();
    let (mut node, local, answer) = mapped(&runtime);
    let external = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40_000);
    announced(&answer, local, external, None);
    node.poll(WALL, 0).unwrap();
    recheck_real_binding(&runtime, &node);
    announced(&answer, local, external, None); // the injected watcher still carries the old epoch
    node.poll(WALL, 100).unwrap();
    node.poll(WALL, 200).unwrap();
    assert!(node.port_mapping_observation().is_none());
    runtime.block_on(node.disable_port_mapping()).unwrap();
}

#[test]
fn an_event_withdrawal_tick_still_discards_answers_during_policy_suspension() {
    let runtime = test_runtime();
    let mut node = managed(
        &[SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
        true,
        PERMANENT,
        true,
    );
    node.enable_port_mapping(binding(Ipv4Addr::LOCALHOST), runtime.handle())
        .unwrap();
    let local = node.port_mapping.as_ref().unwrap().local;
    let answer = injected_watch(&mut node, &runtime);
    let external = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40_000);
    announced(&answer, local, external, None);
    node.poll(WALL, 0).unwrap();
    let view = node.access_gate.management_view.as_mut().unwrap();
    view.routes_required = true;
    view.routes_version = 0;
    let revision = recheck_real_binding(&runtime, &node);
    answer.send_modify(|snapshot| {
        snapshot.revision = revision;
        snapshot.info = None;
        snapshot.failure = None;
    });
    announced(&answer, local, external, None);
    node.poll(WALL, 100).unwrap();
    assert!(!node.port_mapping.as_ref().unwrap().published);
    node.access_gate
        .management_view
        .as_mut()
        .unwrap()
        .routes_version = 1;
    node.poll(WALL, 200).unwrap();
    assert!(
        node.port_mapping_observation().is_none(),
        "the event tick must not hide policy suspension"
    );
    announced(&answer, local, external, None);
    node.poll(WALL, 300).unwrap();
    assert!(node.port_mapping_observation().is_some());
    runtime.block_on(node.disable_port_mapping()).unwrap();
}

#[test]
fn generation_exhaustion_on_expiry_cannot_publish_a_waiting_answer() {
    let runtime = test_runtime();
    let (mut node, local, answer) = mapped(&runtime);
    let external = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40_000);
    announced(&answer, local, external, Some(Duration::from_millis(100)));
    node.poll(WALL, 0).unwrap();
    node.port_mapping.as_mut().unwrap().generation = u64::MAX;
    announced(&answer, local, external, None);
    node.poll(WALL, 100).unwrap();
    let state = node.port_mapping.as_ref().unwrap();
    assert!(state.disabled && state.client.is_some());
    assert_eq!(node.port_mapping_serial, u64::MAX);
    assert!(node.port_mapping_observation().is_none());
    node.poll(WALL, 101).unwrap();
    assert!(node.port_mapping_observation().is_none());
    runtime.block_on(node.disable_port_mapping()).unwrap();
    assert!(matches!(
        node.enable_port_mapping(binding(Ipv4Addr::LOCALHOST), runtime.handle()),
        Err(Error::PortMapping(
            bee_core::PortMappingError::GenerationExhausted
        ))
    ));
}

#[test]
fn generation_exhaustion_during_pending_never_resumes_publication() {
    let runtime = test_runtime();
    let mut node = managed(
        &[SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
        true,
        PERMANENT,
        true,
    );
    node.enable_port_mapping(binding(Ipv4Addr::LOCALHOST), runtime.handle())
        .unwrap();
    let local = node.port_mapping.as_ref().unwrap().local;
    let answer = injected_watch(&mut node, &runtime);
    let external = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40_000);
    announced(&answer, local, external, None);
    node.poll(WALL, 0).unwrap();
    node.port_mapping.as_mut().unwrap().generation = u64::MAX - 1;
    let view = node.access_gate.management_view.as_mut().unwrap();
    view.routes_required = true;
    view.routes_version = 0;
    node.poll(WALL, 1).unwrap();
    assert!(node.port_mapping.as_ref().unwrap().disabled);
    assert_eq!(node.port_mapping_serial, u64::MAX);
    node.access_gate
        .management_view
        .as_mut()
        .unwrap()
        .routes_version = 1;
    announced(&answer, local, external, None);
    node.poll(WALL, 2).unwrap();
    assert!(node.port_mapping_observation().is_none());
    assert!(node.port_mapping.as_ref().unwrap().client.is_some());
    runtime.block_on(node.disable_port_mapping()).unwrap();
}

#[test]
fn generation_overflow_is_terminal_and_an_old_cleanup_ack_cannot_free_a_new_slot() {
    let runtime = test_runtime();
    let (mut node, _, _) = mapped(&runtime);
    node.port_mapping.as_mut().unwrap().generation = u64::MAX;
    recheck_real_binding(&runtime, &node);
    node.poll(WALL, 1).unwrap();
    assert!(node.port_mapping.as_ref().unwrap().disabled);
    assert!(node.port_mapping_observation().is_none());
    runtime.block_on(node.disable_port_mapping()).unwrap();
    assert!(matches!(
        node.enable_port_mapping(binding(Ipv4Addr::LOCALHOST), runtime.handle()),
        Err(Error::PortMapping(
            bee_core::PortMappingError::GenerationExhausted
        ))
    ));

    let (mut node, _, _) = mapped(&runtime);
    let late = node.disable_port_mapping();
    runtime.block_on(node.disable_port_mapping()).unwrap();
    node.enable_port_mapping(binding(Ipv4Addr::LOCALHOST), runtime.handle())
        .unwrap();
    let generation = node.port_mapping.as_ref().unwrap().generation;
    runtime.block_on(late).unwrap();
    node.poll(WALL, 1).unwrap();
    assert_eq!(node.port_mapping.as_ref().unwrap().generation, generation);
    assert!(!node.port_mapping.as_ref().unwrap().disabled);
    runtime.block_on(node.disable_port_mapping()).unwrap();
}

/// The socket inodes of this process only, which is all a leaked backend socket could be.
fn process_sockets() -> std::collections::BTreeSet<u64> {
    let mut sockets = std::collections::BTreeSet::new();
    for entry in std::fs::read_dir("/proc/self/fd").expect("this process has an fd table") {
        let Ok(entry) = entry else { continue };
        // A descriptor that closes while the table is read simply has no target any more.
        let Ok(target) = std::fs::read_link(entry.path()) else {
            continue;
        };
        let Some(inode) = target
            .to_str()
            .and_then(|target| target.strip_prefix("socket:["))
            .and_then(|rest| rest.strip_suffix(']'))
            .and_then(|inode| inode.parse::<u64>().ok())
        else {
            continue;
        };
        sockets.insert(inode);
    }
    sockets
}

/// Real owned client against the harness-owned stock gateway: an enable/disable cycle must return
/// the process' socket set to the baseline it started from. An inode is reusable after a close, so
/// this can only under-report, never invent a leak.
#[test]
#[ignore = "needs the harness-owned stock gateway reachable at the binding's gateway address"]
fn owned_mapping_enable_disable_cycles_return_the_process_sockets_to_baseline() {
    let runtime = test_runtime();
    let handle = runtime.handle().clone();
    let mut node = lab(&[SocketAddr::from((Ipv4Addr::LOCALHOST, 0))]);
    let SocketAddr::V4(local) = node.addresses().expect("addresses")[0] else {
        panic!("an IPv4 socket was bound");
    };
    // Baseline taken after the fixture's own sockets exist and before any client is created.
    let baseline = process_sockets();
    let mut now = 0u64;
    for cycle in 0..5u64 {
        node.enable_port_mapping(binding(*local.ip()), &handle)
            .unwrap_or_else(|error| panic!("cycle {cycle}: enable {error}"));
        // A real answer of the real gateway, awaited inside one bounded budget per cycle.
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        let mut observed = None;
        while std::time::Instant::now() < deadline {
            now += 100;
            node.poll(WALL, now).expect("poll");
            if let Some(answer) = node.port_mapping_observation() {
                observed = Some(answer);
                break;
            }
            // Drive the backend on this current-thread runtime: a plain sleep would park it.
            runtime.block_on(async { tokio::time::sleep(Duration::from_millis(50)).await });
        }
        let Some(answer) = observed else {
            panic!(
                "cycle {cycle}: the stock gateway never answered within the bounded wait, sockets {:?}",
                process_sockets()
            );
        };
        assert_eq!(answer.socket, 0, "cycle {cycle}: another socket was mapped");
        assert_eq!(
            answer.local, local,
            "cycle {cycle}: the answer names another tuple"
        );
        assert_ne!(answer.external.port(), 0, "cycle {cycle}");

        runtime
            .block_on(node.disable_port_mapping())
            .unwrap_or_else(|error| panic!("cycle {cycle}: disable {error}"));
        // Same place, no extra sleep: a socket the backend only closes on a later tick shows here.
        let after = process_sockets();
        let leaked: Vec<u64> = after.difference(&baseline).copied().collect();
        assert!(
            leaked.is_empty(),
            "cycle {cycle}: sockets {leaked:?} outlived the released lease; baseline {baseline:?}, now {after:?}"
        );
        // The gateway lease is released, read from the slot's own fields instead of a timer.
        let state = node
            .port_mapping
            .as_ref()
            .expect("the stopped slot is still owned");
        assert!(
            state.disabled && !state.published,
            "cycle {cycle}: publication survived the release"
        );
        assert!(
            state.done.load(Ordering::Acquire),
            "cycle {cycle}: the backend never confirmed the release"
        );
        assert!(
            node.port_mapping_observation().is_none(),
            "cycle {cycle}: an observation outlived its lease"
        );
    }
    // The last cycle is included: nothing may survive it either.
    assert_eq!(
        process_sockets(),
        baseline,
        "the last cycle left sockets behind"
    );
    // The confirmed stop is reaped by the ordinary tick, not by a private reset, and that reaping
    // is the only thing left that may release the final client.
    node.poll(WALL, now + 1).expect("poll");
    assert!(
        node.port_mapping.is_none(),
        "a confirmed stop was not reaped"
    );
    assert_eq!(
        process_sockets(),
        baseline,
        "reaping the last slot changed the socket set"
    );
}
