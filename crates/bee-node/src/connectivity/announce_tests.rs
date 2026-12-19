//! Host-side announcement fixtures: a real private testnet, real bound mesh sockets and the exact
//! approval the Node captures from its own mapping slot.
//!
//! No mapping gateway exists in a fixture. Legacy protocol checks inject a control decision;
//! revocation and clock regressions below use production `approve` and real registered lookups.
//! All traffic stays on a private loopback testnet and throwaway keys are never formatted.
use super::cycle_key;
#[cfg(feature = "connectivity-mapping")]
use super::{Config, Discovery};
use crate::connectivity::{DiscoverySecret, discovery_tests::Scratch};
#[cfg(feature = "connectivity-mapping")]
use crate::{
    Node,
    connectivity::{
        dht::DhtBackend,
        discovery_tests::{mesh_addr, pair, protected_key, testnet},
    },
    experiment::pump,
};
#[cfg(feature = "connectivity-mapping")]
use bee_core::Error;
use bee_core::{
    Result,
    identity::{Identity, network_id},
};
#[cfg(feature = "connectivity-mapping")]
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    time::{Duration, Instant},
};

#[cfg(feature = "connectivity-mapping")]
use super::{AnnounceGate, announce_candidate, announce_policy_allows, managed_announce_allows};
#[cfg(feature = "connectivity-mapping")]
use bee_core::management::DhtMode;

/// One private three-node testnet client the fixture uses to read what the worker published.
#[cfg(feature = "connectivity-mapping")]
fn dht_client(bootstrap: &[SocketAddrV4]) -> Result<DhtBackend> {
    DhtBackend::open(Ipv4Addr::LOCALHOST, bootstrap)
}

#[cfg(feature = "connectivity-mapping")]
fn runtime() -> Result<tokio::runtime::Runtime> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    Ok(runtime)
}

#[cfg(feature = "connectivity-mapping")]
const CYCLE_TIMEOUT: Duration = Duration::from_secs(15);

#[cfg(feature = "connectivity-mapping")]
fn poll_until(deadline: Instant, mut ready: impl FnMut() -> Result<bool>) -> Result<bool> {
    while Instant::now() < deadline {
        if ready()? {
            return Ok(true);
        }
        std::thread::sleep(
            Duration::from_millis(5).min(deadline.saturating_duration_since(Instant::now())),
        );
    }
    Ok(false)
}

/// Unlike a lookup batch, the tracked completion is published after the announcement decision
/// and any blocking PUT. In particular, absence checks must not race an in-flight PUT.
#[cfg(feature = "connectivity-mapping")]
struct Cycle {
    handle: super::TestCycleHandle,
    before: u64,
}

#[cfg(feature = "connectivity-mapping")]
impl Cycle {
    fn start(node: &mut Node) -> Result<Self> {
        let discovery = node.discovery.as_mut().ok_or(Error::Connectivity(
            bee_core::ConnectivityError::DiscoveryDisabled,
        ))?;
        let before = super::lock(&discovery.results)
            .as_ref()
            .map_or(0, |batch| batch.sequence.max(batch.retained_sequence));
        let handle = discovery.test_tracked_cycle()?;
        Ok(Self { handle, before })
    }

    fn start_until(node: &mut Node, deadline: Instant) -> Result<Self> {
        let mut cycle = None;
        if !poll_until(deadline, || match Self::start(node) {
            Ok(started) => {
                cycle = Some(started);
                Ok(true)
            }
            Err(Error::Connectivity(bee_core::ConnectivityError::DiscoveryQueueFull)) => Ok(false),
            Err(error) => Err(error),
        })? {
            return Err(Error::Invalid("DISCOVERY_CYCLE_QUEUE_TIMEOUT"));
        }
        Ok(cycle.expect("queued tracked cycle"))
    }

    fn wait(
        self,
        node: &mut Node,
        deadline: Instant,
        mut drive_io: impl FnMut() -> Result<()>,
    ) -> Result<()> {
        let discovery = node.discovery.as_mut().expect("worker");
        if !poll_until(deadline, || {
            drive_io()?;
            Ok(discovery.test_cancel_cycle(self.handle.clone()))
        })? {
            return Err(Error::Invalid("DISCOVERY_CYCLE_TIMEOUT"));
        }
        if !super::lock(&discovery.results)
            .as_ref()
            .is_some_and(|batch| {
                batch.sequence.max(batch.retained_sequence) > self.before
                    && matches!(batch.error, None | Some("DISCOVERY_LOOKUP_EMPTY"))
            })
        {
            return Err(Error::Invalid("DISCOVERY_CYCLE_NO_LOOKUP"));
        }
        Ok(())
    }
}

#[cfg(feature = "connectivity-mapping")]
fn cycle_until(node: &mut Node, deadline: Instant) -> Result<()> {
    Cycle::start_until(node, deadline)?.wait(node, deadline, || Ok(()))
}

#[cfg(feature = "connectivity-mapping")]
fn one_cycle(node: &mut Node) -> Result<()> {
    cycle_until(node, Instant::now() + CYCLE_TIMEOUT)
}

#[cfg(feature = "connectivity-mapping")]
fn announcing_config(scratch: &Scratch, seed: [u8; 32], bootstrap: Vec<SocketAddrV4>) -> Config {
    Config {
        secret: scratch.record(),
        seeds: vec![seed],
        bootstrap,
        bootstrap_names: Vec::new(),
        options: Default::default(),
        source_socket: None,
        announce: true,
    }
}

#[cfg(feature = "connectivity-mapping")]
#[test]
fn binding_fence_requires_live_matching_nonterminal_revision() {
    // Synthetic channel only: this tests the send-time predicate, not OS monitoring or mapping.
    let (source, reader) = tokio::sync::watch::channel(portmapper::BindingState {
        revision: 11,
        valid: true,
    });
    let fence = super::BindingFence {
        reader,
        expected_revision: 11,
        #[cfg(target_os = "linux")]
        native: None,
        _source: None,
        socket: None,
        policy: None,
    };
    assert!(fence.current());
    assert!(fence.same_fact(&fence.clone()));
    assert!(
        !None::<super::BindingFence>
            .as_ref()
            .is_some_and(super::BindingFence::current)
    );
    source.send_replace(portmapper::BindingState {
        revision: 11,
        valid: false,
    });
    assert!(!fence.current());
    source.send_replace(portmapper::BindingState {
        revision: 12,
        valid: true,
    });
    assert!(
        !fence.current(),
        "kernel recovery cannot revive an old approval"
    );
    let fresh = super::BindingFence {
        reader: fence.reader.clone(),
        expected_revision: 12,
        #[cfg(target_os = "linux")]
        native: None,
        _source: None,
        socket: None,
        policy: None,
    };
    assert!(fresh.current());
    assert!(!fence.same_fact(&fresh));
    source.send_replace(portmapper::BindingState {
        revision: u64::MAX,
        valid: true,
    });
    assert!(!fresh.current());
    let terminal = super::BindingFence {
        reader: fresh.reader.clone(),
        expected_revision: u64::MAX,
        #[cfg(target_os = "linux")]
        native: None,
        _source: None,
        socket: None,
        policy: None,
    };
    assert!(!terminal.current());
}

#[cfg(feature = "connectivity-mapping")]
#[test]
fn binding_fence_reader_does_not_keep_a_closed_source_authorized() {
    let (source, reader) = tokio::sync::watch::channel(portmapper::BindingState {
        revision: 3,
        valid: true,
    });
    let fence = super::BindingFence {
        reader,
        expected_revision: 3,
        #[cfg(target_os = "linux")]
        native: None,
        _source: None,
        socket: None,
        policy: None,
    };
    assert!(fence.current());
    let retained = fence.clone();
    drop(source);
    assert!(!fence.current());
    assert!(!retained.current());
}

#[cfg(all(
    test,
    target_os = "linux",
    feature = "connectivity-mapping",
    feature = "isolated-kernel-fixture"
))]
#[path = "binding_announce_tests.rs"]
mod binding_announce_tests;

#[cfg(feature = "connectivity-mapping")]
#[test]
fn only_the_strict_announce_mode_permits_an_announcement() {
    assert!(announce_policy_allows(true, Some(DhtMode::Announce)));
    // "Not `Off`" is enough for a lookup and never for an announcement.
    assert!(!announce_policy_allows(true, Some(DhtMode::Lookup)));
    assert!(!announce_policy_allows(true, Some(DhtMode::Off)));
    assert!(!announce_policy_allows(true, None));
    assert!(!announce_policy_allows(false, Some(DhtMode::Announce)));
    // A Node with no management plane at all keeps only its own local opt-in.
    assert!(managed_announce_allows(None));
    let announce = Some((true, Some(DhtMode::Announce)));
    assert!(managed_announce_allows(announce));
    assert!(!managed_announce_allows(Some((
        true,
        Some(DhtMode::Lookup)
    ))));
    assert!(!managed_announce_allows(Some((
        false,
        Some(DhtMode::Announce)
    ))));
}

#[cfg(feature = "connectivity-mapping")]
#[test]
fn the_announcement_gate_needs_every_condition_on_its_own() {
    let tuple: SocketAddrV4 = "127.0.0.1:41000".parse().expect("literal tuple");
    let answer = Some((tuple, 90_000));
    let mut gate = AnnounceGate {
        enabled: true,
        policy: Some((true, Some(DhtMode::Announce))),
        exact: true,
        member: true,
    };
    assert_eq!(announce_candidate(gate, answer, 0), Some(tuple));
    // The local opt-in is the only switch: publishing is not additionally gated on an inbound
    // reachability proof, because the announcement path compares the tuple with the confirmed WAN.
    gate.enabled = false;
    assert_eq!(announce_candidate(gate, answer, 0), None);
    gate.enabled = true;
    // The answer must still belong to this Node's own bound tuple and to a current member term.
    gate.exact = false;
    assert_eq!(announce_candidate(gate, answer, 0), None);
    gate.exact = true;
    gate.member = false;
    assert_eq!(announce_candidate(gate, answer, 0), None);
    gate.member = true;
    // A lookup-only policy keeps looking up and never announces.
    gate.policy = Some((true, Some(DhtMode::Lookup)));
    assert_eq!(announce_candidate(gate, answer, 0), None);
    gate.policy = Some((true, Some(DhtMode::Announce)));
    // An answer whose own window already ended, or no answer at all, publishes nothing.
    assert_eq!(announce_candidate(gate, Some((tuple, 0)), 0), None);
    assert_eq!(announce_candidate(gate, None, 0), None);
}

#[test]
fn one_cycle_uses_one_key_and_the_rotated_key_only_inside_its_window() -> Result<()> {
    let scratch = Scratch::new()?;
    let network = network_id(&Identity::generate()?.public());
    let mut secret = DiscoverySecret::create(&scratch.record(), network)?;
    let first = *secret.current()?.as_bytes();
    // Without a rotation every cycle uses the current key, so both share one budget.
    assert!(cycle_key(&secret, 0, 0).map(|key| key.bytes) == Some(first));
    assert!(cycle_key(&secret, 1, 0).map(|key| key.bytes) == Some(first));

    secret.rotate(0, 1_000)?;
    let current = *secret.current()?.as_bytes();
    assert!(current != first);
    // Even cycles take the current key, odd cycles the rotated-out one.
    assert!(cycle_key(&secret, 0, 0).map(|key| key.bytes) == Some(current));
    let previous = cycle_key(&secret, 1, 0).expect("rotated-out key");
    assert!(previous.bytes == first);
    assert!(previous.rotated);
    // Outside the window the odd cycle falls back to the current key instead of querying twice.
    assert!(cycle_key(&secret, 1, 1_000).map(|key| key.bytes) == Some(current));
    Ok(())
}

#[cfg(feature = "connectivity-mapping")]
#[test]
fn an_approved_tuple_is_announced_under_the_queried_key() -> Result<()> {
    let scratch = Scratch::new()?;
    let (_testnet, bootstrap) = testnet();
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let network = network_id(&a.public());
    let key = protected_key(&scratch, network)?;
    let b_id = b.id();
    let mut nodes = pair(a, b)?;
    // The Node's own real bound mesh socket is the tuple a mapping answer would externalise.
    let own = mesh_addr(&nodes[0])?;
    let runtime = runtime()?;
    nodes[0].enable_discovery(
        announcing_config(&scratch, b_id, bootstrap.clone()),
        runtime.handle(),
    )?;
    nodes[0]
        .discovery
        .as_mut()
        .expect("worker")
        .test_approve(own, None, 60_000)?;

    let searcher = dht_client(&bootstrap)?;
    let deadline = Instant::now() + CYCLE_TIMEOUT;
    let announced = poll_until(deadline, || {
        cycle_until(&mut nodes[0], deadline)?;
        Ok(searcher.lookup(key)?.contains(&own))
    })?;
    assert!(
        announced,
        "an approved tuple was never announced: {:?}",
        nodes[0].stats.last_drop
    );
    // The real PUT of the worker is one attempt and one success, counted where it happened.
    let counters = nodes[0].statistics_snapshot(crate::experiment::WALL, 0);
    assert!(counters.counters[crate::telemetry::Counter::DhtAnnounceAttempts as usize] >= 1);
    assert!(counters.counters[crate::telemetry::Counter::DhtAnnounceSuccess as usize] >= 1);
    // The announcement carries the mesh tuple, never the DHT socket of the worker itself.
    let dht = nodes[0]
        .discovery_local_addr()
        .ok_or(Error::Invalid("DISCOVERY_NO_SOCKET"))?;
    assert_ne!(dht.port(), own.port());
    assert!(!searcher.lookup(key)?.contains(&dht));

    let cleanup = nodes[0].stop_discovery();
    runtime.block_on(cleanup.wait())?;
    searcher.close()?;
    Ok(())
}

#[cfg(feature = "connectivity-mapping")]
#[test]
fn changed_mapping_republishes_before_the_periodic_lookup_and_allows_cold_discovery() -> Result<()>
{
    let scratch = Scratch::new()?;
    let routers = mainline::Testnet::builder(2).build()?;
    let bootstrap: Vec<_> = routers
        .bootstrap
        .iter()
        .map(|addr| addr.parse().unwrap())
        .collect();
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    // 让发布者在同时发起时有优先权；误拨本机旧地址会妨碍处理对端的握手。
    let (a, b) = if a.id() > b.id() { (a, b) } else { (b, a) };
    let reader = Scratch::new()?;
    DiscoverySecret::create(&scratch.record(), network_id(&a.public()))?
        .copy_to(&reader.record())?;
    let (a_id, b_id) = (a.id(), b.id());
    let runtime = runtime()?;
    let mut nodes = pair(a, b)?;
    let mesh = mesh_addr(&nodes[1])?;
    let previous = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let old = SocketAddrV4::new(Ipv4Addr::LOCALHOST, previous.local_addr()?.port());
    nodes[1].enable_discovery(
        announcing_config(&scratch, a_id, bootstrap.clone()),
        runtime.handle(),
    )?;
    let published = |node: &mut Node, count: u64| {
        poll_until(Instant::now() + CYCLE_TIMEOUT, || {
            let stats = node.statistics_snapshot(crate::experiment::WALL, 0);
            Ok(stats.counters[crate::telemetry::Counter::DhtAnnounceSuccess as usize] >= count)
        })
    };
    let worker = nodes[1].discovery.as_mut().unwrap();
    worker.test_approve(old, None, 60_000)?;
    assert!(
        published(&mut nodes[1], 1)?,
        "旧地址未发布：{:?}",
        nodes[1].discovery_diagnostics()
    );

    // 两个 STUN 结果先发生分歧，下一次一致时批准新 tuple。测试不手动唤醒查询。
    let worker = nodes[1].discovery.as_mut().unwrap();
    worker.test_revoke();
    worker.test_approve(mesh, None, 60_000)?;
    assert!(
        published(&mut nodes[1], 2)?,
        "新地址未发布：{:?}",
        nodes[1].discovery_diagnostics()
    );
    assert_eq!(nodes[1].discovery_diagnostics().unwrap().hints_count, 0);

    // 查询端只知道两个固定 DHT 路由器和受信身份，启动前没有对端地址或会话。
    let mut lookup = announcing_config(&reader, b_id, bootstrap);
    lookup.announce = false;
    assert!(nodes[0].transports.neighbors.is_empty());
    nodes[0].enable_discovery(lookup, runtime.handle())?;
    let started = Instant::now();
    let mut elapsed = 0;
    let joined = poll_until(started + CYCLE_TIMEOUT, || {
        pump(&mut nodes, elapsed)?;
        // DHT 可同时返回新旧地址，推进节点时钟以便旧地址的握手超时。
        elapsed += 100;
        assert!(elapsed <= super::LOOKUP_PERIOD_MS);
        Ok(nodes[0].neighbor_epoch(b_id).is_some())
    })?;
    assert!(
        joined,
        "未建立邻接：{:?}, {:?}",
        nodes[0].discovery_diagnostics(),
        nodes[0].stats.last_drop
    );
    assert!(nodes[0].transports.neighbors[&b_id].configured.is_empty());
    for node in &mut nodes {
        runtime.block_on(node.stop_discovery().wait())?;
    }
    Ok(())
}

#[cfg(feature = "connectivity-mapping")]
#[test]
fn no_forbidden_approval_is_ever_announced() -> Result<()> {
    let scratch = Scratch::new()?;
    let (_testnet, bootstrap) = testnet();
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let network = network_id(&a.public());
    let key = protected_key(&scratch, network)?;
    let b_id = b.id();
    let mut nodes = pair(a, b)?;
    let own = mesh_addr(&nodes[0])?;
    let hint = mesh_addr(&nodes[1])?;
    let foreign: SocketAddrV4 = "127.0.0.2:41000".parse().expect("literal tuple");
    let runtime = runtime()?;
    nodes[0].enable_discovery(
        announcing_config(&scratch, b_id, bootstrap.clone()),
        runtime.handle(),
    )?;

    let deadline = Instant::now() + Duration::from_secs(30);
    // A generation this worker never had and an already expired approval are each refused on their
    // own; both still run a full cycle, so the lookup side is exercised too.
    {
        let discovery = nodes[0].discovery.as_mut().expect("worker");
        discovery.test_approve(own, Some(0), 60_000)?;
    }
    cycle_until(&mut nodes[0], deadline)?;
    {
        let discovery = nodes[0].discovery.as_mut().expect("worker");
        discovery.test_approve(own, None, 0)?;
    }
    cycle_until(&mut nodes[0], deadline)?;
    // A WAN the DHT itself never observed is refused by the SDK check.
    {
        let discovery = nodes[0].discovery.as_mut().expect("worker");
        discovery.test_approve(foreign, None, 60_000)?;
    }
    cycle_until(&mut nodes[0], deadline)?;
    // A revoked approval is gone before the next cycle reads it.
    {
        let discovery = nodes[0].discovery.as_mut().expect("worker");
        discovery.test_approve(own, None, 60_000)?;
        discovery.test_revoke();
    }
    cycle_until(&mut nodes[0], deadline)?;

    // The lookup side still works: another fixture publishes a hint and the worker finds it.
    let announcer = dht_client(&bootstrap)?;
    assert!(
        poll_until(deadline, || {
            announcer.lookup(key)?;
            match announcer.test_wan_observed() {
                Err(Error::Connectivity(bee_core::ConnectivityError::DhtBusy)) => Ok(false),
                observed => observed,
            }
        })?,
        "the hint announcer never observed its WAN address"
    );
    announcer.announce(key, hint)?;
    announcer.close()?;
    let authenticated = poll_until(deadline, || {
        // One cycle publishes the hint, the same cycle's announcement stays forbidden.
        cycle_until(&mut nodes[0], deadline)?;
        pump(&mut nodes, 0)?;
        Ok(nodes[0].neighbor_epoch(b_id).is_some())
    })?;
    assert!(
        authenticated,
        "the ordinary lookup stopped working: {:?}",
        nodes[0].stats.last_drop
    );
    let searcher = dht_client(&bootstrap)?;
    let seen = searcher.lookup(key)?;
    assert!(
        seen.contains(&hint),
        "the published hint never arrived: {seen:?}"
    );
    assert!(
        !seen.contains(&own),
        "a forbidden approval was announced: {seen:?}"
    );
    assert!(
        !seen.contains(&foreign),
        "a foreign-WAN approval was announced: {seen:?}"
    );

    let cleanup = nodes[0].stop_discovery();
    runtime.block_on(cleanup.wait())?;
    searcher.close()?;
    Ok(())
}

#[cfg(feature = "connectivity-mapping")]
#[test]
fn the_rotated_out_key_announces_from_the_same_cycle() -> Result<()> {
    let scratch = Scratch::new()?;
    let (_testnet, bootstrap) = testnet();
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let network = network_id(&a.public());
    // The fixture created the record, so it knows the key the worker loads as its current one.
    let rotated_out = protected_key(&scratch, network)?;
    let b_id = b.id();
    let mut nodes = pair(a, b)?;
    let own = mesh_addr(&nodes[0])?;
    let runtime = runtime()?;
    nodes[0].enable_discovery(
        announcing_config(&scratch, b_id, bootstrap.clone()),
        runtime.handle(),
    )?;
    // One rotation keeps the previous key in memory only; both keys share the single cycle.
    nodes[0].rotate_discovery_secret(60_000)?;
    nodes[0]
        .discovery
        .as_mut()
        .expect("worker")
        .test_approve(own, None, 60_000)?;

    let searcher = dht_client(&bootstrap)?;
    let deadline = Instant::now() + CYCLE_TIMEOUT;
    let announced = poll_until(deadline, || {
        cycle_until(&mut nodes[0], deadline)?;
        Ok(searcher.lookup(rotated_out)?.contains(&own))
    })?;
    assert!(
        announced,
        "the rotated-out key was never announced under: {:?}",
        nodes[0].stats.last_drop
    );

    let cleanup = nodes[0].stop_discovery();
    runtime.block_on(cleanup.wait())?;
    searcher.close()?;
    Ok(())
}

#[cfg(feature = "connectivity-mapping")]
#[test]
fn an_expired_rotation_window_is_never_announced() -> Result<()> {
    let scratch = Scratch::new()?;
    let (_testnet, bootstrap) = testnet();
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let network = network_id(&a.public());
    let rotated_out = protected_key(&scratch, network)?;
    let b_id = b.id();
    let mut nodes = pair(a, b)?;
    let own = mesh_addr(&nodes[0])?;
    let runtime = runtime()?;
    nodes[0].enable_discovery(
        announcing_config(&scratch, b_id, bootstrap.clone()),
        runtime.handle(),
    )?;
    // Model a window already closed when the worker applies the rotation. The previous key
    // exists, but even the first odd cycle must fall back to the current key.
    nodes[0].rotate_discovery_secret(0)?;
    let deadline = Instant::now() + CYCLE_TIMEOUT;
    nodes[0]
        .discovery
        .as_mut()
        .expect("worker")
        .test_approve(own, None, 60_000)?;
    // Run both parities after the rotation is applied, without waiting for a wall-clock overlap.
    for _ in 0..2 {
        cycle_until(&mut nodes[0], deadline)?;
    }
    // Wait for a real PUT before stopping the worker, which owns the secret's sidecar lock.
    let sent = poll_until(deadline, || {
        let counters = nodes[0].statistics_snapshot(crate::experiment::WALL, 0);
        if counters.counters[crate::telemetry::Counter::DhtAnnounceSuccess as usize] > 0 {
            return Ok(true);
        }
        cycle_until(&mut nodes[0], deadline)?;
        Ok(false)
    })?;
    assert!(sent, "the approved worker never completed a PUT");
    let cleanup = nodes[0].stop_discovery();
    runtime.block_on(cleanup.wait())?;
    let current = *DiscoverySecret::load(&scratch.record(), network)?
        .current()?
        .as_bytes();
    assert!(
        current != rotated_out,
        "the worker did not rotate the discovery key"
    );

    let searcher = dht_client(&bootstrap)?;
    let announced = poll_until(deadline, || Ok(searcher.lookup(current)?.contains(&own)))?;
    assert!(
        announced,
        "the current key never received the approved tuple"
    );
    let seen = searcher.lookup(rotated_out)?;
    assert!(
        !seen.contains(&own),
        "an expired rotation window was still announced: {seen:?}"
    );
    searcher.close()?;
    Ok(())
}

#[cfg(feature = "connectivity-mapping")]
fn candidate(external: SocketAddrV4, observed_ms: u64, deadline: u64) -> super::Candidate {
    super::Candidate {
        mapping_generation: 41,
        observed_ms,
        revision: observed_ms,
        socket: 0,
        local: external,
        external,
        deadline,
        // Synthetic live source only for pure clock/permission fixtures, never Node capture.
        binding: Some(super::BindingFence::synthetic()),
    }
}

#[cfg(feature = "connectivity-mapping")]
fn refresh_worker_clock(discovery: &Discovery) -> Result<()> {
    let previous = discovery.worker_clock().expect("initial sample");
    let deadline = Instant::now() + Duration::from_secs(3);
    // Don't send the wakeup in the same millisecond as the last sample.
    assert!(poll_until(deadline, || Ok(
        discovery.now_for_test() > previous
    ))?);
    assert!(discovery.control.try_send(super::Command::Revoke).is_ok());
    assert!(
        poll_until(deadline, || Ok(discovery.worker_clock() > Some(previous)))?,
        "worker did not publish its clock sample"
    );
    Ok(())
}

#[cfg(feature = "connectivity-mapping")]
fn pause_next_lookup(node: &Node) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
    let (entered, observed) = std::sync::mpsc::channel();
    let (release, gate) = std::sync::mpsc::channel();
    let discovery = node.discovery.as_ref().expect("worker");
    let backend = super::lock(&discovery.backend)
        .as_ref()
        .cloned()
        .expect("opened backend");
    *super::lock(&backend.lookup_pause) = Some((entered, gate));
    refresh_worker_clock(discovery).expect("worker clock refresh");
    (observed, release)
}

#[cfg(feature = "connectivity-mapping")]
#[test]
fn frozen_and_slow_node_clocks_never_renew_a_queued_mapping_fact() -> Result<()> {
    for slow in [false, true] {
        let scratch = Scratch::new()?;
        let (_testnet, bootstrap) = testnet();
        let (a, b) = (Identity::generate()?, Identity::generate()?);
        let key = protected_key(&scratch, network_id(&a.public()))?;
        let b_id = b.id();
        let mut nodes = pair(a, b)?;
        let own = mesh_addr(&nodes[0])?;
        let runtime = runtime()?;
        nodes[0].enable_discovery(
            announcing_config(&scratch, b_id, bootstrap.clone()),
            runtime.handle(),
        )?;
        one_cycle(&mut nodes[0])?;
        let (entered, release) = pause_next_lookup(&nodes[0]);
        let fact = candidate(own, 0, 200);
        let mut window = None;
        nodes[0]
            .discovery
            .as_mut()
            .expect("worker")
            .approve(0, Some(fact.clone()), &mut window);
        let first = window.as_ref().expect("converted").expires;
        let (_, _, first_sample) = nodes[0]
            .discovery
            .as_ref()
            .expect("worker")
            .approved
            .expect("first window has a live permit");
        let deadline = Instant::now() + CYCLE_TIMEOUT;
        let cycle = Cycle::start_until(&mut nodes[0], deadline)?;
        entered
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("real lookup registered");
        for tick in 0..4 {
            let discovery = nodes[0].discovery.as_mut().expect("worker");
            // Model advancing worker samples while Node time is frozen or advances slowly.
            discovery.clock.store(
                first_sample.saturating_sub(100).saturating_add(tick * 100),
                super::Ordering::Release,
            );
            discovery.approve(if slow { tick } else { 0 }, Some(fact.clone()), &mut window);
            assert!(window.as_ref().expect("retained fact").expires <= first);
        }
        // Keep the lookup parked until the original production deadline, not a guessed delay.
        assert!(poll_until(deadline, || Ok(Instant::now() >= first))?);
        {
            let discovery = nodes[0].discovery.as_mut().expect("worker");
            discovery.revoke();
            discovery.approve(0, Some(fact.clone()), &mut window);
            assert!(window.as_ref().expect("fact survives withdrawal").expires <= first);
        }
        release.send(()).expect("lookup still parked");
        cycle.wait(&mut nodes[0], deadline, || Ok(()))?;
        cycle_until(&mut nodes[0], deadline)?;
        let searcher = dht_client(&bootstrap)?;
        assert!(
            !searcher.lookup(key)?.contains(&own),
            "an expired mapping was dispatched"
        );
        {
            let discovery = nodes[0].discovery.as_mut().expect("worker");
            discovery.withdraw();
            discovery.allow();
            discovery.approve(0, Some(fact), &mut window);
            assert!(window.as_ref().expect("fact survives generations").expires <= first);
            assert!(
                discovery.approved.is_none(),
                "an expired fact revived after withdrawal"
            );
        }
        runtime.block_on(nodes[0].disable_discovery())?;
        searcher.close()?;
    }
    Ok(())
}

#[cfg(feature = "connectivity-mapping")]
struct ObservedRouter {
    socket: std::net::UdpSocket,
    server: std::net::SocketAddr,
    client: Option<std::net::SocketAddr>,
    puts: usize,
    requests: usize,
    responses: usize,
}

#[cfg(feature = "connectivity-mapping")]
impl ObservedRouter {
    fn new(server: SocketAddrV4) -> Result<Self> {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket,
            server: server.into(),
            client: None,
            puts: 0,
            requests: 0,
            responses: 0,
        })
    }

    fn address(&self) -> Result<SocketAddrV4> {
        match self.socket.local_addr()? {
            std::net::SocketAddr::V4(address) => Ok(address),
            _ => Err(Error::Invalid("DISCOVERY_FIXTURE_NOT_IPV4")),
        }
    }

    /// Forward bytes unchanged; only the real SDK server generates tokens and responses.
    fn pump(&mut self) -> Result<()> {
        let mut bytes = [0; 4096];
        for _ in 0..64 {
            match self.socket.recv_from(&mut bytes) {
                Ok((len, source)) => {
                    let target = if source == self.server {
                        self.responses += 1;
                        self.client.expect("response follows a client request")
                    } else {
                        self.client = Some(source);
                        self.requests += 1;
                        self.puts += usize::from(
                            bytes[..len]
                                .windows(b"1:q13:announce_peer".len())
                                .any(|part| part == b"1:q13:announce_peer"),
                        );
                        self.server
                    };
                    self.socket.send_to(&bytes[..len], target)?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    // The ignored kernel fixture drives its runtime and the wire in short alternating slices.
    #[cfg(all(target_os = "linux", feature = "isolated-kernel-fixture"))]
    fn pump_for(&mut self, duration: Duration) -> Result<()> {
        poll_until(Instant::now() + duration, || {
            self.pump()?;
            Ok(false)
        })?;
        Ok(())
    }

    fn cycle_until(&mut self, node: &mut Node, deadline: Instant) -> Result<()> {
        Cycle::start_until(node, deadline)?.wait(node, deadline, || self.pump())
    }

    fn cycle(&mut self, node: &mut Node) -> Result<()> {
        self.cycle_until(node, Instant::now() + CYCLE_TIMEOUT)
    }
}

#[cfg(feature = "connectivity-mapping")]
#[test]
fn a_frozen_mapping_deadline_survives_production_stop_cleanup_and_enable() -> Result<()> {
    // 提前返回或断言失败时，节点须在运行时等待阻塞线程前析构并通知发现线程停止。
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let scratch = Scratch::new()?;
    // One real SDK server: all candidates use this observer, never a second bootstrap route.
    let testnet = mainline::Testnet::builder(1).build()?;
    let server = testnet.bootstrap[0]
        .parse()
        .expect("literal loopback router");
    let mut router = ObservedRouter::new(server)?;
    let bootstrap = vec![router.address()?];
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let _key = protected_key(&scratch, network_id(&a.public()))?;
    let b_id = b.id();
    let mut nodes = pair(a, b)?;
    let node = &mut nodes[0];
    let own = mesh_addr(node)?;
    let answer = crate::connectivity::mapping::injected_discovery_watch(node, &runtime)?;
    node.enable_discovery(
        announcing_config(&scratch, b_id, bootstrap.clone()),
        runtime.handle(),
    )?;
    router.cycle(node)?;
    refresh_worker_clock(node.discovery.as_ref().expect("worker"))?;
    let revision = answer.borrow().revision;
    let sequence = std::cell::Cell::new(0u64);
    let notification = |lease_ms| {
        let next = sequence.get().checked_add(1).expect("fixture sequence");
        sequence.set(next);
        portmapper::MappingSnapshot {
            revision,
            info_sequence: next,
            mapping_scope: None,
            failure: None,
            failure_counts: answer.borrow().failure_counts,
            info: Some(portmapper::MappingInfo {
                protocol: portmapper::MappingProtocol::Pcp,
                transport: portmapper::Protocol::Udp,
                local: own,
                external: own,
                lease: Some(Duration::from_millis(lease_ms)),
                gateway_binding: None,
            }),
        }
    };
    answer.send_replace(notification(200));
    node.port_mapping_tick(0);
    node.discovery_tick(crate::experiment::WALL, 0)?;
    let original = node.port_mapping_observation().expect("time-zero fact");
    assert_eq!(original.observed_ms, 0);
    let first = node
        .discovery_announcement_window
        .as_ref()
        .expect("production conversion")
        .expires;
    assert!(node.discovery.as_ref().expect("worker").approved.is_some());
    assert!(
        Instant::now() < first,
        "the first finite window must be live"
    );
    assert!(poll_until(Instant::now() + CYCLE_TIMEOUT, || {
        router.pump()?;
        Ok(Instant::now() >= first)
    })?);
    node.discovery_tick(crate::experiment::WALL, 0)?;
    assert!(node.discovery.as_ref().expect("worker").approved.is_none());

    let cleanup = node.stop_discovery();
    runtime.block_on(cleanup.wait())?;
    node.enable_discovery(
        announcing_config(&scratch, b_id, bootstrap),
        runtime.handle(),
    )?;
    let deadline = Instant::now() + CYCLE_TIMEOUT;
    router.cycle_until(node, deadline)?;
    let before = router.puts;
    let requests = router.requests;
    for _ in 0..2 {
        // No new watch notification, no logical time advance, and the same observation survives.
        node.port_mapping_tick(0);
        node.discovery_tick(crate::experiment::WALL, 0)?;
        assert!(node.discovery.as_ref().expect("worker").approved.is_none());
        assert!(
            node.discovery_announcement_window
                .as_ref()
                .expect("retained")
                .expires
                <= first
        );
        router.cycle_until(node, deadline)?;
    }
    let retained = node.port_mapping_observation().expect("unchanged mapping");
    assert_eq!(retained.generation, original.generation);
    assert_eq!(retained.observed_ms, original.observed_ms);
    assert_eq!(
        retained.validation_deadline_ms,
        original.validation_deadline_ms
    );
    assert_eq!(
        router.puts, before,
        "an expired fact produced a new wire PUT"
    );
    assert!(
        router.requests > requests,
        "lookup must still run through the observer"
    );

    // Even at the same logical time and external port, a real notification is a new fact.
    answer.send_replace(notification(10_000));
    node.port_mapping_tick(0);
    node.discovery_tick(crate::experiment::WALL, 0)?;
    let renewed = node.port_mapping_observation().expect("new notification");
    assert_eq!(renewed.generation, original.generation);
    assert_eq!(renewed.observed_ms, original.observed_ms);
    assert_eq!(renewed.external, original.external);
    assert!(node.discovery.as_ref().expect("worker").approved.is_some());
    assert!(
        node.discovery_announcement_window
            .as_ref()
            .expect("new fact")
            .expires
            > first
    );
    let deadline = Instant::now() + Duration::from_secs(8);
    let put = poll_until(deadline, || {
        router.cycle_until(node, deadline)?;
        Ok(router.puts > before)
    })?;
    assert!(put, "a genuinely new fact never produced a real PUT");
    runtime.block_on(node.disable_discovery())?;
    runtime.block_on(node.disable_port_mapping())?;
    Ok(())
}

#[cfg(feature = "connectivity-mapping")]
#[test]
fn dense_production_polls_keep_one_mapping_permit_and_dispatch_a_real_put() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let scratch = Scratch::new()?;
    let testnet = mainline::Testnet::builder(1).build()?;
    let server = testnet.bootstrap[0]
        .parse()
        .expect("literal loopback router");
    let mut router = ObservedRouter::new(server)?;
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let _key = protected_key(&scratch, network_id(&a.public()))?;
    let b_id = b.id();
    let mut nodes = pair(a, b)?;
    let node = &mut nodes[0];
    let own = mesh_addr(node)?;
    let answer = crate::connectivity::mapping::injected_discovery_watch(node, &runtime)?;
    node.enable_discovery(
        announcing_config(&scratch, b_id, vec![router.address()?]),
        runtime.handle(),
    )?;
    router.cycle(node)?;
    let (entered, release) = pause_next_lookup(node);
    crate::connectivity::mapping::tests::announced(
        &answer,
        own,
        own,
        Some(Duration::from_secs(30)),
    );
    node.poll(crate::experiment::WALL, 0)?;
    let discovery = node.discovery.as_ref().expect("worker");
    let approved = discovery.approved.expect("production approval");
    let epoch = discovery.permit_epoch.load(super::Ordering::Acquire);
    let expires = node
        .discovery_announcement_window
        .as_ref()
        .expect("window")
        .expires;
    let deadline = Instant::now() + CYCLE_TIMEOUT;
    let cycle = Cycle::start_until(node, deadline)?;
    entered
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .expect("real lookup registered");
    let discovery = node.discovery.as_ref().expect("worker");
    let sample = discovery.worker_clock();
    // Hold a known sample behind real time once, then exercise ordinary dense host polling.
    assert!(poll_until(deadline, || Ok(
        Some(discovery.now_for_test()) > sample
    ))?);
    for _ in 0..128 {
        node.poll(crate::experiment::WALL, 0)?;
        let discovery = node.discovery.as_ref().expect("worker");
        assert_eq!(
            discovery.worker_clock(),
            sample,
            "lookup must remain parked"
        );
        assert!(
            discovery.approved == Some(approved),
            "one fact changed its approval deadline"
        );
        assert_eq!(discovery.permit_epoch.load(super::Ordering::Acquire), epoch);
        assert!(
            node.discovery_announcement_window
                .as_ref()
                .expect("window")
                .expires
                == expires,
            "one fact changed its absolute window"
        );
    }
    release.send(()).expect("lookup still parked");
    cycle.wait(node, deadline, || router.pump())?;
    let put = router.puts > 0
        || poll_until(deadline, || {
            router.cycle_until(node, deadline)?;
            Ok(router.puts > 0)
        })?;
    assert!(
        put,
        "stable production approval sent no PUT: {:?}",
        node.discovery.as_ref().expect("worker").test_status()
    );
    assert_eq!(
        node.port_mapping_observation().expect("mapping").reachable,
        crate::connectivity::mapping::Reachability::Unknown
    );
    runtime.block_on(node.disable_discovery())?;
    runtime.block_on(node.disable_port_mapping())?;
    Ok(())
}

#[cfg(feature = "connectivity-mapping")]
#[test]
fn pending_mapping_revokes_the_inflight_permit_before_suspension_starts() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let scratch = Scratch::new()?;
    let testnet = mainline::Testnet::builder(1).build()?;
    let server = testnet.bootstrap[0]
        .parse()
        .expect("literal loopback router");
    let mut router = ObservedRouter::new(server)?;
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let _key = protected_key(&scratch, network_id(&a.public()))?;
    let b_id = b.id();
    let mut nodes = pair(a, b)?;
    let node = &mut nodes[0];
    let own = mesh_addr(node)?;
    let answer = crate::connectivity::mapping::injected_discovery_watch(node, &runtime)?;
    node.enable_discovery(
        announcing_config(&scratch, b_id, vec![router.address()?]),
        runtime.handle(),
    )?;
    router.cycle(node)?;
    let (entered, release) = pause_next_lookup(node);
    crate::connectivity::mapping::tests::announced(
        &answer,
        own,
        own,
        Some(Duration::from_secs(30)),
    );
    node.poll(crate::experiment::WALL, 0)?;
    let discovery = node.discovery.as_ref().expect("worker");
    assert!(discovery.approved.is_some());
    let fence = discovery.permit_epoch.clone();
    let previous = fence.load(super::Ordering::Acquire);
    let deadline = Instant::now() + CYCLE_TIMEOUT;
    let cycle = Cycle::start_until(node, deadline)?;
    entered
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .expect("real lookup registered");
    let puts = router.puts;
    assert_eq!(puts, 0, "the approved cycle must still be in flight");
    // This signed durable view denies DHT and has an unconfirmed route projection. Tick only the
    // mapping owner so discovery_tick's later policy withdrawal cannot hide the suspend ordering.
    crate::connectivity::mapping::tests::authorize(
        node,
        true,
        bee_core::management::PERMANENT,
        true,
        crate::experiment::WALL,
    );
    let view = node
        .access_gate
        .management_view
        .as_mut()
        .expect("signed view");
    view.routes_required = true;
    view.routes_version = 0;
    assert!(node.management_ready());
    node.port_mapping
        .as_mut()
        .expect("real owner")
        .suspend_permit_checkpoint = Some((fence, previous));
    node.port_mapping_tick(0);
    assert!(
        node.port_mapping
            .as_ref()
            .expect("retained lease owner")
            .suspend_permit_checkpoint
            .is_none(),
        "suspend checkpoint was not reached"
    );
    assert!(node.port_mapping_observation().is_none());
    assert!(matches!(
        node.enable_port_mapping(
            crate::connectivity::mapping::tests::binding(*own.ip()),
            runtime.handle()
        ),
        Err(Error::Connectivity(
            bee_core::ConnectivityError::PortMappingAlreadyActive
        ))
    ));
    assert!(node.discovery.as_ref().expect("worker").approved.is_none());
    assert!(node.discovery.as_ref().expect("worker").is_allowed());
    release.send(()).expect("lookup still parked");
    cycle.wait(node, deadline, || router.pump())?;
    router.cycle_until(node, deadline)?;
    assert_eq!(
        router.puts, puts,
        "a suspended mapping dispatched a new PUT"
    );
    assert!(router.requests > 0, "lookup must still use the real SDK");
    runtime.block_on(node.disable_discovery())?;
    runtime.block_on(node.disable_port_mapping())?;
    Ok(())
}

#[cfg(feature = "connectivity-mapping")]
#[test]
fn a_full_eight_item_queue_cannot_keep_a_revoked_or_replaced_tuple() -> Result<()> {
    for action in ["revoke", "replace", "disable_mapping"] {
        let scratch = Scratch::new()?;
        let (_testnet, bootstrap) = testnet();
        let (a, b) = (Identity::generate()?, Identity::generate()?);
        let key = protected_key(&scratch, network_id(&a.public()))?;
        let b_id = b.id();
        let runtime = runtime()?;
        let mut nodes = pair(a, b)?;
        let own = mesh_addr(&nodes[0])?;
        nodes[0].enable_discovery(
            announcing_config(&scratch, b_id, bootstrap.clone()),
            runtime.handle(),
        )?;
        // Wait for the startup lookup without scheduling another cycle. If the worker drains a
        // cycle command at the end of startup, the next pause can catch that leftover work
        // before the worker has consumed the approval and the intended cycle command.
        let discovery = nodes[0].discovery.as_ref().expect("worker");
        assert!(
            poll_until(Instant::now() + CYCLE_TIMEOUT, || {
                Ok(super::lock(&discovery.results)
                    .as_ref()
                    .is_some_and(|snapshot| {
                        snapshot.sequence > 0
                            && matches!(snapshot.error, None | Some("DISCOVERY_LOOKUP_EMPTY"))
                    }))
            })?,
            "startup lookup did not complete"
        );
        let (entered, release) = pause_next_lookup(&nodes[0]);
        let deadline = Instant::now() + CYCLE_TIMEOUT;
        let cycle = Cycle::start_until(&mut nodes[0], deadline)?;
        entered
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("real lookup registered");
        let mut window = None;
        {
            let discovery = nodes[0].discovery.as_mut().expect("worker");
            // Queue the real approval only after the worker pauses; otherwise it could publish
            // the old tuple before the queue is full and the test withdraws that permission.
            discovery.approve(0, Some(candidate(own, 0, 60_000)), &mut window);
            assert!(discovery.queued, "approval occupies the first queue slot");
            let (generation, external, expires) = discovery.approved.expect("host approval");
            let stale = super::Approval {
                generation,
                external,
                expires,
                epoch: discovery.permit_epoch.load(super::Ordering::Acquire),
                binding: Some(super::BindingFence::synthetic()),
            };
            for _ in 1..super::CONTROL_QUEUE {
                assert!(
                    discovery
                        .control
                        .try_send(super::Command::Approve(stale.clone()))
                        .is_ok()
                );
            }
            assert!(matches!(
                discovery.control.try_send(super::Command::Approve(stale)),
                Err(super::TrySendError::Full(_))
            ));
            if action == "replace" {
                let changed =
                    SocketAddrV4::new(*own.ip(), if own.port() == 41000 { 41001 } else { 41000 });
                discovery.approve(1, Some(candidate(changed, 1, 60_000)), &mut window);
            } else if action == "revoke" {
                discovery.approve(1, None, &mut window);
            }
            assert!(
                discovery.is_allowed(),
                "announcement changes must not stop lookup"
            );
        }
        if action == "disable_mapping" {
            // The synchronous prefix must fence announcement even if its cleanup is never polled.
            drop(nodes[0].disable_port_mapping());
        }
        release.send(()).expect("lookup still parked");
        cycle.wait(&mut nodes[0], deadline, || Ok(()))?;
        // The tracked command runs after all eight stale notifications in the FIFO queue.
        cycle_until(&mut nodes[0], deadline)?;
        let searcher = dht_client(&bootstrap)?;
        assert!(
            !searcher.lookup(key)?.contains(&own),
            "the old tuple reached the testnet"
        );
        assert!(
            nodes[0]
                .discovery
                .as_ref()
                .expect("worker")
                .test_batches()
                .unwrap_or(0)
                >= 3
        );
        runtime.block_on(nodes[0].disable_discovery())?;
        searcher.close()?;
    }
    Ok(())
}
