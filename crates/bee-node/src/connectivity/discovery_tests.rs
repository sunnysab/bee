//! Bounded admission of published addresses plus runtime fixtures that prove the worker — not the
//! test thread — performs the lookup. Every value here is a public dummy; the only secret is a
//! throwaway record inside a caller-owned private directory.
use super::{
    DiscoverySecret,
    dht::DhtBackend,
    discovery::{
        ATTEMPT_RETENTION_MS, Admission, Attempt, Config, HINT_TTL_MS, MAX_CONTAINER, MAX_POLL_HINTS, MAX_POLL_SEEDS,
        MAX_PREFIXES, PREFIX_RETENTION_MS, Prefix, Snapshot, batch_valid, managed_policy_allows, own_tuple,
        policy_allows,
    },
};
use crate::{
    Node, REBIND_MAX_ENDPOINTS,
    experiment::{WALL, ipv4, path, pump, session},
    telemetry::DropReason,
};
use bee_core::RpcFailure;
use bee_core::{
    Error, NetworkId, Result,
    identity::{Identity, Trust, network_id},
    management::DhtMode,
};
use mainline::Testnet;
use std::{
    collections::BTreeSet,
    net::{Ipv4Addr, SocketAddr},
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    time::{Duration, Instant},
};

/// One caller-owned private directory, removed when the fixture ends.
pub(super) struct Scratch(PathBuf);
impl Scratch {
    pub(super) fn new() -> Result<Self> {
        let dir = std::env::temp_dir().join(format!(
            "bee-discovery-{}-{:032x}",
            std::process::id(),
            u128::from_be_bytes(bee_core::random::<16>()?)
        ));
        std::fs::create_dir(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        Ok(Self(dir))
    }
    pub(super) fn record(&self) -> PathBuf {
        self.0.join("discovery")
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(super) fn protected_key(scratch: &Scratch, network: NetworkId) -> Result<[u8; 20]> {
    let secret = DiscoverySecret::create(&scratch.record(), network)?;
    let key = *secret.current()?.as_bytes();
    drop(secret);
    Ok(key)
}

/// One private three-node testnet; its bootstrap entries are literal loopback DHT routers.
pub(super) fn testnet() -> (Testnet, Vec<SocketAddr>) {
    let testnet = Testnet::builder(3).build().expect("private testnet");
    let bootstrap = testnet
        .bootstrap
        .iter()
        .map(|address| address.parse::<SocketAddr>().expect("literal bootstrap"))
        .collect();
    (testnet, bootstrap)
}

pub(super) fn pair(a: Identity, b: Identity) -> Result<Vec<Node>> {
    let mut trust = Trust::new(network_id(&a.public()));
    trust.add(a.public(), true, true);
    trust.add(b.public(), true, true);
    [a, b]
        .into_iter()
        .map(|identity| Node::bind(identity, trust.clone(), &[SocketAddr::from(([127, 0, 0, 1], 0))]))
        .collect()
}

pub(super) fn mesh_addr(node: &Node) -> Result<SocketAddr> {
    match node.addresses()?.as_slice() {
        [address] => Ok(*address),
        _ => Err(Error::Invalid("DISCOVERY_FIXTURE_NOT_IPV4")),
    }
}

fn snapshot(sequence: u64, generation: u64, hints: &[&str]) -> Snapshot {
    Snapshot {
        sequence,
        generation,
        hints: hints
            .iter()
            .map(|hint| hint.parse().expect("literal IPv4 hint"))
            .collect(),
        error: None,
        ..Snapshot::default()
    }
}

#[test]
fn the_managed_gate_denies_absent_off_and_unhealthy() {
    assert!(policy_allows(true, Some(DhtMode::Lookup)));
    assert!(policy_allows(true, Some(DhtMode::Announce)));
    assert!(!policy_allows(true, Some(DhtMode::Off)));
    assert!(!policy_allows(true, None));
    assert!(!policy_allows(false, Some(DhtMode::Lookup)));
    // Only a Node with no management plane at all falls back to its local opt-in.
    assert!(managed_policy_allows(None));
    // An enabled plane without a published view denies instead of becoming "unmanaged".
    assert!(!managed_policy_allows(Some((false, None))));
    assert!(!managed_policy_allows(Some((false, Some(DhtMode::Lookup)))));
    assert!(!managed_policy_allows(Some((true, None))));
    assert!(managed_policy_allows(Some((true, Some(DhtMode::Lookup)))));
}

fn fill_past_hint_ttl_and_refuse(
    capacity: usize,
    address_at: impl Fn(usize) -> String,
    refused_address: &str,
) -> Admission {
    let seeds = [[9u8; 32]];
    let mut admission = Admission::new();
    for index in 0..capacity {
        let address = address_at(index);
        let batch = snapshot(index as u64 + 1, 1, &[&address]);
        assert_eq!(
            admission.poll(&batch, &seeds, 1, index as u64 * 2_000).len(),
            1,
            "failed to fill slot {index} with {address}"
        );
    }
    let fresh = snapshot(capacity as u64 + 1, 1, &[refused_address]);
    let now = capacity as u64 * 2_000 + HINT_TTL_MS + 1;
    assert!(admission.poll(&fresh, &seeds, 1, now).is_empty());
    admission
}

#[test]
fn full_prefix_budget_remains_closed_after_old_hint_ttl() {
    let admission = fill_past_hint_ttl_and_refuse(
        MAX_PREFIXES,
        |index| format!("198.51.{index}.1:4000"),
        "203.0.113.1:4000",
    );
    assert_eq!(admission.prefixes.len(), MAX_PREFIXES);
}

#[test]
fn full_attempt_budget_remains_closed_after_old_hint_ttl() {
    let admission = fill_past_hint_ttl_and_refuse(
        MAX_CONTAINER,
        |index| format!("198.51.{}.{}:4000", index % MAX_PREFIXES, index + 1),
        "198.51.0.250:4000",
    );
    assert_eq!(admission.attempts.len(), MAX_CONTAINER);
}

#[test]
fn a_query_that_outlives_its_generation_is_never_republished() {
    let seeds = [[3u8; 32]];
    let mut admission = Admission::new();
    // The query started in generation 3; a withdrawal moved the Node to generation 4 while it ran.
    assert!(!batch_valid(3, 4));
    // Its batch is therefore published with generation 3 at the earliest, and the poll that now
    // runs in generation 4 drops it even if the policy is allowed again.
    let stale = snapshot(1, 3, &["127.0.0.9:4000"]);
    assert!(admission.poll(&stale, &seeds, 4, 0).is_empty());
    // A query started in the current generation publishes normally and is admitted once.
    assert!(batch_valid(4, 4));
    let fresh = snapshot(2, 4, &["127.0.0.9:4000"]);
    assert_eq!(admission.poll(&fresh, &seeds, 4, 0).len(), 1);
}

#[test]
fn one_poll_admits_four_hints_and_four_distinct_seeds() {
    let seeds = [[1u8; 32], [2; 32], [3; 32], [4; 32]];
    let mut admission = Admission::new();
    let batch = snapshot(
        1,
        1,
        &[
            "127.0.0.11:1",
            "127.0.0.12:1",
            "127.0.0.13:1",
            "127.0.0.14:1",
            "127.0.0.15:1",
            "127.0.0.16:1",
        ],
    );
    let picked = admission.poll(&batch, &seeds, 1, 0);
    assert_eq!(picked.len(), MAX_POLL_HINTS);
    let used: BTreeSet<_> = picked.iter().map(|(seed, _)| *seed).collect();
    assert_eq!(used.len(), MAX_POLL_SEEDS);

    // Inside the same second the /24 bucket is spent, so a replayed batch admits nothing.
    let replay = snapshot(2, 1, &["127.0.0.21:1", "127.0.0.22:1"]);
    assert!(admission.poll(&replay, &seeds, 1, 0).is_empty());
    // Both the bucket and the per-seed cooldown refill later.
    assert!(!admission.poll(&replay, &seeds, 1, 2_000).is_empty());
}

#[test]
fn one_address_per_seed_gets_three_attempts() {
    let seeds = [[9u8; 32]];
    let mut admission = Admission::new();
    let mut accepted = 0;
    for step in 0..5u64 {
        let batch = snapshot(step + 1, 7, &["127.0.0.9:4000"]);
        accepted += admission.poll(&batch, &seeds, 7, step * 2_000).len();
    }
    assert_eq!(accepted, 3);
    // A stale generation is void and is never paired with a trusted seed.
    assert!(
        admission
            .poll(&snapshot(6, 6, &["127.0.0.9:4000"]), &seeds, 7, 20_000)
            .is_empty()
    );
}

#[test]
fn sixty_four_duplicate_hints_keep_the_candidate_container_bounded() -> Result<()> {
    // One seed identity and one address repeated 64 times. The production batch is already
    // de-duplicated by `DhtBackend`, and the admission table keys attempts by (seed, address), so a
    // replayed batch can neither grow the container past its existing bounds nor buy extra tries.
    let seed: [u8; 32] = [4; 32];
    let seeds = [seed];
    let address: SocketAddr = "127.0.0.9:4000".parse().expect("literal v4");
    let batch = Snapshot {
        sequence: 1,
        generation: 1,
        hints: vec![address; 64],
        ..Snapshot::default()
    };
    let mut admission = Admission::new();
    let (mut accepted, mut widest) = (0, 0);
    for step in 0..64u64 {
        // A fresh sequence models the worker republishing the same duplicated batch.
        let mut replay = batch.clone();
        replay.sequence = step + 1;
        let picked = admission.poll(&replay, &seeds, 1, step * 2_000);
        widest = widest.max(picked.len());
        accepted += picked.len();
        assert!(picked.iter().all(|(peer, hint)| *peer == seed && *hint == address));
    }
    // The existing per-pair bound is three attempts; every later poll is refused by rate limiting.
    assert_eq!(accepted, 3);
    assert!(widest <= MAX_POLL_HINTS);
    assert_eq!(admission.attempts.len(), 1, "one pair, not 64 records");
    assert!(admission.attempts.len() <= MAX_CONTAINER);
    assert_eq!(
        admission.attempts.get(&(seed, address)).map(|attempt| attempt.count),
        Some(3)
    );

    // The same duplicates through the existing discovered-Neighbor entry of one authorized node. A
    // silent socket can never complete Cookie/Noise, so nothing may become verified state.
    let (own, forged) = (Identity::generate()?, Identity::generate()?);
    let forged_id = forged.id();
    let mut trust = Trust::new(network_id(&own.public()));
    trust.add(own.public(), true, true);
    trust.add(forged.public(), true, true);
    let silent = std::net::UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))?;
    let silent_address = silent.local_addr()?;
    let mut nodes = vec![Node::bind(own, trust, &[SocketAddr::from(([127, 0, 0, 1], 0))])?];
    let (mut started, mut refused) = (0, 0);
    for _ in 0..64 {
        let attempt = nodes[0].begin_discovered_neighbor(forged_id, silent_address, WALL, 0);
        match attempt {
            Ok(_) => started += 1,
            Err(Error::Invalid("HOP_HANDSHAKE_BUSY")) => refused += 1,
            Err(error) => return Err(error),
        }
    }
    assert_eq!((started, refused), (1, 63));
    assert_eq!(
        nodes[0].transports.neighbors.len(),
        1,
        "one placeholder, not one Neighbor"
    );
    let neighbor = &nodes[0].transports.neighbors[&forged_id];
    assert!(neighbor.endpoints.contains(&silent_address));
    assert!(neighbor.endpoints.len() <= REBIND_MAX_ENDPOINTS);
    assert!(neighbor.configured.is_empty() && neighbor.validated.is_empty());
    assert_eq!(nodes[0].session_engine.handshakes.len(), 1);
    pump(&mut nodes, 0)?;
    assert!(nodes[0].neighbor_epoch(forged_id).is_none());
    assert!(nodes[0].endpoint(forged_id, 0, None).is_err());
    assert!(nodes[0].session_engine.sessions.is_empty() && nodes[0].session_engine.hop_keys.is_empty());
    assert!(!nodes[0].path_runtime.routes.contains_key(&forged_id));
    assert_eq!(nodes[0].path_runtime.paths.path_count(), 0);
    assert_eq!(nodes[0].trust.members.len(), 2);
    Ok(())
}

#[test]
fn sixty_four_distinct_unknown_candidates_stay_bounded_and_unauthorized() -> Result<()> {
    // The same bound from the other side: 64 *distinct* published addresses instead of one
    // repeated. `Admission` pairs an address with an already trusted seed and an address carries no
    // identity at all, so the distinct axis that reaches the table is the (address, port) pair; the
    // identity axis is the seed set, which production caps at `MAX_POLL_SEEDS`.
    let seeds: Vec<[u8; 32]> = (0..MAX_POLL_SEEDS as u8).map(|index| [0x40 + index; 32]).collect();
    // Four addresses per /24 across `MAX_PREFIXES` private /24s, all with distinct ports.
    let candidates: Vec<SocketAddr> = (0..64u8)
        .map(|index| {
            SocketAddr::new(
                Ipv4Addr::new(10, 20, index % MAX_PREFIXES as u8, 1).into(),
                4_000 + u16::from(index),
            )
        })
        .collect();
    let mut admission = Admission::new();
    let (mut accepted, mut widest) = (0, 0);
    for step in 0..20u64 {
        // A fresh sequence models the worker publishing this batch again; the local TTL restarts.
        let batch = Snapshot {
            sequence: step + 1,
            generation: 1,
            hints: candidates.clone(),
            ..Snapshot::default()
        };
        let picked = admission.poll(&batch, &seeds, 1, step * 2_000);
        widest = widest.max(picked.len());
        accepted += picked.len();
        assert!(picked.len() <= MAX_POLL_HINTS, "step {step}");
        assert!(
            picked
                .iter()
                .all(|(peer, hint)| seeds.contains(peer) && candidates.contains(hint)),
            "step {step}: a pair outside this batch"
        );
    }
    // One poll is bounded by `MAX_POLL_HINTS`, the container by `MAX_CONTAINER`, the prefix table by
    // `MAX_PREFIXES`, and each (seed, address) pair by the production `HINT_ATTEMPTS` of three.
    assert!(widest <= MAX_POLL_HINTS);
    assert!(admission.attempts.len() <= MAX_CONTAINER);
    assert!(admission.prefixes.len() <= MAX_PREFIXES);
    assert!(admission.attempts.values().all(|attempt| attempt.count <= 3));
    // The aggregate work stays bounded by the container size times the per-pair attempt cap: 64
    // distinct candidates cannot multiply into one retryable record each.
    assert!(
        accepted <= MAX_CONTAINER * 3,
        "{accepted} attempts exceed {MAX_CONTAINER} records x 3 tries"
    );
    // The 64 candidates were genuinely reached instead of collapsing into one pair, and no seed can
    // be paired with every address.
    assert!(admission.attempts.len() >= MAX_POLL_HINTS);
    assert!(accepted < candidates.len() * seeds.len());

    // The same 64 candidates through the existing discovered-Neighbor entry of one authorized Node:
    // each gets its own trusted-but-silent identity and its own loopback tuple.
    let own = Identity::generate()?;
    let mut trust = Trust::new(network_id(&own.public()));
    trust.add(own.public(), true, true);
    let mut dials = Vec::new();
    let mut silent = Vec::new();
    for index in 0..64u8 {
        let peer = Identity::generate()?;
        trust.add(peer.public(), true, true);
        // Distinct loopback addresses and distinct kernel-assigned ports, all inside the lab scope.
        let socket = std::net::UdpSocket::bind(SocketAddr::from(([127, 0, 0, index + 2], 0)))?;
        let address = socket.local_addr()?;
        silent.push(socket);
        dials.push((peer.id(), address));
    }
    let mut node = Node::bind(own, trust, &[SocketAddr::from(([127, 0, 0, 1], 0))])?;
    assert_eq!(silent.len(), dials.len(), "every candidate keeps its silent socket");
    let (mut started, mut refused) = (0, 0);
    for (peer, address) in &dials {
        match node.begin_discovered_neighbor(*peer, *address, WALL, 0) {
            Ok(_) => started += 1,
            // Bounded by the existing half-open budget, never by a per-candidate table.
            Err(Error::Invalid("SESSION_RESOURCE_LIMITED" | "HOP_HANDSHAKE_BUSY")) => refused += 1,
            Err(error) => return Err(error),
        }
    }
    assert!(started >= 1 && refused >= 1, "{started} started, {refused} refused");
    assert_eq!(started + refused, 64);
    assert!(started <= node.limits.handshakes);
    assert!(node.transports.neighbors.len() <= node.limits.neighbors);
    assert!(node.session_engine.handshakes.len() <= node.limits.handshakes);
    node.poll(WALL, 0)?;
    // 发现候选只能预留地址槽位，不授予身份、可达性或发送权限。
    for (peer, _) in &dials {
        assert!(node.neighbor_epoch(*peer).is_none());
        assert!(node.session_epoch(*peer).is_none());
        assert!(!node.path_runtime.routes.contains_key(peer));
        if let Some(neighbor) = node.transports.neighbors.get(peer) {
            assert!(neighbor.configured.is_empty() && neighbor.validated.is_empty());
            assert!(neighbor.live_endpoints(0).is_empty());
            assert!(neighbor.endpoints.len() <= REBIND_MAX_ENDPOINTS);
        }
    }
    assert!(node.session_engine.sessions.is_empty() && node.session_engine.hop_keys.is_empty());
    assert_eq!(node.path_runtime.paths.path_count(), 0);
    Ok(())
}

#[test]
fn an_expired_batch_is_dropped_after_the_local_ttl() {
    let seeds = [[5u8; 32]];
    let mut admission = Admission::new();
    let batch = snapshot(100, 3, &["127.0.0.10:1"]);
    assert_eq!(admission.poll(&batch, &seeds, 3, 40_000).len(), 1);
    // The first observation started the short TTL, and a repeat never extends it.
    assert!(admission.poll(&batch, &seeds, 3, 40_000 + HINT_TTL_MS).is_empty());
}

#[test]
fn a_full_container_and_a_full_prefix_table_refuse_new_entries_only() {
    let seeds = [[8u8; 32]];
    let mut admission = Admission::new();
    for index in 0..MAX_CONTAINER {
        let address: SocketAddr = format!("10.0.0.{}:1", index + 1).parse().expect("v4");
        admission.attempts.insert(
            (seeds[0], address),
            Attempt {
                count: 1,
                ..Attempt::default()
            },
        );
    }
    assert_eq!(admission.attempts.len(), MAX_CONTAINER);
    // The new pair is refused; the live one still spends its remaining attempts.
    let batch = snapshot(1, 4, &["10.0.1.1:1", "10.0.0.1:1"]);
    let picked = admission.poll(&batch, &seeds, 4, 0);
    assert_eq!(picked.len(), 1);
    assert_eq!(picked[0].1, "10.0.0.1:1".parse().expect("v4"));
    assert_eq!(admission.attempts.len(), MAX_CONTAINER);

    // The prefix table is the only remaining bound for this half of the case.
    admission.attempts.clear();
    for index in 0..MAX_PREFIXES as u8 {
        admission
            .prefixes
            .insert([0, 198, 51, index, 0, 0, 0, 0, 0], Prefix::new(0));
    }
    // A prefix the table never saw is refused instead of evicting a live bucket.
    let fresh = snapshot(2, 4, &["203.0.113.1:1"]);
    assert!(admission.poll(&fresh, &seeds, 4, 2_000).is_empty());
    // A remembered prefix is still usable.
    let known = snapshot(3, 4, &["198.51.5.1:1"]);
    assert_eq!(admission.poll(&known, &seeds, 4, 2_000).len(), 1);
}

#[test]
fn stale_attempts_and_prefixes_are_swept_but_active_pairs_survive() {
    let seed = [0x51u8; 32];
    let mut admission = Admission::new();
    let stale: SocketAddr = "10.10.0.1:4000".parse().expect("v4");
    let inflight: SocketAddr = "10.11.0.1:4000".parse().expect("v4");
    let authenticated: SocketAddr = "10.12.0.1:4000".parse().expect("v4");
    let backoff: SocketAddr = "10.13.0.1:4000".parse().expect("v4");
    let idle_prefix = [0, 10, 14, 0, 0, 0, 0, 0, 0];
    admission.attempts.insert(
        (seed, stale),
        Attempt {
            count: 3,
            ..Attempt::default()
        },
    );
    admission.attempts.insert(
        (seed, inflight),
        Attempt {
            count: 1,
            inflight: Some(([1; 16], 1)),
            ..Attempt::default()
        },
    );
    admission.attempts.insert(
        (seed, authenticated),
        Attempt {
            count: 1,
            authenticated: Some((1, 0, [2; 16], ATTEMPT_RETENTION_MS + 20_000)),
            ..Attempt::default()
        },
    );
    admission.attempts.insert(
        (seed, backoff),
        Attempt {
            count: 1,
            failure: Some((1, ATTEMPT_RETENTION_MS + 1_000)),
            ..Attempt::default()
        },
    );
    for address in [stale, inflight, authenticated, backoff] {
        admission
            .prefixes
            .insert(super::discovery::prefix_of(address), Prefix::new(0));
    }
    admission.prefixes.insert(idle_prefix, Prefix::new(0));

    let now = ATTEMPT_RETENTION_MS.max(PREFIX_RETENTION_MS) + 1;
    admission.sweep(now);
    assert!(!admission.attempts.contains_key(&(seed, stale)));
    assert!(!admission.prefixes.contains_key(&[0, 10, 10, 0, 0, 0, 0, 0, 0]));
    assert!(!admission.prefixes.contains_key(&idle_prefix));
    // A live dial, an unexpired authentication and a pending backoff are not age-swept, and a
    // prefix with a retained attempt is kept even when its own last-use stamp is old.
    for address in [inflight, authenticated, backoff] {
        assert!(admission.attempts.contains_key(&(seed, address)));
        assert!(admission.prefixes.contains_key(&super::discovery::prefix_of(address)));
    }
    assert_eq!(admission.attempts.len(), 3);
    assert_eq!(admission.prefixes.len(), 3);

    // Once each protected pair really ends, the same bounded sweep releases it.
    admission.attempts.get_mut(&(seed, inflight)).unwrap().inflight = None;
    admission
        .attempts
        .get_mut(&(seed, authenticated))
        .unwrap()
        .authenticated = Some((1, 0, [2; 16], ATTEMPT_RETENTION_MS + 2));
    admission.attempts.get_mut(&(seed, backoff)).unwrap().failure = Some((1, ATTEMPT_RETENTION_MS + 2));
    admission.sweep(ATTEMPT_RETENTION_MS + 3);
    assert!(admission.attempts.is_empty());
    assert!(admission.prefixes.is_empty());
}

#[test]
fn a_regressed_clock_cannot_shorten_or_refresh_a_record() {
    let first_seed = [0x52u8; 32];
    let second_seed = [0x53u8; 32];
    let address: SocketAddr = "10.20.0.1:4000".parse().expect("v4");
    let batch = snapshot(1, 1, &["10.20.0.1:4000"]);
    let mut admission = Admission::new();
    assert_eq!(admission.poll(&batch, &[first_seed], 1, 50_000).len(), 1);
    let id = [7u8; 16];
    admission.started(first_seed, address, id, 1);
    // A regressed feedback sample must not pull the retention stamp back to 1_000.
    admission.finished(first_seed, address, id, 1, false, 1_000);
    assert_eq!(admission.attempts[&(first_seed, address)].last, 50_000);
    admission.sweep(50_000 + ATTEMPT_RETENTION_MS - 1);
    assert!(admission.attempts.contains_key(&(first_seed, address)));
    admission.sweep(50_000 + ATTEMPT_RETENTION_MS);
    assert!(!admission.attempts.contains_key(&(first_seed, address)));

    // A new sequence first seen through a regressed clock keeps the high observation as the TTL
    // origin, so the batch expires on the monotonic budget rather than on the lower sample.
    let mut ticks = Admission::new();
    assert_eq!(ticks.poll(&batch, &[first_seed], 1, 50_000).len(), 1);
    let replayed = snapshot(2, 1, &["10.20.0.1:4000"]);
    assert_eq!(ticks.poll(&replayed, &[second_seed], 1, 1_000).len(), 1);
    assert_eq!(ticks.received_at, 50_000);
    let continued = snapshot(3, 1, &["10.20.0.1:4000"]);
    assert_eq!(ticks.poll(&continued, &[second_seed], 1, 79_999).len(), 1);
    assert!(ticks.poll(&continued, &[second_seed], 1, 80_000).is_empty());
}

#[test]
fn a_transient_local_refusal_refunds_its_reserved_attempt_and_slot() {
    let seed = [0x54u8; 32];
    let address: SocketAddr = "10.30.0.1:4000".parse().expect("v4");
    let prefix = [0, 10, 30, 0, 0, 0, 0, 0, 0];
    let mut admission = Admission::new();
    let batch = snapshot(1, 1, &["10.30.0.1:4000"]);
    assert_eq!(admission.poll(&batch, &[seed], 1, 0), vec![(seed, address)]);
    assert_eq!(admission.attempts[&(seed, address)].count, 1);
    assert!(admission.prefixes.contains_key(&prefix));

    // `started` only associates the dial; it never spends a second attempt. A live dial is not
    // refunded even when a local refusal is reported for the same pair.
    let id = [9u8; 16];
    admission.started(seed, address, id, 1);
    admission.refund(seed, address, 0);
    let live = admission.attempts[&(seed, address)];
    assert_eq!(live.count, 1);
    assert_eq!(live.inflight, Some((id, 1)));
    admission.finished(seed, address, id, 1, false, 0);

    // The next reservation was refused before any dial started, so both bounded records go away.
    admission.refund(seed, address, 0);
    assert!(admission.attempts.is_empty());
    assert!(admission.prefixes.is_empty());
    // The ordinary seed cooldown remains, then the same pair gets a genuinely fresh attempt.
    assert!(
        admission
            .poll(&snapshot(2, 1, &["10.30.0.1:4000"]), &[seed], 1, 1_999)
            .is_empty()
    );
    assert_eq!(
        admission
            .poll(&snapshot(3, 1, &["10.30.0.1:4000"]), &[seed], 1, 2_000)
            .len(),
        1
    );
    assert_eq!(admission.attempts[&(seed, address)].count, 1);
}

#[test]
fn stale_tables_sweep_back_to_their_hard_capacity_and_live_records_hold_the_cap() {
    let seed = [0x55u8; 32];
    let mut admission = Admission::new();
    let mut addresses = Vec::new();
    for index in 0..MAX_CONTAINER {
        let address: SocketAddr = format!(
            "10.{}.1.{}:1",
            40 + (index % MAX_PREFIXES) as u8,
            index / MAX_PREFIXES + 1
        )
        .parse()
        .expect("v4");
        addresses.push(address);
        let attempt = if index == 0 {
            Attempt {
                count: 1,
                inflight: Some(([3; 16], 8)),
                ..Attempt::default()
            }
        } else {
            Attempt {
                count: 1,
                ..Attempt::default()
            }
        };
        admission.attempts.insert((seed, address), attempt);
    }
    for &address in &addresses {
        admission
            .prefixes
            .insert(super::discovery::prefix_of(address), Prefix::new(0));
    }
    assert_eq!(admission.attempts.len(), MAX_CONTAINER);
    assert_eq!(admission.prefixes.len(), MAX_PREFIXES);

    // Before retention both tables are genuinely full: the new prefix and pair are refused and no
    // bound is exceeded by the refusal path.
    let fresh = snapshot(1, 8, &["10.99.0.1:1"]);
    assert!(admission.poll(&fresh, &[seed], 8, ATTEMPT_RETENTION_MS - 1).is_empty());
    assert_eq!(admission.attempts.len(), MAX_CONTAINER);
    assert_eq!(admission.prefixes.len(), MAX_PREFIXES);

    // The next poll sweeps first: only the 63 stale records and their now-unused prefixes go, the
    // live record keeps its slot, and the freed capacity admits exactly one new pair.
    let recovered = snapshot(2, 8, &["10.99.0.1:1"]);
    assert_eq!(
        admission.poll(&recovered, &[seed], 8, ATTEMPT_RETENTION_MS + 1).len(),
        1
    );
    assert_eq!(admission.attempts.len(), 2);
    assert_eq!(admission.prefixes.len(), 2);
    assert!(admission.attempts.contains_key(&(seed, addresses[0])));
    assert!(admission.attempts.len() <= MAX_CONTAINER);
    assert!(admission.prefixes.len() <= MAX_PREFIXES);
}

#[test]
fn a_persistent_batch_rotates_its_cursor_so_the_tail_is_reached() {
    let seeds = [[6u8; 32], [7; 32], [8; 32], [9; 32]];
    let mut admission = Admission::new();
    let batch = snapshot(
        1,
        5,
        &[
            "127.0.0.11:1",
            "127.0.0.12:1",
            "127.0.0.13:1",
            "127.0.0.14:1",
            "127.0.0.15:1",
            "127.0.0.16:1",
            "127.0.0.17:1",
            "127.0.0.18:1",
        ],
    );
    let head = admission.poll(&batch, &seeds, 5, 0);
    assert_eq!(head.len(), MAX_POLL_HINTS);
    // Same published batch on a later poll: the cursor continues at the tail instead of spending
    // every budget on the head, so all eight addresses are eventually used.
    let tail = admission.poll(&batch, &seeds, 5, 2_000);
    assert_eq!(tail.len(), MAX_POLL_HINTS);
    assert!(
        head.iter()
            .all(|(_, address)| !tail.iter().any(|(_, other)| other == address))
    );
    let mut all = head;
    all.extend(tail);
    all.sort();
    all.dedup();
    assert_eq!(all.len(), 8);
    // The first local observation started the TTL, and a replay never extends it.
    assert!(admission.poll(&batch, &seeds, 5, 2_000 + HINT_TTL_MS).is_empty());
}

#[test]
fn only_this_nodes_own_bound_tuple_is_skipped() {
    let own: Vec<SocketAddr> = vec!["127.0.0.1:5000".parse().expect("literal")];
    assert!(own_tuple(&own, "127.0.0.1:5000".parse().expect("literal")));
    // Another Node on the same loopback address keeps its own port and stays a target.
    assert!(!own_tuple(&own, "127.0.0.1:5001".parse().expect("literal")));
    assert!(!own_tuple(&own, "127.0.0.2:5000".parse().expect("literal")));
}

#[test]
fn a_cancelled_wait_keeps_the_owner_and_can_be_retried() -> Result<()> {
    let scratch = Scratch::new()?;
    let (_testnet, bootstrap) = testnet();
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let network = network_id(&a.public());
    let b_id = b.id();
    let _key = protected_key(&scratch, network)?;
    let mut nodes = pair(a, b)?;
    // The bounded wait needs a time driver.
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let handle = runtime.handle().clone();
    nodes[0].enable_discovery(
        Config {
            secret: scratch.record(),
            seeds: vec![b_id],
            bootstrap,
            bootstrap_names: Vec::new(),
            options: Default::default(),
            source_socket: None,
            announce: false,
        },
        &handle,
    )?;

    let cleanup = nodes[0].stop_discovery();
    assert!(!nodes[0].discovery_enabled());
    // A cancelled waiter must not detach the blocking task or consume its join handle.
    runtime.block_on(async {
        let ticket = cleanup.clone();
        let task = tokio::spawn(async move { ticket.wait().await });
        tokio::task::yield_now().await;
        task.abort();
        let _ = task.await;
    });
    // Business polling keeps running while the join is still outstanding.
    pump(&mut nodes, 0)?;
    // The retry awaits the same owner instead of reporting a lost worker.
    runtime.block_on(cleanup.wait())?;
    assert!(!nodes[0].discovery_cleanup_pending());
    Ok(())
}

fn poll_until(timeout: Duration, mut ready: impl FnMut() -> Result<bool>) -> Result<bool> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if ready()? {
            return Ok(true);
        }
        std::thread::sleep(Duration::from_millis(10).min(deadline.saturating_duration_since(Instant::now())));
    }
    Ok(false)
}

fn announce_fixture(bootstrap: &[SocketAddr], key: [u8; 20], mesh: SocketAddr) -> Result<()> {
    let local = if mesh.is_ipv6() {
        std::net::Ipv6Addr::LOCALHOST.into()
    } else {
        Ipv4Addr::LOCALHOST.into()
    };
    let announcer = DhtBackend::open(local, bootstrap)?;
    // A completed lookup can still lack a WAN vote. Retry only that readiness refusal;
    // the backend must verify the mesh tuple before sending any announcement.
    let announced = poll_until(Duration::from_secs(10), || {
        announcer.lookup(key)?;
        match announcer.announce(key, mesh) {
            Ok(()) => Ok(true),
            Err(Error::Dht(bee_core::DhtError::WanUnknown)) => Ok(false),
            Err(error) => Err(error),
        }
    });
    let closed = announcer.close();
    assert!(announced?, "the fixture announcer never learned its WAN");
    closed
}

#[test]
fn a_background_lookup_authenticates_the_seed_and_releases_its_port() -> Result<()> {
    for (ipv6, dual) in [(false, false), (true, false), (true, true)] {
        let scratch = Scratch::new()?;
        let ip: std::net::IpAddr = if ipv6 {
            std::net::Ipv6Addr::LOCALHOST.into()
        } else {
            Ipv4Addr::LOCALHOST.into()
        };
        let routers = Testnet::builder(3).bind_address(ip).build()?;
        let mut bootstrap: Vec<SocketAddr> = routers.bootstrap.iter().map(|a| a.parse().unwrap()).collect();
        let (a, b) = (Identity::generate()?, Identity::generate()?);
        let network = network_id(&a.public());
        let b_id = b.id();
        let key = protected_key(&scratch, network)?;
        let mut trust = Trust::new(network);
        trust.add(a.public(), true, true);
        trust.add(b.public(), true, true);
        let mut binds = vec![SocketAddr::new(ip, 0)];
        if dual {
            binds.insert(0, SocketAddr::from(([127, 0, 0, 1], 0)));
        }
        let mut nodes = vec![
            Node::bind(a, trust.clone(), &binds)?,
            Node::bind(b, trust, &[SocketAddr::new(ip, 0)])?,
        ];
        let mesh = mesh_addr(&nodes[1])?;
        assert!(nodes[0].transports.neighbors.is_empty() && nodes[0].path_runtime.routes.is_empty());

        // The feature never announces; this fixture publishes B's real mesh tuple itself.
        announce_fixture(&bootstrap, key, mesh)?;
        // 双栈时首选族没有目标记录，只有另一族能发现并认证该成员。
        let extra = dual.then(testnet);
        if let Some((_, addresses)) = &extra {
            bootstrap.extend_from_slice(addresses);
        }

        let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
        let handle = runtime.handle().clone();
        nodes[0].enable_discovery(
            Config {
                secret: scratch.record(),
                seeds: vec![b_id],
                bootstrap,
                bootstrap_names: Vec::new(),
                options: Default::default(),
                source_socket: None,
                announce: false,
            },
            &handle,
        )?;
        assert!(nodes[0].discovery_enabled());
        // A holds the seed identity only: the address has to arrive from the worker.
        assert!(nodes[0].transports.neighbors.is_empty());

        let authenticated = poll_until(Duration::from_secs(25), || {
            pump(&mut nodes, 0)?;
            Ok(nodes[0].neighbor_epoch(b_id).is_some())
        })?;
        assert!(
            authenticated,
            "the worker lookup never authenticated the seed: {:?}",
            nodes[0].stats.last_drop
        );
        if dual {
            assert!(nodes[0].discovery_local_addr().is_some_and(|a| a.is_ipv4()));
            assert!(
                nodes[0]
                    .discovery_family_diagnostics(true)
                    .and_then(|d| d.local)
                    .is_some_and(|a| a.is_ipv6())
            );
        }
        // The worker's real query is counted, and the answer that carried the peer lands in one of the
        // fixed non-empty size buckets.
        let counters = nodes[0].statistics_snapshot(WALL, 0);
        assert!(
            counters.counters[crate::telemetry::Counter::DhtLookupAttempts as usize] >= 1,
            "a real lookup attempt is never invisible"
        );
        assert!(
            counters.lookup_results[crate::telemetry::LookupSize::UpTo8 as usize..]
                .iter()
                .sum::<u64>()
                >= 1,
            "a lookup that returned the announced peer is counted in a non-empty bucket"
        );
        // Authentication never configures the discovered tuple.
        assert!(nodes[0].transports.neighbors[&b_id].configured.is_empty());

        session(&mut nodes, 0, 1, 0)?;
        let route = path(&mut nodes, &[0, 1], 0)?;
        let packet = ipv4(b"one background lookup, one authenticated neighbor");
        nodes[0].send_ip(route, &packet, 8, None, 0)?;
        pump(&mut nodes, 0)?;
        assert_eq!(nodes[1].receive_ip().map(|received| received.packet), Some(packet));

        let socket = nodes[0]
            .discovery_local_addr()
            .ok_or(Error::Invalid("DISCOVERY_NO_SOCKET"))?;
        // 更换 Mesh 源地址后，原 DHT 端口应在新后端开始查询前释放。
        if !ipv6 {
            let next = std::net::UdpSocket::bind("127.0.0.2:0")?;
            let local = next.local_addr()?.ip();
            let attempts = counters.counters[crate::telemetry::Counter::DhtLookupAttempts as usize];
            nodes[0].replace_direct_socket(0, next.into())?;
            nodes[0].refresh_discovery_source();
            nodes[0].discovery_tick(WALL, 0)?;
            assert!(poll_until(Duration::from_secs(5), || {
                let current = nodes[0].statistics_snapshot(WALL, 0);
                Ok(nodes[0].discovery_local_addr().is_some_and(|addr| addr.ip() == local)
                    && current.counters[crate::telemetry::Counter::DhtLookupAttempts as usize] > attempts)
            })?);
            assert!(std::net::UdpSocket::bind(socket).is_ok());
        }
        let socket = nodes[0]
            .discovery_local_addr()
            .ok_or(Error::Invalid("DISCOVERY_NO_SOCKET"))?;
        // The stop itself is synchronous: hints and the generation are withdrawn before the caller
        // gets the ticket back, and the ticket borrows no Node, so business polling keeps running.
        let cleanup = nodes[0].stop_discovery();
        assert!(!nodes[0].discovery_enabled());
        let before = nodes[0].stats.control_errors;
        pump(&mut nodes, 0)?;
        assert_eq!(
            nodes[0].stats.control_errors, before,
            "an ordinary close must not be reported as a failed one"
        );
        runtime.block_on(cleanup.wait())?;
        assert!(!nodes[0].discovery_cleanup_pending());
        assert!(nodes[0].discovery_local_addr().is_none());
        // A confirmed close released the actor thread and its UDP port.
        assert!(std::net::UdpSocket::bind(socket).is_ok());
        // Disabling twice is a no-op, never a second join.
        assert!(runtime.block_on(nodes[0].disable_discovery()).is_ok());
    }
    Ok(())
}

#[test]
fn directly_requested_dynamic_neighbor_and_path_are_not_dht_attributed() -> Result<()> {
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let (a_id, b_id) = (a.id(), b.id());
    let mut nodes = pair(a, b)?;
    let a_address = nodes[0].addresses()?[0];
    let b_address = nodes[1].addresses()?[0];
    nodes[1].add_peer(a_id, vec![a_address])?;
    nodes[0].begin_discovered_neighbor(b_id, b_address, WALL, 0)?;
    for _ in 0..30 {
        pump(&mut nodes, 0)?;
        if nodes[0].neighbor_epoch(b_id).is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(nodes[0].neighbor_epoch(b_id).is_some());
    session(&mut nodes, 0, 1, 0)?;
    let route = path(&mut nodes, &[0, 1], 0)?;
    assert!(nodes[0].is_active(route, 0));
    let stats = nodes[0].statistics_snapshot(WALL, 0);
    assert_eq!(
        stats.counters[crate::telemetry::Counter::DiscoveryCandidatesAuthenticated as usize],
        0
    );
    assert_eq!(
        stats.counters[crate::telemetry::Counter::CandidateToPathSuccess as usize],
        0
    );
    Ok(())
}

#[test]
fn a_missing_or_foreign_secret_never_authorizes_a_lookup() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let handle = runtime.handle().clone();
    let (_testnet, bootstrap) = testnet();

    for foreign in [false, true] {
        let scratch = Scratch::new()?;
        let (a, b) = (Identity::generate()?, Identity::generate()?);
        let b_id = b.id();
        if foreign {
            // A valid record of another NetworkId: present, but not this Node's key material.
            let other = network_id(&Identity::generate()?.public());
            let _key = protected_key(&scratch, other)?;
        }
        let mut nodes = pair(a, b)?;
        nodes[0].enable_discovery(
            Config {
                secret: scratch.record(),
                seeds: vec![b_id],
                bootstrap: bootstrap.clone(),
                bootstrap_names: Vec::new(),
                options: Default::default(),
                source_socket: None,
                announce: false,
            },
            &handle,
        )?;

        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline && !nodes[0].stats.drop_reasons.contains_key(&DropReason::Other) {
            std::thread::sleep(Duration::from_millis(100));
            pump(&mut nodes, 0)?;
        }
        assert!(
            nodes[0].stats.drop_reasons.contains_key(&DropReason::Other),
            "no record error recorded (foreign={foreign})"
        );
        // An address is not an identity: without the protected key nothing is even attempted.
        assert!(nodes[0].transports.neighbors.is_empty());
        assert_eq!(nodes[0].trust.members.len(), 2);
        runtime.block_on(nodes[0].disable_discovery())?;
    }
    Ok(())
}

#[test]
fn a_foreign_key_seeds_no_neighbor_and_grants_nothing() -> Result<()> {
    let announced = Scratch::new()?;
    let searched = Scratch::new()?;
    let (_testnet, bootstrap) = testnet();
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let network = network_id(&a.public());
    let b_id = b.id();
    let announced_key = protected_key(&announced, network)?;
    let mut nodes = pair(a, b)?;
    let mesh = mesh_addr(&nodes[1])?;

    announce_fixture(&bootstrap, announced_key, mesh)?;
    // A second, never-announced key: the worker searches it and can only find nothing.
    let searched_key = protected_key(&searched, network)?;
    assert!(announced_key != searched_key);

    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let handle = runtime.handle().clone();
    nodes[0].enable_discovery(
        Config {
            secret: searched.record(),
            seeds: vec![b_id],
            bootstrap,
            bootstrap_names: Vec::new(),
            options: Default::default(),
            source_socket: None,
            announce: false,
        },
        &handle,
    )?;
    // An open socket is not evidence of a completed lookup. Wait until the Node consumes
    // the worker's empty result, checking that polling never grants a neighbor or route.
    let lookup_empty = poll_until(Duration::from_secs(10), || {
        pump(&mut nodes, 0)?;
        assert!(nodes[0].transports.neighbors.is_empty());
        assert!(nodes[0].path_runtime.routes.is_empty());
        Ok(nodes[0].stats.drop_reasons.contains_key(&DropReason::Other))
    })?;
    assert!(
        lookup_empty,
        "the worker never reported an empty lookup for the foreign key: {:?}",
        nodes[0].stats.last_drop
    );
    assert!(nodes[0].discovery_local_addr().is_some());
    assert_eq!(nodes[0].trust.members.len(), 2);
    runtime.block_on(nodes[0].disable_discovery())?;
    Ok(())
}

#[test]
fn an_unsupported_scope_and_a_bad_config_are_refused() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let handle = runtime.handle().clone();
    let scratch = Scratch::new()?;
    let (_testnet, bootstrap) = testnet();
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let network = network_id(&a.public());
    let (a_id, b_id) = (a.id(), b.id());
    let _key = protected_key(&scratch, network)?;
    let mut nodes = pair(a, b)?;
    let config = |seeds: Vec<[u8; 32]>, bootstrap: Vec<SocketAddr>| Config {
        secret: scratch.record(),
        seeds,
        bootstrap,
        bootstrap_names: Vec::new(),
        options: Default::default(),
        source_socket: None,
        announce: false,
    };
    // A stranger is not a seed, and the Node itself never is one.
    assert!(
        nodes[0]
            .enable_discovery(config(vec![[7; 32]], bootstrap.clone()), &handle)
            .is_err()
    );
    assert!(
        nodes[0]
            .enable_discovery(config(vec![a_id], bootstrap.clone()), &handle)
            .is_err()
    );
    // More than 4 seeds and more than 8 routers are refused before anything starts.
    assert!(
        nodes[0]
            .enable_discovery(config(vec![b_id; 5], bootstrap.clone()), &handle)
            .is_err()
    );
    let mut many = bootstrap.clone();
    many.extend(bootstrap.iter().copied());
    many.extend(bootstrap.iter().copied());
    assert!(many.len() > 8);
    assert!(nodes[0].enable_discovery(config(vec![b_id], many), &handle).is_err());
    assert!(!nodes[0].discovery_enabled());
    // A rotation without a worker is an error, not a silent no-op.
    assert!(nodes[0].rotate_discovery_secret(1_000).is_err());

    // A trusted-lab Node keeps every discovered-Neighbor entry refused.
    let lab_id = Identity::generate()?;
    let mut trust = Trust::new(network);
    trust.add(lab_id.public(), true, true);
    trust.add(nodes[1].identity.public(), true, true);
    let mut lab = Node::bind_trusted_lab(lab_id, trust, &[SocketAddr::from(([127, 0, 0, 1], 0))])?;
    assert!(lab.enable_discovery(config(vec![b_id], bootstrap), &handle).is_err());
    assert!(!lab.discovery_enabled());
    Ok(())
}

/// A name is resolved by the worker, and failure is reported by diagnostics.
///
/// The test-only resolver failure avoids depending on an external DNS timeout. The configured
/// Neighbor tuple is the only source of the DATA below: a failed name changes no peer, session,
/// or path, and that tuple is not a discovery entry.
#[test]
fn unresolvable_bootstrap_name_is_explicit_and_leaves_a_known_peer_intact() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let scratch = Scratch::new()?;
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let (a_id, b_id) = (a.id(), b.id());
    let _key = protected_key(&scratch, network_id(&a.public()))?;
    let mut nodes = pair(a, b)?;
    let (a_mesh, b_mesh) = (mesh_addr(&nodes[0])?, mesh_addr(&nodes[1])?);
    nodes[0].add_peer(b_id, vec![b_mesh])?;
    nodes[1].add_peer(a_id, vec![a_mesh])?;
    nodes[0].begin_neighbor_at(b_id, b_mesh, WALL, 0)?;
    pump(&mut nodes, 0)?;
    require_neighbor(&nodes, a_id, b_id)?;
    session(&mut nodes, 0, 1, 0)?;
    let route = path(&mut nodes, &[0, 1], 0)?;
    let before = ipv4(b"known peer before the unresolvable name");
    nodes[0].send_ip(route, &before, 8, None, 0)?;
    pump(&mut nodes, 0)?;
    assert_eq!(nodes[1].receive_ip().map(|received| received.packet), Some(before));

    let config = Config {
        secret: scratch.record(),
        seeds: vec![b_id],
        bootstrap: Vec::new(),
        bootstrap_names: vec!["resolver-failure.invalid:6881".to_string()],
        options: Default::default(),
        source_socket: None,
        announce: false,
    };
    nodes[0].enable_discovery(config, runtime.handle())?;
    assert!(nodes[0].discovery_enabled());
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline && !nodes[0].stats.drop_reasons.contains_key(&DropReason::Other) {
        std::thread::sleep(Duration::from_millis(10));
        pump(&mut nodes, 0)?;
    }
    assert!(nodes[0].stats.drop_reasons.contains_key(&DropReason::Other));
    assert!(nodes[0].discovery_local_addr().is_none());
    assert_eq!(nodes[0].transports.neighbors[&b_id].configured.len(), 1);
    assert!(!nodes[0].transports.neighbors[&b_id].dynamic);

    // The configured tuple still carries business DATA after the refused enable.
    let after = ipv4(b"known peer after the unresolvable name");
    nodes[0].send_ip(route, &after, 8, None, 0)?;
    pump(&mut nodes, 0)?;
    assert_eq!(nodes[1].receive_ip().map(|received| received.packet), Some(after));
    assert!(
        nodes[0].transports.neighbors[&b_id]
            .validated
            .contains_key(&(0, b_mesh))
    );
    runtime.block_on(nodes[0].disable_discovery())?;
    Ok(())
}

/// A resolved name is checked like a literal one: an address the request filter would never dial
/// is refused before any worker exists, so a wildcard or group name cannot become an entry.
#[test]
fn a_bootstrap_name_without_a_dialable_shape_is_refused_before_any_worker() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let scratch = Scratch::new()?;
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let b_id = b.id();
    let _key = protected_key(&scratch, network_id(&a.public()))?;
    let mut nodes = pair(a, b)?;
    let config = Config {
        secret: scratch.record(),
        seeds: vec![b_id],
        bootstrap: Vec::new(),
        // A numeric host: `ToSocketAddrs` resolves it without any DNS lookup. A group address is
        // never a dialable target, so the resolved list is refused as a whole.
        bootstrap_names: vec!["224.0.0.1:6881".to_string()],
        options: Default::default(),
        source_socket: None,
        announce: false,
    };
    assert!(matches!(
        nodes[0].enable_discovery(config, runtime.handle()),
        Err(Error::Rpc(RpcFailure::DhtBootstrapNotPermitted))
    ));
    // A public literal is an ordinary rendezvous: it is a routing candidate, not a policy
    // violation, and the request filter still bounds every later query.
    let public = Config {
        secret: scratch.record(),
        seeds: vec![b_id],
        bootstrap: Vec::new(),
        bootstrap_names: vec!["8.8.8.8:6881".to_string()],
        options: Default::default(),
        source_socket: None,
        announce: false,
    };
    let mut fresh = pair(Identity::generate()?, Identity::generate()?)?;
    let _ = fresh[0].enable_discovery(public, runtime.handle());
    assert!(!nodes[0].discovery_enabled());
    assert!(nodes[0].discovery_local_addr().is_none());
    assert!(nodes[0].transports.neighbors.is_empty() && nodes[0].path_runtime.routes.is_empty());
    Ok(())
}

/// Both directions of the hop: `local` is `nodes[0]`'s id, `peer` is `nodes[1]`'s.
fn require_neighbor(nodes: &[Node], local: bee_core::NodeId, peer: bee_core::NodeId) -> Result<()> {
    if nodes[0].neighbor_epoch(peer).is_some() && nodes[1].neighbor_epoch(local).is_some() {
        Ok(())
    } else {
        Err(Error::Invalid("DISCOVERY_TEST_NEIGHBOR_NOT_READY"))
    }
}

#[cfg(not(feature = "connectivity-mapping"))]
#[test]
fn announce_without_mapping_is_unsupported_but_lookup_remains_available() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let scratch = Scratch::new()?;
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let b_id = b.id();
    let _key = protected_key(&scratch, network_id(&a.public()))?;
    let mut nodes = pair(a, b)?;
    let mut config = Config {
        secret: scratch.record(),
        seeds: vec![b_id],
        bootstrap: Vec::new(),
        bootstrap_names: Vec::new(),
        options: Default::default(),
        source_socket: None,
        announce: true,
    };
    assert!(matches!(
        nodes[0].enable_discovery(config, runtime.handle()),
        Err(Error::Invalid("DISCOVERY_ANNOUNCE_UNSUPPORTED"))
    ));
    assert!(!nodes[0].discovery_enabled());
    config = Config {
        secret: scratch.record(),
        seeds: vec![b_id],
        bootstrap: Vec::new(),
        bootstrap_names: Vec::new(),
        options: Default::default(),
        source_socket: None,
        announce: false,
    };
    nodes[0].enable_discovery(config, runtime.handle())?;
    assert!(nodes[0].discovery_enabled());
    runtime.block_on(nodes[0].disable_discovery())?;
    Ok(())
}
