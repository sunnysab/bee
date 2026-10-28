//! Default-off background discovery: one blocking worker per Node owns the client-only DHT actor
//! and the protected secret, runs one lookup every 60 s and publishes at most 64 addresses.
//!
//! The Node pairs each published address with an already trusted seed and hands the pair to the
//! existing authenticated Neighbor entry (`begin_discovered_neighbor`). Nothing here announces,
//! configures a peer, creates a route, or turns an address into an identity; a refused or expired
//! hint is dropped and the ordinary PROBE/PEX/Relay/Session heuristics stay untouched.
//!
//! Lifecycle: only the worker owns the DHT actor, the secret and the last close, and it does so on
//! its own blocking thread. A stop is signalled synchronously (hints of the old generation are void
//! at once) and the caller gets a ticket that owns nothing of the Node, so business polling never
//! waits for the SDK's blocking join. Automatic announcement is deliberately absent: the local
//! verified reachable mapping it would need is not integrated yet.
use super::{
    DiscoverySecret, DiscoverySeeds,
    dht::{DhtBackend, MAX_BOOTSTRAP, MAX_RESULTS},
};
use crate::{Bucket, Node};
use mesh_core::{Error, NetworkId, NodeId, Result, identity::Trust, management::DhtMode};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard, TryLockError,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError},
    },
    thread,
    time::{Duration, Instant},
};

/// Fixed lookup period; the current and the rotated-out key take turns in the same budget.
pub const LOOKUP_PERIOD_MS: u64 = 60_000;
/// Local validity of one published batch, counted from its first local observation.
pub const HINT_TTL_MS: u64 = 30_000;
/// Addresses accepted from one batch.
pub const MAX_HINTS: usize = MAX_RESULTS;
/// Hints and distinct seeds admitted per poll.
pub const MAX_POLL_HINTS: usize = 4;
pub const MAX_POLL_SEEDS: usize = 4;
/// Control queue depth: a full queue refuses instead of blocking the Node.
const CONTROL_QUEUE: usize = 8;
/// Bounded wait so a parked worker reacts to stop without spinning.
const PARK_MS: u64 = 500;
/// Retry after a failed open or a missing record; never a tight loop on the blocking thread.
const RETRY_MS: u64 = 5_000;
/// One extra close attempt, then the failure is reported instead of a fake success.
const CLOSE_RETRY_MS: u64 = 250;

/// Automatic attempts allowed per (seed, address) and per address before a new batch is needed.
const HINT_ATTEMPTS: u8 = 3;
/// Total attempt records kept for the whole Node; a full table refuses, it never evicts.
pub(super) const MAX_CONTAINER: usize = 64;
/// At most 4 attempts per /24, from at most 16 remembered prefixes.
pub(super) const PREFIX_LIMIT: u64 = 4;
pub(super) const MAX_PREFIXES: usize = 16;
/// At most 8 auth attempts per second across every seed, separate from the DATA buckets.
const ATTEMPTS_BURST: u64 = 8;
/// A trusted seed is dialed at most once per two seconds.
const SEED_COOLDOWN_MS: u64 = 2_000;

/// One protected secret record plus the bounded list of already trusted seeds it may be paired
/// with, and at most 8 literal IPv4 DHT routers. Nothing here is a mesh address or a port.
pub struct Config {
    /// Protected record read, rotated and never created by the worker. The Node only passes the
    /// path; every file access stays on the blocking thread.
    pub secret: PathBuf,
    /// At most [`MAX_POLL_SEEDS`] unique, currently trusted identities; an address carries none.
    pub seeds: Vec<NodeId>,
    /// At most [`MAX_BOOTSTRAP`] literal IPv4 routers; never resolved and never a mesh endpoint.
    pub bootstrap: Vec<SocketAddrV4>,
}
impl Config {
    fn validate(&self, trust: &Trust, own: NodeId) -> Result<()> {
        if self.secret.as_os_str().is_empty() {
            return Err(Error::Invalid("DISCOVERY_SECRET_PATH"));
        }
        if self.seeds.len() > MAX_POLL_SEEDS {
            return Err(Error::Invalid("DISCOVERY_SEED_LIMIT"));
        }
        if self.bootstrap.len() > MAX_BOOTSTRAP {
            return Err(Error::Invalid("DHT_BOOTSTRAP_LIMIT"));
        }
        if self.bootstrap.iter().any(|address| address.port() == 0) {
            return Err(Error::Invalid("DISCOVERY_BOOTSTRAP_PORT"));
        }
        let mut seen = BTreeSet::new();
        for seed in &self.seeds {
            if *seed == own {
                return Err(Error::Invalid("DISCOVERY_SEED_SELF"));
            }
            if !seen.insert(*seed) {
                return Err(Error::Invalid("DISCOVERY_SEED_DUPLICATE"));
            }
            // Identity is asserted here, from `Trust`; a lookup result never creates a member.
            trust.member(seed)?;
        }
        Ok(())
    }
}

/// Managed participation rule: a healthy committed view and a policy that is not `Off`.
pub(super) fn policy_allows(healthy: bool, dht: Option<DhtMode>) -> bool {
    healthy && dht.is_some_and(|mode| mode != DhtMode::Off)
}

/// Three-state gate: `None` means "this Node has no management plane at all".
///
/// A plane that is enabled without a published view is a managed Node without a committed policy,
/// so it denies; it is never treated as unmanaged.
pub(super) fn managed_policy_allows(gate: Option<(bool, Option<DhtMode>)>) -> bool {
    match gate {
        None => true,
        Some((healthy, dht)) => policy_allows(healthy, dht),
    }
}

/// One bounded poll's worth of paired dials.
pub(super) type DialAttempts = Vec<(NodeId, SocketAddrV4)>;

/// A batch is only publishable while the generation its query started in is still current.
pub(super) fn batch_valid(start: u64, current: u64) -> bool {
    start == current
}

/// One published lookup batch: the latest value only, replaced in place.
#[derive(Clone, Debug, Default)]
pub(super) struct Snapshot {
    pub(super) sequence: u64,
    pub(super) generation: u64,
    pub(super) hints: Vec<SocketAddrV4>,
    pub(super) error: Option<&'static str>,
}

enum Command {
    Stop,
    Rotate(u64),
}

/// Per-poll admission of published addresses; a Node-side table only, never a Peer or Path one.
pub(super) struct Admission {
    pub(super) seen: u64,
    pub(super) received_at: u64,
    pub(super) attempts: BTreeMap<(NodeId, SocketAddrV4), u8>,
    pub(super) prefixes: BTreeMap<[u8; 3], Bucket>,
    seeds: BTreeMap<NodeId, u64>,
    budget: Bucket,
    /// Where the next poll starts inside one batch, so the tail is not starved by the budget.
    cursor: usize,
}
impl Admission {
    pub(super) fn new() -> Self {
        Self {
            seen: 0,
            received_at: 0,
            attempts: BTreeMap::new(),
            prefixes: BTreeMap::new(),
            seeds: BTreeMap::new(),
            budget: Bucket::new(ATTEMPTS_BURST, ATTEMPTS_BURST),
            cursor: 0,
        }
    }

    /// Bounded selection for exactly one poll.
    ///
    /// A stale generation, an expired batch or a refused budget yields nothing: the caller then
    /// only keeps its ordinary heuristics. Seed pairing happens here because an address carries no
    /// identity at all.
    pub(super) fn poll(
        &mut self,
        snapshot: &Snapshot,
        seeds: &[NodeId],
        generation: u64,
        now: u64,
    ) -> DialAttempts {
        if snapshot.generation != generation {
            return Vec::new();
        }
        // The first local observation starts the short TTL; a replay never extends it.
        if self.seen != snapshot.sequence {
            self.seen = snapshot.sequence;
            self.received_at = now;
        }
        if now.saturating_sub(self.received_at) >= HINT_TTL_MS {
            return Vec::new();
        }
        let mut picked = Vec::new();
        let mut used = BTreeSet::new();
        let total = snapshot.hints.len();
        if total == 0 {
            return Vec::new();
        }
        let start = self.cursor % total;
        let mut examined = 0;
        while examined < total {
            if picked.len() >= MAX_POLL_HINTS || used.len() >= MAX_POLL_SEEDS {
                break;
            }
            let address = snapshot.hints[(start + examined) % total];
            examined += 1;
            for seed in seeds.iter().take(MAX_POLL_SEEDS) {
                let key = (*seed, address);
                let known = self.attempts.get(&key).copied().unwrap_or(0);
                if known >= HINT_ATTEMPTS {
                    continue;
                }
                if known == 0 && self.attempts.len() >= MAX_CONTAINER {
                    // A full container refuses a new pair and never evicts a live one.
                    break;
                }
                if self
                    .seeds
                    .get(seed)
                    .is_some_and(|last| now < last.saturating_add(SEED_COOLDOWN_MS))
                {
                    continue;
                }
                let prefix = prefix_of(address);
                if !self.prefixes.contains_key(&prefix) && self.prefixes.len() >= MAX_PREFIXES {
                    continue;
                }
                if !self
                    .prefixes
                    .entry(prefix)
                    .or_insert_with(|| Bucket::new(PREFIX_LIMIT, PREFIX_LIMIT))
                    .take(1, now)
                {
                    continue;
                }
                if !self.budget.take(1, now) {
                    continue;
                }
                *self.attempts.entry(key).or_insert(0) += 1;
                self.seeds.insert(*seed, now);
                used.insert(*seed);
                picked.push(key);
                break;
            }
        }
        // The next poll starts where this one stopped: the tail of a long batch gets its turn
        // instead of every budget always landing on the first entries.
        self.cursor = (start + examined) % total;
        picked
    }
}

/// Node-side control, snapshot slot and admission table of one running worker.
pub(crate) struct Discovery {
    control: SyncSender<Command>,
    results: Arc<Mutex<Option<Snapshot>>>,
    /// Filled by the worker after it opened the actor, cleared before it closes it. The Node only
    /// ever asks for a stop through this pointer, so an in-flight lookup ends quickly.
    backend: Arc<Mutex<Option<Arc<DhtBackend>>>>,
    allowed: Arc<AtomicBool>,
    stopping: Arc<AtomicBool>,
    generation: Arc<AtomicU64>,
    seeds: Vec<NodeId>,
    admission: Admission,
    /// Sequence whose published error was already reported, so one failure is not counted per poll.
    reported: u64,
    completion: Arc<Completion>,
}

/// Result the worker publishes as its very last action, before the task ends.
///
/// A task that ends without publishing it panicked: the Node then reports an error instead of
/// waiting forever or claiming a clean exit.
#[derive(Default)]
struct Outcome {
    state: AtomicU8,
}
impl Outcome {
    const UNKNOWN: u8 = 0;
    const CLEAN: u8 = 1;
    const DIRTY: u8 = 2;
    const PANIC: u8 = 3;

    fn set(&self, state: u8) {
        self.state.store(state, Ordering::Release);
    }

    fn get(&self) -> u8 {
        self.state.load(Ordering::Acquire)
    }

    fn result(&self) -> Result<()> {
        match self.get() {
            Self::CLEAN => Ok(()),
            Self::DIRTY => Err(Error::Invalid("DISCOVERY_CLOSE_FAILED")),
            Self::PANIC => Err(Error::Invalid("DISCOVERY_WORKER_JOIN_FAILED")),
            _ => Err(Error::Invalid("DISCOVERY_CLEANUP_PENDING")),
        }
    }
}

/// Shared completion of one worker shutdown.
///
/// It owns the join handle and the outcome cell, never the Node. The handle stays in its slot until
/// a join actually completes, so a cancelled or dropped `wait` keeps the owner and a retry awaits
/// the same task; only a task that already ended may be reaped without awaiting.
struct Completion {
    outcome: Arc<Outcome>,
    worker: tokio::sync::Mutex<Option<tokio::task::JoinHandle<bool>>>,
    /// A wait that ran out of its budget stays an error forever: it never turns a later, untimed
    /// join into a success, and it never counts as "finished".
    wait_timeout: AtomicBool,
}
impl Completion {
    fn new(outcome: Arc<Outcome>, worker: tokio::task::JoinHandle<bool>) -> Arc<Self> {
        Arc::new(Self {
            outcome,
            worker: tokio::sync::Mutex::new(Some(worker)),
            wait_timeout: AtomicBool::new(false),
        })
    }

    /// A ticket for a stop that had nothing left to reclaim.
    fn done() -> Arc<Self> {
        let outcome = Arc::new(Outcome::default());
        outcome.set(Outcome::CLEAN);
        Arc::new(Self {
            outcome,
            worker: tokio::sync::Mutex::new(None),
            wait_timeout: AtomicBool::new(false),
        })
    }

    fn result(&self) -> Result<()> {
        // A bounded wait that expired is reported as such even once the join really completes.
        if self.wait_timeout.load(Ordering::Acquire) {
            return Err(Error::Invalid("DISCOVERY_CLOSE_TIMEOUT"));
        }
        self.outcome.result()
    }
}

/// Outstanding cleanup of one stopped worker; it borrows nothing of the Node.
///
/// It is a shareable ticket: every clone observes the same join, so a cancelled or dropped wait can
/// be retried without losing the owner.
#[derive(Clone)]
pub struct DiscoveryCleanup {
    completion: Arc<Completion>,
}
impl DiscoveryCleanup {
    /// Total budget of one [`Self::wait`], shared by the lock and the join.
    const WAIT_BUDGET: Duration = Duration::from_secs(5);

    /// Await the confirmed close, within a fixed five-second budget.
    ///
    /// `Ok` means the actor thread and its socket are gone. The join handle is only taken once the
    /// join really returned, so a cancellation or an expiring budget keeps the owner and a retry
    /// awaits the same task. An expired budget is reported as `DISCOVERY_CLOSE_TIMEOUT` and stays
    /// an error for every later result, even when the join eventually completes.
    ///
    /// Needs a Tokio context with the time driver enabled; without a context this returns
    /// `DISCOVERY_WAIT_NO_TIMER` and keeps the owner instead of building a timer.
    pub async fn wait(&self) -> Result<()> {
        self.wait_for(Self::WAIT_BUDGET).await
    }

    /// One absolute deadline for both the lock and the join.
    async fn wait_for(&self, budget: Duration) -> Result<()> {
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(Error::Invalid("DISCOVERY_WAIT_NO_TIMER"));
        }
        let deadline = tokio::time::Instant::now() + budget;
        let mut slot = match tokio::time::timeout_at(deadline, self.completion.worker.lock()).await
        {
            Ok(slot) => slot,
            Err(_) => return self.timed_out(),
        };
        if slot.is_none() {
            // Nothing to join: the result was already settled.
            return self.completion.result();
        }
        let joined = {
            let worker = slot.as_mut().expect("checked above");
            tokio::time::timeout_at(deadline, worker).await
        };
        match joined {
            Ok(joined) => {
                // Only a real join frees the slot.
                slot.take();
                self.completion.outcome.set(match joined {
                    Ok(true) => Outcome::CLEAN,
                    Ok(false) => Outcome::DIRTY,
                    Err(_) => Outcome::PANIC,
                });
            }
            // The handle stays in its slot: the task still owns the last close.
            Err(_) => return self.timed_out(),
        }
        self.completion.result()
    }

    /// Sticky: an expired budget is an error, and it is not a finished task.
    fn timed_out(&self) -> Result<()> {
        self.completion.wait_timeout.store(true, Ordering::Release);
        Err(Error::Invalid("DISCOVERY_CLOSE_TIMEOUT"))
    }

    /// Whether the worker task has really ended; checked with `try_lock`, never awaited.
    pub fn is_finished(&self) -> bool {
        match self.completion.worker.try_lock() {
            // No handle left: a `done` ticket or a join that already completed.
            Ok(slot) => slot.as_ref().is_none_or(|worker| worker.is_finished()),
            // An in-flight `wait` owns the handle; nothing may be reaped yet.
            Err(_) => false,
        }
    }

    /// Settle a really finished task without awaiting: an unpublished result is a panic.
    pub(super) fn seal(&self) {
        let Ok(mut slot) = self.completion.worker.try_lock() else {
            return;
        };
        let Some(worker) = slot.as_ref() else {
            return;
        };
        if !worker.is_finished() {
            return;
        }
        if self.completion.outcome.get() == Outcome::UNKNOWN {
            self.completion.outcome.set(Outcome::PANIC);
        }
        slot.take();
    }

    /// The recorded result, without awaiting.
    pub(super) fn result(&self) -> Result<()> {
        self.completion.result()
    }
}
impl Discovery {
    fn start(
        config: Config,
        local: Ipv4Addr,
        network: NetworkId,
        scope: mesh_core::transport::NetScope,
        runtime: &tokio::runtime::Handle,
    ) -> Self {
        let (control, receiver) = mpsc::sync_channel(CONTROL_QUEUE);
        let results = Arc::new(Mutex::new(None));
        let backend = Arc::new(Mutex::new(None));
        let allowed = Arc::new(AtomicBool::new(true));
        let stopping = Arc::new(AtomicBool::new(false));
        let generation = Arc::new(AtomicU64::new(1));
        let outcome = Arc::new(Outcome::default());
        let worker = Worker {
            secret: config.secret,
            network,
            local,
            bootstrap: config.bootstrap,
            scope,
            control: receiver,
            results: Arc::clone(&results),
            backend: Arc::clone(&backend),
            allowed: Arc::clone(&allowed),
            stopping: Arc::clone(&stopping),
            generation: Arc::clone(&generation),
            outcome: Arc::clone(&outcome),
            clean: true,
            sequence: 0,
        };
        let completion = Completion::new(outcome, runtime.spawn_blocking(move || worker.run()));
        Self {
            control,
            results,
            backend,
            allowed,
            stopping,
            generation,
            seeds: config.seeds,
            admission: Admission::new(),
            reported: 0,
            completion,
        }
    }

    /// Policy allows lookups again; a parked worker reopens its actor itself.
    fn allow(&mut self) {
        self.allowed.store(true, Ordering::Release);
    }

    fn is_allowed(&self) -> bool {
        self.allowed.load(Ordering::Acquire)
    }

    /// Policy withdrew: hints of this generation are void and the running lookup is interrupted.
    fn withdraw(&mut self) {
        self.allowed.store(false, Ordering::Release);
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.request_stop();
    }

    /// Signal every part of the worker; never waits and never joins.
    fn stop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        self.allowed.store(false, Ordering::Release);
        self.generation.fetch_add(1, Ordering::AcqRel);
        let _ = self.control.try_send(Command::Stop);
        self.request_stop();
    }

    fn request_stop(&self) {
        let slot = match self.backend.try_lock() {
            Ok(slot) => slot,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return,
        };
        if let Some(backend) = slot.as_ref() {
            let _ = backend.request_stop();
        }
    }

    /// Bounded slice of the latest batch for one poll.
    ///
    /// The shared slot is only borrowed, never emptied: the batch stays available for later polls,
    /// so every address beyond the per-poll budget gets its turn instead of being dropped. A busy
    /// slot reports nothing, and one published error is reported once per sequence.
    fn take(&mut self, now: u64) -> Option<(Option<&'static str>, DialAttempts)> {
        let slot = match self.results.try_lock() {
            Ok(slot) => slot,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return None,
        };
        let snapshot = slot.as_ref()?;
        let generation = self.generation.load(Ordering::Acquire);
        let hints = self.admission.poll(snapshot, &self.seeds, generation, now);
        let mut error = None;
        if let Some(code) = snapshot.error
            && self.reported != snapshot.sequence
        {
            self.reported = snapshot.sequence;
            error = Some(code);
        }
        if hints.is_empty() && error.is_none() {
            return None;
        }
        Some((error, hints))
    }

    fn local_addr(&self) -> Option<SocketAddrV4> {
        let slot = self.backend.try_lock().ok()?;
        slot.as_ref().map(|backend| backend.local_addr())
    }
}
impl Drop for Discovery {
    fn drop(&mut self) {
        // Signal only: the worker owns the last close and drops the actor on its own thread.
        self.stop();
    }
}

/// The single blocking worker. Every file access, DHT query and close happens on this thread.
struct Worker {
    secret: PathBuf,
    network: NetworkId,
    local: Ipv4Addr,
    bootstrap: Vec<SocketAddrV4>,
    scope: mesh_core::transport::NetScope,
    control: Receiver<Command>,
    results: Arc<Mutex<Option<Snapshot>>>,
    backend: Arc<Mutex<Option<Arc<DhtBackend>>>>,
    allowed: Arc<AtomicBool>,
    stopping: Arc<AtomicBool>,
    generation: Arc<AtomicU64>,
    outcome: Arc<Outcome>,
    /// Sticky close state: one-way to `false`, so a failed close can never be reported as a later
    /// success just because the slot it was taken from is now empty.
    clean: bool,
    sequence: u64,
}

enum Woke {
    Stop,
    Rotate(u64),
    Timeout,
    Gone,
}

impl Worker {
    /// Runs the state machine, then closes and publishes its result as the very last action.
    ///
    /// A panic must not skip the close: this blocking thread stays the last owner of the actor, so
    /// the SDK's blocking drop stays here, and the Node still receives an honest, unclean result.
    fn run(mut self) -> bool {
        let clean =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.work())).unwrap_or(false);
        let reaped = self.close();
        let clean = clean && reaped;
        self.outcome.set(if clean {
            Outcome::CLEAN
        } else {
            Outcome::DIRTY
        });
        clean
    }

    /// Runs until an explicit stop or a disconnected control queue, then confirms the close.
    fn work(&mut self) -> bool {
        let start = Instant::now();
        let mut secret: Option<DiscoverySecret> = None;
        let mut open = false;
        let mut pending_rotate: Option<u64> = None;
        let mut due = 0u64;
        loop {
            if self.stopping.load(Ordering::Acquire) {
                break;
            }
            if !self.allowed.load(Ordering::Acquire) {
                // Withdrawn policy: confirm the actor is gone, then park until it is allowed again.
                if open {
                    open = false;
                    // A close that cannot be confirmed ends this worker instead of opening a second
                    // actor later behind the first one.
                    if !self.close() {
                        return false;
                    }
                }
                match self.wait(PARK_MS) {
                    Woke::Stop | Woke::Gone => return self.close(),
                    Woke::Rotate(overlap) => pending_rotate = Some(overlap),
                    Woke::Timeout => {}
                }
                due = 0;
                continue;
            }
            let now = elapsed(start);
            if let Some(overlap) = pending_rotate.take() {
                match secret.as_mut() {
                    Some(secret) => {
                        if secret.rotate(now, overlap).is_err() {
                            self.publish(Vec::new(), Some("DISCOVERY_ROTATE_FAILED"));
                        }
                    }
                    // No record loaded yet: keep the request until one is.
                    None => pending_rotate = Some(overlap),
                }
            }
            if !open {
                match DhtBackend::open(self.local, &self.bootstrap, self.scope) {
                    Ok(backend) => {
                        let backend = Arc::new(backend);
                        *lock(&self.backend) = Some(Arc::clone(&backend));
                        open = true;
                    }
                    Err(_) => {
                        self.publish(Vec::new(), Some("DISCOVERY_DHT_OPEN_FAILED"));
                        match self.wait(RETRY_MS) {
                            Woke::Stop | Woke::Gone => return self.close(),
                            Woke::Rotate(overlap) => pending_rotate = Some(overlap),
                            Woke::Timeout => {}
                        }
                        continue;
                    }
                }
            }
            if secret.is_none() {
                // A missing or foreign record is an error, never a reason to create one.
                match DiscoverySecret::load(&self.secret, self.network) {
                    Ok(loaded) => secret = Some(loaded),
                    Err(_) => {
                        self.publish(Vec::new(), Some("DISCOVERY_SECRET_MISSING"));
                        match self.wait(RETRY_MS) {
                            Woke::Stop | Woke::Gone => return self.close(),
                            Woke::Rotate(overlap) => pending_rotate = Some(overlap),
                            Woke::Timeout => {}
                        }
                        continue;
                    }
                }
            }
            if now >= due {
                self.lookup(secret.as_ref().expect("loaded"), now);
                due = elapsed(start).saturating_add(LOOKUP_PERIOD_MS);
            }
            let wait = due
                .saturating_sub(elapsed(start))
                .clamp(1, LOOKUP_PERIOD_MS);
            match self.wait(wait) {
                Woke::Stop | Woke::Gone => break,
                Woke::Rotate(overlap) => pending_rotate = Some(overlap),
                Woke::Timeout => {}
            }
        }
        self.close()
    }

    /// One blocking lookup of the current or rotated-out key; both share this single query.
    fn lookup(&mut self, secret: &DiscoverySecret, now: u64) {
        // The batch belongs to the generation the query started in, never to whatever generation
        // happens to be current when the reply arrives.
        let generation = self.generation.load(Ordering::Acquire);
        // The current key is always queried; a rotated-out key takes only the alternate cycle, so
        // both share this single active query and its budget.
        let key = (self.sequence % 2 == 1)
            .then(|| secret.previous(now).ok().flatten())
            .flatten()
            .or_else(|| secret.current().ok())
            .map(|key| *key.as_bytes());
        let Some(key) = key else {
            self.publish_at(generation, Vec::new(), Some("DISCOVERY_SECRET_UNPUBLISHED"));
            return;
        };
        let backend = lock(&self.backend).as_ref().cloned();
        let Some(backend) = backend else {
            self.publish_at(generation, Vec::new(), Some("DISCOVERY_DHT_CLOSED"));
            return;
        };
        let found = match backend.lookup(key) {
            Ok(peers) => Ok(peers.into_iter().take(MAX_HINTS).collect()),
            Err(Error::Invalid("DHT_CLOSED")) => Err("DISCOVERY_DHT_CLOSED"),
            Err(Error::Invalid("DHT_BUSY")) => Err("DISCOVERY_BUSY"),
            Err(_) => Err("DISCOVERY_LOOKUP_FAILED"),
        };
        // A query that overlapped a withdrawal, a restore or any other generation change is void:
        // its addresses must not be re-stamped with the newer generation.
        if !batch_valid(generation, self.generation.load(Ordering::Acquire)) {
            return;
        }
        match found {
            Ok(hints) => self.publish_at(generation, hints, None),
            Err(error) => self.publish_at(generation, Vec::new(), Some(error)),
        }
    }

    fn publish(&mut self, hints: Vec<SocketAddrV4>, error: Option<&'static str>) {
        let generation = self.generation.load(Ordering::Acquire);
        self.publish_at(generation, hints, error);
    }

    /// Publish for one explicit generation.
    fn publish_at(
        &mut self,
        generation: u64,
        hints: Vec<SocketAddrV4>,
        error: Option<&'static str>,
    ) {
        self.sequence = self.sequence.wrapping_add(1);
        let snapshot = Snapshot {
            sequence: self.sequence,
            generation,
            hints,
            error,
        };
        // Latest value only; the Node reads it with `try_lock` and never waits here.
        *lock(&self.results) = Some(snapshot);
    }

    /// Wait for control traffic without blocking the stop path longer than `ms`.
    fn wait(&self, ms: u64) -> Woke {
        match self.control.recv_timeout(Duration::from_millis(ms.max(1))) {
            Ok(Command::Stop) => Woke::Stop,
            Ok(Command::Rotate(overlap)) => Woke::Rotate(overlap),
            Err(RecvTimeoutError::Timeout) => Woke::Timeout,
            Err(RecvTimeoutError::Disconnected) => Woke::Gone,
        }
    }

    /// Close and drop the actor on this blocking thread.
    ///
    /// The only `Arc<DhtBackend>` a Node can reach is borrowed under `try_lock` for one
    /// `request_stop`; every owned clone lives on this thread, so this task holds the last owner and
    /// its blocking SDK drop can never land on a Node thread. The result is sticky: once a close is
    /// unconfirmed, an empty slot reports the same failure instead of a success.
    fn close(&mut self) -> bool {
        let backend = lock(&self.backend).take();
        let Some(backend) = backend else {
            // An empty slot is not a success: a close that already failed stays failed.
            return self.clean;
        };
        let mut closed = backend.close().is_ok();
        if !closed {
            thread::sleep(Duration::from_millis(CLOSE_RETRY_MS));
            closed = backend.close().is_ok();
        }
        if closed {
            drop(backend);
            return self.clean;
        }
        // Not reclaimed, and it stays that way. Report it before the possibly unbounded SDK drop, so
        // the real state is visible even if this task never finishes; then keep the last owner here,
        // on the blocking thread, never on a Node thread.
        self.clean = false;
        self.publish(Vec::new(), Some("DISCOVERY_CLOSE_TIMEOUT"));
        drop(backend);
        self.clean
    }
}

fn elapsed(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn prefix_of(address: SocketAddrV4) -> [u8; 3] {
    let octets = address.ip().octets();
    [octets[0], octets[1], octets[2]]
}

pub(super) fn own_tuple(own: &[SocketAddr], address: SocketAddrV4) -> bool {
    // Only this Node's exact bound tuples are skipped: another Node on the same host keeps its own
    // port and stays a legitimate target.
    own.contains(&SocketAddr::V4(address))
}

fn lock<T>(slot: &Mutex<T>) -> MutexGuard<'_, T> {
    slot.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Node {
    /// Applies operator-selected protected tickets, then uses the ordinary discovery entry point.
    /// `DiscoverySeeds::load` must have run outside polling; this call reads no seed file.
    /// All tickets are preflighted before admission. A durable admission failure can retain earlier
    /// valid admissions, but never starts a worker or creates an endpoint, Session or Path.
    pub fn enable_discovery_with_seeds(
        &mut self,
        seeds: DiscoverySeeds,
        mut config: Config,
        runtime: &tokio::runtime::Handle,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if seeds.network != self.trust.network || seeds.owner != self.id() {
            return Err(Error::Invalid("DISCOVERY_SEEDS_CONTEXT"));
        }
        let state = self
            .enrollment
            .as_ref()
            .ok_or(Error::Invalid("MEMBERSHIP_NOT_ENABLED"))?;
        state.authorization.ensure_healthy()?;
        state.members.get(&self.id(), wall, now)?;
        let mut staged = state.members.clone();
        let mut ids = Vec::with_capacity(seeds.tickets.len());
        for ticket in &seeds.tickets {
            let id = mesh_core::identity::node_id(&ticket.claims.subject);
            state.preflight_member_ticket(
                ticket,
                &mut staged,
                self.trust.members.contains_key(&id),
                wall,
                now,
            )?;
            staged.get(&id, wall, now)?;
            ids.push(id);
        }
        config.seeds = ids;
        // Managed permission must come from the current enforcing view, never diagnostics.
        if self.management_plane.is_some() || self.management_view.is_some() {
            let view = self.authorized_config()?;
            let at = self
                .management_view
                .as_ref()
                .map_or(wall, |view| view.wall_at(Some(now)).max(wall));
            for id in std::iter::once(self.id()).chain(config.seeds.iter().copied()) {
                if view.member(&id, at).is_none() {
                    return Err(Error::Invalid("NOT_AUTHORIZED"));
                }
            }
        }
        self.reap_discovery();
        self.validate_discovery_start(&config, &staged.trust(wall, now))?;
        for ticket in seeds.tickets.iter().cloned() {
            self.admit_member_ticket(ticket, wall, now)?;
        }
        self.enable_discovery(config, runtime)
    }

    /// Start the default-off worker on the caller's runtime handle.
    ///
    /// Refused unless the Node is a real HopAuth member bound to exactly one IPv4 listener in an
    /// explicit lab scope, and — when a management plane is present — its committed connectivity
    /// policy allows lookups and the view is healthy. The call itself does no IO: the record, the
    /// DHT actor and every query stay on the blocking thread.
    pub fn enable_discovery(
        &mut self,
        config: Config,
        runtime: &tokio::runtime::Handle,
    ) -> Result<()> {
        self.reap_discovery();
        let local = self.validate_discovery_start(&config, &self.trust)?;
        let network = self.trust.network;
        let scope = self.scope;
        self.discovery = Some(Discovery::start(config, local, network, scope, runtime));
        Ok(())
    }

    fn validate_discovery_start(&self, config: &Config, trust: &Trust) -> Result<Ipv4Addr> {
        if self.discovery.is_some() {
            return Err(Error::Invalid("DISCOVERY_ENABLED"));
        }
        if self.discovery_cleanup_pending() {
            return Err(Error::Invalid("DISCOVERY_CLEANUP_PENDING"));
        }
        if !self.require_hop_auth
            || self.native.is_some()
            || self.tcp_only
            || !matches!(
                self.scope,
                mesh_core::transport::NetScope::LoopbackLab
                    | mesh_core::transport::NetScope::IsolatedLab
            )
        {
            return Err(Error::Invalid("DISCOVERY_UNSUPPORTED"));
        }
        // The actual unique IPv4 local address decides the DHT bind; there is no port parameter.
        let local = self.discovery_local_v4()?;
        config.validate(trust, self.id())?;
        let at = self.management_view.as_ref().map_or(0, |view| view.now);
        if !self.discovery_permitted(at) {
            return Err(Error::Invalid("DISCOVERY_POLICY_DENIED"));
        }
        Ok(local)
    }

    /// Signal the worker and hand back a ticket that owns only the SDK and worker handles.
    ///
    /// Synchronous on purpose: hints of this generation are void and the stop signal is already
    /// sent before this returns, while the caller keeps `&mut Node` for its own poll loop. Await
    /// [`DiscoveryCleanup::wait`] elsewhere to learn that the actor thread and its socket are gone;
    /// dropping that ticket loses no owner and can be retried.
    pub fn stop_discovery(&mut self) -> DiscoveryCleanup {
        self.reap_discovery();
        let Some(mut discovery) = self.discovery.take() else {
            return DiscoveryCleanup {
                completion: Completion::done(),
            };
        };
        discovery.stop();
        let completion = Arc::clone(&discovery.completion);
        self.discovery_cleanup = Some(DiscoveryCleanup {
            completion: Arc::clone(&completion),
        });
        DiscoveryCleanup { completion }
    }

    /// Stop and wait in one call.
    ///
    /// The returned future captures nothing of the Node, so `&mut Node` is free immediately; only
    /// the ticket is borrowed. A failed close or join keeps its record and is reported, never as a
    /// success.
    pub fn disable_discovery(&mut self) -> impl Future<Output = Result<()>> + use<> {
        let cleanup = self.stop_discovery();
        async move { cleanup.wait().await }
    }

    /// Clear a finished cleanup and record its real outcome; a running cleanup is left alone.
    ///
    /// A published flag is never enough: only a join handle that already ended is reaped, and a
    /// task that ended without publishing is reported as a panic, never as a quiet success.
    fn reap_discovery(&mut self) {
        let outcome = {
            let Some(cleanup) = self.discovery_cleanup.as_ref() else {
                return;
            };
            if !cleanup.is_finished() {
                return;
            }
            cleanup.seal();
            cleanup.result()
        };
        if let Err(error) = outcome {
            self.stats.control_errors += 1;
            self.record_drop(error);
        }
        self.discovery_cleanup = None;
    }

    /// Whether a worker is registered (not whether its actor is currently open).
    pub fn discovery_enabled(&self) -> bool {
        self.discovery.is_some()
    }

    /// Whether a previous shutdown has not been reaped yet; at most one worker runs per Node.
    pub fn discovery_cleanup_pending(&self) -> bool {
        self.discovery_cleanup
            .as_ref()
            .is_some_and(|cleanup| !cleanup.is_finished())
    }

    /// The actual DHT socket of the running worker, for a fixture's port check only.
    pub fn discovery_local_addr(&self) -> Option<SocketAddrV4> {
        self.discovery.as_ref()?.local_addr()
    }

    /// Queue a secret rotation; the worker alone touches the record.
    ///
    /// The window is validated here so an out-of-range value never reaches the worker.
    pub fn rotate_discovery_secret(&mut self, overlap_ms: u64) -> Result<()> {
        if overlap_ms > super::DISCOVERY_OVERLAP_MS_MAX {
            return Err(Error::Invalid("DISCOVERY_OVERLAP_MS_INVALID"));
        }
        let Some(discovery) = self.discovery.as_mut() else {
            return Err(Error::Invalid("DISCOVERY_DISABLED"));
        };
        discovery
            .control
            .try_send(Command::Rotate(overlap_ms))
            .map_err(|error| match error {
                TrySendError::Full(_) => Error::Invalid("DISCOVERY_QUEUE_FULL"),
                TrySendError::Disconnected(_) => Error::Invalid("DISCOVERY_WORKER_GONE"),
            })
    }

    /// One bounded poll of the published batch; never fails the surrounding poll.
    pub(crate) fn discovery_tick(&mut self, wall: u64, now: u64) -> Result<()> {
        self.reap_discovery();
        let permitted = self.discovery_permitted(now);
        let Some(mut discovery) = self.discovery.take() else {
            return Ok(());
        };
        if !permitted {
            // One withdrawal per policy change, not per poll: the generation is a hint watermark.
            if discovery.is_allowed() {
                discovery.withdraw();
            }
        } else {
            discovery.allow();
            if let Some((error, hints)) = discovery.take(now) {
                if let Some(code) = error {
                    self.stats.control_errors += 1;
                    self.record_drop(Error::Invalid(code));
                }
                // A published address is never this Node's own listener: only the exact tuples this
                // Node bound are skipped, so another Node on the same loopback address stays a
                // legitimate target. A failed read skips this round instead of filtering nothing.
                if !hints.is_empty() {
                    match self.addresses() {
                        Ok(own) => {
                            for (seed, address) in hints {
                                // The seed is the identity and the address is only a destination; a
                                // refusal here leaves the ordinary Neighbor heuristics untouched.
                                if own_tuple(&own, address) {
                                    continue;
                                }
                                let _ = self.begin_discovered_neighbor(
                                    seed,
                                    SocketAddr::V4(address),
                                    wall,
                                    now,
                                );
                            }
                        }
                        Err(error) => {
                            self.stats.control_errors += 1;
                            self.record_drop(error);
                        }
                    }
                }
            }
        }
        self.discovery = Some(discovery);
        Ok(())
    }

    fn discovery_local_v4(&self) -> Result<Ipv4Addr> {
        let mut found = None;
        for address in self.addresses()? {
            if let SocketAddr::V4(address) = address
                && found
                    .replace(*address.ip())
                    .is_some_and(|old| old != *address.ip())
            {
                return Err(Error::Invalid("DISCOVERY_LOCAL_IPV4"));
            }
        }
        found.ok_or(Error::Invalid("DISCOVERY_LOCAL_IPV4"))
    }

    /// Managed networks deny by default; only a Node with no management plane at all is unmanaged.
    ///
    /// An enabled plane without a published view has no committed policy, so it denies instead of
    /// silently falling back to the local opt-in.
    fn discovery_permitted(&self, now: u64) -> bool {
        if self.management_plane.is_none() && self.management_view.is_none() {
            return managed_policy_allows(None);
        }
        let Some(view) = &self.management_view else {
            return managed_policy_allows(Some((false, None)));
        };
        let at = view.wall_at(Some(now));
        managed_policy_allows(Some((
            view.active(),
            view.state
                .connectivity_policy(&self.id(), at)
                .map(|policy| policy.dht_allow),
        )))
    }
}

/// A tiny budget needs no public option: the private `wait_for` is enough to prove the bound, and
/// the ticket is built here so no production entry point is widened for tests.
#[cfg(test)]
mod wait_tests {
    use super::*;
    use crate::{Node, experiment::WALL};
    use mesh_core::identity::{Identity, Trust, network_id};

    #[test]
    fn an_expired_wait_budget_keeps_the_owner_and_never_reports_success() -> Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?;
        // A blocking task that cannot finish until the test releases it.
        let (release, gate) = mpsc::channel::<()>();
        let outcome = Arc::new(Outcome::default());
        let worker = runtime.handle().spawn_blocking(move || {
            let _ = gate.recv();
            true
        });
        let completion = Completion::new(outcome, worker);
        let cleanup = DiscoveryCleanup {
            completion: Arc::clone(&completion),
        };

        // A ten-millisecond budget, so the test never waits the public five seconds.
        let expired = runtime.block_on(async { cleanup.wait_for(Duration::from_millis(10)).await });
        assert!(matches!(
            expired,
            Err(Error::Invalid("DISCOVERY_CLOSE_TIMEOUT"))
        ));
        // The owner is kept: the handle is still in its slot and the task really is unfinished.
        assert!(
            completion
                .worker
                .try_lock()
                .is_ok_and(|slot| slot.is_some())
        );
        assert!(!cleanup.is_finished());

        // A business Node keeps polling with that ticket parked in its slot.
        let identity = Identity::generate()?;
        let mut trust = Trust::new(network_id(&identity.public()));
        trust.add(identity.public(), true, true);
        let mut node = Node::bind(identity, trust, &[SocketAddr::from(([127, 0, 0, 1], 0))])?;
        node.discovery_cleanup = Some(cleanup.clone());
        node.poll(WALL, 0)?;
        assert!(node.discovery_cleanup_pending());
        // An expired wait is not a finished task, so a second worker stays refused.
        let handle = runtime.handle().clone();
        assert!(matches!(
            node.enable_discovery(
                Config {
                    secret: PathBuf::from("unused"),
                    seeds: Vec::new(),
                    bootstrap: Vec::new(),
                },
                &handle,
            ),
            Err(Error::Invalid("DISCOVERY_CLEANUP_PENDING"))
        ));

        // Releasing the worker lets the same owner join for real.
        release.send(()).expect("blocking worker still parked");
        assert!(matches!(
            runtime.block_on(async { cleanup.wait_for(Duration::from_secs(1)).await }),
            Err(Error::Invalid("DISCOVERY_CLOSE_TIMEOUT"))
        ));
        assert!(cleanup.is_finished());

        // The sticky timeout is recorded once and the finished cleanup is reaped.
        node.poll(WALL, 0)?;
        assert!(!node.discovery_cleanup_pending());
        assert!(
            node.stats
                .drop_reasons
                .contains_key("DISCOVERY_CLOSE_TIMEOUT")
        );
        // Nothing is left behind: the real join consumed the handle and no thread survives it.
        assert!(
            completion
                .worker
                .try_lock()
                .is_ok_and(|slot| slot.is_none())
        );
        Ok(())
    }
}
