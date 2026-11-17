//! Bounded raw TCP forwarding seam.
//!
//! This helper starts disabled. The caller opens the listener in the committed
//! owned namespace and supplies a fixed, already-authorized backend table via
//! [`Proxy::authorize`]. It deliberately does not authenticate Nodes or Guests,
//! does not map VIPs, and does not establish VIP ownership; those decisions stay
//! with the parent. Once active, one accepted TCP connection is pinned to one
//! backend and its bytes are forwarded unchanged. On Linux the same bounds also
//! front a permit-guarded native listener; only the accepted socket differs.
//!
//! Every unit of work is a task on the process-wide runtime of [`crate::runtime`]:
//! one accept loop, one monitor and one prober per proxy, plus one task per
//! admitted flow. An accepted connection never starts an OS thread, the guard
//! mutex is never held across an await, and a namespace switch only ever runs on
//! the blocking pool. Dropping or cancelling a proxy shuts the registered sockets
//! down and abandons its tasks instead of joining them; the slot, the global
//! permit and the live entry are released by drop guards on every exit path.

use crate::runtime::Io;
use std::{
    collections::HashMap,
    future::{Future, poll_fn},
    io::{self, ErrorKind, Read, Write},
    net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, LazyLock, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::io::Interest;

static CONNECTIONS: AtomicUsize = AtomicUsize::new(0);
static PROBES: AtomicUsize = AtomicUsize::new(0);
static PROBE_RATE: LazyLock<Mutex<(Instant, crate::Bucket)>> =
    LazyLock::new(|| Mutex::new((Instant::now(), crate::Bucket::new(16, 16))));
struct Permit(&'static AtomicUsize);
impl Permit {
    fn take(counter: &'static AtomicUsize, max: usize) -> Option<Self> {
        counter
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < max).then(|| n + 1)
            })
            .ok()
            .map(|_| Self(counter))
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

const MAX_BACKENDS: usize = 16;
const MAX_BUFFER: usize = 16 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_millis(500);
const PROBE_ROUND: Duration = Duration::from_secs(1);
const PROBE_BATCH: usize = 4;
const MONITOR: Duration = Duration::from_millis(50);
/// Readiness waits are capped, never unbounded: a closed descriptor or a revoked guard that
/// fails to wake its waiter must not strand a flow task forever.
const READ_POLL: Duration = Duration::from_millis(200);
const WRITE_POLL: Duration = Duration::from_millis(500);

/// Resource bounds for one proxy. Values outside these limits are rejected by
/// [`Proxy::start`] rather than silently clamped.
#[derive(Clone, Debug)]
pub struct Limits {
    pub max_connections: usize,
    pub bytes_per_second: u64,
    pub connect_timeout: Duration,
    pub idle_timeout: Duration,
    pub buffer_bytes: usize,
    pub sources: Vec<mesh_core::service::exposure::Source>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: 16,
            bytes_per_second: 1024 * 1024,
            connect_timeout: Duration::from_secs(3),
            idle_timeout: Duration::from_secs(30),
            buffer_bytes: MAX_BUFFER,
            sources: Vec::new(),
        }
    }
}

impl Limits {
    fn validate(&self) -> io::Result<()> {
        if self.sources.len() > 4 || self.sources.iter().any(|source| source.validate().is_err()) {
            return Err(invalid("sources must be at most four canonical CIDRs"));
        }
        if !(1..=16).contains(&self.max_connections) {
            return Err(invalid("max_connections must be in 1..=16"));
        }
        if self.bytes_per_second == 0 {
            return Err(invalid("bytes_per_second must be non-zero"));
        }
        if self.connect_timeout.is_zero() {
            return Err(invalid("connect_timeout must be non-zero"));
        }
        if self.idle_timeout.is_zero() {
            return Err(invalid("idle_timeout must be non-zero"));
        }
        if !(1..=MAX_BUFFER).contains(&self.buffer_bytes) {
            return Err(invalid("buffer_bytes must be in 1..=16384"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct BackendStats {
    pub addr: SocketAddr,
    pub healthy: bool,
    pub selected: u64,
}

#[derive(Clone, Debug)]
pub struct Stats {
    pub accepted: u64,
    pub rejected: u64,
    pub active: usize,
    pub bytes: u64,
    pub backend_selections: u64,
    pub healthy_backends: usize,
    pub backends: Vec<BackendStats>,
}

struct Backend {
    addr: SocketAddr,
    healthy: AtomicBool,
    selected: AtomicU64,
}

struct ProbeState {
    next: Instant,
    cursor: usize,
}

struct Session {
    generation: u64,
    deadline: Mutex<Instant>,
    backends: Vec<Arc<Backend>>,
    round_robin: AtomicUsize,
    probe: Mutex<ProbeState>,
}

impl Session {
    fn deadline(&self) -> Instant {
        *lock(&self.deadline)
    }
}

struct Rate {
    bytes_per_second: u64,
    capacity: u64,
    tokens: Mutex<Tokens>,
}

struct Tokens {
    available: u64,
    last: Instant,
    fractional: u128,
}

impl Rate {
    fn new(bytes_per_second: u64, buffer: usize) -> Self {
        // Capacity is one buffer at most and one second of budget at most, so a
        // slow rate still admits a full segment without a huge initial burst.
        let capacity = (buffer as u64).min(bytes_per_second).max(1);
        Self {
            bytes_per_second,
            capacity,
            tokens: Mutex::new(Tokens {
                available: capacity,
                last: Instant::now(),
                fractional: 0,
            }),
        }
    }

    /// Consume from the one global bucket shared by every direction and flow. A short wait
    /// keeps the caller responsive: the loop re-checks `stop` and `cancelled` every slice
    /// instead of parking until the full credit arrives.
    async fn take(
        &self,
        amount: usize,
        stop: &AtomicBool,
        cancelled: &AtomicBool,
    ) -> io::Result<()> {
        let need = amount as u64;
        loop {
            if stop.load(Ordering::SeqCst) || cancelled.load(Ordering::SeqCst) {
                return Err(io::Error::new(ErrorKind::Interrupted, "proxy stopped"));
            }
            let now = Instant::now();
            // The token mutex is scoped to this block, so it is never held across the await.
            let wait = {
                let mut tokens = lock(&self.tokens);
                let elapsed = now.saturating_duration_since(tokens.last);
                if !elapsed.is_zero() {
                    let credit = elapsed
                        .as_nanos()
                        .saturating_mul(self.bytes_per_second as u128)
                        .saturating_add(tokens.fractional);
                    let refill = (credit / 1_000_000_000).min(u64::MAX as u128) as u64;
                    tokens.fractional = credit % 1_000_000_000;
                    tokens.available = tokens.available.saturating_add(refill).min(self.capacity);
                    tokens.last = now;
                }
                if tokens.available >= need {
                    tokens.available -= need;
                    return Ok(());
                }
                let missing = need - tokens.available;
                let nanos =
                    (missing as u128 * 1_000_000_000 / self.bytes_per_second as u128).max(1);
                Duration::from_nanos(nanos.min(20_000_000) as u64)
            };
            tokio::time::sleep(wait).await;
        }
    }
}

/// One side of a flow. A native end shares one guarded socket, so cloning it never
/// duplicates the descriptor and never mints a second permit or lease.
enum End {
    Std(Io<TcpStream>),
    #[cfg(target_os = "linux")]
    Native(Arc<Mutex<crate::native::tcp::GuardedTcp>>),
}

impl End {
    /// Idle, deadline and cancellation are enforced by the monitor and by the readiness
    /// waits, so the only descriptor option left to set here is `TCP_NODELAY`.
    fn tune(&self) {
        if let Self::Std(stream) = self {
            stream.set_nodelay(true).ok();
        }
    }

    fn try_clone(&self) -> io::Result<Self> {
        Ok(match self {
            Self::Std(stream) => Self::Std(Io::new(stream.try_clone()?)),
            #[cfg(target_os = "linux")]
            Self::Native(socket) => Self::Native(socket.clone()),
        })
    }

    /// Graceful FIN in one direction only; the reverse reply and the shared permit survive.
    fn shutdown_write(&self) -> io::Result<()> {
        match self {
            Self::Std(stream) => stream.shutdown(Shutdown::Write),
            #[cfg(target_os = "linux")]
            Self::Native(socket) => lock(socket).shutdown_write(),
        }
    }

    /// A re-verification handle that owns its share of the guard instead of borrowing it, so
    /// it can be called after an await. A `Std` source carries no guard, so delivery stays
    /// unconditional there; the write side re-checks itself either way.
    fn checker(&self) -> Arc<dyn Fn() -> io::Result<()> + Send + Sync> {
        match self {
            Self::Std(_) => Arc::new(|| Ok(())),
            #[cfg(target_os = "linux")]
            Self::Native(socket) => {
                let socket = socket.clone();
                Arc::new(move || lock(&socket).check())
            }
        }
    }

    /// Immediate cleanup, including any owned socket and its shared lease. Every clone
    /// observes it because they wrap the same socket, so no waiter keeps a descriptor open.
    fn close(&self) {
        match self {
            Self::Std(stream) => {
                stream.shutdown(Shutdown::Both).ok();
            }
            #[cfg(target_os = "linux")]
            Self::Native(socket) => lock(socket).close(),
        }
    }

    /// Waits until this end is readable or writable. `Ok(false)` means the bounded wait
    /// expired, so the caller re-checks cancellation instead of parking on a descriptor that
    /// may already be gone. The guard lock is taken per poll and released before yielding.
    async fn ready(&mut self, write: bool, wait: Duration) -> io::Result<bool> {
        let awaited = poll_fn(|cx| match self {
            Self::Std(stream) => {
                if write {
                    stream.poll_write_ready(cx)
                } else {
                    stream.poll_read_ready(cx)
                }
            }
            #[cfg(target_os = "linux")]
            Self::Native(socket) => {
                let mut guard = lock(socket);
                if write {
                    guard.poll_write_ready(cx)
                } else {
                    guard.poll_read_ready(cx)
                }
            }
        });
        match tokio::time::timeout(wait, awaited).await {
            Ok(Ok(())) => Ok(true),
            Ok(Err(error)) => Err(error),
            Err(_) => Ok(false),
        }
    }
}

impl Read for End {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Std(stream) => stream.read(bytes),
            // One guarded non-blocking syscall per locked region; never blocks under the lock.
            // A peer FIN keeps the shared socket so the reverse direction can still answer.
            #[cfg(target_os = "linux")]
            Self::Native(socket) => lock(socket).read_half_closed(bytes),
        }
    }
}

impl Write for End {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self {
            Self::Std(stream) => stream.write(bytes),
            #[cfg(target_os = "linux")]
            Self::Native(socket) => lock(socket).write(bytes),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Std(stream) => stream.flush(),
            #[cfg(target_os = "linux")]
            Self::Native(socket) => lock(socket).flush(),
        }
    }
}

/// A sink whose readiness can be awaited without blocking the runtime.
trait Writable: Write {
    /// Resolves once a further write may make progress, or after a bounded wait so the caller
    /// can re-check cancellation. Never blocks the runtime.
    fn writable(&mut self) -> impl Future<Output = io::Result<()>> + Send;
}

impl Writable for End {
    async fn writable(&mut self) -> io::Result<()> {
        // A bounded wait is not an error: the caller re-checks cancellation and retries.
        self.ready(true, WRITE_POLL).await.map(|_| ())
    }
}

struct Live {
    client: End,
    backend: Option<End>,
    generation: u64,
    activity: Arc<AtomicU64>,
    cancelled: Arc<AtomicBool>,
}

/// Where backend and health-probe sockets may be created. A failed owned-namespace
/// attempt is never replaced by a host connection.
#[derive(Clone, Copy)]
enum BackendScope {
    Host,
    #[cfg(target_os = "linux")]
    Owned {
        pid: u32,
        inode: u64,
    },
}

struct Inner {
    limits: Limits,
    listener_addr: SocketAddr,
    scope: BackendScope,
    started: Instant,
    stop: AtomicBool,
    task_failed: AtomicBool,
    paused: AtomicBool,
    generation: AtomicU64,
    gate: Mutex<Option<Arc<Session>>>,
    slots: AtomicUsize,
    accepted: AtomicU64,
    rejected: AtomicU64,
    active: AtomicUsize,
    bytes: AtomicU64,
    selections: AtomicU64,
    next_id: AtomicU64,
    rate: Rate,
    live: Mutex<HashMap<u64, Live>>,
    /// Exactly the proxy-wide tasks (accept, monitor, probe).
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    flows: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl Inner {
    fn new(limits: Limits, listener_addr: SocketAddr, scope: BackendScope) -> Arc<Self> {
        let buffer = limits.buffer_bytes;
        Arc::new(Self {
            rate: Rate::new(limits.bytes_per_second, buffer),
            limits,
            listener_addr,
            scope,
            started: Instant::now(),
            stop: AtomicBool::new(false),
            task_failed: AtomicBool::new(false),
            paused: AtomicBool::new(false),
            generation: AtomicU64::new(0),
            gate: Mutex::new(None),
            slots: AtomicUsize::new(0),
            accepted: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            active: AtomicUsize::new(0),
            bytes: AtomicU64::new(0),
            selections: AtomicU64::new(0),
            next_id: AtomicU64::new(1),
            live: Mutex::new(HashMap::new()),
            tasks: Mutex::new(Vec::new()),
            flows: Mutex::new(Vec::new()),
        })
    }

    /// Opens one backend or probe socket and returns it in non-blocking mode.
    async fn connect(&self, addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
        match self.scope {
            BackendScope::Host => {
                let stream = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr))
                    .await
                    .map_err(|_| io::Error::new(ErrorKind::TimedOut, "connect timeout"))??;
                let stream = stream.into_std()?;
                stream.set_nonblocking(true)?;
                Ok(stream)
            }
            // The backend and probe sockets are created only inside the verified owned
            // namespace; a failure closes this attempt without a host fallback.
            #[cfg(target_os = "linux")]
            BackendScope::Owned { pid, inode } => {
                // Entering a namespace is a blocking syscall pair, so it runs on the blocking
                // pool: no runtime worker thread ever changes its own network namespace.
                let stream = tokio::task::spawn_blocking(move || {
                    crate::tun::in_owned_namespace(pid, inode, move || {
                        Ok(TcpStream::connect_timeout(&addr, timeout)?)
                    })
                    .map_err(|error| io::Error::other(error.to_string()))
                })
                .await
                .map_err(|error| io::Error::other(error.to_string()))??;
                stream.set_nonblocking(true)?;
                Ok(stream)
            }
        }
    }

    async fn wait_unpaused(&self, cancelled: &AtomicBool) -> io::Result<()> {
        loop {
            if self.stop.load(Ordering::SeqCst) || cancelled.load(Ordering::SeqCst) {
                return Err(io::Error::new(ErrorKind::Interrupted, "proxy stopped"));
            }
            if !self.paused.load(Ordering::Acquire) {
                return Ok(());
            }
            let live = lock(&self.gate)
                .as_ref()
                .is_some_and(|session| Instant::now() < session.deadline());
            if !live {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "authorization expired",
                ));
            }
            tokio::time::sleep(MONITOR).await;
        }
    }

    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis().min(u64::MAX as u128) as u64
    }

    fn usable(&self, session: &Session) -> bool {
        !self.stop.load(Ordering::SeqCst)
            && Instant::now() < session.deadline()
            && lock(&self.gate)
                .as_ref()
                .is_some_and(|current| current.generation == session.generation)
    }

    fn session(&self) -> Option<Arc<Session>> {
        self.expire_current();
        lock(&self.gate)
            .as_ref()
            .filter(|session| {
                !self.stop.load(Ordering::SeqCst)
                    && !self.paused.load(Ordering::Acquire)
                    && Instant::now() < session.deadline()
            })
            .cloned()
    }

    fn expire(&self, generation: u64) {
        let removed = {
            let mut gate = lock(&self.gate);
            if gate.as_ref().is_some_and(|session| {
                session.generation == generation && Instant::now() >= session.deadline()
            }) {
                gate.take();
                true
            } else {
                false
            }
        };
        if removed {
            self.generation.fetch_add(1, Ordering::SeqCst);
            self.shutdown_live(Some(generation));
        }
    }

    fn deactivate(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        let old = lock(&self.gate).take();
        if let Some(old) = old {
            self.shutdown_live(Some(old.generation));
        }
    }

    /// Shuts the registered sockets down after the lock is released, so a revoked
    /// authorization never waits on a pump that is mirroring into the map.
    fn shutdown_live(&self, generation: Option<u64>) {
        let stale: Vec<(End, Option<End>)> = {
            let live = lock(&self.live);
            live.values()
                .filter(|live| generation.is_none() || generation == Some(live.generation))
                .filter_map(|live| {
                    live.cancelled.store(true, Ordering::SeqCst);
                    let client = live.client.try_clone().ok()?;
                    let backend = live
                        .backend
                        .as_ref()
                        .and_then(|backend| backend.try_clone().ok());
                    Some((client, backend))
                })
                .collect()
        };
        for (client, backend) in stale {
            client.close();
            if let Some(backend) = backend {
                backend.close();
            }
        }
    }

    /// Closes flows whose generation, deadline or idle window has expired.
    fn sweep(&self) {
        self.expire_current();
        let stale: Vec<(End, Option<End>)> = {
            let live = lock(&self.live);
            live.values()
                .filter(|live| self.stale(live))
                .filter_map(|live| {
                    live.cancelled.store(true, Ordering::SeqCst);
                    let client = live.client.try_clone().ok()?;
                    let backend = live
                        .backend
                        .as_ref()
                        .and_then(|backend| backend.try_clone().ok());
                    Some((client, backend))
                })
                .collect()
        };
        for (client, backend) in stale {
            client.close();
            if let Some(backend) = backend {
                backend.close();
            }
        }
    }

    fn stale(&self, live: &Live) -> bool {
        self.stop.load(Ordering::SeqCst)
            || self.idle_expired(live.activity.load(Ordering::Relaxed))
            || !lock(&self.gate).as_ref().is_some_and(|session| {
                session.generation == live.generation && Instant::now() < session.deadline()
            })
    }

    /// Ends this flow: the counter and the live entry are released by the caller's guard.
    fn reject(&self, client: &End, backend: Option<&End>) {
        self.rejected.fetch_add(1, Ordering::Relaxed);
        client.close();
        if let Some(backend) = backend {
            backend.close();
        }
    }

    /// Admission is the only place that mints slots, so the live task count is bounded by
    /// `max_connections` here and by 64 process-wide in [`CONNECTIONS`].
    fn reserve(self: &Arc<Self>) -> Option<Slot> {
        let global = Permit::take(&CONNECTIONS, 64)?;
        self.slots
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < self.limits.max_connections).then(|| n + 1)
            })
            .ok()?;
        Some(Slot {
            inner: self.clone(),
            _global: global,
        })
    }

    fn idle_expired(&self, last: u64) -> bool {
        let timeout = self.limits.idle_timeout.as_millis().min(u64::MAX as u128) as u64;
        self.now_ms().saturating_sub(last) >= timeout.max(1)
    }

    /// Probe at most four backends per round with a 1s round budget. Sequentially
    /// probing four dead backends therefore still finishes the round within 1s.
    async fn probe_round(&self, session: &Arc<Session>) {
        let (start, batch) = {
            let mut probe = lock(&session.probe);
            let now = Instant::now();
            if now < probe.next {
                return;
            }
            probe.next = now + PROBE_ROUND;
            let count = session.backends.len().min(PROBE_BATCH);
            let start = probe.cursor % session.backends.len();
            probe.cursor = (start + count) % session.backends.len();
            (start, count)
        };
        let share = PROBE_ROUND / batch as u32;
        for offset in 0..batch {
            if self.paused.load(Ordering::Acquire) || !self.usable(session) {
                return;
            }
            let now = Instant::now();
            let budget = std::cmp::min(
                std::cmp::min(PROBE_TIMEOUT, share),
                session.deadline().saturating_duration_since(now),
            );
            if budget.is_zero() {
                return;
            }
            let Some(_probe) = Permit::take(&PROBES, 4) else {
                return;
            };
            let allowed = {
                let mut rate = lock(&PROBE_RATE);
                let now = rate.0.elapsed().as_millis().min(u64::MAX as u128) as u64;
                rate.1.take(1, now)
            };
            if !allowed {
                return;
            }
            let backend = &session.backends[(start + offset) % session.backends.len()];
            match self.connect(backend.addr, budget).await {
                Ok(stream) => {
                    stream.shutdown(Shutdown::Both).ok();
                    backend.healthy.store(true, Ordering::Relaxed);
                }
                Err(_) => backend.healthy.store(false, Ordering::Relaxed),
            }
        }
    }

    fn expire_current(&self) {
        let generation = {
            let gate = lock(&self.gate);
            gate.as_ref().and_then(|session| {
                if Instant::now() >= session.deadline() {
                    Some(session.generation)
                } else {
                    None
                }
            })
        };
        if let Some(generation) = generation {
            self.expire(generation);
        }
    }

    fn cancel(&self) {
        self.stop.store(true, Ordering::SeqCst);
        self.deactivate();
        self.shutdown_live(None);
        // Cancellation must also wake an idle accept task, not leave its listener parked.
        // Admission owns the first handle. Keep every handle for close_async to join;
        // in particular, a probe may be awaiting a bounded blocking connect, whose
        // completion must not be detached by aborting the outer future.
        if let Some(accept) = lock(&self.tasks).first() {
            accept.abort();
        }
    }
}

/// One owned listener plus its bounded forwarding state. Dropping the proxy
/// stops new accepts, shuts down registered sockets, and abandons this proxy's
/// tasks without joining them.
pub struct Proxy(Arc<Inner>);

impl Proxy {
    /// Start a disabled proxy around a caller-opened listener. This never binds
    /// a public address and never probes a backend until authorization.
    pub fn start(listener: TcpListener, limits: Limits) -> io::Result<Self> {
        Self::start_scoped(listener, limits, BackendScope::Host)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn start_owned(
        listener: TcpListener,
        limits: Limits,
        pid: u32,
        inode: u64,
    ) -> io::Result<Self> {
        Self::start_scoped(listener, limits, BackendScope::Owned { pid, inode })
    }

    fn start_scoped(
        listener: TcpListener,
        limits: Limits,
        scope: BackendScope,
    ) -> io::Result<Self> {
        limits.validate()?;
        let listener_addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let inner = Inner::new(limits, listener_addr, scope);
        schedule(&inner, accept_loop(inner.clone(), listener));
        Ok(start_monitors(&inner))
    }

    /// Start a disabled proxy around a permit-guarded listener.
    ///
    /// The listener stays in this thread's namespace; only backend and health-probe
    /// sockets are created inside the verified namespace owned by `pid`/`inode`.
    /// A failed owned-namespace connect is never replaced by a host connection.
    #[cfg(target_os = "linux")]
    pub(crate) fn start_native(
        listener: crate::native::tcp::GuardedListener,
        limits: Limits,
        backend_pid: u32,
        backend_inode: u64,
    ) -> io::Result<Self> {
        Self::start_native_scoped(
            listener,
            limits,
            BackendScope::Owned {
                pid: backend_pid,
                inode: backend_inode,
            },
        )
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn start_native_host(
        listener: crate::native::tcp::GuardedListener,
        limits: Limits,
    ) -> io::Result<Self> {
        Self::start_native_scoped(listener, limits, BackendScope::Host)
    }

    #[cfg(target_os = "linux")]
    fn start_native_scoped(
        mut listener: crate::native::tcp::GuardedListener,
        limits: Limits,
        scope: BackendScope,
    ) -> io::Result<Self> {
        limits.validate()?;
        let listener_addr = listener.local_addr()?;
        let inner = Inner::new(limits, listener_addr, scope);
        schedule(&inner, accept_native_loop(inner.clone(), listener));
        Ok(start_monitors(&inner))
    }

    /// Activate a fixed backend table. The caller is responsible for authenticating
    /// the source of this local API input; it is not a network-facing operation.
    /// Re-authorizing replaces the gate: connections opened under the previous
    /// authorization see the generation change and are shut down.
    pub fn authorize(&self, backends: Vec<SocketAddr>, deadline: Instant) -> io::Result<()> {
        if self.0.stop.load(Ordering::SeqCst) {
            return Err(io::Error::new(ErrorKind::BrokenPipe, "proxy stopped"));
        }
        if backends.is_empty() || backends.len() > MAX_BACKENDS {
            return Err(invalid("backend count must be in 1..=16"));
        }
        if deadline <= Instant::now() {
            return Err(invalid("deadline must be in the future"));
        }
        for backend in &backends {
            validate_backend(*backend, self.0.listener_addr)?;
        }
        let generation = self.0.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let session = Arc::new(Session {
            generation,
            deadline: Mutex::new(deadline),
            backends: backends
                .into_iter()
                .map(|addr| {
                    Arc::new(Backend {
                        addr,
                        healthy: AtomicBool::new(true),
                        selected: AtomicU64::new(0),
                    })
                })
                .collect(),
            round_robin: AtomicUsize::new(0),
            probe: Mutex::new(ProbeState {
                next: Instant::now(),
                cursor: 0,
            }),
        });
        // Install the new gate first, then drop sockets opened under any older
        // authorization. Flows still holding the old session see the generation
        // mismatch and tear themselves down.
        let old = lock(&self.0.gate).replace(session);
        if let Some(old) = old {
            self.0.shutdown_live(Some(old.generation));
        }
        self.0.paused.store(false, Ordering::Release);
        Ok(())
    }

    /// Renews the same local authorization without changing endpoints or migrating live connections.
    /// The caller must revalidate its unchanged policy; an expired gate cannot be revived here.
    pub fn renew(&self, deadline: Instant) -> io::Result<()> {
        let gate = lock(&self.0.gate);
        let session = gate
            .as_ref()
            .ok_or_else(|| invalid("proxy not authorized"))?;
        let mut current = lock(&session.deadline);
        let now = Instant::now();
        if self.0.stop.load(Ordering::SeqCst) || deadline <= now || *current <= now {
            return Err(invalid("authorization expired"));
        }
        *current = deadline;
        self.0.paused.store(false, Ordering::Release);
        Ok(())
    }

    /// Suspends admission and forwarding without extending the existing authorization.
    /// Only a freshly validated `renew`/`authorize` resumes the retained flows.
    pub(crate) fn pause(&self) {
        self.0.paused.store(true, Ordering::Release);
    }

    /// Stop accepting new work and shut down every registered socket. A later
    /// [`Proxy::authorize`] may activate a fresh table.
    pub fn disable(&self) {
        self.0.deactivate();
    }

    /// Stops admission and wakes all sockets without waiting for the tasks to finish.
    /// The drop guards still release every slot after the flows unwind.
    pub fn cancel(&self) {
        self.0.cancel();
    }

    /// Stop admission and wait for the owned monitors and every reserved flow.
    /// A flow keeps its slot while connecting, including across spawn_blocking,
    /// so an empty live-socket registry alone would not establish completion.
    pub(super) async fn close_async(&self) -> io::Result<()> {
        self.cancel();
        let tasks = std::mem::take(&mut *lock(&self.0.tasks));
        let mut result = Ok(());
        for (index, task) in tasks.into_iter().enumerate() {
            if let Err(error) = task.await
                && !(index == 0 && error.is_cancelled())
            {
                result = Err(io::Error::other("PROXY_TASK_FAILED"));
            }
        }
        // The accept task is gone, so no later flow can register after this take.
        let flows = std::mem::take(&mut *lock(&self.0.flows));
        for flow in flows {
            if flow.await.is_err() {
                result = Err(io::Error::other("PROXY_TASK_FAILED"));
            }
        }
        if self.0.task_failed.load(Ordering::SeqCst) {
            result = Err(io::Error::other("PROXY_TASK_FAILED"));
        }
        result
    }

    pub fn stats(&self) -> Stats {
        let backends: Vec<BackendStats> = lock(&self.0.gate)
            .as_ref()
            .map(|session| {
                session
                    .backends
                    .iter()
                    .map(|backend| BackendStats {
                        addr: backend.addr,
                        healthy: backend.healthy.load(Ordering::Relaxed),
                        selected: backend.selected.load(Ordering::Relaxed),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let healthy_backends = backends.iter().filter(|backend| backend.healthy).count();
        Stats {
            accepted: self.0.accepted.load(Ordering::Relaxed),
            rejected: self.0.rejected.load(Ordering::Relaxed),
            active: self.0.active.load(Ordering::Relaxed),
            bytes: self.0.bytes.load(Ordering::Relaxed),
            backend_selections: self.0.selections.load(Ordering::Relaxed),
            healthy_backends,
            backends,
        }
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// Schedules one of the proxy-wide tasks. A failure to reach the shared runtime is not
/// recoverable here, so the proxy would be inert rather than half-started.
fn schedule(inner: &Arc<Inner>, task: impl Future<Output = ()> + Send + 'static) {
    lock(&inner.tasks).push(crate::runtime::handle().spawn(task));
}

async fn schedule_flow(inner: &Arc<Inner>, task: impl Future<Output = ()> + Send + 'static) {
    let completed = {
        let mut flows = lock(&inner.flows);
        let mut completed = Vec::new();
        let mut index = 0;
        while index < flows.len() {
            if flows[index].is_finished() {
                completed.push(flows.swap_remove(index));
            } else {
                index += 1;
            }
        }
        completed
    };
    for flow in completed {
        if flow.await.is_err() {
            inner.task_failed.store(true, Ordering::SeqCst);
            inner.cancel();
        }
    }
    if !inner.stop.load(Ordering::SeqCst) {
        lock(&inner.flows).push(crate::runtime::handle().spawn(task));
    }
}

fn start_monitors(inner: &Arc<Inner>) -> Proxy {
    schedule(inner, monitor_loop(inner.clone()));
    schedule(inner, probe_loop(inner.clone()));
    Proxy(inner.clone())
}

/// One admission decision shared by both frontends. The accepted socket stays owned
/// by the caller until a flow task takes it.
fn admit(inner: &Arc<Inner>, source: IpAddr) -> Option<(u64, Slot)> {
    if !inner.limits.sources.is_empty()
        && !inner
            .limits
            .sources
            .iter()
            .any(|candidate| candidate.matches(source))
    {
        inner.rejected.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    // Disabled/expired means refuse immediately; do not leave a backlog that could
    // be served under a later authorization.
    if inner.stop.load(Ordering::SeqCst) || inner.session().is_none() {
        inner.rejected.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    inner.accepted.fetch_add(1, Ordering::Relaxed);
    let Some(slot) = inner.reserve() else {
        inner.rejected.fetch_add(1, Ordering::Relaxed);
        return None;
    };
    Some((inner.next_id.fetch_add(1, Ordering::Relaxed), slot))
}

async fn accept_loop(inner: Arc<Inner>, listener: TcpListener) {
    // Wrapped on the runtime thread, so the descriptor is registered where it will be polled.
    let mut listener = Io::new(listener);
    while !inner.stop.load(Ordering::SeqCst) {
        // Unbounded here: dropping the proxy aborts this task, which closes the listener.
        match poll_fn(|cx| listener.poll_read_ready(cx)).await {
            Ok(()) => {}
            Err(_) => {
                inner.cancel();
                return;
            }
        }
        loop {
            // One yield per socket: a connection flood must not starve the pumps that share
            // this single-threaded runtime.
            tokio::task::yield_now().await;
            match listener.try_io(Interest::READABLE, |listener| listener.accept()) {
                Ok((client, address)) => {
                    let Some((id, slot)) = admit(&inner, address.ip()) else {
                        client.shutdown(Shutdown::Both).ok();
                        continue;
                    };
                    // Readiness, not a timeout, paces the pump; the accepted socket must be
                    // non-blocking or the first read would stall a runtime worker.
                    if client.set_nonblocking(true).is_err() {
                        inner.rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    schedule_flow(
                        &inner,
                        serve(inner.clone(), End::Std(Io::new(client)), id, slot),
                    )
                    .await;
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(_) => {
                    inner.cancel();
                    return;
                }
            }
        }
    }
}

/// Keep accepting only for connection-local faults and a full permit budget; a revoked
/// permit or any other listener fault stops admission instead of retrying forever.
#[cfg(target_os = "linux")]
fn native_accept_fault(inner: &Inner, error: &io::Error) -> bool {
    match error.kind() {
        // A full connection budget or a cleared readiness simply pauses admission.
        ErrorKind::WouldBlock
        | ErrorKind::Interrupted
        | ErrorKind::ConnectionAborted
        | ErrorKind::ConnectionReset => true,
        _ => {
            // A revoked permit or an unexpected listener fault stops the whole proxy, so
            // live flows and the listener are reclaimed instead of reported forever.
            inner.rejected.fetch_add(1, Ordering::Relaxed);
            inner.cancel();
            false
        }
    }
}

#[cfg(target_os = "linux")]
async fn accept_native_loop(inner: Arc<Inner>, mut listener: crate::native::tcp::GuardedListener) {
    while !inner.stop.load(Ordering::SeqCst) {
        match poll_fn(|cx| listener.poll_read_ready(cx)).await {
            Ok(()) => {}
            Err(_) => {
                inner.cancel();
                return;
            }
        }
        loop {
            tokio::task::yield_now().await;
            let mut stream = match listener.accept() {
                Ok(stream) => stream,
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error) => {
                    if !native_accept_fault(&inner, &error) {
                        return;
                    }
                    continue;
                }
            };
            // The real kernel tuple is rechecked here; the signed source list still gates
            // admission, so both policies intersect before any byte is forwarded.
            let source = match stream.peer_addr() {
                Ok(remote) => remote.ip(),
                Err(_) => {
                    // Per-connection: a revoked permit is caught by the next accept instead.
                    inner.rejected.fetch_add(1, Ordering::Relaxed);
                    stream.close();
                    continue;
                }
            };
            let Some((id, slot)) = admit(&inner, source) else {
                stream.close();
                continue;
            };
            let client = End::Native(Arc::new(Mutex::new(stream)));
            schedule_flow(&inner, serve(inner.clone(), client, id, slot)).await;
        }
    }
}

async fn monitor_loop(inner: Arc<Inner>) {
    while !inner.stop.load(Ordering::SeqCst) {
        inner.sweep();
        tokio::time::sleep(MONITOR).await;
    }
}

async fn probe_loop(inner: Arc<Inner>) {
    while !inner.stop.load(Ordering::SeqCst) {
        // Bind the clone before probing: the probe path re-locks the gate.
        let session = lock(&inner.gate).clone();
        if let Some(session) = session {
            inner.probe_round(&session).await;
        }
        tokio::time::sleep(MONITOR).await;
    }
}

struct Slot {
    inner: Arc<Inner>,
    _global: Permit,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.inner.slots.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Everything a live flow must return exactly once, however its task ends: the active
/// counter, the live entry, the per-proxy slot and the process-wide permit.
struct Flow {
    inner: Arc<Inner>,
    id: u64,
    slot: Option<Slot>,
}

impl Flow {
    /// Registers the flow before the backend is dialed, so a revocation can close the
    /// client socket while it is still connecting.
    fn register(
        inner: &Arc<Inner>,
        id: u64,
        client: End,
        activity: Arc<AtomicU64>,
        cancelled: Arc<AtomicBool>,
        generation: u64,
        slot: Slot,
    ) -> Self {
        inner.active.fetch_add(1, Ordering::SeqCst);
        lock(&inner.live).insert(
            id,
            Live {
                client,
                backend: None,
                generation,
                activity,
                cancelled,
            },
        );
        Self {
            inner: inner.clone(),
            id,
            slot: Some(slot),
        }
    }

    /// Records the backend socket so a revocation closes it too. `false` means the entry is gone.
    fn attach(&self, backend: End) -> bool {
        match lock(&self.inner.live).get_mut(&self.id) {
            Some(live) => {
                live.backend = Some(backend);
                true
            }
            None => false,
        }
    }
}

impl Drop for Flow {
    fn drop(&mut self) {
        // Slot first and counter last, so `active == 0` implies this flow has already given
        // its slot back and left the live map: a proxy that reports no active flow never
        // rejects a new connection for a flow that has ended.
        self.slot.take();
        lock(&self.inner.live).remove(&self.id);
        self.inner.active.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn serve(inner: Arc<Inner>, client: End, id: u64, slot: Slot) {
    client.tune();
    let Some(session) = inner.session() else {
        inner.rejected.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let Ok(client_live) = client.try_clone() else {
        inner.rejected.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let activity = Arc::new(AtomicU64::new(inner.now_ms()));
    let fatal = Arc::new(AtomicBool::new(false));
    let flow = Flow::register(
        &inner,
        id,
        client_live,
        activity.clone(),
        fatal.clone(),
        session.generation,
        slot,
    );
    if !inner.usable(&session) {
        inner.reject(&client, None);
        return;
    }

    let (backend, selected) = match connect_backend(&inner, &session).await {
        Some(pair) => pair,
        None => {
            inner.reject(&client, None);
            return;
        }
    };
    backend.tune();
    if !inner.usable(&session) {
        inner.reject(&client, Some(&backend));
        return;
    }
    match backend.try_clone() {
        // The guard is recorded so a revocation closes the backend socket too. A flow that
        // is already gone refuses the pairing instead of forwarding without a watch.
        Ok(live) => {
            if !flow.attach(live) {
                inner.reject(&client, Some(&backend));
                return;
            }
        }
        Err(_) => {
            inner.reject(&client, Some(&backend));
            return;
        }
    }
    if !inner.usable(&session) {
        inner.reject(&client, Some(&backend));
        return;
    }

    let (Ok(mut read), Ok(mut write), Ok(mut backend_read), Ok(mut backend_write)) = (
        client.try_clone(),
        client.try_clone(),
        backend.try_clone(),
        backend.try_clone(),
    ) else {
        inner.reject(&client, Some(&backend));
        return;
    };

    inner.selections.fetch_add(1, Ordering::SeqCst);
    selected.selected.fetch_add(1, Ordering::Relaxed);
    // Both directions are one task: they share the rate bucket, the activity stamp and the
    // fatal flag, so no second task and no monitor of its own is needed per flow.
    let upstream = {
        let check = read.checker();
        pump(
            &mut read,
            &mut backend_write,
            check,
            &inner,
            &activity,
            &fatal,
        )
    };
    let downstream = {
        let check = backend_read.checker();
        pump(
            &mut backend_read,
            &mut write,
            check,
            &inner,
            &activity,
            &fatal,
        )
    };
    tokio::join!(upstream, downstream);
    // Release the accepted socket, and for a native end its shared lease, as soon as both
    // directions finished; the flow guard then frees the slot, permit and live entry.
    client.close();
    backend.close();
}

async fn connect_backend(
    inner: &Arc<Inner>,
    session: &Arc<Session>,
) -> Option<(End, Arc<Backend>)> {
    let count = session.backends.len();
    if count == 0 {
        return None;
    }
    let start = session.round_robin.fetch_add(1, Ordering::Relaxed) % count;
    let budget = Instant::now() + inner.limits.connect_timeout;
    for offset in 0..count {
        if !inner.usable(session) {
            return None;
        }
        let backend = &session.backends[(start + offset) % count];
        if !backend.healthy.load(Ordering::Relaxed) {
            continue;
        }
        let now = Instant::now();
        let remaining = std::cmp::min(
            budget.saturating_duration_since(now),
            session.deadline().saturating_duration_since(now),
        );
        if remaining.is_zero() {
            return None;
        }
        // Split the total connect budget so one black-holed backend cannot
        // consume every attempt before any byte has been forwarded.
        let attempts = (count - offset) as u32;
        let timeout = (remaining / attempts).max(Duration::from_millis(1));
        match inner.connect(backend.addr, timeout).await {
            Ok(stream) => {
                if !inner.usable(session) {
                    stream.shutdown(Shutdown::Both).ok();
                    return None;
                }
                // The socket is already owned and non-blocking; readiness paces it from here.
                return Some((End::Std(Io::new(stream)), backend.clone()));
            }
            Err(_) => backend.healthy.store(false, Ordering::Relaxed),
        }
    }
    None
}

/// Forwards one direction until FIN, a hard fault or cancellation. `check_source` re-verifies
/// the accepted source after every credit wait and before every write, so bytes read under a
/// native guard are never delivered to the backend once that guard is revoked.
async fn pump(
    reader: &mut End,
    writer: &mut End,
    check_source: Arc<dyn Fn() -> io::Result<()> + Send + Sync>,
    inner: &Inner,
    activity: &AtomicU64,
    fatal: &AtomicBool,
) {
    let mut buffer = vec![0u8; inner.limits.buffer_bytes];
    loop {
        if inner.stop.load(Ordering::SeqCst) {
            return;
        }
        if inner.wait_unpaused(fatal).await.is_err() {
            fatal.store(true, Ordering::SeqCst);
            reader.close();
            writer.close();
            return;
        }
        match reader.ready(false, READ_POLL).await {
            Ok(true) => {}
            // The bounded wait expired; re-check cancellation instead of parking forever.
            Ok(false) => continue,
            Err(_) => {
                fatal.store(true, Ordering::SeqCst);
                reader.close();
                writer.close();
                return;
            }
        }
        match reader.read(&mut buffer) {
            Ok(0) => {
                // FIN is part of the application stream, so it crosses the same gate as bytes.
                if inner
                    .wait_unpaused(fatal)
                    .await
                    .and_then(|_| check_source())
                    .is_err()
                {
                    fatal.store(true, Ordering::SeqCst);
                    reader.close();
                    writer.close();
                    return;
                }
                writer.shutdown_write().ok();
                return;
            }
            Ok(count) => {
                activity.store(inner.now_ms(), Ordering::SeqCst);
                if write_chunk(
                    &mut *writer,
                    &*check_source,
                    &buffer[..count],
                    inner,
                    activity,
                    fatal,
                )
                .await
                .is_err()
                {
                    fatal.store(true, Ordering::SeqCst);
                    reader.close();
                    writer.close();
                    return;
                }
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            // A socket that lost its readiness only reports WouldBlock; wait again above.
            Err(error) if error.kind() == ErrorKind::WouldBlock => {}
            Err(_) => {
                // RST and hard errors tear down both directions.
                fatal.store(true, Ordering::SeqCst);
                reader.close();
                writer.close();
                return;
            }
        }
    }
}

/// Deliver one cached read chunk. `check_source` re-verifies the accepted source after
/// any credit wait and before every write or backpressure retry, so bytes read under a
/// native guard are never delivered to the backend once that guard is revoked.
async fn write_chunk<W: Writable>(
    writer: &mut W,
    check_source: &(dyn Fn() -> io::Result<()> + Send + Sync),
    data: &[u8],
    inner: &Inner,
    activity: &AtomicU64,
    cancelled: &AtomicBool,
) -> io::Result<()> {
    // One global bucket covers both directions, so split a read chunk into
    // capacity-sized segments and only then track the exact written offset.
    let step = inner.rate.capacity.max(1) as usize;
    for segment in data.chunks(step) {
        inner.wait_unpaused(cancelled).await?;
        inner
            .rate
            .take(segment.len(), &inner.stop, cancelled)
            .await?;
        let mut offset = 0;
        while offset < segment.len() {
            if inner.stop.load(Ordering::SeqCst) || cancelled.load(Ordering::SeqCst) {
                return Err(io::Error::new(ErrorKind::Interrupted, "proxy stopped"));
            }
            inner.wait_unpaused(cancelled).await?;
            // Never send first and check later: a permission or device rejection ends the
            // flow along the caller's fatal/close path instead of being swallowed here.
            check_source()?;
            match writer.write(&segment[offset..]) {
                Ok(0) => return Err(io::Error::new(ErrorKind::WriteZero, "write returned zero")),
                Ok(count) => {
                    offset += count;
                    inner.bytes.fetch_add(count as u64, Ordering::Relaxed);
                    activity.store(inner.now_ms(), Ordering::SeqCst);
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error)
                    if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
                {
                    // Continue from the same offset; never resend written bytes.
                    writer.writable().await?;
                }
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

fn validate_backend(addr: SocketAddr, listener: SocketAddr) -> io::Result<()> {
    if addr.port() == 0 {
        return Err(invalid("backend port must be non-zero"));
    }
    if addr == listener {
        return Err(invalid("backend must not be the listener itself"));
    }
    match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() => {
            Err(invalid("backend must be a unicast address"))
        }
        IpAddr::V6(ip) if ip.is_unspecified() || ip.is_multicast() => {
            Err(invalid("backend must be a unicast address"))
        }
        _ => Ok(()),
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidInput, message)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    #[test]
    fn close_reports_a_panicking_flow_and_still_releases_the_listener() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let proxy = super::Proxy::start(listener, super::Limits::default()).unwrap();
        // An owned task fault must not be converted to successful shutdown.
        super::lock(&proxy.0.flows).push(crate::runtime::handle().spawn(async {
            panic!("injected proxy flow task failure");
        }));
        assert!(
            crate::runtime::handle()
                .block_on(proxy.close_async())
                .is_err()
        );
        assert_eq!(proxy.stats().active, 0);
        assert!(std::net::TcpListener::bind(address).is_ok());
    }

    #[test]
    fn close_async_releases_an_active_flow_and_listener_before_returning() {
        use std::io::Write;
        let backend = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let proxy = super::Proxy::start(listener, super::Limits::default()).unwrap();
        proxy
            .authorize(
                vec![backend.local_addr().unwrap()],
                std::time::Instant::now() + std::time::Duration::from_secs(3),
            )
            .unwrap();
        let mut client = std::net::TcpStream::connect(address).unwrap();
        client.write_all(b"pending flow").unwrap();
        for _ in 0..500 {
            if proxy.stats().active == 1 && proxy.stats().backend_selections == 1 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert_eq!(proxy.stats().active, 1);
        assert_eq!(proxy.stats().backend_selections, 1);
        crate::runtime::handle()
            .block_on(proxy.close_async())
            .unwrap();
        assert_eq!(proxy.stats().active, 0);
        assert!(super::lock(&proxy.0.tasks).is_empty());
        // No sleeps or retrying binds after close: the accept task is already gone.
        let rebound = std::net::TcpListener::bind(address).unwrap();
        drop(rebound);
    }

    use super::*;
    use std::io::{Read, Write};
    use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
    use std::thread;
    use std::time::{Duration, Instant};

    fn listening() -> TcpListener {
        TcpListener::bind(("127.0.0.1", 0)).unwrap()
    }

    fn connect(addr: SocketAddr) -> TcpStream {
        let stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
    }

    fn labeled(listener: TcpListener, id: u8) {
        thread::spawn(move || {
            for incoming in listener.incoming() {
                let Ok(mut stream) = incoming else { break };
                thread::spawn(move || {
                    let mut buffer = [0u8; 1024];
                    loop {
                        match stream.read(&mut buffer) {
                            Ok(0) => break,
                            Ok(count) => {
                                let mut out = Vec::with_capacity(count + 1);
                                out.push(id);
                                out.extend_from_slice(&buffer[..count]);
                                if stream.write_all(&out).is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                });
            }
        });
    }

    fn echo(listener: TcpListener) {
        thread::spawn(move || {
            for incoming in listener.incoming() {
                let Ok(mut stream) = incoming else { break };
                thread::spawn(move || {
                    let mut buffer = [0u8; 1024];
                    loop {
                        match stream.read(&mut buffer) {
                            Ok(0) => break,
                            Ok(count) => {
                                if stream.write_all(&buffer[..count]).is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                });
            }
        });
    }

    fn echo_after_eof(listener: TcpListener) {
        thread::spawn(move || {
            for incoming in listener.incoming() {
                let Ok(mut stream) = incoming else { break };
                thread::spawn(move || {
                    let mut data = Vec::new();
                    if stream.read_to_end(&mut data).is_ok() && !data.is_empty() {
                        let _ = stream.write_all(&data);
                    }
                });
            }
        });
    }

    fn eventually_idle(proxy: &Proxy) {
        for _ in 0..20 {
            if proxy.stats().active == 0 {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(proxy.stats().active, 0);
    }

    /// Reads only this process's own thread table, where a per-connection OS thread would show up.
    #[cfg(target_os = "linux")]
    fn threads() -> usize {
        std::fs::read_dir("/proc/self/task").unwrap().count()
    }

    /// Eight concurrent flows must share the runtime, and a cancel must release every slot and
    /// live entry without a blocking join, so neither the slot nor the global permit can leak.
    #[test]
    fn concurrent_flows_are_bounded_tasks_and_cancel_releases_every_slot() {
        let backend = listening();
        let backend_addr = backend.local_addr().unwrap();
        let front = listening();
        let front_addr = front.local_addr().unwrap();
        let limits = Limits {
            max_connections: 8,
            ..Limits::default()
        };
        let proxy = Proxy::start(front, limits).unwrap();
        proxy
            .authorize(vec![backend_addr], Instant::now() + Duration::from_secs(30))
            .unwrap();
        // The backend never accepts, so every flow stays parked on readiness.
        let mut clients: Vec<TcpStream> = (0..8).map(|_| connect(front_addr)).collect();
        for client in &mut clients {
            client.write_all(b"x").unwrap();
        }
        for _ in 0..40 {
            if proxy.stats().active == 8 {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(proxy.stats().active, 8);
        assert_eq!(proxy.0.slots.load(Ordering::SeqCst), 8);
        // Flow work never registers a task of its own: the proxy owns exactly its schedulers.
        assert_eq!(lock(&proxy.0.tasks).len(), 3);
        proxy.cancel();
        for _ in 0..40 {
            if proxy.stats().active == 0 && proxy.0.slots.load(Ordering::SeqCst) == 0 {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(proxy.stats().active, 0);
        assert_eq!(proxy.0.slots.load(Ordering::SeqCst), 0);
        assert!(lock(&proxy.0.live).is_empty());
        for client in &mut clients {
            let mut byte = [0u8; 1];
            assert!(matches!(client.read(&mut byte), Ok(0) | Err(_)));
        }
    }

    #[test]
    fn paused_flows_retain_their_socket_but_wait_for_fresh_authorization() {
        let backend = listening();
        let target = backend.local_addr().unwrap();
        echo(backend);
        let front = listening();
        let address = front.local_addr().unwrap();
        let proxy = Proxy::start(front, Limits::default()).unwrap();
        proxy
            .authorize(vec![target], Instant::now() + Duration::from_secs(3))
            .unwrap();
        let mut client = connect(address);
        client.write_all(b"one").unwrap();
        let mut bytes = [0; 3];
        client.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"one");
        // Socket receipt can precede the forwarding task's post-write byte accounting.
        // Observe both directions of this first echo before freezing the paused baseline.
        for _ in 0..40 {
            if proxy.stats().bytes >= 6 {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(proxy.stats().bytes, 6);
        proxy.pause();
        let forwarded = proxy.stats().bytes;
        client.write_all(b"two").unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let error = client.read(&mut bytes).unwrap_err();
        assert!(matches!(
            error.kind(),
            ErrorKind::WouldBlock | ErrorKind::TimedOut
        ));
        assert_eq!(proxy.stats().active, 1);
        assert_eq!(proxy.stats().bytes, forwarded);
        proxy
            .renew(Instant::now() + Duration::from_secs(3))
            .unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"two");
        assert_eq!(proxy.stats().backend_selections, 1);
        proxy.disable();
        eventually_idle(&proxy);
    }

    #[test]
    fn a_paused_flow_defers_fin_until_authorization_is_revalidated() {
        let backend = listening();
        let target = backend.local_addr().unwrap();
        let (closed, observed) = std::sync::mpsc::channel();
        thread::spawn(move || {
            for incoming in backend.incoming() {
                let Ok(mut stream) = incoming else {
                    break;
                };
                let closed = closed.clone();
                thread::spawn(move || {
                    let mut bytes = Vec::new();
                    if stream.read_to_end(&mut bytes).is_ok() && bytes == b"finish" {
                        let _ = closed.send(());
                        let _ = stream.write_all(&bytes);
                    }
                });
            }
        });
        let front = listening();
        let address = front.local_addr().unwrap();
        let proxy = Proxy::start(front, Limits::default()).unwrap();
        proxy
            .authorize(vec![target], Instant::now() + Duration::from_secs(3))
            .unwrap();
        let mut client = connect(address);
        client.write_all(b"finish").unwrap();
        for _ in 0..40 {
            if proxy.stats().bytes >= 6 {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(proxy.stats().bytes, 6);
        proxy.pause();
        client.shutdown(Shutdown::Write).unwrap();
        assert!(matches!(
            observed.recv_timeout(Duration::from_millis(100)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ));
        proxy
            .renew(Instant::now() + Duration::from_secs(3))
            .unwrap();
        observed.recv_timeout(Duration::from_secs(2)).unwrap();
        let mut bytes = Vec::new();
        client.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"finish");
        eventually_idle(&proxy);
    }

    #[test]
    fn authorization_expiry_cancels_flows_waiting_for_shared_rate_credit() {
        let backend = listening();
        let target = backend.local_addr().unwrap();
        echo(backend);
        let front = listening();
        let address = front.local_addr().unwrap();
        let proxy = Proxy::start(
            front,
            Limits {
                bytes_per_second: 1,
                ..Limits::default()
            },
        )
        .unwrap();
        proxy
            .authorize(vec![target], Instant::now() + Duration::from_millis(150))
            .unwrap();
        let mut client = connect(address);
        client.write_all(b"ab").unwrap();
        for _ in 0..40 {
            if proxy.stats().bytes >= 1 {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(proxy.stats().bytes, 1);
        thread::sleep(Duration::from_millis(300));
        assert_eq!(
            proxy.stats().active,
            0,
            "expiry must cancel a credit wait, not wait for its refill"
        );
        assert_eq!(proxy.0.slots.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn pausing_never_extends_the_existing_authorization_deadline() {
        let backend = listening();
        let target = backend.local_addr().unwrap();
        echo(backend);
        let front = listening();
        let address = front.local_addr().unwrap();
        let proxy = Proxy::start(front, Limits::default()).unwrap();
        proxy
            .authorize(vec![target], Instant::now() + Duration::from_millis(200))
            .unwrap();
        let mut client = connect(address);
        client.write_all(b"x").unwrap();
        let mut byte = [0; 1];
        client.read_exact(&mut byte).unwrap();
        proxy.pause();
        thread::sleep(Duration::from_millis(250));
        eventually_idle(&proxy);
        assert!(
            proxy
                .renew(Instant::now() + Duration::from_secs(2))
                .is_err()
        );
        assert!(matches!(client.read(&mut byte), Ok(0) | Err(_)));
    }

    /// Run alone: it counts this whole process's threads, which parallel tests also spawn.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "process-global thread count; run alone with --test-threads=1"]
    fn a_connection_never_starts_an_os_thread() {
        let backend = listening();
        let backend_addr = backend.local_addr().unwrap();
        let front = listening();
        let front_addr = front.local_addr().unwrap();
        let limits = Limits {
            max_connections: 8,
            ..Limits::default()
        };
        let proxy = Proxy::start(front, limits).unwrap();
        proxy
            .authorize(vec![backend_addr], Instant::now() + Duration::from_secs(30))
            .unwrap();
        let baseline = threads();
        let mut clients: Vec<TcpStream> = (0..8).map(|_| connect(front_addr)).collect();
        for client in &mut clients {
            client.write_all(b"x").unwrap();
        }
        for _ in 0..40 {
            if proxy.stats().active == 8 {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(proxy.stats().active, 8);
        assert!(threads() <= baseline + 1, "eight flows started OS threads");
        proxy.cancel();
    }

    #[test]
    fn invalid_limits_and_backends_are_rejected() {
        let bad = Limits {
            max_connections: 0,
            ..Limits::default()
        };
        assert!(Proxy::start(listening(), bad).is_err());
        assert!(
            Proxy::start(
                listening(),
                Limits {
                    bytes_per_second: 0,
                    ..Limits::default()
                }
            )
            .is_err()
        );
        assert!(
            Proxy::start(
                listening(),
                Limits {
                    max_connections: 17,
                    ..Limits::default()
                }
            )
            .is_err()
        );

        let front = listening();
        let front_addr = front.local_addr().unwrap();
        let proxy = Proxy::start(front, Limits::default()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        assert!(proxy.authorize(Vec::new(), deadline).is_err());
        assert!(proxy.authorize(vec![front_addr], deadline).is_err());
        assert!(
            proxy
                .authorize(vec![SocketAddr::from(([0, 0, 0, 0], 80))], deadline)
                .is_err()
        );
        assert!(
            proxy
                .authorize(vec![SocketAddr::from(([127, 0, 0, 1], 0))], deadline)
                .is_err()
        );
        assert!(proxy.stats().healthy_backends == 0);
    }

    #[test]
    fn default_deny_leaves_backends_untouched() {
        let backend = listening();
        backend.set_nonblocking(true).unwrap();
        let front = listening();
        let front_addr = front.local_addr().unwrap();
        let proxy = Proxy::start(front, Limits::default()).unwrap();
        let client = TcpStream::connect(front_addr).unwrap();
        thread::sleep(Duration::from_millis(100));
        assert!(backend.accept().is_err());
        assert_eq!(proxy.stats().accepted, 0);
        client.shutdown(Shutdown::Both).ok();
    }

    #[test]
    fn round_robin_and_pinned_backend() {
        let first = listening();
        let second = listening();
        let first_addr = first.local_addr().unwrap();
        let second_addr = second.local_addr().unwrap();
        labeled(first, 1);
        labeled(second, 2);
        let front = listening();
        let front_addr = front.local_addr().unwrap();
        let limits = Limits {
            max_connections: 16,
            ..Limits::default()
        };
        let proxy = Proxy::start(front, limits).unwrap();
        proxy
            .authorize(
                vec![first_addr, second_addr],
                Instant::now() + Duration::from_secs(10),
            )
            .unwrap();

        for _ in 0..20 {
            let mut client = connect(front_addr);
            client.write_all(b"x").unwrap();
            let mut reply = [0u8; 2];
            client.read_exact(&mut reply).unwrap();
            assert!(reply[0] == 1 || reply[0] == 2);
            assert_eq!(reply[1], b'x');
            drop(client);
            eventually_idle(&proxy);
        }
        for _ in 0..40 {
            if proxy.stats().backend_selections == 20 {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        let stats = proxy.stats();
        assert_eq!(stats.accepted, 20);
        assert_eq!(stats.backend_selections, 20);
        let selected_first = stats
            .backends
            .iter()
            .find(|backend| backend.addr == first_addr)
            .unwrap()
            .selected;
        let selected_second = stats
            .backends
            .iter()
            .find(|backend| backend.addr == second_addr)
            .unwrap()
            .selected;
        assert_eq!(selected_first, 10);
        assert_eq!(selected_second, 10);

        let mut pinned = connect(front_addr);
        pinned.write_all(b"a").unwrap();
        let mut first_reply = [0u8; 2];
        pinned.read_exact(&mut first_reply).unwrap();
        pinned.write_all(b"b").unwrap();
        let mut second_reply = [0u8; 2];
        pinned.read_exact(&mut second_reply).unwrap();
        assert_eq!(first_reply[0], second_reply[0]);
    }

    #[test]
    fn half_close_preserves_reverse_reply() {
        let backend = listening();
        let backend_addr = backend.local_addr().unwrap();
        echo_after_eof(backend);
        let front = listening();
        let front_addr = front.local_addr().unwrap();
        let proxy = Proxy::start(front, Limits::default()).unwrap();
        proxy
            .authorize(vec![backend_addr], Instant::now() + Duration::from_secs(10))
            .unwrap();

        let mut client = connect(front_addr);
        let data = vec![7u8; 32 * 1024];
        client.write_all(&data).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).unwrap();
        assert_eq!(reply, data);
    }

    #[test]
    fn failed_backend_is_skipped_for_new_connection() {
        let dead = listening();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let live = listening();
        let live_addr = live.local_addr().unwrap();
        labeled(live, 9);
        let front = listening();
        let front_addr = front.local_addr().unwrap();
        let proxy = Proxy::start(front, Limits::default()).unwrap();
        proxy
            .authorize(
                vec![dead_addr, live_addr],
                Instant::now() + Duration::from_secs(10),
            )
            .unwrap();

        let mut client = connect(front_addr);
        client.write_all(b"x").unwrap();
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(reply[0], 9);
        for _ in 0..40 {
            if proxy.stats().backend_selections == 1 {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        let stats = proxy.stats();
        assert_eq!(stats.backend_selections, 1);
        assert_eq!(stats.backends.iter().filter(|b| b.healthy).count(), 1);
    }

    /// The probe only connects, so "refusing" means the port refuses: drop the listener, require
    /// the backend to be marked unhealthy, then bind the same address again and require the probe
    /// to mark it healthy. Without this, one transient failure could remove it for good.
    #[test]
    fn healthy_backend_recovers_after_a_transient_failure() {
        let front = listening();
        let proxy = Proxy::start(front, Limits::default()).unwrap();
        let backend = listening();
        let backend_addr = backend.local_addr().unwrap();
        proxy
            .authorize(vec![backend_addr], Instant::now() + Duration::from_secs(30))
            .unwrap();

        // A closed port makes connect fail, which is the only failure the probe can observe.
        drop(backend);
        let mut down = false;
        for _ in 0..60 {
            if proxy.stats().backends.iter().all(|b| !b.healthy) {
                down = true;
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        assert!(down, "a refused probe must mark the backend unhealthy");

        // The same address accepts again; the next rounds must bring it back.
        let revived = TcpListener::bind(backend_addr).unwrap();
        echo(revived);
        let mut recovered = false;
        for _ in 0..80 {
            if proxy.stats().backends.iter().any(|b| b.healthy) {
                recovered = true;
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        assert!(
            recovered,
            "the probe never re-marked a live backend healthy after one failure"
        );
        proxy.cancel();
    }

    #[test]
    fn connection_limit_rejects_without_forwarding() {
        let backend = listening();
        let backend_addr = backend.local_addr().unwrap();
        echo(backend);
        let front = listening();
        let front_addr = front.local_addr().unwrap();
        let limits = Limits {
            max_connections: 1,
            idle_timeout: Duration::from_secs(5),
            ..Limits::default()
        };
        let proxy = Proxy::start(front, limits).unwrap();
        proxy
            .authorize(vec![backend_addr], Instant::now() + Duration::from_secs(10))
            .unwrap();

        let mut first = connect(front_addr);
        first.write_all(b"a").unwrap();
        let mut reply = [0u8; 1];
        first.read_exact(&mut reply).unwrap();
        assert_eq!(reply[0], b'a');

        let mut second = connect(front_addr);
        second
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        second.write_all(b"a").ok();
        let mut reply = [0u8; 1];
        let result = second.read(&mut reply);
        assert!(matches!(result, Ok(0) | Err(_)));
        assert!(proxy.stats().rejected >= 1);
    }

    #[test]
    fn disable_closes_live_connection() {
        let backend = listening();
        let backend_addr = backend.local_addr().unwrap();
        echo(backend);
        let front = listening();
        let front_addr = front.local_addr().unwrap();
        let proxy = Proxy::start(front, Limits::default()).unwrap();
        proxy
            .authorize(vec![backend_addr], Instant::now() + Duration::from_secs(10))
            .unwrap();

        let mut client = connect(front_addr);
        client.write_all(b"a").unwrap();
        let mut reply = [0u8; 1];
        client.read_exact(&mut reply).unwrap();
        proxy.disable();
        thread::sleep(Duration::from_millis(100));
        let mut buffer = [0u8; 1];
        let result = client.read(&mut buffer);
        assert!(matches!(result, Ok(0) | Err(_)));
        eventually_idle(&proxy);
    }

    #[test]
    fn idle_timeout_closes_silent_connection() {
        let backend = listening();
        let backend_addr = backend.local_addr().unwrap();
        echo(backend);
        let front = listening();
        let front_addr = front.local_addr().unwrap();
        let limits = Limits {
            idle_timeout: Duration::from_millis(150),
            connect_timeout: Duration::from_millis(500),
            ..Limits::default()
        };
        let proxy = Proxy::start(front, limits).unwrap();
        proxy
            .authorize(vec![backend_addr], Instant::now() + Duration::from_secs(10))
            .unwrap();

        let mut client = connect(front_addr);
        client
            .set_read_timeout(Some(Duration::from_millis(800)))
            .unwrap();
        let mut buffer = [0u8; 1];
        let result = client.read(&mut buffer);
        assert!(matches!(result, Ok(0) | Err(_)));
        eventually_idle(&proxy);
    }

    #[test]
    fn expiry_closes_live_connection_and_clears_health() {
        let backend = listening();
        let backend_addr = backend.local_addr().unwrap();
        echo(backend);
        let front = listening();
        let front_addr = front.local_addr().unwrap();
        let proxy = Proxy::start(front, Limits::default()).unwrap();
        proxy
            .authorize(
                vec![backend_addr],
                Instant::now() + Duration::from_millis(500),
            )
            .unwrap();

        let mut client = connect(front_addr);
        client.write_all(b"a").unwrap();
        let mut reply = [0u8; 1];
        client.read_exact(&mut reply).unwrap();
        thread::sleep(Duration::from_millis(700));
        let mut buffer = [0u8; 1];
        let result = client.read(&mut buffer);
        assert!(matches!(result, Ok(0) | Err(_)));
        eventually_idle(&proxy);
        for _ in 0..20 {
            if proxy.stats().healthy_backends == 0 {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(proxy.stats().healthy_backends, 0);
    }

    #[test]
    fn fractional_low_rates_make_progress_and_waiting_credit_is_cancellable() {
        let rate = Arc::new(Rate::new(2, 1));
        let stop = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::new(AtomicBool::new(false));
        crate::runtime::handle()
            .block_on(rate.take(1, &stop, &cancelled))
            .unwrap();
        let (r, s, c) = (rate.clone(), stop.clone(), cancelled.clone());
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = thread::spawn(move || {
            let _ = tx.send(crate::runtime::handle().block_on(r.take(1, &s, &c)));
        });
        let result = rx.recv_timeout(Duration::from_secs(2));
        stop.store(true, Ordering::SeqCst);
        handle.join().unwrap();
        assert!(result.unwrap().is_ok());
        let rate = Arc::new(Rate::new(1, 1));
        let stop = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::new(AtomicBool::new(false));
        crate::runtime::handle()
            .block_on(rate.take(1, &stop, &cancelled))
            .unwrap();
        let (r, s, c) = (rate.clone(), stop.clone(), cancelled.clone());
        let (tx, rx) = std::sync::mpsc::channel();
        let h = thread::spawn(move || {
            let _ = tx.send(crate::runtime::handle().block_on(r.take(1, &s, &c)));
        });
        cancelled.store(true, Ordering::SeqCst);
        assert!(
            rx.recv_timeout(Duration::from_millis(500))
                .unwrap()
                .is_err()
        );
        h.join().unwrap();
    }
    #[test]
    fn renewed_same_gate_keeps_the_existing_connection_and_backend() {
        let backend = listening();
        let target = backend.local_addr().unwrap();
        echo(backend);
        let listener = listening();
        let addr = listener.local_addr().unwrap();
        let proxy = Proxy::start(listener, Limits::default()).unwrap();
        proxy
            .authorize(vec![target], Instant::now() + Duration::from_secs(2))
            .unwrap();
        let mut client = connect(addr);
        client.write_all(b"first").unwrap();
        let mut first = [0; 5];
        client.read_exact(&mut first).unwrap();
        assert_eq!(&first, b"first");
        proxy
            .renew(Instant::now() + Duration::from_secs(3))
            .unwrap();
        client.write_all(b"second").unwrap();
        let mut second = [0; 6];
        client.read_exact(&mut second).unwrap();
        assert_eq!(&second, b"second");
        assert_eq!(proxy.stats().backend_selections, 1);
        proxy.disable();
        assert!(
            proxy
                .renew(Instant::now() + Duration::from_secs(3))
                .is_err()
        );
    }
    #[test]
    #[ignore = "uses process-global quota exclusively; run alone with --test-threads=1"]
    fn process_connection_and_probe_quotas_are_shared_and_released() {
        let proxies: Vec<_> = (0..5)
            .map(|_| Proxy::start(listening(), Limits::default()).unwrap())
            .collect();
        let mut slots = Vec::new();
        for proxy in &proxies[..4] {
            for _ in 0..16 {
                slots.push(proxy.0.reserve().unwrap());
            }
            assert!(proxy.0.reserve().is_none());
        }
        assert_eq!(CONNECTIONS.load(Ordering::SeqCst), 64);
        assert!(proxies[4].0.reserve().is_none());
        drop(slots.pop());
        let replacement = proxies[4].0.reserve().unwrap();
        assert_eq!(CONNECTIONS.load(Ordering::SeqCst), 64);
        drop(replacement);
        drop(slots);
        assert_eq!(CONNECTIONS.load(Ordering::SeqCst), 0);
        let probes: Vec<_> = (0..4).map(|_| Permit::take(&PROBES, 4).unwrap()).collect();
        assert!(Permit::take(&PROBES, 4).is_none());
        drop(probes);
        assert_eq!(PROBES.load(Ordering::SeqCst), 0);
        assert!(
            Limits {
                max_connections: 17,
                ..Limits::default()
            }
            .validate()
            .is_err()
        );
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn invalid_owned_backend_scope_never_connects_on_the_host() {
        let backend = listening();
        let address = backend.local_addr().unwrap();
        backend.set_nonblocking(true).unwrap();
        let inner = Inner::new(
            Limits::default(),
            address,
            BackendScope::Owned {
                pid: std::process::id(),
                inode: 0,
            },
        );
        // Invalid owned context must fail before setns; this creates no namespace.
        let result =
            crate::runtime::handle().block_on(inner.connect(address, Duration::from_millis(100)));
        assert!(result.is_err());
        assert_eq!(backend.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_accept_keeps_only_connection_local_faults_and_full_budget() {
        let proxy = Proxy::start(listening(), Limits::default()).unwrap();
        let inner = &proxy.0;
        assert!(native_accept_fault(
            inner,
            &io::ErrorKind::Interrupted.into()
        ));
        assert!(native_accept_fault(
            inner,
            &io::ErrorKind::ConnectionAborted.into()
        ));
        assert!(native_accept_fault(
            inner,
            &io::ErrorKind::ConnectionReset.into()
        ));
        // A full connection budget pauses admission without dropping the listener.
        assert!(native_accept_fault(
            inner,
            &io::ErrorKind::WouldBlock.into()
        ));
        assert_eq!(inner.rejected.load(Ordering::Relaxed), 0);
        // A revoked permit or any other listener fault stops admission instead of retrying.
        for kind in [
            ErrorKind::PermissionDenied,
            ErrorKind::NotConnected,
            ErrorKind::InvalidInput,
        ] {
            assert!(!native_accept_fault(inner, &kind.into()), "{kind:?}");
        }
        assert_eq!(inner.rejected.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn end_std_clone_shares_the_flow_and_survives_half_close() {
        let pair = listening();
        let addr = pair.local_addr().unwrap();
        let mut client = connect(addr);
        let (server, _) = pair.accept().unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        server.set_nonblocking(true).unwrap();
        let mut reader = End::Std(server.try_clone().unwrap().into());
        let mut writer = End::Std(server.into());
        client.write_all(b"ping").unwrap();
        let mut buffer = [0u8; 4];
        // Every `Io` operation runs inside the shared runtime context, so this seam is driven
        // by readiness and never by a timeout.
        let read = crate::runtime::handle().block_on(async {
            assert!(reader.ready(false, READ_POLL).await.unwrap());
            let read = reader.read(&mut buffer).unwrap();
            writer.write_all(b"pong").unwrap();
            // A FIN on one direction keeps the reverse direction usable.
            writer.shutdown_write().unwrap();
            read
        });
        assert_eq!(read, 4);
        assert_eq!(&buffer, b"ping");
        let mut reply = [0u8; 4];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"pong");
        reader.close();
        assert!(matches!(client.read(&mut buffer), Ok(0) | Err(_)));
    }

    /// Test-only writer that records deliveries instead of forwarding to a backend.
    struct Counting {
        written: Vec<u8>,
        calls: usize,
        block_first: bool,
    }

    impl Write for Counting {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.block_first && self.calls == 1 {
                return Err(ErrorKind::WouldBlock.into());
            }
            self.written.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Writable for Counting {
        async fn writable(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn counted(block_first: bool) -> Counting {
        Counting {
            written: Vec::new(),
            calls: 0,
            block_first,
        }
    }

    #[test]
    fn a_delivered_write_can_finish_its_accounting_after_pause() {
        struct PauseOnDelivery<'a> {
            proxy: &'a Proxy,
            written: Vec<u8>,
            baseline: u64,
        }
        impl Write for PauseOnDelivery<'_> {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.written.extend(bytes);
                self.proxy.pause();
                self.baseline = self.proxy.stats().bytes;
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl Writable for PauseOnDelivery<'_> {
            async fn writable(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let proxy = Proxy::start(listening(), Limits::default()).unwrap();
        let mut writer = PauseOnDelivery {
            proxy: &proxy,
            written: Vec::new(),
            baseline: u64::MAX,
        };
        crate::runtime::handle()
            .block_on(write_chunk(
                &mut writer,
                &|| Ok(()),
                b"one",
                &proxy.0,
                &AtomicU64::new(proxy.0.now_ms()),
                &AtomicBool::new(false),
            ))
            .unwrap();
        assert_eq!(writer.written, b"one");
        assert_eq!(writer.baseline, 0);
        assert_eq!(proxy.stats().bytes, 3);
    }

    #[test]
    fn cached_chunk_is_dropped_when_the_source_is_revoked_after_the_credit_wait() {
        // Capacity is 10 bytes at 1000 B/s, so a drained bucket regrants in ~10ms.
        let proxy = Proxy::start(
            listening(),
            Limits {
                bytes_per_second: 1000,
                buffer_bytes: 10,
                ..Limits::default()
            },
        )
        .unwrap();
        let inner = &proxy.0;
        let stop = AtomicBool::new(false);
        for message in [
            "NATIVE_PERMIT_REVOKED",
            "NATIVE_PERMIT_EXPIRED",
            "NATIVE_DEVICE_DENIED",
        ] {
            // Drain the shared bucket: the chunk below can only be delivered after waiting.
            crate::runtime::handle()
                .block_on(inner.rate.take(inner.rate.capacity as usize, &stop, &stop))
                .unwrap();
            let before_wait = lock(&inner.rate.tokens).last;
            let checks = AtomicUsize::new(0);
            let mut writer = counted(false);
            let check = || -> io::Result<()> {
                // Only Rate::take advances this stamp; checking before it is a regression.
                assert!(lock(&inner.rate.tokens).last > before_wait);
                checks.fetch_add(1, Ordering::SeqCst);
                Err(io::Error::new(ErrorKind::PermissionDenied, message))
            };
            let result = crate::runtime::handle().block_on(write_chunk(
                &mut writer,
                &check,
                &[7u8; 10],
                inner,
                &AtomicU64::new(inner.now_ms()),
                &AtomicBool::new(false),
            ));
            assert_eq!(result.unwrap_err().kind(), ErrorKind::PermissionDenied);
            assert_eq!(checks.load(Ordering::SeqCst), 1);
            assert!(writer.written.is_empty(), "{message}");
            assert_eq!(writer.calls, 0, "{message}");
        }
    }

    #[test]
    fn source_revoked_after_backpressure_never_reaches_the_writer_again() {
        let proxy = Proxy::start(listening(), Limits::default()).unwrap();
        let inner = &proxy.0;
        let checks = AtomicUsize::new(0);
        let mut writer = counted(true);
        let check = || -> io::Result<()> {
            if checks.fetch_add(1, Ordering::SeqCst) == 0 {
                Ok(())
            } else {
                Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "NATIVE_PERMIT_REVOKED",
                ))
            }
        };
        let result = crate::runtime::handle().block_on(write_chunk(
            &mut writer,
            &check,
            b"payload",
            inner,
            &AtomicU64::new(inner.now_ms()),
            &AtomicBool::new(false),
        ));
        assert_eq!(result.unwrap_err().kind(), ErrorKind::PermissionDenied);
        // The first attempt saw WouldBlock; the retry is rechecked and never calls write.
        assert_eq!(writer.calls, 1);
        assert_eq!(checks.load(Ordering::SeqCst), 2);
        assert!(writer.written.is_empty());
    }

    #[test]
    fn stale_expiry_cannot_remove_a_renewed_gate() {
        let proxy = Proxy::start(listening(), Limits::default()).unwrap();
        proxy
            .authorize(
                vec!["127.0.0.1:23456".parse().unwrap()],
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
        let session = proxy.0.session().unwrap();
        let generation = session.generation;
        proxy
            .renew(Instant::now() + Duration::from_secs(3))
            .unwrap();
        // Simulate a delayed expiry job that selected this generation before renewal.
        proxy.0.expire(generation);
        assert!(proxy.0.usable(&session));
        *lock(&session.deadline) = Instant::now() - Duration::from_millis(1);
        proxy.0.expire(generation);
        assert!(proxy.0.session().is_none());
    }
    #[test]
    fn old_generation_cleanup_does_not_close_new_generation_sockets() {
        let proxy = Proxy::start(listening(), Limits::default()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        proxy
            .authorize(vec!["127.0.0.1:23456".parse().unwrap()], deadline)
            .unwrap();
        let old = proxy.0.session().unwrap().generation;
        proxy
            .authorize(vec!["127.0.0.1:23456".parse().unwrap()], deadline)
            .unwrap();
        let current = proxy.0.session().unwrap().generation;
        let pair = listening();
        let mut client = connect(pair.local_addr().unwrap());
        let (mut server, _) = pair.accept().unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        lock(&proxy.0.live).insert(
            123,
            Live {
                client: End::Std(server.try_clone().unwrap().into()),
                backend: None,
                generation: current,
                activity: Arc::new(AtomicU64::new(0)),
                cancelled: Arc::new(AtomicBool::new(false)),
            },
        );
        proxy.0.shutdown_live(Some(old));
        client.write_all(b"ok").unwrap();
        let mut reply = [0; 2];
        server.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"ok");
    }
    #[test]
    fn actual_tcp_source_is_filtered_before_backend_selection() {
        let backend = listening();
        let target = backend.local_addr().unwrap();
        echo(backend);
        let listener = listening();
        let front = listener.local_addr().unwrap();
        let limits = Limits {
            sources: vec![mesh_core::service::exposure::Source {
                ip: "127.0.0.2".parse().unwrap(),
                prefix: 32,
            }],
            ..Limits::default()
        };
        let proxy = Proxy::start(listener, limits).unwrap();
        proxy
            .authorize(vec![target], Instant::now() + Duration::from_secs(2))
            .unwrap();
        let mut denied = connect(front);
        let mut b = [0; 1];
        assert!(matches!(denied.read(&mut b), Ok(0) | Err(_)));
        assert_eq!(proxy.stats().backend_selections, 0);
        assert!(proxy.stats().rejected >= 1);
        proxy.cancel();
        assert!(
            proxy
                .authorize(vec![target], Instant::now() + Duration::from_secs(2))
                .is_err()
        );
    }
}
