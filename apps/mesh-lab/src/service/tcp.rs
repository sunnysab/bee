//! Bounded raw TCP forwarding seam.
//!
//! This helper starts disabled. The caller opens the listener in the committed
//! owned namespace and supplies a fixed, already-authorized backend table via
//! [`Proxy::authorize`]. It deliberately does not authenticate Nodes or Guests,
//! does not map VIPs, and does not establish VIP ownership; those decisions stay
//! with the parent. Once active, one accepted TCP connection is pinned to one
//! backend and its bytes are forwarded unchanged. On Linux the same bounds also
//! front a permit-guarded native listener; only the accepted socket differs.

use std::{
    collections::HashMap,
    io::{self, ErrorKind, Read, Write},
    net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, LazyLock, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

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
const POLL: Duration = Duration::from_millis(20);
const MONITOR: Duration = Duration::from_millis(50);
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

    /// Consume from the one global bucket shared by every direction and flow.
    fn take(&self, amount: usize, stop: &AtomicBool, cancelled: &AtomicBool) -> io::Result<()> {
        let need = amount as u64;
        loop {
            if stop.load(Ordering::SeqCst) || cancelled.load(Ordering::SeqCst) {
                return Err(io::Error::new(ErrorKind::Interrupted, "proxy stopped"));
            }
            let now = Instant::now();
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
            drop(tokens);
            let nanos = (missing as u128 * 1_000_000_000 / self.bytes_per_second as u128).max(1);
            thread::sleep(Duration::from_nanos(nanos.min(20_000_000) as u64));
        }
    }
}

/// One side of a flow. A native end shares one guarded socket, so cloning it never
/// duplicates the descriptor and never mints a second permit or lease.
enum End {
    Std(TcpStream),
    #[cfg(target_os = "linux")]
    Native(Arc<Mutex<crate::native::tcp::GuardedTcp>>),
}

impl End {
    fn set_idle_poll(&self, idle: Duration) {
        if let Self::Std(stream) = self {
            tune(stream, idle);
        }
    }

    fn try_clone(&self) -> io::Result<Self> {
        Ok(match self {
            Self::Std(stream) => Self::Std(stream.try_clone()?),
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

    /// Re-verifies that the accepted source still holds its native capability and socket
    /// facts. A `Std` source carries no guard of its own, so delivery stays unconditional.
    fn check(&self) -> io::Result<()> {
        match self {
            Self::Std(_) => Ok(()),
            #[cfg(target_os = "linux")]
            Self::Native(socket) => lock(socket).check(),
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

struct Live {
    client: End,
    backend: Option<TcpStream>,
    generation: u64,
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
    connections: Mutex<Vec<JoinHandle<()>>>,
    acceptor: Mutex<Option<JoinHandle<()>>>,
    health: Mutex<Option<JoinHandle<()>>>,
    prober: Mutex<Option<JoinHandle<()>>>,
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
            connections: Mutex::new(Vec::new()),
            acceptor: Mutex::new(None),
            health: Mutex::new(None),
            prober: Mutex::new(None),
        })
    }

    fn connect(&self, addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
        match self.scope {
            BackendScope::Host => TcpStream::connect_timeout(&addr, timeout),
            // The backend and probe sockets are created only inside the verified owned
            // namespace; a failure closes this attempt without a host fallback.
            #[cfg(target_os = "linux")]
            BackendScope::Owned { pid, inode } => {
                crate::tun::in_owned_namespace(pid, inode, move || {
                    Ok(TcpStream::connect_timeout(&addr, timeout)?)
                })
                .map_err(|error| io::Error::other(error.to_string()))
            }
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
                !self.stop.load(Ordering::SeqCst) && Instant::now() < session.deadline()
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

    fn shutdown_live(&self, generation: Option<u64>) {
        let mut clients = Vec::new();
        let mut backends = Vec::new();
        for live in lock(&self.live).values() {
            if generation.is_some_and(|expected| expected != live.generation) {
                continue;
            }
            if let Ok(client) = live.client.try_clone() {
                clients.push(client);
            }
            if let Some(Ok(backend)) = live.backend.as_ref().map(|stream| stream.try_clone()) {
                backends.push(backend);
            }
        }
        for client in clients {
            client.close();
        }
        for backend in backends {
            backend.shutdown(Shutdown::Both).ok();
        }
    }

    fn reject(&self, id: u64, client: &End, backend: Option<&TcpStream>) {
        self.rejected.fetch_add(1, Ordering::Relaxed);
        client.close();
        if let Some(backend) = backend {
            backend.shutdown(Shutdown::Both).ok();
        }
        let _ = lock(&self.live).remove(&id);
    }

    fn reserve(self: &Arc<Self>) -> Option<Slot> {
        self.reap();
        if lock(&self.connections).len() >= self.limits.max_connections {
            return None;
        }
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

    fn reap(&self) {
        let mut connections = lock(&self.connections);
        let mut index = 0;
        while index < connections.len() {
            if connections[index].is_finished() {
                let handle = connections.swap_remove(index);
                handle.join().ok();
            } else {
                index += 1;
            }
        }
    }

    fn store_connection(&self, handle: JoinHandle<()>) {
        self.reap();
        lock(&self.connections).push(handle);
    }

    fn idle_expired(&self, last: u64) -> bool {
        let timeout = self.limits.idle_timeout.as_millis().min(u64::MAX as u128) as u64;
        self.now_ms().saturating_sub(last) >= timeout.max(1)
    }

    /// Probe at most four backends per round with a 1s round budget. Sequentially
    /// probing four dead backends therefore still finishes the round within 1s.
    fn probe_round(&self, session: &Arc<Session>) {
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
            if !self.usable(session) {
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
            match self.connect(backend.addr, budget) {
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
    }
    fn stop(&self) {
        self.cancel();
        if let Some(handle) = lock(&self.acceptor).take() {
            handle.join().ok();
        }
        if let Some(handle) = lock(&self.health).take() {
            handle.join().ok();
        }
        if let Some(handle) = lock(&self.prober).take() {
            handle.join().ok();
        }
        let handles = {
            let mut connections = lock(&self.connections);
            std::mem::take(&mut *connections)
        };
        for handle in handles {
            handle.join().ok();
        }
    }
}

/// One owned listener plus its bounded forwarding state. Dropping the proxy
/// stops new accepts, shuts down registered sockets, and joins this proxy's
/// threads.
pub struct Proxy(Arc<Inner>);

impl Proxy {
    /// Start a disabled proxy around a caller-opened listener. This never binds
    /// a public address and never probes a backend until authorization.
    pub fn start(listener: TcpListener, limits: Limits) -> io::Result<Self> {
        limits.validate()?;
        let listener_addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let inner = Inner::new(limits, listener_addr, BackendScope::Host);

        let accept_inner = inner.clone();
        let acceptor = thread::Builder::new()
            .name("m6-tcp-accept".into())
            .spawn(move || accept_loop(accept_inner, listener))?;
        *lock(&inner.acceptor) = Some(acceptor);

        start_monitors(inner)
    }

    /// Start a disabled proxy around a permit-guarded listener.
    ///
    /// The listener stays in this thread's namespace; only backend and health-probe
    /// sockets are created inside the verified namespace owned by `pid`/`inode`.
    /// A failed owned-namespace connect is never replaced by a host connection.
    #[cfg(target_os = "linux")]
    pub(crate) fn start_native(
        mut listener: crate::native::tcp::GuardedListener,
        limits: Limits,
        backend_pid: u32,
        backend_inode: u64,
    ) -> io::Result<Self> {
        limits.validate()?;
        let listener_addr = listener.local_addr()?;
        let inner = Inner::new(
            limits,
            listener_addr,
            BackendScope::Owned {
                pid: backend_pid,
                inode: backend_inode,
            },
        );

        let accept_inner = inner.clone();
        let acceptor = thread::Builder::new()
            .name("m6-tcp-accept".into())
            .spawn(move || accept_native_loop(accept_inner, listener))?;
        *lock(&inner.acceptor) = Some(acceptor);

        start_monitors(inner)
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
        // authorization. Workers still holding the old session see the generation
        // mismatch and tear themselves down.
        let old = lock(&self.0.gate).replace(session);
        if let Some(old) = old {
            self.0.shutdown_live(Some(old.generation));
        }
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
        Ok(())
    }

    /// Stop accepting new work and shut down every registered socket. A later
    /// [`Proxy::authorize`] may activate a fresh table.
    pub fn disable(&self) {
        self.0.deactivate();
    }

    /// Stops admission and wakes all sockets without waiting for joins. Drop completes reclamation.
    pub fn cancel(&self) {
        self.0.cancel();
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
        self.0.stop();
    }
}

fn start_monitors(inner: Arc<Inner>) -> io::Result<Proxy> {
    let health_inner = inner.clone();
    match thread::Builder::new()
        .name("m6-tcp-health".into())
        .spawn(move || health_loop(health_inner))
    {
        Ok(handle) => *lock(&inner.health) = Some(handle),
        Err(error) => {
            inner.stop();
            return Err(error);
        }
    }

    let probe_inner = inner.clone();
    match thread::Builder::new()
        .name("m6-tcp-probe".into())
        .spawn(move || probe_loop(probe_inner))
    {
        Ok(handle) => *lock(&inner.prober) = Some(handle),
        Err(error) => {
            inner.stop();
            return Err(error);
        }
    }
    Ok(Proxy(inner))
}

/// One admission decision shared by both frontends. The accepted socket stays owned
/// by the caller until a worker takes it.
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

fn accept_loop(inner: Arc<Inner>, listener: TcpListener) {
    while !inner.stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((client, address)) => {
                let Some((id, slot)) = admit(&inner, address.ip()) else {
                    client.shutdown(Shutdown::Both).ok();
                    continue;
                };
                client.set_nonblocking(false).ok();
                let worker_inner = inner.clone();
                match thread::Builder::new()
                    .name("m6-tcp-conn".into())
                    .spawn(move || serve(worker_inner, End::Std(client), id, slot))
                {
                    Ok(handle) => inner.store_connection(handle),
                    Err(_) => {
                        inner.rejected.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => thread::sleep(POLL),
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => thread::sleep(POLL),
        }
    }
}

/// Keep accepting only for connection-local faults and a full permit budget; a revoked
/// permit or any other listener fault stops admission instead of retrying forever.
#[cfg(target_os = "linux")]
fn native_accept_fault(inner: &Inner, error: &io::Error) -> bool {
    match error.kind() {
        ErrorKind::WouldBlock => {
            // A full connection budget pauses the loop without dropping the listener.
            thread::sleep(POLL);
            true
        }
        ErrorKind::Interrupted | ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset => true,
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
fn accept_native_loop(inner: Arc<Inner>, mut listener: crate::native::tcp::GuardedListener) {
    while !inner.stop.load(Ordering::SeqCst) {
        let mut stream = match listener.accept() {
            Ok(stream) => stream,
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
        let worker_inner = inner.clone();
        match thread::Builder::new()
            .name("m6-tcp-conn".into())
            .spawn(move || serve(worker_inner, client, id, slot))
        {
            Ok(handle) => inner.store_connection(handle),
            Err(_) => {
                inner.rejected.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

fn health_loop(inner: Arc<Inner>) {
    while !inner.stop.load(Ordering::SeqCst) {
        inner.expire_current();
        inner.reap();
        thread::sleep(MONITOR);
    }
}

fn probe_loop(inner: Arc<Inner>) {
    while !inner.stop.load(Ordering::SeqCst) {
        // Bind the clone before probing: the probe path re-locks the gate.
        let session = lock(&inner.gate).clone();
        if let Some(session) = session {
            inner.probe_round(&session);
        }
        thread::sleep(MONITOR);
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

fn serve(inner: Arc<Inner>, client: End, id: u64, _slot: Slot) {
    client.set_idle_poll(inner.limits.idle_timeout);
    let Some(session) = inner.session() else {
        inner.rejected.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let client_live = match client.try_clone() {
        Ok(end) => end,
        Err(_) => {
            inner.rejected.fetch_add(1, Ordering::Relaxed);
            return;
        }
    };
    let _ = lock(&inner.live).insert(
        id,
        Live {
            client: client_live,
            backend: None,
            generation: session.generation,
        },
    );
    if !inner.usable(&session) {
        inner.reject(id, &client, None);
        return;
    }

    let (backend, selected) = match connect_backend(&inner, &session) {
        Some(pair) => pair,
        None => {
            inner.reject(id, &client, None);
            return;
        }
    };
    tune(&backend, inner.limits.idle_timeout);
    if !inner.usable(&session) {
        inner.reject(id, &client, Some(&backend));
        return;
    }
    let backend_live = match backend.try_clone() {
        Ok(stream) => stream,
        Err(_) => {
            inner.reject(id, &client, Some(&backend));
            return;
        }
    };
    let registered = {
        let mut live = lock(&inner.live);
        if let Some(entry) = live.get_mut(&id) {
            entry.backend = Some(backend_live);
            true
        } else {
            false
        }
    };
    if !registered {
        inner.reject(id, &client, Some(&backend));
        return;
    }
    if !inner.usable(&session) {
        inner.reject(id, &client, Some(&backend));
        return;
    }

    let read = match client.try_clone() {
        Ok(end) => end,
        Err(_) => {
            inner.reject(id, &client, Some(&backend));
            return;
        }
    };
    let write = match client.try_clone() {
        Ok(end) => end,
        Err(_) => {
            inner.reject(id, &client, Some(&backend));
            return;
        }
    };
    let backend_read = match backend.try_clone() {
        Ok(stream) => stream,
        Err(_) => {
            inner.reject(id, &client, Some(&backend));
            return;
        }
    };
    let backend_write = match backend.try_clone() {
        Ok(stream) => stream,
        Err(_) => {
            inner.reject(id, &client, Some(&backend));
            return;
        }
    };

    let activity = Arc::new(AtomicU64::new(inner.now_ms()));
    let fatal = Arc::new(AtomicBool::new(false));
    let remaining = Arc::new(AtomicUsize::new(2));
    let mut pumps = Vec::with_capacity(2);

    let upstream_inner = inner.clone();
    let upstream_activity = activity.clone();
    let upstream_fatal = fatal.clone();
    let upstream_remaining = remaining.clone();
    match thread::Builder::new()
        .name("m6-tcp-up".into())
        .spawn(move || {
            pump(
                read,
                End::Std(backend_write),
                upstream_inner,
                upstream_activity,
                upstream_fatal,
                upstream_remaining,
            )
        }) {
        Ok(handle) => pumps.push(handle),
        Err(_) => {
            inner.reject(id, &client, Some(&backend));
            return;
        }
    }

    let downstream_inner = inner.clone();
    let downstream_activity = activity.clone();
    let downstream_fatal = fatal.clone();
    let downstream_remaining = remaining.clone();
    match thread::Builder::new()
        .name("m6-tcp-down".into())
        .spawn(move || {
            pump(
                End::Std(backend_read),
                write,
                downstream_inner,
                downstream_activity,
                downstream_fatal,
                downstream_remaining,
            )
        }) {
        Ok(handle) => pumps.push(handle),
        Err(_) => {
            fatal.store(true, Ordering::SeqCst);
            inner.reject(id, &client, Some(&backend));
            if let Some(handle) = pumps.pop() {
                handle.join().ok();
            }
            return;
        }
    }

    inner.active.fetch_add(1, Ordering::SeqCst);
    inner.selections.fetch_add(1, Ordering::SeqCst);
    selected.selected.fetch_add(1, Ordering::Relaxed);

    let mut washed = false;
    while remaining.load(Ordering::SeqCst) != 0 {
        let stale = fatal.load(Ordering::SeqCst)
            || !inner.usable(&session)
            || inner.idle_expired(activity.load(Ordering::Relaxed));
        if stale && !washed {
            fatal.store(true, Ordering::SeqCst);
            // Closes the shared native socket and releases its lease at once instead of
            // waiting for every pump clone to notice.
            client.close();
            backend.shutdown(Shutdown::Both).ok();
            washed = true;
        }
        thread::sleep(MONITOR);
    }
    for handle in pumps {
        handle.join().ok();
    }
    // Release the shared socket and its lease as soon as both directions finished.
    client.close();
    inner.active.fetch_sub(1, Ordering::SeqCst);
    let _ = lock(&inner.live).remove(&id);
}

fn connect_backend(
    inner: &Arc<Inner>,
    session: &Arc<Session>,
) -> Option<(TcpStream, Arc<Backend>)> {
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
        match inner.connect(backend.addr, timeout) {
            Ok(stream) => {
                if !inner.usable(session) {
                    stream.shutdown(Shutdown::Both).ok();
                    return None;
                }
                return Some((stream, backend.clone()));
            }
            Err(_) => backend.healthy.store(false, Ordering::Relaxed),
        }
    }
    None
}

struct Done(Arc<AtomicUsize>);

impl Drop for Done {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn pump(
    mut reader: End,
    mut writer: End,
    inner: Arc<Inner>,
    activity: Arc<AtomicU64>,
    fatal: Arc<AtomicBool>,
    remaining: Arc<AtomicUsize>,
) {
    let _done = Done(remaining);
    let mut buffer = vec![0u8; inner.limits.buffer_bytes];
    loop {
        if inner.stop.load(Ordering::SeqCst) {
            return;
        }
        match reader.read(&mut buffer) {
            Ok(0) => {
                // Preserve FIN half-close and keep the reverse direction alive.
                writer.shutdown_write().ok();
                return;
            }
            Ok(count) => {
                activity.store(inner.now_ms(), Ordering::SeqCst);
                // The source guard is the reader itself, so a revoked native capability
                // is rechecked before any cached byte reaches the backend.
                let source = || reader.check();
                if write_chunk(
                    &mut writer,
                    source,
                    &buffer[..count],
                    &inner,
                    &activity,
                    &fatal,
                )
                .is_err()
                {
                    fatal.store(true, Ordering::SeqCst);
                    reader.close();
                    writer.close();
                    return;
                }
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                // A guarded native socket only ever reports WouldBlock; wait outside any lock
                // and let the monitor enforce deadline, idle and cancellation.
                thread::sleep(Duration::from_millis(2));
            }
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
fn write_chunk<W: Write>(
    writer: &mut W,
    check_source: impl Fn() -> io::Result<()>,
    data: &[u8],
    inner: &Inner,
    activity: &AtomicU64,
    cancelled: &AtomicBool,
) -> io::Result<()> {
    // One global bucket covers both directions, so split a read chunk into
    // capacity-sized segments and only then track the exact written offset.
    let step = inner.rate.capacity.max(1) as usize;
    for segment in data.chunks(step) {
        inner.rate.take(segment.len(), &inner.stop, cancelled)?;
        let mut offset = 0;
        while offset < segment.len() {
            if inner.stop.load(Ordering::SeqCst) || cancelled.load(Ordering::SeqCst) {
                return Err(io::Error::new(ErrorKind::Interrupted, "proxy stopped"));
            }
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
                    thread::sleep(Duration::from_millis(2));
                }
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

fn tune(stream: &TcpStream, idle: Duration) {
    stream.set_nodelay(true).ok();
    let read = std::cmp::max(std::cmp::min(READ_POLL, idle), Duration::from_millis(1));
    let write = std::cmp::max(std::cmp::min(WRITE_POLL, idle), Duration::from_millis(1));
    stream.set_read_timeout(Some(read)).ok();
    stream.set_write_timeout(Some(write)).ok();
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

    /// A backend marked unhealthy by one failed probe must be re-probed and recover, otherwise a
    /// single transient failure permanently removes a live backend from service.
    #[test]
    fn healthy_backend_recovers_after_a_transient_failure() {
        let listener = listening();
        let backend_addr = listener.local_addr().unwrap();
        let echo_state = Arc::new(AtomicBool::new(true));
        let accept_state = echo_state.clone();
        let held = Arc::new(Mutex::new(Vec::new()));
        let server_held = held.clone();
        thread::spawn(move || {
            for incoming in listener.incoming() {
                let Ok(stream) = incoming else { break };
                if !accept_state.load(Ordering::SeqCst) {
                    // Close at once: a connect succeeds but no bytes flow, so the probe fails.
                    stream.shutdown(Shutdown::Both).ok();
                    drop(stream);
                    continue;
                }
                let mut guard = lock(&server_held);
                guard.push(stream);
            }
        });
        let front = listening();
        let proxy = Proxy::start(front, Limits::default()).unwrap();
        proxy
            .authorize(vec![backend_addr], Instant::now() + Duration::from_secs(20))
            .unwrap();
        assert_eq!(
            proxy.stats().backends.iter().filter(|b| b.healthy).count(),
            1,
            "starts healthy"
        );
        // Recovery is the property under test: flip the flag off and back on, then require the
        // probe to make the backend healthy again. A permanent mark would keep it at zero.
        echo_state.store(false, Ordering::SeqCst);
        thread::sleep(Duration::from_millis(800));
        echo_state.store(true, Ordering::SeqCst);
        let mut recovered = false;
        for _ in 0..60 {
            if proxy.stats().backends.iter().any(|b| b.healthy) {
                recovered = true;
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        assert!(
            recovered,
            "the probe never re-marked a live backend healthy"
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
        rate.take(1, &stop, &cancelled).unwrap();
        let (r, s, c) = (rate.clone(), stop.clone(), cancelled.clone());
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = thread::spawn(move || {
            let _ = tx.send(r.take(1, &s, &c));
        });
        let result = rx.recv_timeout(Duration::from_secs(2));
        stop.store(true, Ordering::SeqCst);
        handle.join().unwrap();
        assert!(result.unwrap().is_ok());
        let rate = Arc::new(Rate::new(1, 1));
        let stop = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::new(AtomicBool::new(false));
        rate.take(1, &stop, &cancelled).unwrap();
        let (r, s, c) = (rate.clone(), stop.clone(), cancelled.clone());
        let (tx, rx) = std::sync::mpsc::channel();
        let h = thread::spawn(move || {
            let _ = tx.send(r.take(1, &s, &c));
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
        assert!(inner.connect(address, Duration::from_millis(100)).is_err());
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
        let mut reader = End::Std(server.try_clone().unwrap());
        let mut writer = End::Std(server);
        client.write_all(b"ping").unwrap();
        let mut buffer = [0u8; 4];
        assert_eq!(reader.read(&mut buffer).unwrap(), 4);
        assert_eq!(&buffer, b"ping");
        writer.write_all(b"pong").unwrap();
        // A FIN on one direction keeps the reverse direction usable.
        writer.shutdown_write().unwrap();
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

    fn counted(block_first: bool) -> Counting {
        Counting {
            written: Vec::new(),
            calls: 0,
            block_first,
        }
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
            inner
                .rate
                .take(inner.rate.capacity as usize, &stop, &stop)
                .unwrap();
            let before_wait = lock(&inner.rate.tokens).last;
            let checks = AtomicUsize::new(0);
            let mut writer = counted(false);
            let result = write_chunk(
                &mut writer,
                || {
                    // Only Rate::take advances this stamp; checking before it is a regression.
                    assert!(lock(&inner.rate.tokens).last > before_wait);
                    checks.fetch_add(1, Ordering::SeqCst);
                    Err(io::Error::new(ErrorKind::PermissionDenied, message))
                },
                &[7u8; 10],
                inner,
                &AtomicU64::new(inner.now_ms()),
                &AtomicBool::new(false),
            );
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
        let result = write_chunk(
            &mut writer,
            || {
                if checks.fetch_add(1, Ordering::SeqCst) == 0 {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        "NATIVE_PERMIT_REVOKED",
                    ))
                }
            },
            b"payload",
            inner,
            &AtomicU64::new(inner.now_ms()),
            &AtomicBool::new(false),
        );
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
                client: End::Std(server.try_clone().unwrap()),
                backend: None,
                generation: current,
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
