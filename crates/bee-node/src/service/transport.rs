//! Opt-in TCP fallback. TCP tuples never create Mesh discovery or identity.
//!
//! 这里的三类事件（监听、附加成功、附加失败）都是观测：日志通道关闭只能丢掉这一行，
//! 不能再被当成握手或重试的失败。
use super::output::emit_best_effort;
use super::runtime::decode;
use crate::{Bucket, Node, permit::HostPermit, stream, tcp::SignalRole};
use bee_core::{Error, NodeId, Result, control::Payload, native::Protocol};
use bee_local_config::toml_config::ConfigValue;
use bee_wire::envelope::STREAM_MAX;
use serde_json::json;
use std::{
    collections::BTreeMap,
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::task::{JoinError, JoinHandle};

const WINDOW: u64 = 5_000;
const BACKOFF: u64 = 5_000;
const SIMULTANEOUS_WINDOW_SECS: u64 = WINDOW / 1_000;
const MAX_PENDING: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Dial {
    peer: NodeId,
    source: SocketAddr,
    endpoint: SocketAddr,
    simultaneous: Option<SimultaneousOpen>,
}
impl Dial {
    fn in_simultaneous_window(self, wall: u64) -> bool {
        self.simultaneous
            .is_some_and(|open| (open.at..open.end()).contains(&wall))
    }

    fn signal_role(self, local: NodeId) -> SignalRole {
        if self.simultaneous.is_none() || local < self.peer {
            SignalRole::Initiator
        } else {
            SignalRole::Responder
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SimultaneousOpen {
    at: u64,
    started: bool,
}
impl SimultaneousOpen {
    fn end(self) -> u64 {
        self.at + SIMULTANEOUS_WINDOW_SECS
    }
}

#[derive(Default, Debug)]
pub(super) struct Config {
    listen: Vec<SocketAddr>,
    dial: Vec<Dial>,
}
fn invalid() -> Error {
    Error::Invalid("SERVICE_TCP_CONFIG_OR_CONTEXT")
}
fn command_error() -> Error {
    Error::Invalid("BAD_SERVICE_CONFIG_OR_COMMAND")
}
fn keys(value: &ConfigValue, allowed: &[&str]) -> Result<()> {
    let object = value.as_object().ok_or_else(command_error)?;
    if object.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(command_error());
    }
    Ok(())
}
fn text<'a>(value: &'a ConfigValue, key: &str) -> Result<&'a str> {
    value
        .get(key)
        .and_then(ConfigValue::as_str)
        .ok_or_else(command_error)
}
fn address(value: &ConfigValue) -> Result<SocketAddr> {
    let address: SocketAddr = value
        .as_str()
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    if address.ip().is_unspecified() || address.ip().is_multicast() || address.port() == 0 {
        return Err(invalid());
    }
    Ok(address)
}
impl Config {
    pub(super) fn host_endpoints(&self) -> std::collections::BTreeSet<std::net::IpAddr> {
        self.listen
            .iter()
            .copied()
            .chain(
                self.dial
                    .iter()
                    .flat_map(|dial| [dial.source, dial.endpoint]),
            )
            .map(|address| address.ip())
            .collect()
    }

    /// Parses the optional TCP carrier declaration.
    ///
    /// Without a permit the carrier runs over ordinary OS streams, so the shape rules are the
    /// only thing this can check here; a permit-backed member still resolves every address
    /// through its own listeners and endpoints when the carrier opens.
    pub(super) fn parse(value: Option<&ConfigValue>, _native: bool) -> Result<Option<Self>> {
        let Some(value) = value else { return Ok(None) };
        keys(value, &["listen", "dial"])?;
        let listeners = value
            .get("listen")
            .and_then(ConfigValue::as_array)
            .ok_or_else(invalid)?;
        let dials = value
            .get("dial")
            .and_then(ConfigValue::as_array)
            .ok_or_else(invalid)?;
        if listeners.len() > 4 || dials.len() > 4 {
            return Err(invalid());
        }
        let mut config = Self::default();
        for listener in listeners {
            let listener = address(listener)?;
            if config.listen.contains(&listener) {
                return Err(invalid());
            }
            config.listen.push(listener);
        }
        for dial in dials {
            keys(
                dial,
                &["peer", "source", "endpoint", "simultaneous_open_at"],
            )?;
            let dial = Dial {
                peer: decode(text(dial, "peer")?)?,
                source: address(dial.get("source").ok_or_else(invalid)?)?,
                endpoint: address(dial.get("endpoint").ok_or_else(invalid)?)?,
                // Both operators configure the same UNIX second and each other's dedicated
                // source tuple. This is one static rendezvous, not a recurring retry schedule.
                simultaneous: dial
                    .get("simultaneous_open_at")
                    .map(|value| {
                        value
                            .as_u64()
                            .filter(|at| {
                                *at != 0 && at.checked_add(SIMULTANEOUS_WINDOW_SECS).is_some()
                            })
                            .map(|at| SimultaneousOpen { at, started: false })
                            .ok_or_else(invalid)
                    })
                    .transpose()?,
            };
            if dial.source.is_ipv6() != dial.endpoint.is_ipv6()
                || dial.source == dial.endpoint
                || config.dial.iter().any(|old| {
                    old.source == dial.source
                        || (old.peer == dial.peer
                            && old.simultaneous.is_some() == dial.simultaneous.is_some())
                })
                || config.listen.contains(&dial.source)
            {
                return Err(invalid());
            }
            config.dial.push(dial);
        }
        Ok(Some(config))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Mapping {
    socket: usize,
    logical: SocketAddr,
}

#[derive(Clone, Copy)]
enum Direction {
    Accepted,
    Connected,
}

struct Attachment {
    peer: NodeId,
    mapping: Mapping,
    direction: Direction,
    signal: SignalRole,
}

fn check_member(node: &Node, peer: NodeId, now: u64) -> Result<()> {
    node.trust.member(&peer)?;
    node.check_member_lease(peer, now, false)
}

// READY is independent of endpoint freshness: neither proof may be retired by a lookup hint.
fn protected(node: &Node, peer: NodeId, now: u64) -> bool {
    node.links(now).contains_key(&peer)
        || node
            .path_runtime
            .source_paths
            .iter()
            .copied()
            .chain(
                node.path_runtime
                    .paths
                    .labels
                    .bindings()
                    .map(|(_, binding)| binding.path),
            )
            .any(|path| {
                node.path_runtime.paths.phase(path) == Some(bee_path::Phase::Active)
                    && node.path_runtime.paths.contains_hop(path, peer)
            })
}
fn occupied(node: &Node, peer: NodeId) -> bool {
    node.transports.tcp.values().any(|edge| edge.peer == peer)
}

fn tcp_ready(node: &Node, peer: NodeId, now: u64) -> bool {
    node.transports
        .tcp
        .values()
        .any(|edge| edge.peer == peer && edge.ready && edge.until > now)
}

fn replaceable(node: &Node, peer: NodeId, now: u64) -> bool {
    !protected(node, peer, now) && !occupied(node, peer)
}

/// Select only an already configured UDP peer and a real socket on the TCP interface/family.
fn mapping(
    node: &Node,
    peer: NodeId,
    local: SocketAddr,
    direction: Direction,
    now: u64,
) -> Result<Mapping> {
    node.transport_policy().check_alive()?;
    check_member(node, peer, now)?;
    let interface = match &node.native_io.native {
        Some(permit) => {
            permit.core().check_identity(peer)?;
            let interface = match direction {
                Direction::Connected => {
                    permit.core().check_outbound_source(Protocol::Tcp, local)?
                }
                Direction::Accepted => permit.core().check_bind(Protocol::Tcp, local)?,
            };
            Some(interface)
        }
        // Without a permit the OS decided which device carries this stream; the policy still has
        // to admit the tuple before it can stand for a Mesh peer.
        None => {
            if !node
                .transport_policy()
                .check_endpoint(Protocol::Tcp, local)
                .is_ok()
            {
                return Err(invalid());
            }
            None
        }
    };
    let neighbor = node.transports.neighbors.get(&peer).ok_or_else(invalid)?;
    for (socket, udp) in node.transports.sockets.slots() {
        let udp_local = udp.local_addr()?;
        if udp_local.is_ipv6() != local.is_ipv6() {
            continue;
        }
        if let Some(interface) = interface
            && node
                .transport_policy()
                .check_bind(Protocol::Udp, udp_local)?
                != interface
        {
            continue;
        }
        for logical in &neighbor.configured {
            if logical.is_ipv6() == local.is_ipv6()
                && node
                    .transport_policy()
                    .check_peer(Protocol::Udp, peer, *logical)
                    .is_ok()
            {
                return Ok(Mapping {
                    socket,
                    logical: *logical,
                });
            }
        }
    }
    Err(invalid())
}

// Socket authority and the Mesh SIGNAL1 role are independent. UDP continues independently.
fn attach_candidate(
    node: &mut Node,
    peer: NodeId,
    mapping: Mapping,
    signal: SignalRole,
    wall: u64,
    now: u64,
    install: impl FnOnce(&mut Node) -> Result<()>,
) -> Result<()> {
    install(node)?;
    node.transports
        .tcp
        .get_mut(&(mapping.socket, mapping.logical))
        .expect("installed TCP carrier")
        .initial_signal_role = Some(signal);
    if matches!(signal, SignalRole::Initiator)
        && let Err(error) =
            node.begin_tcp_neighbor(peer, mapping.socket, mapping.logical, wall, now)
    {
        node.retire_tcp(
            peer,
            crate::Endpoint {
                socket: mapping.socket,
                address: mapping.logical,
                tcp: true,
            },
        );
        return Err(error);
    }
    Ok(())
}

/// Classify selected OS errors, not their syscall origin; TCP independently rechecks authority.
/// The same errno from non-network I/O can therefore open a window, but grants no capability.
fn fallback_errno(result: &Result<bee_core::PathId>) -> bool {
    matches!(
        result,
        Err(Error::Io(error))
            if matches!(
                error.raw_os_error(),
                Some(libc::EPERM)
                    | Some(libc::EACCES)
                    | Some(libc::ENETUNREACH)
                    | Some(libc::EHOSTUNREACH)
            )
    )
}

#[derive(Default)]
struct Attempt {
    udp_started: Option<u64>,
    next: u64,
}
impl Attempt {
    fn ready(&self, now: u64) -> bool {
        now >= self.next
            && self
                .udp_started
                .is_some_and(|at| now.saturating_sub(at) >= WINDOW)
    }
    fn observe_probe(&mut self, result: Result<bee_core::PathId>, now: u64) {
        let observed = result.is_ok()
            || fallback_errno(&result)
            || matches!(&result, Err(Error::Invalid("HOP_HANDSHAKE_BUSY")));
        if observed {
            self.udp_started = Some(now);
        } else {
            self.retry(now);
        }
    }
    fn retry(&mut self, now: u64) {
        self.udp_started = None;
        self.next = now.saturating_add(BACKOFF);
    }
}
/// One framed Mesh carrier, whichever transport authority opened it.
///
/// The two variants differ only in who owns the socket: a permit-backed carrier is revalidated by
/// the permit on every operation, while a direct one is an ordinary OS stream whose tuple the
/// Node's policy admitted before the attach. Framing, queues and accounting are shared.
enum Carrier {
    Native(stream::NativeTcpFrames),
    Direct(stream::TcpFrames),
}
impl Carrier {
    fn poll_ready(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        match self {
            Self::Native(frames) => frames.poll_ready(cx),
            Self::Direct(frames) => frames.poll_ready(cx),
        }
    }
    fn local_addr(&mut self) -> io::Result<SocketAddr> {
        match self {
            Self::Native(frames) => frames.local_addr(),
            Self::Direct(frames) => frames.local_addr(),
        }
    }
    fn peer_addr(&mut self) -> io::Result<SocketAddr> {
        match self {
            Self::Native(frames) => frames.peer_addr(),
            Self::Direct(frames) => frames.peer_addr(),
        }
    }
    /// One bounded frame batch; the carrier keeps its own framing and idle accounting.
    fn poll(&mut self, now: u64) -> io::Result<Vec<Vec<u8>>> {
        match self {
            Self::Native(frames) => frames.poll(now),
            Self::Direct(frames) => frames.poll(now),
        }
    }
}

struct Job {
    dial: Dial,
    mapping: Mapping,
    thread: JoinHandle<io::Result<Carrier>>,
    completed: Option<std::result::Result<io::Result<Carrier>, JoinError>>,
    // Direct jobs are abortable futures; a running Native worker checks this at its poll boundary.
    native_cancel: Option<Arc<AtomicBool>>,
    deadline: Option<Instant>,
    cancelled: bool,
}

impl Job {
    fn cancel(&mut self) {
        self.cancelled = true;
        if let Some(cancel) = &self.native_cancel {
            cancel.store(true, Ordering::Relaxed);
        }
        self.thread.abort();
    }
}
struct Pending {
    frames: Carrier,
    expires: u64,
}
pub(super) struct Transport {
    /// The Node's shared capability, when this member runs under one.
    permit: Option<HostPermit>,
    config: Config,
    listeners: Vec<Listener>,
    pending: Vec<Pending>,
    jobs: BTreeMap<NodeId, Job>,
    attempts: BTreeMap<NodeId, Attempt>,
    authenticating: BTreeMap<NodeId, u64>,
    budget: Bucket,
}

/// One accepted or bound TCP entry point, matching the carrier it will produce.
enum Listener {
    Native(stream::NativeTcpListener),
    Direct(stream::DirectTcpListener),
}
impl Listener {
    fn poll_ready(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        match self {
            Self::Native(listener) => listener.poll_ready(cx),
            Self::Direct(listener) => listener.poll_ready(cx),
        }
    }
    fn accept(&mut self, now: u64) -> io::Result<Carrier> {
        match self {
            Self::Native(listener) => listener.accept(now).map(Carrier::Native),
            Self::Direct(listener) => listener.accept(now).map(Carrier::Direct),
        }
    }
}

impl Transport {
    pub(super) fn open(node: &Node, config: Config) -> Result<Self> {
        // The Node's own capability is the sole authority; never reload or mint one here.
        node.transport_policy().check_alive()?;
        for local in &config.listen {
            node.transport_policy().check_bind(Protocol::Tcp, *local)?;
        }
        for dial in &config.dial {
            node.transport_policy()
                .check_endpoint(Protocol::Tcp, dial.source)?;
            node.transport_policy()
                .check_peer(Protocol::Tcp, dial.peer, dial.endpoint)?;
            mapping(node, dial.peer, dial.source, Direction::Connected, 0)?;
        }
        let permit = node.native_io.native.clone();
        let mut transport = Self {
            permit,
            config,
            listeners: Vec::new(),
            pending: Vec::new(),
            jobs: BTreeMap::new(),
            attempts: BTreeMap::new(),
            authenticating: BTreeMap::new(),
            budget: Bucket::new(8, 4),
        };
        for local in &transport.config.listen {
            let listener = match &transport.permit {
                Some(permit) => Listener::Native(stream::native_listener(permit, *local)?),
                None => Listener::Direct(stream::DirectTcpListener::bind(*local)?),
            };
            transport.listeners.push(listener);
            // 监听已建立：这是一条观测，不能因日志通道关闭而让传输启动失败。
            emit_best_effort(json!({"event":"tcp_listening","local":local}));
        }
        Ok(transport)
    }

    fn eligible(&self, node: &Node, peer: NodeId, now: u64) -> bool {
        replaceable(node, peer, now)
            && self
                .attempts
                .get(&peer)
                .is_some_and(|attempt| attempt.ready(now))
    }

    fn owns_simultaneous_window(config: &Config, peer: NodeId, wall: u64) -> bool {
        config
            .dial
            .iter()
            .any(|dial| dial.peer == peer && dial.in_simultaneous_window(wall))
    }

    /// Local timers run before accept or parsing any origin hint.
    fn detect(&mut self, node: &mut Node, wall: u64, now: u64) {
        let expired: Vec<_> = self
            .authenticating
            .iter()
            .filter_map(|(peer, expires)| {
                (tcp_ready(node, *peer, now)
                    || now >= *expires
                    || !occupied(node, *peer)
                    || check_member(node, *peer, now).is_err())
                .then_some(*peer)
            })
            .collect();
        for peer in expired {
            self.authenticating.remove(&peer);
            if tcp_ready(node, peer, now) {
                continue;
            }
            // Absolute, local handshake timeout; arbitrary CONTROL traffic cannot renew it.
            let failed: Vec<_> = node
                .transports
                .tcp
                .iter()
                .filter_map(|(&(socket, address), edge)| {
                    (edge.peer == peer && !edge.ready).then_some(crate::Endpoint {
                        socket,
                        address,
                        tcp: true,
                    })
                })
                .collect();
            for endpoint in failed {
                node.retire_tcp(peer, endpoint);
            }
            self.attempts.entry(peer).or_default().retry(now);
        }
        self.attempts
            .retain(|peer, _| node.transports.neighbors.contains_key(peer));
        let peers: Vec<_> = node.transports.neighbors.keys().copied().collect();
        for peer in peers {
            if protected(node, peer, now) {
                self.attempts.remove(&peer);
                continue;
            }
            if occupied(node, peer) || self.jobs.contains_key(&peer) {
                continue;
            }
            let attempt = self.attempts.entry(peer).or_default();
            if attempt.udp_started.is_some() || now < attempt.next {
                continue;
            }
            // Probe through a real configured UDP context, never one supplied by TCP config.
            let local = node
                .transports
                .sockets
                .iter()
                .filter_map(|socket| socket.local_addr().ok())
                .find_map(|udp_local| mapping_udp(node, peer, udp_local, now).ok());
            if let Some(mapping) = local {
                let probed =
                    node.begin_neighbor_on(peer, mapping.socket, mapping.logical, wall, now);
                // A silent peer and a refused probe look identical from the outside unless the
                // classification is stated, which is what made the fallback hard to debug.
                let classification = match &probed {
                    Ok(_) => "accepted".to_string(),
                    Err(Error::Invalid(code)) => format!("invalid:{code}"),
                    Err(Error::Rebind(_)) => "rebind".to_string(),
                    Err(Error::ControlState(_)) => "control".to_string(),
                    Err(Error::Transport(_)) => "transport".to_string(),
                    Err(Error::Rpc(failure)) => format!("{}:{}", failure.code(), failure.reason()),
                    Err(Error::Io(error)) => format!("io:{:?}", error.raw_os_error()),
                    Err(_) => "other".to_string(),
                };
                emit_best_effort(json!({
                    "event":"udp_probe",
                    "peer":super::runtime::hex(&peer),
                    "result":classification,
                }));
                attempt.observe_probe(probed, now);
            }
        }
    }

    fn attach(
        &mut self,
        node: &mut Node,
        attachment: Attachment,
        mut frames: Carrier,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let Attachment {
            peer,
            mapping: expected,
            direction,
            signal,
        } = attachment;
        if !self.eligible(node, peer, now) {
            return Err(invalid());
        }
        let local = frames.local_addr()?;
        let remote = frames.peer_addr()?;
        if let Carrier::Native(frames) = &mut frames {
            self.permit.as_ref().ok_or_else(invalid)?.check()?;
            frames.check_live()?;
            let expected_peer = matches!(direction, Direction::Connected).then_some(peer);
            if frames.expected_peer() != expected_peer {
                return Err(invalid());
            }
        }
        node.check_host_endpoint(local.ip())?;
        node.check_host_endpoint(remote.ip())?;
        let mapping = mapping(node, peer, local, direction, now)?;
        if expected != mapping {
            return Err(invalid());
        }
        attach_candidate(
            node,
            peer,
            mapping,
            signal,
            wall,
            now,
            |node| match frames {
                Carrier::Native(frames) => {
                    node.attach_native_tcp(peer, mapping.socket, mapping.logical, frames, wall, now)
                }
                Carrier::Direct(frames) => {
                    node.attach_direct_tcp(peer, mapping.socket, mapping.logical, frames, wall, now)
                }
            },
        )?;
        self.authenticating.insert(peer, now.saturating_add(WINDOW));
        // 附加已经成功。这一行只是观测：写不出去不能把它反成附加失败，也不能引发重试。
        emit_best_effort(json!({
            "event":"tcp_attached",
            "peer":super::runtime::hex(&peer),
            "local":local,
            "remote":remote,
            "udp_slot":mapping.socket,
            "logical":mapping.logical,
        }));
        Ok(())
    }

    pub(super) fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        use std::{future::Future, pin::Pin, task::Poll};
        let mut readiness = crate::runtime::Readiness::default();
        for job in self.jobs.values_mut() {
            if job.completed.is_none()
                && let Poll::Ready(result) = Pin::new(&mut job.thread).poll(cx)
            {
                job.completed = Some(result);
            }
            if job.completed.is_some() {
                readiness.add(Poll::Ready(Ok(())));
            }
        }
        if self.pending.len() < MAX_PENDING {
            for listener in &mut self.listeners {
                readiness.add(listener.poll_ready(cx));
            }
        }
        for candidate in &mut self.pending {
            readiness.add(candidate.frames.poll_ready(cx));
        }
        readiness.finish()
    }

    pub(super) fn tick(&mut self, node: &mut Node, wall: u64, now: u64) -> Result<()> {
        node.transport_policy().check_alive()?;
        self.detect(node, wall, now);
        // Removing expired static declarations prevents a wall-clock rollback from reopening one.
        self.config
            .dial
            .retain(|dial| dial.simultaneous.is_none_or(|open| wall < open.end()));
        for (&peer, job) in &mut self.jobs {
            if job.cancelled {
                continue;
            }
            if let Some(deadline) = job.deadline {
                let available = replaceable(node, peer, now);
                if !job.dial.in_simultaneous_window(wall)
                    || Instant::now() >= deadline
                    || !available
                    || check_member(node, peer, now).is_err()
                {
                    job.cancel();
                    if available {
                        self.attempts.entry(peer).or_default().retry(now);
                    }
                }
            } else if Self::owns_simultaneous_window(&self.config, peer, wall) {
                // Keep the UDP observation so the scheduled attempt can replace this dial.
                job.cancel();
            }
        }
        let completed: Vec<_> = self
            .jobs
            .iter()
            .filter_map(|(peer, job)| {
                (job.completed.is_some() || job.thread.is_finished()).then_some(*peer)
            })
            .collect();
        for peer in completed {
            let mut job = self.jobs.remove(&peer).expect("completed TCP job");
            if job.cancelled {
                continue;
            }
            let joined = job.completed.take().unwrap_or_else(|| {
                use std::future::Future;
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                match std::pin::Pin::new(&mut job.thread).poll(&mut cx) {
                    std::task::Poll::Ready(result) => result,
                    std::task::Poll::Pending => unreachable!("finished TCP task"),
                }
            });
            let dial_error = match &joined {
                Err(_) => Some("thread".to_string()),
                Ok(Err(io)) => Some(match io.raw_os_error() {
                    Some(errno) => format!("errno:{errno}"),
                    None => format!("msg:{}", io),
                }),
                Ok(Ok(_)) => None,
            };
            let result = joined.ok().and_then(std::result::Result::ok);
            let outcome: std::result::Result<(), String> = match result {
                None => Err(format!("dial:{}", dial_error.unwrap_or_default())),
                Some(mut frames) => {
                    let tuple_valid = frames.local_addr().ok() == Some(job.dial.source)
                        && frames.peer_addr().ok() == Some(job.dial.endpoint)
                        && node
                            .transport_policy()
                            .check_peer(Protocol::Tcp, peer, job.dial.endpoint)
                            .is_ok();
                    if !tuple_valid {
                        Err("tuple".into())
                    } else {
                        self.attach(
                            node,
                            Attachment {
                                peer,
                                mapping: job.mapping,
                                direction: Direction::Connected,
                                signal: job.dial.signal_role(node.id()),
                            },
                            frames,
                            wall,
                            now,
                        )
                        .map_err(|error| match error {
                            Error::Invalid(code) => format!("attach:{code}"),
                            Error::Rebind(_) => "attach:rebind".into(),
                            Error::ControlState(_) => "attach:control".into(),
                            Error::Transport(_) => "attach:transport".into(),
                            Error::Rpc(failure) => format!("attach:{}", failure.reason()),
                            Error::Io(io) => format!("attach:io:{:?}", io.raw_os_error()),
                            _ => "attach:other".into(),
                        })
                    }
                }
            };
            if let Err(reason) = outcome {
                emit_best_effort(json!({
                    "event":"tcp_attach_failed",
                    "peer":super::runtime::hex(&peer),
                    "reason":reason,
                }));
                self.attempts.entry(peer).or_default().retry(now);
            }
        }
        for index in 0..self.config.dial.len() {
            let dial = self.config.dial[index];
            if self.jobs.contains_key(&dial.peer) || !self.eligible(node, dial.peer, now) {
                continue;
            }
            let deadline = match dial.simultaneous {
                Some(open) if dial.in_simultaneous_window(wall) && !open.started => {
                    Some(Instant::now() + Duration::from_secs(open.end() - wall))
                }
                Some(_) => continue,
                None if Self::owns_simultaneous_window(&self.config, dial.peer, wall) => continue,
                None => None,
            };
            let Ok(mapping) = mapping(node, dial.peer, dial.source, Direction::Connected, now)
            else {
                continue;
            };
            node.transport_policy()
                .check_peer(Protocol::Tcp, dial.peer, dial.endpoint)?;
            node.check_host_endpoint(dial.source.ip())?;
            node.check_host_endpoint(dial.endpoint.ip())?;
            let runtime = crate::runtime::handle();
            let (thread, native_cancel) = if let Some(permit) = self.permit.clone() {
                let cancel = self
                    .config
                    .dial
                    .iter()
                    .any(|candidate| {
                        candidate.peer == dial.peer && candidate.simultaneous.is_some()
                    })
                    .then(|| Arc::new(AtomicBool::new(false)));
                let worker_cancel = cancel.clone();
                let thread = runtime.spawn_blocking(move || {
                    stream::native_client_until(
                        &permit,
                        dial.source,
                        dial.peer,
                        dial.endpoint,
                        now,
                        || {
                            worker_cancel
                                .as_ref()
                                .is_some_and(|flag| flag.load(Ordering::Relaxed))
                                || deadline.is_some_and(|until| Instant::now() >= until)
                        },
                    )
                    .map(Carrier::Native)
                });
                (thread, cancel)
            } else {
                (
                    runtime.spawn(async move {
                        let connect = stream::connect_direct(dial.source, dial.endpoint, now);
                        match deadline {
                            Some(until) if Instant::now() >= until => {
                                Err(io::ErrorKind::TimedOut.into())
                            }
                            Some(until) => tokio::time::timeout_at(until.into(), connect)
                                .await
                                .map_err(|_| io::ErrorKind::TimedOut)?,
                            None => connect.await,
                        }
                        .map(Carrier::Direct)
                    }),
                    None,
                )
            };
            if let Some(open) = &mut self.config.dial[index].simultaneous {
                open.started = true;
            }
            self.jobs.insert(
                dial.peer,
                Job {
                    dial,
                    mapping,
                    thread,
                    completed: None,
                    native_cancel,
                    deadline,
                    cancelled: false,
                },
            );
        }
        // Capacity-full accept is ordinary backpressure, not a shared-capability failure.
        let mut remaining = 4;
        for listener in &mut self.listeners {
            while remaining > 0 && self.pending.len() < MAX_PENDING {
                remaining -= 1;
                match listener.accept(now) {
                    Ok(frames) => {
                        // Empty polls cost no candidate credits; one accepted candidate is charged once.
                        if !self.budget.take(1, now) {
                            break;
                        }
                        self.pending.push(Pending {
                            frames,
                            expires: now.saturating_add(WINDOW),
                        });
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::ConnectionAborted
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::Interrupted
                        ) =>
                    {
                        continue;
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        }
        let pending = std::mem::take(&mut self.pending);
        for mut candidate in pending {
            if now >= candidate.expires {
                continue;
            }
            let Ok(mut frames) = candidate.frames.poll(now) else {
                continue;
            };
            if frames.is_empty() {
                self.pending.push(candidate);
                continue;
            }
            let Ok(peer) = hint(node, &frames[0]) else {
                continue;
            };
            if !self.eligible(node, peer, now)
                || Self::owns_simultaneous_window(&self.config, peer, wall)
            {
                continue;
            }
            let local = candidate.frames.local_addr()?;
            let Ok(mapping) = mapping(node, peer, local, Direction::Accepted, now) else {
                continue;
            };
            if self
                .attach(
                    node,
                    Attachment {
                        peer,
                        mapping,
                        direction: Direction::Accepted,
                        signal: SignalRole::Responder,
                    },
                    candidate.frames,
                    wall,
                    now,
                )
                .is_err()
            {
                continue;
            }
            // No Replay, Cookie, signature or watermark operation occurs before this original gate.
            for frame in &mut frames {
                let endpoint = crate::Endpoint {
                    socket: mapping.socket,
                    address: mapping.logical,
                    tcp: true,
                };
                let _ = node.datagram_at_from(
                    mapping.socket,
                    mapping.logical,
                    frame,
                    wall,
                    now,
                    (true, Some(endpoint.kind())),
                );
            }
        }
        Ok(())
    }

    pub(super) async fn close_async(&mut self) {
        let mut jobs = std::mem::take(&mut self.jobs);
        self.close();
        for job in jobs.values_mut() {
            job.cancel();
        }
        for (_, job) in jobs {
            if job.completed.is_none() {
                let _ = job.thread.await;
            }
        }
    }

    pub(super) fn close(&mut self) {
        if let Some(permit) = &self.permit {
            permit.close();
        }
        self.pending.clear();
        self.listeners.clear();
        for (_, mut job) in std::mem::take(&mut self.jobs) {
            job.cancel();
        }
        self.authenticating.clear();
        self.attempts.clear();
    }
}
impl Drop for Transport {
    fn drop(&mut self) {
        self.close();
    }
}

fn mapping_udp(node: &Node, peer: NodeId, local: SocketAddr, now: u64) -> Result<Mapping> {
    node.transport_policy().check_alive()?;
    node.trust.member(&peer)?;
    node.check_member_lease(peer, now, false)?;
    node.transport_policy().check_bind(Protocol::Udp, local)?;
    let socket = node
        .transports
        .sockets
        .iter()
        .position(|socket| socket.local_addr().ok() == Some(local))
        .ok_or_else(invalid)?;
    let logical = node
        .transports
        .neighbors
        .get(&peer)
        .ok_or_else(invalid)?
        .configured
        .iter()
        .find(|address| {
            address.is_ipv6() == local.is_ipv6()
                && node
                    .transport_policy()
                    .check_peer(Protocol::Udp, peer, **address)
                    .is_ok()
        })
        .copied()
        .ok_or_else(invalid)?;
    Ok(Mapping { socket, logical })
}

fn hint(node: &Node, frame: &[u8]) -> Result<NodeId> {
    let parsed = bee_wire::envelope::SignedFrame::decode(frame, STREAM_MAX)?;
    if parsed.network != &bee_core::SessionScope::Member(node.trust.network).bytes()
        || parsed.recipient != &node.id()
        || !matches!(
            Payload::decode(parsed.header.message_type, parsed.payload)?,
            Payload::Signal {
                step: 1,
                mode: bee_core::control::SessionMode::NeighborAuth,
                ..
            }
        )
    {
        return Err(invalid());
    }
    let peer = bee_core::identity::node_id(parsed.origin_public);
    node.trust.member(&peer)?;
    if !node.transports.neighbors.contains_key(&peer) {
        return Err(invalid());
    }
    Ok(peer)
}

#[cfg(test)]
mod tests {
    use super::ConfigValue as Value;
    use super::*;
    use crate::experiment::{WALL, setup_hop};
    use std::net::TcpListener;
    mod serde_json {
        pub use crate::__bee_config_json as json;
    }
    use self::serde_json::json;

    fn unlinked_pair() -> ([Node; 2], [NodeId; 2]) {
        let [mut a, mut b]: [Node; 2] = setup_hop(2, &[], false).unwrap().try_into().ok().unwrap();
        let ids = [a.id(), b.id()];
        a.add_peer(ids[1], b.addresses().unwrap()).unwrap();
        b.add_peer(ids[0], a.addresses().unwrap()).unwrap();
        ([a, b], ids)
    }

    fn loopback_port() -> TcpListener {
        TcpListener::bind("127.0.0.1:0").unwrap()
    }

    fn service_tcp_pair(simultaneous: bool) {
        let (mut nodes, ids) = unlinked_pair();
        let reserved = [loopback_port(), loopback_port()];
        let tuples: [SocketAddr; 2] = std::array::from_fn(|i| reserved[i].local_addr().unwrap());
        let dial = |i: usize| {
            let mut config = json!({"peer":super::super::runtime::hex(&ids[1 - i]),
                "source":tuples[i],"endpoint":tuples[1 - i]});
            if simultaneous {
                config["simultaneous_open_at"] = json!(WALL + 1);
            }
            config
        };
        let config = [
            json!({"listen":[],"dial":[dial(0)]}),
            if simultaneous {
                json!({"listen":[],"dial":[dial(1)]})
            } else {
                json!({"listen":[tuples[1]],"dial":[]})
            },
        ];
        drop(reserved);
        let mut transports: [Transport; 2] = std::array::from_fn(|i| {
            Transport::open(
                &nodes[i],
                Config::parse(Some(&config[i]), false).unwrap().unwrap(),
            )
            .unwrap()
        });

        // Observe a real successful UDP send, then do not deliver its packets to either Node.
        for (node, transport) in nodes.iter_mut().zip(&mut transports) {
            transport.tick(node, WALL, 0).unwrap();
            assert!(node.stats.udp_sent_frames > 0);
            node.transports.tcp_only = true;
            transport.tick(node, WALL + 1, WINDOW - 1).unwrap();
            assert!(transport.jobs.is_empty());
        }

        crate::runtime::handle().block_on(async {
            let start = Instant::now();
            let mut initiated = [false; 2];
            loop {
                let elapsed = start.elapsed();
                let wall = WALL + 1 + elapsed.as_secs();
                let now = WINDOW + elapsed.as_millis() as u64;
                for i in 0..2 {
                    transports[i].tick(&mut nodes[i], wall, now).unwrap();
                    initiated[i] |= nodes[i]
                        .session_engine
                        .handshakes
                        .values()
                        .any(|h| h.tcp && h.initiator);
                }
                for node in &mut nodes {
                    node.poll(wall, now).unwrap();
                }
                if (0..2).all(|i| tcp_ready(&nodes[i], ids[1 - i], now)) {
                    let initiator = if simultaneous && ids[1] < ids[0] {
                        1
                    } else {
                        0
                    };
                    assert!(initiated[initiator]);
                    assert!(!initiated[1 - initiator]);
                    assert_eq!(
                        nodes[0].neighbor_epoch(ids[1]),
                        nodes[1].neighbor_epoch(ids[0])
                    );
                    assert!(nodes.iter().any(|n| n.stats.cookie_retries_sent > 0));
                    for i in 0..2 {
                        let mut edges = nodes[i].transports.tcp.values();
                        let carrier = &edges.next().unwrap().carrier;
                        assert_eq!(carrier.local_addr().unwrap(), tuples[i]);
                        assert_eq!(carrier.peer_addr().unwrap(), tuples[1 - i]);
                        assert!(edges.next().is_none());
                    }
                    return;
                }
                assert!(elapsed < Duration::from_secs(3), "TCP never reached READY");
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });
    }

    #[test]
    fn direct_tcp_fallback_dials_from_configured_source_and_accepts_passively() {
        service_tcp_pair(false);
    }

    #[test]
    fn initiating_carrier_rejects_peer_signal1_before_sending_cookie() {
        let ([mut node, mut peer], ids) = unlinked_pair();
        let mapping = Mapping {
            socket: 0,
            logical: peer.addresses().unwrap()[0],
        };
        let (frames, _other) = stream::lab_pair(WINDOW).unwrap();
        attach_candidate(
            &mut node,
            ids[1],
            mapping,
            SignalRole::Initiator,
            WALL,
            WINDOW,
            |node| {
                node.attach_tcp(
                    ids[1],
                    mapping.socket,
                    mapping.logical,
                    frames,
                    WALL,
                    WINDOW,
                )
            },
        )
        .unwrap();

        // Capture a real, correctly addressed SIGNAL1 from the non-initiating member, then
        // present it on the TCP carrier to exercise the shared Cookie/Noise admission gate.
        let target = node.addresses().unwrap()[0];
        peer.begin_neighbor_on(ids[0], 0, target, WALL, WINDOW)
            .unwrap();
        let mut frame = [0; STREAM_MAX];
        let len = node.transports.sockets[0].recv_from(&mut frame).unwrap().0;
        let cookies = node.stats.cookie_retries_sent;
        assert!(matches!(
            node.datagram_at_from(
                mapping.socket,
                mapping.logical,
                &mut frame[..len],
                WALL,
                WINDOW,
                (true, Some(bee_core::transport::TransportKind::Tcp6)),
            ),
            Err(Error::Invalid("TCP_SIGNAL1_ROLE"))
        ));
        assert_eq!(node.stats.cookie_retries_sent, cookies);
    }

    #[test]
    fn unverified_responder_keeps_automatic_neighbor_initiation_on_udp() {
        let ([mut node, peer], ids) = unlinked_pair();
        let mapping = Mapping {
            socket: 0,
            logical: peer.addresses().unwrap()[0],
        };
        let (frames, _other) = stream::lab_pair(WINDOW).unwrap();
        attach_candidate(
            &mut node,
            ids[1],
            mapping,
            SignalRole::Responder,
            WALL,
            WINDOW,
            |node| {
                node.attach_tcp(
                    ids[1],
                    mapping.socket,
                    mapping.logical,
                    frames,
                    WALL,
                    WINDOW,
                )
            },
        )
        .unwrap();
        let before = node.stats.udp_sent_frames;
        node.begin_neighbor_at(ids[1], mapping.logical, WALL, WINDOW)
            .unwrap();
        assert_eq!(node.stats.udp_sent_frames, before + 1);
        assert_eq!(node.stats.tcp_sent_frames, 0);
    }

    // Neither port listens. Latency gives both sockets time to enter SYN-SENT before either
    // SYN arrives. Running this on undelayed loopback instead can produce an immediate RST.
    #[test]
    #[ignore = "requires netem delay of 100ms on loopback inside an isolated netns"]
    fn simultaneous_open_crosses_syns_and_authenticates_with_one_signal1_initiator() {
        service_tcp_pair(true);
    }

    #[test]
    fn completed_dial_rejects_a_wrong_source_and_discards_late_or_revoked_socket() {
        for (wrong_source, late, revoked) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            let ([mut node, remote_node], ids) = unlinked_pair();
            let peer = ids[1];
            let listener = loopback_port();
            let endpoint = listener.local_addr().unwrap();
            let reservation = loopback_port();
            let source = reservation.local_addr().unwrap();
            drop(reservation);
            let runtime = crate::runtime::handle();
            let frames = runtime
                .block_on(stream::connect_direct(source, endpoint, WINDOW))
                .unwrap();
            let (_accepted, observed_source) = listener.accept().unwrap();
            assert_eq!(observed_source, source);
            let dial = Dial {
                peer,
                source: if wrong_source {
                    SocketAddr::from(([127, 0, 0, 2], source.port()))
                } else {
                    source
                },
                endpoint,
                simultaneous: Some(SimultaneousOpen {
                    at: WALL,
                    started: true,
                }),
            };
            let mapping = Mapping {
                socket: 0,
                logical: remote_node.addresses().unwrap()[0],
            };
            let mut transport = Transport::open(
                &node,
                Config {
                    listen: Vec::new(),
                    dial: vec![dial],
                },
            )
            .unwrap();
            transport.attempts.entry(peer).or_default().udp_started = Some(0);
            transport.jobs.insert(
                peer,
                Job {
                    dial,
                    mapping,
                    thread: runtime.spawn(async { Err(io::ErrorKind::Interrupted.into()) }),
                    completed: Some(Ok(Ok(Carrier::Direct(frames)))),
                    native_cancel: None,
                    deadline: Some(Instant::now() + Duration::from_secs(5)),
                    cancelled: false,
                },
            );
            if revoked {
                node.trust.members.remove(&peer);
            }
            let wall = if late {
                WALL + SIMULTANEOUS_WINDOW_SECS
            } else {
                WALL
            };
            transport.tick(&mut node, wall, WINDOW).unwrap();
            assert!(!occupied(&node, peer));
            assert!(transport.jobs.is_empty());
            assert!(!transport.attempts[&peer].ready(WINDOW));
        }
    }

    #[test]
    fn scheduled_connect_wins_accept_races_and_normal_accept_resumes_after_expiry() {
        use std::{io::Write, net::TcpStream};
        let ([mut node, mut peer_node], ids) = unlinked_pair();
        let peer = ids[1];
        let local = node.addresses().unwrap()[0];
        let dedicated_remote = loopback_port();
        let reserved = [loopback_port(), loopback_port()];
        let listen = reserved[0].local_addr().unwrap();
        let source = reserved[1].local_addr().unwrap();
        drop(reserved);
        let dial = Dial {
            peer,
            source,
            endpoint: dedicated_remote.local_addr().unwrap(),
            simultaneous: Some(SimultaneousOpen {
                at: WALL,
                started: false,
            }),
        };
        let mut transport = Transport::open(
            &node,
            Config {
                listen: vec![listen],
                dial: vec![dial],
            },
        )
        .unwrap();
        transport.tick(&mut node, WALL - 1, 0).unwrap();
        peer_node
            .begin_neighbor_on(ids[0], 0, local, WALL - 1, 0)
            .unwrap();
        let mut frame = [0u8; STREAM_MAX];
        let len = node.transports.sockets[0].recv_from(&mut frame).unwrap().0;
        let connect_ordinary = || {
            let mut socket = TcpStream::connect_timeout(&listen, Duration::from_secs(1)).unwrap();
            socket.write_all(&(len as u16).to_be_bytes()).unwrap();
            socket.write_all(&frame[..len]).unwrap();
            socket
        };
        // The first ordinary carrier presents a real SIGNAL1 before the active job has completed.
        let _first = connect_ordinary();
        transport.tick(&mut node, WALL, WINDOW).unwrap();
        assert!(transport.pending.is_empty());
        assert!(!occupied(&node, peer));
        crate::runtime::handle().block_on(async {
            tokio::time::timeout(
                Duration::from_secs(1),
                std::future::poll_fn(|cx| transport.poll_ready(cx)),
            )
            .await
            .unwrap()
            .unwrap();
        });
        transport.tick(&mut node, WALL, WINDOW).unwrap();
        let (_dedicated_peer, actual_source) = dedicated_remote.accept().unwrap();
        assert_eq!(actual_source, source);
        assert_eq!(
            node.transports
                .tcp
                .values()
                .next()
                .unwrap()
                .carrier
                .local_addr()
                .unwrap(),
            source
        );

        // Once attached, even outside the static window a second carrier cannot replace it.
        let _duplicate = connect_ordinary();
        let end = WALL + SIMULTANEOUS_WINDOW_SECS;
        transport.tick(&mut node, end, WINDOW + 1).unwrap();
        assert_eq!(
            node.transports
                .tcp
                .values()
                .next()
                .unwrap()
                .carrier
                .local_addr()
                .unwrap(),
            source
        );
        transport.tick(&mut node, end, WINDOW * 2).unwrap();
        assert!(!occupied(&node, peer));

        // Failed NeighborAuth still requires the normal backoff and a fresh UDP window.
        let retry = WINDOW * 2 + BACKOFF;
        transport.tick(&mut node, end, retry).unwrap();
        let _ordinary = connect_ordinary();
        transport.tick(&mut node, end, retry + WINDOW).unwrap();
        assert_eq!(
            node.transports
                .tcp
                .values()
                .next()
                .unwrap()
                .carrier
                .local_addr()
                .unwrap(),
            listen
        );
        assert!(
            !node
                .session_engine
                .handshakes
                .values()
                .any(|h| h.tcp && h.initiator)
        );
    }

    #[test]
    fn config_is_opt_in_native_exact_and_bounded() {
        assert!(Config::parse(None, false).unwrap().is_none());
        let valid = json!({"listen":["192.0.2.1:49001"],"dial":[{
            "peer":"ab".repeat(32),"source":"192.0.2.1:49002","endpoint":"192.0.2.2:49001"}]});
        assert!(Config::parse(Some(&valid), true).is_ok());
        // The carrier shape is the same with or without a permit: the authority that admits the
        // tuple is the Node's policy, checked when the carrier opens.
        assert!(Config::parse(Some(&valid), false).is_ok());
        let mut scheduled = valid.clone();
        scheduled["dial"][0]["simultaneous_open_at"] = json!(WALL);
        scheduled["dial"][0]["source"] = json!("192.0.2.1:49003");
        scheduled["dial"]
            .as_array_mut()
            .unwrap()
            .push(valid["dial"][0].clone());
        assert!(Config::parse(Some(&scheduled), false).is_ok());
        for timestamp in [json!(0), json!(-1), json!(u64::MAX)] {
            scheduled["dial"][0]["simultaneous_open_at"] = timestamp;
            assert!(Config::parse(Some(&scheduled), false).is_err());
        }
        assert!(Config::parse(Some(&Value::Null), true).is_err());
        assert!(
            Config::parse(Some(&json!({"listen":["192.0.2.1:47818"],"dial":[]})), true).is_ok()
        );
        for listen in [json!(["0.0.0.0:49001"]), json!(["192.0.2.1:0"])] {
            assert!(Config::parse(Some(&json!({"listen":listen,"dial":[]})), true).is_err());
        }
        let duplicate = json!({"listen":["192.0.2.1:49001","192.0.2.1:49001"],"dial":[]});
        assert!(Config::parse(Some(&duplicate), true).is_err());
        let mut duplicate = valid.clone();
        duplicate["dial"]
            .as_array_mut()
            .unwrap()
            .push(valid["dial"][0].clone());
        assert!(Config::parse(Some(&duplicate), true).is_err());
        let too_many = json!({"listen":["192.0.2.1:49001", "192.0.2.1:49002",
            "192.0.2.1:49003", "192.0.2.1:49004", "192.0.2.1:49005"],"dial":[]});
        assert!(Config::parse(Some(&too_many), true).is_err());
        let mut wrong_family = valid.clone();
        wrong_family["dial"][0]["endpoint"] = json!("[2001:db8::2]:49001");
        assert!(Config::parse(Some(&wrong_family), true).is_err());
        let mut bad_peer = valid.clone();
        bad_peer["dial"][0]["peer"] = json!("AB".repeat(32));
        assert!(Config::parse(Some(&bad_peer), true).is_err());
        assert!(Config::parse(Some(&json!({"listen":[],"dial":[],"tls":true})), true).is_err());
    }
    #[test]
    fn retry_requires_a_fresh_udp_window_and_fixed_backoff() {
        let mut attempt = Attempt::default();
        assert!(!attempt.ready(100_000));
        attempt.udp_started = Some(100);
        assert!(!attempt.ready(5_099));
        assert!(attempt.ready(5_100));
        attempt.retry(5_100);
        assert!(!attempt.ready(100_000));
        assert_eq!(attempt.next, 10_100);
        attempt.udp_started = Some(10_100);
        assert!(!attempt.ready(15_099));
        assert!(attempt.ready(15_100));
    }
    #[test]
    fn existing_sdk_udp_handshake_starts_the_fallback_observation_window() {
        let mut attempt = Attempt::default();
        attempt.observe_probe(Err(Error::Invalid("HOP_HANDSHAKE_BUSY")), 100);
        assert!(!attempt.ready(5_099));
        assert!(attempt.ready(5_100));
        attempt.retry(5_100);
        attempt.observe_probe(Err(Error::Invalid("MEMBER_DENIED")), 10_100);
        assert!(!attempt.ready(100_000));
    }
    #[test]
    fn udp_kernel_policy_denial_starts_a_bounded_tcp_fallback_window() {
        for errno in [
            libc::EPERM,
            libc::EACCES,
            libc::ENETUNREACH,
            libc::EHOSTUNREACH,
        ] {
            let mut attempt = Attempt::default();
            attempt.observe_probe(Err(io::Error::from_raw_os_error(errno).into()), 100);
            assert!(!attempt.ready(100 + WINDOW - 1));
            assert!(
                attempt.ready(100 + WINDOW),
                "UDP errno {errno} starved TCP fallback"
            );
        }
    }

    /// A silent UDP black hole: `begin_neighbor_on` accepts the probe locally (the syscall
    /// succeeds) but no reply ever arrives. Accepting the send must not be treated as a validated
    /// path, otherwise the peer stays "in progress" forever and TCP is never tried.
    #[test]
    fn silent_udp_black_hole_still_reaches_the_bounded_tcp_fallback() {
        let mut attempt = Attempt::default();
        // The probe was handed to the OS successfully; that alone proves nothing.
        attempt.observe_probe(Ok(bee_core::random().unwrap()), 100);
        // The window opens, so a fallback becomes possible after the bound.
        assert!(
            attempt.ready(100 + WINDOW),
            "a successful UDP send alone must not block the TCP fallback forever"
        );
    }

    /// The scheduler must actually dial TCP when the UDP probe was accepted but nothing came back.
    /// This drives the real `detect`/`eligible` path with a silent peer, not just the timer.
    #[test]
    fn silent_udp_black_hole_makes_the_peer_eligible_for_tcp() {
        use crate::experiment::{WALL, setup_hop};
        let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
        let peer = nodes[1].id();
        let own = nodes[0].id();
        nodes[0].mark_down(peer, WALL, 0);
        nodes[1].mark_down(own, WALL, 0);
        crate::permit::tests::with_synthetic_native(&mut nodes[0], &[], |node| {
            let mut transport = Transport::open(node, Config::default()).unwrap();
            // The probe is accepted locally; the peer never answers (silent black hole).
            transport
                .attempts
                .entry(peer)
                .or_default()
                .observe_probe(Ok(bee_core::random().unwrap()), 0);
            // Before the bound nothing is eligible: no early switch to TCP.
            assert!(!transport.eligible(node, peer, WINDOW - 1));
            // After the bound the same peer becomes eligible, so the dial path can run.
            assert!(
                transport.eligible(node, peer, WINDOW),
                "a silent UDP black hole must eventually make the peer TCP-eligible"
            );
        });
    }

    #[test]
    fn non_kernel_failures_and_authority_closures_keep_the_retry_path() {
        // Wrapped kinds without an errno are not evidence of a policy-blocked interface.
        for error in [
            io::Error::from(io::ErrorKind::PermissionDenied),
            io::Error::from(io::ErrorKind::WouldBlock),
            io::Error::from(io::ErrorKind::Interrupted),
            io::Error::other("unclassified"),
            io::Error::from_raw_os_error(libc::EIO),
            io::Error::from_raw_os_error(libc::ENETDOWN),
        ] {
            let mut attempt = Attempt::default();
            attempt.observe_probe(Err(error.into()), 100);
            assert_eq!(attempt.udp_started, None);
            assert_eq!(attempt.next, 100 + BACKOFF);
            assert!(!attempt.ready(100_000));
        }
        // A closed capability or lease is authority, not a UDP transport failure.
        for error in [
            Error::Invalid("MEMBER_DENIED"),
            Error::Transport(bee_core::TransportError::PolicyClosed),
            Error::Transport(bee_core::TransportError::NativeRateLimited),
        ] {
            let mut attempt = Attempt::default();
            attempt.observe_probe(Err(error), 100);
            assert_eq!(attempt.udp_started, None);
            assert_eq!(attempt.next, 100 + BACKOFF);
            assert!(!attempt.ready(100_000));
        }
        // A denial opens the absolute window and never short-circuits it.
        let mut attempt = Attempt::default();
        attempt.observe_probe(Err(io::Error::from_raw_os_error(libc::EACCES).into()), 100);
        assert!(!attempt.ready(WINDOW));
        assert!(!attempt.ready(100 + WINDOW - 1));
        assert!(attempt.ready(100 + WINDOW));
        // A later unrelated failure retires the window and restores fixed backoff.
        attempt.observe_probe(Err(io::Error::from(io::ErrorKind::Interrupted).into()), 300);
        assert_eq!(attempt.udp_started, None);
        assert_eq!(attempt.next, 300 + BACKOFF);
        assert!(!attempt.ready(300 + BACKOFF));
        assert!(!attempt.ready(100_000));
    }

    #[test]
    fn completed_dial_sends_fresh_signal_and_passive_cookie_noise_on_tcp_only() {
        use crate::experiment::{WALL, pump, setup_hop};
        let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
        let ids = [nodes[0].id(), nodes[1].id()];
        let addresses = [
            nodes[0].addresses().unwrap()[0],
            nodes[1].addresses().unwrap()[0],
        ];
        nodes[0].mark_down(ids[1], WALL, 0);
        nodes[1].mark_down(ids[0], WALL, 0);
        assert!(nodes.iter().all(|node| node.links(0).is_empty()));
        let cookies_before: u64 = nodes
            .iter()
            .map(|node| node.stats.cookie_retries_sent)
            .sum();
        let old_udp = nodes[0].begin_neighbor(ids[1], WALL, 0).unwrap();
        for node in &mut nodes {
            node.transports.tcp_only = true;
        }
        // Drop the real Loopback UDP probe as the lab fault adapter, before TCP installation.
        nodes[1].transports.sockets[0]
            .recv_from(&mut [0; 2048])
            .unwrap();
        let udp_before: Vec<_> = nodes
            .iter()
            .map(|node| node.stats.udp_sent_frames)
            .collect();
        let mut attempt = Attempt::default();
        attempt.observe_probe(Err(Error::Invalid("HOP_HANDSHAKE_BUSY")), 0);
        assert!(attempt.ready(WINDOW));
        let (left, mut right) = stream::lab_pair(WINDOW).unwrap();
        let a = Mapping {
            socket: 0,
            logical: addresses[1],
        };
        let b = Mapping {
            socket: 0,
            logical: addresses[0],
        };
        // Only the guarded factory is adapted to Loopback; scheduler installation/startup is real.
        attach_candidate(
            &mut nodes[0],
            ids[1],
            a,
            SignalRole::Initiator,
            WALL,
            WINDOW,
            |node| node.attach_tcp(ids[1], a.socket, a.logical, left, WALL, WINDOW),
        )
        .unwrap();
        let mut initial = Vec::new();
        for _ in 0..30 {
            nodes[0].poll(WALL, WINDOW).unwrap();
            initial.extend(right.poll(WINDOW).unwrap());
            if !initial.is_empty() {
                break;
            }
        }
        assert!(
            !initial.is_empty(),
            "completed dial must send SIGNAL1 without an external begin_neighbor"
        );
        assert_eq!(hint(&nodes[1], &initial[0]).unwrap(), ids[0]);
        let signed = bee_wire::envelope::SignedFrame::decode(&initial[0], STREAM_MAX).unwrap();
        let Payload::Signal { id, step: 1, .. } =
            Payload::decode(signed.header.message_type, signed.payload).unwrap()
        else {
            panic!("expected new SIGNAL1");
        };
        assert_ne!(id, old_udp);
        attach_candidate(
            &mut nodes[1],
            ids[0],
            b,
            SignalRole::Responder,
            WALL,
            WINDOW,
            |node| node.attach_tcp(ids[0], b.socket, b.logical, right, WALL, WINDOW),
        )
        .unwrap();
        assert!(
            nodes[1].session_engine.handshakes.is_empty(),
            "passive attach must wait for the received SIGNAL1"
        );
        assert!(
            nodes[1]
                .begin_tcp_neighbor(ids[0], b.socket, b.logical, WALL, WINDOW)
                .is_err(),
            "an alternate starter cannot initiate on an unverified responder carrier"
        );
        for mut frame in initial {
            nodes[1]
                .datagram_at_from(
                    b.socket,
                    b.logical,
                    &mut frame,
                    WALL,
                    WINDOW,
                    (true, Some(bee_core::transport::TransportKind::Tcp6)),
                )
                .unwrap();
        }
        for _ in 0..60 {
            pump(&mut nodes, WINDOW).unwrap();
        }
        assert!(nodes[0].links(WINDOW).contains_key(&ids[1]));
        assert!(nodes[1].links(WINDOW).contains_key(&ids[0]));
        assert!(
            nodes
                .iter()
                .map(|node| node.stats.cookie_retries_sent)
                .sum::<u64>()
                > cookies_before
        );
        for (index, node) in nodes.iter().enumerate() {
            assert_eq!(node.stats.udp_sent_frames, udp_before[index]);
            assert!(node.stats.tcp_sent_frames > 0);
            let mut bytes = [0; 2048];
            assert_eq!(
                node.transports.sockets[0]
                    .recv_from(&mut bytes)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::WouldBlock,
                "all neighbor frames must use the TCP carrier"
            );
        }
    }
    #[test]
    fn authentication_start_failure_releases_the_attached_candidate() {
        let mut nodes = crate::experiment::setup_hop(2, &[(0, 1)], false).unwrap();
        let peer = nodes[1].id();
        let mapping = Mapping {
            socket: 0,
            logical: nodes[1].addresses().unwrap()[0],
        };
        let (frames, _server) = stream::lab_pair(0).unwrap();
        nodes[0].limits.handshakes = 0;
        let result = attach_candidate(
            &mut nodes[0],
            peer,
            mapping,
            SignalRole::Initiator,
            crate::experiment::WALL,
            0,
            |node| {
                node.attach_tcp(
                    peer,
                    mapping.socket,
                    mapping.logical,
                    frames,
                    crate::experiment::WALL,
                    0,
                )
            },
        );
        assert!(matches!(
            result,
            Err(Error::Invalid("SESSION_RESOURCE_LIMITED"))
        ));
        assert!(!occupied(&nodes[0], peer));
        assert!(
            protected(&nodes[0], peer, 0),
            "the failed TCP start must not withdraw UDP"
        );
    }
    #[test]
    fn healthy_links_and_ready_paths_are_not_replaceable_by_origin_hints() {
        use crate::experiment::{WALL, path, pump, session};
        let mut nodes = crate::experiment::setup_hop(2, &[(0, 1)], false).unwrap();
        let peer = nodes[1].id();
        nodes[0].begin_neighbor(peer, WALL, 0).unwrap();
        for _ in 0..30 {
            pump(&mut nodes, 0).unwrap();
        }
        assert!(nodes[0].links(0).contains_key(&peer));
        assert!(!replaceable(&nodes[0], peer, 0));
        session(&mut nodes, 0, 1, 0).unwrap();
        for _ in 0..30 {
            pump(&mut nodes, 0).unwrap();
        }
        let ready = path(&mut nodes, &[0, 1], 0).unwrap();
        for _ in 0..30 {
            pump(&mut nodes, 0).unwrap();
        }
        assert_eq!(
            nodes[0].path_runtime.paths.phase(ready),
            Some(bee_path::Phase::Active)
        );
        let neighbor = nodes[0].transports.neighbors.get_mut(&peer).unwrap();
        neighbor.validated.clear();
        assert!(nodes[0].links(0).is_empty());
        // A still-READY path is an independent veto until local path maintenance retires it.
        assert!(!replaceable(&nodes[0], peer, 0));
        assert_eq!(
            nodes[0].path_runtime.paths.phase(ready),
            Some(bee_path::Phase::Active)
        );
    }
    #[test]
    fn async_close_retires_shared_capability_and_waits_for_owned_jobs() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        let mut nodes = crate::experiment::setup_hop(1, &[], false).unwrap();
        crate::permit::tests::with_synthetic_native(&mut nodes[0], &[], |node| {
            let mut transport = Transport::open(node, Config::default()).unwrap();
            let permit = transport.permit.clone();
            let completed = Arc::new(AtomicBool::new(false));
            let flag = completed.clone();
            let (started, running) = std::sync::mpsc::sync_channel(1);
            let thread = crate::runtime::handle().spawn_blocking(move || {
                let _ = started.send(());
                while permit.as_ref().expect("permit slot").core().check().is_ok() {
                    std::thread::yield_now();
                }
                flag.store(true, Ordering::Release);
                Err(io::ErrorKind::Interrupted.into())
            });
            running
                .recv_timeout(std::time::Duration::from_secs(2))
                .unwrap();
            let peer = [9; 32];
            let source = "192.0.2.1:49001".parse().unwrap();
            let endpoint = "192.0.2.2:49001".parse().unwrap();
            transport.jobs.insert(
                peer,
                Job {
                    dial: Dial {
                        peer,
                        source,
                        endpoint,
                        simultaneous: None,
                    },
                    mapping: Mapping {
                        socket: 0,
                        logical: endpoint,
                    },
                    thread,
                    completed: None,
                    native_cancel: None,
                    deadline: None,
                    cancelled: false,
                },
            );
            crate::runtime::handle().block_on(transport.close_async());
            drop(transport);
            assert!(completed.load(Ordering::Acquire));
            assert!(node.native_io.native.as_ref().unwrap().check().is_err());
        });
    }
    #[test]
    fn unauthenticated_carrier_has_an_absolute_local_deadline() {
        let mut nodes = crate::experiment::setup_hop(2, &[(0, 1)], false).unwrap();
        let peer = nodes[1].id();
        let logical = nodes[1].addresses().unwrap()[0];
        let (client, _server) = stream::lab_pair(0).unwrap();
        nodes[0]
            .attach_tcp(peer, 0, logical, client, crate::experiment::WALL, 0)
            .unwrap();
        // The carrier is Lab-only; synthetic metadata exercises only local timer policy.
        crate::permit::tests::with_synthetic_native(&mut nodes[0], &[], |node| {
            let mut transport = Transport::open(node, Config::default()).unwrap();
            transport.authenticating.insert(peer, WINDOW);
            transport.detect(node, crate::experiment::WALL, WINDOW - 1);
            assert!(occupied(node, peer));
            assert_eq!(transport.authenticating.get(&peer), Some(&WINDOW));
            transport.detect(node, crate::experiment::WALL, WINDOW);
            assert!(!occupied(node, peer));
            assert!(transport.authenticating.is_empty());
            assert!(
                transport
                    .attempts
                    .get(&peer)
                    .is_none_or(|a| !a.ready(WINDOW))
            );
            assert!(
                protected(node, peer, WINDOW),
                "only the unverified TCP candidate expires"
            );
        });
    }
    #[test]
    fn an_existing_candidate_is_occupied_even_before_authentication() {
        let mut nodes = crate::experiment::setup_hop(2, &[(0, 1)], false).unwrap();
        let peer = nodes[1].id();
        let logical = nodes[1].addresses().unwrap()[0];
        let (client, _server) = stream::lab_pair(0).unwrap();
        nodes[0]
            .attach_tcp(peer, 0, logical, client, crate::experiment::WALL, 0)
            .unwrap();
        assert!(occupied(&nodes[0], peer));
        assert!(protected(&nodes[0], peer, 0));
        assert!(!tcp_ready(&nodes[0], peer, 0));
        nodes[0].mark_down(peer, crate::experiment::WALL, WINDOW);
        assert!(!occupied(&nodes[0], peer));
    }
}
