//! Same-socket STUN Binding observation. A mapped address is a local fact: it is never
//! membership, reachability, PATH_READY or a destination, so nothing here touches Neighbors,
//! sessions, Labels, Counters or Core Candidates.
use super::{Bucket, Node};
use mesh_core::{Error, Result, random, transport::NetScope};
use mesh_wire::{FrameKind, classify_with_stun, stun as wire_stun};
#[cfg(target_os = "linux")]
use std::collections::BTreeSet;
use std::{collections::BTreeMap, net::SocketAddr};

/// Evidence from explicitly configured observers, grouped by one actual socket generation.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug, serde::Serialize)]
pub struct MappingSample {
    pub source: &'static str,
    pub observer: Option<mesh_core::NodeId>,
    pub target: SocketAddr,
    pub external: SocketAddr,
    pub observed_at: u64,
    pub expires_at: u64,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, serde::Serialize)]
pub struct MappingSummary {
    pub socket: usize,
    pub generation: u64,
    pub local: SocketAddr,
    pub state: &'static str,
    pub distinct_target_ips: usize,
    pub distinct_target_endpoints: usize,
    pub samples: Vec<MappingSample>,
}

#[cfg(target_os = "linux")]
impl Node {
    /// Never sends IO, learns a destination, or authorizes a peer.
    pub fn mapping_summaries(&mut self, now: u64) -> Vec<MappingSummary> {
        let stun = self.stun_observations(now);
        let reflection = self.bootstrap_observations(now);
        self.sockets
            .iter()
            .enumerate()
            .filter_map(|(socket, io)| {
                let local = io.local_addr().ok()?;
                let generation = io.generation();
                let mut samples: Vec<_> = stun
                    .iter()
                    .filter(|s| {
                        s.socket as usize == socket
                            && s.generation == generation
                            && s.local_addr == local
                    })
                    .map(|s| MappingSample {
                        source: "stun",
                        observer: None,
                        target: s.server,
                        external: s.external_addr,
                        observed_at: s.observed_at,
                        expires_at: s.expires_at,
                    })
                    .collect();
                samples.extend(
                    reflection
                        .iter()
                        .filter(|s| {
                            s.socket == socket
                                && s.generation == generation
                                && s.local_addr == local
                        })
                        .map(|s| MappingSample {
                            source: "bootstrap",
                            observer: Some(s.bootstrap),
                            target: s.server,
                            external: s.external_addr,
                            observed_at: s.observed_at,
                            expires_at: s.expires_at,
                        }),
                );
                let ips: BTreeSet<_> = samples.iter().map(|s| s.target.ip()).collect();
                let endpoints: BTreeSet<_> = samples.iter().map(|s| s.target).collect();
                let external: BTreeSet<_> = samples.iter().map(|s| s.external).collect();
                Some(MappingSummary {
                    socket,
                    generation,
                    local,
                    state: if ips.len() < 2 {
                        "insufficient_observations"
                    } else if external.len() == 1 {
                        "consistent_samples"
                    } else {
                        "target_dependent_samples"
                    },
                    distinct_target_ips: ips.len(),
                    distinct_target_endpoints: endpoints.len(),
                    samples,
                })
            })
            .collect()
    }
}

/// Both tables are bounded; a full table refuses instead of evicting a live entry.
const MAX_PENDING: usize = 8;
const MAX_OBSERVATIONS: usize = 8;
/// One transaction is never retransmitted, so its only job is to bound the wait.
const TRANSACTION_TTL_MS: u64 = 5_000;
const OBSERVATION_TTL_MS: u64 = 30_000;
/// Binding requests per second, with the same burst.
const REQUESTS: u64 = 8;
/// Bounded attempts only avoid reusing an outstanding transaction id.
const TRANSACTION_ATTEMPTS: usize = 4;

/// Local observation exported by mesh-lab. It is not a member credential, a Neighbor, a
/// PathState or a substitute for a Core Candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StunObservation {
    pub socket: u32,
    pub generation: u64,
    pub local_addr: SocketAddr,
    pub server: SocketAddr,
    pub external_addr: SocketAddr,
    pub observed_at: u64,
    pub expires_at: u64,
}

struct Transaction {
    generation: u64,
    id: [u8; wire_stun::TRANSACTION_LEN],
    local_addr: SocketAddr,
    started_at: u64,
    expires_at: u64,
}

/// One outstanding transaction matched by its real `(socket, local, server, transaction)` tuple.
struct Matched {
    generation: u64,
    socket: u32,
    local_addr: SocketAddr,
    server: SocketAddr,
    transaction: [u8; wire_stun::TRANSACTION_LEN],
}

pub(crate) struct Collector {
    /// Monotonic watermark: a regressing clock never moves a deadline or an observation earlier.
    now: u64,
    requests: Bucket,
    pending: BTreeMap<(u32, SocketAddr), Transaction>,
    observations: BTreeMap<(u32, SocketAddr), StunObservation>,
}
impl Collector {
    pub(crate) fn new() -> Self {
        Self {
            now: 0,
            requests: Bucket::new(REQUESTS, REQUESTS),
            pending: BTreeMap::new(),
            observations: BTreeMap::new(),
        }
    }

    /// Reads the clock without ever letting it run backwards.
    fn clock(&mut self, now: u64) -> u64 {
        self.now = self.now.max(now);
        self.now
    }

    /// Expiry plus replaced socket addresses: an old local address makes its transaction and
    /// observation unusable, so neither stays as a hint about the previous binding.
    pub(super) fn sweep(&mut self, now: u64, locals: &[Option<(u64, SocketAddr)>]) {
        let now = self.clock(now);
        let live = |socket: u32, generation: u64, local: &SocketAddr| {
            locals.get(socket as usize).copied().flatten() == Some((generation, *local))
        };
        self.pending.retain(|(socket, _), pending| {
            pending.expires_at > now && live(*socket, pending.generation, &pending.local_addr)
        });
        self.observations.retain(|(socket, _), observation| {
            observation.expires_at > now
                && live(*socket, observation.generation, &observation.local_addr)
        });
    }

    pub(super) fn counts(&self) -> (usize, usize) {
        (self.pending.len(), self.observations.len())
    }

    /// Only a live pending of this exact `(socket, local, server)` may claim an incoming frame.
    fn matched(
        &self,
        socket: u32,
        generation: u64,
        local: SocketAddr,
        server: SocketAddr,
        now: u64,
    ) -> Option<Matched> {
        let pending = self.pending.get(&(socket, server))?;
        if pending.generation != generation
            || pending.local_addr != local
            || pending.expires_at <= now.max(self.now)
        {
            return None;
        }
        Some(Matched {
            generation,
            socket,
            local_addr: local,
            server,
            transaction: pending.id,
        })
    }

    /// Accepts one Binding success and records the untrusted mapping. Every failure leaves the
    /// pending transaction untouched, so a bad source, family, token or body cannot burn it.
    fn accept(
        &mut self,
        matched: Matched,
        bytes: &[u8],
        now: u64,
        scope: NetScope,
        native: Option<&mesh_core::native::NativePermit>,
    ) -> Result<()> {
        if let Some(permit) = native {
            permit.check_bind(mesh_core::native::Protocol::Udp, matched.local_addr)?;
            permit.check_endpoint(mesh_core::native::Protocol::Udp, matched.server)?;
        }
        let now = self.clock(now);
        let key = (matched.socket, matched.server);
        let Some(pending) = self.pending.get(&key) else {
            return Err(Error::Invalid("STUN_UNSOLICITED_RESPONSE"));
        };
        if pending.generation != matched.generation
            || pending.id != matched.transaction
            || pending.local_addr != matched.local_addr
            || pending.expires_at <= now
        {
            return Err(Error::Invalid("STUN_UNSOLICITED_RESPONSE"));
        }
        let success = wire_stun::binding_response(bytes)?;
        if success.transaction != pending.id {
            return Err(Error::Invalid("STUN_TRANSACTION_MISMATCH"));
        }
        let external = success.address;
        if external.is_ipv6() != matched.local_addr.is_ipv6()
            || external.ip().is_unspecified()
            || external.ip().is_multicast()
            // Native mapped addresses remain untrusted observations, never destinations.
            || (native.is_none() && !scope.permits_address(external.ip()))
        {
            return Err(Error::Invalid("BAD_STUN_MAPPED_ADDRESS"));
        }
        // Capacity is checked before the pending is spent: a full table refuses instead of
        // dropping a legitimate observation or evicting a live one.
        if !self.observations.contains_key(&key) && self.observations.len() >= MAX_OBSERVATIONS {
            return Err(Error::Invalid("STUN_RESOURCE_LIMITED"));
        }
        let observed_at = now.max(pending.started_at);
        self.pending.remove(&key);
        self.observations.insert(
            key,
            StunObservation {
                generation: matched.generation,
                socket: matched.socket,
                local_addr: matched.local_addr,
                server: matched.server,
                external_addr: external,
                observed_at,
                expires_at: observed_at.saturating_add(OBSERVATION_TTL_MS),
            },
        );
        Ok(())
    }
}

impl Node {
    /// Sends one Binding request from an already-bound socket. Only a successful 20-byte send
    /// publishes a transaction; a failure keeps no state, and nothing is retried or scanned.
    /// `now` is monotonic milliseconds; a regressing clock never shortens an existing deadline.
    pub fn begin_stun(
        &mut self,
        socket: usize,
        server: SocketAddr,
        now: u64,
    ) -> Result<[u8; wire_stun::TRANSACTION_LEN]> {
        self.native_operation(|node| node.begin_stun_active(socket, server, now))
    }

    fn begin_stun_active(
        &mut self,
        socket: usize,
        server: SocketAddr,
        now: u64,
    ) -> Result<[u8; wire_stun::TRANSACTION_LEN]> {
        self.check_native()?;
        if self.tcp_only {
            return Err(Error::Invalid("UDP_BLOCKED"));
        }
        let local = self
            .sockets
            .get(socket)
            .ok_or(Error::Invalid("NO_SOCKET"))?
            .local_addr()?;
        if server.port() == 0
            || server.ip().is_unspecified()
            || server.ip().is_multicast()
            || {
                #[cfg(target_os = "linux")]
                if let Some(permit) = &self.native {
                    permit
                        .core()
                        .check_endpoint(mesh_core::native::Protocol::Udp, server)
                        .is_err()
                } else {
                    !self.scope.permits_address(server.ip())
                }
                #[cfg(not(target_os = "linux"))]
                {
                    !self.scope.permits_address(server.ip())
                }
            }
            || server.is_ipv6() != local.is_ipv6()
        {
            return Err(Error::Invalid("BAD_STUN_SERVER"));
        }
        // A STUN server needs no membership, but it also never becomes a Neighbor, a route or a
        // Core Candidate: only these two bounded local tables remember it.
        // Expired transactions and replaced local addresses are reaped before the lookups, so a
        // stale entry can neither block a new request nor count against the cap.
        let locals = self.local_addrs();
        self.stun.sweep(now, &locals);
        let key = (socket as u32, server);
        if self.stun.pending.contains_key(&key) {
            return Err(Error::Invalid("STUN_TRANSACTION_BUSY"));
        }
        // Refuse a probe that could never be recorded: capacity is re-checked under `&mut self`
        // when a reply arrives, so this is only an early, non-evicting answer.
        if self.stun.pending.len() >= MAX_PENDING
            || (!self.stun.observations.contains_key(&key)
                && self.stun.observations.len() >= MAX_OBSERVATIONS)
        {
            return Err(Error::Invalid("STUN_RESOURCE_LIMITED"));
        }
        let now = self.stun.clock(now);
        if !self.stun.requests.take(1, now) {
            return Err(Error::Invalid("STUN_RATE_LIMITED"));
        }
        let mut transaction: [u8; wire_stun::TRANSACTION_LEN] = random()?;
        for _ in 1..TRANSACTION_ATTEMPTS {
            if !self.stun.pending.values().any(|p| p.id == transaction) {
                break;
            }
            transaction = random()?;
        }
        // A colliding id never shadows the outstanding transaction it would duplicate.
        if self.stun.pending.values().any(|p| p.id == transaction) {
            return Err(Error::Invalid("STUN_TRANSACTION_ID_COLLISION"));
        }
        // The existing 20-byte output budget is charged, never the business DATA or Cookie
        // response counters: this request proves nothing about either.
        if !self.output.take(wire_stun::REQUEST_LEN, now) {
            return Err(Error::Invalid("OUTPUT_RESOURCE_LIMITED"));
        }
        let request = wire_stun::binding_request(&transaction);
        let sent = self.send_udp_checked(socket, None, server, &request)?;
        if sent != request.len() {
            return Err(Error::Invalid("PARTIAL_DATAGRAM"));
        }
        self.stun.pending.insert(
            key,
            Transaction {
                generation: self.sockets[socket].generation(),
                id: transaction,
                local_addr: local,
                started_at: now,
                expires_at: now.saturating_add(TRANSACTION_TTL_MS),
            },
        );
        self.stats.stun_requests += 1;
        Ok(transaction)
    }

    /// Live observations only; each entry is filtered by the socket's current local address.
    pub fn stun_observations(&mut self, now: u64) -> Vec<StunObservation> {
        let locals = self.local_addrs();
        self.stun.sweep(now, &locals);
        self.stun.observations.values().copied().collect()
    }

    pub(crate) fn local_addrs(&self) -> Vec<Option<(u64, SocketAddr)>> {
        self.sockets
            .iter()
            .map(|socket| {
                socket
                    .local_addr()
                    .ok()
                    .map(|local| (socket.generation(), local))
            })
            .collect()
    }

    /// Optional STUN dispatch for one already-admitted datagram. `None` means "not mine": the
    /// original Cookie/DATA/Control handling stays the only owner of every other frame.
    pub(crate) fn stun_at(
        &mut self,
        socket: usize,
        source: SocketAddr,
        bytes: &[u8],
        now: u64,
    ) -> Option<Result<()>> {
        // Cheapest gate first: only a reply from a server this socket is waiting on may cost a
        // `local_addr` read or reach the strict parser.
        if !self.stun.pending.contains_key(&(socket as u32, source)) {
            return None;
        }
        let local = self.sockets.get(socket)?.local_addr().ok()?;
        let matched = self.stun.matched(
            socket as u32,
            self.sockets[socket].generation(),
            local,
            source,
            now,
        )?;
        if classify_with_stun(bytes, Some(&matched.transaction)) != FrameKind::Stun {
            return None;
        }
        let scope = self.scope;
        let native = {
            #[cfg(target_os = "linux")]
            {
                self.native.as_ref().map(|permit| permit.core())
            }
            #[cfg(not(target_os = "linux"))]
            {
                None
            }
        };
        Some(match self.stun.accept(matched, bytes, now, scope, native) {
            Ok(()) => {
                self.stats.stun_replies += 1;
                Ok(())
            }
            Err(error) => {
                self.stats.stun_rejected += 1;
                Err(error)
            }
        })
    }
}
