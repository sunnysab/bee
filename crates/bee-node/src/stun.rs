//! Same-socket STUN Binding observation. A mapped address is a local fact: it is never
//! membership, reachability, PATH_READY or a destination, so nothing here touches Neighbors,
//! sessions, Labels, Counters or Core Candidates.
use super::{Bucket, Node};
use bee_core::RpcFailure;
use bee_core::{Error, Result, random, transport::is_unicast_target};
use bee_wire::{FrameKind, classify_with_stun, stun as wire_stun};
#[cfg(any(target_os = "linux", windows))]
use std::collections::BTreeSet;
use std::{collections::BTreeMap, net::SocketAddr};

/// Evidence from explicitly configured observers, grouped by one actual socket generation.
#[cfg(any(target_os = "linux", windows))]
#[derive(Clone, Debug, serde::Serialize)]
pub struct MappingSample {
    pub source: &'static str,
    pub observer: Option<bee_core::NodeId>,
    pub target: SocketAddr,
    pub external: SocketAddr,
    pub observed_at: u64,
    pub expires_at: u64,
}

#[cfg(any(target_os = "linux", windows))]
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

#[cfg(any(target_os = "linux", windows))]
impl Node {
    /// Never sends IO, learns a destination, or authorizes a peer.
    pub fn mapping_summaries(&mut self, now: u64) -> Vec<MappingSummary> {
        let stun = self.stun_observations(now);
        let reflection = self.bootstrap_observations(now);
        self.transports
            .sockets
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
/// One transaction lives for 5s, whether its first send or a retransmission is in flight.
const TRANSACTION_TTL_MS: u64 = 5_000;
const OBSERVATION_TTL_MS: u64 = 30_000;
/// Binding requests per second, with the same burst.
const REQUESTS: u64 = 8;
/// The first retransmission waits at least 500ms, then the RTO doubles.
const INITIAL_RTO_MS: u64 = 500;
/// A retransmission may never be scheduled past the transaction's own deadline.
const MAX_RTO_MS: u64 = TRANSACTION_TTL_MS;
/// Initial request plus three retransmissions; the next doubled RTO would outlive the TTL.
const TRANSACTION_ATTEMPTS: usize = 4;
/// Bounded id attempts only avoid reusing an outstanding transaction id.
const TRANSACTION_ID_ATTEMPTS: usize = 4;

/// Local observation exported by bee. It is not a member credential, a Neighbor, a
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

/// 调用方先按 socket、代次和有效期筛选；至少两个不同服务器 IP 看到同一地址。
pub(crate) fn consistent_mapping<'a>(
    observations: impl IntoIterator<Item = &'a StunObservation>,
) -> Option<SocketAddr> {
    let mut observations = observations.into_iter();
    let first = observations.next()?;
    let mut distinct = false;
    for other in observations {
        if other.external_addr != first.external_addr {
            return None;
        }
        distinct |= other.server.ip() != first.server.ip();
    }
    distinct.then_some(first.external_addr)
}

struct Transaction {
    local_addr: SocketAddr,
    started_at: u64,
    attempts: usize,
    retransmit_at: u64,
    expires_at: u64,
}
impl Transaction {
    /// The initial send is attempt one, so the next RTO is the first power of two above 500ms.
    fn schedule_retransmission(&mut self, now: u64) {
        if self.attempts >= TRANSACTION_ATTEMPTS {
            self.retransmit_at = self.expires_at;
            return;
        }
        let mut delay = INITIAL_RTO_MS;
        for _ in 1..self.attempts {
            delay = delay.saturating_mul(2);
        }
        self.retransmit_at = now
            .saturating_add(delay.min(MAX_RTO_MS))
            .min(self.expires_at);
    }
}

/// One outstanding transaction is keyed by the actual socket generation, server and transaction
/// id; a stale or replaced context can never be mistaken for this one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PendingKey {
    socket: u32,
    generation: u64,
    server: SocketAddr,
    transaction: [u8; wire_stun::TRANSACTION_LEN],
}

/// One outstanding transaction matched by its real `(socket, generation, local, server, txid)`.
struct Matched {
    key: PendingKey,
    local_addr: SocketAddr,
}

pub(crate) struct Collector {
    /// Monotonic watermark: a regressing clock never moves a deadline or an observation earlier.
    now: u64,
    requests: Bucket,
    pending: BTreeMap<PendingKey, Transaction>,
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

    /// 只采用与当前 socket 及其本地地址相符、仍有效的公网 IPv4 观察。
    pub(super) fn has_public_v4_mapping(
        &self,
        socket: usize,
        generation: u64,
        local: SocketAddr,
        now: u64,
    ) -> bool {
        self.observations.values().any(|fact| {
            fact.socket as usize == socket && fact.generation == generation && fact.local_addr == local
                && fact.expires_at > now.max(self.now)
                && matches!(fact.external_addr, SocketAddr::V4(addr) if bee_core::native::public_dht_target(addr))
        })
    }

    /// Expiry plus replaced socket addresses: an old local address makes its transaction and
    /// observation unusable, so neither stays as a hint about the previous binding.
    pub(super) fn sweep(&mut self, now: u64, locals: &[Option<(u64, SocketAddr)>]) {
        let now = self.clock(now);
        let live = |socket: u32, generation: u64, local: &SocketAddr| {
            locals.get(socket as usize).copied().flatten() == Some((generation, *local))
        };
        self.pending.retain(|key, pending| {
            pending.expires_at > now && live(key.socket, key.generation, &pending.local_addr)
        });
        self.observations.retain(|(socket, _), observation| {
            observation.expires_at > now
                && live(*socket, observation.generation, &observation.local_addr)
        });
    }

    pub(super) fn counts(&self) -> (usize, usize) {
        (self.pending.len(), self.observations.len())
    }

    /// A response may stop retransmission only for the one live tuple that owns it.
    fn matched(
        &self,
        socket: u32,
        generation: u64,
        local: SocketAddr,
        server: SocketAddr,
        now: u64,
    ) -> Option<Matched> {
        let now = now.max(self.now);
        self.pending.iter().find_map(|(key, pending)| {
            (key.socket == socket
                && key.generation == generation
                && key.server == server
                && pending.local_addr == local
                && pending.expires_at > now)
                .then_some(Matched {
                    key: *key,
                    local_addr: local,
                })
        })
    }

    /// Accepts one Binding success and records the untrusted mapping. Every failure leaves the
    /// pending transaction untouched, so a bad source, family, token or body cannot burn it.
    fn accept(
        &mut self,
        matched: Matched,
        bytes: &[u8],
        now: u64,
        native: Option<&bee_core::native::NativePermit>,
    ) -> Result<()> {
        if let Some(permit) = native {
            permit.check_bind(bee_core::native::Protocol::Udp, matched.local_addr)?;
            permit.check_endpoint(bee_core::native::Protocol::Udp, matched.key.server)?;
        }
        let now = self.clock(now);
        let Some(pending) = self.pending.get(&matched.key) else {
            return Err(Error::Invalid("STUN_UNSOLICITED_RESPONSE"));
        };
        if pending.local_addr != matched.local_addr || pending.expires_at <= now {
            return Err(Error::Invalid("STUN_UNSOLICITED_RESPONSE"));
        }
        let success = wire_stun::binding_response(bytes)?;
        if success.transaction != matched.key.transaction {
            return Err(Error::Invalid("STUN_TRANSACTION_MISMATCH"));
        }
        let external = success.address;
        if external.is_ipv6() != matched.local_addr.is_ipv6()
            // A mapped address is always an observation, never a destination: it only has to be a
            // shape a transport could carry, whatever the policy later decides about reaching it.
            || !is_unicast_target(external)
        {
            return Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                field: "STUN mapped address",
                reason: "not unicast or address family differs from the local socket",
            }));
        }
        // Capacity is checked before the pending is spent: a full table refuses instead of
        // dropping a legitimate observation or evicting a live one.
        let key = (matched.key.socket, matched.key.server);
        if !self.observations.contains_key(&key) && self.observations.len() >= MAX_OBSERVATIONS {
            return Err(Error::Transport(bee_core::TransportError::StunLimited));
        }
        let observed_at = now.max(pending.started_at);
        self.pending.remove(&matched.key);
        self.observations.insert(
            key,
            StunObservation {
                generation: matched.key.generation,
                socket: matched.key.socket,
                local_addr: matched.local_addr,
                server: matched.key.server,
                external_addr: external,
                observed_at,
                expires_at: observed_at.saturating_add(OBSERVATION_TTL_MS),
            },
        );
        Ok(())
    }
}

impl Node {
    /// 只从配置指定的已绑定套接字发起观测；事务的超时、重传和限流仍由 STUN 层管理。
    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn poll_stun_servers(
        &mut self,
        servers: &[(usize, SocketAddr)],
        next: &mut u64,
        now: u64,
    ) {
        if now < *next {
            return;
        }
        *next = now.saturating_add(20_000);
        for &(socket, server) in servers {
            if self.transports.udp_available(socket)
                && let Err(error) = self.begin_stun(socket, server, now)
            {
                self.record_drop(error);
            }
        }
    }

    /// Sends one Binding request from an already-bound socket. Only a successful 20-byte send
    /// publishes a transaction; a failure keeps no state. A later `stun_tick` repeats that exact
    /// request and transaction id until a response, expiry, cancellation or socket replacement
    /// ends it. `now` is monotonic milliseconds; a regressing clock never shortens a deadline.
    pub fn begin_stun(
        &mut self,
        socket: usize,
        server: SocketAddr,
        now: u64,
    ) -> Result<[u8; wire_stun::TRANSACTION_LEN]> {
        self.native_operation(|node| node.begin_stun_active(socket, server, now))
    }

    pub(crate) fn validate_stun_target(
        &self,
        socket: usize,
        server: SocketAddr,
    ) -> Result<SocketAddr> {
        if self.transports.tcp_only {
            return Err(Error::Invalid("UDP_BLOCKED"));
        }
        let local = self
            .transports
            .sockets
            .get(socket)
            .ok_or(Error::Invalid("NO_SOCKET"))?
            .local_addr()?;
        if server.port() == 0 || server.ip().is_unspecified() || server.ip().is_multicast() {
            return Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                field: "STUN server",
                reason: "address must be unicast with a nonzero port",
            }));
        }
        self.transport_policy()
            .check_endpoint(bee_core::native::Protocol::Udp, server)?;
        if server.is_ipv6() != local.is_ipv6() {
            return Err(Error::Path(bee_core::PathError::SocketFamilyMismatch));
        }
        Ok(local)
    }

    fn begin_stun_active(
        &mut self,
        socket: usize,
        server: SocketAddr,
        now: u64,
    ) -> Result<[u8; wire_stun::TRANSACTION_LEN]> {
        self.check_native()?;
        let local = self.validate_stun_target(socket, server)?;
        if !self.transports.udp_available(socket) {
            return Err(Error::Invalid("NO_SOCKET_FAMILY"));
        }
        // A STUN server needs no membership, but it also never becomes a Neighbor, a route or a
        // Core Candidate: only these two bounded local tables remember it.
        // Expired transactions and replaced local addresses are reaped before the lookups, so a
        // stale entry can neither block a new request nor count against the cap.
        let locals = self.local_addrs();
        self.stun.sweep(now, &locals);
        let key = (socket as u32, server);
        if self
            .stun
            .pending
            .keys()
            .any(|pending| pending.socket == key.0 && pending.server == key.1)
        {
            return Err(Error::Invalid("STUN_TRANSACTION_BUSY"));
        }
        // Refuse a probe that could never be recorded: capacity is re-checked under `&mut self`
        // when a reply arrives, so this is only an early, non-evicting answer.
        if self.stun.pending.len() >= MAX_PENDING
            || (!self.stun.observations.contains_key(&key)
                && self.stun.observations.len() >= MAX_OBSERVATIONS)
        {
            return Err(Error::Transport(bee_core::TransportError::StunLimited));
        }
        let now = self.stun.clock(now);
        if !self.stun.requests.take(1, now) {
            return Err(Error::Rpc(RpcFailure::StunRateLimited));
        }
        let mut transaction: [u8; wire_stun::TRANSACTION_LEN] = random()?;
        for _ in 1..TRANSACTION_ID_ATTEMPTS {
            if !self
                .stun
                .pending
                .keys()
                .any(|pending| pending.transaction == transaction)
            {
                break;
            }
            transaction = random()?;
        }
        // A colliding id never shadows the outstanding transaction it would duplicate.
        if self
            .stun
            .pending
            .keys()
            .any(|pending| pending.transaction == transaction)
        {
            return Err(Error::Invalid("STUN_TRANSACTION_ID_COLLISION"));
        }
        // The existing 20-byte output budget is charged, never the business DATA or Cookie
        // response counters: this request proves nothing about either.
        if !self.output.take(wire_stun::REQUEST_LEN, now) {
            return Err(Error::Transport(bee_core::TransportError::OutputLimited));
        }
        let request = wire_stun::binding_request(&transaction);
        let sent = self.send_udp_checked(socket, None, server, &request)?;
        if sent != request.len() {
            return Err(Error::Transport(bee_core::TransportError::PartialDatagram));
        }
        let mut pending = Transaction {
            local_addr: local,
            started_at: now,
            attempts: 1,
            retransmit_at: 0,
            expires_at: now.saturating_add(TRANSACTION_TTL_MS),
        };
        pending.schedule_retransmission(now);
        self.stun.pending.insert(
            PendingKey {
                socket: key.0,
                generation: self.transports.sockets[socket].generation(),
                server: key.1,
                transaction,
            },
            pending,
        );
        self.stats.stun_requests += 1;
        Ok(transaction)
    }

    /// Cancels one outstanding transaction without touching its observation, so a later response
    /// is unsolicited and no retransmission is sent. `NO_SOCKET` keeps the same index checks as
    /// `begin_stun` without proving that the socket ever had a transaction.
    pub fn cancel_stun(&mut self, socket: usize, server: SocketAddr) -> Result<()> {
        self.transports
            .sockets
            .get(socket)
            .ok_or(Error::Invalid("NO_SOCKET"))?;
        self.stun
            .pending
            .retain(|key, _| key.socket != socket as u32 || key.server != server);
        Ok(())
    }

    /// 撤销 STUN 目标只由 Linux 的服务连接路径（`service/connectivity`）调用。
    #[cfg(target_os = "linux")]
    pub(crate) fn withdraw_stun_target(&mut self, socket: usize, server: SocketAddr) {
        let _ = self.cancel_stun(socket, server);
        self.stun.observations.remove(&(socket as u32, server));
        #[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
        self.discovery_revoke_announcement();
    }

    /// Drives one bounded retransmission pass. Every successful send charges the same output and
    /// request buckets as the initial request; an unsuccessful send still consumes its scheduled
    /// attempt, so a broken socket cannot spin this forever.
    pub fn stun_tick(&mut self, now: u64) -> Result<()> {
        self.native_operation(|node| node.stun_tick_active(now))
    }

    pub(crate) fn stun_tick_active(&mut self, now: u64) -> Result<()> {
        self.check_native()?;
        let locals = self.local_addrs();
        self.stun.sweep(now, &locals);
        if self.transports.tcp_only {
            self.stun.pending.clear();
            return Ok(());
        }
        let now = self.stun.clock(now);
        let due: Vec<PendingKey> = self
            .stun
            .pending
            .iter()
            .filter(|(_, pending)| {
                pending.attempts < TRANSACTION_ATTEMPTS
                    && pending.retransmit_at <= now
                    && pending.retransmit_at < pending.expires_at
            })
            .map(|(key, _)| *key)
            .collect();
        let mut first_error = None;
        for key in due {
            // Rate and output credit are spent before the send, exactly like the initial request.
            // If either is exhausted the pending stays due and a later tick is the retry.
            if !self.stun.requests.can_take(1, now)
                || !self.output.can_take(wire_stun::REQUEST_LEN, now)
            {
                continue;
            }
            self.stun.requests.take(1, now);
            self.output.take(wire_stun::REQUEST_LEN, now);
            let request = wire_stun::binding_request(&key.transaction);
            let sent = self.send_udp_checked(key.socket as usize, None, key.server, &request);
            if let Some(pending) = self.stun.pending.get_mut(&key) {
                pending.attempts += 1;
                pending.schedule_retransmission(now);
            }
            match sent {
                Ok(sent) if sent == request.len() => self.stats.stun_requests += 1,
                Ok(_) => {
                    first_error
                        .get_or_insert(Error::Transport(bee_core::TransportError::PartialDatagram));
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Live observations only; each entry is filtered by the socket's current local address.
    pub fn stun_observations(&mut self, now: u64) -> Vec<StunObservation> {
        let locals = self.local_addrs();
        self.stun.sweep(now, &locals);
        self.stun.observations.values().copied().collect()
    }

    pub(crate) fn local_addrs(&self) -> Vec<Option<(u64, SocketAddr)>> {
        self.transports
            .sockets
            .iter()
            .enumerate()
            .map(|(index, socket)| {
                if !self.transports.udp_available(index) {
                    return None;
                }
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
        if !self
            .stun
            .pending
            .keys()
            .any(|pending| pending.socket == socket as u32 && pending.server == source)
        {
            return None;
        }
        let local = self.transports.sockets.get(socket)?.local_addr().ok()?;
        let matched = self.stun.matched(
            socket as u32,
            self.transports.sockets[socket].generation(),
            local,
            source,
            now,
        )?;
        if bytes.get(8..20) != Some(matched.key.transaction.as_slice())
            || classify_with_stun(bytes, Some(&matched.key.transaction)) != FrameKind::Stun
        {
            return None;
        }
        let native = {
            #[cfg(target_os = "linux")]
            {
                self.native_io.native.as_ref().map(|permit| permit.core())
            }
            #[cfg(not(target_os = "linux"))]
            {
                None
            }
        };
        let generation = matched.key.generation;
        Some(match self.stun.accept(matched, bytes, now, native) {
            Ok(()) => {
                self.stats.stun_replies += 1;
                if let Some(external) =
                    consistent_mapping(self.stun.observations.values().filter(|fact| {
                        fact.socket as usize == socket
                            && fact.generation == generation
                            && fact.local_addr == local
                            && fact.expires_at > self.stun.now
                    }))
                    && self.peering.observe_mapping(socket, external, now)
                {
                    self.transports
                        .peering_mtu
                        .retain(|key, _| key.endpoint.socket != socket);
                }
                Ok(())
            }
            Err(error) => {
                self.stats.stun_rejected += 1;
                Err(error)
            }
        })
    }
}
