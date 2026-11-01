//! Bounded, client-only mainline DHT discovery for one authorized lab fixture.
//!
//! This is a transport adapter, not a discovery policy. It owns one client-only DHT actor, allows
//! one active query at a time, and refuses every outbound target outside the fixture's address
//! scope, so a poisoned node table cannot turn this node into a prober of loopback or private UDP
//! services. Keys are handed in by the caller and are never logged; no peer, path or scheduling
//! state is kept here.
use mainline::{Dht, Id, RequestError};
use mesh_core::{Error, Result, transport::NetScope};
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::Duration;

/// Bootstrap nodes accepted per backend; the host resolves them before opening.
pub const MAX_BOOTSTRAP: usize = 8;
/// Accepted peers returned by one lookup; the host re-validates and re-bounds them.
pub const MAX_RESULTS: usize = 64;
/// Per-request UDP deadline handed to the DHT.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
/// Deadline of the close handshake; on expiry the owner is kept, never dropped.
///
/// The cleanup budget of the discovery worker is derived from this value, so it is one component
/// of that sum instead of a number repeated in another module.
pub(super) const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

#[cfg(test)]
type LookupPause = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);

#[cfg(test)]
pub(super) struct OpenPause {
    pub(super) entered: std::sync::mpsc::Sender<()>,
    pub(super) release: std::sync::mpsc::Receiver<()>,
    pub(super) local: std::sync::mpsc::Sender<SocketAddrV4>,
}

/// One client-only DHT actor, one active query and one lab address scope.
pub struct DhtBackend {
    state: Mutex<State>,
    /// Held for a whole lookup or announce; a second caller is refused, never queued.
    active: Mutex<()>,
    scope: NetScope,
    local: SocketAddrV4,
    #[cfg(test)]
    pub(super) lookup_pause: Mutex<Option<LookupPause>>,
    #[cfg(test)]
    lookup_observation: Mutex<Option<(usize, usize, usize, usize)>>,
}

/// Ownership of the actor thread: only the open state owns it.
enum State {
    Open(Dht),
    Closed,
}

impl DhtBackend {
    /// Open a client-only backend bound to `local`, seeded only by already resolved `bootstrap`.
    ///
    /// `scope` must be an authorized lab scope, so public and controlled-public operation stay
    /// refused and no public query or announcement can be enabled here. The local address and
    /// every bootstrap node must be inside the same scope, and at most [`MAX_BOOTSTRAP`] bootstrap
    /// nodes are accepted. Bootstrap addresses are used as given: this call never resolves names.
    ///
    /// Blocks while the actor thread starts and binds its UDP socket.
    pub fn open(local: Ipv4Addr, bootstrap: &[SocketAddrV4], scope: NetScope) -> Result<Self> {
        Self::open_guarded(
            local,
            bootstrap,
            scope,
            None,
            #[cfg(test)]
            None,
        )
    }

    pub(super) fn open_guarded(
        local: Ipv4Addr,
        bootstrap: &[SocketAddrV4],
        scope: NetScope,
        guard: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
        #[cfg(test)] pause: Option<OpenPause>,
    ) -> Result<Self> {
        scope.ensure_lab()?;
        if bootstrap.len() > MAX_BOOTSTRAP {
            return Err(Error::Invalid("DHT_BOOTSTRAP_LIMIT"));
        }
        if local.is_unspecified()
            || local.is_broadcast()
            || local.is_multicast()
            || !scope.permits_address(IpAddr::V4(local))
        {
            return Err(Error::Invalid("DHT_LOCAL_ADDRESS_NOT_PERMITTED"));
        }
        if bootstrap.iter().any(|address| !unicast(*address, scope)) {
            return Err(Error::Invalid("DHT_BOOTSTRAP_NOT_PERMITTED"));
        }
        // The filter is a plain fn pointer and cannot capture, so each lab scope gets one fixed
        // range. It runs before a request is sent or registered, which is what keeps a poisoned
        // node table from probing addresses this fixture never authorized.
        let filter: fn(SocketAddrV4) -> bool = match scope {
            NetScope::LoopbackLab => loopback_target,
            NetScope::ControlledPublic => public_target,
            _ => lab_target,
        };
        let mut builder = Dht::builder();
        builder
            .client_only()
            .bind_address(local)
            .bootstrap(bootstrap)
            .request_filter(filter)
            .request_timeout(REQUEST_TIMEOUT);
        if let Some(guard) = guard {
            builder.request_guard(guard);
        }
        #[cfg(test)]
        if let Some(pause) = &pause {
            let _ = pause.entered.send(());
            let _ = pause.release.recv_timeout(Duration::from_secs(10));
        }
        let client = builder
            .build()
            .map_err(|_| Error::Invalid("DHT_BUILD_FAILED"))?;
        let local = client.try_info().map_err(request_error)?.local_addr();
        #[cfg(test)]
        if let Some(pause) = pause {
            let _ = pause.local.send(local);
        }

        Ok(Self {
            state: Mutex::new(State::Open(client)),
            active: Mutex::new(()),
            scope,
            local,
            #[cfg(test)]
            lookup_pause: Mutex::new(None),
            #[cfg(test)]
            lookup_observation: Mutex::new(None),
        })
    }

    #[cfg(test)]
    pub(super) fn test_lookup_observation(&self) -> Option<(usize, usize, usize, usize)> {
        *lock(&self.lookup_observation)
    }

    /// The actual UDP socket address of the DHT actor.
    ///
    /// The mesh must listen on another port: an announce never borrows this one.
    pub fn local_addr(&self) -> SocketAddrV4 {
        self.local
    }

    /// Test-thread observation only: never runs a lookup or exposes the observed address.
    #[cfg(all(test, feature = "connectivity-mapping"))]
    pub(super) fn test_wan_observed(&self) -> Result<bool> {
        let state = match self.state.try_lock() {
            Ok(state) => state,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return Err(Error::Invalid("DHT_BUSY")),
        };
        match &*state {
            State::Open(client) => client
                .try_info()
                .map(|info| info.public_address().is_some())
                .map_err(request_error),
            State::Closed => Err(Error::Invalid("DHT_CLOSED")),
        }
    }

    /// Look up peers for one 20-byte discovery key.
    ///
    /// At most [`MAX_RESULTS`] endpoints are accepted, each unicast, non-zero port, inside the
    /// backend scope and de-duplicated. Refusals stay errors and are never an empty result: a
    /// busy, closed or cancelled query is reported as such, not as "no peers".
    ///
    /// Blocks the calling thread; run it on a blocking thread, never on the reactor. The query
    /// itself ends at the library's bounded deadline; a returned set may therefore be partial
    /// and does not prove that the complete DHT traversal finished.
    #[allow(deprecated)]
    pub fn lookup(&self, key: [u8; 20]) -> Result<Vec<SocketAddrV4>> {
        let _active = self.enter()?;
        #[cfg(test)]
        {
            *lock(&self.lookup_observation) = None;
        }
        let client = self.client()?;
        let (peers, status) = client.try_get_peers(Id::from(key)).map_err(request_error)?;
        #[cfg(test)]
        if let Some((entered, release)) = lock(&self.lookup_pause).take() {
            let _ = entered.send(());
            let _ = release.recv_timeout(Duration::from_secs(15));
        }

        let mut found = Vec::new();
        #[cfg(test)]
        let (mut raw, mut zero, mut private) = (0usize, 0usize, 0usize);
        // The two blocking halves are timed apart: a stream that never ends is a different defect
        // from a status that never arrives.
        super::discovery::timed("dht.lookup.peers_stream", || {
            for batch in peers {
                for peer in batch {
                    #[cfg(test)]
                    {
                        raw = raw.saturating_add(1);
                        zero = zero.saturating_add(usize::from(peer.port() == 0));
                        private = private.saturating_add(usize::from(peer.ip().is_private()));
                    }
                    if found.len() < MAX_RESULTS
                        && unicast(peer, self.scope)
                        && !found.contains(&peer)
                    {
                        found.push(peer);
                    }
                }
            }
        });
        super::discovery::timed("dht.lookup.status", || status.recv()).map_err(request_error)?;
        #[cfg(test)]
        {
            *lock(&self.lookup_observation) = Some((raw, zero, private, found.len()));
        }

        Ok(found)
    }

    /// Announce one already validated external mesh endpoint under `key`.
    ///
    /// `external` is the full mesh tuple, so it carries the expected WAN: it must match the
    /// address observed from completed DHT responses, it must be inside the fixture scope, and its port must
    /// neither be zero nor be the DHT socket's own port. Nothing here invents a mesh port, and an
    /// unknown or unconfirmed WAN is refused instead of being assumed.
    ///
    /// Blocks the calling thread until the library ends the announce query; run it on a blocking
    /// thread, never on the reactor.
    pub fn announce(&self, key: [u8; 20], external: SocketAddrV4) -> Result<()> {
        self.announce_guarded(key, external, None)
    }

    /// The optional fence covers actor registration, token wait and every PUT send attempt.
    pub(super) fn announce_guarded(
        &self,
        key: [u8; 20],
        external: SocketAddrV4,
        guard: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    ) -> Result<()> {
        let _active = self.enter()?;
        let client = self.client()?;
        let info = client.try_info().map_err(request_error)?;
        verify_announce(
            info.public_address(),
            external,
            self.local.port(),
            self.scope,
        )?;
        client
            .try_announce_peer_guarded(Id::from(key), Some(external.port()), guard)
            .map_err(request_error)?;

        Ok(())
    }

    /// Cancel the in-flight query for `key`.
    ///
    /// Returns once the actor dropped the query and ended its waiters, so a cancelled lookup
    /// reports a cancellation instead of a peerless result. A closed backend has no query left
    /// to cancel and says so.
    pub fn cancel(&self, key: [u8; 20]) -> Result<()> {
        match &*lock(&self.state) {
            State::Open(client) => client.cancel(Id::from(key)).map_err(request_error),
            State::Closed => Err(Error::Invalid("DHT_CLOSED")),
        }
    }

    /// Ask the actor thread to stop without waiting for it.
    ///
    /// Never blocks the caller: a busy state table (`DHT_BUSY`) or a short critical section is
    /// reported instead, so a Node that holds only a shared pointer can interrupt a lookup that is
    /// already running on another thread. The owner of this backend still confirms the close on
    /// its own thread; nothing is joined here.
    pub fn request_stop(&self) -> Result<()> {
        let guard = match self.state.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return Err(Error::Invalid("DHT_BUSY")),
        };
        match &*guard {
            State::Open(client) => {
                client.request_shutdown();
                Ok(())
            }
            State::Closed => Err(Error::Invalid("DHT_CLOSED")),
        }
    }

    /// Stop the actor and confirm its thread and UDP socket are gone.
    ///
    /// Bounded: when the deadline expires the actor is still owned here, so nothing is detached,
    /// leaked or joined without a bound, and a later `close` or drop reaps the same thread.
    /// Repeated calls converge: the second one is a no-op, and after a success the port is free.
    ///
    /// Blocks up to the close deadline; call it from a blocking thread. Dropping the backend
    /// without closing joins the actor without a deadline, so a drop is the caller's decision.
    pub fn close(&self) -> Result<()> {
        let client = match &*lock(&self.state) {
            State::Open(client) => Dht::clone(client),
            State::Closed => {
                super::discovery::close_trace("dht.close.already", Duration::ZERO);
                return Ok(());
            }
        };

        // A cheap channel clone, so a timeout cannot drop the last owner and join unbounded.
        match super::discovery::timed("dht.close.shutdown_timeout", || {
            client.shutdown_timeout(CLOSE_TIMEOUT)
        }) {
            Ok(()) => {
                *lock(&self.state) = State::Closed;
                Ok(())
            }
            Err(_) => Err(Error::Invalid("DHT_CLOSE_TIMEOUT")),
        }
    }

    /// One active query at a time, refused instead of queued.
    fn enter(&self) -> Result<MutexGuard<'_, ()>> {
        match self.active.try_lock() {
            Ok(guard) => Ok(guard),
            // A panicking caller must not turn this backend into a permanent refusal.
            Err(TryLockError::Poisoned(poisoned)) => Ok(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => Err(Error::Invalid("DHT_BUSY")),
        }
    }

    /// A channel clone for one query; the open state keeps owning the actor.
    fn client(&self) -> Result<Dht> {
        match &*lock(&self.state) {
            State::Open(client) => Ok(Dht::clone(client)),
            State::Closed => Err(Error::Invalid("DHT_CLOSED")),
        }
    }
}

/// The only announce gate: an explicit mesh port and a WAN the DHT itself already confirmed.
pub(super) fn verify_announce(
    public: Option<SocketAddrV4>,
    external: SocketAddrV4,
    dht_port: u16,
    scope: NetScope,
) -> Result<()> {
    scope.ensure_lab()?;
    if external.port() == 0 || external.port() == dht_port {
        return Err(Error::Invalid("DHT_MESH_PORT_REFUSED"));
    }
    if !unicast(external, scope) {
        return Err(Error::Invalid("DHT_MESH_ADDRESS_NOT_PERMITTED"));
    }
    match public {
        None => Err(Error::Invalid("DHT_WAN_UNKNOWN")),
        Some(public) if public.ip() != external.ip() => Err(Error::Invalid("DHT_WAN_MISMATCH")),
        Some(_) => Ok(()),
    }
}

/// A usable candidate: unicast, non-zero port and inside the backend scope.
pub(super) fn unicast(address: SocketAddrV4, scope: NetScope) -> bool {
    let ip = address.ip();
    address.port() != 0
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && scope.permits_address(IpAddr::V4(*ip))
}

/// Conservative public DHT target classification, not permission or a reachability guarantee.
pub(super) fn public_target(address: SocketAddrV4) -> bool {
    if address.port() == 0 {
        return false;
    }
    // https://www.iana.org/assignments/iana-ipv4-special-registry/
    // Conservatively reject entire special-use blocks, including globally reachable exceptions.
    let [a, b, c, _] = address.ip().octets();
    !matches!(
        (a, b, c),
        (0 | 10 | 127 | 224..=255, _, _)
            | (100, 64..=127, _)
            | (169, 254, _)
            | (172, 16..=31, _)
            | (192, 0, 0 | 2)
            | (192, 31, 196)
            | (192, 52, 193)
            | (192, 88, 99)
            | (192, 168, _)
            | (192, 175, 48)
            | (198, 18..=19, _)
            | (198, 51, 100)
            | (203, 0, 113)
    )
}

fn loopback_target(address: SocketAddrV4) -> bool {
    address.ip().is_loopback()
}

fn lab_target(address: SocketAddrV4) -> bool {
    address.ip().is_loopback() || address.ip().is_private()
}

fn request_error(error: RequestError) -> Error {
    match error {
        RequestError::Busy => Error::Invalid("DHT_BUSY"),
        RequestError::Closed => Error::Invalid("DHT_CLOSED"),
        RequestError::Cancelled => Error::Invalid("DHT_CANCELLED"),
        RequestError::Query(_) => Error::Invalid("DHT_QUERY_FAILED"),
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
