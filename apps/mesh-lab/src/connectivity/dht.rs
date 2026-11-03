//! Bounded, client-only mainline DHT discovery for one authorized lab fixture.
//!
//! This is a transport adapter, not a discovery policy. It owns one client-only DHT actor, allows
//! one active query at a time, and refuses every outbound target outside the fixture's address
//! scope, so a poisoned node table cannot turn this node into a prober of loopback or private UDP
//! services. Keys are handed in by the caller and are never logged; no peer, path or scheduling
//! state is kept here.
use crate::native::dht::IoStatus;
use mainline::{Dht, Id, PutError, PutQueryError, RequestError};
pub(super) use mesh_core::native::public_dht_target as public_target;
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
    native_status: Option<Arc<IoStatus>>,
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
            native_status: None,
            #[cfg(test)]
            lookup_pause: Mutex::new(None),
            #[cfg(test)]
            lookup_observation: Mutex::new(None),
        })
    }

    /// Requests the isolated build may even consider; `check_dht_endpoint` still narrows them.
    fn fixture_target(address: SocketAddrV4) -> bool {
        public_target(address)
            || (matches!(address.ip().octets(), [11, 0, 0, 1..=3])
                && (6881..=6883).contains(&address.port()))
    }

    pub(super) fn open_native_guarded(
        permit: crate::permit::HostPermit,
        local: SocketAddrV4,
        bootstrap: &[SocketAddrV4],
        guard: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<Self> {
        if !(1..=MAX_BOOTSTRAP).contains(&bootstrap.len()) {
            return Err(Error::Invalid("DHT_BOOTSTRAP_LIMIT"));
        }
        permit.check()?;
        let isolated = permit.core().isolated_dht_role();
        for target in bootstrap {
            if !isolated && !public_target(*target) {
                return Err(Error::Invalid("DHT_BOOTSTRAP_NOT_PERMITTED"));
            }
            permit.core().check_dht_endpoint(*target)?;
        }
        let status = Arc::new(IoStatus::default());
        let initial = status.sample()?;
        let io = crate::native::dht::NativeDhtIo::new(permit, local, Arc::clone(&status))?;
        let mut builder = Dht::builder();
        builder
            .client_only()
            .bind_address(*local.ip())
            .port(local.port())
            .bootstrap(bootstrap)
            .request_filter(if isolated {
                Self::fixture_target
            } else {
                public_target
            })
            .request_guard(guard)
            .request_timeout(REQUEST_TIMEOUT);
        let client = builder
            .build_with_io(Box::new(io))
            .map_err(|_| Error::Invalid("DHT_BUILD_FAILED"))?;
        let actual = client.try_info().map_err(request_error)?.local_addr();
        if actual != local {
            #[cfg(feature = "isolated-kernel-fixture")]
            eprintln!("dht_local_mismatch requested={local} actual={actual}");
            return Err(Error::Invalid("DHT_LOCAL_ADDRESS_NOT_PERMITTED"));
        }
        status.finish(initial)?;
        Ok(Self {
            state: Mutex::new(State::Open(client)),
            active: Mutex::new(()),
            scope: NetScope::ControlledPublic,
            local,
            native_status: Some(status),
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
        let epoch = self
            .native_status
            .as_ref()
            .map(|status| status.sample())
            .transpose()?;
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
                        && scoped_target(peer, self.scope)
                        && !found.contains(&peer)
                    {
                        found.push(peer);
                    }
                }
            }
        });
        super::discovery::timed("dht.lookup.status", || status.recv()).map_err(request_error)?;
        if let (Some(status), Some(epoch)) = (&self.native_status, epoch) {
            status.finish(epoch)?;
        }
        #[cfg(test)]
        {
            eprintln!(
                "dht lookup raw={raw} zero={zero} private={private} found={}",
                found.len()
            );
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
        if self.scope == NetScope::ControlledPublic && guard.is_none() {
            return Err(Error::Invalid("DHT_ANNOUNCE_GUARD_REQUIRED"));
        }
        let _active = self.enter()?;
        let epoch = self
            .native_status
            .as_ref()
            .map(|status| status.sample())
            .transpose()?;
        let client = self.client()?;
        let info = client.try_info().map_err(request_error)?;
        if self.scope == NetScope::ControlledPublic {
            verify_announce_tuple(
                info.public_address(),
                external,
                self.local.port(),
                self.scope,
            )?;
        } else {
            verify_announce(
                info.public_address(),
                external,
                self.local.port(),
                self.scope,
            )?;
        }
        client
            .try_announce_peer_guarded(Id::from(key), Some(external.port()), guard)
            .map_err(request_error)?;
        if let (Some(status), Some(epoch)) = (&self.native_status, epoch) {
            status.finish(epoch)?;
        }

        Ok(())
    }

    #[cfg(test)]
    pub(super) fn test_fatal_backend() -> Self {
        let status = Arc::new(IoStatus::default());
        status.test_mark_fatal();
        Self {
            state: Mutex::new(State::Closed),
            active: Mutex::new(()),
            scope: NetScope::ControlledPublic,
            local: "11.0.0.1:6881".parse().unwrap(),
            native_status: Some(status),
            lookup_pause: Mutex::new(None),
            lookup_observation: Mutex::new(None),
        }
    }
    pub(super) fn native_fatal(&self) -> bool {
        self.native_status
            .as_ref()
            .is_some_and(|status| status.fatal())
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
    verify_announce_tuple(public, external, dht_port, scope)
}

fn verify_announce_tuple(
    public: Option<SocketAddrV4>,
    external: SocketAddrV4,
    dht_port: u16,
    scope: NetScope,
) -> Result<()> {
    if external.port() == 0 || external.port() == dht_port {
        return Err(Error::Invalid("DHT_MESH_PORT_REFUSED"));
    }
    if !scoped_target(external, scope) {
        return Err(Error::Invalid("DHT_MESH_ADDRESS_NOT_PERMITTED"));
    }
    match public {
        None => Err(Error::Invalid("DHT_WAN_UNKNOWN")),
        Some(public) if public.ip() != external.ip() => Err(Error::Invalid("DHT_WAN_MISMATCH")),
        Some(_) => Ok(()),
    }
}

fn scoped_target(address: SocketAddrV4, scope: NetScope) -> bool {
    if scope == NetScope::ControlledPublic {
        public_target(address)
    } else {
        unicast(address, scope)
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
        // The put taxonomy is what makes a failed announcement diagnosable: a missing close node,
        // a peer error response and a timeout need different fixes.
        RequestError::Query(error) => Error::Invalid(match error {
            PutError::Query(PutQueryError::NoClosestNodes) => "DHT_PUT_NO_CLOSEST",
            PutError::Query(PutQueryError::ErrorResponse(_)) => "DHT_PUT_ERROR_RESPONSE",
            PutError::Query(PutQueryError::Timeout) => "DHT_PUT_TIMEOUT",
            PutError::Query(PutQueryError::Busy) => "DHT_PUT_BUSY",
            PutError::Query(PutQueryError::Cancelled) => "DHT_PUT_CANCELLED",
            PutError::Concurrency(_) => "DHT_PUT_CONCURRENCY",
        }),
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod native_boundary_tests {
    use super::*;

    #[test]
    fn public_results_and_announces_keep_separate_gates() {
        let public: SocketAddrV4 = "11.0.0.1:47900".parse().unwrap();
        let private: SocketAddrV4 = "10.231.0.2:47900".parse().unwrap();
        assert!(scoped_target(public, NetScope::ControlledPublic));
        assert!(!scoped_target(private, NetScope::ControlledPublic));
        assert!(verify_announce(Some(public), public, 6881, NetScope::ControlledPublic).is_err());
        assert!(verify_announce_tuple(None, public, 6881, NetScope::ControlledPublic).is_err());
        assert!(
            verify_announce_tuple(Some(public), public, 6881, NetScope::ControlledPublic).is_ok()
        );
        let backend = DhtBackend {
            state: Mutex::new(State::Closed),
            active: Mutex::new(()),
            scope: NetScope::ControlledPublic,
            local: "11.0.0.1:6881".parse().unwrap(),
            native_status: None,
            lookup_pause: Mutex::new(None),
            lookup_observation: Mutex::new(None),
        };
        assert!(matches!(
            backend.announce_guarded([0; 20], public, None),
            Err(Error::Invalid("DHT_ANNOUNCE_GUARD_REQUIRED"))
        ));
    }
}
