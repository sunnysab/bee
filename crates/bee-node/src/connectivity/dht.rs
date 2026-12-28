//! Bounded mainline DHT discovery for symmetric peers and query-only actors.
//!
//! This is a transport adapter, not a discovery policy. It owns one DHT actor, allows
//! one active query at a time, and refuses every outbound target the backend's own target rule
//! does not admit, so a poisoned node table cannot turn this node into a prober of loopback or
//! private UDP services. Keys are handed in by the caller and are never logged; no peer, path or
//! scheduling state is kept here.
use crate::native::dht::IoStatus;
use bee_core::RpcFailure;
pub(super) use bee_core::native::public_dht_target as public_target;
use bee_core::{
    Error, Result,
    transport::{is_unicast_ip, is_unicast_target},
};
use mainline::{Dht, Id, PutError, PutQueryError, RequestError};
use std::net::{IpAddr, SocketAddr};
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
pub(crate) struct OpenPause {
    pub(super) entered: std::sync::mpsc::Sender<()>,
    pub(super) release: std::sync::mpsc::Receiver<()>,
    pub(super) local: std::sync::mpsc::Sender<SocketAddr>,
}

/// One DHT actor and one active query.
pub struct DhtBackend {
    state: Mutex<State>,
    /// Held for a whole lookup or announce; a second caller is refused, never queued.
    active: Mutex<()>,
    local: SocketAddr,
    /// The backend's shared I/O health, when it owns one; `None` for an ordinary OS socket.
    native_status: Option<Arc<IoStatus>>,
    /// Whether this backend was opened for a private testnet.
    ///
    /// A non-public bootstrap or an empty bootstrap list with a non-public source selects the
    /// private target rule. Otherwise the backend stays public-only on both sides.
    private_targets: bool,
    /// Whether every announcement from this backend needs the caller's live fence.
    ///
    /// This is a *policy* fact (a declared capability can end, and a public rendezvous publishes
    /// reachability), never a reading of I/O health: a backend whose socket is momentarily idle
    /// still needs its fence.
    requires_guard: bool,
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
    /// Open a DirectPolicy peer bound to `local`, seeded only by already resolved `bootstrap`.
    ///
    /// The local address only has to be one a transport may bind, and every bootstrap node is
    /// checked against the same kind of rule as the request filter, so a private and a public
    /// bootstrap may be mixed in one list. At most [`MAX_BOOTSTRAP`] bootstrap nodes are accepted.
    /// Bootstrap addresses are used as given: this call never resolves names.
    ///
    /// Blocks while the actor thread starts and binds its UDP socket.
    pub fn open(local: IpAddr, bootstrap: &[SocketAddr]) -> Result<Self> {
        Self::open_guarded(
            local,
            bootstrap,
            None,
            #[cfg(test)]
            None,
        )
    }

    pub(super) fn open_guarded(
        local: IpAddr,
        bootstrap: &[SocketAddr],
        guard: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
        #[cfg(test)] pause: Option<OpenPause>,
    ) -> Result<Self> {
        Self::open_configured_guarded(
            local,
            bootstrap,
            super::discovery::DhtOptions::default(),
            None,
            guard,
            #[cfg(test)]
            pause,
        )
    }

    pub(super) fn open_configured_guarded(
        local: IpAddr,
        bootstrap: &[SocketAddr],
        options: super::discovery::DhtOptions,
        peers: Option<mainline::SharedPeers>,
        guard: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
        #[cfg(test)] pause: Option<OpenPause>,
    ) -> Result<Self> {
        let read_only = options.read_only == Some(true);
        if bootstrap.len() > MAX_BOOTSTRAP || (bootstrap.is_empty() && read_only) {
            return Err(Error::Invalid("DHT_BOOTSTRAP_LIMIT"));
        }
        if options.listen_port == Some(0)
            || options
                .public_ip
                .is_some_and(|ip| !usable_source(ip) || ip.is_ipv4() != local.is_ipv4())
        {
            return Err(Error::Dht(bee_core::DhtError::LocalAddressNotPermitted));
        }
        if !usable_source(local) {
            return Err(Error::Dht(bee_core::DhtError::LocalAddressNotPermitted));
        }
        if bootstrap
            .iter()
            .any(|address| !unicast(*address) || address.is_ipv4() != local.is_ipv4())
        {
            return Err(Error::Rpc(RpcFailure::DhtBootstrapNotPermitted));
        }
        // Naming a non-public bootstrap is the operator's explicit opt-in for a private testnet;
        // it also decides which target rule every request of this backend has to pass.
        let private_targets = bootstrap.iter().any(|address| !public_target(*address))
            || (bootstrap.is_empty() && !public_target(SocketAddr::new(options.public_ip.unwrap_or(local), 1)));
        // A public rendezvous publishes reachability, so its announcements need the live fence.
        let requires_guard = !private_targets;
        // The filter is a plain fn pointer and cannot capture, so it names the one rule every
        // request has to pass. It runs before a request is sent or registered, which is what keeps
        // a poisoned routing table from probing an address the operator never declared.
        let mut builder = Dht::builder();
        if let Some(shared_peers) = peers {
            builder.server_settings(mainline::ServerSettings {
                shared_peers: Some(shared_peers),
                ..Default::default()
            });
        }
        if read_only {
            builder.client_only();
        } else if bootstrap.is_empty()
            || private_targets
            || options.listen_port.is_some()
            || options.public_ip.is_some()
        {
            builder.server_mode();
        }
        // Otherwise keep Adaptive: dynamic-port public peers answer once deemed reachable.
        if bootstrap.is_empty() {
            builder.no_bootstrap();
        } else {
            builder.bootstrap(bootstrap);
        }
        if let Some(port) = options.listen_port {
            builder.port(port);
        }
        if let Some(ip) = options.public_ip {
            builder.public_ip(ip);
        }
        builder
            .bind_address(local)
            .request_filter(if private_targets { lab_target } else { default_target })
            .request_timeout(REQUEST_TIMEOUT);
        if let Some(guard) = guard {
            builder.request_guard(guard);
        }
        #[cfg(test)]
        if let Some(pause) = &pause {
            let _ = pause.entered.send(());
            let _ = pause.release.recv_timeout(Duration::from_secs(10));
        }
        let client = builder.build().map_err(|source| {
            Error::Dht(bee_core::DhtError::BuildFailed {
                source: Box::new(source),
            })
        })?;
        let local = client.try_info().map_err(request_error)?.local_addr();
        #[cfg(test)]
        if let Some(pause) = pause {
            let _ = pause.local.send(local);
        }

        Ok(Self {
            state: Mutex::new(State::Open(client)),
            active: Mutex::new(()),
            local,
            native_status: None,
            private_targets,
            requires_guard,
            #[cfg(test)]
            lookup_pause: Mutex::new(None),
            #[cfg(test)]
            lookup_observation: Mutex::new(None),
        })
    }

    /// Requests the isolated build may even consider; `check_dht_endpoint` still narrows them.
    #[cfg(target_os = "linux")]
    fn fixture_target(address: SocketAddr) -> bool {
        public_target(address)
            || (matches!(address.ip(), IpAddr::V4(ip) if matches!(ip.octets(), [11, 0, 0, 1..=3]))
                && (6881..=6883).contains(&address.port()))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn open_native_guarded(
        permit: crate::permit::HostPermit,
        local: SocketAddr,
        bootstrap: &[SocketAddr],
        guard: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<Self> {
        if !(1..=MAX_BOOTSTRAP).contains(&bootstrap.len()) {
            return Err(Error::Invalid("DHT_BOOTSTRAP_LIMIT"));
        }
        permit.check()?;
        let isolated = permit.core().isolated_dht_role();
        for target in bootstrap {
            if target.is_ipv4() != local.is_ipv4() || (!isolated && !public_target(*target)) {
                return Err(Error::Rpc(RpcFailure::DhtBootstrapNotPermitted));
            }
            permit.core().check_dht_endpoint(*target)?;
        }
        let status = Arc::new(IoStatus::default());
        let initial = status.sample()?;
        let io = crate::native::dht::NativeDhtIo::new(permit, local, Arc::clone(&status))?;
        let mut builder = Dht::builder();
        builder
            .client_only()
            .bind_address(local.ip())
            .port(local.port())
            .bootstrap(bootstrap)
            .request_filter(if isolated { Self::fixture_target } else { default_target })
            .request_guard(guard)
            .request_timeout(REQUEST_TIMEOUT);
        let client = builder.build_with_io(Box::new(io)).map_err(|source| {
            Error::Dht(bee_core::DhtError::BuildFailed {
                source: Box::new(source),
            })
        })?;
        let actual = client.try_info().map_err(request_error)?.local_addr();
        if actual != local {
            #[cfg(feature = "isolated-kernel-fixture")]
            eprintln!("dht_local_mismatch requested={local} actual={actual}");
            return Err(Error::Dht(bee_core::DhtError::LocalAddressNotPermitted));
        }
        status.finish(initial)?;
        Ok(Self {
            state: Mutex::new(State::Open(client)),
            active: Mutex::new(()),
            local,
            native_status: Some(status),
            // An isolated fixture is the one declared private topology this backend may name.
            private_targets: isolated,
            // A permit-backed rendezvous publishes on behalf of a capability that can end.
            requires_guard: true,
            #[cfg(test)]
            lookup_pause: Mutex::new(None),
            #[cfg(test)]
            lookup_observation: Mutex::new(None),
        })
    }

    #[cfg(all(test, feature = "connectivity-mapping"))]
    pub(super) fn test_hold_active(&self) -> MutexGuard<'_, ()> {
        lock(&self.active)
    }

    #[cfg(test)]
    pub(super) fn test_lookup_observation(&self) -> Option<(usize, usize, usize, usize)> {
        *lock(&self.lookup_observation)
    }

    /// The actual UDP socket address of the DHT actor.
    ///
    /// The mesh must listen on another port: an announce never borrows this one.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Test-thread observation only: never runs a lookup or exposes the observed address.
    #[cfg(all(test, feature = "connectivity-mapping"))]
    pub(super) fn test_wan_observed(&self) -> Result<bool> {
        let state = match self.state.try_lock() {
            Ok(state) => state,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => {
                return Err(Error::Dht(bee_core::DhtError::Busy));
            }
        };
        match &*state {
            State::Open(client) => client
                .try_info()
                .map(|info| info.public_address().is_some())
                .map_err(request_error),
            State::Closed => Err(Error::Dht(bee_core::DhtError::Closed)),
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
    pub fn lookup(&self, key: [u8; 20]) -> Result<Vec<SocketAddr>> {
        let _active = self.enter()?;
        let epoch = self.native_status.as_ref().map(|status| status.sample()).transpose()?;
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
                        private = private.saturating_add(usize::from(!public_target(peer)));
                    }
                    if found.len() < MAX_RESULTS && self.scoped_target(peer) && !found.contains(&peer) {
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
    pub fn announce(&self, key: [u8; 20], external: SocketAddr) -> Result<()> {
        self.announce_with(key, external, None, None)
    }

    /// Announce with the Node's own mesh-socket WAN observation.
    ///
    /// A public announcement requires `mesh`; a lab backend may fall back to the KRPC vote.
    pub fn announce_observed(&self, key: [u8; 20], external: SocketAddr, mesh: SocketAddr) -> Result<()> {
        let guard: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(|| true);
        self.announce_with(key, external, Some(mesh.ip()), Some(guard))
    }

    /// Announce one relation index with the Node's explicit external-IP proof and live fence.
    pub(crate) fn announce_relation_guarded(
        &self,
        key: [u8; 20],
        external: SocketAddr,
        guard: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<()> {
        self.announce_with(key, external, Some(external.ip()), Some(guard))
    }

    /// The optional fence covers actor registration, token wait and every PUT send attempt.
    ///
    /// The caller supplies no separate mesh observation, so this entry point is only usable by a
    /// lab backend that announces a tuple its own KRPC vote corroborates.
    #[cfg(test)]
    pub(super) fn announce_guarded(
        &self,
        key: [u8; 20],
        external: SocketAddr,
        guard: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    ) -> Result<()> {
        self.announce_with(key, external, None, guard)
    }

    /// The one announce implementation: guard, policy fence, and the WAN proof.
    pub(super) fn announce_with(
        &self,
        key: [u8; 20],
        external: SocketAddr,
        mesh: Option<IpAddr>,
        guard: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    ) -> Result<()> {
        // A permit-backed backend publishes on behalf of a Node whose authority can end at any
        // moment, so it always carries a live fence. The plain OS-backed backend has no such
        // authority to lose, and its owner already decided what to announce.
        // A published record names this node's public reachability and cannot be retracted, so a
        // public announcement and a permit-backed one always carry the caller's live fence. The
        // decision is the declared policy, not whether the socket currently reports healthy.
        if (self.requires_guard || public_target(external)) && guard.is_none() {
            return Err(Error::Dht(bee_core::DhtError::AnnounceGuardRequired));
        }
        if external.is_ipv4() != self.local.is_ipv4() {
            return Err(Error::Dht(bee_core::DhtError::MeshAddressNotPermitted));
        }
        let _active = self.enter()?;
        let epoch = self.native_status.as_ref().map(|status| status.sample()).transpose()?;
        let client = self.client()?;
        let info = client.try_info().map_err(request_error)?;
        verify_announce(
            ObservedWan {
                mesh,
                public: info.public_address().map(|public| public.ip()),
            },
            external,
            self.local.port(),
            self.private_targets,
        )?;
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
            local: "11.0.0.1:6881".parse().unwrap(),
            native_status: Some(status),
            private_targets: true,
            requires_guard: true,
            lookup_pause: Mutex::new(None),
            lookup_observation: Mutex::new(None),
        }
    }
    pub(super) fn native_fatal(&self) -> bool {
        self.native_status.as_ref().is_some_and(|status| status.fatal())
    }

    /// Cancel the in-flight query for `key`.
    ///
    /// Returns once the actor dropped the query and ended its waiters, so a cancelled lookup
    /// reports a cancellation instead of a peerless result. A closed backend has no query left
    /// to cancel and says so.
    pub fn cancel(&self, key: [u8; 20]) -> Result<()> {
        match &*lock(&self.state) {
            State::Open(client) => client.cancel(Id::from(key)).map_err(request_error),
            State::Closed => Err(Error::Dht(bee_core::DhtError::Closed)),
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
            Err(TryLockError::WouldBlock) => {
                return Err(Error::Dht(bee_core::DhtError::Busy));
            }
        };
        match &*guard {
            State::Open(client) => {
                client.request_shutdown();
                Ok(())
            }
            State::Closed => Err(Error::Dht(bee_core::DhtError::Closed)),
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
        match super::discovery::timed("dht.close.shutdown_timeout", || client.shutdown_timeout(CLOSE_TIMEOUT)) {
            Ok(()) => {
                *lock(&self.state) = State::Closed;
                Ok(())
            }
            Err(_) => Err(Error::Dht(bee_core::DhtError::CloseTimeout)),
        }
    }

    /// One active query at a time, refused instead of queued.
    fn enter(&self) -> Result<MutexGuard<'_, ()>> {
        match self.active.try_lock() {
            Ok(guard) => Ok(guard),
            // A panicking caller must not turn this backend into a permanent refusal.
            Err(TryLockError::Poisoned(poisoned)) => Ok(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => Err(Error::Dht(bee_core::DhtError::Busy)),
        }
    }

    /// A channel clone for one query; the open state keeps owning the actor.
    fn client(&self) -> Result<Dht> {
        match &*lock(&self.state) {
            State::Open(client) => Ok(Dht::clone(client)),
            State::Closed => Err(Error::Dht(bee_core::DhtError::Closed)),
        }
    }

    /// Whether one result or announce target is an address this backend may use.
    ///
    /// The backend's own opt-in decides: a lab backend that was opened on a non-public bootstrap
    /// admits private and loopback results, while a public backend admits only public ones.
    fn scoped_target(&self, address: SocketAddr) -> bool {
        if self.private_targets {
            lab_target(address)
        } else {
            default_target(address)
        }
    }
}

/// The only announce gate: an explicit mesh port and a WAN this rendezvous already confirmed.
///
/// `private_targets` is the backend's own opt-in for a declared private testnet. A public
/// rendezvous only publishes a public tuple: a special-use block would either be unroutable for
/// every other node or name this host's own services. A lab backend keeps its reserved private
/// tuple, because its whole bootstrap list lives there.
///
/// `observed` carries the WAN facts this backend can vouch for, in order of strength:
///
/// * `mesh` is the address the Node itself observed on its own mesh socket (a STUN reply or a
///   mapping answer). It is the only proof a *public* announcement accepts.
/// * `public` is the majority vote over unauthenticated KRPC responses. A small set of hostile DHT
///   nodes can steer it, so it only ever corroborates a lab announcement that has no mesh-side
///   observation.
pub(super) fn verify_announce(
    observed: ObservedWan,
    external: SocketAddr,
    dht_port: u16,
    private_targets: bool,
) -> Result<()> {
    if external.port() == 0 || external.port() == dht_port {
        return Err(Error::Dht(bee_core::DhtError::MeshPortRefused));
    }
    let shape = if private_targets {
        lab_target(external)
    } else {
        default_target(external)
    };
    if !shape {
        return Err(Error::Dht(bee_core::DhtError::MeshAddressNotPermitted));
    }
    let Some(observed_ip) = (if private_targets {
        // A lab has no independent WAN observation of its own, so the DHT vote is all it has.
        observed.mesh.or(observed.public)
    } else {
        observed.mesh
    }) else {
        return Err(Error::Dht(bee_core::DhtError::WanUnknown));
    };
    if observed_ip != external.ip() {
        return Err(Error::Dht(bee_core::DhtError::WanMismatch));
    }
    Ok(())
}

/// The WAN facts one announcement may be checked against.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct ObservedWan {
    /// The Node's own mesh-socket observation, the only one a public announcement accepts.
    pub(super) mesh: Option<IpAddr>,
    /// The KRPC majority vote; used only to corroborate a lab announcement.
    pub(super) public: Option<IpAddr>,
}

/// A usable candidate: a unicast tuple a transport can actually dial.
pub(super) fn unicast(address: SocketAddr) -> bool {
    is_unicast_target(address)
        && match address {
            SocketAddr::V4(_) => true,
            SocketAddr::V6(v6) => v6.scope_id() == 0 && v6.flowinfo() == 0 && v6.ip().to_ipv4_mapped().is_none(),
        }
}

/// The default request filter for a public rendezvous.
///
/// Only a public target is admitted, which is the rule every production query uses. A private,
/// loopback or link-local address is never learned into a routing table as a dialable target, so a
/// poisoned node table cannot point this backend at a local UDP service.
fn default_target(address: SocketAddr) -> bool {
    unicast(address) && public_target(address)
}

/// The filter for a backend whose operator declared a non-public bootstrap address.
///
/// Naming a private bootstrap is the explicit opt-in for a private testnet: the routing table that
/// list produces only ever names the same kind of address, so the lab backend admits unicast
/// loopback, private and link-local targets. A backend opened on a public list keeps
/// [`default_target`], which is why neither a production node nor a poisoned public table can be
/// turned into a prober of local UDP services.
fn lab_target(address: SocketAddr) -> bool {
    if !unicast(address) {
        return false;
    }
    public_target(address)
        || match address.ip() {
            IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
            IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local(),
        }
}

/// Whether one local address may be bound as the DHT source.
fn usable_source(ip: IpAddr) -> bool {
    is_unicast_ip(ip) && unicast(SocketAddr::new(ip, 1))
}

fn request_error(error: RequestError) -> Error {
    match error {
        RequestError::Busy => Error::Dht(bee_core::DhtError::Busy),
        RequestError::Closed => Error::Dht(bee_core::DhtError::Closed),
        RequestError::Cancelled => Error::Dht(bee_core::DhtError::Cancelled),
        // The put taxonomy is what makes a failed announcement diagnosable: a missing close node,
        // a peer error response and a timeout need different fixes.
        RequestError::Query(error) => Error::Dht(match error {
            PutError::Query(PutQueryError::NoClosestNodes) => bee_core::DhtError::PutNoClosest,
            PutError::Query(PutQueryError::ErrorResponse(_)) => bee_core::DhtError::PutErrorResponse,
            PutError::Query(PutQueryError::Timeout) => bee_core::DhtError::PutTimeout,
            PutError::Query(PutQueryError::Busy) => bee_core::DhtError::PutBusy,
            PutError::Query(PutQueryError::Cancelled) => bee_core::DhtError::PutCancelled,
            PutError::Concurrency(_) => bee_core::DhtError::PutConcurrency,
        }),
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod native_boundary_tests {
    use super::super::discovery::DhtOptions;
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn empty_bootstrap_peer_and_follower_exchange_a_private_entry() -> Result<()> {
        for local in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        ] {
            let first = DhtBackend::open(local, &[])?;
            let shared = mainline::SharedPeers::default();
            let follower = DhtBackend::open_configured_guarded(
                local,
                &[first.local_addr()],
                DhtOptions::default(),
                Some(shared.clone()),
                None,
                None,
            )?;
            // Wait for the follower's FindNode exchange to teach the first peer its address.
            #[allow(deprecated)]
            let joined = follower.client()?.bootstrapped();
            assert!(joined);
            let key = [71; 20];
            let mesh = SocketAddr::new(local, 45123);
            first.lookup(key)?;
            first.announce(key, mesh)?;
            assert!(follower.lookup(key)?.contains(&mesh));
            // 同一路由器的另一族只能返回已通过原族令牌检查的 peer，不能改写公告的源 IP。
            let other = if local.is_ipv4() {
                IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
            } else {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            };
            let router =
                DhtBackend::open_configured_guarded(other, &[], DhtOptions::default(), Some(shared), None, None)?;
            let reader = DhtBackend::open(other, &[router.local_addr()])?;
            assert!(reader.lookup(key)?.contains(&mesh));
            reader.close()?;
            router.close()?;
            follower.close()?;
            first.close()?;
        }
        Ok(())
    }

    #[test]
    fn empty_bootstrap_requires_peer_participation() -> Result<()> {
        let open = |read_only| {
            DhtBackend::open_configured_guarded(
                Ipv4Addr::LOCALHOST.into(),
                &[],
                DhtOptions {
                    read_only,
                    ..Default::default()
                },
                None,
                None,
                None,
            )
        };
        assert!(matches!(open(Some(true)), Err(Error::Invalid("DHT_BOOTSTRAP_LIMIT"))));
        for read_only in [None, Some(false)] {
            open(read_only)?.close()?;
        }
        Ok(())
    }

    #[test]
    fn public_and_private_targets_share_one_shape_rule() {
        let public: SocketAddr = "8.8.8.8:6881".parse().unwrap();
        let loopback: SocketAddr = "127.0.0.1:6881".parse().unwrap();
        let private: SocketAddr = "10.231.0.2:6881".parse().unwrap();
        for target in [public, loopback, private] {
            assert!(unicast(target), "{target}");
            assert!(lab_target(target), "{target}");
        }
        // A wildcard, group, broadcast or port-0 tuple is never a dialable target.
        for denied in ["0.0.0.0:6881", "224.0.0.1:6881", "255.255.255.255:6881"] {
            let denied: SocketAddr = denied.parse().unwrap();
            assert!(!unicast(denied), "{denied}");
            assert!(!lab_target(denied), "{denied}");
            assert!(!default_target(denied), "{denied}");
        }
        // The production rule stays public-only, so a poisoned table cannot name a local service;
        // the wider rule is the backend's own opt-in for a declared private testnet.
        for scoped in [loopback, private] {
            assert!(lab_target(scoped), "{scoped}");
            assert!(!default_target(scoped), "{scoped}");
        }
        assert!(!unicast("8.8.8.8:0".parse().unwrap()));
        let loopback6: SocketAddr = "[::1]:6881".parse().unwrap();
        let public6: SocketAddr = "[2606:4700:4700::1111]:6881".parse().unwrap();
        assert!(lab_target(loopback6));
        assert!(!default_target(loopback6));
        assert!(default_target(public6));
        assert!(!default_target("[2001:db8::1]:6881".parse().unwrap()));
        // An announcement carries the WAN the DHT itself confirmed, so both an unconfirmed and a
        // contradicting answer are refused, and the DHT socket's own port is never borrowed.
        let vote = |ip: SocketAddr| ObservedWan {
            mesh: None,
            public: Some(ip.ip()),
        };
        let mesh = |ip: SocketAddr| ObservedWan {
            mesh: Some(ip.ip()),
            public: None,
        };
        assert!(verify_announce(ObservedWan::default(), public, 6881, false).is_err());
        assert!(verify_announce(mesh(loopback), public, 6881, false).is_err());
        assert!(verify_announce(mesh(public), public, 6881, false).is_err());
        assert!(verify_announce(mesh(public), public, 65535, false).is_ok());
        // A public rendezvous never publishes a private tuple, whatever WAN it observed.
        assert!(verify_announce(mesh(loopback), loopback, 65535, false).is_err());
        // A KRPC vote alone is never enough for a public announcement ...
        assert!(matches!(
            verify_announce(vote(public), public, 65535, false),
            Err(Error::Dht(bee_core::DhtError::WanUnknown))
        ));
        // ... while the lab backend's own opt-in keeps its reserved private tuple admissible,
        // with either the mesh-side observation or the DHT vote behind it.
        assert!(verify_announce(mesh(loopback), loopback, 65535, true).is_ok());
        assert!(verify_announce(vote(loopback), loopback, 65535, true).is_ok());
        // A plain OS-backed backend has no shared authority to lose, so its owner's decision is
        // the whole authorization; only a permit-backed backend needs the live fence.
        let native_backed = DhtBackend {
            state: Mutex::new(State::Closed),
            active: Mutex::new(()),
            local: "11.0.0.1:6881".parse().unwrap(),
            native_status: Some(Arc::new(IoStatus::default())),
            private_targets: false,
            requires_guard: true,
            lookup_pause: Mutex::new(None),
            lookup_observation: Mutex::new(None),
        };
        assert!(matches!(
            native_backed.announce_guarded([0; 20], public, None),
            Err(Error::Dht(bee_core::DhtError::AnnounceGuardRequired))
        ));
        // A public announcement needs the live fence even when the backend owns no permit.
        let public_backed = DhtBackend {
            state: Mutex::new(State::Closed),
            active: Mutex::new(()),
            local: "127.0.0.1:6881".parse().unwrap(),
            native_status: None,
            private_targets: false,
            requires_guard: true,
            lookup_pause: Mutex::new(None),
            lookup_observation: Mutex::new(None),
        };
        assert!(matches!(
            public_backed.announce_guarded([0; 20], public, None),
            Err(Error::Dht(bee_core::DhtError::AnnounceGuardRequired))
        ));
    }
}
