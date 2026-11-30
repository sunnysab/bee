//! Port mapping client and service.

use std::{
    net::{Ipv4Addr, SocketAddrV4},
    num::NonZeroU16,
    sync::Arc,
    time::{Duration, Instant},
};

use current_mapping::CurrentMapping;
use n0_error::{e, stack_error};
use n0_future::StreamExt;
use netwatch::interfaces::HomeRouter;
use tokio::{
    sync::{Mutex, mpsc, oneshot, watch},
    task::JoinHandle,
};
use tokio_util::task::{AbortOnDropHandle, TaskTracker};
use tracing::{Instrument, debug, info_span, trace};

mod binding;
#[cfg(test)]
#[path = "binding_tests.rs"]
mod binding_tests;
#[cfg(test)]
mod controlled_io_tests;
mod current_mapping;
mod network;
use igd_next::aio::RequestGuard;
pub use network::{BindingState, gateway_on_link};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

// Run may only leave INACTIVE; STOPPED is terminal for every reader and work task.
const ACTIVE: u8 = 0;
const INACTIVE: u8 = 1;
const STOPPED: u8 = 2;

fn read_binding(reader: &watch::Receiver<BindingState>) -> BindingState {
    let mut state = *reader.borrow();
    // The closed check follows the snapshot: a successful read linearizes before later closure.
    if reader.has_changed().is_err() {
        state.valid = false;
    }
    state
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RequestContext<'a> {
    binding: Option<&'a GatewayBinding>,
    guard: Option<&'a RequestGuard>,
}

fn check_request(
    binding: Option<&GatewayBinding>,
    guard: Option<&RequestGuard>,
) -> std::io::Result<()> {
    match (binding, guard) {
        (_, Some(guard)) => guard.check(),
        (None, None) => Ok(()),
        (Some(_), None) => Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "bound request has no live authorization",
        )),
    }
}

/// A bounded classification of an observed mapping failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MappingFailureKind {
    /// The operation or its I/O timed out.
    Timeout,
    /// The gateway explicitly refused or denied the request.
    Refused,
    /// The requested protocol or bounded lease is explicitly unsupported.
    Unsupported,
    /// The failure could not be classified more precisely.
    Other,
}

/// Saturating cumulative counts of observed mapping failures.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MappingFailureCounts {
    /// Timeout failures.
    pub timeout: u64,
    /// Explicit refusals.
    pub refused: u64,
    /// Explicit unsupported responses.
    pub unsupported: u64,
    /// Other failures.
    pub other: u64,
}

/// Mapping details paired with the kernel revision that authorized their request.
#[derive(Debug, Clone, Default)]
pub struct MappingSnapshot {
    /// Kernel binding epoch of this publication.
    pub revision: u64,
    /// The current mapping, if any.
    pub info: Option<MappingInfo>,
    /// Label of the MAP socket associated with this publication, not authorization.
    ///
    /// `None` means the scope is unavailable; it must not be treated as an ownership fallback.
    pub mapping_scope: Option<u64>,
    /// Sequence of genuine mapping or renewal successes; never reused after exhaustion.
    pub info_sequence: u64,
    /// Most recent failure, cleared on success or withdrawal.
    pub failure: Option<MappingFailureKind>,
    /// Cumulative failure counts, retained across successful operations and withdrawals.
    pub failure_counts: MappingFailureCounts,
}
mod mapping;
mod metrics;
mod nat_pmp;
#[cfg(test)]
mod owned_shutdown_tests;
mod pcp;
#[cfg(test)]
mod retry_tests;
mod task;
mod upnp;
#[cfg(test)]
mod upnp_tests;
mod util;

pub use binding::GatewayBinding;

/// Which live route must keep a bound gateway reachable on the pinned interface.
#[derive(Clone, Copy, Debug, Default)]
pub enum GatewayRoute {
    /// Require the binding to match the host's sole IPv4 default route.
    #[default]
    Default,
    /// Require an on-link route to the declared gateway on the pinned interface.
    Pinned,
}
/// Host transports and checked mapping wire views.
pub mod controlled;
#[cfg(test)]
mod controlled_tests;
pub use mapping::{MappingInfo, MappingProtocol};

/// Wire response decoders exposed for out-of-tree fuzzing only; not a stable API.
///
/// These are the same decoders the PCP and NAT-PMP clients hand received datagrams to; only the
/// visibility is new, so validation and semantics are unchanged.
#[doc(hidden)]
pub mod wire {
    pub use crate::nat_pmp::NatPmpResponse;
    pub use crate::pcp::PcpResponse;
}
mod defaults {
    use std::time::Duration;

    /// Maximum duration a UPnP search can take before timing out.
    pub(crate) const UPNP_SEARCH_TIMEOUT: Duration = Duration::from_secs(1);

    /// Timeout to receive a response from a PCP server.
    pub(crate) const PCP_RECV_TIMEOUT: Duration = Duration::from_millis(500);

    /// Timeout to receive a response from a NAT-PMP server.
    pub(crate) const NAT_PMP_RECV_TIMEOUT: Duration = Duration::from_millis(500);
}

pub use metrics::Metrics;

/// If a port mapping service has been seen within the last [`AVAILABILITY_TRUST_DURATION`] it will
/// not be probed again.
const AVAILABILITY_TRUST_DURATION: Duration = Duration::from_secs(60 * 10); // 10 minutes

/// Capacity of the channel to communicate with the long-running service.
const SERVICE_CHANNEL_CAPACITY: usize = 32; // should be plenty

/// Capacity of the work queue of a bound client. Out-of-band control does not use it.
const BOUND_CHANNEL_CAPACITY: usize = 8;

/// Maximum number of probe requests waiting for one running probe.
const MAX_PROBE_WAITERS: usize = 8;

/// Upper bound for one mapping attempt.
const OPERATION_TIMEOUT: Duration = Duration::from_secs(10);

/// Automatic retries stay in the service's single timer slot, never in its work queue.
const RETRY_MIN: Duration = Duration::from_millis(250);
const RETRY_MAX: Duration = Duration::from_secs(2);

/// Upper bound for releasing one mapping.
const RELEASE_TIMEOUT: Duration = Duration::from_secs(2);

/// Upper bound for the service to end after being asked to stop.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Budget of the teardown inside the service.
///
/// It bounds the release and the cleanup of a discarded mapping. It does not bound the join of a
/// cancelled task: that join is authoritative and bounded by [`SHUTDOWN_TIMEOUT`] at the caller.
const TEARDOWN_BUDGET: Duration = Duration::from_secs(3);

/// If a port mapping service has not been seen within the last [`UNAVAILABILITY_TRUST_DURATION`]
/// we allow trying a mapping using said protocol.
const UNAVAILABILITY_TRUST_DURATION: Duration = Duration::from_secs(5);

/// Output of a port mapping probe.
#[derive(Debug, Clone, PartialEq, Eq, derive_more::Display)]
#[display("portmap={{ UPnP: {upnp}, PMP: {nat_pmp}, PCP: {pcp} }}")]
pub struct ProbeOutput {
    /// If UPnP can be considered available.
    pub upnp: bool,
    /// If PCP can be considered available.
    pub pcp: bool,
    /// If PMP can be considered available.
    pub nat_pmp: bool,
}

impl ProbeOutput {
    /// Indicates if all port mapping protocols are available.
    pub fn all_available(&self) -> bool {
        self.upnp && self.pcp && self.nat_pmp
    }
}

#[allow(missing_docs)]
#[stack_error(derive, add_meta)]
#[derive(Clone)]
#[non_exhaustive]
pub enum ProbeError {
    #[error("Mapping channel is full")]
    ChannelFull,
    #[error("Mapping channel is closed")]
    ChannelClosed,
    #[error("No gateway found for probe")]
    NoGateway,
    #[error("gateway found is ipv6, ignoring")]
    Ipv6Gateway,
    #[error("Probe task stopped. is_panic: {is_panic}, is_cancelled: {is_cancelled}")]
    Join { is_panic: bool, is_cancelled: bool },
}

/// Why a bound client could not be created, or could not stop.
#[allow(missing_docs)]
#[stack_error(derive, add_meta)]
#[non_exhaustive]
pub enum BindingError {
    #[error("invalid gateway binding: {reason}")]
    InvalidBinding { reason: &'static str },
    #[error("a bound port mapping client only supports UDP")]
    UnsupportedTransport {},
    #[error("a bound port mapping client needs a tokio runtime")]
    NoRuntime {},
    #[error("bound network events require Linux")]
    UnsupportedPlatform {},
    #[error("network event subscription failed")]
    NetworkEvents {},
    #[error("shutdown is only supported for bound clients")]
    NotBound {},
    #[error("the port mapping service did not stop in time")]
    ShutdownTimeout {},
    #[error("an owned port mapping could not be released")]
    ReleaseFailed {},
}

#[derive(derive_more::Debug)]
enum Message {
    /// Attempt to get a mapping if the local port is set but there is no mapping.
    ProcureMapping,
    /// Request to update the local port.
    ///
    /// The resulting external address can be obtained subscribing using
    /// [`Client::watch_external_address`].
    /// A value of `None` will deactivate port mapping.
    UpdateLocalPort { local_port: Option<NonZeroU16> },
    /// Request to probe the port mapping protocols.
    ///
    /// The requester should wait for the result at the [`oneshot::Receiver`] counterpart of the
    /// [`oneshot::Sender`].
    Probe {
        /// Sender side to communicate the result of the probe.
        #[debug("_")]
        result_tx: oneshot::Sender<Result<ProbeOutput, ProbeError>>,
    },
}

/// Configuration for UDP or TCP network protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// UDP protocol.
    Udp,
    /// TCP protocol.
    Tcp,
}

/// Configures which port mapping protocols are enabled in the [`Service`].
#[derive(Debug, Clone)]
pub struct Config {
    /// Whether UPnP is enabled.
    pub enable_upnp: bool,
    /// Whether PCP is enabled.
    pub enable_pcp: bool,
    /// Whether PMP is enabled.
    pub enable_nat_pmp: bool,
    /// Whether to use UDP or TCP.
    pub protocol: Protocol,
}

impl Default for Config {
    /// By default all port mapping protocols are enabled for UDP.
    fn default() -> Self {
        Config {
            enable_upnp: true,
            enable_pcp: true,
            enable_nat_pmp: true,
            protocol: Protocol::Udp,
        }
    }
}

/// Out-of-band control of a bound client.
///
/// It uses its own channel, so neither a full work queue nor a busy service can delay it. Ending
/// the service is not one of its values: it is a separate, monotonic flag, so no later control can
/// revive a service that was asked to stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Control {
    /// Keep working.
    Run,
    /// Release the mapping, but keep serving.
    Deactivate,
}

/// Owns the service task and how it is torn down.
#[derive(derive_more::Debug)]
struct ServiceHandle {
    /// Aborts the service once the last unbound client is dropped.
    #[debug(skip)]
    _abort_on_drop: Option<AbortOnDropHandle<()>>,
    /// The service task of a bound client, kept so [`Client::shutdown`] can join it.
    ///
    /// The lock is held across the await of the join, so a second call cannot mistake a service
    /// that is still being torn down for a stopped one.
    #[debug(skip)]
    join: Mutex<Option<JoinHandle<()>>>,
    /// Bound service work, including outputs not yet transferred to the service.
    tasks: Option<TaskTracker>,
    /// Remember a failed teardown so later callers cannot report it as a clean stop.
    shutdown_failed: std::sync::atomic::AtomicBool,
    /// Monotonic stop flag of a bound client, [`None`] for the default route.
    #[debug(skip)]
    stop: Option<watch::Sender<bool>>,
    /// Control channel of a bound client.
    #[debug(skip)]
    control: Option<watch::Sender<Control>>,
    /// Sticky record, shared with the service, of an owned mapping that was not released.
    ///
    /// The service sets it during an explicit deactivation or the terminal teardown. A caller
    /// that then reported a clean stop would hide a lease that may still exist.
    release_failed: Arc<AtomicBool>,
    active: Arc<AtomicU8>,
}

impl Drop for ServiceHandle {
    fn drop(&mut self) {
        self.active.store(STOPPED, Ordering::Release);
    }
}

/// Port mapping client.
#[derive(Debug, Clone)]
pub struct Client {
    /// A watcher over the most recent external address obtained from port mapping.
    ///
    /// See [`watch::Receiver`].
    port_mapping: watch::Receiver<Option<SocketAddrV4>>,
    /// A watcher over the most recent mapping details.
    ///
    /// See [`Client::watch_mapping_info`].
    mapping_info: watch::Receiver<Option<MappingInfo>>,
    binding_state: watch::Receiver<BindingState>,
    mapping_snapshot: watch::Receiver<MappingSnapshot>,
    /// Channel used to communicate with the port mapping service.
    service_tx: mpsc::Sender<Message>,
    /// Metrics collected by the service.
    metrics: Arc<Metrics>,
    /// How the service ends.
    service: Arc<ServiceHandle>,
}

impl Default for Client {
    fn default() -> Self {
        Self::new(Config::default())
    }
}

impl Client {
    /// Create a new port mapping client.
    pub fn new(config: Config) -> Self {
        Self::with_metrics(config, Default::default())
    }

    /// Creates a new port mapping client with a previously created metrics collector.
    pub fn with_metrics(config: Config, metrics: Arc<Metrics>) -> Self {
        let (service_tx, service_rx) = mpsc::channel(SERVICE_CHANNEL_CAPACITY);

        let (service, watcher, info) =
            Service::new(config, None, service_rx, None, None, metrics.clone());

        let binding_state = service.binding_tx.subscribe();
        let mapping_snapshot = service.snapshot_tx.subscribe();
        let release_failed = service.release_failed.clone();
        let handle = AbortOnDropHandle::new(tokio::spawn(
            async move { service.run().await }.instrument(info_span!("portmapper.service")),
        ));

        Client {
            port_mapping: watcher,
            mapping_info: info,
            service_tx,
            metrics,
            binding_state,
            mapping_snapshot,
            service: Arc::new(ServiceHandle {
                _abort_on_drop: Some(handle),
                join: Mutex::new(None),
                tasks: None,
                shutdown_failed: Default::default(),
                release_failed,
                stop: None,
                control: None,
                active: Arc::new(AtomicU8::new(ACTIVE)),
            }),
        }
    }

    /// Creates a client whose port mapping traffic is pinned to `binding`.
    ///
    /// The binding is checked before any I/O. Such a client only sends from
    /// [`GatewayBinding::local_addr`] on [`GatewayBinding::interface`] to
    /// [`GatewayBinding::gateway_addr`]: it never searches for another gateway, never uses the
    /// default route and never falls back to an unbound socket. Only Linux IPv4 UDP is supported.
    ///
    /// A bound client keeps the task of its service, so [`Client::shutdown`] can end it and
    /// release the mapping. It also needs a tokio runtime.
    pub fn new_bound(config: Config, binding: GatewayBinding) -> Result<Self, BindingError> {
        Self::new_bound_with_route(config, binding, GatewayRoute::Default)
    }

    /// Creates a bound client with an explicit route validation policy.
    pub fn new_bound_with_route(
        config: Config,
        binding: GatewayBinding,
        route: GatewayRoute,
    ) -> Result<Self, BindingError> {
        Self::new_bound_inner(config, binding, None, route)
    }

    /// Creates a bound client using host-provided controlled I/O. Missing capabilities fail closed.
    /// The factory is transport plumbing; it is not itself authorization.
    pub fn new_bound_controlled(
        config: Config,
        binding: GatewayBinding,
        factory: Arc<dyn igd_next::aio::controlled::Factory>,
    ) -> Result<Self, BindingError> {
        Self::new_bound_controlled_with_route(config, binding, factory, GatewayRoute::Default)
    }

    /// Creates a controlled bound client with an explicit route validation policy.
    pub fn new_bound_controlled_with_route(
        config: Config,
        binding: GatewayBinding,
        factory: Arc<dyn igd_next::aio::controlled::Factory>,
        route: GatewayRoute,
    ) -> Result<Self, BindingError> {
        Self::new_bound_inner(config, binding, Some(factory), route)
    }

    fn new_bound_inner(
        config: Config,
        binding: GatewayBinding,
        factory: Option<Arc<dyn igd_next::aio::controlled::Factory>>,
        route: GatewayRoute,
    ) -> Result<Self, BindingError> {
        if !cfg!(target_os = "linux") {
            return Err(e!(BindingError::UnsupportedPlatform));
        }
        // validate before any socket exists
        if let Err(report) = binding.validate() {
            return Err(e!(BindingError::InvalidBinding { reason: report }));
        }

        if !matches!(config.protocol, Protocol::Udp) {
            return Err(e!(BindingError::UnsupportedTransport));
        }

        if tokio::runtime::Handle::try_current().is_err() {
            return Err(e!(BindingError::NoRuntime));
        }

        let (service_tx, service_rx) = mpsc::channel(BOUND_CHANNEL_CAPACITY);
        let (control, control_rx) = watch::channel(Control::Run);
        let (stop, stop_rx) = watch::channel(false);
        let metrics: Arc<Metrics> = Default::default();

        let (mut service, watcher, info) = Service::new(
            config,
            Some(Arc::new(binding)),
            service_rx,
            Some(control_rx),
            Some(stop_rx),
            metrics.clone(),
        );

        service.io_factory = factory;
        service.gateway_route = route;
        let binding_state = service.binding_tx.subscribe();
        let mapping_snapshot = service.snapshot_tx.subscribe();
        service.listener = Some(
            network::start(
                service.bound.as_ref().expect("bound client").clone(),
                route,
                service.binding_tx.clone(),
                service.active.clone(),
                service.tasks.as_ref(),
                service.io_factory.is_none(),
            )
            .map_err(|_| e!(BindingError::NetworkEvents))?,
        );
        service.network_managed = true;
        let active = service.active.clone();
        let tasks = service.tasks.clone();
        let release_failed = service.release_failed.clone();
        let handle = tokio::spawn(
            async move { service.run().await }.instrument(info_span!("portmapper.service.bound")),
        );

        Ok(Client {
            port_mapping: watcher,
            mapping_info: info,
            service_tx,
            metrics,
            binding_state,
            mapping_snapshot,
            service: Arc::new(ServiceHandle {
                _abort_on_drop: None,
                join: Mutex::new(Some(handle)),
                tasks,
                shutdown_failed: Default::default(),
                release_failed,
                stop: Some(stop),
                control: Some(control),
                active,
            }),
        })
    }

    /// Request a probe to the port mapping protocols.
    ///
    /// Returns the [`oneshot::Receiver`] used to obtain the result of the probe.
    pub fn probe(&self) -> oneshot::Receiver<Result<ProbeOutput, ProbeError>> {
        let (result_tx, result_rx) = oneshot::channel();

        if let Err(e) = self.service_tx.try_send(Message::Probe { result_tx }) {
            use mpsc::error::TrySendError::*;

            // recover the sender and return the error there
            let (result_tx, e) = match e {
                Full(Message::Probe { result_tx }) => (result_tx, e!(ProbeError::ChannelFull)),
                Closed(Message::Probe { result_tx }) => (result_tx, e!(ProbeError::ChannelClosed)),
                Full(_) | Closed(_) => unreachable!("Sent value is a probe."),
            };

            // sender was just created. If it's dropped we have two send error and are likely
            // shutting down
            // NOTE: second Err is infallible match due to being the sent value
            if let Err(Err(e)) = result_tx.send(Err(e)) {
                trace!("Failed to request probe: {e}")
            }
        }
        result_rx
    }

    /// Try to get a mapping for the last local port if there isn't one already.
    pub fn procure_mapping(&self) {
        // requester can't really do anything with this error if returned, so we log it
        if let Err(e) = self.service_tx.try_send(Message::ProcureMapping) {
            trace!("Failed to request mapping {e}")
        }
    }

    /// Update the local port.
    ///
    /// If the port changes, this will trigger a port mapping attempt. If the service queue is
    /// full or closed, the update is ignored and a deactivated client stays deactivated.
    pub fn update_local_port(&self, local_port: NonZeroU16) {
        // Reserve space before changing control, but publish Run before delivering the message
        // so the service cannot discard the new port as work queued before deactivation.
        let permit = match self.service_tx.try_reserve() {
            Ok(permit) => permit,
            Err(e) => {
                trace!("Failed to update local port {e}");
                return;
            }
        };
        if let Some(control) = self.service.control.as_ref() {
            control.send_replace(Control::Run);
        }
        permit.send(Message::UpdateLocalPort {
            local_port: Some(local_port),
        });
    }

    /// Deactivate port mapping.
    pub fn deactivate(&self) {
        // a bound client releases out of band, so a full work queue cannot delay it
        if let Some(control) = self.service.control.as_ref() {
            self.service.active.fetch_max(INACTIVE, Ordering::AcqRel);
            control.send_replace(Control::Deactivate);
            return;
        }
        // requester can't really do anything with this error if returned, so we log it
        if let Err(e) = self
            .service_tx
            .try_send(Message::UpdateLocalPort { local_port: None })
        {
            trace!("Failed to deactivate port mapping {e}")
        }
    }

    /// Watch the external address for changes in the mappings.
    pub fn watch_external_address(&self) -> watch::Receiver<Option<SocketAddrV4>> {
        self.port_mapping.clone()
    }

    /// Watch what is known about the current mapping.
    ///
    /// The slot is cleared as soon as the mapping is being released, so a stale mapping is never
    /// reported as current.
    pub fn watch_mapping_info(&self) -> watch::Receiver<Option<MappingInfo>> {
        self.mapping_info.clone()
    }

    /// Latest binding fence. This getter does not query the OS or wait for the service.
    pub fn binding_state(&self) -> BindingState {
        let mut state = read_binding(&self.binding_state);
        if self.service.active.load(Ordering::Acquire) != ACTIVE {
            state.valid = false;
        }
        state
    }

    /// Clones the live binding fence without retaining the service owner.
    ///
    /// Background publishers must read the state immediately before each PUT, then check that the
    /// watcher is not closed: reject an invalid state or a revision different from the approved
    /// mapping snapshot. Checking open before reading the cached state is not sufficient.
    /// A Node sample or a lease deadline alone is not an event fence.
    pub fn watch_binding_state(&self) -> watch::Receiver<BindingState> {
        self.binding_state.clone()
    }

    /// Watch mapping facts atomically paired with their request's binding revision.
    pub fn watch_mapping_snapshot(&self) -> watch::Receiver<MappingSnapshot> {
        self.mapping_snapshot.clone()
    }

    fn shutdown_result(&self) -> Result<(), BindingError> {
        let timed_out = self.service.shutdown_failed.load(Ordering::Relaxed);
        let release_failed = self.service.release_failed.load(Ordering::Acquire);
        if timed_out {
            Err(e!(BindingError::ShutdownTimeout))
        } else if release_failed {
            // The service owned a mapping it could not release; a clean stop would hide it.
            Err(e!(BindingError::ReleaseFailed))
        } else {
            Ok(())
        }
    }

    /// Stops the service of a bound client and releases its mapping.
    ///
    /// Returns once the service task and its work have ended. Clones share the same service, so a
    /// call that arrives while the service is still being torn down waits for the same teardown
    /// instead of reporting a service that is still running as stopped. If the service does not
    /// end within its deadline it is aborted and an error is returned; the task is never detached
    /// and `Ok` is never faked. A mapping the service owned but could not release is reported as
    /// [`BindingError::ReleaseFailed`], also for every later stop.
    pub async fn shutdown(&self) -> Result<(), BindingError> {
        let Some(stop) = self.service.stop.as_ref() else {
            return Err(e!(BindingError::NotBound));
        };
        // a stop is final: no later control write can revive the service
        self.service.active.store(STOPPED, Ordering::Release);
        stop.send_replace(true);

        // Keep ownership in the slot while awaiting: cancellation of this future must not detach.
        let deadline = tokio::time::Instant::now() + SHUTDOWN_TIMEOUT;
        let mut join = tokio::time::timeout_at(deadline, self.service.join.lock())
            .await
            .map_err(|_| e!(BindingError::ShutdownTimeout))?;
        let Some(handle) = join.as_mut() else {
            return self.shutdown_result();
        };

        match tokio::time::timeout_at(deadline, &mut *handle).await {
            Ok(Ok(())) => {
                join.take();
                self.shutdown_result()
            }
            Ok(Err(err)) => {
                debug!("the port mapping service ended with {err}");
                join.take();
                self.service
                    .shutdown_failed
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                Err(e!(BindingError::ShutdownTimeout))
            }
            Err(_) => {
                handle.abort();
                self.service
                    .shutdown_failed
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                Err(e!(BindingError::ShutdownTimeout))
            }
        }
    }

    /// Stops a bound service and waits for its locally owned work to be destroyed.
    ///
    /// Unlike [`Client::shutdown`], this has no deadline and does not abort the service. The
    /// caller must keep driving the Tokio runtime; waiting may take indefinitely. Cancelling this
    /// future leaves ownership with the shared client, so another call can continue waiting.
    ///
    /// Both success and a remembered shutdown error are returned only after the service task has
    /// been joined and its tracked futures and unclaimed outputs have been destroyed. A mapping the
    /// service could not release is reported as [`BindingError::ReleaseFailed`] here too.
    ///
    /// This is not a join of each child task, proof of remote mapping deletion, or a guarantee that
    /// external clients, I/O factories, or their main sockets have been released.
    pub async fn shutdown_and_wait(&self) -> Result<(), BindingError> {
        let Some(stop) = self.service.stop.as_ref() else {
            return Err(e!(BindingError::NotBound));
        };
        self.service.active.store(STOPPED, Ordering::Release);
        stop.send_replace(true);

        // Keep both the handle and the shared owner intact if this wait is cancelled.
        let mut join = self.service.join.lock().await;
        if let Some(handle) = join.as_mut() {
            if let Err(err) = handle.await {
                debug!("the port mapping service ended with {err}");
                self.service
                    .shutdown_failed
                    .store(true, std::sync::atomic::Ordering::Relaxed);
            }
            join.take();
        }
        // Even a caller finding an empty handle slot must finish a previously cancelled wait.
        if let Some(tasks) = self.service.tasks.as_ref() {
            tasks.close();
            tasks.wait().await;
        }
        self.shutdown_result()
    }

    /// Returns the metrics collected by the service.
    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }
}

/// Port mapping protocol information obtained during a probe.
#[derive(Debug)]
struct Probe {
    /// When was the probe last updated.
    last_probe: Instant,
    /// The last [`upnp::Gateway`] and when was it last seen.
    last_upnp_gateway_addr: Option<(upnp::Gateway, Instant)>,
    /// Last time PCP was seen.
    last_pcp: Option<Instant>,
    /// Last time NAT-PMP was seen.
    last_nat_pmp: Option<Instant>,
    /// One observed failure from the latest probe when no protocol is available.
    failure: Option<MappingFailureKind>,
}

impl Probe {
    /// An empty probe set to `now`.
    fn empty() -> Self {
        Self {
            last_probe: Instant::now(),
            last_upnp_gateway_addr: None,
            last_pcp: None,
            last_nat_pmp: None,
            failure: None,
        }
    }
    /// Create a new probe based on a previous output.
    async fn from_output(
        config: Config,
        output: ProbeOutput,
        local_ip: Ipv4Addr,
        gateway: Ipv4Addr,
        bound: Option<Arc<GatewayBinding>>,
        guard: Option<RequestGuard>,
        metrics: Arc<Metrics>,
    ) -> Probe {
        let ProbeOutput { upnp, pcp, nat_pmp } = output;
        let Config {
            enable_upnp,
            enable_pcp,
            enable_nat_pmp,
            protocol: _,
        } = config;
        let mut upnp_probing_task = util::MaybeFuture {
            inner: (enable_upnp && !upnp).then(|| {
                let metrics = metrics.clone();
                let bound = bound.clone();
                let guard = guard.clone();
                Box::pin(async move {
                    upnp::probe_available(&metrics, bound.as_deref(), guard.as_ref())
                        .await
                        .map(|addr| (addr, Instant::now()))
                })
            }),
        };

        let mut pcp_probing_task = util::MaybeFuture {
            inner: (enable_pcp && !pcp).then(|| {
                let metrics = metrics.clone();
                let bound = bound.clone();
                let guard = guard.clone();
                Box::pin(async move {
                    metrics.pcp_probes.inc();
                    pcp::probe_available(local_ip, gateway, bound.as_deref(), guard.as_ref())
                        .await
                        .map(|()| Instant::now())
                })
            }),
        };

        let mut nat_pmp_probing_task = util::MaybeFuture {
            inner: (enable_nat_pmp && !nat_pmp).then(|| {
                let bound = bound.clone();
                let guard = guard.clone();
                Box::pin(async move {
                    nat_pmp::probe_available(local_ip, gateway, bound.as_deref(), guard.as_ref())
                        .await
                        .map(|()| Instant::now())
                })
            }),
        };

        if upnp_probing_task.inner.is_some() {
            metrics.upnp_probes.inc();
        }

        let mut upnp_done = upnp_probing_task.inner.is_none();
        let mut pcp_done = pcp_probing_task.inner.is_none();
        let mut nat_pmp_done = nat_pmp_probing_task.inner.is_none();

        let mut probe = Probe::empty();
        let (mut pcp_failure, mut nat_pmp_failure, mut upnp_failure) = (None, None, None);

        while !upnp_done || !pcp_done || !nat_pmp_done {
            tokio::select! {
                result = &mut upnp_probing_task, if !upnp_done => {
                    trace!("tick: upnp probe ready");
                    match result {
                        Ok(gateway) => probe.last_upnp_gateway_addr = Some(gateway),
                        Err(error) => upnp_failure = Some(mapping::upnp_failure_kind(&error)),
                    }
                    upnp_done = true;
                },
                result = &mut nat_pmp_probing_task, if !nat_pmp_done => {
                    trace!("tick: nat_pmp probe ready");
                    match result {
                        Ok(seen) => probe.last_nat_pmp = Some(seen),
                        Err(error) => nat_pmp_failure = Some(mapping::nat_pmp_failure_kind(&error)),
                    }
                    nat_pmp_done = true;
                },
                result = &mut pcp_probing_task, if !pcp_done => {
                    trace!("tick: pcp probe ready");
                    match result {
                        Ok(seen) => probe.last_pcp = Some(seen),
                        Err(error) => pcp_failure = Some(mapping::pcp_failure_kind(&error)),
                    }
                    pcp_done = true;
                },
            }
        }

        if probe.last_upnp_gateway_addr.is_none()
            && probe.last_pcp.is_none()
            && probe.last_nat_pmp.is_none()
        {
            // Keep one observed failure until update rechecks cached availability.
            probe.failure = pcp_failure.or(nat_pmp_failure).or(upnp_failure);
        }
        probe
    }

    /// Returns a [`ProbeOutput`] indicating which services can be considered available.
    fn output(&self) -> ProbeOutput {
        let now = Instant::now();

        // check if the last UPnP gateway is valid
        let upnp = self
            .last_upnp_gateway_addr
            .as_ref()
            .map(|(_gateway_addr, last_probed)| *last_probed + AVAILABILITY_TRUST_DURATION > now)
            .unwrap_or_default();

        let pcp = self
            .last_pcp
            .as_ref()
            .map(|last_probed| *last_probed + AVAILABILITY_TRUST_DURATION > now)
            .unwrap_or_default();

        let nat_pmp = self
            .last_nat_pmp
            .as_ref()
            .map(|last_probed| *last_probed + AVAILABILITY_TRUST_DURATION > now)
            .unwrap_or_default();

        ProbeOutput { upnp, pcp, nat_pmp }
    }

    /// Updates a probe with the `Some` values of another probe that is _assumed_ newer.
    fn update(&mut self, probe: Probe, metrics: &Arc<Metrics>) {
        let Probe {
            last_probe,
            last_upnp_gateway_addr,
            last_pcp,
            last_nat_pmp,
            failure,
        } = probe;
        if last_upnp_gateway_addr.is_some() {
            metrics.upnp_available.inc();
            let new_gateway = last_upnp_gateway_addr
                .as_ref()
                .map(|(addr, _last_seen)| addr);
            let old_gateway = self
                .last_upnp_gateway_addr
                .as_ref()
                .map(|(addr, _last_seen)| addr);
            if new_gateway != old_gateway {
                metrics.upnp_gateway_updated.inc();
                debug!(
                    "upnp gateway changed {:?} -> {:?}",
                    old_gateway
                        .map(|gw| gw.to_string())
                        .unwrap_or("None".into()),
                    new_gateway
                        .map(|gw| gw.to_string())
                        .unwrap_or("None".into())
                )
            };
            self.last_upnp_gateway_addr = last_upnp_gateway_addr;
        }
        if last_pcp.is_some() {
            metrics.pcp_available.inc();
            self.last_pcp = last_pcp;
        }
        if last_nat_pmp.is_some() {
            self.last_nat_pmp = last_nat_pmp;
        }

        self.last_probe = last_probe;
        let output = self.output();
        self.failure = if output.upnp || output.pcp || output.nat_pmp {
            None
        } else {
            failure
        };
    }
}

// mainly to make clippy happy
type ProbeResult = Result<ProbeOutput, ProbeError>;

/// Which protocol a mapping task should use.
// the UPnP variant lives for one mapping attempt only
#[allow(clippy::large_enum_variant)]
enum Strategy {
    /// PCP.
    Pcp,
    /// NAT-PMP.
    NatPmp,
    /// UPnP, with the gateway and external port to prefer.
    Upnp {
        gateway: Option<upnp::Gateway>,
        external_port: Option<NonZeroU16>,
    },
}

#[derive(Debug, Clone, Copy)]
enum MappingTaskKind {
    Create,
    Renew,
}

/// A port mapping client.
#[derive(derive_more::Debug)]
pub struct Service {
    config: Config,
    /// Trusted egress of a bound client. It never changes while the client exists.
    bound: Option<Arc<GatewayBinding>>,
    /// Allocated only for bound services and shared with their client owner.
    tasks: Option<TaskTracker>,
    io_factory: Option<Arc<dyn igd_next::aio::controlled::Factory>>,
    /// Local port to map.
    local_port: Option<NonZeroU16>,
    /// Channel over which the service is informed of messages.
    ///
    /// The service will stop when all senders are gone.
    rx: mpsc::Receiver<Message>,
    /// Out-of-band control of a bound client.
    control: Option<watch::Receiver<Control>>,
    /// Monotonic stop flag of a bound client.
    stop: Option<watch::Receiver<bool>>,
    /// Currently active mapping.
    current_mapping: CurrentMapping,
    /// The most recent mapping details, kept for subscribers.
    info_tx: watch::Sender<Option<MappingInfo>>,
    snapshot_tx: watch::Sender<MappingSnapshot>,
    binding_tx: watch::Sender<BindingState>,
    binding_rx: watch::Receiver<BindingState>,
    listener: Option<network::Listener>,
    network_managed: bool,
    gateway_route: GatewayRoute,
    active: Arc<AtomicU8>,
    /// Shared with the client owner: an owned mapping was not released during stop.
    ///
    /// Only an explicit deactivation and the terminal teardown set it. A stale discard during
    /// live operation keeps its existing recovery and is not reported as a stop failure.
    release_failed: Arc<AtomicBool>,
    probe_task_revision: u64,
    probe_task_port: Option<NonZeroU16>,
    binding_revision: u64,
    mapping_task_revision: u64,
    /// Last updated probe.
    full_probe: Probe,
    /// Task attempting to get a port mapping.
    ///
    /// This task will be cancelled if a request to set the local port arrives before it's
    /// finished.
    mapping_task: Option<task::Task<Result<mapping::Mapping, mapping::Error>>>,
    mapping_pending: Option<nat_pmp::Pending>,
    /// Local port the in-flight mapping task was started for.
    mapping_task_port: Option<NonZeroU16>,
    /// Kind of the one owned mapping task; absent when no task can report success.
    mapping_task_kind: Option<MappingTaskKind>,
    /// One cancellable retry deadline, also used to recover a lost default mapping.
    retry_at: Option<tokio::time::Instant>,
    retry_delay: Duration,
    retry_external: Option<(Ipv4Addr, NonZeroU16)>,
    /// Task probing the necessary protocols.
    ///
    /// Requests for a probe that arrive while this task is still in progress will receive the same
    /// result.
    probing_task: Option<(task::Task<Probe>, Vec<oneshot::Sender<ProbeResult>>)>,
    /// Description registered with UPnP.
    #[debug(skip)]
    description: String,
    metrics: Arc<Metrics>,
}

impl Drop for Service {
    fn drop(&mut self) {
        if self.bound.is_some() {
            self.active.store(STOPPED, Ordering::Release);
            self.binding_tx.send_modify(BindingState::invalidate);
        }
    }
}

impl Service {
    fn new(
        config: Config,
        bound: Option<Arc<GatewayBinding>>,
        rx: mpsc::Receiver<Message>,
        control: Option<watch::Receiver<Control>>,
        stop: Option<watch::Receiver<bool>>,
        metrics: Arc<Metrics>,
    ) -> (
        Self,
        watch::Receiver<Option<SocketAddrV4>>,
        watch::Receiver<Option<MappingInfo>>,
    ) {
        let (current_mapping, watcher) = CurrentMapping::new(metrics.clone());
        let (info_tx, info) = watch::channel(None);
        let (snapshot_tx, _) = watch::channel(MappingSnapshot {
            revision: 0,
            info: None,
            mapping_scope: None,
            info_sequence: 0,
            failure: None,
            failure_counts: MappingFailureCounts::default(),
        });
        let (binding_tx, binding_rx) = watch::channel(BindingState {
            revision: 0,
            valid: bound.is_none(),
        });
        let mut full_probe = Probe::empty();
        if let Some(in_the_past) = full_probe
            .last_probe
            .checked_sub(AVAILABILITY_TRUST_DURATION)
        {
            // we want to do a first full probe, so set is as expired on start-up
            full_probe.last_probe = in_the_past;
        }
        // a bound client tags its UPnP entries, so it never touches an entry of another client
        let description = if bound.is_some() {
            upnp::ownership_tag()
        } else {
            upnp::PORT_MAPPING_DESCRIPTION.to_string()
        };
        let tasks = bound.as_ref().map(|_| TaskTracker::new());
        let service = Service {
            config,
            bound,
            tasks,
            io_factory: None,
            local_port: None,
            rx,
            control,
            stop,
            current_mapping,
            info_tx,
            snapshot_tx,
            binding_tx,
            binding_rx,
            listener: None,
            network_managed: false,
            gateway_route: GatewayRoute::Default,
            active: Arc::new(AtomicU8::new(ACTIVE)),
            release_failed: Arc::new(AtomicBool::new(false)),
            probe_task_revision: 0,
            probe_task_port: None,
            binding_revision: 0,
            mapping_task_revision: 0,
            full_probe,
            mapping_task: None,
            mapping_pending: None,
            mapping_task_port: None,
            mapping_task_kind: None,
            retry_at: None,
            retry_delay: RETRY_MIN,
            retry_external: None,
            probing_task: None,
            description,
            metrics,
        };

        (service, watcher, info)
    }

    fn publish_info(&self, mapping: Option<&mapping::Mapping>) -> bool {
        let mut snapshot = self.snapshot_tx.borrow().clone();
        if mapping.is_some() {
            let Some(sequence) = snapshot.info_sequence.checked_add(1) else {
                return false;
            };
            snapshot.info_sequence = sequence;
        }
        snapshot.revision = self.binding_revision;
        let info = mapping.map(mapping::Mapping::info);
        snapshot.mapping_scope = mapping.and_then(mapping::Mapping::mapping_scope);
        snapshot.info = info.clone();
        snapshot.failure = None;
        self.snapshot_tx.send_replace(snapshot);
        self.info_tx.send_replace(info);
        true
    }

    fn publish_failure(&self, kind: MappingFailureKind, port: Option<NonZeroU16>, revision: u64) {
        if port.is_none()
            || port != self.local_port
            || revision != self.binding_revision
            || !self.binding_valid()
            || self.active.load(Ordering::Acquire) != ACTIVE
        {
            return;
        }
        self.snapshot_tx.send_modify(|snapshot| {
            snapshot.revision = revision;
            snapshot.failure = Some(kind);
            let count = match kind {
                MappingFailureKind::Timeout => &mut snapshot.failure_counts.timeout,
                MappingFailureKind::Refused => &mut snapshot.failure_counts.refused,
                MappingFailureKind::Unsupported => &mut snapshot.failure_counts.unsupported,
                MappingFailureKind::Other => &mut snapshot.failure_counts.other,
            };
            *count = count.saturating_add(1);
        });
    }

    fn binding_valid(&self) -> bool {
        let state = *self.binding_tx.borrow();
        self.bound.is_none()
            || (self.active.load(Ordering::Acquire) == ACTIVE
                && state.valid
                && state.revision == self.binding_revision
                && state.revision != u64::MAX)
    }

    fn request_guard(&self) -> Option<RequestGuard> {
        self.bound.as_ref()?;
        let reader = self.binding_tx.subscribe();
        let active = self.active.clone();
        let revision = self.binding_revision;
        let guard = RequestGuard::new(move || {
            let state = read_binding(&reader);
            if state.valid
                && state.revision == revision
                && revision != u64::MAX
                && active.load(Ordering::Acquire) == ACTIVE
            {
                Ok(())
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "binding authorization was revoked",
                ))
            }
        });
        Some(match &self.io_factory {
            Some(factory) => guard.with_io(factory.clone()),
            None => guard,
        })
    }

    async fn binding_changed(&mut self) {
        let state = *self.binding_rx.borrow_and_update();
        if state.revision != self.binding_revision || !state.valid {
            let deadline = Instant::now() + RELEASE_TIMEOUT;
            // The listener already fenced readers; clear publication before any cancellation/release.
            self.binding_revision = state.revision;
            let old_mapping = self.withdraw_mapping();
            self.retry_at = None;
            self.retry_delay = RETRY_MIN;
            // A new binding starts from a first creation; the old revision's port is no anchor.
            self.retry_external = None;
            self.full_probe = Probe::empty();
            self.cancel_mapping(deadline, false).await;
            if let Some((task, waiters)) = self.probing_task.take() {
                task.abort_handle().abort();
                let _ = task.await;
                for tx in waiters {
                    let _ = tx.send(Err(e!(ProbeError::NoGateway)));
                }
            }
            if let Some(old_mapping) = old_mapping {
                self.release_discarded(old_mapping, deadline).await;
            }
        }
        if self.binding_valid() && self.local_port.is_some() {
            self.schedule_retry();
        }
    }

    /// Withdraws every publication while preserving the old owner for ordered cleanup.
    fn withdraw_mapping(&mut self) -> Option<mapping::Mapping> {
        self.publish_info(None);
        self.current_mapping.update(None)
    }

    fn take_pending(&mut self) -> Result<Option<nat_pmp::Mapping>, ()> {
        let Some(pending) = self.mapping_pending.take() else {
            return Ok(None);
        };
        match pending.lock() {
            Ok(mut slot) => Ok(slot.take()),
            Err(_) => {
                tracing::warn!("NAT-PMP provisional mapping slot poisoned");
                Err(())
            }
        }
    }

    async fn cancel_mapping(&mut self, deadline: Instant, report_failures: bool) {
        self.mapping_task_port = None;
        self.mapping_task_kind = None;
        let result = if let Some(task) = self.mapping_task.take() {
            task.abort_handle().abort();
            Some(task.await)
        } else {
            None
        };
        let pending = self.take_pending();
        let released = match result {
            Some(Ok(Ok(mapping))) => self.release_discarded(mapping, deadline).await,
            _ => match pending {
                Ok(Some(mapping)) => {
                    let provisional = mapping::Mapping::NatPmp(mapping);
                    self.release_discarded(provisional, deadline).await
                }
                Ok(None) => true,
                // A poisoned provisional slot may still hold a confirmed lease.
                Err(()) => false,
            },
        };
        if report_failures && !released {
            self.release_failed.store(true, Ordering::Release);
        }
    }

    /// Releases a mapping that will not be used, with a deadline.
    ///
    /// Such a mapping already exists on the gateway, so it is released instead of leaking there
    /// until its lease runs out. Returns `true` only when the release completed. A caller that ends
    /// the client for good must report `false`; a live-operation discard keeps its own recovery.
    async fn release_discarded(&self, mapping: mapping::Mapping, deadline: Instant) -> bool {
        if Instant::now() >= deadline {
            debug!("teardown budget exhausted before releasing unused mapping");
            return false;
        }
        let bound = self.bound.clone();
        match tokio::time::timeout_at(deadline.into(), mapping.release(bound.as_deref())).await {
            Ok(Ok(())) => true,
            Ok(Err(e)) => {
                debug!("failed to release an unused mapping {e}");
                false
            }
            Err(_) => {
                debug!("timed out releasing an unused mapping");
                false
            }
        }
    }

    async fn run(mut self) {
        debug!("portmap starting");
        loop {
            let retry_at = self.retry_at;
            tokio::select! {
                // control comes first, so a full work queue or a busy service cannot delay it
                biased;
                stopped = wait_stop(&mut self.stop) => {
                    if stopped {
                        trace!("tick: stop");
                        break;
                    }
                }
                control = wait_control(&mut self.control) => {
                    trace!("tick: control {control:?}");
                    match control {
                        Some(Control::Deactivate) => self.update_local_port(None).await,
                        Some(Control::Run) => {}
                        // every client is gone, so there is nothing left to do
                        None => break,
                    }
                }
                changed = self.binding_rx.changed(), if self.bound.is_some() => {
                    if changed.is_err() { break; }
                    self.binding_changed().await;
                }
                msg = self.rx.recv() => {
                    trace!("tick: msg {msg:?}");
                    match msg {
                        Some(msg) => {
                            self.handle_msg(msg).await;
                        },
                        None => {
                            debug!("portmap service channel dropped. Likely shutting down.");
                            break;
                        }
                    }
                }
                mapping_result = util::MaybeFuture{ inner: self.mapping_task.as_mut() } => {
                    trace!("tick: mapping ready");
                    // regardless of outcome, the task is finished, clear it
                    self.mapping_task = None;
                    // there isn't really a way to react to a join error here. Flatten it to make
                    // it easier to work with
                    self.on_mapping_result(mapping_result).await;
                }
                probe_result = util::MaybeFuture{ inner: self.probing_task.as_mut().map(|(fut, _rec)| fut) } => {
                    trace!("tick: probe ready");
                    // retrieve the receivers and clear the task
                    let receivers = self.probing_task.take().expect("is some").1;
                    let probe_result = probe_result.map_err(|e| e!(ProbeError::Join { is_panic: e.is_panic(), is_cancelled: e.is_cancelled() }));
                    self.on_probe_result(probe_result, receivers);
                }
                _ = async {
                    match retry_at {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending().await,
                    }
                } => self.retry_mapping(),
                Some(event) = self.current_mapping.next() => {
                    trace!("tick: mapping event {event:?}");
                    match event {
                        current_mapping::Event::Renew { external_ip, external_port } => {
                            self.renew_mapping(external_ip, external_port);
                        },
                        current_mapping::Event::Expired { external_ip, external_port } => {
                            // the mapping is gone, so the published facts are gone too
                            self.publish_info(None);
                            self.get_mapping(Some((external_ip, external_port)));
                        },
                    }
                }
            }
        }
        self.shutdown().await;
    }

    /// Ends the service for good.
    ///
    /// The published facts are cleared first, then the work tasks are cancelled and joined, and
    /// only then is the mapping released. The joins have no deadline of their own: a cancelled
    /// task is awaited until its future is dropped, so all request sockets are closed before this
    /// returns. Only the release shares [`TEARDOWN_BUDGET`]; the teardown as a whole is bounded by
    /// the caller's [`SHUTDOWN_TIMEOUT`], which aborts this task and reports a timeout instead of a
    /// clean stop when a join does not fit.
    async fn shutdown(mut self) {
        let deadline = Instant::now() + TEARDOWN_BUDGET;
        if self.bound.is_some() {
            self.active.store(STOPPED, Ordering::Release);
            self.binding_tx.send_modify(BindingState::invalidate);
        }
        let old_mapping = self.withdraw_mapping();
        if let Some(listener) = self.listener.take() {
            listener.stop().await;
        }

        // Tracked request tasks must stay abortable async, or this join has no bound.
        self.cancel_mapping(deadline, self.bound.is_some()).await;

        if let Some((task, waiters)) = self.probing_task.take() {
            task.abort_handle().abort();
            // Await the join, so no probe request socket outlives this call.
            let _ = task.await;
            for tx in waiters {
                let _ = tx.send(Err(e!(ProbeError::ChannelClosed)));
            }
        }

        if let Some(old_mapping) = old_mapping {
            // The owned release is part of the teardown, so a failure must not look like a clean
            // stop. A successful stop leaves the flag clear.
            let released = self.release_discarded(old_mapping, deadline).await;
            if self.bound.is_some() && !released {
                self.release_failed.store(true, Ordering::Release);
            }
        }
    }

    fn on_probe_result(
        &mut self,
        result: Result<Probe, ProbeError>,
        receivers: Vec<oneshot::Sender<ProbeResult>>,
    ) {
        let port = self.probe_task_port.take();
        let result = if !self.binding_valid() || self.probe_task_revision != self.binding_revision {
            Err(e!(ProbeError::NoGateway))
        } else {
            result
        };
        if matches!(
            &result,
            Err(ProbeError::Join {
                is_cancelled: false,
                ..
            })
        ) && self.current_mapping.current().is_none()
            && self.mapping_task.is_none()
        {
            self.publish_failure(MappingFailureKind::Other, port, self.probe_task_revision);
        }
        let result = result.map(|probe| {
            self.full_probe.update(probe, &self.metrics);
            // Unbound clients retain the upstream gateway assumptions; bound epochs are fenced above.
            let output = self.full_probe.output();
            if !output.upnp
                && !output.pcp
                && !output.nat_pmp
                && self.current_mapping.current().is_none()
                && self.mapping_task.is_none()
                && let Some(failure) = self.full_probe.failure
            {
                self.publish_failure(failure, port, self.probe_task_revision);
            }
            trace!(?output, "probe output");
            output
        });
        for tx in receivers {
            // ignore the error. If the receiver is no longer there we don't really care
            let _ = tx.send(result.clone());
        }
        if (self.bound.is_some() || self.retry_external.is_some())
            && self.local_port.is_some()
            && self.current_mapping.current().is_none()
            && self.mapping_task.is_none()
            && self.retry_at.is_none()
        {
            if !result
                .as_ref()
                .is_ok_and(|output| output.upnp || output.pcp || output.nat_pmp)
            {
                self.schedule_retry();
            } else {
                self.get_mapping(self.retry_external);
            }
        }
    }

    /// Retry in this service, not a detached task or another queued message.
    fn schedule_retry(&mut self) {
        if (self.bound.is_some()
            || (self.retry_external.is_some() && self.current_mapping.current().is_none()))
            && self.binding_valid()
            && self.local_port.is_some()
            && self.retry_at.is_none()
        {
            self.retry_at = Some(tokio::time::Instant::now() + self.retry_delay);
            self.retry_delay = (self.retry_delay * 2).min(RETRY_MAX);
        }
    }

    fn retry_mapping(&mut self) {
        self.retry_at = None;
        if let Some((ip, port)) = self.current_mapping.external() {
            // Keep the existing mapping's protocol and nonce until its lease really expires.
            self.renew_mapping(ip, port);
        } else {
            // Reset cached availability before retrying; bound clients retain their immutable binding.
            self.full_probe = Probe::empty();
            self.full_probe.last_probe = Instant::now()
                .checked_sub(AVAILABILITY_TRUST_DURATION)
                .unwrap_or_else(Instant::now);
            if self.bound.is_none() && self.retry_external.is_some() {
                let (tx, _rx) = oneshot::channel();
                self.probe_request(tx);
                if self.probing_task.is_none() {
                    self.schedule_retry();
                }
            } else {
                self.get_mapping(self.retry_external);
            }
        }
    }

    async fn on_mapping_result(
        &mut self,
        result: Result<Result<mapping::Mapping, mapping::Error>, tokio::task::JoinError>,
    ) {
        // a result of a task that was started for an older local port is not a fact of the current
        // generation, so it is not published
        let port = self.mapping_task_port.take();
        let kind = self.mapping_task_kind.take();
        let deadline = Instant::now() + RELEASE_TIMEOUT;
        let pending = self.take_pending();
        let uncertain = pending.is_err()
            || pending.as_ref().is_ok_and(Option::is_some)
            || matches!(&result, Ok(Err(error)) if error.lease_uncertain());
        if !matches!(&result, Ok(Ok(_)))
            && uncertain
            && matches!(kind, Some(MappingTaskKind::Renew))
            && port.is_some()
            && port == self.local_port
            && self.mapping_task_revision == self.binding_revision
            && matches!(
                self.current_mapping.current(),
                Some(mapping::Mapping::NatPmp(_))
            )
        {
            self.publish_info(None);
            let _ = self.current_mapping.update(None);
        }
        match pending {
            Ok(Some(mapping)) if !matches!(&result, Ok(Ok(_))) => {
                self.release_discarded(mapping::Mapping::NatPmp(mapping), deadline)
                    .await;
            }
            Err(()) if matches!(&result, Ok(Ok(_))) => {
                self.publish_info(None);
                let _ = self.current_mapping.update(None);
                if let Ok(Ok(mapping)) = result {
                    self.release_discarded(mapping, deadline).await;
                }
                self.schedule_retry();
                return;
            }
            _ => {}
        }
        match result {
            Ok(Ok(mapping))
                if port == self.local_port
                    && port.is_some()
                    && self.binding_valid()
                    && self.active.load(Ordering::Acquire) == ACTIVE
                    && self.mapping_task_revision == self.binding_revision =>
            {
                if !self.publish_info(Some(&mapping)) {
                    self.publish_info(None);
                    let _ = self.current_mapping.update(None);
                    self.release_discarded(mapping, deadline).await;
                    return;
                }
                // Count only a published result whose owner and binding still authorize it.
                if self.binding_valid() && self.active.load(Ordering::Acquire) == ACTIVE {
                    match kind {
                        Some(MappingTaskKind::Create) => {
                            self.metrics.map_successes.inc();
                        }
                        Some(MappingTaskKind::Renew) => {
                            self.metrics.renew_successes.inc();
                        }
                        None => {}
                    }
                }
                self.retry_at = None;
                self.retry_delay = RETRY_MIN;
                self.retry_external = Some(mapping::PortMapped::external(&mapping));
                self.current_mapping.update(Some(mapping));
            }
            Ok(Ok(mapping)) => {
                debug!("releasing a mapping that was created for an older local port");
                self.release_discarded(mapping, deadline).await;
            }
            Ok(Err(e)) => {
                debug!("failed to get a port mapping {e}");
                self.metrics.mapping_failures.inc();
                // A lost UPnP anchor ends the generation: the next attempt must be an unanchored
                // creation, because renewing this object can never anchor again.
                if e.anchor_lost()
                    && port.is_some()
                    && port == self.local_port
                    && self.mapping_task_revision == self.binding_revision
                {
                    debug!("the confirmed upnp anchor is gone, withdrawing the old mapping");
                    // The old gateway entry has no cleanup right and is not claimed as deleted.
                    let _ = self.withdraw_mapping();
                    self.retry_external = None;
                }
                self.publish_failure(e.failure_kind(), port, self.mapping_task_revision);
                self.schedule_retry();
            }
            Err(e) => {
                debug!("failed to join a port mapping attempt {e}");
                self.metrics.mapping_failures.inc();
                if !e.is_cancelled() {
                    self.publish_failure(
                        MappingFailureKind::Other,
                        port,
                        self.mapping_task_revision,
                    );
                }
                self.schedule_retry();
            }
        }
    }

    /// Renews the current mapping, keeping its external address when the protocol can.
    fn renew_mapping(&mut self, external_ip: Ipv4Addr, external_port: NonZeroU16) {
        if !self.binding_valid() || self.snapshot_tx.borrow().info_sequence == u64::MAX {
            return;
        }
        let Some(current) = self.current_mapping.current().cloned() else {
            // there is nothing to renew, so ask for a mapping again
            return self.get_mapping(Some((external_ip, external_port)));
        };
        let Some(local_port) = self.local_port else {
            return;
        };
        if self.mapping_task.is_some() || self.retry_at.is_some() {
            trace!("mapping task or retry already pending, skipping renewal");
            return;
        }

        self.metrics.mapping_attempts.inc();
        let bound = self.bound.clone();
        let guard = self.request_guard();
        self.mapping_task_port = Some(local_port);
        self.mapping_task_revision = self.binding_revision;
        let pending = Arc::new(std::sync::Mutex::new(None));
        self.mapping_pending = Some(pending.clone());
        self.mapping_task_kind = Some(MappingTaskKind::Renew);
        self.mapping_task = Some(task::spawn(
            async move {
                tokio::time::timeout(
                    OPERATION_TIMEOUT,
                    current.renew(bound.as_deref(), guard.as_ref(), &pending),
                )
                .await
                .unwrap_or_else(|_| Err(e!(mapping::Error::Timeout)))
            }
            .instrument(info_span!("portmap.renew")),
            self.tasks.as_ref(),
        ));
    }

    async fn handle_msg(&mut self, msg: Message) {
        match msg {
            Message::ProcureMapping
            | Message::UpdateLocalPort {
                local_port: Some(_),
            } if self
                .control
                .as_ref()
                .is_some_and(|control| *control.borrow() == Control::Deactivate) =>
            {
                // Queued work predating deactivate cannot revive a bound client.
            }
            Message::ProcureMapping => self.update_local_port(self.local_port).await,
            Message::UpdateLocalPort { local_port } => self.update_local_port(local_port).await,
            Message::Probe { result_tx } => self.probe_request(result_tx),
        }
    }

    /// Updates the local port of the port mapping service.
    ///
    /// If the port changed, any port mapping task is cancelled. If the new port is some, it will
    /// start a new port mapping task.
    async fn update_local_port(&mut self, local_port: Option<NonZeroU16>) {
        let deadline = Instant::now() + RELEASE_TIMEOUT;
        let port_changed = local_port != self.local_port;
        let replace_subscription = self.network_managed
            && local_port.is_some()
            && (self.listener.is_none() || self.active.load(Ordering::Acquire) != ACTIVE);
        let withdrawing =
            port_changed || replace_subscription || (self.network_managed && local_port.is_none());
        let external_addr = self.current_mapping.external();
        let cancel_probe = self.bound.is_some()
            || (self.retry_external.is_some() && self.current_mapping.current().is_none());
        let old_mapping = if withdrawing {
            self.withdraw_mapping()
        } else {
            None
        };
        let mut activation_allowed = true;
        if self.network_managed {
            if local_port.is_none() {
                // Remove the subscription before cancelling work; reactivation needs a fresh check.
                self.active.fetch_max(INACTIVE, Ordering::AcqRel);
                self.binding_tx.send_modify(BindingState::invalidate);
                self.publish_info(None);
                if let Some(listener) = self.listener.take() {
                    listener.stop().await;
                }
            } else if replace_subscription {
                self.binding_tx.send_modify(BindingState::invalidate);
                if let Some(listener) = self.listener.take() {
                    listener.stop().await;
                }
                self.active.fetch_max(INACTIVE, Ordering::AcqRel);
                if self
                    .active
                    .compare_exchange(INACTIVE, ACTIVE, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
                {
                    activation_allowed = false;
                } else {
                    let binding = self.bound.as_ref().expect("managed bound service").clone();
                    match network::start(
                        binding,
                        self.gateway_route,
                        self.binding_tx.clone(),
                        self.active.clone(),
                        self.tasks.as_ref(),
                        self.io_factory.is_none(),
                    ) {
                        Ok(listener) => self.listener = Some(listener),
                        Err(_) => {
                            self.binding_tx.send_modify(|state| {
                                state.revision = u64::MAX;
                                state.valid = false;
                            });
                        }
                    }
                }
            }
        }
        // A replaced subscription also retires the old epoch, even when the port is unchanged.
        if withdrawing {
            if port_changed {
                self.metrics.local_port_updates.inc();
            }
            self.local_port = local_port;
            self.retry_at = None;
            self.retry_delay = RETRY_MIN;
            self.retry_external = None;
            if cancel_probe && let Some((task, waiters)) = self.probing_task.take() {
                task.abort_handle().abort();
                let _ = task.await;
                for tx in waiters {
                    let _ = tx.send(Err(e!(ProbeError::ChannelClosed)));
                }
            }

            self.cancel_mapping(deadline, self.bound.is_some() && local_port.is_none())
                .await;

            let mut released = true;
            if let Some(old_mapping) = old_mapping {
                released = self.release_discarded(old_mapping, deadline).await;
            }
            // Explicit deactivation ends this mapping generation, so an owned lease that was not
            // released must not be reported as a clean stop by a later shutdown.
            if self.bound.is_some() && local_port.is_none() && !released {
                self.release_failed.store(true, Ordering::Release);
            }

            // start a new mapping task to account for the new port if necessary
            if activation_allowed {
                self.get_mapping(external_addr);
            }
        } else if self.current_mapping.external().is_none() {
            // if the local port has not changed, but there is no active mapping try to get one
            self.get_mapping(None)
        }
    }

    /// Gets the local ip and gateway the service may use.
    ///
    /// A bound client answers from its own context and never looks at the default route.
    fn ip_and_gateway(&self) -> Result<(Ipv4Addr, Ipv4Addr), ProbeError> {
        if let Some(binding) = self.bound.as_deref() {
            if !self.binding_valid() {
                return Err(e!(ProbeError::NoGateway));
            }
            return Ok((binding.local_addr, binding.gateway_addr));
        }
        home_router()
    }

    fn get_mapping(&mut self, external_addr: Option<(Ipv4Addr, NonZeroU16)>) {
        let Some(local_port) = self.local_port else {
            return;
        };
        if self.snapshot_tx.borrow().info_sequence == u64::MAX {
            return;
        }
        if self.mapping_task.is_some() || self.retry_at.is_some() {
            // Finished results still belong to the service and must not be overwritten.
            trace!("mapping task or retry already pending");
            return;
        }

        let (local_ip, gateway) = match self.ip_and_gateway() {
            Ok(ip_and_gw) => ip_and_gw,
            Err(e) => {
                debug!("can't get mapping: {e}");
                if self.bound.is_none() && self.retry_external.is_some() {
                    self.schedule_retry();
                }
                return;
            }
        };

        let ProbeOutput { upnp, pcp, nat_pmp } = self.full_probe.output();

        debug!("getting a port mapping for {local_ip}:{local_port} -> {external_addr:?}");
        let recently_probed =
            self.full_probe.last_probe + UNAVAILABILITY_TRUST_DURATION > Instant::now();
        let protocol = self.config.protocol;
        if self.bound.is_some() && !upnp && !pcp && !nat_pmp {
            if recently_probed {
                self.schedule_retry();
            } else {
                let (tx, _rx) = oneshot::channel();
                self.probe_request(tx);
            }
            return;
        }
        // strategy:
        // 1. check the available services and prefer pcp, then nat_pmp then upnp since it's
        //    the most unreliable, but possibly the most deployed one
        // 2. if no service was available, fallback to upnp if enabled, followed by pcp and
        //    nat_pmp
        let strategy = if pcp {
            // try pcp if available first
            Strategy::Pcp
        } else if nat_pmp {
            // next nat_pmp if available
            Strategy::NatPmp
        } else if upnp || (self.bound.is_none() && self.config.enable_upnp) {
            // next upnp if available or enabled
            Strategy::Upnp {
                gateway: self
                    .full_probe
                    .last_upnp_gateway_addr
                    .as_ref()
                    .map(|(gateway, _last_seen)| gateway.clone()),
                external_port: external_addr.map(|(_addr, port)| port),
            }
        } else if !recently_probed && self.config.enable_pcp {
            // if no service is available and the default fallback (upnp) is disabled, try pcp
            // first
            Strategy::Pcp
        } else if !recently_probed && self.config.enable_nat_pmp {
            // finally try nat_pmp if enabled
            Strategy::NatPmp
        } else {
            // give up
            return;
        };

        self.metrics.mapping_attempts.inc();
        let bound = self.bound.clone();
        let description = self.description.clone();
        let guard = self.request_guard();
        self.mapping_task_port = Some(local_port);
        self.mapping_task_revision = self.binding_revision;
        let pending = Arc::new(std::sync::Mutex::new(None));
        self.mapping_pending = Some(pending.clone());
        self.mapping_task_kind = Some(MappingTaskKind::Create);
        self.mapping_task = Some(task::spawn(
            async move {
                let mapping = async {
                    match strategy {
                        Strategy::Pcp => {
                            mapping::Mapping::new_pcp(
                                protocol,
                                local_ip,
                                local_port,
                                gateway,
                                external_addr,
                                bound.as_deref(),
                                guard.as_ref(),
                            )
                            .await
                        }
                        Strategy::NatPmp => {
                            mapping::Mapping::new_nat_pmp(
                                protocol,
                                local_ip,
                                local_port,
                                gateway,
                                external_addr,
                                RequestContext {
                                    binding: bound.as_deref(),
                                    guard: guard.as_ref(),
                                },
                                &pending,
                            )
                            .await
                        }
                        Strategy::Upnp {
                            gateway,
                            external_port,
                        } => {
                            mapping::Mapping::new_upnp(
                                protocol,
                                local_ip,
                                local_port,
                                gateway,
                                external_port,
                                RequestContext {
                                    binding: bound.as_deref(),
                                    guard: guard.as_ref(),
                                },
                                &description,
                            )
                            .await
                        }
                    }
                };
                tokio::time::timeout(OPERATION_TIMEOUT, mapping)
                    .await
                    .unwrap_or_else(|_| Err(e!(mapping::Error::Timeout)))
            }
            .instrument(info_span!("portmap.mapping")),
            self.tasks.as_ref(),
        ));
    }

    /// Handles a probe request.
    ///
    /// If there is a task getting a probe, the receiver will be added with any other waiting for a
    /// result. If no probe is underway, a result can be returned immediately if it's still
    /// considered valid. Otherwise, a new probe task will be started.
    fn probe_request(&mut self, result_tx: oneshot::Sender<Result<ProbeOutput, ProbeError>>) {
        if !self.binding_valid() {
            let _ = result_tx.send(Err(e!(ProbeError::NoGateway)));
            return;
        }
        match self.probing_task.as_mut() {
            Some((_task_handle, receivers)) => {
                if receivers.len() >= MAX_PROBE_WAITERS {
                    // do not let waiters pile up behind one slow probe
                    let _ = result_tx.send(Err(e!(ProbeError::ChannelFull)));
                } else {
                    receivers.push(result_tx);
                }
            }
            None => {
                let probe_output = self.full_probe.output();
                if probe_output.all_available() {
                    // we don't care if the requester is no longer there
                    let _ = result_tx.send(Ok(probe_output));
                } else {
                    self.metrics.probes_started.inc();

                    let (local_ip, gateway) = match self.ip_and_gateway() {
                        Ok(ip_and_gw) => ip_and_gw,
                        Err(e) => {
                            // there is no guarantee this will be displayed, so log it anyway
                            debug!("could not start probe: {e}");
                            let _ = result_tx.send(Err(e));
                            return;
                        }
                    };

                    let config = self.config.clone();
                    let metrics = self.metrics.clone();
                    let bound = self.bound.clone();
                    let guard = self.request_guard();
                    self.probe_task_revision = self.binding_revision;
                    self.probe_task_port = self.local_port;
                    let handle = task::spawn(
                        async move {
                            Probe::from_output(
                                config,
                                probe_output,
                                local_ip,
                                gateway,
                                bound,
                                guard,
                                metrics,
                            )
                            .await
                        }
                        .instrument(info_span!("portmapper.probe")),
                        self.tasks.as_ref(),
                    );
                    let receivers = vec![result_tx];
                    self.probing_task = Some((handle, receivers));
                }
            }
        }
    }
}

/// Resolves to `true` once the service is asked to stop.
///
/// A stop is final: it is a separate flag and not a value of [`Control`], so no later control write
/// can revive the service.
async fn wait_stop(stop: &mut Option<watch::Receiver<bool>>) -> bool {
    let Some(stop) = stop else {
        // unbound clients have no stop flag and end through their message channel
        return std::future::pending().await;
    };
    // a stop is final, so it wins even if it was set while the service was busy
    if *stop.borrow_and_update() {
        return true;
    }
    if stop.changed().await.is_err() {
        // every client is gone, so there is nothing left to do
        return true;
    }
    *stop.borrow_and_update()
}

/// Resolves to the next out-of-band control message of a bound client, or [`None`] when every
/// client is gone.
async fn wait_control(control: &mut Option<watch::Receiver<Control>>) -> Option<Control> {
    let Some(control) = control else {
        // unbound clients have no control channel and end through their message channel
        return std::future::pending().await;
    };
    // only a change moves the service, so every control value is handled exactly once
    if control.changed().await.is_err() {
        // every client is gone, so there is nothing left to do
        return None;
    }
    Some(*control.borrow_and_update())
}

/// Gets the local ip and gateway address of the default route.
fn home_router() -> Result<(Ipv4Addr, Ipv4Addr), ProbeError> {
    let Some(HomeRouter { gateway, my_ip }) = HomeRouter::new() else {
        return Err(e!(ProbeError::NoGateway));
    };

    let local_ip = match my_ip {
        Some(std::net::IpAddr::V4(ip))
            if !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() =>
        {
            ip
        }
        other => {
            debug!("no address suitable for port mapping found ({other:?}), using localhost");
            Ipv4Addr::LOCALHOST
        }
    };

    let std::net::IpAddr::V4(gateway) = gateway else {
        return Err(e!(ProbeError::Ipv6Gateway));
    };

    Ok((local_ip, gateway))
}

#[cfg(test)]
mod accepted_mapping_metrics_tests {
    use super::*;
    use crate::binding_tests::{
        bound_lo, next_request, pmp_address_response, pmp_map_response, stub,
    };
    use tokio::net::UdpSocket;

    const PORT: u16 = 45_100;
    const EXTERNAL_PORT: u16 = 42_500;

    fn fixture(gateway: Ipv4Addr, local: Ipv4Addr) -> Service {
        let (_tx, rx) = mpsc::channel(1);
        let (mut service, _, _) = Service::new(
            Config {
                enable_pcp: false,
                enable_upnp: false,
                enable_nat_pmp: true,
                protocol: Protocol::Udp,
            },
            Some(Arc::new(bound_lo(local, gateway))),
            rx,
            None,
            None,
            Default::default(),
        );
        service.binding_tx.send_modify(|state| state.valid = true);
        service.local_port = NonZeroU16::new(PORT);
        service.full_probe.last_nat_pmp = Some(Instant::now());
        service
    }

    async fn answer_map(server: &UdpSocket) {
        let mut buffer = [0; 32];
        let (length, peer) = next_request(server, &mut buffer).await;
        assert_eq!(length, 12);
        assert_eq!(buffer[1], 1);
        assert_eq!(u16::from_be_bytes([buffer[4], buffer[5]]), PORT);
        assert_ne!(u32::from_be_bytes(buffer[8..12].try_into().unwrap()), 0);
        server
            .send_to(&pmp_map_response(PORT, EXTERNAL_PORT, 6), peer)
            .await
            .unwrap();
        let (length, peer) = next_request(server, &mut buffer).await;
        assert_eq!(&buffer[..length], &[0, 0]);
        server
            .send_to(&pmp_address_response(Ipv4Addr::new(203, 0, 113, 7)), peer)
            .await
            .unwrap();
    }

    async fn answer_release(server: &UdpSocket) {
        let mut buffer = [0; 32];
        let (length, peer) = next_request(server, &mut buffer).await;
        assert_eq!(length, 12);
        assert_eq!(u32::from_be_bytes(buffer[8..12].try_into().unwrap()), 0);
        server
            .send_to(&pmp_map_response(PORT, EXTERNAL_PORT, 0), peer)
            .await
            .unwrap();
    }

    async fn finish_map(service: &mut Service, server: &UdpSocket) {
        let task = service.mapping_task.take().expect("started mapping task");
        let (result, ()) = tokio::join!(task, answer_map(server));
        service.on_mapping_result(result).await;
    }

    #[tokio::test]
    async fn accepted_create_and_same_tuple_renewals_are_cumulative() {
        let gateway = Ipv4Addr::new(127, 0, 0, 131);
        let server = stub(gateway).await;
        let mut service = fixture(gateway, Ipv4Addr::new(127, 0, 0, 132));
        let mut watch = service.snapshot_tx.subscribe();
        service.get_mapping(None);
        assert!(matches!(
            service.mapping_task_kind,
            Some(MappingTaskKind::Create)
        ));
        finish_map(&mut service, &server).await;
        let first = watch.borrow_and_update().clone();
        assert_eq!(service.metrics.map_successes.get(), 1);
        assert_eq!(service.metrics.renew_successes.get(), 0);
        let (ip, port) = service.current_mapping.external().unwrap();
        for _ in 0..2 {
            service.renew_mapping(ip, port);
            assert!(matches!(
                service.mapping_task_kind,
                Some(MappingTaskKind::Renew)
            ));
            finish_map(&mut service, &server).await;
        }
        let latest = watch.borrow_and_update().clone();
        assert_eq!(latest.info_sequence, first.info_sequence + 2);
        assert_eq!(latest.info.unwrap().external, first.info.unwrap().external);
        assert_eq!(service.metrics.map_successes.get(), 1);
        assert_eq!(service.metrics.renew_successes.get(), 2);
        assert_eq!(service.metrics.mapping_attempts.get(), 3);
        assert!(service.mapping_task_kind.is_none());
        tokio::join!(service.shutdown(), answer_release(&server));
    }

    #[tokio::test]
    async fn discarded_or_cancelled_results_never_increment_success() {
        for (index, reason) in ["port", "revision", "revoked", "sequence"]
            .into_iter()
            .enumerate()
        {
            let gateway = Ipv4Addr::new(127, 0, 1, 10 + index as u8 * 2);
            let local = Ipv4Addr::new(127, 0, 1, 11 + index as u8 * 2);
            let server = stub(gateway).await;
            let mut service = fixture(gateway, local);
            service.get_mapping(None);
            let task = service.mapping_task.take().unwrap();
            let (result, ()) = tokio::join!(task, answer_map(&server));
            match reason {
                "port" => service.local_port = NonZeroU16::new(PORT + 1),
                "revision" => service.mapping_task_revision += 1,
                "revoked" => service.active.store(INACTIVE, Ordering::Release),
                "sequence" => service
                    .snapshot_tx
                    .send_modify(|snapshot| snapshot.info_sequence = u64::MAX),
                _ => unreachable!(),
            }
            tokio::join!(service.on_mapping_result(result), answer_release(&server));
            assert_eq!(service.metrics.map_successes.get(), 0, "{reason}");
            assert_eq!(service.metrics.renew_successes.get(), 0, "{reason}");
            assert!(service.mapping_task_kind.is_none());
            service.shutdown().await;
        }
        let mut service = fixture(Ipv4Addr::new(127, 0, 1, 21), Ipv4Addr::new(127, 0, 1, 22));
        let task = task::spawn(
            std::future::pending::<Result<mapping::Mapping, mapping::Error>>(),
            service.tasks.as_ref(),
        );
        task.abort_handle().abort();
        service.mapping_task_port = service.local_port;
        service.mapping_task_kind = Some(MappingTaskKind::Renew);
        service.on_mapping_result(task.await).await;
        assert_eq!(service.metrics.map_successes.get(), 0);
        assert_eq!(service.metrics.renew_successes.get(), 0);
        assert!(service.mapping_task_kind.is_none());
        service.shutdown().await;
    }

    #[tokio::test]
    async fn renewal_fallback_and_cancelled_replacement_keep_their_own_kind() {
        let gateway = Ipv4Addr::new(127, 0, 1, 23);
        let server = stub(gateway).await;
        let mut service = fixture(gateway, Ipv4Addr::new(127, 0, 1, 24));
        // With no current mapping, renewal delegates to a new create task.
        service.renew_mapping(
            Ipv4Addr::new(203, 0, 113, 7),
            NonZeroU16::new(EXTERNAL_PORT).unwrap(),
        );
        assert!(matches!(
            service.mapping_task_kind,
            Some(MappingTaskKind::Create)
        ));
        // A binding change aborts the old owner; it may not lend its kind to a later task.
        service.binding_tx.send_modify(|state| {
            state.revision = 1;
            state.valid = false;
        });
        service.binding_changed().await;
        assert!(service.mapping_task.is_none() && service.mapping_task_kind.is_none());
        service.binding_tx.send_modify(|state| state.valid = true);
        service.retry_at = None;
        service.full_probe.last_nat_pmp = Some(Instant::now());
        service.get_mapping(None);
        assert!(matches!(
            service.mapping_task_kind,
            Some(MappingTaskKind::Create)
        ));
        finish_map(&mut service, &server).await;
        assert_eq!(service.metrics.map_successes.get(), 1);
        assert_eq!(service.metrics.renew_successes.get(), 0);
        tokio::join!(service.shutdown(), answer_release(&server));

        let mut cancelled = fixture(Ipv4Addr::new(127, 0, 1, 25), Ipv4Addr::new(127, 0, 1, 26));
        cancelled.get_mapping(None);
        assert!(matches!(
            cancelled.mapping_task_kind,
            Some(MappingTaskKind::Create)
        ));
        cancelled.update_local_port(None).await;
        assert!(cancelled.mapping_task.is_none() && cancelled.mapping_task_kind.is_none());
        assert_eq!(cancelled.metrics.map_successes.get(), 0);
        assert_eq!(cancelled.metrics.renew_successes.get(), 0);
        cancelled.shutdown().await;

        let mut stopped = fixture(Ipv4Addr::new(127, 0, 1, 27), Ipv4Addr::new(127, 0, 1, 28));
        stopped.get_mapping(None);
        let metrics = Arc::clone(&stopped.metrics);
        stopped.shutdown().await;
        assert_eq!(metrics.map_successes.get(), 0);
        assert_eq!(metrics.renew_successes.get(), 0);
    }
}
