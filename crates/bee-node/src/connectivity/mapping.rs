//! UDP port mapping of this Node's own bound socket.
//!
//! Only the actual tuple of one already bound IPv4 socket is handed to the backend; a mapping
//! answer is a fact about that tuple, never a reachability proof, a route, a Label or a hint. The
//! backend owns its service, its socket and its renewal; a poll only re-reads local authority, the
//! original tuple and the latest published value without await or join. Native publication also
//! checks its held mesh FD and current host authority. An answer is also
//! bounded in time: only a genuinely new backend value refreshes it, and a poll that re-reads the
//! same value never extends that window.
use crate::Node;
use bee_core::RpcFailure;
use bee_core::{Error, Result};
use portmapper::{
    Client, Config, GatewayBinding, GatewayRoute, MappingFailureCounts, MappingProtocol,
    MappingSnapshot,
};
use std::{
    future::Future,
    net::{SocketAddr, SocketAddrV4},
    num::NonZeroU16,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

/// How long an answer stays published when the backend reports no lease.
///
/// UPnP requests a lease but never confirms one, so a finite window is used instead of trusting the
/// fact forever. It is this Node's own revalidation bound, never presented as a gateway lease.
const UNKNOWN_LEASE_TTL_MS: u64 = 30_000;

mod direct;
pub use direct::Gateway;

#[cfg(target_os = "linux")]
fn owner_deadline(now: u64, sdk_deadline: u64, remaining: Duration) -> u64 {
    sdk_deadline.min(now.saturating_add(u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX)))
}

#[cfg(all(test, target_os = "linux"))]
mod owner_deadline_tests {
    use super::*;

    #[test]
    fn actual_owner_can_only_shorten_the_sdk_window() {
        assert_eq!(owner_deadline(100, 500, Duration::from_millis(20)), 120);
        assert_eq!(owner_deadline(100, 110, Duration::from_millis(20)), 110);
        assert_eq!(owner_deadline(100, 500, Duration::from_nanos(1)), 100);
        assert_eq!(
            owner_deadline(u64::MAX - 5, u64::MAX, Duration::from_secs(1)),
            u64::MAX
        );
        assert_eq!(owner_deadline(5, 123, Duration::MAX), 123);
    }
}

/// Latest mapping facts of one exact local socket tuple.
///
/// It carries the binding and the generation it came from, so a value from an earlier
/// authorization can never be read as a current, verified or reachable transport. The facts are
/// only current until [`Self::validation_deadline_ms`]; from then on the tick withdraws the
/// observation and advances the generation, so a stale answer cannot be read as current.
#[derive(Clone, Debug)]
pub struct MappingObservation {
    /// Local generation of this slot; it advances whenever publication is withdrawn.
    pub generation: u64,
    /// Index of the Node socket the mapping was requested for.
    pub socket: usize,
    /// Trusted egress the backend was pinned to.
    pub binding: GatewayBinding,
    /// Actual local port the backend was asked to map.
    pub local: SocketAddrV4,
    /// External port the gateway granted, never replaced by the local one.
    pub external: SocketAddrV4,
    /// Protocol that answered; `None` when the backend did not report one.
    pub protocol: Option<MappingProtocol>,
    /// Granted lease, `None` when the router did not report one.
    pub lease: Option<Duration>,
    /// A mapping answer is not a reachability proof; only an inbound path of this generation is.
    pub reachable: Reachability,
    /// Local monotonic milliseconds at which this answer was actually observed.
    pub observed_ms: u64,
    /// Local monotonic milliseconds until which this answer may be published.
    ///
    /// A reported lease bounds it at the gateway's own deadline; an unknown lease gets one
    /// conservative window. Re-reading the same backend value never moves it.
    pub validation_deadline_ms: u64,
}

/// Reachability of a mapping, which only an inbound path on the mapped socket establishes.
///
/// An answer, a lease, a renewal, a publication, a STUN/DHT observation or DATA carried by a Relay
/// are all indirect: this type never reads any of them as reachability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reachability {
    /// Nothing proved it, including the ordinary case of a successfully answered mapping.
    Unknown,
    /// 仅表示：对端发起且已认证的入站连接到达当前映射关联的本地 socket；LAN 直拨也可满足。
    ///
    /// 不证明流量经过映射的 external tuple，不证明公网可达，也不保证后续持续可达。
    ///
    /// 公告资格不读取 `reachable`，由 `announce_guarded` 校验策略、实际 Mesh 端口/WAN、映射新鲜度与
    /// generation/epoch；不得把 `Verified` 当作外网可达门槛，除非另行实现并验收绑定 external tuple 的
    /// 异网验证。
    Verified,
}

#[derive(Clone, Copy, Default)]
struct MappingSdkCounts {
    attempts: u64,
    creates: u64,
    renewals: u64,
}

impl MappingSdkCounts {
    fn read(client: &Client) -> Self {
        let metrics = client.metrics();
        Self {
            attempts: metrics.mapping_attempts.get(),
            creates: metrics.map_successes.get(),
            renewals: metrics.renew_successes.get(),
        }
    }
}

/// One bound client, its exact tuple and what it last published.
pub(crate) struct PortMapping {
    /// Kept until `Client::shutdown` confirms the teardown, so ownership survives cancellation.
    client: Option<Client>,
    #[cfg(target_os = "linux")]
    native: Option<Arc<crate::native::mapping::Factory>>,
    #[cfg(target_os = "linux")]
    observation_owner: Option<crate::native::mapping::MappingFence>,
    info: tokio::sync::watch::Receiver<MappingSnapshot>,
    seen_info_sequence: u64,
    seen_failure_counts: MappingFailureCounts,
    seen_sdk_counts: MappingSdkCounts,
    seen_collection_state: u64,
    binding_revision: u64,
    /// Synthetic binding state for loopback proof tests, independent of host policy routing.
    #[cfg(test)]
    test_binding_state: Option<portmapper::BindingState>,
    binding: GatewayBinding,
    gateway: Option<Gateway>,
    socket: usize,
    local: SocketAddrV4,
    generation: u64,
    /// Publication eligibility of this generation; withdrawn before any control signal.
    published: bool,
    /// A deactivated slot never republishes, and its stopped client is never revived.
    disabled: bool,
    /// Inbound proof of the current generation only; cleared whenever it changes.
    verified: AtomicBool,
    /// Member term of the last durably confirmed allow, which bounds a suspended window.
    confirmed: Option<u64>,
    /// Set by the cleanup future only after the backend confirmed its stop. This slot owns its own
    /// flag, so a late confirmation of an older generation can never free a newer slot.
    done: Arc<AtomicBool>,
    observation: Option<MappingObservation>,
    /// Real watch notifications remain distinct even when the Node's logical clock is frozen.
    observation_revision: u64,
    /// Local monotonic time of the previous watch read, which lower-bounds how long a value seen
    /// only now may already have waited. Inherited from the Node at enable, never reset to `now`.
    looked_at: u64,
    #[cfg(all(test, feature = "connectivity-dht"))]
    pub(super) suspend_permit_checkpoint: Option<(Arc<std::sync::atomic::AtomicU64>, u64)>,
}

/// What the durable configuration says about this Node's mapping right now.
enum Policy {
    /// A confirmed configuration allows it; `member_expires` bounds a later suspended window.
    Allow { member_expires: u64 },
    /// Nothing can be confirmed right now, so only a previous allow may still be in force.
    Pending { wall: u64 },
}

impl PortMapping {
    pub(crate) fn pins_source(&self, socket: usize) -> bool {
        self.socket == socket && self.gateway.is_none()
    }

    pub(crate) fn moved_source(&self, binds: &[SocketAddr]) -> Option<(usize, Gateway, String)> {
        if self.disabled || binds.get(self.socket).copied()? == SocketAddr::V4(self.local) {
            return None;
        }
        Some((self.socket, self.gateway?, self.binding.interface.clone()))
    }

    #[cfg(feature = "connectivity-dht")]
    pub(super) fn observation_revision(&self) -> u64 {
        self.observation_revision
    }

    /// Non-owner reader paired with the revision of this slot's accepted mapping snapshot.
    #[cfg(feature = "connectivity-dht")]
    pub(super) fn announcement_binding(
        &self,
    ) -> Option<(tokio::sync::watch::Receiver<portmapper::BindingState>, u64)> {
        if !self.published || self.observation.is_none() || !self.binding_current() {
            return None;
        }
        Some((
            self.client.as_ref()?.watch_binding_state(),
            self.binding_revision,
        ))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn announcement_owner(&self) -> Option<crate::native::mapping::MappingFence> {
        self.observation.as_ref()?;
        self.native.as_ref()?;
        let fence = self.observation_owner.as_ref()?;
        fence.current().then(|| fence.clone())
    }

    /// Records the only inbound proof this slot accepts: an authenticated path a peer initiated
    /// really arrived at the mapped local socket of `generation`.
    ///
    /// A generation mismatch is ignored, so an arrival that outlived the slot it verified can never
    /// verify a newer one. No gateway answer, lease, renewal, STUN, DHT or publication calls this.
    pub(super) fn mark_inbound_verified(&self, generation: u64) -> bool {
        if self.generation != generation {
            return false;
        }
        self.verified.store(true, Ordering::Release);
        true
    }

    /// The reachability the current generation really holds.
    fn reachability(&self) -> Reachability {
        if self.verified.load(Ordering::Acquire) {
            Reachability::Verified
        } else {
            Reachability::Unknown
        }
    }

    fn advance(&mut self) -> bool {
        // The proof belongs to the generation that received it, never to the next one.
        self.verified.store(false, Ordering::Release);
        match self
            .generation
            .checked_add(1)
            .filter(|next| *next != u64::MAX)
        {
            Some(next) => {
                self.generation = next;
                true
            }
            None => {
                self.generation = u64::MAX;
                self.published = false;
                self.observation = None;
                self.disabled = true;
                self.rebaseline_sdk_metrics();
                #[cfg(target_os = "linux")]
                if let Some(factory) = &self.native {
                    factory.revoke();
                }
                if let Some(client) = &self.client {
                    client.deactivate();
                }
                false
            }
        }
    }

    /// Withdraws publication. Lab keeps its lease; Native retains its client for cleanup and
    /// requires a fresh RPC under the next authorized generation.
    fn suspend(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(factory) = &self.native {
            factory.revoke();
        }
        #[cfg(all(test, feature = "connectivity-dht"))]
        if let Some((epoch, previous)) = self.suspend_permit_checkpoint.take() {
            assert_ne!(
                epoch.load(Ordering::Acquire),
                previous,
                "mapping suspension started before announcement permission was revoked"
            );
        }
        if !self.published {
            self.discard();
            return;
        }
        self.published = false;
        self.observation = None;
        self.discard();
        self.advance();
        #[cfg(target_os = "linux")]
        if self.native.is_some()
            && !self.disabled
            && let Some(client) = &self.client
        {
            client.deactivate();
        }
    }

    #[cfg(target_os = "linux")]
    fn wake_native_client(&mut self) {
        let valid = self
            .client
            .as_ref()
            .expect("owned client")
            .binding_state()
            .valid;
        if !self.published || !valid {
            if !self.published {
                self.discard();
                self.published = true;
            }
            self.client
                .as_ref()
                .expect("owned client")
                .update_local_port(NonZeroU16::new(self.local.port()).expect("bound port"));
        }
    }

    /// Terminal local withdraw: this slot never publishes again, whatever recovers afterwards.
    fn stop(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(factory) = &self.native {
            factory.revoke();
        }
        if self.disabled {
            self.rebaseline_sdk_metrics();
            return;
        }
        self.published = false;
        self.observation = None;
        self.disabled = true;
        self.generation = self.generation.saturating_add(1);
        self.discard();
    }

    /// Consumes a backend value that arrived while this slot published nothing.
    ///
    /// Its age is unknown: it may already be past the gateway's lease, so it is dropped instead of
    /// being re-read as an answer of its own once publication resumes. Only a notification after the
    /// resume may publish again. Nothing here is awaited, spawned or written.
    fn discard(&mut self) {
        #[cfg(target_os = "linux")]
        {
            self.observation_owner = None;
        }
        self.rebaseline_sdk_metrics();
        if matches!(self.info.has_changed(), Ok(true)) {
            let latest = self.info.borrow_and_update();
            self.seen_info_sequence = self.seen_info_sequence.max(latest.info_sequence);
            self.seen_failure_counts = latest.failure_counts;
        }
    }

    /// Advance the SDK baseline even while publication or statistics are disabled.
    fn rebaseline_sdk_metrics(&mut self) {
        if let Some(client) = &self.client {
            self.seen_sdk_counts = MappingSdkCounts::read(client);
        }
    }

    /// Separate atomics are not transactional; reject a window whose binding fence changes.
    fn sample_sdk_metrics(&mut self, registry: &crate::telemetry::Registry) {
        let Some(client) = &self.client else { return };
        let collection_before = registry.collection_state();
        let before = client.binding_state();
        let latest = MappingSdkCounts::read(client);
        let after = client.binding_state();
        let collection_after = registry.collection_state();
        let previous = std::mem::replace(&mut self.seen_sdk_counts, latest);
        let previous_collection =
            std::mem::replace(&mut self.seen_collection_state, collection_after);
        if collection_before != collection_after
            || collection_after != previous_collection
            || collection_after & 1 == 0
            || !self.published
            || self.disabled
            || !before.valid
            || !after.valid
            || before.revision != self.binding_revision
            || after.revision != before.revision
            || before.revision == u64::MAX
        {
            return;
        }
        registry.add(
            crate::telemetry::Counter::PortMappingAttempts,
            latest.attempts.saturating_sub(previous.attempts),
        );
        registry.add(
            crate::telemetry::Counter::PortMappingSuccess,
            latest.creates.saturating_sub(previous.creates),
        );
        registry.add(
            crate::telemetry::Counter::PortMappingRenewSuccess,
            latest.renewals.saturating_sub(previous.renewals),
        );
    }

    fn binding_state(&self, client: &Client) -> portmapper::BindingState {
        #[cfg(test)]
        if let Some(state) = self.test_binding_state {
            return state;
        }
        client.binding_state()
    }

    fn binding_current(&self) -> bool {
        self.client.as_ref().is_some_and(|client| {
            let state = self.binding_state(client);
            state.valid && state.revision == self.binding_revision && state.revision != u64::MAX
        })
    }

    /// Publishes at most one genuinely new backend value of this tuple. A released slot or another
    /// tuple publishes nothing; no lease, port or protocol is invented here.
    ///
    /// An answer that reached its own deadline is withdrawn first, so neither the same value nor
    /// its generation can be read as current again. Only a new success sequence is a new fact:
    /// re-reading the same value neither republishes nor extends anything. A renewal retaining the
    /// same external port can still be a new observation; task metrics are sampled separately.
    fn refresh(
        &mut self,
        metrics: &crate::telemetry::Registry,
        now: u64,
        since: u64,
    ) -> MappingFailureCounts {
        if !self.binding_current() {
            self.observation = None;
            #[cfg(target_os = "linux")]
            if self.native.is_some() && self.published {
                self.observation_owner = None;
                self.rebaseline_sdk_metrics();
                return MappingFailureCounts::default();
            }
            self.discard();
            return MappingFailureCounts::default();
        }
        if !self.published {
            // A value that waited out a suspension is not a fact of this slot on resume.
            self.discard();
            return MappingFailureCounts::default();
        }
        if self
            .observation
            .as_ref()
            .is_some_and(|observation| now >= observation.validation_deadline_ms)
        {
            // The slot keeps its client: an answer expiring is not a revoked gateway lease.
            self.observation = None;
            if !self.advance() {
                return MappingFailureCounts::default();
            }
        }
        if !matches!(self.info.has_changed(), Ok(true)) {
            return MappingFailureCounts::default();
        }
        let latest = self.info.borrow_and_update().clone();
        let previous = self.seen_failure_counts;
        self.seen_failure_counts = latest.failure_counts;
        let new_success = latest.info_sequence > self.seen_info_sequence;
        self.seen_info_sequence = self.seen_info_sequence.max(latest.info_sequence);
        if latest.revision != self.binding_revision || !self.binding_current() {
            self.observation = None;
            return MappingFailureCounts::default();
        }
        let counts = MappingFailureCounts {
            timeout: latest
                .failure_counts
                .timeout
                .saturating_sub(previous.timeout),
            refused: latest
                .failure_counts
                .refused
                .saturating_sub(previous.refused),
            unsupported: latest
                .failure_counts
                .unsupported
                .saturating_sub(previous.unsupported),
            other: latest.failure_counts.other.saturating_sub(previous.other),
        };
        if latest.info.is_some() && !new_success {
            return counts;
        }
        let reachable = self.reachability();
        #[cfg(target_os = "linux")]
        {
            self.observation_owner = None;
        }
        self.observation = match latest.info {
            Some(info) if info.local == self.local => {
                // A reported lease bounds the answer at the gateway's own deadline, an unknown one
                // gets one conservative window. Either way the window starts at the previous read:
                // a value read only now may already be that old, so a poll cannot extend it.
                let ttl = info.lease.map_or(UNKNOWN_LEASE_TTL_MS, |lease| {
                    u64::try_from(lease.as_millis()).unwrap_or(u64::MAX)
                });
                let deadline = since.saturating_add(ttl);
                #[cfg(target_os = "linux")]
                let deadline = if let Some(factory) = &self.native {
                    let Some(owner) = factory.mapping_fence(
                        Some(info.protocol),
                        info.external,
                        latest.mapping_scope,
                    ) else {
                        self.observation = None;
                        return counts;
                    };
                    let Some(expires) = owner.deadline() else {
                        self.observation = None;
                        return counts;
                    };
                    let remaining = expires.saturating_duration_since(std::time::Instant::now());
                    self.observation_owner = Some(owner);
                    owner_deadline(now, deadline, remaining)
                } else {
                    deadline
                };
                if deadline <= now {
                    // Seen only after the window it was granted could have ended: no fact at all.
                    None
                } else if let Some(revision) = self.observation_revision.checked_add(1) {
                    self.observation_revision = revision;
                    Some(MappingObservation {
                        generation: self.generation,
                        socket: self.socket,
                        binding: self.binding.clone(),
                        local: info.local,
                        external: info.external,
                        protocol: Some(info.protocol),
                        lease: info.lease,
                        reachable,
                        observed_ms: now,
                        validation_deadline_ms: deadline,
                    })
                } else {
                    // An exhausted identity cannot be reused as a new observation.
                    None
                }
            }
            Some(_) => {
                // The backend answered for a local tuple other than the mapped one, so the answer
                // contradicts this slot instead of belonging to it.
                metrics.add(crate::telemetry::Counter::PortMappingConflicts, 1);
                None
            }
            None => None,
        };
        counts
    }
}

impl Node {
    #[cfg(all(
        test,
        target_os = "linux",
        feature = "isolated-kernel-fixture",
        feature = "connectivity-dht"
    ))]
    pub(crate) fn native_mapping_snapshot_for_test(&self) -> Option<MappingSnapshot> {
        self.native_io.native.as_ref()?;
        let state = self.port_mapping.as_ref()?;
        state.native.as_ref()?;
        Some(
            state
                .client
                .as_ref()?
                .watch_mapping_snapshot()
                .borrow()
                .clone(),
        )
    }

    /// Requests UDP port mapping for this Node's single actual IPv4 socket.
    ///
    /// The port is never a caller argument: the backend receives only a bound socket's actual
    /// port, pinned to `binding`. This entry point requires one eligible IPv4 socket; use
    /// [`Self::enable_port_mapping_with_source`] to select among several. Managed Nodes need
    /// a currently valid, durable connectivity policy that allows mapping; a policy never grants
    /// membership, data, relay or admin. With a permit the controlled factory's actual socket,
    /// namespace, device and mapping-grant checks still apply, and the fixed isolated fixture keeps
    /// its additional exact FD checks. Without a permit the request leaves over an ordinary OS
    /// socket, which is what the direct policy allows. An unconfirmed in-flight commit may not
    /// create a new lease.
    ///
    /// Needs the handle of the runtime that drives this Node, so the backend's service runs on it.
    /// Only the out-of-band client is created here; nothing is awaited and no thread is started. The
    /// slot inherits this Node's latest logical time, so a value that waited out the enable is bounded
    /// by that earlier time instead of being dated as fresh by the first tick.
    pub fn enable_port_mapping(
        &mut self,
        binding: GatewayBinding,
        handle: &tokio::runtime::Handle,
    ) -> Result<()> {
        self.enable_port_mapping_with_source(binding, None, handle)
    }

    /// Request mapping with an optional zero-based index into the Node's bind list.
    pub fn enable_port_mapping_with_source(
        &mut self,
        binding: GatewayBinding,
        source_socket: Option<usize>,
        handle: &tokio::runtime::Handle,
    ) -> Result<()> {
        self.track_mapping_enable(|node| {
            node.enable_port_mapping_gated(binding, source_socket, None, handle)
        })
    }

    fn track_mapping_enable(&mut self, enable: impl FnOnce(&mut Self) -> Result<()>) -> Result<()> {
        self.telemetry
            .add(crate::telemetry::Counter::PortMappingEnableAttempts, 1);
        let result = enable(self);
        match &result {
            Ok(()) => self
                .telemetry
                .add(crate::telemetry::Counter::PortMappingEnableAccepted, 1),
            Err(error)
                if matches!(
                    error,
                    Error::Invalid(_) | Error::PortMapping(_) | Error::Rpc(_)
                ) =>
            {
                self.telemetry
                    .record_mapping_class(crate::telemetry::MappingFailure::from_error(error), 1)
            }
            Err(_) => self
                .telemetry
                .record_mapping_class(crate::telemetry::MappingFailure::Other, 1),
        }
        result
    }

    /// The gates and the client of [`Self::enable_port_mapping`], which counts the outcome once.
    fn enable_port_mapping_gated(
        &mut self,
        binding: GatewayBinding,
        source_socket: Option<usize>,
        gateway: Option<Gateway>,
        handle: &tokio::runtime::Handle,
    ) -> Result<()> {
        // A confirmed stop frees its slot first; an unconfirmed one keeps it and stays refused.
        self.port_mapping_reap();
        if let Some(state) = &self.port_mapping {
            return Err(Error::PortMapping(if state.disabled {
                // A stopped client may still be owned here; enable never revives it.
                bee_core::PortMappingError::CleanupPending
            } else {
                bee_core::PortMappingError::AlreadyActive
            }));
        }
        self.port_mapping_scope(source_socket)?;
        self.trust.member(&self.id())?;
        #[cfg(target_os = "linux")]
        let policy_at = if self.native_io.native.is_some() {
            self.native_member_now(0)
        } else {
            self.port_mapping_epoch()
        };
        #[cfg(not(target_os = "linux"))]
        let policy_at = 0;
        let member_expires = match self.port_mapping_policy(policy_at)? {
            Policy::Allow { member_expires } => member_expires,
            // No confirmed authority, so no new lease may be requested for a candidate.
            Policy::Pending { .. } => {
                return Err(Error::PortMapping(
                    bee_core::PortMappingError::PolicyPending,
                ));
            }
        };
        let (socket, local) = self.port_mapping_socket(&binding, source_socket)?;
        let port = NonZeroU16::new(local.port()).ok_or(Error::Invalid("PORT_MAPPING_BAD_PORT"))?;
        let Some(generation) = self
            .port_mapping_serial
            .checked_add(1)
            .filter(|generation| *generation != u64::MAX)
        else {
            self.port_mapping_serial = u64::MAX;
            return Err(Error::PortMapping(
                bee_core::PortMappingError::GenerationExhausted,
            ));
        };
        let route = match gateway {
            Some(Gateway::Explicit(_)) => GatewayRoute::Pinned,
            Some(Gateway::Auto) | None => GatewayRoute::Default,
        };
        let _entered = handle.enter();
        #[cfg(target_os = "linux")]
        let native = if let Some(permit) = &self.native_io.native {
            if self
                .access_gate
                .management_view
                .as_ref()
                .is_none_or(|view| !view.active())
            {
                return Err(Error::PortMapping(
                    bee_core::PortMappingError::PolicyUnavailable,
                ));
            }
            let view = self.access_gate.management_view.as_ref().expect("checked");
            let member = self.native_member_fence(0, 0)?;
            Some(crate::native::mapping::Factory::prepare(
                permit.clone(),
                &self.transports.sockets[socket],
                &binding,
                member,
                view,
            )?)
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        let client = match &native {
            Some((factory, config)) => Client::new_bound_controlled_with_route(
                config.clone(),
                binding.clone(),
                factory.clone(),
                route,
            ),
            None => Client::new_bound_with_route(Config::default(), binding.clone(), route),
        }
        .map_err(|source| {
            Error::PortMapping(bee_core::PortMappingError::ClientFailed {
                source: Box::new(source),
            })
        })?;
        #[cfg(not(target_os = "linux"))]
        let client = Client::new_bound_with_route(Config::default(), binding.clone(), route)
            .map_err(|source| {
                Error::PortMapping(bee_core::PortMappingError::ClientFailed {
                    source: Box::new(source),
                })
            })?;
        #[cfg(target_os = "linux")]
        let native = native.map(|(factory, _)| factory);
        #[cfg(target_os = "linux")]
        if let Some(factory) = &native {
            factory.attach(client.watch_binding_state())?;
        }
        let info = client.watch_mapping_snapshot();
        let binding_revision = client.binding_state().revision;
        let seen_collection_state = self.telemetry.collection_state();
        let seen_sdk_counts = MappingSdkCounts::read(&client);
        client.update_local_port(port);
        // The first tick must not date a value that waited out this enable as fresh, and `enable`
        // has no clock of its own, so the slot inherits this Node's latest logical time.
        let looked_at = self.port_mapping_epoch();
        self.port_mapping_serial = generation;
        self.port_mapping = Some(PortMapping {
            client: Some(client),
            #[cfg(target_os = "linux")]
            native,
            #[cfg(target_os = "linux")]
            observation_owner: None,
            info,
            seen_info_sequence: 0,
            seen_failure_counts: MappingFailureCounts::default(),
            seen_sdk_counts,
            seen_collection_state,
            binding_revision,
            #[cfg(test)]
            test_binding_state: None,
            binding,
            gateway,
            socket,
            local,
            generation,
            published: true,
            disabled: false,
            verified: AtomicBool::new(false),
            confirmed: Some(member_expires),
            done: Arc::new(AtomicBool::new(false)),
            observation: None,
            observation_revision: 0,
            looked_at,
            #[cfg(all(test, feature = "connectivity-dht"))]
            suspend_permit_checkpoint: None,
        });
        Ok(())
    }

    /// Requests UDP port mapping for this Node's single IPv4 socket from a named or discovered
    /// gateway.
    ///
    /// This is the production entry point: it resolves the binding from the socket's own address
    /// (see [`Gateway`]) and then runs the same gates as [`Self::enable_port_mapping`]. A gateway
    /// this host cannot prove it reaches fails with `PortMappingError::BindingMismatch`,
    /// `PORT_MAPPING_NO_GATEWAY` or `PORT_MAPPING_NO_INTERFACE` before any client exists, so an
    /// unusable host degrades to "no mapping" instead of a request through another egress.
    pub fn enable_direct_port_mapping(
        &mut self,
        gateway: Gateway,
        interface: Option<&str>,
        handle: &tokio::runtime::Handle,
    ) -> Result<()> {
        self.enable_direct_port_mapping_with_source(gateway, interface, None, handle)
    }

    /// Resolve the gateway binding from a specific mesh socket, or the sole eligible IPv4 socket.
    pub fn enable_direct_port_mapping_with_source(
        &mut self,
        gateway: Gateway,
        interface: Option<&str>,
        source_socket: Option<usize>,
        handle: &tokio::runtime::Handle,
    ) -> Result<()> {
        self.track_mapping_enable(|node| {
            let (socket, local) = node.port_mapping_candidate(source_socket)?;
            let binding = direct::resolve(gateway, local, interface)?;
            node.enable_port_mapping_gated(binding, Some(socket), Some(gateway), handle)
        })
    }

    /// The latest observation of this Node's mapping slot, if one is still publishable and its own
    /// deadline has not been withdrawn by the tick.
    pub fn port_mapping_observation(&self) -> Option<MappingObservation> {
        let state = self.port_mapping.as_ref()?;
        if !state.published || !state.binding_current() {
            return None;
        }
        let mut observation = state.observation.clone()?;
        #[cfg(not(target_os = "linux"))]
        if self.native_io.native.is_some() {
            return None;
        }
        #[cfg(target_os = "linux")]
        if self.native_io.native.is_some() {
            state.announcement_owner()?;
        }
        // An inbound proof is a fact about the socket, not about the backend's last answer, so it
        // is read here instead of waiting for a new answer to be published.
        observation.reachable = state.reachability();
        Some(observation)
    }

    /// Records one accepted inbound path as this Node's mapping proof.
    ///
    /// The caller passes the socket the authenticated frame really arrived on, so a path on any
    /// other socket proves nothing here; the bound tuple is re-read rather than trusted, so a slot
    /// whose socket already moved cannot inherit the proof. Only a peer-initiated authenticated
    /// path calls this: a gateway answer, a lease renewal, STUN, DHT and a publication never do.
    ///
    /// `shortcut:` the guard is that the current answer really granted a tuple other than the local
    /// one, which an injected or self tuple is not (a local peer then reaches that port directly);
    /// a LAN peer dialling the local port of a genuine mapping still reads the same. Upgrade when
    /// the socket can report the original destination of a forwarded datagram.
    pub(crate) fn port_mapping_inbound_path(&self, socket: usize) {
        let Some(state) = self.port_mapping.as_ref() else {
            return;
        };
        let Some(granted) = state.observation.as_ref() else {
            // No current answer means no external tuple to be reached at, so nothing to verify.
            return;
        };
        if granted.external == state.local {
            return;
        }
        let mapped = SocketAddr::V4(state.local);
        if socket != state.socket
            || self
                .transports
                .sockets
                .get(socket)
                .and_then(|bound| bound.local_addr().ok())
                != Some(mapped)
        {
            return;
        }
        state.mark_inbound_verified(state.generation);
    }

    /// Requests the release of the mapping and returns an owned future that only waits for the
    /// backend's own stop.
    ///
    /// The call itself withdraws publication and the generation and asks the backend to release the
    /// mapping, so the published facts change before anything is awaited. The returned future
    /// borrows nothing from this Node, so a driver can keep polling and sending the same Node while
    /// the backend shuts down. This Node keeps its client until the confirmed stop is reaped by a
    /// later poll or enable.
    ///
    /// Cancelling the future keeps the slot and its client, so the stop can be requested again and
    /// no service is detached. Outside a Tokio runtime it resolves to
    /// `PORT_MAPPING_NO_RUNTIME` and keeps the owner, although publication already went away.
    /// Without a slot nothing is closed and it resolves to `Ok(())`.
    ///
    /// A failed stop keeps the slot disabled and unconfirmed: the stopped client is never revived,
    /// enable reports `PORT_MAPPING_CLEANUP_PENDING`, and a retry cannot be confirmed either because
    /// the backend folds every stop failure into one error. The only documented recovery is to
    /// rebuild the Node.
    pub fn disable_port_mapping(&mut self) -> impl Future<Output = Result<()>> + Send + use<> {
        #[cfg(feature = "connectivity-dht")]
        self.discovery_revoke_announcement();
        let mut stopped = None;
        let cleanup = match self.port_mapping.as_mut() {
            None => None,
            Some(state) => {
                state.stop();
                stopped = Some(state.generation);
                let client = state.client.clone();
                let done = state.done.clone();
                if let Some(client) = &client {
                    client.deactivate();
                }
                client.map(|client| (client, done))
            }
        };
        if let Some(generation) = stopped {
            self.port_mapping_serial = self.port_mapping_serial.max(generation);
        }
        self.sync_mapping_publication(self.port_mapping_epoch());
        async move {
            let Some((client, done)) = cleanup else {
                return Ok(());
            };
            // The backend's stop deadline is its own Tokio timer, so it needs a runtime at poll
            // time. This is checked here, never when the future is created.
            if tokio::runtime::Handle::try_current().is_err() {
                return Err(Error::PortMapping(bee_core::PortMappingError::NoRuntime));
            }
            client
                .shutdown()
                .await
                .map_err(|_| Error::PortMapping(bee_core::PortMappingError::ShutdownFailed))?;
            done.store(true, Ordering::Release);
            Ok(())
        }
    }

    /// Frees a slot whose backend stop is confirmed. Every slot owns its client and its flag, so a
    /// late confirmation of an older generation can never free a newer slot.
    fn port_mapping_reap(&mut self) {
        let Some(state) = self.port_mapping.as_ref() else {
            return;
        };
        if !state.disabled || !state.done.load(Ordering::Acquire) {
            return;
        }
        self.port_mapping = None;
    }

    /// Per-tick re-read: authority, the original tuple, TCP-only mode and the observation's own
    /// deadline. A lost authority withdraws the local observation and the publication of this
    /// generation before the backend is released; an ordinary durable commit in flight suspends
    /// publication. Lab keeps its lease, while Native requests cleanup and needs a fresh RPC after
    /// confirmation. An answer that arrives while nothing may be published is dropped instead of
    /// being republished on resume. An expired
    /// observation is withdrawn with its generation while the slot, its client and every Session stay
    /// as they are: this is a local revalidation bound, not a gateway lease revocation. No Session,
    /// Counter, Path or Label is touched, nothing is awaited and no mapping IO happens here.
    pub(crate) fn port_mapping_tick(&mut self, now: u64) {
        // The one logical clock this Node stores, so a slot enabled later inherits a trusted bound.
        self.port_mapping_polled_at = now;
        self.port_mapping_reap();
        let Some(state) = self.port_mapping.as_ref() else {
            return;
        };
        if state.disabled {
            self.port_mapping
                .as_mut()
                .expect("checked")
                .rebaseline_sdk_metrics();
            return;
        }
        #[cfg(feature = "connectivity-dht")]
        let previous = state.observation.as_ref().map(|answer| {
            (
                answer.generation,
                state.observation_revision,
                answer.observed_ms,
                answer.external,
                answer.validation_deadline_ms,
            )
        });
        // Preserve tuple/authority checks and the previous time bound on an event-withdrawal tick.
        let since = state.looked_at;
        let (socket, local, confirmed) = (state.socket, state.local, state.confirmed);
        let tuple = self
            .transports
            .sockets
            .get(socket)
            .and_then(|socket| socket.local_addr().ok());
        let retained = tuple == Some(SocketAddr::V4(local))
            && self.port_mapping_scope(Some(socket)).is_ok()
            && self.trust.member(&self.id()).is_ok();
        if !retained {
            self.port_mapping_stop();
            return;
        }
        #[cfg(target_os = "linux")]
        if let Some(factory) = self
            .port_mapping
            .as_ref()
            .and_then(|state| state.native.clone())
            && let Ok(Policy::Allow { member_expires }) = self.port_mapping_policy(now)
        {
            let confirmation = self.native_member_fence(now, 0).and_then(|member| {
                let view = self
                    .access_gate
                    .management_view
                    .as_ref()
                    .ok_or(Error::PortMapping(
                        bee_core::PortMappingError::PolicyUnavailable,
                    ))?;
                factory.confirm_member(member, view).map_err(Error::from)
            });
            if confirmation.is_err() {
                self.port_mapping_stop();
                return;
            }
            let state = self.port_mapping.as_mut().expect("checked");
            state.confirmed = Some(member_expires);
            state.wake_native_client();
        }
        let state = self.port_mapping.as_ref().expect("checked");
        let kernel = state.binding_state(state.client.as_ref().expect("owned client"));
        if kernel.revision != state.binding_revision {
            // The trusted egress behind this slot moved: the old binding revision cannot be reused.
            self.telemetry
                .add(crate::telemetry::Counter::PortMappingGatewayChanged, 1);
            #[cfg(feature = "connectivity-dht")]
            self.discovery_revoke_announcement();
            let state = self.port_mapping.as_mut().expect("checked");
            state.rebaseline_sdk_metrics();
            state.observation = None;
            state.verified.store(false, Ordering::Release);
            let delta = kernel.revision.checked_sub(state.binding_revision);
            match delta.and_then(|delta| state.generation.checked_add(delta)) {
                Some(generation) if kernel.revision != u64::MAX && generation != u64::MAX => {
                    state.generation = generation
                }
                _ => {
                    state.generation = u64::MAX;
                    state.stop();
                    if let Some(client) = &state.client {
                        client.deactivate();
                    }
                }
            }
            state.binding_revision = kernel.revision;
            self.port_mapping_serial = self.port_mapping_serial.max(state.generation);
            // Keep the previous time bound: a new-epoch Some may already be waiting in the watch.
            let stopped = state.disabled;
            let confirmed = state.confirmed;
            if stopped
                || self.port_mapping_scope(Some(socket)).is_err()
                || self.trust.member(&self.id()).is_err()
            {
                self.port_mapping_stop();
            } else {
                match self.port_mapping_policy(now) {
                    Ok(Policy::Allow { .. }) => {}
                    Ok(Policy::Pending { wall })
                        if confirmed.is_some_and(|expires| wall < expires) =>
                    {
                        let state = self.port_mapping.as_mut().expect("checked");
                        state.suspend();
                        state.discard();
                        self.port_mapping_serial = self.port_mapping_serial.max(state.generation);
                    }
                    _ => self.port_mapping_stop(),
                }
            }
            // Withdraw the mapping from local announcements before returning on the event path.
            self.sync_mapping_publication(now);
            return;
        }
        match self.port_mapping_policy(now) {
            Ok(Policy::Allow { member_expires }) => {
                let counts = {
                    let state = self.port_mapping.as_mut().expect("checked");
                    state.confirmed = Some(member_expires);
                    if !state.published {
                        // The watch read is the boundary between suspended and resumed facts.
                        state.discard();
                    }
                    state.published = true;
                    state.sample_sdk_metrics(&self.telemetry);
                    state.refresh(&self.telemetry, now, since)
                };
                for (code, count) in [
                    ("PORT_MAPPING_TIMEOUT", counts.timeout),
                    ("PORT_MAPPING_REFUSED", counts.refused),
                    ("PORT_MAPPING_UNSUPPORTED", counts.unsupported),
                    ("PORT_MAPPING_FAILED", counts.other),
                ] {
                    if count != 0 {
                        self.stats.control_errors = self.stats.control_errors.saturating_add(count);
                        self.record_drop_code(code, count);
                        self.telemetry.record_mapping_failure_count(code, count);
                    }
                }
            }
            // Nothing is confirmed right now, so no observation and no publication survives. The
            // Lab keeps its lease while the previous allow covers this window; Native asks the
            // SDK to clean up, retaining the client. The candidate itself authorizes nothing.
            Ok(Policy::Pending { wall }) => {
                if confirmed.is_some_and(|expires| wall < expires) {
                    #[cfg(feature = "connectivity-dht")]
                    self.discovery_revoke_announcement();
                    let state = self.port_mapping.as_mut().expect("checked");
                    state.suspend();
                    // Every suspended tick drops what arrived meanwhile, so a resume can never
                    // re-read it as an answer whose window starts at this tick's `since`.
                    state.discard();
                    self.port_mapping_serial = self.port_mapping_serial.max(state.generation);
                    self.sync_mapping_publication(now);
                } else {
                    self.port_mapping_stop();
                }
            }
            Err(_) => self.port_mapping_stop(),
        }
        if let Some(state) = self.port_mapping.as_mut() {
            self.port_mapping_serial = self.port_mapping_serial.max(state.generation);
            state.looked_at = now;
        }
        #[cfg(feature = "connectivity-dht")]
        {
            let current = self.port_mapping.as_ref().and_then(|state| {
                state.observation.as_ref().map(|answer| {
                    (
                        answer.generation,
                        state.observation_revision,
                        answer.observed_ms,
                        answer.external,
                        answer.validation_deadline_ms,
                    )
                })
            });
            if previous != current {
                self.discovery_revoke_announcement();
            }
        }
    }

    /// Rebase on real collection-switch transitions, including a period with no Node polls.
    pub(crate) fn port_mapping_metrics_rebaseline(&mut self) {
        let collection_state = self.telemetry.collection_state();
        if let Some(state) = self.port_mapping.as_mut() {
            state.rebaseline_sdk_metrics();
            // A concurrent transition changes the fingerprint and forces another rebase at poll.
            state.seen_collection_state = collection_state;
        }
    }

    /// The tightest trusted logical-time lower bound for a value the backend publishes after an
    /// enable.
    ///
    /// Such a value can only arrive after the enable, which itself happens after this Node's latest
    /// poll, so that poll's `now` is what a new slot inherits. A published management view carries
    /// `now` from the same domain and covers a Node that was configured before it ever polled; a Node
    /// that never polled starts at zero, the beginning of its own domain. This is never a wall clock.
    fn port_mapping_epoch(&self) -> u64 {
        let view = self
            .access_gate
            .management_view
            .as_ref()
            .map_or(0, |view| view.now);
        self.port_mapping_polled_at.max(view)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn port_mapping_suspend_native(&mut self) {
        if self
            .port_mapping
            .as_ref()
            .is_none_or(|state| state.native.is_none())
        {
            return;
        }
        #[cfg(feature = "connectivity-dht")]
        self.discovery_revoke_announcement();
        let state = self.port_mapping.as_mut().expect("checked");
        state.suspend();
        self.port_mapping_serial = self.port_mapping_serial.max(state.generation);
        self.sync_mapping_publication(self.port_mapping_epoch());
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn port_mapping_stop_native(&mut self) {
        if self.native_io.native.is_some() {
            self.port_mapping_stop();
        }
    }

    /// Withdraws the publication of this generation, then asks the backend to release the mapping.
    /// The slot stays disabled, so a later allow cannot revive it.
    fn port_mapping_stop(&mut self) {
        #[cfg(feature = "connectivity-dht")]
        self.discovery_revoke_announcement();
        let Some(state) = self.port_mapping.as_mut() else {
            return;
        };
        state.stop();
        self.port_mapping_serial = self.port_mapping_serial.max(state.generation);
        if let Some(client) = &state.client {
            client.deactivate();
        }
        self.sync_mapping_publication(self.port_mapping_epoch());
    }

    /// Whether this Node may request a mapping at all, before any gateway is contacted.
    ///
    /// A mapping is requested for one already bound IPv4 socket of a HopAuth node. With a permit
    /// the declared gateway mapping and the fixture's FD checks decide; without one the request
    /// goes out over an ordinary OS socket, which is exactly what the direct policy allows.
    fn port_mapping_scope(&self, _source_socket: Option<usize>) -> Result<()> {
        if let Some(permit) = &self.native_io.native {
            permit.check()?;
            #[cfg(feature = "isolated-kernel-fixture")]
            if permit.core().fixture().is_some() {
                let mesh = SocketAddrV4::new(std::net::Ipv4Addr::new(11, 0, 0, 1), 47817);
                permit.core().mapping_for_mesh(mesh)?;
                let (socket, _) = self.port_mapping_candidate(_source_socket)?;
                permit.check_mapping_fixture(&self.transports.sockets[socket])?;
            }
        }
        if !self.transports.require_hop_auth {
            return Err(Error::PortMapping(
                bee_core::PortMappingError::RequiresHopAuth,
            ));
        }
        if self.transports.tcp_only {
            return Err(Error::PortMapping(
                bee_core::PortMappingError::TcpOnlyUnsupported,
            ));
        }
        Ok(())
    }

    /// The managed gate: only a healthy, durably confirmed configuration allows mapping, only a
    /// current member has a policy, and an absent policy denies. `Policy::Pending` is the one
    /// temporary answer: an ordinary durable commit is in flight, or an authorization that is still
    /// confirmed has no confirmed projection yet. It never authorizes anything by itself.
    fn port_mapping_policy(&self, now: u64) -> Result<Policy> {
        if self.access_gate.management_view.is_none() && self.management_plane.is_none() {
            return Ok(Policy::Allow {
                member_expires: u64::MAX,
            });
        }
        let view = self
            .access_gate
            .management_view
            .as_ref()
            .ok_or(Error::PortMapping(
                bee_core::PortMappingError::PolicyUnavailable,
            ))?;
        // Never a wall-clock zero fallback: an expired member would then still read as active.
        let wall = view.wall_at(Some(now));
        // A pending projection must never hide a deny in the last durable state.
        let state = &view.state;
        if state.is_unavailable() {
            return Err(Error::PortMapping(
                bee_core::PortMappingError::PolicyUnavailable,
            ));
        }
        let member = state.member(&self.id(), wall).ok_or(Error::PortMapping(
            bee_core::PortMappingError::PolicyUnknown,
        ))?;
        let policy = state
            .connectivity_policy(&self.id(), wall)
            .ok_or(Error::PortMapping(
                bee_core::PortMappingError::PolicyUnknown,
            ))?;
        if !policy.mapping_allow {
            return Err(Error::Rpc(RpcFailure::PortMappingPolicyDenied));
        }
        if !view.active() {
            if self.management_ready() || self.management_pending() {
                return Ok(Policy::Pending { wall });
            }
            return Err(Error::PortMapping(
                bee_core::PortMappingError::PolicyUnavailable,
            ));
        }
        self.authorized_config()
            .map_err(|_| Error::PortMapping(bee_core::PortMappingError::PolicyUnavailable))?;
        Ok(Policy::Allow {
            member_expires: member.expires,
        })
    }

    /// 清理旧绑定和等待网关期间也要观察撤权。写入尚未确认时继续等待。
    pub(crate) fn mapping_rebind_allowed(&self, now: u64) -> Result<bool> {
        Ok(matches!(
            self.port_mapping_policy(now)?,
            Policy::Allow { .. }
        ))
    }

    /// The selected socket's address must be the binding's own egress.
    fn port_mapping_socket(
        &self,
        binding: &GatewayBinding,
        source_socket: Option<usize>,
    ) -> Result<(usize, SocketAddrV4)> {
        if binding.local_addr.is_unspecified() || binding.interface.is_empty() {
            return Err(Error::PortMapping(
                bee_core::PortMappingError::BindingMismatch,
            ));
        }
        let (index, local) = self.port_mapping_candidate(source_socket)?;
        if *local.ip() != binding.local_addr {
            return Err(Error::PortMapping(
                bee_core::PortMappingError::BindingMismatch,
            ));
        }
        Ok((index, local))
    }

    /// Select an actual, concrete IPv4 socket, never a wildcard or an unbound FD.
    fn port_mapping_candidate(
        &self,
        source_socket: Option<usize>,
    ) -> Result<(usize, SocketAddrV4)> {
        let eligible = |local: SocketAddrV4| local.port() != 0 && !local.ip().is_unspecified();
        let bad_port = || Error::Invalid("PORT_MAPPING_BAD_PORT");
        if let Some(index) = source_socket {
            let bad_source = || Error::Invalid("PORT_MAPPING_SOURCE_SOCKET");
            let socket = self.transports.sockets.get(index).ok_or_else(bad_source)?;
            let SocketAddr::V4(local) = socket.local_addr()? else {
                return Err(bad_source());
            };
            return eligible(local)
                .then_some((index, local))
                .ok_or_else(bad_port);
        }
        let mut found = None;
        for (index, socket) in self.transports.sockets.slots() {
            if let SocketAddr::V4(local) = socket.local_addr()?
                && eligible(local)
                && found.replace((index, local)).is_some()
            {
                return Err(Error::PortMapping(
                    bee_core::PortMappingError::SocketAmbiguous,
                ));
            }
        }
        found.ok_or_else(bad_port)
    }
}

impl Drop for PortMapping {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(factory) = &self.native {
            factory.revoke();
        }
    }
}

/// Same watch injection as the mapping fixtures, after the ordinary owner and gates are created.
#[cfg(all(test, feature = "connectivity-dht"))]
pub(super) fn injected_discovery_watch(
    node: &mut Node,
    runtime: &tokio::runtime::Runtime,
) -> Result<tokio::sync::watch::Sender<MappingSnapshot>> {
    let local_addr = node
        .addresses()?
        .into_iter()
        .find_map(|address| match address {
            SocketAddr::V4(address) => Some(*address.ip()),
            SocketAddr::V6(_) => None,
        })
        .ok_or(Error::PortMapping(
            bee_core::PortMappingError::SocketAmbiguous,
        ))?;
    node.enable_port_mapping(
        GatewayBinding {
            local_addr,
            gateway_addr: local_addr,
            interface: "lo".to_string(),
        },
        runtime.handle(),
    )?;
    Ok(tests::injected_watch(node, runtime))
}

#[cfg(test)]
#[path = "mapping_tests.rs"]
pub(crate) mod tests;
