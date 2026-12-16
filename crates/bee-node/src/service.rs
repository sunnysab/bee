//! Opt-in service control plane. Durable admission precedes publication or a positive ACL answer.
use bee_core::RpcFailure;
mod admin_artifacts;
mod audit;
pub mod bridge;
mod connectivity;
use crate::local_control as control;
pub mod dns;
pub mod exposure;
#[cfg(any(test, feature = "test-harness"))]
pub mod fixture;
mod guest;
pub(crate) mod host;
mod mgmt_api;
mod reload;
mod request_journal;
pub use guest::runtime::{
    run as run_guest, run_async as run_guest_async, run_native as run_native_guest,
    run_native_async as run_native_guest_async,
};
pub mod guest_admission;
mod member_config;
pub(crate) mod output;
pub use output::set_event_writer;
mod persistence;
pub mod proxy;
mod registry;
mod run;
pub mod runtime;
mod store;
pub mod tcp;
mod transport;
use crate::{Bucket, Node};
use bee_local_config::journal::Journal;
use bee_core::{
    Error, NodeId, Result,
    identity::{Identity, node_id},
    management::{self, MANAGE_ACL, PUBLISH_SERVICES, Scope, principal_id},
    membership::{Members, Ticket},
    service::{
        Kind, Record, RecordClaims,
        exposure::Lease,
        grant::{Grant, Revocation},
        policy::{self, Apply, Decision, Event, Key},
        registry::{Definition, Instance},
    },
};
use std::{
    collections::VecDeque,
    fs::{self, DirBuilder, File},
    ops::Range,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

impl crate::access_gate::AccessGate {
    /// 服务只接受精确资源授权。正在持久化的 ACL 变更可以提前收紧，不能提前放行。
    fn service_resource_allowed(
        &self,
        view: &crate::access_gate::ManagementView,
        subject: NodeId,
        resource: management::ResourceId,
        wall: u64,
    ) -> bool {
        self.pending_acl != Some((subject, resource))
            && view.state.acl(&subject, &resource, wall) == management::Access::Allow
    }
}

pub const FEATURE: u64 = 1 << 16;
const QUEUE: usize = 64;
const EXPIRY_LOOKAHEAD_MS: u64 = 250;

const SERVICE_SEQUENCE: &str = "service.sequence";
const SERVICE_STATE: &str = "service.state";
const GUEST_BUDGET: &str = "guest.budget";

/// Read-only startup check: a restore must find both required files. It creates
/// nothing and does not prove freshness or validate content.
pub(crate) fn check_state(path: &Path, initialize: bool) -> Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        // 创建模式由 `Plane::open` 真正建目录；恢复模式缺目录是稳定缺失，而不是 IO 失败。
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return if initialize {
                Ok(())
            } else {
                Err(Error::Invalid("SERVICE_STATE_REQUIRED"))
            };
        }
        Err(error) => return Err(error.into()),
    };
    // SAFETY: geteuid only reads this process's effective uid.
    let uid = unsafe { libc::geteuid() };
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != uid
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(Error::Invalid("UNSAFE_SERVICE_DIRECTORY"));
    }
    if !initialize
        && !(path.join(SERVICE_SEQUENCE).try_exists()? && path.join(SERVICE_STATE).try_exists()?)
    {
        return Err(Error::Invalid("SERVICE_STATE_REQUIRED"));
    }
    Ok(())
}

/// A rejoined identity starts with an empty service history and a fresh sequence space.
pub(crate) fn initialize_rejoin(
    directory: &Path,
    network: bee_core::NetworkId,
    owner: NodeId,
    authorities: &[[u8; 32]],
) -> Result<()> {
    DirBuilder::new().mode(0o700).create(directory)?;
    let _journal = Journal::open(&directory.join(SERVICE_SEQUENCE), network, owner)?;
    let _store = store::Store::open(
        &directory.join(SERVICE_STATE),
        network,
        owner,
        authorities.to_vec(),
        true,
    )?;
    File::open(directory)?.sync_all()?;
    Ok(())
}
/// Read-only management limit over the legacy service plane; never serialized into the service store.
#[derive(Clone)]
pub(crate) struct Management {
    state: Arc<management::State>,
    ready: Arc<AtomicBool>,
    version: Arc<AtomicU64>,
}
impl Management {
    fn active(&self) -> Result<&management::State> {
        if !self.ready.load(Ordering::Acquire) || self.state.is_unavailable() {
            return Err(Error::Governance(
                bee_core::management::GovernanceError::ViewUnavailable,
            ));
        }
        Ok(self.state.as_ref())
    }
}
/// Permission class a revocation needs when its target is unknown locally.
fn revocation_mask(target_kind: u8) -> u16 {
    if matches!(target_kind, 1 | 2) {
        MANAGE_ACL
    } else {
        PUBLISH_SERVICES
    }
}
struct Flood {
    row: store::Row,
    targets: VecDeque<NodeId>,
}
struct Candidate {
    policy: policy::State,
    guests: bee_core::service::guest::State,
    registry: bee_core::service::registry::Registry,
    exposures: exposure::Table,
}
impl Candidate {
    fn tick(&mut self, wall: u64, now: u64) {
        self.policy.tick(wall, now);
        self.guests.tick(wall, now);
        self.registry.tick(wall, now);
        self.exposures.tick(wall, now);
    }

    fn matches_snapshot(&self, plane: &Plane) -> bool {
        self.policy.snapshot() == plane.policy.snapshot()
            && self.guests.snapshot() == plane.guests.snapshot()
            && self.registry.snapshot() == plane.registry.snapshot()
            && self.exposures.snapshot() == plane.exposures.snapshot()
    }
}

pub(crate) struct Plane {
    owner: NodeId,
    policy: policy::State,
    guests: bee_core::service::guest::State,
    management: Option<Management>,
    registry: bee_core::service::registry::Registry,
    exposures: exposure::Table,
    local_instances: std::collections::BTreeMap<([u8; 16], [u8; 16]), (u16, u64)>,
    store: persistence::Persistence,
    pending: Option<Candidate>,
    // Wall/monotonic bounds through which a tick cannot change the current durable facts.
    checked_expiry_through: Option<(u64, u64)>,
    incoming: VecDeque<(NodeId, Record, Option<Ticket>)>,
    deferred: VecDeque<([u8; 32], Vec<NodeId>, Option<NodeId>)>,
    sequence: Range<u64>,
    queue: VecDeque<Flood>,
    input: Bucket,
    output: Bucket,
    cursor: usize,
    next_entropy: u64,
    next_negative_refresh: u64,
    sent: u64,
}
#[derive(Clone, Debug)]
pub struct Resources {
    pub policy_events: usize,
    pub unavailable: bool,
    pub healthy: bool,
    pub pending: bool,
    pub queued: usize,
    pub sent: u64,
}
impl Plane {
    pub(crate) fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !self.store.busy() && !self.incoming.is_empty() {
            return std::task::Poll::Ready(Ok(()));
        }
        self.store.poll_ready(cx)
    }

    fn open(
        path: &Path,
        members: &Members,
        owner: NodeId,
        roots: Vec<[u8; 32]>,
        initialize: bool,
        wall: u64,
        now: u64,
    ) -> Result<Self> {
        let network = members.get(&owner, wall, now)?.network;
        if initialize && !path.exists() {
            DirBuilder::new().mode(0o700).create(path)?;
        }
        check_state(path, initialize)?;
        let seq = path.join(SERVICE_SEQUENCE);
        let state = path.join(SERVICE_STATE);
        // 创建模式在这里拒绝已存在的任一半，避免用旧的成对状态重新初始化。
        if initialize && (seq.try_exists()? || state.try_exists()?) {
            return Err(Error::Invalid("SERVICE_STATE_PAIR_MISMATCH"));
        }
        // 恢复只打开既有文件：即使它在共用检查之后消失，也绝不补建一个空日志。
        let mut journal = if initialize {
            Journal::open(&seq, network, owner)?
        } else {
            match Journal::open_existing(&seq, network, owner) {
                Ok(journal) => journal,
                Err(Error::Invalid("SEQUENCE_JOURNAL_REQUIRED")) => {
                    return Err(Error::Invalid("SERVICE_STATE_REQUIRED"));
                }
                Err(error) => return Err(error),
            }
        };
        if journal.was_created() != initialize {
            return Err(Error::Invalid("SERVICE_STATE_PAIR_MISMATCH"));
        }
        let store = store::Store::open(&state, network, owner, roots.clone(), initialize)?;
        let mut snapshots = Vec::new();
        let mut guest_rows = Vec::new();
        let mut exposure_rows = Vec::new();
        let mut registry_rows = bee_core::service::registry::Snapshot {
            unavailable: store.unavailable()?,
            ..Default::default()
        };
        for row in store.rows()? {
            if row.record.claims.kind == Kind::Policy {
                snapshots.push(policy::Snapshot {
                    record: row.record.clone(),
                    ticket: row
                        .ticket
                        .clone()
                        .ok_or(Error::Invalid("SERVICE_MEMBER_PROOF_REQUIRED"))?,
                    expired: row.expired,
                    historical: row.historical,
                });
            } else if matches!(
                row.record.claims.kind,
                Kind::ServiceDefinition | Kind::ServiceInstance
            ) || (row.record.claims.kind == Kind::Revocation
                && bee_core::service::grant::Revocation::decode_body(&row.record.body)?.target_kind
                    >= 5)
            {
                let fact = bee_core::service::registry::Fact {
                    record: row.record.clone(),
                    ticket: row
                        .ticket
                        .clone()
                        .ok_or(Error::Invalid("SERVICE_MEMBER_PROOF_REQUIRED"))?,
                    expired: row.expired,
                };
                match row.record.claims.kind {
                    Kind::ServiceDefinition => registry_rows.definitions.push(fact),
                    Kind::ServiceInstance => registry_rows.instances.push(fact),
                    _ => registry_rows.revocations.push(fact),
                }
            } else if row.record.claims.kind == Kind::ExposureLease {
                exposure_rows.push(row.clone());
            } else if matches!(
                row.record.claims.kind,
                Kind::GuestGrant | Kind::Revocation | Kind::GuestConsent
            ) {
                guest_rows.push(bee_core::service::guest::Snapshot {
                    record: row.record.clone(),
                    ticket: row.ticket.clone(),
                    expired: row.expired,
                });
            } else {
                return Err(Error::Invalid("SERVICE_STATE_KIND_NOT_ENABLED"));
            }
        }
        let policy =
            policy::State::restore(network, snapshots, store.unavailable()?, members, wall, now)?;
        let guests = bee_core::service::guest::State::restore(
            network,
            guest_rows,
            store.unavailable()?,
            members,
            wall,
            now,
        )?;
        let registry = bee_core::service::registry::Registry::restore(
            network,
            members,
            registry_rows,
            wall,
            now,
        )?;
        let exposures = exposure::Table::restore(network, exposure_rows, members, wall, now)?;
        let sequence = journal.reserve(64)?;
        let store = persistence::Persistence::new(store, journal)?;
        Ok(Self {
            owner,
            policy,
            guests,
            management: None,
            registry,
            exposures,
            local_instances: Default::default(),
            store,
            pending: None,
            checked_expiry_through: None,
            incoming: VecDeque::new(),
            deferred: VecDeque::new(),
            sequence,
            queue: VecDeque::new(),
            input: Bucket::new(32, 32),
            output: Bucket::new(32, 32),
            cursor: 0,
            next_entropy: 0,
            next_negative_refresh: 0,
            sent: 0,
        })
    }
    fn persist(&mut self, candidate: policy::State) -> Result<()> {
        self.persist_all(candidate, self.guests.clone())
    }
    /// Binds the current management view as a read-only ceiling for this plane and its Guest facts.
    /// The shared handles make later publication and failure visible without a re-bind.
    pub(crate) fn set_management_limit(
        &mut self,
        state: Arc<management::State>,
        ready: Arc<AtomicBool>,
        version: Arc<AtomicU64>,
    ) {
        self.guests
            .set_management_limit(state.clone(), ready.clone(), version.clone());
        self.management = Some(Management {
            state,
            ready,
            version,
        });
    }
    fn persist_all(
        &mut self,
        policy: policy::State,
        guests: bee_core::service::guest::State,
    ) -> Result<()> {
        self.persist_components(
            policy,
            guests,
            self.registry.clone(),
            self.exposures.clone(),
        )
    }
    fn persist_components(
        &mut self,
        policy: policy::State,
        guests: bee_core::service::guest::State,
        registry: bee_core::service::registry::Registry,
        exposures: exposure::Table,
    ) -> Result<()> {
        self.store.ensure_healthy()?;
        self.checked_expiry_through = None;
        let mut rows: Vec<_> = policy
            .snapshot()
            .into_iter()
            .map(|f| store::Row {
                record: f.record,
                ticket: Some(f.ticket),
                expired: f.expired,
                historical: f.historical,
            })
            .collect();
        rows.extend(guests.snapshot().into_iter().map(|f| store::Row {
            record: f.record,
            ticket: f.ticket,
            expired: f.expired,
            historical: false,
        }));
        let r = registry.snapshot();
        rows.extend(
            r.definitions
                .into_iter()
                .chain(r.instances)
                .chain(r.revocations)
                .map(|f| store::Row {
                    record: f.record,
                    ticket: Some(f.ticket),
                    expired: f.expired,
                    historical: false,
                }),
        );
        rows.extend(exposures.snapshot());
        let unavailable = policy.unavailable() || guests.unavailable() || registry.unavailable();
        if rows == self.store.rows()? && unavailable == self.store.unavailable()? {
            self.policy = policy;
            self.guests = guests;
            self.registry = registry;
            self.exposures = exposures;
            return Ok(());
        }
        self.store.submit(rows, unavailable)?;
        self.pending = Some(Candidate {
            policy,
            guests,
            registry,
            exposures,
        });
        Ok(())
    }

    fn complete(&mut self) -> Result<()> {
        let completed = match self.store.poll() {
            Ok(completed) => completed,
            Err(error) => {
                self.pending = None;
                self.deferred.clear();
                self.incoming.clear();
                return Err(error);
            }
        };
        match completed {
            Some(persistence::Completion::Committed) => {
                let candidate = self
                    .pending
                    .take()
                    .ok_or(Error::Invalid("SERVICE_COMMIT_CONTEXT"))?;
                self.policy = candidate.policy;
                self.guests = candidate.guests;
                self.registry = candidate.registry;
                self.exposures = candidate.exposures;
                if let Some(limit) = &self.management {
                    self.guests.set_management_limit(
                        limit.state.clone(),
                        limit.ready.clone(),
                        limit.version.clone(),
                    );
                }
                for (id, peers, skip) in std::mem::take(&mut self.deferred) {
                    self.enqueue(id, &peers, skip)?;
                }
            }
            Some(persistence::Completion::Reserved(sequence)) => self.sequence = sequence,
            None => {}
        }
        Ok(())
    }

    fn advance(&mut self, wall: u64, now: u64) -> Result<()> {
        self.advance_state(wall, now)?;
        if !self.incoming.is_empty() {
            return Err(Error::Rpc(RpcFailure::ServiceCommitBusy));
        }
        Ok(())
    }

    fn advance_state(&mut self, wall: u64, now: u64) -> Result<()> {
        self.complete()?;
        self.store.ensure_healthy()?;
        if self.store.unavailable()? {
            return Err(Error::Rpc(RpcFailure::ServiceStateUnavailable));
        }
        if !self
            .checked_expiry_through
            .is_some_and(|(w, n)| wall <= w && now <= n)
        {
            // Core expiring/pruning is one-way: if ticking a clone slightly ahead does not
            // change its snapshot, no earlier tick at this wall time will either. Never apply
            // the probe to the live state or delay an actual expiry when it fails.
            let through = now.saturating_add(EXPIRY_LOOKAHEAD_MS);
            let mut probe = self.candidate();
            probe.tick(wall, through);
            if probe.matches_snapshot(self) {
                self.checked_expiry_through = Some((wall, through));
            } else {
                let mut next = self.candidate();
                next.tick(wall, now);
                if !next.matches_snapshot(self) {
                    self.persist_components(
                        next.policy,
                        next.guests,
                        next.registry,
                        next.exposures,
                    )?;
                    return self.store.ensure_healthy();
                }
                self.checked_expiry_through = Some((wall, now));
            }
        }
        // Even without a durable change the live clocks must observe wall/monotonic floors.
        self.policy.tick(wall, now);
        self.guests.tick(wall, now);
        self.registry.tick(wall, now);
        self.exposures.tick(wall, now);
        self.store.ensure_healthy()
    }

    fn candidate(&self) -> Candidate {
        Candidate {
            policy: self.policy.clone(),
            guests: self.guests.clone(),
            registry: self.registry.clone(),
            exposures: self.exposures.clone(),
        }
    }
    fn accept(
        &mut self,
        r: Record,
        ticket: Option<Ticket>,
        members: &Members,
        wall: u64,
        now: u64,
    ) -> Result<Apply> {
        self.advance_state(wall, now)?;
        self.governance(&r, wall)?;
        if !self.input.take(1, now) {
            return Err(Error::Invalid("SERVICE_RECORD_RATE_LIMITED"));
        }
        if r.claims.kind != Kind::Policy {
            if ticket.is_some() {
                return Err(Error::Invalid("SERVICE_HISTORICAL_CONTEXT"));
            }
            if matches!(
                r.claims.kind,
                Kind::ServiceDefinition | Kind::ServiceInstance
            ) || (r.claims.kind == Kind::Revocation
                && bee_core::service::grant::Revocation::decode_body(&r.body)?.target_kind >= 5)
            {
                return self.accept_registry(r, members, wall, now);
            }
            if r.claims.kind == Kind::ExposureLease {
                return self.accept_exposure(r, members, wall, now);
            }
            return self.accept_guest(r, members, wall, now);
        }
        let mut candidate = self.policy.clone();
        let result = if let Some(ticket) = ticket {
            candidate.accept_historical(r, ticket, members, wall, now)?
        } else {
            candidate.accept(r, members, wall, now)?
        };
        if result != Apply::Duplicate {
            self.persist(candidate)?;
        }
        if result == Apply::CapacityDenied {
            return Err(Error::Rpc(RpcFailure::PolicyUnavailable));
        }
        Ok(result)
    }
    /// The management limit for every legacy service governance write and reception. `None` keeps
    /// the unmanaged behaviour; a record that can only withdraw access stays acceptable.
    fn governance(&self, r: &Record, wall: u64) -> Result<()> {
        let Some(management) = &self.management else {
            return Ok(());
        };
        if management
            .active()
            .is_ok_and(|state| self.scoped(state, r, wall))
            || self.narrowing(r)
        {
            return Ok(());
        }
        Err(Error::Rpc(RpcFailure::ManagementServiceUnauthorized))
    }
    /// Exact (mask, scope) proof for this record, derived from its typed body only.
    fn scoped(&self, state: &management::State, r: &Record, wall: u64) -> bool {
        let principal = principal_id(&r.origin);
        let permitted = |mask: u16, scope: Scope| state.permits(principal, mask, scope, wall);
        let permits_resource = |mask, bytes| {
            management::ResourceId::new(bytes)
                .is_some_and(|id| permitted(mask, Scope::Resource(id)))
        };
        match r.claims.kind {
            Kind::Policy => Event::decode_body(&r.body).is_ok_and(|event| {
                event.effect == policy::Effect::Allow
                    && if event.key.resource_kind == 4 {
                        permitted(MANAGE_ACL, Scope::Network)
                    } else {
                        permits_resource(MANAGE_ACL, event.key.resource)
                    }
            }),
            Kind::ServiceDefinition => Definition::decode_body(&r.body)
                .is_ok_and(|definition| permits_resource(PUBLISH_SERVICES, definition.service)),
            Kind::ServiceInstance => Instance::decode_body(&r.body)
                .is_ok_and(|instance| permits_resource(PUBLISH_SERVICES, instance.service)),
            Kind::ExposureLease => Lease::decode_body(&r.body)
                .is_ok_and(|lease| permits_resource(PUBLISH_SERVICES, lease.service)),
            Kind::GuestGrant => Grant::decode_body(&r.body, r.claims.network).is_ok_and(|grant| {
                grant.capabilities.iter().all(|cap| {
                    let Some(resource) = management::ResourceId::new(cap.resource) else {
                        return false;
                    };
                    permitted(MANAGE_ACL, Scope::Resource(resource))
                        && state
                            .guest_policy(&resource)
                            .is_some_and(|policy| policy.enabled)
                })
            }),
            Kind::Revocation => Revocation::decode_body(&r.body).is_ok_and(|revoke| {
                let resources = self.revoked_resources(&revoke);
                if resources.is_empty() {
                    permitted(revocation_mask(revoke.target_kind), Scope::Network)
                } else {
                    resources
                        .iter()
                        .all(|(resource, mask)| permits_resource(*mask, *resource))
                }
            }),
            // A Guest consent is the Guest's own limited agreement to an existing Grant;
            // the Grant's management limit is re-checked where the capability is used.
            Kind::GuestConsent => true,
        }
    }
    /// Records that can only withdraw access: any non-Allow Policy event, and a
    /// Revocation whose exact body is already a locally verified fact (the denial floor
    /// is re-signed to stay alive). A Deny never becomes an Allow here.
    fn narrowing(&self, r: &Record) -> bool {
        match r.claims.kind {
            Kind::Policy => {
                Event::decode_body(&r.body).is_ok_and(|event| event.effect != policy::Effect::Allow)
            }
            Kind::Revocation => {
                self.guests
                    .snapshot()
                    .into_iter()
                    .any(|fact| fact.record.body == r.body)
                    || self
                        .registry
                        .snapshot()
                        .revocations
                        .into_iter()
                        .any(|fact| fact.record.body == r.body)
            }
            _ => false,
        }
    }
    /// Exact resources a revocation really reaches, taken from locally verified records.
    /// An empty result means the target is unknown here, so no narrow scope can be claimed.
    fn revoked_resources(&self, revoke: &Revocation) -> Vec<([u8; 16], u16)> {
        match revoke.target_kind {
            // GrantID and GuestID: every capability resource of every matching Grant.
            1 | 2 => self
                .guests
                .snapshot()
                .into_iter()
                .filter(|fact| fact.record.claims.kind == Kind::GuestGrant)
                .filter_map(|fact| {
                    let grant =
                        Grant::decode_body(&fact.record.body, fact.record.claims.network).ok()?;
                    let hit = if revoke.target_kind == 1 {
                        fact.record.id().is_ok_and(|id| id == revoke.target)
                    } else {
                        grant.guest_id == revoke.target
                    };
                    hit.then_some(grant)
                })
                .flat_map(|grant| {
                    grant
                        .capabilities
                        .into_iter()
                        .map(|cap| (cap.resource, MANAGE_ACL))
                })
                .collect(),
            // ExposureID is the 16-byte id padded to 32.
            3 => self
                .exposures
                .snapshot()
                .into_iter()
                .filter(|row| row.record.id().is_ok_and(|id| id == revoke.target))
                .filter_map(|row| {
                    Lease::decode_body(&row.record.body)
                        .ok()
                        .map(|lease| (lease.service, PUBLISH_SERVICES))
                })
                .collect(),
            // Service instance and definition object IDs.
            5 | 6 => {
                let snapshot = self.registry.snapshot();
                let facts = if revoke.target_kind == 5 {
                    snapshot.instances
                } else {
                    snapshot.definitions
                };
                facts
                    .into_iter()
                    .filter(|fact| fact.record.id().is_ok_and(|id| id == revoke.target))
                    .filter_map(|fact| {
                        if revoke.target_kind == 5 {
                            Instance::decode_body(&fact.record.body)
                                .ok()
                                .map(|instance| (instance.service, PUBLISH_SERVICES))
                        } else {
                            Definition::decode_body(&fact.record.body)
                                .ok()
                                .map(|definition| (definition.service, PUBLISH_SERVICES))
                        }
                    })
                    .collect()
            }
            _ => Vec::new(),
        }
    }
    fn make_record(
        &mut self,
        identity: &Identity,
        members: &Members,
        (kind, body): (Kind, Vec<u8>),
        expires: u64,
        wall: u64,
        now: u64,
    ) -> Result<Record> {
        self.store.ensure_healthy()?;
        let member = members.get(&identity.id(), wall, now)?;
        if self.sequence.is_empty() {
            self.store.reserve(64)?;
            return Err(Error::Rpc(RpcFailure::ServiceCommitBusy));
        }
        let sequence = self
            .sequence
            .next()
            .ok_or(Error::Rpc(RpcFailure::ServiceSequenceExhausted))?;
        let r = Record::signed(
            identity,
            RecordClaims {
                kind,
                network: member.network,
                issuer_revision: member.revision,
                sequence,
                issued: wall,
                not_before: wall,
                expires,
            },
            body,
        )?;
        self.governance(&r, wall)?;
        Ok(r)
    }
    fn sign(
        &mut self,
        identity: &Identity,
        members: &Members,
        event: Event,
        expires: u64,
        wall: u64,
        now: u64,
    ) -> Result<Record> {
        let r = self.make_record(
            identity,
            members,
            (Kind::Policy, event.encode_body()?),
            expires,
            wall,
            now,
        )?;
        self.accept(r.clone(), None, members, wall, now)?;
        Ok(r)
    }
    fn enqueue(&mut self, id: [u8; 32], peers: &[NodeId], skip: Option<NodeId>) -> Result<()> {
        if self.store.busy() {
            if self.queue.len() + self.deferred.len() < QUEUE
                && !self.deferred.iter().any(|(known, _, _)| *known == id)
            {
                self.deferred.push_back((id, peers.to_vec(), skip));
            }
            return Ok(());
        }
        if self
            .queue
            .iter()
            .any(|f| f.row.record.id().is_ok_and(|known| known == id))
        {
            return Ok(());
        }
        let targets: VecDeque<_> = peers.iter().copied().filter(|p| Some(*p) != skip).collect();
        if targets.is_empty() || self.queue.len() >= QUEUE {
            return Ok(());
        }
        if let Some(row) = self
            .store
            .rows()?
            .iter()
            .find(|row| row.record.id().is_ok_and(|known| known == id))
        {
            self.queue.push_back(Flood {
                row: row.clone(),
                targets,
            });
        }
        Ok(())
    }
    fn current_member_record(r: &Record, members: &Members, wall: u64, now: u64) -> bool {
        r.check_time(wall).is_ok()
            && members.get(&node_id(&r.origin), wall, now).is_ok_and(|m| {
                m.network == r.claims.network
                    && m.subject == r.origin
                    && m.revision == r.claims.issuer_revision
                    && r.claims.issued >= m.not_before
                    && r.claims.issued < m.expires
            })
    }
    fn refresh_negatives(
        &mut self,
        identity: &Identity,
        members: &Members,
        peers: &[NodeId],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if now < self.next_negative_refresh {
            return Ok(());
        }
        self.next_negative_refresh = now.saturating_add(1000);
        let rows = self.store.rows()?;
        let mut replacement = None;
        for row in rows.iter().filter(|r| r.record.claims.kind == Kind::Policy) {
            let event = Event::decode_body(&row.record.body)?;
            if event.effect == policy::Effect::Allow {
                continue;
            }
            let heads = self.policy.frontier(event.key, members, wall, now);
            if !heads.contains(&row.record.id()?) {
                continue;
            }
            let fresh = heads.iter().any(|head| {
                rows.iter().any(|r| {
                    r.record.id().is_ok_and(|id| id == *head)
                        && Event::decode_body(&r.record.body)
                            .is_ok_and(|e| e.effect != policy::Effect::Allow)
                        && Self::current_member_record(&r.record, members, wall, now)
                })
            });
            if !fresh {
                replacement = Some((
                    Kind::Policy,
                    Event {
                        key: event.key,
                        effect: event.effect,
                        parents: heads.into_iter().take(16).collect(),
                    }
                    .encode_body()?,
                ));
                break;
            }
        }
        if replacement.is_none() {
            for row in rows.iter().filter(|r| {
                r.record.claims.kind == Kind::Revocation
                    && bee_core::service::grant::Revocation::decode_body(&r.record.body)
                        .is_ok_and(|v| matches!(v.target_kind, 1..=3))
            }) {
                let fresh = rows.iter().any(|r| {
                    r.record.claims.kind == Kind::Revocation
                        && r.record.body == row.record.body
                        && Self::current_member_record(&r.record, members, wall, now)
                });
                if !fresh {
                    replacement = Some((Kind::Revocation, row.record.body.clone()));
                    break;
                }
            }
        }
        if let Some(object) = replacement {
            let r = self.make_record(identity, members, object, u64::MAX, wall, now)?;
            self.accept(r.clone(), None, members, wall, now)?;
            self.enqueue(r.id()?, peers, None)?;
        }
        Ok(())
    }
    fn resources(&self) -> Resources {
        Resources {
            policy_events: self.policy.len(),
            unavailable: self.policy.unavailable()
                || self.guests.unavailable()
                || self.registry.unavailable()
                || self.store.unavailable().unwrap_or(true),
            healthy: match self.store.ensure_healthy() {
                Ok(()) | Err(Error::Rpc(RpcFailure::ServiceCommitBusy)) => true,
                Err(_) => false,
            },
            pending: self.store.busy() || !self.incoming.is_empty(),
            queued: self.queue.len() + self.deferred.len() + self.incoming.len(),
            sent: self.sent,
        }
    }
}
impl Node {
    /// Explicit local enablement; initializes neither public listeners nor production permission.
    pub fn enable_service_plane(
        &mut self,
        path: &Path,
        initialize: bool,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if self.service_plane.is_some() {
            return Err(Error::Invalid("SERVICE_ALREADY_ENABLED"));
        }
        self.check_member_lease(self.id(), now, false)?;
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceRequiresEnrollment))?;
        let mut p = Plane::open(
            path,
            &e.members,
            self.id(),
            e.roots.clone(),
            initialize,
            wall,
            now,
        )?;
        if let Some(view) = &self.access_gate.management_view {
            p.set_management_limit(view.state.clone(), view.ready.clone(), view.version.clone());
        }
        self.service_plane = Some(p);
        self.enrollment
            .as_mut()
            .expect("checked")
            .autonomy
            .request_refresh();
        Ok(())
    }
    async fn service_write<T>(
        &mut self,
        wall: u64,
        now: u64,
        operation: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        loop {
            self.flush_service().await?;
            match self.service_advance(wall, now) {
                Ok(()) => {}
                Err(Error::Rpc(RpcFailure::ServiceCommitBusy)) => {}
                Err(error) => return Err(error),
            }
            if !self.service_pending() {
                break;
            }
        }
        if let Some(plane) = &mut self.service_plane
            && plane.sequence.is_empty()
        {
            plane.store.reserve(64)?;
            self.flush_service().await?;
        }
        let result = operation(self);
        self.flush_service().await?;
        result
    }

    /// 为下一次签发预留序号；返回 true 表示本次只启动了预留。
    fn reserve_service_sequence_if_needed(&mut self) -> Result<bool> {
        let plane = self
            .service_plane
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
        if plane.sequence.is_empty() {
            plane.store.reserve(64)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn service_pending(&self) -> bool {
        self.service_plane
            .as_ref()
            .is_some_and(|plane| plane.store.busy() || !plane.incoming.is_empty())
    }

    /// Waits for already-submitted service writes. Success is a durable acknowledgement,
    /// not merely admission to the bounded worker queue.
    pub async fn flush_service(&mut self) -> Result<()> {
        self.check_management_available()?;
        let Some(plane) = &mut self.service_plane else {
            return Ok(());
        };
        loop {
            plane.complete()?;
            if !plane.store.busy() {
                return plane.store.ensure_healthy();
            }
            std::future::poll_fn(|cx| plane.store.poll_ready(cx)).await?;
        }
    }

    pub async fn shutdown_service(&mut self) -> Result<()> {
        let flushed = self.flush_service().await;
        let closed = match &mut self.service_plane {
            Some(plane) => plane.store.shutdown().await,
            None => Ok(()),
        };
        flushed.and(closed)
    }

    #[cfg(test)]
    pub(crate) fn service_record_count(&self) -> Result<usize> {
        let plane = self
            .service_plane
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
        Ok(plane.store.rows()?.len())
    }

    pub fn service_resources(&self) -> Option<Resources> {
        self.service_plane.as_ref().map(Plane::resources)
    }
    fn service_peers(&self, wall: u64, now: u64) -> Vec<NodeId> {
        let Some(e) = self.enrollment.as_ref() else {
            return Vec::new();
        };
        self.session_engine
            .hop_preferred
            .keys()
            .filter(|peer| {
                self.check_member_lease(**peer, now, false).is_ok()
                    && e.autonomy
                        .topology
                        .node_features(peer, wall, now)
                        .is_some_and(|flags| flags & FEATURE != 0)
            })
            .copied()
            .collect()
    }
    /// Publishes only after durable completion. The packet loop uses the private
    /// submission seam so it can keep processing I/O while this write is in flight.
    pub async fn publish_policy(
        &mut self,
        event: Event,
        expires: u64,
        wall: u64,
        now: u64,
    ) -> Result<[u8; 32]> {
        self.service_write(wall, now, |node| {
            node.submit_policy(event, expires, wall, now)
        })
        .await
    }

    pub(crate) fn submit_policy(
        &mut self,
        event: Event,
        expires: u64,
        wall: u64,
        now: u64,
    ) -> Result<[u8; 32]> {
        self.check_member_lease(self.id(), now, false)?;
        let peers = self.service_peers(wall, now);
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceRequiresEnrollment))?;
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
        let r = p.sign(&self.identity, &e.members, event, expires, wall, now)?;
        let id = r.id()?;
        p.enqueue(id, &peers, None)?;
        Ok(id)
    }
    /// ACL decision only: neither Grant consent nor a DATA/Path permission is implied.
    pub fn service_policy(&mut self, key: Key, wall: u64, now: u64) -> Result<Decision> {
        if let Some(view) = &self.access_gate.management_view {
            let allowed = key.subject_kind == 1
                && view.ready.load(Ordering::Acquire)
                && view
                    .state
                    .member(&key.subject, wall)
                    .is_some_and(|member| member.data)
                && management::ResourceId::new(key.resource).is_some_and(|resource| {
                    self.access_gate
                        .service_resource_allowed(view, key.subject, resource, wall)
                });
            if !allowed {
                return Ok(Decision::Denied);
            }
        }
        self.check_member_lease(self.id(), now, false)?;
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceRequiresEnrollment))?;
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
        p.advance(wall, now)?;
        Ok(p.policy.authorize(key, &e.members, wall, now))
    }
    pub fn policy_frontier(&self, key: Key, wall: u64, now: u64) -> Result<Vec<[u8; 32]>> {
        self.check_management_available()?;
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceRequiresEnrollment))?;
        let p = self
            .service_plane
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
        p.store.ensure_healthy()?;
        if p.store.unavailable()? {
            return Err(Error::Rpc(RpcFailure::ServiceStateUnavailable));
        }
        Ok(p.policy.frontier(key, &e.members, wall, now))
    }
    pub(crate) fn receive_service_record(
        &mut self,
        ingress: NodeId,
        bytes: &[u8],
        proof: Option<&[u8]>,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.check_member_lease(ingress, now, false)?;
        let r = Record::decode(bytes)?;
        if r.claims.kind == Kind::GuestConsent {
            return Err(Error::Invalid("GUEST_CONSENT_NOT_GOSSIP"));
        }
        let ticket = proof.map(Ticket::decode).transpose()?;
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
        if p.store.busy() || !p.incoming.is_empty() {
            if p.incoming.len() >= QUEUE {
                return Err(Error::Invalid("SERVICE_RECEIVE_QUEUE_FULL"));
            }
            p.incoming.push_back((ingress, r, ticket));
            return Ok(());
        }
        match self.accept_service_record(ingress, r.clone(), ticket.clone(), wall, now) {
            Err(Error::Rpc(RpcFailure::ServiceCommitBusy)) => {
                self.service_plane
                    .as_mut()
                    .expect("checked service")
                    .incoming
                    .push_back((ingress, r, ticket));
                Ok(())
            }
            result => result,
        }
    }

    fn accept_service_record(
        &mut self,
        ingress: NodeId,
        r: Record,
        ticket: Option<Ticket>,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.check_member_lease(ingress, now, false)?;
        let peers = self.service_peers(wall, now);
        let id = r.id()?;
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceRequiresEnrollment))?;
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
        let accepted = p.accept(r, ticket, &e.members, wall, now)?;
        if accepted != Apply::Duplicate {
            p.enqueue(id, &peers, Some(ingress))?;
        }
        Ok(())
    }
    pub(crate) fn service_advance(&mut self, wall: u64, now: u64) -> Result<()> {
        if let Some(p) = self.service_plane.as_mut() {
            p.advance_state(wall, now)?;
        } else {
            return Ok(());
        }
        for _ in 0..4 {
            let plane = self.service_plane.as_mut().expect("checked service");
            if plane.store.busy() {
                break;
            }
            let Some((ingress, record, ticket)) = plane.incoming.pop_front() else {
                break;
            };
            match self.accept_service_record(ingress, record.clone(), ticket.clone(), wall, now) {
                Err(Error::Rpc(RpcFailure::ServiceCommitBusy)) => {
                    self.service_plane
                        .as_mut()
                        .expect("checked service")
                        .incoming
                        .push_front((ingress, record, ticket));
                    break;
                }
                Err(error) => self.record_drop(error),
                Ok(()) => {}
            }
        }
        Ok(())
    }
    pub(crate) fn service_tick(&mut self, wall: u64, now: u64) -> Result<()> {
        if self.service_plane.is_none() {
            return Ok(());
        }
        let peers = self.service_peers(wall, now);
        let Some(p) = self.service_plane.as_mut() else {
            return Ok(());
        };
        p.advance(wall, now)?;
        let e = self
            .enrollment
            .as_ref()
            .expect("enabled requires enrollment");
        p.refresh_negatives(&self.identity, &e.members, &peers, wall, now)?;
        if p.store.busy() {
            return Ok(());
        }
        p.refresh_instances(&self.identity, &e.members, &peers, wall, now)?;
        if p.store.busy() {
            return Ok(());
        }
        if now >= p.next_entropy {
            p.next_entropy = now.saturating_add(200);
            let rows = p.store.rows()?;
            if !rows.is_empty() {
                p.cursor %= rows.len();
                let id = rows[p.cursor].record.id()?;
                p.cursor += 1;
                p.enqueue(id, &peers, None)?;
            }
        }
        for _ in 0..4 {
            let message = {
                let Some(p) = self.service_plane.as_mut() else {
                    break;
                };
                if p.queue.is_empty() || !p.output.take(1, now) {
                    break;
                }
                let Some(mut f) = p.queue.pop_front() else {
                    break;
                };
                let Some(peer) = f.targets.pop_front() else {
                    continue;
                };
                let r = &f.row.record;
                if r.claims.kind == Kind::GuestConsent {
                    continue;
                }
                let current = !f.row.expired
                    && self
                        .enrollment
                        .as_ref()
                        .expect("enabled requires enrollment")
                        .members
                        .get(&node_id(&r.origin), wall, now)
                        .is_ok_and(|m| m.revision == r.claims.issuer_revision)
                    && r.check_time(wall).is_ok();
                let current = current
                    && (r.claims.kind != Kind::ServiceInstance
                        || p.registry.instance_frontier_contains(r.id()?));
                if !current && r.claims.kind != Kind::Policy {
                    continue;
                }
                let payload = bee_core::control::Payload::ServiceObject {
                    record: r.encode()?,
                    historical_ticket: if r.claims.kind == Kind::Policy
                        && (f.row.historical || !current)
                    {
                        Some(
                            f.row
                                .ticket
                                .as_ref()
                                .ok_or(Error::Invalid("SERVICE_MEMBER_PROOF_REQUIRED"))?
                                .encode()?,
                        )
                    } else {
                        None
                    },
                };
                if !f.targets.is_empty() {
                    p.queue.push_back(f);
                }
                Some((peer, payload))
            };
            if let Some((peer, payload)) = message
                && self.check_member_lease(peer, now, false).is_ok()
            {
                match self.send_new(peer, peer, &payload, wall, now) {
                    Ok(_) => self.service_plane.as_mut().expect("present").sent += 1,
                    Err(error) => {
                        self.stats.control_errors += 1;
                        self.record_drop(error);
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
