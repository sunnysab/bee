//! Management host plane. Only durable, complete states reach the data-path view.
use bee_core::RpcFailure;
use bee_local_config::{ipam_store, management_store as store, management_store::Config};
#[cfg(target_os = "linux")]
pub mod epoch;
pub(crate) mod sync;
#[cfg(all(test, target_os = "linux"))]
mod tests;

use crate::{Bucket, ManagementView, Node};
use bee_core::management::GovernanceError;
use bee_core::{
    Error, IpamError, NodeId, Result,
    identity::Identity,
    ipam::{self, AddressClaim},
    management::{
        ALLOCATE_ADDRESSES, AddressClaimId, AddressClaimKind, Commit, Op, OpId, OperationClaims, PERMANENT,
        ReleaseAddress, ReserveAddress, Scope, State,
    },
};
use std::{
    collections::VecDeque,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, SyncSender},
    },
    thread::{self, JoinHandle},
    time::Instant,
};
use sync::{Effects, Message, Packet};
use tokio::sync::mpsc::error::TryRecvError;

pub(crate) const FEATURE: u64 = 1 << 17;
const QUEUE: usize = 64;

pub(crate) fn log_governance_action(
    action: &bee_core::management::Action,
    outcome: &'static str,
    reason: Option<&'static str>,
) {
    use bee_core::management::Action;
    if !matches!(
        action,
        Action::SetConnectivityPolicy(_) | Action::PutFirewallRule(_) | Action::RemoveFirewallRule(_)
    ) {
        return;
    }
    let level = if reason.is_some() { "warn" } else { "info" };
    crate::service::output::emit_level(level, || governance_event(action, outcome, reason));
}

fn governance_event(
    action: &bee_core::management::Action,
    outcome: &'static str,
    reason: Option<&'static str>,
) -> crate::service::NodeEvent {
    use bee_core::management::{Action, DhtMode, Effect};
    match action {
        Action::SetConnectivityPolicy(policy) => crate::service::NodeEvent::PolicyUpdated {
            peer: crate::management_rpc::hex(&policy.node),
            dht_allow: match policy.dht_allow {
                DhtMode::Off => "off",
                DhtMode::Lookup => "lookup",
                DhtMode::Announce => "announce",
            },
            mapping_allow: policy.mapping_allow,
            outcome,
            reason,
        },
        Action::PutFirewallRule(put) => crate::service::NodeEvent::FirewallRuleChanged {
            context: crate::management_rpc::hex(&put.rule.context),
            rule_id: put.rule.rule.to_string(),
            effect: match put.rule.effect {
                Effect::Allow => "allow",
                Effect::Deny => "deny",
            },
            outcome,
            reason,
        },
        Action::RemoveFirewallRule(remove) => crate::service::NodeEvent::FirewallRuleChanged {
            context: crate::management_rpc::hex(&remove.context),
            rule_id: remove.rule.to_string(),
            effect: "removed",
            outcome,
            reason,
        },
        _ => unreachable!("governance action is filtered before logging"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MulticastAuthorizationRevision {
    governance_available: bool,
    view_present: bool,
    view_active: bool,
    state_head: u64,
    view_version: u64,
    routes_version: u64,
    wall: u64,
    member: Option<(bool, bool)>,
    identity_valid: bool,
    lease_data: bool,
}

#[derive(Clone, Debug)]
pub struct AddressView {
    pub version: u64,
    pub realm: bee_core::management::RealmId,
    pub entries: Vec<ipam::Entry>,
}

/// Local policy for automatic Member claims. Guest leases and static reservations are independent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AutoClaimPolicy {
    pub enabled: bool,
    pub prefer_v4: Option<Ipv4Addr>,
    pub prefer_v6: Option<Ipv6Addr>,
    pub strict_preferred: bool,
    pub auto_pin: bool,
}

impl Default for AutoClaimPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            prefer_v4: None,
            prefer_v6: None,
            strict_preferred: false,
            auto_pin: true,
        }
    }
}

struct Candidate {
    configuration: Option<State>,
    addresses: ipam::State,
}
struct Published {
    configuration: Arc<State>,
    addresses: Arc<ipam::State>,
}

struct CommitFailure {
    error: Error,
    retryable: bool,
}
impl CommitFailure {
    fn stop(error: Error) -> Self {
        Self {
            error,
            retryable: false,
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(PartialEq, Eq)]
pub(crate) struct PendingFirewall {
    context: [u8; 32],
    pub(crate) rule: bee_core::management::RuleId,
    pub(crate) deny: Option<bee_core::firewall::FirewallRule>,
}

#[derive(PartialEq, Eq)]
enum WritePolicy {
    Pause,
    AddAllow,
    #[cfg(target_os = "linux")]
    Firewall(Arc<PendingFirewall>),
    #[cfg(target_os = "linux")]
    NodeAcl,
}

/// Linux 宿主规则的物化进度；提交和内核确认不是同一时刻。
#[cfg(target_os = "linux")]
#[derive(Default)]
struct HostPolicy {
    kernel_routes: Option<(u64, u64, u64)>,
    bridge_firewall: bool,
    host_node_acl: bool,
    // None 要求全部失效。可定位的变更只清理相关成员地址及变动规则匹配的连接。
    pending_acl: Option<(NodeId, bee_core::management::ResourceId)>,
    udp_deferred_since: Option<Instant>,
}

pub(crate) struct Plane {
    state: Arc<State>,
    ready: Arc<AtomicBool>,
    version: Arc<AtomicU64>,
    signer: Option<Identity>,
    sync: sync::Sync,
    sender: Option<SyncSender<Candidate>>,
    completed: bee_platform::worker::WorkerReplies<std::result::Result<Published, CommitFailure>>,
    addresses: Arc<ipam::State>,
    owner: NodeId,
    auto_claim_policy: AutoClaimPolicy,
    clock: (u64, u64),
    resource_at: u64,
    resource_cursor: usize,
    guest_requests: std::collections::BTreeSet<ipam::AuthorityProof>,
    guest_leases: Vec<ipam::GuestLease>,
    #[cfg(target_os = "linux")]
    guest_cache: Option<(u64, u64, u64, [u8; 32])>,
    gossip_at: u64,
    claims: VecDeque<(NodeId, AddressClaim)>,
    announcements: Vec<AddressClaim>,
    materialization_failed: bool,
    routes_required: bool,
    routes_version: u64,
    #[cfg(target_os = "linux")]
    host: HostPolicy,
    worker: Option<JoinHandle<()>>,
    busy: bool,
    write_policy: WritePolicy,
    disabled: bool,
    /// Unavailable evidence observed while a persist was in flight; written onto the
    /// published successor so a fork or capacity latch is not replaced by a host withdrawal.
    pending_latch: Option<State>,
    round: u64,
    proposal_at: u64,
    auto_pin_seen: Option<(u64, u64)>,
    output: Bucket,
    input: Bucket,
    outgoing: VecDeque<(NodeId, Vec<u8>)>,
    proposals: VecDeque<Op>,
}
impl Plane {
    // 地址或策略变更时，未读报文留在有界 socket 队列，恢复后逐包验证当前授权。
    // UDP 同时承载控制报文，慢盘或路由异常不能无限推迟接收。
    #[cfg(target_os = "linux")]
    pub(crate) fn defer_udp_receive(&self) -> bool {
        !self.disabled
            && self
                .host
                .udp_deferred_since
                .is_some_and(|start| start.elapsed() < std::time::Duration::from_millis(50))
    }

    pub(crate) fn poll_ready(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        if self.busy && !self.disabled {
            return self.completed.poll_ready(cx);
        }
        std::task::Poll::Pending
    }

    fn open(
        config: Config,
        network: [u8; 6],
        owner: NodeId,
        signer: Option<Identity>,
        wall: u64,
        now: u64,
        telemetry: Arc<crate::telemetry::Registry>,
    ) -> Result<Self> {
        if signer
            .as_ref()
            .is_some_and(|key| key.public() != config.governance_public)
        {
            return Err(Error::ManagementState(bee_core::ManagementStateError::NotRootWriter));
        }
        let mut store = store::Store::open(
            &config.state_file,
            network,
            owner,
            config.governance_public,
            config.epoch,
            config.initialize,
        )?;
        let version = Arc::new(AtomicU64::new(store.generation()));
        let state = Arc::new(store.state()?.clone());
        let seed = ipam::State::new(network, owner, config.realm)?;
        let mut path = config.state_file.as_os_str().to_owned();
        path.push(".ipam");
        let mut address_store = ipam_store::Store::open(
            std::path::Path::new(&path),
            ipam_store::Context {
                network,
                owner,
                root: config.governance_public,
                epoch: config.epoch,
                realm: config.realm,
            },
            config.initialize,
            &seed.encode_store()?,
        )?;
        address_store.ensure_healthy()?;
        version.store(store.generation().max(address_store.generation()), Ordering::Release);
        let mut restored: Option<ipam::State> = None;
        // The files are not an atomic pair. An interruption can leave governance ahead
        // of IPAM. Reauthorize both IPAM images against the newest durable governance,
        // materializing its reservations and preserving IPAM floors before going ready.
        for (_, bytes) in address_store.images() {
            let next = ipam::State::decode_store(&bytes, &state, owner, config.realm, wall, now)?;
            if let Some(previous) = &restored {
                next.ensure_successor(previous)?;
            }
            restored = Some(next);
        }
        let addresses = Arc::new(restored.ok_or(Error::Store(bee_core::StoreError::IpamStateRequired))?);
        let ready = Arc::new(AtomicBool::new(!state.is_unavailable()));
        let shared = ready.clone();
        let (sender, receiver) = mpsc::sync_channel::<Candidate>(1);
        let (finished, completed) = bee_platform::worker::WorkerReplies::channel();
        let worker = thread::Builder::new().name("mesh-config-store".into()).spawn(move || {
            while let Ok(candidate) = receiver.recv() {
                let started = Instant::now();
                let result = (|| {
                    let encoded = candidate.addresses.encode_store().map_err(CommitFailure::stop)?;
                    if let Some(configuration) = candidate.configuration
                        && let Err(error) = store.commit(configuration)
                    {
                        // Store health proves a failed seek/first write did not change
                        // either durable view. Everything else stays fail-closed.
                        return Err(CommitFailure {
                            retryable: store.is_healthy() && matches!(error, Error::Io(_)),
                            error,
                        });
                    }
                    address_store.commit(&encoded).map_err(CommitFailure::stop)?;
                    Ok(Published {
                        configuration: Arc::new(store.state().map_err(CommitFailure::stop)?.clone()),
                        addresses: Arc::new(candidate.addresses),
                    })
                })();
                telemetry.observe(
                    crate::telemetry::HistogramKind::ManagementPersistMicros,
                    started.elapsed().as_micros().try_into().unwrap_or(u64::MAX),
                );
                if result.is_err() {
                    shared.store(false, Ordering::Release);
                }
                if finished.blocking_send(result).is_err() {
                    break;
                }
            }
        })?;
        Ok(Self {
            state,
            ready,
            version,
            signer,
            sync: sync::Sync::new(network, config.epoch)?,
            sender: Some(sender),
            completed,
            addresses,
            owner,
            auto_claim_policy: AutoClaimPolicy::default(),
            clock: (wall, now),
            resource_at: 0,
            resource_cursor: 0,
            guest_requests: std::collections::BTreeSet::new(),
            guest_leases: Vec::new(),
            #[cfg(target_os = "linux")]
            guest_cache: None,
            gossip_at: 0,
            claims: VecDeque::new(),
            announcements: Vec::new(),
            materialization_failed: false,
            routes_required: false,
            routes_version: 0,
            #[cfg(target_os = "linux")]
            host: HostPolicy::default(),
            worker: Some(worker),
            busy: false,
            write_policy: WritePolicy::Pause,
            disabled: false,
            pending_latch: None,
            round: 1,
            proposal_at: 0,
            auto_pin_seen: None,
            output: Bucket::new(8, 8),
            input: Bucket::new(16, 16),
            outgoing: VecDeque::new(),
            proposals: VecDeque::new(),
        })
    }
    fn packet(&mut self, message: Message) -> Result<Vec<u8>> {
        let round = self.round;
        self.round = self
            .round
            .checked_add(1)
            .ok_or(Error::Invalid("MANAGEMENT_SYNC_ROUND_EXHAUSTED"))?;
        Packet {
            network: self.state.network(),
            epoch: self.state.epoch(),
            round,
            message,
        }
        .encode()
    }
    pub(crate) fn queue_message(&mut self, peer: NodeId, message: Message) -> Result<()> {
        if self.outgoing.len() >= QUEUE {
            return Err(Error::Rpc(RpcFailure::ManagementQueueFull));
        }
        let packet = self.packet(message)?;
        self.queue(peer, packet);
        Ok(())
    }

    fn queue(&mut self, peer: NodeId, packet: Vec<u8>) {
        if matches!(packet.first(), Some(1 | 2 | 5))
            && let Some((_, queued)) = self
                .outgoing
                .iter_mut()
                .find(|(target, bytes)| *target == peer && bytes.first() == packet.first())
        {
            *queued = packet;
            return;
        }
        if self.outgoing.len() < QUEUE {
            self.outgoing.push_back((peer, packet));
        }
    }
    fn flood(&mut self, peers: &[NodeId], packet: Vec<u8>) {
        for peer in peers.iter().take(QUEUE) {
            self.queue(*peer, packet.clone());
        }
    }
    /// Applies one root-signed commit and durably records any latch it causes.
    ///
    /// `accept` mutates the candidate before failing: it latches a capacity overflow or a
    /// fork, and isolates an equivocating author. The op has already left the proposal
    /// queue, so dropping the candidate would leave `node.status` reporting `ok` while
    /// every write is refused. Persist those facts before returning the refusal.
    fn settle(&mut self, commit: Commit) -> Result<()> {
        let mut candidate = (*self.state).clone();
        match candidate.accept(commit) {
            Ok(_) => self.persist(candidate),
            Err(error) => {
                if candidate.is_unavailable() || matches!(error, Error::Governance(GovernanceError::AuthorEquivocation))
                {
                    self.persist(candidate)?;
                }
                Err(error)
            }
        }
    }
    fn persist(&mut self, candidate: State) -> Result<()> {
        let mut addresses = (*self.addresses).clone();
        self.materialization_failed = addresses.tick(&candidate, self.clock.0, self.clock.1).is_err();
        self.enqueue_candidate(Candidate {
            configuration: Some(candidate),
            addresses,
        })
    }

    /// Persist an unavailable candidate observed during an in-flight write onto the
    /// published successor so its latch reason and diagnostics reach disk.
    fn persist_pending_latch(&mut self) -> Result<bool> {
        let Some(latched) = self.pending_latch.take() else {
            return Ok(false);
        };
        if self.state.is_unavailable() {
            return Ok(false);
        }
        let mut failed = (*self.state).clone();
        failed.carry_latch_from(&latched);
        self.persist(failed)?;
        Ok(true)
    }
    fn single_update(current: &State, next: &State) -> Option<bee_core::management::Action> {
        let (seq, previous) = current.head();
        if next.is_unavailable() || next.head().0 != seq.checked_add(1)? {
            return None;
        }
        let commit = next.commits_from(next.head().0, 1).pop()?;
        (commit.previous == previous).then_some(commit.op.action)
    }

    #[cfg(target_os = "linux")]
    fn acl_scope(&self, update: &bee_core::management::Action) -> Option<(NodeId, bee_core::management::ResourceId)> {
        use bee_core::management::Action;
        match update {
            Action::PutAclRule(rule) => {
                let scope = (rule.subject, rule.resource);
                // 同一规则改写主体或资源会影响两对成员，不能按单对处理。
                self.state
                    .rule(&rule.rule)
                    .is_none_or(|old| (old.subject, old.resource) == scope)
                    .then_some(scope)
            }
            Action::RemoveAclRule(remove) => self.state.rule(&remove.rule).map(|old| (old.subject, old.resource)),
            _ => None,
        }
    }

    #[cfg(target_os = "linux")]
    fn acl_addresses(&self, subject: NodeId, resource: bee_core::management::ResourceId) -> Option<Vec<IpAddr>> {
        use bee_core::management::node_resource;
        let incoming = resource == node_resource(&self.owner);
        if !incoming && subject != self.owner {
            return None;
        }
        let affected: Vec<_> = self
            .addresses
            .validated_member_entries_at(&self.state, self.clock.0)?
            .into_iter()
            .filter(|entry| {
                if incoming {
                    entry.node == subject
                } else {
                    node_resource(&entry.node) == resource
                }
            })
            .map(|entry| entry.address)
            .collect();
        (!affected.is_empty()).then_some(affected)
    }

    #[cfg(target_os = "linux")]
    fn pending_endpoint_acl(&self) -> Option<(NodeId, bee_core::management::ResourceId)> {
        if self.disabled
            || self.materialization_failed
            || self.state.is_unavailable()
            || self.has_pending_member_claims()
        {
            return None;
        }
        self.host.pending_acl
    }

    fn enqueue_candidate(&mut self, candidate: Candidate) -> Result<()> {
        candidate.addresses.ensure_successor(&self.addresses)?;
        if self.busy {
            return Err(Error::Rpc(RpcFailure::ManagementCommitBusy));
        }
        use bee_core::management::{Action, Effect};
        let update = candidate
            .configuration
            .as_ref()
            .filter(|_| !self.materialization_failed && candidate.addresses.revision() == self.addresses.revision())
            .and_then(|next| Self::single_update(&self.state, next));
        let confirmed = self.ready.load(Ordering::Acquire)
            && (!self.routes_required || self.routes_version == self.version.load(Ordering::Acquire));
        // 全新放行规则只扩大权限。其他防火墙变更由内置桥接器在写盘期间同时限制新旧范围。
        self.write_policy = match update.as_ref() {
            Some(Action::PutFirewallRule(put))
                if put.rule.effect == Effect::Allow
                    && self
                        .state
                        .firewall_rule_version(&put.rule.context, &put.rule.rule)
                        .is_none()
                    && confirmed =>
            {
                WritePolicy::AddAllow
            }
            #[cfg(target_os = "linux")]
            Some(Action::RemoveFirewallRule(remove)) if confirmed && self.host.bridge_firewall => {
                WritePolicy::Firewall(Arc::new(PendingFirewall {
                    context: remove.context,
                    rule: remove.rule,
                    deny: None,
                }))
            }
            #[cfg(target_os = "linux")]
            Some(Action::PutFirewallRule(put)) if confirmed && self.host.bridge_firewall => {
                WritePolicy::Firewall(Arc::new(PendingFirewall {
                    context: put.rule.context,
                    rule: put.rule.rule,
                    deny: (put.rule.effect == Effect::Deny).then(|| put.rule.clone()),
                }))
            }
            _ => WritePolicy::Pause,
        };
        #[cfg(target_os = "linux")]
        {
            self.host.pending_acl = update
                .as_ref()
                .filter(|_| confirmed)
                .and_then(|action| self.acl_scope(action));
            if self.host.host_node_acl
                && let Some((subject, resource)) = self.host.pending_acl
                && self.state.guest_policy(&resource).is_none()
                && self.acl_addresses(subject, resource).is_some()
            {
                self.write_policy = WritePolicy::NodeAcl;
            }
            self.host.udp_deferred_since = (self.routes_required
                && confirmed
                && self.write_policy == WritePolicy::Pause
                && (candidate.configuration.is_none()
                    || self.host.pending_acl.is_some()
                    || matches!(update, Some(Action::PutFirewallRule(_) | Action::RemoveFirewallRule(_)))))
            .then(Instant::now);
        }
        if self.write_policy == WritePolicy::Pause {
            self.ready.store(false, Ordering::Release);
        }
        let result = match self.sender.as_ref() {
            Some(sender) => sender
                .try_send(candidate)
                .map_err(|_| Error::Rpc(RpcFailure::ManagementWorkerBusyOrStopped)),
            None => Err(Error::Rpc(RpcFailure::ManagementWorkerStopped)),
        };
        if let Err(error) = result {
            self.ready.store(false, Ordering::Release);
            self.disabled = true;
            return Err(error);
        }
        self.busy = true;
        Ok(())
    }
    fn effects(&mut self, effects: Effects, peers: &[NodeId], wall: u64) -> Result<()> {
        for (peer, bytes) in effects.outbound {
            self.queue(peer, bytes);
        }
        if let Some(candidate) = effects.candidate {
            if self.busy {
                if candidate.is_unavailable() {
                    self.disabled = true;
                    self.ready.store(false, Ordering::Release);
                    match &mut self.pending_latch {
                        Some(existing) => existing.carry_latch_from(&candidate),
                        slot => *slot = Some(candidate),
                    }
                }
            } else {
                self.persist(candidate)?;
            }
        }
        if let Some(op) = effects.proposal {
            self.submit(op, peers, wall)?;
        }
        Ok(())
    }
    fn validate_resources(&self, op: &Op, _wall: u64) -> Result<()> {
        if let bee_core::management::Action::SetIpPool(pool) = &op.action {
            let mut pools = self.state.pools();
            pools.retain(|entry| entry.pool != pool.pool);
            pools.push(bee_core::management::PoolView {
                pool: pool.pool,
                realm: pool.realm,
                address: pool.address,
                prefix_len: pool.prefix_len,
                kind: pool.kind,
                lease_secs: pool.lease_secs,
                op: op.id()?,
            });
            ipam::validate_pools(&pools)?;
        }
        if matches!(&op.action,bee_core::management::Action::ReserveAddress(claim) if !claim.kind.is_static()) {
            return Err(bee_core::DecodeError::InvalidValue {
                field: "management reservation kind",
                reason: "reservation must be static",
            }
            .into());
        }
        Ok(())
    }
    fn submit(&mut self, op: Op, peers: &[NodeId], wall: u64) -> Result<()> {
        self.state.validate_proposal(&op, wall)?;
        self.validate_resources(&op, wall)?;
        let id = op.id()?;
        if self
            .proposals
            .iter()
            .any(|queued| queued.id().is_ok_and(|known| known == id))
        {
            return Ok(());
        }
        if self.proposals.len() == QUEUE {
            return Err(Error::Rpc(RpcFailure::ManagementProposalQueueFull));
        }
        self.proposals.push_back(op.clone());
        if self.signer.is_none() {
            let packet = self.packet(Message::Proposal(op))?;
            self.flood(peers, packet);
        }
        Ok(())
    }
    fn receive(
        &mut self,
        #[cfg_attr(windows, allow(unused_variables))] node: &mut Node,
        peer: NodeId,
        bytes: &[u8],
        peers: &[NodeId],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if !self.input.take(1, now) {
            return Err(Error::Rpc(RpcFailure::RateLimited));
        }
        self.clock = (wall, now);
        let packet = Packet::decode(bytes)?;
        if packet.network != self.state.network() {
            return Err(Error::ManagementState(bee_core::ManagementStateError::NetworkMismatch));
        }
        if packet.epoch != self.state.epoch() {
            return Err(Error::ManagementState(bee_core::ManagementStateError::EpochMismatch));
        }
        match packet.message {
            Message::PeeringServiceRequest { request_id, request } => {
                let parsed = bee_core::peering::service::PeeringServiceRequest::decode(&request)?;
                if parsed.requester != peer {
                    return Err(Error::Rpc(RpcFailure::NotAuthorized));
                }
                if self.outgoing.len() >= QUEUE {
                    return Err(Error::Rpc(RpcFailure::ManagementQueueFull));
                }
                let held = self.signer.take();
                node.management_signer_override = held;
                let answered = node.answer_peering_service_request(peer, &parsed, wall);
                self.signer = node.management_signer_override.take();
                let response = answered?;
                let packet = self.packet(Message::PeeringServiceResponse {
                    request_id,
                    response: response.encode()?,
                })?;
                self.queue(peer, packet);
                return Ok(());
            }
            Message::PeeringServiceResponse { request_id, response } => {
                let held = self.signer.take();
                node.management_signer_override = held;
                let received = node.receive_peering_service_response(peer, request_id, &response, wall, now);
                self.signer = node.management_signer_override.take();
                return received;
            }
            _ => {}
        }
        if let Message::AddressClaim(bytes) = packet.message {
            let claim = AddressClaim::decode(&bytes)?;
            claim.verify()?;
            let guest_authorized = claim.kind != bee_core::management::AddressClaimKind::Guest
                || self
                    .guest_leases
                    .iter()
                    .any(|lease| lease.proof() == claim.authority_proof)
                || self
                    .addresses
                    .guest_claim_matches_declaration(&claim, &self.state, wall);
            if !self.busy && guest_authorized {
                let mut addresses = (*self.addresses).clone();
                addresses.set_guest_leases(self.guest_leases.clone())?;
                addresses.accept(claim, &self.state, wall, now)?;
                if addresses.revision() != self.addresses.revision() {
                    self.enqueue_candidate(Candidate {
                        configuration: None,
                        addresses,
                    })?;
                    self.announcements.push(claim);
                }
                return Ok(());
            }
            if self.claims.len() >= 64 || self.claims.iter().filter(|(source, _)| *source == peer).count() >= 8 {
                return Err(Error::Rpc(RpcFailure::ManagementQueueFull));
            }
            self.claims.push_back((peer, claim));
            return Ok(());
        }
        let effects = self.sync.receive(peer, bytes, &self.state, wall, now, !self.busy)?;
        self.effects(effects, peers, wall)
    }
    // Claims received while the writer was busy must reach arbitration before an
    // otherwise durable but potentially contested ordinary address view is republished.
    fn has_pending_member_claims(&self) -> bool {
        self.claims
            .iter()
            .any(|(_, claim)| claim.kind == bee_core::management::AddressClaimKind::Dynamic)
    }

    fn propose_member_addresses(
        &self,
        candidate: &mut ipam::State,
        identity: &Identity,
        policy: &AutoClaimPolicy,
        entries: &[ipam::Entry],
        wall: u64,
        now: u64,
    ) -> (Vec<AddressClaim>, Option<Error>) {
        let pools: Vec<_> = candidate
            .eligible_member_allocations(identity, &self.state, wall)
            .into_iter()
            .filter_map(|allocation| {
                let pool = self.state.pool(&allocation.pool)?;
                let cidr = ipam::Cidr::new(pool.address, pool.prefix_len).ok()?;
                Some((allocation, pool, cidr))
            })
            .collect();
        let preferences = [policy.prefer_v4.map(IpAddr::V4), policy.prefer_v6.map(IpAddr::V6)];
        let invalid = preferences.map(|preferred| {
            preferred.is_some_and(|ip| {
                pools.iter().any(|(_, pool, _)| pool.address.is_ipv4() == ip.is_ipv4())
                    && !pools.iter().any(|(_, _, cidr)| cidr.contains(ip) && cidr.usable(ip))
            })
        });
        let mut error = invalid
            .contains(&true)
            .then_some(Error::Invalid("MANAGEMENT_OUT_OF_POOL"));
        let mut proposals = Vec::new();
        let reserves = self.state.claims();
        for (allocation, pool, cidr) in pools {
            let family = usize::from(pool.address.is_ipv6());
            if invalid[family]
                || reserves.iter().any(|entry| {
                    entry.node == self.owner
                        && entry.pool == pool.pool
                        && entry.realm == candidate.realm()
                        && entry.valid_until > wall
                        && entry.kind.is_static()
                        && cidr.contains(entry.address)
                        && cidr.usable(entry.address)
                })
                || entries
                    .iter()
                    .filter(|entry| entry.node == self.owner && entry.pool == pool.pool)
                    .max_by_key(|entry| entry.generation)
                    .is_some_and(|entry| match entry.phase {
                        ipam::Phase::Proposed | ipam::Phase::Tentative => true,
                        ipam::Phase::Active => {
                            entry.valid_until.saturating_sub(wall) > u64::from(pool.lease_secs / 3).min(30)
                        }
                        _ => false,
                    })
            {
                continue;
            }
            let preference = ipam::DynamicPreference {
                preferred: preferences[family].filter(|ip| cidr.contains(*ip)),
                strict: policy.strict_preferred,
            };
            match candidate.propose_with_preference(
                identity,
                &self.state,
                allocation,
                preference,
                bee_core::management::PERMANENT,
                wall,
                now,
            ) {
                Ok(claim) => proposals.push(claim),
                Err(
                    failure @ (Error::Invalid("MANAGEMENT_OUT_OF_POOL") | Error::Ipam(IpamError::PreferredIpConflict)),
                ) => {
                    error.get_or_insert(failure);
                }
                // Capacity and attempt limits in one pool do not block other allocations.
                Err(_) => {}
            }
        }
        (proposals, error)
    }

    /// Advances IPAM and queues one durable update. Returns newly proposed Member claims;
    /// `tick` announces them only after the worker succeeds. A preference error does not
    /// prevent expiry, quarantine, or successful proposals in other pools from committing.
    pub(crate) fn auto_claim_addresses(
        &mut self,
        identity: &Identity,
        policy: &AutoClaimPolicy,
        wall: u64,
        now: u64,
    ) -> Result<Vec<AddressClaim>> {
        if self.disabled || self.state.is_unavailable() {
            return Err(Error::Governance(GovernanceError::Unavailable));
        }
        if self.busy {
            return Err(Error::Rpc(RpcFailure::ManagementCommitBusy));
        }
        if identity.id() != self.owner {
            return Err(Error::Rpc(RpcFailure::NotAuthorized));
        }
        self.clock = (wall, now);
        let mut candidate = (*self.addresses).clone();
        candidate.set_guest_leases(self.guest_leases.clone())?;
        if let Err(error) = candidate.tick(&self.state, wall, now) {
            self.materialization_failed = true;
            self.ready.store(false, Ordering::Release);
            return Err(error);
        }
        self.materialization_failed = false;
        let mut announcements = Vec::new();
        for _ in 0..8 {
            let Some((_, claim)) = self.claims.pop_front() else {
                break;
            };
            let before = candidate.revision();
            if candidate.accept(claim, &self.state, wall, now).is_err() {
                continue;
            }
            if candidate.revision() != before {
                announcements.push(claim);
            }
        }
        let entries = candidate.entries();
        let (proposals, error) = if policy.enabled && !self.has_pending_member_claims() {
            self.propose_member_addresses(&mut candidate, identity, policy, &entries, wall, now)
        } else {
            (Vec::new(), None)
        };
        announcements.extend_from_slice(&proposals);
        let guest_pools: Vec<_> = self
            .state
            .pools()
            .into_iter()
            .filter(|pool| pool.realm == candidate.realm() && pool.kind == bee_core::management::PoolKind::Guest)
            .collect();
        for lease in &self.guest_leases {
            if !self.guest_requests.contains(&lease.proof())
                || lease.allocator() != bee_core::management::principal_id(&identity.public())
            {
                continue;
            }
            let mut pools: Vec<_> = guest_pools.iter().collect();
            pools.sort_by_key(|pool| {
                (
                    !entries.iter().any(|entry| {
                        entry.node == lease.node()
                            && entry.pool == pool.pool
                            && entry.authority_proof == lease.proof()
                            && matches!(
                                entry.phase,
                                ipam::Phase::Active | ipam::Phase::Proposed | ipam::Phase::Tentative
                            )
                    }),
                    pool.pool,
                )
            });
            let mut families = std::collections::BTreeSet::new();
            for pool in pools {
                let family = pool.address.is_ipv6();
                if families.contains(&family)
                    || !self.state.permits(
                        lease.allocator(),
                        bee_core::management::ALLOCATE_ADDRESSES,
                        bee_core::management::Scope::Resource(pool.pool.resource()),
                        wall,
                    )
                {
                    continue;
                }
                // A leaf needs one pair; retain its pool instead of allocating every same-family pool.
                if entries.iter().any(|entry| {
                    entry.node == lease.node()
                        && entry.pool == pool.pool
                        && entry.authority_proof == lease.proof()
                        && match entry.phase {
                            ipam::Phase::Proposed | ipam::Phase::Tentative => true,
                            ipam::Phase::Active => {
                                entry.valid_until.saturating_sub(wall) > u64::from(pool.lease_secs / 3).min(30)
                            }
                            _ => false,
                        }
                }) {
                    families.insert(family);
                    continue;
                }
                if let Ok(claim) = candidate.propose(
                    identity,
                    &self.state,
                    ipam::Allocation {
                        pool: pool.pool,
                        authority_proof: lease.proof(),
                    },
                    Some(lease.node()),
                    wall,
                    now,
                ) {
                    families.insert(family);
                    announcements.push(claim);
                }
            }
        }
        // 本机此前签发的节点级动态 Guest 租约只在临近到期时续期，其他受权成员签发
        // 的租约由对应节点续期，避免每个有池权限的节点重复提案。
        let author = identity.public();
        let signer = bee_core::management::principal_id(&author);
        let mut renewals: std::collections::BTreeMap<_, (bool, Option<u64>)> = std::collections::BTreeMap::new();
        for lease in candidate.guest_dynamic_leases(&author, &self.state, wall) {
            let entry = renewals
                .entry((lease.guest_public, lease.pool))
                .or_insert((false, None));
            if matches!(
                lease.phase,
                ipam::Phase::Proposed | ipam::Phase::Tentative | ipam::Phase::Renumbering
            ) {
                entry.0 = true;
            }
            if lease.phase == ipam::Phase::Active {
                entry.1 = Some(
                    entry
                        .1
                        .map_or(lease.valid_until, |current| current.min(lease.valid_until)),
                );
            }
        }
        for ((guest_public, pool), (pending, active_until)) in renewals {
            if pending {
                continue;
            }
            let Some(valid_until) = active_until else {
                continue;
            };
            let Some(pool_view) = self.state.pool(&pool) else {
                continue;
            };
            if !self
                .state
                .permits(signer, ALLOCATE_ADDRESSES, Scope::Resource(pool.resource()), wall)
            {
                continue;
            }
            let threshold = (u64::from(pool_view.lease_secs) / 3).min(30);
            if valid_until.saturating_sub(wall) > threshold {
                continue;
            }
            let mut ceiling = wall.saturating_add(u64::from(pool_view.lease_secs));
            if let Some(declaration) = self
                .state
                .guest_addresses()
                .into_iter()
                .find(|declaration| declaration.guest_public == guest_public && declaration.pool == pool)
            {
                ceiling = ceiling.min(declaration.valid_until);
            }
            if let Some(expiry) =
                self.state
                    .permission_expiry(signer, ALLOCATE_ADDRESSES, Scope::Resource(pool.resource()), wall)
            {
                ceiling = ceiling.min(expiry);
            }
            if ceiling <= valid_until {
                continue;
            }
            if let Ok(claim) = candidate.propose_guest_with_preference(
                identity,
                &self.state,
                guest_public,
                pool,
                ipam::DynamicPreference::default(),
                PERMANENT,
                wall,
                now,
            ) {
                announcements.push(claim);
            }
        }
        if candidate.revision() != self.addresses.revision() {
            self.enqueue_candidate(Candidate {
                configuration: None,
                addresses: candidate,
            })?;
            self.announcements.extend(announcements);
        }
        error.map_or(Ok(proposals), Err)
    }

    fn resources(&mut self, identity: &Identity, peers: &[NodeId], wall: u64, now: u64) -> Result<()> {
        if self.busy || self.disabled || (now < self.resource_at && !self.has_pending_member_claims()) {
            return Ok(());
        }
        self.resource_at = now.saturating_add(100);
        let policy = self.auto_claim_policy;
        let result = self.auto_claim_addresses(identity, &policy, wall, now);
        if !self.busy && !self.materialization_failed && now >= self.gossip_at {
            self.gossip_at = now.saturating_add(1000);
            let own: Vec<_> = self
                .addresses
                .signed_claims()
                .into_iter()
                .filter(|claim| bee_core::identity::node_id(&claim.author_public) == self.owner)
                .collect();
            if !own.is_empty() && !peers.is_empty() {
                for _ in 0..own.len().min(4) {
                    let peer = peers[(self.resource_cursor / own.len()) % peers.len()];
                    let claim = own[self.resource_cursor % own.len()];
                    self.resource_cursor = self.resource_cursor.wrapping_add(1);
                    let bytes = self.packet(Message::AddressClaim(claim.encode()?))?;
                    self.queue(peer, bytes);
                }
            }
        }
        result.map(|_| ())
    }

    /// Promotes an observed ACTIVE dynamic member address into a root-confirmed pinned
    /// reservation. Only a root-signing node performs this, and only after IPAM or
    /// governance state changed. Stale root-generated pins outside the current pool are
    /// released first; manual static reservations and explicitly released addresses are
    /// never recreated automatically.
    fn auto_pin_dynamic(&mut self, wall: u64) {
        if self.disabled
            || self.materialization_failed
            || self.state.is_unavailable()
            || !self.auto_claim_policy.auto_pin
        {
            return;
        }
        if self.signer.is_none() {
            return;
        }
        let signature = (self.addresses.revision(), self.state.head().0);
        if self.auto_pin_seen == Some(signature) {
            return;
        }
        self.auto_pin_seen = Some(signature);
        let Some(entries) = self.addresses.validated_member_entries_at(&self.state, wall) else {
            return;
        };
        let realm = self.addresses.realm();
        let claims = self.state.claims();
        for entry in entries {
            if entry.kind != AddressClaimKind::Dynamic {
                continue;
            }
            let Some(pool) = self.state.pool(&entry.pool) else {
                continue;
            };
            if pool.kind != bee_core::management::PoolKind::Member
                || pool.realm != realm
                || pool.address.is_ipv6() != entry.address.is_ipv6()
                || !self.state.member(&entry.node, wall).is_some_and(|member| member.data)
            {
                continue;
            }
            let Ok(cidr) = ipam::Cidr::new(pool.address, pool.prefix_len) else {
                continue;
            };
            let mut stale_pin = None;
            let mut reserved = false;
            for claim in claims.iter().filter(|claim| {
                claim.node == entry.node
                    && claim.pool == entry.pool
                    && claim.realm == realm
                    && claim.kind.is_static()
                    && claim.address.is_ipv6() == entry.address.is_ipv6()
            }) {
                if claim.kind == AddressClaimKind::Pinned
                    && (!cidr.contains(claim.address) || !cidr.usable(claim.address))
                {
                    stale_pin.get_or_insert(claim.claim);
                } else {
                    reserved = true;
                }
            }
            if let Some(claim) = stale_pin {
                self.queue_root_op(
                    wall,
                    bee_core::management::Action::ReleaseAddress(ReleaseAddress { claim }),
                );
                return;
            }
            if reserved
                || self
                    .state
                    .released_static_reservation(realm, entry.pool, entry.node, entry.address)
            {
                continue;
            }
            let claim = loop {
                let Ok(bytes) = bee_core::random::<32>() else {
                    return;
                };
                if let Some(id) = AddressClaimId::new(bytes)
                    && claims.iter().all(|known| known.claim != id)
                {
                    break id;
                }
            };
            if self.queue_root_op(
                wall,
                bee_core::management::Action::ReserveAddress(ReserveAddress {
                    claim,
                    realm,
                    pool: entry.pool,
                    node: entry.node,
                    address: entry.address,
                    kind: AddressClaimKind::Pinned,
                    generation: 1,
                    valid_until: PERMANENT,
                }),
            ) {
                return;
            }
        }
    }

    fn queue_root_op(&mut self, wall: u64, action: bee_core::management::Action) -> bool {
        let Ok(author_seq) = self.state.next_root_sequence() else {
            return false;
        };
        let network = self.state.network();
        let epoch = self.state.epoch();
        let Some(root) = self.signer.as_ref() else {
            return false;
        };
        let Ok(op) = Op::signed(
            root,
            OperationClaims {
                network,
                epoch,
                author_seq,
                issued: wall,
                expires: PERMANENT,
                capability_proof: OpId::NONE,
                parents: Vec::new(),
            },
            action,
        ) else {
            return false;
        };
        if self.state.validate_proposal(&op, wall).is_err() || self.validate_resources(&op, wall).is_err() {
            return false;
        }
        self.proposals.push_back(op);
        true
    }

    fn tick(&mut self, peers: &[NodeId], wall: u64, now: u64) -> Result<()> {
        self.clock = (wall, now);
        match self.completed.try_recv() {
            Ok(Ok(published)) => {
                let previous = self.state.head().0;
                self.state = published.configuration;
                self.addresses = published.addresses;
                self.version.fetch_add(1, Ordering::AcqRel);
                #[cfg(target_os = "linux")]
                if matches!(
                    self.write_policy,
                    WritePolicy::AddAllow | WritePolicy::Firewall(_) | WritePolicy::NodeAcl
                ) && self.routes_required
                {
                    self.host.udp_deferred_since = Some(Instant::now());
                }
                self.write_policy = WritePolicy::Pause;
                self.busy = false;
                #[cfg(target_os = "linux")]
                if !self.routes_required {
                    self.host.pending_acl = None;
                }
                if self.persist_pending_latch()? {
                    // The latch now owns the worker; tick resumes after it publishes.
                } else if self.disabled && !self.state.is_unavailable() {
                    let mut failed = (*self.state).clone();
                    failed.disable();
                    self.persist(failed)?;
                }
                let mut cursor = previous.saturating_add(1);
                'commits: while cursor <= self.state.head().0 {
                    let commits = self.state.commits_from(cursor, 8);
                    if commits.is_empty() {
                        break;
                    }
                    for commit in commits {
                        if matches!(
                            commit.op.action,
                            bee_core::management::Action::SetConnectivityPolicy(_)
                                | bee_core::management::Action::PutFirewallRule(_)
                                | bee_core::management::Action::RemoveFirewallRule(_)
                        ) {
                            log_governance_action(&commit.op.action, "committed", None);
                        }
                        if commit.seq == u64::MAX {
                            break 'commits;
                        }
                        cursor = commit.seq + 1;
                    }
                }
                let records: Vec<_> = self.state.commits_from(previous + 1, 8).into_iter().collect();
                for record in records {
                    let bytes = self.packet(Message::Record(record))?;
                    self.flood(peers, bytes);
                }
                if self.state.head().0 != previous {
                    let ack = self.packet(Message::Ack {
                        head: self.state.head(),
                    })?;
                    self.flood(peers, ack);
                }
                for claim in std::mem::take(&mut self.announcements) {
                    let packet = self.packet(Message::AddressClaim(claim.encode()?))?;
                    let effects = Effects {
                        outbound: peers.iter().take(QUEUE).map(|peer| (*peer, packet.clone())).collect(),
                        ..Effects::default()
                    };
                    self.effects(effects, peers, wall)?;
                }
                self.sync.committed();
            }
            Ok(Err(failure)) => {
                self.busy = false;
                self.write_policy = WritePolicy::Pause;
                #[cfg(target_os = "linux")]
                {
                    self.host.pending_acl = None;
                }
                if !failure.retryable {
                    self.disabled = true;
                    self.ready.store(false, Ordering::Release);
                } else if self.pending_latch.is_some() {
                    // A retryable failure does not withdraw a latch observed while busy.
                    let _ = self.persist_pending_latch();
                }
                return Err(failure.error);
            }
            Err(TryRecvError::Disconnected) => {
                self.disabled = true;
                self.ready.store(false, Ordering::Release);
                return Err(Error::Rpc(RpcFailure::ManagementWorkerStopped));
            }
            Err(TryRecvError::Empty) => {}
        }
        if self.disabled {
            return Err(Error::Governance(GovernanceError::Unavailable));
        }
        if !self.busy && now >= self.proposal_at && self.proposals.is_empty() {
            self.auto_pin_dynamic(wall);
        }
        if !self.busy
            && now >= self.proposal_at
            && let Some(op) = self.proposals.pop_front()
        {
            let id = op.id()?;
            if !self.state.has_op(&id) {
                self.validate_resources(&op, wall)?;
                if let Some(root) = self.signer.as_ref() {
                    match self.state.prepare(op.clone(), root, wall) {
                        Ok(commit) => self.settle(commit)?,
                        // `prepare` is pure: a full budget refuses the proposal without
                        // recording why. The op is already off the queue, so latch through
                        // `accept` — the one place that owns the diagnostic and reason.
                        Err(Error::Capacity(bee_core::CapacityError::Governance(_))) => {
                            let (sequence, previous) = self.state.head();
                            let commit = Commit::signed(root, op, sequence + 1, previous, wall)?;
                            self.settle(commit)?;
                        }
                        Err(error) => return Err(error),
                    }
                } else {
                    self.state.validate_proposal(&op, wall)?;
                    let packet = self.packet(Message::Proposal(op.clone()))?;
                    self.flood(peers, packet);
                    self.proposals.push_back(op);
                    self.proposal_at = now.saturating_add(1000);
                }
            }
        }
        let effects = self.sync.tick(peers, &self.state, now, !self.busy)?;
        self.effects(effects, peers, wall)
    }
}
impl Drop for Plane {
    fn drop(&mut self) {
        self.ready.store(false, Ordering::Release);
        drop(self.sender.take());
        // Disconnect replies before joining: the bounded response channel must not pin shutdown.
        self.completed.close();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Node {
    /// Opens management only for the immutable context bound into the member journal.
    pub fn enable_management(&mut self, config: Config, signer: Option<Identity>, wall: u64, now: u64) -> Result<()> {
        self.check_management_available()?;
        if self.management_plane.is_some() || self.access_gate.management_view.is_some() {
            return Err(Error::Rpc(RpcFailure::Conflict));
        }
        #[cfg(target_os = "linux")]
        if self.service_plane.is_some() {
            return Err(Error::Rpc(RpcFailure::Conflict));
        }
        self.check_member_lease(self.id(), now, false)?;
        if self.enrollment.is_none() {
            return Err(Error::Rpc(RpcFailure::MembershipNotEnabled));
        }
        store::check_config(&config, &self.enrollment.as_ref().expect("checked").management_config)?;
        self.access_gate.management_failed = true;
        let plane = Plane::open(
            config.clone(),
            self.trust.network,
            self.id(),
            signer,
            wall,
            now,
            self.telemetry.clone(),
        )?;
        self.access_gate.management_view = Some(ManagementView {
            state: plane.state.clone(),
            ready: plane.ready.clone(),
            version: plane.version.clone(),
            addresses: plane.addresses.clone(),
            routes_required: false,
            routes_version: 0,
            transport_version: plane.version.load(Ordering::Acquire),
            wall,
            now,
            observed: Instant::now(),
            #[cfg(test)]
            simulated_clock: false,
        });
        self.management_plane = Some(plane);
        self.access_gate.management_failed = false;
        self.inbox.clear();
        self.enrollment.as_mut().expect("checked").autonomy.request_refresh();
        Ok(())
    }
    #[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
    pub(crate) fn management_statistics(&self, wall: u64) -> (usize, usize, [u64; 8], u64) {
        let Some(plane) = &self.management_plane else {
            return (0, 0, [0; 8], 0);
        };
        let mut claims = [0; 8];
        for entry in plane.addresses.entries() {
            let index = match entry.phase {
                ipam::Phase::Unassigned => 0,
                ipam::Phase::Proposed => 1,
                ipam::Phase::Tentative => 2,
                ipam::Phase::Active => 3,
                ipam::Phase::Conflict => 4,
                ipam::Phase::Renumbering => 5,
                ipam::Phase::Released => 6,
                ipam::Phase::Expired => 7,
            };
            claims[index] += 1;
        }
        let pending = plane.sync.resources().0 + plane.proposals.len() + plane.claims.len() + usize::from(plane.busy);
        let leases = plane
            .guest_leases
            .iter()
            .filter(|lease| lease.expires() > wall && plane.guest_requests.contains(&lease.proof()))
            .count();
        (pending, leases, claims, plane.state.head().0)
    }

    #[cfg(target_os = "linux")]
    fn collect_guest_leases(&mut self, wall: u64, now: u64) -> Result<Option<Vec<ipam::GuestLease>>> {
        if !self.management_ready() || self.service_pending() {
            return Ok(None);
        }
        let Some(service) = self.service_plane.as_mut() else {
            return Ok(Some(Vec::new()));
        };
        let plane = self
            .management_plane
            .as_mut()
            .ok_or(Error::Governance(GovernanceError::NotEnabled))?;
        let mut needed = plane.guest_requests.clone();
        for claim in plane
            .addresses
            .signed_claims()
            .into_iter()
            .chain(plane.claims.iter().map(|(_, claim)| *claim))
            .filter(|claim| claim.kind == bee_core::management::AddressClaimKind::Guest)
        {
            needed.insert(claim.authority_proof);
        }
        let bytes: Vec<_> = needed
            .iter()
            .flat_map(|proof| proof.as_bytes().iter().copied())
            .collect();
        // Absolute expiry and request cleanup must advance even when no records change.
        let stamp = (
            plane.version.load(Ordering::Acquire),
            service.address_revision()?,
            wall,
            bee_core::management::snapshot_id(&bytes),
        );
        if plane.guest_cache == Some(stamp) {
            return Ok(None);
        }
        let enrollment = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?;
        let mut leases = service.address_leases(&needed, &enrollment.members, wall, now)?;
        let previous: std::collections::BTreeSet<_> = plane.guest_leases.iter().map(ipam::GuestLease::node).collect();
        leases.sort_by_key(|lease| (!previous.contains(&lease.node()), lease.proof()));
        let mut owners = std::collections::BTreeSet::new();
        leases.retain(|lease| {
            if !owners.contains(&lease.node()) && owners.len() >= ipam::MAX_ACTIVE_GUEST {
                return false;
            }
            owners.insert(lease.node());
            true
        });
        plane.guest_cache = Some(stamp);
        Ok(Some(leases))
    }
    /// Reserves only this cap's address resources; it never admits a Guest data session.
    #[cfg(target_os = "linux")]
    pub fn guest_address_pair(
        &mut self,
        grant: [u8; 32],
        index: usize,
        wall: u64,
        now: u64,
    ) -> Result<Option<(std::net::Ipv4Addr, std::net::Ipv6Addr)>> {
        self.check_management_available()?;
        if self.access_gate.management_view.is_none() {
            return Ok(None);
        }
        let owner = self.id();
        let principal = bee_core::management::principal_id(&self.identity.public());
        let enrollment = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?;
        let service = self
            .service_plane
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
        let lease = service.address_lease(grant, index, &enrollment.members, wall, now)?;
        if lease.allocator() != principal {
            return Err(Error::Rpc(RpcFailure::GuestWrongMemberEndpoint));
        }
        let plane = self
            .management_plane
            .as_mut()
            .ok_or(Error::Governance(GovernanceError::NotEnabled))?;
        if plane.owner != owner || plane.disabled {
            return Err(Error::Governance(GovernanceError::Unavailable));
        }
        if plane.guest_requests.len() >= ipam::MAX_LEASES && !plane.guest_requests.contains(&lease.proof()) {
            return Err(Error::Capacity(bee_core::CapacityError::GuestLeases));
        }
        let owners: std::collections::BTreeSet<_> = plane
            .guest_leases
            .iter()
            .filter(|known| known.expires() > wall)
            .map(ipam::GuestLease::node)
            .collect();
        if owners.len() >= ipam::MAX_ACTIVE_GUEST && !owners.contains(&lease.node()) {
            return Err(Error::Capacity(bee_core::CapacityError::GuestLeases));
        }
        if !plane.guest_leases.iter().any(|known| known.proof() == lease.proof()) {
            if plane.guest_leases.len() >= ipam::MAX_LEASES {
                return Err(Error::Capacity(bee_core::CapacityError::GuestLeases));
            }
            plane.guest_leases.push(lease);
        }
        plane.guest_requests.insert(lease.proof());
        if plane.busy {
            return Err(Error::Rpc(RpcFailure::ManagementGuestAddressPending));
        }
        plane
            .addresses
            .guest_addresses(lease.proof(), lease.node(), principal, &plane.state, wall)
            .map(Some)
    }

    /// Queues the target Member's existing claim worker for this exact verified cap.
    /// `false` means only an address intent was accepted; read `guest.bundle` for confirmation.
    #[cfg(target_os = "linux")]
    pub(crate) fn prepare_guest_addresses(
        &mut self,
        grant: [u8; 32],
        index: usize,
        wall: u64,
        now: u64,
    ) -> Result<bool> {
        let plane = self
            .management_plane
            .as_ref()
            .ok_or(Error::Governance(GovernanceError::NotEnabled))?;
        let signer = bee_core::management::principal_id(&self.identity.public());
        let mut families = [false; 2];
        for pool in plane.state.pools() {
            if pool.realm == plane.addresses.realm()
                && pool.kind == bee_core::management::PoolKind::Guest
                && plane.state.permits(
                    signer,
                    bee_core::management::ALLOCATE_ADDRESSES,
                    bee_core::management::Scope::Resource(pool.pool.resource()),
                    wall,
                )
            {
                families[usize::from(pool.address.is_ipv6())] = true;
            }
        }
        if families != [true; 2] {
            return Err(Error::Rpc(RpcFailure::ManagementGuestDualStackRequired));
        }
        match self.guest_address_pair(grant, index, wall, now) {
            Ok(Some(_)) => Ok(true),
            Err(Error::Rpc(RpcFailure::ManagementGuestAddressPending)) => Ok(false),
            Err(error) => Err(error),
            Ok(None) => Err(Error::Governance(GovernanceError::NotEnabled)),
        }
    }

    /// Reads only the published, currently ACTIVE address pair for this exact capability.
    #[cfg(target_os = "linux")]
    pub(crate) fn published_guest_address_pair(
        &self,
        grant: [u8; 32],
        index: usize,
        wall: u64,
    ) -> Result<Option<(std::net::Ipv4Addr, std::net::Ipv6Addr)>> {
        let plane = self
            .management_plane
            .as_ref()
            .ok_or(Error::Governance(GovernanceError::ViewUnavailable))?;
        if plane.busy || plane.disabled || plane.owner != self.id() {
            return Err(Error::Governance(GovernanceError::ViewUnavailable));
        }
        let proof = ipam::guest_proof(self.trust.network, grant, index)?;
        let principal = bee_core::management::principal_id(&self.identity.public());
        let Some(lease) = plane
            .guest_leases
            .iter()
            .find(|lease| lease.proof() == proof && lease.allocator() == principal && lease.expires() > wall)
        else {
            return Ok(None);
        };
        match plane
            .addresses
            .guest_addresses(proof, lease.node(), principal, &plane.state, wall)
        {
            Ok(addresses) => Ok(Some(addresses)),
            Err(Error::Rpc(RpcFailure::ManagementGuestAddressPending)) => Ok(None),
            Err(error) => Err(error),
        }
    }
    #[cfg(target_os = "linux")]
    pub fn bind_guest_address_context(
        &mut self,
        context: &mut bee_core::service::channel::VerifiedGuestContext,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if self
            .guest_address_pair(context.grant_id(), context.cap_index(), wall, now)?
            .is_none()
        {
            return Ok(());
        }
        let plane = self
            .management_plane
            .as_ref()
            .ok_or(Error::Governance(GovernanceError::NotEnabled))?;
        context.bind_ipam(&plane.addresses, &plane.state, wall, now)
    }
    /// Staged admission needs the same verified pair before any Noise allocation reaches a
    /// Guard, but that pass must not mint, queue or renew a lease and must not write a record.
    /// This reads only the pair the management plane already confirmed for this exact cap, so
    /// a missing, contested or unowned family fails as pending instead of a derived or hinted
    /// address. An unmanaged Node is still a no-op.
    #[cfg(target_os = "linux")]
    pub(crate) fn bind_staged_guest_context(
        &self,
        context: &mut bee_core::service::channel::VerifiedGuestContext,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if self.access_gate.management_view.is_none() {
            return Ok(());
        }
        let plane = self
            .management_plane
            .as_ref()
            .ok_or(Error::Governance(GovernanceError::NotEnabled))?;
        if plane.owner != self.id() || plane.disabled {
            return Err(Error::Governance(GovernanceError::Unavailable));
        }
        // `bind_ipam` itself re-checks the current management head, the address owner and the
        // ACTIVE same-cap dual stack, and reports anything else as pending.
        context.bind_ipam(&plane.addresses, &plane.state, wall, now)
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn endpoint_acl_pending(&self) -> bool {
        !self.kernel_endpoints.is_empty()
            && self
                .management_plane
                .as_ref()
                .and_then(Plane::pending_endpoint_acl)
                .is_some()
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn management_pending(&self) -> bool {
        self.management_plane
            .as_ref()
            .is_some_and(|plane| plane.busy && !plane.disabled)
    }

    /// Retire the process-owned management writer, including an already accepted commit.
    /// Queued proposals remain proposals; shutdown never reports them as committed.
    pub(crate) async fn shutdown_management(&mut self) -> Result<()> {
        let Some(mut plane) = self.management_plane.take() else {
            return Ok(());
        };
        plane.ready.store(false, Ordering::Release);
        tokio::task::spawn_blocking(move || {
            drop(plane.sender.take());
            let persisted = if plane.busy {
                plane
                    .completed
                    .blocking_recv()
                    .ok_or(Error::Rpc(RpcFailure::ManagementWorkerStopped))?
                    .map(|_| ())
                    .map_err(|failure| failure.error)
            } else if plane.disabled {
                Err(Error::Governance(GovernanceError::Unavailable))
            } else {
                Ok(())
            };
            // Always join, including persistence failure. Drop is a final fallback if recv fails.
            let joined = plane
                .worker
                .take()
                .map(|worker| worker.join())
                .transpose()
                .map_err(|_| Error::Rpc(RpcFailure::ManagementWorkerStopped));
            persisted.and(joined.map(|_| ()))
        })
        .await
        .map_err(|_| Error::Rpc(RpcFailure::ManagementWorkerStopped))?
    }

    /// Sets the local policy used for future Member proposals and renewals. Disabling
    /// automatic proposals does not release a signed lease before its normal expiry.
    pub fn set_auto_claim_policy(&mut self, policy: AutoClaimPolicy) -> Result<()> {
        self.check_management_available()?;
        let plane = self
            .management_plane
            .as_mut()
            .ok_or(Error::Governance(GovernanceError::NotEnabled))?;
        plane.auto_claim_policy = policy;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn require_bridge_forwarding(&mut self, host_node_acl: bool) -> Result<()> {
        self.require_address_forwarding()?;
        let plane = self
            .management_plane
            .as_mut()
            .ok_or(Error::Governance(GovernanceError::NotEnabled))?;
        plane.host.bridge_firewall = true;
        plane.host.host_node_acl = host_node_acl;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn pending_firewall(&self, context: &[u8; 32]) -> Option<&Arc<PendingFirewall>> {
        match &self.management_plane.as_ref()?.write_policy {
            WritePolicy::Firewall(pending) if &pending.context == context => Some(pending),
            _ => None,
        }
    }

    /// 只有当前治理地址视图经过逻辑转发表确认后，才允许成员业务数据。
    pub fn require_address_forwarding(&mut self) -> Result<()> {
        self.check_management_available()?;
        if self.management_plane.is_none() {
            return Err(Error::Governance(GovernanceError::NotEnabled));
        }
        #[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
        if self
            .management_plane
            .as_ref()
            .is_some_and(|plane| !plane.routes_required)
        {
            self.port_mapping_suspend_native();
        }
        let plane = self
            .management_plane
            .as_mut()
            .ok_or(Error::Governance(GovernanceError::NotEnabled))?;
        plane.routes_required = true;
        if let Some(view) = &mut self.access_gate.management_view {
            view.routes_required = true;
        }
        Ok(())
    }
    pub fn address_view(&self) -> Option<AddressView> {
        let view = self.access_gate.management_view.as_ref()?;
        if !view.ready.load(Ordering::Acquire) {
            return None;
        }
        let entries = view
            .addresses
            .validated_member_entries_at(&view.state, view.wall_at(None))?;
        Some(AddressView {
            version: view.version.load(Ordering::Acquire),
            realm: view.addresses.realm(),
            entries,
        })
    }

    /// 单地址精确读取节点级 Guest 目标；只读当前视图，不混入普通成员地址视图。
    pub(crate) fn guest_address_at(&self, address: std::net::IpAddr, wall: u64) -> Option<ipam::GuestAddress> {
        let view = self.access_gate.management_view.as_ref()?;
        if !view.ready.load(Ordering::Acquire) || self.management_pending() {
            return None;
        }
        view.addresses
            .guest_address_at(address, &view.state, wall.max(view.wall_at(None)))
    }

    /// 列出当前视图中 ACTIVE 且通过精确 Guest 声明确认的地址条目。普通成员地址视图明确排除
    /// Guest，目录发布和跨网候选生成需要单独读取这些条目，但仍与单地址校验共用同一授权判定。
    pub(crate) fn active_guest_entries(&self, wall: u64) -> Vec<ipam::Entry> {
        let Some(view) = self.access_gate.management_view.as_ref() else {
            return Vec::new();
        };
        if !view.ready.load(Ordering::Acquire) || self.management_pending() {
            return Vec::new();
        }
        let wall = wall.max(view.wall_at(None));
        view.addresses
            .entries()
            .into_iter()
            .filter(|entry| {
                entry.kind == AddressClaimKind::Guest
                    && entry.phase == ipam::Phase::Active
                    && entry.valid_until > wall
                    && view
                        .addresses
                        .guest_address_at(entry.address, &view.state, wall)
                        .is_some()
            })
            .collect()
    }

    /// 读取已发布的节点级 Guest 声明与本机地址阶段。管理写入在途时不给混合快照。
    pub(crate) fn guest_address_statuses(&self, wall: u64) -> Result<Vec<ipam::GuestDeclarationStatus>> {
        let view = self
            .access_gate
            .management_view
            .as_ref()
            .ok_or(Error::Governance(GovernanceError::NotEnabled))?;
        if !view.ready.load(Ordering::Acquire) || view.state.is_unavailable() || self.management_pending() {
            return Err(Error::Governance(GovernanceError::Unavailable));
        }
        Ok(view
            .addresses
            .guest_declaration_statuses(&view.state, wall.max(view.wall_at(None))))
    }

    /// 由持有该 Guest 池分配权限的成员签发/续期节点级动态地址；返回当前是否已有 ACTIVE 地址。
    /// 尚未提交的声明地址返回 false，调用方可按 `guest.address_status` 继续核对。
    pub(crate) fn prepare_guest_address(
        &mut self,
        guest_public: [u8; 32],
        pool: bee_core::management::PoolId,
        wall: u64,
        now: u64,
    ) -> Result<bool> {
        self.check_management_available()?;
        if self.management_pending() {
            return Err(Error::Rpc(RpcFailure::ManagementCommitBusy));
        }
        let principal = bee_core::management::principal_id(&self.identity.public());
        let owner = self.id();
        let plane = self
            .management_plane
            .as_mut()
            .ok_or(Error::Governance(GovernanceError::NotEnabled))?;
        if plane.disabled || plane.owner != owner {
            return Err(Error::Governance(GovernanceError::Unavailable));
        }
        let realm = plane.addresses.realm();
        let declaration = plane
            .state
            .guest_addresses()
            .into_iter()
            .find(|declaration| {
                declaration.realm == realm
                    && declaration.pool == pool
                    && declaration.guest_public == guest_public
                    && declaration.valid_until > wall
            })
            .ok_or(Error::Rpc(RpcFailure::NotFound))?;
        if declaration.guest_address.is_some() {
            return Err(Error::Rpc(RpcFailure::InvalidArgument));
        }
        if !plane
            .state
            .permits(principal, ALLOCATE_ADDRESSES, Scope::Resource(pool.resource()), wall)
        {
            return Err(Error::Rpc(RpcFailure::PermissionDenied));
        }
        let proof = ipam::guest_address_proof(self.trust.network, &guest_public, pool)?;
        let node = bee_core::identity::node_id(&guest_public);
        let entries = plane.addresses.entries();
        let active = entries
            .iter()
            .filter(|entry| {
                entry.kind == AddressClaimKind::Guest
                    && entry.node == node
                    && entry.pool == pool
                    && entry.authority_proof == proof
                    && entry.phase == ipam::Phase::Active
                    && entry.valid_until > wall
            })
            .map(|entry| entry.valid_until)
            .max();
        let pending = entries.iter().any(|entry| {
            entry.kind == AddressClaimKind::Guest
                && entry.node == node
                && entry.pool == pool
                && entry.authority_proof == proof
                && matches!(
                    entry.phase,
                    ipam::Phase::Proposed | ipam::Phase::Tentative | ipam::Phase::Renumbering
                )
        });
        let Some(pool_view) = plane.state.pool(&pool) else {
            return Err(Error::Rpc(RpcFailure::NotFound));
        };
        let threshold = (u64::from(pool_view.lease_secs) / 3).min(30);
        let mut ceiling = wall.saturating_add(u64::from(pool_view.lease_secs));
        ceiling = ceiling.min(declaration.valid_until);
        if let Some(expiry) =
            plane
                .state
                .permission_expiry(principal, ALLOCATE_ADDRESSES, Scope::Resource(pool.resource()), wall)
        {
            ceiling = ceiling.min(expiry);
        }
        if let Some(valid_until) = active {
            if ceiling <= valid_until || valid_until.saturating_sub(wall) > threshold || pending {
                return Ok(true);
            }
        } else if pending {
            return Ok(false);
        }
        if plane.busy {
            return Err(Error::Rpc(RpcFailure::ManagementCommitBusy));
        }
        let mut candidate = (*plane.addresses).clone();
        candidate.set_guest_leases(plane.guest_leases.clone())?;
        let claim = candidate.propose_guest_with_preference(
            &self.identity,
            &plane.state,
            guest_public,
            pool,
            ipam::DynamicPreference::default(),
            PERMANENT,
            wall,
            now,
        )?;
        plane.enqueue_candidate(Candidate {
            configuration: None,
            addresses: candidate,
        })?;
        plane.announcements.push(claim);
        Ok(active.is_some())
    }
    /// 确认逻辑转发表版本，不表示已安装内核路由。
    pub fn confirm_address_forwarding(&mut self, version: u64) -> Result<()> {
        self.check_management_available()?;
        let plane = self
            .management_plane
            .as_mut()
            .ok_or(Error::Governance(GovernanceError::NotEnabled))?;
        if !plane.ready.load(Ordering::Acquire) || plane.version.load(Ordering::Acquire) != version {
            return Err(Error::Invalid("MANAGEMENT_STALE_ROUTE_VIEW"));
        }
        plane.routes_version = version;
        #[cfg(target_os = "linux")]
        let check_endpoints = if plane.write_policy == WritePolicy::NodeAcl {
            // 写盘时仍在确认旧转发表，不能撤掉本轮的临时拒绝。
            None
        } else {
            plane.host.udp_deferred_since = None;
            plane.host.pending_acl.take().map(|_| plane.clock.1)
        };
        if let Some(view) = &mut self.access_gate.management_view {
            view.routes_version = version;
        }
        #[cfg(target_os = "linux")]
        if let Some(now) = check_endpoints {
            self.revalidate_kernel_endpoints(now);
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn confirm_address_routes(&mut self, address: u64, kernel: u64) -> Result<()> {
        let routing = self.routing_version();
        let plane = self
            .management_plane
            .as_mut()
            .ok_or(Error::Governance(GovernanceError::NotEnabled))?;
        if !plane.ready.load(Ordering::Acquire) || plane.version.load(Ordering::Acquire) != address {
            return Err(Error::Invalid("MANAGEMENT_STALE_ROUTE_VIEW"));
        }
        plane.host.kernel_routes = Some((address, routing, kernel));
        Ok(())
    }

    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn withdraw_address_forwarding(&mut self) {
        #[cfg(target_os = "linux")]
        self.revoke_kernel_endpoint();
        #[cfg(target_os = "linux")]
        self.revoke_kernel_relay();
        if let Some(plane) = &mut self.management_plane {
            plane.routes_version = 0;
            #[cfg(target_os = "linux")]
            {
                plane.host.kernel_routes = None;
            }
        }
        if let Some(view) = &mut self.access_gate.management_view {
            view.routes_version = 0;
        }
    }

    /// 只有内核确实安装当前逻辑视图对应的路由时才返回版本。
    #[cfg(target_os = "linux")]
    pub(crate) fn kernel_route_version(&self) -> Option<u64> {
        let plane = self.management_plane.as_ref()?;
        let (address, routing, kernel) = plane.host.kernel_routes?;
        (self.managed_business_ready()
            && self.address_view().is_some_and(|view| view.version == address)
            && self.routing_version() == routing)
            .then_some(kernel)
    }

    pub(crate) fn business_ip(&self, peer: NodeId, ipv6: bool, wall: u64) -> Option<std::net::IpAddr> {
        let view = self.access_gate.management_view.as_ref()?;
        view.address_for(peer, ipv6, wall)
    }
    pub fn managed_business_ready(&self) -> bool {
        self.access_gate
            .management_view
            .as_ref()
            .is_some_and(ManagementView::active)
    }

    pub fn attach_management_signer(&mut self, signer: Identity) -> Result<()> {
        self.check_management_available()?;
        let plane = self
            .management_plane
            .as_mut()
            .ok_or(Error::Governance(GovernanceError::NotEnabled))?;
        if signer.public() != plane.state.root() {
            return Err(Error::ManagementState(bee_core::ManagementStateError::NotRootWriter));
        }
        if plane.signer.is_some() {
            return Err(Error::Rpc(RpcFailure::Conflict));
        }
        plane.signer = Some(signer);
        Ok(())
    }

    /// 治理/租约/成员资格修订指纹；任何一项变化都要求重新计算有效订阅。
    pub(crate) fn multicast_authorization_revision(&self, now: u64) -> MulticastAuthorizationRevision {
        let governance_available = self.check_management_available().is_ok();
        let view = self.access_gate.management_view.as_ref();
        let view_active = view.is_some_and(ManagementView::active);
        let wall = view.map_or(0, |view| view.wall_at(Some(now)));
        let member = view
            .and_then(|view| view.state.member(&self.id(), wall))
            .map(|member| (member.data, member.relay));
        let trust_identity = self.trust.member(&self.id()).is_ok();
        let (lease_present, lease_data) = self.multicast_member_lease_facts(now);
        MulticastAuthorizationRevision {
            governance_available,
            view_present: view.is_some(),
            view_active,
            state_head: view.map_or(0, |view| view.state.head().0),
            view_version: view.map_or(0, |view| view.version.load(Ordering::Acquire)),
            routes_version: view.map_or(0, |view| view.routes_version),
            wall,
            member,
            identity_valid: trust_identity && lease_present,
            lease_data,
        }
    }

    fn multicast_member_lease_facts(&self, now: u64) -> (bool, bool) {
        #[cfg(any(target_os = "linux", windows))]
        {
            (
                self.check_member_lease(self.id(), now, false).is_ok(),
                self.check_member_lease(self.id(), now, true).is_ok(),
            )
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            let _ = now;
            (false, false)
        }
    }

    fn multicast_context(
        &self,
        now: u64,
    ) -> std::result::Result<
        (
            &bee_core::management::State,
            u64,
            bee_core::multicast::authorization::MemberFacts,
        ),
        bee_core::multicast::authorization::MulticastAuthError,
    > {
        use bee_core::multicast::authorization::{MemberFacts, MulticastAuthError};
        self.check_management_available()
            .map_err(|_| MulticastAuthError::GovernanceUnavailable)?;
        let Some(view) = &self.access_gate.management_view else {
            return Err(MulticastAuthError::GovernanceUnavailable);
        };
        if !view.active() {
            return Err(MulticastAuthError::GovernanceUnavailable);
        }
        let wall = view.wall_at(Some(now));
        let Some(member) = view.state.member(&self.id(), wall) else {
            return Err(MulticastAuthError::MemberUnavailable);
        };
        let (lease_present, lease_data) = self.multicast_member_lease_facts(now);
        let facts = MemberFacts {
            node: self.id(),
            network: self.trust.network,
            member_data: member.data && lease_data,
            member_relay: member.relay && lease_present,
            identity_valid: self.trust.member(&self.id()).is_ok() && lease_present,
            source_owned: false,
        };
        Ok((&view.state, wall, facts))
    }

    fn multicast_authorization_context<'a>(
        &self,
        state: &'a bee_core::management::State,
        wall: u64,
        facts: &'a bee_core::multicast::authorization::MemberFacts,
        local: &'a bee_core::multicast::authorization::LocalMulticastSelection,
    ) -> bee_core::multicast::authorization::AuthorizationContext<'a, bee_core::management::State> {
        use bee_core::multicast::authorization::{AuthorizationContext, DEFAULT_VIRTUAL_DOMAIN, MulticastPathScope};
        AuthorizationContext {
            grants: state,
            wall,
            facts,
            local,
            domain: DEFAULT_VIRTUAL_DOMAIN,
            scope: MulticastPathScope::MemberTun,
        }
    }

    /// 当前治理视图、成员事实和本机选择共同决定的有效本地组播订阅。
    pub(crate) fn effective_multicast_subscription(
        &self,
        local: &bee_core::multicast::authorization::LocalMulticastSelection,
        group: std::net::IpAddr,
        application: &bee_core::multicast::membership::FilterState,
        now: u64,
    ) -> std::result::Result<
        bee_core::multicast::membership::FilterState,
        bee_core::multicast::authorization::MulticastAuthError,
    > {
        let (state, wall, facts) = self.multicast_context(now)?;
        let context = self.multicast_authorization_context(state, wall, &facts, local);
        bee_core::multicast::authorization::effective_subscription(&context, group, application)
    }

    /// 逐来源运行时复查；发送、发放密钥或交付前必须重新调用，不能只相信缓存。
    #[allow(dead_code)]
    pub(crate) fn multicast_subscription_source_allowed(
        &self,
        local: &bee_core::multicast::authorization::LocalMulticastSelection,
        group: std::net::IpAddr,
        application: &bee_core::multicast::membership::FilterState,
        source: std::net::IpAddr,
        now: u64,
    ) -> std::result::Result<bool, bee_core::multicast::authorization::MulticastAuthError> {
        let (state, wall, facts) = self.multicast_context(now)?;
        let context = self.multicast_authorization_context(state, wall, &facts, local);
        bee_core::multicast::authorization::subscribe_source_allowed(&context, group, application, source)
    }

    /// Last durable facts for diagnostics; use authorized_config for enforcing current access.
    pub(crate) fn management_signer(&self) -> Option<&Identity> {
        self.management_signer_override
            .as_ref()
            .or_else(|| self.management_plane.as_ref().and_then(|plane| plane.signer.as_ref()))
    }

    pub fn management_state(&self) -> Option<&State> {
        self.access_gate
            .management_view
            .as_ref()
            .map(|view| view.state.as_ref())
    }
    pub fn submit_config(&mut self, op: Op, wall: u64, now: u64) -> Result<()> {
        self.check_management_available()?;
        let peers = self.management_peers(wall, now);
        let result = self
            .management_plane
            .as_mut()
            .ok_or(Error::Governance(GovernanceError::NotEnabled))
            .and_then(|plane| plane.submit(op, &peers, wall));
        self.telemetry.add(
            if result.is_ok() {
                crate::telemetry::Counter::ConfigSubmitAccepted
            } else {
                crate::telemetry::Counter::ConfigSubmitRejected
            },
            1,
        );
        result
    }
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn config_proposal_queued(&self, id: &bee_core::management::OpId) -> bool {
        self.management_plane
            .as_ref()
            .is_some_and(|plane| plane.proposals.iter().any(|op| op.id().is_ok_and(|known| &known == id)))
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn config_root_local(&self) -> bool {
        self.management_plane
            .as_ref()
            .is_some_and(|plane| plane.signer.is_some())
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn config_realm(&self) -> Option<bee_core::management::RealmId> {
        self.access_gate
            .management_view
            .as_ref()
            .map(|view| view.addresses.realm())
    }

    pub fn management_ready(&self) -> bool {
        self.access_gate
            .management_view
            .as_ref()
            .is_some_and(|view| view.ready.load(Ordering::Acquire) && !view.state.is_unavailable())
    }

    /// Whether governance is configured for this node at all. Enrollment carries the
    /// immutable governance binding, so an enrolled node is configured even if its plane
    /// never opened.
    pub fn management_configured(&self) -> bool {
        self.enrollment.is_some() || self.access_gate.management_view.is_some()
    }

    /// Configured, but no usable view was ever opened: the state file or its context did not
    /// decode. `enable_management` fails hard at startup, so this reports the failure that
    /// stopped the process rather than a degraded mode.
    pub fn management_store_failed(&self) -> bool {
        self.management_configured() && self.access_gate.management_view.is_none()
    }

    /// The host withdrew the writer (worker loss, refused persist) without the state itself
    /// being latched. Losing the worker is irreversible for this process.
    pub fn management_writer_lost(&self) -> bool {
        self.management_plane.as_ref().is_some_and(|plane| plane.disabled)
    }

    /// The host refused to publish the address projection of a durable state. That is a
    /// host-side stop, not a bad record, so `node.status` must not call it `ok`.
    pub fn management_materialization_failed(&self) -> bool {
        self.management_plane
            .as_ref()
            .is_some_and(|plane| plane.materialization_failed)
    }

    /// Why the governance view latched, if it did. Read from the published state, so it
    /// answers while the plane is frozen and needs no authorization.
    pub fn management_termination(&self) -> Option<bee_core::management::Termination> {
        self.management_state()?.termination()
    }

    /// Byte-budget usage of the published governance state, if one was ever opened.
    pub fn management_usage(&self) -> Option<bee_core::management::Usage> {
        Some(self.management_state()?.usage())
    }
    pub(crate) fn queue_peering_service_message(&mut self, peer: NodeId, message: sync::Message) -> Result<()> {
        let Some(mut plane) = self.management_plane.take() else {
            return Err(Error::Rpc(RpcFailure::PolicyUnavailable));
        };
        let result = plane.queue_message(peer, message);
        self.management_plane = Some(plane);
        result
    }

    pub(crate) fn management_peers(&self, wall: u64, now: u64) -> Vec<NodeId> {
        let Some(enrollment) = self.enrollment.as_ref() else {
            return Vec::new();
        };
        self.session_engine
            .hop_preferred
            .keys()
            .filter(|peer| {
                self.check_member_lease(**peer, now, false).is_ok()
                    && enrollment
                        .autonomy
                        .topology
                        .node_features(peer, wall, now)
                        .is_some_and(|flags| flags & FEATURE != 0)
            })
            .copied()
            .take(QUEUE)
            .collect()
    }
    fn publish_management_view(&mut self, plane: &Plane, wall: u64, now: u64) {
        #[cfg(target_os = "linux")]
        {
            self.access_gate.pending_acl = plane
                .host
                .pending_acl
                .filter(|_| plane.write_policy == WritePolicy::NodeAcl);
        }
        let ready = (!plane.busy || (plane.write_policy != WritePolicy::Pause && plane.ready.load(Ordering::Acquire)))
            && !plane.has_pending_member_claims()
            && !plane.disabled
            && !plane.materialization_failed
            && !plane.state.is_unavailable();
        #[cfg(target_os = "linux")]
        let recheck_kernel = (self.kernel_relay_active() || self.kernel_endpoint_epochs().next().is_some())
            && (!ready
                || self.access_gate.management_view.as_ref().is_none_or(|view| {
                    !view.active()
                        || view.addresses.revision() != plane.addresses.revision()
                        || view.state.head() != plane.state.head()
                }));
        #[cfg(target_os = "linux")]
        if recheck_kernel {
            self.revoke_kernel_relay();
            if !ready {
                if let Some((subject, resource)) = plane.pending_endpoint_acl() {
                    use bee_core::management::node_resource;
                    let own = self.id();
                    self.retain_kernel_endpoints(now, |hops| {
                        hops.last().is_some_and(|peer| {
                            !(subject == own && resource == node_resource(peer)
                                || subject == *peer && resource == node_resource(&own))
                        })
                    });
                } else {
                    self.revoke_kernel_endpoint();
                }
            }
        }
        #[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
        if self
            .access_gate
            .management_view
            .as_ref()
            .is_some_and(|view| view.state.head() != plane.state.head())
            || plane.busy
            || plane.disabled
            || plane.materialization_failed
            || plane.state.is_unavailable()
        {
            self.port_mapping_suspend_native();
        }
        #[cfg(target_os = "linux")]
        if let Some(service) = &mut self.service_plane {
            service.set_management_limit(plane.state.clone(), plane.ready.clone(), plane.version.clone());
        }
        if let Some(view) = &mut self.access_gate.management_view {
            let previous = view.state.head();
            let effective_wall = view.wall_at(Some(now)).max(wall);
            view.state = plane.state.clone();
            if self.telemetry.enabled() && !Arc::ptr_eq(&view.addresses, &plane.addresses) {
                let previous: std::collections::BTreeSet<_> = view
                    .addresses
                    .entries()
                    .into_iter()
                    .filter(|entry| matches!(entry.phase, ipam::Phase::Conflict | ipam::Phase::Renumbering))
                    .map(|entry| entry.id)
                    .collect();
                let conflicts = plane
                    .addresses
                    .entries()
                    .into_iter()
                    .filter(|entry| {
                        matches!(entry.phase, ipam::Phase::Conflict | ipam::Phase::Renumbering)
                            && !previous.contains(&entry.id)
                    })
                    .count();
                self.telemetry
                    .add(crate::telemetry::Counter::IpConflicts, conflicts as u64);
            }
            view.addresses = plane.addresses.clone();
            view.routes_required = plane.routes_required;
            view.routes_version = plane.routes_version;
            view.wall = effective_wall;
            view.now = now;
            view.observed = Instant::now();
            if previous != view.state.head() || !view.ready.load(Ordering::Acquire) {
                self.inbox.clear();
            }
            view.ready.store(ready, Ordering::Release);
        }
        #[cfg(target_os = "linux")]
        if recheck_kernel && ready && plane.pending_endpoint_acl().is_none() {
            self.revalidate_kernel_endpoints(now);
        }
    }
    pub(crate) fn receive_management(&mut self, peer: NodeId, bytes: &[u8], wall: u64, now: u64) -> Result<()> {
        let peers = self.management_peers(wall, now);
        let mut plane = self
            .management_plane
            .take()
            .ok_or(Error::Governance(GovernanceError::NotEnabled))?;
        let result = plane.receive(self, peer, bytes, &peers, wall, now);
        self.publish_management_view(&plane, wall, now);
        self.management_plane = Some(plane);
        result
    }
    pub(crate) fn management_tick(&mut self, wall: u64, now: u64) -> Result<()> {
        self.clock_wall = wall;
        if self.management_plane.is_none() {
            return Ok(());
        }
        let peers = self.management_peers(wall, now);
        #[cfg(target_os = "linux")]
        let leases = self.collect_guest_leases(wall, now)?;
        let mut plane = self.management_plane.take().expect("checked");
        #[cfg(target_os = "linux")]
        if let Some(leases) = leases {
            plane
                .guest_requests
                .retain(|proof| leases.iter().any(|lease| lease.proof() == *proof));
            plane.guest_leases = leases;
        }
        let result = plane
            .tick(&peers, wall, now)
            .and_then(|()| plane.resources(&self.identity, &peers, wall, now));
        self.publish_management_view(&plane, wall, now);
        for _ in 0..4 {
            let Some(&(peer, _)) = plane.outgoing.front() else {
                break;
            };
            if self.check_member_lease(peer, now, false).is_err() || self.endpoint(peer, now, None).is_err() {
                plane.outgoing.pop_front();
                continue;
            }
            if !plane.output.take(1, now) {
                break;
            }
            let (_, message) = plane.outgoing.pop_front().expect("checked");
            if let Err(error) = self.send_new(
                peer,
                peer,
                &bee_core::control::Payload::Management { message },
                wall,
                now,
            ) {
                self.stats.control_errors += 1;
                self.record_drop(error);
            }
        }
        self.management_plane = Some(plane);
        result
    }
}
