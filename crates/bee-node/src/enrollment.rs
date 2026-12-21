//! Opt-in, Cookie-gated membership admission; endpoint discovery never installs a Label.
#[cfg(target_os = "linux")]
use crate::permit::HostPermit;
use crate::{Limits, Node};
use bee_core::RpcFailure;
use bee_core::{
    Error, NodeId, Result,
    control::{ControlSender, Envelope, Payload},
    identity::Identity,
    membership::{Members, Ticket},
    session::Mode,
};
use bee_core::{policy::DirectPolicy, policy::TransportPolicy};
use bee_local_config::authorization;
use bee_local_config::journal::Journal;
use std::{
    net::SocketAddr,
    ops::Range,
    path::{Path, PathBuf},
    sync::Arc,
};

const LEASE: u64 = 65_536;
const LOW_WATER: u64 = 32_768;

pub struct Config {
    pub ticket: Ticket,
    pub authorities: Vec<[u8; 32]>,
    pub sequence_file: PathBuf,
    pub management: bee_local_config::management_store::Config,
}

/// 创建许可与一个可选的只读启动检查，两者总是一起决定同一个成员入口。
pub(crate) struct Startup {
    /// `true` 允许在缺失时新建序号日志和授权 floor；恢复入口传 `false`。
    pub(crate) initialize: bool,
    /// 在成员序号日志与授权 floor 都已打开并校验、但尚未过期/重写或预留序号时调用的
    /// 只读检查，参数是存放 `member.sequence` 的目录。`None` 保持 SDK 公共入口的现有行为，
    /// 公开的成员绑定不因此要求任何业务存储存在。
    pub(crate) check: Option<fn(&Path) -> Result<()>>,
}
pub(crate) struct Enrollment {
    pub(crate) management_config: bee_local_config::management_store::Config,
    pub(crate) members: Members,
    pub(crate) authorization: authorization::Store,
    pub(crate) roots: Vec<[u8; 32]>,
    pub(crate) own: Ticket,
    journal: Journal,
    records: Range<u64>,
    pub(crate) wall: u64,
    clock: (u64, std::time::Instant),
    pub(crate) autonomy: crate::autonomy::State,
    pub(crate) controller: crate::controller::State,
}

impl Enrollment {
    pub(crate) fn current_now(&self) -> u64 {
        self.clock
            .0
            .saturating_add(u64::try_from(self.clock.1.elapsed().as_millis()).unwrap_or(u64::MAX))
    }

    fn observe_time(&mut self, now: u64) {
        // Repeated logical samples must not pause real membership expiry.
        if now > self.current_now() {
            self.clock = (now, std::time::Instant::now());
        }
    }

    /// Admission's side-effect-free checks, also used to stage a complete local seed batch.
    pub(crate) fn preflight_member_ticket(
        &self,
        ticket: &Ticket,
        next: &mut Members,
        prior: bool,
        wall: u64,
        now: u64,
    ) -> Result<(bool, bool)> {
        self.authorization.check_ticket(ticket)?;
        self.autonomy.check_ticket(ticket)?;
        if self.authorization.denied(ticket) && !ticket.claims.revoked {
            return Err(Error::Rpc(RpcFailure::LocalMemberRevoked));
        }
        let pending = self.authorization.pending_proof(ticket);
        let changed = next.apply(ticket.clone(), wall, now)?;
        let id = bee_core::identity::node_id(&ticket.claims.subject);
        let active = next.get(&id, wall, now).is_ok();
        if active && !changed && !prior && !pending {
            return Err(Error::Rpc(RpcFailure::LocalMemberRevoked));
        }
        Ok((changed, active))
    }
}

/// The transport authority one member entry hands to [`Node::bind_member_policy`].
///
/// `adoption` is the loader's evidence that `policy` is this crate's own verified declaration;
/// without it the policy runs as a plain value and the Node opens ordinary OS sockets.
pub(crate) struct Access {
    pub(crate) policy: Arc<dyn TransportPolicy>,
    #[cfg(target_os = "linux")]
    pub(crate) adoption: Option<crate::permit::Adoption>,
}

impl Node {
    /// Creates a fresh opt-in member from an offline grant; no peer list or label is injected.
    ///
    /// The member runs under [`bee_core::policy::DirectPolicy`], the production default. A
    /// deployment with a protected permit uses [`Self::bind_member_with_policy`] instead.
    pub fn bind_member(
        identity: Identity,
        config: Config,
        addresses: &[SocketAddr],
        limits: Limits,
        wall: u64,
        now: u64,
    ) -> Result<Self> {
        Self::bind_member_policy(
            identity,
            config,
            addresses,
            limits,
            (wall, now),
            Access {
                policy: Arc::new(DirectPolicy::default()),
                #[cfg(target_os = "linux")]
                adoption: None,
            },
            Startup {
                initialize: true,
                check: None,
            },
        )
    }

    /// Creates a fresh opt-in member under an explicit transport policy.
    ///
    /// The Authority Ticket and the durable admission still decide membership; the policy only
    /// decides which transport operations the member may perform.
    pub fn bind_member_with_policy(
        identity: Identity,
        config: Config,
        addresses: &[SocketAddr],
        limits: Limits,
        policy: Arc<dyn TransportPolicy>,
        wall: u64,
        now: u64,
    ) -> Result<Self> {
        // A caller-supplied policy is never evidence that this crate loaded a permit: it runs as
        // a plain policy, and the member opens ordinary OS sockets. A caller that really owns a
        // verified declaration uses `bind_native_member` instead.
        Self::bind_member_policy(
            identity,
            config,
            addresses,
            limits,
            (wall, now),
            Access {
                policy,
                #[cfg(target_os = "linux")]
                adoption: None,
            },
            Startup {
                initialize: true,
                check: None,
            },
        )
    }

    #[cfg(target_os = "linux")]
    /// Creates a fresh opt-in member under one verified host permit.
    pub fn bind_native_member(
        identity: Identity,
        config: Config,
        addresses: &[SocketAddr],
        limits: Limits,
        permit: HostPermit,
        wall: u64,
        now: u64,
    ) -> Result<Self> {
        Self::bind_member_policy(
            identity,
            config,
            addresses,
            limits,
            (wall, now),
            Access {
                policy: Arc::new(permit),
                adoption: Some(crate::permit::loader_adoption()),
            },
            Startup {
                initialize: true,
                check: None,
            },
        )
    }

    /// Shared member entry. `startup` selects creation of missing durable state and, for a
    /// restore entry, the read-only check of a dependent store that must already be complete.
    ///
    /// The transport authority is always one value: a permit doubles as the policy, so the two
    /// cannot come from different declarations, and a deployment without one passes a policy.
    pub(crate) fn bind_member_policy(
        identity: Identity,
        config: Config,
        addresses: &[SocketAddr],
        limits: Limits,
        (wall, now): (u64, u64),
        access: Access,
        startup: Startup,
    ) -> Result<Self> {
        Self::bind_member_policy_inner(
            identity,
            config,
            addresses,
            limits,
            (wall, now),
            access,
            startup,
            false,
        )
    }

    /// Service member entry that permits an empty initial listener set for Direct UDP.
    /// Durable member initialization and authorization happen once, as in the strict entry.
    pub(crate) fn bind_member_dynamic(
        identity: Identity,
        config: Config,
        addresses: &[SocketAddr],
        limits: Limits,
        (wall, now): (u64, u64),
        access: Access,
        startup: Startup,
    ) -> Result<Self> {
        Self::bind_member_policy_inner(
            identity,
            config,
            addresses,
            limits,
            (wall, now),
            access,
            startup,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn bind_member_policy_inner(
        identity: Identity,
        config: Config,
        addresses: &[SocketAddr],
        limits: Limits,
        (wall, now): (u64, u64),
        access: Access,
        startup: Startup,
        allow_empty: bool,
    ) -> Result<Self> {
        let Access {
            policy,
            #[cfg(target_os = "linux")]
            adoption,
        } = access;
        // A permit-backed policy is also the handle its sockets are opened through, so the two are
        // adopted together; a policy without one leaves the Node on ordinary OS sockets. Only a
        // value this crate's loader produced may be adopted: a downstream `TransportPolicy` that
        // happens to expose a `NativePermit` stays a plain policy.
        #[cfg(target_os = "linux")]
        let permit = adoption
            .as_ref()
            .and_then(|adoption| HostPermit::adopt(&*policy, adoption));
        let sampled = std::time::Instant::now();
        // The permit and its identity binding stay ahead of every durable or socket operation,
        // exactly as they did before `initialize` became a parameter.
        #[cfg(target_os = "linux")]
        if let Some(permit) = &permit {
            permit.check()?;
            if permit.network_id() != config.ticket.claims.network
                || permit.local_node_id() != identity.id()
            {
                return Err(Error::Invalid("NATIVE_IDENTITY_CONTEXT"));
            }
        }
        if config.ticket.claims.subject != identity.public() || config.ticket.claims.revoked {
            return Err(Error::Rpc(bee_core::RpcFailure::SelfTicketMismatch));
        }
        let network = config.ticket.claims.network;
        config.ticket.verify(network, &config.authorities, wall)?;
        let management = bee_local_config::management_store::normalize(&config.management)?;
        let allow_create = startup.initialize;
        let mut journal = Journal::open_member(
            &config.sequence_file,
            network,
            identity.id(),
            allow_create,
            &management,
        )?;
        let mut authorization_path = config.sequence_file.as_os_str().to_os_string();
        authorization_path.push(".auth");
        let mut authorization = authorization::Store::open(
            std::path::Path::new(&authorization_path),
            network,
            identity.id(),
            // A restore entry never rebuilds a floor just because the journal looks pristine.
            allow_create && journal.is_pristine(),
            journal.was_created(),
        )?;
        for row in authorization.entries()? {
            row.ticket
                .verify(network, &config.authorities, row.ticket.claims.not_before)?;
        }
        // 成员序号日志与授权 floor 到这里都已打开并校验，且尚未被改写。只有连同成员状态
        // 一起必需、且必须已存在的依赖存储才在这里检查；拒绝仍早于过期/重写授权 floor、
        // 预留序号和创建成员 socket。公开 SDK 绑定没有该检查，因此不要求业务存储存在。
        if let Some(check) = startup.check {
            let directory = config
                .sequence_file
                .parent()
                .filter(|path| !path.as_os_str().is_empty())
                .ok_or(Error::Invalid("BAD_SEQUENCE_CONTEXT"))?;
            check(directory)?;
        }
        authorization.expire(wall)?;
        authorization.check_ticket(&config.ticket)?;
        if authorization.denied(&config.ticket) {
            return Err(Error::Rpc(RpcFailure::LocalMemberRevoked));
        }
        authorization.remember(config.ticket.clone(), true, true, false)?;
        let mut members = Members::new(network, config.authorities.clone())?;
        for row in authorization.entries()?.filter(|row| row.member) {
            members.restore_floor(row.ticket.clone(), row.proven, row.denied, wall, now)?;
        }
        members.get(&identity.id(), wall, now)?;
        let trust = members.trust(wall, now);
        #[cfg(windows)]
        let permit = None;
        let mut node = if allow_empty {
            Self::bind_policy_dynamic(identity, trust, addresses, true, limits, policy, permit)?
        } else {
            Self::bind_policy(identity, trust, addresses, true, limits, policy, permit)?
        };
        #[cfg(target_os = "linux")]
        crate::service::runtime::startup_stage("udp_bound");
        let mut autonomy = match &node.native_io.native {
            #[cfg(target_os = "linux")]
            Some(permit) => crate::autonomy::State::new_native(network, permit.core().clone())?,
            _ => crate::autonomy::State::new(network)?,
        };
        let controller = match &node.native_io.native {
            #[cfg(target_os = "linux")]
            Some(permit) => crate::controller::State::new_native(network, permit.core().clone())?,
            _ => crate::controller::State::new(network)?,
        };
        for row in authorization.entries()?.filter(|row| row.cached) {
            autonomy.restore_authority(row.ticket.clone())?;
        }
        node.signer = ControlSender::with_sequence_range(journal.reserve(LEASE)?)?;
        let records = journal.reserve(LEASE)?;
        node.enrollment = Some(Enrollment {
            management_config: management.clone(),
            members,
            authorization,
            roots: config.authorities,
            own: config.ticket,
            journal,
            records,
            wall,
            clock: (now, sampled),
            autonomy,
            controller,
        });
        node.path_runtime.paths.enable_churn_policy(64)?;
        node.path_runtime.paths.observe_time(wall, now / 1000);
        node.enable_management(management, None, wall, now)?;
        Ok(node)
    }

    /// Bootstrap grants are checked against the same pinned roots, not trusted because of an IP.
    pub fn add_bootstrap(
        &mut self,
        ticket: Ticket,
        addresses: Vec<SocketAddr>,
        wall: u64,
        now: u64,
    ) -> Result<NodeId> {
        self.check_management_available()?;
        let id = bee_core::identity::node_id(&ticket.claims.subject);
        if self.transports.neighbors.contains_key(&id) {
            return Err(Error::Invalid("BOOTSTRAP_ALREADY_CONFIGURED"));
        }
        let own = self.addresses()?;
        if addresses.iter().any(|address| own.contains(address)) {
            return Err(Error::Rpc(bee_core::RpcFailure::SelfEndpointHint));
        }
        // An operator-pinned identity is trusted host input, never proof of a live Neighbor.
        self.admit_member_ticket(ticket, wall, now)?;
        #[cfg(all(target_os = "linux", feature = "connectivity"))]
        if self.native_io.native.is_some()
            && id != self.id()
            && self.transports.neighbors.len() < self.limits.neighbors
            && addresses.len() <= crate::MAX_NEIGHBOR_ENDPOINTS
            && !addresses
                .iter()
                .all(|a| self.peer_address_permitted(id, *a))
            && addresses
                .iter()
                .all(|a| self.discovered_peer_address_permitted(id, *a))
        {
            // A mapped bootstrap is a candidate, not an already authenticated Neighbor.
            self.seed_bootstrap(id, addresses, wall, now)?;
            return Ok(id);
        }
        self.add_peer(id, addresses.clone())?;
        self.seed_bootstrap(id, addresses, wall, now)?;
        Ok(id)
    }

    /// Trusted host admission (including explicit bootstrap pins); network callers must first
    /// verify subject possession. Roles come from Authority; revisions retire old contexts.
    pub fn admit_member_ticket(&mut self, ticket: Ticket, wall: u64, now: u64) -> Result<bool> {
        self.check_management_available()?;
        let id = bee_core::identity::node_id(&ticket.claims.subject);
        let prior = self.trust.members.contains_key(&id);
        let admission = (|| {
            let state = self
                .enrollment
                .as_mut()
                .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?;
            state.observe_time(now);
            let mut next = state.members.clone();
            let (changed, active) = state
                .preflight_member_ticket(&ticket, &mut next, prior, wall, now)
                .inspect_err(|error| {
                    crate::service::output::emit_level("warn", || {
                        let reason = match error {
                            Error::Invalid(code) => *code,
                            Error::Rpc(failure) => failure.reason(),
                            _ => "MEMBER_TICKET_REJECTED",
                        };
                        crate::service::NodeEvent::TicketRejected {
                            peer: crate::management_rpc::hex(&id),
                            reason,
                        }
                    });
                })?;
            state
                .authorization
                .remember(ticket.clone(), true, active, false)?;
            state.members = next;
            state.wall = wall;
            Ok((changed, active))
        })();
        let (changed, active) = match admission {
            Ok(result) => result,
            Err(error) => {
                #[cfg(all(
                    target_os = "linux",
                    any(feature = "connectivity-dht", feature = "connectivity-mapping")
                ))]
                if self
                    .enrollment
                    .as_ref()
                    .is_some_and(|state| state.authorization.ensure_healthy().is_err())
                {
                    #[cfg(feature = "connectivity-dht")]
                    self.withdraw_native_discovery();
                    #[cfg(feature = "connectivity-mapping")]
                    self.port_mapping_stop_native();
                }
                return Err(error);
            }
        };
        if id == self.id() && active {
            self.enrollment.as_mut().expect("present").own = ticket.clone();
        }
        if changed && prior {
            self.retire_member(id, wall, now);
            if id == self.id() {
                self.session_engine.sessions.clear();
                self.session_engine.preferred.clear();
                self.session_engine.handshakes.clear();
                self.session_engine.hop_preferred.clear();
            }
        }
        if active {
            self.trust.add(
                ticket.claims.subject,
                ticket.claims.relay,
                ticket.claims.data,
            );
        }
        if changed && active {
            crate::service::output::emit_level("info", || {
                crate::service::NodeEvent::TicketAdmitted {
                    peer: crate::management_rpc::hex(&id),
                    revision: ticket.claims.revision,
                }
            });
        }
        Ok(changed)
    }

    pub fn member_count(&self) -> Option<usize> {
        self.enrollment
            .as_ref()
            .map(|state| state.members.resources())
    }

    /// Public send APIs may run just before poll: a cached Trust is not a fresh lease.
    pub(crate) fn check_member_lease(&self, peer: NodeId, now: u64, data: bool) -> Result<()> {
        self.access_gate
            .check_member_lease(self.enrollment.as_ref(), self.id(), peer, now, data)
    }

    /// A record sequence has a durable reservation independent of the DATA counter/key domain.
    pub fn next_record_sequence(&mut self) -> Result<u64> {
        self.check_management_available()?;
        let state = self
            .enrollment
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?;
        if state.records.start >= state.records.end {
            state.records = state.journal.reserve(LEASE)?;
        }
        let sequence = state.records.start;
        state.records.start += 1;
        Ok(sequence)
    }

    pub(crate) fn enrollment_tick(&mut self, wall: u64, now: u64) -> Result<()> {
        self.check_management_available()?;
        let Some(state) = self.enrollment.as_mut() else {
            return Ok(());
        };
        state.observe_time(now);
        state.authorization.ensure_healthy()?;
        state.authorization.expire(wall)?;
        state.wall = wall;
        if self.signer.remaining() < LOW_WATER {
            self.signer = ControlSender::with_sequence_range(state.journal.reserve(LEASE)?)?;
        }
        let expired = state.members.expire(wall, now);
        for peer in expired {
            crate::service::output::emit_level("info", || {
                crate::service::NodeEvent::MemberExpired {
                    peer: crate::management_rpc::hex(&peer),
                }
            });
            let state = self.enrollment.as_mut().expect("enabled");
            let version = state.members.ticket(&peer).map(|t| t.claims.revision);
            let same = state
                .authorization
                .entries()?
                .find(|r| bee_core::identity::node_id(&r.ticket.claims.subject) == peer)
                .is_some_and(|r| Some(r.ticket.claims.revision) == version);
            if same {
                state.authorization.deny(peer)?;
            }
            self.retire_member(peer, wall, now);
            self.check_native()?;
            if peer == self.id() {
                self.session_engine.sessions.clear();
                self.session_engine.preferred.clear();
                self.session_engine.handshakes.clear();
                self.session_engine.hop_preferred.clear();
            }
        }
        // Full tickets may be compacted only after the durable authorization floor already
        // proves the same subject/revision history. A poisoned or lagging floor keeps the
        // full ticket, so a restart can never observe less history than this process did.
        let (members, authorization) = {
            let state = self.enrollment.as_mut().expect("enabled");
            (&mut state.members, &state.authorization)
        };
        members.reap_retired(wall, now, |ticket| {
            let id = bee_core::identity::node_id(&ticket.claims.subject);
            authorization.entry(&id).ok().flatten().is_some_and(|row| {
                row.member
                    && match row.ticket.claims.revision.cmp(&ticket.claims.revision) {
                        // A newer durable revision already rejects this stale ticket.
                        std::cmp::Ordering::Greater => true,
                        // The identical ticket is compact only when the floor records its loss.
                        std::cmp::Ordering::Equal => {
                            row.ticket == *ticket && (row.denied || row.ticket.claims.revoked)
                        }
                        std::cmp::Ordering::Less => false,
                    }
            })
        });
        Ok(())
    }

    /// Verify proof of possession without changing the durable floor, Trust, or live state.
    /// The caller must admit the verified ticket only after ingress, replay and Noise admission.
    /// `limit` is the actual carrier ceiling from the datagram owner.
    pub(crate) fn decode_member_envelope(
        &self,
        bytes: &[u8],
        limit: usize,
        wall: u64,
    ) -> Result<(Envelope, Option<Ticket>)> {
        let decode =
            || Envelope::decode_with_limit(bytes, &self.trust, wall, limit).map(|e| (e, None));
        let Some(state) = self.enrollment.as_ref() else {
            return decode();
        };
        let frame = bee_wire::envelope::SignedFrame::decode(bytes, limit)?;
        if frame.header.message_type != 1 {
            return decode();
        }
        let payload = Payload::decode(frame.header.message_type, frame.payload)?;
        let Payload::Signal {
            mode: Mode::NeighborAuth,
            step: 1,
            ticket: Some(encoded),
            ..
        } = payload
        else {
            return decode();
        };
        let ticket = Ticket::decode(&encoded)?;
        ticket.verify(self.trust.network, &state.roots, wall)?;
        if ticket.claims.revoked || &ticket.claims.subject != frame.origin_public {
            return Err(Error::Rpc(RpcFailure::NotAuthorized));
        }
        let id = bee_core::identity::node_id(&ticket.claims.subject);
        if let Some(prior) = state.members.ticket(&id) {
            if prior.claims.revision > ticket.claims.revision {
                return Err(Error::Rpc(RpcFailure::StaleRevision));
            }
            if prior.claims.revision == ticket.claims.revision && prior != &ticket {
                return Err(Error::Rpc(RpcFailure::RevisionConflict));
            }
        }
        // The temporary public-key allowlist is not committed until proof-of-possession succeeds.
        let mut staged = self.trust.clone();
        staged.add(
            ticket.claims.subject,
            ticket.claims.relay,
            ticket.claims.data,
        );
        let envelope = Envelope::decode_with_limit(bytes, &staged, wall, limit)?;
        Ok((envelope, Some(ticket)))
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::{telemetry::DropReason, test_support::TempDir};
    use bee_core::control::{Payload, UDP_MAX};
    use bee_core::membership::TicketClaims;
    const WALL: u64 = 1000;
    fn grant(root: &Identity, subject: [u8; 32], revision: u64, expires: u64) -> Ticket {
        Ticket::sign(
            TicketClaims {
                network: [7; 6],
                subject,
                revision,
                not_before: WALL,
                expires,
                relay: true,
                data: true,
                revoked: false,
            },
            root,
        )
        .unwrap()
    }
    fn management(root: &Identity, sequence: &Path) -> bee_local_config::management_store::Config {
        bee_local_config::management_store::Config {
            state_file: sequence.with_extension("management"),
            governance_public: root.public(),
            epoch: 1,
            realm: [1; 16].try_into().unwrap(),
            initialize: !sequence.with_extension("management").exists(),
        }
    }
    fn node(root: &Identity, identity: Identity, ticket: Ticket, path: PathBuf) -> Node {
        Node::bind_member(
            identity,
            Config {
                ticket,
                authorities: vec![root.public()],
                management: management(root, &path),
                sequence_file: path,
            },
            &["127.0.0.1:0".parse().unwrap()],
            Limits::default(),
            WALL,
            0,
        )
        .unwrap()
    }
    fn prepare_pair(root: &Identity, temp: &TempDir, tickets: [&Ticket; 2]) {
        use bee_core::management::{
            Action, AddMember, AddressClaimKind, Effect, Op, OperationClaims, PERMANENT, PoolKind,
            PutAclRule, ReserveAddress, SetIpPool, State, node_resource,
        };
        let ids = tickets.map(|ticket| bee_core::identity::node_id(&ticket.claims.subject));
        let mut actions = vec![Action::SetIpPool(SetIpPool {
            pool: [1; 16].try_into().unwrap(),
            realm: [1; 16].try_into().unwrap(),
            address: "10.0.0.0".parse().unwrap(),
            prefix_len: 24,
            kind: PoolKind::Member,
            lease_secs: 3600,
        })];
        for (index, id) in ids.iter().enumerate() {
            actions.push(Action::AddMember(AddMember {
                group: None,
                node: *id,
                expires: PERMANENT,
                relay: true,
                data: true,
            }));
            actions.push(Action::PutAclRule(PutAclRule {
                rule: [index as u8 + 1; 16].try_into().unwrap(),
                subject: *id,
                resource: node_resource(&ids[1 - index]),
                effect: Effect::Allow,
                valid_until: PERMANENT,
            }));
            actions.push(Action::ReserveAddress(ReserveAddress {
                claim: bee_core::management::AddressClaimId::new([index as u8 + 1; 32]).unwrap(),
                realm: [1; 16].try_into().unwrap(),
                pool: [1; 16].try_into().unwrap(),
                node: *id,
                address: std::net::Ipv4Addr::new(10, 0, 0, index as u8 + 1).into(),
                kind: AddressClaimKind::Static,
                generation: 1,
                valid_until: PERMANENT,
            }));
        }
        let mut state = State::new([7; 6], root.public(), 1).unwrap();
        for (index, action) in actions.into_iter().enumerate() {
            let op = Op::signed(
                root,
                OperationClaims {
                    network: [7; 6],
                    epoch: 1,
                    author_seq: index as u64 + 1,
                    issued: WALL,
                    expires: PERMANENT,
                    capability_proof: bee_core::management::OpId::NONE,
                    parents: Vec::new(),
                },
                action,
            )
            .unwrap();
            let commit = state.prepare(op, root, WALL).unwrap();
            state.accept(commit).unwrap();
        }
        for (name, owner) in ["a", "r"].into_iter().zip(ids) {
            bee_local_config::management_store::initialize_rejoin(
                &management(root, &temp.path().join(name)),
                [7; 6],
                owner,
                state.clone(),
            )
            .unwrap();
        }
    }

    fn activate_addresses(nodes: &mut [Node]) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            pump(nodes, bee_core::ipam::OBSERVE_MS);
            if nodes.iter().all(|node| {
                node.address_view()
                    .is_some_and(|view| view.entries.len() == 2)
            }) {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "managed addresses did not activate"
            );
            std::thread::yield_now();
        }
    }

    fn packet(sender: usize, payload: &[u8]) -> Vec<u8> {
        let mut packet = crate::experiment::ipv4(payload);
        packet[12..16].copy_from_slice(&[10, 0, 0, sender as u8 + 1]);
        packet[16..20].copy_from_slice(&[10, 0, 0, (1 - sender) as u8 + 1]);
        packet
    }

    #[test]
    fn fresh_member_journal_can_restore_prepared_governance() {
        let root = Identity::generate().unwrap();
        let temp = TempDir::new("bee-enroll");
        let identity = Identity::generate().unwrap();
        let ticket = grant(&root, identity.public(), 1, WALL + 60);
        let sequence = temp.path().join("prepared");
        let config = management(&root, &sequence);
        let state = bee_core::management::State::new([7; 6], root.public(), 1).unwrap();
        bee_local_config::management_store::initialize_rejoin(
            &config,
            [7; 6],
            identity.id(),
            state,
        )
        .unwrap();
        assert!(!sequence.exists());
        let node = node(&root, identity, ticket, sequence.clone());
        assert!(sequence.exists());
        assert_eq!(node.management_state().unwrap().root(), root.public());
        assert!(node.management_ready());
    }

    fn pair(root: &Identity, temp: &TempDir, expires: u64) -> (Vec<Node>, Ticket) {
        let a = Identity::generate().unwrap();
        let r = Identity::generate().unwrap();
        let at = grant(root, a.public(), 1, expires);
        let rt = grant(root, r.public(), 1, WALL + 60);
        prepare_pair(root, temp, [&at, &rt]);
        (
            vec![
                node(root, a, at, temp.path().join("a")),
                node(root, r, rt.clone(), temp.path().join("r")),
            ],
            rt,
        )
    }
    fn pump(nodes: &mut [Node], now: u64) {
        for _ in 0..64 {
            for node in nodes.iter_mut() {
                node.poll(WALL + now / 1000, now).unwrap();
            }
        }
    }
    fn seed(nodes: &mut [Node], ticket: Ticket) -> NodeId {
        let addr = nodes[1].addresses().unwrap();
        nodes[0].add_bootstrap(ticket, addr, WALL, 0).unwrap()
    }
    #[test]
    fn a_permit_bound_to_another_identity_or_network_is_refused_at_every_entry_point() {
        use crate::permit;
        use bee_core::identity::Trust;
        use bee_core::native::{NativePermit, Protocol};
        // The declaration is addressed to a known network and node; binding it onto another pair
        // must be refused by the plain `Node` binder whatever the caller supplies, and a policy
        // that only exposes a core permit must never be promoted into a `HostPermit` either.
        let (value, _, _) = permit::tests::fixture();
        let declared_local = bee_core::identity::node_id(&[7; 32]);
        let declared_network = [4u8; 6];
        let permit = permit::tests::synthetic(&value, declared_network, declared_local).unwrap();

        // Direct `Node` binding: a permit issued for another node is refused before a socket.
        let stranger = Identity::generate().unwrap().public();
        let mut trust = Trust::new(declared_network);
        trust.add(stranger, true, true);
        assert!(matches!(
            Node::bind_with_permit(
                Identity::generate().unwrap(),
                trust.clone(),
                &[declared_local_bind()],
                Limits::default(),
                permit.clone(),
            ),
            Err(Error::Invalid("NATIVE_IDENTITY_CONTEXT"))
        ));
        // ... and one issued for another network, even with the right node identity.
        let mut other_network = Trust::new([5; 6]);
        other_network.add(stranger, true, true);
        assert!(matches!(
            Node::bind_with_permit(
                Identity::generate().unwrap(),
                other_network,
                &[declared_local_bind()],
                Limits::default(),
                permit.clone(),
            ),
            Err(Error::Invalid("NATIVE_IDENTITY_CONTEXT"))
        ));

        // A caller-supplied policy that merely exposes a `NativePermit` is not a verified
        // declaration. Here the policy behaves like `DirectPolicy` for every decision and only
        // hands out the core permit, which is exactly the shape a downstream crate could build.
        // If it were adopted the bind would have to go through that permit's declared listeners
        // and be refused; a plain policy binds an ordinary socket and stays `native == None`.
        struct Exposing {
            direct: DirectPolicy,
            native: NativePermit,
        }
        impl TransportPolicy for Exposing {
            fn permit(&self) -> Option<&NativePermit> {
                Some(&self.native)
            }
            fn check_alive(&self) -> Result<()> {
                self.direct.check_alive()
            }
            fn check_identity(&self, peer: NodeId) -> Result<()> {
                self.direct.check_identity(peer)
            }
            fn check_endpoint(&self, protocol: Protocol, remote: SocketAddr) -> Result<()> {
                self.direct.check_endpoint(protocol, remote)
            }
            fn check_peer(
                &self,
                protocol: Protocol,
                peer: NodeId,
                remote: SocketAddr,
            ) -> Result<()> {
                self.direct.check_peer(protocol, peer, remote)
            }
            fn check_bind(&self, protocol: Protocol, address: SocketAddr) -> Result<u32> {
                self.direct.check_bind(protocol, address)
            }
            fn check_outbound_source(&self, protocol: Protocol, local: SocketAddr) -> Result<u32> {
                self.direct.check_outbound_source(protocol, local)
            }
            fn check_accept(
                &self,
                protocol: Protocol,
                local: SocketAddr,
                remote: SocketAddr,
            ) -> Result<u32> {
                self.direct.check_accept(protocol, local, remote)
            }
            fn check_discovery_endpoint(
                &self,
                protocol: Protocol,
                remote: SocketAddr,
            ) -> Result<()> {
                self.direct.check_discovery_endpoint(protocol, remote)
            }
            fn check_discovery_peer(
                &self,
                protocol: Protocol,
                peer: NodeId,
                remote: SocketAddr,
            ) -> Result<()> {
                self.direct.check_discovery_peer(protocol, peer, remote)
            }
            fn check_dht_endpoint(&self, remote: std::net::SocketAddrV4) -> Result<()> {
                self.direct.check_dht_endpoint(remote)
            }
            fn interface_index(&self, address: std::net::IpAddr) -> Result<u32> {
                self.direct.interface_index(address)
            }
            fn charge_datagram(&self, amount: usize) -> Result<()> {
                self.direct.charge_datagram(amount)
            }
            fn charge_bytes(&self, amount: usize) -> Result<()> {
                self.direct.charge_bytes(amount)
            }
            fn charge_control(&self, amount: usize) -> Result<()> {
                self.direct.charge_control(amount)
            }
            fn with_write_budget(
                &self,
                amount: usize,
                write: &mut dyn FnMut() -> std::io::Result<usize>,
            ) -> Result<std::io::Result<usize>> {
                self.direct.with_write_budget(amount, write)
            }
            fn limits(&self) -> bee_core::native::Limits {
                self.direct.limits()
            }
        }
        let exposed = std::sync::Arc::new(Exposing {
            direct: DirectPolicy::default(),
            native: permit.core().clone(),
        });
        let downstream = Identity::generate().unwrap();
        let mut downstream_trust = Trust::new(declared_network);
        downstream_trust.add(downstream.public(), true, true);
        let bound = Node::bind_with_policy(
            downstream,
            downstream_trust,
            &[declared_local_bind()],
            Limits::default(),
            exposed,
        )
        .unwrap();
        assert!(
            bound.native_io.native.is_none(),
            "a downstream policy must not be promoted into a declared host permit"
        );

        // The permit is still live: the refusals above never consumed it.
    }

    fn declared_local_bind() -> SocketAddr {
        "127.0.0.1:0".parse().expect("loopback literal")
    }

    #[test]
    fn an_exhausted_durable_signer_rejects_install_before_allocating() {
        use std::collections::BTreeSet;
        let mut lab = crate::autonomy::tests::Lab::new(2);
        let peer = lab.nodes[1].id();
        lab.nodes[0].connect_mesh(peer).unwrap();
        lab.pump(0, 5000);
        let node = &mut lab.nodes[0];
        let epoch = node.session_epoch(peer).expect("real end-to-end session");
        assert!(!node.mesh_paths(peer, 5000).is_empty());
        // A narrow durable fixture trigger, not natural exhaustion of the default 65,536 lease.
        // Discard the old unused reservation; never restore or reuse its sequence numbers.
        let range = node
            .enrollment
            .as_mut()
            .unwrap()
            .journal
            .reserve(1)
            .unwrap();
        node.signer = ControlSender::with_sequence_range(range).unwrap();
        node.sign_packet(
            peer,
            peer,
            &Payload::Ack {
                id: [1; 16],
                stage: 1,
            },
            WALL + 5,
            5000,
            None,
        )
        .unwrap();
        assert_eq!(node.signer.remaining(), 0);
        let before = node.resources();
        assert_eq!(before.paths, 1);
        assert!(before.paths < node.limits.paths);
        let source_paths = node.path_runtime.source_paths.clone();
        let pending: BTreeSet<_> = node.pending.keys().copied().collect();
        let sent = (node.stats.udp_sent_frames, node.stats.tcp_sent_frames);
        // Known signing refusal, not a path-count limit or arbitrary I/O rollback.
        let result = node.install(vec![node.id(), peer], 60, WALL + 5, 5000);
        assert!(
            matches!(result, Err(Error::Invalid("SEQUENCE_EXHAUSTED"))),
            "{result:?}"
        );
        assert_eq!(
            node.resources().paths,
            before.paths,
            "failed admission leaked an Installer entry"
        );
        assert_eq!(node.resources().labels, before.labels);
        assert_eq!(node.path_runtime.source_paths, source_paths);
        assert_eq!(
            node.pending.keys().copied().collect::<BTreeSet<_>>(),
            pending
        );
        assert_eq!(node.signer.remaining(), 0);
        assert_eq!(
            (node.stats.udp_sent_frames, node.stats.tcp_sent_frames),
            sent
        );
        assert_eq!(node.resources().tcp_queued_frames, before.tcp_queued_frames);
        assert_eq!(node.session_epoch(peer), Some(epoch));
        // Normal poll renews from the journal without replacing the end-to-end session.
        node.poll(WALL + 5, 5025).unwrap();
        assert!(node.signer.remaining() > 0);
        let path = node
            .install(vec![node.id(), peer], 60, WALL + 5, 5025)
            .unwrap();
        lab.pump(5050, 6000);
        assert!(lab.nodes[0].is_active(path, 6000));
        assert_eq!(lab.nodes[0].session_epoch(peer), Some(epoch));
    }

    #[test]
    fn simultaneous_member_expiry_keeps_metadata_owned_until_native_operation_exits() {
        let mut lab = crate::autonomy::tests::Lab::new(3);
        lab.pump(0, 1500);
        let peers: Vec<_> = lab.nodes.iter().map(Node::id).collect();
        let node = &mut lab.nodes[0];
        assert_eq!(node.member_count(), Some(3));
        for peer in &peers[1..] {
            node.connect_mesh(*peer).unwrap();
        }
        let mut membership = node.enrollment.as_ref().unwrap().members.clone();
        assert_eq!(membership.expire(WALL + 3600, 1500).len(), 3);
        let bound = node.addresses().unwrap()[0];
        let sent = (node.stats.udp_sent_frames, node.stats.tcp_sent_frames);
        crate::permit::tests::with_synthetic_native(node, &[], |node| {
            let result = node.native_operation(|node| {
                // Simulated wall jump only: no system clock or physical interface is changed.
                node.native_io.native.as_ref().unwrap().close();
                let result = node.enrollment_tick(WALL + 3600, 1500);
                assert!(result.is_err());
                let e = node
                    .enrollment
                    .as_ref()
                    .expect("expiry loop still owns metadata");
                for peer in &peers {
                    assert!(e.members.get(peer, WALL + 3600, 1500).is_err());
                }
                assert!(node.transports.sockets.is_empty());
                result
            });
            assert!(result.is_err());
        });
        crate::permit::tests::assert_closed(node, bound, sent);
    }

    #[test]
    fn an_unknown_subject_joins_from_ticket_and_bootstrap_only_after_cookie_and_noise() {
        let root = Identity::generate().unwrap();
        let temp = TempDir::new("bee-enroll");
        let (mut nodes, rt) = pair(&root, &temp, WALL + 60);
        let a = nodes[0].id();
        let r = seed(&mut nodes, rt);
        assert!(nodes[1].trust.member(&a).is_err());
        assert_eq!(nodes[1].member_count(), Some(1));
        nodes[0].begin_neighbor(r, WALL, 0).unwrap();
        nodes[1].poll(WALL, 0).unwrap();
        assert_eq!(nodes[1].stats.cookie_retries_sent, 1);
        assert_eq!(nodes[1].stats.signature_checks, 0);
        assert_eq!(nodes[1].stats.noise_started, 0);
        assert_eq!(nodes[1].member_count(), Some(1));
        pump(&mut nodes, 0);
        assert!(nodes[1].trust.member(&a).is_ok());
        assert_eq!(nodes[1].member_count(), Some(2));
        assert!(nodes[0].neighbor_epoch(r).is_some());
        assert!(nodes[1].neighbor_epoch(a).is_some());
        nodes[0].begin_session(r, WALL, 0).unwrap();
        pump(&mut nodes, 0);
        // Manual Path here validates the join seam only; it is not the automatic path validation.
        let path = nodes[0].install(vec![a, r], 30, WALL, 0).unwrap();
        pump(&mut nodes, 0);
        activate_addresses(&mut nodes);
        let packet = packet(0, b"joined member");
        nodes[0]
            .send_packet(path, &packet, 8, None, bee_core::ipam::OBSERVE_MS)
            .unwrap();
        pump(&mut nodes, bee_core::ipam::OBSERVE_MS);
        assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);
    }
    #[test]
    fn wrong_authority_or_subject_and_mutated_rights_never_commit_membership() {
        for mutation in 0..3 {
            let root = Identity::generate().unwrap();
            let temp = TempDir::new("bee-enroll");
            let (mut nodes, rt) = pair(&root, &temp, WALL + 60);
            let a = nodes[0].id();
            let r = seed(&mut nodes, rt);
            let current = nodes[0].enrollment.as_ref().unwrap().own.clone();
            let bad = match mutation {
                0 => Ticket::sign(current.claims.clone(), &Identity::generate().unwrap()).unwrap(),
                1 => grant(&root, Identity::generate().unwrap().public(), 1, WALL + 60),
                _ => {
                    let mut changed = current;
                    changed.claims.relay = false;
                    changed
                }
            };
            nodes[0].enrollment.as_mut().unwrap().own = bad;
            nodes[0].begin_neighbor(r, WALL, 0).unwrap();
            pump(&mut nodes, 0);
            assert!(nodes[1].trust.member(&a).is_err());
            assert_eq!(nodes[1].member_count(), Some(1));
            assert_eq!(nodes[1].stats.noise_started, 0);
            assert_eq!(nodes[1].resources().neighbors, 0);
        }
    }
    #[test]
    fn a_valid_public_ticket_does_not_replace_signature_proof_of_possession() {
        let root = Identity::generate().unwrap();
        let temp = TempDir::new("bee-enroll");
        let (mut nodes, rt) = pair(&root, &temp, WALL + 60);
        let a = nodes[0].id();
        let r = seed(&mut nodes, rt);
        nodes[0].begin_neighbor(r, WALL, 0).unwrap();
        nodes[1].poll(WALL, 0).unwrap();
        nodes[0].poll(WALL, 0).unwrap();
        let mut buffer = [0; 1200];
        let (n, source) = nodes[1].transports.sockets[0]
            .recv_from(&mut buffer)
            .unwrap();
        let frame = bee_wire::envelope::SignedFrame::decode(&buffer[..n], 1200).unwrap();
        assert!(
            matches!(Payload::decode(1,frame.payload).unwrap(),Payload::Signal{cookie,ticket:Some(_),..} if cookie!=[0;16])
        );
        buffer[n - 1] ^= 1;
        assert!(
            nodes[1]
                .datagram(source, &mut buffer[..n], WALL, 0, true)
                .is_err()
        );
        assert!(nodes[1].trust.member(&a).is_err());
        assert_eq!(nodes[1].member_count(), Some(1));
        assert_eq!(nodes[1].stats.noise_started, 0);
    }
    #[derive(Clone, Copy)]
    enum RejectedIntroduction {
        Replay,
        WrongOrigin,
        NoiseQuota,
    }

    fn rejected_introduction_keeps_existing_member(case: RejectedIntroduction) {
        let root = Identity::generate().unwrap();
        let temp = TempDir::new("bee-enroll");
        let (mut nodes, rt) = pair(&root, &temp, WALL + 60);
        let r = seed(&mut nodes, rt);
        nodes[0].begin_neighbor(r, WALL, 0).unwrap();
        pump(&mut nodes, 0);
        nodes[0].begin_session(r, WALL, 0).unwrap();
        pump(&mut nodes, 0);
        let [sender, receiver] = nodes.as_mut_slice() else {
            unreachable!();
        };
        let peer = sender.id();
        let address = sender.addresses().unwrap()[0];
        let hop = receiver.neighbor_epoch(peer).unwrap();
        let session = receiver.session_epoch(peer).unwrap();
        let old_ticket = sender.enrollment.as_ref().unwrap().own.clone();
        let mut claims = old_ticket.claims.clone();
        claims.revision += 1;
        claims.data = false;
        let ticket = Ticket::sign(claims, &root).unwrap();
        let (source, _other_socket) = if matches!(case, RejectedIntroduction::WrongOrigin) {
            let other = Identity::generate().unwrap();
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let source = socket.local_addr().unwrap();
            let other = grant(&root, other.public(), 1, WALL + 60);
            receiver
                .add_bootstrap(other, vec![source], WALL, 0)
                .unwrap();
            (source, Some(socket))
        } else {
            (address, None)
        };
        let auth = temp.path().join("r.auth");
        let before = std::fs::read(&auth).unwrap();
        let started = receiver.stats.noise_started;
        let id = [0xa1; 16];
        let network = receiver.trust.network;
        let cookie = receiver
            .session_engine
            .cookies()
            .retry(
                bee_core::SessionScope::Member(network).bytes(),
                source,
                id,
                WALL,
            )
            .unwrap()
            .cookie;
        let mut noise =
            crate::Handshake::new_neighbor(&sender.identity, &sender.trust, r, true, id, WALL)
                .unwrap();
        let mut frame = sender
            .signer
            .encode(
                &sender.identity,
                network,
                r,
                &Payload::Signal {
                    ticket: Some(ticket.encode().unwrap()),
                    mode: Mode::NeighborAuth,
                    id,
                    step: 1,
                    cookie,
                    noise: noise.write().unwrap(),
                },
                WALL,
            )
            .unwrap();
        match case {
            RejectedIntroduction::Replay => {
                let e = Envelope::decode(&frame, &receiver.trust, WALL).unwrap();
                assert!(receiver.replay.check(&e, &frame, WALL).unwrap());
                receiver
                    .datagram(source, &mut frame, WALL, 0, true)
                    .unwrap();
            }
            RejectedIntroduction::WrongOrigin => assert!(matches!(
                receiver.datagram(source, &mut frame, WALL, 0, true),
                Err(Error::Invalid("WRONG_DIRECT_ORIGIN"))
            )),
            RejectedIntroduction::NoiseQuota => {
                while receiver.admission.handshake(0).is_ok() {}
                assert!(matches!(
                    receiver.datagram(source, &mut frame, WALL, 0, true),
                    Err(Error::Invalid("NOISE_RATE_LIMITED"))
                ));
            }
        }
        assert_eq!(std::fs::read(auth).unwrap(), before);
        assert_eq!(
            receiver.enrollment.as_ref().unwrap().members.ticket(&peer),
            Some(&old_ticket)
        );
        assert!(receiver.trust.member(&peer).unwrap().data);
        assert!(receiver.live(0).contains(&peer));
        assert_eq!(receiver.neighbor_epoch(peer), Some(hop));
        assert_eq!(receiver.session_epoch(peer), Some(session));
        assert_eq!(receiver.stats.noise_started, started);
    }

    #[test]
    fn replayed_introduction_does_not_persist_or_retire_membership() {
        rejected_introduction_keeps_existing_member(RejectedIntroduction::Replay);
    }

    #[test]
    fn wrong_origin_introduction_does_not_persist_or_retire_membership() {
        rejected_introduction_keeps_existing_member(RejectedIntroduction::WrongOrigin);
    }

    #[test]
    fn noise_rate_limited_introduction_does_not_persist_or_retire_membership() {
        rejected_introduction_keeps_existing_member(RejectedIntroduction::NoiseQuota);
    }

    fn ticket_signal(sender: &mut Node, receiver: &Node, id: [u8; 16]) -> Vec<u8> {
        let source = sender.addresses().unwrap()[0];
        let network = receiver.trust.network;
        let cookie = receiver
            .session_engine
            .cookies()
            .retry(
                bee_core::SessionScope::Member(network).bytes(),
                source,
                id,
                WALL,
            )
            .unwrap()
            .cookie;
        let mut noise = crate::Handshake::new_neighbor(
            &sender.identity,
            &sender.trust,
            receiver.id(),
            true,
            id,
            WALL,
        )
        .unwrap();
        sender
            .signer
            .encode(
                &sender.identity,
                network,
                receiver.id(),
                &Payload::Signal {
                    ticket: Some(sender.enrollment.as_ref().unwrap().own.encode().unwrap()),
                    mode: Mode::NeighborAuth,
                    id,
                    step: 1,
                    cookie,
                    noise: noise.write().unwrap(),
                },
                WALL,
            )
            .unwrap()
    }

    fn ticket_signal_quota_case(case: u8) {
        let root = Identity::generate().unwrap();
        let temp = TempDir::new("bee-enroll");
        let (mut nodes, rt) = pair(&root, &temp, WALL + 60);
        let remote = seed(&mut nodes, rt);
        nodes[0].begin_neighbor(remote, WALL, 0).unwrap();
        pump(&mut nodes, 0);
        let [sender, receiver] = nodes.as_mut_slice() else {
            unreachable!();
        };
        let source = sender.addresses().unwrap()[0];
        match case {
            0 => {
                let mut first = ticket_signal(sender, receiver, [0xa1; 16]);
                receiver
                    .datagram(source, &mut first, WALL, 0, true)
                    .unwrap();
            }
            1 => {
                receiver.begin_session(sender.id(), WALL, 0).unwrap();
                receiver.limits.handshakes_per_peer = 1;
            }
            2 => receiver.limits.handshakes = 0,
            3 => receiver.limits.sessions = receiver.session_engine.hop_keys.len(),
            4 => receiver
                .enrollment
                .as_mut()
                .unwrap()
                .authorization
                .deny(sender.id())
                .unwrap(),
            _ => unreachable!(),
        }
        receiver.limits.noise = crate::Rate {
            burst: 1,
            per_second: 0,
        };
        receiver.admission = crate::Admission::new(&receiver.limits);
        let started = receiver.stats.noise_started;
        let mut frame = ticket_signal(sender, receiver, [0xa2; 16]);
        let result = receiver.datagram(source, &mut frame, WALL, 0, true);
        let expected: fn(&Error) -> bool = match case {
            0 => |error| matches!(error, Error::Invalid("HOP_HANDSHAKE_BUSY")),
            1 => |error| matches!(error, Error::Invalid("PEER_HANDSHAKE_RESOURCE_LIMITED")),
            2 => |error| matches!(error, Error::Invalid("HANDSHAKE_RESOURCE_OR_ID_COLLISION")),
            3 => |error| matches!(error, Error::Invalid("SESSION_RESOURCE_LIMITED")),
            4 => |error| matches!(error, Error::Rpc(RpcFailure::LocalMemberRevoked)),
            _ => unreachable!(),
        };
        assert!(
            matches!(&result, Err(error) if expected(error)),
            "{result:?}"
        );
        assert_eq!(receiver.stats.noise_started, started);
        if case == 4 {
            assert!(matches!(
                receiver.admission.handshake(0),
                Err(Error::Invalid("NOISE_RATE_LIMITED"))
            ));
        } else {
            assert!(receiver.admission.handshake(0).is_ok());
            assert!(matches!(
                receiver.admission.handshake(0),
                Err(Error::Invalid("NOISE_RATE_LIMITED"))
            ));
        }
    }

    #[test]
    fn ticket_signal_busy_neighbor_refunds_noise_quota() {
        ticket_signal_quota_case(0);
    }

    #[test]
    fn ticket_signal_peer_handshake_limit_refunds_noise_quota() {
        ticket_signal_quota_case(1);
    }

    #[test]
    fn ticket_signal_global_handshake_limit_refunds_noise_quota() {
        ticket_signal_quota_case(2);
    }

    #[test]
    fn ticket_signal_session_limit_refunds_noise_quota() {
        ticket_signal_quota_case(3);
    }

    #[test]
    fn ticket_signal_member_preflight_failure_consumes_noise_quota() {
        ticket_signal_quota_case(4);
    }

    #[test]
    fn ticket_signal_replayed_initial_does_not_refund_or_charge_again() {
        let root = Identity::generate().unwrap();
        let temp = TempDir::new("bee-enroll");
        let (mut nodes, rt) = pair(&root, &temp, WALL + 60);
        let remote = seed(&mut nodes, rt);
        nodes[0].begin_neighbor(remote, WALL, 0).unwrap();
        pump(&mut nodes, 0);
        let [sender, receiver] = nodes.as_mut_slice() else {
            unreachable!();
        };
        let source = sender.addresses().unwrap()[0];
        let mut frame = ticket_signal(sender, receiver, [0xa3; 16]);
        receiver
            .datagram(source, &mut frame, WALL, 0, true)
            .unwrap();
        receiver.limits.noise = crate::Rate {
            burst: 1,
            per_second: 0,
        };
        receiver.admission = crate::Admission::new(&receiver.limits);
        receiver.admission.handshake(0).unwrap();
        let started = receiver.stats.noise_started;
        receiver
            .datagram(source, &mut frame, WALL, 0, true)
            .unwrap();
        assert_eq!(receiver.stats.noise_started, started);
        assert!(matches!(
            receiver.admission.handshake(0),
            Err(Error::Invalid("NOISE_RATE_LIMITED"))
        ));
    }

    fn queued_data_is_rejected_after_lease_expiry(receiver: usize) {
        let root = Identity::generate().unwrap();
        let temp = TempDir::new("bee-enroll");
        let (mut nodes, rt) = pair(&root, &temp, WALL + 20);
        let a = nodes[0].id();
        let r = seed(&mut nodes, rt);
        nodes[0].begin_neighbor(r, WALL, 0).unwrap();
        pump(&mut nodes, 0);
        assert!(nodes[0].neighbor_epoch(r).is_some());
        assert!(nodes[1].neighbor_epoch(a).is_some());
        let sender = 1 - receiver;
        let sender_id = nodes[sender].id();
        let receiver_id = nodes[receiver].id();
        nodes[sender].set_route(receiver_id, receiver_id).unwrap();
        nodes[sender].begin_session(receiver_id, WALL, 0).unwrap();
        pump(&mut nodes, 0);
        assert!(nodes[sender].session_epoch(receiver_id).is_some());
        let path = nodes[sender]
            .install(vec![sender_id, receiver_id], 30, WALL, 0)
            .unwrap();
        pump(&mut nodes, 0);
        assert!(nodes[sender].is_active(path, 0));
        activate_addresses(&mut nodes);
        let first = packet(sender, b"positive control");
        let second = packet(sender, b"queued before expiry");
        nodes[sender]
            .send_packet(path, &first, 8, None, bee_core::ipam::OBSERVE_MS)
            .unwrap();
        nodes[sender]
            .send_packet(path, &second, 8, None, bee_core::ipam::OBSERVE_MS)
            .unwrap();
        pump(&mut nodes, bee_core::ipam::OBSERVE_MS);
        assert_eq!(nodes[receiver].resources().inbox, 2);
        let received = nodes[receiver].receive_ip().unwrap();
        assert_eq!(received.peer, sender_id);
        assert_eq!(received.packet, first);
        assert_eq!(nodes[receiver].resources().inbox, 1);
        assert_eq!(nodes[receiver].inbox.front().unwrap().packet, second);

        let state = nodes[receiver].enrollment.as_mut().unwrap();
        state.clock.1 -= std::time::Duration::from_secs(20);
        let projected = state.current_now();
        assert!(projected >= 20_000);
        state.observe_time(0);
        assert!(state.current_now() >= projected);
        state.observe_time(projected - 1);
        assert!(state.current_now() >= projected);
        let now = state.current_now();
        assert!(
            nodes[receiver]
                .check_member_lease(sender_id, now, true)
                .is_err()
        );
        assert!(nodes[receiver].receive_ip().is_none());
        assert_eq!(nodes[receiver].resources().inbox, 0);
    }

    #[test]
    fn queued_data_is_rejected_when_receiver_lease_expires_without_poll() {
        queued_data_is_rejected_after_lease_expiry(0);
    }

    #[test]
    fn queued_data_is_rejected_when_sender_lease_expires_without_poll() {
        queued_data_is_rejected_after_lease_expiry(1);
    }

    #[test]
    fn expiry_is_applied_before_next_batch_and_clears_old_business_state() {
        let root = Identity::generate().unwrap();
        let temp = TempDir::new("bee-enroll");
        let (mut nodes, rt) = pair(&root, &temp, WALL + 20);
        let a = nodes[0].id();
        let r = seed(&mut nodes, rt);
        nodes[0].begin_neighbor(r, WALL, 0).unwrap();
        pump(&mut nodes, 0);
        nodes[0].begin_session(r, WALL, 0).unwrap();
        pump(&mut nodes, 0);
        assert_eq!(nodes[0].session_count(), 1);
        pump(&mut nodes, 19_999);
        assert!(nodes[1].trust.member(&a).is_ok());
        pump(&mut nodes, 20_000);
        assert!(nodes[1].trust.member(&a).is_err());
        assert_eq!(nodes[0].session_count(), 0);
        assert_eq!(nodes[1].session_count(), 0);
        assert!(nodes[0].session_engine.preferred.is_empty());
        assert!(nodes[0].session_engine.hop_preferred.is_empty());
        assert!(
            nodes[1]
                .transports
                .neighbors
                .get(&a)
                .is_none_or(|peer| peer.validated.is_empty())
        );
    }
    #[test]
    fn record_and_control_reservations_survive_a_fresh_node_context_without_reuse() {
        let root = Identity::generate().unwrap();
        let temp = TempDir::new("bee-enroll");
        let identity = Identity::generate().unwrap();
        let ticket = grant(&root, identity.public(), 1, WALL + 60);
        let id = identity.id();
        let path = temp.path().join("sequence");
        let mut first = node(&root, identity, ticket.clone(), path.clone());
        let prior = first.next_record_sequence().unwrap();
        let Node {
            identity,
            enrollment,
            management_plane,
            ..
        } = first;
        drop(enrollment);
        drop(management_plane);
        let mut second = node(&root, identity, ticket, path);
        assert_eq!(second.id(), id);
        assert!(second.next_record_sequence().unwrap() > prior);
        assert_eq!(second.session_count(), 0);
        assert_eq!(second.resources().paths, 0);
        // This is a fresh local context, not a claim of physical process restart/rejoin.
    }
    #[test]
    fn a_new_authority_revision_on_a_known_tuple_does_not_keep_the_old_roles() {
        let root = Identity::generate().unwrap();
        let temp = TempDir::new("bee-enroll");
        let (mut nodes, rt) = pair(&root, &temp, WALL + 60);
        let a = nodes[0].id();
        let r = seed(&mut nodes, rt);
        nodes[0].begin_neighbor(r, WALL, 0).unwrap();
        pump(&mut nodes, 0);
        assert!(nodes[1].trust.member(&a).unwrap().data);
        let mut claims = nodes[0].enrollment.as_ref().unwrap().own.claims.clone();
        claims.revision = 2;
        claims.data = false;
        let replacement = Ticket::sign(claims, &root).unwrap();
        nodes[0].admit_member_ticket(replacement, WALL, 1).unwrap();
        nodes[0].begin_neighbor(r, WALL, 1).unwrap();
        pump(&mut nodes, 1);
        assert!(!nodes[1].trust.member(&a).unwrap().data);
        assert_eq!(
            nodes[1]
                .enrollment
                .as_ref()
                .unwrap()
                .members
                .ticket(&a)
                .unwrap()
                .claims
                .revision,
            2
        );
        assert!(
            nodes[0].neighbor_epoch(r).is_some(),
            "client={:?} server={:?}",
            nodes[0].stats,
            nodes[1].stats
        );
        assert!(matches!(
            nodes[0].begin_session(r, WALL, 2),
            Err(Error::Rpc(RpcFailure::DataDenied))
        ));
    }
    #[test]
    fn a_sender_cannot_use_an_expired_authority_lease_just_before_its_next_poll() {
        let root = Identity::generate().unwrap();
        let temp = TempDir::new("bee-enroll");
        let (mut nodes, rt) = pair(&root, &temp, WALL + 20);
        let a = nodes[0].id();
        let r = seed(&mut nodes, rt);
        nodes[0].begin_neighbor(r, WALL, 0).unwrap();
        pump(&mut nodes, 0);
        nodes[0].begin_session(r, WALL, 0).unwrap();
        pump(&mut nodes, 0);
        let path = nodes[0].install(vec![a, r], 30, WALL, 0).unwrap();
        pump(&mut nodes, 0);
        let mut packet = vec![0; 24];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&24u16.to_be_bytes());
        let sent = nodes[0].stats.sent_data;
        let result = nodes[0].send_packet(path, &packet, 8, None, 20_000);
        assert!(
            result.is_err(),
            "a valid Path is not an unexpired membership lease"
        );
        assert_eq!(nodes[0].stats.sent_data, sent);
        let binding = nodes[0].path_runtime.paths.route(path, 20).unwrap();
        let probe = nodes[0].session_engine.sessions[&(binding.peer, binding.epoch)]
            .encrypt(&packet, binding.label, 8, 20)
            .unwrap();
        assert_eq!(bee_wire::DataHeader::decode(&probe).unwrap().counter, 0);
    }
    #[test]
    fn replaying_the_same_authority_ticket_does_not_undo_a_local_revocation() {
        let root = Identity::generate().unwrap();
        let temp = TempDir::new("bee-enroll");
        let (mut nodes, rt) = pair(&root, &temp, WALL + 60);
        let a = nodes[0].id();
        let r = seed(&mut nodes, rt);
        nodes[0].begin_neighbor(r, WALL, 0).unwrap();
        pump(&mut nodes, 0);
        let ticket = nodes[0].enrollment.as_ref().unwrap().own.clone();
        nodes[1].revoke_member(a, WALL, 1);
        assert!(matches!(
            nodes[1].admit_member_ticket(ticket.clone(), WALL, 1),
            Err(Error::Rpc(RpcFailure::LocalMemberRevoked))
        ));
        assert!(nodes[1].trust.member(&a).is_err());
        let mut claims = ticket.claims;
        claims.revision = 2;
        assert!(
            nodes[1]
                .admit_member_ticket(Ticket::sign(claims, &root).unwrap(), WALL, 2)
                .unwrap()
        );
        assert!(nodes[1].trust.member(&a).is_ok());
        assert!(nodes[1].neighbor_epoch(a).is_none());
    }
    #[test]
    fn managed_pristine_journal_never_recreates_authorization() {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        let root = Identity::generate().unwrap();
        let identity = Identity::generate().unwrap();
        let ticket = grant(&root, identity.public(), 1, WALL + 60);
        let temp = TempDir::new("bee-enroll");
        let sequence = temp.path().join("sequence");
        let config = management(&root, &sequence);
        let journal =
            Journal::open_member(&sequence, [7; 6], identity.id(), true, &config).unwrap();
        assert!(journal.is_pristine());
        drop(journal);
        let before = std::fs::read(&sequence).unwrap();
        let state_file = config.state_file.clone();
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&state_file)
            .unwrap();
        file.write_all(b"must not open governance before the authorization floor")
            .unwrap();
        drop(file);
        let result = Node::bind_member_policy(
            identity,
            Config {
                ticket,
                authorities: vec![root.public()],
                sequence_file: sequence.clone(),
                management: bee_local_config::management_store::Config {
                    initialize: false,
                    ..config
                },
            },
            &["127.0.0.1:0".parse().unwrap()],
            Limits::default(),
            (WALL, 0),
            Access {
                policy: Arc::new(DirectPolicy::default()),
                #[cfg(target_os = "linux")]
                adoption: None,
            },
            Startup {
                initialize: false,
                check: None,
            },
        );
        assert!(matches!(
            result,
            Err(Error::Store(
                bee_core::StoreError::AuthorizationStoreRequired
            ))
        ));
        assert!(!temp.path().join("sequence.auth").exists());
        assert!(std::fs::read(&sequence).unwrap() == before);
        assert_eq!(
            std::fs::read(&state_file).unwrap(),
            b"must not open governance before the authorization floor"
        );
    }

    #[test]
    fn missing_companion_state_never_reinitializes_a_used_identity_journal() {
        let root = Identity::generate().unwrap();
        let temp = TempDir::new("bee-enroll");
        let identity = Identity::generate().unwrap();
        let ticket = grant(&root, identity.public(), 1, WALL + 60);
        let path = temp.path().join("sequence");
        let first = node(&root, identity, ticket.clone(), path.clone());
        let Node {
            identity,
            enrollment,
            management_plane,
            ..
        } = first;
        drop(enrollment);
        drop(management_plane);
        std::fs::remove_file(temp.path().join("sequence.auth")).unwrap();
        let result = Node::bind_member(
            identity,
            Config {
                ticket,
                authorities: vec![root.public()],
                management: management(&root, &path),
                sequence_file: path,
            },
            &["127.0.0.1:0".parse().unwrap()],
            Limits::default(),
            WALL,
            0,
        );
        assert!(matches!(
            result,
            Err(Error::Store(
                bee_core::StoreError::AuthorizationStoreRequired
            ))
        ));
    }
    #[test]
    fn local_denial_and_expired_authorization_survive_reopening_before_a_wall_rollback() {
        let root = Identity::generate().unwrap();
        let temp = TempDir::new("bee-enroll");
        let (mut nodes, rt) = pair(&root, &temp, WALL + 60);
        let a = nodes[0].id();
        let r = seed(&mut nodes, rt);
        nodes[0].begin_neighbor(r, WALL, 0).unwrap();
        pump(&mut nodes, 0);
        let ticket = nodes[0].enrollment.as_ref().unwrap().own.clone();
        nodes[1].revoke_member(a, WALL, 1);
        let old = nodes.pop().unwrap();
        let own = old.enrollment.as_ref().unwrap().own.clone();
        let Node {
            identity,
            enrollment,
            management_plane,
            ..
        } = old;
        drop(enrollment);
        drop(management_plane);
        let mut receiver = node(&root, identity, own, temp.path().join("r"));
        assert!(receiver.trust.member(&a).is_err());
        assert!(matches!(
            receiver.admit_member_ticket(ticket.clone(), WALL, 0),
            Err(Error::Rpc(RpcFailure::LocalMemberRevoked))
        ));
        let mut claims = ticket.claims;
        claims.revision = 2;
        assert!(
            receiver
                .admit_member_ticket(Ticket::sign(claims, &root).unwrap(), WALL, 1)
                .unwrap()
        );
        assert!(receiver.trust.member(&a).is_ok());
    }

    #[test]
    fn a_restarted_neighbor_recovers_with_or_without_an_inflight_ready() {
        for (hold_ready, expire_validation) in [(false, false), (true, false), (false, true)] {
            let root = Identity::generate().unwrap();
            let temp = TempDir::new("bee-enroll");
            let first = Identity::generate().unwrap();
            let second = Identity::generate().unwrap();
            let first_ticket = grant(&root, first.public(), 1, WALL + 3600);
            let ticket = grant(&root, second.public(), 1, WALL + 3600);
            prepare_pair(&root, &temp, [&first_ticket, &ticket]);
            let mut nodes = vec![
                node(&root, first, first_ticket, temp.path().join("a")),
                node(&root, second, ticket.clone(), temp.path().join("r")),
            ];
            let relay = seed(&mut nodes, ticket);
            nodes[0].begin_neighbor(relay, WALL, 0).unwrap();
            pump(&mut nodes, 0);
            let origin = nodes[0].id();
            assert!(nodes[0].neighbor_epoch(relay).is_some());
            assert!(nodes[1].neighbor_epoch(origin).is_some());
            // Start an actual second Noise exchange while the established Hop remains live.
            let renewal = nodes[0].begin_neighbor(relay, WALL + 1, 1000).unwrap();
            for _ in 0..4 {
                nodes[1].poll(WALL + 1, 1000).unwrap();
                nodes[0].poll(WALL + 1, 1000).unwrap();
                if nodes[0].session_engine.handshakes[&renewal]
                    .expected_epoch
                    .is_some()
                {
                    break;
                }
            }
            assert!(
                nodes[0].session_engine.handshakes[&renewal]
                    .expected_epoch
                    .is_some()
            );
            nodes[1].poll(WALL + 1, 1000).unwrap();
            let mut found_ready = false;
            let mut buffer = [0; UDP_MAX];
            loop {
                let (length, address) = match nodes[0].transports.sockets[0].recv_from(&mut buffer)
                {
                    Ok(value) => value,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(error) => panic!("owned socket receive: {error}"),
                };
                let matching_ready = bee_wire::envelope::SignedFrame::decode(
                    &buffer[..length],
                    UDP_MAX,
                )
                .ok()
                .and_then(|frame| Payload::decode(frame.header.message_type, frame.payload).ok())
                .is_some_and(
                    |payload| matches!(payload, Payload::SessionReady { id, .. } if id == renewal),
                );
                if matching_ready {
                    found_ready = true;
                }
                if !hold_ready || !matching_ready {
                    nodes[0]
                        .datagram(address, &mut buffer[..length], WALL + 1, 1000, true)
                        .unwrap();
                }
            }
            assert!(found_ready);
            if !hold_ready {
                pump(&mut nodes, 1000);
            }
            assert_eq!(
                nodes[0].session_engine.handshakes.contains_key(&renewal),
                hold_ready
            );
            let validated_until = nodes[0].transports.neighbors[&relay]
                .validated
                .values()
                .copied()
                .max()
                .unwrap();
            let restarted_at = if expire_validation {
                validated_until + 1
            } else {
                1100
            };
            assert!(
                restarted_at + 18_000 < 3_600_000,
                "validation deadline={validated_until}"
            );
            let restarted_wall = WALL + restarted_at / 1000;
            let address = nodes[1].addresses().unwrap()[0];
            let original_ticket = nodes[0].enrollment.as_ref().unwrap().own.clone();
            let origin_addresses = nodes[0].addresses().unwrap();
            let old = nodes.pop().unwrap();
            let own = old.enrollment.as_ref().unwrap().own.clone();
            let Node {
                identity,
                enrollment,
                transports,
                management_plane,
                ..
            } = old;
            drop(enrollment);
            drop(transports);
            drop(management_plane);
            let mut restarted = Node::bind_member(
                identity,
                Config {
                    ticket: own,
                    authorities: vec![root.public()],
                    sequence_file: temp.path().join("r"),
                    management: management(&root, &temp.path().join("r")),
                },
                &[address],
                Limits::default(),
                restarted_wall,
                restarted_at,
            )
            .unwrap();
            restarted
                .add_bootstrap(
                    original_ticket,
                    origin_addresses,
                    restarted_wall,
                    restarted_at,
                )
                .unwrap();
            restarted
                .begin_neighbor(origin, restarted_wall, restarted_at)
                .unwrap();
            let hop_before_challenge = nodes[0].neighbor_epoch(relay);
            let retries_before = nodes[0].stats.cookie_retries_sent;
            let validated_before = nodes[0].stats.cookies_validated;
            let input_before = nodes[0].stats.unverified_input_bytes;
            let output_before = nodes[0].stats.unverified_response_bytes;
            nodes[0].poll(restarted_wall, restarted_at).unwrap();
            assert_eq!(nodes[0].neighbor_epoch(relay), hop_before_challenge);
            assert!(nodes[0].stats.cookie_retries_sent > retries_before);
            let challenge_input = nodes[0].stats.unverified_input_bytes - input_before;
            let challenge_output = nodes[0].stats.unverified_response_bytes - output_before;
            assert!(challenge_input > 0 && challenge_output > 0);
            assert!(challenge_output <= 3 * challenge_input);
            nodes.push(restarted);
            let mut responses = 0;
            let mut recovered_at = None;
            for now in (restarted_at..=restarted_at + 18_000).step_by(100) {
                for _ in 0..64 {
                    for node in nodes.iter_mut() {
                        // This component owns every receive. A subsequent poll could consume a
                        // newly arrived response between the empty read and the observation.
                        node.path_runtime
                            .paths
                            .observe_time(WALL + now / 1000, now / 1000);
                        node.enrollment_tick(WALL + now / 1000, now).unwrap();
                        loop {
                            let (length, source) = match node.transports.sockets[0]
                                .recv_from(&mut buffer)
                            {
                                Ok(value) => value,
                                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                                    break;
                                }
                                Err(error) => panic!("owned socket receive: {error}"),
                            };
                            let response =
                                bee_wire::envelope::SignedFrame::decode(&buffer[..length], UDP_MAX)
                                    .ok()
                                    .and_then(|frame| {
                                        Payload::decode(frame.header.message_type, frame.payload)
                                            .ok()
                                    })
                                    .is_some_and(|payload| {
                                        matches!(
                                            payload,
                                            Payload::Signal {
                                                mode: Mode::NeighborAuth,
                                                step: 2,
                                                ..
                                            }
                                        )
                                    });
                            let result = node.datagram_at_from(
                                0,
                                source,
                                &mut buffer[..length],
                                WALL + now / 1000,
                                now,
                                (true, Some(bee_core::transport::TransportKind::Udp4)),
                            );
                            if response {
                                responses += 1;
                                assert!(
                                    result.is_ok(),
                                    "NeighborAuth step2 admission failed: {result:?}; held_ready={hold_ready}, expired_validation={expire_validation}"
                                );
                            }
                            if let Err(error) = result {
                                node.record_drop(error);
                            }
                        }
                        node.maintain(WALL + now / 1000, now).unwrap();
                        node.autonomy_tick(WALL + now / 1000, now).unwrap();
                        node.controller_tick(WALL + now / 1000, now).unwrap();
                    }
                }
                if recovered_at.is_none() && nodes[1].neighbor_epoch(origin).is_some() {
                    recovered_at = Some(now);
                }
                if [restarted_at, restarted_at + 8000, restarted_at + 18_000].contains(&now) {
                    eprintln!(
                        "HANDSHAKE_COMPONENT held_ready={hold_ready} expired_validation={expire_validation} now={now} survivor_half={} restarted_half={} survivor_cookie={} restarted_cookie={} survivor_busy={} survivor_ready={} restarted_ready={}",
                        nodes[0].session_engine.handshakes.len(),
                        nodes[1].session_engine.handshakes.len(),
                        nodes[0]
                            .stats
                            .drop_reasons
                            .get(&DropReason::Unauthorized)
                            .copied()
                            .unwrap_or(0),
                        nodes[1]
                            .stats
                            .drop_reasons
                            .get(&DropReason::Unauthorized)
                            .copied()
                            .unwrap_or(0),
                        nodes[0]
                            .stats
                            .drop_reasons
                            .get(&DropReason::Capacity)
                            .copied()
                            .unwrap_or(0),
                        nodes[0].neighbor_epoch(relay).is_some(),
                        nodes[1].neighbor_epoch(origin).is_some()
                    );
                }
            }
            assert!(
                responses > 0,
                "the real NeighborAuth step2 was not observed"
            );
            assert!(nodes[0].stats.cookies_validated > validated_before);
            eprintln!(
                "HANDSHAKE_RECOVERY held_ready={hold_ready} expired_validation={expire_validation} elapsed_ms={:?}",
                recovered_at.map(|now| now - restarted_at)
            );
            assert!(
                nodes[1].neighbor_epoch(origin).is_some(),
                "held_ready={hold_ready}: restarted neighbor did not recover within original 18s window"
            );
        }
    }
}
