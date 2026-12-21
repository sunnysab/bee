//! Demand-driven Planner → existing Noise/Installer → READY Manager integration.
use crate::egress::TransmitOutcome;
use crate::{Node, ReadyTransport};
#[cfg(target_os = "linux")]
use bee_core::PeerContextId;
use bee_core::RpcFailure;
use bee_core::path_policy::{
    CompiledPathPolicy, Effective, Origin, PathFamily, PolicyAuthority, RoutePolicy,
};
use bee_core::{
    EpochId, Error, NetworkId, NodeId, PathId, Result, SessionError, native::NativePermit,
    session::Mode, topology::GraphSnapshot,
};
use bee_path::{
    Phase,
    manager::{AggregateConfig, FlowKey, MAX_FLOWS, Manager, ReadyPath, ScheduleMode, Selected},
    routing::{PlanConstraints, Planner},
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
const MAX_TARGETS: usize = 32;
const LEASE: u16 = 60;
const MIN_RAISE_INTERVAL_MS: u64 = 600_000;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BudgetPressure {
    at_ms: u64,
    wanted: u16,
}

struct Managed {
    pressure: Option<BudgetPressure>,
    last_raise_attempt_ms: Option<u64>,
    id: PathId,
    hops: Vec<NodeId>,
    epoch: EpochId,
    cost: u64,
    family: Option<bool>,
}
impl Managed {
    fn transport(&self, node: &Node, now: u64) -> Result<ReadyTransport> {
        match self.family {
            Some(ipv6) => node.path_transport(self.id, ipv6, now),
            None => {
                let route = node.path_runtime.paths.route(self.id, now / 1000)?;
                let family = node
                    .path_runtime
                    .path_policy_family(self.id, None, node.id())?;
                let endpoint = node.ready_data_endpoint(route.next, now, family)?;
                node.path_transport(self.id, endpoint.address.is_ipv6(), now)
            }
        }
    }
}
#[derive(Clone, Copy)]
struct MeshSend {
    peer: NodeId,
    flow: FlowKey,
    epoch: EpochId,
    previous: Option<PathId>,
    selected: Selected,
    endpoint: Option<crate::Endpoint>,
    ipv6: bool,
}

struct BudgetReplacement {
    old: PathId,
    candidate: Managed,
    requested: u16,
    old_generation: u32,
}

impl ReadyTransport {
    fn endpoint(self) -> crate::Endpoint {
        use bee_core::transport::TransportKind;
        crate::Endpoint {
            socket: self.socket,
            address: self.remote_addr,
            tcp: matches!(self.kind, TransportKind::Tcp4 | TransportKind::Tcp6),
        }
    }
}

#[derive(Default)]
enum DirectRecovery {
    #[default]
    Initial,
    Direct {
        started_without_relay: bool,
    },
    Relayed,
    Confirming {
        path: PathId,
        endpoint: crate::Endpoint,
        probe_after: u64,
    },
}

impl DirectRecovery {
    fn wait_for_probe(&mut self, view: ReadyTransport, now: u64) -> bool {
        let endpoint = view.endpoint();
        match *self {
            // 冷启动时中继可能先就绪，不应推迟首次直连。
            Self::Initial | Self::Direct { .. } => false,
            Self::Confirming {
                path,
                endpoint: old,
                ..
            } if path == view.path && old == endpoint => true,
            _ => {
                *self = Self::Confirming {
                    path: view.path,
                    endpoint,
                    probe_after: now.saturating_add(2_000),
                };
                true
            }
        }
    }
}

#[derive(Default)]
struct Target {
    paths: Vec<Managed>,
    direct_recovery: DirectRecovery,
    mtu_replacement: Option<BudgetReplacement>,
    next_mtu_attempt: u64,
    next_session_attempt: u64,
    next_path_attempt: u64,
    rekey_from: Option<EpochId>,
    /// The last DATA path each flow really used; telemetry only, never a selection input.
    last_used: BTreeMap<FlowKey, (PathId, Vec<NodeId>)>,
}
pub(crate) struct State {
    targets: BTreeMap<NodeId, Target>,
    manager: Manager,
    routes: BTreeMap<NodeId, NodeId>,
    #[cfg(target_os = "linux")]
    peering_routes: BTreeMap<PeerContextId, crate::peering::PeeringRoute>,
    next_tick: u64,
    prepared: BTreeMap<NodeId, Vec<Managed>>,
}
impl State {
    // 退避只约束同一会话。多个 READY 在下一轮控制器计算前合并。
    pub(crate) fn session_ready(&mut self, peer: NodeId) {
        if let Some(target) = self.targets.get_mut(&peer) {
            target.next_path_attempt = 0;
            self.next_tick = 0;
        }
    }

    pub(crate) fn relay_rekeyed(&mut self, relay: NodeId) {
        // 旧首跳密钥失效时立即复核，仍由 reconcile 检查会话、授权、拓扑和退避。
        if self.manager.mode() == ScheduleMode::Failover
            && self.targets.values().any(|target| {
                target
                    .paths
                    .iter()
                    .any(|p| p.hops.len() > 2 && p.hops[1] == relay)
            })
        {
            self.next_tick = 0;
        }
    }

    pub(crate) fn relay_ready(&mut self, peer: NodeId, path: PathId) {
        // 只提前调度，不重置建路退避。一次收包中的多个 READY 合并到同一轮。
        if self.manager.mode() == ScheduleMode::Failover
            && self
                .targets
                .get(&peer)
                .is_some_and(|target| target.paths.iter().any(|p| p.id == path))
        {
            self.next_tick = 0;
        }
    }

    pub(crate) fn confirm_direct(&mut self, peer: NodeId, endpoint: crate::Endpoint, sent_at: u64) {
        if let Some(target) = self.targets.get_mut(&peer)
            && let DirectRecovery::Confirming {
                endpoint: expected,
                probe_after,
                ..
            } = target.direct_recovery
            && endpoint == expected
            && sent_at >= probe_after
        {
            target.direct_recovery = DirectRecovery::Initial;
        }
    }

    pub(crate) fn new(network: [u8; 6]) -> Result<Self> {
        Ok(Self::from_manager(Manager::new(network)?))
    }
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn new_native(network: NetworkId, permit: NativePermit) -> Result<Self> {
        Ok(Self::from_manager(Manager::new_native(network, permit)?))
    }
    fn from_manager(manager: Manager) -> Self {
        Self {
            targets: BTreeMap::new(),
            manager,
            routes: BTreeMap::new(),
            #[cfg(target_os = "linux")]
            peering_routes: BTreeMap::new(),
            next_tick: 0,
            prepared: BTreeMap::new(),
        }
    }
}
#[derive(Debug)]
pub struct Resources {
    pub targets: usize,
    pub managed_paths: usize,
    pub ready_paths: usize,
    pub flows: usize,
}
impl Node {
    /// 把当前获准的中继伪邻接投影到本网规划图；真实直连边存在时保持其更低的代价。
    fn project_relay_graph(&self, graph: &mut GraphSnapshot) {
        use bee_core::topology::{LinkView, NodeView};
        let own = self.id();
        for (peer, binding) in &self.peering.relay.peers {
            let (Ok(own_member), Ok(peer_member)) =
                (self.trust.member(&own), self.trust.member(peer))
            else {
                continue;
            };
            if !graph.nodes.contains_key(&own) {
                graph.nodes.insert(
                    own,
                    NodeView {
                        id: own,
                        relay: own_member.relay,
                        data: own_member.data,
                        boot: self.boot_id(),
                    },
                );
            }
            if !graph.nodes.contains_key(peer) {
                graph.nodes.insert(
                    *peer,
                    NodeView {
                        id: *peer,
                        relay: peer_member.relay,
                        data: peer_member.data,
                        boot: [1; 16],
                    },
                );
            }
            if !graph.links.iter().any(|link| {
                (link.a == own && link.b == *peer) || (link.a == *peer && link.b == own)
            }) {
                let transport = if binding.synthetic.is_ipv6() {
                    bee_core::transport::TransportKind::Udp6
                } else {
                    bee_core::transport::TransportKind::Udp4
                };
                graph.links.push(LinkView {
                    a: own,
                    b: *peer,
                    transport,
                    cost: 900_000,
                });
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn interface_constraints(&self, mut constraints: PlanConstraints) -> PlanConstraints {
        if let Some(preference) = self.path_runtime.family_preferences.first()
            && self
                .path_runtime
                .family_preferences
                .iter()
                .all(|other| other == preference)
        {
            constraints.interface_preference = match preference {
                crate::bind::FamilyPreference::Auto => PathFamily::Any,
                crate::bind::FamilyPreference::PreferIpv4 => PathFamily::Ipv4Only,
                crate::bind::FamilyPreference::PreferIpv6 => PathFamily::Ipv6Only,
            };
        }
        constraints
    }

    #[cfg(windows)]
    fn interface_constraints(&self, constraints: PlanConstraints) -> PlanConstraints {
        constraints
    }

    /// Set the local declaration before authentication or path installation starts.
    pub fn set_initial_path_policy(
        &mut self,
        policy: CompiledPathPolicy,
        authority: PolicyAuthority,
    ) -> Result<()> {
        if !self.session_engine.hop_keys.is_empty()
            || !self.session_engine.handshakes.is_empty()
            || self.path_runtime.paths.path_count() != 0
        {
            return Err(Error::Rpc(RpcFailure::Conflict));
        }
        self.path_runtime.local = policy;
        self.path_runtime.authority = authority;
        self.path_runtime.generation = self.path_runtime.generation.saturating_add(1);
        Ok(())
    }

    fn governed_path_rules(
        &self,
        policy: &CompiledPathPolicy,
        authority: PolicyAuthority,
    ) -> BTreeMap<NodeId, Effective> {
        if authority == PolicyAuthority::Off {
            return BTreeMap::new();
        }
        let Some(view) = &self.access_gate.management_view else {
            return BTreeMap::new();
        };
        self.trust
            .members
            .keys()
            .filter_map(|peer| {
                let rule = view.state.path_policy(&self.id(), peer)?;
                let effective = bee_core::path_policy::effective(
                    policy.rule_for(peer).map(|(rule, _, _)| rule),
                    Some((rule.enforcement, rule.route, rule.family)),
                    authority,
                )?;
                Some((*peer, effective))
            })
            .collect()
    }

    /// Prepare compliant paths without changing the active declaration. A failed activation
    /// leaves these ordinary pending paths available for a subsequent explicit reload.
    pub fn set_path_policy(
        &mut self,
        policy: CompiledPathPolicy,
        authority: PolicyAuthority,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.native_operation(|node| {
            node.check_native()?;
            let governed = node.governed_path_rules(&policy, authority);
            node.activate_path_policy(policy, authority, governed, wall, now)
        })
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn preflight_path_policy(
        &mut self,
        policy: &CompiledPathPolicy,
        authority: PolicyAuthority,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.check_native()?;
        let governed = self.governed_path_rules(policy, authority);
        self.check_policy_activation(policy, authority, &governed, wall, now)
    }

    fn check_policy_activation(
        &mut self,
        policy: &CompiledPathPolicy,
        authority: PolicyAuthority,
        governed: &BTreeMap<NodeId, Effective>,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let candidate = |peer| candidate_rule(policy, authority, governed, peer);
        let mut affected: BTreeSet<_> = self
            .trust
            .members
            .keys()
            .copied()
            .filter(|peer| *peer != self.id())
            .filter(|peer| {
                let new = candidate(*peer);
                new != self.path_runtime.effective_path_rule(*peer)
                    && (hard_rule(new) || authority == PolicyAuthority::Guarded)
            })
            .collect();
        let guarded_peers = affected.clone();
        for path in self.path_runtime.paths.path_ids().filter(|path| {
            matches!(
                self.path_runtime.paths.phase(*path),
                Some(Phase::Pending | Phase::Active)
            )
        }) {
            let Some(hops) = self.path_runtime.paths.hops(path) else {
                continue;
            };
            let Some(at) = hops.iter().position(|peer| *peer == self.id()) else {
                continue;
            };
            let allowed = [false, true].into_iter().any(|ipv6| {
                hops.iter().enumerate().all(|(index, peer)| {
                    index == at || rule_allows(candidate(*peer), at.abs_diff(index), ipv6)
                })
            });
            if !allowed {
                for peer in [hops.first(), hops.last()]
                    .into_iter()
                    .flatten()
                    .filter(|peer| **peer != self.id())
                {
                    affected.insert(*peer);
                }
            }
        }
        let surviving: BTreeSet<_> = self
            .session_engine
            .hop_preferred
            .keys()
            .copied()
            .filter(|peer| {
                self.ready_transports(*peer, now).any(|(endpoint, _)| {
                    rule_allows(candidate(*peer), 1, endpoint.address.is_ipv6())
                })
            })
            .collect();
        let mut blocked = BTreeSet::new();
        let mut unready = BTreeSet::new();
        for peer in &affected {
            let ready = self.path_runtime.source_paths.iter().any(|path| {
                let Some(hops) = self
                    .path_runtime
                    .paths
                    .hops(*path)
                    .filter(|hops| hops.last() == Some(peer))
                else {
                    return false;
                };
                surviving.contains(&hops[1])
                    && [false, true].into_iter().any(|ipv6| {
                        self.path_transport_ready(*path, ipv6, now).is_ok()
                            && hops.iter().enumerate().skip(1).all(|(distance, peer)| {
                                rule_allows(candidate(*peer), distance, ipv6)
                            })
                    })
            });
            if !ready {
                unready.insert(*peer);
            }
            if !ready
                || (authority == PolicyAuthority::Guarded
                    && guarded_peers.contains(peer)
                    && !surviving.iter().any(|other| other != peer))
            {
                blocked.insert(*peer);
            }
        }
        if !blocked.is_empty() {
            self.path_runtime.blocked = blocked;
            self.prepare_policy_paths(&unready, policy, governed, authority, wall, now);
            return Err(Error::Invalid("POLICY_WOULD_ISOLATE"));
        }
        Ok(())
    }

    fn activate_path_policy(
        &mut self,
        policy: CompiledPathPolicy,
        authority: PolicyAuthority,
        governed: BTreeMap<NodeId, Effective>,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.check_policy_activation(&policy, authority, &governed, wall, now)?;
        #[cfg(target_os = "linux")]
        let kernel_ipv6 = (!self.kernel_endpoints.is_empty() || self.dedicated_relay())
            && self.transports.udp_local(0)?.is_ipv6();
        #[cfg(target_os = "linux")]
        self.retain_kernel_endpoints(now, |hops| {
            hops.iter().enumerate().skip(1).all(|(distance, peer)| {
                rule_allows(
                    candidate_rule(&policy, authority, &governed, *peer),
                    distance,
                    kernel_ipv6,
                )
            })
        });
        #[cfg(target_os = "linux")]
        if self.kernel_relay_active() {
            let local = self.id();
            self.retain_kernel_paths(wall, now, |hops| {
                let Some(at) = hops.iter().position(|peer| *peer == local) else {
                    return false;
                };
                hops.iter().enumerate().all(|(index, peer)| {
                    index == at
                        || rule_allows(
                            candidate_rule(&policy, authority, &governed, *peer),
                            at.abs_diff(index),
                            kernel_ipv6,
                        )
                })
            })?;
        }
        // Single-owner runtime: this is the publication point. No fallible work follows it.
        self.path_runtime.local = policy;
        self.path_runtime.authority = authority;
        self.path_runtime.governed = governed;
        self.path_runtime.generation = self.path_runtime.generation.saturating_add(1);
        self.path_runtime.blocked.clear();
        let forbidden: Vec<_> = self
            .path_runtime
            .paths
            .path_ids()
            .filter(|path| {
                matches!(
                    self.path_runtime.paths.phase(*path),
                    Some(Phase::Pending | Phase::Active)
                ) && self.path_runtime.paths.hops(*path).is_some_and(|hops| {
                    self.path_runtime
                        .hops_policy_family(hops, None, self.id())
                        .is_err()
                })
            })
            .collect();
        for path in forbidden {
            if let Some(state) = self.enrollment.as_mut() {
                state.controller.manager.invalidate(path, now);
            }
            self.path_runtime.paths.observe_time(wall, now / 1000);
            let before = self.active_source_paths();
            let effects = self.path_runtime.paths.retire_path(path, now / 1000);
            self.log_lost_paths(before, "policy_changed");
            self.path_runtime.source_paths.remove(&path);
            let _ = self.effects(effects, None, wall, now);
        }
        let neighbors: Vec<_> = self
            .session_engine
            .hop_preferred
            .keys()
            .copied()
            .filter(|peer| self.path_runtime.check_neighbor_policy(*peer).is_err())
            .collect();
        for peer in neighbors {
            self.mark_down(peer, wall, now);
        }
        if let Some(state) = self.enrollment.as_mut() {
            let prepared = std::mem::take(&mut state.controller.prepared);
            for (peer, paths) in prepared {
                if let Some(target) = state.controller.targets.get_mut(&peer) {
                    target.paths.extend(paths);
                    target.next_path_attempt = 0;
                }
            }
            state.controller.next_tick = 0;
            let peers: Vec<_> = state.controller.targets.keys().copied().collect();
            for peer in peers {
                let mut target = self
                    .enrollment
                    .as_mut()
                    .expect("enabled")
                    .controller
                    .targets
                    .remove(&peer)
                    .expect("listed");
                for path in &mut target.paths {
                    if let Ok(Some(family)) =
                        self.path_runtime
                            .path_policy_family(path.id, None, self.id())
                    {
                        path.family = Some(family);
                    }
                }
                target.paths.retain(|path| {
                    let keep = path.transport(self, now).is_ok();
                    if !keep {
                        self.enrollment
                            .as_mut()
                            .expect("enabled")
                            .controller
                            .manager
                            .invalidate(path.id, now);
                    }
                    keep
                });
                for path in &target.paths {
                    if let Ok(view) = path.transport(self, now) {
                        let _ = self.register_ready_path(peer, path.epoch, path, view, now);
                    }
                }
                self.enrollment
                    .as_mut()
                    .expect("enabled")
                    .controller
                    .targets
                    .insert(peer, target);
            }
        }
        Ok(())
    }

    fn prepare_policy_paths(
        &mut self,
        peers: &BTreeSet<NodeId>,
        policy: &CompiledPathPolicy,
        governed: &BTreeMap<NodeId, Effective>,
        authority: PolicyAuthority,
        wall: u64,
        now: u64,
    ) {
        let Some(graph) = self.mesh_topology(wall, now) else {
            return;
        };
        let Ok(planner) = Planner::new(self.trust.network) else {
            return;
        };
        for peer in peers {
            let rule = candidate_rule(policy, authority, governed, *peer);
            let Ok(constraints) = plan_constraints(rule) else {
                continue;
            };
            let constraints = self.interface_constraints(constraints);
            if self.connect_mesh(*peer).is_err() {
                continue;
            }
            let Some(epoch) = self.session_epoch(*peer) else {
                continue;
            };
            let Ok(plans) = planner.plan(&graph, self.id(), *peer, constraints) else {
                continue;
            };
            self.enrollment
                .as_mut()
                .expect("enabled")
                .controller
                .prepared
                .entry(*peer)
                .or_default()
                .retain(|path| {
                    matches!(
                        self.path_runtime.paths.phase(path.id),
                        Some(Phase::Pending | Phase::Active)
                    )
                });
            for plan in plans {
                let existing = self
                    .enrollment
                    .as_ref()
                    .expect("enabled")
                    .controller
                    .prepared
                    .get(peer);
                if existing.is_some_and(|paths| {
                    paths.iter().any(|path| {
                        path.hops == plan.hops
                            && matches!(
                                self.path_runtime.paths.phase(path.id),
                                Some(Phase::Active | Phase::Pending)
                            )
                    })
                }) {
                    continue;
                }
                if existing.is_some_and(|paths| paths.len() >= 2) {
                    break;
                }
                let family = required_family(constraints.family);
                if self.ready_data_endpoint(plan.hops[1], now, family).is_err() {
                    continue;
                }
                let Ok(id) = self.install(plan.hops.clone(), LEASE, wall, now) else {
                    continue;
                };
                self.enrollment
                    .as_mut()
                    .expect("enabled")
                    .controller
                    .prepared
                    .entry(*peer)
                    .or_default()
                    .push(Managed {
                        pressure: None,
                        last_raise_attempt_ms: None,
                        id,
                        hops: plan.hops,
                        epoch,
                        cost: plan.cost,
                        family,
                    });
            }
        }
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn policy_status(&self) -> (u64, &'static str, &BTreeSet<NodeId>, u64, bool) {
        let policy = &self.path_runtime;
        let state = if !policy.blocked.is_empty() {
            "blocked"
        } else {
            match policy.authority {
                PolicyAuthority::Off => "off",
                PolicyAuthority::Advisory => "advisory",
                PolicyAuthority::Guarded => "guarded",
            }
        };
        (
            policy.generation,
            state,
            &policy.blocked,
            policy.fallback_count,
            policy.bind_stale,
        )
    }

    fn has_ready_relay(&self, peer: NodeId, now: u64) -> bool {
        self.enrollment
            .as_ref()
            .and_then(|state| state.controller.targets.get(&peer))
            .is_some_and(|target| {
                target
                    .paths
                    .iter()
                    .any(|path| path.hops.len() > 2 && path.transport(self, now).is_ok())
            })
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn path_policy_status(
        &self,
        view: &ReadyTransport,
        now: u64,
    ) -> (
        Option<&'static str>,
        Option<&'static str>,
        &'static str,
        Option<&'static str>,
    ) {
        let Some(Effective::Rule {
            route,
            family,
            origin,
        }) = self.path_runtime.effective_path_rule(view.peer)
        else {
            return (None, None, "any", None);
        };
        let origin = match origin {
            Origin::Local => "local",
            Origin::Governance => "governance",
            Origin::GovernanceDowngraded => "governance_downgraded",
            Origin::LocalAndGovernance => "local_and_governance",
        };
        let name = match route {
            RoutePolicy::PreferDirect => "prefer_direct",
            RoutePolicy::PreferRelay => "prefer_relay",
            RoutePolicy::DirectOnly => "direct_only",
            RoutePolicy::RelayOnly => "relay_only",
        };
        let family = match family {
            PathFamily::Any => "any",
            PathFamily::Ipv4Only => "ipv4_only",
            PathFamily::Ipv6Only => "ipv6_only",
        };
        let fallback = (route == RoutePolicy::PreferRelay
            && view.next_hop == view.peer
            && !self.has_ready_relay(view.peer, now))
        .then_some("RELAY_PREFERENCE_FALLBACK");
        (Some(origin), Some(name), family, fallback)
    }

    /// A changed bind declaration is reported until the owning runtime rebinds its sockets.
    pub fn set_bind_stale(&mut self, stale: bool) {
        #[cfg(target_os = "linux")]
        if stale {
            self.revoke_kernel_relay();
            self.revoke_kernel_endpoint();
        }
        self.path_runtime.bind_stale = stale;
    }

    /// Change local selection policy without withdrawing registered targets or paths.
    pub fn set_path_mode(&mut self, mode: ScheduleMode) -> Result<()> {
        self.native_operation(|node| {
            node.check_native()?;
            let state = &mut node
                .enrollment
                .as_mut()
                .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?
                .controller;
            state.manager.set_mode(mode)
        })
    }
    /// Configure one controlled flow without granting membership or send permissions.
    pub fn configure_aggregate(&mut self, config: AggregateConfig) -> Result<()> {
        self.native_operation(|node| {
            node.check_native()?;
            let owns_source = node.address_view().is_some_and(|view| {
                view.entries
                    .iter()
                    .any(|entry| entry.node == node.id() && entry.address == config.flow.source)
            });
            if !owns_source || config.flow.destination == config.flow.source {
                return Err(Error::Invalid("BAD_AGGREGATE_CONFIG"));
            }
            let state = &mut node
                .enrollment
                .as_mut()
                .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?
                .controller;
            state.manager.configure_aggregate(config)
        })
    }
    pub fn is_aggregate_flow(&self, flow: FlowKey) -> bool {
        self.enrollment
            .as_ref()
            .is_some_and(|state| state.controller.manager.is_aggregate_flow(flow))
    }
    pub fn aggregate_config(&self) -> Option<AggregateConfig> {
        self.enrollment
            .as_ref()?
            .controller
            .manager
            .aggregate_config()
    }

    pub(crate) fn note_controller_path_bytes(&mut self, path: PathId, bytes: usize, now: u64) {
        #[cfg(any(target_os = "linux", windows))]
        if let Some(state) = self.enrollment.as_mut() {
            state.controller.manager.note_path_bytes(path, bytes, now);
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            let _ = (path, bytes, now);
        }
    }
    pub fn aggregate_queue(&self, now: u64) -> Vec<(PathId, u64)> {
        self.enrollment
            .as_ref()
            .map(|state| state.controller.manager.aggregate_queue(now))
            .unwrap_or_default()
    }
    pub fn path_mode(&self) -> Option<ScheduleMode> {
        Some(self.enrollment.as_ref()?.controller.manager.mode())
    }
    // 控制器两轮更新之间，路径记录仍在，调度器或最后一个已验证出口可能已失效。
    fn ready_peer_paths(&self, peer: NodeId, now: u64) -> impl Iterator<Item = ReadyTransport> {
        let current = self.enrollment.as_ref().and_then(|state| {
            let controller = &state.controller;
            let target = controller.targets.get(&peer)?;
            Some((&controller.manager, target, self.session_epoch(peer)?))
        });
        current
            .into_iter()
            .flat_map(move |(manager, target, epoch)| {
                target
                    .paths
                    .iter()
                    .filter(move |path| manager.path_usable(path.id, peer, epoch, now))
                    .filter_map(move |path| path.transport(self, now).ok())
            })
    }

    pub fn mesh_path_views(&self, now: u64) -> Vec<ReadyTransport> {
        self.enrollment
            .iter()
            .flat_map(|state| state.controller.targets.keys())
            .flat_map(|&peer| self.ready_peer_paths(peer, now))
            .collect()
    }
    pub(crate) fn bench_paths(&self, peer: NodeId, now: u64) -> Vec<ReadyTransport> {
        let Some(target) = self
            .enrollment
            .as_ref()
            .and_then(|state| state.controller.targets.get(&peer))
        else {
            return Vec::new();
        };
        let mut paths = Vec::new();
        for managed in &target.paths {
            for ipv6 in [false, true] {
                if managed.family.is_some_and(|family| family != ipv6) {
                    continue;
                }
                if let Ok(ready) = self.path_transport(managed.id, ipv6, now)
                    && ready.peer == peer
                {
                    paths.push(ready);
                }
            }
        }
        paths
    }
    pub fn mesh_flow_bindings(&self) -> Vec<(FlowKey, PathId)> {
        self.enrollment
            .as_ref()
            .map(|state| state.controller.manager.flow_bindings())
            .unwrap_or_default()
    }

    /// Expresses application demand for an identity, not a route/Label or membership grant.
    pub fn connect_mesh(&mut self, peer: NodeId) -> Result<()> {
        self.native_operation(|node| node.connect_mesh_active(peer))
    }

    fn connect_mesh_active(&mut self, peer: NodeId) -> Result<()> {
        self.check_native()?;
        if peer == self.id() || peer == [0; 32] {
            return Err(Error::Invalid("BAD_ENDPOINT"));
        }
        let state = &mut self
            .enrollment
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?
            .controller;
        if state.targets.contains_key(&peer) {
            return Ok(());
        }
        if state.targets.len() >= MAX_TARGETS {
            return Err(Error::Invalid("TARGET_RESOURCE_LIMITED"));
        }
        state.targets.insert(peer, Target::default());
        #[cfg(target_os = "linux")]
        {
            state.next_tick = 0;
        }
        Ok(())
    }
    /// Read-only: has this identity already been registered as local intent?
    pub fn mesh_target_registered(&self, peer: NodeId) -> bool {
        self.enrollment
            .as_ref()
            .is_some_and(|e| e.controller.targets.contains_key(&peer))
    }
    /// Withdraws application demand; existing crypto contexts are never copied or reset.
    pub fn disconnect_mesh(&mut self, peer: NodeId, wall: u64, now: u64) -> Result<()> {
        self.native_operation(|node| node.disconnect_mesh_active(peer, wall, now))
    }

    fn disconnect_mesh_active(&mut self, peer: NodeId, wall: u64, now: u64) -> Result<()> {
        self.check_native()?;
        #[cfg(target_os = "linux")]
        self.disconnect_kernel_endpoint(peer, wall, now)?;
        let e = self
            .enrollment
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?;
        let Some(target) = e.controller.targets.remove(&peer) else {
            return Ok(());
        };
        for path in target.paths.into_iter().chain(
            target
                .mtu_replacement
                .map(|replacement| replacement.candidate),
        ) {
            self.enrollment
                .as_mut()
                .expect("enabled")
                .controller
                .manager
                .invalidate(path.id, now);
            let _ = self.release(path.id, wall, now);
            self.check_native()?;
        }
        Ok(())
    }
    pub fn mesh_controller_resources(&self) -> Option<Resources> {
        let s = &self.enrollment.as_ref()?.controller;
        Some(Resources {
            targets: s.targets.len(),
            managed_paths: s
                .targets
                .values()
                .map(|t| t.paths.len() + usize::from(t.mtu_replacement.is_some()))
                .sum(),
            ready_paths: s.manager.path_count(),
            flows: s.manager.flow_count(),
        })
    }
    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn mesh_path_ready(&self, peer: NodeId, now: u64) -> bool {
        self.ready_peer_paths(peer, now).next().is_some()
    }

    pub fn mesh_paths(&self, peer: NodeId, now: u64) -> Vec<PathId> {
        self.ready_peer_paths(peer, now)
            .map(|view| view.path)
            .collect()
    }
    /// Sends once; a failed/partial encryption is never retried invisibly on another path.
    pub fn send_mesh(
        &mut self,
        peer: NodeId,
        flow: FlowKey,
        packet: &[u8],
        ttl: u8,
        now: u64,
    ) -> Result<Selected> {
        self.send_mesh_outcome(peer, flow, packet, ttl, now)
            .map(|(selected, _)| selected)
    }

    pub(crate) fn send_mesh_outcome(
        &mut self,
        peer: NodeId,
        flow: FlowKey,
        packet: &[u8],
        ttl: u8,
        now: u64,
    ) -> Result<(Selected, TransmitOutcome)> {
        self.native_operation(|node| {
            node.send_mesh_active(
                peer,
                flow,
                packet,
                ttl,
                now,
                #[cfg(target_os = "linux")]
                None,
            )
        })
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn send_peering_to_member(
        &mut self,
        context: bee_core::PeerContextId,
        peer: NodeId,
        flow: FlowKey,
        packet: &[u8],
        now: u64,
    ) -> Result<Selected> {
        self.native_operation(|node| {
            node.send_mesh_active(peer, flow, packet, 8, now, Some(context))
                .map(|(selected, _)| selected)
        })
    }

    fn send_mesh_active(
        &mut self,
        peer: NodeId,
        flow: FlowKey,
        packet: &[u8],
        ttl: u8,
        now: u64,
        #[cfg(target_os = "linux")] peering: Option<bee_core::PeerContextId>,
    ) -> Result<(Selected, TransmitOutcome)> {
        let send = self.select_mesh(peer, flow, packet, now)?;
        let (outcome, result) = match self.send_packet_active_tracked(
            send.selected.path,
            packet,
            ttl,
            Some(send.ipv6),
            now,
            #[cfg(target_os = "linux")]
            peering,
        ) {
            Ok((_frames, outcome)) => (outcome, Ok(())),
            Err(error) => (TransmitOutcome::default(), Err(error)),
        };
        let selected = self.finish_mesh(send, result, now)?;
        Ok((selected, outcome))
    }

    /// 只有同一轮 TUN 读取的普通成员流进入批处理。控制、跨网与聚合节流在批次之间运行。
    #[cfg(target_os = "linux")]
    pub(crate) fn send_mesh_batch(
        &mut self,
        packets: &mut Vec<(NodeId, FlowKey, Vec<u8>)>,
        now: u64,
    ) -> Result<Vec<Result<Selected>>> {
        self.native_operation(|node| {
            if node.egress.enabled() {
                return Ok(packets
                    .drain(..)
                    .map(|(peer, flow, packet)| {
                        node.send_mesh_active(peer, flow, &packet, 8, now, None)
                            .map(|(selected, _)| selected)
                    })
                    .collect());
            }
            // 有状态报文必须按投送顺序推进连接；受管 TCP 还要为队列保留原始包。
            if node.member_firewall_configured()
                || (node.access_gate.management_view.is_some() && !node.transports.tcp.is_empty())
            {
                return Ok(packets
                    .drain(..)
                    .map(|(peer, flow, packet)| {
                        node.send_mesh_active(peer, flow, &packet, 8, now, None)
                            .map(|(selected, _)| selected)
                    })
                    .collect());
            }
            let workers = std::sync::Arc::clone(&node.crypto);
            let mut results = Vec::with_capacity(packets.len());
            // map 在首个投送结果提交前按序取完输入。连续同流的 UDP 包共享同一次选路，
            // 绑定时间相同，期间没有端点撤销、路径切换或重选。授权、分片和计数仍逐包执行。
            let mut sticky: Option<MeshSend> = None;
            let mut jobs = packets.drain(..).map(|(peer, flow, packet)| {
                let send = if let Some(last) =
                    sticky.take().filter(|s| s.peer == peer && s.flow == flow)
                {
                    bee_core::session::validate_ip(&packet)?;
                    sticky = Some(last);
                    last
                } else {
                    let send = node.select_mesh(peer, flow, &packet, now)?;
                    if send.endpoint.is_some_and(|endpoint| !endpoint.tcp)
                        && !node.is_aggregate_flow(flow)
                    {
                        let mut next = send;
                        next.previous = Some(send.selected.path);
                        next.selected.reason = bee_path::manager::REASON_STICKY;
                        sticky = Some(next);
                    }
                    send
                };
                let job = node.prepare_member_packet(send.selected.path, &packet, send.ipv6, now);
                Ok((send, job))
            });
            let mut sealed = workers.map(&mut jobs, |job: Result<_>| {
                job.map(|(send, prepared)| (send, prepared.and_then(|packet| packet.seal())))
            })?;
            // 每次向内核交付半批；首组发送时，计算线程仍能处理另一半。
            const GROUP: usize = crate::native::UDP_BATCH / 2;
            let mut ready = Vec::with_capacity(GROUP);
            loop {
                for entry in sealed.by_ref().take(GROUP) {
                    ready.push(entry?);
                }
                if ready.is_empty() {
                    break;
                }
                let mut batch = ready.drain(..);
                let mut sent = 0;
                while let Some(entry) = batch.next() {
                    results.push(entry.and_then(|(send, result)| {
                        let result = result.and_then(|(destination, frames)| {
                            if sent == 0 {
                                let following = batch
                                    .as_slice()
                                    .iter()
                                    .map_while(|next| next.as_ref().ok()?.1.as_ref().ok());
                                sent = node.transmit_run(destination, &frames, following, now)?;
                            }
                            // 部分写只结算已发送的前缀，下一个未发包从原位置继续。
                            sent -= 1;
                            Ok(())
                        });
                        node.finish_mesh(send, result, now)
                    }));
                }
            }
            Ok(results)
        })
    }

    fn select_mesh(
        &mut self,
        peer: NodeId,
        flow: FlowKey,
        packet: &[u8],
        now: u64,
    ) -> Result<MeshSend> {
        if matches!(
            self.path_runtime.effective_path_rule(peer),
            Some(Effective::Rule {
                route: RoutePolicy::RelayOnly,
                ..
            })
        ) && !self.has_ready_relay(peer, now)
        {
            self.connect_mesh(peer)?;
            return Err(Error::Path(bee_core::PathError::PolicyNoRelayPath));
        }
        bee_core::session::validate_ip(packet)?;
        self.connect_mesh(peer)?;
        self.check_member_lease(peer, now, true)?;
        let epoch = self
            .session_epoch(peer)
            .ok_or(Error::Path(bee_core::PathError::NoSession))?;
        let mut mtu_too_small = false;
        let stale: Vec<_> = self
            .enrollment
            .as_ref()
            .expect("enabled")
            .controller
            .targets[&peer]
            .paths
            .iter()
            .filter_map(|path| {
                let error = path.transport(self, now).err()?;
                mtu_too_small |= matches!(
                    error,
                    Error::Transport(bee_core::TransportError::MtuTooSmall)
                );
                Some(path.id)
            })
            .collect();
        for id in stale {
            self.enrollment
                .as_mut()
                .expect("enabled")
                .controller
                .manager
                .invalidate(id, now);
        }
        if self.is_aggregate_flow(flow) {
            if packet.len() > 1156 {
                return Err(Error::Transport(
                    bee_core::TransportError::AggregateMtuUnsupported,
                ));
            }
            for path in &self
                .enrollment
                .as_ref()
                .expect("enabled")
                .controller
                .targets[&peer]
                .paths
            {
                let Ok(view) = path.transport(self, now) else {
                    continue;
                };
                if !matches!(
                    view.kind,
                    bee_core::transport::TransportKind::Udp4
                        | bee_core::transport::TransportKind::Udp6
                ) {
                    continue;
                }
                let route = self.path_runtime.paths.route(path.id, now / 1000)?;
                let ipv6 = view.kind == bee_core::transport::TransportKind::Udp6;
                let endpoint = self.ready_data_endpoint(route.next, now, Some(ipv6))?;
                let budget = self.effective_frame_budget(path.id, route, endpoint, now)?;
                if packet.len() + 44 > budget
                    || !matches!(route.mode, bee_core::control::IngressMode::HopAuth { .. })
                {
                    return Err(Error::Transport(
                        bee_core::TransportError::AggregateMtuUnsupported,
                    ));
                }
            }
        }
        let previous = if self.telemetry.enabled() {
            self.enrollment
                .as_ref()
                .and_then(|e| e.controller.manager.bound_path(flow))
        } else {
            None
        };
        let selected = self
            .enrollment
            .as_mut()
            .expect("enabled")
            .controller
            .manager
            .select_packet(peer, flow, epoch, packet.len(), now)
            .map_err(|error| match error {
                Error::Path(bee_core::PathError::NoValidatedPath) if mtu_too_small => {
                    Error::Transport(bee_core::TransportError::MtuTooSmall)
                }
                other => other,
            })?;
        let ipv6 = self.enrollment.as_ref().unwrap().controller.targets[&peer]
            .paths
            .iter()
            .find(|managed| managed.id == selected.path)
            .and_then(|managed| managed.family)
            .or(self
                .path_runtime
                .path_policy_family(selected.path, None, self.id())?)
            .unwrap_or_else(|| {
                self.ready_data_endpoint(selected.next_hop, now, None)
                    .is_ok_and(|endpoint| endpoint.address.is_ipv6())
            });
        let endpoint = self
            .ready_data_endpoint(selected.next_hop, now, Some(ipv6))
            .ok();
        Ok(MeshSend {
            peer,
            flow,
            epoch,
            previous,
            selected,
            endpoint,
            ipv6,
        })
    }

    fn finish_mesh(&mut self, send: MeshSend, result: Result<()>, now: u64) -> Result<Selected> {
        let MeshSend {
            peer,
            flow,
            epoch,
            previous,
            mut selected,
            endpoint,
            ..
        } = send;
        if let Err(error) = result {
            self.check_native()?;
            if local_send_error(&error) {
                return Err(error);
            }
            if matches!(&error, Error::Io(_))
                && let Some(endpoint) = endpoint
            {
                self.withdraw_endpoint(selected.next_hop, endpoint);
            }
            let state = &mut self.enrollment.as_mut().expect("enabled").controller;
            state.manager.invalidate(selected.path, now);
            if matches!(error, Error::Session(SessionError::RekeyRequired)) {
                state.targets.get_mut(&peer).expect("intent").rekey_from = Some(epoch);
            }
            return Err(error);
        }
        if previous.is_some_and(|path| path != selected.path) {
            self.telemetry
                .add(crate::telemetry::Counter::PathQualityMoves, 1);
        }
        // 只有成功发送的业务包才能证明已经从直连退到中继。不能用候选就绪顺序推断。
        let controller = &mut self.enrollment.as_mut().expect("enabled").controller;
        if controller.manager.mode() == ScheduleMode::Failover {
            let target = controller.targets.get_mut(&peer).expect("intent");
            if selected.next_hop == peer {
                if !matches!(target.direct_recovery, DirectRecovery::Direct { .. }) {
                    target.direct_recovery = DirectRecovery::Direct {
                        started_without_relay: target.paths.iter().all(|path| path.hops.len() == 2),
                    };
                }
            } else if matches!(target.direct_recovery, DirectRecovery::Direct { .. }) {
                target.direct_recovery = DirectRecovery::Relayed;
            }
        }
        self.record_path_use(peer, flow, selected.path, now);
        if matches!(
            self.path_runtime.effective_path_rule(peer),
            Some(Effective::Rule {
                route: RoutePolicy::PreferRelay,
                ..
            })
        ) && selected.next_hop == peer
            && !self.has_ready_relay(peer, now)
            && self.path_runtime.fallback_paths.insert(selected.path)
        {
            self.path_runtime.fallback_count = self.path_runtime.fallback_count.saturating_add(1);
        }
        if let Some(endpoint) = endpoint {
            // A floor failure can select another verified carrier before the next refresh.
            selected.kind = endpoint.kind();
            selected.transport = endpoint.socket as u64 + 1;
        }
        Ok(selected)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn note_budget_pressure(
        &mut self,
        peer: NodeId,
        path: PathId,
        now: u64,
        wanted: u16,
    ) {
        let Some(managed) = self
            .enrollment
            .as_mut()
            .and_then(|state| state.controller.targets.get_mut(&peer))
            .and_then(|target| target.paths.iter_mut().find(|managed| managed.id == path))
        else {
            return;
        };
        if managed.pressure.is_none_or(|previous| {
            now > previous.at_ms || (now == previous.at_ms && wanted >= previous.wanted)
        }) {
            managed.pressure = Some(BudgetPressure { at_ms: now, wanted });
        }
    }

    /// Counts one measured hop-sequence switch on a flow's active DATA path, plus one relay
    /// fallback when a no-longer-usable single-hop path is replaced by a relayed one. Telemetry
    /// only: the remembered path feeds neither selection, routing nor authorization.
    fn record_path_use(&mut self, peer: NodeId, flow: FlowKey, path: PathId, now: u64) {
        // An aggregate flow stripes packets over several paths by design; that is not a switch.
        if !self.telemetry.enabled() || self.is_aggregate_flow(flow) {
            return;
        }
        // The steady case allocates nothing: this flow sent on the same path again.
        let Some((previous, relay, hops)) = self
            .enrollment
            .as_ref()
            .and_then(|state| state.controller.targets.get(&peer))
            .and_then(|target| {
                let hops = &target.paths.iter().find(|managed| managed.id == path)?.hops;
                let previous = target.last_used.get(&flow);
                if previous.is_some_and(|(last, _)| *last == path) {
                    return None;
                }
                Some((
                    // A new path instance with the same hop sequence is not a hop switch.
                    previous.map(|(previous, last)| (*previous, last == hops, last.len())),
                    hops.len() >= 3,
                    hops.clone(),
                ))
            })
        else {
            return;
        };
        let Some(target) = self
            .enrollment
            .as_mut()
            .expect("enabled")
            .controller
            .targets
            .get_mut(&peer)
        else {
            return;
        };
        // A full table keeps old facts instead of evicting them.
        if previous.is_some() || target.last_used.len() < MAX_FLOWS {
            target.last_used.insert(flow, (path, hops));
        }
        let Some((previous_path, same_hops, previous_len)) = previous else {
            return;
        };
        if same_hops {
            return;
        }
        // The same predicate `reconcile` uses to keep or withdraw a path.
        let previous_usable = self
            .enrollment
            .as_ref()
            .and_then(|state| state.controller.targets.get(&peer))
            .and_then(|target| {
                target
                    .paths
                    .iter()
                    .find(|managed| managed.id == previous_path)
            })
            .is_some_and(|managed| managed.transport(self, now).is_ok());
        self.telemetry
            .add(crate::telemetry::Counter::PathSwitches, 1);
        if previous_len == 2 && relay && !previous_usable {
            self.telemetry
                .add(crate::telemetry::Counter::RelayFallback, 1);
        }
    }
    pub(crate) fn controller_tick(&mut self, wall: u64, now: u64) -> Result<()> {
        let Some(e) = self.enrollment.as_mut() else {
            return Ok(());
        };
        e.controller.manager.tick(now);
        if now < e.controller.next_tick {
            return Ok(());
        }
        // 新治理视图已发布但桥接器尚未确认转发表时，网关检查会暂时拒绝所有路径。
        // 保留本轮调度机会，沿用收包等待上限，确认后按新视图重新选路。
        #[cfg(target_os = "linux")]
        if !self.peering.dynamic_links.is_empty()
            && self
                .management_plane
                .as_ref()
                .is_some_and(|plane| plane.awaiting_route_confirmation())
        {
            return Ok(());
        }
        e.controller.next_tick = now.saturating_add(200);
        let mut graph = e.autonomy.topology.snapshot(&e.members, wall, now);
        #[cfg(target_os = "linux")]
        let cross = e.autonomy.topology.cross_adjacency(wall, now);
        self.path_runtime.fallback_paths.retain(|path| {
            matches!(
                self.path_runtime.paths.phase(*path),
                Some(Phase::Pending | Phase::Active)
            )
        });
        let governed =
            self.governed_path_rules(&self.path_runtime.local, self.path_runtime.authority);
        if governed != self.path_runtime.governed {
            let policy = self.path_runtime.local.clone();
            if let Err(error) =
                self.activate_path_policy(policy, self.path_runtime.authority, governed, wall, now)
            {
                self.record_drop(error);
            }
        }
        self.project_management_graph(&mut graph, wall, now);
        self.project_relay_graph(&mut graph);
        self.control_routes(&graph, now);
        let edges: BTreeSet<_> = graph
            .links
            .iter()
            .map(|l| (l.a.min(l.b), l.a.max(l.b)))
            .collect();
        let targets: Vec<_> = self
            .enrollment
            .as_ref()
            .expect("enabled")
            .controller
            .targets
            .keys()
            .copied()
            .collect();
        for peer in targets {
            // Taking one bounded intent avoids borrowing Node while driving its existing state machines.
            let mut target = self
                .enrollment
                .as_mut()
                .expect("enabled")
                .controller
                .targets
                .remove(&peer)
                .expect("listed");
            let result = self.reconcile(peer, &mut target, &graph, &edges, wall, now);
            self.check_native()?;
            self.enrollment
                .as_mut()
                .expect("enabled")
                .controller
                .targets
                .insert(peer, target);
            if let Err(error) = result {
                self.stats.control_errors += 1;
                self.record_drop(error);
            }
        }
        // 控制路由可达时，业务路径仍可能受本机路径策略限制。等本轮建路结果更新后再选网关。
        #[cfg(target_os = "linux")]
        {
            self.withdraw_revoked_transit(wall, now);
            self.publish_gateways(wall, now, false);
            self.control_peering_routes(&graph, &cross, wall, now);
            self.select_member_gateways(&graph, wall, now);
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn gateway_advertised(
        &self,
        gateway: NodeId,
        context: PeerContextId,
        wall: u64,
        now: u64,
    ) -> bool {
        self.enrollment
            .as_ref()
            .and_then(|e| e.autonomy.topology.gateway_contexts(&gateway, wall, now))
            .is_some_and(|contexts| contexts.iter().any(|hint| *hint == context.bytes()[..16]))
    }

    #[cfg(target_os = "linux")]
    fn gateway_reachable(&self, graph: &GraphSnapshot, gateway: NodeId, now: u64) -> bool {
        graph.nodes.contains_key(&gateway)
            && self
                .enrollment
                .as_ref()
                .is_some_and(|state| state.controller.routes.contains_key(&gateway))
            && self.check_member_lease(gateway, now, true).is_ok()
            && self
                .check_management_access(gateway, true, Some(now))
                .is_ok()
            && self.mesh_path_ready(gateway, now)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn select_member_gateways(&mut self, graph: &GraphSnapshot, wall: u64, now: u64) {
        let state = self.enrollment.as_ref().expect("enabled");
        let mut groups = std::mem::take(&mut self.peering.gateway_groups);
        for group in groups.values_mut() {
            let eligible = |&(gateway, context): &(NodeId, PeerContextId)| {
                self.gateway_advertised(gateway, context, wall, now)
                    && self.gateway_reachable(graph, gateway, now)
            };
            let best = group.candidates.iter().copied().find(eligible);
            let previous = group.recovering.take();
            // 首选和故障转移不等待。仅在当前网关仍可用时，要求优先级更高的网关再次发布公告。
            if let Some((gateway, _)) = best
                && best != group.selected
                && group.selected.as_ref().is_some_and(eligible)
            {
                let boot = graph.nodes[&gateway].boot;
                let Some(record) = state.autonomy.topology.gateway_record(&gateway, wall, now)
                else {
                    continue;
                };
                if !previous.is_some_and(|pending| {
                    pending.gateway == gateway
                        && pending.boot == boot
                        && record.sequence > pending.sequence
                }) {
                    group.recovering = Some(crate::peering::GatewayRecovery {
                        gateway,
                        boot,
                        sequence: record.sequence,
                    });
                    continue;
                }
            }
            group.selected = best;
        }
        self.peering.gateway_groups = groups;
    }

    #[cfg(target_os = "linux")]
    fn control_peering_routes(
        &mut self,
        graph: &GraphSnapshot,
        cross: &bee_core::topology::CrossAdjacency,
        wall: u64,
        now: u64,
    ) {
        let own = self.id();
        let mut desired = BTreeMap::new();
        for (link, direct) in self.configured_dynamic_routes() {
            let mut best = None;
            for (&(a, b), edge) in &cross.edges {
                let (gateway, remote) = if edge.a_network == link.local_network
                    && edge.b_network == link.remote_network
                {
                    (a, b)
                } else if edge.b_network == link.local_network
                    && edge.a_network == link.remote_network
                {
                    (b, a)
                } else {
                    continue;
                };
                if gateway == own
                    || remote != link.remote_node
                    || edge.peering != link.pair.bytes()[..16]
                    || !graph
                        .nodes
                        .get(&gateway)
                        .is_some_and(|node| node.data && node.relay)
                    || !self.transit_advertised(direct, gateway, edge.proof, wall, now)
                    || !self.gateway_reachable(graph, gateway, now)
                {
                    continue;
                }
                let choice = (edge.cost, gateway);
                if best.is_none_or(|current| choice < current) {
                    best = Some(choice);
                }
            }
            if let Some((_, gateway)) = best
                && let Ok(context) = PeerContextId::derive(
                    (link.local_network, gateway),
                    (link.remote_network, link.remote_node),
                )
            {
                let mut route = direct.clone();
                route.context = context;
                route.local_gateway = gateway;
                desired.insert(context, route);
            }
        }
        let prior = std::mem::take(
            &mut self
                .enrollment
                .as_mut()
                .expect("enabled")
                .controller
                .peering_routes,
        );
        for (context, route) in &prior {
            if desired.get(context) != Some(route) {
                self.remove_control_peering_route(route);
            }
        }
        let mut installed = BTreeMap::new();
        for (context, route) in desired {
            if prior.get(&context) == Some(&route) && self.peering_routes().contains(&route) {
                installed.insert(context, route);
            } else if let Err(error) = self.add_peering_route(route.clone()) {
                self.record_drop(error);
            } else {
                installed.insert(context, route);
            }
        }
        self.enrollment
            .as_mut()
            .expect("enabled")
            .controller
            .peering_routes = installed;
    }
    fn control_routes(&mut self, graph: &GraphSnapshot, now: u64) {
        let own = self.id();
        let live = self.links(now);
        let mut routes = BTreeMap::new();
        for neighbor in self.transports.neighbors.values_mut() {
            neighbor.confirmed_udp = [false; 2];
        }
        let mut seen = BTreeSet::from([own]);
        let mut queue = VecDeque::from([(own, own, 0)]);
        while let Some((at, first, depth)) = queue.pop_front() {
            if depth >= 7 || (at != own && !graph.nodes.get(&at).is_some_and(|n| n.relay)) {
                continue;
            }
            for link in &graph.links {
                let next = if link.a == at {
                    link.b
                } else if link.b == at {
                    link.a
                } else {
                    continue;
                };
                if at == own
                    && let Some(neighbor) = self.transports.neighbors.get_mut(&next)
                {
                    use bee_core::transport::TransportKind;
                    match link.transport {
                        TransportKind::Udp4 => neighbor.confirmed_udp[0] = true,
                        TransportKind::Udp6 => neighbor.confirmed_udp[1] = true,
                        _ => {}
                    }
                }
                if !graph.nodes.contains_key(&next) || seen.contains(&next) {
                    continue;
                }
                let first = if at == own { next } else { first };
                if !live.contains_key(&first) {
                    continue;
                }
                seen.insert(next);
                routes.insert(next, first);
                queue.push_back((next, first, depth + 1));
            }
        }
        let prior =
            std::mem::take(&mut self.enrollment.as_mut().expect("enabled").controller.routes);
        for (peer, next) in prior {
            if self.path_runtime.routes.get(&peer) == Some(&next) {
                self.path_runtime.routes.remove(&peer);
            }
        }
        for (peer, next) in &routes {
            let _ = self.set_route(*peer, *next);
        }
        self.enrollment.as_mut().expect("enabled").controller.routes = routes;
    }
    fn reconcile(
        &mut self,
        peer: NodeId,
        target: &mut Target,
        graph: &GraphSnapshot,
        edges: &BTreeSet<(NodeId, NodeId)>,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let epoch = self.session_epoch(peer);
        let backing_off = now < target.next_path_attempt;
        let mut rekeyed = Vec::new();
        target.paths.retain_mut(|p| {
            let phase = self.path_runtime.paths.phase(p.id);
            let eligible = self.check_member_lease(peer, now, true).is_ok()
                && self
                    .path_runtime
                    .check_path_policy_hops(&p.hops, self.id())
                    .is_ok()
                && epoch == Some(p.epoch)
                && edges_present(&p.hops, edges);
            let keep = if eligible && phase == Some(Phase::Active) {
                let epochs = self
                    .path_runtime
                    .paths
                    .route(p.id, now / 1000)
                    .ok()
                    .and_then(|route| {
                        let bee_core::control::IngressMode::HopAuth { epoch } = route.mode else {
                            return None;
                        };
                        Some((epoch, self.neighbor_epoch(route.next)?))
                    });
                match epochs {
                    Some((old, current)) if old == current => {
                        p.family.is_none()
                            || matches!(
                                p.transport(self, now),
                                Ok(_)
                                    | Err(Error::Transport(bee_core::TransportError::MtuTooSmall))
                            )
                    }
                    Some(_) if backing_off => {
                        // 已认证的新首跳代次只允许原路径、原地址族提前重建一次。
                        rekeyed.push((std::mem::take(&mut p.hops), p.family));
                        false
                    }
                    _ => false,
                }
            } else {
                eligible && phase == Some(Phase::Pending)
            };
            if !keep {
                self.enrollment
                    .as_mut()
                    .expect("enabled")
                    .controller
                    .manager
                    .invalidate(p.id, now);
                if matches!(phase, Some(Phase::Active | Phase::Pending)) {
                    let _ = self.release(p.id, wall, now);
                }
            }
            keep
        });
        if self.check_member_lease(peer, now, true).is_err() {
            if let Some(replacement) = target.mtu_replacement.take() {
                let _ = self.release(replacement.candidate.id, wall, now);
            }
            return Ok(());
        }
        let constraints = self.interface_constraints(plan_constraints(
            self.path_runtime.effective_path_rule(peer),
        )?);
        let planner = Planner::new(self.trust.network)?;
        let quotes = target
            .paths
            .iter()
            .map(|path| planner.cost_for_hops(graph, &path.hops, constraints))
            .collect::<Result<Vec<_>>>()?;
        let mut quotes = quotes.into_iter();
        target.paths.retain_mut(|path| {
            if let Some(cost) = quotes.next().expect("one quote per path") {
                path.cost = cost;
                return true;
            }
            self.enrollment
                .as_mut()
                .expect("enabled")
                .controller
                .manager
                .invalidate(path.id, now);
            if matches!(
                self.path_runtime.paths.phase(path.id),
                Some(Phase::Active | Phase::Pending)
            ) {
                let _ = self.release(path.id, wall, now);
            }
            false
        });
        let plans = planner.plan(graph, self.id(), peer, constraints)?;
        let mut direct = None;
        let mut relay = None;
        if let Some(epoch) = epoch {
            for path in &target.paths {
                if let Ok(view) = path.transport(self, now) {
                    self.register_ready_path(peer, epoch, path, view, now)?;
                    if view.next_hop == peer {
                        direct = Some(view);
                    } else {
                        relay = Some(view);
                    }
                }
            }
        }
        let mode = self
            .enrollment
            .as_ref()
            .expect("enabled")
            .controller
            .manager
            .mode();
        if mode != ScheduleMode::Failover {
            target.direct_recovery = DirectRecovery::Initial;
        } else if let (Some(view), Some(standby)) = (direct, relay) {
            if matches!(
                target.direct_recovery,
                DirectRecovery::Direct {
                    started_without_relay: true
                }
            ) && !view.endpoint().tcp
            {
                self.probe_first_failover(wall, now);
            }
            // 直连探测连续重试时，先走没有同样异常的备用路径。仍按原期限撤销端点。
            let delayed = self.udp_probe_delayed(peer, view.endpoint(), now)
                && !self.udp_probe_delayed(standby.next_hop, standby.endpoint(), now);
            if target.direct_recovery.wait_for_probe(view, now) || delayed {
                // 仅降低优先级，中继失效时仍可立即使用直连。
                self.enrollment
                    .as_mut()
                    .expect("enabled")
                    .controller
                    .manager
                    .prioritize(view.path, u64::MAX)?;
            }
        } else if matches!(target.direct_recovery, DirectRecovery::Confirming { .. }) {
            target.direct_recovery = DirectRecovery::Relayed;
        }
        if plans.is_empty() {
            return Ok(());
        }
        let rekey = epoch.is_some_and(|ep| {
            target.rekey_from == Some(ep)
                || self
                    .session_engine
                    .sessions
                    .get(&(peer, ep))
                    .is_some_and(|s| s.needs_rekey(now / 1000))
        });
        if epoch.is_none() || rekey {
            // A hop ACK only proves transport receipt, not an E2E Noise response.
            // Retry unanswered initial requests with a fresh transcript; never rewind split state.
            let expired: BTreeSet<_> = self
                .session_engine
                .handshakes
                .iter()
                .filter(|(_, h)| {
                    h.peer == peer
                        && h.mode == Mode::EndToEnd
                        && h.initiator
                        && h.expected_epoch.is_none()
                        && now
                            >= h.expires
                                .saturating_sub(crate::HALF_OPEN_TTL_MS)
                                .saturating_add(2000)
                })
                .map(|(id, _)| *id)
                .collect();
            self.discard_initial_handshakes(&expired);
            if now >= target.next_session_attempt
                && !self
                    .session_engine
                    .handshakes
                    .values()
                    .any(|h| h.peer == peer && h.mode == Mode::EndToEnd)
            {
                target.next_session_attempt = now.saturating_add(2000);
                self.set_route(peer, plans[0].hops[1])?;
                self.begin_session(peer, wall, now)?;
            }
            return Ok(());
        }
        let epoch = epoch.expect("checked");
        target.rekey_from = None;
        if let Some(replacement) = &mut target.mtu_replacement
            && let Some(old) = target.paths.iter().find(|path| path.id == replacement.old)
        {
            replacement.candidate.cost = old.cost;
        }
        self.reconcile_mtu_replacement(peer, target, epoch, wall, now)?;
        // A successful session handshake must not postpone its first path attempt.
        if backing_off && rekeyed.is_empty() {
            return Ok(());
        }
        // 内核端点只绑定单个 UDP 地址族，可把另一槽位用于经过中继的独立路径。
        #[cfg(target_os = "linux")]
        let split_families = self.kernel_endpoints.is_empty();
        #[cfg(not(target_os = "linux"))]
        let split_families = true;
        'plans: for plan in plans {
            let families: BTreeSet<_> = if let Some(family) = required_family(constraints.family) {
                BTreeSet::from([Some(family)])
            } else if mode == ScheduleMode::Failover || !split_families {
                BTreeSet::from([None])
            } else {
                plan.first_transports
                    .iter()
                    .map(|kind| {
                        Some(matches!(
                            kind,
                            bee_core::transport::TransportKind::Udp6
                                | bee_core::transport::TransportKind::Tcp6
                        ))
                    })
                    .collect()
            };
            for family in families {
                if backing_off
                    && !rekeyed
                        .iter()
                        .any(|(hops, f)| *hops == plan.hops && *f == family)
                {
                    continue;
                }
                // Only replace a relay when the planner ranks direct first.
                let replace_relay = target.paths.len() >= 2
                    && family.is_none()
                    && plan.hops.len() == 2
                    && constraints.route != Some(RoutePolicy::PreferRelay)
                    && target.paths.iter().all(|p| p.hops.len() > 2);
                if target.paths.len() >= 2 && !replace_relay {
                    break 'plans;
                }
                if target.paths.iter().any(|p| {
                    if p.hops == plan.hops {
                        p.family == family
                    } else if family.is_some() && p.family == family {
                        // Reserve one slot per family instead of filling both with early IPv4.
                        true
                    } else {
                        p.hops[1..p.hops.len() - 1]
                            .iter()
                            .any(|relay| plan.hops[1..plan.hops.len() - 1].contains(relay))
                    }
                }) || self.ready_data_endpoint(plan.hops[1], now, family).is_err()
                {
                    continue;
                }
                if let Some(ipv6) = family {
                    let Ok(address) = self.endpoint(plan.hops[1], now, Some(ipv6)) else {
                        continue;
                    };
                    let Ok(endpoint) = self.udp_endpoint(plan.hops[1], address) else {
                        continue;
                    };
                    if !self.transports.neighbors[&plan.hops[1]]
                        .validated
                        .get(&(endpoint.socket, address))
                        .is_some_and(|until| *until > now)
                    {
                        continue;
                    }
                }
                target.next_path_attempt = now.saturating_add(2000);
                let path = self.install(plan.hops.clone(), LEASE, wall, now)?;
                if replace_relay {
                    // Admission uses the ordinary Installer bounds. Keep both fallbacks if it
                    // fails locally, and never register more than two managed paths per target.
                    let (index, _) = target
                        .paths
                        .iter()
                        .enumerate()
                        .max_by_key(|(_, p)| (p.transport(self, now).is_err(), p.cost))
                        .expect("two relay paths");
                    let removed = target.paths.remove(index);
                    self.enrollment
                        .as_mut()
                        .expect("enabled")
                        .controller
                        .manager
                        .invalidate(removed.id, now);
                    let _ = self.release(removed.id, wall, now);
                }
                target.paths.push(Managed {
                    pressure: None,
                    last_raise_attempt_ms: None,
                    id: path,
                    hops: plan.hops.clone(),
                    epoch,
                    cost: plan.cost,
                    family,
                });
            }
        }
        Ok(())
    }

    fn register_ready_path(
        &mut self,
        peer: NodeId,
        epoch: EpochId,
        path: &Managed,
        view: ReadyTransport,
        now: u64,
    ) -> Result<()> {
        let route_penalty = match self.path_runtime.effective_path_rule(peer) {
            Some(Effective::Rule { route, origin, .. })
                if matches!(
                    (route, path.hops.len() == 2),
                    (RoutePolicy::PreferRelay, true) | (RoutePolicy::PreferDirect, false)
                ) =>
            {
                if matches!(origin, Origin::Local | Origin::LocalAndGovernance) {
                    1 << 48
                } else {
                    1 << 32
                }
            }
            _ => 0,
        };
        let family_penalty =
            u64::from(self.path_runtime.endpoint_family_rank(view.endpoint())) << 40;
        let priority = path
            .cost
            .saturating_add(route_penalty)
            .saturating_add(family_penalty);
        let (rtt_us, loss_ppm) = self
            .path_runtime
            .path_metrics
            .get(&path.id)
            .map_or((None, None), |metrics| (metrics.rtt_us, metrics.loss_ppm));
        let manager = &mut self
            .enrollment
            .as_mut()
            .expect("enabled")
            .controller
            .manager;
        manager.ready(
            ReadyPath {
                path: path.id,
                peer,
                epoch,
                network: self.trust.network,
                transport: view.socket as u64 + 1,
                kind: view.kind,
                next_hop: view.next_hop,
                validated_at: now,
                expires_at: view.expires_at,
                rtt_us,
                loss_ppm,
            },
            now,
        )?;
        manager.prioritize(path.id, priority)
    }

    fn reconcile_mtu_replacement(
        &mut self,
        peer: NodeId,
        target: &mut Target,
        epoch: EpochId,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if let Some(replacement) = &target.mtu_replacement {
            let mut registration_error = None;
            let old_slot = target.paths.iter().position(|p| p.id == replacement.old);
            let old_route = self
                .path_runtime
                .paths
                .route(replacement.old, now / 1000)
                .ok();
            let valid = old_slot.is_some()
                && replacement.candidate.epoch == epoch
                && old_route.is_some_and(|route| {
                    route.generation == replacement.old_generation
                        && route.epoch == epoch
                        && if replacement.requested > route.frame_budget {
                            old_slot
                                .and_then(|slot| {
                                    self.available_raise_budget(&target.paths[slot], now)
                                })
                                .is_some_and(|budget| budget >= replacement.requested)
                        } else {
                            self.needs_mtu_replacement(replacement.old, now)
                        }
                });
            if valid {
                match self.path_runtime.paths.phase(replacement.candidate.id) {
                    Some(Phase::Pending) => return Ok(()),
                    Some(Phase::Active) => {
                        let candidate = &replacement.candidate;
                        let ready = candidate.transport(self, now).ok().and_then(|view| {
                            let route = self
                                .path_runtime
                                .paths
                                .route(candidate.id, now / 1000)
                                .ok()?;
                            let endpoint = view.endpoint();
                            (route.epoch == epoch
                                && route.frame_budget == replacement.requested
                                && self
                                    .effective_frame_budget(candidate.id, route, endpoint, now)
                                    .is_ok_and(|budget| {
                                        budget >= usize::from(replacement.requested)
                                    }))
                            .then_some(view)
                        });
                        if let Some(view) = ready {
                            match self.register_ready_path(peer, epoch, candidate, view, now) {
                                Ok(()) => {
                                    let replacement =
                                        target.mtu_replacement.take().expect("checked");
                                    let slot = old_slot.expect("checked");
                                    let mut candidate = replacement.candidate;
                                    candidate.pressure = None;
                                    candidate.last_raise_attempt_ms =
                                        target.paths[slot].last_raise_attempt_ms;
                                    target.paths[slot] = candidate;
                                    self.enrollment
                                        .as_mut()
                                        .expect("enabled")
                                        .controller
                                        .manager
                                        .withdraw(replacement.old);
                                    let _ = self.release(replacement.old, wall, now);
                                    return self.check_native();
                                }
                                Err(error) => registration_error = Some(error),
                            }
                        }
                    }
                    _ => {}
                }
            }
            let abandoned = target.mtu_replacement.take().expect("checked").candidate;
            self.enrollment
                .as_mut()
                .expect("enabled")
                .controller
                .manager
                .withdraw(abandoned.id);
            if matches!(
                self.path_runtime.paths.phase(abandoned.id),
                Some(Phase::Pending | Phase::Active)
            ) {
                let _ = self.release(abandoned.id, wall, now);
                self.check_native()?;
            }
            if let Some(error) = registration_error {
                return Err(error);
            }
        }

        let downgrade = target
            .paths
            .iter()
            .position(|path| self.needs_mtu_replacement(path.id, now));
        let (slot, requested, raising) = if let Some(slot) = downgrade {
            if now < target.next_mtu_attempt {
                return Ok(());
            }
            target.next_mtu_attempt = now.saturating_add(2_000);
            (slot, bee_wire::DATA_FRAME_MIN as u16, false)
        } else {
            let Some((slot, requested)) =
                target.paths.iter().enumerate().find_map(|(slot, path)| {
                    if path.epoch != epoch {
                        return None;
                    }
                    self.wanted_signed_budget(path, now)
                        .map(|wanted| (slot, wanted))
                })
            else {
                return Ok(());
            };
            (slot, requested, true)
        };
        let old = &mut target.paths[slot];
        if raising {
            old.last_raise_attempt_ms = Some(now);
        }
        let route = self.path_runtime.paths.route(old.id, now / 1000)?;
        let id = self.install_budgeted(old.hops.clone(), LEASE, requested, wall, now)?;
        target.mtu_replacement = Some(BudgetReplacement {
            old: old.id,
            requested,
            old_generation: route.generation,
            candidate: Managed {
                pressure: None,
                last_raise_attempt_ms: old.last_raise_attempt_ms,
                id,
                hops: old.hops.clone(),
                epoch,
                cost: old.cost,
                family: old.family,
            },
        });
        Ok(())
    }

    fn wanted_signed_budget(&self, path: &Managed, now: u64) -> Option<u16> {
        path.pressure?;
        if !raise_interval_elapsed(path.last_raise_attempt_ms, now) {
            return None;
        }
        self.available_raise_budget(path, now)
    }

    fn available_raise_budget(&self, path: &Managed, now: u64) -> Option<u16> {
        let route = self.path_runtime.paths.route(path.id, now / 1000).ok()?;
        let bee_path::Capacity::Bytes(remote) =
            self.path_runtime
                .paths
                .stable_capacity(path.id, route.generation, now)?
        else {
            return None;
        };
        let local = if path.hops.len() == 2 {
            let endpoint = path.transport(self, now).ok()?.endpoint();
            // 等待复核时可按原预算发送，但扩大直连帧长必须有当前出口的新确认。
            if !endpoint.tcp {
                let key = self.udp_pmtu_key(route.next, endpoint, now)?;
                let state = self.transports.pmtud.get(&(route.next, endpoint))?;
                if state.key != key || now >= state.confirm_at {
                    return None;
                }
            }
            self.outbound_budget(route.next, endpoint, now).ok()?
        } else {
            self.path_egress_budget(&path.hops, route.next, now).ok()?
        };
        let wanted = usize::from(remote).min(local);
        (wanted > usize::from(route.frame_budget)).then_some(wanted as u16)
    }

    fn needs_mtu_replacement(&self, path: PathId, now: u64) -> bool {
        if self.transports.pmtu_egress.is_empty() {
            return false;
        }
        let Ok(route) = self.path_runtime.paths.route(path, now / 1000) else {
            return false;
        };
        let Some(hops) = self.path_runtime.paths.hops(path) else {
            return false;
        };
        let signed = usize::from(route.frame_budget);
        // A new alternate or a stale declaration is not evidence of an MTU change.
        self.ready_transports(route.next, now).any(|(endpoint, _)| {
            self.observed_udp_limit(route.next, endpoint, now)
                .is_some_and(|limit| limit < signed)
        }) && self
            .path_egress_budget(hops, route.next, now)
            .is_ok_and(|budget| budget < signed)
    }
}
fn raise_interval_elapsed(last: Option<u64>, now: u64) -> bool {
    last.is_none_or(|last| now.saturating_sub(last) >= MIN_RAISE_INTERVAL_MS)
}

fn required_family(family: PathFamily) -> Option<bool> {
    match family {
        PathFamily::Any => None,
        PathFamily::Ipv4Only => Some(false),
        PathFamily::Ipv6Only => Some(true),
    }
}

fn hard_rule(rule: Option<Effective>) -> bool {
    match rule {
        Some(Effective::Conflict) => true,
        Some(Effective::Rule { route, family, .. }) => {
            matches!(route, RoutePolicy::DirectOnly | RoutePolicy::RelayOnly)
                || family != PathFamily::Any
        }
        None => false,
    }
}

fn candidate_rule(
    policy: &CompiledPathPolicy,
    authority: PolicyAuthority,
    governed: &BTreeMap<NodeId, Effective>,
    peer: NodeId,
) -> Option<Effective> {
    governed.get(&peer).copied().or_else(|| {
        bee_core::path_policy::effective(
            policy.rule_for(&peer).map(|(rule, _, _)| rule),
            None,
            authority,
        )
    })
}

fn rule_allows(rule: Option<Effective>, distance: usize, ipv6: bool) -> bool {
    match rule {
        Some(Effective::Conflict) => false,
        Some(Effective::Rule { route, family, .. }) => {
            bee_core::path_policy::allows_hop_count(route, distance)
                && required_family(family).is_none_or(|required| required == ipv6)
        }
        None => true,
    }
}

fn plan_constraints(rule: Option<Effective>) -> Result<PlanConstraints> {
    match rule {
        Some(Effective::Conflict) => Err(Error::Path(bee_core::PathError::PolicyConflict)),
        Some(Effective::Rule {
            route,
            family,
            origin,
        }) => Ok(PlanConstraints {
            route: Some(route),
            family,
            rule_origin: origin,
            ..PlanConstraints::default()
        }),
        None => Ok(PlanConstraints::default()),
    }
}

fn local_send_error(error: &Error) -> bool {
    match error {
        Error::Transport(
            bee_core::TransportError::PathMtuExceeded
            | bee_core::TransportError::OutputLimited
            | bee_core::TransportError::MtuTooSmall
            | bee_core::TransportError::EgressQueueFull
            | bee_core::TransportError::EgressOwnerQueueFull
            | bee_core::TransportError::EgressQueueOwnerLimited
            | bee_core::TransportError::EgressRelayDisabled
            | bee_core::TransportError::EgressUnsupportedBackend
            | bee_core::TransportError::EgressUnsupportedDirectData
            | bee_core::TransportError::EgressUdpOnly
            | bee_core::TransportError::EgressBatchUnsupported
            | bee_core::TransportError::EgressPolicyChanged
            | bee_core::TransportError::EgressPathChanged,
        ) => true,
        Error::Session(SessionError::FragmentationNotNegotiated) => true,
        Error::Invalid(reason) => matches!(
            *reason,
            "UDP_ASYNC_ERROR" | "PEERING_MEMBER_TCP_EGRESS_UNSUPPORTED"
        ),
        Error::Io(error) => {
            crate::native_io::is_message_too_large(error)
                || matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                )
        }
        Error::Wire(_)
        | Error::Rpc(RpcFailure::PacketAclDenied | RpcFailure::PeeringMemberEgressDenied) => true,
        _ => false,
    }
}
fn edges_present(hops: &[NodeId], edges: &BTreeSet<(NodeId, NodeId)>) -> bool {
    hops.windows(2)
        .all(|pair| edges.contains(&(pair[0].min(pair[1]), pair[0].max(pair[1]))))
}

#[cfg(all(test, target_os = "linux"))]
mod tests;

#[cfg(all(test, target_os = "linux"))]
mod native_tests {
    use super::*;
    use bee_core::transport::TransportKind;

    #[test]
    fn native_state_keeps_manager_on_shared_capability_without_io() {
        let permit = crate::autonomy::native_tests::permit();
        assert!(matches!(
            State::new_native([9; 6], permit.clone()),
            Err(Error::Path(bee_core::PathError::NativeNetworkDenied))
        ));
        // A direct state needs no topology declaration at all, so any network id is accepted.
        assert!(State::new([1; 6]).is_ok());
        assert!(State::new([2; 6]).is_ok());
        let mut state = State::new_native([1; 6], permit.clone()).unwrap();
        assert!(state.targets.is_empty());
        assert!(state.routes.is_empty());
        assert_eq!(state.next_tick, 0);
        let view = ReadyPath {
            path: [7; 16],
            peer: permit.local_node_id(),
            epoch: [8; 16],
            network: [1; 6],
            transport: 1,
            kind: TransportKind::Udp4,
            next_hop: permit.local_node_id(),
            validated_at: 0,
            expires_at: 1000,
            rtt_us: Some(1),
            loss_ppm: Some(0),
        };
        state.manager.ready(view, 0).unwrap();
        assert_eq!(state.manager.path_count(), 1);
        permit.close();
        assert_eq!(state.manager.path_count(), 0);
        assert_eq!(state.manager.flow_count(), 0);
        assert!(matches!(
            state.manager.ready(view, 0),
            Err(Error::Transport(bee_core::TransportError::PolicyClosed))
        ));
        assert!(matches!(
            State::new_native([1; 6], permit),
            Err(Error::Transport(bee_core::TransportError::PolicyClosed))
        ));
    }
}
