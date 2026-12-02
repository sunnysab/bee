//! Demand-driven Planner → existing Noise/Installer → READY Manager integration.
use crate::{Node, ReadyTransport};
use bee_core::path_policy::{
    CompiledPathPolicy, Effective, Origin, PathFamily, PolicyAuthority, RoutePolicy,
};
use bee_core::{
    EpochId, Error, NetworkId, NodeId, PathId, Result, native::NativePermit, session::Mode,
    topology::GraphSnapshot,
};
use bee_path::{
    Phase,
    manager::{AggregateConfig, FlowKey, MAX_FLOWS, Manager, ReadyPath, ScheduleMode, Selected},
    routing::{PlanConstraints, Planner},
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
const MAX_TARGETS: usize = 32;
const LEASE: u16 = 60;
struct Managed {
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
                let route = node.paths.route(self.id, now / 1000)?;
                let family = node.path_policy_family(self.id, None)?;
                let endpoint = node.ready_data_endpoint(route.next, now, family)?;
                node.path_transport(self.id, endpoint.address.is_ipv6(), now)
            }
        }
    }
}
struct Target {
    paths: Vec<Managed>,
    mtu_replacement: Option<(PathId, Managed)>,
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
    next_tick: u64,
    prepared: BTreeMap<NodeId, Vec<Managed>>,
}
impl State {
    pub(crate) fn new(network: [u8; 32]) -> Result<Self> {
        Ok(Self::from_manager(Manager::new(network)?))
    }
    pub(crate) fn new_native(network: NetworkId, permit: NativePermit) -> Result<Self> {
        Ok(Self::from_manager(Manager::new_native(network, permit)?))
    }
    fn from_manager(manager: Manager) -> Self {
        Self {
            targets: BTreeMap::new(),
            manager,
            routes: BTreeMap::new(),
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
    fn interface_constraints(&self, mut constraints: PlanConstraints) -> PlanConstraints {
        if let Some(preference) = self.family_preferences.first()
            && self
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

    /// Set the local declaration before authentication or path installation starts.
    pub fn set_initial_path_policy(
        &mut self,
        policy: CompiledPathPolicy,
        authority: PolicyAuthority,
    ) -> Result<()> {
        if !self.hop_keys.is_empty() || !self.handshakes.is_empty() || self.paths.path_count() != 0
        {
            return Err(Error::Invalid("POLICY_ALREADY_STARTED"));
        }
        self.path_policy.local = policy;
        self.path_policy.authority = authority;
        self.path_policy.generation = self.path_policy.generation.saturating_add(1);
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
        let Some(view) = &self.management_view else {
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
        let candidate = |peer: NodeId| {
            governed.get(&peer).copied().or_else(|| {
                bee_core::path_policy::effective(
                    policy.rule_for(&peer).map(|(rule, _, _)| rule),
                    None,
                    authority,
                )
            })
        };
        let mut affected: BTreeSet<_> = self
            .trust
            .members
            .keys()
            .copied()
            .filter(|peer| *peer != self.id())
            .filter(|peer| {
                let new = candidate(*peer);
                new != self.effective_path_rule(*peer)
                    && (hard_rule(new) || authority == PolicyAuthority::Guarded)
            })
            .collect();
        let guarded_peers = affected.clone();
        for path in self.paths.path_ids().filter(|path| {
            matches!(
                self.paths.phase(*path),
                Some(Phase::Pending | Phase::Active)
            )
        }) {
            let Some(hops) = self.paths.hops(path) else {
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
            let ready = self.source_paths.iter().any(|path| {
                let Some(hops) = self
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
            self.path_policy.blocked = blocked;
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
        // Single-owner runtime: this is the publication point. No fallible work follows it.
        self.path_policy.local = policy;
        self.path_policy.authority = authority;
        self.path_policy.governed = governed;
        self.path_policy.generation = self.path_policy.generation.saturating_add(1);
        self.path_policy.blocked.clear();
        let forbidden: Vec<_> = self
            .paths
            .path_ids()
            .filter(|path| {
                matches!(
                    self.paths.phase(*path),
                    Some(Phase::Pending | Phase::Active)
                ) && self
                    .paths
                    .hops(*path)
                    .is_some_and(|hops| self.hops_policy_family(hops, None).is_err())
            })
            .collect();
        for path in forbidden {
            if let Some(state) = self.enrollment.as_mut() {
                state.controller.manager.invalidate(path, now);
            }
            self.paths.observe_time(wall, now / 1000);
            let effects = self.paths.retire_path(path, now / 1000);
            self.source_paths.remove(&path);
            let _ = self.effects(effects, None, wall, now);
        }
        let neighbors: Vec<_> = self
            .hop_preferred
            .keys()
            .copied()
            .filter(|peer| self.check_neighbor_policy(*peer).is_err())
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
                    if let Ok(Some(family)) = self.path_policy_family(path.id, None) {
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
            let rule = governed.get(peer).copied().or_else(|| {
                bee_core::path_policy::effective(
                    policy.rule_for(peer).map(|(rule, _, _)| rule),
                    None,
                    authority,
                )
            });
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
                        self.paths.phase(path.id),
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
                                self.paths.phase(path.id),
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
                        id,
                        hops: plan.hops,
                        epoch,
                        cost: plan.cost,
                        family,
                    });
            }
        }
    }

    pub(crate) fn policy_status(&self) -> (u64, &'static str, &BTreeSet<NodeId>, u64, bool) {
        let policy = &self.path_policy;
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
        }) = self.effective_path_rule(view.peer)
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
        self.path_policy.bind_stale = stale;
    }

    /// Change local selection policy without withdrawing registered targets or paths.
    pub fn set_path_mode(&mut self, mode: ScheduleMode) -> Result<()> {
        self.native_operation(|node| {
            node.check_native()?;
            let state = &mut node
                .enrollment
                .as_mut()
                .ok_or(Error::Invalid("MEMBERSHIP_NOT_ENABLED"))?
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
                .ok_or(Error::Invalid("MEMBERSHIP_NOT_ENABLED"))?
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
    pub fn aggregate_queue(&self, now: u64) -> Vec<(PathId, u64)> {
        self.enrollment
            .as_ref()
            .map(|state| state.controller.manager.aggregate_queue(now))
            .unwrap_or_default()
    }
    pub fn path_mode(&self) -> Option<ScheduleMode> {
        Some(self.enrollment.as_ref()?.controller.manager.mode())
    }
    pub fn mesh_path_views(&self, now: u64) -> Vec<ReadyTransport> {
        self.enrollment
            .as_ref()
            .map(|state| {
                state
                    .controller
                    .targets
                    .values()
                    .flat_map(|target| &target.paths)
                    .filter_map(|path| path.transport(self, now).ok())
                    .collect()
            })
            .unwrap_or_default()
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
            .ok_or(Error::Invalid("MEMBERSHIP_NOT_ENABLED"))?
            .controller;
        if state.targets.contains_key(&peer) {
            return Ok(());
        }
        if state.targets.len() >= MAX_TARGETS {
            return Err(Error::Invalid("TARGET_RESOURCE_LIMITED"));
        }
        state.targets.insert(
            peer,
            Target {
                paths: Vec::new(),
                mtu_replacement: None,
                next_mtu_attempt: 0,
                next_session_attempt: 0,
                next_path_attempt: 0,
                rekey_from: None,
                last_used: BTreeMap::new(),
            },
        );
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
        let e = self
            .enrollment
            .as_mut()
            .ok_or(Error::Invalid("MEMBERSHIP_NOT_ENABLED"))?;
        let Some(target) = e.controller.targets.remove(&peer) else {
            return Ok(());
        };
        for path in target
            .paths
            .into_iter()
            .chain(target.mtu_replacement.map(|(_, path)| path))
        {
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
    pub fn mesh_paths(&self, peer: NodeId, now: u64) -> Vec<PathId> {
        self.enrollment
            .as_ref()
            .and_then(|e| e.controller.targets.get(&peer))
            .map(|t| {
                t.paths
                    .iter()
                    .filter(|p| self.is_active(p.id, now))
                    .map(|p| p.id)
                    .collect()
            })
            .unwrap_or_default()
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
        self.native_operation(|node| node.send_mesh_active(peer, flow, packet, ttl, now))
    }

    fn send_mesh_active(
        &mut self,
        peer: NodeId,
        flow: FlowKey,
        packet: &[u8],
        ttl: u8,
        now: u64,
    ) -> Result<Selected> {
        if matches!(
            self.effective_path_rule(peer),
            Some(Effective::Rule {
                route: RoutePolicy::RelayOnly,
                ..
            })
        ) && !self.has_ready_relay(peer, now)
        {
            self.connect_mesh(peer)?;
            return Err(Error::Invalid("POLICY_NO_RELAY_PATH"));
        }
        bee_core::session::validate_ip(packet)?;
        self.connect_mesh(peer)?;
        self.check_member_lease(peer, now, true)?;
        let epoch = self
            .session_epoch(peer)
            .ok_or(Error::Invalid("SESSION_NOT_READY"))?;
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
                mtu_too_small |= matches!(error, Error::Invalid("MTU_TOO_SMALL"));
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
                return Err(Error::Invalid("AGGREGATE_MTU_UNSUPPORTED"));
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
                let route = self.paths.route(path.id, now / 1000)?;
                let ipv6 = view.kind == bee_core::transport::TransportKind::Udp6;
                let endpoint = self.ready_data_endpoint(route.next, now, Some(ipv6))?;
                let budget = usize::from(route.frame_budget)
                    .min(self.outbound_budget(route.next, endpoint, now)?);
                if packet.len() + 44 > budget
                    || !matches!(route.mode, bee_core::control::IngressMode::HopAuth { .. })
                {
                    return Err(Error::Invalid("AGGREGATE_MTU_UNSUPPORTED"));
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
        let mut selected = self
            .enrollment
            .as_mut()
            .expect("enabled")
            .controller
            .manager
            .select_packet(peer, flow, epoch, packet.len(), now)
            .map_err(|error| match error {
                Error::Invalid("NO_VALIDATED_PATH") if mtu_too_small => {
                    Error::Invalid("MTU_TOO_SMALL")
                }
                other => other,
            })?;
        let ipv6 = self.enrollment.as_ref().unwrap().controller.targets[&peer]
            .paths
            .iter()
            .find(|managed| managed.id == selected.path)
            .and_then(|managed| managed.family)
            .or(self.path_policy_family(selected.path, None)?)
            .unwrap_or_else(|| {
                self.ready_data_endpoint(selected.next_hop, now, None)
                    .is_ok_and(|endpoint| endpoint.address.is_ipv6())
            });
        let endpoint = self
            .ready_data_endpoint(selected.next_hop, now, Some(ipv6))
            .ok();
        let result = self.send_packet(selected.path, packet, ttl, Some(ipv6), now);
        if let Err(error) = result {
            self.check_native()?;
            if local_send_error(&error) {
                return Err(error);
            }
            if matches!(&error, Error::Io(_))
                && let Some(endpoint) = endpoint
            {
                self.withdraw_endpoint(selected.next_hop, endpoint, now);
            }
            let state = &mut self.enrollment.as_mut().expect("enabled").controller;
            state.manager.invalidate(selected.path, now);
            if matches!(error, Error::Invalid("REKEY_REQUIRED")) {
                state.targets.get_mut(&peer).expect("intent").rekey_from = Some(epoch);
            }
            return Err(error);
        }
        if previous.is_some_and(|path| path != selected.path) {
            self.telemetry
                .add(crate::telemetry::Counter::PathQualityMoves, 1);
        }
        self.record_path_use(peer, flow, selected.path, now);
        if matches!(
            self.effective_path_rule(peer),
            Some(Effective::Rule {
                route: RoutePolicy::PreferRelay,
                ..
            })
        ) && selected.next_hop == peer
            && !self.has_ready_relay(peer, now)
            && self.path_policy.fallback_paths.insert(selected.path)
        {
            self.path_policy.fallback_count = self.path_policy.fallback_count.saturating_add(1);
        }
        if let Some(endpoint) = endpoint {
            // A floor failure can select another verified carrier before the next refresh.
            selected.kind = endpoint.kind();
            selected.transport = endpoint.socket as u64 + 1;
        }
        Ok(selected)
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
        e.controller.next_tick = now.saturating_add(200);
        let mut graph = e.autonomy.topology.snapshot(&e.members, wall, now);
        self.path_policy.fallback_paths.retain(|path| {
            matches!(
                self.paths.phase(*path),
                Some(Phase::Pending | Phase::Active)
            )
        });
        let governed =
            self.governed_path_rules(&self.path_policy.local, self.path_policy.authority);
        if governed != self.path_policy.governed {
            let policy = self.path_policy.local.clone();
            if let Err(error) =
                self.activate_path_policy(policy, self.path_policy.authority, governed, wall, now)
            {
                self.record_drop(error);
            }
        }
        self.project_management_graph(&mut graph, wall, now);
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
        Ok(())
    }
    fn control_routes(&mut self, graph: &GraphSnapshot, now: u64) {
        let own = self.id();
        let live = self.links(now);
        let mut routes = BTreeMap::new();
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
            if self.routes.get(&peer) == Some(&next) {
                self.routes.remove(&peer);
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
        target.paths.retain(|p| {
            let keep = self.check_member_lease(peer, now, true).is_ok()
                && self.check_path_policy_hops(&p.hops).is_ok()
                && epoch == Some(p.epoch)
                && matches!(self.paths.phase(p.id), Some(Phase::Pending | Phase::Active))
                && (self.paths.phase(p.id)!=Some(Phase::Active) || self.paths.route(p.id,now/1000).is_ok_and(|route|matches!(route.mode,bee_core::control::IngressMode::HopAuth{epoch} if self.neighbor_epoch(route.next)==Some(epoch))))
                && (p.family.is_none() || self.paths.phase(p.id) != Some(Phase::Active)
                    || matches!(p.transport(self, now), Ok(_) | Err(Error::Invalid("MTU_TOO_SMALL"))))
                && edges_present(&p.hops, edges);
            if !keep {
                self.enrollment
                    .as_mut()
                    .expect("enabled")
                    .controller
                    .manager
                    .invalidate(p.id, now);
                if matches!(self.paths.phase(p.id), Some(Phase::Active | Phase::Pending)) {
                    let _ = self.release(p.id, wall, now);
                }
            }
            keep
        });
        if self.check_member_lease(peer, now, true).is_err() {
            if let Some((_, replacement)) = target.mtu_replacement.take() {
                let _ = self.release(replacement.id, wall, now);
            }
            return Ok(());
        }
        let constraints =
            self.interface_constraints(plan_constraints(self.effective_path_rule(peer))?);
        let plans = Planner::new(self.trust.network)?.plan(graph, self.id(), peer, constraints)?;
        if plans.is_empty() {
            return Ok(());
        }
        let rekey = epoch.is_some_and(|ep| {
            target.rekey_from == Some(ep)
                || self
                    .sessions
                    .get(&(peer, ep))
                    .is_some_and(|s| s.needs_rekey(now / 1000))
        });
        if epoch.is_none() || rekey {
            // A hop ACK only proves transport receipt, not an E2E Noise response.
            // Retry unanswered initial requests with a fresh transcript; never rewind split state.
            let expired: BTreeSet<_> = self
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
        self.reconcile_mtu_replacement(peer, target, epoch, wall, now)?;
        for p in &target.paths {
            if let Ok(view) = p.transport(self, now) {
                self.register_ready_path(peer, epoch, p, view, now)?;
            } else {
                self.enrollment
                    .as_mut()
                    .expect("enabled")
                    .controller
                    .manager
                    .withdraw(p.id);
            }
        }
        // A successful session handshake must not postpone its first path attempt.
        if now < target.next_path_attempt {
            return Ok(());
        }
        let mode = self
            .enrollment
            .as_ref()
            .expect("enabled")
            .controller
            .manager
            .mode();
        'plans: for plan in plans {
            let families: BTreeSet<_> = if let Some(family) = required_family(constraints.family) {
                BTreeSet::from([Some(family)])
            } else if mode == ScheduleMode::Failover {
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
                    if !self.neighbors[&plan.hops[1]]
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
        let route_penalty = match self.effective_path_rule(peer) {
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
        let family_penalty = u64::from(self.endpoint_family_rank(crate::Endpoint {
            address: view.remote_addr,
            socket: view.socket,
            tcp: matches!(
                view.kind,
                bee_core::transport::TransportKind::Tcp4 | bee_core::transport::TransportKind::Tcp6
            ),
        })) << 40;
        let priority = path
            .cost
            .saturating_add(route_penalty)
            .saturating_add(family_penalty);
        let (rtt_us, loss_ppm) = self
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
        if let Some((old_id, replacement)) = &target.mtu_replacement {
            let old_slot = target
                .paths
                .iter()
                .position(|p| p.id == *old_id)
                .filter(|_| self.needs_mtu_replacement(*old_id, now));
            match (
                old_slot,
                self.paths.phase(replacement.id),
                replacement.epoch == epoch,
            ) {
                (Some(_), Some(Phase::Pending), true) => return Ok(()),
                (Some(slot), Some(Phase::Active), true) => {
                    if let Ok(view) = replacement.transport(self, now) {
                        // Register READY before the old ID leaves the scheduler or Installer.
                        self.register_ready_path(peer, epoch, replacement, view, now)?;
                        let (old_id, ready) = target.mtu_replacement.take().expect("checked");
                        target.paths[slot] = ready;
                        self.enrollment
                            .as_mut()
                            .expect("enabled")
                            .controller
                            .manager
                            .withdraw(old_id);
                        let _ = self.release(old_id, wall, now);
                        return self.check_native();
                    }
                }
                _ => {}
            }
            let (_, abandoned) = target.mtu_replacement.take().expect("checked");
            if matches!(
                self.paths.phase(abandoned.id),
                Some(Phase::Pending | Phase::Active)
            ) {
                let _ = self.release(abandoned.id, wall, now);
                self.check_native()?;
            }
        }
        if now < target.next_mtu_attempt {
            return Ok(());
        }
        if let Some(old) = target
            .paths
            .iter()
            .find(|path| self.needs_mtu_replacement(path.id, now))
        {
            target.next_mtu_attempt = now.saturating_add(2_000);
            // The local first leg only knows its own ceiling. The floor cannot ask any
            // remote hop to duplicate a locally measured larger budget.
            let path = self.install_budgeted(
                old.hops.clone(),
                LEASE,
                bee_wire::DATA_FRAME_MIN as u16,
                wall,
                now,
            )?;
            target.mtu_replacement = Some((
                old.id,
                Managed {
                    id: path,
                    hops: old.hops.clone(),
                    epoch,
                    cost: old.cost,
                    family: old.family,
                },
            ));
        }
        Ok(())
    }

    fn needs_mtu_replacement(&self, path: PathId, now: u64) -> bool {
        if self.pmtu_egress.is_empty() {
            return false;
        }
        let Ok(route) = self.paths.route(path, now / 1000) else {
            return false;
        };
        let signed = usize::from(route.frame_budget);
        // A new alternate or a stale declaration is not evidence of an MTU change.
        self.ready_transports(route.next, now).any(|(endpoint, _)| {
            self.observed_udp_limit(route.next, endpoint, now)
                .is_some_and(|limit| limit < signed)
        }) && self
            .next_hop_budget(route.next, now)
            .is_ok_and(|budget| budget < signed)
    }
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
        Some(Effective::Conflict) => Err(Error::Invalid("POLICY_CONFLICT")),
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
        Error::Invalid(reason) => matches!(
            *reason,
            "OUTPUT_RESOURCE_LIMITED"
                | "MTU_TOO_SMALL"
                | "PATH_MTU_EXCEEDED"
                | "FRAGMENTATION_NOT_NEGOTIATED"
                | "UDP_ASYNC_ERROR"
                | "PACKET_ACL_DENIED"
        ),
        Error::Io(error) => {
            error.raw_os_error() == Some(libc::EMSGSIZE)
                || matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                )
        }
        Error::Wire(_) => true,
        _ => false,
    }
}
fn edges_present(hops: &[NodeId], edges: &BTreeSet<(NodeId, NodeId)>) -> bool {
    hops.windows(2)
        .all(|pair| edges.contains(&(pair[0].min(pair[1]), pair[0].max(pair[1]))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autonomy::tests::Lab;
    use crate::telemetry::Counter;
    const WALL: u64 = 1000;
    fn packet() -> Vec<u8> {
        Lab::ipv4(0, 1, &[0; 4])
    }
    fn flow() -> FlowKey {
        FlowKey {
            source: "10.0.0.1".parse().unwrap(),
            destination: "10.0.0.2".parse().unwrap(),
            source_port: 42,
            destination_port: 80,
            protocol: 17,
        }
    }

    fn policy(peer: NodeId, route: RoutePolicy, family: PathFamily) -> CompiledPathPolicy {
        bee_core::path_policy::PathPolicy {
            rules: vec![bee_core::path_policy::PathRule {
                peers: vec![peer],
                route,
                family,
            }],
        }
        .compile()
        .unwrap()
    }

    #[test]
    fn path_policy_relay_only_refuses_authenticated_neighbor_and_keeps_listener() {
        let mut lab = Lab::new(2);
        let peer = lab.nodes[1].id();
        let sockets = lab.nodes[0].addresses().unwrap();
        lab.nodes[0]
            .set_initial_path_policy(
                policy(peer, RoutePolicy::RelayOnly, PathFamily::Any),
                PolicyAuthority::Off,
            )
            .unwrap();
        lab.pump(0, 1_000);
        assert!(lab.nodes[0].neighbor_epoch(peer).is_none());
        assert_eq!(lab.nodes[0].addresses().unwrap(), sockets);
        assert!(matches!(
            lab.nodes[0].send_mesh(peer, flow(), &packet(), 8, 1_001),
            Err(Error::Invalid("POLICY_NO_RELAY_PATH"))
        ));
    }

    #[test]
    fn path_policy_failed_reload_preserves_generation_neighbor_and_ready_path() {
        let mut lab = Lab::new(2);
        let peer = lab.nodes[1].id();
        lab.nodes[0].connect_mesh(peer).unwrap();
        lab.pump(0, 5_000);
        let node = &mut lab.nodes[0];
        let old = node.mesh_paths(peer, 5_000);
        assert!(!old.is_empty());
        let epoch = node.neighbor_epoch(peer);
        let generation = node.policy_status().0;
        let result = node.set_path_policy(
            policy(peer, RoutePolicy::RelayOnly, PathFamily::Any),
            PolicyAuthority::Guarded,
            WALL + 5,
            5_001,
        );
        assert!(matches!(
            result,
            Err(Error::Invalid("POLICY_WOULD_ISOLATE"))
        ));
        assert_eq!(node.policy_status().0, generation);
        assert_eq!(node.policy_status().1, "blocked");
        assert!(node.policy_status().2.contains(&peer));
        assert_eq!(node.neighbor_epoch(peer), epoch);
        assert_eq!(node.mesh_paths(peer, 5_001), old);
        assert!(node.effective_path_rule(peer).is_none());
        assert!(matches!(
            node.set_path_policy(
                policy(peer, RoutePolicy::DirectOnly, PathFamily::Any),
                PolicyAuthority::Guarded,
                WALL + 5,
                5_002
            ),
            Err(Error::Invalid("POLICY_WOULD_ISOLATE"))
        ));
        assert_eq!(node.policy_status().0, generation);
        assert_eq!(node.neighbor_epoch(peer), epoch);
    }

    #[test]
    fn path_policy_direct_only_rejects_source_relay_install() {
        let mut lab = Lab::new(3);
        let source = lab.nodes[0].id();
        let peer = lab.nodes[1].id();
        let relay = lab.nodes[2].id();
        lab.nodes[0].connect_mesh(peer).unwrap();
        lab.pump(0, 5_000);
        let node = &mut lab.nodes[0];
        node.set_path_policy(
            policy(peer, RoutePolicy::DirectOnly, PathFamily::Any),
            PolicyAuthority::Off,
            WALL + 5,
            5_001,
        )
        .unwrap();
        assert!(matches!(
            node.install(vec![source, relay, peer], LEASE, WALL + 5, 5_002),
            Err(Error::Invalid("POLICY_DIRECT_ONLY"))
        ));
        assert!(
            node.mesh_path_views(5_002)
                .iter()
                .any(|path| path.peer == peer && path.next_hop == peer)
        );
    }

    #[test]
    fn path_policy_family_constraint_applies_to_failover_and_explicit_transport() {
        let mut lab = Lab::dual(2);
        let peer = lab.nodes[1].id();
        lab.nodes[0].connect_mesh(peer).unwrap();
        lab.pump(0, 5_000);
        let node = &mut lab.nodes[0];
        node.set_path_policy(
            policy(peer, RoutePolicy::PreferDirect, PathFamily::Ipv6Only),
            PolicyAuthority::Off,
            WALL + 5,
            5_001,
        )
        .unwrap();
        let paths = node.mesh_path_views(5_001);
        let path = paths.iter().find(|path| path.peer == peer).unwrap();
        assert!(path.remote_addr.is_ipv6());
        assert!(matches!(
            node.path_transport(path.path, false, 5_001),
            Err(Error::Invalid("POLICY_FAMILY_DENIED"))
        ));
        assert!(node.path_transport(path.path, true, 5_001).is_ok());
    }

    #[test]
    fn path_policy_relay_preference_reports_direct_fallback_without_hard_denial() {
        let mut lab = Lab::new(2);
        let peer = lab.nodes[1].id();
        lab.nodes[0]
            .set_path_policy(
                policy(peer, RoutePolicy::PreferRelay, PathFamily::Any),
                PolicyAuthority::Off,
                WALL,
                0,
            )
            .unwrap();
        lab.nodes[0].connect_mesh(peer).unwrap();
        lab.pump(0, 5_000);
        let node = &mut lab.nodes[0];
        let paths = node.mesh_path_views(5_000);
        let path = paths.iter().find(|path| path.peer == peer).unwrap();
        assert_eq!(path.next_hop, peer);
        assert_eq!(
            node.path_policy_status(path, 5_000).3,
            Some("RELAY_PREFERENCE_FALLBACK")
        );
        let mut payload = packet();
        let std::net::IpAddr::V4(source) = node.business_ip(node.id(), false, WALL + 5).unwrap()
        else {
            panic!("fixture IPv4")
        };
        let std::net::IpAddr::V4(destination) = node.business_ip(peer, false, WALL + 5).unwrap()
        else {
            panic!("fixture IPv4")
        };
        payload[12..16].copy_from_slice(&source.octets());
        payload[16..20].copy_from_slice(&destination.octets());
        node.send_mesh(peer, flow(), &payload, 8, 5_001).unwrap();
        assert_eq!(node.policy_status().3, 1);
        lab.pump(5_025, 5_100);
        assert_eq!(lab.nodes[1].receive_ip().unwrap().packet, payload);
    }

    #[test]
    fn path_policy_relay_reload_retires_both_direct_labels_only_after_relay_ready() {
        let mut lab = Lab::new(3);
        let source = lab.nodes[0].id();
        let peer = lab.nodes[1].id();
        let relay = lab.nodes[2].id();
        lab.nodes[0].connect_mesh(peer).unwrap();
        lab.nodes[1].connect_mesh(source).unwrap();
        lab.pump(0, 5_000);
        let relayed: Vec<_> = lab.nodes[0]
            .mesh_path_views(5_000)
            .into_iter()
            .filter(|path| path.peer == peer && path.next_hop != peer)
            .map(|path| path.path)
            .collect();
        for path in relayed {
            lab.nodes[0].release(path, WALL + 5, 5_001).unwrap();
        }
        lab.nodes[0]
            .enrollment
            .as_mut()
            .unwrap()
            .controller
            .targets
            .get_mut(&peer)
            .unwrap()
            .next_path_attempt = u64::MAX;
        assert!(matches!(
            lab.nodes[0].set_path_policy(
                policy(peer, RoutePolicy::RelayOnly, PathFamily::Any),
                PolicyAuthority::Off,
                WALL + 5,
                5_002
            ),
            Err(Error::Invalid("POLICY_WOULD_ISOLATE"))
        ));
        assert!(lab.nodes[0].neighbor_epoch(peer).is_some());
        assert!(lab.nodes[0].effective_path_rule(peer).is_none());
        lab.pump(5_025, 5_500);
        let relay_path = lab.nodes[0]
            .enrollment
            .as_ref()
            .unwrap()
            .controller
            .prepared[&peer]
            .iter()
            .find(|path| lab.nodes[0].is_active(path.id, 5_500))
            .unwrap()
            .id;
        assert!(lab.nodes[0].is_active(relay_path, 5_500));
        let direct: Vec<_> = lab.nodes[0]
            .paths
            .path_ids()
            .filter(|path| {
                lab.nodes[0]
                    .paths
                    .hops(*path)
                    .is_some_and(|hops| hops.len() == 2 && hops.contains(&peer))
                    && lab.nodes[0].paths.phase(*path) == Some(Phase::Active)
            })
            .collect();
        assert!(
            direct
                .iter()
                .any(|path| lab.nodes[0].paths.hops(*path).unwrap()[0] == peer)
        );
        lab.nodes[0]
            .set_path_policy(
                policy(peer, RoutePolicy::RelayOnly, PathFamily::Any),
                PolicyAuthority::Off,
                WALL + 5,
                5_501,
            )
            .unwrap();
        assert!(lab.nodes[0].neighbor_epoch(peer).is_none());
        assert!(lab.nodes[0].neighbor_epoch(relay).is_some());
        assert!(lab.nodes[0].is_active(relay_path, 5_501));
        for path in direct {
            assert_eq!(lab.nodes[0].paths.phase(path), Some(Phase::Dead));
            assert!(
                lab.nodes[0]
                    .send_packet(path, &packet(), 8, None, 5_502)
                    .is_err()
            );
        }
        assert!(matches!(
            lab.nodes[0].install(vec![source, peer], LEASE, WALL + 5, 5_502),
            Err(Error::Invalid("POLICY_NO_RELAY_PATH"))
        ));
    }
    // Synthetic TCP segments test the SDK selector; the owned-kernel driver tests real TCP.
    fn tcp_business(port: u16) -> (FlowKey, Vec<u8>) {
        let checksum = |bytes: &[u8]| {
            let mut sum: u32 = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|word| u16::from_be_bytes([word[0], word[1]]) as u32)
                .sum();
            while sum > 0xffff {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            !(sum as u16)
        };
        let mut tcp = vec![0x42; 64];
        tcp[..20].fill(0);
        tcp[..2].copy_from_slice(&port.to_be_bytes());
        tcp[2..4].copy_from_slice(&8080u16.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18;
        tcp[14..16].copy_from_slice(&4096u16.to_be_bytes());
        let mut pseudo = vec![10, 0, 0, 1, 10, 0, 0, 2, 0, 6];
        pseudo.extend((tcp.len() as u16).to_be_bytes());
        pseudo.extend(&tcp);
        tcp[16..18].copy_from_slice(&checksum(&pseudo).to_be_bytes());
        let mut packet = crate::experiment::ipv4(&tcp);
        packet[9] = 6;
        packet[10..12].fill(0);
        let sum = checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        (
            FlowKey {
                source: "10.0.0.1".parse().unwrap(),
                destination: "10.0.0.2".parse().unwrap(),
                source_port: port,
                destination_port: 8080,
                protocol: 6,
            },
            packet,
        )
    }

    #[test]
    fn completed_session_does_not_wait_out_its_retry_before_installing_the_first_path() {
        let mut lab = Lab::new(2);
        lab.pump(0, 4975);
        let peer = lab.nodes[1].id();
        let node = &mut lab.nodes[0];
        assert!(node.session_epoch(peer).is_none());
        node.connect_mesh(peer).unwrap();
        node.controller_tick(WALL + 5, 5000).unwrap();
        let target = &node.enrollment.as_ref().unwrap().controller.targets[&peer];
        assert_eq!(target.next_session_attempt, 7000);
        assert_eq!(target.next_path_attempt, 0);
        lab.pump(5025, 5750);
        let node = &lab.nodes[0];
        assert!(
            node.session_epoch(peer).is_some(),
            "session must already be complete"
        );
        assert!(
            node.mesh_path_views(5750)
                .iter()
                .any(|p| p.peer == peer && p.next_hop == peer),
            "first path must not wait for the successful session's two-second retry"
        );
        let target = &node.enrollment.as_ref().unwrap().controller.targets[&peer];
        assert_eq!(target.next_session_attempt, 7000);
        assert!((7000..=7750).contains(&target.next_path_attempt));
    }

    #[test]
    fn pmtu_emsgsize_replaces_a_managed_path_only_after_ready() {
        use crate::mtu_tests::{large_packet, limit_ipv6};

        let mut lab = Lab::dual(2);
        lab.pump(0, 4975);
        let peer = lab.nodes[1].id();
        let source = lab.nodes[0].id();
        for (index, neighbor) in [(0, peer), (1, source)] {
            let node = &mut lab.nodes[index];
            let transports: Vec<_> = node
                .ready_transports(neighbor, 4975)
                .map(|(endpoint, _)| endpoint)
                .collect();
            assert_eq!(transports.len(), 2);
            let profiles = &mut node.neighbors.get_mut(&neighbor).unwrap().mtus;
            for endpoint in transports {
                profiles.insert(endpoint, 1500);
            }
        }
        lab.nodes[0].begin_session(peer, WALL + 5, 5000).unwrap();
        lab.pump(5025, 5500);
        let hops = vec![source, peer];
        let old = lab.nodes[0]
            .install_with_budget(hops.clone(), LEASE, 1452, WALL + 5, 5500)
            .unwrap();
        lab.pump(5525, 5750);

        let node = &mut lab.nodes[0];
        let epoch = node.session_epoch(peer).unwrap();
        node.connect_mesh(peer).unwrap();
        let target = node
            .enrollment
            .as_mut()
            .unwrap()
            .controller
            .targets
            .get_mut(&peer)
            .unwrap();
        target.paths.push(Managed {
            id: old,
            hops,
            epoch,
            cost: 1,
            family: Some(true),
        });
        // Drive reconciliation in isolation from unrelated automatic path discovery.
        target.next_path_attempt = u64::MAX;
        let quiet = node.signer.remaining();
        node.controller_tick(WALL + 6, 6000).unwrap();
        assert_eq!(
            node.signer.remaining(),
            quiet,
            "unchanged MTU creates no control traffic"
        );
        assert_eq!(node.mesh_paths(peer, 6000), [old]);

        let socket = node.path_transport(old, true, 6001).unwrap().socket;
        limit_ipv6(&node.sockets[socket], 1280);
        let mut packet = large_packet();
        packet[8..24].copy_from_slice(&"fd00::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
        packet[24..40].copy_from_slice(&"fd00::2".parse::<std::net::Ipv6Addr>().unwrap().octets());
        assert!(
            matches!(node.send_mesh(peer, flow(), &packet, 8, 6001), Err(Error::Io(error)) if error.raw_os_error() == Some(libc::EMSGSIZE))
        );
        assert_eq!(
            node.send_mesh(peer, flow(), &packet, 8, 6002).unwrap().path,
            old
        );

        node.controller_tick(WALL + 6, 6200).unwrap();
        let target = &node.enrollment.as_ref().unwrap().controller.targets[&peer];
        let (_, replacing) = target.mtu_replacement.as_ref().unwrap();
        let replacement = replacing.id;
        assert_ne!(replacement, old);
        assert_eq!(node.paths.phase(replacement), Some(Phase::Pending));
        assert_eq!(
            node.send_mesh(peer, flow(), &packet, 8, 6201).unwrap().path,
            old
        );
        lab.pump(6225, 6400);

        let node = &mut lab.nodes[0];
        assert_eq!(node.mesh_paths(peer, 6400), [replacement]);
        assert_eq!(node.paths.phase(old), Some(Phase::Draining));
        let route = node.paths.route(replacement, 6).unwrap();
        assert_eq!(usize::from(route.frame_budget), bee_wire::DATA_FRAME_MIN);
        assert_eq!(route.epoch, epoch);
        assert_eq!(
            node.send_mesh(peer, flow(), &packet, 8, 6401).unwrap().path,
            replacement
        );
        let quiet = node.signer.remaining();
        node.controller_tick(WALL + 6, 6600).unwrap();
        assert_eq!(
            node.signer.remaining(),
            quiet,
            "settled MTU creates no new path proposal"
        );
        lab.pump(6625, 6625);
        for _ in 0..3 {
            assert_eq!(lab.nodes[1].receive_ip().unwrap().packet, packet);
        }
    }

    #[test]
    fn flow_balance_builds_two_real_families_and_keeps_tcp_bindings_sticky() {
        let mut lab = Lab::dual(2);
        for node in &mut lab.nodes {
            node.set_path_mode(ScheduleMode::FlowBalance).unwrap();
        }
        let peer = lab.nodes[1].id();
        let source = lab.nodes[0].id();
        lab.nodes[0].connect_mesh(peer).unwrap();
        lab.nodes[1].connect_mesh(source).unwrap();
        lab.pump(0, 5000);
        let views = lab.nodes[0].mesh_path_views(5000);
        assert_eq!(views.len(), 2, "views={views:?}");
        assert_ne!(views[0].kind, views[1].kind);
        assert_eq!(views[0].epoch, views[1].epoch);
        let mut selected = BTreeMap::new();
        let mut counts = BTreeMap::new();
        for index in 0..16 {
            let now = 5000 + index * 25;
            let (flow, packet) = tcp_business(40_000 + index as u16);
            let choice = lab.nodes[0].send_mesh(peer, flow, &packet, 8, now).unwrap();
            selected.insert(flow, choice.path);
            *counts.entry(choice.path).or_insert(0) += 1;
            lab.pump(now, now);
            let received = lab.nodes[1].receive_ip().unwrap();
            assert_eq!(received.packet, packet);
            assert_eq!(received.epoch, views[0].epoch);
            assert!(lab.nodes[1].receive_ip().is_none());
        }
        assert_eq!(counts.values().copied().collect::<Vec<_>>(), vec![8, 8]);
        lab.nodes[0]
            .record_path_probe(views[0].path, Some(900_000), 5400)
            .unwrap();
        lab.nodes[0]
            .record_path_probe(views[1].path, Some(1), 5400)
            .unwrap();
        lab.pump(5400, 5600);
        for index in 0..16 {
            let now = 5600 + index * 25;
            let (flow, packet) = tcp_business(40_000 + index as u16);
            let choice = lab.nodes[0].send_mesh(peer, flow, &packet, 8, now).unwrap();
            assert_eq!(choice.path, selected[&flow]);
            lab.pump(now, now);
            assert_eq!(lab.nodes[1].receive_ip().unwrap().packet, packet);
        }
        assert_eq!(lab.nodes[0].session_count(), 1);
        assert_eq!(lab.nodes[0].mesh_controller_resources().unwrap().flows, 16);
        let node = &mut lab.nodes[0];
        let bindings = node.mesh_flow_bindings();
        node.set_path_mode(ScheduleMode::Failover).unwrap();
        let (flow, _) = tcp_business(50_000);
        node.configure_aggregate(AggregateConfig {
            flow,
            capacity_bps: [1_000_000; 2],
            latency_us: [0; 2],
        })
        .unwrap();
        node.set_path_mode(ScheduleMode::Aggregate).unwrap();
        assert_eq!(node.mesh_flow_bindings(), bindings);
        assert_eq!(node.mesh_path_views(6_000).len(), 2);
    }

    #[test]
    fn flow_balance_reserves_the_other_family_slot_in_a_single_family_graph() {
        let mut lab = Lab::new(3);
        lab.nodes[0]
            .set_path_mode(ScheduleMode::FlowBalance)
            .unwrap();
        let peer = lab.nodes[2].id();
        lab.nodes[0].connect_mesh(peer).unwrap();
        lab.pump(0, 5000);
        let views = lab.nodes[0].mesh_path_views(5000);
        assert_eq!(views.len(), 1);
        assert_eq!(views[0].kind, bee_core::transport::TransportKind::Udp4);
    }

    #[test]
    fn control_backpressure_and_one_failed_tuple_do_not_retire_the_other_family() {
        let mut lab = Lab::dual(2);
        lab.nodes[0]
            .set_path_mode(ScheduleMode::FlowBalance)
            .unwrap();
        let peer = lab.nodes[1].id();
        lab.nodes[0].connect_mesh(peer).unwrap();
        lab.pump(0, 5000);
        let (flow, packet) = tcp_business(50_000);
        let selected = lab.nodes[0]
            .send_mesh(peer, flow, &packet, 8, 5000)
            .unwrap();
        lab.pump(5000, 5000);
        assert_eq!(lab.nodes[1].receive_ip().unwrap().packet, packet);
        let bindings = lab.nodes[0].mesh_flow_bindings();
        let output = std::mem::replace(&mut lab.nodes[0].output, crate::Bucket::new(0, 0));
        lab.nodes[0]
            .send_mesh(peer, flow, &packet, 8, 5000)
            .unwrap();
        lab.pump(5000, 5000);
        assert_eq!(lab.nodes[1].receive_ip().unwrap().packet, packet);
        assert_eq!(lab.nodes[0].mesh_flow_bindings(), bindings);
        assert_eq!(
            lab.nodes[0]
                .mesh_controller_resources()
                .unwrap()
                .ready_paths,
            2
        );
        lab.nodes[0].output = output;
        assert!(lab.nodes[0].send_mesh(peer, flow, &[], 8, 5000).is_err());
        assert_eq!(lab.nodes[0].mesh_flow_bindings(), bindings);
        let ipv6 = selected.kind == bee_core::transport::TransportKind::Udp6;
        let address = lab.nodes[0].endpoint(peer, 5000, Some(ipv6)).unwrap();
        let endpoint = lab.nodes[0].udp_endpoint(peer, address).unwrap();
        lab.nodes[0].withdraw_endpoint(peer, endpoint, 5000);
        let (new_flow, new_packet) = tcp_business(50_001);
        let moved = lab.nodes[0]
            .send_mesh(peer, new_flow, &new_packet, 8, 5000)
            .unwrap();
        assert_ne!(moved.kind, selected.kind);
        assert_eq!(moved.epoch, selected.epoch);
        lab.nodes[1].poll(WALL + 5, 5000).unwrap();
        assert_eq!(lab.nodes[1].receive_ip().unwrap().packet, new_packet);
        assert!(lab.nodes[1].receive_ip().is_none());
        assert_eq!(lab.nodes[0].session_count(), 1);
    }

    #[test]
    fn native_disconnect_releases_two_managed_paths_without_losing_outer_context() {
        let mut lab = Lab::new(2);
        let peer = lab.nodes[1].id();
        let public = lab.nodes[1].identity.public();
        lab.nodes[0].connect_mesh(peer).unwrap();
        lab.pump(0, 5000);
        let node = &mut lab.nodes[0];
        let first = node.enrollment.as_ref().unwrap().controller.targets[&peer].paths[0].id;
        let second = node
            .install(vec![node.id(), peer], LEASE, WALL + 5, 5000)
            .unwrap();
        assert_ne!(first, second);
        assert!(node.source_paths.contains(&first) && node.source_paths.contains(&second));
        let target = node
            .enrollment
            .as_mut()
            .unwrap()
            .controller
            .targets
            .get_mut(&peer)
            .unwrap();
        let original = &target.paths[0];
        target.paths.push(Managed {
            id: second,
            hops: original.hops.clone(),
            epoch: original.epoch,
            cost: original.cost,
            family: original.family,
        });
        assert_eq!(target.paths.len(), 2);
        let bound = node.addresses().unwrap()[0];
        let sent = (node.stats.udp_sent_frames, node.stats.tcp_sent_frames);
        crate::permit::tests::with_synthetic_native(node, &[public], |node| {
            // The public entry owns both paths; the first release rejects the local FD.
            assert!(node.disconnect_mesh(peer, WALL + 5, 5000).is_err());
        });
        crate::permit::tests::assert_closed(node, bound, sent);
    }

    #[test]
    fn native_reconcile_failure_does_not_reinsert_the_removed_target() {
        let mut lab = Lab::new(3);
        lab.pump(0, 1500);
        let peers = [lab.nodes[1].id(), lab.nodes[2].id()];
        let publics = [
            lab.nodes[1].identity.public(),
            lab.nodes[2].identity.public(),
        ];
        let node = &mut lab.nodes[0];
        for peer in peers {
            node.connect_mesh(peer).unwrap();
        }
        assert_eq!(node.mesh_controller_resources().unwrap().targets, 2);
        let bound = node.addresses().unwrap()[0];
        let sent = (node.stats.udp_sent_frames, node.stats.tcp_sent_frames);
        crate::permit::tests::with_synthetic_native(node, &publics, |node| {
            let remaining = node.signer.remaining();
            let pending: std::collections::BTreeSet<_> = node.pending.keys().copied().collect();
            let result = node.native_operation(|node| {
                let result = node.controller_tick(WALL + 2, 2000);
                assert!(result.is_err());
                let state = &node
                    .enrollment
                    .as_ref()
                    .expect("deferred metadata")
                    .controller;
                assert_eq!(
                    state.targets.len(),
                    1,
                    "failed local intent must not be reinserted"
                );
                assert_eq!(node.signer.remaining(), remaining - 1);
                assert_eq!(
                    node.pending
                        .keys()
                        .copied()
                        .collect::<std::collections::BTreeSet<_>>(),
                    pending
                );
                result
            });
            assert!(result.is_err());
        });
        crate::permit::tests::assert_closed(node, bound, sent);
    }

    #[test]
    fn native_send_mesh_failure_unwinds_after_selection_without_resurrecting_targets() {
        let mut lab = Lab::new(2);
        let peer = lab.nodes[1].id();
        let public = lab.nodes[1].identity.public();
        lab.nodes[0].connect_mesh(peer).unwrap();
        lab.pump(0, 5000);
        let node = &mut lab.nodes[0];
        let selected = node.send_mesh(peer, flow(), &packet(), 8, 5000).unwrap();
        let route = node.paths.route(selected.path, 5).unwrap();
        let epoch = route.epoch;
        let label = route.label;
        assert!(node.mesh_controller_resources().unwrap().ready_paths > 0);
        let bound = node.addresses().unwrap()[0];
        let sent = (node.stats.udp_sent_frames, node.stats.tcp_sent_frames);
        let data = node.stats.sent_data;
        crate::permit::tests::with_synthetic_native(node, &[public], |node| {
            let result = node.native_operation(|node| {
                let result = node.send_mesh(peer, flow(), &packet(), 8, 5000);
                assert!(result.is_err());
                assert!(node.enrollment.is_some(), "nested send must defer cleanup");
                assert!(node.sockets.is_empty());
                assert_eq!(node.stats.sent_data, data);
                // One positive send and one rejected send consumed counters; no hidden retry.
                let probe = node.sessions[&(peer, epoch)]
                    .encrypt(&packet(), label, 8, 5)
                    .unwrap();
                assert_eq!(bee_wire::DataHeader::decode(&probe).unwrap().counter, 2);
                result
            });
            assert!(result.is_err());
        });
        crate::permit::tests::assert_closed(node, bound, sent);
    }

    #[test]
    fn application_demand_drives_real_noise_and_primary_standby_install_without_route_injection() {
        let mut lab = Lab::with_relay_data(3, false);
        let a = lab.nodes[1].id();
        let b = lab.nodes[2].id();
        let r = lab.nodes[0].id();
        lab.nodes[1].connect_mesh(b).unwrap();
        lab.nodes[2].connect_mesh(a).unwrap();
        lab.pump(0, 10_000);
        for (index, peer) in [(1, b), (2, a)] {
            let n = &lab.nodes[index];
            let paths = n.mesh_paths(peer, 10_000);
            assert_eq!(
                paths.len(),
                2,
                "controller={:?} stats={:?}",
                n.mesh_controller_resources(),
                n.stats
            );
            let views: Vec<_> = paths
                .iter()
                .map(|id| n.path_transport(*id, false, 10_000).unwrap())
                .collect();
            assert!(views.iter().any(|v| v.next_hop == peer));
            assert!(views.iter().any(|v| v.next_hop == r));
            assert_eq!(views[0].epoch, views[1].epoch);
        }
        assert_eq!(
            lab.nodes[0].session_count(),
            0,
            "relay has no E2E business keys"
        );
        let packet = Lab::ipv4(1, 2, &[0; 4]);
        let selected = lab.nodes[1]
            .send_mesh(b, flow(), &packet, 8, 10_000)
            .unwrap();
        assert_eq!(
            selected.next_hop, b,
            "policy priority prefers the direct route"
        );
        lab.pump(10_025, 10_200);
        let got = lab.nodes[2].receive_ip().unwrap();
        assert_eq!(got.packet, packet);
        let epoch = got.epoch;
        let source_epoch = lab.nodes[1].session_epoch(b).unwrap();
        assert_eq!(epoch, source_epoch);
        // A local direct-link loss must not revoke the target identity or the relayed standby.
        lab.nodes[1].mark_down(b, WALL + 10, 10_200);
        let standby = lab.nodes[1]
            .send_mesh(b, flow(), &packet, 8, 10_200)
            .unwrap();
        assert_eq!(standby.next_hop, r);
        lab.pump(10_225, 10_400);
        assert_eq!(lab.nodes[2].receive_ip().unwrap().epoch, epoch);
        assert_eq!(lab.nodes[1].session_epoch(b), Some(source_epoch));
        assert!(lab.nodes[0].stats.forwarded > 0);
    }
    fn counter(node: &Node, which: Counter, now: u64) -> u64 {
        node.statistics_registry()
            .snapshot(WALL + now / 1000, now)
            .counters[which as usize]
    }
    #[test]
    fn a_completed_single_hop_path_counts_one_direct_success() {
        let mut lab = Lab::new(2);
        let peer = lab.nodes[1].id();
        lab.nodes[0].connect_mesh(peer).unwrap();
        lab.pump(0, 5000);
        assert_eq!(lab.nodes[0].mesh_paths(peer, 5000).len(), 1);
        assert_eq!(counter(&lab.nodes[0], Counter::DirectSuccess, 5000), 1);
        // Holding the far end of a direct path is not this node's own establishment.
        assert_eq!(counter(&lab.nodes[1], Counter::DirectSuccess, 5000), 0);
    }
    #[test]
    fn a_dead_direct_path_counts_one_relay_fallback_and_one_switch() {
        let mut lab = Lab::with_relay_data(3, false);
        let a = lab.nodes[1].id();
        let b = lab.nodes[2].id();
        let r = lab.nodes[0].id();
        lab.nodes[1].connect_mesh(b).unwrap();
        lab.nodes[2].connect_mesh(a).unwrap();
        lab.pump(0, 10_000);
        // The relayed standby completed too, but only the single-hop path is a direct success.
        assert_eq!(counter(&lab.nodes[1], Counter::DirectSuccess, 10_000), 1);
        let packet = Lab::ipv4(1, 2, &[0; 4]);
        let selected = lab.nodes[1]
            .send_mesh(b, flow(), &packet, 8, 10_000)
            .unwrap();
        assert_eq!(selected.next_hop, b);
        assert_eq!(counter(&lab.nodes[1], Counter::PathSwitches, 10_000), 0);
        assert_eq!(counter(&lab.nodes[1], Counter::RelayFallback, 10_000), 0);
        lab.pump(10_025, 10_200);
        lab.nodes[1].mark_down(b, WALL + 10, 10_200);
        let standby = lab.nodes[1]
            .send_mesh(b, flow(), &packet, 8, 10_200)
            .unwrap();
        assert_eq!(standby.next_hop, r);
        assert_eq!(counter(&lab.nodes[1], Counter::PathSwitches, 10_200), 1);
        assert_eq!(counter(&lab.nodes[1], Counter::RelayFallback, 10_200), 1);
        lab.pump(10_225, 10_400);
        let again = lab.nodes[1]
            .send_mesh(b, flow(), &packet, 8, 10_400)
            .unwrap();
        assert_eq!(again.next_hop, r);
        // Staying on the relayed path is not a second switch and not a second fallback.
        assert_eq!(counter(&lab.nodes[1], Counter::PathSwitches, 10_400), 1);
        assert_eq!(counter(&lab.nodes[1], Counter::RelayFallback, 10_400), 1);
    }
    #[test]
    fn a_failed_direct_upgrade_keeps_both_ready_relay_paths() {
        let mut lab = Lab::new(4);
        lab.pump(0, 5000);
        let a = lab.nodes[1].id();
        let b = lab.nodes[2].id();
        lab.nodes[1].begin_session(b, WALL + 5, 5000).unwrap();
        lab.pump(5025, 5500);
        let mut fallback = Vec::new();
        for relay in [0, 3] {
            let hops = vec![a, lab.nodes[relay].id(), b];
            let id = lab.nodes[1]
                .install(hops.clone(), 60, WALL + 5, 5500)
                .unwrap();
            fallback.push((id, hops));
        }
        let now = 6000;
        let wall = WALL + now / 1000;
        lab.pump(5525, now);
        let node = &mut lab.nodes[1];
        for (id, _) in &fallback {
            node.path_transport(*id, false, now).unwrap();
        }
        let graph = node.mesh_topology(wall, now).unwrap();
        let edges = graph.links.iter().map(|l| (l.a, l.b)).collect();
        let epoch = node.session_epoch(b).unwrap();
        let mut target = Target {
            paths: fallback
                .iter()
                .map(|(id, hops)| Managed {
                    id: *id,
                    hops: hops.clone(),
                    epoch,
                    cost: 2,
                    family: None,
                })
                .collect(),
            mtu_replacement: None,
            next_mtu_attempt: 0,
            next_session_attempt: 0,
            next_path_attempt: 0,
            rekey_from: None,
            last_used: BTreeMap::new(),
        };
        let result = crate::install_fault::with(
            crate::install_fault::Stage::PathRandom,
            |_, _| Err(Error::Invalid("TEST_DIRECT_INSTALL_FAILED")),
            || node.reconcile(b, &mut target, &graph, &edges, wall, now),
        );
        assert!(matches!(
            result,
            Err(Error::Invalid("TEST_DIRECT_INSTALL_FAILED"))
        ));
        assert_eq!(target.paths.len(), 2);
        for (id, _) in &fallback {
            node.path_transport(*id, false, now).unwrap();
        }
    }

    fn install_lab(reverse: bool) -> (Lab, NodeId) {
        let mut lab = Lab::new(2);
        let peer = lab.nodes[1].id();
        let source = lab.nodes[0].id();
        lab.nodes[0].connect_mesh(peer).unwrap();
        if reverse {
            lab.nodes[1].connect_mesh(source).unwrap();
        }
        lab.pump(0, 5000);
        (lab, peer)
    }

    fn tcp_install_lab() -> (Lab, NodeId, std::net::SocketAddr) {
        let mut lab = Lab::new(2);
        lab.pump(0, 1000);
        let own = lab.nodes[0].id();
        let peer = lab.nodes[1].id();
        let own_address = lab.nodes[0].addresses().unwrap()[0];
        let peer_address = lab.nodes[1].addresses().unwrap()[0];
        let (left, right) = crate::stream::lab_pair(1000).unwrap();
        lab.nodes[0]
            .attach_tcp(peer, 0, peer_address, left, WALL + 1, 1000)
            .unwrap();
        lab.nodes[1]
            .attach_tcp(own, 0, own_address, right, WALL + 1, 1000)
            .unwrap();
        lab.nodes[0].begin_neighbor(peer, WALL + 1, 1000).unwrap();
        lab.pump(1000, 2000);
        assert_eq!(
            lab.nodes[0].neighbor_epoch(peer),
            lab.nodes[1].neighbor_epoch(own)
        );
        assert!(lab.nodes[0].neighbor_epoch(peer).is_some());
        lab.nodes[0].connect_mesh(peer).unwrap();
        lab.pump(2025, 5000);
        assert!(lab.nodes[0].stats.tcp_sent_frames > 0);
        (lab, peer, peer_address)
    }

    fn fill_pending(node: &mut Node, peer: NodeId) {
        use bee_core::control::Payload;
        // Queue real signed controls without wire I/O or changing the limit.
        for index in node.pending.len()..node.limits.pending {
            let mut id = [0; 16];
            id[..8].copy_from_slice(&(index as u64 + 1).to_be_bytes());
            node.sign_packet(
                peer,
                peer,
                &Payload::Probe {
                    id,
                    path: [0; 16],
                    challenge: [0x31; 16],
                    candidate: 0,
                },
                WALL + 5,
                5000,
                None,
            )
            .unwrap();
        }
        assert_eq!(node.pending.len(), node.limits.pending);
    }

    fn fill_tcp_carrier(node: &mut Node, peer: NodeId, address: std::net::SocketAddr) {
        use bee_core::control::Payload;
        let packet = node
            .sign_packet(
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
        assert_eq!((packet.socket, packet.address), (0, address));
        let carrier = &mut node.tcp.get_mut(&(0, address)).unwrap().carrier;
        // Preserve existing entries; one real no-ACK control fills the original bounded carrier.
        for _ in carrier.queued_frames()..crate::stream::MAX_QUEUE {
            carrier.enqueue(&packet.bytes).unwrap();
        }
        assert_eq!(carrier.queued_frames(), crate::stream::MAX_QUEUE);
    }

    fn exhaust_install_output(node: &mut Node) {
        assert!(node.output.take(0, 5000));
        let tokens = node.output.tokens;
        assert!(node.output.take(tokens as usize, 5000));
        assert_eq!(node.output.tokens, 0);
    }

    #[derive(Clone, Copy, Debug)]
    enum InstallAdmission {
        Pending,
        Output,
        TcpCarrier,
    }

    #[test]
    fn install_admission_failures_do_not_allocate_sign_or_send() {
        use InstallAdmission::*;
        for stage in [Pending, Output, TcpCarrier] {
            let (mut lab, peer, tcp_address) = if matches!(stage, TcpCarrier) {
                let (lab, peer, address) = tcp_install_lab();
                (lab, peer, Some(address))
            } else {
                let (lab, peer) = install_lab(false);
                (lab, peer, None)
            };
            let node = &mut lab.nodes[0];
            let source = node.id();
            let epoch = node.session_epoch(peer).expect("real end-to-end session");
            assert!(!node.mesh_paths(peer, 5000).is_empty(), "{stage:?}");
            let prior_pending: BTreeSet<_> = node.pending.keys().copied().collect();
            match stage {
                Pending => fill_pending(node, peer),
                Output => exhaust_install_output(node),
                TcpCarrier => fill_tcp_carrier(node, peer, tcp_address.unwrap()),
            }
            let before = node.resources();
            assert_eq!(before.paths, 1, "{stage:?}");
            assert!(before.paths < node.limits.paths, "{stage:?}");
            let source_paths = node.source_paths.clone();
            let pending: BTreeSet<_> = node.pending.keys().copied().collect();
            let remaining = node.signer.remaining();
            let sent = (node.stats.udp_sent_frames, node.stats.tcp_sent_frames);
            if matches!(stage, Pending) {
                node.trust.members.get_mut(&source).unwrap().data = false;
                let denied = node.install(vec![source, peer], 60, WALL + 5, 5000);
                assert!(
                    matches!(denied, Err(Error::Invalid("DATA_DENIED"))),
                    "{stage:?} authorization before admission: {denied:?}"
                );
                node.trust.members.get_mut(&source).unwrap().data = true;
            }
            let result = node.install(vec![source, peer], 60, WALL + 5, 5000);
            let expected = match stage {
                Pending => matches!(result, Err(Error::Invalid("PENDING_RESOURCE_LIMITED"))),
                Output => matches!(result, Err(Error::Invalid("OUTPUT_RESOURCE_LIMITED"))),
                TcpCarrier => {
                    matches!(&result, Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::WouldBlock && error.to_string() == "STREAM_BACKPRESSURE")
                }
            };
            assert!(expected, "{stage:?} admission: {result:?}");
            let after = node.resources();
            assert_eq!(
                after.paths, before.paths,
                "{stage:?}: leaked an Installer entry"
            );
            assert_eq!(after.labels, before.labels, "{stage:?}");
            assert_eq!(node.source_paths, source_paths, "{stage:?}");
            assert_eq!(
                node.pending.keys().copied().collect::<BTreeSet<_>>(),
                pending,
                "{stage:?}"
            );
            assert_eq!(node.signer.remaining(), remaining, "{stage:?}");
            assert_eq!(
                (node.stats.udp_sent_frames, node.stats.tcp_sent_frames),
                sent,
                "{stage:?}"
            );
            assert_eq!(
                after.tcp_queued_frames, before.tcp_queued_frames,
                "{stage:?}"
            );
            assert_eq!(node.session_epoch(peer), Some(epoch), "{stage:?}");

            let (now, pump_start, pump_end) = match stage {
                Pending => {
                    assert_eq!(node.pending.len(), node.limits.pending);
                    node.pending.retain(|id, _| prior_pending.contains(id));
                    (5000, 5025, 6000)
                }
                Output => {
                    // Refill through the original clock without changing capacity or rate.
                    assert!(node.output.take(0, 6000));
                    assert!(node.output.tokens > 0);
                    (6000, 6000, 7000)
                }
                TcpCarrier => {
                    lab.pump(5025, 6000);
                    assert_eq!(lab.nodes[0].resources().tcp_queued_frames, 0);
                    (6000, 6025, 7000)
                }
            };
            let fresh = lab.nodes[0]
                .install(vec![source, peer], 60, WALL + now / 1000, now)
                .unwrap_or_else(|error| panic!("{stage:?} fresh install: {error}"));
            lab.pump(pump_start, pump_end);
            assert!(
                lab.nodes[0].is_active(fresh, pump_end),
                "{stage:?} fresh install not active"
            );
            assert_eq!(lab.nodes[0].session_epoch(peer), Some(epoch), "{stage:?}");
        }
    }

    fn pending_controls(node: &Node) -> BTreeMap<PathId, Vec<u8>> {
        node.pending
            .iter()
            .map(|(id, p)| (*id, p.packet.bytes.clone()))
            .collect()
    }

    fn new_install_controls<'a>(
        node: &'a Node,
        before: &'a BTreeMap<PathId, Vec<u8>>,
        stage: &'a str,
    ) -> impl Iterator<Item = bee_core::control::Payload> + 'a {
        node.pending
            .iter()
            .filter(|(id, _)| !before.contains_key(*id))
            .map(move |(id, pending)| {
                let envelope = bee_core::control::Envelope::decode(
                    &pending.packet.bytes,
                    &node.trust,
                    WALL + 5,
                )
                .unwrap_or_else(|error| panic!("{stage}: invalid signed pending control: {error}"));
                assert_eq!(envelope.id, *id, "{stage}: pending control ID");
                envelope.payload
            })
    }

    struct InstallBaseline {
        peer: NodeId,
        epoch: EpochId,
        managed: Vec<PathId>,
        sources: BTreeSet<PathId>,
    }

    impl InstallBaseline {
        fn capture(node: &Node, peer: NodeId, stage: &str) -> Self {
            let managed = node.mesh_paths(peer, 5000);
            assert_eq!(managed.len(), 1, "{stage}: existing managed path");
            Self {
                peer,
                epoch: node
                    .session_epoch(peer)
                    .unwrap_or_else(|| panic!("{stage}: real end-to-end Noise session")),
                managed,
                sources: node.source_paths.clone(),
            }
        }

        fn assert_after_retries(&self, lab: &mut Lab, reverse_paths: usize, stage: &str) {
            // Run normal retries before making a fresh install; none may resurrect the failure.
            lab.pump(5025, 9000);
            let node = &lab.nodes[0];
            assert_eq!(
                node.paths.active_count(),
                self.managed.len() + reverse_paths,
                "{stage}: active paths after retries"
            );
            assert_eq!(node.mesh_paths(self.peer, 9000), self.managed, "{stage}");
            assert_eq!(node.source_paths, self.sources, "{stage}");
            assert_eq!(node.session_epoch(self.peer), Some(self.epoch), "{stage}");
        }

        fn assert_fresh_install(&self, lab: &mut Lab, stage: &str) {
            let node = &mut lab.nodes[0];
            let fresh = node
                .install(vec![node.id(), self.peer], 60, WALL + 9, 9000)
                .unwrap_or_else(|error| panic!("{stage}: fresh install: {error}"));
            lab.pump(9025, 10000);
            assert!(
                lab.nodes[0].is_active(fresh, 10000),
                "{stage}: fresh path not ACTIVE"
            );
        }
    }

    #[test]
    fn an_output_rejected_install_cannot_retransmit_into_an_unregistered_active_path() {
        use bee_core::control::Payload;
        let (mut lab, peer) = install_lab(false);
        let node = &mut lab.nodes[0];
        let epoch = node.session_epoch(peer).expect("real end-to-end session");
        assert!(!node.mesh_paths(peer, 5000).is_empty());
        let paths = node.resources().paths;
        assert_eq!(paths, 1);
        assert!(paths < node.limits.paths);
        let source_paths = node.source_paths.clone();
        let pending = pending_controls(node);
        exhaust_install_output(node);
        // This known byte-budget refusal is not a path-count limit or generic I/O rollback.
        let result = node.install(vec![node.id(), peer], 60, WALL + 5, 5000);
        assert!(matches!(
            result,
            Err(Error::Invalid("OUTPUT_RESOURCE_LIMITED"))
        ));
        let requests: BTreeSet<_> = new_install_controls(node, &pending, "output admission")
            .filter_map(|payload| match payload {
                Payload::Request(request) => Some(request.path),
                _ => None,
            })
            .collect();
        assert!(requests.len() <= 1);
        // Deliberately do not stop at the immediate allocation assertion: let normal retries run.
        // A pre-sign admission fix leaves no new Request; no synthetic packet is sent here.
        lab.pump(5025, 7000);
        let node = &lab.nodes[0];
        let managed = node.mesh_paths(peer, 7000);
        let unregistered_active = requests
            .iter()
            .filter(|path| {
                node.is_active(**path, 7000)
                    && !node.source_paths.contains(*path)
                    && !managed.contains(*path)
            })
            .count();
        assert_eq!(
            unregistered_active, 0,
            "a rejected install became an unregistered Active path"
        );
        assert_eq!(node.resources().paths, paths);
        assert!(node.source_paths == source_paths);
        assert_eq!(node.session_epoch(peer), Some(epoch));
        // This fresh fixture does not identify the cause of either historical NAT failure.
    }

    #[test]
    fn a_signed_install_failure_cannot_retry_into_an_unregistered_active_path() {
        use bee_core::control::Payload;
        let (mut lab, peer) = install_lab(false);
        let node = &mut lab.nodes[0];
        let stage = "UDP send after signing";
        let baseline = InstallBaseline::capture(node, peer, stage);
        let pending = pending_controls(node);
        let remaining = node.signer.remaining();
        // Shut down only this fixture's owned UDP write side: real kernel send fails after
        // signing, while local_addr, adjacency and budget preflight remain valid.
        use std::os::fd::AsRawFd;
        let address = node.sockets[0].local_addr().unwrap();
        node.sockets[0]
            .connect(
                node.neighbors[&peer]
                    .configured
                    .iter()
                    .next()
                    .copied()
                    .unwrap(),
            )
            .unwrap();
        // SAFETY: the socket remains owned and open for this call.
        assert_eq!(
            unsafe { libc::shutdown(node.sockets[0].as_raw_fd(), libc::SHUT_WR) },
            0
        );
        let result = node.install(vec![node.id(), peer], 60, WALL + 5, 5000);
        assert!(
            matches!(&result, Err(Error::Io(error)) if error.raw_os_error() == Some(libc::EPIPE)),
            "{result:?}"
        );
        assert!(node.signer.remaining() < remaining, "REQUEST was signed");
        assert!(
            new_install_controls(node, &pending, stage)
                .all(|payload| !matches!(payload, Payload::Request(_))),
            "{stage}: failed install still has a retryable REQUEST"
        );
        assert_eq!(node.source_paths, baseline.sources);
        assert!(pending.keys().all(|id| node.pending.contains_key(id)));
        // Replace only the failed fixture socket at the same loopback tuple, then run real retries.
        drop(node.sockets.remove(0));
        let socket = std::net::UdpSocket::bind(address).unwrap();
        socket.set_nonblocking(true).unwrap();
        node.sockets.insert(0, crate::runtime::Io::new(socket));
        baseline.assert_after_retries(&mut lab, 0, stage);
        baseline.assert_fresh_install(&mut lab, stage);
    }

    #[test]
    fn random_boundary_failures_cancel_only_the_new_install() {
        use crate::install_fault::{self, Stage};
        use bee_core::control::Payload;
        use std::{cell::RefCell, rc::Rc};

        for stage in [Stage::PathRandom, Stage::RequestRandom] {
            let (mut lab, peer) = install_lab(true);
            let node = &mut lab.nodes[0];
            let source = node.id();
            let name = format!("{stage:?}");
            let baseline = InstallBaseline::capture(node, peer, &name);
            let hop_epoch = node
                .neighbor_epoch(peer)
                .unwrap_or_else(|| panic!("{stage:?}: real NeighborAuth session"));
            let route = node.paths.route(baseline.managed[0], 5).unwrap();
            let paths = node.paths.path_count();
            let labels: Vec<_> = node
                .paths
                .labels
                .bindings()
                .map(|(label, b)| (label, b.path, b.generation, b.state, b.lease_until))
                .collect();
            assert!(
                !labels.is_empty(),
                "real reverse READY path owns an inbound Label"
            );
            let pending = pending_controls(node);
            let controller = node.mesh_controller_resources().unwrap();
            let remaining = node.signer.remaining();
            let captured = Rc::new(RefCell::new(None));
            let observed = captured.clone();
            // Inject the boundary result, not a failure of the actual OS entropy source.
            let result = install_fault::with(
                stage,
                move |node, path| {
                    assert!(
                        observed.borrow().is_none(),
                        "{stage:?}: one-shot checkpoint"
                    );
                    assert_eq!(node.signer.remaining(), remaining);
                    match stage {
                        Stage::PathRandom => {
                            assert!(path.is_none());
                            assert_eq!(node.paths.path_count(), paths);
                        }
                        Stage::RequestRandom => {
                            let path = path.expect("Installer already allocated the real path");
                            assert_eq!(node.paths.phase(path), Some(Phase::Pending), "{stage:?}");
                            assert_eq!(node.paths.path_count(), paths + 1);
                        }
                        Stage::RequestSigned => unreachable!(),
                    }
                    *observed.borrow_mut() = Some(path);
                    Err(Error::Invalid("OS_RANDOM_FAILED"))
                },
                || node.install(vec![source, peer], 60, WALL + 5, 5000),
            );
            assert!(
                matches!(result, Err(Error::Invalid("OS_RANDOM_FAILED"))),
                "{stage:?}: {result:?}"
            );
            let failed = captured
                .borrow()
                .unwrap_or_else(|| panic!("{stage:?}: requested checkpoint not reached"));
            assert_eq!(failed.is_some(), stage == Stage::RequestRandom, "{stage:?}");
            if let Some(path) = failed {
                assert_eq!(node.paths.phase(path), Some(Phase::Draining), "{stage:?}");
                assert!(!node.is_active(path, 5000), "{stage:?}");
            }
            assert_eq!(
                node.paths.path_count(),
                paths + usize::from(failed.is_some()),
                "{stage:?}"
            );
            assert_eq!(node.source_paths, baseline.sources, "{stage:?}");
            assert_eq!(
                node.paths.route(baseline.managed[0], 5).unwrap(),
                route,
                "{stage:?}"
            );
            assert_eq!(
                node.paths
                    .labels
                    .bindings()
                    .map(|(label, b)| (label, b.path, b.generation, b.state, b.lease_until))
                    .collect::<Vec<_>>(),
                labels,
                "{stage:?}"
            );
            for (id, bytes) in &pending {
                assert_eq!(
                    &node.pending[id].packet.bytes, bytes,
                    "{stage:?}: prior pending control {id:?}"
                );
            }
            // Best-effort RELEASE may legitimately consume a sequence; it is never refunded.
            let after = node.signer.remaining();
            assert!(after <= remaining);
            if failed.is_some() {
                assert!(
                    after < remaining,
                    "{stage:?}: the signed cancellation RELEASE must not be refunded"
                );
            }
            for payload in new_install_controls(node, &pending, &name) {
                assert!(
                    matches!(payload, Payload::Release { path, .. } if Some(path) == failed),
                    "{stage:?}: only the failed path's RELEASE may remain retryable: {payload:?}"
                );
            }
            let current = node.mesh_controller_resources().unwrap();
            assert_eq!(
                (
                    current.targets,
                    current.managed_paths,
                    current.ready_paths,
                    current.flows
                ),
                (
                    controller.targets,
                    controller.managed_paths,
                    controller.ready_paths,
                    controller.flows
                )
            );
            assert_eq!(node.session_epoch(peer), Some(baseline.epoch), "{stage:?}");
            assert_eq!(node.neighbor_epoch(peer), Some(hop_epoch), "{stage:?}");
            baseline.assert_after_retries(&mut lab, 1, &name);
            let node = &lab.nodes[0];
            if let Some(path) = failed {
                assert!(!node.is_active(path, 9000), "{stage:?}");
                assert_eq!(node.paths.phase(path), Some(Phase::Draining), "{stage:?}");
            }
            assert!(node.signer.remaining() <= after);
            assert_eq!(node.session_epoch(peer), Some(baseline.epoch), "{stage:?}");
            assert_eq!(node.neighbor_epoch(peer), Some(hop_epoch), "{stage:?}");
            baseline.assert_fresh_install(&mut lab, &name);
            let node = &mut lab.nodes[0];
            assert!(node.is_active(baseline.managed[0], 10000), "{stage:?}");
            assert_eq!(node.session_epoch(peer), Some(baseline.epoch), "{stage:?}");
            if let Some(path) = failed {
                // Remote signed REQUEST replay floors are tested in the Installer.
                // A local unsigned proposal has no issuance time to compare to a floor.
                let reaped = node.paths.reap_retired(WALL + 1445, 1445, &BTreeSet::new());
                assert!(reaped.contains(&path), "{stage:?}");
                assert_eq!(node.paths.phase(path), None, "{stage:?}");
            }
        }
    }

    #[test]
    fn cancelling_an_install_rejects_real_late_offer_and_ready_without_retiring_other_paths() {
        use bee_core::control::{Envelope, Payload};
        for (stage, ready) in [("late OFFER", false), ("late READY", true)] {
            let (mut lab, peer) = install_lab(false);
            let previous = lab.nodes[0].mesh_paths(peer, 5000);
            let source = lab.nodes[0].id();
            let path = lab.nodes[0]
                .install(vec![source, peer], 60, WALL + 5, 5000)
                .unwrap();
            lab.nodes[1].poll(WALL + 5, 5000).unwrap();
            if ready {
                lab.nodes[0].poll(WALL + 5, 5000).unwrap();
                lab.nodes[1].poll(WALL + 5, 5000).unwrap();
            }
            let bytes = lab.nodes[1]
                .responses
                .values()
                .flat_map(|r| &r.output)
                .find_map(|p| {
                    let e = Envelope::decode(&p.bytes, &lab.nodes[0].trust, WALL + 5).unwrap();
                    let wanted = if ready {
                        matches!(e.payload, Payload::Ready { path: id, .. } if id == path)
                    } else {
                        matches!(e.payload, Payload::Offer { path: id, .. } if id == path)
                    };
                    wanted.then(|| p.bytes.clone())
                })
                .unwrap_or_else(|| {
                    panic!("{stage}: real signed response, held before source receipt")
                });
            let node = &mut lab.nodes[0];
            assert_eq!(node.paths.phase(path), Some(Phase::Pending), "{stage}");
            // Exercise the same cancellation primitive on a real in-flight transaction.
            // This is a late-frame component test, not a second OS-error experiment.
            node.abort_failed_install(path, WALL + 5, 5000);
            assert_eq!(node.paths.phase(path), Some(Phase::Draining), "{stage}");
            let envelope = Envelope::decode(&bytes, &node.trust, WALL + 5).unwrap();
            let address = node.neighbors[&peer]
                .configured
                .iter()
                .next()
                .copied()
                .unwrap();
            assert!(
                matches!(
                    node.control(&envelope, peer, address, &bytes, WALL + 5, 5000),
                    Err(Error::Invalid("PATH_DEAD"))
                ),
                "{stage}"
            );
            for old in &previous {
                assert!(node.is_active(*old, 5000), "{stage}");
            }
            assert!(!node.is_active(path, 5000), "{stage}");
            let paths = node.paths.path_count();
            node.abort_failed_install(path, WALL + 5, 5000);
            assert_eq!(node.paths.path_count(), paths, "{stage}");
            assert_eq!(node.paths.phase(path), Some(Phase::Draining), "{stage}");
        }
    }

    #[test]
    fn unknown_intents_are_bounded_and_do_not_grant_membership_or_allocate_paths() {
        let mut lab = Lab::new(1);
        let n = &mut lab.nodes[0];
        for byte in 1..=32 {
            n.connect_mesh([byte; 32]).unwrap();
        }
        assert!(matches!(
            n.connect_mesh([33; 32]),
            Err(Error::Invalid("TARGET_RESOURCE_LIMITED"))
        ));
        for now in [0, 200, 400] {
            n.poll(WALL, now).unwrap();
        }
        assert_eq!(n.member_count(), Some(1));
        assert_eq!(n.resources().paths, 0);
        assert_eq!(n.session_count(), 0);
    }
    #[test]
    fn a_fresh_local_context_rejoins_on_a_new_socket_and_replaces_old_business_epochs() {
        let mut lab = Lab::with_relay_data(3, false);
        let a = lab.nodes[1].id();
        let b = lab.nodes[2].id();
        lab.nodes[1].connect_mesh(b).unwrap();
        lab.pump(0, 5000);
        let epoch = lab.nodes[1].session_epoch(b).unwrap();
        assert!(!lab.nodes[1].mesh_paths(b, 5000).is_empty());
        let old = lab.nodes.pop().unwrap();
        let ticket = old.enrollment.as_ref().unwrap().own.clone();
        let old_boot = old.mesh_topology(WALL + 5, 5000).unwrap().nodes[&b].boot;
        let old_record = old
            .enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .topology
            .records(WALL + 5, 5000)
            .into_iter()
            .find(|r| r.id() == b && matches!(r.body, bee_core::topology::Body::Node { .. }))
            .unwrap();
        let Node {
            identity,
            enrollment,
            management_plane,
            sockets,
            ..
        } = old;
        let management = enrollment.as_ref().unwrap().management_config.clone();
        drop((enrollment, management_plane));
        let mut fresh = Node::bind_member(
            identity,
            crate::enrollment::Config {
                ticket,
                authorities: vec![lab.root.public()],
                sequence_file: lab.dir.join("2"),
                management,
            },
            &["127.0.0.1:0".parse().unwrap()],
            crate::Limits::default(),
            WALL + 5,
            5000,
        )
        .unwrap();
        assert_ne!(
            fresh.addresses().unwrap()[0],
            sockets[0].local_addr().unwrap()
        );
        drop(sockets);
        assert_eq!(fresh.id(), b);
        assert_eq!(fresh.session_count(), 0);
        let rt = lab.nodes[0].enrollment.as_ref().unwrap().own.clone();
        let addr = lab.nodes[0].addresses().unwrap();
        fresh.add_bootstrap(rt, addr, WALL + 5, 5000).unwrap();
        lab.nodes.push(fresh);
        lab.pump(5025, 14_000);
        let graph = lab.nodes[1].mesh_topology(WALL + 14, 14_000).unwrap();
        assert_ne!(
            graph.nodes[&b].boot, old_boot,
            "stats={:?}",
            lab.nodes[0].stats
        );
        assert_ne!(lab.nodes[1].session_epoch(b), Some(epoch));
        assert!(
            !lab.nodes[1].mesh_paths(b, 14_000).is_empty(),
            "source={:?} relay={:?} target={:?}",
            lab.nodes[1].stats,
            lab.nodes[0].stats,
            lab.nodes[2].stats
        );
        let source = lab.nodes[1].business_ip(a, false, WALL + 14).unwrap();
        let destination = lab.nodes[1].business_ip(b, false, WALL + 14).unwrap();
        let (std::net::IpAddr::V4(src), std::net::IpAddr::V4(dst)) = (source, destination) else {
            panic!("IPv4 business addresses required");
        };
        let mut packet = crate::fixture_packet::ipv4(&[1, 2, 3, 4]);
        packet[12..16].copy_from_slice(&src.octets());
        packet[16..20].copy_from_slice(&dst.octets());
        packet[10..12].fill(0);
        let mut sum: u32 = packet[..20]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|word| u16::from_be_bytes(*word) as u32)
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        lab.nodes[1]
            .send_mesh(
                b,
                FlowKey {
                    source,
                    destination,
                    source_port: 0,
                    destination_port: 0,
                    protocol: 253,
                },
                &packet,
                8,
                14_000,
            )
            .unwrap();
        lab.pump(14_025, 14_200);
        let got = lab.nodes[2].receive_ip().unwrap();
        assert_eq!(got.peer, a);
        assert_ne!(got.epoch, epoch);
        let ingress = lab.nodes[0].id();
        assert!(
            lab.nodes[1]
                .receive_autonomy(ingress, &old_record.encode().unwrap(), WALL + 14, 14_200)
                .is_err()
        );
        // A local-context test, not evidence of process restart or physical host recovery.
    }
    #[test]
    fn new_boot_retires_business_keys_even_after_the_old_live_node_record_expired() {
        let mut lab = Lab::new(3);
        let b = lab.nodes[2].id();
        let ingress = lab.nodes[0].id();
        lab.nodes[1].connect_mesh(b).unwrap();
        lab.pump(0, 5000);
        let epoch = lab.nodes[1].session_epoch(b).unwrap();
        let e = lab.nodes[1].enrollment.as_mut().unwrap();
        let mut record = e
            .autonomy
            .topology
            .records(WALL + 5, 5000)
            .into_iter()
            .find(|r| r.id() == b && matches!(r.body, bee_core::topology::Body::Node { .. }))
            .unwrap();
        e.autonomy.topology.expire(WALL + 40, 40_000);
        assert!(e.autonomy.topology.known_boot(&b).is_some());
        if let bee_core::topology::Body::Node { boot, .. } = &mut record.body {
            *boot = [29; 16];
        }
        let new = bee_core::topology::Record::sign(
            record.body,
            &lab.nodes[2].identity,
            [7; 32],
            100_000,
            WALL + 40,
            WALL + 60,
        )
        .unwrap();
        lab.nodes[1]
            .receive_autonomy(ingress, &new.encode().unwrap(), WALL + 40, 40_000)
            .unwrap();
        assert!(!lab.nodes[1].sessions.contains_key(&(b, epoch)));
        assert!(lab.nodes[1].session_epoch(b).is_none());
    }
    #[test]
    fn missing_return_route_never_consumes_the_received_initial_noise_state() {
        let mut lab = Lab::new(3);
        lab.pump(0, 1500);
        let a = lab.nodes[1].id();
        let b = lab.nodes[2].id();
        let relay = lab.nodes[0].id();
        lab.nodes[1].set_route(b, relay).unwrap();
        let hid = lab.nodes[1].begin_session(b, WALL + 1, 1500).unwrap();
        let raw=lab.nodes[1].pending.values().find(|p| {
            let f=bee_wire::envelope::SignedFrame::decode(&p.packet.bytes,1200).unwrap();
            matches!(bee_core::control::Payload::decode(f.header.message_type,f.payload),Ok(bee_core::control::Payload::Signal{id,mode:Mode::EndToEnd,step:1,..}) if id==hid)
        }).unwrap().packet.bytes.clone();
        let envelope =
            bee_core::control::Envelope::decode(&raw, &lab.nodes[2].trust, WALL + 1).unwrap();
        let address = lab.nodes[0].addresses().unwrap()[0];
        lab.nodes[2].routes.remove(&a);
        lab.nodes[2].neighbors.remove(&a);
        let started = lab.nodes[2].stats.noise_started;
        assert!(matches!(
            lab.nodes[2].control(&envelope, relay, address, &raw, WALL + 1, 1500),
            Err(Error::Invalid("NO_CONTROL_ROUTE"))
        ));
        assert!(!lab.nodes[2].handshakes.contains_key(&hid));
        assert_eq!(lab.nodes[2].stats.noise_started, started);
        lab.nodes[2].set_route(a, relay).unwrap();
        assert!(
            lab.nodes[2]
                .control(&envelope, relay, address, &raw, WALL + 1, 1500)
                .is_ok()
        );
    }
    #[test]
    fn unanswered_initial_e2e_request_retries_with_a_new_transcript_after_hop_ack() {
        let mut lab = Lab::new(2);
        lab.pump(0, 1500);
        let peer = lab.nodes[1].id();
        lab.nodes[0].connect_mesh(peer).unwrap();
        lab.nodes[0].controller_tick(WALL + 2, 2000).unwrap();
        let old = *lab.nodes[0]
            .handshakes
            .iter()
            .find(|(_, h)| h.mode == Mode::EndToEnd && h.initiator)
            .unwrap()
            .0;
        // No responder poll: a transport ACK or vanished return route cannot complete Noise.
        lab.nodes[0].controller_tick(WALL + 4, 4200).unwrap();
        assert!(!lab.nodes[0].handshakes.contains_key(&old));
        assert_eq!(
            lab.nodes[0]
                .handshakes
                .values()
                .filter(|h| h.mode == Mode::EndToEnd && h.initiator)
                .count(),
            1
        );
        assert_eq!(lab.nodes[0].session_count(), 0);
    }
    #[test]
    fn an_initial_neighbor_request_lost_before_cookie_is_retransmitted() {
        use bee_core::control::{Payload, UDP_MAX};
        let mut lab = Lab::with_relay_data(2, false);
        lab.pump(0, 1000);
        let relay = lab.nodes[0].id();
        let endpoint = lab.nodes[1].id();
        lab.nodes[0].mark_down(endpoint, WALL + 1, 1000);
        lab.nodes[1].mark_down(relay, WALL + 1, 1000);
        let mut bytes = [0; 4096];
        for node in &mut lab.nodes {
            node.pending.clear();
            node.handshakes.clear();
            while node.sockets[0].recv_from(&mut bytes).is_ok() {}
        }
        let handshake = lab.nodes[1].begin_neighbor(relay, WALL + 1, 1000).unwrap();
        let (size, _) = lab.nodes[0].sockets[0].recv_from(&mut bytes).unwrap();
        let frame = bee_wire::envelope::SignedFrame::decode(&bytes[..size], UDP_MAX).unwrap();
        assert!(
            matches!(Payload::decode(frame.header.message_type, frame.payload).unwrap(),
            Payload::Signal { id, step: 1, cookie, .. } if id == handshake && cookie == [0; 16])
        );
        // Drop only that initial request; the original bounded retry must recover without re-dialing.
        lab.pump(1200, 2500);
        assert!(
            lab.nodes[1].neighbor_epoch(relay).is_some(),
            "the first packet loss stalled NeighborAuth"
        );
        assert_eq!(
            lab.nodes[1].neighbor_epoch(relay),
            lab.nodes[0].neighbor_epoch(endpoint)
        );
    }

    #[test]
    fn neighbor_auth_recovers_when_any_one_handshake_datagram_is_lost() {
        use bee_core::control::{Payload, UDP_MAX};
        for lost in [
            "initial",
            "cookie",
            "cookie_request",
            "signal2",
            "signal3",
            "ready_response",
            "ready_confirmation",
        ] {
            let mut lab = Lab::with_relay_data(2, false);
            lab.pump(0, 1000);
            let relay = lab.nodes[0].id();
            let endpoint = lab.nodes[1].id();
            lab.nodes[0].mark_down(endpoint, WALL + 1, 1000);
            lab.nodes[1].mark_down(relay, WALL + 1, 1000);
            let mut bytes = [0; 4096];
            for node in &mut lab.nodes {
                node.pending.clear();
                node.handshakes.clear();
                while node.sockets[0].recv_from(&mut bytes).is_ok() {}
            }
            lab.nodes[1].begin_neighbor(relay, WALL + 1, 1000).unwrap();
            let mut dropped = false;
            for _ in 0..32 {
                let mut progress = false;
                for (index, node) in lab.nodes[..2].iter_mut().enumerate() {
                    let Ok((size, source)) = node.sockets[0].recv_from(&mut bytes) else {
                        continue;
                    };
                    progress = true;
                    let stage = if bee_wire::classify(&bytes[..size]) == bee_wire::FrameKind::Cookie
                    {
                        "cookie"
                    } else {
                        let frame =
                            bee_wire::envelope::SignedFrame::decode(&bytes[..size], UDP_MAX)
                                .unwrap();
                        match Payload::decode(frame.header.message_type, frame.payload).unwrap() {
                            Payload::Signal {
                                step: 1, cookie, ..
                            } if cookie == [0; 16] => "initial",
                            Payload::Signal { step: 1, .. } => "cookie_request",
                            Payload::Signal { step: 2, .. } => "signal2",
                            Payload::Signal { step: 3, .. } => "signal3",
                            Payload::SessionReady { .. } if index == 1 => "ready_response",
                            Payload::SessionReady { .. } => "ready_confirmation",
                            _ => "other",
                        }
                    };
                    if stage == lost && !dropped {
                        dropped = true;
                        continue;
                    }
                    if let Err(error) = node.datagram_at_from(
                        0,
                        source,
                        &mut bytes[..size],
                        WALL + 1,
                        1000,
                        (true, Some(bee_core::transport::TransportKind::Udp4)),
                    ) {
                        node.record_drop(error);
                    }
                }
                if !progress {
                    break;
                }
            }
            assert!(dropped, "the requested loss stage was not reached: {lost}");
            lab.pump(1200, 3500);
            assert!(
                lab.nodes[1].neighbor_epoch(relay).is_some(),
                "lost {lost}: {:?}",
                lab.nodes[1].stats
            );
            assert_eq!(
                lab.nodes[1].neighbor_epoch(relay),
                lab.nodes[0].neighbor_epoch(endpoint),
                "lost {lost}"
            );
        }
    }

    #[test]
    fn initial_neighbor_retries_require_the_exact_live_unsplit_context() {
        for condition in ["expired", "split", "wrong_socket", "wrong_address"] {
            let mut lab = Lab::with_relay_data(2, false);
            lab.pump(0, 1000);
            let relay = lab.nodes[0].id();
            let endpoint = lab.nodes[1].id();
            lab.nodes[0].mark_down(endpoint, WALL + 1, 1000);
            lab.nodes[1].mark_down(relay, WALL + 1, 1000);
            let mut bytes = [0; 4096];
            for node in &mut lab.nodes {
                node.pending.clear();
                node.handshakes.clear();
                while node.sockets[0].recv_from(&mut bytes).is_ok() {}
            }
            let handshake = lab.nodes[1].begin_neighbor(relay, WALL + 1, 1000).unwrap();
            lab.nodes[0].sockets[0].recv_from(&mut bytes).unwrap();
            let node = &mut lab.nodes[1];
            let context = node.handshakes.get_mut(&handshake).unwrap();
            match condition {
                "expired" => context.expires = 1200,
                "split" => context.expected_epoch = Some([0x71; 16]),
                "wrong_socket" => context.socket = 1,
                "wrong_address" => context.address = Some("127.0.0.1:9".parse().unwrap()),
                _ => unreachable!(),
            }
            let sent = node.stats.udp_sent_frames;
            let retries = node.stats.retries;
            node.maintain(WALL + 1, 1200).unwrap();
            assert_eq!(node.stats.udp_sent_frames, sent, "{condition}");
            assert_eq!(node.stats.retries, retries, "{condition}");
            assert_eq!(
                lab.nodes[0].sockets[0]
                    .recv_from(&mut bytes)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::WouldBlock,
                "{condition}"
            );
        }
    }

    #[test]
    fn authenticated_incoming_neighbor_is_not_blocked_by_an_unproven_outbound_hint() {
        let mut lab = Lab::new(2);
        lab.pump(0, 1000);
        let a = lab.nodes[0].id();
        let b = lab.nodes[1].id();
        let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let bad = dead.local_addr().unwrap();
        lab.nodes[0].mark_down(b, WALL + 1, 1000);
        lab.nodes[1].mark_down(a, WALL + 1, 1000);
        let n = lab.nodes[0].neighbors.get_mut(&b).unwrap();
        n.configured = BTreeSet::from([bad]);
        n.endpoints = BTreeMap::from([(bad, 0)]);
        let outbound = lab.nodes[0]
            .begin_neighbor_at(b, bad, WALL + 1, 1000)
            .unwrap();
        lab.nodes[1].begin_neighbor(a, WALL + 1, 1000).unwrap();
        lab.pump(1025, 2500);
        assert!(
            lab.nodes[0].neighbor_epoch(b).is_some(),
            "a={:?} b={:?}",
            lab.nodes[0].stats,
            lab.nodes[1].stats
        );
        assert!(!lab.nodes[0].handshakes.contains_key(&outbound));
    }
    #[test]
    fn crossed_initial_e2e_handshakes_agree_on_one_epoch_without_rewinding_split_state() {
        let mut lab = Lab::new(2);
        lab.pump(0, 1000);
        let a = lab.nodes[0].id();
        let b = lab.nodes[1].id();
        lab.nodes[0].begin_session(b, WALL + 1, 1000).unwrap();
        lab.nodes[1].begin_session(a, WALL + 1, 1000).unwrap();
        lab.pump(1025, 4000);
        assert!(lab.nodes[0].session_epoch(b).is_some());
        assert_eq!(
            lab.nodes[0].session_epoch(b),
            lab.nodes[1].session_epoch(a),
            "crossed Noise must not leave asymmetric preferred epochs"
        );
        assert_eq!(lab.nodes[0].session_count(), 1);
        assert_eq!(lab.nodes[1].session_count(), 1);
    }

    #[test]
    fn crossed_e2e_initials_never_cancel_a_split_or_responder_context() {
        for split in [false, true] {
            let mut lab = Lab::new(2);
            lab.pump(0, 1000);
            let peer = lab.nodes[1].id();
            let own = lab.nodes[0].id();
            let pending = lab.nodes[0].begin_session(peer, WALL + 1, 1000).unwrap();
            let state = lab.nodes[0].handshakes.get_mut(&pending).unwrap();
            if split {
                state.expected_epoch = Some([7; 16]);
            } else {
                state.initiator = false;
            }
            let handshake = [0x71; 16];
            let mut incoming = bee_core::session::Handshake::new(
                &lab.nodes[1].identity,
                &lab.nodes[1].trust,
                own,
                true,
                handshake,
                WALL + 1,
            )
            .unwrap();
            let envelope = bee_core::control::Envelope {
                id: handshake,
                origin: peer,
                recipient: own,
                sequence: 1,
                issued: WALL + 1,
                expires: WALL + 31,
                hop_limit: 8,
                payload: bee_core::control::Payload::Signal {
                    mode: Mode::EndToEnd,
                    id: handshake,
                    step: 1,
                    cookie: [0; 16],
                    noise: incoming.write().unwrap(),
                    ticket: None,
                },
            };
            assert!(matches!(
                lab.nodes[0].signal(&envelope, WALL + 1, 1000),
                Err(Error::Invalid("E2E_HANDSHAKE_BUSY"))
            ));
            let state = &lab.nodes[0].handshakes[&pending];
            assert_eq!(state.expected_epoch, split.then_some([7; 16]));
            assert_eq!(state.initiator, split);
            assert_eq!(lab.nodes[0].handshakes.len(), 1);
        }
    }

    #[test]
    fn simultaneous_ready_neighbor_rekeys_choose_one_transcript_without_dropping_both() {
        let mut lab = Lab::new(2);
        lab.pump(0, 1000);
        let a = lab.nodes[0].id();
        let b = lab.nodes[1].id();
        let old = lab.nodes[0].neighbor_epoch(b).unwrap();
        lab.nodes[0].begin_neighbor(b, WALL + 1, 1000).unwrap();
        lab.nodes[1].begin_neighbor(a, WALL + 1, 1000).unwrap();
        lab.pump(1025, 2500);
        assert_eq!(
            lab.nodes[0].neighbor_epoch(b),
            lab.nodes[1].neighbor_epoch(a)
        );
        assert_ne!(lab.nodes[0].neighbor_epoch(b), Some(old));
    }
    #[test]
    fn automatic_dual_stack_authenticates_both_families_and_uses_one_business_counter() {
        let mut lab = Lab::dual(2);
        let a = lab.nodes[0].id();
        let b = lab.nodes[1].id();
        lab.nodes[0].connect_mesh(b).unwrap();
        lab.pump(0, 10_000);
        let graph = lab.nodes[0].mesh_topology(WALL + 10, 10_000).unwrap();
        assert!(
            graph
                .links
                .iter()
                .any(|l| l.transport == bee_core::transport::TransportKind::Udp4)
        );
        assert!(
            graph
                .links
                .iter()
                .any(|l| l.transport == bee_core::transport::TransportKind::Udp6)
        );
        let path = lab.nodes[0].mesh_paths(b, 10_000)[0];
        let v4 = lab.nodes[0].path_transport(path, false, 10_000).unwrap();
        let v6 = lab.nodes[0].path_transport(path, true, 10_000).unwrap();
        assert_eq!(v4.epoch, v6.epoch);
        assert_eq!(v4.hop_epoch, v6.hop_epoch);
        let f4 = lab.nodes[0]
            .send_packet(path, &packet(), 8, Some(false), 10_000)
            .unwrap();
        let f6 = lab.nodes[0]
            .send_packet(path, &packet(), 8, Some(true), 10_000)
            .unwrap();
        assert_eq!(bee_wire::DataHeader::decode(&f4[0]).unwrap().counter, 0);
        assert_eq!(bee_wire::DataHeader::decode(&f6[0]).unwrap().counter, 1);
        lab.pump(10_025, 10_200);
        let x = lab.nodes[1].receive_ip().unwrap();
        let y = lab.nodes[1].receive_ip().unwrap();
        assert_eq!(x.peer, a);
        assert_eq!(y.peer, a);
        assert_ne!(x.socket, y.socket);
        assert_eq!(x.epoch, y.epoch);
        assert_eq!(lab.nodes[0].session_count(), 1);
    }
}

#[cfg(test)]
mod native_tests {
    use super::*;
    use bee_core::transport::TransportKind;

    #[test]
    fn native_state_keeps_manager_on_shared_capability_without_io() {
        let permit = crate::autonomy::native_tests::permit();
        assert!(matches!(
            State::new_native([9; 32], permit.clone()),
            Err(Error::Invalid("NATIVE_NETWORK_DENIED"))
        ));
        // A direct state needs no topology declaration at all, so any network id is accepted.
        assert!(State::new([1; 32]).is_ok());
        assert!(State::new([2; 32]).is_ok());
        let mut state = State::new_native([1; 32], permit.clone()).unwrap();
        assert!(state.targets.is_empty());
        assert!(state.routes.is_empty());
        assert_eq!(state.next_tick, 0);
        let view = ReadyPath {
            path: [7; 16],
            peer: permit.local_node_id(),
            epoch: [8; 16],
            network: [1; 32],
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
            Err(Error::Invalid("NATIVE_CLOSED"))
        ));
        assert!(matches!(
            State::new_native([1; 32], permit),
            Err(Error::Invalid("NATIVE_CLOSED"))
        ));
    }
}
