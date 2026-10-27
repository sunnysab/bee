//! Bounded local selector over transports that are already READY.
//!
//! Callers pass only views they already proved (HopAuth/Noise READY) plus the
//! Session epoch they hold. This module never observes STUN or candidates, never
//! allocates a Counter, Label, key or Session, and never replaces [`crate::Installer`];
//! a selection is only a hint the caller must still confirm with `Installer::route`.
//! Failures and quality moves are both rate limited by [`COOLDOWN_MS`], while a dead,
//! expired or released path is dropped from every flow at once.
use mesh_core::{
    EpochId, Error, NetworkId, NodeId, PathId, Result,
    native::NativePermit,
    transport::{NetScope, TransportKind, TransportPathId},
};
use std::{collections::BTreeMap, net::IpAddr};

/// Bound on distinct PathIDs across the path and cooldown tables together; both
/// fail closed rather than evicting a live cooldown.
pub const MAX_READY_PATHS: usize = 256;
/// Bound on sticky flow decisions; expired decisions are pruned before insertion.
pub const MAX_FLOWS: usize = 1024;
/// Idle lifetime of a cached flow binding; active selections extend it.
pub const FLOW_LEASE_MS: u64 = 60_000;
/// Rate limit for a failing path and for moving a flow to a cheaper path.
pub const COOLDOWN_MS: u64 = 200;
/// A challenger must be cheaper than the sticky path by at least these microseconds.
pub const HYSTERESIS_US: u32 = 5_000;

/// Local policy for assigning flows to already-READY paths.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ScheduleMode {
    #[default]
    Failover,
    FlowBalance,
}

impl ScheduleMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Failover => "failover",
            Self::FlowBalance => "flow_balance",
        }
    }
}

/// The flow kept the path it already used.
pub const REASON_STICKY: &str = "flow_sticky";
/// A new flow took the selected candidate, or the sticky path left.
pub const REASON_QUALITY: &str = "best_quality";
/// A new flow took the least occupied capacity-weighted path.
pub const REASON_BALANCE: &str = "flow_balance";

/// A caller-verified READY path. Local DTO, not a wire type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadyPath {
    pub path: PathId,
    pub peer: NodeId,
    /// Business Session epoch the path was installed for.
    pub epoch: EpochId,
    pub network: NetworkId,
    pub transport: TransportPathId,
    pub kind: TransportKind,
    pub next_hop: NodeId,
    /// Local monotonic milliseconds when validation completed.
    pub validated_at: u64,
    /// Local monotonic milliseconds when the transport/label proof expires.
    pub expires_at: u64,
    /// A local sample, or `None` when this path has no RTT measurement yet.
    pub rtt_us: Option<u32>,
    /// A local sample, or `None` when this path has no loss measurement yet.
    pub loss_ppm: Option<u32>,
}

/// An already-parsed inner 5-tuple; this module does not parse IP or transport headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FlowKey {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub source_port: u16,
    pub destination_port: u16,
    pub protocol: u8,
}

/// What the caller should try next, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selected {
    pub path: PathId,
    pub peer: NodeId,
    pub epoch: EpochId,
    pub transport: TransportPathId,
    pub kind: TransportKind,
    pub next_hop: NodeId,
    pub reason: &'static str,
}

#[derive(Clone, Copy, Debug)]
struct Binding {
    path: PathId,
    peer: NodeId,
    epoch: EpochId,
    /// When this flow last moved to `path`; the next quality move waits a cooldown.
    since: u64,
    until: u64,
}

/// Bounded selector: READY views, sticky flows and cooldowns. It holds no packet state.
pub struct Manager {
    network: NetworkId,
    native: Option<NativePermit>,
    mode: ScheduleMode,
    paths: BTreeMap<PathId, ReadyPath>,
    priorities: BTreeMap<PathId, u64>,
    weights: BTreeMap<PathId, u8>,
    flows: BTreeMap<FlowKey, Binding>,
    cooling: BTreeMap<PathId, u64>,
}

impl Manager {
    /// Only loopback/isolated lab scopes are accepted; the public gate stays closed.
    pub fn new(network: NetworkId, scope: NetScope) -> Result<Self> {
        scope.ensure_lab()?;
        Ok(Self {
            network,
            native: None,
            mode: ScheduleMode::Failover,
            paths: BTreeMap::new(),
            priorities: BTreeMap::new(),
            weights: BTreeMap::new(),
            flows: BTreeMap::new(),
            cooling: BTreeMap::new(),
        })
    }

    /// Shares a host-validated native lease; it creates no path or socket permission.
    pub fn new_native(network: NetworkId, permit: NativePermit) -> Result<Self> {
        permit.check()?;
        if permit.network_id() != network {
            return Err(Error::Invalid("NATIVE_NETWORK_DENIED"));
        }
        Ok(Self {
            network,
            native: Some(permit),
            mode: ScheduleMode::Failover,
            paths: BTreeMap::new(),
            priorities: BTreeMap::new(),
            weights: BTreeMap::new(),
            flows: BTreeMap::new(),
            cooling: BTreeMap::new(),
        })
    }

    fn check_native(&mut self) -> Result<()> {
        if let Some(permit) = &self.native
            && let Err(error) = permit.check()
        {
            self.paths.clear();
            self.priorities.clear();
            self.weights.clear();
            self.flows.clear();
            self.cooling.clear();
            return Err(error);
        }
        Ok(())
    }

    /// Install or refresh one caller-verified READY view; a rejected view never enters.
    pub fn ready(&mut self, view: ReadyPath, now: u64) -> Result<()> {
        self.check_native()?;
        if view.network != self.network {
            return Err(Error::Invalid("NETWORK_DENIED"));
        }
        if let Some(permit) = &self.native {
            permit.check_identity(view.peer)?;
            permit.check_identity(view.next_hop)?;
        }
        if view.path == [0; 16]
            || view.transport == 0
            || view.peer == [0; 32]
            || view.epoch == [0; 16]
            || view.next_hop == [0; 32]
            || view.loss_ppm.is_some_and(|loss| loss > 1_000_000)
            || view.validated_at > now
            || view.expires_at <= now
            || view.expires_at <= view.validated_at
        {
            return Err(Error::Invalid("BAD_READY_VIEW"));
        }
        // Reap first so an already-expired snapshot cannot block a newer authoritative way in.
        self.reap(now);
        if let Some(old) = self.paths.get(&view.path) {
            // A PathID may migrate its verified underlay and refresh quality, but peer,
            // Session epoch and overlay next hop are fixed for the life of the path.
            if old.peer != view.peer || old.epoch != view.epoch || old.next_hop != view.next_hop {
                return Err(Error::Invalid("IMMUTABLE_PATH"));
            }
            // An out-of-order snapshot must not shorten a live lease or overwrite newer quality.
            if view.validated_at < old.validated_at || view.expires_at < old.expires_at {
                return Err(Error::Invalid("STALE_READY_VIEW"));
            }
        }
        let known = self.paths.contains_key(&view.path) || self.cooling.contains_key(&view.path);
        // Path and cooldown tables share one budget, so a rejected view never evicts a cooldown.
        if !known && self.occupied() >= MAX_READY_PATHS {
            return Err(Error::Invalid("PATH_RESOURCE_LIMITED"));
        }
        self.paths.insert(view.path, view);
        Ok(())
    }

    /// Optional local route-policy rank, separate from measured RTT/loss; lower is preferred.
    pub fn prioritize(&mut self, path: PathId, priority: u64) -> Result<()> {
        self.check_native()?;
        if !self.paths.contains_key(&path) {
            return Err(Error::Invalid("NO_VALIDATED_PATH"));
        }
        self.priorities.insert(path, priority);
        Ok(())
    }

    pub fn mode(&self) -> ScheduleMode {
        self.mode
    }

    /// Mode changes never move live flows; only an empty flow table may change policy.
    pub fn set_mode(&mut self, mode: ScheduleMode) -> Result<()> {
        self.check_native()?;
        if self.mode == mode {
            return Ok(());
        }
        if !self.flows.is_empty() {
            return Err(Error::Invalid("SCHEDULER_BUSY"));
        }
        self.mode = mode;
        Ok(())
    }

    /// Local capacity hint in `1..=64`; unknown capacity is implicitly 1.
    pub fn set_weight(&mut self, path: PathId, weight: u8) -> Result<()> {
        self.check_native()?;
        if !self.paths.contains_key(&path) {
            return Err(Error::Invalid("NO_VALIDATED_PATH"));
        }
        if !(1..=64).contains(&weight) {
            return Err(Error::Invalid("BAD_PATH_WEIGHT"));
        }
        self.weights.insert(path, weight);
        Ok(())
    }

    /// Bounded read-only view of current sticky bindings; expiry still happens in `tick`.
    pub fn flow_bindings(&self) -> Vec<(FlowKey, PathId)> {
        if self
            .native
            .as_ref()
            .is_some_and(|permit| permit.check().is_err())
        {
            return Vec::new();
        }
        self.flows
            .iter()
            .map(|(flow, binding)| (*flow, binding.path))
            .collect()
    }

    /// Neighbor loss, ABORT or revocation: the path leaves now and always cools down.
    pub fn invalidate(&mut self, path: PathId, now: u64) -> bool {
        if self.check_native().is_err() {
            return false;
        }
        let removed = self.paths.remove(&path).is_some();
        self.weights.remove(&path);
        self.flows.retain(|_, binding| binding.path != path);
        // An unknown ID adds no state; a known one keeps or refreshes its own deadline, so
        // no cooldown is ever skipped for capacity.
        if !removed && !self.cooling.contains_key(&path) {
            return false;
        }
        // A backwards clock may not release an existing cooldown early.
        let until = now.saturating_add(COOLDOWN_MS);
        self.cooling
            .entry(path)
            .and_modify(|entry| *entry = (*entry).max(until))
            .or_insert(until);
        removed
    }

    /// Drop the current view without a new cooldown; an authoritative READY may re-enter later.
    pub fn withdraw(&mut self, path: PathId) -> bool {
        if self.check_native().is_err() {
            return false;
        }
        self.flows.retain(|_, binding| binding.path != path);
        self.weights.remove(&path);
        self.paths.remove(&path).is_some()
    }

    /// Pick (or keep) one validated path for this inner flow.
    pub fn select(
        &mut self,
        peer: NodeId,
        flow: FlowKey,
        epoch: EpochId,
        now: u64,
    ) -> Result<Selected> {
        self.check_native()?;
        self.reap(now);
        if self.mode == ScheduleMode::FlowBalance {
            // A live flow keeps its path without a table-wide weighted scan.
            if let Some(binding) = self.sticky(flow, peer, epoch, now) {
                return self.bind(flow, binding.path, peer, epoch, now, REASON_STICKY);
            }
            let path = self.balance_best(peer, epoch, now)?;
            return self.bind(flow, path, peer, epoch, now, REASON_BALANCE);
        }
        let best = self.best(peer, epoch, now)?;
        let sticky = self.flows.get(&flow).copied().filter(|b| {
            b.peer == peer
                && b.epoch == epoch
                // A dead, expired or cooling path is never kept: fail over at once.
                && self
                    .paths
                    .get(&b.path)
                    .is_some_and(|view| self.usable(view, peer, epoch, now))
                && (b.path == best
                    // Hysteresis: a challenger must be clearly cheaper to move a flow.
                    || !(self.priority(best) < self.priority(b.path) || (self.priority(best) == self.priority(b.path) && self
                        .paths
                        .get(&best)
                        .zip(self.paths.get(&b.path))
                        .is_some_and(|(challenger, current)| better(challenger, current))))
                    // Quality moves are rate limited too, or flapping RTTs oscillate.
                    || now < b.since.saturating_add(COOLDOWN_MS))
        });
        let (path, reason) = match sticky {
            Some(b) => (b.path, REASON_STICKY),
            None => (best, REASON_QUALITY),
        };
        self.bind(flow, path, peer, epoch, now, reason)
    }

    fn sticky(&self, flow: FlowKey, peer: NodeId, epoch: EpochId, now: u64) -> Option<Binding> {
        self.flows.get(&flow).copied().filter(|b| {
            b.peer == peer
                && b.epoch == epoch
                && self
                    .paths
                    .get(&b.path)
                    .is_some_and(|view| self.usable(view, peer, epoch, now))
        })
    }

    fn bind(
        &mut self,
        flow: FlowKey,
        path: PathId,
        peer: NodeId,
        epoch: EpochId,
        now: u64,
        reason: &'static str,
    ) -> Result<Selected> {
        if !self.flows.contains_key(&flow) && self.flows.len() >= MAX_FLOWS {
            return Err(Error::Invalid("FLOW_RESOURCE_LIMITED"));
        }
        let view = self
            .paths
            .get(&path)
            .copied()
            .ok_or(Error::Invalid("NO_VALIDATED_PATH"))?;
        // Keep the moment of the last move, so the next quality switch waits a cooldown.
        let since = self
            .flows
            .get(&flow)
            .filter(|b| b.path == path)
            .map_or(now, |b| b.since);
        self.flows.insert(
            flow,
            Binding {
                path,
                peer,
                epoch,
                since,
                until: now.saturating_add(FLOW_LEASE_MS),
            },
        );
        Ok(Selected {
            path,
            peer,
            epoch,
            transport: view.transport,
            kind: view.kind,
            next_hop: view.next_hop,
            reason,
        })
    }

    /// Runtime driver: drops expired leases, dead bindings and stale cooldowns.
    pub fn tick(&mut self, now: u64) {
        if self.check_native().is_ok() {
            self.reap(now);
        }
    }

    pub fn path_count(&self) -> usize {
        if self
            .native
            .as_ref()
            .is_some_and(|permit| permit.check().is_err())
        {
            0
        } else {
            self.paths.len()
        }
    }

    pub fn flow_count(&self) -> usize {
        if self
            .native
            .as_ref()
            .is_some_and(|permit| permit.check().is_err())
        {
            0
        } else {
            self.flows.len()
        }
    }

    /// Distinct PathIDs in the path and cooldown tables; they share one budget.
    fn occupied(&self) -> usize {
        self.paths.len()
            + self
                .cooling
                .keys()
                .filter(|path| !self.paths.contains_key(*path))
                .count()
    }

    fn priority(&self, path: PathId) -> u64 {
        self.priorities.get(&path).copied().unwrap_or(0)
    }

    fn best(&self, peer: NodeId, epoch: EpochId, now: u64) -> Result<PathId> {
        self.paths
            .values()
            .filter(|view| self.usable(view, peer, epoch, now))
            .min_by_key(|view| (self.priority(view.path), cost(view), view.path))
            .map(|view| view.path)
            .ok_or(Error::Invalid("NO_VALIDATED_PATH"))
    }

    fn balance_best(&self, peer: NodeId, epoch: EpochId, now: u64) -> Result<PathId> {
        let mut loads: BTreeMap<PathId, u64> = BTreeMap::new();
        for binding in self.flows.values() {
            *loads.entry(binding.path).or_default() += 1;
        }
        self.paths
            .values()
            .filter(|view| self.usable(view, peer, epoch, now))
            .min_by(|a, b| {
                let a_weight = u128::from(self.weight(a.path));
                let b_weight = u128::from(self.weight(b.path));
                let a_load = u128::from(loads.get(&a.path).copied().unwrap_or(0));
                let b_load = u128::from(loads.get(&b.path).copied().unwrap_or(0));
                // Compare load/weight by integer cross multiplication; no float rounding.
                (a_load * b_weight).cmp(&(b_load * a_weight)).then_with(|| {
                    (self.priority(a.path), cost(a), a.path).cmp(&(
                        self.priority(b.path),
                        cost(b),
                        b.path,
                    ))
                })
            })
            .map(|view| view.path)
            .ok_or(Error::Invalid("NO_VALIDATED_PATH"))
    }

    fn weight(&self, path: PathId) -> u8 {
        self.weights.get(&path).copied().unwrap_or(1)
    }

    fn usable(&self, view: &ReadyPath, peer: NodeId, epoch: EpochId, now: u64) -> bool {
        view.peer == peer
            && view.epoch == epoch
            && view.validated_at <= now
            && view.expires_at > now
            && !self.cooling.contains_key(&view.path)
    }

    fn reap(&mut self, now: u64) {
        self.paths.retain(|_, view| view.expires_at > now);
        self.priorities
            .retain(|path, _| self.paths.contains_key(path));
        self.weights.retain(|path, _| self.paths.contains_key(path));
        self.cooling.retain(|_, until| *until > now);
        let (paths, cooling) = (&self.paths, &self.cooling);
        self.flows.retain(|_, binding| {
            binding.until > now
                && !cooling.contains_key(&binding.path)
                && paths.contains_key(&binding.path)
        });
    }
}

/// Strict improvement of at least the hysteresis margin, not just a noisy sample.
fn better(challenger: &ReadyPath, current: &ReadyPath) -> bool {
    cost(challenger).saturating_add(u64::from(HYSTERESIS_US)) < cost(current)
}

/// Expected per-packet cost in microseconds; loss inflates the RTT estimate.
/// Unknown RTT uses a conservative local 100 ms estimate, not a measurement, and
/// unknown loss adds no penalty. This only orders candidates locally.
fn cost(view: &ReadyPath) -> u64 {
    let rtt = u64::from(view.rtt_us.unwrap_or(100_000));
    let loss = u64::from(view.loss_ppm.unwrap_or(0).min(1_000_000));
    rtt.saturating_mul(1_000_000 + loss) / 1_000_000
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const NET: NetworkId = [7; 32];
    const PEER: NodeId = [2; 32];
    const EPOCH: EpochId = [3; 16];

    fn path_id(n: u64) -> PathId {
        let mut id = [0; 16];
        id[..8].copy_from_slice(&(n + 1).to_be_bytes());
        id
    }

    fn view(n: u64, kind: TransportKind, rtt_us: u32) -> ReadyPath {
        ReadyPath {
            path: path_id(n),
            peer: PEER,
            epoch: EPOCH,
            network: NET,
            transport: n + 1,
            kind,
            next_hop: PEER,
            validated_at: 0,
            expires_at: 1_000_000,
            rtt_us: Some(rtt_us),
            loss_ppm: Some(0),
        }
    }

    fn flow(port: u16) -> FlowKey {
        FlowKey {
            source: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            destination: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            source_port: port,
            destination_port: 443,
            protocol: 17,
        }
    }

    fn flow6(port: u16) -> FlowKey {
        FlowKey {
            source: IpAddr::V6(Ipv6Addr::LOCALHOST),
            destination: IpAddr::V6(Ipv6Addr::LOCALHOST),
            source_port: port,
            destination_port: 443,
            protocol: 6,
        }
    }

    fn manager() -> Manager {
        Manager::new(NET, NetScope::LoopbackLab).unwrap()
    }

    fn balanced() -> Manager {
        let mut m = manager();
        m.set_mode(ScheduleMode::FlowBalance).unwrap();
        m
    }

    fn ready_pair(m: &mut Manager, rtt_us: u32) {
        m.ready(view(1, TransportKind::Udp4, rtt_us), 0).unwrap();
        m.ready(view(2, TransportKind::Udp6, rtt_us), 0).unwrap();
    }

    fn nothing_selected(m: &mut Manager, peer: NodeId, epoch: EpochId, now: u64) -> bool {
        matches!(
            m.select(peer, flow(1), epoch, now),
            Err(Error::Invalid("NO_VALIDATED_PATH"))
        )
    }

    fn native_permit() -> NativePermit {
        use mesh_core::native::{
            Endpoint, Group, Host, HostBinding, Interface, Limits, Listener, Pins, Protocol,
            Source, Spec,
        };
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let spec = Spec {
            network_id: NET,
            local_node_id: mesh_core::identity::node_id(&[42; 32]),
            pins: Pins {
                source: [1; 32],
                review: [2; 32],
                authorization: [3; 32],
            },
            created_at: wall,
            expires_at: wall + 60,
            hosts: vec![
                HostBinding {
                    host: Host::Local,
                    public_key: [42; 32],
                    group: Group::Local,
                },
                HostBinding {
                    host: Host::Work,
                    public_key: [43; 32],
                    group: Group::Work,
                },
            ],
            interfaces: vec![Interface {
                name: "eth0".into(),
                index: 2,
                addresses: vec!["192.0.2.1".parse().unwrap()],
            }],
            allowed_endpoints: vec![Endpoint {
                host: Host::Work,
                protocol: Protocol::Udp,
                address: "192.0.2.2:47817".parse().unwrap(),
            }],
            listeners: vec![Listener {
                protocol: Protocol::Udp,
                address: "192.0.2.1:47817".parse().unwrap(),
                sources: vec![Source {
                    network: "192.0.2.0".parse().unwrap(),
                    prefix: 24,
                }],
            }],
            limits: Limits {
                max_connections: 1,
                max_bytes_per_second: 1024,
                control_objects_per_second: 8,
            },
            cleanup_id: [4; 16],
        };
        NativePermit::authorize(spec.clone(), &spec).unwrap()
    }

    #[test]
    fn native_selector_shares_network_and_terminal_permit_lifetime() {
        let permit = native_permit();
        assert!(Manager::new_native([8; 32], permit.clone()).is_err());
        let mut manager = Manager::new_native(NET, permit.clone()).unwrap();
        let peer = mesh_core::identity::node_id(&[43; 32]);
        let authorized_view = ReadyPath {
            peer,
            next_hop: peer,
            ..view(0, TransportKind::Udp4, 1000)
        };
        assert!(
            manager
                .ready(view(0, TransportKind::Udp4, 1000), 0)
                .is_err()
        );
        assert!(
            manager
                .ready(
                    ReadyPath {
                        next_hop: PEER,
                        ..authorized_view
                    },
                    0
                )
                .is_err()
        );
        manager.ready(authorized_view, 0).unwrap();
        manager.prioritize(path_id(0), 0).unwrap();
        manager.set_weight(path_id(0), 1).unwrap();
        assert_eq!(
            manager.select(peer, flow(1), EPOCH, 0).unwrap().path,
            path_id(0)
        );
        assert_eq!(manager.path_count(), 1);
        assert_eq!(manager.flow_count(), 1);
        permit.close();
        assert_eq!(manager.path_count(), 0);
        assert_eq!(manager.flow_count(), 0);
        assert!(manager.select(peer, flow(1), EPOCH, 1).is_err());
        assert!(
            manager
                .ready(view(1, TransportKind::Udp4, 1000), 1)
                .is_err()
        );
        assert!(manager.prioritize(path_id(0), 0).is_err());
        assert!(!manager.invalidate(path_id(0), 1));
        assert!(!manager.withdraw(path_id(0)));
        manager.tick(1);
        assert_eq!(manager.occupied(), 0);
        assert!(
            manager.flows.is_empty() && manager.priorities.is_empty() && manager.weights.is_empty()
        );
        assert!(manager.flow_bindings().is_empty());
        assert!(Manager::new(NET, NetScope::ControlledPublic).is_err());
    }

    #[test]
    fn unready_expired_stale_epoch_and_foreign_network_are_never_selected() {
        let mut m = manager();
        assert!(nothing_selected(&mut m, PEER, EPOCH, 0));
        // A view whose validation has not completed is refused outright.
        assert!(matches!(
            m.ready(
                ReadyPath {
                    validated_at: 10,
                    ..view(4, TransportKind::Udp4, 1_000)
                },
                0
            ),
            Err(Error::Invalid("BAD_READY_VIEW"))
        ));
        // A view that is already expired on arrival is refused outright.
        assert!(matches!(
            m.ready(
                ReadyPath {
                    expires_at: 0,
                    ..view(5, TransportKind::Udp4, 1_000)
                },
                0
            ),
            Err(Error::Invalid("BAD_READY_VIEW"))
        ));
        // A view that expires later leaves the table when the lease runs out.
        m.ready(
            ReadyPath {
                expires_at: 5,
                ..view(1, TransportKind::Udp4, 1_000)
            },
            0,
        )
        .unwrap();
        assert!(nothing_selected(&mut m, PEER, EPOCH, 10));
        assert_eq!(m.path_count(), 0);
        m.ready(view(2, TransportKind::Udp6, 1_000), 0).unwrap();
        assert_eq!(m.select(PEER, flow(1), EPOCH, 0).unwrap().path, path_id(2));
        // Wrong peer, wrong business epoch and a foreign NetworkID never match.
        assert!(nothing_selected(&mut m, [9; 32], EPOCH, 0));
        assert!(nothing_selected(&mut m, PEER, [9; 16], 0));
        assert!(matches!(
            m.ready(
                ReadyPath {
                    network: [8; 32],
                    ..view(3, TransportKind::Udp4, 1_000)
                },
                0
            ),
            Err(Error::Invalid("NETWORK_DENIED"))
        ));
        assert_eq!(m.path_count(), 1);
    }

    #[test]
    fn ipv4_and_ipv6_paths_are_both_selectable_and_flows_split_by_cost() {
        let mut m = manager();
        m.ready(view(1, TransportKind::Udp4, 20_000), 0).unwrap();
        m.ready(view(2, TransportKind::Udp6, 12_000), 0).unwrap();
        let first = m.select(PEER, flow(1), EPOCH, 0).unwrap();
        assert_eq!((first.path, first.kind), (path_id(2), TransportKind::Udp6));
        // Heavy loss makes the IPv6 path costlier for a second, sticky-free flow.
        m.ready(
            ReadyPath {
                loss_ppm: Some(1_000_000),
                ..view(2, TransportKind::Udp6, 12_000)
            },
            0,
        )
        .unwrap();
        let second = m.select(PEER, flow6(2), EPOCH, 0).unwrap();
        assert_eq!(
            (second.path, second.kind),
            (path_id(1), TransportKind::Udp4)
        );
        // One degraded sample does not move the first flow: hysteresis holds it.
        assert_eq!(
            m.select(PEER, flow(1), EPOCH, 0).unwrap().reason,
            REASON_STICKY
        );
    }

    #[test]
    fn a_flow_sticks_to_its_path_and_a_failed_path_cools_down() {
        let mut m = manager();
        m.ready(view(1, TransportKind::Udp4, 10_000), 0).unwrap();
        m.ready(view(2, TransportKind::Udp6, 11_000), 0).unwrap();
        let first = m.select(PEER, flow(1), EPOCH, 0).unwrap();
        assert_eq!((first.path, first.reason), (path_id(1), REASON_QUALITY));
        assert_eq!(
            m.select(PEER, flow(1), EPOCH, 0).unwrap().reason,
            REASON_STICKY
        );
        // A failed path leaves immediately; the surviving path takes over.
        assert!(m.invalidate(path_id(1), 100));
        let moved = m.select(PEER, flow(1), EPOCH, 100).unwrap();
        assert_eq!((moved.path, moved.reason), (path_id(2), REASON_QUALITY));
        // Reporting READY again does not bypass the cooldown.
        m.ready(view(1, TransportKind::Udp4, 1_000), 100).unwrap();
        assert_eq!(
            m.select(PEER, flow(2), EPOCH, 100 + COOLDOWN_MS - 1)
                .unwrap()
                .path,
            path_id(2)
        );
        // After the cooldown a new flow may use the restored path.
        assert_eq!(
            m.select(PEER, flow(3), EPOCH, 100 + COOLDOWN_MS)
                .unwrap()
                .path,
            path_id(1)
        );
    }

    #[test]
    fn invalidated_primary_uses_the_standby_then_withdraw_leaves_nothing() {
        let mut m = manager();
        m.ready(view(1, TransportKind::Udp4, 5_000), 0).unwrap();
        m.ready(view(2, TransportKind::Udp6, 8_000), 0).unwrap();
        assert_eq!(m.select(PEER, flow(1), EPOCH, 0).unwrap().path, path_id(1));
        assert!(m.invalidate(path_id(1), 10));
        // A real failure still fails over immediately, inside the flow cooldown.
        assert_eq!(m.select(PEER, flow(1), EPOCH, 10).unwrap().path, path_id(2));
        // A released lease is permanent for the caller: no path and no stale binding.
        assert!(m.withdraw(path_id(2)));
        assert!(!m.withdraw(path_id(2)));
        assert!(nothing_selected(&mut m, PEER, EPOCH, 10));
        assert_eq!((m.path_count(), m.flow_count()), (0, 0));
        assert!(
            !m.withdraw(path_id(1)),
            "an invalidated path is already gone"
        );
    }

    #[test]
    fn cooldown_is_never_skipped_and_the_shared_id_budget_stays_bounded() {
        let mut m = manager();
        // Fill the shared path/cooldown budget with PathIDs that then fail.
        for n in 0..MAX_READY_PATHS as u64 {
            m.ready(view(n, TransportKind::Udp4, 1_000), 0).unwrap();
            assert!(m.invalidate(path_id(n), 0));
        }
        assert_eq!(m.path_count(), 0);
        assert_eq!(m.occupied(), MAX_READY_PATHS);
        // A brand-new PathID is refused while every cooldown is live: no eviction.
        assert!(matches!(
            m.ready(view(MAX_READY_PATHS as u64, TransportKind::Udp4, 1_000), 0),
            Err(Error::Invalid("PATH_RESOURCE_LIMITED"))
        ));
        assert_eq!(m.occupied(), MAX_READY_PATHS);
        // Re-invalidating an already cooling ID refreshes its deadline instead of
        // skipping it, and re-reporting READY cannot leave the cooldown early.
        assert!(!m.invalidate(path_id(0), 100));
        m.ready(view(0, TransportKind::Udp4, 1_000), 100).unwrap();
        assert_eq!((m.path_count(), m.occupied()), (1, MAX_READY_PATHS));
        // Without the refresh this ID would be free at 200; the refresh holds it to 300.
        assert!(nothing_selected(&mut m, PEER, EPOCH, 250));
        assert_eq!(
            m.select(PEER, flow(1), EPOCH, 300).unwrap().path,
            path_id(0)
        );
    }

    #[test]
    fn quality_switches_are_rate_limited_per_flow() {
        let mut m = manager();
        let key = flow(9);
        let mut switches = Vec::new();
        let mut last = None;
        for round in 0..200u64 {
            let now = round * 10;
            // Adversarial sampling: each path is far cheaper on alternate samples, so only
            // the cooldown (not hysteresis) can stop a switch every 10ms.
            let (v4, v6) = if round.is_multiple_of(2) {
                (1_000, 30_000)
            } else {
                (30_000, 1_000)
            };
            m.ready(view(1, TransportKind::Udp4, v4), now).unwrap();
            m.ready(view(2, TransportKind::Udp6, v6), now).unwrap();
            let path = m.select(PEER, key, EPOCH, now).unwrap().path;
            if last != Some(path) {
                switches.push(now);
                last = Some(path);
            }
        }
        // At most one move per cooldown window instead of one per sample.
        assert!(
            switches.len() >= 2,
            "quality changes must still be acted on"
        );
        let windows = 1 + 2_000usize / COOLDOWN_MS as usize;
        assert!(
            switches.len() <= windows,
            "oscillated {} times, expected at most {windows}: {switches:?}",
            switches.len()
        );
        for pair in switches.windows(2) {
            assert!(
                pair[1] - pair[0] >= COOLDOWN_MS,
                "moved twice inside one cooldown: {pair:?}"
            );
        }
    }

    #[test]
    fn malformed_ready_views_are_refused() {
        let mut m = manager();
        for bad in [
            ReadyPath {
                transport: 0,
                ..view(1, TransportKind::Udp4, 1_000)
            },
            ReadyPath {
                peer: [0; 32],
                ..view(2, TransportKind::Udp4, 1_000)
            },
            ReadyPath {
                epoch: [0; 16],
                ..view(3, TransportKind::Udp4, 1_000)
            },
            ReadyPath {
                next_hop: [0; 32],
                ..view(4, TransportKind::Udp4, 1_000)
            },
            ReadyPath {
                loss_ppm: Some(1_000_001),
                ..view(5, TransportKind::Udp4, 1_000)
            },
        ] {
            assert!(matches!(
                m.ready(bad, 0),
                Err(Error::Invalid("BAD_READY_VIEW"))
            ));
        }
        assert_eq!(m.path_count(), 0);
        // A known PathID still cannot be re-pointed at another peer, epoch or next hop.
        m.ready(view(6, TransportKind::Udp4, 1_000), 0).unwrap();
        for moved in [
            ReadyPath {
                peer: [3; 32],
                ..view(6, TransportKind::Udp4, 1_000)
            },
            ReadyPath {
                epoch: [4; 16],
                ..view(6, TransportKind::Udp4, 1_000)
            },
            ReadyPath {
                next_hop: [5; 32],
                ..view(6, TransportKind::Udp4, 1_000)
            },
        ] {
            assert!(matches!(
                m.ready(moved, 0),
                Err(Error::Invalid("IMMUTABLE_PATH"))
            ));
        }
        // Quality may still be refreshed for the same PathID and peer epoch.
        m.ready(
            ReadyPath {
                rtt_us: Some(20_000),
                ..view(6, TransportKind::Udp4, 1_000)
            },
            0,
        )
        .unwrap();
        assert_eq!(m.path_count(), 1);
    }

    #[test]
    fn stale_ready_snapshots_and_next_hop_changes_are_refused() {
        let mut m = manager();
        m.ready(
            ReadyPath {
                validated_at: 100,
                expires_at: 5_000,
                ..view(1, TransportKind::Udp4, 10_000)
            },
            200,
        )
        .unwrap();
        // An older snapshot must not shorten the live lease...
        assert!(matches!(
            m.ready(
                ReadyPath {
                    validated_at: 50,
                    ..view(1, TransportKind::Udp4, 10_000)
                },
                200
            ),
            Err(Error::Invalid("STALE_READY_VIEW"))
        ));
        assert!(matches!(
            m.ready(
                ReadyPath {
                    validated_at: 100,
                    expires_at: 4_000,
                    ..view(1, TransportKind::Udp4, 10_000)
                },
                200
            ),
            Err(Error::Invalid("STALE_READY_VIEW"))
        ));
        // ...nor overwrite newer quality, and the overlay next hop stays fixed.
        assert!(matches!(
            m.ready(
                ReadyPath {
                    next_hop: [5; 32],
                    ..view(1, TransportKind::Udp4, 10_000)
                },
                200
            ),
            Err(Error::Invalid("IMMUTABLE_PATH"))
        ));
        assert_eq!(m.path_count(), 1);
        // A newer snapshot is accepted and may migrate the verified underlay family.
        m.ready(
            ReadyPath {
                validated_at: 150,
                expires_at: 5_000,
                transport: 9,
                kind: TransportKind::Udp6,
                ..view(1, TransportKind::Udp4, 4_000)
            },
            200,
        )
        .unwrap();
        let selected = m.select(PEER, flow(1), EPOCH, 200).unwrap();
        assert_eq!(
            (selected.transport, selected.kind),
            (9, TransportKind::Udp6)
        );
    }

    #[test]
    fn backwards_clock_cannot_release_an_existing_cooldown() {
        let mut m = manager();
        m.ready(view(1, TransportKind::Udp4, 1_000), 0).unwrap();
        assert!(m.invalidate(path_id(1), 1_000));
        assert!(nothing_selected(&mut m, PEER, EPOCH, 1_000));
        // A replayed failure with an earlier instant keeps the later deadline.
        assert!(!m.invalidate(path_id(1), 0));
        // Re-entering the view does not release the cooldown the later instant set.
        m.ready(
            ReadyPath {
                validated_at: 1_000,
                expires_at: 1_000_000,
                ..view(1, TransportKind::Udp4, 1_000)
            },
            1_000,
        )
        .unwrap();
        assert!(nothing_selected(
            &mut m,
            PEER,
            EPOCH,
            1_000 + COOLDOWN_MS - 1
        ));
        assert_eq!(
            m.select(PEER, flow(1), EPOCH, 1_000 + COOLDOWN_MS)
                .unwrap()
                .path,
            path_id(1)
        );
    }

    #[test]
    fn path_and_flow_tables_reject_growth_and_reap_expired_entries() {
        let mut m = manager();
        for n in 0..MAX_READY_PATHS as u64 {
            m.ready(view(n, TransportKind::Udp4, 1_000), 0).unwrap();
        }
        assert_eq!(m.path_count(), MAX_READY_PATHS);
        assert!(matches!(
            m.ready(view(MAX_READY_PATHS as u64, TransportKind::Udp4, 1_000), 0),
            Err(Error::Invalid("PATH_RESOURCE_LIMITED"))
        ));
        // Refreshing an existing PathID is not growth.
        m.ready(view(1, TransportKind::Udp4, 2_000), 0).unwrap();
        assert_eq!(m.path_count(), MAX_READY_PATHS);
        for n in 0..MAX_FLOWS as u16 {
            m.select(PEER, flow(n), EPOCH, 0).unwrap();
        }
        assert_eq!(m.flow_count(), MAX_FLOWS);
        assert!(matches!(
            m.select(PEER, flow(MAX_FLOWS as u16), EPOCH, 0),
            Err(Error::Invalid("FLOW_RESOURCE_LIMITED"))
        ));
        // Expired leases and bindings are reaped, so both tables recover on their own.
        m.tick(2_000_000);
        assert_eq!((m.path_count(), m.flow_count()), (0, 0));
        m.ready(
            ReadyPath {
                validated_at: 2_000_000,
                expires_at: 3_000_000,
                ..view(1, TransportKind::Udp4, 1_000)
            },
            2_000_000,
        )
        .unwrap();
        assert_eq!(
            m.select(PEER, flow(0), EPOCH, 2_000_000).unwrap().path,
            path_id(1)
        );
    }

    #[test]
    fn public_scope_and_unknown_path_id_are_refused() {
        assert!(matches!(
            Manager::new(NET, NetScope::ControlledPublic),
            Err(Error::Invalid("PUBLIC_TEST_GATE_CLOSED"))
        ));
        assert!(Manager::new(NET, NetScope::IsolatedLab).is_ok());
        let mut m = manager();
        assert!(matches!(
            m.ready(
                ReadyPath {
                    path: [0; 16],
                    ..view(1, TransportKind::Udp4, 1_000)
                },
                0
            ),
            Err(Error::Invalid("BAD_READY_VIEW"))
        ));
        m.ready(view(1, TransportKind::Udp4, 1_000), 0).unwrap();
        // The same PathID cannot be re-pointed at another peer or epoch.
        assert!(matches!(
            m.ready(
                ReadyPath {
                    epoch: [4; 16],
                    ..view(1, TransportKind::Udp4, 1_000)
                },
                0
            ),
            Err(Error::Invalid("IMMUTABLE_PATH"))
        ));
        assert!(!m.invalidate([5; 16], 0));
    }
    #[test]
    fn local_policy_priority_is_separate_from_rtt_and_keeps_the_existing_move_cooldown() {
        let mut m = Manager::new(NET, NetScope::LoopbackLab).unwrap();
        m.ready(view(0, TransportKind::Udp4, 0), 0).unwrap();
        m.prioritize(path_id(0), 3).unwrap();
        assert_eq!(m.select(PEER, flow(42), EPOCH, 0).unwrap().path, path_id(0));
        m.ready(view(1, TransportKind::Udp4, 0), 0).unwrap();
        m.prioritize(path_id(1), 1).unwrap();
        assert_eq!(
            m.select(PEER, flow(42), EPOCH, 199).unwrap().path,
            path_id(0)
        );
        assert_eq!(
            m.select(PEER, flow(42), EPOCH, 200).unwrap().path,
            path_id(1)
        );
    }

    #[test]
    fn flow_balance_splits_new_tcp_flows_evenly_and_keeps_them_sticky() {
        let mut m = balanced();
        ready_pair(&mut m, 10_000);
        let mut chosen = Vec::new();
        for port in 0..32u16 {
            let key = flow6(port);
            chosen.push((key, m.select(PEER, key, EPOCH, 0).unwrap().path));
        }
        let v4 = chosen
            .iter()
            .filter(|(_, path)| *path == path_id(1))
            .count();
        let v6 = chosen
            .iter()
            .filter(|(_, path)| *path == path_id(2))
            .count();
        assert_eq!((v4, v6), (16, 16));
        for (key, path) in chosen {
            assert_eq!(m.select(PEER, key, EPOCH, 1).unwrap().path, path);
        }
        assert_eq!(m.flow_bindings().len(), 32);
    }

    #[test]
    fn flow_balance_honors_weight_ratios_for_new_flows() {
        let mut m = balanced();
        ready_pair(&mut m, 10_000);
        m.set_weight(path_id(1), 4).unwrap();
        m.set_weight(path_id(2), 1).unwrap();
        let mut v4 = 0;
        let mut v6 = 0;
        for port in 0..40u16 {
            if m.select(PEER, flow6(port), EPOCH, 0).unwrap().path == path_id(1) {
                v4 += 1;
            } else {
                v6 += 1;
            }
        }
        assert_eq!((v4, v6), (32, 8));
    }

    #[test]
    fn live_flow_ignores_quality_priority_and_weight_updates() {
        let mut m = balanced();
        ready_pair(&mut m, 10_000);
        let key = flow6(1);
        let chosen = m.select(PEER, key, EPOCH, 0).unwrap().path;
        let other = if chosen == path_id(1) {
            path_id(2)
        } else {
            path_id(1)
        };
        m.set_weight(chosen, 1).unwrap();
        m.set_weight(other, 64).unwrap();
        m.prioritize(chosen, 10).unwrap();
        m.prioritize(other, 0).unwrap();
        m.ready(
            ReadyPath {
                rtt_us: Some(900_000),
                loss_ppm: Some(1_000_000),
                ..view(1, TransportKind::Udp4, 10_000)
            },
            1,
        )
        .unwrap();
        m.ready(
            ReadyPath {
                rtt_us: Some(1_000),
                loss_ppm: Some(0),
                ..view(2, TransportKind::Udp6, 10_000)
            },
            1,
        )
        .unwrap();
        assert_eq!(m.select(PEER, key, EPOCH, 1).unwrap().path, chosen);
        assert_eq!(m.select(PEER, flow6(2), EPOCH, 1).unwrap().path, other);
    }

    #[test]
    fn flow_balance_fails_over_and_never_uses_a_cooling_path() {
        let mut m = balanced();
        ready_pair(&mut m, 1_000);
        m.set_weight(path_id(1), 8).unwrap();
        let key = flow6(1);
        assert_eq!(m.select(PEER, key, EPOCH, 0).unwrap().path, path_id(1));
        assert!(m.invalidate(path_id(1), 10));
        assert!(!m.weights.contains_key(&path_id(1)));
        assert_eq!(m.select(PEER, key, EPOCH, 10).unwrap().path, path_id(2));
        m.ready(view(1, TransportKind::Udp4, 1_000), 10).unwrap();
        assert_eq!(
            m.select(PEER, flow6(2), EPOCH, 10 + COOLDOWN_MS - 1)
                .unwrap()
                .path,
            path_id(2)
        );
        assert_eq!(
            m.select(PEER, flow6(3), EPOCH, 10 + COOLDOWN_MS)
                .unwrap()
                .path,
            path_id(1)
        );
    }

    #[test]
    fn unknown_quality_is_not_fabricated_as_zero() {
        let unknown = ReadyPath {
            rtt_us: None,
            loss_ppm: None,
            ..view(1, TransportKind::Udp4, 1_000)
        };
        assert_eq!(cost(&unknown), 100_000);
        assert_eq!(unknown.loss_ppm, None);
        let mut m = manager();
        m.ready(unknown, 0).unwrap();
        m.ready(view(2, TransportKind::Udp6, 50_000), 0).unwrap();
        assert_eq!(m.select(PEER, flow6(1), EPOCH, 0).unwrap().path, path_id(2));
        assert_eq!(
            cost(&ReadyPath {
                loss_ppm: None,
                ..view(3, TransportKind::Udp4, 10_000)
            }),
            10_000
        );
    }

    #[test]
    fn mode_and_weight_validation_refuse_bad_state_and_live_switches() {
        let mut m = manager();
        ready_pair(&mut m, 1_000);
        assert!(matches!(
            m.set_weight(path_id(9), 1),
            Err(Error::Invalid("NO_VALIDATED_PATH"))
        ));
        assert!(matches!(
            m.set_weight(path_id(1), 0),
            Err(Error::Invalid("BAD_PATH_WEIGHT"))
        ));
        assert!(matches!(
            m.set_weight(path_id(1), 65),
            Err(Error::Invalid("BAD_PATH_WEIGHT"))
        ));
        m.set_weight(path_id(1), 64).unwrap();
        assert_eq!(m.mode(), ScheduleMode::Failover);
        assert_eq!(m.mode().as_str(), "failover");
        m.set_mode(ScheduleMode::Failover).unwrap();
        m.set_mode(ScheduleMode::FlowBalance).unwrap();
        assert_eq!(m.mode().as_str(), "flow_balance");
        let key = flow6(7);
        let chosen = m.select(PEER, key, EPOCH, 0).unwrap().path;
        assert!(matches!(
            m.set_mode(ScheduleMode::Failover),
            Err(Error::Invalid("SCHEDULER_BUSY"))
        ));
        m.set_mode(ScheduleMode::FlowBalance).unwrap();
        assert_eq!(m.flow_bindings(), vec![(key, chosen)]);
        m.set_weight(path_id(1), 1).unwrap();
        m.set_weight(path_id(2), 64).unwrap();
        assert_eq!(m.select(PEER, key, EPOCH, 1).unwrap().path, chosen);
    }
}
