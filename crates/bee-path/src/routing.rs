//! Bounded multi-hop planning over one caller-verified topology snapshot.
//!
//! The snapshot is a local DTO supplied by the topology library, which already proved
//! that each edge is a bidirectional, both-ends-verified `Up` link; this module trusts
//! the shape of that input but re-applies membership authorization: the source and the
//! target need the DATA grant, every intermediate hop needs the Relay grant, and an
//! unauthorized relay is silently excluded from the search rather than patched around.
//!
//! A plan is only a hint. It allocates no PathID, Label, Key, Counter or Session, and
//! the runtime must still install it through the existing PATH state machine and let
//! each hop confirm its own local adjacency, ACL, HopAuth epoch and READY. The first-hop
//! transport list is a per-hop preference set, never a claim of aggregated bandwidth.
use bee_core::RpcFailure;
use bee_core::path_policy::{Family, Origin, PathFamily, RoutePolicy, allows_family};
use bee_core::topology::{CrossAdjacency, GraphSnapshot};
use bee_core::{Error, NetworkId, NodeId, Result, transport::TransportKind};
use std::collections::{BTreeMap, BTreeSet};

/// Bound on nodes accepted in one graph snapshot.
pub const MAX_NODES: usize = 128;
/// Bound on links accepted in one graph snapshot.
pub const MAX_LINKS: usize = 2048;
/// Bound on nodes in one planned route, source and target included.
pub const MAX_ROUTE_NODES: usize = 8;
/// Bound on routes returned: the primary plus one standby with different internal relays.
pub const MAX_ROUTES: usize = 2;
/// Upper bound the signed Link record ABI allows for one link cost.
pub const MAX_LINK_COST: u32 = 1_000_000;

/// Constraints for one planning decision, independent of READY-path scheduling.
/// `None` means no route rule, preserving historical cost-based primary and standby selection.
/// This differs from `Some(PreferDirect)`, which returns only direct routes when available
/// and otherwise returns relay routes with `DIRECT_PREFERENCE_FALLBACK`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlanConstraints {
    pub route: Option<RoutePolicy>,
    pub family: PathFamily,
    pub rule_origin: Origin,
    /// Explicit local ordering, ahead of interface and governance preferences.
    pub local_preference: Option<RoutePolicy>,
    /// Soft preference on both endpoint transports; `Any` means no preference.
    pub interface_preference: PathFamily,
    pub governance_preference: Option<RoutePolicy>,
}

impl Default for PlanConstraints {
    fn default() -> Self {
        Self {
            route: None,
            family: PathFamily::Any,
            rule_origin: Origin::Local,
            local_preference: None,
            interface_preference: PathFamily::Any,
            governance_preference: None,
        }
    }
}

impl PlanConstraints {
    fn preferences(self) -> (Option<RoutePolicy>, Option<RoutePolicy>) {
        let soft = self
            .route
            .filter(|route| matches!(route, RoutePolicy::PreferDirect | RoutePolicy::PreferRelay));
        match self.rule_origin {
            Origin::Local | Origin::LocalAndGovernance => {
                (self.local_preference.or(soft), self.governance_preference)
            }
            Origin::Governance | Origin::GovernanceDowngraded => {
                (self.local_preference, self.governance_preference.or(soft))
            }
        }
    }

    fn no_path<T>(self) -> Result<Vec<T>> {
        match self.route {
            Some(RoutePolicy::DirectOnly) => {
                Err(Error::Path(bee_core::PathError::PolicyNoDirectPath))
            }
            Some(RoutePolicy::RelayOnly) => {
                Err(Error::Path(bee_core::PathError::PolicyNoRelayPath))
            }
            _ => Ok(Vec::new()),
        }
    }
}

/// One route the runtime may hand to the existing PATH installer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedRoute {
    /// Source to target, simple, never longer than [`MAX_ROUTE_NODES`].
    pub hops: Vec<NodeId>,
    /// Sum of the per-hop costs used for selection; not a latency prediction.
    pub cost: u64,
    /// Allowed first-hop transports, deduplicated and in enum order.
    /// Hard family constraints filter this list; middle-hop families remain unrestricted.
    pub first_transports: Vec<TransportKind>,
    pub rule_origin: Origin,
    pub fallback_reason: Option<&'static str>,
    /// Selected first-hop family. Hard family rules also constrain the final hop.
    pub selected_family: Family,
}

/// 跨网规划输入；各网络的拓扑独立保存，跨网邻接由调用方验证。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossGraph {
    /// NetworkId 到对应的本网拓扑。
    pub networks: BTreeMap<NetworkId, GraphSnapshot>,
    /// 双方已确认的跨网邻接。
    pub cross: CrossAdjacency,
}

/// 路径中相邻两个节点之间的链路。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlannedLink {
    /// 本网成员之间的链路。
    Member { network: NetworkId },
    /// 从一个网络到另一个网络的已确认直连。
    Cross {
        from_network: NetworkId,
        to_network: NetworkId,
        peering: [u8; 16],
        transport: TransportKind,
    },
}

/// 跨网规划结果，`links[i]` 对应 `route.hops[i..=i + 1]`。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossPlannedRoute {
    /// 沿用本网规划结果的代价、传输和策略字段。
    pub route: PlannedRoute,
    /// 路径每一跳的网络和跨网链路信息。
    pub links: Vec<PlannedLink>,
}

mod cross;

/// Pure planner for one NetworkID. It holds no graph and no protocol state.
#[derive(Clone, Copy, Debug)]
pub struct Planner {
    network: NetworkId,
}

impl Planner {
    /// A zero NetworkID is not a network this node could ever be authorized in.
    pub fn new(network: NetworkId) -> Result<Self> {
        if network == [0; 6] {
            return Err(Error::Path(bee_core::PathError::BadNetwork));
        }
        Ok(Self { network })
    }

    fn checked_adjacency(
        &self,
        graph: &GraphSnapshot,
        source: NodeId,
        target: NodeId,
        family: PathFamily,
    ) -> Result<Option<Adjacency>> {
        if graph.network != self.network {
            return Err(Error::Path(bee_core::PathError::NetworkDenied));
        }
        // Sizing is checked before any per-record validation so a large graph is refused
        // without being walked.
        if graph.nodes.len() > MAX_NODES || graph.links.len() > MAX_LINKS {
            return Err(Error::Path(bee_core::PathError::ResourceLimited));
        }
        if source == [0; 32] || target == [0; 32] {
            return Err(Error::Path(bee_core::PathError::BadEndpoint));
        }
        if source == target {
            return Err(Error::Path(bee_core::PathError::SelfPath));
        }
        for (key, view) in &graph.nodes {
            if *key == [0; 32] || view.id != *key {
                return Err(Error::Path(bee_core::PathError::BadGraph));
            }
        }
        let Some(source_view) = graph.nodes.get(&source) else {
            return Ok(None);
        };
        let Some(target_view) = graph.nodes.get(&target) else {
            return Ok(None);
        };
        if !source_view.data || !target_view.data {
            return Err(Error::Rpc(RpcFailure::DataDenied));
        }
        Adjacency::build(graph, source, target, family).map(Some)
    }

    /// 返回当前图中指定简单路径的代价；硬路由规则或边不允许时返回 None。
    pub fn cost_for_hops(
        &self,
        graph: &GraphSnapshot,
        hops: &[NodeId],
        constraints: PlanConstraints,
    ) -> Result<Option<u64>> {
        if !(2..=MAX_ROUTE_NODES).contains(&hops.len()) {
            return Ok(None);
        }
        let source = hops[0];
        let target = hops[hops.len() - 1];
        let Some(adjacency) = self.checked_adjacency(graph, source, target, constraints.family)?
        else {
            return Ok(None);
        };
        let direct = hops.len() == 2;
        if matches!(constraints.route, Some(RoutePolicy::DirectOnly)) && !direct
            || matches!(constraints.route, Some(RoutePolicy::RelayOnly)) && direct
        {
            return Ok(None);
        }
        let mut visited = BTreeSet::new();
        if !hops.iter().all(|hop| visited.insert(*hop)) {
            return Ok(None);
        }
        let mut cost = 0u64;
        for pair in hops.windows(2) {
            let Some(edge) = adjacency
                .edges
                .get(&pair[0])
                .and_then(|next| next.get(&pair[1]))
            else {
                return Ok(None);
            };
            cost += u64::from(edge.cost);
        }
        Ok(Some(cost))
    }

    /// Primary route plus, when it exists, a standby that shares no internal relay.
    ///
    /// No route yields an empty vector unless a hard route rule applies, in which case
    /// `POLICY_NO_DIRECT_PATH` or `POLICY_NO_RELAY_PATH` explains the failed constraint.
    pub fn plan(
        &self,
        graph: &GraphSnapshot,
        source: NodeId,
        target: NodeId,
        constraints: PlanConstraints,
    ) -> Result<Vec<PlannedRoute>> {
        let Some(adjacency) = self.checked_adjacency(graph, source, target, constraints.family)?
        else {
            return constraints.no_path();
        };
        let search = Search {
            adjacency: &adjacency,
            source,
            target,
            constraints,
        };
        let no_bans = BTreeSet::new();
        let Some(primary) = search.best(&no_bans, None) else {
            return constraints.no_path();
        };
        let mut routes = Vec::with_capacity(MAX_ROUTES);
        let direct = primary.prefix.hops.len() == 2;
        let (local, governance) = constraints.preferences();
        let preferred = local.or(governance);
        let fallback = preferred.filter(|route| route_penalty(Some(*route), direct) != 0);
        let fallback_reason = fallback.map(|route| match route {
            RoutePolicy::PreferDirect | RoutePolicy::DirectOnly => "DIRECT_PREFERENCE_FALLBACK",
            RoutePolicy::PreferRelay | RoutePolicy::RelayOnly => "RELAY_PREFERENCE_FALLBACK",
        });
        let banned: BTreeSet<NodeId> = primary.prefix.hops[1..primary.prefix.hops.len() - 1]
            .iter()
            .copied()
            .collect();
        // Once a preference selects a route class, backups must not silently defeat it.
        let standby_class = if preferred.is_some() {
            Some(direct)
        } else if direct {
            Some(false)
        } else {
            None
        };
        routes.push(adjacency.route(primary, constraints, fallback_reason));
        if (!direct || standby_class != Some(true))
            && let Some(standby) = search.best(&banned, standby_class)
        {
            routes.push(adjacency.route(standby, constraints, fallback_reason));
        }
        Ok(routes)
    }
}

/// One logical edge after collapsing parallel link records: the cheapest record sets the
/// edge cost, while every record's transport stays available as a first-hop alternative.
struct Edge {
    cost: u32,
    transports: BTreeSet<TransportKind>,
}

/// NodeID to NodeID map of logical edges, keyed only by NodeID so iteration order is
/// stable and the answer never depends on record arrival order.
type Edges = BTreeMap<NodeId, BTreeMap<NodeId, Edge>>;

/// Weighted, undirected-by-construction view of the snapshot, limited to authorized nodes.
struct Adjacency {
    edges: Edges,
}

impl Adjacency {
    fn build(
        graph: &GraphSnapshot,
        source: NodeId,
        target: NodeId,
        family: PathFamily,
    ) -> Result<Self> {
        let mut edges = Edges::new();
        for link in &graph.links {
            if link.a == [0; 32]
                || link.b == [0; 32]
                || link.a == link.b
                || link.cost == 0
                || link.cost > MAX_LINK_COST
            {
                return Err(Error::Path(bee_core::PathError::BadGraph));
            }
            // A dangling endpoint means the snapshot is not the verified graph it claims.
            let a = graph
                .nodes
                .get(&link.a)
                .ok_or(Error::Path(bee_core::PathError::BadGraph))?;
            let b = graph
                .nodes
                .get(&link.b)
                .ok_or(Error::Path(bee_core::PathError::BadGraph))?;
            if !(a.relay || a.id == source || a.id == target)
                || !(b.relay || b.id == source || b.id == target)
            {
                continue;
            }
            if (a.id == source || b.id == source || a.id == target || b.id == target)
                && !family_allows(family, link.transport)
            {
                continue;
            }
            insert(&mut edges, a.id, b.id, link.transport, link.cost);
            // The topology library only publishes edges both ends confirmed as Up.
            insert(&mut edges, b.id, a.id, link.transport, link.cost);
        }
        Ok(Self { edges })
    }

    fn route(
        &self,
        candidate: Candidate,
        constraints: PlanConstraints,
        fallback_reason: Option<&'static str>,
    ) -> PlannedRoute {
        let Prefix { cost, hops } = candidate.prefix;
        let first_transports = self
            .edges
            .get(&hops[0])
            .and_then(|next| next.get(&hops[1]))
            .map(|edge| edge.transports.iter().copied().collect::<Vec<_>>())
            .unwrap_or_default();
        let selected_family = match candidate.family {
            PathFamily::Ipv4Only => Family::Ipv4,
            PathFamily::Ipv6Only => Family::Ipv6,
            PathFamily::Any => transport_family(first_transports[0]),
        };
        PlannedRoute {
            hops,
            cost,
            first_transports,
            rule_origin: constraints.rule_origin,
            fallback_reason,
            selected_family,
        }
    }
}

fn insert(edges: &mut Edges, from: NodeId, to: NodeId, transport: TransportKind, cost: u32) {
    let edge = edges.entry(from).or_default().entry(to).or_insert(Edge {
        cost,
        transports: BTreeSet::new(),
    });
    edge.cost = edge.cost.min(cost);
    edge.transports.insert(transport);
}

/// One partial route: cost accumulated so far and the NodeID sequence that produced it.
#[derive(Clone)]
struct Prefix {
    cost: u64,
    hops: Vec<NodeId>,
}

impl Prefix {
    /// Cheapest first, then the lexicographically smaller NodeID sequence, so the answer
    /// never depends on the order records were received in.
    fn better_than(&self, other: &Self) -> bool {
        (self.cost, &self.hops) < (other.cost, &other.hops)
    }
}

fn transport_family(transport: TransportKind) -> Family {
    match transport {
        TransportKind::Udp4 | TransportKind::Tcp4 => Family::Ipv4,
        TransportKind::Udp6 | TransportKind::Tcp6 => Family::Ipv6,
    }
}

fn family_allows(family: PathFamily, transport: TransportKind) -> bool {
    allows_family(family, transport_family(transport))
}

fn route_penalty(preference: Option<RoutePolicy>, direct: bool) -> u8 {
    match preference {
        Some(RoutePolicy::PreferDirect | RoutePolicy::DirectOnly) => u8::from(!direct),
        Some(RoutePolicy::PreferRelay | RoutePolicy::RelayOnly) => u8::from(direct),
        None => 0,
    }
}

struct Candidate {
    prefix: Prefix,
    family: PathFamily,
    rank: (u8, u8, u8),
}

struct Search<'a> {
    adjacency: &'a Adjacency,
    source: NodeId,
    target: NodeId,
    constraints: PlanConstraints,
}

impl Search<'_> {
    fn best(&self, banned: &BTreeSet<NodeId>, class: Option<bool>) -> Option<Candidate> {
        let (local, governance) = self.constraints.preferences();
        let mut best: Option<Candidate> = None;
        for direct in [true, false] {
            if class.is_some_and(|required| required != direct)
                || matches!(self.constraints.route, Some(RoutePolicy::DirectOnly)) && !direct
                || matches!(self.constraints.route, Some(RoutePolicy::RelayOnly)) && direct
            {
                continue;
            }
            // Separate bounded searches preserve the cheapest prefix for each family
            // preference instead of discarding it behind a cheaper wrong-family prefix.
            for preferred in [true, false] {
                let family = if preferred {
                    self.constraints.interface_preference
                } else {
                    PathFamily::Any
                };
                if preferred && family == PathFamily::Any {
                    continue;
                }
                let Some(prefix) = shortest(self, banned, direct, family) else {
                    continue;
                };
                let candidate = Candidate {
                    prefix,
                    family,
                    rank: (
                        route_penalty(local, direct),
                        u8::from(
                            !preferred && self.constraints.interface_preference != PathFamily::Any,
                        ),
                        route_penalty(governance, direct),
                    ),
                };
                if best.as_ref().is_none_or(|kept| {
                    (
                        candidate.rank,
                        candidate.prefix.cost,
                        &candidate.prefix.hops,
                    ) < (kept.rank, kept.prefix.cost, &kept.prefix.hops)
                }) {
                    best = Some(candidate);
                }
                // A preferred-family candidate dominates the unrestricted candidate
                // within this route class regardless of cost.
                break;
            }
        }
        best
    }
}

/// Cheapest route within the hop budget, ties broken by the NodeID sequence.
///
/// Layered by hop count instead of one global shortest path: a global optimum that needs
/// more than [`MAX_ROUTE_NODES`] nodes must not hide a legal shorter alternative.
///
/// Keep the cheapest walk per (layer, node). Every edge has positive cost, so the best
/// walk across all allowed layers cannot contain a cycle: removing it would yield a
/// strictly cheaper allowed walk. No path-dependent visited-set pruning is needed.
fn shortest(
    search: &Search<'_>,
    banned: &BTreeSet<NodeId>,
    direct: bool,
    family: PathFamily,
) -> Option<Prefix> {
    let Search {
        adjacency,
        source,
        target,
        ..
    } = *search;
    if direct {
        let edge = adjacency.edges.get(&source)?.get(&target)?;
        return edge
            .transports
            .iter()
            .any(|kind| family_allows(family, *kind))
            .then(|| Prefix {
                cost: u64::from(edge.cost),
                hops: vec![source, target],
            });
    }
    // Layer 0 holds only the source; every later layer holds one cheap prefix per node.
    let mut layer: BTreeMap<NodeId, Prefix> = BTreeMap::from([(
        source,
        Prefix {
            cost: 0,
            hops: vec![source],
        },
    )]);
    let mut best: Option<Prefix> = None;
    for _ in 0..MAX_ROUTE_NODES - 1 {
        let mut next: BTreeMap<NodeId, Prefix> = BTreeMap::new();
        for (node, prefix) in &layer {
            // The target ends a route; exploring beyond it would only add cost.
            if *node == target {
                continue;
            }
            let Some(neighbors) = adjacency.edges.get(node) else {
                continue;
            };
            for (neighbor, edge) in neighbors {
                if *neighbor == source
                    || banned.contains(neighbor)
                    || (!direct && *node == source && *neighbor == target)
                    || ((*node == source || *neighbor == target)
                        && !edge
                            .transports
                            .iter()
                            .any(|kind| family_allows(family, *kind)))
                {
                    continue;
                }
                let mut hops = prefix.hops.clone();
                hops.push(*neighbor);
                let candidate = Prefix {
                    cost: prefix.cost + u64::from(edge.cost),
                    hops,
                };
                if next
                    .get(neighbor)
                    .is_none_or(|kept| candidate.better_than(kept))
                {
                    next.insert(*neighbor, candidate);
                }
            }
        }
        // A route ending exactly at this layer; every later layer only adds cost.
        if let Some(found) = next.get(&target)
            && best.as_ref().is_none_or(|kept| found.better_than(kept))
        {
            best = Some(found.clone());
        }
        if next.is_empty() {
            break;
        }
        layer = next;
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use bee_core::topology::{LinkView, NodeView};

    // Every fixture below is a hand-written simulated snapshot, not a measurement and
    // not evidence that any of these links exists on real hardware.
    const NET: NetworkId = [7; 6];

    fn id(n: u8) -> NodeId {
        [n; 32]
    }

    fn hops(n: &[u8]) -> Vec<NodeId> {
        n.iter().copied().map(id).collect()
    }

    fn view(n: u8, relay: bool, data: bool) -> NodeView {
        NodeView {
            id: id(n),
            relay,
            data,
            boot: [n; 16],
        }
    }

    fn link(a: u8, b: u8, transport: TransportKind, cost: u32) -> LinkView {
        LinkView {
            a: id(a),
            b: id(b),
            transport,
            cost,
        }
    }

    /// Source and target are DATA members; every other listed node is a Relay.
    fn graph(nodes: &[u8], source: u8, target: u8, links: Vec<LinkView>) -> GraphSnapshot {
        let mut map = BTreeMap::new();
        for n in nodes {
            let v = view(*n, *n != source && *n != target, true);
            map.insert(v.id, v);
        }
        GraphSnapshot {
            network: NET,
            nodes: map,
            links,
        }
    }

    fn planner() -> Planner {
        Planner::new(NET).unwrap()
    }

    fn plan(g: &GraphSnapshot, source: u8, target: u8) -> Vec<PlannedRoute> {
        planner()
            .plan(g, id(source), id(target), PlanConstraints::default())
            .unwrap()
    }

    #[test]
    fn a_cheapest_direct_route_gets_a_multi_hop_standby() {
        let g = graph(
            &[1, 2, 3],
            1,
            2,
            vec![
                link(1, 2, TransportKind::Udp4, 4),
                link(1, 2, TransportKind::Udp6, 4),
                link(1, 3, TransportKind::Udp4, 2),
                link(3, 2, TransportKind::Udp4, 4),
            ],
        );
        let routes = plan(&g, 1, 2);
        assert_eq!(routes.len(), 2);
        // The direct edge is cheapest, so it wins outright; both families are offered.
        assert_eq!(routes[0].hops, hops(&[1, 2]));
        assert_eq!(routes[0].cost, 4);
        assert_eq!(
            routes[0].first_transports,
            vec![TransportKind::Udp4, TransportKind::Udp6]
        );
        // An empty internal-relay exclusion would re-plan the same edge, so the standby
        // must skip the primary edge itself and become a real multi-hop route.
        assert_eq!(routes[1].hops, hops(&[1, 3, 2]));
        assert_eq!(routes[1].cost, 6);
    }

    #[test]
    fn a_cost_tie_is_broken_by_the_node_id_sequence() {
        // Direct 1-5 and relay 1-3-5 both cost 2. The frozen tie-break is the NodeID
        // sequence, so relay 3 wins the primary slot and the equal-cost direct edge becomes
        // the standby; the choice must not depend on hop count or record order.
        let g = graph(
            &[1, 3, 5],
            1,
            5,
            vec![
                link(1, 5, TransportKind::Udp4, 2),
                link(1, 3, TransportKind::Udp4, 1),
                link(3, 5, TransportKind::Udp4, 1),
            ],
        );
        let routes = plan(&g, 1, 5);
        assert_eq!(routes[0].hops, hops(&[1, 3, 5]));
        assert_eq!(routes[0].cost, 2);
        assert_eq!(routes[1].hops, hops(&[1, 5]));
        assert_eq!(routes[1].cost, 2);
        // A strictly cheaper direct edge still wins outright, with the relay as standby.
        let mut cheaper = g;
        cheaper.links[0].cost = 1;
        let routes = plan(&cheaper, 1, 5);
        assert_eq!(routes[0].hops, hops(&[1, 5]));
        assert_eq!(routes[1].hops, hops(&[1, 3, 5]));
    }

    #[test]
    fn a_cheaper_multi_hop_route_beats_a_direct_one_and_the_direct_edge_is_the_standby() {
        let g = graph(
            &[1, 2, 3, 4],
            1,
            2,
            vec![
                link(1, 2, TransportKind::Udp4, 100),
                link(1, 3, TransportKind::Udp4, 3),
                link(3, 4, TransportKind::Udp4, 2),
                link(4, 2, TransportKind::Udp4, 2),
            ],
        );
        let routes = plan(&g, 1, 2);
        assert_eq!(routes[0].hops, hops(&[1, 3, 4, 2]));
        assert_eq!(routes[0].cost, 7);
        assert_eq!(routes[1].hops, hops(&[1, 2]));
        assert_eq!(routes[1].cost, 100);
    }

    #[test]
    fn the_standby_never_reuses_an_internal_relay_of_the_primary() {
        let g = graph(
            &[1, 2, 3, 4, 5],
            1,
            2,
            vec![
                link(1, 3, TransportKind::Udp4, 1),
                link(3, 2, TransportKind::Udp4, 1),
                link(1, 4, TransportKind::Udp4, 2),
                link(4, 5, TransportKind::Udp4, 2),
                link(5, 2, TransportKind::Udp4, 2),
            ],
        );
        let routes = plan(&g, 1, 2);
        assert_eq!(routes[0].hops, hops(&[1, 3, 2]));
        assert_eq!(routes[0].cost, 2);
        assert_eq!(routes[1].hops, hops(&[1, 4, 5, 2]));
        assert_eq!(routes[1].cost, 6);
        // No route may repeat a node, and the standby must not reuse relay 3.
        assert_eq!(routes[1].hops.iter().filter(|h| **h == id(3)).count(), 0);
    }

    #[test]
    fn an_unauthorized_relay_is_excluded_instead_of_being_planned() {
        let mut map = BTreeMap::new();
        map.insert(id(1), view(1, false, true));
        map.insert(id(2), view(2, false, true));
        // Node 3 is a member with DATA but without the Relay grant.
        map.insert(id(3), view(3, false, true));
        let mut g = GraphSnapshot {
            network: NET,
            nodes: map,
            links: vec![
                link(1, 3, TransportKind::Udp4, 1),
                link(3, 2, TransportKind::Udp4, 1),
            ],
        };
        assert!(plan(&g, 1, 2).is_empty());
        // With a direct edge the unprivileged node simply never appears.
        g.links.push(link(1, 2, TransportKind::Udp4, 10));
        let routes = plan(&g, 1, 2);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].hops, hops(&[1, 2]));
    }

    #[test]
    fn isolated_endpoints_revoked_members_and_missing_nodes_have_no_route() {
        // No links at all: an isolated source produces no plan, not an error.
        let g = graph(&[1, 2], 1, 2, Vec::new());
        assert!(plan(&g, 1, 2).is_empty());
        // A revoked target keeps no DATA grant and must fail closed.
        let mut map = BTreeMap::new();
        map.insert(id(1), view(1, false, true));
        map.insert(id(2), view(2, false, false));
        let revoked = GraphSnapshot {
            network: NET,
            nodes: map,
            links: vec![link(1, 2, TransportKind::Udp4, 1)],
        };
        assert!(matches!(
            planner().plan(&revoked, id(1), id(2), PlanConstraints::default()),
            Err(Error::Rpc(RpcFailure::DataDenied))
        ));
        // A revoked source is refused the same way, even with a reachable target.
        assert!(matches!(
            planner().plan(&revoked, id(2), id(1), PlanConstraints::default()),
            Err(Error::Rpc(RpcFailure::DataDenied))
        ));
        // A source that is not in the snapshot cannot be routed from.
        assert!(plan(&graph(&[2], 1, 2, Vec::new()), 1, 2).is_empty());
    }
    #[test]
    fn foreign_networks_and_malformed_endpoints_are_refused() {
        assert!(matches!(
            Planner::new([0; 6]),
            Err(Error::Path(bee_core::PathError::BadNetwork))
        ));
        let mut g = graph(&[1, 2], 1, 2, vec![link(1, 2, TransportKind::Udp4, 1)]);
        g.network = [8; 6];
        assert!(matches!(
            planner().plan(&g, id(1), id(2), PlanConstraints::default()),
            Err(Error::Path(bee_core::PathError::NetworkDenied))
        ));
        let g = graph(&[1, 2], 1, 2, vec![link(1, 2, TransportKind::Udp4, 1)]);
        assert!(matches!(
            planner().plan(&g, [0; 32], id(2), PlanConstraints::default()),
            Err(Error::Path(bee_core::PathError::BadEndpoint))
        ));
        assert!(matches!(
            planner().plan(&g, id(1), id(1), PlanConstraints::default()),
            Err(Error::Path(bee_core::PathError::SelfPath))
        ));
    }

    #[test]
    fn cycles_are_pruned_and_never_returned() {
        let g = graph(
            &[1, 2, 3, 4],
            1,
            4,
            vec![
                link(1, 2, TransportKind::Udp4, 1),
                link(2, 3, TransportKind::Udp4, 1),
                link(3, 1, TransportKind::Udp4, 1),
                link(3, 4, TransportKind::Udp4, 1),
                link(1, 4, TransportKind::Udp4, 100),
            ],
        );
        let routes = plan(&g, 1, 4);
        // The cycle 1-2-3-1 loses to the cheap 1-3-4 walk; no node is ever revisited.
        assert_eq!(routes[0].hops, hops(&[1, 3, 4]));
        assert_eq!(routes[0].cost, 2);
        // Excluding relay 3 leaves only the expensive direct edge.
        assert_eq!(routes[1].hops, hops(&[1, 4]));
        assert_eq!(routes[1].cost, 100);
        for route in &routes {
            let unique: BTreeSet<NodeId> = route.hops.iter().copied().collect();
            assert_eq!(unique.len(), route.hops.len(), "route repeats a node");
        }
    }

    #[test]
    fn a_nine_node_route_is_over_budget_even_when_it_is_the_only_one() {
        let chain = &[1u8, 2, 3, 4, 5, 6, 7, 8, 9];
        let links = chain
            .windows(2)
            .map(|pair| link(pair[0], pair[1], TransportKind::Udp4, 1))
            .collect();
        assert!(plan(&graph(chain, 1, 9, links), 1, 9).is_empty());
    }

    #[test]
    fn a_long_cheap_route_does_not_hide_a_legal_eight_node_route() {
        // The cheapest walk needs 10 nodes and must be dropped, not planned.
        let long = &[1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        // The legal alternative is exactly MAX_ROUTE_NODES long and costlier.
        let short = &[1u8, 11, 12, 13, 14, 15, 16, 10];
        let mut links = Vec::new();
        for pair in long.windows(2) {
            links.push(link(pair[0], pair[1], TransportKind::Udp4, 1));
        }
        for pair in short.windows(2) {
            links.push(link(pair[0], pair[1], TransportKind::Udp4, 2));
        }
        let mut nodes: Vec<u8> = long.iter().chain(short).copied().collect();
        nodes.sort_unstable();
        nodes.dedup();
        let g = graph(&nodes, 1, 10, links);
        let routes = plan(&g, 1, 10);
        assert_eq!(routes.len(), 1, "no standby fits once 11..16 are excluded");
        assert_eq!(routes[0].hops, hops(short));
        assert_eq!(routes[0].hops.len(), MAX_ROUTE_NODES);
        assert_eq!(routes[0].cost, 14);
    }

    #[test]
    fn cost_bounds_and_large_costs_stay_exact() {
        for bad in [0, MAX_LINK_COST + 1] {
            let g = graph(&[1, 2], 1, 2, vec![link(1, 2, TransportKind::Udp4, bad)]);
            assert!(matches!(
                planner().plan(&g, id(1), id(2), PlanConstraints::default()),
                Err(Error::Path(bee_core::PathError::BadGraph))
            ));
        }
        // Seven hops at the per-record maximum stay exact in u64.
        let chain = &[1u8, 2, 3, 4, 5, 6, 7, 8];
        let links = chain
            .windows(2)
            .map(|pair| link(pair[0], pair[1], TransportKind::Udp4, MAX_LINK_COST))
            .collect();
        let g = graph(chain, 1, 8, links);
        let routes = plan(&g, 1, 8);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].cost, 7 * u64::from(MAX_LINK_COST));
    }

    #[test]
    fn first_hop_transports_are_deduplicated_and_sorted() {
        let g = graph(
            &[1, 2],
            1,
            2,
            vec![
                link(1, 2, TransportKind::Udp6, 6),
                link(1, 2, TransportKind::Udp4, 9),
                link(1, 2, TransportKind::Udp4, 5),
            ],
        );
        let routes = plan(&g, 1, 2);
        assert_eq!(routes[0].cost, 5);
        assert_eq!(
            routes[0].first_transports,
            vec![TransportKind::Udp4, TransportKind::Udp6]
        );
    }

    #[test]
    fn plan_is_identical_for_reordered_records() {
        let build = |reverse: bool| {
            let mut links = vec![
                link(1, 3, TransportKind::Udp4, 2),
                link(3, 2, TransportKind::Udp4, 2),
                link(1, 4, TransportKind::Udp4, 4),
                link(4, 2, TransportKind::Udp4, 2),
                link(1, 2, TransportKind::Udp4, 8),
                link(1, 2, TransportKind::Udp6, 8),
            ];
            if reverse {
                links.reverse();
            }
            let order: [u8; 4] = if reverse { [4, 3, 2, 1] } else { [1, 2, 3, 4] };
            let mut map = BTreeMap::new();
            for n in &order {
                let v = view(*n, *n != 1 && *n != 2, true);
                map.insert(v.id, v);
            }
            GraphSnapshot {
                network: NET,
                nodes: map,
                links,
            }
        };
        // Same graph in both orders; the standby selection and its transport list must match.
        assert_eq!(plan(&build(false), 1, 2), plan(&build(true), 1, 2));
        let routes = plan(&build(false), 1, 2);
        assert_eq!(routes[0].hops, hops(&[1, 3, 2]));
        assert_eq!(routes[1].hops, hops(&[1, 4, 2]));
    }

    #[test]
    fn malformed_graphs_are_refused() {
        let base = |links: Vec<LinkView>| graph(&[1, 2], 1, 2, links);
        for links in [
            vec![link(1, 1, TransportKind::Udp4, 1)],
            vec![link(0, 2, TransportKind::Udp4, 1)],
            vec![link(1, 9, TransportKind::Udp4, 1)],
        ] {
            assert!(matches!(
                planner().plan(&base(links), id(1), id(2), PlanConstraints::default()),
                Err(Error::Path(bee_core::PathError::BadGraph))
            ));
        }
        // A node whose stored view disagrees with its map key is not a verified graph.
        let mut map = BTreeMap::new();
        map.insert(id(1), view(2, false, true));
        let mismatched = GraphSnapshot {
            network: NET,
            nodes: map,
            links: Vec::new(),
        };
        assert!(matches!(
            planner().plan(&mismatched, id(1), id(2), PlanConstraints::default()),
            Err(Error::Path(bee_core::PathError::BadGraph))
        ));
    }

    #[test]
    fn resource_bounds_fail_closed() {
        let max_nodes = u8::try_from(MAX_NODES).unwrap();
        let all: Vec<u8> = (1..=max_nodes).collect();
        // Exactly MAX_NODES is not growth: the snapshot is still planned.
        let full = graph(&all, 1, 2, vec![link(1, 2, TransportKind::Udp4, 1)]);
        assert_eq!(plan(&full, 1, 2).len(), 1);
        // One node past the bound is refused before any record is validated.
        let mut oversized = full;
        let extra = view(max_nodes + 1, true, true);
        oversized.nodes.insert(extra.id, extra);
        assert!(matches!(
            planner().plan(&oversized, id(1), id(2), PlanConstraints::default()),
            Err(Error::Path(bee_core::PathError::ResourceLimited))
        ));
        // Exactly MAX_LINKS parallel records stay within budget and collapse to one edge.
        let max_links = u32::try_from(MAX_LINKS).unwrap();
        let allowed: Vec<LinkView> = (0..max_links)
            .map(|n| link(1, 2, TransportKind::Udp4, 1 + (n % 2)))
            .collect();
        assert_eq!(plan(&graph(&[1, 2], 1, 2, allowed), 1, 2)[0].cost, 1);
        // One record past the bound is refused outright, before any edge is built.
        let too_many = graph(
            &[1, 2],
            1,
            2,
            (0..=max_links)
                .map(|n| link(1, 2, TransportKind::Udp4, 1 + (n % 2)))
                .collect(),
        );
        assert!(matches!(
            planner().plan(&too_many, id(1), id(2), PlanConstraints::default()),
            Err(Error::Path(bee_core::PathError::ResourceLimited))
        ));
    }

    fn constrained(g: &GraphSnapshot, route: RoutePolicy) -> Result<Vec<PlannedRoute>> {
        planner().plan(
            g,
            id(1),
            id(2),
            PlanConstraints {
                route: Some(route),
                ..PlanConstraints::default()
            },
        )
    }

    #[test]
    fn route_rules_choose_only_the_requested_class_and_explain_fallbacks() {
        let both = graph(
            &[1, 2, 3, 4],
            1,
            2,
            vec![
                link(1, 2, TransportKind::Udp4, 1),
                link(1, 3, TransportKind::Udp4, 1),
                link(3, 2, TransportKind::Udp4, 1),
                link(1, 4, TransportKind::Udp4, 2),
                link(4, 2, TransportKind::Udp4, 2),
            ],
        );
        for rule in [RoutePolicy::PreferDirect, RoutePolicy::DirectOnly] {
            let routes = constrained(&both, rule).unwrap();
            assert_eq!(routes.len(), 1);
            assert_eq!(routes[0].hops, hops(&[1, 2]));
            assert_eq!(routes[0].fallback_reason, None);
        }
        for rule in [RoutePolicy::PreferRelay, RoutePolicy::RelayOnly] {
            let routes = constrained(&both, rule).unwrap();
            assert_eq!(
                routes.iter().map(|r| r.hops.clone()).collect::<Vec<_>>(),
                vec![hops(&[1, 3, 2]), hops(&[1, 4, 2])]
            );
            assert!(routes.iter().all(|r| r.fallback_reason.is_none()));
        }
        let mut relay_only = both.clone();
        relay_only.links.remove(0);
        let routes = constrained(&relay_only, RoutePolicy::PreferDirect).unwrap();
        assert_eq!(routes.len(), 2);
        assert!(
            routes
                .iter()
                .all(|r| r.hops.len() >= 3
                    && r.fallback_reason == Some("DIRECT_PREFERENCE_FALLBACK"))
        );
        assert!(matches!(
            constrained(&relay_only, RoutePolicy::DirectOnly),
            Err(Error::Path(bee_core::PathError::PolicyNoDirectPath))
        ));
        let direct_only = graph(&[1, 2], 1, 2, vec![link(1, 2, TransportKind::Udp4, 1)]);
        let routes = constrained(&direct_only, RoutePolicy::PreferRelay).unwrap();
        assert_eq!(routes[0].hops, hops(&[1, 2]));
        assert_eq!(routes[0].fallback_reason, Some("RELAY_PREFERENCE_FALLBACK"));
        assert!(matches!(
            constrained(&direct_only, RoutePolicy::RelayOnly),
            Err(Error::Path(bee_core::PathError::PolicyNoRelayPath))
        ));
        let empty = graph(&[1, 2], 1, 2, vec![]);
        for rule in [RoutePolicy::PreferDirect, RoutePolicy::PreferRelay] {
            assert!(constrained(&empty, rule).unwrap().is_empty());
        }
        for g in [empty, graph(&[1], 1, 2, vec![])] {
            assert!(matches!(
                constrained(&g, RoutePolicy::DirectOnly),
                Err(Error::Path(bee_core::PathError::PolicyNoDirectPath))
            ));
            assert!(matches!(
                constrained(&g, RoutePolicy::RelayOnly),
                Err(Error::Path(bee_core::PathError::PolicyNoRelayPath))
            ));
        }
    }

    #[test]
    fn hard_families_filter_both_endpoints_but_not_middle_hops() {
        for (family, outer, middle, selected) in [
            (
                PathFamily::Ipv4Only,
                TransportKind::Tcp4,
                TransportKind::Udp6,
                Family::Ipv4,
            ),
            (
                PathFamily::Ipv6Only,
                TransportKind::Tcp6,
                TransportKind::Udp4,
                Family::Ipv6,
            ),
        ] {
            let mut g = graph(
                &[1, 2, 3, 4],
                1,
                2,
                vec![
                    link(1, 3, outer, 10),
                    link(3, 4, middle, 1),
                    link(4, 2, outer, 10),
                    link(1, 3, middle, 1),
                    link(4, 2, middle, 1),
                ],
            );
            let constraints = PlanConstraints {
                route: Some(RoutePolicy::RelayOnly),
                family,
                ..PlanConstraints::default()
            };
            let routes = planner().plan(&g, id(1), id(2), constraints).unwrap();
            assert_eq!(routes[0].hops, hops(&[1, 3, 4, 2]));
            assert_eq!(routes[0].cost, 21);
            assert_eq!(routes[0].first_transports, vec![outer]);
            assert_eq!(routes[0].selected_family, selected);
            for endpoint in [0, 2] {
                let removed = g.links.remove(endpoint);
                assert!(matches!(
                    planner().plan(&g, id(1), id(2), constraints),
                    Err(Error::Path(bee_core::PathError::PolicyNoRelayPath))
                ));
                g.links.insert(endpoint, removed);
            }
            let any = planner()
                .plan(&g, id(1), id(2), PlanConstraints::default())
                .unwrap();
            assert_eq!(any[0].cost, 3);
        }
    }

    #[test]
    fn family_filtering_precedes_route_preferences() {
        let g = graph(
            &[1, 2, 3],
            1,
            2,
            vec![
                link(1, 2, TransportKind::Udp6, 1),
                link(1, 3, TransportKind::Udp4, 1),
                link(3, 2, TransportKind::Udp4, 1),
            ],
        );
        let constraints = PlanConstraints {
            route: Some(RoutePolicy::PreferDirect),
            family: PathFamily::Ipv4Only,
            ..PlanConstraints::default()
        };
        let routes = planner().plan(&g, id(1), id(2), constraints).unwrap();
        assert_eq!(routes[0].hops, hops(&[1, 3, 2]));
        assert_eq!(
            routes[0].fallback_reason,
            Some("DIRECT_PREFERENCE_FALLBACK")
        );
        assert_eq!(routes[0].selected_family, Family::Ipv4);
        assert!(matches!(
            planner().plan(
                &g,
                id(1),
                id(2),
                PlanConstraints {
                    route: Some(RoutePolicy::DirectOnly),
                    ..constraints
                }
            ),
            Err(Error::Path(bee_core::PathError::PolicyNoDirectPath))
        ));
    }

    #[test]
    fn ranking_is_local_then_interface_then_governance_then_cost() {
        let g = graph(
            &[1, 2, 3, 4],
            1,
            2,
            vec![
                link(1, 2, TransportKind::Udp4, 50),
                link(1, 3, TransportKind::Udp6, 10),
                link(3, 2, TransportKind::Udp6, 10),
                link(1, 4, TransportKind::Udp4, 1),
                link(4, 2, TransportKind::Udp4, 1),
            ],
        );
        let mut constraints = PlanConstraints {
            local_preference: Some(RoutePolicy::PreferDirect),
            interface_preference: PathFamily::Ipv6Only,
            governance_preference: Some(RoutePolicy::PreferRelay),
            rule_origin: Origin::LocalAndGovernance,
            ..PlanConstraints::default()
        };
        let routes = planner().plan(&g, id(1), id(2), constraints).unwrap();
        assert_eq!(routes[0].hops, hops(&[1, 2]));
        assert_eq!(routes[0].rule_origin, Origin::LocalAndGovernance);
        constraints.local_preference = None;
        constraints.governance_preference = Some(RoutePolicy::PreferDirect);
        let routes = planner().plan(&g, id(1), id(2), constraints).unwrap();
        assert_eq!(routes[0].hops, hops(&[1, 3, 2]));
        assert_eq!(routes[0].selected_family, Family::Ipv6);
        constraints.interface_preference = PathFamily::Any;
        assert_eq!(
            planner().plan(&g, id(1), id(2), constraints).unwrap()[0].hops,
            hops(&[1, 2])
        );
        constraints.governance_preference = None;
        assert_eq!(
            planner().plan(&g, id(1), id(2), constraints).unwrap()[0].hops,
            hops(&[1, 4, 2])
        );
        constraints.route = Some(RoutePolicy::DirectOnly);
        constraints.local_preference = Some(RoutePolicy::PreferRelay);
        assert_eq!(
            planner().plan(&g, id(1), id(2), constraints).unwrap()[0].hops,
            hops(&[1, 2])
        );
    }

    #[test]
    fn governance_route_preferences_follow_interface_preferences() {
        let g = graph(
            &[1, 2, 3],
            1,
            2,
            vec![
                link(1, 2, TransportKind::Udp4, 1),
                link(1, 3, TransportKind::Udp6, 1),
                link(3, 2, TransportKind::Udp6, 1),
            ],
        );
        for origin in [Origin::Governance, Origin::GovernanceDowngraded] {
            let routes = planner()
                .plan(
                    &g,
                    id(1),
                    id(2),
                    PlanConstraints {
                        route: Some(RoutePolicy::PreferDirect),
                        rule_origin: origin,
                        interface_preference: PathFamily::Ipv6Only,
                        ..PlanConstraints::default()
                    },
                )
                .unwrap();
            assert_eq!(routes[0].hops, hops(&[1, 3, 2]));
            assert_eq!(routes[0].rule_origin, origin);
        }
    }

    #[test]
    fn default_preserves_frozen_cost_tie_and_unit_cost_primary_and_standby() {
        for (direct_cost, expected) in [
            (2, vec![(hops(&[1, 3, 5]), 2), (hops(&[1, 5]), 2)]),
            (1, vec![(hops(&[1, 5]), 1), (hops(&[1, 3, 5]), 2)]),
        ] {
            let g = graph(
                &[1, 3, 5],
                1,
                5,
                vec![
                    link(1, 5, TransportKind::Udp4, direct_cost),
                    link(1, 3, TransportKind::Udp4, 1),
                    link(3, 5, TransportKind::Udp4, 1),
                ],
            );
            let expected: Vec<_> = expected
                .into_iter()
                .map(|(hops, cost)| PlannedRoute {
                    hops,
                    cost,
                    first_transports: vec![TransportKind::Udp4],
                    rule_origin: Origin::Local,
                    fallback_reason: None,
                    selected_family: Family::Ipv4,
                })
                .collect();
            assert_eq!(plan(&g, 1, 5), expected);
            let preferred = planner()
                .plan(
                    &g,
                    id(1),
                    id(5),
                    PlanConstraints {
                        route: Some(RoutePolicy::PreferDirect),
                        ..PlanConstraints::default()
                    },
                )
                .unwrap();
            assert_eq!(preferred.len(), 1);
            assert_eq!(preferred[0].hops, hops(&[1, 5]));
            assert_eq!(preferred[0].fallback_reason, None);
        }
    }

    #[test]
    fn a_cycle_back_to_the_source_is_not_a_relay_path() {
        let g = graph(
            &[1, 2, 3],
            1,
            2,
            vec![
                link(1, 2, TransportKind::Udp4, 1),
                link(1, 3, TransportKind::Udp4, 1),
            ],
        );
        assert!(matches!(
            constrained(&g, RoutePolicy::RelayOnly),
            Err(Error::Path(bee_core::PathError::PolicyNoRelayPath))
        ));
        let routes = constrained(&g, RoutePolicy::PreferRelay).unwrap();
        assert_eq!(routes[0].hops, hops(&[1, 2]));
        assert_eq!(routes[0].fallback_reason, Some("RELAY_PREFERENCE_FALLBACK"));
    }

    #[test]
    fn interface_preference_requires_both_endpoints_and_yields_to_hard_family() {
        let g = graph(
            &[1, 2, 3, 4],
            1,
            2,
            vec![
                link(1, 3, TransportKind::Udp6, 1),
                link(3, 2, TransportKind::Udp4, 1),
                link(1, 4, TransportKind::Udp6, 10),
                link(4, 2, TransportKind::Udp6, 10),
                link(1, 2, TransportKind::Udp4, 30),
            ],
        );
        let constraints = PlanConstraints {
            interface_preference: PathFamily::Ipv6Only,
            ..PlanConstraints::default()
        };
        let routes = planner().plan(&g, id(1), id(2), constraints).unwrap();
        assert_eq!(routes[0].hops, hops(&[1, 4, 2]));
        assert_eq!(routes[0].selected_family, Family::Ipv6);
        let routes = planner()
            .plan(
                &g,
                id(1),
                id(2),
                PlanConstraints {
                    family: PathFamily::Ipv4Only,
                    ..constraints
                },
            )
            .unwrap();
        assert_eq!(routes[0].hops, hops(&[1, 2]));
        assert_eq!(routes[0].selected_family, Family::Ipv4);
        assert_eq!(routes[0].first_transports, vec![TransportKind::Udp4]);
    }
}

#[cfg(test)]
mod model_tests {
    use super::*;
    use bee_core::topology::{LinkView, NodeView};
    fn id(n: u8) -> NodeId {
        [n; 32]
    }
    fn exhaustive(
        graph: &GraphSnapshot,
        source: NodeId,
        target: NodeId,
    ) -> Option<(u64, Vec<NodeId>)> {
        fn walk(
            graph: &GraphSnapshot,
            target: NodeId,
            path: &mut Vec<NodeId>,
            cost: u64,
            best: &mut Option<(u64, Vec<NodeId>)>,
        ) {
            let at = *path.last().unwrap();
            if at == target {
                let candidate = (cost, path.clone());
                if best.as_ref().is_none_or(|old| candidate < *old) {
                    *best = Some(candidate);
                }
                return;
            }
            if path.len() == MAX_ROUTE_NODES {
                return;
            }
            for edge in &graph.links {
                let next = if edge.a == at {
                    edge.b
                } else if edge.b == at {
                    edge.a
                } else {
                    continue;
                };
                if path.contains(&next) {
                    continue;
                }
                path.push(next);
                walk(graph, target, path, cost + u64::from(edge.cost), best);
                path.pop();
            }
        }
        let mut best = None;
        walk(graph, target, &mut vec![source], 0, &mut best);
        best
    }
    #[test]
    fn bounded_dp_matches_simple_path_enumeration_on_deterministic_sparse_graphs() {
        let mut state = 7u64;
        let network = [9; 6];
        let planner = Planner::new(network).unwrap();
        for _ in 0..200 {
            let mut nodes = BTreeMap::new();
            for n in 1..=10 {
                nodes.insert(
                    id(n),
                    NodeView {
                        id: id(n),
                        relay: true,
                        data: true,
                        boot: [1; 16],
                    },
                );
            }
            let mut links = Vec::new();
            let mut degrees = [0u8; 11];
            for a in 1..=10u8 {
                for b in a + 1..=10 {
                    // Deterministic test data, not a security RNG; degree is bounded for enumeration.
                    state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                    if state >> 60 < 5 && degrees[a as usize] < 4 && degrees[b as usize] < 4 {
                        links.push(LinkView {
                            a: id(a),
                            b: id(b),
                            transport: TransportKind::Udp4,
                            cost: 1 + ((state >> 32) % 11) as u32,
                        });
                        degrees[a as usize] += 1;
                        degrees[b as usize] += 1;
                    }
                }
            }
            let graph = GraphSnapshot {
                network,
                nodes,
                links,
            };
            let expected = exhaustive(&graph, id(1), id(10));
            let actual = planner
                .plan(&graph, id(1), id(10), PlanConstraints::default())
                .unwrap()
                .first()
                .map(|r| (r.cost, r.hops.clone()));
            assert_eq!(actual, expected);
        }
    }
}
