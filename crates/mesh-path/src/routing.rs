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
use mesh_core::topology::GraphSnapshot;
use mesh_core::{Error, NetworkId, NodeId, Result, transport::TransportKind};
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

/// One route the runtime may hand to the existing PATH installer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedRoute {
    /// Source to target, simple, never longer than [`MAX_ROUTE_NODES`].
    pub hops: Vec<NodeId>,
    /// Sum of the per-hop costs used for selection; not a latency prediction.
    pub cost: u64,
    /// Transports the topology declared for the first hop, deduplicated and in enum order.
    ///
    /// Both address families are kept as alternatives; this is not a multipath or
    /// bandwidth-aggregation claim, and later hops carry no transport claim at all.
    pub first_transports: Vec<TransportKind>,
}

/// Pure planner for one NetworkID. It holds no graph and no protocol state.
#[derive(Clone, Copy, Debug)]
pub struct Planner {
    network: NetworkId,
}

impl Planner {
    /// A zero NetworkID is not a network this node could ever be authorized in.
    pub fn new(network: NetworkId) -> Result<Self> {
        if network == [0; 32] {
            return Err(Error::Invalid("BAD_NETWORK"));
        }
        Ok(Self { network })
    }

    /// Primary route plus, when it exists, a standby that shares no internal relay.
    ///
    /// Returns an empty vector when no authorized route fits the hop budget; the caller
    /// must treat that as "keep looking / stay uninstalled", not as an error.
    pub fn plan(
        &self,
        graph: &GraphSnapshot,
        source: NodeId,
        target: NodeId,
    ) -> Result<Vec<PlannedRoute>> {
        if graph.network != self.network {
            return Err(Error::Invalid("NETWORK_DENIED"));
        }
        // Sizing is checked before any per-record validation so a large graph is refused
        // without being walked.
        if graph.nodes.len() > MAX_NODES || graph.links.len() > MAX_LINKS {
            return Err(Error::Invalid("RESOURCE_LIMITED"));
        }
        if source == [0; 32] || target == [0; 32] {
            return Err(Error::Invalid("BAD_ENDPOINT"));
        }
        if source == target {
            return Err(Error::Invalid("SELF_PATH"));
        }
        for (key, view) in &graph.nodes {
            if *key == [0; 32] || view.id != *key {
                return Err(Error::Invalid("BAD_GRAPH"));
            }
        }
        let Some(source_view) = graph.nodes.get(&source) else {
            return Ok(Vec::new());
        };
        let Some(target_view) = graph.nodes.get(&target) else {
            return Ok(Vec::new());
        };
        if !source_view.data || !target_view.data {
            return Err(Error::Invalid("DATA_DENIED"));
        }

        let adjacency = Adjacency::build(graph, source, target)?;
        let no_bans = BTreeSet::new();
        let Some(primary) = shortest(&adjacency, source, target, &no_bans, false) else {
            return Ok(Vec::new());
        };
        let mut routes = Vec::with_capacity(MAX_ROUTES);
        // A direct primary leaves no internal relay to exclude, so its standby must skip
        // the primary edge itself, or the same single-hop route would be returned twice.
        let skip_direct = primary.hops.len() == 2;
        let banned: BTreeSet<NodeId> = primary.hops[1..primary.hops.len() - 1]
            .iter()
            .copied()
            .collect();
        routes.push(adjacency.route(primary));
        if let Some(standby) = shortest(&adjacency, source, target, &banned, skip_direct) {
            routes.push(adjacency.route(standby));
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
    fn build(graph: &GraphSnapshot, source: NodeId, target: NodeId) -> Result<Self> {
        let mut edges = Edges::new();
        for link in &graph.links {
            if link.a == [0; 32]
                || link.b == [0; 32]
                || link.a == link.b
                || link.cost == 0
                || link.cost > MAX_LINK_COST
            {
                return Err(Error::Invalid("BAD_GRAPH"));
            }
            // A dangling endpoint means the snapshot is not the verified graph it claims.
            let a = graph
                .nodes
                .get(&link.a)
                .ok_or(Error::Invalid("BAD_GRAPH"))?;
            let b = graph
                .nodes
                .get(&link.b)
                .ok_or(Error::Invalid("BAD_GRAPH"))?;
            if !(a.relay || a.id == source || a.id == target)
                || !(b.relay || b.id == source || b.id == target)
            {
                continue;
            }
            insert(&mut edges, a.id, b.id, link.transport, link.cost);
            // The topology library only publishes edges both ends confirmed as Up.
            insert(&mut edges, b.id, a.id, link.transport, link.cost);
        }
        Ok(Self { edges })
    }

    fn route(&self, prefix: Prefix) -> PlannedRoute {
        let Prefix { cost, hops } = prefix;
        let first_transports = self
            .edges
            .get(&hops[0])
            .and_then(|next| next.get(&hops[1]))
            .map(|edge| edge.transports.iter().copied().collect::<Vec<_>>())
            .unwrap_or_default();
        PlannedRoute {
            hops,
            cost,
            first_transports,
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

/// Cheapest route within the hop budget, ties broken by the NodeID sequence.
///
/// Layered by hop count instead of one global shortest path: a global optimum that needs
/// more than [`MAX_ROUTE_NODES`] nodes must not hide a legal shorter alternative.
///
/// Keep the cheapest walk per (layer, node). Every edge has positive cost, so the best
/// walk across all allowed layers cannot contain a cycle: removing it would yield a
/// strictly cheaper allowed walk. No path-dependent visited-set pruning is needed.
fn shortest(
    adjacency: &Adjacency,
    source: NodeId,
    target: NodeId,
    banned: &BTreeSet<NodeId>,
    skip_direct: bool,
) -> Option<Prefix> {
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
                if banned.contains(neighbor)
                    || (skip_direct && *node == source && *neighbor == target)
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
    use mesh_core::topology::{LinkView, NodeView};

    // Every fixture below is a hand-written simulated snapshot, not a measurement and
    // not evidence that any of these links exists on real hardware.
    const NET: NetworkId = [7; 32];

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
        planner().plan(g, id(source), id(target)).unwrap()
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
            planner().plan(&revoked, id(1), id(2)),
            Err(Error::Invalid("DATA_DENIED"))
        ));
        // A revoked source is refused the same way, even with a reachable target.
        assert!(matches!(
            planner().plan(&revoked, id(2), id(1)),
            Err(Error::Invalid("DATA_DENIED"))
        ));
        // A source that is not in the snapshot cannot be routed from.
        assert!(plan(&graph(&[2], 1, 2, Vec::new()), 1, 2).is_empty());
    }
    #[test]
    fn foreign_networks_and_malformed_endpoints_are_refused() {
        assert!(matches!(
            Planner::new([0; 32]),
            Err(Error::Invalid("BAD_NETWORK"))
        ));
        let mut g = graph(&[1, 2], 1, 2, vec![link(1, 2, TransportKind::Udp4, 1)]);
        g.network = [8; 32];
        assert!(matches!(
            planner().plan(&g, id(1), id(2)),
            Err(Error::Invalid("NETWORK_DENIED"))
        ));
        let g = graph(&[1, 2], 1, 2, vec![link(1, 2, TransportKind::Udp4, 1)]);
        assert!(matches!(
            planner().plan(&g, [0; 32], id(2)),
            Err(Error::Invalid("BAD_ENDPOINT"))
        ));
        assert!(matches!(
            planner().plan(&g, id(1), id(1)),
            Err(Error::Invalid("SELF_PATH"))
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
                planner().plan(&g, id(1), id(2)),
                Err(Error::Invalid("BAD_GRAPH"))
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
                planner().plan(&base(links), id(1), id(2)),
                Err(Error::Invalid("BAD_GRAPH"))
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
            planner().plan(&mismatched, id(1), id(2)),
            Err(Error::Invalid("BAD_GRAPH"))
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
            planner().plan(&oversized, id(1), id(2)),
            Err(Error::Invalid("RESOURCE_LIMITED"))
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
            planner().plan(&too_many, id(1), id(2)),
            Err(Error::Invalid("RESOURCE_LIMITED"))
        ));
    }
}

#[cfg(test)]
mod model_tests {
    use super::*;
    use mesh_core::topology::{LinkView, NodeView};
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
        let network = [9; 32];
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
                .plan(&graph, id(1), id(10))
                .unwrap()
                .first()
                .map(|r| (r.cost, r.hops.clone()));
            assert_eq!(actual, expected);
        }
    }
}
