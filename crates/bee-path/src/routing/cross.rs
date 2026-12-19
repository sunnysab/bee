//! 跨网规划：在至多一次跨网跳的约束下组合两段本网路径。
//!
//! 搜索按「候选跨网边 × 两段本网路径」展开。跨网边数量由治理限制在很小的规模，直接
//! 枚举比在联合图上做分层搜索更容易验证：每一段都复用同一个同网规划器，跨网边本身
//! 只参与代价比较，不改变同网路径的任何判断。
use super::*;
use bee_core::path_policy::Family;
use bee_core::topology::CrossEdge;

impl Planner {
    /// 规划一条从 `source` 到 `target` 的路径，允许经过最多一次跨网边。
    ///
    /// 两个端点位于同一网络时不经过任何跨网边，结果与 [`Planner::plan`] 一致。
    /// 位于不同网络时，每条已确认的跨网边构成一个候选：本网段与对端段各自独立规划，
    /// 两段都必须是该网络内可达的简单路径，端点之外的跨网边两端需要 Relay 权限。
    ///
    /// 无路径时返回空向量；硬路由规则失败时返回对应的 `POLICY_*` 错误。
    pub fn plan_cross(
        &self,
        graph: &CrossGraph,
        source: NodeId,
        target: NodeId,
        constraints: PlanConstraints,
    ) -> Result<Vec<CrossPlannedRoute>> {
        if source == [0; 32] || target == [0; 32] {
            return Err(Error::Path(bee_core::PathError::BadEndpoint));
        }
        if source == target {
            return Err(Error::Path(bee_core::PathError::SelfPath));
        }
        let source_network = self.network_of(graph, source)?;
        let target_network = self.network_of(graph, target)?;
        if source_network == target_network {
            return self.plan_within(graph, source_network, source, target, constraints);
        }
        // A cross-network route is never direct; a DirectOnly rule cannot be satisfied.
        if matches!(constraints.route, Some(RoutePolicy::DirectOnly)) {
            return Err(Error::Path(bee_core::PathError::PolicyNoDirectPath));
        }
        let source_graph = graph
            .networks
            .get(&source_network)
            .ok_or(Error::Path(bee_core::PathError::BadGraph))?;
        let target_graph = graph
            .networks
            .get(&target_network)
            .ok_or(Error::Path(bee_core::PathError::BadGraph))?;
        let source_planner = Planner::new(source_network)?;
        let target_planner = Planner::new(target_network)?;
        let mut best: Option<CrossPlannedRoute> = None;
        for ((a, b), edge) in &graph.cross.edges {
            // `CrossEdge` orders its endpoints by NodeID; the network tags follow that order.
            let (near, far) =
                if edge.a_network == source_network && edge.b_network == target_network {
                    (*a, *b)
                } else if edge.b_network == source_network && edge.a_network == target_network {
                    (*b, *a)
                } else {
                    continue;
                };
            if near == far || edge.cost == 0 || edge.cost > MAX_LINK_COST {
                continue;
            }
            if !family_allows(constraints.family, edge.transport) {
                continue;
            }
            if near != source && !relay_allowed(source_graph, near) {
                continue;
            }
            if far != target && !relay_allowed(target_graph, far) {
                continue;
            }
            let Some(first) =
                self.cross_segment(&source_planner, source_graph, source, near, constraints)?
            else {
                continue;
            };
            let Some(second) =
                self.cross_segment(&target_planner, target_graph, far, target, constraints)?
            else {
                continue;
            };
            let Some(route) = self.join_segments(&first, &second, near, far, edge, constraints)
            else {
                continue;
            };
            let better = best.as_ref().is_none_or(|kept| {
                (route.route.cost, &route.route.hops) < (kept.route.cost, &kept.route.hops)
            });
            if better {
                best = Some(route);
            }
        }
        Ok(best.into_iter().collect())
    }

    fn network_of(&self, graph: &CrossGraph, node: NodeId) -> Result<NetworkId> {
        graph
            .networks
            .iter()
            .find(|(_, snapshot)| snapshot.nodes.contains_key(&node))
            .map(|(network, _)| *network)
            .ok_or(Error::Path(bee_core::PathError::BadGraph))
    }

    /// 同一网络内的路径，包装成跨网结果以便调用方统一处理。
    fn plan_within(
        &self,
        graph: &CrossGraph,
        network: NetworkId,
        source: NodeId,
        target: NodeId,
        constraints: PlanConstraints,
    ) -> Result<Vec<CrossPlannedRoute>> {
        let snapshot = graph
            .networks
            .get(&network)
            .ok_or(Error::Path(bee_core::PathError::BadGraph))?;
        let planner = Planner::new(network)?;
        let routes = planner.plan(snapshot, source, target, constraints)?;
        Ok(routes
            .into_iter()
            .map(|route| CrossPlannedRoute {
                links: route
                    .hops
                    .windows(2)
                    .map(|_| PlannedLink::Member { network })
                    .collect(),
                route,
            })
            .collect())
    }

    /// 一段本网路径；端点相同时返回一个单节点占位，表示这一段没有成员跳。
    fn cross_segment(
        &self,
        planner: &Planner,
        snapshot: &GraphSnapshot,
        from: NodeId,
        to: NodeId,
        constraints: PlanConstraints,
    ) -> Result<Option<PlannedRoute>> {
        if from == to {
            return Ok(Some(PlannedRoute {
                hops: vec![from],
                cost: 0,
                first_transports: Vec::new(),
                rule_origin: constraints.rule_origin,
                fallback_reason: None,
                selected_family: Family::Ipv4,
            }));
        }
        let routes = planner.plan(snapshot, from, to, constraints)?;
        Ok(routes.into_iter().next())
    }

    /// 把两段和跨网边拼成一条路径；拼接后不满足长度或简单性时返回 None。
    fn join_segments(
        &self,
        first: &PlannedRoute,
        second: &PlannedRoute,
        near: NodeId,
        far: NodeId,
        edge: &CrossEdge,
        constraints: PlanConstraints,
    ) -> Option<CrossPlannedRoute> {
        let mut hops = Vec::with_capacity(first.hops.len() + second.hops.len());
        hops.extend_from_slice(&first.hops);
        hops.extend_from_slice(&second.hops);
        if hops.len() < 2 || hops.len() > MAX_ROUTE_NODES {
            return None;
        }
        let mut seen = BTreeSet::new();
        if !hops.iter().all(|hop| seen.insert(*hop)) {
            return None;
        }
        // `first` ends at `near` and `second` starts at `far`; the join is the only place
        // where the two segments meet.
        let split = first.hops.len();
        if split == 0 || hops[split - 1] != near || hops[split] != far {
            return None;
        }
        let mut links = Vec::with_capacity(hops.len() - 1);
        links.extend(first.hops.windows(2).map(|_| PlannedLink::Member {
            network: edge.a_network,
        }));
        links.push(PlannedLink::Cross {
            from_network: edge.a_network,
            to_network: edge.b_network,
            peering: edge.peering,
            transport: edge.transport,
        });
        links.extend(second.hops.windows(2).map(|_| PlannedLink::Member {
            network: edge.b_network,
        }));
        let cost = first.cost + u64::from(edge.cost) + second.cost;
        let first_transports = if first.hops.len() >= 2 {
            first.first_transports.clone()
        } else {
            vec![edge.transport]
        };
        Some(CrossPlannedRoute {
            route: PlannedRoute {
                hops,
                cost,
                first_transports,
                rule_origin: constraints.rule_origin,
                fallback_reason: None,
                selected_family: first.selected_family,
            },
            links,
        })
    }
}

fn relay_allowed(snapshot: &GraphSnapshot, node: NodeId) -> bool {
    snapshot.nodes.get(&node).is_some_and(|view| view.relay)
}
