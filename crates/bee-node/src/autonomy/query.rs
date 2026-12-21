//! 对外只读的 Autonomy 资源与拓扑视图。
use super::*;

impl Node {
    pub fn autonomy_resources(&self) -> Option<Resources> {
        let e = self.enrollment.as_ref()?;
        let s = &e.autonomy;
        let (node_slots, link_slots) = s.topology.resources();
        let (candidate_peers, hints) = s.directory.resources();
        Some(Resources {
            members: e.members.resources(),
            authority_tickets: s.tickets.len(),
            durable_floors: e.authorization.resources(),
            authorization_healthy: e.authorization.ensure_healthy().is_ok(),
            node_slots,
            link_slots,
            observed_hops: s.observed_hops.len(),
            dial_after: s.dial_after.len(),
            candidate_peers,
            bootstrap_seeds: s.seeds.len(),
            hints,
            queued_objects: s.queue.len(),
            queued_targets: s.queue.iter().map(|f| f.targets.len()).sum(),
            accepted: s.accepted,
            sent: s.sent,
            dials: s.dials,
            queue_dropped: s.queue_dropped,
            punch_peers: s.punch.peer_count(),
            punch_bytes_bound: 128 * 8192,
        })
    }

    /// Planning input only: the final per-hop Installer/HopAuth/READY gates are still mandatory.
    pub fn mesh_topology(&self, wall: u64, now: u64) -> Option<GraphSnapshot> {
        let e = self.enrollment.as_ref()?;
        let mut graph = e.autonomy.topology.snapshot(&e.members, wall, now);
        self.project_management_graph(&mut graph, wall, now);
        Some(graph)
    }
}
