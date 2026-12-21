//! 引导节点与地址提示的维护和重连触发。
use super::*;

impl Node {
    pub(super) fn local_node_endpoints(&mut self, now: u64) -> Result<Vec<EndpointHint>> {
        let active: Vec<_> = self
            .transports
            .sockets
            .slots()
            .filter(|(socket, _)| self.transports.udp_available(*socket))
            .map(|(_, socket_addr)| socket_addr.local_addr())
            .collect::<std::io::Result<Vec<_>>>()?;
        let mut endpoints = bound_endpoint_hints(active);
        let observed = self
            .stun_observations(now)
            .into_iter()
            .filter(|o| o.expires_at > now)
            .map(|o| o.external_addr);
        let mapped = self
            .local_mapping_fingerprint(now)
            .map(|m| SocketAddr::V4(m.external));
        // These are signed hints, never dial targets or reachability proofs.
        let reflected = self.bootstrap_observations(now);
        append_observed_hints(
            &mut endpoints,
            observed,
            mapped,
            reflected.into_iter().map(|o| o.external_addr),
        );
        Ok(endpoints)
    }

    pub(crate) fn seed_bootstrap(
        &mut self,
        peer: NodeId,
        addresses: Vec<SocketAddr>,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let e = self
            .enrollment
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?;
        let expires = e
            .members
            .get(&peer, wall, now)?
            .expires
            .min(wall.saturating_add(30));
        e.autonomy.directory.update(
            HintUpdate {
                peer,
                sequence: 1,
                expires,
                hints: addresses
                    .iter()
                    .copied()
                    .map(|address| {
                        // 同一对端的下一次尝试有冷却时间，首次引导就按本地出口偏好排序。
                        let rank = self
                            .transports
                            .udp_endpoint(peer, address)
                            .map_or(2, |endpoint| {
                                self.path_runtime.endpoint_family_rank(endpoint)
                            });
                        endpoint_hint(address, u16::from(rank))
                    })
                    .collect(),
            },
            &e.members,
            wall,
            now,
        )?;
        e.autonomy.bootstrap.insert(peer);
        // Only the two operator pins worth redialing are retained; hints themselves stay as given.
        let mut pinned = addresses;
        pinned.truncate(2);
        e.autonomy.seeds.insert(peer, pinned);
        Ok(())
    }

    /// Reject every bootstrap change that cannot be proven safe before it is applied.
    ///
    /// An unchanged pin keeps its Neighbor, Hop epoch, Session and retained addresses. The only
    /// hot changes are adding a peer that owns no placeholder yet and removing a declared pin.
    /// A ticket or retained-address change for an already-pinned peer, a Neighbor-table capacity
    /// conflict, or an endpoint already owned by another Neighbor requires a restart, and the
    /// caller must not persist the candidate first.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn validate_bootstrap_reload(
        &self,
        pins: &[(Ticket, Vec<SocketAddr>)],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.check_management_available()?;
        self.transport_policy().check_alive()?;
        let state = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?;
        let mut members = state.members.clone();
        let own = self.addresses()?;
        let old: BTreeSet<NodeId> = state
            .autonomy
            .seeds
            .keys()
            .chain(state.autonomy.bootstrap.iter())
            .copied()
            .collect();
        let mut declared = BTreeSet::new();
        let mut endpoints = BTreeSet::new();
        let mut additions = 0usize;
        for (ticket, addresses) in pins {
            let id = bee_core::identity::node_id(&ticket.claims.subject);
            if id == self.id() {
                return Err(Error::Rpc(bee_core::RpcFailure::SelfBootstrapTicket));
            }
            if !declared.insert(id) {
                return Err(Error::Invalid("BOOTSTRAP_ALREADY_CONFIGURED"));
            }
            let (_, active) = state.preflight_member_ticket(
                ticket,
                &mut members,
                self.trust.members.contains_key(&id),
                wall,
                now,
            )?;
            if !active {
                return Err(Error::Invalid("INACTIVE_BOOTSTRAP_TICKET"));
            }
            if addresses.is_empty() || addresses.len() > MAX_NEIGHBOR_ENDPOINTS {
                return Err(Error::Invalid("BAD_NEIGHBOR"));
            }
            for address in addresses {
                let direct = self.peer_address_permitted(id, *address);
                #[cfg(all(target_os = "linux", feature = "connectivity"))]
                let dynamic = self.native_io.native.is_some()
                    && self.discovered_peer_address_permitted(id, *address);
                #[cfg(not(all(target_os = "linux", feature = "connectivity")))]
                let dynamic = false;
                if own.contains(address)
                    || address.port() == 0
                    || address.ip().is_unspecified()
                    || address.ip().is_multicast()
                    || !bee_core::transport::is_unicast_target(*address)
                    || (!self.transports.require_hop_auth && !address.ip().is_loopback())
                    || !(direct || dynamic)
                    || !endpoints.insert(*address)
                {
                    return Err(Error::Invalid("BAD_OR_DUPLICATE_ENDPOINT"));
                }
            }
            if old.contains(&id) {
                // The same peer may keep its Neighbor only for an identical declaration; a
                // changed ticket or endpoint would need a teardown followed by a fresh add.
                if !self.bootstrap_pin_unchanged(state, id, ticket, addresses) {
                    return Err(Error::Rpc(RpcFailure::RestartRequired));
                }
            } else {
                // `add_bootstrap` refuses an existing Neighbor after admission; refuse while the
                // rejection is still free of persistent or transport state.
                if self.transports.neighbors.contains_key(&id) {
                    return Err(Error::Rpc(RpcFailure::RestartRequired));
                }
                additions += 1;
            }
            // New pins are installed before a removed pin is withdrawn, so a tuple that any
            // Neighbor still owns is a temporary overlap the current table cannot hold.
            for (peer, neighbor) in &self.transports.neighbors {
                if *peer != id
                    && addresses
                        .iter()
                        .any(|address| neighbor.endpoints.contains(address))
                {
                    return Err(Error::Rpc(RpcFailure::RestartRequired));
                }
            }
        }
        if self.transports.neighbors.len().saturating_add(additions) > self.limits.neighbors {
            return Err(Error::Rpc(RpcFailure::RestartRequired));
        }
        Ok(())
    }

    /// Whether the declared pin is exactly what this Node already installed.
    ///
    /// The first two addresses are compared in order against `seeds`; those are the only
    /// operator addresses this Node retains. A two-address `seeds` entry proves the original
    /// declaration had at least two endpoints. A non-dynamic Neighbor carrying two or more
    /// configured addresses is the only complete record this Node has, so its length and set
    /// must match the declaration exactly; discovery only narrows to one address or adds an
    /// alternative to a one-address pin. Without that evidence, only a declaration fully covered
    /// by the retained seeds is provable; a longer declaration would guess about addresses that
    /// were never saved, so it is refused.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn bootstrap_pin_unchanged(
        &self,
        state: &crate::enrollment::Enrollment,
        id: NodeId,
        ticket: &Ticket,
        addresses: &[SocketAddr],
    ) -> bool {
        let Some(seeds) = state.autonomy.seeds.get(&id) else {
            return false;
        };
        if state.members.ticket(&id) != Some(ticket) {
            return false;
        }
        let retained = addresses.len().min(2);
        if seeds.len() != retained || seeds.as_slice() != &addresses[..retained] {
            return false;
        }
        // A single seed proves the original declaration had exactly one endpoint. A second
        // configured address can only be a discovery-added alternative, never saved config.
        if seeds.len() == 1 {
            return addresses.len() == 1;
        }
        if let Some(neighbor) = self.transports.neighbors.get(&id)
            && !neighbor.dynamic
            && neighbor.configured.len() >= 2
        {
            // Complete Neighbor evidence: length and set must both match the declaration.
            return neighbor.configured.len() == addresses.len()
                && addresses
                    .iter()
                    .all(|address| neighbor.configured.contains(address));
        }
        // Without complete evidence, only the two retained addresses are provable.
        addresses.len() == 2
    }

    /// Install new pins while the old ones still own their Neighbors, then withdraw only the
    /// pins this declaration removed.
    ///
    /// A failure while installing leaves every old pin untouched. Successful additions are not
    /// rolled back, and the durable member admission they performed is never reverted; the
    /// caller reports the activation failure instead of claiming an unchanged runtime.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn replace_bootstraps(
        &mut self,
        pins: Vec<(Ticket, Vec<SocketAddr>)>,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.validate_bootstrap_reload(&pins, wall, now)?;
        // Admission persists before the transport policy is re-read; refuse a closed policy now.
        self.check_native()?;
        let (removals, additions) = {
            let state = &self
                .enrollment
                .as_ref()
                .expect("validated membership")
                .autonomy;
            let mut declared = BTreeSet::new();
            let mut additions = Vec::new();
            for (ticket, addresses) in pins {
                let id = bee_core::identity::node_id(&ticket.claims.subject);
                declared.insert(id);
                if !state.seeds.contains_key(&id) && !state.bootstrap.contains(&id) {
                    additions.push((ticket, addresses));
                }
            }
            let mut removals = BTreeSet::new();
            for peer in state.seeds.keys().chain(state.bootstrap.iter()) {
                if !declared.contains(peer) {
                    removals.insert(*peer);
                }
            }
            (removals, additions)
        };
        // Every old pin keeps its Neighbor, seeds and Session until all additions succeeded.
        for (ticket, addresses) in additions {
            self.add_bootstrap(ticket, addresses, wall, now)?;
        }
        // Withdraw only the pins the new declaration removed.
        for peer in removals {
            let autonomy = &mut self
                .enrollment
                .as_mut()
                .expect("validated membership")
                .autonomy;
            autonomy.bootstrap.remove(&peer);
            autonomy.seeds.remove(&peer);
            autonomy
                .reflections
                .retain(|(bootstrap, _), _| *bootstrap != peer);
            autonomy.request_refresh();
            self.withdraw_topology(peer);
            self.mark_down(peer, wall, now);
            self.transports.neighbors.remove(&peer);
            self.path_runtime.routes.retain(|_, next| *next != peer);
        }
        Ok(())
    }

    /// Signed hints expire with their record; the pinned bootstrap is configuration and must
    /// stay dialable. Only reseed after the Directory dropped the peer, so a retained
    /// tombstone keeps its higher sequence until local history expires. Never reset history.
    pub(super) fn reseed_bootstrap(&mut self, wall: u64, now: u64) {
        let stale: Vec<(NodeId, Vec<SocketAddr>)> = self
            .enrollment
            .as_ref()
            .map(|e| {
                e.autonomy
                    .seeds
                    .iter()
                    .filter(|(peer, _)| e.autonomy.directory.current(peer, now).is_none())
                    .map(|(peer, addresses)| (*peer, addresses.clone()))
                    .collect()
            })
            .unwrap_or_default();
        for (peer, addresses) in stale {
            // Best effort: membership and the transport policy still gate this exactly as in
            // `add_bootstrap`, and a still-retained tombstone rejects the lower sequence.
            let _ = self.seed_bootstrap(peer, addresses, wall, now);
        }
    }
}
