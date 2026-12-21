//! Autonomy 周期驱动、链路发布与邻居发现。
use super::*;

impl Node {
    pub(crate) fn autonomy_tick(&mut self, wall: u64, now: u64) -> Result<()> {
        #[cfg(target_os = "linux")]
        self.sync_cross_links(wall, now);
        self.sync_mapping_publication(now);
        self.sync_punches(now);
        self.retry_relay_egress(wall, now);
        self.flush_last_probes(wall, now);
        // 邻居只向声明治理同步能力的节点发送更新，Windows 也需要持续接收地址和撤销。
        let features = if self.access_gate.management_view.is_some() {
            crate::management::FEATURE
        } else {
            0
        };
        #[cfg(target_os = "linux")]
        let features = if self.service_plane.is_some() {
            features | crate::service::FEATURE
        } else {
            features
        };
        let Some(e) = self.enrollment.as_mut() else {
            return Ok(());
        };
        e.autonomy.topology.expire(wall, now);
        e.autonomy.directory.expire(now);
        e.autonomy.punch.expire_deferred(wall, now);
        e.autonomy
            .queue
            .retain(|f| f.expires > wall && f.deadline > now && !f.targets.is_empty());
        if e.members.get(&self.identity.id(), wall, now).is_err() {
            return Ok(());
        }
        let refresh = now >= e.autonomy.next_publish;
        if refresh {
            // Failures retain the same bounded retry, including sequence persistence failures.
            e.autonomy.next_publish = now.saturating_add(REFRESH);
            let boot = e.autonomy.boot;
            let relay = e.own.claims.relay;
            let ticket = e.own.encode()?;
            let noise_static = self
                .identity
                .certificate(self.trust.network, wall, wall + 30)[38..70]
                .try_into()
                .expect("certificate width");
            let endpoints = self.local_node_endpoints(now)?;
            let published = self.publish_record(
                Body::Node {
                    noise_static,
                    boot,
                    features,
                    relay,
                    ticket,
                    endpoints,
                },
                wall,
                now,
            );
            if let Err(error) = published {
                self.stats.control_errors += 1;
                self.record_drop(error);
            }
            #[cfg(target_os = "linux")]
            self.publish_gateways(wall, now, true);
        }
        if let Err(error) = self.publish_links(refresh, wall, now) {
            self.stats.control_errors += 1;
            self.record_drop(error);
        }
        self.reseed_bootstrap(wall, now);
        self.discover_peers(wall, now)?;
        let e = self.enrollment.as_mut().expect("present");
        if now >= e.autonomy.next_entropy {
            e.autonomy.next_entropy = now.saturating_add(100);
            let authority = e
                .autonomy
                .tickets
                .values()
                .filter(|t| t.claims.expires > wall)
                .nth(e.autonomy.ticket_cursor)
                .cloned();
            e.autonomy.ticket_cursor = if authority.is_some() {
                e.autonomy.ticket_cursor + 1
            } else {
                0
            };
            let record = e
                .autonomy
                .topology
                .next_record(&mut e.autonomy.cursor, wall, now);
            if let Some(t) = authority {
                self.flood(
                    Key::Ticket(bee_core::identity::node_id(&t.claims.subject)),
                    t.encode()?,
                    t.claims.expires,
                    FloodSource::Repair,
                    wall,
                    now,
                );
            }
            if let Some(r) = record {
                let key = match r.body {
                    Body::CrossLink { .. } => cross_record_key(&r)?,
                    _ => member_record_key(&r.body, r.id())?,
                };
                self.flood(key, r.encode()?, r.expires, FloodSource::Repair, wall, now);
            }
        }
        let own = self.id();
        let own_node = Key::Node(own);
        let s = &mut self.enrollment.as_mut().expect("present").autonomy;
        let pending_targets = s.queue.iter().map(|f| f.targets.len()).sum();
        let congested = !s.output.can_take(pending_targets, now);
        for _ in 0..32 {
            let s = &mut self.enrollment.as_mut().expect("present").autonomy;
            if s.queue.is_empty() || !s.output.take(1, now) {
                break;
            }
            // Keep FIFO without pressure and preserve the repair/fresh and Node/other turns.
            // Inside the fresh Node share, alternate local and forwarded announcements.
            let index = if congested {
                s.queue
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, f)| {
                        let node = matches!(f.key, Key::Node(_));
                        let other_fresh_class = !f.repair && s.prefer_node != node;
                        let other_node_class =
                            !f.repair && node && s.prefer_own_node != (f.key == own_node);
                        (
                            f.repair != s.prefer_repair,
                            other_fresh_class,
                            other_node_class,
                        )
                    })
                    .map(|(index, _)| index)
                    .expect("nonempty")
            } else {
                0
            };
            // Do not overtake another announcement. Within this one record, alternate
            // the recipient blocking a held Punch with the ordinary pending order.
            let f = &s.queue[index];
            let waiting = match f.key {
                Key::Node(origin)
                    if origin != own && congested && !f.repair && s.prefer_waiting_punch =>
                {
                    s.punch
                        .waiting_punch_target(f, origin, &self.session_engine.hop_preferred)
                        .filter(|&target| target != 0)
                }
                _ => None,
            }
            .map(|target| (target, f.targets[target]));
            let waiting = waiting
                .filter(|(_, peer)| self.gossip_peers(now).contains(peer))
                .map(|(target, _)| target);
            let repair = self.enrollment.as_ref().expect("present").autonomy.queue[index].repair;
            let first_link = congested
                .then(|| self.first_link_slot(index, own, now))
                .flatten();
            let (index, target) = first_link.unwrap_or((index, waiting.unwrap_or(0)));
            let s = &mut self.enrollment.as_mut().expect("present").autonomy;
            let f = &mut s.queue[index];
            if !f.repair && matches!(f.key, Key::Link(..)) {
                s.prefer_first_link = first_link.is_none();
            }
            s.prefer_repair = !repair;
            if !repair {
                let node = matches!(f.key, Key::Node(_));
                s.prefer_node = !node;
                if node {
                    s.prefer_own_node = f.key != own_node;
                    if s.prefer_own_node {
                        s.prefer_waiting_punch = waiting.is_none();
                    }
                }
            }
            let peer = f.targets.remove(target).expect("queued target");
            let key = f.key.clone();
            if let Key::Link(author, neighbor, transport) = key
                && author == own
                && neighbor == peer
            {
                s.first_links.remove(&(peer, transport));
            }
            let deadline = f.deadline;
            let bytes = if f.targets.is_empty() {
                let bytes = std::mem::take(&mut f.bytes);
                s.queue.remove(index);
                bytes
            } else {
                f.bytes.clone()
            };
            // Never flush stale local provenance or force-validate withdrawn recipients.
            if !self.current_local_record(&key, &bytes, now)
                || !self.gossip_peers(now).contains(&peer)
            {
                continue;
            }
            let node_record = match key {
                Key::Node(origin) => Record::decode(&bytes).ok().map(|r| (origin, r.sequence)),
                _ => None,
            };
            let payload = record_payload(bytes);
            let result = self.send_new(peer, peer, &payload, wall, now);
            match &result {
                Ok(_) => self.enrollment.as_mut().expect("present").autonomy.sent += 1,
                Err(_) => self.stats.control_errors += 1,
            }
            if let Some((origin, sequence)) = node_record {
                let (message_id, stage, error) = match &result {
                    Ok(packet) => (
                        Some(packet.bytes[9..25].try_into().expect("signed header")),
                        if packet.tcp {
                            "tcp_enqueued"
                        } else {
                            "udp_sent"
                        },
                        None,
                    ),
                    Err(Error::Invalid(reason)) => (None, "send_failed", Some(*reason)),
                    Err(Error::Path(bee_core::PathError::NoNeighbor)) => {
                        (None, "send_failed", Some("NO_NEIGHBOR"))
                    }
                    Err(Error::Path(bee_core::PathError::NoSession)) => {
                        (None, "send_failed", Some("SESSION_NOT_READY"))
                    }
                    Err(Error::Path(bee_core::PathError::SocketFamilyMismatch)) => {
                        (None, "send_failed", Some("SOCKET_FAMILY_MISMATCH"))
                    }
                    Err(Error::Label(bee_core::LabelError::HopAuthNotInstalled)) => {
                        (None, "send_failed", Some("HOP_KEY_NOT_FOUND"))
                    }
                    Err(Error::Transport(_)) => (None, "send_failed", Some("transport")),
                    Err(Error::Rpc(failure)) => (None, "send_failed", Some(failure.reason())),
                    Err(_) => (None, "send_failed", Some("SEND_ERROR")),
                };
                let event = NodeGossipEvent {
                    message_id,
                    origin,
                    neighbor: peer,
                    sequence,
                    at_ms: now,
                    stage,
                    error,
                };
                if origin == self.id() {
                    self.enrollment
                        .as_mut()
                        .expect("present")
                        .autonomy
                        .observe_local_node(event.clone());
                }
                if result.is_ok() {
                    self.record_node_gossip(event);
                }
                if stage == "udp_sent" {
                    self.note_submission(origin, sequence, peer, (wall, now), deadline);
                    self.release_held_punches(origin, sequence, peer, wall, now);
                }
            }
            self.check_native()?;
        }
        Ok(())
    }

    pub(super) fn first_link_slot(
        &self,
        ordinary: usize,
        own: NodeId,
        now: u64,
    ) -> Option<(usize, usize)> {
        let s = &self.enrollment.as_ref()?.autonomy;
        if !s.prefer_first_link
            || s.first_links.is_empty()
            || !matches!(s.queue[ordinary].key, Key::Link(..))
        {
            return None;
        }
        // Borrow only a Link slot, never a Node or authority-ticket turn.
        let live = self.gossip_peers(now);
        s.queue.iter().enumerate().find_map(|(index, flood)| {
            let Key::Link(author, peer, transport) = flood.key else {
                return None;
            };
            if flood.repair || author != own || !live.contains(&peer) {
                return None;
            }
            let epoch = *s.first_links.get(&(peer, transport))?;
            if self.neighbor_epoch(peer) != Some(epoch) {
                return None;
            }
            let hop = self.session_engine.hop_keys.get(&(peer, epoch))?;
            if !Record::decode(&flood.bytes).is_ok_and(|record| {
                matches!(record.body, Body::Link { up: true, proof, .. } if proof == hop.hash)
            }) {
                return None;
            }
            let target = flood.targets.iter().position(|&target| target == peer)?;
            Some((index, target))
        })
    }

    pub(super) fn publish_links(&mut self, refresh: bool, wall: u64, now: u64) -> Result<()> {
        let graph = self.mesh_topology(wall, now).expect("enabled");
        let boot = self.enrollment.as_ref().expect("present").autonomy.boot;
        let mut actual = BTreeMap::new();
        for peer in self.gossip_peers(now) {
            let Some(view) = graph.nodes.get(&peer) else {
                continue;
            };
            let epoch = self.session_engine.hop_preferred[&peer];
            let Some(hop) = self.session_engine.hop_keys.get(&(peer, epoch)) else {
                continue;
            };
            for (endpoint, _) in self.ready_transports(peer, now) {
                let transport = endpoint.kind();
                if actual.len() < MAX_LOCAL_LINKS {
                    actual.insert(
                        (peer, transport),
                        (view.boot, hop.hash, self.link_cost(peer, transport, now)),
                    );
                }
            }
        }
        let prior = self
            .enrollment
            .as_ref()
            .expect("present")
            .autonomy
            .links
            .clone();
        self.enrollment
            .as_mut()
            .expect("present")
            .autonomy
            .first_links
            .retain(|link, _| actual.contains_key(link));
        for (key, fact) in &actual {
            if refresh || prior.get(key) != Some(fact) {
                self.publish_record(
                    Body::Link {
                        neighbor: key.0,
                        boot,
                        peer_boot: fact.0,
                        proof: fact.1,
                        up: true,
                        transport: key.1,
                        cost: fact.2,
                    },
                    wall,
                    now,
                )?;
                let state = &mut self.enrollment.as_mut().expect("present").autonomy;
                let session_changed = prior
                    .get(key)
                    .is_none_or(|old| (old.0, old.1) != (fact.0, fact.1));
                // 普通首次引导保留队列顺序，避免推迟其他成员的地址公告。
                let restarted = prior.get(key).is_some_and(|old| old.0 != fact.0);
                if restarted || (session_changed && state.punch.contains(&key.0)) {
                    state
                        .first_links
                        .insert(*key, self.session_engine.hop_preferred[&key.0]);
                }
                state.links.insert(*key, *fact);
            }
        }
        if prior.is_empty() && !actual.is_empty() {
            let missed: Vec<_> = self
                .enrollment
                .as_ref()
                .expect("present")
                .autonomy
                .topology
                .withdrawn_links(self.id(), wall, now)
                .cloned()
                .collect();
            for record in missed {
                self.flood(
                    member_record_key(&record.body, self.id())?,
                    record.encode()?,
                    record.expires,
                    FloodSource::Repair,
                    wall,
                    now,
                );
            }
        }
        for (key, fact) in &prior {
            if !actual.contains_key(key) {
                if self.trust.member(&key.0).is_ok() {
                    self.publish_record(
                        Body::Link {
                            neighbor: key.0,
                            boot,
                            peer_boot: fact.0,
                            proof: fact.1,
                            up: false,
                            transport: key.1,
                            cost: 1,
                        },
                        wall,
                        now,
                    )?;
                }
                self.enrollment
                    .as_mut()
                    .expect("present")
                    .autonomy
                    .links
                    .remove(key);
            }
        }
        Ok(())
    }

    pub(super) fn autonomy_udp_permitted(&self, peer: NodeId, address: SocketAddr) -> bool {
        let listed = self.peer_address_permitted(peer, address);
        #[cfg(all(target_os = "linux", feature = "connectivity"))]
        let listed = listed || self.discovered_peer_address_permitted(peer, address);
        listed
    }

    #[cfg(target_os = "linux")]
    pub(super) fn wait_for_native_punch_offer(&self, wall: u64, now: u64) -> bool {
        let Some(e) = &self.enrollment else {
            return false;
        };
        if !self.transports.require_hop_auth
            || self.transports.tcp_only
            || e.autonomy.seeds.is_empty()
            || !self
                .native_io
                .native
                .as_ref()
                .is_some_and(|permit| permit.core().discovery_peers())
        {
            return false;
        }
        self.current_local_publication(now).is_none()
            || e.autonomy.topology.node_record(&self.id(), wall, now).is_none_or(|record| {
                !matches!(&record.body, Body::Node { endpoints, .. } if endpoints.iter().any(|hint| {
                    matches!(hint.address, SocketAddr::V4(address)
                        if hint.transport == TransportKind::Udp4
                            && bee_core::native::public_dht_target(address))
                }))
            })
    }

    pub(super) fn discover_peers(&mut self, wall: u64, now: u64) -> Result<()> {
        let mut excluded = BTreeSet::from([self.id()]);
        #[cfg(test)]
        excluded.extend(
            self.enrollment
                .as_ref()
                .expect("enabled")
                .autonomy
                .manual_punch_peers
                .iter()
                .copied(),
        );
        let validated: BTreeSet<_> = self
            .transports
            .neighbors
            .iter()
            .flat_map(|(id, n)| {
                n.validated
                    .iter()
                    .filter(|(_, until)| **until > now)
                    .map(move |((_, address), _)| (*id, *address))
            })
            .collect();
        #[cfg(target_os = "linux")]
        let mut validated = validated;
        #[cfg(target_os = "linux")]
        if self.wait_for_native_punch_offer(wall, now) {
            let state = &self.enrollment.as_ref().expect("enabled").autonomy;
            // A relay-mediated IPv4 attempt needs a signed public offer. Suppress this family
            // before Directory charges it, without pausing bootstrap, local LAN pins or IPv6.
            validated.extend(
                self.trust
                    .members
                    .keys()
                    .copied()
                    .filter(|peer| {
                        *peer != self.id()
                            && !state.seeds.contains_key(peer)
                            && self.punch_relay(*peer, now).is_some()
                            && !state
                                .directory
                                .current(peer, now)
                                .is_some_and(|(_, hints)| {
                                    hints.iter().any(|hint| {
                                        matches!(hint.address, SocketAddr::V4(address)
                                if hint.transport == TransportKind::Udp4
                                    && !bee_core::native::public_dht_target(address)
                                    && self.peer_address_permitted(*peer, hint.address))
                                    })
                                })
                    })
                    .flat_map(|peer| {
                        state.directory.current(&peer, now).into_iter().flat_map(
                            move |(_, hints)| {
                                hints
                                    .iter()
                                    .filter(|hint| hint.address.is_ipv4())
                                    .map(move |hint| (peer, hint.address))
                            },
                        )
                    }),
            );
        }
        excluded.extend(self.trust.members.keys().copied().filter(|peer| {
            let state = self.enrollment.as_ref().expect("enabled");
            // Relay-only nodes accept endpoint-initiated joins instead of reverse-dialing
            // every private DATA hint. Explicit seeds and other relays remain eligible.
            let endpoint_only = !state.own.claims.data
                && !state.autonomy.seeds.contains_key(peer)
                && state
                    .members
                    .get(peer, wall, now)
                    .is_ok_and(|claims| claims.data);
            let waiting_for_initiator = self.id() > *peer
                && now < state.autonomy.dial_after.get(peer).copied().unwrap_or(0)
                && !state.autonomy.bootstrap.contains(peer);
            // Filter before Directory charges an attempt. The lower ID dials first
            // to avoid simultaneous Noise handshakes; bootstrap has no such wait.
            endpoint_only
                || self.path_runtime.check_neighbor_policy(*peer).is_err()
                || self.check_member_lease(*peer, now, false).is_err()
                || waiting_for_initiator
        }));
        excluded.extend(
            self.session_engine
                .handshakes
                .values()
                .filter(|h| {
                    h.mode == Mode::NeighborAuth
                        && !self
                            .enrollment
                            .as_ref()
                            .unwrap()
                            .autonomy
                            .punch
                            .contains(&h.peer)
                })
                .map(|h| h.peer),
        );
        for _ in 0..8 {
            self.check_native()?;
            let state = &mut self.enrollment.as_mut().expect("present").autonomy;
            let Some((peer, address)) = state.directory.next_family_attempt_with_alternate(
                now,
                &excluded,
                &validated,
                |peer, address, count| state.punch.has_alternate(peer, address, count, now),
            ) else {
                break;
            };
            if self.check_member_lease(peer, now, false).is_err()
                || self
                    .path_runtime
                    .check_policy_family(peer, address.is_ipv6())
                    .is_err()
                || !self.autonomy_udp_permitted(peer, address)
            {
                continue;
            }
            match self.punch_candidate(peer, address, wall, now) {
                Ok(true) => {
                    continue;
                }
                Err(_) => {
                    self.check_native()?;
                    continue;
                }
                Ok(false) => {}
            }
            #[cfg(all(target_os = "linux", feature = "connectivity"))]
            if !self.peer_address_permitted(peer, address) {
                // Signed hints use the existing dynamic discovery gate, never trusted add_peer.
                let initiated = match self.begin_discovered_neighbor(peer, address, wall, now) {
                    Ok(_) => true,
                    Err(error) => {
                        self.stats.control_errors += 1;
                        self.record_drop(error);
                        false
                    }
                };
                self.check_native()?;
                if initiated {
                    self.enrollment.as_mut().expect("present").autonomy.dials += 1;
                    excluded.insert(peer);
                }
                continue;
            }
            if !self.transports.neighbors.contains_key(&peer) {
                if self.add_peer(peer, vec![address]).is_err() {
                    continue;
                }
            } else if !self.transports.neighbors[&peer]
                .configured
                .contains(&address)
            {
                let n = self.transports.neighbors.get_mut(&peer).expect("present");
                if n.validated.values().any(|until| *until > now) {
                    // An alternative family is still only a candidate, never an overwrite.
                    if n.configured.len() >= 2
                        || n.configured
                            .iter()
                            .any(|a| a.is_ipv6() == address.is_ipv6())
                    {
                        continue;
                    }
                    n.configured.insert(address);
                    n.endpoints.insert(address);
                } else {
                    n.configured = BTreeSet::from([address]);
                    n.endpoints = BTreeSet::from([address]);
                }
            }
            let initiated = match self.begin_neighbor_at(peer, address, wall, now) {
                Ok(_) => true,
                Err(error) => {
                    self.stats.control_errors += 1;
                    self.record_drop(error);
                    false
                }
            };
            self.check_native()?;
            if initiated {
                self.enrollment.as_mut().expect("present").autonomy.dials += 1;
                excluded.insert(peer);
            }
        }
        Ok(())
    }
}
