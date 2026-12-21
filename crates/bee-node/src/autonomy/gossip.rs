//! 节点与拓扑记录的接收、校验和泛洪。
use super::*;

impl Node {
    pub(crate) fn withdraw_topology(&mut self, peer: NodeId) {
        let own = self.id();
        let Some(e) = self.enrollment.as_mut() else {
            return;
        };
        let s = &mut e.autonomy;
        s.topology.remove_member(peer);
        s.directory.remove(&peer);
        s.punch.remove(peer, own);
        s.observed_hops.remove(&peer);
        s.dial_after.remove(&peer);
        s.links.retain(|(id, _), _| *id != peer);
        if peer == own {
            #[cfg(target_os = "linux")]
            for (session, _) in s.cross_links.drain(..) {
                s.topology.remove_cross_link_session(&session);
            }
            s.queue.clear();
            s.links.clear();
            return;
        }
        s.queue.retain_mut(|f| {
            f.targets.retain(|id| *id != peer);
            !matches!(f.key,Key::Node(id) if id==peer)
                && !matches!(f.key,Key::Link(a,b,_) if a==peer || b==peer)
        });
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn node_gossip_events(&self) -> impl Iterator<Item = &NodeGossipEvent> {
        self.enrollment.iter().flat_map(|e| &e.autonomy.node_gossip)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn local_node_gossip_events(
        &self,
        sequence: Option<u64>,
    ) -> impl Iterator<Item = &NodeGossipEvent> {
        self.enrollment
            .iter()
            .flat_map(|e| &e.autonomy.local_node_gossip)
            .filter(move |event| Some(event.sequence) == sequence)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn local_node_gossip_pending(&self) -> impl Iterator<Item = &NodeId> {
        let own = Key::Node(self.id());
        self.enrollment
            .iter()
            .flat_map(|e| &e.autonomy.queue)
            .filter(move |entry| entry.key == own)
            .flat_map(|entry| &entry.targets)
            .take(NODE_GOSSIP_HISTORY)
    }

    pub(super) fn record_node_gossip(&mut self, event: NodeGossipEvent) {
        if let Some(e) = self.enrollment.as_mut() {
            let history = &mut e.autonomy.node_gossip;
            if history.len() == NODE_GOSSIP_HISTORY {
                history.pop_front();
            }
            history.push_back(event);
        }
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn receive_autonomy(
        &mut self,
        ingress: NodeId,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.receive_autonomy_message(ingress, bytes, wall, now, None)
    }

    pub(crate) fn receive_autonomy_message(
        &mut self,
        ingress: NodeId,
        bytes: &[u8],
        wall: u64,
        now: u64,
        message_id: Option<[u8; 16]>,
    ) -> Result<()> {
        self.check_member_lease(ingress, now, false)?;
        if bytes.starts_with(b"TCKT") {
            return self.accept_authority_ticket(Ticket::decode(bytes)?, Some(ingress), wall, now);
        }
        let record = Record::decode(bytes)?;
        if !matches!(record.body, Body::CrossLink { .. }) {
            record.verify_origin(self.trust.network, wall)?;
        }
        let fact = message_id
            .filter(|_| matches!(record.body, Body::Node { .. }))
            .map(|id| (id, record.id(), record.sequence));
        let result = self.accept_autonomy_record(ingress, bytes, record, wall, now);
        if let Some((message_id, origin, sequence)) = fact {
            self.record_node_gossip(NodeGossipEvent {
                message_id: Some(message_id),
                origin,
                neighbor: ingress,
                sequence,
                at_ms: now,
                stage: "received",
                error: result.as_ref().err().map(|error| match error {
                    Error::Invalid(reason) => *reason,
                    Error::Rpc(failure) => failure.reason(),
                    Error::Sequence(_) => "sequence",
                    Error::Topology(_) => "topology",
                    Error::Hint(_) => "hint",
                    Error::Path(_) => "path",
                    _ => "RECORD_ERROR",
                }),
            });
        }
        result
    }

    pub(super) fn accept_autonomy_record(
        &mut self,
        ingress: NodeId,
        bytes: &[u8],
        record: Record,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let id = record.id();
        if matches!(record.body, Body::CrossLink { .. }) {
            let e = self
                .enrollment
                .as_mut()
                .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?;
            if e.autonomy.topology.insert_forwarded_cross_link(
                record.clone(),
                &e.members,
                ingress,
                wall,
                now,
            )? {
                e.autonomy.accepted += 1;
                self.flood(
                    cross_record_key(&record)?,
                    bytes.to_vec(),
                    record.expires,
                    FloodSource::Peer(ingress),
                    wall,
                    now,
                );
            }
            return Ok(());
        }
        if id == self.id() {
            return Ok(());
        }
        if !self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?
            .autonomy
            .topology
            .check_sequence(&record)?
        {
            return Ok(());
        }
        if let Body::Node { ticket, boot, .. } = &record.body {
            let ticket = Ticket::decode(ticket)?;
            if ticket.claims.subject != record.public {
                return Err(Error::Invalid("TICKET_SUBJECT_MISMATCH"));
            }
            // Signed Node facts stay valid when another NAT uses the same private tuple.
            // Scope/self aliases are filtered only from the local dial directory below.
            let s = &self.enrollment.as_ref().expect("enabled").autonomy;
            let old_boot = s.topology.known_boot(&id);
            let old_hop = s.observed_hops.get(&id).copied();
            self.admit_member_ticket(ticket.clone(), wall, now)?;
            if old_boot.is_some_and(|old| old != *boot) {
                let fresh = self
                    .neighbor_epoch(id)
                    .is_some_and(|epoch| Some(epoch) != old_hop);
                self.retire_peer_business(id, wall, now);
                if !fresh {
                    self.mark_down(id, wall, now);
                }
            }
        }
        let observed_hop = self.neighbor_epoch(id);
        let own = self.addresses()?;
        let observed = match &record.body {
            Body::Node { endpoints, .. } => endpoints
                .iter()
                .filter(|h| {
                    !own.contains(&h.address)
                        && match h.transport {
                            TransportKind::Udp4 | TransportKind::Udp6 => {
                                self.autonomy_udp_permitted(id, h.address)
                            }
                            TransportKind::Tcp4 | TransportKind::Tcp6 => self
                                .transport_policy()
                                .check_peer(bee_core::native::Protocol::Tcp, id, h.address)
                                .is_ok(),
                        }
                })
                .cloned()
                .collect::<Vec<EndpointHint>>(),
            _ => Vec::new(),
        };
        // A restart may leave the record without a dialable listener (wildcard bind or a
        // hidden mapping correctly publishes no private tuple). The operator's exact pin is
        // trusted host configuration rather than a reachability claim, so keep it a local
        // candidate. Membership, policy, TTL and sequence still gate the update.
        let pinned = self
            .enrollment
            .as_ref()
            .and_then(|e| e.autonomy.seeds.get(&id))
            .map(Vec::as_slice)
            .unwrap_or_default();
        // Merge by address and transport: signed record hints keep their exact order and
        // priority, and an exact pin only fills a free slot. The directory caps hints at four.
        let mut hints = observed;
        for address in pinned
            .iter()
            .copied()
            .filter(|address| !own.contains(address))
        {
            if hints.len() >= 4 {
                break;
            }
            let transport = if address.is_ipv6() {
                TransportKind::Udp6
            } else {
                TransportKind::Udp4
            };
            if self.autonomy_udp_permitted(id, address)
                && !hints
                    .iter()
                    .any(|hint| hint.address == address && hint.transport == transport)
            {
                hints.push(EndpointHint {
                    address,
                    transport,
                    priority: 0,
                });
            }
        }
        let e = self
            .enrollment
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?;
        if !e
            .autonomy
            .topology
            .insert(record.clone(), &e.members, wall, now)?
        {
            return Ok(());
        }
        e.autonomy.accepted += 1;
        let joined_bootstrap =
            matches!(&record.body, Body::Node { .. }) && e.autonomy.bootstrap.remove(&id);
        if matches!(&record.body, Body::Node { .. }) {
            if let Some(epoch) = observed_hop {
                e.autonomy.observed_hops.insert(id, epoch);
            }
            e.autonomy
                .dial_after
                .entry(id)
                .or_insert(now.saturating_add(1000));
            if joined_bootstrap {
                e.autonomy.directory.remove(&id);
            }
            e.autonomy.directory.update(
                HintUpdate {
                    peer: id,
                    sequence: record.sequence,
                    expires: record.expires,
                    hints,
                },
                &e.members,
                wall,
                now,
            )?;
        }
        if joined_bootstrap {
            self.announce_to_neighbor(id, wall, now);
        }
        self.flood(
            member_record_key(&record.body, id)?,
            bytes.to_vec(),
            record.expires,
            FloodSource::Peer(ingress),
            wall,
            now,
        );
        Ok(())
    }

    pub(super) fn gossip_peers(&self, now: u64) -> VecDeque<NodeId> {
        self.session_engine
            .hop_preferred
            .keys()
            .copied()
            .filter(|peer| {
                self.ready_transports(*peer, now).next().is_some()
                    && self.check_member_lease(*peer, now, false).is_ok()
            })
            .take(MAX_GOSSIP_PEERS)
            .collect()
    }

    pub(crate) fn announce_to_neighbor(&mut self, peer: NodeId, wall: u64, now: u64) {
        let own = self.id();
        let Some(e) = self.enrollment.as_mut() else {
            return;
        };
        let state = &mut e.autonomy;
        // 引导方先发。入网方收到引导公告后再回复，避免其他成员过早开始打洞。
        if state.bootstrap.contains(&peer) {
            return;
        }
        let Some(record) = state.topology.node_record(&own, wall, now) else {
            return;
        };
        // 只用空闲配额提前通知，给队列和常规补发的一份票据、一份拓扑记录留出位置。
        let pending: usize = state.queue.iter().map(|entry| entry.targets.len()).sum();
        if !state.output.can_take(pending + 3, now) {
            return;
        }
        // 邻居可能在本机公告发出后才上线，复用原签名和期限，不等整轮拓扑补发。
        let expires = record.expires;
        match record.encode() {
            Ok(bytes) => self.flood(
                Key::Node(own),
                bytes,
                expires,
                FloodSource::LocalFor(peer),
                wall,
                now,
            ),
            Err(error) => self.record_drop(error),
        }
    }

    pub(super) fn flood(
        &mut self,
        key: Key,
        bytes: Vec<u8>,
        expires: u64,
        source: FloodSource,
        wall: u64,
        now: u64,
    ) {
        if !self.current_local_record(&key, &bytes, now) {
            return;
        }
        let repair = matches!(source, FloodSource::Repair);
        let mut targets = self.gossip_peers(now);
        if let FloodSource::LocalFor(peer) = source {
            targets.retain(|id| *id == peer);
        }
        if let FloodSource::Peer(ingress) = source {
            targets.retain(|peer| *peer != ingress);
        }
        // A member ignores topology records signed by itself; tickets are different.
        if let Key::Node(author) | Key::Gateways(author) | Key::Link(author, ..) = &key {
            targets.retain(|peer| peer != author);
        }
        if targets.is_empty() {
            return;
        }
        let own = self.id();
        let Some(e) = self.enrollment.as_mut() else {
            return;
        };
        let s = &mut e.autonomy;
        // Coalesce a newer signed version; identical anti-entropy must not reset an in-flight cursor.
        let replace = s.queue.iter().position(|f| f.key == key);
        if let Some(index) = replace {
            let f = &mut s.queue[index];
            if f.bytes == bytes {
                f.repair &= repair;
                if let FloodSource::LocalFor(peer) = source
                    && !f.targets.contains(&peer)
                    && f.targets.len() < MAX_GOSSIP_PEERS
                {
                    f.targets.push_back(peer);
                }
                return;
            }
            if matches!(
                key,
                Key::Node(_) | Key::Gateways(_) | Key::Link(..) | Key::CrossLink(..)
            ) {
                // A refresh must not move unsent neighbors behind ones already served.
                let mut pending = std::mem::take(&mut f.targets);
                pending.retain(|peer| targets.contains(peer));
                targets.retain(|peer| !pending.contains(peer));
                pending.append(&mut targets);
                targets = pending;
            }
        } else if s.queue.len() >= QUEUE {
            s.queue_dropped += 1;
            let local = |key: &Key| matches!(key,Key::Node(id)|Key::Link(id,_,_) if *id==own);
            if local(&key) {
                if let Some(i) = s.queue.iter().position(|f| !local(&f.key)) {
                    s.queue.remove(i);
                } else {
                    return;
                }
            } else {
                return;
            }
        }
        if key == Key::Node(own)
            && let Some((sequence, _, _)) = s.own_node
        {
            for &peer in &targets {
                s.observe_local_node(NodeGossipEvent {
                    message_id: None,
                    origin: own,
                    neighbor: peer,
                    sequence,
                    at_ms: now,
                    stage: "queued",
                    error: None,
                });
            }
        }
        let entry = Flood {
            key,
            bytes,
            targets,
            expires,
            deadline: now.saturating_add(expires.saturating_sub(wall).saturating_mul(1000)),
            repair,
        };
        if let Some(index) = replace {
            s.queue[index] = entry;
        } else {
            s.queue.push_back(entry);
        }
    }
}
