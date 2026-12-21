//! 发布者协调：互认邻接、可撤回订阅、从叶到根安装及确认切换。
use super::*;
use bee_path::multicast::PlanError;

fn plan_failure(error: PlanError) -> Error {
    match error {
        PlanError::InvalidInput(violation) => protocol_error("multicast plan", violation.code()),
        PlanError::PublisherUnauthorized | PlanError::ReceiverUnauthorized { .. } => {
            Error::Multicast(MulticastError::Unauthorized)
        }
        PlanError::AuthorizationExpired
        | PlanError::DeadlineExceeded { .. }
        | PlanError::SpreadExceeded { .. } => Error::Multicast(MulticastError::Expired),
        PlanError::DepthLimitExceeded { .. }
        | PlanError::AdjacencyLimitExceeded { .. }
        | PlanError::SourceCapacityInsufficient
        | PlanError::ReceiverCapacityInsufficient { .. }
        | PlanError::AggregateCapacityInsufficient
        | PlanError::CapacityOverflow => Error::Multicast(MulticastError::Capacity),
        PlanError::PublisherUnavailable
        | PlanError::ReceiverUnavailable { .. }
        | PlanError::NoReceivers
        | PlanError::TopologyDisconnected { .. }
        | PlanError::SearchExhausted => Error::Multicast(MulticastError::Unavailable),
    }
}

struct Capacity {
    boot: EpochId,
    egress: u64,
    relay: u64,
    expires: u64,
}
#[derive(Clone, Copy)]
struct Edge {
    epoch: EpochId,
    ipv6: bool,
    budget: u16,
    expires: u64,
}
#[derive(Default)]
struct Confirmation {
    label: u16,
    until: u64,
}
struct Assignment {
    row: LocalPlan,
    ready: Confirmation,
    last_counter: u64,
    empty_since: Option<u64>,
}
pub(super) struct Distribution {
    pub version: u64,
    pub epoch: u32,
    pub expires: u64,
    pub receivers: BTreeSet<NodeId>,
    pub key: ContentKey,
    pub scheduler: Scheduler,
    pub counters: [u64; 16],
    pub roots: Vec<Vec<Link>>,
    pub budgets: Vec<u16>,
    pub pacing: Vec<Bucket>,
    assignments: BTreeMap<(u8, NodeId), Assignment>,
    activated: BTreeSet<NodeId>,
    participants: BTreeSet<NodeId>,
    retry: u64,
    timeout: u64,
    rejected: Option<MulticastError>,
}
impl Distribution {
    fn retire(&self, m: &mut State, k: SessionKey, out: &mut Outbox) {
        for &peer in &self.participants {
            out.push(
                peer,
                k,
                Message::Retire {
                    version: self.version,
                    reason: 1,
                },
            );
        }
        m.reservations.release(k, self.version);
        m.stats.retired += 1;
    }
    pub(super) fn live(&self, m: &State, node: &Node, k: SessionKey, s: &Source, now: u64) -> bool {
        self.expires > now
            && self
                .receivers
                .iter()
                .all(|&peer| s.subscribed(node, &m.config, k, peer, now))
            && self.assignments.iter().all(|(&(_, peer), a)| {
                let p = &a.row;
                if p.local_delivery
                    && node
                        .path_runtime
                        .check_policy_distance(
                            peer,
                            if p.parent.peer == k.publisher { 1 } else { 2 },
                        )
                        .is_err()
                {
                    return false;
                }
                (a.ready.label == 0 || a.ready.until > now)
                    && s.capacity.get(&peer).is_some_and(|c| {
                        c.expires > now
                            && (p.children.is_empty()
                                || (c.relay > 0
                                    && node.mc_allowed(&m.config, &k, peer, Role::Relay, now)))
                    })
                    && s.edge(m, node, k, p.parent.peer, peer, now)
                        .is_some_and(|e| {
                            e.epoch == p.parent.adjacency_epoch && e.budget >= p.frame_budget
                        })
            })
    }
    fn progress(
        &mut self,
        node: &Node,
        m: &State,
        k: SessionKey,
        now: u64,
        out: &mut Outbox,
    ) -> Result<bool> {
        if let Some(error) = self.rejected.clone() {
            return Err(Error::Multicast(error));
        }
        if self.timeout <= now || self.expires <= now {
            return Err(Error::Multicast(MulticastError::Expired));
        }
        if self.activated == self.participants {
            return Ok(true);
        }
        if self.retry > now {
            return Ok(false);
        }
        self.retry = now.saturating_add(RETRY);
        let mut waiting = false;
        for (&(tree, peer), a) in &self.assignments {
            if a.ready.until > now {
                continue;
            }
            waiting = true;
            let mut p = a.row.clone();
            for child in &mut p.children {
                child.label = self.assignments[&(tree, child.peer)].ready.label;
            }
            if p.children.iter().all(|c| c.label != 0) {
                out.push(peer, k, Message::Install(p));
            }
        }
        if waiting {
            return Ok(false);
        }
        for (tree, children) in self.roots.iter_mut().enumerate() {
            for link in children {
                link.label = self.assignments[&(tree as u8, link.peer)].ready.label;
            }
        }
        for &peer in self.participants.difference(&self.activated) {
            if self.receivers.contains(&peer) {
                let Some(epoch) = node.session_epoch(peer) else {
                    continue;
                };
                let Some(session) = node.session_engine.sessions.get(&(peer, epoch)) else {
                    continue;
                };
                let Some(cap) = m.peers.get(&peer) else {
                    continue;
                };
                let sealed = session.seal_multicast_key(
                    &self.key,
                    &context(k, self.version, 0),
                    self.epoch,
                    cap.boot,
                    now / 1000,
                )?;
                out.push(
                    peer,
                    k,
                    Message::Key {
                        version: self.version,
                        content_epoch: self.epoch,
                        session: epoch,
                        sealed,
                    },
                );
            }
            out.push(
                peer,
                k,
                Message::Activate {
                    version: self.version,
                    content_epoch: self.epoch,
                },
            );
        }
        Ok(false)
    }
}

pub(super) struct Source {
    leases: SubscriptionLeaseTable,
    capacity: BTreeMap<NodeId, Capacity>,
    links: BTreeMap<(NodeId, NodeId), Edge>,
    pub active: Option<Distribution>,
    pending: Option<Distribution>,
    version: u64,
    advertise: u64,
    plan_at: u64,
    handshake_at: u64,
    changed: u64,
    pub broadcast: BroadcastBudget,
}
impl Source {
    pub fn new(k: SessionKey) -> Result<Self> {
        let instance = PublisherInstance::new(k.publisher, k.instance)
            .map_err(|e| Error::Multicast(MulticastError::from(e)))?;
        let leases = SubscriptionLeaseTable::new(Default::default(), instance)
            .map_err(|e| Error::Multicast(MulticastError::from(e)))?;
        Ok(Self {
            leases,
            capacity: BTreeMap::new(),
            links: BTreeMap::new(),
            active: None,
            pending: None,
            version: 0,
            advertise: 0,
            plan_at: 0,
            handshake_at: 0,
            changed: 0,
            broadcast: BroadcastBudget::new(),
        })
    }
    pub fn status(&self, k: &SessionKey, now: u64) -> MulticastSourceStatus {
        let trees = self
            .active
            .iter()
            .flat_map(|p| {
                p.roots
                    .iter()
                    .enumerate()
                    .map(move |(i, c)| MulticastSourceTreeStatus {
                        tree: i,
                        safe_bps: p.scheduler.safe_rate(i as u8),
                        children: c.iter().map(|l| l.peer).collect(),
                        budget: p.budgets[i],
                    })
            })
            .collect();
        let mutual = self
            .links
            .iter()
            .filter(|((a, b), edge)| {
                a < b
                    && edge.expires > now
                    && self
                        .links
                        .get(&(*b, *a))
                        .is_some_and(|r| r.epoch == edge.epoch && r.expires > now)
            })
            .count();
        MulticastSourceStatus {
            source: k.source,
            group: k.group,
            subscriptions: self.leases.iter_active(now).count(),
            capacity_reports: self.capacity.len(),
            mutual_links: mutual,
            relays: self.capacity.values().filter(|c| c.relay > 0).count(),
            active: self.active.as_ref().map(|p| p.version),
            pending: self.pending.as_ref().map(|p| p.version),
            receivers: self.active.as_ref().map_or(0, |p| p.receivers.len()),
            trees,
        }
    }
    pub fn restart(&mut self, peer: NodeId, old: EpochId, next: Option<EpochId>) {
        if let Some(new) = next {
            let _ = self.leases.reset_subscriber_instance(peer, old, new);
        }
        self.capacity.remove(&peer);
        self.links.retain(|(a, b), _| *a != peer && *b != peer);
        self.advertise = 0;
    }
    pub fn key_allowed(&self, peer: NodeId, v: u64, now: u64) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|p| p.version == v && p.receivers.contains(&peer) && p.expires > now)
    }
    pub fn subscribed(
        &self,
        node: &Node,
        config: &Config,
        k: SessionKey,
        peer: NodeId,
        now: u64,
    ) -> bool {
        self.capacity.get(&peer).is_some_and(|c| c.expires > now)
            && node.mc_allowed(config, &k, peer, Role::Subscribe, now)
            && (!k.group.is_multicast()
                || self
                    .leases
                    .iter_active(now)
                    .any(|(key, l)| key.subscriber == peer && l.filter.accepts(k.source)))
    }
    fn edge(
        &self,
        m: &State,
        node: &Node,
        k: SessionKey,
        a: NodeId,
        b: NodeId,
        now: u64,
    ) -> Option<Edge> {
        if a == k.publisher {
            let (ep, cap, budget) = m.link(node, b, now).ok()?;
            return Some(Edge {
                epoch: cap.epoch,
                ipv6: ep.address.is_ipv6(),
                budget,
                expires: node.validated_until(b, ep)?,
            });
        }
        let x = self.links.get(&(a, b))?;
        let y = self.links.get(&(b, a))?;
        (x.epoch == y.epoch && x.ipv6 == y.ipv6 && x.expires > now && y.expires > now).then_some(
            Edge {
                budget: x.budget.min(y.budget),
                expires: x.expires.min(y.expires),
                ..*x
            },
        )
    }
    pub fn control(
        &mut self,
        node: &Node,
        config: &Config,
        k: SessionKey,
        (peer, cap): (NodeId, Capability),
        msg: &Message,
        now: u64,
    ) -> Result<()> {
        let instance = self.leases.instance();
        let lease_key = |s: &Subscription| -> Result<SubscriptionKey> {
            if cap.boot != s.subscriber_boot || !k.group.is_multicast() {
                return Err(Error::Multicast(MulticastError::Stale));
            }
            Ok(SubscriptionKey {
                network: k.network,
                domain: k.domain,
                publisher: k.publisher,
                subscriber: peer,
                group: k.group,
                interface: s.interface,
            })
        };
        let deadline = |lease: u32| now.saturating_add(lease.min(LEASE).into());
        let subscribe = node.mc_allowed(config, &k, peer, Role::Subscribe, now);
        let can_relay = node.mc_allowed(config, &k, peer, Role::Relay, now);
        match msg {
            Message::Capacity {
                subscriber_boot,
                relay,
                egress_bps,
                relay_bps,
                lease_ms,
            } if *subscriber_boot == cap.boot
                && (subscribe || can_relay)
                && relay_bps <= egress_bps =>
            {
                if !self.capacity.contains_key(&peer) && self.capacity.len() >= MAX_PEERS {
                    return Err(Error::Multicast(MulticastError::Capacity));
                }
                self.capacity.insert(
                    peer,
                    Capacity {
                        boot: cap.boot,
                        egress: *egress_bps,
                        relay: if *relay && can_relay { *relay_bps } else { 0 },
                        expires: deadline(*lease_ms),
                    },
                );
            }
            Message::Link {
                peer: other,
                adjacency_epoch,
                frame_budget,
                ipv6,
                lease_ms,
            } if *other != peer
                && *other != k.publisher
                && (subscribe || can_relay)
                && node.mc_peer_allowed(*other, now) =>
            {
                if !self.links.contains_key(&(peer, *other))
                    && self
                        .links
                        .range((peer, [0; 32])..=(peer, [255; 32]))
                        .count()
                        >= 16
                {
                    return Err(Error::Multicast(MulticastError::Capacity));
                }
                self.links.insert(
                    (peer, *other),
                    Edge {
                        epoch: *adjacency_epoch,
                        budget: *frame_budget,
                        ipv6: *ipv6,
                        expires: deadline(*lease_ms),
                    },
                );
            }
            Message::Subscribe {
                subscription,
                lease_ms,
                exclude,
                sources,
            } if subscribe => {
                if *exclude && bee_core::multicast::authorization::is_ssm_group(k.group) {
                    return Err(protocol_error(
                        "multicast subscribe",
                        "SSM requires an include filter",
                    ));
                }
                let key = lease_key(subscription)?;
                let set = sources.iter().copied().collect();
                let filter = if *exclude {
                    FilterState::Exclude(set)
                } else {
                    FilterState::Include(set)
                };
                let previous = self
                    .leases
                    .get(&key, now)
                    .is_some_and(|l| l.filter == filter);
                self.leases
                    .declare(
                        &instance,
                        cap.boot,
                        key,
                        SubscriptionLease {
                            filter,
                            content_version: subscription.version,
                            expires_at_ms: deadline(*lease_ms),
                        },
                        now,
                    )
                    .map_err(MulticastError::from)?;
                if !previous {
                    self.changed = now;
                }
            }
            Message::Refresh {
                subscription,
                lease_ms,
            } if subscribe => {
                self.leases
                    .refresh(
                        &instance,
                        cap.boot,
                        &lease_key(subscription)?,
                        subscription.version,
                        deadline(*lease_ms),
                        now,
                    )
                    .map_err(MulticastError::from)?;
            }
            Message::Withdraw(s) => {
                self.leases
                    .withdraw(&instance, cap.boot, &lease_key(s)?, s.version, now)
                    .map_err(MulticastError::from)?;
                self.changed = now;
            }
            Message::Ready {
                version,
                tree,
                label,
                lease_ms,
            } => {
                let p = self
                    .pending
                    .as_mut()
                    .filter(|p| p.version == *version && p.timeout > now)
                    .ok_or(Error::Multicast(MulticastError::Stale))?;
                let a = p
                    .assignments
                    .get_mut(&(*tree, peer))
                    .ok_or(Error::Multicast(MulticastError::Unavailable))?;
                if a.ready.label != 0 && (a.ready.label != *label || a.ready.until <= now) {
                    return Err(Error::Multicast(MulticastError::Stale));
                }
                a.ready = Confirmation {
                    label: *label,
                    until: p.expires.min(now.saturating_add((*lease_ms).into())),
                };
                p.retry = 0;
            }
            Message::Activated { version } => {
                let p = self
                    .pending
                    .as_mut()
                    .filter(|p| {
                        p.version == *version && p.timeout > now && p.participants.contains(&peer)
                    })
                    .ok_or(Error::Multicast(MulticastError::Stale))?;
                if !p.assignments.values().all(|a| a.ready.until > now) {
                    return Err(protocol_error(
                        "multicast activate",
                        "confirmation is incomplete",
                    ));
                }
                p.activated.insert(peer);
            }
            Message::Feedback {
                version,
                tree,
                delivered_bytes,
                lost_packets,
                queue_drops,
                rate_drops,
                queue_ms,
            } => {
                let p = self
                    .active
                    .as_mut()
                    .filter(|p| p.version == *version)
                    .ok_or(Error::Multicast(MulticastError::Stale))?;
                let branch = p
                    .assignments
                    .get_mut(&(*tree, peer))
                    .ok_or(Error::Multicast(MulticastError::Stale))?;
                let counter = p.counters[usize::from(*tree)];
                let sent = counter > branch.last_counter;
                branch.last_counter = counter;
                // 源持续发送而分支持续零接收时，空报告不能无限续期。空闲流不作故障处理。
                if sent && *delivered_bytes == 0 {
                    let since = *branch.empty_since.get_or_insert(now);
                    if now.saturating_sub(since) >= 1_000 {
                        return Err(Error::Multicast(MulticastError::DeliveryFailed));
                    }
                } else {
                    branch.empty_since = None;
                }
                let drops = lost_packets
                    .saturating_add(*queue_drops)
                    .saturating_add(*rate_drops);
                p.scheduler
                    .feedback(*tree, peer, *delivered_bytes, drops, *queue_ms, now);
            }
            Message::Reject { reason, .. } => {
                let rejection = if *reason == bee_wire::control::multicast::REJECT_CAPACITY {
                    MulticastError::Reservation(bee_core::ReservationFailure::Capacity)
                } else {
                    MulticastError::Rejected
                };
                if let Some(p) = self
                    .pending
                    .as_mut()
                    .filter(|p| p.participants.contains(&peer))
                {
                    p.rejected = Some(rejection.clone());
                }
                return Err(Error::Multicast(rejection));
            }
            _ => return Err(Error::Multicast(MulticastError::Unauthorized)),
        }
        Ok(())
    }
    fn build(
        &mut self,
        m: &mut State,
        node: &Node,
        k: SessionKey,
        receivers: BTreeSet<NodeId>,
        now: u64,
    ) -> Result<Distribution> {
        let version = self
            .version
            .checked_add(1)
            .ok_or(Error::Multicast(MulticastError::Exhausted))?;
        let epoch =
            u32::try_from(version).map_err(|_| Error::Multicast(MulticastError::Exhausted))?;
        let expires = now.saturating_add(u64::from(PLAN_LEASE));
        let mut nodes = BTreeMap::new();
        let mut relays = BTreeSet::new();
        nodes.insert(
            k.publisher,
            MulticastNode {
                id: k.publisher,
                egress_bps: m.egress,
                relay_bps: 0,
                ingress_bps: m.egress,
                expires_at_ms: expires,
            },
        );
        for (&id, c) in &self.capacity {
            if c.expires <= now || !m.peers.get(&id).is_some_and(|cap| cap.boot == c.boot) {
                continue;
            }
            let relay = c.relay > 0 && node.mc_allowed(&m.config, &k, id, Role::Relay, now);
            if relay {
                relays.insert(id);
            }
            if relay || receivers.contains(&id) {
                nodes.insert(
                    id,
                    MulticastNode {
                        id,
                        egress_bps: c.egress,
                        relay_bps: c.relay,
                        ingress_bps: u64::MAX,
                        expires_at_ms: c.expires,
                    },
                );
            }
        }
        let mut edges = Vec::new();
        let mut links = BTreeMap::new();
        for &a in nodes.keys() {
            for &b in nodes.keys() {
                if a == b || b == k.publisher || (a != k.publisher && a > b) {
                    continue;
                }
                let Some(e) = self.edge(m, node, k, a, b, now) else {
                    continue;
                };
                let transport = if e.ipv6 {
                    TransportKind::Udp6
                } else {
                    TransportKind::Udp4
                };
                links.insert((a, b), e.epoch);
                links.insert((b, a), e.epoch);
                edges.push(MulticastEdge {
                    a,
                    b,
                    transport,
                    cost: 1,
                    latency_ms: 0,
                    capacity_bps: nodes[&a].egress_bps.max(nodes[&b].egress_bps),
                    max_frame_bytes: e.budget,
                    expires_at_ms: e.expires,
                });
            }
        }
        let demand = if k.group.is_multicast() {
            m.config.rate_bps
        } else {
            BROADCAST_BPS
        };
        let payload = 1000u32;
        let wire = payload
            + bee_wire::multicast::OVERHEAD as u32
            + if edges.iter().any(|e| e.transport == TransportKind::Udp6) {
                48
            } else {
                28
            };
        let flow = MulticastFlow {
            network: k.network,
            domain: k.domain,
            publisher: k.publisher,
            publisher_instance: k.instance,
            source: k.source,
            group: k.group,
            protocol: k.protocol,
            flow_tag: k.flow_tag,
        };
        let trees = if k.group.is_multicast() {
            let input = MulticastInput {
                flow,
                authorization: MulticastAuthorization {
                    publish: true,
                    receivers: receivers.clone(),
                    relays,
                    expires_at_ms: expires,
                },
                receivers: receivers.clone(),
                nodes,
                edges,
                occupied_adjacencies: BTreeSet::new(),
                demand_bps: demand,
                traffic: MulticastTraffic {
                    payload_bytes: payload,
                    wire_bytes: wire,
                    required_frame_bytes: 1200,
                },
                limits: MulticastLimits {
                    max_trees: 8,
                    max_fanout: 16,
                    max_depth: 8,
                    max_distinct_adjacencies: 512,
                    deadline_ms: None,
                    max_spread_ms: None,
                },
                now_ms: now,
                input_revision: version,
            };
            plan_udp_multicast(&input).map_err(plan_failure)?.trees
        } else {
            if receivers.len() > 16 {
                return Err(Error::Multicast(MulticastError::Capacity));
            }
            let mut children = Vec::new();
            for &id in &receivers {
                let edge = self
                    .edge(m, node, k, k.publisher, id, now)
                    .ok_or(Error::Multicast(MulticastError::NeighborUnavailable))?;
                children.push(MulticastChild {
                    node: id,
                    transport: if edge.ipv6 {
                        TransportKind::Udp6
                    } else {
                        TransportKind::Udp4
                    },
                });
            }
            vec![MulticastTree {
                rate_bps: demand,
                frame_limit_bytes: 1200,
                branches: BTreeMap::from([(k.publisher, children)]),
            }]
        };
        let mut masks = BTreeMap::<NodeId, u16>::new();
        for (i, t) in trees.iter().enumerate() {
            for child in t.branches.values().flatten() {
                *masks.entry(child.node).or_default() |= 1 << i;
            }
        }
        let mut assignments = BTreeMap::new();
        let mut roots = Vec::new();
        let mut budgets = Vec::new();
        let mut reserve = 0u64;
        let mut scheduler =
            Scheduler::new(&trees.iter().map(|t| t.rate_bps).collect::<Vec<_>>(), now)
                .map_err(|_| protocol_error("multicast scheduler", "invalid tree rates"))?;
        for (i, t) in trees.iter().enumerate() {
            let rate = u64::try_from(
                (u128::from(t.rate_bps) * u128::from(wire)).div_ceil(u128::from(payload)),
            )
            .map_err(|_| Error::Multicast(MulticastError::Capacity))?;
            let children = |id: NodeId| -> Vec<Link> {
                t.branches
                    .get(&id)
                    .into_iter()
                    .flatten()
                    .map(|c| Link {
                        peer: c.node,
                        adjacency_epoch: links[&(id, c.node)],
                        label: 0,
                    })
                    .collect()
            };
            let first = children(k.publisher);
            reserve = reserve.saturating_add(rate.saturating_mul(first.len() as u64));
            roots.push(first);
            budgets.push(t.frame_limit_bytes);
            for (&parent, list) in &t.branches {
                for c in list {
                    let id = c.node;
                    let row = LocalPlan {
                        version,
                        tree: i as u8,
                        tree_mask: masks[&id],
                        content_epoch: epoch,
                        lease_ms: PLAN_LEASE,
                        wire_bps_per_child: rate,
                        frame_budget: t.frame_limit_bytes,
                        local_delivery: receivers.contains(&id),
                        parent: Link {
                            peer: parent,
                            adjacency_epoch: links[&(parent, id)],
                            label: 0,
                        },
                        children: children(id),
                    };
                    assignments.insert(
                        (i as u8, id),
                        Assignment {
                            row,
                            ready: Confirmation::default(),
                            last_counter: 0,
                            empty_since: None,
                        },
                    );
                    scheduler.feedback(i as u8, id, 0, 0, 0, now);
                }
            }
        }
        let key = ContentKey::generate()?;
        m.reservations
            .reserve(k, version, reserve, 0, expires, now)
            .map_err(reservation_error)?;
        self.version = version;
        Ok(Distribution {
            version,
            epoch,
            expires,
            receivers,
            key,
            scheduler,
            counters: [0; 16],
            roots,
            budgets,
            pacing: trees
                .iter()
                .map(|t| super::rate_bucket(t.rate_bps))
                .collect(),
            assignments,
            activated: BTreeSet::new(),
            participants: masks.into_keys().collect(),
            retry: 0,
            timeout: now.saturating_add(INSTALL_TIMEOUT),
            rejected: None,
        })
    }
    pub fn maintain(
        &mut self,
        m: &mut State,
        node: &mut Node,
        k: SessionKey,
        wall: u64,
        now: u64,
        out: &mut Outbox,
    ) -> Result<()> {
        self.leases.expire(now).map_err(MulticastError::from)?;
        self.capacity.retain(|id, c| {
            c.expires > now && m.peers.get(id).is_some_and(|cap| cap.boot == c.boot)
        });
        self.links.retain(|_, edge| edge.expires > now);
        let allowed = m.allowed(node, k, now);
        if allowed && now >= self.advertise {
            self.advertise = now.saturating_add(ADVERTISE);
            for &id in m.peers.keys() {
                if [Role::Subscribe, Role::Relay]
                    .into_iter()
                    .any(|role| node.mc_allowed(&m.config, &k, id, role, now))
                {
                    out.push(
                        id,
                        k,
                        Message::Publish {
                            content_epoch: self.version.max(1) as u32,
                            lease_ms: LEASE,
                        },
                    );
                }
            }
        }
        for pending in [true, false] {
            let slot = if pending { &self.pending } else { &self.active };
            if slot
                .as_ref()
                .is_some_and(|p| !allowed || !p.live(m, node, k, self, now))
            {
                let old = if pending {
                    self.pending.take()
                } else {
                    self.active.take()
                }
                .unwrap();
                old.retire(m, k, out);
            }
        }
        if !allowed {
            return Ok(());
        }
        if let Some(p) = &mut self.pending {
            match p.progress(node, m, k, now, out) {
                Ok(true) => {
                    for &(tree, peer) in p.assignments.keys() {
                        p.scheduler.recover(tree, peer, now);
                    }
                    m.reservations
                        .activate(k, p.version, now)
                        .map_err(reservation_error)?;
                    if let Some(old) = self.active.take() {
                        old.retire(m, k, out);
                    }
                    self.active = self.pending.take();
                    m.stats.last_error = None;
                }
                Ok(false) => {}
                Err(e) => {
                    self.pending.take().unwrap().retire(m, k, out);
                    self.plan_at = now.saturating_add(1_000);
                    return Err(e);
                }
            }
            return Ok(());
        }
        if now < self.plan_at || now < self.changed.saturating_add(300) {
            return Ok(());
        }
        self.plan_at = now.saturating_add(500);
        let receivers: BTreeSet<_> = self
            .capacity
            .keys()
            .copied()
            .filter(|&id| self.subscribed(node, &m.config, k, id, now))
            .collect();
        if receivers.is_empty() {
            return Ok(());
        }
        let mut ready = true;
        for &peer in &receivers {
            if node
                .session_epoch(peer)
                .and_then(|epoch| node.session_engine.sessions.get(&(peer, epoch)))
                .is_none_or(|s| s.needs_rekey(now / 1000))
            {
                ready = false;
                if now >= self.handshake_at
                    && !node
                        .session_engine
                        .handshakes
                        .values()
                        .any(|h| h.peer == peer && h.mode == bee_core::session::Mode::EndToEnd)
                {
                    let _ = node.begin_session(peer, wall, now);
                }
            }
        }
        if !ready {
            if now >= self.handshake_at {
                self.handshake_at = now.saturating_add(2_000);
            }
            return Ok(());
        }
        if self.active.as_ref().is_some_and(|p| {
            p.receivers == receivers
                && p.expires > now.saturating_add(INSTALL_TIMEOUT + 1_000)
                && (0..p.roots.len()).all(|i| p.scheduler.safe_rate(i as u8) > 0)
        }) {
            return Ok(());
        }
        self.pending = Some(self.build(m, node, k, receivers, now)?);
        Ok(())
    }
}
