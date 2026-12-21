//! 下游按树安装。每个接收标签仅由本机分配，未激活的标签不能收数据。
use super::*;

#[derive(Default)]
pub(super) struct TreeSample {
    pub replay: ReplayWindow,
    pub gaps: super::gaps::Gaps,
    pub bytes: u64,
    pub queue_drops: u32,
    pub rate_drops: u32,
}

pub(super) struct Installed {
    pub version: u64,
    pub epoch: u32,
    pub expires: u64,
    pub rows: BTreeMap<u8, LocalPlan>,
    pub key: Option<ContentKey>,
    pub samples: BTreeMap<u8, TreeSample>,
    pub pacing: BTreeMap<u8, Bucket>,
    mask: u16,
}
impl Installed {
    fn matches(&self, v: u64, epoch: u32, now: u64) -> bool {
        self.version == v && self.epoch == epoch && self.expires > now
    }
    fn valid(&self, m: &State, node: &Node, k: SessionKey, now: u64) -> bool {
        self.expires > now
            && self
                .rows
                .values()
                .all(|p| m.validate_row(node, k, p, now).is_ok())
    }
}

pub(super) struct Participant {
    pub active: Option<Installed>,
    pending: Option<Installed>,
    highest: u64,
    advertisement: u64,
    report: u64,
    subscription: u64,
    subscribed: bool,
    last_feedback: u64,
    pub broadcast: BroadcastBudget,
}
impl Participant {
    fn new() -> Self {
        Self {
            active: None,
            pending: None,
            highest: 0,
            advertisement: 0,
            report: 0,
            subscription: 0,
            subscribed: false,
            last_feedback: 0,
            broadcast: BroadcastBudget::new(),
        }
    }
    pub fn status(&self, k: &SessionKey, now: u64) -> MulticastParticipantStatus {
        let trees = self
            .active
            .iter()
            .flat_map(|p| p.rows.values())
            .map(|r| MulticastParticipantTreeStatus {
                tree: r.tree,
                parent: r.parent.peer,
                children: r.children.iter().map(|c| c.peer).collect(),
                frame_budget: r.frame_budget,
                local_delivery: r.local_delivery && self.subscribed,
            })
            .collect();
        MulticastParticipantStatus {
            publisher: k.publisher,
            source: k.source,
            group: k.group,
            subscribed: self.subscribed,
            active: self.active.as_ref().map(|p| p.version),
            pending: self.pending.as_ref().map(|p| p.version),
            lease_ms: self.active.as_ref().map(|p| p.expires.saturating_sub(now)),
            trees,
        }
    }
    pub fn membership_changed(
        &mut self,
        k: SessionKey,
        groups: &BTreeMap<MembershipKey, FilterState>,
    ) {
        self.report = 0;
        if k.group.is_multicast()
            && !groups
                .iter()
                .any(|(g, f)| g.group == k.group && f.accepts(k.source))
        {
            self.stop_delivery();
        }
    }
    fn stop_delivery(&mut self) {
        for p in self.active.iter_mut().chain(self.pending.iter_mut()) {
            p.key = None;
        }
    }
    fn retire(&mut self, m: &mut State, k: SessionKey, version: u64) {
        self.highest = self.highest.max(version);
        for slot in [&mut self.active, &mut self.pending] {
            if slot.as_ref().is_some_and(|p| p.version == version)
                && let Some(plan) = slot.take()
            {
                for row in plan.rows.values() {
                    m.labels.remove(&row.parent.label);
                }
                m.reservations.release(k, version);
                m.stats.retired += 1;
            }
        }
    }
    fn install(
        &mut self,
        m: &mut State,
        node: &Node,
        k: SessionKey,
        row: &LocalPlan,
        now: u64,
    ) -> Result<(u16, u32)> {
        if row.parent.label != 0 || row.lease_ms > PLAN_LEASE {
            return Err(protocol_error(
                "multicast install",
                "parent label must be unset and lease bounded",
            ));
        }
        m.validate_row(node, k, row, now)?;
        let mut deadline = now.saturating_add(row.lease_ms.into());
        let mut charge = u64::try_from(row.children.len())
            .unwrap()
            .checked_mul(row.wire_bps_per_child)
            .ok_or(Error::Multicast(MulticastError::Capacity))?;
        if let Some(p) = self.pending.as_ref().filter(|p| p.version == row.version) {
            if !p.matches(row.version, row.content_epoch, now)
                || p.mask != row.tree_mask
                || p.rows
                    .values()
                    .any(|r| r.local_delivery != row.local_delivery)
            {
                return Err(Error::Multicast(MulticastError::PlanConflict));
            }
            deadline = p.expires;
            if let Some(existing) = p.rows.get(&row.tree) {
                let mut expected = row.clone();
                expected.parent.label = existing.parent.label;
                if *existing != expected {
                    return Err(Error::Multicast(MulticastError::PlanConflict));
                }
                return Ok((existing.parent.label, (deadline - now) as u32));
            }
            for r in p.rows.values() {
                charge = charge
                    .checked_add(
                        r.wire_bps_per_child
                            .checked_mul(r.children.len() as u64)
                            .ok_or(Error::Multicast(MulticastError::Capacity))?,
                    )
                    .ok_or(Error::Multicast(MulticastError::Capacity))?;
            }
        } else if row.version <= self.highest {
            return Err(Error::Multicast(MulticastError::Stale));
        }
        let label = m.allocate_label()?;
        m.reservations
            .reserve(k, row.version, charge, charge, deadline, now)
            .map_err(super::reservation_error)?;
        if let Some(old) = self.pending.as_ref().filter(|p| p.version != row.version) {
            self.retire(m, k, old.version);
        }
        self.highest = row.version;
        let p = self.pending.get_or_insert_with(|| Installed {
            version: row.version,
            epoch: row.content_epoch,
            expires: deadline,
            mask: row.tree_mask,
            rows: BTreeMap::new(),
            key: None,
            samples: BTreeMap::new(),
            pacing: BTreeMap::new(),
        });
        let mut local = row.clone();
        local.parent.label = label;
        p.rows.insert(row.tree, local);
        p.samples.entry(row.tree).or_default();
        p.pacing
            .insert(row.tree, rate_bucket(row.wire_bps_per_child));
        m.labels.insert(label, (k, row.version, row.tree));
        Ok((label, (deadline - now) as u32))
    }
    fn control(
        &mut self,
        m: &mut State,
        node: &mut Node,
        k: SessionKey,
        msg: &Message,
        now: u64,
        out: &mut Outbox,
    ) -> Result<()> {
        let peer = k.publisher;
        match msg {
            Message::Publish { lease_ms, .. } => {
                if *lease_ms > LEASE {
                    return Err(protocol_error(
                        "multicast lease",
                        "lease exceeds the allowed maximum",
                    ));
                }
                self.advertisement = now.saturating_add((*lease_ms).into());
            }
            Message::Install(row) => {
                let (label, lease_ms) = self.install(m, node, k, row, now)?;
                out.push(
                    peer,
                    k,
                    Message::Ready {
                        version: row.version,
                        tree: row.tree,
                        label,
                        lease_ms,
                    },
                );
            }
            Message::Key {
                version,
                content_epoch,
                session,
                sealed,
            } => {
                if self
                    .active
                    .as_ref()
                    .is_some_and(|p| p.matches(*version, *content_epoch, now))
                {
                    return Ok(());
                }
                let p = self
                    .pending
                    .as_mut()
                    .filter(|p| p.matches(*version, *content_epoch, now))
                    .ok_or(Error::Multicast(MulticastError::Unavailable))?;
                if !m.wants(node, k, now)
                    || !p.rows.values().all(|r| r.local_delivery)
                    || node.session_epoch(peer) != Some(*session)
                {
                    return Err(Error::Multicast(MulticastError::Unauthorized));
                }
                let session = node
                    .session_engine
                    .sessions
                    .get_mut(&(peer, *session))
                    .ok_or(Error::Multicast(MulticastError::Unavailable))?;
                p.key = Some(session.open_multicast_key(
                    sealed,
                    &context(k, *version, 0),
                    *content_epoch,
                    m.boot,
                )?);
            }
            Message::Activate {
                version,
                content_epoch,
            } => {
                if !self
                    .active
                    .as_ref()
                    .is_some_and(|p| p.matches(*version, *content_epoch, now))
                {
                    let p = self
                        .pending
                        .as_ref()
                        .filter(|p| p.matches(*version, *content_epoch, now))
                        .ok_or(Error::Multicast(MulticastError::Unavailable))?;
                    if p.rows.len() != p.mask.count_ones() as usize
                        || !p.valid(m, node, k, now)
                        || p.rows.values().any(|r| r.local_delivery && p.key.is_none())
                    {
                        return Err(Error::Multicast(MulticastError::Unavailable));
                    }
                    m.reservations
                        .activate(k, *version, now)
                        .map_err(super::reservation_error)?;
                    if let Some(old) = &self.active {
                        self.retire(m, k, old.version);
                    }
                    self.active = self.pending.take();
                    self.last_feedback = now;
                }
                out.push(peer, k, Message::Activated { version: *version });
            }
            Message::Retire { version, .. } => self.retire(m, k, *version),
            _ => {
                return Err(protocol_error(
                    "multicast control",
                    "unexpected control direction",
                ));
            }
        }
        Ok(())
    }
    fn maintain(&mut self, m: &mut State, node: &Node, k: SessionKey, now: u64, out: &mut Outbox) {
        let live = self.advertisement > now
            && m.allowed(node, k, now)
            && m.link(node, k.publisher, now).is_ok();
        let wants = live && m.wants(node, k, now);
        let relay =
            live && m.relay != 0 && node.mc_allowed(&m.config, &k, node.id(), Role::Relay, now);
        if !wants {
            self.stop_delivery();
        }
        for pending in [true, false] {
            let slot = if pending { &self.pending } else { &self.active };
            if let Some(p) = slot
                && (!live
                    || p.expires <= now
                    || p.rows.values().any(|row| {
                        (!relay && !row.children.is_empty())
                            || (!wants && row.children.is_empty())
                            || !m.valid_edge(node, &row.parent, row.frame_budget, now)
                            || row
                                .children
                                .iter()
                                .any(|child| !m.valid_edge(node, child, row.frame_budget, now))
                    }))
            {
                self.retire(m, k, p.version);
            }
        }
        if self.subscribed != wants {
            self.report = 0;
        }
        if now >= self.report {
            self.report = now.saturating_add(ADVERTISE);
            self.subscription = self.subscription.saturating_add(1);
            let subscription = Subscription {
                subscriber_boot: m.boot,
                interface: 1,
                version: self.subscription,
            };
            if wants && k.group.is_multicast() {
                let Some((_, filter)) = m
                    .groups
                    .iter()
                    .find(|(g, f)| g.group == k.group && f.accepts(k.source))
                else {
                    return;
                };
                let (exclude, sources) = match filter {
                    FilterState::Include(s) => (false, s),
                    FilterState::Exclude(s) => (true, s),
                    FilterState::None => return,
                };
                out.push(
                    k.publisher,
                    k,
                    Message::Subscribe {
                        subscription,
                        lease_ms: LEASE,
                        exclude,
                        sources: sources.iter().copied().collect(),
                    },
                );
            } else if self.subscribed && k.group.is_multicast() {
                out.push(k.publisher, k, Message::Withdraw(subscription));
            }
            self.subscribed = wants;
            if wants || relay {
                out.push(
                    k.publisher,
                    k,
                    Message::Capacity {
                        subscriber_boot: m.boot,
                        relay,
                        egress_bps: m.egress,
                        relay_bps: if relay { m.relay } else { 0 },
                        lease_ms: LEASE,
                    },
                );
                if k.group.is_multicast() {
                    for &peer in m.peers.keys().filter(|&&p| p != k.publisher).take(16) {
                        if let Ok((ep, cap, frame_budget)) = m.link(node, peer, now) {
                            out.push(
                                k.publisher,
                                k,
                                Message::Link {
                                    peer,
                                    adjacency_epoch: cap.epoch,
                                    frame_budget,
                                    ipv6: ep.address.is_ipv6(),
                                    lease_ms: LEASE,
                                },
                            );
                        }
                    }
                }
            }
        }
        if let Some(p) = &mut self.active
            && now.saturating_sub(self.last_feedback) >= 500
        {
            self.last_feedback = now;
            let stats = node.egress_stats(now);
            let queue_ms =
                (stats.queued_bytes as u64 * 8_000 / m.egress.max(1)).min(u32::MAX.into()) as u32;
            for (&tree, sample) in &mut p.samples {
                let lost_packets = sample.gaps.report();
                let delivered_bytes = std::mem::take(&mut sample.bytes);
                let queue_drops = std::mem::take(&mut sample.queue_drops);
                let rate_drops = std::mem::take(&mut sample.rate_drops);
                m.stats.sequence_gaps += u64::from(lost_packets);
                m.stats.queue_drops += u64::from(queue_drops);
                m.stats.rate_drops += u64::from(rate_drops);
                out.push(
                    k.publisher,
                    k,
                    Message::Feedback {
                        version: p.version,
                        tree,
                        delivered_bytes,
                        lost_packets,
                        queue_drops,
                        rate_drops,
                        queue_ms,
                    },
                );
            }
        }
    }
}

impl State {
    fn allocate_label(&mut self) -> Result<u16> {
        for _ in 0..=self.labels.len() {
            self.next_label = self.next_label.wrapping_add(1).max(1);
            if !self.labels.contains_key(&self.next_label) {
                return Ok(self.next_label);
            }
        }
        Err(Error::Multicast(MulticastError::Capacity))
    }
    pub(super) fn valid_edge(&self, node: &Node, link: &Link, budget: u16, now: u64) -> bool {
        self.link(node, link.peer, now)
            .is_ok_and(|(_, cap, limit)| cap.epoch == link.adjacency_epoch && limit >= budget)
    }
    fn validate_row(&self, node: &Node, k: SessionKey, p: &LocalPlan, now: u64) -> Result<()> {
        if (p.local_delivery && !self.wants(node, k, now))
            || (!p.children.is_empty()
                && !node.mc_allowed(&self.config, &k, node.id(), Role::Relay, now))
            || (!k.group.is_multicast() && (!p.children.is_empty() || p.parent.peer != k.publisher))
        {
            return Err(Error::Multicast(MulticastError::Unauthorized));
        }
        if p.local_delivery {
            node.path_runtime.check_policy_distance(
                k.publisher,
                if p.parent.peer == k.publisher { 1 } else { 2 },
            )?;
        }
        if !self.valid_edge(node, &p.parent, p.frame_budget, now)
            || (p.parent.peer != k.publisher
                && !node.mc_allowed(&self.config, &k, p.parent.peer, Role::Relay, now))
            || p.children.iter().any(|l| {
                l.peer == k.publisher
                    || !self.valid_edge(node, l, p.frame_budget, now)
                    || ![Role::Subscribe, Role::Relay]
                        .into_iter()
                        .any(|role| node.mc_allowed(&self.config, &k, l.peer, role, now))
            })
        {
            return Err(Error::Multicast(MulticastError::Unauthorized));
        }
        Ok(())
    }
    pub(super) fn handle(
        &mut self,
        node: &mut Node,
        e: &Envelope,
        k: SessionKey,
        msg: &Message,
        now: u64,
        out: &mut Outbox,
    ) -> Result<()> {
        let (_, cap, _) = self.link(node, e.origin, now)?;
        if !self.allowed(node, k, now) {
            return Err(Error::Multicast(MulticastError::Unauthorized));
        }
        if k.publisher == node.id() {
            let source = self
                .sources
                .get_mut(&k)
                .ok_or(Error::Multicast(MulticastError::Unavailable))?;
            return source.control(node, &self.config, k, (e.origin, cap), msg, now);
        }
        if e.origin != k.publisher || cap.boot != k.instance {
            return Err(protocol_error(
                "multicast publisher",
                "unexpected publisher or boot instance",
            ));
        }
        if !self.participants.contains_key(&k)
            && (!matches!(msg, Message::Publish { .. }) || self.participants.len() >= MAX_FLOWS)
        {
            return Err(Error::Multicast(MulticastError::Unavailable));
        }
        let mut p = self
            .participants
            .remove(&k)
            .unwrap_or_else(Participant::new);
        let result = p.control(self, node, k, msg, now, out);
        self.participants.insert(k, p);
        result
    }
    pub(super) fn maintain(&mut self, node: &mut Node, wall: u64, now: u64, out: &mut Outbox) {
        // 视图落盘时暂时停止收发；恢复后按当前治理和原截止时间复查，不能当作明确撤权。
        if !node.managed_business_ready() {
            return;
        }
        let local_groups = self
            .config
            .local
            .publish
            .iter()
            .copied()
            .chain(self.config.broadcast.iter().copied().map(IpAddr::V4));
        for group in local_groups {
            let Some(source) = node.business_ip(node.id(), group.is_ipv6(), wall) else {
                continue;
            };
            let k = self.local_key(node, source, group);
            if !self.sources.contains_key(&k)
                && self.sources.len() < MAX_FLOWS
                && self.allowed(node, k, now)
                && let Ok(source) = Source::new(k)
            {
                self.sources.insert(k, source);
            }
        }
        for k in self.participants.keys().copied().collect::<Vec<_>>() {
            let mut p = self.participants.remove(&k).unwrap();
            p.maintain(self, node, k, now, out);
            self.participants.insert(k, p);
        }
        for k in self.sources.keys().copied().collect::<Vec<_>>() {
            let mut source = self.sources.remove(&k).unwrap();
            if let Err(e) = source.maintain(self, node, k, wall, now, out) {
                self.stats.last_error = Some(e.to_string());
            }
            self.sources.insert(k, source);
        }
    }
}
