//! 一个内层数据报只选一棵树；每个子节点按当前邻接单独认证和排队。
use super::*;
use bee_core::packet::PacketView;
use bee_wire::multicast::{Frame, OVERHEAD};

impl State {
    fn children(&self, g: Guard, now: u64) -> Option<&[Link]> {
        if g.expires <= now {
            return None;
        }
        if g.relay {
            let p = self.participants.get(&g.key)?.active.as_ref()?;
            if p.version != g.version || p.expires <= now {
                return None;
            }
            Some(&p.rows.get(&g.tree)?.children)
        } else {
            let p = self.sources.get(&g.key)?.active.as_ref()?;
            if p.version != g.version || p.expires <= now {
                return None;
            }
            Some(p.roots.get(g.tree as usize)?)
        }
    }
    fn guard(
        &self,
        key: SessionKey,
        version: u64,
        tree: u8,
        relay: bool,
        expires: u64,
        now: u64,
    ) -> Guard {
        let deadline = if self.config.queue_ms > 0 {
            expires.min(now.saturating_add(self.config.queue_ms))
        } else {
            expires
        };
        Guard {
            key,
            version,
            tree,
            relay,
            expires: deadline,
        }
    }
}

impl Node {
    pub(in crate::node) fn validate_multicast_send(
        &self,
        g: Guard,
        next: NodeId,
        ep: Endpoint,
        bytes: &[u8],
        now: u64,
    ) -> Result<()> {
        let m = self
            .multicast
            .as_deref()
            .ok_or(Error::Multicast(MulticastError::Disabled))?;
        let edge = m
            .children(g, now)
            .and_then(|links| links.iter().find(|l| l.peer == next))
            .ok_or(Error::Multicast(MulticastError::Expired))?;
        let (current, cap, budget) = m.link(self, next, now)?;
        let frame = Frame::decode(bytes, budget.into())?;
        if ep != current
            || cap.epoch != edge.adjacency_epoch
            || frame.label != edge.label
            || !m.allowed(self, g.key, now)
        {
            return Err(Error::Multicast(MulticastError::Stale));
        }
        if g.relay {
            if !self.mc_allowed(&m.config, &g.key, self.id(), Role::Relay, now)
                || ![Role::Relay, Role::Subscribe]
                    .into_iter()
                    .any(|r| self.mc_allowed(&m.config, &g.key, next, r, now))
            {
                return Err(Error::Multicast(MulticastError::Revoked));
            }
        } else {
            let s = &m.sources[&g.key];
            if !s
                .active
                .as_ref()
                .is_some_and(|p| p.live(m, self, g.key, s, now))
            {
                return Err(Error::Multicast(MulticastError::Revoked));
            }
        }
        Ok(())
    }
    pub(in crate::node) fn note_multicast_sent(
        &mut self,
        g: Guard,
        next: NodeId,
        wire_bytes: usize,
        _now: u64,
    ) {
        if let Some(m) = self.multicast.as_mut() {
            m.stats.wire_bytes += wire_bytes as u64;
            *m.stats.sent.entry(next).or_default() += wire_bytes as u64;
            if g.relay {
                m.stats.forwarded += 1;
            }
        }
    }
    fn mc_send(&mut self, g: Guard, mut bytes: Vec<u8>, now: u64) -> Result<()> {
        let n = self
            .multicast
            .as_ref()
            .and_then(|m| m.children(g, now))
            .map_or(0, <[Link]>::len);
        if n == 0 {
            return Err(Error::Multicast(MulticastError::Unavailable));
        }
        let mut success = false;
        for i in 0..n {
            let result = (|| -> Result<()> {
                let m = self
                    .multicast
                    .as_deref()
                    .ok_or(Error::Multicast(MulticastError::Disabled))?;
                let link = m
                    .children(g, now)
                    .and_then(|c| c.get(i))
                    .ok_or(Error::Multicast(MulticastError::Unavailable))?;
                let (ep, cap, _) = m.link(self, link.peer, now)?;
                if cap.epoch != link.adjacency_epoch {
                    return Err(Error::Multicast(MulticastError::Stale));
                }
                let hop = &self
                    .session_engine
                    .hop_keys
                    .get(&(link.peer, cap.epoch))
                    .ok_or(Error::Multicast(MulticastError::Unavailable))?
                    .send;
                bytes[2..4].copy_from_slice(&link.label.to_be_bytes());
                let tag = hop.tag_multicast(&bytes, g.version, g.tree)?;
                bytes.extend(tag);
                let sent = self.send_multicast_frame(link.peer, ep, &bytes, g, now);
                bytes.truncate(bytes.len() - bee_wire::HOP_TAG_LEN);
                sent?;
                Ok(())
            })();
            match result {
                Ok(()) => success = true,
                Err(e) => {
                    if let Some(m) = self.multicast.as_mut() {
                        m.stats.send_failed += 1;
                    }
                    self.record_drop(e);
                }
            }
        }
        if success {
            Ok(())
        } else {
            Err(Error::Multicast(MulticastError::DeliveryFailed))
        }
    }
    pub(crate) fn multicast_publish(&mut self, packet: &[u8], _wall: u64, now: u64) -> Result<()> {
        self.native_operation(|node| node.publish_group(packet, now))
    }
    fn publish_group(&mut self, packet: &[u8], now: u64) -> Result<()> {
        let ip = PacketView::parse(packet)?;
        let m = self
            .multicast
            .as_deref()
            .ok_or(Error::Multicast(MulticastError::Disabled))?;
        let k = m.local_key(self, ip.source(), ip.destination());
        if !m.allowed(self, k, now)
            || ip.protocol() != 17
            || ip
                .tun_transport()?
                .ports()
                .is_none_or(|(_, port)| port != m.config.port)
            || packet[if ip.source().is_ipv4() { 8 } else { 7 }] == 0
        {
            return Err(Error::Multicast(MulticastError::Unauthorized));
        }
        let s = m
            .sources
            .get(&k)
            .ok_or(Error::Multicast(MulticastError::Unavailable))?;
        let p = s
            .active
            .as_ref()
            .ok_or(Error::Multicast(MulticastError::Unavailable))?;
        if !p.live(m, self, k, s, now)
            || p.receivers
                .iter()
                .any(|&id| !self.mc_packet_allowed(&k, id, packet, now))
        {
            return Err(Error::Multicast(MulticastError::Unauthorized));
        }
        let len = packet.len() + OVERHEAD;
        let mask = p.budgets.iter().enumerate().fold(0u16, |bits, (i, b)| {
            if len <= usize::from(*b) {
                bits | 1 << i
            } else {
                bits
            }
        });
        let m = self.multicast.as_mut().unwrap();
        if mask == 0 {
            m.stats.too_large += 1;
            return Err(Error::Transport(bee_core::TransportError::PathMtuExceeded));
        }
        let s = m.sources.get_mut(&k).unwrap();
        if !k.group.is_multicast() && (!m.broadcast.admit(len, now) || !s.broadcast.admit(len, now))
        {
            return Err(Error::Multicast(MulticastError::Capacity));
        }
        let p = s.active.as_mut().unwrap();
        let tree = p
            .scheduler
            .select(packet.len(), mask, now)
            .ok_or(Error::Multicast(MulticastError::Capacity))?;
        let pace = &mut p.pacing[usize::from(tree)];
        pace.rate = p.scheduler.safe_rate(tree).div_ceil(8);
        if !pace.take(packet.len(), now) {
            return Err(Error::Multicast(MulticastError::Capacity));
        }
        let counter = &mut p.counters[usize::from(tree)];
        let sequence = bee_wire::multicast::sequence(tree, *counter + 1)
            .ok_or(Error::Multicast(MulticastError::Exhausted))?;
        *counter += 1;
        let body = p.key.seal(
            &self.identity,
            &context(k, p.version, tree),
            p.epoch,
            sequence,
            packet,
        )?;
        let (version, expires) = (p.version, p.expires);
        m.stats.published += packet.len() as u64;
        let guard = m.guard(k, version, tree, false, expires, now);
        self.mc_send(guard, body, now)
    }
    pub(in crate::node) fn receive_multicast(
        &mut self,
        peer: NodeId,
        ep: Endpoint,
        bytes: &[u8],
        now: u64,
    ) -> Result<()> {
        let m = self
            .multicast
            .as_deref()
            .ok_or(Error::Multicast(MulticastError::Disabled))?;
        let (endpoint, cap, budget) = m.link(self, peer, now)?;
        let frame = Frame::decode(bytes, budget.into())?;
        let &(k, v, tree) = m
            .labels
            .get(&frame.label)
            .ok_or(Error::Multicast(MulticastError::Unavailable))?;
        let p = m
            .participants
            .get(&k)
            .and_then(|s| s.active.as_ref())
            .filter(|p| p.version == v && p.epoch == frame.content_epoch && p.expires > now)
            .ok_or(Error::Multicast(MulticastError::Unavailable))?;
        let row = p
            .rows
            .get(&tree)
            .ok_or(Error::Multicast(MulticastError::Unavailable))?;
        if endpoint != ep
            || row.parent.peer != peer
            || row.parent.adjacency_epoch != cap.epoch
            || row.parent.label != frame.label
            || bytes.len() > usize::from(row.frame_budget)
            || !m.allowed(self, k, now)
            || (peer != k.publisher && !self.mc_allowed(&m.config, &k, peer, Role::Relay, now))
        {
            return Err(protocol_error(
                "multicast ingress",
                "endpoint, label, budget, or authorization mismatch",
            ));
        }
        let counter = frame.sequence & bee_wire::multicast::COUNTER_MAX;
        if frame.sequence >> bee_wire::multicast::COUNTER_BITS != u64::from(tree) {
            return Err(protocol_error(
                "multicast tree",
                "sequence tree does not match the label",
            ));
        }
        if !p.samples[&tree].replay.allows(counter) {
            return Err(Error::Multicast(MulticastError::Replay));
        }
        let hop = self
            .session_engine
            .hop_keys
            .get(&(peer, cap.epoch))
            .ok_or(Error::Multicast(MulticastError::Unavailable))?;
        hop.receive.verify_multicast(bytes, v, tree)?;
        let ctx = context(k, v, tree);
        let public = &self.trust.member(&k.publisher)?.public;
        let delivery = if row.local_delivery
            && m.wants(self, k, now)
            && let Some(key) = &p.key
        {
            let packet = key.open(public, &ctx, bytes)?;
            self.mc_packet_allowed(&k, self.id(), &packet, now)
                .then_some(packet)
        } else {
            bee_core::multicast::protection::verify_source(public, &ctx, bytes)?;
            None
        };
        let relay = frame.ttl > 1
            && !row.children.is_empty()
            && self.mc_allowed(&m.config, &k, self.id(), Role::Relay, now);
        let guard = m.guard(k, v, tree, true, p.expires, now);
        let m = self.multicast.as_mut().unwrap();
        let participant = m.participants.get_mut(&k).unwrap();
        if !k.group.is_multicast()
            && (!m.broadcast.admit(bytes.len(), now)
                || !participant.broadcast.admit(bytes.len(), now))
        {
            return Err(Error::Multicast(MulticastError::Capacity));
        }
        let p = participant.active.as_mut().unwrap();
        let sample = p.samples.get_mut(&tree).unwrap();
        if !sample.replay.commit(counter) {
            return Err(Error::Multicast(MulticastError::Replay));
        }
        m.stats.received += 1;
        sample.gaps.observe(counter);
        sample.bytes += frame.ciphertext.len() as u64;
        if let Some(packet) = delivery {
            if m.deliveries.len() < 256 {
                m.deliveries.push_back((k, v, packet));
            } else {
                sample.queue_drops = sample.queue_drops.saturating_add(1);
                m.stats.denied += 1;
            }
        }
        if relay {
            let cost = bytes.len() + if ep.address.is_ipv6() { 48 } else { 28 };
            if !p
                .pacing
                .get_mut(&tree)
                .is_some_and(|gate| gate.take(cost, now))
            {
                sample.rate_drops = sample.rate_drops.saturating_add(1);
                return Err(Error::Multicast(MulticastError::Capacity));
            }
            let mut body = Vec::with_capacity(bytes.len());
            body.extend_from_slice(&bytes[..bytes.len() - bee_wire::HOP_TAG_LEN]);
            body[1] -= 1;
            self.mc_send(guard, body, now)?;
        }
        Ok(())
    }
    pub(crate) fn take_multicast(&mut self, now: u64) -> Option<(SessionKey, Vec<u8>)> {
        loop {
            let (k, v, packet) = self.multicast.as_mut()?.deliveries.pop_front()?;
            let m = self.multicast.as_ref()?;
            if m.allowed(self, k, now)
                && m.wants(self, k, now)
                && m.participants
                    .get(&k)
                    .and_then(|s| s.active.as_ref())
                    .is_some_and(|p| p.version == v && p.expires > now && p.key.is_some())
                && self.mc_packet_allowed(&k, self.id(), &packet, now)
            {
                self.multicast.as_mut()?.stats.delivered += 1;
                return Some((k, packet));
            }
        }
    }
}
