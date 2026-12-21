//! 本地发布指纹与签名记录的生成、失效与刷新。
use super::*;

impl Node {
    pub(super) fn local_mapping_fingerprint(&self, now: u64) -> Option<MappingFingerprint> {
        #[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
        {
            if self.transports.tcp_only
                || !self.transports.require_hop_auth
                || self.trust.member(&self.id()).is_err()
            {
                return None;
            }
            let observation = self.port_mapping_observation()?;
            let local = self
                .transports
                .sockets
                .get(observation.socket)?
                .local_addr()
                .ok()?;
            if !self.transports.udp_available(observation.socket)
                || observation.validation_deadline_ms <= now
                || local != SocketAddr::V4(observation.local)
                || *observation.local.ip() != observation.binding.local_addr
                || observation.binding.interface.is_empty()
            {
                return None;
            }
            Some(MappingFingerprint {
                native: if self.native_io.native.is_some() {
                    Some(self.port_mapping.as_ref()?.announcement_owner()?)
                } else {
                    None
                },
                generation: observation.generation,
                socket: observation.socket,
                local: observation.local,
                binding: (
                    observation.binding.local_addr,
                    observation.binding.gateway_addr,
                    observation.binding.interface,
                ),
                external: observation.external,
                observed: observation.observed_ms,
                deadline: observation.validation_deadline_ms,
            })
        }
        #[cfg(not(all(target_os = "linux", feature = "connectivity-mapping")))]
        {
            let _ = now;
            None
        }
    }

    /// Invalidate queued local provenance before retrying a signed replacement on the normal budget.
    pub(crate) fn sync_mapping_publication(&mut self, now: u64) {
        let mapping = self.local_mapping_fingerprint(now);
        let reflections = self.bootstrap_observations(now);
        let Some(e) = self.enrollment.as_mut() else {
            return;
        };
        let s = &mut e.autonomy;
        s.reflections.retain(|_, fact| reflections.contains(fact));
        if s.mapping != mapping || s.own_reflections != reflections {
            s.mapping = mapping;
            self.invalidate_local_publication();
        }
    }

    pub(crate) fn invalidate_local_publication(&mut self) {
        let own = self.id();
        if let Some(e) = self.enrollment.as_mut() {
            let s = &mut e.autonomy;
            s.own_node = None;
            s.queue.retain(|f| f.key != Key::Node(own));
            s.request_refresh();
            for edge in self.transports.tcp.values_mut() {
                let carrier = &mut edge.carrier;
                carrier.discard_local_publications(None);
            }
        }
    }

    pub(crate) fn current_local_publication(&self, now: u64) -> Option<u64> {
        let e = self.enrollment.as_ref()?;
        let (sequence, mapping, deadline) = e.autonomy.own_node.as_ref()?;
        (*deadline > now
            && *mapping == self.local_mapping_fingerprint(now)
            && *mapping == e.autonomy.mapping
            && e.autonomy.own_reflections == self.bootstrap_observations(now)
            && self.check_member_lease(self.id(), now, false).is_ok())
        .then_some(*sequence)
    }

    pub(crate) fn local_publication_tag(&self, bytes: &[u8], now: u64) -> Result<Option<u64>> {
        let Ok(record) = Record::decode(bytes) else {
            return Ok(None);
        };
        if matches!(record.body, Body::CrossLink { .. }) {
            return Ok(None);
        }
        let key = member_record_key(&record.body, record.id())?;
        if key != Key::Node(self.id()) {
            return Ok(None);
        }
        if !self.current_local_record(&key, bytes, now) {
            return Err(Error::Invalid("STALE_LOCAL_PUBLICATION"));
        }
        Ok(Some(record.sequence))
    }

    pub(super) fn current_local_record(&self, key: &Key, bytes: &[u8], now: u64) -> bool {
        if *key != Key::Node(self.id()) {
            return true;
        }
        self.current_local_publication(now).is_some_and(|sequence| {
            Record::decode(bytes).is_ok_and(|r| {
                r.sequence == sequence && r.id() == self.id() && matches!(r.body, Body::Node { .. })
            })
        })
    }

    /// Public authority objects are cached/relayed without making their subject a live peer.
    pub fn publish_member_ticket(&mut self, ticket: Ticket, wall: u64, now: u64) -> Result<()> {
        self.accept_authority_ticket(ticket, None, wall, now)
    }

    pub(super) fn accept_authority_ticket(
        &mut self,
        ticket: Ticket,
        ingress: Option<NodeId>,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?;
        ticket.verify(self.trust.network, &e.roots, wall)?;
        e.authorization.check_ticket(&ticket)?;
        e.autonomy.check_ticket(&ticket)?;
        let id = bee_core::identity::node_id(&ticket.claims.subject);
        if let Some(prior) = e.members.ticket(&id) {
            if prior.claims.revision > ticket.claims.revision {
                return Err(Error::Rpc(RpcFailure::StaleRevision));
            }
            if prior.claims.revision == ticket.claims.revision && prior != &ticket {
                return Err(Error::Rpc(RpcFailure::RevisionConflict));
            }
        }
        if e.autonomy.tickets.get(&id) == Some(&ticket) {
            return Ok(());
        }
        if !e.autonomy.tickets.contains_key(&id) && e.autonomy.tickets.len() >= 256 {
            return Err(Error::Invalid("AUTHORITY_CACHE_FULL"));
        }
        let changed = e
            .members
            .ticket(&id)
            .is_none_or(|t| t.claims.revision < ticket.claims.revision);
        self.enrollment
            .as_mut()
            .expect("enabled")
            .authorization
            .remember(ticket.clone(), ticket.claims.revoked, false, true)?;
        if changed && id != self.id() && self.gossip_peers(now).contains(&id) {
            // Best effort before closing the subject's transport; safety never depends on delivery.
            let _ = self.send_new(id, id, &record_payload(ticket.encode()?), wall, now);
        }
        if ticket.claims.revoked || id == self.id() {
            self.admit_member_ticket(ticket.clone(), wall, now)?;
        } else if changed && self.trust.members.contains_key(&id) {
            // A new Authority decision retires old rights immediately; granting new rights waits for PoP.
            self.retire_member(id, wall, now);
        }
        let bytes = ticket.encode()?;
        let expires = ticket.claims.expires;
        self.enrollment
            .as_mut()
            .expect("present")
            .autonomy
            .tickets
            .insert(id, ticket);
        self.flood(
            Key::Ticket(id),
            bytes,
            expires,
            ingress.map_or(FloodSource::Local, FloodSource::Peer),
            wall,
            now,
        );
        Ok(())
    }

    pub(super) fn publish_record(&mut self, body: Body, wall: u64, now: u64) -> Result<()> {
        let key = member_record_key(&body, self.id())?;
        let sequence = self.next_record_sequence()?;
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?;
        let expires = e.own.claims.expires.min(wall.saturating_add(30));
        let record = Record::sign(
            body,
            &self.identity,
            self.trust.network,
            sequence,
            wall,
            expires,
        )?;
        let bytes = record.encode()?;
        let reflections = self.bootstrap_observations(now);
        let e = self.enrollment.as_mut().expect("present");
        e.autonomy
            .topology
            .insert(record.clone(), &e.members, wall, now)?;
        if matches!(record.body, Body::Node { .. }) {
            e.autonomy.own_reflections = reflections;
            e.autonomy.own_node = Some((
                sequence,
                e.autonomy.mapping.clone(),
                now.saturating_add(expires.saturating_sub(wall).saturating_mul(1000)),
            ));
        }
        // Publisher-side proof only; it changes neither the signed bytes nor the send budget.
        self.note_offer_anchor(&record, wall, now);
        self.flood(key, bytes, expires, FloodSource::Local, wall, now);
        Ok(())
    }
}
