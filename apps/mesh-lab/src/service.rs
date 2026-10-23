//! Opt-in service control plane. Durable admission precedes publication or a positive ACL answer.
mod store;
use crate::{Bucket, Node, journal::Journal};
use mesh_core::{
    Error, NodeId, Result,
    identity::{Identity, node_id},
    membership::{Members, Ticket},
    service::{
        Claims, Kind, Record,
        policy::{self, Apply, Decision, Event, Key},
    },
};
use std::{
    collections::VecDeque,
    fs::{self, DirBuilder},
    ops::Range,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::Path,
};

pub const FEATURE: u64 = 1 << 16;
const MEMORY_BOUND: usize = 16 * 1024 * 1024;
const QUEUE: usize = 64;
struct Flood {
    row: store::Row,
    targets: VecDeque<NodeId>,
}
pub(crate) struct Plane {
    policy: policy::State,
    store: store::Store,
    journal: Journal,
    sequence: Range<u64>,
    queue: VecDeque<Flood>,
    input: Bucket,
    output: Bucket,
    cursor: usize,
    next_entropy: u64,
    sent: u64,
}
#[derive(Clone, Debug)]
pub struct Resources {
    pub policy_events: usize,
    pub unavailable: bool,
    pub healthy: bool,
    pub queued: usize,
    pub sent: u64,
}
impl Plane {
    fn open(
        path: &Path,
        members: &Members,
        owner: NodeId,
        roots: Vec<[u8; 32]>,
        initialize: bool,
        wall: u64,
        now: u64,
    ) -> Result<Self> {
        let network = members.get(&owner, wall, now)?.network;
        if initialize && !path.exists() {
            DirBuilder::new().mode(0o700).create(path)?;
        }
        let md = fs::symlink_metadata(path)?;
        // SAFETY: geteuid only reads this process's effective uid.
        let uid = unsafe { libc::geteuid() };
        if !md.is_dir()
            || md.file_type().is_symlink()
            || md.uid() != uid
            || md.permissions().mode() & 0o077 != 0
        {
            return Err(Error::Invalid("UNSAFE_M6_DIRECTORY"));
        }
        let seq = path.join("m6.sequence");
        let state = path.join("m6.state");
        let existing = (seq.try_exists()?, state.try_exists()?);
        if initialize && existing != (false, false) {
            return Err(Error::Invalid("M6_STATE_PAIR_MISMATCH"));
        }
        if !initialize && existing != (true, true) {
            return Err(Error::Invalid("M6_STATE_REQUIRED"));
        }
        let journal = Journal::open(&seq, network, owner)?;
        if journal.was_created() != initialize {
            return Err(Error::Invalid("M6_STATE_PAIR_MISMATCH"));
        }
        let store = store::Store::open(&state, network, owner, roots.clone(), initialize)?;
        let mut snapshots = Vec::new();
        for row in store.rows()? {
            if row.record.claims.kind != Kind::Policy {
                return Err(Error::Invalid("M6_STATE_KIND_NOT_ENABLED"));
            }
            snapshots.push(policy::Snapshot {
                record: row.record.clone(),
                ticket: row
                    .ticket
                    .clone()
                    .ok_or(Error::Invalid("M6_MEMBER_PROOF_REQUIRED"))?,
                expired: row.expired,
                historical: row.historical,
            });
        }
        let policy =
            policy::State::restore(network, snapshots, store.unavailable()?, members, wall, now)?;
        Ok(Self {
            policy,
            store,
            journal,
            sequence: 0..0,
            queue: VecDeque::new(),
            input: Bucket::new(32, 32),
            output: Bucket::new(32, 32),
            cursor: 0,
            next_entropy: 0,
            sent: 0,
        })
    }
    fn persist(&mut self, candidate: policy::State) -> Result<()> {
        let rows: Vec<_> = candidate
            .snapshot()
            .into_iter()
            .map(|f| store::Row {
                record: f.record,
                ticket: Some(f.ticket),
                expired: f.expired,
                historical: f.historical,
            })
            .collect();
        self.store.commit(&rows, candidate.unavailable())?;
        self.policy = candidate;
        Ok(())
    }
    fn advance(&mut self, wall: u64, now: u64) -> Result<()> {
        self.store.ensure_healthy()?;
        let mut next = self.policy.clone();
        next.tick(wall, now);
        if next.snapshot() != self.policy.snapshot() {
            self.persist(next)?;
        } else {
            self.policy = next;
        }
        Ok(())
    }
    fn accept(
        &mut self,
        r: Record,
        ticket: Option<Ticket>,
        members: &Members,
        wall: u64,
        now: u64,
    ) -> Result<Apply> {
        self.advance(wall, now)?;
        if !self.input.take(1, now) {
            return Err(Error::Invalid("M6_RECORD_RATE_LIMITED"));
        }
        let mut candidate = self.policy.clone();
        let result = if let Some(ticket) = ticket {
            candidate.accept_historical(r, ticket, members, wall, now)?
        } else {
            candidate.accept(r, members, wall, now)?
        };
        if result != Apply::Duplicate {
            self.persist(candidate)?;
        }
        if result == Apply::CapacityDenied {
            return Err(Error::Invalid("POLICY_UNAVAILABLE"));
        }
        Ok(result)
    }
    fn sign(
        &mut self,
        identity: &Identity,
        members: &Members,
        event: Event,
        expires: u64,
        wall: u64,
        now: u64,
    ) -> Result<Record> {
        let body = event.encode_body()?;
        let member = members.get(&identity.id(), wall, now)?;
        if self.sequence.is_empty() {
            self.sequence = self.journal.reserve(64)?;
        }
        let sequence = self
            .sequence
            .next()
            .ok_or(Error::Invalid("M6_SEQUENCE_EXHAUSTED"))?;
        let r = Record::signed(
            identity,
            Claims {
                kind: Kind::Policy,
                network: member.network,
                issuer_revision: member.revision,
                sequence,
                issued: wall,
                not_before: wall,
                expires,
            },
            body,
        )?;
        self.accept(r.clone(), None, members, wall, now)?;
        Ok(r)
    }
    fn enqueue(&mut self, id: [u8; 32], peers: &[NodeId], skip: Option<NodeId>) -> Result<()> {
        if self
            .queue
            .iter()
            .any(|f| f.row.record.id().is_ok_and(|known| known == id))
        {
            return Ok(());
        }
        let targets: VecDeque<_> = peers.iter().copied().filter(|p| Some(*p) != skip).collect();
        if targets.is_empty() || self.queue.len() >= QUEUE {
            return Ok(());
        }
        if let Some(row) = self
            .store
            .rows()?
            .iter()
            .find(|row| row.record.id().is_ok_and(|known| known == id))
        {
            self.queue.push_back(Flood {
                row: row.clone(),
                targets,
            });
        }
        Ok(())
    }
    fn resources(&self) -> Resources {
        Resources {
            policy_events: self.policy.len(),
            unavailable: self.policy.unavailable(),
            healthy: self.store.ensure_healthy().is_ok(),
            queued: self.queue.len(),
            sent: self.sent,
        }
    }
}
impl Node {
    /// Explicit local enablement; initializes neither public listeners nor production permission.
    pub fn enable_service_plane(
        &mut self,
        path: &Path,
        initialize: bool,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if self.service_plane.is_some() {
            return Err(Error::Invalid("M6_ALREADY_ENABLED"));
        }
        self.check_member_lease(self.id(), now, false)?;
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Invalid("M6_REQUIRES_ENROLLMENT"))?;
        let bound = self
            .memory_bound
            .checked_add(MEMORY_BOUND)
            .ok_or(Error::Invalid("MEMORY_RESOURCE_LIMITED"))?;
        if bound > self.limits.memory_bytes {
            return Err(Error::Invalid("MEMORY_RESOURCE_LIMITED"));
        }
        let p = Plane::open(
            path,
            &e.members,
            self.id(),
            e.roots.clone(),
            initialize,
            wall,
            now,
        )?;
        self.service_plane = Some(p);
        self.memory_bound = bound;
        self.enrollment
            .as_mut()
            .expect("checked")
            .autonomy
            .request_refresh();
        Ok(())
    }
    pub fn service_resources(&self) -> Option<Resources> {
        self.service_plane.as_ref().map(Plane::resources)
    }
    fn service_peers(&self, wall: u64, now: u64) -> Vec<NodeId> {
        let Some(e) = self.enrollment.as_ref() else {
            return Vec::new();
        };
        self.hop_preferred
            .keys()
            .filter(|peer| {
                self.check_member_lease(**peer, now, false).is_ok()
                    && e.autonomy
                        .topology
                        .node_features(peer, wall, now)
                        .is_some_and(|flags| flags & FEATURE != 0)
            })
            .copied()
            .collect()
    }
    /// Publishes a local member's policy only after its complete candidate is fsynced.
    pub fn publish_policy(
        &mut self,
        event: Event,
        expires: u64,
        wall: u64,
        now: u64,
    ) -> Result<[u8; 32]> {
        self.check_member_lease(self.id(), now, false)?;
        let peers = self.service_peers(wall, now);
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Invalid("M6_REQUIRES_ENROLLMENT"))?;
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Invalid("M6_SERVICE_NOT_ENABLED"))?;
        let r = p.sign(&self.identity, &e.members, event, expires, wall, now)?;
        let id = r.id()?;
        p.enqueue(id, &peers, None)?;
        Ok(id)
    }
    /// ACL decision only: neither Grant consent nor a DATA/Path permission is implied.
    pub fn service_policy(&mut self, key: Key, wall: u64, now: u64) -> Result<Decision> {
        self.check_member_lease(self.id(), now, false)?;
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Invalid("M6_REQUIRES_ENROLLMENT"))?;
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Invalid("M6_SERVICE_NOT_ENABLED"))?;
        p.advance(wall, now)?;
        Ok(p.policy.authorize(key, &e.members, wall, now))
    }
    pub fn policy_frontier(&self, key: Key, wall: u64, now: u64) -> Result<Vec<[u8; 32]>> {
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Invalid("M6_REQUIRES_ENROLLMENT"))?;
        let p = self
            .service_plane
            .as_ref()
            .ok_or(Error::Invalid("M6_SERVICE_NOT_ENABLED"))?;
        p.store.ensure_healthy()?;
        Ok(p.policy.frontier(key, &e.members, wall, now))
    }
    pub(crate) fn receive_service_record(
        &mut self,
        ingress: NodeId,
        bytes: &[u8],
        proof: Option<&[u8]>,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.check_member_lease(ingress, now, false)?;
        let peers = self.service_peers(wall, now);
        let r = Record::decode(bytes)?;
        let id = r.id()?;
        let ticket = proof.map(Ticket::decode).transpose()?;
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Invalid("M6_REQUIRES_ENROLLMENT"))?;
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Invalid("M6_SERVICE_NOT_ENABLED"))?;
        let accepted = p.accept(r, ticket, &e.members, wall, now)?;
        if accepted != Apply::Duplicate {
            p.enqueue(id, &peers, Some(ingress))?;
        }
        Ok(())
    }
    pub(crate) fn service_advance(&mut self, wall: u64, now: u64) -> Result<()> {
        if let Some(p) = self.service_plane.as_mut() {
            p.advance(wall, now)?;
        }
        Ok(())
    }
    pub(crate) fn service_tick(&mut self, wall: u64, now: u64) -> Result<()> {
        let peers = self.service_peers(wall, now);
        let Some(p) = self.service_plane.as_mut() else {
            return Ok(());
        };
        p.advance(wall, now)?;
        if now >= p.next_entropy {
            p.next_entropy = now.saturating_add(200);
            let rows = p.store.rows()?;
            if !rows.is_empty() {
                p.cursor %= rows.len();
                let id = rows[p.cursor].record.id()?;
                p.cursor += 1;
                p.enqueue(id, &peers, None)?;
            }
        }
        for _ in 0..4 {
            let message = {
                let Some(p) = self.service_plane.as_mut() else {
                    break;
                };
                if p.queue.is_empty() || !p.output.take(1, now) {
                    break;
                }
                let Some(mut f) = p.queue.pop_front() else {
                    break;
                };
                let Some(peer) = f.targets.pop_front() else {
                    continue;
                };
                let r = &f.row.record;
                let current = self
                    .enrollment
                    .as_ref()
                    .expect("enabled requires enrollment")
                    .members
                    .get(&node_id(&r.origin), wall, now)
                    .is_ok_and(|m| m.revision == r.claims.issuer_revision)
                    && r.check_time(wall).is_ok();
                let payload = mesh_core::control::Payload::ServiceObject {
                    record: r.encode()?,
                    historical_ticket: if f.row.historical || !current {
                        Some(
                            f.row
                                .ticket
                                .as_ref()
                                .ok_or(Error::Invalid("M6_MEMBER_PROOF_REQUIRED"))?
                                .encode()?,
                        )
                    } else {
                        None
                    },
                };
                if !f.targets.is_empty() {
                    p.queue.push_back(f);
                }
                Some((peer, payload))
            };
            if let Some((peer, payload)) = message
                && self.check_member_lease(peer, now, false).is_ok()
            {
                match self.send_new(peer, peer, &payload, wall, now) {
                    Ok(_) => self.service_plane.as_mut().expect("present").sent += 1,
                    Err(error) => {
                        self.stats.control_errors += 1;
                        self.record_drop(error);
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
