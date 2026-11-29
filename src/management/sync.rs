//! Bounded single-chain anti-entropy for governance state.
//!
//! Nothing here writes a file, sends a datagram or sleeps: every clock value is passed in
//! by the host. The host persists a returned candidate before publishing it and only then
//! calls [`Sync::committed`]. A Peer's self-reported progress is a hint for one bounded
//! diff, never proof that this node holds the same content.

use mesh_core::ipam::CLAIM_LEN;
use mesh_core::management::{
    Commit, CommitId, MAX_COMMIT, MAX_OP, MAX_SNAPSHOT, Op, State, snapshot_id,
};
use mesh_core::{Error, NetworkId, NodeId, Result};
use mesh_wire::control::MANAGEMENT_MESSAGE_MAX;
use std::collections::{BTreeMap, BTreeSet};

/// type | schema | network | epoch | round.
const HEADER: usize = 51;
const SCHEMA: u16 = 1;
/// Frozen 0x14 payload ceiling, shared with the CONTROL codec.
const MAX_MESSAGE: usize = MANAGEMENT_MESSAGE_MAX;
const MAX_RECORDS: usize = 8;
/// SnapshotChunk payload: common header + snapshot id/index/length fields.
const MAX_CHUNK: usize = MAX_MESSAGE - HEADER - 32 - 4 - 2;
const CHECKPOINT_LEN: usize = 4 + 2 + 32 + 8 + 8 + 32 + 32 + 64;
const SNAPSHOT_STALL: u64 = 10_000;
const MAX_OUTBOUND: usize = 64;
const MAX_WAITING: usize = 64;
const MAX_WAITING_BYTES: usize = 64 * 1024;
const MAX_PER_PEER: usize = 8;
const WAITING_TTL: u64 = 60_000;
const HELLO_INTERVAL: u64 = 1_000;
const MAX_SNAPSHOT_INFLIGHT: usize = 8;
const CHUNK_TIMEOUT: u64 = 2_000;
// The host sub-budget is 8 control messages/s; large bounded snapshots need a longer deadline.
const SNAPSHOT_DEADLINE: u64 = 900_000;

pub struct Packet {
    pub network: NetworkId,
    pub epoch: u64,
    pub round: u64,
    pub message: Message,
}

/// Tags 1..=11 in wire order; fields are encoded in name order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Hello {
        base: (u64, CommitId),
        head: (u64, CommitId),
        digest: [u8; 32],
    },
    Diff {
        base: (u64, CommitId),
        head: (u64, CommitId),
        start: u64,
        count: u8,
    },
    Fetch {
        start: u64,
        count: u8,
    },
    Record(Commit),
    Ack {
        head: (u64, CommitId),
    },
    Checkpoint(Vec<u8>),
    Claim(Vec<u8>),
    Proposal(Op),
    SnapshotManifest {
        id: [u8; 32],
        length: u32,
    },
    SnapshotFetch {
        id: [u8; 32],
        index: u32,
    },
    SnapshotChunk {
        id: [u8; 32],
        index: u32,
        bytes: Vec<u8>,
    },
}

impl Message {
    fn tag(&self) -> u8 {
        match self {
            Self::Hello { .. } => 1,
            Self::Diff { .. } => 2,
            Self::Fetch { .. } => 3,
            Self::Record(_) => 4,
            Self::Ack { .. } => 5,
            Self::Checkpoint(_) => 6,
            Self::Claim(_) => 7,
            Self::Proposal(_) => 8,
            Self::SnapshotManifest { .. } => 9,
            Self::SnapshotFetch { .. } => 10,
            Self::SnapshotChunk { .. } => 11,
        }
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        match self {
            Self::Hello { base, head, digest } => {
                point(&mut out, *base)?;
                point(&mut out, *head)?;
                out.extend(*digest);
            }
            Self::Diff {
                base,
                head,
                start,
                count,
            } => {
                point(&mut out, *base)?;
                point(&mut out, *head)?;
                bounded_range(*start, *count)?;
                out.extend(start.to_be_bytes());
                out.push(*count);
            }
            Self::Fetch { start, count } => {
                bounded_range(*start, *count)?;
                out.extend(start.to_be_bytes());
                out.push(*count);
            }
            Self::Record(commit) => blob(&mut out, &commit.encode()?, MAX_COMMIT)?,
            Self::Ack { head } => point(&mut out, *head)?,
            Self::Checkpoint(bytes) => {
                if bytes.len() != CHECKPOINT_LEN {
                    return Err(Error::Invalid("MANAGEMENT_BAD_CHECKPOINT_LENGTH"));
                }
                blob(&mut out, bytes, CHECKPOINT_LEN)?;
            }
            Self::Claim(bytes) => {
                if bytes.len() != CLAIM_LEN {
                    return Err(Error::Invalid("MANAGEMENT_BAD_CLAIM_LENGTH"));
                }
                blob(&mut out, bytes, CLAIM_LEN)?;
            }
            Self::Proposal(op) => blob(&mut out, &op.encode()?, MAX_OP)?,
            Self::SnapshotManifest { id, length } => {
                if *length < 154 || *length as usize > MAX_SNAPSHOT {
                    return Err(Error::Invalid("MANAGEMENT_BAD_SNAPSHOT_LENGTH"));
                }
                out.extend(*id);
                out.extend(length.to_be_bytes());
            }
            Self::SnapshotFetch { id, index } => {
                out.extend(*id);
                out.extend(index.to_be_bytes());
            }
            Self::SnapshotChunk { id, index, bytes } => {
                if bytes.len() > MAX_CHUNK {
                    return Err(Error::Invalid("MANAGEMENT_BAD_CHUNK_LENGTH"));
                }
                out.extend(*id);
                out.extend(index.to_be_bytes());
                let length = u16::try_from(bytes.len())
                    .map_err(|_| Error::Invalid("MANAGEMENT_BAD_LENGTH"))?;
                out.extend(length.to_be_bytes());
                out.extend(bytes.iter().copied());
            }
        }
        Ok(out)
    }

    fn decode(tag: u8, r: &mut Reader<'_>) -> Result<Self> {
        Ok(match tag {
            1 => Self::Hello {
                base: r.point()?,
                head: r.point()?,
                digest: r.array()?,
            },
            2 => {
                let base = r.point()?;
                let head = r.point()?;
                let (start, count) = range(r)?;
                Self::Diff {
                    base,
                    head,
                    start,
                    count,
                }
            }
            3 => {
                let (start, count) = range(r)?;
                Self::Fetch { start, count }
            }
            4 => Self::Record(Commit::decode(r.bytes(MAX_COMMIT)?)?),
            5 => Self::Ack { head: r.point()? },
            6 => {
                let bytes = r.bytes(CHECKPOINT_LEN)?;
                if bytes.len() != CHECKPOINT_LEN {
                    return Err(Error::Invalid("MANAGEMENT_BAD_CHECKPOINT_LENGTH"));
                }
                Self::Checkpoint(bytes.to_vec())
            }
            7 => {
                let bytes = r.bytes(CLAIM_LEN)?;
                if bytes.len() != CLAIM_LEN {
                    return Err(Error::Invalid("MANAGEMENT_BAD_CLAIM_LENGTH"));
                }
                Self::Claim(bytes.to_vec())
            }
            8 => Self::Proposal(Op::decode(r.bytes(MAX_OP)?)?),
            9 => {
                let id = r.array()?;
                let length = r.u32()?;
                if length < 154 || length as usize > MAX_SNAPSHOT {
                    return Err(Error::Invalid("MANAGEMENT_BAD_SNAPSHOT_LENGTH"));
                }
                Self::SnapshotManifest { id, length }
            }
            10 => Self::SnapshotFetch {
                id: r.array()?,
                index: r.u32()?,
            },
            11 => {
                let id = r.array()?;
                let index = r.u32()?;
                let bytes = r.bytes(MAX_CHUNK)?;
                Self::SnapshotChunk {
                    id,
                    index,
                    bytes: bytes.to_vec(),
                }
            }
            _ => return Err(Error::Invalid("MANAGEMENT_BAD_MESSAGE_TYPE")),
        })
    }
}

impl Packet {
    /// Length and value gates run before any body allocation.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.network == [0; 32] {
            return Err(Error::Invalid("MANAGEMENT_ZERO_NETWORK"));
        }
        if self.epoch == 0 {
            return Err(Error::Invalid("MANAGEMENT_ZERO_EPOCH"));
        }
        if self.round == 0 {
            return Err(Error::Invalid("MANAGEMENT_ZERO_ROUND"));
        }
        let body = self.message.encode()?;
        let mut out = Vec::with_capacity(HEADER + body.len());
        out.push(self.message.tag());
        out.extend(SCHEMA.to_be_bytes());
        out.extend(self.network);
        out.extend(self.epoch.to_be_bytes());
        out.extend(self.round.to_be_bytes());
        out.extend(body);
        if out.len() > MAX_MESSAGE {
            return Err(Error::Invalid("MANAGEMENT_MESSAGE_TOO_LONG"));
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HEADER {
            return Err(Error::Invalid("MANAGEMENT_MESSAGE_TRUNCATED"));
        }
        if bytes.len() > MAX_MESSAGE {
            return Err(Error::Invalid("MANAGEMENT_MESSAGE_TOO_LONG"));
        }
        let mut r = Reader(bytes);
        let tag = r.array::<1>()?[0];
        if r.u16()? != SCHEMA {
            return Err(Error::Invalid("MANAGEMENT_BAD_SCHEMA"));
        }
        let network: NetworkId = r.array()?;
        if network == [0; 32] {
            return Err(Error::Invalid("MANAGEMENT_ZERO_NETWORK"));
        }
        let epoch = r.u64()?;
        if epoch == 0 {
            return Err(Error::Invalid("MANAGEMENT_ZERO_EPOCH"));
        }
        let round = r.u64()?;
        if round == 0 {
            return Err(Error::Invalid("MANAGEMENT_ZERO_ROUND"));
        }
        let message = Message::decode(tag, &mut r)?;
        r.done()?;
        Ok(Self {
            network,
            epoch,
            round,
            message,
        })
    }
}

fn point(out: &mut Vec<u8>, value: (u64, CommitId)) -> Result<()> {
    if (value.0 == 0) != (value.1 == [0; 32]) {
        return Err(Error::Invalid("MANAGEMENT_BAD_HEAD"));
    }
    out.extend(value.0.to_be_bytes());
    out.extend(value.1);
    Ok(())
}

fn blob(out: &mut Vec<u8>, bytes: &[u8], max: usize) -> Result<()> {
    if bytes.len() > max {
        return Err(Error::Invalid("MANAGEMENT_BAD_LENGTH"));
    }
    let length = u16::try_from(bytes.len()).map_err(|_| Error::Invalid("MANAGEMENT_BAD_LENGTH"))?;
    out.extend(length.to_be_bytes());
    out.extend(bytes.iter().copied());
    Ok(())
}

fn bounded_range(start: u64, count: u8) -> Result<()> {
    if start == 0 || !(1..=MAX_RECORDS as u8).contains(&count) {
        return Err(Error::Invalid("MANAGEMENT_BAD_RANGE"));
    }
    Ok(())
}

fn range(r: &mut Reader<'_>) -> Result<(u64, u8)> {
    let start = r.u64()?;
    let count = r.array::<1>()?[0];
    bounded_range(start, count)?;
    Ok((start, count))
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.0.len() {
            return Err(Error::Invalid("MANAGEMENT_MESSAGE_TRUNCATED"));
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("checked length"))
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    fn point(&mut self) -> Result<(u64, CommitId)> {
        let point = (self.u64()?, self.array()?);
        if (point.0 == 0) != (point.1 == [0; 32]) {
            return Err(Error::Invalid("MANAGEMENT_BAD_HEAD"));
        }
        Ok(point)
    }
    /// A length-prefixed blob is gated by `max` before it is copied anywhere.
    fn bytes(&mut self, max: usize) -> Result<&'a [u8]> {
        let length = usize::from(self.u16()?);
        if length > max {
            return Err(Error::Invalid("MANAGEMENT_BAD_LENGTH"));
        }
        self.take(length)
    }
    fn done(&self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Invalid("MANAGEMENT_TRAILING_BYTES"))
        }
    }
}

/// Work the host still owns after one inbound packet or one tick.
#[derive(Default)]
pub struct Effects {
    pub outbound: Vec<(NodeId, Vec<u8>)>,
    pub candidate: Option<State>,
    pub proposal: Option<Op>,
}

struct Waiting {
    peer: NodeId,
    len: usize,
    at: u64,
    commit: Commit,
}

struct Transfer {
    peer: NodeId,
    id: [u8; 32],
    length: usize,
    chunks: Vec<Option<Vec<u8>>>,
    sent: Vec<(u32, u64)>,
    started: u64,
    progressed: u64,
}

/// One bounded anti-entropy engine per (Network, Epoch) node.
pub struct Sync {
    network: NetworkId,
    epoch: u64,
    round: u64,
    hello_due: bool,
    last_hello: Option<u64>,
    waiting: BTreeMap<u64, Waiting>,
    waiting_bytes: usize,
    transfer: Option<Transfer>,
}

impl Sync {
    pub fn new(network: NetworkId, epoch: u64) -> Result<Self> {
        if network == [0; 32] {
            return Err(Error::Invalid("MANAGEMENT_ZERO_NETWORK"));
        }
        if epoch == 0 {
            return Err(Error::Invalid("MANAGEMENT_ZERO_EPOCH"));
        }
        Ok(Self {
            network,
            epoch,
            round: 0,
            hello_due: true,
            last_hello: None,
            waiting: BTreeMap::new(),
            waiting_bytes: 0,
            transfer: None,
        })
    }

    /// `(pending records, snapshot staging bytes)`; both are part of the reserved RAM budget.
    pub fn resources(&self) -> (usize, usize) {
        let staged = self.transfer.as_ref().map_or(0, |transfer| {
            transfer.chunks.iter().flatten().map(Vec::len).sum()
        });
        (self.waiting.len(), staged)
    }

    pub fn hello(&mut self, state: &State) -> Result<Vec<u8>> {
        self.message(Message::Hello {
            base: state.base(),
            head: state.head(),
            digest: state.digest()?,
        })
    }

    /// The next tick sends Hello at once. Never call this because a Peer sent an ACK.
    pub fn committed(&mut self) {
        self.hello_due = true;
    }

    pub fn receive(
        &mut self,
        peer: NodeId,
        packet: &[u8],
        state: &State,
        wall: u64,
        now: u64,
        can_commit: bool,
    ) -> Result<Effects> {
        let packet = Packet::decode(packet)?;
        if packet.network != self.network {
            return Err(Error::Invalid("MANAGEMENT_BAD_NETWORK"));
        }
        if packet.epoch != self.epoch {
            return Err(Error::Invalid("MANAGEMENT_BAD_EPOCH"));
        }
        match packet.message {
            Message::Hello { base, head, digest } => {
                let local = state.head();
                if head.0 > local.0 {
                    // A compacted Peer cannot serve our next record; wait for its manifest.
                    if base.0 > local.0 {
                        return Ok(Effects::default());
                    }
                    return self.fetch(peer, local.0, head.0);
                }
                if head.0 < local.0 {
                    return self.diff(peer, state, head.0);
                }
                // A different digest on an equal head is one Peer's claim, not root proof.
                if digest != [0; 32] && digest != state.digest()? {
                    return Ok(Effects::default());
                }
                Ok(Effects::default())
            }
            Message::Diff {
                base,
                head,
                start,
                count,
            } => {
                let local = state.head();
                let end = start.saturating_add(u64::from(count) - 1).min(head.0);
                if base.0 > local.0 || head.0 <= local.0 || end <= local.0 {
                    return Ok(Effects::default());
                }
                self.fetch(peer, local.0, head.0)
            }
            Message::Fetch { start, count } => {
                let mut outbound = Vec::new();
                for commit in state.commits_from(start, usize::from(count)) {
                    if outbound.len() >= usize::from(count) {
                        break;
                    }
                    if commit.seq < start || commit.seq >= start.saturating_add(u64::from(count)) {
                        continue;
                    }
                    outbound.push((peer, self.message(Message::Record(commit))?));
                }
                Ok(Effects {
                    outbound,
                    ..Default::default()
                })
            }
            Message::Record(commit) => self.record(peer, commit, state, now, can_commit),
            Message::Ack { head } => {
                let local = state.head();
                if head.0 <= local.0 {
                    return Ok(Effects::default());
                }
                self.fetch(peer, local.0, head.0)
            }
            Message::Checkpoint(bytes) => {
                let (seq, id, digest) = state.verify_checkpoint(&bytes)?;
                let local = state.head();
                // Only a verified root-signed checkpoint may prove a digest conflict.
                if seq == local.0 && (id != local.1 || digest != state.digest()?) {
                    let mut fork = state.clone();
                    fork.disable();
                    return Ok(Effects {
                        candidate: Some(fork),
                        ..Default::default()
                    });
                }
                Ok(Effects::default())
            }
            Message::Claim(_) => Err(Error::Invalid("IPAM_NOT_ENABLED")),
            Message::Proposal(op) => {
                op.verify(self.network, self.epoch, wall)?;
                Ok(Effects {
                    proposal: Some(op),
                    ..Default::default()
                })
            }
            Message::SnapshotManifest { id, length } => {
                let length = length as usize;
                if !can_commit || self.transfer.is_some() || !(154..=MAX_SNAPSHOT).contains(&length)
                {
                    return Ok(Effects::default());
                }
                self.transfer = Some(Transfer {
                    peer,
                    id,
                    length,
                    chunks: vec![None; length.div_ceil(MAX_CHUNK)],
                    sent: Vec::new(),
                    started: now,
                    progressed: now,
                });
                self.request_snapshot(now)
            }
            Message::SnapshotFetch { id, index } => {
                // Only this node's own root-signed checkpoint is served, never a candidate.
                let Some(bytes) = state.checkpoint_bytes() else {
                    return Ok(Effects::default());
                };
                if snapshot_id(bytes) != id {
                    return Ok(Effects::default());
                }
                let Some(start) = (index as usize).checked_mul(MAX_CHUNK) else {
                    return Ok(Effects::default());
                };
                if start >= bytes.len() {
                    return Ok(Effects::default());
                }
                let end = (start + MAX_CHUNK).min(bytes.len());
                self.send(
                    peer,
                    Message::SnapshotChunk {
                        id,
                        index,
                        bytes: bytes[start..end].to_vec(),
                    },
                )
            }
            Message::SnapshotChunk { id, index, bytes } => {
                let Some(transfer) = self.transfer.as_mut() else {
                    return Ok(Effects::default());
                };
                if transfer.peer != peer || transfer.id != id {
                    return Ok(Effects::default());
                }
                let index = index as usize;
                if index >= transfer.chunks.len() {
                    return Ok(Effects::default());
                }
                let expected = (transfer.length - index * MAX_CHUNK).min(MAX_CHUNK);
                if bytes.len() != expected {
                    return Ok(Effects::default());
                }
                if transfer.chunks[index].is_none() {
                    if !transfer
                        .sent
                        .iter()
                        .any(|(requested, _)| *requested as usize == index)
                    {
                        return Ok(Effects::default());
                    }
                    transfer.chunks[index] = Some(bytes);
                    transfer.progressed = now;
                    transfer.sent.retain(|(sent, _)| *sent as usize != index);
                }
                if !can_commit {
                    return Ok(Effects::default());
                }
                self.finish(state, now)
            }
        }
    }

    pub fn tick(
        &mut self,
        peers: &[NodeId],
        state: &State,
        now: u64,
        can_commit: bool,
    ) -> Result<Effects> {
        let mut effects = Effects::default();
        let due = self
            .last_hello
            .is_none_or(|last| now >= last.saturating_add(HELLO_INTERVAL));
        if self.hello_due || due {
            let hello = self.message(Message::Hello {
                base: state.base(),
                head: state.head(),
                digest: state.digest()?,
            })?;
            let mut seen = BTreeSet::new();
            for peer in peers {
                if effects.outbound.len() >= MAX_OUTBOUND {
                    break;
                }
                if seen.insert(*peer) {
                    effects.outbound.push((*peer, hello.clone()));
                }
            }
            self.last_hello = Some(now);
            self.hello_due = false;
        }
        if !can_commit {
            return Ok(effects);
        }
        // Reconcile against the durable head before TTL cleanup can discard fork evidence.
        if let Some(candidate) = self.retire_published(state)? {
            effects.candidate = Some(candidate);
            return Ok(effects);
        }
        self.expire_waiting(now);
        if self.transfer.is_some() {
            self.expire_chunks(now);
            effects.candidate = self.finish(state, now)?.candidate;
            if self.transfer.is_some() && effects.candidate.is_none() {
                let requests = self.request_snapshot(now)?;
                let room = MAX_OUTBOUND.saturating_sub(effects.outbound.len());
                // shortcut: a request dropped by the outbound cap is retried after its
                // in-flight timestamp times out 2s later.
                effects
                    .outbound
                    .extend(requests.outbound.into_iter().take(room));
            }
        }
        if effects.candidate.is_none() {
            effects.candidate = self.drain(state)?;
        }
        Ok(effects)
    }

    fn record(
        &mut self,
        peer: NodeId,
        commit: Commit,
        state: &State,
        now: u64,
        can_commit: bool,
    ) -> Result<Effects> {
        // Full root and author signature first: only a verified record may occupy a slot.
        commit.verify(&state.root(), state.network(), state.epoch())?;
        let seq = commit.seq;
        let id = commit.id()?;
        let local = state.head();
        if seq <= local.0 {
            if state.commit_id(seq) == Some(id) {
                return Ok(Effects::default());
            }
            // Already behind the head: Core decides duplicate versus root equivocation and
            // nothing is persisted here.
            let mut probe = state.clone();
            return match probe.accept(commit) {
                Ok(_) => Ok(Effects::default()),
                Err(_) if probe.is_unavailable() => Ok(Effects {
                    candidate: Some(probe),
                    ..Default::default()
                }),
                Err(_) => Err(Error::Invalid("MANAGEMENT_BAD_RECORD")),
            };
        }
        if let Some(known) = self.waiting.get(&seq) {
            if known.commit.id()? == id {
                return Ok(Effects::default());
            }
            // Two different valid seals for one seq are a root fork.
            let mut fork = state.clone();
            fork.disable();
            return Ok(Effects {
                candidate: Some(fork),
                ..Default::default()
            });
        }
        let len = commit.encode()?.len();
        if self.waiting.len() >= MAX_WAITING
            || self.waiting_bytes + len > MAX_WAITING_BYTES
            || self
                .waiting
                .values()
                .filter(|item| item.peer == peer)
                .count()
                >= MAX_PER_PEER
        {
            return Ok(Effects::default());
        }
        self.waiting_bytes += len;
        self.waiting.insert(
            seq,
            Waiting {
                peer,
                len,
                at: now,
                commit,
            },
        );
        if can_commit {
            return Ok(Effects {
                candidate: self.drain(state)?,
                ..Default::default()
            });
        }
        Ok(Effects::default())
    }

    fn fetch(&mut self, peer: NodeId, local: u64, head: u64) -> Result<Effects> {
        let count = head.saturating_sub(local).min(MAX_RECORDS as u64) as u8;
        if count == 0 {
            return Ok(Effects::default());
        }
        self.send(
            peer,
            Message::Fetch {
                start: local + 1,
                count,
            },
        )
    }

    fn diff(&mut self, peer: NodeId, state: &State, behind: u64) -> Result<Effects> {
        let base = state.base();
        let local = state.head();
        if behind < base.0 {
            let Some(bytes) = state.checkpoint_bytes() else {
                return Ok(Effects::default());
            };
            return self.send(
                peer,
                Message::SnapshotManifest {
                    id: snapshot_id(bytes),
                    length: bytes.len() as u32,
                },
            );
        }
        if local.0 <= base.0 {
            return Ok(Effects::default());
        }
        let start = base.0 + 1;
        let count = (local.0 - start + 1).min(MAX_RECORDS as u64) as u8;
        self.send(
            peer,
            Message::Diff {
                base,
                head: local,
                start,
                count,
            },
        )
    }

    fn retire_published(&mut self, state: &State) -> Result<Option<State>> {
        while let Some((&sequence, item)) = self.waiting.first_key_value() {
            if sequence > state.head().0 {
                break;
            }
            let commit = item.commit.clone();
            if state.commit_id(sequence) == Some(commit.id()?) {
                self.remove(sequence);
                continue;
            }
            let mut probe = state.clone();
            match probe.accept(commit) {
                Ok(_) => {}
                Err(_) if probe.is_unavailable() => {
                    self.remove(sequence);
                    return Ok(Some(probe));
                }
                Err(_) => return Err(Error::Invalid("MANAGEMENT_BAD_RECORD")),
            }
            self.remove(sequence);
        }
        Ok(None)
    }

    fn drain(&mut self, state: &State) -> Result<Option<State>> {
        if let Some(candidate) = self.retire_published(state)? {
            return Ok(Some(candidate));
        }
        let mut candidate = state.clone();
        let mut accepted = 0;
        while accepted < MAX_RECORDS {
            let next = candidate.head().0 + 1;
            let Some(commit) = self.waiting.get(&next).map(|item| item.commit.clone()) else {
                break;
            };
            if let Err(error) = candidate.accept(commit) {
                if candidate.is_unavailable()
                    || matches!(error, Error::Invalid("MANAGEMENT_AUTHOR_EQUIVOCATION"))
                {
                    self.remove(next);
                    return Ok(Some(candidate));
                }
                // A missing parent or an isolated author stays bounded until the TTL.
                break;
            }
            self.remove(next);
            accepted += 1;
        }
        Ok((accepted > 0).then_some(candidate))
    }

    fn finish(&mut self, state: &State, now: u64) -> Result<Effects> {
        let expired = match self.transfer.as_ref() {
            Some(transfer) => {
                now.saturating_sub(transfer.started) > SNAPSHOT_DEADLINE
                    || now.saturating_sub(transfer.progressed) >= SNAPSHOT_STALL
            }
            None => return Ok(Effects::default()),
        };
        if expired {
            self.transfer = None;
            return Ok(Effects::default());
        }
        let Some(transfer) = self.transfer.as_ref() else {
            return Ok(Effects::default());
        };
        if transfer.chunks.iter().any(Option::is_none) {
            return Ok(Effects::default());
        }
        // A directly delivered final chunk can reach this path without a tick. Reconcile the
        // buffered root-fork evidence against the durable head before a snapshot candidate may
        // replace it, otherwise a later tick would no longer see the conflict.
        if let Some(candidate) = self.retire_published(state)? {
            self.transfer = None;
            return Ok(Effects {
                candidate: Some(candidate),
                ..Default::default()
            });
        }
        let transfer = self.transfer.take().expect("checked transfer");
        let mut bytes = Vec::with_capacity(transfer.length);
        for chunk in transfer.chunks.iter().flatten() {
            bytes.extend_from_slice(chunk);
        }
        if bytes.len() != transfer.length || snapshot_id(&bytes) != transfer.id {
            return Ok(Effects::default());
        }
        let mut candidate = state.clone();
        if candidate.install_snapshot(&bytes).is_err() {
            return Ok(Effects::default());
        }
        Ok(Effects {
            candidate: Some(candidate),
            ..Default::default()
        })
    }

    fn request_snapshot(&mut self, now: u64) -> Result<Effects> {
        let Some(transfer) = self.transfer.as_mut() else {
            return Ok(Effects::default());
        };
        let peer = transfer.peer;
        let id = transfer.id;
        let mut wanted = Vec::new();
        for (index, chunk) in transfer.chunks.iter().enumerate() {
            if transfer.sent.len() + wanted.len() >= MAX_SNAPSHOT_INFLIGHT {
                break;
            }
            let index = index as u32;
            if chunk.is_none() && !transfer.sent.iter().any(|(sent, _)| *sent == index) {
                wanted.push(index);
            }
        }
        for index in &wanted {
            transfer.sent.push((*index, now));
        }
        let mut outbound = Vec::new();
        for index in wanted {
            outbound.push((peer, self.message(Message::SnapshotFetch { id, index })?));
        }
        Ok(Effects {
            outbound,
            ..Default::default()
        })
    }

    fn expire_waiting(&mut self, now: u64) {
        let expired: Vec<u64> = self
            .waiting
            .iter()
            .filter(|(_, item)| now.saturating_sub(item.at) >= WAITING_TTL)
            .map(|(seq, _)| *seq)
            .collect();
        for seq in expired {
            self.remove(seq);
        }
    }

    fn expire_chunks(&mut self, now: u64) {
        if let Some(transfer) = self.transfer.as_mut() {
            transfer
                .sent
                .retain(|(_, at)| now.saturating_sub(*at) < CHUNK_TIMEOUT);
        }
    }

    fn remove(&mut self, seq: u64) {
        if let Some(item) = self.waiting.remove(&seq) {
            self.waiting_bytes -= item.len;
        }
    }

    fn send(&mut self, peer: NodeId, message: Message) -> Result<Effects> {
        Ok(Effects {
            outbound: vec![(peer, self.message(message)?)],
            ..Default::default()
        })
    }

    fn message(&mut self, message: Message) -> Result<Vec<u8>> {
        self.round = self
            .round
            .checked_add(1)
            .ok_or(Error::Invalid("MANAGEMENT_ROUND_EXHAUSTED"))?;
        Packet {
            network: self.network,
            epoch: self.epoch,
            round: self.round,
            message,
        }
        .encode()
    }
}

#[cfg(test)]
mod tests;
