//! Bounded single-chain anti-entropy for governance state.
//!
//! Nothing here writes a file, sends a datagram or sleeps: every clock value is passed in
//! by the host. The host persists a returned candidate before publishing it and only then
//! calls [`Sync::committed`]. A peer's self-reported progress guides bounded requests but
//! is never proof that this node holds the same content.

use bee_core::ipam::CLAIM_LEN;
use bee_core::management::{Commit, CommitId, MAX_COMMIT, MAX_OP, MAX_SNAPSHOT, Op, State, snapshot_id};
use bee_core::peering::service::{
    PEERING_SERVICE_REQUEST_MAX_BYTES, PEERING_SERVICE_RESPONSE_MAX_BYTES, PeeringServiceRequest,
    PeeringServiceResponse,
};
use bee_core::peering::transit::{TRANSIT_GRANT_BYTES, TransitGrant};
use bee_core::peering::{GrantPurpose, MEMBER_GRANT_MAX_BYTES, MemberGrant};
use bee_core::{DecodeError, Error, NetworkId, NodeId, Result};
use bee_wire::control::MANAGEMENT_MESSAGE_MAX;
use std::collections::{BTreeMap, BTreeSet};

/// type | schema | network | epoch | round.
const HEADER: usize = 25;
const SCHEMA: u16 = 1;
/// Frozen 0x14 payload ceiling, shared with the CONTROL codec.
const MAX_MESSAGE: usize = MANAGEMENT_MESSAGE_MAX;
const MAX_RECORDS: usize = 8;
/// SnapshotChunk payload: common header + snapshot id/index/length fields.
const MAX_CHUNK: usize = MAX_MESSAGE - HEADER - 32 - 4 - 2;
const CHECKPOINT_LEN: usize = 4 + 2 + 6 + 8 + 8 + 32 + 32 + 64;
const SNAPSHOT_STALL: u64 = 10_000;
// Require useful progress even if an occasional chunk keeps the idle timer alive.
// Four chunks/s leaves room in the host's 8 messages/s for Hello and retries.
const SNAPSHOT_RATE_WINDOW: u64 = 20_000;
const SNAPSHOT_MIN_CHUNKS: usize = 80;
const SNAPSHOT_COOLDOWN: u64 = 30_000;
const MAX_OUTBOUND: usize = 64;
const MAX_WAITING: usize = 64;
const MAX_WAITING_BYTES: usize = 64 * 1024;
const MAX_PER_PEER: usize = 8;
const WAITING_TTL: u64 = 60_000;
const HELLO_INTERVAL: u64 = 1_000;
const SNAPSHOT_HINT_TTL: u64 = 5 * HELLO_INTERVAL;
const MAX_SNAPSHOT_HINTS: usize = 64;
const MAX_SNAPSHOT_PROBE_CHUNKS: usize = 2;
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PeeringGrantRequest {
    pub request_id: [u8; 16],
    pub recipient: NetworkId,
    pub audience: [u8; 32],
    pub declaration: [u8; 32],
    pub purpose: GrantPurpose,
    pub gateway: NodeId,
}

impl PeeringGrantRequest {
    pub(super) fn validate(&self) -> Result<()> {
        if self.request_id == [0; 16]
            || self.recipient == [0; 6]
            || [self.audience, self.declaration, self.gateway].contains(&[0; 32])
        {
            return Err(DecodeError::InvalidValue {
                field: "peering grant request",
                reason: "required identifier is zero",
            }
            .into());
        }
        Ok(())
    }
}

/// Tags 1..=15 in wire order; fields are encoded in name order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    TransitRenew {
        request_id: [u8; 16],
        prior: Box<TransitGrant>,
    },
    TransitRenewed {
        request_id: [u8; 16],
        grant: Box<TransitGrant>,
    },
    PeeringServiceRequest {
        request_id: [u8; 16],
        request: Vec<u8>,
    },
    PeeringServiceResponse {
        request_id: [u8; 16],
        response: Vec<u8>,
    },
    PeeringGrantRequest(PeeringGrantRequest),
    PeeringGrantResponse {
        request_id: [u8; 16],
        grant: Vec<u8>,
    },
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
    AddressClaim(Vec<u8>),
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
            Self::AddressClaim(_) => 7,
            Self::Proposal(_) => 8,
            Self::SnapshotManifest { .. } => 9,
            Self::SnapshotFetch { .. } => 10,
            Self::SnapshotChunk { .. } => 11,
            Self::PeeringGrantRequest(_) => 12,
            Self::PeeringGrantResponse { .. } => 13,
            Self::TransitRenew { .. } => 14,
            Self::TransitRenewed { .. } => 15,
            Self::PeeringServiceRequest { .. } => 16,
            Self::PeeringServiceResponse { .. } => 17,
        }
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        match self {
            Self::TransitRenew {
                request_id,
                prior: grant,
            }
            | Self::TransitRenewed { request_id, grant } => {
                if *request_id == [0; 16] {
                    return Err(DecodeError::ZeroField {
                        field: "peering request id",
                    }
                    .into());
                }
                out.extend(request_id);
                out.extend(grant.encode()?);
            }
            Self::PeeringGrantRequest(request) => {
                request.validate()?;
                out.extend(request.request_id);
                out.extend(request.recipient);
                out.extend(request.audience);
                out.extend(request.declaration);
                out.push(request.purpose as u8);
                out.extend(request.gateway);
            }
            Self::PeeringGrantResponse { request_id, grant } => {
                if *request_id == [0; 16] {
                    return Err(DecodeError::ZeroField {
                        field: "peering request id",
                    }
                    .into());
                }
                MemberGrant::decode(grant)?;
                out.extend(request_id);
                blob(&mut out, grant, MEMBER_GRANT_MAX_BYTES)?;
            }
            Self::PeeringServiceRequest { request_id, request } => {
                if *request_id == [0; 16] {
                    return Err(DecodeError::ZeroField {
                        field: "peering service request id",
                    }
                    .into());
                }
                PeeringServiceRequest::decode(request)?;
                out.extend(request_id);
                blob(&mut out, request, PEERING_SERVICE_REQUEST_MAX_BYTES)?;
            }
            Self::PeeringServiceResponse { request_id, response } => {
                if *request_id == [0; 16] {
                    return Err(DecodeError::ZeroField {
                        field: "peering service request id",
                    }
                    .into());
                }
                PeeringServiceResponse::decode(response)?;
                out.extend(request_id);
                blob(&mut out, response, PEERING_SERVICE_RESPONSE_MAX_BYTES)?;
            }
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
                    return Err(DecodeError::length("management checkpoint", CHECKPOINT_LEN, bytes.len()).into());
                }
                blob(&mut out, bytes, CHECKPOINT_LEN)?;
            }
            Self::AddressClaim(bytes) => {
                if bytes.len() != CLAIM_LEN {
                    return Err(DecodeError::length("management address claim", CLAIM_LEN, bytes.len()).into());
                }
                blob(&mut out, bytes, CLAIM_LEN)?;
            }
            Self::Proposal(op) => blob(&mut out, &op.encode()?, MAX_OP)?,
            Self::SnapshotManifest { id, length } => {
                if *length < 128 || *length as usize > MAX_SNAPSHOT {
                    return Err(DecodeError::OutOfRange {
                        field: "snapshot length",
                        actual: u64::from(*length),
                    }
                    .into());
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
                    return Err(DecodeError::OutOfRange {
                        field: "snapshot chunk length",
                        actual: bytes.len() as u64,
                    }
                    .into());
                }
                out.extend(*id);
                out.extend(index.to_be_bytes());
                let length = u16::try_from(bytes.len()).map_err(|_| DecodeError::OutOfRange {
                    field: "snapshot chunk length",
                    actual: bytes.len() as u64,
                })?;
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
                    return Err(DecodeError::length("management checkpoint", CHECKPOINT_LEN, bytes.len()).into());
                }
                Self::Checkpoint(bytes.to_vec())
            }
            7 => {
                let bytes = r.bytes(CLAIM_LEN)?;
                if bytes.len() != CLAIM_LEN {
                    return Err(DecodeError::length("management address claim", CLAIM_LEN, bytes.len()).into());
                }
                Self::AddressClaim(bytes.to_vec())
            }
            8 => Self::Proposal(Op::decode(r.bytes(MAX_OP)?)?),
            9 => {
                let id = r.array()?;
                let length = r.u32()?;
                if length < 128 || length as usize > MAX_SNAPSHOT {
                    return Err(DecodeError::OutOfRange {
                        field: "snapshot length",
                        actual: u64::from(length),
                    }
                    .into());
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
            12 => {
                let request = PeeringGrantRequest {
                    request_id: r.array()?,
                    recipient: r.array()?,
                    audience: r.array()?,
                    declaration: r.array()?,
                    purpose: match r.array::<1>()?[0] {
                        1 => GrantPurpose::PublisherToRecipient,
                        2 => GrantPurpose::RecipientToPublisher,
                        value => {
                            return Err(DecodeError::OutOfRange {
                                field: "peering grant purpose",
                                actual: u64::from(value),
                            }
                            .into());
                        }
                    },
                    gateway: r.array()?,
                };
                request.validate()?;
                Self::PeeringGrantRequest(request)
            }
            13 => {
                let request_id = r.array()?;
                if request_id == [0; 16] {
                    return Err(DecodeError::ZeroField {
                        field: "peering request id",
                    }
                    .into());
                }
                let bytes = r.bytes(MEMBER_GRANT_MAX_BYTES)?;
                MemberGrant::decode(bytes)?;
                Self::PeeringGrantResponse {
                    request_id,
                    grant: bytes.to_vec(),
                }
            }
            14 | 15 => {
                let request_id = r.array()?;
                if request_id == [0; 16] {
                    return Err(DecodeError::ZeroField {
                        field: "peering request id",
                    }
                    .into());
                }
                let grant = Box::new(TransitGrant::decode(&r.array::<TRANSIT_GRANT_BYTES>()?)?);
                if tag == 14 {
                    Self::TransitRenew {
                        request_id,
                        prior: grant,
                    }
                } else {
                    Self::TransitRenewed { request_id, grant }
                }
            }
            16 => {
                let request_id = r.array()?;
                if request_id == [0; 16] {
                    return Err(DecodeError::ZeroField {
                        field: "peering service request id",
                    }
                    .into());
                }
                let bytes = r.bytes(PEERING_SERVICE_REQUEST_MAX_BYTES)?;
                PeeringServiceRequest::decode(bytes)?;
                Self::PeeringServiceRequest {
                    request_id,
                    request: bytes.to_vec(),
                }
            }
            17 => {
                let request_id = r.array()?;
                if request_id == [0; 16] {
                    return Err(DecodeError::ZeroField {
                        field: "peering service request id",
                    }
                    .into());
                }
                let bytes = r.bytes(PEERING_SERVICE_RESPONSE_MAX_BYTES)?;
                PeeringServiceResponse::decode(bytes)?;
                Self::PeeringServiceResponse {
                    request_id,
                    response: bytes.to_vec(),
                }
            }
            _ => {
                return Err(DecodeError::OutOfRange {
                    field: "management message type",
                    actual: u64::from(tag),
                }
                .into());
            }
        })
    }
}

impl Packet {
    /// Length and value gates run before any body allocation.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.network == [0; 6] {
            return Err(DecodeError::ZeroField {
                field: "management network",
            }
            .into());
        }
        if self.epoch == 0 {
            return Err(DecodeError::ZeroField {
                field: "management epoch",
            }
            .into());
        }
        if self.round == 0 {
            return Err(DecodeError::ZeroField {
                field: "management round",
            }
            .into());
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
            return Err(DecodeError::OutOfRange {
                field: "management message length",
                actual: out.len() as u64,
            }
            .into());
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HEADER {
            return Err(DecodeError::UnexpectedEof {
                needed: HEADER - bytes.len(),
            }
            .into());
        }
        if bytes.len() > MAX_MESSAGE {
            return Err(DecodeError::OutOfRange {
                field: "management message length",
                actual: bytes.len() as u64,
            }
            .into());
        }
        let mut r = Reader(bytes);
        let tag = r.array::<1>()?[0];
        if r.u16()? != SCHEMA {
            return Err(DecodeError::InvalidValue {
                field: "management schema",
                reason: "unsupported schema",
            }
            .into());
        }
        let network: NetworkId = r.array()?;
        if network == [0; 6] {
            return Err(DecodeError::ZeroField {
                field: "management network",
            }
            .into());
        }
        let epoch = r.u64()?;
        if epoch == 0 {
            return Err(DecodeError::ZeroField {
                field: "management epoch",
            }
            .into());
        }
        let round = r.u64()?;
        if round == 0 {
            return Err(DecodeError::ZeroField {
                field: "management round",
            }
            .into());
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
    if !value.1.valid_at(value.0) {
        return Err(DecodeError::InvalidValue {
            field: "management head",
            reason: "commit id does not match sequence",
        }
        .into());
    }
    out.extend(value.0.to_be_bytes());
    out.extend_from_slice(value.1.as_bytes());
    Ok(())
}

fn blob(out: &mut Vec<u8>, bytes: &[u8], max: usize) -> Result<()> {
    if bytes.len() > max {
        return Err(DecodeError::OutOfRange {
            field: "management blob length",
            actual: bytes.len() as u64,
        }
        .into());
    }
    let length = u16::try_from(bytes.len()).map_err(|_| DecodeError::OutOfRange {
        field: "management blob length",
        actual: bytes.len() as u64,
    })?;
    out.extend(length.to_be_bytes());
    out.extend(bytes.iter().copied());
    Ok(())
}

fn bounded_range(start: u64, count: u8) -> Result<()> {
    if start == 0 || !(1..=MAX_RECORDS as u8).contains(&count) {
        return Err(DecodeError::InvalidValue {
            field: "management record range",
            reason: "start or count is out of range",
        }
        .into());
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
            return Err(DecodeError::UnexpectedEof {
                needed: n - self.0.len(),
            }
            .into());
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
        let point = (self.u64()?, CommitId::from_bytes(self.array()?));
        if !point.1.valid_at(point.0) {
            return Err(DecodeError::InvalidValue {
                field: "management head",
                reason: "commit id does not match sequence",
            }
            .into());
        }
        Ok(point)
    }
    /// A length-prefixed blob is gated by `max` before it is copied anywhere.
    fn bytes(&mut self, max: usize) -> Result<&'a [u8]> {
        let length = usize::from(self.u16()?);
        if length > max {
            return Err(DecodeError::OutOfRange {
                field: "management blob length",
                actual: length as u64,
            }
            .into());
        }
        self.take(length)
    }
    fn done(&self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(DecodeError::TrailingBytes(self.0.len()).into())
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

struct SnapshotHint {
    base: (u64, CommitId),
    at: u64,
}

struct CheckpointId {
    length: usize,
    signature: [u8; 64],
    id: [u8; 32],
}

struct Transfer {
    peer: NodeId,
    // None is a tiny, replaceable probe, not a reservation for a catch-up transfer.
    base: Option<(u64, CommitId)>,
    id: [u8; 32],
    length: usize,
    chunks: Vec<Option<Vec<u8>>>,
    sent: Vec<(u32, u64)>,
    received: usize,
    started: u64,
    progressed: u64,
    rate_window: (u64, usize),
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
    snapshot_hints: BTreeMap<NodeId, SnapshotHint>,
    snapshot_cooldowns: BTreeMap<NodeId, u64>,
    checkpoint_id: Option<CheckpointId>,
    transfer: Option<Transfer>,
}

impl Sync {
    pub fn new(network: NetworkId, epoch: u64) -> Result<Self> {
        if network == [0; 6] {
            return Err(DecodeError::ZeroField {
                field: "management network",
            }
            .into());
        }
        if epoch == 0 {
            return Err(DecodeError::ZeroField {
                field: "management epoch",
            }
            .into());
        }
        Ok(Self {
            network,
            epoch,
            round: 0,
            hello_due: true,
            last_hello: None,
            waiting: BTreeMap::new(),
            waiting_bytes: 0,
            snapshot_hints: BTreeMap::new(),
            snapshot_cooldowns: BTreeMap::new(),
            checkpoint_id: None,
            transfer: None,
        })
    }

    /// `(pending records, snapshot staging bytes)`; both are part of the reserved RAM budget.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn resources(&self) -> (usize, usize) {
        let staged = self
            .transfer
            .as_ref()
            .map_or(0, |transfer| transfer.chunks.iter().flatten().map(Vec::len).sum());
        (self.waiting.len(), staged)
    }

    #[cfg(all(test, target_os = "linux"))]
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
            return Err(Error::ManagementState(bee_core::ManagementStateError::NetworkMismatch));
        }
        if packet.epoch != self.epoch {
            return Err(Error::ManagementState(bee_core::ManagementStateError::EpochMismatch));
        }
        self.expire_transfer(state, now);
        match packet.message {
            Message::Hello { base, head, digest } => {
                let local = state.head();
                if base.0 > head.0 || (base.0 == head.0 && base != head) {
                    self.snapshot_hints.remove(&peer);
                    return Ok(Effects::default());
                }
                self.remember_snapshot_hint(peer, base, now);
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
                    fork.disable_fork(*id.as_bytes());
                    return Ok(Effects {
                        candidate: Some(fork),
                        ..Default::default()
                    });
                }
                Ok(Effects::default())
            }
            Message::PeeringGrantRequest(_)
            | Message::PeeringGrantResponse { .. }
            | Message::TransitRenew { .. }
            | Message::TransitRenewed { .. }
            | Message::PeeringServiceRequest { .. }
            | Message::PeeringServiceResponse { .. } => Err(Error::Invalid("PEERING_DIRECT_ONLY")),
            Message::AddressClaim(_) => Err(Error::Invalid("IPAM_NOT_ENABLED")),
            Message::Proposal(op) => {
                op.verify(self.network, self.epoch, wall)?;
                Ok(Effects {
                    proposal: Some(op),
                    ..Default::default()
                })
            }
            Message::SnapshotManifest { id, length } => {
                let length = length as usize;
                if !can_commit
                    || state.is_unavailable()
                    || self.snapshot_cooldowns.get(&peer).is_some_and(|until| now < *until)
                {
                    return Ok(Effects::default());
                }
                let base = match self.snapshot_hints.get(&peer) {
                    Some(hint) if now.saturating_sub(hint.at) < SNAPSHOT_HINT_TTL && hint.base.0 > state.head().0 => {
                        Some(hint.base)
                    }
                    // A tiny complete offer can be verified in one request batch. The
                    // probe is replaceable and cannot block a peer with a recent ahead base.
                    None if length <= MAX_SNAPSHOT_PROBE_CHUNKS * MAX_CHUNK => None,
                    _ => return Ok(Effects::default()),
                };
                if let Some(active) = &self.transfer
                    && (active.base.is_some() || base.is_none())
                {
                    return Ok(Effects::default());
                }
                self.transfer = Some(Transfer {
                    peer,
                    base,
                    id,
                    length,
                    chunks: vec![None; length.div_ceil(MAX_CHUNK)],
                    sent: Vec::new(),
                    received: 0,
                    started: now,
                    progressed: now,
                    rate_window: (now, 0),
                });
                self.request_snapshot(now)
            }
            Message::SnapshotFetch { id, index } => {
                // Only this node's own root-signed checkpoint is served, never a candidate.
                let Some(bytes) = state.checkpoint_bytes() else {
                    return Ok(Effects::default());
                };
                let Some(start) = (index as usize).checked_mul(MAX_CHUNK) else {
                    return Ok(Effects::default());
                };
                if start >= bytes.len() || self.checkpoint_id(bytes) != id {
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
                    if !transfer.sent.iter().any(|(requested, _)| *requested as usize == index) {
                        return Ok(Effects::default());
                    }
                    transfer.chunks[index] = Some(bytes);
                    transfer.received += 1;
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

    pub fn tick(&mut self, peers: &[NodeId], state: &State, now: u64, can_commit: bool) -> Result<Effects> {
        let mut effects = Effects::default();
        let due = self
            .last_hello
            .is_none_or(|last| now >= last.saturating_add(HELLO_INTERVAL));
        // 没有可同步的邻居时保留首次或提交后的 Hello，避免建链后再等一个周期。
        if !peers.is_empty() && (self.hello_due || due) {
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
        self.expire_transfer(state, now);
        if can_commit {
            // Reconcile against the durable head before TTL cleanup can discard fork evidence.
            if let Some(candidate) = self.retire_published(state)? {
                effects.candidate = Some(candidate);
                return Ok(effects);
            }
            self.expire_waiting(now);
            if let Some(candidate) = self.finish(state, now)?.candidate {
                effects.candidate = Some(candidate);
                return Ok(effects);
            }
        }
        // Disk work delays verification/publication, not the bounded fetch window.
        if self
            .transfer
            .as_ref()
            .is_some_and(|transfer| transfer.received < transfer.chunks.len())
        {
            self.expire_chunks(now);
            let requests = self.request_snapshot(now)?;
            let room = MAX_OUTBOUND.saturating_sub(effects.outbound.len());
            // A request dropped by the outbound cap is retried after the in-flight timeout.
            effects.outbound.extend(requests.outbound.into_iter().take(room));
        }
        if can_commit {
            effects.candidate = self.drain(state)?;
        }
        Ok(effects)
    }

    fn record(&mut self, peer: NodeId, commit: Commit, state: &State, now: u64, can_commit: bool) -> Result<Effects> {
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
                Err(error) => Err(error),
            };
        }
        if let Some(known) = self.waiting.get(&seq) {
            if known.commit.id()? == id {
                return Ok(Effects::default());
            }
            // Two different valid seals for one seq are a root fork.
            let mut fork = state.clone();
            fork.disable_fork(*id.as_bytes());
            return Ok(Effects {
                candidate: Some(fork),
                ..Default::default()
            });
        }
        let len = commit.encode()?.len();
        if self.waiting.len() >= MAX_WAITING
            || self.waiting_bytes + len > MAX_WAITING_BYTES
            || self.waiting.values().filter(|item| item.peer == peer).count() >= MAX_PER_PEER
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
            // Send the progress hint before the offer, including when answering the
            // first Hello after reconnect. A lost or reordered offer is retried by Hello.
            let hello = self.message(Message::Hello {
                base,
                head: local,
                digest: [0; 32], // The periodic Hello carries the full digest.
            })?;
            let id = self.checkpoint_id(bytes);
            let manifest = self.message(Message::SnapshotManifest {
                id,
                length: bytes.len() as u32,
            })?;
            return Ok(Effects {
                outbound: vec![(peer, hello), (peer, manifest)],
                ..Default::default()
            });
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

    fn checkpoint_id(&mut self, bytes: &[u8]) -> [u8; 32] {
        // State exposes only verified signed checkpoint bytes. The trailer binds the
        // full image even if compaction changes it without changing base or head.
        let signature = bytes[bytes.len() - 64..].try_into().expect("signature trailer");
        if let Some(cached) = &self.checkpoint_id
            && cached.length == bytes.len()
            && cached.signature == signature
        {
            return cached.id;
        }
        let id = snapshot_id(bytes);
        self.checkpoint_id = Some(CheckpointId {
            length: bytes.len(),
            signature,
            id,
        });
        id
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
                Err(error) => return Err(error),
            }
            self.remove(sequence);
        }
        Ok(None)
    }

    fn drain(&mut self, state: &State) -> Result<Option<State>> {
        if let Some(candidate) = self.retire_published(state)? {
            return Ok(Some(candidate));
        }
        if !self.waiting.contains_key(&(state.head().0 + 1)) {
            return Ok(None);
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
                    || matches!(
                        error,
                        Error::Governance(bee_core::management::GovernanceError::AuthorEquivocation)
                    )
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

    fn remember_snapshot_hint(&mut self, peer: NodeId, base: (u64, CommitId), now: u64) {
        if self.snapshot_hints.len() >= MAX_SNAPSHOT_HINTS
            && !self.snapshot_hints.contains_key(&peer)
            && let Some(oldest) = self
                .snapshot_hints
                .iter()
                .min_by_key(|(_, hint)| hint.at)
                .map(|(peer, _)| *peer)
        {
            self.snapshot_hints.remove(&oldest);
        }
        self.snapshot_hints.insert(peer, SnapshotHint { base, at: now });
    }

    fn snapshot_failed(&mut self, peer: NodeId, now: u64) {
        self.snapshot_hints.remove(&peer);
        // Hello messages cannot clear a failed source's cooldown. Bound the history
        // separately from hints so unrelated Hello traffic cannot evict these entries.
        self.snapshot_cooldowns.retain(|_, until| *until > now);
        if self.snapshot_cooldowns.len() >= MAX_SNAPSHOT_HINTS
            && let Some(oldest) = self
                .snapshot_cooldowns
                .iter()
                .min_by_key(|(_, until)| *until)
                .map(|(peer, _)| *peer)
        {
            self.snapshot_cooldowns.remove(&oldest);
        }
        self.snapshot_cooldowns
            .insert(peer, now.saturating_add(SNAPSHOT_COOLDOWN));
    }

    fn expire_transfer(&mut self, state: &State, now: u64) {
        let Some(transfer) = &mut self.transfer else {
            return;
        };
        if state.is_unavailable() || transfer.base.is_some_and(|base| base.0 <= state.head().0) {
            self.transfer = None;
            return;
        }
        let mut stalled = now.saturating_sub(transfer.started) > SNAPSHOT_DEADLINE;
        if transfer.received < transfer.chunks.len() {
            stalled |= now.saturating_sub(transfer.progressed) >= SNAPSHOT_STALL;
            let (window_at, window_start) = transfer.rate_window;
            if now.saturating_sub(window_at) >= SNAPSHOT_RATE_WINDOW {
                let minimum = SNAPSHOT_MIN_CHUNKS.min(transfer.chunks.len() - window_start);
                stalled |= transfer.received - window_start < minimum;
                transfer.rate_window = (now, transfer.received);
            }
        }
        if stalled {
            let peer = transfer.peer;
            self.transfer = None;
            self.snapshot_failed(peer, now);
        }
    }

    fn finish(&mut self, state: &State, now: u64) -> Result<Effects> {
        let Some(transfer) = self.transfer.as_ref() else {
            return Ok(Effects::default());
        };
        if transfer.received < transfer.chunks.len() {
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
            self.snapshot_failed(transfer.peer, now);
            return Ok(Effects::default());
        }
        let mut candidate = state.clone();
        if candidate.install_snapshot(&bytes).is_err()
            || candidate.head().0 <= state.head().0
            || transfer.base.is_some_and(|base| base != candidate.base())
        {
            self.snapshot_failed(transfer.peer, now);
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
            transfer.sent.retain(|(_, at)| now.saturating_sub(*at) < CHUNK_TIMEOUT);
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
mod snapshot_admission_tests {
    use super::*;
    use bee_core::identity::Identity;

    #[test]
    fn sustained_snapshot_progress_is_required_and_cooldown_allows_failover() {
        let network = [1; 6];
        let root = Identity::generate().unwrap();
        let state = State::new(network, root.public(), 1).unwrap();
        let slow = [2; 32];
        let other = [3; 32];
        let encode = |message| {
            Packet {
                network,
                epoch: 1,
                round: 1,
                message,
            }
            .encode()
            .unwrap()
        };
        let hello = encode(Message::Hello {
            base: (1, bee_core::management::CommitId::from_bytes([4; 32])),
            head: (1, bee_core::management::CommitId::from_bytes([4; 32])),
            digest: [0; 32],
        });
        let manifest = encode(Message::SnapshotManifest {
            id: [5; 32],
            length: MAX_SNAPSHOT as u32,
        });
        let mut sync = Sync::new(network, 1).unwrap();
        let receive =
            |sync: &mut Sync, peer, packet: &[u8], now| sync.receive(peer, packet, &state, 0, now, true).unwrap();
        receive(&mut sync, slow, &hello, 0);
        assert!(!receive(&mut sync, slow, &manifest, 0).outbound.is_empty());

        let mark_progress = |sync: &mut Sync, count, at| {
            let transfer = sync.transfer.as_mut().unwrap();
            for _ in 0..count {
                transfer.chunks[transfer.received] = Some(vec![0; MAX_CHUNK]);
                transfer.received += 1;
            }
            transfer.progressed = at;
        };
        let window = SNAPSHOT_RATE_WINDOW;
        mark_progress(&mut sync, SNAPSHOT_MIN_CHUNKS, window - 1);
        let busy = sync.tick(&[], &state, window, false).unwrap();
        assert!(busy.candidate.is_none());
        assert_eq!(busy.outbound.len(), MAX_SNAPSHOT_INFLIGHT);
        assert!(sync.transfer.is_some());

        // Recent progress satisfies the idle timer but not the second window's rate.
        let now = 2 * window;
        mark_progress(&mut sync, 1, now - 1);
        receive(&mut sync, slow, &hello, now);
        assert!(sync.transfer.is_none());
        assert_eq!(sync.resources(), (0, 0));
        assert!(receive(&mut sync, slow, &manifest, now).outbound.is_empty());

        receive(&mut sync, other, &hello, now);
        let requests = receive(&mut sync, other, &manifest, now).outbound;
        assert_eq!(requests.len(), MAX_SNAPSHOT_INFLIGHT);
        assert!(requests.iter().all(|(peer, _)| *peer == other));
    }
}

#[cfg(test)]
mod tests;
