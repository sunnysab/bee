//! Bounded reassembly of authenticated Type=2 fragments.
//!
//! `Session` builds an [`AuthenticatedFragment`] only after HopAuth, ACL,
//! Label/lease, E2E AEAD and replay all succeeded, so these bytes were never
//! plaintext on the wire. Quotas reserve the *declared* group length, so a peer
//! announcing a large packet and sending a single byte still pays for it.
use crate::{
    DecodeError, EpochId, Error, FragmentError, NodeId, ReassemblyScope, Result, SessionScope,
    session::validate_ip,
};
use bee_wire::fragment::{FragmentHeader, MAX_FRAGMENTS, MAX_PACKET_LEN};
use std::collections::{BTreeMap, BTreeSet};

/// Unfinished groups per node, independent of how many Sessions exist.
pub const MAX_GROUPS: usize = 32;
/// Reserved payload bytes for unfinished groups per node.
pub const MAX_RESERVED: usize = 256 * 1024;
/// Unfinished groups per authenticated source.
pub const MAX_SOURCE_GROUPS: usize = 8;
/// Reserved payload bytes per authenticated source.
pub const MAX_SOURCE_RESERVED: usize = 64 * 1024;
/// Life of a group, counted from its first fragment in monotonic milliseconds.
pub const DEADLINE_MS: u64 = 5_000;
/// Smallest plausible inner IP packet: an IPv4 header without payload.
const MIN_PACKET: u16 = 20;

/// A fragment that already passed the full receive pipeline.
///
/// Fields are private and decoding is crate-visible, so neither plaintext nor
/// unauthenticated bytes can reach the reassembler.
pub struct AuthenticatedFragment {
    id: u64,
    total: u16,
    offset: u16,
    chunk: Vec<u8>,
}

impl AuthenticatedFragment {
    /// Checks header, length and range before any reassembly state exists.
    pub(crate) fn decode(payload: &[u8]) -> Result<Self> {
        let (header, chunk) = FragmentHeader::decode(payload)?;
        if chunk.is_empty() {
            return Err(DecodeError::InvalidValue {
                field: "fragment chunk",
                reason: "must not be empty",
            }
            .into());
        }
        if header.total < MIN_PACKET || usize::from(header.total) > MAX_PACKET_LEN {
            return Err(DecodeError::OutOfRange {
                field: "fragment total",
                actual: u64::from(header.total),
            }
            .into());
        }
        if usize::from(header.offset) + chunk.len() > usize::from(header.total) {
            return Err(DecodeError::InvalidValue {
                field: "fragment range",
                reason: "extends beyond declared total",
            }
            .into());
        }
        Ok(Self {
            id: header.id,
            total: header.total,
            offset: header.offset,
            chunk: chunk.to_vec(),
        })
    }
}

struct Group {
    total: u16,
    deadline: u64,
    /// Exactly `total` bytes, sized from the declared length. Never per offset.
    buf: Vec<u8>,
    /// Sorted disjoint `[start, end)` ranges, at most `MAX_FRAGMENTS` entries.
    ranges: Vec<(usize, usize)>,
    received: usize,
}

impl Group {
    /// `Ok(true)` for an exact repeat, `Ok(false)` for a new range, `Err` when
    /// the group must be destroyed.
    fn verdict(
        &self,
        total: u16,
        start: usize,
        end: usize,
        chunk: &[u8],
    ) -> std::result::Result<bool, FragmentError> {
        if self.total != total {
            return Err(FragmentError::Decode(DecodeError::length(
                "fragment total",
                usize::from(self.total),
                usize::from(total),
            )));
        }
        // decode() proved this; re-checked because an out-of-range slice is a panic.
        if end > usize::from(self.total) {
            return Err(FragmentError::Decode(DecodeError::InvalidValue {
                field: "fragment range",
                reason: "extends beyond declared total",
            }));
        }
        for &(known_start, known_end) in &self.ranges {
            if start < known_end && known_start < end {
                return if (known_start, known_end) == (start, end) {
                    if self.buf[known_start..known_end] == chunk[..] {
                        Ok(true)
                    } else {
                        Err(FragmentError::Conflict)
                    }
                } else {
                    Err(FragmentError::Overlap)
                };
            }
        }
        if self.ranges.len() >= MAX_FRAGMENTS {
            return Err(FragmentError::TooManyFragments);
        }
        Ok(false)
    }
}

/// Per-node bounded reassembly state. Holds no keys and no
/// [`crate::session::Session`].
#[derive(Default)]
pub struct Reassembler {
    expired: u64,
    evicted: u64,
    groups: BTreeMap<(SessionScope, NodeId, EpochId, u64), Group>,
}

impl Reassembler {
    /// Returns a completed packet exactly once; unfinished groups yield `None`.
    pub fn insert(
        &mut self,
        source: NodeId,
        epoch: EpochId,
        fragment: AuthenticatedFragment,
        now: u64,
    ) -> Result<Option<Vec<u8>>> {
        self.insert_scoped(SessionScope::Member([0; 6]), source, epoch, fragment, now)
    }

    pub fn insert_scoped(
        &mut self,
        scope: SessionScope,
        source: NodeId,
        epoch: EpochId,
        fragment: AuthenticatedFragment,
        now: u64,
    ) -> Result<Option<Vec<u8>>> {
        let key = (scope, source, epoch, fragment.id);
        let start = usize::from(fragment.offset);
        let end = start + fragment.chunk.len();
        // Expiry first: a late fragment must not revive an expired group.
        self.expire(now);

        // Verdict runs before mutation so no group borrow spans a removal.
        let verdict = self
            .groups
            .get(&key)
            .map(|group| group.verdict(fragment.total, start, end, &fragment.chunk));
        match verdict {
            Some(Ok(true)) => return Ok(None),
            Some(Ok(false)) => {}
            Some(Err(error)) => {
                self.groups.remove(&key);
                return Err(error.into());
            }
            None => {
                // Every bound and quota is checked before the buffer exists.
                let total = usize::from(fragment.total);
                let (groups, reserved) = self.source_usage(scope, source);
                // 同一 Epoch 内 FragmentID 是整包的首个 Counter。满额时允许新包
                // 替换最早的未完成组，避免缺片阻塞后续重传直到 5 秒期限结束。
                let victim = if groups >= MAX_SOURCE_GROUPS {
                    self.groups.range((scope, source, epoch, 0)..key).next()
                } else {
                    None
                };
                let released = victim.map_or(0, |(_, group)| usize::from(group.total));
                if (self.groups.len() >= MAX_GROUPS && victim.is_none())
                    || self.reserved() - released + total > MAX_RESERVED
                {
                    return Err(Error::Fragment(FragmentError::ReassemblyLimitExceeded {
                        scope: ReassemblyScope::Global,
                    }));
                }
                if (groups >= MAX_SOURCE_GROUPS && victim.is_none())
                    || reserved - released + total > MAX_SOURCE_RESERVED
                {
                    return Err(Error::Fragment(FragmentError::ReassemblyLimitExceeded {
                        scope: ReassemblyScope::Source,
                    }));
                }
                if let Some((&old, _)) = victim {
                    self.groups.remove(&old);
                    self.evicted += 1;
                }
                self.groups.insert(
                    key,
                    Group {
                        total: fragment.total,
                        deadline: now.saturating_add(DEADLINE_MS),
                        buf: vec![0; total],
                        ranges: Vec::new(),
                        received: 0,
                    },
                );
            }
        }

        let complete = {
            let group = self.groups.get_mut(&key).expect("group present");
            group.buf[start..end].copy_from_slice(&fragment.chunk);
            let index = group.ranges.partition_point(|&(known, _)| known < start);
            group.ranges.insert(index, (start, end));
            group.received += fragment.chunk.len();
            // Disjoint ranges inside `total`: equality proves full coverage.
            group.received == usize::from(group.total)
        };
        if !complete {
            return Ok(None);
        }
        // Completion frees the reservation even when the inner packet is invalid.
        let group = self.groups.remove(&key).expect("group present");
        validate_ip(&group.buf)?;
        Ok(Some(group.buf))
    }

    /// Drops every group whose fixed deadline has been reached.
    pub fn expire(&mut self, now: u64) {
        let before = self.groups.len();
        self.groups.retain(|_, group| now < group.deadline);
        self.expired += (before - self.groups.len()) as u64;
    }

    /// 只统计到期和容量替换，授权撤销或会话结束时的主动回收不计入。
    pub fn expired_groups(&self) -> u64 {
        self.expired
    }

    pub fn evicted_groups(&self) -> u64 {
        self.evicted
    }

    /// Member revocation and session teardown drop that source immediately.
    pub fn remove_peer(&mut self, peer: NodeId) {
        self.remove_scoped_peer(SessionScope::Member([0; 6]), peer);
    }

    pub fn remove_scoped_peer(&mut self, scope: SessionScope, peer: NodeId) {
        self.groups.retain(|key, _| (key.0, key.1) != (scope, peer));
    }

    /// Keeps exactly the `(source, epoch)` pairs that are still live in this scope.
    pub fn retain_epochs(&mut self, live: &BTreeSet<(NodeId, EpochId)>) {
        self.retain_scoped_epochs(SessionScope::Member([0; 6]), live);
    }

    pub fn retain_scoped_epochs(
        &mut self,
        scope: SessionScope,
        live: &BTreeSet<(NodeId, EpochId)>,
    ) {
        self.groups
            .retain(|key, _| key.0 != scope || live.contains(&(key.1, key.2)));
    }

    pub fn remove_epoch(&mut self, scope: SessionScope, peer: NodeId, epoch: EpochId) {
        self.groups
            .retain(|key, _| (key.0, key.1, key.2) != (scope, peer, epoch));
    }

    /// `(unfinished groups, reserved payload bytes)`.
    pub fn resources(&self) -> (usize, usize) {
        (self.groups.len(), self.reserved())
    }

    fn reserved(&self) -> usize {
        self.groups
            .values()
            .map(|group| usize::from(group.total))
            .sum()
    }

    fn source_usage(&self, scope: SessionScope, source: NodeId) -> (usize, usize) {
        let mut groups = 0;
        let mut reserved = 0;
        for (key, group) in self.groups.range((scope, source, [0; 16], 0)..) {
            if (key.0, key.1) != (scope, source) {
                break;
            }
            groups += 1;
            reserved += usize::from(group.total);
        }
        (groups, reserved)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: NodeId = [1; 32];
    const EPOCH: EpochId = [2; 16];

    fn peer(n: u8) -> NodeId {
        [n; 32]
    }

    fn payload(id: u64, total: u16, offset: u16, chunk: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(id.to_be_bytes());
        out.extend(total.to_be_bytes());
        out.extend(offset.to_be_bytes());
        out.extend(chunk);
        out
    }

    fn decode(id: u64, total: u16, offset: u16, chunk: &[u8]) -> Result<AuthenticatedFragment> {
        AuthenticatedFragment::decode(&payload(id, total, offset, chunk))
    }

    fn frag(id: u64, total: u16, offset: u16, chunk: &[u8]) -> AuthenticatedFragment {
        decode(id, total, offset, chunk).expect("valid test fragment")
    }

    /// A syntactically valid IPv4 packet of `len` bytes with distinct content.
    fn packet(len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        out[0] = 0x45;
        out[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        for (index, byte) in out.iter_mut().enumerate().skip(20) {
            *byte = index as u8;
        }
        out
    }

    fn slice(packet: &[u8], id: u64, offset: usize, len: usize) -> AuthenticatedFragment {
        frag(
            id,
            packet.len() as u16,
            offset as u16,
            &packet[offset..offset + len],
        )
    }

    fn put(
        r: &mut Reassembler,
        source: NodeId,
        epoch: EpochId,
        fragment: AuthenticatedFragment,
        now: u64,
    ) -> Option<Vec<u8>> {
        r.insert(source, epoch, fragment, now).expect("insert")
    }

    /// Insert from [`PEER`] at t=0; the common case in these tests.
    fn feed(r: &mut Reassembler, fragment: AuthenticatedFragment) -> Option<Vec<u8>> {
        put(r, PEER, EPOCH, fragment, 0)
    }

    fn feed_result(r: &mut Reassembler, f: AuthenticatedFragment) -> Result<Option<Vec<u8>>> {
        r.insert(PEER, EPOCH, f, 0)
    }
    fn put_result(
        r: &mut Reassembler,
        source: NodeId,
        epoch: EpochId,
        f: AuthenticatedFragment,
        now: u64,
    ) -> Result<Option<Vec<u8>>> {
        r.insert(source, epoch, f, now)
    }

    #[test]
    fn out_of_order_duplicate_and_completion() {
        let mut r = Reassembler::default();
        let p = packet(300);
        assert!(feed(&mut r, slice(&p, 7, 200, 100)).is_none());
        assert!(feed(&mut r, slice(&p, 7, 0, 100)).is_none());
        // An exact repeat is idempotent and does not touch the reservation.
        assert!(feed(&mut r, slice(&p, 7, 0, 100)).is_none());
        assert_eq!(r.resources(), (1, 300));
        assert_eq!(
            feed(&mut r, slice(&p, 7, 100, 100)).as_deref(),
            Some(&p[..])
        );
        assert_eq!(r.resources(), (0, 0));
        // Another FragmentID is an independent group.
        assert!(feed(&mut r, slice(&p, 8, 0, 100)).is_none());
        assert_eq!(r.resources(), (1, 300));
    }

    #[test]
    fn literal_abi_vector_is_accepted() {
        // ADR vector: ID 0102030405060708, total 1280, offset 1144, chunk aabb.
        let vector = [1, 2, 3, 4, 5, 6, 7, 8, 0x05, 0x00, 0x04, 0x78, 0xaa, 0xbb];
        let fragment = AuthenticatedFragment::decode(&vector).unwrap();
        assert_eq!(
            (fragment.id, fragment.total, fragment.offset),
            (0x0102_0304_0506_0708, 1280, 1144)
        );
        assert_eq!(fragment.chunk, [0xaa, 0xbb]);
    }

    #[test]
    fn deadline_is_fixed_and_never_extended_by_repeats() {
        let mut r = Reassembler::default();
        let p = packet(120);
        assert!(put(&mut r, PEER, EPOCH, slice(&p, 1, 0, 60), 1_000).is_none());
        // The deadline stays 6000; a repeat at 5999 must not push it forward.
        assert!(put(&mut r, PEER, EPOCH, slice(&p, 1, 0, 60), 5_999).is_none());
        r.expire(5_999);
        assert_eq!(r.resources(), (1, 120));
        assert_eq!(r.expired_groups(), 0);
        r.expire(6_000);
        assert_eq!(r.expired_groups(), 1);
        assert_eq!(r.resources(), (0, 0));
        // The missing fragment alone can never be delivered.
        assert!(put(&mut r, PEER, EPOCH, slice(&p, 1, 60, 60), 6_001).is_none());
        assert_eq!(r.resources(), (1, 120));
    }

    #[test]
    fn expired_key_is_rebuilt_instead_of_renewed() {
        let mut r = Reassembler::default();
        let p = packet(120);
        assert!(feed(&mut r, slice(&p, 1, 0, 60)).is_none());
        // Same key after expiry: the stale half is gone, a new group starts.
        assert!(put(&mut r, PEER, EPOCH, slice(&p, 1, 60, 60), 9_000).is_none());
        assert_eq!(r.resources(), (1, 120));
        assert!(put(&mut r, PEER, EPOCH, slice(&p, 1, 0, 60), 9_001).is_some());
    }

    #[test]
    fn conflicts_destroy_the_group() {
        let mut r = Reassembler::default();
        let p = packet(200);
        let other = {
            let mut out = p.clone();
            out[20] ^= 0xff;
            out
        };
        assert!(feed(&mut r, slice(&p, 1, 0, 100)).is_none());
        assert!(matches!(
            feed_result(&mut r, slice(&other, 1, 0, 100)),
            Err(Error::Fragment(FragmentError::Conflict))
        ));
        assert_eq!(r.resources(), (0, 0));

        assert!(feed(&mut r, slice(&p, 1, 0, 100)).is_none());
        assert!(matches!(
            feed_result(&mut r, frag(1, 201, 0, &p[..100])),
            Err(Error::Fragment(FragmentError::Decode(
                DecodeError::InvalidLength {
                    field: "fragment total",
                    ..
                }
            )))
        ));
        assert_eq!(r.resources(), (0, 0));

        // Partial overlap is a conflict even when the bytes would agree.
        assert!(feed(&mut r, slice(&p, 1, 0, 100)).is_none());
        assert!(matches!(
            feed_result(&mut r, slice(&p, 1, 99, 50)),
            Err(Error::Fragment(FragmentError::Overlap))
        ));
        assert_eq!(r.resources(), (0, 0));
    }

    #[test]
    fn declared_total_is_reserved_not_allocated() {
        let mut r = Reassembler::default();
        // One byte of a maximal packet reserves the whole declared length.
        assert!(feed(&mut r, frag(1, 65_535, 0, &[0])).is_none());
        assert_eq!(r.resources(), (1, 65_535));
        // A second maximal group exceeds the 64KiB per-source reservation.
        assert!(matches!(
            feed_result(&mut r, frag(2, 65_535, 0, &[0])),
            Err(Error::Fragment(FragmentError::ReassemblyLimitExceeded {
                scope: ReassemblyScope::Source
            }))
        ));
        assert_eq!(r.resources(), (1, 65_535));
        // Ranges past the declared total never create state.
        assert!(decode(3, 65_535, 65_535, &[0]).is_err());
        // A short or absent total is refused here or already by the codec.
        assert!(decode(3, 19, 0, &[0; 19]).is_err());
        assert_eq!(r.resources(), (1, 65_535));
    }

    #[test]
    fn decode_rejects_empty_and_truncated_fragments() {
        assert!(AuthenticatedFragment::decode(&[]).is_err());
        assert!(AuthenticatedFragment::decode(&[0; 11]).is_err());
        assert!(decode(1, 40, 0, &[]).is_err());
        assert!(decode(1, 40, 39, &[0; 2]).is_err());
    }

    #[test]
    fn global_reservation_is_capped() {
        let mut r = Reassembler::default();
        for source in 1..=4 {
            assert!(put(&mut r, peer(source), EPOCH, frag(1, 65_535, 0, &[0]), 0).is_none());
        }
        assert_eq!(r.resources(), (4, 262_140));
        // peer(1) is already at its own source quota, so this is the global one.
        assert!(matches!(
            put_result(&mut r, peer(9), EPOCH, frag(1, 100, 0, &[0]), 0),
            Err(Error::Fragment(FragmentError::ReassemblyLimitExceeded {
                scope: ReassemblyScope::Global
            }))
        ));
    }

    #[test]
    fn group_counts_are_capped() {
        let mut r = Reassembler::default();
        let p = packet(40);
        for source in 1..=8 {
            for id in 0..4 {
                assert!(put(&mut r, peer(source), EPOCH, slice(&p, id, 0, 20), 0).is_none());
            }
        }
        assert_eq!(r.resources().0, 32);
        assert!(matches!(
            put_result(&mut r, peer(9), EPOCH, slice(&p, 0, 0, 20), 0),
            Err(Error::Fragment(FragmentError::ReassemblyLimitExceeded {
                scope: ReassemblyScope::Global
            }))
        ));

        let mut r = Reassembler::default();
        for id in 1..=MAX_SOURCE_GROUPS as u64 {
            assert!(feed(&mut r, slice(&p, id, 0, 20)).is_none());
        }
        assert!(matches!(
            feed_result(&mut r, slice(&p, 0, 0, 20)),
            Err(Error::Fragment(FragmentError::ReassemblyLimitExceeded {
                scope: ReassemblyScope::Source
            }))
        ));
        assert_eq!(r.resources().0, MAX_SOURCE_GROUPS);
    }

    #[test]
    fn interleaved_peering_fragments_complete_without_loss() {
        let mut r = Reassembler::default();
        let p = packet(1408);
        // 跨网传输时，五个包的短尾片可能先于对应的首片到达。
        for id in [10, 12, 14, 16, 18] {
            assert!(feed(&mut r, slice(&p, id, 1144, 264)).is_none());
        }
        for id in [10, 12, 14, 16, 18] {
            assert_eq!(feed(&mut r, slice(&p, id, 0, 1144)).as_ref(), Some(&p));
        }
        assert_eq!(r.resources(), (0, 0));
    }

    #[test]
    fn missing_fragments_do_not_block_new_packets_until_expiry() {
        let mut r = Reassembler::default();
        let p = packet(1408);
        // 缺片可能来自任一端，后续 TCP 重传使用新的 Counter 区间。
        let next = 10 + 2 * MAX_SOURCE_GROUPS as u64;
        for id in (10..next).step_by(2) {
            assert!(feed(&mut r, slice(&p, id, 1144, 264)).is_none());
        }
        assert!(feed(&mut r, slice(&p, next, 0, 1144)).is_none());
        assert_eq!(
            r.resources(),
            (MAX_SOURCE_GROUPS, MAX_SOURCE_GROUPS * p.len())
        );
        assert_eq!(r.evicted_groups(), 1);
        assert_eq!(r.expired_groups(), 0);
        // 最早的组已被替换；迟到的片不能再挤掉更新的组。
        assert!(matches!(
            feed_result(&mut r, slice(&p, 10, 0, 1144)),
            Err(Error::Fragment(FragmentError::ReassemblyLimitExceeded {
                scope: ReassemblyScope::Source
            }))
        ));
        assert_eq!(feed(&mut r, slice(&p, next, 1144, 264)), Some(p.clone()));
        for id in (12..next).step_by(2) {
            assert_eq!(feed(&mut r, slice(&p, id, 0, 1144)).as_ref(), Some(&p));
        }
        assert_eq!(r.resources(), (0, 0));
    }

    #[test]
    fn rejected_replacements_keep_pending_groups() {
        let mut r = Reassembler::default();
        let p = packet(40);
        let next = MAX_SOURCE_GROUPS as u64;
        for id in 0..next {
            assert!(feed(&mut r, slice(&p, id, 0, 20)).is_none());
        }
        // 不同 Epoch 的 Counter 不可比较；替换也须满足剩余字节配额。
        assert!(matches!(
            r.insert(PEER, [3; 16], slice(&p, next, 0, 20), 0),
            Err(Error::Fragment(FragmentError::ReassemblyLimitExceeded {
                scope: ReassemblyScope::Source
            }))
        ));
        assert!(matches!(
            feed_result(&mut r, frag(next, 65_535, 0, &[0])),
            Err(Error::Fragment(FragmentError::ReassemblyLimitExceeded {
                scope: ReassemblyScope::Source
            }))
        ));
        let fill = ((MAX_RESERVED - r.resources().1) / 4) as u16;
        for source in 2..=5 {
            assert!(put(&mut r, peer(source), EPOCH, frag(0, fill, 0, &[0]), 0).is_none());
        }
        assert_eq!(r.resources().1, MAX_RESERVED);
        assert!(matches!(
            feed_result(&mut r, frag(next, 41, 0, &[0])),
            Err(Error::Fragment(FragmentError::ReassemblyLimitExceeded {
                scope: ReassemblyScope::Global
            }))
        ));
        assert_eq!(feed(&mut r, slice(&p, 0, 20, 20)), Some(p));
    }

    #[test]
    fn fragment_count_boundary() {
        // 64 fragments complete a 6400 byte packet and free the reservation.
        let mut r = Reassembler::default();
        let p = packet(6_400);
        let mut last = None;
        for index in 0..64 {
            last = feed(&mut r, slice(&p, 9, index * 100, 100));
            if index < 63 {
                assert!(last.is_none());
                assert_eq!(r.resources(), (1, 6_400));
            }
        }
        assert_eq!(last.as_deref(), Some(&p[..]));
        assert_eq!(r.resources(), (0, 0));

        // A 65th fragment of a still-incomplete group destroys it.
        let mut r = Reassembler::default();
        let p = packet(6_500);
        for index in 0..64 {
            assert!(feed(&mut r, slice(&p, 9, index * 100, 100)).is_none());
        }
        assert_eq!(r.resources(), (1, 6_500));
        assert!(matches!(
            feed_result(&mut r, slice(&p, 9, 6_400, 100)),
            Err(Error::Fragment(FragmentError::TooManyFragments))
        ));
        assert_eq!(r.resources(), (0, 0));
    }

    #[test]
    fn epoch_and_peer_cleanup() {
        let mut r = Reassembler::default();
        let p = packet(100);
        let (a, b) = (peer(1), peer(2));
        let (old, new) = ([3; 16], [4; 16]);
        for (source, epoch) in [(a, old), (a, new), (b, old)] {
            assert!(put(&mut r, source, epoch, slice(&p, 1, 0, 50), 0).is_none());
        }
        let live: BTreeSet<_> = [(a, new)].into_iter().collect();
        r.retain_epochs(&live);
        assert_eq!(r.resources(), (1, 100));
        r.retain_epochs(&BTreeSet::new());
        assert_eq!(r.resources(), (0, 0));

        for source in [a, b] {
            assert!(put(&mut r, source, new, slice(&p, 1, 0, 50), 0).is_none());
        }
        r.remove_peer(a);
        assert_eq!(r.resources(), (1, 100));
        r.remove_peer(b);
        assert_eq!(r.resources(), (0, 0));
    }

    #[test]
    fn backwards_clock_never_expires_or_panics() {
        let mut r = Reassembler::default();
        let p = packet(100);
        assert!(put(&mut r, PEER, EPOCH, slice(&p, 1, 0, 50), 10_000).is_none());
        r.expire(0);
        assert_eq!(r.resources(), (1, 100));
        // A backwards arrival still completes the group with its fixed deadline.
        assert_eq!(
            put(&mut r, PEER, EPOCH, slice(&p, 1, 50, 50), 5).as_deref(),
            Some(&p[..])
        );
        // A maximal timestamp must not overflow the deadline computation.
        assert!(put(&mut r, PEER, EPOCH, slice(&p, 2, 0, 50), u64::MAX).is_none());
        assert_eq!(r.resources(), (1, 100));
        r.expire(u64::MAX);
        assert_eq!(r.resources(), (0, 0));
    }

    #[test]
    fn completion_revalidates_the_inner_packet() {
        let mut r = Reassembler::default();
        let mut p = packet(60);
        p[2..4].copy_from_slice(&61u16.to_be_bytes());
        assert!(feed(&mut r, slice(&p, 1, 0, 30)).is_none());
        assert!(matches!(
            feed_result(&mut r, slice(&p, 1, 30, 30)),
            Err(Error::Decode(DecodeError::InvalidValue {
                field: "inner IP packet",
                ..
            }))
        ));
        assert_eq!(r.resources(), (0, 0));
    }
}
