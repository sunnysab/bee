//! Pure per-capability leaf filtering; callers own collision checks and durable byte charging.
//! TCP sequence validation belongs to the kernel, not this bounded tuple guard.
use super::{channel::VerifiedGuestContext, grant::Capability};
use crate::{Error, Result, session::validate_ip};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const IDLE_MS: u64 = 30_000;
const MAX_FLOWS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Endpoint {
    Guest,
    Member,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mapping {
    guest4: Ipv4Addr,
    member4: Ipv4Addr,
    guest6: Ipv6Addr,
    member6: Ipv6Addr,
    port: u16,
    direction: u8,
}
impl Mapping {
    /// The owner must reject collisions against all active mappings before installing routes.
    pub fn new(ctx: &VerifiedGuestContext) -> Result<Self> {
        let cap = ctx.capability();
        if ctx.cap_index() >= 4
            || cap.port == 0
            || cap.action != 1
            || cap.member != ctx.member_id()
            || !matches!((cap.resource_kind, cap.direction), (1, 2) | (2, 3))
        {
            return Err(Error::Guest(crate::GuestError::LeafCap));
        }
        let mut hash = blake3::Hasher::new();
        hash.update(b"mesh-guest-leaf-v1\0");
        hash.update(&ctx.network_id());
        hash.update(&ctx.grant_id());
        hash.update(&[ctx.cap_index() as u8]);
        hash.update(&ctx.guest_id());
        hash.update(&ctx.member_id());
        let digest = hash.finalize();
        let bytes = digest.as_bytes();
        let low = u32::from_be_bytes([0, bytes[29], bytes[30], bytes[31]]) & 0x000f_fffe;
        // The Member-side alias stays identity-derived: it is a local leaf alias, not a
        // published ordinary Node IP. Only the Guest side may come from verified IPAM facts.
        let member4 = Ipv4Addr::from(0x0af0_0000 | low | 1);
        let mut v6 = [0; 16];
        v6[..4].copy_from_slice(&[0xfd, 0x42, 0, 7]);
        v6[8..].copy_from_slice(&bytes[24..]);
        v6[15] &= 0xfe;
        let alias6 = Ipv6Addr::from(v6);
        v6[15] |= 1;
        let member6 = Ipv6Addr::from(v6);
        let (guest4, guest6) = match ctx.guest_addresses() {
            Some(pair) => pair,
            // A managed Member must bind verified IPAM facts; legacy identity derivation stays
            // unmanaged-only and never becomes a fallback for a managed context.
            None if ctx.managed() => {
                return Err(Error::Guest(crate::GuestError::LeafAddressPending));
            }
            None => (Ipv4Addr::from(0x0af0_0000 | low), alias6),
        };
        if guest4 == member4 || guest6 == member6 {
            return Err(Error::Guest(crate::GuestError::LeafAddressCollision));
        }
        Ok(Self {
            guest4,
            member4,
            guest6,
            member6,
            port: cap.port,
            direction: cap.direction,
        })
    }
    pub fn guest4(&self) -> Ipv4Addr {
        self.guest4
    }
    pub fn member4(&self) -> Ipv4Addr {
        self.member4
    }
    pub fn guest6(&self) -> Ipv6Addr {
        self.guest6
    }
    pub fn member6(&self) -> Ipv6Addr {
        self.member6
    }
    pub fn target_port(&self) -> u16 {
        self.port
    }
    pub fn direction(&self) -> u8 {
        self.direction
    }

    fn pair(&self, v6: bool, sender: Endpoint) -> (IpAddr, IpAddr) {
        let (guest, member) = if v6 {
            (self.guest6.into(), self.member6.into())
        } else {
            (self.guest4.into(), self.member4.into())
        };
        match sender {
            Endpoint::Guest => (guest, member),
            Endpoint::Member => (member, guest),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Binding {
    network: [u8; 6],
    grant: [u8; 32],
    index: usize,
    guest: [u8; 32],
    member: [u8; 32],
    cap: Capability,
}
impl Binding {
    fn new(ctx: &VerifiedGuestContext) -> Self {
        Self {
            network: ctx.network_id(),
            grant: ctx.grant_id(),
            index: ctx.cap_index(),
            guest: ctx.guest_id(),
            member: ctx.member_id(),
            cap: ctx.capability(),
        }
    }
}

// IP family and endpoint-normalized ports identify the tuple; addresses and TCP are fixed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Tuple {
    v6: bool,
    guest_port: u16,
    member_port: u16,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Flow {
    tuple: Tuple,
    last: u64,
    fin_guest: Option<u32>,
    fin_member: Option<u32>,
    ack_guest: bool,
    ack_member: bool,
}
impl Flow {
    fn closed(&self) -> bool {
        self.ack_guest && self.ack_member
    }
    fn live(&self, now: u64) -> bool {
        now.saturating_sub(self.last) < IDLE_MS
    }
}

#[derive(Clone)]
pub struct Guard {
    binding: Binding,
    mapping: Mapping,
    /// The IP pair this mapping was built from, so a rebind is never mistaken for traffic.
    addresses: Option<(Ipv4Addr, Ipv6Addr)>,
    flows: [Option<Flow>; MAX_FLOWS],
}
impl Guard {
    pub fn new(ctx: &VerifiedGuestContext) -> Result<Self> {
        quota(ctx)?;
        Ok(Self {
            binding: Binding::new(ctx),
            mapping: Mapping::new(ctx)?,
            addresses: ctx.guest_addresses(),
            flows: [None; MAX_FLOWS],
        })
    }
    pub fn active(&self) -> usize {
        self.flows
            .iter()
            .flatten()
            .filter(|flow| !flow.closed())
            .count()
    }
    pub fn expire(&mut self, now_ms: u64) {
        for slot in &mut self.flows {
            if slot.is_some_and(|flow| !flow.live(now_ms)) {
                *slot = None;
            }
        }
    }
    /// Returns true only when this valid packet allocates a new authorized flow.
    /// Charge the durable ledger before delivery; retire the cap if charging fails.
    pub fn check(
        &mut self,
        packet: &[u8],
        sender: Endpoint,
        ctx: &VerifiedGuestContext,
        wall: u64,
        now_ms: u64,
    ) -> Result<bool> {
        ctx.leaf_check(wall, now_ms)?;
        if self.binding != Binding::new(ctx) {
            return Err(Error::Guest(crate::GuestError::LeafBinding));
        }
        if self.addresses != ctx.guest_addresses() {
            // A re-minted context carries new IPAM facts: retire every old tuple instead of
            // keeping a cache for addresses this Member no longer owns.
            self.mapping = Mapping::new(ctx)?;
            self.addresses = ctx.guest_addresses();
            self.flows = [None; MAX_FLOWS];
        }
        let limit = quota(ctx)?;
        let Tcp {
            source,
            destination,
            source_port,
            destination_port,
            flags,
            seq,
            ack,
            payload,
        } = tcp(packet)?;
        let v6 = source.is_ipv6();
        if (source, destination) != self.mapping.pair(v6, sender) {
            return Err(Error::Guest(crate::GuestError::LeafAddress));
        }
        let (guest_port, member_port) = match sender {
            Endpoint::Guest => (source_port, destination_port),
            Endpoint::Member => (destination_port, source_port),
        };
        let tuple = Tuple {
            v6,
            guest_port,
            member_port,
        };
        let existing = self
            .flows
            .iter()
            .position(|slot| slot.is_some_and(|flow| flow.live(now_ms) && flow.tuple == tuple));
        let closing =
            existing.is_some_and(|index| self.flows[index].is_some_and(|flow| flow.closed()));
        let new = existing.is_none() || (closing && flags & 2 != 0);
        if new {
            let initiator = match self.mapping.direction {
                2 => Endpoint::Guest,
                _ => Endpoint::Member,
            };
            if sender != initiator || destination_port != self.mapping.port || flags & 0x17 != 0x02
            {
                return Err(Error::Guest(crate::GuestError::Decode(
                    crate::DecodeError::InvalidValue {
                        field: "tcp flags",
                        reason: "a new flow requires SYN",
                    },
                )));
            }
            let active = self
                .flows
                .iter()
                .flatten()
                .filter(|flow| flow.live(now_ms) && !flow.closed())
                .count();
            if active >= limit {
                return Err(Error::Guest(crate::GuestError::LeafQuota));
            }
        }
        let mut flow = existing
            .and_then(|index| self.flows[index])
            .filter(|_| !new)
            .unwrap_or(Flow {
                tuple,
                last: now_ms,
                fin_guest: None,
                fin_member: None,
                ack_guest: false,
                ack_member: false,
            });
        let (own_fin, peer_fin) = match sender {
            Endpoint::Guest => (flow.fin_guest, flow.fin_member),
            Endpoint::Member => (flow.fin_member, flow.fin_guest),
        };
        let data_end = seq.wrapping_add(payload as u32);
        let fin_end = data_end.wrapping_add(1);
        if let Some(end) = own_fin {
            // Serial bounds only: the kernel owns sequence/window and duplicate validation.
            let beyond = payload != 0
                && (end.wrapping_sub(1).wrapping_sub(seq) >= 0x8000_0000
                    || end.wrapping_sub(1).wrapping_sub(data_end) >= 0x8000_0000);
            if (flags & 1 != 0 && fin_end != end)
                || (flags & 4 == 0 && (flags & 0x12 != 0x10 || beyond))
            {
                return Err(Error::Guest(crate::GuestError::Decode(
                    crate::DecodeError::InvalidValue {
                        field: "flow",
                        reason: "the flow is already finished",
                    },
                )));
            }
            if flags & 4 != 0 && (payload != 0 || flags & 2 != 0) {
                return Err(Error::Guest(crate::GuestError::Decode(
                    crate::DecodeError::InvalidValue {
                        field: "flow",
                        reason: "the flow is already finished",
                    },
                )));
            }
        }
        if !flow.closed() {
            flow.last = flow.last.max(now_ms);
        }
        if flags & 1 != 0 {
            match sender {
                Endpoint::Guest => flow.fin_guest = Some(fin_end),
                Endpoint::Member => flow.fin_member = Some(fin_end),
            }
        }
        if flags & 0x10 != 0 && peer_fin == Some(ack) {
            match sender {
                Endpoint::Guest => flow.ack_member = true,
                Endpoint::Member => flow.ack_guest = true,
            }
        }
        // No mutation, including expiry, until all rejection paths have passed.
        self.expire(now_ms);
        let index = existing.unwrap_or_else(|| {
            self.flows
                .iter()
                .position(Option::is_none)
                .or_else(|| {
                    self.flows
                        .iter()
                        .enumerate()
                        .filter_map(|(index, slot)| {
                            slot.filter(|flow| flow.closed())
                                .map(|flow| (index, flow.last))
                        })
                        .min_by_key(|(_, last)| *last)
                        .map(|(index, _)| index)
                })
                .expect("bounded active quota checked")
        });
        self.flows[index] = if flags & 4 != 0 { None } else { Some(flow) };
        Ok(new)
    }
}
fn quota(ctx: &VerifiedGuestContext) -> Result<usize> {
    let quota = usize::from(ctx.connection_share());
    if !(1..=MAX_FLOWS).contains(&quota) {
        return Err(Error::Guest(crate::GuestError::LeafQuota));
    }
    Ok(quota)
}

struct Tcp {
    source: IpAddr,
    destination: IpAddr,
    source_port: u16,
    destination_port: u16,
    flags: u8,
    seq: u32,
    ack: u32,
    payload: usize,
}

fn tcp(packet: &[u8]) -> Result<Tcp> {
    validate_ip(packet)?;
    let (source, destination, offset) = if packet[0] >> 4 == 4 {
        if packet[0] & 15 != 5
            || packet[9] != 6
            || u16::from_be_bytes([packet[6], packet[7]]) & 0xbfff != 0
        {
            return Err(Error::Guest(crate::GuestError::Decode(
                crate::DecodeError::InvalidValue {
                    field: "protocol",
                    reason: "only TCP is carried",
                },
            )));
        }
        (
            Ipv4Addr::from(<[u8; 4]>::try_from(&packet[12..16]).expect("validated IP")).into(),
            Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).expect("validated IP")).into(),
            20,
        )
    } else {
        if packet[6] != 6 {
            return Err(Error::Guest(crate::GuestError::Decode(
                crate::DecodeError::InvalidValue {
                    field: "protocol",
                    reason: "only TCP is carried",
                },
            )));
        }
        (
            Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).expect("validated IP")).into(),
            Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).expect("validated IP")).into(),
            40,
        )
    };
    let tcp = &packet[offset..];
    if tcp.len() < 20 {
        return Err(Error::Guest(crate::GuestError::Decode(
            crate::DecodeError::length("tcp header", 20, tcp.len()),
        )));
    }
    let length = usize::from(tcp[12] >> 4) * 4;
    if length < 20 || length > tcp.len() {
        return Err(Error::Guest(crate::GuestError::Decode(
            crate::DecodeError::length("tcp header", 20, length),
        )));
    }
    let ports = tcp[..4].as_chunks::<2>().0;
    let source_port = u16::from_be_bytes(ports[0]);
    let destination_port = u16::from_be_bytes(ports[1]);
    if source_port == 0 || destination_port == 0 {
        return Err(Error::Guest(crate::GuestError::Decode(
            crate::DecodeError::ZeroField { field: "tcp port" },
        )));
    }
    Ok(Tcp {
        source,
        destination,
        source_port,
        destination_port,
        flags: tcp[13],
        seq: u32::from_be_bytes(tcp[4..8].try_into().expect("validated TCP")),
        ack: u32::from_be_bytes(tcp[8..12].try_into().expect("validated TCP")),
        payload: tcp.len() - length,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        NetworkId,
        identity::Identity,
        membership::{Members, Ticket, TicketClaims},
        service::{
            Kind, Record, RecordClaims,
            channel::GuestVerifier,
            grant::{Consent, Grant, guest_id, guest_service_id},
            guest::State as GuestState,
            policy::{Effect, Event, Key, State as PolicyState},
        },
    };
    const NET: NetworkId = [0x59; 6];
    const WALL: u64 = 1_700_000_000;
    const LOCAL: [u8; 16] = [9; 16];

    struct Lab {
        members: Members,
        policy: PolicyState,
        state: GuestState,
        grant: [u8; 32],
    }
    fn signed(who: &Identity, kind: Kind, sequence: u64, body: Vec<u8>) -> Record {
        Record::signed(
            who,
            RecordClaims {
                kind,
                network: NET,
                issuer_revision: if kind == Kind::GuestConsent { 0 } else { 1 },
                sequence,
                issued: WALL,
                not_before: WALL,
                expires: WALL + 60,
            },
            body,
        )
        .unwrap()
    }
    impl Lab {
        fn new() -> Self {
            let root = Identity::generate().unwrap();
            let owner = Identity::generate().unwrap();
            let guest = Identity::generate().unwrap();
            let mut members = Members::new(NET, vec![root.public()]).unwrap();
            members
                .apply(
                    Ticket::sign(
                        TicketClaims {
                            network: NET,
                            subject: owner.public(),
                            revision: 1,
                            not_before: WALL,
                            expires: WALL + 60,
                            relay: true,
                            data: true,
                            revoked: false,
                        },
                        &root,
                    )
                    .unwrap(),
                    WALL,
                    0,
                )
                .unwrap();
            let mut policy = PolicyState::new(NET).unwrap();
            let epoch = signed(
                &owner,
                Kind::Policy,
                1,
                Event {
                    key: Key::guest_epoch(),
                    effect: Effect::Allow,
                    parents: vec![],
                }
                .encode_body()
                .unwrap(),
            );
            policy.accept(epoch.clone(), &members, WALL, 0).unwrap();
            let id = guest_id(NET, &guest.public());
            let mut caps = Vec::new();
            for direction in [2, 3] {
                let resource_kind = direction - 1;
                let resource = if direction == 2 {
                    [2; 16]
                } else {
                    guest_service_id(NET, &id, &LOCAL)
                };
                let head = signed(
                    &owner,
                    Kind::Policy,
                    u64::from(direction),
                    Event {
                        key: Key {
                            resource_kind,
                            resource,
                            subject_kind: if direction == 2 { 2 } else { 1 },
                            subject: if direction == 2 { id } else { owner.id() },
                            action: 1,
                            direction,
                        },
                        effect: Effect::Allow,
                        parents: vec![],
                    }
                    .encode_body()
                    .unwrap(),
                );
                policy.accept(head.clone(), &members, WALL, 0).unwrap();
                caps.push(Capability {
                    resource_kind,
                    resource,
                    member: owner.id(),
                    port: 443,
                    action: 1,
                    direction,
                    policy_head: head.id().unwrap(),
                });
            }
            let record = signed(
                &owner,
                Kind::GuestGrant,
                4,
                Grant {
                    guest_public: guest.public(),
                    guest_id: id,
                    nonce: [3; 16],
                    guest_epoch: epoch.id().unwrap(),
                    connection_limit: 4,
                    rate: 1000,
                    byte_budget: 10000,
                    capabilities: caps,
                }
                .encode_body(NET)
                .unwrap(),
            );
            let grant = record.id().unwrap();
            let mut state = GuestState::new(NET).unwrap();
            state.accept(record, &members, WALL, 0).unwrap();
            let consent = signed(
                &guest,
                Kind::GuestConsent,
                1,
                Consent {
                    grant,
                    local_service: LOCAL,
                    member: owner.id(),
                    port: 443,
                    revision: 1,
                    mapping_nonce: [7; 16],
                }
                .encode_body()
                .unwrap(),
            );
            state.accept(consent, &members, WALL, 0).unwrap();
            Self {
                members,
                policy,
                state,
                grant,
            }
        }
        fn context(&mut self, index: usize, now: u64) -> VerifiedGuestContext {
            GuestVerifier::new(&mut self.state, &self.members, &mut self.policy)
                .authorize(self.grant, index, Some(LOCAL), WALL, now)
                .unwrap()
        }
    }
    fn packet(
        m: Mapping,
        v6: bool,
        sender: Endpoint,
        sport: u16,
        dport: u16,
        flags: u8,
    ) -> Vec<u8> {
        let (source, destination) = m.pair(v6, sender);
        let offset = if v6 { 40 } else { 20 };
        let mut p = vec![0; offset + 20];
        match (source, destination) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                p[0] = 0x45;
                p[2..4].copy_from_slice(&40u16.to_be_bytes());
                p[9] = 6;
                p[12..16].copy_from_slice(&s.octets());
                p[16..20].copy_from_slice(&d.octets());
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                p[0] = 0x60;
                p[4..6].copy_from_slice(&20u16.to_be_bytes());
                p[6] = 6;
                p[8..24].copy_from_slice(&s.octets());
                p[24..40].copy_from_slice(&d.octets());
            }
            _ => unreachable!(),
        }
        p[offset..offset + 2].copy_from_slice(&sport.to_be_bytes());
        p[offset + 2..offset + 4].copy_from_slice(&dport.to_be_bytes());
        p[offset + 12] = 0x50;
        p[offset + 13] = flags;
        p
    }
    fn segment(mut p: Vec<u8>, seq: u32, ack: u32, payload: usize) -> Vec<u8> {
        let offset = if p[0] >> 4 == 6 { 40 } else { 20 };
        p[offset + 4..offset + 8].copy_from_slice(&seq.to_be_bytes());
        p[offset + 8..offset + 12].copy_from_slice(&ack.to_be_bytes());
        p.resize(p.len() + payload, 1);
        let length = p.len();
        if offset == 40 {
            p[4..6].copy_from_slice(&((length - 40) as u16).to_be_bytes());
        } else {
            p[2..4].copy_from_slice(&(length as u16).to_be_bytes());
        }
        p
    }
    #[test]
    fn deterministic_mapping_matches_domain_and_low_bits() {
        let mut lab = Lab::new();
        let ctx = lab.context(0, 0);
        let m = Mapping::new(&ctx).unwrap();
        assert_eq!(m, Mapping::new(&lab.context(0, 1)).unwrap());
        let mut input = b"mesh-guest-leaf-v1\0".to_vec();
        input.extend(NET);
        input.extend(ctx.grant_id());
        input.push(0);
        input.extend(ctx.guest_id());
        input.extend(ctx.member_id());
        let digest = blake3::hash(&input);
        let h = digest.as_bytes();
        assert_eq!(
            m.guest4().octets(),
            [10, 240 | (h[29] & 15), h[30], h[31] & 254]
        );
        assert_eq!(u32::from(m.member4()), u32::from(m.guest4()) | 1);
        assert_eq!(&m.guest6().octets()[..8], &[0xfd, 0x42, 0, 7, 0, 0, 0, 0]);
        assert_eq!(&m.guest6().octets()[8..15], &h[24..31]);
        assert_eq!(m.guest6().octets()[15], h[31] & 254);
        assert_eq!(u128::from(m.member6()), u128::from(m.guest6()) | 1);
        assert_eq!((m.target_port(), m.direction()), (443, 2));
        assert_ne!(m, Mapping::new(&lab.context(1, 0)).unwrap());
    }
    #[test]
    fn both_directions_families_reply_and_retransmitted_syn() {
        let mut lab = Lab::new();
        for index in 0..2 {
            let ctx = lab.context(index, 0);
            let m = Mapping::new(&ctx).unwrap();
            let (initiator, responder) = if index == 0 {
                (Endpoint::Guest, Endpoint::Member)
            } else {
                (Endpoint::Member, Endpoint::Guest)
            };
            for v6 in [false, true] {
                let mut guard = Guard::new(&ctx).unwrap();
                let syn = packet(m, v6, initiator, 1234, 443, 2);
                let reply = packet(m, v6, responder, 443, 1234, 0x12);
                assert!(guard.check(&reply, responder, &ctx, WALL, 0).is_err());
                let reverse_syn = packet(m, v6, responder, 1234, 443, 2);
                assert!(guard.check(&reverse_syn, responder, &ctx, WALL, 0).is_err());
                assert!(guard.check(&syn, responder, &ctx, WALL, 0).is_err());
                for flags in [0, 0x10, 0x12, 3, 6] {
                    let p = packet(m, v6, initiator, 1234, 443, flags);
                    assert!(guard.check(&p, initiator, &ctx, WALL, 0).is_err());
                }
                assert_eq!(guard.active(), 0);
                assert!(guard.check(&syn, initiator, &ctx, WALL, 0).unwrap());
                assert!(!guard.check(&syn, initiator, &ctx, WALL, 1).unwrap());
                assert!(!guard.check(&reply, responder, &ctx, WALL, 2).unwrap());
                let ack = packet(m, v6, initiator, 1234, 443, 0x10);
                assert!(!guard.check(&ack, initiator, &ctx, WALL, 3).unwrap());
                let injected = packet(m, v6, responder, 443, 1235, 0x10);
                assert!(guard.check(&injected, responder, &ctx, WALL, 3).is_err());
                assert_eq!(guard.active(), 1);
            }
        }
    }
    #[test]
    fn malformed_headers_addresses_and_ports_never_allocate() {
        let mut lab = Lab::new();
        let ctx = lab.context(0, 0);
        let m = Mapping::new(&ctx).unwrap();
        let mut guard = Guard::new(&ctx).unwrap();
        for v6 in [false, true] {
            let good = packet(m, v6, Endpoint::Guest, 1234, 443, 2);
            for n in 0..good.len() {
                assert!(
                    guard
                        .check(&good[..n], Endpoint::Guest, &ctx, WALL, 0)
                        .is_err()
                );
            }
            let offset = if v6 { 40 } else { 20 };
            let mut mutations = vec![(offset + 12, 0x40), (offset + 12, 0xf0)];
            if v6 {
                mutations.extend([(6, 0), (6, 17), (6, 44), (5, 19), (8, 0), (24, 0)]);
            } else {
                mutations.extend([
                    (0, 0x46),
                    (6, 0x80),
                    (6, 0x20),
                    (7, 1),
                    (9, 17),
                    (3, 39),
                    (12, 11),
                    (16, 11),
                ]);
            }
            for (index, value) in mutations {
                let mut bad = good.clone();
                bad[index] = value;
                assert!(guard.check(&bad, Endpoint::Guest, &ctx, WALL, 0).is_err());
                assert_eq!(guard.active(), 0);
            }
            for (sport, dport) in [(0, 443), (1234, 0), (1234, 444)] {
                let bad = packet(m, v6, Endpoint::Guest, sport, dport, 2);
                assert!(guard.check(&bad, Endpoint::Guest, &ctx, WALL, 0).is_err());
            }
            let mut trailing = good.clone();
            trailing.push(0);
            assert!(
                guard
                    .check(&trailing, Endpoint::Guest, &ctx, WALL, 0)
                    .is_err()
            );
        }
        let mut df = packet(m, false, Endpoint::Guest, 1234, 443, 2);
        df[6] = 0x40;
        assert!(guard.check(&df, Endpoint::Guest, &ctx, WALL, 0).unwrap());
        assert_eq!(guard.active(), 1);
    }
    #[test]
    fn families_are_distinct_and_valid_traffic_refreshes_idle() {
        let mut lab = Lab::new();
        let ctx = lab.context(0, 0);
        let m = Mapping::new(&ctx).unwrap();
        let mut guard = Guard::new(&ctx).unwrap();
        for v6 in [false, true] {
            let syn = packet(m, v6, Endpoint::Guest, 1234, 443, 2);
            assert!(guard.check(&syn, Endpoint::Guest, &ctx, WALL, 0).unwrap());
        }
        assert_eq!(guard.active(), 2);
        let fresh = lab.context(0, 29_999);
        let ack = packet(m, true, Endpoint::Member, 443, 1234, 0x10);
        assert!(
            !guard
                .check(&ack, Endpoint::Member, &fresh, WALL, 29_999)
                .unwrap()
        );
        guard.expire(30_000);
        assert_eq!(guard.active(), 1);
        guard.expire(59_998);
        assert_eq!(guard.active(), 1);
        guard.expire(59_999);
        assert_eq!(guard.active(), 0);
    }
    #[test]
    fn quota_fin_rst_idle_expiry_and_binding() {
        let mut lab = Lab::new();
        let ctx = lab.context(0, 0);
        assert_eq!(ctx.connection_share(), 2);
        let m = Mapping::new(&ctx).unwrap();
        let mut guard = Guard::new(&ctx).unwrap();
        let syn = |port| packet(m, false, Endpoint::Guest, port, 443, 2);
        for port in [1234, 1235] {
            assert!(
                guard
                    .check(&syn(port), Endpoint::Guest, &ctx, WALL, 0)
                    .unwrap()
            );
        }
        assert!(
            guard
                .check(&syn(1236), Endpoint::Guest, &ctx, WALL, 1)
                .is_err()
        );
        assert_eq!(guard.active(), 2);
        let fin = packet(m, false, Endpoint::Guest, 1234, 443, 0x11);
        guard.check(&fin, Endpoint::Guest, &ctx, WALL, 1).unwrap();
        guard.check(&fin, Endpoint::Guest, &ctx, WALL, 2).unwrap();
        assert_eq!(guard.active(), 2);
        let fin = segment(packet(m, false, Endpoint::Member, 443, 1234, 0x11), 0, 1, 0);
        guard.check(&fin, Endpoint::Member, &ctx, WALL, 3).unwrap();
        assert_eq!(guard.active(), 2);
        assert!(
            guard
                .check(&syn(1236), Endpoint::Guest, &ctx, WALL, 3)
                .is_err()
        );
        let ack = segment(packet(m, false, Endpoint::Guest, 1234, 443, 0x10), 1, 1, 0);
        guard.check(&ack, Endpoint::Guest, &ctx, WALL, 3).unwrap();
        assert_eq!(guard.active(), 1);
        let rst = packet(m, false, Endpoint::Member, 443, 1235, 4);
        guard.check(&rst, Endpoint::Member, &ctx, WALL, 4).unwrap();
        assert_eq!(guard.active(), 0);
        assert!(guard.check(&rst, Endpoint::Member, &ctx, WALL, 4).is_err());
        guard
            .check(&syn(1234), Endpoint::Guest, &ctx, WALL, 5)
            .unwrap();
        let crosscap = lab.context(1, 5);
        assert!(
            guard
                .check(&syn(1234), Endpoint::Guest, &crosscap, WALL, 5)
                .is_err()
        );
        let foreign = Lab::new().context(0, 5);
        assert!(
            guard
                .check(&syn(1234), Endpoint::Guest, &foreign, WALL, 5)
                .is_err()
        );
        assert!(
            guard
                .check(&syn(1234), Endpoint::Guest, &ctx, WALL, 500)
                .is_err()
        );
        assert!(
            guard
                .check(&syn(1234), Endpoint::Guest, &ctx, WALL + 60, 6)
                .is_err()
        );
        let future = lab.context(0, 100);
        assert!(
            guard
                .check(&syn(1234), Endpoint::Guest, &future, WALL, 99)
                .is_err()
        );
        assert_eq!(guard.active(), 1);
        let fresh = lab.context(0, 30_005);
        let invalid = packet(m, false, Endpoint::Guest, 1234, 444, 2);
        assert!(
            guard
                .check(&invalid, Endpoint::Guest, &fresh, WALL, 30_005)
                .is_err()
        );
        assert_eq!(
            guard.active(),
            1,
            "invalid frames must not even expire state"
        );
        let ack = packet(m, false, Endpoint::Member, 443, 1234, 0x10);
        assert!(
            guard
                .check(&ack, Endpoint::Member, &fresh, WALL, 30_005)
                .is_err()
        );
        assert!(
            guard
                .check(&syn(1234), Endpoint::Guest, &fresh, WALL, 30_005)
                .unwrap()
        );
        guard.expire(60_004);
        assert_eq!(guard.active(), 1);
        guard.expire(60_005);
        assert_eq!(guard.active(), 0);
    }
    #[test]
    fn final_ack_after_both_fins_is_not_a_new_connection_or_a_new_permission() {
        for v6 in [false, true] {
            let mut lab = Lab::new();
            let ctx = lab.context(0, 0);
            let mapping = Mapping::new(&ctx).unwrap();
            let mut guard = Guard::new(&ctx).unwrap();
            let syn = packet(mapping, v6, Endpoint::Guest, 1234, 443, 2);
            guard.check(&syn, Endpoint::Guest, &ctx, WALL, 0).unwrap();
            guard
                .check(
                    &packet(mapping, v6, Endpoint::Guest, 1234, 443, 0x11),
                    Endpoint::Guest,
                    &ctx,
                    WALL,
                    1,
                )
                .unwrap();
            guard
                .check(
                    &segment(
                        packet(mapping, v6, Endpoint::Member, 443, 1234, 0x11),
                        0,
                        1,
                        0,
                    ),
                    Endpoint::Member,
                    &ctx,
                    WALL,
                    2,
                )
                .unwrap();
            assert_eq!(guard.active(), 1);
            let ack = segment(
                packet(mapping, v6, Endpoint::Guest, 1234, 443, 0x10),
                1,
                1,
                0,
            );
            assert!(!guard.check(&ack, Endpoint::Guest, &ctx, WALL, 3).unwrap());
            assert_eq!(guard.active(), 0);
            assert!(
                !guard
                    .check(
                        &packet(mapping, v6, Endpoint::Member, 443, 1234, 0x11),
                        Endpoint::Member,
                        &ctx,
                        WALL,
                        4
                    )
                    .unwrap()
            );
            let mut data = ack.clone();
            data.push(1);
            if v6 {
                data[4..6].copy_from_slice(&21u16.to_be_bytes());
            } else {
                data[2..4].copy_from_slice(&41u16.to_be_bytes());
            }
            assert!(guard.check(&data, Endpoint::Guest, &ctx, WALL, 5).is_err());
            assert!(
                guard
                    .check(
                        &packet(mapping, v6, Endpoint::Member, 443, 1234, 2),
                        Endpoint::Member,
                        &ctx,
                        WALL,
                        5
                    )
                    .is_err()
            );
            assert_eq!(guard.active(), 0);
            guard.expire(30003);
            let fresh = lab.context(0, 30003);
            assert!(matches!(
                guard.check(&ack, Endpoint::Guest, &fresh, WALL, 30003),
                Err(Error::Guest(crate::GuestError::Decode(
                    crate::DecodeError::InvalidValue {
                        field: "tcp flags",
                        reason: "a new flow requires SYN"
                    }
                )))
            ));
        }
    }
    #[test]
    fn terminal_data_retransmission_bounds_ack_quota_and_reset() {
        let mut lab = Lab::new();
        for index in 0..2 {
            let ctx = lab.context(index, 0);
            let m = Mapping::new(&ctx).unwrap();
            for v6 in [false, true] {
                for (guest_seq, member_seq) in [(100u32, 500u32), (u32::MAX, u32::MAX - 10)] {
                    let mut guard = Guard::new(&ctx).unwrap();
                    let guest = |flags, seq, ack, len| {
                        segment(
                            packet(
                                m,
                                v6,
                                Endpoint::Guest,
                                if index == 0 { 1234 } else { 443 },
                                if index == 0 { 443 } else { 1234 },
                                flags,
                            ),
                            seq,
                            ack,
                            len,
                        )
                    };
                    let member = |flags, seq, ack, len| {
                        segment(
                            packet(
                                m,
                                v6,
                                Endpoint::Member,
                                if index == 0 { 443 } else { 1234 },
                                if index == 0 { 1234 } else { 443 },
                                flags,
                            ),
                            seq,
                            ack,
                            len,
                        )
                    };
                    let initiator = if index == 0 {
                        Endpoint::Guest
                    } else {
                        Endpoint::Member
                    };
                    let syn = if index == 0 {
                        guest(2, 99, 0, 0)
                    } else {
                        member(2, 499, 0, 0)
                    };
                    assert!(guard.check(&syn, initiator, &ctx, WALL, 0).unwrap());
                    let guest_end = guest_seq.wrapping_add(1);
                    let member_end = member_seq.wrapping_add(21);
                    // A future ACK must not acknowledge a FIN not yet observed.
                    guard
                        .check(
                            &guest(0x11, guest_seq, member_end, 0),
                            Endpoint::Guest,
                            &ctx,
                            WALL,
                            1,
                        )
                        .unwrap();
                    guard
                        .check(
                            &member(0x10, member_seq, guest_end, 0),
                            Endpoint::Member,
                            &ctx,
                            WALL,
                            2,
                        )
                        .unwrap();
                    let terminal = member(0x11, member_seq, guest_end, 20);
                    guard
                        .check(&terminal, Endpoint::Member, &ctx, WALL, 3)
                        .unwrap();
                    assert_eq!(guard.active(), 1, "both FINs alone do not release quota");
                    assert!(!guard.flows.iter().flatten().next().unwrap().ack_member);
                    // Omit the final ACK to model its loss before this guard.
                    assert!(
                        !guard
                            .check(&terminal, Endpoint::Member, &ctx, WALL, 4)
                            .unwrap()
                    );
                    assert_eq!(guard.active(), 1);
                    for (seq, len, flags) in [
                        (member_seq.wrapping_add(15), 5, 0x11), // resegmented FIN tail
                        (member_seq.wrapping_sub(5), 10, 0x10), // old missing data
                    ] {
                        assert!(
                            !guard
                                .check(
                                    &member(flags, seq, guest_end, len),
                                    Endpoint::Member,
                                    &ctx,
                                    WALL,
                                    5
                                )
                                .unwrap()
                        );
                    }
                    let before = guard.flows;
                    for bad in [
                        member(0x11, member_seq, guest_end, 19),
                        member(0x10, member_seq.wrapping_add(20), guest_end, 1),
                        member(0x01, member_seq, guest_end, 20),
                        member(0x12, member_seq, guest_end, 0),
                    ] {
                        assert!(guard.check(&bad, Endpoint::Member, &ctx, WALL, 6).is_err());
                        assert_eq!(guard.flows, before);
                    }
                    let ack = guest(0x10, guest_end, member_end, 0);
                    assert!(!guard.check(&ack, Endpoint::Guest, &ctx, WALL, 6).unwrap());
                    assert_eq!(guard.active(), 0);
                    let closed = guard.flows;
                    assert!(
                        !guard
                            .check(&terminal, Endpoint::Member, &ctx, WALL, 7)
                            .unwrap()
                    );
                    assert_eq!(guard.flows, closed, "history deadline is never refreshed");
                    let unknown = packet(m, v6, initiator, 1235, 443, 0x10);
                    assert!(guard.check(&unknown, initiator, &ctx, WALL, 8).is_err());
                    let reverse = if index == 0 {
                        member(2, 0, 0, 0)
                    } else {
                        guest(2, 0, 0, 0)
                    };
                    let responder = if index == 0 {
                        Endpoint::Member
                    } else {
                        Endpoint::Guest
                    };
                    assert!(guard.check(&reverse, responder, &ctx, WALL, 8).is_err());
                    assert_eq!(guard.flows, closed);
                    let mut reopened = guard.clone();
                    assert!(reopened.check(&syn, initiator, &ctx, WALL, 9).unwrap());
                    let flow = reopened.flows.iter().flatten().next().unwrap();
                    assert_eq!((flow.fin_guest, flow.fin_member), (None, None));
                    assert!(!flow.ack_guest && !flow.ack_member);
                    assert_eq!(reopened.active(), 1);
                    let fresh = lab.context(index, 30_005);
                    assert!(
                        !guard
                            .check(&terminal, Endpoint::Member, &fresh, WALL, 30_005)
                            .unwrap()
                    );
                    assert_eq!(guard.flows, closed);
                    guard.expire(30_006);
                    assert!(guard.flows.iter().all(Option::is_none));
                    let expired = guard.flows;
                    assert!(
                        guard
                            .check(&terminal, Endpoint::Member, &fresh, WALL, 30_006)
                            .is_err()
                    );
                    assert_eq!(guard.flows, expired);
                }
            }
        }
    }
    #[test]
    fn closing_history_is_bounded_and_never_evicts_active_connections() {
        let mut lab = Lab::new();
        let ctx = lab.context(0, 0);
        let m = Mapping::new(&ctx).unwrap();
        let mut guard = Guard::new(&ctx).unwrap();
        for i in 0..20u16 {
            let port = 1000 + i;
            let at = u64::from(i) * 4;
            let v6 = i % 2 != 0;
            assert!(
                guard
                    .check(
                        &packet(m, v6, Endpoint::Guest, port, 443, 2),
                        Endpoint::Guest,
                        &ctx,
                        WALL,
                        at
                    )
                    .unwrap()
            );
            guard
                .check(
                    &packet(m, v6, Endpoint::Guest, port, 443, 0x11),
                    Endpoint::Guest,
                    &ctx,
                    WALL,
                    at + 1,
                )
                .unwrap();
            guard
                .check(
                    &segment(packet(m, v6, Endpoint::Member, 443, port, 0x11), 0, 1, 0),
                    Endpoint::Member,
                    &ctx,
                    WALL,
                    at + 2,
                )
                .unwrap();
            assert_eq!(guard.active(), 1);
            guard
                .check(
                    &segment(packet(m, v6, Endpoint::Guest, port, 443, 0x10), 1, 1, 0),
                    Endpoint::Guest,
                    &ctx,
                    WALL,
                    at + 3,
                )
                .unwrap();
            assert_eq!(guard.active(), 0);
        }
        assert_eq!(guard.flows.iter().flatten().count(), MAX_FLOWS);
        for port in [2000, 2001] {
            guard
                .check(
                    &packet(m, false, Endpoint::Guest, port, 443, 2),
                    Endpoint::Guest,
                    &ctx,
                    WALL,
                    81,
                )
                .unwrap();
        }
        assert_eq!(guard.active(), 2);
        assert!(
            guard
                .check(
                    &packet(m, false, Endpoint::Guest, 2002, 443, 2),
                    Endpoint::Guest,
                    &ctx,
                    WALL,
                    82
                )
                .is_err()
        );
        let ack = packet(m, false, Endpoint::Member, 443, 2000, 0x10);
        assert!(!guard.check(&ack, Endpoint::Member, &ctx, WALL, 83).unwrap());
        let closing = packet(m, true, Endpoint::Guest, 1019, 443, 0x10);
        assert!(
            !guard
                .check(&closing, Endpoint::Guest, &ctx, WALL, 84)
                .unwrap()
        );
        assert_eq!(guard.flows.iter().flatten().count(), MAX_FLOWS);
        assert_eq!(guard.active(), 2);
    }
    #[test]
    fn bound_guest_addresses_change_only_guest_ips_and_retire_old_tuples() {
        let mut lab = Lab::new();
        let mut ctx = lab.context(0, 0);
        let alias = Mapping::new(&ctx).unwrap();
        ctx.set_remote_guest_addresses("10.7.0.7".parse().unwrap(), "fd00:7::7".parse().unwrap())
            .unwrap();
        let bound = Mapping::new(&ctx).unwrap();
        assert_eq!(bound.guest4().to_string(), "10.7.0.7");
        assert_eq!(bound.guest6().to_string(), "fd00:7::7");
        assert_eq!(
            (bound.member4(), bound.member6()),
            (alias.member4(), alias.member6())
        );
        assert_eq!((bound.target_port(), bound.direction()), (443, 2));
        // A Guest address that would shadow this cap's own Member alias is refused.
        for (v4, v6) in [
            (alias.member4(), bound.guest6()),
            (bound.guest4(), alias.member6()),
        ] {
            let mut clash = lab.context(0, 0);
            assert!(
                clash.set_remote_guest_addresses(v4, v6).is_err() || Mapping::new(&clash).is_err()
            );
        }
        let mut guard = Guard::new(&ctx).unwrap();
        assert!(
            guard
                .check(
                    &packet(bound, false, Endpoint::Guest, 1234, 443, 2),
                    Endpoint::Guest,
                    &ctx,
                    WALL,
                    0
                )
                .unwrap()
        );
        assert_eq!(guard.active(), 1);
        ctx.set_remote_guest_addresses("10.7.0.8".parse().unwrap(), "fd00:7::8".parse().unwrap())
            .unwrap();
        let next = Mapping::new(&ctx).unwrap();
        // The old tuple is withdrawn, not silently kept for an address already released.
        assert!(
            guard
                .check(
                    &packet(bound, false, Endpoint::Guest, 1234, 443, 2),
                    Endpoint::Guest,
                    &ctx,
                    WALL,
                    1
                )
                .is_err()
        );
        assert_eq!(guard.active(), 0);
        assert!(
            guard
                .check(
                    &packet(next, false, Endpoint::Guest, 1234, 443, 2),
                    Endpoint::Guest,
                    &ctx,
                    WALL,
                    2
                )
                .unwrap()
        );
        assert_eq!(guard.active(), 1);
    }
}
