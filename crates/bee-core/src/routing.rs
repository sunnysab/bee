//! Pure subnet and exit routing for one local receiver's view of the mesh.
//!
//! Callers must authenticate advertisements, verify the advertiser is authorized to claim
//! the group and prefix, and enforce freshness and input limits across snapshots. Neither
//! decoding nor reachability grants authority.
//! This module makes no OS routing changes and does not perform masquerading.

use crate::{
    DecodeError, Error, ManagementStateError, NetworkId, NodeId, Result, RpcFailure,
    identity::{Identity, node_id},
    prefix::{Prefix, address_bits},
};
mod state;
pub use state::{
    Config, FloorRow, MAX_FLOORS, Observation, PrefixGrant, Published, RouteKey, Routes,
    RoutingNextHop, RoutingPlan, network_or_broadcast,
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// An IPv4 or IPv6 network address with every host bit clear. Ordered by address, then length.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CidrPrefix(Prefix);

impl CidrPrefix {
    pub fn new(addr: IpAddr, len: u8) -> Result<Self> {
        Prefix::new(addr, len)
            .map(Self)
            .ok_or(Error::Decode(DecodeError::InvalidValue {
                field: "route prefix",
                reason: "noncanonical address or prefix length",
            }))
    }

    pub fn addr(&self) -> IpAddr {
        self.0.addr()
    }

    pub fn prefix_len(&self) -> u8 {
        self.0.prefix_len()
    }

    pub fn is_default(&self) -> bool {
        self.0.is_default()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.0.contains(ip)
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        self.0.overlaps(&other.0)
    }

    /// `self` is the same family as `other` and any address of `other` also belongs to `self`.
    /// An authority that publishes a covering prefix may delegate a more specific one.
    pub fn covers(&self, other: &Self) -> bool {
        self.0.covers(&other.0)
    }

    /// Whether a route for this prefix may steer unicast traffic. The default route is the one
    /// shape allowed to cover everything; every other prefix must stay clear of loopback,
    /// link-local, multicast, broadcast and the unspecified address.
    pub fn routable(&self) -> bool {
        if self.is_default() {
            return true;
        }
        const FORBIDDEN_V4: [Prefix; 4] = [
            Prefix::covering(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8),
            Prefix::covering(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)), 8),
            Prefix::covering(IpAddr::V4(Ipv4Addr::new(169, 254, 0, 0)), 16),
            Prefix::covering(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 0)), 3),
        ];
        const FORBIDDEN_V6: [Prefix; 3] = [
            Prefix::covering(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 128),
            Prefix::covering(IpAddr::V6(Ipv6Addr::LOCALHOST), 128),
            Prefix::covering(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 10),
        ];
        let forbidden: &[Prefix] = match self.addr() {
            IpAddr::V4(_) => &FORBIDDEN_V4,
            IpAddr::V6(address) if address.octets()[0] == 0xff => return false,
            IpAddr::V6(_) => &FORBIDDEN_V6,
        };
        // A prefix may be inside a forbidden range or cover it entirely.
        !forbidden.iter().any(|range| self.0.overlaps(range))
    }
}

impl std::fmt::Display for CidrPrefix {
    /// Canonical `address/length`, the one spelling every `ip route` argv is compared against.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, formatter)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdvertiseMode {
    Failover,
    Exclusive,
}

const MAX_GROUP_BYTES: usize = 32;

/// Case-sensitive ASCII identifier, 1 through 32 bytes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvertiseGroup(String);

impl AdvertiseGroup {
    pub fn new(name: &str) -> Result<Self> {
        if !(1..=MAX_GROUP_BYTES).contains(&name.len())
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "route group",
                reason: "expected 1 to 32 ASCII letters, digits, dots, underscores, or hyphens",
            }));
        }
        Ok(Self(name.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteAdvertisement {
    pub prefix: CidrPrefix,
    pub advertiser: NodeId,
    pub group: AdvertiseGroup,
    pub mode: AdvertiseMode,
    pub metric: u16,
    pub masquerade: bool,
    pub sequence: u64,
    pub expires_at_ms: u64,
}

const ADV_MAGIC: &[u8; 4] = b"ROUT";
const ADV_HEADER_BYTES: usize = 58;
/// Maximum size of one canonical advertisement (IPv6 with a full-length group name).
pub const MAX_ADV_BYTES: usize = ADV_HEADER_BYTES + 16 + MAX_GROUP_BYTES;

impl RouteAdvertisement {
    /// Canonical `ROUT` layout: magic, family (4/6), prefix length, flags (exclusive in
    /// bit 0, masquerade in bit 1), group length, metric (u16), sequence and expiration
    /// (u64 each), advertiser (32 bytes), address (4/16 bytes), then the ASCII group.
    /// Integers use big-endian order. Authentication belongs to the enclosing protocol.
    pub fn encode(&self) -> Vec<u8> {
        let group = self.group.as_str().as_bytes();
        let addr = self.prefix.addr();
        let mut out = Vec::with_capacity(
            ADV_HEADER_BYTES + usize::from(address_bits(addr) / 8) + group.len(),
        );
        out.extend(ADV_MAGIC);
        out.push(if addr.is_ipv4() { 4 } else { 6 });
        out.push(self.prefix.prefix_len());
        out.push(
            u8::from(self.mode == AdvertiseMode::Exclusive) | (u8::from(self.masquerade) << 1),
        );
        out.push(group.len() as u8);
        out.extend(self.metric.to_be_bytes());
        out.extend(self.sequence.to_be_bytes());
        out.extend(self.expires_at_ms.to_be_bytes());
        out.extend(self.advertiser);
        match addr {
            IpAddr::V4(ip) => out.extend(ip.octets()),
            IpAddr::V6(ip) => out.extend(ip.octets()),
        }
        out.extend(group);
        out
    }

    /// Rejects noncanonical fields, unknown flags, and truncated or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if !(ADV_HEADER_BYTES..=MAX_ADV_BYTES).contains(&bytes.len()) {
            return Err(DecodeError::OutOfRange {
                field: "route advertisement length",
                actual: bytes.len() as u64,
            }
            .into());
        }
        if &bytes[..4] != ADV_MAGIC {
            return Err(DecodeError::InvalidMagic {
                field: "route advertisement",
            }
            .into());
        }
        let addr_bytes = match bytes[4] {
            4 => 4,
            6 => 16,
            _ => {
                return Err(Error::Decode(DecodeError::OutOfRange {
                    field: "route address family",
                    actual: u64::from(bytes[4]),
                }));
            }
        };
        let flags = bytes[6];
        if flags & !0b11 != 0 {
            return Err(Error::Decode(DecodeError::UnknownBits {
                field: "route advertisement flags",
            }));
        }
        let group_len = usize::from(bytes[7]);
        let group_offset = ADV_HEADER_BYTES + addr_bytes;
        if !(1..=MAX_GROUP_BYTES).contains(&group_len) {
            return Err(DecodeError::OutOfRange {
                field: "route group length",
                actual: group_len as u64,
            }
            .into());
        }
        if bytes.len() != group_offset + group_len {
            return Err(DecodeError::length(
                "route advertisement",
                group_offset + group_len,
                bytes.len(),
            )
            .into());
        }
        let addr = &bytes[ADV_HEADER_BYTES..group_offset];
        let addr = if addr_bytes == 4 {
            Ipv4Addr::from(<[u8; 4]>::try_from(addr).expect("checked IPv4 size")).into()
        } else {
            Ipv6Addr::from(<[u8; 16]>::try_from(addr).expect("checked IPv6 size")).into()
        };
        let group = std::str::from_utf8(&bytes[group_offset..]).map_err(|_| {
            Error::Decode(DecodeError::InvalidValue {
                field: "route group",
                reason: "expected 1 to 32 ASCII letters, digits, dots, underscores, or hyphens",
            })
        })?;
        Ok(Self {
            prefix: CidrPrefix::new(addr, bytes[5])?,
            advertiser: bytes[26..58].try_into().expect("fixed advertiser field"),
            group: AdvertiseGroup::new(group)?,
            mode: if flags & 1 == 0 {
                AdvertiseMode::Failover
            } else {
                AdvertiseMode::Exclusive
            },
            metric: u16::from_be_bytes(bytes[8..10].try_into().expect("fixed metric field")),
            masquerade: flags & 2 != 0,
            sequence: u64::from_be_bytes(bytes[10..18].try_into().expect("fixed sequence field")),
            expires_at_ms: u64::from_be_bytes(
                bytes[18..26].try_into().expect("fixed expiration field"),
            ),
        })
    }
}

/// Wire magic of one signed route record.
pub const ROUTE_RECORD_MAGIC: [u8; 4] = *b"RTAD";
const ROUTE_RECORD_VERSION: u8 = 1;
const ROUTE_RECORD_DOMAIN: &[u8] = b"bee-route-advertisement-v1\0";
const ROUTE_RECORD_HEADER: usize = 4 + 1 + 6 + 32 + 16 + 8 + 8 + 1 + 2;
/// Maximum encoded length of one signed record (IPv6 prefix and a full-length group).
pub const MAX_ROUTE_RECORD_BYTES: usize = ROUTE_RECORD_HEADER + MAX_ADV_BYTES + 64;
/// Longest validity window a record may declare, in UNIX seconds.
pub const MAX_ADVERTISEMENT_TTL_SECS: u64 = 600;
/// Tolerated clock lead of a publisher, in UNIX seconds.
pub const ADVERTISEMENT_CLOCK_SKEW_SECS: u64 = 60;

/// One advertisement signed by its original advertiser, not by the forwarding neighbour.
///
/// The enclosing CONTROL frame only proves the direct neighbour that delivered the record;
/// the envelope here proves who advertised it, which network it belongs to and that the
/// receiver may treat it as a fresh version of one prefix. A withdrawal carries the same
/// signed fields with `withdraw` set and a strictly higher sequence; receivers keep the
/// sequence floor even after the record expires so an older version can never come back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteRecord {
    pub network: NetworkId,
    pub publisher: [u8; 32],
    pub boot: [u8; 16],
    pub issued: u64,
    pub expires: u64,
    pub withdraw: bool,
    pub advertisement: RouteAdvertisement,
    signature: [u8; 64],
}

impl RouteRecord {
    pub fn sign(
        advertisement: RouteAdvertisement,
        identity: &Identity,
        network: NetworkId,
        boot: [u8; 16],
        issued: u64,
        expires: u64,
    ) -> Result<Self> {
        Self::sign_with(
            advertisement,
            identity,
            network,
            boot,
            issued,
            expires,
            false,
        )
    }

    pub fn withdraw(
        advertisement: RouteAdvertisement,
        identity: &Identity,
        network: NetworkId,
        boot: [u8; 16],
        issued: u64,
        expires: u64,
    ) -> Result<Self> {
        Self::sign_with(
            advertisement,
            identity,
            network,
            boot,
            issued,
            expires,
            true,
        )
    }

    fn sign_with(
        advertisement: RouteAdvertisement,
        identity: &Identity,
        network: NetworkId,
        boot: [u8; 16],
        issued: u64,
        expires: u64,
        withdraw: bool,
    ) -> Result<Self> {
        let mut record = Self {
            network,
            publisher: identity.public(),
            boot,
            issued,
            expires,
            withdraw,
            advertisement,
            signature: [0; 64],
        };
        record.check_window()?;
        if node_id(&record.publisher) != record.advertisement.advertiser {
            return Err(Error::Rpc(RpcFailure::PermissionDenied));
        }
        let mut input = ROUTE_RECORD_DOMAIN.to_vec();
        input.extend(record.unsigned()?);
        record.signature = identity.sign(&input);
        Ok(record)
    }

    pub fn advertiser(&self) -> NodeId {
        node_id(&self.publisher)
    }

    fn check_window(&self) -> Result<()> {
        if self.expires <= self.issued {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "route validity window",
                reason: "expiry must follow issuance",
            }));
        }
        if self.expires - self.issued > MAX_ADVERTISEMENT_TTL_SECS {
            return Err(Error::Decode(DecodeError::OutOfRange {
                field: "route validity duration",
                actual: self.expires - self.issued,
            }));
        }
        Ok(())
    }

    fn unsigned(&self) -> Result<Vec<u8>> {
        let advertisement = self.advertisement.encode();
        let length = u16::try_from(advertisement.len()).map_err(|_| {
            Error::Decode(DecodeError::OutOfRange {
                field: "route advertisement length",
                actual: advertisement.len() as u64,
            })
        })?;
        let mut out = Vec::with_capacity(ROUTE_RECORD_HEADER + advertisement.len());
        out.extend(ROUTE_RECORD_MAGIC);
        out.push(ROUTE_RECORD_VERSION);
        out.extend(self.network);
        out.extend(self.publisher);
        out.extend(self.boot);
        out.extend(self.issued.to_be_bytes());
        out.extend(self.expires.to_be_bytes());
        out.push(u8::from(self.withdraw));
        out.extend(length.to_be_bytes());
        out.extend(advertisement);
        Ok(out)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = self.unsigned()?;
        out.extend(self.signature);
        Ok(out)
    }

    /// Rejects unknown flags, foreign magic/version, truncated fields and trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < ROUTE_RECORD_HEADER + 64 || bytes.len() > MAX_ROUTE_RECORD_BYTES {
            return Err(DecodeError::OutOfRange {
                field: "route record length",
                actual: bytes.len() as u64,
            }
            .into());
        }
        if bytes[..4] != ROUTE_RECORD_MAGIC {
            return Err(DecodeError::InvalidMagic {
                field: "route record",
            }
            .into());
        }
        if bytes[4] != ROUTE_RECORD_VERSION {
            return Err(DecodeError::UnsupportedVersion(bytes[4]).into());
        }
        let flags = bytes[75];
        if flags & !1 != 0 {
            return Err(Error::Decode(DecodeError::UnknownBits {
                field: "route record flags",
            }));
        }
        let advertisement_len = usize::from(u16::from_be_bytes([bytes[76], bytes[77]]));
        let signature_offset = ROUTE_RECORD_HEADER + advertisement_len;
        if advertisement_len == 0 {
            return Err(DecodeError::ZeroField {
                field: "route advertisement length",
            }
            .into());
        }
        if signature_offset + 64 != bytes.len() {
            return Err(
                DecodeError::length("route record", signature_offset + 64, bytes.len()).into(),
            );
        }
        Ok(Self {
            network: bytes[5..11].try_into().expect("fixed network field"),
            publisher: bytes[11..43].try_into().expect("fixed publisher field"),
            boot: bytes[43..59].try_into().expect("fixed boot field"),
            issued: u64::from_be_bytes(bytes[59..67].try_into().expect("fixed issued field")),
            expires: u64::from_be_bytes(bytes[67..75].try_into().expect("fixed expiry field")),
            withdraw: flags & 1 != 0,
            advertisement: RouteAdvertisement::decode(
                &bytes[ROUTE_RECORD_HEADER..signature_offset],
            )?,
            signature: bytes[signature_offset..]
                .try_into()
                .expect("checked signature width"),
        })
    }

    /// Signature, network, window and advertiser binding. Membership and prefix authority
    /// remain the caller's decision: a valid signature never grants either.
    pub fn verify_origin(&self, network: NetworkId, wall: u64) -> Result<()> {
        if self.network != network {
            return Err(Error::ManagementState(
                ManagementStateError::NetworkMismatch,
            ));
        }
        if self.advertisement.advertiser != node_id(&self.publisher) {
            return Err(Error::Rpc(RpcFailure::PermissionDenied));
        }
        self.check_window()?;
        if self.issued > wall.saturating_add(ADVERTISEMENT_CLOCK_SKEW_SECS) {
            return Err(Error::ManagementState(ManagementStateError::IssuedInFuture));
        }
        if self.expires <= wall {
            return Err(Error::ManagementState(ManagementStateError::Expired));
        }
        let mut input = ROUTE_RECORD_DOMAIN.to_vec();
        input.extend(self.unsigned()?);
        crate::identity::verify_signature(&self.publisher, &input, &self.signature)
    }
}

/// Whether these bytes claim to be a signed route record.
pub fn is_route_record(bytes: &[u8]) -> bool {
    bytes.starts_with(&ROUTE_RECORD_MAGIC)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerHealth {
    pub node: NodeId,
    pub reachable: bool,
    pub rtt_us: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AcceptPolicy {
    pub accept_subnets: bool,
    /// A nonempty set is a strict allowlist. An empty set adds no group restriction
    /// to the explicit `accept_subnets` opt-in; ambiguous overlaps still fail closed.
    pub accepted_groups: BTreeSet<AdvertiseGroup>,
    /// Denies these destinations and withholds any non-default advertisement that overlaps
    /// them. Include any connected LAN prefixes that must not be intercepted. An exit default
    /// can still serve other destinations in the same family.
    pub blocked_prefixes: Vec<CidrPrefix>,
    /// Independent opt-in for defaults specifically from this member.
    pub exit_node: Option<NodeId>,
    /// If an exit default would otherwise handle RFC1918/ULA, signal local bypass instead.
    /// Without this opt-in those destinations cannot use a default. A permitted member or
    /// explicit subnet route takes precedence in either case.
    pub exit_allow_lan: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteStatus {
    Active,
    ConflictSuppressed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubnetRoute {
    pub advertisement: RouteAdvertisement,
    pub status: RouteStatus,
    /// Other healthy peers in rank order, best first, for a failover group.
    pub standbys: Vec<NodeId>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteConflict {
    /// The intersection of the conflicting prefixes (the narrower of the two).
    pub prefix: CidrPrefix,
    /// Can be a singleton when peers in one group violate exclusivity.
    pub groups: BTreeSet<AdvertiseGroup>,
}

/// One immutable result. Recompute when policy, health, or advertisements change or expire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteResolution {
    routes: Vec<SubnetRoute>,
    conflicts: Vec<RouteConflict>,
    blocked_prefixes: Vec<CidrPrefix>,
    exit_allow_lan: bool,
}

impl RouteResolution {
    pub fn routes(&self) -> &[SubnetRoute] {
        &self.routes
    }

    pub fn conflicts(&self) -> &[RouteConflict] {
        &self.conflicts
    }
}

#[derive(Clone, Copy)]
struct Candidate<'a> {
    ad: &'a RouteAdvertisement,
    rtt: Option<u64>,
}

impl<'a> Candidate<'a> {
    fn rank(&self) -> (u16, bool, Option<u64>, NodeId, &'a AdvertiseGroup) {
        // A known u64::MAX still ranks ahead of no measurement.
        (
            self.ad.metric,
            self.rtt.is_none(),
            self.rtt,
            self.ad.advertiser,
            &self.ad.group,
        )
    }

    fn into_route(self, standbys: Vec<NodeId>) -> SubnetRoute {
        SubnetRoute {
            advertisement: self.ad.clone(),
            status: RouteStatus::Active,
            standbys,
        }
    }
}

/// Resolve only unexpired advertisements from reachable peers. Per `(prefix, group, peer)`,
/// only the highest sequence participates, even if it has expired. Different ads with equal
/// highest sequence, missing health, and contradictory health entries fail closed for that key.
///
/// Non-default overlaps are compatible only within the same group and when any exclusive
/// claim has no other peer in the overlap. Default routes cannot compete with subnets.
pub fn resolve_routes(
    advertisements: &[RouteAdvertisement],
    health: &[PeerHealth],
    policy: &AcceptPolicy,
    now_ms: u64,
) -> RouteResolution {
    let mut peers = BTreeMap::new();
    for peer in health {
        peers
            .entry(peer.node)
            .and_modify(|current| {
                if *current != Some(*peer) {
                    *current = None;
                }
            })
            .or_insert(Some(*peer));
    }

    let mut latest = BTreeMap::new();
    for ad in advertisements {
        latest
            .entry((ad.prefix, &ad.group, ad.advertiser))
            .and_modify(|(current, ambiguous): &mut (&RouteAdvertisement, bool)| {
                if ad.sequence > current.sequence {
                    (*current, *ambiguous) = (ad, false);
                } else if ad.sequence == current.sequence && ad != *current {
                    *ambiguous = true;
                }
            })
            .or_insert((ad, false));
    }

    let mut subnets = BTreeMap::<_, Vec<_>>::new();
    let mut exits = BTreeMap::<_, Candidate<'_>>::new();
    for (ad, ambiguous) in latest.into_values() {
        if ambiguous || now_ms >= ad.expires_at_ms {
            continue;
        }
        let Some(Some(peer)) = peers.get(&ad.advertiser) else {
            continue;
        };
        if !peer.reachable {
            continue;
        }
        let candidate = Candidate {
            ad,
            rtt: peer.rtt_us,
        };
        if ad.prefix.is_default() {
            if policy.exit_node == Some(ad.advertiser)
                && !policy.blocked_prefixes.contains(&ad.prefix)
            {
                exits
                    .entry(ad.prefix)
                    .and_modify(|current| {
                        if candidate.rank() < current.rank() {
                            *current = candidate;
                        }
                    })
                    .or_insert(candidate);
            }
        } else if policy.accept_subnets
            && (policy.accepted_groups.is_empty() || policy.accepted_groups.contains(&ad.group))
            && !policy
                .blocked_prefixes
                .iter()
                .any(|blocked| blocked.overlaps(&ad.prefix))
        {
            subnets
                .entry((ad.prefix, &ad.group))
                .or_default()
                .push(candidate);
        }
    }

    let mut routes = Vec::new();
    for mut candidates in subnets.into_values() {
        candidates.sort_unstable_by_key(Candidate::rank);
        if candidates
            .iter()
            .all(|c| c.ad.mode == AdvertiseMode::Failover)
        {
            routes.push(
                candidates[0].into_route(candidates[1..].iter().map(|c| c.ad.advertiser).collect()),
            );
        } else {
            routes.extend(candidates.into_iter().map(|c| c.into_route(Vec::new())));
        }
    }
    let conflicts = suppress_conflicts(&mut routes);
    routes.extend(exits.into_values().map(|c| c.into_route(Vec::new())));
    RouteResolution {
        routes,
        conflicts,
        blocked_prefixes: policy.blocked_prefixes.clone(),
        exit_allow_lan: policy.exit_allow_lan,
    }
}

fn suppress_conflicts(routes: &mut [SubnetRoute]) -> Vec<RouteConflict> {
    let mut conflicts = BTreeMap::<_, BTreeSet<_>>::new();
    for i in 0..routes.len() {
        let (earlier, later) = routes.split_at_mut(i + 1);
        let left = &mut earlier[i];
        let a = &left.advertisement;
        // In (address, length) order, descendants are consecutive and no ancestor follows us.
        for right in later
            .iter_mut()
            .take_while(|r| a.prefix.contains(r.advertisement.prefix.addr()))
        {
            let b = &right.advertisement;
            let exclusive =
                a.mode == AdvertiseMode::Exclusive || b.mode == AdvertiseMode::Exclusive;
            let distinct_peers = a.advertiser != b.advertiser
                || !left.standbys.is_empty()
                || !right.standbys.is_empty();
            if a.group != b.group || (exclusive && distinct_peers) {
                left.status = RouteStatus::ConflictSuppressed;
                right.status = RouteStatus::ConflictSuppressed;
                conflicts
                    .entry(b.prefix)
                    .or_default()
                    .extend([a.group.clone(), b.group.clone()]);
            }
        }
    }
    conflicts
        .into_iter()
        .map(|(prefix, groups)| RouteConflict { prefix, groups })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardingDecision<'a> {
    Member(NodeId),
    Subnet(&'a RouteAdvertisement),
    ExitNode(&'a RouteAdvertisement),
    /// Do not tunnel a LAN destination solely because there is an exit default.
    /// This classification does not establish that the destination is locally reachable.
    LanBypass,
    /// Reserved, blocked, conflicted, or not permitted through the exit default.
    Rejected,
    NoRoute,
}

/// An immutable lookup snapshot combining exact members with locally resolved routes.
#[derive(Clone, Debug)]
pub struct ForwardingTable {
    members: BTreeMap<IpAddr, NodeId>,
    routes: BTreeMap<CidrPrefix, RouteAdvertisement>,
    conflicts: BTreeSet<CidrPrefix>,
    blocked_prefixes: Vec<CidrPrefix>,
    exit_allow_lan: bool,
}

impl ForwardingTable {
    pub fn new(members: BTreeMap<IpAddr, NodeId>, resolution: &RouteResolution) -> Self {
        Self {
            members,
            routes: resolution
                .routes
                .iter()
                .filter(|route| route.status == RouteStatus::Active)
                .map(|route| (route.advertisement.prefix, route.advertisement.clone()))
                .collect(),
            conflicts: resolution.conflicts.iter().map(|c| c.prefix).collect(),
            blocked_prefixes: resolution.blocked_prefixes.clone(),
            exit_allow_lan: resolution.exit_allow_lan,
        }
    }

    /// Exact member addresses win over all advertised routes, but never over local denials.
    /// Conflict intersections cannot fall through to a covering route or an exit default.
    pub fn lookup(&self, ip: IpAddr) -> ForwardingDecision<'_> {
        use ForwardingDecision::*;
        if reserved_destination(ip)
            || self
                .blocked_prefixes
                .iter()
                .any(|prefix| prefix.contains(ip))
        {
            return Rejected;
        }
        if let Some(node) = self.members.get(&ip) {
            return Member(*node);
        }
        let mut best = None;
        for len in (0..=address_bits(ip)).rev() {
            let prefix = CidrPrefix(Prefix::covering(ip, len));
            if self.conflicts.contains(&prefix) {
                return Rejected;
            }
            if best.is_none() {
                best = self.routes.get(&prefix);
                if best.is_some() && self.conflicts.is_empty() {
                    break;
                }
            }
        }
        match best {
            Some(ad) if !ad.prefix.is_default() => Subnet(ad),
            Some(_) if is_lan(ip) => {
                if self.exit_allow_lan {
                    LanBypass
                } else {
                    Rejected
                }
            }
            Some(ad) => ExitNode(ad),
            None => NoRoute,
        }
    }
}

/// Whether `ip` is not reachable as ordinary public unicast: RFC 1918 private, carrier-grade NAT
/// (`100.64.0.0/10`), or IPv6 unique-local. This is the space an exit node reaches only with an
/// explicit local grant, and never merely because it publishes a default route.
///
/// `Ipv4Addr::is_private` deliberately excludes CGNAT, because it is not an RFC 1918 private
/// network; it is nonetheless inside a carrier's network and never a public destination. Letting
/// an exit default carry it would let a member probe the operator's shared address space through
/// a gateway that has no business routing there.
pub fn is_lan(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private() || is_cgnat(ip),
        // `fc00::/7` is ULA. `fec0::/10` used to be site-local and was deprecated by RFC 3879;
        // it is not in use and must not appear as a destination here, so it is *not* treated as a
        // LAN either: `reserved_destination`'s prefix rules already keep it out of routable
        // advertisements, and widening `is_lan` would silently make it an exit exception.
        IpAddr::V6(ip) => ip.is_unique_local(),
    }
}

/// `100.64.0.0/10`, the shared address space of RFC 6598.
fn is_cgnat(ip: Ipv4Addr) -> bool {
    let bits = u32::from(ip);
    bits & 0xffc0_0000 == 0x6440_0000
}

/// Reject host-local and non-unicast destinations, and IPv6 aliases of IPv4 addresses.
///
/// Public so a gateway predicate can apply the same rule to a published prefix before it sends a
/// member's packet to the underlay, instead of re-deriving the forbidden ranges.
pub fn reserved_destination(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip.is_loopback() || ip.is_link_local() || matches!(ip.octets()[0], 0 | 224..=255)
        }
        IpAddr::V6(ip) => {
            ip.is_multicast()
                || ip.is_unicast_link_local()
                || ip.to_bits() >> 32 == 0
                || ip.to_ipv4_mapped().is_some()
        }
    }
}

#[cfg(test)]
mod tests;
