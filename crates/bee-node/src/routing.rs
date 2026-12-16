//! Local route advertisements, their authorization, and the forwarding table they produce.
//!
//! 本模块当前仅随 `#[cfg(target_os = "linux")]` 编译；Android 与其它目标的接入需要随平台拆分
//! 一起放宽，而不是单独改动这里的门控。
//!
//! The enclosing CONTROL frame proves only the direct neighbour that carried a record. The
//! signature inside a [`RouteRecord`] proves the original advertiser, and this module decides
//! membership, prefix authority, version ordering and expiry on top of that. Neither decoding
//! nor reachability grants authority, and nothing here changes OS routing or masquerades.

use crate::Node;
use bee_core::{
    Error, NetworkId, NodeId, Result,
    control::Payload,
    identity::{Identity, Trust},
    routing::{
        AcceptPolicy, AdvertiseGroup, AdvertiseMode, CidrPrefix, ForwardingDecision,
        ForwardingTable, MAX_ADVERTISEMENT_TTL_SECS, PeerHealth, RouteAdvertisement, RouteConflict,
        RouteRecord, RouteResolution, RouteStatus, SubnetRoute, resolve_routes,
    },
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::OpenOptions,
    io::{Read, Write},
    net::IpAddr,
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
};

/// Bounded number of accepted advertisements across every key.
const MAX_ACCEPTED: usize = 1024;
/// Bounded number of version floors, which outlive the advertisements they order.
const MAX_FLOORS: usize = 4096;
/// Bounded grants one local declaration may carry.
const MAX_GRANTS: usize = 256;
/// Bounded prefixes one node may publish itself.
const MAX_PUBLISHED: usize = 32;
/// Bounded reverse-flow expectations created by subnet and exit egress.
const MAX_RETURNS: usize = 4096;
/// How long a subnet or exit return stays expected after one packet left.
const RETURN_WINDOW_MS: u64 = 30_000;
/// Persisted floor image: magic, version, count, then one fixed row per floor.
const FLOOR_MAGIC: &[u8; 4] = b"RTFL";
const FLOOR_VERSION: u8 = 1;
const FLOOR_ROW: usize = 1 + 1 + 16 + 1 + 32 + 32 + 8 + 1;
const FLOOR_MAX_BYTES: usize = 9 + MAX_FLOORS * FLOOR_ROW;

/// Who may advertise which group for which prefix.
///
/// A grant covers the exact prefix and every more specific prefix inside it, so one authority
/// can delegate a site without listing every host route. Group is part of the grant: being
/// allowed to speak for one group never allows speaking for another.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrefixGrant {
    pub advertiser: NodeId,
    pub group: AdvertiseGroup,
    pub prefix: CidrPrefix,
}

/// One prefix this node publishes on its own behalf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Published {
    pub prefix: CidrPrefix,
    pub group: AdvertiseGroup,
    pub mode: AdvertiseMode,
    pub metric: u16,
    pub masquerade: bool,
    pub ttl_secs: u64,
}

/// The complete local declaration. Reading it grants nothing; it only names inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub accept: AcceptPolicy,
    pub grants: Vec<PrefixGrant>,
    pub publish: Vec<Published>,
    /// Publication period, in local monotonic milliseconds.
    pub interval_ms: u64,
}

impl Config {
    pub fn validate(&self) -> Result<()> {
        if self.grants.len() > MAX_GRANTS
            || self.publish.len() > MAX_PUBLISHED
            || !(1_000..=600_000).contains(&self.interval_ms)
            || self.publish.iter().any(|published| {
                published.ttl_secs == 0 || published.ttl_secs > MAX_ADVERTISEMENT_TTL_SECS
            })
            || self.grants.iter().any(|grant| grant.advertiser == [0; 32])
        {
            return Err(Error::Invalid("ROUTE_BAD_LOCAL_CONFIG"));
        }
        // A blocked destination and a non-default local claim for it contradict each other: the
        // local resolution would withhold what this node itself advertises. An exit default is
        // excluded because it is filtered per destination instead of withheld whole.
        let blocked = |prefix: &CidrPrefix| {
            !prefix.is_default()
                && self
                    .accept
                    .blocked_prefixes
                    .iter()
                    .any(|candidate| candidate.overlaps(prefix))
        };
        if self
            .publish
            .iter()
            .any(|published| blocked(&published.prefix))
            || self.grants.iter().any(|grant| blocked(&grant.prefix))
        {
            return Err(Error::Invalid("ROUTE_BLOCKED_CONFLICT"));
        }
        // Two declarations for one key would make publication ambiguous.
        let mut keys = BTreeSet::new();
        for published in &self.publish {
            if !keys.insert((published.prefix, &published.group)) {
                return Err(Error::Invalid("ROUTE_DUPLICATE_PUBLICATION"));
            }
        }
        let mut grants = BTreeSet::new();
        for grant in &self.grants {
            if !grants.insert((grant.advertiser, grant.group.clone(), grant.prefix)) {
                return Err(Error::Invalid("ROUTE_DUPLICATE_GRANT"));
            }
        }
        Ok(())
    }

    /// Whether this node is allowed to relay that advertisement's claim.
    fn authorized(&self, advertisement: &RouteAdvertisement) -> bool {
        self.grants.iter().any(|grant| {
            grant.advertiser == advertisement.advertiser
                && grant.group == advertisement.group
                && grant.prefix.covers(&advertisement.prefix)
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LocalVersion {
    sequence: u64,
    issued: u64,
    expires: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Floor {
    sequence: u64,
    withdrawn: bool,
}

/// Why one received record was refused. Only the observation surface reads this.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    Signature,
    Unauthorized,
    Stale,
    Versioned,
    Expired,
    Capacity,
}

impl Refusal {
    fn name(self) -> &'static str {
        match self {
            Refusal::Signature => "signature",
            Refusal::Unauthorized => "unauthorized",
            Refusal::Stale => "stale",
            Refusal::Versioned => "versioned",
            Refusal::Expired => "expired",
            Refusal::Capacity => "capacity",
        }
    }
}

/// Candidates, the selected result, conflicts, deadlines and materialization facts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observation {
    pub version: u64,
    pub candidates: Vec<RouteAdvertisement>,
    pub routes: Vec<SubnetRoute>,
    pub conflicts: Vec<RouteConflict>,
    pub blocked_prefixes: Vec<CidrPrefix>,
    pub exit_node: Option<NodeId>,
    pub exit_allow_lan: bool,
    /// Accepted advertisements with their real-time deadline, in UNIX seconds.
    pub expiries: Vec<(RouteAdvertisement, u64)>,
    pub withdrawn: usize,
    pub refused: BTreeMap<&'static str, u64>,
    /// Latest table version the data plane has already installed.
    pub materialized: u64,
    pub now_ms: u64,
}

/// Everything this receiver accepted, and the resolution it produced.
pub struct Routes {
    config: Config,
    network: NetworkId,
    boot: [u8; 16],
    /// Accepted, non-withdrawn records by `(prefix, group, advertiser)`.
    accepted: BTreeMap<RouteKey, RouteRecord>,
    /// Highest sequence ever accepted per key, including after expiry or withdrawal.
    floors: BTreeMap<RouteKey, Floor>,
    withdrawn: BTreeSet<RouteKey>,
    local: BTreeMap<(CidrPrefix, AdvertiseGroup), LocalVersion>,
    /// Set once this node lost its own membership and withdrew what it published.
    retired: bool,
    next_publish: u64,
    resolution: RouteResolution,
    table: ForwardingTable,
    members: BTreeMap<IpAddr, NodeId>,
    health: Vec<PeerHealth>,
    /// `(expected source, expected destination) -> (deadline, next hop)` created only by
    /// egress through a subnet or exit route. A return must come back from that same peer, so
    /// an exit can neither inject an unrelated public source nor arrive through any other relay.
    returns: BTreeMap<(IpAddr, IpAddr), (u64, NodeId)>,
    fingerprint: [u8; 32],
    /// The plan derived from `resolution`. Rebuilding it per packet allocated three collections
    /// and scanned every route on the data path, so it is derived once here and only read after.
    /// Every mutation of the inputs goes through `recompute`, which is what keeps it honest.
    plan: RoutingPlan,
    /// Set whenever a version floor moved, so persistence stays off the receive path.
    floors_dirty: bool,
    version: u64,
    materialized: u64,
    now_ms: u64,
    refused: BTreeMap<&'static str, u64>,
}

impl Routes {
    pub fn new(config: Config, network: NetworkId, boot: [u8; 16], now: u64) -> Result<Self> {
        config.validate()?;
        if network == [0; 6] || boot == [0; 16] {
            return Err(Error::Invalid("ROUTE_BAD_LOCAL_CONTEXT"));
        }
        let resolution = resolve_routes(&[], &[], &config.accept, now);
        Ok(Self {
            config,
            network,
            boot,
            accepted: BTreeMap::new(),
            floors: BTreeMap::new(),
            withdrawn: BTreeSet::new(),
            local: BTreeMap::new(),
            retired: false,
            next_publish: 0,
            table: ForwardingTable::new(BTreeMap::new(), &resolution),
            resolution,
            members: BTreeMap::new(),
            health: Vec::new(),
            returns: BTreeMap::new(),
            fingerprint: [0; 32],
            plan: RoutingPlan::default(),
            floors_dirty: false,
            version: 0,
            materialized: 0,
            now_ms: now,
            refused: BTreeMap::new(),
        })
    }

    pub fn version(&self) -> u64 {
        self.version
    }

    /// Verify and admit one record delivered by a direct neighbour.
    ///
    /// Order matters: structural and version checks run before the signature, and nothing is
    /// admitted before membership and prefix authority both hold.
    pub fn receive(&mut self, bytes: &[u8], trust: &Trust, wall: u64, now: u64) -> Result<()> {
        self.advance(now);
        let record = match RouteRecord::decode(bytes) {
            Ok(record) => record,
            Err(error) => return Err(self.refuse(error, Refusal::Signature)),
        };
        let advertisement = record.advertisement.clone();
        let key: RouteKey = (
            advertisement.prefix,
            advertisement.group.clone(),
            advertisement.advertiser,
        );
        if record.network != self.network {
            return Err(self.refuse(Error::Invalid("ROUTE_BAD_NETWORK"), Refusal::Signature));
        }
        if record.expires <= wall {
            return Err(self.refuse(
                Error::Invalid("ROUTE_ADVERTISEMENT_EXPIRED"),
                Refusal::Expired,
            ));
        }
        if let Err(error) = record.verify_origin(self.network, wall) {
            let refusal = if matches!(error, Error::Invalid("ROUTE_ADVERTISEMENT_EXPIRED")) {
                Refusal::Expired
            } else {
                Refusal::Signature
            };
            return Err(self.refuse(error, refusal));
        }
        // The signature is valid, but a non-member still may not speak, and the identity that
        // signed must be the identity whose prefix is claimed.
        if trust.member(&advertisement.advertiser).is_err() {
            return Err(self.refuse(
                Error::Invalid("ROUTE_UNAUTHORIZED_ADVERTISER"),
                Refusal::Unauthorized,
            ));
        }
        if !self.config.authorized(&advertisement) {
            return Err(self.refuse(
                Error::Invalid("ROUTE_UNAUTHORIZED_PREFIX"),
                Refusal::Unauthorized,
            ));
        }
        let prior = self.floors.get(&key).copied();
        if let Some(floor) = prior {
            if advertisement.sequence < floor.sequence {
                return Err(self.refuse(Error::Invalid("ROUTE_STALE_SEQUENCE"), Refusal::Stale));
            }
            if advertisement.sequence == floor.sequence {
                // A same-sequence record is either a byte-identical replay of what this process
                // already holds, or an equivocation. Neither may change state.
                let idempotent = !floor.withdrawn
                    && !record.withdraw
                    && self.accepted.get(&key).is_some_and(|known| {
                        known.advertisement == advertisement && known.expires == record.expires
                    });
                if idempotent {
                    return Ok(());
                }
                return Err(self.refuse(
                    Error::Invalid("ROUTE_SEQUENCE_CONFLICT"),
                    Refusal::Versioned,
                ));
            }
        }
        if record.withdraw {
            if prior.is_none_or(|floor| advertisement.sequence <= floor.sequence) {
                // A withdrawal must be a strictly newer version than what it withdraws.
                return Err(self.refuse(Error::Invalid("ROUTE_STALE_SEQUENCE"), Refusal::Stale));
            }
            self.accepted.remove(&key);
            self.withdrawn.insert(key.clone());
            self.floors.insert(
                key,
                Floor {
                    sequence: advertisement.sequence,
                    withdrawn: true,
                },
            );
            self.floors_dirty = true;
            self.recompute(now);
            return Ok(());
        }
        if self.accepted.len() >= MAX_ACCEPTED && !self.accepted.contains_key(&key) {
            return Err(self.refuse(Error::Invalid("ROUTE_CAPACITY"), Refusal::Capacity));
        }
        if self.floors.len() >= MAX_FLOORS && !self.floors.contains_key(&key) {
            return Err(self.refuse(Error::Invalid("ROUTE_CAPACITY"), Refusal::Capacity));
        }
        self.withdrawn.remove(&key);
        self.floors.insert(
            key.clone(),
            Floor {
                sequence: advertisement.sequence,
                withdrawn: false,
            },
        );
        self.floors_dirty = true;
        self.accepted.insert(key, record);
        self.recompute(now);
        Ok(())
    }

    fn refuse(&mut self, error: Error, reason: Refusal) -> Error {
        let count = self.refused.entry(reason.name()).or_default();
        *count = count.saturating_add(1);
        error
    }

    /// Drop expired advertisements. A receiver that never expires one keeps re-publishing it,
    /// so the deadline is also the recompute trigger.
    pub fn expire(&mut self, wall: u64, now: u64) -> Result<()> {
        self.advance(now);
        self.returns.retain(|_, (deadline, _)| *deadline > now);
        let expired: Vec<_> = self
            .accepted
            .iter()
            .filter(|(_, record)| record.expires <= wall)
            .map(|(key, _)| key.clone())
            .collect();
        for key in &expired {
            self.accepted.remove(key);
        }
        if !expired.is_empty() {
            self.recompute(now);
        }
        Ok(())
    }

    /// Records this node must publish now, one per configured prefix.
    ///
    /// The sequence and expiry derive from the previous local version of the same key, so a
    /// retry repeats identical bytes instead of inventing a new version on every tick.
    pub fn publish(&mut self, identity: &Identity, wall: u64, now: u64) -> Result<Vec<Vec<u8>>> {
        if self.retired || now < self.next_publish {
            return Ok(Vec::new());
        }
        self.next_publish = now.saturating_add(self.config.interval_ms);
        let mut out = Vec::with_capacity(self.config.publish.len());
        for published in &self.config.publish {
            let key = (published.prefix, published.group.clone());
            let (sequence, issued, expires) = match self.local.get(&key).copied() {
                // A still-valid advertisement is republished byte-identically; only an expired
                // or newly declared one obtains the next signed version.
                Some(version) if version.expires > wall => {
                    (version.sequence, version.issued, version.expires)
                }
                Some(version) => (
                    version.sequence.saturating_add(1),
                    wall,
                    wall.saturating_add(published.ttl_secs),
                ),
                None => (1, wall, wall.saturating_add(published.ttl_secs)),
            };
            let advertisement = RouteAdvertisement {
                prefix: published.prefix,
                advertiser: identity.id(),
                group: published.group.clone(),
                mode: published.mode,
                metric: published.metric,
                masquerade: published.masquerade,
                sequence,
                // The canonical advertisement carries the local monotonic deadline.
                expires_at_ms: now.saturating_add((expires - wall).saturating_mul(1000)),
            };
            let record = RouteRecord::sign(
                advertisement,
                identity,
                self.network,
                self.boot,
                issued,
                expires,
            )?;
            self.local.insert(
                key,
                LocalVersion {
                    sequence,
                    issued,
                    expires,
                },
            );
            out.push(record.encode()?);
        }
        Ok(out)
    }

    /// Withdraw every locally published prefix; each withdrawal is one signed record.
    ///
    /// Called when this node stops being a publishing member: a claim that is withdrawn is
    /// ordered by a signed sequence, so a receiver cannot resurrect it after the fact.
    pub fn withdraw_local(&mut self, identity: &Identity, wall: u64) -> Result<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        for published in &self.config.publish {
            let key = (published.prefix, published.group.clone());
            let Some(version) = self.local.get(&key).copied() else {
                continue;
            };
            let advertisement = RouteAdvertisement {
                prefix: published.prefix,
                advertiser: identity.id(),
                group: published.group.clone(),
                mode: published.mode,
                metric: published.metric,
                masquerade: published.masquerade,
                sequence: version.sequence.saturating_add(1),
                expires_at_ms: 0,
            };
            let record = RouteRecord::withdraw(
                advertisement,
                identity,
                self.network,
                self.boot,
                wall,
                wall.saturating_add(MAX_ADVERTISEMENT_TTL_SECS),
            )?;
            self.local.remove(&key);
            out.push(record.encode()?);
        }
        self.retired = true;
        Ok(out)
    }

    /// Refresh member addresses and neighbour health, then recompute if either changed.
    ///
    /// The data plane calls this on every pump, so an unchanged snapshot must stay free:
    /// expiry and policy changes have their own triggers.
    pub fn observe(
        &mut self,
        members: BTreeMap<IpAddr, NodeId>,
        health: Vec<PeerHealth>,
        now: u64,
    ) {
        if self.members == members && self.health == health {
            return;
        }
        self.members = members;
        self.health = health;
        self.recompute(now);
    }

    /// Recompute the resolution and the immutable lookup table.
    ///
    /// Every input that can change the answer folds into one fingerprint, so the version
    /// advances only when the installed table can differ; queues compare it before sending.
    pub fn recompute(&mut self, now: u64) {
        self.advance(now);
        let advertisements: Vec<_> = self
            .accepted
            .values()
            .map(|record| record.advertisement.clone())
            .collect();
        let resolution = resolve_routes(&advertisements, &self.health, &self.config.accept, now);
        let table = ForwardingTable::new(self.members.clone(), &resolution);
        let fingerprint = fingerprint(&advertisements, &self.health, &self.config.accept);
        if fingerprint != self.fingerprint {
            self.fingerprint = fingerprint;
            self.version = self.version.saturating_add(1);
        }
        self.resolution = resolution;
        self.table = table;
        // The only place the plan is derived. `routing_plan` and `routing_publishes` read this,
        // so a stale plan would mean a stale publish set on the data path.
        self.plan = self.derive_plan();
    }

    /// What this routing version contributes to the overlay link.
    ///
    /// A node that publishes nothing is an ordinary client: it only steers the active prefixes it
    /// accepted. A publisher also forwards and masquerades its own prefixes, which is the gateway
    /// half. Local config is the only input to `masquerade`, so a remote advertisement's bit can
    /// never turn this node into a NAT for someone else's subnet.
    fn derive_plan(&self) -> RoutingPlan {
        // 本机自己发布的前缀是本机已有的网络，不是通往别处的路由；默认路由更不能装进下发
        // 链路的 TUN，否则出口节点会把自己所有公网流量再绕回 mesh。
        let published: Vec<CidrPrefix> = self
            .config
            .publish
            .iter()
            .map(|published| published.prefix)
            .collect();
        let routes = self
            .resolution
            .routes()
            .iter()
            .filter(|route| route.status == RouteStatus::Active)
            .map(|route| route.advertisement.prefix)
            .filter(|prefix| {
                !prefix.is_default() && !published.iter().any(|own| own.overlaps(prefix))
            })
            .collect();
        // 只有本机发布前缀时才是网关：此时才转发，并只伪装本机自己的发布前缀。
        let gateway = !self.config.publish.is_empty();
        let masquerade = self
            .config
            .publish
            .iter()
            .filter(|published| published.masquerade)
            .map(|published| published.prefix)
            .collect();
        RoutingPlan {
            routes,
            masquerade,
            forward: gateway,
        }
    }

    fn advance(&mut self, now: u64) {
        self.now_ms = self.now_ms.max(now);
    }

    /// Remember the reverse flow one subnet or exit packet is expected to produce.
    pub fn note_return(&mut self, source: IpAddr, destination: IpAddr, next: NodeId, now: u64) {
        if self.returns.len() >= MAX_RETURNS {
            self.returns.retain(|_, (deadline, _)| *deadline > now);
            if self.returns.len() >= MAX_RETURNS {
                return;
            }
        }
        self.returns.insert(
            (destination, source),
            (now.saturating_add(RETURN_WINDOW_MS), next),
        );
    }

    /// Whether this receiver is waiting for that return, and from that exact peer.
    pub fn returns(&self, peer: NodeId, source: IpAddr, destination: IpAddr, now: u64) -> bool {
        self.returns
            .get(&(source, destination))
            .is_some_and(|(deadline, next)| *deadline > now && *next == peer)
    }

    /// Lookup that the data plane may use, including exact members.
    pub fn lookup(&self, destination: IpAddr) -> ForwardingDecision<'_> {
        self.table.lookup(destination)
    }

    pub fn mark_materialized(&mut self) {
        self.materialized = self.version;
    }

    pub fn observation(&self) -> Observation {
        let mut expiries: Vec<_> = self
            .accepted
            .values()
            .map(|record| (record.advertisement.clone(), record.expires))
            .collect();
        expiries.sort_unstable_by(|(a, expires), (b, other)| {
            (*expires, a.prefix, a.advertiser).cmp(&(*other, b.prefix, b.advertiser))
        });
        Observation {
            version: self.version,
            candidates: expiries.iter().map(|(ad, _)| ad.clone()).collect(),
            routes: self.resolution.routes().to_vec(),
            conflicts: self.resolution.conflicts().to_vec(),
            blocked_prefixes: self.config.accept.blocked_prefixes.clone(),
            exit_node: self.config.accept.exit_node,
            exit_allow_lan: self.config.accept.exit_allow_lan,
            expiries,
            withdrawn: self.withdrawn.len(),
            refused: self.refused.clone(),
            materialized: self.materialized,
            now_ms: self.now_ms,
        }
    }

    /// Consume the pending-persistence flag; `true` exactly once per floor change.
    pub fn take_dirty(&mut self) -> bool {
        std::mem::take(&mut self.floors_dirty)
    }

    /// Export the version floors that must outlive this process.
    pub fn floors(&self) -> impl Iterator<Item = FloorRow> {
        self.floors
            .iter()
            .map(|(key, floor)| (key.clone(), floor.sequence, floor.withdrawn))
    }

    /// Restore persisted floors; a floor never lowers what this process already saw.
    pub fn restore_floors(&mut self, rows: impl IntoIterator<Item = FloorRow>) {
        for (key, sequence, withdrawn) in rows {
            if self.floors.len() >= MAX_FLOORS && !self.floors.contains_key(&key) {
                continue;
            }
            self.floors_dirty = true;
            self.floors
                .entry(key)
                .and_modify(|floor| {
                    if sequence > floor.sequence {
                        *floor = Floor {
                            sequence,
                            withdrawn,
                        };
                    }
                })
                .or_insert(Floor {
                    sequence,
                    withdrawn,
                });
        }
    }
}

/// What one routing version contributes to the overlay link.
///
/// Every node with routing enabled has one. A node that publishes nothing is an ordinary client:
/// it only *steers* the active prefixes someone else advertised. A node that publishes also
/// forwards and masquerades its own prefixes, which is the gateway half.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RoutingPlan {
    /// Active transit prefixes to install into the overlay link.
    ///
    /// A node's own published prefixes are never here: they are its existing local network, not a
    /// route to somewhere else, and installing the default route would loop a gateway's own
    /// traffic back into the mesh.
    pub(crate) routes: BTreeSet<CidrPrefix>,
    /// Locally published prefixes whose traffic this node masquerades.
    pub(crate) masquerade: BTreeSet<CidrPrefix>,
    /// Whether the kernel may forward between the overlay and the underlay.
    pub(crate) forward: bool,
}

impl RoutingPlan {
    /// The **most specific** published prefix that contains `destination`, so a packet to it leaves
    /// through the underlay instead of being delivered to a local address.
    ///
    /// Returns the prefix itself rather than a bare `bool`: the gateway predicate also needs its
    /// length and network address to refuse the network address, the directed broadcast address,
    /// and a LAN destination behind an exit default.
    ///
    /// Longest-prefix match, not the first match. `CidrPrefix` orders by address then length, so
    /// `0.0.0.0/0` sorts before every concrete prefix. Taking the first match let an exit default
    /// shadow the gateway's own LAN: a node publishing both `/0` and `10.20.0.0/24` matched `/0`
    /// for `10.20.0.5`, `exit_blocked` then refused it as LAN-through-exit, and the private
    /// network this gateway exists to serve became unreachable through its own gateway.
    pub(crate) fn publishes(&self, destination: IpAddr) -> Option<CidrPrefix> {
        if !self.forward {
            return None;
        }
        // `max_by_key` keeps the first maximum, and `CidrPrefix` is unique per (addr, len), so two
        // prefixes of the same length can never both contain one address.
        self.masquerade
            .iter()
            .filter(|prefix| prefix.contains(destination))
            .max_by_key(|prefix| prefix.prefix_len())
            .copied()
    }
}

/// The gateway row that lets a member's packet leave towards a prefix this node publishes.
///
/// Exact predicate, and nothing else qualifies:
/// - `source` is not one of our own addresses (a local source is never forwarded),
/// - `destination` is not one of our own addresses (that would be local delivery),
/// - `peer` really owns `source` (a member may only speak for its own address),
/// - the destination matches a *published* prefix (local config only),
/// - the destination is a usable unicast host address inside it, not the network address,
///   the directed broadcast address, or a reserved host-local/non-unicast address,
/// - an exit default (`/0`) never carries a LAN destination; reaching a private or ULA
///   network through an exit is a separate grant this policy does not make.
///
/// The peer requirement means no third party can inject a source it does not own. The
/// published set comes from *local* config only, so a remote `masquerade` bit never widens it.
///
/// The last two rules are what keep `exit_allow_lan` meaningful. That flag is read on the
/// *originator's* lookup; a member that forges its own packets never consults it. Without these
/// rules a node publishing `0.0.0.0/0` would forward any authenticated member straight into the
/// private network it sits on, bypassing the operator's choice.
fn gateway_transit(
    source: IpAddr,
    destination: IpAddr,
    local: &impl Fn(IpAddr) -> bool,
    peer_owns: &impl Fn(IpAddr) -> bool,
    published: &impl Fn(IpAddr) -> Option<CidrPrefix>,
) -> bool {
    let Some(prefix) = published(destination) else {
        return false;
    };
    !local(source)
        && !local(destination)
        && peer_owns(source)
        && prefix.contains(destination)
        && !exit_blocked(prefix, destination)
        && unicast_destination(prefix, destination)
}

/// A default route reaches the public Internet. Private, unique-local and carrier-grade-NAT
/// space is reached through an explicit grant, not by inheriting the exit default, so `/0`
/// refuses it here.
///
/// Only a `/0` is judged this way: a node that publishes `10.20.0.0/24` is that network's
/// gateway and must reach it, which is why [`RoutingPlan::publishes`] picks the specific prefix.
fn exit_blocked(prefix: CidrPrefix, destination: IpAddr) -> bool {
    prefix.is_default() && exit_out_of_scope(destination)
}

/// Whether an exit default must never carry `destination`.
///
/// Deliberately *not* `bee_core::routing::reserved_destination`: that predicate runs inside
/// `ForwardingTable::lookup` **before** the member table, so adding anything to it would hide
/// addresses members really own. `198.18.0.0/15` in particular is this project's Service IPv4 VIP
/// space (`bee_core::service::vip4`), reached through a member-table VIP route; hiding it there
/// would make every service unreachable.
///
/// The rule below is used only here, only when the matched prefix is the default route, so it can
/// be narrower without affecting any other path.
fn exit_out_of_scope(destination: IpAddr) -> bool {
    bee_core::routing::is_lan(destination) || special_use_outside_exit(destination)
}

/// IPv4 blocks that an exit default must not carry.
///
/// `192.0.0.0/24` (IETF protocol assignments: PCP/NAT64 anycast, DS-Lite) and `192.88.99.0/24`
/// (deprecated 6to4 relay) are never ordinary destinations.
///
/// The documentation blocks `192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24` are excluded
/// here on purpose: a lab deployment legitimately numbers links with them, and refusing them would
/// break a working test network for no security gain.
///
/// `198.18.0.0/15` is *not* listed as a block. The Service VIP space is `198.18.0.0/16`; hiding
/// the whole `/15` would also hide `198.19.0.0/16`, which belongs to nobody. A VIP is reached
/// through its member-table route, so it never reaches this predicate anyway.
fn special_use_outside_exit(destination: IpAddr) -> bool {
    match destination {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            matches!((a, b, c), (192, 0, 0) | (192, 88, 99))
        }
        IpAddr::V6(_) => false,
    }
}

/// Whether `destination` is the network address or the directed broadcast address of `prefix`.
///
/// Public so the ingress classification can apply the same rule to forwarded traffic directly,
/// instead of relying on the management gate being consulted first.
pub(crate) fn network_or_broadcast(prefix: CidrPrefix, destination: IpAddr) -> bool {
    // A `/32` or `/128` has no host bits, so there is no broadcast address to compare against and
    // shifting the whole width out would overflow the shift count. Those lengths are handled by
    // the network-address half below alone.
    let broadcast = match destination {
        IpAddr::V4(address) => {
            let len = prefix.prefix_len();
            let network = match prefix.addr() {
                IpAddr::V4(network) => network,
                IpAddr::V6(_) => return false,
            };
            len < 31 && u32::from(address) == (u32::from(network) | (u32::MAX >> len))
        }
        IpAddr::V6(address) => {
            let len = prefix.prefix_len();
            let network = match prefix.addr() {
                IpAddr::V6(network) => network,
                IpAddr::V4(_) => return false,
            };
            len < 127 && u128::from(address) == (u128::from(network) | (u128::MAX >> len))
        }
    };
    // `contains` already excluded anything outside the prefix; the network address is
    // `prefix.addr()` itself and is not a host either.
    broadcast || destination == prefix.addr()
}

/// Whether `destination` is a unicast host address inside `prefix`.
///
/// The network address and the directed broadcast address of a published prefix are not
/// deliverable hosts; forwarding them would let a member reach a whole subnet's broadcast
/// domain through the gateway.
fn unicast_destination(prefix: CidrPrefix, destination: IpAddr) -> bool {
    !bee_core::routing::reserved_destination(destination)
        && !network_or_broadcast(prefix, destination)
}

/// The gateway row that sends a published subnet's reply back to the member that asked.
///
/// Mirrors [`gateway_transit`]: neither end may be a local address, the published prefix supplies
/// `source`, and `destination` must be the peer's own member address.
fn gateway_return(
    source: IpAddr,
    destination: IpAddr,
    local: &impl Fn(IpAddr) -> bool,
    peer_owns: &impl Fn(IpAddr) -> bool,
    published: &impl Fn(IpAddr) -> Option<CidrPrefix>,
) -> bool {
    let Some(prefix) = published(source) else {
        return false;
    };
    !local(source)
        && !local(destination)
        && prefix.contains(source)
        && !exit_blocked(prefix, source)
        && unicast_destination(prefix, source)
        && peer_owns(destination)
}

/// One outbound forwarding result the data plane can act on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RoutingNextHop {
    Peer(NodeId),
    /// Handled on the local link; never tunnelled only because an exit default exists.
    LanBypass,
    Rejected,
}

impl Routes {
    /// Authorized forwarding decision for one outbound destination.
    pub(crate) fn next_hop(&self, destination: IpAddr) -> Option<RoutingNextHop> {
        match self.lookup(destination) {
            ForwardingDecision::Member(node) => Some(RoutingNextHop::Peer(node)),
            ForwardingDecision::Subnet(ad) | ForwardingDecision::ExitNode(ad) => {
                Some(RoutingNextHop::Peer(ad.advertiser))
            }
            ForwardingDecision::LanBypass => Some(RoutingNextHop::LanBypass),
            ForwardingDecision::Rejected => Some(RoutingNextHop::Rejected),
            ForwardingDecision::NoRoute => None,
        }
    }

    /// Whether a packet from `ingress` may carry this source as a subnet or exit return.
    pub(crate) fn authorizes_return(
        &self,
        ingress: NodeId,
        source: IpAddr,
        destination: IpAddr,
        now: u64,
    ) -> bool {
        let advertiser = match self.lookup(source) {
            ForwardingDecision::Subnet(ad) | ForwardingDecision::ExitNode(ad) => ad.advertiser,
            ForwardingDecision::Member(_)
            | ForwardingDecision::LanBypass
            | ForwardingDecision::Rejected
            | ForwardingDecision::NoRoute => return false,
        };
        advertiser == ingress && self.returns(ingress, source, destination, now)
    }

    /// Drop advertisements whose advertiser is no longer a member.
    ///
    /// The sequence floors stay, so a re-admission cannot replay the record that was withdrawn.
    pub(crate) fn prune(&mut self, trust: &Trust, now: u64) {
        let stale: Vec<_> = self
            .accepted
            .keys()
            .filter(|(_, _, advertiser)| trust.member(advertiser).is_err())
            .cloned()
            .collect();
        for key in &stale {
            self.accepted.remove(key);
            self.withdrawn.insert(key.clone());
            if let Some(floor) = self.floors.get_mut(key) {
                floor.withdrawn = true;
            }
        }
        self.floors_dirty |= !stale.is_empty();
        if !stale.is_empty() {
            self.recompute(now);
        }
    }

    /// The plan derived at the last [`Routes::recompute`].
    ///
    /// Borrowed, not cloned: the data path reads it per packet and `bridge` re-materializes on
    /// every pump, so neither may copy three collections. `RoutingPlan` is derived only from
    /// `resolution` and `config`, which only `recompute` replaces.
    pub(crate) fn routing_plan(&self) -> &RoutingPlan {
        &self.plan
    }

    /// The prefix this node publishes that contains `destination`, or `None` for a non-gateway.
    /// The kernel forwards such a destination to the underlay instead of delivering it locally.
    pub(crate) fn routing_publishes(&self, destination: IpAddr) -> Option<CidrPrefix> {
        self.plan.publishes(destination)
    }
}

fn fingerprint(
    advertisements: &[RouteAdvertisement],
    health: &[PeerHealth],
    accept: &AcceptPolicy,
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"bee-route-resolution-v1\0");
    let mut ads: Vec<_> = advertisements.iter().collect();
    ads.sort_unstable_by_key(|ad| (ad.prefix, &ad.group, ad.advertiser));
    for ad in ads {
        hash.update(ad.encode());
    }
    for peer in health {
        hash.update(peer.node);
        hash.update([u8::from(peer.reachable)]);
        hash.update(peer.rtt_us.unwrap_or(u64::MAX).to_be_bytes());
    }
    hash.update([
        u8::from(accept.accept_subnets),
        u8::from(accept.exit_allow_lan),
    ]);
    for group in &accept.accepted_groups {
        hash.update(group.as_str().as_bytes());
        hash.update([0]);
    }
    for prefix in &accept.blocked_prefixes {
        hash.update(match prefix.addr() {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        });
        hash.update([prefix.prefix_len()]);
    }
    hash.update(accept.exit_node.unwrap_or([0; 32]));
    hash.finalize().into()
}

/// One `(prefix, group, advertiser)` ordering key.
pub type RouteKey = (CidrPrefix, AdvertiseGroup, NodeId);
/// One persisted floor: the key, its highest sequence, and whether it is withdrawn.
pub type FloorRow = (RouteKey, u64, bool);

/// Persisted version floors, so a restart cannot resurrect an older advertisement.
pub struct Store {
    path: PathBuf,
}

impl Store {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        if path.as_os_str().is_empty() {
            return Err(Error::Invalid("ROUTE_BAD_STORE_PATH"));
        }
        Ok(Self { path })
    }

    /// A missing file is an empty history, never an error.
    pub fn load(&self) -> Result<Vec<FloorRow>> {
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&self.path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        let mut bytes = Vec::new();
        Read::by_ref(&mut file)
            .take(FLOOR_MAX_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > FLOOR_MAX_BYTES || bytes.len() < 9 {
            return Err(Error::Invalid("ROUTE_FLOOR_STORE_CORRUPT"));
        }
        if &bytes[..4] != FLOOR_MAGIC || bytes[4] != FLOOR_VERSION {
            return Err(Error::Invalid("ROUTE_FLOOR_STORE_CORRUPT"));
        }
        let count = u32::from_be_bytes(bytes[5..9].try_into().expect("fixed count"));
        if count as usize > MAX_FLOORS || bytes.len() != 9 + count as usize * FLOOR_ROW {
            return Err(Error::Invalid("ROUTE_FLOOR_STORE_CORRUPT"));
        }
        let mut rows = Vec::with_capacity(count as usize);
        for index in 0..count as usize {
            let row = &bytes[9 + index * FLOOR_ROW..9 + (index + 1) * FLOOR_ROW];
            let address = match row[0] {
                4 => IpAddr::V4(std::net::Ipv4Addr::from(
                    <[u8; 4]>::try_from(&row[2..6]).expect("fixed address"),
                )),
                6 => IpAddr::V6(std::net::Ipv6Addr::from(
                    <[u8; 16]>::try_from(&row[2..18]).expect("fixed address"),
                )),
                _ => return Err(Error::Invalid("ROUTE_FLOOR_STORE_CORRUPT")),
            };
            let len = row[1];
            let group_len = usize::from(row[18]);
            if !(1..=32).contains(&group_len) {
                return Err(Error::Invalid("ROUTE_FLOOR_STORE_CORRUPT"));
            }
            let group = std::str::from_utf8(&row[19..19 + group_len])
                .map_err(|_| Error::Invalid("ROUTE_FLOOR_STORE_CORRUPT"))?;
            // One row keeps fixed columns, so the padding after the group is never a name.
            let advertiser: NodeId = row[51..83].try_into().expect("fixed advertiser");
            let sequence = u64::from_be_bytes(row[83..91].try_into().expect("fixed sequence"));
            let withdrawn = row[91] & 1 != 0;
            rows.push((
                (
                    CidrPrefix::new(address, len)?,
                    AdvertiseGroup::new(group)?,
                    advertiser,
                ),
                sequence,
                withdrawn,
            ));
        }
        Ok(rows)
    }

    /// Whole-image rewrite; the length check in `load` refuses a partial image.
    pub fn save(&self, rows: impl IntoIterator<Item = FloorRow>) -> Result<()> {
        let mut body = Vec::new();
        let mut count = 0u32;
        for (key, sequence, withdrawn) in rows {
            if count as usize >= MAX_FLOORS {
                break;
            }
            let mut row = Vec::with_capacity(FLOOR_ROW);
            row.push(match key.0.addr() {
                IpAddr::V4(_) => 4,
                IpAddr::V6(_) => 6,
            });
            row.push(key.0.prefix_len());
            match key.0.addr() {
                IpAddr::V4(ip) => row.extend(ip.octets()),
                IpAddr::V6(ip) => row.extend(ip.octets()),
            }
            // The fixed IPv6 address column keeps every row one width.
            row.resize(2 + 16, 0);
            let group = key.1.as_str().as_bytes();
            row.push(group.len() as u8);
            row.extend(group);
            // The group column is fixed width so one row keeps one length.
            row.resize(19 + 32, 0);
            row.extend(key.2);
            row.extend(sequence.to_be_bytes());
            row.push(u8::from(withdrawn));
            debug_assert_eq!(row.len(), FLOOR_ROW);
            body.extend(row);
            count += 1;
        }
        let mut bytes = Vec::with_capacity(9 + body.len());
        bytes.extend(FLOOR_MAGIC);
        bytes.push(FLOOR_VERSION);
        bytes.extend(count.to_be_bytes());
        bytes.extend(body);

        let mut temp = self.path.clone().into_os_string();
        temp.push(".tmp");
        let temp = PathBuf::from(temp);
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        std::fs::rename(&temp, &self.path)?;
        Ok(())
    }
}

impl Node {
    /// Turn on route advertisement handling for this node.
    ///
    /// `store` is opened by the caller only when the declaration can actually record a version
    /// floor, so a node without a `[routing]` declaration never creates a state file.
    pub(crate) fn enable_routing(
        &mut self,
        config: Config,
        store: Option<Store>,
        now: u64,
    ) -> Result<()> {
        if self.routing.is_some() {
            return Err(Error::Invalid("ROUTE_ALREADY_ENABLED"));
        }
        let mut routing = Routes::new(config, self.trust.network, self.boot_id(), now)?;
        if let Some(store) = &store {
            routing.restore_floors(store.load()?);
        }
        self.routing = Some(routing);
        self.routing_store = store;
        self.routing_observe(now);
        self.persist_routing_floors()
    }

    /// Advertisements this node publishes, at most once per configured period.
    pub(crate) fn routing_tick(&mut self, wall: u64, now: u64) -> Result<()> {
        if self.routing.is_none() {
            return Ok(());
        }
        // 本机失去成员资格时必须先签名撤销自己发布的前缀，而不是让它们自然过期。
        let publishing = self.check_member_lease(self.id(), now, false).is_ok();
        let routing = self.routing.as_mut().expect("checked");
        routing.expire(wall, now)?;
        let records = if publishing {
            routing.publish(&self.identity, wall, now)?
        } else {
            routing.withdraw_local(&self.identity, wall)?
        };
        let targets: Vec<_> = self.links(now).into_keys().collect();
        for record in records {
            for peer in &targets {
                // Route advertisements are per-neighbour unicast: a flooding carrier would let
                // a third party relay bytes this node never signed for that recipient.
                let result = self.send_new(
                    *peer,
                    *peer,
                    &Payload::Route {
                        record: record.clone(),
                    },
                    wall,
                    now,
                );
                if result.is_err() {
                    self.stats.control_errors += 1;
                }
            }
        }
        self.routing_observe(now);
        if let Some(routing) = self.routing.as_mut() {
            routing.mark_materialized();
        }
        // 版本下限只在真正变化后写入，且不在逐条接收路径上触碰磁盘。
        self.persist_routing_floors()
    }

    /// Refresh member addresses and neighbour health, then recompute.
    pub(crate) fn routing_observe(&mut self, now: u64) {
        let members: BTreeMap<IpAddr, NodeId> = self
            .address_view()
            .map(|view| {
                view.entries
                    .into_iter()
                    .filter(|entry| entry.kind != bee_core::management::AddressClaimKind::Guest)
                    .map(|entry| (entry.address, entry.node))
                    .collect()
            })
            .unwrap_or_default();
        self.routing_observe_members(members, now);
    }

    /// Reuse an address view the caller already materialized, so one pump allocates it once.
    pub(crate) fn routing_observe_members(&mut self, members: BTreeMap<IpAddr, NodeId>, now: u64) {
        if self.routing.is_none() {
            return;
        }
        let health: Vec<_> = self
            .live(now)
            .into_iter()
            .map(|node| PeerHealth {
                node,
                reachable: true,
                rtt_us: None,
            })
            .collect();
        if let Some(routing) = self.routing.as_mut() {
            routing.observe(members, health, now);
            // A revoked member's advertisements stop resolving immediately, and the retained
            // floor keeps a replay of the withdrawn record from coming back.
            routing.prune(&self.trust, now);
        }
    }

    /// Receive one signed advertisement from a direct neighbour.
    pub(crate) fn receive_route_record(
        &mut self,
        _ingress: NodeId,
        record: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let routing = self
            .routing
            .as_mut()
            .ok_or(Error::Invalid("ROUTING_NOT_ENABLED"))?;
        routing.receive(record, &self.trust, wall, now)?;
        self.routing_observe(now);
        if let Some(routing) = self.routing.as_mut() {
            routing.mark_materialized();
        }
        Ok(())
    }

    /// Whether one inbound packet may be delivered although its source is not the direct
    /// sender's own member address.
    ///
    /// Only a subnet or exit return to a flow this node recently sent may bypass the member
    /// source check, and the deliverer must be the very peer that advertised the route. That
    /// keeps an exit from injecting a public source address this node never talked to.
    pub(crate) fn routing_authorizes_ingress(
        &self,
        ingress: NodeId,
        source: IpAddr,
        destination: IpAddr,
        now: u64,
    ) -> bool {
        self.routing
            .as_ref()
            .is_some_and(|routing| routing.authorizes_return(ingress, source, destination, now))
    }

    /// Record one packet sent through a subnet or an exit default so its return is expected.
    pub(crate) fn routing_note_egress(
        &mut self,
        next: NodeId,
        source: IpAddr,
        destination: IpAddr,
        now: u64,
    ) {
        let Some(routing) = self.routing.as_mut() else {
            return;
        };
        match routing.lookup(destination) {
            ForwardingDecision::Subnet(ad) | ForwardingDecision::ExitNode(ad)
                if ad.advertiser == next =>
            {
                routing.note_return(source, destination, next, now);
            }
            _ => {}
        }
    }

    /// Authorized forwarding decision for one outbound destination.
    pub(crate) fn routing_next_hop(&self, destination: IpAddr) -> Option<RoutingNextHop> {
        self.routing.as_ref()?.next_hop(destination)
    }

    /// Route-level authorization for one packet whose direct member checks may be relaxed.
    ///
    /// A route never replaces the member check for a direct delivery between two member
    /// addresses: only a subnet or exit transit, in the direction the route authorizes, may.
    /// The four relaxed shapes are exactly these, and nothing else qualifies:
    ///
    /// | direction | source | destination | authorized by |
    /// | --- | --- | --- | --- |
    /// | out | a local address | an active routed prefix | that route's next hop is `peer` |
    /// | in (flow) | an active routed prefix | a local address | a return window opened by our own egress to `peer` |
    /// | in (gateway) | `peer`'s own member address | a prefix this node publishes | local `publish` |
    /// | out (gateway) | a prefix this node publishes | `peer`'s own member address | local `publish` |
    ///
    /// The two gateway rows are the subnet work a publishing node exists for. Both require the
    /// *local* publish config, so a remote advertisement's `masquerade` bit can never widen them,
    /// and both name the peer's own member address on the far side, so no third party can use
    /// them to inject a source it does not own.
    pub(crate) fn routing_authorizes_packet(
        &self,
        peer: NodeId,
        outgoing: bool,
        packet: &[u8],
        now: Option<u64>,
    ) -> bool {
        if self.routing.is_none() {
            return false;
        }
        let Ok((source, destination)) = packet_addresses(packet) else {
            return false;
        };
        let Some(view) = self.address_view() else {
            return false;
        };
        let own = self.id();
        let local = |ip: IpAddr| {
            view.entries
                .iter()
                .any(|entry| entry.address == ip && entry.node == own)
        };
        let peer_owns = |ip: IpAddr| {
            view.entries
                .iter()
                .any(|entry| entry.address == ip && entry.node == peer)
        };
        let published = |ip: IpAddr| self.routing_publishes(ip);
        if outgoing {
            if !local(source) {
                // Gateway: the underlay replied, and the answer goes back to the member that asked.
                return gateway_return(source, destination, &local, &peer_owns, &published);
            }
            if local(destination) {
                return false;
            }
            match self.routing_next_hop(destination) {
                Some(RoutingNextHop::Peer(next)) => next == peer,
                Some(RoutingNextHop::LanBypass) | Some(RoutingNextHop::Rejected) | None => false,
            }
        } else {
            if !local(destination) {
                // Gateway: a member asked for something inside a prefix this node publishes.
                return gateway_transit(source, destination, &local, &peer_owns, &published);
            }
            if local(source) {
                return false;
            }
            // A missing clock cannot place the packet inside a return window, so it fails closed.
            now.is_some_and(|now| self.routing_authorizes_ingress(peer, source, destination, now))
        }
    }

    /// Immutable observation for the management API.
    pub fn routing_observation(&self) -> Option<Observation> {
        self.routing.as_ref().map(Routes::observation)
    }

    /// What this routing version contributes to the overlay link, or `None` when routing is off.
    ///
    /// `None` means the node has no routing module at all, so it neither steers nor masquerades
    /// and installs only the member host routes the address view already carries. A node with
    /// routing enabled always gets a plan: a pure client has an empty `masquerade`/`forward` and
    /// only the active prefixes to steer. The returned prefixes are only those the resolution
    /// currently marks active; a route that lost to a conflict or whose advertiser is unreachable
    /// is never installed.
    pub(crate) fn routing_plan(&self) -> Option<&RoutingPlan> {
        self.routing.as_ref().map(Routes::routing_plan)
    }

    /// Whether `destination` is inside a prefix this node publishes, so the kernel forwards it
    /// to the underlay instead of delivering it locally. `false` for a non-gateway.
    pub(crate) fn routing_publishes(&self, destination: IpAddr) -> Option<CidrPrefix> {
        self.routing
            .as_ref()
            .and_then(|routing| routing.routing_publishes(destination))
    }

    /// Current resolution version; queues compare it before sending.
    pub(crate) fn routing_version(&self) -> u64 {
        self.routing.as_ref().map_or(0, Routes::version)
    }

    /// Whether route advertisements are configured for this node.
    pub(crate) fn routing_enabled(&self) -> bool {
        self.routing.is_some()
    }

    pub(crate) fn boot_id(&self) -> [u8; 16] {
        self.enrollment
            .as_ref()
            .map_or_else(|| [1; 16], |state| state.autonomy.boot_id())
    }

    /// Persist the version floors this receiver must not forget across a restart.
    pub(crate) fn persist_routing_floors(&mut self) -> Result<()> {
        let (Some(routing), Some(store)) = (self.routing.as_mut(), self.routing_store.as_ref())
        else {
            return Ok(());
        };
        if !routing.take_dirty() || routing.floors().next().is_none() {
            return Ok(());
        }
        store.save(routing.floors())
    }
}

pub(crate) fn packet_addresses(packet: &[u8]) -> Result<(IpAddr, IpAddr)> {
    bee_core::session::validate_ip(packet)?;
    Ok(if packet[0] >> 4 == 4 {
        (
            IpAddr::V4(std::net::Ipv4Addr::new(
                packet[12], packet[13], packet[14], packet[15],
            )),
            IpAddr::V4(std::net::Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            )),
        )
    } else {
        (
            IpAddr::V6(std::net::Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[8..24]).expect("validated IP"),
            )),
            IpAddr::V6(std::net::Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[24..40]).expect("validated IP"),
            )),
        )
    })
}

#[cfg(test)]
mod tests;
