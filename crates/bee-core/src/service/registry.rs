//! Bounded ServiceDefinition/ServiceInstance bodies and the pure Service Registry state
//! machine.
//!
//! What this module is: exact body codecs, deterministic ServiceID/VIP derivation, and
//! bounded accepted-fact state with per-key sequence floors, same-sequence conflicts,
//! revocations, an endpoint restriction index and snapshot/restore of public facts.
//!
//! Capacity is per item and never a global latch. A revocation at tombstone capacity
//! still denies a known target: its signed frontier fact anchors the overflow denial.
//! An update cannot displace so many anchors that the unanchored tombstone budget is
//! exceeded. The only `unavailable` state comes from persistence (corruption fail closed).
//! Expired endpoint witnesses are pruned explicitly; floors and tombstones never are.
//!
//! What this module is not: it does not probe backends, pick by health or load, bind
//! VIPs, touch TCP, Gossip, the filesystem, ACLs or service store durability. A candidate
//! list is not a health verdict and grants no business permission; the caller must
//! still check Policy/Path and the live connection. `decode_body` validates bytes only,
//! never membership, ownership or authority.
use super::{Kind, Record, array};
use crate::RpcFailure;
use crate::identity::node_id;
use crate::membership::{Members, Ticket};
use crate::{Error, NetworkId, NodeId, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

const SERVICE_ID_DOMAIN: &[u8] = b"mesh-service-id-v1\0";
const DEFINITION_PREFIX: usize = 35;
const DELEGATE_LEN: usize = 34;
const MAX_DELEGATES: usize = 8;
const INSTANCE_LEN: usize = 100;
const INSTANCE_WEIGHT: u16 = 1;

pub const MAX_DEFINITIONS: usize = 64;
pub const MAX_INSTANCES: usize = 256;
pub const MAX_SERVICE_INSTANCES: usize = 16;
pub const MAX_TOMBSTONES: usize = 1024;
pub const MAX_ENDPOINT_BINDINGS: usize = 512;
// At most two frontier proofs per Definition/Instance key can anchor extra revocations.
const MAX_REVOCATION_ROWS: usize = MAX_TOMBSTONES + 2 * (MAX_DEFINITIONS + MAX_INSTANCES);

/// ServiceID: BLAKE3(`mesh-service-id-v1\0` || NetworkID || OwnerPublic || NamespaceKey),
/// first 16 bytes. Self-certifying: no receive order or ACL grants the name.
pub fn service_id(network: NetworkId, owner_public: &[u8; 32], namespace: &[u8; 16]) -> [u8; 16] {
    let mut hash = blake3::Hasher::new();
    hash.update(SERVICE_ID_DOMAIN);
    hash.update(&network);
    hash.update(owner_public);
    hash.update(namespace);
    array(hash.finalize().as_bytes(), 0)
}

/// One canonical Definition delegate: a publisher internal NodeID plus its backend port.
/// Field order matches the wire tuple so the derived `Ord` is byte order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Delegate {
    pub node: NodeId,
    pub port: u16,
}

/// ServiceDefinition body: SID16 | NamespaceKey16 | VirtualPort2 | Count1 |
/// (PublisherNodeID32, TargetPort2)*1..8.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Definition {
    pub service: [u8; 16],
    pub namespace: [u8; 16],
    pub virtual_port: u16,
    pub delegates: Vec<Delegate>,
}

impl Definition {
    /// Encodes and checks count, ports, strict ordering and uniqueness. It cannot check
    /// that `service` belongs to the signing owner: only the signed record supplies that.
    pub fn encode_body(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = Vec::with_capacity(DEFINITION_PREFIX + DELEGATE_LEN * self.delegates.len());
        out.extend_from_slice(&self.service);
        out.extend_from_slice(&self.namespace);
        out.extend_from_slice(&self.virtual_port.to_be_bytes());
        out.push(self.delegates.len() as u8);
        for delegate in &self.delegates {
            out.extend_from_slice(&delegate.node);
            out.extend_from_slice(&delegate.port.to_be_bytes());
        }
        Ok(out)
    }

    /// Exact structure only: length/count, non-zero ports, strict tuple order.
    pub fn decode_body(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < DEFINITION_PREFIX {
            return Err(Error::Service(crate::ServiceError::Decode(
                crate::DecodeError::length("definition body", DEFINITION_PREFIX, bytes.len()),
            )));
        }
        let count = usize::from(bytes[34]);
        if !(1..=MAX_DELEGATES).contains(&count)
            || bytes.len() != DEFINITION_PREFIX + DELEGATE_LEN * count
        {
            let expected = DEFINITION_PREFIX + DELEGATE_LEN * count;
            return Err(Error::Service(crate::ServiceError::Decode(
                crate::DecodeError::length("definition body", expected, bytes.len()),
            )));
        }
        let definition = Self {
            service: array(bytes, 0),
            namespace: array(bytes, 16),
            virtual_port: u16::from_be_bytes(array(bytes, 32)),
            delegates: bytes[DEFINITION_PREFIX..]
                .as_chunks::<DELEGATE_LEN>()
                .0
                .iter()
                .map(|chunk| Delegate {
                    node: array(chunk, 0),
                    port: u16::from_be_bytes(array(chunk, 32)),
                })
                .collect(),
        };
        definition.validate()?;
        Ok(definition)
    }

    fn validate(&self) -> Result<()> {
        if self.service == [0; 16] {
            return Err(Error::Service(crate::ServiceError::Decode(
                crate::DecodeError::ZeroField {
                    field: "service id",
                },
            )));
        }
        for delegate in &self.delegates {
            if delegate.node == [0; 32] {
                return Err(Error::Service(crate::ServiceError::Decode(
                    crate::DecodeError::ZeroField {
                        field: "delegate node",
                    },
                )));
            }
        }
        if !(1..=MAX_DELEGATES).contains(&self.delegates.len()) {
            return Err(Error::Service(crate::ServiceError::Decode(
                crate::DecodeError::OutOfRange {
                    field: "delegate count",
                    actual: self.delegates.len() as u64,
                },
            )));
        }
        if self.virtual_port == 0 {
            return Err(Error::Service(crate::ServiceError::Decode(
                crate::DecodeError::ZeroField {
                    field: "virtual port",
                },
            )));
        }
        if self.delegates.iter().any(|delegate| delegate.port == 0) {
            return Err(Error::Service(crate::ServiceError::Decode(
                crate::DecodeError::ZeroField {
                    field: "delegate port",
                },
            )));
        }
        if self.delegates.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(Error::Service(crate::ServiceError::Decode(
                crate::DecodeError::Unordered { field: "delegates" },
            )));
        }
        Ok(())
    }
}

/// ServiceInstance body, exactly 100 bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instance {
    pub service: [u8; 16],
    pub id: [u8; 16],
    pub definition: [u8; 32],
    pub target: NodeId,
    pub target_port: u16,
    pub weight: u16,
}

impl Instance {
    /// Encodes and checks non-zero IDs/port and the v1 fixed weight of one.
    pub fn encode_body(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = Vec::with_capacity(INSTANCE_LEN);
        out.extend_from_slice(&self.service);
        out.extend_from_slice(&self.id);
        out.extend_from_slice(&self.definition);
        out.extend_from_slice(&self.target);
        out.extend_from_slice(&self.target_port.to_be_bytes());
        out.extend_from_slice(&self.weight.to_be_bytes());
        Ok(out)
    }

    /// Exact 100-byte structure only. No signature, definition, delegate or member check.
    pub fn decode_body(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != INSTANCE_LEN {
            return Err(Error::Service(crate::ServiceError::Decode(
                crate::DecodeError::length("instance body", INSTANCE_LEN, bytes.len()),
            )));
        }
        let instance = Self {
            service: array(bytes, 0),
            id: array(bytes, 16),
            definition: array(bytes, 32),
            target: array(bytes, 64),
            target_port: u16::from_be_bytes(array(bytes, 96)),
            weight: u16::from_be_bytes(array(bytes, 98)),
        };
        instance.validate()?;
        Ok(instance)
    }

    fn validate(&self) -> Result<()> {
        if self.service == [0; 16] {
            return Err(Error::Service(crate::ServiceError::Decode(
                crate::DecodeError::ZeroField {
                    field: "service id",
                },
            )));
        }
        if self.id == [0; 16] {
            return Err(Error::Service(crate::ServiceError::Decode(
                crate::DecodeError::ZeroField {
                    field: "instance id",
                },
            )));
        }
        if self.definition == [0; 32] {
            return Err(Error::Service(crate::ServiceError::Decode(
                crate::DecodeError::ZeroField {
                    field: "definition id",
                },
            )));
        }
        if self.target == [0; 32] {
            return Err(Error::Service(crate::ServiceError::Decode(
                crate::DecodeError::ZeroField {
                    field: "target node",
                },
            )));
        }
        if self.target_port == 0 {
            return Err(Error::Service(crate::ServiceError::Decode(
                crate::DecodeError::ZeroField {
                    field: "target port",
                },
            )));
        }
        // v1 has no weighted balancing; claiming another weight is rejected, not ignored.
        if self.weight != INSTANCE_WEIGHT {
            return Err(Error::Service(crate::ServiceError::Decode(
                crate::DecodeError::InvalidValue {
                    field: "instance weight",
                    reason: "only the unweighted value 1 is defined",
                },
            )));
        }
        Ok(())
    }
}

/// Deterministic IPv4 VIP: 198.18.0.0/16 plus the low 16 bits of the ServiceID.
/// Collision detection and actual binding belong to the caller's VIP manager; this
/// function allocates and binds nothing.
pub fn vip4(service: &[u8; 16]) -> Ipv4Addr {
    Ipv4Addr::new(198, 18, service[14], service[15])
}

/// Deterministic IPv6 VIP: fd6e:6d36::/96 plus the low 32 bits of the ServiceID.
/// Same caller-owned collision/binding rules as `vip4`.
pub fn vip6(service: &[u8; 16]) -> Ipv6Addr {
    let mut octets = [0u8; 16];
    octets[..4].copy_from_slice(&[0xfd, 0x6e, 0x6d, 0x36]);
    octets[12..].copy_from_slice(&service[12..]);
    Ipv6Addr::from(octets)
}

/// Local monotonic deadline for a signed object, in milliseconds. Registry kinds are
/// never permanent, so `u64::MAX` encodes the already-expired case.
fn deadline(record: &Record, wall: u64, now: u64) -> u64 {
    if wall >= record.claims.expires {
        now
    } else {
        now.saturating_add(
            record
                .claims
                .expires
                .saturating_sub(wall)
                .saturating_mul(1000),
        )
    }
}

#[derive(Clone)]
struct Stored<B> {
    id: [u8; 32],
    record: Record,
    ticket: Ticket,
    body: B,
}

/// One logical key: a sequence floor plus its canonical fact and, at most, one other
/// same-sequence proof. No third proof is retained, so the two smallest IDs win.
#[derive(Clone)]
struct Slot<B> {
    floor: u64,
    facts: Vec<Stored<B>>,
    deadline: u64,
    expired: bool,
}

impl<B: Clone> Slot<B> {
    fn new() -> Self {
        Self {
            floor: 0,
            facts: Vec::new(),
            deadline: 0,
            expired: false,
        }
    }

    fn conflict(&self) -> bool {
        self.facts.len() > 1
    }

    /// Facts that would stop being frontier proofs if `fact` were inserted.
    fn displaced_by(&self, fact: &Stored<B>) -> &[Stored<B>] {
        if fact.record.claims.sequence > self.floor {
            &self.facts
        } else if fact.record.claims.sequence == self.floor
            && let [first, second] = self.facts.as_slice()
            && fact.id < second.id
            && fact.id != first.id
        {
            &self.facts[1..]
        } else {
            &[]
        }
    }

    fn insert(&mut self, fact: Stored<B>, wall: u64, now: u64, expired: bool) -> Result<Apply> {
        let sequence = fact.record.claims.sequence;
        match sequence.cmp(&self.floor) {
            std::cmp::Ordering::Less => Err(Error::Service(crate::ServiceError::StaleSequence)),
            std::cmp::Ordering::Equal => {
                if self.facts.iter().any(|known| known.id == fact.id) {
                    // Idempotent replay: never extend the original deadline.
                    return Ok(Apply::Duplicate);
                }
                self.facts.push(fact);
                self.facts.sort_by_key(|known| known.id);
                self.facts.truncate(2);
                self.expired |= expired;
                Ok(Apply::Conflict)
            }
            std::cmp::Ordering::Greater => {
                self.floor = sequence;
                self.deadline = deadline(&fact.record, wall, now);
                self.expired = expired || wall >= fact.record.claims.expires;
                self.facts.clear();
                self.facts.push(fact);
                Ok(Apply::Inserted)
            }
        }
    }

    fn tick(&mut self, wall: u64, now: u64) {
        if now >= self.deadline
            || self
                .facts
                .iter()
                .any(|fact| wall >= fact.record.claims.expires)
        {
            self.expired = true;
        }
    }
}

/// One public accepted fact. `ticket` is the original public membership proof, retained
/// so restore can verify the historical root without reinstating any permission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fact {
    pub record: Record,
    pub ticket: Ticket,
    pub expired: bool,
}

/// Complete public snapshot of Registry facts. Rows come from a protected local store,
/// never from a network interface; they authorize no member, session, path or VIP.
/// `unavailable` is the persistence fail-closed flag: it is reproduced by `restore` and is
/// never set by acceptance, capacity, expiry or pruning.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub unavailable: bool,
    pub definitions: Vec<Fact>,
    pub instances: Vec<Fact>,
    pub revocations: Vec<Fact>,
}

/// Result of accepting one record. `Conflict` keeps both same-sequence proofs.
/// `CapacityDenied` is scoped to the offered object. A full witness index rejects the
/// Instance; a full tombstone table still denies the known revocation target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Apply {
    Inserted,
    Duplicate,
    Conflict,
    Revocation,
    CapacityDenied,
}

/// A selectable instance candidate. It is neither a health report nor a permission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub definition: [u8; 32],
    pub instance: [u8; 32],
    pub target: NodeId,
    pub port: u16,
    /// The Definition's virtual port; the caller owns listener/VIP binding.
    pub virtual_port: u16,
}

/// One endpoint restriction witness: one retained fact for a (target, port, service)
/// tuple plus its monotonic deadline. The retained fact has the longest signed expiry seen
/// for the tuple (smallest object ID on a tie), so a witness is pruned only after every
/// retained claim for that tuple has also passed its signed expiry. `tick` prunes expired
/// witnesses explicitly; this index holds no sequence floor and no tombstone, so pruning
/// it can never reopen an old object.
#[derive(Clone)]
struct EndpointBinding {
    fact: Stored<Instance>,
    deadline: u64,
}

impl EndpointBinding {
    fn live(&self, wall: u64, now: u64) -> bool {
        wall < self.fact.record.claims.expires && now < self.deadline
    }
}

type InstanceKey = ([u8; 16], NodeId, [u8; 16]);
type TombstoneKey = (u8, [u8; 32]);
type BindingKey = (NodeId, u16, [u8; 16]);

/// Pure, bounded Registry state. Expiry does not remove sequence floors or tombstones.
/// If the tombstone table is full, retained frontier proofs can anchor additional
/// revocations; those denials never close the whole Registry. The only global
/// `unavailable` flag comes from restoring a snapshot persistence marked unavailable.
#[derive(Clone)]
pub struct Registry {
    /// Fail-closed flag restored from persistence. Capacity, expiry and pruning never set
    /// it, so a saturated table cannot close selection for unrelated services.
    unavailable: bool,
    network: NetworkId,
    clock: u64,
    definitions: BTreeMap<[u8; 16], Slot<Definition>>,
    instances: BTreeMap<InstanceKey, Slot<Instance>>,
    revoked: BTreeMap<TombstoneKey, Fact>,
    /// Only retained frontier proofs can anchor overflow (historical witnesses expire).
    denied_targets: BTreeMap<TombstoneKey, Fact>,
    /// Anchored regular tombstones can swap with displaced overflow anchors. All other
    /// regular tombstones are historical and must keep their ordinary slots.
    anchored_tombstones: BTreeSet<TombstoneKey>,
    bindings: BTreeMap<BindingKey, EndpointBinding>,
}

impl Registry {
    pub fn new(network: NetworkId) -> Result<Self> {
        if network == [0; 6] {
            return Err(Error::Service(crate::ServiceError::Decode(
                crate::DecodeError::ZeroField {
                    field: "network id",
                },
            )));
        }
        Ok(Self {
            unavailable: false,
            network,
            clock: 0,
            definitions: BTreeMap::new(),
            instances: BTreeMap::new(),
            revoked: BTreeMap::new(),
            denied_targets: BTreeMap::new(),
            anchored_tombstones: BTreeSet::new(),
            bindings: BTreeMap::new(),
        })
    }

    /// True only when `restore` loaded a snapshot persistence marked unavailable. No
    /// capacity, expiry or pruning path can set it.
    pub fn unavailable(&self) -> bool {
        self.unavailable
    }

    /// Live retained service bindings for an endpoint, including revoked but unexpired
    /// facts. Expired witnesses are pruned by `tick`; this is a restriction index, never a
    /// live candidate or permission verdict.
    pub fn endpoint_services(&self, target: NodeId, port: u16) -> Vec<[u8; 16]> {
        self.bindings
            .keys()
            .filter(|(node, bound_port, _)| *node == target && *bound_port == port)
            .map(|(_, _, service)| *service)
            .collect()
    }

    /// Access-control view: a retained instance floor still marks its endpoint as a
    /// service port after its discovery witness expires. The exact definition the
    /// target signed against also keeps its delegated ports scoped to that service;
    /// an unacknowledged definition alone cannot restrict another member's ports.
    pub fn endpoint_restrictions(&self, target: NodeId, port: u16) -> Vec<[u8; 16]> {
        let mut services: BTreeSet<_> = self.endpoint_services(target, port).into_iter().collect();
        services.extend(
            self.instances
                .values()
                .flat_map(|slot| &slot.facts)
                .filter_map(|fact| {
                    let instance = &fact.body;
                    if instance.target != target {
                        return None;
                    }
                    let delegated = self.definitions.get(&instance.service).is_some_and(|slot| {
                        slot.facts.iter().any(|definition| {
                            definition.id == instance.definition
                                && definition
                                    .body
                                    .delegates
                                    .contains(&Delegate { node: target, port })
                        })
                    });
                    (instance.target_port == port || delegated).then_some(instance.service)
                }),
        );
        services.into_iter().collect()
    }

    /// Highest-sequence retained objects, not historical endpoint restrictions or a health verdict.
    pub fn instance_frontier_contains(&self, id: [u8; 32]) -> bool {
        self.instances
            .values()
            .any(|slot| slot.facts.iter().any(|fact| fact.id == id))
    }

    pub fn definition_count(&self) -> usize {
        self.definitions.len()
    }

    pub fn instance_count(&self) -> usize {
        self.instances.len()
    }

    /// Occupancy of the ordinary tombstone budget, excluding anchored overflow.
    pub fn tombstone_count(&self) -> usize {
        self.revoked.len()
    }

    pub fn is_revoked(&self, target_kind: u8, target: &[u8; 32]) -> bool {
        let key = (target_kind, *target);
        self.revoked.contains_key(&key) || self.denied_targets.contains_key(&key)
    }

    /// Advances the monotonic floor, records observed expiry, and explicitly prunes
    /// expired endpoint witnesses. Sequence floors and revocation tombstones are never
    /// pruned. A later wall/monotonic rollback cannot clear an `expired` flag or revive a
    /// pruned witness.
    pub fn tick(&mut self, wall: u64, now: u64) {
        self.clock = self.clock.max(now);
        for slot in self.definitions.values_mut() {
            slot.tick(wall, self.clock);
        }
        for slot in self.instances.values_mut() {
            slot.tick(wall, self.clock);
        }
        let clock = self.clock;
        self.prune_expired_bindings(wall, clock);
    }

    /// Pruning is explicit and narrow: only endpoint witnesses that passed their signed
    /// expiry or monotonic deadline are dropped. `definitions`, `instances` (sequence
    /// floors) and `revoked` (tombstones) are untouched. Returns the number of witnesses
    /// dropped.
    fn prune_expired_bindings(&mut self, wall: u64, now: u64) -> usize {
        let before = self.bindings.len();
        self.bindings.retain(|_, witness| witness.live(wall, now));
        before - self.bindings.len()
    }

    fn current(
        record: &Record,
        members: &Members,
        network: NetworkId,
        wall: u64,
        now: u64,
        require_data: bool,
    ) -> bool {
        record.check_time(wall).is_ok()
            && members
                .get(&node_id(&record.origin), wall, now)
                .is_ok_and(|claim| {
                    claim.network == network
                        && claim.subject == record.origin
                        && claim.revision == record.claims.issuer_revision
                        && (!require_data || claim.data)
                })
    }

    fn proof_current(
        network: NetworkId,
        record: &Record,
        members: &Members,
        wall: u64,
        now: u64,
        require_data: bool,
    ) -> Result<Ticket> {
        record.verify_signature(network)?;
        record.check_time(wall)?;
        let member = members
            .get(&node_id(&record.origin), wall, now)
            .map_err(|_| Error::Rpc(RpcFailure::RegistryIssuerNotCurrent))?;
        if member.network != network
            || member.subject != record.origin
            || member.revision != record.claims.issuer_revision
        {
            return Err(Error::Rpc(RpcFailure::RegistryIssuerNotCurrent));
        }
        if require_data && !member.data {
            return Err(Error::Rpc(RpcFailure::PublisherNotData));
        }
        let ticket = members
            .ticket(&node_id(&record.origin))
            .ok_or(Error::Service(
                crate::ServiceError::RegistryMemberProofRequired,
            ))?
            .clone();
        if record.claims.issued < ticket.claims.not_before
            || record.claims.issued >= ticket.claims.expires
        {
            return Err(Error::Service(crate::ServiceError::IssuedOutsideMembership));
        }
        Ok(ticket)
    }

    /// Accepts one signed Definition, Instance or Registry Revocation. Signature, network,
    /// current member revision, ticket window and object time are always required; body
    /// semantics and authority are checked per kind. Unknown revocation targets return
    /// `UNKNOWN_TARGET` before any tombstone or capacity slot is consumed. A full positive
    /// table rejects that object with `*_CAPACITY`; a full endpoint-witness index or
    /// tombstone table returns `CapacityDenied` for that object only. An update that
    /// would strand too many anchored revocations returns `REVOCATION_ANCHOR_CAPACITY`.
    /// None of them closes the Registry.
    pub fn accept(
        &mut self,
        record: Record,
        members: &Members,
        wall: u64,
        now: u64,
    ) -> Result<Apply> {
        if self.unavailable {
            return Err(Error::Rpc(RpcFailure::RegistryUnavailable));
        }
        let now = now.max(self.clock);
        self.clock = now;
        self.tick(wall, now);
        match record.claims.kind {
            Kind::ServiceDefinition => self.accept_definition(record, members, wall, now),
            Kind::ServiceInstance => self.accept_instance(record, members, wall, now),
            Kind::Revocation => self.accept_revocation(record, members, wall, now),
            _ => Err(Error::Service(crate::ServiceError::NotRegistryObject)),
        }
    }

    fn accept_definition(
        &mut self,
        record: Record,
        members: &Members,
        wall: u64,
        now: u64,
    ) -> Result<Apply> {
        let body = Definition::decode_body(&record.body)?;
        if service_id(self.network, &record.origin, &body.namespace) != body.service {
            return Err(Error::Service(crate::ServiceError::Decode(
                crate::DecodeError::ZeroField {
                    field: "service id",
                },
            )));
        }
        let ticket = Self::proof_current(self.network, &record, members, wall, now, false)?;
        let id = record.id()?;
        if self.is_revoked(6, &id) {
            return Err(Error::Service(crate::ServiceError::Revoked));
        }
        self.put_definition(
            Stored {
                id,
                record,
                ticket,
                body,
            },
            wall,
            now,
            false,
        )
    }

    fn accept_instance(
        &mut self,
        record: Record,
        members: &Members,
        wall: u64,
        now: u64,
    ) -> Result<Apply> {
        let body = Instance::decode_body(&record.body)?;
        if body.target != node_id(&record.origin) {
            return Err(Error::Service(crate::ServiceError::InstanceTargetMismatch));
        }
        let ticket = Self::proof_current(self.network, &record, members, wall, now, true)?;
        let (definition_id, delegated) = {
            let slot = self.definitions.get(&body.service).ok_or(Error::Service(
                crate::ServiceError::InstanceDefinitionUnknown,
            ))?;
            if slot.conflict() || slot.expired || now >= slot.deadline {
                return Err(Error::Service(
                    crate::ServiceError::InstanceDefinitionInvalid,
                ));
            }
            let definition = &slot.facts[0];
            if !Self::current(&definition.record, members, self.network, wall, now, false) {
                return Err(Error::Service(
                    crate::ServiceError::InstanceDefinitionInvalid,
                ));
            }
            if definition.id != body.definition {
                return Err(Error::Rpc(RpcFailure::InstanceDefinitionStale));
            }
            let delegated = definition.body.delegates.contains(&Delegate {
                node: body.target,
                port: body.target_port,
            });
            (definition.id, delegated)
        };
        if !delegated {
            return Err(Error::Rpc(RpcFailure::InstanceNotDelegated));
        }
        let id = record.id()?;
        if self.is_revoked(5, &id) || self.is_revoked(6, &definition_id) {
            return Err(Error::Service(crate::ServiceError::Revoked));
        }
        let key = (body.service, body.target, body.id);
        self.put_instance(
            key,
            Stored {
                id,
                record,
                ticket,
                body,
            },
            wall,
            now,
            false,
        )
    }

    fn accept_revocation(
        &mut self,
        record: Record,
        members: &Members,
        wall: u64,
        now: u64,
    ) -> Result<Apply> {
        let revocation = super::grant::Revocation::decode_body(&record.body)?;
        // Kinds 1..=3 belong to the Guest/Exposure registry; kind 4 is reserved.
        if !matches!(revocation.target_kind, 5 | 6) {
            return Err(Error::Service(crate::ServiceError::NotRegistryRevocation));
        }
        let ticket = Self::proof_current(self.network, &record, members, wall, now, false)?;
        let key = (revocation.target_kind, revocation.target);
        match self.revocation_authorized(key, &record.origin) {
            None => return Err(Error::Rpc(RpcFailure::UnknownTarget)),
            Some(false) => return Err(Error::Rpc(RpcFailure::UnauthorizedRevocation)),
            Some(true) => {}
        }
        if self.is_revoked(key.0, &key.1) {
            return Ok(Apply::Duplicate);
        }
        Ok(self.insert_anchored_revocation(
            key,
            Fact {
                record,
                ticket,
                expired: false,
            },
        ))
    }

    fn insert_anchored_revocation(&mut self, key: TombstoneKey, fact: Fact) -> Apply {
        if self.revoked.len() < MAX_TOMBSTONES {
            self.revoked.insert(key, fact);
            self.anchored_tombstones.insert(key);
            Apply::Revocation
        } else {
            self.denied_targets.insert(key, fact);
            Apply::CapacityDenied
        }
    }

    /// `None` means this target has no frontier proof. A historical endpoint witness
    /// does not anchor a revocation because the witness is pruned at expiry.
    fn revocation_authorized(
        &self,
        (kind, target): TombstoneKey,
        origin: &[u8; 32],
    ) -> Option<bool> {
        match kind {
            5 => {
                let fact = self
                    .instances
                    .values()
                    .flat_map(|slot| &slot.facts)
                    .find(|fact| fact.id == target)?;
                let owner = self.definitions.get(&fact.body.service);
                Some(
                    origin == &fact.record.origin
                        || owner.is_some_and(|slot| origin == &slot.facts[0].record.origin),
                )
            }
            6 => self
                .definitions
                .values()
                .flat_map(|slot| &slot.facts)
                .find(|fact| fact.id == target)
                .map(|fact| origin == &fact.record.origin),
            _ => None,
        }
    }

    fn displaced_anchors<B: Clone>(
        &self,
        kind: u8,
        slot: &Slot<B>,
        fact: &Stored<B>,
    ) -> Result<Vec<TombstoneKey>> {
        let displaced: Vec<_> = slot
            .displaced_by(fact)
            .iter()
            .filter(|old| self.is_revoked(kind, &old.id))
            .map(|old| (kind, old.id))
            .collect();
        if !self.denied_targets.is_empty() && displaced.len() > self.anchored_tombstones.len() {
            // The Store requires every signed revocation to stay. Reject this update
            // instead of dropping a denial or pinning an expired endpoint witness.
            return Err(Error::Rpc(RpcFailure::RevocationAnchorCapacity));
        }
        Ok(displaced)
    }

    fn retire_anchors(&mut self, displaced: Vec<TombstoneKey>) {
        for key in &displaced {
            self.anchored_tombstones.remove(key);
        }
        for key in displaced {
            if let Some(fact) = self.denied_targets.remove(&key) {
                // Give the now-historical denial a regular slot and move a still-anchored
                // tombstone into overflow. Neither signed row changes or leaves the Store.
                let spare = self
                    .anchored_tombstones
                    .pop_first()
                    .expect("checked budget");
                let anchored = self.revoked.remove(&spare).expect("regular anchor");
                self.denied_targets.insert(spare, anchored);
                self.revoked.insert(key, fact);
            }
        }
    }

    fn put_definition(
        &mut self,
        fact: Stored<Definition>,
        wall: u64,
        now: u64,
        expired: bool,
    ) -> Result<Apply> {
        let service = fact.body.service;
        if let Some(slot) = self.definitions.get(&service) {
            let displaced = self.displaced_anchors(6, slot, &fact)?;
            let apply = self
                .definitions
                .get_mut(&service)
                .expect("existing slot")
                .insert(fact, wall, now, expired)?;
            self.retire_anchors(displaced);
            return Ok(apply);
        }
        if self.definitions.len() >= MAX_DEFINITIONS {
            return Err(Error::Rpc(RpcFailure::DefinitionCapacity));
        }
        let mut slot = Slot::new();
        let apply = slot.insert(fact, wall, now, expired)?;
        self.definitions.insert(slot.facts[0].body.service, slot);
        Ok(apply)
    }

    fn put_instance(
        &mut self,
        key: InstanceKey,
        fact: Stored<Instance>,
        wall: u64,
        now: u64,
        expired: bool,
    ) -> Result<Apply> {
        let displaced = if let Some(slot) = self.instances.get(&key) {
            if fact.record.claims.sequence < slot.floor {
                return Err(Error::Service(crate::ServiceError::StaleSequence));
            }
            if fact.record.claims.sequence == slot.floor
                && slot.facts.iter().any(|known| known.id == fact.id)
            {
                // Idempotent replay: never extend a deadline and never recreate a witness
                // that expiry or pruning already removed.
                return Ok(Apply::Duplicate);
            }
            self.displaced_anchors(5, slot, &fact)?
        } else {
            if self.instances.len() >= MAX_INSTANCES {
                return Err(Error::Rpc(RpcFailure::InstanceCapacity));
            }
            if self
                .instances
                .keys()
                .filter(|existing| existing.0 == key.0)
                .count()
                >= MAX_SERVICE_INSTANCES
            {
                return Err(Error::Rpc(RpcFailure::ServiceInstanceCapacity));
            }
            Vec::new()
        };
        let binding = (fact.body.target, fact.body.target_port, fact.body.service);
        // Acceptance always has `wall < expires`, so this only skips snapshot rows that are
        // already expired: restore must never rebuild a dead witness. Revoked but
        // unexpired witnesses are retained as restrictions.
        if !expired && wall < fact.record.claims.expires {
            if !self.bindings.contains_key(&binding) && self.bindings.len() >= MAX_ENDPOINT_BINDINGS
            {
                // Scoped denial: a new endpoint witness does not fit, so this Instance is
                // denied while every retained binding, floor and tombstone stays usable.
                return Ok(Apply::CapacityDenied);
            }
            let witness = EndpointBinding {
                deadline: deadline(&fact.record, wall, now),
                fact: fact.clone(),
            };
            self.bindings
                .entry(binding)
                .and_modify(|known| {
                    // Keep the longest-lived fact for this tuple so a shorter-lived older
                    // fact cannot be pruned while a live claim for the tuple remains.
                    let candidate = (
                        witness.fact.record.claims.expires,
                        std::cmp::Reverse(witness.fact.id),
                    );
                    let current = (
                        known.fact.record.claims.expires,
                        std::cmp::Reverse(known.fact.id),
                    );
                    if candidate > current {
                        *known = witness.clone();
                    }
                })
                .or_insert(witness);
        }
        let apply = self
            .instances
            .entry(key)
            .or_insert_with(Slot::new)
            .insert(fact, wall, now, expired)?;
        self.retire_anchors(displaced);
        Ok(apply)
    }

    /// A live, conflict-free signed definition; this is discovery, not connection permission.
    pub fn definition(
        &mut self,
        service: &[u8; 16],
        members: &Members,
        wall: u64,
        now: u64,
    ) -> Option<([u8; 32], Definition)> {
        self.tick(wall, now);
        if self.unavailable {
            return None;
        }
        let slot = self.definitions.get(service)?;
        if slot.conflict() || slot.expired || now.max(self.clock) >= slot.deadline {
            return None;
        }
        let fact = &slot.facts[0];
        if self.is_revoked(6, &fact.id)
            || !Self::current(
                &fact.record,
                members,
                self.network,
                wall,
                now.max(self.clock),
                false,
            )
        {
            return None;
        }
        Some((fact.id, fact.body.clone()))
    }

    /// Deterministic candidate list for a ServiceID. It excludes conflicts, stale
    /// Definition hashes, revoked targets, expired deadlines and signers that are no
    /// longer current (or are no longer DATA publishers). It does not probe health,
    /// balance load, bind a VIP or authorize business traffic.
    pub fn candidates(
        &mut self,
        service: &[u8; 16],
        members: &Members,
        wall: u64,
        now: u64,
    ) -> Vec<Candidate> {
        let now = now.max(self.clock);
        self.clock = now;
        self.tick(wall, now);

        if self.unavailable {
            return Vec::new();
        }
        let Some(definition) = self.definitions.get(service) else {
            return Vec::new();
        };
        if definition.conflict() || definition.expired || now >= definition.deadline {
            return Vec::new();
        }
        let definition = &definition.facts[0];
        if wall >= definition.record.claims.expires
            || !Self::current(&definition.record, members, self.network, wall, now, false)
            || self.is_revoked(6, &definition.id)
        {
            return Vec::new();
        }

        let mut candidates = Vec::new();
        for (key, slot) in &self.instances {
            if key.0 != *service || slot.conflict() || slot.expired || now >= slot.deadline {
                continue;
            }
            let fact = &slot.facts[0];
            if wall >= fact.record.claims.expires
                || fact.body.definition != definition.id
                || self.is_revoked(5, &fact.id)
                || !Self::current(&fact.record, members, self.network, wall, now, true)
                || !definition.body.delegates.contains(&Delegate {
                    node: fact.body.target,
                    port: fact.body.target_port,
                })
            {
                continue;
            }
            candidates.push(Candidate {
                definition: definition.id,
                instance: fact.id,
                target: fact.body.target,
                port: fact.body.target_port,
                virtual_port: definition.body.virtual_port,
            });
        }
        candidates
    }

    /// Public facts, including both same-sequence conflict proofs and observed expiry.
    pub fn snapshot(&self) -> Snapshot {
        let mut snapshot = Snapshot {
            unavailable: self.unavailable,
            ..Snapshot::default()
        };
        for slot in self.definitions.values() {
            for fact in &slot.facts {
                snapshot.definitions.push(Fact {
                    record: fact.record.clone(),
                    ticket: fact.ticket.clone(),
                    expired: slot.expired,
                });
            }
        }
        for slot in self.instances.values() {
            for fact in &slot.facts {
                snapshot.instances.push(Fact {
                    record: fact.record.clone(),
                    ticket: fact.ticket.clone(),
                    expired: slot.expired,
                });
            }
        }
        let current: std::collections::BTreeSet<_> = self
            .instances
            .values()
            .flat_map(|slot| slot.facts.iter().map(|fact| fact.id))
            .collect();
        for witness in self.bindings.values() {
            // Only live witnesses are retained, so a witness-only row is never expired.
            if !current.contains(&witness.fact.id) {
                snapshot.instances.push(Fact {
                    record: witness.fact.record.clone(),
                    ticket: witness.fact.ticket.clone(),
                    expired: false,
                });
            }
        }
        if self.denied_targets.is_empty() {
            snapshot.revocations.extend(self.revoked.values().cloned());
        } else {
            let mut revocations: Vec<_> = self.revoked.iter().chain(&self.denied_targets).collect();
            revocations.sort_unstable_by_key(|(key, _)| *key);
            snapshot
                .revocations
                .extend(revocations.into_iter().map(|(_, fact)| fact.clone()));
        }
        snapshot
    }

    fn restore_proof(
        network: NetworkId,
        members: &Members,
        record: &Record,
        ticket: &Ticket,
    ) -> Result<()> {
        record.verify_signature(network)?;
        members.verify_historical_ticket(ticket, record.claims.issued)?;
        if ticket.claims.network != network
            || ticket.claims.subject != record.origin
            || ticket.claims.revision != record.claims.issuer_revision
            || ticket.claims.revoked
        {
            return Err(Error::Service(crate::ServiceError::RestoreProof));
        }
        Ok(())
    }

    /// Restores public rows from a protected local store. Every row is re-checked against
    /// the fixed Authority roots through `Members::verify_historical_ticket`; current
    /// membership is deliberately NOT restored and is re-evaluated by acceptance and
    /// selection. Positive facts do not grant Members/Noise/Path, and negative tombstones
    /// grant no authority. Up to `MAX_TOMBSTONES` revocations may lack a frontier target
    /// (a newer object may have replaced it). Extra revocations require a retained,
    /// authorized target. No row order or expiry bit distinguishes the two budgets.
    ///
    /// Instance sequence floors, conflict proofs and tombstones are rebuilt even when the
    /// row is expired, but an expired instance never recreates an EndpointBinding witness:
    /// dead restrictions are not resurrected by persistence. A snapshot that needs more
    /// live witnesses than the index can hold is a corruption and is rejected whole. The
    /// only whole-Registry `unavailable` latch is the persistence flag carried in the
    /// snapshot, and it stays closed.
    pub fn restore(
        network: NetworkId,
        members: &Members,
        snapshot: Snapshot,
        wall: u64,
        now: u64,
    ) -> Result<Self> {
        let mut registry = Self::new(network)?;
        registry.clock = now;
        registry.unavailable = snapshot.unavailable;
        if snapshot.definitions.len() > 2 * MAX_DEFINITIONS
            || snapshot.instances.len() > 2 * MAX_INSTANCES + MAX_ENDPOINT_BINDINGS
            || snapshot.revocations.len() > MAX_REVOCATION_ROWS
        {
            return Err(Error::Service(crate::ServiceError::RegistryRestoreCapacity));
        }

        for fact in snapshot.definitions {
            let Fact {
                record,
                ticket,
                expired,
            } = fact;
            Self::restore_proof(network, members, &record, &ticket)?;
            if record.claims.kind != Kind::ServiceDefinition {
                return Err(Error::Service(crate::ServiceError::RestoreMalformed));
            }
            let body = Definition::decode_body(&record.body)?;
            if service_id(network, &record.origin, &body.namespace) != body.service {
                return Err(Error::Service(crate::ServiceError::Decode(
                    crate::DecodeError::ZeroField {
                        field: "service id",
                    },
                )));
            }
            let id = record.id()?;
            if registry
                .definitions
                .get(&body.service)
                .is_some_and(|slot| slot.floor != record.claims.sequence)
            {
                // A protected snapshot holds one sequence per logical key; mixing them
                // would silently move a floor down.
                return Err(Error::Service(crate::ServiceError::RestoreFloor));
            }
            let stored = Stored {
                id,
                record,
                ticket,
                body,
            };
            if registry.put_definition(stored, wall, now, expired)? == Apply::Duplicate {
                return Err(Error::Service(crate::ServiceError::RestoreMalformed));
            }
        }

        let mut instances = snapshot.instances;
        instances.sort_by_key(|fact| (fact.record.claims.sequence, fact.record.origin));
        // A protected snapshot cannot need more live witnesses than one process could
        // retain. If it does, `put_instance` denies the excess and the whole snapshot is
        // rejected rather than silently dropping restrictions.
        for fact in instances {
            let Fact {
                record,
                ticket,
                expired,
            } = fact;
            Self::restore_proof(network, members, &record, &ticket)?;
            if record.claims.kind != Kind::ServiceInstance {
                return Err(Error::Service(crate::ServiceError::RestoreMalformed));
            }
            let body = Instance::decode_body(&record.body)?;
            if body.target != node_id(&record.origin) {
                return Err(Error::Service(crate::ServiceError::InstanceTargetMismatch));
            }
            let id = record.id()?;
            let key = (body.service, body.target, body.id);
            let stored = Stored {
                id,
                record,
                ticket,
                body,
            };
            match registry.put_instance(key, stored, wall, now, expired)? {
                Apply::Duplicate => {
                    return Err(Error::Service(crate::ServiceError::RestoreMalformed));
                }
                Apply::CapacityDenied => {
                    return Err(Error::Service(crate::ServiceError::RegistryRestoreCapacity));
                }
                _ => {}
            }
        }

        let frontier_proofs = registry
            .definitions
            .values()
            .map(|slot| slot.facts.len())
            .chain(registry.instances.values().map(|slot| slot.facts.len()))
            .sum::<usize>();
        if snapshot.revocations.len() > MAX_TOMBSTONES + frontier_proofs {
            return Err(Error::Service(crate::ServiceError::RegistryRestoreCapacity));
        }
        let mut anchored = BTreeMap::new();
        for fact in snapshot.revocations {
            let Fact { record, ticket, .. } = &fact;
            Self::restore_proof(network, members, record, ticket)?;
            if record.claims.kind != Kind::Revocation {
                return Err(Error::Service(crate::ServiceError::RestoreMalformed));
            }
            let revocation = super::grant::Revocation::decode_body(&record.body)?;
            if !matches!(revocation.target_kind, 5 | 6) {
                return Err(Error::Service(crate::ServiceError::RestoreMalformed));
            }
            let key = (revocation.target_kind, revocation.target);
            if registry.revoked.contains_key(&key) || anchored.contains_key(&key) {
                return Err(Error::Service(crate::ServiceError::RestoreMalformed));
            }
            match registry.revocation_authorized(key, &record.origin) {
                None => {
                    if registry.revoked.len() == MAX_TOMBSTONES {
                        return Err(Error::Service(crate::ServiceError::RegistryRestoreCapacity));
                    }
                    registry.revoked.insert(key, fact);
                }
                Some(false) => return Err(Error::Rpc(RpcFailure::UnauthorizedRevocation)),
                Some(true) => {
                    anchored.insert(key, fact);
                }
            }
        }
        // Fill the regular table with unanchored rows first; assign the remaining
        // slots by target key regardless of the Store's ObjectID sort order.
        for (key, fact) in anchored {
            registry.insert_anchored_revocation(key, fact);
        }
        Ok(registry)
    }
}

#[cfg(test)]
mod tests;
