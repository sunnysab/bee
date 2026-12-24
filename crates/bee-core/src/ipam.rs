//! ADDR address claims and the bounded, pure IPAM view.
//!
//! What this is: the canonical Node-signed claim, its signature and authority checks, a
//! pure observation/conflict/renumbering machine scoped to exactly one
//! `(Network, Realm)`, dual-stack deterministic candidates and a local image codec.
//!
//! What this is not: no file, thread, socket, TUN, kernel route, Controller, DATA,
//! Noise, Counter, Label, HopAuth or Replay state. Nothing here proves global
//! uniqueness: the observation window is a partition heuristic, so a short partition can
//! still yield two ACTIVE claims that converge only after the views merge. Only a
//! conflict-free ACTIVE entry belongs in a versioned address view; the caller owns the
//! immutable snapshot, the withdraw-then-add ordering and the disk slots.
//!
//! The ADR's "fixed 372 bytes" total was an arithmetic slip: its own frozen field list
//! sums to 246 and no 100-byte extension is defined, so [`CLAIM_LEN`] is 246.
//!
//! A Guest claim is keyed by node, pool, family *and* its verified capability reference
//! ([`guest_proof`]), so one Guest keeps up to four independent dual-stack leases. Claim
//! bytes and claim schema stay unchanged: only a Guest `authority_proof` moved from a
//! Root grant to that cap reference.

use crate::RpcFailure;

use crate::identity::{Identity, node_id};
use crate::management::{
    self, ALLOCATE_ADDRESSES, ALLOCATE_OWN_ADDRESS, AddressClaimId, AddressClaimKind, GovernanceError, OpId, PoolId,
    PoolKind, PoolView, RealmId, Scope,
};
use crate::prefix::Prefix;
use crate::service::channel::VerifiedGuestContext;
use crate::{DecodeError, Error, NetworkId, NodeId, Result};
use ed25519_dalek::{Signature, VerifyingKey};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Exact signed claim size: the frozen field list, not the ADR's inconsistent total.
pub const CLAIM_LEN: usize = 246;
/// Bytes covered by the signature (everything before the signature).
const CLAIM_BODY: usize = CLAIM_LEN - 64;
const CLAIM_MAGIC: [u8; 4] = *b"ADDR";
/// The claim schema stays 1; the Guest change only reinterprets `authority_proof`.
const SCHEMA: u16 = 1;
/// Local image format; its schema includes the signed-Grant bound of a Guest floor.
const STORE_MAGIC: [u8; 4] = *b"IPAM";
const STORE_SCHEMA: u16 = 3;
const CLAIM_SIGN_DOMAIN: &[u8] = b"mesh-address-claim-v1\0";
const CLAIM_ID_DOMAIN: &[u8] = b"mesh-address-claim-id-v1\0";
const CANDIDATE_DOMAIN: &[u8] = b"mesh-address-candidate-v1\0";
const GUEST_PROOF_DOMAIN: &[u8] = b"mesh-guest-address-authority-v1\0";
const GUEST_ADDRESS_PROOF_DOMAIN: &[u8] = b"mesh-guest-address-authority-v2\0";
const GUEST_STATIC_CLAIM_DOMAIN: &[u8] = b"mesh-guest-static-claim-version-v1\0";
/// A GuestGrant carries at most four capabilities, so at most four cap references.
const MAX_CAP_INDEX: usize = 4;

/// Distinct ACTIVE Guest owners, not the number of dual-stack entries.
pub const MAX_ACTIVE_GUEST: usize = 32;
/// Locally verified Guest lease facts: one per cap of at most 32 distinct Guests. An
/// expired lease is reclaimed instead of retained, so it never occupies this budget.
pub const MAX_LEASES: usize = MAX_ACTIVE_GUEST * MAX_CAP_INDEX;
/// Renumbering attempts per `(node, pool, family)`; exhaustion stops instead of looping.
pub const MAX_ATTEMPTS: u8 = 16;
/// Minimum conflict-free observation window before an address becomes ACTIVE.
pub const OBSERVE_MS: u64 = 2000;
/// Hard cap for one local image.
pub const MAX_STORE: usize = 512 * 1024;

// IPAM 存储格式的固定字段与两个 u16 计数。静态声明从治理状态恢复，
// 在运行时与签名声明占用相同的记录预算，但不重复写入本地镜像。
const STORE_FIXED: usize = 4 + 2 + 6 + 32 + 16 + 8 + 8 + 2 + 2;
const FLOOR_BYTES: usize = 32 + 16 + 1 + 32 + 8 + 32 + 1 + 8;
const RECORD_BYTES: usize = CLAIM_LEN + 1 + 8;
pub const MAX_STATIC_RESERVATIONS_PER_REALM: usize = (MAX_STORE - STORE_FIXED) / RECORD_BYTES;
const _: () = assert!((MAX_STORE - STORE_FIXED) / FLOOR_BYTES <= u16::MAX as usize);
const _: () = assert!(MAX_STATIC_RESERVATIONS_PER_REALM <= u16::MAX as usize);

fn store_size(floors: usize, records: usize) -> usize {
    STORE_FIXED + floors * FLOOR_BYTES + records * RECORD_BYTES
}

/// VIP space owned by Service Registry ServiceIDs; a normal pool never overlaps it.
const VIP4: Cidr = Cidr(Prefix::covering(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 16));
const VIP6: Cidr = Cidr(Prefix::covering(
    IpAddr::V6(Ipv6Addr::new(0xfd6e, 0x6d36, 0, 0, 0, 0, 0, 0)),
    96,
));

/// 地址授权依据。成员使用治理操作 ID，访客使用按授权和能力序号派生的摘要。
/// 解释证明时必须同时检查声明类型和对应的授权记录。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct AuthorityProof([u8; 32]);

impl AuthorityProof {
    const EMPTY: Self = Self([0; 32]);

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn operation(self) -> OpId {
        OpId::from_bytes(self.0)
    }
}

impl From<OpId> for AuthorityProof {
    fn from(id: OpId) -> Self {
        Self(*id.as_bytes())
    }
}

/// 节点为地址声明签名的字段，不含签名者公钥和签名。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressClaimFields {
    pub network: NetworkId,
    pub realm: RealmId,
    pub pool: PoolId,
    pub node: NodeId,
    pub address: IpAddr,
    pub kind: AddressClaimKind,
    pub policy_epoch: u64,
    pub generation: u64,
    pub valid_until: u64,
    pub authority_proof: AuthorityProof,
}

/// 节点签名的 ADDR 地址声明，是否可用仍由治理状态和冲突仲裁决定。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressClaim {
    pub network: NetworkId,
    pub realm: RealmId,
    pub pool: PoolId,
    pub node: NodeId,
    pub address: IpAddr,
    pub kind: AddressClaimKind,
    pub policy_epoch: u64,
    pub generation: u64,
    pub valid_until: u64,
    pub authority_proof: AuthorityProof,
    pub author_public: [u8; 32],
    pub signature: [u8; 64],
}

impl AddressClaim {
    pub fn fields(&self) -> AddressClaimFields {
        AddressClaimFields {
            network: self.network,
            realm: self.realm,
            pool: self.pool,
            node: self.node,
            address: self.address,
            kind: self.kind,
            policy_epoch: self.policy_epoch,
            generation: self.generation,
            valid_until: self.valid_until,
            authority_proof: self.authority_proof,
        }
    }

    /// Signs and re-validates, so a trusted host cannot seal a structural violation.
    pub fn signed(identity: &Identity, fields: AddressClaimFields) -> Result<Self> {
        let mut claim = Self {
            network: fields.network,
            realm: fields.realm,
            pool: fields.pool,
            node: fields.node,
            address: fields.address,
            kind: fields.kind,
            policy_epoch: fields.policy_epoch,
            generation: fields.generation,
            valid_until: fields.valid_until,
            authority_proof: fields.authority_proof,
            author_public: identity.public(),
            signature: [0; 64],
        };
        claim.signature = identity.sign(&claim.input()?);
        Ok(claim)
    }

    /// Exact 246 bytes; trailing, truncated or unknown-schema input is rejected.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != CLAIM_LEN {
            return Err(DecodeError::length("address claim", CLAIM_LEN, bytes.len()).into());
        }
        if bytes[..4] != CLAIM_MAGIC {
            return Err(DecodeError::InvalidMagic { field: "address claim" }.into());
        }
        let schema = u16::from_be_bytes(fixed(&bytes[4..6]));
        if schema != SCHEMA {
            return Err(DecodeError::OutOfRange {
                field: "address claim schema",
                actual: u64::from(schema),
            }
            .into());
        }
        let address = match bytes[76] {
            4 => {
                if bytes[77..89].iter().any(|byte| *byte != 0) {
                    return Err(Error::Decode(DecodeError::InvalidValue {
                        field: "claim IPv4 address",
                        reason: "nonzero padding",
                    }));
                }
                IpAddr::V4(Ipv4Addr::new(bytes[89], bytes[90], bytes[91], bytes[92]))
            }
            6 => IpAddr::V6(Ipv6Addr::from(fixed::<16>(&bytes[77..93]))),
            _ => {
                return Err(Error::Decode(DecodeError::OutOfRange {
                    field: "claim address family",
                    actual: u64::from(bytes[76]),
                }));
            }
        };
        let claim = Self {
            network: fixed(&bytes[6..12]),
            realm: RealmId::try_from(fixed::<16>(&bytes[12..28]))?,
            pool: PoolId::try_from(fixed::<16>(&bytes[28..44]))?,
            node: fixed(&bytes[44..76]),
            address,
            kind: kind(bytes[93])?,
            policy_epoch: u64::from_be_bytes(fixed(&bytes[94..102])),
            generation: u64::from_be_bytes(fixed(&bytes[102..110])),
            valid_until: u64::from_be_bytes(fixed(&bytes[110..118])),
            authority_proof: AuthorityProof(fixed(&bytes[118..150])),
            author_public: fixed(&bytes[150..182]),
            signature: fixed(&bytes[182..246]),
        };
        claim.check()?;
        Ok(claim)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = self.body()?;
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    /// Structural validity plus the author signature over the exact signed bytes.
    pub fn verify(&self) -> Result<()> {
        let key = VerifyingKey::from_bytes(&self.author_public)
            .map_err(|_| Error::Rpc(RpcFailure::ManagementBadAuthorKey))?;
        let signature = Signature::from_bytes(&self.signature);
        key.verify_strict(&self.input()?, &signature)
            .map_err(|_| Error::Rpc(RpcFailure::ManagementBadSignature))
    }

    /// BLAKE3 over the id domain and the complete signed claim, signature included.
    pub fn id(&self) -> Result<AddressClaimId> {
        let mut hash = blake3::Hasher::new();
        hash.update(CLAIM_ID_DOMAIN);
        hash.update(&self.encode()?);
        AddressClaimId::try_from(*hash.finalize().as_bytes())
    }

    fn body(&self) -> Result<Vec<u8>> {
        self.check()?;
        let mut out = Vec::with_capacity(CLAIM_BODY);
        out.extend_from_slice(&CLAIM_MAGIC);
        out.extend_from_slice(&SCHEMA.to_be_bytes());
        out.extend_from_slice(&self.network);
        out.extend_from_slice(self.realm.as_bytes());
        out.extend_from_slice(self.pool.as_bytes());
        out.extend_from_slice(&self.node);
        out.extend_from_slice(&address_bytes(self.address));
        out.push(self.kind as u8);
        out.extend_from_slice(&self.policy_epoch.to_be_bytes());
        out.extend_from_slice(&self.generation.to_be_bytes());
        out.extend_from_slice(&self.valid_until.to_be_bytes());
        out.extend_from_slice(self.authority_proof.as_bytes());
        out.extend_from_slice(&self.author_public);
        Ok(out)
    }

    fn input(&self) -> Result<Vec<u8>> {
        let mut input = CLAIM_SIGN_DOMAIN.to_vec();
        input.extend(self.body()?);
        Ok(input)
    }

    fn check(&self) -> Result<()> {
        if self.network == [0; 6] {
            return Err(Error::Decode(DecodeError::ZeroField { field: "network" }));
        }
        if self.node == [0; 32] {
            return Err(Error::Decode(DecodeError::ZeroField { field: "claim node" }));
        }
        if self.author_public == [0; 32] {
            return Err(Error::Decode(DecodeError::ZeroField { field: "claim author" }));
        }
        if self.authority_proof == AuthorityProof::EMPTY {
            return Err(Error::Decode(DecodeError::ZeroField {
                field: "claim authority proof",
            }));
        }
        if !matches!(self.kind, AddressClaimKind::Dynamic | AddressClaimKind::Guest) {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "address claim kind",
                reason: "unsupported claim kind",
            }));
        }
        if self.generation == 0 {
            return Err(Error::Decode(DecodeError::ZeroField {
                field: "claim generation",
            }));
        }
        if self.valid_until == 0 {
            return Err(Error::Decode(DecodeError::ZeroField { field: "claim expiry" }));
        }
        validate_address(self.address)
    }
}

fn kind(byte: u8) -> Result<AddressClaimKind> {
    match byte {
        1 => Ok(AddressClaimKind::Static),
        2 => Ok(AddressClaimKind::Dynamic),
        3 => Ok(AddressClaimKind::Guest),
        4 => Ok(AddressClaimKind::Vip),
        _ => Err(Error::Decode(DecodeError::InvalidValue {
            field: "address claim kind",
            reason: "unsupported claim kind",
        })),
    }
}

fn fixed<const N: usize>(bytes: &[u8]) -> [u8; N] {
    bytes.try_into().expect("length checked")
}

fn address_bytes(address: IpAddr) -> [u8; 17] {
    let mut out = [0; 17];
    match address {
        IpAddr::V4(v4) => {
            out[0] = 4;
            out[13..17].copy_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out[0] = 6;
            out[1..17].copy_from_slice(&v6.octets());
        }
    }
    out
}

fn family(address: &IpAddr) -> u8 {
    match address {
        IpAddr::V4(_) => 4,
        IpAddr::V6(_) => 6,
    }
}

fn member_allocation_permission(mask: u16) -> Option<u16> {
    if mask & ALLOCATE_OWN_ADDRESS == ALLOCATE_OWN_ADDRESS {
        Some(ALLOCATE_OWN_ADDRESS)
    } else if mask & ALLOCATE_ADDRESSES == ALLOCATE_ADDRESSES {
        Some(ALLOCATE_ADDRESSES)
    } else {
        None
    }
}

/// One canonical network prefix. Overlap and realm policies live in [`validate_pool`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr(Prefix);

impl Cidr {
    pub fn new(address: IpAddr, prefix_len: u8) -> Result<Self> {
        Prefix::new(address, prefix_len)
            .map(Self)
            .ok_or(Error::Decode(DecodeError::InvalidValue {
                field: "address pool prefix",
                reason: "noncanonical or unsupported prefix",
            }))
    }

    pub fn address(&self) -> IpAddr {
        self.0.addr()
    }

    pub fn prefix_len(&self) -> u8 {
        self.0.prefix_len()
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        self.0.contains(address)
    }

    /// Two pools of one realm may not overlap; different realms never do.
    pub fn overlaps(&self, other: &Cidr) -> bool {
        self.0.overlaps(&other.0)
    }

    /// Network/broadcast are excluded for IPv4; the subnet base is excluded for IPv6.
    /// `/31` keeps both addresses (RFC 3021) and `/32` is its only address.
    pub fn usable(&self, address: IpAddr) -> bool {
        let Some((start, count)) = self.span() else {
            return false;
        };
        match (self.address(), address) {
            (IpAddr::V4(_), IpAddr::V4(host)) => {
                let bits = u128::from(u32::from(host));
                bits >= start && bits - start < count
            }
            (IpAddr::V6(_), IpAddr::V6(host)) => {
                let bits = u128::from(host);
                bits >= start && bits - start < count
            }
            _ => false,
        }
    }

    /// Deterministic mapping inside the usable span; never walks the address space.
    fn candidate(&self, digest: &[u8; 32]) -> Result<IpAddr> {
        let (start, count) = self.span().ok_or(Error::Decode(DecodeError::InvalidValue {
            field: "address pool prefix",
            reason: "noncanonical or unsupported prefix",
        }))?;
        let offset = start + u128::from_be_bytes(fixed::<16>(&digest[..16])) % count;
        match self.address() {
            IpAddr::V4(_) => Ok(IpAddr::V4(Ipv4Addr::from(offset as u32))),
            IpAddr::V6(_) => Ok(IpAddr::V6(Ipv6Addr::from(offset))),
        }
    }

    fn span(&self) -> Option<(u128, u128)> {
        let len = self.prefix_len();
        match self.address() {
            IpAddr::V4(v4) => {
                let base = u128::from(u32::from(v4));
                match len {
                    32 => Some((base, 1)),
                    31 => Some((base, 2)),
                    _ => Some((base + 1, (1u128 << (32 - len)) - 2)),
                }
            }
            IpAddr::V6(v6) => {
                let base = u128::from(v6);
                let size = 1u128.checked_shl(u32::from(128 - len))?;
                if len >= 127 {
                    Some((base, size))
                } else {
                    Some((base + 1, size - 1))
                }
            }
        }
    }
}

/// A submitted in-memory pool. For an ordinary Dynamic claim `authority_proof` must be a
/// current Root grant of `allocate_own_address` or `allocate_addresses` on exactly this
/// pool; for a Guest claim it is that cap's [`guest_proof`] reference instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Allocation {
    pub pool: PoolId,
    pub authority_proof: AuthorityProof,
}

/// Local candidate selection only; neither the preference nor its strictness is sent to peers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DynamicPreference {
    pub preferred: Option<IpAddr>,
    pub strict: bool,
}

struct Proposal {
    guest: Option<NodeId>,
    preference: DynamicPreference,
    valid_until: u64,
}

/// 检查规范前缀、VIP 重叠和 IPv6 ULA 范围。域内池间冲突由 validate_pools 检查。
pub fn validate_pool(address: IpAddr, prefix_len: u8) -> Result<Cidr> {
    let cidr = Cidr::new(address, prefix_len)?;
    validate_address(address)?;
    match address {
        IpAddr::V4(_) => {
            if cidr.overlaps(&VIP4) {
                return Err(Error::Rpc(RpcFailure::VipConflict));
            }
        }
        IpAddr::V6(v6) => {
            if prefix_len < 48 {
                return Err(Error::Decode(DecodeError::InvalidValue {
                    field: "address pool prefix",
                    reason: "noncanonical or unsupported prefix",
                }));
            }
            if !ula(&v6) {
                return Err(Error::Decode(DecodeError::InvalidValue {
                    field: "IPv6 pool",
                    reason: "address must be unique local",
                }));
            }
            if cidr.overlaps(&VIP6) {
                return Err(Error::Rpc(RpcFailure::VipConflict));
            }
        }
    }
    Ok(cidr)
}

/// 同一地址域内按网段起点排序。若有重叠，至少一对相邻网段重叠。
pub fn validate_pools(pools: &[PoolView]) -> Result<()> {
    let mut ranges = Vec::with_capacity(pools.len());
    for pool in pools {
        ranges.push((pool.realm, validate_pool(pool.address, pool.prefix_len)?));
    }
    ranges.sort_unstable_by_key(|(realm, cidr)| (*realm, cidr.address()));
    for pair in ranges.windows(2) {
        let (realm, cidr) = pair[0];
        let (next_realm, next) = pair[1];
        if realm == next_realm && cidr.overlaps(&next) {
            return Err(Error::Rpc(RpcFailure::Conflict));
        }
    }
    Ok(())
}

/// A fresh RFC 4193 `/48` from the operating system CSPRNG; never derived from identities.
pub fn random_ula48() -> Result<(Ipv6Addr, u8)> {
    let bytes = crate::random::<5>()?;
    let mut octets = [0u8; 16];
    octets[0] = 0xfd;
    octets[1..6].copy_from_slice(&bytes);
    Ok((Ipv6Addr::from(octets), 48))
}

fn ula(address: &Ipv6Addr) -> bool {
    address.octets()[0] == 0xfd
}

pub(crate) fn validate_address(address: IpAddr) -> Result<()> {
    match address {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast() || v4.is_loopback() || v4.is_link_local() {
                return Err(Error::Decode(DecodeError::InvalidValue {
                    field: "IPAM address",
                    reason: "address is not usable for allocation",
                }));
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() || !ula(&v6) {
                return Err(Error::Decode(DecodeError::InvalidValue {
                    field: "IPAM address",
                    reason: "address is not usable for allocation",
                }));
            }
        }
    }
    Ok(())
}

/// A Guest cap reference: BLAKE3 over its own domain plus network, GrantID and cap index.
/// Domain separation keeps a cap reference from ever passing for a Root-sealed grant.
pub fn guest_proof(network: NetworkId, grant: [u8; 32], index: usize) -> Result<AuthorityProof> {
    if network == [0; 6] || grant == [0; 32] || index >= MAX_CAP_INDEX {
        return Err(Error::Decode(DecodeError::InvalidValue {
            field: "guest proof",
            reason: "invalid network, grant, or capability index",
        }));
    }
    let mut hash = blake3::Hasher::new();
    hash.update(GUEST_PROOF_DOMAIN);
    hash.update(&network);
    hash.update(&grant);
    hash.update(&[index as u8]);
    Ok(AuthorityProof(*hash.finalize().as_bytes()))
}

/// 节点级 Guest 地址声明的 authority proof；与旧 Grant/cap 域分离。
pub fn guest_address_proof(network: NetworkId, guest_public: &[u8; 32], pool: PoolId) -> Result<AuthorityProof> {
    let subject = crate::l3::SubjectIdentity::guest(network, *guest_public)?;
    if pool.as_bytes().iter().all(|byte| *byte == 0) {
        return Err(Error::Decode(DecodeError::ZeroField {
            field: "guest address pool",
        }));
    }
    let mut hash = blake3::Hasher::new();
    hash.update(GUEST_ADDRESS_PROOF_DOMAIN);
    hash.update(&network);
    hash.update(&subject.id());
    hash.update(pool.as_bytes());
    Ok(AuthorityProof(*hash.finalize().as_bytes()))
}

fn guest_static_claim_id(claim: &AddressClaim) -> Result<AddressClaimId> {
    let mut hash = blake3::Hasher::new();
    hash.update(GUEST_STATIC_CLAIM_DOMAIN);
    hash.update(&claim.network);
    hash.update(claim.realm.as_bytes());
    hash.update(claim.pool.as_bytes());
    hash.update(&claim.node);
    hash.update(&address_bytes(claim.address));
    hash.update(&claim.generation.to_be_bytes());
    hash.update(&claim.valid_until.to_be_bytes());
    hash.update(&claim.policy_epoch.to_be_bytes());
    hash.update(claim.authority_proof.as_bytes());
    AddressClaimId::try_from(*hash.finalize().as_bytes())
}

/// Local address lifecycle. `Conflict` is terminal for a static reservation until
/// governance releases or replaces the competing reservation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Phase {
    Unassigned = 1,
    Proposed = 2,
    Tentative = 3,
    Active = 4,
    Conflict = 5,
    Renumbering = 6,
    Released = 7,
    Expired = 8,
}

impl Phase {
    /// Authority and time are gone; the address may be reallocated.
    fn terminal(self) -> bool {
        matches!(self, Self::Released | Self::Expired | Self::Unassigned)
    }

    /// Still belongs to the address view or contends for one.
    fn live(self) -> bool {
        matches!(self, Self::Proposed | Self::Tentative | Self::Active | Self::Conflict)
    }

    fn code(self) -> u8 {
        self as u8
    }

    fn decode(byte: u8) -> Result<Self> {
        match byte {
            1 => Ok(Self::Unassigned),
            2 => Ok(Self::Proposed),
            3 => Ok(Self::Tentative),
            4 => Ok(Self::Active),
            5 => Ok(Self::Conflict),
            6 => Ok(Self::Renumbering),
            7 => Ok(Self::Released),
            8 => Ok(Self::Expired),
            _ => Err(Error::Decode(DecodeError::InvalidValue {
                field: "address phase",
                reason: "unknown phase",
            })),
        }
    }
}

/// Minimal public projection of one retained record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub id: AddressClaimId,
    pub node: NodeId,
    pub pool: PoolId,
    pub address: IpAddr,
    pub kind: AddressClaimKind,
    /// The Guest cap reference, or the Root grant of an ordinary Dynamic claim; a static
    /// reservation carries its governance op.
    pub authority_proof: AuthorityProof,
    pub generation: u64,
    pub policy_epoch: u64,
    pub valid_until: u64,
    pub phase: Phase,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    node: NodeId,
    pool: PoolId,
    family: u8,
    /// Guest cap reference; always zero for an ordinary Dynamic or a static key.
    proof: AuthorityProof,
}

impl Key {
    fn of(claim: &AddressClaim) -> Self {
        Self {
            node: claim.node,
            pool: claim.pool,
            family: family(&claim.address),
            proof: if claim.kind == AddressClaimKind::Guest {
                claim.authority_proof
            } else {
                AuthorityProof::EMPTY
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    Signed,
    Static,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Floor {
    generation: u64,
    id: AddressClaimId,
    attempt: u8,
    /// Immutable signed-Grant bound of a proof-scoped Guest floor: the `GuestLease`
    /// expiry every claim of that cap stays at or below. `0` means no bound, so legacy
    /// and ordinary floors are never reclaimed, exactly like the ADR's safety floors.
    bound: u64,
}

#[derive(Clone, Copy, Debug)]
struct Slot {
    id: AddressClaimId,
    claim: AddressClaim,
    source: Source,
    phase: Phase,
    deadline: u64,
}

impl Slot {
    fn entry(&self) -> Entry {
        Entry {
            id: self.id,
            node: self.claim.node,
            pool: self.claim.pool,
            address: self.claim.address,
            kind: self.claim.kind,
            authority_proof: self.claim.authority_proof,
            generation: self.claim.generation,
            policy_epoch: self.claim.policy_epoch,
            valid_until: self.claim.valid_until,
            phase: self.phase,
        }
    }
}

/// A finite Guest lease minted from a completed, verified Guest context. It is not a
/// proof of possession and not membership; `fields` stay private so no arbitrary
/// constructor exists. One lease covers exactly one cap reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuestLease {
    network: NetworkId,
    node: NodeId,
    principal: management::PrincipalId,
    resource: management::ResourceId,
    /// Locally narrowed finite lease: the minimum of the signed Grant, the allocator's
    /// ticket, the GuestPolicy and any Consent. It bounds every claim of the cap and
    /// may retire before the Grant itself does.
    expires: u64,
    /// The immutable signed Grant expiry itself. It is the same for every lease of one
    /// cap reference and never depends on a renewed member or policy, so only it can
    /// prove that the whole cap, and its proof-scoped floor, are time-dead.
    grant_expires: u64,
    proof: AuthorityProof,
}

impl GuestLease {
    pub fn from_context(context: &VerifiedGuestContext, wall: u64, now: u64) -> Result<Self> {
        let (network, node, principal, resource, expires) = context.allocation_lease(wall, now)?;
        let proof = guest_proof(context.network_id(), context.grant_id(), context.cap_index())?;
        Self::from_verified(
            network,
            node,
            principal,
            resource.try_into()?,
            (expires, context.signed_grant_expiry()),
            proof,
        )
    }

    /// Crate-private: only the Core Guest state mints this, after the complete service and management
    /// capability checks, so bare fields can never pass for a Root Guest authority.
    pub(crate) fn from_verified(
        network: NetworkId,
        node: NodeId,
        principal: management::PrincipalId,
        resource: management::ResourceId,
        (expires, grant_expires): (u64, u64),
        proof: AuthorityProof,
    ) -> Result<Self> {
        if network == [0; 6]
            || node == [0; 32]
            || principal == management::PrincipalId([0; 32])
            || proof == AuthorityProof::EMPTY
            || expires == 0
            || expires == u64::MAX
            || grant_expires == 0
            || grant_expires == u64::MAX
            || expires > grant_expires
        {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "guest lease",
                reason: "invalid or inconsistent lease",
            }));
        }
        Ok(Self {
            network,
            node,
            principal,
            resource,
            expires,
            grant_expires,
            proof,
        })
    }

    pub fn node(&self) -> NodeId {
        self.node
    }

    pub fn proof(&self) -> AuthorityProof {
        self.proof
    }

    pub fn allocator(&self) -> management::PrincipalId {
        self.principal
    }

    pub fn resource(&self) -> management::ResourceId {
        self.resource
    }

    pub fn expires(&self) -> u64 {
        self.expires
    }

    /// The immutable signed Grant expiry; the floor bound of this cap reference.
    pub fn grant_expires(&self) -> u64 {
        self.grant_expires
    }
}

/// 单地址精确读取结果：只包含本次已验证目标所需的主体与地址代次。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuestAddress {
    pub subject: crate::l3::SubjectIdentity,
    pub address: IpAddr,
    pub generation: u64,
    pub policy_epoch: u64,
    pub valid_until: u64,
    pub fixed: bool,
}

/// 一条节点级 Guest 动态声明在当前 IPAM 状态下的投影。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuestDeclarationStatus {
    pub declaration: management::GuestAddressView,
    pub phase: Option<Phase>,
    pub address: Option<IpAddr>,
    pub effective_address: Option<IpAddr>,
}

/// 某个本机签发者当前持有的节点级动态 Guest 租约。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuestDynamicLease {
    pub guest_public: [u8; 32],
    pub pool: PoolId,
    pub phase: Phase,
    pub valid_until: u64,
}

/// Pure, bounded IPAM for exactly one `(Network, Realm)`. Nothing is evicted to make
/// room: capacity fails closed and terminal phases keep their generation floors. Only a
/// proof-scoped Guest floor past its immutable signed-Grant bound is reclaimed.
#[derive(Clone)]
pub struct State {
    network: NetworkId,
    owner: NodeId,
    realm: RealmId,
    /// Wall-clock high-water mark; an observed expiry never revives on a clock rollback.
    wall: u64,
    /// Monotonic millisecond high-water mark, used for observation deadlines.
    clock: u64,
    clock_base: u64,
    /// Bumped only when a record, terminal state, observation state or live address view changes.
    revision: u64,
    claims: BTreeMap<AddressClaimId, Slot>,
    floors: BTreeMap<Key, Floor>,
    /// Keyed by cap reference, so two caps of one Guest never share a lease fact.
    leases: BTreeMap<AuthorityProof, GuestLease>,
}

impl State {
    pub fn new(network: NetworkId, owner: NodeId, realm: RealmId) -> Result<Self> {
        if network == [0; 6] {
            return Err(Error::Decode(DecodeError::ZeroField { field: "network" }));
        }
        if owner == [0; 32] {
            return Err(Error::Decode(DecodeError::ZeroField { field: "IPAM owner" }));
        }
        Ok(Self {
            network,
            owner,
            realm,
            wall: 0,
            clock: 0,
            clock_base: 0,
            revision: 1,
            claims: BTreeMap::new(),
            floors: BTreeMap::new(),
            leases: BTreeMap::new(),
        })
    }

    pub fn network(&self) -> NetworkId {
        self.network
    }

    /// The locally configured node this view belongs to.
    pub fn owner_id(&self) -> NodeId {
        self.owner
    }

    pub fn realm(&self) -> RealmId {
        self.realm
    }

    /// Changes only with a real record, terminal, observation or live-view change, so a
    /// caller can skip re-encoding an unchanged image after a plain clock tick.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn entries(&self) -> Vec<Entry> {
        let mut entries: Vec<Entry> = self.claims.values().map(Slot::entry).collect();
        entries.sort_by_key(|entry| (entry.address, entry.id));
        entries
    }

    /// Conflict-free, currently authorized ACTIVE entries: the only address view input.
    pub fn active(&self) -> Vec<Entry> {
        self.entries()
            .into_iter()
            .filter(|entry| entry.phase == Phase::Active)
            .collect()
    }

    /// 返回按地址和声明 ID 排序的活动非 Guest 项。只要有一项无法验证唯一归属，
    /// 就拒绝整个视图。有效的 Guest 声明也参与判重。
    pub fn validated_member_entries_at(&self, governance: &management::State, wall: u64) -> Option<Vec<Entry>> {
        if governance.is_unavailable() {
            return None;
        }
        let wall = wall.max(self.wall);
        let mut entries = Vec::new();
        let mut owners = HashMap::new();
        for slot in self.claims.values().filter(|slot| slot.phase == Phase::Active) {
            // 活动成员项先进入候选视图，再统一核对归属，避免跳过无效项后发布部分视图。
            if slot.claim.kind != AddressClaimKind::Guest {
                entries.push(slot.entry());
            }
            if self.slot_authorized_at(slot, governance, wall) {
                owners
                    .entry(slot.claim.address)
                    .and_modify(|owner| *owner = None)
                    .or_insert(Some(slot.claim.node));
            }
        }
        if entries
            .iter()
            .any(|entry| owners.get(&entry.address) != Some(&Some(entry.node)))
        {
            return None;
        }
        entries.sort_by_key(|entry| (entry.address, entry.id));
        Some(entries)
    }

    fn guest_static_declaration(
        &self,
        claim: &AddressClaim,
        governance: &management::State,
        wall: u64,
    ) -> Option<management::GuestAddressView> {
        if claim.kind != AddressClaimKind::Guest || claim.realm != self.realm || claim.valid_until <= wall {
            return None;
        }
        if !governance
            .pool(&claim.pool)
            .is_some_and(|pool| pool.realm == self.realm && pool.kind == management::PoolKind::Guest)
        {
            return None;
        }
        governance.guest_addresses().into_iter().find(|declaration| {
            declaration.realm == self.realm
                && declaration.pool == claim.pool
                && declaration.guest_address == Some(claim.address)
                && declaration.generation == claim.generation
                && declaration.valid_until == claim.valid_until
                && declaration.valid_until > wall
                && node_id(&declaration.guest_public) == claim.node
                && guest_address_proof(self.network, &declaration.guest_public, declaration.pool)
                    .is_ok_and(|proof| proof == claim.authority_proof)
        })
    }

    fn guest_dynamic_declaration(
        &self,
        claim: &AddressClaim,
        governance: &management::State,
        wall: u64,
    ) -> Option<management::GuestAddressView> {
        if claim.kind != AddressClaimKind::Guest || claim.realm != self.realm || claim.valid_until <= wall {
            return None;
        }
        if !governance
            .pool(&claim.pool)
            .is_some_and(|pool| pool.realm == self.realm && pool.kind == management::PoolKind::Guest)
        {
            return None;
        }
        governance.guest_addresses().into_iter().find(|declaration| {
            declaration.realm == self.realm
                && declaration.pool == claim.pool
                && declaration.guest_address.is_none()
                && declaration.valid_until >= claim.valid_until
                && declaration.valid_until > wall
                && declaration.generation <= claim.generation
                && node_id(&declaration.guest_public) == claim.node
                && guest_address_proof(self.network, &declaration.guest_public, declaration.pool)
                    .is_ok_and(|proof| proof == claim.authority_proof)
        })
    }

    fn guest_proposal_declaration(
        &self,
        node: NodeId,
        pool: PoolId,
        proof: AuthorityProof,
        governance: &management::State,
        wall: u64,
    ) -> Option<management::GuestAddressView> {
        if governance.is_unavailable() {
            return None;
        }
        if !governance
            .pool(&pool)
            .is_some_and(|pool| pool.realm == self.realm && pool.kind == management::PoolKind::Guest)
        {
            return None;
        }
        governance.guest_addresses().into_iter().find(|declaration| {
            declaration.realm == self.realm
                && declaration.pool == pool
                && declaration.guest_address.is_none()
                && declaration.valid_until > wall
                && node_id(&declaration.guest_public) == node
                && guest_address_proof(self.network, &declaration.guest_public, pool)
                    .is_ok_and(|expected| expected == proof)
        })
    }

    /// 判断一条签名声明是否由当前节点级 Guest 动态声明授权（不涉及旧 per-cap Grant）。
    pub fn guest_claim_matches_declaration(
        &self,
        claim: &AddressClaim,
        governance: &management::State,
        wall: u64,
    ) -> bool {
        self.guest_dynamic_declaration(claim, governance, wall).is_some()
    }

    /// 本机签发的节点级 Guest 动态租约；只返回仍匹配当前动态声明且处于活动、
    /// 待定或冲突阶段的 claim，供续期与显式分配判定。
    pub fn guest_dynamic_leases(
        &self,
        author_public: &[u8; 32],
        governance: &management::State,
        wall: u64,
    ) -> Vec<GuestDynamicLease> {
        if governance.is_unavailable() {
            return Vec::new();
        }
        let wall = wall.max(self.wall);
        self.claims
            .values()
            .filter_map(|slot| {
                if slot.claim.kind != AddressClaimKind::Guest
                    || slot.claim.author_public != *author_public
                    || !matches!(
                        slot.phase,
                        Phase::Proposed | Phase::Tentative | Phase::Active | Phase::Renumbering | Phase::Conflict
                    )
                {
                    return None;
                }
                let declaration = self.guest_dynamic_declaration(&slot.claim, governance, wall)?;
                Some(GuestDynamicLease {
                    guest_public: declaration.guest_public,
                    pool: declaration.pool,
                    phase: slot.phase,
                    valid_until: slot.claim.valid_until,
                })
            })
            .collect()
    }

    /// 节点级 Guest 声明及本机当前地址阶段；仅用于有权限的管理诊断。
    pub fn guest_declaration_statuses(&self, governance: &management::State, wall: u64) -> Vec<GuestDeclarationStatus> {
        if governance.is_unavailable() {
            return Vec::new();
        }
        let wall = wall.max(self.wall);
        let mut statuses = Vec::new();
        for declaration in governance.guest_addresses() {
            if declaration.realm != self.realm {
                continue;
            }
            let expected = guest_address_proof(self.network, &declaration.guest_public, declaration.pool).ok();
            let node = crate::identity::node_id(&declaration.guest_public);
            let mut phase: Option<Phase> = None;
            let mut address: Option<IpAddr> = None;
            let mut effective_address: Option<IpAddr> = None;
            for slot in self.claims.values() {
                if slot.claim.kind != AddressClaimKind::Guest
                    || slot.claim.node != node
                    || slot.claim.pool != declaration.pool
                    || expected != Some(slot.claim.authority_proof)
                    || slot.claim.valid_until <= wall
                    || !matches!(
                        slot.phase,
                        Phase::Proposed | Phase::Tentative | Phase::Active | Phase::Renumbering | Phase::Conflict
                    )
                {
                    continue;
                }
                if let Some(fixed) = declaration.guest_address
                    && slot.claim.address != fixed
                {
                    continue;
                }
                let rank = |phase: Phase| match phase {
                    Phase::Active => 6,
                    Phase::Renumbering => 5,
                    Phase::Tentative => 4,
                    Phase::Proposed => 3,
                    Phase::Conflict => 2,
                    _ => 1,
                };
                if phase.is_none_or(|current| rank(slot.phase) > rank(current)) {
                    phase = Some(slot.phase);
                    address = Some(slot.claim.address);
                }
                if slot.phase == Phase::Active
                    && self.slot_authorized_at(slot, governance, wall)
                    && effective_address.is_none()
                {
                    effective_address = Some(slot.claim.address);
                }
            }
            statuses.push(GuestDeclarationStatus {
                declaration,
                phase,
                address,
                effective_address,
            });
        }
        statuses
    }

    /// 精确读取一个地址对应的 ACTIVE、受治理 Guest 目标；不存在、冲突或未授权统一返回 None。
    pub fn guest_address_at(&self, address: IpAddr, governance: &management::State, wall: u64) -> Option<GuestAddress> {
        if governance.is_unavailable() {
            return None;
        }
        let wall = wall.max(self.wall);
        let mut found = None;
        for slot in self.claims.values() {
            if slot.phase != Phase::Active
                || slot.claim.kind != AddressClaimKind::Guest
                || slot.claim.address != address
                || slot.claim.valid_until <= wall
            {
                continue;
            }
            let declaration = match slot.source {
                Source::Static => self.guest_static_declaration(&slot.claim, governance, wall)?,
                Source::Signed => self.guest_dynamic_declaration(&slot.claim, governance, wall)?,
            };
            if !self.slot_authorized_at(slot, governance, wall) {
                continue;
            }
            let subject = crate::l3::SubjectIdentity::guest(self.network, declaration.guest_public).ok()?;
            let value = GuestAddress {
                subject,
                address,
                generation: slot.claim.generation,
                policy_epoch: slot.claim.policy_epoch,
                valid_until: slot.claim.valid_until,
                fixed: slot.source == Source::Static,
            };
            if found.is_some() {
                return None;
            }
            found = Some(value);
        }
        found
    }

    /// Exactly one ACTIVE owner for the address, or nothing.
    pub fn owner(&self, address: IpAddr) -> Option<NodeId> {
        let mut found = None;
        for slot in self
            .claims
            .values()
            .filter(|slot| slot.phase == Phase::Active && slot.claim.address == address)
        {
            if found.is_some() {
                return None;
            }
            found = Some(slot.claim.node);
        }
        found
    }

    pub fn owner_at(&self, address: IpAddr, governance: &management::State, wall: u64) -> Option<NodeId> {
        self.owner_slot_at(address, governance, wall)
            .map(|slot| slot.claim.node)
    }

    /// 直接从活动声明选取该地址族中最小的有效成员地址，避免为单次查询复制并排序全表。
    pub fn member_address_at(
        &self,
        node: NodeId,
        ipv6: bool,
        governance: &management::State,
        wall: u64,
    ) -> Option<IpAddr> {
        self.claims
            .values()
            .filter(|slot| {
                slot.phase == Phase::Active
                    && slot.claim.node == node
                    && slot.claim.address.is_ipv6() == ipv6
                    && slot.claim.kind != AddressClaimKind::Guest
            })
            .map(|slot| slot.claim.address)
            .filter(|address| self.member_owner_at(*address, governance, wall) == Some(node))
            .min()
    }

    /// 查询活动且经当前治理授权的非 Guest 成员地址所有者。
    pub fn member_owner_at(&self, address: IpAddr, governance: &management::State, wall: u64) -> Option<NodeId> {
        self.owner_slot_at(address, governance, wall)
            .filter(|slot| slot.claim.kind != AddressClaimKind::Guest)
            .map(|slot| slot.claim.node)
    }

    fn owner_slot_at(&self, address: IpAddr, governance: &management::State, wall: u64) -> Option<&Slot> {
        if governance.is_unavailable() {
            return None;
        }
        let wall = wall.max(self.wall);
        let mut matches = self.claims.values().filter(|slot| {
            slot.phase == Phase::Active
                && slot.claim.address == address
                && self.slot_authorized_at(slot, governance, wall)
        });
        let first = matches.next()?;
        matches.next().is_none().then_some(first)
    }

    fn slot_authorized_at(&self, slot: &Slot, governance: &management::State, wall: u64) -> bool {
        slot.claim.valid_until > wall
            && match slot.source {
                Source::Signed => self.authority(&slot.claim, governance, wall).is_ok(),
                Source::Static if slot.claim.kind == AddressClaimKind::Guest => {
                    self.guest_static_declaration(&slot.claim, governance, wall).is_some()
                }
                Source::Static => governance
                    .member(&slot.claim.node, wall)
                    .is_some_and(|member| member.data),
            }
    }

    pub fn signed_claims(&self) -> Vec<AddressClaim> {
        self.claims
            .values()
            .filter(|slot| slot.source == Source::Signed && !slot.phase.terminal())
            .map(|slot| slot.claim)
            .collect()
    }

    /// Replaces the locally verified Guest leases; peers never supply these. A duplicate
    /// cap reference or a lease of another network is rejected whole. A lease past its
    /// own finite expiry is reclaimed instead of installed: it can never authorize a
    /// claim again and must not occupy the bounded lease budget.
    pub fn set_guest_leases(&mut self, leases: Vec<GuestLease>) -> Result<()> {
        let mut replaced = BTreeMap::new();
        let mut nodes = BTreeSet::new();
        for lease in leases {
            if lease.network != self.network || lease.expires == 0 {
                return Err(Error::Decode(DecodeError::InvalidValue {
                    field: "guest lease",
                    reason: "invalid or inconsistent lease",
                }));
            }
            if lease.expires <= self.wall {
                continue;
            }
            nodes.insert(lease.node);
            if replaced.insert(lease.proof, lease).is_some() {
                return Err(Error::Decode(DecodeError::InvalidValue {
                    field: "guest lease",
                    reason: "invalid or inconsistent lease",
                }));
            }
        }
        if replaced.len() > MAX_LEASES || nodes.len() > MAX_ACTIVE_GUEST {
            return Err(Error::Capacity(crate::CapacityError::GuestLeases));
        }
        if replaced != self.leases {
            self.revision = self.revision.wrapping_add(1);
            self.leases = replaced;
        }
        Ok(())
    }

    /// The one ACTIVE dual-stack pair of exactly this verified cap reference. Another
    /// cap's address, a fallback and any ordinary Node route are never returned: a
    /// missing or contested family is pending, not guessed.
    pub fn guest_addresses(
        &self,
        proof: AuthorityProof,
        node: NodeId,
        allocator: management::PrincipalId,
        governance: &management::State,
        wall: u64,
    ) -> Result<(Ipv4Addr, Ipv6Addr)> {
        let wall = wall.max(self.wall);
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for slot in self.claims.values() {
            if slot.phase != Phase::Active
                || slot.claim.kind != AddressClaimKind::Guest
                || slot.claim.authority_proof != proof
                || slot.claim.node != node
                || management::principal_id(&slot.claim.author_public) != allocator
                || slot.claim.valid_until <= wall
                || self.authority(&slot.claim, governance, wall).is_err()
            {
                continue;
            }
            match slot.claim.address {
                IpAddr::V4(address) => v4.push(address),
                IpAddr::V6(address) => v6.push(address),
            }
        }
        match (v4.as_slice(), v6.as_slice()) {
            ([v4], [v6]) => Ok((*v4, *v6)),
            _ => Err(Error::Rpc(RpcFailure::ManagementGuestAddressPending)),
        }
    }

    /// Verifies signature and authority, then takes a bounded slot. A repeated claim is
    /// idempotent; a stale generation or a same-generation rewrite is rejected.
    pub fn accept(&mut self, claim: AddressClaim, governance: &management::State, wall: u64, now: u64) -> Result<()> {
        if governance.is_unavailable() {
            return Err(Error::Governance(GovernanceError::Unavailable));
        }
        self.wall = self.wall.max(wall);
        self.clock = self.clock.max(self.clock_base.saturating_add(now));
        claim.verify()?;
        if claim.network != self.network || claim.network != governance.network() {
            return Err(Error::ManagementState(crate::ManagementStateError::NetworkMismatch));
        }
        self.authority(&claim, governance, self.wall)?;
        let id = claim.id()?;
        if let Some(known) = self.claims.get(&id) {
            return if known.claim == claim {
                Ok(())
            } else {
                Err(Error::Ipam(crate::IpamError::ClaimConflict))
            };
        }
        let key = Key::of(&claim);
        if governance.claims().iter().any(|entry| {
            entry.kind.is_static()
                && entry.valid_until > self.wall
                && entry.realm == claim.realm
                && ((entry.node == claim.node && entry.pool == claim.pool) || entry.address == claim.address)
        }) || governance.guest_addresses().iter().any(|entry| {
            entry.valid_until > self.wall
                && entry.realm == claim.realm
                && entry.guest_address.is_some()
                && (entry.guest_address == Some(claim.address)
                    || (node_id(&entry.guest_public) == claim.node && entry.pool == claim.pool))
        }) {
            return Err(Error::Ipam(crate::IpamError::StaticPinned));
        }
        let floor = self.floors.get(&key).copied();
        if let Some(floor) = floor {
            if claim.generation < floor.generation {
                return Err(Error::Ipam(crate::IpamError::StaleGeneration));
            }
            if claim.generation == floor.generation && floor.id != id {
                return Err(Error::Ipam(crate::IpamError::GenerationEquivocation));
            }
        }
        let floors = self.floors.len() + usize::from(floor.is_none());
        if store_size(floors, self.claims.len() + 1) > MAX_STORE {
            return Err(Error::Capacity(crate::CapacityError::AddressState));
        }
        if !self.live_owner(claim.node, claim.kind) && self.live_owner_count(claim.kind) >= limit_of(claim.kind) {
            return Err(Error::Capacity(crate::CapacityError::AddressOwners));
        }
        // A successor supersedes earlier pending claims. Only an unchanged ACTIVE
        // predecessor can keep serving until the new generation is ACTIVE.
        let withdrawn: Vec<AddressClaimId> = self
            .claims
            .values()
            .filter(|slot| {
                Key::of(&slot.claim) == key
                    && slot.source == Source::Signed
                    && slot.phase.live()
                    && (slot.phase != Phase::Active
                        || slot.claim.address != claim.address
                        || slot.claim.policy_epoch != claim.policy_epoch)
            })
            .map(|slot| slot.id)
            .collect();
        for id in withdrawn {
            self.set(id, Phase::Released, 0);
        }
        // 节点级 Guest 声明以声明期限作为 floor 界限；旧 per-cap Guest 仍以签名 Grant
        // 的不可变到期时间作为界限，二者不互相解释。
        let lease_bound = if claim.kind == AddressClaimKind::Guest {
            if let Some(declaration) = self.guest_dynamic_declaration(&claim, governance, self.wall) {
                declaration.valid_until
            } else {
                self.leases
                    .get(&claim.authority_proof)
                    .map_or(0, |lease| lease.grant_expires)
            }
        } else {
            0
        };
        let bound = match floor {
            Some(floor) if floor.bound == 0 => 0,
            Some(floor) => floor.bound.max(lease_bound),
            None => lease_bound,
        };
        self.floors.insert(
            key,
            Floor {
                generation: claim.generation,
                id,
                attempt: floor.map_or(0, |floor| floor.attempt),
                bound,
            },
        );
        self.claims.insert(
            id,
            Slot {
                id,
                claim,
                source: Source::Signed,
                phase: Phase::Proposed,
                deadline: 0,
            },
        );
        self.revision = self.revision.wrapping_add(1);
        self.refresh(governance, self.wall, now)
    }

    /// Recomputes statics, expiry, withdrawal, conflicts and the ACTIVE view.
    pub fn tick(&mut self, governance: &management::State, wall: u64, now: u64) -> Result<()> {
        if governance.network() != self.network {
            return Err(Error::ManagementState(crate::ManagementStateError::NetworkMismatch));
        }
        if let Err(error) = validate_pools(&governance.pools()) {
            let ids: Vec<_> = self.claims.keys().copied().collect();
            for id in ids {
                self.set(id, Phase::Released, 0);
            }
            return Err(error);
        }
        self.refresh(governance, wall, now)
    }

    /// Confirmed Member pools in this realm for which the identity has data access and
    /// an active allocation grant. Each pool has one family; a dual-stack realm has both.
    pub fn eligible_member_allocations(
        &self,
        identity: &Identity,
        governance: &management::State,
        wall: u64,
    ) -> Vec<Allocation> {
        let wall = wall.max(self.wall);
        if governance.network() != self.network
            || !governance
                .member(&identity.id(), wall)
                .is_some_and(|member| member.data)
        {
            return Vec::new();
        }
        let principal = management::principal_id(&identity.public());
        let mut pools = governance.pools();
        pools.sort_by_key(|pool| (pool.pool, family(&pool.address)));
        pools
            .into_iter()
            .filter(|pool| pool.realm == self.realm && pool.kind == PoolKind::Member)
            .filter_map(|pool| {
                let scope = Scope::Resource(pool.pool.resource());
                let authority_proof = governance
                    .capability_for(principal, ALLOCATE_OWN_ADDRESS, scope, wall)
                    .or_else(|| governance.capability_for(principal, ALLOCATE_ADDRESSES, scope, wall))?;
                Some(Allocation {
                    pool: pool.pool,
                    authority_proof: authority_proof.into(),
                })
            })
            .collect()
    }

    /// Produces the next local claim and puts it into the local state first. The caller
    /// persists this image and only then broadcasts the claim and publishes an address.
    pub fn propose(
        &mut self,
        identity: &Identity,
        governance: &management::State,
        allocation: Allocation,
        guest: Option<NodeId>,
        wall: u64,
        now: u64,
    ) -> Result<AddressClaim> {
        self.propose_claim(
            identity,
            governance,
            allocation,
            Proposal {
                guest,
                preference: DynamicPreference::default(),
                valid_until: management::PERMANENT,
            },
            wall,
            now,
        )
    }

    /// Proposes a Member claim, with the requested expiry capped by the usual lease bounds.
    #[allow(clippy::too_many_arguments)]
    pub fn propose_with_preference(
        &mut self,
        identity: &Identity,
        governance: &management::State,
        allocation: Allocation,
        preference: DynamicPreference,
        valid_until: u64,
        wall: u64,
        now: u64,
    ) -> Result<AddressClaim> {
        self.propose_claim(
            identity,
            governance,
            allocation,
            Proposal {
                guest: None,
                preference,
                valid_until,
            },
            wall,
            now,
        )
    }

    /// 由持有该 Guest 池 `ALLOCATE_ADDRESSES` 的成员为其签发节点级动态租约；
    /// 具体地址由 IPAM 在该池内选取，Guest 自身不选址也不能自报。
    #[allow(clippy::too_many_arguments)]
    pub fn propose_guest_with_preference(
        &mut self,
        identity: &Identity,
        governance: &management::State,
        guest_public: [u8; 32],
        pool: PoolId,
        preference: DynamicPreference,
        valid_until: u64,
        wall: u64,
        now: u64,
    ) -> Result<AddressClaim> {
        let subject = crate::l3::SubjectIdentity::guest(self.network, guest_public)?;
        let node = node_id(&subject.public());
        let proof = guest_address_proof(self.network, &guest_public, pool)?;
        self.propose_claim(
            identity,
            governance,
            Allocation {
                pool,
                authority_proof: proof,
            },
            Proposal {
                guest: Some(node),
                preference,
                valid_until,
            },
            wall,
            now,
        )
    }

    fn propose_claim(
        &mut self,
        identity: &Identity,
        governance: &management::State,
        allocation: Allocation,
        Proposal {
            guest,
            preference,
            valid_until,
        }: Proposal,
        wall: u64,
        now: u64,
    ) -> Result<AddressClaim> {
        if governance.is_unavailable() {
            return Err(Error::Governance(GovernanceError::Unavailable));
        }
        let wall = wall.max(self.wall);
        let now = now.max(self.clock.saturating_sub(self.clock_base));
        let pool = governance
            .pool(&allocation.pool)
            .ok_or(Error::ManagementState(crate::ManagementStateError::UnknownPool))?;
        if pool.realm != self.realm {
            return Err(Error::ManagementState(crate::ManagementStateError::RealmMismatch));
        }
        let kind = if guest.is_some() {
            AddressClaimKind::Guest
        } else {
            AddressClaimKind::Dynamic
        };
        if (kind == AddressClaimKind::Guest) != (pool.kind == PoolKind::Guest) {
            return Err(Error::Governance(GovernanceError::ScopeForbidden));
        }
        let cidr = validate_pool(pool.address, pool.prefix_len)?;
        if preference
            .preferred
            .is_some_and(|ip| !cidr.contains(ip) || !cidr.usable(ip))
        {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "allocated address",
                reason: "outside the usable pool",
            }));
        }
        let author = management::principal_id(&identity.public());
        let author_node = identity.id();
        let guest_decl = guest.and_then(|node| {
            self.guest_proposal_declaration(node, allocation.pool, allocation.authority_proof, governance, wall)
        });
        let mut expires = match guest {
            // Ordinary Dynamic still needs the exact Root grant it names.
            None => {
                let grant = governance
                    .capability(&allocation.authority_proof.operation(), wall)
                    .ok_or(Error::Governance(GovernanceError::InvalidProof))?;
                if grant.subject != author {
                    return Err(Error::Governance(GovernanceError::ProofSubjectMismatch));
                }
                let permission = member_allocation_permission(grant.mask)
                    .ok_or(Error::Governance(GovernanceError::MissingPermission))?;
                if !covers(grant.scope, Scope::Resource(allocation.pool.resource())) {
                    return Err(Error::Governance(GovernanceError::ScopeForbidden));
                }
                let mut limit = grant.expires;
                if let Some(expiry) =
                    governance.permission_expiry(author, permission, Scope::Resource(allocation.pool.resource()), wall)
                {
                    limit = limit.min(expiry);
                }
                if governance.member(&author_node, wall).is_none_or(|member| !member.data) {
                    return Err(Error::ManagementState(crate::ManagementStateError::NotAMember));
                }
                limit
            }
            // A Guest cap reference is no Root grant: the host's current delegation on
            // this pool and its local lease fact are the whole authority.
            Some(_) => {
                if governance.member(&author_node, wall).is_none_or(|member| !member.data) {
                    return Err(Error::ManagementState(crate::ManagementStateError::NotAMember));
                }
                governance
                    .permission_expiry(
                        author,
                        ALLOCATE_ADDRESSES,
                        Scope::Resource(allocation.pool.resource()),
                        wall,
                    )
                    .ok_or(Error::Governance(GovernanceError::MissingPermission))?
            }
        };
        expires = expires.min(wall.saturating_add(u64::from(pool.lease_secs)));
        let node = match guest {
            None => author_node,
            Some(node) => {
                if governance.member(&node, wall).is_some() {
                    return Err(Error::Ipam(crate::IpamError::GuestIsMember));
                }
                if let Some(declaration) = guest_decl {
                    expires = expires.min(declaration.valid_until);
                } else {
                    let lease = *self
                        .leases
                        .get(&allocation.authority_proof)
                        .ok_or(Error::Ipam(crate::IpamError::GuestLeaseMissing))?;
                    if lease.node != node || lease.principal != author || lease.expires <= wall {
                        return Err(Error::Ipam(crate::IpamError::GuestAllocator));
                    }
                    let policy = governance
                        .guest_policy(&lease.resource)
                        .filter(|policy| policy.enabled && policy.max_lease_secs > 0)
                        .ok_or(Error::Ipam(crate::IpamError::GuestPolicyDenied))?;
                    expires = expires
                        .min(lease.expires)
                        .min(wall.saturating_add(u64::from(policy.max_lease_secs)));
                }
                node
            }
        };
        let expires = expires.min(valid_until);
        if expires <= wall {
            return Err(Error::Ipam(crate::IpamError::ClaimExpired));
        }
        let proof = if kind == AddressClaimKind::Guest {
            allocation.authority_proof
        } else {
            AuthorityProof::EMPTY
        };
        let key = Key {
            node,
            pool: allocation.pool,
            family: family(&pool.address),
            proof,
        };
        // A caller may not have ticked since a governance update or an expiry. Check
        // occupancy on a current copy, without altering the original on refusal.
        let mut refreshed = preference.preferred.map(|_| self.clone());
        if let Some(state) = &mut refreshed {
            state.tick(governance, wall, now)?;
        }
        let current = refreshed.as_ref().unwrap_or(self);
        let mut reservations: Vec<_> = governance
            .claims()
            .into_iter()
            .filter(|claim| claim.kind.is_static() && claim.realm == self.realm && claim.valid_until > self.wall)
            .collect();
        reservations.extend(governance.guest_addresses().into_iter().filter_map(|declaration| {
            if declaration.realm != self.realm || declaration.valid_until <= self.wall {
                return None;
            }
            let address = declaration.guest_address?;
            Some(management::AddressClaimView {
                claim: declaration.claim,
                realm: declaration.realm,
                pool: declaration.pool,
                node: node_id(&declaration.guest_public),
                address,
                kind: AddressClaimKind::Guest,
                generation: declaration.generation,
                valid_until: declaration.valid_until,
                op: declaration.op,
            })
        }));
        // A missing floor stays missing: a synthetic zero-generation placeholder must
        // never reach the image, because it is no claim a successor could honor.
        let floor = current.floors.get(&key).copied();
        let previous_attempt = floor.map_or(0, |floor| floor.attempt);
        let (address, attempt) = current.proposal_address(&cidr, &key, previous_attempt, preference, &reservations)?;
        let policy_epoch = self
            .policy_epoch(governance, allocation.pool)
            .ok_or(Error::ManagementState(crate::ManagementStateError::UnknownPool))?;
        let generation = floor
            .map_or(1, |floor| floor.generation.saturating_add(1))
            .max(guest_decl.map_or(0, |declaration| declaration.generation));
        let claim = AddressClaim::signed(
            identity,
            AddressClaimFields {
                network: self.network,
                realm: self.realm,
                pool: allocation.pool,
                node,
                address,
                kind,
                policy_epoch,
                generation,
                valid_until: expires,
                authority_proof: allocation.authority_proof,
            },
        )?;
        let mut candidate = refreshed.unwrap_or_else(|| self.clone());
        candidate.accept(claim, governance, wall, now)?;
        if let Some(floor) = candidate.floors.get_mut(&key) {
            floor.attempt = floor.attempt.max(attempt);
        }
        *self = candidate;
        Ok(claim)
    }

    /// Local image (IPAM): complete signed claims, phases, observation deadlines and the
    /// proof-scoped safety floors with their signed-Grant bound. Private keys and
    /// unverified Guest leases are never encoded, so a restored Guest row is not usable
    /// until its lease is verified again, while its bounded floor can still be reclaimed
    /// once the Grant expiry has passed.
    pub fn encode_store(&self) -> Result<Vec<u8>> {
        let mut records: Vec<&Slot> = self
            .claims
            .values()
            .filter(|slot| slot.source == Source::Signed)
            .collect();
        records.sort_by_key(|slot| slot.id);
        let size = store_size(self.floors.len(), records.len());
        if size > MAX_STORE {
            return Err(Error::Capacity(crate::CapacityError::AddressStore));
        }
        let mut out = Vec::with_capacity(size);
        out.extend_from_slice(&STORE_MAGIC);
        out.extend_from_slice(&STORE_SCHEMA.to_be_bytes());
        out.extend_from_slice(&self.network);
        out.extend_from_slice(&self.owner);
        out.extend_from_slice(self.realm.as_bytes());
        out.extend_from_slice(&self.wall.to_be_bytes());
        out.extend_from_slice(&self.clock.to_be_bytes());
        out.extend_from_slice(&(self.floors.len() as u16).to_be_bytes());
        for (key, floor) in &self.floors {
            out.extend_from_slice(&key.node);
            out.extend_from_slice(key.pool.as_bytes());
            out.push(key.family);
            out.extend_from_slice(key.proof.as_bytes());
            out.extend_from_slice(&floor.generation.to_be_bytes());
            out.extend_from_slice(floor.id.as_bytes());
            out.push(floor.attempt);
            out.extend_from_slice(&floor.bound.to_be_bytes());
        }
        out.extend_from_slice(&(records.len() as u16).to_be_bytes());
        for slot in records {
            out.extend_from_slice(&slot.claim.encode()?);
            out.push(slot.phase.code());
            out.extend_from_slice(&slot.deadline.to_be_bytes());
        }
        if out.len() != size {
            return Err(Error::Capacity(crate::CapacityError::AddressStore));
        }
        Ok(out)
    }

    /// Restores public rows and floors. Observation always restarts, terminal phases and
    /// replaced generations never revive, and every live row is re-authorized. A Guest row
    /// stays without a lease until the caller re-verifies one locally.
    pub fn decode_store(
        bytes: &[u8],
        governance: &management::State,
        owner: NodeId,
        realm: RealmId,
        wall: u64,
        now: u64,
    ) -> Result<Self> {
        if bytes.len() < STORE_FIXED || bytes.len() > MAX_STORE {
            return Err(Error::Store(crate::StoreError::BadStore));
        }
        if bytes[..4] != STORE_MAGIC {
            return Err(Error::Store(crate::StoreError::BadStoreMagic));
        }
        if u16::from_be_bytes(fixed(&bytes[4..6])) != STORE_SCHEMA {
            return Err(Error::Store(crate::StoreError::BadStoreSchema));
        }
        let network: NetworkId = fixed(&bytes[6..12]);
        let stored_owner: NodeId = fixed(&bytes[12..44]);
        let mut state = Self::new(network, stored_owner, RealmId::try_from(fixed::<16>(&bytes[44..60]))?)?;
        if network != governance.network() || state.owner != owner || state.realm != realm {
            return Err(Error::Store(crate::StoreError::ManagementStoreContext));
        }
        state.wall = u64::from_be_bytes(fixed(&bytes[60..68]));
        state.clock = u64::from_be_bytes(fixed(&bytes[68..76]));
        let mut at = 76;
        let floors = usize::from(u16::from_be_bytes(fixed(take(bytes, &mut at, 2)?)));
        if store_size(floors, 0) > MAX_STORE {
            return Err(Error::Capacity(crate::CapacityError::AddressStore));
        }
        for _ in 0..floors {
            let key = Key {
                node: fixed(take(bytes, &mut at, 32)?),
                pool: PoolId::new(fixed(take(bytes, &mut at, 16)?)).ok_or(Error::Store(crate::StoreError::BadStore))?,
                family: take(bytes, &mut at, 1)?[0],
                proof: AuthorityProof(fixed(take(bytes, &mut at, 32)?)),
            };
            let generation = u64::from_be_bytes(fixed(take(bytes, &mut at, 8)?));
            let id = AddressClaimId::new(fixed(take(bytes, &mut at, 32)?))
                .ok_or(Error::Store(crate::StoreError::BadStore))?;
            let attempt = take(bytes, &mut at, 1)?[0];
            let bound = u64::from_be_bytes(fixed(take(bytes, &mut at, 8)?));
            if key.node == [0; 32]
                || !matches!(key.family, 4 | 6)
                || generation == 0
                || attempt > MAX_ATTEMPTS
                || (key.proof == AuthorityProof::EMPTY && bound != 0)
            {
                return Err(Error::Store(crate::StoreError::BadStore));
            }
            if state
                .floors
                .insert(
                    key,
                    Floor {
                        generation,
                        id,
                        attempt,
                        bound,
                    },
                )
                .is_some()
            {
                return Err(Error::Store(crate::StoreError::BadStore));
            }
        }
        let records = usize::from(u16::from_be_bytes(fixed(take(bytes, &mut at, 2)?)));
        if store_size(floors, records) > MAX_STORE {
            return Err(Error::Capacity(crate::CapacityError::AddressStore));
        }
        let mut restored = Vec::with_capacity(records);
        for _ in 0..records {
            let claim = AddressClaim::decode(take(bytes, &mut at, CLAIM_LEN)?)?;
            claim.verify()?;
            if claim.network != network || claim.realm != realm {
                return Err(Error::Store(crate::StoreError::ManagementStoreContext));
            }
            let phase = Phase::decode(take(bytes, &mut at, 1)?[0])?;
            let deadline = u64::from_be_bytes(fixed(take(bytes, &mut at, 8)?));
            let id = claim.id()?;
            // `Key::of` pins an ordinary Dynamic proof to zero and a Guest proof to the
            // encoded cap reference, so a mixed or legacy key matches no floor.
            let floor = state
                .floors
                .get(&Key::of(&claim))
                .copied()
                .ok_or(Error::Store(crate::StoreError::BadStore))?;
            if claim.generation > floor.generation
                || (claim.generation == floor.generation && floor.id != id)
                || (floor.bound != 0 && claim.valid_until > floor.bound)
            {
                return Err(Error::Ipam(crate::IpamError::GenerationEquivocation));
            }
            restored.push((claim, phase, deadline));
        }
        if at != bytes.len() {
            return Err(Error::Store(crate::StoreError::BadStore));
        }
        state.wall = state.wall.max(wall);
        state.clock = state.clock.max(now);
        state.clock_base = state.clock.saturating_sub(now);
        for (claim, phase, deadline) in restored {
            let id = claim.id()?;
            let phase = match phase {
                Phase::Expired | Phase::Released => phase,
                Phase::Active => {
                    if state.authority(&claim, governance, state.wall).is_ok() {
                        Phase::Active
                    } else {
                        Phase::Released
                    }
                }
                Phase::Conflict | Phase::Renumbering | Phase::Unassigned => phase,
                // A restored observation never counts as a completed window.
                Phase::Proposed | Phase::Tentative => Phase::Tentative,
            };
            let deadline = match phase {
                Phase::Tentative => state.clock.saturating_add(OBSERVE_MS),
                Phase::Active | Phase::Conflict | Phase::Renumbering => 0,
                _ => deadline,
            };
            state.claims.insert(
                id,
                Slot {
                    id,
                    claim,
                    source: Source::Signed,
                    phase,
                    deadline,
                },
            );
        }
        state.refresh(governance, wall, now)?;
        state.revision = 1;
        Ok(state)
    }

    /// A candidate image may not roll back context, generation/attempt floors or a
    /// terminal phase; used before writing a slot and when comparing two slots.
    pub fn ensure_successor(&self, previous: &Self) -> Result<()> {
        if self.network != previous.network || self.owner != previous.owner || self.realm != previous.realm {
            return Err(Error::Store(crate::StoreError::IpamContext));
        }
        if self.wall < previous.wall || self.clock < previous.clock {
            return Err(Error::Store(crate::StoreError::FloorRegression));
        }
        for (key, floor) in &previous.floors {
            let Some(current) = self.floors.get(key) else {
                // The only legal disappearance is a proof-scoped floor whose immutable
                // signed-Grant bound already passed, so every claim under it is time-dead.
                // A floor without a bound is never reclaimed.
                if floor.bound != 0 && floor.bound <= self.wall {
                    continue;
                }
                return Err(Error::Store(crate::StoreError::FloorRegression));
            };
            if current.generation < floor.generation
                || current.attempt < floor.attempt
                || (current.generation == floor.generation && current.id != floor.id)
            {
                return Err(Error::Store(crate::StoreError::FloorRegression));
            }
            // A bound can only appear where there already was one and may only grow; an
            // unbounded legacy floor is never narrowed into a reclaimable one.
            if (floor.bound == 0 && current.bound != 0)
                || (floor.bound != 0 && (current.bound == 0 || current.bound < floor.bound))
            {
                return Err(Error::Store(crate::StoreError::FloorRegression));
            }
        }
        for (id, slot) in &previous.claims {
            if slot.phase.terminal() && self.claims.get(id).is_some_and(|current| !current.phase.terminal()) {
                return Err(Error::Store(crate::StoreError::FloorRegression));
            }
        }
        Ok(())
    }

    fn refresh(&mut self, governance: &management::State, wall: u64, now: u64) -> Result<()> {
        self.wall = self.wall.max(wall);
        self.clock = self.clock.max(self.clock_base.saturating_add(now));
        self.settle(governance);
        self.reclaim();
        if let Err(error) = self.materialize(governance) {
            // A confirmed reservation that cannot be retained must fence the whole old view.
            let ids: Vec<_> = self.claims.keys().copied().collect();
            for id in ids {
                self.set(id, Phase::Released, 0);
            }
            return Err(error);
        }
        self.observe();
        self.arbitrate();
        let mut reserved: BTreeMap<Key, Vec<AddressClaimId>> = BTreeMap::new();
        for slot in self
            .claims
            .values()
            .filter(|slot| slot.source == Source::Static && !slot.phase.terminal())
        {
            reserved.entry(Key::of(&slot.claim)).or_default().push(slot.id);
        }
        for (key, ids) in reserved {
            if ids.len() > 1 {
                for id in ids {
                    self.set(id, Phase::Conflict, 0);
                }
            }
            let dynamic: Vec<_> = self
                .claims
                .values()
                .filter(|slot| slot.source == Source::Signed && Key::of(&slot.claim) == key && !slot.phase.terminal())
                .map(|slot| slot.id)
                .collect();
            for id in dynamic {
                self.set(id, Phase::Released, 0);
            }
        }
        self.promote();
        self.exhaust();
        self.compact();
        Ok(())
    }

    /// Statics only come from root-confirmed reservations that are still valid; a
    /// removed, re-pooled or non-member reservation narrows to `Released`.
    fn materialize(&mut self, governance: &management::State) -> Result<()> {
        let mut live: BTreeMap<AddressClaimId, AddressClaim> = BTreeMap::new();
        if !governance.is_unavailable() {
            for view in governance.claims() {
                if !view.kind.is_static() || view.realm != self.realm {
                    continue;
                }
                let claim = AddressClaim {
                    network: governance.network(),
                    realm: view.realm,
                    pool: view.pool,
                    node: view.node,
                    address: view.address,
                    kind: view.kind,
                    policy_epoch: self.policy_epoch(governance, view.pool).unwrap_or(0),
                    generation: view.generation,
                    valid_until: view.valid_until,
                    authority_proof: view.op.into(),
                    author_public: [0; 32],
                    signature: [0; 64],
                };
                if self.static_valid(&claim, governance) {
                    let mut hash = blake3::Hasher::new();
                    hash.update(b"mesh-static-claim-version-v1\0");
                    hash.update(&self.network);
                    hash.update(view.claim.as_bytes());
                    hash.update(view.op.as_bytes());
                    hash.update(&claim.policy_epoch.to_be_bytes());
                    let id = AddressClaimId::try_from(*hash.finalize().as_bytes())?;
                    live.insert(id, claim);
                }
            }
            for view in governance.guest_addresses() {
                if view.realm != self.realm {
                    continue;
                }
                let Some(address) = view.guest_address else {
                    continue;
                };
                let Ok(proof) = guest_address_proof(self.network, &view.guest_public, view.pool) else {
                    continue;
                };
                let Some(policy_epoch) = self.policy_epoch(governance, view.pool) else {
                    continue;
                };
                let claim = AddressClaim {
                    network: governance.network(),
                    realm: view.realm,
                    pool: view.pool,
                    node: node_id(&view.guest_public),
                    address,
                    kind: AddressClaimKind::Guest,
                    policy_epoch,
                    generation: view.generation,
                    valid_until: view.valid_until,
                    authority_proof: proof,
                    author_public: [0; 32],
                    signature: [0; 64],
                };
                if self.static_valid(&claim, governance) {
                    let id = guest_static_claim_id(&claim)?;
                    live.insert(id, claim);
                }
            }
        }
        let stale: Vec<AddressClaimId> = self
            .claims
            .values()
            .filter(|slot| slot.source == Source::Static && !live.contains_key(&slot.id))
            .map(|slot| slot.id)
            .collect();
        for id in stale {
            self.claims.remove(&id);
            self.revision = self.revision.wrapping_add(1);
        }
        for (id, claim) in live {
            if self.claims.contains_key(&id) {
                continue;
            }
            if store_size(self.floors.len(), self.claims.len() + 1) > MAX_STORE {
                return Err(Error::Capacity(crate::CapacityError::AddressState));
            }
            self.claims.insert(
                id,
                Slot {
                    id,
                    claim,
                    source: Source::Static,
                    phase: Phase::Proposed,
                    deadline: 0,
                },
            );
            self.revision = self.revision.wrapping_add(1);
        }
        Ok(())
    }

    fn static_valid(&self, claim: &AddressClaim, governance: &management::State) -> bool {
        if claim.realm != self.realm || claim.valid_until <= self.wall || claim.generation == 0 {
            return false;
        }
        let Some(pool) = governance.pool(&claim.pool) else {
            return false;
        };
        if pool.realm != self.realm {
            return false;
        }
        let Ok(cidr) = validate_pool(pool.address, pool.prefix_len) else {
            return false;
        };
        if !cidr.contains(claim.address) || !cidr.usable(claim.address) {
            return false;
        }
        if self.policy_epoch(governance, claim.pool) != Some(claim.policy_epoch) {
            return false;
        }
        if claim.kind == AddressClaimKind::Guest {
            return self.guest_static_declaration(claim, governance, self.wall).is_some();
        }
        governance
            .member(&claim.node, self.wall)
            .is_some_and(|member| member.data)
    }

    fn settle(&mut self, governance: &management::State) {
        let mut updates: Vec<(AddressClaimId, Phase)> = Vec::new();
        for slot in self.claims.values() {
            if slot.phase.terminal() {
                continue;
            }
            if self.wall >= slot.claim.valid_until {
                updates.push((slot.id, Phase::Expired));
            } else if !self.authorized(&slot.claim, slot.source, governance) {
                updates.push((slot.id, Phase::Released));
            }
        }
        for (id, phase) in updates {
            self.set(id, phase, 0);
        }
    }

    fn authorized(&self, claim: &AddressClaim, source: Source, governance: &management::State) -> bool {
        if governance.is_unavailable() {
            return false;
        }
        source == Source::Static || self.authority(claim, governance, self.wall).is_ok()
    }

    /// Reclaims every expired local lease and, once a cap's immutable signed-Grant bound
    /// has passed, its terminal Guest rows and proof-scoped floors. Every claim of that
    /// cap stays at or below the Grant expiry, so a replay of a reclaimed generation
    /// already fails on time and needs no floor. A floor without a bound (legacy or
    /// ordinary) and any still-live row are kept.
    fn reclaim(&mut self) {
        let wall = self.wall;
        // Expired leases never authorize a claim again and never occupy the budget. This
        // changes no address view, so it does not bump `revision`.
        self.leases.retain(|_, lease| lease.expires > wall);
        let expired: BTreeSet<AuthorityProof> = self
            .floors
            .iter()
            .filter(|(key, floor)| key.proof != AuthorityProof::EMPTY && floor.bound != 0 && floor.bound <= wall)
            .map(|(key, _)| key.proof)
            .collect();
        for proof in expired {
            // A legacy proof-scoped floor (or a later bound) keeps its rows with it.
            if self
                .floors
                .iter()
                .any(|(key, floor)| key.proof == proof && (floor.bound == 0 || floor.bound > wall))
            {
                continue;
            }
            // A still-live row keeps its floor until `settle` retires it.
            if self.claims.values().any(|slot| {
                slot.claim.kind == AddressClaimKind::Guest
                    && slot.claim.authority_proof == proof
                    && !slot.phase.terminal()
            }) {
                continue;
            }
            let rows: Vec<AddressClaimId> = self
                .claims
                .iter()
                .filter(|(_, slot)| slot.claim.kind == AddressClaimKind::Guest && slot.claim.authority_proof == proof)
                .map(|(id, _)| *id)
                .collect();
            let mut changed = self.leases.remove(&proof).is_some();
            for id in rows {
                self.claims.remove(&id);
                changed = true;
            }
            let before = self.floors.len();
            self.floors.retain(|key, _| key.proof != proof);
            changed |= self.floors.len() != before;
            if changed {
                self.revision = self.revision.wrapping_add(1);
            }
        }
    }

    fn observe(&mut self) {
        let pending: Vec<AddressClaimId> = self
            .claims
            .values()
            .filter(|slot| slot.phase == Phase::Proposed)
            .map(|slot| slot.id)
            .collect();
        let deadline = self.clock.saturating_add(OBSERVE_MS);
        for id in pending {
            self.set(id, Phase::Tentative, deadline);
        }
    }

    /// Conflicts first leave the live view, then arbitration picks a winner that must
    /// observe again. Static/static freezes, static beats dynamic, dynamic ranks by
    /// policy epoch then smaller node then smaller claim id.
    fn arbitrate(&mut self) {
        let mut groups: BTreeMap<IpAddr, Vec<AddressClaimId>> = BTreeMap::new();
        let mut renewals = BTreeMap::new();
        for slot in self.claims.values().filter(|slot| slot.phase.live()) {
            if let Some(predecessor) = self.renewed_predecessor(slot) {
                renewals.insert(predecessor, slot.id);
            } else {
                groups.entry(slot.claim.address).or_default().push(slot.id);
            }
        }
        let mut updates: Vec<(AddressClaimId, Phase, u64)> = Vec::new();
        for ids in groups.values() {
            if ids.len() == 1 {
                if self.claims[&ids[0]].phase == Phase::Conflict
                    && self
                        .claims
                        .values()
                        .filter(|slot| {
                            slot.source == Source::Static
                                && !slot.phase.terminal()
                                && Key::of(&slot.claim) == Key::of(&self.claims[&ids[0]].claim)
                        })
                        .count()
                        == 1
                {
                    updates.push((ids[0], Phase::Tentative, self.clock.saturating_add(OBSERVE_MS)));
                }
                continue;
            }
            let statics: Vec<AddressClaimId> = ids
                .iter()
                .copied()
                .filter(|id| self.claims[id].source == Source::Static)
                .collect();
            if statics.len() > 1 {
                // Two static reservations freeze; every dynamic contender renumbers.
                for id in ids {
                    let phase = if self.claims[id].source == Source::Static {
                        Phase::Conflict
                    } else {
                        Phase::Renumbering
                    };
                    updates.push((*id, phase, 0));
                }
                continue;
            }
            let winner = if statics.len() == 1 {
                Some(statics[0])
            } else {
                ids.iter().copied().min_by_key(|id| {
                    let claim = &self.claims[id].claim;
                    (std::cmp::Reverse(claim.policy_epoch), claim.node, *id)
                })
            };
            for id in ids {
                if Some(*id) == winner {
                    updates.push((*id, Phase::Tentative, self.clock.saturating_add(OBSERVE_MS)));
                } else {
                    updates.push((*id, Phase::Renumbering, 0));
                }
            }
        }
        for (id, phase, deadline) in updates {
            if let Some(renewal) = renewals.get(&id) {
                // A renewal cannot bypass quarantine with its earlier observation
                // deadline. Keep the arbitration result on the newest generation.
                self.set(id, Phase::Released, 0);
                self.set(*renewal, phase, deadline);
            } else {
                self.set(id, phase, deadline);
            }
        }
    }

    fn promote(&mut self) {
        let mut ready: Vec<AddressClaimId> = self
            .claims
            .values()
            .filter(|slot| slot.phase == Phase::Tentative && slot.deadline != 0 && self.clock >= slot.deadline)
            .map(|slot| slot.id)
            .collect();
        if ready.is_empty() {
            return;
        }
        ready.sort_by_key(|id| (self.claims[id].deadline, *id));
        // 同一批只统计一次。后继声明替换同一节点的旧代，不会释放其他节点的名额。
        let mut members = BTreeSet::new();
        let mut guests = BTreeSet::new();
        for slot in self.claims.values().filter(|slot| slot.phase == Phase::Active) {
            if slot.claim.kind == AddressClaimKind::Guest {
                guests.insert(slot.claim.node);
            } else {
                members.insert(slot.claim.node);
            }
        }
        for id in ready {
            let slot = self.claims[&id];
            if slot.phase != Phase::Tentative || self.contended(id) {
                continue;
            }
            let owners = if slot.claim.kind == AddressClaimKind::Guest {
                &mut guests
            } else {
                &mut members
            };
            if owners.len() >= limit_of(slot.claim.kind) && !owners.contains(&slot.claim.node) {
                continue;
            }
            owners.insert(slot.claim.node);
            let key = Key::of(&slot.claim);
            let generation = slot.claim.generation;
            self.set(id, Phase::Active, 0);
            let superseded: Vec<AddressClaimId> = self
                .claims
                .values()
                .filter(|other| {
                    other.id != id
                        && other.source == Source::Signed
                        && Key::of(&other.claim) == key
                        && other.claim.generation < generation
                        && other.phase == Phase::Active
                })
                .map(|other| other.id)
                .collect();
            for other in superseded {
                self.set(other, Phase::Released, 0);
            }
        }
    }

    fn exhaust(&mut self) {
        let exhausted: Vec<AddressClaimId> = self
            .claims
            .values()
            .filter(|slot| {
                slot.phase == Phase::Renumbering
                    && self
                        .floors
                        .get(&Key::of(&slot.claim))
                        .is_some_and(|floor| floor.attempt >= MAX_ATTEMPTS)
            })
            .map(|slot| slot.id)
            .collect();
        for id in exhausted {
            self.set(id, Phase::Unassigned, 0);
        }
    }

    /// Keeps one payload per generation lineage: the serving ACTIVE stays until its
    /// successor is ACTIVE, then older generations collapse into the floor.
    fn compact(&mut self) {
        let mut by_key: BTreeMap<Key, Vec<(u64, AddressClaimId, Phase)>> = BTreeMap::new();
        for slot in self.claims.values() {
            if slot.source == Source::Signed {
                by_key
                    .entry(Key::of(&slot.claim))
                    .or_default()
                    .push((slot.claim.generation, slot.id, slot.phase));
            }
        }
        let mut dropped: Vec<AddressClaimId> = Vec::new();
        for records in by_key.values() {
            let best = records.iter().map(|(generation, _, _)| *generation).max();
            let best_active = records
                .iter()
                .any(|(generation, _, phase)| Some(*generation) == best && *phase == Phase::Active);
            for (generation, id, phase) in records {
                if Some(*generation) < best && (best_active || phase.terminal()) {
                    dropped.push(*id);
                }
            }
        }
        for id in dropped {
            if self.claims.remove(&id).is_some() {
                self.revision = self.revision.wrapping_add(1);
            }
        }
    }

    fn set(&mut self, id: AddressClaimId, phase: Phase, deadline: u64) {
        let changed = self
            .claims
            .get(&id)
            .is_some_and(|slot| slot.phase != phase || slot.deadline != deadline);
        if !changed {
            return;
        }
        if let Some(slot) = self.claims.get_mut(&id) {
            slot.phase = phase;
            slot.deadline = deadline;
        }
        self.revision = self.revision.wrapping_add(1);
    }

    fn authority(&self, claim: &AddressClaim, governance: &management::State, wall: u64) -> Result<()> {
        if governance.is_unavailable() {
            return Err(Error::Governance(GovernanceError::Unavailable));
        }
        if claim.network != self.network {
            return Err(Error::ManagementState(crate::ManagementStateError::NetworkMismatch));
        }
        if claim.realm != self.realm {
            return Err(Error::ManagementState(crate::ManagementStateError::RealmMismatch));
        }
        let pool = governance
            .pool(&claim.pool)
            .ok_or(Error::ManagementState(crate::ManagementStateError::UnknownPool))?;
        if pool.realm != self.realm {
            return Err(Error::ManagementState(crate::ManagementStateError::RealmMismatch));
        }
        let kind_matches = match claim.kind {
            AddressClaimKind::Dynamic => pool.kind == PoolKind::Member,
            AddressClaimKind::Guest => pool.kind == PoolKind::Guest,
            _ => false,
        };
        if !kind_matches {
            return Err(Error::Governance(GovernanceError::ScopeForbidden));
        }
        if self.policy_epoch(governance, claim.pool) != Some(claim.policy_epoch) {
            return Err(Error::ManagementState(crate::ManagementStateError::EpochMismatch));
        }
        let cidr = validate_pool(pool.address, pool.prefix_len)?;
        if !cidr.contains(claim.address) || !cidr.usable(claim.address) {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "allocated address",
                reason: "outside the usable pool",
            }));
        }
        if claim.valid_until <= wall {
            return Err(Error::Ipam(crate::IpamError::ClaimExpired));
        }
        let principal = management::principal_id(&claim.author_public);
        let guest_declaration = if claim.kind == AddressClaimKind::Guest {
            self.guest_dynamic_declaration(claim, governance, wall)
        } else {
            None
        };
        // A Guest cap reference is not a Root grant: the signing host must still hold
        // ALLOCATE_ADDRESSES on this exact pool in the current Root configuration.
        let mut limit = match claim.kind {
            AddressClaimKind::Guest => {
                if !governance
                    .member(&node_id(&claim.author_public), wall)
                    .is_some_and(|member| member.data)
                {
                    return Err(Error::ManagementState(crate::ManagementStateError::NotAMember));
                }
                governance
                    .permission_expiry(
                        principal,
                        ALLOCATE_ADDRESSES,
                        Scope::Resource(claim.pool.resource()),
                        wall,
                    )
                    .ok_or(Error::Governance(GovernanceError::MissingPermission))?
            }
            _ => {
                let grant = governance
                    .capability(&claim.authority_proof.operation(), wall)
                    .ok_or(Error::Governance(GovernanceError::InvalidProof))?;
                if grant.subject != principal {
                    return Err(Error::Governance(GovernanceError::ProofSubjectMismatch));
                }
                let permission = member_allocation_permission(grant.mask)
                    .ok_or(Error::Governance(GovernanceError::MissingPermission))?;
                if !covers(grant.scope, Scope::Resource(claim.pool.resource())) {
                    return Err(Error::Governance(GovernanceError::ScopeForbidden));
                }
                let mut limit = grant.expires;
                if let Some(expiry) =
                    governance.permission_expiry(principal, permission, Scope::Resource(claim.pool.resource()), wall)
                {
                    limit = limit.min(expiry);
                }
                limit
            }
        };
        limit = limit.min(wall.saturating_add(u64::from(pool.lease_secs)));
        if let Some(declaration) = guest_declaration {
            limit = limit.min(declaration.valid_until);
        }
        if claim.valid_until > limit {
            return Err(Error::Ipam(crate::IpamError::ClaimTerm));
        }
        match claim.kind {
            AddressClaimKind::Dynamic => {
                if node_id(&claim.author_public) != claim.node {
                    return Err(Error::Governance(GovernanceError::ProofSubjectMismatch));
                }
                if !governance.member(&claim.node, wall).is_some_and(|member| member.data) {
                    return Err(Error::ManagementState(crate::ManagementStateError::NotAMember));
                }
            }
            AddressClaimKind::Guest => {
                if let Some(declaration) = guest_declaration {
                    if claim.valid_until > declaration.valid_until {
                        return Err(Error::Ipam(crate::IpamError::GuestLeaseExceeded));
                    }
                    if governance.member(&claim.node, wall).is_some() {
                        return Err(Error::Ipam(crate::IpamError::GuestIsMember));
                    }
                } else {
                    let lease = self
                        .leases
                        .get(&claim.authority_proof)
                        .ok_or(Error::Ipam(crate::IpamError::GuestLeaseMissing))?;
                    if lease.network != self.network || lease.node != claim.node || lease.principal != principal {
                        return Err(Error::Ipam(crate::IpamError::GuestAllocator));
                    }
                    if claim.valid_until > lease.expires {
                        return Err(Error::Ipam(crate::IpamError::GuestLeaseExceeded));
                    }
                    if governance.member(&claim.node, wall).is_some() {
                        return Err(Error::Ipam(crate::IpamError::GuestIsMember));
                    }
                    let policy = governance
                        .guest_policy(&lease.resource)
                        .filter(|policy| policy.enabled && policy.max_lease_secs > 0)
                        .ok_or(Error::Ipam(crate::IpamError::GuestPolicyDenied))?;
                    if claim.valid_until > wall.saturating_add(u64::from(policy.max_lease_secs)) {
                        return Err(Error::Ipam(crate::IpamError::GuestLeaseExceeded));
                    }
                }
            }
            _ => {
                return Err(Error::Decode(DecodeError::InvalidValue {
                    field: "address claim kind",
                    reason: "unsupported claim kind",
                }));
            }
        }
        Ok(())
    }

    /// A newer generation of the same key that keeps the same address and the same pool
    /// policy may let its ACTIVE predecessor serve until it is ACTIVE itself.
    fn renewed_predecessor(&self, slot: &Slot) -> Option<AddressClaimId> {
        if slot.source != Source::Signed || slot.phase != Phase::Tentative {
            return None;
        }
        let key = Key::of(&slot.claim);
        self.claims
            .values()
            .find(|other| {
                other.source == Source::Signed
                    && other.phase == Phase::Active
                    && Key::of(&other.claim) == key
                    && other.claim.generation < slot.claim.generation
                    && other.claim.address == slot.claim.address
                    && other.claim.policy_epoch == slot.claim.policy_epoch
            })
            .map(|other| other.id)
    }

    fn contended(&self, id: AddressClaimId) -> bool {
        let Some(own) = self.claims.get(&id) else {
            return false;
        };
        let key = Key::of(&own.claim);
        self.claims.values().any(|other| {
            other.id != id
                && other.claim.address == own.claim.address
                && other.phase.live()
                && Key::of(&other.claim) != key
        })
    }

    fn live_owner(&self, node: NodeId, kind: AddressClaimKind) -> bool {
        self.claims.values().any(|slot| {
            slot.claim.node == node
                && !slot.phase.terminal()
                && (slot.claim.kind == AddressClaimKind::Guest) == (kind == AddressClaimKind::Guest)
        })
    }

    /// 双栈和续租按同一个节点计数。
    fn live_owner_count(&self, kind: AddressClaimKind) -> usize {
        let guest = kind == AddressClaimKind::Guest;
        let mut keys = BTreeSet::new();
        for slot in self.claims.values() {
            if !slot.phase.terminal() && (slot.claim.kind == AddressClaimKind::Guest) == guest {
                keys.insert(slot.claim.node);
            }
        }
        keys.len()
    }

    fn current(&self, key: &Key) -> Option<&Slot> {
        self.claims
            .values()
            .filter(|slot| Key::of(&slot.claim) == *key)
            .max_by_key(|slot| slot.claim.generation)
    }

    fn proposal_address(
        &self,
        cidr: &Cidr,
        key: &Key,
        attempt: u8,
        preference: DynamicPreference,
        reservations: &[management::AddressClaimView],
    ) -> Result<(IpAddr, u8)> {
        let previous = self.current(key);
        let current = previous.filter(|slot| slot.phase.live());
        if let Some(ip) = preference.preferred {
            // 自己的当前声明不妨碍原位续租。
            if self.occupied(ip, Some(key), reservations) {
                if preference.strict {
                    return Err(Error::Ipam(crate::IpamError::PreferredIpConflict));
                }
            } else if current.is_some_and(|slot| slot.claim.address == ip) {
                return Ok((ip, attempt));
            } else if attempt < MAX_ATTEMPTS {
                // 已撤回的 Renumbering 仍是一次重选，不能借此绕过预算。
                let switching = current.is_some() || previous.is_some_and(|slot| slot.phase == Phase::Renumbering);
                return Ok((ip, attempt + u8::from(switching)));
            } else if preference.strict {
                return Err(Error::Ipam(crate::IpamError::Attempts));
            }
        }
        if let Some(slot) = current
            && (preference.preferred.is_none() || !self.occupied(slot.claim.address, Some(key), reservations))
        {
            return Ok((slot.claim.address, attempt));
        }
        self.candidate(cidr, key, attempt, reservations)
    }

    fn occupied(&self, address: IpAddr, except: Option<&Key>, reservations: &[management::AddressClaimView]) -> bool {
        self.claims.values().any(|slot| {
            slot.claim.address == address
                && slot.phase.live()
                && (slot.source == Source::Static || except != Some(&Key::of(&slot.claim)))
        }) || reservations.iter().any(|claim| {
            claim.address == address && except.is_none_or(|key| claim.node != key.node || claim.pool != key.pool)
        })
    }

    fn candidate(
        &self,
        cidr: &Cidr,
        key: &Key,
        attempt: u8,
        reservations: &[management::AddressClaimView],
    ) -> Result<(IpAddr, u8)> {
        let mut attempt = attempt;
        while attempt < MAX_ATTEMPTS {
            attempt += 1;
            let mut hash = blake3::Hasher::new();
            hash.update(CANDIDATE_DOMAIN);
            hash.update(&self.network);
            hash.update(self.realm.as_bytes());
            hash.update(&key.node);
            hash.update(key.pool.as_bytes());
            // Ordinary keys keep their frozen candidate stream; a Guest cap reference is
            // mixed in so two caps of one Guest never derive the same address.
            if key.proof != AuthorityProof::EMPTY {
                hash.update(key.proof.as_bytes());
            }
            hash.update(&[attempt]);
            let address = cidr.candidate(hash.finalize().as_bytes())?;
            if !self.occupied(address, None, reservations) {
                return Ok((address, attempt));
            }
        }
        Err(Error::Ipam(crate::IpamError::Attempts))
    }

    fn policy_epoch(&self, governance: &management::State, pool: PoolId) -> Option<u64> {
        governance.pool(&pool).and_then(|view| governance.op_sequence(&view.op))
    }
}

fn take<'a>(bytes: &'a [u8], at: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = at.checked_add(len).ok_or(DecodeError::OutOfRange {
        field: "IPAM store offset",
        actual: *at as u64,
    })?;
    let slice = bytes.get(*at..end).ok_or(DecodeError::UnexpectedEof {
        needed: end.saturating_sub(bytes.len()),
    })?;
    *at = end;
    Ok(slice)
}

fn limit_of(kind: AddressClaimKind) -> usize {
    if kind == AddressClaimKind::Guest {
        MAX_ACTIVE_GUEST
    } else {
        crate::membership::MAX_MEMBERS
    }
}

fn covers(outer: Scope, inner: Scope) -> bool {
    match (outer, inner) {
        (Scope::Network, _) => true,
        (Scope::Resource(outer), Scope::Resource(inner)) => outer == inner,
        (Scope::Resource(_), Scope::Network) => false,
    }
}

#[cfg(test)]
mod tests;
