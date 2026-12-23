//! Canonical bytes and signatures for governance objects.
//!
//! `decode` checks magic, schema, lengths, tags, ordering and value bounds; `verify`
//! adds the Ed25519 signatures and the op's own network/epoch/time window. Neither is an
//! authorization verdict: permissions, causal dependencies and replay belong to
//! [`State`](super::State).

use super::*;
use crate::RpcFailure;
use crate::firewall::Direction;
use crate::identity::Identity;
use crate::prefix::{Prefix, address_bits};
use crate::routing::CidrPrefix;
use crate::{Error, NetworkId, Result};
use ed25519_dalek::{Signature, VerifyingKey};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const OP_MAGIC: [u8; 4] = *b"OPER";
const COMMIT_MAGIC: [u8; 4] = *b"CMIT";
const OP_SIGN_DOMAIN: &[u8] = b"mesh-config-op-v1\0";
const OP_ID_DOMAIN: &[u8] = b"mesh-config-op-id-v1\0";
const COMMIT_SIGN_DOMAIN: &[u8] = b"mesh-config-commit-v1\0";
const COMMIT_ID_DOMAIN: &[u8] = b"mesh-config-commit-id-v1\0";
const SCHEMA: u16 = 1;
const SIG_LEN: usize = 64;
/// magic + schema + network + epoch + author + seq + issued + expires + proof + count + len.
const OP_BODY_FIXED: usize = 111;
const OP_FIXED: usize = OP_BODY_FIXED + SIG_LEN;
/// magic + op_len + seq + previous + committed_at + signature.
const COMMIT_OVERHEAD: usize = 118;
/// A future `issued` is tolerated for at most five seconds.
const MAX_SKEW: u64 = 5;

/// Exact sealed length of one commit: `COMMIT_OVERHEAD + OP_FIXED + parents + action`.
/// The caller passes the already encoded action, so the gate never encodes it twice.
pub(super) fn commit_len(op: &Op, action_len: usize) -> usize {
    COMMIT_OVERHEAD + OP_FIXED + 32 * op.claims.parents.len() + action_len
}

fn exact(actual: usize, wanted: usize) -> Result<()> {
    if actual == wanted {
        Ok(())
    } else {
        Err(crate::DecodeError::length("management action", wanted, actual).into())
    }
}

fn fixed<const N: usize>(bytes: &[u8]) -> [u8; N] {
    bytes.try_into().expect("length checked")
}

fn nonzero<const N: usize>(bytes: [u8; N], field: &'static str) -> Result<[u8; N]> {
    if bytes == [0; N] {
        Err(crate::DecodeError::ZeroField { field }.into())
    } else {
        Ok(bytes)
    }
}

fn flag(byte: u8) -> Result<bool> {
    match byte {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::Decode(crate::DecodeError::InvalidValue {
            field: "management flag",
            reason: "must be zero or one",
        })),
    }
}

fn validate_mask(mask: u16) -> Result<()> {
    if mask == 0 || mask & !PERMISSIONS != 0 {
        Err(Error::Decode(crate::DecodeError::InvalidValue {
            field: "permission mask",
            reason: "empty or contains unknown bits",
        }))
    } else {
        Ok(())
    }
}

fn address(bytes: &[u8]) -> Result<IpAddr> {
    match bytes[0] {
        4 => {
            if bytes[1..13].iter().any(|byte| *byte != 0) {
                return Err(Error::Decode(crate::DecodeError::InvalidValue {
                    field: "IPv4 address padding",
                    reason: "padding must be zero",
                }));
            }
            Ok(IpAddr::V4(Ipv4Addr::new(bytes[13], bytes[14], bytes[15], bytes[16])))
        }
        6 => Ok(IpAddr::V6(Ipv6Addr::from(fixed::<16>(&bytes[1..17])))),
        _ => Err(Error::Decode(crate::DecodeError::InvalidValue {
            field: "address family",
            reason: "unknown address family",
        })),
    }
}

fn address_bytes(address: IpAddr) -> [u8; 17] {
    let mut out = [0u8; 17];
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

pub(super) fn contains(pool: IpAddr, prefix_len: u8, address: IpAddr) -> bool {
    prefix_len <= address_bits(pool) && Prefix::covering(pool, prefix_len).contains(address)
}

fn packet_address_bytes(value: PacketAddrMatch) -> [u8; 34] {
    let mut out = [0; 34];
    match value {
        PacketAddrMatch::Any => {}
        PacketAddrMatch::Node(node) => {
            out[0] = 1;
            out[1..33].copy_from_slice(&node);
        }
        PacketAddrMatch::Cidr(ip, prefix) => {
            out[0] = 2;
            out[1..18].copy_from_slice(&address_bytes(ip));
            out[18] = prefix;
        }
    }
    out
}

fn packet_address(bytes: &[u8]) -> Result<PacketAddrMatch> {
    let value = match bytes[0] {
        0 => PacketAddrMatch::Any,
        1 => PacketAddrMatch::Node(fixed(&bytes[1..33])),
        2 => PacketAddrMatch::Cidr(address(&bytes[1..18])?, bytes[18]),
        _ => {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "packet address",
                reason: "unknown or noncanonical encoding",
            }));
        }
    };
    if packet_address_bytes(value) != bytes {
        return Err(Error::Decode(crate::DecodeError::InvalidValue {
            field: "packet address",
            reason: "unknown or noncanonical encoding",
        }));
    }
    Ok(value)
}

fn packet_proto_bytes(value: PacketProto) -> [u8; 2] {
    match value {
        PacketProto::Any => [0, 0],
        PacketProto::Tcp => [1, 0],
        PacketProto::Udp => [2, 0],
        PacketProto::Icmp => [3, 0],
        PacketProto::Icmpv6 => [4, 0],
        PacketProto::Other(n) => [5, n],
    }
}

fn packet_proto(bytes: &[u8]) -> Result<PacketProto> {
    match (bytes[0], bytes[1]) {
        (0, 0) => Ok(PacketProto::Any),
        (1, 0) => Ok(PacketProto::Tcp),
        (2, 0) => Ok(PacketProto::Udp),
        (3, 0) => Ok(PacketProto::Icmp),
        (4, 0) => Ok(PacketProto::Icmpv6),
        (5, n) => Ok(PacketProto::Other(n)),
        _ => Err(Error::Decode(crate::DecodeError::InvalidValue {
            field: "packet protocol",
            reason: "unknown or noncanonical encoding",
        })),
    }
}

fn peering_selector_bytes(selector: &PeeringMemberSelector) -> [u8; 38] {
    let mut out = Vec::with_capacity(38);
    selector.encode(&mut out);
    fixed::<38>(&out)
}

fn peering_selector(bytes: &[u8]) -> Result<PeeringMemberSelector> {
    PeeringMemberSelector::decode(&fixed::<38>(bytes))
}

fn optional_prefix_bytes(prefix: Option<CidrPrefix>) -> Vec<u8> {
    match prefix {
        None => vec![0],
        Some(prefix) => {
            let mut out = vec![1];
            out.extend_from_slice(&address_bytes(prefix.addr()));
            out.push(prefix.prefix_len());
            out
        }
    }
}

fn optional_prefix(bytes: &[u8]) -> Result<(Option<CidrPrefix>, &[u8])> {
    let Some(&kind) = bytes.first() else {
        return Err(crate::DecodeError::UnexpectedEof { needed: 1 }.into());
    };
    match kind {
        0 => Ok((None, &bytes[1..])),
        1 if bytes.len() >= 19 => {
            let ip = address(&bytes[1..18])?;
            let prefix = CidrPrefix::new(ip, bytes[18])?;
            Ok((Some(prefix), &bytes[19..]))
        }
        _ => Err(Error::Decode(crate::DecodeError::InvalidValue {
            field: "peering access prefix",
            reason: "unknown or truncated optional prefix",
        })),
    }
}

fn effect_name(byte: u8) -> Result<Effect> {
    match byte {
        1 => Ok(Effect::Allow),
        2 => Ok(Effect::Deny),
        _ => Err(Error::Decode(crate::DecodeError::InvalidValue {
            field: "rule effect",
            reason: "unknown effect",
        })),
    }
}

fn port_range(bytes: &[u8]) -> Result<PortRange> {
    PortRange::decode(fixed::<4>(bytes))
}

impl Scope {
    fn serialize(self) -> [u8; 17] {
        let mut out = [0u8; 17];
        if let Self::Resource(resource) = self {
            out[0] = 1;
            out[1..17].copy_from_slice(resource.as_bytes());
        }
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let resource = &bytes[1..17];
        let zero = resource.iter().all(|byte| *byte == 0);
        match (bytes[0], zero) {
            (0, true) => Ok(Self::Network),
            (1, false) => Ok(Self::Resource(ResourceId::try_from(fixed::<16>(resource))?)),
            _ => Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "management scope",
                reason: "unknown or noncanonical encoding",
            })),
        }
    }
}

pub(super) fn validate_path_pair(node: &NodeId, peer: &NodeId) -> Result<()> {
    if *node == [0; 32] || *peer == [0; 32] || node == peer {
        return Err(Error::Decode(crate::DecodeError::InvalidValue {
            field: "path policy",
            reason: "invalid peer pair or policy setting",
        }));
    }
    Ok(())
}

fn dns_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

// 空后缀表示撤销；名称不得占用节点 ID 短名和服务子域。
fn dns_alias(bytes: &[u8]) -> Result<Option<String>> {
    if bytes.is_empty() {
        return Ok(None);
    }
    let name = std::str::from_utf8(bytes).map_err(|_| GovernanceError::DnsInvalidName)?;
    if !dns_label(name) {
        return Err(GovernanceError::DnsInvalidName.into());
    }
    if name == "svc" || (matches!(name.len(), 8 | 16) && name.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Err(GovernanceError::DnsNameReserved.into());
    }
    Ok(Some(name.to_owned()))
}

impl Action {
    /// Canonical action bytes. A trusted host's Rust value is validated by the same
    /// decoder the wire uses, so the local signer cannot seal an illegal object.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let bytes = self.serialize();
        if Self::decode(&bytes)? != *self {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "management action",
                reason: "noncanonical encoding",
            }));
        }
        Ok(bytes)
    }

    /// Frozen action tags with exact lengths; unknown tags and illegal values fail.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let (tag, body) = bytes
            .split_first()
            .ok_or(Error::Decode(crate::DecodeError::UnexpectedEof { needed: 1 }))?;
        match *tag {
            1 => {
                exact(body.len(), 67)?;
                let subject = PrincipalId(nonzero(fixed::<32>(&body[..32]), "subject")?);
                let mask = u16::from_be_bytes(fixed::<2>(&body[32..34]));
                let scope = Scope::decode(&body[34..51])?;
                let not_before = u64::from_be_bytes(fixed::<8>(&body[51..59]));
                let expires = u64::from_be_bytes(fixed::<8>(&body[59..67]));
                validate_mask(mask)?;
                if expires == 0 || (expires != PERMANENT && expires <= not_before) {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "grant validity",
                        reason: "expiration is zero or does not follow not-before",
                    }));
                }
                Ok(Self::GrantCapability(GrantCapability {
                    subject,
                    mask,
                    scope,
                    not_before,
                    expires,
                }))
            }
            2 => {
                exact(body.len(), 32)?;
                Ok(Self::RevokeCapability(RevokeCapability {
                    grant: OpId::from_bytes(nonzero(fixed::<32>(body), "grant")?),
                }))
            }
            3 | 19 => {
                let grouped = *tag == 19;
                exact(body.len(), if grouped { 46 } else { 42 })?;
                let data = flag(body[41])?;
                let group = if grouped {
                    let id = u32::from_be_bytes(fixed(&body[42..46]));
                    Some(std::num::NonZeroU32::new(id).filter(|_| data).ok_or(Error::Decode(
                        crate::DecodeError::InvalidValue {
                            field: "member group",
                            reason: "group must be nonzero and requires data rights",
                        },
                    ))?)
                } else {
                    None
                };
                Ok(Self::AddMember(AddMember {
                    group,
                    node: nonzero(fixed::<32>(&body[..32]), "node")?,
                    expires: match u64::from_be_bytes(fixed::<8>(&body[32..40])) {
                        0 => {
                            return Err(Error::Decode(crate::DecodeError::ZeroField {
                                field: "member expiration",
                            }));
                        }
                        expires => expires,
                    },
                    relay: flag(body[40])?,
                    data,
                }))
            }
            4 => {
                exact(body.len(), 32)?;
                Ok(Self::RemoveMember(RemoveMember {
                    node: nonzero(fixed::<32>(body), "node")?,
                }))
            }
            5 => {
                exact(body.len(), 73)?;
                Ok(Self::PutAclRule(PutAclRule {
                    rule: RuleId::try_from(fixed::<16>(&body[..16]))?,
                    subject: nonzero(fixed::<32>(&body[16..48]), "subject")?,
                    resource: ResourceId::try_from(fixed::<16>(&body[48..64]))?,
                    effect: match body[64] {
                        1 => Effect::Allow,
                        2 => Effect::Deny,
                        _ => {
                            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                                field: "rule effect",
                                reason: "unknown effect",
                            }));
                        }
                    },
                    valid_until: match u64::from_be_bytes(fixed::<8>(&body[65..73])) {
                        0 => {
                            return Err(Error::Decode(crate::DecodeError::ZeroField {
                                field: "rule expiration",
                            }));
                        }
                        valid_until => valid_until,
                    },
                }))
            }
            6 => {
                exact(body.len(), 48)?;
                Ok(Self::RemoveAclRule(RemoveAclRule {
                    rule: RuleId::try_from(fixed::<16>(&body[..16]))?,
                    expected: OpId::from_bytes(nonzero(fixed::<32>(&body[16..48]), "expected operation")?),
                }))
            }
            7 => {
                exact(body.len(), 55)?;
                let address = address(&body[32..49])?;
                let prefix_len = body[49];
                if Prefix::new(address, prefix_len).is_none() {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "pool prefix",
                        reason: "invalid or noncanonical prefix",
                    }));
                }
                Ok(Self::SetIpPool(SetIpPool {
                    pool: PoolId::try_from(fixed::<16>(&body[..16]))?,
                    realm: RealmId::try_from(fixed::<16>(&body[16..32]))?,
                    address,
                    prefix_len,
                    kind: match body[50] {
                        1 => PoolKind::Member,
                        2 => PoolKind::Guest,
                        _ => {
                            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                                field: "pool kind",
                                reason: "unknown kind",
                            }));
                        }
                    },
                    lease_secs: match u32::from_be_bytes(fixed::<4>(&body[51..55])) {
                        0 => {
                            return Err(Error::Decode(crate::DecodeError::ZeroField {
                                field: "lease duration",
                            }));
                        }
                        lease_secs => lease_secs,
                    },
                }))
            }
            8 => {
                exact(body.len(), 130)?;
                Ok(Self::ReserveAddress(ReserveAddress {
                    claim: AddressClaimId::try_from(fixed::<32>(&body[..32]))?,
                    realm: RealmId::try_from(fixed::<16>(&body[32..48]))?,
                    pool: PoolId::try_from(fixed::<16>(&body[48..64]))?,
                    node: nonzero(fixed::<32>(&body[64..96]), "node")?,
                    address: address(&body[96..113])?,
                    kind: match body[113] {
                        1 => AddressClaimKind::Static,
                        2 => AddressClaimKind::Dynamic,
                        3 => AddressClaimKind::Guest,
                        4 => AddressClaimKind::Vip,
                        5 => AddressClaimKind::Pinned,
                        _ => {
                            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                                field: "address claim kind",
                                reason: "unknown kind",
                            }));
                        }
                    },
                    generation: u64::from_be_bytes(fixed::<8>(&body[114..122])),
                    valid_until: match u64::from_be_bytes(fixed::<8>(&body[122..130])) {
                        0 => {
                            return Err(Error::Decode(crate::DecodeError::ZeroField {
                                field: "claim expiration",
                            }));
                        }
                        valid_until => valid_until,
                    },
                }))
            }
            9 => {
                exact(body.len(), 32)?;
                Ok(Self::ReleaseAddress(ReleaseAddress {
                    claim: AddressClaimId::try_from(fixed::<32>(body))?,
                }))
            }
            10 => {
                exact(body.len(), 21)?;
                let enabled = flag(body[16])?;
                let max_lease_secs = u32::from_be_bytes(fixed::<4>(&body[17..21]));
                if enabled != (max_lease_secs != 0) {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "guest lease",
                        reason: "enabled status and maximum lease must agree",
                    }));
                }
                Ok(Self::SetGuestPolicy(SetGuestPolicy {
                    resource: ResourceId::try_from(fixed::<16>(&body[..16]))?,
                    enabled,
                    max_lease_secs,
                }))
            }
            11 => {
                exact(body.len(), 34)?;
                Ok(Self::SetConnectivityPolicy(SetConnectivityPolicy {
                    node: nonzero(fixed::<32>(&body[..32]), "node")?,
                    mapping_allow: flag(body[32])?,
                    dht_allow: match body[33] {
                        0 => DhtMode::Off,
                        1 => DhtMode::Lookup,
                        2 => DhtMode::Announce,
                        _ => {
                            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                                field: "DHT mode",
                                reason: "unknown mode",
                            }));
                        }
                    },
                }))
            }
            12 => {
                exact(body.len(), 105)?;
                let rule = PacketFilterRule {
                    rule: RuleId::new(fixed(&body[..16])).ok_or(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "packet ACL rule",
                        reason: "invalid identifier or rule fields",
                    }))?,
                    priority: u16::from_be_bytes(fixed(&body[16..18])),
                    src: packet_address(&body[18..52])?,
                    dst: packet_address(&body[52..86])?,
                    proto: packet_proto(&body[86..88])?,
                    src_port_start: u16::from_be_bytes(fixed(&body[88..90])),
                    src_port_end: u16::from_be_bytes(fixed(&body[90..92])),
                    dst_port_start: u16::from_be_bytes(fixed(&body[92..94])),
                    dst_port_end: u16::from_be_bytes(fixed(&body[94..96])),
                    effect: match body[96] {
                        1 => Effect::Allow,
                        2 => Effect::Deny,
                        _ => {
                            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                                field: "rule effect",
                                reason: "unknown effect",
                            }));
                        }
                    },
                    valid_until: u64::from_be_bytes(fixed(&body[97..105])),
                };
                if !rule.is_valid() {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "packet ACL rule",
                        reason: "invalid identifier or rule fields",
                    }));
                }
                Ok(Self::PutPacketAclRule(rule))
            }
            13 => {
                exact(body.len(), 48)?;
                Ok(Self::RemovePacketAclRule(RemovePacketAclRule {
                    rule: RuleId::try_from(fixed::<16>(&body[..16]))?,
                    expected: OpId::from_bytes(nonzero(fixed(&body[16..48]), "expected operation")?),
                }))
            }
            14 | 15 => {
                exact(body.len(), if *tag == 14 { 99 } else { 96 })?;
                let node = fixed(&body[..32]);
                let peer = fixed(&body[32..64]);
                validate_path_pair(&node, &peer)?;
                let expected_op = OpId::from_bytes(fixed(&body[64..96]));
                if *tag == 15 {
                    return Ok(Self::RemovePathPolicy(RemovePathPolicy {
                        node,
                        peer,
                        expected_op,
                    }));
                }
                Ok(Self::PutPathPolicy(PutPathPolicy {
                    node,
                    peer,
                    expected_op,
                    enforcement: match body[96] {
                        0 => Enforcement::Advisory,
                        1 => Enforcement::Guarded,
                        _ => {
                            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                                field: "path policy",
                                reason: "invalid peer pair or policy setting",
                            }));
                        }
                    },
                    route: match body[97] {
                        0 => RoutePolicy::PreferDirect,
                        1 => RoutePolicy::PreferRelay,
                        2 => RoutePolicy::DirectOnly,
                        3 => RoutePolicy::RelayOnly,
                        _ => {
                            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                                field: "path policy",
                                reason: "invalid peer pair or policy setting",
                            }));
                        }
                    },
                    family: match body[98] {
                        0 => PathFamily::Any,
                        1 => PathFamily::Ipv4Only,
                        2 => PathFamily::Ipv6Only,
                        _ => {
                            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                                field: "path policy",
                                reason: "invalid peer pair or policy setting",
                            }));
                        }
                    },
                }))
            }
            16 => {
                exact(body.len(), 139)?;
                let rule = FirewallRule {
                    context: fixed(&body[..32]),
                    rule: RuleId::new(fixed(&body[32..48])).ok_or(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "firewall rule",
                        reason: "invalid identifier or rule fields",
                    }))?,
                    priority: u16::from_be_bytes(fixed(&body[48..50])),
                    init_direction: match body[50] {
                        1 => Direction::LocalToRemote,
                        2 => Direction::RemoteToLocal,
                        _ => {
                            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                                field: "firewall direction",
                                reason: "unknown direction",
                            }));
                        }
                    },
                    src: CidrPrefix::new(address(&body[51..68])?, body[68])?,
                    dst: CidrPrefix::new(address(&body[69..86])?, body[86])?,
                    protocol: body[87],
                    src_ports: (
                        u16::from_be_bytes(fixed(&body[88..90])),
                        u16::from_be_bytes(fixed(&body[90..92])),
                    ),
                    dst_ports: (
                        u16::from_be_bytes(fixed(&body[92..94])),
                        u16::from_be_bytes(fixed(&body[94..96])),
                    ),
                    icmp_type: body[96],
                    icmp_code: body[97],
                    effect: match body[98] {
                        1 => Effect::Allow,
                        2 => Effect::Deny,
                        _ => {
                            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                                field: "rule effect",
                                reason: "unknown effect",
                            }));
                        }
                    },
                    valid_until: u64::from_be_bytes(fixed(&body[99..107])),
                };
                if !rule.is_valid() {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "firewall rule",
                        reason: "invalid identifier or rule fields",
                    }));
                }
                Ok(Self::PutFirewallRule(PutFirewallRule {
                    rule,
                    expected_op: OpId::from_bytes(fixed(&body[107..139])),
                }))
            }
            17 => {
                exact(body.len(), 80)?;
                Ok(Self::RemoveFirewallRule(RemoveFirewallRule {
                    context: nonzero(fixed(&body[..32]), "context")?,
                    rule: RuleId::try_from(fixed::<16>(&body[32..48]))?,
                    expected_op: OpId::from_bytes(nonzero(fixed(&body[48..80]), "expected operation")?),
                }))
            }
            18 => {
                exact(body.len(), 145)?;
                let generation = u64::from_be_bytes(fixed(&body[32..40]));
                let version = u64::from_be_bytes(fixed(&body[40..48]));
                if generation == 0 || version == 0 {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "peering version",
                        reason: "generation and version must be nonzero",
                    }));
                }
                Ok(Self::PeeringApproval(PeeringApproval {
                    import_key: nonzero(fixed(&body[..32]), "peering import key")?,
                    generation,
                    version,
                    digest: nonzero(fixed(&body[48..80]), "peering digest")?,
                    limits: nonzero(fixed(&body[80..112]), "peering limits")?,
                    expected_op: OpId::from_bytes(fixed(&body[112..144])),
                    enabled: match body[144] {
                        0 => false,
                        1 => true,
                        _ => {
                            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                                field: "peering enabled flag",
                                reason: "must be zero or one",
                            }));
                        }
                    },
                }))
            }
            25 => {
                if body.len() < 144 {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "peering relay",
                        reason: "invalid encoding length",
                    }));
                }
                let remote_network = fixed::<6>(&body[..6]);
                let remote_root = nonzero(fixed::<32>(&body[6..38]), "peering relay remote root")?;
                let relay = nonzero(fixed::<32>(&body[38..70]), "peering relay node")?;
                let count = usize::from(body[70]);
                if !(1..=PEERING_RELAY_MAX_NODES).contains(&count) || body.len() != 112 + 32 * count {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "peering relay",
                        reason: "invalid node count or encoding length",
                    }));
                }
                let mut nodes = Vec::with_capacity(count);
                let mut last = [0u8; 32];
                for index in 0..count {
                    let start = 71 + index * 32;
                    let node = nonzero(fixed::<32>(&body[start..start + 32]), "peering relay node")?;
                    if node == last {
                        return Err(Error::Decode(crate::DecodeError::InvalidValue {
                            field: "peering relay",
                            reason: "nodes must be strictly ordered and unique",
                        }));
                    }
                    last = node;
                    nodes.push(node);
                }
                let tail = 71 + count * 32;
                let valid_until = match u64::from_be_bytes(fixed::<8>(&body[tail..tail + 8])) {
                    0 => {
                        return Err(Error::Decode(crate::DecodeError::ZeroField {
                            field: "peering relay expiration",
                        }));
                    }
                    value => value,
                };
                let expected_op = OpId::from_bytes(fixed::<32>(&body[tail + 8..tail + 40]));
                let enabled = flag(body[tail + 40])?;
                if remote_network == [0; 6] {
                    return Err(Error::Decode(crate::DecodeError::ZeroField {
                        field: "peering relay remote network",
                    }));
                }
                if nodes.binary_search(&relay).is_ok() {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "peering relay",
                        reason: "relay node cannot also be a local endpoint",
                    }));
                }
                Ok(Self::PeeringRelay(PeeringRelay {
                    remote_network,
                    remote_root,
                    relay,
                    nodes,
                    valid_until,
                    expected_op,
                    enabled,
                }))
            }
            20 => {
                exact(body.len(), 1)?;
                Ok(Self::SetNodeDefault(match body[0] {
                    1 => Effect::Allow,
                    2 => Effect::Deny,
                    _ => {
                        return Err(Error::Decode(crate::DecodeError::InvalidValue {
                            field: "rule effect",
                            reason: "unknown effect",
                        }));
                    }
                }))
            }
            21 => {
                let domain = std::str::from_utf8(body).map_err(|_| GovernanceError::DnsInvalidDomain)?;
                if !domain.strip_suffix(".bee").is_some_and(dns_label) {
                    return Err(GovernanceError::DnsInvalidDomain.into());
                }
                Ok(Self::SetDnsDomain(domain.to_owned()))
            }
            22 => {
                let (node, name) = body.split_at_checked(32).ok_or(GovernanceError::DnsInvalidName)?;
                Ok(Self::SetNodeName {
                    node: nonzero(fixed(node), "node")?,
                    name: dns_alias(name)?,
                })
            }
            23 => {
                let (service, name) = body.split_at_checked(16).ok_or(GovernanceError::DnsInvalidService)?;
                let service = fixed(service);
                if service == [0; 16] {
                    return Err(GovernanceError::DnsInvalidService.into());
                }
                Ok(Self::SetServiceName {
                    service,
                    name: dns_alias(name)?,
                })
            }
            24 => {
                let (&len, rest) = body.split_first().ok_or(GovernanceError::DnsInvalidName)?;
                let (name, target) = rest
                    .split_at_checked(usize::from(len))
                    .ok_or(GovernanceError::DnsInvalidName)?;
                let name = dns_alias(name)?.ok_or(GovernanceError::DnsInvalidName)?;
                let target = if target.is_empty() {
                    None
                } else {
                    let target = std::str::from_utf8(target).map_err(|_| GovernanceError::DnsInvalidName)?;
                    if !dns_label(target) || target == "svc" {
                        return Err(GovernanceError::DnsInvalidName.into());
                    }
                    Some(target.to_owned())
                };
                Ok(Self::SetDnsAlias { name, target })
            }
            26 => {
                exact(body.len(), 95)?;
                let remote_network = nonzero(fixed::<6>(&body[..6]), "peering remote network")?;
                let remote_root = nonzero(fixed::<32>(&body[6..38]), "peering remote root")?;
                let generation = u64::from_be_bytes(fixed::<8>(&body[38..46]));
                let not_before = u64::from_be_bytes(fixed::<8>(&body[46..54]));
                let expires = u64::from_be_bytes(fixed::<8>(&body[54..62]));
                let expected_op = OpId::from_bytes(fixed::<32>(&body[62..94]));
                let enabled = flag(body[94])?;
                if generation == 0
                    || expires == 0
                    || not_before == PERMANENT
                    || (expires != PERMANENT && not_before >= expires)
                {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "peering relation",
                        reason: "invalid generation or validity window",
                    }));
                }
                Ok(Self::PutPeeringRelation(PeeringRelation {
                    remote_network,
                    remote_root,
                    generation,
                    not_before,
                    expires,
                    expected_op,
                    enabled,
                }))
            }
            27 => {
                exact(body.len(), 159)?;
                let relation = PeeringRelationId::from_bytes(fixed::<32>(&body[..32]))?;
                let version = u64::from_be_bytes(fixed::<8>(&body[32..40]));
                let visibility = DiscoveryVisibility::decode(body[40])?;
                let audience = peering_selector(&body[41..79])?;
                let targets = peering_selector(&body[79..117])?;
                let fields = body[117];
                let valid_until = u64::from_be_bytes(fixed::<8>(&body[118..126]));
                let expected_op = OpId::from_bytes(fixed::<32>(&body[126..158]));
                let enabled = flag(body[158])?;
                if version == 0 || fields & !DISCOVERY_FIELDS_ALL != 0 || valid_until == 0 {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "peering discovery policy",
                        reason: "invalid version, field mask or expiration",
                    }));
                }
                Ok(Self::PutPeeringDiscovery(PeeringDiscoveryPolicy {
                    relation,
                    version,
                    visibility,
                    audience,
                    targets,
                    fields,
                    valid_until,
                    expected_op,
                    enabled,
                }))
            }
            28 => {
                if body.len() < 126 || body.len() > MAX_ACTION - 1 {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "peering access rule",
                        reason: "invalid encoding length",
                    }));
                }
                let relation = PeeringRelationId::from_bytes(fixed::<32>(&body[..32]))?;
                let rule = RuleId::try_from(fixed::<16>(&body[32..48]))?;
                let direction = AccessDirection::decode(body[48])?;
                let effect = effect_name(body[49])?;
                let subject = peering_selector(&body[50..88])?;
                let target = peering_selector(&body[88..126])?;
                let rest = &body[126..];
                let (source, rest) = optional_prefix(rest)?;
                let (destination, rest) = optional_prefix(rest)?;
                if rest.len() != 1 + 4 + 4 + 8 + 8 + 32 {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "peering access rule",
                        reason: "invalid trailing field layout",
                    }));
                }
                let protocol = rest[0];
                let source_ports = port_range(&rest[1..5])?;
                let destination_ports = port_range(&rest[5..9])?;
                let version = u64::from_be_bytes(fixed::<8>(&rest[9..17]));
                let valid_until = u64::from_be_bytes(fixed::<8>(&rest[17..25]));
                let expected_op = OpId::from_bytes(fixed::<32>(&rest[25..57]));
                let rule = PeeringAccessRule {
                    rule,
                    relation,
                    direction,
                    effect,
                    subject,
                    target,
                    source,
                    destination,
                    protocol,
                    source_ports,
                    destination_ports,
                    version,
                    valid_until,
                    expected_op,
                };
                rule.validate()?;
                Ok(Self::PutPeeringAccessRule(rule))
            }
            29 => {
                exact(body.len(), 80)?;
                Ok(Self::RemovePeeringAccessRule(RemovePeeringAccessRule {
                    relation: PeeringRelationId::from_bytes(fixed::<32>(&body[..32]))?,
                    rule: RuleId::try_from(fixed::<16>(&body[32..48]))?,
                    expected_op: OpId::from_bytes(fixed::<32>(&body[48..80])),
                }))
            }
            30 => {
                exact(body.len(), 170)?;
                let relation = PeeringRelationId::from_bytes(fixed::<32>(&body[..32]))?;
                let role = RelayPolicyRole::decode(body[32])?;
                let version = u64::from_be_bytes(fixed::<8>(&body[33..41]));
                let members = peering_selector(&body[41..79])?;
                let providers = peering_selector(&body[79..117])?;
                let max_circuits = u16::from_be_bytes(fixed::<2>(&body[117..119]));
                let max_pending = u16::from_be_bytes(fixed::<2>(&body[119..121]));
                let max_queued_bytes = u32::from_be_bytes(fixed::<4>(&body[121..125]));
                let max_bytes_per_sec = u32::from_be_bytes(fixed::<4>(&body[125..129]));
                let valid_until = u64::from_be_bytes(fixed::<8>(&body[129..137]));
                let expected_op = OpId::from_bytes(fixed::<32>(&body[137..169]));
                let enabled = flag(body[169])?;
                if version == 0
                    || max_circuits == 0
                    || max_queued_bytes == 0
                    || max_bytes_per_sec == 0
                    || valid_until == 0
                {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "peering relay policy",
                        reason: "invalid version, resource quota or expiration",
                    }));
                }
                Ok(Self::PutPeeringRelayPolicy(PeeringRelayPolicy {
                    relation,
                    role,
                    version,
                    members,
                    providers,
                    max_circuits,
                    max_pending,
                    max_queued_bytes,
                    max_bytes_per_sec,
                    valid_until,
                    expected_op,
                    enabled,
                }))
            }
            31 => {
                exact(body.len(), 96)?;
                let relation = PeeringRelationId::from_bytes(fixed::<32>(&body[..32]))?;
                let version = u64::from_be_bytes(fixed::<8>(&body[32..40]));
                let flags = body[40];
                if flags & !3 != 0 || version == 0 {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "peering resources policy",
                        reason: "unknown flags or zero version",
                    }));
                }
                let max_sessions = u16::from_be_bytes(fixed::<2>(&body[41..43]));
                let max_circuits = u16::from_be_bytes(fixed::<2>(&body[43..45]));
                let max_pending = u16::from_be_bytes(fixed::<2>(&body[45..47]));
                let max_queued_bytes = u32::from_be_bytes(fixed::<4>(&body[47..51]));
                let max_bytes_per_sec = u32::from_be_bytes(fixed::<4>(&body[51..55]));
                let valid_until = u64::from_be_bytes(fixed::<8>(&body[55..63]));
                let expected_op = OpId::from_bytes(fixed::<32>(&body[63..95]));
                let enabled = flag(body[95])?;
                if max_sessions == 0
                    || max_circuits == 0
                    || max_queued_bytes == 0
                    || max_bytes_per_sec == 0
                    || valid_until == 0
                {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "peering resources policy",
                        reason: "invalid resource quota or expiration",
                    }));
                }
                Ok(Self::PutPeeringResources(PeeringResourcesPolicy {
                    relation,
                    version,
                    access_forward: flags & 1 != 0,
                    relay_forward: flags & 2 != 0,
                    max_sessions,
                    max_circuits,
                    max_pending,
                    max_queued_bytes,
                    max_bytes_per_sec,
                    valid_until,
                    expected_op,
                    enabled,
                }))
            }
            _ => Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "management action tag",
                reason: "unknown action",
            })),
        }
    }

    fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::SetNodeDefault(effect) => out.extend([20, *effect as u8]),
            Self::SetDnsDomain(domain) => {
                out.push(21);
                out.extend(domain.as_bytes());
            }
            Self::SetNodeName { node, name } => {
                out.push(22);
                out.extend(node);
                if let Some(name) = name {
                    out.extend(name.as_bytes());
                }
            }
            Self::SetServiceName { service, name } => {
                out.push(23);
                out.extend(service);
                if let Some(name) = name {
                    out.extend(name.as_bytes());
                }
            }
            Self::SetDnsAlias { name, target } => {
                out.push(24);
                out.push(u8::try_from(name.len()).unwrap_or(0));
                out.extend(name.as_bytes());
                if let Some(target) = target {
                    out.extend(target.as_bytes());
                }
            }
            Self::PeeringApproval(approval) => {
                out.push(18);
                out.extend_from_slice(&approval.import_key);
                out.extend_from_slice(&approval.generation.to_be_bytes());
                out.extend_from_slice(&approval.version.to_be_bytes());
                out.extend_from_slice(&approval.digest);
                out.extend_from_slice(&approval.limits);
                out.extend_from_slice(approval.expected_op.as_bytes());
                out.push(u8::from(approval.enabled));
            }
            Self::PeeringRelay(relay) => {
                out.push(25);
                out.extend_from_slice(&relay.remote_network);
                out.extend_from_slice(&relay.remote_root);
                out.extend_from_slice(&relay.relay);
                out.push(relay.nodes.len() as u8);
                for node in &relay.nodes {
                    out.extend_from_slice(node);
                }
                out.extend_from_slice(&relay.valid_until.to_be_bytes());
                out.extend_from_slice(relay.expected_op.as_bytes());
                out.push(u8::from(relay.enabled));
            }
            Self::GrantCapability(grant) => {
                out.push(1);
                out.extend_from_slice(&grant.subject.0);
                out.extend_from_slice(&grant.mask.to_be_bytes());
                out.extend_from_slice(&grant.scope.serialize());
                out.extend_from_slice(&grant.not_before.to_be_bytes());
                out.extend_from_slice(&grant.expires.to_be_bytes());
            }
            Self::RevokeCapability(revoke) => {
                out.push(2);
                out.extend_from_slice(revoke.grant.as_bytes());
            }
            Self::AddMember(member) => {
                out.push(if member.group.is_some() { 19 } else { 3 });
                out.extend_from_slice(&member.node);
                out.extend_from_slice(&member.expires.to_be_bytes());
                out.push(u8::from(member.relay));
                out.push(u8::from(member.data));
                if let Some(group) = member.group {
                    out.extend_from_slice(&group.get().to_be_bytes());
                }
            }
            Self::RemoveMember(member) => {
                out.push(4);
                out.extend_from_slice(&member.node);
            }
            Self::PutAclRule(rule) => {
                out.push(5);
                out.extend_from_slice(rule.rule.as_bytes());
                out.extend_from_slice(&rule.subject);
                out.extend_from_slice(rule.resource.as_bytes());
                out.push(rule.effect as u8);
                out.extend_from_slice(&rule.valid_until.to_be_bytes());
            }
            Self::RemoveAclRule(remove) => {
                out.push(6);
                out.extend_from_slice(remove.rule.as_bytes());
                out.extend_from_slice(remove.expected.as_bytes());
            }
            Self::SetIpPool(pool) => {
                out.push(7);
                out.extend_from_slice(pool.pool.as_bytes());
                out.extend_from_slice(pool.realm.as_bytes());
                out.extend_from_slice(&address_bytes(pool.address));
                out.push(pool.prefix_len);
                out.push(pool.kind as u8);
                out.extend_from_slice(&pool.lease_secs.to_be_bytes());
            }
            Self::ReserveAddress(claim) => {
                out.push(8);
                out.extend_from_slice(claim.claim.as_bytes());
                out.extend_from_slice(claim.realm.as_bytes());
                out.extend_from_slice(claim.pool.as_bytes());
                out.extend_from_slice(&claim.node);
                out.extend_from_slice(&address_bytes(claim.address));
                out.push(claim.kind as u8);
                out.extend_from_slice(&claim.generation.to_be_bytes());
                out.extend_from_slice(&claim.valid_until.to_be_bytes());
            }
            Self::ReleaseAddress(release) => {
                out.push(9);
                out.extend_from_slice(release.claim.as_bytes());
            }
            Self::SetGuestPolicy(policy) => {
                out.push(10);
                out.extend_from_slice(policy.resource.as_bytes());
                out.push(u8::from(policy.enabled));
                out.extend_from_slice(&policy.max_lease_secs.to_be_bytes());
            }
            Self::PutPacketAclRule(rule) => {
                out.push(12);
                out.extend_from_slice(rule.rule.as_bytes());
                out.extend_from_slice(&rule.priority.to_be_bytes());
                out.extend_from_slice(&packet_address_bytes(rule.src));
                out.extend_from_slice(&packet_address_bytes(rule.dst));
                out.extend_from_slice(&packet_proto_bytes(rule.proto));
                out.extend_from_slice(&rule.src_port_start.to_be_bytes());
                out.extend_from_slice(&rule.src_port_end.to_be_bytes());
                out.extend_from_slice(&rule.dst_port_start.to_be_bytes());
                out.extend_from_slice(&rule.dst_port_end.to_be_bytes());
                out.push(rule.effect as u8);
                out.extend_from_slice(&rule.valid_until.to_be_bytes());
            }
            Self::RemovePacketAclRule(remove) => {
                out.push(13);
                out.extend_from_slice(remove.rule.as_bytes());
                out.extend_from_slice(remove.expected.as_bytes());
            }
            Self::SetConnectivityPolicy(policy) => {
                out.push(11);
                out.extend_from_slice(&policy.node);
                out.push(u8::from(policy.mapping_allow));
                out.push(policy.dht_allow as u8);
            }
            Self::PutPathPolicy(policy) => {
                out.push(14);
                out.extend_from_slice(&policy.node);
                out.extend_from_slice(&policy.peer);
                out.extend_from_slice(policy.expected_op.as_bytes());
                out.push(match policy.enforcement {
                    Enforcement::Advisory => 0,
                    Enforcement::Guarded => 1,
                });
                out.push(match policy.route {
                    RoutePolicy::PreferDirect => 0,
                    RoutePolicy::PreferRelay => 1,
                    RoutePolicy::DirectOnly => 2,
                    RoutePolicy::RelayOnly => 3,
                });
                out.push(match policy.family {
                    PathFamily::Any => 0,
                    PathFamily::Ipv4Only => 1,
                    PathFamily::Ipv6Only => 2,
                });
            }
            Self::RemovePathPolicy(remove) => {
                out.push(15);
                out.extend_from_slice(&remove.node);
                out.extend_from_slice(&remove.peer);
                out.extend_from_slice(remove.expected_op.as_bytes());
            }
            Self::PutFirewallRule(put) => {
                let rule = &put.rule;
                out.push(16);
                out.extend_from_slice(&rule.context);
                out.extend_from_slice(rule.rule.as_bytes());
                out.extend_from_slice(&rule.priority.to_be_bytes());
                out.push(rule.init_direction as u8);
                for prefix in [rule.src, rule.dst] {
                    out.extend_from_slice(&address_bytes(prefix.addr()));
                    out.push(prefix.prefix_len());
                }
                out.push(rule.protocol);
                for (first, last) in [rule.src_ports, rule.dst_ports] {
                    out.extend_from_slice(&first.to_be_bytes());
                    out.extend_from_slice(&last.to_be_bytes());
                }
                out.extend([rule.icmp_type, rule.icmp_code, rule.effect as u8]);
                out.extend_from_slice(&rule.valid_until.to_be_bytes());
                out.extend_from_slice(put.expected_op.as_bytes());
            }
            Self::RemoveFirewallRule(remove) => {
                out.push(17);
                out.extend_from_slice(&remove.context);
                out.extend_from_slice(remove.rule.as_bytes());
                out.extend_from_slice(remove.expected_op.as_bytes());
            }
            Self::PutPeeringRelation(relation) => {
                out.push(26);
                out.extend_from_slice(&relation.remote_network);
                out.extend_from_slice(&relation.remote_root);
                out.extend_from_slice(&relation.generation.to_be_bytes());
                out.extend_from_slice(&relation.not_before.to_be_bytes());
                out.extend_from_slice(&relation.expires.to_be_bytes());
                out.extend_from_slice(relation.expected_op.as_bytes());
                out.push(u8::from(relation.enabled));
            }
            Self::PutPeeringDiscovery(policy) => {
                out.push(27);
                out.extend_from_slice(&policy.relation.bytes());
                out.extend_from_slice(&policy.version.to_be_bytes());
                out.push(policy.visibility as u8);
                out.extend_from_slice(&peering_selector_bytes(&policy.audience));
                out.extend_from_slice(&peering_selector_bytes(&policy.targets));
                out.push(policy.fields);
                out.extend_from_slice(&policy.valid_until.to_be_bytes());
                out.extend_from_slice(policy.expected_op.as_bytes());
                out.push(u8::from(policy.enabled));
            }
            Self::PutPeeringAccessRule(rule) => {
                out.push(28);
                out.extend_from_slice(&rule.relation.bytes());
                out.extend_from_slice(rule.rule.as_bytes());
                out.push(rule.direction as u8);
                out.push(rule.effect as u8);
                out.extend_from_slice(&peering_selector_bytes(&rule.subject));
                out.extend_from_slice(&peering_selector_bytes(&rule.target));
                out.extend(optional_prefix_bytes(rule.source));
                out.extend(optional_prefix_bytes(rule.destination));
                out.push(rule.protocol);
                out.extend_from_slice(&rule.source_ports.start.to_be_bytes());
                out.extend_from_slice(&rule.source_ports.end.to_be_bytes());
                out.extend_from_slice(&rule.destination_ports.start.to_be_bytes());
                out.extend_from_slice(&rule.destination_ports.end.to_be_bytes());
                out.extend_from_slice(&rule.version.to_be_bytes());
                out.extend_from_slice(&rule.valid_until.to_be_bytes());
                out.extend_from_slice(rule.expected_op.as_bytes());
            }
            Self::RemovePeeringAccessRule(remove) => {
                out.push(29);
                out.extend_from_slice(&remove.relation.bytes());
                out.extend_from_slice(remove.rule.as_bytes());
                out.extend_from_slice(remove.expected_op.as_bytes());
            }
            Self::PutPeeringRelayPolicy(policy) => {
                out.push(30);
                out.extend_from_slice(&policy.relation.bytes());
                out.push(policy.role as u8);
                out.extend_from_slice(&policy.version.to_be_bytes());
                out.extend_from_slice(&peering_selector_bytes(&policy.members));
                out.extend_from_slice(&peering_selector_bytes(&policy.providers));
                out.extend_from_slice(&policy.max_circuits.to_be_bytes());
                out.extend_from_slice(&policy.max_pending.to_be_bytes());
                out.extend_from_slice(&policy.max_queued_bytes.to_be_bytes());
                out.extend_from_slice(&policy.max_bytes_per_sec.to_be_bytes());
                out.extend_from_slice(&policy.valid_until.to_be_bytes());
                out.extend_from_slice(policy.expected_op.as_bytes());
                out.push(u8::from(policy.enabled));
            }
            Self::PutPeeringResources(policy) => {
                out.push(31);
                out.extend_from_slice(&policy.relation.bytes());
                out.extend_from_slice(&policy.version.to_be_bytes());
                let mut flags = 0u8;
                if policy.access_forward {
                    flags |= 1;
                }
                if policy.relay_forward {
                    flags |= 2;
                }
                out.push(flags);
                out.extend_from_slice(&policy.max_sessions.to_be_bytes());
                out.extend_from_slice(&policy.max_circuits.to_be_bytes());
                out.extend_from_slice(&policy.max_pending.to_be_bytes());
                out.extend_from_slice(&policy.max_queued_bytes.to_be_bytes());
                out.extend_from_slice(&policy.max_bytes_per_sec.to_be_bytes());
                out.extend_from_slice(&policy.valid_until.to_be_bytes());
                out.extend_from_slice(policy.expected_op.as_bytes());
                out.push(u8::from(policy.enabled));
            }
        }
        out
    }
}

impl Op {
    pub fn signing_input(&self) -> Result<Vec<u8>> {
        self.input()
    }

    /// Signs the canonical bytes; the author public key is the signer's Ed25519 key.
    pub fn signed(identity: &Identity, claims: OperationClaims, action: Action) -> Result<Self> {
        let mut op = Self {
            claims,
            author_public: identity.public(),
            action,
            signature: [0; SIG_LEN],
        };
        op.validate()?;
        op.signature = identity.sign(&op.input()?);
        Ok(op)
    }

    /// Encodes the canonical ConfigOp; structural checks run again.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = self.body()?;
        out.extend_from_slice(&self.signature);
        if out.len() > MAX_OP {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "management operation length",
                reason: "outside bounds or inconsistent with contents",
            }));
        }
        Ok(out)
    }

    /// Bytes only: magic, schema, counts, lengths, ordering and value bounds.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let (body, signature) =
            bytes
                .split_last_chunk::<SIG_LEN>()
                .ok_or(Error::Decode(crate::DecodeError::InvalidValue {
                    field: "management operation length",
                    reason: "outside bounds or inconsistent with contents",
                }))?;
        Self::decode_body(body, *signature)
    }

    /// 解码规范的治理提案签名输入。返回的提案尚未签名，`signature` 全为零。
    pub fn decode_signing_input(bytes: &[u8]) -> Result<Self> {
        let body = bytes
            .strip_prefix(OP_SIGN_DOMAIN)
            .ok_or(Error::Decode(crate::DecodeError::InvalidValue {
                field: "operation signing domain",
                reason: "incorrect domain prefix",
            }))?;
        Self::decode_body(body, [0; SIG_LEN])
    }

    fn decode_body(bytes: &[u8], signature: [u8; SIG_LEN]) -> Result<Self> {
        if !(OP_BODY_FIXED..=MAX_OP - SIG_LEN).contains(&bytes.len()) {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "management operation length",
                reason: "outside bounds or inconsistent with contents",
            }));
        }
        if bytes[..4] != OP_MAGIC {
            return Err(Error::Decode(crate::DecodeError::InvalidMagic {
                field: "management operation",
            }));
        }
        if u16::from_be_bytes(fixed::<2>(&bytes[4..6])) != SCHEMA {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "management operation schema",
                reason: "unsupported schema",
            }));
        }
        let count = usize::from(bytes[108]);
        if count > MAX_PARENTS {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "operation parents",
                reason: "too many, zero or not strictly ordered",
            }));
        }
        let action_len_at = 109 + 32 * count;
        if bytes.len() < action_len_at + 2 {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "management operation length",
                reason: "outside bounds or inconsistent with contents",
            }));
        }
        let action_len = usize::from(u16::from_be_bytes(fixed::<2>(&bytes[action_len_at..action_len_at + 2])));
        if !(1..=MAX_ACTION).contains(&action_len) {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "management action length",
                reason: "outside permitted bounds",
            }));
        }
        // Rejects truncation and trailing bytes alike.
        let action_at = action_len_at + 2;
        if bytes.len() != action_at + action_len {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "management operation length",
                reason: "outside bounds or inconsistent with contents",
            }));
        }
        let op = Self {
            claims: OperationClaims {
                network: fixed::<6>(&bytes[6..12]),
                epoch: u64::from_be_bytes(fixed::<8>(&bytes[12..20])),
                author_seq: u64::from_be_bytes(fixed::<8>(&bytes[52..60])),
                issued: u64::from_be_bytes(fixed::<8>(&bytes[60..68])),
                expires: u64::from_be_bytes(fixed::<8>(&bytes[68..76])),
                capability_proof: OpId::from_bytes(fixed::<32>(&bytes[76..108])),
                parents: bytes[109..action_len_at]
                    .as_chunks::<32>()
                    .0
                    .iter()
                    .copied()
                    .map(OpId::from_bytes)
                    .collect(),
            },
            author_public: fixed::<32>(&bytes[20..52]),
            action: Action::decode(&bytes[action_at..])?,
            signature,
        };
        op.validate()?;
        Ok(op)
    }

    /// Author signature over the op domain, plus this op's network/epoch/time window.
    /// This is not an authorization verdict and not a permission to act.
    pub fn verify(&self, network: NetworkId, epoch: u64, at: u64) -> Result<()> {
        self.validate()?;
        if self.claims.network != network {
            return Err(Error::ManagementState(crate::ManagementStateError::NetworkMismatch));
        }
        if self.claims.epoch != epoch {
            return Err(Error::ManagementState(crate::ManagementStateError::EpochMismatch));
        }
        if self.claims.issued > at.saturating_add(MAX_SKEW) {
            return Err(Error::ManagementState(crate::ManagementStateError::IssuedInFuture));
        }
        if at >= self.claims.expires {
            return Err(Error::ManagementState(crate::ManagementStateError::Expired));
        }
        let key = VerifyingKey::from_bytes(&self.author_public)
            .map_err(|_| Error::Rpc(RpcFailure::ManagementBadAuthorKey))?;
        let signature =
            Signature::from_slice(&self.signature).map_err(|_| Error::Rpc(RpcFailure::ManagementBadSignature))?;
        key.verify_strict(&self.input()?, &signature)
            .map_err(|_| Error::Rpc(RpcFailure::ManagementBadSignature))
    }

    /// BLAKE3 over the id domain and the full signed op, signature included.
    pub fn id(&self) -> Result<OpId> {
        let mut hash = blake3::Hasher::new();
        hash.update(OP_ID_DOMAIN);
        hash.update(&self.encode()?);
        Ok(OpId::from_bytes(*hash.finalize().as_bytes()))
    }

    /// Principal of the signing key; the op never inlines its own id.
    pub fn principal(&self) -> PrincipalId {
        principal_id(&self.author_public)
    }

    fn validate(&self) -> Result<()> {
        if self.author_public == [0; 32] {
            return Err(Error::Decode(crate::DecodeError::ZeroField { field: "author" }));
        }
        if self.claims.network == [0; 6] {
            return Err(Error::Decode(crate::DecodeError::ZeroField { field: "network" }));
        }
        if self.claims.epoch == 0 {
            return Err(Error::Decode(crate::DecodeError::ZeroField { field: "epoch" }));
        }
        if self.claims.author_seq == 0 {
            return Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "author sequence",
            }));
        }
        if self.claims.issued == 0 {
            return Err(Error::Decode(crate::DecodeError::ZeroField { field: "issued" }));
        }
        if self.claims.expires != PERMANENT && self.claims.expires <= self.claims.issued {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "operation validity",
                reason: "expiration must follow issue time",
            }));
        }
        if self.claims.parents.len() > MAX_PARENTS
            || self.claims.parents.contains(&OpId::NONE)
            || self.claims.parents.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "operation parents",
                reason: "too many, zero or not strictly ordered",
            }));
        }
        if self.claims.capability_proof != OpId::NONE && !self.claims.parents.contains(&self.claims.capability_proof) {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "capability proof",
                reason: "proof must be a parent",
            }));
        }
        self.action.encode().map(|_| ())
    }

    fn body(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let action = self.action.encode()?;
        let mut out = Vec::with_capacity(OP_FIXED + 32 * self.claims.parents.len() + action.len());
        out.extend_from_slice(&OP_MAGIC);
        out.extend_from_slice(&SCHEMA.to_be_bytes());
        out.extend_from_slice(&self.claims.network);
        out.extend_from_slice(&self.claims.epoch.to_be_bytes());
        out.extend_from_slice(&self.author_public);
        out.extend_from_slice(&self.claims.author_seq.to_be_bytes());
        out.extend_from_slice(&self.claims.issued.to_be_bytes());
        out.extend_from_slice(&self.claims.expires.to_be_bytes());
        out.extend_from_slice(self.claims.capability_proof.as_bytes());
        out.push(self.claims.parents.len() as u8);
        for parent in &self.claims.parents {
            out.extend_from_slice(parent.as_bytes());
        }
        out.extend_from_slice(&(action.len() as u16).to_be_bytes());
        out.extend_from_slice(&action);
        Ok(out)
    }

    fn input(&self) -> Result<Vec<u8>> {
        let mut input = OP_SIGN_DOMAIN.to_vec();
        input.extend(self.body()?);
        Ok(input)
    }
}

impl Commit {
    /// The root appends the next sequence number and predecessor hash; it never signs a
    /// proposal it has not verified against pre-commit state.
    pub fn signed(root: &Identity, op: Op, seq: u64, previous: CommitId, at: u64) -> Result<Self> {
        let mut commit = Self {
            op,
            seq,
            previous,
            committed_at: at,
            signature: [0; SIG_LEN],
        };
        commit.validate()?;
        commit.signature = root.sign(&commit.input()?);
        Ok(commit)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = self.body()?;
        out.extend_from_slice(&self.signature);
        if out.len() > MAX_COMMIT {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "management commit length",
                reason: "outside bounds or inconsistent with operation",
            }));
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < COMMIT_OVERHEAD + OP_FIXED || bytes.len() > MAX_COMMIT {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "management commit length",
                reason: "outside bounds or inconsistent with operation",
            }));
        }
        if bytes[..4] != COMMIT_MAGIC {
            return Err(Error::Decode(crate::DecodeError::InvalidMagic {
                field: "management commit",
            }));
        }
        let op_len = usize::from(u16::from_be_bytes(fixed::<2>(&bytes[4..6])));
        if !(OP_FIXED..=MAX_OP).contains(&op_len) || bytes.len() != COMMIT_OVERHEAD + op_len {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "management commit length",
                reason: "outside bounds or inconsistent with operation",
            }));
        }
        let op_end = 6 + op_len;
        let commit = Self {
            op: Op::decode(&bytes[6..op_end])?,
            seq: u64::from_be_bytes(fixed::<8>(&bytes[op_end..op_end + 8])),
            previous: CommitId::from_bytes(fixed(&bytes[op_end + 8..op_end + 40])),
            committed_at: u64::from_be_bytes(fixed::<8>(&bytes[op_end + 40..op_end + 48])),
            signature: fixed::<64>(&bytes[op_end + 48..]),
        };
        commit.validate()?;
        Ok(commit)
    }

    /// Root signature over the commit domain plus the op's own signature and window.
    /// A valid seal is still not an authorization: [`State`](super::State) re-checks it.
    pub fn verify(&self, root: &[u8; 32], network: NetworkId, epoch: u64) -> Result<()> {
        self.validate()?;
        let key = VerifyingKey::from_bytes(root).map_err(|_| Error::Rpc(RpcFailure::BadPublicKey))?;
        let signature =
            Signature::from_slice(&self.signature).map_err(|_| Error::Rpc(RpcFailure::ManagementBadSignature))?;
        key.verify_strict(&self.input()?, &signature)
            .map_err(|_| Error::Rpc(RpcFailure::ManagementBadSignature))?;
        self.op.verify(network, epoch, self.committed_at)
    }

    /// BLAKE3 over the id domain and the full seal, signature included.
    pub fn id(&self) -> Result<CommitId> {
        let mut hash = blake3::Hasher::new();
        hash.update(COMMIT_ID_DOMAIN);
        hash.update(&self.encode()?);
        Ok(CommitId::from_bytes(*hash.finalize().as_bytes()))
    }

    fn validate(&self) -> Result<()> {
        if self.seq == 0 {
            return Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "commit sequence",
            }));
        }
        if self.committed_at == 0 {
            return Err(Error::Decode(crate::DecodeError::ZeroField { field: "commit time" }));
        }
        // The first commit has no predecessor; every later one must reference one.
        if !self.previous.valid_at(self.seq - 1) {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "previous commit",
                reason: "predecessor does not match sequence",
            }));
        }
        self.op.validate()
    }

    fn body(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let op = self.op.encode()?;
        let mut out = Vec::with_capacity(COMMIT_OVERHEAD + op.len());
        out.extend_from_slice(&COMMIT_MAGIC);
        out.extend_from_slice(&(op.len() as u16).to_be_bytes());
        out.extend_from_slice(&op);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(self.previous.as_bytes());
        out.extend_from_slice(&self.committed_at.to_be_bytes());
        Ok(out)
    }

    fn input(&self) -> Result<Vec<u8>> {
        let mut input = COMMIT_SIGN_DOMAIN.to_vec();
        input.extend(self.body()?);
        Ok(input)
    }
}
