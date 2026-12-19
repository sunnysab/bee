//! 面向指定网络和准入组的短期成员地址授权。
//!
//! 该对象只提供签名事实，不证明签发者获得了委派，也不代替签发前的
//! Ticket、治理视图和地址独占检查。调用方必须先取得有效的受限签发者许可，
//! 并将该许可、声明、地址租约和撤销状态的截止时间共同用于会话。

use crate::RpcFailure;
use crate::{
    Error, NetworkId, NodeId, Result,
    identity::{self, Identity},
    routing::CidrPrefix,
};
use std::net::{IpAddr, Ipv6Addr};

const MAGIC: &[u8; 4] = b"PMG1";
const DOMAIN: &[u8] = b"bee-peering-member-grant-v1\0";
pub const MEMBER_GRANT_MAX_TTL_SECS: u64 = 300;
pub const MEMBER_GRANT_MIN_BYTES: usize = 5 + 32 * 4 + 6 * 2 + 8 * 6 + 2 + 33 + 64;
pub const MEMBER_GRANT_MAX_BYTES: usize = MEMBER_GRANT_MIN_BYTES + 33;

/// 签发方相对于接收方的业务方向；回包不自动授权反向发起。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum GrantPurpose {
    PublisherToRecipient = 1,
    RecipientToPublisher = 2,
}

/// 一个精确成员地址及其权威租约代次和到期时间。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantAddress {
    pub address: IpAddr,
    pub generation: u64,
    pub expires: u64,
}

/// 独立签名的短期成员凭据。`audience` 是准入组标识。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberGrant {
    pub publisher: NetworkId,
    pub recipient: NetworkId,
    pub audience: [u8; 32],
    pub declaration: [u8; 32],
    pub subject: [u8; 32],
    pub issuer: [u8; 32],
    pub generation: u64,
    pub version: u64,
    pub ticket_revision: u64,
    pub sequence: u64,
    pub not_before: u64,
    pub expires: u64,
    pub purpose: GrantPurpose,
    /// 规范顺序为 IPv4、IPv6；每族最多一个。
    pub addresses: Vec<GrantAddress>,
    pub signature: [u8; 64],
}

impl MemberGrant {
    fn validate(&self) -> Result<()> {
        if self.publisher == self.recipient
            || [self.publisher, self.recipient].contains(&[0; 6])
            || [self.audience, self.declaration, self.subject, self.issuer].contains(&[0; 32])
            || [
                self.generation,
                self.version,
                self.ticket_revision,
                self.sequence,
                self.not_before,
            ]
            .contains(&0)
            || self.expires <= self.not_before
            || self.expires - self.not_before > MEMBER_GRANT_MAX_TTL_SECS
            || self.addresses.is_empty()
            || self.addresses.len() > 2
        {
            return Err(crate::DecodeError::InvalidValue {
                field: "member grant",
                reason: "invalid identities, revisions, lifetime, or address count",
            }
            .into());
        }
        let subject = ed25519_dalek::VerifyingKey::from_bytes(&self.subject)
            .map_err(|_| Error::Rpc(RpcFailure::BadPublicKey))?;
        if subject.is_weak() {
            return Err(Error::Rpc(RpcFailure::BadPublicKey));
        }
        let mut last = 0;
        for entry in &self.addresses {
            let family = if entry.address.is_ipv4() { 4 } else { 6 };
            if family <= last
                || entry.generation == 0
                || entry.expires < self.expires
                || matches!(entry.address, IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some())
                || !CidrPrefix::new(entry.address, if family == 4 { 32 } else { 128 })?.routable()
            {
                return Err(crate::DecodeError::InvalidValue {
                    field: "member grant address",
                    reason: "addresses must be ordered and routable with valid lease generation and expiry",
                }.into());
            }
            last = family;
        }
        Ok(())
    }

    /// 对已由调用方核实签发资格的事实签名。
    pub fn sign(mut self, issuer: &Identity) -> Result<Self> {
        self.issuer = issuer.public();
        self.validate()?;
        self.signature = issuer.sign(&self.signing_input());
        Ok(self)
    }

    /// 校验已知本地凭据的签名和期限。对端凭据还须通过 `verify_for_network` 核对授权范围。
    pub fn verify_signature_at(&self, wall: u64) -> Result<()> {
        self.validate()?;
        if !(self.not_before..self.expires).contains(&wall) {
            return Err(Error::Rpc(RpcFailure::PeeringGrantExpired));
        }
        let key = ed25519_dalek::VerifyingKey::from_bytes(&self.issuer)
            .map_err(|_| Error::Rpc(RpcFailure::BadPublicKey))?;
        if key.is_weak() {
            return Err(Error::Rpc(RpcFailure::BadPublicKey));
        }
        identity::verify_signature(&self.issuer, &self.signing_input(), &self.signature)
    }

    pub fn node_id(&self) -> NodeId {
        identity::node_id(&self.subject)
    }

    fn prefix(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MEMBER_GRANT_MAX_BYTES - 64);
        out.extend_from_slice(MAGIC);
        out.push(1);
        out.extend_from_slice(&self.publisher);
        out.extend_from_slice(&self.recipient);
        for field in [self.audience, self.declaration, self.subject, self.issuer] {
            out.extend_from_slice(&field);
        }
        for value in [
            self.generation,
            self.version,
            self.ticket_revision,
            self.sequence,
            self.not_before,
            self.expires,
        ] {
            out.extend_from_slice(&value.to_be_bytes());
        }
        out.push(self.purpose as u8);
        out.push(self.addresses.len() as u8);
        for entry in &self.addresses {
            match entry.address {
                IpAddr::V4(ip) => {
                    out.push(4);
                    out.extend_from_slice(&ip.to_ipv6_mapped().octets());
                }
                IpAddr::V6(ip) => {
                    out.push(6);
                    out.extend_from_slice(&ip.octets());
                }
            }
            out.extend_from_slice(&entry.generation.to_be_bytes());
            out.extend_from_slice(&entry.expires.to_be_bytes());
        }
        out
    }

    fn signing_input(&self) -> Vec<u8> {
        let mut input = DOMAIN.to_vec();
        input.extend_from_slice(&self.prefix());
        input
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = self.prefix();
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    /// 只检查结构；接纳凭据还必须调用 `verify_for_network`。
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if !(MEMBER_GRANT_MIN_BYTES..=MEMBER_GRANT_MAX_BYTES).contains(&bytes.len()) {
            return Err(crate::DecodeError::OutOfRange {
                field: "member grant length",
                actual: bytes.len() as u64,
            }
            .into());
        }
        if &bytes[..4] != MAGIC {
            return Err(crate::DecodeError::InvalidMagic {
                field: "member grant",
            }
            .into());
        }
        if bytes[4] != 1 {
            return Err(crate::DecodeError::UnsupportedVersion(bytes[4]).into());
        }
        let mut i = 5;
        fn take<const N: usize>(bytes: &[u8], i: &mut usize) -> Result<[u8; N]> {
            let end = i
                .checked_add(N)
                .ok_or(crate::DecodeError::UnexpectedEof { needed: N })?;
            let value = bytes
                .get(*i..end)
                .ok_or(crate::DecodeError::UnexpectedEof {
                    needed: end.saturating_sub(bytes.len()),
                })?
                .try_into()
                .expect("width checked");
            *i = end;
            Ok(value)
        }
        fn number(bytes: &[u8], i: &mut usize) -> Result<u64> {
            Ok(u64::from_be_bytes(take(bytes, i)?))
        }
        let publisher = take(bytes, &mut i)?;
        let recipient = take(bytes, &mut i)?;
        let audience = take(bytes, &mut i)?;
        let declaration = take(bytes, &mut i)?;
        let subject = take(bytes, &mut i)?;
        let issuer = take(bytes, &mut i)?;
        let generation = number(bytes, &mut i)?;
        let version = number(bytes, &mut i)?;
        let ticket_revision = number(bytes, &mut i)?;
        let sequence = number(bytes, &mut i)?;
        let not_before = number(bytes, &mut i)?;
        let expires = number(bytes, &mut i)?;
        let purpose = match take::<1>(bytes, &mut i)?[0] {
            1 => GrantPurpose::PublisherToRecipient,
            2 => GrantPurpose::RecipientToPublisher,
            _ => {
                return Err(crate::DecodeError::InvalidValue {
                    field: "grant purpose",
                    reason: "unknown direction",
                }
                .into());
            }
        };
        let count = take::<1>(bytes, &mut i)?[0] as usize;
        if !(1..=2).contains(&count) {
            return Err(crate::DecodeError::OutOfRange {
                field: "grant address count",
                actual: count as u64,
            }
            .into());
        }
        let expected = MEMBER_GRANT_MIN_BYTES + (count - 1) * 33;
        if bytes.len() != expected {
            return Err(crate::DecodeError::length("member grant", expected, bytes.len()).into());
        }
        let mut addresses = Vec::with_capacity(count);
        for _ in 0..count {
            let family = take::<1>(bytes, &mut i)?[0];
            let raw = take::<16>(bytes, &mut i)?;
            let address = match family {
                4 => IpAddr::V4(Ipv6Addr::from(raw).to_ipv4_mapped().ok_or(
                    crate::DecodeError::InvalidValue {
                        field: "grant address",
                        reason: "IPv4 address must use IPv4-mapped encoding",
                    },
                )?),
                6 => IpAddr::V6(Ipv6Addr::from(raw)),
                _ => {
                    return Err(crate::DecodeError::InvalidValue {
                        field: "grant address family",
                        reason: "unknown address family",
                    }
                    .into());
                }
            };
            addresses.push(GrantAddress {
                address,
                generation: number(bytes, &mut i)?,
                expires: number(bytes, &mut i)?,
            });
        }
        let signature = take(bytes, &mut i)?;
        let grant = Self {
            publisher,
            recipient,
            audience,
            declaration,
            subject,
            issuer,
            generation,
            version,
            ticket_revision,
            sequence,
            not_before,
            expires,
            purpose,
            addresses,
            signature,
        };
        grant.validate()?;
        Ok(grant)
    }
}

const EXPECTATION_MAGIC: &[u8; 4] = b"PEX1";
/// 一份独立批准的网络对预期，不含签名。
pub const GRANT_EXPECTATION_BYTES: usize = 5 + 32 * 4 + 6 * 2 + 8 * 2 + 1;

/// 调用方从已批准的声明和受限委派中取得的精确预期。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantExpectation {
    pub publisher: NetworkId,
    pub recipient: NetworkId,
    pub audience: [u8; 32],
    pub declaration: [u8; 32],
    pub subject: [u8; 32],
    pub issuer: [u8; 32],
    pub generation: u64,
    pub version: u64,
    pub purpose: GrantPurpose,
}

impl GrantExpectation {
    /// 确定性编码：固定长度、固定字段顺序，不含签名。
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(GRANT_EXPECTATION_BYTES);
        out.extend_from_slice(EXPECTATION_MAGIC);
        out.push(1);
        out.extend_from_slice(&self.publisher);
        out.extend_from_slice(&self.recipient);
        for field in [self.audience, self.declaration, self.subject, self.issuer] {
            out.extend_from_slice(&field);
        }
        for value in [self.generation, self.version] {
            out.extend_from_slice(&value.to_be_bytes());
        }
        out.push(self.purpose as u8);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != GRANT_EXPECTATION_BYTES {
            return Err(crate::DecodeError::length(
                "grant expectation",
                GRANT_EXPECTATION_BYTES,
                bytes.len(),
            )
            .into());
        }
        if &bytes[..4] != EXPECTATION_MAGIC {
            return Err(crate::DecodeError::InvalidMagic {
                field: "grant expectation",
            }
            .into());
        }
        if bytes[4] != 1 {
            return Err(crate::DecodeError::UnsupportedVersion(bytes[4]).into());
        }
        let mut i = 5;
        fn take<const N: usize>(bytes: &[u8], i: &mut usize) -> Result<[u8; N]> {
            let end = i
                .checked_add(N)
                .ok_or(crate::DecodeError::UnexpectedEof { needed: N })?;
            let value = bytes
                .get(*i..end)
                .ok_or(crate::DecodeError::UnexpectedEof {
                    needed: end.saturating_sub(bytes.len()),
                })?
                .try_into()
                .expect("width checked");
            *i = end;
            Ok(value)
        }
        let publisher = take(bytes, &mut i)?;
        let recipient = take(bytes, &mut i)?;
        let audience = take(bytes, &mut i)?;
        let declaration = take(bytes, &mut i)?;
        let subject = take(bytes, &mut i)?;
        let issuer = take(bytes, &mut i)?;
        let generation = u64::from_be_bytes(take(bytes, &mut i)?);
        let version = u64::from_be_bytes(take(bytes, &mut i)?);
        let purpose = match take::<1>(bytes, &mut i)?[0] {
            1 => GrantPurpose::PublisherToRecipient,
            2 => GrantPurpose::RecipientToPublisher,
            _ => {
                return Err(crate::DecodeError::InvalidValue {
                    field: "grant purpose",
                    reason: "unknown direction",
                }
                .into());
            }
        };
        Ok(Self {
            publisher,
            recipient,
            audience,
            declaration,
            subject,
            issuer,
            generation,
            version,
            purpose,
        })
    }
}

/// 核验签名和精确预期。调用方还需核对 Ticket 水位、撤销状态和上级期限。
pub fn verify_for_network(
    grant: &MemberGrant,
    expected: &GrantExpectation,
    wall: u64,
) -> Result<()> {
    if grant.publisher != expected.publisher
        || grant.recipient != expected.recipient
        || grant.audience != expected.audience
        || grant.declaration != expected.declaration
        || grant.subject != expected.subject
        || grant.issuer != expected.issuer
        || grant.generation != expected.generation
        || grant.version != expected.version
        || grant.purpose != expected.purpose
    {
        return Err(Error::Rpc(RpcFailure::PeeringGrantUntrusted));
    }
    grant.verify_signature_at(wall)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant() -> (MemberGrant, GrantExpectation) {
        let issuer = Identity::generate().unwrap();
        let subject = Identity::generate().unwrap();
        let grant = MemberGrant {
            publisher: [1; 6],
            recipient: [2; 6],
            audience: [3; 32],
            declaration: [4; 32],
            subject: subject.public(),
            issuer: issuer.public(),
            generation: 1,
            version: 2,
            ticket_revision: 3,
            sequence: 4,
            not_before: 100,
            expires: 400,
            purpose: GrantPurpose::PublisherToRecipient,
            addresses: vec![
                GrantAddress {
                    address: "10.1.0.1".parse().unwrap(),
                    generation: 1,
                    expires: 400,
                },
                GrantAddress {
                    address: "fd01::1".parse().unwrap(),
                    generation: 2,
                    expires: 401,
                },
            ],
            signature: [0; 64],
        }
        .sign(&issuer)
        .unwrap();
        let expected = GrantExpectation {
            publisher: grant.publisher,
            recipient: grant.recipient,
            audience: grant.audience,
            declaration: grant.declaration,
            subject: grant.subject,
            issuer: grant.issuer,
            generation: grant.generation,
            version: grant.version,
            purpose: grant.purpose,
        };
        (grant, expected)
    }

    #[test]
    fn peering_grant_roundtrip_and_size() {
        let (grant, expected) = grant();
        let bytes = grant.encode().unwrap();
        assert_eq!(bytes.len(), MEMBER_GRANT_MAX_BYTES);
        assert!(bytes.len() <= bee_wire::envelope::UDP_MAX);
        assert_eq!(MemberGrant::decode(&bytes).unwrap(), grant);
        verify_for_network(&grant, &expected, 100).unwrap();
        assert!(verify_for_network(&grant, &expected, 400).is_err());
        assert!(verify_for_network(&grant, &expected, 99).is_err());
        let mut short = grant.clone();
        short.addresses.pop();
        assert_eq!(short.encode().unwrap().len(), MEMBER_GRANT_MIN_BYTES);
    }

    #[test]
    fn peering_expectation_roundtrip_and_size() {
        let (_, expected) = grant();
        let bytes = expected.encode();
        assert_eq!(bytes.len(), GRANT_EXPECTATION_BYTES);
        assert_eq!(GrantExpectation::decode(&bytes).unwrap(), expected);
        assert!(GrantExpectation::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut wrong = bytes.clone();
        wrong[0] ^= 1;
        assert!(GrantExpectation::decode(&wrong).is_err());
        let mut purpose = bytes;
        *purpose.last_mut().unwrap() = 9;
        assert!(GrantExpectation::decode(&purpose).is_err());
    }

    #[test]
    fn peering_grant_rejects_wrong_network_scope_and_signature() {
        let (grant, mut expected) = grant();
        expected.recipient = [9; 6];
        assert!(verify_for_network(&grant, &expected, 200).is_err());
        expected.recipient = grant.recipient;
        expected.purpose = GrantPurpose::RecipientToPublisher;
        assert!(verify_for_network(&grant, &expected, 200).is_err());
        expected.purpose = grant.purpose;
        expected.version += 1;
        assert!(verify_for_network(&grant, &expected, 200).is_err());
        expected.version = grant.version;
        let mut forged = grant.clone();
        forged.sequence += 1;
        assert!(verify_for_network(&forged, &expected, 200).is_err());
        expected.issuer = Identity::generate().unwrap().public();
        assert!(verify_for_network(&grant, &expected, 200).is_err());
    }

    #[test]
    fn peering_grant_rejects_bad_encoding_and_boundaries() {
        let (grant, _) = grant();
        let bytes = grant.encode().unwrap();
        assert!(MemberGrant::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(MemberGrant::decode(&extra).is_err());
        let mut invalid = grant.clone();
        invalid.addresses[1] = invalid.addresses[0];
        assert!(invalid.encode().is_err());
        invalid = grant.clone();
        invalid.addresses.swap(0, 1);
        assert!(invalid.encode().is_err());
        invalid = grant.clone();
        invalid.addresses[0].expires = 399;
        assert!(invalid.encode().is_err());
        invalid = grant.clone();
        invalid.expires = 401;
        assert!(invalid.encode().is_err());
        invalid = grant;
        invalid.version = 0;
        assert!(invalid.encode().is_err());
    }
}
