//! Typed service-object bodies for GuestGrant, GuestConsent and Revocation.
//!
//! These codecs validate bytes and structural invariants only. They do **not** verify
//! signatures, issuer membership/revision, ACL or PolicyHead freshness, Grant/Consent
//! lifetime, local Consent configuration, member eligibility or revocation state, and
//! they grant no permission. `decode_body` never returns an "authorized" verdict; the
//! caller must still perform signature, member, policy, current-head and local-consent
//! checks before permitting any connection.
use super::array;
use crate::{DecodeError, NetworkId};

/// GuestGrant、GuestConsent 与 Revocation 结构体的字节与不变量校验失败。这里只判断
/// 结构，不做签名、成员资格、策略头新鲜度或授权判断；对外由 `From` 并入顶层 `Error`。
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum GrantError {
    /// 记录结构校验失败；字段名与期望值由 `DecodeError` 携带。
    #[error(transparent)]
    Decode(#[from] crate::DecodeError),
    #[error("grant guest id does not match its public key and network")]
    GuestId,
    #[error("grant capability index is out of range")]
    CapabilityIndex,
    #[error("capability resource kind is not Service or GuestLocalService")]
    CapabilityKind,
    #[error("capability action is not CONNECT_TCP")]
    CapabilityAction,
    #[error("capability direction does not fit its resource kind")]
    CapabilityDirection,
    #[error("revocation target kind is unknown or reserved")]
    RevocationKind,
}
type Result<T> = std::result::Result<T, GrantError>;

fn non_zero<const N: usize>(field: &'static str, bytes: &[u8; N]) -> Result<()> {
    if bytes.iter().all(|byte| *byte == 0) {
        return Err(DecodeError::ZeroField { field }.into());
    }
    Ok(())
}

const GUEST_ID_DOMAIN: &[u8] = b"mesh-guest-id-v1\0";
const GUEST_SERVICE_DOMAIN: &[u8] = b"mesh-guest-service-id-v1\0";
const GRANT_PREFIX: usize = 128;
const CAP_LEN: usize = 85;
const MAX_CAPS: usize = 4;
const MAX_CONNECTIONS: u16 = 16;
const CONSENT_LEN: usize = 106;
const REVOCATION_LEN: usize = 33;

/// GuestID: BLAKE3(`mesh-guest-id-v1\0` || NetworkID || GuestPublic), 32 bytes.
pub fn guest_id(network: NetworkId, guest_public: &[u8; 32]) -> [u8; 32] {
    let mut hash = blake3::Hasher::new();
    hash.update(GUEST_ID_DOMAIN);
    hash.update(&network);
    hash.update(guest_public);
    *hash.finalize().as_bytes()
}

/// GuestLocalResourceID, first 16 bytes: BLAKE3(`mesh-guest-service-id-v1\0` ||
/// NetworkID || GuestID || LocalServiceID).
pub fn guest_service_id(
    network: NetworkId,
    guest_id: &[u8; 32],
    local_service: &[u8; 16],
) -> [u8; 16] {
    let mut hash = blake3::Hasher::new();
    hash.update(GUEST_SERVICE_DOMAIN);
    hash.update(&network);
    hash.update(guest_id);
    hash.update(local_service);
    let digest = hash.finalize();
    array(digest.as_bytes(), 0)
}

/// One 85-byte Grant capability. Fields are declared in wire order, so the derived
/// `Ord` matches the canonical byte order (`u16::cmp` is big-endian numeric order).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Capability {
    pub resource_kind: u8,
    pub resource: [u8; 16],
    pub member: [u8; 32],
    pub port: u16,
    pub action: u8,
    pub direction: u8,
    pub policy_head: [u8; 32],
}

impl Capability {
    fn validate(&self) -> Result<()> {
        // Only (Service, CONNECT_TCP, guest_to_member) and
        // (GuestLocalService, CONNECT_TCP, member_to_guest) are representable.
        if !matches!(self.resource_kind, 1 | 2) {
            return Err(GrantError::CapabilityKind);
        }
        if self.action != 1 {
            return Err(GrantError::CapabilityAction);
        }
        if !matches!((self.resource_kind, self.direction), (1, 2) | (2, 3)) {
            return Err(GrantError::CapabilityDirection);
        }
        non_zero("capability resource", &self.resource)?;
        non_zero("capability member", &self.member)?;
        if self.port == 0 {
            return Err(GrantError::Decode(DecodeError::ZeroField { field: "port" }));
        }
        non_zero("policy head", &self.policy_head)
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.resource_kind);
        out.extend_from_slice(&self.resource);
        out.extend_from_slice(&self.member);
        out.extend_from_slice(&self.port.to_be_bytes());
        out.extend_from_slice(&[self.action, self.direction]);
        out.extend_from_slice(&self.policy_head);
    }

    fn decode(bytes: &[u8]) -> Self {
        Self {
            resource_kind: bytes[0],
            resource: array(bytes, 1),
            member: array(bytes, 17),
            port: u16::from_be_bytes(array(bytes, 49)),
            action: bytes[51],
            direction: bytes[52],
            policy_head: array(bytes, 53),
        }
    }
}

/// GuestGrant body: 128 fixed bytes plus `1..=4` capabilities (213..468 bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub guest_public: [u8; 32],
    /// Must equal `guest_id(network, guest_public)`; lookups use the derived value.
    pub guest_id: [u8; 32],
    pub nonce: [u8; 16],
    pub guest_epoch: [u8; 32],
    pub connection_limit: u16,
    pub rate: u32,
    pub byte_budget: u64,
    pub capabilities: Vec<Capability>,
}

impl Grant {
    /// A renewal may replace expiry, epoch and policy evidence, never the indexed authority
    /// or its budget. Reusing the same nonce with another issuer is not a renewal.
    pub fn lineage(&self, network: NetworkId, issuer: &[u8; 32]) -> [u8; 32] {
        let mut hash = blake3::Hasher::new();
        hash.update(b"mesh-guest-grant-lineage-v1\0");
        hash.update(&network);
        hash.update(issuer);
        hash.update(&self.guest_id);
        hash.update(&self.nonce);
        hash.update(&self.connection_limit.to_be_bytes());
        hash.update(&self.rate.to_be_bytes());
        hash.update(&self.byte_budget.to_be_bytes());
        for cap in &self.capabilities {
            hash.update(&[cap.resource_kind, cap.action, cap.direction]);
            hash.update(&cap.resource);
            hash.update(&cap.member);
            hash.update(&cap.port.to_be_bytes());
        }
        *hash.finalize().as_bytes()
    }

    /// Encodes and validates structure, including the `network`-bound GuestID.
    /// Not a signature, epoch/head freshness or authorization check.
    pub fn encode_body(&self, network: NetworkId) -> Result<Vec<u8>> {
        self.validate(network)?;
        let mut out = Vec::with_capacity(GRANT_PREFIX + CAP_LEN * self.capabilities.len());
        out.extend_from_slice(&self.guest_public);
        out.extend_from_slice(&self.guest_id);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.guest_epoch);
        out.extend_from_slice(&self.connection_limit.to_be_bytes());
        out.extend_from_slice(&self.rate.to_be_bytes());
        out.extend_from_slice(&self.byte_budget.to_be_bytes());
        out.extend_from_slice(&[0, self.capabilities.len() as u8]);
        for cap in &self.capabilities {
            cap.encode_into(&mut out);
        }
        Ok(out)
    }

    /// Bytes only: exact length, count, fixed fields, derived GuestID, and capability
    /// structure/order. No signature, PolicyHead ledger, epoch binding or lifetime.
    pub fn decode_body(bytes: &[u8], network: NetworkId) -> Result<Self> {
        if bytes.len() < GRANT_PREFIX {
            return Err(GrantError::Decode(DecodeError::length(
                "grant body",
                GRANT_PREFIX,
                bytes.len(),
            )));
        }
        // Count and declared length are checked before allocating or dividing.
        let count = usize::from(bytes[127]);
        if !(1..=MAX_CAPS).contains(&count) {
            return Err(GrantError::Decode(DecodeError::OutOfRange {
                field: "capability count",
                actual: count as u64,
            }));
        }
        if bytes.len() != GRANT_PREFIX + CAP_LEN * count {
            return Err(GrantError::Decode(DecodeError::length(
                "grant body",
                GRANT_PREFIX,
                bytes.len(),
            )));
        }
        // v1 has no admin, full-membership, relay or gossip bits; every bit is unknown.
        if bytes[126] != 0 {
            return Err(GrantError::Decode(DecodeError::UnknownBits {
                field: "flags",
            }));
        }
        let capabilities = bytes[GRANT_PREFIX..]
            .as_chunks::<CAP_LEN>()
            .0
            .iter()
            .map(|bytes| Capability::decode(bytes))
            .collect();
        let grant = Self {
            guest_public: array(bytes, 0),
            guest_id: array(bytes, 32),
            nonce: array(bytes, 64),
            guest_epoch: array(bytes, 80),
            connection_limit: u16::from_be_bytes(array(bytes, 112)),
            rate: u32::from_be_bytes(array(bytes, 114)),
            byte_budget: u64::from_be_bytes(array(bytes, 118)),
            capabilities,
        };
        grant.validate(network)?;
        Ok(grant)
    }

    /// Structural validation shared by encode/decode; no signature or permission.
    pub fn validate(&self, network: NetworkId) -> Result<()> {
        non_zero("guest public key", &self.guest_public)?;
        non_zero("guest id", &self.guest_id)?;
        non_zero("nonce", &self.nonce)?;
        non_zero("guest epoch", &self.guest_epoch)?;
        if self.rate == 0 {
            return Err(GrantError::Decode(DecodeError::ZeroField { field: "rate" }));
        }
        if self.byte_budget == 0 {
            return Err(GrantError::Decode(DecodeError::ZeroField {
                field: "byte budget",
            }));
        }
        self.check_quota_bounds()?;
        if self.guest_id != guest_id(network, &self.guest_public) {
            return Err(GrantError::GuestId);
        }
        for cap in &self.capabilities {
            cap.validate()?;
        }
        if self.capabilities.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(GrantError::Decode(DecodeError::Unordered {
                field: "capabilities",
            }));
        }
        Ok(())
    }

    /// Deterministic per-capability connection quota over the canonical sorted caps:
    /// `limit / count`, with the first `limit % count` capabilities getting one more.
    /// Sums to exactly `connection_limit`; the actual permit may be narrowed upstream.
    pub fn connection_quota(&self, index: usize) -> Result<u16> {
        let count = self.check_quota_bounds()?;
        if index >= count {
            return Err(GrantError::CapabilityIndex);
        }
        let limit = usize::from(self.connection_limit);
        let base = limit / count;
        let extra = if index < limit % count { 1 } else { 0 };
        Ok((base + extra) as u16)
    }

    fn check_quota_bounds(&self) -> Result<usize> {
        let count = self.capabilities.len();
        if !(1..=MAX_CAPS).contains(&count) {
            return Err(GrantError::Decode(DecodeError::OutOfRange {
                field: "capability count",
                actual: count as u64,
            }));
        }
        if !(1..=MAX_CONNECTIONS).contains(&self.connection_limit) {
            return Err(GrantError::Decode(DecodeError::OutOfRange {
                field: "connection limit",
                actual: u64::from(self.connection_limit),
            }));
        }
        if self.connection_limit < count as u16 {
            return Err(GrantError::Decode(DecodeError::OutOfRange {
                field: "connection limit",
                actual: u64::from(self.connection_limit),
            }));
        }
        Ok(count)
    }
}

/// GuestConsent body (106 bytes). The issuer must be the Grant's GuestPublic, but that
/// and the actual Grant/ACL/local mapping match are outer-layer checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Consent {
    pub grant: [u8; 32],
    pub local_service: [u8; 16],
    pub member: [u8; 32],
    pub port: u16,
    pub revision: u64,
    pub mapping_nonce: [u8; 16],
}

impl Consent {
    /// Encodes and checks non-zero fields; no signature, Grant match or local consent.
    pub fn encode_body(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = Vec::with_capacity(CONSENT_LEN);
        out.extend_from_slice(&self.grant);
        out.extend_from_slice(&self.local_service);
        out.extend_from_slice(&self.member);
        out.extend_from_slice(&self.port.to_be_bytes());
        out.extend_from_slice(&self.revision.to_be_bytes());
        out.extend_from_slice(&self.mapping_nonce);
        Ok(out)
    }

    /// Exact 106-byte body; no network, signature, Grant or consent-state check.
    pub fn decode_body(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != CONSENT_LEN {
            return Err(GrantError::Decode(DecodeError::length(
                "consent body",
                CONSENT_LEN,
                bytes.len(),
            )));
        }
        let consent = Self {
            grant: array(bytes, 0),
            local_service: array(bytes, 32),
            member: array(bytes, 48),
            port: u16::from_be_bytes(array(bytes, 80)),
            revision: u64::from_be_bytes(array(bytes, 82)),
            mapping_nonce: array(bytes, 90),
        };
        consent.validate()?;
        Ok(consent)
    }

    fn validate(&self) -> Result<()> {
        non_zero("grant id", &self.grant)?;
        non_zero("local service id", &self.local_service)?;
        non_zero("member", &self.member)?;
        if self.port == 0 {
            return Err(GrantError::Decode(DecodeError::ZeroField { field: "port" }));
        }
        if self.revision == 0 {
            return Err(GrantError::Decode(DecodeError::ZeroField {
                field: "revision",
            }));
        }
        non_zero("mapping nonce", &self.mapping_nonce)
    }
}

/// Revocation body (33 bytes). Tombstone state and signer authority are outer checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revocation {
    pub target_kind: u8,
    pub target: [u8; 32],
}

impl Revocation {
    /// Encodes and checks the target kind/padding/value; no signature or authority.
    pub fn encode_body(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = Vec::with_capacity(REVOCATION_LEN);
        out.push(self.target_kind);
        out.extend_from_slice(&self.target);
        Ok(out)
    }

    /// Exact 33-byte body. `TargetKind` 4 is reserved and rejected: an emergency
    /// AllGuests revocation is a Policy REVOKE on the fixed GuestEpoch key.
    pub fn decode_body(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != REVOCATION_LEN {
            return Err(GrantError::Decode(DecodeError::length(
                "revocation body",
                REVOCATION_LEN,
                bytes.len(),
            )));
        }
        let revocation = Self {
            target_kind: bytes[0],
            target: array(bytes, 1),
        };
        revocation.validate()?;
        Ok(revocation)
    }

    fn validate(&self) -> Result<()> {
        match self.target_kind {
            // GrantID, GuestID, ServiceInstanceObjectID, ServiceDefinitionObjectID.
            1 | 2 | 5 | 6 => {}
            // ExposureID: 16-byte ID padded with 16 zero bytes.
            3 if self.target[16..] == [0; 16] => {}
            3 => {
                return Err(GrantError::Decode(DecodeError::InvalidValue {
                    field: "exposure target",
                    reason: "must be zero-padded",
                }));
            }
            _ => return Err(GrantError::RevocationKind),
        }
        non_zero("revocation target", &self.target)
    }
}

/// Pinned fixture record by name; public test seed only.
#[cfg(test)]
fn fixture(name: &str) -> super::Record {
    for line in include_str!("../../tests/data/service-objects.txt").lines() {
        let mut fields = line.split(' ');
        if fields.next() != Some(name) {
            continue;
        }
        let _id = fields.next().expect("fixture id");
        let hex = fields.next().expect("fixture bytes");
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        return super::Record::decode(&bytes).unwrap();
    }
    panic!("missing fixture {name}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::Kind;

    const NET: NetworkId = [0x5a; 6];

    fn grant_fixture() -> Grant {
        let record = fixture("grant");
        assert_eq!(record.claims.kind, Kind::GuestGrant);
        Grant::decode_body(&record.body, record.claims.network).unwrap()
    }

    fn consent_fixture() -> Consent {
        let record = fixture("consent");
        assert_eq!(record.claims.kind, Kind::GuestConsent);
        Consent::decode_body(&record.body).unwrap()
    }

    fn revocation_fixture() -> Revocation {
        let record = fixture("revocation");
        assert_eq!(record.claims.kind, Kind::Revocation);
        Revocation::decode_body(&record.body).unwrap()
    }

    fn grant_bytes() -> Vec<u8> {
        let grant = grant_fixture();
        grant.encode_body(NET).unwrap()
    }

    /// Structurally valid capabilities with strictly increasing resources.
    fn bare_grant(count: usize, limit: u16) -> Grant {
        let capabilities = (0..count)
            .map(|i| Capability {
                resource_kind: 1,
                resource: [i as u8 + 1; 16],
                member: [1; 32],
                port: 1,
                action: 1,
                direction: 2,
                policy_head: [1; 32],
            })
            .collect();
        let mut grant = Grant {
            guest_public: [1; 32],
            guest_id: [0; 32],
            nonce: [1; 16],
            guest_epoch: [1; 32],
            connection_limit: limit,
            rate: 1,
            byte_budget: 1,
            capabilities,
        };
        grant.guest_id = guest_id(NET, &grant.guest_public);
        grant
    }

    /// 结构校验只比较字段名，不绑定具体字节数；其它变体按整体比较。
    fn assert_invalid<T: std::fmt::Debug>(result: Result<T>, expected: GrantError) {
        let actual = result.expect_err("expected a refusal");
        let field = |d: &DecodeError| match d {
            DecodeError::InvalidLength { field, .. }
            | DecodeError::OutOfRange { field, .. }
            | DecodeError::ZeroField { field }
            | DecodeError::UnknownBits { field }
            | DecodeError::Unordered { field }
            | DecodeError::InvalidValue { field, .. }
            | DecodeError::InvalidMagic { field } => Some(*field),
            _ => None,
        };
        match (&actual, &expected) {
            (GrantError::Decode(a), GrantError::Decode(b)) => match (field(a), field(b)) {
                (Some(x), Some(y)) => assert_eq!(x, y, "{a:?} vs {b:?}"),
                _ => assert_eq!(a, b),
            },
            _ => assert_eq!(actual, expected),
        }
    }

    #[test]
    fn grant_fixture_round_trips_with_offsets_and_derived_ids() {
        let grant = grant_fixture();
        let bytes = grant.encode_body(NET).unwrap();
        assert_eq!(bytes.len(), 213 + 85);
        assert_eq!(Grant::decode_body(&bytes, NET).unwrap(), grant);
        assert_eq!(bytes, fixture("grant").body);

        assert_eq!(&bytes[0..32], &grant.guest_public);
        assert_eq!(&bytes[32..64], &grant.guest_id);
        assert_eq!(&bytes[64..80], &grant.nonce);
        assert_eq!(&bytes[80..112], &grant.guest_epoch);
        assert_eq!(&bytes[112..114], &(4u16).to_be_bytes());
        assert_eq!(&bytes[114..118], &1_048_576u32.to_be_bytes());
        assert_eq!(&bytes[118..126], &67_108_864u64.to_be_bytes());
        assert_eq!(&bytes[126..128], &[0u8, 2]);

        // Derived GuestID plus pinned epoch and per-direction policy heads.
        assert_eq!(grant.guest_id, guest_id(NET, &grant.guest_public));
        assert_eq!(grant.guest_epoch, fixture("epoch").id().unwrap());
        let [forward, reverse] = [grant.capabilities[0], grant.capabilities[1]];
        assert_eq!(
            forward.policy_head,
            fixture("guest_to_member").id().unwrap()
        );
        assert_eq!(
            reverse.policy_head,
            fixture("member_to_guest").id().unwrap()
        );
        assert_eq!((forward.resource_kind, forward.action), (1, 1));
        assert_eq!((forward.direction, forward.port), (2, 8080));
        assert_eq!((reverse.resource_kind, reverse.action), (2, 1));
        assert_eq!((reverse.direction, reverse.port), (3, 2222));
        assert_eq!(
            reverse.resource,
            guest_service_id(NET, &grant.guest_id, &consent_fixture().local_service)
        );

        // Capability offsets inside the fixed prefix.
        let cap = &bytes[128..213];
        assert_eq!(cap[0], forward.resource_kind);
        assert_eq!(&cap[1..17], &forward.resource);
        assert_eq!(&cap[17..49], &forward.member);
        assert_eq!(&cap[49..51], &8080u16.to_be_bytes());
        assert_eq!(&cap[51..53], &[1u8, 2]);
        assert_eq!(&cap[53..85], &forward.policy_head);

        assert_eq!(grant.connection_quota(0).unwrap(), 2);
        assert_eq!(grant.connection_quota(1).unwrap(), 2);
        assert_invalid(grant.connection_quota(2), GrantError::CapabilityIndex);
    }

    #[test]
    fn grant_quota_splits_with_remainder_and_bounds() {
        for (count, limit) in [(1, 1), (1, 16), (2, 3), (2, 5), (3, 4), (4, 16)] {
            let grant = bare_grant(count, limit);
            let quota: Vec<u16> = (0..count)
                .map(|i| grant.connection_quota(i).unwrap())
                .collect();
            assert_eq!(quota.iter().sum::<u16>(), limit);
            assert!(quota.iter().all(|q| *q >= 1));
            let base = limit / count as u16;
            let remainder = limit % count as u16;
            for (i, q) in quota.iter().enumerate() {
                let expected = base + if (i as u16) < remainder { 1 } else { 0 };
                assert_eq!(*q, expected);
            }
        }
        assert_invalid(
            bare_grant(2, 5).connection_quota(2),
            GrantError::CapabilityIndex,
        );
        assert_invalid(
            bare_grant(2, 5).connection_quota(usize::MAX),
            GrantError::CapabilityIndex,
        );

        // Never divides by zero and never accepts a limit below the cap count.
        for (count, limit) in [(0, 4), (5, 16), (2, 0), (2, 1), (1, 17), (4, 3)] {
            let grant = bare_grant(count, limit);
            let expected = if (1..=MAX_CAPS).contains(&count) {
                GrantError::Decode(DecodeError::OutOfRange {
                    field: "connection limit",
                    actual: 0,
                })
            } else {
                GrantError::Decode(DecodeError::OutOfRange {
                    field: "capability count",
                    actual: 0,
                })
            };
            assert_invalid(grant.connection_quota(0), expected.clone());
            assert_invalid(grant.encode_body(NET), expected.clone());
        }
    }

    #[test]
    fn grant_rejects_length_count_flags_and_zero_fields() {
        let good = grant_bytes();
        for len in 0..good.len() {
            assert_invalid(
                Grant::decode_body(&good[..len], NET),
                GrantError::Decode(DecodeError::InvalidLength {
                    field: "grant body",
                    expected: 0,
                    actual: 0,
                }),
            );
        }
        let mut trailing = good.clone();
        trailing.push(0);
        assert_invalid(
            Grant::decode_body(&trailing, NET),
            GrantError::Decode(DecodeError::InvalidLength {
                field: "grant body",
                expected: 0,
                actual: 0,
            }),
        );

        for count in [0u8, 5, 255] {
            let mut bad = good.clone();
            bad[127] = count;
            assert_invalid(
                Grant::decode_body(&bad, NET),
                GrantError::Decode(DecodeError::OutOfRange {
                    field: "capability count",
                    actual: 0,
                }),
            );
        }
        for flags in [1u8, 0x40, 0x80, 0xff] {
            let mut bad = good.clone();
            bad[126] = flags;
            assert_invalid(
                Grant::decode_body(&bad, NET),
                GrantError::Decode(DecodeError::UnknownBits { field: "flags" }),
            );
        }

        // Zero fixed fields, checked in validate order.
        for (range, code) in [
            (
                0..32,
                GrantError::Decode(DecodeError::ZeroField {
                    field: "guest public key",
                }),
            ),
            (
                32..64,
                GrantError::Decode(DecodeError::ZeroField { field: "guest id" }),
            ),
            (
                64..80,
                GrantError::Decode(DecodeError::ZeroField { field: "nonce" }),
            ),
            (
                80..112,
                GrantError::Decode(DecodeError::ZeroField {
                    field: "guest epoch",
                }),
            ),
            (
                114..118,
                GrantError::Decode(DecodeError::ZeroField { field: "rate" }),
            ),
            (
                118..126,
                GrantError::Decode(DecodeError::ZeroField {
                    field: "byte budget",
                }),
            ),
        ] {
            let mut bad = good.clone();
            bad[range].fill(0);
            assert_invalid(Grant::decode_body(&bad, NET), code);
        }
        for limit in [0u16, 1, 16, 17] {
            let mut bad = good.clone();
            bad[112..114].copy_from_slice(&limit.to_be_bytes());
            if (2..=MAX_CONNECTIONS).contains(&limit) {
                // A different in-range limit stays structurally valid.
                assert!(Grant::decode_body(&bad, NET).is_ok());
            } else {
                assert_invalid(
                    Grant::decode_body(&bad, NET),
                    GrantError::Decode(DecodeError::OutOfRange {
                        field: "connection limit",
                        actual: 0,
                    }),
                );
            }
        }

        // Wrong network or a self-reported GuestID alias is rejected whole.
        let mut alias = good.clone();
        alias[32..64].fill(0x77);
        assert_invalid(Grant::decode_body(&alias, NET), GrantError::GuestId);
        assert_invalid(Grant::decode_body(&good, [0x5b; 6]), GrantError::GuestId);
    }

    #[test]
    fn grant_rejects_bad_capabilities_order_and_duplicates() {
        let good = grant_bytes();
        // (offset within cap, bytes, error)
        for (start, end, fill, code) in [
            (0, 1, 0u8, GrantError::CapabilityKind),
            (0, 1, 3u8, GrantError::CapabilityKind),
            (51, 52, 2u8, GrantError::CapabilityAction),
            (51, 52, 0u8, GrantError::CapabilityAction),
            (52, 53, 0u8, GrantError::CapabilityDirection),
            (52, 53, 1u8, GrantError::CapabilityDirection),
            (52, 53, 4u8, GrantError::CapabilityDirection),
            (
                49,
                51,
                0u8,
                GrantError::Decode(DecodeError::ZeroField { field: "port" }),
            ),
            (
                1,
                17,
                0u8,
                GrantError::Decode(DecodeError::ZeroField {
                    field: "capability resource",
                }),
            ),
            (
                17,
                49,
                0u8,
                GrantError::Decode(DecodeError::ZeroField {
                    field: "capability member",
                }),
            ),
            (
                53,
                85,
                0u8,
                GrantError::Decode(DecodeError::ZeroField {
                    field: "policy head",
                }),
            ),
        ] {
            let mut bad = good.clone();
            bad[128 + start..128 + end].fill(fill);
            assert_invalid(Grant::decode_body(&bad, NET), code);
        }

        // A GuestLocalService cap may not claim the guest_to_member direction and
        // a Service cap may not claim member_to_guest, even with valid other fields.
        let mut swapped = good.clone();
        swapped[128 + 52] = 3;
        assert_invalid(
            Grant::decode_body(&swapped, NET),
            GrantError::CapabilityDirection,
        );
        let mut swapped = good.clone();
        swapped[213 + 52] = 2;
        assert_invalid(
            Grant::decode_body(&swapped, NET),
            GrantError::CapabilityDirection,
        );

        // Strictly sorted and unique full capability bytes.
        let mut reversed = good.clone();
        let (a, b) = (128, 213);
        let first: Vec<u8> = good[a..b].to_vec();
        let second: Vec<u8> = good[b..].to_vec();
        reversed[a..b].copy_from_slice(&second);
        reversed[b..].copy_from_slice(&first);
        assert_invalid(
            Grant::decode_body(&reversed, NET),
            GrantError::Decode(DecodeError::Unordered {
                field: "capabilities",
            }),
        );

        let mut duplicate = good.clone();
        duplicate[b..].copy_from_slice(&first);
        assert_invalid(
            Grant::decode_body(&duplicate, NET),
            GrantError::Decode(DecodeError::Unordered {
                field: "capabilities",
            }),
        );

        // Encode applies the same checks.
        let mut grant = bare_grant(2, 4);
        grant.capabilities[1] = grant.capabilities[0];
        assert_invalid(
            grant.encode_body(NET),
            GrantError::Decode(DecodeError::Unordered {
                field: "capabilities",
            }),
        );
        let mut grant = bare_grant(2, 4);
        grant.capabilities.swap(0, 1);
        assert_invalid(
            grant.encode_body(NET),
            GrantError::Decode(DecodeError::Unordered {
                field: "capabilities",
            }),
        );
        let mut grant = bare_grant(2, 4);
        grant.capabilities[0].policy_head = [0; 32];
        assert_invalid(
            grant.encode_body(NET),
            GrantError::Decode(DecodeError::ZeroField {
                field: "policy head",
            }),
        );
    }

    #[test]
    fn consent_fixture_round_trips_and_rejects_bad_fields() {
        let consent = consent_fixture();
        let bytes = consent.encode_body().unwrap();
        assert_eq!(bytes.len(), CONSENT_LEN);
        assert_eq!(bytes, fixture("consent").body);
        assert_eq!(Consent::decode_body(&bytes).unwrap(), consent);

        assert_eq!(&bytes[0..32], &consent.grant);
        assert_eq!(&bytes[32..48], &consent.local_service);
        assert_eq!(&bytes[48..80], &consent.member);
        assert_eq!(&bytes[80..82], &2222u16.to_be_bytes());
        assert_eq!(&bytes[82..90], &1u64.to_be_bytes());
        assert_eq!(&bytes[90..106], &consent.mapping_nonce);
        // Consent binds the pinned Grant ID, member and port.
        assert_eq!(consent.grant, fixture("grant").id().unwrap());
        assert_eq!(consent.member, grant_fixture().capabilities[0].member);
        assert_eq!(consent.port, grant_fixture().capabilities[1].port);

        for len in 0..bytes.len() {
            assert_invalid(
                Consent::decode_body(&bytes[..len]),
                GrantError::Decode(DecodeError::InvalidLength {
                    field: "consent body",
                    expected: 0,
                    actual: 0,
                }),
            );
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_invalid(
            Consent::decode_body(&trailing),
            GrantError::Decode(DecodeError::InvalidLength {
                field: "consent body",
                expected: 0,
                actual: 0,
            }),
        );

        for (range, code) in [
            (
                0..32,
                GrantError::Decode(DecodeError::ZeroField { field: "grant id" }),
            ),
            (
                32..48,
                GrantError::Decode(DecodeError::ZeroField {
                    field: "local service id",
                }),
            ),
            (
                48..80,
                GrantError::Decode(DecodeError::ZeroField { field: "member" }),
            ),
            (
                82..90,
                GrantError::Decode(DecodeError::ZeroField { field: "revision" }),
            ),
            (
                90..106,
                GrantError::Decode(DecodeError::ZeroField {
                    field: "mapping nonce",
                }),
            ),
        ] {
            let mut bad = bytes.clone();
            bad[range].fill(0);
            assert_invalid(Consent::decode_body(&bad), code);
        }
        let mut zero_port = bytes.clone();
        zero_port[80..82].fill(0);
        assert_invalid(
            Consent::decode_body(&zero_port),
            GrantError::Decode(DecodeError::ZeroField { field: "port" }),
        );
        let mut zero_revision = bytes.clone();
        zero_revision[82..90].fill(0);
        assert_invalid(
            Consent::decode_body(&zero_revision),
            GrantError::Decode(DecodeError::ZeroField { field: "revision" }),
        );
    }

    #[test]
    fn revocation_round_trips_and_rejects_bad_kinds_padding_and_length() {
        let revocation = revocation_fixture();
        let bytes = revocation.encode_body().unwrap();
        assert_eq!(bytes.len(), REVOCATION_LEN);
        assert_eq!(bytes, fixture("revocation").body);
        assert_eq!(Revocation::decode_body(&bytes).unwrap(), revocation);
        assert_eq!(revocation.target_kind, 1);
        assert_eq!(revocation.target, fixture("grant").id().unwrap());

        for len in 0..bytes.len() {
            assert_invalid(
                Revocation::decode_body(&bytes[..len]),
                GrantError::Decode(DecodeError::InvalidLength {
                    field: "revocation body",
                    expected: 0,
                    actual: 0,
                }),
            );
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_invalid(
            Revocation::decode_body(&trailing),
            GrantError::Decode(DecodeError::InvalidLength {
                field: "revocation body",
                expected: 0,
                actual: 0,
            }),
        );

        let target = [0x11u8; 32];
        for kind in [1u8, 2, 5, 6] {
            let valid = Revocation {
                target_kind: kind,
                target,
            };
            let encoded = valid.encode_body().unwrap();
            assert_eq!(encoded[0], kind);
            assert_eq!(&encoded[1..], &target);
            assert_eq!(Revocation::decode_body(&encoded).unwrap(), valid);
        }
        // ExposureID keeps the upper 16 bytes zero and is otherwise non-zero.
        let mut exposure = [0u8; 32];
        exposure[..16].copy_from_slice(&[0x22; 16]);
        let valid = Revocation {
            target_kind: 3,
            target: exposure,
        };
        assert_eq!(
            Revocation::decode_body(&valid.encode_body().unwrap()).unwrap(),
            valid
        );

        // Kind 4 is reserved (AllGuests uses a Policy REVOKE) and 0/7+ are unknown.
        for kind in [0u8, 4, 7, 255] {
            let bad = Revocation {
                target_kind: kind,
                target,
            };
            assert_invalid(bad.encode_body(), GrantError::RevocationKind);
            let mut encoded = bytes.clone();
            encoded[0] = kind;
            assert_invalid(
                Revocation::decode_body(&encoded),
                GrantError::RevocationKind,
            );
        }
        let mut bad_padding = bytes.clone();
        bad_padding[0] = 3;
        assert_invalid(
            Revocation::decode_body(&bad_padding),
            GrantError::Decode(DecodeError::InvalidValue {
                field: "exposure target",
                reason: "",
            }),
        );
        let mut zero_padding = bad_padding;
        zero_padding[1..33].fill(0);
        assert_invalid(
            Revocation::decode_body(&zero_padding),
            GrantError::Decode(DecodeError::ZeroField {
                field: "revocation target",
            }),
        );

        for kind in [1u8, 2, 3, 5, 6] {
            let bad = Revocation {
                target_kind: kind,
                target: [0; 32],
            };
            assert_invalid(
                bad.encode_body(),
                GrantError::Decode(DecodeError::ZeroField {
                    field: "revocation target",
                }),
            );
            let mut encoded = bytes.clone();
            encoded[0] = kind;
            encoded[1..].fill(0);
            // Kind 3 with zero padding is ZERO_TARGET; others too.
            assert_invalid(
                Revocation::decode_body(&encoded),
                GrantError::Decode(DecodeError::ZeroField {
                    field: "revocation target",
                }),
            );
        }
    }
}
