//! Signed service objects (`SERV`): the byte and signature seam only.
//!
//! `decode` and `verify_signature` check bytes and the Ed25519 signature. They do not
//! check FullMember eligibility, Proof of Possession, Guest grants, ACL/Policy
//! semantics, or the meaning of the body, and never return an "authorized" result.
//! Replay floors, issuer revision anchoring, revocation tombstones and renewal belong
//! to the service store, not to this codec. Typed body validation belongs to the service policy and registry.
use crate::RpcFailure;
pub mod channel;
pub mod exposure;
pub mod grant;
pub mod guest;
pub mod guest_control;
pub mod leaf;
pub mod link;
pub mod policy;
pub mod registry;

use crate::identity::Identity;
use crate::{Error, NetworkId, Result};
use bee_wire::control::SERVICE_OBJECT_MAGIC;
use ed25519_dalek::{Signature, VerifyingKey};

const SIGN_DOMAIN: &[u8] = b"mesh-service-object-v1\0";
const ID_DOMAIN: &[u8] = b"mesh-service-object-id-v1\0";

/// Bytes covered by the signature: magic..body length, body excluded.
const PREFIX_LEN: usize = 85;
const SIG_LEN: usize = 64;
const MAX_BODY: usize = 625;
const MIN_RECORD: usize = PREFIX_LEN + 1 + SIG_LEN;
const MAX_RECORD: usize = PREFIX_LEN + MAX_BODY + SIG_LEN;
const MAX_SKEW_SECS: u64 = 5;
const PERMANENT: u64 = u64::MAX;

fn array<const N: usize>(bytes: &[u8], start: usize) -> [u8; N] {
    bytes[start..start + N].try_into().expect("width checked")
}

/// Object kind, signed in the prefix so types are domain separated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Policy = 1,
    ServiceDefinition = 2,
    ServiceInstance = 3,
    GuestGrant = 4,
    Revocation = 5,
    ExposureLease = 6,
    GuestConsent = 7,
}

impl Kind {
    fn from_byte(byte: u8) -> Result<Self> {
        match byte {
            1 => Ok(Self::Policy),
            2 => Ok(Self::ServiceDefinition),
            3 => Ok(Self::ServiceInstance),
            4 => Ok(Self::GuestGrant),
            5 => Ok(Self::Revocation),
            6 => Ok(Self::ExposureLease),
            7 => Ok(Self::GuestConsent),
            _ => Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "service record kind",
                reason: "unknown kind",
            })),
        }
    }

    /// Longest allowed `Expires - Issued`; `None` permits the permanent `u64::MAX`.
    fn max_ttl(self) -> Option<u64> {
        match self {
            Self::Policy | Self::Revocation => None,
            Self::ServiceDefinition => Some(3600),
            Self::ServiceInstance => Some(30),
            Self::GuestGrant | Self::ExposureLease | Self::GuestConsent => Some(86400),
        }
    }
}

/// Signed claims. `issuer_revision` is the membership revision of the signer, and is
/// exactly zero only for `GuestConsent`, which no FullMember may issue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordClaims {
    pub kind: Kind,
    pub network: NetworkId,
    /// membership revision at issue time; `0` only for `GuestConsent`.
    pub issuer_revision: u64,
    /// Per-issuer anti-replay sequence; non-zero.
    pub sequence: u64,
    /// UNIX seconds at which the issuer signed this object.
    pub issued: u64,
    /// UNIX seconds before which the object must not be used.
    pub not_before: u64,
    /// UNIX seconds at which the object stops being valid; `u64::MAX` only for
    /// `Policy` and `Revocation`.
    pub expires: u64,
}

impl RecordClaims {
    fn validate(&self) -> Result<()> {
        if self.network == [0; 6] {
            return Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "network",
            }));
        }
        if self.sequence == 0 {
            return Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "sequence",
            }));
        }
        if self.issued == 0 {
            return Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "issued",
            }));
        }
        if self.not_before == 0 {
            return Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "not before",
            }));
        }
        // Revision is a role: FullMember objects need a revision, GuestConsent is the
        // only kind that must not carry one.
        match (self.kind, self.issuer_revision) {
            (Kind::GuestConsent, 0) => {}
            (Kind::GuestConsent, _) => {
                return Err(Error::Decode(crate::DecodeError::InvalidValue {
                    field: "issuer revision",
                    reason: "guest consent must have zero revision",
                }));
            }
            (_, 0) => {
                return Err(Error::Decode(crate::DecodeError::ZeroField {
                    field: "issuer revision",
                }));
            }
            (_, _) => {}
        }
        if self.expires <= self.issued.max(self.not_before) {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "service validity",
                reason: "expiration must follow issue and not-before times",
            }));
        }
        let cap = self.kind.max_ttl();
        let ttl = self.expires - self.issued;
        if cap.is_some_and(|max| self.expires == PERMANENT || ttl > max) {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "service lifetime",
                reason: "lifetime exceeds kind limit",
            }));
        }
        Ok(())
    }
}

/// A complete object. Structural checks are shared by sign, encode, decode and verify;
/// replay, renewal and authorization are deliberately absent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub claims: RecordClaims,
    /// Ed25519 public key that signed this object; the same key must verify it.
    pub origin: [u8; 32],
    /// Opaque type body, 1..=625 bytes; its format depends on the object kind.
    pub body: Vec<u8>,
    /// Ed25519 signature over the signing domain, prefix and body.
    pub signature: [u8; 64],
}

impl Record {
    /// Signs `body` with `identity`; `origin` becomes the signer's Ed25519 public key.
    pub fn signed(identity: &Identity, claims: RecordClaims, body: Vec<u8>) -> Result<Self> {
        let mut record = Self {
            claims,
            origin: identity.public(),
            body,
            signature: [0; SIG_LEN],
        };
        record.validate()?;
        record.signature = identity.sign(&record.input());
        Ok(record)
    }

    /// Encodes prefix + body + signature; structural checks are re-run.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = self.prefix().to_vec();
        out.extend_from_slice(&self.body);
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    /// Bytes only: length, magic, kind, fields and value bounds. Not a signature check
    /// and not an authorization verdict.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < MIN_RECORD || bytes.len() > MAX_RECORD {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "service record length",
                reason: "outside bounds or inconsistent with body",
            }));
        }
        if bytes[..4] != SERVICE_OBJECT_MAGIC {
            return Err(Error::Decode(crate::DecodeError::InvalidMagic {
                field: "service record",
            }));
        }
        let body_len = usize::from(u16::from_be_bytes(
            bytes[PREFIX_LEN - 2..PREFIX_LEN]
                .try_into()
                .expect("width checked"),
        ));
        // Rejects truncation, trailing bytes and an oversized declared body alike.
        let total = PREFIX_LEN + body_len + SIG_LEN;
        if !(1..=MAX_BODY).contains(&body_len) || total != bytes.len() {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "service record length",
                reason: "outside bounds or inconsistent with body",
            }));
        }
        let record = Self {
            claims: RecordClaims {
                kind: Kind::from_byte(bytes[4])?,
                network: bytes[5..11].try_into().expect("width checked"),
                issuer_revision: u64::from_be_bytes(
                    bytes[43..51].try_into().expect("width checked"),
                ),
                sequence: u64::from_be_bytes(bytes[51..59].try_into().expect("width checked")),
                issued: u64::from_be_bytes(bytes[59..67].try_into().expect("width checked")),
                not_before: u64::from_be_bytes(bytes[67..75].try_into().expect("width checked")),
                expires: u64::from_be_bytes(bytes[75..83].try_into().expect("width checked")),
            },
            origin: bytes[11..43].try_into().expect("width checked"),
            body: bytes[PREFIX_LEN..PREFIX_LEN + body_len].to_vec(),
            signature: bytes[PREFIX_LEN + body_len..]
                .try_into()
                .expect("width checked"),
        };
        record.validate()?;
        Ok(record)
    }

    /// Ed25519 `verify_strict` over the signing domain plus the fixed network check.
    /// This proves key possession for these bytes only: no FullMember status, no
    /// Guest grant, no ACL, and no body semantics.
    pub fn verify_signature(&self, network: NetworkId) -> Result<()> {
        self.verify_signature_if(network, || Ok(()))
    }

    pub(crate) fn verify_signature_if(
        &self,
        network: NetworkId,
        before_verify: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.validate()?;
        if self.claims.network != network {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "service network",
                reason: "network does not match expected network",
            }));
        }
        let key = VerifyingKey::from_bytes(&self.origin)
            .map_err(|_| Error::Rpc(RpcFailure::BadPublicKey))?;
        let signature = Signature::from_slice(&self.signature)
            .map_err(|_| Error::Rpc(RpcFailure::BadSignature))?;
        before_verify()?;
        key.verify_strict(&self.input(), &signature)
            .map_err(|_| Error::Rpc(RpcFailure::BadSignature))
    }

    /// Object ID: BLAKE3 over the ID domain plus the full encoded bytes, signature
    /// included. Not a member or Guest identity.
    pub fn id(&self) -> Result<[u8; 32]> {
        self.validate()?;
        let mut hash = blake3::Hasher::new();
        hash.update(ID_DOMAIN);
        hash.update(&self.prefix());
        hash.update(&self.body);
        hash.update(&self.signature);
        Ok(*hash.finalize().as_bytes())
    }

    /// Receive window against the UNIX second clock: `Issued <= wall + 5`,
    /// `NotBefore <= wall < Expires`. A permanent `u64::MAX` expiry therefore only
    /// fails for a wall clock of `u64::MAX`.
    pub fn check_time(&self, wall: u64) -> Result<()> {
        self.validate()?;
        if self.claims.issued > wall.saturating_add(MAX_SKEW_SECS) {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "service issued time",
                reason: "issued too far in the future",
            }));
        }
        if self.claims.not_before > wall {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "service not-before time",
                reason: "record is not yet valid",
            }));
        }
        if wall >= self.claims.expires {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "service expiration",
                reason: "record has expired",
            }));
        }
        Ok(())
    }

    fn validate(&self) -> Result<()> {
        if self.origin == [0; 32] {
            return Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "origin",
            }));
        }
        // Bounds the length field and the total record size by construction.
        if !(1..=MAX_BODY).contains(&self.body.len()) {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "service body length",
                reason: "outside permitted bounds",
            }));
        }
        self.claims.validate()
    }

    fn prefix(&self) -> [u8; PREFIX_LEN] {
        let mut out = [0; PREFIX_LEN];
        out[..4].copy_from_slice(&SERVICE_OBJECT_MAGIC);
        out[4] = self.claims.kind as u8;
        out[5..11].copy_from_slice(&self.claims.network);
        out[11..43].copy_from_slice(&self.origin);
        out[43..51].copy_from_slice(&self.claims.issuer_revision.to_be_bytes());
        out[51..59].copy_from_slice(&self.claims.sequence.to_be_bytes());
        out[59..67].copy_from_slice(&self.claims.issued.to_be_bytes());
        out[67..75].copy_from_slice(&self.claims.not_before.to_be_bytes());
        out[75..83].copy_from_slice(&self.claims.expires.to_be_bytes());
        // Callers validate first, so the body fits the field.
        let body_len = u16::try_from(self.body.len()).expect("validated body length");
        out[83..85].copy_from_slice(&body_len.to_be_bytes());
        out
    }

    fn input(&self) -> Vec<u8> {
        let mut input = Vec::with_capacity(SIGN_DOMAIN.len() + PREFIX_LEN + self.body.len());
        input.extend_from_slice(SIGN_DOMAIN);
        input.extend_from_slice(&self.prefix());
        input.extend_from_slice(&self.body);
        input
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NET: NetworkId = [0x5a; 6];
    const ISSUED: u64 = 1_700_000_000;
    const KINDS: [Kind; 7] = [
        Kind::Policy,
        Kind::ServiceDefinition,
        Kind::ServiceInstance,
        Kind::GuestGrant,
        Kind::Revocation,
        Kind::ExposureLease,
        Kind::GuestConsent,
    ];

    /// Fixed seed: Ed25519 signing only, never a network identity.
    fn issuer() -> Identity {
        Identity::fixture([0x42; 32], [1; 32], [2; 32])
    }

    /// Longest allowed window per kind, permanent where the ADR permits it.
    fn expires(kind: Kind) -> u64 {
        match kind {
            Kind::Policy => PERMANENT,
            Kind::ServiceDefinition => ISSUED + 3600,
            Kind::ServiceInstance => ISSUED + 30,
            Kind::Revocation => ISSUED + 60,
            _ => ISSUED + 86400,
        }
    }

    fn claims(kind: Kind) -> RecordClaims {
        RecordClaims {
            kind,
            network: NET,
            issuer_revision: if kind == Kind::GuestConsent { 0 } else { 7 },
            sequence: kind as u64,
            issued: ISSUED,
            not_before: ISSUED,
            expires: expires(kind),
        }
    }

    fn body(kind: Kind) -> Vec<u8> {
        vec![kind as u8; 4]
    }

    #[test]
    fn every_kind_round_trips_and_rejects_bad_signatures() {
        for kind in KINDS {
            let record = Record::signed(&issuer(), claims(kind), body(kind)).unwrap();
            let bytes = record.encode().unwrap();
            assert_eq!(bytes.len(), PREFIX_LEN + body(kind).len() + SIG_LEN);
            assert_eq!(Record::decode(&bytes).unwrap(), record);
            record.verify_signature(NET).unwrap();
            assert!(matches!(
                record.verify_signature([0x5b; 6]),
                Err(Error::Decode(crate::DecodeError::InvalidValue {
                    field: "service network",
                    reason: "network does not match expected network"
                }))
            ));

            let mut edited = bytes.clone();
            edited[PREFIX_LEN] ^= 1;
            assert!(matches!(
                Record::decode(&edited).unwrap().verify_signature(NET),
                Err(Error::Rpc(RpcFailure::BadSignature))
            ));

            let mut signature = bytes.clone();
            *signature.last_mut().unwrap() ^= 1;
            let tampered = Record::decode(&signature).unwrap();
            assert!(matches!(
                tampered.verify_signature(NET),
                Err(Error::Rpc(RpcFailure::BadSignature))
            ));

            // The ID covers the signature, so any byte change changes it, and it is
            // stable across encode/decode.
            let mut other = record.clone();
            other.signature[0] ^= 1;
            let id = record.id().unwrap();
            assert_ne!(id, other.id().unwrap());
            assert_eq!(id, Record::decode(&bytes).unwrap().id().unwrap());
        }
    }

    #[test]
    fn wire_layout_offsets_and_bounds_are_frozen() {
        assert_eq!(MIN_RECORD, bee_wire::control::SERVICE_OBJECT_MIN);
        assert_eq!(MAX_RECORD, bee_wire::control::SERVICE_OBJECT_MAX);
        assert_eq!(
            bee_wire::envelope::UDP_MAX,
            bee_wire::envelope::HEADER_LEN
                + bee_wire::envelope::BODY_MIN
                + bee_wire::control::SERVICE_PAYLOAD_MAX
        );

        let record =
            Record::signed(&issuer(), claims(Kind::ServiceDefinition), vec![0xab; 4]).unwrap();
        let bytes = record.encode().unwrap();
        // Fixed layout: 85-byte prefix + 4-byte body + 64-byte signature.
        assert_eq!(bytes.len(), 153);
        assert_eq!(&bytes[..4], b"SERV");
        assert_eq!(bytes[4], Kind::ServiceDefinition as u8);
        assert_eq!(&bytes[5..11], &NET);
        assert_eq!(&bytes[11..43], &issuer().public());
        assert_eq!(&bytes[43..51], &7u64.to_be_bytes());
        assert_eq!(&bytes[51..59], &2u64.to_be_bytes());
        assert_eq!(&bytes[59..67], &ISSUED.to_be_bytes());
        assert_eq!(&bytes[67..75], &ISSUED.to_be_bytes());
        assert_eq!(&bytes[75..83], &(ISSUED + 3600).to_be_bytes());
        assert_eq!(&bytes[PREFIX_LEN - 2..PREFIX_LEN], &4u16.to_be_bytes());
        assert_eq!(&bytes[PREFIX_LEN..PREFIX_LEN + 4], &[0xabu8; 4]);
        assert_eq!(&bytes[PREFIX_LEN + 4..], &record.signature[..]);
        assert_eq!(record.encode().unwrap(), bytes);

        // 1-byte body is the smallest record (150), 625 the largest (774).
        let small = Record::signed(&issuer(), claims(Kind::ServiceInstance), vec![1]).unwrap();
        let small = small.encode().unwrap();
        assert_eq!(small.len(), 150);
        // A zero-length body is not a valid service object.
        let mut empty = small.clone();
        empty[PREFIX_LEN - 2..PREFIX_LEN].copy_from_slice(&0u16.to_be_bytes());
        assert!(matches!(
            Record::decode(&empty),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "service record length",
                reason: "outside bounds or inconsistent with body"
            }))
        ));
        let large = Record::signed(&issuer(), claims(Kind::ServiceInstance), vec![1; MAX_BODY])
            .unwrap()
            .encode()
            .unwrap();
        assert_eq!(large.len(), MAX_RECORD);
        assert_eq!(Record::decode(&large).unwrap().body.len(), MAX_BODY);
        assert!(matches!(
            Record::signed(
                &issuer(),
                claims(Kind::ServiceInstance),
                vec![1; MAX_BODY + 1]
            ),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "service body length",
                reason: "outside permitted bounds"
            }))
        ));
        assert!(matches!(
            Record::signed(&issuer(), claims(Kind::ServiceInstance), Vec::new()),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "service body length",
                reason: "outside permitted bounds"
            }))
        ));

        // A declared 626-byte body never fits, so it is a length error, not truncation.
        let mut over = large.clone();
        over[PREFIX_LEN - 2..PREFIX_LEN].copy_from_slice(&626u16.to_be_bytes());
        assert!(matches!(
            Record::decode(&over),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "service record length",
                reason: "outside bounds or inconsistent with body"
            }))
        ));
    }

    #[test]
    fn decode_rejects_truncation_trailing_kinds_and_zero_fields() {
        let good = Record::signed(&issuer(), claims(Kind::ServiceDefinition), vec![9; 4])
            .unwrap()
            .encode()
            .unwrap();
        for len in 0..good.len() {
            assert!(
                matches!(
                    Record::decode(&good[..len]),
                    Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "service record length",
                        reason: "outside bounds or inconsistent with body"
                    }))
                ),
                "prefix {len} accepted"
            );
        }
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(matches!(
            Record::decode(&trailing),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "service record length",
                reason: "outside bounds or inconsistent with body"
            }))
        ));
        // The largest record is bounded by the same length rule.
        let max = Record::signed(&issuer(), claims(Kind::ServiceInstance), vec![7; MAX_BODY])
            .unwrap()
            .encode()
            .unwrap();
        assert!(matches!(
            Record::decode(&max[..max.len() - 1]),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "service record length",
                reason: "outside bounds or inconsistent with body"
            }))
        ));
        let mut over_max = max.clone();
        over_max.push(0);
        assert!(matches!(
            Record::decode(&over_max),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "service record length",
                reason: "outside bounds or inconsistent with body"
            }))
        ));

        // The signed prefix is covered byte for byte: a structure-preserving edit of
        // the sequence fails only at the signature check.
        let mut bumped = good.clone();
        bumped[51..59].copy_from_slice(&8u64.to_be_bytes());
        let bumped = Record::decode(&bumped).unwrap();
        assert_eq!(bumped.claims.sequence, 8);
        assert!(matches!(
            bumped.verify_signature(NET),
            Err(Error::Rpc(RpcFailure::BadSignature))
        ));

        for kind in [0u8, 8] {
            let mut bytes = good.clone();
            bytes[4] = kind;
            assert!(matches!(
                Record::decode(&bytes),
                Err(Error::Decode(crate::DecodeError::InvalidValue {
                    field: "service record kind",
                    reason: "unknown kind"
                }))
            ));
        }
        let mut magic = good.clone();
        magic[3] = b'2';
        assert!(matches!(
            Record::decode(&magic),
            Err(Error::Decode(crate::DecodeError::InvalidMagic {
                field: "service record"
            }))
        ));

        for (range, expected_field) in [
            (5..11, "network"),
            (11..43, "origin"),
            (51..59, "sequence"),
            (59..67, "issued"),
            (67..75, "not before"),
        ] {
            let mut bytes = good.clone();
            bytes[range].fill(0);
            assert!(
                matches!(Record::decode(&bytes), Err(Error::Decode(crate::DecodeError::ZeroField { field })) if field == expected_field),
                "{expected_field}"
            );
        }

        // Revision is a role: members must be non-zero, GuestConsent must be zero.
        let mut member = good.clone();
        member[43..51].fill(0);
        assert!(matches!(
            Record::decode(&member),
            Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "issuer revision"
            }))
        ));
        let mut consent = Record::signed(&issuer(), claims(Kind::GuestConsent), vec![1; 4])
            .unwrap()
            .encode()
            .unwrap();
        consent[43..51].copy_from_slice(&1u64.to_be_bytes());
        assert!(matches!(
            Record::decode(&consent),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "issuer revision",
                reason: "guest consent must have zero revision"
            }))
        ));
    }

    #[test]
    fn structure_and_time_windows_reject_abuse() {
        let issuer = issuer();

        // Expires must be strictly after both Issued and NotBefore; the TTL is
        // measured from Issued, so a later NotBefore does not shorten it.
        let mut same = claims(Kind::ServiceDefinition);
        same.expires = ISSUED;
        assert!(matches!(
            Record::signed(&issuer, same, vec![1]),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "service validity",
                reason: "expiration must follow issue and not-before times"
            }))
        ));
        let mut early = claims(Kind::ServiceDefinition);
        early.not_before = ISSUED + 10;
        early.expires = ISSUED + 10;
        assert!(matches!(
            Record::signed(&issuer, early, vec![1]),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "service validity",
                reason: "expiration must follow issue and not-before times"
            }))
        ));
        let mut later = claims(Kind::ServiceDefinition);
        later.not_before = ISSUED + 20;
        assert!(Record::signed(&issuer, later, vec![1]).is_ok());
        let mut zero_issued = claims(Kind::ServiceDefinition);
        zero_issued.issued = 0;
        assert!(matches!(
            Record::signed(&issuer, zero_issued, vec![1]),
            Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "issued"
            }))
        ));
        let mut zero_not_before = claims(Kind::ServiceDefinition);
        zero_not_before.not_before = 0;
        assert!(matches!(
            Record::signed(&issuer, zero_not_before, vec![1]),
            Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "not before"
            }))
        ));
        let mut zero_sequence = claims(Kind::ServiceDefinition);
        zero_sequence.sequence = 0;
        assert!(matches!(
            Record::signed(&issuer, zero_sequence, vec![1]),
            Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "sequence"
            }))
        ));
        let mut zero_network = claims(Kind::ServiceDefinition);
        zero_network.network = [0; 6];
        assert!(matches!(
            Record::signed(&issuer, zero_network, vec![1]),
            Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "network"
            }))
        ));

        // Per-kind TTL caps, on the exact boundary and one second past it.
        for (kind, cap) in [
            (Kind::ServiceDefinition, 3600u64),
            (Kind::ServiceInstance, 30),
            (Kind::GuestGrant, 86400),
            (Kind::ExposureLease, 86400),
            (Kind::GuestConsent, 86400),
        ] {
            let mut claims = claims(kind);
            claims.expires = ISSUED + cap;
            assert!(
                Record::signed(&issuer, claims.clone(), vec![1]).is_ok(),
                "{kind:?}"
            );
            claims.expires = ISSUED + cap + 1;
            assert!(
                matches!(
                    Record::signed(&issuer, claims, vec![1]),
                    Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "service lifetime",
                        reason: "lifetime exceeds kind limit"
                    }))
                ),
                "{kind:?}"
            );
        }

        // Only Policy and Revocation may be permanent.
        for kind in [Kind::Policy, Kind::Revocation] {
            let mut claims = claims(kind);
            claims.expires = PERMANENT;
            let record = Record::signed(&issuer, claims, vec![1]).unwrap();
            record.check_time(ISSUED).unwrap();
            assert!(matches!(
                record.check_time(PERMANENT),
                Err(Error::Decode(crate::DecodeError::InvalidValue {
                    field: "service expiration",
                    reason: "record has expired"
                }))
            ));
        }
        for kind in [
            Kind::ServiceDefinition,
            Kind::ServiceInstance,
            Kind::GuestGrant,
            Kind::ExposureLease,
            Kind::GuestConsent,
        ] {
            let mut claims = claims(kind);
            claims.expires = PERMANENT;
            assert!(
                matches!(
                    Record::signed(&issuer, claims, vec![1]),
                    Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "service lifetime",
                        reason: "lifetime exceeds kind limit"
                    }))
                ),
                "{kind:?}"
            );
        }

        // 5s of issuer skew is tolerated, one more is not.
        let mut skewed = claims(Kind::ServiceInstance);
        skewed.not_before = ISSUED - 10;
        let record = Record::signed(&issuer, skewed, vec![1]).unwrap();
        record.check_time(ISSUED - 5).unwrap();
        assert!(matches!(
            record.check_time(ISSUED - 6),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "service issued time",
                reason: "issued too far in the future"
            }))
        ));

        // NotBefore and Expires boundaries: NotBefore <= wall < Expires.
        let mut window = claims(Kind::ServiceInstance);
        window.issued = ISSUED - 20;
        window.not_before = ISSUED - 10;
        window.expires = ISSUED + 10;
        let record = Record::signed(&issuer, window, vec![1]).unwrap();
        assert!(matches!(
            record.check_time(ISSUED - 11),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "service not-before time",
                reason: "record is not yet valid"
            }))
        ));
        record.check_time(ISSUED - 10).unwrap();
        record.check_time(ISSUED + 9).unwrap();
        assert!(matches!(
            record.check_time(ISSUED + 10),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "service expiration",
                reason: "record has expired"
            }))
        ));
    }

    #[test]
    fn cross_kind_signature_swap_does_not_verify() {
        let issuer = issuer();
        let definition =
            Record::signed(&issuer, claims(Kind::ServiceDefinition), vec![3; 8]).unwrap();
        let instance = Record::signed(&issuer, claims(Kind::ServiceInstance), vec![3; 8]).unwrap();
        let mut swapped = definition.clone();
        swapped.signature = instance.signature;
        assert!(matches!(
            swapped.verify_signature(NET),
            Err(Error::Rpc(RpcFailure::BadSignature))
        ));
        let mut swapped = instance.clone();
        swapped.signature = definition.signature;
        assert!(matches!(
            swapped.verify_signature(NET),
            Err(Error::Rpc(RpcFailure::BadSignature))
        ));
        assert_ne!(definition.id().unwrap(), instance.id().unwrap());

        // Re-labelling one body under another kind invalidates the signature. Both
        // kinds must accept the same window, so Policy/Revocation are used.
        let mut relabelled = Record::signed(&issuer, claims(Kind::Policy), vec![3; 8])
            .unwrap()
            .encode()
            .unwrap();
        relabelled[4] = Kind::Revocation as u8;
        let relabelled = Record::decode(&relabelled).unwrap();
        assert_eq!(relabelled.claims.kind, Kind::Revocation);
        assert!(matches!(
            relabelled.verify_signature(NET),
            Err(Error::Rpc(RpcFailure::BadSignature))
        ));
    }
}

#[cfg(test)]
mod vectors;
