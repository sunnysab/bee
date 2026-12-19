//! Ed25519 identity certificates binding the Noise static key to a member.
use crate::RpcFailure;
use crate::{Error, NetworkId, NodeId, Result, random};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use zeroize::Zeroizing;

pub const NOISE: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
pub const CERT_LEN: usize = 150;

pub fn node_id(public: &[u8; 32]) -> NodeId {
    hash_id(b"mesh-node-id-v1\0", public)
}
pub fn network_id(root: &[u8; 32]) -> NetworkId {
    let full = hash_id(b"mesh-network-v2\0", root);
    let mut id = [0; 6];
    id.copy_from_slice(&full[..6]);
    id
}
fn hash_id(domain: &[u8], value: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(domain);
    h.update(value);
    *h.finalize().as_bytes()
}

pub fn verify_signature(public: &[u8; 32], input: &[u8], signature: &[u8]) -> Result<()> {
    let key = VerifyingKey::from_bytes(public).map_err(|_| Error::Rpc(RpcFailure::BadPublicKey))?;
    let sig = Signature::from_slice(signature).map_err(|_| Error::Rpc(RpcFailure::BadSignature))?;
    key.verify_strict(input, &sig)
        .map_err(|_| Error::Rpc(RpcFailure::BadSignature))
}

pub struct Identity {
    signing: SigningKey,
    id: NodeId,
    private: Zeroizing<Vec<u8>>,
    public_dh: [u8; 32],
}
impl Identity {
    pub fn generate() -> Result<Self> {
        let seed = Zeroizing::new(random::<32>()?);
        let signing = SigningKey::from_bytes(&seed);
        let pair = snow::Builder::new(NOISE.parse()?).generate_keypair()?;
        Ok(Self {
            id: node_id(signing.verifying_key().as_bytes()),
            signing,
            private: Zeroizing::new(pair.private),
            public_dh: pair
                .public
                .try_into()
                .map_err(|_| Error::Invalid("DH_KEY_SIZE"))?,
        })
    }
    #[cfg(test)]
    pub(crate) fn fixture(seed: [u8; 32], private: [u8; 32], public_dh: [u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(&seed);
        Self {
            id: node_id(signing.verifying_key().as_bytes()),
            signing,
            private: Zeroizing::new(private.to_vec()),
            public_dh,
        }
    }
    /// Writes secret material only to a caller-owned protected sink; never log this stream.
    pub fn write_private(&self, writer: &mut impl Write) -> Result<()> {
        let mut bytes = Zeroizing::new([0u8; 132]);
        bytes[..4].copy_from_slice(b"KEYS");
        let seed = Zeroizing::new(self.signing.to_bytes());
        bytes[4..36].copy_from_slice(&seed[..]);
        bytes[36..68].copy_from_slice(&self.private);
        bytes[68..100].copy_from_slice(&self.public_dh);
        let mut hash = Sha256::new();
        hash.update(b"mesh-private-identity-v1\0");
        hash.update(&bytes[..100]);
        bytes[100..].copy_from_slice(&hash.finalize());
        writer.write_all(&bytes[..])?;
        Ok(())
    }
    /// Reads a fixed private identity, validating its checksum and Noise public/private pair.
    pub fn read_private(reader: &mut impl Read) -> Result<Self> {
        let mut bytes = Zeroizing::new([0u8; 132]);
        reader.read_exact(&mut bytes[..])?;
        let mut extra = [0u8; 1];
        if reader.read(&mut extra)? != 0 {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "identity length",
                reason: "trailing bytes after private identity",
            }));
        }
        if &bytes[..4] != b"KEYS" {
            return Err(Error::Decode(crate::DecodeError::InvalidMagic {
                field: "private identity",
            }));
        }
        let mut hash = Sha256::new();
        hash.update(b"mesh-private-identity-v1\0");
        hash.update(&bytes[..100]);
        if hash.finalize()[..] != bytes[100..] {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "private identity checksum",
                reason: "checksum mismatch",
            }));
        }
        use snow::resolvers::{CryptoResolver, DefaultResolver};
        let mut dh = DefaultResolver
            .resolve_dh(&snow::params::DHChoice::Curve25519)
            .ok_or(Error::Invalid("DH_UNAVAILABLE"))?;
        dh.set(&bytes[36..68]);
        if dh.pubkey() != &bytes[68..100] {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "identity DH key",
                reason: "public key does not match private key",
            }));
        }
        let signing = SigningKey::from_bytes(bytes[4..36].try_into().expect("fixed identity"));
        Ok(Self {
            id: node_id(signing.verifying_key().as_bytes()),
            signing,
            private: Zeroizing::new(bytes[36..68].to_vec()),
            public_dh: bytes[68..100].try_into().expect("fixed identity"),
        })
    }

    pub fn public(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }
    pub fn id(&self) -> NodeId {
        self.id
    }
    pub(crate) fn private(&self) -> &[u8] {
        &self.private
    }
    pub fn sign(&self, bytes: &[u8]) -> [u8; 64] {
        self.signing.sign(bytes).to_bytes()
    }
    pub fn certificate(&self, network: NetworkId, not_before: u64, not_after: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(CERT_LEN);
        out.extend(network);
        out.extend(self.public());
        out.extend(self.public_dh);
        out.extend(not_before.to_be_bytes());
        out.extend(not_after.to_be_bytes());
        let mut input = b"mesh-identity-bind-v1\0".to_vec();
        input.extend(&out);
        out.extend(self.sign(&input));
        out
    }
}

#[derive(Clone)]
pub struct Member {
    pub public: [u8; 32],
    pub relay: bool,
    pub data: bool,
}
#[derive(Clone)]
pub struct Trust {
    pub network: NetworkId,
    pub members: BTreeMap<NodeId, Member>,
    pub external: BTreeMap<NodeId, Member>,
}
impl Trust {
    pub fn new(network: NetworkId) -> Self {
        Self {
            network,
            members: BTreeMap::new(),
            external: BTreeMap::new(),
        }
    }
    pub fn add(&mut self, public: [u8; 32], relay: bool, data: bool) {
        self.members.insert(
            node_id(&public),
            Member {
                public,
                relay,
                data,
            },
        );
    }
    pub fn add_external(&mut self, public: [u8; 32], relay: bool, data: bool) {
        self.external.insert(
            node_id(&public),
            Member {
                public,
                relay,
                data,
            },
        );
    }
    pub fn is_external(&self, id: &NodeId) -> bool {
        self.external.contains_key(id)
    }
    pub fn member(&self, id: &NodeId) -> Result<&Member> {
        self.members
            .get(id)
            .ok_or(Error::Rpc(RpcFailure::NotAuthorized))
    }
    pub fn external(&self, id: &NodeId) -> Result<&Member> {
        self.external
            .get(id)
            .ok_or(Error::Rpc(RpcFailure::NotAuthorized))
    }
    pub fn known(&self, id: &NodeId) -> Option<&Member> {
        self.members.get(id).or_else(|| self.external.get(id))
    }
    pub fn verify(&self, public: [u8; 32], input: &[u8], signature: &[u8]) -> Result<NodeId> {
        let id = node_id(&public);
        if self.member(&id)?.public != public {
            return Err(Error::Invalid("IDENTITY_MISMATCH"));
        }
        verify_signature(&public, input, signature)?;
        Ok(id)
    }
    pub fn verify_certificate(
        &self,
        cert: &[u8],
        expected: NodeId,
        remote_static: &[u8],
        now: u64,
    ) -> Result<()> {
        verify_certificate(
            cert,
            self.network,
            remote_static,
            now,
            |public, input, signature| {
                if self.verify(*public, input, signature)? != expected {
                    return Err(Error::Invalid("IDENTITY_MISMATCH"));
                }
                Ok(())
            },
        )?;
        Ok(())
    }
}

pub(crate) fn verify_certificate(
    cert: &[u8],
    network: NetworkId,
    remote_static: &[u8],
    now: u64,
    verify: impl FnOnce(&[u8; 32], &[u8], &[u8]) -> Result<()>,
) -> Result<u64> {
    if cert.len() != CERT_LEN {
        return Err(
            crate::DecodeError::length("identity certificate", CERT_LEN, cert.len()).into(),
        );
    }
    if cert[..6] != network {
        return Err(Error::Invalid("BAD_CERT_NETWORK_OR_LENGTH"));
    }
    let public = cert[6..38].try_into().expect("length checked");
    let begin = u64::from_be_bytes(cert[70..78].try_into().expect("length checked"));
    let end = u64::from_be_bytes(cert[78..86].try_into().expect("length checked"));
    if begin > now || end <= now || remote_static != &cert[38..70] {
        return Err(Error::Invalid("CERT_EXPIRED_OR_STATIC_MISMATCH"));
    }
    let mut input = b"mesh-identity-bind-v1\0".to_vec();
    input.extend(&cert[..86]);
    verify(&public, &input, &cert[86..])?;
    Ok(end)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn peering_external_identity_is_not_a_member() {
        let local = Identity::generate().unwrap();
        let external = Identity::generate().unwrap();
        let mut trust = Trust::new([1; 6]);
        trust.add(local.public(), false, true);
        trust.add_external(external.public(), true, false);
        let message = b"identity isolation";

        assert_eq!(
            trust
                .verify(local.public(), message, &local.sign(message))
                .unwrap(),
            local.id()
        );
        assert!(matches!(
            trust.verify(external.public(), message, &external.sign(message)),
            Err(Error::Rpc(RpcFailure::NotAuthorized))
        ));
        assert!(matches!(
            trust.member(&external.id()),
            Err(Error::Rpc(RpcFailure::NotAuthorized))
        ));
        assert_eq!(
            trust.external(&external.id()).unwrap().public,
            external.public()
        );
        assert!(trust.is_external(&external.id()));
        assert!(!trust.is_external(&local.id()));
        assert!(trust.external(&local.id()).is_err());
        assert!(trust.known(&[0; 32]).is_none());
        assert!(trust.external(&[0; 32]).is_err());
        assert_eq!(
            trust.known(&external.id()).unwrap().public,
            external.public()
        );
    }
    #[test]
    fn peering_known_prefers_local_member() {
        let identity = Identity::generate().unwrap();
        let mut trust = Trust::new([1; 6]);
        trust.add(identity.public(), false, true);
        trust.add_external(identity.public(), true, false);

        let known = trust.known(&identity.id()).unwrap();
        assert!(!known.relay);
        assert!(known.data);
        let external = trust.external(&identity.id()).unwrap();
        assert!(external.relay);
        assert!(!external.data);
    }
    #[test]
    fn certificate_tamper_expiry_and_trust() {
        let a = Identity::generate().unwrap();
        let mut trust = Trust::new([1; 6]);
        trust.add(a.public(), false, true);
        let cert = a.certificate(trust.network, 10, 100);
        assert_eq!(cert.len(), 150);
        assert!(
            trust
                .verify_certificate(&cert, a.id(), &a.public_dh, 9)
                .is_err()
        );
        assert!(
            trust
                .verify_certificate(&cert, [9; 32], &a.public_dh, 10)
                .is_err()
        );
        trust
            .verify_certificate(&cert, a.id(), &a.public_dh, 10)
            .unwrap();
        assert!(
            trust
                .verify_certificate(&cert, a.id(), &a.public_dh, 100)
                .is_err()
        );
        assert!(
            trust
                .verify_certificate(&cert, a.id(), &[0; 32], 10)
                .is_err()
        );
        let mut bad = cert.clone();
        bad[54] ^= 1;
        assert!(
            trust
                .verify_certificate(&bad, a.id(), &bad[38..70], 10)
                .is_err()
        );
        trust.members.clear();
        assert!(
            trust
                .verify_certificate(&cert, a.id(), &a.public_dh, 10)
                .is_err()
        );
        assert_ne!(node_id(&a.public())[..6], network_id(&a.public()));
    }
    #[test]
    fn private_identity_roundtrip_is_fixed_and_tampering_fails_closed() {
        let identity = Identity::generate().unwrap();
        let mut encoded = Zeroizing::new(Vec::new());
        identity.write_private(&mut *encoded).unwrap();
        assert_eq!(encoded.len(), 132);
        let restored = Identity::read_private(&mut &encoded[..]).unwrap();
        assert_eq!(identity.id(), restored.id());
        assert!(identity.private == restored.private);
        assert_eq!(identity.public_dh, restored.public_dh);
        for offset in [0, 4, 36, 68, 100, 131] {
            let mut bad = encoded.clone();
            bad[offset] ^= 1;
            assert!(Identity::read_private(&mut &bad[..]).is_err());
        }
        assert!(Identity::read_private(&mut &encoded[..131]).is_err());
        encoded.push(0);
        assert!(Identity::read_private(&mut &encoded[..]).is_err());
    }
}
