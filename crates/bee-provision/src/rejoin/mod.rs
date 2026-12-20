//! Explicit fresh-identity re-enrollment; no recoverable session or private-key export.
use bee_core::RpcFailure;
use bee_core::{
    Error, NetworkId, NodeId, Result,
    identity::{Identity, Trust, node_id},
    management::{MAX_SNAPSHOT, State},
    membership::{TICKET_LEN, Ticket},
};
use bee_local_config::protected;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

mod issuer;
mod persist;
pub use issuer::{IssueConfig, issue};
pub use persist::Published;

pub const REQUEST_LEN: usize = 196;
pub const PROOF_LEN: usize = 348;
pub const REQUEST_PREFIX: usize = REQUEST_LEN - 64;
const PROOF_PREFIX: usize = PROOF_LEN - 64;
pub const BUNDLE_PREFIX: usize = 6 + PROOF_LEN + TICKET_LEN + 4;
pub const MAX_BUNDLE: usize = BUNDLE_PREFIX + MAX_SNAPSHOT;
pub const SESSION_LIMIT: Duration = Duration::from_secs(60);
const REQUEST_DOMAIN: &[u8] = b"mesh-member-rejoin-request-v1\0";
const PROOF_DOMAIN: &[u8] = b"mesh-member-rejoin-v1\0";

/// Trust anchors supplied independently of the state that was lost or damaged.
#[derive(Clone)]
pub struct Context {
    pub network: NetworkId,
    pub governance_public: [u8; 32],
    pub epoch: u64,
    pub realm: bee_core::management::RealmId,
    pub old_node: NodeId,
    pub authorities: Vec<[u8; 32]>,
}

impl Context {
    pub fn validate(&self) -> Result<()> {
        if self.network == [0; 6]
            || self.governance_public == [0; 32]
            || self.epoch == 0
            || self.old_node == [0; 32]
            || self.authorities.is_empty()
            || self.authorities.len() > 4
        {
            return Err(Error::Rpc(RpcFailure::RejoinContextMismatch));
        }
        for (index, authority) in self.authorities.iter().enumerate() {
            if *authority == [0; 32] || self.authorities[..index].contains(authority) {
                return Err(Error::Rpc(RpcFailure::RejoinContextMismatch));
            }
        }
        Ok(())
    }
}

/// A single live attempt. Neither its identity nor its nonce can be restored from disk.
pub struct Session {
    identity: Identity,
    context: Context,
    request: Request,
    encoded_request: [u8; REQUEST_LEN],
    started: Instant,
}

impl Session {
    pub fn begin(context: Context) -> Result<Self> {
        let started = Instant::now();
        context.validate()?;
        let identity = Identity::generate()?;
        let request = Request {
            network: context.network,
            epoch: context.epoch,
            realm: context.realm,
            old_node: context.old_node,
            new_public: identity.public(),
            nonce: bee_core::random::<32>()?,
        };
        let encoded_request = request.encode(&identity)?;
        Ok(Self {
            identity,
            context,
            request,
            encoded_request,
            started,
        })
    }

    /// Public signed application only; this never exposes the new private identity.
    pub fn request(&self) -> &[u8; REQUEST_LEN] {
        &self.encoded_request
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn identity_for_test(&self) -> &Identity {
        &self.identity
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn node_id_for_test(&self) -> NodeId {
        self.identity.id()
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn public_for_test(&self) -> [u8; 32] {
        self.identity.public()
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn force_expired_for_test(&mut self) {
        self.started = Instant::now() - SESSION_LIMIT;
    }

    pub fn expired(&self) -> bool {
        self.started.elapsed() >= SESSION_LIMIT
    }

    pub(crate) fn verify(self, bytes: &[u8], wall: u64) -> Result<Verified> {
        let received = Instant::now();
        if received.duration_since(self.started) >= SESSION_LIMIT {
            return Err(Error::Rpc(RpcFailure::RejoinSessionExpired));
        }
        if bytes.len() < BUNDLE_PREFIX
            || bytes.len() > MAX_BUNDLE
            || &bytes[..4] != b"RJNB"
            || bytes[4..6] != 1u16.to_be_bytes()
        {
            return Err(Error::Rpc(RpcFailure::RejoinBadProof));
        }
        let proof = Proof::decode(&bytes[6..6 + PROOF_LEN], self.context.governance_public)?;
        if proof.request != self.request {
            return Err(Error::Rpc(RpcFailure::RejoinContextMismatch));
        }
        proof.check_time(wall)?;
        let ticket_end = 6 + PROOF_LEN + TICKET_LEN;
        let ticket_bytes = &bytes[6 + PROOF_LEN..ticket_end];
        let snapshot_len = u32::from_be_bytes(
            bytes[ticket_end..BUNDLE_PREFIX]
                .try_into()
                .expect("fixed bundle prefix"),
        ) as usize;
        if snapshot_len > MAX_SNAPSHOT || snapshot_len != bytes.len() - BUNDLE_PREFIX {
            return Err(Error::Rpc(RpcFailure::RejoinBadProof));
        }
        let snapshot = &bytes[BUNDLE_PREFIX..];
        if hash(ticket_bytes) != proof.ticket_hash || hash(snapshot) != proof.snapshot_hash {
            return Err(Error::Rpc(RpcFailure::RejoinBadProof));
        }
        let ticket = Ticket::decode(ticket_bytes)?;
        ticket.verify(self.context.network, &self.context.authorities, wall)?;
        if ticket.claims.subject != self.identity.public()
            || ticket.claims.revoked
            || ticket.claims.expires == u64::MAX
        {
            return Err(Error::Rpc(RpcFailure::RejoinContextMismatch));
        }
        let mut state = State::new(
            self.context.network,
            self.context.governance_public,
            self.context.epoch,
        )?;
        state.install_snapshot(snapshot)?;
        if state.head() != proof.head || state.digest()? != proof.digest {
            return Err(Error::Rpc(RpcFailure::RejoinBadProof));
        }
        if state.member(&self.context.old_node, wall).is_some() {
            return Err(Error::Rpc(RpcFailure::RejoinContextMismatch));
        }
        let member = state
            .member(&self.identity.id(), wall)
            .ok_or(Error::Rpc(RpcFailure::RejoinContextMismatch))?;
        if member.relay != ticket.claims.relay || member.data != ticket.claims.data {
            return Err(Error::Rpc(RpcFailure::RejoinContextMismatch));
        }
        let verified = Verified {
            identity: self.identity,
            context: self.context,
            ticket,
            state,
            started: self.started,
            received,
            received_wall: wall,
            expires: proof.expires,
        };
        verified.check_live()?;
        Ok(verified)
    }
}

pub(crate) struct Verified {
    pub(crate) identity: Identity,
    pub(crate) context: Context,
    pub(crate) ticket: Ticket,
    pub(crate) state: State,
    started: Instant,
    received: Instant,
    received_wall: u64,
    expires: u64,
}

impl Verified {
    /// Rechecked immediately before publishing the identity, after all storage work.
    pub(crate) fn check_live(&self) -> Result<()> {
        let wall = self
            .received_wall
            .checked_add(self.received.elapsed().as_secs())
            .ok_or(Error::Rpc(RpcFailure::RejoinSessionExpired))?;
        if self.started.elapsed() >= SESSION_LIMIT || wall >= self.expires {
            return Err(Error::Rpc(RpcFailure::RejoinSessionExpired));
        }
        if wall >= self.ticket.claims.expires {
            return Err(Error::Rpc(RpcFailure::TicketNotValidNow));
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    pub network: NetworkId,
    pub epoch: u64,
    pub realm: bee_core::management::RealmId,
    pub old_node: NodeId,
    pub new_public: [u8; 32],
    pub nonce: [u8; 32],
}

impl Request {
    fn validate(&self) -> Result<()> {
        if self.network == [0; 6]
            || self.epoch == 0
            || self.old_node == [0; 32]
            || self.new_public == [0; 32]
            || node_id(&self.new_public) == self.old_node
        {
            return Err(Error::Rpc(RpcFailure::RejoinContextMismatch));
        }
        Ok(())
    }

    fn write_prefix(&self, out: &mut [u8]) {
        out[4..6].copy_from_slice(&1u16.to_be_bytes());
        out[6..12].copy_from_slice(&self.network);
        out[12..20].copy_from_slice(&self.epoch.to_be_bytes());
        out[20..36].copy_from_slice(self.realm.as_bytes());
        out[36..68].copy_from_slice(&self.old_node);
        out[68..100].copy_from_slice(&self.new_public);
        out[100..132].copy_from_slice(&self.nonce);
    }

    fn read_prefix(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < REQUEST_PREFIX || bytes[4..6] != 1u16.to_be_bytes() {
            return Err(Error::Rpc(RpcFailure::RejoinBadProof));
        }
        let request = Self {
            network: bytes[6..12].try_into().expect("fixed request prefix"),
            epoch: u64::from_be_bytes(bytes[12..20].try_into().expect("fixed request prefix")),
            realm: bee_core::management::RealmId::new(
                bytes[20..36].try_into().expect("fixed request prefix"),
            )
            .ok_or(Error::Rpc(RpcFailure::RejoinContextMismatch))?,
            old_node: bytes[36..68].try_into().expect("fixed request prefix"),
            new_public: bytes[68..100].try_into().expect("fixed request prefix"),
            nonce: bytes[100..132].try_into().expect("fixed request prefix"),
        };
        request.validate()?;
        Ok(request)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != REQUEST_LEN || &bytes[..4] != b"RJNQ" {
            return Err(Error::Rpc(RpcFailure::RejoinBadProof));
        }
        let request = Self::read_prefix(bytes)?;
        verify_signature(
            request.network,
            request.new_public,
            REQUEST_DOMAIN,
            &bytes[..REQUEST_PREFIX],
            &bytes[REQUEST_PREFIX..],
        )?;
        Ok(request)
    }

    pub fn encode(&self, identity: &Identity) -> Result<[u8; REQUEST_LEN]> {
        self.validate()?;
        if identity.public() != self.new_public {
            return Err(Error::Rpc(RpcFailure::RejoinContextMismatch));
        }
        let mut out = [0; REQUEST_LEN];
        out[..4].copy_from_slice(b"RJNQ");
        self.write_prefix(&mut out);
        let signature = identity.sign(&signature_input(REQUEST_DOMAIN, &out[..REQUEST_PREFIX]));
        out[REQUEST_PREFIX..].copy_from_slice(&signature);
        Ok(out)
    }
}

#[derive(Clone)]
pub struct Proof {
    pub request: Request,
    pub ticket_hash: [u8; 32],
    pub snapshot_hash: [u8; 32],
    pub head: (u64, bee_core::management::CommitId),
    pub digest: [u8; 32],
    pub issued: u64,
    pub expires: u64,
}

impl Proof {
    fn validate(&self) -> Result<()> {
        self.request.validate()?;
        if !self.head.1.valid_at(self.head.0)
            || self.expires == u64::MAX
            || self.expires <= self.issued
            || self.expires - self.issued > SESSION_LIMIT.as_secs()
        {
            return Err(Error::Rpc(RpcFailure::RejoinBadProof));
        }
        Ok(())
    }

    pub fn check_time(&self, wall: u64) -> Result<()> {
        self.validate()?;
        if wall < self.issued || wall >= self.expires {
            return Err(Error::Rpc(RpcFailure::RejoinSessionExpired));
        }
        Ok(())
    }

    pub fn decode(bytes: &[u8], root_public: [u8; 32]) -> Result<Self> {
        if bytes.len() != PROOF_LEN || &bytes[..4] != b"RJNP" {
            return Err(Error::Rpc(RpcFailure::RejoinBadProof));
        }
        let request = Request::read_prefix(bytes)?;
        verify_signature(
            request.network,
            root_public,
            PROOF_DOMAIN,
            &bytes[..PROOF_PREFIX],
            &bytes[PROOF_PREFIX..],
        )?;
        let proof = Self {
            request,
            ticket_hash: bytes[132..164].try_into().expect("fixed proof length"),
            snapshot_hash: bytes[164..196].try_into().expect("fixed proof length"),
            head: (
                u64::from_be_bytes(bytes[196..204].try_into().expect("fixed proof length")),
                bee_core::management::CommitId::from_bytes(
                    bytes[204..236].try_into().expect("fixed proof length"),
                ),
            ),
            digest: bytes[236..268].try_into().expect("fixed proof length"),
            issued: u64::from_be_bytes(bytes[268..276].try_into().expect("fixed proof length")),
            expires: u64::from_be_bytes(bytes[276..284].try_into().expect("fixed proof length")),
        };
        proof.validate()?;
        Ok(proof)
    }

    pub fn encode(&self, root: &Identity) -> Result<[u8; PROOF_LEN]> {
        self.validate()?;
        let mut out = [0; PROOF_LEN];
        out[..4].copy_from_slice(b"RJNP");
        self.request.write_prefix(&mut out);
        out[132..164].copy_from_slice(&self.ticket_hash);
        out[164..196].copy_from_slice(&self.snapshot_hash);
        out[196..204].copy_from_slice(&self.head.0.to_be_bytes());
        out[204..236].copy_from_slice(self.head.1.as_bytes());
        out[236..268].copy_from_slice(&self.digest);
        out[268..276].copy_from_slice(&self.issued.to_be_bytes());
        out[276..284].copy_from_slice(&self.expires.to_be_bytes());
        let signature = root.sign(&signature_input(PROOF_DOMAIN, &out[..PROOF_PREFIX]));
        out[PROOF_PREFIX..].copy_from_slice(&signature);
        Ok(out)
    }
}

pub fn encode_bundle(
    proof: &Proof,
    root: &Identity,
    ticket: &Ticket,
    snapshot: &[u8],
) -> Result<Vec<u8>> {
    if snapshot.len() > MAX_SNAPSHOT {
        return Err(Error::Rpc(RpcFailure::RejoinBadProof));
    }
    let ticket = ticket.encode()?;
    if ticket.len() != TICKET_LEN
        || hash(&ticket) != proof.ticket_hash
        || hash(snapshot) != proof.snapshot_hash
    {
        return Err(Error::Rpc(RpcFailure::RejoinBadProof));
    }
    let mut out = Vec::with_capacity(BUNDLE_PREFIX + snapshot.len());
    out.extend(b"RJNB");
    out.extend(1u16.to_be_bytes());
    out.extend(proof.encode(root)?);
    out.extend(ticket);
    out.extend((snapshot.len() as u32).to_be_bytes());
    out.extend(snapshot);
    Ok(out)
}

pub(crate) fn hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn signature_input(domain: &[u8], bytes: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(domain.len() + bytes.len());
    input.extend(domain);
    input.extend(bytes);
    input
}

fn verify_signature(
    network: NetworkId,
    public: [u8; 32],
    domain: &[u8],
    bytes: &[u8],
    signature: &[u8],
) -> Result<()> {
    // This temporary single-key table performs cryptographic verification only. It grants no
    // membership; proof verification receives its key from the independent trusted Context.
    let mut verifier = Trust::new(network);
    verifier.add(public, false, false);
    verifier.verify(public, &signature_input(domain, bytes), signature)?;
    Ok(())
}

const MAX_CONFIG: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Anchors {
    network: NetworkId,
    governance_public: [u8; 32],
    epoch: u64,
    realm: [u8; 16],
    old_node: [u8; 32],
    authorities: Vec<[u8; 32]>,
}

impl TryFrom<Anchors> for Context {
    type Error = Error;
    fn try_from(a: Anchors) -> Result<Self> {
        Ok(Self {
            network: a.network,
            governance_public: a.governance_public,
            epoch: a.epoch,
            realm: a.realm.try_into()?,
            old_node: a.old_node,
            authorities: a.authorities,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BeginConfig {
    anchors: Anchors,
    target: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssuerConfig {
    anchors: Anchors,
    state_file: PathBuf,
    owner: [u8; 32],
    governance_identity_file: PathBuf,
    ticket_file: PathBuf,
    request_file: PathBuf,
}

fn bad() -> Error {
    Error::Rpc(RpcFailure::RejoinBadProof)
}

/// 创建仅在当前进程存活的申请，并返回配置指定的发布目录。
pub fn begin_from_file(config: &Path) -> Result<(Session, PathBuf)> {
    let cfg: BeginConfig =
        bee_local_config::toml_config::deserialize(&protected(config, MAX_CONFIG)?)
            .map_err(|_| bad())?;
    Ok((Session::begin(cfg.anchors.try_into()?)?, cfg.target))
}

/// 以管理员指定的当前治理存储为准，只接受公开请求和已签票据。
pub fn issue_from_file(config: &Path) -> Result<Vec<u8>> {
    let cfg: IssuerConfig =
        bee_local_config::toml_config::deserialize(&protected(config, MAX_CONFIG)?)
            .map_err(|_| bad())?;
    let request_hex = protected(&cfg.request_file, REQUEST_LEN * 2 + 1)?;
    let text = std::str::from_utf8(request_hex.strip_suffix(b"\n").unwrap_or(&request_hex))
        .map_err(|_| bad())?;
    let request = bee_core::encoding::decode::<REQUEST_LEN>(text).ok_or_else(bad)?;
    let governance = bee_local_config::identity::load(&cfg.governance_identity_file)?;
    let ticket = Ticket::decode(&protected(&cfg.ticket_file, TICKET_LEN)?)?;
    issue(
        &request,
        ticket,
        IssueConfig {
            state_file: cfg.state_file,
            owner: cfg.owner,
            context: cfg.anchors.try_into()?,
        },
        &governance,
        crate::unix_seconds()?,
    )
}

#[cfg(test)]
mod codec_tests {
    use super::*;

    fn session(root: &Identity) -> Session {
        Session::begin(Context {
            network: [1; 6],
            governance_public: root.public(),
            epoch: 1,
            realm: [2; 16].try_into().unwrap(),
            old_node: [3; 32],
            authorities: vec![root.public()],
        })
        .unwrap()
    }

    #[test]
    fn signed_request_rejects_mutation_truncation_and_trailing_bytes() {
        let root = Identity::generate().unwrap();
        let session = session(&root);
        let encoded = session.request();
        assert_eq!(encoded.len(), REQUEST_LEN);
        let decoded = Request::decode(encoded).unwrap();
        assert_eq!(decoded.new_public, session.identity.public());
        for offset in [6, 20, 36, 68, 100, REQUEST_LEN - 1] {
            let mut changed = *encoded;
            changed[offset] ^= 1;
            assert!(Request::decode(&changed).is_err());
        }
        assert!(Request::decode(&encoded[..REQUEST_LEN - 1]).is_err());
        let mut trailing = encoded.to_vec();
        trailing.push(0);
        assert!(Request::decode(&trailing).is_err());
    }

    #[test]
    fn proof_signature_domain_length_and_validity_are_strict() {
        let root = Identity::generate().unwrap();
        let other = Identity::generate().unwrap();
        let session = session(&root);
        let mut proof = Proof {
            request: Request::decode(session.request()).unwrap(),
            ticket_hash: [4; 32],
            snapshot_hash: [5; 32],
            head: (1, bee_core::management::CommitId::from_bytes([6; 32])),
            digest: [7; 32],
            issued: 100,
            expires: 160,
        };
        let encoded = proof.encode(&root).unwrap();
        assert_eq!(encoded.len(), PROOF_LEN);
        let decoded = Proof::decode(&encoded, root.public()).unwrap();
        assert!(decoded.check_time(100).is_ok());
        assert!(decoded.check_time(159).is_ok());
        assert!(decoded.check_time(99).is_err());
        assert!(decoded.check_time(160).is_err());
        assert!(Proof::decode(&encoded, other.public()).is_err());
        let mut changed = encoded;
        changed[REQUEST_PREFIX] ^= 1;
        assert!(Proof::decode(&changed, root.public()).is_err());
        assert!(Proof::decode(&encoded[..PROOF_LEN - 1], root.public()).is_err());
        let mut trailing = encoded.to_vec();
        trailing.push(0);
        assert!(Proof::decode(&trailing, root.public()).is_err());
        proof.expires = u64::MAX;
        assert!(proof.encode(&root).is_err());
        proof.expires = 161;
        assert!(proof.encode(&root).is_err());
        proof.expires = proof.issued;
        assert!(proof.encode(&root).is_err());
    }
}
