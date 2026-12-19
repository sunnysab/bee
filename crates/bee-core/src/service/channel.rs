//! Opaque Guest-only Noise and DATA adapters, never ordinary membership credentials.
//!
//! Callers must remint authorization before every operation. A snapshot lasts at most
//! 500ms and never across a management configuration version change. Only a completed
//! Noise exchange proves possession; metadata alone does not. The Member leaf must
//! enforce IP/TCP capability tuples before TUN delivery, forbid transit, and charge
//! bytes against its durable ledger. Labels belong to the parent's shared allocator.
//!
//! ```compile_fail
//! use bee_core::{identity::Identity, session::Handshake,
//!     service::channel::VerifiedGuestContext};
//! fn ordinary(local: &Identity, ctx: &VerifiedGuestContext) {
//!     let _ = Handshake::new(local, ctx, [1; 32], true, [1; 16], 1);
//! }
//! ```
//! ```compile_fail
//! use bee_core::service::channel::GuestSession;
//! fn escape(session: GuestSession) { let _ = session.into_raw_session(); }
//! ```
//! ```compile_fail
//! use bee_core::service::channel::VerifiedGuestContext;
//! fn escape(ctx: VerifiedGuestContext) { let _ = ctx.into_trust(); }
//! ```
use super::{
    Record,
    grant::{Capability, guest_id},
    guest::{Management, State as GuestState},
    policy::State as PolicyState,
};
use crate::RpcFailure;
use crate::{
    EpochId, Error, NetworkId, NodeId, PathId, Result,
    hop::IngressAuth,
    identity::{Identity, Trust, node_id},
    ipam,
    management::{self, PrincipalId, principal_id},
    membership::Members,
    session::{self, Handshake, NeighborSession, Session},
};
use std::net::{Ipv4Addr, Ipv6Addr};

const SNAPSHOT_FRESHNESS_MS: u64 = 500;
/// Inner IP budget carved from the 1472B DATA frame: 12B header, 16B AEAD tag and 16B HopTag.
pub(super) const GUEST_INNER_MAX: usize =
    bee_wire::DATA_FRAME_MAX - bee_wire::HEADER_LEN - bee_wire::TAG_LEN - bee_wire::HOP_TAG_LEN;
/// A DATA frame before its per-hop tag is appended.
const GUEST_FRAME_MAX: usize = bee_wire::DATA_FRAME_MAX - bee_wire::HOP_TAG_LEN;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Binding {
    network: NetworkId,
    grant: [u8; 32],
    index: usize,
    guest_public: [u8; 32],
    member: NodeId,
    consent: Option<[u8; 32]>,
}

/// Finite authorization facts, not proof of possession or a FullMember admission.
/// Intentionally not Clone and never exposes the private certificate projection.
pub struct VerifiedGuestContext {
    binding: Binding,
    guest: [u8; 32],
    member_public: [u8; 32],
    cap: Capability,
    connections: u16,
    rate: u32,
    bytes: u64,
    minted: u64,
    wall: u64,
    deadline: u64,
    expires: u64,
    grant_expires: u64,
    /// management limit at mint time; `None` is the unmanaged behaviour.
    management: Option<Management>,
    version: u64,
    /// Opaque managed address pair; private so no caller can inject an unverified address.
    addresses: Option<(Ipv4Addr, Ipv6Addr)>,
}
impl VerifiedGuestContext {
    pub fn network_id(&self) -> NetworkId {
        self.binding.network
    }
    pub fn grant_id(&self) -> [u8; 32] {
        self.binding.grant
    }
    pub fn cap_index(&self) -> usize {
        self.binding.index
    }
    pub(super) fn leaf_check(&self, wall: u64, now_ms: u64) -> Result<()> {
        self.check(self.binding, wall, now_ms)
    }

    pub fn consent_id(&self) -> Option<[u8; 32]> {
        self.binding.consent
    }

    pub fn guest_public(&self) -> [u8; 32] {
        self.binding.guest_public
    }
    pub fn member_public(&self) -> [u8; 32] {
        self.member_public
    }

    pub fn guest_id(&self) -> [u8; 32] {
        self.guest
    }
    pub fn member_id(&self) -> NodeId {
        self.binding.member
    }
    pub fn capability(&self) -> Capability {
        self.cap
    }
    pub fn connection_share(&self) -> u16 {
        self.connections
    }
    pub fn rate_share(&self) -> u32 {
        self.rate
    }
    pub fn byte_share(&self) -> u64 {
        self.bytes
    }
    /// The verified managed address pair, never a routing or access permission of its own.
    pub fn guest_addresses(&self) -> Option<(Ipv4Addr, Ipv6Addr)> {
        self.addresses
    }

    /// True when a published management limit caps this context.
    pub fn managed(&self) -> bool {
        self.management.is_some()
    }

    /// The only path that gives a managed Member context IPAM addresses: the caller passes the
    /// published read-only view, so a peer-supplied hint can never bind here.
    pub fn bind_ipam(
        &mut self,
        addresses: &ipam::State,
        governance: &management::State,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.check(self.binding, wall, now)?;
        let management = self
            .management
            .as_ref()
            .ok_or(Error::Guest(crate::GuestError::ManagementRequired))?;
        let current = management.current()?;
        if current.network() != governance.network()
            || current.root() != governance.root()
            || current.epoch() != governance.epoch()
            || current.head() != governance.head()
            || governance.network() != self.binding.network
            || addresses.network() != self.binding.network
            || addresses.owner_id() != self.binding.member
        {
            return Err(Error::Guest(crate::GuestError::AddressContext));
        }
        let proof =
            ipam::guest_proof(self.binding.network, self.binding.grant, self.binding.index)?;
        let pair = addresses.guest_addresses(
            proof,
            node_id(&self.binding.guest_public),
            principal_id(&self.member_public),
            current,
            wall,
        )?;
        validate_guest_addresses(pair.0, pair.1)?;
        self.addresses = Some(pair);
        Ok(())
    }

    /// Unmanaged Guest clients only: the per-cap address hint from a protected config Bundle.
    /// A hint is configuration, not eligibility; it never changes Binding, Trust or the cap.
    pub fn set_remote_guest_addresses(&mut self, ipv4: Ipv4Addr, ipv6: Ipv6Addr) -> Result<()> {
        if self.management.is_some() {
            return Err(Error::Guest(crate::GuestError::ManagedAddressHint));
        }
        validate_guest_addresses(ipv4, ipv6)?;
        self.addresses = Some((ipv4, ipv6));
        Ok(())
    }

    pub(crate) fn signed_grant_expiry(&self) -> u64 {
        self.grant_expires
    }

    /// The already verified finite facts an IPAM lease needs, never the Guest PoP or session.
    pub(crate) fn allocation_lease(
        &self,
        wall: u64,
        now_ms: u64,
    ) -> Result<(NetworkId, NodeId, PrincipalId, [u8; 16], u64)> {
        self.check(self.binding, wall, now_ms)?;
        // Only a managed context carries verified management facts; an unmanaged one must not mint them.
        if self.management.is_none() {
            return Err(Error::Guest(crate::GuestError::ManagementRequired));
        }
        Ok((
            self.binding.network,
            node_id(&self.binding.guest_public),
            principal_id(&self.member_public),
            self.cap.resource,
            self.expires,
        ))
    }

    fn check(&self, binding: Binding, wall: u64, now_ms: u64) -> Result<()> {
        if self.binding != binding {
            return Err(Error::Guest(crate::GuestError::ChannelBindingMismatch));
        }
        // Actual authorization expiry is independent of the short snapshot freshness window.
        if now_ms < self.minted
            || now_ms >= self.deadline
            || wall < self.wall
            || wall >= self.expires
        {
            return Err(Error::Guest(crate::GuestError::ContextExpired));
        }
        if let Some(management) = &self.management {
            // Corrupt or unpublished authority is unavailable, not just a stale snapshot.
            management.current()?;
            if management.version() != self.version {
                return Err(Error::Guest(crate::GuestError::ContextManagementStale));
            }
        }
        if now_ms >= self.minted.saturating_add(SNAPSHOT_FRESHNESS_MS) {
            return Err(Error::Guest(crate::GuestError::ContextStale));
        }
        Ok(())
    }
    fn projection(&self) -> Trust {
        let mut trust = Trust::new(self.binding.network);
        // Crypto compatibility only: this private two-party view is not membership.
        trust.add(self.binding.guest_public, false, true);
        trust.add(self.member_public, false, true);
        trust
    }
}

/// Borrows current state rather than copying full authorization tables per packet.
pub struct GuestVerifier<'a> {
    state: &'a mut GuestState,
    members: &'a Members,
    policy: &'a mut PolicyState,
}
impl<'a> GuestVerifier<'a> {
    pub fn new(
        state: &'a mut GuestState,
        members: &'a Members,
        policy: &'a mut PolicyState,
    ) -> Self {
        Self {
            state,
            members,
            policy,
        }
    }
    pub fn authorize(
        &mut self,
        grant: [u8; 32],
        index: usize,
        local_service: Option<[u8; 16]>,
        wall: u64,
        now_ms: u64,
    ) -> Result<VerifiedGuestContext> {
        let management = self.state.management();
        let version = management.as_ref().map_or(0, Management::version);
        let cap = self
            .state
            .capability(grant, index, self.members, self.policy, wall, now_ms)?;
        let (record, descriptor, grant_deadline) = self.state.channel_descriptor(grant)?;
        let network = record.claims.network;
        // The 500ms freshness window is checked separately; this is only actual authorization.
        let mut deadline = grant_deadline;
        let mut expires = record.claims.expires;
        self.bound_record(&record, wall, now_ms, &mut deadline, &mut expires)?;
        let member = self.members.get(&cap.member, wall, now_ms)?;
        if member.network != network || !member.data {
            return Err(Error::Rpc(RpcFailure::GuestCapMemberNotData));
        }
        deadline = deadline.min(
            self.members
                .channel_deadline(&cap.member)
                .ok_or(Error::Guest(crate::GuestError::MemberDeadlineMissing))?,
        );
        expires = expires.min(member.expires);
        for head in [descriptor.guest_epoch, cap.policy_head] {
            let policy_record = self
                .policy
                .channel_record(head)
                .ok_or(Error::Guest(crate::GuestError::PolicyRecordMissing))?;
            if policy_record.claims.network != network {
                return Err(Error::Guest(crate::GuestError::PolicyNetworkMismatch));
            }
            deadline = deadline.min(
                self.policy
                    .channel_deadline(&head)
                    .ok_or(Error::Guest(crate::GuestError::PolicyDeadlineMissing))?,
            );
            self.bound_record(policy_record, wall, now_ms, &mut deadline, &mut expires)?;
        }
        let consent = if cap.direction == 3 {
            let local =
                local_service.ok_or(Error::Guest(crate::GuestError::LocalServiceRequired))?;
            let consent = self.state.consent(
                (grant, index),
                local,
                self.members,
                self.policy,
                wall,
                now_ms,
            )?;
            let (r, consent_deadline) = self.state.channel_consent_record(&consent)?;
            r.check_time(wall)?;
            deadline = deadline.min(consent_deadline);
            expires = expires.min(r.claims.expires);
            Some(r.id()?)
        } else {
            None
        };
        deadline =
            deadline.min(now_ms.saturating_add(expires.saturating_sub(wall).saturating_mul(1000)));
        let count = descriptor.capabilities.len() as u64;
        let connections = share(u64::from(descriptor.connection_limit), count, index) as u16;
        let rate = share(u64::from(descriptor.rate), count, index) as u32;
        let bytes = share(descriptor.byte_budget, count, index);
        if connections == 0 || rate == 0 || bytes == 0 {
            return Err(Error::Guest(crate::GuestError::Decode(
                crate::DecodeError::ZeroField {
                    field: "capability share",
                },
            )));
        }
        let context = VerifiedGuestContext {
            binding: Binding {
                network,
                grant,
                index,
                guest_public: descriptor.guest_public,
                member: cap.member,
                consent,
            },
            guest: guest_id(network, &descriptor.guest_public),
            member_public: member.subject,
            cap,
            connections,
            rate,
            bytes,
            minted: now_ms,
            wall,
            deadline,
            expires,
            grant_expires: record.claims.expires,
            management,
            version,
            addresses: None,
        };
        context.check(context.binding, wall, now_ms)?;
        Ok(context)
    }
    fn bound_record(
        &self,
        r: &Record,
        wall: u64,
        now: u64,
        deadline: &mut u64,
        expires: &mut u64,
    ) -> Result<()> {
        r.check_time(wall)?;
        let id = node_id(&r.origin);
        let issuer = self.members.get(&id, wall, now)?;
        if issuer.network != r.claims.network
            || issuer.subject != r.origin
            || issuer.revision != r.claims.issuer_revision
        {
            return Err(Error::Guest(crate::GuestError::IssuerNotCurrent));
        }
        *deadline = (*deadline).min(
            self.members
                .channel_deadline(&id)
                .ok_or(Error::Guest(crate::GuestError::MemberDeadlineMissing))?,
        );
        *expires = (*expires).min(issuer.expires).min(r.claims.expires);
        Ok(())
    }
}
fn share(total: u64, count: u64, index: usize) -> u64 {
    total / count + u64::from((index as u64) < total % count)
}

/// Unicast only: no unspecified, loopback, link-local, multicast/broadcast or non-ULA address.
fn validate_guest_addresses(ipv4: Ipv4Addr, ipv6: Ipv6Addr) -> Result<()> {
    if ipv4.is_unspecified()
        || ipv4.is_broadcast()
        || ipv4.is_multicast()
        || ipv4.is_loopback()
        || ipv4.is_link_local()
        || ipv6.octets()[0] != 0xfd
        || ipv6.is_unspecified()
        || ipv6.is_loopback()
        || ipv6.is_multicast()
    {
        return Err(Error::Guest(crate::GuestError::Decode(
            crate::DecodeError::InvalidValue {
                field: "ipam address",
                reason: "outside the managed address space",
            },
        )));
    }
    Ok(())
}

/// Holds only Guest-scoped crypto. Constructors do not prove possession.
pub struct GuestHandshake {
    peer: NodeId,
    inner: Handshake,
    trust: Trust,
    binding: Binding,
}
impl GuestHandshake {
    pub fn new(
        local: &Identity,
        ctx: &VerifiedGuestContext,
        is_initiator: bool,
        path: PathId,
        wall: u64,
        now_ms: u64,
    ) -> Result<Self> {
        Self::build(local, ctx, is_initiator, path, wall, now_ms, false)
    }
    pub fn new_neighbor(
        local: &Identity,
        ctx: &VerifiedGuestContext,
        is_initiator: bool,
        path: PathId,
        wall: u64,
        now_ms: u64,
    ) -> Result<Self> {
        Self::build(local, ctx, is_initiator, path, wall, now_ms, true)
    }
    fn build(
        local: &Identity,
        ctx: &VerifiedGuestContext,
        initiator: bool,
        path: PathId,
        wall: u64,
        now_ms: u64,
        neighbor: bool,
    ) -> Result<Self> {
        ctx.check(ctx.binding, wall, now_ms)?;
        let peer = if local.public() == ctx.binding.guest_public {
            ctx.binding.member
        } else if local.public() == ctx.member_public {
            node_id(&ctx.binding.guest_public)
        } else {
            return Err(Error::Guest(crate::GuestError::LocalIdentityMismatch));
        };
        let trust = ctx.projection();
        let inner = if neighbor {
            Handshake::new_neighbor(local, &trust, peer, initiator, path, wall)?
        } else {
            Handshake::new(local, &trust, peer, initiator, path, wall)?
        };
        Ok(Self {
            peer,
            inner,
            trust,
            binding: ctx.binding,
        })
    }
    pub fn write(&mut self, ctx: &VerifiedGuestContext, wall: u64, now_ms: u64) -> Result<Vec<u8>> {
        ctx.check(self.binding, wall, now_ms)?;
        self.inner.write()
    }
    pub fn read(
        &mut self,
        message: &[u8],
        ctx: &VerifiedGuestContext,
        wall: u64,
        now_ms: u64,
    ) -> Result<()> {
        ctx.check(self.binding, wall, now_ms)?;
        self.inner.read(message, &self.trust, wall)
    }
    pub fn finish(
        self,
        ctx: &VerifiedGuestContext,
        wall: u64,
        now_ms: u64,
    ) -> Result<GuestSession> {
        ctx.check(self.binding, wall, now_ms)?;
        Ok(GuestSession {
            inner: self.inner.finish(now_ms / 1000)?,
            binding: self.binding,
        })
    }
    pub fn finish_neighbor(
        self,
        ctx: &VerifiedGuestContext,
        wall: u64,
        now_ms: u64,
    ) -> Result<GuestNeighborSession> {
        ctx.check(self.binding, wall, now_ms)?;
        Ok(GuestNeighborSession {
            peer: self.peer,
            inner: self.inner.finish_neighbor()?,
            binding: self.binding,
        })
    }
}

/// Whole type-1 IP DATA only. Durable byte charging is deliberately not session state.
pub struct GuestSession {
    inner: Session,
    binding: Binding,
}
impl GuestSession {
    pub fn epoch(&self) -> EpochId {
        self.inner.epoch
    }
    pub fn hash(&self) -> [u8; 32] {
        self.inner.hash
    }

    pub fn encrypt(
        &self,
        packet: &[u8],
        label: u16,
        ctx: &VerifiedGuestContext,
        wall: u64,
        now_ms: u64,
    ) -> Result<Vec<u8>> {
        ctx.check(self.binding, wall, now_ms)?;
        session::validate_ip(packet)?;
        if packet.len() > GUEST_INNER_MAX {
            return Err(Error::Guest(crate::GuestError::Decode(
                crate::DecodeError::OutOfRange {
                    field: "frame length",
                    actual: 0,
                },
            )));
        }
        self.inner.encrypt(packet, label, 1, now_ms / 1000)
    }
    pub fn decrypt(
        &mut self,
        frame: &[u8],
        ctx: &VerifiedGuestContext,
        wall: u64,
        now_ms: u64,
    ) -> Result<Vec<u8>> {
        ctx.check(self.binding, wall, now_ms)?;
        check_frame(frame)?;
        self.inner.decrypt(frame)
    }
}
fn check_frame(frame: &[u8]) -> Result<()> {
    let header = bee_wire::DataHeader::decode(frame)?;
    if frame[0] != bee_wire::DATA_PREFIX || header.ttl != 1 || frame.len() > GUEST_FRAME_MAX {
        return Err(Error::Guest(crate::GuestError::Decode(
            crate::DecodeError::InvalidValue {
                field: "frame kind",
                reason: "not a leaf frame",
            },
        )));
    }
    Ok(())
}

pub struct GuestNeighborSession {
    peer: NodeId,
    inner: NeighborSession,
    binding: Binding,
}
impl GuestNeighborSession {
    /// Installs only a matching Deliver binding; the immutable hop key never leaves this adapter.
    pub fn authenticate_label(
        &self,
        labels: &mut crate::label::Labels,
        label: u16,
        epoch: EpochId,
        ctx: &VerifiedGuestContext,
        wall: u64,
        now_ms: u64,
    ) -> Result<()> {
        ctx.check(self.binding, wall, now_ms)?;
        let binding = labels.get(label)?;
        if binding.scope != crate::SessionScope::Member(self.binding.network)
            || binding.ingress != self.peer
            || binding.action
                != (crate::label::Action::Deliver {
                    peer: self.peer,
                    epoch,
                })
            || binding.mode
                != (bee_wire::control::IngressMode::HopAuth {
                    epoch: self.epoch(),
                })
        {
            return Err(Error::Guest(crate::GuestError::LabelBinding));
        }
        labels.authenticate(label, self.inner.receive.clone())
    }
    pub fn epoch(&self) -> EpochId {
        self.inner.send.epoch()
    }
    pub fn hash(&self) -> [u8; 32] {
        self.inner.hash
    }
    pub fn tag(
        &self,
        path: PathId,
        generation: u32,
        frame: &[u8],
        ctx: &VerifiedGuestContext,
        wall: u64,
        now_ms: u64,
    ) -> Result<[u8; 16]> {
        ctx.check(self.binding, wall, now_ms)?;
        check_frame(frame)?;
        self.inner.send.tag(path, generation, frame)
    }
    pub fn ingress(
        &self,
        label: u16,
        path: PathId,
        generation: u32,
        ctx: &VerifiedGuestContext,
        wall: u64,
        now_ms: u64,
    ) -> Result<GuestIngress> {
        ctx.check(self.binding, wall, now_ms)?;
        Ok(GuestIngress {
            inner: IngressAuth::new(label, path, generation, self.inner.receive.clone(), 4096)?,
            binding: self.binding,
        })
    }
}

pub struct GuestIngress {
    inner: IngressAuth,
    binding: Binding,
}
impl GuestIngress {
    /// Returns the DATA length without HopTag, retaining the original replay window.
    pub fn verify(
        &mut self,
        wire: &[u8],
        ctx: &VerifiedGuestContext,
        wall: u64,
        now_ms: u64,
    ) -> Result<usize> {
        ctx.check(self.binding, wall, now_ms)?;
        if !(bee_wire::MIN_LEN + bee_wire::HOP_TAG_LEN..=bee_wire::DATA_FRAME_MAX)
            .contains(&wire.len())
        {
            return Err(Error::Guest(crate::GuestError::Decode(
                crate::DecodeError::OutOfRange {
                    field: "frame length",
                    actual: 0,
                },
            )));
        }
        check_frame(&wire[..wire.len() - bee_wire::HOP_TAG_LEN])?;
        self.inner.verify(wire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        membership::{Ticket, TicketClaims},
        service::{
            Kind, RecordClaims,
            grant::{Grant, Revocation},
            policy::{Effect, Event, Key},
        },
    };
    const NET: NetworkId = [0x59; 6];
    const WALL: u64 = 1_700_000_000;
    struct Lab {
        owner: Identity,
        guest: Identity,
        members: Members,
        policy: PolicyState,
        state: GuestState,
        grant: [u8; 32],
        head: Record,
    }
    fn signed(
        owner: &Identity,
        network: NetworkId,
        kind: Kind,
        sequence: u64,
        body: Vec<u8>,
    ) -> Record {
        Record::signed(
            owner,
            RecordClaims {
                kind,
                network,
                issuer_revision: 1,
                sequence,
                issued: WALL,
                not_before: WALL,
                expires: WALL + 60,
            },
            body,
        )
        .unwrap()
    }
    impl Lab {
        fn new(network: NetworkId) -> Self {
            let root = Identity::generate().unwrap();
            let owner = Identity::generate().unwrap();
            let guest = Identity::generate().unwrap();
            let mut members = Members::new(network, vec![root.public()]).unwrap();
            members
                .apply(
                    Ticket::sign(
                        TicketClaims {
                            network,
                            subject: owner.public(),
                            revision: 1,
                            not_before: WALL,
                            expires: WALL + 60,
                            relay: true,
                            data: true,
                            revoked: false,
                        },
                        &root,
                    )
                    .unwrap(),
                    WALL,
                    0,
                )
                .unwrap();
            let mut policy = PolicyState::new(network).unwrap();
            let epoch = signed(
                &owner,
                network,
                Kind::Policy,
                1,
                Event {
                    key: Key::guest_epoch(),
                    effect: Effect::Allow,
                    parents: vec![],
                }
                .encode_body()
                .unwrap(),
            );
            let head = signed(
                &owner,
                network,
                Kind::Policy,
                2,
                Event {
                    key: Key {
                        resource_kind: 1,
                        resource: [2; 16],
                        subject_kind: 2,
                        subject: guest_id(network, &guest.public()),
                        action: 1,
                        direction: 2,
                    },
                    effect: Effect::Allow,
                    parents: vec![],
                }
                .encode_body()
                .unwrap(),
            );
            policy.accept(epoch.clone(), &members, WALL, 0).unwrap();
            policy.accept(head.clone(), &members, WALL, 0).unwrap();
            let grant = Grant {
                guest_public: guest.public(),
                guest_id: guest_id(network, &guest.public()),
                nonce: [3; 16],
                guest_epoch: epoch.id().unwrap(),
                connection_limit: 4,
                rate: 1000,
                byte_budget: 10000,
                capabilities: vec![Capability {
                    resource_kind: 1,
                    resource: [2; 16],
                    member: owner.id(),
                    port: 443,
                    action: 1,
                    direction: 2,
                    policy_head: head.id().unwrap(),
                }],
            };
            let record = signed(
                &owner,
                network,
                Kind::GuestGrant,
                3,
                grant.encode_body(network).unwrap(),
            );
            let grant = record.id().unwrap();
            let mut state = GuestState::new(network).unwrap();
            state.accept(record, &members, WALL, 0).unwrap();
            Self {
                owner,
                guest,
                members,
                policy,
                state,
                grant,
                head,
            }
        }
        fn context(&mut self, now: u64) -> Result<VerifiedGuestContext> {
            GuestVerifier::new(&mut self.state, &self.members, &mut self.policy)
                .authorize(self.grant, 0, None, WALL, now)
        }
        fn exchange(
            &self,
            ctx: &VerifiedGuestContext,
            neighbor: bool,
            path: PathId,
        ) -> (GuestHandshake, GuestHandshake) {
            let make = if neighbor {
                GuestHandshake::new_neighbor
            } else {
                GuestHandshake::new
            };
            let mut i = make(&self.guest, ctx, true, path, WALL, 0).unwrap();
            let mut r = make(&self.owner, ctx, false, path, WALL, 0).unwrap();
            r.read(&i.write(ctx, WALL, 0).unwrap(), ctx, WALL, 0)
                .unwrap();
            i.read(&r.write(ctx, WALL, 0).unwrap(), ctx, WALL, 0)
                .unwrap();
            r.read(&i.write(ctx, WALL, 0).unwrap(), ctx, WALL, 0)
                .unwrap();
            (i, r)
        }
    }
    fn packet() -> Vec<u8> {
        let mut packet = vec![0; 20];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&20u16.to_be_bytes());
        packet
    }
    #[test]
    fn real_noise_both_modes_tamper_and_replay() {
        let mut lab = Lab::new(NET);
        let ctx = lab.context(0).unwrap();
        assert_eq!(ctx.guest_id(), guest_id(NET, &lab.guest.public()));
        assert_eq!(ctx.member_id(), lab.owner.id());
        assert_eq!(
            (ctx.connection_share(), ctx.rate_share(), ctx.byte_share()),
            (4, 1000, 10000)
        );
        let (i, r) = lab.exchange(&ctx, false, [1; 16]);
        let sender = i.finish(&ctx, WALL, 0).unwrap();
        let mut receiver = r.finish(&ctx, WALL, 0).unwrap();
        assert_eq!(sender.epoch(), receiver.epoch());
        let (i, r) = lab.exchange(&ctx, true, [2; 16]);
        let ni = i.finish_neighbor(&ctx, WALL, 0).unwrap();
        let nr = r.finish_neighbor(&ctx, WALL, 0).unwrap();
        assert_eq!(ni.epoch(), nr.epoch());
        assert_eq!(ni.hash(), nr.hash());
        let mut labels = crate::label::Labels::default();
        let label = labels
            .allocate(crate::label::Binding::pending(
                NET,
                [3; 16],
                1,
                node_id(&lab.guest.public()),
                crate::label::Action::Deliver {
                    peer: node_id(&lab.guest.public()),
                    epoch: receiver.epoch(),
                },
                bee_wire::control::IngressMode::HopAuth { epoch: nr.epoch() },
                10,
            ))
            .unwrap();
        nr.authenticate_label(&mut labels, label, receiver.epoch(), &ctx, WALL, 0)
            .unwrap();
        labels.activate(label, [3; 16], 1, 0).unwrap();
        let mut ingress = nr.ingress(9, [3; 16], 1, &ctx, WALL, 0).unwrap();
        let frame = sender.encrypt(&packet(), 9, &ctx, WALL, 0).unwrap();
        let mut bad = frame.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(receiver.decrypt(&bad, &ctx, WALL, 0).is_err());
        let mut wire = frame.clone();
        wire.extend(ni.tag([3; 16], 1, &frame, &ctx, WALL, 0).unwrap());
        let mut bad = wire.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(ingress.verify(&bad, &ctx, WALL, 0).is_err());
        assert_eq!(ingress.verify(&wire, &ctx, WALL, 0).unwrap(), frame.len());
        assert!(ingress.verify(&wire, &ctx, WALL, 0).is_err());
        assert_eq!(receiver.decrypt(&frame, &ctx, WALL, 0).unwrap(), packet());
        assert!(receiver.decrypt(&frame, &ctx, WALL, 0).is_err());
        assert!(sender.encrypt(&[], 9, &ctx, WALL, 0).is_err());
        let mut big = vec![0; GUEST_INNER_MAX + 1];
        big[0] = 0x45;
        big[2..4].copy_from_slice(&(GUEST_INNER_MAX as u16 + 1).to_be_bytes());
        assert!(sender.encrypt(&big, 9, &ctx, WALL, 0).is_err());
        let mut max = vec![0; GUEST_INNER_MAX];
        max[0] = 0x45;
        max[2..4].copy_from_slice(&(GUEST_INNER_MAX as u16).to_be_bytes());
        let max_frame = sender.encrypt(&max, 9, &ctx, WALL, 0).unwrap();
        assert_eq!(max_frame.len(), GUEST_FRAME_MAX);
        let mut over = max_frame.clone();
        over.push(0);
        assert!(receiver.decrypt(&over, &ctx, WALL, 0).is_err());
        let mut max_wire = max_frame.clone();
        max_wire.extend(ni.tag([3; 16], 1, &max_frame, &ctx, WALL, 0).unwrap());
        assert_eq!(max_wire.len(), bee_wire::DATA_FRAME_MAX);
        assert_eq!(
            ingress.verify(&max_wire, &ctx, WALL, 0).unwrap(),
            max_frame.len()
        );
        let mut over = max_wire.clone();
        over.push(0);
        assert!(ingress.verify(&over, &ctx, WALL, 0).is_err());
        assert_eq!(receiver.decrypt(&max_frame, &ctx, WALL, 0).unwrap(), max);
        assert!(sender.encrypt(&packet(), 9, &ctx, WALL, 500).is_err());
        assert!(matches!(
            ctx.check(ctx.binding, WALL, 500),
            Err(Error::Guest(crate::GuestError::ContextStale))
        ));
        let fresh = lab.context(500).unwrap();
        assert!(sender.encrypt(&packet(), 9, &fresh, WALL, 500).is_ok());
    }
    #[test]
    fn metadata_is_not_pop_wrong_identity_path_and_mode_fail() {
        let mut lab = Lab::new(NET);
        let ctx = lab.context(0).unwrap();
        let stranger = Identity::generate().unwrap();
        assert!(GuestHandshake::new(&stranger, &ctx, true, [1; 16], WALL, 0).is_err());
        assert!(
            GuestHandshake::new(&lab.guest, &ctx, true, [1; 16], WALL, 0)
                .unwrap()
                .finish(&ctx, WALL, 0)
                .is_err()
        );
        assert!(
            GuestHandshake::new_neighbor(&lab.guest, &ctx, true, [1; 16], WALL, 0)
                .unwrap()
                .finish_neighbor(&ctx, WALL, 0)
                .is_err()
        );
        let (i, _) = lab.exchange(&ctx, false, [4; 16]);
        assert!(i.finish_neighbor(&ctx, WALL, 0).is_err());
        let (i, _) = lab.exchange(&ctx, true, [5; 16]);
        assert!(i.finish(&ctx, WALL, 0).is_err());
        let mut i = GuestHandshake::new(&lab.guest, &ctx, true, [6; 16], WALL, 0).unwrap();
        let mut r = GuestHandshake::new(&lab.owner, &ctx, false, [7; 16], WALL, 0).unwrap();
        let first = i.write(&ctx, WALL, 0).unwrap();
        if r.read(&first, &ctx, WALL, 0).is_ok() {
            assert!(
                i.read(&r.write(&ctx, WALL, 0).unwrap(), &ctx, WALL, 0)
                    .is_err()
            );
        }
        assert!(i.write(&ctx, WALL, 500).is_err());
    }
    #[test]
    fn binding_network_revocation_and_monotonic_expiry() {
        let mut lab = Lab::new(NET);
        let ctx = lab.context(0).unwrap();
        let mut hs = GuestHandshake::new(&lab.guest, &ctx, true, [1; 16], WALL, 0).unwrap();
        let mut other = Lab::new(NET);
        assert!(hs.write(&other.context(0).unwrap(), WALL, 0).is_err());
        let mut foreign = Lab::new([0x60; 6]);
        assert!(hs.write(&foreign.context(0).unwrap(), WALL, 0).is_err());
        assert!(hs.write(&ctx, WALL + 60, 0).is_err());
        let stale = lab.context(1).unwrap();
        assert_eq!(stale.deadline, 60_000);
        assert!(matches!(
            stale.check(stale.binding, WALL, 501),
            Err(Error::Guest(crate::GuestError::ContextStale))
        ));
        assert!(matches!(
            stale.check(stale.binding, WALL + 60, 501),
            Err(Error::Guest(crate::GuestError::ContextExpired))
        ));
        let bounded = lab.context(59_900).unwrap();
        assert_eq!(bounded.deadline, 60_000);
        // Actual authorization expiry outranks the freshness window.
        assert!(matches!(
            bounded.check(bounded.binding, WALL, 60_000),
            Err(Error::Guest(crate::GuestError::ContextExpired))
        ));
        assert!(lab.context(60_000).is_err());
        let mut lab = Lab::new(NET);
        let revoke = signed(
            &lab.owner,
            NET,
            Kind::Revocation,
            4,
            Revocation {
                target_kind: 1,
                target: lab.grant,
            }
            .encode_body()
            .unwrap(),
        );
        lab.state.accept(revoke, &lab.members, WALL, 0).unwrap();
        assert!(lab.context(0).is_err());
        let mut lab = Lab::new(NET);
        let event = Event {
            key: Event::decode_body(&lab.head.body).unwrap().key,
            effect: Effect::Revoke,
            parents: vec![lab.head.id().unwrap()],
        };
        lab.policy
            .accept(
                signed(
                    &lab.owner,
                    NET,
                    Kind::Policy,
                    4,
                    event.encode_body().unwrap(),
                ),
                &lab.members,
                WALL,
                0,
            )
            .unwrap();
        assert!(lab.context(0).is_err());
    }
    #[test]
    fn deterministic_shares_never_raise_zero_or_exceed_total() {
        for count in 1..=4 {
            for total in 0..20 {
                let parts: Vec<_> = (0..count)
                    .map(|i| share(total, count, i as usize))
                    .collect();
                assert_eq!(parts.iter().sum::<u64>(), total);
                assert!(parts.windows(2).all(|p| p[0] >= p[1] && p[0] - p[1] <= 1));
            }
        }
        assert_eq!(share(1, 4, 3), 0);
    }
}
