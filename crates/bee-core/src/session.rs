//! Noise authentication and per-Epoch end-to-end DATA state.
use crate::RpcFailure;
use crate::control::FUTURE_ISSUE_SKEW_SECS;
use crate::fragment::AuthenticatedFragment;
use crate::identity::{Identity, NOISE, Trust};
use crate::peering::transit::{TransitGrant, TransitQuery, TransitWithdrawal};
use crate::replay::Replay;
use crate::{
    DecodeError, EpochId, Error, NetworkId, NodeId, PathId, Result, SessionError, SessionScope,
    hop::{self, HopKey},
    membership::Ticket,
    peering::{
        GrantExpectation, GrantPurpose, MemberGrant, PeerContextId, PeerLinkId, PeeringTrust,
        SessionInstance, VerifiedGateway, VerifiedPeeringControl,
    },
    random,
};
use bee_wire::bench::BenchMessage;
use bee_wire::{DataHeader, HEADER_LEN};
mod data_key;
use data_key::DataKey;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use zeroize::Zeroizing;

#[cfg(target_os = "linux")]
pub mod dco;

pub const REKEY_PACKETS: u64 = 1 << 32;
pub const REKEY_SECS: u64 = 3600;
pub const WINDOW: u64 = 4096;

pub use bee_wire::control::SessionMode as Mode;

pub fn prologue(
    network: NetworkId,
    initiator: NodeId,
    responder: NodeId,
    handshake: PathId,
    mode: Mode,
) -> Vec<u8> {
    scoped_prologue(
        SessionScope::Member(network),
        initiator,
        responder,
        handshake,
        mode,
    )
}

pub fn scoped_prologue(
    scope: SessionScope,
    initiator: NodeId,
    responder: NodeId,
    handshake: PathId,
    mode: Mode,
) -> Vec<u8> {
    let mut out = b"mesh-noise-v1\0".to_vec();
    out.extend(scope.bytes());
    out.extend(initiator);
    out.extend(responder);
    out.extend(handshake);
    out.extend([1, 1, mode as u8]);
    out
}
pub fn epoch_context(hash: &[u8]) -> EpochId {
    let mut h = blake3::Hasher::new();
    h.update(b"mesh-epoch-ctx-v1\0");
    h.update(hash);
    h.finalize().as_bytes()[..16]
        .try_into()
        .expect("fixed size")
}

#[derive(Clone, Copy)]
struct DataAad {
    // 作用域在握手完成时固定。逐帧任务只需认证编码，不重复散列完整的跨网身份。
    scope_bytes: [u8; 32],
    initiator: NodeId,
    responder: NodeId,
    send_direction: u8,
    epoch: EpochId,
}

impl DataAad {
    fn encode(&self, prefix: u8, direction: u8) -> [u8; bee_dataplane::AAD_LEN] {
        bee_dataplane::data_aad(
            prefix,
            &self.scope_bytes,
            &self.initiator,
            &self.responder,
            direction,
            &self.epoch,
        )
    }
}

pub struct Handshake {
    noise: snow::HandshakeState,
    certificate: Vec<u8>,
    scope: SessionScope,
    initiator: NodeId,
    responder: NodeId,
    peer_verified_until: Option<u64>,
    peer_certificate_not_before: Option<u64>,
    certificate_not_before: u64,
    certificate_expires: u64,
    dynamic_boot: bool,
    local_boot: Option<[u8; 16]>,
    peer_boot: Option<[u8; 16]>,
    mode: Mode,
    contribution: Option<Zeroizing<[u8; 32]>>,
    peer_contribution: Option<Zeroizing<[u8; 32]>>,
}
impl Handshake {
    pub fn new(
        local: &Identity,
        trust: &Trust,
        peer: NodeId,
        is_initiator: bool,
        handshake: PathId,
        now: u64,
    ) -> Result<Self> {
        Self::build(
            local,
            trust,
            peer,
            is_initiator,
            handshake,
            Mode::EndToEnd,
            now,
        )
    }

    pub fn new_neighbor(
        local: &Identity,
        trust: &Trust,
        peer: NodeId,
        is_initiator: bool,
        handshake: PathId,
        now: u64,
    ) -> Result<Self> {
        Self::build(
            local,
            trust,
            peer,
            is_initiator,
            handshake,
            Mode::NeighborAuth,
            now,
        )
    }

    fn build(
        local: &Identity,
        trust: &Trust,
        peer: NodeId,
        is_initiator: bool,
        handshake: PathId,
        mode: Mode,
        now: u64,
    ) -> Result<Self> {
        let remote = trust.member(&peer)?;
        let own = trust.member(&local.id())?;
        if local.id() == peer || handshake == [0; 16] {
            return Err(DecodeError::InvalidValue {
                field: "handshake context",
                reason: "handshake ID must be nonzero and peers must differ",
            }
            .into());
        }
        if mode == Mode::EndToEnd && (!remote.data || !own.data) {
            return Err(Error::Rpc(RpcFailure::DataDenied));
        }
        Self::build_scoped(
            local,
            (SessionScope::Member(trust.network), trust.network),
            (peer, is_initiator),
            handshake,
            mode,
            now,
        )
    }

    fn build_scoped(
        local: &Identity,
        (scope, certificate_network): (SessionScope, NetworkId),
        (peer, is_initiator): (NodeId, bool),
        handshake: PathId,
        mode: Mode,
        now: u64,
    ) -> Result<Self> {
        if handshake == [0; 16] {
            return Err(DecodeError::InvalidValue {
                field: "handshake context",
                reason: "handshake ID must be nonzero and peers must differ",
            }
            .into());
        }
        let (i, r) = if is_initiator {
            (local.id(), peer)
        } else {
            (peer, local.id())
        };
        let context = scoped_prologue(scope, i, r, handshake, mode);
        Self::build_with_prologue(
            local,
            (scope, certificate_network),
            (peer, is_initiator),
            mode,
            now,
            &context,
        )
    }

    pub(crate) fn build_with_prologue(
        local: &Identity,
        (scope, certificate_network): (SessionScope, NetworkId),
        (peer, is_initiator): (NodeId, bool),
        mode: Mode,
        now: u64,
        context: &[u8],
    ) -> Result<Self> {
        let (i, r) = if is_initiator {
            (local.id(), peer)
        } else {
            (peer, local.id())
        };
        let builder = snow::Builder::new(NOISE.parse()?)
            .local_private_key(local.private())?
            .prologue(context)?;
        let noise = if is_initiator {
            builder.build_initiator()?
        } else {
            builder.build_responder()?
        };
        let certificate = local.certificate(
            certificate_network,
            now.saturating_sub(FUTURE_ISSUE_SKEW_SECS),
            now.saturating_add(7200),
        );
        let certificate_not_before = u64::from_be_bytes(
            certificate[70..78]
                .try_into()
                .expect("fixed certificate length"),
        );
        let certificate_expires = u64::from_be_bytes(
            certificate[78..86]
                .try_into()
                .expect("fixed certificate length"),
        );
        Ok(Self {
            noise,
            certificate,
            scope,
            initiator: i,
            responder: r,
            peer_verified_until: None,
            peer_certificate_not_before: None,
            certificate_not_before,
            certificate_expires,
            dynamic_boot: false,
            local_boot: None,
            peer_boot: None,
            mode,
            contribution: if mode != Mode::EndToEnd {
                Some(Zeroizing::new(random()?))
            } else {
                None
            },
            peer_contribution: None,
        })
    }
    pub fn write(&mut self) -> Result<Vec<u8>> {
        let first = self.noise.is_initiator() && self.noise.get_remote_static().is_none();
        let mut payload = Zeroizing::new(Vec::new());
        if !first {
            payload.extend([if self.dynamic_boot { 2 } else { 1 }, self.mode as u8]);
            payload.extend((self.certificate.len() as u16).to_be_bytes());
            payload.extend(&self.certificate);
            match &self.contribution {
                Some(value) => {
                    payload.push(32);
                    payload.extend(&value[..]);
                }
                None => payload.push(0),
            }
            if self.dynamic_boot {
                payload.push(u8::from(self.local_boot.is_some()));
                payload.extend(self.local_boot.unwrap_or([0; 16]));
            }
        }
        let mut out = vec![0; 512];
        let n = self.noise.write_message(&payload, &mut out)?;
        out.truncate(n);
        Ok(out)
    }

    pub fn read(&mut self, message: &[u8], trust: &Trust, now: u64) -> Result<()> {
        if self.scope != SessionScope::Member(trust.network) {
            return Err(Error::Invalid("BAD_SIGNAL"));
        }
        let mode = self.mode;
        self.read_payload(message, |certificate, expected, remote| {
            trust.verify_certificate(certificate, expected, remote, now)?;
            if mode == Mode::EndToEnd && !trust.member(&expected)?.data {
                return Err(Error::Rpc(RpcFailure::DataDenied));
            }
            Ok(u64::MAX)
        })
    }

    fn read_payload(
        &mut self,
        message: &[u8],
        verify: impl FnOnce(&[u8], NodeId, &[u8]) -> Result<u64>,
    ) -> Result<()> {
        if message.len() > 512 {
            return Err(DecodeError::OutOfRange {
                field: "signal length",
                actual: message.len() as u64,
            }
            .into());
        }
        let mut payload = Zeroizing::new([0; 256]);
        let n = self.noise.read_message(message, &mut payload[..])?;
        if let Some(remote) = self.noise.get_remote_static() {
            let expected = if self.noise.is_initiator() {
                self.responder
            } else {
                self.initiator
            };
            let contribution_len = if self.mode != Mode::EndToEnd { 32 } else { 0 };
            let certificate_len = crate::identity::CERT_LEN;
            let boot_len = if self.dynamic_boot { 17 } else { 0 };
            if n != 5 + certificate_len + contribution_len + boot_len
                || payload[0] != if self.dynamic_boot { 2 } else { 1 }
                || payload[1] != self.mode as u8
                || u16::from_be_bytes([payload[2], payload[3]]) as usize != certificate_len
                || payload[4 + certificate_len] as usize != contribution_len
            {
                return Err(DecodeError::InvalidValue {
                    field: "Noise handshake payload",
                    reason: "length, version, mode, or contribution length does not match the handshake",
                }.into());
            }
            let certificate = &payload[4..4 + certificate_len];
            let verified_until = verify(certificate, expected, remote)?;
            // 时间下界来自已验签的 identity certificate。
            self.peer_certificate_not_before = Some(u64::from_be_bytes(
                certificate[70..78]
                    .try_into()
                    .expect("checked certificate length"),
            ));
            if contribution_len != 0 {
                self.peer_contribution = Some(Zeroizing::new(
                    payload[5 + certificate_len..5 + certificate_len + contribution_len]
                        .try_into()
                        .expect("checked contribution length"),
                ));
            }
            if self.dynamic_boot {
                let offset = 5 + certificate_len + contribution_len;
                let boot: [u8; 16] = payload[offset + 1..n]
                    .try_into()
                    .expect("checked boot length");
                self.peer_boot = match payload[offset] {
                    0 if boot == [0; 16] => None,
                    1 if boot != [0; 16] => Some(boot),
                    _ => {
                        return Err(DecodeError::InvalidValue {
                            field: "peering boot",
                            reason: "presence flag and boot identifier disagree",
                        }
                        .into());
                    }
                };
            }
            self.peer_verified_until = Some(verified_until);
        } else if n != 0 {
            return Err(DecodeError::InvalidValue {
                field: "first handshake payload",
                reason: "must be empty",
            }
            .into());
        }
        Ok(())
    }

    fn authenticated(&self, mode: Mode) -> Result<[u8; 32]> {
        if !self.noise.is_handshake_finished()
            || self.peer_verified_until.is_none()
            || self.mode != mode
        {
            return Err(Error::Invalid("HANDSHAKE_NOT_AUTHENTICATED"));
        }
        let hash = self.noise.get_handshake_hash();
        hash.try_into()
            .map_err(|_| DecodeError::length("handshake hash", 32, hash.len()).into())
    }

    pub fn finish_neighbor(self) -> Result<NeighborSession> {
        let hash = self.authenticated(Mode::NeighborAuth)?;
        self.hop_keys(hash)
    }

    fn hop_keys(&self, hash: [u8; 32]) -> Result<NeighborSession> {
        let own = self
            .contribution
            .as_ref()
            .ok_or(Error::Invalid("HOP_CONTRIBUTION_MISSING"))?;
        let peer = self
            .peer_contribution
            .as_ref()
            .ok_or(Error::Invalid("HOP_CONTRIBUTION_MISSING"))?;
        let initiator = self.noise.is_initiator();
        let (ci, cr) = if initiator { (own, peer) } else { (peer, own) };
        let (forward, reverse) =
            hop::derive_scoped(self.scope, self.initiator, self.responder, &hash, ci, cr)?;
        let (send, receive) = if initiator {
            (forward, reverse)
        } else {
            (reverse, forward)
        };
        #[cfg(target_os = "linux")]
        let (send, receive) = {
            let (mut send, mut receive) = (send, receive);
            send.authorization = Some(self.authorization(true));
            receive.authorization = Some(self.authorization(false));
            (send, receive)
        };
        Ok(NeighborSession {
            hash,
            send: Arc::new(send),
            receive: Arc::new(receive),
            pmtu_max: None,
        })
    }

    pub fn finish(self, now_monotonic: u64) -> Result<Session> {
        let hash = self.authenticated(Mode::EndToEnd)?;
        self.finish_data(hash, now_monotonic)
    }

    fn finish_data(mut self, hash: [u8; 32], now_monotonic: u64) -> Result<Session> {
        let epoch = epoch_context(&hash);
        // Standard Noise Split is required because snow transport doesn't expose custom AAD.
        let (i_key, r_key) = self.noise.dangerously_get_raw_split();
        let i_key = Zeroizing::new(i_key);
        let r_key = Zeroizing::new(r_key);
        let direction = u8::from(!self.noise.is_initiator());
        let (send, recv) = if direction == 0 {
            (i_key, r_key)
        } else {
            (r_key, i_key)
        };
        let multicast_send = multicast_key(&send, &hash)?;
        let multicast_recv = multicast_key(&recv, &hash)?;
        Ok(Session {
            #[cfg(target_os = "linux")]
            authorization: self.authorization(true),
            epoch,
            hash,
            send: Arc::new(DataKey::new(send)?),
            recv: Arc::new(DataKey::new(recv)?),
            scope: self.scope,
            aad: DataAad {
                scope_bytes: self.scope.bytes(),
                initiator: self.initiator,
                responder: self.responder,
                send_direction: direction,
                epoch,
            },
            counter: AtomicU64::new(0),
            replay: Replay::default(),
            multicast_send,
            multicast_recv,
            multicast_counter: AtomicU64::new(0),
            multicast_replay: Replay::default(),
            born: now_monotonic,
            fragmentation: None,
            bench: None,
        })
    }
}

pub struct PeeringHandshake {
    state: Handshake,
    id: PathId,
    remote_ticket: Option<Ticket>,
}

impl PeeringHandshake {
    pub fn new(
        local: &Identity,
        trust: &PeeringTrust,
        is_initiator: bool,
        id: PathId,
        wall: u64,
    ) -> Result<Self> {
        if local.id() != trust.local().1 {
            return Err(Error::Invalid("BAD_PEERING_ROLE"));
        }
        Ok(Self {
            state: Handshake::build_scoped(
                local,
                (SessionScope::Peering(trust.context()), trust.local().0),
                (trust.remote().1, is_initiator),
                id,
                Mode::Peering,
                wall,
            )?,
            id,
            remote_ticket: None,
        })
    }

    pub fn write(&mut self) -> Result<Vec<u8>> {
        self.state.write()
    }

    pub fn read(
        &mut self,
        control: VerifiedPeeringControl,
        trust: &PeeringTrust,
        wall: u64,
    ) -> Result<()> {
        let (payload, ticket) = control.into_parts(trust, wall)?;
        let crate::control::Payload::Signal {
            id, step, noise, ..
        } = payload
        else {
            return Err(Error::Invalid("PEERING_UNEXPECTED_SIGNAL"));
        };
        let expected_step = if self.state.noise.is_initiator() {
            2
        } else if self.remote_ticket.is_none() {
            1
        } else {
            3
        };
        if self.id != id || step != expected_step {
            return Err(Error::Invalid("PEERING_UNEXPECTED_SIGNAL"));
        }
        let (network, expected) = trust.remote();
        if self.state.scope != SessionScope::Peering(trust.context())
            || self
                .remote_ticket
                .as_ref()
                .is_some_and(|known| known != &ticket)
        {
            return Err(Error::Invalid("BAD_PEERING_CONTEXT"));
        }
        trust.eligible(&ticket, wall)?;
        self.state.read_payload(&noise, |cert, peer, remote| {
            if peer != expected {
                return Err(Error::Rpc(RpcFailure::PeeringWrongOrigin));
            }
            crate::identity::verify_certificate(
                cert,
                network,
                remote,
                wall,
                |public, input, sig| {
                    if public != &ticket.claims.subject {
                        return Err(Error::Rpc(RpcFailure::PeeringWrongOrigin));
                    }
                    crate::identity::verify_signature(public, input, sig)
                },
            )
        })?;
        self.remote_ticket = Some(ticket);
        Ok(())
    }

    pub fn finish(self, trust: &mut PeeringTrust, wall: u64, now: u64) -> Result<PeeringSession> {
        let hash = self.state.authenticated(Mode::Peering)?;
        if self.state.scope != SessionScope::Peering(trust.context()) {
            return Err(Error::Invalid("BAD_PEERING_CONTEXT"));
        }
        let hop = self.state.hop_keys(hash)?;
        let gateway = trust.verified(
            self.remote_ticket.expect("authenticated ticket"),
            self.state
                .peer_verified_until
                .expect("authenticated certificate"),
            wall,
            now,
        )?;
        let data = self.state.finish_data(hash, now / 1000)?;
        Ok(PeeringSession { gateway, hop, data })
    }
}

/// 无 IO 的跨网成员握手。调用方负责验证签发资格、撤销状态及传输信令。
/// `read` 失败后应丢弃握手，Noise 状态可能已经推进。
/// 会话建立后，调用方须继续约束凭据有效期并决定何时开放 DATA。
pub struct DynamicPeeringHandshake {
    state: Handshake,
    instance: SessionInstance,
    remote_grant: Option<MemberGrant>,
}

impl DynamicPeeringHandshake {
    pub fn new(
        local: &Identity,
        instance: SessionInstance,
        version: u8,
        grants: &[[u8; 32]],
        is_initiator: bool,
        wall: u64,
        local_boot: Option<[u8; 16]>,
    ) -> Result<Self> {
        instance.encode()?;
        if version != 2 {
            return Err(DecodeError::UnsupportedVersion(version).into());
        }
        if local_boot == Some([0; 16]) {
            return Err(DecodeError::ZeroField {
                field: "peering boot",
            }
            .into());
        }
        let link = instance.link;
        if local.id() != link.local_node {
            return Err(Error::Invalid("BAD_PEERING_ROLE"));
        }
        PeerContextId::derive(
            (link.local_network, link.local_node),
            (link.remote_network, link.remote_node),
        )?;
        let prologue = instance.prologue(version, grants);
        let mut state = Handshake::build_with_prologue(
            local,
            (SessionScope::Dynamic(link), link.local_network),
            (link.remote_node, is_initiator),
            Mode::Peering,
            wall,
            &prologue,
        )?;
        state.dynamic_boot = true;
        state.local_boot = local_boot;
        Ok(Self {
            state,
            instance,
            remote_grant: None,
        })
    }

    pub fn write(&mut self) -> Result<Vec<u8>> {
        self.state.write()
    }

    pub fn read(
        &mut self,
        payload: &crate::control::Payload,
        grant: &MemberGrant,
        expectation: &GrantExpectation,
        wall: u64,
    ) -> Result<()> {
        use crate::control::Payload;
        let (instance, noise, encoded_grant) = match payload {
            Payload::PeeringSignal {
                instance,
                step,
                noise,
                grant,
                ..
            } => {
                // Signal 0 和 1 分别承载 Noise 第 1、2 条消息。
                let expected = u8::from(self.state.noise.is_initiator());
                if *step != expected || self.remote_grant.is_some() {
                    return Err(Error::Invalid("PEERING_UNEXPECTED_SIGNAL"));
                }
                (instance, noise, grant)
            }
            Payload::PeeringAdmit {
                instance,
                noise,
                grant,
            } => {
                if self.state.noise.is_initiator() || self.remote_grant.is_none() {
                    return Err(Error::Invalid("PEERING_UNEXPECTED_SIGNAL"));
                }
                (instance, noise, grant)
            }
            _ => return Err(Error::Invalid("PEERING_UNEXPECTED_SIGNAL")),
        };
        let remote = SessionInstance::decode(instance.as_ref())?;
        let link = self.instance.link;
        if remote.handshake_id != self.instance.handshake_id
            || remote.epoch != self.instance.epoch
            || remote.link.pair != link.pair
            || remote.link.local_network != link.remote_network
            || remote.link.remote_network != link.local_network
            || remote.link.local_root != link.remote_root
            || remote.link.remote_root != link.local_root
            || remote.link.local_node != link.remote_node
            || remote.link.remote_node != link.local_node
            || remote.link.local_role != link.remote_role
            || remote.link.remote_role != link.local_role
        {
            return Err(Error::Invalid("BAD_PEERING_CONTEXT"));
        }
        if grant.publisher != link.remote_network
            || grant.recipient != link.local_network
            || self.remote_grant.as_ref().is_some_and(|old| old != grant)
            || grant.encode()? != *encoded_grant
        {
            return Err(Error::Invalid("BAD_PEERING_CONTEXT"));
        }
        crate::peering::verify_for_network(grant, expectation, wall)?;
        // purpose 表示业务流向；应与 Noise 发起方向一致。
        let initiator = matches!(grant.purpose, GrantPurpose::RecipientToPublisher);
        if initiator != self.state.noise.is_initiator() {
            return Err(Error::Invalid("BAD_PEERING_ROLE"));
        }
        self.state.read_payload(noise, |cert, peer, remote| {
            if peer != link.remote_node {
                return Err(Error::Rpc(RpcFailure::PeeringWrongOrigin));
            }
            crate::identity::verify_certificate(
                cert,
                link.remote_network,
                remote,
                wall,
                |public, input, sig| {
                    if public != &grant.subject || crate::identity::node_id(public) != peer {
                        return Err(Error::Rpc(RpcFailure::PeeringWrongOrigin));
                    }
                    crate::identity::verify_signature(public, input, sig)
                },
            )
        })?;
        self.remote_grant = Some(grant.clone());
        Ok(())
    }

    pub fn finish(self, wall: u64, now: u64) -> Result<DynamicPeeringSession> {
        let hash = self.state.authenticated(Mode::Peering)?;
        let grant = self
            .remote_grant
            .ok_or(Error::Invalid("PEERING_GRANT_REQUIRED"))?;
        let certificate_expires = self
            .state
            .peer_verified_until
            .ok_or(Error::Invalid("HANDSHAKE_NOT_AUTHENTICATED"))?
            .min(self.state.certificate_expires);
        let certificate_not_before = self.state.certificate_not_before.max(
            self.state
                .peer_certificate_not_before
                .ok_or(Error::Invalid("HANDSHAKE_NOT_AUTHENTICATED"))?,
        );
        if !(grant.not_before..grant.expires).contains(&wall)
            || !(certificate_not_before..certificate_expires).contains(&wall)
        {
            return Err(Error::Rpc(RpcFailure::PeeringGrantExpired));
        }
        let local_boot = self.state.local_boot;
        let peer_boot = self.state.peer_boot;
        let hop = self.state.hop_keys(hash)?;
        let data = self.state.finish_data(hash, now / 1000)?;
        Ok(DynamicPeeringSession {
            link: self.instance.link,
            hop,
            data,
            grant,
            local_boot,
            peer_boot,
            certificate_not_before,
            certificate_expires,
            proof: hash,
        })
    }
}

/// 握手完成后何时开放 DATA 由调用方决定。
pub struct DynamicPeeringSession {
    pub link: PeerLinkId,
    pub hop: NeighborSession,
    pub data: Session,
    /// 握手中验证过的对端成员凭据。
    pub grant: MemberGrant,
    /// 双方在 Noise 认证明文中声明的进程启动标识。
    local_boot: Option<[u8; 16]>,
    peer_boot: Option<[u8; 16]>,
    /// 双方握手证书的共同有效窗口，Unix 秒。
    certificate_not_before: u64,
    certificate_expires: u64,
    proof: [u8; 32],
}

impl DynamicPeeringSession {
    pub fn local_boot(&self) -> Option<[u8; 16]> {
        self.local_boot
    }

    pub fn peer_boot(&self) -> Option<[u8; 16]> {
        self.peer_boot
    }

    pub fn certificate_not_before(&self) -> u64 {
        self.certificate_not_before
    }

    pub fn certificate_expires(&self) -> u64 {
        self.certificate_expires
    }

    pub fn proof(&self) -> [u8; 32] {
        self.proof
    }
}

pub struct PeeringSession {
    pub gateway: VerifiedGateway,
    pub hop: NeighborSession,
    pub data: Session,
}

/// Neighbor keys are deliberately not an end-to-end DATA Session.
pub struct NeighborSession {
    pub hash: [u8; 32],
    pub send: Arc<HopKey>,
    pub receive: Arc<HopKey>,
    /// 邻居通过当前 epoch 的签名 READY 声明的探测上限。
    pub pmtu_max: Option<u16>,
}

pub struct Session {
    #[cfg(target_os = "linux")]
    authorization: dco::Authorization,
    pub epoch: EpochId,
    pub hash: [u8; 32],
    send: Arc<DataKey>,
    recv: Arc<DataKey>,
    scope: SessionScope,
    aad: DataAad,
    counter: AtomicU64,
    replay: Replay,
    multicast_send: DataKey,
    multicast_recv: DataKey,
    multicast_counter: AtomicU64,
    multicast_replay: Replay,
    born: u64,
    fragmentation: Option<bool>,
    bench: Option<bool>,
}
/// 分片与计数预留由发送者按序完成。工作项独占计数范围，只能消费一次。
pub struct SealPacket {
    plan: SealPlan,
    first: u64,
    label: u16,
    ttl: u8,
    hop_auth: bool,
    send: Arc<DataKey>,
    aad: DataAad,
}

enum SealPlan {
    Whole(Vec<u8>),
    Fragments(Vec<(u8, Vec<u8>)>),
}

impl SealPacket {
    pub fn seal(self) -> Result<Vec<Vec<u8>>> {
        match self.plan {
            SealPlan::Whole(mut frame) => {
                let header = DataHeader {
                    ttl: self.ttl,
                    label: self.label,
                    counter: self.first,
                };
                frame[..HEADER_LEN]
                    .copy_from_slice(&header.encode_with_prefix(bee_wire::DATA_PREFIX)?);
                self.aad.seal_buffer(
                    &self.send,
                    &mut frame,
                    bee_wire::DATA_PREFIX,
                    header.counter,
                )?;
                Ok(vec![frame])
            }
            SealPlan::Fragments(plan) => plan
                .into_iter()
                .enumerate()
                .map(|(i, (prefix, mut payload))| {
                    if prefix == bee_wire::fragment::DATA_PREFIX {
                        payload[..8].copy_from_slice(&self.first.to_be_bytes());
                    }
                    let header = DataHeader {
                        ttl: self.ttl,
                        label: self.label,
                        counter: self.first + i as u64,
                    };
                    self.aad
                        .seal(&self.send, &payload, prefix, header, self.hop_auth)
                })
                .collect(),
        }
    }
}

impl DataAad {
    fn seal(
        &self,
        key: &DataKey,
        payload: &[u8],
        prefix: u8,
        header: DataHeader,
        hop_auth: bool,
    ) -> Result<Vec<u8>> {
        let encoded = header.encode_with_prefix(prefix)?;
        let len = encoded.len() + payload.len() + bee_wire::TAG_LEN;
        if len > u16::MAX as usize {
            return Err(Error::Transport(crate::TransportError::MtuTooSmall));
        }
        let mut out = Vec::with_capacity(len + if hop_auth { bee_wire::HOP_TAG_LEN } else { 0 });
        out.extend_from_slice(&encoded);
        out.extend_from_slice(payload);
        self.seal_buffer(key, &mut out, prefix, header.counter)?;
        Ok(out)
    }

    fn seal_buffer(
        &self,
        key: &DataKey,
        out: &mut Vec<u8>,
        prefix: u8,
        counter: u64,
    ) -> Result<()> {
        let tag = key.seal(
            counter,
            &self.encode(prefix, self.send_direction),
            &mut out[HEADER_LEN..],
        )?;
        out.extend_from_slice(&tag);
        Ok(())
    }
}

/// 计算线程只持有本帧密文和不可变密钥，不接触 Session 与 Label 的重放状态。
pub struct OpenFrame {
    wire: Vec<u8>,
    path: PathId,
    generation: u32,
    hop: Arc<HopKey>,
    recv: Arc<DataKey>,
    aad: [u8; bee_dataplane::AAD_LEN],
    counter: u64,
}

/// 明文只能经原 Session 校验重放窗口后取出。Hop 成功与 AEAD 成功分别提交。
pub struct CheckedFrame {
    frame: OpenFrame,
    opened: Result<Result<Vec<u8>>>,
}

impl OpenFrame {
    pub fn check(self) -> CheckedFrame {
        let (data, tag) = self.wire.split_at(self.wire.len() - bee_wire::HOP_TAG_LEN);
        let opened = self
            .hop
            .verify(self.path, self.generation, data, tag)
            .map(|()| self.recv.open(self.counter, &self.aad, &data[HEADER_LEN..]));
        CheckedFrame {
            frame: self,
            opened,
        }
    }
}

impl CheckedFrame {
    pub(crate) fn hop_result(
        &self,
        key: &Arc<HopKey>,
        path: PathId,
        generation: u32,
        wire: &[u8],
    ) -> Option<Result<()>> {
        let frame = &self.frame;
        if !Arc::ptr_eq(&frame.hop, key)
            || frame.path != path
            || frame.generation != generation
            || frame.wire != wire
        {
            return None;
        }
        match &self.opened {
            Ok(_) => Some(Ok(())),
            Err(Error::Invalid(code)) => Some(Err(Error::Invalid(code))),
            Err(Error::Decode(error)) => Some(Err(Error::Decode(error.clone()))),
            Err(_) => None,
        }
    }
}

/// Only the Session can produce a fragment authenticated under its E2E key.
/// `decrypt_data` keeps this shape so existing callers compile unchanged.
pub enum Decrypted {
    Packet(Vec<u8>),
    Fragment(AuthenticatedFragment),
}

/// 认证后的端到端载荷。测速消息和过境许可不交给 IP 转发层。
pub enum E2ePayload {
    Packet(Vec<u8>),
    Fragment(AuthenticatedFragment),
    Bench(BenchMessage),
    Transit(Box<TransitGrant>),
    TransitWithdrawal(TransitWithdrawal),
    TransitQuery(TransitQuery),
    /// 跨网中继携带的成员帧；对中继节点不透明，只在目标成员端点处理。
    RelayFrame(Vec<u8>),
}

fn multicast_key(raw: &[u8; 32], hash: &[u8; 32]) -> Result<DataKey> {
    let hkdf = hkdf::Hkdf::<sha2::Sha256>::new(Some(hash), raw);
    let mut key = Zeroizing::new([0; 32]);
    hkdf.expand(b"mesh-multicast-key-wrap-v1\0", &mut key[..])
        .map_err(|_| Error::Multicast(crate::MulticastError::KeySetup))?;
    DataKey::new(key)
}

impl Session {
    fn multicast_key_aad(
        &self,
        context: &crate::multicast::protection::Context,
        epoch: u32,
        recipient_boot: [u8; 16],
        sending: bool,
    ) -> Result<Vec<u8>> {
        let direction = if sending {
            self.aad.send_direction
        } else {
            1 - self.aad.send_direction
        };
        let (sender, recipient) = if direction == 0 {
            (self.aad.initiator, self.aad.responder)
        } else {
            (self.aad.responder, self.aad.initiator)
        };
        if self.scope != SessionScope::Member(context.network)
            || sender != context.publisher
            || context.tree != 0
            || epoch == 0
            || recipient_boot == [0; 16]
        {
            return Err(Error::Multicast(crate::MulticastError::KeyContext));
        }
        let mut aad = b"mesh-multicast-key-message-v1\0".to_vec();
        aad.extend_from_slice(&self.hash);
        aad.extend_from_slice(&sender);
        aad.extend_from_slice(&recipient);
        aad.push(direction);
        aad.extend_from_slice(&recipient_boot);
        aad.extend_from_slice(&epoch.to_be_bytes());
        aad.extend_from_slice(&context.encode()?);
        Ok(aad)
    }

    /// Encrypt a content key for the authenticated E2E peer. This message has
    /// independent keys, counters and replay state from ordinary DATA. The
    /// signed outer CONTROL must bind authorization version and expiry.
    pub fn seal_multicast_key(
        &self,
        key: &crate::multicast::protection::ContentKey,
        context: &crate::multicast::protection::Context,
        epoch: u32,
        recipient_boot: [u8; 16],
        now: u64,
    ) -> Result<Vec<u8>> {
        let aad = self.multicast_key_aad(context, epoch, recipient_boot, true)?;
        if now.saturating_sub(self.born) >= REKEY_SECS {
            return Err(Error::Session(SessionError::RekeyRequired));
        }
        let counter = self
            .multicast_counter
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                n.checked_add(1).filter(|end| *end <= REKEY_PACKETS)
            })
            .map_err(|_| Error::Session(SessionError::RekeyRequired))?;
        let mut encrypted = Zeroizing::new(*key.bytes());
        let tag = self
            .multicast_send
            .seal(counter, &aad, &mut encrypted[..])?;
        let mut out = Vec::with_capacity(56);
        out.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&encrypted[..]);
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// Opens an independently authenticated key message, committing replay
    /// state only after successful authentication.
    pub fn open_multicast_key(
        &mut self,
        bytes: &[u8],
        context: &crate::multicast::protection::Context,
        epoch: u32,
        recipient_boot: [u8; 16],
    ) -> Result<crate::multicast::protection::ContentKey> {
        if bytes.len() != 56 {
            return Err(Error::Multicast(crate::MulticastError::Decode(
                crate::DecodeError::length("multicast key", 56, bytes.len()),
            )));
        }
        let aad = self.multicast_key_aad(context, epoch, recipient_boot, false)?;
        let counter = u64::from_be_bytes(bytes[..8].try_into().expect("fixed counter"));
        if counter >= REKEY_PACKETS || !self.multicast_replay.allows(counter) {
            return Err(Error::Session(SessionError::ReplayOrTooOld));
        }
        let plaintext = Zeroizing::new(self.multicast_recv.open(counter, &aad, &bytes[8..])?);
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&plaintext);
        let key = crate::multicast::protection::ContentKey::from_bytes(key)?;
        if !self.multicast_replay.commit(counter) {
            return Err(Error::Session(SessionError::ReplayOrTooOld));
        }
        Ok(key)
    }

    /// Check both READY capabilities without freezing either one.
    pub fn check_capabilities(&self, fragmentation: bool, bench: bool) -> Result<()> {
        if bench {
            match self.scope {
                SessionScope::Member(_) => {}
                SessionScope::Peering(_) | SessionScope::Dynamic(_) => {
                    // 跨网会话不支持 Bench 能力。
                    return Err(Error::Rpc(RpcFailure::PeeringBenchForbidden));
                }
            }
        }
        if self.fragmentation.is_some_and(|old| old != fragmentation)
            || self.bench.is_some_and(|old| old != bench)
        {
            return Err(Error::Session(SessionError::ImmutableCapability));
        }
        Ok(())
    }

    /// A signed, hash/Epoch-checked E2E READY freezes this capability once.
    pub fn negotiate_fragmentation(&mut self, enabled: bool) -> Result<()> {
        self.check_capabilities(enabled, self.bench.unwrap_or(false))?;
        self.fragmentation = Some(enabled);
        Ok(())
    }

    /// The same READY that freezes fragmentation also freezes Bench support.
    pub fn negotiate_bench(&mut self, enabled: bool) -> Result<()> {
        self.check_capabilities(self.fragmentation.unwrap_or(false), enabled)?;
        self.bench = Some(enabled);
        Ok(())
    }

    pub fn bench_enabled(&self) -> bool {
        self.bench == Some(true)
    }

    /// Read-only scheduling hint; `reserve` remains the authoritative nonce/age boundary.
    pub fn needs_rekey(&self, now: u64) -> bool {
        now.saturating_sub(self.born) >= REKEY_SECS
            || self.counter.load(Ordering::Relaxed) >= REKEY_PACKETS
    }

    fn reserve(&self, count: u64, now: u64) -> Result<u64> {
        if now.saturating_sub(self.born) >= REKEY_SECS {
            return Err(Error::Session(SessionError::RekeyRequired));
        }
        self.counter
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                n.checked_add(count).filter(|end| *end <= REKEY_PACKETS)
            })
            .map_err(|_| Error::Session(SessionError::RekeyRequired))
    }

    fn seal(
        &self,
        payload: &[u8],
        prefix: u8,
        counter: u64,
        label: u16,
        ttl: u8,
        hop_auth: bool,
    ) -> Result<Vec<u8>> {
        self.aad.seal(
            &self.send,
            payload,
            prefix,
            DataHeader {
                ttl,
                label,
                counter,
            },
            hop_auth,
        )
    }

    /// All paths borrow the same Session; there are no per-Path nonce counters.
    pub fn encrypt(&self, packet: &[u8], label: u16, ttl: u8, now: u64) -> Result<Vec<u8>> {
        validate_ip(packet)?;
        self.seal(
            packet,
            bee_wire::DATA_PREFIX,
            self.reserve(1, now)?,
            label,
            ttl,
            false,
        )
    }

    fn whole_packet_fits(packet: &[u8], frame_budget: usize, hop_auth: bool) -> bool {
        let overhead =
            HEADER_LEN + bee_wire::TAG_LEN + if hop_auth { bee_wire::HOP_TAG_LEN } else { 0 };
        (bee_wire::DATA_FRAME_MIN..=bee_wire::DATA_FRAME_MAX).contains(&frame_budget)
            && packet.len() <= frame_budget - overhead
    }

    /// Packetize before reserving one atomic, non-reusable Counter range for the whole IP packet.
    pub fn encrypt_packet(
        &self,
        packet: &[u8],
        label: u16,
        ttl: u8,
        frame_budget: usize,
        hop_auth: bool,
        now: u64,
    ) -> Result<Vec<Vec<u8>>> {
        if Self::whole_packet_fits(packet, frame_budget, hop_auth) {
            validate_ip(packet)?;
            return Ok(vec![self.seal(
                packet,
                bee_wire::DATA_PREFIX,
                self.reserve(1, now)?,
                label,
                ttl,
                hop_auth,
            )?]);
        }
        self.prepare_packet(packet, label, ttl, frame_budget, hop_auth, now)?
            .seal()
    }

    pub fn prepare_packet(
        &self,
        packet: &[u8],
        label: u16,
        ttl: u8,
        frame_budget: usize,
        hop_auth: bool,
        now: u64,
    ) -> Result<SealPacket> {
        let (plan, count) = if Self::whole_packet_fits(packet, frame_budget, hop_auth) {
            validate_ip(packet)?;
            let capacity = HEADER_LEN
                + packet.len()
                + bee_wire::TAG_LEN
                + if hop_auth { bee_wire::HOP_TAG_LEN } else { 0 };
            let mut frame = Vec::with_capacity(capacity);
            frame.resize(HEADER_LEN, 0);
            frame.extend_from_slice(packet);
            (SealPlan::Whole(frame), 1)
        } else {
            let plan = crate::packetizer::packetize(packet, frame_budget, hop_auth, 0)?;
            if plan.len() > 1 && self.fragmentation != Some(true) {
                return Err(Error::Session(SessionError::FragmentationNotNegotiated));
            }
            let count = plan.len() as u64;
            (SealPlan::Fragments(plan), count)
        };
        let first = self.reserve(count, now)?;
        Ok(SealPacket {
            plan,
            first,
            label,
            ttl,
            hop_auth,
            send: Arc::clone(&self.send),
            aad: self.aad,
        })
    }

    /// 动态跨网会话使用自己的 DATA 密钥和计数器传输过境许可，固定为单帧、单跳。
    pub fn encrypt_transit(&self, grant: &TransitGrant, label: u16, now: u64) -> Result<Vec<u8>> {
        self.seal_transit(&grant.encode()?, label, now)
    }

    pub fn encrypt_transit_query(
        &self,
        query: TransitQuery,
        label: u16,
        now: u64,
    ) -> Result<Vec<u8>> {
        self.seal_transit(&query.encode(), label, now)
    }

    pub fn encrypt_transit_withdrawal(
        &self,
        withdrawal: &TransitWithdrawal,
        label: u16,
        now: u64,
    ) -> Result<Vec<u8>> {
        self.seal_transit(&withdrawal.encode(), label, now)
    }

    fn seal_transit(&self, plaintext: &[u8], label: u16, now: u64) -> Result<Vec<u8>> {
        if !matches!(self.scope, SessionScope::Dynamic(_)) {
            return Err(Error::Rpc(RpcFailure::TransitWrongSession));
        }
        self.seal(
            plaintext,
            bee_wire::DATA_PREFIX,
            self.reserve(1, now)?,
            label,
            1,
            true,
        )
    }

    /// 动态跨网会话携带一条密文中继帧；允许按该会话的帧预算分片。
    pub fn encrypt_relay_frame(
        &self,
        frame: &[u8],
        label: u16,
        frame_budget: usize,
        hop_auth: bool,
        now: u64,
    ) -> Result<Vec<Vec<u8>>> {
        if !matches!(self.scope, SessionScope::Dynamic(_)) {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        crate::peering::relay::RelayFrame::decode(frame)?;
        let overhead =
            HEADER_LEN + bee_wire::TAG_LEN + if hop_auth { bee_wire::HOP_TAG_LEN } else { 0 };
        if !(bee_wire::DATA_FRAME_MIN..=bee_wire::DATA_FRAME_MAX).contains(&frame_budget) {
            return Err(DecodeError::OutOfRange {
                field: "relay frame budget",
                actual: frame_budget as u64,
            }
            .into());
        }
        if frame.len() + overhead <= frame_budget {
            return Ok(vec![self.seal(
                frame,
                bee_wire::DATA_PREFIX,
                self.reserve(1, now)?,
                label,
                1,
                hop_auth,
            )?]);
        }
        if frame.len() > bee_wire::fragment::MAX_PACKET_LEN {
            return Err(DecodeError::OutOfRange {
                field: "relay frame length",
                actual: frame.len() as u64,
            }
            .into());
        }
        if self.fragmentation != Some(true) {
            return Err(Error::Session(SessionError::FragmentationNotNegotiated));
        }
        let chunk_max = frame_budget
            .checked_sub(overhead + bee_wire::fragment::HEADER_LEN)
            .ok_or(DecodeError::OutOfRange {
                field: "relay fragment budget",
                actual: frame_budget as u64,
            })?;
        if chunk_max == 0 {
            return Err(DecodeError::OutOfRange {
                field: "relay fragment budget",
                actual: frame_budget as u64,
            }
            .into());
        }
        let count = frame.len().div_ceil(chunk_max);
        if count > bee_wire::fragment::MAX_FRAGMENTS {
            return Err(DecodeError::OutOfRange {
                field: "relay fragment count",
                actual: count as u64,
            }
            .into());
        }
        let first = self.reserve(count as u64, now)?;
        let total = u16::try_from(frame.len()).map_err(|_| DecodeError::OutOfRange {
            field: "relay frame length",
            actual: frame.len() as u64,
        })?;
        let mut frames = Vec::with_capacity(count);
        for (index, chunk) in frame.chunks(chunk_max).enumerate() {
            let offset = u16::try_from(index * chunk_max).map_err(|_| DecodeError::OutOfRange {
                field: "relay fragment offset",
                actual: (index * chunk_max) as u64,
            })?;
            let payload = bee_wire::fragment::FragmentHeader {
                id: first,
                total,
                offset,
            }
            .encode(chunk)?;
            frames.push(self.seal(
                &payload,
                bee_wire::fragment::DATA_PREFIX,
                first + index as u64,
                label,
                1,
                hop_auth,
            )?);
        }
        Ok(frames)
    }

    /// Bench frames reuse the same `0x11` frame, Counter range and AEAD as IP.
    /// Never fragmented: one message, one frame, so TTL/Label/HopTag behaviour is unchanged.
    pub fn encrypt_bench(
        &self,
        message: &BenchMessage,
        label: u16,
        ttl: u8,
        now: u64,
    ) -> Result<Vec<u8>> {
        if !self.bench_enabled() {
            return Err(Error::Session(SessionError::BenchNotNegotiated));
        }
        let plaintext = message.encode()?;
        self.seal(
            &plaintext,
            bee_wire::DATA_PREFIX,
            self.reserve(1, now)?,
            label,
            ttl,
            false,
        )
    }

    /// &mut serializes replay check + authenticate + commit across every receiving Path.
    /// A Bench plaintext is not an IP packet and is refused here.
    pub fn decrypt_data(&mut self, frame: &[u8]) -> Result<Decrypted> {
        match self.decrypt_e2e(frame)? {
            E2ePayload::Packet(packet) => Ok(Decrypted::Packet(packet)),
            E2ePayload::Fragment(fragment) => Ok(Decrypted::Fragment(fragment)),
            E2ePayload::Bench(_) => Err(Error::Invalid("BENCH_NOT_A_PACKET")),
            E2ePayload::Transit(_)
            | E2ePayload::TransitWithdrawal(_)
            | E2ePayload::TransitQuery(_) => Err(Error::Invalid("TRANSIT_NOT_A_PACKET")),
            E2ePayload::RelayFrame(_) => Err(Error::Invalid("RELAY_NOT_A_PACKET")),
        }
    }

    /// 预检只用于减少无效计算；正式提交仍会核对同一密钥、完整密文和当前窗口。
    pub fn prepare_open(
        &self,
        wire: &[u8],
        path: PathId,
        generation: u32,
        hop: &Arc<HopKey>,
    ) -> Option<OpenFrame> {
        let n = wire.len().checked_sub(bee_wire::HOP_TAG_LEN)?;
        let header = DataHeader::decode(&wire[..n]).ok()?;
        if !self.replay.allows(header.counter)
            || (wire[0] == bee_wire::fragment::DATA_PREFIX && self.fragmentation != Some(true))
        {
            return None;
        }
        Some(OpenFrame {
            wire: wire.to_vec(),
            path,
            generation,
            hop: Arc::clone(hop),
            recv: Arc::clone(&self.recv),
            aad: self.aad.encode(wire[0], 1 - self.aad.send_direction),
            counter: header.counter,
        })
    }

    /// 先按帧类型识别分片，再区分测速、动态跨网过境许可和完整 IP 包。
    ///
    /// A Bench plaintext only decodes after `negotiate_bench(true)`; without it the
    /// frame is refused with `BENCH_UNSUPPORTED`. Either way it never reaches a
    /// TUN device. A caller that dispatches Bench must use this method.
    pub fn decrypt_e2e(&mut self, frame: &[u8]) -> Result<E2ePayload> {
        self.decrypt_checked(frame, None)
    }

    pub fn decrypt_checked(
        &mut self,
        frame: &[u8],
        checked: Option<CheckedFrame>,
    ) -> Result<E2ePayload> {
        let header = DataHeader::decode(frame)?;
        let fragment = frame[0] == bee_wire::fragment::DATA_PREFIX;
        if fragment && self.fragmentation != Some(true) {
            return Err(Error::Session(SessionError::FragmentationNotNegotiated));
        }
        if !self.replay.allows(header.counter) {
            return Err(Error::Session(SessionError::ReplayOrTooOld));
        }
        let plaintext = match checked {
            Some(checked)
                if Arc::ptr_eq(&checked.frame.recv, &self.recv)
                    && checked.frame.wire.len() == frame.len() + bee_wire::HOP_TAG_LEN
                    && checked.frame.wire[..frame.len()] == *frame =>
            {
                checked.opened??
            }
            _ => self.recv.open(
                header.counter,
                &self.aad.encode(frame[0], 1 - self.aad.send_direction),
                &frame[HEADER_LEN..],
            )?,
        };
        if !self.replay.commit(header.counter) {
            return Err(Error::Session(SessionError::ReplayOrTooOld));
        }
        if fragment {
            return Ok(E2ePayload::Fragment(AuthenticatedFragment::decode(
                &plaintext,
            )?));
        }
        // A Bench first byte cannot be a legal inner packet, so this test has no
        // false positive; refusing it here names the missing capability.
        if bee_wire::bench::is_bench(&plaintext) {
            if !self.bench_enabled() {
                return Err(Error::Rpc(RpcFailure::BenchUnsupported));
            }
            return Ok(E2ePayload::Bench(BenchMessage::decode(&plaintext)?));
        }
        if matches!(self.scope, SessionScope::Dynamic(_)) && plaintext.starts_with(b"PTQ1") {
            return Ok(E2ePayload::TransitQuery(TransitQuery::decode(&plaintext)?));
        }
        if matches!(self.scope, SessionScope::Dynamic(_))
            && TransitWithdrawal::is_notice(&plaintext)
        {
            return Ok(E2ePayload::TransitWithdrawal(TransitWithdrawal::decode(
                &plaintext,
            )?));
        }
        if matches!(self.scope, SessionScope::Dynamic(_)) && plaintext.starts_with(b"PTG1") {
            return Ok(E2ePayload::Transit(Box::new(TransitGrant::decode(
                &plaintext,
            )?)));
        }
        if matches!(self.scope, SessionScope::Dynamic(_))
            && crate::peering::relay::RelayFrame::is_frame(&plaintext)
        {
            return Ok(E2ePayload::RelayFrame(plaintext));
        }
        validate_ip(&plaintext)?;
        Ok(E2ePayload::Packet(plaintext))
    }

    pub fn decrypt(&mut self, frame: &[u8]) -> Result<Vec<u8>> {
        match self.decrypt_data(frame)? {
            Decrypted::Packet(packet) => Ok(packet),
            Decrypted::Fragment(_) => Err(Error::Invalid("REASSEMBLY_REQUIRED")),
        }
    }
}

/// DATA carries complete, small IPv4/IPv6 packets, not arbitrary or empty bytes.
pub fn validate_ip(packet: &[u8]) -> Result<()> {
    match packet.first().map(|b| b >> 4) {
        Some(4) if packet.len() >= 20 => {
            let ihl = (packet[0] & 15) as usize * 4;
            if ihl >= 20
                && ihl <= packet.len()
                && u16::from_be_bytes([packet[2], packet[3]]) as usize == packet.len()
            {
                return Ok(());
            }
        }
        Some(6)
            if packet.len() >= 40
                && 40 + u16::from_be_bytes([packet[4], packet[5]]) as usize == packet.len() =>
        {
            return Ok(());
        }
        _ => {}
    }
    Err(DecodeError::InvalidValue {
        field: "inner IP packet",
        reason: "invalid version, header, or packet length",
    }
    .into())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    pub fn pair() -> (Session, Session) {
        let a = Identity::generate().unwrap();
        let b = Identity::generate().unwrap();
        let mut trust = Trust::new([1; 6]);
        trust.add(a.public(), true, true);
        trust.add(b.public(), true, true);
        let mut i = Handshake::new(&a, &trust, b.id(), true, [7; 16], 1000).unwrap();
        let mut r = Handshake::new(&b, &trust, a.id(), false, [7; 16], 1000).unwrap();
        r.read(&i.write().unwrap(), &trust, 1000).unwrap();
        i.read(&r.write().unwrap(), &trust, 1000).unwrap();
        r.read(&i.write().unwrap(), &trust, 1000).unwrap();
        (i.finish(0).unwrap(), r.finish(0).unwrap())
    }
    pub fn ip() -> Vec<u8> {
        let mut p = vec![0; 24];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&24u16.to_be_bytes());
        p
    }

    #[test]
    fn delayed_seal_keeps_the_reserved_nonce_and_matches_the_aead_wire_format() {
        let (tx, mut rx) = pair();
        let first = tx.prepare_packet(&ip(), 5, 8, 1452, true, 0).unwrap();
        let second = tx.encrypt(&ip(), 5, 8, 0).unwrap();
        let sealed = std::thread::spawn(move || first.seal().unwrap())
            .join()
            .unwrap();
        assert_eq!(sealed.len(), 1);
        let frame = &sealed[0];
        assert_eq!(DataHeader::decode(frame).unwrap().counter, 0);
        assert_eq!(DataHeader::decode(&second).unwrap().counter, 1);
        let aad = tx.aad.encode(bee_wire::DATA_PREFIX, tx.aad.send_direction);
        use chacha20poly1305::{
            ChaCha20Poly1305,
            aead::{Aead, KeyInit, Payload},
        };
        let reference = ChaCha20Poly1305::new_from_slice(&tx.send.raw[..])
            .unwrap()
            .encrypt(
                &data_key::nonce(0).into(),
                Payload {
                    msg: &ip(),
                    aad: &aad,
                },
            )
            .unwrap();
        assert_eq!(frame[HEADER_LEN..], reference);
        assert_eq!(rx.decrypt(frame).unwrap(), ip());
        assert_eq!(rx.decrypt(&second).unwrap(), ip());
    }

    #[test]
    fn checked_frames_are_bound_to_the_wire_keys_and_both_replay_windows() {
        let (tx, mut rx) = pair();
        let (_, mut next_epoch) = pair();
        let key = Arc::new(
            hop::derive([1; 6], [2; 32], [3; 32], &[4; 32], &[5; 32], &[6; 32])
                .unwrap()
                .0,
        );
        let path = [1; 16];
        let mut auth = hop::IngressAuth::new(5, path, 1, Arc::clone(&key), 2048).unwrap();
        let data = tx.encrypt(&ip(), 5, 8, 0).unwrap();
        let mut wire = data.clone();
        wire.extend(key.tag(path, 1, &data).unwrap());
        let prepare = || rx.prepare_open(&wire, path, 1, &key).unwrap();
        let (first, duplicate, delayed) = (prepare(), prepare(), prepare());
        let first = std::thread::spawn(|| first.check());
        let duplicate = duplicate.check();
        let first = first.join().unwrap();
        let mut corrupt = wire.clone();
        corrupt[HEADER_LEN] ^= 1;
        assert!(matches!(
            auth.verify_checked(&corrupt, Some(&first)),
            Err(Error::Invalid("BAD_HOP_MAC"))
        ));
        auth.verify_checked(&wire, Some(&first)).unwrap();
        assert!(matches!(
            auth.verify_checked(&wire, Some(&duplicate)),
            Err(Error::Session(SessionError::ReplayOrTooOld))
        ));
        assert!(
            matches!(rx.decrypt_checked(&data, Some(first)), Ok(E2ePayload::Packet(p)) if p == ip())
        );
        assert!(matches!(
            rx.decrypt_checked(&data, Some(duplicate)),
            Err(Error::Session(SessionError::ReplayOrTooOld))
        ));
        drop(rx);
        assert!(matches!(
            next_epoch.decrypt_checked(&data, Some(delayed.check())),
            Err(Error::Invalid("AEAD_INVALID"))
        ));
    }

    #[test]
    fn check_capabilities_rejects_conflicts_without_mutating_either_capability() {
        let (mut session, _) = pair();
        for (fragmentation, bench, proposed_fragmentation, proposed_bench) in [
            (None, Some(false), true, true),
            (None, Some(true), false, false),
            (Some(true), Some(false), true, true),
            (Some(false), Some(true), false, false),
            (Some(false), None, true, true),
            (Some(true), None, false, false),
            (Some(false), Some(false), true, true),
            (Some(true), Some(true), false, false),
        ] {
            session.fragmentation = fragmentation;
            session.bench = bench;
            assert!(matches!(
                session.check_capabilities(proposed_fragmentation, proposed_bench),
                Err(Error::Session(SessionError::ImmutableCapability))
            ));
            assert_eq!(
                (session.fragmentation, session.bench),
                (fragmentation, bench)
            );
        }
    }

    #[test]
    fn check_capabilities_accepts_compatible_values_without_freezing_them() {
        let (mut session, _) = pair();
        for fragmentation in [false, true] {
            for bench in [false, true] {
                for old_fragmentation in [None, Some(fragmentation)] {
                    for old_bench in [None, Some(bench)] {
                        session.fragmentation = old_fragmentation;
                        session.bench = old_bench;
                        session.check_capabilities(fragmentation, bench).unwrap();
                        assert_eq!(
                            (session.fragmentation, session.bench),
                            (old_fragmentation, old_bench)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn negotiation_preserves_independent_capability_freezing_in_either_order() {
        let (mut session, _) = pair();
        for fragmentation in [false, true] {
            for bench in [false, true] {
                for bench_first in [false, true] {
                    session.fragmentation = None;
                    session.bench = None;
                    if bench_first {
                        session.negotiate_bench(bench).unwrap();
                        assert_eq!((session.fragmentation, session.bench), (None, Some(bench)));
                    }
                    session.negotiate_fragmentation(fragmentation).unwrap();
                    assert_eq!(session.fragmentation, Some(fragmentation));
                    assert_eq!(session.bench, bench_first.then_some(bench));
                    session.negotiate_bench(bench).unwrap();
                    session.negotiate_fragmentation(fragmentation).unwrap();
                    session.negotiate_bench(bench).unwrap();
                    assert!(matches!(
                        session.negotiate_fragmentation(!fragmentation),
                        Err(Error::Session(SessionError::ImmutableCapability))
                    ));
                    assert!(matches!(
                        session.negotiate_bench(!bench),
                        Err(Error::Session(SessionError::ImmutableCapability))
                    ));
                    assert_eq!(
                        (session.fragmentation, session.bench),
                        (Some(fragmentation), Some(bench))
                    );
                }
            }
        }
    }

    #[test]
    fn shared_counter_aead_and_replay() {
        let (a, mut b) = pair();
        assert_eq!(a.epoch, b.epoch);
        assert_ne!(a.send.raw[..], a.recv.raw[..]);
        let p = ip();
        let first = a.encrypt(&p, 100, 8, 0).unwrap();
        let second = a.encrypt(&p, 200, 8, 0).unwrap();
        assert_eq!(DataHeader::decode(&first).unwrap().counter, 0);
        assert_eq!(DataHeader::decode(&second).unwrap().counter, 1);
        let mut relayed = first.clone();
        relayed[1] = 7;
        relayed[3] = 42;
        for byte in [4, 11, 12, first.len() - 1] {
            let mut bad = first.clone();
            bad[byte] ^= 0x80;
            assert!(b.decrypt(&bad).is_err());
        }
        assert_eq!(b.decrypt(&second).unwrap(), p);
        assert_eq!(b.decrypt(&relayed).unwrap(), p);
        assert!(b.decrypt(&first).is_err());
        let mut a = a;
        assert_eq!(a.decrypt(&b.encrypt(&p, 1, 1, 0).unwrap()).unwrap(), p);
        a.counter.store(REKEY_PACKETS, Ordering::Relaxed);
        assert!(a.encrypt(&p, 1, 1, 0).is_err());
        assert!(b.encrypt(&p, 1, 1, 3600).is_err());
    }
    #[test]
    fn concurrent_paths_share_counter() {
        let (a, _) = pair();
        let packets = std::thread::scope(|scope| {
            let handles: Vec<_> = (1..=32)
                .map(|label| {
                    let session = &a;
                    scope.spawn(move || session.encrypt(&ip(), label, 8, 0).unwrap())
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect::<Vec<_>>()
        });
        let counters: std::collections::BTreeSet<_> = packets
            .iter()
            .map(|p| DataHeader::decode(p).unwrap().counter)
            .collect();
        assert_eq!(counters, (0..32).collect());
    }
    #[test]
    fn concurrent_receive_accepts_exactly_one_copy() {
        let (a, b) = pair();
        let frame = a.encrypt(&ip(), 100, 8, 0).unwrap();
        let receiver = std::sync::Arc::new(std::sync::Mutex::new(b));
        let accepted = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..32)
                .map(|_| {
                    let receiver = std::sync::Arc::clone(&receiver);
                    let frame = &frame;
                    scope.spawn(move || receiver.lock().unwrap().decrypt(frame).is_ok())
                })
                .collect();
            threads
                .into_iter()
                .map(|thread| thread.join().unwrap())
                .filter(|accepted| *accepted)
                .count()
        });
        assert_eq!(accepted, 1);
    }

    #[test]
    fn replay_boundary_and_new_epoch() {
        let mut w = Replay::default();
        w.commit(0);
        w.commit(4095);
        assert!(!w.allows(0));
        assert!(w.allows(1));
        w.commit(4096);
        assert!(!w.allows(0));
        assert!(w.allows(1));
        w.commit(1);
        assert!(!w.allows(1));
        w.commit(u64::MAX);
        assert!(!w.allows(4096));
        assert!(w.allows(u64::MAX - 1));
        let (a, mut b) = pair();
        let (new_a, mut new_b) = pair();
        assert_ne!(a.epoch, new_a.epoch);
        let old = a.encrypt(&ip(), 1, 1, 0).unwrap();
        assert!(new_b.decrypt(&old).is_err());
        assert!(b.decrypt(&old).is_ok());
    }
    #[test]
    fn noise_handshake_accepts_the_control_clock_skew_boundary() {
        let a = Identity::generate().unwrap();
        let b = Identity::generate().unwrap();
        let mut trust = Trust::new([1; 6]);
        trust.add(a.public(), true, true);
        trust.add(b.public(), true, true);
        for offset in [FUTURE_ISSUE_SKEW_SECS, FUTURE_ISSUE_SKEW_SECS + 1] {
            let now = 1000;
            let mut i = Handshake::new(&a, &trust, b.id(), true, [7; 16], now).unwrap();
            let mut r = Handshake::new(&b, &trust, a.id(), false, [7; 16], now + offset).unwrap();
            r.read(&i.write().unwrap(), &trust, now + offset).unwrap();
            let step = r.write().unwrap();
            assert_eq!(
                i.read(&step, &trust, now).is_ok(),
                offset == FUTURE_ISSUE_SKEW_SECS
            );
            if offset == FUTURE_ISSUE_SKEW_SECS {
                r.read(&i.write().unwrap(), &trust, now + offset).unwrap();
                assert_eq!(i.finish(0).unwrap().epoch, r.finish(0).unwrap().epoch);
            }
        }
    }

    #[test]
    fn fixed_crypto_vector() {
        fn bytes(s: &str) -> [u8; 32] {
            crate::encoding::decode_mixed(s).unwrap()
        }
        use crate::encoding::hex;
        // RFC 7748 static keys; deterministic ephemeral keys are test-only.
        let a = Identity::fixture(
            [11; 32],
            bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"),
            bytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"),
        );
        let b = Identity::fixture(
            [22; 32],
            bytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"),
            bytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"),
        );
        let mut t = Trust::new([1; 6]);
        t.add(a.public(), true, true);
        t.add(b.public(), true, true);
        let context = prologue(t.network, a.id(), b.id(), [7; 16], Mode::EndToEnd);
        let mut i = Handshake::new(&a, &t, b.id(), true, [7; 16], 1000).unwrap();
        i.noise = snow::Builder::new(NOISE.parse().unwrap())
            .local_private_key(a.private())
            .unwrap()
            .prologue(&context)
            .unwrap()
            .fixed_ephemeral_key_for_testing_only(&[3; 32])
            .build_initiator()
            .unwrap();
        let mut r = Handshake::new(&b, &t, a.id(), false, [7; 16], 1000).unwrap();
        r.noise = snow::Builder::new(NOISE.parse().unwrap())
            .local_private_key(b.private())
            .unwrap()
            .prologue(&context)
            .unwrap()
            .fixed_ephemeral_key_for_testing_only(&[4; 32])
            .build_responder()
            .unwrap();
        let one = i.write().unwrap();
        r.read(&one, &t, 1000).unwrap();
        i.read(&r.write().unwrap(), &t, 1000).unwrap();
        r.read(&i.write().unwrap(), &t, 1000).unwrap();
        assert_eq!(i.noise.get_handshake_hash(), r.noise.get_handshake_hash());
        assert_eq!(
            hex(i.noise.get_handshake_hash()),
            "9d8933d3d4d50540e5a973e13d3df9d62400236720862c4a8fc71aa175bf061f"
        );
        let i = i.finish(0).unwrap();
        let mut r = r.finish(0).unwrap();
        assert_eq!(hex(&i.epoch), "a2f43ebee91fcacf72c5e7fc6c39737e");
        assert_eq!(
            hex(&one),
            "5dfedd3b6bd47f6fa28ee15d969d5bb0ea53774d488bdaf9df1c6e0124b3ef22"
        );
        assert_eq!(
            hex(&i.aad.encode(bee_wire::DATA_PREFIX, i.aad.send_direction)),
            "6d6573682d646174612d76310011010101010101000000000000000000000000000000000000000000000000000099cc009d1c776e7d6a3bd27e9592cd8bd965d40c75ab9575d6dc76d5fe5e3bbef31e5c830b7b9d03186881febf40acbca2d4b48468046ec937defc4730cea74b00a2f43ebee91fcacf72c5e7fc6c39737e"
        );
        assert_eq!(
            hex(&i
                .aad
                .encode(bee_wire::fragment::DATA_PREFIX, i.aad.send_direction)),
            "6d6573682d646174612d76310012010101010101000000000000000000000000000000000000000000000000000099cc009d1c776e7d6a3bd27e9592cd8bd965d40c75ab9575d6dc76d5fe5e3bbef31e5c830b7b9d03186881febf40acbca2d4b48468046ec937defc4730cea74b00a2f43ebee91fcacf72c5e7fc6c39737e"
        );
        let encrypted = i.encrypt(&ip(), 100, 8, 0).unwrap();
        assert_eq!(
            hex(&encrypted),
            "110800640000000000000000efe23f9d89c8dbfcb2cdcbdaa028dada085c296df86f77780170332c9884a0ef2557c2bf0b532574"
        );
        assert_ne!(&i.epoch[..], &i.send.raw[..16]);
        assert_eq!(r.decrypt(&encrypted).unwrap(), ip());
    }
    #[test]
    fn malformed_ip() {
        assert!(validate_ip(&[]).is_err());
        let mut p = ip();
        p[2] = 1;
        assert!(validate_ip(&p).is_err());
        let mut p = vec![0; 40];
        p[0] = 0x60;
        assert!(validate_ip(&p).is_ok());
        p[5] = 1;
        assert!(validate_ip(&p).is_err());
    }
    #[test]
    fn wrong_role_or_network_fails() {
        let a = Identity::generate().unwrap();
        let b = Identity::generate().unwrap();
        let mut trust = Trust::new([1; 6]);
        trust.add(a.public(), false, true);
        trust.add(b.public(), false, true);
        let mut i = Handshake::new(&a, &trust, b.id(), true, [7; 16], 1000).unwrap();
        let mut other = trust.clone();
        other.network = [2; 6];
        let mut r = Handshake::new(&b, &other, a.id(), false, [7; 16], 1000).unwrap();
        r.read(&i.write().unwrap(), &other, 1000).unwrap();
        assert!(i.read(&r.write().unwrap(), &trust, 1000).is_err());
        let mut i = Handshake::new(&a, &trust, b.id(), true, [7; 16], 1000).unwrap();
        let mut wrong_role = Handshake::new(&b, &trust, a.id(), true, [7; 16], 1000).unwrap();
        assert!(wrong_role.read(&i.write().unwrap(), &trust, 1000).is_err());
    }
}

#[cfg(test)]
mod handshake_tests {
    use super::*;
    use crate::control::{ControlSender, Payload, SessionMode};
    use crate::membership::TicketClaims;

    fn peering_ticket(root: &Identity, network: NetworkId, peer: &Identity) -> Ticket {
        Ticket::sign(
            TicketClaims {
                network,
                subject: peer.public(),
                revision: 1,
                not_before: 1,
                expires: 100,
                relay: false,
                data: true,
                revoked: false,
            },
            root,
        )
        .unwrap()
    }

    fn signed_signal(
        sender: (&Identity, &PeeringTrust),
        id: PathId,
        step: u8,
        noise: Vec<u8>,
        ticket: Option<&Ticket>,
        wall: u64,
    ) -> Vec<u8> {
        ControlSender::default()
            .encode_peering(
                sender.0,
                sender.1,
                &Payload::Signal {
                    mode: SessionMode::Peering,
                    id,
                    step,
                    cookie: [0; 16],
                    noise,
                    ticket: ticket.map(|t| t.encode().unwrap()),
                },
                wall,
            )
            .unwrap()
    }

    fn pair(mode: Mode) -> (Trust, Handshake, Handshake) {
        let a = Identity::generate().unwrap();
        let b = Identity::generate().unwrap();
        let mut trust = Trust::new([1; 6]);
        // Neighbor authentication must not implicitly grant application DATA permission.
        let data = mode == Mode::EndToEnd;
        trust.add(a.public(), true, data);
        trust.add(b.public(), true, data);
        let i = Handshake::build(&a, &trust, b.id(), true, [7; 16], mode, 1000).unwrap();
        let r = Handshake::build(&b, &trust, a.id(), false, [7; 16], mode, 1000).unwrap();
        (trust, i, r)
    }

    #[test]
    fn neighbor_contributions_are_encrypted_and_direction_keys_match() {
        let (trust, mut i, mut r) = pair(Mode::NeighborAuth);
        r.read(&i.write().unwrap(), &trust, 1000).unwrap();
        let second = r.write().unwrap();
        assert!(
            !second
                .windows(32)
                .any(|w| w == &r.contribution.as_ref().unwrap()[..])
        );
        i.read(&second, &trust, 1000).unwrap();
        let third = i.write().unwrap();
        assert!(
            !third
                .windows(32)
                .any(|w| w == &i.contribution.as_ref().unwrap()[..])
        );
        r.read(&third, &trust, 1000).unwrap();
        let a = i.finish_neighbor().unwrap();
        let b = r.finish_neighbor().unwrap();
        assert_eq!(a.hash, b.hash);
        assert_eq!(a.send.epoch(), b.receive.epoch());
        let mut frame = vec![0; 28];
        frame[..12].copy_from_slice(
            &bee_wire::DataHeader {
                ttl: 8,
                label: 42,
                counter: 0,
            }
            .encode_prefix()
            .unwrap(),
        );
        let tag = a.send.tag([9; 16], 1, &frame).unwrap();
        b.receive.verify([9; 16], 1, &frame, &tag).unwrap();
        assert!(a.receive.verify([9; 16], 1, &frame, &tag).is_err());
        let tag = b.send.tag([9; 16], 1, &frame).unwrap();
        a.receive.verify([9; 16], 1, &frame, &tag).unwrap();
    }

    #[test]
    fn peering_requires_the_ticket_subjects_noise_static() {
        let local = Identity::generate().unwrap();
        let peer = Identity::fixture([22; 32], [11; 32], [12; 32]);
        let root = Identity::generate().unwrap();
        let left = ([1; 6], local.id());
        let right = ([2; 6], peer.id());
        let mut pin = PeeringTrust::new(left, right, root.public()).unwrap();
        let reverse = PeeringTrust::new(right, left, root.public()).unwrap();
        let id = [1; 16];
        let mut i = PeeringHandshake::new(&local, &pin, true, id, 10).unwrap();
        let mut r = PeeringHandshake::new(&peer, &reverse, false, id, 10).unwrap();
        let first = signed_signal(
            (&local, &pin),
            id,
            1,
            i.write().unwrap(),
            Some(&peering_ticket(&root, left.0, &local)),
            10,
        );
        r.read(
            reverse.decode_control(&first, None, 10).unwrap(),
            &reverse,
            10,
        )
        .unwrap();
        let second = signed_signal(
            (&peer, &reverse),
            id,
            2,
            r.write().unwrap(),
            Some(&peering_ticket(&root, right.0, &peer)),
            10,
        );
        assert!(matches!(
            i.read(pin.decode_control(&second, None, 10).unwrap(), &pin, 10),
            Err(Error::Invalid("CERT_EXPIRED_OR_STATIC_MISMATCH"))
        ));
        assert!(i.finish(&mut pin, 10, 0).is_err());
    }

    #[test]
    fn peering_without_verified_control_cannot_finish() {
        let local = Identity::generate().unwrap();
        let peer = Identity::generate().unwrap();
        let root = Identity::generate().unwrap();
        let left = ([1; 6], local.id());
        let right = ([2; 6], peer.id());
        let mut pin = PeeringTrust::new(left, right, root.public()).unwrap();
        let reverse = PeeringTrust::new(right, left, root.public()).unwrap();
        let id = [1; 16];
        let mut i = PeeringHandshake::new(&local, &pin, true, id, 10).unwrap();
        let mut r = PeeringHandshake::new(&peer, &reverse, false, id, 10).unwrap();
        let first = signed_signal(
            (&local, &pin),
            id,
            1,
            i.write().unwrap(),
            Some(&peering_ticket(&root, left.0, &local)),
            10,
        );
        r.read(
            reverse.decode_control(&first, None, 10).unwrap(),
            &reverse,
            10,
        )
        .unwrap();
        let second = r.write().unwrap();
        assert!(pin.decode_control(&second, None, 10).is_err());
        let mut invalid = signed_signal(
            (&peer, &reverse),
            id,
            2,
            second,
            Some(&peering_ticket(&root, right.0, &peer)),
            10,
        );
        *invalid.last_mut().unwrap() ^= 1;
        assert!(pin.decode_control(&invalid, None, 10).is_err());
        assert!(matches!(
            i.finish(&mut pin, 10, 0),
            Err(Error::Invalid("HANDSHAKE_NOT_AUTHENTICATED"))
        ));
        assert!(pin.known_ticket().is_none());
    }

    #[test]
    fn peering_reauthentication_preserves_first_monotonic_ticket_deadline() {
        let local = Identity::generate().unwrap();
        let peer = Identity::generate().unwrap();
        let root = Identity::generate().unwrap();
        let left = ([1; 6], local.id());
        let right = ([2; 6], peer.id());
        let mut pin = PeeringTrust::new(left, right, root.public()).unwrap();
        let reverse = PeeringTrust::new(right, left, root.public()).unwrap();
        let local_ticket = peering_ticket(&root, left.0, &local);
        let ticket = peering_ticket(&root, right.0, &peer);
        let exchange = |pin: &mut PeeringTrust, ticket: &Ticket, id, wall, now| {
            let mut i = PeeringHandshake::new(&local, pin, true, id, wall).unwrap();
            let mut r = PeeringHandshake::new(&peer, &reverse, false, id, wall).unwrap();
            let first = signed_signal(
                (&local, pin),
                id,
                1,
                i.write().unwrap(),
                Some(&local_ticket),
                wall,
            );
            r.read(
                reverse.decode_control(&first, None, wall).unwrap(),
                &reverse,
                wall,
            )
            .unwrap();
            let second = signed_signal(
                (&peer, &reverse),
                id,
                2,
                r.write().unwrap(),
                Some(ticket),
                wall,
            );
            i.read(pin.decode_control(&second, None, wall).unwrap(), pin, wall)
                .unwrap();
            i.write().unwrap();
            i.finish(pin, wall, now).map(|session| {
                assert_eq!(session.data.scope, SessionScope::Peering(pin.context()));
                session.gateway
            })
        };
        let first = exchange(&mut pin, &ticket, [1; 16], 50, 1_000).unwrap();
        assert_eq!(first.deadline(), 51_000);
        pin.observe_ticket(ticket.clone()).unwrap();
        let later = exchange(&mut pin, &ticket, [2; 16], 60, 11_000).unwrap();
        assert_eq!(later.deadline(), first.deadline());
        let rollback = exchange(&mut pin, &ticket, [3; 16], 20, 21_000).unwrap();
        assert_eq!(rollback.deadline(), first.deadline());
        assert!(!pin.allows(&rollback, 20, 51_000));
        assert!(matches!(
            exchange(&mut pin, &ticket, [4; 16], 20, 51_000),
            Err(Error::Rpc(RpcFailure::PeeringTicketDenied))
        ));
        let renewed = Ticket::sign(
            TicketClaims {
                revision: 2,
                expires: 110,
                ..ticket.claims
            },
            &root,
        )
        .unwrap();
        let gateway = exchange(&mut pin, &renewed, [5; 16], 20, 51_001).unwrap();
        assert_eq!(gateway.deadline(), 141_001);
    }

    #[test]
    fn session_modes_cannot_be_interchanged() {
        let (trust, mut i, mut r) = pair(Mode::NeighborAuth);
        r.read(&i.write().unwrap(), &trust, 1000).unwrap();
        i.read(&r.write().unwrap(), &trust, 1000).unwrap();
        r.read(&i.write().unwrap(), &trust, 1000).unwrap();
        assert!(i.finish(0).is_err());
        assert!(r.finish(0).is_err());
        let (trust, mut i, mut r) = pair(Mode::EndToEnd);
        r.read(&i.write().unwrap(), &trust, 1000).unwrap();
        i.read(&r.write().unwrap(), &trust, 1000).unwrap();
        r.read(&i.write().unwrap(), &trust, 1000).unwrap();
        assert!(i.finish_neighbor().is_err());
        assert!(r.finish_neighbor().is_err());
    }

    #[test]
    fn encrypted_payload_version_lengths_and_mode_are_strict() {
        for mode in [Mode::EndToEnd, Mode::NeighborAuth] {
            for mutation in 0..5 {
                let (trust, mut i, mut r) = pair(mode);
                r.read(&i.write().unwrap(), &trust, 1000).unwrap();
                let mut payload = vec![1, mode as u8, 0, crate::identity::CERT_LEN as u8];
                payload.extend(&r.certificate);
                match &r.contribution {
                    Some(c) => {
                        payload.push(32);
                        payload.extend(&c[..]);
                    }
                    None => payload.push(0),
                }
                match mutation {
                    0 => payload[0] = 2,
                    1 => payload[1] = 3 - mode as u8,
                    2 => payload[3] = 175,
                    3 => payload[4 + crate::identity::CERT_LEN] ^= 32,
                    _ => payload.push(0),
                }
                let mut noise = vec![0; 512];
                let len = r.noise.write_message(&payload, &mut noise).unwrap();
                assert!(i.read(&noise[..len], &trust, 1000).is_err());
                assert!(i.finish(0).is_err());
            }
        }
    }

    #[test]
    fn prologue_binds_handshake_id_and_mode() {
        let network = [1; 6];
        let a = [2; 32];
        let b = [3; 32];
        let context = prologue(network, a, b, [4; 16], Mode::EndToEnd);
        let mut expected = b"mesh-noise-v1\0".to_vec();
        let mut padded = [0; 32];
        padded[..6].copy_from_slice(&network);
        expected.extend(padded);
        expected.extend(a);
        expected.extend(b);
        expected.extend([4; 16]);
        expected.extend([1, 1, 1]);
        assert_eq!(context, expected);
        assert_ne!(context, prologue(network, a, b, [5; 16], Mode::EndToEnd));
        assert_ne!(
            context,
            prologue(network, a, b, [4; 16], Mode::NeighborAuth)
        );
        *expected.last_mut().unwrap() = 2;
        assert_eq!(
            prologue(network, a, b, [4; 16], Mode::NeighborAuth),
            expected
        );
        let peering = crate::PeerContextId::derive((network, a), ([5; 6], b)).unwrap();
        let mut peering_expected = b"mesh-noise-v1\0".to_vec();
        peering_expected.extend(peering.bytes());
        peering_expected.extend(a);
        peering_expected.extend(b);
        peering_expected.extend([4; 16]);
        peering_expected.extend([1, 1, 3]);
        assert_eq!(
            scoped_prologue(SessionScope::Peering(peering), a, b, [4; 16], Mode::Peering),
            peering_expected
        );
    }
}

#[cfg(test)]
mod fragmentation_tests {
    use super::*;
    use crate::fragment::Reassembler;

    fn ipv6(len: usize) -> Vec<u8> {
        let mut packet = vec![0xa5; len];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes());
        packet
    }
    fn capable_pair() -> (Session, Session) {
        let (mut a, mut b) = tests::pair();
        a.negotiate_fragmentation(true).unwrap();
        b.negotiate_fragmentation(true).unwrap();
        (a, b)
    }
    #[test]
    fn independent_tags_counters_type_binding_and_out_of_order_reassembly() {
        let (a, mut b) = capable_pair();
        let packet = ipv6(1280);
        let frames = a.encrypt_packet(&packet, 100, 8, 1200, true, 0).unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(
            frames.iter().map(|f| f.len() + 16).collect::<Vec<_>>(),
            [1200, 192]
        );
        assert_eq!(&frames[0][..12], &[0x12, 8, 0, 100, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(DataHeader::decode(&frames[1]).unwrap().counter, 1);
        let mut assembler = Reassembler::default();
        for index in [1, 0] {
            let mut forged = frames[index].clone();
            forged[0] = 0x11;
            assert!(b.decrypt_data(&forged).is_err());
            forged = frames[index].clone();
            *forged.last_mut().unwrap() ^= 1;
            assert!(b.decrypt_data(&forged).is_err());
            assert_eq!(
                assembler.resources(),
                if index == 1 { (0, 0) } else { (1, 1280) }
            );
            let Decrypted::Fragment(fragment) = b.decrypt_data(&frames[index]).unwrap() else {
                panic!("expected fragment")
            };
            let result = assembler.insert([1; 32], b.epoch, fragment, 0).unwrap();
            assert_eq!(
                result,
                if index == 0 {
                    Some(packet.clone())
                } else {
                    None
                }
            );
            assert!(b.decrypt_data(&frames[index]).is_err());
        }
        assert_eq!(assembler.resources(), (0, 0));
        let frame = a.encrypt_packet(&packet, 100, 8, 1452, true, 0).unwrap();
        assert_eq!(frame.len(), 1);
        assert_eq!(frame[0][0], 0x11);
        assert_eq!(DataHeader::decode(&frame[0]).unwrap().counter, 2);
        assert_eq!(b.decrypt(&frame[0]).unwrap(), packet);
    }
    #[test]
    fn capabilities_rekey_and_failed_reservation_do_not_reset_or_reuse_counter() {
        let (mut a, _) = tests::pair();
        assert!(a.encrypt_packet(&ipv6(1280), 1, 8, 1200, true, 0).is_err());
        assert_eq!(a.counter.load(Ordering::Relaxed), 0);
        a.negotiate_fragmentation(true).unwrap();
        assert!(a.negotiate_fragmentation(false).is_err());
        a.counter.store(REKEY_PACKETS - 1, Ordering::Relaxed);
        assert!(a.encrypt_packet(&ipv6(1280), 1, 8, 1200, true, 0).is_err());
        assert_eq!(a.counter.load(Ordering::Relaxed), REKEY_PACKETS - 1);
        let last = a.encrypt(&tests::ip(), 1, 8, 0).unwrap();
        assert_eq!(
            DataHeader::decode(&last).unwrap().counter,
            REKEY_PACKETS - 1
        );
        assert!(a.encrypt(&tests::ip(), 1, 8, 0).is_err());
        assert!(
            a.encrypt_packet(&ipv6(1280), 1, 8, 1200, true, REKEY_SECS)
                .is_err()
        );
    }
    #[test]
    fn simultaneous_paths_reserve_disjoint_whole_packet_counter_ranges() {
        let (a, _) = capable_pair();
        let counters = std::thread::scope(|scope| {
            let handles: Vec<_> = (1..=16)
                .map(|label| {
                    let a = &a;
                    scope.spawn(move || {
                        a.encrypt_packet(&ipv6(1280), label, 8, 1200, true, 0)
                            .unwrap()
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|h| h.join().unwrap())
                .map(|frame| DataHeader::decode(&frame).unwrap().counter)
                .collect::<std::collections::BTreeSet<_>>()
        });
        assert_eq!(counters, (0..32).collect());
    }
    #[test]
    fn rekey_query_is_read_only_and_matches_the_existing_age_and_counter_boundaries() {
        let (a, _) = tests::pair();
        assert!(!a.needs_rekey(0));
        assert!(a.needs_rekey(REKEY_SECS));
        a.counter.store(REKEY_PACKETS - 1, Ordering::Relaxed);
        assert!(!a.needs_rekey(0));
        assert_eq!(a.counter.load(Ordering::Relaxed), REKEY_PACKETS - 1);
        a.counter.store(REKEY_PACKETS, Ordering::Relaxed);
        assert!(a.needs_rekey(0));
        assert!(matches!(
            a.encrypt(&tests::ip(), 1, 8, 0),
            Err(Error::Session(SessionError::RekeyRequired))
        ));
    }
}

#[cfg(test)]
mod dynamic_peering_tests {
    use super::*;
    use crate::control::Payload;
    use crate::peering::{GrantAddress, NetworkPairId, Role};

    struct Fixture {
        a: Identity,
        b: Identity,
        issuer: Identity,
        ai: SessionInstance,
        bi: SessionInstance,
    }

    impl Fixture {
        fn new() -> Self {
            let a = Identity::generate().unwrap();
            let b = Identity::generate().unwrap();
            let issuer = Identity::generate().unwrap();
            let link = PeerLinkId {
                pair: NetworkPairId::derive([1; 6], &[1; 32], [2; 6], &[2; 32]).unwrap(),
                local_network: [1; 6],
                remote_network: [2; 6],
                local_root: [1; 32],
                remote_root: [2; 32],
                local_node: a.id(),
                remote_node: b.id(),
                local_role: Role::Member,
                remote_role: Role::Gateway,
            };
            let ai = SessionInstance {
                link,
                handshake_id: [5; 16],
                epoch: [6; 16],
            };
            let mut bi = ai;
            std::mem::swap(&mut bi.link.local_network, &mut bi.link.remote_network);
            std::mem::swap(&mut bi.link.local_root, &mut bi.link.remote_root);
            std::mem::swap(&mut bi.link.local_node, &mut bi.link.remote_node);
            std::mem::swap(&mut bi.link.local_role, &mut bi.link.remote_role);
            Self {
                a,
                b,
                issuer,
                ai,
                bi,
            }
        }
        fn grant(
            &self,
            subject: &Identity,
            publisher: [u8; 6],
            recipient: [u8; 6],
            purpose: GrantPurpose,
        ) -> MemberGrant {
            MemberGrant {
                publisher,
                recipient,
                audience: [3; 32],
                declaration: [4; 32],
                subject: subject.public(),
                issuer: self.issuer.public(),
                generation: 1,
                version: 1,
                ticket_revision: 1,
                sequence: 1,
                not_before: 100,
                expires: 400,
                purpose,
                addresses: vec![GrantAddress {
                    address: "10.1.0.1".parse().unwrap(),
                    generation: 1,
                    expires: 400,
                }],
                signature: [0; 64],
            }
            .sign(&self.issuer)
            .unwrap()
        }
        fn handshakes(&self) -> (DynamicPeeringHandshake, DynamicPeeringHandshake) {
            (
                DynamicPeeringHandshake::new(
                    &self.a,
                    self.ai,
                    2,
                    &[[7; 32]],
                    true,
                    200,
                    Some([11; 16]),
                )
                .unwrap(),
                DynamicPeeringHandshake::new(
                    &self.b,
                    self.bi,
                    2,
                    &[[7; 32]],
                    false,
                    200,
                    Some([12; 16]),
                )
                .unwrap(),
            )
        }
        fn a_grant(&self) -> MemberGrant {
            self.grant(&self.a, [1; 6], [2; 6], GrantPurpose::PublisherToRecipient)
        }
        fn b_grant(&self) -> MemberGrant {
            self.grant(&self.b, [2; 6], [1; 6], GrantPurpose::RecipientToPublisher)
        }
    }
    fn expected(g: &MemberGrant) -> GrantExpectation {
        GrantExpectation {
            publisher: g.publisher,
            recipient: g.recipient,
            audience: g.audience,
            declaration: g.declaration,
            subject: g.subject,
            issuer: g.issuer,
            generation: g.generation,
            version: g.version,
            purpose: g.purpose,
        }
    }
    fn signal(instance: SessionInstance, step: u8, noise: Vec<u8>, g: &MemberGrant) -> Payload {
        Payload::PeeringSignal {
            instance: Box::new(instance.encode().unwrap()),
            step,
            cookie: [0; 16],
            noise,
            grant: g.encode().unwrap(),
        }
    }
    fn admit(instance: SessionInstance, noise: Vec<u8>, g: &MemberGrant) -> Payload {
        Payload::PeeringAdmit {
            instance: Box::new(instance.encode().unwrap()),
            noise,
            grant: g.encode().unwrap(),
        }
    }

    #[test]
    fn peering_dynamic_success_mirrored_links() {
        let f = Fixture::new();
        let (mut a, mut b) = f.handshakes();
        let (ag, bg) = (f.a_grant(), f.b_grant());
        b.read(
            &signal(f.ai, 0, a.write().unwrap(), &ag),
            &ag,
            &expected(&ag),
            200,
        )
        .unwrap();
        a.read(
            &signal(f.bi, 1, b.write().unwrap(), &bg),
            &bg,
            &expected(&bg),
            200,
        )
        .unwrap();
        b.read(
            &admit(f.ai, a.write().unwrap(), &ag),
            &ag,
            &expected(&ag),
            200,
        )
        .unwrap();
        let a = a.finish(200, 1000).unwrap();
        let b = b.finish(200, 1000).unwrap();
        assert_eq!(a.grant, bg);
        assert_eq!(b.grant, ag);
        assert_eq!(a.data.scope, SessionScope::Dynamic(f.ai.link));
        assert_eq!(b.data.scope, SessionScope::Dynamic(f.bi.link));
        assert_eq!(a.data.scope.bytes(), b.data.scope.bytes());
        assert_eq!(a.data.aad.scope_bytes, a.data.scope.bytes());
        assert_eq!(b.data.aad.scope_bytes, b.data.scope.bytes());
        assert_eq!(a.link.pair, b.link.pair);
        assert_eq!(a.link.local_network, b.link.remote_network);
        assert_eq!(a.link.remote_network, b.link.local_network);
        assert_eq!(a.link.local_node, b.link.remote_node);
        assert_eq!(a.link.remote_node, b.link.local_node);
        assert_eq!(a.link.local_role, b.link.remote_role);
        assert_eq!(a.link.remote_role, b.link.local_role);
        assert_eq!(a.data.hash, b.data.hash);
        assert_eq!(a.hop.hash, b.hop.hash);
        assert_eq!(
            (a.local_boot, a.peer_boot),
            (Some([11; 16]), Some([12; 16]))
        );
        assert_eq!(
            (b.local_boot, b.peer_boot),
            (Some([12; 16]), Some([11; 16]))
        );
        assert_eq!(a.certificate_expires, 7400);
        assert_eq!(b.certificate_expires, 7400);
        let mut b_data = b.data;
        let packet = tests::ip();
        assert_eq!(
            b_data
                .decrypt(&a.data.encrypt(&packet, 1, 8, 1).unwrap())
                .unwrap(),
            packet
        );
        let mut frame = vec![0; 28];
        frame[..12].copy_from_slice(
            &bee_wire::DataHeader {
                ttl: 8,
                label: 1,
                counter: 0,
            }
            .encode_prefix()
            .unwrap(),
        );
        let tag = a.hop.send.tag([9; 16], 1, &frame).unwrap();
        b.hop.receive.verify([9; 16], 1, &frame, &tag).unwrap();
    }

    #[test]
    fn peering_dynamic_boot_presence_and_validation() {
        let f = Fixture::new();
        assert!(matches!(
            DynamicPeeringHandshake::new(&f.a, f.ai, 1, &[], true, 200, None),
            Err(Error::Decode(DecodeError::UnsupportedVersion(1)))
        ));
        assert!(matches!(
            DynamicPeeringHandshake::new(&f.a, f.ai, 2, &[], true, 200, Some([0; 16])),
            Err(Error::Decode(DecodeError::ZeroField {
                field: "peering boot"
            }))
        ));
        let mut a = DynamicPeeringHandshake::new(&f.a, f.ai, 2, &[], true, 200, None).unwrap();
        let mut b =
            DynamicPeeringHandshake::new(&f.b, f.bi, 2, &[], false, 200, Some([12; 16])).unwrap();
        let (ag, bg) = (f.a_grant(), f.b_grant());
        b.read(
            &signal(f.ai, 0, a.write().unwrap(), &ag),
            &ag,
            &expected(&ag),
            200,
        )
        .unwrap();
        a.read(
            &signal(f.bi, 1, b.write().unwrap(), &bg),
            &bg,
            &expected(&bg),
            200,
        )
        .unwrap();
        b.read(
            &admit(f.ai, a.write().unwrap(), &ag),
            &ag,
            &expected(&ag),
            200,
        )
        .unwrap();
        let a = a.finish(200, 1000).unwrap();
        let b = b.finish(200, 1000).unwrap();
        assert_eq!((a.local_boot(), a.peer_boot()), (None, Some([12; 16])));
        assert_eq!((b.local_boot(), b.peer_boot()), (Some([12; 16]), None));
        assert_eq!(a.proof(), b.proof());

        let (mut a, mut b) = f.handshakes();
        b.read(
            &signal(f.ai, 0, a.write().unwrap(), &ag),
            &ag,
            &expected(&ag),
            200,
        )
        .unwrap();
        b.state.local_boot = Some([0; 16]);
        assert!(matches!(
            a.read(
                &signal(f.bi, 1, b.write().unwrap(), &bg),
                &bg,
                &expected(&bg),
                200
            ),
            Err(Error::Decode(DecodeError::InvalidValue {
                field: "peering boot",
                ..
            }))
        ));
        assert!(a.finish(200, 1000).is_err());
    }

    #[test]
    fn peering_dynamic_rejects_network_signature_and_expiry() {
        let f = Fixture::new();
        let (mut a, mut b) = f.handshakes();
        let g = f.a_grant();
        let msg = signal(f.ai, 0, a.write().unwrap(), &g);
        let mut e = expected(&g);
        e.recipient = [9; 6];
        assert!(b.read(&msg, &g, &e, 200).is_err());
        assert!(b.read(&msg, &g, &expected(&g), 400).is_err());
        let mut forged = g.clone();
        forged.signature[0] ^= 1;
        let msg = signal(
            f.ai,
            0,
            match msg {
                Payload::PeeringSignal { noise, .. } => noise,
                _ => unreachable!(),
            },
            &forged,
        );
        assert!(b.read(&msg, &forged, &expected(&g), 200).is_err());
    }

    #[test]
    fn peering_dynamic_rejects_wrong_certificate_subject() {
        let f = Fixture::new();
        let (mut a, mut b) = f.handshakes();
        let ag = f.a_grant();
        b.read(
            &signal(f.ai, 0, a.write().unwrap(), &ag),
            &ag,
            &expected(&ag),
            200,
        )
        .unwrap();
        let other = Identity::generate().unwrap();
        let g = f.grant(&other, [2; 6], [1; 6], GrantPurpose::RecipientToPublisher);
        let msg = signal(f.bi, 1, b.write().unwrap(), &g);
        assert!(a.read(&msg, &g, &expected(&g), 200).is_err());
    }

    #[test]
    fn peering_dynamic_rejects_role_direction() {
        let f = Fixture::new();
        let (mut a, mut b) = f.handshakes();
        let g = f.a_grant();
        let mut wrong = f.ai;
        wrong.link.local_role = Role::Gateway;
        assert!(
            b.read(
                &signal(wrong, 0, a.write().unwrap(), &g),
                &g,
                &expected(&g),
                200
            )
            .is_err()
        );
    }

    #[test]
    fn peering_dynamic_rejects_different_prologue() {
        let f = Fixture::new();
        let mut a =
            DynamicPeeringHandshake::new(&f.a, f.ai, 2, &[[7; 32]], true, 200, Some([11; 16]))
                .unwrap();
        let mut b =
            DynamicPeeringHandshake::new(&f.b, f.bi, 2, &[[8; 32]], false, 200, Some([12; 16]))
                .unwrap();
        let ag = f.a_grant();
        let bg = f.b_grant();
        b.read(
            &signal(f.ai, 0, a.write().unwrap(), &ag),
            &ag,
            &expected(&ag),
            200,
        )
        .unwrap();
        assert!(
            a.read(
                &signal(f.bi, 1, b.write().unwrap(), &bg),
                &bg,
                &expected(&bg),
                200
            )
            .is_err()
        );
    }
}
