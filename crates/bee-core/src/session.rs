//! Noise authentication and per-Epoch end-to-end DATA state.
use crate::RpcFailure;
use crate::control::FUTURE_ISSUE_SKEW_SECS;
use crate::fragment::AuthenticatedFragment;
use crate::identity::{Identity, NOISE, Trust, node_id};
use crate::replay::Replay;
use crate::{
    DecodeError, EpochId, Error, NetworkId, NodeId, PathId, Result, SessionError, SessionScope,
    hop::{self, HopKey},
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

pub fn prologue(network: NetworkId, initiator: NodeId, responder: NodeId, handshake: PathId, mode: Mode) -> Vec<u8> {
    scoped_prologue(SessionScope::Member(network), initiator, responder, handshake, mode)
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
    h.finalize().as_bytes()[..16].try_into().expect("fixed size")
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
    /// 授权会话握手只保存已验签证明对应的对端公钥和 Noise 静态公钥，不接受裸参数。
    authorized_peer: Option<([u8; 32], [u8; 32])>,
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
        Self::build(local, trust, peer, is_initiator, handshake, Mode::EndToEnd, now)
    }

    pub fn new_neighbor(
        local: &Identity,
        trust: &Trust,
        peer: NodeId,
        is_initiator: bool,
        handshake: PathId,
        now: u64,
    ) -> Result<Self> {
        Self::build(local, trust, peer, is_initiator, handshake, Mode::NeighborAuth, now)
    }

    /// 以已验证的授权证明和本机端点构造最小 Noise XX 会话；不读取成员表或治理副本。
    pub fn new_authorized(
        local: &Identity,
        local_endpoint: crate::authorization::Endpoint,
        proof: &crate::authorization::VerifiedProof,
        is_initiator: bool,
        handshake: PathId,
        wall: u64,
    ) -> Result<Self> {
        let network = proof.network();
        local_endpoint.validate(network)?;
        if local_endpoint.subject().public() != local.public()
            || local_endpoint.noise() != local.noise_public()
            || network == [0; 6]
        {
            return Err(Error::Invalid("AUTHORIZED_HANDSHAKE_IDENTITY"));
        }
        let (expected, peer) = if is_initiator {
            (proof.initiator(), proof.target())
        } else {
            (proof.target(), proof.initiator())
        };
        if local_endpoint != expected || peer == local_endpoint {
            return Err(Error::Invalid("AUTHORIZED_HANDSHAKE_DIRECTION"));
        }
        let peer_id = node_id(&peer.subject().public());
        let mut state = Self::build_scoped(
            local,
            (SessionScope::Authorized(network), network),
            (peer_id, is_initiator),
            handshake,
            Mode::EndToEnd,
            wall,
        )?;
        state.authorized_peer = Some((peer.subject().public(), peer.noise()));
        Ok(state)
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
        let certificate_not_before =
            u64::from_be_bytes(certificate[70..78].try_into().expect("fixed certificate length"));
        let certificate_expires = u64::from_be_bytes(certificate[78..86].try_into().expect("fixed certificate length"));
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
            authorized_peer: None,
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

    /// 读取授权会话握手消息：证书必须精确绑定构造握手时已验证证明中的主体公钥和 Noise 静态公钥。
    pub fn read_authorized(&mut self, message: &[u8], now: u64) -> Result<()> {
        let Some((peer_public, peer_noise)) = self.authorized_peer else {
            return Err(Error::Invalid("BAD_AUTHORIZED_SIGNAL"));
        };
        let SessionScope::Authorized(network) = self.scope else {
            return Err(Error::Invalid("BAD_AUTHORIZED_SIGNAL"));
        };
        if peer_public == [0; 32] || peer_noise == [0; 32] || self.mode != Mode::EndToEnd {
            return Err(Error::Invalid("BAD_AUTHORIZED_SIGNAL"));
        }
        let peer = node_id(&peer_public);
        self.read_payload(message, |certificate, expected, remote| {
            if expected != peer || remote != peer_noise {
                return Err(Error::Invalid("AUTHORIZED_IDENTITY_MISMATCH"));
            }
            crate::identity::verify_certificate(certificate, network, remote, now, |public, input, signature| {
                if *public != peer_public {
                    return Err(Error::Invalid("AUTHORIZED_IDENTITY_MISMATCH"));
                }
                crate::identity::verify_signature(public, input, signature)
            })
        })
    }

    fn read_payload(&mut self, message: &[u8], verify: impl FnOnce(&[u8], NodeId, &[u8]) -> Result<u64>) -> Result<()> {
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
                }
                .into());
            }
            let certificate = &payload[4..4 + certificate_len];
            let verified_until = verify(certificate, expected, remote)?;
            // 时间下界来自已验签的 identity certificate。
            self.peer_certificate_not_before = Some(u64::from_be_bytes(
                certificate[70..78].try_into().expect("checked certificate length"),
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
                let boot: [u8; 16] = payload[offset + 1..n].try_into().expect("checked boot length");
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
        if !self.noise.is_handshake_finished() || self.peer_verified_until.is_none() || self.mode != mode {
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
        let (forward, reverse) = hop::derive_scoped(self.scope, self.initiator, self.responder, &hash, ci, cr)?;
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
        let (send, recv) = if direction == 0 { (i_key, r_key) } else { (r_key, i_key) };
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
    send: Arc<DataKey>,
    aad: DataAad,
}

enum SealPlan {
    Whole(Vec<u8>),
    Fragments(Vec<(u8, Vec<u8>)>),
}

impl SealPacket {
    pub fn seal(self) -> Result<Vec<Vec<u8>>> {
        let Self {
            plan,
            first,
            label,
            ttl,
            send,
            aad,
        } = self;
        match plan {
            SealPlan::Whole(frame) => {
                let header = DataHeader {
                    ttl,
                    label,
                    counter: first,
                };
                Ok(vec![aad.seal_frame(&send, frame, bee_wire::DATA_PREFIX, header)?])
            }
            SealPlan::Fragments(plan) => {
                let mut frames = Vec::with_capacity(plan.len());
                for (i, (prefix, mut frame)) in plan.into_iter().enumerate() {
                    if prefix == bee_wire::fragment::DATA_PREFIX {
                        frame[HEADER_LEN..HEADER_LEN + 8].copy_from_slice(&first.to_be_bytes());
                    }
                    let header = DataHeader {
                        ttl,
                        label,
                        counter: first + i as u64,
                    };
                    frames.push(aad.seal_frame(&send, frame, prefix, header)?);
                }
                Ok(frames)
            }
        }
    }
}

impl DataAad {
    fn seal(&self, key: &DataKey, payload: &[u8], prefix: u8, header: DataHeader, hop_auth: bool) -> Result<Vec<u8>> {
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

    fn seal_frame(&self, key: &DataKey, mut frame: Vec<u8>, prefix: u8, header: DataHeader) -> Result<Vec<u8>> {
        frame[..HEADER_LEN].copy_from_slice(&header.encode_with_prefix(prefix)?);
        self.seal_buffer(key, &mut frame, prefix, header.counter)?;
        Ok(frame)
    }

    fn seal_buffer(&self, key: &DataKey, out: &mut Vec<u8>, prefix: u8, counter: u64) -> Result<()> {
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
        CheckedFrame { frame: self, opened }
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
        if !Arc::ptr_eq(&frame.hop, key) || frame.path != path || frame.generation != generation || frame.wire != wire {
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
    GuestRelay(Vec<u8>),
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
        let tag = self.multicast_send.seal(counter, &aad, &mut encrypted[..])?;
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
        if self.fragmentation.is_some_and(|old| old != fragmentation) || self.bench.is_some_and(|old| old != bench) {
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
        now.saturating_sub(self.born) >= REKEY_SECS || self.counter.load(Ordering::Relaxed) >= REKEY_PACKETS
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

    fn seal(&self, payload: &[u8], prefix: u8, counter: u64, label: u16, ttl: u8, hop_auth: bool) -> Result<Vec<u8>> {
        self.aad.seal(
            &self.send,
            payload,
            prefix,
            DataHeader { ttl, label, counter },
            hop_auth,
        )
    }

    /// All paths borrow the same Session; there are no per-Path nonce counters.
    pub fn encrypt(&self, packet: &[u8], label: u16, ttl: u8, now: u64) -> Result<Vec<u8>> {
        validate_ip(packet)?;
        self.seal(packet, bee_wire::DATA_PREFIX, self.reserve(1, now)?, label, ttl, false)
    }

    fn whole_packet_fits(packet: &[u8], frame_budget: usize, hop_auth: bool) -> bool {
        let overhead = HEADER_LEN + bee_wire::TAG_LEN + if hop_auth { bee_wire::HOP_TAG_LEN } else { 0 };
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
            let capacity =
                HEADER_LEN + packet.len() + bee_wire::TAG_LEN + if hop_auth { bee_wire::HOP_TAG_LEN } else { 0 };
            let mut frame = Vec::with_capacity(capacity);
            frame.resize(HEADER_LEN, 0);
            frame.extend_from_slice(packet);
            (SealPlan::Whole(frame), 1)
        } else {
            let plan = crate::packetizer::packetize_for_seal(packet, frame_budget, hop_auth, 0)?;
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
            send: Arc::clone(&self.send),
            aad: self.aad,
        })
    }

    /// 同网 Guest 中继使用独立的非 IP 载荷和既有 Member 帧。分段由调用方完成。
    pub fn prepare_guest_relay(
        &self,
        payload: &[u8],
        label: u16,
        ttl: u8,
        budget: usize,
        now: u64,
    ) -> Result<SealPacket> {
        if !payload.starts_with(b"\xf1GR1") || !Self::whole_packet_fits(payload, budget, true) {
            return Err(Error::Invalid("GUEST_RELAY_FRAME"));
        }
        let mut frame = vec![0; HEADER_LEN];
        frame.extend_from_slice(payload);
        Ok(SealPacket {
            plan: SealPlan::Whole(frame),
            first: self.reserve(1, now)?,
            label,
            ttl,
            send: Arc::clone(&self.send),
            aad: self.aad,
        })
    }

    /// Bench frames reuse the same `0x11` frame, Counter range and AEAD as IP.
    /// Never fragmented: one message, one frame, so TTL/Label/HopTag behaviour is unchanged.
    pub fn encrypt_bench(&self, message: &BenchMessage, label: u16, ttl: u8, now: u64) -> Result<Vec<u8>> {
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
            E2ePayload::GuestRelay(_) => Err(Error::Invalid("GUEST_RELAY_NOT_A_PACKET")),
            E2ePayload::Bench(_) => Err(Error::Invalid("BENCH_NOT_A_PACKET")),
        }
    }

    /// 预检只用于减少无效计算；正式提交仍会核对同一密钥、完整密文和当前窗口。
    pub fn prepare_open(&self, wire: &[u8], path: PathId, generation: u32, hop: &Arc<HopKey>) -> Option<OpenFrame> {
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

    pub fn decrypt_checked(&mut self, frame: &[u8], checked: Option<CheckedFrame>) -> Result<E2ePayload> {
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
            return Ok(E2ePayload::Fragment(AuthenticatedFragment::decode(&plaintext)?));
        }
        if plaintext.starts_with(b"\xf1GR1") {
            return Ok(E2ePayload::GuestRelay(plaintext));
        }
        // A Bench first byte cannot be a legal inner packet, so this test has no
        // false positive; refusing it here names the missing capability.
        if bee_wire::bench::is_bench(&plaintext) {
            if !self.bench_enabled() {
                return Err(Error::Rpc(RpcFailure::BenchUnsupported));
            }
            return Ok(E2ePayload::Bench(BenchMessage::decode(&plaintext)?));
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
            if ihl >= 20 && ihl <= packet.len() && u16::from_be_bytes([packet[2], packet[3]]) as usize == packet.len() {
                return Ok(());
            }
        }
        Some(6) if packet.len() >= 40 && 40 + u16::from_be_bytes([packet[4], packet[5]]) as usize == packet.len() => {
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
        let sealed = std::thread::spawn(move || first.seal().unwrap()).join().unwrap();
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
            .encrypt(&data_key::nonce(0).into(), Payload { msg: &ip(), aad: &aad })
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
        assert!(matches!(rx.decrypt_checked(&data, Some(first)), Ok(E2ePayload::Packet(p)) if p == ip()));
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
            assert_eq!((session.fragmentation, session.bench), (fragmentation, bench));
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
                        assert_eq!((session.fragmentation, session.bench), (old_fragmentation, old_bench));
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
        let body = b"\xf1GR1guest-relay";
        let relay = a
            .prepare_guest_relay(body, 100, 8, 1200, 0)
            .unwrap()
            .seal()
            .unwrap()
            .remove(0);
        assert_eq!(DataHeader::decode(&relay).unwrap().counter, 2);
        assert!(matches!(b.decrypt_e2e(&relay), Ok(E2ePayload::GuestRelay(bytes)) if bytes == body));
        assert!(b.decrypt_e2e(&relay).is_err());
        assert!(a.prepare_guest_relay(&p, 100, 8, 1200, 0).is_err());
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
            handles.into_iter().map(|h| h.join().unwrap()).collect::<Vec<_>>()
        });
        let counters: std::collections::BTreeSet<_> =
            packets.iter().map(|p| DataHeader::decode(p).unwrap().counter).collect();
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
            assert_eq!(i.read(&step, &trust, now).is_ok(), offset == FUTURE_ISSUE_SKEW_SECS);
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
            hex(&i.aad.encode(bee_wire::fragment::DATA_PREFIX, i.aad.send_direction)),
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
        assert_eq!(frames.iter().map(|f| f.len() + 16).collect::<Vec<_>>(), [1200, 192]);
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
            assert_eq!(assembler.resources(), if index == 1 { (0, 0) } else { (1, 1280) });
            let Decrypted::Fragment(fragment) = b.decrypt_data(&frames[index]).unwrap() else {
                panic!("expected fragment")
            };
            let result = assembler.insert([1; 32], b.epoch, fragment, 0).unwrap();
            assert_eq!(result, if index == 0 { Some(packet.clone()) } else { None });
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
        assert_eq!(DataHeader::decode(&last).unwrap().counter, REKEY_PACKETS - 1);
        assert!(a.encrypt(&tests::ip(), 1, 8, 0).is_err());
        assert!(a.encrypt_packet(&ipv6(1280), 1, 8, 1200, true, REKEY_SECS).is_err());
    }
    #[test]
    fn simultaneous_paths_reserve_disjoint_whole_packet_counter_ranges() {
        let (a, _) = capable_pair();
        let counters = std::thread::scope(|scope| {
            let handles: Vec<_> = (1..=16)
                .map(|label| {
                    let a = &a;
                    scope.spawn(move || a.encrypt_packet(&ipv6(1280), label, 8, 1200, true, 0).unwrap())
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
