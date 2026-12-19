//! Bounded, Guest-only signed protocol engine; no transport, admission gate or durable ledger.
//!
//! The host must remint `VerifiedGuestContext` before **every** operation. Snapshots do
//! not independently learn revocations. Before `accept`, the host MUST have checked
//! Cookie (including source/transport tuple), source/prefix/signature budgets, the
//! outer signature, and full current Grant/Consent authorization. `accept` is not an
//! admission gate and must never be called from the ordinary Member admission path.
//! The host verifies COOK Retry outside this engine before calling `apply_retry`.
//!
//! Both roles own only one cap. The Guest initiates both independent Noise exchanges,
//! including for member-to-guest business permission. Replies are not new business
//! permission. The host owns mapping collision checks, rate/admission limits and the
//! durable byte ledger; charge before sending and before delivering `take_received`
//! packets to TUN. Reconnecting this engine must NOT reset that ledger.
//!
//! Call `close` before dropping an engine (including on transport failure). There is
//! deliberately no Drop cleanup: the process-wide Labels allocator is borrowed, not
//! owned here. Retirement revokes only this engine's incoming label, never another cap.
//!
//! A frame or packet that fails only its own bounded checks - malformed, bad MAC/AEAD,
//! replay, oversize, leaf-filtered, or refused by a full local queue - is dropped by
//! itself and never retires the engine, so kernel TCP keeps retransmitting. Only lost
//! authorization, path or binding state, an explicit RELEASE/ABORT and `close` revoke
//! the owned label. A stale authorization snapshot is neither: the operation fails
//! with `GUEST_CONTEXT_STALE` or `GUEST_CONTEXT_MANAGEMENT_STALE`, keeps every
//! resource and expects the host to remint (`Link::needs_reauth`).
use super::{
    Kind, Record,
    channel::{
        GuestHandshake, GuestIngress, GuestNeighborSession, GuestSession, VerifiedGuestContext,
    },
    grant::{Capability, Consent, Grant, guest_service_id},
    guest_control,
    leaf::{Endpoint, Guard},
};
use crate::{
    Error, NetworkId, NodeId, PathId, Result, RpcFailure,
    control::{ControlReplay, ControlSender, Envelope, IngressMode, Payload, Request, SessionMode},
    identity::{Identity, node_id},
    label::{Action, Binding, Labels, State},
    random,
};
use bee_wire::guest::Admission;
use std::collections::VecDeque;

const OUT_MAX: usize = 64;
const IP_MAX: usize = 32;
const LEASE: u16 = 5;
const REFRESH_MS: u64 = 2_000;

/// All mutable process-wide resources used by an operation. Times are explicit:
/// `wall` is UNIX seconds and `now_ms` is monotonic milliseconds.
pub struct Env<'a> {
    pub identity: &'a Identity,
    pub sender: &'a mut ControlSender,
    pub labels: &'a mut Labels,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Selection {
    network: NetworkId,
    grant: [u8; 32],
    index: usize,
    guest_public: [u8; 32],
    member_public: [u8; 32],
    consent: Option<[u8; 32]>,
    cap: Capability,
}
impl Selection {
    fn of(ctx: &VerifiedGuestContext) -> Self {
        Self {
            network: ctx.network_id(),
            grant: ctx.grant_id(),
            index: ctx.cap_index(),
            guest_public: ctx.guest_public(),
            member_public: ctx.member_public(),
            consent: ctx.consent_id(),
            cap: ctx.capability(),
        }
    }
    fn admission(&self, admission: &Admission, wall: u64) -> Result<()> {
        if admission.grant_id != self.grant || usize::from(admission.cap_index) != self.index {
            return Err(Error::Service(
                crate::ServiceError::GuestLinkAdmissionBinding,
            ));
        }
        let record = Record::decode(&admission.grant)?;
        // The context commits the ID of the verified signed record (signature included).
        record.check_time(wall)?;
        let grant = Grant::decode_body(&record.body, self.network)?;
        if record.claims.kind != Kind::GuestGrant
            || record.id()? != self.grant
            || grant.guest_public != self.guest_public
            || grant.capabilities.get(self.index) != Some(&self.cap)
            || node_id(&self.member_public) != self.cap.member
        {
            return Err(Error::Service(crate::ServiceError::GuestLinkGrantBinding));
        }
        match (&admission.consent, self.consent, self.cap.direction) {
            (None, None, 2) => Ok(()),
            (Some(bytes), Some(id), 3) => {
                let record = Record::decode(bytes)?;
                record.check_time(wall)?;
                let consent = Consent::decode_body(&record.body)?;
                if record.claims.kind != Kind::GuestConsent
                    || record.id()? != id
                    || record.origin != self.guest_public
                    || consent.grant != self.grant
                    || consent.member != self.cap.member
                    || consent.port != self.cap.port
                    || guest_service_id(self.network, &grant.guest_id, &consent.local_service)
                        != self.cap.resource
                {
                    return Err(Error::Service(crate::ServiceError::GuestLinkConsentBinding));
                }
                Ok(())
            }
            _ => Err(Error::Service(
                crate::ServiceError::GuestLinkConsentRequired,
            )),
        }
    }
}

struct Exchange {
    id: PathId,
    mode: SessionMode,
    expected_step: u8,
    crypto: GuestHandshake,
}
struct SendPath {
    id: PathId,
    request: PathId,
    label: u16,
    // 0: requested, 1: committed, 2: peer READY verified.
    stage: u8,
    until: u64,
    refresh_at: u64,
    refreshing: bool,
}
struct ReceivePath {
    id: PathId,
    request: PathId,
    label: u16,
    active: bool,
    until: u64,
    ingress: GuestIngress,
}

/// One bounded, isolated Guest/cap protocol instance. No raw crypto is public.
pub struct Link {
    selection: Selection,
    admission: Admission,
    endpoint: Endpoint,
    local: NodeId,
    peer: NodeId,
    exchange: Option<Exchange>,
    first_noise: Option<[u8; 32]>,
    neighbor_id: PathId,
    session_id: PathId,
    neighbor: Option<GuestNeighborSession>,
    session: Option<GuestSession>,
    neighbor_ready: bool,
    session_ready: bool,
    send_path: Option<SendPath>,
    receive_path: Option<ReceivePath>,
    replay: ControlReplay,
    guard: Guard,
    outgoing: VecDeque<Vec<u8>>,
    received: VecDeque<Vec<u8>>,
    closed: bool,
    last_ms: u64,
    last_wall: u64,
}
impl Link {
    /// Starts NeighborAuth with zero Cookie and caches the single Noise XX S1 write.
    pub fn initiate(
        env: &mut Env<'_>,
        ctx: &VerifiedGuestContext,
        admission: Admission,
        wall: u64,
        now_ms: u64,
    ) -> Result<Self> {
        let mut link = Self::new(env, ctx, admission, Endpoint::Guest, wall, now_ms)?;
        link.start(env, ctx, SessionMode::NeighborAuth, wall, now_ms)?;
        Ok(link)
    }

    /// HARD PRECONDITION: the host completed the Cookie/source/prefix/outer-signature
    /// gate and full Grant/Consent authorization for this exact S1 before calling.
    /// No Noise allocation should be reachable before that host gate succeeds.
    pub fn accept(
        env: &mut Env<'_>,
        ctx: &VerifiedGuestContext,
        admission: Admission,
        first: &[u8],
        wall: u64,
        now_ms: u64,
    ) -> Result<Self> {
        let mut link = Self::new(env, ctx, admission, Endpoint::Member, wall, now_ms)?;
        link.handle_control(env, ctx, first, wall, now_ms)?;
        if link.exchange.is_none() {
            // The first frame must authenticate into the responder handshake; a frame-local
            // drop leaves no exchange to accept.
            link.retire(env.labels, now_ms);
            return Err(Error::Service(crate::ServiceError::GuestLinkAcceptRefused));
        }
        Ok(link)
    }

    /// Start from the exact outer signature already checked by the host's initial gate.
    pub fn accept_verified(
        env: &mut Env<'_>,
        ctx: &VerifiedGuestContext,
        first: guest_control::VerifiedInitial,
        wall: u64,
        now: u64,
    ) -> Result<Self> {
        let mut link = Self::new(env, ctx, first.admission, Endpoint::Member, wall, now)?;
        if first.network != link.selection.network
            || first.envelope.expires <= wall
            || first.envelope.issued > wall.saturating_add(crate::control::FUTURE_ISSUE_SKEW_SECS)
            || !matches!(
                first.envelope.payload,
                Payload::Signal {
                    mode: SessionMode::NeighborAuth,
                    step: 1,
                    ..
                }
            )
            || first.envelope.origin != link.peer
            || first.envelope.recipient != link.local
            || !link.replay.check(&first.envelope, &first.frame, wall)?
        {
            return Err(Error::Service(crate::ServiceError::GuestLinkAcceptRefused));
        }
        link.dispatch(env, ctx, first.envelope, true, wall, now)?;
        if link.exchange.is_none() {
            return Err(Error::Service(crate::ServiceError::GuestLinkAcceptRefused));
        }
        Ok(link)
    }

    /// Noise static-key proof has completed, independently of path or DATA readiness.
    pub fn neighbor_authenticated(&self) -> bool {
        self.neighbor.is_some() && !self.closed
    }

    fn new(
        env: &Env<'_>,
        ctx: &VerifiedGuestContext,
        admission: Admission,
        endpoint: Endpoint,
        wall: u64,
        now_ms: u64,
    ) -> Result<Self> {
        ctx.leaf_check(wall, now_ms)?;
        let selection = Selection::of(ctx);
        selection.admission(&admission, wall)?;
        let (local_public, peer_public) = match endpoint {
            Endpoint::Guest => (selection.guest_public, selection.member_public),
            Endpoint::Member => (selection.member_public, selection.guest_public),
        };
        if env.identity.public() != local_public {
            return Err(Error::Service(crate::ServiceError::GuestLinkLocalIdentity));
        }
        Ok(Self {
            selection,
            admission,
            endpoint,
            local: node_id(&local_public),
            peer: node_id(&peer_public),
            exchange: None,
            first_noise: None,
            neighbor_id: [0; 16],
            session_id: [0; 16],
            neighbor: None,
            session: None,
            neighbor_ready: false,
            session_ready: false,
            send_path: None,
            receive_path: None,
            replay: ControlReplay::default(),
            guard: Guard::new(ctx)?,
            outgoing: VecDeque::new(),
            received: VecDeque::new(),
            closed: false,
            last_ms: now_ms,
            last_wall: wall,
        })
    }

    fn check(
        &mut self,
        env: &Env<'_>,
        ctx: &VerifiedGuestContext,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        ctx.leaf_check(wall, now)?;
        if Selection::of(ctx) != self.selection || env.identity.id() != self.local {
            return Err(Error::Service(crate::ServiceError::GuestLinkContextBinding));
        }
        if self.closed {
            return Err(Error::Service(crate::ServiceError::GuestLinkClosed));
        }
        if now < self.last_ms || wall < self.last_wall {
            return Err(Error::Service(crate::ServiceError::GuestLinkClockRollback));
        }
        self.last_ms = now;
        self.last_wall = wall;
        if self.send_path.as_ref().is_some_and(|p| now >= p.until)
            || self.receive_path.as_ref().is_some_and(|p| now >= p.until)
        {
            return Err(Error::Service(crate::ServiceError::GuestLinkLeaseExpired));
        }
        Ok(())
    }

    /// Retires only when this operation lost authorization, a path or a binding. A stale
    /// authorization snapshot is recoverable: the host remints and retries the same engine.
    fn finish<T>(&mut self, env: &mut Env<'_>, now: u64, result: Result<T>) -> Result<T> {
        if let Err(error) = &result
            && !stale(error)
            && !self.closed
        {
            self.retire(env.labels, now);
        }
        result
    }
    fn retire(&mut self, labels: &mut Labels, now: u64) {
        if let Some(path) = self.receive_path.take()
            && labels.get(path.label).is_ok_and(|binding| {
                binding.scope == crate::SessionScope::Member(self.selection.network)
                    && binding.path == path.id
                    && binding.generation == 1
                    && binding.ingress == self.peer
            })
        {
            let _ = labels.revoke_ms(path.label, now);
        }
        self.closed = true;
        self.exchange = None;
        self.first_noise = None;
        self.neighbor = None;
        self.session = None;
        self.send_path = None;
        self.outgoing.clear();
        self.received.clear();
    }
    fn enqueue(&mut self, frame: Vec<u8>) -> Result<()> {
        if self.outgoing.len() >= OUT_MAX || frame.len() > guest_control::FRAME_MAX {
            return Err(Error::Service(crate::ServiceError::GuestLinkOutgoingLimit));
        }
        self.outgoing.push_back(frame);
        Ok(())
    }
    fn emit(&mut self, env: &mut Env<'_>, payload: Payload, wall: u64) -> Result<PathId> {
        if self.outgoing.len() >= OUT_MAX {
            return Err(Error::Service(crate::ServiceError::GuestLinkOutgoingLimit));
        }
        let admission =
            matches!(payload, Payload::Signal { step: 1, .. }).then_some(&self.admission);
        let frame = env.sender.encode_guest(
            env.identity,
            self.selection.network,
            self.peer,
            &payload,
            admission,
            wall,
        )?;
        let id = frame[9..25].try_into().expect("encoded envelope header");
        self.enqueue(frame)?;
        Ok(id)
    }

    fn start(
        &mut self,
        env: &mut Env<'_>,
        ctx: &VerifiedGuestContext,
        mode: SessionMode,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if self.endpoint != Endpoint::Guest || self.exchange.is_some() {
            return Err(Error::Service(crate::ServiceError::GuestLinkInitiatorPhase));
        }
        let id = new_id()?;
        if id == self.neighbor_id {
            return Err(Error::Service(
                crate::ServiceError::GuestLinkHandshakeIdReuse,
            ));
        }
        let mut crypto = match mode {
            SessionMode::NeighborAuth => {
                GuestHandshake::new_neighbor(env.identity, ctx, true, id, wall, now)?
            }
            SessionMode::EndToEnd => GuestHandshake::new(env.identity, ctx, true, id, wall, now)?,
            SessionMode::Peering => {
                return Err(Error::Rpc(crate::RpcFailure::GuestPeeringForbidden));
            }
        };
        let noise = crypto.write(ctx, wall, now)?;
        if noise.len() != 32 {
            return Err(Error::Invalid("GUEST_LINK_INITIAL_NOISE_LENGTH"));
        }
        match mode {
            SessionMode::NeighborAuth => {
                self.neighbor_id = id;
                self.first_noise = Some(noise.as_slice().try_into().expect("checked Noise length"));
            }
            SessionMode::EndToEnd => self.session_id = id,
            SessionMode::Peering => unreachable!("guest mode checked"),
        }
        self.exchange = Some(Exchange {
            id,
            mode,
            expected_step: 2,
            crypto,
        });
        self.emit(
            env,
            Payload::Signal {
                mode,
                id,
                step: 1,
                cookie: [0; 16],
                noise,
                ticket: None,
            },
            wall,
        )?;
        Ok(())
    }

    /// The parent has already authenticated COOK Retry and its transport tuple.
    /// Re-signs the cached S1 with a fresh outer ID/sequence, never writes Noise twice.
    pub fn apply_retry(
        &mut self,
        env: &mut Env<'_>,
        ctx: &VerifiedGuestContext,
        cookie: [u8; 16],
        wall: u64,
        now_ms: u64,
    ) -> Result<()> {
        let result = (|| {
            self.check(env, ctx, wall, now_ms)?;
            let exchange = self
                .exchange
                .as_ref()
                .ok_or(Error::Service(crate::ServiceError::GuestLinkRetryPhase))?;
            if self.endpoint != Endpoint::Guest
                || exchange.mode != SessionMode::NeighborAuth
                || exchange.expected_step != 2
                || cookie == [0; 16]
            {
                return Err(Error::Service(crate::ServiceError::GuestLinkRetryPhase));
            }
            let id = exchange.id;
            let noise = self
                .first_noise
                .ok_or(Error::Service(crate::ServiceError::GuestLinkRetryPhase))?;
            self.emit(
                env,
                Payload::Signal {
                    mode: SessionMode::NeighborAuth,
                    id,
                    step: 1,
                    cookie,
                    noise: noise.to_vec(),
                    ticket: None,
                },
                wall,
            )?;
            Ok(())
        })();
        self.finish(env, now_ms, result)
    }

    /// A frame that fails decoding, signature/expiry or replay inspection is dropped before
    /// dispatch and never retires the engine; a frame that passes them and then contradicts
    /// current authorization, path or binding state still does.
    pub fn handle_control(
        &mut self,
        env: &mut Env<'_>,
        ctx: &VerifiedGuestContext,
        frame: &[u8],
        wall: u64,
        now_ms: u64,
    ) -> Result<()> {
        self.control_frame(env, ctx, frame, wall, now_ms)
            .map(|_| ())
    }

    /// Internal form that also reports whether the frame was accepted or dropped locally.
    fn control_frame(
        &mut self,
        env: &mut Env<'_>,
        ctx: &VerifiedGuestContext,
        frame: &[u8],
        wall: u64,
        now_ms: u64,
    ) -> Result<bool> {
        self.handle_control_if(env, ctx, frame, wall, now_ms, || Ok(()), || Ok(()))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_control_if(
        &mut self,
        env: &mut Env<'_>,
        ctx: &VerifiedGuestContext,
        frame: &[u8],
        wall: u64,
        now_ms: u64,
        before_verify: impl FnOnce() -> Result<()>,
        after_verify: impl FnOnce() -> Result<()>,
    ) -> Result<bool> {
        let result = (|| {
            self.check(env, ctx, wall, now_ms)?;
            let expected = match self.endpoint {
                Endpoint::Guest => self.selection.member_public,
                Endpoint::Member => self.selection.guest_public,
            };
            let decoded = guest_control::decode_if(
                frame,
                self.selection.network,
                expected,
                self.local,
                wall,
                before_verify,
            );
            let Ok((envelope, admission)) = decoded else {
                // A frame is not authenticated into any link state before dispatch, so
                // its decoding refusal only drops the frame.
                return Ok(false);
            };
            let fresh = match self.replay.check(&envelope, frame, wall) {
                Ok(fresh) => fresh,
                // Replay-table refusals are frame-local; retransmissions stay inert.
                Err(_) => return Ok(false),
            };
            if !fresh {
                return Ok(false);
            }
            if let Some(ref admission) = admission {
                self.selection.admission(admission, wall)?;
                if *admission != self.admission {
                    return Err(Error::Service(
                        crate::ServiceError::GuestLinkChangedAdmission,
                    ));
                }
            }
            if after_verify().is_err() {
                self.replay.forget(&envelope);
                return Ok(false);
            }
            self.dispatch(env, ctx, envelope, admission.is_some(), wall, now_ms)?;
            Ok(true)
        })();
        self.finish(env, now_ms, result)
    }

    fn dispatch(
        &mut self,
        env: &mut Env<'_>,
        ctx: &VerifiedGuestContext,
        envelope: Envelope,
        attached: bool,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        match envelope.payload {
            Payload::Signal {
                mode,
                id,
                step,
                cookie,
                noise,
                ticket: None,
            } => {
                if attached != (step == 1) || id == [0; 16] || (step != 1 && cookie != [0; 16]) {
                    return Err(Error::Service(
                        crate::ServiceError::GuestLinkSignalAttachment,
                    ));
                }
                self.signal(env, ctx, mode, id, step, cookie, &noise, wall, now)
            }
            Payload::SessionReady {
                id,
                epoch,
                hash,
                data_version: 1,
                control_version: 1,
                fragmentation: false,
            } if !attached => {
                if id == self.neighbor_id && !self.neighbor_ready {
                    let neighbor = self
                        .neighbor
                        .as_ref()
                        .ok_or(Error::Service(crate::ServiceError::GuestLinkReadyPhase))?;
                    if neighbor.epoch() != epoch || neighbor.hash() != hash {
                        return Err(Error::Service(crate::ServiceError::GuestLinkReadyBinding));
                    }
                    self.neighbor_ready = true;
                    if self.endpoint == Endpoint::Guest {
                        self.start(env, ctx, SessionMode::EndToEnd, wall, now)?;
                    }
                    Ok(())
                } else if id == self.session_id && id != [0; 16] && !self.session_ready {
                    let session = self
                        .session
                        .as_ref()
                        .ok_or(Error::Service(crate::ServiceError::GuestLinkReadyPhase))?;
                    if session.epoch() != epoch || session.hash() != hash || !self.neighbor_ready {
                        return Err(Error::Service(crate::ServiceError::GuestLinkReadyBinding));
                    }
                    self.session_ready = true;
                    self.request_path(env, wall, now)
                } else {
                    Err(Error::Service(crate::ServiceError::GuestLinkReadyPhase))
                }
            }
            payload if !attached && self.session_ready => {
                self.path_control(env, ctx, envelope.id, payload, wall, now)
            }
            _ => Err(Error::Service(crate::ServiceError::GuestLinkControlPhase)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn signal(
        &mut self,
        env: &mut Env<'_>,
        ctx: &VerifiedGuestContext,
        mode: SessionMode,
        id: PathId,
        step: u8,
        cookie: [u8; 16],
        noise: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if step == 1 {
            if self.endpoint != Endpoint::Member
                || self.exchange.is_some()
                || noise.len() != 32
                || match mode {
                    SessionMode::NeighborAuth => {
                        self.neighbor_id != [0; 16] || self.neighbor.is_some() || cookie == [0; 16]
                    }
                    SessionMode::EndToEnd => {
                        !self.neighbor_ready
                            || self.session_id != [0; 16]
                            || id == self.neighbor_id
                            || cookie != [0; 16]
                    }
                    SessionMode::Peering => true,
                }
            {
                return Err(Error::Service(crate::ServiceError::GuestLinkSignalPhase));
            }
            let mut crypto = match mode {
                SessionMode::NeighborAuth => {
                    GuestHandshake::new_neighbor(env.identity, ctx, false, id, wall, now)?
                }
                SessionMode::EndToEnd => {
                    GuestHandshake::new(env.identity, ctx, false, id, wall, now)?
                }
                SessionMode::Peering => {
                    return Err(Error::Rpc(crate::RpcFailure::GuestPeeringForbidden));
                }
            };
            crypto.read(noise, ctx, wall, now)?;
            let reply = crypto.write(ctx, wall, now)?;
            match mode {
                SessionMode::NeighborAuth => self.neighbor_id = id,
                SessionMode::EndToEnd => self.session_id = id,
                SessionMode::Peering => unreachable!("guest mode checked"),
            }
            self.exchange = Some(Exchange {
                id,
                mode,
                expected_step: 3,
                crypto,
            });
            self.emit(
                env,
                Payload::Signal {
                    mode,
                    id,
                    step: 2,
                    cookie: [0; 16],
                    noise: reply,
                    ticket: None,
                },
                wall,
            )?;
            return Ok(());
        }
        let mut exchange = self
            .exchange
            .take()
            .ok_or(Error::Service(crate::ServiceError::GuestLinkSignalPhase))?;
        if exchange.id != id
            || exchange.mode != mode
            || exchange.expected_step != step
            || (self.endpoint == Endpoint::Guest && step != 2)
            || (self.endpoint == Endpoint::Member && step != 3)
        {
            return Err(Error::Service(crate::ServiceError::GuestLinkSignalPhase));
        }
        exchange.crypto.read(noise, ctx, wall, now)?;
        if step == 2 {
            let reply = exchange.crypto.write(ctx, wall, now)?;
            self.emit(
                env,
                Payload::Signal {
                    mode,
                    id,
                    step: 3,
                    cookie: [0; 16],
                    noise: reply,
                    ticket: None,
                },
                wall,
            )?;
        }
        let (epoch, hash) = match mode {
            SessionMode::NeighborAuth => {
                let neighbor = exchange.crypto.finish_neighbor(ctx, wall, now)?;
                let facts = (neighbor.epoch(), neighbor.hash());
                self.neighbor = Some(neighbor);
                self.first_noise = None;
                facts
            }
            SessionMode::EndToEnd => {
                let session = exchange.crypto.finish(ctx, wall, now)?;
                let facts = (session.epoch(), session.hash());
                self.session = Some(session);
                facts
            }
            SessionMode::Peering => {
                return Err(Error::Rpc(crate::RpcFailure::GuestPeeringForbidden));
            }
        };
        self.emit(
            env,
            Payload::SessionReady {
                id,
                epoch,
                hash,
                data_version: 1,
                control_version: 1,
                fragmentation: false,
            },
            wall,
        )?;
        Ok(())
    }

    fn request_path(&mut self, env: &mut Env<'_>, wall: u64, now: u64) -> Result<()> {
        if self.send_path.is_some() {
            return Err(Error::Service(crate::ServiceError::GuestLinkPathExists));
        }
        let id = new_id()?;
        if self.receive_path.as_ref().is_some_and(|p| p.id == id) {
            return Err(Error::Service(crate::ServiceError::GuestLinkPathCollision));
        }
        let request = self.emit(
            env,
            Payload::Request(Request {
                path: id,
                generation: 1,
                epoch: self.session.as_ref().expect("ready session").epoch(),
                source: self.local,
                target: self.peer,
                hops: vec![self.local, self.peer],
                lease: LEASE,
                policy_hint: 0,
                frame_budget: bee_wire::DATA_FRAME_MAX as u16,
                family: 0,
            }),
            wall,
        )?;
        self.send_path = Some(SendPath {
            id,
            request,
            label: 0,
            stage: 0,
            until: now.saturating_add(5_000),
            refresh_at: now.saturating_add(REFRESH_MS),
            refreshing: false,
        });
        Ok(())
    }

    fn path_control(
        &mut self,
        env: &mut Env<'_>,
        ctx: &VerifiedGuestContext,
        message_id: PathId,
        payload: Payload,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        match payload {
            Payload::Request(request) => {
                if self.receive_path.is_some()
                    || request.path == [0; 16]
                    || request.generation != 1
                    || request.lease != LEASE
                    || request.epoch != self.session.as_ref().expect("ready session").epoch()
                    || request.source != self.peer
                    || request.target != self.local
                    || request.hops != [self.peer, self.local]
                    || request.policy_hint != 0
                    || request.frame_budget != 1472
                    || self
                        .send_path
                        .as_ref()
                        .is_some_and(|p| p.id == request.path)
                {
                    return Err(Error::Service(crate::ServiceError::GuestLinkRequestBinding));
                }
                let neighbor = self.neighbor.as_ref().expect("ready neighbor");
                let mode = IngressMode::HopAuth {
                    epoch: neighbor.epoch(),
                };
                let until = now.saturating_add(5_000);
                let label = env.labels.allocate(Binding::pending_ms(
                    self.selection.network,
                    request.path,
                    1,
                    self.peer,
                    Action::Deliver {
                        peer: self.peer,
                        epoch: request.epoch,
                    },
                    mode,
                    until,
                ))?;
                // Record ownership immediately so any subsequent failure can revoke it.
                let ingress = match neighbor.ingress(label, request.path, 1, ctx, wall, now) {
                    Ok(ingress) => ingress,
                    Err(error) => {
                        let _ = env.labels.revoke_ms(label, now);
                        return Err(error);
                    }
                };
                self.receive_path = Some(ReceivePath {
                    id: request.path,
                    request: message_id,
                    label,
                    active: false,
                    until,
                    ingress,
                });
                neighbor.authenticate_label(env.labels, label, request.epoch, ctx, wall, now)?;
                self.emit(
                    env,
                    Payload::Offer {
                        ingress: mode,
                        path: request.path,
                        index: 1,
                        label,
                        downstream: [0; 32],
                        downstream_label: 0,
                        generation: 1,
                        action: 1,
                        lease: LEASE,
                        capacity: None,
                    },
                    wall,
                )?;
                Ok(())
            }
            Payload::Offer {
                ingress,
                path,
                index: 1,
                label,
                downstream,
                downstream_label: 0,
                generation: 1,
                action: 1,
                lease: LEASE,
                capacity: _,
            } => {
                let send = self
                    .send_path
                    .as_mut()
                    .ok_or(Error::Service(crate::ServiceError::GuestLinkOfferPhase))?;
                if send.id != path
                    || send.stage != 0
                    || label == 0
                    || downstream != [0; 32]
                    || ingress
                        != (IngressMode::HopAuth {
                            epoch: self.neighbor.as_ref().expect("neighbor").epoch(),
                        })
                {
                    return Err(Error::Service(crate::ServiceError::GuestLinkOfferBinding));
                }
                send.label = label;
                send.stage = 1;
                self.emit(
                    env,
                    Payload::Commit {
                        path,
                        generation: 1,
                    },
                    wall,
                )?;
                Ok(())
            }
            Payload::Commit {
                path,
                generation: 1,
            } => {
                let receive = self
                    .receive_path
                    .as_mut()
                    .ok_or(Error::Service(crate::ServiceError::GuestLinkCommitPhase))?;
                if receive.id != path || receive.active || now >= receive.until {
                    return Err(Error::Service(crate::ServiceError::GuestLinkCommitBinding));
                }
                env.labels.activate_ms(receive.label, path, 1, now)?;
                receive.active = true;
                let request_id = receive.request;
                self.emit(
                    env,
                    Payload::Ready {
                        path,
                        generation: 1,
                        lease: LEASE,
                        request_id,
                    },
                    wall,
                )?;
                Ok(())
            }
            Payload::Ready {
                path,
                generation: 1,
                lease: LEASE,
                request_id,
            } => {
                let send = self
                    .send_path
                    .as_mut()
                    .ok_or(Error::Service(crate::ServiceError::GuestLinkPathReadyPhase))?;
                if send.id != path
                    || send.request != request_id
                    || !(send.stage == 1 || (send.stage == 2 && send.refreshing))
                    || now >= send.until
                {
                    return Err(Error::Service(
                        crate::ServiceError::GuestLinkPathReadyBinding,
                    ));
                }
                if send.refreshing {
                    // Base the renewed deadline on request send time, never ACK arrival.
                    send.until = send
                        .refresh_at
                        .saturating_sub(REFRESH_MS)
                        .saturating_add(u64::from(LEASE) * 1_000);
                }
                send.stage = 2;
                send.refreshing = false;
                Ok(())
            }
            Payload::Refresh {
                path,
                generation: 1,
                lease: LEASE,
            } => {
                let receive = self
                    .receive_path
                    .as_mut()
                    .ok_or(Error::Service(crate::ServiceError::GuestLinkRefreshPhase))?;
                if receive.id != path || !receive.active || now >= receive.until {
                    return Err(Error::Service(crate::ServiceError::GuestLinkRefreshBinding));
                }
                let until = now.saturating_add(5_000);
                env.labels.refresh_ms(receive.label, until, now)?;
                receive.until = until;
                let request_id = receive.request;
                self.emit(
                    env,
                    Payload::Ready {
                        path,
                        generation: 1,
                        lease: LEASE,
                        request_id,
                    },
                    wall,
                )?;
                Ok(())
            }
            Payload::Release {
                path,
                generation: 1,
            }
            | Payload::Abort {
                path,
                generation: 1,
                ..
            } => {
                if !self.send_path.as_ref().is_some_and(|p| p.id == path)
                    && !self.receive_path.as_ref().is_some_and(|p| p.id == path)
                {
                    return Err(Error::Service(crate::ServiceError::GuestLinkReleaseBinding));
                }
                self.retire(env.labels, now);
                Ok(())
            }
            _ => Err(Error::Service(
                crate::ServiceError::GuestLinkControlNotAllowed,
            )),
        }
    }

    /// Poll at least every two seconds, with a newly authorized context, even when IP is idle.
    /// Refresh keeps the existing reliable carrier alive without any private DATA format.
    pub fn tick(
        &mut self,
        env: &mut Env<'_>,
        ctx: &VerifiedGuestContext,
        wall: u64,
        now_ms: u64,
    ) -> Result<()> {
        let result = (|| {
            self.check(env, ctx, wall, now_ms)?;
            self.guard.expire(now_ms);
            if let Some(send) = self.send_path.as_mut()
                && send.stage == 2
                && !send.refreshing
                && now_ms >= send.refresh_at
            {
                let path = send.id;
                send.refreshing = true;
                send.refresh_at = now_ms.saturating_add(REFRESH_MS);
                // A refresh ACK is accepted only before the old deadline. Keep its
                // conservative deadline based on request transmission, not reply time.
                self.emit(
                    env,
                    Payload::Refresh {
                        path,
                        generation: 1,
                        lease: LEASE,
                    },
                    wall,
                )?;
            }
            Ok(())
        })();
        self.finish(env, now_ms, result)
    }

    /// A path is fully established once both Noise exchanges and both READY handshakes are
    /// done and neither local Path deadline has passed.
    fn established(&self, now: u64) -> bool {
        !self.closed
            && self.neighbor_ready
            && self.session_ready
            && self
                .send_path
                .as_ref()
                .is_some_and(|p| p.stage == 2 && now < p.until)
            && self
                .receive_path
                .as_ref()
                .is_some_and(|p| p.active && now < p.until)
    }

    /// The process-wide Label still carries this engine's exact active Deliver binding.
    fn label_bound(&self, labels: &Labels, now: u64) -> bool {
        let (Some(session), Some(neighbor)) = (&self.session, &self.neighbor) else {
            return false;
        };
        self.receive_path.as_ref().is_some_and(|p| {
            labels.get(p.label).is_ok_and(|b| {
                b.state == State::Active
                    && b.lease_until_ms() > now
                    && b.path == p.id
                    && b.generation == 1
                    && b.scope == crate::SessionScope::Member(self.selection.network)
                    && b.ingress == self.peer
                    && b.action
                        == (Action::Deliver {
                            peer: self.peer,
                            epoch: session.epoch(),
                        })
                    && b.mode
                        == (IngressMode::HopAuth {
                            epoch: neighbor.epoch(),
                        })
            })
        })
    }

    fn finish_data<T>(&mut self, env: &mut Env<'_>, now: u64, result: Result<T>) -> Result<T> {
        if let Err(error) = &result
            && channel_lost(error)
            && !stale(error)
        {
            self.retire(env.labels, now);
        }
        result
    }

    pub fn ready(
        &mut self,
        env: &mut Env<'_>,
        ctx: &VerifiedGuestContext,
        wall: u64,
        now_ms: u64,
    ) -> Result<bool> {
        let result = self.check(env, ctx, wall, now_ms).and_then(|()| {
            if !self.established(now_ms) {
                Ok(false)
            } else if self.label_bound(env.labels, now_ms) {
                Ok(true)
            } else {
                Err(Error::Service(crate::ServiceError::GuestLinkBindingLost))
            }
        });
        self.finish(env, now_ms, result)
    }

    /// Current authorized TCP tuples for the host's whole-process admission ceiling.
    pub fn active_flows(
        &mut self,
        env: &mut Env<'_>,
        ctx: &VerifiedGuestContext,
        wall: u64,
        now_ms: u64,
    ) -> Result<usize> {
        let result = self
            .check(env, ctx, wall, now_ms)
            .map(|()| self.guard.active());
        self.finish(env, now_ms, result)
    }

    /// Queue one whole type-1 IP DATA frame. The host must durably charge before transport.
    /// `Ok(false)` is a packet-local drop - filtered, malformed, oversized or a full queue -
    /// that leaves the engine, its paths and its Label untouched.
    pub fn send_ip(
        &mut self,
        env: &mut Env<'_>,
        ctx: &VerifiedGuestContext,
        packet: &[u8],
        wall: u64,
        now_ms: u64,
    ) -> Result<bool> {
        if !self.ready(env, ctx, wall, now_ms)?
            || self.outgoing.len() >= OUT_MAX
            || packet.len() > super::channel::GUEST_INNER_MAX
        {
            return Ok(false);
        }
        let result = (|| {
            if !packet_allowed(&mut self.guard, packet, self.endpoint, ctx, wall, now_ms)? {
                return Ok(false);
            }
            let (label, path) = {
                let send = self.send_path.as_ref().expect("ready path");
                (send.label, send.id)
            };
            let Some(mut frame) = frame_or_drop(
                self.session
                    .as_ref()
                    .expect("ready session")
                    .encrypt(packet, label, ctx, wall, now_ms),
            )?
            else {
                return Ok(false);
            };
            let Some(tag) = frame_or_drop(
                self.neighbor
                    .as_ref()
                    .expect("ready neighbor")
                    .tag(path, 1, &frame, ctx, wall, now_ms),
            )?
            else {
                return Ok(false);
            };
            frame.extend(tag);
            if self.enqueue(frame).is_err() {
                // Only frame size and the bounded local queue can refuse here.
                return Ok(false);
            }
            Ok(true)
        })();
        self.finish_data(env, now_ms, result)
    }

    /// Private GuestIngress checks MAC/replay before E2E decryption and leaf filtering.
    /// A frame that is malformed, bad MAC/AEAD, replayed, oversized, filtered or refused by a
    /// full receive queue is dropped locally and keeps the replay window and engine usable.
    /// Returned plaintext remains queued until the host durably charges its delivery.
    pub fn handle_data(
        &mut self,
        env: &mut Env<'_>,
        ctx: &VerifiedGuestContext,
        frame: &[u8],
        wall: u64,
        now_ms: u64,
    ) -> Result<()> {
        self.data_frame(env, ctx, frame, wall, now_ms).map(|_| ())
    }

    /// Internal form that also reports whether the frame was queued or dropped locally.
    fn data_frame(
        &mut self,
        env: &mut Env<'_>,
        ctx: &VerifiedGuestContext,
        frame: &[u8],
        wall: u64,
        now_ms: u64,
    ) -> Result<bool> {
        if !self.ready(env, ctx, wall, now_ms)? || self.received.len() >= IP_MAX {
            return Ok(false);
        }
        let result = (|| {
            let receive = self.receive_path.as_mut().expect("ready receive path");
            let Some(header) =
                frame_or_drop(bee_wire::DataHeader::decode(frame).map_err(Error::from))?
            else {
                return Ok(false);
            };
            if header.label != receive.label {
                // A frame naming another Label cannot authenticate against this path.
                return Ok(false);
            }
            let Some(len) = frame_or_drop(receive.ingress.verify(frame, ctx, wall, now_ms))? else {
                return Ok(false);
            };
            let Some(packet) =
                frame_or_drop(self.session.as_mut().expect("ready session").decrypt(
                    &frame[..len],
                    ctx,
                    wall,
                    now_ms,
                ))?
            else {
                return Ok(false);
            };
            let peer = self.remote_endpoint();
            // Validate a bounded ordered shadow, never commit a packet the host might drop.
            let mut candidate = self.guard.clone();
            for queued in &self.received {
                packet_allowed(&mut candidate, queued, peer, ctx, wall, now_ms)?;
            }
            if !packet_allowed(&mut candidate, &packet, peer, ctx, wall, now_ms)? {
                return Ok(false);
            }
            self.received.push_back(packet);
            Ok(true)
        })();
        self.finish_data(env, now_ms, result)
    }

    /// Drains at most 64 signed CONTROL or complete IP DATA+HopTag frames.
    pub fn drain_outgoing(
        &mut self,
        env: &mut Env<'_>,
        ctx: &VerifiedGuestContext,
        wall: u64,
        now_ms: u64,
    ) -> Result<Vec<Vec<u8>>> {
        let result = self
            .check(env, ctx, wall, now_ms)
            .map(|()| self.outgoing.drain(..).collect());
        self.finish(env, now_ms, result)
    }
    /// Returns only authenticated, currently allowed IP. A failed sink must not pop it.
    pub fn peek_received(
        &mut self,
        env: &mut Env<'_>,
        ctx: &VerifiedGuestContext,
        wall: u64,
        now_ms: u64,
    ) -> Result<Option<&[u8]>> {
        let result = (|| {
            self.check(env, ctx, wall, now_ms)?;
            let peer = self.remote_endpoint();
            while let Some(packet) = self.received.front() {
                let mut candidate = self.guard.clone();
                if packet_allowed(&mut candidate, packet, peer, ctx, wall, now_ms)? {
                    break;
                }
                self.received.pop_front();
            }
            Ok(())
        })();
        self.finish(env, now_ms, result)?;
        Ok(self.received.front().map(Vec::as_slice))
    }
    /// Commits an accepted delivery promise only after rate, durable charge and queue capacity.
    pub fn take_received(
        &mut self,
        env: &mut Env<'_>,
        ctx: &VerifiedGuestContext,
        wall: u64,
        now_ms: u64,
    ) -> Result<Option<Vec<u8>>> {
        let result = (|| {
            self.check(env, ctx, wall, now_ms)?;
            let peer = self.remote_endpoint();
            while let Some(packet) = self.received.front() {
                let allowed = packet_allowed(&mut self.guard, packet, peer, ctx, wall, now_ms)?;
                let packet = self.received.pop_front();
                if allowed {
                    return Ok(packet);
                }
            }
            Ok(None)
        })();
        self.finish(env, now_ms, result)
    }
    /// Deliberate pre-delivery packet loss never changes the authoritative tuple state.
    pub fn discard_received(
        &mut self,
        env: &mut Env<'_>,
        ctx: &VerifiedGuestContext,
        wall: u64,
        now_ms: u64,
    ) -> Result<()> {
        let result = self
            .check(env, ctx, wall, now_ms)
            .map(|()| self.received.clear());
        self.finish(env, now_ms, result)
    }
    fn remote_endpoint(&self) -> Endpoint {
        match self.endpoint {
            Endpoint::Guest => Endpoint::Member,
            Endpoint::Member => Endpoint::Guest,
        }
    }

    /// Always revokes owned labels, even if this last context has expired or changed.
    pub fn close(
        &mut self,
        env: &mut Env<'_>,
        ctx: &VerifiedGuestContext,
        wall: u64,
        now_ms: u64,
    ) -> Result<()> {
        let result = ctx.leaf_check(wall, now_ms).and_then(|()| {
            if Selection::of(ctx) != self.selection || env.identity.id() != self.local {
                Err(Error::Service(crate::ServiceError::GuestLinkContextBinding))
            } else {
                Ok(())
            }
        });
        self.retire(env.labels, now_ms.max(self.last_ms));
        result
    }

    /// True when `error` only asks the host to remint authorization. The session, both paths
    /// and the incoming Label stay intact, so the caller must retry instead of reconnecting.
    pub fn needs_reauth(error: &Error) -> bool {
        stale(error)
    }
}
// Packet refusal is not an authorization fallback: it emits and delivers no IP.
// Only a context or binding failure leaves the packet path; every leaf filter refusal is a
// drop of that one packet, so untrusted or stale bytes cannot destroy live authorization.
fn packet_allowed(
    guard: &mut Guard,
    packet: &[u8],
    sender: Endpoint,
    ctx: &VerifiedGuestContext,
    wall: u64,
    now: u64,
) -> Result<bool> {
    match guard.check(packet, sender, ctx, wall, now) {
        Ok(_) => Ok(true),
        Err(error) if context_failure(&error) || binding_failure(&error) => Err(error),
        Err(_) => Ok(false),
    }
}

/// The host minted an authorization snapshot that went stale, or the published management
/// configuration changed under it. The authoritative state was never disproved, so nothing
/// is retired: remint and retry the same engine.
fn stale(error: &Error) -> bool {
    matches!(
        error,
        Error::Service(
            crate::ServiceError::GuestContextStale
                | crate::ServiceError::GuestContextManagementStale
        )
    )
}

/// A verified context is an operation precondition, not a property of one frame or packet.
fn context_failure(error: &Error) -> bool {
    match error {
        Error::Rpc(RpcFailure::GuestManagementUnavailable) => true,
        Error::Service(crate::ServiceError::GuestChannelBindingMismatch) => true,
        Error::Invalid(label) => label.starts_with("GUEST_CONTEXT_"),
        _ => false,
    }
}

/// Leaf state that can no longer describe any packet of this cap.
fn binding_failure(error: &Error) -> bool {
    matches!(
        error,
        Error::Service(
            crate::ServiceError::GuestLeafBinding
                | crate::ServiceError::GuestLeafCap
                | crate::ServiceError::GuestLeafAddressPending
                | crate::ServiceError::GuestLeafAddressCollision
        )
    )
}

/// A DATA operation may retire the link only if a local channel invariant or its
/// authorization failed, never because the packet's bytes failed validation.
fn channel_lost(error: &Error) -> bool {
    context_failure(error)
        || binding_failure(error)
        || matches!(
            error,
            Error::Invalid("REKEY_REQUIRED" | "BAD_HOP_CONTEXT" | "KEY_SIZE")
        )
}

fn frame_or_drop<T>(result: Result<T>) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if channel_lost(&error) => Err(error),
        Err(_) => Ok(None),
    }
}
fn new_id() -> Result<PathId> {
    let id = random::<16>()?;
    if id == [0; 16] {
        return Err(Error::Invalid("GUEST_LINK_ZERO_RANDOM_ID"));
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        membership::{Members, Ticket, TicketClaims},
        service::{
            RecordClaims,
            channel::GuestVerifier,
            grant::guest_id,
            guest::State as Guests,
            leaf::Mapping,
            policy::{Effect, Event, Key, State as Policies},
        },
    };
    const NET: NetworkId = [0x59; 6];
    const WALL: u64 = 1_700_000_000;

    struct Lab {
        guest: Identity,
        member: Identity,
        members: Members,
        policy: Policies,
        guests: Guests,
        admission: Admission,
    }
    fn record(owner: &Identity, kind: Kind, sequence: u64, body: Vec<u8>) -> Record {
        Record::signed(
            owner,
            RecordClaims {
                kind,
                network: NET,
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
        fn new() -> Self {
            let root = Identity::generate().unwrap();
            let member = Identity::generate().unwrap();
            let guest = Identity::generate().unwrap();
            let mut members = Members::new(NET, vec![root.public()]).unwrap();
            members
                .apply(
                    Ticket::sign(
                        TicketClaims {
                            network: NET,
                            subject: member.public(),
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
            let mut policy = Policies::new(NET).unwrap();
            let epoch = record(
                &member,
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
            let head = record(
                &member,
                Kind::Policy,
                2,
                Event {
                    key: Key {
                        resource_kind: 1,
                        resource: [2; 16],
                        subject_kind: 2,
                        subject: guest_id(NET, &guest.public()),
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
                guest_id: guest_id(NET, &guest.public()),
                nonce: [3; 16],
                guest_epoch: epoch.id().unwrap(),
                connection_limit: 4,
                rate: 1000,
                byte_budget: 10000,
                capabilities: vec![Capability {
                    resource_kind: 1,
                    resource: [2; 16],
                    member: member.id(),
                    port: 443,
                    action: 1,
                    direction: 2,
                    policy_head: head.id().unwrap(),
                }],
            };
            let grant = record(
                &member,
                Kind::GuestGrant,
                3,
                grant.encode_body(NET).unwrap(),
            );
            let admission = Admission {
                grant: grant.encode().unwrap(),
                grant_id: grant.id().unwrap(),
                cap_index: 0,
                consent: None,
            };
            let mut guests = Guests::new(NET).unwrap();
            guests.accept(grant, &members, WALL, 0).unwrap();
            Self {
                guest,
                member,
                members,
                policy,
                guests,
                admission,
            }
        }
        fn context(&mut self, now: u64) -> VerifiedGuestContext {
            GuestVerifier::new(&mut self.guests, &self.members, &mut self.policy)
                .authorize(self.admission.grant_id, 0, None, WALL + now / 1000, now)
                .unwrap()
        }
    }
    fn syn(mapping: Mapping) -> Vec<u8> {
        let mut ip = vec![0; 40];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&40u16.to_be_bytes());
        ip[9] = 6;
        ip[12..16].copy_from_slice(&mapping.guest4().octets());
        ip[16..20].copy_from_slice(&mapping.member4().octets());
        ip[20..22].copy_from_slice(&50000u16.to_be_bytes());
        ip[22..24].copy_from_slice(&443u16.to_be_bytes());
        ip[32] = 0x50;
        ip[33] = 2;
        ip
    }
    fn pump(
        a: &mut Link,
        ae: &mut Env<'_>,
        b: &mut Link,
        be: &mut Env<'_>,
        ctx: &VerifiedGuestContext,
        now: u64,
    ) {
        let wall = WALL + now / 1000;
        for _ in 0..16 {
            let ab = a.drain_outgoing(ae, ctx, wall, now).unwrap();
            let ba = b.drain_outgoing(be, ctx, wall, now).unwrap();
            if ab.is_empty() && ba.is_empty() {
                return;
            }
            for frame in ab {
                b.handle_control(be, ctx, &frame, wall, now).unwrap();
            }
            for frame in ba {
                a.handle_control(ae, ctx, &frame, wall, now).unwrap();
            }
        }
        panic!("control exchange did not quiesce");
    }
    #[test]
    fn real_noise_retry_ready_paths_ip_refresh_replay_and_revoke() {
        let mut lab = Lab::new();
        let mut ctx = lab.context(0);
        let mut gs = ControlSender::default();
        let mut ms = ControlSender::default();
        let mut gl = Labels::default();
        let mut ml = Labels::default();
        let mut ge = Env {
            identity: &lab.guest,
            sender: &mut gs,
            labels: &mut gl,
        };
        let mut me = Env {
            identity: &lab.member,
            sender: &mut ms,
            labels: &mut ml,
        };
        let mut guest = Link::initiate(&mut ge, &ctx, lab.admission.clone(), WALL, 0).unwrap();
        let initial = guest
            .drain_outgoing(&mut ge, &ctx, WALL, 0)
            .unwrap()
            .remove(0);
        let (first, _) =
            guest_control::decode(&initial, NET, lab.guest.public(), lab.member.id(), WALL)
                .unwrap();
        guest.apply_retry(&mut ge, &ctx, [9; 16], WALL, 0).unwrap();
        let retry = guest
            .drain_outgoing(&mut ge, &ctx, WALL, 0)
            .unwrap()
            .remove(0);
        let (second, _) =
            guest_control::decode(&retry, NET, lab.guest.public(), lab.member.id(), WALL).unwrap();
        match (first.payload, second.payload) {
            (
                Payload::Signal {
                    id: a,
                    noise: x,
                    cookie: first_cookie,
                    ..
                },
                Payload::Signal {
                    id: b,
                    noise: y,
                    cookie,
                    ..
                },
            ) => {
                assert_eq!(first_cookie, [0; 16]);
                assert_eq!(a, b);
                assert_eq!(x, y);
                assert_eq!(cookie, [9; 16]);
            }
            _ => panic!("expected initial and retried S1"),
        }
        let mut member =
            Link::accept(&mut me, &ctx, lab.admission.clone(), &retry, WALL, 0).unwrap();
        assert!(
            !member
                .control_frame(&mut me, &ctx, &retry, WALL, 0)
                .unwrap(),
            "Exact duplicate is inert."
        );
        pump(&mut guest, &mut ge, &mut member, &mut me, &ctx, 0);
        assert!(guest.ready(&mut ge, &ctx, WALL, 0).unwrap());
        assert!(member.ready(&mut me, &ctx, WALL, 0).unwrap());
        for now in [2_000, 4_000, 6_000] {
            let wall = WALL + now / 1000;
            ctx = GuestVerifier::new(&mut lab.guests, &lab.members, &mut lab.policy)
                .authorize(lab.admission.grant_id, 0, None, wall, now)
                .unwrap();
            guest.tick(&mut ge, &ctx, wall, now).unwrap();
            member.tick(&mut me, &ctx, wall, now).unwrap();
            pump(&mut guest, &mut ge, &mut member, &mut me, &ctx, now);
            assert!(guest.ready(&mut ge, &ctx, wall, now).unwrap());
            assert!(member.ready(&mut me, &ctx, wall, now).unwrap());
        }
        let wall = WALL + 6;
        let now = 6_000;
        let packet = syn(Mapping::new(&ctx).unwrap());
        let mut wrong_port = packet.clone();
        wrong_port[22..24].copy_from_slice(&444u16.to_be_bytes());
        assert!(
            guest
                .guard
                .check(&wrong_port, Endpoint::Guest, &ctx, wall, now)
                .is_err()
        );
        guest.send_ip(&mut ge, &ctx, &packet, wall, now).unwrap();
        let data = guest
            .drain_outgoing(&mut ge, &ctx, wall, now)
            .unwrap()
            .remove(0);
        let mut tampered = data.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(
            member
                .receive_path
                .as_mut()
                .unwrap()
                .ingress
                .verify(&tampered, &ctx, wall, now)
                .is_err()
        );
        assert!(
            !member
                .data_frame(&mut me, &ctx, &tampered, wall, now)
                .unwrap()
        );
        assert!(member.data_frame(&mut me, &ctx, &data, wall, now).unwrap());
        assert_eq!(
            member.active_flows(&mut me, &ctx, wall, now).unwrap(),
            0,
            "Uncommitted incoming IP cannot allocate or retire an authoritative flow"
        );
        assert_eq!(
            member.peek_received(&mut me, &ctx, wall, now).unwrap(),
            Some(packet.as_slice())
        );
        member.discard_received(&mut me, &ctx, wall, now).unwrap();
        assert_eq!(member.active_flows(&mut me, &ctx, wall, now).unwrap(), 0);
        assert_eq!(
            member.take_received(&mut me, &ctx, wall, now).unwrap(),
            None
        );
        assert!(guest.send_ip(&mut ge, &ctx, &packet, wall, now).unwrap());
        let retransmission = guest
            .drain_outgoing(&mut ge, &ctx, wall, now)
            .unwrap()
            .remove(0);
        assert!(
            member
                .data_frame(&mut me, &ctx, &retransmission, wall, now)
                .unwrap()
        );
        assert_eq!(
            member.take_received(&mut me, &ctx, wall, now).unwrap(),
            Some(packet.clone())
        );
        assert_eq!(member.active_flows(&mut me, &ctx, wall, now).unwrap(), 1);
        let mut reply = packet;
        for i in 0..4 {
            reply.swap(12 + i, 16 + i);
        }
        for i in 0..2 {
            reply.swap(20 + i, 22 + i);
        }
        reply[33] = 0x12;
        member.send_ip(&mut me, &ctx, &reply, wall, now).unwrap();
        let response = member
            .drain_outgoing(&mut me, &ctx, wall, now)
            .unwrap()
            .remove(0);
        assert!(
            guest
                .data_frame(&mut ge, &ctx, &response, wall, now)
                .unwrap()
        );
        assert_eq!(
            guest.take_received(&mut ge, &ctx, wall, now).unwrap(),
            Some(reply)
        );
        let label = member.receive_path.as_ref().unwrap().label;
        let lease = me.labels.get(label).unwrap().lease_until_ms();
        assert_eq!(lease, 11_000, "refresh keeps millisecond precision");
        assert!(!member.data_frame(&mut me, &ctx, &data, wall, now).unwrap());
        assert!(!member.closed, "a replayed DATA frame is frame-local");
        assert_eq!(me.labels.get(label).unwrap().lease_until_ms(), lease);
        guest.close(&mut ge, &ctx, wall, now).unwrap();
        assert!(
            ge.labels
                .bindings()
                .all(|(_, b)| b.lease_until_ms() == 6_000)
        );
    }
    #[test]
    fn pending_path_offer_and_ready_waits_expire_at_the_existing_deadline() {
        for stage in [0, 1] {
            let mut lab = Lab::new();
            let initial = lab.context(0);
            let mut sender = ControlSender::default();
            let mut labels = Labels::default();
            let env = Env {
                identity: &lab.guest,
                sender: &mut sender,
                labels: &mut labels,
            };
            let mut link = Link::new(
                &env,
                &initial,
                lab.admission.clone(),
                Endpoint::Guest,
                WALL,
                0,
            )
            .unwrap();
            link.send_path = Some(SendPath {
                id: [3; 16],
                request: [4; 16],
                label: 0,
                stage,
                until: 5000,
                refresh_at: 2000,
                refreshing: false,
            });
            let fresh = lab.context(5000);
            let mut env = Env {
                identity: &lab.guest,
                sender: &mut sender,
                labels: &mut labels,
            };
            assert!(matches!(
                link.tick(&mut env, &fresh, WALL + 5, 5000),
                Err(Error::Service(crate::ServiceError::GuestLinkLeaseExpired))
            ));
            assert!(link.closed);
            assert!(link.send_path.is_none());
            assert!(link.session.is_none());
            assert!(link.neighbor.is_none());
        }
    }
    /// A real Noise/READY pair with one active Label on each side, minted at `now`.
    fn ready_pair(
        lab: &mut Lab,
        now: u64,
    ) -> (
        VerifiedGuestContext,
        ControlSender,
        ControlSender,
        Labels,
        Labels,
        Link,
        Link,
    ) {
        let ctx = lab.context(now);
        let wall = WALL + now / 1000;
        let mut gs = ControlSender::default();
        let mut ms = ControlSender::default();
        let mut gl = Labels::default();
        let mut ml = Labels::default();
        let (guest, member) = {
            let mut ge = Env {
                identity: &lab.guest,
                sender: &mut gs,
                labels: &mut gl,
            };
            let mut me = Env {
                identity: &lab.member,
                sender: &mut ms,
                labels: &mut ml,
            };
            let mut guest =
                Link::initiate(&mut ge, &ctx, lab.admission.clone(), WALL, now).unwrap();
            guest.drain_outgoing(&mut ge, &ctx, wall, now).unwrap();
            guest
                .apply_retry(&mut ge, &ctx, [9; 16], WALL, now)
                .unwrap();
            let retry = guest
                .drain_outgoing(&mut ge, &ctx, wall, now)
                .unwrap()
                .remove(0);
            let mut member =
                Link::accept(&mut me, &ctx, lab.admission.clone(), &retry, WALL, now).unwrap();
            pump(&mut guest, &mut ge, &mut member, &mut me, &ctx, now);
            assert!(guest.ready(&mut ge, &ctx, wall, now).unwrap());
            assert!(member.ready(&mut me, &ctx, wall, now).unwrap());
            (guest, member)
        };
        (ctx, gs, ms, gl, ml, guest, member)
    }
    #[test]
    fn data_frame_faults_drop_only_the_frame() {
        let mut lab = Lab::new();
        let (ctx, mut gs, mut ms, mut gl, mut ml, mut guest, mut member) = ready_pair(&mut lab, 0);
        let (wall, now) = (WALL, 0);
        let label = member.receive_path.as_ref().unwrap().label;
        let lease = ml.get(label).unwrap().lease_until_ms();
        assert_eq!(lease, 5_000);
        let mut ge = Env {
            identity: &lab.guest,
            sender: &mut gs,
            labels: &mut gl,
        };
        let mut me = Env {
            identity: &lab.member,
            sender: &mut ms,
            labels: &mut ml,
        };
        let packet = syn(Mapping::new(&ctx).unwrap());
        assert!(guest.send_ip(&mut ge, &ctx, &packet, wall, now).unwrap());
        let wire = guest
            .drain_outgoing(&mut ge, &ctx, wall, now)
            .unwrap()
            .remove(0);

        let mut bad_mac = wire.clone();
        *bad_mac.last_mut().unwrap() ^= 1;
        assert!(
            !member
                .data_frame(&mut me, &ctx, &bad_mac, wall, now)
                .unwrap()
        );
        assert!(!member.data_frame(&mut me, &ctx, &[], wall, now).unwrap());
        assert!(
            !member
                .data_frame(&mut me, &ctx, &wire[..wire.len() - 1], wall, now)
                .unwrap()
        );
        let mut oversize = wire.clone();
        oversize.resize(1201, 0);
        assert!(
            !member
                .data_frame(&mut me, &ctx, &oversize, wall, now)
                .unwrap()
        );
        let mut foreign = wire.clone();
        foreign[2..4].copy_from_slice(&label.wrapping_add(1).to_be_bytes());
        assert!(
            !member
                .data_frame(&mut me, &ctx, &foreign, wall, now)
                .unwrap()
        );
        assert!(!member.closed, "frame-local faults never retire the engine");
        assert!(member.receive_path.is_some());
        assert_eq!(me.labels.get(label).unwrap().lease_until_ms(), lease);

        // None of those touched the replay window: the retransmission is accepted once.
        assert!(member.data_frame(&mut me, &ctx, &wire, wall, now).unwrap());
        assert!(!member.data_frame(&mut me, &ctx, &wire, wall, now).unwrap());
        assert!(!member.closed);
        assert_eq!(
            member.take_received(&mut me, &ctx, wall, now).unwrap(),
            Some(packet)
        );
    }
    #[test]
    fn full_local_queues_drop_the_packet_without_retiring() {
        let mut lab = Lab::new();
        let (ctx, mut gs, mut ms, mut gl, mut ml, mut guest, mut member) = ready_pair(&mut lab, 0);
        let (wall, now) = (WALL, 0);
        let label = member.receive_path.as_ref().unwrap().label;
        let mut ge = Env {
            identity: &lab.guest,
            sender: &mut gs,
            labels: &mut gl,
        };
        let mut me = Env {
            identity: &lab.member,
            sender: &mut ms,
            labels: &mut ml,
        };
        let packet = syn(Mapping::new(&ctx).unwrap());
        assert!(guest.send_ip(&mut ge, &ctx, &packet, wall, now).unwrap());
        let wire = guest
            .drain_outgoing(&mut ge, &ctx, wall, now)
            .unwrap()
            .remove(0);

        for _ in 0..IP_MAX {
            member.received.push_back(vec![0]);
        }
        assert!(!member.data_frame(&mut me, &ctx, &wire, wall, now).unwrap());
        assert!(!member.closed);
        member.received.clear();
        // A full receive queue consumed neither replay nor authorization.
        assert!(member.data_frame(&mut me, &ctx, &wire, wall, now).unwrap());
        assert_eq!(member.received.len(), 1);
        assert_eq!(me.labels.get(label).unwrap().state, State::Active);

        let flows = guest.guard.active();
        for _ in 0..OUT_MAX {
            guest.outgoing.push_back(vec![0]);
        }
        assert!(!guest.send_ip(&mut ge, &ctx, &packet, wall, now).unwrap());
        assert_eq!(guest.outgoing.len(), OUT_MAX);
        assert_eq!(guest.guard.active(), flows);
        assert!(!guest.closed);
        guest.outgoing.clear();
        assert!(guest.send_ip(&mut ge, &ctx, &packet, wall, now).unwrap());
    }
    #[test]
    fn leaf_filtered_packets_drop_on_both_sides() {
        let mut lab = Lab::new();
        let (ctx, mut gs, mut ms, mut gl, mut ml, mut guest, mut member) = ready_pair(&mut lab, 0);
        let (wall, now) = (WALL, 0);
        let label = member.receive_path.as_ref().unwrap().label;
        let lease = ml.get(label).unwrap().lease_until_ms();
        assert_eq!(lease, 5_000);
        let mut ge = Env {
            identity: &lab.guest,
            sender: &mut gs,
            labels: &mut gl,
        };
        let mut me = Env {
            identity: &lab.member,
            sender: &mut ms,
            labels: &mut ml,
        };
        let mut rogue = syn(Mapping::new(&ctx).unwrap());
        rogue[16..20].copy_from_slice(&[10, 9, 8, 7]);
        assert!(!guest.send_ip(&mut ge, &ctx, &rogue, wall, now).unwrap());
        assert!(guest.outgoing.is_empty());
        assert!(!guest.closed);

        // Only a peer holding the session keys can produce this frame, yet the receiver
        // still drops just the packet and keeps its authorized flows and Label.
        let path = guest.send_path.as_ref().unwrap().id;
        let frame = guest
            .session
            .as_ref()
            .unwrap()
            .encrypt(&rogue, label, &ctx, wall, now)
            .unwrap();
        let mut wire = frame.clone();
        wire.extend(
            guest
                .neighbor
                .as_ref()
                .unwrap()
                .tag(path, 1, &frame, &ctx, wall, now)
                .unwrap(),
        );
        assert!(!member.data_frame(&mut me, &ctx, &wire, wall, now).unwrap());
        assert_eq!(
            member.take_received(&mut me, &ctx, wall, now).unwrap(),
            None
        );
        assert!(!member.closed);
        assert_eq!(member.guard.active(), 0);
        assert_eq!(me.labels.get(label).unwrap().lease_until_ms(), lease);
    }
    #[test]
    fn control_decoding_and_replay_drops_are_local() {
        let mut lab = Lab::new();
        let (ctx, mut gs, mut ms, mut gl, mut ml, mut guest, mut member) = ready_pair(&mut lab, 0);
        let (wall, now) = (WALL, 0);
        let path = member.receive_path.as_ref().unwrap().id;
        let label = member.receive_path.as_ref().unwrap().label;
        let mut ge = Env {
            identity: &lab.guest,
            sender: &mut gs,
            labels: &mut gl,
        };
        let mut me = Env {
            identity: &lab.member,
            sender: &mut ms,
            labels: &mut ml,
        };

        assert!(
            !member
                .control_frame(&mut me, &ctx, &[0; 40], wall, now)
                .unwrap()
        );
        guest
            .emit(
                &mut ge,
                Payload::Refresh {
                    path,
                    generation: 1,
                    lease: LEASE,
                },
                wall,
            )
            .unwrap();
        let signed = guest
            .drain_outgoing(&mut ge, &ctx, wall, now)
            .unwrap()
            .remove(0);
        assert!(
            member
                .control_frame(&mut me, &ctx, &signed, wall, now)
                .unwrap()
        );
        assert_eq!(me.labels.get(label).unwrap().lease_until_ms(), 5_000);
        let mut bad_signature = signed.clone();
        *bad_signature.last_mut().unwrap() ^= 1;
        assert!(
            !member
                .control_frame(&mut me, &ctx, &bad_signature, wall, now)
                .unwrap()
        );
        assert!(
            !member
                .control_frame(&mut me, &ctx, &signed, wall, now)
                .unwrap()
        );
        assert!(!member.closed);
        assert_eq!(me.labels.get(label).unwrap().state, State::Active);
    }
    #[test]
    fn path_binding_mismatch_after_dispatch_still_retires() {
        let mut lab = Lab::new();
        let (ctx, mut gs, mut ms, mut gl, mut ml, mut guest, mut member) = ready_pair(&mut lab, 0);
        let (wall, now) = (WALL, 0);
        let label = member.receive_path.as_ref().unwrap().label;
        let mut ge = Env {
            identity: &lab.guest,
            sender: &mut gs,
            labels: &mut gl,
        };
        let mut me = Env {
            identity: &lab.member,
            sender: &mut ms,
            labels: &mut ml,
        };
        guest
            .emit(
                &mut ge,
                Payload::Commit {
                    path: [9; 16],
                    generation: 1,
                },
                wall,
            )
            .unwrap();
        let frame = guest
            .drain_outgoing(&mut ge, &ctx, wall, now)
            .unwrap()
            .remove(0);
        assert!(matches!(
            member.handle_control(&mut me, &ctx, &frame, wall, now),
            Err(Error::Service(crate::ServiceError::GuestLinkCommitBinding))
        ));
        assert!(member.closed);
        assert_eq!(me.labels.get(label).unwrap().lease_until_ms(), 0);
    }
    #[test]
    fn explicit_release_retires_and_revokes() {
        let mut lab = Lab::new();
        let (ctx, mut gs, mut ms, mut gl, mut ml, mut guest, mut member) = ready_pair(&mut lab, 0);
        let (wall, now) = (WALL, 0);
        let path = member.receive_path.as_ref().unwrap().id;
        let label = member.receive_path.as_ref().unwrap().label;
        let mut ge = Env {
            identity: &lab.guest,
            sender: &mut gs,
            labels: &mut gl,
        };
        let mut me = Env {
            identity: &lab.member,
            sender: &mut ms,
            labels: &mut ml,
        };
        guest
            .emit(
                &mut ge,
                Payload::Release {
                    path,
                    generation: 1,
                },
                wall,
            )
            .unwrap();
        let frame = guest
            .drain_outgoing(&mut ge, &ctx, wall, now)
            .unwrap()
            .remove(0);
        assert!(
            member
                .control_frame(&mut me, &ctx, &frame, wall, now)
                .unwrap()
        );
        assert!(member.closed);
        assert_eq!(me.labels.get(label).unwrap().lease_until_ms(), 0);
    }
    #[test]
    fn active_binding_loss_retires_while_a_path_that_is_not_ready_drops() {
        let mut lab = Lab::new();
        let initial = lab.context(0);
        let mut sender = ControlSender::default();
        let mut labels = Labels::default();
        let mut link = Link::new(
            &Env {
                identity: &lab.guest,
                sender: &mut sender,
                labels: &mut labels,
            },
            &initial,
            lab.admission.clone(),
            Endpoint::Guest,
            WALL,
            0,
        )
        .unwrap();
        let packet = syn(Mapping::new(&initial).unwrap());
        {
            let mut env = Env {
                identity: &lab.guest,
                sender: &mut sender,
                labels: &mut labels,
            };
            assert!(!link.send_ip(&mut env, &initial, &packet, WALL, 0).unwrap());
        }
        assert!(!link.closed, "a path that never became ready only drops");

        let mut lab = Lab::new();
        let (ctx, _gs, mut ms, _gl, mut ml, _guest, mut member) = ready_pair(&mut lab, 0);
        let label = member.receive_path.as_ref().unwrap().label;
        let mut me = Env {
            identity: &lab.member,
            sender: &mut ms,
            labels: &mut ml,
        };
        me.labels.revoke_ms(label, 0).unwrap();
        assert!(matches!(
            member.ready(&mut me, &ctx, WALL, 0),
            Err(Error::Service(crate::ServiceError::GuestLinkBindingLost))
        ));
        assert!(member.closed);
    }
    #[test]
    fn stale_authorization_asks_for_remint_instead_of_retiring() {
        let mut lab = Lab::new();
        let (ctx, _gs, mut ms, _gl, mut ml, _guest, mut member) = ready_pair(&mut lab, 0);
        let fresh = lab.context(500);
        let label = member.receive_path.as_ref().unwrap().label;
        let lease = ml.get(label).unwrap().lease_until_ms();
        assert_eq!(lease, 5_000);
        let mut me = Env {
            identity: &lab.member,
            sender: &mut ms,
            labels: &mut ml,
        };
        let error = member.ready(&mut me, &ctx, WALL, 500).unwrap_err();
        assert!(matches!(
            error,
            Error::Service(crate::ServiceError::GuestContextStale)
        ));
        assert!(Link::needs_reauth(&error));
        assert!(Link::needs_reauth(&Error::Service(
            crate::ServiceError::GuestContextManagementStale
        )));
        assert!(!member.closed);
        assert_eq!(me.labels.get(label).unwrap().lease_until_ms(), lease);
        assert!(member.ready(&mut me, &fresh, WALL, 500).unwrap());
        // Real authorization loss is still fatal.
        let error = member.ready(&mut me, &fresh, WALL + 3600, 501).unwrap_err();
        assert!(matches!(
            error,
            Error::Service(crate::ServiceError::GuestContextExpired)
        ));
        assert!(!Link::needs_reauth(&error));
        assert!(member.closed);
        assert!(member.receive_path.is_none());
        assert_eq!(me.labels.get(label).unwrap().lease_until_ms(), 501);
    }
}
