use super::{Endpoint, HALF_OPEN_TTL_MS, Limits};
use bee_core::{
    DecodeError, EpochId, Error, NodeId, PathId, Result,
    control::{Envelope, Payload},
    cookie::CookieKeys,
    identity::{Identity, Trust},
    random,
    session::{Handshake, Mode, NeighborSession, Session},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
};

pub(super) enum HandshakeProgress {
    Noise(Box<Handshake>),
    Initial(Box<InitialReply>),
    Reply(Box<NoiseReply>),
}

pub(super) struct NoiseReply {
    request: PathId,
    request_noise: Vec<u8>,
    payload: Payload,
    keys: NoiseKeys,
}

pub(super) enum NoiseKeys {
    EndToEnd(Box<Session>),
    Neighbor(NeighborSession),
}

pub(super) struct InitialReply {
    state: Box<Handshake>,
    request: PathId,
    request_noise: Vec<u8>,
    payload: Payload,
}

pub(super) struct HalfOpen {
    pub(super) mode: Mode,
    pub(super) neighbor: Option<NeighborSession>,
    pub(super) peer: NodeId,
    pub(super) state: Option<HandshakeProgress>,
    pub(super) expected_epoch: Option<EpochId>,
    pub(super) initiator: bool,
    pub(super) tcp: bool,
    pub(super) socket: usize,
    pub(super) udp_generation: Option<u64>,
    pub(super) local_pmtu: Option<u16>,
    /// Exact tuple of this attempt, so a not-yet-validated address stays addressable until it ends.
    pub(super) address: Option<SocketAddr>,
    pub(super) cookie_retries: u8,
    pub(super) expires: u64,
}

pub(crate) struct SessionEngine {
    pub(super) handshakes: BTreeMap<PathId, HalfOpen>,
    pub(super) sessions: BTreeMap<(NodeId, EpochId), Session>,
    fragmentation_enabled: bool,
    pub(super) preferred: BTreeMap<NodeId, EpochId>,
    pub(super) hop_keys: BTreeMap<(NodeId, EpochId), NeighborSession>,
    pub(super) pmtu_bindings: BTreeMap<crate::PmtuKey, u16>,
    pub(super) local_pmtu_bindings: BTreeMap<crate::PmtuKey, u16>,
    pub(super) hop_preferred: BTreeMap<NodeId, EpochId>,
    cookies: CookieKeys,
    cookie_rotated: u64,
}

impl SessionEngine {
    pub(super) fn new() -> Result<Self> {
        Ok(Self {
            handshakes: BTreeMap::new(),
            sessions: BTreeMap::new(),
            fragmentation_enabled: true,
            preferred: BTreeMap::new(),
            hop_keys: BTreeMap::new(),
            pmtu_bindings: BTreeMap::new(),
            local_pmtu_bindings: BTreeMap::new(),
            hop_preferred: BTreeMap::new(),
            cookies: CookieKeys::new()?,
            cookie_rotated: 0,
        })
    }

    pub(super) fn bind_pmtu(&mut self, key: crate::PmtuKey, peer: Option<u16>, local: Option<u16>) {
        const MAX_TUPLES_PER_PEER: usize = crate::MAX_BIND_ADDRESSES * crate::REBIND_MAX_ENDPOINTS;
        if peer.is_none() && local.is_none() {
            return;
        }
        let existing: BTreeSet<_> = self
            .pmtu_bindings
            .keys()
            .chain(self.local_pmtu_bindings.keys())
            .filter(|candidate| candidate.peer == key.peer)
            .copied()
            .collect();
        if !existing.contains(&key) && existing.len() >= MAX_TUPLES_PER_PEER {
            return;
        }
        if let Some(maximum) = peer {
            self.pmtu_bindings.insert(key, maximum);
        }
        if let Some(maximum) = local {
            self.local_pmtu_bindings.insert(key, maximum);
        }
    }

    pub(super) fn cookies(&self) -> &CookieKeys {
        &self.cookies
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn supports_fragmentation(&self) -> bool {
        self.fragmentation_enabled
    }

    #[cfg(test)]
    pub(super) fn disable_fragmentation(&mut self) {
        self.fragmentation_enabled = false;
    }

    pub(super) fn epochs(&self) -> BTreeSet<(NodeId, EpochId)> {
        self.sessions
            .keys()
            .copied()
            .filter(|(peer, epoch)| {
                // Split keys are staged before mutual READY; keep confirmed retired epochs.
                !self.handshakes.values().any(|h| {
                    h.mode == Mode::EndToEnd && h.peer == *peer && h.expected_epoch == Some(*epoch)
                })
            })
            .collect()
    }

    pub(super) fn neighbor_epoch(&self, peer: NodeId) -> Option<EpochId> {
        self.hop_preferred.get(&peer).copied()
    }

    pub(super) fn session_epoch(&self, peer: NodeId) -> Option<EpochId> {
        self.preferred.get(&peer).copied()
    }

    pub(super) fn session_count(&self) -> usize {
        self.sessions.len()
    }

    #[cfg(target_os = "linux")]
    pub(super) fn expire_initial_handshakes(&mut self, now: u64) -> BTreeSet<PathId> {
        let expired = self
            .handshakes
            .iter()
            .filter(|(_, h)| {
                // Discovery owns NeighborAuth retry accounting.
                h.mode == Mode::EndToEnd
                    && h.initiator
                    && h.expected_epoch.is_none()
                    && now >= h.expires
            })
            .map(|(id, _)| *id)
            .collect();
        self.discard_initial_handshakes(&expired);
        expired
    }

    pub(super) fn discard_initial_handshakes(&mut self, ids: &BTreeSet<PathId>) {
        self.handshakes.retain(|id, _| !ids.contains(id));
    }

    pub(super) fn rotate_cookies(&mut self, now: u64) -> Result<bool> {
        let elapsed = now.saturating_sub(self.cookie_rotated);
        #[cfg(test)]
        if elapsed >= 60_000 && FAIL_COOKIE_ROTATION.replace(false) {
            return Err(Error::Invalid("OS_RANDOM_FAILED"));
        }
        if elapsed >= 120_000 {
            self.cookies = CookieKeys::new()?;
        } else if elapsed >= 60_000 {
            self.cookies.rotate()?;
        } else {
            return Ok(false);
        }
        self.cookie_rotated = now;
        Ok(true)
    }
}

pub(crate) enum Failure {
    Protocol(Error),
    Send { error: Error, retry: Retry },
    Authorization(Error),
}

pub(crate) enum Retry {
    Never,
    PendingDelivery(PathId),
    SameSignal(PathId),
    SameReady(PathId),
    FreshBegin,
}

impl Failure {
    pub(super) fn into_parts(self) -> (Error, Retry) {
        match self {
            Self::Protocol(error) | Self::Authorization(error) => (error, Retry::Never),
            Self::Send { error, retry } => (error, retry),
        }
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Protocol(error)
    }
}

pub(super) struct SignalInput<'a> {
    pub envelope: &'a Envelope,
    pub identity: &'a Identity,
    pub trust: &'a Trust,
    pub address: Option<Endpoint>,
    pub udp_generation: Option<u64>,
    pub wall: u64,
    pub now: u64,
    pub limits: &'a Limits,
}

pub(super) struct ReadyInput<'a> {
    pub envelope: &'a Envelope,
    pub address: Option<Endpoint>,
    pub now: u64,
    pub bench: bool,
    pub pmtu: Option<u16>,
    pub max_sessions: usize,
}

pub(super) struct Accepted {
    id: PathId,
    peer: NodeId,
    mode: Mode,
    initial: bool,
}

enum Commit {
    Initial,
    Noise,
    Ready {
        epoch: EpochId,
        fragmentation: bool,
        bench: bool,
        pmtu: Option<u16>,
        tcp: bool,
    },
}

#[must_use = "未提交表示取消本次发送；不会撤销已接受的输入"]
pub(crate) struct Prepared {
    id: PathId,
    peer: NodeId,
    mode: Mode,
    reply: Option<Payload>,
    commit: Commit,
}

impl Prepared {
    pub(super) fn reply(&self) -> Option<&Payload> {
        self.reply.as_ref()
    }

    pub(super) fn mode(&self) -> Mode {
        self.mode
    }

    pub(super) fn tcp(&self) -> bool {
        matches!(self.commit, Commit::Ready { tcp: true, .. })
    }
}

pub(super) struct CommitEffects {
    pub handshake: Option<HalfOpen>,
    pub retired_epoch: Option<EpochId>,
}

impl SessionEngine {
    pub(super) fn accept_signal(
        &mut self,
        input: SignalInput<'_>,
    ) -> std::result::Result<Accepted, Failure> {
        let SignalInput {
            envelope: e,
            identity,
            trust,
            address,
            udp_generation,
            wall,
            now,
            limits,
        } = input;
        let Payload::Signal {
            id,
            mode,
            step,
            noise,
            ..
        } = &e.payload
        else {
            return Err(Error::from(DecodeError::InvalidValue {
                field: "handshake payload",
                reason: "expected signal",
            })
            .into());
        };
        self.check_session_capacity(*mode, limits)?;
        let accepted = Accepted {
            id: *id,
            peer: e.origin,
            mode: *mode,
            initial: *step == 1,
        };
        match step {
            1 => {
                Self::check_initial_noise(noise)?;
                if self.cached_initial(e, address, now) {
                    return Ok(accepted);
                }
                self.check_signal_resources(
                    e.origin,
                    *mode,
                    address.is_some_and(|a| a.tcp),
                    *id,
                    limits,
                )?;
                let constructor = match mode {
                    Mode::EndToEnd => Handshake::new,
                    Mode::NeighborAuth => Handshake::new_neighbor,
                    Mode::Peering => {
                        return Err(Error::Invalid("PEERING_CONTROL_IN_MEMBER_SCOPE").into());
                    }
                };
                let mut state = constructor(identity, trust, e.origin, false, *id, wall)?;
                state.read(noise, trust, wall)?;
                let outgoing = state.write()?;
                self.handshakes.insert(
                    *id,
                    HalfOpen {
                        mode: *mode,
                        neighbor: None,
                        peer: e.origin,
                        state: Some(HandshakeProgress::Initial(Box::new(InitialReply {
                            state: Box::new(state),
                            request: e.id,
                            request_noise: noise.clone(),
                            payload: Payload::Signal {
                                ticket: None,
                                mode: *mode,
                                id: *id,
                                step: 2,
                                cookie: [0; 16],
                                noise: outgoing,
                            },
                        }))),
                        expected_epoch: None,
                        initiator: false,
                        tcp: address.is_some_and(|a| a.tcp),
                        socket: address.map_or(0, |a| a.socket),
                        udp_generation,
                        local_pmtu: None,
                        address: address.map(|a| a.address),
                        cookie_retries: 0,
                        expires: now + HALF_OPEN_TTL_MS,
                    },
                );
            }
            2 | 3 => {
                let h = self
                    .handshakes
                    .get(id)
                    .ok_or(Error::Invalid("UNKNOWN_HANDSHAKE"))?;
                if h.peer != e.origin
                    || h.initiator != (*step == 2)
                    || h.mode != *mode
                    || !h.matches_address(address)
                    || h.expires <= now
                {
                    return Err(Error::Invalid("BAD_HANDSHAKE_ROLE_OR_MODE").into());
                }
                match &h.state {
                    Some(HandshakeProgress::Reply(reply))
                        if reply.request == e.id && reply.request_noise == *noise =>
                    {
                        return Ok(accepted);
                    }
                    Some(HandshakeProgress::Noise(_) | HandshakeProgress::Initial(_)) => {}
                    _ => return Err(Error::Invalid("HANDSHAKE_ALREADY_FINISHED").into()),
                }
                // Remove before consuming Noise: any protocol error destroys this transcript.
                let mut h = self.handshakes.remove(id).expect("checked handshake");
                let mut state = match h.state.take().expect("checked Noise state") {
                    HandshakeProgress::Noise(state) => state,
                    HandshakeProgress::Initial(reply) => reply.state,
                    HandshakeProgress::Reply(_) => unreachable!("checked Noise state"),
                };
                state.read(noise, trust, wall)?;
                let outgoing = if *step == 2 {
                    Some(state.write()?)
                } else {
                    None
                };
                let (keys, epoch, hash) = match mode {
                    Mode::EndToEnd => {
                        let session = state.finish(now / 1000)?;
                        let (epoch, hash) = (session.epoch, session.hash);
                        (NoiseKeys::EndToEnd(Box::new(session)), epoch, hash)
                    }
                    Mode::NeighborAuth => {
                        let session = state.finish_neighbor()?;
                        let (epoch, hash) = (session.send.epoch(), session.hash);
                        (NoiseKeys::Neighbor(session), epoch, hash)
                    }
                    Mode::Peering => {
                        return Err(Error::Invalid("PEERING_CONTROL_IN_MEMBER_SCOPE").into());
                    }
                };
                let payload = match outgoing {
                    Some(noise) => Payload::Signal {
                        ticket: None,
                        mode: *mode,
                        id: *id,
                        step: 3,
                        cookie: [0; 16],
                        noise,
                    },
                    None => Payload::SessionReady {
                        id: *id,
                        epoch,
                        hash,
                        data_version: 1,
                        control_version: 1,
                        fragmentation: *mode == Mode::EndToEnd && self.fragmentation_enabled,
                    },
                };
                h.state = Some(HandshakeProgress::Reply(Box::new(NoiseReply {
                    request: e.id,
                    request_noise: noise.clone(),
                    payload,
                    keys,
                })));
                self.handshakes.insert(*id, h);
            }
            _ => {
                return Err(Error::from(DecodeError::OutOfRange {
                    field: "handshake signal step",
                    actual: u64::from(*step),
                })
                .into());
            }
        }
        Ok(accepted)
    }

    pub(super) fn prepare_signal(
        &self,
        accepted: Accepted,
    ) -> std::result::Result<Prepared, Failure> {
        let h = self
            .handshakes
            .get(&accepted.id)
            .ok_or(Error::Invalid("UNKNOWN_HANDSHAKE"))?;
        let payload = match &h.state {
            Some(HandshakeProgress::Initial(reply)) if accepted.initial => &reply.payload,
            Some(HandshakeProgress::Reply(reply)) if !accepted.initial => &reply.payload,
            _ => return Err(Error::Invalid("HANDSHAKE_ALREADY_FINISHED").into()),
        };
        Ok(Prepared {
            id: accepted.id,
            peer: accepted.peer,
            mode: accepted.mode,
            reply: Some(payload.clone()),
            commit: if accepted.initial {
                Commit::Initial
            } else {
                Commit::Noise
            },
        })
    }

    pub(super) fn prepare_ready(&self, input: ReadyInput<'_>) -> Result<Prepared> {
        let ReadyInput {
            envelope: e,
            address,
            now,
            bench,
            pmtu,
            max_sessions,
        } = input;
        let Payload::SessionReady {
            id,
            epoch,
            hash,
            data_version,
            control_version,
            fragmentation,
        } = &e.payload
        else {
            return Err(DecodeError::InvalidValue {
                field: "handshake payload",
                reason: "expected session ready",
            }
            .into());
        };
        let h = self
            .handshakes
            .get(id)
            .ok_or(Error::Invalid("UNSOLICITED_SESSION_READY"))?;
        let session = self.sessions.get(&(e.origin, *epoch));
        let expected_hash = match h.mode {
            Mode::EndToEnd => session.map(|session| session.hash),
            Mode::NeighborAuth => h.neighbor.as_ref().map(|session| session.hash),
            Mode::Peering => return Err(Error::Invalid("PEERING_CONTROL_IN_MEMBER_SCOPE")),
        };
        if h.peer != e.origin
            || h.expected_epoch != Some(*epoch)
            || h.expires <= now
            || !h.matches_address(address)
            || *data_version != 1
            || *control_version != 1
            || (h.mode == Mode::NeighborAuth && *fragmentation)
            || (h.mode != Mode::NeighborAuth && pmtu.is_some())
            || expected_hash != Some(*hash)
        {
            return Err(Error::Invalid("BAD_SESSION_READY"));
        }
        if h.mode == Mode::NeighborAuth {
            if self.hop_keys.contains_key(&(e.origin, *epoch)) {
                return Err(Error::Invalid("HOP_EPOCH_REUSE"));
            }
            if self.hop_keys.len() >= max_sessions {
                return Err(Error::Invalid("HOP_KEY_RESOURCE_LIMITED"));
            }
        }
        let fragmentation =
            h.mode == Mode::EndToEnd && self.fragmentation_enabled && *fragmentation;
        let bench = h.mode == Mode::EndToEnd && bench;
        if h.mode == Mode::EndToEnd {
            session
                .ok_or(Error::Invalid("SESSION_NOT_FOUND"))?
                .check_capabilities(fragmentation, bench)?;
        }
        Ok(Prepared {
            id: *id,
            peer: e.origin,
            mode: h.mode,
            reply: h.initiator.then_some(Payload::SessionReady {
                id: *id,
                epoch: *epoch,
                hash: *hash,
                data_version: 1,
                control_version: 1,
                fragmentation,
            }),
            commit: Commit::Ready {
                epoch: *epoch,
                fragmentation,
                bench,
                pmtu: if h.mode == Mode::NeighborAuth && !h.tcp {
                    pmtu
                } else {
                    None
                },
                tcp: h.tcp,
            },
        })
    }

    pub(super) fn sent(&mut self, prepared: Prepared, keep_udp_epoch: bool) -> CommitEffects {
        let mut effects = CommitEffects {
            handshake: None,
            retired_epoch: None,
        };
        match prepared.commit {
            Commit::Initial => {}
            Commit::Noise => {
                let h = self
                    .handshakes
                    .get_mut(&prepared.id)
                    .expect("prepared handshake");
                let Some(HandshakeProgress::Reply(reply)) = h.state.take() else {
                    unreachable!("prepared Noise reply");
                };
                h.expected_epoch = Some(match reply.keys {
                    NoiseKeys::EndToEnd(session) => {
                        let epoch = session.epoch;
                        self.sessions.insert((prepared.peer, epoch), *session);
                        epoch
                    }
                    NoiseKeys::Neighbor(session) => {
                        let epoch = session.send.epoch();
                        h.neighbor = Some(session);
                        epoch
                    }
                });
            }
            Commit::Ready {
                epoch,
                fragmentation,
                bench,
                pmtu,
                ..
            } => {
                let mut h = self
                    .handshakes
                    .remove(&prepared.id)
                    .expect("prepared handshake");
                match prepared.mode {
                    Mode::EndToEnd => {
                        let session = self
                            .sessions
                            .get_mut(&(prepared.peer, epoch))
                            .expect("prepared session");
                        // Both capabilities were checked before any output; there is no business
                        // failure here and Node cannot mutate this Session while sending.
                        session
                            .negotiate_fragmentation(fragmentation)
                            .expect("prepared capability");
                        session.negotiate_bench(bench).expect("prepared capability");
                        #[cfg(target_os = "linux")]
                        let first_session = self.preferred.insert(prepared.peer, epoch).is_none();
                        #[cfg(not(target_os = "linux"))]
                        self.preferred.insert(prepared.peer, epoch);
                        #[cfg(target_os = "linux")]
                        if first_session {
                            crate::service::output::emit_level("info", || {
                                crate::service::NodeEvent::SessionReady {
                                    peer: crate::management_rpc::hex(&prepared.peer),
                                }
                            });
                        }
                    }
                    Mode::NeighborAuth => {
                        let mut neighbor = h.neighbor.take().expect("prepared neighbor keys");
                        neighbor.pmtu_max = pmtu;
                        self.hop_keys.insert((prepared.peer, epoch), neighbor);
                        if !keep_udp_epoch {
                            effects.retired_epoch = self
                                .hop_preferred
                                .insert(prepared.peer, epoch)
                                .filter(|old| *old != epoch);
                        }
                    }
                    Mode::Peering => unreachable!("会话分派已校验 scope"),
                }
                effects.handshake = Some(h);
            }
        }
        effects
    }

    pub(super) fn send_failed(
        &mut self,
        prepared: Prepared,
        error: Error,
        delivery: Option<PathId>,
    ) -> Failure {
        let retry = match prepared.commit {
            Commit::Initial => {
                self.discard_handshake(prepared.id);
                Retry::FreshBegin
            }
            Commit::Noise => Retry::SameSignal(prepared.id),
            Commit::Ready { .. } => Retry::SameReady(prepared.id),
        };
        Failure::Send {
            error,
            retry: delivery.map_or(retry, Retry::PendingDelivery),
        }
    }

    pub(super) fn authorization_failed(&mut self, id: PathId, error: Error) -> Failure {
        self.discard_handshake(id);
        Failure::Authorization(error)
    }

    pub(super) fn discard_handshake(&mut self, id: PathId) -> Option<HalfOpen> {
        let h = self.handshakes.remove(&id)?;
        if h.mode == Mode::EndToEnd
            && let Some(epoch) = h.expected_epoch
        {
            self.sessions.remove(&(h.peer, epoch));
        }
        Some(h)
    }
}

impl HalfOpen {
    fn matches_address(&self, address: Option<Endpoint>) -> bool {
        self.mode != Mode::NeighborAuth
            || address.is_none_or(|a| {
                a.socket == self.socket
                    && a.tcp == self.tcp
                    && self.address.is_none_or(|remote| a.address == remote)
            })
    }
}

#[cfg(test)]
thread_local! {
    static FAIL_COOKIE_ROTATION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(super) struct InitialContext {
    pub local: NodeId,
    pub peer: NodeId,
    pub mode: Mode,
    pub tcp: bool,
    pub member: bool,
    pub introduction_proven: bool,
    pub placeholder: bool,
    pub live_tuple: bool,
}

impl SessionEngine {
    pub(super) fn initial_conflicts(
        &self,
        context: InitialContext,
    ) -> (BTreeSet<PathId>, Result<()>) {
        let InitialContext {
            local,
            peer,
            mode,
            tcp,
            member,
            introduction_proven,
            placeholder,
            live_tuple,
        } = context;
        let mut discard = BTreeSet::new();
        let result = (|| {
            let initial = |h: &HalfOpen| {
                h.peer == peer && h.mode == mode && h.initiator && h.expected_epoch.is_none()
            };
            if member && mode == Mode::EndToEnd {
                let crossed: BTreeSet<_> = self
                    .handshakes
                    .iter()
                    .filter(|(_, h)| initial(h))
                    .map(|(id, _)| *id)
                    .collect();
                if !crossed.is_empty() && local < peer {
                    return Err(Error::Invalid("E2E_HANDSHAKE_BUSY"));
                }
                discard.extend(crossed);
                if self
                    .handshakes
                    .iter()
                    .any(|(id, h)| !discard.contains(id) && h.peer == peer && h.mode == mode)
                {
                    return Err(Error::Invalid("E2E_HANDSHAKE_BUSY"));
                }
            }
            if mode == Mode::NeighborAuth {
                if member && introduction_proven {
                    discard.extend(
                        self.handshakes
                            .iter()
                            .filter(|(_, h)| {
                                initial(h)
                                    && h.tcp == tcp
                                    && ((h.cookie_retries == 0 && !live_tuple) || peer < local)
                            })
                            .map(|(id, _)| *id),
                    );
                }
                if placeholder {
                    let crossed: BTreeSet<_> = self
                        .handshakes
                        .iter()
                        .filter(|(id, h)| !discard.contains(*id) && initial(h) && h.tcp == tcp)
                        .map(|(id, _)| *id)
                        .collect();
                    if !crossed.is_empty() && local < peer {
                        return Err(Error::Invalid("HOP_HANDSHAKE_BUSY"));
                    }
                    discard.extend(crossed);
                }
            }
            Ok(())
        })();
        (discard, result)
    }

    pub(super) fn begin_signal(
        identity: &Identity,
        trust: &Trust,
        (peer, mode): (NodeId, Mode),
        (wall, now): (u64, u64),
        target: Endpoint,
        ticket: Option<Vec<u8>>,
    ) -> Result<(PathId, HalfOpen, Payload)> {
        let id = random()?;
        let constructor = match mode {
            Mode::EndToEnd => Handshake::new,
            Mode::NeighborAuth => Handshake::new_neighbor,
            Mode::Peering => return Err(Error::Invalid("PEERING_CONTROL_IN_MEMBER_SCOPE")),
        };
        let mut state = constructor(identity, trust, peer, true, id, wall)?;
        let noise = state.write()?;
        Ok((
            id,
            HalfOpen {
                mode,
                neighbor: None,
                peer,
                state: Some(HandshakeProgress::Noise(Box::new(state))),
                expected_epoch: None,
                initiator: true,
                tcp: target.tcp,
                socket: target.socket,
                udp_generation: None,
                local_pmtu: None,
                address: Some(target.address),
                cookie_retries: 0,
                expires: now + HALF_OPEN_TTL_MS,
            },
            Payload::Signal {
                ticket,
                mode,
                id,
                step: 1,
                cookie: [0; 16],
                noise,
            },
        ))
    }

    pub(super) fn expire_handshakes(&mut self, now: u64) -> Vec<(PathId, HalfOpen)> {
        let sessions = &mut self.sessions;
        self.handshakes
            .extract_if(.., |_, h| h.expires <= now)
            .inspect(|(_, h)| {
                if h.mode == Mode::EndToEnd
                    && let Some(epoch) = h.expected_epoch
                {
                    sessions.remove(&(h.peer, epoch));
                }
            })
            .collect()
    }

    pub(super) fn retain_epochs(
        &mut self,
        mut needed: BTreeSet<(NodeId, EpochId)>,
        mut hop_needed: BTreeSet<(NodeId, EpochId)>,
        trust: &Trust,
    ) {
        for h in self.handshakes.values() {
            if h.mode == Mode::EndToEnd
                && let Some(epoch) = h.expected_epoch
            {
                needed.insert((h.peer, epoch));
            }
        }
        for (peer, epoch) in &self.preferred {
            if trust.members.contains_key(peer) {
                needed.insert((*peer, *epoch));
            }
        }
        self.sessions.retain(|key, _| needed.contains(key));
        hop_needed.extend(
            self.hop_preferred
                .iter()
                .map(|(peer, epoch)| (*peer, *epoch)),
        );
        self.hop_keys.retain(|key, _| hop_needed.contains(key));
        self.pmtu_bindings
            .retain(|key, _| self.hop_keys.contains_key(&(key.peer, key.hop_epoch)));
        self.local_pmtu_bindings
            .retain(|key, _| self.hop_keys.contains_key(&(key.peer, key.hop_epoch)));
    }

    pub(super) fn check_cookie_retry(
        &self,
        retry: &bee_wire::cookie::Retry,
        endpoint: Endpoint,
        wall: u64,
        now: u64,
    ) -> Result<NodeId> {
        let bucket = wall / 10;
        if retry.cookie == [0; 16]
            || (u64::from(retry.bucket) != bucket
                && u64::from(retry.bucket).checked_add(1) != Some(bucket))
        {
            return Err(Error::Invalid("STALE_COOKIE_RETRY"));
        }
        let h = self
            .handshakes
            .get(&retry.handshake)
            .ok_or(Error::Invalid("UNSOLICITED_COOKIE_RETRY"))?;
        if !h.initiator
            || h.socket != endpoint.socket
            || h.tcp != endpoint.tcp
            || h.expected_epoch.is_some()
            || h.expires <= now
            || h.cookie_retries >= 2
        {
            return Err(Error::Invalid("COOKIE_RETRY_RESOURCE_LIMITED"));
        }
        Ok(h.peer)
    }
}

pub(super) enum ResponseAdmission {
    Reject,
    Cached,
    InitialDelivery,
}

impl SessionEngine {
    pub(super) fn check_initial_noise(noise: &[u8]) -> Result<()> {
        if noise.len() != 32 {
            return Err(DecodeError::length("initial Noise message", 32, noise.len()).into());
        }
        if noise.iter().all(|byte| *byte == 0) {
            return Err(DecodeError::ZeroField {
                field: "initial Noise message",
            }
            .into());
        }
        Ok(())
    }

    pub(super) fn check_session_capacity(&self, mode: Mode, limits: &Limits) -> Result<()> {
        if (mode == Mode::EndToEnd && self.sessions.len() >= limits.sessions)
            || (mode == Mode::NeighborAuth && self.hop_keys.len() >= limits.sessions)
        {
            return Err(Error::Invalid("SESSION_RESOURCE_LIMITED"));
        }
        Ok(())
    }

    pub(super) fn check_signal_resources(
        &self,
        peer: NodeId,
        mode: Mode,
        tcp: bool,
        id: PathId,
        limits: &Limits,
    ) -> Result<()> {
        self.check_neighbor_busy(peer, mode, tcp)?;
        self.check_peer_capacity(peer, limits)?;
        self.check_initial_capacity(id, limits)
    }

    pub(super) fn cached_initial(&self, e: &Envelope, address: Option<Endpoint>, now: u64) -> bool {
        let Payload::Signal {
            id,
            mode,
            step: 1,
            noise,
            ..
        } = &e.payload
        else {
            return false;
        };
        self.handshakes.get(id).is_some_and(|h| {
            h.peer == e.origin
                && h.mode == *mode
                && !h.initiator
                && h.expires > now
                && h.matches_address(address)
                && matches!(&h.state, Some(HandshakeProgress::Initial(reply))
                    if reply.request == e.id && reply.request_noise == *noise)
        })
    }

    pub(super) fn check_begin_capacity(&self, mode: Mode, limits: &Limits) -> Result<()> {
        if self.handshakes.len() >= limits.handshakes
            || (mode == Mode::EndToEnd && self.sessions.len() >= limits.sessions)
            || (mode == Mode::NeighborAuth && self.hop_keys.len() >= limits.sessions)
        {
            return Err(Error::Invalid("SESSION_RESOURCE_LIMITED"));
        }
        Ok(())
    }

    pub(super) fn check_peer_capacity(&self, peer: NodeId, limits: &Limits) -> Result<()> {
        if self.handshakes.values().filter(|h| h.peer == peer).count() >= limits.handshakes_per_peer
        {
            return Err(Error::Invalid("PEER_HANDSHAKE_RESOURCE_LIMITED"));
        }
        Ok(())
    }

    pub(super) fn check_initial_capacity(&self, id: PathId, limits: &Limits) -> Result<()> {
        if self.handshakes.len() >= limits.handshakes || self.handshakes.contains_key(&id) {
            return Err(Error::Invalid("HANDSHAKE_RESOURCE_OR_ID_COLLISION"));
        }
        Ok(())
    }

    pub(super) fn check_neighbor_busy(&self, peer: NodeId, mode: Mode, tcp: bool) -> Result<()> {
        if mode == Mode::NeighborAuth
            && self
                .handshakes
                .values()
                .any(|h| h.mode == mode && h.peer == peer && h.tcp == tcp)
        {
            return Err(Error::Invalid("HOP_HANDSHAKE_BUSY"));
        }
        Ok(())
    }

    pub(super) fn solicited_signal(
        &self,
        (id, mode, request): (PathId, Mode, PathId),
        (known, arrival, now): (Option<NodeId>, Endpoint, u64),
    ) -> ResponseAdmission {
        let Some(h) = self.handshakes.get(&id).filter(|h| {
            h.initiator
                && h.mode == mode
                && h.tcp == arrival.tcp
                && h.cookie_retries > 0
                && h.expected_epoch.is_none()
                && h.expires > now
                && known == Some(h.peer)
        }) else {
            return ResponseAdmission::Reject;
        };
        match &h.state {
            // A retry of this exact response remains solicited after SIGNAL1 delivery retires.
            Some(HandshakeProgress::Reply(reply))
                if reply.request == request
                    && h.socket == arrival.socket
                    && h.address == Some(arrival.address) =>
            {
                ResponseAdmission::Cached
            }
            Some(HandshakeProgress::Noise(_)) => ResponseAdmission::InitialDelivery,
            _ => ResponseAdmission::Reject,
        }
    }

    pub(super) fn cookie_retry_sent(&mut self, id: PathId) {
        self.handshakes
            .get_mut(&id)
            .expect("checked Cookie retry")
            .cookie_retries += 1;
    }
}

impl SessionEngine {
    pub(super) fn cookie_retry_payload(bytes: &[u8], value: [u8; 16]) -> Result<Payload> {
        // Locally generated bytes need framing, not another Ed25519 verification.
        let parsed =
            bee_wire::envelope::SignedFrame::decode(bytes, bee_wire::envelope::STREAM_MAX)?;
        let mut payload = Payload::decode(1, parsed.payload)?;
        let Payload::Signal { cookie, .. } = &mut payload else {
            return Err(DecodeError::InvalidValue {
                field: "cookie retry payload",
                reason: "expected signal",
            }
            .into());
        };
        *cookie = value;
        Ok(payload)
    }
}

#[cfg(test)]
mod tests;
